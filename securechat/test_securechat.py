"""Automated tests for SecureChat (accounts, TLS, offline delivery, end-to-end encryption, attacks).

    python3 -m unittest -v test_securechat
"""
import os
import subprocess
import sys
import shutil
import socket
import sqlite3
import ssl
import tempfile
import threading
import time
import unittest

from cryptography.exceptions import InvalidTag

import certs
import db as db_module
import protocol
from passwords import PasswordHasher
import vault as vault_module
from chat_client import ChatClient
from crypto_utils import Identity, make_aad, open_sealed, pad, seal, unpad
from server import ChatServer, FailureLimiter, Throttle
from vault import Vault, VaultError

FAST_HASH = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)   # tests only; production uses t=3, m=64 MiB, p=4
KDF = 2 ** 10                                                           # tests only; production uses 2**15
SECRET = "TOPSECRET-plaintext-4711"

_CERT_DIR = tempfile.mkdtemp(prefix="sc-certs-")
CERTS, _ = certs.generate(_CERT_DIR, [])
_OTHER_DIR = tempfile.mkdtemp(prefix="sc-certs2-")
OTHER_CERTS, _ = certs.generate(_OTHER_DIR, [])                        # a different, untrusted CA


def tearDownModule():
    shutil.rmtree(_CERT_DIR, ignore_errors=True)
    shutil.rmtree(_OTHER_DIR, ignore_errors=True)


class Env:
    def __init__(self, **server_kw):
        self.tmp = tempfile.mkdtemp(prefix="sc-test-")
        self.db_path = os.path.join(self.tmp, "chat.db")
        self.kw = dict(hasher=FAST_HASH, ip_limiter=FailureLimiter(1000), reg_throttle=Throttle(1000, 60),
                       log=lambda *a: None)
        self.kw.update(server_kw)
        self.clients = []
        self.start_server()

    def start_server(self, port=0):
        self.srv = ChatServer("127.0.0.1", port, CERTS["server.pem"], CERTS["server.key"], self.db_path, **self.kw).start()
        self.port = self.srv.port

    def stop_server(self):
        self.srv.stop()

    def restart_server(self):
        """Like an administrator restarting the process: same --port, same database file."""
        port = self.port
        self.stop_server()
        time.sleep(0.3)
        self.start_server(port)

    def close(self):
        for c in self.clients:
            c.c.close()
        try:
            self.srv.stop()
        except Exception:
            pass
        shutil.rmtree(self.tmp, ignore_errors=True)


class TC:
    """Test client: a ChatClient that records every event."""

    def __init__(self, env, data_dir=None, ca=None, strict=False):
        self.env, self.log = env, []
        self.data_dir = data_dir or tempfile.mkdtemp(dir=env.tmp)
        self.c = ChatClient(self.log.append, self.data_dir, ca or CERTS["ca.pem"], strict, kdf_n=KDF)
        env.clients.append(self)

    def connect(self):
        self.c.connect("127.0.0.1", self.env.port)
        return self

    def events(self, kind):
        return [e for e in list(self.log) if e[0] == kind]

    def mark(self):
        """Position in the event log; pass it as since= to ignore everything that happened before this point."""
        return len(self.log)

    def wait(self, kind, pred=None, timeout=8, since=0):
        end = time.time() + timeout
        while time.time() < end:
            for e in list(self.log)[since:]:
                if e[0] != kind:
                    continue
                try:
                    if pred is None or pred(e):
                        return e
                except (KeyError, TypeError):
                    pass
            time.sleep(0.02)
        raise AssertionError(f"timeout waiting for {kind}; got {[e[0] for e in self.log]}")

    def wait_dir(self, pred, timeout=8):
        """Waits for a `contacts` event whose contact view satisfies pred (kept under the old name)."""
        return self.wait("contacts", lambda e: pred(e[1]), timeout)

    def messages(self):
        return [e for e in self.events("message")]


def signup(env, name, pw="correct horse battery", **kw):
    t = TC(env, **kw).connect()
    t.c.register(name, pw)
    t.wait("auth_ok")
    return t


def login(env, name, pw, data_dir, **kw):
    t = TC(env, data_dir=data_dir, **kw).connect()
    t.c.login(name, pw)
    return t


def befriend(A, B):
    """A sends a contact request by username, B accepts; both sides then see each other."""
    A.c.add_contact(B.c.username)
    B.wait("contacts", lambda e: A.c.handle in e[2])
    B.c.accept_contact(A.c.handle)
    A.wait_dir(lambda d: B.c.handle in d)
    B.wait_dir(lambda d: A.c.handle in d)


def pair(env, a="Alice", b="Bob"):
    A, B = signup(env, a), signup(env, b, "another good password")
    befriend(A, B)
    return A, B


class Raw:
    """Minimal TLS protocol client for attack scenarios."""

    def __init__(self, env, ca=None):
        ctx = ssl.create_default_context(cafile=ca or CERTS["ca.pem"])
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        self.s = ctx.wrap_socket(socket.create_connection(("127.0.0.1", env.port)), server_hostname="127.0.0.1")
        self.s.settimeout(5)
        self.frames = []

    def send(self, obj):
        protocol.send_msg(self.s, obj)

    def recv(self):
        m = protocol.recv_msg(self.s)
        self.frames.append(m)
        return m

    def recv_until(self, typ, limit=10):
        for _ in range(limit):
            m = self.recv()
            if m["type"] == typ:
                return m
        raise AssertionError(f"no {typ} frame")

    def login(self, name, pw):
        self.send({"type": "login", "username": name, "password": pw})
        return self.recv()


class Base(unittest.TestCase):
    server_kw = {}

    def setUp(self):
        self.env = Env(**self.server_kw)

    def tearDown(self):
        self.env.close()


# ===================================================================== accounts
class AccountTests(Base):
    def test_register_two_different_users(self):
        a, b = signup(self.env, "Ali", "my first password"), signup(self.env, "Bob", "my second password")
        self.assertNotEqual(a.c.handle, b.c.handle)
        self.assertEqual(self.env.srv.db.conn.execute("SELECT COUNT(*) FROM users").fetchone()[0], 2)

    def test_uuid_stays_the_same_after_logout_and_login(self):
        a = signup(self.env, "Ali", "my first password")
        handle = a.c.handle
        account = self.env.srv.db.get_user_by_handle(handle)["account_uuid"]
        a.c.logout()
        a.wait("logged_out")
        b = login(self.env, "Ali", "my first password", a.data_dir)
        e = b.wait("auth_ok")
        self.assertEqual(e[1], handle)                                          # same opaque handle
        self.assertEqual(self.env.srv.db.get_user_by_handle(handle)["account_uuid"], account)   # same internal UUID4
        self.assertEqual(self.env.srv.db.conn.execute("SELECT COUNT(*) FROM users").fetchone()[0], 1)
        import uuid
        self.assertEqual(uuid.UUID(account).version, 4)

    def test_duplicate_username_is_rejected(self):
        signup(self.env, "Ali", "password number one")
        t = TC(self.env).connect()
        t.c.register("Ali", "a completely different pw")
        e = t.wait("auth_error")
        self.assertEqual(e[1], "username_taken")
        self.assertIn("already taken", e[2])
        self.assertEqual(self.env.srv.db.conn.execute("SELECT COUNT(*) FROM users").fetchone()[0], 1)

    def test_username_uniqueness_is_case_insensitive(self):
        signup(self.env, "Ali", "password number one")
        for variant in ("ali", "ALI", "aLi"):
            t = TC(self.env).connect()
            t.c.register(variant, "another password here")
            self.assertEqual(t.wait("auth_error")[1], "username_taken", variant)
        self.assertEqual(self.env.srv.db.conn.execute("SELECT COUNT(*) FROM users").fetchone()[0], 1)

    def test_login_is_case_insensitive_but_keeps_the_display_name(self):
        a = signup(self.env, "Ali", "password number one")
        a.c.logout(); a.wait("logged_out")
        b = login(self.env, "aLI", "password number one", a.data_dir)
        self.assertEqual(b.wait("auth_ok")[2], "Ali")

    def test_database_itself_enforces_uniqueness(self):
        db = self.env.srv.db
        signup(self.env, "Ali", "password number one")
        with self.assertRaises(sqlite3.IntegrityError):                          # bypass the application logic entirely
            db.conn.execute("INSERT INTO users(account_uuid, handle, username, username_key, display_seq, password_hash, created_at)"
                            " VALUES ('x', 'y', 'ALI', 'ali', 1, 'h', 1)")
        with self.assertRaises(db_module.UsernameTaken):
            db.create_user("aLI", "h", "ab" * 32)

    def test_concurrent_registration_of_the_same_name_creates_exactly_one_account(self):
        results, barrier = [], threading.Barrier(12)

        def attempt(i):
            t = TC(self.env).connect()
            barrier.wait()
            t.c.register(("Racer", "RACER", "racer", "rAcEr")[i % 4], f"password for racer {i}")
            end = time.time() + 15
            while time.time() < end and not (t.events("auth_ok") or t.events("auth_error")):
                time.sleep(0.02)
            results.append("ok" if t.events("auth_ok") else (t.events("auth_error") or [("-", "none")])[0][1])
        threads = [threading.Thread(target=attempt, args=(i,)) for i in range(12)]
        [x.start() for x in threads]
        [x.join(30) for x in threads]
        self.assertEqual(results.count("ok"), 1, results)
        self.assertEqual(results.count("username_taken"), 11, results)
        self.assertEqual(self.env.srv.db.conn.execute("SELECT COUNT(*) FROM users").fetchone()[0], 1)

    def test_invalid_credentials_rejected(self):
        a = signup(self.env, "Ali", "the right password")
        a.c.logout(); a.wait("logged_out")
        bad = login(self.env, "Ali", "the wrong password", a.data_dir)
        ghost = login(self.env, "Nobody", "the wrong password", a.data_dir)
        e1, e2 = bad.wait("auth_error"), ghost.wait("auth_error")
        self.assertEqual((e1[1], e2[1]), ("invalid_credentials", "invalid_credentials"))
        self.assertEqual(e1[2], e2[2])                                          # no username enumeration at login
        self.assertEqual(bad.events("auth_ok"), [])

    def test_weak_password_is_rejected(self):
        t = TC(self.env).connect()
        t.c.register("Ali", "short")
        self.assertEqual(t.wait("auth_error")[1], "weak_password")
        self.assertEqual(self.env.srv.db.conn.execute("SELECT COUNT(*) FROM users").fetchone()[0], 0)

    def test_username_rules_block_lookalike_and_odd_names(self):
        for name in ("ab", "x" * 33, "has space", "emoji\U0001f600", "\u0430li", "semi;colon"):   # \u0430 = Cyrillic a
            t = TC(self.env).connect()
            t.c.register(name, "long enough password")
            self.assertEqual(t.wait("auth_error")[1], "bad_username", repr(name))

    def test_sql_injection_is_harmless(self):
        t = TC(self.env).connect()
        t.c.register("Robert'); DROP TABLE users;--", "pass word 123")
        self.assertEqual(t.wait("auth_error")[1], "bad_username")               # rejected by the strict name rule
        a = signup(self.env, "Ali", "pass word 123")
        a.c.logout(); a.wait("logged_out")
        evil = login(self.env, "' OR '1'='1", "x' OR '1'='1", a.data_dir)       # injection attempt on login
        self.assertEqual(evil.wait("auth_error")[1], "invalid_credentials")
        self.assertEqual(self.env.srv.db.conn.execute("SELECT COUNT(*) FROM users").fetchone()[0], 1)

    def test_no_plaintext_password_or_private_key_on_server(self):
        pw = "Sup3r-secret-PASSWORD-xyz"
        a = signup(self.env, "Ali", pw)
        row = self.env.srv.db.get_user_by_handle(a.c.handle)
        self.assertTrue(row["password_hash"].startswith("$argon2id$"))
        self.env.srv.db.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        blob = open(self.env.db_path, "rb").read()
        self.assertNotIn(pw.encode(), blob)
        self.assertNotIn(a.c.identity.priv_bytes, blob)
        self.assertNotIn(a.c.identity.priv_bytes.hex().encode(), blob)

    def test_account_uuid_never_sent_to_clients(self):
        a = signup(self.env, "Ali", "password number one")
        r = Raw(self.env)
        r.send({"type": "login", "username": "Ali", "password": "password number one"})
        r.recv_until("contacts")
        account = self.env.srv.db.get_user_by_handle(a.c.handle)["account_uuid"]
        self.assertNotIn(account, str(r.frames))
        self.assertNotIn(account, str(a.log))

    def test_input_validation(self):
        r = Raw(self.env)
        r.send({"type": "register", "username": "   ", "password": "long enough pw", "identity_pub": "ab" * 32})
        self.assertEqual(r.recv()["code"], "bad_username")
        r.send({"type": "register", "username": "x" * 50, "password": "long enough pw", "identity_pub": "ab" * 32})
        self.assertEqual(r.recv()["code"], "bad_username")
        r.send({"type": "register", "username": "okname", "password": "long enough pw", "identity_pub": "zz"})
        self.assertEqual(r.recv()["code"], "bad_key")
        r.send({"type": "register", "username": 123, "password": ["x"], "identity_pub": None})
        self.assertEqual(r.recv()["code"], "bad_username")


class PasswordTests(unittest.TestCase):
    def test_hashes_are_argon2id_salted_and_verify(self):
        h = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)
        a, b = h.hash("same password"), h.hash("same password")
        self.assertTrue(a.startswith("$argon2id$v=19$"))
        self.assertNotEqual(a, b)                                                # random salt per hash
        self.assertTrue(h.verify(a, "same password"))
        import passwords
        with self.assertRaises(passwords.VerificationError):
            h.verify(a, "other password")
        with self.assertRaises(passwords.InvalidHashError):
            h.verify("not-a-hash", "x")


# ===================================================================== TLS
class TLSTests(Base):
    def test_connection_uses_tls13(self):
        a = signup(self.env, "Ali")
        self.assertEqual(a.c.tls_version, "TLSv1.3")

    def test_untrusted_certificate_is_rejected(self):
        t = TC(self.env, ca=OTHER_CERTS["ca.pem"])          # client trusts a different CA
        with self.assertRaises(ssl.SSLCertVerificationError):
            t.connect()
        t2 = TC(self.env, ca=None)                           # system trust store: private CA is unknown
        t2.c.cafile = None
        with self.assertRaises(ssl.SSLCertVerificationError):
            t2.connect()

    def test_server_identity_is_validated(self):
        ctx = ChatClient(lambda e: None, self.env.tmp, CERTS["ca.pem"])._ssl_context()
        raw = socket.create_connection(("127.0.0.1", self.env.port))
        with self.assertRaises(ssl.SSLCertVerificationError):               # right CA, wrong name
            ctx.wrap_socket(raw, server_hostname="evil.example.com")
        raw.close()
        self.assertTrue(ctx.check_hostname)
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)

    def test_old_tls_versions_refused(self):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_verify_locations(CERTS["ca.pem"])
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        raw = socket.create_connection(("127.0.0.1", self.env.port))
        with self.assertRaises(ssl.SSLError):
            ctx.wrap_socket(raw, server_hostname="127.0.0.1")
        raw.close()

    def test_plaintext_client_gets_nothing(self):
        s = socket.create_connection(("127.0.0.1", self.env.port))
        s.settimeout(5)
        protocol.send_msg(s, {"type": "login", "username": "Ali", "password": "whatever pw"})
        try:
            data = s.recv(4096)
        except OSError:
            data = b""
        self.assertNotIn(b"auth_ok", data)
        self.assertNotIn(b"invalid_credentials", data)             # the server never speaks plaintext protocol
        s.close()

    def test_credentials_and_usernames_not_visible_on_the_wire(self):
        captured = bytearray()
        proxy = socket.socket()
        proxy.bind(("127.0.0.1", 0))
        proxy.listen(5)
        pport = proxy.getsockname()[1]

        def pump(src, dst):
            try:
                while True:
                    d = src.recv(4096)
                    if not d:
                        break
                    captured.extend(d)
                    dst.sendall(d)
            except OSError:
                pass
            for x in (src, dst):
                try:
                    x.close()
                except OSError:
                    pass

        def serve():
            try:
                c, _ = proxy.accept()
                u = socket.create_connection(("127.0.0.1", self.env.port))
                threading.Thread(target=pump, args=(c, u), daemon=True).start()
                threading.Thread(target=pump, args=(u, c), daemon=True).start()
            except OSError:
                pass
        threading.Thread(target=serve, daemon=True).start()
        t = TC(self.env)
        t.c.connect("127.0.0.1", pport)                       # real TLS handshake through the recorder
        t.c.register("WireUserName", "WirePassword-98765")
        t.wait("auth_ok")
        time.sleep(0.3)
        proxy.close()
        self.assertGreater(len(captured), 1000)
        for needle in (b"WirePassword-98765", b"WireUserName", t.c.handle.encode(), b"auth_ok", b"register"):
            self.assertNotIn(needle, bytes(captured))


# ===================================================================== offline delivery
class OfflineTests(Base):
    def test_offline_delivery_survives_server_restart(self):
        A, B = pair(self.env)
        b_dir, b_handle = B.data_dir, B.c.handle
        B.c.logout(); B.wait("logged_out")
        A.wait_dir(lambda d: not d[b_handle]["online"])
        local_id, _, status = A.c.send(SECRET, to=b_handle)
        A.wait("status", lambda e: e[1] == local_id and e[2] == "sent")           # queued on the server
        # the server only holds ciphertext
        db = self.env.srv.db
        rows = db.conn.execute("SELECT * FROM messages").fetchall()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["delivery_status"], "pending")
        self.assertNotIn(SECRET.encode(), bytes(rows[0]["ciphertext"]))
        db.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        self.assertNotIn(SECRET.encode(), open(self.env.db_path, "rb").read())
        self.env.restart_server()                                                  # pending messages must survive
        B2 = login(self.env, "Bob", "another good password", b_dir)
        B2.wait("auth_ok")
        msg = B2.wait("message")
        self.assertEqual((msg[1], msg[2]), (A.c.handle, SECRET))                  # decrypted locally
        time.sleep(0.4)
        left = self.env.srv.db.conn.execute("SELECT delivery_status, length(ciphertext) FROM messages").fetchall()
        self.assertTrue(all(r[0] == "delivered" and r[1] == 0 for r in left))     # acknowledged -> ciphertext wiped
        # the sender was offline during delivery: she gets the receipt when she is back
        A.c.reconnect()
        A.wait("status", lambda e: e[1] == local_id and e[2] == "delivered")
        self.assertEqual(self.env.srv.db.conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0], 0)

    def test_duplicate_delivery_is_shown_once(self):
        A, B = pair(self.env)
        B.c.auto_ack = False                                   # Bob "crashes" before acknowledging
        A.c.send("only once please", to=B.c.handle)
        B.wait("message")
        B.c.close()
        B2 = login(self.env, "Bob", "another good password", B.data_dir)
        B2.wait("auth_ok")
        time.sleep(0.6)                                        # the server re-delivers the unacknowledged message
        self.assertEqual(B2.messages(), [])                    # recognised as a duplicate, not shown again
        hist = [h["text"] for h in B2.c.history(A.c.handle)]
        self.assertEqual(hist, ["only once please"])
        time.sleep(0.3)
        self.assertEqual(self.env.srv.db.conn.execute(
            "SELECT COUNT(*) FROM messages WHERE delivery_status = 'pending'").fetchone()[0], 0)   # and acknowledged now

    def test_messages_written_while_disconnected_are_sent_after_reconnect(self):
        A, B = pair(self.env)
        A.c._drop_socket()                                     # Alice's network dies
        local_id, _, status = A.c.send("queued while offline", to=B.c.handle)
        self.assertEqual(status, "pending")
        A.c.reconnect()
        A.wait("resumed")
        A.wait("status", lambda e: e[1] == local_id and e[2] in ("sent", "delivered"))
        self.assertEqual(B.wait("message")[2], "queued while offline")

    def test_sent_and_delivered_status_progress(self):
        A, B = pair(self.env)
        local_id, _, status = A.c.send("status check", to=B.c.handle)
        self.assertEqual(status, "pending")
        A.wait("status", lambda e: e[1] == local_id and e[2] == "sent")
        A.wait("status", lambda e: e[1] == local_id and e[2] == "delivered")

    def test_expired_messages_are_purged(self):
        A, B = pair(self.env)
        hb = B.c.handle
        B.c.logout(); B.wait("logged_out")
        A.wait_dir(lambda d: not d[hb]["online"])
        A.c.send("will expire", to=hb)
        A.wait("status", lambda e: e[2] == "sent")
        db = self.env.srv.db
        db.conn.execute("UPDATE messages SET expires_at = 1")
        self.assertEqual(db.pending_for(db.get_user_by_handle(hb)["account_uuid"]), [])
        self.assertEqual(db.purge_expired()[0], 1)


# ===================================================================== sessions
class SessionTests(Base):
    def test_token_cannot_be_reused_after_logout(self):
        a = signup(self.env, "Ali", "my first password")
        token = a.c.token
        a.c.logout(); a.wait("logged_out")
        r = Raw(self.env)
        r.send({"type": "resume", "token": token})
        self.assertEqual(r.recv()["code"], "invalid_session")
        self.assertEqual(self.env.srv.db.conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0], 0)
        self.assertNotIn(token, str([tuple(x) for x in self.env.srv.db.conn.execute("SELECT * FROM sessions")]))

    def test_expired_token_is_rejected(self):
        a = signup(self.env, "Ali", "my first password")
        self.env.srv.db.conn.execute("UPDATE sessions SET expires_at = 1")
        r = Raw(self.env)
        r.send({"type": "resume", "token": a.c.token})
        self.assertEqual(r.recv()["code"], "invalid_session")

    def test_token_is_stored_only_as_hash(self):
        a = signup(self.env, "Ali", "my first password")
        stored = self.env.srv.db.conn.execute("SELECT token_hash FROM sessions").fetchone()[0]
        self.assertNotEqual(stored, a.c.token)
        self.assertEqual(len(stored), 64)

    def test_forged_or_random_token_rejected(self):
        signup(self.env, "Ali", "my first password")
        r = Raw(self.env)
        r.send({"type": "resume", "token": "A" * 43})
        self.assertEqual(r.recv()["code"], "invalid_session")

    def test_simultaneous_login_signs_out_the_older_connection(self):
        a = signup(self.env, "Ali", "my first password")
        b = login(self.env, "Ali", "my first password", a.data_dir)
        b.wait("auth_ok")
        a.wait("kicked")
        r = Raw(self.env)
        r.send({"type": "resume", "token": a.c.token})                          # the old token died with the old session
        self.assertEqual(r.recv()["code"], "invalid_session")

    def test_reconnect_with_token_keeps_the_same_identity(self):
        a = signup(self.env, "Ali", "my first password")
        handle = a.c.handle
        a.c._drop_socket()
        a.c.reconnect()
        a.wait("resumed")
        self.assertEqual(a.c.handle, handle)

    def test_login_rate_limiting_locks_out_brute_force(self):
        self.env.close()
        self.env = Env(user_limiter=FailureLimiter(3, 60, 60))
        a = signup(self.env, "Ali", "the right password")
        a.c.logout(); a.wait("logged_out")
        for _ in range(3):
            t = login(self.env, "Ali", "wrong password!", a.data_dir)
            self.assertEqual(t.wait("auth_error")[1], "invalid_credentials")
        t = login(self.env, "Ali", "the right password", a.data_dir)             # even the correct password is refused now
        e = t.wait("auth_error")
        self.assertEqual(e[1], "rate_limited")
        self.assertEqual(t.events("auth_ok"), [])

    def test_unauthenticated_requests_are_refused(self):
        A, B = pair(self.env)
        A.c.send("secret for bob", to=B.c.handle)
        r = Raw(self.env)
        for frame in ({"type": "resync"}, {"type": "ack", "id": "x"}, {"type": "set_identity", "identity_pub": "ab" * 32},
                      {"type": "send", "mid": "a" * 32, "to": B.c.handle, "eph": "a" * 64, "nonce": "a" * 24, "ct": "a" * 64}):
            r.send(frame)
            self.assertEqual(r.recv()["code"], "not_authenticated")


# ===================================================================== end-to-end security
class E2ETests(Base):
    def test_private_message_is_end_to_end_encrypted_and_only_reaches_recipient(self):
        A, B = pair(self.env)
        C = signup(self.env, "Cleo", "cleo password long")
        befriend(A, C)
        A.c.send(SECRET, to=B.c.handle)
        self.assertEqual(B.wait("message")[2], SECRET)
        time.sleep(0.4)
        self.assertEqual(C.messages(), [])

    def test_clients_cannot_forge_the_sender(self):
        A, B = pair(self.env)
        M = signup(self.env, "Mallory", "mallory password long")
        befriend(M, B)
        # a genuine message from Mallory is attributed to Mallory, never to Alice
        M.c.send("hi from mallory", to=B.c.handle)
        e = B.wait("message")
        self.assertEqual(e[1], M.c.handle)
        self.assertNotEqual(e[1], A.c.handle)
        # a raw frame with a forged "from" claiming to be Alice (and garbage ciphertext)
        r = Raw(self.env)
        r.login("Mallory", "mallory password long")
        r.recv_until("contacts")
        r.send({"type": "send", "from": A.c.handle, "sender": A.c.handle, "mid": "b" * 32, "to": B.c.handle,
                "eph": "c" * 64, "nonce": "d" * 24, "ct": "e" * 64})
        r.recv_until("sent")
        B.wait("system", lambda e: "could not be verified" in e[1])
        self.assertEqual(len(B.messages()), 1)                 # the forgery produced no message
        self.assertEqual([m[1] for m in B.messages()], [M.c.handle])

    def test_login_impersonation_fails(self):
        signup(self.env, "Alice", "alice real password")
        t = TC(self.env).connect()
        t.c.login("Alice", "guessing the password")
        self.assertEqual(t.wait("auth_error")[1], "invalid_credentials")

    def test_replay_is_rejected_including_across_reconnects(self):
        A, B = pair(self.env)
        frames = []
        orig = B.c._on_frame
        B.c._on_frame = lambda m: (frames.append(m) if m.get("type") == "msg" else None, orig(m))[1]
        A.c.send("pay 10 euro", to=B.c.handle)
        B.wait("message")
        self.assertEqual(len(frames), 1)
        B.c._on_frame(frames[0])                                   # a malicious server replays it
        time.sleep(0.2)
        self.assertEqual(len(B.messages()), 1)
        B.c.close()                                                 # ... or after Bob restarts the app
        B2 = login(self.env, "Bob", "another good password", B.data_dir)
        B2.wait("auth_ok")
        B2.wait("contacts", lambda e: A.c.handle in e[1])
        B2.c._on_frame(frames[0])
        time.sleep(0.2)
        self.assertEqual(B2.messages(), [])
        self.assertEqual(len(B2.c.history(A.c.handle)), 1)

    def test_tampered_ciphertext_is_rejected(self):
        A, B = pair(self.env)
        orig = B.c._on_frame

        def tamper(m):
            if m.get("type") == "msg":
                ct = bytearray.fromhex(m["ct"])
                ct[0] ^= 0x01
                m = dict(m, ct=ct.hex())
            orig(m)
        B.c._on_frame = tamper
        A.c.send("integrity matters", to=B.c.handle)
        B.wait("system", lambda e: "could not be verified" in e[1])
        self.assertEqual(B.messages(), [])
        B.c._on_frame = orig                                        # the untampered original is still queued
        B.c._send({"type": "resync"})
        self.assertEqual(B.wait("message")[2], "integrity matters")

    def test_wrong_sender_or_recipient_binding_fails(self):
        a, b, m = Identity(), Identity(), Identity()
        eph, nonce, ct = seal(a, b.pub_bytes, b"x", make_aad("alice", "bob", "m1"))
        self.assertEqual(open_sealed(b, a.pub_bytes, eph, nonce, ct, make_aad("alice", "bob", "m1")), b"x")
        for sender_pub, aad in ((m.pub_bytes, make_aad("alice", "bob", "m1")),      # forged sender key
                                (a.pub_bytes, make_aad("mallory", "bob", "m1")),    # forged sender handle
                                (a.pub_bytes, make_aad("alice", "carol", "m1")),    # redirected recipient
                                (a.pub_bytes, make_aad("alice", "bob", "m2"))):     # different message id
            with self.assertRaises(InvalidTag):
                open_sealed(b, sender_pub, eph, nonce, ct, aad)

    def test_every_message_uses_a_fresh_key_and_nonce(self):
        a, b = Identity(), Identity()
        outs = [seal(a, b.pub_bytes, b"same text", b"aad") for _ in range(50)]
        self.assertEqual(len({o[0] for o in outs}), 50)             # fresh ephemeral key each time
        self.assertEqual(len({o[1] for o in outs}), 50)             # fresh nonce each time
        self.assertEqual(len({o[2] for o in outs}), 50)

    def test_public_key_substitution_is_detected_and_blocks_messaging(self):
        A, B = pair(self.env)
        A.c.send("before the attack", to=B.c.handle)
        B.wait("message")
        original = self.env.srv.db.get_user_by_handle(A.c.handle)["identity_pub"]
        A.c._republished = True                                     # keep Alice's client from auto-repairing, to observe the block
        evil = Identity()
        self.env.srv.db.conn.execute("UPDATE users SET identity_pub = ? WHERE handle = ?", (evil.pub_hex, A.c.handle))
        self.env.srv._notify_contacts(self.env.srv.db.get_user_by_handle(A.c.handle)["account_uuid"])   # a malicious server swaps Alice's key
        B.wait("trust", lambda e: e[1] == A.c.handle and e[2] == "changed")
        self.assertEqual(B.c.trust_status(A.c.handle), "changed")
        n = len(B.events("system"))
        self.assertIsNone(B.c.send("this must not be encrypted to the attacker", to=A.c.handle))    # outgoing blocked
        B.wait("system", lambda e: "not sent" in e[1].lower())
        A.c.send("after the attack", to=B.c.handle)                  # incoming blocked and held (not acknowledged)
        B.wait("system", lambda e: "on hold" in e[1])
        self.assertEqual(len(B.messages()), 1)
        self.assertEqual(self.env.srv.db.conn.execute(
            "SELECT COUNT(*) FROM messages WHERE delivery_status = 'pending'").fetchone()[0], 1)
        self.assertNotEqual(B.c.fingerprints(A.c.handle)["new"], B.c.fingerprints(A.c.handle)["theirs"])
        # the genuine key comes back -> pinned key matches again -> the held message is delivered
        self.env.srv.db.conn.execute("UPDATE users SET identity_pub = ? WHERE handle = ?", (original, A.c.handle))
        self.env.srv._notify_contacts(self.env.srv.db.get_user_by_handle(A.c.handle)["account_uuid"])
        B.wait("trust", lambda e: e[2] == "unverified")
        B.c._send({"type": "resync"})
        B.wait("message", lambda e: e[2] == "after the attack")

    def test_user_must_verify_a_changed_key_explicitly(self):
        A, B = pair(self.env)
        A.c._republished = True
        evil = Identity()
        self.env.srv.db.conn.execute("UPDATE users SET identity_pub = ? WHERE handle = ?", (evil.pub_hex, A.c.handle))
        self.env.srv._notify_contacts(self.env.srv.db.get_user_by_handle(A.c.handle)["account_uuid"])
        B.wait("trust", lambda e: e[2] == "changed")
        B.c.confirm_contact(A.c.handle)                              # only after comparing the NEW fingerprint
        self.assertEqual(B.c.trust_status(A.c.handle), "verified")
        self.assertEqual(B.c.fingerprints(A.c.handle)["theirs"], __import__("crypto_utils").fingerprint(evil.pub_bytes))

    def test_strict_mode_requires_fingerprint_verification(self):
        A = signup(self.env, "Alice")
        B = signup(self.env, "Bob", "another good password", strict=True)
        befriend(A, B)
        self.assertIsNone(B.c.send("not verified yet", to=A.c.handle))
        B.c.confirm_contact(A.c.handle)
        self.assertIsNotNone(B.c.send("now verified", to=A.c.handle))
        self.assertEqual(A.wait("message")[2], "now verified")

    def test_unauthorized_acknowledgement_and_retrieval_are_refused(self):
        A, B = pair(self.env)
        M = signup(self.env, "Mallory", "mallory password long")
        befriend(M, A)                                           # Mallory is a contact of Alice, but NOT of Bob
        hb = B.c.handle
        B.c.logout(); B.wait("logged_out")
        A.wait_dir(lambda d: not d[hb]["online"])
        A.c.send("for bob only", to=hb)
        A.wait("status", lambda e: e[2] == "sent")
        db = self.env.srv.db
        bob_uuid = db.get_user_by_handle(hb)["account_uuid"]
        message_id = db.pending_for(bob_uuid)[0]["message_id"]
        r = Raw(self.env)
        r.login("Mallory", "mallory password long")
        r.recv_until("contacts")
        r.send({"type": "ack", "id": message_id})                    # Mallory tries to acknowledge Bob's message
        self.assertEqual(r.recv_until("error")["code"], "unknown_message")
        self.assertEqual(len(db.pending_for(bob_uuid)), 1)
        r.send({"type": "resync"})                                   # ... and to fetch pending messages
        time.sleep(0.3)
        r.s.settimeout(0.5)
        try:
            while True:
                r.recv()
        except (OSError, ValueError):
            pass
        self.assertFalse([f for f in r.frames if f.get("type") == "msg"])

    def test_oversized_or_malformed_messages_are_refused(self):
        A, B = pair(self.env)
        r = Raw(self.env)
        r.login("Alice", "correct horse battery")
        r.recv_until("contacts")
        base = {"type": "send", "mid": "a" * 32, "to": B.c.handle, "eph": "a" * 64, "nonce": "a" * 24}
        r.send(dict(base, ct="a" * 50_000))
        self.assertEqual(r.recv_until("error")["code"], "bad_message")
        r.send(dict(base, ct="zz" * 20))
        self.assertEqual(r.recv_until("error")["code"], "bad_message")
        r.send(dict(base, to="nonexistent", ct="a" * 64))
        self.assertEqual(r.recv_until("error")["code"], "unknown_recipient")


# ===================================================================== contacts / privacy / settings / migration
class ContactTests(Base):
    def test_no_global_directory_users_are_invisible_until_they_accept(self):
        A, B = signup(self.env, "Alice"), signup(self.env, "Bob", "another good password")
        A.wait("contacts")
        self.assertTrue(all(e[1] == {} for e in A.events("contacts")))           # Alice sees nobody
        self.assertNotIn(B.c.handle, str(A.log))                                # Bob's handle never reached Alice
        A.c.add_contact("bob")                                                   # case-insensitive lookup by exact name
        B.wait("contacts", lambda e: A.c.handle in e[2])                         # Bob sees an incoming request
        self.assertNotIn(B.c.handle, str([e for e in A.log if e[0] == "contacts" and e[1]]))   # still no contact entry for Alice
        self.assertEqual(A.wait("contacts", lambda e: B.c.handle in e[3])[1], {})  # Alice only sees a pending outgoing request

    def test_accept_makes_contacts_mutual_and_enables_messaging(self):
        A, B = pair(self.env)
        self.assertEqual(A.c.directory[B.c.handle]["name"], "Bob")
        self.assertEqual(B.c.directory[A.c.handle]["name"], "Alice")
        A.c.send("hello bob", to=B.c.handle)
        self.assertEqual(B.wait("message")[2], "hello bob")

    def test_decline_cancel_and_duplicate_requests(self):
        A, B = signup(self.env, "Alice"), signup(self.env, "Bob", "another good password")
        A.c.add_contact("Bob")
        B.wait("contacts", lambda e: A.c.handle in e[2])
        A.c.add_contact("Bob")                                                   # duplicate request
        self.assertIn("already sent", A.wait("system", lambda e: "already sent" in e[1])[1])
        m = A.mark()
        B.c.decline_contact(A.c.handle)
        A.wait("contacts", lambda e: e[3] == {} and e[1] == {}, since=m)             # Alice's pending request disappeared
        self.assertEqual(B.c.directory, {})
        m = B.mark()
        A.c.add_contact("Bob")
        B.wait("contacts", lambda e: A.c.handle in e[2], since=m)
        m = B.mark()
        A.c.cancel_request(B.c.handle)
        B.wait("contacts", lambda e: e[2] == {}, since=m)                              # ... and Bob's incoming request is withdrawn

    def test_crossing_requests_become_contacts_automatically(self):
        A, B = signup(self.env, "Alice"), signup(self.env, "Bob", "another good password")
        A.c.add_contact("Bob"); B.wait("contacts", lambda e: A.c.handle in e[2])
        B.c.add_contact("Alice")                                                 # Bob asks Alice too -> instantly mutual
        A.wait_dir(lambda d: B.c.handle in d); B.wait_dir(lambda d: A.c.handle in d)

    def test_unknown_user_and_self_request(self):
        A = signup(self.env, "Alice")
        A.c.add_contact("nobody-here")
        A.wait("system", lambda e: "No account" in e[1])
        A.c.add_contact("ALICE")
        A.wait("system", lambda e: "yourself" in e[1])

    def test_non_contacts_cannot_message_each_other(self):
        A, B = signup(self.env, "Alice"), signup(self.env, "Bob", "another good password")
        r = Raw(self.env)
        r.login("Alice", "correct horse battery")
        r.recv_until("contacts")
        r.send({"type": "send", "mid": "a" * 32, "to": B.c.handle, "eph": "a" * 64, "nonce": "a" * 24, "ct": "a" * 64})
        self.assertEqual(r.recv_until("error")["code"], "unknown_recipient")      # indistinguishable from a missing user
        self.assertEqual(self.env.srv.db.conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0], 0)

    def test_remove_contact_stops_delivery_and_discards_queued_ciphertext(self):
        A, B = pair(self.env)
        hb = B.c.handle
        B.c.logout(); B.wait("logged_out")
        A.wait_dir(lambda d: not d[hb]["online"])
        A.c.send("queued for bob", to=hb)
        A.wait("status", lambda e: e[2] == "sent")
        m = A.mark()
        A.c.remove_contact(hb)
        A.wait("contacts", lambda e: hb not in e[1], since=m)
        self.assertEqual(self.env.srv.db.conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0], 0)
        self.assertIsNone(A.c.send("after removal", to=hb))

    def test_presence_is_shown_to_contacts_only(self):
        A, B = pair(self.env)
        C = signup(self.env, "Cleo", "cleo password long")
        C.wait("contacts")
        m = A.mark()
        B.c.close()
        A.wait("contacts", lambda e: not e[1][B.c.handle]["online"], since=m)     # contacts see the status change ...
        time.sleep(0.3)
        self.assertTrue(all(e[1] == {} for e in C.events("contacts")))            # ... a stranger sees nothing at all


class PrivacyTests(Base):
    def test_message_sizes_are_padded_to_buckets_on_the_server(self):
        A, B = pair(self.env)
        hb = B.c.handle
        B.c.logout(); B.wait("logged_out")
        A.wait_dir(lambda d: not d[hb]["online"])
        m = A.mark()
        for text in ("a", "a" * 100, "a" * 200):
            A.c.send(text, to=hb)
        end = time.time() + 8
        while time.time() < end and len([e for e in A.log[m:] if e[0] == "status" and e[2] == "sent"]) < 3:
            time.sleep(0.02)
        lengths = {len(bytes(r["ciphertext"])) for r in self.env.srv.db.conn.execute("SELECT ciphertext FROM messages")}
        self.assertEqual(len(lengths), 1, lengths)                              # 1, 100 and 200 chars look identical to the server
        m = A.mark()
        A.c.send("a" * 2000, to=hb)
        A.wait("status", lambda e: e[2] == "sent", since=m)
        lengths = {len(bytes(r["ciphertext"])) for r in self.env.srv.db.conn.execute("SELECT ciphertext FROM messages")}
        self.assertEqual(len(lengths), 2)                                       # only the bucket is visible

    def test_padding_roundtrip_and_tamper_checks(self):
        for n in (0, 1, 252, 253, 1020, 4000, 16000):
            self.assertEqual(unpad(pad(b"x" * n)), b"x" * n)
        with self.assertRaises(ValueError):
            pad(b"x" * 20000)
        good = bytearray(pad(b"hello"))
        good[100] = 1                                                            # non-zero byte inside the padding area
        with self.assertRaises(ValueError):
            unpad(bytes(good))
        with self.assertRaises(ValueError):
            unpad(b"short")

    def test_server_log_contains_no_identities_or_message_sizes(self):
        logs = []
        self.env.close()
        self.env = Env(log=logs.append)
        A, B = pair(self.env)
        A.c.send("log me not", to=B.c.handle)
        B.wait("message")
        text = "\n".join(map(str, logs))
        for needle in (A.c.handle[:8], B.c.handle[:8], "Alice", "Bob", "log me not", "bytes"):
            self.assertNotIn(needle, text)

    def test_too_long_message_is_refused_locally(self):
        A, B = pair(self.env)
        self.assertIsNone(A.c.send("x" * 9000, to=B.c.handle))
        A.wait("system", lambda e: "too long" in e[1])


class SettingsTests(Base):
    def test_change_password_rekeys_vault_and_old_password_stops_working(self):
        A = signup(self.env, "Alice", "old password 123")
        B = signup(self.env, "Bob", "another good password")
        befriend(A, B)
        B.c.send("history entry", to=A.c.handle)
        A.wait("message")
        A.c.change_password("old password 123", "brand new password 456")
        A.wait("password_changed")
        A.c.logout(); A.wait("logged_out")
        old = login(self.env, "Alice", "old password 123", A.data_dir)
        self.assertEqual(old.wait("auth_error")[1], "invalid_credentials")
        new = login(self.env, "Alice", "brand new password 456", A.data_dir)
        new.wait("auth_ok")
        self.assertEqual([h["text"] for h in new.c.history(B.c.handle)], ["history entry"])   # vault re-keyed, not lost

    def test_change_password_needs_the_current_password(self):
        A = signup(self.env, "Alice", "old password 123")
        A.c.change_password("not my password", "brand new password 456")
        self.assertIn("incorrect", A.wait("system", lambda e: "incorrect" in e[1])[1])
        self.assertEqual(A.events("password_changed"), [])
        A.c.change_password("old password 123", "short")
        A.wait("system", lambda e: "Password must be" in e[1])

    def test_delete_account_removes_everything_and_frees_the_username(self):
        A, B = pair(self.env)
        A.c.send("bye", to=B.c.handle)
        B.wait("message")
        m = B.mark()
        A.c.delete_account("correct horse battery")
        A.wait("account_deleted")
        db = self.env.srv.db
        self.assertEqual(db.conn.execute("SELECT COUNT(*) FROM users WHERE username_key = 'alice'").fetchone()[0], 0)
        self.assertEqual(db.conn.execute("SELECT COUNT(*) FROM contacts").fetchone()[0], 0)          # relationship gone both ways
        self.assertEqual(db.conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0], 0)
        self.assertIsNone(db.user_by_name("Alice"))
        B.wait("contacts", lambda e: A.c.handle not in e[1], since=m)
        again = signup(self.env, "Alice", "a new beginning")                    # the name can be registered again
        self.assertNotEqual(again.c.handle, A.c.handle)

    def test_wrong_password_cannot_delete_account(self):
        A = signup(self.env, "Alice", "old password 123")
        A.c.delete_account("guess")
        A.wait("system", lambda e: "incorrect" in e[1])
        self.assertIsNotNone(self.env.srv.db.user_by_name("alice"))


class MigrationTests(unittest.TestCase):
    """A database created by the previous version (duplicate usernames, queued messages) is upgraded in place."""

    def make_legacy(self, path):
        legacy = sqlite3.connect(path)
        legacy.executescript(db_module.SCHEMA)
        now = int(time.time())
        for i, name in enumerate(("Ali", "ali", "Bob", "ALI")):
            legacy.execute("INSERT INTO users(account_uuid, handle, username, display_seq, password_hash, identity_pub, key_version, created_at)"
                           " VALUES (?,?,?,?,?,?,1,?)", (f"uuid-{i}", f"handle-{i}", name, 1, "$argon2id$legacy", "ab" * 32, now + i))
        legacy.execute("INSERT INTO messages(message_id, client_mid, recipient_account_uuid, sender_account_uuid, eph_pub, nonce, ciphertext,"
                       " created_at, expires_at) VALUES ('m1','c1','uuid-2','uuid-0',x'01',x'02',x'03',?,?)", (now, now + 9999))
        legacy.commit()
        legacy.close()

    def test_legacy_database_is_upgraded_without_losing_accounts_or_messages(self):
        d = tempfile.mkdtemp()
        try:
            path = os.path.join(d, "old.db")
            self.make_legacy(path)
            db = db_module.Database(path)
            names = [r[0] for r in db.conn.execute("SELECT username FROM users ORDER BY created_at")]
            self.assertEqual(names, ["Ali", "ali_2", "Bob", "ALI_3"])           # oldest keeps the name; nobody is deleted
            self.assertEqual(db.conn.execute("PRAGMA user_version").fetchone()[0], db_module.LATEST_VERSION)
            self.assertEqual(db.conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0], 1)
            self.assertEqual(db.conn.execute("SELECT COUNT(*) FROM username_migrations").fetchone()[0], 2)
            self.assertEqual(db.get_user("uuid-0")["handle"], "handle-0")       # UUID / handle unchanged
            self.assertTrue(os.path.exists(path + ".bak-v1"))                   # pre-migration safety copy
            with self.assertRaises(db_module.UsernameTaken):
                db.create_user("BOB", "h", "ab" * 32)
            db.close()
            db2 = db_module.Database(path)                                      # idempotent
            self.assertEqual(db2.conn.execute("SELECT COUNT(*) FROM users").fetchone()[0], 4)
            db2.close()
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def test_fresh_database_gets_the_latest_schema(self):
        d = tempfile.mkdtemp()
        try:
            db = db_module.Database(os.path.join(d, "new.db"))
            self.assertEqual(db.conn.execute("PRAGMA user_version").fetchone()[0], db_module.LATEST_VERSION)
            idx = {r[1] for r in db.conn.execute("PRAGMA index_list(users)")}
            self.assertIn("ux_users_username_key", idx)
            db.close()
        finally:
            shutil.rmtree(d, ignore_errors=True)


# ===================================================================== abuse limits
class AbuseLimitTests(unittest.TestCase):
    def test_registration_is_throttled_per_address(self):
        env = Env(reg_throttle=Throttle(2, 60))
        try:
            signup(env, "One", "password number 1")
            signup(env, "Two", "password number 2")
            t = TC(env).connect()
            t.c.register("Three", "password number 3")
            self.assertEqual(t.wait("auth_error")[1], "rate_limited")
        finally:
            env.close()

    def test_ip_wide_lockout_stops_password_spraying_across_usernames(self):
        env = Env(ip_limiter=FailureLimiter(3, 60, 60))
        try:
            a = signup(env, "Ali", "the right password")
            a.c.logout(); a.wait("logged_out")
            for name in ("u1", "u2", "u3"):                                   # different usernames, same source address
                t = login(env, name, "guess guess guess", a.data_dir)
                self.assertEqual(t.wait("auth_error")[1], "invalid_credentials")
            t = login(env, "Ali", "the right password", a.data_dir)
            self.assertEqual(t.wait("auth_error")[1], "rate_limited")
        finally:
            env.close()

    def test_message_flooding_is_throttled(self):
        env = Env(send_limit=(3, 60))
        try:
            A, B = pair(env)
            for i in range(3):
                self.assertIsNotNone(A.c.send(f"m{i}", to=B.c.handle))
            A.c.send("one too many", to=B.c.handle)
            A.wait("system", lambda e: "too fast" in e[1])
        finally:
            env.close()


# ===================================================================== local vault
class VaultTests(unittest.TestCase):
    def test_vault_is_encrypted_and_password_protected(self):
        d = tempfile.mkdtemp()
        try:
            ident, path = Identity(), os.path.join(d, "x.vault")
            v = Vault.create(path, "vault password", "h1", ident, kdf_n=KDF)
            v.add_history("peer", "in", "peer", "a very private sentence", time.time())
            v.close()
            raw = open(path, "rb").read()
            self.assertNotIn(ident.priv_bytes, raw)
            self.assertNotIn(b"a very private sentence", raw)
            with self.assertRaises(VaultError):
                Vault.open(path, "wrong password")
            v2 = Vault.open(path, "vault password")
            self.assertEqual(v2.identity.pub_bytes, ident.pub_bytes)
            self.assertEqual([h["text"] for h in v2.history("peer")], ["a very private sentence"])
            v2.close()
        finally:
            shutil.rmtree(d, ignore_errors=True)


# ===================================================================== command line / real processes
HERE = os.path.dirname(os.path.abspath(__file__))


def run_py(*args, timeout=30):
    return subprocess.run([sys.executable, *args], cwd=HERE, capture_output=True, text=True, timeout=timeout)


class CommandLineTests(unittest.TestCase):
    def test_server_requires_host_and_port(self):
        r = run_py("server.py")
        self.assertEqual(r.returncode, 2)
        self.assertIn("required: --host, --port", r.stderr)

    def test_invalid_port_and_host_are_reported(self):
        self.assertIn("--port must be between 1 and 65535", run_py("server.py", "--host", "0.0.0.0", "--port", "70000").stderr)
        self.assertIn("invalid int value", run_py("server.py", "--host", "0.0.0.0", "--port", "abc").stderr)
        self.assertIn("not a valid IP address", run_py("server.py", "--host", "not a host!!", "--port", "5000").stderr)

    def test_missing_certificate_gives_clear_message(self):
        r = run_py("server.py", "--host", "127.0.0.1", "--port", "5000", "--cert", "/nonexistent.pem", "--key", "/nonexistent.key")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("python3 certs.py", r.stderr)

    def test_gui_requires_host_and_port_and_has_no_address_option_in_ui(self):
        r = run_py("gui.py")
        self.assertEqual(r.returncode, 2)
        self.assertIn("required: --host, --port", r.stderr)

    def test_real_server_process_with_generated_certificates(self):
        tmp = tempfile.mkdtemp(prefix="sc-cli-")
        try:
            out = os.path.join(tmp, "certs")
            r = run_py("certs.py", "--host", "127.0.0.1", "--out", out)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(oct(os.stat(os.path.join(out, "server.key")).st_mode & 0o777), "0o600")
            self.assertEqual(run_py("certs.py", "--out", out).returncode, 1)            # refuses to overwrite
            s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
            proc = subprocess.Popen([sys.executable, "server.py", "--host", "127.0.0.1", "--port", str(port),
                                     "--cert", os.path.join(out, "server.pem"), "--key", os.path.join(out, "server.key"),
                                     "--db", os.path.join(tmp, "s.db")], cwd=HERE, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, text=True)
            try:
                time.sleep(2.0)
                c = ChatClient(lambda e: None, os.path.join(tmp, "v"), os.path.join(out, "ca.pem"), kdf_n=KDF)
                c.connect("127.0.0.1", port)
                self.assertEqual(c.tls_version, "TLSv1.3")
                events = []
                c.on_event = events.append
                c.register("CliUser", "cli password long")
                end = time.time() + 10
                while time.time() < end and not any(e[0] == "auth_ok" for e in events):
                    time.sleep(0.05)
                self.assertTrue(any(e[0] == "auth_ok" for e in events))
                c.close()
            finally:
                proc.terminate()
                log = proc.communicate(timeout=10)[0]
            self.assertIn("TLS 1.3", log)
            self.assertNotIn("cli password long", log)                                   # passwords are never logged
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
