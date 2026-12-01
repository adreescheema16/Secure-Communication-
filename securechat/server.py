"""SecureChat relay server: TLS 1.3, persistent accounts, offline delivery of ENCRYPTED messages.

* Accounts: UNIQUE case-insensitive username + password (Argon2id hash). Each account has a permanent
  UUID4 that never leaves the server; other clients only see an opaque random "handle", and only after
  both sides accepted a contact request (there is no global user directory).
* All client connections use TLS (minimum TLS 1.3). The server terminates TLS but cannot read chat
  messages: it only stores/relays end-to-end ciphertext.
* Sessions: random tokens (only their SHA-256 is stored), expiry, logout, one active session per account.
* Brute-force protection: failed-login lockouts per username and per IP; registration throttling.

Usage:  python3 server.py --host 0.0.0.0 --port 5000
"""
import argparse
import queue
import re
import socket
import ssl
import sys
import threading
import time
from collections import defaultdict, deque

from config import add_server_args, add_server_tls_args, validate_server_args
from db import ContactError, Database, MailboxFull, UsernameTaken, normalize_username, valid_new_username
from passwords import InvalidHashError, PasswordHasher, VerificationError
from protocol import recv_msg, send_msg

MAX_NAME = 32
MIN_PASSWORD, MAX_PASSWORD = 8, 128
MAX_CT_HEX = 40_000                   # ~20 KB ciphertext per message (clients pad to 256 B / 1 / 4 / 16 KB buckets)
HEX64 = re.compile(r"[0-9a-fA-F]{64}")
HEX24 = re.compile(r"[0-9a-fA-F]{24}")
HEX32 = re.compile(r"[0-9a-fA-F]{32}")
HEXANY = re.compile(r"(?:[0-9a-fA-F]{2})+")


def clean_username(raw):
    """Normalised username, or None when it is not acceptable."""
    if not isinstance(raw, str):
        return None
    name = " ".join(raw.split())
    if not 1 <= len(name) <= MAX_NAME or not name.isprintable():
        return None
    return name


USERNAME_RULE = "Username must be 3-32 characters: letters, digits, underscore, dot or hyphen."


class FailureLimiter:
    """Locks a key (username / IP) out after too many failures inside a time window."""

    def __init__(self, max_failures=5, window=300, lockout=300):
        self.max_failures, self.window, self.lockout = max_failures, window, lockout
        self._fails = defaultdict(deque)
        self._locked = {}
        self._lock = threading.Lock()

    def check(self, key):
        """Seconds the key is still locked out (0 = allowed)."""
        with self._lock:
            until = self._locked.get(key, 0)
            now = time.time()
            if until > now:
                return int(until - now) + 1
            self._locked.pop(key, None)
            return 0

    def fail(self, key):
        with self._lock:
            now = time.time()
            q = self._fails[key]
            q.append(now)
            while q and q[0] < now - self.window:
                q.popleft()
            if len(q) >= self.max_failures:
                self._locked[key] = now + self.lockout
                q.clear()

    def success(self, key):
        with self._lock:
            self._fails.pop(key, None)


class Throttle:
    """At most `max_events` per `window` seconds for a key."""

    def __init__(self, max_events, window):
        self.max_events, self.window = max_events, window
        self._ev = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key):
        with self._lock:
            now = time.time()
            q = self._ev[key]
            while q and q[0] < now - self.window:
                q.popleft()
            if len(q) >= self.max_events:
                return False
            q.append(now)
            return True


class Conn:
    """One client connection. All writes go through a queue + writer thread, so a slow client cannot stall others."""

    def __init__(self, sock, addr):
        self.sock, self.addr = sock, addr
        self.q = queue.Queue(maxsize=2000)
        self.account = None          # account UUID - INTERNAL, set only after authentication
        self.handle = None
        self.closed = False
        self.send_throttle = None
        self.lookup_throttle = None
        threading.Thread(target=self._writer, daemon=True).start()

    def send(self, obj):
        if self.closed:
            return False
        try:
            self.q.put_nowait(obj)
            return True
        except queue.Full:
            self.close()
            return False

    def close_after_flush(self):
        try:
            self.q.put_nowait(None)
        except queue.Full:
            self.close()

    def _writer(self):
        try:
            while True:
                obj = self.q.get()
                if obj is None:
                    break
                send_msg(self.sock, obj)
        except (OSError, ValueError):
            pass
        finally:
            self.close()

    def close(self):
        if self.closed:
            return
        self.closed = True
        for fn in (lambda: self.sock.shutdown(socket.SHUT_RDWR), self.sock.close):
            try:
                fn()
            except Exception:
                pass


class ChatServer:
    def __init__(self, host, port, certfile, keyfile, db_path, retention_days=14, session_hours=12,
                 hasher=None, user_limiter=None, ip_limiter=None, reg_throttle=None, send_limit=(500, 10), log=print):
        self.host, self.port = host, port
        self.retention = int(retention_days) * 86400
        self.session_ttl = int(session_hours) * 3600
        self.hasher = hasher or PasswordHasher()            # Argon2id (t=3, m=64 MiB, p=4 by default)
        self._dummy_hash = self.hasher.hash("timing-equaliser-password")
        self.user_limiter = user_limiter or FailureLimiter(5, 300, 300)
        self.ip_limiter = ip_limiter or FailureLimiter(25, 300, 300)
        self.reg_throttle = reg_throttle or Throttle(20, 3600)
        self.lookup_limit = (30, 600)                       # contact requests (username lookups) per connection
        self.send_limit = send_limit
        self.log = log
        self.db = Database(db_path)
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        self.ctx.load_cert_chain(certfile, keyfile)
        self.ctx.num_tickets = 0                              # no post-handshake session tickets
        self.online = {}                                      # account_uuid -> Conn
        self._state = threading.RLock()
        self._reg_lock = threading.Lock()
        self._stop = threading.Event()
        self._srv = None
        self._conns = set()

    # ------------------------------------------------------------ lifecycle
    def start(self):
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((self.host, self.port))
        s.listen(64)
        self._srv = s
        self.port = s.getsockname()[1]
        threading.Thread(target=self._accept_loop, daemon=True).start()
        threading.Thread(target=self._purge_loop, daemon=True).start()
        return self

    def stop(self):
        self._stop.set()
        for fn in (lambda: self._srv.shutdown(socket.SHUT_RDWR), lambda: self._srv.close()):
            try:
                fn()
            except Exception:
                pass
        with self._state:
            conns = list(self._conns)
        for c in conns:
            c.close()
        time.sleep(0.2)
        self.db.close()

    def _accept_loop(self):
        while not self._stop.is_set():
            try:
                raw, addr = self._srv.accept()
            except OSError:
                break
            if self._stop.is_set():                            # a connection that slipped in while stopping
                raw.close()
                break
            threading.Thread(target=self._serve, args=(raw, addr), daemon=True).start()

    def _purge_loop(self):
        while not self._stop.wait(60):
            try:
                self.db.purge_expired()
            except Exception:
                pass

    # ------------------------------------------------------------ connection
    def _serve(self, raw, addr):
        conn = None
        try:
            raw.settimeout(10)
            tls = self.ctx.wrap_socket(raw, server_side=True)    # TLS handshake (TLS 1.3 only)
            tls.settimeout(60)                                   # must authenticate promptly
            conn = Conn(tls, addr)
            with self._state:
                self._conns.add(conn)
            while not conn.closed:
                m = recv_msg(tls)
                if isinstance(m, dict):
                    self._dispatch(conn, m)
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            pass                                                 # includes failed TLS handshakes / plaintext clients
        except Exception as e:                                   # unexpected: drop only this client, keep serving
            if not self._stop.is_set():
                self.log(f"[!] internal error: {type(e).__name__}: {e}")
        finally:
            self._drop(conn, raw)

    def _drop(self, conn, raw):
        if conn is None:
            try:
                raw.close()
            except Exception:
                pass
            return
        changed = False
        with self._state:
            self._conns.discard(conn)
            if conn.account and self.online.get(conn.account) is conn:
                del self.online[conn.account]
                changed = True
        conn.close()
        if changed and not self._stop.is_set():
            self.log("[-] disconnected")
            self._notify_contacts(conn.account)

    def _err(self, conn, code, text, **extra):
        conn.send({"type": "error", "code": code, "text": text, **extra})

    def _dispatch(self, conn, m):
        t = m.get("type")
        if t == "register":
            return self._register(conn, m)
        if t == "login":
            return self._login(conn, m)
        if t == "resume":
            return self._resume(conn, m)
        if conn.account is None:                                  # everything else needs authentication
            return self._err(conn, "not_authenticated", "Please log in first.")
        if t == "send":
            return self._on_send(conn, m)
        if t == "ack":
            return self._on_ack(conn, m)
        if t == "set_identity":
            return self._on_set_identity(conn, m)
        if t == "resync":
            return self._flush(conn)
        if t in ("contact_request", "contact_accept", "contact_decline", "contact_cancel", "contact_remove"):
            return self._on_contact(conn, t, m)
        if t == "change_password":
            return self._on_change_password(conn, m)
        if t == "delete_account":
            return self._on_delete_account(conn, m)
        if t == "logout":
            return self._on_logout(conn)

    # ------------------------------------------------------------ accounts
    def _verify(self, pw_hash, password):
        try:
            return self.hasher.verify(pw_hash, password)
        except (VerificationError, InvalidHashError):
            return False

    def _register(self, conn, m):
        ip = conn.addr[0]
        if not self.reg_throttle.allow(ip):
            return self._err(conn, "rate_limited", "Too many accounts created from this address. Try again later.")
        raw_name = m.get("username")
        password, pub = m.get("password"), m.get("identity_pub")
        if not valid_new_username(raw_name):
            return self._err(conn, "bad_username", USERNAME_RULE)
        if not isinstance(password, str) or not MIN_PASSWORD <= len(password) <= MAX_PASSWORD:
            return self._err(conn, "weak_password", f"Password must be {MIN_PASSWORD}-{MAX_PASSWORD} characters.")
        if not isinstance(pub, str) or not HEX64.fullmatch(pub):
            return self._err(conn, "bad_key", "Invalid public key.")
        wait = self.ip_limiter.check(ip)
        if wait:
            return self._err(conn, "rate_limited", f"Too many attempts. Try again in {wait} seconds.", retry_after=wait)
        try:
            # Uniqueness is decided by the database (UNIQUE index on the case-folded name), so two simultaneous
            # registrations of 'Ali' and 'ali' can never both succeed - no application-level lock is needed.
            user = self.db.create_user(raw_name, self.hasher.hash(password), pub.lower())
        except UsernameTaken:
            return self._err(conn, "username_taken", "That username is already taken. Please choose another one.")
        self.log("[+] account created")
        self._authenticated(conn, user)

    def _login(self, conn, m):
        ip = conn.addr[0]
        raw_name, password = m.get("username"), m.get("password")
        bad = (not isinstance(raw_name, str) or not 1 <= len(raw_name) <= 64
               or not isinstance(password, str) or not 1 <= len(password) <= MAX_PASSWORD)
        if bad:
            return self._err(conn, "invalid_credentials", "Invalid username or password.")
        key = normalize_username(raw_name)
        wait = max(self.ip_limiter.check(ip), self.user_limiter.check(key))
        if wait:
            return self._err(conn, "rate_limited", f"Too many failed attempts. Try again in {wait} seconds.", retry_after=wait)
        user = self.db.user_by_name(raw_name)
        ok = self._verify(user["password_hash"] if user else self._dummy_hash, password)   # same work if the name does not exist
        if not user or not ok:
            self.user_limiter.fail(key)
            self.ip_limiter.fail(ip)
            return self._err(conn, "invalid_credentials", "Invalid username or password.")
        self.user_limiter.success(key)
        self.log("[+] login")
        self._authenticated(conn, user)

    def _resume(self, conn, m):
        ip = conn.addr[0]
        token = m.get("token")
        wait = self.ip_limiter.check(ip)
        if wait:
            return self._err(conn, "rate_limited", f"Too many attempts. Try again in {wait} seconds.", retry_after=wait)
        sess = self.db.get_session(token) if isinstance(token, str) and 20 <= len(token) <= 100 else None
        user = self.db.get_user(sess["account_uuid"]) if sess else None
        if not user:
            self.ip_limiter.fail(ip)
            return self._err(conn, "invalid_session", "Your session has expired. Please log in again.")
        self._authenticated(conn, user, resumed=True, expires=sess["expires_at"])

    def _authenticated(self, conn, user, resumed=False, expires=None):
        account = user["account_uuid"]
        token = None
        if not resumed:
            token, expires = self.db.create_session(account, self.session_ttl)   # invalidates older tokens
        with self._state:
            old = self.online.get(account)
            self.online[account] = conn
        conn.account, conn.handle = account, user["handle"]
        conn.send_throttle = Throttle(*self.send_limit)
        conn.lookup_throttle = Throttle(*self.lookup_limit)
        conn.sock.settimeout(None)
        if old is not None and old is not conn:                     # simultaneous login: newest wins
            old.send({"type": "kicked", "text": "This account was signed in from another place."})
            old.close_after_flush()
        frame = {"type": "auth_ok", "handle": user["handle"], "username": user["username"],
                 "identity_pub": user["identity_pub"],
                 "expires_at": expires, "resumed": resumed}
        if token:
            frame["token"] = token
        conn.send(frame)
        self._push_contacts(account)
        self._notify_contacts(account)
        self._flush(conn)

    def _on_logout(self, conn):
        self.db.delete_sessions(conn.account)
        conn.send({"type": "logged_out"})
        conn.close_after_flush()

    def _on_set_identity(self, conn, m):
        pub = m.get("identity_pub")
        if not isinstance(pub, str) or not HEX64.fullmatch(pub):
            return self._err(conn, "bad_key", "Invalid public key.")
        self.db.set_identity(conn.account, pub.lower())
        self._notify_contacts(conn.account)

    # ------------------------------------------------------------ contacts (no global directory)
    def _contacts_frame(self, account):
        """Only people who accepted each other are visible; everything else about the user base stays hidden."""
        with self._state:
            online = set(self.online)
        inc, out = self.db.requests_for(account)
        return {"type": "contacts",
                "contacts": [{"handle": u["handle"], "name": u["username"], "pub": u["identity_pub"],
                              "online": u["account_uuid"] in online} for u in self.db.contacts_of(account)],
                "incoming": [{"handle": u["handle"], "name": u["username"]} for u in inc],
                "outgoing": [{"handle": u["handle"], "name": u["username"]} for u in out]}

    def _push_contacts(self, account):
        with self._state:
            c = self.online.get(account)
        if c:
            c.send(self._contacts_frame(account))

    def _notify_contacts(self, account):
        """Presence / key changes go only to this account's contacts."""
        for u in self.db.contacts_of(account):
            self._push_contacts(u["account_uuid"])

    def _on_contact(self, conn, t, m):
        me = conn.account
        if t == "contact_request":
            if not conn.lookup_throttle.allow("lookup"):
                return self._err(conn, "rate_limited", "Too many contact requests. Try again later.")
            name = m.get("username")
            target = self.db.user_by_name(name) if isinstance(name, str) and 1 <= len(name) <= 64 else None
            if target is None:
                return self._err(conn, "user_not_found", "No account with that username.")
            try:
                result = self.db.request_contact(me, target["account_uuid"])
            except ContactError as e:
                texts = {"self": "You cannot add yourself.", "already_contact": "Already in your contacts.",
                         "already_requested": "Request already sent - waiting for them to accept."}
                return self._err(conn, "contact_" + e.code, texts.get(e.code, "Request failed."))
            self._push_contacts(me)
            self._push_contacts(target["account_uuid"])
            if result == "accepted":
                self._notify_contacts(me)
            return
        other = self.db.get_user_by_handle(m.get("handle")) if isinstance(m.get("handle"), str) else None
        if other is None:
            return self._err(conn, "user_not_found", "Unknown contact.")
        oid = other["account_uuid"]
        try:
            if t == "contact_accept":
                self.db.accept_contact(me, oid)
            elif t == "contact_decline":
                self.db.decline_contact(me, oid)
            elif t == "contact_cancel":
                self.db.cancel_request(me, oid)
            elif t == "contact_remove":
                self.db.remove_contact(me, oid)
        except ContactError:
            return self._err(conn, "no_request", "There is no such request.")
        self._push_contacts(me)
        self._push_contacts(oid)

    # ------------------------------------------------------------ account settings
    def _on_change_password(self, conn, m):
        old, new = m.get("old"), m.get("new")
        user = self.db.get_user(conn.account)
        key = normalize_username(user["username"])
        wait = self.user_limiter.check(key)
        if wait:
            return self._err(conn, "rate_limited", f"Too many failed attempts. Try again in {wait} seconds.")
        if not isinstance(old, str) or not self._verify(user["password_hash"], old):
            self.user_limiter.fail(key)
            return self._err(conn, "invalid_credentials", "Current password is incorrect.")
        if not isinstance(new, str) or not MIN_PASSWORD <= len(new) <= MAX_PASSWORD:
            return self._err(conn, "weak_password", f"Password must be {MIN_PASSWORD}-{MAX_PASSWORD} characters.")
        self.db.set_password_hash(conn.account, self.hasher.hash(new))
        conn.send({"type": "password_changed"})

    def _on_delete_account(self, conn, m):
        user = self.db.get_user(conn.account)
        key = normalize_username(user["username"])
        if self.user_limiter.check(key) or not isinstance(m.get("password"), str) or not self._verify(user["password_hash"], m["password"]):
            self.user_limiter.fail(key)
            return self._err(conn, "invalid_credentials", "Password is incorrect.")
        account, contacts = conn.account, [u["account_uuid"] for u in self.db.contacts_of(conn.account)]
        self.db.delete_account(account)
        conn.send({"type": "account_deleted"})
        conn.close_after_flush()
        for c in contacts:
            self._push_contacts(c)

    # ------------------------------------------------------------ messages
    @staticmethod
    def _msg_frame(row):
        return {"type": "msg", "id": row["message_id"], "mid": row["client_mid"], "from": row["sender_handle"],
                "eph": bytes(row["eph_pub"]).hex(), "nonce": bytes(row["nonce"]).hex(),
                "ct": bytes(row["ciphertext"]).hex(), "ts": row["created_at"]}

    def _flush(self, conn):
        """Delivers receipts and every still-unacknowledged message to an authenticated connection."""
        for r in self.db.take_receipts(conn.account):
            conn.send({"type": "receipt", "mid": r["client_mid"], "status": "delivered"})
        for row in self.db.pending_for(conn.account):
            conn.send(self._msg_frame(row))

    def _on_send(self, conn, m):
        if not conn.send_throttle.allow("send"):
            return self._err(conn, "rate_limited", "You are sending too fast.")
        to, mid = m.get("to"), m.get("mid")
        eph, nonce, ct = m.get("eph"), m.get("nonce"), m.get("ct")
        ok = (isinstance(to, str) and isinstance(mid, str) and HEX32.fullmatch(mid)
              and isinstance(eph, str) and HEX64.fullmatch(eph)
              and isinstance(nonce, str) and HEX24.fullmatch(nonce)
              and isinstance(ct, str) and 32 <= len(ct) <= MAX_CT_HEX and HEXANY.fullmatch(ct))
        if not ok:
            return self._err(conn, "bad_message", "Message rejected.", mid=mid if isinstance(mid, str) else None)
        recipient = self.db.get_user_by_handle(to)
        if recipient is None or recipient["account_uuid"] == conn.account or not self.db.are_contacts(conn.account, recipient["account_uuid"]):
            return self._err(conn, "unknown_recipient", "Recipient not found.", mid=mid)   # not a contact == does not exist
        try:
            # The sender is ALWAYS the authenticated session's account; any "from" in the frame is ignored.
            message_id, _created = self.db.add_message(conn.account, recipient["account_uuid"], mid.lower(),
                                                       bytes.fromhex(eph), bytes.fromhex(nonce), bytes.fromhex(ct),
                                                       self.retention)
        except MailboxFull:
            return self._err(conn, "mailbox_full", "Recipient's mailbox is full.", mid=mid)
        conn.send({"type": "sent", "mid": mid})
        with self._state:
            target = self.online.get(recipient["account_uuid"])
        if target:
            row = self.db.get_message_row(message_id)
            if row and row["delivery_status"] == "pending":
                target.send(self._msg_frame(row))
        self.log("[msg] relayed" if target else "[msg] queued")      # no identities or sizes in the log (data minimisation)

    def _on_ack(self, conn, m):
        message_id = m.get("id")
        row = self.db.mark_delivered(message_id, conn.account) if isinstance(message_id, str) else None
        if row is None:
            return self._err(conn, "unknown_message", "Nothing to acknowledge.")
        with self._state:
            sender = self.online.get(row["sender_account_uuid"])
        if sender is not None:
            sender.send({"type": "receipt", "mid": row["client_mid"], "status": "delivered"})
            self.db.delete_message(message_id)
        # otherwise the (ciphertext-free) row waits until the sender next logs in, or expires

    # ------------------------------------------------------------ command line
def main():
    ap = argparse.ArgumentParser(description="SecureChat relay server (TLS, persistent accounts, offline delivery).",
                                 epilog="Example: python3 server.py --host 0.0.0.0 --port 5000")
    add_server_args(ap)
    add_server_tls_args(ap)
    a = ap.parse_args()
    validate_server_args(ap, a)
    if not 1 <= a.retention_days <= 60:
        ap.error("--retention-days must be between 1 and 60")
    if not 1 <= a.session_hours <= 24 * 30:
        ap.error("--session-hours must be between 1 and 720")
    for label, p in (("--cert", a.cert), ("--key", a.key)):
        try:
            open(p, "rb").close()
        except OSError:
            sys.exit(f"{label} file '{p}' not found. Create certificates first:  python3 certs.py --host <server-ip>")
    try:
        srv = ChatServer(a.host, a.port, a.cert, a.key, a.db, a.retention_days, a.session_hours).start()
    except ssl.SSLError as e:
        sys.exit(f"Could not load the TLS certificate/key: {e}")
    except OSError as e:
        sys.exit(f"Cannot start the server on {a.host}:{a.port} - {e.strerror}")
    print(f"SecureChat server listening on {a.host}:{srv.port} (TLS 1.3, database: {a.db})  Ctrl+C to stop")
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        print("\nStopping...")
        srv.stop()


if __name__ == "__main__":
    main()
