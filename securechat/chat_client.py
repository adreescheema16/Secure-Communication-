"""GUI-independent SecureChat client: TLS, accounts, end-to-end encryption, offline delivery.

Events passed to on_event (called from the network thread):
  ("auth_ok", handle, username)             ("auth_error", code, text)
  ("contacts", {handle: {"name","online","trust"}}, {handle: name} incoming, {handle: name} outgoing)
  ("message", sender_handle, text, ts)
  ("status", local_id, "pending"|"sent"|"delivered"|"failed")
  ("trust", handle, status)                 ("system", text)
  ("password_changed",) ("account_deleted",)
  ("resumed",) ("kicked", text) ("session_expired",) ("logged_out",) ("disconnected",)
"""
import json
import secrets
import socket
import ssl
import threading
import time
import uuid

from cryptography.exceptions import InvalidTag

from crypto_utils import Identity, fingerprint, make_aad, open_sealed, pad, seal, unpad
from protocol import recv_msg, send_msg
from vault import Vault, VaultError

MAX_TEXT_BYTES = 8000
MAX_MESSAGE_AGE = 90 * 86400      # authenticated timestamps older than this are rejected
MAX_CLOCK_SKEW = 600


class ChatClient:
    def __init__(self, on_event, data_dir, cafile=None, strict_verify=False, kdf_n=None):
        self.on_event = on_event
        self.data_dir = data_dir
        self.cafile = cafile
        self.strict = strict_verify
        self.kdf_n = kdf_n
        self.sock = None
        self.connected = False
        self.tls_version = None
        self._host = self._port = None
        self._send_lock = threading.Lock()
        self.vault = None
        self.identity = None
        self.handle = self.username = self.token = self.expires_at = None
        self.directory = {}                                  # contacts only: handle -> {name, pub, online}
        self.incoming, self.outgoing = {}, {}
        self._pw_change = None
        self.auto_ack = True
        self.kicked = False
        self._mode = self._pw = self._ident = None
        self._warned = set()
        self._republished = False
        self._last_trust = {}

    # ------------------------------------------------------------------ connection (TLS)
    def _ssl_context(self):
        ctx = ssl.create_default_context(cafile=self.cafile) if self.cafile else ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3          # certificate + hostname verification stay ON
        return ctx

    def connect(self, host, port):
        """Raises ssl.SSLCertVerificationError for an untrusted/wrong certificate, OSError if unreachable."""
        self._drop_socket()
        self._host, self._port = host, port
        raw = socket.create_connection((host, port), timeout=5)
        try:
            sock = self._ssl_context().wrap_socket(raw, server_hostname=host)
        except Exception:
            raw.close()
            raise
        sock.settimeout(None)
        self.sock, self.connected, self.kicked = sock, True, False
        self.tls_version = sock.version()
        threading.Thread(target=self._recv_loop, args=(sock,), daemon=True).start()

    def _drop_socket(self):
        s, self.sock, self.connected = self.sock, None, False
        if s:
            for fn in (lambda: s.shutdown(socket.SHUT_RDWR), s.close):
                try:
                    fn()
                except Exception:
                    pass

    def _send(self, obj):
        s = self.sock
        if s is None:
            return False
        try:
            with self._send_lock:
                send_msg(s, obj)
            return True
        except (OSError, ValueError):
            return False

    # ------------------------------------------------------------------ accounts
    def register(self, username, password):
        self._mode, self._ident, self._pw = "register", Identity(), password
        return self._send({"type": "register", "username": username, "password": password,
                           "identity_pub": self._ident.pub_hex})

    def login(self, username, password):
        self._mode, self._ident, self._pw = "login", None, password
        return self._send({"type": "login", "username": username, "password": password})

    def resume(self):
        self._mode = "resume"
        return self._send({"type": "resume", "token": self.token})

    def reconnect(self):
        self.connect(self._host, self._port)
        self.resume()

    def logout(self):
        return self._send({"type": "logout"})

    def reset(self):
        """Forget the whole session (token, vault, directory) and drop the connection."""
        self._drop_socket()
        self._reset_session()

    def close(self):
        self._drop_socket()
        if self.vault:
            self.vault.close()
            self.vault = None

    def _reset_session(self):
        if self.vault:
            self.vault.close()
        self.vault = self.identity = None
        self.handle = self.username = self.token = self.expires_at = None
        self.directory, self._warned, self._last_trust = {}, set(), {}
        self.incoming, self.outgoing, self._pw_change = {}, {}, None
        self._republished = False

    # ------------------------------------------------------------------ receive loop
    def _recv_loop(self, sock):
        try:
            while True:
                m = recv_msg(sock)
                if sock is not self.sock:
                    return
                try:
                    self._on_frame(m)
                except Exception as e:                        # a bug must not kill the connection silently
                    self.on_event(("system", f"Internal error: {type(e).__name__}: {e}"))
        except (OSError, ValueError, KeyError):
            pass
        if sock is self.sock:
            self.connected = False
            self.on_event(("disconnected",))

    def _on_frame(self, m):
        t = m.get("type")
        if t == "auth_ok":
            self._on_auth_ok(m)
        elif t == "error":
            self._on_error(m)
        elif t == "contacts":
            self._on_contacts(m)
        elif t == "password_changed":
            self._on_password_changed()
        elif t == "account_deleted":
            self._on_account_deleted()
        elif t == "msg":
            self._on_msg(m)
        elif t == "sent":
            self._set_status(m.get("mid"), "sent")
        elif t == "receipt":
            self._set_status(m.get("mid"), "delivered")
        elif t == "kicked":
            self.kicked = True
            self.on_event(("kicked", m.get("text", "Signed in elsewhere.")))
        elif t == "logged_out":
            self._reset_session()
            self.on_event(("logged_out",))

    # ------------------------------------------------------------------ authentication results
    def _on_error(self, m):
        code, text = m.get("code", "error"), m.get("text", "Error")
        if self.handle is None or self._mode in ("login", "register", "resume"):
            mode, self._mode, self._pw = self._mode, None, None
            if mode == "resume" and code == "invalid_session":
                self.on_event(("session_expired",))
            else:
                self.on_event(("auth_error", code, text))
            return
        self._pw_change = None if code in ("invalid_credentials", "weak_password") else self._pw_change
        mid = m.get("mid")
        if mid and self.vault:
            local = self.vault.outbox_set(mid, "failed")
            if local:
                self.on_event(("status", local, self.vault.outbox_status(local)))
        if code != "unknown_message":
            self.on_event(("system", text))

    def _vault_path(self, handle):
        import os
        return os.path.join(self.data_dir, f"{handle}.vault")

    def _on_auth_ok(self, m):
        self.handle, self.username = m["handle"], m["username"]
        if m.get("token"):
            self.token = m["token"]
        self.expires_at = m.get("expires_at")
        if m.get("resumed"):
            self._mode = None
            self.on_event(("resumed",))
            self._resend_outbox()
            return
        path, mode, new_device = self._vault_path(self.handle), self._mode, False
        try:
            if mode == "register":
                self.vault = Vault.create(path, self._pw, self.handle, self._ident, self.kdf_n)
            elif Vault.exists(path):
                self.vault = Vault.open(path, self._pw)
            else:
                self.vault = Vault.create(path, self._pw, self.handle, Identity(), self.kdf_n)
                new_device = True
        except VaultError:
            self._send({"type": "logout"})
            self.handle = self.token = None
            self._mode = self._pw = self._ident = None
            self.on_event(("auth_error", "vault_locked", "Your local key vault could not be unlocked."))
            return
        finally:
            self._pw = self._ident = None
        self.vault.handle = self.handle
        self.identity = self.vault.identity
        self._mode = None
        if m.get("identity_pub") != self.identity.pub_hex:
            self._send({"type": "set_identity", "identity_pub": self.identity.pub_hex})
            self._republished = True
        self.on_event(("auth_ok", self.handle, self.username))
        if new_device:
            self.on_event(("system", "This device had no encryption keys, so new ones were created. "
                                     "Older messages cannot be read here, and your contacts will be asked to re-verify you."))
        self._resend_outbox()

    # ------------------------------------------------------------------ directory + key pinning
    def _check_pin(self, handle, name, pub):
        v = self.vault
        t = v.get_trust(handle)
        if t is None:
            v.pin(handle, pub, name)
            return "unverified"
        if t["public_key"] == pub:
            if t["status"] == "changed":
                v.revert_to_pinned(handle)                      # server went back to the key we pinned
                return v.get_trust(handle)["status"]
            return t["status"]
        if t["status"] != "changed" or t["candidate_key"] != pub:
            v.observe_new_key(handle, pub)                      # key substitution / key change detected
        return "changed"

    def _on_contacts(self, m):
        if not self.vault:
            return
        users = {u["handle"]: {"name": u["name"], "online": u["online"],
                               "pub": bytes.fromhex(u["pub"]) if u.get("pub") else None} for u in m["contacts"]}
        self.directory = users
        self.incoming = {u["handle"]: u["name"] for u in m.get("incoming", [])}
        self.outgoing = {u["handle"]: u["name"] for u in m.get("outgoing", [])}
        view = {}
        for h, u in users.items():
            trust = None
            if u["pub"]:
                trust = self._check_pin(h, u["name"], u["pub"])
                if self._last_trust.get(h) not in (None, trust):
                    self.on_event(("trust", h, trust))
                self._last_trust[h] = trust
            view[h] = {"name": u["name"], "online": u["online"], "trust": trust}
        self.on_event(("contacts", view, dict(self.incoming), dict(self.outgoing)))

    # ------------------------------------------------------------------ contact management
    def add_contact(self, username):
        return self._send({"type": "contact_request", "username": username})

    def accept_contact(self, handle):
        return self._send({"type": "contact_accept", "handle": handle})

    def decline_contact(self, handle):
        return self._send({"type": "contact_decline", "handle": handle})

    def cancel_request(self, handle):
        return self._send({"type": "contact_cancel", "handle": handle})

    def remove_contact(self, handle, delete_history=True):
        if self.vault and delete_history:
            self.vault.delete_conversation(handle)
        return self._send({"type": "contact_remove", "handle": handle})

    # ------------------------------------------------------------------ account settings
    def change_password(self, old, new):
        self._pw_change = (old, new)
        return self._send({"type": "change_password", "old": old, "new": new})

    def _on_password_changed(self):
        pw, self._pw_change = self._pw_change, None
        if pw and self.vault:
            try:
                self.vault.change_password(*pw, kdf_n=self.kdf_n)
            except VaultError:
                self.on_event(("system", "Password changed on the server, but the local vault could not be re-keyed."))
                return
        self.on_event(("password_changed",))

    def delete_account(self, password):
        return self._send({"type": "delete_account", "password": password})

    def _on_account_deleted(self):
        import os
        path = self._vault_path(self.handle) if self.handle else None
        self._reset_session()
        if path and os.path.exists(path):
            for suffix in ("", "-wal", "-shm"):
                try:
                    os.remove(path + suffix)
                except OSError:
                    pass
        self.on_event(("account_deleted",))

    def trust_status(self, handle):
        t = self.vault.get_trust(handle) if self.vault else None
        return t["status"] if t else None

    def fingerprints(self, handle):
        t = self.vault.get_trust(handle)
        return {"mine": fingerprint(self.identity.pub_bytes),
                "theirs": fingerprint(t["public_key"]) if t else None,
                "new": fingerprint(t["candidate_key"]) if t and t["candidate_key"] else None,
                "status": t["status"] if t else None}

    def confirm_contact(self, handle):
        """User compared fingerprints out-of-band: mark VERIFIED (accepting a changed key if one is pending)."""
        self.vault.confirm(handle)
        self._warned = {w for w in self._warned if w[1] != handle}
        self._last_trust[handle] = "verified"
        self.on_event(("trust", handle, "verified"))
        self._send({"type": "resync"})                         # re-deliver messages that were held back

    def _blocked(self, trust):
        return trust is None or trust["status"] == "changed" or (self.strict and trust["status"] != "verified")

    # ------------------------------------------------------------------ incoming messages
    def _warn_once(self, kind, handle, text):
        if (kind, handle) not in self._warned:
            self._warned.add((kind, handle))
            self.on_event(("system", text))

    def _name(self, handle):
        u = self.directory.get(handle)
        return u["name"] if u else "someone"

    def _ack(self, server_id):
        if self.auto_ack:
            self._send({"type": "ack", "id": server_id})

    def _on_msg(self, m):
        if not self.vault:
            return
        sender, mid, sid = m.get("from"), m.get("mid"), m.get("id")
        if sender not in self.directory or not isinstance(mid, str):
            return
        if self.vault.seen(sender, mid):                       # duplicate delivery / replay: acknowledge, show nothing
            self._ack(sid)
            return
        trust = self.vault.get_trust(sender)
        if self._blocked(trust):                               # NOT acknowledged -> stays queued on the server
            why = "their security key changed" if trust and trust["status"] == "changed" else "they are not verified yet"
            self._warn_once("blocked", sender, f"A message from {self._name(sender)} is on hold because {why}. "
                                               f"Verify their fingerprint to receive it.")
            return
        try:
            pt = open_sealed(self.identity, trust["public_key"], bytes.fromhex(m["eph"]), bytes.fromhex(m["nonce"]),
                             bytes.fromhex(m["ct"]), make_aad(sender, self.handle, mid))
            d = json.loads(unpad(pt))
            text, ts = str(d["m"]), float(d["ts"])
        except (InvalidTag, ValueError, KeyError, TypeError):
            self._warn_once("bad", sender, f"A message from {self._name(sender)} could not be verified "
                                           f"(altered or wrong key) and was rejected.")
            return
        now = time.time()
        if not now - MAX_MESSAGE_AGE <= ts <= now + MAX_CLOCK_SKEW:
            self._ack(sid)
            self.on_event(("system", f"A message from {self._name(sender)} with an invalid timestamp was discarded."))
            return
        self.vault.add_history(sender, "in", sender, text, ts)
        self.vault.mark_seen(sender, mid, ts)
        self._ack(sid)                                         # only after it is safely stored locally
        self.on_event(("message", sender, text, ts))

    # ------------------------------------------------------------------ sending
    def send(self, text, to):
        """Encrypts and queues a private message to a contact. Returns (local_id, ts, status) or None."""
        if not self.vault:
            return None
        text = text.strip()
        if not text:
            return None
        if len(text.encode()) > MAX_TEXT_BYTES:
            self.on_event(("system", "Message is too long (limit 8,000 bytes)."))
            return None
        u, t = self.directory.get(to), self.vault.get_trust(to)
        if not u or not u["pub"] or self._blocked(t):
            self.on_event(("system", f"Message not sent: {self._name(to)} must be verified first, or their security key changed."
                           if u else "Message not sent: this person is not in your contacts."))
            return None
        local_id, ts = uuid.uuid4().hex, time.time()
        payload = pad(json.dumps({"v": 2, "m": text, "ts": ts}).encode())        # padded to a size bucket, then encrypted
        self.vault.add_history(to, "out", self.handle, text, ts, local_id)
        mid = secrets.token_hex(16)
        eph, nonce, ct = seal(self.identity, t["public_key"], payload, make_aad(self.handle, to, mid))
        frame = {"type": "send", "mid": mid, "to": to, "eph": eph.hex(), "nonce": nonce.hex(), "ct": ct.hex()}
        self.vault.outbox_add(mid, local_id, to, json.dumps(frame))
        self._send(frame)                                  # if offline it simply stays 'pending'
        return local_id, ts, self.vault.outbox_status(local_id)

    def _resend_outbox(self):
        for env in self.vault.outbox_pending():
            self._send(json.loads(env))

    def _set_status(self, mid, status):
        if not self.vault or not isinstance(mid, str):
            return
        local = self.vault.outbox_set(mid, status)
        if local:
            self.on_event(("status", local, self.vault.outbox_status(local)))

    def history(self, conv):
        return self.vault.history(conv) if self.vault else []
