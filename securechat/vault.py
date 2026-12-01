"""Client-side encrypted local vault (SQLite): identity key, trusted contact keys, replay-protection
records, chat history and the outgoing queue.

* The identity PRIVATE key and chat texts are encrypted with AES-256-GCM under a key derived from the
  user's password with scrypt. The server never sees the vault.
* One vault file per account, named after the account's opaque handle.
"""
import hashlib
import hmac
import os
import sqlite3
import threading
import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from crypto_utils import Identity, fingerprint

KDF_N = 2 ** 15            # scrypt cost (tests lower it through the kdf_n argument)
SEEN_RETENTION = 90 * 86400

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS trusted_keys (
    handle        TEXT PRIMARY KEY,
    public_key    BLOB NOT NULL,                 -- the key we trust for this contact
    candidate_key BLOB,                          -- a DIFFERENT key the server presented (pending user decision)
    fingerprint   TEXT NOT NULL,
    status        TEXT NOT NULL CHECK (status IN ('unverified', 'verified', 'changed')),
    prev_status   TEXT,
    name          TEXT,
    first_seen    REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS seen (                -- replay protection that survives restarts / reconnects
    sender TEXT NOT NULL, mid TEXT NOT NULL, ts REAL NOT NULL, PRIMARY KEY (sender, mid)
);
CREATE TABLE IF NOT EXISTS history (
    id INTEGER PRIMARY KEY AUTOINCREMENT, conv TEXT NOT NULL, direction TEXT NOT NULL,
    sender TEXT NOT NULL, body BLOB NOT NULL, ts REAL NOT NULL, local_id TEXT
);
CREATE INDEX IF NOT EXISTS idx_history_conv ON history(conv, id);
CREATE TABLE IF NOT EXISTS outbox (              -- one row per encrypted envelope we sent
    mid TEXT PRIMARY KEY, local_id TEXT NOT NULL, recipient TEXT NOT NULL, envelope TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'sent', 'delivered', 'failed'))
);
CREATE INDEX IF NOT EXISTS idx_outbox_local ON outbox(local_id);
"""


class VaultError(Exception):
    pass


def _kdf(password, salt, n):
    return hashlib.scrypt(password.encode(), salt=salt, n=n, r=8, p=1, dklen=32, maxmem=256 * 1024 * 1024)


class Vault:
    def __init__(self, conn, key, identity, handle):
        self.conn, self._key, self.identity, self.handle = conn, key, identity, handle
        self._lock = threading.RLock()

    @staticmethod
    def exists(path):
        return os.path.exists(path)

    @classmethod
    def create(cls, path, password, handle, identity, kdf_n=None):
        n = kdf_n or KDF_N
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        conn.executescript(SCHEMA)
        salt = os.urandom(16)
        key = _kdf(password, salt, n)
        v = cls(conn, key, identity, handle)
        with v._lock:
            conn.execute("INSERT OR REPLACE INTO meta VALUES ('salt', ?)", (salt,))
            conn.execute("INSERT OR REPLACE INTO meta VALUES ('kdf_n', ?)", (str(n).encode(),))
            conn.execute("INSERT OR REPLACE INTO meta VALUES ('identity', ?)", (v._enc(identity.priv_bytes, b"identity"),))
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return v

    @classmethod
    def open(cls, path, password):
        conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        try:
            meta = dict(conn.execute("SELECT k, v FROM meta").fetchall())
            key = _kdf(password, bytes(meta["salt"]), int(bytes(meta["kdf_n"])))
            blob = bytes(meta["identity"])
            priv = AESGCM(key).decrypt(blob[:12], blob[12:], b"identity")
        except (InvalidTag, KeyError, sqlite3.Error, ValueError):
            conn.close()
            raise VaultError("The local key vault could not be unlocked.")
        conn.executescript(SCHEMA)
        v = cls(conn, key, Identity.from_private_bytes(priv), None)
        v.prune()
        return v

    def close(self):
        with self._lock:
            try:
                self.conn.close()
            except sqlite3.Error:
                pass

    def change_password(self, old, new, kdf_n=None):
        """Re-keys the vault: new salt, new key; identity key and every history entry are re-encrypted atomically."""
        with self._lock:
            meta = dict(self.conn.execute("SELECT k, v FROM meta").fetchall())
            n_old = int(bytes(meta["kdf_n"]))
            if not hmac.compare_digest(_kdf(old, bytes(meta["salt"]), n_old), self._key):
                raise VaultError("Current password is incorrect.")
            n = kdf_n or max(n_old, KDF_N if n_old >= KDF_N else n_old)
            salt = os.urandom(16)
            new_key = _kdf(new, salt, n)
            old_key, rows = self._key, self.conn.execute("SELECT id, conv, body FROM history").fetchall()
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                for hid, conv, body in rows:
                    blob = bytes(body)
                    pt = AESGCM(old_key).decrypt(blob[:12], blob[12:], conv.encode())
                    nonce = os.urandom(12)
                    self.conn.execute("UPDATE history SET body = ? WHERE id = ?",
                                      (nonce + AESGCM(new_key).encrypt(nonce, pt, conv.encode()), hid))
                nonce = os.urandom(12)
                self.conn.execute("INSERT OR REPLACE INTO meta VALUES ('identity', ?)",
                                  (nonce + AESGCM(new_key).encrypt(nonce, self.identity.priv_bytes, b"identity"),))
                self.conn.execute("INSERT OR REPLACE INTO meta VALUES ('salt', ?)", (salt,))
                self.conn.execute("INSERT OR REPLACE INTO meta VALUES ('kdf_n', ?)", (str(n).encode(),))
                self.conn.execute("COMMIT")
            except BaseException:
                self.conn.execute("ROLLBACK")
                raise
            self._key = new_key

    def delete_conversation(self, conv):
        with self._lock:
            self.conn.execute("DELETE FROM history WHERE conv = ?", (conv,))

    def last_activity(self, conv):
        """Timestamp of the newest history entry (used to order the conversation list)."""
        with self._lock:
            r = self.conn.execute("SELECT MAX(ts) FROM history WHERE conv = ?", (conv,)).fetchone()
        return r[0] or 0

    # -------------------------------------------------------------- crypto helpers
    def _enc(self, data, aad):
        nonce = os.urandom(12)
        return nonce + AESGCM(self._key).encrypt(nonce, data, aad)

    def _dec(self, blob, aad):
        blob = bytes(blob)
        return AESGCM(self._key).decrypt(blob[:12], blob[12:], aad)

    # -------------------------------------------------------------- trusted keys
    def get_trust(self, handle):
        with self._lock:
            r = self.conn.execute("SELECT handle, public_key, candidate_key, fingerprint, status, prev_status, name"
                                  " FROM trusted_keys WHERE handle = ?", (handle,)).fetchone()
        if not r:
            return None
        return {"handle": r[0], "public_key": bytes(r[1]), "candidate_key": bytes(r[2]) if r[2] else None,
                "fingerprint": r[3], "status": r[4], "prev_status": r[5], "name": r[6]}

    def pin(self, handle, pub, name):
        with self._lock:
            self.conn.execute("INSERT OR IGNORE INTO trusted_keys(handle, public_key, fingerprint, status, name, first_seen)"
                              " VALUES (?,?,?,'unverified',?,?)", (handle, pub, fingerprint(pub), name, time.time()))

    def observe_new_key(self, handle, new_pub):
        with self._lock:
            self.conn.execute("UPDATE trusted_keys SET candidate_key = ?, prev_status = CASE WHEN status = 'changed'"
                              " THEN prev_status ELSE status END, status = 'changed' WHERE handle = ?", (new_pub, handle))

    def revert_to_pinned(self, handle):
        with self._lock:
            self.conn.execute("UPDATE trusted_keys SET candidate_key = NULL, status = COALESCE(prev_status, 'unverified'),"
                              " prev_status = NULL WHERE handle = ? AND status = 'changed'", (handle,))

    def confirm(self, handle):
        """The user compared fingerprints: trust the current (or newly presented) key as VERIFIED."""
        with self._lock:
            t = self.get_trust(handle)
            if not t:
                return
            pub = t["candidate_key"] or t["public_key"]
            self.conn.execute("UPDATE trusted_keys SET public_key = ?, fingerprint = ?, candidate_key = NULL,"
                              " status = 'verified', prev_status = NULL WHERE handle = ?", (pub, fingerprint(pub), handle))

    # -------------------------------------------------------------- replay protection
    def seen(self, sender, mid):
        with self._lock:
            return self.conn.execute("SELECT 1 FROM seen WHERE sender = ? AND mid = ?", (sender, mid)).fetchone() is not None

    def mark_seen(self, sender, mid, ts):
        with self._lock:
            self.conn.execute("INSERT OR IGNORE INTO seen(sender, mid, ts) VALUES (?,?,?)", (sender, mid, ts))

    def prune(self):
        with self._lock:
            self.conn.execute("DELETE FROM seen WHERE ts < ?", (time.time() - SEEN_RETENTION,))

    # -------------------------------------------------------------- history
    def add_history(self, conv, direction, sender, text, ts, local_id=None):
        with self._lock:
            self.conn.execute("INSERT INTO history(conv, direction, sender, body, ts, local_id) VALUES (?,?,?,?,?,?)",
                              (conv, direction, sender, self._enc(text.encode(), conv.encode()), ts, local_id))

    def history(self, conv, limit=500):
        with self._lock:
            rows = self.conn.execute("SELECT direction, sender, body, ts, local_id FROM history WHERE conv = ?"
                                     " ORDER BY id DESC LIMIT ?", (conv, limit)).fetchall()
        out = []
        for d, sender, body, ts, local_id in reversed(rows):
            try:
                text = self._dec(body, conv.encode()).decode()
            except InvalidTag:
                continue
            out.append({"kind": "out" if d == "out" else "in", "who": sender, "text": text, "ts": ts,
                        "local_id": local_id, "status": self.outbox_status(local_id) if d == "out" else None})
        return out

    # -------------------------------------------------------------- outbox
    def outbox_add(self, mid, local_id, recipient, envelope):
        with self._lock:
            self.conn.execute("INSERT OR REPLACE INTO outbox(mid, local_id, recipient, envelope, status)"
                              " VALUES (?,?,?,?, 'pending')", (mid, local_id, recipient, envelope))

    def outbox_set(self, mid, status):
        """Never downgrades 'delivered'. Returns the local message id (or None)."""
        with self._lock:
            r = self.conn.execute("SELECT local_id FROM outbox WHERE mid = ?", (mid,)).fetchone()
            if not r:
                return None
            self.conn.execute("UPDATE outbox SET status = ? WHERE mid = ? AND status != 'delivered'", (status, mid))
            return r[0]

    def outbox_pending(self):
        with self._lock:
            return [r[0] for r in self.conn.execute("SELECT envelope FROM outbox WHERE status = 'pending' ORDER BY rowid")]

    def outbox_status(self, local_id):
        with self._lock:
            st = [r[0] for r in self.conn.execute("SELECT status FROM outbox WHERE local_id = ?", (local_id,))]
        if not st:
            return "sent"
        if "pending" in st:
            return "pending"
        live = [s for s in st if s != "failed"]
        if not live:
            return "failed"
        return "delivered" if all(s == "delivered" for s in live) else "sent"
