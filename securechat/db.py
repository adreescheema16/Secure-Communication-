"""SQLite persistence for the relay server (parameterised queries only).

The server stores: accounts (Argon2id hashes - never passwords), hashed session tokens,
the PUBLIC identity key of each account, and end-to-end ENCRYPTED messages (ciphertext only).
It never stores plaintext messages, plaintext passwords or private keys.

Schema versions are tracked with PRAGMA user_version and upgraded by MIGRATIONS (never by dropping data):
  v1  original schema (usernames not unique)
  v2  case-insensitive UNIQUE usernames (username_key), contacts + contact requests
"""
import re
import shutil
import unicodedata
import hashlib
import os
import secrets
import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    account_uuid  TEXT PRIMARY KEY,                -- permanent UUID4, INTERNAL ONLY (never sent to clients)
    handle        TEXT NOT NULL UNIQUE,            -- opaque random routing handle shown to other clients
    username      TEXT NOT NULL,                   -- display name, NOT unique
    display_seq   INTEGER NOT NULL,                -- "Ali (1)", "Ali (2)" numbering for equal usernames
    password_hash TEXT NOT NULL,                   -- Argon2id encoded hash (salted)
    identity_pub  TEXT,                            -- hex X25519 PUBLIC identity key
    key_version   INTEGER NOT NULL DEFAULT 0,
    created_at    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_users_username ON users(username);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash   TEXT PRIMARY KEY,                 -- SHA-256 of the session token (token itself never stored)
    account_uuid TEXT NOT NULL REFERENCES users(account_uuid) ON DELETE CASCADE,
    created_at   INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_account ON sessions(account_uuid);
CREATE INDEX IF NOT EXISTS idx_sessions_expiry  ON sessions(expires_at);

CREATE TABLE IF NOT EXISTS messages (
    id                     INTEGER PRIMARY KEY AUTOINCREMENT,
    message_id             TEXT NOT NULL UNIQUE,   -- server-generated id (used in acknowledgements)
    client_mid             TEXT NOT NULL,          -- sender-chosen id (dedup + delivery receipts)
    recipient_account_uuid TEXT NOT NULL REFERENCES users(account_uuid) ON DELETE CASCADE,
    sender_account_uuid    TEXT NOT NULL REFERENCES users(account_uuid) ON DELETE CASCADE,
    eph_pub    BLOB NOT NULL,                      -- sender's ephemeral public key for this message
    nonce      BLOB NOT NULL,                      -- AES-GCM nonce
    ciphertext BLOB NOT NULL,                      -- AES-256-GCM ciphertext (text, timestamp, group flag inside)
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    delivery_status TEXT NOT NULL DEFAULT 'pending' CHECK (delivery_status IN ('pending', 'delivered')),
    receipt_sent    INTEGER NOT NULL DEFAULT 0,
    UNIQUE (sender_account_uuid, client_mid, recipient_account_uuid)
);
CREATE INDEX IF NOT EXISTS idx_msg_inbox    ON messages(recipient_account_uuid, delivery_status, id);
CREATE INDEX IF NOT EXISTS idx_msg_receipts ON messages(sender_account_uuid, delivery_status, receipt_sent);
CREATE INDEX IF NOT EXISTS idx_msg_expiry   ON messages(expires_at);
"""

MAX_PENDING_PER_RECIPIENT = 1000
USERNAME_RE = re.compile(r"[A-Za-z0-9_.-]{3,32}")        # strict rule for NEW accounts (no look-alike characters)


def normalize_username(raw):
    """Lookup key: NFKC, whitespace collapsed, case-folded. 'Ali', 'ali' and 'ALI' share one key."""
    return unicodedata.normalize("NFKC", " ".join(str(raw).split())).casefold()


def valid_new_username(raw):
    return isinstance(raw, str) and USERNAME_RE.fullmatch(raw) is not None


class UsernameTaken(Exception):
    pass


class ContactError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _migrate_v2(c):
    """Unique case-insensitive usernames + contact graph. Existing accounts are KEPT.

    Legacy duplicate names ('Ali', 'ali', 'Ali') are resolved deterministically: the oldest account keeps the
    name, newer ones become '<name>_2', '<name>_3', ... and every change is recorded in username_migrations.
    """
    cols = [r[1] for r in c.execute("PRAGMA table_info(users)")]
    if "username_key" not in cols:
        c.execute("ALTER TABLE users ADD COLUMN username_key TEXT")
    c.execute("""CREATE TABLE IF NOT EXISTS username_migrations (
                     account_uuid TEXT PRIMARY KEY, old_name TEXT NOT NULL, new_name TEXT NOT NULL, changed_at INTEGER NOT NULL)""")
    taken = set()
    for row in c.execute("SELECT account_uuid, username FROM users ORDER BY created_at, rowid").fetchall():
        uid, name = row[0], row[1]
        key = normalize_username(name)
        if key in taken:
            n = 2
            while True:
                suffix = f"_{n}"
                cand = name[:32 - len(suffix)] + suffix
                if normalize_username(cand) not in taken:
                    break
                n += 1
            c.execute("INSERT OR REPLACE INTO username_migrations VALUES (?,?,?,?)", (uid, name, cand, int(time.time())))
            name, key = cand, normalize_username(cand)
            c.execute("UPDATE users SET username = ? WHERE account_uuid = ?", (name, uid))
        taken.add(key)
        c.execute("UPDATE users SET username_key = ?, display_seq = 1 WHERE account_uuid = ?", (key, uid))
    c.execute("CREATE UNIQUE INDEX IF NOT EXISTS ux_users_username_key ON users(username_key)")
    c.execute("""CREATE TABLE IF NOT EXISTS contacts (
                     owner_uuid   TEXT NOT NULL REFERENCES users(account_uuid) ON DELETE CASCADE,
                     contact_uuid TEXT NOT NULL REFERENCES users(account_uuid) ON DELETE CASCADE,
                     created_at   INTEGER NOT NULL,
                     PRIMARY KEY (owner_uuid, contact_uuid), CHECK (owner_uuid != contact_uuid))""")
    c.execute("CREATE INDEX IF NOT EXISTS idx_contacts_contact ON contacts(contact_uuid)")
    c.execute("""CREATE TABLE IF NOT EXISTS contact_requests (
                     from_uuid  TEXT NOT NULL REFERENCES users(account_uuid) ON DELETE CASCADE,
                     to_uuid    TEXT NOT NULL REFERENCES users(account_uuid) ON DELETE CASCADE,
                     created_at INTEGER NOT NULL,
                     PRIMARY KEY (from_uuid, to_uuid), CHECK (from_uuid != to_uuid))""")
    c.execute("CREATE INDEX IF NOT EXISTS idx_requests_to ON contact_requests(to_uuid)")


MIGRATIONS = {2: _migrate_v2}
LATEST_VERSION = 2


class MailboxFull(Exception):
    pass


def _h(token):
    return hashlib.sha256(token.encode()).hexdigest()


class Database:
    def __init__(self, path):
        self.path = path
        self._lock = threading.RLock()
        new = not os.path.exists(path)
        self.conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.execute("PRAGMA journal_mode = WAL")
        self.conn.execute("PRAGMA synchronous = FULL")
        self.conn.execute("PRAGMA secure_delete = ON")          # overwrite deleted rows (acked ciphertext, sessions)
        self.conn.executescript(SCHEMA)                         # v1 tables (CREATE IF NOT EXISTS: never touches data)
        self._migrate(path, new)
        if new:
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass

    def _migrate(self, path, new):
        version = self.conn.execute("PRAGMA user_version").fetchone()[0]
        if version >= LATEST_VERSION:
            return
        has_data = bool(self.conn.execute("SELECT 1 FROM users LIMIT 1").fetchone())
        if has_data and not new:                                # safety copy before touching a populated database
            self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            backup = f"{path}.bak-v{max(version, 1)}"
            if not os.path.exists(backup):
                shutil.copy2(path, backup)
                try:
                    os.chmod(backup, 0o600)
                except OSError:
                    pass
        for target in range(max(version, 1) + 1, LATEST_VERSION + 1):   # user_version 0 == the v1 base schema
            with self._tx() as c:                               # each step is atomic: all of it or none of it
                MIGRATIONS[target](c)
                c.execute(f"PRAGMA user_version = {target}")

    @contextmanager
    def _tx(self):
        with self._lock:
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                yield self.conn
            except BaseException:
                self.conn.execute("ROLLBACK")
                raise
            else:
                self.conn.execute("COMMIT")

    def close(self):
        with self._lock:
            try:
                self.conn.close()
            except sqlite3.Error:
                pass

    # ------------------------------------------------------------------ users
    def create_user(self, username, password_hash, identity_pub):
        """Raises UsernameTaken. Uniqueness is enforced by the UNIQUE index, so simultaneous registrations are safe."""
        key = normalize_username(username)
        try:
            with self._tx() as c:
                account_uuid, handle = str(uuid.uuid4()), secrets.token_hex(16)
                c.execute("INSERT INTO users(account_uuid, handle, username, username_key, display_seq, password_hash,"
                          " identity_pub, key_version, created_at) VALUES (?,?,?,?,1,?,?,?,?)",
                          (account_uuid, handle, username, key, password_hash, identity_pub,
                           1 if identity_pub else 0, int(time.time())))
        except sqlite3.IntegrityError as e:
            if "username_key" in str(e):
                raise UsernameTaken(username) from None
            raise
        return self.get_user(account_uuid)

    def user_by_name(self, username):
        with self._lock:
            return self.conn.execute("SELECT * FROM users WHERE username_key = ?",
                                     (normalize_username(username),)).fetchone()

    def set_password_hash(self, account_uuid, password_hash):
        with self._tx() as c:
            c.execute("UPDATE users SET password_hash = ? WHERE account_uuid = ?", (password_hash, account_uuid))

    def delete_account(self, account_uuid):
        with self._tx() as c:                                   # contacts, requests, sessions, messages cascade
            c.execute("DELETE FROM users WHERE account_uuid = ?", (account_uuid,))

    def users_by_username(self, username, limit=50):
        with self._lock:
            return self.conn.execute("SELECT * FROM users WHERE username_key = ? ORDER BY created_at LIMIT ?",
                                     (normalize_username(username), limit)).fetchall()

    def get_user(self, account_uuid):
        with self._lock:
            return self.conn.execute("SELECT * FROM users WHERE account_uuid = ?", (account_uuid,)).fetchone()

    def get_user_by_handle(self, handle):
        with self._lock:
            return self.conn.execute("SELECT * FROM users WHERE handle = ?", (handle,)).fetchone()

    def directory(self):
        with self._lock:
            return self.conn.execute("SELECT account_uuid, handle, username, display_seq, identity_pub"
                                     " FROM users ORDER BY created_at, rowid").fetchall()

    def set_identity(self, account_uuid, identity_pub):
        with self._tx() as c:
            c.execute("UPDATE users SET identity_pub = ?, key_version = key_version + 1 WHERE account_uuid = ?",
                      (identity_pub, account_uuid))

    # --------------------------------------------------------------- sessions
    def create_session(self, account_uuid, ttl_seconds):
        """One active session per account: creating a new one invalidates every older token."""
        token = secrets.token_urlsafe(32)
        now = int(time.time())
        with self._tx() as c:
            c.execute("DELETE FROM sessions WHERE account_uuid = ?", (account_uuid,))
            c.execute("INSERT INTO sessions(token_hash, account_uuid, created_at, expires_at) VALUES (?,?,?,?)",
                      (_h(token), account_uuid, now, now + ttl_seconds))
        return token, now + ttl_seconds

    def get_session(self, token):
        with self._lock:
            return self.conn.execute("SELECT account_uuid, expires_at FROM sessions"
                                     " WHERE token_hash = ? AND expires_at > ?", (_h(token), int(time.time()))).fetchone()

    def delete_sessions(self, account_uuid):
        with self._tx() as c:
            c.execute("DELETE FROM sessions WHERE account_uuid = ?", (account_uuid,))

    # --------------------------------------------------------------- contacts (invitation-based discovery)
    def are_contacts(self, a, b):
        with self._lock:
            return self.conn.execute("SELECT 1 FROM contacts WHERE owner_uuid = ? AND contact_uuid = ?", (a, b)).fetchone() is not None

    def request_contact(self, from_uuid, to_uuid):
        """Returns 'requested' | 'accepted' (the other side had already asked us) | raises ContactError."""
        if from_uuid == to_uuid:
            raise ContactError("self")
        with self._tx() as c:
            if c.execute("SELECT 1 FROM contacts WHERE owner_uuid = ? AND contact_uuid = ?", (from_uuid, to_uuid)).fetchone():
                raise ContactError("already_contact")
            if c.execute("SELECT 1 FROM contact_requests WHERE from_uuid = ? AND to_uuid = ?", (from_uuid, to_uuid)).fetchone():
                raise ContactError("already_requested")
            if c.execute("SELECT 1 FROM contact_requests WHERE from_uuid = ? AND to_uuid = ?", (to_uuid, from_uuid)).fetchone():
                self._link(c, from_uuid, to_uuid)
                return "accepted"
            c.execute("INSERT INTO contact_requests(from_uuid, to_uuid, created_at) VALUES (?,?,?)",
                      (from_uuid, to_uuid, int(time.time())))
        return "requested"

    @staticmethod
    def _link(c, a, b):
        now = int(time.time())
        c.execute("DELETE FROM contact_requests WHERE (from_uuid = ? AND to_uuid = ?) OR (from_uuid = ? AND to_uuid = ?)", (a, b, b, a))
        c.execute("INSERT OR IGNORE INTO contacts VALUES (?,?,?)", (a, b, now))
        c.execute("INSERT OR IGNORE INTO contacts VALUES (?,?,?)", (b, a, now))

    def accept_contact(self, me, requester):
        with self._tx() as c:
            if not c.execute("SELECT 1 FROM contact_requests WHERE from_uuid = ? AND to_uuid = ?", (requester, me)).fetchone():
                raise ContactError("no_request")
            self._link(c, me, requester)

    def decline_contact(self, me, requester):
        with self._tx() as c:
            c.execute("DELETE FROM contact_requests WHERE from_uuid = ? AND to_uuid = ?", (requester, me))

    def cancel_request(self, me, other):
        with self._tx() as c:
            c.execute("DELETE FROM contact_requests WHERE from_uuid = ? AND to_uuid = ?", (me, other))

    def remove_contact(self, a, b):
        """Removes the relationship in both directions and discards undelivered ciphertext between the two."""
        with self._tx() as c:
            c.execute("DELETE FROM contacts WHERE (owner_uuid = ? AND contact_uuid = ?) OR (owner_uuid = ? AND contact_uuid = ?)", (a, b, b, a))
            c.execute("DELETE FROM contact_requests WHERE (from_uuid = ? AND to_uuid = ?) OR (from_uuid = ? AND to_uuid = ?)", (a, b, b, a))
            c.execute("DELETE FROM messages WHERE delivery_status = 'pending' AND"
                      " ((sender_account_uuid = ? AND recipient_account_uuid = ?) OR (sender_account_uuid = ? AND recipient_account_uuid = ?))", (a, b, b, a))

    def contacts_of(self, account_uuid):
        with self._lock:
            return self.conn.execute(
                "SELECT u.account_uuid, u.handle, u.username, u.identity_pub FROM contacts k JOIN users u ON u.account_uuid = k.contact_uuid"
                " WHERE k.owner_uuid = ? ORDER BY u.username_key", (account_uuid,)).fetchall()

    def requests_for(self, account_uuid):
        """(incoming, outgoing) pending requests as lists of user rows."""
        with self._lock:
            inc = self.conn.execute("SELECT u.account_uuid, u.handle, u.username FROM contact_requests r JOIN users u ON u.account_uuid = r.from_uuid"
                                    " WHERE r.to_uuid = ? ORDER BY r.created_at", (account_uuid,)).fetchall()
            out = self.conn.execute("SELECT u.account_uuid, u.handle, u.username FROM contact_requests r JOIN users u ON u.account_uuid = r.to_uuid"
                                    " WHERE r.from_uuid = ? ORDER BY r.created_at", (account_uuid,)).fetchall()
        return inc, out

    # --------------------------------------------------------------- messages
    def add_message(self, sender_uuid, recipient_uuid, client_mid, eph_pub, nonce, ciphertext, retention_seconds):
        """Stores one encrypted envelope. Returns (message_id, created_flag); duplicate sends are ignored."""
        now = int(time.time())
        with self._tx() as c:
            dup = c.execute("SELECT message_id FROM messages WHERE sender_account_uuid = ? AND client_mid = ?"
                            " AND recipient_account_uuid = ?", (sender_uuid, client_mid, recipient_uuid)).fetchone()
            if dup:
                return dup["message_id"], False
            pending = c.execute("SELECT COUNT(*) FROM messages WHERE recipient_account_uuid = ?"
                                " AND delivery_status = 'pending'", (recipient_uuid,)).fetchone()[0]
            if pending >= MAX_PENDING_PER_RECIPIENT:
                raise MailboxFull()
            message_id = str(uuid.uuid4())
            c.execute("INSERT INTO messages(message_id, client_mid, recipient_account_uuid, sender_account_uuid,"
                      " eph_pub, nonce, ciphertext, created_at, expires_at) VALUES (?,?,?,?,?,?,?,?,?)",
                      (message_id, client_mid, recipient_uuid, sender_uuid, eph_pub, nonce, ciphertext,
                       now, now + retention_seconds))
        return message_id, True

    def pending_for(self, recipient_uuid):
        with self._lock:
            return self.conn.execute(
                "SELECT m.*, u.handle AS sender_handle FROM messages m JOIN users u ON u.account_uuid = m.sender_account_uuid"
                " WHERE m.recipient_account_uuid = ? AND m.delivery_status = 'pending' AND m.expires_at > ?"
                " ORDER BY m.id", (recipient_uuid, int(time.time()))).fetchall()

    def get_message_row(self, message_id):
        with self._lock:
            return self.conn.execute(
                "SELECT m.*, u.handle AS sender_handle FROM messages m JOIN users u ON u.account_uuid = m.sender_account_uuid"
                " WHERE m.message_id = ?", (message_id,)).fetchone()

    def mark_delivered(self, message_id, recipient_uuid):
        """Only the addressed recipient can acknowledge. Wipes the ciphertext once delivered."""
        with self._tx() as c:
            row = c.execute("SELECT client_mid, sender_account_uuid FROM messages WHERE message_id = ?"
                            " AND recipient_account_uuid = ? AND delivery_status = 'pending'",
                            (message_id, recipient_uuid)).fetchone()
            if not row:
                return None
            c.execute("UPDATE messages SET delivery_status = 'delivered', ciphertext = x'', nonce = x'', eph_pub = x''"
                      " WHERE message_id = ?", (message_id,))
        return row

    def delete_message(self, message_id):
        with self._tx() as c:
            c.execute("DELETE FROM messages WHERE message_id = ?", (message_id,))

    def take_receipts(self, sender_uuid):
        """Delivery receipts the sender has not seen yet (rows are removed once handed over)."""
        with self._tx() as c:
            rows = c.execute("SELECT message_id, client_mid FROM messages WHERE sender_account_uuid = ?"
                             " AND delivery_status = 'delivered' AND receipt_sent = 0 ORDER BY id",
                             (sender_uuid,)).fetchall()
            for r in rows:
                c.execute("DELETE FROM messages WHERE message_id = ?", (r["message_id"],))
        return rows

    def purge_expired(self):
        now = int(time.time())
        with self._tx() as c:
            a = c.execute("DELETE FROM messages WHERE expires_at < ?", (now,)).rowcount
            b = c.execute("DELETE FROM sessions WHERE expires_at < ?", (now,)).rowcount
        return a, b
