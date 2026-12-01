# SecureChat database

## Server database (`securechat.db`, SQLite, WAL, `secure_delete`, mode 0600)
Schema version is stored in `PRAGMA user_version` (current: **2**). Parameterised queries only.

| Table | Purpose / key constraints |
|---|---|
| `users` | `account_uuid` PK (UUID4, internal, never sent to clients); `handle` UNIQUE (random routing id shown to contacts only); `username` (display); **`username_key` UNIQUE** (NFKC + case-folded); `password_hash` (Argon2id PHC string); `identity_pub` (public key only) |
| `sessions` | `token_hash` PK (SHA-256 of the token, never the token), `account_uuid` FK, `expires_at`; one active session per account |
| `contacts` | `(owner_uuid, contact_uuid)` PK, FK cascade, `CHECK owner != contact`; stored in both directions |
| `contact_requests` | `(from_uuid, to_uuid)` PK, FK cascade, `CHECK from != to` |
| `messages` | ciphertext only (`eph_pub`, `nonce`, `ciphertext`); UNIQUE `(sender, client_mid, recipient)`; `delivery_status` pending/delivered; ciphertext wiped on acknowledgement; `expires_at` |
| `username_migrations` | audit of usernames renamed during the v1->v2 migration |

Indexes: unique `ux_users_username_key`, `idx_contacts_contact`, `idx_requests_to`, session/message lookup indexes.
Never stored: plaintext messages, passwords, private keys, session tokens.

## Migration v1 -> v2 (automatic, `Database.__init__`)
1. If the database has users, `securechat.db.bak-v1` is copied first (WAL checkpointed).
2. Each step runs in one transaction (all or nothing) and then sets `user_version`.
3. `username_key` is computed for every account. Legacy duplicates are **renamed, never deleted**: the oldest keeps the
   name; later ones get `_2`, `_3`, ... and are recorded in `username_migrations`. UUIDs and handles are unchanged.
4. The unique index, `contacts` and `contact_requests` are created. Messages are untouched.
Users whose name was changed must log in with the new name (listed in `username_migrations`).
Existing accounts start with **no contacts** under the new model and need to add each other.

## Client vault (`~/.securechat/<handle>.vault`)
SQLite file; identity private key and chat texts are AES-256-GCM encrypted under a scrypt-derived key from the account
password. Tables: `meta`, `trusted_keys` (pinned keys, verification state), `seen` (replay protection), `history`,
`outbox`. Changing the password re-encrypts the vault in one transaction.
