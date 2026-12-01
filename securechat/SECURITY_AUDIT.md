# SecureChat - security audit and test report

Scope: this version (accounts v2, contact model, size padding, PySide6 GUI). Results below are from actual runs
in the development sandbox (Python 3.12.3, OpenSSL 3.0.13, cryptography 50.0.2).

## 1. Test results (actual)
| Suite | Result |
|---|---|
| `test_securechat` (accounts, concurrency, TLS, E2E, offline, sessions, contacts, privacy, settings, migration, CLI) | **73 run, 73 passed** (3 consecutive full runs, no flakiness observed) |
| `test_gui_model` (Qt-free GUI logic) | **11 run, 11 passed** |
| `test_gui` (PySide6 interface) | **15 written, NOT EXECUTED**: the sandbox has no PySide6 and no network. They skip without it. Run them on your machine. |

Not verified here: the PySide6 code has been compiled, and checked for undefined names and missing imports (AST
check), but never run. No screenshots exist yet; `make_screenshots.py` produces them. Expect some first-run visual or
API fixes. Argon2id was exercised through the `cryptography` backend (argon2-cffi unavailable offline); both emit the
same PHC format.

## 2. Requirement -> evidence
| Requirement | Status | Evidence |
|---|---|---|
| Unique, case-insensitive usernames | Done | `test_duplicate_username_is_rejected`, `test_username_uniqueness_is_case_insensitive`, `test_database_itself_enforces_uniqueness` (raw INSERT rejected by the UNIQUE index) |
| Safe concurrent registration | Done | `test_concurrent_registration...`: 12 simultaneous attempts across 4 capitalisations -> exactly 1 success, 11 `username_taken` |
| Persistent UUID4, never exposed | Done | `test_uuid_stays_the_same...`, `test_account_uuid_never_sent_to_clients` |
| Argon2id, sessions, expiry, logout, rate limits | Done | `PasswordTests`, `SessionTests`, `AbuseLimitTests` |
| E2E (X25519/HKDF/AES-GCM), AAD, replay, tamper, key change | Preserved | `E2ETests` (tamper, replay across restarts, forged sender, key substitution, explicit re-verification) |
| TLS 1.3, cert + hostname validation, no downgrade | Preserved | `TLSTests` (TLS 1.2 refused, untrusted CA and wrong hostname rejected, plaintext gets nothing, credentials absent from wire capture) |
| Offline delivery | Preserved | `OfflineTests` (survives server restart, ciphertext only, wiped after ack, duplicate delivery, expiry purge) |
| No directory; invitation-based discovery | New | `test_no_global_directory...`, `test_non_contacts_cannot_message_each_other`, `test_presence_is_shown_to_contacts_only` |
| Size padding | New | `test_message_sizes_are_padded...`: 1, 100 and 200-char messages are identical length on the server |
| Minimal logging | New | `test_server_log_contains_no_identities_or_message_sizes` |
| Safe migration, no data loss | New | `MigrationTests`: legacy DB with duplicate names and a queued message: all accounts and messages kept, backup written, idempotent |
| Settings actually work | New | password change re-keys vault (`SettingsTests`), account deletion, wrong-password refusals |

## 3. Defects found while building this version
1. Migration crashed on legacy databases (`user_version` 0 has no step 1). Found by testing against a database created by the
   original code; fixed and covered by `MigrationTests`.
2. Several of my first tests passed or failed for the wrong reason by matching stale events; the harness now waits only
   for events after a mark.

## 4. What the server still sees (and what it doesn't)
Sees: usernames, contact relationships, online status (to contacts), timing, padded size class (256 B / 1 / 4 / 16 KB),
IP addresses and connection times, who sends to whom. Cannot see: message text. TLS hides traffic from third parties,
**not** from the server. Opaque `handle`s are per-account (not per-pair), so a contact can correlate you across
conversations they share; UUIDs are internal only. This is **not anonymous communication**.

## 5. Known limitations and risks
- Keys are static identity keys with a fresh ephemeral per message: sender-key compromise exposes past messages from that
  sender's key (no ratchet). Padding hides length within buckets only.
- First contact trust is trust-on-first-use until fingerprints are verified (use strict mode to require it).
- Username lookup lets any account test whether a name exists (also true of registration); it is throttled (30/10 min/connection).
- Password change: local vault is re-keyed only after the server confirms; a crash in that window can desynchronise the
  vault password from the account password. Delete-account erases the vault file but cannot guarantee secure deletion on SSDs.
- Legacy accounts renamed by the migration must be told their new names; clients' old vaults still open.
- Group chat was removed. No attachments. Single active session per account.
- Server database is not encrypted at rest; protect it with OS permissions / disk encryption.
- Not independently audited.
