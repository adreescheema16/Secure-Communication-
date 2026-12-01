# SecureChat

A desktop messenger with persistent accounts, unique usernames, TLS 1.3 transport, end-to-end encryption and
offline delivery. Built for a university Network Security project.

## 1. Features

- **Unique accounts.** Usernames are unique and case-insensitive (`Ali` = `ali` = `ALI`), enforced in the server logic
  *and* by a `UNIQUE` index in SQLite. Each account gets a server-side UUID4 once, kept forever, never sent to clients.
- **Argon2id** password hashing, expiring sessions, logout, login/IP rate limiting.
- **End-to-end encryption:** X25519 + HKDF-SHA256 + AES-256-GCM, random 96-bit nonces, AAD binding sender, recipient and
  message id, replay protection, fingerprint verification and key-change blocking.
- **Invitation-based contacts.** There is no user directory. You add someone by exact username; they must accept before
  either of you can see the other or exchange messages.
- **Offline delivery** of ciphertext with delivery receipts, retention limit, duplicate handling.
- **Metadata minimisation:** message-size padding, no identities or sizes in server logs, presence only to contacts.
- **Original PySide6 interface:** navigation rail, conversation explorer, transcript-style workspace, contact manager,
  settings. No security dashboard; security shows up only where relevant (lock note, verification label, warnings).

## 2. Architecture

```
gui.py -> gui_app.py (Qt screens) -> gui_widgets.py (theme, widgets) + gui_model.py (Qt-free logic)
              |
         chat_client.py  (TLS, accounts, E2E, outbox)  -- vault.py (encrypted local store)  -- crypto_utils.py
              |  TLS 1.3, length-prefixed JSON (protocol.py)
         server.py  -- db.py (SQLite + migrations) -- passwords.py (Argon2id)      certs.py / config.py
```
The GUI never touches sockets or crypto. Network events arrive on a background thread and reach widgets through a Qt
signal, so Qt objects are only used from the GUI thread.

## 3. Install

```
python3 -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```
Linux headless/VM: Qt may need `sudo apt install libxcb-cursor0 libxkbcommon-x11-0`.

## 4. TLS certificates, server, client

```
python3 certs.py --host 127.0.0.1 --host 192.168.1.10          # once, on the server PC; names/IPs clients will use
python3 server.py --host 0.0.0.0 --port 5000                    # database ./securechat.db is created / migrated
python3 gui.py --host 192.168.1.10 --port 5000 --cafile certs/ca.pem
```
Copy only `ca.pem` to clients. Keep `ca.key` and `server.key` private. The address is a command-line option only.
Server options: `--retention-days 1-60` (undelivered messages, default 14), `--session-hours` (default 12), `--db`.
One-computer demo: `python3 run_demo.py` (certificates, server and three windows).

## 5. Using it

1. **Create account:** username (3-32 of letters, digits `_ . -`), password (8-128), confirm. A taken name, in any
   capitalisation, is refused with a clear message. Your keys are created on this device.
2. **Add a contact:** Contacts > Add contact > their exact username. They see a request and accept or decline.
3. **Chat:** Chats > pick a conversation or New. Enter sends, Shift+Enter adds a line. Statuses: Queued, Sent, Delivered.
4. **Verify:** open *Verify identity*, compare fingerprints over a trusted channel, confirm. If a contact's key later
   changes, messaging with them is paused until you review and accept the new fingerprint.
5. **Settings:** change password (re-keys your local vault), strict verification, notifications, accent colour,
   sign out, delete account. Shortcuts: Ctrl+N new conversation, Ctrl+F search, Ctrl+1..4 sections.

## 6. Offline messaging
Messages to offline contacts are stored encrypted on the server (up to the retention period) and delivered when the
contact reconnects; the contact decrypts them locally. The server wipes ciphertext once acknowledged.

## 7. Privacy limitations (read this)
The server can see usernames, the contact graph, when you are online, message timing and size *class*, and IP addresses.
It cannot read messages. TLS protects the connection from outsiders, not from the server operator. SecureChat is not an
anonymity tool. Details: `SECURITY_AUDIT.md`.

## 8. Testing
```
python3 -m unittest -v test_securechat test_gui_model   # backend + Qt-free GUI logic (no display needed)
python3 -m unittest -v test_gui                          # PySide6 interface, headless (skipped without PySide6)
python3 make_screenshots.py                              # writes real screenshots to ./screenshots (needs PySide6)
```

## 9. Upgrading an existing installation
Start the new server on your old database: it migrates automatically (schema v1 -> v2), writes `securechat.db.bak-v1`
first, deletes nothing, and renames legacy duplicate usernames (oldest keeps the name; others become `name_2`, ...),
logging each change in the `username_migrations` table. See `DATABASE.md`. **Behaviour changes:** the old "group chat" is
removed (it required a global user directory) and client vaults of old accounts still open with the same password.

## 10. Future improvements
Sealed-sender / anonymous credentials, per-pair routing handles, forward-secret ratcheting (Double Ratchet), multi-device
key sync, attachments, certificate pinning, encrypted-at-rest server database.
