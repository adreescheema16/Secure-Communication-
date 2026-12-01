# SecureChat

**A desktop messenger with end-to-end encryption, TLS 1.3, unique accounts and offline delivery.**
Network Security semester project (BSCY 5, Riphah International University, Fall 2026).

> **Be clear about what it is.** SecureChat keeps message *contents* private from the network and from the server.
> The server still sees who talks to whom, when, and a rough message-size class. It is a learning project,
> **not** an anonymity tool and **not** independently audited.

![SecureChat screenshots](screenshots/06-conversation.png)
<!-- Run `python3 make_screenshots.py`, then commit the PNGs in ./screenshots so this image appears. -->

## Features

| Area | What it does |
|---|---|
| Accounts | Unique, case-insensitive usernames (`Ali` = `ali` = `ALI`) enforced by a SQLite `UNIQUE` index; permanent server-side UUID4; Argon2id password hashing; expiring sessions, logout, login rate limiting |
| Transport | TLS 1.3 only, certificate and hostname verification, no insecure fallback |
| Encryption | End-to-end: X25519 + HKDF-SHA256 + AES-256-GCM, random 96-bit nonces, AAD binding sender, recipient and message id, replay protection |
| Trust | Fingerprint verification, key pinning, messaging blocked when a contact's key changes |
| Contacts | No user directory: add by exact username, the other person must accept |
| Offline | Encrypted messages are queued on the server (default 14 days) and delivered on reconnect with delivery receipts |
| Privacy | Message-size padding (256 B / 1 KB / 4 KB / 16 KB), opaque routing handles, minimal server log |
| Client | PySide6 interface; encrypted local vault (scrypt + AES-GCM) |

## Quick start

**Linux / Kali / Ubuntu / macOS**
```bash
git clone https://github.com/<your-username>/securechat.git
cd securechat
chmod +x install.sh run.sh
./install.sh --start        # installs everything, creates certificates, starts server + app
```

**Windows:** double-click `install.bat`, then `run.bat`.

`run.sh` options:

| Command | Effect |
|---|---|
| `./run.sh` | server (background) + app window |
| `./run.sh server` | server only |
| `./run.sh client` | app only |
| `./run.sh certs` | recreate TLS certificates |
| `./run.sh stop` | stop the background server |
| `./run.sh test` | run the tests |

Choose the address and port with `HOST=192.168.1.6 PORT=5555 ./run.sh`. The client checks the certificate against
this address, so it must be the address the certificate was made for.

### Using two computers
1. **Server PC:** `HOST=<server-ip> ./run.sh server`
2. **Client PC:** copy only `certs/ca.pem` from the server into this project's `certs/` folder, then
   `HOST=<server-ip> ./run.sh client`.

Never copy `ca.key` or `server.key`, and never commit the `certs/` folder.

### Manual install
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python3 certs.py --host 192.168.1.6
python3 server.py --host 0.0.0.0 --port 5555
python3 gui.py --host 192.168.1.6 --port 5555 --cafile certs/ca.pem
```
On Kali, Qt may need `sudo apt install libxcb-cursor0 libxkbcommon-x11-0`.

## Using the app
1. **Create account** - username 3-32 characters (letters, digits, `_ . -`), password 8-128 characters.
2. **Contacts > Add contact** - enter their exact username; they accept the request.
3. **Chats** - pick a conversation; Enter sends, Shift+Enter adds a line. Status: Queued, Sent, Delivered.
4. **Verify identity** - compare fingerprints over a trusted channel (in person or phone), then confirm.
5. **Settings** - change password, strict verification, notifications, accent colour, sign out, delete account.

Shortcuts: `Ctrl+N` new conversation, `Ctrl+F` search, `Ctrl+1..4` switch sections.

## Architecture

```
gui.py -> gui_app.py -> gui_widgets.py, gui_model.py      PySide6 interface (Qt-free logic in gui_model.py)
             |
        chat_client.py -- vault.py -- crypto_utils.py     networking, E2E crypto, encrypted local store
             |  TLS 1.3, length-prefixed JSON (protocol.py)
        server.py -- db.py -- passwords.py                 accounts, routing, SQLite + migrations, Argon2id
        certs.py, config.py                                certificate authority, command-line options
```
The interface never touches sockets or cryptography. Network events arrive on a background thread and reach widgets
through a Qt signal. Message flow: the sender pads and encrypts locally, the server authenticates the sender, checks
the contact link and stores or relays ciphertext, and the recipient verifies and decrypts locally.

## Security model

**Protected:** message contents (even from the server), passwords (Argon2id), credentials and tokens on the wire (TLS 1.3),
message integrity and ordering (AEAD, replay detection), local history (encrypted vault).

**Visible to the server:** usernames, contact relationships, online status (to contacts only), message timing and size
class, IP addresses.

**Known limitations**
- No key ratcheting: theft of a recipient's long-term key exposes previously captured messages sent to it.
- Trust on first use until fingerprints are verified (`--strict-verify` or the Settings switch enforces it).
- Server database is not encrypted at rest; single server, no redundancy.
- Username lookup reveals whether a name exists (throttled).
- A crash during a password change can desynchronise the vault password from the account password.
- No attachments, group chat or multi-device support.

Details and test evidence: [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md). Database layout and migrations: [`DATABASE.md`](DATABASE.md).

## Server options

| Option | Default | Meaning |
|---|---|---|
| `--host`, `--port` | required | listen address and port |
| `--cert`, `--key` | `certs/server.pem`, `certs/server.key` | TLS certificate and key |
| `--db` | `securechat.db` | SQLite file (migrated automatically) |
| `--retention-days` | 14 (1-60) | how long undelivered messages are kept |
| `--session-hours` | 12 | login session lifetime |

## Testing
```bash
python3 -m unittest -v test_securechat test_gui_model   # backend and Qt-free GUI logic, no display needed
python3 -m unittest -v test_gui                          # PySide6 interface, headless (needs PySide6)
python3 make_screenshots.py                              # writes screenshots to ./screenshots
```
Last recorded results: 73/73 backend tests and 11/11 GUI-logic tests passed. The 15 PySide6 interface tests are written
but had not been run when this was written.

## Upgrading an older database
Start the new server on the old `securechat.db`. It migrates automatically, writes `securechat.db.bak-v1` first, deletes
nothing, and renames legacy duplicate usernames (the oldest keeps the name; later ones become `name_2`, `name_3`, ...).
The old group-chat feature was removed because it required a global user directory.

## Project structure
```
server.py  chat_client.py  crypto_utils.py  vault.py  db.py  passwords.py  protocol.py  certs.py  config.py
gui.py  gui_app.py  gui_widgets.py  gui_model.py  run_demo.py  make_screenshots.py
install.sh  install.bat  run.sh  run.bat  requirements.txt
test_securechat.py  test_gui_model.py  test_gui.py
README.md  SECURITY_AUDIT.md  DATABASE.md
```

## Future work
Double Ratchet for forward secrecy, sealed-sender or anonymous credentials, per-pair routing handles, encrypted database at
rest, certificate revocation, multi-device support, secure attachments, independent security review.


## License
No license has been chosen yet. Until one is added, all rights are reserved by the authors.
