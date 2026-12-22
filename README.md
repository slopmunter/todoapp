# todothing

A small, self-hosted, multi-user todo app. Todo titles and notes are encrypted
and decrypted only in the browser with a private-vault passphrase. Completion
state and timestamps are encrypted at rest with the login password. Legacy
server-encrypted titles and notes are migrated into the private vault once it
is unlocked.

## Features

- Multiple users, each with an isolated todo list
- End-to-end encrypted todo titles and notes using WebCrypto
  (PBKDF2-SHA-256 + AES-256-GCM)
- Password-derived server-side encryption for metadata with Argon2id and HKDF
- SQLite storage with no plaintext todo content
- Automatic migration of legacy server-encrypted titles and notes
- Server-rendered UI shell, no external assets or CDN dependencies
- Docker image runs as a non-root user; the Compose setup uses a read-only root filesystem
- CSRF protection, HttpOnly/SameSite cookies, CSP and other security headers

## Quick start

```bash
cp .env.example .env
docker compose up -d --build
```

Open <http://localhost:8000>, create an account, then create a private vault and
start adding todos.

For anything beyond localhost, put the app behind an HTTPS reverse proxy and
set `COOKIE_SECURE=1` in `.env` before starting it. Browser cryptography also
requires a secure context: HTTPS or localhost. Plain HTTP on a LAN IP will show
the private vault as unavailable. If the app is exposed to the internet, add
login/registration rate limiting at the proxy.

## Private vault

Todo titles and notes use a separate **private-vault passphrase**. The
passphrase is entered into forms that have no field names and is handled
entirely by JavaScript; it is never sent to the server. The browser derives an
AES-256-GCM key with PBKDF2-SHA-256 (600,000 iterations) and a per-user salt,
then encrypts and decrypts todo content locally.

Why a separate passphrase? The login flow sends the login password to the
server so the server can derive the at-rest metadata key. A content key derived
from a password the server has seen cannot be end-to-end encrypted. The vault
passphrase is a secret the server never receives.

- Use a vault passphrase that is different from your login password. The
  server has already seen the login password; reusing it would undermine the
  end-to-end guarantee.
- The vault key lives in `sessionStorage` for the current tab. "Lock vault"
  removes it; logging out clears it.
- The server stores the vault salt, an encrypted check value, and per-todo
  content ciphertext. It cannot recover titles, notes or the passphrase.
- Adding and editing todos requires an unlocked vault. Toggling completion and
  deleting still work while locked, because they need no content.
- There is no vault-passphrase reset. Forgetting it loses the encrypted content.
- Legacy titles and notes from older versions are migrated after the vault is
  unlocked. Until that migration happens, that old content remains readable by
  the server exactly as it was before.

## Security model

There are two encryption layers:

### Server-side at-rest encryption

- A random 128-bit salt is generated per user.
- Argon2id derives a 32-byte master value from the login password.
- HKDF splits it into a verifier and an AES-256-GCM metadata key.
- Only the verifier, salt and KDF parameters are stored in SQLite.
- The metadata key exists only in the running server's in-memory session store.
  Restarting the container logs everyone out.
- Completion state and timestamps are serialized together, encrypted with a
  fresh random nonce, and bound to the user id and todo id with authenticated
  additional data (AAD).

### End-to-end encrypted content

- Todo titles and notes are serialized together as JSON, encrypted in the
  browser before submission, and decrypted in the browser after retrieval.
- The vault passphrase and vault key never reach the server.
- Each todo uses AES-256-GCM with a fresh 96-bit nonce and AAD binding the
  content to its user and todo id.
- The server cannot read titles or notes, cannot reset the vault passphrase,
  and cannot recover content if the passphrase is lost.
- Like any browser-delivered E2EE, this cannot protect against a malicious
  server shipping modified JavaScript to the browser. Strict CSP, no inline
  scripts and no third-party assets reduce the risk, but they do not remove it.

### What the server can still see

- Usernames, user count and todo count
- Completion state and timestamps (server-side encrypted at rest, but visible
  to the running server)
- Ciphertext sizes and modification times
- Login/session metadata
- Legacy titles and notes until they are migrated into the private vault

### Other limits

- There is no password reset or recovery for the login password or the vault
  passphrase. Back up the database and remember both secrets.
- A compromised host, malicious operator, or code execution on the server can
  access metadata and legacy content. It cannot decrypt title/note ciphertext
  without the vault passphrase.
- Session cookies are bearer tokens. Use HTTPS, keep them out of logs, and log
  out on shared machines.
- XSS in the app, a compromised browser, or a malicious browser extension can
  read decrypted titles and notes while the vault is unlocked.
- Run exactly one app worker (the default). Server-side keys are held in
  process memory and sessions do not survive a restart or scale across
  replicas.

## Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `PORT` | `8000` | Host port published by Docker Compose |
| `COOKIE_SECURE` | `0` | Set to `1` when served over HTTPS |
| `SESSION_HOURS` | `12` | Lifetime of a logged-in session |
| `ANON_SESSION_MINUTES` | `60` | Lifetime of a pre-login CSRF session |
| `ARGON2_TIME_COST` | `3` | Argon2id iterations for new accounts |
| `ARGON2_MEMORY_COST` | `65536` | Argon2id memory in KiB for new accounts |
| `ARGON2_PARALLELISM` | `4` | Argon2id lanes for new accounts |
| `DATABASE_PATH` | `/data/todothing.sqlite3` in Docker | SQLite file location |

Changing Argon2 settings affects only newly created accounts. Existing users
keep the parameters stored with their account.

## Backups

The SQLite database lives in the `todothing-data` Docker volume, with WAL mode
enabled. For a consistent backup, stop the container first:

```bash
docker compose stop
docker run --rm \
  -v todothing-data:/data:ro \
  -v "$PWD":/backup \
  alpine sh -c 'tar czf /backup/todothing-backup.tar.gz -C /data .'
docker compose start
```

Compose may prefix the volume name with the project directory (check
`docker volume ls`). The backup contains encrypted todo content but still
contains usernames and password verifiers, so treat it as sensitive. Titles and
notes remain unrecoverable without the private-vault passphrase.

## Development

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt
flask --app wsgi run --debug
```

Run the test suite:

```bash
pytest -q
```

The pytest suite covers password-derived metadata encryption, browser-content
ciphertext storage, vault configuration, legacy-content migration, cross-user
isolation, CSRF checks, login failures, session invalidation and schema
migration.

An optional browser smoke test exercises the real WebCrypto UI with Chromium
(it is not part of `pytest`, and requires Chromium plus `websocket-client`
from `requirements-dev.txt`):

```bash
python tests/browser_smoke.py
```

## Layout

```
todoapp/
  __init__.py    app factory, config, request security
  crypto.py      Argon2id, HKDF, AES-GCM
  db.py          SQLite schema, migrations and connections
  sessions.py    in-memory server-side sessions
  views.py       routes, todo operations and content migration APIs
  templates/     server-rendered pages
  static/
    notes.js     browser-only private-vault encryption
    app.js       small UI helpers
    style.css
tests/
  test_app.py      server and storage tests
  test_crypto.py   key derivation and AEAD tests
  browser_smoke.py optional Chromium/WebCrypto end-to-end test
Dockerfile
docker-compose.yml
wsgi.py
```
