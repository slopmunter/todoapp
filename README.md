# todothing

A small, self-hosted, multi-user todo app. Every todo entry is encrypted with
AES-256-GCM using a key derived from that user's login password before it is
written to SQLite.

## Features

- Multiple users, each with an isolated todo list
- Password-derived encryption with Argon2id and HKDF
- Authenticated encryption (AES-256-GCM) for every todo entry
- SQLite storage with no plaintext todo content
- Server-rendered UI, no external assets or CDN dependencies
- Docker image runs as a non-root user; the Compose setup uses a read-only root filesystem
- CSRF protection, HttpOnly/SameSite cookies, CSP and other security headers

## Quick start

```bash
cp .env.example .env
docker compose up -d --build
```

Open <http://localhost:8000>, create an account, and start adding todos.

For anything beyond localhost, put the app behind an HTTPS reverse proxy and
set `COOKIE_SECURE=1` in `.env` before starting it. If the app is exposed to
the internet, also add login/registration rate limiting at the proxy.

## Security model

This is encryption at rest on the server, not end-to-end encryption.

- A random 128-bit salt is generated per user.
- Argon2id derives a 32-byte master value from the login password.
- HKDF splits it into a verifier and an AES-256-GCM todo key.
- Only the verifier, salt and KDF parameters are stored in SQLite.
- The todo key exists only in the running server's in-memory session store.
  Restarting the container logs everyone out.
- Todo title, notes, done state and timestamps are serialized together,
  encrypted with a fresh random nonce, and bound to the user id and todo id
  with authenticated additional data (AAD). Ciphertext cannot be moved between
  users or rows.
- The SQLite database stores row ids, user ids, nonces and ciphertext for
  todos. Usernames are stored in plaintext because they are needed for login.
  The number of users, number of todos and ciphertext sizes are also visible
  to someone with the database file.
- There is no password reset or recovery. If you forget your password, your
  todos cannot be recovered. Back up the database and remember the password.
- The server can read todos while it is serving them. A compromised host, a
  malicious operator, or code execution on the server can access decrypted
  data. True zero-knowledge storage would require client-side encryption.
- Session cookies are bearer tokens. Use HTTPS, keep them out of logs, and log
  out on shared machines. A stolen live session cookie grants access until the
  session expires or the container restarts.
- Run exactly one app worker (the default). The Docker image is configured
  this way because encryption keys are held in process memory and sessions do
  not survive a restart or scale across replicas.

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
`docker volume ls`). The backup contains encrypted todo contents but still
contains usernames and password verifiers, so treat it as sensitive.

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

The tests cover password-derived decryption, plaintext absence in SQLite,
cross-user isolation, CSRF checks, login failures, session invalidation and
HTML escaping.

## Layout

```
todoapp/
  __init__.py    app factory, config, request security
  crypto.py      Argon2id, HKDF, AES-GCM
  db.py          SQLite schema and connections
  sessions.py    in-memory server-side sessions
  views.py       routes and todo operations
  templates/     server-rendered pages
  static/        local CSS and JS
tests/           pytest suite
Dockerfile
docker-compose.yml
wsgi.py
```
