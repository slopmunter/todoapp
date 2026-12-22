"""SQLite access and schema."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from flask import current_app, g

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    username        TEXT NOT NULL COLLATE NOCASE UNIQUE,
    salt            BLOB NOT NULL,
    verifier        BLOB NOT NULL,
    kdf_version     INTEGER NOT NULL,
    kdf_time_cost   INTEGER NOT NULL,
    kdf_memory_cost INTEGER NOT NULL,
    kdf_parallelism INTEGER NOT NULL,
    created_at      TEXT NOT NULL,
    notes_salt            BLOB,
    notes_check_nonce     BLOB,
    notes_check_ciphertext BLOB,
    totp_secret_nonce      BLOB,
    totp_secret_ciphertext BLOB,
    totp_enabled_at        TEXT,
    totp_last_counter      INTEGER
);

CREATE TABLE IF NOT EXISTS todos (
    id          TEXT PRIMARY KEY,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    nonce       BLOB NOT NULL,
    ciphertext  BLOB NOT NULL,
    content_nonce      BLOB,
    content_ciphertext BLOB,
    notes_nonce        BLOB,
    notes_ciphertext   BLOB
);

CREATE INDEX IF NOT EXISTS idx_todos_user_id ON todos(user_id);

CREATE TABLE IF NOT EXISTS recovery_codes (
    user_id   INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash BLOB NOT NULL,
    used_at   TEXT,
    PRIMARY KEY (user_id, code_hash)
);

CREATE TABLE IF NOT EXISTS passkeys (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential_id BLOB NOT NULL UNIQUE,
    public_key    BLOB NOT NULL,
    sign_count    INTEGER NOT NULL DEFAULT 0,
    transports    TEXT,
    name          TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    last_used_at  TEXT
);

CREATE INDEX IF NOT EXISTS idx_passkeys_user_id ON passkeys(user_id);
"""


def connect(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 5000")
    conn.execute("PRAGMA synchronous = NORMAL")
    return conn


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = connect(current_app.config["DATABASE"])
    return g.db


def close_db(_exception: BaseException | None = None) -> None:
    db = g.pop("db", None)
    if db is not None:
        db.close()


def _ensure_columns(conn: sqlite3.Connection) -> None:
    """Add columns introduced after the first schema version."""
    additions = {
        "users": {
            "notes_salt": "BLOB",
            "notes_check_nonce": "BLOB",
            "notes_check_ciphertext": "BLOB",
            "totp_secret_nonce": "BLOB",
            "totp_secret_ciphertext": "BLOB",
            "totp_enabled_at": "TEXT",
            "totp_last_counter": "INTEGER",
        },
        "todos": {
            "content_nonce": "BLOB",
            "content_ciphertext": "BLOB",
            "notes_nonce": "BLOB",
            "notes_ciphertext": "BLOB",
        },
    }
    for table, columns in additions.items():
        existing = {
            row["name"] for row in conn.execute(f"PRAGMA table_info({table})")
        }
        for column, declaration in columns.items():
            if column not in existing:
                conn.execute(
                    f"ALTER TABLE {table} ADD COLUMN {column} {declaration}"
                )


def init_db(app) -> None:
    path = Path(app.config["DATABASE"])
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = connect(str(path))
    try:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.executescript(SCHEMA)
        _ensure_columns(conn)
        conn.commit()
    finally:
        conn.close()


def init_app(app) -> None:
    app.teardown_appcontext(close_db)
