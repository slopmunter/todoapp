import os
import sqlite3
import uuid
from contextlib import contextmanager

from todoapp import create_app
from todoapp.crypto import (
    KdfParams,
    decrypt_todo,
    derive_keys,
    encrypt_todo,
)

from tests.helpers import (
    PASSWORD,
    add_todo,
    b64,
    csrf_for,
    login,
    logout,
    register,
)


@contextmanager
def _db(app):
    conn = sqlite3.connect(app.config["DATABASE"])
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()


def _user_key(conn, password: str = PASSWORD):
    user = conn.execute("SELECT * FROM users").fetchone()
    params = KdfParams(
        time_cost=user["kdf_time_cost"],
        memory_cost=user["kdf_memory_cost"],
        parallelism=user["kdf_parallelism"],
        version=user["kdf_version"],
    )
    _verifier, key = derive_keys(password, user["salt"], params)
    return user, key


def test_existing_database_gets_content_and_vault_columns(tmp_path):
    path = tmp_path / "old.sqlite3"
    conn = sqlite3.connect(path)
    conn.executescript(
        """
        CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL COLLATE NOCASE UNIQUE,
            salt BLOB NOT NULL,
            verifier BLOB NOT NULL,
            kdf_version INTEGER NOT NULL,
            kdf_time_cost INTEGER NOT NULL,
            kdf_memory_cost INTEGER NOT NULL,
            kdf_parallelism INTEGER NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE todos (
            id TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            nonce BLOB NOT NULL,
            ciphertext BLOB NOT NULL
        );
        """
    )
    conn.close()

    create_app(
        {
            "TESTING": True,
            "DATABASE": str(path),
            "ARGON2_TIME_COST": 1,
            "ARGON2_MEMORY_COST": 8192,
            "ARGON2_PARALLELISM": 1,
        }
    )

    with sqlite3.connect(path) as conn:
        user_columns = {
            row[1] for row in conn.execute("PRAGMA table_info(users)")
        }
        todo_columns = {
            row[1] for row in conn.execute("PRAGMA table_info(todos)")
        }
    assert {
        "notes_salt",
        "notes_check_nonce",
        "notes_check_ciphertext",
        "totp_secret_nonce",
        "totp_secret_ciphertext",
        "totp_enabled_at",
        "totp_last_counter",
    } <= user_columns
    assert {
        "content_nonce",
        "content_ciphertext",
        "notes_nonce",
        "notes_ciphertext",
    } <= todo_columns
    with sqlite3.connect(path) as conn:
        recovery_table = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='recovery_codes'"
        ).fetchone()
    assert recovery_table is not None


def test_todo_metadata_is_encrypted_with_the_login_password(app, client):
    response = register(client)
    assert response.status_code == 200
    assert b"Your todos" in response.data

    response = add_todo(client)
    assert b"Title is encrypted" in response.data

    with _db(app) as conn:
        user, key = _user_key(conn)
        todo = conn.execute("SELECT * FROM todos").fetchone()

    assert PASSWORD.encode() not in user["salt"] + user["verifier"]
    assert todo["content_ciphertext"] is not None
    assert len(todo["nonce"]) == 12

    payload = decrypt_todo(
        key, user["id"], todo["id"], todo["nonce"], todo["ciphertext"]
    )
    assert "title" not in payload
    assert "notes" not in payload
    assert payload["done"] is False

    # The login-derived key is not stored anywhere in SQLite.
    with open(app.config["DATABASE"], "rb") as database_file:
        assert key not in database_file.read()


def test_content_is_stored_only_as_client_ciphertext(app, client):
    register(client)
    todo_id = str(uuid.uuid4())
    content_nonce = os.urandom(12)
    content_ciphertext = os.urandom(90)

    response = add_todo(
        client,
        content_nonce=b64(content_nonce),
        content_ciphertext=b64(content_ciphertext),
        todo_id=todo_id,
    )
    assert response.status_code == 200
    assert b64(content_ciphertext).encode() in response.data

    with _db(app) as conn:
        user, key = _user_key(conn)
        todo = conn.execute("SELECT * FROM todos").fetchone()

    assert todo["content_nonce"] == content_nonce
    assert todo["content_ciphertext"] == content_ciphertext
    payload = decrypt_todo(
        key, user["id"], todo["id"], todo["nonce"], todo["ciphertext"]
    )
    assert "title" not in payload
    assert "notes" not in payload


def test_edit_preserves_or_updates_content_ciphertext(app, client):
    register(client)
    todo_id = str(uuid.uuid4())
    first_nonce = os.urandom(12)
    first_ciphertext = os.urandom(70)
    add_todo(
        client,
        content_nonce=b64(first_nonce),
        content_ciphertext=b64(first_ciphertext),
        todo_id=todo_id,
    )

    token = csrf_for(client, "/")
    client.post(f"/todos/{todo_id}/edit", data={"csrf_token": token})
    with _db(app) as conn:
        preserved = conn.execute(
            "SELECT content_nonce, content_ciphertext FROM todos WHERE id = ?",
            (todo_id,),
        ).fetchone()
    assert preserved["content_nonce"] == first_nonce
    assert preserved["content_ciphertext"] == first_ciphertext

    second_nonce = os.urandom(12)
    second_ciphertext = os.urandom(75)
    client.post(
        f"/todos/{todo_id}/edit",
        data={
            "csrf_token": token,
            "content_nonce": b64(second_nonce),
            "content_ciphertext": b64(second_ciphertext),
        },
    )
    with _db(app) as conn:
        updated = conn.execute(
            """
            SELECT content_nonce, content_ciphertext, notes_nonce, notes_ciphertext
            FROM todos WHERE id = ?
            """,
            (todo_id,),
        ).fetchone()
    assert updated["content_nonce"] == second_nonce
    assert updated["content_ciphertext"] == second_ciphertext
    assert updated["notes_nonce"] is None
    assert updated["notes_ciphertext"] is None


def test_create_requires_browser_encrypted_content(app, client):
    register(client)
    token = csrf_for(client, "/")
    response = client.post(
        "/todos",
        data={"csrf_token": token, "todo_id": str(uuid.uuid4())},
        follow_redirects=True,
    )
    assert b"Encrypted title and notes are required." in response.data
    with _db(app) as conn:
        assert conn.execute("SELECT COUNT(*) FROM todos").fetchone()[0] == 0


def test_private_vault_configuration_is_written_once(app, client):
    register(client)
    token = csrf_for(client, "/")
    salt = b64(os.urandom(16))
    check_nonce = b64(os.urandom(12))
    check_ciphertext = b64(os.urandom(40))
    vault_data = {
        "salt": salt,
        "check_nonce": check_nonce,
        "check_ciphertext": check_ciphertext,
    }

    response = client.post(
        "/api/notes-vault",
        json=vault_data,
        headers={"X-CSRF-Token": token},
    )
    assert response.status_code == 200
    assert response.get_json() == {"ok": True}

    with _db(app) as conn:
        user = conn.execute("SELECT * FROM users").fetchone()
    assert user["notes_salt"] is not None
    assert user["notes_check_nonce"] is not None
    assert user["notes_check_ciphertext"] is not None

    dashboard = client.get("/")
    assert b'data-configured="1"' in dashboard.data

    second = client.post(
        "/api/notes-vault",
        json=vault_data,
        headers={"X-CSRF-Token": token},
    )
    assert second.status_code == 409


def test_legacy_content_is_migrated_to_client_ciphertext(app, client):
    register(client)
    todo_id = str(uuid.uuid4())
    add_todo(client, todo_id=todo_id)
    with _db(app) as conn:
        user, key = _user_key(conn)
        todo = conn.execute("SELECT * FROM todos WHERE id = ?", (todo_id,)).fetchone()
        payload = decrypt_todo(
            key, user["id"], todo["id"], todo["nonce"], todo["ciphertext"]
        )
        payload["title"] = "legacy title"
        payload["notes"] = "legacy plaintext note"
        nonce, ciphertext = encrypt_todo(key, user["id"], todo["id"], payload)
        conn.execute(
            """
            UPDATE todos
            SET nonce = ?, ciphertext = ?, content_nonce = NULL,
                content_ciphertext = NULL
            WHERE id = ?
            """,
            (nonce, ciphertext, todo["id"]),
        )
        conn.commit()

    token = csrf_for(client, "/")
    assert client.get("/api/legacy-content").status_code == 409

    configured = client.post(
        "/api/notes-vault",
        json={
            "salt": b64(os.urandom(16)),
            "check_nonce": b64(os.urandom(12)),
            "check_ciphertext": b64(os.urandom(40)),
        },
        headers={"X-CSRF-Token": token},
    )
    assert configured.status_code == 200

    # Legacy plaintext is only returned to the authenticated owner's browser
    # so it can be re-encrypted with the vault key.
    page = client.get("/")
    assert b"legacy title" not in page.data
    assert b"legacy plaintext note" not in page.data
    legacy = client.get("/api/legacy-content").get_json()
    assert legacy["items"] == [
        {"id": todo_id, "title": "legacy title", "notes": "legacy plaintext note"}
    ]

    migrated_nonce = os.urandom(12)
    migrated_ciphertext = os.urandom(80)
    migrated = client.post(
        f"/api/todos/{todo_id}/migrate-content",
        json={
            "content_nonce": b64(migrated_nonce),
            "content_ciphertext": b64(migrated_ciphertext),
        },
        headers={"X-CSRF-Token": token},
    )
    assert migrated.status_code == 200

    with _db(app) as conn:
        row = conn.execute("SELECT * FROM todos WHERE id = ?", (todo_id,)).fetchone()
        payload = decrypt_todo(
            key, user["id"], row["id"], row["nonce"], row["ciphertext"]
        )
    assert row["content_nonce"] == migrated_nonce
    assert row["content_ciphertext"] == migrated_ciphertext
    assert row["notes_ciphertext"] is None
    assert "title" not in payload
    assert "notes" not in payload
    assert client.get("/api/legacy-content").get_json()["items"] == []


def test_users_cannot_read_or_modify_each_others_todos(app, client):
    register(client, "alice")
    add_todo(client, todo_id=str(uuid.uuid4()))
    with _db(app) as conn:
        alice_todo = conn.execute("SELECT * FROM todos").fetchone()
    alice_id = alice_todo["id"]
    alice_content = b64(alice_todo["content_ciphertext"])

    logout(client)
    register(client, "bob")

    dashboard = client.get("/")
    assert alice_content.encode() not in dashboard.data

    token = csrf_for(client, "/")
    for action in ("toggle", "edit", "delete"):
        data = {"csrf_token": token}
        if action == "edit":
            data.update(
                content_nonce=b64(os.urandom(12)),
                content_ciphertext=b64(os.urandom(50)),
            )
        response = client.post(f"/todos/{alice_id}/{action}", data=data)
        assert response.status_code == 404

    migration = client.post(
        f"/api/todos/{alice_id}/migrate-content",
        json={
            "content_nonce": b64(os.urandom(12)),
            "content_ciphertext": b64(os.urandom(40)),
        },
        headers={"X-CSRF-Token": token},
    )
    assert migration.status_code == 404

    with _db(app) as conn:
        assert conn.execute("SELECT COUNT(*) FROM todos").fetchone()[0] == 1


def test_login_rejects_wrong_password_and_unknown_user(client):
    register(client)
    logout(client)

    wrong = login(client, password="this is not the password")
    assert b"Invalid username or password." in wrong.data
    assert b"Your todos" not in wrong.data

    unknown = login(client, username="nobody")
    assert b"Invalid username or password." in unknown.data

    good = login(client)
    assert b"Your todos" in good.data


def test_csrf_token_is_required(client):
    client.get("/login")
    response = client.post(
        "/login",
        data={"username": "alice", "password": PASSWORD},
    )
    assert response.status_code == 400
    assert b"expired" in response.data


def test_username_is_unique_case_insensitively(app, client):
    register(client, "alice")
    other = app.test_client()
    response = register(other, "ALICE")
    assert response.status_code == 200
    assert b"already taken" in response.data


def test_logout_invalidates_the_session(client):
    register(client)
    assert client.get("/").status_code == 200

    logout(client)

    response = client.get("/")
    assert response.status_code == 302
    assert "/login" in response.headers["Location"]
