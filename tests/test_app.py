import sqlite3

from todoapp.crypto import KdfParams, decrypt_todo, derive_keys

from tests.helpers import (
    PASSWORD,
    add_todo,
    csrf_for,
    login,
    logout,
    register,
)


def _db(app):
    conn = sqlite3.connect(app.config["DATABASE"])
    conn.row_factory = sqlite3.Row
    return conn


def test_todo_is_encrypted_with_the_login_password(app, client):
    response = register(client)
    assert response.status_code == 200
    assert b"Your todos" in response.data

    response = add_todo(client, "Buy milk", "Secret note: oat milk")
    assert b"Buy milk" in response.data
    assert b"Secret note: oat milk" in response.data

    with _db(app) as conn:
        user = conn.execute("SELECT * FROM users").fetchone()
        todo = conn.execute("SELECT * FROM todos").fetchone()

    assert user is not None
    assert todo is not None
    assert PASSWORD.encode() not in user["salt"] + user["verifier"]
    assert b"Buy milk" not in todo["ciphertext"]
    assert b"Secret note" not in todo["ciphertext"]
    assert len(todo["nonce"]) == 12

    params = KdfParams(
        time_cost=user["kdf_time_cost"],
        memory_cost=user["kdf_memory_cost"],
        parallelism=user["kdf_parallelism"],
        version=user["kdf_version"],
    )
    _verifier, key = derive_keys(PASSWORD, user["salt"], params)
    payload = decrypt_todo(
        key, user["id"], todo["id"], todo["nonce"], todo["ciphertext"]
    )
    assert payload["title"] == "Buy milk"
    assert payload["notes"] == "Secret note: oat milk"
    assert payload["done"] is False

    # The decryption key is not stored anywhere in SQLite.
    with open(app.config["DATABASE"], "rb") as database_file:
        assert key not in database_file.read()


def test_users_cannot_read_or_modify_each_others_todos(app, client):
    register(client, "alice")
    add_todo(client, "Alice private todo")
    with _db(app) as conn:
        alice_todo = conn.execute("SELECT id FROM todos").fetchone()["id"]

    logout(client)
    register(client, "bob")

    dashboard = client.get("/")
    assert b"Alice private todo" not in dashboard.data

    token = csrf_for(client, "/")
    for action in ("toggle", "edit", "delete"):
        data = {"csrf_token": token}
        if action == "edit":
            data.update(title="stolen", notes="")
        response = client.post(f"/todos/{alice_todo}/{action}", data=data)
        assert response.status_code == 404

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


def test_todo_markup_is_escaped(client):
    register(client)
    response = add_todo(client, "<script>alert(1)</script>")
    assert b"<script>alert(1)</script>" not in response.data
    assert b"&lt;script&gt;alert(1)&lt;/script&gt;" in response.data
