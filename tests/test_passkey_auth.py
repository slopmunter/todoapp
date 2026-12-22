import os
import sqlite3

import pytest

pytest.importorskip("webauthn")

from todoapp.totp import hash_recovery_code
from tests.helpers import csrf_for, login, logout, register


def _insert_passkey(app, user_id: int, name: str = "Test passkey") -> int:
    with sqlite3.connect(app.config["DATABASE"]) as conn:
        cursor = conn.execute(
            """
            INSERT INTO passkeys (
                user_id, credential_id, public_key, sign_count,
                transports, name, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                user_id,
                os.urandom(20),
                os.urandom(32),
                0,
                "[]",
                name,
                "2026-01-01T00:00:00Z",
            ),
        )
        conn.commit()
        return cursor.lastrowid


def _user_id(app) -> int:
    with sqlite3.connect(app.config["DATABASE"]) as conn:
        return conn.execute("SELECT id FROM users").fetchone()[0]


def _insert_recovery_code(app, user_id: int, code: str) -> None:
    with sqlite3.connect(app.config["DATABASE"]) as conn:
        conn.execute(
            "INSERT INTO recovery_codes (user_id, code_hash) VALUES (?, ?)",
            (user_id, hash_recovery_code(user_id, code)),
        )
        conn.commit()


def test_passkey_registration_options_and_invalid_verify(app, client):
    register(client)
    token = csrf_for(client, "/account")
    response = client.post(
        "/account/passkeys/options",
        headers={"X-CSRF-Token": token},
    )
    assert response.status_code == 200
    options = response.get_json()
    assert options["rp"]["id"] == "localhost"
    assert options["challenge"]
    assert options["user"]["id"]
    assert options["excludeCredentials"] == []

    invalid = client.post(
        "/account/passkeys/verify",
        json={
            "credential": {
                "id": "abc",
                "rawId": "YWJj",
                "type": "public-key",
                "response": {
                    "clientDataJSON": "eA",
                    "attestationObject": "eA",
                },
            },
            "name": "Broken key",
        },
        headers={"X-CSRF-Token": token},
    )
    assert invalid.status_code == 400


def test_passkey_login_options_require_pending_login(client):
    client.get("/login")
    token = csrf_for(client, "/login")
    response = client.post(
        "/login/passkey/options",
        headers={"X-CSRF-Token": token},
    )
    assert response.status_code == 401


def test_passkey_only_login_and_recovery_code(app, client):
    register(client, "alice")
    user_id = _user_id(app)
    _insert_passkey(app, user_id)
    recovery_code = "AAAA-BBBB-CCCC-DDDD"
    _insert_recovery_code(app, user_id, recovery_code)
    logout(client)

    response = login(client, follow_redirects=False)
    assert response.status_code == 302
    assert "/login/verify" in response.headers["Location"]

    page = client.get("/login/verify")
    assert b"Use a passkey" in page.data
    assert b"Recovery code" in page.data

    token = csrf_for(client, "/login/verify")
    verified = client.post(
        "/login/verify",
        data={"csrf_token": token, "code": recovery_code},
        follow_redirects=True,
    )
    assert b"Your todos" in verified.data

    with sqlite3.connect(app.config["DATABASE"]) as conn:
        used_at = conn.execute(
            "SELECT used_at FROM recovery_codes"
        ).fetchone()[0]
    assert used_at is not None


def test_passkey_delete_is_owner_scoped(app, client):
    register(client, "alice")
    passkey_id = _insert_passkey(app, _user_id(app), "Alice key")
    logout(client)
    register(client, "bob")

    token = csrf_for(client, "/account")
    response = client.post(
        f"/account/passkeys/{passkey_id}/delete",
        data={"csrf_token": token},
    )
    assert response.status_code == 404
    with sqlite3.connect(app.config["DATABASE"]) as conn:
        assert conn.execute("SELECT COUNT(*) FROM passkeys").fetchone()[0] == 1
