import re
import sqlite3
import time

from todoapp.totp import totp
from tests.helpers import (
    PASSWORD,
    csrf_for,
    login,
    logout,
    register,
)

SECRET_RE = re.compile(rb'id="totp-secret"[^>]*data-secret="([^"]+)"')
RECOVERY_RE = re.compile(rb'class="recovery-code">([^<]+)<')


def _enable_totp(client) -> tuple[str, list[str]]:
    token = csrf_for(client, "/account")
    client.post(
        "/account/totp/setup",
        data={"csrf_token": token},
        follow_redirects=True,
    )
    page = client.get("/account")
    match = SECRET_RE.search(page.data)
    assert match is not None
    secret = match.group(1).decode()

    token = csrf_for(client, "/account")
    response = client.post(
        "/account/totp/enable",
        data={"csrf_token": token, "code": totp(secret)},
        follow_redirects=True,
    )
    assert response.status_code == 200
    codes = [code.decode() for code in RECOVERY_RE.findall(response.data)]
    assert len(codes) == 10
    return secret, codes


def _begin_totp_login(client) -> str:
    response = login(client, follow_redirects=False)
    assert response.status_code == 302
    assert "/login/verify" in response.headers["Location"]
    return csrf_for(client, "/login/verify")


def _wrong_totp(secret: str) -> str:
    current = totp(secret)
    return "000000" if current != "000000" else "111111"


def test_totp_enrollment_login_and_secret_encryption(app, client):
    register(client)
    secret, _codes = _enable_totp(client)

    with sqlite3.connect(app.config["DATABASE"]) as conn:
        conn.row_factory = sqlite3.Row
        user = conn.execute("SELECT * FROM users").fetchone()
        recovery = conn.execute(
            "SELECT code_hash FROM recovery_codes"
        ).fetchall()
    assert user["totp_secret_ciphertext"] is not None
    assert secret.encode() not in user["totp_secret_ciphertext"]
    assert len(recovery) == 10

    logout(client)
    token = _begin_totp_login(client)

    wrong = client.post(
        "/login/verify",
        data={"csrf_token": token, "code": _wrong_totp(secret)},
    )
    assert b"Invalid authentication code" in wrong.data
    assert b"Your todos" not in wrong.data

    good = client.post(
        "/login/verify",
        data={"csrf_token": token, "code": totp(secret)},
        follow_redirects=True,
    )
    assert b"Your todos" in good.data


def test_totp_recovery_code_is_single_use(client):
    register(client)
    _secret, codes = _enable_totp(client)
    logout(client)

    token = _begin_totp_login(client)
    first = client.post(
        "/login/verify",
        data={"csrf_token": token, "code": codes[0]},
        follow_redirects=True,
    )
    assert b"Your todos" in first.data
    logout(client)

    token = _begin_totp_login(client)
    second = client.post(
        "/login/verify",
        data={"csrf_token": token, "code": codes[0]},
    )
    assert b"Invalid authentication or recovery code" in second.data


def test_totp_code_replay_is_rejected(app, client):
    register(client)
    secret, _codes = _enable_totp(client)
    counter = int(time.time()) // 30 + 1
    with sqlite3.connect(app.config["DATABASE"]) as conn:
        conn.execute("UPDATE users SET totp_last_counter = ?", (counter,))
        conn.commit()

    logout(client)
    token = _begin_totp_login(client)
    response = client.post(
        "/login/verify",
        data={"csrf_token": token, "code": totp(secret)},
    )
    assert b"already used" in response.data
    assert b"Your todos" not in response.data


def test_totp_can_be_disabled_with_password(app, client):
    register(client)
    _enable_totp(client)
    token = csrf_for(client, "/account")
    response = client.post(
        "/account/totp/disable",
        data={"csrf_token": token, "password": PASSWORD},
        follow_redirects=True,
    )
    assert b"Two-factor authentication disabled" in response.data

    with sqlite3.connect(app.config["DATABASE"]) as conn:
        conn.row_factory = sqlite3.Row
        user = conn.execute("SELECT * FROM users").fetchone()
        recovery_count = conn.execute(
            "SELECT COUNT(*) FROM recovery_codes"
        ).fetchone()[0]
    assert user["totp_secret_ciphertext"] is None
    assert recovery_count == 0

    logout(client)
    no_challenge = login(client)
    assert b"Your todos" in no_challenge.data
