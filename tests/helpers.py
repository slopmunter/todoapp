import base64
import os
import re
import uuid

CSRF_RE = re.compile(rb'name="csrf_token" value="([^"]+)"')
PASSWORD = "correct horse battery staple"


def b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def csrf_from(response) -> str:
    match = CSRF_RE.search(response.data)
    assert match is not None, "expected a CSRF token in the response"
    return match.group(1).decode()


def csrf_for(client, path: str = "/") -> str:
    response = client.get(path)
    assert response.status_code == 200
    return csrf_from(response)


def register(
    client,
    username: str = "alice",
    password: str = PASSWORD,
    follow_redirects: bool = True,
):
    token = csrf_for(client, "/register")
    return client.post(
        "/register",
        data={
            "csrf_token": token,
            "username": username,
            "password": password,
            "confirm": password,
        },
        follow_redirects=follow_redirects,
    )


def login(
    client,
    username: str = "alice",
    password: str = PASSWORD,
    follow_redirects: bool = True,
):
    token = csrf_for(client, "/login")
    return client.post(
        "/login",
        data={
            "csrf_token": token,
            "username": username,
            "password": password,
        },
        follow_redirects=follow_redirects,
    )


def logout(client):
    token = csrf_for(client, "/")
    return client.post(
        "/logout",
        data={"csrf_token": token},
        follow_redirects=True,
    )


def add_todo(
    client,
    content_nonce: str | None = None,
    content_ciphertext: str | None = None,
    todo_id: str | None = None,
):
    token = csrf_for(client, "/")
    data = {
        "csrf_token": token,
        "todo_id": todo_id or str(uuid.uuid4()),
        "content_nonce": content_nonce or b64(os.urandom(12)),
        "content_ciphertext": content_ciphertext or b64(os.urandom(60)),
    }
    return client.post("/todos", data=data, follow_redirects=True)
