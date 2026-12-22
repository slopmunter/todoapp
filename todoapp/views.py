"""HTTP routes and todo operations."""

from __future__ import annotations

import re
import sqlite3
import uuid
from datetime import datetime, timezone
from functools import wraps

from flask import (
    Blueprint,
    abort,
    current_app,
    g,
    redirect,
    render_template,
    request,
    url_for,
)

from .crypto import (
    KdfParams,
    TodoDecryptionError,
    burn_password_check,
    decrypt_todo,
    encrypt_todo,
    new_credentials,
    unlock,
)
from .db import get_db
from .sessions import SessionStore

bp = Blueprint("main", __name__)

USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{2,31}$")
MAX_PASSWORD_CHARS = 1024
MAX_TITLE_CHARS = 200
MAX_NOTES_CHARS = 5000


def _utc_now() -> str:
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


def _display_time(value: str) -> str:
    if not value:
        return ""
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return value
    return f"{parsed:%b} {parsed.day}, {parsed.year}"


def _store() -> SessionStore:
    return current_app.extensions["session_store"]


def _flash(category: str, message: str) -> None:
    _store().add_flash(g.get("session_token"), category, message)


def _kdf_params_from_config() -> KdfParams:
    return KdfParams(
        time_cost=current_app.config["ARGON2_TIME_COST"],
        memory_cost=current_app.config["ARGON2_MEMORY_COST"],
        parallelism=current_app.config["ARGON2_PARALLELISM"],
    )


def _kdf_params_from_row(row) -> KdfParams:
    return KdfParams(
        time_cost=row["kdf_time_cost"],
        memory_cost=row["kdf_memory_cost"],
        parallelism=row["kdf_parallelism"],
        version=row["kdf_version"],
    )


def _start_user_session(user_id: int, username: str, key: bytes) -> None:
    store = _store()
    old_token = g.get("session_token")
    session = store.create(user_id=user_id, username=username, key=key)
    store.destroy(old_token)
    g.session = session
    g.session_token = session.token
    g.user_id = user_id
    g.username = username
    g.set_session_cookie = True
    g.clear_session_cookie = False


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.get("user_id") is None:
            return redirect(url_for("main.login"))
        return view(*args, **kwargs)

    return wrapped


def _username_error(username: str) -> str | None:
    if not USERNAME_RE.fullmatch(username):
        return (
            "Username must be 3-32 characters: letters, numbers, dots, "
            "underscores or hyphens, starting with a letter or number."
        )
    return None


def _password_error(password: str) -> str | None:
    if len(password) < 12:
        return "Password must be at least 12 characters."
    if len(password) > MAX_PASSWORD_CHARS:
        return f"Password must be at most {MAX_PASSWORD_CHARS} characters."
    return None


def _todo_error(title: str, notes: str) -> str | None:
    if not title:
        return "A todo needs a title."
    if len(title) > MAX_TITLE_CHARS:
        return f"Title must be at most {MAX_TITLE_CHARS} characters."
    if len(notes) > MAX_NOTES_CHARS:
        return f"Notes must be at most {MAX_NOTES_CHARS} characters."
    return None


def _payload_text(payload: dict, name: str, default: str = "") -> str:
    value = payload.get(name, default)
    return value if isinstance(value, str) else default


def _read_todos() -> tuple[list[dict], list[dict], int]:
    rows = get_db().execute(
        "SELECT id, nonce, ciphertext FROM todos WHERE user_id = ?",
        (g.user_id,),
    ).fetchall()

    active: list[dict] = []
    completed: list[dict] = []
    unreadable = 0

    for row in rows:
        try:
            payload = decrypt_todo(
                g.session.key,
                g.user_id,
                row["id"],
                row["nonce"],
                row["ciphertext"],
            )
        except TodoDecryptionError:
            unreadable += 1
            continue

        created_at = _payload_text(payload, "created_at")
        updated_at = _payload_text(payload, "updated_at")
        todo = {
            "id": row["id"],
            "title": _payload_text(payload, "title", "(untitled)"),
            "notes": _payload_text(payload, "notes"),
            "done": bool(payload.get("done", False)),
            "created_at": created_at,
            "updated_at": updated_at,
            "created_display": _display_time(created_at),
            "updated_display": _display_time(updated_at),
        }
        (completed if todo["done"] else active).append(todo)

    active.sort(key=lambda item: item["created_at"], reverse=True)
    completed.sort(key=lambda item: item["updated_at"], reverse=True)
    return active, completed, unreadable


def _owned_todo(todo_id: str):
    try:
        uuid.UUID(todo_id)
    except (ValueError, AttributeError):
        abort(404)
    return get_db().execute(
        "SELECT id, nonce, ciphertext FROM todos WHERE id = ? AND user_id = ?",
        (todo_id, g.user_id),
    ).fetchone()


def _decrypt_owned(row) -> dict | None:
    try:
        return decrypt_todo(
            g.session.key,
            g.user_id,
            row["id"],
            row["nonce"],
            row["ciphertext"],
        )
    except TodoDecryptionError:
        current_app.logger.warning(
            "Could not decrypt todo %s for user %s", row["id"], g.user_id
        )
        _flash("error", "That todo could not be decrypted; it may be damaged.")
        return None


@bp.get("/healthz")
def healthz():
    get_db().execute("SELECT 1").fetchone()
    return {"status": "ok"}


@bp.get("/")
@login_required
def index():
    active, completed, unreadable = _read_todos()
    return render_template(
        "index.html",
        active=active,
        completed=completed,
        unreadable=unreadable,
    )


@bp.route("/register", methods=["GET", "POST"])
def register():
    if g.get("user_id") is not None:
        return redirect(url_for("main.index"))

    username = ""
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm", "")

        error = _username_error(username) or _password_error(password)
        if error is None and password != confirm:
            error = "Passwords do not match."

        if error is None:
            conn = get_db()
            existing = conn.execute(
                "SELECT 1 FROM users WHERE username = ?", (username,)
            ).fetchone()
            if existing is not None:
                error = "That username is already taken."

        if error is None:
            params = _kdf_params_from_config()
            salt, verifier, key = new_credentials(password, params)
            conn = get_db()
            try:
                cursor = conn.execute(
                    """
                    INSERT INTO users (
                        username, salt, verifier, kdf_version,
                        kdf_time_cost, kdf_memory_cost, kdf_parallelism, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        username,
                        salt,
                        verifier,
                        params.version,
                        params.time_cost,
                        params.memory_cost,
                        params.parallelism,
                        _utc_now(),
                    ),
                )
                conn.commit()
            except sqlite3.IntegrityError:
                conn.rollback()
                error = "That username is already taken."
            else:
                _start_user_session(cursor.lastrowid, username, key)
                _flash("success", "Account created. Welcome!")
                return redirect(url_for("main.index"))

    return render_template("register.html", username=username, error=error)


@bp.route("/login", methods=["GET", "POST"])
def login():
    if g.get("user_id") is not None:
        return redirect(url_for("main.index"))

    username = ""
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        row = get_db().execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()

        if row is None:
            # Keep the timing of a nonexistent username close to a wrong
            # password for a real one.
            burn_password_check(password, _kdf_params_from_config())
            error = "Invalid username or password."
        else:
            if len(password) > MAX_PASSWORD_CHARS:
                error = "Invalid username or password."
            else:
                key = unlock(
                    password,
                    row["salt"],
                    _kdf_params_from_row(row),
                    row["verifier"],
                )
                if key is None:
                    error = "Invalid username or password."
                else:
                    _start_user_session(row["id"], row["username"], key)
                    return redirect(url_for("main.index"))

    return render_template("login.html", username=username, error=error)


@bp.post("/logout")
def logout():
    _store().destroy(g.get("session_token"))
    g.session = None
    g.session_token = None
    g.user_id = None
    g.username = None
    g.set_session_cookie = False
    g.clear_session_cookie = True
    return redirect(url_for("main.login"))


@bp.post("/todos")
@login_required
def create_todo():
    title = request.form.get("title", "").strip()
    notes = request.form.get("notes", "").strip()
    error = _todo_error(title, notes)
    if error is not None:
        _flash("error", error)
        return redirect(url_for("main.index"))

    todo_id = str(uuid.uuid4())
    now = _utc_now()
    payload = {
        "title": title,
        "notes": notes,
        "done": False,
        "created_at": now,
        "updated_at": now,
    }
    nonce, ciphertext = encrypt_todo(
        g.session.key, g.user_id, todo_id, payload
    )
    conn = get_db()
    conn.execute(
        "INSERT INTO todos (id, user_id, nonce, ciphertext) VALUES (?, ?, ?, ?)",
        (todo_id, g.user_id, nonce, ciphertext),
    )
    conn.commit()
    _flash("success", "Todo added.")
    return redirect(url_for("main.index"))


@bp.post("/todos/<todo_id>/toggle")
@login_required
def toggle_todo(todo_id: str):
    row = _owned_todo(todo_id)
    if row is None:
        abort(404)
    payload = _decrypt_owned(row)
    if payload is None:
        return redirect(url_for("main.index"))

    payload["done"] = not bool(payload.get("done", False))
    payload["updated_at"] = _utc_now()
    nonce, ciphertext = encrypt_todo(
        g.session.key, g.user_id, todo_id, payload
    )
    conn = get_db()
    conn.execute(
        "UPDATE todos SET nonce = ?, ciphertext = ? WHERE id = ? AND user_id = ?",
        (nonce, ciphertext, todo_id, g.user_id),
    )
    conn.commit()
    return redirect(url_for("main.index"))


@bp.post("/todos/<todo_id>/edit")
@login_required
def edit_todo(todo_id: str):
    row = _owned_todo(todo_id)
    if row is None:
        abort(404)
    title = request.form.get("title", "").strip()
    notes = request.form.get("notes", "").strip()
    error = _todo_error(title, notes)
    if error is not None:
        _flash("error", error)
        return redirect(url_for("main.index"))

    payload = _decrypt_owned(row)
    if payload is None:
        return redirect(url_for("main.index"))

    payload["title"] = title
    payload["notes"] = notes
    payload["updated_at"] = _utc_now()
    nonce, ciphertext = encrypt_todo(
        g.session.key, g.user_id, todo_id, payload
    )
    conn = get_db()
    conn.execute(
        "UPDATE todos SET nonce = ?, ciphertext = ? WHERE id = ? AND user_id = ?",
        (nonce, ciphertext, todo_id, g.user_id),
    )
    conn.commit()
    _flash("success", "Todo updated.")
    return redirect(url_for("main.index"))


@bp.post("/todos/<todo_id>/delete")
@login_required
def delete_todo(todo_id: str):
    row = _owned_todo(todo_id)
    if row is None:
        abort(404)
    conn = get_db()
    conn.execute(
        "DELETE FROM todos WHERE id = ? AND user_id = ?",
        (todo_id, g.user_id),
    )
    conn.commit()
    _flash("success", "Todo deleted.")
    return redirect(url_for("main.index"))
