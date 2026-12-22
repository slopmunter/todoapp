"""HTTP routes and todo operations."""

from __future__ import annotations

import base64
import binascii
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
    jsonify,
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
MAX_CONTENT_CIPHERTEXT_BYTES = 64 * 1024
CONTENT_NONCE_BYTES = 12
VAULT_SALT_BYTES = 16
VAULT_CHECK_MAX_BYTES = 1024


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
            if request.path.startswith("/api/"):
                return jsonify(error="Authentication required."), 401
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


def _payload_text(payload: dict, name: str, default: str = "") -> str:
    value = payload.get(name, default)
    return value if isinstance(value, str) else default


def _b64(value: bytes | None) -> str:
    if not value:
        return ""
    return base64.b64encode(value).decode("ascii")


def _decode_b64(
    value: object,
    *,
    exact: int | None = None,
    max_len: int | None = None,
) -> bytes | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return None
    if exact is not None and len(raw) != exact:
        return None
    if max_len is not None and len(raw) > max_len:
        return None
    return raw


def _parse_content(
    nonce_value: object,
    ciphertext_value: object,
) -> tuple[bytes, bytes] | None:
    nonce_text = nonce_value.strip() if isinstance(nonce_value, str) else ""
    ciphertext_text = (
        ciphertext_value.strip() if isinstance(ciphertext_value, str) else ""
    )
    if not nonce_text and not ciphertext_text:
        return None
    nonce = _decode_b64(nonce_text, exact=CONTENT_NONCE_BYTES)
    ciphertext = _decode_b64(
        ciphertext_text, max_len=MAX_CONTENT_CIPHERTEXT_BYTES
    )
    if nonce is None or not ciphertext:
        raise ValueError("Invalid encrypted content.")
    return nonce, ciphertext


def _content_from_form(*, required: bool) -> tuple[bytes, bytes] | None:
    if "content_nonce" not in request.form and "content_ciphertext" not in request.form:
        if required:
            raise ValueError("Encrypted title and notes are required.")
        return None
    content = _parse_content(
        request.form.get("content_nonce", ""),
        request.form.get("content_ciphertext", ""),
    )
    if content is None and required:
        raise ValueError("Encrypted title and notes are required.")
    return content


def _todo_id_from_form(*, required: bool) -> str:
    raw = request.form.get("todo_id", "").strip()
    if not raw:
        if required:
            raise ValueError("Missing todo id for the encrypted content.")
        return str(uuid.uuid4())
    try:
        parsed = uuid.UUID(raw)
    except (ValueError, AttributeError) as exc:
        raise ValueError("Invalid todo id.") from exc
    canonical = str(parsed)
    if raw != canonical:
        raise ValueError("Invalid todo id.")
    return canonical


def _read_todos() -> tuple[list[dict], list[dict], int, int]:
    rows = get_db().execute(
        """
        SELECT id, nonce, ciphertext, content_nonce, content_ciphertext,
               notes_nonce, notes_ciphertext
        FROM todos WHERE user_id = ?
        """,
        (g.user_id,),
    ).fetchall()

    active: list[dict] = []
    completed: list[dict] = []
    unreadable = 0
    legacy_content = 0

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

        if _payload_text(payload, "title") or _payload_text(payload, "notes"):
            legacy_content += 1

        created_at = _payload_text(payload, "created_at")
        updated_at = _payload_text(payload, "updated_at")
        todo = {
            "id": row["id"],
            "done": bool(payload.get("done", False)),
            "created_at": created_at,
            "updated_at": updated_at,
            "created_display": _display_time(created_at),
            "updated_display": _display_time(updated_at),
            "content_nonce": _b64(row["content_nonce"]),
            "content_ciphertext": _b64(row["content_ciphertext"]),
            "notes_nonce": _b64(row["notes_nonce"]),
            "notes_ciphertext": _b64(row["notes_ciphertext"]),
        }
        (completed if todo["done"] else active).append(todo)

    active.sort(key=lambda item: item["created_at"], reverse=True)
    completed.sort(key=lambda item: item["updated_at"], reverse=True)
    return active, completed, unreadable, legacy_content


def _owned_todo(todo_id: str):
    try:
        uuid.UUID(todo_id)
    except (ValueError, AttributeError):
        abort(404)
    return get_db().execute(
        """
        SELECT id, nonce, ciphertext, content_nonce, content_ciphertext,
               notes_nonce, notes_ciphertext
        FROM todos WHERE id = ? AND user_id = ?
        """,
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
    active, completed, unreadable, legacy_content = _read_todos()
    vault = get_db().execute(
        """
        SELECT notes_salt, notes_check_nonce, notes_check_ciphertext
        FROM users WHERE id = ?
        """,
        (g.user_id,),
    ).fetchone()
    vault_configured = vault["notes_salt"] is not None
    return render_template(
        "index.html",
        active=active,
        completed=completed,
        unreadable=unreadable,
        legacy_content=legacy_content,
        user_id=g.user_id,
        new_todo_id=str(uuid.uuid4()),
        vault_configured=vault_configured,
        vault_salt=_b64(vault["notes_salt"]),
        vault_check_nonce=_b64(vault["notes_check_nonce"]),
        vault_check_ciphertext=_b64(vault["notes_check_ciphertext"]),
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
    try:
        content = _content_from_form(required=True)
        todo_id = _todo_id_from_form(required=True)
    except ValueError as exc:
        _flash("error", str(exc))
        return redirect(url_for("main.index"))

    conn = get_db()
    if conn.execute("SELECT 1 FROM todos WHERE id = ?", (todo_id,)).fetchone():
        _flash("error", "That todo id is already in use. Reload and try again.")
        return redirect(url_for("main.index"))

    now = _utc_now()
    payload = {"done": False, "created_at": now, "updated_at": now}
    nonce, ciphertext = encrypt_todo(
        g.session.key, g.user_id, todo_id, payload
    )
    content_nonce, content_ciphertext = content
    conn.execute(
        """
        INSERT INTO todos (
            id, user_id, nonce, ciphertext,
            content_nonce, content_ciphertext
        ) VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            todo_id,
            g.user_id,
            nonce,
            ciphertext,
            content_nonce,
            content_ciphertext,
        ),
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

    try:
        content = _content_from_form(required=False)
    except ValueError as exc:
        _flash("error", str(exc))
        return redirect(url_for("main.index"))

    payload = _decrypt_owned(row)
    if payload is None:
        return redirect(url_for("main.index"))

    payload["updated_at"] = _utc_now()
    conn = get_db()
    if content is None:
        nonce, ciphertext = encrypt_todo(
            g.session.key, g.user_id, todo_id, payload
        )
        conn.execute(
            """
            UPDATE todos SET nonce = ?, ciphertext = ?
            WHERE id = ? AND user_id = ?
            """,
            (nonce, ciphertext, todo_id, g.user_id),
        )
    else:
        payload.pop("title", None)
        payload.pop("notes", None)
        nonce, ciphertext = encrypt_todo(
            g.session.key, g.user_id, todo_id, payload
        )
        content_nonce, content_ciphertext = content
        conn.execute(
            """
            UPDATE todos
            SET nonce = ?, ciphertext = ?, content_nonce = ?,
                content_ciphertext = ?, notes_nonce = NULL,
                notes_ciphertext = NULL
            WHERE id = ? AND user_id = ?
            """,
            (
                nonce,
                ciphertext,
                content_nonce,
                content_ciphertext,
                todo_id,
                g.user_id,
            ),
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


@bp.post("/api/notes-vault")
@login_required
def configure_notes_vault():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error="Expected a JSON object."), 400

    salt = _decode_b64(data.get("salt"), exact=VAULT_SALT_BYTES)
    check_nonce = _decode_b64(data.get("check_nonce"), exact=CONTENT_NONCE_BYTES)
    check_ciphertext = _decode_b64(
        data.get("check_ciphertext"), max_len=VAULT_CHECK_MAX_BYTES
    )
    if salt is None or check_nonce is None or not check_ciphertext:
        return jsonify(error="Invalid private vault data."), 400

    conn = get_db()
    cursor = conn.execute(
        """
        UPDATE users
        SET notes_salt = ?, notes_check_nonce = ?, notes_check_ciphertext = ?
        WHERE id = ? AND notes_salt IS NULL
        """,
        (salt, check_nonce, check_ciphertext, g.user_id),
    )
    if cursor.rowcount == 0:
        conn.rollback()
        return jsonify(error="The private vault is already configured."), 409
    conn.commit()
    return jsonify(ok=True)


@bp.get("/api/legacy-content")
@login_required
def legacy_content():
    user = get_db().execute(
        "SELECT notes_salt FROM users WHERE id = ?", (g.user_id,)
    ).fetchone()
    if user["notes_salt"] is None:
        return jsonify(error="Set up the private vault first."), 409

    rows = get_db().execute(
        """
        SELECT id, nonce, ciphertext
        FROM todos WHERE user_id = ? AND content_ciphertext IS NULL
        """,
        (g.user_id,),
    ).fetchall()
    result = []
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
            continue
        title = _payload_text(payload, "title")
        notes = _payload_text(payload, "notes")
        if title or notes:
            result.append({"id": row["id"], "title": title, "notes": notes})
    return jsonify(items=result)


@bp.post("/api/todos/<todo_id>/migrate-content")
@login_required
def migrate_content(todo_id: str):
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error="Expected a JSON object."), 400
    try:
        content = _parse_content(
            data.get("content_nonce", ""),
            data.get("content_ciphertext", ""),
        )
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    if content is None:
        return jsonify(error="Encrypted content is required."), 400

    row = _owned_todo(todo_id)
    if row is None:
        abort(404)

    try:
        payload = decrypt_todo(
            g.session.key,
            g.user_id,
            row["id"],
            row["nonce"],
            row["ciphertext"],
        )
    except TodoDecryptionError:
        return jsonify(error="Todo could not be decrypted."), 400

    legacy_title = payload.pop("title", None)
    legacy_note = payload.pop("notes", None)
    if not legacy_title and not legacy_note:
        return jsonify(error="No legacy content to migrate."), 409

    nonce, ciphertext = encrypt_todo(
        g.session.key, g.user_id, todo_id, payload
    )
    content_nonce, content_ciphertext = content
    conn = get_db()
    conn.execute(
        """
        UPDATE todos
        SET nonce = ?, ciphertext = ?, content_nonce = ?,
            content_ciphertext = ?, notes_nonce = NULL, notes_ciphertext = NULL
        WHERE id = ? AND user_id = ?
        """,
        (
            nonce,
            ciphertext,
            content_nonce,
            content_ciphertext,
            todo_id,
            g.user_id,
        ),
    )
    conn.commit()
    return jsonify(ok=True)
