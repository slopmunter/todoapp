"""HTTP routes and todo operations."""

from __future__ import annotations

import base64
import binascii
import json
import re
import sqlite3
import time
import uuid
from datetime import datetime, timezone
from functools import wraps
from urllib.parse import urlsplit

from flask import (
    Blueprint,
    abort,
    current_app,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    send_from_directory,
    url_for,
)

from .crypto import (
    DecryptionError,
    KdfParams,
    TodoDecryptionError,
    burn_password_check,
    decrypt_bytes,
    decrypt_todo,
    encrypt_bytes,
    encrypt_todo,
    new_credentials,
    unlock,
)
from .db import get_db
from .sessions import SessionStore
from .totp import (
    generate_recovery_codes,
    generate_secret,
    hash_recovery_code,
    normalize_recovery_code,
    provisioning_uri,
    verify_totp,
)

try:  # pragma: no cover - exercised by the Docker/test venv install
    from webauthn import (
        generate_authentication_options,
        generate_registration_options,
        verify_authentication_response,
        verify_registration_response,
    )
    from webauthn.helpers import base64url_to_bytes, options_to_json
    from webauthn.helpers.exceptions import WebAuthnException
    from webauthn.helpers.structs import (
        AuthenticatorSelectionCriteria,
        AuthenticatorTransport,
        PublicKeyCredentialDescriptor,
        ResidentKeyRequirement,
        UserVerificationRequirement,
    )

    WEBAUTHN_AVAILABLE = True
except ImportError:  # pragma: no cover - useful for source-only environments
    WEBAUTHN_AVAILABLE = False

bp = Blueprint("main", __name__)

USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{2,31}$")
MAX_PASSWORD_CHARS = 1024
MAX_CONTENT_CIPHERTEXT_BYTES = 64 * 1024
CONTENT_NONCE_BYTES = 12
VAULT_SALT_BYTES = 16
VAULT_CHECK_MAX_BYTES = 1024
TOTP_PENDING_SECONDS = 5 * 60
TOTP_SETUP_SECONDS = 10 * 60
TOTP_MAX_ATTEMPTS = 5
WEBAUTHN_CHALLENGE_SECONDS = 5 * 60
MAX_PASSKEY_NAME_CHARS = 50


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


def _totp_aad(user_id: int) -> bytes:
    return f"todothing/totp/v1/{user_id}".encode("ascii")


def _encrypt_totp_secret(
    key: bytes, user_id: int, secret: str
) -> tuple[bytes, bytes]:
    return encrypt_bytes(key, secret.encode("ascii"), _totp_aad(user_id))


def _decrypt_totp_secret(
    key: bytes,
    user_id: int,
    nonce: bytes,
    ciphertext: bytes,
) -> str:
    return decrypt_bytes(key, nonce, ciphertext, _totp_aad(user_id)).decode(
        "ascii"
    )


def _clear_pending_login() -> None:
    session = g.get("session")
    if session is None:
        return
    session.pending_user_id = None
    session.pending_username = None
    session.pending_key = None
    session.pending_expires = 0.0
    session.pending_attempts = 0
    session.webauthn_challenge = None
    session.webauthn_flow = None
    session.webauthn_user_id = None
    session.webauthn_expires = 0.0


def _pending_login_valid() -> bool:
    session = g.get("session")
    return bool(
        session is not None
        and session.pending_user_id is not None
        and session.pending_key is not None
        and session.pending_expires > time.time()
    )


def _begin_second_factor_login(user_id: int, username: str, key: bytes) -> None:
    session = g.session
    session.pending_user_id = user_id
    session.pending_username = username
    session.pending_key = key
    session.pending_expires = time.time() + TOTP_PENDING_SECONDS
    session.pending_attempts = 0


def _complete_pending_login() -> None:
    session = g.session
    _start_user_session(
        session.pending_user_id,
        session.pending_username,
        session.pending_key,
    )


def _clear_totp_setup() -> None:
    session = g.get("session")
    if session is None:
        return
    session.pending_totp_secret = None
    session.pending_totp_created_at = 0.0


def _pending_totp_setup() -> str | None:
    session = g.get("session")
    if (
        session is None
        or not session.pending_totp_secret
        or session.pending_totp_created_at + TOTP_SETUP_SECONDS <= time.time()
    ):
        _clear_totp_setup()
        return None
    return session.pending_totp_secret


def _totp_secret_display(secret: str) -> str:
    return " ".join(secret[index : index + 4] for index in range(0, len(secret), 4))


def _account_context() -> dict:
    recovery_codes = g.session.recovery_codes_once
    g.session.recovery_codes_once = []
    row = get_db().execute(
        """
        SELECT totp_secret_ciphertext, totp_enabled_at
        FROM users WHERE id = ?
        """,
        (g.user_id,),
    ).fetchone()
    remaining = _recovery_codes_remaining(g.user_id)
    passkeys = get_db().execute(
        """
        SELECT id, name, created_at, last_used_at
        FROM passkeys WHERE user_id = ? ORDER BY created_at
        """,
        (g.user_id,),
    ).fetchall()
    setup_secret = _pending_totp_setup()
    return {
        "totp_enabled": row["totp_secret_ciphertext"] is not None,
        "totp_enabled_at": row["totp_enabled_at"],
        "recovery_remaining": remaining,
        "passkeys": passkeys,
        "setup_secret": setup_secret,
        "setup_secret_display": (
            _totp_secret_display(setup_secret) if setup_secret else ""
        ),
        "setup_uri": (
            provisioning_uri(setup_secret, g.username) if setup_secret else ""
        ),
        "recovery_codes": recovery_codes,
    }


def _webauthn_origin() -> str:
    configured = current_app.config.get("WEBAUTHN_ORIGIN")
    if configured:
        return str(configured).rstrip("/")
    scheme = "https" if current_app.config["COOKIE_SECURE"] else request.scheme
    return f"{scheme}://{request.host}"


def _webauthn_rp_id() -> str:
    configured = current_app.config.get("WEBAUTHN_RP_ID")
    if configured:
        return str(configured)
    return urlsplit(_webauthn_origin()).hostname or request.host


def _has_passkeys(user_id: int) -> bool:
    return (
        get_db().execute(
            "SELECT 1 FROM passkeys WHERE user_id = ? LIMIT 1", (user_id,)
        ).fetchone()
        is not None
    )


def _passkey_descriptors(rows) -> list:
    descriptors = []
    for row in rows:
        transports = []
        if row["transports"]:
            try:
                for value in json.loads(row["transports"]):
                    try:
                        transports.append(AuthenticatorTransport(value))
                    except ValueError:
                        continue
            except (TypeError, json.JSONDecodeError):
                transports = []
        descriptors.append(
            PublicKeyCredentialDescriptor(
                id=row["credential_id"],
                transports=transports or None,
            )
        )
    return descriptors


def _set_webauthn_challenge(flow: str, user_id: int, challenge: bytes) -> None:
    g.session.webauthn_challenge = challenge
    g.session.webauthn_flow = flow
    g.session.webauthn_user_id = user_id
    g.session.webauthn_expires = time.time() + WEBAUTHN_CHALLENGE_SECONDS


def _pop_webauthn_challenge(flow: str, user_id: int) -> bytes | None:
    session = g.get("session")
    if session is None:
        return None
    challenge = session.webauthn_challenge
    stored_flow = session.webauthn_flow
    stored_user_id = session.webauthn_user_id
    expires = session.webauthn_expires
    session.webauthn_challenge = None
    session.webauthn_flow = None
    session.webauthn_user_id = None
    session.webauthn_expires = 0.0
    if (
        challenge is None
        or stored_flow != flow
        or stored_user_id != user_id
        or expires <= time.time()
    ):
        return None
    return challenge


def _recovery_codes_remaining(user_id: int) -> int:
    return get_db().execute(
        "SELECT COUNT(*) FROM recovery_codes WHERE user_id = ? AND used_at IS NULL",
        (user_id,),
    ).fetchone()[0]


def _ensure_recovery_codes(user_id: int) -> list[str]:
    if get_db().execute(
        "SELECT 1 FROM recovery_codes WHERE user_id = ? LIMIT 1", (user_id,)
    ).fetchone():
        return []
    codes = generate_recovery_codes()
    conn = get_db()
    for code in codes:
        conn.execute(
            "INSERT INTO recovery_codes (user_id, code_hash) VALUES (?, ?)",
            (user_id, hash_recovery_code(user_id, code)),
        )
    return codes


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


@bp.get("/manifest.webmanifest")
def pwa_manifest():
    response = send_from_directory(
        current_app.static_folder,
        "manifest.webmanifest",
        mimetype="application/manifest+json",
        max_age=0,
    )
    response.headers["Cache-Control"] = "no-cache"
    return response


@bp.get("/sw.js")
def service_worker():
    response = send_from_directory(
        current_app.static_folder,
        "sw.js",
        mimetype="text/javascript",
        max_age=0,
    )
    response.headers["Cache-Control"] = "no-cache, max-age=0, must-revalidate"
    response.headers["Service-Worker-Allowed"] = "/"
    return response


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
    if _pending_login_valid():
        return redirect(url_for("main.login_verify"))
    if g.get("session") is not None and g.session.pending_user_id is not None:
        _clear_pending_login()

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
                elif row["totp_secret_ciphertext"] is not None or _has_passkeys(
                    row["id"]
                ):
                    _begin_second_factor_login(row["id"], row["username"], key)
                    return redirect(url_for("main.login_verify"))
                else:
                    _start_user_session(row["id"], row["username"], key)
                    return redirect(url_for("main.index"))

    return render_template("login.html", username=username, error=error)


@bp.route("/login/verify", methods=["GET", "POST"])
def login_verify():
    if g.get("user_id") is not None:
        return redirect(url_for("main.index"))
    if not _pending_login_valid():
        _clear_pending_login()
        return redirect(url_for("main.login"))

    conn = get_db()
    row = conn.execute(
        "SELECT * FROM users WHERE id = ?", (g.session.pending_user_id,)
    ).fetchone()
    if row is None:
        _clear_pending_login()
        _flash("error", "That account no longer exists.")
        return redirect(url_for("main.login"))

    error = None
    if request.method == "POST":
        code = request.form.get("code", "").strip()
        secret = None
        if row["totp_secret_ciphertext"] is not None:
            try:
                secret = _decrypt_totp_secret(
                    g.session.pending_key,
                    row["id"],
                    row["totp_secret_nonce"],
                    row["totp_secret_ciphertext"],
                )
            except (DecryptionError, UnicodeDecodeError):
                secret = None

        if re.fullmatch(r"\d{6}", code):
            if secret is None:
                error = "Authenticator data is unavailable. Use a recovery code."
            else:
                counter = verify_totp(secret, code)
                if counter is not None:
                    cursor = conn.execute(
                        """
                        UPDATE users SET totp_last_counter = ?
                        WHERE id = ? AND (totp_last_counter IS NULL OR totp_last_counter < ?)
                        """,
                        (counter, row["id"], counter),
                    )
                    if cursor.rowcount == 1:
                        conn.commit()
                        _complete_pending_login()
                        return redirect(url_for("main.index"))
                    error = "That code was already used. Wait for a new code."
                else:
                    error = "Invalid authentication code."
        else:
            normalized = normalize_recovery_code(code)
            if normalized:
                cursor = conn.execute(
                    """
                    UPDATE recovery_codes SET used_at = ?
                    WHERE user_id = ? AND code_hash = ? AND used_at IS NULL
                    """,
                    (
                        _utc_now(),
                        row["id"],
                        hash_recovery_code(row["id"], normalized),
                    ),
                )
                if cursor.rowcount == 1:
                    conn.commit()
                    _complete_pending_login()
                    return redirect(url_for("main.index"))
            error = "Invalid authentication or recovery code."

        g.session.pending_attempts += 1
        remaining = TOTP_MAX_ATTEMPTS - g.session.pending_attempts
        if remaining <= 0:
            _clear_pending_login()
            _flash("error", "Too many authentication attempts. Log in again.")
            return redirect(url_for("main.login"))
        error = f"{error} {remaining} attempt{'s' if remaining != 1 else ''} left."

    return render_template(
        "login_verify.html",
        username=g.session.pending_username,
        error=error,
        totp_enabled=row["totp_secret_ciphertext"] is not None,
        passkey_count=conn.execute(
            "SELECT COUNT(*) FROM passkeys WHERE user_id = ?",
            (g.session.pending_user_id,),
        ).fetchone()[0],
        recovery_remaining=_recovery_codes_remaining(
            g.session.pending_user_id
        ),
    )


@bp.post("/login/verify/cancel")
def cancel_second_factor_login():
    _clear_pending_login()
    return redirect(url_for("main.login"))


@bp.post("/login/passkey/options")
def login_passkey_options():
    if not WEBAUTHN_AVAILABLE:
        return jsonify(error="Passkeys are not available on this server."), 503
    if not _pending_login_valid():
        return jsonify(error="Your login expired. Start again."), 401

    rows = get_db().execute(
        "SELECT credential_id, transports FROM passkeys WHERE user_id = ?",
        (g.session.pending_user_id,),
    ).fetchall()
    if not rows:
        return jsonify(error="No passkeys are registered for this account."), 400

    options = generate_authentication_options(
        rp_id=_webauthn_rp_id(),
        allow_credentials=_passkey_descriptors(rows),
        user_verification=UserVerificationRequirement.REQUIRED,
    )
    _set_webauthn_challenge(
        "authenticate", g.session.pending_user_id, options.challenge
    )
    return current_app.response_class(
        options_to_json(options), mimetype="application/json"
    )


@bp.post("/login/passkey/verify")
def login_passkey_verify():
    if not WEBAUTHN_AVAILABLE:
        return jsonify(error="Passkeys are not available on this server."), 503
    if not _pending_login_valid():
        return jsonify(error="Your login expired. Start again."), 401

    data = request.get_json(silent=True)
    credential = data.get("credential") if isinstance(data, dict) else None
    if not isinstance(credential, dict):
        return jsonify(error="Invalid passkey response."), 400

    challenge = _pop_webauthn_challenge(
        "authenticate", g.session.pending_user_id
    )
    if challenge is None:
        return jsonify(error="Passkey challenge expired. Try again."), 400

    try:
        credential_id = base64url_to_bytes(credential.get("rawId", ""))
    except (ValueError, TypeError, binascii.Error):
        return jsonify(error="Invalid passkey response."), 400

    conn = get_db()
    row = conn.execute(
        """
        SELECT * FROM passkeys
        WHERE credential_id = ? AND user_id = ?
        """,
        (credential_id, g.session.pending_user_id),
    ).fetchone()
    if row is None:
        return jsonify(error="Passkey could not be verified."), 400

    try:
        verified = verify_authentication_response(
            credential=credential,
            expected_challenge=challenge,
            expected_rp_id=_webauthn_rp_id(),
            expected_origin=_webauthn_origin(),
            credential_public_key=row["public_key"],
            credential_current_sign_count=row["sign_count"],
            require_user_verification=True,
        )
    except WebAuthnException:
        return jsonify(error="Passkey could not be verified."), 400

    if (
        row["sign_count"] > 0
        and verified.new_sign_count > 0
        and verified.new_sign_count <= row["sign_count"]
    ):
        return jsonify(error="Passkey could not be verified."), 400

    conn.execute(
        "UPDATE passkeys SET sign_count = ?, last_used_at = ? WHERE id = ?",
        (
            max(row["sign_count"], verified.new_sign_count),
            _utc_now(),
            row["id"],
        ),
    )
    conn.commit()
    _complete_pending_login()
    return jsonify(ok=True, redirect=url_for("main.index"))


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


@bp.get("/account")
@login_required
def account():
    return render_template("account.html", **_account_context())


@bp.post("/account/passkeys/options")
@login_required
def passkey_registration_options():
    if not WEBAUTHN_AVAILABLE:
        return jsonify(error="Passkeys are not available on this server."), 503

    rows = get_db().execute(
        "SELECT credential_id, transports FROM passkeys WHERE user_id = ?",
        (g.user_id,),
    ).fetchall()
    options = generate_registration_options(
        rp_id=_webauthn_rp_id(),
        rp_name="todothing",
        user_name=g.username,
        user_id=f"todothing:{g.user_id}".encode("ascii"),
        user_display_name=g.username,
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.PREFERRED,
            user_verification=UserVerificationRequirement.REQUIRED,
        ),
        exclude_credentials=_passkey_descriptors(rows),
    )
    _set_webauthn_challenge("register", g.user_id, options.challenge)
    return current_app.response_class(
        options_to_json(options), mimetype="application/json"
    )


@bp.post("/account/passkeys/verify")
@login_required
def passkey_registration_verify():
    if not WEBAUTHN_AVAILABLE:
        return jsonify(error="Passkeys are not available on this server."), 503

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error="Invalid passkey response."), 400
    credential = data.get("credential")
    if not isinstance(credential, dict):
        return jsonify(error="Invalid passkey response."), 400
    name = data.get("name", "Passkey")
    name = name.strip()[:MAX_PASSKEY_NAME_CHARS] if isinstance(name, str) else ""
    name = name or "Passkey"

    challenge = _pop_webauthn_challenge("register", g.user_id)
    if challenge is None:
        return jsonify(error="Passkey challenge expired. Try again."), 400

    try:
        verified = verify_registration_response(
            credential=credential,
            expected_challenge=challenge,
            expected_rp_id=_webauthn_rp_id(),
            expected_origin=_webauthn_origin(),
            require_user_verification=True,
        )
    except WebAuthnException:
        return jsonify(error="Passkey could not be verified."), 400

    transports = []
    credential_response = credential.get("response")
    if isinstance(credential_response, dict):
        raw_transports = credential_response.get("transports")
        if isinstance(raw_transports, list):
            valid_transports = {item.value for item in AuthenticatorTransport}
            transports = [
                item
                for item in raw_transports
                if isinstance(item, str) and item in valid_transports
            ]

    conn = get_db()
    try:
        conn.execute(
            """
            INSERT INTO passkeys (
                user_id, credential_id, public_key, sign_count,
                transports, name, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                g.user_id,
                verified.credential_id,
                verified.credential_public_key,
                verified.sign_count,
                json.dumps(transports),
                name,
                _utc_now(),
            ),
        )
    except sqlite3.IntegrityError:
        conn.rollback()
        return jsonify(error="That passkey is already registered."), 409

    recovery_codes = _ensure_recovery_codes(g.user_id)
    conn.commit()
    if recovery_codes:
        g.session.recovery_codes_once = recovery_codes
    return jsonify(ok=True, reload=True)


@bp.post("/account/passkeys/<int:passkey_id>/delete")
@login_required
def delete_passkey(passkey_id: int):
    row = get_db().execute(
        "SELECT id FROM passkeys WHERE id = ? AND user_id = ?",
        (passkey_id, g.user_id),
    ).fetchone()
    if row is None:
        abort(404)

    conn = get_db()
    conn.execute(
        "DELETE FROM passkeys WHERE id = ? AND user_id = ?",
        (passkey_id, g.user_id),
    )
    totp = conn.execute(
        "SELECT totp_secret_ciphertext FROM users WHERE id = ?", (g.user_id,)
    ).fetchone()
    if not _has_passkeys(g.user_id) and totp["totp_secret_ciphertext"] is None:
        conn.execute(
            "DELETE FROM recovery_codes WHERE user_id = ?", (g.user_id,)
        )
    conn.commit()
    _flash("success", "Passkey removed.")
    return redirect(url_for("main.account"))


@bp.post("/account/totp/setup")
@login_required
def setup_totp():
    row = get_db().execute(
        "SELECT totp_secret_ciphertext FROM users WHERE id = ?", (g.user_id,)
    ).fetchone()
    if row["totp_secret_ciphertext"] is not None:
        _flash("error", "Two-factor authentication is already enabled.")
        return redirect(url_for("main.account"))

    g.session.pending_totp_secret = generate_secret()
    g.session.pending_totp_created_at = time.time()
    return redirect(url_for("main.account"))


@bp.post("/account/totp/cancel")
@login_required
def cancel_totp_setup():
    _clear_totp_setup()
    _flash("success", "Two-factor setup cancelled.")
    return redirect(url_for("main.account"))


@bp.post("/account/totp/enable")
@login_required
def enable_totp():
    row = get_db().execute(
        "SELECT * FROM users WHERE id = ?", (g.user_id,)
    ).fetchone()
    if row["totp_secret_ciphertext"] is not None:
        _clear_totp_setup()
        _flash("error", "Two-factor authentication is already enabled.")
        return redirect(url_for("main.account"))

    secret = _pending_totp_setup()
    if secret is None:
        _flash("error", "The two-factor setup expired. Start again.")
        return redirect(url_for("main.account"))

    code = request.form.get("code", "").strip()
    if verify_totp(secret, code) is None:
        _flash("error", "Invalid authentication code. Try the current code.")
        return redirect(url_for("main.account"))

    nonce, ciphertext = _encrypt_totp_secret(g.session.key, g.user_id, secret)
    conn = get_db()
    existing_codes = conn.execute(
        "SELECT 1 FROM recovery_codes WHERE user_id = ? LIMIT 1", (g.user_id,)
    ).fetchone()
    recovery_codes = [] if existing_codes else generate_recovery_codes()
    conn.execute(
        """
        UPDATE users
        SET totp_secret_nonce = ?, totp_secret_ciphertext = ?,
            totp_enabled_at = ?, totp_last_counter = NULL
        WHERE id = ?
        """,
        (nonce, ciphertext, _utc_now(), g.user_id),
    )
    if recovery_codes:
        conn.execute("DELETE FROM recovery_codes WHERE user_id = ?", (g.user_id,))
        for code in recovery_codes:
            conn.execute(
                "INSERT INTO recovery_codes (user_id, code_hash) VALUES (?, ?)",
                (g.user_id, hash_recovery_code(g.user_id, code)),
            )
    conn.commit()
    _store().destroy_user_sessions(g.user_id, keep=g.session_token)
    _clear_totp_setup()
    g.session.recovery_codes_once = recovery_codes
    _flash("success", "Two-factor authentication enabled.")
    return redirect(url_for("main.account"))


@bp.post("/account/totp/disable")
@login_required
def disable_totp():
    password = request.form.get("password", "")
    row = get_db().execute(
        "SELECT * FROM users WHERE id = ?", (g.user_id,)
    ).fetchone()
    key = unlock(
        password,
        row["salt"],
        _kdf_params_from_row(row),
        row["verifier"],
    )
    if key is None:
        _flash("error", "Invalid password.")
        return redirect(url_for("main.account"))

    conn = get_db()
    conn.execute(
        """
        UPDATE users
        SET totp_secret_nonce = NULL, totp_secret_ciphertext = NULL,
            totp_enabled_at = NULL, totp_last_counter = NULL
        WHERE id = ?
        """,
        (g.user_id,),
    )
    if not _has_passkeys(g.user_id):
        conn.execute(
            "DELETE FROM recovery_codes WHERE user_id = ?", (g.user_id,)
        )
    conn.commit()
    _store().destroy_user_sessions(g.user_id, keep=g.session_token)
    _clear_totp_setup()
    _flash("success", "Two-factor authentication disabled.")
    return redirect(url_for("main.account"))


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
