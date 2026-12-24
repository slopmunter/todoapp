"""Application factory, request security, and configuration."""

from __future__ import annotations

import hmac
import os
import time
from pathlib import Path

from flask import Flask, abort, g, jsonify, render_template, request

from . import db
from .sessions import SessionStore


def _env_bool(name: str, default: bool = False) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__)
    project_root = Path(app.root_path).parent

    app.config.from_mapping(
        DATABASE=os.environ.get(
            "DATABASE_PATH", str(project_root / "data" / "todothing.sqlite3")
        ),
        COOKIE_SECURE=_env_bool("COOKIE_SECURE", False),
        SESSION_HOURS=float(os.environ.get("SESSION_HOURS", "12")),
        ANON_SESSION_MINUTES=float(os.environ.get("ANON_SESSION_MINUTES", "60")),
        ARGON2_TIME_COST=int(os.environ.get("ARGON2_TIME_COST", "3")),
        ARGON2_MEMORY_COST=int(os.environ.get("ARGON2_MEMORY_COST", "65536")),
        ARGON2_PARALLELISM=int(os.environ.get("ARGON2_PARALLELISM", "4")),
        WEBAUTHN_RP_ID=os.environ.get("WEBAUTHN_RP_ID") or None,
        WEBAUTHN_ORIGIN=os.environ.get("WEBAUTHN_ORIGIN") or None,
        SESSION_COOKIE_NAME="todothing_session",
        MAX_CONTENT_LENGTH=1024 * 1024,
    )
    if test_config:
        app.config.update(test_config)

    if app.config["ARGON2_TIME_COST"] < 1:
        raise ValueError("ARGON2_TIME_COST must be at least 1")
    if app.config["ARGON2_MEMORY_COST"] < 8 * 1024:
        raise ValueError("ARGON2_MEMORY_COST must be at least 8192 KiB")
    if app.config["ARGON2_PARALLELISM"] < 1:
        raise ValueError("ARGON2_PARALLELISM must be at least 1")

    db.init_db(app)
    db.init_app(app)

    app.extensions["session_store"] = SessionStore(
        auth_ttl=max(60, int(app.config["SESSION_HOURS"] * 3600)),
        anon_ttl=max(60, int(app.config["ANON_SESSION_MINUTES"] * 60)),
    )

    from .views import bp

    app.register_blueprint(bp)

    @app.before_request
    def load_session():
        g.session = None
        g.session_token = None
        g.user_id = None
        g.username = None
        g.set_session_cookie = False
        g.clear_session_cookie = False

        store: SessionStore = app.extensions["session_store"]
        token = request.cookies.get(app.config["SESSION_COOKIE_NAME"])
        session = store.get(token)

        # Visitors need an anonymous server-side session before they can
        # submit a login/registration form with a synchronizer CSRF token.
        if (
            session is None
            and request.method == "GET"
            and request.endpoint
            not in {
                "static",
                "main.healthz",
                "main.pwa_manifest",
                "main.service_worker",
            }
        ):
            session = store.create()
            g.set_session_cookie = True

        if session is not None:
            g.session = session
            g.session_token = session.token
            g.user_id = session.user_id
            g.username = session.username

    @app.before_request
    def protect_csrf():
        if request.method not in {"POST", "PUT", "PATCH", "DELETE"}:
            return
        session = g.get("session")
        sent = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
        if (
            session is None
            or not sent
            or not hmac.compare_digest(str(sent), session.csrf)
        ):
            abort(
                400,
                description="This form expired or was invalid. Reload the page and try again.",
            )

    @app.after_request
    def finalize_response(response):
        name = app.config["SESSION_COOKIE_NAME"]
        if g.get("clear_session_cookie"):
            response.delete_cookie(name, path="/")
        elif g.get("set_session_cookie") and g.get("session") is not None:
            max_age = max(1, int(g.session.expires_at - time.time()))
            response.set_cookie(
                name,
                g.session.token,
                max_age=max_age,
                httponly=True,
                samesite="Lax",
                secure=bool(app.config["COOKIE_SECURE"]),
                path="/",
            )

        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Permissions-Policy",
            "camera=(), microphone=(), geolocation=(), payment=()",
        )
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "img-src 'self' data:; connect-src 'self'; worker-src 'self'; "
            "manifest-src 'self'; form-action 'self'; base-uri 'none'; "
            "object-src 'none'; frame-ancestors 'none'",
        )
        if request.endpoint in {"main.pwa_manifest", "main.service_worker"}:
            response.headers.setdefault("Cache-Control", "no-cache")
        elif request.endpoint != "static":
            response.headers.setdefault("Cache-Control", "no-store")
        if app.config["COOKIE_SECURE"]:
            response.headers.setdefault(
                "Strict-Transport-Security", "max-age=31536000"
            )
        return response

    @app.context_processor
    def inject_template_globals():
        store: SessionStore = app.extensions["session_store"]
        session = g.get("session")
        flashes = store.pop_flashes(session.token) if session is not None else []
        return {
            "current_username": g.get("username"),
            "csrf_token": session.csrf if session is not None else "",
            "flashes": flashes,
        }

    def error_response(code: int, message: str):
        if request.path.startswith("/api/"):
            return jsonify(error=message), code
        return render_template("error.html", code=code, message=message), code

    @app.errorhandler(400)
    def bad_request(error):
        return error_response(
            400,
            getattr(error, "description", "Bad request."),
        )

    @app.errorhandler(404)
    def not_found(_error):
        return error_response(404, "That page or todo could not be found.")

    @app.errorhandler(413)
    def too_large(_error):
        return error_response(413, "That request was too large.")

    @app.errorhandler(500)
    def server_error(_error):
        return error_response(500, "Something went wrong on the server.")

    return app
