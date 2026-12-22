"""In-memory, server-side sessions.

The todo encryption key deliberately lives only in this process. Restarting
the container logs everybody out; nothing key-related is ever persisted.
"""

from __future__ import annotations

import secrets
import threading
import time
from dataclasses import dataclass, field

SESSION_TOKEN_BYTES = 32


@dataclass
class Session:
    token: str
    user_id: int | None
    username: str | None
    key: bytes | None
    csrf: str
    created_at: float
    expires_at: float
    flashes: list[tuple[str, str]] = field(default_factory=list)
    pending_user_id: int | None = None
    pending_username: str | None = None
    pending_key: bytes | None = None
    pending_expires: float = 0.0
    pending_attempts: int = 0
    pending_totp_secret: str | None = None
    pending_totp_created_at: float = 0.0
    recovery_codes_once: list[str] = field(default_factory=list)
    webauthn_challenge: bytes | None = None
    webauthn_flow: str | None = None
    webauthn_user_id: int | None = None
    webauthn_expires: float = 0.0

    @property
    def authenticated(self) -> bool:
        return self.user_id is not None and self.key is not None


class SessionStore:
    def __init__(
        self,
        auth_ttl: int,
        anon_ttl: int,
        max_sessions: int = 10_000,
    ) -> None:
        if auth_ttl < 1 or anon_ttl < 1 or max_sessions < 1:
            raise ValueError("session limits must be positive")
        self.auth_ttl = auth_ttl
        self.anon_ttl = anon_ttl
        self.max_sessions = max_sessions
        self._sessions: dict[str, Session] = {}
        self._lock = threading.RLock()

    def _purge_expired_locked(self, now: float) -> None:
        expired = [
            token for token, session in self._sessions.items()
            if session.expires_at <= now
        ]
        for token in expired:
            del self._sessions[token]

    def _make_room_locked(self) -> None:
        while len(self._sessions) >= self.max_sessions:
            # Evict anonymous sessions before logged-in ones so a flood of
            # unauthenticated requests cannot kick users out.
            anonymous = [
                session for session in self._sessions.values()
                if session.user_id is None
            ]
            pool = anonymous or list(self._sessions.values())
            oldest = min(pool, key=lambda session: session.created_at)
            del self._sessions[oldest.token]

    def create(
        self,
        user_id: int | None = None,
        username: str | None = None,
        key: bytes | None = None,
    ) -> Session:
        now = time.time()
        ttl = self.auth_ttl if user_id is not None else self.anon_ttl
        with self._lock:
            self._purge_expired_locked(now)
            self._make_room_locked()
            session = Session(
                token=secrets.token_urlsafe(SESSION_TOKEN_BYTES),
                user_id=user_id,
                username=username,
                key=key,
                csrf=secrets.token_urlsafe(32),
                created_at=now,
                expires_at=now + ttl,
            )
            self._sessions[session.token] = session
            return session

    def get(self, token: str | None) -> Session | None:
        if not token:
            return None
        now = time.time()
        with self._lock:
            session = self._sessions.get(token)
            if session is None:
                return None
            if session.expires_at <= now:
                del self._sessions[token]
                return None
            return session

    def destroy(self, token: str | None) -> None:
        if not token:
            return
        with self._lock:
            self._sessions.pop(token, None)

    def destroy_user_sessions(self, user_id: int, keep: str | None = None) -> None:
        with self._lock:
            tokens = [
                token for token, session in self._sessions.items()
                if session.user_id == user_id and token != keep
            ]
            for token in tokens:
                del self._sessions[token]

    def update_key(self, token: str, key: bytes) -> None:
        with self._lock:
            session = self._sessions.get(token)
            if session is not None:
                session.key = key

    def add_flash(self, token: str | None, category: str, message: str) -> None:
        if not token:
            return
        with self._lock:
            session = self._sessions.get(token)
            if session is not None:
                session.flashes.append((category, message))
                del session.flashes[:-20]

    def pop_flashes(self, token: str | None) -> list[tuple[str, str]]:
        if not token:
            return []
        with self._lock:
            session = self._sessions.get(token)
            if session is None:
                return []
            flashes = session.flashes
            session.flashes = []
            return flashes
