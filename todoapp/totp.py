"""RFC 6238 TOTP and recovery-code helpers."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import os
import re
import secrets
import struct
import time
from urllib.parse import quote, urlencode

SECRET_BYTES = 20
DIGITS = 6
PERIOD = 30
RECOVERY_CODE_COUNT = 10


def generate_secret() -> str:
    return base64.b32encode(os.urandom(SECRET_BYTES)).decode("ascii").rstrip("=")


def normalize_secret(secret: str) -> str:
    cleaned = re.sub(r"[\s-]+", "", secret).upper()
    padding = (-len(cleaned)) % 8
    return cleaned + ("=" * padding)


def _hotp(secret: str, counter: int, digits: int = DIGITS) -> str:
    key = base64.b32decode(normalize_secret(secret), casefold=True)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return f"{value % (10 ** digits):0{digits}d}"


def totp(
    secret: str,
    at_time: float | None = None,
    period: int = PERIOD,
    digits: int = DIGITS,
) -> str:
    timestamp = time.time() if at_time is None else at_time
    return _hotp(secret, int(timestamp) // period, digits)


def verify_totp(
    secret: str,
    code: str,
    at_time: float | None = None,
    window: int = 1,
    period: int = PERIOD,
    digits: int = DIGITS,
) -> int | None:
    """Return the matched time counter, or None."""
    candidate = re.sub(r"\s+", "", str(code))
    if not candidate.isdigit() or len(candidate) != digits:
        return None
    timestamp = time.time() if at_time is None else at_time
    counter = int(timestamp) // period
    for offset in range(-window, window + 1):
        candidate_counter = counter + offset
        if candidate_counter < 0:
            continue
        try:
            expected = _hotp(secret, candidate_counter, digits)
        except (binascii.Error, ValueError):
            return None
        if hmac.compare_digest(expected, candidate):
            return candidate_counter
    return None


def provisioning_uri(secret: str, username: str, issuer: str = "todothing") -> str:
    label = quote(f"{issuer}:{username}")
    query = urlencode(
        {
            "secret": normalize_secret(secret).rstrip("="),
            "issuer": issuer,
            "algorithm": "SHA1",
            "digits": DIGITS,
            "period": PERIOD,
        }
    )
    return f"otpauth://totp/{label}?{query}"


def generate_recovery_codes(count: int = RECOVERY_CODE_COUNT) -> list[str]:
    codes: set[str] = set()
    while len(codes) < count:
        raw = secrets.token_hex(16).upper()
        codes.add(f"{raw[:4]}-{raw[4:8]}-{raw[8:12]}-{raw[12:16]}-{raw[16:20]}-{raw[20:24]}-{raw[24:28]}-{raw[28:]}")
    return sorted(codes)


def normalize_recovery_code(code: str) -> str:
    return re.sub(r"[^A-Za-z0-9]", "", code).upper()


def hash_recovery_code(user_id: int, code: str) -> bytes:
    normalized = normalize_recovery_code(code)
    return hashlib.sha256(
        f"todothing-recovery-v1:{user_id}:{normalized}".encode("ascii")
    ).digest()
