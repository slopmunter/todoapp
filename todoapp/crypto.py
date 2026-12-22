"""Password-based key derivation and authenticated encryption for todo entries.

Design
------
* A random 128-bit salt is generated for every user.
* Argon2id turns the login password into a 32-byte master value.
* HKDF splits that master into:
    - a verifier, stored in SQLite to check the password at login, and
    - an AES-256-GCM key, which is never written to disk.
* Each todo is a JSON document encrypted with AES-256-GCM using a fresh
  random 96-bit nonce. The user id and todo id are authenticated as AAD, so
  ciphertext cannot be moved between rows or users.
"""

from __future__ import annotations

import hmac
import json
import os
from dataclasses import dataclass

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

SALT_SIZE = 16
KEY_SIZE = 32
NONCE_SIZE = 12
KDF_VERSION = 1

# OWASP-style Argon2id defaults. They are stored per user so they can be
# raised later without making existing accounts unreadable.
DEFAULT_TIME_COST = 3
DEFAULT_MEMORY_COST = 64 * 1024  # KiB
DEFAULT_PARALLELISM = 4


class DecryptionError(Exception):
    """Ciphertext could not be authenticated and decrypted."""


class TodoDecryptionError(DecryptionError):
    """A todo could not be authenticated and decrypted."""


@dataclass(frozen=True)
class KdfParams:
    time_cost: int = DEFAULT_TIME_COST
    memory_cost: int = DEFAULT_MEMORY_COST
    parallelism: int = DEFAULT_PARALLELISM
    version: int = KDF_VERSION


def new_salt() -> bytes:
    return os.urandom(SALT_SIZE)


def derive_master(password: str, salt: bytes, params: KdfParams) -> bytes:
    """Run the deliberately expensive password KDF."""
    return hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=salt,
        time_cost=params.time_cost,
        memory_cost=params.memory_cost,
        parallelism=params.parallelism,
        hash_len=KEY_SIZE,
        type=Type.ID,
    )


def _expand(master: bytes, salt: bytes, purpose: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        info=purpose,
    ).derive(master)


def derive_keys(password: str, salt: bytes, params: KdfParams) -> tuple[bytes, bytes]:
    """Return (verifier, encryption_key) for a password and salt."""
    master = derive_master(password, salt, params)
    verifier = _expand(master, salt, b"todothing auth verifier v1")
    encryption_key = _expand(master, salt, b"todothing todo encryption v1")
    return verifier, encryption_key


def new_credentials(password: str, params: KdfParams) -> tuple[bytes, bytes, bytes]:
    """Create (salt, verifier, encryption_key) for a new account."""
    salt = new_salt()
    verifier, encryption_key = derive_keys(password, salt, params)
    return salt, verifier, encryption_key


def unlock(
    password: str,
    salt: bytes,
    params: KdfParams,
    expected_verifier: bytes,
) -> bytes | None:
    """Return the todo key when the password is correct, else None."""
    verifier, encryption_key = derive_keys(password, salt, params)
    if not hmac.compare_digest(verifier, expected_verifier):
        return None
    return encryption_key


def burn_password_check(password: str, params: KdfParams) -> None:
    """Spend the same work as a real login when the username does not exist."""
    derive_master(password, b"\x00" * SALT_SIZE, params)


def encrypt_bytes(key: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
    """Encrypt arbitrary bytes with AES-256-GCM, returning (nonce, ciphertext)."""
    nonce = os.urandom(NONCE_SIZE)
    return nonce, AESGCM(key).encrypt(nonce, plaintext, aad)


def decrypt_bytes(
    key: bytes,
    nonce: bytes,
    ciphertext: bytes,
    aad: bytes,
) -> bytes:
    """Authenticate and decrypt bytes produced by encrypt_bytes."""
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except (InvalidTag, ValueError) as exc:
        raise DecryptionError("authenticated decryption failed") from exc


def _todo_aad(user_id: int, todo_id: str) -> bytes:
    return f"todothing/todo/v1/{user_id}/{todo_id}".encode("ascii")


def encrypt_todo(
    key: bytes,
    user_id: int,
    todo_id: str,
    payload: dict,
) -> tuple[bytes, bytes]:
    """Encrypt a todo payload, returning (nonce, ciphertext)."""
    nonce = os.urandom(NONCE_SIZE)
    plaintext = json.dumps(
        payload,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, _todo_aad(user_id, todo_id))
    return nonce, ciphertext


def decrypt_todo(
    key: bytes,
    user_id: int,
    todo_id: str,
    nonce: bytes,
    ciphertext: bytes,
) -> dict:
    """Authenticate and decrypt one todo payload."""
    try:
        plaintext = AESGCM(key).decrypt(
            nonce,
            ciphertext,
            _todo_aad(user_id, todo_id),
        )
    except (InvalidTag, ValueError) as exc:
        raise TodoDecryptionError("todo authentication failed") from exc

    try:
        payload = json.loads(plaintext.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise TodoDecryptionError("todo payload is not valid JSON") from exc

    if not isinstance(payload, dict):
        raise TodoDecryptionError("todo payload is not an object")
    return payload
