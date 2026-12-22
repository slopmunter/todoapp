import pytest

from todoapp.crypto import (
    KdfParams,
    TodoDecryptionError,
    decrypt_todo,
    derive_keys,
    encrypt_todo,
    new_credentials,
    unlock,
)

PARAMS = KdfParams(time_cost=1, memory_cost=8192, parallelism=1)
PASSWORD = "a long test password"


def test_password_derivation_roundtrip():
    salt, verifier, key = new_credentials(PASSWORD, PARAMS)
    assert unlock(PASSWORD, salt, PARAMS, verifier) == key
    assert unlock("wrong password", salt, PARAMS, verifier) is None

    other_salt, _other_verifier, other_key = new_credentials(PASSWORD, PARAMS)
    assert other_salt != salt
    assert other_key != key


def test_todo_encryption_roundtrip_and_aad_binding():
    _salt, _verifier, key = new_credentials(PASSWORD, PARAMS)
    payload = {
        "title": "Résumé review",
        "notes": "line one\nline two",
        "done": False,
    }
    nonce, ciphertext = encrypt_todo(key, 7, "todo-id", payload)

    assert decrypt_todo(key, 7, "todo-id", nonce, ciphertext) == payload

    with pytest.raises(TodoDecryptionError):
        decrypt_todo(key, 8, "todo-id", nonce, ciphertext)
    with pytest.raises(TodoDecryptionError):
        decrypt_todo(key, 7, "another-id", nonce, ciphertext)

    tampered = bytearray(ciphertext)
    tampered[0] ^= 1
    with pytest.raises(TodoDecryptionError):
        decrypt_todo(key, 7, "todo-id", nonce, bytes(tampered))


def test_todo_encryption_uses_fresh_nonces():
    _salt, _verifier, key = new_credentials(PASSWORD, PARAMS)
    first = encrypt_todo(key, 1, "same-id", {"title": "same"})
    second = encrypt_todo(key, 1, "same-id", {"title": "same"})
    assert first[0] != second[0]
    assert first[1] != second[1]
