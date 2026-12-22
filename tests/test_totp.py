from todoapp.totp import (
    generate_recovery_codes,
    generate_secret,
    hash_recovery_code,
    normalize_recovery_code,
    provisioning_uri,
    totp,
    verify_totp,
)

RFC_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"


def test_rfc6238_vectors():
    vectors = {
        59: "94287082",
        1111111109: "07081804",
        1111111111: "14050471",
        1234567890: "89005924",
        2000000000: "69279037",
        20000000000: "65353130",
    }
    for timestamp, expected in vectors.items():
        assert totp(RFC_SECRET, at_time=timestamp, digits=8) == expected


def test_verify_totp_window_and_rejection():
    timestamp = 1_700_000_000
    code = totp(RFC_SECRET, at_time=timestamp)
    assert verify_totp(RFC_SECRET, code, at_time=timestamp) is not None
    assert verify_totp(RFC_SECRET, code, at_time=timestamp + 30) is not None
    assert verify_totp(RFC_SECRET, code, at_time=timestamp + 90) is None
    assert verify_totp(RFC_SECRET, "000000", at_time=timestamp) is None
    assert verify_totp(RFC_SECRET, "not-a-code", at_time=timestamp) is None


def test_secret_and_provisioning_uri():
    secret = generate_secret()
    assert len(secret) == 32
    uri = provisioning_uri(secret, "alice@example.com")
    assert uri.startswith("otpauth://totp/")
    assert "issuer=todothing" in uri
    assert "period=30" in uri
    assert secret in uri


def test_recovery_codes_are_unique_and_user_bound():
    codes = generate_recovery_codes()
    assert len(codes) == 10
    assert len(set(codes)) == 10
    normalized = normalize_recovery_code(codes[0].lower().replace("-", " "))
    first = hash_recovery_code(1, normalized)
    second = hash_recovery_code(2, normalized)
    assert first != second
    assert len(first) == 32
