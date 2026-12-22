import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "totp_cli.py"

_spec = importlib.util.spec_from_file_location("totp_cli", SCRIPT)
totp_cli = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(totp_cli)

# RFC 6238 test secrets: the ASCII string "12345678901234567890".
RFC_SECRET_BASE32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
RFC_SECRET_HEX = "3132333435363738393031323334353637383930"
RFC_SECRET_RAW = "12345678901234567890"


def test_rfc6238_sha1_vectors():
    vectors = {
        59: "94287082",
        1111111109: "07081804",
        1111111111: "14050471",
        1234567890: "89005924",
        2000000000: "69279037",
        20000000000: "65353130",
    }
    for timestamp, expected in vectors.items():
        entries = totp_cli.generate(RFC_SECRET_BASE32, at_time=timestamp, digits=8)
        assert entries[0]["code"] == expected


# RFC 6238 uses a longer secret for each stronger hash.
RFC_SECRETS = {
    "SHA256": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA====",
    "SHA512": (
        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        "GEZDGNA="
    ),
}


@pytest.mark.parametrize(
    ("algorithm", "timestamp", "expected"),
    [
        ("SHA256", 59, "46119246"),
        ("SHA256", 1111111109, "68084774"),
        ("SHA512", 59, "90693936"),
        ("SHA512", 1111111109, "25091201"),
    ],
)
def test_rfc6238_other_algorithms(algorithm, timestamp, expected):
    entries = totp_cli.generate(
        RFC_SECRETS[algorithm], at_time=timestamp, digits=8, algorithm=algorithm
    )
    assert entries[0]["code"] == expected


def test_seed_formats_decode_to_same_key():
    assert totp_cli.decode_seed(RFC_SECRET_BASE32) == b"12345678901234567890"
    assert totp_cli.decode_seed(RFC_SECRET_HEX, "hex") == b"12345678901234567890"
    assert totp_cli.decode_seed(RFC_SECRET_RAW, "raw") == b"12345678901234567890"
    # Unpadded / spaced Base32 (as displayed by authenticator apps) works too.
    assert totp_cli.decode_seed("gezdgnbv gy3tqojq") == b"1234567890"


def test_count_steps_through_periods():
    entries = totp_cli.generate(RFC_SECRET_BASE32, at_time=59, count=2, digits=8)
    assert [e["counter"] for e in entries] == [1, 2]
    assert [e["timestamp"] for e in entries] == [30, 60]
    assert entries[0]["code"] == "94287082"


def test_invalid_seed_rejected():
    with pytest.raises(ValueError):
        totp_cli.decode_seed("not!base32")
    with pytest.raises(ValueError):
        totp_cli.decode_seed("abc", "hex")


def test_cli_plain_output():
    result = subprocess.run(
        [sys.executable, str(SCRIPT), RFC_SECRET_BASE32,
         "--digits", "8", "--at", "59"],
        capture_output=True, text=True, check=True,
    )
    assert result.stdout == "94287082\n"


def test_cli_json_output():
    result = subprocess.run(
        [sys.executable, str(SCRIPT), RFC_SECRET_RAW,
         "--format", "raw", "--digits", "8", "--at", "59", "--json"],
        capture_output=True, text=True, check=True,
    )
    (entry,) = json.loads(result.stdout)
    assert entry["code"] == "94287082"
    assert entry["algorithm"] == "SHA1"
    assert entry["counter"] == 1


def test_cli_invalid_seed_exits_nonzero():
    result = subprocess.run(
        [sys.executable, str(SCRIPT), "!!!"],
        capture_output=True, text=True,
    )
    assert result.returncode != 0
    assert "Base32" in result.stderr
