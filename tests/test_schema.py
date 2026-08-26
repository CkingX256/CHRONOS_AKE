from chronos.cbor import dumps, loads
from chronos.protocol import FastContext, MAX_UDP_OBJECT_BYTES
from chronos.schema import DOMAIN_TAGS, FIXED_BYTE_LENGTHS, SCHEMA_VERSION
import pytest


def test_deterministic_cbor_vector():
    value = ["CHRONOS", 1, b"\x00\x01", 24, [3, 2, 1]]
    expected = bytes.fromhex("85674348524f4e4f5301420001181883030201")
    assert dumps(value) == expected
    assert loads(expected) == value


def test_canonical_map_order():
    assert dumps({"aa": 1, "b": 2}) == bytes.fromhex("a261620262616101")


def test_fast_context_is_small_and_anchor_bound():
    context = FastContext(b"p" * 32, 7, b"a" * 32, 9, "A2B", "telemetry", 11)
    encoded = dumps(context.body())
    assert b"a" * 32 in encoded
    assert len(encoded) < MAX_UDP_OBJECT_BYTES


def test_machine_schema_constants_and_lengths_are_enforced():
    assert SCHEMA_VERSION == 1
    assert DOMAIN_TAGS["udp"] == "CHRONOS-UDP"
    assert FIXED_BYTE_LENGTHS["ed25519_signature"] == 64
    with pytest.raises(ValueError, match="pair_id"):
        FastContext(b"short", 1, b"a" * 32, 1, "A2B", "x", 1)


def test_committed_vectors_match_generator():
    import subprocess
    import sys
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    vector_path = root / "reference" / "test_vectors.json"
    before = vector_path.read_bytes()
    cp = subprocess.run([sys.executable, str(root / "reference" / "generate_test_vectors.py")], cwd=root, capture_output=True)
    assert cp.returncode == 0, cp.stderr.decode(errors="replace")
    assert vector_path.read_bytes() == before
