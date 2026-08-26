from pathlib import Path
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "mininet"))

from client import STAGES, crypto_object, deterministic_bytes  # noqa: E402
from messages import encode  # noqa: E402
from node import validate_crypto  # noqa: E402


def test_e2_payload_sweep_objects_respect_udp_cap():
    key = Ed25519PrivateKey.from_private_bytes(bytes(32))
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    for payload in (64, 256, 1024):
        body, application_bytes = crypto_object("CHRONOS_FAST", "FAST", 1, 0, payload, key, public, deterministic_bytes(1, 0, "aead-key", 32))
        wire = encode("FAST", bytes(16), body)
        assert application_bytes == payload
        assert len(wire) <= 1200
        validate_crypto("FAST", body, 1, "CHRONOS_FAST")


def test_network_profile_crypto_objects_validate():
    seed = 9
    key = Ed25519PrivateKey.from_private_bytes(bytes(32))
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    # Use the deterministic key expected by the receiver validator.
    key = Ed25519PrivateKey.from_private_bytes(deterministic_bytes(seed, 0, "signing-key", 32))
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    aead = deterministic_bytes(seed, 0, "aead-key", 32)
    for profile, stage in (("CHRONOS_SYNC", "M1"), ("CHRONOS_QER", "REC1"), ("CHRONOS_QER", "VOTE1"), ("ALWAYS_STRONG4", "STRONG1")):
        body, _ = crypto_object(profile, stage, seed, 0, 256, key, public, aead)
        validate_crypto(stage, body, seed, profile)


def test_all_e2_profile_objects_fit_and_validate():
    seed = 12
    key = Ed25519PrivateKey.from_private_bytes(deterministic_bytes(seed, 0, "signing-key", 32))
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    aead = deterministic_bytes(seed, 0, "aead-key", 32)
    for profile in ("CHRONOS_FAST", "CHRONOS_SYNC", "CHRONOS_QER"):
        for payload in (64, 256, 1024):
            for stage in STAGES[profile]:
                body, _ = crypto_object(profile, stage, seed, 0, payload, key, public, aead)
                assert len(encode(stage, bytes(16), body)) <= 1200
                validate_crypto(stage, body, seed, profile)
