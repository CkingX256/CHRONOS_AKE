"""Concrete primitives and domain-separated constructors for CHRONOS-AKE."""

from __future__ import annotations

import hashlib

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .cbor import dumps
from .schema import DOMAIN_TAGS, SCHEMA_VERSION


def canonical_hash(tag: str, *parts: object) -> bytes:
    return hashlib.sha256(dumps([tag, SCHEMA_VERSION, *parts])).digest()


def hkdf(ikm: bytes, salt: bytes, info: list[object], length: int = 32) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=salt,
        info=dumps(info),
    ).derive(ikm)


def raw_ed_public(key: Ed25519PublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def raw_x_public(key: X25519PublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def ed_public(raw: bytes) -> Ed25519PublicKey:
    return Ed25519PublicKey.from_public_bytes(raw)


def x_public(raw: bytes) -> X25519PublicKey:
    return X25519PublicKey.from_public_bytes(raw)


def wrap_share(
    share: bytes,
    recipient_public: bytes,
    intent_id: bytes,
    authority_id: int,
    role: str,
    aad: bytes,
) -> tuple[bytes, bytes, bytes]:
    ephemeral = X25519PrivateKey.generate()
    shared = ephemeral.exchange(x_public(recipient_public))
    key = hkdf(
        shared,
        intent_id,
        [DOMAIN_TAGS["qer_wrap"], SCHEMA_VERSION, authority_id, role],
    )
    import os

    nonce = os.urandom(12)
    ciphertext = ChaCha20Poly1305(key).encrypt(nonce, share, aad)
    return raw_x_public(ephemeral.public_key()), nonce, ciphertext


def unwrap_share(
    wrapped: tuple[bytes, bytes, bytes],
    recipient_private: X25519PrivateKey,
    intent_id: bytes,
    authority_id: int,
    role: str,
    aad: bytes,
) -> bytes:
    ephemeral, nonce, ciphertext = wrapped
    shared = recipient_private.exchange(x_public(ephemeral))
    key = hkdf(
        shared,
        intent_id,
        [DOMAIN_TAGS["qer_wrap"], SCHEMA_VERSION, authority_id, role],
    )
    return ChaCha20Poly1305(key).decrypt(nonce, ciphertext, aad)
