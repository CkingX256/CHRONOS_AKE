"""Canonical wire envelope shared by Mininet processes and reference code."""
from __future__ import annotations

import hashlib
import sys
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT / "reference"))
from chronos.cbor import dumps, loads  # noqa: E402
from chronos.schema import MAX_UDP_OBJECT_BYTES, SCHEMA_VERSION, UDP_TAG  # noqa: E402

MAX_OBJECT_BYTES = MAX_UDP_OBJECT_BYTES


def encode(kind: str, object_id: bytes, body: object) -> bytes:
    wire = dumps([UDP_TAG, SCHEMA_VERSION, kind, object_id, body])
    if len(wire) > MAX_OBJECT_BYTES:
        raise ValueError(f"UDP object is {len(wire)} bytes; limit is {MAX_OBJECT_BYTES}")
    return wire


def decode(wire: bytes) -> tuple[str, bytes, object]:
    if len(wire) > MAX_OBJECT_BYTES:
        raise ValueError("oversize UDP object")
    value = loads(wire)
    if not isinstance(value, list) or len(value) != 5 or value[:2] != [UDP_TAG, SCHEMA_VERSION]:
        raise ValueError("invalid CHRONOS UDP envelope")
    kind, object_id, body = value[2:]
    if not isinstance(kind, str) or not isinstance(object_id, bytes):
        raise ValueError("invalid envelope field types")
    return kind, object_id, body


def object_id(experiment_id: str, run_seed: int, session: int, stage: str) -> bytes:
    material = f"{experiment_id}|{run_seed}|{session}|{stage}".encode()
    return hashlib.sha256(material).digest()[:16]
