#!/usr/bin/env python3
"""Generate deterministic canonical-CBOR/QER/Fast schema test vectors."""
from __future__ import annotations

import json
from pathlib import Path

from chronos.cbor import dumps
from chronos.crypto import canonical_hash
from chronos.protocol import FastContext, RecoveryIntent, ShareRecord, derive_qer_root, qer_manifest_id
from chronos.schema import DOMAIN_TAGS

HERE = Path(__file__).resolve().parent


def hx(value: bytes) -> str:
    return value.hex()


pair = bytes(range(32))
anchor = bytes(range(32, 64))
intent = RecoveryIntent(pair, 7, anchor, 100, 200, bytes(range(64, 96)), bytes(range(96, 128)), (1, 2, 3))
records = tuple(
    ShareRecord(
        authority_id, intent,
        canonical_hash(DOMAIN_TAGS["qer_share_commit"], bytes([authority_id]) * 32),
        (bytes([authority_id]) * 32, bytes([10 + authority_id]) * 12, bytes([20 + authority_id]) * 48),
        (bytes([30 + authority_id]) * 32, bytes([40 + authority_id]) * 12, bytes([50 + authority_id]) * 48),
    )
    for authority_id in intent.ordered_authority_ids
)
manifest = qer_manifest_id(intent, records)
shares = tuple(bytes([authority_id]) * 32 for authority_id in intent.ordered_authority_ids)
fast = FastContext(pair, 7, anchor, 123, "A2B", "telemetry", 42)
vectors = {
    "schema_version": 1,
    "intent_cbor_hex": hx(dumps(intent.body())),
    "intent_id_hex": hx(intent.intent_id),
    "record_cbor_hex": [hx(dumps(record.body())) for record in records],
    "record_digest_hex": [hx(record.digest) for record in records],
    "manifest_id_hex": hx(manifest),
    "ordered_root_hex": hx(derive_qer_root(intent, manifest, records, shares)),
    "fast_context_cbor_hex": hx(dumps(fast.body())),
    "fast_context_hash_hex": hx(canonical_hash("CHRONOS-FAST-CONTEXT-ID", fast.body())),
}
(HERE / "test_vectors.json").write_bytes((json.dumps(vectors, indent=2) + "\n").encode("utf-8"))
print("wrote", HERE / "test_vectors.json")
