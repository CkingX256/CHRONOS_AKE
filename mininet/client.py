#!/usr/bin/env python3
"""UDP client process executed inside host A's namespace."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import resource
import time

from messages import encode, object_id
from transport import UDPTransport
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives import serialization
from chronos.cbor import dumps

STAGES = {
    "CHRONOS_FAST": ("FAST",),
    "CHRONOS_SYNC": ("M1", "M2", "FINALA"),
    "CHRONOS_QER": ("REC1", "REC2", "REC3", "VOTE1", "VOTE2", "VOTE3", "INSTALL"),
    "ALWAYS_STRONG4": ("STRONG1", "STRONG2", "STRONG3", "STRONG4"),
    "FAST_ONLY_FAIL_CLOSED": ("FAST",),
}


def deterministic_bytes(seed: int, session: int, label: str, length: int) -> bytes:
    output = b""
    counter = 0
    while len(output) < length:
        output += hashlib.sha256(f"{seed}|{session}|{label}|{counter}".encode()).digest()
        counter += 1
    return output[:length]


def crypto_object(profile: str, stage: str, seed: int, session: int, payload_size: int,
                  signing_key: Ed25519PrivateKey, public_key: bytes, aead_key: bytes) -> tuple[object, int]:
    pair = deterministic_bytes(seed, 0, "pair", 32)
    anchor = deterministic_bytes(seed, 0, "anchor", 32)
    application = deterministic_bytes(seed, session, "payload", payload_size)
    if stage == "FAST" or stage.startswith("STRONG"):
        # The benchmark uses compact registered integer enums for direction
        # and action; the seven canonical context fields and their order are
        # unchanged. The lease is prevalidated/cached state, not repeated in
        # this transport-size sweep.
        context = ["CHRONOS-FAST-CONTEXT", 1, pair, 1, anchor, session, 0, 0, session]
        nonce = deterministic_bytes(seed, session, stage + "-nonce", 12)
        aad = dumps(["CHRONOS-FAST-DATA", 1, profile, stage, context])
        ciphertext = ChaCha20Poly1305(aead_key).encrypt(nonce, application, aad)
        if stage == "FAST":
            return [context, nonce, ciphertext], payload_size
        signed = ["CHRONOS-NET-ENCRYPTED", 1, stage, context, nonce, ciphertext]
        return [signed, signing_key.sign(dumps(signed)), public_key], payload_size
    if stage in {"M1", "M2", "FINALA"}:
        tag = {"M1": "CHRONOS-SYNC-M1", "M2": "CHRONOS-SYNC-M2", "FINALA": "CHRONOS-SYNC-FINAL"}[stage]
        body = [tag, 1, pair, anchor, session, deterministic_bytes(seed, session, stage, 32), hashlib.sha256(application).digest()]
        return [body, signing_key.sign(dumps(body)), public_key], 0
    if stage.startswith("REC"):
        authority_id = int(stage[-1]) if stage[-1].isdigit() else 0
        intent = ["CHRONOS-QER-INTENT", 1, pair, 1, anchor, 0, 100, hashlib.sha256(b"auth").digest(), deterministic_bytes(seed, session, "qer-nonce", 32), [1, 2, 3]]
        share = deterministic_bytes(seed, session, stage + "-share", 32)
        record = ["CHRONOS-QER-RECORD", 1, authority_id, intent, hashlib.sha256(dumps(["QER-SHARE-COMMIT", 1, share])).digest(), [public_key[:32], b"n" * 12, b"a" * 48], [public_key[:32], b"m" * 12, b"b" * 48]]
        return ["CHRONOS-QER-SIGNED-RECORD", 1, record, signing_key.sign(dumps(record))], 0
    body = ["CHRONOS-QER-CONTROL", 1, stage, pair, anchor, session, hashlib.sha256(application).digest()]
    return [body, signing_key.sign(dumps(body)), public_key], 0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--address", required=True)
    parser.add_argument("--port", type=int, default=47000)
    parser.add_argument("--experiment", required=True)
    parser.add_argument("--profile", choices=STAGES, required=True)
    parser.add_argument("--seed", type=int, required=True)
    parser.add_argument("--sessions", type=int, required=True)
    parser.add_argument("--payload", type=int, default=256)
    parser.add_argument("--retries", type=int, default=2)
    parser.add_argument("--timeout", type=float, default=0.4)
    parser.add_argument("--raw", type=Path, required=True)
    args = parser.parse_args()
    args.raw.parent.mkdir(parents=True, exist_ok=True)
    transport = UDPTransport(timeout=args.timeout)
    signing_key = Ed25519PrivateKey.from_private_bytes(deterministic_bytes(args.seed, 0, "signing-key", 32))
    public_key = signing_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    aead_key = deterministic_bytes(args.seed, 0, "aead-key", 32)
    with args.raw.open("a", encoding="utf-8", buffering=1) as stream:
        for session in range(args.sessions):
            started = time.monotonic_ns()
            cpu_started = resource.getrusage(resource.RUSAGE_SELF)
            metrics_before = transport.metric_dict()
            stages = []
            ok = True
            application_bytes = 0
            control_bytes = 0
            for stage in STAGES[args.profile]:
                oid = object_id(args.experiment, args.seed, session, stage)
                body, stage_application_bytes = crypto_object(args.profile, stage, args.seed, session, args.payload, signing_key, public_key, aead_key)
                wire = encode(stage, oid, body)
                application_bytes += stage_application_bytes
                control_bytes += len(wire) - stage_application_bytes
                delivered, latency_ms, _ = transport.send_object((args.address, args.port), wire, args.retries)
                stages.append({"stage": stage, "delivered": delivered, "latency_ms": latency_ms, "wire_bytes": len(wire)})
                if not delivered:
                    ok = False
                    break
            cpu_ended = resource.getrusage(resource.RUSAGE_SELF)
            metrics_after = transport.metric_dict()
            session_metrics = {key: metrics_after[key] - metrics_before[key] for key in metrics_after}
            stream.write(json.dumps({
                "experiment": args.experiment, "profile": args.profile, "run_seed": args.seed,
                "session": session, "success": ok, "latency_ms": (time.monotonic_ns() - started) / 1e6,
                "stages": stages, "metrics": transport.metric_dict(),
                "session_metrics": session_metrics,
                "application_payload_bytes": application_bytes,
                "control_object_bytes": control_bytes,
                "cpu_user_seconds": cpu_ended.ru_utime - cpu_started.ru_utime,
                "cpu_system_seconds": cpu_ended.ru_stime - cpu_started.ru_stime,
            }, sort_keys=True) + "\n")
    transport.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
