#!/usr/bin/env python3
"""Independent namespace process that receives protocol objects over UDP."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import socket
import time

from transport import UDPTransport
from chronos.cbor import dumps
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

running = True


def stop(_signum, _frame):
    global running
    running = False


def deterministic_bytes(seed: int, session: int, label: str, length: int) -> bytes:
    output = b""; counter = 0
    while len(output) < length:
        output += hashlib.sha256(f"{seed}|{session}|{label}|{counter}".encode()).digest(); counter += 1
    return output[:length]


def validate_crypto(kind: str, body: object, seed: int, profile: str) -> None:
    if kind == "FAST":
        if not isinstance(body, list) or len(body) != 3:
            raise ValueError("invalid compact Fast object")
        context, nonce, ciphertext = body
        session = int(context[-1])
        key = deterministic_bytes(seed, 0, "aead-key", 32)
        aad = dumps(["CHRONOS-FAST-DATA", 1, profile, kind, context])
        ChaCha20Poly1305(key).decrypt(nonce, ciphertext, aad)
        return
    if kind.startswith("STRONG") or kind in {"M1", "M2", "FINALA"} or kind.startswith("VOTE") or kind == "INSTALL":
        if not isinstance(body, list) or len(body) != 3:
            raise ValueError("invalid signed control object")
        signed, signature, public = body
        Ed25519PublicKey.from_public_bytes(public).verify(signature, dumps(signed))
        return
    if kind.startswith("REC"):
        if not isinstance(body, list) or len(body) != 4 or body[:2] != ["CHRONOS-QER-SIGNED-RECORD", 1]:
            raise ValueError("invalid signed QER record")
        signing = Ed25519PrivateKey.from_private_bytes(deterministic_bytes(seed, 0, "signing-key", 32))
        signing.public_key().verify(body[3], dumps(body[2]))
        return
    raise ValueError("unsupported cryptographic object kind")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--name", required=True)
    parser.add_argument("--port", type=int, default=47000)
    parser.add_argument("--log", type=Path, required=True)
    parser.add_argument("--seed", type=int)
    parser.add_argument("--profile")
    parser.add_argument("--validate-crypto", action="store_true")
    args = parser.parse_args()
    args.log.parent.mkdir(parents=True, exist_ok=True)
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    transport = UDPTransport(("0.0.0.0", args.port), timeout=0.2)
    with args.log.open("a", encoding="utf-8", buffering=1) as log:
        log.write(json.dumps({"event": "ready", "name": args.name, "pid": os.getpid(), "netns": os.readlink("/proc/self/ns/net"), "monotonic_ns": time.monotonic_ns()}) + "\n")
        while running:
            try:
                kind, oid, body, peer, duplicate = transport.receive()
            except socket.timeout:
                continue
            except ValueError as exc:
                log.write(json.dumps({"event": "reject", "reason": str(exc), "monotonic_ns": time.monotonic_ns()}) + "\n")
                continue
            received_ns = time.monotonic_ns()
            if args.validate_crypto:
                try:
                    validate_crypto(kind, body, args.seed, args.profile)
                except Exception as exc:
                    log.write(json.dumps({"event": "reject", "reason": f"crypto:{exc}", "monotonic_ns": time.monotonic_ns()}) + "\n")
                    continue
            transport.ack(peer, oid, duplicate)
            usage = resource.getrusage(resource.RUSAGE_SELF)
            log.write(json.dumps({
                "event": "receive", "kind": kind, "object_id": oid.hex(), "duplicate": duplicate,
                "crypto_valid": bool(args.validate_crypto),
                "body_size": len(repr(body)), "monotonic_ns": received_ns,
                "cpu_user_seconds": usage.ru_utime, "cpu_system_seconds": usage.ru_stime,
                "metrics": transport.metric_dict(),
            }, sort_keys=True) + "\n")
        log.write(json.dumps({"event": "stopped", "metrics": transport.metric_dict(), "monotonic_ns": time.monotonic_ns()}) + "\n")
    transport.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
