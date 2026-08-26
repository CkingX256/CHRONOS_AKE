#!/usr/bin/env python3
"""A endpoint process that sends one persisted protocol object over UDP."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import time

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(PROJECT / "reference"))

from chronos.cbor import loads  # noqa: E402
from messages import decode, encode  # noqa: E402
from transport import UDPTransport  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--address", required=True)
    parser.add_argument("--wire", type=Path, required=True)
    parser.add_argument("--object-id", required=True)
    parser.add_argument("--attempts", type=int, default=1)
    parser.add_argument("--timeout", type=float, default=.5)
    parser.add_argument("--raw", type=Path, required=True)
    args = parser.parse_args()
    body = loads(args.wire.read_bytes())
    wire = encode("FAST", bytes.fromhex(args.object_id), body)
    transport = UDPTransport(timeout=args.timeout)
    rows = []
    for attempt in range(args.attempts):
        started = time.monotonic_ns()
        ok, latency, reply = transport.send_object((args.address, 47000), wire, 0)
        decoded = None
        if reply is not None:
            _kind, _oid, decoded = decode(reply)
        rows.append({"attempt": attempt, "transport_ack": ok, "latency_ms": latency, "decision": decoded, "started_ns": started})
    args.raw.write_text("\n".join(json.dumps(row, sort_keys=True) for row in rows) + "\n", encoding="utf-8")
    transport.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
