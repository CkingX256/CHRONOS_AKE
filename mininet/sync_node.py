#!/usr/bin/env python3
"""B endpoint process for E5 canonical Sync fault trials."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import signal
import socket
import sys
import time

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
sys.path.insert(0, str(HERE)); sys.path.insert(0, str(PROJECT / "reference"))

from chronos.protocol import Device, FinalA, SyncM1  # noqa: E402
from messages import encode  # noqa: E402
from transport import UDPTransport  # noqa: E402

running = True
def stop(_signum, _frame):
    global running
    running = False


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--keys", type=Path, required=True)
    parser.add_argument("--peer-history-public", required=True)
    parser.add_argument("--fault", required=True)
    parser.add_argument("--log", type=Path, required=True)
    parser.add_argument("--partition-ms", type=float, default=250)
    args = parser.parse_args()
    keys = {int(key): bytes.fromhex(value) for key, value in json.loads(args.keys.read_text(encoding="utf-8")).items()}
    device = Device("B", keys, args.state)
    peer_key = bytes.fromhex(args.peer_history_public)
    signal.signal(signal.SIGTERM, stop); signal.signal(signal.SIGINT, stop)
    transport = UDPTransport(("0.0.0.0", 47000), timeout=.2)
    partition_until = time.monotonic_ns() + int(args.partition_ms * 1e6) if args.fault == "temporary_partition" else 0
    args.log.parent.mkdir(parents=True, exist_ok=True)
    with args.log.open("a", encoding="utf-8", buffering=1) as log:
        log.write(json.dumps({"event": "ready", "pid": os.getpid(), "netns": os.readlink("/proc/self/ns/net")}) + "\n")
        while running:
            try:
                kind, oid, body, peer, duplicate = transport.receive()
            except socket.timeout:
                continue
            if time.monotonic_ns() < partition_until:
                log.write(json.dumps({"event": "partition_drop", "kind": kind}) + "\n")
                continue
            try:
                if kind == "M1":
                    if args.fault == "drop_M1":
                        log.write(json.dumps({"event": "fault_drop", "kind": kind}) + "\n"); continue
                    m1 = SyncM1.from_envelope(body)
                    m2 = device.accept_sync_m1(m1, peer_key)
                    if args.fault == "drop_M2":
                        log.write(json.dumps({"event": "fault_drop", "kind": "M2"}) + "\n"); continue
                    reply = encode("M2", oid, m2.envelope())
                    transport.socket.sendto(reply, peer)
                    log.write(json.dumps({"event": "pending", "pair_id": m1.pair_id.hex(), "duplicate": duplicate}) + "\n")
                elif kind == "FINALA":
                    if args.fault == "drop_FinalA":
                        log.write(json.dumps({"event": "fault_drop", "kind": kind}) + "\n"); continue
                    if args.fault == "delay_FinalA":
                        time.sleep(.35)
                    final = FinalA.from_envelope(body)
                    status = "accepted"
                    try:
                        device.accept_final_a(final, peer_key)
                    except ValueError as exc:
                        status = "duplicate_or_reordered_rejected"
                        log.write(json.dumps({"event": "reject", "reason": str(exc), "kind": kind}) + "\n")
                    transport.socket.sendto(encode("ACK", oid, {"status": status}), peer)
                    log.write(json.dumps({"event": "final_decision", "status": status, "duplicate": duplicate}) + "\n")
                else:
                    transport.socket.sendto(encode("ACK", oid, {"status": "unknown_rejected"}), peer)
            except Exception as exc:
                transport.socket.sendto(encode("ACK", oid, {"status": "invalid_rejected", "reason": repr(exc)}), peer)
                log.write(json.dumps({"event": "reject", "kind": kind, "reason": repr(exc)}) + "\n")
    device.store.close(); transport.close()
    return 0


if __name__ == "__main__": raise SystemExit(main())
