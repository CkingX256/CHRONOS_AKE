#!/usr/bin/env python3
"""B endpoint process for durable real-UDP Fast replay/crash scenarios."""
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
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(PROJECT / "reference"))

from chronos.durable import ReplayError  # noqa: E402
from chronos.protocol import Device, FastPacket  # noqa: E402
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
    parser.add_argument("--q", type=int, required=True)
    parser.add_argument("--observed-wall", type=int, default=10)
    parser.add_argument("--failpoint", choices=("before_replay_commit", "after_replay_commit"))
    parser.add_argument("--kill-on-failpoint", action="store_true")
    parser.add_argument("--port", type=int, default=47000)
    parser.add_argument("--log", type=Path, required=True)
    args = parser.parse_args()
    keys = {int(key): bytes.fromhex(value) for key, value in json.loads(args.keys.read_text(encoding="utf-8")).items()}
    device = Device("B", keys, args.state)
    args.log.parent.mkdir(parents=True, exist_ok=True)
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    transport = UDPTransport(("0.0.0.0", args.port), timeout=0.2)
    failed_once = False
    with args.log.open("a", encoding="utf-8", buffering=1) as log:
        log.write(json.dumps({"event": "ready", "pid": os.getpid(), "netns": os.readlink("/proc/self/ns/net"), "monotonic_ns": time.monotonic_ns()}) + "\n")
        while running:
            try:
                kind, oid, body, peer, _duplicate = transport.receive()
            except socket.timeout:
                continue
            status = "rejected"
            reason = None
            released = False
            try:
                if kind != "FAST":
                    raise ValueError("unexpected object kind")
                packet = FastPacket.from_envelope(body)
                failpoint = args.failpoint if not failed_once else None
                try:
                    plaintext = device.receive_fast(
                        packet, args.observed_wall, args.q,
                        bytes.fromhex(args.peer_history_public), failpoint=failpoint,
                    )
                    status, released = "accepted", True
                    reason = f"plaintext_sha256_input_bytes={len(plaintext)}"
                except RuntimeError as exc:
                    failed_once = True
                    log.write(json.dumps({"event": "failpoint", "point": args.failpoint, "monotonic_ns": time.monotonic_ns()}) + "\n")
                    log.flush()
                    os.fsync(log.fileno())
                    if args.kill_on_failpoint:
                        os.kill(os.getpid(), signal.SIGKILL)
                    raise exc
            except ReplayError:
                reason = "durable replay rejection"
            except Exception as exc:
                reason = repr(exc)
            reply = encode("ACK", oid, {"status": status, "released": released, "reason": reason})
            transport.socket.sendto(reply, peer)
            event = {
                "event": "decision", "object_id": oid.hex(), "status": status,
                "released": released, "reason": reason, "monotonic_ns": time.monotonic_ns(),
                "metrics": transport.metric_dict(),
            }
            log.write(json.dumps(event, sort_keys=True) + "\n")
    device.store.close()
    transport.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
