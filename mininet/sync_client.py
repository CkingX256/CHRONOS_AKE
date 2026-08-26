#!/usr/bin/env python3
"""A endpoint process for E5 canonical Sync fault trials."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import time

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
sys.path.insert(0, str(HERE)); sys.path.insert(0, str(PROJECT / "reference"))

from chronos.cbor import dumps  # noqa: E402
from chronos.protocol import Device, FinalA, SyncM2  # noqa: E402
from messages import decode, encode, object_id  # noqa: E402
from transport import UDPTransport  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--address", required=True)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--keys", type=Path, required=True)
    parser.add_argument("--peer-history-public", required=True)
    parser.add_argument("--pair-id", required=True)
    parser.add_argument("--fault", required=True)
    parser.add_argument("--seed", type=int, required=True)
    parser.add_argument("--raw", type=Path, required=True)
    args = parser.parse_args()
    keys = {int(key): bytes.fromhex(value) for key, value in json.loads(args.keys.read_text(encoding="utf-8")).items()}
    device = Device("A", keys, args.state)
    peer_key = bytes.fromhex(args.peer_history_public)
    pair_id = bytes.fromhex(args.pair_id)
    transport = UDPTransport(timeout=.2)
    start = time.monotonic_ns()
    row = {"fault": args.fault, "m1_delivered": False, "m2_valid": False, "final_delivered": False, "pre_final_rejected": None}
    if args.fault == "reorder_M2_Final":
        bogus = FinalA(pair_id, b"0" * 32, b"1" * 32, b"2" * 32, b"")
        bogus = FinalA(bogus.pair_id, bogus.m1_hash, bogus.m2_hash, bogus.candidate_anchor_hash, device.history_private.sign(dumps(bogus.body())))
        ok, _lat, reply = transport.send_object((args.address, 47000), encode("FINALA", object_id("E5", args.seed, 0, "EARLY"), bogus.envelope()), 0)
        if ok and reply:
            _kind, _oid, decision = decode(reply)
            row["pre_final_rejected"] = decision.get("status") != "accepted"
    m1 = device.create_sync_m1(pair_id, 10)
    m1_ok, _m1_latency, m2_reply = transport.send_object((args.address, 47000), encode("M1", object_id("E5", args.seed, 0, "M1"), m1.envelope()), 2)
    row["m1_delivered"] = m1_ok
    if m1_ok and m2_reply:
        kind, _oid, m2_body = decode(m2_reply)
        if kind == "M2":
            m2 = SyncM2.from_envelope(m2_body)
            final = device.install_sync_m2(m1, m2, peer_key)
            row["m2_valid"] = True
            final_wire = encode("FINALA", object_id("E5", args.seed, 0, "FINALA"), final.envelope())
            final_ok, _lat, _reply = transport.send_object((args.address, 47000), final_wire, 2)
            row["final_delivered"] = final_ok
            if args.fault == "duplicate_FinalA":
                duplicate_ok, _lat2, duplicate_reply = transport.send_object((args.address, 47000), final_wire, 0)
                row["duplicate_ack"] = duplicate_ok
                if duplicate_reply:
                    _kind, _oid, decision = decode(duplicate_reply)
                    row["duplicate_status"] = decision.get("status")
    row["latency_ms"] = (time.monotonic_ns() - start) / 1e6
    row["metrics"] = transport.metric_dict()
    row["active_anchor_hash"] = device.active_anchors[pair_id].anchor_hash.hex()
    args.raw.write_text(json.dumps(row, sort_keys=True) + "\n", encoding="utf-8")
    device.store.close(); transport.close()
    return 0


if __name__ == "__main__": raise SystemExit(main())
