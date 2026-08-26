#!/usr/bin/env python3
"""Generate exact/combinatorial quorum and Local-Delta size tables."""
from __future__ import annotations

import csv
import hashlib
import json
from pathlib import Path
import sys

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT / "reference"))
from chronos.cbor import dumps  # noqa: E402


def main() -> int:
    out = PROJECT / "results" / "analytical"
    out.mkdir(parents=True, exist_ok=True)
    quorum = []
    for f in range(1, 51):
        n, q = 3 * f + 1, 2 * f + 1
        quorum.append({"f": f, "n": n, "q": q, "minimum_intersection": 2 * q - n, "honest_intersection_lower_bound": 2 * q - n - f})
    with (out / "quorum_exact.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=tuple(quorum[0])); writer.writeheader(); writer.writerows(quorum)
    local = []
    pair = hashlib.sha256(b"CHRONOS-LOCAL-DELTA-PAIR").digest()
    events = []
    for count in (0, 1, 2, 4, 8, 16, 32, 64, 128, 256):
        while len(events) < count:
            events.append(hashlib.sha256(f"event-{len(events)}".encode()).digest())
        body = ["CHRONOS-DELTA", 1, pair, events]
        local.append({"event_count": count, "canonical_cbor_bytes": len(dumps(body)), "event_hash_bytes": 32 * count})
    with (out / "local_delta_cost.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=tuple(local[0])); writer.writeheader(); writer.writerows(local)
    summary = {"classification": "EXACT CHECKED", "hardware_claim": False, "quorum_rows": len(quorum), "local_delta_rows": len(local), "all_identities_passed": all(row["minimum_intersection"] == row["f"] + 1 and row["honest_intersection_lower_bound"] == 1 for row in quorum)}
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2)); return 0 if summary["all_identities_passed"] else 2


if __name__ == "__main__": raise SystemExit(main())
