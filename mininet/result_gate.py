"""Pure, dependency-free acceptance predicates for network artifacts."""
from __future__ import annotations


def pcaps_complete(runs: list[dict]) -> bool:
    """Return true only when every run has a nonempty, readable pcap."""
    return bool(runs) and all(
        run.get("pcap", {}).get("tshark_returncode") == 0
        and run.get("pcap", {}).get("packets", 0) > 0
        and run.get("pcap", {}).get("wire_bytes", 0) > 0
        for run in runs
    )
