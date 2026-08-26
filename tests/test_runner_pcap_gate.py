from __future__ import annotations

import importlib.util
from pathlib import Path
import sys


PROJECT = Path(__file__).resolve().parents[1]
MININET_DIR = PROJECT / "mininet"


def load_result_gate():
    sys.path.insert(0, str(MININET_DIR))
    try:
        spec = importlib.util.spec_from_file_location("chronos_result_gate", MININET_DIR / "result_gate.py")
        assert spec and spec.loader
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        sys.path.remove(str(MININET_DIR))


def test_gate_rejects_empty_pcap() -> None:
    gate = load_result_gate()
    run = {"complete": True, "pcap": {"tshark_returncode": 0, "packets": 0, "wire_bytes": 0}}
    assert gate.pcaps_complete([run]) is False


def test_gate_accepts_nonempty_pcap() -> None:
    gate = load_result_gate()
    run = {"complete": True, "pcap": {"tshark_returncode": 0, "packets": 2, "wire_bytes": 128}}
    assert gate.pcaps_complete([run]) is True


def test_gate_rejects_missing_runs() -> None:
    gate = load_result_gate()
    assert gate.pcaps_complete([]) is False
