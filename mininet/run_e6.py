#!/usr/bin/env python3
"""E6 real-UDP replay and kill/restart trials with SQLite on WSL ext4."""
from __future__ import annotations

import argparse
import csv
from datetime import datetime, timezone
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import sqlite3
import subprocess
import sys
import time

from mininet.clean import cleanup
from mininet.link import TCLink
from mininet.net import Mininet
from mininet.node import OVSBridge

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
sys.path.insert(0, str(PROJECT / "reference"))

from chronos.cbor import dumps  # noqa: E402
from chronos.crypto import canonical_hash  # noqa: E402
from chronos.protocol import AuthoritySet, Device, bootstrap_pair, make_anchor  # noqa: E402
from netem import configure_egress  # noqa: E402
from topology import ChronosTopo  # noqa: E402

MASTER_SEED = 20260822
CASES = ("live_replay", "kill_after_commit", "restart_replay", "old_anchor_replay")


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def seed(case: str, index: int) -> int:
    return int.from_bytes(hashlib.sha256(f"{MASTER_SEED}|E6|{case}|{index}".encode()).digest()[:8], "big")


def ext4_check(path: Path) -> str:
    path.mkdir(parents=True, exist_ok=True)
    cp = subprocess.run(["findmnt", "-n", "-o", "FSTYPE", "-T", str(path)], text=True, capture_output=True, check=True)
    filesystem = cp.stdout.strip()
    if filesystem not in {"ext2", "ext3", "ext4"}:
        raise RuntimeError(f"durability state must be on native ext4, found {filesystem!r}")
    return filesystem


def stop_process(process, hard: bool = False) -> tuple[bytes, bytes]:
    if process.poll() is None:
        process.send_signal(signal.SIGKILL if hard else signal.SIGTERM)
    try:
        return process.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        return process.communicate()


def start_node(host, state: Path, keys: Path, peer_key: bytes, q: int, log: Path, fail: bool = False):
    command = [
        sys.executable, str(HERE / "stateful_node.py"), "--state", str(state),
        "--keys", str(keys), "--peer-history-public", peer_key.hex(), "--q", str(q),
        "--observed-wall", "10", "--log", str(log),
    ]
    if fail:
        command += ["--failpoint", "after_replay_commit", "--kill-on-failpoint"]
    process = host.popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    time.sleep(.5)
    return process


def probe(host, address: str, packet: Path, oid: bytes, raw: Path, attempts: int = 1, timeout: float = .5) -> dict:
    command = [
        sys.executable, str(HERE / "scenario_probe.py"), "--address", address,
        "--wire", str(packet), "--object-id", oid.hex(), "--attempts", str(attempts),
        "--timeout", str(timeout), "--raw", str(raw),
    ]
    process = host.popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    stdout, stderr = process.communicate(timeout=15)
    raw.with_suffix(".stdout.log").write_bytes(stdout)
    raw.with_suffix(".stderr.log").write_bytes(stderr)
    if process.returncode:
        raise RuntimeError(f"probe failed: {process.returncode}")
    return {"rows": [json.loads(line) for line in raw.read_text(encoding="utf-8").splitlines() if line]}


def prepare_state(state_dir: Path, case: str, run_index: int) -> dict:
    state_dir.mkdir(parents=True, exist_ok=True)
    authorities = AuthoritySet(state_dir / "authorities", f=1)
    a = Device("A", authorities.public_keys, state_dir / "a.sqlite")
    b = Device("B", authorities.public_keys, state_dir / "b.sqlite")
    pair_id, genesis, _bundle = bootstrap_pair(a, b, authorities, expiry=200)
    lease = authorities.issue_lease("A", pair_id, "telemetry", genesis.anchor_hash, 0, 0, 100, 1)
    packet = a.make_fast_packet(pair_id, 10, "A2B", "telemetry", 1, b"E6-real-fast-payload", lease, authorities.q)
    if case == "old_anchor_replay":
        candidate = make_anchor(pair_id, 1, 0, 0, genesis.anchor_hash, "MERGE", b"a" * 32, b"b" * 32)
        b.set_anchor(candidate)
    packet_path = state_dir / "fast_packet.cbor"
    packet_path.write_bytes(dumps(packet.envelope()))
    keys_path = state_dir / "authority_keys.json"
    keys_path.write_text(json.dumps({str(key): value.hex() for key, value in authorities.public_keys.items()}, indent=2), encoding="utf-8")
    metadata = {
        "pair_id": pair_id.hex(), "genesis_anchor": genesis.anchor_hash.hex(),
        "peer_history_public": a.history_public.hex(), "q": authorities.q,
        "object_id": canonical_hash("E6-OBJECT", case, run_index)[:16].hex(),
    }
    (state_dir / "metadata.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    a.store.close()
    b.store.close()
    for authority in authorities.authorities:
        authority.store.close()
    return {"packet": packet_path, "keys": keys_path, **metadata}


def ledger(path: Path) -> dict:
    connection = sqlite3.connect(path)
    values = {
        "replay_rows": connection.execute("SELECT count(*) FROM replay_state").fetchone()[0],
        "release_intents": connection.execute("SELECT count(*) FROM release_ledger").fetchone()[0],
        "released_rows": connection.execute("SELECT count(*) FROM release_ledger WHERE released_ns IS NOT NULL").fetchone()[0],
        "integrity_check": connection.execute("PRAGMA integrity_check").fetchone()[0],
        "journal_mode": connection.execute("PRAGMA journal_mode").fetchone()[0],
        "synchronous": connection.execute("PRAGMA synchronous").fetchone()[0],
    }
    connection.close()
    return values


def evaluate(case: str, probes: list[dict], state: dict) -> bool:
    decisions = [row.get("decision") for probe_result in probes for row in probe_result["rows"]]
    statuses = [decision.get("status") if isinstance(decision, dict) else None for decision in decisions]
    if case == "live_replay":
        return statuses == ["accepted", "rejected"] and state["released_rows"] == 1
    if case == "restart_replay":
        return statuses == ["accepted", "rejected"] and state["released_rows"] == 1
    if case == "kill_after_commit":
        return statuses == [None, "rejected"] and state["replay_rows"] == 1 and state["released_rows"] == 0
    if case == "old_anchor_replay":
        return statuses == ["rejected"] and state["replay_rows"] == 0 and state["released_rows"] == 0
    return False


def run_trial(out: Path, state_root: Path, case: str, run_index: int) -> dict:
    run_dir = out / f"run-{run_index:03d}"
    completion = run_dir / "complete.json"
    source_path = PROJECT / "SOURCE_MANIFEST.json"
    source_hash = json.loads(source_path.read_text(encoding="utf-8")).get("source_tree_sha256") if source_path.exists() else None
    if completion.exists():
        saved = json.loads(completion.read_text(encoding="utf-8"))
        if saved.get("case") != case or saved.get("source_tree_sha256") != source_hash:
            raise RuntimeError("resume case/source mismatch")
        return saved
    run_dir.mkdir(parents=True, exist_ok=True)
    state_dir = state_root / (source_hash or "missing-source-hash") / "E6" / case / f"run-{run_index:03d}"
    prepared = prepare_state(state_dir, case, run_index)
    cleanup()
    net = Mininet(topo=ChronosTopo(authorities=4), controller=None, switch=OVSBridge, link=TCLink, autoSetMacs=True)
    processes = []
    capture = None
    capture_stderr = b""
    result = {"experiment": "E6", "case": case, "run_index": run_index, "run_seed": seed(case, run_index), "source_tree_sha256": source_hash, "started_at": now(), "complete": False}
    try:
        net.start()
        hosts = {host.name: host for host in net.hosts}
        namespaces = {name: host.cmd("readlink /proc/self/ns/net").strip() for name, host in hosts.items()}
        result["namespace_ids"] = namespaces
        result["namespace_separation"] = len(set(namespaces.values())) == len(namespaces)
        result["ping_loss_percent"] = net.pingAll()
        result["qdisc"] = configure_egress(hosts["A"], 10, 1, 10, 0)
        pcap = run_dir / "udp.pcap"
        capture = hosts["B"].popen(["tcpdump", "-U", "-s", "256", "-i", "any", "udp", "-w", str(pcap)], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        node_log = run_dir / "B-node.jsonl"
        peer_key = bytes.fromhex(prepared["peer_history_public"])
        node = start_node(hosts["B"], state_dir / "b.sqlite", Path(prepared["keys"]), peer_key, prepared["q"], node_log, case == "kill_after_commit")
        processes.append(node)
        oid = bytes.fromhex(prepared["object_id"])
        probes = []
        if case == "live_replay":
            probes.append(probe(hosts["A"], hosts["B"].IP(), Path(prepared["packet"]), oid, run_dir / "probe-live.jsonl", 2))
        elif case == "old_anchor_replay":
            probes.append(probe(hosts["A"], hosts["B"].IP(), Path(prepared["packet"]), oid, run_dir / "probe-old.jsonl"))
        elif case == "restart_replay":
            probes.append(probe(hosts["A"], hosts["B"].IP(), Path(prepared["packet"]), oid, run_dir / "probe-first.jsonl"))
            stop_process(node)
            node = start_node(hosts["B"], state_dir / "b.sqlite", Path(prepared["keys"]), peer_key, prepared["q"], node_log)
            processes.append(node)
            probes.append(probe(hosts["A"], hosts["B"].IP(), Path(prepared["packet"]), oid, run_dir / "probe-restart.jsonl"))
        elif case == "kill_after_commit":
            probes.append(probe(hosts["A"], hosts["B"].IP(), Path(prepared["packet"]), oid, run_dir / "probe-kill.jsonl", timeout=.75))
            node.wait(timeout=5)
            node = start_node(hosts["B"], state_dir / "b.sqlite", Path(prepared["keys"]), peer_key, prepared["q"], node_log)
            processes.append(node)
            probes.append(probe(hosts["A"], hosts["B"].IP(), Path(prepared["packet"]), oid, run_dir / "probe-after-restart.jsonl"))
        for process in processes:
            if process.poll() is None:
                stop_process(process)
        time.sleep(1)
        state = ledger(state_dir / "b.sqlite")
        latency_ms = sum(row.get("latency_ms", 0) for probe_result in probes for row in probe_result["rows"])
        result.update({"probes": probes, "latency_ms": latency_ms, "ledger": state, "oracle_passed": evaluate(case, probes, state), "ended_at": now()})
        result["complete"] = bool(result["namespace_separation"] and result["ping_loss_percent"] == 0 and result["oracle_passed"] and state["integrity_check"] == "ok")
    finally:
        for process in processes:
            if process.poll() is None:
                stop_process(process)
        if capture is not None:
            if capture.poll() is None:
                capture.send_signal(signal.SIGINT)
            try:
                _stdout, capture_stderr = capture.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                capture.kill()
                _stdout, capture_stderr = capture.communicate()
        (run_dir / "tcpdump.stderr.log").write_bytes(capture_stderr or b"")
        net.stop()
        cleanup()
        pcap = run_dir / "udp.pcap"
        if pcap.exists():
            tshark = subprocess.run(["tshark", "-r", str(pcap), "-T", "fields", "-e", "frame.len"], text=True, capture_output=True)
            lengths = [int(line) for line in tshark.stdout.splitlines() if line.strip().isdigit()]
            result["pcap"] = {"snaplen": 256, "packets": len(lengths), "wire_bytes": sum(lengths), "tshark_returncode": tshark.returncode}
            with pcap.open("rb") as source, gzip.open(str(pcap) + ".gz", "wb") as target:
                shutil.copyfileobj(source, target)
            pcap.unlink()
        snapshot = run_dir / "state_snapshot"
        snapshot.mkdir(exist_ok=True)
        shutil.copy2(state_dir / "b.sqlite", snapshot / "b.sqlite")
        os.chmod(snapshot / "b.sqlite", 0o444)
        completion.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        (run_dir / "raw.jsonl").write_text(json.dumps(result, sort_keys=True) + "\n", encoding="utf-8")
    return result


def aggregate(out: Path, case: str, runs: int, records: list[dict], filesystem: str) -> None:
    source_path = PROJECT / "SOURCE_MANIFEST.json"
    source_hash = json.loads(source_path.read_text(encoding="utf-8")).get("source_tree_sha256") if source_path.exists() else None
    config = {"experiment": "E6", "case": case, "runs": runs, "sessions": 1, "master_seed": MASTER_SEED, "state_filesystem": filesystem, "source_tree_sha256": source_hash}
    (out / "config.json").write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
    (out / "environment.json").write_text(json.dumps({"captured_at": now(), "git_commit": None, "state_filesystem": filesystem, "source_tree_sha256": source_hash}, indent=2) + "\n", encoding="utf-8")
    (out / "stdout.log").touch()
    (out / "stderr.log").touch()
    fields = ("experiment", "case", "run_index", "run_seed", "complete", "oracle_passed", "latency_ms")
    with (out / "raw.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows({key: row.get(key) for key in fields} for row in records)
    summary = {
        "experiment": "E6", "case": case, "classification": "NETWORK EMULATED",
        "runs_requested": runs, "runs_complete": sum(row.get("complete") is True for row in records),
        "oracle_passed": sum(row.get("oracle_passed") is True for row in records),
        "overall_passed": len(records) == runs and all(row.get("complete") is True for row in records),
        "ended_at": now(),
    }
    summary["artifact_hashes"] = {str(path.relative_to(out)).replace("\\", "/"): hashlib.sha256(path.read_bytes()).hexdigest() for path in out.rglob("*") if path.is_file() and path.name != "summary.json"}
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--case", choices=CASES, required=True)
    parser.add_argument("--runs", type=int, default=30)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--state-root", type=Path, default=Path("/var/tmp/chronos-ake-closure-state"))
    args = parser.parse_args()
    filesystem = ext4_check(args.state_root)
    out = args.out or PROJECT / "results" / "E6" / f"cell-{CASES.index(args.case):03d}-{args.case}"
    out.mkdir(parents=True, exist_ok=True)
    records = [run_trial(out, args.state_root, args.case, index) for index in range(args.runs)]
    aggregate(out, args.case, args.runs, records, filesystem)
    return 0 if all(record.get("complete") is True for record in records) else 2


if __name__ == "__main__":
    raise SystemExit(main())
