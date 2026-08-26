#!/usr/bin/env python3
"""Resumable real-Mininet runner for E0 and object-delivery E1 cells."""
from __future__ import annotations

import argparse
import csv
from datetime import datetime, timezone
import gzip
import hashlib
import json
import os
from pathlib import Path
import platform
import pwd
import signal
import shutil
import subprocess
import sys
import tempfile
import time

from mininet.clean import cleanup
from mininet.link import TCLink
from mininet.net import Mininet
from mininet.node import OVSBridge

from netem import configure_egress
from result_gate import pcaps_complete
from topology import ChronosTopo

PROJECT = Path(__file__).resolve().parents[1]
HERE = Path(__file__).resolve().parent
MASTER_SEED = 20260822


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def derive_seed(experiment: str, cell: str, run_index: int) -> int:
    material = f"{MASTER_SEED}|{experiment}|{cell}|{run_index}".encode()
    return int.from_bytes(hashlib.sha256(material).digest()[:8], "big")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def environment() -> dict:
    def output(command: list[str]) -> str:
        cp = subprocess.run(command, text=True, capture_output=True)
        return (cp.stdout + cp.stderr).strip()
    source_manifest = PROJECT / "SOURCE_MANIFEST.json"
    source_hash = json.loads(source_manifest.read_text(encoding="utf-8")).get("source_tree_sha256") if source_manifest.exists() else None
    return {
        "captured_at": now(), "platform": platform.platform(), "kernel": platform.release(),
        "python": sys.version, "mininet": output(["mn", "--version"]),
        "ovs": output(["ovs-vsctl", "--version"]), "tc": output(["tc", "-V"]),
        "git_commit": None,
        "source_tree_sha256": source_hash,
    }


def run_network(out: Path, experiment: str, profile: str, loss: float, retries: int,
                sessions: int, payload: int, run_index: int, delay: float = 10.0,
                bandwidth: float = 10.0, jitter: float = 0.0, authorities: int = 4,
                loss_model: str = "iid", gilbert: dict[str, float] | None = None,
                paired_cell: str | None = None) -> dict:
    run_dir = out / f"run-{run_index:03d}"
    run_dir.mkdir(parents=True, exist_ok=True)
    raw = run_dir / "raw.jsonl"
    source_manifest = PROJECT / "SOURCE_MANIFEST.json"
    source_hash = json.loads(source_manifest.read_text(encoding="utf-8")).get("source_tree_sha256") if source_manifest.exists() else None
    seed_block = paired_cell or f"loss={loss}|retries={retries}|payload={payload}|delay={delay}|bandwidth={bandwidth}|jitter={jitter}"
    run_seed = derive_seed(experiment, seed_block, run_index)
    timeout_seconds = max(
        0.05,
        2.0 * (delay + 3.0 * jitter) / 1000.0 + (payload * 8) / (bandwidth * 1_000_000) + 0.03,
    )
    desired_run_config = {
        "experiment": experiment, "profile": profile, "loss": loss, "retries": retries,
        "sessions": sessions, "payload": payload, "delay": delay, "bandwidth": bandwidth,
        "jitter": jitter, "run_index": run_index, "run_seed": run_seed,
        "paired_seed_block": seed_block,
        "timeout_seconds": timeout_seconds,
        "source_tree_sha256": source_hash,
    }
    if loss_model != "iid":
        desired_run_config.update({"loss_model": loss_model, "gilbert": gilbert})
    if (run_dir / "complete.json").exists():
        saved_config_path = run_dir / "run_config.json"
        if not saved_config_path.exists() or json.loads(saved_config_path.read_text(encoding="utf-8")) != desired_run_config:
            raise RuntimeError(f"resume configuration mismatch in {run_dir}")
        return json.loads((run_dir / "complete.json").read_text(encoding="utf-8"))
    (run_dir / "run_config.json").write_text(json.dumps(desired_run_config, indent=2), encoding="utf-8")
    topo = ChronosTopo(authorities=authorities)
    net = Mininet(topo=topo, controller=None, switch=OVSBridge, link=TCLink, autoSetMacs=True)
    started = now()
    processes = []
    pcaps = []
    result: dict = {"run_index": run_index, "started_at": started, "complete": False}
    try:
        net.start()
        hosts = {host.name: host for host in net.hosts}
        namespace_ids = {name: host.cmd("readlink /proc/self/ns/net").strip() for name, host in hosts.items()}
        # Full reachability belongs to E0.  Repeating 30 all-pairs probes in
        # every statistical run perturbs both duration and packet captures.
        ping_loss = net.pingAll() if experiment == "E0" else None
        qdisc = configure_egress(hosts["A"], delay, loss * 100, bandwidth, jitter, loss_model, gilbert)
        # Capture on WSL's native ext4 filesystem.  Packet-buffered -U plus
        # SIGINT then closes the pcap durably; only the completed file is
        # copied to DrvFS.  This removes a fixed DrvFS buffer-drain sleep.
        capture_fd, capture_name = tempfile.mkstemp(prefix="chronos-", suffix=".pcap", dir="/tmp")
        os.close(capture_fd)
        pcap_temp = Path(capture_name)
        capture_stderr_path = run_dir / "tcpdump.stderr.log"
        capture_stderr_fd, capture_stderr_name = tempfile.mkstemp(
            prefix="chronos-tcpdump-", suffix=".stderr", dir="/tmp"
        )
        os.close(capture_stderr_fd)
        capture_stderr_temp = Path(capture_stderr_name)
        capture_stderr = capture_stderr_temp.open("wb")
        capture = hosts["B"].popen(
            ["tcpdump", "-n", "--immediate-mode", "-U", "-s", "256", "-i", "any", "udp", "-w", str(pcap_temp)],
            stdout=subprocess.DEVNULL,
            stderr=capture_stderr,
        )
        pcaps.append((capture, capture_stderr, capture_stderr_temp, capture_stderr_path))
        capture_deadline = time.monotonic() + 5.0
        while time.monotonic() < capture_deadline:
            if capture.poll() is not None:
                raise RuntimeError(f"tcpdump exited before ready with {capture.returncode}")
            # tcpdump emits this only after interface activation and filter
            # installation.  A pcap header alone is too early.
            if b"listening on " in capture_stderr_temp.read_bytes():
                break
            time.sleep(0.01)
        else:
            raise RuntimeError("tcpdump readiness timeout")
        node_log = run_dir / "B-node.jsonl"
        server = hosts["B"].popen([
            sys.executable, str(HERE / "node.py"), "--name", "B", "--log", str(node_log),
            "--seed", str(run_seed), "--profile", profile, "--validate-crypto",
        ], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        processes.append(server)
        ready_deadline = time.monotonic() + 5.0
        while time.monotonic() < ready_deadline:
            if server.poll() is not None:
                raise RuntimeError(f"node exited before ready with {server.returncode}")
            if node_log.exists() and '"event": "ready"' in node_log.read_text(encoding="utf-8"):
                break
            time.sleep(0.01)
        else:
            raise RuntimeError("node readiness timeout")
        command = [
            sys.executable, str(HERE / "client.py"), "--address", hosts["B"].IP(),
            "--experiment", experiment, "--profile", profile, "--seed", str(run_seed),
            "--sessions", str(sessions), "--payload", str(payload), "--retries", str(retries),
            "--timeout", str(timeout_seconds),
            "--raw", str(raw),
        ]
        client = hosts["A"].popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        client_stdout, client_stderr = client.communicate(timeout=max(120, sessions * 5))
        (run_dir / "client.stdout.log").write_bytes(client_stdout)
        (run_dir / "client.stderr.log").write_bytes(client_stderr)
        if client.returncode != 0:
            raise RuntimeError(f"client failed with {client.returncode}")
        # SIGUSR2 asks tcpdump to flush its packet buffer without stopping.
        # This is paired with immediate mode because short benchmark runs can
        # otherwise finish before libpcap's normal buffer timeout.
        capture.send_signal(signal.SIGUSR2)
        time.sleep(0.1)
        server.terminate()
        server.wait(timeout=5)
        result.update({
            "complete": True, "ended_at": now(), "run_seed": run_seed, "ping_loss_percent": ping_loss,
            "namespace_ids": namespace_ids, "namespace_separation": len(set(namespace_ids.values())) == len(namespace_ids),
            "qdisc": qdisc, "client_returncode": client.returncode,
        })
    except Exception as exc:
        result.update({"ended_at": now(), "error": repr(exc)})
        raise
    finally:
        for process in processes:
            if process.poll() is None:
                process.terminate()
        for capture, capture_stderr, capture_stderr_temp, capture_stderr_path in pcaps:
            if capture.poll() is None:
                capture.send_signal(signal.SIGINT)
                try:
                    capture.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    capture.kill()
                    capture.wait(timeout=5)
            capture_stderr.close()
            shutil.copy2(capture_stderr_temp, capture_stderr_path)
            capture_stderr_temp.unlink()
        net.stop()
        if 'pcap_temp' in locals() and pcap_temp.exists():
            shutil.copy2(pcap_temp, run_dir / "udp.pcap")
            pcap_temp.unlink()
        pcap = run_dir / "udp.pcap"
        if pcap.exists():
            pcap.chmod(0o644)
            tshark_identity: dict[str, object] = {}
            tshark_home: Path | None = None
            tshark_env = os.environ.copy()
            if os.geteuid() == 0:
                nobody = pwd.getpwnam("nobody")
                tshark_identity = {"user": nobody.pw_uid, "group": nobody.pw_gid, "extra_groups": []}
                tshark_home = Path(tempfile.mkdtemp(prefix="chronos-tshark-", dir="/tmp"))
                os.chown(tshark_home, nobody.pw_uid, nobody.pw_gid)
                tshark_env.update({"HOME": str(tshark_home), "XDG_CONFIG_HOME": str(tshark_home / ".config")})
            try:
                tshark = subprocess.run(
                    ["tshark", "-r", str(pcap), "-T", "fields", "-e", "frame.len"],
                    text=True, capture_output=True, env=tshark_env,
                    **tshark_identity,
                )
            finally:
                if tshark_home is not None:
                    shutil.rmtree(tshark_home)
            lengths = [int(line) for line in tshark.stdout.splitlines() if line.strip().isdigit()]
            result["pcap"] = {
                "snaplen": 256, "packets": len(lengths), "wire_bytes": sum(lengths),
                "tshark_returncode": tshark.returncode,
                "tshark_stderr": tshark.stderr.strip(),
            }
            with pcap.open("rb") as source, gzip.open(str(pcap) + ".gz", "wb") as target:
                shutil.copyfileobj(source, target)
            pcap.unlink()
        (run_dir / "complete.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    return result


def aggregate(out: Path, config: dict, runs: list[dict]) -> None:
    rows = []
    for path in sorted(out.glob("run-*/raw.jsonl")):
        for line in path.read_text(encoding="utf-8").splitlines():
            rows.append(json.loads(line))
    fields = ["experiment", "profile", "run_seed", "session", "success", "latency_ms",
              "application_payload_bytes", "control_object_bytes", "cpu_user_seconds",
              "cpu_system_seconds", "datagrams_sent", "datagrams_received", "retransmissions"]
    with (out / "raw.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        for row in rows:
            flat = {key: row.get(key) for key in fields}
            for metric in ("datagrams_sent", "datagrams_received", "retransmissions"):
                flat[metric] = row.get("session_metrics", {}).get(metric)
            writer.writerow(flat)
    success = sum(row["success"] for row in rows)
    pcap_complete = pcaps_complete(runs)
    summary = {
        "experiment": config["experiment"], "classification": "NETWORK EMULATED",
        "runs_complete": sum(run.get("complete", False) for run in runs), "runs_requested": config["runs"],
        "sessions": len(rows), "successes": success, "empirical_success": success / len(rows) if rows else None,
        "artifact_hashes": {},
        "overall_passed": bool(rows) and all(run.get("complete") for run in runs) and pcap_complete,
        "pcap_complete": pcap_complete,
        "ended_at": now(),
        "pcap_wire_bytes": sum(run.get("pcap", {}).get("wire_bytes", 0) for run in runs),
        "pcap_packets": sum(run.get("pcap", {}).get("packets", 0) for run in runs),
        "application_payload_bytes": sum(row.get("application_payload_bytes", 0) for row in rows),
        "control_object_bytes": sum(row.get("control_object_bytes", 0) for row in rows),
        "client_cpu_seconds": sum(row.get("cpu_user_seconds", 0) + row.get("cpu_system_seconds", 0) for row in rows),
    }
    for artifact in out.rglob("*"):
        if artifact.is_file() and artifact.name != "summary.json":
            summary["artifact_hashes"][str(artifact.relative_to(out))] = sha256(artifact)
    (out / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--experiment", choices=tuple(f"E{i}" for i in range(13)), required=True)
    parser.add_argument("--profile", default="CHRONOS_FAST")
    parser.add_argument("--loss", type=float, default=0.01)
    parser.add_argument("--retries", type=int, default=2)
    parser.add_argument("--runs", type=int, default=1)
    parser.add_argument("--sessions", type=int, default=10)
    parser.add_argument("--payload", type=int, default=256)
    parser.add_argument("--delay", type=float, default=10.0)
    parser.add_argument("--bandwidth", type=float, default=10.0)
    parser.add_argument("--jitter", type=float, default=0.0)
    parser.add_argument("--loss-model", choices=("iid", "gilbert"), default="iid")
    parser.add_argument("--p-gb", type=float)
    parser.add_argument("--p-bg", type=float)
    parser.add_argument("--loss-g", type=float)
    parser.add_argument("--loss-b", type=float)
    parser.add_argument("--paired-cell")
    parser.add_argument("--gilbert-profile")
    parser.add_argument("--matched-iid-loss", type=float)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    out = args.out or PROJECT / "results" / args.experiment
    out.mkdir(parents=True, exist_ok=True)
    (out / "stdout.log").touch(exist_ok=True)
    (out / "stderr.log").touch(exist_ok=True)
    config = vars(args).copy()
    config["out"] = str(out)
    config["master_seed"] = MASTER_SEED
    config["started_at"] = now()
    source_manifest = PROJECT / "SOURCE_MANIFEST.json"
    config["source_tree_sha256"] = json.loads(source_manifest.read_text(encoding="utf-8")).get("source_tree_sha256") if source_manifest.exists() else None
    (out / "config.json").write_text(json.dumps(config, indent=2), encoding="utf-8")
    (out / "environment.json").write_text(json.dumps(environment(), indent=2), encoding="utf-8")
    runs = []
    gilbert = None
    if args.loss_model == "gilbert":
        values = (args.p_gb, args.p_bg, args.loss_g, args.loss_b)
        if any(value is None for value in values):
            parser.error("Gilbert model requires --p-gb --p-bg --loss-g --loss-b")
        gilbert = {"p_gb": args.p_gb, "p_bg": args.p_bg, "loss_g": args.loss_g, "loss_b": args.loss_b}
    cleanup()
    try:
        for index in range(args.runs):
            runs.append(run_network(
                out, args.experiment, args.profile, args.loss, args.retries,
                args.sessions, args.payload, index, args.delay, args.bandwidth, args.jitter,
                loss_model=args.loss_model, gilbert=gilbert, paired_cell=args.paired_cell,
            ))
    finally:
        cleanup()
    aggregate(out, config, runs)
    return 0 if all(run.get("complete") for run in runs) else 2


if __name__ == "__main__":
    raise SystemExit(main())
