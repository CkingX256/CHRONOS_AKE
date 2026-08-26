#!/usr/bin/env python3
"""Resumable E1-E4 network matrix dispatcher; run as root inside WSL."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import sys

PROJECT = Path(__file__).resolve().parents[1]
RUNNER = PROJECT / "mininet" / "runner.py"
PROFILES = ("CHRONOS_FAST", "CHRONOS_SYNC", "ALWAYS_STRONG4", "FAST_ONLY_FAIL_CLOSED")


def slug(value: object) -> str:
    return str(value).replace(".", "p").replace("%", "pct")


def cells(experiment: str) -> list[dict]:
    if experiment == "E1":
        return [
            {"profile": profile, "loss": loss, "retries": retry, "delay": 10, "bandwidth": 10, "jitter": 0, "payload": 256}
            for loss in (0, .01, .05, .10, .30, .50, .70)
            for retry in (0, 1, 2, 4)
            for profile in PROFILES
        ]
    if experiment == "E2":
        return [
            {"profile": profile, "loss": 0, "retries": 2, "delay": 1, "bandwidth": 100, "jitter": 0, "payload": payload}
            for payload in (64, 256, 1024)
            for profile in ("CHRONOS_FAST", "CHRONOS_SYNC", "CHRONOS_QER")
        ]
    if experiment == "E3":
        baseline = {"loss": .01, "retries": 2, "delay": 10, "bandwidth": 10, "jitter": 0, "payload": 256}
        points = []
        for key, values in (
            ("delay", (1, 10, 50, 150, 300)),
            ("loss", (0, .01, .05, .10, .30)),
            ("bandwidth", (.128, .512, 1, 10, 100)),
            ("jitter", (0, 5, 20, 50)),
        ):
            for value in values:
                cell = dict(baseline)
                cell[key] = value
                cell["factor"] = key
                cell["value"] = value
                points.append(cell)
        return [{**point, "profile": profile} for point in points for profile in PROFILES]
    if experiment == "E4":
        burst_profiles = {
            "LAN-like": {"p_gb": .005, "p_bg": .50, "loss_g": .001, "loss_b": .20},
            "satellite-like": {"p_gb": .02, "p_bg": .20, "loss_g": .01, "loss_b": .50},
            "intermittent-like": {"p_gb": .05, "p_bg": .10, "loss_g": .02, "loss_b": .80},
        }
        result = []
        for burst_name, parameters in burst_profiles.items():
            pi_bad = parameters["p_gb"] / (parameters["p_gb"] + parameters["p_bg"])
            matched = (1 - pi_bad) * parameters["loss_g"] + pi_bad * parameters["loss_b"]
            for loss_model in ("iid", "gilbert"):
                for profile in PROFILES:
                    result.append({
                        "profile": profile, "loss": matched, "retries": 2, "delay": 10,
                        "bandwidth": 10, "jitter": 0, "payload": 256,
                        "loss_model": loss_model, "gilbert_profile": burst_name,
                        "matched_iid_loss": matched, **parameters,
                    })
        return result
    raise ValueError(experiment)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--experiment", choices=("E1", "E2", "E3", "E4"), required=True)
    parser.add_argument("--runs", type=int)
    parser.add_argument("--sessions", type=int)
    parser.add_argument("--cell", type=int, help="run only one zero-based cell")
    args = parser.parse_args()
    default_sessions = 100 if args.experiment == "E1" else 50
    matrix = cells(args.experiment)
    selected = [(args.cell, matrix[args.cell])] if args.cell is not None else list(enumerate(matrix))
    index_path = PROJECT / "results" / args.experiment / "matrix.json"
    index_path.parent.mkdir(parents=True, exist_ok=True)
    index_path.write_text(json.dumps({"experiment": args.experiment, "cells": matrix}, indent=2), encoding="utf-8")
    failures = []
    for index, cell in selected:
        label = f"cell-{index:03d}-{cell['profile']}-loss-{slug(cell['loss'])}-r-{cell['retries']}"
        if args.experiment == "E4":
            label += f"-{slug(cell['gilbert_profile'])}-{cell['loss_model']}"
        out = PROJECT / "results" / args.experiment / label
        command = [
            sys.executable, str(RUNNER), "--experiment", args.experiment,
            "--profile", cell["profile"], "--loss", str(cell["loss"]), "--retries", str(cell["retries"]),
            "--runs", str(args.runs or 30), "--sessions", str(args.sessions or default_sessions),
            "--payload", str(cell["payload"]), "--delay", str(cell["delay"]),
            "--bandwidth", str(cell["bandwidth"]), "--jitter", str(cell["jitter"]), "--out", str(out),
        ]
        if args.experiment == "E4":
            command += [
                "--loss-model", cell["loss_model"], "--gilbert-profile", cell["gilbert_profile"],
                "--matched-iid-loss", str(cell["matched_iid_loss"]),
                "--paired-cell", f"E4|{cell['gilbert_profile']}|{cell['loss_model']}",
            ]
            if cell["loss_model"] == "gilbert":
                command += [
                    "--p-gb", str(cell["p_gb"]), "--p-bg", str(cell["p_bg"]),
                    "--loss-g", str(cell["loss_g"]), "--loss-b", str(cell["loss_b"]),
                ]
        out.mkdir(parents=True, exist_ok=True)
        with (out / "stdout.log").open("a", encoding="utf-8") as stdout_log, (out / "stderr.log").open("a", encoding="utf-8") as stderr_log:
            cp = subprocess.run(command, stdout=stdout_log, stderr=stderr_log)
        if cp.returncode:
            failures.append({"cell": index, "returncode": cp.returncode, "command": command})
            break
    (index_path.parent / "dispatcher_summary.json").write_text(
        json.dumps({
            "selected_cells": len(selected), "failures": failures,
            "all_passed": not failures, "fail_fast": True,
        }, indent=2),
        encoding="utf-8",
    )
    return 0 if not failures else 2


if __name__ == "__main__":
    raise SystemExit(main())
