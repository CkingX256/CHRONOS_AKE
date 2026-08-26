#!/usr/bin/env python3
"""Cluster-aware summaries for CHRONOS network-emulation batches."""
from __future__ import annotations

import argparse
import json
import math
from pathlib import Path

import numpy as np

from statistics_common import effective_loss

PROJECT = Path(__file__).resolve().parents[1]
MASTER_SEED = 20260822
STAGE_COUNT = {"CHRONOS_FAST": 1, "CHRONOS_SYNC": 3, "CHRONOS_QER": 7,
               "ALWAYS_STRONG4": 4, "FAST_ONLY_FAIL_CLOSED": 1}


def wilson(successes: int, total: int, z: float = 1.959963984540054) -> list[float] | None:
    if total == 0:
        return None
    p = successes / total
    denominator = 1 + z * z / total
    center = (p + z * z / (2 * total)) / denominator
    radius = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / denominator
    return [center - radius, center + radius]


def percentile_ci(values: np.ndarray) -> list[float]:
    return [float(np.quantile(values, .025)), float(np.quantile(values, .975))]


def summarize_cell(cell: Path, bootstrap_reps: int) -> dict:
    config = json.loads((cell / "config.json").read_text(encoding="utf-8"))
    run_rows: list[list[dict]] = []
    for run in sorted(cell.glob("run-*")):
        if not (run / "complete.json").exists() or not (run / "raw.jsonl").exists():
            continue
        rows = [json.loads(line) for line in (run / "raw.jsonl").read_text(encoding="utf-8").splitlines() if line]
        run_rows.append(rows)
    warmup = 5 if config["experiment"] in ("E2", "E3", "E4") else 0
    run_success = np.array([np.mean([row["success"] for row in rows]) for rows in run_rows], dtype=float)
    latency_by_run = [np.array([row["latency_ms"] for row in rows[warmup:] if row["success"]], dtype=float) for rows in run_rows]
    rng = np.random.default_rng(MASTER_SEED + int(cell.name.split("-")[1]) if cell.name.startswith("cell-") else MASTER_SEED)
    if run_rows:
        samples = rng.integers(0, len(run_rows), size=(bootstrap_reps, len(run_rows)))
        success_boot = run_success[samples].mean(axis=1)
    else:
        samples = np.empty((0, 0), dtype=int)
        success_boot = np.array([])
    primary_index = warmup
    primary = [rows[primary_index]["success"] for rows in run_rows if len(rows) > primary_index]
    successful_latencies = np.concatenate([values for values in latency_by_run if values.size]) if any(values.size for values in latency_by_run) else np.array([])
    quantiles = {}
    for label, q in (("median", .5), ("p95", .95), ("p99", .99)):
        point = float(np.quantile(successful_latencies, q)) if successful_latencies.size else None
        bootstrap_values = []
        for sample in samples:
            selected = [latency_by_run[index] for index in sample if latency_by_run[index].size]
            if selected:
                bootstrap_values.append(float(np.quantile(np.concatenate(selected), q)))
        quantiles[label] = {"milliseconds": point, "cluster_bootstrap_95ci": percentile_ci(np.array(bootstrap_values)) if bootstrap_values else None}
    loss = effective_loss(config)
    retry = int(config["retries"])
    object_success = 1.0 - loss ** (retry + 1)
    analytic = object_success ** STAGE_COUNT[config["profile"]] if config.get("loss_model", "iid") == "iid" else None
    result = {
        "classification": "NETWORK EMULATED",
        "cluster_unit": "independent Mininet topology/process run",
        "runs": len(run_rows), "sessions": sum(len(rows) for rows in run_rows),
        "warmup_sessions_excluded_from_latency": warmup,
        "empirical_success": float(run_success.mean()) if run_success.size else None,
        "run_cluster_bootstrap_95ci": percentile_ci(success_boot) if success_boot.size else None,
        "primary_bernoulli_session_index": primary_index,
        "primary_bernoulli_successes": int(sum(primary)), "primary_bernoulli_total": len(primary),
        "primary_wilson_95ci": wilson(int(sum(primary)), len(primary)),
        "analytic_object_success": object_success, "analytic_profile_success": analytic,
        "absolute_error": abs(float(run_success.mean()) - analytic) if run_success.size and analytic is not None else None,
        "latency": quantiles, "bootstrap_replicates": bootstrap_reps,
    }
    (cell / "statistical_summary.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    return result


def paired_profile_summary(cells: list[Path], bootstrap_reps: int) -> list[dict]:
    grouped: dict[tuple, dict[str, Path]] = {}
    for cell in cells:
        config = json.loads((cell / "config.json").read_text(encoding="utf-8"))
        key = tuple(config.get(name) for name in (
            "loss", "retries", "delay", "bandwidth", "jitter", "payload",
            "loss_model", "gilbert_profile", "factor", "value",
        ))
        grouped.setdefault(key, {})[config["profile"]] = cell
    output = []
    for key, profiles in grouped.items():
        if "CHRONOS_FAST" not in profiles or len(profiles) < 2:
            continue
        raw_by_profile: dict[str, list[list[dict]]] = {}
        seed_by_profile: dict[str, list[int]] = {}
        for profile, cell in profiles.items():
            rows_by_run = []
            seeds = []
            for run in sorted(cell.glob("run-*")):
                if not (run / "complete.json").exists() or not (run / "raw.jsonl").exists():
                    continue
                rows = [json.loads(line) for line in (run / "raw.jsonl").read_text(encoding="utf-8").splitlines() if line]
                rows_by_run.append(rows)
                seeds.append(int(rows[0]["run_seed"]))
            raw_by_profile[profile] = rows_by_run
            seed_by_profile[profile] = seeds
        baseline_seeds = seed_by_profile["CHRONOS_FAST"]
        if any(seeds != baseline_seeds for seeds in seed_by_profile.values()):
            raise ValueError(f"paired seed blocks do not align for condition {key}")
        count = len(baseline_seeds)
        if not count:
            continue
        rng = np.random.default_rng(MASTER_SEED + len(output) + 100000)
        samples = rng.integers(0, count, size=(bootstrap_reps, count))
        base_success = np.array([np.mean([row["success"] for row in rows]) for rows in raw_by_profile["CHRONOS_FAST"]])
        comparisons = {}
        for profile, rows_by_run in raw_by_profile.items():
            if profile == "CHRONOS_FAST":
                continue
            profile_success = np.array([np.mean([row["success"] for row in rows]) for rows in rows_by_run])
            differences = profile_success - base_success
            boot = differences[samples].mean(axis=1)
            comparisons[profile] = {
                "mean_success_difference_vs_CHRONOS_FAST": float(differences.mean()),
                "paired_run_cluster_bootstrap_95ci": percentile_ci(boot),
                "paired_runs": count,
            }
        output.append({"condition": list(key), "paired_seed_verified": True, "comparisons": comparisons})
    return output


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("experiment", choices=("E0", "E1", "E2", "E3", "E4"))
    parser.add_argument("--bootstrap", type=int, default=10000)
    args = parser.parse_args()
    root = PROJECT / "results" / args.experiment
    cells = sorted(path for path in root.glob("cell-*") if path.is_dir())
    if not cells and (root / "config.json").exists():
        cells = [root]
    summaries = {cell.name: summarize_cell(cell, args.bootstrap) for cell in cells if (cell / "config.json").exists()}
    paired = paired_profile_summary([cell for cell in cells if (cell / "config.json").exists()], args.bootstrap)
    combined = {"experiment": args.experiment, "cells_summarized": len(summaries), "cells": summaries,
                "paired_profile_differences": paired}
    (root / "statistical_summary.json").write_text(json.dumps(combined, indent=2), encoding="utf-8")
    print(f"summarized {len(summaries)} cells")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
