#!/usr/bin/env python3
"""Fail-closed audit of formal, network, manuscript, and raw artifacts."""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
from pathlib import Path
import re

PROJECT = Path(__file__).resolve().parents[1]


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


def check_formal(errors: list[str]) -> dict:
    root = PROJECT / "formal" / "tamarin" / "results"
    required = (root / "summary.json", root / "mutations" / "summary.json", root / "formal_exact_checker.json")
    for path in required:
        if not path.exists():
            errors.append(f"missing formal artifact: {path.relative_to(PROJECT)}")
    if errors:
        return {}
    positive, mutations, exact = map(load, required)
    source = load(PROJECT / "SOURCE_MANIFEST.json").get("source_tree_sha256") if (PROJECT / "SOURCE_MANIFEST.json").exists() else None
    for label, artifact in (("positive Tamarin", positive), ("mutations", mutations), ("exact checker", exact)):
        if artifact.get("source_tree_sha256") != source:
            errors.append(f"{label} source_tree_sha256 does not match current source")
    if positive.get("overall_verified") is not True:
        errors.append("positive Tamarin overall_verified is not true")
    if positive.get("declared_lemma_count") != 13 or positive.get("verified_lemma_count") != 13:
        errors.append("positive Tamarin lemma count is not exactly 13/13")
    if any(model.get("all_verified") is not True for model in positive.get("models", [])):
        errors.append("at least one positive model is not fully verified")
    if mutations.get("negative_control") is not True or mutations.get("all_expected_attacks_found") is not True:
        errors.append("mutation negative controls are incomplete")
    if len(mutations.get("models", [])) != 4:
        errors.append("mutation model count is not exactly four")
    if exact.get("all_passed") is not True or exact.get("checks_total") != exact.get("checks_passed"):
        errors.append("exact checker is incomplete")
    return {"positive": positive, "mutations": mutations, "exact": exact}


def expected_network_cells() -> dict[str, tuple[int | None, int, int]]:
    # cells (None means scenario-defined), independent runs per cell, sessions per run.
    return {
        "E0": (1, 1, 10), "E1": (112, 30, 100), "E2": (9, 30, 50),
        "E3": (76, 30, 50), "E4": (24, 30, 50), "E5": (7, 30, 1),
        "E6": (4, 30, 1), "E7": (3, 30, 1), "E8": (12, 30, 100),
        "E9": (1, 30, 1), "E10": (1, 30, 1), "E11": (7, 30, 1),
        "E12": (5, 30, 1),
    }


def audit_cell(cell: Path, runs_expected: int, sessions_expected: int, errors: list[str]) -> dict:
    relative = cell.relative_to(PROJECT).as_posix()
    cell_config = load(cell / "config.json") if (cell / "config.json").exists() else {}
    source = load(PROJECT / "SOURCE_MANIFEST.json").get("source_tree_sha256") if (PROJECT / "SOURCE_MANIFEST.json").exists() else None
    if cell_config and cell_config.get("source_tree_sha256") != source:
        errors.append(f"{relative}: batch source_tree_sha256 mismatch")
    required = ("config.json", "environment.json", "raw.csv", "summary.json", "stdout.log", "stderr.log")
    for name in required:
        if not (cell / name).exists():
            errors.append(f"{relative}: missing {name}")
    summary_path = cell / "summary.json"
    if summary_path.exists():
        summary = load(summary_path)
        expected_hashes = summary.get("artifact_hashes")
        if not isinstance(expected_hashes, dict) or not expected_hashes:
            errors.append(f"{relative}: missing finalized artifact hash map")
        else:
            actual_files = {
                path.relative_to(cell).as_posix(): path
                for path in cell.rglob("*") if path.is_file() and path != summary_path
            }
            if set(actual_files) != set(expected_hashes):
                errors.append(f"{relative}: artifact hash file set mismatch")
            for name, path in actual_files.items():
                if expected_hashes.get(name) != digest(path):
                    errors.append(f"{relative}: SHA-256 mismatch for {name}")
    runs = sorted(path for path in cell.glob("run-*") if path.is_dir())
    if len(runs) != runs_expected:
        errors.append(f"{relative}: expected {runs_expected} runs, found {len(runs)}")
    for run in runs:
        completion = run / "complete.json"
        raw = run / "raw.jsonl"
        pcap = run / "udp.pcap.gz"
        if not completion.exists() or load(completion).get("complete") is not True:
            errors.append(f"{run.relative_to(PROJECT).as_posix()}: incomplete run")
        elif completion.exists():
            complete_data = load(completion)
            if complete_data.get("source_tree_sha256") != source:
                errors.append(f"{run.relative_to(PROJECT).as_posix()}: run source_tree_sha256 mismatch")
            pcap_metrics = complete_data.get("pcap", {})
            if pcap_metrics.get("packets", 0) <= 0 or pcap_metrics.get("wire_bytes", 0) <= 0 or pcap_metrics.get("tshark_returncode") != 0:
                errors.append(f"{run.relative_to(PROJECT).as_posix()}: invalid pcap packet/wire-byte metrics")
        if not raw.exists():
            errors.append(f"{run.relative_to(PROJECT).as_posix()}: missing raw.jsonl")
        else:
            count = sum(1 for line in raw.read_text(encoding="utf-8").splitlines() if line)
            if count != sessions_expected:
                errors.append(f"{run.relative_to(PROJECT).as_posix()}: expected {sessions_expected} records, found {count}")
        if not pcap.exists() or pcap.stat().st_size <= 24:
            errors.append(f"{run.relative_to(PROJECT).as_posix()}: missing or empty compressed pcap")
        elif pcap.exists():
            try:
                with gzip.open(pcap, "rb") as stream:
                    if len(stream.read(24)) < 24:
                        errors.append(f"{run.relative_to(PROJECT).as_posix()}: truncated pcap")
            except gzip.BadGzipFile:
                errors.append(f"{run.relative_to(PROJECT).as_posix()}: invalid gzip pcap")
        if cell_config.get("experiment") in {"E0", "E1", "E2", "E3", "E4"}:
            node_log = run / "B-node.jsonl"
            if not node_log.exists():
                errors.append(f"{run.relative_to(PROJECT).as_posix()}: missing cryptographic receiver log")
            else:
                events = [json.loads(line) for line in node_log.read_text(encoding="utf-8").splitlines() if line]
                receives = [event for event in events if event.get("event") == "receive"]
                if not receives or any(event.get("crypto_valid") is not True for event in receives):
                    errors.append(f"{run.relative_to(PROJECT).as_posix()}: receiver crypto validation missing/false")
    return {"path": relative, "runs": len(runs)}


def check_network(errors: list[str], full: bool) -> dict:
    batches: dict[str, object] = {}
    for experiment, (expected_cells, runs, sessions) in expected_network_cells().items():
        root = PROJECT / "results" / experiment
        if not root.exists():
            if full:
                errors.append(f"missing network experiment {experiment}")
            continue
        cells = sorted(path for path in root.glob("cell-*") if path.is_dir())
        if not cells and (root / "config.json").exists():
            cells = [root]
        if expected_cells is not None and len(cells) != expected_cells:
            errors.append(f"{experiment}: expected {expected_cells} cells, found {len(cells)}")
        batches[experiment] = [audit_cell(cell, runs, sessions, errors) for cell in cells]
    return batches


def check_manuscript(errors: list[str], full: bool) -> dict:
    pdf = PROJECT / "output" / "pdf" / "CHRONOS_AKE_TDSC.pdf"
    log = PROJECT / "manuscript" / "build" / "CHRONOS_AKE_TDSC.log"
    render = PROJECT / "manuscript" / "render_verification.json"
    claim_lint = PROJECT / "results" / "claim_lint.json"
    figure_manifest = PROJECT / "figures" / "manifest.json"
    if full:
        for path in (pdf, log, render, claim_lint, figure_manifest):
            if not path.exists():
                errors.append(f"missing manuscript artifact: {path.relative_to(PROJECT)}")
    if log.exists():
        text = log.read_text(encoding="utf-8", errors="replace")
        forbidden = ("LaTeX Error", "undefined references", "There were undefined references", "multiply defined")
        for marker in forbidden:
            if marker.lower() in text.lower():
                errors.append(f"manuscript log contains: {marker}")
    if render.exists() and load(render).get("all_pages_verified") is not True:
        errors.append("page-render verification is not true")
    if claim_lint.exists() and load(claim_lint).get("overall_passed") is not True:
        errors.append("manuscript claim lint is not true")
    if figure_manifest.exists():
        figures = load(figure_manifest).get("sha256", {})
        if len(figures) != 16:
            errors.append(f"expected 16 generated PDF/PNG figure files, found {len(figures)}")
        for name, expected in figures.items():
            path = PROJECT / "figures" / name
            if not path.exists() or digest(path) != expected:
                errors.append(f"figure missing or hash mismatch: {name}")
        for relative, expected in load(figure_manifest).get("source_summary_sha256", {}).items():
            path = PROJECT / relative
            if not path.exists() or digest(path) != expected:
                errors.append(f"figure source summary missing or changed: {relative}")
    return {"pdf": str(pdf.relative_to(PROJECT)) if pdf.exists() else None, "sha256": digest(pdf) if pdf.exists() else None}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--full", action="store_true")
    args = parser.parse_args()
    errors: list[str] = []
    report = {
        "formal": check_formal(errors),
        "network": check_network(errors, args.full),
        "manuscript": check_manuscript(errors, args.full),
    }
    report["errors"] = errors
    report["overall_passed"] = not errors
    target = PROJECT / "results" / "artifact_audit.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"overall_passed": not errors, "error_count": len(errors)}, indent=2))
    return 0 if not errors else 2


if __name__ == "__main__":
    raise SystemExit(main())
