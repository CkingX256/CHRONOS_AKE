#!/usr/bin/env python3
"""Generate evidence-layer reports only from machine-readable run artifacts."""
from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
EXPECTED_CELLS = {"E0": 1, "E1": 112, "E2": 9, "E3": 76, "E4": 24, "E5": 7,
                  "E6": 4, "E7": 3, "E8": 12, "E9": 1, "E10": 1,
                  "E11": 7, "E12": 5}


def load(path: Path) -> dict | None:
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None


def write(path: Path, body: str) -> None:
    path.write_text(body.rstrip() + "\n", encoding="utf-8")


def main() -> int:
    formal = load(PROJECT / "formal" / "tamarin" / "results" / "summary.json") or {}
    mutations = load(PROJECT / "formal" / "tamarin" / "results" / "mutations" / "summary.json") or {}
    exact = load(PROJECT / "formal" / "tamarin" / "results" / "formal_exact_checker.json") or {}
    source = load(PROJECT / "SOURCE_MANIFEST.json") or {}
    audit = load(PROJECT / "results" / "artifact_audit.json") or {}
    source_hash = source.get("source_tree_sha256")
    formal_current = formal.get("source_tree_sha256") == source_hash
    mutation_current = mutations.get("source_tree_sha256") == source_hash
    exact_current = exact.get("source_tree_sha256") == source_hash
    formal_verified = formal_current and formal.get("overall_verified") is True
    mutation_verified = mutation_current and mutations.get("all_expected_attacks_found") is True
    exact_verified = exact_current and exact.get("all_passed") is True
    models = formal.get("models", [])
    lemma_rows = []
    for model in models:
        for lemma in model.get("declared_lemmas", []):
            verdict = model.get("verdicts", {}).get(lemma, "missing") if formal_current else "STALE SOURCE HASH"
            lemma_rows.append(f"| `{model['model']}` | `{lemma}` | {verdict} |")
    write(PROJECT / "FORMAL_PROOF_REPORT.md", f"""# Formal Proof Report

Generated from `formal/tamarin/results/summary.json`; it is not a hand-entered claim.

- Tool: Tamarin Prover 1.12.0 with Maude 3.1
- Positive models: {len(models)}
- Declared/verified lemmas: {formal.get('declared_lemma_count', 0) if formal_current else 0}/{formal.get('verified_lemma_count', 0) if formal_current else 0}
- `source_hash_current`: `{str(formal_current).lower()}`
- `overall_verified`: `{str(formal_verified).lower()}`
- Run interval (UTC): {formal.get('started_at', 'missing')} to {formal.get('ended_at', 'missing')}
- Exact/combinatorial checks: {exact.get('checks_passed', 0) if exact_current else 0}/{exact.get('checks_total', 0) if exact_current else 0} (`EXACT CHECKED`, not a symbolic proof)
- Mutation negative controls: {sum(bool(item.get('expected_attack_found')) for item in mutations.get('models', [])) if mutation_current else 0}/4 expected attacks found. These are weakened-model controls, not attacks on the full protocol.

| Model | Lemma | Verdict |
|---|---|---|
{chr(10).join(lemma_rows)}

The claim is conditional on the abstractions and exceptions documented in `SECURITY_BOUNDARY.md`. Full stdout, stderr, commands, exit codes, warning checks, and per-lemma timings are retained below `formal/tamarin/results/`.
""")
    network_lines = []
    for experiment in (f"E{i}" for i in range(13)):
        root = PROJECT / "results" / experiment
        cells = list(root.glob("cell-*/summary.json")) if root.exists() else []
        if not cells and (root / "summary.json").exists():
            cells = [root / "summary.json"]
        passed = sum(
            (load(path) or {}).get("overall_passed") is True
            and (load(path.parent / "config.json") or {}).get("source_tree_sha256") == source_hash
            for path in cells
        )
        complete = len(cells) == EXPECTED_CELLS[experiment] and passed == len(cells)
        network_lines.append(f"| {experiment} | {len(cells)}/{EXPECTED_CELLS[experiment]} | {passed} | {'complete' if complete else 'INCOMPLETE'} |")
    write(PROJECT / "MININET_EXPERIMENT_REPORT.md", f"""# Mininet Experiment Report

This report is generated from current artifacts. `INCOMPLETE` is deliberate and may not be cited as a completed result.

| Experiment | Cells present | Cells passing | Status |
|---|---:|---:|---|
{chr(10).join(network_lines)}

Mininet results are network emulation using Linux namespaces, OVSBridge, TC/netem, UDP sockets, and independent processes. They are not measurements from physical hardware, real radio channels, or silicon PUFs. Failed and calibration runs remain under `results/failed/` and `results/calibration/` and are excluded from primary inference.
""")
    categories = [
        ("Quorum intersection and conditional non-equivocation argument", "THEOREM", "manuscript/CHRONOS_AKE_TDSC.tex"),
        ("Fast/Sync/QER security lemmas", "SYMBOLIC VERIFIED" if formal_verified else "IMPLEMENTATION TESTED", "formal/tamarin/results/summary.json"),
        ("Quorum/schema/constructor identities", "EXACT CHECKED" if exact_verified else "IMPLEMENTATION TESTED", "formal/tamarin/results/formal_exact_checker.json"),
        ("Canonical CBOR, crypto, durable-state regressions", "IMPLEMENTATION TESTED", "tests/"),
        ("E0 Mininet namespace/UDP/pcap sanity", "NETWORK EMULATED" if (
            (load(PROJECT / "results" / "E0" / "summary.json") or {}).get("overall_passed") is True
            and (load(PROJECT / "results" / "E0" / "config.json") or {}).get("source_tree_sha256") == source_hash
        ) else "IMPLEMENTATION TESTED", "results/E0/"),
        ("Physical radio/hardware/silicon PUF behavior", "UNTESTED HARDWARE ASSUMPTION", "none"),
    ]
    matrix_rows = "\n".join(f"| {item} | {classification} | `{evidence}` |" for item, classification, evidence in categories)
    write(PROJECT / "VALIDATION_MATRIX.md", f"""# Validation Matrix

Allowed evidence labels are used literally; no layer is promoted into another.

| Claim/object | Classification | Evidence |
|---|---|---|
{matrix_rows}
""")
    command_path = PROJECT / "results" / "reproduce_commands.jsonl"
    commands = [json.loads(line) for line in command_path.read_text(encoding="utf-8").splitlines() if line] if command_path.exists() else []
    record = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "git_commit": None,
        "source_tree_sha256": source.get("source_tree_sha256"),
        "formal_source_hash_current": formal_current,
        "formal_overall_verified": formal_verified,
        "formal_declared_lemmas": formal.get("declared_lemma_count") if formal_current else 0,
        "formal_verified_lemmas": formal.get("verified_lemma_count") if formal_current else 0,
        "mutation_source_hash_current": mutation_current,
        "mutation_negative_controls_passed": mutation_verified,
        "exact_source_hash_current": exact_current,
        "exact_checks_passed": exact.get("checks_passed") if exact_current else 0,
        "exact_checks_total": exact.get("checks_total") if exact_current else 0,
        "full_artifact_audit_passed": audit.get("overall_passed") is True,
        "status": "PASS" if audit.get("overall_passed") is True else "INCOMPLETE",
        "commands": commands,
        "artifact_audit": audit,
    }
    (PROJECT / "ACTUAL_RUN_RECORD.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    command_rows = "\n".join(
        f"| {item.get('step')} | `{item.get('exit_code')}` | {item.get('started_at')} | {item.get('ended_at')} |"
        for item in commands
    ) or "| no full run recorded | -- | -- | -- |"
    write(PROJECT / "FINAL_AUDIT_TABLE.md", f"""# Final Command and Exit-Code Table

Overall full artifact audit: `{str(audit.get('overall_passed') is True).lower()}`.

| Step | Exit code | Started (UTC) | Ended (UTC) |
|---|---:|---|---|
{command_rows}
""")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
