#!/usr/bin/env python3
"""Generate every evidence-bearing TeX fragment from current summaries."""
from __future__ import annotations

import json
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
GENERATED = PROJECT / "manuscript" / "generated"


def load(path: Path) -> dict | None:
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None


def tex(value: object) -> str:
    text = str(value)
    for old, new in (("\\", r"\textbackslash{}"), ("_", r"\_"), ("%", r"\%"), ("&", r"\&"), ("#", r"\#")):
        text = text.replace(old, new)
    return text


EXPECTED_CELLS = {"E0": 1, "E1": 112, "E2": 9, "E3": 76, "E4": 24, "E5": 7,
                  "E6": 4, "E7": 3, "E8": 12, "E9": 1, "E10": 1,
                  "E11": 7, "E12": 5}


def experiment_status(experiment: str, source_hash: str | None) -> tuple[int, int, bool]:
    root = PROJECT / "results" / experiment
    summaries = sorted(root.glob("cell-*/summary.json")) if root.exists() else []
    if not summaries and (root / "summary.json").exists():
        summaries = [root / "summary.json"]
    passed = 0
    for path in summaries:
        config = load(path.parent / "config.json") or {}
        if (load(path) or {}).get("overall_passed") is True and config.get("source_tree_sha256") == source_hash:
            passed += 1
    return len(summaries), passed, len(summaries) == EXPECTED_CELLS[experiment] and passed == len(summaries)


def main() -> int:
    GENERATED.mkdir(parents=True, exist_ok=True)
    formal = load(PROJECT / "formal" / "tamarin" / "results" / "summary.json") or {}
    mutations = load(PROJECT / "formal" / "tamarin" / "results" / "mutations" / "summary.json") or {}
    exact = load(PROJECT / "formal" / "tamarin" / "results" / "formal_exact_checker.json") or {}
    source = load(PROJECT / "SOURCE_MANIFEST.json") or {}
    source_hash = source.get("source_tree_sha256")
    formal_current = formal.get("source_tree_sha256") == source_hash
    mutation_current = mutations.get("source_tree_sha256") == source_hash
    exact_current = exact.get("source_tree_sha256") == source_hash
    statuses = {f"E{i}": experiment_status(f"E{i}", source_hash) for i in range(13)}
    all_network = all(status[2] for status in statuses.values())
    if formal_current and formal.get("overall_verified") is True and formal.get("verified_lemma_count") == 13:
        formal_sentence = (
            "Tamarin Prover 1.12.0 with Maude 3.1 verified all 13 declared lemmas "
            "across three warning-free positive models."
        )
    else:
        formal_sentence = "The executable symbolic models are present, but the complete proof is not verified."
    if all_network:
        network_sentence = "All prespecified E0--E12 Mininet/network-wrapped batches passed the raw-artifact and state-oracle audit."
    else:
        done = ", ".join(name for name, status in statuses.items() if status[2]) or "none"
        network_sentence = f"Network emulation is incomplete; only these experiment batches currently pass: {done}."
    narrative = (
        "The formal evidence comprises %d/%d verified lemmas, %d/%d exact checks, and %d/4 expected mutation attacks. "
        "The network statement above is generated from per-cell summaries and is intentionally fail-closed."
        % (
            formal.get("verified_lemma_count", 0) if formal_current else 0,
            formal.get("declared_lemma_count", 0) if formal_current else 0,
            exact.get("checks_passed", 0) if exact_current else 0,
            exact.get("checks_total", 0) if exact_current else 0,
            sum(item.get("expected_attack_found") is True for item in mutations.get("models", [])) if mutation_current else 0,
        )
    )
    macros = (
        f"% source_tree_sha256={source.get('source_tree_sha256', 'missing')}\n"
        f"\\newcommand{{\\FormalEvidenceSentence}}{{{tex(formal_sentence)}}}\n"
        f"\\newcommand{{\\NetworkEvidenceSentence}}{{{tex(network_sentence)}}}\n"
        f"\\newcommand{{\\GeneratedResultsNarrative}}{{{tex(narrative)}}}\n"
    )
    (GENERATED / "evidence_macros.tex").write_text(macros, encoding="utf-8")

    rows = []
    for model in formal.get("models", []):
        for lemma in model.get("declared_lemmas", []):
            verdict = model.get("verdicts", {}).get(lemma, "missing") if formal_current else "STALE SOURCE HASH"
            rows.append(f"{tex(model['model'])} & {tex(lemma)} & {tex(verdict)} \\\\")
    formal_table = """\\begin{table*}[t]
\\centering\\small
\\caption{Positive symbolic proof results generated from the strict runner summary.}
\\label{tab:formal}
\\begin{tabular}{lll}\\toprule
Theory & Declared lemma & Strict verdict \\\\ \\midrule
%s
\\bottomrule\\end{tabular}
\\end{table*}
""" % "\n".join(rows)
    (GENERATED / "formal_table.tex").write_text(formal_table, encoding="utf-8")

    network_rows = []
    for experiment, (cells, passed, complete) in statuses.items():
        network_rows.append(f"{experiment} & {cells} & {passed} & {'PASS' if complete else 'INCOMPLETE'} \\\\")
    network_table = """\\begin{table}[t]
\\centering\\small
\\caption{Current network/stateful batch status generated from retained summaries.}
\\label{tab:network-status}
\\begin{tabular}{lrrl}\\toprule
Batch & Cells & Passing & Status \\\\ \\midrule
%s
\\bottomrule\\end{tabular}
\\end{table}
""" % "\n".join(network_rows)
    (GENERATED / "network_table.tex").write_text(network_table, encoding="utf-8")
    print(json.dumps({"formal_verified": formal_current and formal.get("overall_verified") is True, "all_network_complete": all_network, "statuses": statuses}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
