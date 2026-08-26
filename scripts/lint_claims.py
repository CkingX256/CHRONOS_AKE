#!/usr/bin/env python3
"""Reject manuscript claims that exceed machine-readable evidence."""
from __future__ import annotations

import json
import hashlib
from pathlib import Path
import re

PROJECT = Path(__file__).resolve().parents[1]


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def main() -> int:
    errors: list[str] = []
    tex = (PROJECT / "manuscript" / "CHRONOS_AKE_TDSC.tex").read_text(encoding="utf-8")
    macros = (PROJECT / "manuscript" / "generated" / "evidence_macros.tex").read_text(encoding="utf-8")
    formal = load(PROJECT / "formal" / "tamarin" / "results" / "summary.json")
    source_hash = load(PROJECT / "SOURCE_MANIFEST.json").get("source_tree_sha256")
    if f"source_tree_sha256={source_hash}" not in macros:
        errors.append("generated evidence macros have a stale source_tree_sha256")
    formal_current = formal.get("source_tree_sha256") == source_hash
    if not formal_current and formal.get("overall_verified") is True:
        errors.append("formal summary source_tree_sha256 is stale")
    if not formal_current or formal.get("overall_verified") is not True:
        if re.search(r"verified all\s+13", tex + macros, re.I):
            errors.append("manuscript claims 13 verified lemmas while overall_verified is false")
    else:
        if formal.get("declared_lemma_count") != 13 or formal.get("verified_lemma_count") != 13:
            errors.append("formal summary does not contain exact 13/13 count")
    forbidden = {
        r"\\tag\s*\{": "manual equation tag",
        r"fig_adaptive": "legacy adaptive figure",
        r"Monte Carlo experiments verify": "legacy unsupported Monte Carlo claim",
        r"TLS 1\.3 baseline": "unapproved equal-security TLS baseline",
    }
    for pattern, description in forbidden.items():
        if re.search(pattern, tex, re.I):
            errors.append(description)
    labels = set(re.findall(r"\\label\{([^}]+)\}", tex))
    for reference in re.findall(r"\\(?:ref|eqref)\{([^}]+)\}", tex):
        if reference not in labels:
            errors.append(f"undefined source-level reference: {reference}")
    figure_manifest = PROJECT / "figures" / "manifest.json"
    if figure_manifest.exists():
        manifest = load(figure_manifest)
        for name, expected in manifest.get("sha256", {}).items():
            path = PROJECT / "figures" / name
            if not path.exists():
                errors.append(f"missing generated figure: {name}")
            elif hashlib.sha256(path.read_bytes()).hexdigest() != expected:
                errors.append(f"generated figure hash mismatch: {name}")
    result = {"errors": errors, "overall_passed": not errors}
    (PROJECT / "results" / "claim_lint.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))
    return 0 if not errors else 2


if __name__ == "__main__":
    raise SystemExit(main())
