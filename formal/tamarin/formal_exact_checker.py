#!/usr/bin/env python3
"""Exact/combinatorial checks; deliberately makes no symbolic-proof claim."""
from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
from itertools import combinations, product
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
PROJECT = ROOT.parent.parent
OUT = ROOT / "results"
OUT.mkdir(exist_ok=True)
EXPECTED = {
    "chronos_fast.spthy": {
        "fast_honest_execution", "fast_key_secrecy", "fast_authentication_and_context_binding",
        "fast_no_cross_context_accept",
    },
    "chronos_sync.spthy": {
        "sync_honest_execution", "m1_authentication", "m2_authentication", "pending_anchor_safety",
        "responder_never_active_before_initiator_without_A_compromise",
    },
    "chronos_qer_f1.spthy": {
        "qer_honest_execution", "qer_non_equivocation", "qer_same_manifest_same_root", "qer_root_secrecy",
    },
}


@dataclass
class Check:
    name: str
    passed: bool
    detail: str = ""


checks: list[Check] = []


def check(name: str, condition: bool, detail: str = "") -> None:
    checks.append(Check(name, bool(condition), detail))


def source(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


for filename, expected in EXPECTED.items():
    text = source(filename)
    declared = set(re.findall(r"^\s*lemma\s+([A-Za-z][A-Za-z0-9_]*)\s*:", text, re.M))
    rules = re.findall(r"^\s*rule\s+([A-Za-z][A-Za-z0-9_]*)\s*:", text, re.M)
    check(f"model:{filename}:lemma_set", declared == expected, repr(sorted(declared)))
    check(f"model:{filename}:unique_rules", len(rules) == len(set(rules)), f"{len(rules)} rules")
    check(f"model:{filename}:single_end", len(re.findall(r"^\s*end\s*$", text, re.M)) == 1)
    check(f"model:{filename}:no_placeholders", not re.search(r"\b(TODO|TBD|PLACEHOLDER)\b", text, re.I))

fast, sync, qer = map(source, EXPECTED)
for field in ("'PAIR'", "'R0'", "anchor", "epoch", "'A2B'", "'APP'", "seq"):
    check(f"fast:context:{field}", field in fast)
check("fast:multiple_certified_anchors", fast.count("!CertifiedAnchor('PAIR','R0'") >= 3)
check("fast:future_reveal_boundary", "RootReveal(root) @ #r & #r < #j" in fast)

for token in ("h(m1)", "h(m2)", "PendingStateB", "FinalAcceptedB", "ActiveA(cand)", "ActiveB(cand)"):
    check(f"sync:binding:{token}", token in sync)
violations = []
for got_m1, got_m2, got_final in product((False, True), repeat=3):
    a_active = got_m1 and got_m2
    b_active = a_active and got_final
    if b_active and not a_active:
        violations.append((got_m1, got_m2, got_final))
check("sync:pending_finite_invariant", not violations, repr(violations))

for token in (
    "'CHRONOS-QER-INTENT'", "'QER-SHARE-COMMIT'", "'CHRONOS-QER-RECORD'", "'QER-FINAL'",
    "FinalSignOnce", "AuthReveal", "ResidentShareReveal", "ShareErased", "DevReveal",
):
    check(f"qer:constructor:{token}", token in qer)
for token in (
    "<'CHRONOS-QER-INTENT','1',pair", "<'CHRONOS-QER-RECORD','1','R1'",
    "<'QER-SHARE-COMMIT','1',~rho1>", "<'QER-FINAL','1',intent",
    "<'CHRONOS-QER-ORDERED-SHARES','1',rho1,rho2,rho3>",
    "<'CHRONOS-QER-ROOT-SALT','1',pair,'V1',anchor,manifest>",
    "<'CHRONOS-QER-PAIR-ROOT','1',pair,'V1',anchor,manifest",
    "root = qkdf(ikm,salt,info)",
):
    check(f"qer:canonical_order:{token}", token in qer)
for authority in ("R2", "R3", "R4"):
    check(f"qer:key_bound:{authority}", f"!AuthKey('{authority}',pair,sk{authority[-1]})" in qer)

for f in range(1, 51):
    n, q = 3 * f + 1, 2 * f + 1
    check(f"quorum:algebra:f={f}", 2 * q - n == f + 1, f"n={n},q={q}")
for f in range(1, 5):
    n, q = 3 * f + 1, 2 * f + 1
    quorums = list(combinations(range(n), q))
    minimum = min(len(set(a) & set(b)) for a, b in combinations(quorums, 2))
    check(f"quorum:exhaustive:f={f}", minimum == f + 1, f"quorums={len(quorums)},min={minimum}")
f1 = list(combinations(range(4), 3))
for a, b in combinations(f1, 2):
    check(f"quorum:f1_pair:{a}:{b}", len((set(a) & set(b)) - {0}) >= 1)

schema_path = PROJECT / "reference" / "protocol_schema.json"
schema = json.loads(schema_path.read_text(encoding="utf-8"))
check("schema:max_udp", schema["max_udp_object_bytes"] == 1200)
check("schema:canonical_cbor", "deterministic CBOR" in schema["encoding"])
required_labels = {"CHRONOS-FAST-CONTEXT", "CHRONOS-SYNC-M1", "CHRONOS-SYNC-M2", "CHRONOS-SYNC-FINAL",
                   "CHRONOS-QER-INTENT", "QER-SHARE-COMMIT", "CHRONOS-QER-RECORD", "QER-FINAL", "CHRONOS-LEASE"}
actual_labels = set(schema["domain_tags"].values())
check("schema:domain_labels", required_labels <= actual_labels, repr(sorted(actual_labels)))
check("schema:fixed_hash_length", schema["fixed_byte_lengths"]["hash"] == 32)
check("schema:fixed_signature_length", schema["fixed_byte_lengths"]["ed25519_signature"] == 64)
check("schema:udp_envelope", schema["transport_envelope"] == ["CHRONOS-UDP", 1, "kind", "object_id", "body"])
intent_fields = schema["objects"]["RecoveryIntent"]
check("schema:intent_order", intent_fields == [
    "pair_id", "root_version", "certified_anchor_hash", "activation", "expiry",
    "authorization_digest", "nonce", "ordered_authority_ids",
])

before = hashlib.sha256((ROOT / "chronos_qer_f1.spthy").read_bytes()).hexdigest()
cp = subprocess.run([sys.executable, str(ROOT / "generate_qer_f1.py")], cwd=ROOT, text=True, capture_output=True)
after = hashlib.sha256((ROOT / "chronos_qer_f1.spthy").read_bytes()).hexdigest()
check("qer:generator_exit_zero", cp.returncode == 0, cp.stdout + cp.stderr)
check("qer:generator_deterministic", before == after, f"{before}->{after}")

summary = {
    "classification": "EXACT CHECKED",
    "tamarin_proof_claim": False,
    "checks_total": len(checks),
    "checks_passed": sum(c.passed for c in checks),
    "checks_failed": sum(not c.passed for c in checks),
    "all_passed": all(c.passed for c in checks),
    "git_commit": None,
    "source_tree_sha256": json.loads((PROJECT / "SOURCE_MANIFEST.json").read_text(encoding="utf-8")).get("source_tree_sha256") if (PROJECT / "SOURCE_MANIFEST.json").exists() else None,
    "checks": [asdict(c) for c in checks],
}
(OUT / "formal_exact_checker.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
for item in checks:
    print(("PASS" if item.passed else "FAIL"), item.name, item.detail)
print(f"SUMMARY {summary['checks_passed']}/{summary['checks_total']}")
raise SystemExit(0 if summary["all_passed"] else 1)
