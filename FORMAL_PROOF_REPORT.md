# Formal Proof Report

Generated from `formal/tamarin/results/summary.json`; it is not a hand-entered claim.

- Tool: Tamarin Prover 1.12.0 with Maude 3.1
- Positive models: 3
- Declared/verified lemmas: 13/13
- `source_hash_current`: `true`
- `overall_verified`: `true`
- Run interval (UTC): 2026-08-25T06:24:48.149727+00:00 to 2026-08-25T06:25:16.260063+00:00
- Exact/combinatorial checks: 117/117 (`EXACT CHECKED`, not a symbolic proof)
- Mutation negative controls: 4/4 expected attacks found. These are weakened-model controls, not attacks on the full protocol.

| Model | Lemma | Verdict |
|---|---|---|
| `chronos_fast.spthy` | `fast_honest_execution` | verified |
| `chronos_fast.spthy` | `fast_key_secrecy` | verified |
| `chronos_fast.spthy` | `fast_authentication_and_context_binding` | verified |
| `chronos_fast.spthy` | `fast_no_cross_context_accept` | verified |
| `chronos_sync.spthy` | `sync_honest_execution` | verified |
| `chronos_sync.spthy` | `m1_authentication` | verified |
| `chronos_sync.spthy` | `m2_authentication` | verified |
| `chronos_sync.spthy` | `pending_anchor_safety` | verified |
| `chronos_sync.spthy` | `responder_never_active_before_initiator_without_A_compromise` | verified |
| `chronos_qer_f1.spthy` | `qer_honest_execution` | verified |
| `chronos_qer_f1.spthy` | `qer_non_equivocation` | verified |
| `chronos_qer_f1.spthy` | `qer_same_manifest_same_root` | verified |
| `chronos_qer_f1.spthy` | `qer_root_secrecy` | verified |

The claim is conditional on the abstractions and exceptions documented in `SECURITY_BOUNDARY.md`. Full stdout, stderr, commands, exit codes, warning checks, and per-lemma timings are retained below `formal/tamarin/results/`.
