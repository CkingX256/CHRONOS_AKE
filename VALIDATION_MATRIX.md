# Validation Matrix

Allowed evidence labels are used literally; no layer is promoted into another.

| Claim/object | Classification | Evidence |
|---|---|---|
| Quorum intersection and conditional non-equivocation argument | THEOREM | `manuscript/CHRONOS_AKE_TDSC.tex` |
| Fast/Sync/QER security lemmas | SYMBOLIC VERIFIED | `formal/tamarin/results/summary.json` |
| Quorum/schema/constructor identities | EXACT CHECKED | `formal/tamarin/results/formal_exact_checker.json` |
| Canonical CBOR, crypto, durable-state regressions | IMPLEMENTATION TESTED | `tests/` |
| E0 Mininet namespace/UDP/pcap sanity | NETWORK EMULATED | `results/E0/` |
| Physical radio/hardware/silicon PUF behavior | UNTESTED HARDWARE ASSUMPTION | `none` |
