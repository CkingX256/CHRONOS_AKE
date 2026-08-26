# Reproducibility

## Supported environment

The full workflow targets Ubuntu 22.04, including WSL2 Ubuntu 22.04. It installs and records Tamarin Prover 1.12.0, Maude, Mininet, Open vSwitch, Linux traffic control, tcpdump/tshark, Python dependencies, TeX Live, latexmk, and Poppler.

The workflow requires root privileges because it creates network namespaces, configures OVS and qdisc state, captures packets, and performs crash/durability trials on a native Linux filesystem.

## Full entry point

From the repository root:

```bash
sudo bash ./scripts/reproduce_all.sh --full
```

SQLite crash and durability state is staged under `/var/tmp/chronos-ake-closure-state`. The runner rejects non-ext2/3/4 storage for those trials. Source files and completed artifacts remain in the repository tree.

## Execution order

The entry point runs:

1. dependency bootstrap and environment capture;
2. deterministic protocol-vector and Tamarin-model generation;
3. Python compilation and pytest;
4. all positive Tamarin models and all four mutation controls;
5. exact/combinatorial checks;
6. Mininet sanity and E0--E12 sequentially;
7. statistical summaries and artifact hashes;
8. figures, generated manuscript fragments, claim lint, LaTeX build, and page rendering;
9. two full audits separated by report generation; and
10. deterministic release archive creation.

Mininet batches are deliberately sequential because OVS and namespace cleanup is global. Parallel topology runs would invalidate isolation.

## Determinism and provenance

- Master experiment seed: `20260822`.
- Per-run seeds: SHA-256-derived from experiment, cell, and run index.
- Source identity: deterministic `source_tree_sha256` plus per-file hashes.
- Legacy inputs: separate SHA-256 manifest; never counted as current evidence.
- Git identity: the preserved closure evidence reports `git_commit=null` because that run preceded repository publication. A repository commit should be recorded separately by the release process.

Linux `tc netem` on the supported Ubuntu kernel does not expose a seed option. Paired experiment blocks therefore share topology indices, run indices, and configured conditions; they do not claim identical kernel pseudo-random draws.

## Fail-closed rules

The run fails on any warning, timeout, missing declared lemma, positive-model attack, missing expected mutation attack, incomplete trial, missing or empty packet capture, schema mismatch, source or artifact hash mismatch, figure mismatch, LaTeX error, unresolved reference, claim mismatch, or nonzero subprocess exit.

Failed and calibration attempts are retained separately and are never included in primary summaries. Plaintext release occurs only after durable replay and release-intent commit. Resume is permitted only when saved configuration and source identity match the requested run.

## Published evidence

The GitHub source package includes compact summaries under `evidence/`; it excludes raw packet captures and per-session logs. The complete closure archive is identified in `evidence/release_record.json` by exact byte count and SHA-256.
