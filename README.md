# CHRONOS-AKE

CHRONOS-AKE is an authenticated key-establishment research artifact with three execution profiles: a fast path, an anchor-synchronization path, and quorum-assisted emergency recovery. This repository contains the protocol schema, executable Python reference implementation, SQLite-backed durable state, Tamarin models, negative controls, exact checkers, real-Mininet experiment harness, analysis scripts, figures, and manuscript source.

## Verified release status

The bundled evidence summaries come from a completed closure run:

| Evidence layer | Result |
|---|---|
| Positive Tamarin models | 3 models, 13/13 declared lemmas verified |
| Negative controls | 4/4 expected attacks found |
| Exact/combinatorial checks | 117/117 passed |
| Network emulation | E0--E12 completed under Mininet/OVS/netem |
| Manuscript | 7 pages, build and page-render checks passed |

These classifications are intentionally separate. Mininet results are network emulation, not hardware, radio-channel, or silicon-PUF measurements. See [SECURITY_BOUNDARY.md](SECURITY_BOUNDARY.md) and [VALIDATION_MATRIX.md](VALIDATION_MATRIX.md).

## Repository layout

```text
formal/tamarin/     Tamarin theories, strict runners, and mutations
reference/          Canonical CBOR schema and reference protocol implementation
mininet/            UDP nodes, topology, transport, netem, and fault scenarios
scripts/            Reproduction, statistics, audit, figure, and paper tooling
tests/              Unit and regression tests
manuscript/         LaTeX source and generated evidence fragments
figures/            Rebuilt PDF and PNG figures
paper/              Verified release PDF
evidence/           Compact formal and E0--E12 statistical summaries
legacy/             Provenance note for separately retained legacy inputs
```

## Lightweight checks

Python 3.10 or newer is recommended.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m compileall -q reference mininet scripts tests
python -W error -m pytest -q tests
python formal/tamarin/formal_exact_checker.py
```

The exact checker is not a substitute for symbolic verification. Running the Tamarin models requires Tamarin Prover 1.12.0 and Maude.

## Full reproduction

The full workflow targets Ubuntu 22.04 or WSL2 Ubuntu 22.04 and requires root privileges for Mininet, OVS, network namespaces, traffic control, packet capture, and ext4 durability trials:

```bash
sudo bash ./scripts/reproduce_all.sh --full
```

The workflow is fail-closed: warnings, timeouts, missing lemmas, positive-model attacks, missing expected mutation attacks, incomplete trials, absent packet captures, hash mismatches, LaTeX failures, unresolved references, and claim mismatches produce a nonzero exit status. Detailed setup and storage requirements are in [REPRODUCIBILITY.md](REPRODUCIBILITY.md).

## Evidence and raw data

This source repository contains compact machine-readable summaries in [`evidence/`](evidence/README.md). The complete raw-data artifact is kept separately because it contains 98,280 entries and compressed packet captures:

- File: `CHRONOS_AKE_TDSC_Closure.zip`
- Size: 424,428,335 bytes (404.77 MiB)
- SHA-256: `bfa0a58ec871fd17523013eac233f39ef0936e9b5f298a85e9d1a29370593676`

The release PDF is [`paper/CHRONOS_AKE_TDSC.pdf`](paper/CHRONOS_AKE_TDSC.pdf). Its SHA-256 is `15033dec110b5c19a6af2bb48791c00c14e7733063813ef74b0b89a36394ab94`.

## Citation and license

Citation metadata is provided in [CITATION.cff](CITATION.cff). The repository is distributed for academic inspection and reproducibility under the terms in [LICENSE](LICENSE).
