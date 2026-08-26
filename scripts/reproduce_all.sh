#!/usr/bin/env bash
set -euo pipefail

PROJECT="$(cd "$(dirname "$0")/.." && pwd)"
PYTHON="/opt/chronos-ake-venv/bin/python"
RECORD="$PROJECT/results/reproduce_commands.jsonl"
STATE_ROOT="/var/tmp/chronos-ake-closure-state"

if [[ "${1:-}" != "--full" || $# -ne 1 ]]; then
  echo "usage: sudo ./scripts/reproduce_all.sh --full" >&2
  exit 64
fi
if [[ "$(id -u)" -ne 0 ]]; then
  echo "the full Mininet/OVS workflow must run under sudo" >&2
  exit 77
fi

mkdir -p "$PROJECT/results" "$STATE_ROOT"
: > "$RECORD"

record_step() {
  local name="$1"
  shift
  local started ended rc
  started="$(date --utc --iso-8601=seconds)"
  set +e
  "$@"
  rc=$?
  set -e
  ended="$(date --utc --iso-8601=seconds)"
  /usr/bin/python3 - "$RECORD" "$name" "$started" "$ended" "$rc" "$@" <<'PY'
import json, pathlib, sys
path, name, started, ended, rc, *command = sys.argv[1:]
with pathlib.Path(path).open("a", encoding="utf-8") as stream:
    stream.write(json.dumps({"step": name, "command": command, "started_at": started,
                             "ended_at": ended, "exit_code": int(rc)}, sort_keys=True) + "\n")
PY
  if [[ "$rc" -ne 0 ]]; then
    echo "step failed: $name (exit $rc)" >&2
    exit "$rc"
  fi
}

cd "$PROJECT"
record_step bootstrap bash scripts/bootstrap_ubuntu.sh
record_step generate_qer_model "$PYTHON" formal/tamarin/generate_qer_f1.py
record_step generate_vectors "$PYTHON" reference/generate_test_vectors.py
record_step source_manifest "$PYTHON" scripts/source_hash.py
record_step environment "$PYTHON" scripts/collect_environment.py
record_step compileall "$PYTHON" -m compileall -q reference mininet scripts tests
record_step pytest "$PYTHON" -W error -m pytest -q tests
record_step formal bash formal/tamarin/run_all_local.sh
record_step analytical_tables "$PYTHON" scripts/generate_analytical_tables.py

# Network-emulation batches are deliberately sequential. Mininet/OVS cleanup
# is global and concurrent topology runners would invalidate independence.
record_step mininet_pingall mn --test pingall
record_step E0 "$PYTHON" mininet/runner.py --experiment E0 --profile CHRONOS_FAST --loss .01 --retries 2 --runs 1 --sessions 10 --out results/E0
for experiment in E1 E2 E3 E4; do
  record_step "$experiment" "$PYTHON" scripts/run_network_matrix.py --experiment "$experiment"
  record_step "${experiment}_statistics" "$PYTHON" scripts/summarize_network.py "$experiment" --bootstrap 10000
done
for fault in drop_M1 drop_M2 drop_FinalA delay_FinalA duplicate_FinalA reorder_M2_Final temporary_partition; do
  record_step "E5_${fault}" "$PYTHON" mininet/run_e5.py --fault "$fault" --runs 30 --state-root "$STATE_ROOT"
done
for scenario in live_replay kill_after_commit restart_replay old_anchor_replay; do
  record_step "E6_${scenario}" "$PYTHON" mininet/run_e6.py --case "$scenario" --runs 30 --state-root "$STATE_ROOT"
done
record_step E7 "$PYTHON" mininet/run_fault_scenarios.py --experiment E7 --runs 30 --state-root "$STATE_ROOT"
record_step E8 "$PYTHON" mininet/run_fault_scenarios.py --experiment E8 --runs 30
record_step E8_statistics "$PYTHON" scripts/summarize_availability.py
for experiment in E9 E10 E11 E12; do
  record_step "$experiment" "$PYTHON" mininet/run_fault_scenarios.py --experiment "$experiment" --runs 30 --state-root "$STATE_ROOT"
done
record_step stateful_statistics "$PYTHON" scripts/summarize_stateful.py

record_step regenerate_vectors "$PYTHON" reference/generate_test_vectors.py
record_step finalize_network_hashes "$PYTHON" scripts/refresh_artifact_hashes.py
record_step raw_audit_prebuild "$PYTHON" scripts/audit_artifacts.py
record_step figures "$PYTHON" scripts/generate_figures.py
record_step manuscript_generated "$PYTHON" scripts/generate_manuscript_fragments.py
record_step claim_lint "$PYTHON" scripts/lint_claims.py
record_step manuscript bash scripts/build_manuscript.sh
record_step render_verify "$PYTHON" scripts/render_verify.py
record_step source_manifest_final "$PYTHON" scripts/source_hash.py
record_step full_audit "$PYTHON" scripts/audit_artifacts.py --full
record_step reports "$PYTHON" scripts/generate_reports.py
record_step full_audit_post_reports "$PYTHON" scripts/audit_artifacts.py --full
record_step reports_final "$PYTHON" scripts/generate_reports.py
record_step archive "$PYTHON" scripts/make_archive.py

echo "PASS: $(dirname "$PROJECT")/$(basename "$PROJECT").zip"
