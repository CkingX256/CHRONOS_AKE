#!/usr/bin/env bash
set -euo pipefail
PROJECT="$(cd "$(dirname "$0")/.." && pwd)"
MANUSCRIPT="$PROJECT/manuscript"
BUILD="$MANUSCRIPT/build"
OUTPUT="$PROJECT/output/pdf"
mkdir -p "$BUILD" "$OUTPUT"
cd "$MANUSCRIPT"
latexmk -pdf -interaction=nonstopmode -halt-on-error -file-line-error -outdir="$BUILD" CHRONOS_AKE_TDSC.tex
LOG="$BUILD/CHRONOS_AKE_TDSC.log"
if grep -Eiq 'LaTeX Warning|Package .* Warning|Class .* Warning|Overfull \\hbox|Underfull \\hbox|undefined reference|undefined citation|multiply defined' "$LOG"; then
  echo "LaTeX warnings are fatal; inspect $LOG" >&2
  grep -Ein 'LaTeX Warning|Package .* Warning|Class .* Warning|Overfull \\hbox|Underfull \\hbox|undefined reference|undefined citation|multiply defined' "$LOG" >&2 || true
  exit 2
fi
install -m 0644 "$BUILD/CHRONOS_AKE_TDSC.pdf" "$OUTPUT/CHRONOS_AKE_TDSC.pdf"
