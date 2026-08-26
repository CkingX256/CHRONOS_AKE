#!/usr/bin/env bash
set -euo pipefail

PROJECT="$(cd "$(dirname "$0")/.." && pwd)"
export DEBIAN_FRONTEND=noninteractive
sudo apt-get update
sudo apt-get install -y --no-install-recommends \
  ca-certificates curl graphviz maude mininet openvswitch-switch tcpdump tshark \
  iproute2 iputils-ping python3 python3-venv python3-dev build-essential \
  texlive-latex-base texlive-latex-extra texlive-fonts-recommended \
  texlive-science latexmk poppler-utils zip jq sqlite3

TAMARIN_ACTUAL="$(tamarin-prover --version 2>&1 || true)"
if [[ "$TAMARIN_ACTUAL" != *"1.12.0"* ]]; then
  "$PROJECT/formal/tamarin/install_tamarin_ubuntu.sh"
fi

VENV="/opt/chronos-ake-venv"
sudo python3 -m venv --system-site-packages "$VENV"
sudo "$VENV/bin/python" -m pip install --upgrade pip
sudo "$VENV/bin/python" -m pip install --requirement "$PROJECT/requirements.txt"

mkdir -p "$PROJECT/results/environment"
{
  echo "tamarin=$(tamarin-prover --version 2>&1 | head -n1)"
  echo "maude=$(maude --version 2>&1 | head -n1)"
  echo "mininet=$(mn --version 2>&1 | head -n1)"
  echo "ovs=$(ovs-vsctl --version 2>&1 | head -n1)"
  echo "python=$($VENV/bin/python --version 2>&1)"
  echo "latexmk=$(latexmk -v 2>&1 | head -n1)"
  echo "kernel=$(uname -a)"
} > "$PROJECT/results/environment/tool_versions.txt"
