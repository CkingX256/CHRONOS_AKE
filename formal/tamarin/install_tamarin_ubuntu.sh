#!/usr/bin/env bash
set -euo pipefail

# Reproducible installer for Ubuntu/WSL. Requires network access.
TAMARIN_VERSION="${TAMARIN_VERSION:-1.12.0}"
ASSET="tamarin-prover-${TAMARIN_VERSION}-linux64-ubuntu.tar.gz"
URL="https://github.com/tamarin-prover/tamarin-prover/releases/download/${TAMARIN_VERSION}/${ASSET}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

sudo apt-get update
sudo apt-get install -y --no-install-recommends graphviz maude ca-certificates curl tar
curl -fL --retry 3 "$URL" -o "$TMP/$ASSET"
tar -xzf "$TMP/$ASSET" -C "$TMP"
BIN="$(find "$TMP" -type f -name tamarin-prover -perm -u+x | head -n1)"
if [[ -z "$BIN" ]]; then
  echo "tamarin-prover executable not found in release archive" >&2
  exit 1
fi
sudo install -m 0755 "$BIN" /usr/local/bin/tamarin-prover

tamarin-prover --version
maude --version || true
