#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"

TMP="$(mktemp -d "$HOME/.vwn-e2e.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

docker build -t vwn-e2e "$ROOT/scripts/e2e"
cp "$ROOT/scripts/e2e/run.sh" "$TMP/run.sh"
VERSIONS="${E2E_XRAY_VERSIONS:-${XRAY_VER:-v26.10.31}}"
for VER in $VERSIONS; do
  docker run --rm -e XRAY_VER="$VER" -v "$TMP:/e2e" vwn-e2e bash /e2e/run.sh
done
