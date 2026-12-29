#!/usr/bin/env bash
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"

TMP="$(mktemp -d "$HOME/.vwn-e2e.XXXXXX")"
trap 'rc=$?; rm -rf "$TMP" || true; exit "$rc"' EXIT

FAIL=0
docker build -t vwn-e2e "$ROOT/scripts/e2e" || exit 1
cp "$ROOT/scripts/e2e/run.sh" "$TMP/run.sh"
VERSIONS="${E2E_XRAY_VERSIONS:-${XRAY_VER:-v26.10.31}}"
FORCE_FAIL="${VWN_E2E_FORCE_FAIL:-0}"
for VER in $VERSIONS; do
  if ! docker run --rm -e XRAY_VER="$VER" -e VWN_E2E_FORCE_FAIL="$FORCE_FAIL" \
      -v "$TMP:/e2e" vwn-e2e bash /e2e/run.sh; then
    echo "e2e failed for XRAY_VER=$VER"
    FAIL=1
  fi
done
exit "$FAIL"
