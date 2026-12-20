#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "$0")/lib.sh"

COUNT="${BEACON_COUNT:-5}"
INTERVAL="${BEACON_INTERVAL:-5}"

echo "[+] C2-style HTTP beaconing (${COUNT} requests every ${INTERVAL}s) to ${VICTIM_WEB_IP}/beacon"
run_attacker env COUNT="$COUNT" INTERVAL="$INTERVAL" TARGET="$VICTIM_WEB_IP" sh -s <<'SH'
i=1
while [ "$i" -le "$COUNT" ]; do
  curl -fsS -m 3 -o /dev/null "http://${TARGET}/beacon" || true
  i=$((i+1))
  if [ "$i" -le "$COUNT" ]; then sleep "$INTERVAL"; fi
done
SH
echo "  sent ${COUNT} beacon requests"
