#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "$0")/lib.sh"

echo "Starting NSM lab..."
"${COMPOSE[@]}" up -d --wait

echo
echo "NSM lab started."
echo "Runtime logs/PCAP: ${RUNTIME_DIR}"
