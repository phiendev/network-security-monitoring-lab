#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "$0")/lib.sh"

mkdir -p "${RUNTIME_DIR}/pcap" "${RUNTIME_DIR}/suricata" "${RUNTIME_DIR}/zeek"

echo "Starting NSM lab..."
"${COMPOSE[@]}" up -d --wait

echo
echo "NSM lab started."
echo "Runtime logs/PCAP: ${RUNTIME_DIR}"
