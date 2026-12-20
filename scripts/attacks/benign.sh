#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "$0")/lib.sh"

SSH_USER="${VICTIM_SSH_USER:-labuser}"
SSH_PASSWORD="${VICTIM_SSH_PASSWORD:-local-demo-ssh}"

echo "[+] Benign baseline traffic (should not trigger detections)"
run_attacker curl -fsS -m 5 -o /dev/null "http://${VICTIM_WEB_IP}/"
run_attacker curl -fsS -m 5 -o /dev/null "http://${VICTIM_WEB_IP}/healthz"
run_attacker dig +time=2 +tries=1 +short "www.example.test" "@${VICTIM_DNS_IP}" >/dev/null
run_attacker sshpass -p "${SSH_PASSWORD}" ssh \
  -o StrictHostKeyChecking=no \
  -o UserKnownHostsFile=/dev/null \
  -o PreferredAuthentications=password \
  -o PubkeyAuthentication=no \
  -o ConnectTimeout=3 \
  "${SSH_USER}@${VICTIM_WEB_IP}" true >/dev/null 2>&1
run_victim_web curl -fsS -m 5 -o /dev/null "http://${VICTIM_INTERNAL_IP}/healthz"

echo "  sent normal HTTP, DNS, one valid SSH login and one internal health check"
