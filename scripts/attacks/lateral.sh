#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "$0")/lib.sh"

ATTEMPTS="${ATTEMPTS:-5}"
SSH_USER="${VICTIM_SSH_USER:-labuser}"

echo "[+] Lateral movement from victim-web (${VICTIM_WEB_IP}) to victim-internal (${VICTIM_INTERNAL_IP})"
run_victim_web nmap -sS -Pn -n -p 1-1000 --min-rate 200 --max-retries 1 "${VICTIM_INTERNAL_IP}" | tail -n 8

for i in $(seq 1 "$ATTEMPTS"); do
  if run_victim_web sshpass -p "lateral-wrong-${i}" ssh \
    -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null \
    -o PreferredAuthentications=password \
    -o PubkeyAuthentication=no \
    -o NumberOfPasswordPrompts=1 \
    -o ConnectTimeout=3 \
    "${SSH_USER}@${VICTIM_INTERNAL_IP}" true >/dev/null 2>&1; then
    echo "unexpected lateral login success on attempt ${i}" >&2
    exit 1
  fi
done

echo "  sent lateral scan and ${ATTEMPTS} failed SSH logins"
