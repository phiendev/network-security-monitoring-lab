#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "$0")/lib.sh"

ATTEMPTS="${ATTEMPTS:-12}"
SSH_USER="${VICTIM_SSH_USER:-labuser}"

echo "[+] SSH brute force (${ATTEMPTS} failed attempts) against ${VICTIM_WEB_IP}:22"
for i in $(seq 1 "$ATTEMPTS"); do
  if run_attacker sshpass -p "wrong-password-${i}" ssh \
    -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null \
    -o PreferredAuthentications=password \
    -o PubkeyAuthentication=no \
    -o NumberOfPasswordPrompts=1 \
    -o ConnectTimeout=3 \
    "${SSH_USER}@${VICTIM_WEB_IP}" true >/dev/null 2>&1; then
    echo "unexpected login success on attempt ${i}" >&2
    exit 1
  fi
done

echo "  sent ${ATTEMPTS} failed SSH logins"
