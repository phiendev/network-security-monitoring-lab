#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "$0")/lib.sh"

echo "[+] Port scan / service enumeration against ${VICTIM_WEB_IP}"
run_attacker nmap -sS -Pn -n -p 1-1000 --min-rate 200 --max-retries 1 "${VICTIM_WEB_IP}" | tail -n 8
run_attacker nmap -sV -Pn -n -p 22,53,80 --version-light "${VICTIM_WEB_IP}" | tail -n 8
