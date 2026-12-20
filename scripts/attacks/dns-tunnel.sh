#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "$0")/lib.sh"

QUERIES="${QUERIES:-15}"

echo "[+] DNS tunneling queries (${QUERIES} long random subdomains) to ${VICTIM_DNS_IP}:53"
run_attacker python3 - "$QUERIES" "$VICTIM_DNS_IP" <<'PY'
import secrets
import string
import subprocess
import sys

queries = int(sys.argv[1])
server = sys.argv[2]
alphabet = string.ascii_lowercase + string.digits

for _ in range(queries):
    label = "".join(secrets.choice(alphabet) for _ in range(32))
    subprocess.run(
        ["dig", "+time=2", "+tries=1", "+short", f"{label}.tunnel.lab", f"@{server}"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
PY
echo "  sent ${QUERIES} DNS queries"
