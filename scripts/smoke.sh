#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "$0")/lib.sh"

run_in() {
  local service="$1"
  shift
  "${COMPOSE[@]}" exec -T "$service" "$@"
}

echo "Checking attacker -> victim-web HTTP..."
run_in attacker curl -fsS --max-time 5 http://172.29.0.10/healthz | grep -qx ok
echo "  OK HTTP healthz via sensor"

echo "Checking attacker -> victim-web SSH port..."
run_in attacker sh -c 'ssh-keyscan -T 3 172.29.0.10 2>/dev/null | grep -q "ssh-ed25519\|ssh-rsa"'
echo "  OK SSH banner/keys via sensor"

echo "Checking attacker -> victim-dns DNS..."
dns_ans="$(run_in attacker dig +short example.test @172.30.0.10)"
[[ "$dns_ans" == "172.30.0.10" ]] || { echo "unexpected DNS answer: $dns_ans" >&2; exit 1; }
echo "  OK DNS answer 172.30.0.10 via sensor"

echo "Checking attacker -> victim-internal HTTP..."
run_in attacker curl -fsS --max-time 5 http://172.31.0.10/healthz | grep -qx ok
echo "  OK internal HTTP via sensor"

echo "Checking victim-web -> victim-internal (lateral path)..."
run_in victim-web curl -fsS --max-time 5 http://172.31.0.10/healthz | grep -qx ok
run_in victim-web sh -c 'ssh-keyscan -T 3 172.31.0.10 2>/dev/null | grep -q "ssh-ed25519\|ssh-rsa"'
echo "  OK lateral HTTP + SSH path via sensor"

echo "All topology smoke checks passed."
