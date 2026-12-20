#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
source "$ROOT_DIR/scripts/lib.sh"

# Fixed lab targets only; scripts never accept external target arguments.
VICTIM_WEB_IP="172.29.0.10"
VICTIM_DNS_IP="172.30.0.10"
VICTIM_INTERNAL_IP="172.31.0.10"

run_attacker() {
  "${COMPOSE[@]}" exec -T attacker "$@"
}

run_victim_web() {
  "${COMPOSE[@]}" exec -T victim-web "$@"
}
