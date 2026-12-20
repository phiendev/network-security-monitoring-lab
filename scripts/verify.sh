#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "$0")/lib.sh"

check() {
  python3 "${ROOT_DIR}/scripts/verify_checks.py" "$1" "${RUNTIME_DIR}"
}

wait_for() {
  local desc="$1" timeout="$2"
  shift 2
  local deadline=$((SECONDS + timeout))
  until "$@" >/dev/null 2>&1; do
    if ((SECONDS >= deadline)); then
      echo "timed out after ${timeout}s waiting for: ${desc}" >&2
      "$@" || true
      exit 1
    fi
    sleep 2
  done
}

echo "[1/5] Rebuilding lab from zero"
./scripts/down.sh --volumes >/dev/null 2>&1 || true
./scripts/up.sh >/dev/null 2>&1
echo "  OK lab is up"

echo "[2/5] Topology smoke test"
./scripts/smoke.sh >/dev/null 2>&1
echo "  OK every segment reachable through the sensor"

echo "[3/5] Negative test: benign baseline must not alert"
./scripts/attacks/benign.sh
wait_for "benign traffic in Zeek logs" 60 check baseline
check baseline

echo "[4/5] Attack scenarios must be detected"
./scripts/attacks/run-all.sh
wait_for "attack detections" 120 check attacks
check attacks

echo "[5/5] Hunting summary and alert report"
python3 ./scripts/hunt/hunt.py
echo
./scripts/report.sh

echo
echo "make verify: PASS"
