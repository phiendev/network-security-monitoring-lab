#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

./scan.sh
./ssh-bruteforce.sh
./dns-tunnel.sh
./beacon.sh
./lateral.sh

echo "[+] Attack scenarios complete. Wait for sensor logs to flush."
