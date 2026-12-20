#!/bin/sh
set -eu

mkdir -p /runtime/pcap

# Rotate PCAP files to cap disk usage: 4 files x ~20 MB each.
# -i any -Q in captures every packet once as it enters the gateway (both directions).
tcpdump -i any -Q in -U -C 20 -W 4 -w /runtime/pcap/lab.pcap >/runtime/pcap/tcpdump.log 2>&1 &
pid=$!

trap 'kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true' TERM INT
wait "$pid"
