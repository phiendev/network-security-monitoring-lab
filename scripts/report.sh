#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "$0")/lib.sh"

python3 - "${RUNTIME_DIR}" <<'PY'
import collections
import json
import os
import sys
from pathlib import Path

runtime = Path(sys.argv[1])
suricata_dir = runtime / "suricata"
zeek_dir = runtime / "zeek"
pcap_dir = runtime / "pcap"

# --- Suricata alerts -------------------------------------------------------------
alerts = []
eve_path = suricata_dir / "eve.json"
if eve_path.exists():
    with eve_path.open(errors="replace") as fh:
        for line in fh:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if event.get("event_type") == "alert":
                alerts.append(event)

print(f"Suricata alerts: {len(alerts)}")
if alerts:
    grouped = collections.Counter(
        (
            event.get("alert", {}).get("signature_id"),
            event.get("alert", {}).get("signature"),
            event.get("src_ip", "-"),
            event.get("dest_ip", "-"),
        )
        for event in alerts
    )
    print(f"{'COUNT':>5}  {'SID':<8} {'SOURCE':<16} {'DEST':<16} SIGNATURE")
    for (sid, signature, src, dst), count in grouped.most_common():
        print(f"{count:>5}  {str(sid):<8} {src:<16} {dst:<16} {signature}")

# --- Zeek notices ----------------------------------------------------------------
notices = []
fields = []
notice_path = zeek_dir / "notice.log"
if notice_path.exists():
    with notice_path.open(errors="replace") as fh:
        for line in fh:
            if line.startswith("#fields"):
                fields = line.rstrip("\n").split("\t")[1:]
            elif line.startswith("#") or not line.strip():
                continue
            else:
                values = line.rstrip("\n").split("\t")
                if len(values) < len(fields):
                    values += ["-"] * (len(fields) - len(values))
                notices.append(dict(zip(fields, values)))

print(f"\nZeek notices: {len(notices)}")
if notices:
    print(f"{'NOTE':<36} {'SOURCE':<16} {'DEST':<16} MESSAGE")
    for notice in notices:
        print(f"{notice.get('note', '-'):<36} {notice.get('src', '-'):<16} {notice.get('dst', '-'):<16} {notice.get('msg', '-')}")
else:
    print("  (no notice.log or no notices)")

# --- Log artifact summary --------------------------------------------------------
print("\nLog/PCAP files:")
if runtime.exists():
    for path in sorted(runtime.rglob("*")):
        if path.is_file():
            size = path.stat().st_size
            print(f"  {path.relative_to(runtime)}  {size:,} bytes")
else:
    print(f"  runtime directory not found: {runtime}")
PY
