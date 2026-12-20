#!/usr/bin/env python3
"""Assertions for `make verify`.

Usage: verify_checks.py baseline|attacks [runtime_dir]

baseline : lab saw benign traffic, and nothing alerted.
attacks  : every lab detection fired with the expected source.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

RUNTIME = Path(sys.argv[2]) if len(sys.argv) > 2 else Path(__file__).resolve().parents[1] / "runtime"
ZEEK_DIR = RUNTIME / "zeek"

# Suricata SID -> source IPs that must appear for that rule.
EXPECTED_SIDS = {
    1000001: {"172.28.0.10", "172.29.0.10"},  # port scan + lateral scan
    1000002: {"172.28.0.10"},                 # SSH brute force
    1000003: {"172.28.0.10"},                 # DNS tunneling
    1000004: {"172.28.0.10"},                 # HTTP beacon
}

EXPECTED_NOTICES = {
    "NSMLab::DNS_Tunnel_Activity",
    "NSMLab::C2_Beacon_Activity",
    "NSMLab::Lateral_Movement_Activity",
}


def read_zeek(name: str) -> list[dict[str, str]]:
    path = ZEEK_DIR / name
    if not path.exists():
        return []
    fields: list[str] = []
    rows: list[dict[str, str]] = []
    for line in path.read_text(errors="replace").splitlines():
        if line.startswith("#fields"):
            fields = line.split("\t")[1:]
        elif line.startswith("#") or not line.strip():
            continue
        else:
            values = line.split("\t")
            if len(values) < len(fields):
                values += ["-"] * (len(fields) - len(values))
            rows.append(dict(zip(fields, values)))
    return rows


def suricata_alerts() -> list[dict]:
    path = RUNTIME / "suricata" / "eve.json"
    if not path.exists():
        return []
    alerts = []
    for line in path.read_text(errors="replace").splitlines():
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if event.get("event_type") == "alert":
            alerts.append(event)
    return alerts


def pcap_bytes() -> int:
    return sum(p.stat().st_size for p in (RUNTIME / "pcap").glob("lab.pcap*"))


def fail(message: str) -> None:
    print(f"  FAIL {message}")
    sys.exit(1)


def check_baseline() -> None:
    conn = read_zeek("conn.log")
    alerts = suricata_alerts()
    notices = read_zeek("notice.log")

    print(f"  traffic seen: {len(conn)} Zeek connections, {pcap_bytes():,} PCAP bytes")
    if len(conn) < 5:
        fail(f"expected benign traffic in conn.log, got {len(conn)} rows")
    if pcap_bytes() == 0:
        fail("no PCAP captured")
    if alerts:
        fail(f"{len(alerts)} Suricata alert(s) on benign traffic")
    if notices:
        fail(f"{len(notices)} Zeek notice(s) on benign traffic")
    print("  PASS benign baseline: traffic captured, 0 alerts, 0 notices")


def check_attacks() -> None:
    conn = read_zeek("conn.log")
    alerts = suricata_alerts()
    notices = read_zeek("notice.log")

    by_sid: dict[int, set[str]] = {}
    for event in alerts:
        sid = event.get("alert", {}).get("signature_id")
        by_sid.setdefault(sid, set()).add(event.get("src_ip", "-"))

    for sid, expected_srcs in EXPECTED_SIDS.items():
        seen = by_sid.get(sid, set())
        missing = expected_srcs - seen
        if missing:
            fail(f"Suricata SID {sid} missing expected source(s) {sorted(missing)} (saw {sorted(seen) or 'none'})")

    seen_notes = {row.get("note") for row in notices}
    missing_notes = EXPECTED_NOTICES - seen_notes
    if missing_notes:
        fail(f"Zeek notice(s) missing: {sorted(missing_notes)} (saw {sorted(seen_notes) or 'none'})")

    lateral_srcs = {row.get("src") for row in notices if row.get("note") == "NSMLab::Lateral_Movement_Activity"}
    if "172.29.0.10" not in lateral_srcs:
        fail(f"lateral notice source should be 172.29.0.10, saw {sorted(lateral_srcs)}")

    if len(conn) < 1000:
        fail(f"expected attack traffic in conn.log, got {len(conn)} rows")

    tcp_ports: dict[tuple[str, str], set[int]] = {}
    for row in conn:
        if row.get("proto") != "tcp":
            continue
        key = (row.get("id.orig_h", "-"), row.get("id.resp_h", "-"))
        try:
            tcp_ports.setdefault(key, set()).add(int(row.get("id.resp_p", "0")))
        except ValueError:
            pass
    for src, dst in (("172.28.0.10", "172.29.0.10"), ("172.29.0.10", "172.31.0.10")):
        ports = len(tcp_ports.get((src, dst), set()))
        if ports < 20:
            fail(f"Zeek conn.log shows only {ports} TCP port(s) for scan {src} -> {dst}")

    if pcap_bytes() == 0:
        fail("no PCAP captured")

    print(f"  Suricata: {len(alerts)} alerts, SIDs {sorted(by_sid)}")
    print(f"  Zeek: {len(notices)} notices, {sorted(seen_notes)}")
    print(f"  PCAP: {pcap_bytes():,} bytes, {len(conn)} Zeek connections")
    print("  PASS attack detection: all rules and notices fired")


def main() -> None:
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    if mode == "baseline":
        check_baseline()
    elif mode == "attacks":
        check_attacks()
    else:
        sys.exit("usage: verify_checks.py baseline|attacks [runtime_dir]")


if __name__ == "__main__":
    main()
