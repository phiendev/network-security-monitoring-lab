#!/usr/bin/env python3
"""Hunting summaries over Zeek logs in runtime/zeek.

Usage: python3 scripts/hunt/hunt.py [zeek_log_dir]
"""

from __future__ import annotations

import collections
import ipaddress
import os
import statistics
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ZEEK_DIR = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "runtime" / "zeek"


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


def to_num(value: str, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def header(title: str) -> None:
    print(f"\n=== {title} ===")


def scan_fanout(conn: list[dict[str, str]]) -> None:
    header("Scan fan-out (source -> destination, unique TCP ports)")
    ports: dict[tuple[str, str], set[int]] = collections.defaultdict(set)
    flows: collections.Counter[tuple[str, str]] = collections.Counter()
    for row in conn:
        if row.get("proto") != "tcp":
            continue
        key = (row.get("id.orig_h", "-"), row.get("id.resp_h", "-"))
        flows[key] += 1
        try:
            ports[key].add(int(row.get("id.resp_p", "0")))
        except ValueError:
            pass
    findings = [(src, dst, len(ps), flows[(src, dst)], ps)
                for (src, dst), ps in ports.items() if len(ps) >= 20]
    if not findings:
        print("  no fan-out candidates (threshold: >= 20 unique TCP ports)")
        return
    print(f"{'SOURCE':<16} {'DESTINATION':<16} {'PORTS':>6} {'FLOWS':>6}  SAMPLE PORTS")
    for src, dst, n_ports, n_flows, ps in sorted(findings, key=lambda x: -x[2]):
        sample = ",".join(str(p) for p in sorted(ps)[:8])
        print(f"{src:<16} {dst:<16} {n_ports:>6} {n_flows:>6}  {sample},...")


def dns_anomaly(dns: list[dict[str, str]]) -> None:
    header("DNS anomaly (long queries >= 40 chars, grouped by base domain)")
    groups: dict[tuple[str, str], dict[str, object]] = {}
    for row in dns:
        query = row.get("query", "-").rstrip(".")
        if query in ("", "-"):
            continue
        src = row.get("id.orig_h", "-")
        labels = query.split(".")
        base = ".".join(labels[-2:]) if len(labels) >= 2 else query
        key = (src, base)
        if key not in groups:
            groups[key] = {"queries": set(), "long": set(), "max_len": 0}
        g = groups[key]
        g["queries"].add(query)
        if len(query) >= 40:
            g["long"].add(query)
            g["max_len"] = max(g["max_len"], len(query))
    findings = [
        (src, base, len(g["queries"]), len(g["long"]), g["max_len"])
        for (src, base), g in groups.items() if g["long"]
    ]
    if not findings:
        print("  no long DNS queries found")
        return
    print(f"{'SOURCE':<16} {'BASE DOMAIN':<18} {'UNIQUE':>7} {'LONG':>5} {'MAX LEN':>7}")
    for src, base, unique, long_n, max_len in sorted(findings, key=lambda x: -x[3]):
        print(f"{src:<16} {base:<18} {unique:>7} {long_n:>5} {max_len:>7}")


def beacon_candidates(conn: list[dict[str, str]]) -> None:
    header("Beacon candidates (>= 4 TCP connections, regular interval 2-60s)")
    groups: dict[tuple[str, str, str], list[float]] = collections.defaultdict(list)
    for row in conn:
        if row.get("proto") != "tcp":
            continue
        key = (row.get("id.orig_h", "-"), row.get("id.resp_h", "-"), row.get("id.resp_p", "-"))
        ts = to_num(row.get("ts", "0"))
        if ts > 0:
            groups[key].append(ts)
    findings = []
    for (src, dst, port), times in groups.items():
        times.sort()
        if len(times) < 4:
            continue
        for i in range(0, len(times) - 3):
            window = times[i:i + 4]
            intervals = [b - a for a, b in zip(window, window[1:])]
            if min(intervals) < 2 or max(intervals) > 60:
                continue
            jitter = max(intervals) - min(intervals)
            if jitter <= 1.0:
                findings.append((src, dst, port, len(times), statistics.mean(intervals), jitter))
                break
    if not findings:
        print("  no beacon candidates found")
        return
    print(f"{'SOURCE':<16} {'DESTINATION':<16} {'PORT':>6} {'CONNS':>6} {'AVG INT(s)':>10} {'JITTER(s)':>9}")
    for src, dst, port, count, avg_int, jitter in sorted(findings, key=lambda x: x[5]):
        print(f"{src:<16} {dst:<16} {port:>6} {count:>6} {avg_int:>10.2f} {jitter:>9.2f}")


def top_talkers(conn: list[dict[str, str]]) -> None:
    header("Top talkers / long connections")
    flow_groups: dict[tuple[str, str, str], dict[str, float]] = {}
    totals: dict[str, float] = collections.defaultdict(float)
    for row in conn:
        src = row.get("id.orig_h", "-")
        dst = row.get("id.resp_h", "-")
        proto = row.get("proto", "-")
        orig_b = to_num(row.get("orig_bytes", "0"))
        resp_b = to_num(row.get("resp_bytes", "0"))
        key = (src, dst, proto)
        if key not in flow_groups:
            flow_groups[key] = {"flows": 0, "bytes": 0.0}
        flow_groups[key]["flows"] += 1
        flow_groups[key]["bytes"] += orig_b + resp_b
        totals[src] += orig_b + resp_b
    print("Top sources by bytes:")
    for src, total in sorted(totals.items(), key=lambda x: -x[1])[:5]:
        print(f"  {src:<16} {total:>12,.0f} bytes")
    print("Top flows by bytes:")
    for (src, dst, proto), stats in sorted(flow_groups.items(), key=lambda x: -x[1]["bytes"])[:5]:
        print(f"  {src:<16} -> {dst:<16} {proto:<5} {int(stats['flows']):>5} flows {stats['bytes']:>12,.0f} bytes")
    durations = []
    for row in conn:
        dur = to_num(row.get("duration", "-"), -1)
        if dur > 0:
            durations.append((dur, row.get("id.orig_h", "-"), row.get("id.resp_h", "-"),
                              row.get("id.resp_p", "-"), row.get("service", "-")))
    print("Longest connections:")
    for dur, src, dst, port, service in sorted(durations, reverse=True)[:3]:
        print(f"  {dur:>8.2f}s {src:<16} -> {dst}:{port} service={service}")


def cross_segment(conn: list[dict[str, str]]) -> None:
    header("Cross-segment traffic (victim web 172.29.0.0/24 -> internal 172.31.0.0/24)")
    web_net = ipaddress.ip_network("172.29.0.0/24")
    internal_net = ipaddress.ip_network("172.31.0.0/24")
    ports: dict[tuple[str, str], set[int]] = collections.defaultdict(set)
    flows: collections.Counter[tuple[str, str]] = collections.Counter()
    for row in conn:
        try:
            src = ipaddress.ip_address(row.get("id.orig_h", ""))
            dst = ipaddress.ip_address(row.get("id.resp_h", ""))
        except ValueError:
            continue
        if src in web_net and dst in internal_net:
            key = (str(src), str(dst))
            flows[key] += 1
            try:
                ports[key].add(int(row.get("id.resp_p", "0")))
            except ValueError:
                pass
    findings = [(src, dst, len(ps), flows[(src, dst)]) for (src, dst), ps in ports.items() if len(ps) >= 3]
    if not findings:
        print("  no cross-segment candidates (threshold: >= 3 ports)")
        return
    for src, dst, n_ports, n_flows in sorted(findings, key=lambda x: -x[2]):
        print(f"  {src} -> {dst}: {n_ports} unique ports, {n_flows} flows")


def main() -> None:
    if not ZEEK_DIR.exists():
        print(f"Zeek log directory not found: {ZEEK_DIR}", file=sys.stderr)
        sys.exit(1)
    conn = read_zeek("conn.log")
    dns = read_zeek("dns.log")
    if not conn:
        print(f"No conn.log data in {ZEEK_DIR}", file=sys.stderr)
        sys.exit(1)
    print(f"Zeek log dir: {ZEEK_DIR}")
    scan_fanout(conn)
    dns_anomaly(dns)
    beacon_candidates(conn)
    cross_segment(conn)
    top_talkers(conn)


if __name__ == "__main__":
    main()
