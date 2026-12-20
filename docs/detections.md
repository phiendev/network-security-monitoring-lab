# Detections

Detections are split between Suricata (signature + threshold rules in
`detections/suricata/local.rules`) and Zeek (protocol-aware behavioural
scripts in `detections/zeek/`, loaded by `detections/zeek/local.zeek`). Both
are mounted read-only into the sensor sidecars.

## Suricata rules

SID range `1000000+`, validated with `make test-rules` (`suricata -T`).
Suricata `threshold: type both` alerts on the first match after the count is
reached, then suppresses duplicates for the rest of the window.

| SID | Signature | Match | Threshold | Classification / MITRE |
|---|---|---|---|---|
| `1000001` | `NSM LAB TCP SYN Port Scan` | TCP SYN flag | 20 SYNs / 5 s, `track by_src` | `attempted-recon` · TA0043 / T1046 |
| `1000002` | `NSM LAB SSH Brute Force` | TCP SYN to port 22, `flow:to_server` | 8 / 60 s, `track by_src` | `attempted-user` · TA0006 / T1110 |
| `1000003` | `NSM LAB DNS Tunneling Query` | `dns.query` contains `.tunnel.lab` (nocase) | 5 / 60 s, `track by_src` | `bad-unknown` · TA0011 / T1071.004 |
| `1000004` | `NSM LAB HTTP Beacon Pattern` | `GET` to URI `/beacon`, `flow:to_server` | 4 / 30 s, `track by_src` | `trojan-activity` · TA0011 / T1071.001 |

Why these signatures:

- **Port scan (`1000001`)** counts SYNs per source rather than matching a tool
  string, so it catches the attacker's Nmap scan (`172.28.0.10`) and also the
  lateral scan from the compromised `victim-web` (`172.29.0.10`).
- **SSH brute force (`1000002`)** relies on connection rate because SSH
  payloads are encrypted; `flow:to_server` keeps the SYN direction
  unambiguous.
- **DNS tunnel (`1000003`)** matches the lab's tunnel domain suffix declared
  in `intel/lab-iocs.txt`. The matching rule string is static in the rule
  file; the IOC file is the triage reference.
- **HTTP beacon (`1000004`)** matches the lab C2 endpoint; interval-based
  detection lives in Zeek so a one-off request never alerts.

## Zeek scripts

Loaded via `detections/zeek/local.zeek`:

| Script | Notice | Logic | State expiry |
|---|---|---|---|
| `detect-dns-tunnel.zeek` | `NSMLab::DNS_Tunnel_Activity` | On `dns_request`: query length ≥ 40 chars or suffix `.tunnel.lab`; track unique names and long-query count per source; notify once when long queries ≥ 5 **or** unique names ≥ 5 | 120 s |
| `detect-beacon.zeek` | `NSMLab::C2_Beacon_Activity` | On `new_connection`: record connection times per `(src, dst, dport)`; notify when ≥ 4 connections have consecutive intervals between 2 s and 60 s with max−min jitter ≤ 1 s (sliding over the last 12 times) | 120 s |
| `detect-lateral.zeek` | `NSMLab::Lateral_Movement_Activity` | On `new_connection`: source in `172.29.0.0/24`, destination in `172.31.0.0/24`; notify when a source contacts the destination on ≥ 3 distinct ports | 120 s |

Zeek also writes standard protocol logs (`conn.log`, `dns.log`, `http.log`,
`ssh.log`, `files.log`) used for triage and hunting. Notices go to
`runtime/zeek/notice.log`.

## Scenario → detection matrix

| Scenario | Suricata evidence | Zeek evidence | Hunting (`make hunt`) |
|---|---|---|---|
| Scan (`scan.sh`) | `1000001` from `172.28.0.10` | `conn.log` fan-out | `172.28.0.10 → 172.29.0.10`: 1000 unique ports |
| SSH brute (`ssh-bruteforce.sh`) | `1000002` from `172.28.0.10` | `ssh.log` with `auth_success F` | — |
| DNS tunnel (`dns-tunnel.sh`) | `1000003` from `172.28.0.10` | `DNS_Tunnel_Activity` | 15 long queries under `tunnel.lab` |
| Beacon (`beacon.sh`) | `1000004` from `172.28.0.10` | `C2_Beacon_Activity` | ~5 s interval, low jitter |
| Lateral (`lateral.sh`) | `1000001` from `172.29.0.10` | `Lateral_Movement_Activity` | `172.29.0.10 → 172.31.0.10`: 1000 unique ports |
| Benign (`benign.sh`) | none | none | normal traffic visible |

## Negative test

`make benign` sends: two normal HTTP requests, one DNS query for
`www.example.test`, one valid SSH login and one internal health check. The
baseline must produce **0 Suricata alerts** and **0 Zeek notices** while still
appearing in `conn.log` and the PCAP (proving the sensor saw the traffic).
`make verify` enforces this on a freshly rebuilt lab before running attacks.

## Tuning and extension

- Thresholds are constants in `local.rules` and the `.zeek` scripts; adjust
  for your traffic volume and re-run `make test-rules && make verify`.
- New Suricata rules: use unused SIDs in the `1000000+` range, add MITRE
  metadata, run `make test-rules`.
- New Zeek notices: export a new `Notice::Type` in `module NSMLab` and
  `@load` the script from `local.zeek`.
- `intel/lab-iocs.txt` lists the tunnel suffix and lab DNS IP; it is
  documentation/triage reference, not dynamically loaded by the sensor.

## Known limitations

- Lab-calibrated thresholds: a slow scan or low-rate brute force can stay
  under the counts; a busy host could trip them on normal traffic.
- DNS/beacon/lateral rules are heuristics: they produce `Possible ...`
  notices that require triage, not proof of compromise.
- Suricata `1000003`/`1000004` match lab-specific strings; real-world C2
  detection would add reputation feeds and broader signatures.
- `1000001` fires on any source sending many SYNs, so lateral scans are
  attributed by the alert's `src_ip`, not by a separate rule.
- Detection is alert-only; nothing blocks traffic.
