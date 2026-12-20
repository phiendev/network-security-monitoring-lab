# Network Security Monitoring Lab

Local Network Security Monitoring lab: real attack traffic across isolated
segments → multi-homed gateway sensor (tcpdump PCAP + Suricata + Zeek) →
alerts, logs, hunting, verification and triage.

Everything runs locally in Docker: no external targets, no real credentials,
no fabricated logs.

## Evidence

Captured from a clean `make evidence` run (2026-12-20). Raw artifacts:
[docs/evidence/](docs/evidence/README.md).

### End-to-end verification — `make verify`: PASS

| Step | Result |
|---|---|
| Fresh rebuild + topology smoke test | all segments reachable through the sensor |
| Benign baseline (negative test) | 19 Zeek connections and 79,389 PCAP bytes captured, **0 Suricata alerts, 0 Zeek notices** |
| Attack scenarios | **6 Suricata alerts** (SIDs `1000001`–`1000004`), **3 Zeek notices**, 2,057 Zeek connections |
| PCAP capture | 480,965 bytes, 4,746 packets, SHA-256 `b398871e…48ab8e` |
| Rules validation (`make test-rules`) | Suricata configuration loaded successfully |

Full run log: [verify-output.txt](docs/evidence/verify-output.txt).

### Suricata alerts — 6 ([suricata-alerts.txt](docs/evidence/suricata-alerts.txt))

| Time (UTC) | SID | Source | Destination | Signature |
|---|---|---|---|---|
| 09:37:07 | 1000002 | 172.28.0.10 | 172.29.0.10 | NSM LAB SSH Brute Force |
| 09:37:07 | 1000001 | 172.28.0.10 | 172.29.0.10 | NSM LAB TCP SYN Port Scan |
| 09:37:16 | 1000003 | 172.28.0.10 | 172.30.0.10 | NSM LAB DNS Tunneling Query |
| 09:37:31 | 1000004 | 172.28.0.10 | 172.29.0.10 | NSM LAB HTTP Beacon Pattern |
| 09:37:36 | 1000001 | 172.29.0.10 | 172.31.0.10 | NSM LAB TCP SYN Port Scan |
| 09:37:37 | 1000002 | 172.29.0.10 | 172.31.0.10 | NSM LAB SSH Brute Force |

### Zeek notices — 3 ([zeek-notices.txt](docs/evidence/zeek-notices.txt))

| Time (UTC) | Notice | Source | Destination | Message |
|---|---|---|---|---|
| 09:37:16 | `NSMLab::DNS_Tunnel_Activity` | 172.28.0.10 | — | Possible DNS tunneling: 5 long queries, 5 unique names |
| 09:37:31 | `NSMLab::C2_Beacon_Activity` | 172.28.0.10 | 172.29.0.10 | Possible C2 beaconing: 10 connections at regular intervals |
| 09:37:36 | `NSMLab::Lateral_Movement_Activity` | 172.29.0.10 | 172.31.0.10 | Possible lateral movement: contacted 3 ports |

### Hunting evidence — `make hunt` ([hunt-summary.txt](docs/evidence/hunt-summary.txt))

| Finding | Result |
|---|---|
| Scan fan-out attacker → victim-web | 1000 unique TCP ports, 1032 flows (`172.28.0.10 → 172.29.0.10`) |
| Scan fan-out / lateral victim-web → victim-internal | 1000 unique TCP ports, 1010 flows (`172.29.0.10 → 172.31.0.10`) |
| DNS anomaly | 15 unique long queries under `tunnel.lab`, max query length 43 |
| Beacon candidates | 11 connections to `172.29.0.10:80`, average interval 5.01 s, jitter 0.00 s |
| Cross-segment traffic | 1000 unique ports, 1010 flows from `172.29.0.10` to `172.31.0.10` |
| Largest flow | `172.28.0.10 → 172.29.0.10` TCP, 1032 flows, 54,131 bytes; longest connection 6.02 s HTTP |

### PCAP manifest ([pcap-manifest.txt](docs/evidence/pcap-manifest.txt))

`runtime/pcap/lab.pcap0` — 480,965 bytes, 4,746 packets, SHA-256
`b398871ea4dd652e77a0216b19731eb35f702c1670f257b04c5e960c4748ab8e`.
Sample decoded packets include plaintext lab traffic such as
`GET /healthz HTTP/1.1` and `HTTP/1.1 200 OK` between `172.28.0.10` and
`172.29.0.10`; the full first-15-packet sample is in the manifest.

### Environment ([environment.txt](docs/evidence/environment.txt))

macOS 15.5 arm64 · Docker 29.1.3 · Compose 2.40.3-desktop.1 ·
Suricata `jasonish/suricata@sha256:95cdabc0…f39cdf` (8.0.9) ·
Zeek `zeek/zeek@sha256:3e411089…a66366` (9.0.2).

## Architecture

```text
        attacker-net 172.28.0.0/24
        [ attacker 172.28.0.10 ]
                    │
                    ▼
   ┌────────── nsm-sensor (multi-homed gateway, ip_forward) ──────────┐
   │  tcpdump PCAP  │  Suricata IDS (eve.json)  │  Zeek (conn/dns/...) │
   └───────┬────────────────┬───────────────────────────┬─────────────┘
           ▼                ▼                           ▼
 victim-web-net      victim-dns-net            victim-internal-net
 172.29.0.0/24       172.30.0.0/24             172.31.0.0/24
 [victim-web .10]   [victim-dns  .10]         [victim-internal .10]
```

The attacker and every victim route inter-segment traffic through the sensor,
which forwards and captures it. Each victim sits on its own Docker network, so
lateral movement (`victim-web` → `victim-internal`) also crosses the sensor.
Details: [docs/architecture.md](docs/architecture.md).

## Detection scenarios

| Scenario | Attack script | Suricata | Zeek | Hunt |
|---|---|---|---|---|
| Port scan | `scan.sh` — Nmap SYN 1–1000 + service scan | `1000001` TCP SYN Port Scan | `conn.log` fan-out | 1000 ports |
| SSH brute force | `ssh-bruteforce.sh` — 12 failed logins | `1000002` SSH Brute Force | `ssh.log` auth failures | — |
| DNS tunnel | `dns-tunnel.sh` — 15 long `.tunnel.lab` queries | `1000003` DNS Tunneling Query | `NSMLab::DNS_Tunnel_Activity` | 15 long queries |
| HTTP beacon | `beacon.sh` — 5 requests to `/beacon` every 5 s | `1000004` HTTP Beacon Pattern | `NSMLab::C2_Beacon_Activity` | 5.01 s interval |
| Lateral movement | `lateral.sh` — from `victim-web` to `victim-internal` | `1000001` (source `172.29.0.10`) | `NSMLab::Lateral_Movement_Activity` | 1000 ports |
| Benign baseline | `benign.sh` — normal HTTP/DNS/SSH/health | 0 alerts | 0 notices | normal traffic visible |

Rule logic, thresholds and MITRE mapping: [docs/detections.md](docs/detections.md).

## Quick start

```sh
make up          # build/start lab, wait for health checks
make smoke       # verify routing across segments via the sensor
make attacks     # run all five attack scenarios
make benign      # benign baseline (negative test)
make report      # Suricata alerts + Zeek notices + artifacts
make hunt        # hunting summaries over Zeek logs
make verify      # clean rebuild + benign zero-alert + all attack assertions
make evidence    # fresh verify run, saves docs/evidence/
make down        # stop lab, keep runtime logs
make reset       # stop lab and delete runtime logs/PCAP
```

Requirements: Docker Desktop (tested macOS arm64, Docker 29.1.3, Compose
2.40.3), `make`, `python3`. Raw PCAP and full logs live in `runtime/`
(git-ignored).

## Docs

- [Architecture](docs/architecture.md) — segments, routing, capture design, data flow
- [Detections](docs/detections.md) — Suricata rules, Zeek scripts, thresholds, limitations
- [Triage runbook](docs/runbooks/triage.md) — alert triage flow, log/PCAP pivots, escalation
- [Evidence](docs/evidence/README.md) — what each evidence file proves and how it is generated

## Scope and limitations

- Local lab only; IDS/NSM alerting, not inline IPS blocking.
- Thresholds/heuristics are calibrated to lab traffic and documented.
- SSH payload is encrypted: brute-force detection uses connection rate.
- DNS/beacon/lateral detections are behavioural heuristics needing triage.
- `intel/lab-iocs.txt` is a triage reference, not auto-loaded into the sensor.
- Pure network-layer NSM; web application attacks belong to separate labs.
