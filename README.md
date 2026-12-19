# Network Security Monitoring Lab

A local Network Security Monitoring (NSM) lab that generates real network
attack traffic across isolated segments, captures it at a dual-homed sensor,
and produces packet, flow, protocol-log and IDS alert evidence.

**Attack traffic → NSM gateway (tcpdump PCAP + Suricata + Zeek) → logs/alerts → verification, hunting scripts and triage runbook**

> Work in progress: repo skeleton first; topology, sensor, attack scenarios,
> detection rules, verification and docs are built step by step.

## Planned topology

```text
attacker-net ──► [ attacker ]
                      │
                      ▼
              [ nsm-sensor ]  (dual/multi-homed gateway, ip_forward)
               │      │      │
               ▼      ▼      ▼
          victim-web  victim-dns  victim-internal
```

The sensor sits between segments so traffic between attacker and victims, and
between victims, crosses an interface the sensor can capture. Each victim lives
on its own Docker network so lateral movement is visible.

## Planned components

| Component | Role |
|---|---|
| `attacker` | Generates real network traffic: Nmap scan, SSH brute force, DNS tunneling, HTTP beaconing, lateral movement from a compromised host |
| `victim-web` | SSH + simple HTTP service for scan/brute/beacon scenarios |
| `victim-dns` | Internal DNS service for anomaly/tunneling scenarios |
| `victim-internal` | Internal service for lateral movement scenario |
| `nsm-sensor` | Multi-homed gateway running tcpdump/PCAP capture, Suricata and Zeek |
| `detections/` | Suricata local rules + Zeek detection scripts as code |
| `scripts/` | Up/down lifecycle, attack scenarios, hunting and verification |
| `docs/` | Architecture, detections, evidence, network triage runbook |

## Planned detection scenarios

- Port scan / service enumeration (Nmap SYN/version scan)
- SSH brute force (repeated connection attempts)
- DNS tunneling / anomalous DNS queries
- HTTP C2-style beaconing (regular interval)
- Lateral movement between victim segments
- Benign baseline traffic for negative testing

## Planned stack

- Docker Compose on local machine
- Suricata (IDS alerts to EVE JSON) + Zeek (conn/dns/ssh/http/notice logs)
- tcpdump/tshark for full packet capture and PCAP evidence
- nmap, sshpass, dig, curl, Python for controlled attack traffic
- No external targets, no real credentials; all traffic stays in the lab networks

## Repository layout

```text
config/        attacker, victim, Suricata and Zeek configuration
detections/    Suricata rules and Zeek scripts (rules-as-code)
intel/         lab IOCs (domains/suffixes for C2/DNS scenarios)
scripts/       lifecycle, attack traffic, hunting and verification
docs/          architecture, detections, evidence, triage runbook
```

## Scope and limitations (planned)

- Local lab only; built for Docker Desktop on macOS arm64.
- Detection is IDS/NSM (visibility and alerting), not inline IPS blocking.
- SSH payload is encrypted: brute-force detection relies on connection rate.
- DNS/beacon detection uses heuristics documented as such.
