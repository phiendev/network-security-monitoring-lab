# Architecture

## Segments and addressing

| Docker network | Subnet | Sensor | Endpoint |
|---|---|---|---|
| `attacker-net` | `172.28.0.0/24` | `172.28.0.2` | `attacker` `172.28.0.10` |
| `victim-web-net` | `172.29.0.0/24` | `172.29.0.2` | `victim-web` `172.29.0.10` (SSH 22, HTTP 80) |
| `victim-dns-net` | `172.30.0.0/24` | `172.30.0.2` | `victim-dns` `172.30.0.10` (DNS 53) |
| `victim-internal-net` | `172.31.0.0/24` | `172.31.0.2` | `victim-internal` `172.31.0.10` (SSH 22, HTTP 80) |

The `sensor` container is attached to all four networks and has
`net.ipv4.ip_forward=1`. Containers on the same Docker network can talk
directly at L2, so each victim lives on a separate network: any host-to-host
path between segments has to be routed by the sensor.

## Routing

There is no default gateway change; each container gets explicit static routes
through the sensor interface on its own segment:

- `attacker`: `172.29.0.0/24`, `172.30.0.0/24`, `172.31.0.0/24` via `172.28.0.2`.
- `victim-web`: the other three subnets via `172.29.0.2`.
- `victim-dns`: the other three subnets via `172.30.0.2`.
- `victim-internal`: the other three subnets via `172.31.0.2`.

Routes are installed in each container's entrypoint, so traffic from the
attacker to any victim and lateral traffic between victims (for example
`victim-web` → `victim-internal`) is forwarded by the sensor. A payload run
from `victim-web` sees the same topology a compromised internal host would.

`victim-dns` runs dnsmasq with `--conf-file=/dev/null --address=/#/172.30.0.10`.
The empty config is required because Alpine's default dnsmasq config enables
`local-service`, which would reject queries arriving through the routed
sensor path.

## Capture design

All three capture tools run in the same network namespace as `sensor`:

| Tool | Command | Output |
|---|---|---|
| tcpdump | `tcpdump -i any -Q in -U -C 20 -W 4 -w /runtime/pcap/lab.pcap` | `runtime/pcap/lab.pcap0…3` rotated PCAP |
| Suricata 8.0.9 | `suricata --pcap=any -k none -c /etc/suricata/suricata.yaml -S /rules/local.rules -l /var/log/suricata "inbound"` | `runtime/suricata/eve.json`, `fast.log`, `stats.log` |
| Zeek 9.0.2 | `zeek -i any -C -f "inbound" /detections/zeek/local.zeek` | `runtime/zeek/conn.log`, `dns.log`, `http.log`, `ssh.log`, `notice.log`, … |

Design decisions, and why:

- **`any` instead of a named interface.** Which interface gets which name
  (`eth0`, `eth1`, …) is not stable across container recreates. Capturing
  `any` covers every sensor interface regardless of ordering.
- **`inbound` filter on all three tools.** With `any`, Linux delivers packets
  once as they arrive on an interface. Filtering to inbound means each packet
  is recorded once, while still seeing attacker → victim and lateral
  victim → victim traffic. (`-Q in` is the tcpdump equivalent.)
- **`-k none` (Suricata) and `-C` (Zeek).** Docker veth interfaces use
  checksum offload, so captures can contain packets with invalid/absent
  checksums. Without these flags Suricata and Zeek discard most of the lab
  traffic.
- **No `internal: true` on Docker networks.** It breaks routing in Docker
  Desktop on macOS. No service publishes ports to the host anyway.

The sensor publishes nothing to the host; `runtime/` is the only shared data
path:

```text
runtime/            → mounted as /runtime in sensor      (PCAP)
runtime/suricata/   → mounted as /var/log/suricata in suricata
runtime/zeek/       → mounted as /logs in zeek (working dir)
```

Suricata and Zeek declare `network_mode: "service:sensor"`, `depends_on`
the healthy sensor, and keep `NET_ADMIN`/`NET_RAW` for packet capture.

## Traffic generation

Attack scripts run inside the lab containers via `docker compose exec` and
only ever target the fixed lab IPs (`scripts/attacks/lib.sh`); they accept no
external target arguments. The benign script exercises normal HTTP, DNS, one
valid SSH login and one internal health check to act as a negative control.

## Data flow

```text
attack script → attacker/victim container → sensor interface (routing + capture)
   ├─ tcpdump    → runtime/pcap/lab.pcap0      (full packets)
   ├─ Suricata   → runtime/suricata/eve.json   (alert + protocol events)
   └─ Zeek       → runtime/zeek/*.log          (conn/dns/http/ssh + notice.log)
                         │
        scripts/hunt/hunt.py  ──┐
        scripts/report.sh     ──┼─→ make verify / make evidence → docs/evidence/
        scripts/verify_checks.py┘
```

## Pinned images

- Suricata: `jasonish/suricata@sha256:95cdabc09d8b52c0c783e421793e9434568b7bafba3b8cf9e192e00593f39cdf`
- Zeek: `zeek/zeek@sha256:3e411089767bdcb3c5e6c07c1326d8bbad95a7a5515c7fc345ca48373ca66366`

Both are multi-arch and run as arm64 on Docker Desktop macOS.
