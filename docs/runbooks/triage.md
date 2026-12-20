# Alert Triage Runbook

Use this when `make report` or `make hunt` shows alerts or notices and you
need to decide whether they are real attack activity, benign noise, or a
detection that needs tuning.

The lab is alert-only (no blocking), so "containment" here means clearing the
lab or describing the real-world equivalent action.

## 1. Take a snapshot

```sh
make status        # containers healthy
make report        # Suricata alerts + Zeek notices + artifact list
make hunt          # scan fan-out, DNS anomaly, beacons, cross-segment, top talkers
```

If the lab was just rebuilt (`make verify` / `make evidence`), the run order
is: benign baseline first, then the five attack scenarios. Any alert in that
run is expected to come from the attack phase.

If logs are empty or stale:

```sh
make up && make smoke
```

## 2. Triage flow

1. **Identify** — which signature/notice fired, from which `src_ip` to which
   `dest_ip`?
2. **Validate** — confirm the same activity in the raw protocol logs
   (`runtime/zeek/*.log`) and in the PCAP
   (`runtime/pcap/lab.pcap0`).
3. **Scope** — which hosts and how many events? Did the source also touch
   other segments or services (`make hunt`)?
4. **Pivot** — was there a successful login, data transfer, or follow-on
   connection after the alert?
5. **Decide** — true positive (simulated attack / real incident) vs benign
   (tuning candidate). Record evidence and close.

Useful pivots (all read-only):

```sh
# Zeek notices, notices only
docker compose exec -T zeek sh -c 'zeek-cut ts note src dst msg < /logs/notice.log'

# SSH auth results: "T" success, "F" failed auth, "-" no auth attempt
docker compose exec -T zeek sh -c 'zeek-cut id.orig_h id.resp_h auth_success < /logs/ssh.log' | sort | uniq -c

# DNS queries seen by Zeek
docker compose exec -T zeek sh -c 'zeek-cut id.orig_h query < /logs/dns.log'

# HTTP requests
docker compose exec -T zeek sh -c 'zeek-cut id.orig_h id.resp_h method host uri status_code < /logs/http.log'

# PCAP pivot: all traffic for one host/port (works while rotation keeps the file)
docker compose exec -T sensor tcpdump -r /runtime/pcap/lab.pcap0 -nn 'host 172.28.0.10 and tcp port 22'
```

## 3. Playbooks per detection

### Port scan / service enumeration — SID `1000001`

- **Look at**: `src_ip`.
  - `172.28.0.10` = attacker scanning `victim-web`.
  - `172.29.0.10` = lateral scan from the compromised web host to
    `victim-internal`.
- **Validate**: `make hunt` scan fan-out should show hundreds/thousands of
  unique TCP ports; `conn.log` has many short flows with `S0`/`REJ`.
- **Pivot**: did a scan connect to an open port (22/80)? Check `ssh.log`,
  `http.log` for follow-on activity from the same source.
- **Decide**: scan alerts in the lab are true positives. A source scanning
  many ports without follow-on is recon; with follow-on (for example from
  `172.29.0.10`) treat as lateral movement.

### SSH brute force — SID `1000002`

- **Look at**: target port 22, source `src_ip` (attacker or `victim-web`).
- **Validate**:

  ```sh
  docker compose exec -T zeek sh -c 'zeek-cut id.orig_h id.resp_h auth_success < /logs/ssh.log' | sort | uniq -c
  ```

  True brute force: many connections from one source, `auth_success F` or
  `-` (no successful auth), no `T` from the attacking source.
- **Pivot**: any `auth_success T` from the attacking source means the
  password guess succeeded — escalate immediately and inspect what the
  session did afterwards (source host outbound flows in `conn.log`).
  In the benign baseline, the single valid login from `172.28.0.10` produces
  `auth_success T` but never reaches the alert threshold.
- **Decide**: failed-only attempts from `172.28.0.10`/`172.29.0.10` are
  true positives; the benign one-off login is not an alert.

### DNS tunneling — SID `1000003` / `NSMLab::DNS_Tunnel_Activity`

- **Look at**: source querying `victim-dns` (`172.30.0.10`).
- **Validate**:

  ```sh
  docker compose exec -T zeek sh -c 'zeek-cut id.orig_h query < /logs/dns.log'
  ```

  Attack pattern: many long random subdomains under `.tunnel.lab` (32-char
  labels, query length ≥ 40). `make hunt` shows the count and max length.
- **Pivot**: were there other destinations contacted around the same time?
  Is the queried domain a known internal name? Check `intel/lab-iocs.txt`.
- **Decide**: repeated long unique labels to one resolver are a true
  positive heuristic; a single short lookup (e.g. `www.example.test` in the
  benign baseline) is normal DNS and does not alert.

### HTTP C2 beacon — SID `1000004` / `NSMLab::C2_Beacon_Activity`

- **Look at**: repeated `GET /beacon` requests; Zeek notice reports the
  number of regular connections.
- **Validate**: `make hunt` beacon candidates shows the average interval and
  jitter; `http.log` confirms method, URI, host and status.
- **Pivot**: check whether the beaconing host also scans or moves laterally
  (`make hunt` cross-segment, `1000001` alerts).
- **Decide**: regular low-jitter connections from one source are a true
  positive heuristic. Normal user web traffic is irregular and does not hit
  `/beacon`.

### Lateral movement — SID `1000001` from `172.29.0.10` + `NSMLab::Lateral_Movement_Activity`

- **Look at**: source in `victim-web-net` (`172.29.0.10`) reaching
  `victim-internal` (`172.31.0.10`).
- **Validate**:

  ```sh
  docker compose exec -T zeek sh -c 'zeek-cut ts id.orig_h id.resp_h id.resp_p < /logs/conn.log' | grep '172.29.0.10' | head
  docker compose exec -T zeek sh -c 'zeek-cut id.orig_h id.resp_h auth_success < /logs/ssh.log' | sort | uniq -c
  ```

  Expect a port fan-out toward `172.31.0.10` and failed SSH logins from
  `172.29.0.10`. Any `auth_success T` on the lateral path is a successful
  compromise — highest priority.
- **Pivot**: look for what `victim-web` did before and after (timeline
  around the alert in `conn.log`/`http.log`/PCAP). In a real incident this
  is the compromised-host chain: web host → internal host.
- **Decide**: cross-segment fan-out from a victim host is a true positive.

## 4. Benign baseline

`make benign` sends normal HTTP, one DNS lookup, one valid SSH login and one
internal health check. Expected: **0 Suricata alerts**, **0 Zeek notices**,
and the traffic is visible in `conn.log`/PCAP. If the baseline alerts, first
confirm the lab was freshly rebuilt and benign ran before attacks; then tune
thresholds in `detections/suricata/local.rules` or
`detections/zeek/*.zeek` and re-run:

```sh
make test-rules
make verify
```

## 5. Closing and restoring

- Record evidence: alert/notice lines, supporting log excerpts and PCAP hash
  (`docs/evidence/pcap-manifest.txt` or `make evidence`).
- Lab containment/recovery: `make reset` wipes containers, volumes and
  runtime logs; `make up` starts clean.
- Real-world equivalents of the response steps above: isolate the source host,
  reset credentials after any `auth_success T`, block/review the beacon
  destination, and preserve PCAP/logs before cleanup.

## 6. Escalation criteria

Escalate (treat as confirmed compromise, not just detection):

- `auth_success T` from an attacking source (`172.28.0.10` or
  `172.29.0.10`) to SSH.
- Lateral path reaching `victim-internal` and a successful login.
- Multiple detection types from the same source (for example scan + beacon +
  DNS tunnel from `172.28.0.10`, or lateral alert plus successful auth).
