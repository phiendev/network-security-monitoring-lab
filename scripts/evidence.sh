#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "$0")/lib.sh"

EVIDENCE_DIR="${ROOT_DIR}/docs/evidence"
mkdir -p "${EVIDENCE_DIR}"

echo "[1/3] Running full verification (fresh lab) and saving its output"
./scripts/verify.sh 2>&1 | tee "${EVIDENCE_DIR}/verify-output.txt"

echo
echo "[2/3] Extracting alert, notice and hunting evidence"
python3 - "${RUNTIME_DIR}" "${EVIDENCE_DIR}" <<'PY'
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

runtime = Path(sys.argv[1])
out = Path(sys.argv[2])


def iso(ts: str) -> str:
    try:
        return datetime.fromtimestamp(float(ts), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        pass
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00")).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return ts


def write(name: str, lines: list[str]) -> None:
    (out / name).write_text("\n".join(lines) + "\n")


# Suricata alerts ---------------------------------------------------------------
alerts = []
eve = runtime / "suricata" / "eve.json"
if eve.exists():
    for line in eve.read_text(errors="replace").splitlines():
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if event.get("event_type") == "alert":
            alerts.append(event)

lines = [
    "Suricata alert events extracted from runtime/suricata/eve.json",
    "generated: " + datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "",
    f"{'TIME (UTC)':<21} {'SID':<8} {'SRC':<16} {'DST':<16} {'PROTO':<6} SIGNATURE",
]
for event in alerts:
    alert = event.get("alert", {})
    lines.append(
        f"{iso(event.get('timestamp', '-')):<21} {alert.get('signature_id', '-'):<8} "
        f"{event.get('src_ip', '-'):<16} {event.get('dest_ip', '-'):<16} "
        f"{event.get('proto', '-'):<6} {alert.get('signature', '-')}"
    )
lines += ["", f"total alerts: {len(alerts)}"]
write("suricata-alerts.txt", lines)

# Zeek notices -----------------------------------------------------------------
notices = []
fields: list[str] = []
notice_path = runtime / "zeek" / "notice.log"
if notice_path.exists():
    for line in notice_path.read_text(errors="replace").splitlines():
        if line.startswith("#fields"):
            fields = line.split("\t")[1:]
        elif line.startswith("#") or not line.strip():
            continue
        else:
            values = line.split("\t")
            if len(values) < len(fields):
                values += ["-"] * (len(fields) - len(values))
            notices.append(dict(zip(fields, values)))

lines = [
    "Zeek notices extracted from runtime/zeek/notice.log",
    "generated: " + datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "",
    f"{'TIME (UTC)':<21} {'NOTE':<36} {'SRC':<16} {'DST':<16} MESSAGE",
]
for notice in notices:
    lines.append(
        f"{iso(notice.get('ts', '-')):<21} {notice.get('note', '-'):<36} "
        f"{notice.get('src', '-'):<16} {notice.get('dst', '-'):<16} {notice.get('msg', '-')}"
    )
lines += ["", f"total notices: {len(notices)}"]
write("zeek-notices.txt", lines)
PY

echo "[3/3] Recording environment and PCAP manifest"
{
  echo "NSM lab evidence environment"
  echo "generated: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo
  echo "host: $(sw_vers -productName 2>/dev/null || uname -s) $(sw_vers -productVersion 2>/dev/null || true) $(uname -m)"
  echo "docker: $(docker version --format '{{.Server.Version}}' 2>/dev/null)"
  echo "compose: $(docker compose version --short 2>/dev/null)"
  echo
  echo "images:"
  echo "  suricata: $(grep -o 'jasonish/suricata@sha256:[a-f0-9]*' docker-compose.yml | head -1)"
  echo "  zeek: $(grep -o 'zeek/zeek@sha256:[a-f0-9]*' docker-compose.yml | head -1)"
} > "${EVIDENCE_DIR}/environment.txt"

pcap="$(ls -1 "${RUNTIME_DIR}"/pcap/lab.pcap* 2>/dev/null | head -1 || true)"
if [[ -n "${pcap}" ]]; then
  pcap_name="$(basename "${pcap}")"
  packets="$("${COMPOSE[@]}" exec -T sensor tcpdump -r "/runtime/pcap/${pcap_name}" -nn 2>/dev/null | wc -l | tr -d ' ')"
  first_last="$("${COMPOSE[@]}" exec -T sensor tcpdump -r "/runtime/pcap/${pcap_name}" -nn -tt 2>/dev/null | awk 'NR==1{first=$1} {last=$1} END{print first, last}')"
  {
    echo "PCAP evidence manifest"
    echo "generated: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo
    echo "file: runtime/pcap/${pcap_name}"
    echo "size_bytes: $(wc -c < "${pcap}" | tr -d ' ')"
    echo "sha256: $(shasum -a 256 "${pcap}" | awk '{print $1}')"
    echo "packets: ${packets}"
    echo "first_last_epoch: ${first_last}"
    echo
    echo "sample (first 15 IPv4 packets):"
    "${COMPOSE[@]}" exec -T sensor tcpdump -r "/runtime/pcap/${pcap_name}" -nn -tt ip -c 15 2>/dev/null
  } > "${EVIDENCE_DIR}/pcap-manifest.txt"
else
  echo "no PCAP file found under ${RUNTIME_DIR}/pcap" >&2
  exit 1
fi

python3 ./scripts/hunt/hunt.py > "${EVIDENCE_DIR}/hunt-summary.txt"

echo
echo "Evidence written to ${EVIDENCE_DIR}:"
ls -1 "${EVIDENCE_DIR}"
