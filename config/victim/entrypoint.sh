#!/bin/sh
set -eu

ROLE="${VICTIM_ROLE:-web}"
VICTIM_SSH_USER="${VICTIM_SSH_USER:-labuser}"
VICTIM_SSH_PASSWORD="${VICTIM_SSH_PASSWORD:-local-demo-ssh}"

case "$ROLE" in
  web)
    SENSOR_IP="172.29.0.2"
    ROUTES="172.28.0.0/24 172.30.0.0/24 172.31.0.0/24"
    ;;
  dns)
    SENSOR_IP="172.30.0.2"
    ROUTES="172.28.0.0/24 172.29.0.0/24 172.31.0.0/24"
    ;;
  internal)
    SENSOR_IP="172.31.0.2"
    ROUTES="172.28.0.0/24 172.29.0.0/24 172.30.0.0/24"
    ;;
  *)
    echo "unknown VICTIM_ROLE: $ROLE" >&2
    exit 1
    ;;
esac

# Route other segments through the NSM sensor; the local subnet stays on eth0.
for net in $ROUTES; do
  ip route replace "$net" via "$SENSOR_IP"
done

if [ "$ROLE" = "dns" ]; then
  exec dnsmasq --conf-file=/dev/null --no-daemon --log-queries --no-resolv --no-hosts \
    --user=root --address=/#/172.30.0.10
fi

# web / internal: enable SSH with password auth for the lab user and serve HTTP.
ssh-keygen -A >/dev/null 2>&1 || true
mkdir -p /run/sshd
sed -i "s/^AllowUsers .*/AllowUsers ${VICTIM_SSH_USER}/" /etc/ssh/sshd_config

if ! id "$VICTIM_SSH_USER" >/dev/null 2>&1; then
  adduser -D -s /bin/sh "$VICTIM_SSH_USER" >/dev/null
fi
printf '%s:%s\n' "$VICTIM_SSH_USER" "$VICTIM_SSH_PASSWORD" | chpasswd

/usr/sbin/sshd -D -e &
exec nginx -g 'daemon off;'
