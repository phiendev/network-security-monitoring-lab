#!/bin/sh
set -eu

SENSOR_IP="${SENSOR_IP:-172.28.0.2}"

# Route all other lab segments through the NSM sensor gateway.
ip route replace 172.29.0.0/24 via "$SENSOR_IP"
ip route replace 172.30.0.0/24 via "$SENSOR_IP"
ip route replace 172.31.0.0/24 via "$SENSOR_IP"

exec "$@"
