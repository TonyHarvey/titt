#!/bin/sh
# Phone system check (hub 2.67.0): pings the phone system's server (SIP server / hosted PBX) from the site every
# 30 seconds, so the hub can show and alert on loss and jitter (uneven delay = choppy calls). Run as root on the
# site's Prometheus container:   sh add-voip.sh PHONES sip.example.com [site]
# NAME is how it shows in the hub. Remove: sh add-voip.sh --remove NAME
set -eu
[ "$(id -u)" = 0 ] || { echo "Run as root"; exit 1; }
if [ "${1:-}" = "--remove" ]; then
  rm -f "/etc/prometheus/targets-network/ping-voip-$2.yml" && echo ">> $2 removed"; exit 0
fi
N="${1:-}"; H="${2:-}"; S="${3:-main}"
echo "$N" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9_-]{0,39}$' || { echo "Usage: sh add-voip.sh NAME SERVER [site]"; exit 1; }
echo "$H" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$' || { echo "SERVER looks wrong: $H"; exit 1; }
echo "$S" | grep -Eq '^[a-z][a-z0-9-]{0,29}$' || { echo "site: lower-case letters, numbers and -"; exit 1; }
mkdir -p /etc/prometheus/targets-network
cat > "/etc/prometheus/targets-network/ping-voip-$N.yml" <<YML
# phone system server, pinged by job network_ping (hub: loss and jitter for calls)
- targets: ["$H"]
  labels:
    kind: voip
    site: $S
    name: $N
YML
echo ">> $N added; the hub shows it under Internet and network within a few minutes."
echo "   Some hosted phone systems don't answer ping: if it shows as down from the start, ask the provider for an"
echo "   address that does (often their media or SBC server), or remove it with: sh add-voip.sh --remove $N"
