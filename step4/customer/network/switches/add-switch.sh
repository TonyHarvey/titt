#!/bin/sh
# Adds one managed switch to the site map (hub 2.67.0). Run on the site's Prometheus container as root:
#   sh add-switch.sh SW-MAIN-1 192.168.60.250            (site "main")
#   sh add-switch.sh SW-RIVERSIDE 192.168.70.250 riverside
# On the switch: SNMP v2c on, read-only community = the one given to install-switches.sh, allowed from this
# container's address; LLDP on (most managed switches have it on already). Remove: sh add-switch.sh --remove NAME
set -eu
[ "$(id -u)" = 0 ] || { echo "Run as root"; exit 1; }
if [ "${1:-}" = "--remove" ]; then
  rm -f "/etc/prometheus/targets-network/switch-$2.yml" && echo ">> $2 removed (the hub forgets it within 10 minutes)"; exit 0
fi
N="${1:-}"; IP="${2:-}"; S="${3:-main}"
echo "$N" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9_-]{0,39}$' || { echo "Usage: sh add-switch.sh NAME IP [site]  (NAME: letters, numbers, - and _)"; exit 1; }
echo "$IP" | grep -Eq '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' || { echo "IP looks wrong: $IP"; exit 1; }
echo "$S" | grep -Eq '^[a-z][a-z0-9-]{0,29}$' || { echo "site: lower-case letters, numbers and -"; exit 1; }
mkdir -p /etc/prometheus/targets-network
cat > "/etc/prometheus/targets-network/switch-$N.yml" <<YML
# managed switch, read by job snmp_switch (hub site map)
- targets: ["$IP"]
  labels:
    name: $N
    site: $S
    ui: "http://$IP"
YML
echo ">> $N added. Prometheus reads it within a minute. Test:"
echo "   curl -s 'http://127.0.0.1:9116/snmp?target=$IP&auth=switches&module=if_mib,bridge,lldp' | grep -c -E 'dot1(d|q)TpFdbPort'"
echo "   (a number above 0 = the hub will see which devices are on which port)"
