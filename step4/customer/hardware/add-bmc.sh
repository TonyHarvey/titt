#!/bin/sh
# Add one server's iDRAC/iLO:  sh hardware/add-bmc.sh dell|hpe SERVER-NAME IP
#   SERVER-NAME = the Windows name the hub already shows (e.g. BWLHV003), so the hardware badge lands on its card.
set -eu
[ "$(id -u)" = 0 ] || { echo "Run as root"; exit 1; }
[ $# -eq 3 ] || { echo "Usage: sh hardware/add-bmc.sh dell|hpe SERVER-NAME IP"; exit 1; }
case "$1" in dell) MOD=dell_idrac; KIND=iDRAC;; hpe|hp) MOD=hpe_ilo; KIND=iLO;; *) echo "First word must be dell or hpe"; exit 1;; esac
SRV=$2; IP=$3
case "$SRV" in *[!A-Za-z0-9._-]*|"") echo "Server name: letters, digits, - . _ only"; exit 1;; esac
echo "$IP" | grep -Eq '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' || { echo "IP address looks wrong: $IP"; exit 1; }
mkdir -p /etc/prometheus/targets-hardware
cat > "/etc/prometheus/targets-hardware/$SRV.yml" <<EOT
- targets: ["$IP"]
  labels:
    name: "$SRV-$KIND"
    server: "$SRV"
    module: "$MOD"
EOT
echo ">> Added $SRV ($KIND at $IP). Testing..."
OUT=$(curl -s --max-time 60 "http://127.0.0.1:9116/snmp?target=$IP&auth=bmc&module=$MOD" || true)
N=$(printf "%s\n" "$OUT" | grep -Ec '^(dell|hp)[A-Z]' || true)
if [ "$N" -gt 0 ]; then
  echo "OK: $N readings from the $KIND."
  printf "%s\n" "$OUT" | grep -E '^(dellGlobalSystemStatus|hpHealthCondition) ' || true
  echo "(dellGlobalSystemStatus 3 = ok; hpHealthCondition 2 = ok.) The hub shows it within a few minutes."
else
  echo "!! No readings yet. Check: the $KIND is cabled and reachable from here (ping $IP), its SNMP agent is on,"
  echo "   the community matches, and this container's IP is allowed. Details:"; printf "%s\n" "$OUT" | head -5
fi
