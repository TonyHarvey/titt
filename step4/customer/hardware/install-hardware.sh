#!/bin/sh
# Run as root on the site's PROMETHEUS container (BWL: 192.168.60.21):  sh hardware/install-hardware.sh
# Reads server hardware health (disks, RAID, temperatures, fans, power supplies, memory) from each server's iDRAC
# (Dell) or iLO (HPE) over SNMP. Needs the network probes from INSTALL-GUIDE Part M (snmp_exporter). Safe to run again.
# Then add each server once:  sh hardware/add-bmc.sh dell|hpe SERVER-NAME IDRAC-OR-ILO-IP
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SITE="$HERE/../site"
[ "$(id -u)" = 0 ] || { echo "Run as root"; exit 1; }
[ -x /usr/local/bin/snmp_exporter ] || { echo "snmp_exporter isn't installed here. Run network/install-network-probes.sh first (INSTALL-GUIDE Part M)."; exit 1; }
A=/etc/snmp_exporter/snmp-auth.yml
install -m 644 "$HERE/snmp-hardware.yml" /etc/snmp_exporter/snmp-hardware.yml
if ! grep -q '^  bmc:' "$A" 2>/dev/null; then
  echo "SNMP community for the iDRAC/iLO (the read-only community you set on them; don't use 'public')."
  stty -echo 2>/dev/null || true; printf "Community (hidden): "; read -r COMM; stty echo 2>/dev/null || true; echo
  [ -n "$COMM" ] || { echo "No community given; nothing changed."; exit 1; }
  case "$COMM" in *[\'\"\\]*) echo "Use a community without quotes or backslashes."; exit 1;; esac
  cp "$A" "$A.bak-hardware"
  printf "  bmc:\n    version: 2\n    community: '%s'\n" "$COMM" >> "$A"
  chmod 640 "$A"
fi
U=/etc/systemd/system/snmp_exporter.service
grep -q snmp-hardware.yml "$U" || sed -i 's#--config.file=/etc/snmp_exporter/snmp-auth.yml#--config.file=/etc/snmp_exporter/snmp-auth.yml --config.file=/etc/snmp_exporter/snmp-hardware.yml#' "$U"
systemctl daemon-reload && systemctl restart snmp_exporter
sleep 2
if ! systemctl is-active --quiet snmp_exporter; then
  journalctl -u snmp_exporter -n 20 --no-pager
  [ -f "$A.bak-hardware" ] && cp "$A.bak-hardware" "$A" && systemctl restart snmp_exporter
  echo "!! snmp_exporter didn't start; the login file was put back."; exit 1
fi
mkdir -p /etc/prometheus/targets-hardware
python3 "$SITE/promcfg.py" add-jobs "$HERE/prometheus-hardware-job.yml"
echo ">> Done. Now add each server, e.g.:  sh hardware/add-bmc.sh dell BWLHV003 192.168.60.30"
