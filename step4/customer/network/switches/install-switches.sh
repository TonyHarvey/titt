#!/bin/sh
# Run once on the site's Prometheus container as root, from this folder:  sh install-switches.sh COMMUNITY
# Lets the hub read the site's managed switches (hub 2.67.0 site map): which PC is on which port, port speed and
# errors, and LLDP neighbours (switch to switch, phones, access points). Needs the network probes kit (Part M).
# COMMUNITY = the switches' read-only SNMP community (one for all of them). Safe to run again.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
[ "$(id -u)" = 0 ] || { echo "Run as root"; exit 1; }
[ -x /usr/local/bin/snmp_exporter ] || { echo "Install the network probes first (network/install-network-probes.sh)"; exit 1; }
C="${1:-}"
if [ -n "$C" ]; then
  case "$C" in *[!A-Za-z0-9._@#%+=-]*) echo "Use letters, numbers and . _ @ # % + = - in the community"; exit 1 ;; esac
  printf 'auths:\n  switches:\n    version: 2\n    community: %s\n' "$C" > /etc/snmp_exporter/snmp-switch-auth.yml
elif [ ! -f /etc/snmp_exporter/snmp-switch-auth.yml ]; then
  echo "Give the switches' SNMP community: sh install-switches.sh COMMUNITY"; exit 1
fi
chown root:probes /etc/snmp_exporter/snmp-switch-auth.yml && chmod 640 /etc/snmp_exporter/snmp-switch-auth.yml
install -m 644 "$HERE/snmp-switch.yml" /etc/snmp_exporter/snmp-switch.yml
U=/etc/systemd/system/snmp_exporter.service
for f in snmp-switch.yml snmp-switch-auth.yml; do
  grep -q "$f" "$U" || sed -i "s#--config.file=/etc/snmp_exporter/snmp-auth.yml#--config.file=/etc/snmp_exporter/snmp-auth.yml --config.file=/etc/snmp_exporter/$f#" "$U"
done
systemctl daemon-reload && systemctl restart snmp_exporter
sleep 2
systemctl is-active --quiet snmp_exporter || { journalctl -u snmp_exporter -n 20 --no-pager; exit 1; }
mkdir -p /etc/prometheus/targets-network
P=/etc/prometheus/prometheus.yml
if ! grep -q 'job_name: "snmp_switch"' "$P"; then
  cp "$P" "$P.bak-switch"
  # match the jobs' indent in this prometheus.yml (some list them at column 0, the kit at 2 spaces)
  IND=$(grep -m1 -E '^ *- job_name' "$P.bak-switch" | sed 's/- job_name.*//'); sed "s/^  /$IND/" "$HERE/prometheus-switch-job.yml" > /tmp/titt-job.yml
  awk -v f="/tmp/titt-job.yml" '{print} /^scrape_configs:/ && !d {while ((getline l < f) > 0) print l; d=1}' \
    "$P.bak-switch" > "$P"
  if ! promtool check config "$P" >/dev/null; then
    echo "!! prometheus.yml check failed; putting the old one back"; cp "$P.bak-switch" "$P"; exit 1
  fi
  systemctl reload prometheus 2>/dev/null || systemctl restart prometheus
fi
echo ">> Done. Now add each switch: sh add-switch.sh NAME IP [site]   (site: main, riverside...; default main)"
