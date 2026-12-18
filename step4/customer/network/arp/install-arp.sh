#!/bin/sh
# Run on the BWL Prometheus container (192.168.60.21) as root, from this folder: sh install-arp.sh
# Adds the routers' ARP tables (for the hub's new-device alert). Safe to run again.
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
cp "$HERE/snmp-arp.yml" /etc/snmp_exporter/snmp-arp.yml
U=/etc/systemd/system/snmp_exporter.service
grep -q snmp-arp.yml "$U" || sed -i 's#--config.file=/etc/snmp_exporter/snmp-auth.yml#--config.file=/etc/snmp_exporter/snmp-auth.yml --config.file=/etc/snmp_exporter/snmp-arp.yml#' "$U"
systemctl daemon-reload && systemctl restart snmp_exporter
sleep 2
systemctl is-active --quiet snmp_exporter || { journalctl -u snmp_exporter -n 20 --no-pager; exit 1; }
if ! grep -q 'job_name: "snmp_arp"' /etc/prometheus/prometheus.yml; then
  cp /etc/prometheus/prometheus.yml /etc/prometheus/prometheus.yml.bak-arp
  # insert right under "scrape_configs:" (remote_write may follow the jobs, so don't just append)
  # match the jobs' indent in this prometheus.yml (some list them at column 0, the kit at 2 spaces)
  IND=$(grep -m1 -E '^ *- job_name' /etc/prometheus/prometheus.yml.bak-arp | sed 's/- job_name.*//'); sed "s/^  /$IND/" "$HERE/prometheus-arp-job.yml" > /tmp/titt-job.yml
  awk -v f="/tmp/titt-job.yml" '{print} /^scrape_configs:/ && !d {while ((getline l < f) > 0) print l; d=1}' \
    /etc/prometheus/prometheus.yml.bak-arp > /etc/prometheus/prometheus.yml
fi
if ! promtool check config /etc/prometheus/prometheus.yml >/dev/null; then
  echo "!! prometheus.yml check failed; putting the old one back"; cp /etc/prometheus/prometheus.yml.bak-arp /etc/prometheus/prometheus.yml; exit 1
fi
systemctl restart prometheus
echo ">> Done. Test: curl -s 'http://127.0.0.1:9116/snmp?target=192.168.60.99&auth=draytek&module=arp' | grep -c PhysAddress"
