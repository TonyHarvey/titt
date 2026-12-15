#!/bin/sh
# Run once as root on the site's PROMETHEUS container (hub 2.25.0):
#   sh site/discovery.sh TOKEN
# TOKEN is shown on the hub: Customer > Agents > Machines not monitored yet. After this, machines you add or
# deploy from that card are checked by this Prometheus automatically (it asks the hub for the list every
# 5 minutes). Safe to run again. Undo: python3 site/promcfg.py shows the backup; remove the http_sd_configs lines.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
[ "$(id -u)" = 0 ] || { echo "Run as root"; exit 1; }
TOKEN=${1:-}
case "$TOKEN" in ""|*[!A-Za-z0-9_-]*) sed -n '2,6p' "$0"; exit 1;; esac
[ -f /etc/prometheus/prometheus.yml ] || { echo "No /etc/prometheus/prometheus.yml here. Run this on the Prometheus container."; exit 1; }
command -v python3 >/dev/null && python3 -c "import yaml" 2>/dev/null || apt-get install -y -qq python3-yaml >/dev/null
OWNER=$(stat -c %U /etc/prometheus/prometheus.yml); id -u prometheus >/dev/null 2>&1 && OWNER=prometheus
umask 077; printf '%s\n' "$TOKEN" > /etc/prometheus/hub_list_token; umask 022
chown "$OWNER" /etc/prometheus/hub_list_token; chmod 600 /etc/prometheus/hub_list_token
python3 "$HERE/promcfg.py" hub-list /etc/prometheus/hub_list_token
URL=$(grep -o 'http://[^"'"'"' ]*/sd/[a-z0-9-]*/windows' /etc/prometheus/prometheus.yml | head -1)
code=$(curl -s -o /dev/null -w '%{http_code}' -m 10 -H "Authorization: Bearer $TOKEN" "$URL" || true)
case "$code" in
  200) echo ">> Linked: this Prometheus now checks the machines the hub adds (within 5 minutes of adding)." ;;
  403) echo "!! The hub refused the token. Copy the line again from Customer > Agents (the token is per customer)." ;;
  *)   echo "!! Can't reach $URL (got '$code'). This container must reach the hub's web page on port 8080." ;;
esac
