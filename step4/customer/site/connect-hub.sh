#!/bin/sh
# Run as root on a site's PROMETHEUS container that is on the same network as the hub (e.g. your home):
#   sh site/connect-hub.sh
# Tags everything this Prometheus collects with customer=<name> and sends a copy to the hub (remote_write).
# Make the login on the HUB first:  /opt/alert-assistant/add-lan-customer.sh home
# (Sites elsewhere use WireGuard instead; see step2/README.md.) Safe to run again.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
[ "$(id -u)" = 0 ] || { echo "Run as root"; exit 1; }
[ -f /etc/prometheus/prometheus.yml ] || { echo "No /etc/prometheus/prometheus.yml here. Run this on the Prometheus container."; exit 1; }
apt-get install -y -qq python3-yaml curl >/dev/null 2>&1 || { apt-get update -qq && apt-get install -y -qq python3-yaml curl >/dev/null; }
printf "Customer name, as made on the hub [home]: "; read -r CUST; CUST=${CUST:-home}
case "$CUST" in *[!a-z0-9-]*|"") echo "Use lower-case letters, digits and - only"; exit 1;; esac
printf "Hub address [10.0.80.115]: "; read -r HUB; HUB=${HUB:-10.0.80.115}
printf "Hub password for %s (hidden): " "$CUST"; stty -echo 2>/dev/null; read -r PASS; stty echo 2>/dev/null; echo
[ -n "$PASS" ] || { echo "No password given"; exit 1; }
code=$(curl -s -o /dev/null -w '%{http_code}' -m 10 -u "$CUST:$PASS" "http://$HUB:9090/api/v1/status/buildinfo" || true)
case "$code" in
  200) echo ">> Hub login works" ;;
  401) echo "!! The hub rejected that name/password. On the hub run: /opt/alert-assistant/add-lan-customer.sh $CUST"; exit 1 ;;
  *)   echo "!! Can't reach the hub at http://$HUB:9090 (got '$code'). Check the address and that this container can reach it."; exit 1 ;;
esac
OWNER=$(stat -c %U /etc/prometheus/prometheus.yml); id -u prometheus >/dev/null 2>&1 && OWNER=prometheus
umask 077; printf '%s\n' "$PASS" > /etc/prometheus/hub_password; umask 022
chown "$OWNER" /etc/prometheus/hub_password; chmod 600 /etc/prometheus/hub_password
python3 "$HERE/promcfg.py" label customer "$CUST"
python3 "$HERE/promcfg.py" remote-write "http://$HUB:9090/api/v1/write" "$CUST" /etc/prometheus/hub_password
python3 "$HERE/promcfg.py" has-job prometheus || echo "!! Note: there's no job called \"prometheus\" (Prometheus scraping itself). The hub uses it to notice when this site goes silent."
sleep 20
n=$(curl -s -u "$CUST:$PASS" "http://$HUB:9090/api/v1/query" --data-urlencode "query=count(up{customer=\"$CUST\"})" | sed -n 's/.*"value":\[[^,]*,"\([0-9]*\)".*/\1/p')
if [ -n "$n" ]; then echo ">> The hub is receiving data: $n targets from $CUST"
else echo ">> Sent. If the hub shows nothing in a few minutes: journalctl -u prometheus -n 30 | grep -i remote"; fi
