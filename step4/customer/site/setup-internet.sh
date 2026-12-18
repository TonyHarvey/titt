#!/bin/sh
# Run as root on the site's Prometheus container:  sh site/setup-internet.sh
# Internet line + router checks for a site that isn't the BWL office (e.g. home): pings 1.1.1.1 / 8.8.8.8, a web
# request, and the router itself, every 30 s. Uses the same probe program as BWL (network/install-network-probes.sh).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
[ "$(id -u)" = 0 ] || { echo "Run as root"; exit 1; }
GW=$(ip route | awk '/^default/{print $3; exit}')
if [ -n "${SITE_NAME:-}" ]; then      # hub 2.71.0: the hub's site installer answers for you
  SITE=$SITE_NAME; RIP=${ROUTER_IP:-$GW}; RNAME=${ROUTER_NAME:-$SITE-router}
else
  printf "Site name [home]: "; read -r SITE; SITE=${SITE:-home}
  printf "Router IP address [%s]: " "$GW"; read -r RIP; RIP=${RIP:-$GW}
  printf "Router name to show [%s-router]: " "$SITE"; read -r RNAME; RNAME=${RNAME:-$SITE-router}
fi
case "$SITE$RIP$RNAME" in *[!A-Za-z0-9._-]*) echo "Use letters, digits, - . _ only"; exit 1;; esac
D=/etc/prometheus/targets-network; mkdir -p "$D"
# Our files first, so the installer doesn't copy in the BWL office examples.
printf -- '- targets: ["1.1.1.1", "8.8.8.8"]\n  labels:\n    kind: internet\n    site: %s\n- targets: ["%s"]\n  labels:\n    kind: router\n    site: %s\n    name: %s\n' \
  "$SITE" "$RIP" "$SITE" "$RNAME" > "$D/ping-main.yml"
printf -- '- targets: ["https://www.gstatic.com/generate_204"]\n  labels:\n    kind: internet\n    site: %s\n' "$SITE" > "$D/http-main.yml"
for f in ping-riverside.yml snmp-routers.yml; do [ -f "$D/$f" ] || echo "[]" > "$D/$f"; done
sh "$HERE/../network/install-network-probes.sh" | grep -v "SNMP community" || true
python3 "$HERE/promcfg.py" add-jobs "$HERE/jobs-network.yml"
echo ">> Done. The hub's Overview shows an \"Internet and network\" card for $SITE within a minute."
echo "   (SNMP router details aren't set up: most home routers don't offer SNMP. Ping checks work without it.)"
