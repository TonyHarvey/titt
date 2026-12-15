#!/bin/sh
# Run as root on the site's Prometheus container. Adds one machine to monitoring:
#   sh site/add-machine.sh windows NAME ADDRESS [workstation|server]   (after installing the agent on that PC)
#   sh site/add-machine.sh linux   NAME ADDRESS                        (after installing node_exporter on it)
# ADDRESS is its IP or DNS name. NAME is how it shows on the hub. Remove a machine by deleting its file under
# /etc/prometheus/targets/ or /etc/prometheus/targets-linux/ (Prometheus notices by itself).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
[ "$(id -u)" = 0 ] || { echo "Run as root"; exit 1; }
KIND=${1:-}; NAME=${2:-}; ADDR=${3:-}; ROLE=${4:-workstation}
[ -n "$ADDR" ] || { sed -n '2,6p' "$0"; exit 1; }
case "$NAME$ADDR" in *[!A-Za-z0-9._-]*) echo "Use letters, digits, - . _ only"; exit 1;; esac
case "$ROLE" in workstation|server) ;; *) echo "Role must be workstation or server"; exit 1;; esac
command -v python3 >/dev/null && python3 -c "import yaml" 2>/dev/null || apt-get install -y -qq python3-yaml >/dev/null
case "$KIND" in
  windows) DIR=/etc/prometheus/targets; PORT=9182; JOBS=jobs-windows.yml; LAB="    role: $ROLE" ;;
  linux)   DIR=/etc/prometheus/targets-linux; PORT=9100; JOBS=jobs-linux.yml; LAB="    role: linux" ;;
  *) echo "First word must be windows or linux"; exit 1 ;;
esac
mkdir -p "$DIR"
F="$DIR/$(echo "$NAME" | tr 'A-Z' 'a-z').yml"
printf -- '- targets: ["%s:%s"]\n  labels:\n    name: %s\n%s\n' "$ADDR" "$PORT" "$NAME" "$LAB" > "$F"
echo ">> Wrote $F"
python3 "$HERE/promcfg.py" add-jobs "$HERE/$JOBS"
if curl -s -m 5 "http://$ADDR:$PORT/metrics" | grep -q '^[a-z]'; then echo ">> $NAME answers on port $PORT. It appears on the hub within a minute."
else echo "!! $NAME doesn't answer on $ADDR:$PORT yet."
  if [ "$KIND" = windows ]; then
    echo "   Install the agent on it (admin PowerShell): powershell -ExecutionPolicy Bypass -File Install-Monitoring.ps1 -PrometheusIP $(hostname -I | cut -d' ' -f1)"
  else
    echo "   On it: sudo apt install -y prometheus-node-exporter  (and allow TCP $PORT from $(hostname -I | cut -d' ' -f1) if it has a firewall)"
  fi
fi
