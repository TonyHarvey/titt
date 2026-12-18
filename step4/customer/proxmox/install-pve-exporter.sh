#!/bin/sh
# Run as root on the site's PROMETHEUS container (not on the Proxmox host):  sh proxmox/install-pve-exporter.sh
# Adds every Proxmox container and VM to the hub (memory against its limit, disk, CPU, running or not), plus the
# Proxmox host itself via node_exporter (temperatures, swap, disks). Safe to run again; run once per Proxmox host
# (a second standalone host gets its own token, hub 2.47.3).
#
# Before running, on the PROXMOX HOST (node > Shell), make the read-only token and install node_exporter:
#   pveum user add monitoring@pve --comment "Prometheus read-only" 2>/dev/null; pveum acl modify / --users monitoring@pve --roles PVEAuditor && pveum user token add monitoring@pve exporter --privsep 0
#   apt install -y prometheus-node-exporter prometheus-node-exporter-collectors smartmontools lm-sensors
# The token command prints a "value" (a long code). This script asks for it; it's stored only in
# /etc/prometheus/pve.yml (readable by root and the exporter only).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SITE="$HERE/../site"
[ "$(id -u)" = 0 ] || { echo "Run as root"; exit 1; }
[ -f /etc/prometheus/prometheus.yml ] || { echo "No /etc/prometheus/prometheus.yml here. Run this on the Prometheus container."; exit 1; }

apt-get update -qq && apt-get install -y -qq python3-venv python3-yaml curl >/dev/null
# hub 2.71.0: the hub's site installer runs this without questions (PVE_ADDR, PVE_NAME, PVE_TOKEN_VALUE set)
if [ -n "${PVE_ADDR:-}" ]; then PVE=$PVE_ADDR; NAME=${PVE_NAME:-pve-$PVE}
else
  printf "Proxmox host IP address: "; read -r PVE
  printf "Name to show in the hub [%s]: " "pve-$PVE"; read -r NAME; NAME=${NAME:-pve-$PVE}
fi
case "$NAME" in *[!A-Za-z0-9._-]*) echo "Use letters, digits, - . _ only"; exit 1;; esac
# Which token (module in pve.yml) this host uses (hub 2.47.3). The first host uses "default", as before. Each further
# standalone Proxmox host has its own token (made on that host), kept as its own module named after the host.
MOD=default
OLDT=$(grep -rls "\"$PVE\"" /etc/prometheus/targets-pve/ 2>/dev/null | head -1 || true)
if [ -n "$OLDT" ]; then
  M=$(sed -n 's/^ *pve_module: *"\{0,1\}\([^"]*\)"\{0,1\}$/\1/p' "$OLDT" | head -1); MOD=${M:-default}
elif [ -n "$(ls /etc/prometheus/targets-pve/*.yml 2>/dev/null)" ]; then
  MOD=$NAME
  echo ">> Another Proxmox host is already set up here. $NAME gets its own token (module \"$MOD\" in pve.yml)."
fi
hasmod() { [ -f /etc/prometheus/pve.yml ] && python3 -c 'import sys,yaml; c=yaml.safe_load(open("/etc/prometheus/pve.yml")) or {}; sys.exit(0 if (c.get(sys.argv[1]) or {}).get("token_value") else 1)' "$1" 2>/dev/null; }
NEWTOK=1
if [ -n "${PVE_TOKEN_VALUE:-}" ]; then
  TID=${PVE_TOKEN_ID:-monitoring@pve!titt}; TUSER=${TID%%!*}; TNAME=${TID#*!}; TVAL=$PVE_TOKEN_VALUE
elif hasmod "$MOD"; then
  printf "Keep the API token already saved for this host? [Y/n]: "; read -r KEEP
  case "$KEEP" in n|N) ;; *) NEWTOK=0 ;; esac
fi
if [ "$NEWTOK" = 1 ] && [ -z "${PVE_TOKEN_VALUE:-}" ]; then
  [ "$MOD" = default ] || echo "   (Use the token you made on $PVE itself, not the one from the first host.)"
  printf "Token ID [monitoring@pve!exporter]: "; read -r TID; TID=${TID:-monitoring@pve!exporter}
  printf "Token value (hidden): "; stty -echo 2>/dev/null; read -r TVAL; stty echo 2>/dev/null; echo
  [ -n "$TVAL" ] || { echo "No token given"; exit 1; }
  TUSER=${TID%%!*}; TNAME=${TID#*!}
fi

echo ">> Installing prometheus-pve-exporter"
id -u pve-exporter >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin pve-exporter
[ -x /opt/pve-exporter/bin/pip ] || python3 -m venv /opt/pve-exporter
/opt/pve-exporter/bin/pip install -q --upgrade prometheus-pve-exporter
if [ "$NEWTOK" = 1 ]; then
  umask 027
  # Adds or replaces only this host's module; the other hosts' tokens stay as they are.
  TVAL="$TVAL" python3 - "$MOD" "$TUSER" "$TNAME" <<'PY'
import os, sys, yaml
p = "/etc/prometheus/pve.yml"
c = (yaml.safe_load(open(p)) or {}) if os.path.exists(p) else {}
c[sys.argv[1]] = {"user": sys.argv[2], "token_name": sys.argv[3], "token_value": os.environ["TVAL"], "verify_ssl": False}
with open(p + ".new", "w") as f:
    yaml.safe_dump(c, f, sort_keys=False, default_flow_style=False)
os.replace(p + ".new", p)
PY
  umask 022
fi
chown root:pve-exporter /etc/prometheus/pve.yml && chmod 640 /etc/prometheus/pve.yml
cat > /etc/systemd/system/pve-exporter.service <<'UNIT'
[Unit]
Description=Proxmox VE exporter (read-only API token)
After=network-online.target
[Service]
User=pve-exporter
ExecStart=/opt/pve-exporter/bin/pve_exporter --config.file /etc/prometheus/pve.yml --web.listen-address 127.0.0.1:9221
Restart=always
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload && systemctl enable -q pve-exporter && systemctl restart pve-exporter
sleep 3
Q="http://127.0.0.1:9221/pve?target=$PVE&cluster=1&node=1&module=$MOD"
N=$(curl -s "$Q" | grep -c '^pve_up{' || true)
NODES=$(curl -s "$Q" | grep -c '^pve_node_info{' || true)
if [ "$N" -gt 0 ]; then echo ">> Proxmox API OK: $N containers/VMs found"
else echo "!! The exporter couldn't read the Proxmox API at https://$PVE:8006. Check the token and that this container can reach port 8006:"
     curl -s "$Q" | head -5; journalctl -u pve-exporter -n 5 --no-pager; exit 1; fi

mkdir -p /etc/prometheus/targets-pve /etc/prometheus/targets-linux
if [ "$NODES" -gt 1 ]; then
  echo "!! $PVE is in a Proxmox cluster ($NODES nodes): one host already shows every node's containers. If another"
  echo "   host of this cluster is set up here, the containers would show twice; remove one with"
  echo "   rm /etc/prometheus/targets-pve/<name>.yml"
fi
if [ -z "$OLDT" ]; then
  if [ "$MOD" = default ]; then printf -- '- targets: ["%s"]\n  labels:\n    name: %s\n' "$PVE" "$NAME"
  else printf -- '- targets: ["%s"]\n  labels:\n    name: %s\n    pve_module: %s\n' "$PVE" "$NAME" "$MOD"; fi > "/etc/prometheus/targets-pve/$NAME.yml"
fi
if ! grep -rqs "$PVE:9100" /etc/prometheus/targets-linux/; then
  printf -- '- targets: ["%s:9100"]\n  labels:\n    name: %s\n    role: proxmox-host\n    ui: "https://%s:8006"\n' "$PVE" "$NAME" "$PVE" > "/etc/prometheus/targets-linux/$NAME.yml"
fi
python3 "$SITE/promcfg.py" add-jobs "$HERE/pve-job.yml"
python3 "$SITE/promcfg.py" pve-multi
python3 "$SITE/promcfg.py" add-jobs "$SITE/jobs-linux.yml"
curl -s -m 5 "http://$PVE:9100/metrics" | grep -q '^node_' && echo ">> node_exporter on the Proxmox host answers" \
  || echo "!! node_exporter on $PVE:9100 doesn't answer yet. Install it on the Proxmox host (see the top of this script)."
echo ">> Done. In a minute or two the hub's Overview shows $NAME with its containers and VMs."
