#!/bin/sh
# Job channel relay (hub 2.58.0). Run once as root on a site's monitoring box (the Prometheus container/VM that has
# the VPN to the hub):   sh site/agent-relay.sh            (or: sh site/agent-relay.sh <hub address>)
# The site's PCs can't reach the hub directly, but they can reach this box. This passes their HTTPS connections on to
# the hub's port 8443 over the VPN, unchanged: the box can't read or alter them (each agent checks the hub's own
# certificate and every job's signature). PCs use https://<this box>:8444. Safe to run again.
# To remove: systemctl disable --now titt-agent-relay.socket; rm /etc/systemd/system/titt-agent-relay.*
set -eu
[ "$(id -u)" = 0 ] || { echo "Run as root"; exit 1; }
HUB=${1:-}
if [ -z "$HUB" ]; then
  if ip link show wg0 >/dev/null 2>&1; then HUB=10.99.0.1
  else printf "Hub address (this box reaches it directly) [10.0.80.115]: "; read -r HUB; HUB=${HUB:-10.0.80.115}; fi
fi
case "$HUB" in *[!0-9A-Za-z.:-]*|"") echo "That isn't an address"; exit 1;; esac
PROXY=""
for p in /usr/lib/systemd/systemd-socket-proxyd /lib/systemd/systemd-socket-proxyd; do [ -x "$p" ] && PROXY=$p && break; done
[ -n "$PROXY" ] || { echo "systemd-socket-proxyd isn't on this box (it comes with systemd 209 or later)"; exit 1; }
cat > /etc/systemd/system/titt-agent-relay.socket <<UNIT
[Unit]
Description=TITT job channel relay: PCs at this site reach the hub through here
[Socket]
ListenStream=8444
[Install]
WantedBy=sockets.target
UNIT
cat > /etc/systemd/system/titt-agent-relay.service <<UNIT
[Unit]
Description=TITT job channel relay to the hub ($HUB:8443)
Requires=titt-agent-relay.socket
After=titt-agent-relay.socket
[Service]
ExecStart=$PROXY --connections-max=256 $HUB:8443
DynamicUser=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
NoNewPrivileges=yes
UNIT
systemctl daemon-reload
systemctl enable --now titt-agent-relay.socket >/dev/null
systemctl restart titt-agent-relay.socket
code=$(curl -sk -o /dev/null -w '%{http_code}' -m 10 "https://127.0.0.1:8444/agent/v1/next" || true)
case "$code" in
  401) echo ">> Relay works: the hub answered through it. PCs here use https://$(hostname -I | awk '{print $1}'):8444" ;;
  *)   echo "!! The hub didn't answer through the relay (got '$code'). Check that this box reaches https://$HUB:8443 (the hub needs HTTPS on)." ;;
esac
