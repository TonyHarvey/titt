#!/bin/sh
# Installs the two small "network probe" programs on the BWL Prometheus container (192.168.60.21):
#   blackbox_exporter  - pings / times internet sites and the Riverside router (port 9115, this container only)
#   snmp_exporter      - asks the DrayTek routers for WAN status, traffic and uptime (port 9116, this container only)
# Run as root from the folder that holds this script:  sh install-network-probes.sh
# Safe to run again (it upgrades to the latest release and keeps your snmp-auth.yml).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
[ "$(id -u)" = 0 ] || { echo "Run as root"; exit 1; }
for t in curl tar; do command -v $t >/dev/null || { apt-get update -qq && apt-get install -y -qq $t; }; done

case "$(uname -m)" in
  x86_64) ARCH=amd64 ;; aarch64) ARCH=arm64 ;; armv7l) ARCH=armv7 ;;
  *) echo "Unsupported CPU $(uname -m)"; exit 1 ;;
esac

install_exporter() {  # $1 = blackbox_exporter | snmp_exporter
  name=$1
  ver=$(curl -fsSL "https://api.github.com/repos/prometheus/$name/releases/latest" | sed -n 's/.*"tag_name": *"v\{0,1\}\([^"]*\)".*/\1/p' | head -1)
  [ -n "$ver" ] || { echo "Could not find the latest $name release (no internet?)"; exit 1; }
  if [ -x /usr/local/bin/$name ] && /usr/local/bin/$name --version 2>&1 | grep -q "version $ver "; then
    echo "$name $ver already installed"; return 0
  fi
  echo "Installing $name $ver"
  tmp=$(mktemp -d)
  curl -fsSL -o "$tmp/x.tar.gz" "https://github.com/prometheus/$name/releases/download/v$ver/$name-$ver.linux-$ARCH.tar.gz"
  tar xzf "$tmp/x.tar.gz" -C "$tmp"
  install -m 755 "$tmp/$name-$ver.linux-$ARCH/$name" /usr/local/bin/$name
  if [ "$name" = snmp_exporter ]; then
    install -m 644 "$tmp/$name-$ver.linux-$ARCH/snmp.yml" /etc/snmp_exporter/snmp.yml
  fi
  rm -rf -- "$tmp"
}

id -u probes >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin probes
mkdir -p /etc/blackbox_exporter /etc/snmp_exporter
install_exporter blackbox_exporter
install_exporter snmp_exporter
install -m 644 "$HERE/blackbox.yml" /etc/blackbox_exporter/blackbox.yml
if [ ! -f /etc/snmp_exporter/snmp-auth.yml ]; then
  install -m 640 -g probes "$HERE/snmp-auth.yml" /etc/snmp_exporter/snmp-auth.yml
  echo ">>> Now put the routers' SNMP community in /etc/snmp_exporter/snmp-auth.yml (replace CHANGE-ME)"
fi
chown root:probes /etc/snmp_exporter/snmp-auth.yml && chmod 640 /etc/snmp_exporter/snmp-auth.yml

cat > /etc/systemd/system/blackbox_exporter.service <<'UNIT'
[Unit]
Description=Blackbox exporter (internet and VPN tests)
After=network-online.target
[Service]
User=probes
AmbientCapabilities=CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_RAW
ExecStart=/usr/local/bin/blackbox_exporter --config.file=/etc/blackbox_exporter/blackbox.yml --web.listen-address=127.0.0.1:9115
Restart=always
[Install]
WantedBy=multi-user.target
UNIT

# keep the extra modules added by network/arp and hardware kits when this is run again
EXTRA=""
for f in snmp-arp.yml snmp-hardware.yml snmp-switch.yml snmp-switch-auth.yml; do if [ -f "/etc/snmp_exporter/$f" ]; then EXTRA="$EXTRA --config.file=/etc/snmp_exporter/$f"; fi; done
cat > /etc/systemd/system/snmp_exporter.service <<UNIT
[Unit]
Description=SNMP exporter (DrayTek routers)
After=network-online.target
[Service]
User=probes
ExecStart=/usr/local/bin/snmp_exporter --config.file=/etc/snmp_exporter/snmp.yml --config.file=/etc/snmp_exporter/snmp-auth.yml$EXTRA --web.listen-address=127.0.0.1:9116
Restart=always
[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable --now blackbox_exporter snmp_exporter
systemctl restart blackbox_exporter snmp_exporter
sleep 2
mkdir -p /etc/prometheus/targets-network
for f in ping-main.yml ping-riverside.yml http-main.yml snmp-routers.yml; do
  [ -f /etc/prometheus/targets-network/$f ] || install -m 644 "$HERE/$f" /etc/prometheus/targets-network/$f
done
echo
echo "Test ping:  curl -s 'http://127.0.0.1:9115/probe?module=icmp&target=1.1.1.1' | grep ^probe_success"
echo "Test SNMP:  curl -s 'http://127.0.0.1:9116/snmp?auth=draytek&module=if_mib&target=192.168.60.99' | grep -m3 ifOperStatus"
echo "Uptime:     curl -s 'http://127.0.0.1:9116/snmp?auth=draytek&module=system&target=192.168.60.99' | grep ^sysUpTime"
systemctl --no-pager --lines=0 status blackbox_exporter snmp_exporter | grep -E "●|Active"
