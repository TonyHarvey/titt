#!/usr/bin/env bash
# Central hub installer: Prometheus + Alertmanager + WireGuard on Debian LXC.
# Check https://prometheus.io/download/ for newer versions before running.
set -euo pipefail
PROM_VER="3.5.0"          # LTS
AM_VER="0.28.1"
HERE="$(cd "$(dirname "$0")" && pwd)"

apt-get update
apt-get install -y wireguard-tools curl apache2-utils qrencode

id prometheus &>/dev/null || useradd --system --no-create-home --shell /usr/sbin/nologin prometheus
mkdir -p /etc/prometheus/rules /var/lib/prometheus /etc/alertmanager /var/lib/alertmanager /opt/monitoring

cd /tmp
curl -fsSLO "https://github.com/prometheus/prometheus/releases/download/v${PROM_VER}/prometheus-${PROM_VER}.linux-amd64.tar.gz"
tar xzf "prometheus-${PROM_VER}.linux-amd64.tar.gz"
install -m 755 prometheus-${PROM_VER}.linux-amd64/{prometheus,promtool} /usr/local/bin/
curl -fsSLO "https://github.com/prometheus/alertmanager/releases/download/v${AM_VER}/alertmanager-${AM_VER}.linux-amd64.tar.gz"
tar xzf "alertmanager-${AM_VER}.linux-amd64.tar.gz"
install -m 755 alertmanager-${AM_VER}.linux-amd64/{alertmanager,amtool} /usr/local/bin/

cp -n "$HERE/prometheus.yml"   /etc/prometheus/prometheus.yml
cp -n "$HERE/hub_rules.yml"    /etc/prometheus/rules/hub_rules.yml
cp -n "$HERE/web-config.yml"   /etc/prometheus/web-config.yml
cp -n "$HERE/alertmanager.yml" /etc/alertmanager/alertmanager.yml
install -m 750 "$HERE/add-customer.sh" /opt/monitoring/add-customer.sh

# WireGuard server
if [ ! -f /etc/wireguard/wg0.conf ]; then
  umask 077
  wg genkey | tee /etc/wireguard/hub.key | wg pubkey > /etc/wireguard/hub.pub
  cat > /etc/wireguard/wg0.conf <<WG
[Interface]
Address = 10.99.0.1/24
ListenPort = 51820
PrivateKey = $(cat /etc/wireguard/hub.key)
# Customers are appended below by add-customer.sh
WG
fi
systemctl enable --now wg-quick@wg0

cat > /etc/systemd/system/prometheus.service <<'UNIT'
[Unit]
Description=Prometheus (central hub)
After=network-online.target wg-quick@wg0.service
[Service]
User=prometheus
ExecStart=/usr/local/bin/prometheus \
  --config.file=/etc/prometheus/prometheus.yml \
  --web.config.file=/etc/prometheus/web-config.yml \
  --storage.tsdb.path=/var/lib/prometheus \
  --storage.tsdb.retention.time=90d \
  --web.enable-remote-write-receiver \
  --web.external-url=http://localhost:9090
Restart=always
[Install]
WantedBy=multi-user.target
UNIT

cat > /etc/systemd/system/alertmanager.service <<'UNIT'
[Unit]
Description=Alertmanager (central hub)
After=network-online.target
[Service]
User=prometheus
ExecStart=/usr/local/bin/alertmanager \
  --config.file=/etc/alertmanager/alertmanager.yml \
  --storage.path=/var/lib/alertmanager \
  --web.listen-address=127.0.0.1:9093
Restart=always
[Install]
WantedBy=multi-user.target
UNIT

# Admin login for the hub web UI (generated once)
if grep -q REPLACE-WITH-HASH /etc/prometheus/web-config.yml; then
  ADMIN_PASS=$(head -c 18 /dev/urandom | base64 | tr -d '/+=')
  ADMIN_HASH=$(htpasswd -nbBC 12 admin "$ADMIN_PASS" | cut -d: -f2)
  sed -i "s|admin: .*|admin: \"$ADMIN_HASH\"|" /etc/prometheus/web-config.yml
  echo "Hub web login: admin / $ADMIN_PASS   (shown once - save it now)"
fi

chown -R prometheus:prometheus /etc/prometheus /var/lib/prometheus /etc/alertmanager /var/lib/alertmanager
promtool check config /etc/prometheus/prometheus.yml
systemctl daemon-reload
systemctl enable --now prometheus alertmanager
echo
echo "Hub is up. WireGuard public key (customers need this): $(cat /etc/wireguard/hub.pub)"
echo "Next: forward UDP 51820 to this container, set email in /etc/alertmanager/alertmanager.yml,"
echo "      then add customers with: HUB_ENDPOINT=<your-public-ip>:51820 /opt/monitoring/add-customer.sh <name> <number>"
