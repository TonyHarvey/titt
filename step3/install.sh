#!/usr/bin/env bash
# Step 3 installer: run on the hub container as root, from the extracted step3 folder.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"

if [ "${SKIP_APT:-0}" != 1 ]; then   # the Docker image already has these
  apt-get update
  apt-get install -y python3-venv wireguard-tools apache2-utils openssh-client  # ssh: Proxmox container updates (2.46.0)
  # for the monthly PDF report
  apt-get install -y libpango-1.0-0 libpangoft2-1.0-0 fonts-dejavu-core || true
  apt-get install -y libharfbuzz-subset0 2>/dev/null || true
fi
id alert-assistant &>/dev/null || useradd --system --no-create-home --shell /usr/sbin/nologin alert-assistant

mkdir -p /opt/alert-assistant /etc/alert-assistant
rm -rf /opt/alert-assistant/app && cp -r "$HERE/app" /opt/alert-assistant/app
install -m 750 "$HERE/tools/add-lan-customer.sh" /opt/alert-assistant/add-lan-customer.sh
[ -d /opt/alert-assistant/venv ] || python3 -m venv /opt/alert-assistant/venv
/opt/alert-assistant/venv/bin/pip install --upgrade pip anthropic google-genai pydantic requests pywinrm cryptography weasyprint qrcode

if [ ! -f /etc/alert-assistant/config.env ]; then
  cp "$HERE/config.env.example" /etc/alert-assistant/config.env
  NEW_CONFIG=1
fi
chown root:alert-assistant /etc/alert-assistant/config.env
chmod 640 /etc/alert-assistant/config.env

# Hub Prometheus rules + Alertmanager config (old ones backed up)
cp /etc/prometheus/rules/hub_rules.yml /etc/prometheus/rules/hub_rules.yml.bak 2>/dev/null || true
cp "$HERE/hub-config/hub_rules.yml" "$HERE/hub-config/customer_rules.yml" "$HERE/hub-config/security_hygiene_rules.yml" /etc/prometheus/rules/
if ! grep -q alert-assistant /etc/prometheus/prometheus.yml; then
  cp /etc/prometheus/prometheus.yml /etc/prometheus/prometheus.yml.bak
  cat "$HERE/hub-config/prometheus-scrape-addition.yml" >> /etc/prometheus/prometheus.yml
fi
chown -R prometheus:prometheus /etc/prometheus
/usr/local/bin/promtool check config /etc/prometheus/prometheus.yml
systemctl reload prometheus 2>/dev/null || systemctl restart prometheus

cp /etc/alertmanager/alertmanager.yml /etc/alertmanager/alertmanager.yml.bak
echo ">> Review $HERE/hub-config/alertmanager.yml, copy your email settings into it, then:"
echo "   cp $HERE/hub-config/alertmanager.yml /etc/alertmanager/ && amtool check-config /etc/alertmanager/alertmanager.yml && systemctl restart alertmanager"

cp "$HERE"/systemd/* /etc/systemd/system/
systemctl daemon-reload
install -d -m 700 -o alert-assistant -g alert-assistant /var/lib/alert-assistant/onboard
systemctl enable selfcheck.timer hub-backup.timer hub-backup.path hub-upgrade.path onboard.path hub-logs.path
install -d -o alert-assistant -g alert-assistant /var/lib/alert-assistant/logs-setup   # hub 2.62.0
# hub 2.23.0: web page, alert emails and the regular jobs all run in one service
systemctl enable monitoring-hub

if [ "${NEW_CONFIG:-0}" = 1 ]; then
  echo ">> Fill in /etc/alert-assistant/config.env, then: systemctl start monitoring-hub selfcheck.timer"
else
  systemctl restart monitoring-hub
  systemctl start selfcheck.timer
fi
