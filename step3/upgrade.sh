#!/bin/sh
# Upgrade an existing hub to this bundle: app files + alert rules, then restart. Safe to re-run.
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
echo ">> Upgrading hub to $(cat "$HERE/VERSION")"
cp "$HERE"/app/*.py /opt/alert-assistant/app/
cp "$HERE"/app/*.ps1 /opt/alert-assistant/app/ 2>/dev/null || true      # hub 2.58.0: TITT-Agent.ps1 (job channel)
cp "$HERE"/app/site-kit.tar.gz /opt/alert-assistant/app/ 2>/dev/null || true  # hub 2.71.0: site kit for the site installer
# hub 2.41.2: bundled fonts for the TITT look (served by the hub itself, no internet needed)
mkdir -p /opt/alert-assistant/app/fonts && cp "$HERE"/app/fonts/* /opt/alert-assistant/app/fonts/
# hub 2.33.0: QR code for two-factor sign-in (optional: without it the key is shown as text)
/opt/alert-assistant/venv/bin/pip install -q qrcode cryptography >/dev/null 2>&1 || true
cp "$HERE/hub-config/hub_rules.yml" "$HERE/hub-config/customer_rules.yml" "$HERE/hub-config/security_hygiene_rules.yml" /etc/prometheus/rules/
promtool check rules /etc/prometheus/rules/*.yml >/dev/null
cp "$HERE"/systemd/* /etc/systemd/system/ && systemctl daemon-reload
# hub 2.46.0: the SSH client, for checking Proxmox containers for updates (nothing is installed in the containers)
command -v ssh >/dev/null 2>&1 || { apt-get install -y -qq openssh-client >/dev/null 2>&1 || { apt-get update -qq >/dev/null 2>&1 && apt-get install -y -qq openssh-client >/dev/null 2>&1; } || echo "!! couldn't install openssh-client; container update checks need it"; }
# hub 2.16.0: add a site on the hub's own network (no WireGuard)
install -m 750 "$HERE/tools/add-lan-customer.sh" /opt/alert-assistant/add-lan-customer.sh
# hub 2.14.0: backups, one-click upgrade, HTTPS
install -d -o alert-assistant -g alert-assistant /var/lib/alert-assistant/triggers /var/lib/alert-assistant/upgrade
# hub 2.27.0: Settings > Customers > Add a customer
install -d -m 700 -o alert-assistant -g alert-assistant /var/lib/alert-assistant/onboard
systemctl enable onboard.path >/dev/null 2>&1 || true
systemctl restart onboard.path >/dev/null 2>&1 || true  # hub 2.44.0 watches phone-request.json too
systemctl enable --now hub-backup.timer hub-backup.path hub-upgrade.path selfcheck.timer >/dev/null 2>&1 || true
# hub 2.62.0: optional logs and dashboards (Grafana + Loki), switched on from Settings > Hub upkeep
install -d -o alert-assistant -g alert-assistant /var/lib/alert-assistant/logs-setup
systemctl enable --now hub-logs.path >/dev/null 2>&1 || true
if grep -q '"state": *"on"' /var/lib/alert-assistant/logs-setup/status.json 2>/dev/null; then
  # new dashboards and settings from this bundle (hub-logs.service does it, so the upgrade doesn't wait)
  printf '{"op": "refresh", "user": "hub upgrade", "was": "on"}\n' > /var/lib/alert-assistant/logs-setup/request.json.new \
    && chown alert-assistant:alert-assistant /var/lib/alert-assistant/logs-setup/request.json.new \
    && mv /var/lib/alert-assistant/logs-setup/request.json.new /var/lib/alert-assistant/logs-setup/request.json
fi
[ -f /var/lib/alert-assistant/backup-status.json ] || systemctl start --no-block hub-backup.service || true
if [ ! -f /etc/alert-assistant/tls/hub.crt ]; then
  install -d -m 750 -o root -g alert-assistant /etc/alert-assistant/tls
  SAN="DNS:$(hostname),DNS:localhost,IP:127.0.0.1"
  # the address in HUB_URL too (in Docker the container's own address isn't the one people use)
  URLIP=$(sed -n 's|^HUB_URL=https\{0,1\}://\([0-9.]*\)[:/].*|\1|p' /etc/alert-assistant/config.env 2>/dev/null | head -1)
  for ip in $(hostname -I) $URLIP; do case "$ip" in *:*) ;; *) case ",$SAN," in *",IP:$ip,"*) ;; *) SAN="$SAN,IP:$ip";; esac;; esac; done
  openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=Monitoring hub" -addext "subjectAltName=$SAN" \
    -addext "basicConstraints=critical,CA:TRUE" -keyout /etc/alert-assistant/tls/hub.key -out /etc/alert-assistant/tls/hub.crt 2>/dev/null \
    && chgrp alert-assistant /etc/alert-assistant/tls/hub.key /etc/alert-assistant/tls/hub.crt \
    && chmod 640 /etc/alert-assistant/tls/hub.key && chmod 644 /etc/alert-assistant/tls/hub.crt \
    && echo ">> Made the hub's HTTPS certificate ($SAN): https://<hub>:8443"
fi
# hub 2.23.0: one service (monitoring-hub) instead of alert-assistant + investigate-web + six timers
OLD="alert-assistant investigate-web weekly-report.timer vuln-watch.timer patch-night.timer monthly-report.timer ad-cleanup.timer watchers.timer"
systemctl disable --now $OLD >/dev/null 2>&1 || true
# hub 2.57.0: their unit files are no longer shipped; remove the copies older bundles left behind
for u in alert-assistant.service investigate-web.service weekly-report vuln-watch patch-night monthly-report ad-cleanup watchers; do
  case "$u" in *.service) rm -f "/etc/systemd/system/$u" ;; *) rm -f "/etc/systemd/system/$u.service" "/etc/systemd/system/$u.timer" ;; esac
done
systemctl daemon-reload
systemctl enable monitoring-hub >/dev/null 2>&1
systemctl restart prometheus monitoring-hub
web_ok() { /opt/alert-assistant/venv/bin/python - <<'PY'
import sys, urllib.request, urllib.error
for url in ("http://127.0.0.1:8080/", "http://127.0.0.1:5001/metrics"):
    try:
        urllib.request.urlopen(url, timeout=5)
    except urllib.error.HTTPError as e:
        if e.code not in (301, 302, 303, 308, 401):
            sys.exit(1)
    except Exception:
        sys.exit(1)
# Logged in as well: 2.24.0 answered the login prompt but dropped every real page.
import base64, re
env = {}
for line in open("/etc/alert-assistant/config.env"):
    m = re.match(r"\s*([A-Z_]+)=(.*)", line)
    if m:
        env[m.group(1)] = m.group(2).strip().strip('"').strip("'")
user = env.get("WEB_USER") or env.get("PROM_USER", "")
pw = env.get("WEB_PASS") or env.get("PROM_PASS", "")
if pw:
    req = urllib.request.Request("http://127.0.0.1:8080/settings?tab=hub")
    req.add_header("Authorization", "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode())
    try:
        urllib.request.urlopen(req, timeout=20)
    except urllib.error.HTTPError:
        pass  # any real answer (even an error page) means the web code runs
    except Exception:
        sys.exit(1)
PY
}
n=0; until web_ok; do n=$((n+1)); [ $n -ge 10 ] && break; sleep 2; done
if web_ok; then
  echo ">> Done: hub $(grep '^HUB_VERSION' /opt/alert-assistant/app/version.py | cut -d'"' -f2) is running (one service: monitoring-hub)."
else
  echo "!! monitoring-hub didn't start; going back to the separate services:"; journalctl -u monitoring-hub -n 30 --no-pager
  systemctl disable --now monitoring-hub >/dev/null 2>&1 || true
  systemctl enable --now $OLD >/dev/null 2>&1 || true
  exit 1
fi
