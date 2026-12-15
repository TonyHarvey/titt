#!/bin/sh
# Run as root on the site's Prometheus container:  sh ups/install-ups-remote.sh
# Reads a UPS that is plugged into ANOTHER box which shares it over the network with NUT (e.g. a UGREEN or
# Synology NAS with "UPS server" / "network UPS" switched on and this container's IP allowed). Read-only: it never
# tells anything to shut down. Readings go to the hub's UPS card and the "ups" alerts (power cut, battery low...).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SITE="$HERE/../site"
[ "$(id -u)" = 0 ] || { echo "Run as root"; exit 1; }
printf "IP address of the box the UPS is plugged into (e.g. the NAS): "; read -r HOST
printf "Name to show [nas]: "; read -r NAME; NAME=${NAME:-nas}
case "$HOST$NAME" in *[!A-Za-z0-9._-]*|"") echo "Use letters, digits, - . _ only"; exit 1;; esac
had_ne=0; systemctl is-enabled --quiet prometheus-node-exporter 2>/dev/null && had_ne=1
apt-get update -qq && apt-get install -y -qq nut-client prometheus-node-exporter python3-yaml >/dev/null
# The package starts its own node_exporter on :9100. If this container didn't run one before, switch it back off.
[ "$had_ne" = 1 ] || systemctl disable --now prometheus-node-exporter >/dev/null 2>&1 || true
L=$(upsc -l "$HOST" 2>/dev/null | grep -v '^Init SSL' || true)
if [ -z "$L" ]; then
  echo "!! $HOST doesn't share a UPS. upsc said: $(upsc -l "$HOST" 2>&1 | tail -1)"
  echo "   On the NAS, switch on the network UPS server and allow this container's IP: $(hostname -I | cut -d' ' -f1)"; exit 1
fi
U=$(echo "$L" | head -1)
echo ">> Found UPS \"$U\" on $HOST: $(upsc "$U@$HOST" device.model 2>/dev/null || echo '?')"
install -m 755 "$HERE/ups-metrics.sh" /usr/local/bin/ups-metrics.sh
install -d -m 755 /var/lib/ups-metrics
cat > /etc/systemd/system/ups-metrics-remote.service <<X
[Unit]
Description=UPS readings from $HOST for the hub
[Service]
Type=oneshot
Environment=UPS_PROM=/var/lib/ups-metrics/ups.prom
ExecStart=/usr/local/bin/ups-metrics.sh $U@$HOST
X
cat > /etc/systemd/system/ups-metrics-remote.timer <<X
[Unit]
Description=UPS readings every 30 s
[Timer]
OnBootSec=30s
OnUnitActiveSec=30s
AccuracySec=5s
[Install]
WantedBy=timers.target
X
cat > /etc/systemd/system/ups-textfile-exporter.service <<X
[Unit]
Description=Serves the UPS readings to Prometheus (127.0.0.1:9199 only)
After=network-online.target
[Service]
User=prometheus
ExecStart=/usr/bin/prometheus-node-exporter --web.listen-address=127.0.0.1:9199 --collector.disable-defaults --collector.textfile --collector.textfile.directory=/var/lib/ups-metrics
Restart=always
[Install]
WantedBy=multi-user.target
X
id -u prometheus >/dev/null 2>&1 || sed -i 's/^User=prometheus/DynamicUser=yes/' /etc/systemd/system/ups-textfile-exporter.service
systemctl daemon-reload
systemctl enable --now ups-metrics-remote.timer ups-textfile-exporter >/dev/null
systemctl start ups-metrics-remote.service
cat > /tmp/ups-job.yml <<X
  - job_name: "ups"
    scrape_interval: 30s
    static_configs:
      - targets: ["127.0.0.1:9199"]
        labels:
          instance: "$NAME"
X
python3 "$SITE/promcfg.py" add-jobs /tmp/ups-job.yml; rm -f /tmp/ups-job.yml
sleep 2
curl -s 127.0.0.1:9199/metrics | grep -q '^monitoring_ups_up 1' && echo ">> Done. The UPS card appears on the hub's Overview within a minute." \
  || echo "!! No UPS readings yet: /usr/local/bin/ups-metrics.sh $U@$HOST ; cat /var/lib/ups-metrics/ups.prom"
