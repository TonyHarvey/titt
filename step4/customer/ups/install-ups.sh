#!/bin/sh
# Run on the Proxmox box the UPS's USB cable is plugged into (BWL: 192.168.60.20), as root:  sh install-ups.sh
# Sets up NUT for the APC Smart-UPS (USB), UPS readings for the hub (node_exporter textfile), and the
# Hyper-V power-cut shutdown (switched OFF until you enable it). Safe to run again.
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
MIN="${UPS_MINUTES:-10}"
apt-get update -qq && apt-get install -y -qq nut python3-venv >/dev/null
lsusb 2>/dev/null | grep -qi 'american power\|051d' || echo "!! No APC UPS on USB found (lsusb). Plug the USB cable in, then run this again."

# --- NUT: driver + local-only server + monitor ---
PW=$(grep -s '^ *password' /etc/nut/upsd.users | head -1 | awk -F= '{print $2}' | tr -d ' ')
[ -n "$PW" ] || PW=$(head -c 18 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 20)
cat > /etc/nut/nut.conf <<X
MODE=netserver
X
cat > /etc/nut/ups.conf <<X
[apc]
  driver = usbhid-ups
  port = auto
  desc = "APC Smart-UPS"
X
cat > /etc/nut/upsd.conf <<X
LISTEN 127.0.0.1 3493
X
cat > /etc/nut/upsd.users <<X
[upsmon]
  password = $PW
  upsmon primary
X
cat > /etc/nut/upsmon.conf <<X
MONITOR apc@localhost 1 upsmon $PW primary
MINSUPPLIES 1
SHUTDOWNCMD "/sbin/shutdown -h +0"
NOTIFYCMD /usr/sbin/upssched
POLLFREQ 5
POLLFREQALERT 5
FINALDELAY 5
NOTIFYFLAG ONLINE SYSLOG+EXEC
NOTIFYFLAG ONBATT SYSLOG+EXEC
NOTIFYFLAG LOWBATT SYSLOG+EXEC
X
cat > /etc/nut/upssched.conf <<X
CMDSCRIPT /etc/nut/upssched-cmd
PIPEFN /run/nut/upssched.pipe
LOCKFN /run/nut/upssched.lock
AT ONBATT * START-TIMER hyperv-shutdown $((MIN * 60))
AT ONLINE * CANCEL-TIMER hyperv-shutdown
AT LOWBATT * EXECUTE hyperv-shutdown
X
cat > /etc/nut/upssched-cmd <<'X'
#!/bin/sh
case "$1" in
  hyperv-shutdown) /opt/ups-guard/venv/bin/python /opt/ups-guard/shutdown_hyperv.py ;;
esac
X
chmod 755 /etc/nut/upssched-cmd
chown root:nut /etc/nut/*.conf /etc/nut/upsd.users && chmod 640 /etc/nut/*.conf /etc/nut/upsd.users

# --- Hyper-V shutdown helper (off until enabled) ---
mkdir -p /opt/ups-guard /etc/ups-guard /var/lib/ups-guard
cp "$HERE/shutdown_hyperv.py" /opt/ups-guard/
[ -d /opt/ups-guard/venv ] || python3 -m venv /opt/ups-guard/venv
/opt/ups-guard/venv/bin/pip install -q pywinrm
[ -f /etc/ups-guard/hyperv.json ] || printf '{"enabled": false, "hosts": ["BWLHV003-IP", "BWLHV004-IP"], "user": "BWL\\\\SvcAccount", "password_file": "/etc/ups-guard/password"}\n' > /etc/ups-guard/hyperv.json
touch /etc/ups-guard/password
chown -R nut:nut /etc/ups-guard /var/lib/ups-guard && chmod 600 /etc/ups-guard/hyperv.json /etc/ups-guard/password

# --- readings for the hub ---
install -m 755 "$HERE/ups-metrics.sh" /usr/local/bin/ups-metrics.sh
mkdir -p /var/lib/prometheus/node-exporter
cat > /etc/systemd/system/ups-metrics.service <<X
[Unit]
Description=UPS readings for node_exporter
[Service]
Type=oneshot
ExecStart=/usr/local/bin/ups-metrics.sh apc@localhost
X
cat > /etc/systemd/system/ups-metrics.timer <<X
[Unit]
Description=UPS readings every 30 seconds
[Timer]
OnBootSec=30s
OnUnitActiveSec=30s
AccuracySec=5s
[Install]
WantedBy=timers.target
X
systemctl daemon-reload
systemctl restart nut-driver.target 2>/dev/null || upsdrvctl start 2>/dev/null || true
systemctl restart nut-server nut-monitor 2>/dev/null || systemctl restart nut-server nut-client
systemctl enable --now ups-metrics.timer >/dev/null
sleep 3
upsc apc@localhost ups.status 2>/dev/null && echo ">> UPS found: $(upsc apc@localhost device.model 2>/dev/null)" || echo "!! NUT can't read the UPS yet (journalctl -u nut-driver@apc -n 20)"
echo ">> Next: put the Hyper-V host IPs in /etc/ups-guard/hyperv.json, the SvcAccount password in /etc/ups-guard/password,"
echo "   test with: runuser -u nut -- /opt/ups-guard/venv/bin/python /opt/ups-guard/shutdown_hyperv.py --test"
echo "   then set \"enabled\": true. Hosts shut down after $MIN min on battery or when the battery is low."
