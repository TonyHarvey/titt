#!/bin/bash
# Container start: run the service manager, set the hub up on the very first start, bring an older install up to
# the image's version. (A newer install, from "Update now", is left alone.)
set -u
B=/opt/hub-bundle/step3
mkdir -p /var/log/hub /run
python3 /opt/hub-docker/hubctl.py serve >>/var/log/hub/hubctl.log 2>&1 &
SUP=$!
trap 'kill -TERM $SUP 2>/dev/null; wait $SUP; exit 0' TERM INT
for i in $(seq 1 50); do [ -S /run/hubctl.sock ] && break; sleep 0.2; done

if [ ! -f /etc/alert-assistant/config.env ]; then
  echo ">> First start: setting the hub up"
  if bash "$B/hub-install.sh" --setup-only; then echo ">> Hub is running"; else echo "!! First-start setup failed (see above)"; fi
else
  img=$(cat "$B/VERSION")
  cur=$(sed -n 's/^HUB_VERSION = "\(.*\)"/\1/p' /opt/alert-assistant/app/version.py 2>/dev/null)
  if [ ! -x /opt/alert-assistant/venv/bin/python ] || { [ "$img" != "$cur" ] && [ "$(printf '%s\n%s\n' "$img" "$cur" | sort -V | tail -1)" = "$img" ]; }; then
    echo ">> Bringing the hub from ${cur:-nothing} to $img"
    (cd "$B" && SKIP_APT=1 bash install.sh && sh upgrade.sh) || echo "!! Upgrade to $img failed (see above)"
  fi
  echo ">> Hub is running ($(sed -n 's/^HUB_VERSION = "\(.*\)"/\1/p' /opt/alert-assistant/app/version.py))"
fi
# hub 2.62.0: logs and dashboards were on, but a new container (image rebuild) has lost Grafana and Loki: put them back
L=/var/lib/alert-assistant/logs-setup
if grep -q '"state": *"on"' "$L/status.json" 2>/dev/null && [ ! -x /usr/bin/loki ]; then
  echo ">> Putting Grafana and Loki back (logs and dashboards are on)"
  printf '{"op": "refresh", "user": "container start", "was": "on"}\n' > "$L/request.json"
fi
wait $SUP
