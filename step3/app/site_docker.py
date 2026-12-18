"""The Docker site box (hub 2.77.0): option "docker" on Add a customer.

For a site with a NAS (Synology, QNAP, UGREEN, TrueNAS) or any Linux server that already runs Docker, and no Proxmox or
Windows server to put the site box on. One paste as root (site_install.paste_line, which picks this script for
where=docker) writes a folder with a docker-compose.yml and starts:

  titt-wg          the VPN to the hub (WireGuard). The kernel's WireGuard when the host has it, otherwise wireguard-go
                   (Synology's kernel has none). Also the job channel relay: port 8444 -> the hub's 8443.
  titt-prometheus  Prometheus, sending to the hub (prometheus.yml is JSON, which is YAML too)
  titt-probes      blackbox_exporter: internet, web and router checks
  titt-snmp        snmp_exporter: router/switch details once a community is set (Extras)
  titt-node        node_exporter: the NAS or server's own health (disks, memory, temperatures)
  titt-helper      the same site helper as everywhere else (titt_site.py loop, JSON mode, docker mode)

Every container uses the host's network, so the VPN's route to the hub is everyone's, and nothing listens beyond
127.0.0.1 except the relay. The images are the Prometheus project's own, pinned below; titt-wg and titt-helper are built
on the box from Alpine and Python images (the helper gets promtool from the Prometheus image).

The helper can't use systemctl here: it restarts snmp_exporter or Prometheus by dropping a file in data/ctl, which the
small run.sh that starts them watches (docker mode in titt_site.py). Prometheus reloads through its lifecycle API.

What it can't do that the Linux box can: the hub reaching the site's PCs over WinRM through the box (a NAS shouldn't
NAT for the VPN), so the customer's fixes go through the agents' job channel (mode "agent", set by itself, as for the
Windows site box).
"""
import base64
import json
import time

import onboard as O

# The Prometheus project's images. Bump together; the helper's promtool comes from PROM_IMAGE.
PROM_IMAGE = "prom/prometheus:v3.1.0"
BLACKBOX_IMAGE = "prom/blackbox-exporter:v0.25.0"
SNMP_IMAGE = "prom/snmp-exporter:v0.28.0"
NODE_IMAGE = "prom/node-exporter:v1.8.2"
ALPINE_IMAGE = "alpine:3.23"          # wireguard-go is in community from 3.22
PYTHON_IMAGE = "python:3.12-alpine"
T = "/titt"                    # where the data folder is inside every container


def prom_config(cust, hub):
    """The site's prometheus.yml (JSON), with the same jobs as the Windows site box."""
    P = T + "/prometheus"
    relabel = [{"source_labels": ["__address__"], "regex": "([^:]+):\\d+", "target_label": "instance", "replacement": "$1"},
               {"source_labels": ["name"], "regex": "(.+)", "target_label": "instance", "replacement": "$1"}]

    def sd(kind):
        return [{"url": f"http://{hub}:8080/sd/{cust}/{kind}", "refresh_interval": "5m",
                 "authorization": {"type": "Bearer", "credentials_file": f"{P}/hub_list_token"}}]

    def to(addr):
        return [{"source_labels": ["__address__"], "target_label": "__param_target"},
                {"source_labels": ["__param_target"], "target_label": "instance"},
                {"source_labels": ["name"], "regex": "(.+)", "target_label": "instance"},
                {"target_label": "__address__", "replacement": addr}]

    def probe(job, module, glob):
        return {"job_name": job, "scrape_interval": "30s", "metrics_path": "/probe", "params": {"module": [module]},
                "file_sd_configs": [{"files": [f"{P}/targets-network/{glob}"]}], "relabel_configs": to("127.0.0.1:9115")}

    return {
        "global": {"scrape_interval": "30s", "evaluation_interval": "30s", "external_labels": {"customer": cust}},
        "remote_write": [{"url": f"http://{hub}:9090/api/v1/write",
                          "basic_auth": {"username": cust, "password_file": f"{P}/hub_password"},
                          "queue_config": {"max_samples_per_send": 2000}}],
        "scrape_configs": [
            {"job_name": "prometheus", "static_configs": [{"targets": ["127.0.0.1:9090"]}]},
            {"job_name": "windows", "file_sd_configs": [{"files": [f"{P}/targets/*.yml"]}], "http_sd_configs": sd("windows"),
             "relabel_configs": relabel},
            {"job_name": "linux", "file_sd_configs": [{"files": [f"{P}/targets-linux/*.yml"]}], "http_sd_configs": sd("linux"),
             "relabel_configs": relabel},
            probe("network_ping", "icmp", "ping-*.yml"),
            probe("network_http", "http_2xx", "http-*.yml"),
            {"job_name": "snmp", "scrape_interval": "60s", "scrape_timeout": "30s", "metrics_path": "/snmp",
             "params": {"auth": ["draytek"], "module": ["if_mib", "system"]},
             "file_sd_configs": [{"files": [f"{P}/targets-network/snmp-*.yml"]}], "relabel_configs": to("127.0.0.1:9116"),
             "metric_relabel_configs": [{"source_labels": ["ifDescr"], "regex": "(?i)(wan|lte|5g|nr).*",
                                         "target_label": "wan", "replacement": "yes"}]},
        ],
    }


COMPOSE = """# TITT site box for __LABEL__ (made by the hub's site installer). Every container uses the host's network.
# Start/stop: docker compose up -d / docker compose down (in this folder). The hub's site helper keeps data/ in shape.
x-common: &common
  network_mode: host
  restart: unless-stopped
  logging: {driver: json-file, options: {max-size: "5m", max-file: "2"}}
services:
__WG__  prometheus:
    <<: *common
    container_name: titt-prometheus
    image: __PROM__
    user: "0:0"
    entrypoint: ["/bin/sh", "/titt/run.sh", "prometheus", "/bin/prometheus", "/titt/prometheus/args"]
    volumes: ["./data:/titt"]
  probes:
    <<: *common
    container_name: titt-probes
    image: __BLACKBOX__
    user: "0:0"
    cap_add: [NET_RAW]
    command: ["--config.file=/titt/blackbox/blackbox.yml", "--web.listen-address=127.0.0.1:9115"]
    volumes: ["./data:/titt:ro"]
  snmp:
    <<: *common
    container_name: titt-snmp
    image: __SNMP__
    user: "0:0"
    entrypoint: ["/bin/sh", "/titt/run.sh", "snmp", "/bin/snmp_exporter", "/titt/snmp/args"]
    volumes: ["./data:/titt"]
  node:
    <<: *common
    container_name: titt-node
    image: __NODE__
    pid: host
    command: ["--path.rootfs=/host", "--web.listen-address=127.0.0.1:9100"]
    volumes: ["/:/host:ro"]
  helper:
    <<: *common
    container_name: titt-helper
    build: ./helper-image
    image: titt-site-helper:local
    environment:
      TITT_SITE_JSON: "1"
      TITT_SITE_DOCKER: "1"
      TITT_SITE_CTL: /titt/ctl
      TITT_SITE_ETC: /titt/helper/etc
      TITT_SITE_VAR: /titt/helper/var
      TITT_SITE_OPT: /titt/helper
      PROM_DIR: /titt/prometheus
      SNMP_DIR: /titt/snmp
      SNMP_UNIT: /titt/snmp/args
      SNMP_SERVICE: snmp
      PROM_SERVICE: prometheus
      PROMTOOL: /usr/local/bin/promtool
      PYTHONUNBUFFERED: "1"
    volumes: ["./data:/titt"]
"""

COMPOSE_WG = """  wg:
    <<: *common
    container_name: titt-wg
    build: ./wg-image
    image: titt-site-wg:local
    cap_add: [NET_ADMIN]
    devices: ["/dev/net/tun:/dev/net/tun"]
    volumes: ["./data/wg:/titt/wg:ro"]
"""

# Starts a program with the arguments in a file, and starts it again when the file changes or the helper asks
# (data/ctl/<name>.restart): what systemctl restart does on the Linux site box.
RUN_SH = r"""#!/bin/sh
# run.sh NAME PROGRAM ARGS-FILE (made by the hub's site installer)
name=$1; prog=$2; args=$3; ctl=/titt/ctl
mkdir -p "$ctl"
pid=""
trap '[ -n "$pid" ] && kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; exit 0' TERM INT
while :; do
  rm -f "$ctl/$name.restart"
  sum=$(cksum < "$args")
  # shellcheck disable=SC2046
  "$prog" $(cat "$args") &
  pid=$!
  while kill -0 "$pid" 2>/dev/null; do
    sleep 2
    if [ -e "$ctl/$name.restart" ] || [ "$(cksum < "$args")" != "$sum" ]; then
      echo "run.sh: restarting $name"
      kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
      break
    fi
  done
  wait "$pid" 2>/dev/null
  pid=""
  sleep 2
done
"""

WG_DOCKERFILE = """FROM __ALPINE__
RUN apk add --no-cache wireguard-tools wireguard-go iproute2 iputils socat bash
COPY wg-start.sh /wg-start.sh
CMD ["/bin/sh", "/wg-start.sh"]
"""

# wg-quick uses the kernel's WireGuard when there is one and falls back to wireguard-go when there isn't.
WG_START = r"""#!/bin/sh
conf=/titt/wg/titt.conf
wg-quick down "$conf" >/dev/null 2>&1 || true
wg-quick up "$conf" || exit 1
trap 'kill $relay 2>/dev/null; wg-quick down "$conf"; exit 0' TERM INT
# the job channel relay, so this site's PCs can fetch their jobs from the hub (https://<this box>:8444)
socat TCP-LISTEN:8444,fork,reuseaddr TCP:10.99.0.1:8443 &
relay=$!
while sleep 30; do
  ip link show titt >/dev/null 2>&1 || exit 1
  kill -0 "$relay" 2>/dev/null || { socat TCP-LISTEN:8444,fork,reuseaddr TCP:10.99.0.1:8443 & relay=$!; }
done
"""

HELPER_DOCKERFILE = """FROM __PROM__ AS prom
FROM __PYTHON__
COPY --from=prom /bin/promtool /usr/local/bin/promtool
CMD ["python", "-u", "/titt/helper/titt_site.py", "loop"]
"""


def _b64(s):
    return base64.b64encode(s.encode()).decode()


def files(cust, v, label):
    """What the script writes, by path under the site box's folder."""
    mode = v.get("MODE", "vpn")
    compose = (COMPOSE.replace("__LABEL__", label).replace("__WG__", COMPOSE_WG if mode == "vpn" else "")
               .replace("__PROM__", PROM_IMAGE).replace("__BLACKBOX__", BLACKBOX_IMAGE).replace("__SNMP__", SNMP_IMAGE)
               .replace("__NODE__", NODE_IMAGE))
    out = {
        "docker-compose.yml": compose,
        "data/run.sh": RUN_SH,
        "helper-image/Dockerfile": HELPER_DOCKERFILE.replace("__PROM__", PROM_IMAGE).replace("__PYTHON__", PYTHON_IMAGE),
        "data/prometheus/args": " ".join([
            f"--config.file={T}/prometheus/prometheus.yml", f"--storage.tsdb.path={T}/prometheus/data",
            "--storage.tsdb.retention.time=15d", "--storage.tsdb.retention.size=3GB",
            "--web.listen-address=127.0.0.1:9090", "--web.enable-lifecycle"]) + "\n",
        "data/prometheus/prometheus.yml": (f"# Written by the hub's site installer for {cust} ({time.strftime('%d %b %Y %H:%M')})."
                                           " The site helper keeps it.\n"
                                           + json.dumps(prom_config(cust, v.get("HUB", "")), indent=1) + "\n"),
        "data/prometheus/targets-linux/monitoring-box.yml": json.dumps(
            [{"targets": ["127.0.0.1:9100"], "labels": {"name": f"monitoring-{cust}", "role": "linux"}}]) + "\n",
    }
    if mode == "vpn":
        out["wg-image/Dockerfile"] = WG_DOCKERFILE.replace("__ALPINE__", ALPINE_IMAGE)
        out["wg-image/wg-start.sh"] = WG_START
    return out


def docker_script(cust, installer):
    """The bash the docker paste line runs (also what Download gives, as a .sh)."""
    import site_setup as S
    import site_windows as W
    v = W.installer_values(installer)
    st = O.status(cust)
    label = st.get("label") or v.get("LABEL") or cust
    keep = ("CUST", "LABEL", "MODE", "HUB", "PASS", "TOKEN", "VPN_IP", "WG_KEY", "HUB_PUB", "ENDPOINT", "EXPIRES")
    vals = {k: v.get(k, "") for k in keep}
    vals["LABEL"] = label
    vals["EXPIRES"] = vals["EXPIRES"] or str(int(time.time()) + O.INSTALLER_HOURS * 3600)
    vals["HUB_PEM"] = _b64(S.public_pem())
    vals["SNMP_IMAGE"] = SNMP_IMAGE
    head = "\n".join(f"{k}={O._sh(val)}" for k, val in vals.items())
    writes = []
    for path, text in files(cust, v, label).items():
        writes.append(f"put {O._sh(path)} {O._sh(_b64(text))}")
    return DOCKER_TEMPLATE.replace("__VALUES__", head).replace("__FILES__", "\n".join(writes))


DOCKER_TEMPLATE = r"""#!/bin/bash
# TITT site set-up for a NAS or Linux server with Docker (hub 2.77.0). Made by the hub; it holds this site's VPN key.
# Run as root (Synology/UGREEN: ssh in, then sudo -i). It writes a folder with a docker-compose.yml and starts the site
# box's containers: VPN to the hub, Prometheus, internet/router checks, SNMP, the box's own health, and the site helper.
# Safe to run again: it updates the folder and keeps the data.
set -euo pipefail
__VALUES__
say() { printf ' \342\234\223 %s\n' "$*"; }
note() { printf '   %s\n' "$*"; }
warn() { printf ' !! %s\n' "$*"; }
die() { printf ' !! %s\n' "$*"; exit 1; }
[ "$(id -u)" = 0 ] || die "Run this as root (on a Synology or UGREEN NAS: sudo -i first, then paste again)."
[ "$(date +%s)" -le "$EXPIRES" ] || die "This set-up line has expired (they work for 24 hours). Make a new one on the hub: Settings > Customers, next to $LABEL."
echo "TITT site set-up for $LABEL, on $(hostname) (Docker)"
export PATH="$PATH:/usr/local/bin:/var/packages/ContainerManager/target/usr/bin:/var/packages/Docker/target/usr/bin"
command -v docker >/dev/null 2>&1 || die "Docker isn't on this machine. Synology: install Container Manager from Package Center. Linux: install Docker Engine. Then paste again."
docker info >/dev/null 2>&1 || die "Docker is installed but not running (docker info failed)."
if docker compose version >/dev/null 2>&1; then DC="docker compose -p titt-site"
elif docker-compose version --short 2>/dev/null | grep -q '^v\?2'; then DC="docker-compose -p titt-site"
else die "Docker Compose 2 isn't here. Synology: Container Manager (DSM 7.2 or later) has it. Linux: install the docker-compose-plugin package."; fi
say "Docker $(docker version --format '{{.Server.Version}}' 2>/dev/null || echo '?') with $($DC version --short 2>/dev/null || echo compose)"

# Where the site box's folder goes: a Synology/UGREEN volume's docker share if there is one
if [ -n "${TITT_DIR:-}" ]; then D=$TITT_DIR
elif [ -d /volume1/docker ]; then D=/volume1/docker/titt-site
elif [ -d /volume1 ]; then D=/volume1/titt-site
else D=/opt/titt-site; fi
mkdir -p "$D"
chmod 700 "$D"
cd "$D"
say "Folder: $D"

# Ports the site box uses on this machine (127.0.0.1 only, except the job relay)
busy=""
mine=$(docker ps --format '{{.Names}}' 2>/dev/null | grep -c '^titt-' || true)
if [ "$mine" = 0 ]; then
  for p in 9090 9100 9115 9116 8444; do (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null && busy="$busy $p"; done
fi
[ -z "$busy" ] || die "Something on this machine already uses port(s)$busy. The site box needs 9090, 9100, 9115, 9116 and 8444."

# The site's network, for the hub
# (no ip command here, as on some NAS: the busybox one in the snmp_exporter image, on the host's network, does the same)
if command -v ip >/dev/null 2>&1; then ipc() { ip "$@"; }
else ipc() { docker run --rm --network host --entrypoint ip "$SNMP_IMAGE" "$@"; }; fi
if ipc -4 route >/dev/null 2>&1; then
  MYIP=$(ipc -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -1 || true)
  GW=$(ipc route | awk '/^default/{print $3; exit}' || true)
  FOUND=$(ipc -o -4 route show proto kernel scope link 2>/dev/null | awk '$3!~/^(titt|docker|br-|veth|virbr|lxc|tun|wg|zt|tailscale)/ {print $1}' | grep -v '^10\.99\.' | sort -u | tr '\n' ' ' || true)
else
  MYIP=""; GW=""; FOUND=""
fi
say "Site network found: ${FOUND:-none} (router ${GW:-none}, this machine ${MYIP:-?})"

js_list() { printf '['; s=""; for x in $1; do printf '%s"%s"' "$s" "$x"; s=","; done; printf ']'; }
fetch() {   # fetch URL FILE [header]: curl, or wget on a NAS without curl
  if command -v curl >/dev/null 2>&1; then curl -fsS -m 120 ${3:+-H "$3"} -o "$2" "$1"
  else wget -q -T 120 ${3:+--header="$3"} -O "$2" "$1"; fi
}
hello() {   # tell the hub how far this got: the Add a customer page shows it, and it fills in the site's network
  body="{\"stage\":\"$1\",\"networks\":$(js_list "$FOUND"),\"site_ip\":\"$MYIP\",\"router\":\"$GW\",\"box\":\"$(hostname)\",\"kind\":\"docker\"}"
  if command -v curl >/dev/null 2>&1; then
    curl -s -m 15 -o /dev/null -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' --data "$body" "http://$HUB:8080/site/v1/$CUST/hello" || true
  else
    wget -q -T 15 -O /dev/null --header="Authorization: Bearer $TOKEN" --header='Content-Type: application/json' --post-data="$body" "http://$HUB:8080/site/v1/$CUST/hello" || true
  fi
}

# ---------------------------------------------------------------- 1. the files
put() { mkdir -p "$(dirname "$1")"; printf '%s' "$2" | base64 -d > "$1.titt-new"; mv -f "$1.titt-new" "$1"; }
keep_prom=""
[ -f data/prometheus/prometheus.yml ] && grep -q "\"customer\": \"$CUST\"" data/prometheus/prometheus.yml && keep_prom=1 && cp data/prometheus/prometheus.yml data/.prometheus.yml.keep
__FILES__
[ -n "$keep_prom" ] && mv -f data/.prometheus.yml.keep data/prometheus/prometheus.yml
mkdir -p data/ctl data/wg data/prometheus/data data/prometheus/targets data/prometheus/targets-network data/blackbox data/snmp data/helper/etc data/helper/var
umask 077
printf '%s' "$PASS" > data/prometheus/hub_password
printf '%s' "$TOKEN" > data/prometheus/hub_list_token
umask 022
net=data/prometheus/targets-network
if [ -n "$GW" ]; then
  printf '[{"targets":["1.1.1.1","8.8.8.8"],"labels":{"kind":"internet","site":"%s"}},{"targets":["%s"],"labels":{"kind":"router","site":"%s","name":"%s-router"}}]\n' "$CUST" "$GW" "$CUST" "$CUST" > $net/ping-main.yml
  printf '[{"targets":["https://www.gstatic.com/generate_204"],"labels":{"kind":"internet","site":"%s"}}]\n' "$CUST" > $net/http-main.yml
fi
[ -f $net/snmp-routers.yml ] || echo '[]' > $net/snmp-routers.yml
say "Settings written"

# ---------------------------------------------------------------- 2. the VPN to the hub
if [ "$MODE" = vpn ]; then
  umask 077
  cat > data/wg/titt.conf <<WG
[Interface]
PrivateKey = $WG_KEY
Address = $VPN_IP/32

[Peer]
PublicKey = $HUB_PUB
Endpoint = $ENDPOINT
AllowedIPs = 10.99.0.1/32
PersistentKeepalive = 25
WG
  umask 022
  [ -e /dev/net/tun ] || { mkdir -p /dev/net; mknod /dev/net/tun c 10 200 2>/dev/null || true; chmod 600 /dev/net/tun 2>/dev/null || true; }
  [ -e /dev/net/tun ] || die "This machine has no /dev/net/tun, which the VPN needs."
  modprobe wireguard 2>/dev/null || modprobe tun 2>/dev/null || true
  note "Starting the VPN (building a small image the first time)"
  $DC up -d --build wg >/dev/null 2>&1 || { $DC up -d --build wg; die "The VPN container didn't start"; }
  ok=0; for _ in $(seq 1 20); do ping -c1 -W2 10.99.0.1 >/dev/null 2>&1 && { ok=1; break; }; sleep 2; done
  [ $ok = 1 ] || { docker logs --tail 20 titt-wg 2>&1 | sed 's/^/   /'; die "The hub doesn't answer over the VPN ($VPN_IP). On YOUR router, forward UDP ${ENDPOINT##*:} to the hub, then paste the same line again."; }
  if docker logs titt-wg 2>&1 | grep -q 'userspace'; then say "VPN to the hub is up ($VPN_IP, wireguard-go: this kernel has no WireGuard), the hub answers"
  else say "VPN to the hub is up ($VPN_IP), the hub answers"; fi
  say "Job channel relay on port 8444"
fi
hello vpn

# ---------------------------------------------------------------- 3. the kit, the helper, and the rest
tmp=$(mktemp -d)
if fetch "http://$HUB:8080/site/v1/$CUST/kit.tar.gz" "$tmp/kit.tar.gz" "Authorization: Bearer $TOKEN" \
   && tar -xzf "$tmp/kit.tar.gz" -C "$tmp" network/blackbox.yml network/snmp-auth.yml 2>/dev/null; then
  cp -f "$tmp/network/blackbox.yml" data/blackbox/blackbox.yml
  [ -f data/snmp/snmp-auth.yml ] || cp "$tmp/network/snmp-auth.yml" data/snmp/snmp-auth.yml
else warn "Couldn't get the site kit from the hub; internet checks start once the helper has it"; fi
rm -rf "$tmp"
docker run --rm --entrypoint cat "$SNMP_IMAGE" /etc/snmp_exporter/snmp.yml > data/snmp/snmp.yml.titt-new 2>/dev/null \
  && mv -f data/snmp/snmp.yml.titt-new data/snmp/snmp.yml || { rm -f data/snmp/snmp.yml.titt-new; warn "Couldn't get snmp.yml from the snmp_exporter image"; }
if [ ! -f data/snmp/args ]; then
  echo "--config.file=/titt/snmp/snmp.yml --config.file=/titt/snmp/snmp-auth.yml --web.listen-address=127.0.0.1:9116" > data/snmp/args
fi
fetch "http://$HUB:8080/site/v1/$CUST/helper.py" data/helper/titt_site.py.titt-new "Authorization: Bearer $TOKEN" \
  && mv -f data/helper/titt_site.py.titt-new data/helper/titt_site.py || warn "Couldn't get the site helper from the hub"
printf '%s' "$HUB_PEM" | base64 -d > data/helper/etc/hub.pem
printf '{"customer": "%s", "hub": "auto", "token_file": "/titt/prometheus/hub_list_token"}\n' "$CUST" > data/helper/etc/config.json
chmod 600 data/helper/etc/config.json

note "Starting Prometheus and the checks (downloads the images the first time: a few minutes)"
$DC up -d --build --remove-orphans >/dev/null 2>&1 || { $DC up -d --build --remove-orphans; die "The containers didn't start (see above)"; }
code=""
for _ in $(seq 1 12); do
  if command -v curl >/dev/null 2>&1; then code=$(curl -s -m 10 -o /dev/null -w '%{http_code}' -u "$CUST:$PASS" "http://$HUB:9090/api/v1/status/buildinfo" || true)
  else wget -q -T 10 -O /dev/null --user="$CUST" --password="$PASS" "http://$HUB:9090/api/v1/status/buildinfo" && code=200; fi
  [ "$code" = 200 ] || [ "$code" = 401 ] && break; sleep 5
done
running=$(docker ps --filter name=titt-prometheus --format '{{.Status}}' | head -1)
case "$code" in
  200) say "Prometheus running (${running:-?}), sending to the hub";;
  401) warn "The hub refused this site's login (was the customer removed and added again? Make a new line on the hub)";;
  *) warn "Can't reach the hub at http://$HUB:9090 (got '$code'). Data is kept and sent once it can.";;
esac
hello prometheus
for c in titt-probes titt-snmp titt-node titt-helper; do
  s=$(docker ps --filter "name=^$c\$" --format '{{.Status}}' | head -1)
  [ -n "$s" ] && note "$c: $s" || warn "$c isn't running: docker logs $c"
done
hello "done"
echo ""
echo " All done. Go back to the hub: $LABEL is on Settings > Customers, with what is left."
note "On this machine: cd $D && $DC ps   (logs: docker logs titt-helper). The hub's site helper keeps it set up."
"""
