#!/usr/bin/env bash
# Monitoring hub installer (hub 2.31.0). One script, three ways to run the hub, the same questions for all:
#
#   bash hub-install.sh              asks where to install
#   bash hub-install.sh --proxmox    on a Proxmox host: makes a Debian container and installs the hub in it
#   bash hub-install.sh --here       on an existing Debian 12/13 or Ubuntu 22.04+ machine or VM (Hyper-V, VMware...)
#   bash hub-install.sh --docker     makes a Docker Compose folder and starts it (Linux, or Windows via WSL)
#
# It asks: your business name, the hub admin password, where alerts go (and the Gmail account that sends them),
# an AI key (optional) and whether to restore a hub backup instead of starting fresh.
# All three install the same release bundle (hub-X.tar.gz), so "Update now" on Settings > Hub upkeep works everywhere.
#
# Where the bundle comes from: the step3 folder this script sits in (after tar xzf hub-X.tar.gz), or --bundle FILE,
# or the latest GitHub release (the repository is private: it asks for a read-only token).
set -euo pipefail
REPO="${HUB_REPO:-TonyHarvey/titt}"
PROM_VER="3.5.0"   # LTS
AM_VER="0.28.1"
SELF="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"
HERE="$(dirname "$SELF")"
say() { printf '\033[1m>> %s\033[0m\n' "$*"; }
warn() { printf '!! %s\n' "$*" >&2; }
die() { printf '!! %s\n' "$*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "Run as root (on Proxmox: log in as root; elsewhere: sudo bash $0)"

MODE="" BUNDLE="" ANSWERS="" FORCE=0
while [ $# -gt 0 ]; do
  case "$1" in
    --proxmox) MODE=proxmox ;;
    --here) MODE=here ;;
    --docker) MODE=docker ;;
    --setup-only) MODE=setup ;;          # used inside the Docker container on its first start
    --bundle) BUNDLE="$2"; shift ;;
    --answers) ANSWERS="$2"; shift ;;
    --force) FORCE=1 ;;
    -h|--help) sed -n 2,16p "$SELF"; exit 0 ;;
    *) die "Unknown option $1 (try --help)" ;;
  esac
  shift
done

# ============================================================ questions (asked once, on the machine you start on)
ask() {  # ask VAR "question" [default]
  local v
  read -r -p "   $2${3:+ [$3]}: " v </dev/tty || true
  printf -v "$1" '%s' "${v:-${3:-}}"
}
ask_secret() {
  local v
  read -r -s -p "   $2: " v </dev/tty || true; echo >/dev/tty
  printf -v "$1" '%s' "$v"
}
valid_text() { case "$1" in *"'"*|*'"'*|*\\*|*$'\n'*) return 1 ;; esac; return 0; }

questions() {
  echo
  say "A few questions (the same for every kind of install)"
  ask HUB_RESTORE "Restore from a hub backup? Path to hub-YYYYmmdd-HHMM.tar.gz, or Enter to start fresh" ""
  if [ -n "$HUB_RESTORE" ]; then
    [ -f "$HUB_RESTORE" ] || die "$HUB_RESTORE isn't there"
    tar tzf "$HUB_RESTORE" | grep -q '^etc/alert-assistant/config.env$' || die "That doesn't look like a hub backup (no etc/alert-assistant/config.env inside)"
    HUB_RESTORE="$(cd "$(dirname "$HUB_RESTORE")" && pwd)/$(basename "$HUB_RESTORE")"
    echo "   Settings, passwords, customers and VPN keys all come from the backup. Point the router's UDP 51820"
    echo "   forward at the new hub afterwards (or give it the old hub's IP address)."
  else
    ask HUB_NAME "Your business name (shown on reports)" "Your IT support"
    while :; do
      ask_secret HUB_ADMIN_PASS "Hub admin password (10+ characters; Enter = make one up)"
      if [ -z "$HUB_ADMIN_PASS" ]; then HUB_ADMIN_PASS=$(head -c 18 /dev/urandom | base64 | tr -d '/+='); HUB_SHOW_PASS=1; break; fi
      [ ${#HUB_ADMIN_PASS} -ge 10 ] || { echo "   Too short."; continue; }
      ask_secret p2 "Same again"
      [ "$HUB_ADMIN_PASS" = "$p2" ] && break || echo "   They don't match."
    done
    ask HUB_EMAIL "Email address for alerts" ""
    ask SMTP_USER "Gmail address that sends them" "$HUB_EMAIL"
    ask_secret SMTP_PASS "Its Gmail app password (myaccount.google.com/apppasswords; Enter = add later)"
    ask AI_KEY "AI key: Gemini (AIza...) or Claude (sk-ant-...); Enter = no AI for now" ""
    for v in HUB_NAME HUB_ADMIN_PASS HUB_EMAIL SMTP_USER SMTP_PASS AI_KEY; do
      valid_text "${!v}" || die "Please don't use quotes or backslashes in $v"
    done
  fi
  if [ -z "${GITHUB_TOKEN:-}" ]; then
    ask GITHUB_TOKEN "GitHub token for 'Update now' (read-only, $REPO; Enter = add later in Settings)" ""
  fi
}

write_answers() {  # write_answers FILE
  local f="$1"
  ( umask 077
    : > "$f"
    for v in HUB_NAME HUB_ADMIN_PASS HUB_SHOW_PASS HUB_EMAIL SMTP_USER SMTP_PASS AI_KEY GITHUB_TOKEN HUB_IP HUB_RESTORE_NAME; do
      printf "%s='%s'\n" "$v" "${!v:-}" >> "$f"
    done )
}

# ============================================================ the release bundle
find_bundle() {
  if [ -n "$BUNDLE" ]; then
    [ -f "$BUNDLE" ] || die "$BUNDLE isn't there"
  elif [ -f "$HERE/app/version.py" ] && [ -f "$HERE/install.sh" ]; then
    BUNDLE=dir
  else
    BUNDLE=$(ls -1 "$HERE"/hub-*.tar.gz 2>/dev/null | sort -V | tail -1 || true)
    if [ -z "$BUNDLE" ]; then
      say "Downloading the latest hub release from GitHub ($REPO)"
      [ -n "${GITHUB_TOKEN:-}" ] || ask_secret GITHUB_TOKEN "GitHub token (fine-grained, Contents: read-only on $REPO)"
      command -v curl >/dev/null || { apt-get update -qq && apt-get install -y -qq curl ca-certificates >/dev/null; }
      local api="https://api.github.com/repos/$REPO/releases/latest" json id name
      json=$(curl -fsSL -H "Authorization: Bearer $GITHUB_TOKEN" -H "Accept: application/vnd.github+json" "$api") \
        || die "GitHub said no (check the token can read $REPO)"
      read -r id name < <(printf '%s' "$json" | python3 -c 'import json,sys
for a in json.load(sys.stdin)["assets"]:
    if a["name"].startswith("hub-") and a["name"].endswith(".tar.gz"):
        print(a["id"], a["name"]); break')
      [ -n "${id:-}" ] || die "No hub-*.tar.gz in the latest release"
      BUNDLE="/root/$name"
      curl -fsSL -H "Authorization: Bearer $GITHUB_TOKEN" -H "Accept: application/octet-stream" \
        "https://api.github.com/repos/$REPO/releases/assets/$id" -o "$BUNDLE" || die "Download failed"
    fi
  fi
}

bundle_dir() {  # prints the step3 folder, unpacking the tarball if needed
  if [ "$BUNDLE" = dir ]; then echo "$HERE"; return; fi
  local d; d=$(mktemp -d /root/hub-bundle.XXXX)
  tar xzf "$BUNDLE" -C "$d" step3 || die "Couldn't unpack $BUNDLE"
  echo "$d/step3"
}

bundle_tar() {  # prints a tarball of the bundle (to copy into a container)
  if [ "$BUNDLE" != dir ]; then echo "$BUNDLE"; return; fi
  local t="/root/hub-$(cat "$HERE/VERSION").tar.gz"
  tar czf "$t" --exclude=__pycache__ -C "$(dirname "$HERE")" "$(basename "$HERE")" --transform "s|^$(basename "$HERE")|step3|"
  echo "$t"
}

# ============================================================ installing on this machine (Debian / Ubuntu / container)
pyset() {  # pyset FILE KEY VALUE: set KEY=VALUE in an env file without the shell or sed touching the value
  python3 - "$1" "$2" "$3" <<'PY'
import re, sys
path, key, val = sys.argv[1:]
lines = open(path).read().splitlines()
out, done = [], False
for l in lines:
    if re.match(rf"\s*#?\s*{re.escape(key)}=", l) and not done:
        out.append(f"{key}={val}"); done = True
    else:
        out.append(l)
if not done:
    out.append(f"{key}={val}")
open(path, "w").write("\n".join(out) + "\n")
PY
}

install_base() {  # packages, Prometheus, Alertmanager (skipped in Docker: the image has them)
  . /etc/os-release
  case "${ID:-} ${ID_LIKE:-}" in *debian*|*ubuntu*) ;; *) die "This needs Debian or Ubuntu (found ${PRETTY_NAME:-unknown})" ;; esac
  export DEBIAN_FRONTEND=noninteractive
  say "Installing packages"
  apt-get update -qq
  apt-get install -y -qq python3 python3-venv wireguard-tools curl ca-certificates apache2-utils openssl iproute2 tar openssh-client >/dev/null
  local arch; arch=$(dpkg --print-architecture); case "$arch" in amd64|arm64) ;; armhf|armel) die "This is a 32-bit system: on a Raspberry Pi, install Raspberry Pi OS Lite (64-bit) and try again" ;; *) die "Unsupported CPU ($arch)" ;; esac
  id prometheus &>/dev/null || useradd --system --no-create-home --shell /usr/sbin/nologin prometheus
  fetch() {  # fetch name version
    local n="$1" v="$2" t="/tmp/$1-$2.linux-$arch"
    [ -x "/usr/local/bin/$n" ] && "/usr/local/bin/$n" --version 2>&1 | grep -q "version $v" && return 0
    say "Downloading $n $v"
    (cd /tmp && curl -fsSLO "https://github.com/prometheus/$n/releases/download/v$v/$n-$v.linux-$arch.tar.gz" \
      && curl -fsSL "https://github.com/prometheus/$n/releases/download/v$v/sha256sums.txt" | grep " $n-$v.linux-$arch.tar.gz\$" | sha256sum -c - >/dev/null) \
      || die "Couldn't download or verify $n"
    tar xzf "$t.tar.gz" -C /tmp
    if [ "$n" = prometheus ]; then install -m 755 "$t/prometheus" "$t/promtool" /usr/local/bin/
    else install -m 755 "$t/alertmanager" "$t/amtool" /usr/local/bin/; fi
    rm -rf "$t" "$t.tar.gz"
  }
  fetch prometheus "$PROM_VER"
  fetch alertmanager "$AM_VER"
  ln -sf /usr/local/bin/promtool /usr/bin/promtool 2>/dev/null || true
}

write_units() {
  cat > /etc/systemd/system/prometheus.service <<'UNIT'
[Unit]
Description=Prometheus (central hub)
After=network-online.target wg-quick@wg0.service
[Service]
User=prometheus
ExecStart=/usr/local/bin/prometheus --config.file=/etc/prometheus/prometheus.yml --web.config.file=/etc/prometheus/web-config.yml --storage.tsdb.path=/var/lib/prometheus --storage.tsdb.retention.time=90d --web.enable-remote-write-receiver --web.external-url=http://localhost:9090
ExecReload=/bin/kill -HUP $MAINPID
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
ExecStart=/usr/local/bin/alertmanager --config.file=/etc/alertmanager/alertmanager.yml --storage.path=/var/lib/alertmanager --web.listen-address=127.0.0.1:9093
Restart=always
[Install]
WantedBy=multi-user.target
UNIT
}

fresh_config() {  # first install: Prometheus, Alertmanager, WireGuard, config.env from the answers
  local S="$1"
  say "Writing the hub's settings"
  mkdir -p /etc/prometheus/rules /var/lib/prometheus /etc/alertmanager /var/lib/alertmanager /etc/alert-assistant /etc/wireguard
  cat > /etc/prometheus/prometheus.yml <<'YML'
global:
  scrape_interval: 30s
  evaluation_interval: 30s
  external_labels:
    source: hub

alerting:
  alertmanagers:
    - static_configs:
        - targets: ["127.0.0.1:9093"]

rule_files:
  - "rules/*.yml"

# Customer data arrives by remote_write, so there is little to scrape here.
scrape_configs:
  - job_name: "hub-alertmanager"
    static_configs:
      - targets: ["127.0.0.1:9093"]
YML
  cat "$S/hub-config/prometheus-scrape-addition.yml" >> /etc/prometheus/prometheus.yml
  local hash; hash=$(htpasswd -nbBC 12 admin "$HUB_ADMIN_PASS" | cut -d: -f2)
  printf '# Logins for the hub Prometheus (web UI and remote_write). bcrypt hashes only.\nbasic_auth_users:\n  admin: "%s"\n' "$hash" > /etc/prometheus/web-config.yml
  python3 - "$S/hub-config/alertmanager.yml" /etc/alertmanager/alertmanager.yml "$HUB_EMAIL" "$SMTP_USER" "$SMTP_PASS" <<'PY'
import sys, json
src, dst, to, user, pw = sys.argv[1:]
t = open(src).read()
t = t.replace('to: "YOUR-ADDRESS"', "to: " + json.dumps(to or "you@example.com"))
t = t.replace('from: "YOUR-ADDRESS"', "from: " + json.dumps(user or to or "hub@example.com"))
t = t.replace('auth_username: "YOUR-ADDRESS"', "auth_username: " + json.dumps(user or to or ""))
t = t.replace('auth_password: "APP-PASSWORD"', "auth_password: " + json.dumps(pw or "ADD-GMAIL-APP-PASSWORD"))
open(dst, "w").write(t)
PY
  chmod 640 /etc/alertmanager/alertmanager.yml
  if [ ! -f /etc/wireguard/wg0.conf ]; then
    ( umask 077
      wg genkey > /etc/wireguard/hub.key; wg pubkey < /etc/wireguard/hub.key > /etc/wireguard/hub.pub
      printf '[Interface]\nAddress = 10.99.0.1/24\nListenPort = 51820\nPrivateKey = %s\n# Customers are added below by Settings > Customers > Add a customer\n' \
        "$(cat /etc/wireguard/hub.key)" > /etc/wireguard/wg0.conf )
    chmod 644 /etc/wireguard/hub.pub
  fi
  local C=/etc/alert-assistant/config.env provider=gemini
  cp "$S/config.env.example" "$C"
  case "$AI_KEY" in sk-ant-*) provider=claude; pyset "$C" ANTHROPIC_API_KEY "$AI_KEY" ;; *) pyset "$C" ANTHROPIC_API_KEY ""; pyset "$C" GEMINI_API_KEY "$AI_KEY" ;; esac
  pyset "$C" AI_PROVIDER "$provider"
  pyset "$C" PROM_PASS "$HUB_ADMIN_PASS"
  pyset "$C" SMTP_USER "$SMTP_USER"; pyset "$C" SMTP_PASS "$SMTP_PASS"
  pyset "$C" MAIL_FROM "$SMTP_USER"; pyset "$C" MAIL_TO "$HUB_EMAIL"
  pyset "$C" HUB_URL "http://${HUB_IP}:8080"
  pyset "$C" REPORT_PROVIDER_NAME "$HUB_NAME"
  pyset "$C" CUSTOMER_NAMES ""
  chmod 640 "$C"
}

restore_backup() {  # restore_backup FILE: settings, state, Prometheus/Alertmanager/WireGuard config (no metric history)
  say "Restoring $(basename "$1")"
  local skip=()
  [ "${HUB_DOCKER:-0}" = 1 ] && skip=(--exclude 'etc/systemd/*')
  tar xzf "$1" -C / "${skip[@]}" etc/alert-assistant var/lib/alert-assistant etc/prometheus etc/alertmanager etc/wireguard 2>/dev/null \
    || tar xzf "$1" -C / "${skip[@]}"
  # the hub may now have a different address
  if [ -n "${HUB_IP:-}" ] && ! grep -q "^HUB_URL=http.*://${HUB_IP}[:/]" /etc/alert-assistant/config.env; then
    local old; old=$(grep ^HUB_URL= /etc/alert-assistant/config.env | cut -d= -f2-)
    pyset /etc/alert-assistant/config.env HUB_URL "$(printf '%s' "$old" | sed -E "s#^(https?://)[^:/]+#\1${HUB_IP}#")"
    say "New address: the links in emails now use $(grep ^HUB_URL= /etc/alert-assistant/config.env | cut -d= -f2-) (was $old)"
    rm -f /etc/alert-assistant/tls/hub.crt /etc/alert-assistant/tls/hub.key   # remade for the new address
  fi
}

install_here() {  # install_here STEP3_DIR (answers already loaded)
  local S="$1"
  if [ -f /etc/alert-assistant/config.env ] && [ "$FORCE" != 1 ]; then
    die "A hub is already installed here. Update it with 'Update now' (Settings > Hub upkeep) or step3/upgrade.sh. (--force reinstalls over it.)"
  fi
  [ "${HUB_DOCKER:-0}" = 1 ] || install_base
  id prometheus &>/dev/null || useradd --system --no-create-home --shell /usr/sbin/nologin prometheus
  id alert-assistant &>/dev/null || useradd --system --no-create-home --shell /usr/sbin/nologin alert-assistant
  write_units
  if [ -n "${HUB_RESTORE:-}" ]; then restore_backup "$HUB_RESTORE"; else fresh_config "$S"; fi
  mkdir -p /etc/prometheus/rules /var/lib/prometheus /var/lib/alertmanager
  chown -R prometheus:prometheus /etc/prometheus /var/lib/prometheus /etc/alertmanager /var/lib/alertmanager
  chown root:alert-assistant /etc/alert-assistant /etc/alert-assistant/config.env; chmod 750 /etc/alert-assistant
  [ -d /var/lib/alert-assistant ] && chown -R alert-assistant:alert-assistant /var/lib/alert-assistant
  # keep the bcrypt check honest before anything starts
  promtool check web-config /etc/prometheus/web-config.yml >/dev/null 2>&1 || die "The hub login file didn't pass promtool"
  say "Starting WireGuard, Prometheus and Alertmanager"
  systemctl daemon-reload
  systemctl enable --now wg-quick@wg0 >/dev/null 2>&1 || warn "WireGuard didn't start (on a Proxmox container the host needs: modprobe wireguard). Sites over the internet won't connect until it does."
  systemctl enable --now prometheus alertmanager >/dev/null
  say "Installing the hub app (takes a few minutes: Python packages)"
  (cd "$S" && SKIP_APT="${HUB_DOCKER:-0}" bash install.sh) | sed '/^>> Review/d;/^   cp .*alertmanager/d' || die "install.sh failed"
  (cd "$S" && sh upgrade.sh) || die "The hub didn't start (see above)"
  if [ -n "${GITHUB_TOKEN:-}" ]; then
    (cd /opt/alert-assistant/app && STATE_DIR=/var/lib/alert-assistant /opt/alert-assistant/venv/bin/python -c \
      "import sys, github_update as g; g.save_conf(sys.argv[1], sys.argv[2])" "$REPO" "$GITHUB_TOKEN") \
      && chown alert-assistant:alert-assistant /var/lib/alert-assistant/github.json || warn "Couldn't save the GitHub token; add it on Settings > Hub upkeep"
  fi
  [ -n "${HUB_RESTORE:-}" ] || systemctl start --no-block hub-backup.service 2>/dev/null || true
}

finish_message() {  # finish_message ADDRESS
  echo
  say "Done. Open http://$1:8080 (or https://$1:8443) and log in as admin."
  [ "${HUB_SHOW_PASS:-0}" = 1 ] && echo "   Admin password (shown once, save it now): $HUB_ADMIN_PASS"
  echo "   Next:"
  echo "   * On your router, forward UDP 51820 to $1 (only needed for sites that connect over the internet)."
  [ -z "${SMTP_PASS:-}" ] && [ -z "${HUB_RESTORE:-}${HUB_RESTORE_NAME:-}" ] && echo "   * Add the Gmail app password on the hub page: Settings > Hub upkeep > Email and phone alerts"
  echo "   * Add a customer: Settings > Customers > Add a customer."
  echo "   * Updates: Settings > Hub upkeep > Updates from GitHub."
}

# ============================================================ mode: Proxmox host -> new container
mode_proxmox() {
  command -v pct >/dev/null || die "This isn't a Proxmox host (no pct). Use --here or --docker."
  find_bundle
  questions
  say "Container settings"
  local id; id=$(pvesh get /cluster/nextid)
  ask CT_ID "Container ID" "$id"
  ask CT_NAME "Hostname" "monitoring-hub"
  ask CT_IP "IP address with /mask, e.g. 192.168.70.50/24 (a fixed address is best: the router forwards to it), or dhcp" "dhcp"
  CT_GW=""; [ "$CT_IP" = dhcp ] || ask CT_GW "Gateway" "$(ip route | awk '/^default/ {print $3; exit}')"
  local br; br=$(ip -o link show | awk -F': ' '{print $2}' | grep -E '^vmbr[0-9]+$' | head -1)
  ask CT_BRIDGE "Network bridge" "$br"
  local rs; rs=$(pvesm status --content rootdir | awk 'NR>1 && $3=="active" {print $1; exit}')
  ask CT_STORAGE "Storage for its disk" "$rs"

  say "WireGuard kernel module on the host"
  modprobe wireguard 2>/dev/null && { grep -qx wireguard /etc/modules-load.d/wireguard.conf 2>/dev/null || echo wireguard >> /etc/modules-load.d/wireguard.conf; } \
    || warn "Couldn't load the wireguard module on this host"

  say "Debian template"
  pveam update >/dev/null || true
  local T TS
  T=$(pveam available --section system | awk '{print $2}' | grep -E '^debian-1[2-9]-standard' | sort -V | tail -1)
  [ -n "$T" ] || die "No Debian template offered by pveam"
  TS=$(pvesm status --content vztmpl | awk 'NR>1 && $3=="active" {print $1; exit}')
  [ -n "$TS" ] || die "No storage for templates (pvesm status --content vztmpl)"
  pveam list "$TS" | grep -q "$T" || pveam download "$TS" "$T" >/dev/null

  local NET="name=eth0,bridge=$CT_BRIDGE,ip=$CT_IP"; [ -n "$CT_GW" ] && NET="$NET,gw=$CT_GW"
  say "Making container $CT_ID ($CT_NAME): 2 cores, 2 GB memory, 32 GB disk"
  pct create "$CT_ID" "$TS:vztmpl/$T" --hostname "$CT_NAME" --cores 2 --memory 2048 --swap 512 \
    --rootfs "$CT_STORAGE:32" --net0 "$NET" --unprivileged 1 --features nesting=1 --onboot 1 --start 1 \
    --description "Monitoring hub. Made by hub-install.sh." >/dev/null
  for i in $(seq 1 30); do pct exec "$CT_ID" -- sh -c 'getent hosts deb.debian.org' >/dev/null 2>&1 && break; sleep 2; done
  HUB_IP=$(pct exec "$CT_ID" -- sh -c "ip -4 -o addr show eth0 | awk '{print \$4}' | cut -d/ -f1 | head -1")
  [ -n "$HUB_IP" ] || die "Container $CT_ID has no IP address"

  local tarball A; tarball=$(bundle_tar); A=$(mktemp /root/.hub-answers.XXXX)
  if [ -n "${HUB_RESTORE:-}" ]; then pct push "$CT_ID" "$HUB_RESTORE" /root/hub-restore.tar.gz --perms 600; HUB_RESTORE_NAME=/root/hub-restore.tar.gz; fi
  write_answers "$A"
  pct push "$CT_ID" "$tarball" /root/hub-bundle.tar.gz
  pct push "$CT_ID" "$A" /root/.hub-answers --perms 600; rm -f "$A"
  pct exec "$CT_ID" -- bash -c 'cd /root && rm -rf step3 && tar xzf hub-bundle.tar.gz && bash step3/hub-install.sh --here --answers /root/.hub-answers; r=$?; rm -f /root/.hub-answers /root/hub-restore.tar.gz; exit $r'
  echo "   (The hub runs in container $CT_ID. Proxmox backups of it are a good idea: Datacenter > Backup.)"
}

# ============================================================ mode: this machine
mode_here() {
  if [ -n "$ANSWERS" ]; then
    . "$ANSWERS"
    [ -n "${HUB_RESTORE_NAME:-}" ] && HUB_RESTORE="$HUB_RESTORE_NAME"
    find_bundle
  else
    [ -f /etc/alert-assistant/config.env ] && [ "$FORCE" != 1 ] && die "A hub is already installed here. Use 'Update now' or step3/upgrade.sh."
    find_bundle
    questions
    HUB_IP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="src") print $(i+1)}' | head -1)
  fi
  [ -n "${HUB_IP:-}" ] || HUB_IP=$(hostname -I | awk '{print $1}')
  local S; S=$(bundle_dir)
  install_here "$S"
  finish_message "$HUB_IP"
}

# ============================================================ mode: Docker Compose
mode_docker() {
  command -v docker >/dev/null || die "Docker isn't installed. Linux: https://docs.docker.com/engine/install/ ; Windows: Docker Desktop, then run this in WSL (Ubuntu)."
  docker compose version >/dev/null 2>&1 || die "This needs 'docker compose' (Compose v2)"
  find_bundle
  questions
  local D; ask D "Folder for the hub's Docker files" "/opt/monitoring-hub-docker"
  ask HUB_IP "This computer's LAN IP address (for the links in emails)" "$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="src") print $(i+1)}' | head -1)"
  mkdir -p "$D/setup"
  local S; S=$(bundle_dir)
  rm -rf "$D/build"; mkdir -p "$D/build"; cp -r "$S" "$D/build/step3"; find "$D/build" -name __pycache__ -prune -exec rm -rf {} +
  cp "$S/docker/compose.yml" "$D/compose.yml"
  if [ -n "${HUB_RESTORE:-}" ]; then cp "$HUB_RESTORE" "$D/setup/hub-restore.tar.gz"; chmod 600 "$D/setup/hub-restore.tar.gz"; HUB_RESTORE_NAME=/setup/hub-restore.tar.gz; fi
  write_answers "$D/setup/answers.sh"
  say "Building and starting the hub (first start takes a few minutes)"
  (cd "$D" && docker compose up -d --build) || die "docker compose failed"
  say "Waiting for the first-start setup"
  for i in $(seq 1 120); do
    docker compose -f "$D/compose.yml" logs hub 2>/dev/null | grep -q "Hub is running" && break
    docker compose -f "$D/compose.yml" logs hub 2>/dev/null | grep -q "setup failed" && { docker compose -f "$D/compose.yml" logs --tail 40 hub; die "Setup failed (above)"; }
    sleep 5
  done
  echo "   Docker files: $D (docker compose logs -f hub; docker compose restart). Settings live in Docker volumes."
  finish_message "$HUB_IP"
}

# ============================================================ mode: first start inside the Docker image
mode_setup() {
  HUB_DOCKER=1
  [ -f /setup/answers.sh ] || die "No /setup/answers.sh: copy setup/answers.example.sh to setup/answers.sh and fill it in (or run hub-install.sh --docker)"
  . /setup/answers.sh
  [ -n "${HUB_RESTORE_NAME:-}" ] && HUB_RESTORE="$HUB_RESTORE_NAME"
  if [ -z "${HUB_RESTORE:-}" ]; then
    [ ${#HUB_ADMIN_PASS} -ge 10 ] || die "HUB_ADMIN_PASS in setup/answers.sh must be 10+ characters"
  fi
  BUNDLE=dir
  install_here "$HERE"
  rm -f /setup/answers.sh /setup/hub-restore.tar.gz 2>/dev/null || warn "Delete setup/answers.sh now: it holds passwords"
}

# ============================================================ pick a mode
if [ -z "$MODE" ]; then
  echo "Where should the monitoring hub run?"
  d=2; command -v pct >/dev/null && d=1
  echo "  1) A new container on this Proxmox host$(command -v pct >/dev/null || echo ' (not available: this isn'"'"'t Proxmox)')"
  echo "  2) Right here, on this Debian/Ubuntu machine or VM"
  echo "  3) Docker Compose on this computer$(command -v docker >/dev/null || echo ' (Docker not found)')"
  ask c "Choose 1, 2 or 3" "$d"
  case "$c" in 1) MODE=proxmox ;; 2) MODE=here ;; 3) MODE=docker ;; *) die "Choose 1, 2 or 3" ;; esac
fi
case "$MODE" in
  proxmox) mode_proxmox ;;
  here) mode_here ;;
  docker) mode_docker ;;
  setup) mode_setup ;;
esac
