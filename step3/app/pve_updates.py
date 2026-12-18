"""Updates inside Proxmox containers (hub 2.46.0), with nothing installed in the containers.

How: the hub logs in to the Proxmox host over SSH with its own key. That key may run one thing only, a small
script on the host (/usr/local/sbin/titt-ct-updates, a "forced command" in root's authorized_keys), which uses
Proxmox's own `pct exec` to ask each running container's package manager what it would update:
  apt (Debian/Ubuntu)   apt-get update, then apt list --upgradable   (security = comes from a *-security suite)
  apk (Alpine)          apk update, then apk version -l '<'
  dnf (Fedora/Rocky..)  dnf check-update
Installing runs on the host as a systemd job (titt-ct-upgrade), one container at a time, so it carries on if the
hub restarts (the hub is often one of the containers). Before each container it takes a Proxmox snapshot
(titt_before_update_<date>, the newest 2 are kept) when the storage allows; apt uses "upgrade --with-new-pkgs",
which never removes packages, and keeps your changed config files.

VMs aren't checked: Proxmox can't run commands inside a VM without the QEMU guest agent.

The Proxmox host itself (hub 2.61.0, script 5): host-check simulates apt full-upgrade; host-upgrade runs it as the
systemd job titt-host-upgrade. Never restarts the host; says when a restart is needed for a new kernel.

Checked every 6 hours by watchers.py, or on "Check now". Settings in STATE_DIR/pve-updates.json, results in
STATE_DIR/pve-updates-results.json, key in STATE_DIR/pve-updates/.
"""
try:
    import fcntl
except ImportError:  # Windows (only the CI test imports the hub there); the hub itself runs on Linux
    fcntl = None
import json
import safefile
import store
import logging
import os
import re
import socket
import subprocess
import threading
import time

import actions as A
from common import esc

STATE_DIR = A.STATE_DIR
CONF = os.path.join(STATE_DIR, "pve-updates.json")
RESULTS = os.path.join(STATE_DIR, "pve-updates-results.json")
KDIR = os.path.join(STATE_DIR, "pve-updates")
KEY = os.path.join(KDIR, "id_ed25519")
KNOWN = os.path.join(KDIR, "known_hosts")
LOCK = os.path.join(KDIR, "lock")
TAG = "titt-hub-ct-updates"
SCRIPT_VER = 7      # 3 (hub 2.51.0): a full check also lists the VMs with their OS type; 4 (2.52.0): vm-agent;
                    # 5 (2.61.0): updates on the Proxmox host itself (host-check, host-upgrade, host-status)
                    # 6 (2.69.0): self-update (the hub keeps this script current, no more re-pasting), find-prom and
                    #     site-helper (put the TITT site helper into the site's Prometheus container), VM addresses
                    # 7 (2.71.2): vm-agent can also join the VM to the hub's job channel (hub address, pin, customer, token)
EVERY = 6 * 3600
ADDR_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.\-:]{0,99}$")
IDS_RE = re.compile(r"^[0-9]{1,9}(,[0-9]{1,9}){0,199}$")
log = logging.getLogger("pve_updates")
_busy = set()
_busy_lock = threading.Lock()

HOST_SCRIPT = r'''#!/bin/bash
# Installed by the TITT monitoring hub: lets the hub check the containers on this Proxmox host for updates and
# install them. The hub's SSH key can run only this script (the line ending "titt-hub-ct-updates" in
# /root/.ssh/authorized_keys). To remove: delete that line and this file. Logs: /var/log/titt-ct-updates
set -u
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
VER=@VER@
DIR=/var/log/titt-ct-updates
mkdir -p "$DIR"
# over SSH the request is in SSH_ORIGINAL_COMMAND; the install job calls this script again with arguments
if [ $# -gt 0 ]; then req="$*"; else req=${SSH_ORIGINAL_COMMAND:-}; fi
read -r verb arg rest <<<"$req"
arg=${arg:-}
ids_ok() { [[ "$1" =~ ^[0-9]+(,[0-9]+)*$ ]]; }
inside() { timeout "$1" pct exec "$2" -- sh -c "$3"; }
# installs run with the same environment as a root console in the container (pct exec starts with almost none)
ENVSH='export HOME=/root LANG=C.UTF-8 TERM=dumb PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin DEBIAN_FRONTEND=noninteractive; cd /root'
APTUP='apt-get -y -q -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold'
why() {  # after a failed install: what the container and host looked like, to tell a full disk / memory limit apart
  echo "--- after the failure (to help find the cause):"
  inside 30 "$1" 'df -h / | tail -1 | sed "s/^/disk: /"; free -m | sed -n 2p | sed "s/^/memory MB: /"; [ -r /sys/fs/cgroup/memory.events ] && sed "s/^/cgroup memory /" /sys/fs/cgroup/memory.events | grep -E "oom|max"' 2>&1
  n=$(journalctl -k --since "@${2:-0}" 2>/dev/null | grep -c "oom_memcg=/lxc/$1[/,]")
  [ "${n:-0}" -gt 0 ] && echo "OUT OF MEMORY: the kernel stopped $n process(es) in CT $1 because the container hit its memory limit (Proxmox > CT $1 > Resources > Memory)."
}
# the Proxmox host itself (script 5): newest installed kernel, to tell when a restart is needed to use it
# (or the pinned one, if someone pinned a kernel with proxmox-boot-tool); "-" when it can't tell
newest_kernel() {
  k=$(proxmox-boot-tool kernel list 2>/dev/null | sed -n 's/^Pinned kernel: *//p' | head -1)
  [ -n "$k" ] || k=$(ls /boot/vmlinuz-* 2>/dev/null | sed 's|^/boot/vmlinuz-||' | sort -V | tail -1)
  echo "${k:--}"
}
CORE='^(proxmox-ve|pve-manager|pve-container|qemu-server|pve-cluster|pve-firewall|pve-ha-manager|libpve-common-perl)$'
busy() { systemctl is-active --quiet titt-ct-upgrade || systemctl is-active --quiet titt-host-upgrade; }
DETECT='if command -v apt-get >/dev/null 2>&1; then p=apt; elif command -v apk >/dev/null 2>&1; then p=apk; elif command -v dnf >/dev/null 2>&1; then p=dnf; else p=none; fi; r=0; [ -f /var/run/reboot-required ] && r=1; echo "$p $r"'
command -v pct >/dev/null || { echo "ERR this isn't a Proxmox host (no pct)"; exit 2; }
case "$verb" in
  hello)
    echo "TITT $VER $(hostname) $(pveversion 2>/dev/null | head -1)" ;;
  check)
    if [ -n "$arg" ]; then ids_ok "$arg" || { echo "ERR bad ids"; exit 2; }; ids=${arg//,/ }
    else ids=$(pct list 2>/dev/null | awk 'NR>1 && $2=="running" {print $1}'); fi
    echo "TITT $VER $(hostname)"
    for id in $ids; do
      set -- $(inside 30 "$id" "$DETECT" 2>/dev/null)
      pm=${1:-}; rb=${2:-0}
      echo "== $id ${pm:-?} $rb"
      case "$pm" in
        apt) inside 300 "$id" 'apt-get update -qq >/dev/null 2>&1 || echo "!! apt-get update failed (no internet in the container?)"; apt list --upgradable 2>/dev/null | grep -v "^Listing"' ;;
        apk) inside 300 "$id" 'apk update -q >/dev/null 2>&1 || echo "!! apk update failed (no internet in the container?)"; apk version -l "<" 2>/dev/null | tail -n +2' ;;
        dnf) inside 300 "$id" 'dnf -q check-update 2>/dev/null; true' ;;
        none) echo "!! no apt, apk or dnf in this container" ;;
        *) echo "!! couldn't run a command inside (stopped, locked by a backup, or no shell)" ;;
      esac 2>&1 | sed 's/^/| /'
    done
    # VMs (script 3): OS type from the VM's settings, and its computer name from the QEMU guest agent if it runs one
    if [ -z "$arg" ]; then
      qm list 2>/dev/null | awk 'NR>1 {print $1, $3}' | while read -r id st; do
        cf=$(qm config "$id" 2>/dev/null); os=$(sed -n 's/^ostype: *//p' <<<"$cf"); hn=
        if [ "$st" = running ] && grep -qE '^agent: *(1|enabled=1)' <<<"$cf"; then
          hn=$(timeout 8 qm guest cmd "$id" get-host-name 2>/dev/null | sed -n 's/.*"host-name" *: *"\([^"]*\)".*/\1/p' | head -1)
        fi
        ips=
        if [ "$st" = running ] && grep -qE '^agent: *(1|enabled=1)' <<<"$cf"; then
          ips=$(timeout 8 qm guest cmd "$id" network-get-interfaces 2>/dev/null | grep -o '"ip-address" *: *"[0-9.]*"' | grep -o '[0-9][0-9.]*' | grep -v '^127\.' | grep -v '^169\.254\.' | paste -sd, -)
        fi
        echo "VM $id ${os:-?} ${st:-?} ${hn:--} ${ips:--}"
      done
    fi
    echo END ;;
  upgrade)
    ids_ok "$arg" || { echo "ERR bad ids"; exit 2; }
    if busy; then echo BUSY; exit 0; fi
    for id in ${arg//,/ }; do echo "queued $(date +%s)" > "$DIR/$id.status"; done
    systemd-run --unit=titt-ct-upgrade --collect --quiet "$0" run-upgrade "$arg" && echo STARTED ;;
  run-upgrade)
    ids_ok "$arg" || exit 2
    for id in ${arg//,/ }; do
      lg="$DIR/$id.log"; st="$DIR/$id.status"; rc=1; snap=-
      [ -f "$lg" ] && [ "$(stat -c %s "$lg")" -gt 1000000 ] && tail -c 200000 "$lg" > "$lg.tmp" && mv "$lg.tmp" "$lg"
      t0=$(date +%s); echo "running $t0" > "$st"
      {
        echo "=== $(date '+%F %T') installing updates in CT $id"
        s="titt_before_update_$(date +%Y%m%d_%H%M%S)"
        if pct snapshot "$id" "$s" --description "Made by the monitoring hub before installing updates" 2>&1; then
          snap=$s; echo "snapshot $s made (roll back in Proxmox > CT $id > Snapshots if needed)"
          pct listsnapshot "$id" | grep -o 'titt_before_update_[0-9_]*' | sort -u | head -n -2 | while read -r old; do
            pct delsnapshot "$id" "$old" >/dev/null 2>&1 && echo "removed older snapshot $old"; done
        else
          echo "no snapshot (this container's storage or mount points don't allow one); carrying on"
        fi
        set -- $(inside 30 "$id" "$DETECT" 2>/dev/null)
        case "${1:-}" in
          apt) inside 3600 "$id" "$ENVSH; dpkg --configure -a; apt-get update -qq; $APTUP -f install && $APTUP upgrade --with-new-pkgs && apt-get -y -q autoclean" ;;
          apk) inside 3600 "$id" "$ENVSH; apk update -q && apk upgrade" ;;
          dnf) inside 3600 "$id" "$ENVSH; dnf -y upgrade" ;;
          *) echo "couldn't run a command inside CT $id"; false ;;
        esac
        rc=$?
        if [ "$rc" != 0 ] && [ "${1:-}" = apt ]; then
          why "$id" "$t0"
          echo "--- trying once more (finishing half-done packages first)"
          sleep 20
          inside 3600 "$id" "$ENVSH; dpkg --configure -a; $APTUP -f install && $APTUP upgrade --with-new-pkgs && apt-get -y -q autoclean"
          rc=$?
          [ "$rc" != 0 ] && why "$id" "$t0"
        fi
        echo "=== $(date '+%F %T') finished, exit code $rc"
      } >>"$lg" 2>&1
      echo "done $rc $(date +%s) $snap" > "$st"
    done ;;
  status)
    echo "JOB $(systemctl is-active titt-ct-upgrade 2>/dev/null)"
    for f in "$DIR"/*.status; do
      [ -f "$f" ] || continue; id=$(basename "$f" .status); [ "$id" = host ] && continue
      echo "== $id $(cat "$f")"; tail -n 30 "$DIR/$id.log" 2>/dev/null | sed 's/^/| /'
    done
    echo END ;;
  host-check)
    # script 5: what "apt full-upgrade" would do on the host itself (simulated, nothing changes)
    echo "TITT $VER $(hostname)"
    echo "PVE $(pveversion 2>/dev/null | head -1)"
    if ! upd=$(apt-get update -q 2>&1); then
      echo "!! apt-get update failed: $(grep -E '^(E|Err|W):' <<<"$upd" | grep -v '^W: .*doesn.t support architecture' | head -3 | tr '\n' ' ')"
    fi
    r=0; [ -f /var/run/reboot-required ] && r=1
    echo "KERNEL $(uname -r) $(newest_kernel) $r"
    echo "GUESTS $(pct list 2>/dev/null | awk 'NR>1 && $2=="running"' | wc -l) $(qm list 2>/dev/null | awk 'NR>1 && $3=="running"' | wc -l)"
    apt-get -s -o Debug::NoLocking=1 dist-upgrade 2>/dev/null | grep -E '^(Inst|Remv) ' | sed 's/^/| /'
    echo END ;;
  host-upgrade)
    if busy; then echo BUSY; exit 0; fi
    rm=$(apt-get -s -o Debug::NoLocking=1 dist-upgrade 2>/dev/null | awk '$1=="Remv"{print $2}' | grep -E "$CORE" | tr '\n' ' ')
    [ -n "$rm" ] && { echo "ERR this upgrade would REMOVE Proxmox packages ($rm). Don't install it from the hub: check the host's package sources (Proxmox > node > Updates > Repositories) and run apt full-upgrade by hand to read what it says."; exit 2; }
    echo "queued $(date +%s)" > "$DIR/host.status"
    systemd-run --unit=titt-host-upgrade --collect --quiet "$0" run-host-upgrade && echo STARTED ;;
  run-host-upgrade)
    lg="$DIR/host.log"; st="$DIR/host.status"
    [ -f "$lg" ] && [ "$(stat -c %s "$lg")" -gt 1000000 ] && tail -c 200000 "$lg" > "$lg.tmp" && mv "$lg.tmp" "$lg"
    echo "running $(date +%s)" > "$st"
    {
      echo "=== $(date '+%F %T') installing updates on the Proxmox host $(hostname) (apt full-upgrade, as Proxmox recommends)"
      echo "containers and VMs keep running; nothing restarts the host"
      export DEBIAN_FRONTEND=noninteractive APT_LISTCHANGES_FRONTEND=none NEEDRESTART_MODE=l HOME=/root
      dpkg --configure -a
      apt-get update -q && $APTUP full-upgrade && apt-get -y -q autoclean
      rc=$?
      echo "=== $(date '+%F %T') finished, exit code $rc"
      echo "running kernel $(uname -r), newest installed $(newest_kernel)"
    } >>"$lg" 2>&1
    echo "done $rc $(date +%s) -" > "$st" ;;
  host-status)
    echo "JOB $(systemctl is-active titt-host-upgrade 2>/dev/null)"
    [ -f "$DIR/host.status" ] && { echo "== host $(cat "$DIR/host.status")"; tail -n 40 "$DIR/host.log" 2>/dev/null | sed 's/^/| /'; }
    echo "KERNEL $(uname -r) $(newest_kernel) $([ -f /var/run/reboot-required ] && echo 1 || echo 0)"
    echo END ;;
  vm-agent)
    # script 4 (hub 2.52.0): put the monitoring agent inside a Windows VM through the QEMU guest agent. The hub only
    # sends values; the PowerShell is fixed here: download the agent zip from GitHub, check its SHA256 and version,
    # run its Install-Monitoring.ps1 -PrometheusIP <site Prometheus> as SYSTEM.
    [[ "$arg" =~ ^[0-9]{1,9}$ ]] || { echo "ERR bad VM id"; exit 2; }
    read -r pip sha ver url jhub jpin jcust jtok extra <<<"$rest"
    [[ "${pip:-}" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || { echo "ERR bad Prometheus address"; exit 2; }
    [[ "${sha:-}" =~ ^[0-9A-F]{64}$ ]] || { echo "ERR bad checksum"; exit 2; }
    [[ "${ver:-}" =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ]] || { echo "ERR bad version"; exit 2; }
    [[ "${url:-}" =~ ^https://[A-Za-z0-9.-]+\.githubusercontent\.com/[A-Za-z0-9._~%/?\&=+:-]+$ ]] || { echo "ERR bad download link"; exit 2; }
    join=""
    if [ -n "${jhub:-}" ]; then     # script 7: join the job channel too
      [[ "$jhub" =~ ^https://[A-Za-z0-9.-]{1,200}(:[0-9]{1,5})?$ ]] || { echo "ERR bad hub address"; exit 2; }
      [[ "${jpin:-}" =~ ^[A-Fa-f0-9:]{64,95}$ ]] || { echo "ERR bad hub pin"; exit 2; }
      [[ "${jcust:-}" =~ ^[a-z][a-z0-9-]{1,29}$ ]] || { echo "ERR bad customer"; exit 2; }
      [[ "${jtok:-}" =~ ^[A-Za-z0-9_-]{20,64}$ ]] || { echo "ERR bad enrolment token"; exit 2; }
      join="-HubUrl '$jhub' -HubPin '$jpin' -Customer '$jcust' -EnrollToken '$jtok'"
    fi
    cf=$(qm config "$arg" 2>/dev/null) || { echo "ERR there's no VM $arg on this host"; exit 2; }
    [[ "$(sed -n 's/^ostype: *//p' <<<"$cf")" =~ ^(win[0-9]+|w2k[0-9]*|wvista|wxp)$ ]] || { echo "ERR VM $arg isn't set up as a Windows VM in Proxmox"; exit 2; }
    timeout 15 qm guest cmd "$arg" ping >/dev/null 2>&1 || { echo "ERR VM $arg: the QEMU guest agent doesn't answer (VM off, or the guest agent isn't installed and ticked in Options)"; exit 2; }
    ps="\$u='$url'; \$h='$sha'; \$v='$ver'; \$p='$pip'; \$j=@{}"$'\n'
    [ -n "$join" ] && ps+="\$j = @{ HubUrl='$jhub'; HubPin='$jpin'; Customer='$jcust'; EnrollToken='$jtok' }"$'\n'
    ps+=$(cat <<'PS_EOF'
$ErrorActionPreference = 'Stop'
try {
  $src = Join-Path $env:ProgramData 'monitoring-agent-src'
  Remove-Item -Recurse -Force $src -ErrorAction SilentlyContinue
  New-Item -ItemType Directory -Force -Path $src | Out-Null
  [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
  $ProgressPreference = 'SilentlyContinue'
  Invoke-WebRequest -Uri $u -OutFile "$src\agent.zip" -UseBasicParsing -TimeoutSec 300
  if ((Get-FileHash -Algorithm SHA256 "$src\agent.zip").Hash -ne $h) { throw 'The downloaded agent zip did not match its checksum; nothing changed.' }
  Expand-Archive -Path "$src\agent.zip" -DestinationPath $src -Force
  $new = (Get-Content "$src\agent\VERSION.txt" -Raw).Trim()
  if ($new -ne $v) { throw "The zip holds agent $new, not $v; nothing changed." }
  Get-ChildItem $src -Recurse -File | Unblock-File -ErrorAction SilentlyContinue
  $ja = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "$src\agent\Install-Monitoring.ps1", '-PrometheusIP', $p)
  foreach ($k in $j.Keys) { $ja += @("-$k", $j[$k]) }
  $log = & powershell.exe @ja *>&1
  $rc = $LASTEXITCODE
  $log | Select-Object -Last 12 | ForEach-Object { "$_" }
  "TITT-RESULT $rc $env:COMPUTERNAME"
} catch { "TITT-RESULT 1 $env:COMPUTERNAME"; "ERROR: $($_.Exception.Message)" }
PS_EOF
)
    enc=$(printf '%s' "$ps" | iconv -f UTF-8 -t UTF-16LE | base64 -w0)
    echo "TITT $VER $(hostname)"
    echo "EXEC $(timeout 1000 qm guest exec "$arg" --timeout 900 -- powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand "$enc" 2>&1 | tr -d '\n')"
    echo "NAME $(timeout 15 qm guest cmd "$arg" get-host-name 2>/dev/null | tr -d '\n')"
    echo "NET $(timeout 15 qm guest cmd "$arg" network-get-interfaces 2>/dev/null | tr -d '\n')"
    echo "OS $(timeout 15 qm guest cmd "$arg" get-osinfo 2>/dev/null | tr -d '\n')"
    echo END ;;
  find-prom)
    # script 6: which running containers hold a Prometheus (the site's own), with their addresses
    echo "TITT $VER $(hostname)"
    pct list 2>/dev/null | awk 'NR>1 && $2=="running" {print $1}' | while read -r id; do
      if inside 15 "$id" 'test -f /etc/prometheus/prometheus.yml' 2>/dev/null; then
        ips=$(inside 15 "$id" 'hostname -I 2>/dev/null' | tr ' ' '\n' | grep -E '^[0-9]+(\.[0-9]+){3}$' | paste -sd, -)
        nm=$(pct config "$id" 2>/dev/null | sed -n 's/^hostname: *//p')
        echo "PROM $id ${nm:-?} ${ips:--} $(inside 15 "$id" 'cat /opt/titt-site/VERSION 2>/dev/null; python3 /opt/titt-site/titt_site.py version 2>/dev/null' | head -1)"
      fi
    done
    echo END ;;
  site-helper)
    # script 6: install or upgrade the TITT site helper in container <id>. The hub sends a tar.gz (base64) on stdin:
    # titt_site.py, config.json, hub.pem, token. Its SHA-256 is the second word, so a cut-off copy is refused.
    [[ "$arg" =~ ^[0-9]{1,9}$ ]] || { echo "ERR bad container id"; exit 2; }
    read -r sha extra <<<"$rest"
    [[ "${sha:-}" =~ ^[0-9a-f]{64}$ ]] || { echo "ERR bad checksum"; exit 2; }
    pct status "$arg" 2>/dev/null | grep -q running || { echo "ERR container $arg isn't running"; exit 2; }
    t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
    head -c 5000000 | base64 -d > "$t/kit.tgz" 2>/dev/null
    [ "$(sha256sum "$t/kit.tgz" | cut -d' ' -f1)" = "$sha" ] || { echo "ERR the helper kit arrived damaged (checksum)"; exit 2; }
    mkdir "$t/kit" && tar xzf "$t/kit.tgz" -C "$t/kit" --no-same-owner || { echo "ERR couldn't unpack the helper kit"; exit 2; }
    for f in titt_site.py config.json hub.pem; do [ -f "$t/kit/$f" ] || { echo "ERR the helper kit has no $f"; exit 2; }; done
    inside 20 "$arg" 'rm -rf /root/titt-site-install && mkdir -m 700 /root/titt-site-install' || { echo "ERR can't run commands in container $arg"; exit 2; }
    for f in titt_site.py config.json hub.pem token; do
      [ -f "$t/kit/$f" ] && pct push "$arg" "$t/kit/$f" "/root/titt-site-install/$f" --perms 600
    done
    echo "TITT $VER $(hostname)"
    inside 900 "$arg" "$ENVSH; command -v python3 >/dev/null || { apt-get update -qq; apt-get install -y -qq python3 python3-yaml; }; python3 /root/titt-site-install/titt_site.py install --from /root/titt-site-install; rm -rf /root/titt-site-install" 2>&1 | tail -n 40 | sed 's/^/| /'
    echo END ;;
  self-update)
    # script 6: the hub sends a newer copy of this script on stdin; its SHA-256 is the first word. Checked with bash -n
    # and for the hub's marker before it replaces this file, so a bad copy never runs.
    [[ "$arg" =~ ^[0-9a-f]{64}$ ]] || { echo "ERR bad checksum"; exit 2; }
    me=$(readlink -f "$0"); new="$me.new"
    head -c 500000 > "$new"
    [ "$(sha256sum "$new" | cut -d' ' -f1)" = "$arg" ] || { rm -f "$new"; echo "ERR the new script arrived damaged (checksum)"; exit 2; }
    bash -n "$new" 2>/dev/null && grep -q 'Installed by the TITT monitoring hub' "$new" || { rm -f "$new"; echo "ERR the new script failed its checks; kept the old one"; exit 2; }
    nv=$(sed -n 's/^VER=\([0-9]*\)$/\1/p' "$new" | head -1)
    [ "${nv:-0}" -ge "$VER" ] || { rm -f "$new"; echo "ERR the hub sent an older script ($nv); kept this one ($VER)"; exit 2; }
    chmod 750 "$new" && mv -f "$new" "$me"
    echo "TITT $nv $(hostname) updated" ;;
  *) echo "ERR unknown request"; exit 2 ;;
esac
'''.replace("@VER@", str(SCRIPT_VER))


class PveError(Exception):
    pass


# ------------------------------------------------------------------ storage
def _load(path):
    try:
        return store.read(path)
    except (OSError, ValueError):
        return {}


def _save(path, data):
    store.save(path, data, mode=0o600, indent=1)


def _edit_results(key, fn):
    """Read-modify-write one host's results under a file lock (web threads and watchers.py both write)."""
    os.makedirs(KDIR, mode=0o700, exist_ok=True)
    with open(LOCK, "a") as lk:
        fcntl.flock(lk, fcntl.LOCK_EX)
        allr = _load(RESULTS)
        r = allr.get(key, {})
        fn(r)
        allr[key] = r
        _save(RESULTS, allr)
        return r


def hkey(cust, host):
    return f"{cust}|{host}"


def host_conf(cust, host):
    return _load(CONF).get(hkey(cust, host))


def results(cust, host):
    return _load(RESULTS).get(hkey(cust, host), {})


def public_key():
    """The hub's public key, made on first use."""
    os.makedirs(KDIR, mode=0o700, exist_ok=True)
    if not os.path.exists(KEY):
        p = subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", TAG, "-f", KEY],
                           capture_output=True, text=True, timeout=30)
        if p.returncode:
            raise PveError("Couldn't make the hub's SSH key: " + (p.stderr or p.stdout).strip()[:200])
    with open(KEY + ".pub") as f:
        return " ".join(f.read().split()[:2]) + " " + TAG


def setup_text():
    """What to paste into the Proxmox host's shell (as root)."""
    line = f'command="/usr/local/sbin/titt-ct-updates",restrict {public_key()}'
    return ("install -d -m 700 /root/.ssh\n"
            "cat > /usr/local/sbin/titt-ct-updates <<'TITT_EOF'\n" + HOST_SCRIPT.rstrip("\n") + "\nTITT_EOF\n"
            "chmod 750 /usr/local/sbin/titt-ct-updates\n"
            # authorized_keys is a symlink into /etc/pve on clusters: rewrite the file it points to, never the link
            "AK=$(readlink -f /root/.ssh/authorized_keys); touch \"$AK\"\n"
            f"grep -v '{TAG}$' \"$AK\" > /tmp/titt-ak; cat /tmp/titt-ak > \"$AK\"; rm -f /tmp/titt-ak\n"
            f"echo '{line}' >> \"$AK\"\n"
            "echo 'Done. Now press \"Test and save\" on the hub.'\n")


# ------------------------------------------------------------------ talking to the host
def _ssh(conf, request, timeout, data=None):
    if not os.path.exists(KEY):
        public_key()
    cmd = ["ssh", "-F", "/dev/null", "-i", KEY, "-p", str(int(conf.get("port") or 22)),
           "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=10", "-o", "LogLevel=ERROR",
           "-o", "StrictHostKeyChecking=accept-new", "-o", f"UserKnownHostsFile={KNOWN}",
           "-o", "ServerAliveInterval=30", f"root@{conf['addr']}", request]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           **({"input": data} if data is not None else {"stdin": subprocess.DEVNULL}))
    except FileNotFoundError:
        raise PveError("The hub has no SSH client. Run: apt-get install openssh-client (the next hub update does it for you).")
    except subprocess.TimeoutExpired:
        raise PveError(f"The Proxmox host took longer than {timeout // 60} minutes to answer.")
    out = p.stdout
    if p.returncode == 255 or (p.returncode and not out.startswith(("TITT", "JOB", "STARTED", "BUSY", "ERR"))):
        err = (p.stderr or out).strip().splitlines()
        err = err[-1] if err else f"exit code {p.returncode}"
        if "timed out" in err or "No route to host" in err:
            err = (f"{err}. The hub can't reach port {conf.get('port') or 22} on {conf['addr']}. Check that SSH is allowed "
                   "from the hub (Proxmox > Datacenter / the node > Firewall, or the site's router/VPN) and that this is "
                   "the right address.")
        elif "Connection refused" in err:
            err = f"{err}. Nothing answers SSH on {conf['addr']}; is the SSH port right?"
        elif "Permission denied" in err:
            err = "the host didn't accept the hub's key. Paste the setup lines into the host's shell again."
        elif "REMOTE HOST IDENTIFICATION HAS CHANGED" in (p.stderr or "") or "Host key verification failed" in err:
            err = ("the host's SSH identity changed since the hub first connected (reinstalled?). "
                   "Press Forget, then set it up again.")
        raise PveError(f"Couldn't log in to the Proxmox host: {err[:300]}")
    if out.startswith("ERR"):
        raise PveError("The Proxmox host said: " + out[4:].strip()[:200])
    return out


def _parse_pkgs(pm, lines):
    pkgs, errs = [], []
    for ln in lines:
        if ln.startswith("!! "):
            errs.append(ln[3:])
            continue
        if pm == "apt":
            m = re.match(r"^(\S+?)/(\S+)\s+(\S+)\s+\S+\s+\[upgradable from: ([^\]]+)\]", ln)
            if m:
                pkgs.append({"name": m.group(1), "to": m.group(3), "from": m.group(4), "security": "security" in m.group(2)})
        elif pm == "apk":
            m = re.match(r"^(.+?)-(\d\S*-r\d+)\s+<\s+(\S+)", ln)
            if m:
                pkgs.append({"name": m.group(1), "from": m.group(2), "to": m.group(3), "security": False})
        elif pm == "dnf":
            m = re.match(r"^(\S+)\.(\w+)\s+(\S+)\s+(\S+)\s*$", ln)
            if m and not ln.startswith(("Obsoleting", "Last metadata", "Security:")):
                pkgs.append({"name": m.group(1), "from": "", "to": m.group(3), "security": False})
    return pkgs, errs


def parse_check(out):
    cts, cur = {}, None
    for ln in out.splitlines():
        if ln.startswith("== "):
            p = ln.split()
            cur = p[1]
            cts[cur] = {"pm": p[2] if len(p) > 2 else "?", "reboot": len(p) > 3 and p[3] == "1", "lines": []}
        elif ln.startswith("| ") and cur:
            cts[cur]["lines"].append(ln[2:])
        elif ln == "|" and cur:
            continue
    for c in cts.values():
        c["pkgs"], errs = _parse_pkgs(c["pm"], c.pop("lines"))
        if errs:
            c["error"] = "; ".join(errs)[:300]
    return cts


KERNEL_PKG = re.compile(r"^(proxmox-kernel|pve-kernel|linux-image)-\d")


def parse_host_check(out):
    """host-check (script 5): {"pve", "pkgs", "remove", "kernel": {running, newest}, "reboot", "new_kernel", "guests", "error"}."""
    h = {"pkgs": [], "remove": [], "pve": "", "guests": [0, 0]}
    errs = []
    for ln in out.splitlines():
        if ln.startswith("PVE "):
            h["pve"] = ln[4:].strip()
        elif ln.startswith("!! "):
            errs.append(ln[3:].strip())
        elif ln.startswith("KERNEL "):
            p = ln.split()
            h["kernel"] = {"running": p[1] if len(p) > 1 else "", "newest": p[2] if len(p) > 2 and p[2] != "-" else ""}
            h["reboot_flag"] = len(p) > 3 and p[3] == "1"
        elif ln.startswith("GUESTS "):
            p = ln.split()
            h["guests"] = [int(x) if x.isdigit() else 0 for x in p[1:3]]
        elif ln.startswith("| Inst "):
            # Inst libssl3 [3.0.11-1~deb12u2] (3.0.15-1~deb12u1 Debian-Security:12/stable-security [amd64])
            m = re.match(r"^\| Inst (\S+)(?: \[([^\]]*)\])? \((\S+) ([^\[)]*)", ln)
            if m:
                h["pkgs"].append({"name": m.group(1), "from": m.group(2) or "", "to": m.group(3),
                                  "security": "security" in m.group(4).lower(), "new": not m.group(2)})
        elif ln.startswith("| Remv "):
            h["remove"].append(ln.split()[2])
    if errs:
        h["error"] = "; ".join(errs)[:400]
        if "401" in h["error"] and "enterprise.proxmox.com" in h["error"]:
            h["error"] += (" (the Proxmox enterprise repository needs a subscription: in Proxmox > node > Updates > "
                           "Repositories, disable 'enterprise' and add 'No-Subscription')")
    h["new_kernel"] = any(KERNEL_PKG.match(p["name"]) for p in h["pkgs"])
    k = h.get("kernel") or {}
    h["reboot"] = bool(h.pop("reboot_flag", False) or (k.get("running") and k.get("newest") and k["running"] != k["newest"]))
    return h


def parse_vms(out):
    """VM lines from a full check (script 3): {id: {"os": ostype, "status": ..., "host": computer name or ""}}."""
    vms = {}
    for ln in out.splitlines():
        p = ln.split()
        if len(p) >= 4 and p[0] == "VM" and p[1].isdigit():
            host = p[4] if len(p) > 4 and p[4] != "-" else ""
            ips = [i for i in (p[5].split(",") if len(p) > 5 and p[5] != "-" else []) if re.fullmatch(r"[\d.]+", i)]
            vms[p[1]] = {"os": p[2], "status": p[3], "host": host, "ips": ips}
    return vms


def is_windows(ostype):
    """Proxmox ostype values for Windows: win11, win10, win8, win7, w2k8, w2k3, w2k, wvista, wxp."""
    return bool(re.match(r"^(win\d+|w2k\d*|wvista|wxp)$", ostype or ""))


def parse_status(out):
    job, cts, cur = "", {}, None
    for ln in out.splitlines():
        if ln.startswith("JOB "):
            job = ln[4:].strip()
        elif ln.startswith("== "):
            p = ln.split()
            cur = p[1]
            st = {"state": p[2] if len(p) > 2 else "?", "log": []}
            if st["state"] == "done" and len(p) >= 5:
                st.update(rc=int(p[3]) if p[3].lstrip("-").isdigit() else 1, at=int(p[4]) if p[4].isdigit() else 0,
                          snapshot="" if len(p) < 6 or p[5] == "-" else p[5])
            elif len(p) > 3 and p[3].isdigit():
                st["at"] = int(p[3])
            cts[cur] = st
        elif ln.startswith("| ") and cur:
            cts[cur]["log"].append(ln[2:])
    return job, cts


# ------------------------------------------------------------------ actions
def _conf_or_fail(cust, host):
    c = host_conf(cust, host)
    if not c:
        raise PveError(f"Update checks aren't set up for {host} yet.")
    return c


def setup(cust, host, addr, port, user):
    """Test the login and save. A failure is remembered so the card stays open with the address and the reason."""
    try:
        return _setup(cust, host, addr, port, user)
    except PveError as e:
        _edit_results(hkey(cust, host), lambda r: r.update(setup_error=str(e), setup_addr=(addr or "").strip()[:100],
                                                           setup_port=str(port or "22")[:5]))
        raise


def _setup(cust, host, addr, port, user):
    addr, port = (addr or "").strip(), str(port or "22").strip()
    if not ADDR_RE.match(addr):
        raise PveError("Type the Proxmox host's address (an IP address or name).")
    if not port.isdigit() or not 0 < int(port) < 65536:
        raise PveError("The SSH port should be a number (normally 22).")
    try:
        socket.getaddrinfo(addr, int(port))
    except (OSError, UnicodeError):
        raise PveError(f"The hub can't find '{addr}' by name. Type the host's IP address instead: it's the address you "
                       f"open Proxmox on (https://<address>:8006), or see {host} > System > Network in Proxmox.")
    c = {"addr": addr, "port": int(port)}
    out = _ssh(c, "hello", 30)
    m = re.match(r"TITT (\d+) (\S+)", out)
    if not m:
        raise PveError("The host answered, but not with the hub's script. Paste the setup lines again.")
    c.update(saved=time.time(), node=m.group(2), script=int(m.group(1)))
    os.makedirs(KDIR, mode=0o700, exist_ok=True)
    with open(LOCK, "a") as lk:
        fcntl.flock(lk, fcntl.LOCK_EX)
        allc = _load(CONF)
        allc[hkey(cust, host)] = c
        _save(CONF, allc)
        allr = _load(RESULTS)
        allr[hkey(cust, host)] = {}
        _save(RESULTS, allr)
    A.audit({"action": "pve-updates-setup", "customer": cust, "machine": host, "user": user, "result": f"ok ({addr})"})
    return f"Connected to {m.group(2)}. Checking its containers for updates now; this takes a minute or two."


def forget(cust, host, user):
    allc = _load(CONF)
    allc.pop(hkey(cust, host), None)
    _save(CONF, allc)
    allr = _load(RESULTS)
    allr.pop(hkey(cust, host), None)
    _save(RESULTS, allr)
    A.audit({"action": "pve-updates-forget", "customer": cust, "machine": host, "user": user, "result": "ok"})
    return (f"The hub no longer checks {host}. To take its access away on the host too, delete the line ending "
            f"'{TAG}' from /root/.ssh/authorized_keys and the file /usr/local/sbin/titt-ct-updates.")


def check(cust, host, ids=None):
    """Ask the host (all running containers, or just ids). Saves and returns the host's results."""
    c = _conf_or_fail(cust, host)
    try:
        out = _ssh(c, "check" + (f" {ids}" if ids else ""), 1500)
        m = re.match(r"TITT (\d+)", out)
        cts = parse_check(out)
        if "\nEND" not in out:
            raise PveError("The host stopped answering part-way through the check.")
    except PveError as e:
        def bad(r):
            r["error"], r["error_at"] = str(e), time.time()
            if not ids:
                r["tried_at"] = time.time()  # don't retry every 15 minutes; "at" stays the last GOOD check
        return _edit_results(hkey(cust, host), bad)

    def good(r):
        old = r.get("cts", {}) if ids else {}
        old.update(cts)
        r.update(cts=old, at=time.time() if not ids else r.get("at", time.time()), script=int(m.group(1)) if m else 0)
        if not ids and r["script"] >= 3:
            r["vms"] = parse_vms(out)
        r.pop("error", None)
    out = _edit_results(hkey(cust, host), good)
    if not ids and int(out.get("script") or 0) >= 5 and not out.get("host_job"):
        out = host_check(cust, host)
    return out


def host_check(cust, host):
    """What apt full-upgrade would install on the Proxmox host itself (script 5). Saved under results["host"]."""
    c = _conf_or_fail(cust, host)
    try:
        out = _ssh(c, "host-check", 900)
        if "\nEND" not in out:
            raise PveError("The host stopped answering part-way through the check.")
        h = parse_host_check(out)
    except PveError as e:
        h = dict(results(cust, host).get("host") or {}, error=str(e))
    h["at"] = time.time()
    return _edit_results(hkey(cust, host), lambda r: r.update(host=h))


def check_async(cust, host, ids=None):
    k = hkey(cust, host)
    with _busy_lock:
        if k in _busy:
            return False
        _busy.add(k)

    def run():
        try:
            check(cust, host, ids)
        except Exception:
            log.exception("container update check %s failed", k)
        finally:
            with _busy_lock:
                _busy.discard(k)
    threading.Thread(target=run, daemon=True).start()
    return True


def checking(cust, host):
    with _busy_lock:
        return hkey(cust, host) in _busy


def _queue(r):
    return [q for q in (r.get("queue") or []) if isinstance(q, dict) and q.get("id")]


def _start(cust, host, c, want, user, chained=False):
    """Ask the host to start one install job. Returns True, or "busy" when the host is already installing."""
    out = _ssh(c, "upgrade " + ",".join(want), 60)
    if out.startswith("BUSY"):
        return "busy"
    if not out.startswith("STARTED"):
        raise PveError("The host didn't start the job: " + out.strip()[:200])

    def mark(r):
        r["job"] = {"ids": want, "started": time.time(), "user": user, "chained": chained}
        r["queue"] = [q for q in _queue(r) if q["id"] not in want]
        r.pop("queue_error", None)
    _edit_results(hkey(cust, host), mark)
    A.audit({"action": "pve-updates-install", "customer": cust, "machine": host, "user": user,
             "result": ("started from the queue: CT " if chained else "started: CT ") + ", ".join(want)})
    return True


def install(cust, host, ids, user):
    """Start installing updates in the given containers ("all" = every container with updates waiting).
    Hub 2.60.2: while the host is busy with another install, the containers are queued instead and start
    on their own, one after another, when it finishes."""
    c = _conf_or_fail(cust, host)
    r = results(cust, host)
    job = r.get("job") or {}
    host_busy = bool(r.get("host_job"))
    busy_ids = set(job.get("ids", [])) | {q["id"] for q in _queue(r)}
    have = {i for i, x in r.get("cts", {}).items() if x.get("pkgs")}
    want = sorted(have - busy_ids, key=int) if ids == "all" else [i for i in str(ids).split(",") if i]
    if not want:
        raise PveError("Every container with updates is already installing or queued." if busy_ids and ids == "all"
                       else "No container has updates waiting.")
    if not IDS_RE.match(",".join(want)) or not set(want) <= set(r.get("cts", {})):
        raise PveError("Unknown container.")
    want = [i for i in want if i not in busy_ids]
    if not want:
        return "That container is already installing or queued."
    n = len(want)
    if not job and not host_busy:
        started = _start(cust, host, c, want, user)
        if started is True:
            return (f"Installing updates in {n} container{'s' if n != 1 else ''} on {host}, one at a time, with a snapshot of each first. "
                    "This page shows the progress; nothing restarts.")

    def add(x):
        x["queue"] = _queue(x) + [{"id": i, "user": user, "at": time.time()} for i in want]
    _edit_results(hkey(cust, host), add)
    A.audit({"action": "pve-updates-install", "customer": cust, "machine": host, "user": user,
             "result": "queued: CT " + ", ".join(want)})
    return (f"Queued CT {', '.join(want)} on {host}. "
            + ("It starts on its own" if n == 1 else "They start on their own, one at a time,")
            + " when the install that is running now has finished.")


def _start_host(cust, host, c, user):
    out = _ssh(c, "host-upgrade", 120)
    if out.startswith("BUSY"):
        return "busy"
    if not out.startswith("STARTED"):
        raise PveError("The host didn't start the job: " + out.strip()[:200])

    def mark(r):
        r["host_job"] = {"started": time.time(), "user": user}
        r.pop("host_queued", None)
        r.pop("queue_error", None)
    _edit_results(hkey(cust, host), mark)
    A.audit({"action": "pve-host-updates-install", "customer": cust, "machine": host, "user": user, "result": "started"})
    return True


def host_install(cust, host, user):
    """Install updates on the Proxmox host itself (apt full-upgrade). Never restarts the host. Queued while busy."""
    c = _conf_or_fail(cust, host)
    r = results(cust, host)
    h = r.get("host") or {}
    if not h.get("pkgs"):
        raise PveError("The host has no updates waiting.")
    core = [x for x in h.get("remove", []) if re.match(r"^(proxmox-ve|pve-|qemu-server|libpve-)", x)]
    if core:
        raise PveError(f"This upgrade would remove Proxmox packages ({', '.join(core)}). Install it by hand instead.")
    if r.get("host_job") or r.get("host_queued"):
        return "The host's own updates are already installing or queued."
    if not r.get("job") and not _queue(r):
        if _start_host(cust, host, c, user) is True:
            return (f"Installing {len(h['pkgs'])} update(s) on {host} itself (apt full-upgrade). Containers and VMs keep "
                    "running and the host is not restarted. This page shows the progress.")
    _edit_results(hkey(cust, host), lambda x: x.update(host_queued={"user": user, "at": time.time()}))
    A.audit({"action": "pve-host-updates-install", "customer": cust, "machine": host, "user": user, "result": "queued"})
    return f"Queued the updates for {host} itself. They start on their own once the container installs have finished."


def host_unqueue(cust, host, user):
    _edit_results(hkey(cust, host), lambda x: x.pop("host_queued", None))
    A.audit({"action": "pve-host-updates-unqueue", "customer": cust, "machine": host, "user": user, "result": "ok"})
    return f"The updates for {host} itself are no longer queued. Nothing was installed."


def poll_host(cust, host):
    """Follow the host's own install job; when it ends, record it, check the host again and start any queue."""
    r = results(cust, host)
    job = r.get("host_job")
    c = host_conf(cust, host)
    if not job or not c:
        return r
    try:
        out = _ssh(c, "host-status", 60)
        state, sts = parse_status(out)
    except PveError as e:
        if time.time() - job.get("started", 0) > 6 * 3600:
            _edit_results(hkey(cust, host), lambda x: (x.pop("host_job", None),
                                                      x.update(last_host_job={"error": str(e), "at": time.time()})))
        return results(cust, host)
    me = sts.get("host", {})
    if state in ("active", "activating", "reloading") or me.get("state") in ("queued", "running") and \
            time.time() - job.get("started", 0) < 120:
        return _edit_results(hkey(cust, host), lambda x: x.get("host_job") and x["host_job"].update(progress=me))

    def finish(x):
        x.pop("host_job", None)
        x["last_host_job"] = {"started": job["started"], "at": time.time(), "user": job.get("user", ""), **me}
    _edit_results(hkey(cust, host), finish)
    ok = me.get("state") == "done" and me.get("rc") == 0
    A.audit({"action": "pve-host-updates-install", "customer": cust, "machine": host, "user": job.get("user", ""),
             "result": "finished ok" if ok else f"failed (exit {me.get('rc')})"})
    host_check(cust, host)
    start_queued(cust, host)
    return results(cust, host)


def unqueue(cust, host, ids, user):
    """Take containers back out of the queue (before they have started)."""
    gone = [i for i in str(ids).split(",") if i]

    def rm(x):
        x["queue"] = [q for q in _queue(x) if q["id"] not in gone]
    _edit_results(hkey(cust, host), rm)
    A.audit({"action": "pve-updates-unqueue", "customer": cust, "machine": host, "user": user,
             "result": "removed from the queue: CT " + ", ".join(gone)})
    return f"CT {', '.join(gone)} taken out of the queue. Nothing was installed there."


def start_queued(cust, host):
    """Start the queued containers as one job, if the host isn't busy. Drops ones that no longer need updates."""
    c = host_conf(cust, host)
    r = results(cust, host)
    q = _queue(r)
    if not c or r.get("job") or r.get("host_job"):
        return False
    if not q:
        return r.get("host_queued") and _start_host(cust, host, c, r["host_queued"].get("user", "")) is True
    cts = r.get("cts", {})
    want = [x["id"] for x in q if cts.get(x["id"], {}).get("pkgs")]
    if not want:
        _edit_results(hkey(cust, host), lambda x: x.pop("queue", None))
        return False
    users = ", ".join(dict.fromkeys(x.get("user", "") for x in q if x["id"] in want and x.get("user")))
    try:
        return _start(cust, host, c, want, users, chained=True) is True
    except PveError as e:
        _edit_results(hkey(cust, host), lambda x: x.update(queue_error=str(e)))
        log.warning("couldn't start queued container updates on %s: %s", host, e)
        return False


def poll(cust, host):
    """Follow a running install job. When it ends, record the outcome and check those containers again."""
    r = results(cust, host)
    if r.get("host_job"):
        return poll_host(cust, host)
    job = r.get("job")
    if not job:
        if _queue(r) or r.get("host_queued"):
            start_queued(cust, host)
            return results(cust, host)
        return r
    c = host_conf(cust, host)
    if not c:
        return r
    try:
        state, sts = parse_status(_ssh(c, "status", 60))
    except PveError as e:
        if time.time() - job.get("started", 0) > 6 * 3600:
            _edit_results(hkey(cust, host), lambda x: (x.pop("job", None), x.update(last_job={"error": str(e), "at": time.time()})))
        return results(cust, host)
    mine = {i: sts.get(i, {}) for i in job["ids"]}

    def upd(x):
        if x.get("job"):
            x["job"]["progress"] = mine
    if state in ("active", "activating", "reloading") or (
            any(m.get("state") in ("queued", "running") for m in mine.values()) and time.time() - job.get("started", 0) < 120):
        return _edit_results(hkey(cust, host), upd)     # just started: systemd may not show the job as active yet (as poll_host)

    def finish(x):
        x.pop("job", None)
        prev = x.get("last_job") or {}
        if job.get("chained") and not prev.get("error") and prev.get("ids"):
            # started from the queue: keep the earlier containers' results in "Last install" too
            ids = [i for i in prev["ids"] if i not in job["ids"]] + job["ids"]
            cts = {**{i: v for i, v in prev.get("cts", {}).items() if i not in job["ids"]}, **mine}
            x["last_job"] = {"ids": ids, "started": prev.get("started", job["started"]), "at": time.time(),
                             "user": job.get("user", ""), "cts": cts}
        else:
            x["last_job"] = {"ids": job["ids"], "started": job["started"], "at": time.time(), "user": job.get("user", ""), "cts": mine}
    _edit_results(hkey(cust, host), finish)
    ok = [i for i, s in mine.items() if s.get("state") == "done" and s.get("rc") == 0]
    bad = [i for i in job["ids"] if i not in ok]
    A.audit({"action": "pve-updates-install", "customer": cust, "machine": host, "user": job.get("user", ""),
             "result": f"finished: {len(ok)} ok" + (f", failed CT {', '.join(bad)}" if bad else "")})
    out = check(cust, host, ",".join(job["ids"]))
    if _queue(out) or out.get("host_queued"):
        start_queued(cust, host)
        return results(cust, host)
    return out


_last_poll = {}


def poll_async(cust, host, every=20):
    k = hkey(cust, host)
    if time.time() - _last_poll.get(k, 0) < every:
        return
    _last_poll[k] = time.time()
    with _busy_lock:
        if k in _busy:
            return
        _busy.add(k)

    def run():
        try:
            poll(cust, host)
        except Exception:
            log.exception("container update poll %s failed", k)
        finally:
            with _busy_lock:
                _busy.discard(k)
    threading.Thread(target=run, daemon=True).start()


# ------------------------------------------------------------------ script 6: keeping the host script current
def self_update(cust, host):
    """Send this hub's host script to a host that runs an older one (6 or newer: older ones can't take it, they need
    one paste). Returns a short message, or "" when there was nothing to do."""
    c = _conf_or_fail(cust, host)
    have = int(results(cust, host).get("script") or c.get("script") or 0)
    if have >= SCRIPT_VER or have < 6:
        return ""
    import hashlib
    sha = hashlib.sha256(HOST_SCRIPT.encode()).hexdigest()
    out = _ssh(c, f"self-update {sha}", 60, data=HOST_SCRIPT)
    m = re.match(r"TITT (\d+) \S+ updated", out)
    if not m:
        raise PveError("The host didn't take the new script: " + out.strip()[:200])
    _edit_results(hkey(cust, host), lambda r: r.update(script=int(m.group(1))))
    A.audit({"action": "pve-script-update", "customer": cust, "machine": host, "user": "hub",
             "result": f"script {have} -> {m.group(1)}"})
    return f"{host}: hub script updated from {have} to {m.group(1)}"


def find_prom(cust, host):
    """[{"ct", "name", "ips", "helper"}]: running containers on this host that hold a Prometheus (script 6)."""
    c = _conf_or_fail(cust, host)
    out = _ssh(c, "find-prom", 120)
    if "\nEND" not in out:
        raise PveError("The host stopped answering part-way through.")
    res = []
    for ln in out.splitlines():
        p = ln.split()
        if len(p) >= 4 and p[0] == "PROM" and p[1].isdigit():
            res.append({"ct": p[1], "name": p[2], "ips": [] if p[3] == "-" else p[3].split(","),
                        "helper": p[4] if len(p) > 4 else ""})
    return res


def site_helper(cust, host, ctid, kit):
    """Install the site helper in container ctid. kit: tar.gz bytes. Returns the host's output lines."""
    import base64
    import hashlib
    c = _conf_or_fail(cust, host)
    if not str(ctid).isdigit():
        raise PveError("bad container id")
    out = _ssh(c, f"site-helper {ctid} {hashlib.sha256(kit).hexdigest()}", 1000, data=base64.b64encode(kit).decode())
    if "\nEND" not in out:
        raise PveError("The host stopped answering part-way through the install.")
    lines = [ln[2:] for ln in out.splitlines() if ln.startswith("| ")]
    if not any(ln.startswith("TITT-SITE installed") for ln in lines):
        raise PveError("The helper didn't install: " + " / ".join(lines[-4:])[:400])
    return lines


def due():
    """watchers.py: check hosts not checked for 6 hours, follow install jobs."""
    done = []
    for k, c in _load(CONF).items():
        cust, host = k.split("|", 1)
        try:      # hub 2.69.0: hosts on script 6+ get newer scripts without a paste
            m = self_update(cust, host)
            if m:
                done.append(m)
        except Exception as e:
            log.warning("host script update %s failed: %s", k, e)
        r = results(cust, host)
        try:
            if r.get("job"):
                poll(cust, host)
            elif r.get("host_job"):
                poll_host(cust, host)
            elif _queue(r) or r.get("host_queued"):
                start_queued(cust, host)
            elif time.time() - max(r.get("at", 0), r.get("tried_at", 0)) >= EVERY - 300:
                r = check(cust, host)
                done.append(f"{host}: " + (r.get("error") or f"{sum(1 for x in r.get('cts', {}).values() if x.get('pkgs'))} with updates"))
        except Exception:
            log.exception("container updates %s failed", k)
    return done


def summary(cust):
    """[(host, containers with updates, security packages)] for Today / chat."""
    out = []
    for k in _load(CONF):
        c, host = k.split("|", 1)
        if c != cust:
            continue
        cts = results(c, host).get("cts", {})
        n = sum(1 for x in cts.values() if x.get("pkgs"))
        s = sum(1 for x in cts.values() for p in x.get("pkgs", []) if p.get("security"))
        out.append((host, n, s))
    return out


# ------------------------------------------------------------------ web page bits (used by the Overview's guest cards)
def _age(t):
    s = time.time() - (t or 0)
    return "just now" if s < 90 else f"{int(s // 60)} min ago" if s < 3600 else f"{int(s // 3600)}h ago" if s < 86400 else f"{int(s // 86400)}d ago"


def cell(cust, host, ctid, running, is_vm, csrf):
    """The Updates column for one guest."""
    if is_vm:
        return "<span class=muted title='Proxmox can only look inside containers, not VMs'>-</span>"
    r = results(cust, host)
    if not host_conf(cust, host) or not running:
        return "<span class=muted>-</span>"
    job = r.get("job") or {}
    if ctid in job.get("ids", []):
        st = (job.get("progress") or {}).get(ctid, {}).get("state", "queued")
        return f"<span class='badge'>{'installing...' if st == 'running' else 'done' if st == 'done' else 'waiting its turn'}</span>"
    queued = [q["id"] for q in _queue(r)]
    if ctid in queued:
        return (f"<span class='badge' title='Starts on its own when the install that is running now has finished'>queued</span> "
                f"<form method=post action=/actions/pve-updates style='display:inline'>"
                f"<input type=hidden name=csrf value='{csrf}'><input type=hidden name=op value=unqueue><input type=hidden name=c value='{esc(cust)}'>"
                f"<input type=hidden name=host value='{esc(host)}'><input type=hidden name=ids value='{esc(ctid)}'>"
                "<button class=sec style='padding:2px 8px;font-size:12px'>Take out of queue</button></form>")
    x = r.get("cts", {}).get(ctid)
    if not x:
        return "<span class=muted title='Not checked yet'>-</span>"
    rb = " <span class='badge warn' title='Restart the container to finish an update'>restart</span>" if x.get("reboot") else ""
    if x.get("error") and not x.get("pkgs"):
        return f"<span class='badge' title='{esc(x['error'])}'>couldn't check</span>" + rb
    pk = x.get("pkgs") or []
    if not pk and r.get("error"):     # the last check failed: this is only what the previous good one found
        return (f"<span class=badge title='The last check failed. This is from the check before, {esc(_age(r.get('at')))}'>"
                f"up to date at the last good check</span>") + rb
    if not pk:
        return "<span class='badge ok'>up to date</span>" + rb
    sec = sum(1 for p in pk if p.get("security"))
    title = "\n".join(f"{p['name']} {p.get('from', '')} -> {p['to']}{' (security)' if p.get('security') else ''}" for p in pk[:40])
    title += f"\n... and {len(pk) - 40} more" if len(pk) > 40 else ""
    # hub 2.60.2: while another install runs, the button queues this one instead of disappearing
    busy = job or r.get("host_job")
    q = (f"Queue {len(pk)} update(s) in CT {ctid}? It starts on its own when the install that is running now has finished. "
         "A snapshot is taken first where the storage allows. Nothing restarts.") if busy else \
        f"Install {len(pk)} update(s) in CT {ctid}? A snapshot is taken first where the storage allows. Nothing restarts."
    btn = (f"<form method=post action=/actions/pve-updates style='display:inline' onsubmit=\"return confirm({esc(json.dumps(q))})\">"
           f"<input type=hidden name=csrf value='{csrf}'><input type=hidden name=op value=install><input type=hidden name=c value='{esc(cust)}'>"
           f"<input type=hidden name=host value='{esc(host)}'><input type=hidden name=ids value='{esc(ctid)}'>"
           f"<button class=sec style='padding:2px 8px;font-size:12px'>{'Queue' if busy else 'Install'}</button></form>")
    return (f"<span class='badge {'bad' if sec else 'warn'}' title='{esc(title)}'>{len(pk)} update{'s' if len(pk) != 1 else ''}"
            f"{f' ({sec} security)' if sec else ''}</span> {btn}{rb}")


def footer(cust, host, default_addr, csrf):
    """Below the guests table: when last checked, Check now, Install all, last job; or how to set it up."""
    hid = esc(host)
    hidden = (f"<input type=hidden name=csrf value='{csrf}'><input type=hidden name=c value='{esc(cust)}'>"
              f"<input type=hidden name=host value='{hid}'>")
    c = host_conf(cust, host)
    if not c:
        try:
            paste = setup_text()
        except Exception as e:
            return f"<p class=muted>Container update checks: {esc(e)}</p>"
        pid = "pvecode-" + re.sub(r"[^a-z0-9]+", "-", f"{cust}-{host}".lower())
        r = results(cust, host)
        err = r.get("setup_error", "")
        addr = r.get("setup_addr") or default_addr or ""
        port = r.get("setup_port") or "22"
        errhtml = f"<div class='notice err'>Last try: {esc(err)}</div>" if err else ""
        return f"""<details style='margin-top:10px'{' open' if err else ''}><summary>Check these containers for updates</summary>{errhtml}
<p class=muted>Nothing is installed in the containers. The hub logs in to this Proxmox host with its own key, which can only run one
small script; that script uses Proxmox's <code>pct exec</code> to ask each container's apt, apk or dnf what it would update.</p>
<p><b>1.</b> In Proxmox, open <b>{hid} &gt; Shell</b> and paste this (all of it):</p>
<textarea id='{pid}' readonly rows=6 style='width:100%;font-family:monospace;font-size:11px'>{esc(paste)}</textarea>
<button type=button class=sec onclick="navigator.clipboard.writeText(document.getElementById('{pid}').value);this.textContent='Copied'">Copy</button>
<form method=post action=/actions/pve-updates style='margin-top:10px'>{hidden}<input type=hidden name=op value=setup>
<p><b>2.</b> The host's IP address (the one you open Proxmox on): <input name=addr value='{esc(addr)}' placeholder='e.g. 10.0.80.5' size=18 required>
SSH port <input name=port value='{esc(port)}' size=4> <button>Test and save</button></p></form></details>"""
    r = results(cust, host)
    if r.get("job") or _queue(r) or r.get("host_job") or r.get("host_queued"):
        poll_async(cust, host)
    parts = []
    if checking(cust, host) and not r.get("job") and not r.get("host_job"):
        parts.append("<b>Checking for updates now...</b> refresh in a minute.")
    elif r.get("at"):
        parts.append(f"Updates last checked successfully {_age(r['at'])}.")
    else:
        parts.append("Not checked yet.")
    if r.get("error"):
        parts.append(f"<span class='badge bad'>last check failed</span> <span class=muted>{esc(r['error'])}</span>")
    if (r.get("script") or c.get("script") or 0) < SCRIPT_VER:
        try:
            paste = esc(setup_text())
        except Exception:
            paste = ""
        parts.append("<details style='display:inline'><summary><span class='badge warn'>update the script on the host</span></summary>"
                     "<p class=muted>The new script keeps itself up to date from the hub, so this is the last time you "
                     "paste it. It also lets the hub look after the site's Prometheus container (Customer &gt; Agents &gt; "
                     "Site setup), checks the Proxmox host itself for updates, and tells the hub the VMs' addresses so it "
                     "notices when one changes.</p>"
                     f"<p class=muted>Paste this into {hid} &gt; Shell (same as setting up; safe to repeat):</p>"
                     f"<textarea readonly rows=4 style='width:100%;font-family:monospace;font-size:11px' onclick='this.select()'>{paste}</textarea></details>")
    job = r.get("job")
    queued = [q["id"] for q in _queue(r)]
    waiting = sorted((i for i, x in r.get("cts", {}).items() if x.get("pkgs") and i not in queued
                      and i not in (job or {}).get("ids", [])), key=int)
    btns = ""
    if job:
        prog = job.get("progress") or {}
        nd = sum(1 for i in job["ids"] if prog.get(i, {}).get("state") == "done")
        parts.append(f"<b>Installing updates</b> in CT {esc(', '.join(job['ids']))}: {nd} of {len(job['ids'])} done "
                     f"(started {_age(job['started'])}). The page updates as it goes.")
    if queued:
        parts.append(f"<b>Queued next:</b> CT {esc(', '.join(queued))}, started on their own when the host is free.")
    if r.get("queue_error"):
        parts.append(f"<span class='badge bad'>couldn't start the queue</span> <span class=muted>{esc(r['queue_error'])}</span>")
    if job or queued or r.get("host_job") or r.get("host_queued"):
        if waiting:
            conf = f"Queue updates in {len(waiting)} more container(s) on {host} (CT {', '.join(waiting)})? They start on their own, one at a time, when the install that is running now has finished. Nothing restarts."
            btns += (f"<form method=post action=/actions/pve-updates style='display:inline' onsubmit=\"return confirm({esc(json.dumps(conf))})\">"
                     f"{hidden}<input type=hidden name=op value=install><input type=hidden name=ids value=all>"
                     f"<button>Queue the rest ({len(waiting)} container{'s' if len(waiting) != 1 else ''})</button></form> ")
    else:
        btns += (f"<form method=post action=/actions/pve-updates style='display:inline'>{hidden}<input type=hidden name=op value=check>"
                 "<button class=sec>Check now</button></form> ")
        if waiting:
            conf = f"Install updates in {len(waiting)} container(s) on {host} (CT {', '.join(waiting)}), one at a time? A snapshot of each is taken first where the storage allows. Nothing restarts."
            btns += (f"<form method=post action=/actions/pve-updates style='display:inline' onsubmit=\"return confirm({esc(json.dumps(conf))})\">"
                     f"{hidden}<input type=hidden name=op value=install><input type=hidden name=ids value=all>"
                     f"<button>Install all updates ({len(waiting)} container{'s' if len(waiting) != 1 else ''})</button></form> ")
    lj = r.get("last_job")
    last = ""
    if lj and not job:
        if lj.get("error"):
            last = f"<p class=muted>Last install: couldn't follow it ({esc(lj['error'])}). See /var/log/titt-ct-updates on the host.</p>"
        else:
            rows = []
            for i in lj.get("ids", []):
                s = lj.get("cts", {}).get(i, {})
                ok = s.get("state") == "done" and s.get("rc") == 0
                snap = f", snapshot {esc(s['snapshot'])}" if s.get("snapshot") else ", no snapshot"
                oom = any("OUT OF MEMORY" in x or "killed by signal (Killed)" in x for x in s.get("log", []))   # dpkg-deb OOM-killed (2.64.1)
                if oom:
                    snap += (" <span class='badge bad'>ran out of memory</span> <span class=muted>give the container more memory "
                             "for the update (Proxmox &gt; Resources &gt; Memory, it can go back afterwards), then Install again</span>")
                rows.append(f"<li>CT {esc(i)}: <span class='badge {'ok' if ok else 'bad'}'>{'done' if ok else 'failed'}</span>"
                            f"<span class=muted>{snap}</span><pre style='font-size:11px;white-space:pre-wrap;margin:4px 0'>{esc(chr(10).join(s.get('log', [])[-(30 if s.get('rc') else 8):]))}</pre></li>")
            nbad = sum(1 for i in lj.get("ids", []) if not (lj.get("cts", {}).get(i, {}).get("state") == "done" and lj["cts"][i].get("rc") == 0))
            last = (f"<details{' open' if nbad else ''}><summary>Last install, {_age(lj.get('at'))}: "
                    f"{len(lj.get('ids', [])) - nbad} done{f', {nbad} failed' if nbad else ''}</summary><ul>{''.join(rows)}</ul>"
                    "<p class=muted>Full logs on the host in /var/log/titt-ct-updates. To undo, roll a container back to its "
                    "titt_before_update snapshot in Proxmox.</p></details>")
    forget_f = (f"<form method=post action=/actions/pve-updates style='display:inline' onsubmit=\"return confirm({esc(json.dumps(f'Stop checking {host} for container updates?'))})\">"
                f"{hidden}<input type=hidden name=op value=forget><button class=sec style='font-size:12px;padding:2px 8px'>Forget</button></form>")
    what = "containers and the host itself" if int(r.get("script") or 0) >= 5 else "containers only"
    return (f"<div style='margin-top:10px'><p class=muted style='margin:0 0 6px'>{' '.join(parts)} "
            f"Checked every 6 hours, {what} (via {esc(c.get('addr', ''))}).</p>{btns}{forget_f}{last}"
            f"{host_part(cust, host, r, hidden)}</div>")


def host_part(cust, host, r, hidden):
    """The Proxmox host's own updates (script 5): count, kernel/restart warning, Install (or Queue), last run."""
    h = r.get("host")
    hj, hq = r.get("host_job"), r.get("host_queued")
    if not h and not hj:
        return ""
    pk = (h or {}).get("pkgs") or []
    sec = sum(1 for p in pk if p.get("security"))
    k = (h or {}).get("kernel") or {}
    out = [f"<b>{esc(host)} itself</b>" + (f" <span class=muted>({esc(h['pve'])})</span>" if (h or {}).get("pve") else "") + ": "]
    if hj:
        prog = (hj.get("progress") or {}).get("state", "queued")
        out.append(f"<span class=badge>{'installing...' if prog == 'running' else 'starting...'}</span> "
                   f"<span class=muted>apt full-upgrade, started {_age(hj['started'])}. Containers and VMs keep running. "
                   "If the hub itself runs on this host, this page may stop answering for a moment while Proxmox's own "
                   "services restart; the install carries on.</span>")
    elif h.get("error") and not pk:
        out.append(f"<span class='badge bad'>couldn't check</span> <span class=muted>{esc(h['error'])}</span>")
    elif not pk:
        out.append("<span class='badge ok'>up to date</span>")
    else:
        title = "\n".join(f"{p['name']} {p.get('from') or '(new)'} -> {p['to']}{' (security)' if p.get('security') else ''}" for p in pk[:40])
        title += f"\n... and {len(pk) - 40} more" if len(pk) > 40 else ""
        out.append(f"<span class='badge {'bad' if sec else 'warn'}' title='{esc(title)}'>{len(pk)} update{'s' if len(pk) != 1 else ''}"
                   f"{f' ({sec} security)' if sec else ''}</span>")
        if h.get("new_kernel"):
            out.append(" <span class='badge warn' title='A restart of the host is needed to start using it'>new kernel</span>")
        if h.get("error"):
            out.append(f" <span class=muted>(last check: {esc(h['error'])})</span>")
    if h and h.get("reboot") and not hj:
        g = h.get("guests") or [0, 0]
        out.append(f" <span class='badge warn'>restart needed</span> <span class=muted>running kernel {esc(k.get('running', '?'))}, "
                   f"newest installed {esc(k.get('newest', '?'))}. The hub never restarts a Proxmox host. Restart it yourself "
                   f"at a quiet time (Proxmox &gt; {esc(host)} &gt; Reboot): that stops its {g[0]} running container(s) and "
                   f"{g[1]} VM(s) for a few minutes, including the hub if it runs here.</span>")
    btn = ""
    core = [x for x in (h or {}).get("remove", []) if re.match(r"^(proxmox-ve|pve-|qemu-server|libpve-)", x)]
    if hq:
        btn = (f"<span class=badge>queued</span> <span class=muted>starts on its own after the container installs.</span> "
               f"<form method=post action=/actions/pve-updates style='display:inline'>{hidden}<input type=hidden name=op value=host-unqueue>"
               "<button class=sec style='padding:2px 8px;font-size:12px'>Take out of queue</button></form>")
    elif core:
        btn = (f"<div class='notice err'>This upgrade would <b>remove</b> Proxmox packages ({esc(', '.join(core))}), which usually "
               "means the host's package sources are wrong. The hub won't install it. Check Proxmox &gt; node &gt; Updates &gt; "
               "Repositories, then run <code>apt full-upgrade</code> in the host's Shell and read what it says.</div>")
    elif pk and not hj:
        busy = r.get("job") or _queue(r)
        conf = (f"{'Queue' if busy else 'Install'} {len(pk)} update(s) on the Proxmox host {host} itself (apt full-upgrade, as Proxmox recommends)? "
                + ("They start on their own once the container installs have finished. " if busy else "")
                + "Containers and VMs keep running and the host is NOT restarted. "
                + ("A new kernel is included: it is only used after you restart the host yourself, at a quiet time. " if h.get("new_kernel") else "")
                + "If the hub runs on this host, its page may pause briefly while Proxmox's services restart.")
        btn = (f"<form method=post action=/actions/pve-updates style='display:inline' onsubmit=\"return confirm({esc(json.dumps(conf))})\">"
               f"{hidden}<input type=hidden name=op value=host-install>"
               f"<button class=sec style='padding:2px 8px;font-size:12px'>{'Queue host updates' if busy else 'Install host updates'}</button></form>")
    lh = r.get("last_host_job")
    last = ""
    if lh and not hj:
        if lh.get("error"):
            last = f"<p class=muted>Last host install: couldn't follow it ({esc(lh['error'])}). See /var/log/titt-ct-updates/host.log on the host.</p>"
        else:
            ok = lh.get("state") == "done" and lh.get("rc") == 0
            last = (f"<details{'' if ok else ' open'}><summary>Last host install, {_age(lh.get('at'))}: "
                    f"<span class='badge {'ok' if ok else 'bad'}'>{'done' if ok else 'failed'}</span></summary>"
                    f"<pre style='font-size:11px;white-space:pre-wrap;margin:4px 0'>{esc(chr(10).join(lh.get('log', [])[-(30 if not ok else 10):]))}</pre>"
                    "<p class=muted>Full log on the host in /var/log/titt-ct-updates/host.log.</p></details>")
    return f"<p style='margin:8px 0 4px'>{''.join(out)} {btn}</p>{last}"
