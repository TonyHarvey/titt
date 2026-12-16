"""Keep the hub safe from its own host (hub 2.57.0): Settings > Hub upkeep > Off-hub safety.

The hub runs as one container or VM on one Proxmox host. If that host dies, the hub can't tell you, and its nightly
backups (in /var/backups/monitoring-hub on the same disk) die with it. Two settings fix that, both from the web page:

* Outside watch: a free healthchecks.io check (or any URL that works the same way). The self-check pings it every
  5 minutes; when the pings stop, healthchecks.io emails you. Saved here it wins over HEARTBEAT_URL in config.env.
* Backup copy: after each nightly backup, the hub sends a copy over SSH to another machine (a second Proxmox host,
  a NAS with SSH, any Linux box). The hub's key there may only run a small receive script that saves hub-*.tar.gz
  files into one folder and keeps the newest 30, so the key can't be used for anything else.
  This replaces BACKUP_COPY_DIR for hubs in unprivileged containers, which can't mount a NAS share.

Settings: STATE_DIR/offsite.json (600, the hub's user). SSH key: STATE_DIR/offsite/id_ed25519 (made by the hub's user on
first use; hub_backup.py runs as root and reads it). Known host: STATE_DIR/offsite/known_hosts.
"""
import json
import logging
import os
import re
import subprocess
import time

import safefile
import store

STATE_DIR = os.environ.get("STATE_DIR", "/var/lib/alert-assistant")
FILE = os.path.join(STATE_DIR, "offsite.json")
KDIR = os.path.join(STATE_DIR, "offsite")
KEY = os.path.join(KDIR, "id_ed25519")
KNOWN = os.path.join(KDIR, "known_hosts")
TAG = "titt-hub-backup"
KEEP = 30
URL_RE = re.compile(r"^https://[A-Za-z0-9.-]{1,200}(:\d{1,5})?/[A-Za-z0-9/_.-]{1,200}$")
HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,200}$|^\[?[0-9A-Fa-f:]{2,45}\]?$")
USER_RE = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}$")
PATH_RE = re.compile(r"^/[A-Za-z0-9._/-]{1,200}$")
NAME_RE = re.compile(r"^hub-\d{8}-\d{4}\.tar\.gz$")
log = logging.getLogger("offsite")

# Saved on the other machine as /usr/local/bin/titt-backup-receive (or in the user's home). The hub's key runs only
# this, with the backup's file name as its one argument (SSH_ORIGINAL_COMMAND). POSIX sh: works on Debian, Proxmox,
# Synology/QNAP (busybox) and TrueNAS.
RECEIVE = r"""#!/bin/sh
# TITT hub backup receiver: saves one hub-*.tar.gz from stdin into the folder given, keeps the newest 30.
d="$1"; n="$SSH_ORIGINAL_COMMAND"
case "$n" in
  hub-[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]-[0-9][0-9][0-9][0-9].tar.gz) ;;
  *) echo "ERR not a hub backup name"; exit 1 ;;
esac
mkdir -p "$d" || { echo "ERR can't make $d"; exit 1; }
cat > "$d/.$n.part" && mv "$d/.$n.part" "$d/$n" || { rm -f "$d/.$n.part"; echo "ERR couldn't save (disk full?)"; exit 1; }
ls -1 "$d" | grep '^hub-[0-9]*-[0-9]*\.tar\.gz$' | sort -r | tail -n +31 | while read -r f; do rm -f -- "$d/$f"; done
echo "OK $n $(wc -c < "$d/$n")"
"""


class OffsiteError(Exception):
    pass


def conf():
    try:
        d = store.read(FILE)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _save(d):
    store.save(FILE, d, mode=0o600, indent=1)


# ------------------------------------------------------------------ outside watch
def heartbeat_url():
    """The URL the self-check pings: the page's setting, else HEARTBEAT_URL from config.env."""
    c = conf()
    if "heartbeat_url" in c:          # saved empty = off, even if config.env has one
        return c["heartbeat_url"]
    return os.environ.get("HEARTBEAT_URL", "").strip()


def heartbeat_source():
    return "page" if "heartbeat_url" in conf() else ("config.env" if os.environ.get("HEARTBEAT_URL", "").strip() else "")


# ------------------------------------------------------------------ backup copy
def copy_target():
    t = conf().get("copy") or {}
    return t if t.get("host") and t.get("path") else None


def public_key():
    """The hub's public key for backup copies, made on first use (by the hub's own user, so the page can show it)."""
    os.makedirs(KDIR, mode=0o700, exist_ok=True)
    if not os.path.exists(KEY):
        try:
            p = subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", TAG, "-f", KEY],
                               capture_output=True, text=True, timeout=30)
        except FileNotFoundError:
            raise OffsiteError("The hub has no SSH client: apt-get install openssh-client (the next hub update does it for you).")
        if p.returncode:
            raise OffsiteError("Couldn't make the hub's SSH key: " + (p.stderr or p.stdout).strip()[:200])
    with open(KEY + ".pub") as f:
        return " ".join(f.read().split()[:2]) + " " + TAG


def setup_text(t):
    """What to paste into a shell on the other machine, as the user the hub signs in as."""
    path = t["path"]
    line = f'command="sh $HOME/.titt-backup-receive {path}",restrict {public_key()}'
    return ("umask 077; mkdir -p ~/.ssh\n"
            "cat > ~/.titt-backup-receive <<'TITT_EOF'\n" + RECEIVE.rstrip("\n") + "\nTITT_EOF\n"
            f"mkdir -p '{path}'\n"
            # authorized_keys can be a symlink (Proxmox clusters keep root's in /etc/pve): write the file it points to
            "AK=$(readlink -f ~/.ssh/authorized_keys 2>/dev/null || echo ~/.ssh/authorized_keys); touch \"$AK\"\n"
            f"grep -v '{TAG}$' \"$AK\" > ~/.titt-ak; cat ~/.titt-ak > \"$AK\"; rm -f ~/.titt-ak\n"
            f"echo '{line}' >> \"$AK\"\n"
            "echo 'Done. Now press \"Back up now\" on the hub.'\n")


def send(path, t=None):
    """Copy one backup file to the other machine. Runs as root from hub_backup.py. Returns 'host:path/name'."""
    t = t or copy_target()
    if not t:
        raise OffsiteError("no backup copy set up")
    name = os.path.basename(path)
    if not NAME_RE.match(name):
        raise OffsiteError(f"unexpected backup name {name}")
    if not os.path.exists(KEY):
        raise OffsiteError("the hub's backup key is missing; open Settings > Hub upkeep and save the backup copy again")
    host = t["host"].strip("[]")
    cmd = ["ssh", "-F", "/dev/null", "-i", KEY, "-p", str(int(t.get("port") or 22)),
           "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=15", "-o", "LogLevel=ERROR",
           "-o", "StrictHostKeyChecking=accept-new", "-o", f"UserKnownHostsFile={KNOWN}", "-o", "ServerAliveInterval=30",
           f"{t.get('user') or 'root'}@{host}", name]
    try:
        with open(path, "rb") as f:
            p = subprocess.run(cmd, stdin=f, capture_output=True, text=True, timeout=1800)
    except FileNotFoundError:
        raise OffsiteError("the hub has no SSH client: apt-get install openssh-client")
    except subprocess.TimeoutExpired:
        raise OffsiteError(f"sending to {host} took over 30 minutes")
    out = (p.stdout or "").strip()
    if p.returncode or not out.startswith("OK "):
        err = (out if out.startswith("ERR") else (p.stderr or out).strip().splitlines()[-1:] or [f"exit code {p.returncode}"])
        err = err if isinstance(err, str) else err[0]
        if "Permission denied" in err:
            err += ". The hub's key isn't on that machine yet: run the setup lines from Settings > Hub upkeep there."
        elif "Host key verification failed" in err or "REMOTE HOST IDENTIFICATION HAS CHANGED" in err:
            err += f". That machine's identity changed. If that's expected (reinstalled), delete {KNOWN} on the hub."
        raise OffsiteError(f"copy to {host} failed: {err[:300]}")
    return f"{host}:{t['path'].rstrip('/')}/{name}"


# ------------------------------------------------------------------ web page
def action(q, user):
    """POST /actions/offsite. Returns the sentence to show."""
    op = q.get("op", "")
    c = conf()
    if op == "heartbeat":
        url = (q.get("url") or "").strip()
        if url and not URL_RE.match(url):
            raise ValueError("That doesn't look like a ping address. On healthchecks.io it's like https://hc-ping.com/1234abcd-....")
        c["heartbeat_url"] = url
        c.update(_by=user, _at=time.time())
        _save(c)
        if url:
            try:
                import requests
                requests.post(url, data="set up from the hub's page", timeout=10).raise_for_status()
                return "Saved, and a first ping got through. The self-check now pings it every 5 minutes."
            except Exception as e:
                return f"Saved, but the first ping didn't get through ({type(e).__name__}). Check the address."
        return "Outside watch turned off."
    if op == "heartbeat-env":
        c.pop("heartbeat_url", None)
        _save(c)
        return "Using HEARTBEAT_URL from config.env again."
    if op == "copy":
        host, user_, path = (q.get("host") or "").strip(), (q.get("user") or "root").strip(), (q.get("path") or "").strip().rstrip("/")
        try:
            port = int(q.get("port") or 22)
        except ValueError:
            port = 0
        if not HOST_RE.match(host):
            raise ValueError("Give the other machine's name or IP address.")
        if not USER_RE.match(user_):
            raise ValueError("That isn't a valid user name.")
        if not PATH_RE.match(path) or "/../" in path + "/" or "/./" in path + "/":
            raise ValueError("Give a full folder path, like /root/titt-hub-backups (letters, numbers, . _ - / only).")
        if not 0 < port < 65536:
            raise ValueError("The SSH port should be a number, usually 22.")
        c["copy"] = {"host": host, "port": port, "user": user_, "path": path}
        c.update(_by=user, _at=time.time())
        _save(c)
        public_key()
        return "Saved. Now paste the setup lines below into a shell on that machine, then press Back up now to test it."
    if op == "copy-off":
        c.pop("copy", None)
        _save(c)
        return "Backup copies turned off. Copies already on the other machine stay there."
    raise ValueError("Unknown request.")


def card(csrf, esc, since, backup_status):
    hid = f"<input type=hidden name=csrf value='{csrf}'><input type=hidden name=back value=hub>"
    c = conf()
    # outside watch
    url, src = heartbeat_url(), heartbeat_source()
    try:
        import selfcheck
        hb = selfcheck.heartbeat()
    except Exception:
        hb = {}
    if url:
        state = (f"<span class='badge ok'>on</span> Pinged every 5 minutes" + (" (address from config.env)" if src == "config.env" else "")
                 + (f"; last ping {since(hb.get('at'))}" + ("." if hb.get("ok") else f" <b>failed</b>: {esc(hb.get('error', ''))}")
                    if hb.get("at") else ". No ping yet: the self-check runs every 5 minutes.") )
    else:
        state = ("<span class='badge warn'>off</span> If this hub's Proxmox host loses power or locks up, nothing tells you: "
                 "the hub can't email about its own death.")
    shown = url if src == "page" else ""
    hb_form = (f"<form method=post action=/actions/offsite style='display:flex;gap:8px;flex-wrap:wrap'>{hid}<input type=hidden name=op value=heartbeat>"
               f"<input name=url class=fxi value='{esc(shown)}' placeholder='https://hc-ping.com/...' aria-label='Ping address' style='flex:2 1 300px'>"
               "<button>Save</button></form>")
    if src == "page" and os.environ.get("HEARTBEAT_URL", "").strip():
        hb_form += (f"<form method=post action=/actions/offsite style='display:inline'>{hid}<input type=hidden name=op value=heartbeat-env>"
                    "<button class=sec>Use config.env's address</button></form>")
    watch = f"""<h3>Outside watch</h3><p>{state}</p>
<details{'' if url else ' open'}><summary class=muted>{'Change the address' if url else 'Set it up (free, 2 minutes)'}</summary>
<ol class=muted><li>Make a free account at <b>healthchecks.io</b> and add a check. Period: <b>5 minutes</b>, grace: <b>10 minutes</b>.</li>
<li>Copy its ping address (https://hc-ping.com/...) and paste it here. Leave it empty and Save to turn it off.</li></ol>{hb_form}</details>"""
    # backup copy
    t = copy_target()
    lo = (backup_status or {}).get("last_ok") or {}
    last = (backup_status or {}).get("last") or {}
    if t:
        where = f"<code>{esc(t.get('user', 'root'))}@{esc(t['host'])}:{esc(t['path'])}</code>"
        if lo.get("offsite"):
            cs = f"<span class='badge ok'>on</span> Each night's backup is copied to {where}. Last copy {since(lo.get('at'))}."
        else:
            cs = f"<span class='badge warn'>not working yet</span> Copies go to {where}, but none has arrived yet."
        if last.get("offsite_error"):
            cs += f"<div class='notice err'>Last copy failed: {esc(last['offsite_error'])}</div>"
        try:
            paste = esc(setup_text(t))
        except OffsiteError as e:
            paste = esc(str(e))
        setup = (f"<details{'' if lo.get('offsite') else ' open'}><summary class=muted>Setup lines for {esc(t['host'])}</summary>"
                 f"<p class=muted>Paste these into a shell on {esc(t['host'])}, signed in as <b>{esc(t.get('user', 'root'))}</b>. They let the "
                 "hub's key save backups into that one folder and nothing else.</p>"
                 f"<pre style='white-space:pre-wrap;font-size:12px'>{paste}</pre></details>"
                 f"<form method=post action=/actions/offsite style='display:inline'>{hid}<input type=hidden name=op value=copy-off>"
                 "<button class=sec>Turn off</button></form>")
    else:
        cs = ("<span class='badge warn'>off</span> The backups are only on the hub's own disk, so a dead Proxmox disk loses the hub "
              "and its backups together.")
        setup = ""
    tv = t or {}
    form = (f"<form method=post action=/actions/offsite class=fxg style='display:flex;gap:8px;flex-wrap:wrap;align-items:end'>{hid}"
            "<input type=hidden name=op value=copy>"
            f"<label class=blk>Machine<br><input name=host class=fxi required value='{esc(tv.get('host', ''))}' placeholder='192.168.70.20'></label>"
            f"<label class=blk>User<br><input name=user class=fxi value='{esc(tv.get('user', 'root'))}' style='width:110px'></label>"
            f"<label class=blk>SSH port<br><input name=port class=fxi value='{esc(str(tv.get('port', 22)))}' style='width:70px'></label>"
            f"<label class=blk>Folder<br><input name=path class=fxi required value='{esc(tv.get('path', '/root/titt-hub-backups'))}' style='width:240px'></label>"
            "<button>Save</button></form>")
    copy = f"""<h3>Backup copy on another machine</h3><p>{cs}</p>{setup}
<details{'' if t else ' open'}><summary class=muted>{'Change where copies go' if t else 'Set it up'}</summary>
<p class=muted>Pick a machine that isn't the hub's own Proxmox host: another Proxmox host, a NAS with SSH turned on, or any Linux box.
The newest {KEEP} copies are kept there.</p>{form}</details>"""
    return f"<div class=card id=offsite><h2>Off-hub safety</h2>{watch}{copy}</div>"
