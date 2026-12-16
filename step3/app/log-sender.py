#!/usr/bin/env python3
"""TITT log sender (hub 2.62.0): sends this Linux machine's important journal lines to the hub, which keeps them in Loki.

Installed as the titt-logs service by the line on Settings > Hub upkeep > Logs and dashboards (the hub serves the
installer, with this file inside). Settings: /etc/titt-logs.json {url, customer, token, pin}. Only Python 3 is needed.

What it sends (everything else stays on the machine):
* every warning, error and worse (journal priority 0-4)
* sign-ins and sign-in failures (auth and authpriv, priority 0-6), e.g. "Failed password for root from ..."
* Proxmox backups, replication and HA messages (vzdump, pvescheduler, pvesr, pve-ha-*, priority 0-6)
* systemd's "Failed to start" / "failed with result" lines
It reads the journal from where it stopped last time (the journal cursor in /var/lib/titt-logs/cursor), so nothing is
lost while the hub is out of reach: the journal itself is the queue. The hub's certificate is pinned (SHA-256), so it
only ever talks to the hub, also through a site box's agent relay.

    log-sender.py           run (the service)
    log-sender.py --test    send one test line and say whether the hub took it
"""
import hashlib
import http.client
import json
import os
import socket
import ssl
import subprocess
import sys
import time
from urllib.parse import urlparse

VERSION = "1.0"
CONF = os.environ.get("TITT_LOGS_CONF", "/etc/titt-logs.json")
CURSOR = os.environ.get("TITT_LOGS_CURSOR", "/var/lib/titt-logs/cursor")
BATCH = 2000
EVERY = 30
PVE = ("vzdump", "pvescheduler", "pvesr", "pve-ha-lrm", "pve-ha-crm", "pvedaemon", "pveproxy", "pve-cluster")
LEVEL = {0: "critical", 1: "critical", 2: "critical", 3: "error", 4: "warning"}


def conf():
    with open(CONF) as f:
        return json.load(f)


def machine():
    return socket.gethostname().split(".")[0]


def wanted(e):
    try:
        pri = int(e.get("PRIORITY", 6))
    except ValueError:
        pri = 6
    if pri <= 4:
        return True
    if pri > 6:
        return False
    fac = str(e.get("SYSLOG_FACILITY", ""))
    ident = str(e.get("SYSLOG_IDENTIFIER", ""))
    if fac in ("4", "10") or ident in ("sshd", "sudo", "login", "su", "systemd-logind") and pri <= 5:
        return True
    if ident in PVE or ident.startswith("pve-ha"):
        return True
    msg = _text(e.get("MESSAGE"))
    return ident == "systemd" and ("Failed to start" in msg or "failed with result" in msg)


def _text(v):
    if isinstance(v, list):          # the journal gives non-UTF-8 messages as a list of bytes
        try:
            return bytes(v).decode("utf-8", "replace")
        except (TypeError, ValueError):
            return ""
    return str(v or "")


def entry(e):
    try:
        pri = int(e.get("PRIORITY", 6))
    except ValueError:
        pri = 6
    ident = str(e.get("SYSLOG_IDENTIFIER") or e.get("_COMM") or e.get("_SYSTEMD_UNIT") or "kernel")
    pid = e.get("SYSLOG_PID") or e.get("_PID") or ""
    msg = _text(e.get("MESSAGE")).strip()
    return {"t": int(e.get("__REALTIME_TIMESTAMP", time.time() * 1e6)) / 1e6, "level": LEVEL.get(pri, "info"),
            "log": ident[:40], "msg": f"{ident}{'[' + str(pid) + ']' if pid else ''}: {msg}"}


def read_journal(cursor):
    """(entries to send, cursor of the last line read). At most BATCH lines read per call."""
    cmd = ["journalctl", "-o", "json", "--no-pager", "-q"]
    cmd += [f"--after-cursor={cursor}"] if cursor else ["--since=-1h"]
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    out, last, n = [], cursor, 0
    try:
        for line in p.stdout:
            n += 1
            try:
                e = json.loads(line)
            except ValueError:
                continue
            last = e.get("__CURSOR", last)
            if wanted(e):
                out.append(entry(e))
            if n >= BATCH:
                break
    finally:
        p.kill()
        p.wait()
    return out, last, n >= BATCH


def post(c, entries):
    """Send to the hub over HTTPS, refusing anything but the pinned certificate. Returns the hub's answer."""
    u = urlparse(c["url"])
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE        # the hub's own certificate: checked by its fingerprint below instead
    conn = http.client.HTTPSConnection(u.hostname, u.port or 443, context=ctx, timeout=30)
    conn.connect()
    fp = hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest()
    if fp != c["pin"].replace(":", "").lower():
        conn.close()
        raise RuntimeError(f"the hub's certificate doesn't match (got {fp[:16]}...): not sending")
    body = json.dumps({"machine": c.get("machine") or machine(), "version": VERSION, "entries": entries}).encode()
    conn.request("POST", "/logs/v1/push", body=body, headers={
        "Content-Type": "application/json", "Authorization": f"Bearer {c['customer']}.{c['token']}"})
    r = conn.getresponse()
    data = r.read().decode(errors="replace")
    conn.close()
    if r.status != 200:
        raise RuntimeError(f"the hub said {r.status}: {data[:200]}")
    return json.loads(data or "{}")


def load_cursor():
    try:
        with open(CURSOR) as f:
            return f.read().strip() or None
    except OSError:
        return None


def save_cursor(cur):
    if not cur:
        return
    os.makedirs(os.path.dirname(CURSOR), exist_ok=True)
    with open(CURSOR + ".tmp", "w") as f:
        f.write(cur)
    os.replace(CURSOR + ".tmp", CURSOR)


def main():
    c = conf()
    if "--test" in sys.argv:
        try:
            ans = post(c, [{"t": time.time(), "level": "info", "log": "titt-logs",
                            "msg": f"titt-logs: log sender {VERSION} installed on {c.get('machine') or machine()}"}])
            print(f"The hub took the test line ({ans}).")
            return 0
        except Exception as e:
            print(f"!! {e}", file=sys.stderr)
            return 1
    wait = 0
    while True:
        time.sleep(wait)
        cur = load_cursor()
        try:
            entries, last, more = read_journal(cur)
            for i in range(0, len(entries), 500):
                post(c, entries[i:i + 500])
            save_cursor(last)
            wait = 1 if more else EVERY
        except Exception as e:
            print(f"couldn't send: {e}", file=sys.stderr, flush=True)
            wait = min(300, max(EVERY, wait * 2))


if __name__ == "__main__":
    sys.exit(main())
