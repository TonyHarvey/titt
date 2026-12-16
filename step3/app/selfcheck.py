"""Self-checks for the monitoring hub, so it never fails silently.

Runs every 5 minutes (selfcheck.timer, as root so it can read WireGuard status).
Checks Prometheus, Alertmanager, the alert assistant, the web page, hub disk space,
the VPN link and data from each customer, and whether Alertmanager could deliver
its notifications. Problems are emailed DIRECTLY over SMTP (not via Alertmanager,
which may be the thing that's broken), once when they start and once when fixed.

Optional: a free healthchecks.io check (Settings > Hub upkeep > Off-hub safety, or
HEARTBEAT_URL in config.env). The hub pings it every 5 minutes; if the whole hub dies
(power, Proxmox), the pings stop and healthchecks.io emails you.
"""
import json
import safefile
import store
import logging
import os
import re
import shutil
import socket
import subprocess
import time

import requests

from common import CFG, esc, prom, send_email

log = logging.getLogger("selfcheck")
STATE_DIR = os.environ.get("STATE_DIR", "/var/lib/alert-assistant")
STATE = os.path.join(STATE_DIR, "selfcheck.json")
AM_URL = os.environ.get("AM_URL", "http://127.0.0.1:9093")
HEARTBEAT_URL = os.environ.get("HEARTBEAT_URL", "").strip()
WG_CONF = os.environ.get("WG_CONF", "/etc/wireguard/wg0.conf")
FAILS_BEFORE_EMAIL = 2            # two runs in a row (~10 minutes) before emailing


def _http_ok(url, auth=None, ok=(200,)):
    try:
        return requests.get(url, auth=auth, timeout=10, allow_redirects=False).status_code in ok
    except requests.RequestException:
        return False


def wg_peers():
    """{customer: seconds since last handshake} from wg show + '# customer: x' comments."""
    names, key = {}, None
    try:
        with open(WG_CONF) as f:
            pending = None
            for line in f:
                m = re.match(r"\s*#\s*customer:\s*(\S+)", line)
                if m:
                    pending = m.group(1)
                m = re.match(r"\s*PublicKey\s*=\s*(\S+)", line)
                if m and pending:
                    names[m.group(1)] = pending
                    pending = None
    except OSError:
        return {}
    try:
        out = subprocess.run(["wg", "show", "wg0", "latest-handshakes"], capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return {}
    res = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0] in names:
            hs = int(parts[1])
            res[names[parts[0]]] = time.time() - hs if hs else 10 ** 9
    return res


def am_failed_total():
    try:
        txt = requests.get(f"{AM_URL}/metrics", timeout=10).text
    except requests.RequestException:
        return None
    return sum(float(l.split()[-1]) for l in txt.splitlines()
               if l.startswith("alertmanager_notifications_failed_total"))


def run_checks(state):
    auth = (CFG["PROM_USER"], CFG["PROM_PASS"])
    res = {}

    def check(name, ok, detail):
        res[name] = {"ok": bool(ok), "detail": detail}

    prom_ok = _http_ok(f"{CFG['PROM_URL']}/-/healthy", auth)
    check("Prometheus", prom_ok, "systemctl status prometheus")
    check("Alertmanager", _http_ok(f"{AM_URL}/-/healthy"), "systemctl status alertmanager")
    check("AI alert assistant", _http_ok("http://127.0.0.1:5001/metrics"), "systemctl status monitoring-hub")
    check("Hub web page", _http_ok("http://127.0.0.1:8080/", ok=(200, 301, 303, 308, 401)), "systemctl status monitoring-hub")
    try:   # hub 2.62.0: only when logs and dashboards are switched on
        import logs
        if logs.on():
            check("Loki (logs)", _http_ok(f"{logs.LOKI}/ready"), "systemctl status hub-loki; journalctl -u hub-loki -n 50")
            check("Grafana (dashboards)", _http_ok(f"http://{logs.GRAFANA_HOST}:{logs.GRAFANA_PORT}/api/health"),
                  "systemctl status hub-grafana; journalctl -u hub-grafana -n 50")
    except Exception as e:
        check("Logs and dashboards", False, f"couldn't check: {e}")
    for path in ("/", "/var/lib/prometheus", "/var/lib/hub-logs"):
        if os.path.exists(path):
            u = shutil.disk_usage(path)
            pct = 100 * u.used / u.total
            check(f"Hub disk {path}", pct < 90, f"{pct:.0f}% used, {u.free / 1e9:.1f} GB free")
    for cust, age in wg_peers().items():
        check(f"VPN link to {cust}", age < 600,
              "connected" if age < 600 else f"no handshake for {int(age // 60)} min: check the customer's internet "
              f"and 'systemctl status wg-quick@wg0' on their Prometheus container")
    if prom_ok:
        try:
            recent = {l.get("customer") for l, _ in prom("group by (customer) (last_over_time(up[1d]))")}
            now = {l.get("customer") for l, _ in prom("group by (customer) (up)")}
            for cust in sorted(c for c in recent if c):
                check(f"Data from {cust}", cust in now, "receiving" if cust in now else "no new data for 5+ minutes")
        except Exception as e:
            check("Data from customers", False, f"query failed: {e}")
    failed = am_failed_total()
    if failed is not None:
        if failed > state.get("am_failed_total", failed):
            state["am_failed_at"] = time.time()
        state["am_failed_total"] = failed
        recent = time.time() - state.get("am_failed_at", 0) < 3600
        check("Alert email delivery", not recent,
              "ok" if not recent else "Alertmanager failed to deliver alerts in the last hour: journalctl -u alertmanager -n 50")
    try:
        import hub_backup
        bst = hub_backup.status()
        last = bst.get("last", {})
        ok_at = bst.get("last_ok", {}).get("at", 0)
        if not last:
            check("Hub settings backup", False, "hasn't run yet: systemctl start hub-backup.service")
        elif not last.get("ok"):
            check("Hub settings backup", False, last.get("error", "failed") + ": journalctl -u hub-backup -n 30")
        else:
            check("Hub settings backup", time.time() - ok_at < 36 * 3600,
                  time.strftime("last backup %d %b %H:%M", time.localtime(ok_at)) if time.time() - ok_at < 36 * 3600
                  else "no backup for over 36 hours: systemctl status hub-backup.timer")
        for c in bst.get("proxmox", []):
            check(c["name"], c["ok"], c["detail"])
    except Exception as e:
        check("Hub settings backup", False, f"couldn't read the backup status: {e}")
    # hub 2.23.0: regular jobs run inside monitoring-hub.service (hub_main.py); root jobs are still systemd units
    sched = {}
    try:
        sched = store.read(os.path.join(STATE_DIR, "scheduler.json"))
    except (OSError, ValueError):
        pass
    in_hub = subprocess.run(["systemctl", "is-enabled", "monitoring-hub.service"], capture_output=True, text=True).stdout.strip() == "enabled"
    if in_hub:
        alive = sched.get("jobs", {}).get("_scheduler", {}).get("alive", 0)
        check("Job scheduler", time.time() - alive < 300, "not running: systemctl status monitoring-hub")
        for name, j in sched.get("jobs", {}).items():
            if not name.startswith("_") and j.get("ok") is False:
                check(f"Scheduled job {name}", False,
                      f"last run failed ({j.get('error', '')[:120]}): /var/lib/alert-assistant/scheduler-logs/{name}.log")
    for t in ("hub-backup",):     # the other jobs run inside monitoring-hub (hub 2.23.0) and are checked above
        r = subprocess.run(["systemctl", "is-failed", f"{t}.service"], capture_output=True, text=True)
        if r.stdout.strip() == "failed":
            check(f"Scheduled job {t}", False, f"last run failed: journalctl -u {t} -n 50")
    return res


def main():
    try:
        state = store.read(STATE)
    except (OSError, ValueError):
        state = {}
    checks = run_checks(state)
    streak = state.get("streak", {})
    emailed = set(state.get("emailed", []))
    new_bad, fixed = [], []
    for name, c in checks.items():
        if c["ok"]:
            streak.pop(name, None)
            if name in emailed:
                fixed.append(name)
                emailed.discard(name)
        else:
            streak[name] = streak.get(name, 0) + 1
            if streak[name] >= FAILS_BEFORE_EMAIL and name not in emailed:
                new_bad.append(name)
                emailed.add(name)
    for name in list(emailed):          # checks that no longer exist (e.g. peer removed)
        if name not in checks:
            emailed.discard(name)
    if new_bad or fixed:
        rows = "".join(f"<li><b>{esc(n)}</b>: {esc(checks[n]['detail'])}</li>" for n in new_bad)
        okrows = "".join(f"<li>{esc(n)}: OK again</li>" for n in fixed)
        subject = (f"[HUB PROBLEM] {', '.join(new_bad)}" if new_bad else f"[HUB OK] fixed: {', '.join(fixed)}")
        html = (f"<div style='font-family:Segoe UI,Arial'><h3>Monitoring hub self-check</h3>"
                + (f"<p>Problems found:</p><ul>{rows}</ul>" if rows else "")
                + (f"<p>Fixed:</p><ul>{okrows}</ul>" if okrows else "")
                + "<p style='color:#667085'>While a hub part is broken, other alerts may not reach you. "
                  "Run <code>python selfcheck.py --print</code> in /opt/alert-assistant/app for details.</p></div>")
        try:
            import push
            push.send(subject, "\n".join(f"{n}: {checks[n]['detail']}" for n in new_bad) or "All fixed.",
                      "high" if new_bad else "default", (os.environ.get("HUB_URL", "").rstrip("/") + "/settings?tab=health") or None,
                      "warning" if new_bad else "white_check_mark")
        except Exception:
            log.exception("push failed")
        try:
            send_email(subject, html, subject)
        except Exception:
            log.exception("couldn't email self-check result")
            emailed -= set(new_bad)   # try again next run
    state.update(streak=streak, emailed=sorted(emailed), checks=checks, time=time.time())
    url = HEARTBEAT_URL
    try:       # hub 2.57.0: the address can be set on Settings > Hub upkeep > Off-hub safety
        import offsite
        url = offsite.heartbeat_url()
    except Exception:
        log.exception("couldn't read the outside-watch setting")
    if url:
        bad = [n for n, c in checks.items() if not c["ok"]]
        try:
            requests.post(url.rstrip("/") + ("/fail" if bad else ""), data="\n".join(bad)[:9000], timeout=10).raise_for_status()
            state["heartbeat"] = {"at": time.time(), "ok": True}
        except requests.RequestException as e:
            log.warning("heartbeat ping failed")
            state["heartbeat"] = {"at": time.time(), "ok": False, "error": type(e).__name__ + ": " + str(e)[:160]}
    else:
        state.pop("heartbeat", None)
    store.save(STATE, state, mode=0o644, indent=1)
    return checks


def status():
    """For the web page: latest results, or None."""
    try:
        s = store.read(STATE)
        return s.get("checks", {}), s.get("time", 0)
    except (OSError, ValueError):
        return None


def heartbeat():
    """The last outside-watch ping: {at, ok, error} or {}."""
    try:
        return store.read(STATE).get("heartbeat") or {}
    except (OSError, ValueError, AttributeError):
        return {}


if __name__ == "__main__":
    import sys
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    socket.setdefaulttimeout(15)
    res = main()
    if "--print" in sys.argv:
        for n, c in res.items():
            print(("OK  " if c["ok"] else "FAIL"), n, "-", c["detail"])
