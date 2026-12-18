"""Real-hub health test (hub 2.39.0): Settings > Hub health > Run health test.

Exercises every part of the hub against the live hub and reports anything that doesn't work, so features that have
only been tried on sample data get checked safely. It is read-only:

* It never sends email or phone pushes, never changes a setting and never runs a fix.
* By default it doesn't contact customer machines at all: WinRM is blocked inside the test, and pages that need a
  machine to answer are reported as "skipped". Tick "also read from one machine per customer" to let those pages
  run their normal read-only queries (AD report, local administrators). Nothing is changed on the machine.

What it checks: every hub module loads; Prometheus, Alertmanager and the alert webhook answer; every alert rule
loads and evaluates without errors; every page and tab renders for every customer (and one machine of each kind),
including cards that fail quietly and only write to the log; the hub's own settings files can be read; scheduled
jobs, self-check and backups; email login (no message is sent), phone push, GitHub updates and AI settings;
the HTTPS certificate; and whether each customer's machines can be reached on the WinRM port (connect only).

The result is saved to STATE_DIR/healthtest.json and shown on Settings > Hub health. The test also runs by itself
once after the hub is updated to a new version.
"""
import glob
import importlib
import json
import safefile
import store
import logging
import os
import socket
import ssl
import threading
import time
import traceback

import requests

from common import CFG, prom

log = logging.getLogger("healthtest")
STATE_DIR = os.environ.get("STATE_DIR", "/var/lib/alert-assistant")
RESULT = os.path.join(STATE_DIR, "healthtest.json")
APP = os.path.dirname(os.path.abspath(__file__))
AM_URL = os.environ.get("AM_URL", "http://127.0.0.1:9093")
SLOW_PAGE = 15          # seconds: a page slower than this is reported as a warning
BLOCK_MSG = "Health test: not contacting customer machines"
# Modules that are scripts or need extras that a hub may not have; a failed import of these is a warning, not a failure.
OPTIONAL_MODULES = {"cloudwatch"}
_tl = threading.local()
_lock = threading.Lock()
_running = {"t": 0}


class Blocked(Exception):
    pass


def _install_guard():
    """Wrap winrm.Session once so the health test's own thread can't open a session to a customer machine.
    Other threads (real page views, jobs) are not affected."""
    try:
        import winrm
    except ImportError:
        return
    if getattr(winrm.Session, "_healthtest_guard", False):
        return
    orig = winrm.Session

    def guarded(*a, **k):
        if getattr(_tl, "block", False):
            raise Blocked(BLOCK_MSG)
        return orig(*a, **k)
    guarded._healthtest_guard = True
    winrm.Session = guarded


class _Capture(logging.Handler):
    """Collects ERROR log records written by the health test's own thread (cards that fail quietly)."""

    def __init__(self, ident):
        super().__init__(logging.ERROR)
        self.ident, self.records = ident, []

    def emit(self, record):
        if record.thread == self.ident:
            msg = record.getMessage()
            if record.exc_info and record.exc_info[1] is not None:
                msg += f": {type(record.exc_info[1]).__name__}: {record.exc_info[1]}"
            self.records.append(msg[:300])


def last():
    try:
        return store.read(RESULT)
    except (OSError, ValueError):
        return None


def running():
    return time.time() - _running["t"] < 900 and _running["t"] > 0


def start(web, user, machines=False):
    """Start the test in the background. Returns False if one is already running."""
    with _lock:
        if running():
            return False
        _running["t"] = time.time()
    threading.Thread(target=_run_safe, args=(web, user, machines), daemon=True, name="healthtest").start()
    return True


def _run_safe(web, user, machines):
    try:
        run(web, user, machines)
    except Exception:
        log.exception("health test crashed")
    finally:
        _running["t"] = 0


def run(web, user="hub", machines=False):
    """Run every check in this thread. web = the investigate_web module (for rendering pages)."""
    from version import HUB_VERSION
    _install_guard()
    _tl.block = not machines
    started = time.time()
    checks = []

    def add(group, name, status, detail="", link="", secs=None):
        checks.append({"group": group, "name": name, "status": status, "detail": str(detail)[:600], "link": link,
                       "secs": round(secs, 1) if secs is not None else None})

    groups = [("Hub parts", _hub_parts), ("Alert rules", _rules), ("Pages", lambda a: _pages(a, web, machines)),
              ("Settings files", _state_files), ("Scheduled jobs", _jobs), ("Connections", lambda a: _connections(a, web)),
              ("Customers", _customers)]
    try:
        for gname, fn in groups:
            t0 = time.time()
            try:
                fn(lambda *a, **k: add(gname, *a, **k))
            except Exception as e:
                add(gname, f"{gname} checks", "fail", f"the check itself crashed: {type(e).__name__}: {e}")
                log.exception("health test group %s crashed", gname)
            log.info("health test: %s took %.1fs", gname, time.time() - t0)
    finally:
        _tl.block = False
    res = {"at": time.time(), "secs": round(time.time() - started, 1), "version": HUB_VERSION, "user": user,
           "machines": bool(machines), "checks": checks,
           "passed": sum(c["status"] == "ok" for c in checks), "warned": sum(c["status"] == "warn" for c in checks),
           "failed": sum(c["status"] == "fail" for c in checks), "skipped": sum(c["status"] == "skip" for c in checks)}
    store.save(RESULT, res, indent=1)
    try:
        import actions as A
        bad = [c for c in checks if c["status"] in ("fail", "warn")]
        A.audit({"action": "health-test", "stage": "failed" if res["failed"] else "done", "user": user,
                 "failed": res["failed"], "warned": res["warned"],
                 "result": f"{res['passed']} ok, {res['warned']} warnings, {res['failed']} failed, {res['skipped']} skipped"
                           + ("" if not bad else ". " + "; ".join(f"{c['name']}: {c.get('detail', '')}"[:160] for c in bad[:3]))})
    except Exception:
        log.exception("couldn't write the audit entry")
    return res


# ----------------------------------------------------------------------------------------------------- checks
def _hub_parts(add):
    bad = []
    names = sorted(os.path.basename(p)[:-3] for p in glob.glob(os.path.join(APP, "*.py")))
    for n in names:
        if n in ("healthtest",) or n.startswith("test_"):
            continue
        try:
            importlib.import_module(n)
        except SystemExit:
            pass
        except Exception as e:
            bad.append((n, f"{type(e).__name__}: {e}"))
    hard = [b for b in bad if b[0] not in OPTIONAL_MODULES]
    soft = [b for b in bad if b[0] in OPTIONAL_MODULES]
    add("Hub modules load", "fail" if hard else "warn" if soft else "ok",
        "; ".join(f"{n}: {e}" for n, e in bad) or f"all {len(names) - 1} modules load")
    auth = (CFG["PROM_USER"], CFG["PROM_PASS"])
    for name, url, kw in (("Prometheus", f"{CFG['PROM_URL']}/-/healthy", {"auth": auth}),
                          ("Alertmanager", f"{AM_URL}/-/healthy", {}),
                          ("Alert webhook (emails)", "http://127.0.0.1:5001/metrics", {})):
        t0 = time.time()
        try:
            r = requests.get(url, timeout=10, **kw)
            add(name, "ok" if r.status_code == 200 else "fail", f"answered {r.status_code}", secs=time.time() - t0)
        except requests.RequestException as e:
            add(name, "fail", f"no answer: {e}", secs=time.time() - t0)
    try:
        r = requests.get(f"{AM_URL}/api/v2/status", timeout=10)
        r.raise_for_status()
        peers = r.json().get("cluster", {}).get("status", "")
        add("Alertmanager settings", "ok", f"config loaded, cluster {peers or 'n/a'}")
    except Exception as e:
        add("Alertmanager settings", "fail", f"couldn't read its status: {e}")
    try:
        prom("vector(1)")
        add("Prometheus queries", "ok", "the hub can query Prometheus with its password")
    except Exception as e:
        add("Prometheus queries", "fail", e)
    import shutil
    for path in ("/", STATE_DIR):
        if os.path.exists(path):
            u = shutil.disk_usage(path)
            pct = 100 * u.used / u.total
            add(f"Disk space {path}", "fail" if pct >= 90 else "warn" if pct >= 80 else "ok",
                f"{pct:.0f}% used, {u.free / 1e9:.1f} GB free")
    try:
        import selfcheck
        st = selfcheck.status()
        if not st:
            add("Self-check", "warn", "hasn't run yet")
        else:
            cs, t = st
            badc = [n for n, c in cs.items() if not c["ok"]]
            age = time.time() - t
            add("Self-check", "fail" if age > 900 or badc else "ok",
                (f"last ran {int(age // 60)} min ago. " if age > 900 else "") + ("problems: " + ", ".join(badc) if badc
                                                                                  else f"all {len(cs)} checks OK"),
                "/settings?tab=health")
    except Exception as e:
        add("Self-check", "fail", e)
    try:
        import hub_backup
        b = hub_backup.status()
        last_ok = b.get("last_ok", {}).get("at", 0)
        if not b.get("last"):
            add("Hub settings backup", "warn", "hasn't run yet")
        else:
            add("Hub settings backup", "ok" if time.time() - last_ok < 36 * 3600 else "fail",
                time.strftime("last good backup %d %b %H:%M", time.localtime(last_ok)) if last_ok else "no good backup yet",
                "/settings?tab=hub")
    except Exception as e:
        add("Hub settings backup", "fail", e)


def _rules(add):
    r = requests.get(f"{CFG['PROM_URL']}/api/v1/rules", auth=(CFG["PROM_USER"], CFG["PROM_PASS"]), timeout=20)
    r.raise_for_status()
    groups = r.json()["data"]["groups"]
    n = sum(len(g["rules"]) for g in groups)
    alerts = sum(1 for g in groups for x in g["rules"] if x.get("type") == "alerting")
    files = sorted({os.path.basename(g.get("file", "")) for g in groups})
    add("Alert rules loaded", "ok" if alerts else "fail", f"{alerts} alert rules ({n} rules in all) in {len(groups)} groups "
        f"from {', '.join(files) or 'no files'}")
    for want in ("customer_rules.yml", "hub_rules.yml"):
        if want not in files:
            add(f"Rule file {want}", "fail", "not loaded by Prometheus: check rule_files in prometheus.yml")
    errs = [(g["name"], x.get("name"), x.get("lastError")) for g in groups for x in g["rules"]
            if x.get("health") not in ("ok", "unknown") or x.get("lastError")]
    add("Alert rules evaluate", "fail" if errs else "ok",
        "; ".join(f"{g}/{nm}: {e}" for g, nm, e in errs[:10]) + (f" (and {len(errs) - 10} more)" if len(errs) > 10 else "")
        if errs else f"all {n} rules evaluated without errors")
    slow = sorted(((g.get("evaluationTime", 0), g["name"]) for g in groups), reverse=True)[:1]
    if slow and slow[0][0] > 10:
        add("Alert rule speed", "warn", f"group {slow[0][1]} takes {slow[0][0]:.0f}s to evaluate")


def _pages(add, web, machines):
    """Render every page the way a browser would see it, in this thread."""
    if web is None:
        add("Pages", "skip", "run from the web page to test pages")
        return
    from urllib.parse import quote
    cap = _Capture(threading.get_ident())
    root = logging.getLogger()
    root.addHandler(cap)
    try:
        def page(name, fn, link):
            cap.records.clear()
            t0 = time.time()
            try:
                html = fn()
                err = None
            except Blocked:
                html, err = "", "blocked"
            except Exception as e:
                html, err = "", f"{type(e).__name__}: {e}"
                if BLOCK_MSG in str(e):
                    err = "blocked"
            secs = time.time() - t0
            blocked = err == "blocked" or BLOCK_MSG in html or any(BLOCK_MSG in r for r in cap.records)
            if blocked:
                add(name, "skip", "needs a customer machine to answer (tick 'Also read from one machine of each kind per customer')",
                    link, secs)
                return
            notices = _error_notices(html)
            quiet = [r for r in cap.records if BLOCK_MSG not in r]
            if err:
                add(name, "fail", err, link, secs)
            elif notices or quiet:
                add(name, "fail", "; ".join(notices + [f"in the log: {q}" for q in quiet])[:600], link, secs)
            elif secs > SLOW_PAGE:
                add(name, "warn", f"works, but took {secs:.0f}s to load", link, secs)
            else:
                add(name, "ok", f"{len(html) // 1024} KB", link, secs)

        page("Today", lambda: web.today_page({}), "/today")
        page("Overview", lambda: web.overview(), "/")
        custs = web.customers()
        for c in custs:
            page(f"Overview: {c}", lambda c=c: web.overview("", c), f"/?c={quote(c)}")
        for c in custs:
            for tab, label in web.CUST_TABS:
                page(f"Customer {c}: {label}", lambda c=c, tab=tab: web.customer_page({"c": c, "tab": tab}),
                     f"/customer?c={quote(c)}&tab={tab}")
        for c, inst, role in _sample_machines():
            m = f"{c}|{inst}"
            for tab, label in web.MACHINE_TABS:
                page(f"Machine {inst.split(':')[0]} ({role}): {label}", lambda m=m, tab=tab: web.machine_page({"m": m, "tab": tab}),
                     f"/machine?m={quote(m)}&tab={tab}")
        page("Machines list", lambda: web.machine_page({}), "/machine")
        for tab, label in web.SET_TABS:
            page(f"Settings: {label}", lambda tab=tab: web.settings_page({"tab": tab}), f"/settings?tab={tab}")
        try:
            import chat
            page("Ask", lambda: chat.page(web.CSRF, ""), "/chat")
        except ImportError as e:
            add("Ask", "fail", e, "/chat")
        page("Machine search", lambda: web.machine_page({"find": "zz-no-such-machine"}), "/machine")
        try:
            _agree(add, web)
        except Exception as e:
            add("Pages agree", "fail", f"{type(e).__name__}: {e}", "/")
    finally:
        root.removeHandler(cap)


def _agree(add, web):
    """The same live data, read the way each view reads it, must give the same answer (hub 2.47.0): alerts per machine
    on the Machines list, the phone app's machine list and alert list, and Today's Needs you; and no alert says it
    began later than its own start. step3/tests/test_consistency.py checks the same with made-up data."""
    import re
    import api
    import today as T
    import noise
    active = web._active_alerts()
    per = web.MachineMap()
    for l, _, _ in active:
        if l.get("instance"):
            k = (l.get("customer"), l.get("instance"))
            per[k] = per.get(k, 0) + 1
    bad = []
    app_m = api.machines(web, {}, None)["machines"]
    for m in app_m:
        n = per.get((m["customer"], m["machine"]), 0)
        if m["alerts"] != n:
            bad.append(f"{m['name']}: app machine list says {m['alerts']} alert(s), the pages {n}")
    app_a = api.alerts(web, {}, None)["alerts"]
    if len(app_a) != len(active):
        bad.append(f"app alert list has {len(app_a)}, Overview {len(active)}")
    for a in app_a:
        if noise._ts(a.get("since")) - noise._ts(a.get("started")) > 60:
            bad.append(f"{a['name']} on {a['machine']}: 'since' is after its own start")
    needs = {web.MachineMap.k((x["customer"], x["labels"].get("instance") or x["customer"]))
             for x in T.gather("night", web._active_alerts(fresh=False))["needs"] if x.get("kind") == "alert"}
    for k in per:
        if k not in needs:
            bad.append(f"{k[1]}: has alerts but isn't in Today's Needs you")
    words = dict(re.findall(r"<b>([^<]+)</b>.*?<span class='badge \w+'>(\w+)</span></a>", web.machine_list("health")))
    for m in app_m:
        w, n = words.get(m["name"]), per.get((m["customer"], m["machine"]), 0)
        if m["up"] and w and (w == "healthy") != (n == 0):
            bad.append(f"{m['name']}: Machines list says {w}, but it has {n} alert(s)")
    add("Pages agree", "fail" if bad else "ok", "; ".join(bad[:8]) or
        f"{len(active)} alert(s) on {len(per)} machine(s): same counts on the pages, Today and the phone app", "/")


def _error_notices(html):
    import html as H
    import re
    out = []
    for m in re.finditer(r"<div class=['\"]notice err['\"]>(.*?)</div>", html, re.S):
        text = H.unescape(re.sub(r"<[^>]+>", "", m.group(1))).strip()
        if BLOCK_MSG in text:
            continue
        # expected states, not faults: a customer without an admin account, a machine that is offline
        if re.search(r"has no admin account|isn't reporting to the hub|is offline|isn't switched on", text):
            continue
        out.append(text[:200])
    return out


def _sample_machines():
    """One online machine of each kind per customer: Hyper-V host, server, PC, Linux."""
    seen, out = set(), []
    try:
        rows = prom('up{job=~"windows|linux"} == 1')
    except Exception:
        return []
    for l, _ in sorted(rows, key=lambda x: (x[0].get("customer", ""), x[0].get("instance", ""))):
        role = "linux" if l.get("job") == "linux" else l.get("role") or "server"
        k = (l.get("customer"), role)
        if k in seen or not l.get("customer"):
            continue
        seen.add(k)
        out.append((l["customer"], l["instance"], role))
    return out


def _state_files(add):
    """hub 2.57.0: settings and logs are in hub.db; only the root jobs' status files are still plain files."""
    try:
        ok, detail = store.check()
        add("Hub database", "ok" if ok else "fail", detail)
    except Exception as e:
        add("Hub database", "fail", f"{type(e).__name__}: {e}")
    bad, n = [], 0
    for name in sorted(store.FILE_ONLY):
        p = os.path.join(STATE_DIR, name)
        if not os.path.exists(p):
            continue
        n += 1
        try:
            with open(p) as f:
                json.load(f)
        except PermissionError:
            pass
        except (OSError, ValueError) as e:
            bad.append(f"{name}: {e}")
    add("Hub status files", "fail" if bad else "ok", "; ".join(bad) or f"the {n} status file(s) the root jobs write can be read")
    try:
        import actions as A
        conf = store.read(A.CONF_FILE)
        add("Customer admin accounts", "ok", f"{len(conf)} customer(s) in {A.CONF_FILE}")
        missing = []
        for c, v in conf.items():
            for pf in [v.get("password_file")] + [m.get("password_file") for m in (v.get("machines") or {}).values()]:
                if pf and not os.access(pf, os.R_OK):
                    missing.append(f"{c}: {pf}")
        if missing:
            add("Customer password files", "fail", "can't read " + "; ".join(missing))
    except FileNotFoundError:
        add("Customer admin accounts", "warn", "no remote.json yet, so the hub can't run fixes")
    except Exception as e:
        add("Customer admin accounts", "fail", e)


def _jobs(add):
    try:
        st = store.read(os.path.join(STATE_DIR, "scheduler.json")).get("jobs", {})
    except (OSError, ValueError):
        add("Job scheduler", "warn", "no scheduler.json: jobs run as separate systemd timers on this hub")
        return
    alive = st.get("_scheduler", {}).get("alive", 0)
    add("Job scheduler", "ok" if time.time() - alive < 300 else "fail",
        "running" if time.time() - alive < 300 else f"last alive {int((time.time() - alive) // 60)} min ago: systemctl status monitoring-hub")
    try:
        import hub_main
        names = [j[0] for j in hub_main.JOBS]
    except Exception:
        names = [n for n in st if not n.startswith("_")]
    for name in names:
        j = st.get(name, {})
        if not j.get("started"):
            add(f"Job {name}", "warn", "hasn't run yet")
        elif j.get("running"):
            add(f"Job {name}", "ok", "running now")
        elif j.get("ok") is False:
            add(f"Job {name}", "fail", f"last run failed: {j.get('error', '')} "
                f"(log: {STATE_DIR}/scheduler-logs/{name}.log)")
        else:
            add(f"Job {name}", "ok", time.strftime("last ran %d %b %H:%M", time.localtime(j.get("finished") or j["started"]))
                + (f" in {j['seconds']}s" if j.get("seconds") is not None else ""))


def _connections(add, web=None):
    import notify_settings
    notify_settings.apply()
    if not CFG["SMTP_USER"]:
        add("Email (SMTP)", "fail", "no email sign-in is set, so no alert emails can be sent: Settings > Hub upkeep > Email and phone alerts")
    else:
        t0 = time.time()
        try:
            notify_settings.smtp_login(CFG).quit()
            add("Email (SMTP)", "ok", f"signed in to {CFG['SMTP_HOST']} as {CFG['SMTP_USER']} (no email sent)", secs=time.time() - t0)
        except Exception as e:
            add("Email (SMTP)", "fail", f"{CFG['SMTP_HOST']}: {type(e).__name__}: {e}", secs=time.time() - t0)
    if not CFG["MAIL_TO"]:
        add("Email recipient", "fail", "nobody to send alerts to: Settings > Hub upkeep > Email and phone alerts")
    try:
        import push
        if push.configured():
            url = os.environ["NTFY_URL"]
            base = url.split("://", 1)[0] + "://" + url.split("://", 1)[1].split("/", 1)[0]
            r = requests.get(base + "/v1/health", timeout=10)
            add("Phone push (ntfy)", "ok" if r.status_code < 500 else "fail", f"{base} answered {r.status_code} (nothing sent)")
        else:
            add("Phone push (ntfy)", "skip", "not set up (optional): Settings > Hub upkeep > Email and phone alerts")
    except Exception as e:
        add("Phone push (ntfy)", "fail", e)
    try:
        import github_update as G
        if G.configured():
            info = G.check()
            name = (info.get("hub_asset") or {}).get("name", "")
            add("Updates from GitHub", "ok" if name else "warn",
                f"latest release has {name}" if name else "the latest release has no hub bundle", "/settings?tab=hub")
        else:
            add("Updates from GitHub", "skip", "not set up (optional): Settings > Hub upkeep", "/settings?tab=hub")
    except Exception as e:
        add("Updates from GitHub", "fail", e, "/settings?tab=hub")
    prov = CFG["PROVIDER"]
    key = "ANTHROPIC_API_KEY" if prov == "claude" else "GEMINI_API_KEY"
    if os.environ.get(key):
        add("AI advice", "ok", f"{prov} key set (no question sent, to avoid a charge)")
    else:
        add("AI advice", "warn", f"{key} isn't set: alert emails and Ask work without AI advice")
    try:
        W = web
        if W is not None and W.TLS_ON:
            info = ssl._ssl._test_decode_cert(W.TLS_CERT)
            from email.utils import parsedate_to_datetime
            left = (parsedate_to_datetime(info["notAfter"].replace("  ", " ")).timestamp() - time.time()) / 86400
            add("HTTPS certificate", "fail" if left < 0 else "warn" if left < 30 else "ok", f"expires in {left:.0f} days")
        elif W is not None:
            add("HTTPS certificate", "skip", "the hub is on plain http (Settings > Hub upkeep explains HTTPS)")
    except Exception as e:
        add("HTTPS certificate", "warn", f"couldn't read it: {e}")

    try:      # hub 2.67.1: the help desk (alerts and incidents open tickets there)
        import zammad
        if not zammad.configured():
            add("Zammad tickets", "skip", "not set up (optional): Settings > Hub upkeep > Zammad help desk", "/settings?tab=hub#zammad")
        else:
            t0 = time.time()
            me = zammad.me()
            q = len(zammad.state().get("queue", []))
            add("Zammad tickets", "warn" if q or not zammad.enabled() else "ok",
                f"signed in as {me.get('firstname', '')} {me.get('lastname', '')}".strip()
                + (f"; {q} ticket change(s) waiting to be sent" if q else "")
                + ("" if zammad.enabled() else "; paused, so no new tickets"), "/settings?tab=hub#zammad", secs=time.time() - t0)
    except Exception as e:
        add("Zammad tickets", "fail", e, "/settings?tab=hub#zammad")

def _customers(add):
    """Per customer: data arriving, agents reporting, and the WinRM port answering (TCP connect only)."""
    try:        # hub 2.68.0: a machine that dropped off its site's list vanishes from every count, so say so here
        import stopped
        lost = stopped.find(fresh=True)
        add("Machines still being checked", "fail" if lost else "ok",
            ("; ".join(f"{r['customer']}: {r['name']} not checked since {stopped._when(r['last'])}" for r in lost[:12])
             + (f" and {len(lost) - 12} more" if len(lost) > 12 else "") + ". " + lost[0]["why"]) if lost
            else "every machine checked in the last 7 days still is", "/")
    except Exception as e:
        add("Machines still being checked", "fail", f"{type(e).__name__}: {e}", "/")
    try:        # hub 2.69.0: each site's helper keeps its Prometheus set up
        import site_setup
        from web_core import customers
        bad = []
        for c in customers():
            st, line = site_setup.status(c)
            if st in ("failed", "silent", "none"):
                bad.append((st, f"{c}: {line}"))
        add("Site setup", "fail" if any(b[0] == "failed" for b in bad) else "warn" if bad else "ok",
            "; ".join(b[1] for b in bad)[:500] if bad else "every site's Prometheus is in sync with the hub",
            "/customer?tab=agents" + (f"&c={bad[0][1].split(':')[0]}" if bad else ""))
    except Exception as e:
        add("Site setup", "warn", f"{type(e).__name__}: {e}")
    try:
        rows = prom('up{job="windows"}')
    except Exception as e:
        add("Customer data", "fail", e)
        return
    by = {}
    for l, v in rows:
        by.setdefault(l.get("customer", ""), []).append((l, v))
    try:
        import actions as A
        conf = store.read(A.CONF_FILE)
    except Exception:
        A, conf = None, {}
    agents = {}
    try:
        for l, _ in prom('group by (customer, instance) (monitoring_agent_version)'):
            agents[l.get("customer")] = agents.get(l.get("customer"), 0) + 1
    except Exception:
        pass
    for c in sorted(by):
        ms = by[c]
        on = [l for l, v in ms if v == 1]
        try:     # a machine marked "switched off on purpose" being off isn't a hub fault (hub 2.64.1)
            import expected_off
            off_ok = [l for l, v in ms if v != 1 and expected_off.get(c, l.get("instance", "").split(":")[0])]
        except Exception:
            off_ok = []
        try:      # hub 2.67.1: the office network probes (internet, VPN, routers, switches, phone system) answer
            net = prom(f'count by (job) (up{{customer="{c}",job=~"network_ping|network_http|snmp|snmp_switch"}} == 1)')
            dead = prom(f'count by (job) (up{{customer="{c}",job=~"network_ping|network_http|snmp|snmp_switch"}} == 0)')
            if net or dead:
                bad = {l.get("job"): int(v) for l, v in dead}
                add(f"{c}: network probes", "warn" if bad else "ok",
                    ("not answering: " + ", ".join(f"{j} ({n})" for j, n in sorted(bad.items())) if bad else
                     "answering: " + ", ".join(sorted(l.get("job", "") for l, _ in net))), f"/customer?c={c}&tab=network")
        except Exception:
            pass
        add(f"{c}: machines reporting", "ok" if on or (off_ok and len(off_ok) == len(ms)) else "fail",
            f"{len(on)} of {len(ms)} Windows machines online"
            + (f", {len(off_ok)} switched off on purpose" if off_ok else ""))
        if on:
            n = agents.get(c, 0)
            add(f"{c}: agent data", "ok" if n else "warn",
                f"{n} machine(s) send agent data (inventory, events, updates)" if n
                else "no agent data: the agent's scheduled tasks may not be running", f"/customer?c={c}&tab=agents")
        if c not in conf or not on:
            continue
        ip, inst, why = None, "", ""
        # only machines the hub has an admin account for: at a workgroup (per-PC accounts) the others can't be managed anyway
        cands = [l for l in on if not A.no_account(c, l.get("instance", "").split(":")[0])]
        if not cands:
            add(f"{c}: remote management", "warn", "no admin account for any machine here yet, so fixes can't run "
                "(Settings > Customers > Admin account for fixes)", "/settings?tab=customers#admin-account")
            continue
        for target in sorted(cands, key=lambda l: (l.get("role") == "workstation", l.get("instance", ""))):
            inst = target.get("instance", "")
            try:
                ip = A.machine_ip(c, inst)
                break
            except Exception as e:
                why = str(e)
        if not ip:
            add(f"{c}: remote management", "warn", f"no machine with a known address to try: {why}")
            continue
        t0 = time.time()
        try:
            with socket.create_connection((ip, 5985), timeout=5):
                pass
            add(f"{c}: remote management", "ok", f"WinRM port on {inst.split(':')[0]} ({ip}) answers (connect only)", secs=time.time() - t0)
        except OSError as e:
            add(f"{c}: remote management", "fail", f"WinRM port on {inst.split(':')[0]} ({ip}) doesn't answer: {e}. Fix it buttons "
                "won't work there. Check WinRM is turned on on that PC (winrm quickconfig, port 5985 open to the hub; "
                "see INSTALL-GUIDE Part AK for PCs not on a domain) and that the hub can reach this site's network", secs=time.time() - t0)
