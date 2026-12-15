"""Automatic patch nights.

Off until you pick a night on the hub (Customer > Patch nights) (saved in
/var/lib/alert-assistant/patch_nights.json). Run every 10 minutes by
patch-night.timer. On the chosen night it:
  1. installs updates on the servers that aren't Hyper-V hosts (VMs etc.), letting
     each restart if needed. Partner machines ("never_together" in remote.json)
     go in separate waves;
  2. waits until they've finished and come back;
  3. then does each Hyper-V host on its own, one after another (never both together);
  4. emails one summary when everything is done.
Excluded machines (remote.json "exclude") and PCs/laptops are never touched.
Machines that are offline at the start are skipped and listed in the summary.

  python patch_night.py           # one tick (what the timer runs)
  python patch_night.py --status  # print config, next dates and the latest run
"""
import calendar
import json
import logging
import os
import sys
import time
from datetime import datetime, timedelta

import actions as A
from common import esc, prom, send_email

log = logging.getLogger("patch-night")
CONF = os.path.join(A.STATE_DIR, "patch_nights.json")
RUNS = os.path.join(A.STATE_DIR, "patch_runs.json")
DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
WEEKS = {"1": "1st", "2": "2nd", "3": "3rd", "4": "4th", "last": "last"}
TIMES = ["18:00", "19:00", "20:00", "21:00", "22:00", "23:00"]
START_GRACE = 2 * 3600        # still start if the hub was down at the start time
WAVE_TIMEOUT = 4 * 3600       # give up waiting on a wave after this
RESTART_WAIT = 45 * 60        # how long to wait for a machine to come back after a restart
USER = "patch-night"


def _load(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def _save(path, data):
    os.makedirs(A.STATE_DIR, exist_ok=True)
    with open(path + ".tmp", "w") as f:
        json.dump(data, f, indent=1)
    os.replace(path + ".tmp", path)


def get_conf(customer):
    return {"enabled": False, "week": "2", "weekday": "Wed", "time": "22:00", "scope": "Security", "apps": True,
            **_load(CONF, {}).get(customer, {})}


def set_conf(customer, enabled, week, weekday, at, scope, user, apps=True):
    if week not in WEEKS or weekday not in DAYS or at not in TIMES or scope not in ("Security", "All"):
        raise A.ActionError("Invalid patch night settings.")
    allc = _load(CONF, {})
    allc[customer] = {"enabled": bool(enabled), "week": week, "weekday": weekday, "time": at, "scope": scope,
                      "apps": bool(apps)}
    _save(CONF, allc)
    A.audit({"customer": customer, "action": "patch-night-settings", "stage": "done", "user": user, **allc[customer]})
    return allc[customer]


def night_in_month(c, year, month):
    wd = DAYS.index(c["weekday"])
    days = [d for d in range(1, calendar.monthrange(year, month)[1] + 1)
            if calendar.weekday(year, month, d) == wd]
    d = days[-1] if c["week"] == "last" else days[int(c["week"]) - 1]
    h, m = map(int, c["time"].split(":"))
    return datetime(year, month, d, h, m)


def next_night(c, after=None):
    after = after or datetime.now()
    y, m = after.year, after.month
    for _ in range(3):
        n = night_in_month(c, y, m)
        if n + timedelta(seconds=START_GRACE) > after:
            return n
        y, m = (y + 1, 1) if m == 12 else (y, m + 1)
    return None


def latest_run(customer):
    runs = [r for r in _load(RUNS, []) if r["customer"] == customer]
    return runs[-1] if runs else None


# --------------------------------------------------------------- planning
def plan(customer):
    c = A.conf(customer)
    excl = {x.upper() for x in c.get("exclude", [])}
    rows = prom(f'up{{customer="{customer}",job="windows",role!="workstation"}}')
    machines = {l["instance"]: (l.get("role"), v) for l, v in rows if l["instance"].upper() not in excl}
    offline = sorted(m for m, (_, v) in machines.items() if v != 1)
    hosts = sorted(m for m, (r, v) in machines.items() if v == 1 and r == "hyperv-host")
    guests = sorted(m for m, (r, v) in machines.items() if v == 1 and r != "hyperv-host")
    groups = c.get("never_together", [])
    waves = []
    for m in guests:
        partners = {p for g in groups if m in g for p in g if p != m}
        for w in waves:
            if not partners & set(w):
                w.append(m)
                break
        else:
            waves.append([m])
    waves += [[h] for h in hosts]
    return waves, offline


# ---------------------------------------------------------------- running
def _boot_time(customer, machine):
    r = prom(f'windows_system_boot_time_timestamp{{customer="{customer}",instance="{machine}"}}')
    return r[0][1] if r else 0


def _is_up(customer, machine):
    r = prom(f'up{{customer="{customer}",instance="{machine}",job="windows"}}')
    return bool(r) and r[0][1] == 1


def advance(run):
    """Move a running patch night forward. Returns True when it has finished."""
    cust = run["customer"]
    jobs = {j["job"]: j for j in A.refresh_jobs(max_age_h=24)}
    while run["wave"] < len(run["waves"]):
        wave = run["waves"][run["wave"]]
        run.setdefault("wave_started", time.time())
        overdue = time.time() - run["wave_started"] > WAVE_TIMEOUT
        finished = True
        for m in wave:
            r = run["results"].setdefault(m, {"wave": run["wave"] + 1, "state": "waiting"})
            if r["state"] == "waiting":
                try:
                    r["job"] = A.start_update_job(cust, m, "Install", run["scope"], "IfRequired", USER, quiet=True)
                    r.update(state="installing", started=time.time())
                    run["log"].append(f"{datetime.now():%H:%M} started {m}")
                except A.ActionError as e:
                    if "Blocked" in str(e) and not overdue:
                        r["note"] = str(e)        # partner restarted recently: try again next tick
                    else:
                        r.update(state="failed", error=str(e))
                except Exception as e:
                    r.update(state="failed", error=f"couldn't start: {e}")
            if r["state"] == "installing":
                j = jobs.get(r["job"], {})
                if j.get("state") in ("done", "failed"):
                    r.update(state="restarting" if j.get("reboot_required") and j.get("state") == "done" else j["state"],
                             step=j.get("step"), error=j.get("error"), updates=j.get("updates") or [],
                             finished=j.get("finished") or time.time())
                elif overdue:
                    r.update(state="timed out", step=j.get("step"))
            if r["state"] == "restarting":
                if _is_up(cust, m) and _boot_time(cust, m) > r["started"]:
                    r.update(state="done", restarted=True)
                elif time.time() - r["finished"] > RESTART_WAIT:
                    r.update(state="failed", error="installed updates but didn't come back after restarting")
            if r["state"] in ("done", "fw-installing", "fw-restarting"):
                try:
                    import firmware
                    firmware.patch_night_step(run, m, r, _is_up, _boot_time, USER)
                except Exception as e:
                    log.exception("firmware step failed on %s", m)
                    r.update(state="done", fw=f"failed: {e}"[:300])
            finished &= r["state"] not in ("waiting", "installing", "restarting", "fw-installing", "fw-restarting")
        if not finished:
            return False
        run["log"].append(f"{datetime.now():%H:%M} wave {run['wave'] + 1} finished")
        run["wave"] += 1
        run.pop("wave_started", None)
        if run["wave"] < len(run["waves"]) and run["waves"][run["wave"]][0] in run["hosts"]:
            unfinished_guests = [m for m, r in run["results"].items() if m not in run["hosts"] and r["state"] != "done"]
            if unfinished_guests and not run.get("hosts_warned"):
                run["log"].append("some servers didn't finish cleanly; hosts still patched one at a time")
                run["hosts_warned"] = True
    return True


def summary(run):
    rows, text = [], []
    for wi, wave in enumerate(run["waves"], 1):
        for m in wave:
            r = run["results"].get(m, {})
            ups = r.get("updates") or []
            ok = r.get("state") == "done"
            upd = "<br>".join(f"{esc(u.get('title'))}: {esc(u.get('result'))}" for u in ups) or esc(r.get("step") or "")
            if r.get("fw"):
                upd += f"<br><b>Firmware:</b> {esc(r['fw'])}"
            rows.append(f"<tr><td>{wi}</td><td><b>{esc(m)}</b></td><td style='color:{'#067647' if ok else '#b42318'}'>"
                        f"{esc(r.get('state'))}{' (restarted)' if r.get('restarted') else ''}</td>"
                        f"<td>{upd}{('<br><span style=color:#b42318>' + esc(r.get('error')) + '</span>') if r.get('error') else ''}</td></tr>")
            text.append(f"{m}: {r.get('state')} - {len(ups)} updates {r.get('error') or ''}" + (f" - firmware: {r['fw']}" if r.get("fw") else ""))
    bad = [m for m, r in run["results"].items() if r.get("state") != "done"]
    if not bad and not run["offline"]:
        head = "All servers patched successfully."
    elif not bad:
        head = f"All online servers patched. Skipped (offline): {', '.join(run['offline'])}."
    else:
        head = f"Needs a look: {', '.join(bad)}."
    nxt = next_night(get_conf(run["customer"]), datetime.now() + timedelta(days=1))
    html = f"""<div style="font-family:Segoe UI,Arial,sans-serif;max-width:760px">
<h2 style="margin-bottom:4px">Patch night: {esc(run['customer'])}, {esc(run['date'])}</h2>
<p style="font-size:16px"><b>{esc(head)}</b></p>
<table style="border-collapse:collapse;width:100%;font-size:14px" cellpadding="6">
<tr style="background:#f2f4f7;text-align:left"><th>wave</th><th>server</th><th>result</th><th>updates</th></tr>{''.join(rows)}</table>
{('<p><b>Skipped (offline at the start):</b> ' + esc(', '.join(run['offline'])) + '</p>') if run['offline'] else ''}
{('<p><b>App updates (Chrome, Zoom, Adobe...):</b> ' + esc('; '.join(f'{m}: {v}' for m, v in sorted(run['apps'].items()))) + '</p>') if run.get('apps') else ''}
<p style="color:#667085;font-size:13px">Excluded from patch nights: {esc(', '.join(run['excluded']) or 'none')} and all PCs/laptops.
Updates: {esc(run['scope'])}. Next patch night: {esc(f'{nxt:%a %d %b %H:%M}' if nxt else 'not scheduled')}.</p></div>"""
    return f"[PATCH NIGHT] {run['customer']} · {head}", html, head + "\n\n" + "\n".join(text)


def start_app_updates(cust, run):
    """Kick off 'update all apps' (winget, as SYSTEM, in the background) on every online machine,
    PCs included, before the Windows updates start, so it's done before any restart."""
    import software
    excl = {x.upper() for x in A.conf(cust).get("exclude", [])}
    script = software._runner("upgrade --all --silent --scope machine --include-unknown --accept-package-agreements "
                              "--accept-source-agreements --disable-interactivity", wait=5, keep=3)
    apps = run.setdefault("apps", {})
    for l, v in prom(f'up{{customer="{cust}",job="windows"}}'):
        m = l["instance"]
        if v != 1 or m.upper() in excl:
            continue
        try:
            A._ps(cust, m, script)
            apps[m] = "started"
        except Exception as e:
            apps[m] = "skipped: " + ("no winget" if "winget" in str(e) else str(e)[:80])
    run["log"].append(f"{datetime.now():%H:%M} app updates started on {sum(v == 'started' for v in apps.values())} machines")


def tick(now=None):
    now = now or datetime.now()
    runs = _load(RUNS, [])
    for run in [r for r in runs if r["state"] == "running"]:
        try:
            if advance(run):
                run["state"] = "done"
                run["ended"] = time.time()
                send_email(*summary(run))
                A.audit({"customer": run["customer"], "action": "patch-night", "stage": "done", "user": USER})
        except Exception:
            log.exception("patch night %s failed to advance", run["customer"])
    for cust, c in _load(CONF, {}).items():
        c = get_conf(cust)
        if not c["enabled"]:
            continue
        n = night_in_month(c, now.year, now.month)
        due = n <= now < n + timedelta(seconds=START_GRACE)
        if not due or any(r["customer"] == cust and r["date"] == f"{n:%Y-%m-%d}" for r in runs):
            continue
        waves, offline = plan(cust)
        run = {"customer": cust, "date": f"{n:%Y-%m-%d}", "state": "running", "started": time.time(),
               "scope": c["scope"], "waves": waves, "wave": 0, "offline": offline, "results": {},
               "hosts": [w[0] for w in waves if len(w) == 1 and w[0] in {
                   l["instance"] for l, _ in prom(f'up{{customer="{cust}",role="hyperv-host"}}')}],
               "excluded": A.conf(cust).get("exclude", []), "log": [f"{now:%H:%M} planned {waves}"]}
        A.audit({"customer": cust, "action": "patch-night", "stage": "requested", "user": USER, "waves": waves})
        runs.append(run)
        log.info("patch night started for %s: %s", cust, waves)
        if c.get("apps", True):
            try:
                start_app_updates(cust, run)
            except Exception:
                log.exception("app updates failed to start for %s", cust)
        try:
            advance(run)
        except Exception:
            log.exception("patch night %s failed to start", cust)
    _save(RUNS, runs[-50:])


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    if "--status" in sys.argv:
        for cust, _ in _load(CONF, {}).items():
            c = get_conf(cust)
            print(cust, c, "next:", next_night(c) if c["enabled"] else "off")
            print(json.dumps(latest_run(cust), indent=1))
    else:
        tick()
