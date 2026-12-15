"""The whole hub in one service (hub 2.23.0): monitoring-hub.service runs this.

It replaces the separate alert-assistant and investigate-web services and six systemd timers:
* the alert webhook (Alertmanager -> AI email) on 127.0.0.1:5001, in a thread
* the web page on :8080 (and :8443), in the main thread
* a small scheduler that starts each regular job as its own process at the same times the timers used, one copy
  at a time, and keeps the last result per job in STATE_DIR/scheduler.json (+ the job's last output in
  STATE_DIR/scheduler-logs/<job>.log). The hub's self-check reads that file.
Jobs that need root stay as systemd units: hub-backup (timer), hub-upgrade (path), selfcheck (timer).

Run a job by hand as before (python3 watchers.py, ...) or: python3 hub_main.py --run watchers
"""
import json
import logging
import os
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta

# Every time the hub shows, logs or schedules is UK time (hub 2.47.0). The hub's container or VM is often on UTC, which
# put times from time.localtime()/datetime.now() an hour out from the rest of the pages in summer, and ran patch
# nights and reports an hour late. Set HUB_TZ in config.env for a hub somewhere else.
os.environ["TZ"] = os.environ.get("HUB_TZ") or "Europe/London"
time.tzset()

STATE_DIR = os.environ.get("STATE_DIR", "/var/lib/alert-assistant")
STATUS = os.path.join(STATE_DIR, "scheduler.json")
LOGDIR = os.path.join(STATE_DIR, "scheduler-logs")
APP = os.path.dirname(os.path.abspath(__file__))
log = logging.getLogger("hub")


def every(minutes, offset=0):
    return lambda t: t.minute % minutes == offset % minutes


def at(hours, minute, weekday=None, day=None):
    hours = hours if isinstance(hours, (list, tuple)) else [hours]
    return lambda t: (t.hour in hours and t.minute == minute and (weekday is None or t.weekday() == weekday)
                      and (day is None or t.day == day))


# name, script, when (same times as the old timers), catch up after downtime?, timeout (s)
JOBS = [
    ("patch-night", "patch_night.py", every(10), False, 3 * 3600),
    ("watchers", "watchers.py", every(15, 7), False, 1800),
    ("vuln-watch", "vuln_watch.py", at([1, 7, 13, 19], 30), True, 1800),
    ("ad-cleanup", "ad_cleanup.py", at(6, 45), True, 1800),
    ("weekly-report", "weekly_report.py", at(7, 0, weekday=0), True, 3600),
    ("monthly-report", "monthly_report.py", at(8, 0, day=1), True, 3600),
]
_lock = threading.Lock()
_running = {}


def load_status():
    try:
        with open(STATUS) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _save(st):
    os.makedirs(STATE_DIR, exist_ok=True)
    with open(STATUS + ".tmp", "w") as f:
        json.dump(st, f, indent=1)
    os.replace(STATUS + ".tmp", STATUS)


def _update(name, **kw):
    with _lock:
        st = load_status()
        st.setdefault("jobs", {}).setdefault(name, {}).update(kw)
        _save(st)


def run_job(name, script, timeout):
    """Run one job as its own process (a crash or memory leak in a job can't take the hub down)."""
    os.makedirs(LOGDIR, exist_ok=True)
    started = time.time()
    _update(name, started=started, running=True)
    logf = os.path.join(LOGDIR, f"{name}.log")
    rc = None
    try:
        with open(logf, "w") as out:
            p = subprocess.run([sys.executable, os.path.join(APP, script)], cwd=APP, stdout=out, stderr=subprocess.STDOUT,
                               timeout=timeout)
            rc = p.returncode
    except subprocess.TimeoutExpired:
        rc = -9
        with open(logf, "a") as out:
            out.write(f"\nStopped: still running after {timeout // 60} minutes.\n")
    except Exception as e:
        rc = -1
        with open(logf, "a") as out:
            out.write(f"\nCouldn't start: {e}\n")
    try:
        with open(logf) as f:
            tail = f.read()[-3000:]
    except OSError:
        tail = ""
    for line in tail.strip().splitlines()[-20:] if rc else []:
        log.warning("%s: %s", name, line)
    _update(name, finished=time.time(), running=False, rc=rc, ok=rc == 0, seconds=round(time.time() - started),
            **({"last_ok": time.time()} if rc == 0 else {"error": (tail.strip().splitlines() or ["failed"])[-1][:300]}))
    log.info("job %s finished: %s (%ds)", name, "ok" if rc == 0 else f"failed rc={rc}", time.time() - started)
    with _lock:
        _running.pop(name, None)


def start(name):
    job = next((j for j in JOBS if j[0] == name), None)
    if not job:
        raise ValueError(f"no job called {name}")
    with _lock:
        if name in _running and _running[name].is_alive():
            return False
        th = threading.Thread(target=run_job, args=(name, job[1], job[4]), daemon=True, name=f"job-{name}")
        _running[name] = th
    th.start()
    return True


def _last_due(when, now, back_hours=12):
    """Most recent scheduled minute within the last back_hours (for catching up after the hub was off)."""
    t = now.replace(second=0, microsecond=0)
    for _ in range(back_hours * 60):
        if when(t):
            return t
        t -= timedelta(minutes=1)
    return None


def scheduler():
    st = load_status()
    now = datetime.now()
    if not st.get("jobs"):     # first start after moving from the systemd timers: they've already run today's jobs
        for name, *_ in JOBS:
            _update(name, started=time.time(), note="first start: no catch-up")
        st = load_status()
    for name, _, when, catch_up, _ in JOBS:     # like Persistent=true: run a missed daily/weekly job once
        due = _last_due(when, now) if catch_up else None
        last = st.get("jobs", {}).get(name, {}).get("started", 0)
        if due and last < due.timestamp() and due < now.replace(second=0, microsecond=0):
            log.info("catching up %s (missed %s)", name, due)
            start(name)
    done = set()
    while True:
        now = datetime.now().replace(second=0, microsecond=0)
        for name, _, when, _, _ in JOBS:
            key = (name, now)
            if key not in done and when(now):
                done.add(key)
                start(name)
        done = {k for k in done if k[1] >= now - timedelta(minutes=2)}
        _update("_scheduler", alive=time.time(), pid=os.getpid())
        time.sleep(20)


def main():
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s %(message)s")
    if len(sys.argv) > 2 and sys.argv[1] == "--run":
        job = next((j for j in JOBS if j[0] == sys.argv[2]), None)
        if not job:
            sys.exit(f"Jobs: {', '.join(j[0] for j in JOBS)}")
        run_job(job[0], job[1], job[4])
        sys.exit(0 if load_status()["jobs"][job[0]].get("ok") else 1)
    from http.server import ThreadingHTTPServer
    import alert_app
    srv = ThreadingHTTPServer(("127.0.0.1", 5001), alert_app.Handler)
    threading.Thread(target=srv.serve_forever, daemon=True, name="alerts").start()
    log.info("alert webhook on 127.0.0.1:5001")
    threading.Thread(target=scheduler, daemon=True, name="scheduler").start()
    import investigate_web
    investigate_web.serve()


if __name__ == "__main__":
    main()
