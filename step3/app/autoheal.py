"""Auto-heal: what happens when an alert has a known fix.

Per fix, you choose:
  ask   (default) the alert email carries an "Approve fix" button; nothing runs until you click it
  auto  the hub runs the fix straight away and the email says what it did (only for SAFE fixes)
  off   no fix button at all
A fix never auto-runs on the same machine more than once in 6 hours; if it didn't help, you get asked.

Safeguards (hub 2.29.0, "self-healing playbooks"):
  * every automatic fix is logged (STATE_DIR/autoheal_log.jsonl) and listed on Settings > Auto-heal and in the
    weekly report;
  * after LIMIT automatic fixes on one machine in 7 days (default 3), the hub stops fixing that machine by itself
    (it's "paused": you get Approve buttons again) and emails you once with the likely root cause. Resume it on
    Settings > Auto-heal when it's sorted."""
import json
import os
import time

STATE_DIR = os.environ.get("STATE_DIR", "/var/lib/alert-assistant")
POLICY_FILE = os.path.join(STATE_DIR, "autoheal.json")
RUNS_FILE = os.path.join(STATE_DIR, "autoheal_runs.json")
LOG_FILE = os.path.join(STATE_DIR, "autoheal_log.jsonl")
DEFAULT_LIMIT = 3
WEEK = 7 * 86400
COOLDOWN = 6 * 3600
MODES = ("ask", "auto", "off")

# Only fixes that are safe to run unattended may be set to "auto".
SAFE = ["restart-service", "repair-textfile", "run-monitoring-tasks", "clear-print-queue", "av-signatures",
        "resync-time", "gpupdate", "dns-refresh", "restart-overdue", "scan-updates", "remove-local-admin",
        "disk-cleanup"]   # disk-cleanup: temp files / update cache on the system drive only, never user folders


def _load(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def _save(path, data):
    os.makedirs(STATE_DIR, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f, indent=1)
    os.replace(tmp, path)


def policies():
    return {k: v for k, v in _load(POLICY_FILE, {}).items() if not k.startswith("_")}


def _meta():
    return _load(POLICY_FILE, {})


def limit():
    try:
        return max(1, min(20, int(_meta().get("_limit", DEFAULT_LIMIT))))
    except (TypeError, ValueError):
        return DEFAULT_LIMIT


def set_limit(n, user):
    import actions as A
    try:
        n = int(n)
    except (TypeError, ValueError):
        raise A.ActionError("Give a number from 1 to 20.")
    if not 1 <= n <= 20:
        raise A.ActionError("Give a number from 1 to 20.")
    p = _meta()
    p["_limit"] = n
    _save(POLICY_FILE, p)
    A.audit({"action": "autoheal-settings", "fix": "limit", "mode": str(n), "stage": "done", "user": user})
    return f"Auto-heal now pauses a machine after {n} automatic fixes in 7 days."


def paused():
    return _meta().get("_paused", {})


def _pause(key, info):
    p = _meta()
    p.setdefault("_paused", {})[key] = info
    _save(POLICY_FILE, p)


def resume(key, user):
    import actions as A
    p = _meta()
    if key not in p.get("_paused", {}):
        raise A.ActionError("That machine isn't paused.")
    del p["_paused"][key]
    p.setdefault("_resumed", {})[key] = time.time()     # count afresh from now
    _save(POLICY_FILE, p)
    A.audit({"action": "autoheal-settings", "fix": "resume", "machine": key, "stage": "done", "user": user})
    return f"{key.replace('|', ' / ')}: automatic fixes are back on."


def log_run(entry):
    os.makedirs(STATE_DIR, exist_ok=True)
    with open(LOG_FILE, "a") as f:
        f.write(json.dumps(entry) + "\n")


def recent_runs(days=7, customer=None, machine=None):
    since = time.time() - days * 86400
    out = []
    try:
        with open(LOG_FILE) as f:
            for line in f:
                try:
                    e = json.loads(line)
                except ValueError:
                    continue
                if e.get("t", 0) >= since and (not customer or e.get("customer") == customer) \
                        and (not machine or e.get("machine") == machine):
                    out.append(e)
    except OSError:
        pass
    return out


def _notify_paused(labels, fix_title, runs):
    import repeats
    from common import esc, send_email
    an, c, m = labels.get("alertname", ""), labels.get("customer", ""), labels.get("instance", "")
    cause = repeats.fix_for(an) or "The same fix keeps being needed, so something underneath keeps causing it."
    lines = "".join(f"<li>{time.strftime('%a %d %b %H:%M', time.localtime(r['t']))}: {esc(r['fix_title'])} "
                    f"({esc(r['alert'])}) {'ok' if r.get('ok') else 'failed'}</li>" for r in runs)
    hub = os.environ.get("HUB_URL", "").rstrip("/")
    html = (f"<div style='font-family:Segoe UI,Arial;max-width:680px'><h3>Auto-heal paused on {esc(m)} ({esc(c)})</h3>"
            f"<p>The hub has fixed this machine automatically {len(runs)} times in 7 days, so it has stopped doing it by "
            f"itself. Alerts on {esc(m)} now come with an Approve button again.</p>"
            f"<p><b>Likely root cause:</b> {esc(cause)}</p><ul>{lines}</ul>"
            f"<p>When it's sorted, resume automatic fixes on Settings &gt; Auto-heal."
            + (f" <a href='{esc(hub)}/settings?tab=autoheal'>Open</a>" if hub else "") + "</p></div>")
    text = (f"Auto-heal paused on {m} ({c}) after {len(runs)} automatic fixes in 7 days.\nLikely root cause: {cause}\n"
            + "\n".join(f"- {r['fix_title']} ({r['alert']})" for r in runs))
    try:
        send_email(f"[WARNING] {c} · Auto-heal paused on {m}: {fix_title} keeps being needed", html, text)
    except Exception:
        pass


def mode(fix):
    m = policies().get(fix, "ask")
    return "ask" if (m == "auto" and fix not in SAFE) or m not in MODES else m


def set_mode(fix, m, user):
    import actions as A
    import fixes
    if fix not in fixes.FIXES or m not in MODES or (m == "auto" and fix not in SAFE):
        raise A.ActionError("That fix can't be set to that mode.")
    p = _meta()
    p[fix] = m
    _save(POLICY_FILE, p)
    A.audit({"action": "autoheal-settings", "fix": fix, "mode": m, "stage": "done", "user": user})


def maybe_run(labels):
    """Called for a firing alert. Returns (mode, fix_title, result_text_or_None)."""
    import fixes
    fx = fixes.for_alert(labels)
    if not fx:
        return None, None, None
    fix, params, title, _ = fx
    m = mode(fix)
    if m != "auto":
        return m, title, None
    mkey = f"{labels['customer']}|{labels['instance']}"
    if mkey in paused():
        return "ask", title, None
    since = _meta().get("_resumed", {}).get(mkey, 0)
    week = [r for r in recent_runs(7, labels["customer"], labels["instance"]) if r["t"] > since]
    if len(week) >= limit():
        _pause(mkey, {"at": time.time(), "fix": fix, "alert": labels.get("alertname", ""), "runs": len(week)})
        _notify_paused(labels, title, week)
        return "ask", title, None
    key = f"{labels['customer']}|{labels['instance']}|{fix}|{json.dumps(params, sort_keys=True)}"
    runs = _load(RUNS_FILE, {})
    if time.time() - runs.get(key, 0) < COOLDOWN:
        return "ask", title, None          # already tried recently and it's back: ask instead
    runs[key] = time.time()
    _save(RUNS_FILE, {k: v for k, v in runs.items() if time.time() - v < 7 * 86400})
    entry = {"t": time.time(), "customer": labels["customer"], "machine": labels["instance"], "fix": fix, "fix_title": title,
             "alert": labels.get("alertname", "")}
    n = len(week) + 1
    tail = f" (automatic fix {n} of {limit()} allowed on this machine in 7 days)"
    try:
        out = fixes.run(labels["customer"], labels["instance"], fix, params, "auto-heal")
        log_run(dict(entry, ok=True, result=out.strip()[:300]))
        return "auto", title, "Done: " + out.strip() + tail
    except Exception as e:
        log_run(dict(entry, ok=False, result=str(e)[:300]))
        return "auto", title, f"It didn't work: {e}" + tail
