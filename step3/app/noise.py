"""Noise control: alert history, flapping detection and Alertmanager silences
("ignore this" links).
"""
import json
import os
import time
from datetime import datetime, timedelta, timezone

import requests

STATE_DIR = os.environ.get("STATE_DIR", "/var/lib/alert-assistant")
HISTORY = os.path.join(STATE_DIR, "alert_history.jsonl")
FLAP_FILE = os.path.join(STATE_DIR, "flapping.json")
AM_URL = os.environ.get("AM_URL", "http://127.0.0.1:9093")
FLAP_WINDOW = 6 * 3600     # look back this far...
FLAP_COUNT = 3             # ...this many separate firings = flapping
FLAP_QUIET = 12 * 3600     # then one email per this period
KEY_LABELS = ("customer", "alertname", "instance", "vm", "service", "volume", "product", "nic", "app", "module", "site", "server")


# ------------------------------------------------------------------ history
def record(alert):
    os.makedirs(STATE_DIR, exist_ok=True)
    lab = alert.get("labels", {})
    row = {"t": int(time.time()), "status": alert.get("status"), "fp": alert.get("fingerprint", ""),
           "start": alert.get("startsAt"), "end": alert.get("endsAt"),
           "labels": {k: lab[k] for k in KEY_LABELS + ("severity",) if k in lab},
           "summary": alert.get("annotations", {}).get("summary", "")}
    with open(HISTORY, "a") as f:
        f.write(json.dumps(row) + "\n")


def history(since=0, until=None):
    until = until or time.time() + 1
    try:
        with open(HISTORY) as f:
            rows = [json.loads(x) for x in f if x.strip()]
    except OSError:
        return []
    return [r for r in rows if since <= r["t"] < until]


# ----------------------------------------------------------------- episodes
# Alertmanager's startsAt is when THIS firing began. A hub update, a Prometheus restart, a missed scrape or an agent
# that skipped a run make an alert clear and fire again with a new startsAt, although nothing new happened on the
# machine. Every page that says "since when" or "how many times" uses episodes instead: firings of the same alert on
# the same machine that came back within GAP of clearing (or never cleared) are one episode, one problem.
GAP = 3600


def _ts(v):
    """ISO text (maybe with nanoseconds) or epoch -> epoch seconds; 0 if unreadable."""
    if isinstance(v, (int, float)):
        return float(v)
    import re
    s = re.sub(r"(\.\d{6})\d+", r"\1", str(v or "")).replace("Z", "+00:00")
    if not s or s.startswith("0001-"):
        return 0
    try:
        return datetime.fromisoformat(s).timestamp()
    except ValueError:
        return 0


def key(labels):
    """The same alert on the same machine, whatever port or letter case its instance label has."""
    return tuple((k, str(labels.get(k, ""))) for k in KEY_LABELS if k != "instance") + \
        (("host", (labels.get("instance") or "").split(":")[0].upper()),)


REPEAT = 12 * 3600    # Alertmanager re-sends a firing alert at least this often (repeat_interval)


def episodes(rows=None, since=0):
    """{key: [(episode start, episode end or None while open, [firing starts in it])]} from the alert history, oldest
    first. A firing that starts within GAP of the previous one clearing joins it. When the clear was never recorded
    (the hub was down when it came), the last time it was seen firing plus one re-send period stands in for it."""
    rows = history(since) if rows is None else rows
    runs = {}
    for r in rows:
        s = _ts(r.get("start")) or (r.get("t") or 0)
        if not s:
            continue
        x = runs.setdefault(key(r.get("labels", {})), {}).setdefault(s, {"end": None, "seen": s})
        if r.get("status") == "resolved":
            x["end"] = max(x["end"] or 0, _ts(r.get("end")) or (r.get("t") or 0))
        else:
            x["seen"] = max(x["seen"], r.get("t") or 0)
    out = {}
    for k, starts in runs.items():
        eps = []
        for s in sorted(starts):
            x = starts[s]
            if eps:
                st, en, ss, seen = eps[-1]
                if (en is None and s <= seen + REPEAT + GAP) or (en is not None and s - en <= GAP):
                    eps[-1] = (st, x["end"], ss + [s], max(seen, x["seen"]))
                    continue
            eps.append((s, x["end"], [s], x["seen"]))
        out[k] = [(st, en, ss) for st, en, ss, _ in eps]
    return out


def episode_start(labels, started, eps=None):
    """When the problem behind this firing alert really began: the start of its episode (see above). Falls back to
    the alert's own start when the history doesn't know anything earlier (e.g. the hub was installed after it)."""
    s0 = _ts(started)
    if not s0:
        return 0
    eps = episodes() if eps is None else eps
    best = s0
    for st, en, ss in eps.get(key(labels), []):
        if s0 in ss:
            return min(st, s0)
        if st < s0 and (en is None or s0 - en <= GAP):
            best = st          # not recorded yet (the webhook may be a moment behind): joins an episode still open
        elif st < s0:
            best = s0
    return best


def episode_counts(since, until=None, customer=None, machine=None):
    """{(customer, alertname, HOST): {"n": episodes in the window, "last": start of the latest one, "summary": ...}}.
    Counts problems, not notifications: Alertmanager re-sends a firing alert every few hours, and a restart re-fires
    it, and neither is the problem happening again. An episode counts when any of it falls in the window."""
    until = until or time.time() + 1
    rows = history(since - 7 * 86400)      # a little earlier, so an episode that began before the window joins up
    summ = {}
    for r in rows:
        if r.get("status") == "firing" and r.get("summary"):
            summ[key(r.get("labels", {}))] = r["summary"]
    out = {}
    for k, eps in episodes(rows).items():
        d = dict(k)
        c, a, h = d.get("customer", ""), d.get("alertname", ""), d.get("host", "")
        if (customer and c != customer) or (machine and h != machine.split(":")[0].upper()):
            continue
        for st, en, _ in eps:
            if st >= until or (en is not None and en < since):
                continue
            e = out.setdefault((c, a, h), {"n": 0, "last": 0, "summary": ""})
            e["n"] += 1
            if st >= e["last"]:
                e["last"], e["summary"] = st, summ.get(k, e["summary"])
    return out


def _firings(fp, since):
    return {r["start"] for r in history(since) if r["fp"] == fp and r["status"] == "firing"}


def flapping_state(alert):
    """Returns None (normal), 'first' (just started flapping: send one summary email)
    or 'quiet' (flapping and already told: don't email)."""
    fp = alert.get("fingerprint", "")
    if not fp:
        return None
    n = len(_firings(fp, time.time() - FLAP_WINDOW))
    if n < FLAP_COUNT:
        return None
    try:
        with open(FLAP_FILE) as f:
            told = json.load(f)
    except (OSError, ValueError):
        told = {}
    told = {k: v for k, v in told.items() if time.time() - v < FLAP_QUIET}
    if fp in told:
        return "quiet"
    told[fp] = time.time()
    with open(FLAP_FILE, "w") as f:
        json.dump(told, f)
    return "first"


def flap_count(alert):
    return len(_firings(alert.get("fingerprint", ""), time.time() - FLAP_WINDOW))


# ----------------------------------------------------------------- silences
def matchers_for(labels):
    return {k: labels[k] for k in KEY_LABELS if labels.get(k)}


def ignore_link(labels):
    from fixes import HUB_URL, sign
    m = matchers_for(labels)
    if not m.get("alertname"):
        return None
    return f"{HUB_URL}/silence?t={sign({'s': m})}"


def create_silence(matchers, hours, comment, user):
    now = datetime.now(timezone.utc)
    body = {"matchers": [{"name": k, "value": v, "isRegex": False, "isEqual": True} for k, v in matchers.items()],
            "startsAt": now.isoformat(), "endsAt": (now + timedelta(hours=hours)).isoformat(),
            "createdBy": user, "comment": comment or "Ignored from the monitoring hub"}
    r = requests.post(f"{AM_URL}/api/v2/silences", json=body, timeout=10)
    r.raise_for_status()
    return r.json().get("silenceID")


def active_silences():
    r = requests.get(f"{AM_URL}/api/v2/silences", timeout=10)
    r.raise_for_status()
    return sorted((s for s in r.json() if s.get("status", {}).get("state") == "active"),
                  key=lambda s: s.get("endsAt", ""))


def expire_silence(sid):
    r = requests.delete(f"{AM_URL}/api/v2/silence/{sid}", timeout=10)
    r.raise_for_status()
