"""Start fresh (hub 2.45.2, evidence rule 2.46.5): one place that decides how a machine's alerts show after someone
pressed Start fresh.

An alert that was already firing before the fresh start is treated as dealt with: it is left out of Overview, Today,
the customer and machine pages, the phone app, Ask and the alert emails/pushes. It only shows again when there is real
new evidence after the fresh start, marked "again since the fresh start" when the same problem fired before:
  * a crash alert (AppKeepsCrashing, RepeatedBlueScreens) shows only once the app or PC has crashed again after the
    fresh start, whatever Alertmanager's start time says, and its summary then says how many crashes came since;
  * any other alert shows when it starts after the fresh start, unless it is the same problem carrying on: it was
    firing at the fresh start and only blinked off for under an hour since (a hub update, a Prometheus restart or a
    missed scrape re-fires an alert with a new start time without anything new having happened).
Nothing is silenced in Alertmanager and nothing is deleted.
"""
import json
import logging
import re
import time
from datetime import datetime
from zoneinfo import ZoneInfo

log = logging.getLogger("freshstart")
MONTH = 30 * 86400
GAP = 3600          # (= noise.GAP) an alert that comes back within this long of clearing is the same problem carrying on
CRASH_ALERTS = {"AppKeepsCrashing", "RepeatedBlueScreens"}


def host(inst):
    return (inst or "").split(":")[0].upper()


def load():
    """{(customer, HOST): time of its Start fresh}."""
    try:
        import fixes
        with open(fixes.FRESH_STORE) as f:
            return {(k.split("|", 1)[0], host(k.split("|", 1)[1])): v for k, v in json.load(f).items() if "|" in k and v}
    except (OSError, ValueError, ImportError):
        return {}


def ts(started):
    """Alertmanager's startsAt (ISO text, maybe with nanoseconds) -> epoch seconds; 0 if unreadable."""
    if isinstance(started, (int, float)):
        return float(started)
    s = re.sub(r"(\.\d{6})\d+", r"\1", str(started or "")).replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(s).timestamp()
    except ValueError:
        return 0


def _q(s):
    return str(s).replace("\\", "\\\\").replace('"', '\\"')


def _crash_sel(labels):
    """(metric family, PromQL selector) for a crash alert's own crashes, or (None, None)."""
    c, h, a = labels.get("customer", ""), host(labels.get("instance")), labels.get("alertname")
    sel = f'customer="{_q(c)}",instance=~"(?i){_q(h)}(:.*)?"'
    if a == "AppKeepsCrashing" and labels.get("app"):
        sel += f',app="{_q(labels["app"])}"'
        for k in ("kind", "module"):          # the alert is per app + faulting module; a crash elsewhere is another alert
            if k in labels:
                sel += f',{k}="{_q(labels[k])}"'
        return "monitoring_app_crash", sel
    if a == "RepeatedBlueScreens":
        return "monitoring_bugcheck", sel
    return None, None


_CACHE = {}      # (selector, fresh time) -> (when asked, answer): one page asks about the same alert more than once


def crashes_since(labels, t):
    """For a crash alert: (time of its newest crash, crashes counted since t). (0, 0) if unknown or not a crash alert.
    The agent only reports a 30-day count, so the count since t adds up the rises of that count (taken every 5 minutes);
    it's never below 1 when the newest crash is after t."""
    from common import prom
    fam, sel = _crash_sel(labels)
    if not fam:
        return 0, 0
    hit = _CACHE.get((sel, t))
    if hit and hit[0] > time.time() - 60:
        return hit[1]
    try:
        last = max([v for _, v in prom(f"max(max_over_time({fam}_last_timestamp_seconds{{{sel}}}[1h]))")] or [0])
        if last < t:
            _CACHE[(sel, t)] = (time.time(), (last, 0))
            return last, 0
        dur = max(300, int(time.time() - t))
        rise = f"sum({fam}_30d{{{sel}}}) - sum({fam}_30d{{{sel}}} offset 5m)"
        n = max([v for _, v in prom(f"sum_over_time(clamp_min({rise}, 0)[{dur}s:5m])")] or [0])
        _CACHE[(sel, t)] = (time.time(), (last, max(1, int(round(n)))))
        return _CACHE[(sel, t)][1]
    except Exception:
        log.exception("crash time query failed")
        return 0, 0


def _crashed_since(labels, t):
    return crashes_since(labels, t)[0] >= t


def _key(labels):
    import noise
    return noise.key(labels)


class Fresh:
    """Load once per page, then ask verdict() for each alert."""

    def __init__(self):
        self.fresh = load()
        self._before = None

    def since(self, customer, inst):
        return self.fresh.get((customer, host(inst)))

    def _fired_before(self):
        """{(customer, HOST, alertname)} that fired in the 30 days before that machine's fresh start."""
        if self._before is None:
            self._before = set()
            if self.fresh:
                try:
                    import noise
                    for r in noise.history(min(self.fresh.values()) - MONTH):
                        lab = r.get("labels", {})
                        k = (lab.get("customer", ""), host(lab.get("instance")))
                        t = ts(r["start"]) if r.get("start") else (r.get("t") or 0)   # start is ISO text, t is epoch
                        if r.get("status") == "firing" and k in self.fresh and self.fresh[k] - MONTH <= t < self.fresh[k]:
                            self._before.add(k + (lab.get("alertname", ""),))
                except Exception:
                    log.exception("alert history read failed")
        return self._before

    def _history(self):
        """Alert history rows from 30 days before the oldest fresh start, read once."""
        if not hasattr(self, "_hist"):
            self._hist = []
            if self.fresh:
                try:
                    import noise
                    self._hist = noise.history(min(self.fresh.values()) - MONTH)
                except Exception:
                    log.exception("alert history read failed")
        return self._hist

    def carried_on(self, labels, started, t):
        """True when an alert that (re)started after the fresh start t is the same problem carrying on: its episode
        (noise.episodes: firings that came back within an hour of clearing) began before t. A Prometheus or hub
        restart, or a missed scrape, gives an alert a new start time without anything new happening on the machine."""
        import noise
        if not hasattr(self, "_eps"):
            self._eps = noise.episodes(self._history())
        if noise.episode_start(labels, started, self._eps) >= t:
            return False
        k = noise.key(labels)        # it had cleared before the fresh start: what came after is a new firing
        fires = [noise._ts(r.get("start")) or r.get("t") or 0 for r in self._history()
                 if r.get("status") == "firing" and noise.key(r.get("labels", {})) == k]
        ends = [noise._ts(r.get("end")) or r.get("t") or 0 for r in self._history()
                if r.get("status") == "resolved" and noise.key(r.get("labels", {})) == k]
        before = [f for f in fires if f < t]
        return bool(before) and not any(max(before) <= e < t for e in ends)

    def verdict(self, labels, started):
        """None (no fresh start), "hide" (from before it), "again" (happening again) or "new".
        Only real new evidence after the fresh start brings an alert back; its start time alone isn't enough."""
        t = self.since(labels.get("customer", ""), labels.get("instance", ""))
        if not t or t < time.time() - MONTH:
            return None
        k = (labels.get("customer", ""), host(labels.get("instance")), labels.get("alertname", ""))
        before = ts(started) < t or self.carried_on(labels, started, t)
        if labels.get("alertname") in CRASH_ALERTS:
            if not _crashed_since(labels, t):
                return "hide"
            return "again" if before or k in self._fired_before() else "new"
        if before:
            return "hide"
        return "again" if k in self._fired_before() else "new"

    def apply(self, active):
        """active = [(labels, annotations, startsAt)] -> (kept, {machine: {alert names left out}}). Kept alerts that are happening
        again get annotations["_fresh"] = "again" (labels are left alone: silences and links use them)."""
        if not self.fresh:
            return active, {}
        kept, hidden = [], {}
        for l, a, s in active:
            v = self.verdict(l, s)
            if v == "hide":
                hidden.setdefault(host(l.get("instance")) or l.get("customer", ""), set()).add(l.get("alertname", ""))
                continue
            if v == "again":
                a = {**(a or {}), "_fresh": "again"}
            if v in ("again", "new") and l.get("alertname") in CRASH_ALERTS:
                a = {**(a or {}), "summary": since_text(l, (a or {}).get("summary", ""), self.since(l.get("customer", ""), l.get("instance", "")))}
            kept.append((l, a, s))
        return kept, hidden


def since_text(labels, summary, t):
    """A crash alert's summary with how many of its crashes came after the fresh start, e.g.
    "...has crashed 410 times in 30 days, 3 crashes since the fresh start (last 15 Dec 14:02)"."""
    if not t or "since the fresh start" in (summary or ""):
        return summary
    last, n = crashes_since(labels, t)
    if not n:
        return summary
    what = ("blue screen" if n == 1 else "blue screens") if labels.get("alertname") == "RepeatedBlueScreens" else \
        ("crash" if n == 1 else "crashes")
    when = datetime.fromtimestamp(last, ZoneInfo("Europe/London")).strftime("%d %b %H:%M")
    return (summary.rstrip(". ") + f", {n} {what} "
            f"since the fresh start (last {when})")


AGAIN_TEXT = "again since the fresh start"
AGAIN_BADGE = f" <span class='badge warn'>{AGAIN_TEXT}</span>"
