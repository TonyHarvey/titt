"""The Today page (hub 2.39.0): one page each morning across every customer.

* What broke overnight: every alert that fired since the evening before (from Prometheus' ALERTS history),
  and whether it is still open, was fixed by the hub, or cleared by itself.
* What the hub did by itself: automatic fixes (auto-heal), patch nights, automatic agent updates and deploys,
  automatic AD clean-up, and machines that restarted.
* The three things that need you: everything still wrong, ranked, so the most important comes first.

Read-only: it only reads Prometheus, Alertmanager and the hub's own log files.
"""
import json
import safefile
import store
import logging
import os
import re
import time
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

from common import prom, prom_range

log = logging.getLogger("today")
UK = ZoneInfo("Europe/London")
STATE_DIR = os.environ.get("STATE_DIR", "/var/lib/alert-assistant")
# Audit "user" values for things the hub did on its own (not a person pressing a button).
AUTO_USERS = {"auto-heal", "patch-night", "automatic", "hub", "watchers", "scheduler"}
AUTO_ACTION_NAMES = {
    "patch-night": "Patch night", "agent-publish": "Put the new agent on the file share", "fix": "Ran a fix",
    "ad-disable-users": "Disabled stale AD users", "ad-disable-computers": "Disabled stale AD computers",
    "ad-delete-computers": "Deleted old AD computers", "restart": "Restart", "firmware": "Firmware update", "wake": "Woke a machine", "health-test": "Health test",
}
WINDOWS = {"night": "Since 6pm yesterday", "24": "Last 24 hours", "72": "Last 3 days"}


def window_start(key="night", now=None):
    """Unix time the page looks back to. 'night' = the most recent 6pm that is at least 6 hours ago."""
    now = now or datetime.now(UK)
    if key in ("24", "72"):
        return (now - timedelta(hours=int(key))).timestamp()
    t = now.replace(hour=18, minute=0, second=0, microsecond=0)
    while now - t < timedelta(hours=6):
        t -= timedelta(days=1)
    return t.timestamp()


def _host(inst):
    return (inst or "").split(":")[0]


EXTRA = ("app", "module", "volume", "service", "vm", "product", "nic")


def _k(labels):
    """(customer, instance, alertname, (other identifying labels)): two apps crashing on one PC, or two full disks,
    are separate alerts, so one can't borrow the other's state, summary or links."""
    return (labels.get("customer", ""), labels.get("instance", ""), labels.get("alertname", ""),
            tuple(str(labels.get(x, "")) for x in EXTRA))


def _alert_history(start, end):
    """{(customer, instance, alertname): {first, last, severity, labels}} for alerts firing at any point in the window."""
    step = max(60, int((end - start) / 300))      # at most ~300 points per series
    out = {}
    for labels, vals in prom_range('ALERTS{alertstate="firing"}', start, end, step):
        if not vals:
            continue
        k = _k(labels)
        cur = out.setdefault(k, {"first": vals[0][0], "last": vals[-1][0], "severity": labels.get("severity", "warning"),
                                 "labels": labels})
        cur["first"] = min(cur["first"], vals[0][0])
        cur["last"] = max(cur["last"], vals[-1][0])
        if labels.get("severity") == "critical":
            cur["severity"] = "critical"
    return out, step


def _read_jsonl(path):
    return store.read_log(path)


def _audit_since(since):
    """Hub audit log entries since a unix time, oldest first."""
    import actions as A
    out = []
    for e in _read_jsonl(A.AUDIT):
        try:
            t = datetime.fromisoformat(e.get("time", "")).timestamp()
        except ValueError:
            continue
        if t >= since:
            e["_t"] = t
            out.append(e)
    return out


def gather(key="night", active=None, now_ts=None):
    """Everything the Today page shows. active = the current unsilenced firing alerts as (labels, annotations, startsAt)."""
    now_ts = now_ts or time.time()
    start = window_start(key, datetime.fromtimestamp(now_ts, UK))
    d = {"start": start, "end": now_ts, "errors": []}
    active = active or []
    # Start fresh: a machine's alerts from before it are dealt with; anything happening again still shows (freshstart.py)
    import freshstart
    F = freshstart.Fresh()
    raw_active = list(active)
    raw_keys = {_k(l) for l, _, _ in active}
    active, hidden = F.apply(active)
    again_keys = {_k(l) for l, a, _ in active
                  if (a or {}).get("_fresh") == "again"}

    def fresh_t(cust, inst):
        return F.since(cust, inst)
    open_keys = {_k(l) for l, _, _ in active}
    left_out = raw_keys - open_keys      # still firing, but from before a Start fresh with nothing new since
    ann = {_k(l): a for l, a, _ in active}
    import noise
    since_by_key = {}
    for l, a, st in active:
        b = noise._ts((a or {}).get("_since") or st)
        k = _k(l)
        if b:
            since_by_key[k] = min(b, since_by_key.get(k, b))

    # --- automatic fixes (auto-heal) in the window
    import autoheal
    runs = [r for r in autoheal.recent_runs(max(1, (now_ts - start) / 86400 + 0.1)) if r.get("t", 0) >= start]
    # "Fixed" needs evidence: the fix ran without an error AND its alert isn't firing any more. A fix that ran but
    # left the alert firing is "ran, still open", not fixed (Today, the app and the TV count only real fixes).
    still = {(l.get("customer", ""), freshstart.host(l.get("instance")), l.get("alertname", "")) for l, _, _ in raw_active}
    for r in runs:
        r["outcome"] = ("failed" if not r.get("ok") else
                        "still_open" if (r.get("customer", ""), freshstart.host(r.get("machine")), r.get("alert", "")) in still
                        else "fixed")
    d["autofixes"] = runs
    d["fixed_count"] = sum(1 for r in runs if r["outcome"] == "fixed")
    fixed_by_hub = {(r.get("customer", ""), r.get("machine", ""), r.get("alert", "")) for r in runs if r.get("ok")}

    # --- what broke
    try:
        hist, step = _alert_history(start, now_ts)
    except Exception as e:
        log.exception("alert history query failed")
        d["errors"].append(f"Couldn't read alert history from Prometheus: {e}")
        hist, step = {}, 300
    broke, earlier = [], []
    for k, h in hist.items():
        if k[2] in ("Watchdog", "InfoInhibitor"):
            continue
        began_before = h["first"] <= start + step       # was already firing when the window started
        if k in since_by_key:      # an open alert: when its problem began, by the same episode rule Overview, the machine
            began_before = since_by_key[k] <= start     # page and the app use for "since when" (a gap in ALERTS at the
            # start, e.g. a Prometheus restart, made it look new; a laptop that was off for hours starts a new episode)
        if k in open_keys:
            state = "open"
        elif k[:3] in fixed_by_hub:
            state = "fixed"
        elif h["last"] >= now_ts - 2 * step - 60:
            state = "silenced"                           # still firing in Prometheus, but silenced/ignored
        else:
            state = "cleared"
        ft = fresh_t(k[0], k[1])
        if k in left_out:
            hidden.setdefault(freshstart.host(k[1]), set()).add(k[2])
            continue
        if ft and h["first"] < ft and k not in open_keys:
            hidden.setdefault(freshstart.host(k[1]), set()).add(k[2])
            continue
        if ft and h["first"] < ft and k in open_keys and k not in again_keys:
            continue
        row = {"customer": k[0], "instance": k[1], "machine": _host(k[1]), "alert": k[2], "severity": h["severity"],
               "first": h["first"], "last": h["last"], "state": state, "labels": h["labels"],
               "summary": (ann.get(k) or {}).get("summary", ""),
               "recurring": k in again_keys or bool(ft and h["first"] >= ft and (k[0], freshstart.host(k[1]), k[2]) in F._fired_before())}
        (earlier if began_before else broke).append(row)
    order = {"open": 0, "fixed": 1, "cleared": 2, "silenced": 3}
    broke.sort(key=lambda r: (order[r["state"]], r["severity"] != "critical", -r["first"]))
    d["broke"], d["earlier"] = broke, earlier

    # --- restarts in the window (Windows and Linux)
    restarts = []
    try:
        for l, v in prom(f"windows_system_boot_time_timestamp > {start:.0f}") + prom(f"node_boot_time_seconds > {start:.0f}"):
            restarts.append({"customer": l.get("customer", ""), "instance": l.get("instance", ""), "machine": _host(l.get("instance")),
                             "t": v})
    except Exception as e:
        log.exception("restart query failed")
        d["errors"].append(f"Couldn't read restart times: {e}")
    d["restarts"] = sorted(restarts, key=lambda r: r["t"])

    # --- other things the hub did by itself (audit log)
    auto = []
    for e in _audit_since(start):
        if e.get("user") not in AUTO_USERS or (e.get("action") == "fix" and e.get("user") == "auto-heal"):
            continue                                     # auto-heal fixes are listed from their own log
        if e.get("stage") not in (None, "done", "requested", "ok", "failed", "error"):
            continue
        auto.append(e)
    d["auto_actions"] = group_actions(auto)

    # --- patch nights that ran in the window
    pn = []
    try:
        import patch_night
        for r in patch_night._load(patch_night.RUNS, []):
            if r.get("started", 0) >= start:
                bad = [m for m, x in r.get("results", {}).items() if x.get("state") != "done"]
                pn.append({"customer": r["customer"], "state": r.get("state"), "bad": bad if r.get("state") == "done" else [],
                           "servers": sum(len(w) for w in r.get("waves", [])), "offline": r.get("offline", [])})
    except Exception as e:
        log.exception("patch night read failed")
    d["patch_nights"] = pn

    try:      # hub 2.67.1: incidents (several alerts at one office at once) in the window
        import incidents
        d["incidents"] = [{"id": i["id"], "customer": i["customer"], "site": incidents.site_title(i["site"]),
                           "start": i["start"], "end": i.get("end"), "alerts": len(i["members"]),
                           "cause": incidents.cause_text(i)}
                          for i in incidents.recent(days=8) if i["start"] >= start or not i.get("end")]
    except Exception:
        log.exception("incidents read failed")
        d["incidents"] = []
    d["needs"] = needs_you(active, runs, pn)
    d["fresh_hidden"] = {m: len(v) for m, v in hidden.items()}
    return d


def group_actions(auto):
    """What the hub did by itself, as lines for Today (web and app). Hub 2.64.1: the same action with the same outcome on
    many machines within 10 minutes is one line ("12 machines"), and the hub's own check of a fix's log afterwards
    (fix-check) only shows when the fix didn't help. Each line: action, title, word, bad (True/False/None for a warning),
    who, detail, machines, customer, stage, result, _t."""
    groups = {}
    for e in auto:
        act = e.get("action", "")
        if act == "patch-night":
            continue                                    # listed from the patch night runs
        if act == "fix-check" and e.get("stage") not in ("failed", "error"):
            continue
        title = AUTO_ACTION_NAMES.get(act, act)
        if e.get("fix"):
            try:
                import fixes
                from web_core import AUTOHEAL_TITLES
                ft = fixes.FIXES.get(e["fix"], (e["fix"],))[0]
                title = AUTOHEAL_TITLES.get(e["fix"]) or re.sub(r"\s*'?\{\w+\}'?", "", ft).strip() or e["fix"]
            except Exception:
                title = e["fix"]
        if act == "fix-check":
            title = f"Check after '{title}'"
        bad = e.get("stage") in ("failed", "error")
        word = "didn't help" if bad and act == "fix-check" else "failed" if bad else "done"
        if act == "health-test":
            nf = e.get("failed") if "failed" in e else int((re.search(r"(\d+) failed", str(e.get("result", ""))) or [0, 0])[1])
            nw = e.get("warned") if "warned" in e else int((re.search(r"(\d+) warnings", str(e.get("result", ""))) or [0, 0])[1])
            bad = bool(nf)
            word = f"{nf} not working" if nf else f"{nw} warning{'s' if nw != 1 else ''}" if nw else "all OK"
            if nw and not nf:
                bad = None
        detail = str(e.get("result") or e.get("step") or "")[:160]
        key = (e.get("customer", ""), act, title, word, "" if e.get("machine") else detail, int(e["_t"] // 600))
        g = groups.get(key)
        if not g:
            g = groups[key] = {"action": act, "title": title, "word": word, "bad": bad, "customer": e.get("customer", ""),
                               "stage": e.get("stage"), "result": detail, "_t": e["_t"], "machines": [], "details": []}
        g["_t"] = max(g["_t"], e["_t"])
        if e.get("machine") and e["machine"] not in g["machines"]:
            g["machines"].append(e["machine"])
        if detail and detail not in g["details"]:
            g["details"].append(detail)
    out = []
    for g in groups.values():
        ms = g["machines"]
        g["who"] = (f"{len(ms)} machines" if len(ms) > 1 else ms[0] if ms else "Hub")
        g["machine"] = ", ".join(ms[:12]) + (f" and {len(ms) - 12} more" if len(ms) > 12 else "") if len(ms) > 1 else (ms[0] if ms else "")
        g["detail"] = (g["machine"] + ". " if len(ms) > 1 else "") + " / ".join(g.pop("details")[:2])
        out.append(g)
    out.sort(key=lambda g: g["_t"])
    return out[-40:]


def needs_you(active, autofixes, patch_nights):
    """Everything that needs a person, most important first. Each item: score, title, why, link, customer."""
    from urllib.parse import quote
    items = []

    # hub problems first: while the hub is broken, other alerts may not arrive
    try:
        import selfcheck
        st = selfcheck.status()
        if st:
            checks, t = st
            bad = [n for n, c in checks.items() if not c["ok"]]
            if time.time() - t > 900:
                bad.append("self-check not running")
            if bad:
                items.append({"score": 100, "kind": "hub", "title": "The hub itself has a problem",
                              "why": ", ".join(bad) + ". While it's broken, other alerts may not reach you.",
                              "link": "/settings?tab=health", "label": "Hub health", "customer": ""})
    except Exception:
        log.exception("selfcheck status failed")

    try:
        import healthtest
        last = healthtest.last()
        if last and (last.get("failed") or last.get("warned")):
            nf, nw = last.get("failed", 0), last.get("warned", 0)
            title = (f"Health test: {nf} hub feature{'s' if nf != 1 else ''} not working" if nf else
                     f"Health test: {nw} warning{'s' if nw != 1 else ''}")
            bad = [c for c in last.get("checks", []) if c["status"] == ("fail" if nf else "warn")]
            names = [c["name"] for c in bad]
            why = (", ".join(names[:6]) + (f" and {len(names) - 6} more" if len(names) > 6 else "") + "."
                   + (f" {bad[0].get('detail', '')[:160]}" if len(bad) == 1 else " Open the results for what to do."))
            items.append({"score": 60 if nf else 35, "kind": "hub", "title": title,
                          "why": why,
                          "link": "/settings?tab=health#healthtest", "label": "See the results", "customer": "",
                          "since": datetime.fromtimestamp(last.get("at", time.time()), UK).isoformat()})
    except Exception:
        log.exception("health test status failed")

    # open alerts, one item per machine (its worst alert first)
    per = {}
    for l, a, started in active:
        if l.get("alertname") in ("Watchdog", "InfoInhibitor"):
            continue
        k = (l.get("customer", ""), l.get("instance", "") or l.get("customer", ""))
        per.setdefault(k, []).append((l, a, started))
    for (cust, inst), al in per.items():
        al.sort(key=lambda x: (x[0].get("severity") != "critical", x[2]))
        l, a, started = al[0]
        crit = any(x[0].get("severity") == "critical" for x in al)
        down = any(x[0].get("alertname", "").lower().endswith(("down", "offline", "unreachable")) for x in al)
        server = l.get("role", "") not in ("workstation",)
        import noise
        began = (a or {}).get("_since") or started      # when the problem began, not when this firing did
        age_h = (time.time() - noise._ts(began)) / 3600 if noise._ts(began) else 0
        score = (90 if crit else 50) + (8 if down else 0) + (6 if server else 0) + min(age_h / 12, 5)
        names = list(dict.fromkeys(x[0].get("alertname", "") for x in al))
        title = f"{_host(inst) or cust}: {names[0]}" + (f" and {len(names) - 1} more" if len(names) > 1 else "")
        if any((x[1] or {}).get("_fresh") == "again" for x in al):
            title += " (again since the fresh start)"
        why = (a or {}).get("summary") or (a or {}).get("description") or ""
        link = f"/machine?m={quote(cust + '|' + inst)}" if inst and inst != cust else f"/?c={quote(cust)}"
        items.append({"score": score, "kind": "alert", "title": title, "why": why, "link": link, "label": "Open",
                      "customer": cust, "labels": l, "severity": "critical" if crit else "warning", "since": began})

    # hub 2.67.1: an open incident is ONE thing that needs you, not one item per machine in it
    try:
        import incidents
        for inc in incidents.recent(days=2):
            if inc.get("end") or not inc.get("emailed"):
                continue
            live = [m for m in inc["members"] if m.get("end") is None]
            hosts = {(inc["customer"], incidents._host(m.get("instance")) or m.get("alertname")) for m in live}
            items[:] = [x for x in items if not (x.get("kind") == "alert" and
                                                 (x.get("customer"), _host((x.get("labels") or {}).get("instance"))
                                                  or (x.get("labels") or {}).get("alertname")) in hosts)]
            items.append({"score": 99, "kind": "incident", "customer": inc["customer"],
                          "title": f"Incident at {incidents.site_title(inc['site'])}: {len(live)} problem{'s' if len(live) != 1 else ''} at once",
                          "why": f"Likely cause: {incidents.cause_text(inc)}. Fix that first; the rest are probably behind it.",
                          "link": f"/incident?id={quote(inc['id'])}", "label": "Open the timeline",
                          "since": datetime.fromtimestamp(inc["start"], UK).isoformat()})
    except Exception:
        log.exception("incidents read failed")

    # automatic fixes that didn't work
    for r in autofixes:
        if not r.get("ok"):
            items.append({"score": 80, "kind": "autofix", "title": f"{_host(r.get('machine'))}: automatic fix didn't work",
                          "why": f"{r.get('fix_title') or r.get('fix')} ({r.get('alert', '')}): {r.get('result', '')}"[:240],
                          "link": f"/machine?m={quote(r.get('customer', '') + '|' + r.get('machine', ''))}&tab=fix",
                          "label": "Fix it", "customer": r.get("customer", "")})
    # machines where auto-heal paused itself
    try:
        import autoheal
        for k, v in autoheal.paused().items():
            items.append({"score": 70, "kind": "paused", "title": f"{_host(k.split('|')[-1])}: automatic fixes paused",
                          "why": f"{v.get('runs', '?')} automatic fixes in 7 days for {v.get('alert', 'the same problem')}. "
                                 "The root cause needs a look.",
                          "link": "/settings?tab=autoheal", "label": "Auto-heal", "customer": k.split("|")[0]})
    except Exception:
        log.exception("autoheal paused read failed")
    for p in patch_nights:
        if p["bad"]:
            items.append({"score": 75, "kind": "patch", "title": f"Patch night: {len(p['bad'])} server"
                          f"{'s' if len(p['bad']) != 1 else ''} need a look",
                          "why": ", ".join(p["bad"]), "link": f"/customer?c={quote(p['customer'])}&tab=patch",
                          "label": "Patch nights", "customer": p["customer"]})

    # servers waiting over a week for a restart
    try:
        for l, v in prom('(monitoring_reboot_pending == 1) and on (customer, instance) '
                         '((time() - windows_system_boot_time_timestamp) > 7 * 86400) '
                         'and on (customer, instance) up{job="windows",role!="workstation"}'):
            items.append({"score": 30, "kind": "restart", "title": f"{_host(l.get('instance'))}: restart needed",
                          "why": "Updates are waiting for a restart and it hasn't restarted for over a week.",
                          "link": f"/machine?m={quote(l.get('customer', '') + '|' + l.get('instance', ''))}&tab=fix#restart",
                          "label": "Schedule a restart", "customer": l.get("customer", "")})
    except Exception:
        log.exception("restart-needed query failed")

    # Proxmox containers with updates waiting, or whose update check fails (hub 2.46.0 container updates)
    try:
        import pve_updates as PU
        import re as _re
        for k in PU._load(PU.CONF):
            cust, host = k.split("|", 1)
            r = PU.results(cust, host)
            cts = r.get("cts", {})
            n = sum(1 for x in cts.values() if x.get("pkgs"))
            sec = sum(1 for x in cts.values() for p in x.get("pkgs", []) if p.get("security"))
            lj = r.get("last_job") or {}
            failed = [i for i in lj.get("ids", []) if not (lj.get("cts", {}).get(i, {}).get("state") == "done"
                                                           and lj["cts"][i].get("rc") == 0)] if not lj.get("error") else []
            link = f"/?c={quote(cust)}#" + "fold-" + _re.sub(r"[^a-z0-9]+", "-", f"{cust} guests {host}".lower()).strip("-")
            if failed and not r.get("job") and time.time() - (lj.get("at") or 0) < 7 * 86400:
                items.append({"score": 45, "kind": "ctupdates", "title": f"{host}: container updates failed in CT {', '.join(failed)}",
                              "why": "The last install didn't finish in these containers. The log is on the Overview card.",
                              "link": link, "label": "See why", "customer": cust})
            elif r.get("error"):
                items.append({"score": 25, "kind": "ctupdates", "title": f"{host}: couldn't check containers for updates",
                              "why": str(r["error"])[:200], "link": link, "label": "Containers", "customer": cust})
            elif sec:
                items.append({"score": 30, "kind": "ctupdates",
                              "title": f"{host}: {sec} security update{'s' if sec != 1 else ''} waiting in {n} container{'s' if n != 1 else ''}",
                              "why": "Install them from the Overview's container card (a snapshot of each is taken first).",
                              "link": link, "label": "Install", "customer": cust})
    except Exception:
        log.exception("container updates read failed")

    try:
        import github_update as G
        from version import HUB_VERSION
        newer = G.newer_available(HUB_VERSION) if G.configured() else ""
        if newer:
            items.append({"score": 20, "kind": "update", "title": f"Hub {newer} is available",
                          "why": "A new hub version is on GitHub. Settings > Hub upkeep > Update now installs it.",
                          "link": "/settings?tab=hub", "label": "Update now", "customer": ""})
    except Exception:
        log.exception("github update check failed")
    items.sort(key=lambda x: -x["score"])
    return items
