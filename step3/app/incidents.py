"""Site incidents (hub 2.67.0): alerts that start together at one office become one incident, with one email and
one timeline; alerts from machines behind something that is already down are held back.

Why: when a switch, the VPN to a branch office or the internet line fails, every PC, phone and server behind it alerts
at once. That used to mean a dozen emails, each with its own AI guess, none saying "it's the switch".

How alert_app.py uses it (incidents.intercept / on_resolved):
  * Held back: a reachability alert (MachineDown, LinuxHostDown, SwitchUnreachable...) for a machine whose way to the
    hub is already broken is not emailed. "Its way" is, in order: the office's VPN or internet (SiteVPNDown /
    InternetDown at its site), the switch it was last seen on (sitemap.last_switch + SwitchUnreachable), or the Proxmox
    / Hyper-V host it runs on (expected_off.guests_of + MachineDown / LinuxHostDown). The parent's incident lists it.
    When the parent clears and the child is still firing, the child is emailed then, saying it was held back.
  * Grouped: every new alert waits HOLD_S (60 s, INCIDENT_HOLD_S in config.env; 0 = off) in a queue per office. When
    the wait is over, MIN_ALERTS or more different problems at the same office (or any held-back alert) make an
    incident: one email that names the likely cause, lists every alert and links the timeline. Fewer are emailed
    one by one exactly as before. While an incident is open, new alerts at that office within JOIN_S join it quietly.
    An alert that clears while still in the queue (a blip under a minute) is never emailed.
  * Over: when every alert in it has cleared, one "incident over" email with how long it lasted.

The timeline (timeline()) is put together when the page or email asks for it, from what the hub already keeps: the
alert history, the office's internet / VPN / phone-system tests and router WAN ports (Prometheus), what the hub did
(actions.log: fixes, restarts, update jobs, patch nights), new devices and devices that moved switch port, and the
machines' own error log lines (when Logs are on).

Incidents are kept in STATE_DIR/incidents.json (last 300).
"""
import logging
import os
import re
import secrets
import threading
import time
from datetime import datetime
from zoneinfo import ZoneInfo

import store

STATE_DIR = os.environ.get("STATE_DIR", "/var/lib/alert-assistant")
FILE = os.path.join(STATE_DIR, "incidents.json")
AM_URL = os.environ.get("AM_URL", "http://127.0.0.1:9093")
HOLD_S = int(os.environ.get("INCIDENT_HOLD_S", "60") or 0)
MIN_ALERTS = 3
JOIN_S = 30 * 60
KEEP = 300
UK = ZoneInfo("Europe/London")
log = logging.getLogger("incidents")

# Alerts that mean "the hub can't reach it": the ones a broken path in front of the machine explains.
REACH = {"MachineDown", "LinuxHostDown", "AgentScriptsNotRunning", "ServerHardwareUnreachable", "ProxmoxExporterDown",
         "UPSNotReadable", "RouterSNMPUnreachable", "SwitchUnreachable", "PhoneSystemUnreachable", "ExporterCollectorFailing",
         "PhoneCallQualityPoor", "InternetPacketLoss", "InternetSlow"}
# Whole-office parents, and what they explain at that office
# (InternetDown fires while the office's data still reaches the hub, so its machines are reachable: it only explains
# the things that go over the internet. A line that is really down silences the whole office: CustomerSiteSilent.)
SITE_PARENTS = {"InternetDown": {"PhoneSystemUnreachable", "PhoneCallQualityPoor", "InternetPacketLoss", "InternetSlow"},
                "SiteVPNDown": REACH - {"InternetPacketLoss", "InternetSlow"}}
HOST_DOWN = {"MachineDown", "LinuxHostDown"}
# Most likely cause first, when several things started together
ROOT_ORDER = ("UPSOnBattery", "InternetDown", "SiteVPNDown", "RouterWANLinkDown", "WANLinkFlapping", "SwitchUnreachable",
              "RouterRebooted", "RouterSNMPUnreachable", "SwitchPortFlapping", "LinuxHostDown", "MachineDown",
              "PhoneSystemUnreachable", "InternetPacketLoss", "PhoneCallQualityPoor")
CAUSE_TEXT = {
    "UPSOnBattery": "a power cut (the UPS is on battery)",
    "InternetDown": "the office's internet line",
    "SiteVPNDown": "the VPN between the offices (or the branch office's line)",
    "RouterWANLinkDown": "an internet connection on the router dropping",
    "WANLinkFlapping": "the internet connection going up and down",
    "SwitchUnreachable": "a switch (power or its link to the router)",
    "RouterRebooted": "the router restarting",
    "RouterSNMPUnreachable": "the router not answering",
    "SwitchPortFlapping": "a switch port dropping",
    "LinuxHostDown": "a server host going down (and everything running on it)",
    "MachineDown": "a server going down (and everything that needs it)",
    "PhoneSystemUnreachable": "the phone system's server not answering",
    "InternetPacketLoss": "the internet line losing packets",
    "PhoneCallQualityPoor": "poor quality on the line to the phone system",
}

_lock = threading.RLock()
_pending = {}          # (customer, site) -> {"first": t, "alerts": [alert, ...]}
_planned = {}          # hub 2.67.1: fingerprint -> {"until", "alert", "why"}: down because the hub restarted it
_flusher = {"thread": None}
PLANNED_ALERTS = {"MachineDown", "AgentScriptsNotRunning"}
_fire = {"fn": None, "incident": None, "loaded": False}
PENDING = os.path.join(STATE_DIR, "incident-pending.json")     # hub 2.67.1: alerts in the wait survive a hub restart (else no email until AM repeats)


def _persist():
    """Save the waiting alerts (call with _lock held)."""
    try:
        store.save(PENDING, {"buckets": [[c, st, b["first"], b["alerts"]] for (c, st), b in _pending.items()],
                             "planned": _planned})
    except Exception:
        log.exception("couldn't save the alerts waiting to be grouped")


def _restore():
    """After a restart: put back the alerts that were waiting, and let the flusher decide them."""
    try:
        saved = store.load(PENDING, []) or []
    except Exception:
        saved = []
    rows = saved.get("buckets", []) if isinstance(saved, dict) else saved
    with _lock:
        if isinstance(saved, dict):
            for fp, x in (saved.get("planned") or {}).items():
                _planned.setdefault(fp, x)
            if saved.get("planned"):
                _start_flusher()
        for c, st, first, alerts in rows:
            b = _pending.setdefault((c, st), {"first": first, "alerts": []})
            b["first"] = min(b["first"], first)
            have = {a.get("fingerprint") for a in b["alerts"]}
            b["alerts"] += [a for a in alerts if not a.get("fingerprint") or a.get("fingerprint") not in have]
        if rows:
            log.info("put back %d alert(s) that were waiting to be grouped before the restart", sum(len(r[3]) for r in rows))
            _start_flusher()


# ------------------------------------------------------------------ helpers
def _host(inst):
    return str(inst or "").split(":")[0].upper()


def _site(lab, sites=None):
    """The office an alert belongs to: its site label, else the customer's only office, else main."""
    s = lab.get("site")
    if s:
        return s
    if sites is None:
        sites = _sites(lab.get("customer", ""))
    return next(iter(sites)) if len(sites) == 1 else "main"


_site_cache = {}


def _sites(cust):
    hit = _site_cache.get(cust)
    if hit and time.time() - hit[0] < 600:
        return hit[1]
    try:
        from common import prom
        q = str(cust).replace('"', "")
        s = {l.get("site") for l, _ in prom(f'group by (site) (probe_success{{customer="{q}"}} or up{{customer="{q}",job=~"snmp|snmp_switch"}})')
             if l.get("site")}
    except Exception:
        s = set()
    _site_cache[cust] = (time.time(), s)
    return s


def site_title(site):
    return "Main office" if site == "main" else "Home" if site == "home" else str(site).replace("-", " ").title() + " office"


def _akey(lab):
    return (lab.get("alertname", ""), _host(lab.get("instance")), lab.get("site", ""), lab.get("vm", ""),
            lab.get("service", ""), lab.get("volume", ""), lab.get("ifIndex", ""))


def _am_alerts():
    """Alerts firing now, as Alertmanager has them (silenced ones left out). [] if it doesn't answer."""
    import requests
    try:
        r = requests.get(f"{AM_URL}/api/v2/alerts", params={"active": "true", "silenced": "false"}, timeout=5)
        r.raise_for_status()
        return r.json()
    except Exception as e:
        log.warning("Alertmanager alerts unreadable: %s", e)
        return []


def _active():
    """Labels of the alerts firing now."""
    return [a.get("labels", {}) for a in _am_alerts()]


def _guests(cust, host):
    try:
        import expected_off
        return {_host(x["machine"]) for x in expected_off.guests_of(cust, host) if x.get("machine")}
    except Exception:
        return set()


def held_by(lab, firing):
    """The firing alert (labels) that explains this one, or None. firing: [labels] of everything firing now."""
    name, cust = lab.get("alertname", ""), lab.get("customer", "")
    if not cust or name not in REACH:
        return None
    me = _host(lab.get("instance"))
    sites = _sites(cust)
    site = _site(lab, sites)
    for p in firing:
        if p.get("customer") != cust or _akey(p) == _akey(lab):
            continue
        pn = p.get("alertname", "")
        if pn in SITE_PARENTS and name in SITE_PARENTS[pn] and _site(p, sites) == site:
            return p
    for p in firing:
        if p.get("customer") != cust or _akey(p) == _akey(lab):
            continue
        pn = p.get("alertname", "")
        if pn == "SwitchUnreachable" and name in REACH and name != "SwitchUnreachable" and me:
            try:
                import sitemap
                if (sitemap.last_switch(cust, me) or "").upper() == _host(p.get("instance")):
                    return p
            except Exception:
                log.exception("switch lookup failed")
        if pn in HOST_DOWN and name in ("MachineDown", "LinuxHostDown", "AgentScriptsNotRunning", "ExporterCollectorFailing") \
                and me and me != _host(p.get("instance")) and me in _guests(cust, p.get("instance")):
            return p
    return None


def describe(lab):
    """'SW-MAIN-1 isn't answering' style text for a parent alert."""
    n, i = lab.get("alertname", ""), lab.get("instance", "")
    s = site_title(lab.get("site") or "main")
    return {"InternetDown": f"{s}: internet is down", "SiteVPNDown": f"the VPN to {s} is down",
            "SwitchUnreachable": f"switch {i} isn't answering", "MachineDown": f"host {_host(i)} is down",
            "LinuxHostDown": f"host {_host(i)} is down"}.get(n, f"{n} on {_host(i) or s}")


def _summary(alert):
    a = alert.get("annotations", {}) or {}
    lab = alert.get("labels", {})
    return a.get("summary") or f"{lab.get('alertname')} on {_host(lab.get('instance'))}"


def _member(alert, held=None):
    lab = alert.get("labels", {})
    import noise
    return {"fp": alert.get("fingerprint", ""), "alertname": lab.get("alertname", ""), "instance": lab.get("instance", ""),
            "site": lab.get("site", ""), "severity": lab.get("severity", ""), "summary": _summary(alert),
            "start": noise._ts(alert.get("startsAt")) or time.time(), "end": None,
            "held": describe(held) if held else "", "held_fp": _akey(held) if held else None,
            "labels": {k: v for k, v in lab.items() if k in noise.KEY_LABELS + ("severity", "job")}}


# ------------------------------------------------------------------ state
def load():
    try:
        d = store.read(FILE)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def get(iid):
    return load().get(iid)


def recent(cust=None, days=30):
    since = time.time() - days * 86400
    return sorted((i for i in load().values() if (not cust or i["customer"] == cust) and i["start"] >= since),
                  key=lambda i: -i["start"])


def _save(fn):
    def f(d):
        fn(d)
        if len(d) > KEEP:
            for k in sorted(d, key=lambda k: d[k]["start"])[:len(d) - KEEP]:
                del d[k]
        return d
    return store.update(FILE, f, {})


def _open_for(cust, site, now=None):
    """The open incident at this office that was emailed and was active in the last JOIN_S, if any."""
    now = now or time.time()
    for i in load().values():
        if i["customer"] == cust and i["site"] == site and not i.get("end") and i.get("emailed") \
                and now - i.get("last", i["start"]) < JOIN_S:
            return i
    return None


def _root(members):
    def rank(m):
        n = m["alertname"]
        return (ROOT_ORDER.index(n) if n in ROOT_ORDER else len(ROOT_ORDER), bool(m["held"]), m["start"])
    return sorted(members, key=rank)[0] if members else None


def cause_text(inc):
    r = next((m for m in inc["members"] if m["fp"] == inc.get("root")), None)
    if not r:
        return "unknown"
    why = CAUSE_TEXT.get(r["alertname"], "")
    return f"{why}: {r['summary']}" if why else r["summary"]


# ------------------------------------------------------------------ from alert_app
def setup(fire_one, send_incident):
    """alert_app gives the functions that email one alert the normal way, and an incident."""
    _fire["fn"], _fire["incident"] = fire_one, send_incident
    if not _fire["loaded"]:
        _fire["loaded"] = True
        _restore()


def intercept(alert):
    """True when this module takes the firing alert (held back, queued or joined to an open incident); the caller
    emails it the normal way when False."""
    lab = alert.get("labels", {})
    cust = lab.get("customer")
    if not cust or not lab.get("alertname"):
        return False
    try:
        if lab.get("alertname") in PLANNED_ALERTS and lab.get("instance") and _fire["fn"]:
            import actions
            pr = actions.planned_restart(cust, lab["instance"])
            if pr:
                with _lock:
                    _planned[alert.get("fingerprint") or "|".join(_akey(lab))] = {"until": pr[1], "alert": alert, "why": pr[0]}
                    _start_flusher()
                log.info("held back %s on %s: %s", lab.get("alertname"), lab.get("instance"), pr[0])
                return True
    except Exception:
        log.exception("planned restart check failed")
    try:
        firing = _active()
        with _lock:
            queued = [a.get("labels", {}) for b in _pending.values() for a in b["alerts"]]
        parent = held_by(lab, firing + queued)
        site = _site(parent or lab)
        if parent and any(_akey(p) == _akey(parent) and p.get("customer") == parent.get("customer") for p in queued) \
                and HOLD_S > 0 and _fire["fn"]:
            with _lock:      # its parent is still waiting to be grouped: wait with it, it's held in the same incident
                b = _pending.setdefault((cust, site), {"first": time.time(), "alerts": []})
                b["alerts"].append(alert)
                _start_flusher()
            return True
        if parent:
            _join(cust, site, alert, parent)
            log.info("held back %s %s: %s", lab.get("alertname"), lab.get("instance"), describe(parent))
            return True
        if _open_for(cust, site):
            _join(cust, site, alert, None)
            with _lock:
                _start_flusher()     # sends "more alerts joined" a few minutes later
            return True
        if HOLD_S <= 0 or not _fire["fn"]:
            return False
        with _lock:
            b = _pending.setdefault((cust, site), {"first": time.time(), "alerts": []})
            if all(a.get("fingerprint") != alert.get("fingerprint") or not alert.get("fingerprint") for a in b["alerts"]):
                b["alerts"].append(alert)
            _start_flusher()
        return True
    except Exception:
        log.exception("incident check failed; emailing the alert on its own")
        return False


def _join(cust, site, alert, parent):
    now = time.time()
    m = _member(alert, parent)

    def f(d):
        inc = None
        for i in sorted(d.values(), key=lambda i: not i.get("emailed")):
            if i["customer"] == cust and i["site"] == site and not i.get("end") and now - i.get("last", i["start"]) < JOIN_S \
                    and (parent or i.get("emailed")):
                inc = i
                break
        if inc is None:
            iid = time.strftime("%Y%m%d-%H%M", time.localtime(now)) + "-" + secrets.token_hex(2)
            inc = d[iid] = {"id": iid, "customer": cust, "site": site, "start": m["start"], "last": now, "end": None,
                            "members": [], "root": None, "emailed": False}
            if parent:   # the parent is firing too (it was emailed on its own, or is in the queue)
                inc["members"].append({**_member({"labels": parent, "annotations": {}, "startsAt": ""}), "fp": "parent:" + "|".join(_akey(parent)),
                                       "start": now})
        if any(x["fp"] == m["fp"] and m["fp"] and x["end"] is None for x in inc["members"]):
            return
        if not parent and inc.get("emailed"):
            m["joined"] = now          # not held back: told about in the next update email (_updates)
        inc["members"].append(m)
        inc["last"], inc["start"] = now, min(inc["start"], m["start"])
        r = _root(inc["members"])
        inc["root"] = r["fp"] if r else None
    _save(f)


def _start_flusher():
    _persist()
    t = _flusher["thread"]
    if t and t.is_alive():
        return
    t = threading.Thread(target=_flush_loop, daemon=True, name="incident-flush")
    _flusher["thread"] = t
    t.start()


UPDATE_AFTER = 5 * 60     # alerts that joined an open incident are emailed together this long after the first one


def _flush_loop():
    while True:
        time.sleep(2)
        try:
            n = flush() + _updates() + planned_due()
            if not n:
                with _lock:
                    if not _pending and not _planned and not _waiting_updates():
                        return
        except Exception:
            log.exception("incident flush failed")


def _waiting_updates():
    return any(m.get("joined") for i in load().values() if not i.get("end") for m in i["members"])


def _updates(now=None, force=False):
    """One "N more alerts joined" email per incident, UPDATE_AFTER after the first of them joined."""
    now = now or time.time()
    due = {}

    def f(d):
        for i in d.values():
            new = [m for m in i["members"] if m.get("joined")]
            if new and (force or now - min(m["joined"] for m in new) >= UPDATE_AFTER):
                due[i["id"]] = [dict(m) for m in new if m["end"] is None]
                for m in new:
                    m.pop("joined", None)
    if not _waiting_updates():
        return 0
    _save(f)
    for iid, new in due.items():
        if new and _fire["incident"]:
            try:
                _fire["incident"](get(iid), new=new)
            except Exception:
                log.exception("incident update email failed")
    return len(due)


def planned_due(now=None):
    """hub 2.67.1: a machine the hub restarted that still isn't back PLANNED_WAIT later: email its alert now."""
    now = now or time.time()
    with _lock:
        due = [(fp, x) for fp, x in _planned.items() if now >= x["until"]]
        for fp, _ in due:
            _planned.pop(fp, None)
        if due:
            _persist()
    for _, x in due:
        mins = max(1, round((now - noise_ts(x["alert"].get("startsAt"))) / 60)) if x["alert"].get("startsAt") else None
        _safe_fire(x["alert"], f"This was held back because {x['why']}, but it still isn't back"
                               + (f" {mins} minutes after it went down." if mins else "."))
    return len(due)


def noise_ts(v):
    import noise
    return noise._ts(v) or time.time()


def flush(now=None, force=False):
    """Decides the queued alerts whose wait is over. Returns how many buckets it handled."""
    now = now or time.time()
    with _lock:
        due = [(k, b) for k, b in _pending.items() if force or now - b["first"] >= HOLD_S]
        for k, _ in due:
            _pending.pop(k, None)
        if due:
            _persist()
    for (cust, site), b in due:
        alerts = b["alerts"]
        if not alerts:
            continue
        firing = _active() + [a.get("labels", {}) for a in alerts]
        held = {id(a): held_by(a.get("labels", {}), firing) for a in alerts}
        keys = {_akey(a.get("labels", {})) for a in alerts}
        hosts = {_host(a.get("labels", {}).get("instance")) or a.get("labels", {}).get("alertname") for a in alerts}
        if (len(keys) >= MIN_ALERTS and len(hosts) >= 2) or any(held.values()):
            iid = _open(cust, site, alerts, held)
            try:
                if _fire["incident"]:
                    _fire["incident"](get(iid))
                _save(lambda d: d[iid].update(emailed=True) if iid in d else None)
            except Exception:
                log.exception("incident email failed; emailing the alerts one by one")
                for a in alerts:
                    _safe_fire(a)
        else:
            for a in alerts:
                _safe_fire(a)
    return len(due)


def _safe_fire(alert, note=""):
    try:
        _fire["fn"](alert, note)
    except Exception:
        log.exception("emailing an alert failed")


def _open(cust, site, alerts, held):
    now = time.time()
    members = [_member(a, held.get(id(a))) for a in alerts]
    iid = datetime.fromtimestamp(min(m["start"] for m in members), UK).strftime("%Y%m%d-%H%M") + "-" + secrets.token_hex(2)
    r = _root(members)
    ra = next((a for a in alerts if r and a.get("fingerprint", "") == r["fp"]), None)
    inc = {"id": iid, "customer": cust, "site": site, "start": min(m["start"] for m in members), "last": now, "end": None,
           "members": members, "root": r["fp"] if r else None, "emailed": False,
           # the root alert as Alertmanager sent it: one help desk ticket for the incident (zammad.on_alert)
           "root_alert": {k: ra.get(k) for k in ("labels", "annotations", "startsAt", "fingerprint")} if ra else None}
    _save(lambda d: d.__setitem__(iid, inc))
    log.info("incident %s at %s/%s: %d alerts, likely %s", iid, cust, site, len(members), r and r["alertname"])
    return iid


def on_resolved(alert):
    """True when this module took care of the clear (the alert was in the queue or in an incident): no per-alert
    'resolved' email then. The last clear of an incident sends 'incident over'; a parent's clear releases what it held."""
    fp = alert.get("fingerprint", "")
    lab = alert.get("labels", {})
    with _lock:
        for k, b in list(_pending.items()):
            n = len(b["alerts"])
            b["alerts"] = [a for a in b["alerts"] if not (fp and a.get("fingerprint") == fp)]
            if len(b["alerts"]) != n:
                if not b["alerts"]:
                    _pending.pop(k, None)
                _persist()
                log.info("%s on %s cleared within the wait: not emailed", lab.get("alertname"), lab.get("instance"))
                return True
    with _lock:
        if (fp and fp in _planned) or "|".join(_akey(lab)) in _planned:
            _planned.pop(fp, None)
            _planned.pop("|".join(_akey(lab)), None)
            _persist()
            log.info("%s on %s came back after the planned restart: not emailed", lab.get("alertname"), lab.get("instance"))
            return True
    import noise
    now = noise._ts(alert.get("endsAt")) or time.time()
    found, closed, release = {}, {}, []
    me = "|".join(_akey(lab))

    def f(d):
        for i in d.values():
            if i.get("end"):
                continue
            hit = False
            for m in i["members"]:
                if m["end"] is None and ((fp and m["fp"] == fp) or m["fp"] == "parent:" + me):
                    m["end"], hit = now, True
            if not hit:
                continue
            found[i["id"]] = True
            for m in i["members"]:
                if m["end"] is None and m.get("held_fp") and "|".join(m["held_fp"]) == me:
                    release.append(m)
            if all(m["end"] is not None for m in i["members"]):
                i["end"] = now
                closed[i["id"]] = i
    if (not fp and not lab) or not any(not i.get("end") for i in load().values()):
        return False
    _save(f)
    if release:
        _release(release)
    for i in closed.values():
        try:
            if _fire["incident"] and i.get("emailed"):
                _fire["incident"](i, over=True)
        except Exception:
            log.exception("incident over email failed")
    return bool(found)


def _release(members):
    """The parent cleared: anything it held that is still firing is a problem of its own. Email it now."""
    firing = {a.get("fingerprint", ""): a for a in _am_alerts()}
    for m in members:
        a = firing.get(m["fp"])
        if not a:
            continue
        a.setdefault("status", "firing")
        _safe_fire(a, f"This was held back while {m['held']}. That has cleared, but this is still a problem.")

        def f(d, fp=m["fp"]):
            for i in d.values():
                for x in i["members"]:
                    if x["fp"] == fp and x["end"] is None:
                        x["end"], x["released"] = time.time(), True
        _save(f)


# ------------------------------------------------------------------ timeline
def _uk(t, fmt="%H:%M"):
    return datetime.fromtimestamp(t, UK).strftime(fmt) if t else ""


def _transitions(q, start, end, on_text, off_text, step=30):
    """Times a 0/1 series went 1->0 (off_text) and 0->1 (on_text): [(t, labels, text, tone)]."""
    from common import prom_range
    out = []
    try:
        rows = prom_range(q, start, end, step)
    except Exception as e:
        log.warning("timeline query failed: %s", e)
        return out
    for l, vals in rows:
        prev = None
        for t, v in vals:
            up = v >= 1
            if prev is not None and up != prev:
                out.append((t, l, on_text if up else off_text, "ok" if up else "bad"))
            prev = up
    return out


def timeline(inc, before=1800, after=900):
    """[{"t", "what", "text", "tone"}] around the incident, oldest first. what = alert | network | hub | device | log."""
    cust, site = inc["customer"], inc["site"]
    start = inc["start"] - before
    end = (inc.get("end") or time.time()) + (after if inc.get("end") else 0)
    end = min(end, time.time())
    q = str(cust).replace('"', "")
    sites = _sites(cust)
    ev = []
    try:
        import noise
        for r in noise.history(start - 3600, end + 3600):     # rows are kept by when the hub heard of them
            lab = r.get("labels", {})
            if lab.get("customer") != cust:
                continue
            fire0 = r.get("status") == "firing"
            if not (start <= ((noise._ts(r.get("start")) if fire0 else noise._ts(r.get("end"))) or r.get("t", 0)) <= end):
                continue
            here = _site(lab, sites) == site
            if not here and lab.get("alertname") not in SITE_PARENTS:
                continue
            fire = r.get("status") == "firing"
            t = (noise._ts(r.get("start")) if fire else noise._ts(r.get("end"))) or r.get("t", 0)
            ev.append({"t": t, "what": "alert", "tone": "bad" if fire else "ok",
                       "text": ("" if fire else "Cleared: ") + (r.get("summary") or f"{lab.get('alertname')} {_host(lab.get('instance'))}")})
    except Exception:
        log.exception("timeline: alert history")
    for t, l, txt, tone in _transitions(f'max by (site, kind) (probe_success{{customer="{q}",site="{site}"}})', start, end,
                                        "working again", "stopped answering"):
        k = {"internet": "Internet tests", "vpn": "VPN to the office", "voip": "Phone system server"}.get(l.get("kind"), l.get("kind", "test"))
        ev.append({"t": t, "what": "network", "tone": tone, "text": f"{k} {txt}"})
    for t, l, txt, tone in _transitions(f'ifOperStatus{{customer="{q}",job="snmp",wan="yes",site="{site}"}} == 1 or '
                                        f'ifOperStatus{{customer="{q}",job="snmp",wan="yes",site="{site}"}} * 0', start, end,
                                        "came back up", "went down", step=60):
        ev.append({"t": t, "what": "network", "tone": tone,
                   "text": f"{l.get('instance', 'Router')} {l.get('ifDescr', 'WAN')} {txt}"})
    for t, l, txt, tone in _transitions(f'up{{customer="{q}",job=~"snmp|snmp_switch",site="{site}"}}', start, end,
                                        "answering again", "stopped answering", step=60):
        ev.append({"t": t, "what": "network", "tone": tone, "text": f"{l.get('instance', 'device')} {txt}"})
    try:
        from common import prom_range
        for l, vals in prom_range(f'sysUpTime{{customer="{q}",job="snmp",site="{site}"}} / 100', start, end, 60):
            prev = None
            for t, v in vals:
                if prev is not None and v + 90 < prev:
                    ev.append({"t": t - v, "what": "network", "tone": "warn", "text": f"{l.get('instance', 'Router')} restarted"})
                prev = v
    except Exception:
        pass
    try:
        import actions
        for e in actions.audit_tail(800):
            if e.get("customer") != cust:
                continue
            try:
                t = datetime.fromisoformat(e.get("time", "")).timestamp()
            except ValueError:
                continue
            if not (start - 5400 <= t <= end):
                continue
            what = e.get("action", "")
            if e.get("stage") not in (None, "", "requested", "done", "ok", "started"):
                continue
            words = {"patch-night": "Patch night started", "install": "Windows updates installing", "scan": "Update scan",
                     "restart": "Restart", "fix": "Fix run"}.get(what, what.replace("-", " ").capitalize())
            ev.append({"t": t, "what": "hub", "tone": "",
                       "text": f"TITT: {words}" + (f" on {e['machine']}" if e.get("machine") else "")
                       + (f" ({e.get('fix') or e.get('detail') or ''})".replace(" ()", "") if e.get("fix") or e.get("detail") else "")
                       + (f" by {e['user']}" if e.get("user") and e.get("user") not in ("agent",) else "")})
    except Exception:
        log.exception("timeline: hub actions")
    try:
        import cloudwatch as CW
        for mac, d in ((CW.load("devices.json").get(cust) or {}).get("devices") or {}).items():
            if start <= float(d.get("first") or 0) <= end and (d.get("site") or "main") == site and d.get("by") != "first scan":
                ev.append({"t": float(d["first"]), "what": "device", "tone": "warn",
                           "text": f"New device on the network: {d.get('name') or mac} {d.get('ip', '')}".strip()})
        import sitemap
        for mac, v in ((store.load(sitemap.SEEN, {}) or {}).get(cust) or {}).items():
            b = v.get("before")
            if b and start <= float(v.get("since") or 0) <= end:
                ev.append({"t": float(v["since"]), "what": "device", "tone": "",
                           "text": f"{mac} moved from {b.get('switch')} {b.get('port_name')} to {v.get('switch')} {v.get('port_name')}"})
    except Exception:
        log.exception("timeline: devices")
    try:
        import logs
        if logs.on():
            win0, win1 = inc["start"] - 900, min(inc["start"] + 900, time.time())
            seen = {}
            for t, l, line in logs.query(logs.selector(cust, level="error"), win0, win1, limit=400, direction="forward"):
                msg = re.sub(r"\s+", " ", str(line))[:140]
                k = (l.get("machine", ""), msg[:60])
                if k in seen:
                    seen[k]["n"] += 1
                    continue
                seen[k] = {"t": t, "what": "log", "tone": "", "n": 1, "text": f"{l.get('machine', '')}: {msg}"}
            for e in sorted(seen.values(), key=lambda e: -e["n"])[:15]:
                if e["n"] > 1:
                    e["text"] += f" (x{e['n']})"
                ev.append(e)
    except Exception:
        log.exception("timeline: logs")
    ev.sort(key=lambda e: e["t"])
    return ev


# ------------------------------------------------------------------ AI and email
def advice(inc, ev=None):
    """The AI's read of the incident (alert_app.ask_claude), or None. Never raises."""
    try:
        from typing import List
        from pydantic import BaseModel
        from common import ask_claude, network_snapshot

        class IncidentAdvice(BaseModel):
            headline: str
            likely_cause: str
            reasoning: str
            check_first: List[str]
            urgency: str
        ev = timeline(inc) if ev is None else ev
        payload = {"customer": inc["customer"], "office": site_title(inc["site"]),
                   "alerts": [{k: m[k] for k in ("alertname", "instance", "summary", "held")} | {"started": _uk(m["start"], "%H:%M:%S")}
                              for m in inc["members"]],
                   "hub_guess_of_cause": cause_text(inc),
                   "timeline": [{"time": _uk(e["t"], "%H:%M:%S"), "what": e["what"], "text": e["text"]} for e in ev[-80:]]}
        try:
            payload["network_snapshot"] = network_snapshot(inc["customer"])
        except Exception:
            pass
        system = ("You are a senior network and Windows engineer for a small managed IT provider. Several monitoring "
                  "alerts started together at one office. Using the alerts and the timeline (alert history, internet/VPN "
                  "and phone-system tests, router WAN ports and restarts, switches, what the monitoring hub itself did, new "
                  "devices, error log lines), say what most likely broke first and caused the rest. 'held' means the hub held "
                  "that alert back because something in front of it was already down. Give the engineer the 2-4 things to "
                  "check first, in order (DrayTek menu paths where relevant). Plain English, the real names and times. Say "
                  "honestly when the data can't tell. urgency: one of act now, today, this week, monitor.")
        return ask_claude(system, payload, IncidentAdvice)
    except Exception as e:
        log.warning("incident AI failed: %s", e)
        return None


def email(inc, over=False, hub_url="", new=None):
    """(subject, html, text) for the incident email: the first one, an update (new = the members that joined since),
    or "incident over"."""
    from common import esc
    try:
        from web_core import cust_label
        cl = cust_label(inc["customer"])
    except Exception:
        cl = inc["customer"]
    where = site_title(inc["site"])
    n = len(inc["members"])
    link = f"{hub_url}/incident?id={inc['id']}"
    if over:
        mins = max(1, round(((inc.get("end") or time.time()) - inc["start"]) / 60))
        subj = f"[RESOLVED] {cl} {where}: incident over after {mins} min ({n} alert{'s' if n != 1 else ''})"
        html = (f"<div style='font-family:Segoe UI,Arial,sans-serif;max-width:680px'><p><b>Everything in this incident has "
                f"cleared.</b> It started {_uk(inc['start'], '%a %d %b %H:%M')} and lasted about {mins} minutes.</p>"
                f"<p>Likely cause: {esc(cause_text(inc))}</p><p><a href='{esc(link)}'>Open the timeline</a></p></div>")
        return subj, html, f"Incident over after {mins} min. Likely cause: {cause_text(inc)}\nTimeline: {link}\n"
    if new:
        k = len(new)
        rows = "".join(f"<li><span style='color:#667085'>{_uk(m['start'])}</span> {esc(m['summary'])}</li>" for m in new)
        subj = f"[INCIDENT UPDATE] {cl} {where}: {k} more alert{'s' if k != 1 else ''} joined"
        html = (f"<div style='font-family:Segoe UI,Arial,sans-serif;max-width:680px'><p><b>{k} more alert{'s' if k != 1 else ''} "
                f"started at {esc(where)} during the open incident</b> (likely cause: {esc(cause_text(inc))}). They're "
                f"part of it, so they don't get emails of their own:</p><ul>{rows}</ul>"
                f"<p><a href='{esc(link)}'>Open the timeline</a> ({n} alerts in this incident now)</p></div>")
        return subj, html, (f"{k} more alerts joined the incident at {where} (likely cause: {cause_text(inc)}):\n"
                            + "\n".join(f"{_uk(m['start'])} {m['summary']}" for m in new) + f"\nTimeline: {link}\n")
    ev = timeline(inc)
    adv = None
    sev_ok = "critical" in os.environ.get("AI_ALERT_SEVERITIES", "critical,warning")
    if sev_ok:
        adv = advice(inc, ev)
    cause = adv.likely_cause if adv else cause_text(inc)
    head = adv.headline if adv else f"{n} problems started together: likely {CAUSE_TEXT.get(next((m['alertname'] for m in inc['members'] if m['fp'] == inc.get('root')), ''), 'one cause')}"
    held = sum(1 for m in inc["members"] if m["held"])
    rows = "".join(
        f"<tr><td style='padding:2px 8px 2px 0;color:#667085'>{_uk(m['start'])}</td><td style='padding:2px 0'>"
        f"{'<b>' if m['fp'] == inc.get('root') else ''}{esc(m['summary'])}{'</b>' if m['fp'] == inc.get('root') else ''}"
        + (f" <span style='color:#667085'>(held back: {esc(m['held'])})</span>" if m["held"] else "") + "</td></tr>"
        for m in sorted(inc["members"], key=lambda m: m["start"]))
    tl = "".join(f"<li><span style='color:#667085'>{_uk(e['t'])}</span> {esc(e['text'])}</li>" for e in ev[-14:])
    checks = ("<h3>Check first</h3><ol>" + "".join(f"<li>{esc(c)}</li>" for c in adv.check_first) + "</ol>") if adv and adv.check_first else ""
    btn = ("display:inline-block;padding:9px 16px;margin:0 8px 8px 0;border-radius:8px;font-weight:600;"
           "text-decoration:none;font-size:14px;")
    html = f"""<div style="font-family:Segoe UI,Arial,sans-serif;max-width:680px">
<div style="border-left:6px solid #b42318;padding:8px 14px;background:#f9fafb">
<div style="font-size:12px;color:#667085">{esc(cl)} · {esc(where)} · incident · {n} alerts{f', {held} held back' if held else ''}</div>
<div style="font-size:18px;font-weight:600">{esc(head)}</div></div>
<p><b>Most likely cause:</b> {esc(cause)}</p>{f'<p>{esc(adv.reasoning)}</p>' if adv else ''}{checks}
<h3>What's affected</h3><table style="font-size:14px;border-collapse:collapse">{rows}</table>
<p style="color:#667085;font-size:13px">These come as one email instead of {n}. Alerts held back are for machines behind something
that is already down; if one is still down after that is fixed, you'll get its own email then.</p>
<h3>Timeline</h3><ul style="font-size:14px;padding-left:18px">{tl or '<li>Nothing else recorded.</li>'}</ul>
<div style="margin:16px 0"><a href="{esc(link)}" style="{btn}background:#101828;color:#fff">Open the timeline</a>
<a href="{esc(hub_url)}/#network" style="{btn}background:#e0f7f3;color:#0f766e">Network status</a></div>
<p style="color:#98a2b3;font-size:11px">{'AI-generated advice: review before acting. ' if adv else ''}Started {_uk(inc['start'], '%a %d %b %H:%M')} (UK time).</p></div>"""
    text = (f"{head}\nMost likely cause: {cause}\n\n" + "\n".join(
        f"{_uk(m['start'])} {m['summary']}" + (f" (held back: {m['held']})" if m["held"] else "") for m in inc["members"])
        + "\n\nTimeline:\n" + "\n".join(f"{_uk(e['t'])} {e['text']}" for e in ev[-14:]) + f"\n\nOpen the timeline: {link}\n")
    subj = f"[INCIDENT] {cl} {where}: {head}"
    return subj, html, text


# ------------------------------------------------------------------ pages
def recent_card(cust):
    from urllib.parse import quote  # noqa: F401
    from common import esc
    rows = []
    for i in recent(cust, 30)[:12]:
        st = ("<span class='badge bad'>ongoing</span>" if not i.get("end") else
              f"<span class=muted>{max(1, round((i['end'] - i['start']) / 60))} min</span>")
        rows.append(f"<tr><td data-l=When>{esc(_uk(i['start'], '%a %d %b %H:%M'))}</td><td data-l=Office>{esc(site_title(i['site']))}</td>"
                    f"<td data-l=Cause><a href='/incident?id={esc(i['id'])}'>{esc(cause_text(i))}</a></td>"
                    f"<td data-l=Alerts>{len(i['members'])}</td><td data-l=Status>{st}</td></tr>")
    if not rows:
        return ("<div class=card><h2>Incidents</h2><p class=muted>None in the last 30 days. When several alerts start together "
                "at one office, they become one incident here, with one email and a timeline.</p></div>")
    return ("<div class=card><h2>Incidents <span class=muted>(last 30 days)</span></h2><table class=stack><tr class=h><th>When</th>"
            "<th>Office</th><th>Likely cause</th><th>Alerts</th><th></th></tr>" + "".join(rows) + "</table></div>")


def page(iid):
    from urllib.parse import quote
    from common import esc
    inc = get(iid) if re.fullmatch(r"[\w-]{6,40}", iid or "") else None
    if not inc:
        return "<div class='notice err'>That incident isn't known (they're kept for the last 300).</div>"
    try:
        from web_core import cust_label
        cl = cust_label(inc["customer"])
    except Exception:
        cl = inc["customer"]
    ev = timeline(inc)
    dur = ((inc.get("end") or time.time()) - inc["start"]) / 60
    st = (f"<span class='badge bad'>ongoing, {dur:.0f} min so far</span>" if not inc.get("end")
          else f"<span class='badge ok'>over</span> <span class=muted>lasted {max(1, round(dur))} min</span>")
    mem = []
    for m in sorted(inc["members"], key=lambda m: m["start"]):
        inst = _host(m["instance"])
        link = (f"<a href='/machine?m={quote(inc['customer'] + '|' + m['instance'])}&tab=health'>{esc(inst)}</a>"
                if m["instance"] and m["alertname"] not in ("SwitchUnreachable", "RouterSNMPUnreachable", "PhoneSystemUnreachable")
                and m["labels"].get("job") not in ("snmp", "snmp_switch", "network_ping", "network_http") else esc(inst))
        tags = (" <span class='badge mute'>held back</span> <span class=muted>" + esc(m["held"]) + "</span>") if m["held"] else ""
        tags += " <span class='badge warn'>likely cause</span>" if m["fp"] == inc.get("root") else ""
        tags += " <span class='badge ok'>cleared</span>" if m["end"] else ""
        mem.append(f"<tr><td data-l=Started>{esc(_uk(m['start']))}</td><td data-l=Machine>{link}</td>"
                   f"<td data-l=Alert>{esc(m['summary'])}{tags}</td></tr>")
    icon = {"alert": "", "network": "network", "hub": "TITT", "device": "device", "log": "log"}
    tl = "".join(f"<tr><td data-l=Time>{esc(_uk(e['t'], '%H:%M:%S'))}</td><td data-l=Source><span class='badge {e['tone'] or 'mute'}'>"
                 f"{esc(icon.get(e['what']) or 'alert')}</span></td><td data-l=What>{esc(e['text'])}</td></tr>" for e in ev)
    pcs = [m for m in inc["members"] if m["alertname"] in ("MachineDown",) and m["labels"].get("job") == "windows"]
    test = ""
    if not pcs:
        test = ("<p class=muted>To see the problem from a user's side, open one of their PCs and run <b>Test the network from "
                "this PC</b> (Machine &gt; Health &gt; Investigate a problem).</p>")
    tk = ""
    try:      # hub 2.67.1: its help desk ticket (zammad.on_incident)
        import zammad
        zs = zammad.state()
        e = next((x for x in list(zs["open"].values()) + zs["recent"][:100] if x.get("incident") == inc["id"]), None)
        if e:
            tk = f" · <a href='{esc(zammad.ticket_url(e['id']))}'>ticket #{esc(e.get('number', ''))}</a>"
    except Exception:
        pass
    return f"""<div class=phead><div><h1>Incident at {esc(site_title(inc['site']))}</h1>
<p class=sub>{esc(cl)} · started {esc(_uk(inc['start'], '%a %d %b %H:%M'))} · {st}{tk}</p></div></div>
<div class=card><h2>Most likely cause</h2><p><b>{esc(cause_text(inc))}</b></p><p class=muted>Picked by the hub from what
started first and what usually causes the rest (an internet line, the VPN, a switch or a host before the machines behind it).
The timeline below shows the evidence.</p>{test}</div>
<div class=card><h2>Alerts in this incident ({len(inc['members'])})</h2><table class=stack><tr class=h><th>Started</th><th>Machine</th><th>Alert</th></tr>{''.join(mem)}</table></div>
<div class=card><h2>Timeline</h2><p class=muted>From 30 minutes before it started. Alerts, the office's internet, VPN and phone-system
tests, router and switch changes, what TITT did (fixes, updates, patch nights), new or moved devices, and the machines' own
error log lines around the start (when Logs are on).</p>
<table class=stack><tr class=h><th>Time</th><th>Source</th><th>What happened</th></tr>{tl or '<tr><td>Nothing recorded.</td></tr>'}</table></div>
<p><a class='btn sec' href='/customer?c={quote(inc['customer'])}&tab=network'>Network map and other incidents</a></p>"""
