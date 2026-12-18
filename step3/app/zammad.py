"""Zammad help desk link (hub 2.54.0): alerts become tickets, and close again when the alert clears.

Settings > Hub upkeep > Zammad help desk saves the settings to STATE_DIR/zammad.json (600). The hub talks to Zammad's
REST API (https://docs.zammad.org/en/latest/api/intro.html) with an access token of a dedicated Zammad agent user
(permission ticket.agent, plus Agent access to the ticket group).

What it does:
- A firing alert of a chosen severity (critical, or critical and warning) opens ONE ticket per problem: the same alert
  on the same machine (noise.key) is one problem. Each hub customer is a Zammad organisation; the ticket's customer is
  a "Monitoring hub" user in that organisation, made by the hub, with no email address (so Zammad never emails anyone
  about it except your own agents, as usual).
- The same problem firing again while its ticket is open adds a note ("happened again"); Alertmanager's re-sends of an
  alert that's still on add at most one "still happening" note a day. A problem that comes back within a day of its
  ticket being closed by the hub re-opens that ticket instead of making a new one.
- When the alert clears, the hub adds a "fixed at" note (naming an auto-heal or a Fix it button someone pressed) and
  closes the ticket, or sets it to pending close, or only adds the note (setting). An alert that keeps coming and going
  (noise flapping) is closed only after it has stayed clear for an hour (tick(), from watchers.py).
- Info alerts, the "switched off longer than usual" reminders, machines switched off on purpose and ignored alerts
  never open tickets. Ignoring an alert from the hub closes its ticket with a note.
- A staff "Report a PC problem" (selfhelp.py) opens a ticket with the hub's 60-second Live check attached.
- If Zammad can't be reached, the change waits in a queue and watchers.py tries again every 15 minutes (for a day).

Nothing here ever raises into the alert path: every public function logs and returns None on failure.
"""
import base64
try:
    import fcntl
except ImportError:  # Windows (only the CI test runs the hub there); the hub itself runs on Linux
    fcntl = None
import json
import safefile
import store
import logging
import os
import re
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from urllib.parse import quote
from zoneinfo import ZoneInfo

import requests

STATE_DIR = os.environ.get("STATE_DIR", "/var/lib/alert-assistant")
FILE = os.path.join(STATE_DIR, "zammad.json")             # settings + token (600)
STATE = os.path.join(STATE_DIR, "zammad-tickets.json")    # tickets the hub opened, the retry queue, last error
LOCKF = os.path.join(STATE_DIR, "zammad.lock")
UK = ZoneInfo(os.environ.get("HUB_TZ", "Europe/London"))
log = logging.getLogger("zammad")

SEVERITIES = ("critical", "warning")
CLOSE_MODES = {"close": "Close the ticket", "pending": "Set it to pending close (closes itself after a day)",
               "note": "Only add the note (close it yourself)"}
PRIORITY = {"critical": "3 high", "warning": "2 normal"}
# never a ticket: reminders, and the hub's own alerts (it can't send those itself when it's down)
EXCLUDE = {"SwitchedOffLongerThanUsual", "Watchdog", "InfoInhibitor", "AlertAssistantDown", "AlertAssistantFailing"}
OFFLINE = {"MachineDown", "WorkstationOfflineForDays", "LinuxHostDown", "ProxmoxGuestStopped", "HyperVVmNotRunning",
           "ProxmoxExporterDown"}
STILL_NOTE = 24 * 3600        # at most one "still happening" note a day
REOPEN = 24 * 3600            # back within a day of the hub closing it: re-open, not a new ticket
FLAP_QUIET = 3600             # a flapping alert closes after this long clear
QUEUE_DAYS = 1
URL_RE = re.compile(r"^https?://[A-Za-z0-9.\-\[\]:]+(/[A-Za-z0-9._~/-]*)?$")
TOKEN_RE = re.compile(r"^[A-Za-z0-9_\-]{16,200}$")
NAME_RE = re.compile(r"^[^<>\"\\\r\n]{1,120}$")
_LOCK = threading.RLock()


class ZammadError(Exception):
    pass


# ------------------------------------------------------------------ settings
def conf():
    try:
        d = store.read(FILE)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def configured(c=None):
    c = conf() if c is None else c
    return bool(c.get("url") and c.get("token"))


def enabled(c=None):
    c = conf() if c is None else c
    return configured(c) and c.get("enabled", True)


def _write(path, d, secret):
    store.save(path, d, mode=0o600 if secret else 0o640, indent=1, default=str)


def ticket_url(tid, c=None):
    c = conf() if c is None else c
    return f"{c.get('url', '').rstrip('/')}/#ticket/zoom/{int(tid)}" if c.get("url") and tid else ""


def org_name(cust, c=None):
    c = conf() if c is None else c
    return (c.get("orgs") or {}).get(cust) or cust or "Monitoring hub"


# ------------------------------------------------------------------ state
@contextmanager
def _locked():
    """One change at a time: the alert assistant (threads) and watchers.py (another process) both write the state."""
    with _LOCK:
        os.makedirs(STATE_DIR, exist_ok=True)
        with open(LOCKF, "a") as lf:
            if fcntl:
                fcntl.flock(lf, fcntl.LOCK_EX)
            try:
                yield
            finally:
                if fcntl:
                    fcntl.flock(lf, fcntl.LOCK_UN)


def state():
    try:
        d = store.read(STATE)
        if isinstance(d, dict):
            for k, v in (("open", {}), ("recent", []), ("queue", []), ("ids", {}), ("reports", [])):
                d.setdefault(k, v)
            return d
    except (OSError, ValueError):
        pass
    return {"open": {}, "recent": [], "queue": [], "ids": {}, "reports": []}


def _save(s):
    s["recent"] = s.get("recent", [])[:200]
    s["reports"] = s.get("reports", [])[:100]
    _write(STATE, s, False)


def _err(s, e):
    s["last_error"] = {"at": time.time(), "error": str(e)[:300]}


def _ok(s):
    s["last_ok"] = time.time()
    s.pop("last_error", None)


# ------------------------------------------------------------------ API
def _req(method, path, c=None, timeout=10, **kw):
    c = conf() if c is None else c
    if not configured(c):
        raise ZammadError("Zammad isn't set up on Settings > Hub upkeep.")
    url = c["url"].rstrip("/") + "/api/v1" + path
    h = {"Authorization": f"Token token={c['token']}", "Accept": "application/json"}
    verify = c.get("verify", True)
    if not verify:
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    try:
        r = requests.request(method, url, headers=h, timeout=timeout, verify=verify, allow_redirects=False, **kw)
    except requests.exceptions.SSLError:
        raise ZammadError(f"{c['url']} has a certificate the hub doesn't trust (a home Zammad often has its own). "
                          "Untick 'Check the certificate' if you trust this address.")
    except requests.RequestException as e:
        raise ZammadError(f"The hub couldn't reach {c['url']} ({type(e).__name__}).")
    if r.status_code == 401:
        raise ZammadError("Zammad refused the token (401). Make a new one: Zammad > your avatar > Profile > Token Access, "
                          "with the ticket.agent permission.")
    if r.status_code == 403:
        raise ZammadError(f"Zammad said the hub's user isn't allowed to do that (403, {method} {path.split('?')[0]}). "
                          "The user needs the Agent role with Full access to the ticket group, and a token made AFTER that "
                          "with ticket.agent ticked (a token keeps the permissions it was made with).")
    if 300 <= r.status_code < 400:
        raise ZammadError(f"Zammad redirected the hub (HTTP {r.status_code}): use the address the redirect goes to, "
                          f"{r.headers.get('Location', '')[:100]}.")
    if r.status_code >= 400:
        try:
            msg = r.json().get("error_human") or r.json().get("error") or r.text
        except ValueError:
            msg = r.text
        raise ZammadError(f"Zammad answered HTTP {r.status_code}: {str(msg)[:200]}")
    try:
        return r.json() if r.content else {}
    except ValueError:
        raise ZammadError(f"{c['url']} didn't answer like Zammad (not JSON). Check the address.")


def me(c=None):
    return _req("GET", "/users/me", c)


def groups(c=None):
    return sorted(g["name"] for g in _req("GET", "/groups?per_page=200", c) if g.get("active", True))


def _all(path, c):
    out = []
    for page in range(1, 21):
        rows = _req("GET", f"{path}{'&' if '?' in path else '?'}per_page=200&page={page}", c)
        out += rows
        if len(rows) < 200:
            break
    return out


def _slug(cust):
    return re.sub(r"[^a-z0-9]+", "-", (cust or "hub").lower()).strip("-")[:40] or "hub"


def _ids(cust, s, c):
    """(organization id, customer user id) for a hub customer, made in Zammad when missing. Cached in the state."""
    name = org_name(cust, c)
    cached = s["ids"].get(cust)
    if cached and cached.get("org_name") == name:
        return cached["org"], cached["user"]
    orgs = [o for o in _all("/organizations", c) if o.get("name", "").strip().lower() == name.strip().lower()]
    if orgs:
        oid = orgs[0]["id"]
    else:
        try:
            oid = _req("POST", "/organizations", c, json={"name": name, "note": "Made by the monitoring hub for its "
                                                                                   f"customer '{cust}'."})["id"]
        except ZammadError as e:
            raise ZammadError(f"No organisation called '{name}' in Zammad and the hub couldn't make one ({e}). "
                              "Make it in Zammad (Manage > Organizations), or pick an existing one on Settings > Hub upkeep.")
    login = f"monitoring-hub-{_slug(cust)}"
    u = _find_user(login, oid, c)
    if u is None:
        body = {"login": login, "firstname": "Monitoring hub", "lastname": name, "organization_id": oid,
                "note": "Made by the monitoring hub: tickets from its alerts are filed under this user. "
                        "It has no email address on purpose."}
        try:
            u = _req("POST", "/users", c, json=body)
        except ZammadError as e:
            # made on an earlier try that then failed, and the search didn't find it (hub 2.55.1): look harder
            if "already" not in str(e).lower():
                raise
            u = _find_user(login, oid, c, everyone=True)
            if u is None:
                raise ZammadError(f"Zammad says a user with the login {login} exists, but the hub can't see it. In Zammad, "
                                  f"Manage > Users > search {login} > put it in the organisation '{name}', then try again.")
    uid = u["id"]
    if u.get("organization_id") != oid:
        _req("PUT", f"/users/{uid}", c, json={"organization_id": oid})
    s["ids"][cust] = {"org": oid, "user": uid, "org_name": name}
    return oid, uid


def _find_user(login, oid, c, everyone=False):
    """The Zammad user with this login, or None. Zammad's search index can miss a user made seconds ago (or not
    match a login with dashes), so also look in the organisation's members, and with everyone=True in all users."""
    def mine(u):
        return (u.get("login") or "").lower() == login.lower()
    for q in (login, f'login:"{login}"'):
        try:
            hit = [u for u in _req("GET", f"/users/search?query={quote(q)}&limit=50", c) if mine(u)]
            if hit:
                return hit[0]
        except ZammadError:
            pass
    try:
        for i in (_req("GET", f"/organizations/{int(oid)}", c).get("member_ids") or [])[:500]:
            u = _req("GET", f"/users/{int(i)}", c, timeout=5)
            if mine(u):
                return u
    except ZammadError:
        pass
    if everyone:
        for u in _all("/users", c):
            if mine(u):
                return u
    return None


def _variants(u):
    """The ways a Windows user name can match a Zammad user: jane.doe, jdoe, doej, jane..."""
    f, l = (u.get("firstname") or "").lower().strip(), (u.get("lastname") or "").lower().strip()
    out = {(u.get("login") or "").lower(), (u.get("email") or "").lower(),
           (u.get("login") or "").lower().split("@")[0], (u.get("email") or "").lower().split("@")[0]}
    if f and l:
        f1, l1 = f.split()[0], l.split()[-1]
        out |= {f"{f1}.{l1}", f"{f1}{l1}", f"{f1[0]}{l1}", f"{f1[0]}.{l1}", f"{l1}{f1[0]}", f"{f1}_{l1}"}
    return {x for x in out if x}


_MEMBERS = {}


def _staff_user(cust, who, s, c):
    """The Zammad user (in the customer's organisation) who reported it, from their Windows sign-in DOMAIN\\name.
    Only an exact, single match counts; otherwise the ticket goes under the hub's user and names them."""
    name = (who or "").split("\\")[-1].strip().lower()
    if not name or name == "?":
        return None
    oid, _ = _ids(cust, s, c)
    hit = _MEMBERS.get(oid)
    if not hit or time.time() - hit[0] > 3600:
        ids = _req("GET", f"/organizations/{int(oid)}", c).get("member_ids") or []
        users = []
        for i in ids[:300]:
            try:
                users.append(_req("GET", f"/users/{int(i)}", c, timeout=5))
            except ZammadError:
                pass
        hit = (time.time(), [u for u in users if u.get("active", True) and not (u.get("login") or "").startswith("monitoring-hub-")])
        _MEMBERS[oid] = hit
    found = [u for u in hit[1] if name in _variants(u)]
    return found[0]["id"] if len(found) == 1 else None


def _ticket(tid, c):
    """The ticket with its state name, or None if it's gone (deleted or merged)."""
    try:
        t = _req("GET", f"/tickets/{int(tid)}?expand=true", c)
    except ZammadError as e:
        if "HTTP 404" in str(e):
            return None
        raise
    st = str(t.get("state") or "").lower()
    return None if st == "merged" else t


def _iso(v):
    try:
        return datetime.fromisoformat(str(v).replace("Z", "+00:00")).timestamp()
    except (TypeError, ValueError):
        return 0


def _closed(t):
    return str((t or {}).get("state") or "").lower() in ("closed", "pending close", "merged", "removed")


def _note(tid, html, c, internal=False, attachments=None):
    a = {"ticket_id": int(tid), "body": html, "content_type": "text/html", "type": "note", "internal": internal}
    if attachments:
        a["attachments"] = attachments
    return _req("POST", "/ticket_articles", c, json=a)


def _set_state(tid, st, c, html=None):
    body = {"state": st}
    if st == "pending close":
        body["pending_time"] = (datetime.now(timezone.utc) + timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    if html:
        body["article"] = {"body": html, "content_type": "text/html", "type": "note", "internal": False}
    return _req("PUT", f"/tickets/{int(tid)}", c, json=body)


def _create(cust, title, html, severity, tags, s, c, attachments=None, customer_id=None):
    oid, uid = _ids(cust, s, c)
    uid = customer_id or uid
    art = {"subject": title[:250], "body": html, "content_type": "text/html", "type": "note", "internal": False}
    if attachments:
        art["attachments"] = attachments
    body = {"title": title[:250], "group": c.get("group") or "Users", "customer_id": uid, "organization_id": oid,
            "priority": PRIORITY.get(severity, "2 normal"), "state": "new", "article": art,
            "tags": ",".join(t.replace(",", " ")[:60] for t in tags if t)}
    return _req("POST", "/tickets", c, json=body)


# ------------------------------------------------------------------ text
def _esc(v):
    import html
    return html.escape(str(v if v is not None else ""), quote=True)


def _uk(t):
    return datetime.fromtimestamp(t, UK).strftime("%a %d %b %H:%M") if t else "unknown"


def _hub():
    try:
        from fixes import HUB_URL
        return HUB_URL
    except Exception:
        return os.environ.get("HUB_URL", "").rstrip("/")


def _machine_link(cust, inst):
    hub = _hub()
    return f"{hub}/machine?tab=health&m={quote(cust + '|' + inst)}" if hub and cust and inst else ""


def _where(lab):
    inst = lab.get("instance", "")
    return inst.split(":")[0] if inst else (lab.get("site") or lab.get("server") or lab.get("vm") or "")


def _title(lab, ann):
    what = ann.get("summary") or lab.get("alertname", "Alert")
    where = _where(lab)
    t = what if where and where.lower() in what.lower() else f"{where}: {what}" if where else what
    return t[:200]


def _key(lab):
    import noise
    return json.dumps(noise.key(lab))


def _began(alert):
    import noise
    try:
        return noise.episode_start(alert.get("labels", {}), alert.get("startsAt")) or noise._ts(alert.get("startsAt"))
    except Exception:
        return noise._ts(alert.get("startsAt"))


def _first_html(alert, healed):
    lab, ann = alert.get("labels", {}), alert.get("annotations", {})
    inst = lab.get("instance", "")
    link = _machine_link(lab.get("customer", ""), inst)
    rows = [("Customer", lab.get("customer", "")), ("Machine", _where(lab)), ("Alert", lab.get("alertname", "")),
            ("Severity", lab.get("severity", "")), ("Began", _uk(_began(alert)))]
    rows += [(k.title(), lab[k]) for k in ("vm", "service", "volume", "site", "server", "app", "product") if lab.get(k)]
    h = (f"<p><b>{_esc(ann.get('summary') or lab.get('alertname'))}</b></p>"
         + (f"<p>{_esc(ann['description'])}</p>" if ann.get("description") else "")
         + "<table>" + "".join(f"<tr><td>{_esc(k)}</td><td><b>{_esc(v)}</b></td></tr>" for k, v in rows if v) + "</table>")
    if healed:
        h += f"<p>Auto-heal ran: <b>{_esc(healed[0])}</b>. {_esc(healed[1])}</p>"
    if link:
        h += (f"<p><a href=\"{_esc(link)}\">Open {_esc(_where(lab))} in the monitoring hub</a> "
              f"(<a href=\"{_esc(link + '&live=1&ai=1')}\">Live check</a>)</p>")
    h += "<p style=\"color:#667085\">Opened by the monitoring hub. It adds a note and closes this ticket when the alert clears.</p>"
    return h


def _fixed_by(e, until):
    """What was done about it between the ticket opening and now: auto-heal runs and Fix it buttons."""
    out = []
    for t in e.get("healed", []):
        out.append(f"auto-heal ran '{t}'")
    try:
        import actions as A
        from fixes import title as fix_title
        host = (e.get("instance") or "").split(":")[0].upper()
        for ev in A.audit_tail(400)[::-1]:
            if ev.get("action") != "fix" or ev.get("stage") != "done" or ev.get("customer") != e.get("customer"):
                continue
            if (ev.get("machine") or "").split(":")[0].upper() != host:
                continue
            try:
                t = datetime.fromisoformat(ev["time"]).timestamp()
            except (KeyError, ValueError):
                continue
            if e.get("opened", 0) - 300 <= t <= until:
                try:
                    what = fix_title(ev.get("fix"), ev.get("params") or {})
                except Exception:
                    what = ev.get("fix", "a fix")
                out.append(f"{ev.get('user') or 'someone'} ran '{what}' at {_uk(t)[-5:]}")
    except Exception:
        log.exception("couldn't read the fix history")
    return list(dict.fromkeys(out))


# ------------------------------------------------------------------ alerts
def wanted(lab, c=None):
    """Should this alert have a ticket at all? (severity setting, never info/reminders/switched off on purpose)"""
    c = conf() if c is None else c
    if not enabled(c):
        return False
    if lab.get("alertname") in EXCLUDE or lab.get("severity", "warning") not in (c.get("severities") or ["critical"]):
        return False
    if lab.get("alertname") in OFFLINE and lab.get("instance"):
        try:
            import expected_off
            if expected_off.is_set(lab.get("customer", ""), lab["instance"]):
                return False
        except Exception:
            pass
    return True


def on_alert(alert, healed=None, queued=False):
    """From alert_app.handle for every firing and resolved alert. Returns {"number", "url", "did"} or None.
    healed: (fix title, result) when auto-heal ran for this firing."""
    try:
        c = conf()
        if not enabled(c):
            return None
        firing = alert.get("status") != "resolved"
        lab = alert.get("labels", {})
        k = _key(lab)
        with _locked():
            s = state()
            if firing and not wanted(lab, c) and k not in s["open"]:
                return None
            if not firing and k not in s["open"]:
                return None
            try:
                r = (_firing if firing else _resolved)(alert, healed, k, s, c)
                _ok(s)
            except (ZammadError, requests.RequestException) as e:
                log.warning("Zammad: %s", e)
                _err(s, e)
                if not queued:
                    s["queue"].append({"at": time.time(), "alert": {x: alert.get(x) for x in
                                                                     ("status", "labels", "annotations", "startsAt", "endsAt", "fingerprint")},
                                       "healed": list(healed) if healed else None})
                    s["queue"] = s["queue"][-200:]
                _save(s)
                if queued:
                    raise
                return None
            _save(s)
            return r
    except (ZammadError, requests.RequestException):
        if queued:
            raise
        return None
    except Exception:
        log.exception("Zammad ticket update failed")
        return None


def _inc_key(inc):
    return json.dumps(["incident", inc.get("id", "")])


def _inc_rows(inc, members=None):
    import incidents
    ms = sorted(members if members is not None else inc.get("members", []), key=lambda m: m.get("start", 0))
    rows = []
    for m in ms:
        bits = [f"{_esc(_uk(m.get('start')))[-5:]}", ("<b>" + _esc(m.get("summary")) + "</b>") if m.get("fp") == inc.get("root")
                else _esc(m.get("summary"))]
        if m.get("held"):
            bits.append(f"<span style=\"color:#667085\">(held back: {_esc(m['held'])})</span>")
        if m.get("released"):
            bits.append("<span style=\"color:#b54708\">(still a problem after that cleared: it has its own ticket)</span>")
        elif m.get("end"):
            bits.append(f"<span style=\"color:#067647\">(cleared {_esc(_uk(m['end']))[-5:]})</span>")
        link = _machine_link(inc.get("customer", ""), m.get("instance", "")) if m.get("instance") else ""
        if link:
            bits.append(f"<a href=\"{_esc(link)}\">open</a>")
        rows.append("<li>" + " ".join(bits) + "</li>")
    return "<ul>" + "".join(rows) + "</ul>"


def _inc_title(inc):
    import incidents
    try:
        from web_core import cust_label
        cl = cust_label(inc["customer"])
    except Exception:
        cl = inc.get("customer", "")
    n = len(inc.get("members", []))
    root = next((m for m in inc.get("members", []) if m.get("fp") == inc.get("root")), {}) or {}
    why = incidents.CAUSE_TEXT.get(root.get("alertname", "")) or root.get("summary") or "one cause"
    return f"{cl} {incidents.site_title(inc.get('site') or 'main')}: incident, {n} problems, likely {why}"[:200]


def _inc_first_html(inc):
    import incidents
    link = f"{_hub()}/incident?id={inc.get('id', '')}"
    held = sum(1 for m in inc.get("members", []) if m.get("held"))
    return (f"<p><b>{len(inc.get('members', []))} problems started together at "
            f"{_esc(incidents.site_title(inc.get('site') or 'main'))}</b> on {_esc(_uk(inc.get('start')))}"
            + (f", {held} of them held back because something in front of them is down" if held else "") + ".</p>"
            f"<p>Most likely cause: <b>{_esc(incidents.cause_text(inc))}</b></p>"
            "<p>What's affected (likely cause in bold):</p>" + _inc_rows(inc)
            + f"<p><a href=\"{_esc(link)}\">Open the incident timeline in the monitoring hub</a> (alerts, changes, patch "
            "nights, network tests and what the hub did, in one list)</p>"
            "<p style=\"color:#667085\">Opened by the monitoring hub as one ticket for the whole incident, instead of one per "
            "alert. It adds a note when more alerts join, and closes this ticket when everything has cleared.</p>")


def on_incident(inc, kind="open", new=None, queued=False):
    """hub 2.67.1: one ticket for a whole incident (incidents.py via alert_app._send_incident). kind: "open" (create),
    "joined" (note listing `new`, the alerts that joined), "over" (close with the list of what cleared when).
    Returns {"number", "url", "did"} or None. Never raises unless queued (tick retries)."""
    try:
        c = conf()
        if not enabled(c) or not inc:
            return None
        k = _inc_key(inc)
        with _locked():
            s = state()
            e = s["open"].get(k)
            try:
                if kind == "open":
                    if e:
                        return {"number": e["number"], "url": ticket_url(e["id"], c), "did": "none"}
                    if not any(wanted(dict(m.get("labels") or {}, severity=m.get("severity") or "warning",
                                           alertname=m.get("alertname", "")), c) for m in inc.get("members", [])):
                        return None
                    title = _inc_title(inc)
                    root = next((m for m in inc.get("members", []) if m.get("fp") == inc.get("root")), {}) or {}
                    sev = "critical" if any(m.get("severity") == "critical" for m in inc.get("members", [])) else "warning"
                    t = _create(inc.get("customer", ""), title, _inc_first_html(inc), sev,
                                ["monitoring-hub", "incident", root.get("alertname"), inc.get("site") or "main"], s, c)
                    now = time.time()
                    s["open"][k] = {"id": t["id"], "number": t.get("number", ""), "title": title,
                                    "customer": inc.get("customer", ""), "instance": "", "alertname": "Incident",
                                    "incident": inc.get("id"), "severity": sev, "opened": now, "began": inc.get("start"),
                                    "starts": [], "last_note": now, "healed": [], "state": "open", "new": True}
                    r = {"number": t.get("number", ""), "url": ticket_url(t["id"], c), "did": "opened"}
                elif not e:
                    return None
                elif kind == "joined":
                    k2 = len(new or [])
                    _note(e["id"], f"<p><b>{k2} more alert{'s' if k2 != 1 else ''} joined</b> at {_esc(_uk(time.time()))}:</p>"
                          + _inc_rows(inc, new or []) + f"<p>{len(inc.get('members', []))} alerts in this incident now.</p>", c)
                    e["last_note"] = time.time()
                    r = {"number": e["number"], "url": ticket_url(e["id"], c), "did": "noted"}
                else:      # over
                    if e.get("state") == "cleared":
                        return {"number": e["number"], "url": ticket_url(e["id"], c), "did": "none"}
                    mins = max(1, round(((inc.get("end") or time.time()) - inc.get("start", time.time())) / 60))
                    mode = c.get("close", "close")
                    tail = {"close": "The hub closed this ticket.", "pending": "The hub set it to close itself in a day.",
                            "note": "Close it when you're happy."}.get(mode, "")
                    html = (f"<p><b>Incident over at {_esc(_uk(inc.get('end') or time.time()))}</b>, after about {mins} "
                            f"minutes. Likely cause: {_esc(__import__('incidents').cause_text(inc))}.</p>"
                            + _inc_rows(inc) + f"<p style=\"color:#667085\">{_esc(tail)}</p>")
                    t = _ticket(e["id"], c)
                    if t is None:
                        pass
                    elif _closed(t) or mode == "note":
                        _note(e["id"], html, c)
                    else:
                        _set_state(e["id"], "closed" if mode == "close" else "pending close", c, html)
                    e.update(state="cleared", cleared_at=time.time(), fixed="incident over")
                    r = {"number": e["number"], "url": ticket_url(e["id"], c), "did": "closed"}
                _ok(s)
            except (ZammadError, requests.RequestException) as ex:
                log.warning("Zammad (incident): %s", ex)
                _err(s, ex)
                if not queued:
                    s["queue"].append({"at": time.time(), "incident": inc, "kind": kind, "new": new})
                    s["queue"] = s["queue"][-200:]
                _save(s)
                if queued:
                    raise
                return None
            _save(s)
            return r
    except (ZammadError, requests.RequestException):
        if queued:
            raise
        return None
    except Exception:
        log.exception("Zammad incident ticket failed")
        return None


def _firing(alert, healed, k, s, c):
    lab, ann = alert.get("labels", {}), alert.get("annotations", {})
    start = alert.get("startsAt") or ""
    now = time.time()
    e = s["open"].get(k)
    if e:
        t = _ticket(e["id"], c)
        if t is None:                         # deleted or merged in Zammad: start again
            s["recent"].insert(0, dict(e, state="gone", gone_at=now))
            del s["open"][k]
            e = None
    if e:
        new_firing = start and start not in e.get("starts", [])
        if healed:
            e.setdefault("healed", []).append(healed[0])
        if e.get("state") == "clearing":       # flapping, ticket still open: it's back before the hour was up
            e["state"] = "open"
            e.pop("cleared_at", None)
            if new_firing:
                e.setdefault("starts", []).append(start)
            return {"number": e["number"], "url": ticket_url(e["id"], c), "did": "none"}
        if e.get("state") == "cleared" or _closed(t):
            if not new_firing:
                return {"number": e["number"], "url": ticket_url(e["id"], c), "did": "none"}
            closed_at = e.get("cleared_at") if e.get("state") == "cleared" else _iso((t or {}).get("close_at") or (t or {}).get("updated_at"))
            if now - (closed_at or 0) > REOPEN:
                s["recent"].insert(0, dict(e, state="closed"))
                del s["open"][k]
                e = None
            else:
                note = (f"<p><b>It's back</b> at {_esc(_uk(now))}: {_esc(ann.get('summary') or lab.get('alertname'))}</p>"
                        + (f"<p>Auto-heal ran: {_esc(healed[0])}. {_esc(healed[1])}</p>" if healed else ""))
                if _closed(t):
                    _set_state(e["id"], "open", c, note)
                else:
                    _note(e["id"], note, c)
                e.update(state="open", last_note=now, reopened=e.get("reopened", 0) + 1)
                e.setdefault("starts", []).append(start)
                e.pop("cleared_at", None)
                e.pop("fixed", None)
                return {"number": e["number"], "url": ticket_url(e["id"], c), "did": "reopened"}
    if e:
        if new_firing:
            _note(e["id"], f"<p><b>Happened again</b> at {_esc(_uk(now))}: {_esc(ann.get('summary') or lab.get('alertname'))}</p>"
                  + (f"<p>Auto-heal ran: {_esc(healed[0])}. {_esc(healed[1])}</p>" if healed else ""), c)
            e.setdefault("starts", []).append(start)
            e["starts"] = e["starts"][-50:]
            e["last_note"] = now
            return {"number": e["number"], "url": ticket_url(e["id"], c), "did": "noted"}
        if now - e.get("last_note", e.get("opened", 0)) >= STILL_NOTE:
            _note(e["id"], f"<p>Still happening at {_esc(_uk(now))}.</p>", c, internal=True)
            e["last_note"] = now
            return {"number": e["number"], "url": ticket_url(e["id"], c), "did": "noted"}
        return {"number": e["number"], "url": ticket_url(e["id"], c), "did": "none"}
    title = _title(lab, ann)
    t = _create(lab.get("customer", ""), title, _first_html(alert, healed), lab.get("severity", "warning"),
                ["monitoring-hub", lab.get("alertname"), _where(lab)], s, c)
    s["open"][k] = {"id": t["id"], "number": t.get("number", ""), "title": title, "customer": lab.get("customer", ""),
                    "instance": lab.get("instance", ""), "alertname": lab.get("alertname", ""),
                    "severity": lab.get("severity", ""), "opened": now, "began": _began(alert), "starts": [start],
                    "last_note": now, "healed": [healed[0]] if healed else [], "state": "open", "new": True}
    return {"number": t.get("number", ""), "url": ticket_url(t["id"], c), "did": "opened"}


def _resolved(alert, healed, k, s, c, why=None):
    e = s["open"][k]
    if e.get("state") == "cleared":
        return {"number": e["number"], "url": ticket_url(e["id"], c), "did": "none"}
    now = time.time()
    end = 0
    try:
        import noise
        end = noise._ts(alert.get("endsAt"))
        if why is None and noise.flap_count(alert) >= noise.FLAP_COUNT:
            # keeps coming and going: close it once it has stayed clear for an hour (tick)
            if e.get("state") != "clearing":
                e.update(state="clearing", cleared_at=now, cleared_end=end or now)
            return {"number": e["number"], "url": ticket_url(e["id"], c), "did": "waiting"}
    except Exception:
        pass
    _close(e, c, why, end or now)
    return {"number": e["number"], "url": ticket_url(e["id"], c), "did": "closed"}


def _close(e, c, why, end):
    now = time.time()
    lab = {"customer": e.get("customer", ""), "instance": e.get("instance", "")}
    if why is None:
        done = _fixed_by(e, now)
        off = False
        if e.get("alertname") in OFFLINE and e.get("instance"):
            try:
                import expected_off
                off = expected_off.is_set(lab["customer"], lab["instance"])
            except Exception:
                pass
        why = ("marked as switched off on purpose in the hub" if off else
               ("after " + "; ".join(done)) if done else "it cleared by itself")
    mode = c.get("close", "close")
    tail = {"close": "The hub closed this ticket.", "pending": "The hub set it to close itself in a day.",
            "note": "Close it when you're happy."}.get(mode, "")
    html = f"<p><b>Fixed at {_esc(_uk(end))}</b>: {_esc(why)}.</p><p style=\"color:#667085\">{_esc(tail)}</p>"
    t = _ticket(e["id"], c)
    if t is None:
        pass
    elif _closed(t) or mode == "note":
        _note(e["id"], html, c)
    else:
        _set_state(e["id"], "closed" if mode == "close" else "pending close", c, html)
    e.update(state="cleared", cleared_at=now, fixed=why)


def on_ignored(matchers, hours, user):
    """The hub's Ignore this alert: close the tickets it covers, saying who ignored it and for how long."""
    try:
        c = conf()
        if not configured(c):
            return 0
        n = 0
        with _locked():
            s = state()
            for k, e in list(s["open"].items()):
                lab = dict(json.loads(k))
                host = lab.get("host", "")
                if any((lab.get(m, "") if m != "instance" else host) != (v if m != "instance" else v.split(":")[0].upper())
                       for m, v in matchers.items()):
                    continue
                if e.get("state") == "cleared":
                    continue
                try:
                    _close(e, c, f"ignored in the hub by {user or 'someone'} for {hours} hours, so it won't alert",
                           time.time())
                    n += 1
                    _ok(s)
                except (ZammadError, requests.RequestException) as ex:
                    _err(s, ex)
            _save(s)
        return n
    except Exception:
        log.exception("Zammad ignore update failed")
        return 0


def add_advice(alert, adv):
    """The AI advice from the alert email, as an internal note on a ticket the hub just opened."""
    try:
        c = conf()
        if not enabled(c) or not adv or str(getattr(adv, "caveats", "")).startswith("AI analysis unavailable"):
            return
        k = _key(alert.get("labels", {}))
        with _locked():
            s = state()
            e = s["open"].get(k)
            if not e or not e.pop("new", False):
                return
            def li(xs):
                return "<ul>" + "".join(f"<li>{_esc(x)}</li>" for x in xs) + "</ul>" if xs else ""
            _note(e["id"], f"<p><b>Hub's AI advice</b> (review before acting): {_esc(adv.headline)}</p>"
                           f"<p>{_esc(adv.what_is_happening)}</p><p><b>Likely causes</b></p>{li(adv.likely_causes)}"
                           f"<p><b>Fix now</b></p>{li(adv.fix_now)}<p><b>Check first:</b> {_esc(adv.caveats)}</p>", c, internal=True)
            _save(s)
    except Exception:
        log.exception("Zammad advice note failed")


# ------------------------------------------------------------------ staff reports
def staff_report(cust, inst, who, problem, text, html, ts):
    """A staff "Report a PC problem": a ticket with the Live check attached, filed under that member of staff when
    their Windows sign-in matches one Zammad user in the organisation. Returns {"number", "url", "staff"} or None."""
    try:
        c = conf()
        if not enabled(c) or not c.get("staff", True):
            return None
        name = inst.split(":")[0]
        title = f"{name}: {problem}" + (f" ({who})" if who and who != "?" else "")
        link = _machine_link(cust, inst)
        body = (f"<p><b>{_esc(who)}</b> reported a problem on <b>{_esc(name)}</b> at {_esc(_uk(ts))}:</p>"
                f"<p><b>{_esc(problem)}</b>{(': ' + _esc(text)) if text else ''}</p>"
                "<p>The hub's 60-second Live check of the PC is attached.</p>"
                + (f"<p><a href=\"{_esc(link)}\">Open {_esc(name)} in the monitoring hub</a></p>" if link else ""))
        att = [{"filename": f"live-check-{re.sub(r'[^A-Za-z0-9-]', '_', name)}-{time.strftime('%Y%m%d-%H%M', time.localtime(ts))}.html",
                "data": base64.b64encode(("<!doctype html><meta charset=utf-8>" + html).encode()).decode(),
                "mime-type": "text/html"}]
        with _locked():
            s = state()
            try:
                try:
                    staff = _staff_user(cust, who, s, c)
                except ZammadError as e:
                    log.warning("Zammad: couldn't look up %s: %s", who, e)
                    staff = None
                t = _create(cust, title, body, "warning", ["monitoring-hub", "staff-report", name], s, c, att, staff)
                _ok(s)
            except (ZammadError, requests.RequestException) as e:
                _err(s, e)
                _save(s)
                log.warning("Zammad staff report: %s", e)
                return None
            s["reports"].insert(0, {"id": t["id"], "number": t.get("number", ""), "title": title, "customer": cust,
                                    "instance": inst, "opened": time.time()})
            _save(s)
        return {"number": t.get("number", ""), "url": ticket_url(t["id"], c), "staff": bool(staff)}
    except Exception:
        log.exception("Zammad staff report failed")
        return None


# ------------------------------------------------------------------ watchers (every 15 minutes)
def tick():
    """Retry what failed, close flapping alerts that have stayed clear, forget old tickets. Returns a summary."""
    c = conf()
    if not configured(c):
        return ""
    with _locked():
        s = state()
        q, s["queue"] = s.get("queue", []), []
        _save(s)
    done = failed = 0
    for i, item in enumerate(q):
        if time.time() - item.get("at", 0) > QUEUE_DAYS * 86400:
            continue
        try:
            if item.get("incident"):
                on_incident(item["incident"], item.get("kind", "open"), item.get("new"), queued=True)
            else:
                on_alert(item["alert"], tuple(item["healed"]) if item.get("healed") else None, queued=True)
            done += 1
        except Exception:
            with _locked():
                s = state()
                s["queue"] = q[i:] + s["queue"]          # keep the order: try again next time
                _save(s)
            failed = len(q) - i
            break
    closed = 0
    with _locked():
        s = state()
        for k, e in list(s["open"].items()):
            if e.get("state") == "clearing" and time.time() - e.get("cleared_at", 0) >= FLAP_QUIET:
                try:
                    _close(e, c, None, e.get("cleared_end") or e["cleared_at"])
                    closed += 1
                    _ok(s)
                except (ZammadError, requests.RequestException) as ex:
                    _err(s, ex)
            elif e.get("state") == "cleared" and time.time() - e.get("cleared_at", 0) > REOPEN:
                s["recent"].insert(0, e)
                del s["open"][k]
        _save(s)
    return ", ".join(x for x in (f"{done} sent from the queue" if done else "", f"{failed} still waiting" if failed else "",
                                 f"{closed} closed" if closed else "") if x)


# ------------------------------------------------------------------ pages
_TCACHE = {}


def machine_tickets(cust, inst):
    """Tickets for the machine page: [(number, title, url, state, opened)], open ones first. Ticket states are asked
    from Zammad at most every 5 minutes, with a short timeout so the page never waits long."""
    c = conf()
    if not configured(c):
        return []
    host = inst.split(":")[0].upper()
    s = state()
    rows = [e for e in list(s["open"].values()) + s["recent"][:50] + s["reports"][:50]
            if e.get("customer") == cust and (e.get("instance") or "").split(":")[0].upper() == host]
    seen, out = set(), []
    for e in sorted(rows, key=lambda e: -e.get("opened", 0)):
        if e["id"] in seen or len(out) >= 8:
            continue
        seen.add(e["id"])
        hit = _TCACHE.get(e["id"])
        if not hit or time.time() - hit[0] > 300:
            try:
                t = _req("GET", f"/tickets/{int(e['id'])}?expand=true", c, timeout=3)
                hit = (time.time(), str(t.get("state") or "?").lower())
            except ZammadError as ex:
                hit = (time.time(), "gone") if "HTTP 404" in str(ex) else (time.time() - 240, "not known")
            except requests.RequestException:
                hit = (time.time() - 240, "not known")     # try again in a minute
            _TCACHE[e["id"]] = hit
        st = hit[1]
        if st == "gone":
            continue
        if st in ("closed", "merged", "removed") and time.time() - e.get("opened", 0) > 7 * 86400:
            continue
        out.append((e.get("number", ""), e.get("title", ""), ticket_url(e["id"], c), st, e.get("opened", 0)))
    return sorted(out, key=lambda r: (r[3] in ("closed", "merged", "removed"), -r[4]))


def note_for_machine(cust, inst, text):
    """Add an internal note to the machine's open hub tickets (hub 2.62.0: the log check after a fix). Never raises."""
    try:
        c = conf()
        if not enabled(c):
            return 0
        host = (inst or "").split(":")[0].upper()
        n = 0
        for e in list(state()["open"].values()):
            if e.get("customer") == cust and (e.get("instance") or "").split(":")[0].upper() == host and e.get("state") != "cleared":
                _note(e["id"], f"<p>{_esc(text)}</p>", c, internal=True)
                n += 1
        return n
    except Exception:
        log.exception("Zammad note for %s/%s failed", cust, inst)
        return 0


def machine_line(cust, inst, esc):
    """The Tickets line under the machine page header ('' when Zammad isn't set up)."""
    try:
        if not configured():
            return ""
        rows = machine_tickets(cust, inst)
    except Exception:
        log.exception("tickets line failed")
        return ""
    c = conf()
    name = inst.split(":")[0]
    search = f"{c['url'].rstrip('/')}/#search/{quote(name)}"
    open_ = [r for r in rows if r[3] not in ("closed", "merged", "removed")]
    items = "".join(f"<a class='badge {'warn' if r in open_ else ''}' href='{esc(r[2])}' target=_blank rel=noopener "
                    f"title='{esc(r[1])} ({esc(r[3])})'>#{esc(r[0])} {esc(r[1][:50])}{'' if r in open_ else ' (' + esc(r[3]) + ')'}</a> "
                    for r in rows[:5])
    lead = (f"<b>{len(open_)} open ticket{'s' if len(open_) != 1 else ''}</b>" if open_ else
            "No open tickets from the hub")
    return (f"<p style='margin:6px 0 10px'>Tickets: {lead} {items}<a class=muted href='{esc(search)}' target=_blank "
            f"rel=noopener>search Zammad for {esc(name)}</a></p>")


def validate(form, cur):
    url = (form.get("url") or "").strip().rstrip("/")
    for suffix in ("/#dashboard", "/#", "/api/v1"):
        if url.endswith(suffix):
            url = url[: -len(suffix)]
    if not URL_RE.match(url):
        raise ValueError("Zammad address: the one you open in the browser, like http://192.168.70.221 or https://help.example.com.")
    tok = (form.get("token") or "").strip()
    if not tok:
        tok = cur.get("token", "") if cur.get("url") else ""
    if not tok:
        raise ValueError("Paste the access token from Zammad (your avatar > Profile > Token Access).")
    if not TOKEN_RE.match(tok):
        raise ValueError("That doesn't look like a Zammad token (letters, numbers, - and _ only).")
    group = (form.get("group") or "").strip() or "Users"
    if not NAME_RE.match(group):
        raise ValueError("Group: a Zammad group name, like Users.")
    sev = [x for x in SEVERITIES if form.get("sev_" + x)] or ["critical"]
    mode = form.get("close") if form.get("close") in CLOSE_MODES else "close"
    orgs = {}
    for k, v in form.items():
        if k.startswith("org_"):
            v = (v or "").strip()
            if v and not NAME_RE.match(v):
                raise ValueError(f"Organisation name '{v[:40]}' has characters Zammad won't take.")
            if v:
                orgs[k[4:]] = v
    return {"url": url, "token": tok, "verify": bool(form.get("verify")) or not url.startswith("https://"),
            "group": group, "severities": sev, "close": mode, "orgs": orgs, "staff": bool(form.get("staff")),
            "enabled": bool(form.get("enabled"))}


def action(form, user):
    """POST /actions/zammad. Returns the message to show; raises ValueError for a problem."""
    op = form.get("op", "save")
    cur = conf()
    if op == "forget":
        store.delete(FILE)
        _audit(user, "removed")
        return "Zammad link removed. Tickets already in Zammad stay there."
    if op == "test":
        if not configured(cur):
            raise ValueError("Save the Zammad address and token first.")
        cust = form.get("c") or ""
        with _locked():
            s = state()
            try:
                t = _create(cust, "Test ticket from the monitoring hub",
                            "<p>The monitoring hub can open tickets here. Close this one.</p>", "warning",
                            ["monitoring-hub", "test"], s, cur)
                _ok(s)
            except ZammadError as e:
                _err(s, e)
                _save(s)
                raise ValueError(str(e))
            _save(s)
        _req("PUT", f"/tickets/{int(t['id'])}", cur, json={"state": "closed"})
        return f"Test ticket #{t.get('number', '')} made under '{org_name(cust, cur)}' and closed again. Zammad works."
    new = validate(form, cur)
    try:
        who = me(new)
    except ZammadError as e:
        raise ValueError(f"Not saved: {e}")
    try:
        gs = groups(new)
    except ZammadError:
        gs = []
    if gs and new["group"] not in gs:
        raise ValueError(f"Not saved: Zammad has no group '{new['group']}' this user can use. Groups: {', '.join(gs[:10])}.")
    new.update(_by=user or "", _at=time.time())
    _write(FILE, new, True)
    with _locked():           # organisation names may have changed: look them up again
        s = state()
        s["ids"] = {}
        _save(s)
    _audit(user, f"{new['url']} as {who.get('login', '?')}, {'on' if new['enabled'] else 'off'}, {','.join(new['severities'])}")
    name = " ".join(x for x in (who.get("firstname"), who.get("lastname")) if x) or who.get("login", "")
    return (f"Saved: signed in to Zammad as {name}. " +
            (f"New {' and '.join(new['severities'])} alerts open tickets in the {new['group']} group." if new["enabled"]
             else "Tickets are paused (tick 'Open tickets' to start)."))


def _audit(user, result):
    try:
        import actions as A
        A.audit({"customer": "", "machine": "", "action": "zammad-settings", "stage": "done", "user": user, "result": result[:300]})
    except Exception:
        pass


_ORGS = {}


def _org_names(c):
    """Organisation names in Zammad, for the settings card's pick list (asked at most every 10 minutes)."""
    hit = _ORGS.get(c.get("url"))
    if hit and time.time() - hit[0] < 600:
        return hit[1]
    try:
        names = sorted(o["name"] for o in _req("GET", "/organizations?per_page=200", c, timeout=4) if o.get("active", True))
    except (ZammadError, requests.RequestException, KeyError, TypeError):
        _ORGS[c.get("url")] = (time.time() - 570, [])       # try again in half a minute
        return []
    _ORGS[c.get("url")] = (time.time(), names)
    return names


def card(csrf, esc, customers, label=lambda c: c):
    """Settings > Hub upkeep > Zammad help desk."""
    c = conf()
    s = state()
    hid = f"<input type=hidden name=csrf value='{csrf}'><input type=hidden name=back value=hub>"
    on = enabled(c)
    badge = ("<span class='badge ok'>on</span>" if on else
             "<span class='badge warn'>paused</span>" if configured(c) else "<span class='badge mute'>off</span>")
    sev = set(c.get("severities") or ["critical"])
    status = ""
    if configured(c):
        n = sum(1 for e in s["open"].values() if e.get("state") != "cleared")
        status = (f"<p>{badge} Tickets go to <a href='{esc(c['url'])}' target=_blank rel=noopener>{esc(c['url'])}</a>, group "
                  f"<b>{esc(c.get('group', 'Users'))}</b>. {n} open from the hub."
                  + (f" Last worked {_uk(s['last_ok'])}." if s.get("last_ok") else "") + "</p>")
        if s.get("last_error"):
            status += f"<div class='notice err'>Last problem ({_uk(s['last_error']['at'])}): {esc(s['last_error']['error'])}</div>"
        if s.get("queue"):
            status += (f"<p class=muted>{len(s['queue'])} change{'s' if len(s['queue']) != 1 else ''} waiting to be sent to "
                       "Zammad: the hub tries again every 15 minutes.</p>")
    else:
        status = (f"<p>{badge} Link the hub to your Zammad help desk: alerts open tickets (one per problem, under the customer's "
                  "organisation) and the hub closes them when the alert clears.</p>"
                  "<ol class=muted><li>In Zammad, make a user for the hub (Manage > Users > New user, e.g. <b>Monitoring Hub</b>), "
                  "with the <b>Agent</b> role and full access to the group the tickets go in.</li>"
                  "<li>Sign in to Zammad as that user: avatar > Profile > <b>Token Access</b> > Create, with the permission "
                  "<b>ticket.agent</b> (add <b>admin.organization</b> too if the hub should make missing organisations).</li>"
                  "<li>Paste the address and token below and Save. The hub checks it signs in.</li></ol>")
    orgs = _org_names(c) if configured(c) else []
    dl = ("<datalist id=zorgs>" + "".join(f"<option value='{esc(o)}'>" for o in orgs) + "</datalist>") if orgs else ""
    rows = dl + "".join(f"<tr><td>{esc(label(cu))}</td><td><input name='org_{esc(cu)}' value='{esc((c.get('orgs') or {}).get(cu, ''))}' "
                        f"placeholder='{esc(cu)}' list=zorgs style='min-width:280px' aria-label='Zammad organisation for {esc(cu)}'></td></tr>"
                        for cu in customers)
    modes = "".join(f"<option value={k}{' selected' if c.get('close', 'close') == k else ''}>{esc(v)}</option>"
                    for k, v in CLOSE_MODES.items())
    sevs = " ".join(f"<label style='display:inline'><input type=checkbox name=sev_{x}{' checked' if x in sev else ''}> {x}</label>"
                    for x in SEVERITIES)
    tok_note = "saved, leave empty to keep it" if c.get("token") else "from Zammad > Profile > Token Access"
    test = ""
    if configured(c):
        opts = "".join(f"<option value='{esc(cu)}'>{esc(label(cu))}</option>" for cu in customers)
        test = (f"<form method=post action=/actions/zammad style='display:inline'>{hid}<input type=hidden name=op value=test>"
                f"<select name=c aria-label=Customer style='width:auto'>{opts}</select> <button class=sec>Make a test ticket</button></form> "
                f"<form method=post action=/actions/zammad style='display:inline' onsubmit=\"return confirm('Remove the Zammad "
                f"link? Tickets already in Zammad stay there.')\">{hid}<input type=hidden name=op value=forget>"
                f"<button class=sec>Remove the link</button></form>")
    seen = set()
    recent = [e for e in sorted(list(s["open"].values()) + s["recent"][:20], key=lambda e: -e.get("opened", 0))
              if not (e["id"] in seen or seen.add(e["id"]))][:8]
    words = {"open": "open", "clearing": "cleared, closes after an hour clear", "cleared": "fixed", "closed": "closed",
             "gone": "deleted or merged in Zammad"}
    rec = "".join(f"<tr><td><a href='{esc(ticket_url(e['id'], c))}' target=_blank rel=noopener>#{esc(e.get('number'))}</a></td>"
                  f"<td>{esc(e.get('title', ''))}</td><td class=muted>{esc(words.get(e.get('state', ''), e.get('state', '')))}"
                  f"{(': ' + esc(e['fixed'])) if e.get('fixed') else ''}</td><td class=muted>{_uk(e.get('opened'))}</td></tr>"
                  for e in recent) if configured(c) else ""
    who = (f"<p class=muted>Last changed by {esc(c.get('_by') or 'someone')} on {_uk(c['_at'])}.</p>") if c.get("_at") else ""
    return f"""<div class=card id=zammad><h2>Zammad help desk</h2>{status}
<details{' open' if not configured(c) else ''}><summary><b>Settings</b></summary>
<form method=post action=/actions/zammad>{hid}<input type=hidden name=op value=save>
<label class=blk>Zammad address<br><input name=url value="{esc(c.get('url', ''))}" style="width:100%" placeholder="http://192.168.70.221"></label>
<label class=blk>Access token <span class=muted>({tok_note})</span><br><input type=password name=token value="" style="width:100%" autocomplete=new-password></label>
<p><label style='display:inline'><input type=checkbox name=verify{' checked' if c.get('verify', True) else ''}> Check the certificate (untick for an internal https address with its own certificate)</label></p>
<label class=blk>Group the tickets go in<br><input name=group value="{esc(c.get('group', 'Users'))}"></label>
<p>Open tickets for: {sevs} <span class=muted>(info alerts, reminders, machines switched off on purpose and ignored alerts never make one)</span></p>
<label class=blk>When the alert clears<br><select name=close>{modes}</select></label>
<p><label style='display:inline'><input type=checkbox name=staff{' checked' if c.get('staff', True) else ''}> Staff "Report a PC problem" opens a ticket too (with the Live check attached)</label><br>
<label style='display:inline'><input type=checkbox name=enabled{' checked' if c.get('enabled', True) else ''}> Open tickets</label></p>
<details{' open' if configured(c) and not c.get('orgs') else ''}><summary class=muted>Organisations: which Zammad organisation each customer's tickets go under (empty = same name as the customer, made in Zammad if missing)</summary>
<table><tr><th>Customer</th><th>Zammad organisation</th></tr>{rows}</table></details>
<p><button>Save</button></p></form></details>
<p>{test}</p>{('<h3>Recent tickets from the hub</h3><table>' + rec + '</table>') if rec else ''}{who}</div>"""
