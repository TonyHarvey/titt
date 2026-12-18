"""JSON API for the TITT Android app (hub 2.41.0).

Every request except /api/v1/login carries "Authorization: Bearer <device token>". A device token is an ordinary
hub web session (webauth.create_session, 30 days, renewed while used), so it shows under Settings > Hub upkeep >
Signed-in devices and "Sign out everywhere" ends it too. Bearer tokens can't be sent by a browser on its own, so
these endpoints need no CSRF token. Signing in checks the same password, 2FA code, lock-out and audit log as the
web login page. Actions call exactly the same functions as the web page's buttons and are audited as "<user> (phone)".

Endpoints (all JSON):
  POST /api/v1/login            {user, password, code, device}  -> {token, user, hub_version, twofa}
  POST /api/v1/logout
  GET  /api/v1/me               -> hub version, customers, user
  GET  /api/v1/today?w=night    -> Today page data (needs you, new problems, fixed by the hub)
  GET  /api/v1/alerts           -> firing, unsilenced alerts with their one-tap fix
  GET  /api/v1/machines         -> every machine with up/down and alert counts
  GET  /api/v1/machine?c=&i=    -> one machine: glance numbers, facts, its alerts, fixes it can run
  GET  /api/v1/fixes            -> the fix catalogue (title, description, parameters)
  GET  /api/v1/fix/preview?fix=&params={json}  -> the script a fix will run
  POST /api/v1/fix              {customer, machine, fix, params}
  POST /api/v1/restart          {customer, machine, when, confirm}
  POST /api/v1/cancel-restart   {customer, machine}
  POST /api/v1/update           {customer, machine, mode, scope, reboot}
  GET  /api/v1/ignored          -> active ignores
  POST /api/v1/ignore           {labels, hours, comment}
  POST /api/v1/unignore         {id}
  GET  /api/v1/activity?c=&i=   -> audit log lines and update jobs
  GET  /api/v1/page?path=       -> any hub page as native blocks (api_page.py, hub 2.43.0)
  POST /api/v1/form             {action, method, fields} -> press a button / submit a form on any hub page
  GET  /api/v1/file?path=       -> a download (report PDF, documentation, site installer)
  GET  /api/v1/events?fp=       -> long poll (up to 50 s): returns as soon as the set of firing alerts differs from fp

hub 2.79.0 (app 1.6.0): an alert in an open incident carries "incident" {id, title, cause, path}, and "held" when it is
held back behind another problem (it isn't emailed on its own, so the app doesn't buzz for it either). /machines lists
"stopped" machines (checked until recently, then dropped off their site's list); /machine answers for those too, and
carries "network" (where it's plugged in) and "nettest" (the last Test the network from this PC).
"""
import hashlib
import json
import logging
import re
import time
from urllib.parse import parse_qs, urlparse

log = logging.getLogger("api")
PREFIX = "/api/v1"
MAX_BODY = 64 * 1024
EVENT_WAIT = 50          # seconds a long poll is held open
EVENT_STEP = 5           # how often the hub re-reads Alertmanager while holding one
PARAM_RE = re.compile(r"\{(\w+)\}")
# parameters a fix may take from the app (same list as the web page's /actions/fix)
FIX_PARAMS = ("service", "volume", "vm", "process", "member", "package", "account", "nic", "fresh", "program", "confirm",
              "profile", "checkpoint")
DURATIONS = (1, 4, 24, 72, 168, 720)


class ApiError(Exception):
    def __init__(self, msg, code=400):
        super().__init__(msg)
        self.code = code


def _send(h, code, obj):
    data = json.dumps(obj, default=str).encode()
    h.send_response(code)
    h.send_header("Content-Type", "application/json; charset=utf-8")
    h.send_header("Cache-Control", "no-store")
    h.send_header("Content-Length", str(len(data)))
    h.end_headers()
    try:
        h.wfile.write(data)
    except (BrokenPipeError, ConnectionResetError):
        pass


def _body(h):
    n = int(h.headers.get("Content-Length", 0) or 0)
    if n > MAX_BODY:
        raise ApiError("Request too big.", 413)
    if n <= 0:
        return {}
    try:
        d = json.loads(h.rfile.read(n).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise ApiError("Expected JSON.")
    if not isinstance(d, dict):
        raise ApiError("Expected a JSON object.")
    return d


def _bearer(h):
    a = h.headers.get("Authorization", "")
    return a[7:].strip() if a.startswith("Bearer ") else ""


def _str(d, k, n=200):
    v = d.get(k, "")
    return str(v).strip()[:n] if v is not None else ""


def handle(h, W):
    """Answer one /api/ request. h = the web page's request handler, W = the investigate_web module."""
    u = urlparse(h.path)
    path = u.path.rstrip("/")
    q = {k: v[0] for k, v in parse_qs(u.query).items()}
    try:
        if path == PREFIX + "/login" and h.command == "POST":
            return _send(h, 200, login(h, W, _body(h)))
        if path == PREFIX + "/ping":
            return _send(h, 200, {"ok": True, "app": "TITT hub", "hub_version": W.HUB_VERSION})
        import webauth
        token = _bearer(h)
        user = webauth.session_user(token) if token else None
        if not user:
            raise ApiError("Signed out. Sign in again.", 401)
        who = f"{user} (phone)"
        if h.command == "GET" and path == PREFIX + "/file":
            import api_page
            got = api_page.file(W, token, q.get("path", ""))
            if not got:
                raise ApiError("File not found.", 404)
            ctype, name, data = got
            h.send_response(200)
            h.send_header("Content-Type", ctype)
            h.send_header("Content-Disposition", f'attachment; filename="{name}"')
            h.send_header("Content-Length", str(len(data)))
            h.end_headers()
            h.wfile.write(data)
            return
        if h.command == "GET" and path == PREFIX + "/page":
            import api_page
            return _send(h, 200, api_page.page(W, token, q.get("path", "/")))
        if h.command == "POST" and path == PREFIX + "/form":
            import api_page
            d = _body(h)
            fields = d.get("fields") or {}
            if not isinstance(fields, dict):
                raise ApiError("fields must be an object.")
            if str(d.get("method", "post")).lower() == "get":
                return _send(h, 200, api_page.get_form(W, token, _str(d, "action", 500), fields))
            try:
                return _send(h, 200, api_page.form(W, token, _str(d, "action", 500), fields))
            except ValueError as e:
                raise ApiError(str(e))
        if h.command == "GET":
            fn = GETS.get(path)
            if not fn:
                raise ApiError("Not found.", 404)
            return _send(h, 200, fn(W, q, h))
        if h.command == "POST":
            if path == PREFIX + "/logout":
                webauth.end_session(token)
                return _send(h, 200, {"ok": True})
            fn = POSTS.get(path)
            if not fn:
                raise ApiError("Not found.", 404)
            return _send(h, 200, fn(W, _body(h), who))
        raise ApiError("Method not allowed.", 405)
    except ApiError as e:
        return _send(h, e.code, {"error": str(e)})
    except Exception as e:
        import actions as A
        if isinstance(e, A.ActionError):
            return _send(h, 400, {"error": str(e)})
        log.exception("api %s failed", path)
        return _send(h, 500, {"error": f"Failed: {e}"})


# ------------------------------------------------------------------ sign-in
def login(h, W, d):
    import webauth
    ip = h.client_address[0]
    user = _str(d, "user", 80)
    wait = webauth.locked(ip)
    if wait:
        raise ApiError(f"Too many wrong tries from this address. Try again in {wait // 60 + 1} minutes.", 429)
    if not webauth.check_password(user, str(d.get("password", "")), W.USER, W.PASS) or not webauth.check_code(_str(d, "code", 40)):
        webauth.failed(ip, user)
        time.sleep(0.8)
        webauth._audit({"action": "app-login", "stage": "failed", "result": ip, "user": user[:40]})
        raise ApiError("Wrong user name, password or code." if webauth.twofa_on() else "Wrong user name or password.", 401)
    webauth.succeeded(ip)
    device = re.sub(r"[^\w .()-]", "", _str(d, "device", 60)) or "Android phone"
    token, age = webauth.create_session(user, True, ip, f"TITT app on {device}")
    webauth._audit({"action": "app-login", "stage": "done", "result": f"{ip} {device}", "user": user[:40]})
    return {"token": token, "expires_in": age, "user": user, "hub_version": W.HUB_VERSION, "twofa": webauth.twofa_on()}


# ------------------------------------------------------------------ reading
def _alert(W, labels, ann, since, inc=None):
    import fixes
    out = {"labels": labels, "name": labels.get("alertname", ""), "severity": labels.get("severity", "warning"),
           "customer": labels.get("customer", ""), "machine": labels.get("instance", ""),
           "summary": ann.get("summary", "") or labels.get("alertname", ""), "description": ann.get("description", ""),
           "since": W.since_of(ann, since), "started": since, "fp": _fp_one(labels), "again": (ann or {}).get("_fresh") == "again"}
    if out["again"]:
        out["summary"] = "Again since the fresh start: " + out["summary"]
    try:
        f = fixes.for_alert(labels)
    except Exception:
        f = None
    done = fixes.recently_fixed(labels) if f else None
    if done is not None:        # hub 2.78.4: fixed, waiting for the machine's next report: no second Fix button
        out["fixed_minutes_ago"] = done
        out["summary"] += f" (fixed {done} min ago, waiting for the next report)" if done else " (fixed just now, waiting for the next report)"
    elif f:
        out["fix"] = {"fix": f[0], "params": f[1], "title": f[2]}
    m = (inc or {}).get((labels.get("customer"), _akey(labels)))
    if m:
        out["incident"] = m["incident"]
        if m.get("held"):
            out["held"] = m["held"]
    elif inc is not None:
        w = _waiting(labels, since, inc.get("_queued", {}))
        if w:
            out["wait"] = w
    return out


SETTLE = 45      # seconds: Alertmanager's group wait plus a margin, before the hub's incident check has seen an alert


def _waiting(labels, since, queued):
    """Why the phone should hold this alert's notification for now (as the email is held), or "":
    "planned": down because the hub restarted it (notified only if it isn't back in time, like the email);
    "grouping": waiting its minute to see whether it's part of an incident."""
    k = (labels.get("customer"), _akey(labels))
    if k in queued:
        return queued[k]
    try:
        import incidents
        import noise
        if incidents.HOLD_S > 0 and labels.get("customer"):
            t = noise._ts(since)
            if t and time.time() - t < incidents.HOLD_S + SETTLE:
                return "grouping"
    except Exception:
        pass
    return ""


def _akey(labels):
    try:
        import incidents
        return incidents._akey(labels)
    except Exception:
        return None


def _incidents_now():
    """{alert key: {"incident": {...}, "held": "..."}} for the alerts in incidents that are still open (hub 2.67.0)."""
    try:
        import incidents
        out = {}
        for i in incidents.recent(days=2):
            if i.get("end"):
                continue
            live = [m for m in i.get("members", []) if not m.get("end")]
            info = {"id": i["id"], "path": "/incident?id=" + i["id"], "customer": i["customer"],
                    "title": f"Incident at {incidents.site_title(i['site'])}: {len(live)} problem{'s' if len(live) != 1 else ''} at once",
                    "cause": incidents.cause_text(i), "start": i["start"]}
            for m in live:
                out[(i["customer"], incidents._akey(m.get("labels") or {}))] = {"incident": info, "held": m.get("held") or ""}
        queued = {}
        with incidents._lock:
            for b in incidents._pending.values():
                for a in b["alerts"]:
                    lab = a.get("labels", {})
                    queued[(lab.get("customer"), incidents._akey(lab))] = "grouping"
            for x in incidents._planned.values():
                lab = (x.get("alert") or {}).get("labels", {})
                queued[(lab.get("customer"), incidents._akey(lab))] = "planned"
        out["_queued"] = queued
        return out
    except Exception:
        log.exception("incidents read failed")
        return {"_queued": {}}


def _fp_one(labels):
    """One id per alert. Labels like app/module (two apps crashing on one PC are two alerts) are only added when
    present, so ids of other alerts stay what they were and the app doesn't re-notify them after an update."""
    d = {k: labels.get(k, "") for k in ("customer", "instance", "alertname", "volume", "service", "vm")}
    d.update({k: labels[k] for k in ("app", "module", "product", "nic", "site", "server") if labels.get(k)})
    return hashlib.sha1(json.dumps(d, sort_keys=True).encode()).hexdigest()[:12]


def _alerts(W):
    inc = _incidents_now()
    return [_alert(W, l, a, s, inc) for l, a, s in W._active_alerts()]


def me(W, q, h):
    import actions as A     # domain: False at a workgroup like home, so the app leaves out Active Directory
    return {"user": W.USER, "hub_version": W.HUB_VERSION, "agent_version": W.AGENT_VERSION,
            "customers": [{"id": c, "label": W.cust_label(c), "domain": A.has_domain(c)} for c in W.customers()]}


def today(W, q, h):
    import today as T
    key = q.get("w", "night")
    if key not in T.WINDOWS:
        key = "night"
    active = W._active_alerts(fresh=False)
    d = T.gather(key, active)
    d["window"] = key
    d["windows"] = T.WINDOWS
    for x in d.get("needs", []):
        if x.get("labels"):
            try:
                import fixes
                f = fixes.for_alert(x["labels"])
                if f and fixes.recently_fixed(x["labels"]) is None:
                    x["fix"] = {"fix": f[0], "params": f[1], "title": f[2]}
            except Exception:
                pass
    return d


def alerts(W, q, h):
    a = _alerts(W)
    rank = {"critical": 0, "warning": 1}
    a.sort(key=lambda x: (rank.get(x["severity"], 2), x["customer"], x["machine"], x["name"]))
    return {"alerts": a}


def machines(W, q, h):
    up, roles = {}, {}
    try:
        for l, v in W.prom('up{job="windows"}'):
            k = (l.get("customer"), l.get("instance"))
            up[k] = max(up.get(k, 0), v)
            roles[k] = l.get("role", "") or roles.get(k, "")
    except Exception:
        log.exception("machines: up query failed")
    counts = W.MachineMap()      # same matching as the web pages: "pc1:9182" is PC1
    for l, _, _ in W._active_alerts():
        k = (l.get("customer"), l.get("instance"))
        counts[k] = counts.get(k, 0) + 1
    out = [{"customer": c, "machine": i, "name": i.split(":")[0], "up": up.get((c, i), 0) == 1,
            "alerts": counts.get((c, i), 0), "role": roles.get((c, i), ""),
            "off_on_purpose": W.expected_off.is_set(c, i)} for c, i in W.machines()]
    return {"machines": out, "customers": [{"id": c, "label": W.cust_label(c)} for c in W.customers()], "stopped": _stopped()}


def _stopped(c=None, i=None):
    """hub 2.68.0: machines the hub stopped checking (they'd otherwise vanish from the app without a word)."""
    try:
        import stopped
        rows = [stopped.one(c, i)] if c else stopped.find()
        return [{"customer": r["customer"], "machine": r["instance"], "name": r["name"], "job": r["job"], "last": r["last"],
                 "why": r["why"], "fix": r["fix"]} for r in rows if r]
    except Exception:
        log.exception("stopped machines read failed")
        return []


def _one(W, expr):
    try:
        r = W.prom(expr)
        return r[0][1] if r else None
    except Exception:
        return None


def machine(W, q, h):
    c, i = q.get("c", ""), q.get("i", "")
    if (c, i) not in set(W.machines()):
        lost = _stopped(c, i) if c and i else []
        if not lost:
            raise ApiError("Unknown machine.", 404)
        r = lost[0]
        return {"customer": c, "customer_label": W.cust_label(c), "machine": i, "name": i.split(":")[0], "role": "",
                "glance": {"up": False, "off_on_purpose": False, "disks": []}, "facts": [], "alerts": [], "restart_blockers": [],
                "volumes": ["C:"], "fix_warning": "", "fresh_since": None, "stopped": r}
    s = f'customer="{c}",instance="{i}"'
    down = _one(W, f'up{{{s},job="windows"}}') != 1
    g = {"up": not down, "off_on_purpose": W.expected_off.is_set(c, i)}
    if not down:
        busy = f'(100 - avg(rate(windows_cpu_time_seconds_total{{{s},mode="idle"}}[5m])) * 100)'
        g["cpu"] = _one(W, busy)
        g["cpu_24h"] = _one(W, f"avg_over_time({busy}[24h:10m])")
        g["memory"] = _one(W, f"100 - 100 * windows_memory_available_bytes{{{s}}} / on (customer, instance) windows_memory_physical_total_bytes{{{s}}}")
        g["memory_gb"] = _one(W, f"windows_memory_physical_total_bytes{{{s}}} / 1e9")
        g["pagefile"] = _one(W, W.PAGEFILE.replace("windows_pagefile_free_bytes", f"windows_pagefile_free_bytes{{{s}}}")
                             .replace("windows_pagefile_limit_bytes", f"windows_pagefile_limit_bytes{{{s}}}"))
    disks = []
    try:
        for l, v in W.prom(f"100 * (1 - windows_logical_disk_free_bytes{{{s},{W.HV}}} / windows_logical_disk_size_bytes{{{s},{W.HV}}})"):
            vol = l.get("volume", "")
            disks.append({"volume": vol, "used": v, "free_gb": _one(W, f'windows_logical_disk_free_bytes{{{s},volume="{vol}"}} / 1e9')})
    except Exception:
        pass
    g["disks"] = sorted(disks, key=lambda x: x["volume"])
    g["uptime_days"] = _one(W, f"(time() - windows_system_boot_time_timestamp{{{s}}}) / 86400")
    g["restart_pending"] = _one(W, f"monitoring_reboot_pending{{{s}}}") == 1
    try:
        import actions as A
        role = A.role(c, i)
        blockers = A.restart_blockers(c, i)
    except Exception:
        role, blockers = "", []
    mine = [a for a in _alerts(W) if W.same_machine(a["labels"], c, i)]
    try:
        import actions as A
        warn = A.no_account(c, i.split(":")[0])
        import freshstart
        fresh = freshstart.Fresh().since(c, i)
        if fresh and fresh < time.time() - freshstart.MONTH:    # past 30 days it no longer leaves anything out (as on the web page)
            fresh = None
    except Exception:
        warn, fresh = "", None
    return {"customer": c, "customer_label": W.cust_label(c), "machine": i, "name": i.split(":")[0], "role": role,
            "glance": g, "facts": W.machine_facts(c, i), "alerts": mine, "restart_blockers": blockers,
            "volumes": [d["volume"] for d in disks] or ["C:"], "fix_warning": warn, "fresh_since": fresh,
            "network": _network(c, i), "nettest": _nettest(c, i)}


def _network(c, i):
    """hub 2.67.0: where it's plugged in (switch and port), with anything wrong with that port. None on Wi-Fi/no switches."""
    try:
        import sitemap
        w = sitemap.where(c, i)
    except Exception:
        return None
    if not w:
        return None
    sp = w.get("mbps")
    moved = (w.get("before") or {})
    return {"switch": w["switch"], "port": str(w["port_name"]), "mbps": sp, "up": w.get("up"),
            "speed": "" if not sp else f"{sp // 1000} Gb/s" if sp >= 1000 else f"{sp} Mb/s",
            "moved_from": f"{moved.get('switch')} {moved.get('port_name') or ''}".strip() if moved.get("switch") else "",
            "hints": [{"tone": t, "text": x} for t, x in (w.get("hints") or []) if t]}


def _nettest(c, i):
    """The last "Test the network from this PC" (hub 2.67.0), and whether one is running."""
    try:
        import nettest
        res = nettest.results(c, i)
        run = nettest.running(c, i)
    except Exception:
        return None
    last = res[0] if res else None
    out = {"running": bool(run)}
    if last:
        out["at"] = last.get("at")
        out["by"] = last.get("by", "")
        if last.get("error"):
            out.update(tone="bad", summary="The test failed: " + str(last["error"]))
        else:
            v = last.get("verdict") or {}
            bad = [x for x in v.get("findings", []) if x.get("tone") == "bad"]
            out.update(tone=v.get("tone", ""), summary=(bad[0]["title"] if bad else v.get("headline", "")),
                       findings=[{"tone": x.get("tone", ""), "title": x.get("title", "")} for x in v.get("findings", [])][:8])
    return out


def fix_catalogue(W, q, h):
    import fixes
    return {"fixes": [{"id": k, "title": v[0], "description": v[1], "params": PARAM_RE.findall(v[0])}
                      for k, v in fixes.FIXES.items()]}


def fix_preview(W, q, h):
    import fixes
    try:
        params = json.loads(q.get("params", "{}") or "{}")
    except ValueError:
        params = {}
    fix = q.get("fix", "")
    params = {k: str(v)[:200] for k, v in (params or {}).items() if k in FIX_PARAMS}
    return {"fix": fix, "title": fixes.title(fix, params) if fix in fixes.FIXES else fix,
            "description": fixes.FIXES.get(fix, ("", ""))[1], "script": str(fixes.preview(fix, params))[:20000]}


def ignored(W, q, h):
    import noise
    return {"ignored": [{"id": s.get("id"), "matchers": {m["name"]: m["value"] for m in s.get("matchers", [])},
                         "ends": s.get("endsAt"), "ends_uk": W.uk_text(s.get("endsAt")), "by": s.get("createdBy"), "comment": s.get("comment")}
                        for s in noise.active_silences()], "durations": DURATIONS}


def activity(W, q, h):
    import actions as A
    c, i = q.get("c"), q.get("i")
    jobs = [j for j in A.refresh_jobs() if (not i or j.get("machine") == i) and (not c or j.get("customer") == c)]
    log_ = [e for e in A.audit_tail(1000) if (not i or e.get("machine") == i) and (not c or e.get("customer") in (c, None))][:60]
    return {"jobs": jobs, "log": log_}


def _fingerprint(alerts_):
    # hub 2.79.0: an alert joining an incident, or ending its wait, changes it too, so the app hears about that
    return hashlib.sha1(",".join(sorted(a["fp"] + (a.get("incident") or {}).get("id", "") + a.get("wait", "") + a.get("held", "")[:1]
                                        for a in alerts_)).encode()).hexdigest()[:16]


def events(W, q, h):
    """Long poll for the app's background connection: answers when the firing alerts change, or after EVENT_WAIT."""
    want = q.get("fp", "")
    end = time.time() + EVENT_WAIT
    while True:
        a = _alerts(W)
        fp = _fingerprint(a)
        if fp != want or time.time() >= end:
            return {"fp": fp, "changed": fp != want, "alerts": a, "at": time.time()}
        time.sleep(EVENT_STEP)


# ------------------------------------------------------------------ actions
def _target(W, d):
    c, i = _str(d, "customer", 60), _str(d, "machine", 120)
    if (c, i) not in set(W.machines()):
        raise ApiError("Unknown machine.", 404)
    return c, i


def run_fix(W, d, who):
    import fixes
    c, i = _target(W, d)
    fix = _str(d, "fix", 60)
    p = d.get("params") or {}
    if not isinstance(p, dict):
        raise ApiError("params must be an object.")
    params = {k: str(p[k]).strip()[:200] for k in FIX_PARAMS if p.get(k)}
    out = fixes.run(c, i, fix, params, who)
    return {"ok": True, "message": "Done: " + str(out).strip()}


def restart(W, d, who):
    import actions as A
    c, i = _target(W, d)
    return {"ok": True, "message": A.restart(c, i, _str(d, "when", 10), who, _str(d, "confirm", 120))}


def cancel_restart(W, d, who):
    import actions as A
    c, i = _target(W, d)
    return {"ok": True, "message": A.cancel_restart(c, i, who)}


def update(W, d, who):
    import actions as A
    c, i = _target(W, d)
    job = A.start_update_job(c, i, _str(d, "mode", 20), _str(d, "scope", 20), _str(d, "reboot", 20), who)
    return {"ok": True, "message": f"Started job {job} on {i}.", "job": job}


def ignore(W, d, who):
    import actions as A
    import noise
    labels = d.get("labels") or {}
    if not isinstance(labels, dict):
        raise ApiError("labels must be an object.")
    m = noise.matchers_for({k: str(v) for k, v in labels.items()})
    if not m.get("alertname"):
        raise ApiError("Which alert? labels.alertname is missing.")
    try:
        hours = int(d.get("hours", 24))
    except (TypeError, ValueError):
        hours = 0
    if hours not in DURATIONS:
        raise ApiError("Invalid duration.")
    sid = noise.create_silence(m, hours, _str(d, "comment", 200), who)
    A.audit({"customer": m.get("customer"), "machine": m.get("instance"), "action": "ignore", "stage": "done", "user": who,
             "result": f"{m} for {hours}h"})
    return {"ok": True, "id": sid, "message": f"Ignoring {m['alertname']} for {hours} hours."}


def unignore(W, d, who):
    import actions as A
    import noise
    sid = _str(d, "id", 64)
    if not re.fullmatch(r"[0-9a-f-]{8,64}", sid):
        raise ApiError("Invalid ignore id.")
    noise.expire_silence(sid)
    A.audit({"action": "unignore", "stage": "done", "user": who, "result": sid})
    return {"ok": True, "message": "No longer ignored."}


def _perf_target(W, c, i):
    if (c, i) not in set(W.machines()):
        raise ApiError("Unknown machine.", 404)
    return c, i


def perf_data(W, q, h):
    """Machine > Performance for the app (hub 2.63.0): the same data as the web page's /perf-data, or a saved recording."""
    import perf
    c, i = _perf_target(W, q.get("c", ""), q.get("i", ""))
    if q.get("rec"):
        rec = perf.get_recording(q["rec"])
        if not rec or (rec.get("customer"), rec.get("machine")) != (c, i):
            raise ApiError("Recording not found.", 404)
        return dict(rec, live=False, range="rec")
    r = q.get("r", "1h")
    d = perf.history(c, i, r, live=(r == "live"))
    d["recordings"] = perf.recordings(c, i)
    return d


def perf_live(W, d, who):
    """One batch of one-second samples from the machine (the web page's /perf-live)."""
    import actions as A
    import perf
    c, i = _perf_target(W, _str(d, "c", 60), _str(d, "i", 120))
    try:
        return perf.live(c, i)
    except A.ActionError as e:
        return {"error": str(e)[:400]}
    except Exception as e:
        return {"error": f"Couldn't sample the machine: {str(e)[:300]}"}


GETS = {PREFIX + "/me": me, PREFIX + "/today": today, PREFIX + "/alerts": alerts, PREFIX + "/machines": machines,
        PREFIX + "/machine": machine, PREFIX + "/fixes": fix_catalogue, PREFIX + "/fix/preview": fix_preview,
        PREFIX + "/ignored": ignored, PREFIX + "/activity": activity, PREFIX + "/events": events,
        PREFIX + "/perf": perf_data}
POSTS = {PREFIX + "/fix": run_fix, PREFIX + "/restart": restart, PREFIX + "/cancel-restart": cancel_restart,
         PREFIX + "/update": update, PREFIX + "/ignore": ignore, PREFIX + "/unignore": unignore,
         PREFIX + "/perf/live": perf_live}
