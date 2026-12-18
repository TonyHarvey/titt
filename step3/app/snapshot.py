"""Record a test snapshot (hub 2.66.0): Settings > Hub health > Record a test snapshot.

Renders every page and every phone-app screen once, the way the health test does, and writes down each answer the
hub got from Prometheus, Alertmanager and Loki while doing it. The result is one gzipped JSON file that the demo
hub (tools/guide-screenshots/rig.py with SNAPSHOT=file) replays, so the web pages and the Android app can be tested
in CI against your real machines, alerts and numbers instead of made-up ones.

What the file holds: query text and answers (machine names, customer ids, IP addresses, metric values, alert text,
log lines if Loki is on) and the CUSTOMER_NAMES setting. What it never holds: passwords, tokens, keys, settings files
or anything else from STATE_DIR. "Anonymise" swaps customer ids, machine names, user names, domains and IP addresses
for made-up ones (best effort: free text such as event messages can still name things). Either way the file is for
the private repository only; the public copy leaves tools/guide-screenshots/snapshots/ out.

Like the health test it is read-only and never contacts customer machines (WinRM is blocked in its thread).
"""
import gzip
import hashlib
import json
import logging
import os
import re
import threading
import time
from datetime import datetime

import requests

import common

log = logging.getLogger("snapshot")
STATE_DIR = os.environ.get("STATE_DIR", "/var/lib/alert-assistant")
OUT_DIR = os.path.join(STATE_DIR, "snapshots")
AM_URL = os.environ.get("AM_URL", "http://127.0.0.1:9093")
LOKI_URL = os.environ.get("LOKI_URL", "http://127.0.0.1:3100")
FORMAT = 1
MAX_MACHINES = 80          # every machine gets its Health tab; one of each kind per customer gets every tab
KEEP = 5                   # snapshot files kept on the hub
_tl = threading.local()
_lock = threading.Lock()
_state = {"t": 0, "msg": ""}


# ------------------------------------------------------------------ keys shared by the recorder and the replayer
def _mins(s):
    return int(round(float(s) / 60.0))


def key_instant(query, at=None, now=None):
    k = "Q " + query
    if at is not None:
        k += f" @-{_mins((now or time.time()) - float(at))}m"
    return k


def key_range(query, start, end, step, now=None):
    now = now or time.time()
    return f"R {query} [{_mins(float(end) - float(start))}m:{int(float(step))}s @-{_mins(now - float(end))}m]"


def key_http(url, params=None):
    p = "&".join(f"{k}={v}" for k, v in sorted((params or {}).items()) if k not in ("start", "end", "time"))
    return f"G {url}?{p}"


# ------------------------------------------------------------------ recording hooks (only this thread records)
def _install():
    if getattr(common._prom_get, "_snap", False):
        return
    orig_prom_get = common._prom_get

    def prom_get(path, params, timeout=20):
        r = orig_prom_get(path, params, timeout)
        rec = getattr(_tl, "rec", None)
        if rec is not None:
            try:
                res = r.json()["data"]["result"]
                if path.endswith("/query_range"):
                    k = key_range(params["query"], params["start"], params["end"], params["step"], rec["at"])
                else:
                    k = key_instant(params["query"], params.get("time"), rec["at"])
                rec["prom"][k] = res
            except Exception:
                pass
        return r
    prom_get._snap = True
    common._prom_get = prom_get

    orig_get = requests.get

    def get(url, *a, **kw):
        r = orig_get(url, *a, **kw)
        rec = getattr(_tl, "rec", None)
        if rec is not None and isinstance(url, str) and (url.startswith(AM_URL) or url.startswith(LOKI_URL)):
            try:
                base = "am:" + url[len(AM_URL):] if url.startswith(AM_URL) else "loki:" + url[len(LOKI_URL):]
                if r.status_code == 200:
                    rec["http"][key_http(base, kw.get("params"))] = r.json()
            except Exception:
                pass
        return r
    get._snap = True
    requests.get = get


def _guard_winrm():
    import healthtest
    healthtest._install_guard()
    healthtest._tl.block = True


# ------------------------------------------------------------------ what gets rendered
def _sample(web):
    """(customer, instance, role) for every Windows and Linux machine, capped."""
    out = []
    try:
        roles = {(l.get("customer"), l.get("instance")): l.get("role") or "server"
                 for l, _ in common.prom('max by (customer, instance, role) (up{job="windows"})')}
    except Exception:
        roles = {}
    try:
        out += [(c, i, roles.get((c, i), "server")) for c, i in web.machines()]
    except Exception:
        log.exception("snapshot: machine list failed")
    try:
        import web_linux
        out += [(c, i, "linux") for c, i, _ in web_linux.hosts()]
    except Exception:
        log.exception("snapshot: Linux host list failed")
    return sorted(set(out))[:MAX_MACHINES]


def _crawl(web, say):
    import api
    import api_page  # noqa: F401  (the app's page screens use the same web functions)
    seen = {"n": 0, "failed": 0}

    def page(fn):
        seen["n"] += 1
        try:
            fn()
        except Exception as e:
            seen["failed"] += 1
            log.info("snapshot: a page failed (%s: %s)", type(e).__name__, e)

    say("Today and Overview")
    for w in ("night", "day", "week"):
        page(lambda w=w: web.today_page({"w": w}))
    page(lambda: web.overview())
    custs = web.customers()
    for c in custs:
        page(lambda c=c: web.overview("", c))
        for tab, _ in web.CUST_TABS:
            page(lambda c=c, tab=tab: web.customer_page({"c": c, "tab": tab}))
    machines = _sample(web)
    full, kinds = set(), set()
    for c, inst, role in machines:
        if (c, role) not in kinds:
            kinds.add((c, role))
            full.add((c, inst))
    for n, (c, inst, role) in enumerate(machines, 1):
        say(f"Machine {n} of {len(machines)}")
        m = f"{c}|{inst}"
        tabs = [t for t, _ in web.MACHINE_TABS] if (c, inst) in full else ["health"]
        for tab in tabs:
            page(lambda m=m, tab=tab: web.machine_page({"m": m, "tab": tab}))
        if role != "linux":
            page(lambda c=c, inst=inst: api.machine(web, {"c": c, "i": inst}, None))
    page(lambda: web.machine_page({}))
    say("Settings and the phone app's screens")
    for tab, _ in web.SET_TABS:
        if tab != "hub":
            page(lambda tab=tab: web.settings_page({"tab": tab}))
    for fn in (api.today, api.alerts, api.machines, api.me):
        page(lambda fn=fn: fn(web, {}, None))
    return seen


# ------------------------------------------------------------------ anonymising (best effort)
NAME_LABELS = ("customer", "instance", "machine", "hostname", "computer", "host", "user", "username", "domain", "node",
               "vm", "guest")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def anonymise(snap):
    """Swap customer ids, machine/user/domain names and IPv4 addresses for made-up ones, everywhere in the file."""
    names = {}
    custs = set()

    def walk(o):
        if isinstance(o, dict):
            for lab in (o.get("metric"), o.get("labels")):
                if not isinstance(lab, dict):
                    continue
                for k in NAME_LABELS:
                    v = lab.get(k)
                    if isinstance(v, str) and len(v) >= 3 and not IP_RE.fullmatch(v.split(":")[0]):
                        (custs.add(v) if k == "customer" else names.setdefault(v.split(":")[0], None))
            for v in o.values():
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
    walk(snap)
    cmap = {c: f"cust{i}" for i, c in enumerate(sorted(custs), 1)}
    nmap = {}
    for i, n in enumerate(sorted(n for n in names if n not in custs and not n.isdigit()), 1):
        nmap[n] = f"HOST{i:03d}" if n.upper() == n else f"host{i:03d}"
    ips = {}

    def ip(m):
        a = m.group(0)
        if a.startswith(("127.", "0.")) or a.endswith(".0"):
            return a
        if a not in ips:
            n = len(ips) + 1
            ips[a] = f"10.99.{n // 250}.{n % 250 + 1}"
        return ips[a]
    def fp(o):     # Alertmanager fingerprints are only ids; make sure none carries a name
        if isinstance(o, dict):
            return {k: (hashlib.sha1(v.encode()).hexdigest()[:16] if k == "fingerprint" and isinstance(v, str) else fp(v)) for k, v in o.items()}
        return [fp(v) for v in o] if isinstance(o, list) else o
    txt = json.dumps(fp(snap))
    # longest first, so "BWL-DC01" goes before "BWL"
    for old, new in sorted(list(nmap.items()) + list(cmap.items()), key=lambda x: -len(x[0])):
        txt = re.sub(r"(?<![\w-])" + re.escape(old) + r"(?![\w-])", new, txt, flags=re.I)
    txt = IP_RE.sub(ip, txt)
    out = json.loads(txt)
    out["customer_names"] = ",".join(f"{v}=Customer {i}" for i, v in enumerate(sorted(cmap.values()), 1))
    out["anonymised"] = True
    return out


# ------------------------------------------------------------------ running it
def running():
    return _state["t"] > 0 and time.time() - _state["t"] < 1800


def status():
    return dict(_state)


def files():
    try:
        return sorted((f for f in os.listdir(OUT_DIR) if re.fullmatch(r"snapshot-[\w.-]+\.json\.gz", f)), reverse=True)
    except OSError:
        return []


def path_of(name):
    return os.path.join(OUT_DIR, name) if name in files() else None


def start(web, user, anon=False):
    with _lock:
        if running():
            return False
        _state.update(t=time.time(), msg="starting")
    threading.Thread(target=_run_safe, args=(web, user, anon), daemon=True, name="snapshot").start()
    return True


def _run_safe(web, user, anon):
    try:
        name = record(web, anon, lambda s: _state.update(msg=s))
        _state["last"] = name
        _state["msg"] = ""
        try:
            import webauth
            webauth._audit({"action": "test-snapshot", "stage": "done", "result": name, "user": (user or "")[:40]})
        except Exception:
            pass
    except Exception as e:
        log.exception("snapshot failed")
        _state["msg"] = f"failed: {type(e).__name__}: {e}"
    finally:
        _state["t"] = 0


def record(web, anon=False, say=lambda s: None):
    """Render everything in this thread, recording what the hub fetched. Returns the file name."""
    from version import HUB_VERSION
    _install()
    _guard_winrm()
    t0 = time.time()
    _tl.rec = {"at": t0, "prom": {}, "http": {}}
    try:
        seen = _crawl(web, say)
    finally:
        rec, _tl.rec = _tl.rec, None
    if not rec["prom"]:
        raise RuntimeError("nothing was read from Prometheus while recording (is it running?)")
    snap = {"format": FORMAT, "hub_version": HUB_VERSION, "recorded_at": t0, "secs": round(time.time() - t0, 1),
            "pages": seen["n"], "pages_failed": seen["failed"], "customer_names": os.environ.get("CUSTOMER_NAMES", ""),
            "prom": rec["prom"], "http": rec["http"], "anonymised": False}
    if anon:
        snap = anonymise(snap)
    os.makedirs(OUT_DIR, exist_ok=True)
    name = f"snapshot-{datetime.now():%Y-%m-%d-%H%M}{'-anon' if anon else ''}.json.gz"
    tmp = os.path.join(OUT_DIR, name + ".tmp")
    with gzip.open(tmp, "wt", encoding="utf-8") as f:
        json.dump(snap, f, separators=(",", ":"))
    os.chmod(tmp, 0o600)
    os.replace(tmp, os.path.join(OUT_DIR, name))
    for old in files()[KEEP:]:
        try:
            os.remove(os.path.join(OUT_DIR, old))
        except OSError:
            pass
    return name


# ------------------------------------------------------------------ the card on Settings > Hub health
def card(csrf, esc):
    hid = f"<input type=hidden name=csrf value='{csrf}'>"
    if running():
        form = (f"<p><span class=badge>running</span> Recording: {esc(_state.get('msg') or '')}. It takes a minute or "
                "two; this page refreshes by itself.</p><script>setTimeout(function(){location.href='/settings?tab=health#snapshot'},5000)</script>")
    else:
        form = (f"<form method=post action=/actions/test-snapshot class=f style='grid-template-columns:auto 1fr'>{hid}"
                "<button class=sec>Record a test snapshot</button><label class=chk><input type=checkbox name=anon value=1> "
                "Anonymise (swap customer, machine and user names and IP addresses for made-up ones)</label></form>")
    err = _state.get("msg", "")
    h = [f"<div class=card id=snapshot><h2>Test snapshot</h2><p class=muted>Saves what every page and the phone app "
         "read from Prometheus, Alertmanager and Loki right now into one file. Put it in the private repository's "
         "tools/guide-screenshots/snapshots/ folder and the automatic tests replay your real machines and alerts on "
         "the web pages and in the Android app. It only reads, never contacts customer machines, and holds no "
         "passwords or keys, but it does name your customers and machines unless you anonymise it.</p>", form]
    if err.startswith("failed") and not running():
        h.append(f"<div class='notice err'>Last recording {esc(err)}</div>")
    fs = files()
    if fs:
        rows = "".join(f"<tr><td><a href='/snapshots/{esc(f)}'>{esc(f)}</a></td><td class=muted>"
                       f"{max(1, os.path.getsize(os.path.join(OUT_DIR, f)) // 1024)} KB</td></tr>" for f in fs)
        h.append(f"<table>{rows}</table>")
    h.append("</div>")
    return "".join(h)
