"""Logs and dashboards (hub 2.62.0): optional Loki (log store) and Grafana (dashboards), switched on from the hub.

Settings > Hub upkeep > Logs and dashboards has one "Turn on" button. The web page (user alert-assistant) can't install
anything, so it writes STATE_DIR/logs-setup/request.json; hub-logs.path (root) notices it and runs logs_setup.py, which
installs Loki and Grafana from Grafana's signed apt repository, writes their settings, starts them (hub-loki.service,
hub-grafana.service) and writes status.json for the card. The same works on a Proxmox container, a VM and Docker.

How logs get in (nothing talks to Loki directly: it listens on 127.0.0.1 only):
* Windows PCs: the agent sends its event log lines over the job channel (POST /agent/v1/logs, agent 1.8.0). The hub
  knows the agent's customer and computer from its enrolment, so a PC can only ever post as itself.
* Linux, Proxmox hosts and site boxes: log-sender.py (step4/customer/site) reads the systemd journal and POSTs to
  /logs/v1/push with the customer's log token, over HTTPS with the hub's certificate pinned (through the site box's
  agent relay on :8444, or straight to the hub over WireGuard). The hub stamps the customer itself; the sender only
  names the machine.
Either way the hub adds the labels (customer, machine, job, log, level), trims long lines, drops lines older than six
days and stops taking a customer's logs for the day past a cap (Settings, default 300 MB a day), so one noisy machine
can't fill the hub's disk.

How you see them:
* Machine > Logs: the machine's log lines with a level and text filter (no Grafana needed).
* /grafana/: Grafana behind the hub's own sign-in (Grafana trusts the X-WEBAUTH-USER header, and listens on 127.0.0.1
  only, so only the hub can set it). Prometheus and Loki are already connected and the TITT dashboards are installed.

Private: the hub stays reachable over WireGuard only; Loki and Grafana are never on the network.
"""
import hashlib
import http.client
import json
import logging
import os
import re
import secrets
import threading
import time
from datetime import datetime
from urllib.parse import quote, urlencode, urlparse
from zoneinfo import ZoneInfo

import requests

import safefile
import store

STATE_DIR = os.environ.get("STATE_DIR", "/var/lib/alert-assistant")
SETTINGS = os.path.join(STATE_DIR, "logs.json")             # retention, cap, AI setting, customers' log tokens (600)
SETUP_DIR = os.path.join(STATE_DIR, "logs-setup")
REQUEST = os.path.join(SETUP_DIR, "request.json")           # written by the page, taken by logs_setup.py (root)
STATUS = os.path.join(SETUP_DIR, "status.json")             # written by logs_setup.py
SETUP_LOG = os.path.join(SETUP_DIR, "setup.log")
LOKI = os.environ.get("LOKI_URL", "http://127.0.0.1:3100")
GRAFANA_HOST, GRAFANA_PORT = "127.0.0.1", int(os.environ.get("GRAFANA_PORT", "3000"))
UK = ZoneInfo(os.environ.get("HUB_TZ", "Europe/London"))
log = logging.getLogger("logs")

RETENTION_CHOICES = (7, 14, 30, 60, 90)
DEFAULT_RETENTION = 30
DEFAULT_CAP_MB = 300
MIN_MEM_MB = 2900               # Grafana + Loki need about 400 MB more than the hub alone (2 GB)
MAX_LINE = 4000                 # characters kept of one log line
MAX_ENTRIES = 5000              # lines in one push
MAX_BODY = 4_000_000
MAX_AGE = 6 * 86400             # Loki refuses lines older than a week
LEVELS = ("critical", "error", "warning", "info")
JOBS = ("windows", "linux")
# Windows events that turn up on almost every PC and mean nothing is wrong (hub 2.65.0). Hidden from the Logs tab
# (with a "show them" switch), the AI, alert emails and "did the fix work?", so real problems stand out.
HARMLESS = (
    ("Microsoft-Windows-DistributedCOM 10016", "DCOM permission warnings that Microsoft says to ignore"),
    (".NET Runtime 1022", "a .NET program refusing a profiler (often antivirus) to attach"),
    ("Microsoft-Windows-Windows Firewall With Advanced Security 2042", "the firewall re-reading a setting it can't open"),
    ("Microsoft-Windows-Kernel-EventTracing 2", "a diagnostics trace session that couldn't start"),
)
HARMLESS_RE = "^(" + "|".join(re.escape(p) + ":" for p, _ in HARMLESS) + ")"


def not_harmless(q):
    """A LogQL selector with the known-harmless Windows events taken out."""
    return q + f" !~ {lq(HARMLESS_RE)}"
CUST_RE = re.compile(r"^[a-z][a-z0-9-]{1,29}$")
MACHINE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")
LOGNAME_RE = re.compile(r"[^A-Za-z0-9 ./_-]")
_used = {}                      # (customer, yyyy-mm-dd) -> bytes taken today
_dropped = {}                   # (customer, yyyy-mm-dd) -> lines refused over the cap
_lock = threading.Lock()
_ready = {"at": 0, "ok": False}


class LogsError(Exception):
    pass


# ------------------------------------------------------------------ settings and state
def conf():
    c = store.load(SETTINGS, {}) or {}
    return c if isinstance(c, dict) else {}


def _save_conf(fn):
    store.update(SETTINGS, fn, {})


def retention_days():
    d = conf().get("retention_days", DEFAULT_RETENTION)
    return d if d in RETENTION_CHOICES else DEFAULT_RETENTION


def cap_mb():
    try:
        return max(10, min(100_000, int(conf().get("cap_mb", DEFAULT_CAP_MB))))
    except (TypeError, ValueError):
        return DEFAULT_CAP_MB


def status():
    try:
        with open(STATUS) as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def on():
    """True when logs_setup.py has installed and started Loki and Grafana (and not been told to stop them)."""
    return status().get("state") == "on"


def loki_ready():
    """Loki answers /ready (cached 30 s, so a page full of checks doesn't wait on it)."""
    now = time.time()
    if now - _ready["at"] < 30:
        return _ready["ok"]
    ok = False
    if on():
        try:
            ok = requests.get(f"{LOKI}/ready", timeout=3).status_code == 200
        except requests.RequestException:
            ok = False
    _ready.update(at=now, ok=ok)
    return ok


def request(op, user, **extra):
    """Ask the root service (hub-logs.path -> logs_setup.py) to do something."""
    if op not in ("on", "off", "purge", "refresh", "update"):
        raise ValueError("unknown request")
    os.makedirs(SETUP_DIR, exist_ok=True)
    st = status()
    safefile.write_json(REQUEST, {"op": op, "user": user, "at": time.time(), "was": st.get("state", "off"), **extra}, mode=0o644)
    if op in ("on", "off", "purge"):
        st.update(state="installing" if op == "on" else "stopping", step="Waiting for the hub's setup service", error="")
    st["queued"] = op
    safefile.write_json(STATUS, st, mode=0o644)


def token(cust, make=True):
    """The customer's log token (for log-sender.py). Made the first time it's needed."""
    if not CUST_RE.match(cust or ""):
        raise ValueError("bad customer")
    t = (conf().get("tokens") or {}).get(cust)
    if t or not make:
        return t
    new = secrets.token_urlsafe(24)

    def f(d):
        d.setdefault("tokens", {})
        d["tokens"].setdefault(cust, new)
    _save_conf(f)
    return (conf().get("tokens") or {}).get(cust)


def _check_token(cust, tok):
    want = (conf().get("tokens") or {}).get(cust) if CUST_RE.match(cust or "") else None
    import hmac
    return bool(want and tok and hmac.compare_digest(want, tok))


# ------------------------------------------------------------------ writing logs
def clean_machine(m):
    m = (m or "").strip().split(":")[0]
    return m if MACHINE_RE.match(m) else ""


def _level(v):
    v = str(v or "").lower()
    if v in ("0", "1", "2", "crit", "critical", "emerg", "alert", "fatal"):
        return "critical"
    if v in ("3", "err", "error"):
        return "error"
    if v in ("4", "warn", "warning"):
        return "warning"
    return "info"


def _ts(v, now):
    try:
        t = float(v)
    except (TypeError, ValueError):
        try:
            t = datetime.fromisoformat(str(v).replace("Z", "+00:00")).timestamp()
        except ValueError:
            return None
    if t > 1e12:            # milliseconds
        t /= 1000.0
    if t < now - MAX_AGE:
        return None
    return min(t, now)


def _today():
    return datetime.now(UK).strftime("%Y-%m-%d")


def usage(cust):
    """(MB taken today, lines refused today) for the card."""
    d = _today()
    return round(_used.get((cust, d), 0) / 1e6, 1), _dropped.get((cust, d), 0)


def push(cust, machine, job, entries):
    """Store log lines for one machine. entries: [{t, level, log, msg}] (t = unix seconds, ms or ISO).
    Returns (kept, refused). Raises LogsError when logs are off or Loki can't take them."""
    if not on():
        raise LogsError("logs are switched off on the hub")
    if not CUST_RE.match(cust or "") or job not in JOBS:
        raise ValueError("bad customer or job")
    machine = clean_machine(machine)
    if not machine:
        raise ValueError("bad machine name")
    if not isinstance(entries, list):
        raise ValueError("entries must be a list")
    now = time.time()
    day = _today()
    cap = cap_mb() * 1_000_000
    streams, kept, refused, size = {}, 0, 0, 0
    for e in entries[:MAX_ENTRIES]:
        if not isinstance(e, dict):
            refused += 1
            continue
        t = _ts(e.get("t"), now)
        msg = str(e.get("msg") or "").replace("\x00", "").strip()
        if t is None or not msg:
            refused += 1
            continue
        if len(msg) > MAX_LINE:
            msg = msg[:MAX_LINE] + " …"
        lg = LOGNAME_RE.sub("", str(e.get("log") or ("journal" if job == "linux" else "System")))[:40] or "other"
        key = (_level(e.get("level")), lg)
        streams.setdefault(key, []).append([str(int(t * 1e9)), msg])
        size += len(msg) + 40
        kept += 1
    refused += max(0, len(entries) - MAX_ENTRIES)
    with _lock:
        if _used.get((cust, day), 0) + size > cap:
            _dropped[(cust, day)] = _dropped.get((cust, day), 0) + kept + refused
            for k in [k for k in _used if k[1] != day]:
                _used.pop(k, None)
                _dropped.pop(k, None)
            return 0, kept + refused
        _used[(cust, day)] = _used.get((cust, day), 0) + size
    if not streams:
        return 0, refused
    body = {"streams": [{"stream": {"customer": cust, "machine": machine, "job": job, "level": lv, "log": lg},
                         "values": sorted(v)} for (lv, lg), v in streams.items()]}
    try:
        r = requests.post(f"{LOKI}/loki/api/v1/push", json=body, timeout=15)
    except requests.RequestException as e:
        raise LogsError(f"Loki isn't answering ({e.__class__.__name__})")
    if r.status_code >= 300:
        raise LogsError(f"Loki refused the lines ({r.status_code}: {r.text[:200]})")
    return kept, refused


def handle_push(h):
    """POST /logs/v1/push from log-sender.py: Authorization: Bearer <customer>.<token>, body {machine, entries}.
    Also GET /logs/v1/install.sh?c=&t= (the sender's installer). HTTPS only, like the job channel."""
    from urllib.parse import parse_qs

    def send(code, obj, ctype="application/json"):
        data = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
        h.send_response(code)
        h.send_header("Content-Type", ctype)
        h.send_header("Content-Length", str(len(data)))
        h.send_header("Cache-Control", "no-store")
        h.end_headers()
        h.wfile.write(data)

    if not getattr(h, "tls", False):
        return send(403, {"error": "use the hub's https address"})
    import agent_jobs
    ip = h.client_address[0]
    u = urlparse(h.path)
    if agent_jobs._too_many(ip):
        return send(429, {"error": "too many failed attempts; try again in 15 minutes"})
    try:
        if h.command == "GET" and u.path == "/logs/v1/install.sh":
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            if not _check_token(q.get("c", ""), q.get("t", "")):
                agent_jobs._failed(ip)
                return send(403, b"echo 'Wrong customer or log token: copy the line from the hub again.' >&2; exit 1\n",
                            "text/x-shellscript")
            host = (h.headers.get("Host") or "").strip()
            return send(200, installer(q["c"], f"https://{host}" if host else hub_url(q["c"])).encode(), "text/x-shellscript")
        if h.command != "POST" or u.path != "/logs/v1/push":
            return send(404, {"error": "not found"})
        m = re.match(r"^Bearer ([a-z][a-z0-9-]{1,29})\.([A-Za-z0-9_-]{20,64})$", h.headers.get("Authorization", ""))
        if not m or not _check_token(*m.groups()):
            agent_jobs._failed(ip)
            return send(401, {"error": "wrong customer or log token"})
        n = int(h.headers.get("Content-Length", 0) or 0)
        if n > MAX_BODY:
            return send(413, {"error": "too big: send fewer lines at a time"})
        b = json.loads(h.rfile.read(n) or b"{}")
        kept, refused = push(m.group(1), str(b.get("machine", "")), "linux", b.get("entries"))
        _seen_sender(m.group(1), clean_machine(str(b.get("machine", ""))), ip, str(b.get("version", ""))[:12])
        return send(200, {"kept": kept, "refused": refused})
    except LogsError as e:
        return send(503, {"error": str(e)})
    except (ValueError, TypeError) as e:
        return send(400, {"error": str(e)[:200]})
    except Exception:
        log.exception("log push failed")
        return send(500, {"error": "hub error"})


def _seen_sender(cust, machine, ip, version):
    def f(d):
        d.setdefault("senders", {}).setdefault(cust, {})[machine] = {"seen": time.time(), "ip": ip, "version": version}
    try:
        _save_conf(f)
    except Exception:
        log.exception("couldn't note the sender")


def senders(cust):
    return (conf().get("senders") or {}).get(cust, {})


# ------------------------------------------------------------------ reading logs
def lq(s):
    """A LogQL string literal."""
    return '"' + str(s).replace("\\", "\\\\").replace('"', '\\"') + '"'


def selector(cust, machine=None, level=None, job=None):
    parts = [f"customer={lq(cust)}"]
    if machine:
        parts.append(f"machine=~{lq('(?i)' + re.escape(clean_machine(machine) or '-'))}")
    if level in LEVELS:
        parts.append({"critical": 'level="critical"', "error": 'level=~"critical|error"',
                      "warning": 'level=~"critical|error|warning"', "info": 'level=~".+"'}[level])
    if job in JOBS:
        parts.append(f"job={lq(job)}")
    return "{" + ",".join(parts) + "}"


def query(logql, start, end, limit=200, direction="backward"):
    """[(unix seconds, labels, line)], newest first by default."""
    if not on():
        raise LogsError("logs are switched off")
    try:
        r = requests.get(f"{LOKI}/loki/api/v1/query_range", timeout=20, params={
            "query": logql, "start": str(int(start * 1e9)), "end": str(int(end * 1e9)), "limit": str(int(limit)),
            "direction": direction})
    except requests.RequestException as e:
        raise LogsError(f"Loki isn't answering ({e.__class__.__name__})")
    if r.status_code != 200:
        raise LogsError(f"Loki said {r.status_code}: {r.text[:200]}")
    out = []
    for s in r.json().get("data", {}).get("result", []):
        for ts, line in s.get("values", []):
            out.append((int(ts) / 1e9, s.get("stream", {}), line))
    out.sort(key=lambda x: x[0], reverse=direction == "backward")
    return out[:limit]


def machine_lines(cust, machine, since_s=86400, level="warning", text="", limit=200, until=None, harmless=False):
    """A machine's log lines (newest first). text is matched as plain words, any case. The known-harmless Windows
    events (HARMLESS) are left out unless harmless=True."""
    end = until or time.time()
    q = selector(cust, machine, level)
    if not harmless:
        q = not_harmless(q)
    if text:
        q += f" |~ {lq('(?i)' + re.escape(text[:200]))}"
    return query(q, end - since_s, end, limit)


def counts(cust, machine, since_s=86400, harmless=True, only_harmless=False):
    """{level: lines} for a machine over the window (only_harmless: just the known-harmless events)."""
    if not on():
        return {}
    end = time.time()
    sel = selector(cust, machine)
    sel = sel + f" |~ {lq(HARMLESS_RE)}" if only_harmless else sel if harmless else not_harmless(sel)
    try:
        r = requests.get(f"{LOKI}/loki/api/v1/query", timeout=15, params={
            "query": f"sum by (level) (count_over_time({sel}[{int(since_s)}s]))", "time": str(int(end))})
        return {s["metric"].get("level", "?"): int(float(s["value"][1])) for s in r.json().get("data", {}).get("result", [])}
    except Exception:
        return {}


# ------------------------------------------------------------------ Grafana, behind the hub's sign-in
HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers", "transfer-encoding",
       "upgrade", "host", "cookie", "authorization", "x-webauth-user", "x-forwarded-for", "x-forwarded-proto",
       "x-forwarded-host", "content-length"}


def proxy(h, user):
    """Pass a /grafana/... request to Grafana on 127.0.0.1, signed in as the hub's user."""
    if not on():
        h.send_response(303)
        h.send_header("Location", "/settings?tab=hub&msg=" + quote("Dashboards are off: turn them on under Logs and dashboards.") + "#logs")
        h.end_headers()
        return
    if h.command not in ("GET", "HEAD"):
        # the hub's cookie is SameSite=Lax, and on top of that a change must come from the hub's own pages
        host = h.headers.get("Host", "")
        origin = h.headers.get("Origin") or h.headers.get("Referer") or ""
        if not host or urlparse(origin).netloc != host:
            data = b'{"message":"refused: not from the hub page"}'
            h.send_response(403)
            h.send_header("Content-Type", "application/json")
            h.send_header("Content-Length", str(len(data)))
            h.end_headers()
            h.wfile.write(data)
            return
    n = int(h.headers.get("Content-Length", 0) or 0)
    body = h.rfile.read(n) if n else None
    hdrs = {k: v for k, v in h.headers.items() if k.lower() not in HOP}
    hdrs.update({"X-WEBAUTH-USER": user, "X-Forwarded-For": h.client_address[0], "Host": h.headers.get("Host", "localhost")})
    if body is not None:
        hdrs["Content-Length"] = str(len(body))
    try:
        c = http.client.HTTPConnection(GRAFANA_HOST, GRAFANA_PORT, timeout=120)
        c.request(h.command, h.path, body=body, headers=hdrs)
        r = c.getresponse()
    except OSError:
        data = ("<p>Grafana isn't answering yet. If you only just turned it on, give it a minute; otherwise see "
                "Settings &gt; Hub upkeep &gt; Logs and dashboards.</p>").encode()
        h.send_response(502)
        h.send_header("Content-Type", "text/html; charset=utf-8")
        h.send_header("Content-Length", str(len(data)))
        h.end_headers()
        h.wfile.write(data)
        return
    h.send_response(r.status, r.reason)
    for k, v in r.getheaders():
        if k.lower() not in HOP or k.lower() == "content-length":
            h.send_header(k, v)
    h.end_headers()
    if h.command != "HEAD":
        while True:
            chunk = r.read(65536)
            if not chunk:
                break
            h.wfile.write(chunk)
    c.close()


def grafana_link(cust, machine=None, job="windows"):
    """Link to the machine's dashboard in Grafana (the hub's own /grafana/ address)."""
    if job == "linux":
        return f"/grafana/d/titt-linux/?var-customer={quote(cust)}&var-machine={quote(machine or '')}"
    if machine:
        return f"/grafana/d/titt-windows/?var-customer={quote(cust)}&var-machine={quote(clean_machine(machine))}"
    return f"/grafana/d/titt-fleet/?var-customer={quote(cust)}"


def explore_link(cust, machine):
    q = selector(cust, machine)
    pane = {"a": {"datasource": "loki", "queries": [{"refId": "A", "expr": q, "datasource": {"type": "loki", "uid": "loki"}}],
                  "range": {"from": "now-24h", "to": "now"}}}
    return "/grafana/explore?" + urlencode({"schemaVersion": "1", "panes": json.dumps(pane, separators=(",", ":"))})


# ------------------------------------------------------------------ the Linux sender
def hub_url(cust):
    """Where this customer's Linux machines send logs: the same address their PCs use for the job channel."""
    import agent_jobs
    return agent_jobs.hub_url(cust)


def spki_pin(cert_file):
    """curl --pinnedpubkey value (sha256//base64 of the public key) for the hub's certificate, or ''."""
    try:
        import base64
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
        with open(cert_file, "rb") as f:
            cert = x509.load_pem_x509_certificate(f.read())
        der = cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        return "sha256//" + base64.b64encode(hashlib.sha256(der).digest()).decode()
    except Exception:
        return ""


def _sender_source():
    here = os.path.dirname(os.path.abspath(__file__))
    for p in (os.path.join(here, "log-sender.py"), os.path.join(here, "..", "..", "step4", "customer", "site", "log-sender.py")):
        if os.path.exists(p):
            with open(p) as f:
                return f.read()
    raise LogsError("the hub doesn't have log-sender.py")


def install_line(cust, cert_file, url=None):
    url = url or hub_url(cust)
    pin = spki_pin(cert_file)
    pinarg = f"--pinnedpubkey '{pin}' " if pin else ""
    return f"curl -fsSk {pinarg}'{url}/logs/v1/install.sh?c={cust}&t={token(cust)}' | sh"


def installer(cust, url):
    """Shell script that installs log-sender.py as the titt-logs service. Served by the hub with the customer's token."""
    import web_core
    src = _sender_source()
    fp = web_core._cert_fp().replace(":", "").lower()
    cfg = json.dumps({"url": url, "customer": cust, "token": token(cust), "pin": fp}, indent=1)
    return f"""#!/bin/sh
# TITT log sender for {cust}: sends this machine's journal warnings and errors to the hub (Settings > Hub upkeep > Logs and dashboards).
set -e
[ "$(id -u)" = 0 ] || {{ echo "Run as root" >&2; exit 1; }}
command -v python3 >/dev/null || {{ apt-get update -qq && apt-get install -y -qq python3 >/dev/null; }}
command -v journalctl >/dev/null || {{ echo "No systemd journal here: nothing to send" >&2; exit 1; }}
install -d -m 755 /usr/local/lib/titt /var/lib/titt-logs
cat > /usr/local/lib/titt/log-sender.py <<'TITT_PY'
{src}
TITT_PY
umask 077
cat > /etc/titt-logs.json <<'TITT_CFG'
{cfg}
TITT_CFG
chmod 600 /etc/titt-logs.json
cat > /etc/systemd/system/titt-logs.service <<'TITT_UNIT'
[Unit]
Description=TITT log sender (journal warnings and errors to the hub)
After=network-online.target
[Service]
ExecStart=/usr/bin/python3 /usr/local/lib/titt/log-sender.py
Restart=always
RestartSec=30
Nice=10
[Install]
WantedBy=multi-user.target
TITT_UNIT
systemctl daemon-reload
systemctl enable titt-logs >/dev/null 2>&1
systemctl restart titt-logs
if python3 /usr/local/lib/titt/log-sender.py --test; then
  echo "Done: this machine sends its logs to the hub as $(hostname -s). (systemctl status titt-logs)"
else
  echo "!! Installed, but the hub didn't take a test line (above). It keeps trying every 30 seconds." >&2
  exit 2
fi
"""


# ------------------------------------------------------------------ Settings > Hub upkeep card
def _uk(t):
    return datetime.fromtimestamp(t, UK).strftime("%d %b %H:%M") if t else "never"


def card(csrf, esc, customers, label, cert_file, tls_on):
    st = status()
    c = conf()
    state = st.get("state", "off")
    hid = f"<input type=hidden name=csrf value='{csrf}'><input type=hidden name=back value=hub>"
    mem = st.get("mem_mb") or _mem_mb()
    low = mem and mem < MIN_MEM_MB
    badge = {"on": "<span class='badge ok'>on</span>", "installing": "<span class='badge warn'>setting up</span>",
             "stopping": "<span class='badge warn'>stopping</span>", "failed": "<span class='badge bad'>problem</span>"
             }.get(state, "<span class='badge mute'>off</span>")
    h = [f"<div class=card id=logs><h2>Logs and dashboards</h2>"]
    if state in ("installing", "stopping"):
        h.append("<meta http-equiv=refresh content=10>")
    if state == "on":
        ready = loki_ready()
        h.append(f"<p>{badge} Loki keeps the logs for <b>{retention_days()} days</b> and Grafana has the dashboards. "
                 + ("" if ready else "<span class='badge warn'>Loki isn't answering</span> ")
                 + f"<a class=btn href='/grafana/' target=_blank rel=noopener>Open Grafana</a></p>")
        v = st.get("versions") or {}
        if v:
            h.append(f"<p class=muted>Grafana {esc(v.get('grafana', '?'))}, Loki {esc(v.get('loki', '?'))}. "
                     f"Logs use {esc(st.get('disk', '?'))} on the hub. Set up {_uk(st.get('finished'))}.</p>")
    elif state in ("installing", "stopping"):
        h.append(f"<p>{badge} {esc(st.get('step') or 'Working')}… <span class=muted>(this page refreshes itself; setting up "
                 "takes 2 to 5 minutes)</span></p>")
    else:
        if state == "failed":
            h.append(f"<div class='notice err'>Setting up didn't work: {esc(st.get('error') or 'see the log below')}</div>")
        h.append(f"<p>{badge} Keep the Windows event logs and Linux/Proxmox logs from every machine on the hub, search them "
                 "on each machine's <b>Logs</b> tab, and get ready-made Grafana dashboards for PCs, servers, Proxmox, the "
                 "network and the UPS. Later, alert emails and Ask use the log lines from just before a problem.</p>"
                 "<p class=muted>Turning it on installs Grafana and Loki from Grafana's own signed download site onto the hub "
                 "itself, sets them up and starts them (2 to 5 minutes). Both listen on the hub only; you open Grafana through "
                 "the hub with your hub sign-in. Logs stay on the hub.</p>")
    if low:
        h.append(f"<div class='notice err'>The hub has {mem} MB of memory. Grafana and Loki need about 400 MB more: give the hub "
                 "3 GB or more first (Proxmox: the hub's container > Resources > Memory).</div>")
    if state in ("off", "failed", ""):
        h.append(f"<form method=post action=/actions/logs>{hid}<input type=hidden name=op value=on>"
                 f"<label class=blk>Keep logs for <select name=retention style='width:auto'>"
                 + "".join(f"<option value={d}{' selected' if d == retention_days() else ''}>{d} days</option>" for d in RETENTION_CHOICES)
                 + "</select></label><button>Turn on logs and dashboards</button></form>")
    if state == "on":
        rows = []
        mb24 = _by_customer('sum by (customer) (bytes_over_time({customer=~".+"}[24h]))')
        win = _by_customer('count by (customer) (sum by (customer, machine) (count_over_time({job="windows"}[1h])))')
        lin = _by_customer('count by (customer) (sum by (customer, machine) (count_over_time({job="linux"}[1h])))')
        for cu in customers:
            dropped = usage(cu)[1]
            ss = senders(cu)
            live = sum(1 for s in ss.values() if time.time() - s.get("seen", 0) < 900)
            rows.append(f"<tr><td data-l=Customer>{esc(label(cu))}</td><td data-l='Last 24 hours'>{_size(mb24.get(cu, 0))}"
                        + (f" <span class='badge warn'>{dropped} lines over today's cap</span>" if dropped else "")
                        + f"</td><td data-l='Windows (last hour)'>{int(win.get(cu, 0))}</td>"
                        f"<td data-l='Linux (last hour)'>{int(lin.get(cu, 0))} <span class=muted>({live} of {len(ss)} senders connected)</span></td></tr>")
        if rows:
            h.append("<h3>Logs coming in</h3><table class=stack><tr class=h><th>Customer</th><th>Last 24 hours</th>"
                     "<th>Windows machines (last hour)</th><th>Linux machines (last hour)</th></tr>" + "".join(rows) + "</table>")
        h.append(f"<details><summary><b>Settings</b></summary><form method=post action=/actions/logs>{hid}"
                 "<input type=hidden name=op value=settings>"
                 "<label class=blk>Keep logs for <select name=retention style='width:auto'>"
                 + "".join(f"<option value={d}{' selected' if d == retention_days() else ''}>{d} days</option>" for d in RETENTION_CHOICES)
                 + f"</select></label><label class=blk>Most a customer can send in a day (MB)<br>"
                 f"<input name=cap_mb type=number min=10 max=100000 value={cap_mb()} style='width:9em'></label>"
                 + _ai_and_rules(esc) + "<button>Save</button></form>"
                 f"<p><form method=post action=/actions/logs style='display:inline'>{hid}<input type=hidden name=op value=update>"
                 "<button class=sec>Update Grafana and Loki</button></form> "
                 f"<form method=post action=/actions/logs style='display:inline' onsubmit=\"return confirm('Stop Grafana and Loki? "
                 f"The logs kept so far stay on the hub, ready if you turn it on again.')\">{hid}<input type=hidden name=op value=off>"
                 "<button class=sec>Turn off</button></form> "
                 f"<form method=post action=/actions/logs style='display:inline' onsubmit=\"return confirm('Turn off AND delete every "
                 f"log kept so far, and the Grafana dashboards you made? This can not be undone.')\">{hid}<input type=hidden name=op value=purge>"
                 "<button class=danger>Turn off and delete the logs</button></form></p></details>")
        h.append("<details><summary><b>Send logs from Linux, Proxmox hosts and site boxes</b></summary>"
                 "<p>Paste the customer's line on each machine, as root. It installs a small sender (the <code>titt-logs</code> "
                 "service) that sends the journal's warnings and errors, sign-in failures and Proxmox backup messages. "
                 "Windows PCs send theirs through the agent.</p>")
        if not tls_on:
            h.append("<div class='notice err'>The hub's HTTPS is off: run the upgrade once so it makes its certificate.</div>")
        else:
            for cu in customers:
                h.append(f"<p><b>{esc(label(cu))}</b> <span class=muted>(through {esc(hub_url(cu))}: at a site on the VPN that's "
                         "the site box's agent relay, Customer &gt; Agents &gt; Job channel)</span><br>"
                         f"<code style='word-break:break-all'>{esc(install_line(cu, cert_file))}</code></p>")
        h.append("</details>")
    if st.get("state") in ("failed", "installing") or st.get("error"):
        try:
            with open(SETUP_LOG) as f:
                tail = f.read()[-3000:]
            if tail:
                h.append(f"<details><summary class=muted>Setup log</summary><pre style='white-space:pre-wrap;font-size:12px'>{esc(tail)}</pre></details>")
        except OSError:
            pass
    h.append("</div>")
    return "".join(h)


def _ai_and_rules(esc):
    import log_insight as LI
    c = conf()
    mode = LI.ai_mode()
    ai = "".join(f"<option value={k}{' selected' if k == mode else ''}>{esc(v)}</option>" for k, v in LI.AI_MODES.items())
    off = set(c.get("rules_off") or [])
    rules = "".join(f"<label class=blk style='margin:2px 0'><input type=checkbox name='rule_{r['alert']}'"
                    f"{'' if r['alert'] in off else ' checked'}> {esc(r['summary'].replace('{{ $labels.machine }}: ', '').replace('{{ $value }}', 'many').replace('{{ $labels.service }}', 'a service'))}"
                    f" <span class='badge {'bad' if r['severity'] == 'critical' else 'warn'}'>{r['severity']}</span></label>"
                    for r in LI.RULES)
    return (f"<label class=blk>Log lines in alert emails' AI advice and in Ask<br><select name=ai style='width:auto'>{ai}</select></label>"
            "<p class=muted>Either way, the alert email itself lists the machine's log lines from just before the alert (that "
            "goes to you only).</p>"
            f"<fieldset style='border:0;padding:0;margin:8px 0'><legend><b>Log alerts</b> <span class=muted>(checked every minute; "
            f"they email like any other alert, and can be ignored the same way)</span></legend>{rules}</fieldset>"
            "<input type=hidden name=rules_form value=1>")


def _size(b):
    return f"{b / 1e6:.1f} MB" if b >= 1e6 else f"{b / 1e3:.0f} kB"


def _by_customer(q):
    """{customer: value} from a Loki instant query; {} when Loki can't answer."""
    try:
        r = requests.get(f"{LOKI}/loki/api/v1/query", timeout=10, params={"query": q, "time": str(int(time.time()))})
        return {x["metric"].get("customer", ""): float(x["value"][1]) for x in r.json().get("data", {}).get("result", [])}
    except Exception:
        return {}


def _mem_mb():
    try:
        with open("/proc/meminfo") as f:
            for line in f:
                if line.startswith("MemTotal:"):
                    return int(line.split()[1]) // 1024
    except OSError:
        pass
    return 0


def action(q, user):
    """POST /actions/logs. Returns the sentence to show."""
    import actions as A
    op = q.get("op", "")
    if op in ("on", "settings"):
        try:
            days = int(q.get("retention", DEFAULT_RETENTION))
        except ValueError:
            days = DEFAULT_RETENTION
        if days not in RETENTION_CHOICES:
            raise ValueError("Pick how long to keep logs from the list.")
        cap = None
        if "cap_mb" in q:
            try:
                cap = max(10, min(100_000, int(q["cap_mb"])))
            except ValueError:
                raise ValueError("The daily limit must be a number of MB.")
        old = retention_days()
        old_rules = sorted(conf().get("rules_off") or [])
        new_rules = old_rules
        if q.get("rules_form"):
            import log_insight as LI
            new_rules = sorted(r["alert"] for r in LI.RULES if not q.get("rule_" + r["alert"]))
            if q.get("ai") not in LI.AI_MODES:
                raise ValueError("Pick what goes to the AI from the list.")

        def f(d):
            d["retention_days"] = days
            if cap:
                d["cap_mb"] = cap
            if q.get("rules_form"):
                d["rules_off"] = new_rules
                d["ai"] = q["ai"]
            d["_by"], d["_at"] = user, time.time()
        _save_conf(f)
        A.audit({"action": "logs", "stage": op, "user": user, "result": f"keep {days} days" + (f", cap {cap} MB" if cap else "")
                 + (f", AI: {q.get('ai')}, alerts off: {', '.join(new_rules) or 'none'}" if q.get("rules_form") else "")})
        if op == "on":
            request("on", user, retention_days=days)
            return "Setting up logs and dashboards: this takes 2 to 5 minutes. This page shows how it's going."
        if (days != old or new_rules != old_rules) and on():
            request("refresh", user, retention_days=days)
            return f"Saved: logs are kept for {days} days, {len(new_rules)} log alert(s) off. Loki restarts to use it."
        return "Saved."
    if op in ("off", "purge", "update"):
        request(op, user)
        A.audit({"action": "logs", "stage": op, "user": user})
        return {"off": "Turning logs and dashboards off. The logs kept so far stay on the hub.",
                "purge": "Turning logs and dashboards off and deleting the logs.",
                "update": "Updating Grafana and Loki: a minute or two."}[op]
    raise ValueError("Unknown request.")


# ------------------------------------------------------------------ Machine > Logs tab
SINCE = (("1h", 3600, "last hour"), ("24h", 86400, "last 24 hours"), ("7d", 7 * 86400, "last 7 days"),
         ("30d", 30 * 86400, "last 30 days"))


def logs_tab(q, sel, cust, inst, esc, job="windows"):
    if not on():
        return ("<div class=card><h2>Logs</h2><p><span class='badge mute'>off</span> The hub isn't keeping logs yet. Turn it on "
                "under <a href='/settings?tab=hub#logs'>Settings &gt; Hub upkeep &gt; Logs and dashboards</a>: then this "
                "machine's Windows event log (or Linux journal) errors and warnings are kept and searchable here.</p></div>")
    since = q.get("since", "24h")
    secs = dict((k, s) for k, s, _ in SINCE).get(since, 86400)
    level = q.get("level", "warning")
    if level not in LEVELS:
        level = "warning"
    text = (q.get("q") or "")[:200]
    show_all = q.get("all") == "1"
    machine = clean_machine(inst)
    try:
        rows = machine_lines(cust, machine, secs, level, text, limit=300, harmless=show_all)
        err = ""
    except LogsError as e:
        rows, err = [], str(e)
    n = counts(cust, machine, secs, harmless=show_all)
    hid_n = 0 if show_all or job != "windows" else sum(counts(cust, machine, secs, only_harmless=True).values())
    opts_s = "".join(f"<option value={k}{' selected' if k == since else ''}>{lab}</option>" for k, _, lab in SINCE)
    lv_names = {"critical": "critical only", "error": "errors and worse", "warning": "warnings and worse", "info": "everything"}
    opts_l = "".join(f"<option value={k}{' selected' if k == level else ''}>{lv_names[k]}</option>" for k in LEVELS)
    summary = ", ".join(f"{n.get(k, 0)} {k}" for k in LEVELS if n.get(k)) or "no lines"
    h = [f"<div class=card><h2>Logs</h2><p class=muted>{esc(summary)} in the {dict((k, l) for k, _, l in SINCE).get(since)}. "
         f"<a href='{esc(explore_link(cust, machine))}' target=_blank rel=noopener>Open in Grafana</a></p>"
         f"<form class=f method=get action=/machine><input type=hidden name=m value='{esc(sel)}'><input type=hidden name=tab value=logs>"
         f"<select name=since aria-label=When style='width:auto'>{opts_s}</select> "
         f"<select name=level aria-label=Level style='width:auto'>{opts_l}</select> "
         f"<input name=q value='{esc(text)}' placeholder='Words to find' aria-label='Words to find' style='max-width:16em'> "
         + (f"<input type=hidden name=all value=1>" if show_all else "") +
         "<button class=sec>Show</button></form>"]
    from urllib.parse import urlencode
    tog = {k: v for k, v in {"m": sel, "tab": "logs", "since": since, "level": level, "q": text}.items() if v}
    if hid_n:
        h.append(f"<p class=muted>{hid_n:,} harmless Windows event{'s' if hid_n != 1 else ''} hidden "
                 f"<span title='{esc('; '.join(f'{p}: {w}' for p, w in HARMLESS))}'>(DCOM 10016, .NET 1022 and the like)</span>. "
                 f"<a href='/machine?{esc(urlencode({**tog, 'all': '1'}))}'>Show them</a></p>")
    elif show_all:
        h.append(f"<p class=muted>Showing everything, including harmless Windows events. "
                 f"<a href='/machine?{esc(urlencode(tog))}'>Hide those</a></p>")
    if err:
        h.append(f"<div class='notice err'>{esc(err)}</div>")
    if rows:
        tone = {"critical": "bad", "error": "bad", "warning": "warn", "info": "mute"}
        h.append("<table class=stack><tr class=h><th>When</th><th>Level</th><th>Log</th><th>Message</th></tr>")
        for t, lab, line in rows:
            lv = lab.get("level", "info")
            h.append(f"<tr><td data-l=When style='white-space:nowrap'>{datetime.fromtimestamp(t, UK).strftime('%d %b %H:%M:%S')}</td>"
                     f"<td data-l=Level><span class='badge {tone.get(lv, 'mute')}'>{esc(lv)}</span></td>"
                     f"<td data-l=Log>{esc(lab.get('log', ''))}</td>"
                     f"<td data-l=Message style='white-space:pre-wrap;word-break:break-word'>{_msg_cell(line, esc)}</td></tr>")
        h.append("</table>")
        if len(rows) >= 300:
            h.append("<p class=muted>Showing the newest 300. Narrow it down with the level or words, or use Grafana.</p>")
    elif not err:
        h.append("<p class=muted>Nothing matches. "
                 + ("Windows PCs send their logs with agent 1.8.0 or later; " if job == "windows" else
                    "Linux machines send theirs once the log sender is installed (Settings &gt; Hub upkeep &gt; Logs and dashboards); ")
                 + "lines start arriving a minute after that.</p>")
    h.append("</div>")
    return "".join(h)


def _msg_cell(line, esc):
    """The first line of an event (provider id: message) in full, the rest folded (hub 2.64.1): Windows' own help text
    after it (SceCli 1202 is 1,500 characters) made one event fill the screen and hid the others."""
    line = line[:1500]
    head, sep, rest = line.partition(" | ")
    if len(head) > 240:
        head, rest, sep = head[:240], head[240:] + (sep + rest if sep else ""), "…"
    if not rest:
        return esc(head)
    return (f"{esc(head)}<details style='display:inline'><summary class=muted style='cursor:pointer;display:inline'> more</summary>"
            f"<div class=muted>{esc(rest)}</div></details>")

