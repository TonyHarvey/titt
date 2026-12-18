"""Job channel (hub 2.58.0): Windows agents fetch signed jobs from the hub, instead of the hub reaching in over WinRM.

Why: with WinRM the hub must reach each PC (port 5985 through the site's VPN box) and keep an admin password per customer
or per PC, and it signs in with NTLM, which Microsoft is phasing out. With the job channel each PC's agent (TITT-Agent.ps1,
a SYSTEM scheduled task) calls out to the hub over HTTPS and asks for work. The hub needs no password and no way in.

How it stays safe:
* HTTPS only, and the agent pins the hub's certificate (SHA-256 fingerprint given at install), so nothing in between can
  pretend to be the hub. Through a site's VPN box the connection is passed along unchanged (agent-relay.sh).
* Every job is signed with the hub's own RSA-3072 key (STATE_DIR/agent-signing.pem, 600). The agent checks the signature
  with the public key it got at enrolment (over the pinned connection), and that the job is for this agent and this
  computer, hasn't expired and hasn't been run before. A stolen agent secret can't make PCs run anything.
* Each agent has its own secret (the hub keeps only its SHA-256). Revoke one on Customer > Agents.
* New agents (and a reinstalled agent for a machine that already has one) wait for approval on Customer > Agents unless
  the customer's "approve new agents automatically" is on. The enrolment token only lets an agent ask to join.
* Jobs are the same PowerShell the hub ran over WinRM (actions._ps), so every existing fix works unchanged. Every job is
  in the audit log through the action that started it.

Per customer (Customer > Agents > Job channel), how the hub runs things on that customer's machines:
* auto (default): the job channel when the machine's agent is online, otherwise WinRM if the hub has an account.
* agent: the job channel only. The hub never uses WinRM there, so the admin accounts can be removed.
* winrm: WinRM only (as before 2.58.0).

Protocol (JSON, under /agent/v1/, only on the hub's HTTPS port):
  POST /agent/v1/enroll   {customer, token, machine, version}   -> {agent_id, secret, state, signing_n, signing_e}
  GET  /agent/v1/next?wait=25&v=<agent version>   (Authorization: Bearer <agent_id>.<secret>)
       -> 200 {payload, sig} | 204 nothing | 403 {state: pending|revoked}
  POST /agent/v1/result   {id, exit, stdout, stderr, started, finished}
  POST /agent/v1/logs     {entries: [{t, level, log, msg}]}   (agent 1.8.0, when the hub keeps logs: logs.py)
       -> 200 {kept, refused} | 503 {error, retry: seconds}
payload = base64 of JSON {id, agent, customer, machine, issued, expires, timeout, script}; sig = base64 RSA PKCS#1 v1.5
SHA-256 signature of the payload bytes.
"""
import base64
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import threading
import time

import store

STATE_DIR = os.environ.get("STATE_DIR", "/var/lib/alert-assistant")
KEY_FILE = os.path.join(STATE_DIR, "agent-signing.pem")
AGENTS = os.path.join(STATE_DIR, "agents.json")             # agent_id -> {customer, machine, secret_sha256, state, ...}
CHANNEL = os.path.join(STATE_DIR, "agent-channel.json")     # customer -> {token, mode, auto_approve, hub_url}
MODES = ("auto", "agent", "winrm")
ONLINE_S = 90            # an agent that polled in the last 90 s is online (it polls every ~25 s)
PICKUP_S = 20            # a job nobody picked up in 20 s: fall back to WinRM (auto) or give up
JOB_TIMEOUT = 110        # seconds a job may run on the PC (WinRM's limit was 120)
JOB_TTL = 120            # a job not picked up within this long is never run (also checked by the agent)
MAX_WAIT = 25
MAX_OUT = 1_000_000
NAME_RE = re.compile(r"^[A-Za-z0-9-]{1,15}$")
CUST_RE = re.compile(r"^[a-z][a-z0-9-]{1,29}$")
ID_RE = re.compile(r"^[a-f0-9]{16}$")
log = logging.getLogger("agent-jobs")
_key_lock = threading.Lock()
_fails = {}              # ip -> [timestamps] of bad enrolment tokens / secrets


# Job channel only: the hub's own WinRM firewall rule (Install-Monitoring -EnableRemoteUpdates) is no longer needed.
# Only the hub's rule is removed: WinRM itself stays as it was, for anything else that uses it (Server Manager...).
CLOSE_WINRM = r"""
$r = @(Get-NetFirewallRule -DisplayName 'WinRM from monitoring*' -ErrorAction SilentlyContinue)
$r | Remove-NetFirewallRule -ErrorAction SilentlyContinue
# so the start-up policy's -EnableRemoteUpdates doesn't open it again (agent 1.7.0)
Set-Content -Path 'C:\ProgramData\monitoring\winrm-closed.txt' -Value "closed by the hub $(Get-Date -Format s): job channel only"
if ($r.Count) { "removed $($r.Count) firewall rule(s) that let the hub in over WinRM" } else { 'no hub WinRM rule here' }
"""


REACH_MSG = ("This PC can't reach the hub at {url}. At a site on the VPN the PCs go through the site's box: run "
             "agent-relay.sh on it once (Customer > Agents > Job channel). Or correct the address on that card.")


class AgentUnavailable(Exception):
    """The job channel can't run this (no agent, offline, didn't pick it up). The message says why, for the page."""


# ------------------------------------------------------------------ signing key
def _key():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    with _key_lock:
        if not os.path.exists(KEY_FILE):
            k = rsa.generate_private_key(public_exponent=65537, key_size=3072)
            pem = k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
            fd = os.open(KEY_FILE + ".new", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(pem)
                f.flush()
                os.fsync(f.fileno())
            os.replace(KEY_FILE + ".new", KEY_FILE)
        with open(KEY_FILE, "rb") as f:
            return serialization.load_pem_private_key(f.read(), password=None)


def _b64int(n):
    return base64.b64encode(n.to_bytes((n.bit_length() + 7) // 8, "big")).decode()


def public_key():
    """(modulus, exponent) as base64 big-endian bytes, the form .NET's RSAParameters takes."""
    pub = _key().public_key().public_numbers()
    return _b64int(pub.n), _b64int(pub.e)


def sign(data):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    return base64.b64encode(_key().sign(data, padding.PKCS1v15(), hashes.SHA256())).decode()


# ------------------------------------------------------------------ settings and agents
def channel(cust):
    return (store.load(CHANNEL, {}) or {}).get(cust, {})


def mode(cust):
    m = channel(cust).get("mode", "auto")
    return m if m in MODES else "auto"


def _set_channel(cust, **kw):
    store.update(CHANNEL, lambda d: d.setdefault(cust, {}).update(kw), {})


def enroll_token(cust):
    """The customer's enrolment token, made on first use."""
    t = channel(cust).get("token")
    if not t:
        t = secrets.token_urlsafe(24)
        _set_channel(cust, token=t, token_made=time.time())
    return t


def agents(cust=None):
    d = store.load(AGENTS, {}) or {}
    return {k: v for k, v in d.items() if cust is None or v.get("customer") == cust}


def _host(machine):
    return (machine or "").split(":")[0].upper()


def agent_for(cust, machine):
    """(agent_id, record) of the machine's approved agent, newest first, or (None, None)."""
    best = (None, None)
    for aid, a in agents(cust).items():
        if a.get("machine") == _host(machine) and a.get("state") == "approved":
            if best[1] is None or a.get("enrolled", 0) > best[1].get("enrolled", 0):
                best = (aid, a)
    return best


def online(cust, machine):
    aid, a = agent_for(cust, machine)
    return bool(a and time.time() - a.get("seen", 0) < ONLINE_S)


def _hash(secret):
    return hashlib.sha256(secret.encode()).hexdigest()


def _too_many(ip):
    now = time.time()
    _fails[ip] = [t for t in _fails.get(ip, []) if now - t < 900]
    return len(_fails[ip]) >= 10


def _failed(ip):
    _fails.setdefault(ip, []).append(time.time())


def enroll(body, ip):
    """POST /agent/v1/enroll. Returns (http code, answer)."""
    if _too_many(ip):
        return 429, {"error": "too many failed attempts; try again in 15 minutes"}
    cust, token, machine = str(body.get("customer", "")), str(body.get("token", "")), _host(str(body.get("machine", "")))
    ch = channel(cust) if CUST_RE.match(cust) else {}
    if not ch.get("token") or not hmac.compare_digest(ch["token"], token):
        _failed(ip)
        return 403, {"error": "wrong customer or enrolment token"}
    if not NAME_RE.match(machine):
        return 400, {"error": "bad computer name"}
    aid, secret = secrets.token_hex(8), secrets.token_urlsafe(32)
    had = agent_for(cust, machine)[0]
    state = "approved" if ch.get("auto_approve") and not had else "pending"
    rec = {"customer": cust, "machine": machine, "secret_sha256": _hash(secret), "state": state, "enrolled": time.time(),
           "ip": ip, "version": str(body.get("version", ""))[:20], "seen": 0}
    store.update(AGENTS, lambda d: d.__setitem__(aid, rec), {})
    log.info("agent %s enrolled for %s/%s (%s)", aid, cust, machine, state)
    try:
        import actions as A
        A.audit({"customer": cust, "machine": machine, "action": "agent-enrol", "stage": state, "user": "agent", "detail": aid})
    except Exception:
        log.exception("audit failed")
    n, e = public_key()
    return 200, {"agent_id": aid, "secret": secret, "state": state, "signing_n": n, "signing_e": e, "poll": MAX_WAIT}


def _auth(h):
    """The calling agent's (id, record), or None. Records the visit."""
    hdr = h.headers.get("Authorization", "")
    m = re.match(r"^Bearer ([a-f0-9]{16})\.([A-Za-z0-9_-]{20,100})$", hdr)
    ip = h.client_address[0]
    if not m or _too_many(ip):
        return None
    aid, secret = m.groups()
    a = agents().get(aid)
    if not a or not hmac.compare_digest(a.get("secret_sha256", ""), _hash(secret)):
        _failed(ip)
        return None
    return aid, a


def _seen(aid, version, ip):
    def f(d):
        if aid in d:
            d[aid].update(seen=time.time(), ip=ip, **({"version": version[:20]} if version else {}))
    store.update(AGENTS, f, {})


# ------------------------------------------------------------------ jobs
def queue(cust, machine, script, timeout=JOB_TIMEOUT):
    """Sign and queue a job for the machine's agent. Returns the job id."""
    aid, a = agent_for(cust, machine)
    if not a:
        raise AgentUnavailable(f"{_host(machine)} has no approved agent on the job channel")
    now = time.time()
    jid = secrets.token_hex(8)
    body = {"id": jid, "agent": aid, "customer": cust, "machine": a["machine"], "issued": int(now),
            "expires": int(now + JOB_TTL), "timeout": int(timeout), "script": script}
    raw = json.dumps(body, separators=(",", ":")).encode()
    store.job_add(jid, aid, base64.b64encode(raw).decode(), sign(raw), now + JOB_TTL)
    if secrets.randbelow(50) == 0:      # now and then: drop day-old finished jobs (scripts can hold settings)
        try:
            prune()
        except Exception:
            log.exception("prune failed")
    return jid


def wait(jid, pickup=PICKUP_S, timeout=JOB_TIMEOUT + 20):
    """Wait for a queued job's result: (exit code, stdout, stderr). Raises AgentUnavailable if nobody picks it up."""
    start = time.time()
    while True:
        j = store.job_get(jid) or {}
        st = j.get("state")
        if st == "done":
            r = j.get("result") or {}
            return int(r.get("exit", 1)), str(r.get("stdout", "")), str(r.get("stderr", ""))
        if st in ("expired", "cancelled"):
            raise AgentUnavailable("the agent didn't pick the job up in time")
        if st == "queued" and time.time() - start > pickup:
            if store.job_cancel(jid):
                raise AgentUnavailable(f"the agent didn't pick the job up within {pickup} seconds")
            continue
        if st == "running" and time.time() - (j.get("picked") or start) > timeout:
            raise AgentUnavailable(f"the agent took the job but sent no result within {timeout} seconds")
        time.sleep(0.25)


def try_run(cust, machine, script, timeout=JOB_TIMEOUT):
    """actions._ps calls this first. (exit, stdout, stderr) when the job channel ran it; None when the caller should use
    WinRM. Raises AgentUnavailable when the customer is 'agent only' and the agent can't run it."""
    m = mode(cust)
    if m == "winrm":
        return None
    try:
        import healthtest
        if getattr(healthtest._tl, "block", False):
            raise healthtest.Blocked(healthtest.BLOCK_MSG)
    except (ImportError, AttributeError):
        pass
    if not online(cust, machine):
        if m == "agent":
            aid, a = agent_for(cust, machine)
            raise AgentUnavailable(f"{_host(machine)}: its agent hasn't been in touch since "
                                   + (time.strftime("%d %b %H:%M", time.localtime(a["seen"])) if a and a.get("seen") else "it was set up")
                                   + " (is the PC on?). This customer uses the job channel only, so the hub doesn't try WinRM."
                                   if a else f"{_host(machine)} has no approved agent on the job channel, and this customer "
                                   "uses the job channel only. Approve or install it on Customer > Agents.")
        return None
    try:
        return wait(queue(cust, machine, script, timeout), timeout=timeout + 20)
    except AgentUnavailable:
        if m == "agent":
            raise
        log.warning("job channel didn't run a job on %s/%s; using WinRM", cust, machine)
        return None


# ------------------------------------------------------------------ HTTP (from web_handler, before sign-in)
def _send(h, code, obj=None):
    data = json.dumps(obj).encode() if obj is not None else b""
    h.send_response(code)
    if obj is not None:
        h.send_header("Content-Type", "application/json")
    h.send_header("Content-Length", str(len(data)))
    h.send_header("Cache-Control", "no-store")
    h.end_headers()
    if data:
        h.wfile.write(data)


def _body(h, limit=MAX_OUT * 3):
    n = int(h.headers.get("Content-Length", 0) or 0)
    if n > limit:
        raise ValueError("too big")
    return json.loads(h.rfile.read(n) or b"{}")


def handle(h):
    """Requests under /agent/v1/. Only on HTTPS: the agent pins the hub's certificate."""
    from urllib.parse import parse_qs, urlparse
    u = urlparse(h.path)
    if not getattr(h, "tls", False):
        return _send(h, 403, {"error": "use the hub's https address"})
    ip = h.client_address[0]
    try:
        if h.command == "POST" and u.path == "/agent/v1/enroll":
            code, ans = enroll(_body(h, 10000), ip)
            return _send(h, code, ans)
        if u.path == "/agent/v1/speed":      # hub 2.67.0: network test's speed check (one-off token, nettest.py)
            import nettest
            return nettest.handle_speed(h, parse_qs(u.query))
        who = _auth(h)
        if not who:
            return _send(h, 401, {"error": "unknown agent"})
        aid, a = who
        q = parse_qs(u.query)
        _seen(aid, (q.get("v") or [""])[0], ip)
        if a.get("state") != "approved":
            return _send(h, 403, {"state": a.get("state", "unknown")})
        if h.command == "GET" and u.path == "/agent/v1/next":
            wait_s = max(0, min(MAX_WAIT, int((q.get("wait") or ["0"])[0] or 0)))
            end = time.time() + wait_s
            while True:
                row = store.job_take(aid)
                if row:
                    return _send(h, 200, {"payload": row[1], "sig": row[2]})
                if time.time() >= end:
                    return _send(h, 204)
                time.sleep(1)
        if h.command == "POST" and u.path == "/agent/v1/logs":     # agent 1.8.0: event log lines (hub 2.62.0)
            import logs
            if not logs.on():
                return _send(h, 503, {"error": "logs are off on the hub", "retry": 1800})
            b = _body(h, logs.MAX_BODY)
            if b.get("entries") == []:      # the agent asking whether logs are on before it reads any
                return _send(h, 200, {"kept": 0, "refused": 0})
            try:      # the customer and computer come from the agent's enrolment, never from what it sends
                kept, refused = logs.push(a["customer"], a["machine"], "windows", b.get("entries"))
            except logs.LogsError as e:
                return _send(h, 503, {"error": str(e), "retry": 300})
            return _send(h, 200, {"kept": kept, "refused": refused})
        if h.command == "POST" and u.path == "/agent/v1/result":
            b = _body(h)
            jid = str(b.get("id", ""))
            if not ID_RE.match(jid):
                return _send(h, 400, {"error": "bad job id"})
            res = {"exit": int(b.get("exit", 1)), "stdout": str(b.get("stdout", ""))[:MAX_OUT],
                   "stderr": str(b.get("stderr", ""))[:MAX_OUT], "started": b.get("started"), "finished": b.get("finished")}
            ok = store.job_finish(jid, aid, res)
            return _send(h, 200 if ok else 409, {"ok": ok})
        return _send(h, 404, {"error": "not found"})
    except (ValueError, TypeError) as e:
        return _send(h, 400, {"error": str(e)[:200]})
    except Exception:
        log.exception("agent request failed")
        return _send(h, 500, {"error": "hub error"})


# ------------------------------------------------------------------ page (Customer > Agents)
def hub_url(cust):
    """The address this customer's PCs use for the hub: set on the card, else a guess."""
    u = channel(cust).get("hub_url")
    if u:
        return u
    port = os.environ.get("WEB_TLS_PORT", "8443")
    try:
        import actions as A
        c = A.conf(cust)
        ip = (c.get("agent_args", "").split("-PrometheusIP", 1)[1].split()[0] if "-PrometheusIP" in c.get("agent_args", "") else "")
        if ip:
            return f"https://{ip}:8444"     # the site's VPN box, with agent-relay.sh
    except Exception:
        pass
    host = (os.environ.get("HUB_URL", "").split("//")[-1].split("/")[0].split(":")[0]) or "HUB-ADDRESS"
    return f"https://{host}:{port}"


FIND_AGENT = ("$f = @('.\\TITT-Agent.ps1', \"$env:ProgramData\\monitoring\\agent\\TITT-Agent.ps1\", "
              "\"$env:ProgramData\\monitoring-agent-src\\agent\\TITT-Agent.ps1\") | Where-Object { Test-Path $_ } | "
              "Select-Object -First 1\n"
              "if (-not $f) { throw 'TITT-Agent.ps1 is not on this PC: update its monitoring agent to 1.7.0 or later first "
              "(Customer > Agents > Update all agents), then run this again.' }\n")


def install_line(cust, pin):
    """One line to paste on a PC as an administrator, in PowerShell or a command prompt, from any folder (hub 2.71.2:
    before, it only worked from the agent folder). It finds TITT-Agent.ps1 where the agent installer leaves it."""
    ps = (FIND_AGENT + f"& powershell -NoProfile -ExecutionPolicy Bypass -File $f -Install -HubUrl '{hub_url(cust)}' "
          f"-HubPin '{pin}' -Customer '{cust}' -EnrollToken '{enroll_token(cust)}'\n")
    return "powershell -NoProfile -ExecutionPolicy Bypass -EncodedCommand " + base64.b64encode(ps.encode("utf-16-le")).decode()


def install_script(cust, pin):
    """PowerShell for the hub to put the agent on a machine (over WinRM, or over the channel to update it):
    writes TITT-Agent.ps1 and runs its -Install."""
    here = os.path.dirname(os.path.abspath(__file__))
    src = None
    for p in (os.path.join(here, "TITT-Agent.ps1"), os.path.join(here, "..", "..", "step4", "agent", "TITT-Agent.ps1")):
        if os.path.exists(p):
            src = p
            break
    if not src:
        raise AgentUnavailable("the hub doesn't have TITT-Agent.ps1 (it comes with hub 2.58.0)")
    with open(src, "rb") as f:
        b64 = base64.b64encode(f.read()).decode()
    url = hub_url(cust)
    # First check this PC can reach that address at all, so a missing relay at a VPN site says so plainly (hub 2.59.1),
    # and pass on the install's own exit code: before, a failed join still reported success to the hub.
    return (f"$u = [Uri]'{url}'; $tc = New-Object Net.Sockets.TcpClient; $ok = $false\n"
            "try { $ok = $tc.ConnectAsync($u.Host, $u.Port).Wait(6000) -and $tc.Connected } catch { } finally { $tc.Close() }\n"
            f"if (-not $ok) {{ [Console]::Error.WriteLine('{REACH_MSG.format(url=url).replace(chr(39), chr(39) * 2)}'); exit 3 }}\n"
            "$d = 'C:\\ProgramData\\monitoring\\agent'; New-Item -ItemType Directory -Force -Path $d | Out-Null\n"
            "$f = \"$d\\TITT-Agent.new.ps1\"\n"
            f"[IO.File]::WriteAllBytes($f, [Convert]::FromBase64String('{b64}'))\n"
            f"& powershell -NoProfile -ExecutionPolicy Bypass -File $f -Install -HubUrl '{url}' -HubPin '{pin}' "
            f"-Customer '{cust}' -EnrollToken '{enroll_token(cust)}'\n"
            "$rc = $LASTEXITCODE\n"
            "Remove-Item $f -Force -ErrorAction SilentlyContinue\n"
            "if ($rc) { exit $rc }\n")


def action(q, user):
    """POST /actions/agent-jobs. Returns the sentence to show."""
    import actions as A
    cust, op = q.get("c", ""), q.get("op", "")
    if not CUST_RE.match(cust):
        raise ValueError("Pick a customer.")
    if op == "mode":
        m = q.get("mode", "")
        if m not in MODES:
            raise ValueError("Pick how the hub should run things.")
        _set_channel(cust, mode=m, auto_approve=q.get("auto_approve") == "1")
        url = (q.get("hub_url") or "").strip().rstrip("/")
        if url:
            if not re.match(r"^https://[A-Za-z0-9.-]{1,200}(:\d{1,5})?$", url):
                raise ValueError("The address the PCs use should look like https://192.168.60.21:8444")
            _set_channel(cust, hub_url=url)
        A.audit({"customer": cust, "action": "agent-channel", "stage": "done", "user": user, "detail": m})
        return {"auto": "Saved: the hub uses an agent's job channel when it's online, and WinRM otherwise.",
                "agent": "Saved: the hub only uses the job channel here and never WinRM.",
                "winrm": "Saved: the hub only uses WinRM here."}[m]
    if op == "token":
        _set_channel(cust, token=secrets.token_urlsafe(24), token_made=time.time())
        A.audit({"customer": cust, "action": "agent-token", "stage": "done", "user": user})
        return "New enrolment token made. The old one no longer works; agents already set up are not affected."
    aid = q.get("agent", "")
    if op in ("approve", "revoke", "forget"):
        a = agents(cust).get(aid)
        if not a:
            raise ValueError("That agent isn't there any more.")

        def f(d):
            if op == "forget":
                d.pop(aid, None)
                return
            d[aid]["state"] = "approved" if op == "approve" else "revoked"
            if op == "approve":       # one approved agent per machine: an older one is replaced
                for k, v in d.items():
                    if k != aid and v.get("customer") == cust and v.get("machine") == a["machine"] and v.get("state") == "approved":
                        v["state"] = "replaced"
        store.update(AGENTS, f, {})
        A.audit({"customer": cust, "machine": a["machine"], "action": f"agent-{op}", "stage": "done", "user": user, "detail": aid})
        return {"approve": f"{a['machine']}'s agent can now fetch jobs.", "revoke": f"{a['machine']}'s agent can't fetch jobs any more.",
                "forget": f"{a['machine']}'s agent was removed from the list."}[op]
    if op == "close-winrm":
        if mode(cust) != "agent":
            raise ValueError("First set this customer to 'Job channel only', so the hub no longer needs WinRM.")
        todo = sorted({a["machine"] for a in agents(cust).values() if a.get("state") == "approved"})
        if not todo:
            raise ValueError("No approved agents yet.")

        def run():
            for m in todo:
                try:
                    out = A._ps(cust, m, CLOSE_WINRM)
                    A.audit({"customer": cust, "machine": m, "action": "close-winrm", "stage": "done", "user": user, "result": out[-200:]})
                except Exception as e:
                    A.audit({"customer": cust, "machine": m, "action": "close-winrm", "stage": "failed", "user": user, "error": str(e)[:300]})
        threading.Thread(target=run, daemon=True, name="close-winrm").start()
        return (f"Closing the hub's WinRM way in on {len(todo)} machine{'s' if len(todo) != 1 else ''} through the job channel. "
                "Machines that are off are done when you press this again later. The activity log shows each result.")
    if op == "approve-all":
        n = []

        def f(d):
            for k, v in d.items():
                if v.get("customer") == cust and v.get("state") == "pending":
                    for k2, v2 in d.items():
                        if k2 != k and v2.get("customer") == cust and v2.get("machine") == v["machine"] and v2.get("state") == "approved":
                            v2["state"] = "replaced"
                    v["state"] = "approved"
                    n.append(v["machine"])
        store.update(AGENTS, f, {})
        A.audit({"customer": cust, "action": "agent-approve", "stage": "done", "user": user, "detail": ", ".join(n)})
        return f"Approved {len(n)} agent{'s' if len(n) != 1 else ''}." if n else "Nothing was waiting."
    raise ValueError("Unknown request.")


def connect_all(cust, user, machines, pin):
    """Customer > Agents > Set it up on the online ones: put the job-channel agent on each machine that has none, over
    WinRM, in the background. Returns the sentence to show."""
    import actions as A
    have = {a.get("machine") for a in agents(cust).values() if a.get("state") in ("approved", "pending")}
    todo = sorted({_host(m) for m in machines} - have)
    if not todo:
        return "Every machine already has it."
    script = install_script(cust, pin)
    _set_channel(cust, setup_started=time.time(), setup_todo=len(todo))

    def note(m, ok, msg):
        # the card shows each machine's last try, so a failure is visible where the button is (hub 2.59.1)
        store.update(CHANNEL, lambda d: d.setdefault(cust, {}).setdefault("setup", {}).update(
            {m: {"t": time.time(), "ok": ok, "msg": msg[-300:]}}), {})

    # hub 2.71.2: Windows VMs on a Proxmox host with WinRM off join through the host's guest agent instead
    import agent_update
    import pve_vm_agent
    vms = []
    for m in list(todo):
        vm = agent_update._vm_route(cust, m)
        if vm:
            vms.append((m, *vm))
            todo.remove(m)
    if vms:
        res = pve_vm_agent.update(cust, vms, user, join=(hub_url(cust), pin, cust, enroll_token(cust)), on_done=note)
        for m, _, _ in vms:
            if not res.get(m, "").startswith(f"{m}: setting up"):
                note(m, False, res.get(m, "")[len(m) + 2:])

    winrm_todo = list(todo)

    def run():
        for m in winrm_todo:
            try:
                out = A._ps_winrm(cust, m, script)
                A.audit({"customer": cust, "machine": m, "action": "agent-channel-install", "stage": "done", "user": user,
                         "result": out[-300:]})
                note(m, True, out)
            except Exception as e:
                msg = str(e)
                if msg.startswith(m + ": "):
                    msg = msg[len(m) + 2:]
                A.audit({"customer": cust, "machine": m, "action": "agent-channel-install", "stage": "failed", "user": user,
                         "error": msg[:300]})
                note(m, False, msg)
    threading.Thread(target=run, daemon=True, name="agent-channel-install").start()
    every = todo + [m for m, _, _ in vms]
    return (f"Setting it up on {len(every)} machine{'s' if len(every) != 1 else ''} ({', '.join(every[:8])}{'...' if len(every) > 8 else ''}). "
            "Each one appears below within a minute or two" + (", waiting for your approval." if not channel(cust).get("auto_approve") else "."))


def winrm_closed(cust, machine, ip="", user="hub"):
    """WinRM is off on this machine and its job-channel agent isn't online (hub 2.78.5). Says why in a sentence, and for a
    Windows VM on a Proxmox host that has no job-channel agent yet, puts it on the job channel through the host (in the
    background, once an hour at most), so the fix works when it's tried again a few minutes later. "" when there's
    nothing better to say than the plain WinRM message."""
    name = _host(machine)
    ags = [a for a in agents(cust).values() if a.get("machine") == name]
    if any(a.get("state") == "pending" for a in ags) and not any(a.get("state") == "approved" for a in ags):
        return (f"{name}: WinRM is off there, and its job-channel agent is waiting for your approval. Approve it on "
                "Customer > Agents, then try again.")
    aid, a = agent_for(cust, machine)
    if a:
        seen = time.strftime("%d %b %H:%M", time.localtime(a["seen"])) if a.get("seen") else "it was set up"
        return (f"{name}: WinRM is off there, and its job-channel agent hasn't been in touch since {seen}. Is the PC on? "
                "Restarting it, or its \"Monitoring job channel\" task, brings the agent back.")
    if mode(cust) == "winrm":
        return ""
    try:
        import actions as A
        import pve_vm_agent
        import web_core
        if not pve_vm_agent.has_hosts(cust):
            return ""
        vm = pve_vm_agent.find_vm(cust, machine, ip or A.machine_ip(cust, machine))
        if not vm:
            return ""
        host, vmid = vm
        approve = "" if channel(cust).get("auto_approve") else " After that, approve it on Customer > Agents."
        if pve_vm_agent.pending(cust, host, vmid):
            return (f"{name}: WinRM is off there and it isn't on the job channel yet. The hub is already putting it on the "
                    f"job channel through Proxmox {host}; try again in a few minutes.{approve}")
        res = pve_vm_agent.update(cust, [(machine, host, vmid)], user,
                                  join=(hub_url(cust), web_core._cert_fp(), cust, enroll_token(cust)))
        r = res.get(machine, "")
        if not r.startswith(f"{machine}: setting up"):
            return r
        return (f"{name}: WinRM is off there and it wasn't on the job channel yet, so nothing was changed. The hub is "
                f"putting it on the job channel now through Proxmox {host} (2 to 3 minutes). Try again then: from then on "
                f"fixes reach it without WinRM.{approve}")
    except Exception as e:
        log.warning("job channel through Proxmox for %s/%s: %s", cust, machine, e)
        return ""


def forget_machine(cust, machine):
    """After the monitoring agent is uninstalled: its job-channel agent goes too."""
    store.update(AGENTS, lambda d: [d.pop(k) for k in [k for k, v in d.items()
                                                        if v.get("customer") == cust and v.get("machine") == _host(machine)]], {})


def _setup_report(ch, missing, esc, since):
    """Under the set-up button: how the last press went for the machines that still have no agent."""
    setup = ch.get("setup") or {}
    started = ch.get("setup_started") or 0
    if not started:
        return ""
    tried = {m: r for m, r in setup.items() if m in missing and r.get("t", 0) >= started - 1}
    failed = {m: r for m, r in tried.items() if not r.get("ok")}
    left = max(0, (ch.get("setup_todo") or 0) - len({m for m, r in setup.items() if r.get("t", 0) >= started - 1}))
    out = []
    if left and time.time() - started < 3600:
        out.append(f"<p class=muted>Setting up: {left} machine{'s' if left != 1 else ''} still to try (started {since(started)}). "
                   "Reload to see progress.</p>")
    if failed:
        reach = any("can't reach the hub" in r.get("msg", "") for r in failed.values())
        rows = "".join(f"<li><b>{esc(m)}</b>: <span class=muted>{esc(r.get('msg', '')[:220])}</span></li>"
                       for m, r in sorted(failed.items()))
        out.append(f"<p><span class='badge warn'>{len(failed)} didn't set up</span> at the last try ({since(started)}):</p>"
                   f"<ul style='margin-top:0'>{rows}</ul>")
        if reach:
            out.append("<p>The PCs can't reach the hub's address. At a site on the VPN, run this once on the site's box "
                       "(as root), then press the button again:</p>"
                       f"<pre style='white-space:pre-wrap;font-size:12px'>{esc(RELAY_PASTE)}</pre>")
    return "".join(out)


# The same as site/agent-relay.sh, to paste on a site box that was set up before hub 2.58.0
RELAY_PASTE = r"""P=$(ls /usr/lib/systemd/systemd-socket-proxyd /lib/systemd/systemd-socket-proxyd 2>/dev/null | head -1)
printf '[Unit]\nDescription=TITT job channel relay\n[Socket]\nListenStream=8444\n[Install]\nWantedBy=sockets.target\n' > /etc/systemd/system/titt-agent-relay.socket
printf '[Unit]\nDescription=TITT job channel relay to the hub\nRequires=titt-agent-relay.socket\nAfter=titt-agent-relay.socket\n[Service]\nExecStart=%s --connections-max=256 10.99.0.1:8443\nDynamicUser=yes\nPrivateTmp=yes\nProtectSystem=strict\nNoNewPrivileges=yes\n' "$P" > /etc/systemd/system/titt-agent-relay.service
systemctl daemon-reload && systemctl enable --now titt-agent-relay.socket
curl -sk -o /dev/null -w '%{http_code} (401 = the relay works)\n' https://127.0.0.1:8444/agent/v1/next"""


def card(cust, csrf, esc, since, cert_fp, tls_on, machines):
    """Customer > Agents > Job channel."""
    hid = (f"<input type=hidden name=csrf value='{csrf}'><input type=hidden name=back value=agents>"
           f"<input type=hidden name=c value='{esc(cust)}'>")
    ch, m = channel(cust), mode(cust)
    if not tls_on:
        return ("<div class=card id=jobchannel><h2>Job channel</h2><p><span class='badge warn'>off</span> The job channel "
                "needs the hub's HTTPS address. Run the hub upgrade, which makes its certificate.</p></div>")
    ags = agents(cust)
    now = time.time()
    rows, pending = [], 0
    for aid, a in sorted(ags.items(), key=lambda kv: (kv[1].get("machine", ""), -kv[1].get("enrolled", 0))):
        st = a.get("state")
        if st in ("replaced",):
            continue
        on = now - a.get("seen", 0) < ONLINE_S
        badge = ("<span class='badge ok'>online</span>" if st == "approved" and on else
                 "<span class='badge mute'>offline</span>" if st == "approved" else
                 "<span class='badge warn'>waiting for approval</span>" if st == "pending" else
                 "<span class='badge bad'>revoked</span>")
        pending += st == "pending"
        btns = ""
        for op, label, cls in (("approve", "Approve", ""), ("revoke", "Revoke", "danger"), ("forget", "Remove", "sec")):
            if (op == "approve" and st != "approved") or (op == "revoke" and st in ("approved", "pending")) or (op == "forget" and st != "approved"):
                btns += (f"<form method=post action=/actions/agent-jobs style='display:inline'>{hid}<input type=hidden name=op value={op}>"
                         f"<input type=hidden name=agent value='{esc(aid)}'><button{' class=' + cls if cls else ''}>{label}</button></form> ")
        rows.append(f"<tr><td>{esc(a.get('machine', ''))}</td><td>{badge}</td><td>{esc(a.get('version', ''))}</td>"
                    f"<td class=muted>{since(a.get('seen')) if a.get('seen') else 'never'}</td><td>{btns}</td></tr>")
    known = {_host(x) for x in machines}
    have = {a.get("machine") for a in ags.values() if a.get("state") in ("approved", "pending")}
    missing = sorted(known - have)
    sel = "".join(f"<option value={k}{' selected' if k == m else ''}>{v}</option>" for k, v in
                  (("auto", "Job channel when the agent is online, else WinRM"), ("agent", "Job channel only (no WinRM, no passwords)"),
                   ("winrm", "WinRM only")))
    table = (f"<table><tr><th>Machine</th><th>Job channel</th><th>Agent</th><th>Last in touch</th><th></th></tr>{''.join(rows)}</table>"
             if rows else "<p class=muted>No agent has joined yet.</p>")
    approve_all = (f"<form method=post action=/actions/agent-jobs style='margin:6px 0'>{hid}<input type=hidden name=op value=approve-all>"
                   f"<button>Approve all {pending} waiting</button></form>") if pending > 1 else ""
    connect = ""
    if missing:
        shown = {_host(x): str(x).split(":")[0] for x in machines}     # as the rest of the hub spells it (BWLDC-2k25)
        connect = (f"<p>{len(missing)} machine{'s' if len(missing) != 1 else ''} without it: {esc(', '.join(shown.get(m, m) for m in missing[:12]))}"
                   f"{' and more' if len(missing) > 12 else ''}.</p>"
                   f"<form method=post action=/actions/agent-jobs-connect style='margin:6px 0'>{hid}"
                   "<button class=sec>Set it up on the online ones now (over WinRM)</button></form>")
        connect += _setup_report(ch, missing, esc, since)
    close = ""
    if m == "agent":
        close = (f"<p class=muted>This customer uses the job channel only, so the hub no longer needs its admin accounts (Settings &gt; "
                 "Customers can remove them) or its WinRM way in to the PCs.</p>"
                 f"<form method=post action=/actions/agent-jobs style='margin:6px 0'>{hid}<input type=hidden name=op value=close-winrm>"
                 "<button class=sec>Close the hub's WinRM way in on every PC</button></form>")
    try:
        line = esc(install_line(cust, cert_fp))
    except Exception as e:
        line = esc(str(e))
    return f"""<div class=card id=jobchannel><h2>Job channel</h2>
<p class=muted>With the job channel, each PC's agent fetches its work from the hub over HTTPS, so the hub needs no password and
no way in to the PC. Every job is signed by the hub and checked by the PC before it runs.</p>
{table}{approve_all}{connect}
<details><summary class=muted>Set up a PC by hand, or change how this customer works</summary>
<p class=muted>On the PC, paste this into PowerShell or a command prompt opened as an administrator, in any folder (needs agent 1.7.0 or later):</p>
<pre style='white-space:pre-wrap;font-size:12px'>{line}</pre>
<form method=post action=/actions/agent-jobs class=fxg style='display:flex;gap:8px;flex-wrap:wrap;align-items:end'>{hid}
<input type=hidden name=op value=mode>
<label class=blk>How the hub runs things here<br><select name=mode class=fxi>{sel}</select></label>
<label class=blk>Address the PCs use for the hub<br><input name=hub_url class=fxi value='{esc(hub_url(cust))}' style='width:260px'></label>
<label class=blk><input type=checkbox name=auto_approve value=1{' checked' if ch.get('auto_approve') else ''}> Approve new agents automatically</label>
<button>Save</button></form>
{close}
<p class=muted>At a site connected over the VPN, the PCs reach the hub through the site's box: run <code>sh site/agent-relay.sh</code>
on it once (from the site kit). </p>
<form method=post action=/actions/agent-jobs style='display:inline'>{hid}<input type=hidden name=op value=token>
<button class=sec>Make a new enrolment token</button></form></details></div>"""


def prune():
    """Scheduled: drop finished jobs older than a day."""
    return store.job_prune(time.time() - 86400)
