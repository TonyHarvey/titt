"""End-to-end test of the job channel (hub 2.58.0): the real hub web server over HTTPS + the real TITT-Agent.ps1.
CI runs it three ways: PowerShell 7 on Linux (hub-checks), and on a Windows runner with Windows PowerShell 5.1 (what
PCs actually have) and PowerShell 7 (windows-checks). No network beyond 127.0.0.1.

python3 step3/tests/test_agent_channel.py      (needs: cryptography, requests; pwsh on PATH or PWSH=/path/to/pwsh,
                                                e.g. PWSH=powershell.exe for Windows PowerShell 5.1)
"""
import base64
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.abspath(__file__))
AGENT = os.path.abspath(os.path.join(ROOT, "..", "..", "step4", "agent", "TITT-Agent.ps1"))
PWSH = os.environ.get("PWSH") or shutil.which("pwsh")
if not PWSH:
    print("SKIP: no pwsh (PowerShell 7) on this machine")
    sys.exit(0)

STATE = tempfile.mkdtemp(prefix="hub-agentjobs-")
ADIR = os.path.join(STATE, "pc1-agent")
CERT, KEY = os.path.join(STATE, "hub.crt"), os.path.join(STATE, "hub.key")
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=test hub",
                "-keyout", KEY, "-out", CERT], check=True, capture_output=True)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


PORT, TLS = free_port(), free_port()
with open(os.path.join(STATE, "remote.json"), "w") as f:
    json.dump({"bwl": {"subnet_prefix": ["10.9."]}}, f)
os.environ.update(STATE_DIR=STATE, HUB_TLS_CERT=CERT, HUB_TLS_KEY=KEY, WEB_PORT=str(PORT), WEB_TLS_PORT=str(TLS),
                  PROM_URL="http://127.0.0.1:9", WEB_PASS="test", REMOTE_CONF=os.path.join(STATE, "remote.json"))
sys.path.insert(0, os.path.join(ROOT, "..", "app"))

import agent_jobs as J  # noqa: E402
import actions as A  # noqa: E402
import investigate_web as W  # noqa: E402
import store  # noqa: E402

FAILS = []


def check(cond, what):
    print(("ok   " if cond else "FAIL ") + what)
    if not cond:
        FAILS.append(what)


W.patch("_healthtest_after_update", lambda: None)
threading.Thread(target=W.serve, daemon=True).start()
time.sleep(1.5)
PIN = W._cert_fp()
URL = f"https://127.0.0.1:{TLS}"
env = dict(os.environ, TITT_AGENT_DIR=ADIR, TITT_AGENT_COMPUTER="PC1", POWERSHELL_TELEMETRY_OPTOUT="1")


def ps(*args, timeout=90):
    return subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", AGENT, *args],
                          env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)


def agent_log():
    try:
        with open(os.path.join(ADIR, "agent.log")) as f:
            return f.read()
    except OSError:
        return ""


# ---- joining
token = J.enroll_token("bwl")
r = ps("-Install", "-HubUrl", URL, "-HubPin", "00:" * 31 + "00", "-Customer", "bwl", "-EnrollToken", token)
check(r.returncode != 0 and not J.agents("bwl"), "a wrong certificate fingerprint: the agent refuses to talk to the 'hub'")
r = ps("-Install", "-HubUrl", URL, "-HubPin", PIN, "-Customer", "bwl", "-EnrollToken", "wrong-token-wrong-token")
check(r.returncode != 0 and "refused" in (r.stdout + r.stderr), "a wrong enrolment token is refused")
r = ps("-Install", "-HubUrl", URL, "-HubPin", PIN, "-Customer", "bwl", "-EnrollToken", token)
check(r.returncode == 0 and "pending" in r.stdout, f"joins and waits for approval: {r.stdout.strip()[-120:]} {r.stderr[-300:]}")
if os.name == "nt":
    # on Windows -Install also registers the real scheduled task (as SYSTEM). Check it, then remove it so only this
    # test's own loop (which has the test's TITT_AGENT_DIR) talks to the hub.
    q = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-Command",
                        "$t = Get-ScheduledTask -TaskName 'TITT job agent' -ErrorAction Stop; "
                        "'{0}|{1}|{2}' -f $t.Principal.UserId, $t.Principal.RunLevel, $t.Actions[0].Arguments; "
                        "Stop-ScheduledTask -TaskName 'TITT job agent' -ErrorAction SilentlyContinue; "
                        "Unregister-ScheduledTask -TaskName 'TITT job agent' -Confirm:$false"],
                       capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)
    check(q.returncode == 0 and "SYSTEM|Highest|" in q.stdout and "TITT-Agent.ps1" in q.stdout,
          f"Windows: the 'TITT job agent' task is registered to run as SYSTEM: {q.stdout.strip()} {q.stderr[-200:]}")
    acl = subprocess.run(["icacls", ADIR], capture_output=True, text=True, errors="replace").stdout
    acl = acl.replace(ADIR, "").replace(os.path.basename(ADIR), "")   # the path itself is under C:\Users
    acl = " ".join(ln.strip() for ln in acl.splitlines() if ":(" in ln)
    check("S-1-5-18" in acl or "SYSTEM" in acl, "Windows: the agent folder (it holds the secret) is SYSTEM + Administrators only")
    check("Users" not in acl and "Everyone" not in acl, f"Windows: ordinary users can't read the agent's secret: {acl.strip()}")
aid, rec = next(iter(J.agents("bwl").items()))
check(rec["state"] == "pending" and rec["machine"] == "PC1", "the hub lists it as waiting for approval")
conf = json.load(open(os.path.join(ADIR, "agent.json")))
check("secret_sha256" not in conf and rec["secret_sha256"] != conf["secret"], "the hub keeps only a hash of the agent's secret")

r = ps("-Once")
check("approve it" in agent_log(), "an unapproved agent is told to wait (403 pending)")
check(J.try_run("bwl", "PC1", "'x'") is None, "auto mode: no approved agent -> the hub uses WinRM")
J._set_channel("bwl", mode="agent")
try:
    J.try_run("bwl", "PC1", "'x'")
    check(False, "agent-only mode refuses when there's no approved agent")
except J.AgentUnavailable as e:
    check("no approved agent" in str(e), "agent-only mode refuses when there's no approved agent")
J._set_channel("bwl", mode="auto")
print(J.action({"c": "bwl", "op": "approve", "agent": aid}, "tester"))

# ---- event logs (agent 1.8.0): sent to the hub when it keeps logs, stamped with the agent's own customer/computer
import logs as LG  # noqa: E402
got = []
LG.push = lambda c, m, j, e: (got.append((c, m, j, e)), (len(e), 0))[1]
efile = os.path.join(STATE, "events.json")
if os.name != "nt":
    env["TITT_AGENT_EVENTS"] = efile
now_iso = time.strftime("%Y-%m-%dT%H:%M:%S")
with open(efile, "w") as f:
    json.dump([{"log": "System", "id": 7031, "record": 10, "level": 2, "provider": "Service Control Manager", "time": now_iso,
                "message": "The Print Spooler service terminated unexpectedly.\r\n\r\nIt has done this 1 time(s)."},
               {"log": "System", "id": 129, "record": 11, "level": 3, "provider": "Microsoft-Windows-Time-Service", "time": now_iso,
                "message": "NtpClient was unable to set a domain peer."},
               {"log": "Security", "id": 4625, "record": 5, "level": 0, "provider": "Microsoft-Windows-Security-Auditing", "time": now_iso,
                "message": "An account failed to log on."}], f)
LG.on = lambda: False
ps("-Once")
check(not got and not os.path.exists(os.path.join(ADIR, "events.json")), "logs off on the hub: nothing sent, and the agent keeps its place")
LG.on = lambda: True
if os.name == "nt":      # a real event in the real Application log
    subprocess.run(["eventcreate", "/T", "ERROR", "/ID", "999", "/L", "APPLICATION", "/SO", "TITTTest", "/D", "titt agent test event"],
                   capture_output=True)
r = ps("-Once")
sent = [e for g in got for e in g[3]]
check(got and all(g[:3] == ("bwl", "PC1", "windows") for g in got), f"event lines go to the hub as bwl / PC1 (from the enrolment) {got[:1]} {r.stderr[-300:]}")
if os.name == "nt":
    check(any("TITTTest 999: titt agent test event" in e["msg"] and e["level"] == "error" and e["log"] == "Application" for e in sent),
          f"Windows: a real Application error is read with Get-WinEvent and sent {sent[:3]}")
else:
    by = {e["msg"].split(":")[0]: e for e in sent}
    check(len(sent) == 3 and by["Service Control Manager 7031"]["level"] == "error" and by["Microsoft-Windows-Time-Service 129"]["level"] == "warning"
          and by["Microsoft-Windows-Security-Auditing 4625"]["level"] == "warning" and by["Microsoft-Windows-Security-Auditing 4625"]["log"] == "Security",
          f"System and Security lines with their levels (a failed sign-in is a warning) {sent}")
    check("terminated unexpectedly. | It has done this 1 time(s)." in by["Service Control Manager 7031"]["msg"], "a message's lines are joined, blank ones dropped")
    got.clear()
    ps("-Once")
    check(not got, "already-sent events aren't sent again (last record kept per log)")
LG.on = lambda: False
env.pop("TITT_AGENT_EVENTS", None)

# ---- running jobs through the real agent loop
loop = subprocess.Popen([PWSH, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", AGENT], env=env,
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
deadline = time.time() + 30
while time.time() < deadline and not J.online("bwl", "PC1"):
    time.sleep(0.5)
check(J.online("bwl", "PC1"), "the approved agent is online")
t0 = time.time()
code, out, err = J.try_run("bwl", "PC1", "Write-Output \"hello from $env:TITT_AGENT_JOB\"; 1 + 1; 'café ✓'")
check(code == 0 and out.split() == ["hello", "from", "1", "2", "café", "✓"], f"a job runs and its output (UTF-8) comes back: {out!r} {err!r}")
check(time.time() - t0 < 10, f"it starts at once (long-poll): {time.time() - t0:.1f} s")
try:
    A._ps("bwl", "PC1", "throw 'boom from the job'")
    check(False, "a failing script raises ActionError with its message")
except A.ActionError as e:
    check("boom from the job" in str(e), f"a failing script raises ActionError with its message: {e}")
check(A._ps("bwl", "PC1", "'via _ps'") == "via _ps", "actions._ps (every fix) goes through the agent")
check(A.no_account("bwl", "PC1") == "", "a machine with an approved agent needs no admin account")
big = "$x = '" + "a" * 20000 + "'; $x.Length"
check(A._ps("bwl", "PC1", big) == "20000", "a long script (20 KB, too long for WinRM's one command line) runs")

# hub 2.67.0: "Test the network from this PC" runs through the agent, and its speed check talks to the hub's
# /agent/v1/speed over HTTPS with the pinned certificate and a one-off token
import nettest as NT  # noqa: E402
J._set_channel("bwl", hub_url=URL)
check(NT.start("bwl", "PC1:9182", "tester", "127.0.0.1"), "a network test starts")
check(not NT.start("bwl", "PC1:9182", "tester"), "a second one isn't started while the first runs")
deadline = time.time() + 150
while time.time() < deadline and NT.running("bwl", "PC1"):
    time.sleep(1)
res = (NT.results("bwl", "PC1") or [{}])[0]
r_ = res.get("result") or {}
sp = r_.get("speed") or {}
check(not res.get("error") and r_.get("v") == 1 and "verdict" in res,
      f"the network test's result comes back and gets a verdict: {res.get('error', '')[:300]} {str(r_)[:300]}")
check((sp.get("down_mbps") or 0) > 0 and (sp.get("down_mb") or 0) > 0.5,
      f"speed to the hub: the download from /agent/v1/speed works with the pinned certificate: {sp}")
check((sp.get("up_mbps") or 0) > 0 and (sp.get("up_mb") or 0) > 0.5, f"speed to the hub: the upload works (fixed length, works on PowerShell 5.1): {sp}")
x = r_.get("extra") or {}
check(x.get("target") == "127.0.0.1" and x.get("sent", 0) >= 1, f"the extra address is pinged: {x}")
print("     verdict:", (res.get("verdict") or {}).get("headline"), "|", (res.get("verdict") or {}).get("facts"))
import requests as _rq  # noqa: E402
r_ = _rq.get(f"{URL}/agent/v1/speed?t=made-up&n=1000", verify=False, timeout=10)
check(r_.status_code == 403, "the speed check refuses a made-up token")
J._set_channel("bwl", hub_url="")

# a job that isn't signed by the hub, or is for another computer, is never run
marker = os.path.join(STATE, "must-not-exist.txt")
raw = json.dumps({"id": "0123456789abcdef", "agent": aid, "customer": "bwl", "machine": "PC1", "issued": int(time.time()),
                  "expires": int(time.time()) + 120, "timeout": 30, "script": f"'x' | Out-File '{marker}'"}).encode()
store.job_add("0123456789abcdef", aid, base64.b64encode(raw).decode(), base64.b64encode(b"\x00" * 384).decode(), time.time() + 120)
raw2 = json.loads(raw)
raw2.update(id="fedcba9876543210", machine="OTHER-PC")
raw2 = json.dumps(raw2).encode()
store.job_add("fedcba9876543210", aid, base64.b64encode(raw2).decode(), J.sign(raw2), time.time() + 120)
time.sleep(4)
check(not os.path.exists(marker), "an unsigned job and a job for another computer don't run")
log_ = agent_log()
check("signature isn't the hub's" in log_ and "it's for OTHER-PC" in log_, "the agent logs why it refused them")

# replay: the same signed job handed out twice runs once
raw3 = json.dumps({"id": "aaaaaaaaaaaaaaaa", "agent": aid, "customer": "bwl", "machine": "PC1", "issued": int(time.time()),
                   "expires": int(time.time()) + 120, "timeout": 30,
                   "script": f"Add-Content -Path '{marker}.count' -Value 1"}).encode()
for jid in ("aaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbb"):
    store.job_add(jid, aid, base64.b64encode(raw3).decode(), J.sign(raw3), time.time() + 120)
time.sleep(5)
n = len(open(marker + ".count").read().split()) if os.path.exists(marker + ".count") else 0
check(n == 1, f"a replayed job runs once ({n} runs)")

# timeouts: a job longer than its limit is stopped
code, out, err = J.wait(J.queue("bwl", "PC1", "Start-Sleep 30; 'late'", timeout=10), timeout=40)
check(code == 124 and "late" not in out, f"a job over its time limit is stopped ({code}, {err[:60]!r})")

# revoked: no more jobs
print(J.action({"c": "bwl", "op": "revoke", "agent": aid}, "tester"))
time.sleep(28)
check(J.try_run("bwl", "PC1", "'x'") is None, "after revoking, the hub doesn't send it jobs (auto mode -> WinRM)")
check("approve it" in agent_log().split("job aaaaaaaaaaaaaaaa")[-1] or "'revoked'" in agent_log(), "the agent is told it's revoked")
loop.kill()

# Set it up over WinRM (hub 2.59.1): a PC that can't reach the hub's address says so, and the card shows it
J._set_channel("bwl", hub_url=f"https://127.0.0.1:{free_port()}")      # nothing listens there
scr = J.install_script("bwl", PIN)
r = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-Command", scr], capture_output=True, text=True,
                   encoding="utf-8", errors="replace", timeout=60)
check(r.returncode == 3 and "can't reach the hub at https://127.0.0.1:" in r.stderr,
      f"the set-up script stops with a plain reason when the PC can't reach the hub: {r.returncode} {r.stderr[-160:]!r}")
calls = []


def fake_winrm(c, m, script):
    calls.append(m)
    if m == "PC3":
        raise A.ActionError("PC3: " + J.REACH_MSG.format(url=J.hub_url("bwl")))
    return "TITT job agent 1.7.0 installed on PC4 (pending)."


real_winrm = A._ps_winrm
A._ps_winrm = fake_winrm
try:
    msg = J.connect_all("bwl", "tester", ["PC3:9182", "PC4:9182"], PIN)
    for _ in range(50):
        if len(calls) == 2 and len((J.channel("bwl").get("setup") or {})) >= 2:
            break
        time.sleep(0.1)
finally:
    A._ps_winrm = real_winrm
check(sorted(calls) == ["PC3", "PC4"] and "2 machines" in msg, f"set-up tries each machine without the agent: {calls} {msg!r}")
html = J.card("bwl", "csrf", lambda s: str(s).replace("<", "&lt;"), lambda t: "x ago", PIN, True, ["PC3:9182", "PC4:9182"])
check("1 didn't set up" in html and "PC3" in html and "can't reach the hub" in html,
      "the card says which machines didn't set up, and why")
check("titt-agent-relay.socket" in html and "10.99.0.1:8443" in html, "and shows the relay to paste on the site's box")
J._set_channel("bwl", hub_url="")

# the page card
html = J.card("bwl", "csrf", lambda s: str(s), lambda t: "x ago", PIN, True, ["PC1:9182", "PC2:9182"])
check("PC2" in html and "revoked" in html and "-EncodedCommand" in html, "Customer > Agents shows the job channel card")
check(J.action({"c": "bwl", "op": "forget", "agent": aid}, "tester").endswith("removed from the list."), "a revoked agent can be removed")

print()
if FAILS:
    print(f"{len(FAILS)} job channel check(s) failed")
    sys.exit(1)
print("All job channel checks passed.")
