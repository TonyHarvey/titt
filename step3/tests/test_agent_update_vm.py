"""Agent updates on machines with WinRM off (hub 2.71.0).
Windows VMs on a Proxmox host go through the host's guest agent ("vm-agent"); other machines with port 5985 closed get a
plain message instead of urllib3's "Max retries exceeded". A made-up host stands in for SSH; WinRM is a closed local port.

python3 step3/tests/test_agent_update_vm.py
"""
import os
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.join(HERE, "..", "app")
TMP = tempfile.mkdtemp(prefix="agent-update-vm-test-")
os.environ.update(STATE_DIR=os.path.join(TMP, "state"), CONFIG_DIR=os.path.join(TMP, "state"),
                  REMOTE_CONF=os.path.join(TMP, "state", "remote.json"))  # not /etc/alert-assistant: CI isn't root
os.makedirs(os.environ["STATE_DIR"])
sys.path.insert(0, APP)

import actions as A  # noqa: E402
import agent_jobs  # noqa: E402
import agent_update  # noqa: E402
import fixes  # noqa: E402
import pve_updates as PU  # noqa: E402
import pve_vm_agent as V  # noqa: E402
import store  # noqa: E402
from version import AGENT_VERSION  # noqa: E402

fails = []


def check(ok, what):
    print(("ok   " if ok else "FAIL ") + what)
    if not ok:
        fails.append(what)


CUST = "home"
IPS = {"APP-VM01": "10.0.80.72", "OFFICE-PC1": "10.0.80.12", "SQL-APP": "10.0.80.80"}
OPEN = {"10.0.80.80"}                 # only SQL-APP has WinRM on
ran_ps, ssh_calls, audits = [], [], []

store.save(A.CONF_FILE, {CUST: {"username": "admin", "password_file": "/dev/null"}})
REAL_PORT_OPEN = A.port_open
A.machine_ip = lambda c, m: IPS[m]
A.port_open = lambda ip, port, timeout=3.0: ip in OPEN
A.audit = lambda e: audits.append(e)
A.notify = lambda *a, **k: None
A._ps_winrm_real = A._ps_winrm
agent_jobs.online = lambda c, m: False
agent_update.outdated = lambda c: sorted(IPS)
agent_update._direct = lambda: ("https://objects.githubusercontent.com/x/agent.zip", "A" * 64, AGENT_VERSION)
V.monitored_names = lambda c: set(IPS)


def fake_ps(c, m, s):
    ran_ps.append(m)
    return A._ps_winrm_real(c, m, s) if m != "SQL-APP" else "started"


A._ps_real = A._ps
A._ps = fake_ps


def fake_ssh(conf, cmd, timeout, data=None):
    ssh_calls.append(cmd)
    vmid = cmd.split()[1]
    return ("TITT 6 pvehome\nEXEC {\"exited\":1,\"exitcode\":0,\"out-data\":\"TITT-RESULT 0 APP-VM01\"}\n"
            "NAME {\"return\":{\"host-name\":\"APP-VM01\"}}\nNET []\nOS {\"return\":{\"name\":\"Windows\"}}\nEND\n"
            if vmid == "105" else "ERR no\n")


PU._ssh = fake_ssh
store.save(PU.CONF, {PU.hkey(CUST, "pvehome"): {"addr": "10.0.80.20", "script": 6}})
PU._edit_results(PU.hkey(CUST, "pvehome"), lambda r: r.update(script=6, vms={
    "105": {"os": "win11", "status": "running", "host": "APP-VM01", "ips": ["10.0.80.72"]},
    "106": {"os": "l26", "status": "running", "host": "OFFICE-PC1", "ips": []}}))
import discovery  # noqa: E402
discovery._upd(CUST, lambda s: s.__setitem__("prom_ip", "10.0.80.21"))

# ---- finding the VM
check(V.find_vm(CUST, "APP-VM01") == ("pvehome", "105"), "a Windows VM is found by its computer name")
check(V.find_vm(CUST, "OTHER", "10.0.80.72") == ("pvehome", "105"), "...or by its address")
check(V.find_vm(CUST, "OFFICE-PC1", "10.0.80.12") is None, "a Linux VM / physical PC is not a Windows VM")
check(agent_update._vm_route(CUST, "SQL-APP") is None, "a machine with WinRM on keeps using WinRM")

# ---- Update all agents
res = agent_update.update_all("tony", CUST)
print("   ", res)
line = {r.split(":")[0]: r for r in res}
check("started through Proxmox pvehome" in line["APP-VM01"], "the VM goes through its Proxmox host")
check("APP-VM01" not in ran_ps, "...and WinRM isn't tried on it")
check(line["SQL-APP"] == "SQL-APP: started", "a machine with WinRM on still updates over WinRM")
check(line["OFFICE-PC1"].startswith("OFFICE-PC1: not reachable (WinRM is off there") and "OS type as 'l26'" in line["OFFICE-PC1"],
      "a PC with WinRM off gets a plain reason, not the urllib3 error")
for _ in range(50):
    if not V.running(CUST, "pvehome"):
        break
    time.sleep(0.1)
st = V.status(CUST, "pvehome").get("105", {})
check(st.get("state") == "done" and "updated to" in st.get("msg", ""), f"the host install finished: {st}")
check(any(c.startswith("vm-agent 105 10.0.80.21 ") for c in ssh_calls), "the host was asked to run vm-agent with the site Prometheus")
check(any(a.get("fix") == "update-agent" and a.get("machine") == "APP-VM01" and a.get("stage") == "done" for a in audits),
      "the update is in the audit log as update-agent")

# ---- a real closed port
check(not REAL_PORT_OPEN("127.0.0.1", 1, 1), "port_open says no for a closed port")
try:
    A._ps_winrm_real(CUST, "OFFICE-PC1", "'x'")
    check(False, "WinRM to a closed port raises")
except A.WinRMClosed as e:
    check("WinRM is off at 10.0.80.12" in str(e), f"WinRM closed message: {e}")

# ---- the per-machine fix
ssh_calls.clear()
msg = fixes.run(CUST, "APP-VM01", "update-agent", {}, "tony")
print("   ", msg)
check("through Proxmox pvehome" in msg and "badge clears" in msg, "Update the monitoring agent now on the VM uses the host too")
for _ in range(50):
    if not V.running(CUST, "pvehome"):
        break
    time.sleep(0.1)
check(any(c.startswith("vm-agent 105 ") for c in ssh_calls), "...and it ran there")

# ---- host script 7: vm-agent with the job-channel values (the real script, stand-in qm/pct)
import base64  # noqa: E402
import subprocess  # noqa: E402
BIN = os.path.join(TMP, "bin")
os.makedirs(BIN)
for n, body in {"pct": "exit 0",
                "qm": 'case "$1 $2" in "config 105") echo "ostype: win11";; "guest cmd") exit 0;; '
                      '"guest exec") shift 2; echo "$@" > "$(dirname "$0")/exec.txt"; echo \'{"exited":1,"exitcode":0}\';; esac',
                "hostname": "echo pvehome"}.items():
    with open(os.path.join(BIN, n), "w") as f:
        f.write("#!/bin/bash\n" + body + "\n")
    os.chmod(os.path.join(BIN, n), 0o755)
hs = os.path.join(TMP, "titt.sh")
with open(hs, "w") as f:
    f.write(PU.HOST_SCRIPT.replace("export LC_ALL=C PATH=", f"export LC_ALL=C PATH={BIN}:").replace(
        "DIR=/var/log/titt-ct-updates", f"DIR={TMP}/log"))
check(PU.SCRIPT_VER == 7 and "VER=7" in open(hs).read(), "host script is version 7")
URL = "https://objects.githubusercontent.com/x/agent.zip?sig=1"
PIN = "AB:" * 31 + "CD"
TOK = "abcdefghij_KLMNOPQRST-123"


def vm_agent(*extra):
    return subprocess.run(["bash", hs, "vm-agent", "105", "10.0.80.21", "A" * 64, "1.9.1", URL, *extra],
                          capture_output=True, text=True).stdout


def sent_ps():
    words = open(os.path.join(BIN, "exec.txt")).read().split()
    return base64.b64decode(words[words.index("-EncodedCommand") + 1]).decode("utf-16-le")


out = vm_agent("https://10.0.80.115:8443", PIN, "home", TOK)
ps = sent_ps()
check("END" in out and "EnrollToken='" + TOK + "'" in ps and "HubUrl='https://10.0.80.115:8443'" in ps
      and "Customer='home'" in ps and "@ja" in ps, "vm-agent with job-channel values passes them to Install-Monitoring")
vm_agent()
check("$j=@{}" in sent_ps() and "EnrollToken" not in sent_ps().split("$ja")[0].split("\n", 1)[0], "vm-agent without them installs as before")
check(vm_agent("https://10.0.80.115:8443", PIN, "home", "bad'token;rm").startswith("ERR bad enrolment token"),
      "a token with odd characters is refused by the host")
check(vm_agent("http://x", PIN, "home", TOK).startswith("ERR bad hub address"), "a non-https hub address is refused")

# ---- Customer > Agents > Set it up on the online ones: VMs go through the host and join the channel
ssh_calls.clear()
PU._edit_results(PU.hkey(CUST, "pvehome"), lambda r: r.update(script=7))
notes = {}
agent_jobs.install_script = lambda c, pin: "'x'"
agent_jobs.hub_url = lambda c: "https://10.0.80.115:8443"
msg = agent_jobs.connect_all(CUST, "tony", ["APP-VM01", "OFFICE-PC1"], PIN)
print("   ", msg)
for _ in range(50):
    if not V.running(CUST, "pvehome"):
        break
    time.sleep(0.1)
time.sleep(0.5)
setup = agent_jobs.channel(CUST).get("setup", {})
print("   ", setup)
check(any(c.startswith("vm-agent 105 ") and c.endswith(" https://10.0.80.115:8443 " + PIN + " home " + agent_jobs.enroll_token(CUST))
          for c in ssh_calls), "the VM is joined through its Proxmox host with the hub address, pin, customer and token")
check(setup.get("APP-VM01", {}).get("ok") is True, "the card shows the VM's join went well")
check("WinRM is off" in setup.get("OFFICE-PC1", {}).get("msg", ""), "a non-VM with WinRM off still says why")

# ---- why a VM wasn't matched: a running Windows VM that doesn't report its name
PU._edit_results(PU.hkey(CUST, "pvehome"), lambda r: r["vms"].__setitem__("107", {"os": "win11", "status": "running", "host": "", "ips": []}))
w = V.why_not(CUST, "SPARE-PC")
check("pvehome VM 107" in w and "QEMU Guest Agent" in w, f"the result says which VM can't be identified: {w}")

# ---- hub 2.78.2: a VM listed as stopped at the last check is still matched (the list is up to 6 hours old)
PU._edit_results(PU.hkey(CUST, "pvehome"), lambda r: r["vms"]["105"].__setitem__("status", "stopped"))
check(V.find_vm(CUST, "APP-VM01") == ("pvehome", "105"), "a VM listed as stopped at the last check is still found")
PU._edit_results(PU.hkey(CUST, "pvehome"), lambda r: r["vms"].__setitem__("108", {"os": "other", "status": "running", "host": "SPARE2", "ips": []}))
w = V.why_not(CUST, "SPARE2")
check("OS type as 'other'" in w, f"a matching VM not set up as Windows is named: {w}")

# ---- hub 2.78.5: a fix on a Proxmox VM with WinRM off and no job-channel agent puts it on the job channel via the host
A._ps_winrm = A._ps_winrm_real
PU._edit_results(PU.hkey(CUST, "pvehome"), lambda r: r.get("vm_agent", {}).clear())
ssh_calls.clear()
try:
    A._ps_real(CUST, "APP-VM01", "Set-NetFirewallProfile -Profile Private -Enabled True")
    check(False, "a fix with WinRM off and no job channel raises")
except A.WinRMClosed as e:
    msg = str(e)
    check("putting it on the job channel now through Proxmox pvehome" in msg and "nothing was changed" in msg,
          f"the fix says the VM is being put on the job channel: {msg}")
for _ in range(50):
    if any(c.startswith("vm-agent 105 ") for c in ssh_calls):
        break
    time.sleep(0.1)
check(any(c.startswith("vm-agent 105 ") and agent_jobs.enroll_token(CUST) in c for c in ssh_calls),
      "...and the host was asked to join it to the job channel")
time.sleep(0.5)
try:
    A._ps_real(CUST, "APP-VM01", "x")
except A.WinRMClosed as e:
    check("already putting it on the job channel" in str(e), f"a second try soon after doesn't start it again: {e}")
store.update(agent_jobs.AGENTS, lambda d: d.update({"a1": {"customer": CUST, "machine": "APP-VM01", "state": "pending"}}), {})
try:
    A._ps_real(CUST, "APP-VM01", "x")
except A.WinRMClosed as e:
    check("waiting for your approval" in str(e), f"an agent waiting for approval is named: {e}")
try:
    A._ps_real(CUST, "OFFICE-PC1", "x")
except A.WinRMClosed as e:
    check("WinRM is off at 10.0.80.12" in str(e), f"a machine that isn't a Proxmox VM keeps the plain message: {e}")

print()
if fails:
    print(f"{len(fails)} FAILED")
    sys.exit(1)
print("all passed")
