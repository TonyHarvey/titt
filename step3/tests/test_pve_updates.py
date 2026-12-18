"""Proxmox updates.
Queueing (hub 2.60.2): while one container installs, the others can be queued and start on their own when it finishes.
The host itself (hub 2.61.0): check + apt full-upgrade, restart warning, never a restart, queued behind containers.
A made-up Proxmox host stands in for SSH, and the real host script runs against stand-in pct/apt-get/systemctl.

python3 step3/tests/test_pve_updates.py
"""
import os
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.join(HERE, "..", "app")
TMP = tempfile.mkdtemp(prefix="pve-queue-test-")
os.environ.update(STATE_DIR=os.path.join(TMP, "state"), CONFIG_DIR=os.path.join(TMP, "state"))
os.makedirs(os.environ["STATE_DIR"])
sys.path.insert(0, APP)

import pve_updates as PU  # noqa: E402
# the pages start a background poll (poll_async) when a job is running; this test calls poll() itself, in order,
# so a second poll in another thread would race it (it made checks fail now and then in CI)
PU.poll_async = lambda *a, **k: None
import api_page  # noqa: E402

fails = []


def check(ok, what):
    print(("ok   " if ok else "FAIL ") + what)
    if not ok:
        fails.append(what)


class FakeHost:
    """The host script's verbs: upgrade (BUSY while a job runs), status."""
    def __init__(self):
        self.running = None      # ids of the job on the host
        self.done = set()
        self.jobs = []

    def ssh(self, c, cmd, timeout):
        verb, _, arg = cmd.partition(" ")
        if verb == "upgrade":
            if self.running:
                return "BUSY\n"
            self.running = arg.split(",")
            self.jobs.append(list(self.running))
            return "STARTED\n"
        if verb == "host-check":
            return HOST_CHECK
        if verb == "host-upgrade":
            if self.running:
                return "BUSY\n"
            self.running = ["host"]
            self.jobs.append(["host"])
            return "STARTED\n"
        if verb == "host-status":
            if self.running != ["host"]:
                return "JOB inactive\n== host done 0 1700000000 -\n| Setting up libssl3\nEND\n"
            if "host" in self.done:
                self.running = None
                return "JOB inactive\n== host done 0 1700000000 -\n| Setting up libssl3\nKERNEL 6.8.12-4-pve 6.8.12-5-pve 0\nEND\n"
            return "JOB active\n== host running 1700000000\nEND\n"
        if verb == "status":
            if not self.running:
                return "JOB inactive\n"
            lines = [f"JOB {'inactive' if set(self.running) <= self.done else 'active'}"]
            for i in self.running:
                lines.append(f"== {i} done 0 1700000000 -" if i in self.done else f"== {i} running 1700000000")
            if set(self.running) <= self.done:
                self.running = None
            return "\n".join(lines) + "\n"
        raise AssertionError("unexpected " + cmd)


HOST_CHECK = """TITT 5 pve
PVE pve-manager/8.3.1/fb48e850ef9dde27 (running kernel: 6.8.12-4-pve)
KERNEL 6.8.12-4-pve 6.8.12-4-pve 0
GUESTS 3 1
| Inst libssl3 [3.0.11-1~deb12u2] (3.0.15-1~deb12u1 Debian-Security:12/stable-security [amd64])
| Inst proxmox-kernel-6.8.12-5-pve-signed (6.8.12-5 Proxmox:12/bookworm [amd64])
| Inst pve-manager [8.3.1] (8.3.2 Proxmox:12/bookworm [amd64])
END
"""
host = FakeHost()
PU._ssh = host.ssh
CUST, HOST = "home", "pve-192.168.60.20"


def fake_check(cust, h, ids=None):
    def upd(r):
        for i in (ids or "").split(","):
            if i in host.done:
                r["cts"][i]["pkgs"] = []
    return PU._edit_results(PU.hkey(cust, h), upd)


PU.check = fake_check
PU._save(PU.CONF, {PU.hkey(CUST, HOST): {"addr": "192.168.60.20", "port": "22", "script": PU.SCRIPT_VER}})
pk = [{"name": "openssl", "from": "1", "to": "2", "security": True}, {"name": "libssl3", "from": "1", "to": "2", "security": True}]
PU._edit_results(PU.hkey(CUST, HOST), lambda r: r.update(
    cts={"100": {"pkgs": list(pk)}, "101": {"pkgs": list(pk)}, "102": {"pkgs": list(pk)}}, at=1e12, script=PU.SCRIPT_VER))

# 1. install CT 102: it starts
msg = PU.install(CUST, HOST, "102", "admin")
check(host.jobs == [["102"]], "CT 102 starts on the host")
check(msg.startswith("Installing"), "the first install says it is installing")

# 2. while it runs, the other two still have a button, and it says Queue
cell100 = PU.cell(CUST, HOST, "100", True, False, "tok")
check("Queue</button>" in cell100, "CT 100 keeps a Queue button while CT 102 installs")
check("waiting its turn" in PU.cell(CUST, HOST, "102", True, False, "tok"), "CT 102 shows its own job")
foot = PU.footer(CUST, HOST, "", "tok")
check("Queue the rest (2 containers)" in foot, "footer offers to queue the rest")

# the phone app gets the same buttons (it draws the web page's own forms)
_, blocks = api_page.to_blocks("<main>" + cell100 + "</main>")
labels = [b["label"] for blk in blocks if blk.get("t") == "form" for b in blk["buttons"]]
check("Queue" in labels, "the app shows the Queue button too")

# 3. queue CT 100 and 101 (one by one, like the screenshot)
msg = PU.install(CUST, HOST, "100", "admin")
check(msg.startswith("Queued CT 100"), "CT 100 is queued, not refused: " + msg)
PU.install(CUST, HOST, "101", "admin")
check([q["id"] for q in PU.results(CUST, HOST)["queue"]] == ["100", "101"], "queue holds 100, 101")
check(PU.install(CUST, HOST, "101", "admin").startswith("That container is already"), "queueing twice is harmless")
c100 = PU.cell(CUST, HOST, "100", True, False, "tok")
check("queued" in c100 and "Take out of queue" in c100, "queued container shows queued + take out")
foot = PU.footer(CUST, HOST, "", "tok")
check("Queued next:</b> CT 100, 101" in foot and "Queue the rest" not in foot, "footer lists the queue")

# 4. CT 102 finishes: the queue starts on its own as one job
host.done.add("102")
PU.poll(CUST, HOST)
r = PU.results(CUST, HOST)
check(host.jobs == [["102"], ["100", "101"]], "queued containers start when 102 finishes")
check(r.get("job", {}).get("ids") == ["100", "101"] and not r.get("queue"), "queue emptied into the new job")
check(r.get("last_job", {}).get("ids") == ["102"], "102's result is kept")

# 5. take one out while it is queued (new run)
PU._edit_results(PU.hkey(CUST, HOST), lambda x: x.update(queue=[{"id": "999", "user": "x"}]))
PU.unqueue(CUST, HOST, "999", "admin")
check(not PU.results(CUST, HOST).get("queue"), "take out of queue works")

# 6. the second job finishes: Last install lists all three
host.done |= {"100", "101"}
PU.poll(CUST, HOST)
r = PU.results(CUST, HOST)
check(not r.get("job"), "job over")
check(sorted(r["last_job"]["ids"]) == ["100", "101", "102"], "Last install lists all three: " + str(r["last_job"]["ids"]))
check(all(not x.get("pkgs") for x in r["cts"].values()), "all up to date after")

# 7. host already busy with a job the hub didn't start: install queues instead of erroring
host.running, host.done = ["555"], set()
PU._edit_results(PU.hkey(CUST, HOST), lambda x: x["cts"].update({"100": {"pkgs": list(pk)}}))
msg = PU.install(CUST, HOST, "100", "admin")
check(msg.startswith("Queued CT 100"), "busy host: queued, not an error")
host.running = None
PU.due()
check(PU.results(CUST, HOST).get("job", {}).get("ids") == ["100"], "watchers start the queue once the host is free")

# ---------------------------------------------------------------- the Proxmox host itself (hub 2.61.0)
h = PU.parse_host_check(HOST_CHECK)
check(len(h["pkgs"]) == 3 and h["pkgs"][0]["security"] and h["pkgs"][1]["new"], "host check parsed (security, new package)")
check(h["new_kernel"] and not h["reboot"], "new kernel spotted, no restart needed yet")
h2 = PU.parse_host_check(HOST_CHECK.replace("KERNEL 6.8.12-4-pve 6.8.12-4-pve 0", "KERNEL 6.8.12-4-pve 6.8.12-5-pve 0"))
check(h2["reboot"], "restart needed when a newer kernel is installed than the one running")
h3 = PU.parse_host_check("TITT 5 x\n!! apt-get update failed: E: Failed to fetch https://enterprise.proxmox.com/x 401  Unauthorized\nEND\n")
check("No-Subscription" in h3.get("error", ""), "enterprise repo 401 explained")

PU._edit_results(PU.hkey(CUST, HOST), lambda x: (x.update(script=5), x.pop("job", None), x.pop("queue", None)))
host.running, host.done, host.jobs = None, set(), []
PU.host_check(CUST, HOST)
foot = PU.footer(CUST, HOST, "", "tok")
check("Install host updates" in foot and "new kernel" in foot, "footer offers Install host updates, flags the new kernel")
check("NOT restarted" in foot, "confirm says the host is not restarted")
check("containers and the host itself" in foot, "footer says the host is checked too")

# containers queue behind the host job, and the host job queues behind containers
PU._edit_results(PU.hkey(CUST, HOST), lambda x: x["cts"].update({"101": {"pkgs": list(pk)}}))
msg = PU.host_install(CUST, HOST, "admin")
check(host.jobs == [["host"]] and msg.startswith("Installing"), "host install starts")
check("Queue</button>" in PU.cell(CUST, HOST, "101", True, False, "tok"), "containers offer Queue while the host installs")
check(PU.install(CUST, HOST, "101", "admin").startswith("Queued"), "container queued behind the host job")
check("installing..." in PU.footer(CUST, HOST, "", "tok") or "starting..." in PU.footer(CUST, HOST, "", "tok"), "footer shows host installing")
host.done.add("host")
PU.poll(CUST, HOST)
r = PU.results(CUST, HOST)
check(r.get("last_host_job", {}).get("rc") == 0 and not r.get("host_job"), "host job recorded as done")
check(host.jobs[-1] == ["101"], "queued container starts after the host job")
check(PU.host_install(CUST, HOST, "admin").startswith("Queued the updates"), "host install queues behind a container job")
check("Take out of queue" in PU.footer(CUST, HOST, "", "tok"), "queued host install can be taken out")
host.done.add("101")
PU.poll(CUST, HOST)
check(host.jobs[-1] == ["host"], "queued host install starts after the containers")
host.done.add("host"); PU.poll(CUST, HOST)

# restart warning, never a restart; removal of Proxmox packages refused
# the page above may have started a background poll (poll_async); let it finish so its re-check can't overwrite
# the host result set below
for _ in range(100):
    if not PU.checking(CUST, HOST):
        break
    time.sleep(0.05)
PU._edit_results(PU.hkey(CUST, HOST), lambda x: x.update(host=dict(h2, at=1)))
foot = PU.footer(CUST, HOST, "", "tok")
check("restart needed" in foot and "never restarts" in foot, "restart needed shown, and that the hub never restarts")
PU._edit_results(PU.hkey(CUST, HOST), lambda x: x["host"].update(remove=["proxmox-ve"]))
foot = PU.footer(CUST, HOST, "", "tok")
check("Install host updates" not in foot and "remove" in foot, "an upgrade that removes proxmox-ve gets no button")
try:
    PU.host_install(CUST, HOST, "admin"); check(False, "host_install refuses removal of proxmox-ve")
except PU.PveError:
    check(True, "host_install refuses removal of proxmox-ve")
_, blocks = api_page.to_blocks("<main>" + PU.footer(CUST, HOST, "", "tok") + "</main>")
check(blocks, "the app can draw the host part")

# ---------------------------------------------------------------- the real host script, with stand-in commands
SB = tempfile.mkdtemp(prefix="pve-host-sh-")
BIN, LOG = os.path.join(SB, "bin"), os.path.join(SB, "log")
os.makedirs(BIN); os.makedirs(LOG)
script = PU.HOST_SCRIPT.replace("export LC_ALL=C PATH=", f"export LC_ALL=C PATH={BIN}:").replace(
    "DIR=/var/log/titt-ct-updates", f"DIR={LOG}")
stubs = {
    "pct": 'case "$1" in list) printf "VMID Status Lock Name\\n100 running  a\\n";; esac',
    "qm": 'case "$1" in list) printf " VMID NAME STATUS\\n 200 w running\\n";; esac',
    "pveversion": 'echo "pve-manager/8.3.1/x (running kernel: 6.8.12-4-pve)"',
    "uname": 'echo 6.8.12-4-pve',
    "systemctl": f'u="${{@: -1}}"; [ -f {SB}/active-$u ] && {{ [ "$2" = --quiet ] || echo active; exit 0; }}; [ "$2" = --quiet ] || echo inactive; exit 3',
    "systemd-run": 'shift 3; "$@"',
    "proxmox-boot-tool": 'exit 1',
    "apt-get": f'echo "$*" >> {SB}/apt; case " $* " in *" -s "*) echo "Inst libssl3 [1] (2 Debian-Security:12/stable-security [amd64])"; '
               f'[ -f {SB}/remove ] && echo "Remv proxmox-ve [8.3.0]";; *) echo ok;; esac',
}
for n, body in stubs.items():
    with open(os.path.join(BIN, n), "w") as f:
        f.write("#!/bin/bash\n" + body + "\n")
    os.chmod(os.path.join(BIN, n), 0o755)
sh = os.path.join(SB, "titt.sh")
with open(sh, "w") as f:
    f.write(script)
os.chmod(sh, 0o755)


def run(*a):
    return subprocess.run([sh, *a], capture_output=True, text=True).stdout


out = run("host-check")
hc = PU.parse_host_check(out)
check(hc.get("pve", "").startswith("pve-manager") and len(hc["pkgs"]) == 1 and hc["pkgs"][0]["security"], "script host-check parses")
check(hc.get("guests") == [1, 1] and hc["kernel"]["running"] == "6.8.12-4-pve", "script reports guests and kernel")
check(run("host-upgrade").startswith("STARTED"), "script host-upgrade starts")
with open(os.path.join(SB, "apt")) as f:
    calls = f.read()
check("full-upgrade" in calls and "--force-confold" in calls, "it runs apt full-upgrade keeping changed config files")
st, sts = PU.parse_status(run("host-status"))
check(sts.get("host", {}).get("state") == "done" and sts["host"].get("rc") == 0, "script host-status reports done")
check("host" not in PU.parse_status(run("status"))[1], "container status leaves the host out")
open(os.path.join(SB, "remove"), "w").close()
check(run("host-upgrade").startswith("ERR") and "proxmox-ve" in run("host-upgrade"), "script refuses when proxmox-ve would be removed")
os.remove(os.path.join(SB, "remove"))
open(os.path.join(SB, "active-titt-ct-upgrade"), "w").close()
check(run("host-upgrade").startswith("BUSY"), "host upgrade waits while containers install")
os.rename(os.path.join(SB, "active-titt-ct-upgrade"), os.path.join(SB, "active-titt-host-upgrade"))
check(run("upgrade", "100").startswith("BUSY"), "container upgrade waits while the host installs")
check("reboot" not in script.replace("reboot-required", "").lower(), "the script never reboots")

print("\n" + (f"{len(fails)} FAILED" if fails else "all passed"))
sys.exit(1 if fails else 0)
