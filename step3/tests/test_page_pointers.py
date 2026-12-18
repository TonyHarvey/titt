"""Page pointers and copy boxes (hub 2.76.0).

1. Every "Settings > X", "Customer > X" and "Machine > X" the hub's pages and guides tell people to open names a tab
   that exists (SET_TABS, CUST_TABS, MACHINE_TABS), so a renamed tab can't leave instructions pointing nowhere.
   Pointers into other products (Windows Settings > Apps, GitHub Developer settings, Zammad...) are listed below.
2. Every line the hub gives to copy and paste runs as it is: no words after the command (the 2.70.3 "(on 10.0.80.75)"
   bug), bash lines pass `bash -n`, PowerShell lines parse.

python3 step3/tests/test_page_pointers.py
"""
import glob
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(ROOT, "..", ".."))
FAILS = []


def check(cond, what):
    print(("ok   " if cond else "FAIL ") + what)
    if not cond:
        FAILS.append(what)


T = tempfile.mkdtemp(prefix="pointers-")
os.environ.update(STATE_DIR=T, REMOTE_CONF=os.path.join(T, "remote.json"), PROM_URL="http://127.0.0.1:9",
                  HUB_URL="http://10.0.80.115:8080", WEB_PASS="x")
open(os.path.join(T, "remote.json"), "w").write('{"acme": {"agent_args": "-PrometheusIP 192.168.50.23"}}')
sys.path.insert(0, os.path.join(ROOT, "..", "app"))
import web_core as W  # noqa: E402

TABS = {"Settings": [l for _, l in W.SET_TABS], "Customer": [l for _, l in W.CUST_TABS], "Machine": [l for _, l in W.MACHINE_TABS]}
# Settings pages of other products the hub's text sends people to (Windows, GitHub, Zammad, routers)
OUTSIDE = ("Apps", "Privacy", "System", "Network", "Security Settings", "Developer settings", "API Credentials", "Accounts",
           "Windows Update", "Update", "Time", "Personali", "Bluetooth", "Power", "Storage", "Display", "Automatic Stop",
           "Services", "Security", "Scheduled Tasks", "Windows Defender Firewall")
PTR = re.compile(r"\b(Settings|Customer|Machine) (?:&gt;|>) ([A-Za-z][A-Za-z &'-]{1,40})")

files = sorted(glob.glob(os.path.join(REPO, "step3", "app", "*.py")) + [os.path.join(REPO, "INSTALL-GUIDE.md")] +
               glob.glob(os.path.join(REPO, "docs", "guides", "*.md")))
bad, seen = [], 0
for f in files:
    text = open(f, encoding="utf-8").read()
    for m in PTR.finditer(text):
        where, rest = m.group(1), m.group(2).replace("&amp;", "&")
        seen += 1
        if any(rest.startswith(lbl) for lbl in TABS[where]):
            continue
        if where == "Settings" and rest.startswith(OUTSIDE):
            continue
        if where == "Customer" and rest.startswith(("Agents", "NAME")):
            continue
        line = text[:m.start()].count("\n") + 1
        bad.append(f"{os.path.relpath(f, REPO)}:{line} '{where} > {rest.strip()[:30]}'")
check(seen > 50, f"found the pages' pointers ({seen})")
check(not bad, "every pointer names a real tab" + ("" if not bad else ": " + "; ".join(bad[:12])))

# ---- 2. copy boxes
import site_setup  # noqa: E402
import discovery  # noqa: E402

lines = {}
try:
    lines["site helper install line"] = site_setup.install_line("acme")
except Exception as e:
    check(False, f"site helper install line: {e}")
try:
    lines["discovery install line"] = discovery.install_line("acme")
except Exception as e:
    print(f"skip discovery install line ({e})")
for what, line in lines.items():
    check("\n" not in line.strip() and not re.search(r"\)\s*$", line.strip()) and "(on " not in line,
          f"{what}: one line, nothing after the command")
    if line.lstrip().startswith(("curl", "sh ", "bash", "f=$(", "wget")):
        r = subprocess.run(["bash", "-n", "-c", line], capture_output=True, text=True)
        check(r.returncode == 0, f"{what}: bash -n " + r.stderr.strip()[:200])
PWSH = shutil.which("pwsh") or ("/opt/pwsh/pwsh" if os.path.exists("/opt/pwsh/pwsh") else "")
if PWSH:
    import agent_jobs  # noqa: E402
    pl = agent_jobs.install_line("acme", "AB:CD")
    pf = os.path.join(T, "p.ps1")
    open(pf, "w").write("$t=$null;$e=$null\n[void][System.Management.Automation.Language.Parser]::ParseInput($args[0],[ref]$t,[ref]$e)\n"
                        "if ($e.Count) { $e | % { $_.Message } } else { 'PARSED' }\n")
    r = subprocess.run([PWSH, "-NoProfile", "-File", pf, pl], capture_output=True, text=True, timeout=120)
    check("PARSED" in r.stdout, "job channel install line parses in PowerShell " + r.stdout.strip()[:200])

shutil.rmtree(T, ignore_errors=True)
print(f"{len(FAILS)} problems")
sys.exit(1 if FAILS else 0)
