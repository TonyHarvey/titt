"""After a fix succeeds, its alert says "fixed, waiting for the next report" instead of offering the fix again (hub 2.78.4).

python3 step3/tests/test_fixed_wait.py
"""
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
TMP = tempfile.mkdtemp(prefix="fixed-wait-test-")
os.environ.update(STATE_DIR=os.path.join(TMP, "state"), CONFIG_DIR=os.path.join(TMP, "state"))
os.makedirs(os.environ["STATE_DIR"])
sys.path.insert(0, os.path.join(HERE, "..", "app"))

import actions as A  # noqa: E402
import fixes  # noqa: E402
import web_overview  # noqa: E402

fails = []


def check(ok, what):
    print(("ok   " if ok else "FAIL ") + what)
    if not ok:
        fails.append(what)


fw = {"alertname": "FirewallProfileOff", "customer": "home", "instance": "SQL-APP", "profile": "Domain"}
other = dict(fw, profile="Public")
check(fixes.recently_fixed(fw) is None, "no fix yet: nothing to wait for")
check("Fix: Turn on the Domain" in web_overview.alert_links(fw), "the alert offers its fix")
A.audit({"customer": "home", "machine": "SQL-APP", "action": "fix", "fix": "firewall-on", "stage": "done",
         "params": {"profile": "Domain"}, "result": "Windows Firewall Domain profile switched on"})
check(fixes.recently_fixed(fw) == 0, "right after a good fix the alert counts as fixed")
links = web_overview.alert_links(fw)
check("waiting for the next report" in links and "Fix:" not in links, f"the page says so instead of offering it again: {links}")
check(fixes.recently_fixed(other) is None and "Fix: Turn on the Public" in web_overview.alert_links(other),
      "another profile's alert still offers its own fix")
A.audit({"customer": "home", "machine": "SQL-APP", "action": "fix", "fix": "firewall-on", "stage": "done",
         "params": {"profile": "Public"}, "result": "Still off: a Group Policy is turning this firewall profile off."})
check(fixes.recently_fixed(other) is None, "a fix that reported it didn't take doesn't count")
smb = {"alertname": "SMB1Enabled", "customer": "home", "instance": "PC1"}
A.audit({"customer": "home", "machine": "PC1", "action": "fix", "fix": "disable-smb1", "stage": "done", "params": {},
         "result": "SMBv1 switched off"})
check(fixes.recently_fixed(smb) == 0, "works for every alert with a fix, not only the firewall")

print()
if fails:
    print(f"{len(fails)} FAILED")
    sys.exit(1)
print("all passed")
