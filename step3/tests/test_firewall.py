"""Firewall exceptions from the hub (hub 2.70.0): checks on the form, the pages, and (on Windows) the real rules.

python3 step3/tests/test_firewall.py
On Linux: what the hub accepts and refuses, the scripts it would run, the Fix it tab and the customer card.
On Windows as an administrator, only on a throw-away machine (GitHub's windows-latest runner): it also adds, lists and
removes real Windows Firewall rules, including a Block rule like the one the "allow access" prompt leaves.
"""
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
TMP = tempfile.mkdtemp(prefix="firewall-test-")
os.environ.update(STATE_DIR=os.path.join(TMP, "state"), CONFIG_DIR=os.path.join(TMP, "state"))
os.makedirs(os.environ["STATE_DIR"])
sys.path.insert(0, os.path.join(HERE, "..", "app"))
REAL = os.name == "nt" and os.environ.get("GITHUB_ACTIONS") == "true"
fails = []


def check(ok, what):
    print(("ok   " if ok else "FAIL ") + what)
    if not ok:
        fails.append(what)


def refused(p, word):
    import firewall
    try:
        firewall.check(p)
    except ValueError as e:
        return word.lower() in str(e).lower()
    return False


def run_local(script):
    f = os.path.join(TMP, "job.ps1")
    with open(f, "w", encoding="utf-8-sig") as fh:
        fh.write(script)
    r = subprocess.run(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", f],
                       capture_output=True, text=True, timeout=300)
    if r.returncode:
        import actions as A
        raise A.ActionError((r.stderr or r.stdout).strip()[:1500])
    return r.stdout.strip()


def main():
    import actions as A
    import firewall as F
    import fixes

    # ---- what the hub accepts -----------------------------------------------------------------------------------
    s = F.check({"rule": "Sage accounts", "exe": r"C:\Program Files\Sage\Sage.exe"})
    check(s["kind"] == "program" and s["direction"] == "Inbound" and s["remote"] == "local" and s["profiles"] == "dp",
          "a program alone: inbound, own network, office and home networks by default")
    check(F.check({"rule": "x", "exe": r"%ProgramFiles%\App\app.exe"})["exe"].startswith("%ProgramFiles%"), "a path with %ProgramFiles% is fine")
    s = F.check({"rule": "Web", "kind": "port", "ports": "80, 443;8000 - 8010", "protocol": "both",
                 "remote": "list", "addresses": "192.168.70.20 192.168.70.0/24,10.0.0.5-10.0.0.9"})
    check(s["ports"] == ["80", "443", "8000-8010"] and s["addresses"] == ["192.168.70.20", "192.168.70.0/24", "10.0.0.5-10.0.0.9"],
          "ports, ranges, addresses, networks and address ranges are read")
    check(refused({"rule": "x", "kind": "port", "ports": "3389", "remote": "any"}, "Remote Desktop"), "RDP to anywhere is refused")
    check(refused({"rule": "x", "kind": "port", "ports": "400-500", "remote": "any"}, "file sharing"), "a range covering 445 to anywhere is refused")
    check(F.check({"rule": "x", "kind": "port", "ports": "3389", "remote": "local"})["ports"] == ["3389"], "RDP from the own network is allowed")
    check(F.check({"rule": "x", "kind": "port", "ports": "445", "remote": "any", "direction": "out"})["direction"] == "Outbound",
          "an outgoing rule to anywhere isn't refused")
    check(refused({"rule": "x';Remove-Item C:\\ -Recurse;'", "kind": "ping"}, "short name"), "quotes in the name are refused")
    check(refused({"rule": "x", "exe": "C:\\a\\b.exe' ; calc ; '"}, "full path"), "quotes in the path are refused")
    check(refused({"rule": "x", "exe": "C:\\a\\$(calc).exe"}, "full path"), "$() in the path is refused")
    check(refused({"rule": "x", "exe": "C:\\a\\..\\..\\b.exe"}, "full path"), ".. in the path is refused")
    check(refused({"rule": "x", "exe": "app.exe"}, "full path"), "a path that isn't full is refused")
    check(refused({"rule": "x", "kind": "port", "ports": "0"}, "outside"), "port 0 is refused")
    check(refused({"rule": "x", "kind": "port", "ports": "80; rm"}, "port number"), "junk in ports is refused")
    check(refused({"rule": "x", "kind": "port", "ports": "80", "remote": "list", "addresses": "0.0.0.0/0"}, "Anywhere"), "0.0.0.0/0 is refused")
    check(refused({"rule": "x", "kind": "port", "ports": "80", "remote": "list", "addresses": "10.0.0.1; calc"}, "IP address"), "junk in addresses is refused")
    check(refused({"rule": "x", "kind": "port", "ports": "80", "why": 'a"b'}, "quotes"), "quotes in the reason are refused")
    try:
        fixes.preview("firewall-add", {"rule": "x", "kind": "port", "ports": "3389", "remote": "any"})
        check(False, "the fix refuses a bad form before anything runs")
    except A.ActionError:
        check(True, "the fix refuses a bad form before anything runs")
    script, _ = F.add_script({"rule": "Sage", "exe": r"C:\Sage\sage.exe", "ports": "9000", "protocol": "both"}, "tony")
    check(script.count("New-NetFirewallRule") == 2 and "-LocalPort @('9000')" in script and "Disable-NetFirewallRule" in script,
          "a program on TCP+UDP makes two rules and switches off the prompt's Block rules")
    check(fixes.title("firewall-add", {"rule": "Sage"}) == "Allow Sage through the firewall", "the fix has a plain title")

    # ---- the hub side, with the machine faked (or real, on Windows) ----------------------------------------------
    ran = []
    fake = {"ours": [], "blocked": [], "others": [], "profiles": [{"name": "Domain", "on": "True", "local": "True"}], "active": ["Domain"]}

    def fake_ps(c, m, script):
        ran.append(script)
        if "ConvertTo-Json" in script:
            import json
            return json.dumps(fake)
        if "Remove-NetFirewallRule" in script and "New-NetFirewallRule" not in script:
            return "Removed 'Test app' (1 rule(s))."
        return "Added 'Test app': app.exe, in, from this PC's own network, office and home networks (1 rule(s))."
    A._ps = (lambda c, m, s: run_local(s)) if REAL else fake_ps
    A.machine_ip = lambda c, m: "10.0.0.5"
    A.notify = lambda *a: None
    exe = os.path.join(TMP, "app", "app.exe") if REAL else r"C:\Program Files\App\app.exe"
    if REAL:
        os.makedirs(os.path.dirname(exe))
        with open(exe, "wb") as f:
            f.write(b"MZ")
        # Windows refuses rules for 8.3 short paths (C:\\Users\\RUNNER~1\\...), which is what TEMP holds here; the hub
        # turns a short path into the long one itself, so the fix gets the short one and the checks expect the long one
        short, exe = exe, run_local(f"(Get-Item -LiteralPath '{exe}').FullName")
    if REAL:
        # what the 'allow access' prompt leaves when someone without admin rights presses Cancel
        run_local(f"New-NetFirewallRule -DisplayName 'app.exe' -Program '{exe}' -Direction Inbound -Action Block -Profile Private,Public -ErrorAction Stop | Out-Null")
    out = fixes.run("acme", "PC1", "firewall-add", {"rule": "Test app", "exe": short if REAL else exe, "why": "test"}, "tester")
    check(out.startswith("Added 'Test app'") or "Added 'Test app'" in out, "adding a program exception: " + out.replace("\n", " | ")[:300])
    if REAL:
        check("Switched off 1 rule" in out, "the prompt's Block rule for that program is switched off")
        st = run_local(f"""$r = @(Get-NetFirewallRule -Group '{F.GROUP}' | Where-Object DisplayName -eq 'TITT: Test app')
"$($r.Count)|$($r.Profile)|$(($r | Get-NetFirewallAddressFilter).RemoteAddress)|$(($r | Get-NetFirewallApplicationFilter).Program)|$($r.Action)"
(Get-NetFirewallRule -DisplayName 'app.exe').Enabled""")
        check(st.splitlines()[0] == f"1|Domain, Private|LocalSubnet|{exe}|Allow", "the rule is right: " + st.splitlines()[0])
        check(st.splitlines()[1].strip() == "False", "the Block rule is switched off, not deleted")
        out = fixes.run("acme", "PC1", "firewall-add", {"rule": "Web", "kind": "port", "ports": "8000-8010,443", "protocol": "both",
                                                         "remote": "list", "addresses": "192.168.70.0/24"}, "tester")
        check("(2 rule(s))" in out, "TCP and UDP ports make two rules: " + out[:200])
        out = fixes.run("acme", "PC1", "firewall-add", {"rule": "Ping", "kind": "ping"}, "tester")
        check("(2 rule(s))" in out, "ping makes an IPv4 and an IPv6 rule: " + out[:200])
        out = fixes.run("acme", "PC1", "firewall-add", {"rule": "Web", "kind": "port", "ports": "8443"}, "tester")
        check(out.startswith("Updated 'Web'") and "(1 rule(s))" in out, "the same name again replaces it: " + out[:200])
        d = F.list_rules("acme", "PC1")
        check(sorted({r["short"] for r in d["ours"]}) == ["Ping", "Test app", "Web"], "the list shows the hub's exceptions")
        check(not any(r["program"] == exe for r in d["blocked"]), "the switched-off Block rule isn't listed as blocking")
        check(len(d["profiles"]) == 3 and all(p["local"] in ("True", "NotConfigured") for p in d["profiles"]),
              "the list reads the profiles and no policy ignores local rules here")
        run_local(f"New-NetFirewallRule -DisplayName 'other.exe' -Program 'C:\\other\\other.exe' -Direction Inbound -Action Block -ErrorAction Stop | Out-Null")
        d = F.list_rules("acme", "PC1")
        check(any(r["program"] == "C:\\other\\other.exe" for r in d["blocked"]), "a program the prompt blocked is listed")
        fake = d
    else:
        fake = {"ours": [{"name": "TITT: Test app", "short": "Test app", "dir": "Inbound", "profile": "Domain, Private", "proto": "Any",
                          "lport": "Any", "rport": "Any", "remote": "LocalSubnet", "program": exe, "desc": "Added from the TITT hub"}],
                "blocked": [{"name": "other.exe", "program": "C:\\other\\other.exe", "profile": "Private, Public"}],
                "others": [], "profiles": [{"name": "Domain", "on": "True", "local": "False"}], "active": ["Domain"]}
    try:
        fixes.run("acme", "PC1", "firewall-add", {"rule": "x", "kind": "port", "ports": "3389", "remote": "any"}, "tester")
        check(False, "RDP to anywhere is refused by the fix too")
    except A.ActionError as e:
        check("Remote Desktop" in str(e), "RDP to anywhere is refused by the fix too")

    import web_machine
    F.list_rules = lambda c, m: fake
    html = web_machine.firewall_rows({"fw": "1"}, "acme|PC1", "acme", "PC1", "<input type=hidden name=csrf value=x>", "PC1")
    check("<b>Test app</b>" in html and "Programs Windows is blocking" in html and "other.exe" in html,
          "the Fix it tab lists the hub's exceptions and the blocked programs")
    check("value=firewall-remove" in html and "value=firewall-add" in html and "id=fwadd" in html, "with Remove, Allow and the add form")
    if not REAL:
        check("Group Policy makes Windows ignore" in html, "it warns when a Group Policy ignores local rules")
    html = web_machine.firewall_rows({}, "acme|PC1", "acme", "PC1", "", "PC1")
    check("fw=1#firewall" in html and not "Test app" in html, "without asking it doesn't read the machine")

    import web_customer
    html = web_customer.firewall_card("acme")
    check("<b>Test app</b>" in html and "PC1" in html and "/actions/firewall-all" in html, "the customer card lists what the hub added, on which PCs")

    # every PC at once, with prom faked
    import common
    common.prom = lambda q, *a: [({"instance": "PC1"}, 1.0), ({"instance": "PC2"}, 0.0), ({"instance": "SRV1"}, 1.0)]
    A.role = lambda c, m: "server" if m.startswith("SRV") else "workstation"
    calls = []
    real_run = fixes.run
    fixes.run = lambda c, m, fx, p, u: calls.append((m, fx)) or "Added 'Web': TCP 443 (1 rule(s))."
    res = F.run_all("acme", {"rule": "Web", "kind": "port", "ports": "443"}, "tester")
    check(calls == [("PC1", "firewall-add")] and any("PC2: off" in r for r in res), "every PC: on ones done, off ones listed, servers left out: " + "; ".join(res))
    calls.clear()
    F.run_all("acme", {"op": "remove", "rule": "Web"}, "tester", servers=True)
    check(calls == [("PC1", "firewall-remove"), ("SRV1", "firewall-remove")], "remove from all, servers too when asked")
    fixes.run = real_run

    out = fixes.run("acme", "PC1", "firewall-remove", {"rule": "Test app"}, "tester")
    check(out.startswith("Removed 'Test app'"), "removing it: " + out[:200])
    check("Test app" not in F.added("acme"), "the hub forgets it was added")
    if REAL:
        out = fixes.run("acme", "PC1", "firewall-remove", {"rule": "Test app"}, "tester")
        check("already removed" in out, "removing again is harmless")
        out = fixes.run("acme", "PC1", "firewall-remove", {"rule": "app.exe"}, "tester")
        check("already removed" in out and run_local("@(Get-NetFirewallRule -DisplayName 'app.exe').Count") == "1",
              "a rule the hub didn't add is never removed")
        for n in ("Web", "Ping"):
            fixes.run("acme", "PC1", "firewall-remove", {"rule": n}, "tester")
        run_local(f"Get-NetFirewallRule -DisplayName 'app.exe','other.exe' -ErrorAction SilentlyContinue | Remove-NetFirewallRule")
        check(run_local(f"@(Get-NetFirewallRule -Group '{F.GROUP}' -ErrorAction SilentlyContinue).Count") == "0", "all test rules are gone")
    elif not any("Remove-NetFirewallRule" in s and "$group" in s for s in ran):
        check(False, "removing runs on the machine")

    print("\n" + ("FAILED: " + "; ".join(fails) if fails else "All firewall checks passed" + (" (with real Windows rules)." if REAL else ".")))
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
