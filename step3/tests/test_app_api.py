"""The app's API for hub 2.79.0 / app 1.6.0: incidents, held-back and waiting alerts, stopped machines, a machine's
network line, and the page converter's new parts (show/hide fields, suggestions, table filter, auto-refresh, downloads).

python3 step3/tests/test_app_api.py      (no network)
"""
import json
import os
import sys
import tempfile
import time
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
TMP = tempfile.mkdtemp(prefix="app-api-test-")
os.environ.update(STATE_DIR=os.path.join(TMP, "state"), CONFIG_DIR=os.path.join(TMP, "state"), PROM_WAIT="0",
                  PROM_URL="http://127.0.0.1:9", AM_URL="http://127.0.0.1:9", INCIDENT_HOLD_S="60")
os.makedirs(os.environ["STATE_DIR"])
sys.path.insert(0, os.path.join(HERE, "..", "app"))
fails = []


def check(ok, what):
    print(("ok   " if ok else "FAIL ") + what)
    if not ok:
        fails.append(what)


def iso(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


NOW = time.time()
OLD = iso(NOW - 3600)
SW = {"alertname": "SwitchUnreachable", "customer": "bwl", "instance": "SW-2", "site": "main", "severity": "critical"}
PC2 = {"alertname": "MachineDown", "customer": "bwl", "instance": "PC2:9182", "severity": "critical"}
DISK = {"alertname": "DiskSpaceLow", "customer": "bwl", "instance": "FS01:9182", "severity": "warning", "volume": "D:"}
NEW = {"alertname": "ServiceStopped", "customer": "home", "instance": "OFFICE-PC1:9182", "severity": "warning", "service": "x"}
SRV = {"alertname": "MachineDown", "customer": "bwl", "instance": "SQL01:9182", "severity": "critical"}
ACTIVE = [(SW, {"summary": "SW-2 isn't answering"}, OLD), (PC2, {"summary": "PC2 is down"}, OLD),
          (DISK, {"summary": "D: nearly full"}, OLD), (NEW, {"summary": "x stopped"}, iso(NOW - 20)),
          (SRV, {"summary": "SQL01 is down"}, OLD)]


class FakeW:
    HUB_VERSION, AGENT_VERSION, USER = "2.79.0", "1.9.2", "admin"

    class expected_off:
        @staticmethod
        def is_set(c, i):
            return False

    @staticmethod
    def since_of(a, s):
        return (a or {}).get("_since") or s

    @staticmethod
    def _active_alerts(fresh=True):
        return list(ACTIVE)

    @staticmethod
    def machines():
        return [("bwl", "PC2:9182"), ("bwl", "FS01:9182"), ("home", "OFFICE-PC1:9182")]

    @staticmethod
    def customers():
        return ["bwl", "home"]

    @staticmethod
    def cust_label(c):
        return c.upper()

    @staticmethod
    def prom(q):
        return []

    MachineMap = dict


def main():
    import api
    import incidents as I
    import fixes
    fixes.for_alert = lambda labels: None
    W = FakeW

    # ---- an open incident at BWL: the switch is the cause, PC2 is held back behind it
    def seed(d):
        d["20261218-0100-abcd"] = {
            "id": "20261218-0100-abcd", "customer": "bwl", "site": "main", "start": NOW - 3600, "last": NOW - 3500, "end": None,
            "emailed": True, "root": "fp-sw",
            "members": [{"fp": "fp-sw", "alertname": "SwitchUnreachable", "instance": "SW-2", "site": "main", "summary": "SW-2 isn't answering",
                         "start": NOW - 3600, "end": None, "held": "", "labels": dict(SW)},
                        {"fp": "fp-pc2", "alertname": "MachineDown", "instance": "PC2:9182", "site": "", "summary": "PC2 is down",
                         "start": NOW - 3590, "end": None, "held": "switch SW-2 isn't answering", "labels": dict(PC2)}]}
        return d
    I._save(seed)
    # SQL01 is down because the hub restarted it a moment ago (held like the email)
    with I._lock:
        I._planned["fp-sql"] = {"until": NOW + 600, "alert": {"labels": dict(SRV)}, "why": "restarted by the hub"}

    a = {x["name"] + "|" + x["machine"]: x for x in api._alerts(W)}
    sw, pc2, disk, new, srv = (a["SwitchUnreachable|SW-2"], a["MachineDown|PC2:9182"], a["DiskSpaceLow|FS01:9182"],
                               a["ServiceStopped|OFFICE-PC1:9182"], a["MachineDown|SQL01:9182"])
    check(sw.get("incident", {}).get("id") == "20261218-0100-abcd" and sw["incident"]["path"] == "/incident?id=20261218-0100-abcd",
          "the cause carries its incident and the timeline's address")
    check("Incident at Main office" in sw["incident"]["title"] and "2 problems" in sw["incident"]["title"],
          "incident title names the office and how many problems: " + sw["incident"]["title"])
    check(pc2.get("held") == "switch SW-2 isn't answering" and pc2["incident"]["id"] == sw["incident"]["id"],
          "a held-back alert says what it's behind")
    check("incident" not in disk and "wait" not in disk, "an old alert outside any incident is notified as before")
    check(new.get("wait") == "grouping", "a 20-second-old alert waits its minute, as the email does")
    check(srv.get("wait") == "planned", "a server the hub restarted waits, as the email does")
    fp1 = api._fingerprint(list(a.values()))
    with I._lock:
        I._planned.clear()
    fp2 = api._fingerprint(api._alerts(W))
    check(fp1 != fp2, "the long poll answers when an alert stops waiting")
    check(api._fingerprint([{"fp": "a"}]) == api._fingerprint([{"fp": "a"}]), "fingerprint is stable")

    # ---- incidents switched off: nothing waits
    I.HOLD_S = 0
    a2 = {x["name"] + "|" + x["machine"]: x for x in api._alerts(W)}
    check("wait" not in a2["ServiceStopped|OFFICE-PC1:9182"], "with incidents off, new alerts are notified at once")
    I.HOLD_S = 60

    # ---- stopped machines
    import stopped
    rows = [{"customer": "home", "instance": "SQL-APP:9182", "name": "SQL-APP", "job": "windows", "last": NOW - 7200,
             "why": "No longer on the hub's list of machines for this site.", "fix": "Add again from Customer > Agents."}]
    stopped.find = lambda customer=None, fresh=False: [r for r in rows if not customer or r["customer"] == customer]
    m = api.machines(W, {}, None)
    check([x["name"] for x in m["stopped"]] == ["SQL-APP"] and m["stopped"][0]["why"].startswith("No longer"),
          "/machines lists the machines the hub stopped checking, with why")
    one = api.machine(W, {"c": "home", "i": "SQL-APP:9182"}, None)
    check(one.get("stopped", {}).get("name") == "SQL-APP" and one["glance"]["up"] is False,
          "/machine answers for a stopped machine instead of 'Unknown machine'")
    try:
        api.machine(W, {"c": "home", "i": "NOPE:9182"}, None)
        check(False, "an unknown machine is still a 404")
    except api.ApiError as e:
        check(e.code == 404, "an unknown machine is still a 404")

    # ---- a machine's network line and last network test
    import sitemap
    sitemap.where = lambda c, i: {"switch": "SW-2", "port_name": "Gi1/0/7", "mbps": 100, "up": True,
                                  "hints": [("warn", "Runs at 100 Mb/s: check the cable"), ("", "")], "before": None,
                                  "answering": True}
    n = api._network("bwl", "PC2:9182")
    check(n["switch"] == "SW-2" and n["port"] == "Gi1/0/7" and n["speed"] == "100 Mb/s" and len(n["hints"]) == 1,
          "network: switch, port, speed and hints")
    import nettest
    nettest.results = lambda c, i: [{"at": NOW - 60, "by": "admin", "verdict": {"tone": "bad", "headline": "x", "facts": [],
                                                                                "findings": [{"tone": "bad", "title": "Wi-Fi signal is weak", "detail": ""}]}}]
    nettest.running = lambda c, i: None
    t = api._nettest("bwl", "PC2:9182")
    check(t["tone"] == "bad" and t["summary"] == "Wi-Fi signal is weak" and t["running"] is False, "nettest: last verdict")

    # ---- page converter
    import api_page as P
    import web_machine
    html = "<main>" + web_machine.firewall_form("<input type=hidden name=m value='bwl|PC2'>", "fix") + "</main>"
    _, blocks = P.to_blocks(html)
    f = next(b for b in blocks if b["t"] == "form")
    by = {x.get("name"): x for x in f["fields"]}
    check(by["exe"].get("show") == {"field": "kind", "values": ["program"]}, "firewall: program path only for a program")
    check(by["ports"].get("show") == {"field": "kind", "values": ["port", "program"]}, "firewall: ports for port and program")
    check(by["addresses"].get("show") == {"field": "remote", "values": ["list"]}, "firewall: addresses only for 'only these'")
    check("show" not in by["direction"] and "show" not in by["why"] and "show" not in by["profiles"],
          "fields after a hidden one aren't hidden with it")
    _, blocks = P.to_blocks("<main><form method=post action=/actions/x><datalist id=dl><option value=PC1><option value=PC2>"
                            "</datalist><label>Machine<input name=machine list=dl></label>"
                            "<select name=c onchange='this.form.submit()'><option>a</option></select><button>Go</button></form></main>")
    f = blocks[0]
    by = {x.get("name"): x for x in f["fields"]}
    check(by["machine"].get("suggest") == ["PC1", "PC2"], "datalist suggestions go with the field")
    check(by["c"].get("autosubmit") is True, "a picker that submits its form on change says so")
    _, blocks = P.to_blocks("<main><form method=post action=/a>Electricity price <input name=pence value='28'> pence per kWh <button>Save</button></form></main>")
    check(blocks[0]["fields"][0]["label"] == "Electricity price (pence per kWh)", "a box with bare words around it gets them as its label")
    import onboard
    _, blocks = P.to_blocks("<main><form method=post action=/actions/onboard><b>Where?</b>" + onboard._where_radio() + "<button>Add</button></form></main>")
    fl = blocks[0]["fields"]
    radio = next(x for x in fl if x["type"] == "radio")
    px = radio["options"][0]
    check(px["label"] == "Proxmox host" and px.get("sub", "").startswith("Paste into the Proxmox host") and "· Most complete" in px["sub"],
          "Add a customer: each place is a title with its description under it")
    check(sum(1 for x in fl if x["type"] == "info") == 1, "the descriptions aren't repeated as text under the choices")
    import web_core
    _, blocks = P.to_blocks("<main><details><summary>All programs</summary>" + web_core._filter_box("Filter by name") +
                            "<div><table class=stack><tr class=h><th>Program</th></tr><tr class=pr data-n='7-zip'><td>7-Zip</td></tr>"
                            "</table></div></details></main>")
    tb = blocks[0]["blocks"]
    check(len(tb) == 1 and tb[0]["t"] == "table" and tb[0].get("filter") == "Filter by name", "the filter box goes on its table")
    r = P._refresh("/machine?m=bwl%7CPC2&live=1", '<script>var job="AbCdEf123456",t0=1;fetch(\'/live-result?job=\'+job)</script>')
    check(r.get("refresh") == 4 and "job=AbCdEf123456" in r.get("path", "") and "live=1" in r["path"],
          "Live check: the app reloads the job's own address, not a new check")
    import nettest as NT
    NT.running = lambda c, i: {"at": NOW - 5}
    NT.results = lambda c, i: []
    r = P._refresh("/machine", NT.card("bwl", "PC2:9182", "x", web_core.esc))
    check(r.get("refresh") == 8, "the network test reloads every 8 s while it runs")
    r = P._refresh("/settings", "<script>setTimeout(function(){location.href='/settings?tab=health#healthtest'},6000)</script>")
    check(r == {"refresh": 6, "next": "/settings?tab=health#healthtest"}, "the health test moves on to its result")
    check(P._refresh("/", "<p>nothing running</p>") == {}, "a still page doesn't reload")
    check(all(any(p.startswith(f) for f in P.FILE_PATHS) for p in ("/pc-setup/0123abcd.cmd", "/site-join/bwl.cmd", "/snapshots/x.json.gz")),
          "set-up files and snapshots are downloads")
    print(json.dumps({"fails": len(fails)}))
    sys.exit(1 if fails else 0)


main()
