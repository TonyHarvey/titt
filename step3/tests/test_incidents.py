"""Site incidents (hub 2.67.0): alerts that start together become one email; alerts behind something that is down are
held back; the timeline; and the whole path through alert_app.handle. Also the network test's verdict.

python3 step3/tests/test_incidents.py      (needs requests + pydantic; no network)
"""
import os
import sys
import tempfile
import time
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
TMP = tempfile.mkdtemp(prefix="incidents-test-")
os.environ.update(STATE_DIR=os.path.join(TMP, "state"), CONFIG_DIR=os.path.join(TMP, "state"), PROM_WAIT="0",
                  PROM_URL="http://127.0.0.1:9", AM_URL="http://127.0.0.1:9", INCIDENT_HOLD_S="60",
                  AI_ALERT_SEVERITIES="none", HUB_URL="https://hub.test")
os.makedirs(os.environ["STATE_DIR"])
sys.path.insert(0, os.path.join(HERE, "..", "app"))
fails = []


def check(ok, what):
    print(("ok   " if ok else "FAIL ") + what)
    if not ok:
        fails.append(what)


def iso(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


N = [0]


def alert(name, inst, status="firing", start=None, sev="critical", **lab):
    N[0] += 1
    fp = f"fp-{name}-{inst}-{lab.get('site', '')}"
    return {"status": status, "fingerprint": fp, "startsAt": iso(start or time.time() - 30),
            "endsAt": iso(time.time()) if status == "resolved" else "0001-01-01T00:00:00Z",
            "labels": {"alertname": name, "customer": lab.pop("customer", "bwl"), "instance": inst, "severity": sev, **lab},
            "annotations": {"summary": f"{inst}: {name}"}}


def main():
    import common
    import incidents as I
    import noise
    common.prom = lambda q, at=None: []
    now = time.time()
    common.prom_range = lambda q, s, e, step: (
        [({"site": "main", "kind": "internet"}, [(now - 300, 1), (now - 240, 0), (now - 60, 1)])] if "probe_success" in q else [])
    I._sites = lambda c: {"main", "riverside"} if c == "bwl" else set()
    am = []
    I._am_alerts = lambda: list(am)
    import sitemap
    sitemap.last_switch = lambda c, m: "SW-2" if m.upper() in ("PC2", "PC3") else "SW-CORE"
    import expected_off
    expected_off.guests_of = lambda c, h: [{"machine": "APP01:9182"}] if str(h).upper().startswith("HV1") else []

    sent, fired = [], []
    I.setup(lambda a, note="": fired.append((a, note)), lambda inc, over=False, new=None: sent.append((inc["id"], over, new)))

    # ---- held_by: what explains what
    sw = {"alertname": "SwitchUnreachable", "customer": "bwl", "instance": "SW-2", "site": "main"}
    check(I.held_by({"alertname": "MachineDown", "customer": "bwl", "instance": "PC2:9182"}, [sw]) == sw,
          "a PC on the switch that's down is held back")
    check(I.held_by({"alertname": "MachineDown", "customer": "bwl", "instance": "PC9:9182"}, [sw]) is None,
          "a PC on another switch isn't")
    check(I.held_by({"alertname": "DiskSpaceLow", "customer": "bwl", "instance": "PC2:9182"}, [sw]) is None,
          "only 'can't reach it' alerts are held, not a full disk")
    vpn = {"alertname": "SiteVPNDown", "customer": "bwl", "instance": "RIVERSIDE-ROUTER", "site": "riverside"}
    check(I.held_by({"alertname": "MachineDown", "customer": "bwl", "instance": "R1:9182", "site": "riverside"}, [vpn]) == vpn,
          "a Riverside PC is held while the VPN to Riverside is down")
    check(I.held_by({"alertname": "MachineDown", "customer": "bwl", "instance": "PC1:9182"}, [vpn]) is None,
          "a main office PC isn't")
    inet = {"alertname": "InternetDown", "customer": "bwl", "instance": "x", "site": "main"}
    check(I.held_by({"alertname": "PhoneSystemUnreachable", "customer": "bwl", "instance": "PHONES", "site": "main"}, [inet]) == inet
          and I.held_by({"alertname": "MachineDown", "customer": "bwl", "instance": "PC1:9182"}, [inet]) is None,
          "internet down explains the phone system, not the office's own PCs")
    hv = {"alertname": "MachineDown", "customer": "bwl", "instance": "HV1:9182"}
    check(I.held_by({"alertname": "MachineDown", "customer": "bwl", "instance": "APP01:9182"}, [hv]) == hv,
          "a VM is held while its Hyper-V host is down")
    check(I.held_by({"alertname": "MachineDown", "customer": "other", "instance": "PC2:9182"}, [sw]) is None,
          "never across customers")

    # ---- three alerts at once -> one incident, PC2 held back behind the switch
    a_sw = alert("SwitchUnreachable", "SW-2", site="main", job="snmp_switch")
    a_pc2 = alert("MachineDown", "PC2:9182", job="windows")
    a_pc9 = alert("MachineDown", "PC9:9182", job="windows")
    a_dsk = alert("DiskSpaceLow", "PC7:9182", sev="warning", job="windows")
    for a in (a_sw, a_pc2, a_pc9, a_dsk):
        noise.record(a)
        check(I.intercept(a), f"{a['labels']['alertname']} {a['labels']['instance']} waits to be grouped")
    check(not sent and not fired, "nothing emailed during the wait")
    I.flush(force=True)
    check(len(sent) == 1 and not fired, f"one incident email instead of four ({len(sent)} incident, {len(fired)} single)")
    inc = I.get(sent[0][0])
    mem = {m["instance"]: m for m in inc["members"]}
    check(inc["site"] == "main" and len(inc["members"]) == 4, "the incident has all four")
    check(mem["PC2:9182"]["held"] == "switch SW-2 isn't answering" and not mem["PC9:9182"]["held"],
          f"PC2 is marked as held back behind SW-2: {mem['PC2:9182']['held']!r}")
    check(inc["root"] == a_sw["fingerprint"] and "switch" in I.cause_text(inc), f"the likely cause is the switch: {I.cause_text(inc)}")
    check(inc.get("root_alert", {}).get("labels", {}).get("alertname") == "SwitchUnreachable", "one help desk ticket: the root alert")

    # a 5th alert at the office joins quietly, then one update email
    am[:] = [a_sw, a_pc2, a_pc9, a_dsk]
    a_pc5 = alert("MachineDown", "PC5:9182", job="windows")
    check(I.intercept(a_pc5) and len(sent) == 1, "a new alert at the office during the incident joins it, no email yet")
    I._updates(force=True)
    check(len(sent) == 2 and sent[1][2] and sent[1][2][0]["instance"] == "PC5:9182", "then one 'more alerts joined' email")
    check(not I._waiting_updates(), "and it isn't sent twice")
    # a held alert arriving later goes straight in (the switch is still firing)
    a_pc3 = alert("MachineDown", "PC3:9182", job="windows")
    check(I.intercept(a_pc3) and len(sent) == 2, "PC3 (also on SW-2) is held straight away, no email")

    # the switch comes back: PC2 is still down -> emailed on its own, saying it was held
    am[:] = [a_pc2, a_pc9, a_dsk, a_pc5]
    check(I.on_resolved({**a_sw, "status": "resolved", "endsAt": iso(time.time())}), "the switch's clear is part of the incident")
    check(len(fired) == 1 and fired[0][0]["labels"]["instance"] == "PC2:9182" and "held back" in fired[0][1],
          f"PC2, still down after the switch is back, gets its own email saying so: {[(a['labels']['instance'], n) for a, n in fired]}")
    for a in (a_pc9, a_dsk, a_pc5, a_pc3):
        I.on_resolved({**a, "status": "resolved", "endsAt": iso(time.time())})
    check(I.get(inc["id"]).get("end") and len(sent) == 3 and sent[-1][1] is True,
          "everything in it cleared (PC2 now has its own email): one 'incident over' email")
    check(not I.on_resolved({**a_pc2, "status": "resolved", "endsAt": iso(time.time())}),
          "PC2's own clear later gets the usual 'resolved' email")

    # ---- one alert on its own is emailed the normal way after the wait; a blip under a minute never is
    fired.clear()
    sent.clear()
    am[:] = []
    a1 = alert("DiskSpaceLow", "PC1:9182", customer="home", sev="warning")
    check(I.intercept(a1), "a lone alert waits too")
    # hub 2.67.1: a hub restart during the wait doesn't lose it
    with I._lock:
        I._pending.clear()
    I._fire["loaded"] = False
    I.setup(lambda a, note="": fired.append((a, note)), lambda inc, over=False, new=None: sent.append((inc["id"], over, new)))
    check(any(x.get("fingerprint") == a1.get("fingerprint") for b in I._pending.values() for x in b["alerts"]),
          "a restart during the wait puts the waiting alert back")
    I.flush(force=True)
    check(not (I.store.load(I.PENDING, {}) or {}).get("buckets"), "nothing left waiting on disk once it's decided")

    # ---- hub 2.67.1: a server the hub is restarting (patch night, restart button) isn't an alert unless it stays down
    import actions as A0
    A0._save_jobs(A0._jobs() + [{"customer": "home", "machine": "SRV7", "mode": "Install", "reboot": "IfRequired",
                                 "user": "patch-night", "job": "j1", "started": time.time() - 600, "state": "installing"}])
    _f = list(fired)
    fired.clear()
    a7 = alert("MachineDown", "SRV7:9182", customer="home")
    check(I.intercept(a7) and not fired, "a server down during the hub's update job is held back")
    check(I.on_resolved({**a7, "status": "resolved"}) and not fired, "it came back: no email at all")
    a8 = alert("MachineDown", "SRV7:9182", customer="home")
    a8["fingerprint"] += "x"
    I.intercept(a8)
    I.planned_due(now=time.time() + 50 * 60)
    check(len(fired) == 1 and "still isn't back" in fired[0][1], f"still down 45 minutes later: emailed, saying why: {fired[:1]}")
    A0.audit({"customer": "home", "machine": "SRV8", "action": "restart", "stage": "requested", "user": "admin", "when": "now"})
    check(A0.planned_restart("home", "SRV8:9182"), "the Restart button counts as a planned restart too")
    check(not A0.planned_restart("home", "SRV9:9182"), "another server doesn't")
    fired[:] = _f
    check(len(fired) == 1 and not sent, "and is then emailed on its own as before")
    a2 = alert("MachineDown", "PC4:9182", customer="home")
    I.intercept(a2)
    check(I.on_resolved({**a2, "status": "resolved"}), "cleared during the wait")
    I.flush(force=True)
    check(len(fired) == 1, "so it is never emailed")
    a3 = alert("MachineDown", "PCX:9182", customer="home")
    a4 = alert("MachineDown", "PCX:9182", customer="home", job="w2")
    a4["fingerprint"] += "b"
    a5 = alert("AgentScriptsNotRunning", "PCX:9182", customer="home")
    for a in (a3, a4, a5):
        I.intercept(a)
    I.flush(force=True)
    check(len(fired) == 4 and not sent, "three alerts from ONE machine aren't a site incident")

    # ---- the timeline
    import actions as A
    A.audit({"customer": "bwl", "machine": "PC9", "action": "restart", "stage": "requested", "user": "admin"})
    ev = I.timeline(inc)
    texts = [e["text"] for e in ev]
    check(any("SwitchUnreachable" in t for t in texts), "the timeline has the alerts")
    check(any("Internet tests stopped answering" == t for t in texts) and any("Internet tests working again" == t for t in texts),
          f"and the office's internet tests going down and up: {[t for t in texts if 'Internet' in t]}")
    check(any("TITT: Restart on PC9 by admin" == t for t in texts), f"and what TITT did: {[t for t in texts if 'TITT' in t]}")
    check(ev == sorted(ev, key=lambda e: e["t"]), "oldest first")
    import web_core
    web_core.cust_label = lambda c: c.upper()
    s, h, t = I.email(I.get(inc["id"]), hub_url="https://hub.test")
    check(s.startswith("[INCIDENT] BWL Main office:") and "held back: switch SW-2" in h and "/incident?id=" in h,
          f"the incident email: {s}")
    page = I.page(inc["id"])
    check("Incident at Main office" in page and "held back" in page and "likely cause" in page and "Timeline" in page,
          "the incident page")
    check("Incidents" in I.recent_card("bwl") and inc["id"] in I.recent_card("bwl"), "Customer > Network lists it")

    # ---- hub 2.67.1: Today's "Needs you" shows an open incident as one item, not one per machine in it
    now = time.time()
    mem = lambda n, i, fp: {"fp": fp, "alertname": n, "instance": i, "site": "", "severity": "critical", "summary": f"{n} {i}",
                            "start": now - 300, "end": None, "held": "", "held_fp": None, "labels": {}}
    I._save(lambda d: d.__setitem__("t-open", {"id": "t-open", "customer": "acme", "site": "main", "start": now - 300,
                                               "last": now, "end": None, "emailed": True, "root": "s1",
                                               "members": [mem("SwitchUnreachable", "SW-9", "s1"), mem("MachineDown", "PCA:9182", "a1"),
                                                           mem("MachineDown", "PCB:9182", "b1")]}))
    import today as T
    act = [({"customer": "acme", "instance": i, "alertname": n, "severity": "critical"}, {"summary": n}, "2026-12-16T10:00:00Z")
           for n, i in (("SwitchUnreachable", "SW-9"), ("MachineDown", "PCA:9182"), ("MachineDown", "PCB:9182"),
                        ("DiskSpaceLow", "SRV1:9182"))]
    nd = T.needs_you(act, [], [])
    kinds = [(x["kind"], x["title"]) for x in nd if x.get("customer") == "acme"]
    check(sum(k == "incident" for k, _ in kinds) == 1 and not any("PCA" in t or "PCB" in t or "SW-9" in t for k, t in kinds if k == "alert"),
          f"Needs you: one item for the incident instead of one per machine: {kinds}")
    check(any("SRV1" in t for k, t in kinds), "an alert outside the incident still shows on its own")
    I._save(lambda d: d.pop("t-open", None))

    # ---- through alert_app.handle: one email for a storm, the normal email for a single alert
    import alert_app as AA
    mails = []
    AA.send_email = lambda s, h, t, *a: mails.append(s)
    AA._ticket = lambda *a, **k: None
    import push
    push.alert = lambda *a, **k: False
    I._pending.clear()
    am[:] = []
    storm = [alert("SiteVPNDown", "RIVERSIDE-ROUTER", site="riverside", job="network_ping", customer="acme"),
             alert("MachineDown", "R1:9182", site="riverside", customer="acme"),
             alert("MachineDown", "R2:9182", site="riverside", customer="acme")]
    I._sites = lambda c: {"main", "riverside"}
    AA.handle({"alerts": storm})
    check(not mails, "alert_app: nothing sent during the wait")
    I.flush(force=True)
    check(len(mails) == 1 and mails[0].startswith("[INCIDENT]") and "Riverside office" in mails[0],
          f"alert_app: one incident email for the VPN and the two PCs behind it: {mails}")
    mails.clear()
    AA.handle({"alerts": [alert("DiskSpaceLow", "SRV1:9182", customer="solo", sev="warning")]})
    I.flush(force=True)
    check(len(mails) == 1 and "[WARNING]" in mails[0], f"alert_app: a lone alert gets the usual email: {mails}")
    mails.clear()
    AA.handle({"alerts": [{**storm[1], "status": "resolved", "endsAt": iso(time.time())}]})
    check(not mails, "alert_app: no separate 'resolved' email for an alert in an incident")

    # ---- the network test verdict
    import nettest as NT
    good = {"v": 1, "nic": {"wifi": False, "link_mbps": 1000, "ip": ["10.0.0.5"], "gateway": "10.0.0.1", "dns": ["10.0.0.2"],
                            "dhcp": True, "description": "Intel Ethernet"},
            "gateway": {"sent": 20, "lost": 0, "avg": 0.4, "jitter": 0.1}, "internet": {"sent": 20, "lost": 0, "avg": 9, "jitter": 1},
            "path": [{"ttl": 1, "addr": "10.0.0.1", "sent": 5, "lost": 0}, {"ttl": 2, "addr": "1.1.1.1", "sent": 5, "lost": 0}],
            "mtu": {"mtu": 1500}, "domain": "corp.local", "dns_tests": [{"server": "10.0.0.2", "public_ok": True, "public_ms": 12,
                                                                        "domain_ok": True}],
            "dc_tests": [{"dc": "dc1.corp.local", "ldap_ok": True}], "speed": {"down_mbps": 400, "up_mbps": 300, "via": "x"}}
    v = NT.verdict(good)
    check(v["tone"] == "ok" and v["headline"] == "The network looks healthy from this PC", f"healthy: {v['findings']}")
    wifi = dict(good, nic=dict(good["nic"], wifi=True), wifi={"SSID": "Office", "Signal": "31%"}, wifi_drops_24h=6,
                gateway={"sent": 20, "lost": 4, "avg": 60, "jitter": 40})
    v = NT.verdict(wifi)
    check(v["tone"] == "bad" and "Weak Wi-Fi" in v["headline"] and any("link to the router" in f["title"] for f in v["findings"])
          and any("dropped 6 times" in f["title"] for f in v["findings"]), f"weak Wi-Fi: {[f['title'] for f in v['findings']]}")
    line = dict(good, internet={"sent": 20, "lost": 3, "avg": 20, "jitter": 5},
                path=[{"ttl": 1, "addr": "10.0.0.1", "sent": 5, "lost": 0}, {"ttl": 2, "addr": "81.2.3.4", "sent": 5, "lost": 1},
                      {"ttl": 3, "addr": "1.1.1.1", "sent": 5, "lost": 1}])
    v = NT.verdict(line)
    check("internet line is losing 15%" in v["headline"] and any("hop 2" in f["title"] for f in v["findings"]),
          f"the line loses packets, from hop 2: {[f['title'] for f in v['findings']]}")
    dns = dict(good, nic=dict(good["nic"], dns=["10.0.0.2", "8.8.8.8"], link_mbps=100),
               dns_tests=[{"server": "10.0.0.2", "public_ok": False}, {"server": "8.8.8.8", "public_ok": True, "public_ms": 20}])
    v = NT.verdict(dns)
    tt = [f["title"] for f in v["findings"]]
    check(any("public DNS server on a domain" in x for x in tt) and any("10.0.0.2 doesn't answer" in x for x in tt)
          and any("100 Mb/s" in x for x in tt) and any("domain controllers can't be found" in x for x in tt), f"DNS and cable: {tt}")
    v = NT.verdict(dict(good, nic=dict(good["nic"], ip=["169.254.3.4"])))
    check(v["headline"].startswith("It didn't get an address"), "a 169.254 address: DHCP")
    html = NT.card("bwl", "PC1:9182", "csrf", lambda s: str(s), False)
    check("/actions/nettest" in html and "bwl|PC1:9182" in html, "the card's button posts to /actions/nettest")
    try:
        NT.script("bwl", "x' ; rm")
        check(False, "a bad extra address is refused")
    except ValueError:
        check(True, "a bad extra address is refused")


main()
print()
if fails:
    print(f"{len(fails)} FAILED")
    sys.exit(1)
print("All incident and network test checks passed.")
