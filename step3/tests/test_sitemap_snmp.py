"""Site map with the real programs (hub 2.67.0): two simulated managed switches (snmpsim), the real snmp_exporter with
the kit's snmp-switch.yml, the real Prometheus with the kit's snmp_switch job, then sitemap.build() on what it scraped.
Checks the SNMP modules, the job's relabelling (per-target auth) and the hub's queries agree with each other.

python3 step3/tests/test_sitemap_snmp.py
  needs SNMP_EXPORTER=/path/snmp_exporter-X.linux-amd64 (the unpacked release folder), PROMETHEUS=/path/prometheus
  and SNMPSIM=/path/snmpsim-command-responder (pip install snmpsim); skips when they're missing.
"""
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
KIT = os.path.join(HERE, "..", "..", "step4", "customer", "network", "switches")
SE, PROM, SIM = os.environ.get("SNMP_EXPORTER"), os.environ.get("PROMETHEUS"), os.environ.get("SNMPSIM")
if not (SE and PROM and SIM):
    print("SKIP: set SNMP_EXPORTER, PROMETHEUS and SNMPSIM")
    sys.exit(0)
TMP = tempfile.mkdtemp(prefix="sitemap-snmp-")
os.environ.update(STATE_DIR=os.path.join(TMP, "state"), CONFIG_DIR=os.path.join(TMP, "state"))
os.makedirs(os.environ["STATE_DIR"])
fails, procs = [], []


def check(ok, what):
    print(("ok   " if ok else "FAIL ") + what)
    if not ok:
        fails.append(what)


def port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def mac_oid(mac):
    return ".".join(str(int(x, 16)) for x in mac.split(":"))


def hexs(mac):
    return mac.replace(":", "").lower()


PC1, PC2, PHONE, LAPTOP = "00:11:22:33:44:01", "00:11:22:33:44:02", "80:5E:C0:00:00:09", "AA:BB:CC:00:00:77"
CORE, SW2, ROUTER = "00:AA:00:00:00:01", "00:AA:00:00:00:02", "00:1D:AA:00:00:99"


def snmprec(ports, fdb, chassis, lldp, bridge_ports=True, qbridge=True):
    """ports: {ifIndex: (name, up, mbps, in_errors)}; fdb: {ifIndex: [macs]}; lldp: {ifIndex: (sysname, sysdesc, port, chassis)}"""
    rows = [("1.3.6.1.2.1.1.3.0", "67", "123456"), ("1.3.6.1.2.1.1.5.0", "4", "switch")]
    for i, (name, up, mbps, err) in ports.items():
        rows += [(f"1.3.6.1.2.1.2.2.1.1.{i}", "2", str(i)), (f"1.3.6.1.2.1.2.2.1.2.{i}", "4", name),
                 (f"1.3.6.1.2.1.2.2.1.3.{i}", "2", "6"), (f"1.3.6.1.2.1.2.2.1.5.{i}", "66", str(mbps * 1000000)),
                 (f"1.3.6.1.2.1.2.2.1.7.{i}", "2", "1"), (f"1.3.6.1.2.1.2.2.1.8.{i}", "2", "1" if up else "2"),
                 (f"1.3.6.1.2.1.2.2.1.14.{i}", "65", str(err)), (f"1.3.6.1.2.1.2.2.1.20.{i}", "65", "0"),
                 (f"1.3.6.1.2.1.31.1.1.1.1.{i}", "4", name), (f"1.3.6.1.2.1.31.1.1.1.15.{i}", "66", str(mbps)),
                 (f"1.3.6.1.2.1.31.1.1.1.18.{i}", "4", "")]
        if bridge_ports:
            rows.append((f"1.3.6.1.2.1.17.1.4.1.2.{100 + i}", "2", str(i)))
    for i, macs in fdb.items():
        bp = 100 + i if bridge_ports else i
        for m in macs:
            if qbridge:
                rows += [(f"1.3.6.1.2.1.17.7.1.2.2.1.2.1.{mac_oid(m)}", "2", str(bp)),
                         (f"1.3.6.1.2.1.17.7.1.2.2.1.3.1.{mac_oid(m)}", "2", "3")]
            else:
                rows += [(f"1.3.6.1.2.1.17.4.3.1.2.{mac_oid(m)}", "2", str(bp)), (f"1.3.6.1.2.1.17.4.3.1.3.{mac_oid(m)}", "2", "3")]
    own = "1.3.6.1.2.1.17.7.1.2.2.1.{}.1." if qbridge else "1.3.6.1.2.1.17.4.3.1.{}."
    rows += [(own.format(2) + mac_oid(chassis), "2", "0"), (own.format(3) + mac_oid(chassis), "2", "4")]
    rows.append(("1.0.8802.1.1.2.1.3.2.0", "4x", hexs(chassis)))
    for i, (name, *_r) in ports.items():
        rows += [(f"1.0.8802.1.1.2.1.3.7.1.3.{i}", "4x", name.encode().hex()), (f"1.0.8802.1.1.2.1.3.7.1.4.{i}", "4", name)]
    for i, (sn, sd, rp, rc) in lldp.items():
        k = f"0.{i}.1"
        rows += [(f"1.0.8802.1.1.2.1.4.1.1.5.{k}", "4x", hexs(rc)), (f"1.0.8802.1.1.2.1.4.1.1.7.{k}", "4x", rp.encode().hex()),
                 (f"1.0.8802.1.1.2.1.4.1.1.8.{k}", "4", rp), (f"1.0.8802.1.1.2.1.4.1.1.9.{k}", "4", sn),
                 (f"1.0.8802.1.1.2.1.4.1.1.10.{k}", "4", sd)]

    def key(o):
        return [int(x) for x in o[0].split(".")]
    return "\n".join("|".join(r) for r in sorted(rows, key=key)) + "\n"


def main():
    data = os.path.join(TMP, "data")
    os.makedirs(data)
    # SW-CORE: PC1 on ge1, ge24 to SW-2 (LLDP), ge5 is a PC at 100 Mb/s with errors behind an unmanaged switch
    with open(os.path.join(data, "sw-core.snmprec"), "w") as f:
        f.write(snmprec({1: ("ge1", True, 1000, 0), 2: ("ge2", False, 1000, 0), 5: ("ge5", True, 100, 900000),
                         24: ("ge24", True, 1000, 0), 25: ("ge25", True, 1000, 0)},
                        {1: [PC1], 24: [PC2, PHONE, SW2], 25: [ROUTER, LAPTOP],
                         5: ["00:11:22:33:55:01", "00:11:22:33:55:02", "00:11:22:33:55:03", "00:11:22:33:55:04"]},
                        CORE, {24: ("SW-2", "VigorSwitch G1280", "1/10", SW2)}))
    # SW-2: no VLANs (BRIDGE-MIB), no base-port table; PC2 on 1/1 at 100 Mb/s, a Yealink phone on 1/2, 1/10 uplink
    with open(os.path.join(data, "sw-2.snmprec"), "w") as f:
        f.write(snmprec({1: ("1/1", True, 100, 0), 2: ("1/2", True, 100, 0), 10: ("1/10", True, 1000, 0)},
                        {1: [PC2], 2: [PHONE], 10: [PC1, ROUTER, CORE, LAPTOP]}, SW2,
                        {2: ("SIP-T46U", "Yealink SIP-T46U 66.86.0.15", "WAN PORT", PHONE),
                         10: ("SW-CORE", "core switch", "ge24", CORE)}, bridge_ports=False, qbridge=False))
    sp, ep, pp, mp = port(), port(), port(), port()
    log = open(os.path.join(TMP, "procs.log"), "w")
    simargs = [SIM, f"--data-dir={data}", f"--agent-udpv4-endpoint=127.0.0.1:{sp}", f"--cache-dir={os.path.join(TMP, 'simcache')}"]
    if hasattr(os, "geteuid") and os.geteuid() == 0:      # snmpsim won't run as root
        import grp
        simargs += ["--process-user=nobody", "--process-group=" + ("nogroup" if "nogroup" in [g.gr_name for g in grp.getgrall()] else "nobody")]
        os.makedirs(os.path.join(TMP, "simcache"), exist_ok=True)
        for d in (TMP, data, os.path.join(TMP, "simcache")):
            os.chmod(d, 0o777)
        for fn in os.listdir(data):
            os.chmod(os.path.join(data, fn), 0o644)
    procs.append(subprocess.Popen(simargs, stdout=log, stderr=log))
    auth = os.path.join(TMP, "auth.yml")
    with open(auth, "w") as f:
        f.write("auths:\n  switches:\n    version: 2\n    community: sw-core\n  sw2:\n    version: 2\n    community: sw-2\n")
    procs.append(subprocess.Popen([os.path.join(SE, "snmp_exporter"), f"--config.file={os.path.join(SE, 'snmp.yml')}",
                                   f"--config.file={os.path.join(KIT, 'snmp-switch.yml')}", f"--config.file={auth}",
                                   f"--web.listen-address=127.0.0.1:{ep}"], stdout=log, stderr=log))
    # the agent's machine names (monitoring_nic_info), served as a static metrics page
    nic = (f'monitoring_nic_info{{instance="PC1:9182",customer="bwl",mac="{PC1.replace(":", "-")}"}} 1\n'
           f'monitoring_nic_info{{instance="PC2:9182",customer="bwl",mac="{PC2}"}} 1\n').encode()

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4")
            self.end_headers()
            self.wfile.write(nic)

        def log_message(self, *a):
            pass
    threading.Thread(target=ThreadingHTTPServer(("127.0.0.1", mp), H).serve_forever, daemon=True).start()
    tdir = os.path.join(TMP, "targets")
    os.makedirs(tdir)
    with open(os.path.join(tdir, "switch-SW-CORE.yml"), "w") as f:
        f.write(f'- targets: ["127.0.0.1:{sp}"]\n  labels:\n    name: SW-CORE\n    site: main\n    customer: bwl\n    ui: "http://x"\n')
    with open(os.path.join(tdir, "switch-SW-2.yml"), "w") as f:
        f.write(f'- targets: ["127.0.0.1:{sp}"]\n  labels:\n    name: SW-2\n    site: main\n    customer: bwl\n    auth: sw2\n')
    job = open(os.path.join(KIT, "prometheus-switch-job.yml")).read()
    job = (job.replace("127.0.0.1:9116", f"127.0.0.1:{ep}").replace("/etc/prometheus/targets-network/", tdir + "/")
           .replace("scrape_interval: 2m", "scrape_interval: 3s").replace("scrape_timeout: 90s", "scrape_timeout: 3s"))
    cfg = os.path.join(TMP, "prometheus.yml")
    with open(cfg, "w") as f:
        f.write("global:\n  scrape_interval: 3s\nscrape_configs:\n" + job
                + f'  - job_name: "nic"\n    honor_labels: true\n    static_configs:\n      - targets: ["127.0.0.1:{mp}"]\n')
    r = subprocess.run([os.path.join(os.path.dirname(PROM), "promtool"), "check", "config", cfg], capture_output=True, text=True)
    check(r.returncode == 0, f"the kit's snmp_switch job passes promtool: {r.stdout[-200:]} {r.stderr[-300:]}")
    procs.append(subprocess.Popen([PROM, f"--config.file={cfg}", f"--storage.tsdb.path={os.path.join(TMP, 'tsdb')}",
                                   f"--web.listen-address=127.0.0.1:{pp}"], stdout=log, stderr=log))
    import requests
    for _ in range(60):      # snmpsim indexes its data first
        try:
            r = requests.get(f"http://127.0.0.1:{ep}/snmp", params={"target": f"127.0.0.1:{sp}", "auth": "switches", "module": "if_mib"},
                             timeout=10)
            if r.status_code == 200:
                break
        except requests.RequestException:
            pass
        time.sleep(1)
    r = requests.get(f"http://127.0.0.1:{ep}/snmp", params={"target": f"127.0.0.1:{sp}", "auth": "switches",
                                                            "module": "if_mib,bridge,lldp"}, timeout=30)
    body = r.text
    check(r.status_code == 200 and "dot1qTpFdbPort{" in body and "lldpRemSysName{" in body and "ifHighSpeed{" in body,
          f"snmp_exporter walks if_mib, bridge and lldp in one go: {r.status_code} {body[:300] if r.status_code != 200 else ''}")
    check(f'mac="{PC1}"' in body, "MAC addresses come as labels in 00:11:.. form")
    os.environ["PROM_URL"] = f"http://127.0.0.1:{pp}"
    sys.path.insert(0, os.path.join(HERE, "..", "app"))
    import common
    common.CFG["PROM_URL"] = os.environ["PROM_URL"]
    deadline = time.time() + 60
    while time.time() < deadline:
        n = common.prom('count(up{job="snmp_switch"} == 1)')
        m = common.prom('count(lldpRemSysName{instance="SW-2"})')
        k = common.prom('count(monitoring_nic_info)')      # the machine names come from a separate scrape
        u = common.prom('count(sysUpTime{job="snmp_switch"})')
        if n and n[0][1] == 2 and m and k and k[0][1] == 2 and u and u[0][1] == 2:
            break
        time.sleep(2)
    check(n and n[0][1] == 2, f"Prometheus reads both switches (SW-2 with its own community via the auth label): {n}")
    up_t = common.prom('sysUpTime{job="snmp_switch"}')
    check(len(up_t) == 2, f"the kit's job reads the uptime too (module system; newer if_mib leaves it out): {up_t}")
    import cloudwatch as CW
    CW.save("devices.json", {"bwl": {"learned": True, "devices": {
        PC1: {"ip": "10.0.0.11", "name": "", "known": True, "site": "main", "last": time.time()},
        LAPTOP: {"ip": "10.0.0.50", "name": "", "known": False, "site": "main", "last": time.time()},
        PHONE: {"ip": "10.0.0.60", "name": "", "known": True, "site": "main", "last": time.time()}}}})
    import sitemap
    m = sitemap.build("bwl", fresh=True)
    site = m["sites"].get("main") or {}
    sws = {s["name"]: s for s in site.get("switches", [])}
    check(set(sws) == {"SW-CORE", "SW-2"}, f"both switches on the map: {list(sws)}")

    def port_of(sw, name):
        return next((p for p in sws.get(sw, {}).get("ports", []) if p.get("name") == name), {})
    on = {d["machine"] or d["mac"]: (s, p.get("name")) for s, x in sws.items() for p in x["ports"] for d in p["devices"]}
    check(on.get("PC1") == ("SW-CORE", "ge1"), f"PC1 is on SW-CORE ge1 (the edge port, not SW-2's uplink): {on.get('PC1')}")
    check(on.get("PC2") == ("SW-2", "1/1"), f"PC2 is on SW-2 1/1 (seen through SW-CORE ge24, placed at the edge): {on.get('PC2')}")
    ph = next((d for p in sws["SW-2"]["ports"] for d in p["devices"] if d["mac"] == PHONE), {})
    check(ph.get("kind") == "phone" and ph.get("maker") == "Yealink", f"the phone on SW-2 1/2 is named a Yealink phone: {ph}")
    check(port_of("SW-CORE", "ge24").get("uplink") and port_of("SW-CORE", "ge24").get("to") == "SW-2",
          f"SW-CORE ge24 is the link to SW-2 (LLDP): {port_of('SW-CORE', 'ge24').get('to')}")
    check(port_of("SW-2", "1/10").get("uplink"), "SW-2 1/10 is its link to SW-CORE")
    h = port_of("SW-2", "1/1").get("hints", [])
    check(any("100 Mb/s" in t for _, t in h), f"PC2's port at 100 Mb/s gets the cable hint: {h}")
    h5 = port_of("SW-CORE", "ge5")
    check(len(h5.get("devices", [])) == 4 and any("unmanaged switch" in t for _, t in h5.get("hints", [])),
          f"4 devices on one port: an unmanaged switch hint: {h5.get('hints')}")
    lap = next((d for d in site.get("loose", []) if d["mac"] == LAPTOP), None)
    check(lap is None and on.get(LAPTOP) == ("SW-CORE", "ge25"),
          f"a device seen on a switch port isn't listed as loose: {on.get(LAPTOP)}")
    w = sitemap.where("bwl", "pc2:9182")
    check(w and w["switch"] == "SW-2" and w["port_name"] == "1/1" and w["mbps"] == 100, f"where('PC2') for its Health tab: {w}")
    check(sitemap.last_switch("bwl", "PC1") == "SW-CORE", "last_switch (held-back alerts) knows PC1's switch")
    import web_network
    html = web_network.network_tab("bwl", "csrf", {})
    check("SW-CORE" in html and "Yealink" in html and "PC2" in html and "100 Mb/s" in html, "the Network tab shows it")
    line = web_network.machine_port_line("bwl", "PC2:9182")
    check("SW-2 port 1/1" in line and "100 Mb/s" in line, f"the machine's 'plugged into' line: {line[:160]}")


try:
    main()
finally:
    for p in procs:
        p.kill()
print()
if fails:
    print(f"{len(fails)} FAILED")
    print(open(os.path.join(TMP, "procs.log")).read()[-3000:])
    sys.exit(1)
print("All site map checks passed (real snmp_exporter + Prometheus).")
