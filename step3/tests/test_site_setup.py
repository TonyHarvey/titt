"""Self-repairing site setup (hub 2.69.0), end to end: the real hub web server, the real site helper (titt_site.py) and
a real Prometheus with promtool. Replays 16 Dec's pasted fixes and checks the helper does them by itself:

* the site's Prometheus asks the hub directly (http_sd) -> it reads a local file the helper keeps instead
* a hand-written targets file (home-vms.yml) -> taken onto the hub's list, the file moved aside, no machine checked twice
* an empty extra job ("Owner-DT") -> removed
* the router job lacks module "system" (uptime) -> added
* the hub's list emptied without anyone removing a machine -> the hub puts them back (and logs it)
* a machine removed on purpose -> the site stops checking it; one missing for any other reason -> kept
* promtool refuses a change -> everything is put back, the hub shows why, "Fix site setup" retries
* a bundle not signed by the hub's key -> refused
* follow(): a renamed PC and a PC on a new address (router ARP) are followed
* the Proxmox host script's self-update verb (with a fake pct)

TITT_TEST_JSON=1 runs it the way the Windows site box works (hub 2.73.0): prometheus.yml and the target files are JSON,
no PyYAML in the helper, and the hub's signature checked in plain Python instead of openssl.

python3 step3/tests/test_site_setup.py   (needs cryptography, pyyaml, openssl; Prometheus+promtool in PROMETHEUS_DIR
                                          or /tmp/prometheus-3.1.0.linux-amd64, else SKIP)
"""
import hashlib
import http.server
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

ROOT = os.path.dirname(os.path.abspath(__file__))
HELPER = os.path.abspath(os.path.join(ROOT, "..", "..", "step4", "customer", "site", "titt_site.py"))
PDIR = os.environ.get("PROMETHEUS_DIR", "/tmp/prometheus-3.1.0.linux-amd64")
if not os.path.exists(os.path.join(PDIR, "prometheus")):
    print(f"SKIP: no Prometheus in {PDIR}")
    sys.exit(0)

FAILS = []


def check(cond, what):
    print(("ok   " if cond else "FAIL ") + what, flush=True)
    if not cond:
        FAILS.append(what)


def free_port(host="127.0.0.1"):
    s = socket.socket()
    s.bind((host, 0))
    p = s.getsockname()[1]
    s.close()
    return p


T = tempfile.mkdtemp(prefix="site-setup-")
STATE = os.path.join(T, "hub")
SITE = os.path.join(T, "site")
PROM_DIR = os.path.join(SITE, "etc-prometheus")
for d in (STATE, PROM_DIR, os.path.join(PROM_DIR, "targets"), os.path.join(PROM_DIR, "targets-network")):
    os.makedirs(d, exist_ok=True)

# ---- three fake Windows machines (windows_exporter on 9182) on 127.0.0.2/.3/.4
EXPORTERS = {"127.0.0.2": "SQL-APP", "127.0.0.3": "OFFICE-PC1", "127.0.0.4": "NEWVM"}


class Metrics(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"windows_exporter_build_info 1\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; version=0.0.4")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


for ip in EXPORTERS:
    try:
        srv = http.server.ThreadingHTTPServer((ip, 9182), Metrics)
    except OSError as e:
        print(f"SKIP: can't listen on {ip}:9182 ({e})")
        sys.exit(0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()

# ---- the hub (on 8080 when free, so the helper finds it from remote_write the way a real site does)
def port_free(p):
    s = socket.socket()
    try:
        s.bind(("127.0.0.1", p))
        return True
    except OSError:
        return False
    finally:
        s.close()


WEB = 8080 if port_free(8080) else free_port()
PPORT = free_port()
PAPI = f"http://127.0.0.1:{PPORT}"
with open(os.path.join(STATE, "remote.json"), "w") as f:
    json.dump({"home": {}}, f)
os.environ.update(STATE_DIR=STATE, WEB_PORT=str(WEB), WEB_TLS_PORT=str(free_port()), PROM_URL=PAPI,
                  WEB_PASS="test", REMOTE_CONF=os.path.join(STATE, "remote.json"), HUB_URL=f"http://127.0.0.1:{WEB}")
sys.path.insert(0, os.path.join(ROOT, "..", "app"))
import discovery as D  # noqa: E402

TOKEN = D.token("home")
D._upd("home", lambda s: s.setdefault("added", {}).update(
    {"SQL-APP": {"job": "windows", "address": "127.0.0.2", "role": "server", "ip": "127.0.0.2", "at": time.time(), "by": "test"}}))
# ---- the site's Prometheus, set up the way 16 Dec's home site was
with open(os.path.join(PROM_DIR, "hub_list_token"), "w") as f:
    f.write(TOKEN + "\n")
JSON_MODE = bool(os.environ.get("TITT_TEST_JSON"))
with open(os.path.join(PROM_DIR, "targets", "home-vms.yml"), "w") as f:
    if JSON_MODE:
        f.write(json.dumps([{"targets": ["127.0.0.3:9182"], "labels": {"name": "OFFICE-PC1", "role": "workstation"}},
                            {"targets": ["127.0.0.4:9182"], "labels": {"name": "NEWVM", "role": "workstation"}}], indent=2))
    else:
        f.write('- targets: ["127.0.0.3:9182"]\n  labels: {name: OFFICE-PC1, role: workstation}\n'
                '- targets: ["127.0.0.4:9182"]\n  labels: {name: NEWVM, role: workstation}\n')
CONF = f"""global:
  scrape_interval: 5s
  external_labels: {{customer: home}}
scrape_configs:
  - job_name: prometheus
    static_configs: [{{targets: ["127.0.0.1:{PPORT}"]}}]
  - job_name: Owner-DT
    static_configs:
      - targets: []
  - job_name: windows
    file_sd_configs:
      - files: ["{PROM_DIR}/targets/*.yml"]
    http_sd_configs:
      - url: "http://127.0.0.1:{WEB}/sd/home/windows"
        refresh_interval: 5s
        authorization: {{type: Bearer, credentials_file: {PROM_DIR}/hub_list_token}}
    relabel_configs:
      - source_labels: [name]
        regex: "(.+)"
        target_label: instance
        replacement: "$1"
  - job_name: snmp
    metrics_path: /snmp
    params:
      auth: [draytek]
      module: [if_mib]
    file_sd_configs:
      - files: ["{PROM_DIR}/targets-network/snmp-*.yml"]
remote_write:
  - url: "http://127.0.0.1:{WEB}/api/v1/write"
"""
if JSON_MODE:
    import yaml
    CONF = "# Written by the hub's site installer for home (JSON, as on the Windows site box)\n" + \
        json.dumps(yaml.safe_load(CONF), indent=2)
with open(os.path.join(PROM_DIR, "prometheus.yml"), "w") as f:
    f.write(CONF)
prom = subprocess.Popen([os.path.join(PDIR, "prometheus"), f"--config.file={PROM_DIR}/prometheus.yml",
                         f"--storage.tsdb.path={SITE}/data", f"--web.listen-address=127.0.0.1:{PPORT}",
                         "--web.enable-lifecycle"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def wait_ready():
    for _ in range(60):
        try:
            with urllib.request.urlopen(PAPI + "/-/ready", timeout=2) as r:
                if r.status == 200:
                    return True
        except Exception:
            time.sleep(0.5)
    return False


def site_targets():
    with urllib.request.urlopen(PAPI + "/api/v1/targets?state=active") as r:
        return [(t["labels"].get("job"), t["labels"].get("instance"), t["health"])
                for t in json.loads(r.read())["data"]["activeTargets"]]


def wait_windows(n, up=True, secs=40):
    for _ in range(secs):
        ts = [t for t in site_targets() if t[0] == "windows" and (t[2] == "up" or not up)]
        if len(ts) == n:
            return ts
        time.sleep(1)
    return [t for t in site_targets() if t[0] == "windows"]


check(wait_ready(), "the site's Prometheus starts")
import investigate_web as W  # noqa: E402
import site_setup as S  # noqa: E402

W.patch("_healthtest_after_update", lambda: None)
threading.Thread(target=W.serve, daemon=True).start()
time.sleep(1.5)
ENV = dict(os.environ, TITT_SITE_ETC=os.path.join(SITE, "etc-titt"), TITT_SITE_VAR=os.path.join(SITE, "var"),
           TITT_SITE_OPT=os.path.join(SITE, "opt"), TITT_SITE_UNIT_DIR=os.path.join(SITE, "units"), PROM_DIR=PROM_DIR,
           PROM_API=PAPI, SNMP_UNIT=os.path.join(SITE, "no-snmp-exporter.service"), TITT_SITE_HEALTH_WAIT="6",
           PATH=PDIR + os.pathsep + os.environ["PATH"], **({"TITT_SITE_JSON": "1", "TITT_SITE_PURE_VERIFY": "1"} if JSON_MODE else {}))
os.makedirs(ENV["TITT_SITE_UNIT_DIR"], exist_ok=True)
check(len(wait_windows(3)) == 3, "before: 3 machines checked (1 via the hub's http_sd link, 2 from the hand-written file)")


def run_helper(*args, env=None):
    return subprocess.run([sys.executable, os.path.join(ENV["TITT_SITE_OPT"], "titt_site.py"), "run", *args],
                          env=env or ENV, capture_output=True, text=True, timeout=300)


def prom_yaml():
    import yaml
    with open(os.path.join(PROM_DIR, "prometheus.yml")) as f:
        return yaml.safe_load(f)


def job(name):
    return next((j for j in prom_yaml().get("scrape_configs") or [] if j.get("job_name") == name), None)


# ---- 1. install with the one line the card shows (the hub's install.sh, the site's token)
req = urllib.request.Request(f"http://127.0.0.1:{WEB}/site/v1/home/install.sh", headers={"Authorization": "Bearer wrong"})
try:
    urllib.request.urlopen(req)
    check(False, "a wrong token can't fetch the installer")
except urllib.error.HTTPError as e:
    check(e.code == 403, "a wrong token can't fetch the installer")
req = urllib.request.Request(f"http://127.0.0.1:{WEB}/site/v1/home/install.sh", headers={"Authorization": "Bearer " + TOKEN})
script = urllib.request.urlopen(req).read().decode()
r = subprocess.run(["sh", "-c", script], env=ENV, capture_output=True, text=True, timeout=600)
check(r.returncode == 0 and "TITT-SITE installed" in r.stdout, f"installs from the hub's line: {r.stdout[-300:]} {r.stderr[-500:]}")
if WEB != 8080:     # the helper finds the hub on :8080 from remote_write; point it at this test's port instead
    cfile = os.path.join(ENV["TITT_SITE_ETC"], "config.json")
    c = json.load(open(cfile))
    c["hub"] = f"http://127.0.0.1:{WEB}"
    json.dump(c, open(cfile, "w"))
    run_helper()
check(os.path.exists(os.path.join(ENV["TITT_SITE_UNIT_DIR"], "titt-site.timer")), "the 2-minute timer is installed")
w = job("windows")
check(w and not w.get("http_sd_configs"), "the windows job no longer asks the hub directly (local file instead)")
check(job("Owner-DT") is None, "the empty extra job is removed")
check("system" in (job("snmp") or {}).get("params", {}).get("module", []), "the router job reads uptime too (module system)")
check(S.status("home")[0] in ("fixed", "ok"), f"the hub has the site's report: {S.status('home')}")
check(any(n == "OFFICE-PC1" for n in D.settings("home")["added"]), "the hand-written file's machines are on the hub's list now")

# ---- 2. next pass: the hand-written file is moved aside, every machine once
r = run_helper()
check(r.returncode == 0, f"second pass runs: {r.stdout[-300:]} {r.stderr[-300:]}")
check(not os.path.exists(os.path.join(PROM_DIR, "targets", "home-vms.yml")), "home-vms.yml moved aside (it's on the hub's list)")
check(any(f.startswith("home-vms.yml.") for f in os.listdir(os.path.join(PROM_DIR, "titt-adopted"))), "...kept in titt-adopted")
hub_file = open(os.path.join(PROM_DIR, "targets", "titt-hub.yml")).read()
check(all(n in hub_file for n in EXPORTERS.values()), "the helper's list file has all three machines")
ts = wait_windows(3)
check(sorted(t[1] for t in ts) == ["NEWVM", "SQL-APP", "OFFICE-PC1"], f"Prometheus checks each machine once, by name: {ts}")
if JSON_MODE:
    def is_json(path):
        try:
            json.loads("\n".join(l for l in open(path).read().splitlines() if not l.lstrip().startswith("#")))
            return True
        except ValueError:
            return False
    check(is_json(os.path.join(PROM_DIR, "prometheus.yml")) and is_json(os.path.join(PROM_DIR, "targets", "titt-hub.yml")),
          "JSON mode: the helper keeps prometheus.yml and its list file as JSON")
card = S.card("home", "x")
check("Site setup" in card and ("in sync" in card or "repaired itself" in card), "Customer > Agents card shows the site's state")

# ---- 3. the hub's list emptied without anyone removing anything (16 Dec): the hub puts them back
D._upd("home", lambda s: s.__setitem__("added", {}))
b = S.bundle("home")
names = sorted(m["name"] for m in b["machines"]["windows"])
check(names == ["NEWVM", "SQL-APP", "OFFICE-PC1"], f"an emptied list is put back by the hub: {names}")
check(any(x["op"] == "restored" for x in D.list_history("home")), "...and logged in the machine-list log")

# ---- 4. removed on purpose: the site stops checking it
D.remove("home", "NEWVM", "test")
r = run_helper()
hub_file = open(os.path.join(PROM_DIR, "targets", "titt-hub.yml")).read()
check("NEWVM" not in hub_file and "OFFICE-PC1" in hub_file, "Stop checking on the hub: the site drops just that machine")
check("NEWVM" not in [m["name"] for m in S.bundle("home")["machines"]["windows"]], "the guard doesn't put back a removed machine")

# ---- 5. helper-side: a machine missing from the hub's list (not removed) is kept
sys.path.insert(0, os.path.dirname(HELPER))
os.environ.update(PROM_DIR=PROM_DIR, PROM_API=PAPI)
import importlib  # noqa: E402
TS = importlib.import_module("titt_site")
plan, st = TS.Plan(TS.load_prom()), {}
TS.r_hub_list(plan, {"machines": {"windows": [{"name": "SQL-APP", "address": "127.0.0.2:9182", "role": "server"}]},
                     "removed": ["NEWVM"]}, st)
hub_path = os.path.join(PROM_DIR, "targets", "titt-hub.yml")
txt = plan.files.get(hub_path) or open(hub_path).read()     # unchanged file = nothing to write
check("OFFICE-PC1" in txt and "OFFICE-PC1" in st["kept"], "a machine the hub stopped listing without a removal stays checked")

# ---- 6. promtool refuses: everything is put back, the hub says why; Fix site setup retries
before = open(os.path.join(PROM_DIR, "prometheus.yml")).read()
fake = os.path.join(T, "badtool")
os.makedirs(fake)
with open(os.path.join(fake, "promtool"), "w") as f:
    f.write("#!/bin/sh\necho 'FAILED: test says no'; exit 1\n")
os.chmod(os.path.join(fake, "promtool"), 0o755)
D._upd("home", lambda s: s["added"].update({"NEWVM": {"job": "windows", "address": "127.0.0.4", "role": "workstation",
                                                       "at": time.time(), "by": "test"}}) or s.get("removed", {}).pop("NEWVM", None))
bad_env = dict(ENV, PATH=fake + os.pathsep + ENV["PATH"])
r = run_helper(env=bad_env)
check(r.returncode == 2, f"a refused change ends the pass with an error: {r.stdout[-200:]}")
check(open(os.path.join(PROM_DIR, "prometheus.yml")).read() == before and "NEWVM" not in open(
    os.path.join(PROM_DIR, "targets", "titt-hub.yml")).read(), "...and every file is back as it was")
stt, line = S.status("home")
check(stt == "failed" and "promtool" in line, f"the hub shows it needs a look, and why: {line[:120]}")
r = run_helper()
check("NEWVM" not in open(os.path.join(PROM_DIR, "targets", "titt-hub.yml")).read(),
      "the same failed change isn't retried every 2 minutes")
check("Asked the site" in S.ask_fix("home", "test"), "Fix site setup asks the site to try again")
r = run_helper()
check("NEWVM" in open(os.path.join(PROM_DIR, "targets", "titt-hub.yml")).read() and S.status("home")[0] == "fixed",
      f"...which then works: {S.status('home')}")

# ---- 7. a bundle not signed by the hub is refused
pem = os.path.join(ENV["TITT_SITE_ETC"], "hub.pem")
good = open(pem).read()
subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", os.path.join(T, "k")],
               capture_output=True)
subprocess.run(["openssl", "pkey", "-in", os.path.join(T, "k"), "-pubout", "-out", pem], capture_output=True)
r = run_helper()
check(r.returncode == 1 and "isn't signed" in r.stdout, f"settings signed with another key are refused: {r.stdout[-200:]}")
open(pem, "w").write(good)

# ---- 8. follow(): a renamed PC and one on a new address
D._upd("home", lambda s: s["added"].update({"OLDNAME": {"job": "windows", "address": "10.0.80.19", "role": "workstation",
                                                         "at": time.time(), "by": "test"},
                                             "MOVER": {"job": "windows", "address": "10.0.80.30", "role": "workstation",
                                                       "at": time.time(), "by": "test"}}))


def fake_prom(q, at=None):
    if "monitoring_computer_info" in q:
        return [({"instance": "OLDNAME", "computer": "SPARE-PC"}, 1)]
    if "max_over_time(up" in q:
        return [({"instance": "MOVER"}, 0)]
    if "monitoring_nic_info" in q:
        return [({"instance": "MOVER", "mac": "AA:BB:CC:00:11:22"}, 1)]
    if "ipNetToMediaPhysAddress" in q:
        return [({"ipNetToMediaNetAddress": "10.0.80.173", "ipNetToMediaPhysAddress": "aa:bb:cc:00:11:22"}, 1)]
    return []


S.prom = fake_prom
out = S.follow("home")
added = D.settings("home")["added"]
check("SPARE-PC" in added and "OLDNAME" not in added, f"a PC renamed in Windows is renamed on the list: {out}")
check(added.get("MOVER", {}).get("address") == "10.0.80.173", "a PC that stopped answering is found at its new address (ARP)")
check("OLDNAME" not in [m["name"] for m in S.bundle("home")["machines"]["windows"]], "the guard doesn't bring back the old name")

# ---- 9. the Proxmox host script updates itself (fake pct)
import pve_updates as PU  # noqa: E402
fbin = os.path.join(T, "fakebin")
os.makedirs(fbin)
with open(os.path.join(fbin, "pct"), "w") as f:
    f.write("#!/bin/sh\nexit 0\n")
os.chmod(os.path.join(fbin, "pct"), 0o755)
hs = os.path.join(T, "titt-ct-updates")
SCRIPT = PU.HOST_SCRIPT.replace("PATH=/usr/sbin:", f"PATH={fbin}:/usr/sbin:", 1)    # the script sets its own PATH
with open(hs, "w") as f:
    f.write(SCRIPT)
os.chmod(hs, 0o750)
newer = SCRIPT.replace(f"VER={PU.SCRIPT_VER}\n", f"VER={PU.SCRIPT_VER + 1}\n")
henv = dict(os.environ, PATH=fbin + os.pathsep + os.environ["PATH"])
r = subprocess.run(["bash", hs, "self-update", hashlib.sha256(b"x").hexdigest()], input=newer, env=henv, capture_output=True, text=True)
check(r.stdout.startswith("ERR") and f"VER={PU.SCRIPT_VER}\n" in open(hs).read(), "a damaged script (wrong checksum) is refused")
r = subprocess.run(["bash", hs, "self-update", hashlib.sha256(newer.encode()).hexdigest()], input=newer, env=henv,
                   capture_output=True, text=True)
check(r.stdout.startswith(f"TITT {PU.SCRIPT_VER + 1} ") and f"VER={PU.SCRIPT_VER + 1}\n" in open(hs).read(),
      f"the host script replaces itself with the hub's newer copy: {r.stdout.strip()} {r.stderr.strip()[:200]}")
vms = PU.parse_vms("VM 101 win11 running OFFICE-PC1 10.0.80.12,10.0.80.99\nVM 102 l26 stopped - -\nVM 103 win10 running SQL\n")
check(vms["101"]["ips"] == ["10.0.80.12", "10.0.80.99"] and vms["102"]["host"] == "" and vms["103"]["ips"] == [],
      "VM lines with addresses (script 6) and without (older scripts) both read")

# ---- 10. Extras as forms (hub 2.76.0): phone system, switch and server card, applied by the helper
import extras as EX  # noqa: E402
sbin = os.path.join(T, "fake-systemctl")
os.makedirs(sbin)
with open(os.path.join(sbin, "systemctl"), "w") as f:
    f.write("#!/bin/sh\nexit 0\n")
os.chmod(os.path.join(sbin, "systemctl"), 0o755)
snmp_dir = os.path.join(SITE, "snmp")
os.makedirs(snmp_dir)
open(os.path.join(snmp_dir, "snmp-auth.yml"), "w").write("auths: {}\n")
unit = os.path.join(SITE, "snmp_exporter.service")
open(unit, "w").write(f"[Service]\nExecStart=/usr/local/bin/snmp_exporter --config.file={snmp_dir}/snmp.yml "
                      f"--config.file={snmp_dir}/snmp-auth.yml --web.listen-address=127.0.0.1:9116\n")
XENV = dict(ENV, SNMP_UNIT=unit, SNMP_DIR=snmp_dir, PATH=sbin + os.pathsep + ENV["PATH"])
for q in ({"op": "add-voip", "name": "PHONES", "host": "sip.example.com"},
          {"op": "add-switch", "name": "SW-MAIN", "ip": "192.168.77.5", "community": "s3cret"},
          {"op": "add-bmc", "name": "SQL-APP", "ip": "192.168.77.6", "kind": "dell", "community": "c0mm"}):
    try:
        EX.action("home", q, "test")
    except ValueError as e:
        check(False, f"extras form {q['op']}: {e}")
try:
    EX.action("home", {"op": "add-switch", "name": "SW-OUT", "ip": "8.8.8.8", "community": "x"}, "test")
    check(False, "an extra off the customer's network is refused")
except ValueError:
    check(True, "an extra off the customer's network is refused")
b = S.bundle("home")["extras"]
check(sorted(b["files"]) == ["targets-hardware/SQL-APP.yml", "targets-network/ping-voip-PHONES.yml", "targets-network/switch-SW-MAIN.yml"]
      and sorted(b["snmp"]) == ["snmp-bmc-auth.yml", "snmp-hardware.yml", "snmp-switch-auth.yml", "snmp-switch.yml"],
      "the forms go into the site's signed bundle")
r = run_helper("--force", env=XENV)
check(r.returncode == 0, f"the helper applies the extras: {r.stdout[-400:]} {r.stderr[-300:]}")
check(os.path.exists(os.path.join(PROM_DIR, "targets-network", "ping-voip-PHONES.yml")) and
      os.path.exists(os.path.join(PROM_DIR, "targets-hardware", "SQL-APP.yml")), "target files written")
check(job("snmp_switch") and job("hardware") and PROM_DIR in json.dumps(job("hardware")), "switch and hardware checks added")
ut = open(unit).read()
check("snmp-switch.yml" in ut and "snmp-bmc-auth.yml" in ut and "snmp-hardware.yml" in ut and
      "community: 's3cret'" in open(os.path.join(snmp_dir, "snmp-switch-auth.yml")).read(), "snmp_exporter gets the modules and logins")
EX.action("home", {"op": "remove", "what": "voip", "name": "PHONES"}, "test")
r = run_helper("--force", env=XENV)
check(not os.path.exists(os.path.join(PROM_DIR, "targets-network", "ping-voip-PHONES.yml")) and
      any(f.startswith("ping-voip-PHONES.yml") for f in os.listdir(os.path.join(PROM_DIR, "titt-adopted"))),
      "removed on the hub: the site stops it (file kept aside)")
html = EX.card("home", "x", lambda v: str(v))
check("Server hardware cards" in html and "SW-MAIN" in html and "SQL-APP" in html, "the Extras card lists what's set up")

prom.terminate()
print(f"{len(FAILS)} problems")
shutil.rmtree(T, ignore_errors=True)
sys.exit(1 if FAILS else 0)
