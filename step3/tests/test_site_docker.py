"""The Docker site box (hub 2.77.0), for real: the hub's script runs as root on this machine, writes its folder, and
`docker compose` starts Prometheus, the checks, SNMP, node exporter and the site helper. Then:

* Prometheus sends to the "hub" (a stand-in Prometheus on 127.0.0.2:9090 that counts remote writes),
* the site helper fetches the hub's signed bundle, runs a pass and reports back to the real hub web server (:8080),
* the helper restarts snmp_exporter the Docker way (data/ctl/snmp.restart, picked up by run.sh),
* a second run of the same script keeps the data and the helper's prometheus.yml.

Runs in LAN mode (no VPN): the WireGuard image needs Alpine's package mirror, which a test machine may not reach.
Needs docker with compose 2, the images (prom/prometheus:v3.1.0, prom/blackbox-exporter:v0.25.0,
prom/snmp-exporter:v0.28.0, prom/node-exporter:v1.8.2, python:3.12-alpine), root, and ports 8080, 9090, 9100, 9115,
9116, 8444 free. Skips otherwise.

sudo python3 step3/tests/test_site_docker.py
"""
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
FAILS = []


def check(cond, what):
    print(("ok   " if cond else "FAIL ") + what, flush=True)
    if not cond:
        FAILS.append(what)


def skip(why):
    print("SKIP: " + why)
    sys.exit(0)


def port_free(p, host="127.0.0.1"):
    s = socket.socket()
    try:
        s.bind((host, p))
        return True
    except OSError:
        return False
    finally:
        s.close()


if os.geteuid() != 0:
    skip("run as root (the script refuses otherwise)")
if not shutil.which("docker") or subprocess.run(["docker", "info"], capture_output=True).returncode != 0:
    skip("needs a running docker")
if subprocess.run(["docker", "compose", "version"], capture_output=True).returncode != 0:
    skip("needs docker compose 2")
sys.path.insert(0, os.path.join(ROOT, "..", "app"))
import site_docker as SD  # noqa: E402
for img in (SD.PROM_IMAGE, SD.BLACKBOX_IMAGE, SD.SNMP_IMAGE, SD.NODE_IMAGE, SD.PYTHON_IMAGE):
    if subprocess.run(["docker", "image", "inspect", img], capture_output=True).returncode != 0:
        skip(f"needs the image {img} (docker pull {img})")
if subprocess.run(["docker", "ps", "-q", "--filter", "name=titt-"], capture_output=True, text=True).stdout.strip():
    skip("titt-* containers are already running here")
for p in (8080, 9090, 9100, 9115, 9116, 8444):
    if not port_free(p):
        skip(f"port {p} is in use")

T = tempfile.mkdtemp(prefix="site-docker-")
STATE = os.path.join(T, "state")
ETC = os.path.join(T, "etc")
BOX = os.path.join(T, "box")
for d in (STATE, ETC):
    os.makedirs(d)
with open(os.path.join(ETC, "remote.json"), "w") as f:
    json.dump({"acme-dental": {"subnet_prefix": ["192.0.2."]}}, f)
HUB = "127.0.0.2"
WRITES = {"n": 0, "who": set()}


class HubProm(http.server.BaseHTTPRequestHandler):
    """The hub's Prometheus: empty answers to queries, counts remote writes, checks the site's login is sent."""
    def do_GET(self):
        body = (b'{"status":"success","data":{"version":"3.1.0"}}' if "buildinfo" in self.path else
                b'{"status":"success","data":{"resultType":"vector","result":[]}}')
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(n)
        if self.path.startswith("/api/v1/write"):
            WRITES["n"] += 1
            WRITES["who"].add(self.headers.get("Authorization", "")[:6])
            self.send_response(204)
            self.end_headers()
            return
        self.do_GET()

    def log_message(self, *a):
        pass


PROMSRV = http.server.ThreadingHTTPServer((HUB, 9090), HubProm)
threading.Thread(target=PROMSRV.serve_forever, daemon=True).start()
os.environ.update(STATE_DIR=STATE, WEB_PORT="8080", WEB_TLS_PORT="0", PROM_URL=f"http://{HUB}:9090", WEB_PASS="test",
                  REMOTE_CONF=os.path.join(ETC, "remote.json"), HUB_URL="http://127.0.0.1:8080")
import onboard as O  # noqa: E402
import investigate_web as W  # noqa: E402
import discovery as D  # noqa: E402
import site_setup as S  # noqa: E402
import site_install as SI  # noqa: E402
W.patch("_healthtest_after_update", lambda: None)
threading.Thread(target=W.serve, daemon=True).start()
time.sleep(1.5)

CUST = "acme-dental"
TOKEN = D.token(CUST)
installer = "\n".join(f"{k}={O._sh(v)}" for k, v in {
    "CUST": CUST, "LABEL": "Acme Dental", "MODE": "lan", "HUB": HUB, "PASS": "sitepass", "TOKEN": TOKEN,
    "VPN_IP": "", "WG_KEY": "", "HUB_PUB": "", "ENDPOINT": "", "EXPIRES": str(int(time.time()) + 3600)}.items())
script = SD.docker_script(CUST, installer + '\n[ "$(id -u)" = 0 ]\n')
sp = os.path.join(T, "docker-site.sh")
with open(sp, "w") as f:
    f.write(script)


def compose(*args):
    return subprocess.run(["docker", "compose", "-p", "titt-site"] + list(args), cwd=BOX, capture_output=True, text=True)


def logs(c, n=15):
    return subprocess.run(["docker", "logs", "--tail", str(n), c], capture_output=True, text=True).stdout[-1500:] + \
        subprocess.run(["docker", "logs", "--tail", str(n), c], capture_output=True, text=True).stderr[-1500:]


try:
    t0 = time.time()
    r = subprocess.run(["bash", sp], env=dict(os.environ, TITT_DIR=BOX), capture_output=True, text=True, timeout=900)
    print(r.stdout[-3000:], r.stderr[-1500:])
    check(r.returncode == 0 and "All done" in r.stdout, f"the script runs to the end ({int(time.time() - t0)} s)")
    check("Prometheus running" in r.stdout and "sending to the hub" in r.stdout, "Prometheus answers and the hub takes its login")
    ps = subprocess.run(["docker", "ps", "--format", "{{.Names}}"], capture_output=True, text=True).stdout.split()
    want = {"titt-prometheus", "titt-probes", "titt-snmp", "titt-node", "titt-helper"}
    check(want <= set(ps) and "titt-wg" not in ps, f"containers running: {sorted(n for n in ps if n.startswith('titt-'))}")
    st = os.stat(os.path.join(BOX, "data", "prometheus", "hub_password"))
    check(oct(st.st_mode & 0o777) == "0o600" and open(os.path.join(BOX, "data", "prometheus", "hub_password")).read() == "sitepass",
          "hub password written, only root can read it")
    pr = SI.progress(CUST).get("stages") or {}
    check({"vpn", "prometheus", "done"} <= set(pr), f"the hub saw each stage: {sorted(pr)}")
    # Prometheus sends to the hub
    for _ in range(40):
        if WRITES["n"]:
            break
        time.sleep(2)
    check(WRITES["n"] > 0 and "Basic " in WRITES["who"], f"Prometheus sends to the hub with the site's login ({WRITES['n']} writes)")

    def targets():
        with urllib.request.urlopen("http://127.0.0.1:9090/api/v1/targets", timeout=10) as rr:
            return json.loads(rr.read())["data"]["activeTargets"]
    up = {}
    for _ in range(30):
        try:
            up = {(t["labels"].get("job"), t["labels"].get("instance")): t["health"] for t in targets()}
        except Exception:
            pass
        if up.get(("linux", f"monitoring-{CUST}")) == "up" and up.get(("prometheus", "127.0.0.1:9090")) == "up":
            break
        time.sleep(3)
    check(up.get(("linux", f"monitoring-{CUST}")) == "up", f"the box's own health (node exporter) is scraped: {up}")
    # the site helper: one pass against the real hub, report back
    rep = {}
    for _ in range(60):
        rep = S.get(CUST).get("report") or {}
        if rep:
            break
        time.sleep(3)
    check(bool(rep), "the site helper fetched the signed bundle and reported to the hub" +
          ("" if rep else "\n" + logs("titt-helper")))
    check(rep.get("helper") == "1.3.0" and rep.get("promtool") and rep.get("prometheus", "").startswith("3.") and rep.get("ready"),
          f"report: helper {rep.get('helper')}, promtool {rep.get('promtool')}, Prometheus {rep.get('prometheus')}")
    check((rep.get("snmp_exporter") or {}).get("installed") and (rep.get("snmp_exporter") or {}).get("active"),
          f"the helper sees snmp_exporter running: {rep.get('snmp_exporter')}")
    check(rep.get("ok") in (None, True), f"the helper's pass worked: {rep.get('why')} {rep.get('applied')}")
    # the Docker way to restart snmp_exporter
    pid_before = subprocess.run(["docker", "exec", "titt-snmp", "pidof", "snmp_exporter"], capture_output=True, text=True).stdout.strip()
    r = subprocess.run(["docker", "exec", "titt-helper", "python", "-c",
                        "import sys; sys.path.insert(0, '/titt/helper'); import titt_site as t; "
                        "print(t.svc('restart', 'snmp'), t.svc('is-active', 'snmp'), t.svc('is-active', 'prometheus'))"],
                       capture_output=True, text=True, timeout=120)
    pid_after = subprocess.run(["docker", "exec", "titt-snmp", "pidof", "snmp_exporter"], capture_output=True, text=True).stdout.strip()
    check(r.stdout.split() == ["True", "True", "True"] and pid_before and pid_after and pid_before != pid_after,
          f"the helper restarts snmp_exporter through run.sh ({pid_before} -> {pid_after}) {r.stdout.strip()} {r.stderr[-300:]}")
    # snmp_exporter picks up a changed command line by itself (what extras do)
    args = os.path.join(BOX, "data", "snmp", "args")
    a0 = open(args).read()
    open(args, "w").write(a0.replace("--web.listen", "--log.level=debug --web.listen"))
    time.sleep(8)
    ps_line = subprocess.run(["docker", "exec", "titt-snmp", "ps"], capture_output=True, text=True).stdout
    check("--log.level=debug" in ps_line, "snmp_exporter restarts with a changed command line")
    open(args, "w").write(a0)
    # prometheus.yml: the helper's changes survive pasting the line again
    cfgp = os.path.join(BOX, "data", "prometheus", "prometheus.yml")
    with open(cfgp, "a") as f:
        f.write("\n")
    mark = open(cfgp).read()
    r = subprocess.run(["bash", sp], env=dict(os.environ, TITT_DIR=BOX), capture_output=True, text=True, timeout=600)
    check(r.returncode == 0 and open(cfgp).read() == mark, "pasting again keeps the helper's prometheus.yml" + r.stdout[-500:])
    check(os.path.isdir(os.path.join(BOX, "data", "prometheus", "data", "wal")), "Prometheus' data is kept in the folder")
finally:
    if os.path.exists(os.path.join(BOX, "docker-compose.yml")):
        compose("down", "--remove-orphans", "-t", "5")
    subprocess.run(["docker", "image", "rm", "-f", "titt-site-helper:local"], capture_output=True)
    PROMSRV.shutdown()
    shutil.rmtree(T, ignore_errors=True)
print(f"{len(FAILS)} problems" + (": " + "; ".join(FAILS) if FAILS else ""))
sys.exit(1 if FAILS else 0)
