"""Logs and dashboards (hub 2.62.0): the real hub web server over HTTPS, Loki and Grafana.

Uses the real Loki and Grafana when it finds them (LOKI_BIN=/path/to/loki, GRAFANA_HOME=/path/to/share/grafana, or
installed as the hub installs them); otherwise small stand-ins on 127.0.0.1 that speak the same API, so CI without
them still runs every hub-side check. No network beyond 127.0.0.1.

Covers: the settings files logs_setup.py writes (Loki checks its own; Grafana loads the dashboards), the Settings card
and Turn on request, Windows/Linux lines into Loki with the hub's labels, the Linux sender's installer (token, pinned
certificate), log-sender.py's journal filter and its pinned POST, wrong tokens and certificates, the daily cap, the
Machine > Logs tab, and Grafana through the hub's sign-in (user header, refusing changes from other sites).

python3 step3/tests/test_logs.py
"""
import base64
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.abspath(__file__))
APP = os.path.abspath(os.path.join(ROOT, "..", "app"))
STATE = tempfile.mkdtemp(prefix="hub-logs-")
ETC, DATA = os.path.join(STATE, "etc-hub-logs"), os.path.join(STATE, "data")
CERT, KEY = os.path.join(STATE, "hub.crt"), os.path.join(STATE, "hub.key")
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=test hub",
                "-keyout", KEY, "-out", CERT], check=True, capture_output=True)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


LOKI_BIN = os.environ.get("LOKI_BIN") or ("/usr/bin/loki" if os.path.exists("/usr/bin/loki") else "")
GRAFANA_HOME = os.environ.get("GRAFANA_HOME") or ("/usr/share/grafana" if os.path.exists("/usr/share/grafana/bin/grafana") else "")
PORT, TLS = free_port(), free_port()
LOKI_PORT = 3100 if LOKI_BIN else free_port()       # the real Loki's address is fixed in loki.yaml
GRAFANA_PORT = 3000 if GRAFANA_HOME else free_port()
for v in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"):
    os.environ.pop(v, None)
os.environ["NO_PROXY"] = os.environ["no_proxy"] = "127.0.0.1,localhost"
CONFIG_ENV = os.path.join(STATE, "config.env")
with open(CONFIG_ENV, "w") as f:
    f.write("PROM_USER=admin\nPROM_PASS='prom-secret-1'\n")
os.environ.update(STATE_DIR=STATE, CONFIG_DIR=STATE, HUB_TLS_CERT=CERT, HUB_TLS_KEY=KEY, WEB_PORT=str(PORT),
                  WEB_TLS_PORT=str(TLS), PROM_URL="http://127.0.0.1:9", WEB_PASS="test-pass-123",
                  LOKI_URL=f"http://127.0.0.1:{LOKI_PORT}", GRAFANA_PORT=str(GRAFANA_PORT), HUB_LOGS_ETC=ETC,
                  HUB_LOGS_DATA=DATA, HUB_CONFIG_ENV=CONFIG_ENV, HUB_LOGS_USER=__import__("getpass").getuser(),
                  LOKI_BIN=LOKI_BIN or "/nonexistent/loki", GRAFANA_HOME=GRAFANA_HOME or "/nonexistent/grafana")
sys.path.insert(0, APP)

import faulthandler  # noqa: E402
faulthandler.dump_traceback_later(int(os.environ.get("TEST_HANG_S", "0")) or 10**6, exit=True)
import requests  # noqa: E402
import urllib3  # noqa: E402
urllib3.disable_warnings()

import grafana_dash  # noqa: E402
import logs as L  # noqa: E402
import logs_setup as S  # noqa: E402
import investigate_web as W  # noqa: E402

FAILS = []
PROCS = []


def check(cond, what):
    print(("ok   " if cond else "FAIL ") + what)
    if not cond:
        FAILS.append(what)


# ------------------------------------------------------------------ stand-ins (when the real programs aren't here)
class FakeLoki(BaseHTTPRequestHandler):
    lines = []      # (ns, labels, line)

    def log_message(self, *a):
        pass

    def _send(self, code, obj):
        d = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(d)))
        self.end_headers()
        self.wfile.write(d)

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
        if u.path == "/ready":
            return self._send(200, {})
        if u.path == "/loki/api/v1/query_range":
            import re
            expr = q["query"]
            sel = dict(re.findall(r'(\w+)="([^"]*)"', expr.split("}")[0]))
            mach = re.search(r'machine=~"\(\?i\)([^"]*)"', expr)
            lv = re.search(r'level=~"([^"]*)"', expr)
            txt = re.search(r'\|~ "((?:[^"\\]|\\.)*)"\s*$', expr)
            txt_rx = re.compile(txt.group(1).replace('\\"', '"').replace("\\\\", "\\")) if txt else None
            out = {}
            for ns, lab, line in self.lines:
                if any(lab.get(k) != v for k, v in sel.items() if k != "level" or not lv):
                    continue
                if mach and lab["machine"].lower() != mach.group(1).replace("\\\\", "\\").replace("\\-", "-").lower():
                    continue
                if lv and not re.fullmatch(lv.group(1), lab["level"]):
                    continue
                if txt_rx and not txt_rx.search(line):
                    continue
                if not int(q["start"]) <= int(ns) <= int(q["end"]):
                    continue
                out.setdefault(json.dumps(lab, sort_keys=True), []).append([ns, line])
            return self._send(200, {"data": {"result": [{"stream": json.loads(k), "values": v} for k, v in out.items()]}})
        if u.path == "/loki/api/v1/query":
            c = {}
            for _, lab, _ in self.lines:
                c[lab["level"]] = c.get(lab["level"], 0) + 1
            return self._send(200, {"data": {"result": [{"metric": {"level": k}, "value": [0, str(v)]} for k, v in c.items()]}})
        return self._send(404, {})

    def do_POST(self):
        b = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        for s in b["streams"]:
            for ns, line in s["values"]:
                self.lines.append((ns, s["stream"], line))
        self.send_response(204)
        self.end_headers()


class FakeGrafana(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _any(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(n).decode() if n else ""
        d = json.dumps({"path": self.path, "method": self.command, "user": self.headers.get("X-WEBAUTH-USER"),
                        "cookie": self.headers.get("Cookie"), "authz": self.headers.get("Authorization"), "body": body}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(d)))
        self.end_headers()
        self.wfile.write(d)

    do_GET = do_POST = do_PUT = do_DELETE = _any


def serve(handler, port):
    srv = ThreadingHTTPServer(("127.0.0.1", port), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()


def wait_http(url, secs=90):
    end = time.time() + secs
    while time.time() < end:
        try:
            if requests.get(url, timeout=3).status_code == 200:
                return True
        except requests.RequestException:
            pass
        time.sleep(1)
    return False


def datetime_iso(t):
    from datetime import datetime, timezone
    return datetime.fromtimestamp(t - 120, timezone.utc).isoformat().replace("+00:00", "Z")


def main():
    # ---- dashboards
    names = {}
    for name, fn in grafana_dash.BOARDS.items():
        d = fn()
        names[d["uid"]] = d
        ids = [p["id"] for p in d["panels"]]
        cells = set()
        overlap = False
        for p in d["panels"]:
            g = p["gridPos"]
            for x in range(g["x"], g["x"] + g["w"]):
                for y in range(g["y"], g["y"] + g["h"]):
                    overlap |= (x, y) in cells
                    cells.add((x, y))
        check(len(ids) == len(set(ids)) and not overlap and all(p["gridPos"]["x"] + p["gridPos"]["w"] <= 24 for p in d["panels"]),
              f"dashboard {d['uid']}: {len(ids)} panels, unique ids, inside the 24 columns, none on top of another")
        dss = {t["datasource"]["uid"] for p in d["panels"] for t in p.get("targets", [])}
        check(dss <= {"prometheus", "loki"}, f"dashboard {d['uid']} only uses the hub's two data sources")
    check(set(names) == {"titt-fleet", "titt-windows", "titt-linux", "titt-network", "titt-ups", "titt-logs"}, "six TITT dashboards")
    exprs = " ".join(t["expr"] for d in names.values() for p in d["panels"] for t in p.get("targets", []))
    check("windows_cpu_time_seconds_total" in exprs and "monitoring_ups_battery_charge_percent" in exprs and "ifHCInOctets" in exprs,
          "dashboards use the hub's own metric names (windows_exporter, UPS kit, SNMP)")
    check('machine=~"(?i)$machine"' in exprs, "machine dashboards show the same machine's log lines")

    # ---- settings files (logs_setup.py, as the root service writes them)
    os.makedirs(S.SETUP_DIR, exist_ok=True)
    days = S.write_settings()
    check(days == 30, "default: keep logs 30 days")
    ly = open(os.path.join(ETC, "loki.yaml")).read()
    gi = open(os.path.join(ETC, "grafana.ini")).read()
    ds = json.load(open(os.path.join(ETC, "grafana", "datasources", "hub.yaml")))
    check("http_listen_address: 127.0.0.1" in ly and "grpc_listen_address: 127.0.0.1" in ly and "retention_period: 720h" in ly,
          "Loki listens on 127.0.0.1 only and keeps 30 days (720h)")
    check("http_addr = 127.0.0.1" in gi and "[auth.proxy]" in gi and "whitelist = 127.0.0.1" in gi and "disable_login_form = true" in gi
          and "reporting_enabled = false" in gi, "Grafana: 127.0.0.1 only, signed in by the hub's header, no phoning home")
    check(ds["datasources"][0]["secureJsonData"]["basicAuthPassword"] == "prom-secret-1" and ds["datasources"][1]["uid"] == "loki",
          "Grafana gets Prometheus (with the hub's login) and Loki")
    check(oct(os.stat(os.path.join(ETC, "grafana", "datasources", "hub.yaml")).st_mode & 0o777) == "0o640"
          and oct(os.stat(ETC).st_mode & 0o777) == "0o750", "the settings (with the Prometheus password) aren't world-readable")
    check(len([f for f in os.listdir(os.path.join(ETC, "dashboards")) if f.endswith(".json")]) == 6, "six dashboards written for Grafana")
    if LOKI_BIN:
        r = subprocess.run([LOKI_BIN, f"-config.file={ETC}/loki.yaml", "-verify-config"], capture_output=True, text=True)
        check(r.returncode == 0, f"the real Loki accepts loki.yaml {r.stderr[-300:]}")

    # ---- Settings card (off) and Turn on
    W.patch("_healthtest_after_update", lambda: None)
    threading.Thread(target=W.serve, daemon=True).start()
    time.sleep(1.5)
    card = L.card("csrf", W.esc, ["bwl", "home"], W.cust_label, CERT, True)
    check("Turn on logs and dashboards" in card and "badge mute" in card, "off: the card offers Turn on, with a grey 'off' badge")
    msg = L.action({"op": "on", "retention": "14"}, "admin")
    req = json.load(open(L.REQUEST))
    check(req["op"] == "on" and L.retention_days() == 14 and L.status()["state"] == "installing" and "2 to 5 minutes" in msg,
          "Turn on asks the root setup service and remembers 14 days")
    check("refresh content=10" in L.card("csrf", W.esc, ["bwl"], W.cust_label, CERT, True), "while setting up, the card refreshes itself")
    try:
        L.action({"op": "on", "retention": "9999"}, "admin")
        check(False, "an odd retention is refused")
    except ValueError:
        check(True, "an odd retention is refused")
    check(S.loki_yaml(14).count("retention_period: 336h") == 1, "14 days = 336h in Loki")

    # ---- Loki and Grafana up (the real ones, started as the hub-loki / hub-grafana units would)
    S.write_settings()
    if LOKI_BIN:
        PROCS.append(subprocess.Popen([LOKI_BIN, f"-config.file={ETC}/loki.yaml"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        check(wait_http(f"http://127.0.0.1:{LOKI_PORT}/ready", 120), "the real Loki starts with the hub's settings")
    else:
        serve(FakeLoki, LOKI_PORT)
    if GRAFANA_HOME:
        PROCS.append(subprocess.Popen([os.path.join(GRAFANA_HOME, "bin", "grafana"), "server", f"--homepath={GRAFANA_HOME}",
                                       f"--config={ETC}/grafana.ini"], cwd=GRAFANA_HOME, stdout=subprocess.DEVNULL,
                                      stderr=open(os.path.join(STATE, "grafana.err"), "w")))
        check(wait_http(f"http://127.0.0.1:{GRAFANA_PORT}/api/health", 120), "the real Grafana starts with the hub's settings")
    else:
        serve(FakeGrafana, GRAFANA_PORT)
    os.remove(L.REQUEST)
    S._status.clear()
    S.save(state="on", versions={"loki": "test", "grafana": "test"}, finished=time.time())
    check(L.on() and L.loki_ready(), "status 'on' and Loki answers")

    # ---- Windows lines (what /agent/v1/logs will call) and reading them back
    now = time.time()
    kept, refused = L.push("bwl", "PC1", "windows", [
        {"t": now - 60, "level": "error", "log": "System", "msg": "Service Control Manager 7031: The Print Spooler service terminated unexpectedly."},
        {"t": (now - 30) * 1000, "level": "warning", "log": "Application", "msg": "Outlook 1000: add-in slow"},
        {"t": now - 30 * 86400, "level": "error", "log": "System", "msg": "too old"},
        {"t": now - 10, "level": "info", "log": "Security", "msg": ""},
        "not a dict"])
    check((kept, refused) == (2, 3), f"good lines kept; too old, empty and bad ones refused ({kept}, {refused})")
    time.sleep(2 if LOKI_BIN else 0)
    rows = L.machine_lines("bwl", "pc1:9182", 3600, "warning")
    check(len(rows) == 2 and rows[0][1]["customer"] == "bwl" and rows[0][1]["machine"] == "PC1" and rows[0][1]["job"] == "windows",
          f"read back by machine (any case, without :port), newest first, with the hub's labels ({len(rows)})")
    rows = L.machine_lines("bwl", "PC1", 3600, "error")
    check(len(rows) == 1 and "Spooler" in rows[0][2], "level 'errors and worse' leaves out the warning")
    rows = L.machine_lines("bwl", "PC1", 3600, "info", "print spooler")
    check(len(rows) == 1, "words to find: any case")
    check(L.machine_lines("home", "PC1", 3600, "info") == [], "another customer's machine of the same name sees nothing")
    try:
        L.push("bwl", "bad name!", "windows", [{"t": now, "msg": "x"}])
        check(False, "a bad machine name is refused")
    except ValueError:
        check(True, "a bad machine name is refused")

    # ---- the daily cap
    L._used[("home", L._today())] = L.cap_mb() * 1_000_000
    kept, refused = L.push("home", "NAS", "linux", [{"t": now, "msg": "x"}])
    check(kept == 0 and refused == 1 and L.usage("home")[1] == 1, "past the daily cap a customer's lines are refused and counted")
    L._used.pop(("home", L._today()))

    # ---- Machine > Logs tab
    tab = L.logs_tab({"since": "1h", "level": "warning"}, "bwl|PC1:9182", "bwl", "PC1:9182", W.esc)
    check("Print Spooler" in tab and "Outlook" in tab and "badge bad" in tab and "Open in Grafana" in tab and "data-l=Message" in tab,
          "Machine > Logs lists the lines (phone-friendly table) with a Grafana link")
    check("&lt;script&gt;" in L.logs_tab({"q": "<script>"}, "bwl|PC1", "bwl", "PC1", W.esc), "the search box text is escaped")

    # ---- Linux senders: the installer, the pinned POST, wrong token / certificate
    url = f"https://127.0.0.1:{TLS}"
    line = L.install_line("bwl", CERT, url)
    tok = L.token("bwl")
    check("--pinnedpubkey 'sha256//" in line and f"t={tok}" in line, "the install line pins the hub's key and carries the log token")
    pin_arg = line.split("--pinnedpubkey '")[1].split("'")[0]
    r = subprocess.run(["curl", "-fsSk", "--pinnedpubkey", pin_arg, f"{url}/logs/v1/install.sh?c=bwl&t={tok}"], capture_output=True, text=True)
    check(r.returncode == 0 and "titt-logs.service" in r.stdout and tok in r.stdout and "def wanted" in r.stdout,
          f"curl with the pinned key fetches the installer (sender + settings inside) {r.stderr[-200:]}")
    sh = subprocess.run(["sh", "-n"], input=r.stdout, capture_output=True, text=True)
    check(sh.returncode == 0, f"the installer is valid shell {sh.stderr[-200:]}")
    r = subprocess.run(["curl", "-fsSk", "--pinnedpubkey", "sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                        f"{url}/logs/v1/install.sh?c=bwl&t={tok}"], capture_output=True, text=True)
    check(r.returncode != 0 and not r.stdout, "curl refuses a hub with another key (the line can't be pointed elsewhere)")
    r = requests.get(f"{url}/logs/v1/install.sh?c=bwl&t=wrongwrongwrongwrongwrong", verify=False)
    check(r.status_code == 403 and "exit 1" in r.text, "a wrong token gets no installer")
    r = requests.post(f"http://127.0.0.1:{PORT}/logs/v1/push", json={}, headers={"Authorization": f"Bearer bwl.{tok}"})
    check(r.status_code == 403, "plain http is refused (HTTPS only, like the agents)")
    r = requests.post(f"{url}/logs/v1/push", verify=False, json={"machine": "x", "entries": []},
                      headers={"Authorization": "Bearer home." + tok})
    check(r.status_code == 401, "bwl's token doesn't work for another customer")

    # log-sender.py, with the settings the installer writes
    sender_dir = os.path.join(STATE, "sender")
    os.makedirs(sender_dir)
    cfg = r_cfg = json.loads(L.installer("bwl", url).split("<<'TITT_CFG'\n")[1].split("\nTITT_CFG")[0])
    cfg["machine"] = "pve"
    cfgf = os.path.join(sender_dir, "titt-logs.json")
    json.dump(cfg, open(cfgf, "w"))
    env = dict(os.environ, TITT_LOGS_CONF=cfgf, TITT_LOGS_CURSOR=os.path.join(sender_dir, "cursor"))
    sender = os.path.join(APP, "log-sender.py")
    r = subprocess.run([sys.executable, sender, "--test"], env=env, capture_output=True, text=True, timeout=60)
    check(r.returncode == 0 and "took the test line" in r.stdout, f"log-sender.py --test reaches the hub {r.stderr[-300:]}")
    bad = dict(cfg, pin="00" * 32)
    badf = os.path.join(sender_dir, "bad.json")
    json.dump(bad, open(badf, "w"))
    r = subprocess.run([sys.executable, sender, "--test"], env=dict(env, TITT_LOGS_CONF=badf), capture_output=True, text=True, timeout=60)
    check(r.returncode == 1 and "doesn't match" in r.stderr, "log-sender.py won't send to a certificate that isn't the hub's")
    check(r_cfg["url"] == url and r_cfg["customer"] == "bwl", "the installer's settings name the hub address and customer")

    # its journal filter and cursor, with a stand-in journalctl
    import importlib.util
    spec = importlib.util.spec_from_file_location("log_sender", sender)
    LS = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(LS)
    t = int(time.time() * 1e6)
    J = [{"__CURSOR": "c1", "__REALTIME_TIMESTAMP": str(t), "PRIORITY": "6", "SYSLOG_IDENTIFIER": "cron", "MESSAGE": "boring"},
         {"__CURSOR": "c2", "__REALTIME_TIMESTAMP": str(t), "PRIORITY": "3", "SYSLOG_IDENTIFIER": "kernel", "MESSAGE": "ata1: COMRESET failed"},
         {"__CURSOR": "c3", "__REALTIME_TIMESTAMP": str(t), "PRIORITY": "6", "SYSLOG_FACILITY": "10", "SYSLOG_IDENTIFIER": "sshd",
          "SYSLOG_PID": "88", "MESSAGE": "Failed password for root from 203.0.113.9 port 22 ssh2"},
         {"__CURSOR": "c4", "__REALTIME_TIMESTAMP": str(t), "PRIORITY": "6", "SYSLOG_IDENTIFIER": "vzdump", "MESSAGE": "INFO: Finished Backup of VM 101"},
         {"__CURSOR": "c5", "__REALTIME_TIMESTAMP": str(t), "PRIORITY": "5", "SYSLOG_IDENTIFIER": "systemd", "MESSAGE": "nginx.service: Failed with result 'exit-code'.".replace("Failed", "failed")},
         {"__CURSOR": "c6", "__REALTIME_TIMESTAMP": str(t), "PRIORITY": "7", "SYSLOG_IDENTIFIER": "x", "MESSAGE": "debug"},
         {"__CURSOR": "c7", "__REALTIME_TIMESTAMP": str(t), "PRIORITY": "4", "SYSLOG_IDENTIFIER": "app", "MESSAGE": [104, 105, 255]}]
    bindir = os.path.join(sender_dir, "bin")
    os.makedirs(bindir)
    jf = os.path.join(sender_dir, "journal.json")
    with open(jf, "w") as f:
        f.write("\n".join(json.dumps(e) for e in J) + "\n")
    with open(os.path.join(bindir, "journalctl"), "w") as f:
        f.write(f"#!/bin/sh\necho \"$@\" > {sender_dir}/args\ncat {jf}\n")
    os.chmod(os.path.join(bindir, "journalctl"), 0o755)
    old_path = os.environ["PATH"]
    os.environ["PATH"] = bindir + os.pathsep + old_path
    try:
        entries, last, more = LS.read_journal(None)
        args = open(os.path.join(sender_dir, "args")).read()
        check("--since=-1h" in args, "first run starts an hour back")
        msgs = [e["msg"] for e in entries]
        check(len(entries) == 5 and last == "c7" and not more, f"sends errors, sign-in failures, backups and failed units, not chatter ({len(entries)})")
        check("sshd[88]: Failed password" in " ".join(msgs) and entries[1]["level"] == "info" and entries[0]["level"] == "error",
              "lines keep the program name, pid and level")
        check(any(m.startswith("app: hi") for m in msgs), "a non-UTF-8 message is still sent")
        LS.read_journal("c7")
        check("--after-cursor=c7" in open(os.path.join(sender_dir, "args")).read(), "later runs carry on from the cursor")
        LS.CONF = cfgf
        ans = LS.post(cfg, entries)
        check(ans.get("kept") == 5, f"the hub takes the sender's lines ({ans})")
    finally:
        os.environ["PATH"] = old_path
    time.sleep(2 if LOKI_BIN else 0)
    rows = L.query(L.selector("bwl", "pve", "info", "linux"), time.time() - 600, time.time() + 5)
    check(any("COMRESET" in x[2] for x in rows) and all(x[1]["job"] == "linux" and x[1]["customer"] == "bwl" for x in rows),
          "Linux lines are stored as job=linux under the token's customer")
    check(L.senders("bwl").get("pve", {}).get("version") == LS.VERSION, "the card can show which senders are sending")
    card = L.card("csrf", W.esc, ["bwl", "home"], W.cust_label, CERT, True)
    check("badge ok" in card and "Open Grafana" in card and "1 of 1 senders connected" in card and "--pinnedpubkey" in card,
          "on: the card shows Open Grafana, what's coming in and the Linux install lines")

    # ---- Grafana through the hub's sign-in
    auth = {"Authorization": "Basic " + base64.b64encode(b"admin:test-pass-123").decode()}
    r = requests.get(f"{url}/grafana/api/health", verify=False)
    check(r.status_code in (303, 401) or "/login" in r.url, "Grafana isn't reachable without the hub sign-in")
    r = requests.get(f"{url}/grafana/api/user", verify=False, headers={**auth, "X-WEBAUTH-USER": "evil", "Cookie": "titt=abc"})
    if GRAFANA_HOME:
        check(r.status_code == 200 and r.json().get("login") == "admin", f"Grafana signs you in as the hub's user, not a forged header {r.text[:200]}")
        r = requests.get(f"{url}/grafana/api/search?tag=titt", verify=False, headers=auth)
        got = {d["uid"] for d in r.json()} if r.status_code == 200 else set()
        check(got == set(names), f"Grafana loaded the six TITT dashboards ({sorted(got)})")
        r = requests.get(f"{url}/grafana/api/datasources/uid/loki/health", verify=False, headers=auth)
        check(r.status_code == 200 and r.json().get("status") == "OK", f"Grafana reaches Loki {r.text[:200]}")
        r = requests.post(f"{url}/grafana/api/ds/query", verify=False, headers={**auth, "Origin": url}, json={
            "from": str(int((time.time() - 3600) * 1000)), "to": str(int(time.time() * 1000)),
            "queries": [{"refId": "A", "datasource": {"uid": "loki", "type": "loki"}, "expr": '{customer="bwl", machine=~"(?i)pc1"}',
                         "queryType": "range", "maxLines": 50}]})
        frames = r.json().get("results", {}).get("A", {}).get("frames", []) if r.status_code == 200 else []
        check(r.status_code == 200 and "Spooler" in json.dumps(frames), f"a Loki query through Grafana through the hub finds the PC's lines {r.text[:200]}")
        r = requests.get(f"{url}/grafana/", verify=False, headers=auth)
        check(r.status_code == 200 and "/grafana/public/" in r.text, "the Grafana page loads under /grafana/")
    else:
        d = r.json()
        check(d["user"] == "admin" and not d["cookie"] and not d["authz"], "Grafana gets the hub's user, never a forged header or the hub's cookie/password")
    r = requests.post(f"{url}/grafana/api/dashboards/db", verify=False, headers=auth, json={"x": 1})
    check(r.status_code == 403, "a change with no Origin (another site's form) is refused")
    r = requests.post(f"{url}/grafana/api/dashboards/db", verify=False, headers={**auth, "Origin": "https://evil.example"}, json={})
    check(r.status_code == 403, "a change from another site is refused")
    r = requests.delete(f"{url}/grafana/api/dashboards/uid/x", verify=False, headers={**auth, "Origin": url})
    check(r.status_code != 403 and r.status_code != 405, f"DELETE from the hub's own page reaches Grafana ({r.status_code})")
    r = requests.put(f"{url}/settings", verify=False, headers=auth)
    check(r.status_code == 405, "PUT is only for Grafana")

    # ---- what the hub does with the logs (log_insight)
    import log_insight as LI
    red = LI.redact("Failed password for jsmith from 203.0.113.9 port 22; An account failed to log on. Account Name: jsmith "
                    "Account Domain: BRIGHTWELL | BRIGHTWELL\\jsmith mail j.smith@example.org C:\\Users\\jsmith\\AppData password=Hunter2! "
                    "token: abcdefghijklmnopqrstuvwxyz0123456789ABCD S-1-5-21-111-222-333-1001 MAC 00:15:5d:01:02:03 "
                    "{3f2504e0-4f89-11d3-9a0c-0305e82c3301}")
    leaks = [x for x in ("jsmith", "203.0.113.9", "example.org", "Hunter2", "abcdefghijklmnop", "1001", "00:15:5d", "3f2504e0") if x in red]
    check(not leaks, f"cleaned for the AI: no names, addresses, secrets or ids left ({leaks}) {red}")
    check("Failed password" in red and "[ip]" in red and "[user]" in red, "but the meaning stays")
    now = time.time()
    L.push("bwl", "SRV1", "windows", [
        *[{"t": now - 300 + i, "level": "error", "log": "System", "msg": f"Service Control Manager 7031: The Print Spooler service terminated unexpectedly. It has done this {i} time(s)."} for i in range(6)],
        {"t": now - 200, "level": "warning", "log": "Security", "msg": "Microsoft-Windows-Security-Auditing 4625: An account failed to log on. Account Name: bob"},
        {"t": now - 199, "level": "warning", "log": "Security", "msg": "Microsoft-Windows-Security-Auditing 4625: An account failed to log on. Account Name: ann"},
        {"t": now - 100, "level": "error", "log": "Application", "msg": "Application Error 1000: Faulting application name: OUTLOOK.EXE, user C:\\Users\\bob"}])
    time.sleep(2 if LOKI_BIN else 0)
    ai = LI.ai_lines("bwl", "SRV1:9182", now)
    blob = json.dumps(ai)
    check(ai and ai["lines"][0]["times"] == 6 and "Print Spooler" in ai["lines"][0]["message"] and len(ai["lines"]) == 2,
          f"for the AI: the same error 6 times is one line with a count, worst first {blob[:300]}")
    check(ai["security_event_counts"] == {"failed sign-ins": 2} and "bob" not in blob and "ann" not in blob,
          "sign-in events go to the AI as counts only, and no user names")
    L._save_conf(lambda d: d.__setitem__("ai", "off"))
    check(LI.ai_lines("bwl", "SRV1", now) is None, "'Never' on the card: nothing goes to the AI")
    L._save_conf(lambda d: d.__setitem__("ai", "filtered"))
    eh, et = LI.email_block("bwl", "SRV1:9182", W.esc, now, "https://hub:8443")
    check("In its log just before" in eh and "Print Spooler" in eh and "(6 times)" in eh and "tab=logs" in eh and "4625" not in eh,
          "the alert email lists the lines from just before (not the Security ones) with a link to the Logs tab")
    import alert_app
    adv = alert_app.Advice(headline="h", what_is_happening="w", likely_causes=[], fix_now=[], prevent=[], urgency="today", caveats="c")
    alert = {"labels": {"alertname": "WindowsServiceDown", "customer": "bwl", "instance": "SRV1:9182", "severity": "warning"},
             "annotations": {}, "startsAt": datetime_iso(now), "fingerprint": "f"}
    subj, html, text = alert_app.render(alert, adv, False)
    check("In its log just before" in html and "Print Spooler" in text, "alert_app.render puts the log block in the email (HTML and text)")
    seen = {}
    real_ask = alert_app.ask_claude
    alert_app.machine_snapshot = lambda *a, **k: {}          # no Prometheus in this test
    import investigate
    investigate.gather = lambda *a, **k: {}
    alert_app.ask_claude = lambda system, payload, model: (seen.update(payload=payload, system=system), adv)[1]
    try:
        alert_app.analyse(dict(alert, fingerprint="g"))
    finally:
        alert_app.ask_claude = real_ask
    check("recent_log_lines" in seen.get("payload", {}) and "bob" not in json.dumps(seen.get("payload", {})) and "recent_log_lines" in seen.get("system", ""),
          "the AI gets the cleaned log lines with the alert, and is told what they are")

    # did the fix work?
    L.push("bwl", "SRV1", "windows", [{"t": now - 20, "level": "error", "log": "System",
                                       "msg": "Service Control Manager 7031: The Print Spooler service terminated unexpectedly. It has done this 7 time(s)."}])
    time.sleep(2 if LOKI_BIN else 0)
    fixed = now - 250
    r = LI.verify("bwl", "SRV1", fixed, now)
    check(r and r[1] is False and "Still in its log" in r[0] and "Service Control Manager 7031" in r[0], f"errors still after the fix: says so {r}")
    r = LI.verify("bwl", "SRV1", now + 5, now + 400)
    check(r and r[1] is True and "Errors stopped" in r[0], f"no errors since the fix: 'errors stopped' {r}")
    check(LI.verify("bwl", "NOPE", now, now + 60) is None, "nothing logged before: nothing to compare")
    import actions as A
    from datetime import datetime as _dt
    A.audit({"customer": "bwl", "machine": "SRV1:9182", "action": "fix", "fix": "update-agent", "stage": "done", "result": "ok"})
    A.audit({"customer": "bwl", "machine": "SRV1:9182", "action": "fix", "fix": "restart-service", "stage": "done", "result": "ok"})
    t_fix = _dt.fromisoformat(A.audit_tail(1)[0]["time"]).timestamp()
    out = LI.verify_fixes(now=t_fix + 45 * 60)
    out2 = LI.verify_fixes(now=t_fix + 46 * 60)
    chk = [e for e in A.audit_tail(20) if e.get("action") == "fix-check"]
    check(len(out) == 1 and not out2 and chk and chk[-1]["fix"] == "restart-service" and len(chk) == 1,
          f"watchers checks a repair fix once, 30-90 min after, into the activity log; not an agent update {out} {chk[-1:] }")

    # what changed, from the logs
    import pcdiag
    real_changes = pcdiag.changes
    pcdiag.changes = lambda *a, **k: [{"time": "x", "kind": "pc", "what": "from the PC"}]
    rows, src = pcdiag.changes_src("bwl", "SRV1:9182", 48)
    check(src == "pc" and rows[0]["what"] == "from the PC", "a machine with no 'Changes' lines yet (older agent): the hub asks the PC")
    L.push("bwl", "SRV1", "windows", [
        {"t": now - 3000, "level": "info", "log": "Changes", "msg": "MsiInstaller 11707: Product: 7-Zip 24.08 (x64) -- Installation completed successfully."},
        {"t": now - 2000, "level": "info", "log": "Changes", "msg": "Service Control Manager 7045: A service was installed in the system. | Service Name:  EvilSvc"},
        {"t": now - 1000, "level": "critical", "log": "System", "msg": "Microsoft-Windows-Kernel-Power 41: The system has rebooted without cleanly shutting down first."}])
    time.sleep(2 if LOKI_BIN else 0)
    rows, src = pcdiag.changes_src("bwl", "SRV1:9182", 48)
    kinds = [r["kind"] for r in rows if r["kind"] != "hub"]
    check(src == "logs" and kinds == ["installed", "new service", "restart"] and "UNEXPECTED" in rows[-1]["what"] + str(rows),
          f"What changed comes from the stored logs, oldest first, with the hub's kinds {kinds}")
    rows2, src2 = pcdiag.changes_src("bwl", "SRV1:9182", 48, from_pc=True)
    check(src2 == "pc", "'Ask the PC instead' still asks the PC")
    pcdiag.changes = real_changes
    html = pcdiag.render_changes(rows, 48, "", src, "/machine?x&src=pc")
    check("Ask the PC instead" in html and "7-Zip" in html, "and says so, with a way to ask the PC instead")

    # log alerts: the rules, the card and (with the real Loki) the ruler
    y = LI.rules_yaml()
    check(y.count("- alert: Log") == len(LI.RULES) and 'label_replace(' in y and "source: logs" in y, "every log alert gets instance = machine")
    L.action({"op": "settings", "retention": "14", "cap_mb": "300", "rules_form": "1", "ai": "filtered",
              **{"rule_" + r["alert"]: "on" for r in LI.RULES if r["alert"] != "LogAdminGroupChanged"}}, "admin")
    check(L.conf()["rules_off"] == ["LogAdminGroupChanged"] and "LogAdminGroupChanged" not in LI.rules_yaml(), "a log alert unticked on the card is left out")
    card = L.card("csrf", W.esc, ["bwl"], W.cust_label, CERT, True)
    check("Log alerts" in card and "name='rule_LogAdminGroupChanged'>" in card and "Never: log lines stay out of AI" in card,
          "the card has the AI setting and a tick box per log alert")
    if LOKI_BIN:
        bad = []
        for r in LI.RULES:
            q = f'label_replace({r["expr"]}, "instance", "$1", "machine", "(.*)")'
            rr = requests.get(f"http://127.0.0.1:{LOKI_PORT}/loki/api/v1/query", params={"query": q})
            if rr.status_code != 200:
                bad.append((r["alert"], rr.text[:200]))
        check(not bad, f"the real Loki accepts every log alert's query {bad}")
        L.push("bwl", "SRV1", "windows", [{"t": time.time() - 30 + i / 10, "level": "error", "log": "Defender",
                                           "msg": "Microsoft-Windows-Windows Defender 1116: Microsoft Defender Antivirus has detected malware"} for i in range(2)])
        time.sleep(2)
        rr = requests.get(f"http://127.0.0.1:{LOKI_PORT}/loki/api/v1/query", params={"query": 'label_replace(' + next(
            r["expr"] for r in LI.RULES if r["alert"] == "LogDefenderThreat") + ', "instance", "$1", "machine", "(.*)")'})
        res = rr.json()["data"]["result"]
        check(res and res[0]["metric"].get("instance") == "SRV1" and res[0]["metric"].get("customer") == "bwl",
              f"a Defender detection makes LogDefenderThreat fire for bwl / SRV1 {res}")

    # ---- turning off
    L.action({"op": "off"}, "admin")
    check(json.load(open(L.REQUEST))["op"] == "off" and L.status()["state"] == "stopping", "Turn off asks the root service")
    S._status.clear()
    S.save(state="off")
    r = requests.get(f"{url}/grafana/", verify=False, headers=auth, allow_redirects=False)
    check(r.status_code == 303 and "#logs" in r.headers.get("Location", ""), "with logs off, /grafana/ goes to the card")
    try:
        L.push("bwl", "PC1", "windows", [{"t": now, "msg": "x"}])
        check(False, "with logs off, lines are refused")
    except L.LogsError:
        check(True, "with logs off, lines are refused")
    check("isn't keeping logs yet" in L.logs_tab({}, "bwl|PC1", "bwl", "PC1", W.esc), "with logs off, the Logs tab says how to turn it on")


try:
    main()
finally:
    for p in PROCS:
        p.terminate()
    for p in PROCS:
        try:
            p.wait(20)
        except subprocess.TimeoutExpired:
            p.kill()
    if os.path.exists(os.path.join(STATE, "grafana.err")) and FAILS:
        print(open(os.path.join(STATE, "grafana.err")).read()[-2000:])
    shutil.rmtree(STATE, ignore_errors=True)
print(f"\n{len(FAILS)} failed" if FAILS else "\nall passed")
sys.exit(1 if FAILS else 0)
