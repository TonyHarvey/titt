"""Installs, updates and stops Loki and Grafana for Settings > Hub upkeep > Logs and dashboards (hub 2.62.0). Runs as root.

hub-logs.path starts hub-logs.service (this script) when the page writes STATE_DIR/logs-setup/request.json:
  on       install Grafana and Loki from Grafana's signed apt repository (apt.grafana.com) if they aren't there, write
           their settings, start hub-loki and hub-grafana, wait until both answer, write status.json "on"
  refresh  write the settings again (retention changed, new dashboards after a hub update) and restart them
  update   apt-get upgrade grafana and loki, then refresh
  off      stop and disable them (the logs stay)
  purge    off, then delete the logs and Grafana's own database
Also:  logs_setup.py --ensure   (upgrade.sh and the Docker start: when logs are on, puts back anything missing, e.g.
the programs after a Docker image rebuild, and refreshes the settings and dashboards). Never raises out: the result is
in status.json and setup.log for the card.

Everything listens on 127.0.0.1 only. The packages' own services (grafana-server, loki) are kept stopped and disabled:
their defaults listen on every address. hub-loki and hub-grafana run as the prometheus user (it exists on every kind of
hub, with a fixed id in Docker), with their settings in /etc/hub-logs (root:prometheus 750) and their data in
/var/lib/hub-logs (Docker: /opt/alert-assistant/logs-data, which is a volume).
"""
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import time
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import safefile  # noqa: E402
import store  # noqa: E402

STATE_DIR = os.environ.get("STATE_DIR", "/var/lib/alert-assistant")
SETUP_DIR = os.path.join(STATE_DIR, "logs-setup")
REQUEST = os.path.join(SETUP_DIR, "request.json")
STATUS = os.path.join(SETUP_DIR, "status.json")
LOG = os.path.join(SETUP_DIR, "setup.log")
SETTINGS = os.path.join(STATE_DIR, "logs.json")
ETC = os.environ.get("HUB_LOGS_ETC", "/etc/hub-logs")
DOCKER = os.path.exists("/opt/hub-docker/hubctl.py")
DATA = os.environ.get("HUB_LOGS_DATA", "/opt/alert-assistant/logs-data" if DOCKER else "/var/lib/hub-logs")
CONFIG_ENV = os.environ.get("HUB_CONFIG_ENV", "/etc/alert-assistant/config.env")
LOKI_BIN = os.environ.get("LOKI_BIN", "/usr/bin/loki")
GRAFANA_HOME = os.environ.get("GRAFANA_HOME", "/usr/share/grafana")
RUN_AS = os.environ.get("HUB_LOGS_USER", "prometheus")
APT_KEY_URL = "https://apt.grafana.com/gpg.key"
APT_LINE = "deb [signed-by=/etc/apt/keyrings/grafana.asc] https://apt.grafana.com stable main\n"
UNITS = ("hub-loki", "hub-grafana")
LOKI_URL = os.environ.get("LOKI_URL", "http://127.0.0.1:3100")
GRAFANA_URL = "http://127.0.0.1:%s" % os.environ.get("GRAFANA_PORT", "3000")
DEFAULT_RETENTION = 30
_status = {}


# ------------------------------------------------------------------ status and log
def say(msg):
    line = time.strftime("%Y-%m-%d %H:%M:%S ") + msg
    print(line, flush=True)
    try:
        with open(LOG, "a") as f:
            f.write(line + "\n")
    except OSError:
        pass


def save(**kw):
    _status.update(kw)
    os.makedirs(SETUP_DIR, exist_ok=True)
    safefile.write_json(STATUS, _status, mode=0o644, indent=1)


def step(msg):
    say(msg)
    save(step=msg)


def run(cmd, check=True, env=None, timeout=900):
    say("$ " + " ".join(cmd))
    r = subprocess.run(cmd, capture_output=True, text=True, env={**os.environ, **(env or {})}, timeout=timeout)
    out = (r.stdout + r.stderr).strip()
    if out:
        say(out[-3000:])
    if check and r.returncode != 0:
        raise RuntimeError(f"{cmd[0]} {cmd[1] if len(cmd) > 1 else ''} failed (exit {r.returncode}): {out[-300:]}")
    return r


def settings():
    try:
        d = store.load(SETTINGS, {}) or {}
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def mem_mb():
    try:
        with open("/proc/meminfo") as f:
            for line in f:
                if line.startswith("MemTotal:"):
                    return int(line.split()[1]) // 1024
    except OSError:
        pass
    return 0


def config_env():
    env = {}
    try:
        for line in open(CONFIG_ENV):
            m = re.match(r"\s*([A-Z_]+)=(.*)", line)
            if m:
                env[m.group(1)] = m.group(2).strip().strip('"').strip("'")
    except OSError:
        pass
    return env


# ------------------------------------------------------------------ programs
def installed():
    return os.access(LOKI_BIN, os.X_OK) and os.access(os.path.join(GRAFANA_HOME, "bin", "grafana"), os.X_OK)


def apt_install(upgrade=False):
    """Grafana's apt repository: signed, and apt keeps both up to date with the rest of the system."""
    env = {"DEBIAN_FRONTEND": "noninteractive"}
    os.makedirs("/etc/apt/keyrings", exist_ok=True)
    if not os.path.exists("/etc/apt/keyrings/grafana.asc"):
        step("Adding Grafana's download site (apt.grafana.com) with its signing key")
        with urllib.request.urlopen(APT_KEY_URL, timeout=60) as r:
            key = r.read()
        if b"BEGIN PGP PUBLIC KEY BLOCK" not in key:
            raise RuntimeError("the key from apt.grafana.com doesn't look like a signing key")
        with open("/etc/apt/keyrings/grafana.asc", "wb") as f:
            f.write(key)
        os.chmod("/etc/apt/keyrings/grafana.asc", 0o644)
    src = "/etc/apt/sources.list.d/grafana.list"
    if not os.path.exists(src) or open(src).read() != APT_LINE:
        with open(src, "w") as f:
            f.write(APT_LINE)
    # the packages start their own services on install (on every address); stop that, ours start later
    prc = "/usr/sbin/policy-rc.d"
    made_prc = not os.path.exists(prc)
    if made_prc:
        with open(prc, "w") as f:
            f.write("#!/bin/sh\nexit 101\n")
        os.chmod(prc, 0o755)
    try:
        step("Downloading the list of packages")
        run(["apt-get", "update", "-qq"], env=env)
        step("Installing Grafana and Loki (a few hundred MB, the slow part)" if not upgrade else "Updating Grafana and Loki")
        run(["apt-get", "install", "-y", "-qq", "-o", "Dpkg::Options::=--force-confold"]
            + (["--only-upgrade"] if upgrade else []) + ["grafana", "loki"], env=env, timeout=1800)
    finally:
        if made_prc:
            os.remove(prc)
    for u in ("grafana-server", "loki"):
        run(["systemctl", "disable", "--now", u], check=False)
    if not installed():
        raise RuntimeError(f"after installing, {LOKI_BIN} or {GRAFANA_HOME}/bin/grafana is missing")


def versions():
    v = {}
    for name, cmd in (("loki", [LOKI_BIN, "--version"]), ("grafana", [os.path.join(GRAFANA_HOME, "bin", "grafana"), "--version"])):
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=30).stdout
            m = re.search(r"version (v?[\d.]+)", out)
            v[name] = m.group(1).lstrip("v") if m else "?"
        except Exception:
            v[name] = "?"
    return v


# ------------------------------------------------------------------ settings files
def loki_yaml(retention_days):
    d = os.path.join(DATA, "loki")
    return f"""# Written by the hub (logs_setup.py). Changes here are replaced: use Settings > Hub upkeep > Logs and dashboards.
auth_enabled: false
server:
  http_listen_address: 127.0.0.1
  http_listen_port: 3100
  grpc_listen_address: 127.0.0.1
  grpc_listen_port: 9096
  log_level: warn
common:
  instance_addr: 127.0.0.1
  path_prefix: {d}
  storage:
    filesystem:
      chunks_directory: {d}/chunks
      rules_directory: {d}/rules
  replication_factor: 1
  ring:
    kvstore:
      store: inmemory
schema_config:
  configs:
    - from: 2024-01-01
      store: tsdb
      object_store: filesystem
      schema: v13
      index:
        prefix: index_
        period: 24h
limits_config:
  retention_period: {int(retention_days) * 24}h
  reject_old_samples: true
  reject_old_samples_max_age: 168h
  ingestion_rate_mb: 8
  ingestion_burst_size_mb: 16
  max_query_series: 5000
  allow_structured_metadata: true
  volume_enabled: true
compactor:
  working_directory: {d}/compactor
  compaction_interval: 10m
  retention_enabled: true
  retention_delete_delay: 2h
  delete_request_store: filesystem
ruler:
  storage:
    type: local
    local:
      directory: {ETC}/loki-rules
  rule_path: {d}/ruler-scratch
  alertmanager_url: http://127.0.0.1:9093
  enable_api: true
  enable_alertmanager_v2: true
pattern_ingester:
  enabled: false
query_range:
  results_cache:
    cache:
      embedded_cache:
        enabled: true
        max_size_mb: 50
analytics:
  reporting_enabled: false
"""


def grafana_ini(admin_pass):
    d = os.path.join(DATA, "grafana")
    return f"""; Written by the hub (logs_setup.py). Changes here are replaced on the next update.
; Grafana is reached through the hub (/grafana/), which signs you in with your hub account (auth.proxy below).
[paths]
data = {d}
logs = {d}/log
plugins = {d}/plugins
provisioning = {ETC}/grafana

[server]
http_addr = 127.0.0.1
http_port = 3000
domain = localhost
root_url = %(protocol)s://%(domain)s:%(http_port)s/grafana/
serve_from_sub_path = true
enable_gzip = true

[analytics]
reporting_enabled = false
check_for_updates = false
check_for_plugin_updates = false
feedback_links_enabled = false

[security]
admin_user = admin
admin_password = {admin_pass}
disable_gravatar = true
cookie_samesite = lax
disable_initial_admin_creation = false

[users]
allow_sign_up = false
allow_org_create = false
auto_assign_org = true
auto_assign_org_role = Admin
home_page = /grafana/d/titt-fleet/

[auth]
disable_login_form = true
disable_signout_menu = true

[auth.anonymous]
enabled = false

[auth.basic]
enabled = false

[auth.proxy]
enabled = true
header_name = X-WEBAUTH-USER
header_property = username
auto_sign_up = true
whitelist = 127.0.0.1, ::1
enable_login_token = false

[live]
max_connections = 0

[news]
news_feed_enabled = false

[unified_alerting]
enabled = false

[plugins]
preinstall_disabled = true

[log]
mode = console
level = warn

[dashboards]
default_home_dashboard_path = {ETC}/dashboards/titt-fleet.json
"""


def datasources(env):
    user = env.get("PROM_USER") or "admin"
    pw = env.get("PROM_PASS", "")
    return {"apiVersion": 1, "datasources": [
        {"name": "Prometheus", "uid": "prometheus", "type": "prometheus", "access": "proxy", "url": "http://127.0.0.1:9090",
         "isDefault": True, "editable": False, "basicAuth": bool(pw), "basicAuthUser": user,
         "secureJsonData": {"basicAuthPassword": pw} if pw else {}, "jsonData": {"timeInterval": "30s"}},
        {"name": "Loki", "uid": "loki", "type": "loki", "access": "proxy", "url": "http://127.0.0.1:3100", "editable": False,
         "jsonData": {"maxLines": 1000}}]}


def write_file(path, text, mode=0o640):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        f.write(text)
    os.chmod(tmp, mode)
    _chown(tmp, "root")
    os.replace(tmp, path)


def _chown(path, owner=None):
    import grp
    import pwd
    try:
        gid = grp.getgrnam(RUN_AS).gr_gid
        uid = pwd.getpwnam(RUN_AS).pw_uid if owner is None else pwd.getpwnam(owner).pw_uid
        os.chown(path, uid, gid)
    except (KeyError, PermissionError):
        pass


def write_settings():
    """All of /etc/hub-logs from the hub's settings: safe to run any time."""
    import grafana_dash
    step("Writing the settings for Loki and Grafana")
    retention = settings().get("retention_days", DEFAULT_RETENTION)
    os.makedirs(ETC, exist_ok=True)
    os.chmod(ETC, 0o750)
    _chown(ETC, "root")
    for sub in ("grafana/datasources", "grafana/dashboards", "grafana/plugins", "grafana/alerting", "dashboards", "loki-rules/fake"):
        p = os.path.join(ETC, sub)
        os.makedirs(p, exist_ok=True)
        os.chmod(p, 0o750)
        _chown(p, "root")
    pw_file = os.path.join(ETC, ".grafana-admin")
    if os.path.exists(pw_file):
        admin = open(pw_file).read().strip()
    else:
        admin = secrets.token_urlsafe(24)       # nobody signs in with it: the hub signs you in
        write_file(pw_file, admin, 0o600)
    write_file(os.path.join(ETC, "loki.yaml"), loki_yaml(retention))
    write_file(os.path.join(ETC, "grafana.ini"), grafana_ini(admin))
    write_file(os.path.join(ETC, "grafana", "datasources", "hub.yaml"), json.dumps(datasources(config_env()), indent=1))
    write_file(os.path.join(ETC, "grafana", "dashboards", "titt.yaml"), json.dumps({"apiVersion": 1, "providers": [
        {"name": "TITT", "folder": "TITT", "type": "file", "disableDeletion": True, "allowUiUpdates": False,
         "updateIntervalSeconds": 60, "options": {"path": os.path.join(ETC, "dashboards")}}]}, indent=1))
    import log_insight     # hub 2.62.0: log-pattern alerts for Loki's ruler (tenant "fake" = no multi-tenancy)
    write_file(os.path.join(ETC, "loki-rules", "fake", "titt.yaml"), log_insight.rules_yaml())
    for path in grafana_dash.write(os.path.join(ETC, "dashboards")):
        os.chmod(path, 0o640)
        _chown(path, "root")
    for sub in ("loki", "grafana"):
        p = os.path.join(DATA, sub)
        os.makedirs(p, exist_ok=True)
    os.chmod(DATA, 0o750)
    for root, dirs, files in os.walk(DATA):
        for n in dirs + files:
            _chown(os.path.join(root, n))
    _chown(DATA)
    return retention


def wait_ready(timeout=240):
    step("Waiting for Loki and Grafana to answer")
    end = time.time() + timeout
    ok = {"loki": False, "grafana": False}
    while time.time() < end and not all(ok.values()):
        for name, url in (("loki", LOKI_URL + "/ready"), ("grafana", GRAFANA_URL + "/api/health")):
            if ok[name]:
                continue
            try:
                with urllib.request.urlopen(url, timeout=5) as r:
                    ok[name] = r.status == 200
            except Exception:
                pass
        time.sleep(3)
    if not all(ok.values()):
        bad = " and ".join(k.title() for k, v in ok.items() if not v)
        tail = run(["journalctl", "-u", "hub-loki" if not ok["loki"] else "hub-grafana", "-n", "30", "--no-pager"], check=False)
        raise RuntimeError(f"{bad} didn't start in {timeout // 60} minutes. {(tail.stdout or '')[-400:]}")


def disk_use():
    try:
        r = subprocess.run(["du", "-sh", DATA], capture_output=True, text=True, timeout=120)
        return r.stdout.split()[0] if r.returncode == 0 else "?"
    except Exception:
        return "?"


def start(restart=False):
    run(["systemctl", "daemon-reload"], check=False)
    for u in UNITS:
        if not os.path.exists(f"/etc/systemd/system/{u}.service"):
            raise RuntimeError(f"{u}.service isn't installed: run the hub upgrade (Update now) first")
        run(["systemctl", "enable", u], check=False)
        run(["systemctl", "restart" if restart else "start", u])


def stop():
    for u in UNITS:
        run(["systemctl", "disable", "--now", u], check=False)


# ------------------------------------------------------------------ requests
def do(op, user=""):
    global _status
    _status = {}
    try:
        with open(STATUS) as f:
            _status = json.load(f)
    except (OSError, ValueError):
        pass
    t0 = time.time()
    save(state="stopping" if op in ("off", "purge") else "installing", op=op, user=user, started=t0, error="",
         mem_mb=mem_mb(), queued="")
    say(f"=== {op} (by {user or 'the hub'})")
    try:
        if op in ("off", "purge"):
            step("Stopping Grafana and Loki")
            stop()
            if op == "purge":
                step("Deleting the logs and Grafana's database")
                for sub in ("loki", "grafana"):
                    shutil.rmtree(os.path.join(DATA, sub), ignore_errors=True)
            save(state="off", step="", finished=time.time(), disk=disk_use() if op == "off" else "0")
            say("=== off")
            return 0
        if op == "update" or not installed():
            apt_install(upgrade=op == "update" and installed())
        days = write_settings()
        step("Starting Loki and Grafana")
        start(restart=op in ("refresh", "update", "ensure"))   # refresh also puts back missing programs (Docker rebuild)
        wait_ready()
        save(state="on", step="", finished=time.time(), versions=versions(), retention_days=days, disk=disk_use())
        say(f"=== on in {int(time.time() - t0)} s")
        return 0
    except Exception as e:
        say(f"!!! {e}")
        save(state="failed", step="", error=str(e)[:600], finished=time.time())
        return 1


def main():
    os.makedirs(SETUP_DIR, exist_ok=True)
    if "--ensure" in sys.argv:
        # upgrade.sh / Docker start: only when the logs were on
        try:
            st = json.load(open(STATUS))
        except (OSError, ValueError):
            return 0
        if st.get("state") != "on":
            return 0
        return do("ensure", "hub upgrade")
    try:
        with open(REQUEST) as f:
            req = json.load(f)
    except (OSError, ValueError):
        return 0
    finally:
        try:
            os.remove(REQUEST)
        except OSError:
            pass
    op = req.get("op", "")
    if op not in ("on", "off", "purge", "refresh", "update"):
        say(f"ignored unknown request {op!r}")
        return 0
    if op in ("refresh", "update") and req.get("was") != "on":
        say(f"{op}: logs and dashboards aren't on, nothing to do")
        return 0
    try:
        if os.path.getsize(LOG) > 2_000_000:
            os.replace(LOG, LOG + ".old")
    except OSError:
        pass
    return do(op, str(req.get("user", ""))[:40])


if __name__ == "__main__":
    sys.exit(main())
