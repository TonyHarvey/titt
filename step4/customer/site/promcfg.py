#!/usr/bin/env python3
"""Small, safe edits to a site's /etc/prometheus/prometheus.yml (hub 2.16.0).

  promcfg.py label customer home                 set global.external_labels.customer
  promcfg.py remote-write URL USER PASSFILE      add a remote_write to the hub (skipped if that URL is there)
  promcfg.py add-jobs FILE.yml                   add the scrape jobs in FILE whose job_name isn't there yet
  promcfg.py has-job NAME                        exit 0 if the job exists
  promcfg.py pve-multi                           let the "pve" job read more than one Proxmox host (hub 2.47.3)
  promcfg.py agent-on | agent-off | agent-status  Prometheus agent mode (only forwards to the hub; hub 2.23.0)
  promcfg.py hub-list TOKENFILE                  also check the machines the hub added (http_sd; hub 2.25.0)

Every change: a timestamped backup first, then "promtool check config"; if that fails the old file is put
back. Then Prometheus is reloaded. Note: comments in prometheus.yml are not kept (the backup has them).
"""
import os
import shutil
import subprocess
import sys
import time

try:
    import yaml
except ImportError:
    sys.exit("Needs python3-yaml:  apt install -y python3-yaml")

CONF = os.environ.get("PROM_CONF", "/etc/prometheus/prometheus.yml")


def promtool():
    """promtool isn't always on PATH (e.g. Prometheus installed from the release tarball into /opt or /usr/local)."""
    import glob
    p = shutil.which("promtool")
    if p:
        return p
    for pat in ("/usr/local/bin/promtool", "/usr/bin/promtool", "/opt/prometheus*/promtool", "/opt/*/promtool",
                "/usr/local/prometheus*/promtool", "/usr/local/*/promtool"):
        for f in glob.glob(pat):
            if os.access(f, os.X_OK):
                return f
    try:   # next to the prometheus binary the service runs
        out = subprocess.run(["systemctl", "cat", "prometheus"], capture_output=True, text=True).stdout
        for line in out.splitlines():
            if line.strip().startswith("ExecStart="):
                f = os.path.join(os.path.dirname(line.split("=", 1)[1].split()[0].lstrip("-@")), "promtool")
                if os.access(f, os.X_OK):
                    return f
    except Exception:
        pass
    sys.exit("!! promtool not found. Find it with:  find / -name promtool -type f 2>/dev/null  then link it:\n"
             "   ln -s <that path> /usr/local/bin/promtool   and run this again. Nothing was changed.")


UNIT_DROPIN = "/etc/systemd/system/prometheus.service.d/agent-mode.conf"
REMOVED = "/etc/prometheus/agent-mode-removed.yml"


def agent_mode():
    """True if this Prometheus runs with --agent (forwards to the hub, keeps no database of its own)."""
    try:
        out = subprocess.run(["systemctl", "cat", "prometheus"], capture_output=True, text=True).stdout
    except Exception:
        return False
    return any(l.strip().startswith("ExecStart=") and " --agent" in l for l in out.splitlines())


def _exec_start():
    out = subprocess.run(["systemctl", "show", "prometheus", "-p", "ExecStart", "--value"], capture_output=True, text=True).stdout
    # "{ path=/usr/local/bin/prometheus ; argv[]=/usr/local/bin/prometheus --config.file=... ; ... }"
    if "argv[]=" in out:
        return out.split("argv[]=", 1)[1].split(" ;", 1)[0].strip()
    return out.strip()


def _active():
    time.sleep(4)
    return subprocess.run(["systemctl", "is-active", "--quiet", "prometheus"]).returncode == 0


def agent_on(cfg):
    if agent_mode():
        print(">> Already in agent mode.")
        return
    if not cfg.get("remote_write"):
        sys.exit("!! This Prometheus doesn't send to the hub (no remote_write), so agent mode would lose everything. "
                 "Run site/connect-hub.sh first. Nothing changed.")
    cmd = _exec_start()
    if not cmd:
        sys.exit("!! Couldn't read the prometheus service's command line. Nothing changed.")
    ver = subprocess.run([cmd.split()[0], "--version"], capture_output=True, text=True)
    m = __import__("re").search(r"version (\d+)\.(\d+)", ver.stdout + ver.stderr)
    if m and (int(m.group(1)), int(m.group(2))) < (2, 32):
        sys.exit("!! Agent mode needs Prometheus 2.32 or newer. Nothing changed.")
    removed = {k: cfg.pop(k) for k in ("rule_files", "alerting") if k in cfg}
    tool = promtool()
    tmp = CONF + ".agent-test"
    with open(tmp, "w") as f:
        yaml.safe_dump(cfg, f, sort_keys=False, default_flow_style=False, width=1000)
    chk = subprocess.run([tool, "check", "config", "--agent", tmp], capture_output=True, text=True)
    os.remove(tmp)
    if chk.returncode != 0:
        sys.exit("!! promtool says the config won't work in agent mode, nothing changed:\n" + chk.stdout + chk.stderr)
    with open(REMOVED, "w") as f:
        yaml.safe_dump(removed, f, sort_keys=False)
    tsdb = next((a.split("=", 1)[1].strip("'\"") for a in cmd.split() if a.startswith("--storage.tsdb.path=")), "")
    if not tsdb:       # default: ./data next to the service's working directory
        wd = subprocess.run(["systemctl", "show", "prometheus", "-p", "WorkingDirectory", "--value"], capture_output=True, text=True).stdout.strip()
        tsdb = os.path.join(wd if wd and wd != "!" else "/", "data")
    agent_dir = tsdb.rstrip("/") + "-agent"
    args = [a for a in cmd.split() if not a.startswith("--storage.tsdb.")]
    args += ["--agent", f"--storage.agent.path={agent_dir}"]
    os.makedirs(agent_dir, exist_ok=True)
    try:
        st = os.stat(tsdb if os.path.exists(tsdb) else os.path.dirname(tsdb.rstrip("/")))
        os.chown(agent_dir, st.st_uid, st.st_gid)
    except OSError:
        pass
    if removed:
        save(cfg, "agent mode: local rules/alerting off (the hub does alerting)")
    os.makedirs(os.path.dirname(UNIT_DROPIN), exist_ok=True)
    with open(UNIT_DROPIN, "w") as f:
        f.write("# Added by promcfg.py agent-on: forward to the hub only, no local database. Undo: promcfg.py agent-off\n"
                "[Service]\nExecStart=\nExecStart=" + " ".join(args) + "\n")
    subprocess.run(["systemctl", "daemon-reload"])
    subprocess.run(["systemctl", "restart", "prometheus"])
    if not _active():
        print(subprocess.run(["journalctl", "-u", "prometheus", "-n", "20", "--no-pager"], capture_output=True, text=True).stdout)
        print("!! Prometheus didn't start in agent mode; putting it back.")
        agent_off(load(), quiet=True)
        sys.exit(1)
    print(">> Agent mode on: Prometheus now only forwards to the hub (much less memory and disk).")
    print(f"   Its working data is in {agent_dir}. The old database ({tsdb}) is left alone; once the hub has shown")
    print("   this site's data for a day, you can delete that folder to free the space.")


def agent_off(cfg, quiet=False):
    if os.path.exists(UNIT_DROPIN):
        os.remove(UNIT_DROPIN)
    if os.path.exists(REMOVED):
        with open(REMOVED) as f:
            removed = yaml.safe_load(f) or {}
        changed = False
        for k, v in removed.items():
            if k not in cfg:
                cfg[k] = v
                changed = True
        os.remove(REMOVED)
        subprocess.run(["systemctl", "daemon-reload"])
        if changed:
            save(cfg, "agent mode off: local rules/alerting back")
    subprocess.run(["systemctl", "daemon-reload"])
    subprocess.run(["systemctl", "restart", "prometheus"])
    ok = _active()
    if not quiet:
        print(">> Agent mode off: normal Prometheus again." if ok else "!! Prometheus didn't start: journalctl -u prometheus -n 30")


def load():
    with open(CONF) as f:
        return yaml.safe_load(f) or {}


def save(cfg, what):
    tool = promtool()          # before touching anything
    orig = CONF + ".before-promcfg"          # the very first version, comments and all, kept for good
    if not os.path.exists(orig):
        shutil.copy2(CONF, orig)
    bak, n = f"{CONF}.bak-{time.strftime('%Y%m%d-%H%M%S')}", 1
    while os.path.exists(bak):
        bak, n = f"{CONF}.bak-{time.strftime('%Y%m%d-%H%M%S')}-{n}", n + 1
    shutil.copy2(CONF, bak)
    tmp = CONF + ".new"
    with open(tmp, "w") as f:
        f.write(f"# Edited by promcfg.py ({what}) {time.strftime('%Y-%m-%d %H:%M')}. Previous version: {bak}\n")
        yaml.safe_dump(cfg, f, sort_keys=False, default_flow_style=False, width=1000)
    shutil.copymode(CONF, tmp)
    try:
        st = os.stat(CONF)
        os.chown(tmp, st.st_uid, st.st_gid)
    except OSError:
        pass
    os.replace(tmp, CONF)
    chk = subprocess.run([tool, "check", "config"] + (["--agent"] if agent_mode() else []) + [CONF], capture_output=True, text=True)
    if chk.returncode != 0:
        shutil.copy2(bak, CONF)
        sys.exit("!! promtool didn't accept the change, so the old prometheus.yml is back:\n" + chk.stdout + chk.stderr)
    if subprocess.run(["systemctl", "reload", "prometheus"], capture_output=True).returncode != 0:
        subprocess.run(["systemctl", "restart", "prometheus"])
    print(f">> prometheus.yml updated ({what}). Backup: {bak}")


NAME_RELABEL = {"source_labels": ["name"], "regex": "(.+)", "target_label": "instance", "replacement": "$1"}


def hub_list(cfg, tokfile):
    """Add the hub's machine list (http_sd) to the windows and linux jobs. The hub address comes from the
    remote_write URL, the customer from external_labels."""
    from urllib.parse import urlparse
    cust = ((cfg.get("global") or {}).get("external_labels") or {}).get("customer", "")
    hubs = [urlparse(r.get("url", "")).hostname for r in cfg.get("remote_write") or [] if "/api/v1/write" in r.get("url", "")]
    if not cust or not hubs:
        sys.exit("!! This Prometheus isn't connected to the hub yet (no customer label / remote_write). Run connect-hub.sh first.")
    here = os.path.dirname(os.path.abspath(__file__))
    sc = cfg.get("scrape_configs") or []
    have = {j.get("job_name") for j in sc}
    with open(os.path.join(here, "jobs-linux.yml")) as f:
        for j in yaml.safe_load(f) or []:
            if j.get("job_name") not in have:
                sc.append(j)
    with open(os.path.join(here, "jobs-windows.yml")) as f:
        for j in yaml.safe_load(f) or []:
            if j.get("job_name") not in have:
                sc.append(j)
    changed = []
    for j in sc:
        job = j.get("job_name")
        if job not in ("windows", "linux"):
            continue
        url = f"http://{hubs[0]}:8080/sd/{cust}/{job}"
        hs = j.setdefault("http_sd_configs", [])
        if not any(h.get("url") == url for h in hs):
            hs.append({"url": url, "refresh_interval": "5m",
                       "authorization": {"type": "Bearer", "credentials_file": tokfile}})
            changed.append(job)
        rl = j.setdefault("relabel_configs", [])
        if not any(r.get("source_labels") == ["name"] and r.get("target_label") == "instance" for r in rl):
            rl.append(dict(NAME_RELABEL))
    cfg["scrape_configs"] = sc
    if not changed:
        print(">> already checking the hub's machine list")
        return
    save(cfg, "hub machine list for " + ", ".join(changed))


def main(argv):
    if len(argv) < 2:
        sys.exit(__doc__)
    cmd, args = argv[1], argv[2:]
    cfg = load()
    if cmd == "has-job":
        names = {j.get("job_name") for j in cfg.get("scrape_configs") or []}
        sys.exit(0 if args[0] in names else 1)
    if cmd == "label":
        key, val = args
        g = cfg.setdefault("global", {}) or {}
        cfg["global"] = g
        el = g.setdefault("external_labels", {}) or {}
        g["external_labels"] = el
        if el.get(key) == val:
            print(f">> external label {key}={val} already set")
            return
        if el.get(key):
            print(f"!! changing external label {key} from {el[key]!r} to {val!r}")
        el[key] = val
        save(cfg, f"label {key}={val}")
    elif cmd == "remote-write":
        url, user, pfile = args
        rw = cfg.get("remote_write") or []
        if any(r.get("url") == url for r in rw):
            print(f">> remote_write to {url} already there")
            return
        rw.append({"url": url, "basic_auth": {"username": user, "password_file": pfile},
                   "queue_config": {"max_samples_per_send": 2000}})
        cfg["remote_write"] = rw
        save(cfg, f"remote_write {url}")
    elif cmd == "add-jobs":
        with open(args[0]) as f:
            jobs = yaml.safe_load(f) or []
        sc = cfg.get("scrape_configs") or []
        have = {j.get("job_name") for j in sc}
        new = [j for j in jobs if j.get("job_name") not in have]
        for j in jobs:
            if j.get("job_name") in have:
                print(f">> job {j['job_name']!r} already there (left as it is)")
        if not new:
            return
        cfg["scrape_configs"] = sc + new
        save(cfg, "jobs " + ", ".join(j["job_name"] for j in new))
    elif cmd == "pve-multi":
        # Each standalone Proxmox host has its own API token, kept as its own module in /etc/prometheus/pve.yml.
        # A target with a pve_module label is scraped with ?module=<that>; targets without one keep "default".
        job = next((j for j in cfg.get("scrape_configs") or [] if j.get("job_name") == "pve"), None)
        if job is None:
            sys.exit("!! no \"pve\" job in prometheus.yml")
        rl = job.get("relabel_configs") or []
        if any(r.get("source_labels") == ["pve_module"] for r in rl):
            print(">> pve job already handles several Proxmox hosts")
            return
        rl.insert(0, {"source_labels": ["pve_module"], "regex": "(.+)", "target_label": "__param_module"})
        rl.append({"action": "labeldrop", "regex": "pve_module"})
        job["relabel_configs"] = rl
        save(cfg, "pve job: one token per Proxmox host")
    elif cmd == "hub-list":
        hub_list(cfg, args[0])
    elif cmd == "agent-on":
        agent_on(cfg)
    elif cmd == "agent-off":
        agent_off(cfg)
    elif cmd == "agent-status":
        print("agent mode (forwards to the hub only)" if agent_mode() else "normal Prometheus (keeps its own database)")
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv)
