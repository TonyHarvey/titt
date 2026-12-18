#!/usr/bin/env python3
"""TITT site helper (hub 2.69.0): keeps a site's Prometheus set up the way the hub wants it, so nobody pastes fixes.

Runs on the site's Prometheus box (container or VM) as root, every 2 minutes (titt-site.timer):

  1. Fetches a signed "how this site should be set up" bundle from the hub (GET /site/v1/<customer>/bundle, the
     site's bearer token). The signature is checked with the hub's public key saved at install time (openssl), and a
     bundle older than the last one applied is refused, so nothing on the network can feed it a fake or an old one.
  2. Updates itself when the bundle names a newer helper (downloaded from the hub, SHA-256 from the signed bundle,
     compiled before it replaces the old one).
  3. Compares the site with the bundle and repairs what differs. It only ever touches Prometheus' own files
     (/etc/prometheus/prometheus.yml, its target folders) and, for the router ARP add-on, snmp_exporter's config:
       hub-list     the machines the hub lists, written to targets/titt-hub.yml and targets-linux/titt-hub.yml
       adopt        hand-written target files the hub has taken onto its list are moved aside (kept, not deleted)
       empty-jobs   scrape jobs with no targets at all are removed (they only confuse the hub)
       snmp-system  the router job also reads uptime (snmp module "system")
       arp          the router ARP add-on (new-device alerts, the network map)
       pve-multi    the Proxmox job can read more than one Proxmox host
       extras       (1.2.0) what the hub's Extras forms ask for: phone system, switches and server hardware cards
                    (their target files, snmp_exporter's module and login files, and their scrape jobs)
  4. Every change: backup of each file it touches, promtool check config, reload, then a health check a minute later.
     If promtool refuses, Prometheus doesn't come back, or targets that answered before stop answering, every file is
     put back and the hub is told why.
  5. Reports what it found (jobs, targets and their errors, the site's own target files, what it repaired or couldn't)
     to the hub (POST /site/v1/<customer>/report). The hub shows it on Customer > Agents > Site setup.

Safety rules for the machine list: a machine is only dropped from the site when the hub says it was removed on
purpose. A machine that vanishes from the hub's list any other way is kept and reported, and the hub puts it back.

Windows site box (hub 2.73.0): the same helper runs on a Windows server under the embeddable Python, as the service
"TITT Site - Helper" (titt_site.py loop). There prometheus.yml and the target files are JSON (which is YAML too), so
nothing from pip is needed; the hub's signature is checked in pure Python when there's no openssl; Prometheus is
reloaded through its lifecycle API and the services are restarted with sc.exe.

Docker site box (hub 2.77.0): the helper runs in the titt-helper container (loop), JSON mode as on Windows, with
TITT_SITE_DOCKER set: a restart drops data/ctl/<name>.restart, which run.sh in the snmp/prometheus container acts on.

  titt_site.py run [--force]      one pass (the timer runs this)
  titt_site.py loop               a pass every 2 minutes, for ever (the Windows service runs this)
  titt_site.py status             what the last pass did
  titt_site.py install --from DIR install/upgrade from a folder holding titt_site.py, config.json, hub.pem (and token)
  titt_site.py uninstall          stop and remove the helper (Prometheus is left as it is)
"""
import copy
import fnmatch
import glob
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

VERSION = "1.3.0"
WINDOWS = os.name == "nt"
DOCKER = bool(os.environ.get("TITT_SITE_DOCKER"))     # the Docker site box (hub 2.77.0): run.sh restarts, not systemd
CTL = os.environ.get("TITT_SITE_CTL", "/titt/ctl")
ETC = os.environ.get("TITT_SITE_ETC", "/etc/titt-site")
VAR = os.environ.get("TITT_SITE_VAR", "/var/lib/titt-site")
OPT = os.environ.get("TITT_SITE_OPT", "/opt/titt-site")
PROM_DIR = os.environ.get("PROM_DIR", "/etc/prometheus")
PROM_CONF = os.path.join(PROM_DIR, "prometheus.yml")
PROM_API = os.environ.get("PROM_API", "http://127.0.0.1:9090")
SNMP_DIR = os.environ.get("SNMP_DIR", "/etc/snmp_exporter")
SNMP_UNIT = os.environ.get("SNMP_UNIT", "/etc/systemd/system/snmp_exporter.service")
SNMP_URL = os.environ.get("SNMP_URL", "http://127.0.0.1:9116")
SNMP_SERVICE = os.environ.get("SNMP_SERVICE", "TittSnmp" if WINDOWS else "snmp_exporter")
PROM_SERVICE = os.environ.get("PROM_SERVICE", "TittPrometheus" if WINDOWS else "prometheus")
HUB_FILE = "titt-hub.yml"
ADOPTED_DIR = os.path.join(PROM_DIR, "titt-adopted")
HEALTH_WAIT = int(os.environ.get("TITT_SITE_HEALTH_WAIT", "75"))
UNIT_DIR = os.environ.get("TITT_SITE_UNIT_DIR", "/etc/systemd/system")
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")
ADDR_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,99}:\d{1,5}$")



class JsonYaml:
    """Stands in for PyYAML where the site's files are JSON (the Windows site box). JSON is YAML, so Prometheus reads
    them as before; whole-line # comments (which the helper writes at the top of its files) are skipped."""
    @staticmethod
    def safe_load(f):
        text = f.read() if hasattr(f, "read") else f
        text = "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))
        return json.loads(text) if text.strip() else None


if WINDOWS or os.environ.get("TITT_SITE_JSON"):
    yaml = JsonYaml
else:
    try:
        import yaml
    except ImportError:          # install() puts python3-yaml on first; a pass without it can still report that
        yaml = None


# ------------------------------------------------------------------ small helpers
def log(msg):
    print(time.strftime("%Y-%m-%d %H:%M:%S ") + msg, flush=True)


def read_json(path, default=None):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def write_atomic(path, text, mode=None, like=None):
    d = os.path.dirname(path)
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".titt-")
    with os.fdopen(fd, "w") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    ref = like if like and os.path.exists(like) else (path if os.path.exists(path) else None)
    if ref:
        st = os.stat(ref)
        os.chmod(tmp, st.st_mode & 0o7777)
        try:
            if hasattr(os, "chown"):
                os.chown(tmp, st.st_uid, st.st_gid)
        except OSError:
            pass
    elif mode is not None:
        os.chmod(tmp, mode)
    else:
        os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def ydump(data):
    if yaml is JsonYaml:
        return json.dumps(data, indent=2) + "\n"
    return yaml.safe_dump(data, sort_keys=False, default_flow_style=False, width=1000)


def config():
    c = read_json(os.path.join(ETC, "config.json"), {}) or {}
    if not c.get("customer"):
        raise SystemExit("!! not installed: no " + os.path.join(ETC, "config.json"))
    return c


def hub_base(c, prom_cfg=None):
    """http://<hub>:8080. "auto" = the host this Prometheus remote-writes to (the hub), like promcfg.py does."""
    if c.get("hub") and c["hub"] != "auto":
        return c["hub"].rstrip("/")
    prom_cfg = prom_cfg if prom_cfg is not None else load_prom()
    for r in prom_cfg.get("remote_write") or []:
        u = urllib.parse.urlparse(r.get("url", ""))
        if "/api/v1/write" in u.path and u.hostname:
            return f"http://{u.hostname}:8080"
    raise RuntimeError("can't tell the hub's address: this Prometheus has no remote_write to the hub")


def token(c):
    p = c.get("token_file") or os.path.join(PROM_DIR, "hub_list_token")
    with open(p) as f:
        return f.read().strip()


def http(c, method, path, body=None, timeout=30, base=None):
    url = (base or hub_base(c)) + path
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={"Authorization": "Bearer " + token(c), "User-Agent": f"titt-site/{VERSION}",
                                          **({"Content-Type": "application/json"} if data else {})})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def _der(b, i):
    """One DER item at b[i]: (tag, content start, content end)."""
    tag, n = b[i], b[i + 1]
    i += 2
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(b[i:i + k], "big")
        i += k
    return tag, i, i + n


def _rsa_public(pem_text):
    """(n, e) from a PEM RSA public key: SubjectPublicKeyInfo ("PUBLIC KEY") or PKCS#1 ("RSA PUBLIC KEY")."""
    import base64
    body = "".join(l for l in pem_text.strip().splitlines() if not l.startswith("-----"))
    b = base64.b64decode(body)
    tag, s, e = _der(b, 0)
    t1, s1, e1 = _der(b, s)
    if t1 == 0x30:                                   # SubjectPublicKeyInfo: algorithm, then a BIT STRING
        t2, s2, e2 = _der(b, e1)
        if t2 != 0x03:
            raise ValueError("not an RSA public key")
        b, s = b[s2 + 1:e2], 0
        tag, s, e = _der(b, 0)
        t1, s1, e1 = _der(b, s)
    if t1 != 0x02:
        raise ValueError("not an RSA public key")
    n = int.from_bytes(b[s1:e1], "big")
    t3, s3, e3 = _der(b, e1)
    return n, int.from_bytes(b[s3:e3], "big")


def verify_pure(data, sig, pem_text):
    """RSA PKCS#1 v1.5 + SHA-256 signature check in plain Python (for boxes with no openssl, e.g. Windows)."""
    import hmac
    n, e = _rsa_public(pem_text)
    k = (n.bit_length() + 7) // 8
    if len(sig) != k or k < 256:
        return False
    m = pow(int.from_bytes(sig, "big"), e, n).to_bytes(k, "big")
    digest_info = bytes.fromhex("3031300d060960864801650304020105000420") + hashlib.sha256(data).digest()
    want = b"\x00\x01" + b"\xff" * (k - 3 - len(digest_info)) + b"\x00" + digest_info
    return hmac.compare_digest(m, want)


def verify(text, sig_b64, pem_path):
    """True when sig (base64, RSA PKCS#1 v1.5 + SHA-256) is the hub's signature over text. Uses openssl, which every
    Debian/Ubuntu box has, so the helper needs nothing from pip; without openssl (Windows) the check is plain Python."""
    import base64
    if not shutil.which("openssl") or os.environ.get("TITT_SITE_PURE_VERIFY"):
        try:
            with open(pem_path) as f:
                return verify_pure(text.encode(), base64.b64decode(sig_b64), f.read())
        except (OSError, ValueError, IndexError):
            return False
    with tempfile.TemporaryDirectory() as d:
        dp, sp = os.path.join(d, "data"), os.path.join(d, "sig")
        with open(dp, "wb") as f:
            f.write(text.encode())
        with open(sp, "wb") as f:
            f.write(base64.b64decode(sig_b64))
        r = subprocess.run(["openssl", "dgst", "-sha256", "-verify", pem_path, "-signature", sp, dp],
                           capture_output=True, text=True)
        return r.returncode == 0 and "Verified OK" in r.stdout


def fetch_bundle(c, state):
    raw = json.loads(http(c, "GET", f"/site/v1/{c['customer']}/bundle"))
    text, sig = raw.get("bundle", ""), raw.get("sig", "")
    if not verify(text, sig, os.path.join(ETC, "hub.pem")):
        raise RuntimeError("the hub's answer isn't signed with the hub's key; nothing was changed")
    b = json.loads(text)
    if b.get("customer") != c["customer"]:
        raise RuntimeError("the hub sent another customer's settings; nothing was changed")
    if b.get("issued", 0) < state.get("issued", 0) - 1:
        raise RuntimeError("the hub sent settings older than the ones already applied; nothing was changed")
    if time.time() - b.get("issued", 0) > 86400 * 2:
        raise RuntimeError("the hub's settings are more than 2 days old (is this box's clock right?); nothing was changed")
    return b


def svc(action, name):
    """Restart a service or ask whether it runs: systemd on Linux, sc.exe on the Windows site box. True when it worked."""
    if DOCKER:
        return _docker_svc(action, name)
    try:
        if not WINDOWS:
            return subprocess.run(["systemctl", action] + (["--quiet"] if action == "is-active" else []) + [name],
                                  capture_output=True).returncode == 0
        if action == "is-active":
            return "RUNNING" in subprocess.run(["sc.exe", "query", name], capture_output=True, text=True).stdout
        if action in ("restart", "reload"):
            subprocess.run(["sc.exe", "stop", name], capture_output=True)
            for _ in range(30):
                if "STOPPED" in subprocess.run(["sc.exe", "query", name], capture_output=True, text=True).stdout:
                    break
                time.sleep(1)
            return subprocess.run(["sc.exe", "start", name], capture_output=True).returncode == 0
    except OSError:
        pass
    return False


def _docker_svc(action, name):
    """The Docker site box: run.sh (in the snmp and prometheus containers) restarts its program when data/ctl/<name>.restart
    appears and deletes it; "is-active" asks the program's own web page."""
    url = {SNMP_SERVICE: SNMP_URL + "/", PROM_SERVICE: PROM_API + "/-/healthy"}.get(name)

    def up():
        try:
            with urllib.request.urlopen(url, timeout=5) as r:
                return r.status == 200
        except Exception:
            return False

    if action == "daemon-reload":
        return True
    if action == "reload" or url is None:
        return False                 # Prometheus then reloads through its lifecycle API
    if action == "is-active":
        for _ in range(10):
            if up():
                return True
            time.sleep(2)
        return False
    if action == "restart":
        os.makedirs(CTL, exist_ok=True)
        flag = os.path.join(CTL, name + ".restart")
        with open(flag, "w") as f:
            f.write(str(time.time()))
        for _ in range(30):
            if not os.path.exists(flag):
                return True
            time.sleep(1)
        try:
            os.remove(flag)
        except OSError:
            pass
        return False
    return False


def promtool():
    if os.environ.get("PROMTOOL") and os.path.exists(os.environ["PROMTOOL"]):
        return os.environ["PROMTOOL"]
    p = shutil.which("promtool")
    if p:
        return p
    for pat in ("/usr/local/bin/promtool", "/usr/bin/promtool", "/opt/prometheus*/promtool", "/opt/*/promtool",
                "/usr/local/prometheus*/promtool", "/usr/local/*/promtool"):
        for f in glob.glob(pat):
            if os.access(f, os.X_OK):
                return f
    try:
        out = subprocess.run(["systemctl", "cat", "prometheus"], capture_output=True, text=True).stdout
        for line in out.splitlines():
            if line.strip().startswith("ExecStart="):
                f = os.path.join(os.path.dirname(line.split("=", 1)[1].split()[0].lstrip("-@")), "promtool")
                if os.access(f, os.X_OK):
                    return f
    except Exception:
        pass
    return None


def agent_mode():
    try:
        out = subprocess.run(["systemctl", "cat", "prometheus"], capture_output=True, text=True).stdout
    except Exception:
        return False
    return any(l.strip().startswith("ExecStart=") and " --agent" in l for l in out.splitlines())


def load_prom():
    with open(PROM_CONF) as f:
        return yaml.safe_load(f) or {}


def prom_get(path, timeout=10):
    with urllib.request.urlopen(PROM_API + path, timeout=timeout) as r:
        return json.loads(r.read())


def prom_ready():
    try:
        with urllib.request.urlopen(PROM_API + "/-/ready", timeout=5) as r:
            return r.status == 200
    except Exception:
        return False


def targets():
    """Active targets as [{job, instance, address, health, error}] ([] if the API can't be read)."""
    try:
        d = prom_get("/api/v1/targets?state=active")
    except Exception:
        return []
    out = []
    for t in (d.get("data") or {}).get("activeTargets", []):
        l = t.get("labels", {})
        out.append({"job": l.get("job", ""), "instance": l.get("instance", ""),
                    "address": (t.get("discoveredLabels") or {}).get("__address__", ""),
                    "health": t.get("health", ""), "error": (t.get("lastError") or "")[:200]})
    return out


def _last_reload():
    try:
        d = prom_get("/api/v1/status/runtimeinfo").get("data", {})
        return d.get("lastConfigTime", ""), bool(d.get("reloadConfigSuccess"))
    except Exception:
        return "", False


def reload_prom():
    """Reload and make sure the new config was taken: systemctl reload, else the lifecycle API, else a restart.
    True when Prometheus answers and says its last reload worked."""
    before, _ = _last_reload()
    ways = [lambda: not WINDOWS and svc("reload", PROM_SERVICE),
            lambda: urllib.request.urlopen(urllib.request.Request(PROM_API + "/-/reload", method="POST"), timeout=30).status == 200,
            lambda: svc("restart", PROM_SERVICE)]
    for way in ways:
        try:
            if not way():
                continue
        except Exception:
            continue
        for _ in range(30):
            time.sleep(1)
            when, ok = _last_reload()
            if prom_ready() and when and when != before:
                return ok
        # reloaded with no change of lastConfigTime: try the next way
    return False


# ------------------------------------------------------------------ the jobs the helper can add
JOB_WINDOWS = {"job_name": "windows", "file_sd_configs": [{"files": [PROM_DIR + "/targets/*.yml"]}],
               "relabel_configs": [{"source_labels": ["__address__"], "regex": "([^:]+):\\d+", "target_label": "instance",
                                    "replacement": "$1"},
                                   {"source_labels": ["name"], "regex": "(.+)", "target_label": "instance", "replacement": "$1"}]}
JOB_LINUX = copy.deepcopy(JOB_WINDOWS)
JOB_LINUX.update(job_name="linux", file_sd_configs=[{"files": [PROM_DIR + "/targets-linux/*.yml"]}])
TARGET_DIR = {"windows": os.path.join(PROM_DIR, "targets"), "linux": os.path.join(PROM_DIR, "targets-linux")}
NAME_RELABEL = {"source_labels": ["name"], "regex": "(.+)", "target_label": "instance", "replacement": "$1"}

ARP_MODULE = """# snmp_exporter module "arp" (added by the TITT site helper): the router's ARP table, standard IP-MIB.
modules:
  arp:
    walk:
      - 1.3.6.1.2.1.4.22.1.2
    metrics:
      - name: ipNetToMediaPhysAddress
        oid: 1.3.6.1.2.1.4.22.1.2
        type: PhysAddress48
        help: MAC address of each IP the router has seen recently (ARP table)
        indexes:
          - labelname: ipNetToMediaIfIndex
            type: gauge
          - labelname: ipNetToMediaNetAddress
            type: InetAddressIPv4
"""


def arp_job(snmp_job):
    j = {"job_name": "snmp_arp", "scrape_interval": "5m", "scrape_timeout": "60s", "metrics_path": "/snmp",
         "params": {"auth": list((snmp_job.get("params") or {}).get("auth") or ["public_v2"]), "module": ["arp"]},
         "file_sd_configs": copy.deepcopy(snmp_job.get("file_sd_configs") or []),
         "relabel_configs": copy.deepcopy(snmp_job.get("relabel_configs") or []),
         "metric_relabel_configs": [{"source_labels": ["__name__"], "regex": "ipNetToMediaPhysAddress", "action": "keep"}]}
    if snmp_job.get("static_configs"):
        j["static_configs"] = copy.deepcopy(snmp_job["static_configs"])
    return j


# ------------------------------------------------------------------ looking at the site
def job_files(job):
    """The target files a job reads (globs expanded)."""
    out = []
    for sd in job.get("file_sd_configs") or []:
        for pat in sd.get("files") or []:
            out += sorted(glob.glob(pat))
    return out


def read_targets_file(path):
    try:
        with open(path) as f:
            data = yaml.safe_load(f) if path.endswith((".yml", ".yaml")) else json.load(f)
    except Exception as e:
        return None, str(e)[:200]
    entries = []
    for grp in data or []:
        if not isinstance(grp, dict):
            continue
        labels = grp.get("labels") or {}
        for t in grp.get("targets") or []:
            entries.append({"address": str(t), "name": str(labels.get("name") or str(t).rsplit(":", 1)[0]),
                            "role": str(labels.get("role") or "")})
    return entries, ""


def site_files(cfg):
    """Hand-written target files of the windows and linux jobs (not the helper's own)."""
    out = []
    for j in cfg.get("scrape_configs") or []:
        if j.get("job_name") not in ("windows", "linux"):
            continue
        for p in job_files(j):
            if os.path.basename(p) == HUB_FILE:
                continue
            entries, err = read_targets_file(p)
            out.append({"job": j["job_name"], "path": p, "entries": entries or [], "error": err})
    return out


def empty_jobs(cfg):
    """Jobs that can never have a target: only static_configs, all empty, no other discovery."""
    out = []
    for j in cfg.get("scrape_configs") or []:
        if j.get("job_name") in ("windows", "linux", "prometheus"):
            continue
        sd = [k for k in j if k.endswith("_sd_configs")]
        st = j.get("static_configs")
        if sd or st is None:
            continue
        if not any((g or {}).get("targets") for g in st):
            out.append(j.get("job_name"))
    return out


def snmp_exporter_info():
    try:
        with open(SNMP_UNIT) as f:
            unit = f.read()
    except OSError:
        return {"installed": False}
    files = re.findall(r"--config\.file[= ](\S+)", unit)
    return {"installed": True, "files": files, "arp_module": any("snmp-arp" in f for f in files),
            "active": svc("is-active", SNMP_SERVICE)}


# ------------------------------------------------------------------ the repairs (each changes cfg/files in memory)
class Plan:
    """Everything one pass wants to change, applied (and undone) together."""

    def __init__(self, cfg):
        self.orig = copy.deepcopy(cfg)
        self.cfg = cfg
        self.files = {}          # path -> new text (None = move aside to ADOPTED_DIR)
        self.done = []           # (key, plain words)
        self.notes = []          # things it looked at and left alone, plain words
        self.snmp = None         # ("arp", unit_text_before) when snmp_exporter changes too
        self.snmp_files = {}     # extras: snmp_exporter file name -> text (written and added to its command line)

    def changed(self):
        return self.cfg != self.orig or bool(self.files) or bool(self.snmp) or bool(self.snmp_files)


def _job(cfg, name):
    return next((j for j in cfg.get("scrape_configs") or [] if j.get("job_name") == name), None)


def r_hub_list(plan, b, state):
    """Write the hub's machine list into the site's target folders; keep anything not removed on purpose."""
    cfg = plan.cfg
    sc = cfg.setdefault("scrape_configs", []) or []
    cfg["scrape_configs"] = sc
    removed = {n.upper() for n in (b.get("removed") or {})}
    kept_all = {}
    for job, tmpl in (("windows", JOB_WINDOWS), ("linux", JOB_LINUX)):
        want = [m for m in (b.get("machines") or {}).get(job, [])
                if NAME_RE.match(m.get("name", "")) and ADDR_RE.match(m.get("address", ""))]
        j = _job(cfg, job)
        if j is None:
            if not want:
                continue
            sc.append(copy.deepcopy(tmpl))
            j = sc[-1]
            plan.done.append(("hub-list", f"added the '{job}' check (it was missing)"))
        # the job must read our file
        path = os.path.join(TARGET_DIR[job], HUB_FILE)
        if WINDOWS:
            path = path.replace("\\", "/")
        pats = [p for sd in j.get("file_sd_configs") or [] for p in sd.get("files") or []]
        if not any(fnmatch.fnmatch(path, p) for p in pats):
            j.setdefault("file_sd_configs", []).append({"files": [path]})
            plan.done.append(("hub-list", f"the '{job}' check now reads the hub's list file"))
        rl = j.setdefault("relabel_configs", [])
        if not any(r.get("source_labels") == ["name"] and r.get("target_label") == "instance" for r in rl):
            rl.append(dict(NAME_RELABEL))
            plan.done.append(("hub-list", f"the '{job}' check names machines by their name label"))
        # the old link (http_sd to the hub) is replaced by the file, which survives the hub being unreachable
        hs = j.get("http_sd_configs") or []
        keep = [h for h in hs if "/sd/" not in h.get("url", "")]
        if len(keep) != len(hs):
            if keep:
                j["http_sd_configs"] = keep
            else:
                j.pop("http_sd_configs", None)
            plan.done.append(("hub-list", f"the '{job}' check reads the hub's list from a local file instead of asking the hub "
                                          "directly (keeps working while the hub is away)"))
        # machines on our last list that the hub no longer lists: drop only if removed on purpose
        old, _ = read_targets_file(path) if os.path.exists(path) else ([], "")
        names = {m["name"].upper() for m in want}
        kept = [m for m in old or [] if m["name"].upper() not in names and m["name"].upper() not in removed]
        for m in kept:
            kept_all[m["name"]] = {"job": job, "address": m["address"], "role": m.get("role", "")}
        groups = [{"targets": [m["address"]], "labels": {"name": m["name"], "role": m.get("role") or
                                                          ("linux" if job == "linux" else "workstation")}}
                  for m in sorted(want + kept, key=lambda m: m["name"].upper())]
        text = ("# Written by the TITT site helper from the hub's machine list. Don't edit: change machines on the hub\n"
                "# (Customer > Agents). Hand-written files in this folder are taken onto the hub's list.\n" +
                (ydump(groups) if groups else "[]\n"))
        cur = None
        if os.path.exists(path):
            with open(path) as f:
                cur = f.read()
        if cur != text:
            plan.files[path] = text
            if cur is None:
                plan.done.append(("hub-list", f"wrote the hub's {job} machine list ({len(groups)} machines)"))
            else:
                before = {m["name"].upper() for m in old or []}
                after = {g["labels"]["name"].upper() for g in groups}
                add, gone = sorted(after - before), sorted(before - after)
                bits = ([f"added {', '.join(add)}"] if add else []) + ([f"stopped checking {', '.join(gone)}"] if gone else [])
                plan.done.append(("hub-list", f"{job} list: " + ("; ".join(bits) if bits else "addresses or roles updated")))
    if kept_all:
        plan.notes.append(("hub-list", "kept " + ", ".join(sorted(kept_all)) + ": no longer on the hub's list but not removed "
                                       "on purpose, so the site keeps checking them and the hub puts them back"))
    state["kept"] = kept_all


def r_adopt(plan, b):
    """Hand-written target files the hub has taken onto its list: moved aside (never deleted)."""
    want = set(b.get("adopt") or [])
    for f in site_files(plan.cfg):
        if f["path"] in want and not f["error"]:
            plan.files[f["path"]] = None
            plan.done.append(("adopt", f"{os.path.basename(f['path'])} is on the hub's list now; moved it to {ADOPTED_DIR}"))


def r_empty_jobs(plan, b):
    if not b.get("want", {}).get("empty_jobs", True):
        return
    names = empty_jobs(plan.cfg)
    if names:
        plan.cfg["scrape_configs"] = [j for j in plan.cfg["scrape_configs"] if j.get("job_name") not in names]
        plan.done.append(("empty-jobs", "removed checks with no machines in them: " + ", ".join(names)))


def r_snmp_system(plan, b):
    if not b.get("want", {}).get("snmp_system", True):
        return
    j = _job(plan.cfg, "snmp")
    if not j:
        return
    mods = list((j.get("params") or {}).get("module") or [])
    if "if_mib" in mods and "system" not in mods:
        j.setdefault("params", {})["module"] = mods + ["system"]
        plan.done.append(("snmp-system", "the router check reads uptime too (snmp module 'system')"))


def r_arp(plan, b):
    if not b.get("want", {}).get("arp", True):
        return
    j = _job(plan.cfg, "snmp")
    if not j or _job(plan.cfg, "snmp_arp"):
        return
    info = snmp_exporter_info()
    if not info.get("installed"):
        plan.notes.append(("arp", "router ARP add-on not added: snmp_exporter isn't installed here the usual way"))
        return
    plan.cfg["scrape_configs"].append(arp_job(j))
    if not info.get("arp_module"):
        plan.snmp = "arp"
    plan.done.append(("arp", "added the router ARP add-on (new-device alerts and the network map)"))


def r_pve_multi(plan, b):
    j = _job(plan.cfg, "pve")
    if not j:
        return
    rl = j.setdefault("relabel_configs", [])
    if any(r.get("source_labels") == ["pve_module"] for r in rl):
        return
    rl.insert(0, {"source_labels": ["pve_module"], "regex": "(.+)", "target_label": "__param_module"})
    rl.append({"action": "labeldrop", "regex": "pve_module"})
    plan.done.append(("pve-multi", "the Proxmox check can read more than one Proxmox host"))


EXTRA_FILE_RE = re.compile(r"^targets-(network|hardware)/[A-Za-z0-9][A-Za-z0-9._-]{0,80}\.yml$")
SNMP_FILE_RE = re.compile(r"^snmp-[a-z0-9-]{1,40}\.yml$")


def r_extras(plan, b, state):
    """The hub's Extras forms: target files, snmp_exporter files and scrape jobs. Files the hub stops asking for (in
    the folders it manages) are moved aside, like adopted files."""
    ex = b.get("extras") or {}
    want = {k: v for k, v in (ex.get("files") or {}).items() if EXTRA_FILE_RE.match(k) and isinstance(v, str)}
    managed = [m for m in ex.get("managed") or [] if isinstance(m, str) and EXTRA_FILE_RE.match(m + "x.yml")]
    snmp = {k: v for k, v in (ex.get("snmp") or {}).items() if SNMP_FILE_RE.match(k) and isinstance(v, str)}
    jobs = [j for j in ex.get("jobs") or [] if isinstance(j, dict) and j.get("job_name")]
    info = snmp_exporter_info() if snmp else {}
    if snmp and not info.get("installed"):
        plan.notes.append(("extras", "snmp_exporter isn't installed here the usual way, so switches and hardware cards wait"))
        want = {k: v for k, v in want.items() if "/ping-" in k}
        managed = [m for m in managed if "/ping-" in m]
        snmp, jobs = {}, []
    for rel, text in sorted(want.items()):
        path = os.path.join(PROM_DIR, rel)
        cur = None
        if os.path.exists(path):
            with open(path) as f:
                cur = f.read()
        if cur != text:
            plan.files[path] = text
            plan.done.append(("extras", f"{'updated' if cur is not None else 'added'} {rel}"))
    for rel in state.get("extras_files") or []:
        if rel not in want and any(rel.startswith(m) for m in managed) and os.path.exists(os.path.join(PROM_DIR, rel)):
            plan.files[os.path.join(PROM_DIR, rel)] = None
            plan.done.append(("extras", f"stopped {rel} (removed on the hub; kept in {ADOPTED_DIR})"))
    state["extras_files"] = sorted(want)
    for j in jobs:
        if not _job(plan.cfg, j["job_name"]):
            plan.cfg.setdefault("scrape_configs", []).append(json.loads(json.dumps(j).replace("{PROM_DIR}", PROM_DIR)))
            plan.done.append(("extras", f"added the '{j['job_name']}' check"))
    if snmp:
        for name, text in snmp.items():
            path = os.path.join(SNMP_DIR, name)
            cur = None
            if os.path.exists(path):
                with open(path) as f:
                    cur = f.read()
            if cur != text or not any(os.path.basename(x) == name for x in info.get("files", [])):
                plan.snmp_files[name] = text
        if plan.snmp_files:
            plan.done.append(("extras", "snmp_exporter reads " + ", ".join(sorted(plan.snmp_files))))


def _snmp_apply(files):
    """Write snmp_exporter files and add each to its command line. Returns what to undo with."""
    with open(SNMP_UNIT) as f:
        unit = f.read()
    before = {"unit": unit, "files": {}}
    for name, text in files.items():
        path = os.path.join(SNMP_DIR, name)
        before["files"][path] = open(path).read() if os.path.exists(path) else None
        write_atomic(path, text, mode=0o640, like=os.path.join(SNMP_DIR, "snmp-auth.yml"))
    new = unit
    for name in files:
        if re.search(r"--config\.file[= ]\S*" + re.escape(name), new):
            continue
        found = re.findall(r"--config\.file[= ](\S+)", new)
        if not found:
            raise RuntimeError("snmp_exporter's service has no --config.file, so files can't be added safely")
        m = list(re.finditer(r"--config\.file([= ])" + re.escape(found[-1]), new))[-1]
        new = new[:m.end()] + f" --config.file={SNMP_DIR}/{name}" + new[m.end():]
    if new != unit:
        write_atomic(SNMP_UNIT, new)
        if not WINDOWS:
            svc("daemon-reload", "")
    svc("restart", SNMP_SERVICE)
    time.sleep(3)
    if not svc("is-active", SNMP_SERVICE):
        _snmp_files_undo(before)
        raise RuntimeError("snmp_exporter didn't start with the new files, so it was put back as it was")
    return before


def _snmp_files_undo(before):
    write_atomic(SNMP_UNIT, before["unit"])
    for path, text in before["files"].items():
        if text is None:
            try:
                os.remove(path)
            except OSError:
                pass
        else:
            write_atomic(path, text)
    if not WINDOWS:
        svc("daemon-reload", "")
    svc("restart", SNMP_SERVICE)


# ------------------------------------------------------------------ applying, checking, undoing
def _snmp_add_arp():
    """Add snmp-arp.yml to snmp_exporter. Returns the unit text before (for undo)."""
    with open(SNMP_UNIT) as f:
        before = f.read()
    write_atomic(os.path.join(SNMP_DIR, "snmp-arp.yml"), ARP_MODULE, mode=0o644)
    files = re.findall(r"--config\.file[= ](\S+)", before)
    if not files:
        raise RuntimeError("snmp_exporter's service has no --config.file, so the ARP module can't be added safely")
    last = files[-1]
    m = re.search(r"--config\.file([= ])" + re.escape(last), before)
    new = before[:m.end()] + f" --config.file={SNMP_DIR}/snmp-arp.yml" + before[m.end():]
    write_atomic(SNMP_UNIT, new)
    if not WINDOWS:
        svc("daemon-reload", "")
    svc("restart", SNMP_SERVICE)
    time.sleep(3)
    if not svc("is-active", SNMP_SERVICE):
        _snmp_undo(before)
        raise RuntimeError("snmp_exporter didn't start with the ARP module, so it was put back as it was")
    return before


def _snmp_undo(before):
    write_atomic(SNMP_UNIT, before)
    try:
        os.remove(os.path.join(SNMP_DIR, "snmp-arp.yml"))
    except OSError:
        pass
    if not WINDOWS:
        svc("daemon-reload", "")
    svc("restart", SNMP_SERVICE)


def apply(plan):
    """Back up, write, promtool, reload, health check; undo everything on any failure. Returns (ok, why)."""
    tool = promtool()
    if not tool:
        return False, "promtool isn't on this box, so changes can't be checked first; nothing was changed"
    stamp = time.strftime("%Y%m%d-%H%M%S")
    bdir = os.path.join(VAR, "backups", stamp)
    os.makedirs(bdir, exist_ok=True)
    touched = [PROM_CONF] + list(plan.files)
    saved = {}
    for p in touched:
        if os.path.exists(p):
            dst = os.path.join(bdir, re.sub(r"[\\/:]+", "__", p.strip("/")))
            shutil.copy2(p, dst)
            saved[p] = dst
        else:
            saved[p] = None
    before = {(t["job"], t["instance"]): t["health"] for t in targets()}
    snmp_before = None
    snmp_files_before = None

    def undo(why):
        for p, src in saved.items():
            if src:
                shutil.copy2(src, p)
            elif os.path.exists(p):
                os.remove(p)
        for p, text in plan.files.items():
            if text is None:     # moved aside: bring it back
                moved = os.path.join(ADOPTED_DIR, f"{os.path.basename(p)}.{stamp}")
                if os.path.exists(moved) and not os.path.exists(p):
                    shutil.move(moved, p)
        if snmp_before is not None:
            _snmp_undo(snmp_before)
        if snmp_files_before is not None:
            _snmp_files_undo(snmp_files_before)
        reload_prom()
        return False, why + " Everything was put back as it was."

    try:
        if plan.snmp == "arp":
            snmp_before = _snmp_add_arp()
        if plan.snmp_files:
            snmp_files_before = _snmp_apply(plan.snmp_files)
        if plan.cfg != plan.orig:
            write_atomic(PROM_CONF, ("" if yaml is JsonYaml else f"# Kept by the TITT site helper {VERSION} ({time.strftime('%Y-%m-%d %H:%M')}). "
                                    f"Backups: {os.path.join(VAR, 'backups')}\n") + ydump(plan.cfg))
        for p, text in plan.files.items():
            if text is None:
                os.makedirs(ADOPTED_DIR, exist_ok=True)
                shutil.move(p, os.path.join(ADOPTED_DIR, f"{os.path.basename(p)}.{stamp}"))
            else:
                write_atomic(p, text, like=PROM_CONF)
    except Exception as e:
        return undo(f"Writing the change failed ({str(e)[:200]}).")
    chk = subprocess.run([tool, "check", "config"] + (["--agent"] if agent_mode() else []) + [PROM_CONF],
                         capture_output=True, text=True)
    if chk.returncode != 0:
        msg = (chk.stdout + chk.stderr).strip().splitlines()
        return undo("promtool didn't accept the change: " + " ".join(msg[-3:])[:300] + ".")
    if not reload_prom():
        return undo("Prometheus didn't come back after the reload.")
    time.sleep(HEALTH_WAIT)
    if not prom_ready():
        return undo("Prometheus stopped answering after the change.")
    after = {(t["job"], t["instance"]): t["health"] for t in targets()}
    lost = sorted(f"{i} ({j})" for (j, i), h in before.items() if h == "up" and after.get((j, i)) == "down")
    jobs_before = {j for (j, i), h in before.items() if h == "up"}
    # a job is dead when it has targets that were scraped and none answer ("unknown" = not scraped yet, fine)
    dead_jobs = sorted(j for j in jobs_before
                       if any(h == "down" for (jj, i), h in after.items() if jj == j)
                       and not any(h in ("up", "unknown") for (jj, i), h in after.items() if jj == j))
    if dead_jobs:
        return undo("After the change nothing in " + ", ".join(dead_jobs) + " answered any more.")
    if len(lost) >= 3:
        return undo("After the change " + ", ".join(lost[:6]) + " stopped answering.")
    old = sorted(glob.glob(os.path.join(VAR, "backups", "*")))
    for d in old[:-20]:          # keep the last 20 changes
        shutil.rmtree(d, ignore_errors=True)
    return True, ""


# ------------------------------------------------------------------ one pass
def report_data(cfg, state, plan=None, ok=None, why=""):
    ts = targets()
    jobs = []
    for j in cfg.get("scrape_configs") or []:
        name = j.get("job_name")
        mine = [t for t in ts if t["job"] == name]
        jobs.append({"name": name, "targets": len(mine), "up": sum(1 for t in mine if t["health"] == "up"),
                     "sd": sorted(k for k in j if k.endswith("_sd_configs") or k == "static_configs"),
                     "modules": (j.get("params") or {}).get("module") or []})
    down = [t for t in ts if t["health"] != "up"][:40]
    try:
        ver = prom_get("/api/v1/status/buildinfo").get("data", {}).get("version", "")
    except Exception:
        ver = ""
    return {"helper": VERSION, "host": socket.gethostname(), "at": time.time(), "prometheus": ver,
            "agent_mode": agent_mode(), "ready": prom_ready(), "promtool": bool(promtool()),
            "jobs": jobs, "down": down, "files": site_files(cfg), "kept": state.get("kept", {}),
            "snmp_exporter": snmp_exporter_info(), "empty_jobs": empty_jobs(cfg),
            "applied": [{"key": k, "text": t} for k, t in (plan.done if plan else [])],
            "notes": [{"key": k, "text": t} for k, t in (plan.notes if plan else [])],
            "ok": ok, "why": why, "serial": state.get("serial"), "last_change": state.get("last_change"),
            "last_failure": state.get("last_failure")}


def self_update(c, b):
    h = b.get("helper") or {}
    if not h.get("sha256") or h.get("version") == VERSION:
        return False
    me = os.path.abspath(__file__)
    with open(me, "rb") as f:
        if hashlib.sha256(f.read()).hexdigest() == h["sha256"]:
            return False
    data = http(c, "GET", f"/site/v1/{c['customer']}/helper.py", timeout=60)
    if hashlib.sha256(data).hexdigest() != h["sha256"]:
        raise RuntimeError("the new helper didn't match the checksum in the hub's signed settings; kept the old one")
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "titt_site.py")
        with open(p, "wb") as f:
            f.write(data)
        if subprocess.run([sys.executable, "-m", "py_compile", p], capture_output=True).returncode != 0:
            raise RuntimeError("the new helper didn't compile; kept the old one")
        write_atomic(me, data.decode(), mode=0o750)
    log(f"updated myself to {h.get('version')}")
    return True


def run(force=False):
    c = config()
    if yaml is None:
        raise SystemExit("!! needs python3-yaml:  apt-get install -y python3-yaml")
    os.makedirs(VAR, exist_ok=True)
    spath = os.path.join(VAR, "state.json")
    state = read_json(spath, {}) or {}
    cfg = load_prom()
    try:
        b = fetch_bundle(c, state)
    except (urllib.error.URLError, OSError, ValueError, RuntimeError) as e:
        state["fetch_error"], state["fetch_error_at"] = str(e)[:300], time.time()
        write_atomic(spath, json.dumps(state, indent=1), mode=0o600)
        log("couldn't get the hub's settings: " + str(e)[:300])
        return 1
    state.pop("fetch_error", None)
    updated = self_update(c, b)
    if updated and os.environ.get("TITT_SITE_LOOP"):
        return 3                 # the Windows service starts the new copy
    if updated and not os.environ.get("TITT_SITE_NO_REEXEC"):
        os.execv(sys.executable, [sys.executable, os.path.abspath(__file__), "run"] + (["--force"] if force else []))
    plan = Plan(cfg)
    for key, fn in (("hub-list", lambda p: r_hub_list(p, b, state)), ("adopt", lambda p: r_adopt(p, b)),
                    ("empty-jobs", lambda p: r_empty_jobs(p, b)), ("snmp-system", lambda p: r_snmp_system(p, b)),
                    ("arp", lambda p: r_arp(p, b)), ("pve-multi", lambda p: r_pve_multi(p, b)),
                    ("extras", lambda p: r_extras(p, b, state))):
        if key in set(b.get("skip") or []):
            continue
        try:
            fn(plan)
        except Exception as e:
            plan.notes.append((key, f"couldn't look at this: {str(e)[:200]}"))
    ok, why = None, ""
    if plan.changed():
        # the same change failed less than an hour ago: don't retry every 2 minutes unless asked (Fix site setup)
        sig = hashlib.sha256(json.dumps([plan.done, sorted(plan.files)], sort_keys=True).encode()).hexdigest()
        fail = state.get("last_failure") or {}
        asked = b.get("serial") != state.get("serial")
        if fail.get("sig") == sig and time.time() - fail.get("at", 0) < 3600 and not (force or asked):
            ok, why = False, fail.get("why", "")
            plan.done = []
        else:
            ok, why = apply(plan)
            if ok:
                state["last_change"] = {"at": time.time(), "what": [t for _, t in plan.done]}
                state.pop("last_failure", None)
                log("repaired: " + "; ".join(t for _, t in plan.done))
            else:
                state["last_failure"] = {"at": time.time(), "why": why, "sig": sig, "what": [t for _, t in plan.done]}
                log("repair failed: " + why)
            cfg = load_prom()
    state["issued"], state["serial"] = b.get("issued", 0), b.get("serial")
    write_atomic(spath, json.dumps(state, indent=1), mode=0o600)
    try:
        http(c, "POST", f"/site/v1/{c['customer']}/report", report_data(cfg, state, plan, ok, why))
    except Exception as e:
        log("couldn't send the report to the hub: " + str(e)[:200])
    return 0 if ok in (None, True) else 2


# ------------------------------------------------------------------ install / uninstall
UNIT = """[Unit]
Description=TITT site helper: keep this Prometheus set up the way the hub wants
After=network-online.target prometheus.service

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 {opt}/titt_site.py run
TimeoutStartSec=600
"""
TIMER = """[Unit]
Description=TITT site helper every 2 minutes

[Timer]
OnBootSec=1min
OnUnitActiveSec=2min
RandomizedDelaySec=20

[Install]
WantedBy=timers.target
"""


def install(src):
    if WINDOWS:
        raise SystemExit("On Windows the hub's site set-up installs the helper (TITT Site - Helper service)")
    if os.geteuid() != 0 and not os.environ.get("TITT_SITE_UNIT_DIR"):
        raise SystemExit("Run as root")
    if not os.path.exists(PROM_CONF):
        raise SystemExit(f"!! No {PROM_CONF} here. Install this on the site's Prometheus box.")
    global yaml
    if yaml is None:
        subprocess.run(["apt-get", "install", "-y", "-qq", "python3-yaml"], capture_output=True)
        import yaml as _y
        yaml = _y
    if not shutil.which("openssl"):
        subprocess.run(["apt-get", "install", "-y", "-qq", "openssl"], capture_output=True)
    os.makedirs(OPT, exist_ok=True)
    os.makedirs(ETC, mode=0o700, exist_ok=True)
    shutil.copy2(os.path.join(src, "titt_site.py"), os.path.join(OPT, "titt_site.py"))
    os.chmod(os.path.join(OPT, "titt_site.py"), 0o750)
    shutil.copy2(os.path.join(src, "hub.pem"), os.path.join(ETC, "hub.pem"))
    c = read_json(os.path.join(src, "config.json"), {}) or {}
    tok = os.path.join(src, "token")
    if os.path.exists(tok):
        dst = c.get("token_file") or os.path.join(PROM_DIR, "hub_list_token")
        with open(tok) as f:
            t = f.read().strip()
        write_atomic(dst, t + "\n", mode=0o600)
        try:
            st = os.stat(PROM_CONF)
            owner = st.st_uid
            try:
                import pwd
                owner = pwd.getpwnam("prometheus").pw_uid
            except KeyError:
                pass
            os.chown(dst, owner, st.st_gid)
        except OSError:
            pass
        c["token_file"] = dst
    write_atomic(os.path.join(ETC, "config.json"), json.dumps(c, indent=1), mode=0o600)
    write_atomic(os.path.join(UNIT_DIR, "titt-site.service"), UNIT.format(opt=OPT))
    write_atomic(os.path.join(UNIT_DIR, "titt-site.timer"), TIMER)
    subprocess.run(["systemctl", "daemon-reload"], capture_output=True)
    subprocess.run(["systemctl", "enable", "--now", "titt-site.timer"], capture_output=True)
    print(f"TITT-SITE installed {VERSION} on {socket.gethostname()}")
    rc = subprocess.run([sys.executable, os.path.join(OPT, "titt_site.py"), "run"], timeout=900).returncode
    print(f"TITT-SITE first pass exit {rc}")
    return 0


def uninstall():
    subprocess.run(["systemctl", "disable", "--now", "titt-site.timer"], capture_output=True)
    for p in (os.path.join(UNIT_DIR, "titt-site.service"), os.path.join(UNIT_DIR, "titt-site.timer")):
        try:
            os.remove(p)
        except OSError:
            pass
    subprocess.run(["systemctl", "daemon-reload"], capture_output=True)
    shutil.rmtree(OPT, ignore_errors=True)
    print("Removed. Prometheus keeps its current settings; the hub's list file stays in place (it no longer updates).")


def main(argv):
    cmd = argv[1] if len(argv) > 1 else ""
    if cmd == "run":
        return run("--force" in argv)
    if cmd == "loop":
        os.environ["TITT_SITE_LOOP"] = "1"
        while True:
            try:
                rc = run("--force" in argv)
            except SystemExit as e:
                log(str(e))
                rc = 1
            except Exception as e:          # never let one bad pass stop the service
                log("pass failed: " + str(e)[:300])
                rc = 1
            if rc == 3:
                return 0
            time.sleep(int(os.environ.get("TITT_SITE_EVERY", "120")))
    if cmd == "status":
        print(json.dumps(read_json(os.path.join(VAR, "state.json"), {}), indent=1))
        return 0
    if cmd == "install" and len(argv) > 3 and argv[2] == "--from":
        return install(argv[3])
    if cmd == "uninstall":
        uninstall()
        return 0
    if cmd == "version":
        print(VERSION)
        return 0
    print(__doc__)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
