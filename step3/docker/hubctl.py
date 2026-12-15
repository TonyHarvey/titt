#!/usr/bin/env python3
"""Tiny service manager for the hub's Docker image (hub 2.31.0).

Docker has no systemd, but the hub's installer, upgrade.sh, onboarding and self-check all speak systemctl. So this
runs the hub's own systemd unit files from /etc/systemd/system (the same files a Proxmox or VM install uses):

    hubctl.py serve                 the supervisor (started by entrypoint.sh)
    systemctl ... / journalctl ...  shims in /usr/local/bin that call  hubctl.py systemctl|journalctl ...

Understood: Type=simple/oneshot services (ExecStart, User, Environment, EnvironmentFile, WorkingDirectory,
Restart=always), .timer units with OnCalendar=*:0/N or *-*-* HH:MM[:SS], .path units with PathExists= /
DirectoryNotEmpty=, and wg-quick@wg0. Only enabled units run; the enabled list is kept in
/etc/alert-assistant/hubctl-enabled.json (a Docker volume, root only).
"""
import json
import os
import pwd
import re
import shlex
import signal
import socket
import socketserver
import subprocess
import sys
import threading
import time

UNIT_DIR = os.environ.get("HUBCTL_UNITS", "/etc/systemd/system")
SOCK = os.environ.get("HUBCTL_SOCK", "/run/hubctl.sock")
ENABLED = os.environ.get("HUBCTL_ENABLED", "/etc/alert-assistant/hubctl-enabled.json")
LOGS = os.environ.get("HUBCTL_LOGS", "/var/log/hub")
LOG_MAX = 5 * 1024 * 1024
WG = "wg-quick@wg0"


# ------------------------------------------------------------------ unit files
def norm(name):
    name = name.strip()
    if name.startswith("wg-quick@"):
        return name.replace(".service", "")
    return name if re.search(r"\.(service|timer|path)$", name) else name + ".service"


def parse_unit(name):
    """{section: {key: [values]}} with line continuations joined; None if there's no such file."""
    path = os.path.join(UNIT_DIR, name)
    if not os.path.isfile(path):
        return None
    out, sec, buf = {}, None, ""
    for raw in open(path):
        line = raw.rstrip("\n")
        if buf:
            line = buf + " " + line.strip()
            buf = ""
        if line.endswith("\\"):
            buf = line[:-1].rstrip()
            continue
        s = line.strip()
        if not s or s[0] in "#;":
            continue
        m = re.match(r"^\[(.+)\]$", s)
        if m:
            sec = out.setdefault(m.group(1), {})
            continue
        if sec is not None and "=" in s:
            k, v = s.split("=", 1)
            sec.setdefault(k.strip(), []).append(v.strip())
    return out


def env_file(path):
    env = {}
    try:
        for line in open(path):
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            v = v.strip()
            if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
                v = v[1:-1]
            env[k.strip()] = v
    except OSError:
        pass
    return env


def service_spec(name):
    u = parse_unit(name)
    if not u or "Service" not in u:
        return None
    s = u["Service"]
    env = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"}
    for e in s.get("Environment", []):
        for part in shlex.split(e):
            if "=" in part:
                k, v = part.split("=", 1)
                env[k] = v
    for f in s.get("EnvironmentFile", []):
        env.update(env_file(f.lstrip("-")))
    user = (s.get("User") or ["root"])[-1]
    pw = pwd.getpwnam(user)
    env.update(HOME=pw.pw_dir if os.path.isdir(pw.pw_dir) else "/", USER=user)
    state = (s.get("StateDirectory") or [""])[-1]
    if state:
        d = os.path.join("/var/lib", state)
        os.makedirs(d, exist_ok=True)
        os.chown(d, pw.pw_uid, pw.pw_gid)
        env["STATE_DIRECTORY"] = d
    return {"cmd": shlex.split(s["ExecStart"][-1].lstrip("-@+!")), "user": pw, "env": env,
            "cwd": (s.get("WorkingDirectory") or ["/"])[-1], "type": (s.get("Type") or ["simple"])[-1],
            "restart": (s.get("Restart") or ["no"])[-1]}


def next_calendar(expr, after):
    """Next run time after `after` for the two OnCalendar forms the hub uses; None if not understood."""
    expr = expr.strip()
    m = re.fullmatch(r"\*:0/(\d+)(?::00)?", expr)
    if m:
        step = int(m.group(1)) * 60
        return (int(after) // step + 1) * step
    m = re.fullmatch(r"(?:\*-\*-\* )?(\d{1,2}):(\d{2})(?::(\d{2}))?", expr)
    if m or expr == "daily":
        h, mi, se = (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)) if m else (0, 0, 0)
        lt = time.localtime(after)
        t = time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, h, mi, se, 0, 0, -1))
        return t if t > after else time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday + 1, h, mi, se, 0, 0, -1))
    return None


# ------------------------------------------------------------------ supervisor
class Supervisor:
    def __init__(self):
        self.lock = threading.RLock()
        self.procs = {}       # unit -> Popen
        self.results = {}     # unit -> last exit code (oneshots and crashes)
        self.wanted = set()   # long-running services that should be up
        self.next_timer = {}
        self.path_last = {}
        self.stopping = False
        self.enabled = set(self._load_enabled())

    # enabled list
    def _load_enabled(self):
        try:
            with open(ENABLED) as f:
                return json.load(f)
        except (OSError, ValueError):
            return []

    def _save_enabled(self):
        os.makedirs(os.path.dirname(ENABLED), exist_ok=True)
        tmp = ENABLED + ".tmp"
        with open(tmp, "w") as f:
            json.dump(sorted(self.enabled), f)
        os.chmod(tmp, 0o600)
        os.replace(tmp, ENABLED)

    # processes
    def _log(self, unit):
        os.makedirs(LOGS, exist_ok=True)
        p = os.path.join(LOGS, unit + ".log")
        try:
            if os.path.getsize(p) > LOG_MAX:
                os.replace(p, p + ".1")
        except OSError:
            pass
        return open(p, "ab")

    def running(self, unit):
        p = self.procs.get(unit)
        return p is not None and p.poll() is None

    def _spawn(self, unit):
        spec = service_spec(unit)
        if not spec:
            raise RuntimeError(f"Unit {unit} not found.")
        pw = spec["user"]

        def demote():
            os.setsid()
            if pw.pw_uid != 0:
                os.setgroups([g for g in _groups(pw.pw_name)])
                os.setgid(pw.pw_gid)
                os.setuid(pw.pw_uid)
        log = self._log(unit)
        log.write(f"--- {time.strftime('%Y-%m-%d %H:%M:%S')} starting {unit}\n".encode())
        log.flush()
        p = subprocess.Popen(spec["cmd"], cwd=spec["cwd"] if os.path.isdir(spec["cwd"]) else "/", env=spec["env"],
                             stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, preexec_fn=demote)
        log.close()
        self.procs[unit] = p
        p._hub_spec = spec
        return p

    def start(self, unit, block=False):
        if unit == WG:
            return self._wg("up")
        if unit.endswith(".timer") or unit.endswith(".path"):
            return 0   # timers/paths are active while enabled
        with self.lock:
            spec = service_spec(unit)
            if not spec:
                raise RuntimeError(f"Unit {unit} not found.")
            if spec["type"] != "oneshot":
                self.wanted.add(unit)
            if self.running(unit):
                p = self.procs[unit]
            else:
                p = self._spawn(unit)
        if spec["type"] == "oneshot" and block:
            rc = p.wait()
            self.results[unit] = rc
            return rc
        return 0

    def stop(self, unit):
        if unit == WG:
            return self._wg("down")
        with self.lock:
            self.wanted.discard(unit)
            p = self.procs.get(unit)
        if p is None or p.poll() is not None:
            return 0
        try:
            os.killpg(p.pid, signal.SIGTERM)
        except ProcessLookupError:
            return 0
        try:
            p.wait(timeout=20)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)
            p.wait()
        return 0

    def restart(self, unit, block=False):
        if unit == WG:
            self._wg("down")
            return self._wg("up")
        self.stop(unit)
        return self.start(unit, block)

    def reload(self, unit):
        p = self.procs.get(unit)
        if p is not None and p.poll() is None:
            os.kill(p.pid, signal.SIGHUP)
            return 0
        return self.start(unit)

    def _wg(self, how):
        up = subprocess.run(["ip", "link", "show", "wg0"], capture_output=True).returncode == 0
        if (how == "up") == up:
            return 0
        if how == "up" and not os.path.exists("/etc/wireguard/wg0.conf"):
            return 1
        with self._log(WG) as log:
            return subprocess.run(["wg-quick", how, "wg0"], stdout=log, stderr=subprocess.STDOUT).returncode

    def active(self, unit):
        if unit == WG:
            return subprocess.run(["ip", "link", "show", "wg0"], capture_output=True).returncode == 0
        if unit.endswith(".timer") or unit.endswith(".path"):
            return unit in self.enabled
        return self.running(unit)

    def enable(self, units, now):
        with self.lock:
            self.enabled.update(units)
            self._save_enabled()
        rc = 0
        for u in units:
            if now:
                rc |= self.start(u) or 0
        return rc

    def disable(self, units, now):
        with self.lock:
            self.enabled.difference_update(units)
            self._save_enabled()
        for u in units:
            if now:
                self.stop(u)
        return 0

    # the loop: restart crashed services, fire timers and paths
    def tick(self):
        now = time.time()
        with self.lock:
            for unit, p in list(self.procs.items()):
                rc = p.poll()
                if rc is None:
                    continue
                self.results[unit] = rc
                if unit in self.wanted and not self.stopping:
                    if not hasattr(p, "_hub_died"):
                        p._hub_died = now
                    elif now - p._hub_died >= 5:
                        try:
                            self._spawn(unit)
                        except Exception as e:
                            sys.stderr.write(f"hubctl: restarting {unit} failed: {e}\n")
            enabled = sorted(self.enabled)
        for unit in enabled:
            if unit.endswith(".timer"):
                self._timer(unit, now)
            elif unit.endswith(".path"):
                self._path(unit, now)

    def _timer(self, unit, now):
        u = parse_unit(unit) or {}
        cal = (u.get("Timer", {}).get("OnCalendar") or [""])[-1]
        if unit not in self.next_timer:
            self.next_timer[unit] = next_calendar(cal, now)
        due = self.next_timer[unit]
        if due and now >= due:
            self.next_timer[unit] = next_calendar(cal, now)
            svc = (u.get("Timer", {}).get("Unit") or [unit[:-6] + ".service"])[-1]
            if not self.running(svc):
                try:
                    self.start(svc)
                except Exception as e:
                    sys.stderr.write(f"hubctl: {unit}: {e}\n")

    def _path(self, unit, now):
        u = parse_unit(unit) or {}
        sec = u.get("Path", {})
        hit = any(os.path.exists(p) for p in sec.get("PathExists", [])) or any(
            os.path.isdir(p) and os.listdir(p) for p in sec.get("DirectoryNotEmpty", []))
        if not hit:
            return
        svc = (sec.get("Unit") or [unit[:-5] + ".service"])[-1]
        last, seen = self.path_last.get(unit, (0, None))
        snap = []
        for p in sec.get("PathExists", []):
            try:
                snap.append((p, os.path.getmtime(p)))
            except OSError:
                pass
        snap = tuple(sorted(snap))
        # the service removes its trigger file; if the SAME file is still there after a run, wait a minute before trying
        # again. A new request (a new file) starts it straight away, like systemd does.
        if self.running(svc) or (snap == seen and now - last < 60):
            return
        self.path_last[unit] = (now, snap)
        try:
            self.start(svc)
        except Exception as e:
            sys.stderr.write(f"hubctl: {unit}: {e}\n")

    def boot(self):
        for u in sorted(self.enabled):
            if u == WG or u.endswith(".service"):
                try:
                    self.start(u)
                except Exception as e:
                    sys.stderr.write(f"hubctl: starting {u} failed: {e}\n")

    def shutdown(self):
        self.stopping = True
        for u in list(self.procs):
            self.stop(u)
        self._wg("down")


def _groups(user):
    import grp
    pw = pwd.getpwnam(user)
    return sorted({pw.pw_gid} | {g.gr_gid for g in grp.getgrall() if user in g.gr_mem})


SUP = None


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        try:
            req = json.loads(self.rfile.readline() or b"{}")
            out = dispatch(req)
        except Exception as e:
            out = {"rc": 1, "out": f"hubctl: {e}\n"}
        self.wfile.write((json.dumps(out) + "\n").encode())


def dispatch(req):
    verb, units, now, block = req.get("verb"), [norm(u) for u in req.get("units", [])], req.get("now"), req.get("block", True)
    s, rc, out = SUP, 0, ""
    if verb == "daemon-reload":
        return {"rc": 0, "out": ""}
    if verb in ("start", "restart", "try-restart", "reload-or-restart", "reload"):
        for u in units:
            if verb == "start":
                rc |= s.start(u, block) or 0
            elif verb == "reload":
                rc |= s.reload(u) or 0
            elif verb == "try-restart" and not s.running(u):
                continue
            else:
                rc |= s.restart(u, block) or 0
    elif verb == "stop":
        for u in units:
            s.stop(u)
    elif verb == "enable":
        rc = s.enable(units, now)
    elif verb == "disable":
        rc = s.disable(units, now)
    elif verb == "is-active":
        st = [("active" if s.active(u) else "inactive") for u in units]
        out, rc = "\n".join(st) + "\n", 0 if all(x == "active" for x in st) else 3
    elif verb == "is-enabled":
        st = [("enabled" if u in s.enabled else "disabled") for u in units]
        out, rc = "\n".join(st) + "\n", 0 if all(x == "enabled" for x in st) else 1
    elif verb == "is-failed":
        st = [("failed" if s.results.get(u, 0) not in (0, None) and not s.running(u) else "active") for u in units]
        out, rc = "\n".join(st) + "\n", 0 if any(x == "failed" for x in st) else 1
    elif verb == "status":
        for u in units:
            out += f"{u}: {'active (running)' if s.active(u) else 'inactive'}; enabled={u in s.enabled}; last exit={s.results.get(u)}\n"
            out += tail(u, 10)
    elif verb == "list-timers":
        for u in sorted(x for x in s.enabled if x.endswith(".timer")):
            nt = s.next_timer.get(u)
            out += f"{time.strftime('%Y-%m-%d %H:%M', time.localtime(nt)) if nt else '-':<18} {u}\n"
    else:
        return {"rc": 0, "out": ""}   # anything else: quietly fine, as with a real systemd that has nothing to do
    return {"rc": rc, "out": out}


def tail(unit, n):
    try:
        with open(os.path.join(LOGS, norm(unit) + ".log"), "rb") as f:
            return b"".join(f.readlines()[-n:]).decode(errors="replace")
    except OSError:
        return ""


def serve():
    global SUP
    SUP = Supervisor()
    try:
        os.remove(SOCK)
    except OSError:
        pass
    srv = socketserver.ThreadingUnixStreamServer(SOCK, Handler)
    os.chmod(SOCK, 0o600)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *a: stop.set())
    signal.signal(signal.SIGINT, lambda *a: stop.set())
    SUP.boot()
    while not stop.wait(2):
        try:
            SUP.tick()
        except Exception as e:
            sys.stderr.write(f"hubctl: {e}\n")
    SUP.shutdown()
    srv.shutdown()


# ------------------------------------------------------------------ the systemctl / journalctl shims
def client(req):
    s = socket.socket(socket.AF_UNIX)
    try:
        s.connect(SOCK)
    except OSError:
        return None
    s.sendall((json.dumps(req) + "\n").encode())
    data = b""
    while not data.endswith(b"\n"):
        chunk = s.recv(65536)
        if not chunk:
            break
        data += chunk
    return json.loads(data or b'{"rc": 1, "out": ""}')


def systemctl(args):
    flags = {a for a in args if a.startswith("-")}
    words = [a for a in args if not a.startswith("-")]
    if not words:
        return 0
    verb, units = words[0], words[1:]
    res = client({"verb": verb, "units": units, "now": "--now" in flags, "block": "--no-block" not in flags})
    if res is None:
        # supervisor not running (e.g. while building the image): nothing to start or stop
        if verb in ("is-active", "is-enabled", "is-failed"):
            return 3
        return 0
    if res.get("out") and not ({"-q", "--quiet"} & flags):
        sys.stdout.write(res["out"])
    return res.get("rc", 0)


def journalctl(args):
    unit, n = None, 30
    it = iter(range(len(args)))
    for i in it:
        a = args[i]
        if a in ("-u", "--unit") and i + 1 < len(args):
            unit = args[i + 1]
            next(it, None)
        elif a.startswith("--unit="):
            unit = a.split("=", 1)[1]
        elif a == "-n" and i + 1 < len(args):
            n = int(args[i + 1]) if args[i + 1].isdigit() else n
            next(it, None)
    if unit:
        sys.stdout.write(tail(unit, n))
    return 0


if __name__ == "__main__":
    cmd, rest = (sys.argv[1] if len(sys.argv) > 1 else ""), sys.argv[2:]
    if cmd == "serve":
        serve()
    elif cmd == "systemctl":
        sys.exit(systemctl(rest))
    elif cmd == "journalctl":
        sys.exit(journalctl(rest))
    else:
        sys.exit(__doc__)
