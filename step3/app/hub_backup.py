"""Nightly backup of the hub's own settings and state (hub 2.14.0). Runs as root (hub-backup.timer, 02:30,
or "Back up now" on Settings > Hub upkeep, which drops a trigger file watched by hub-backup.path).

What's saved: /etc/alert-assistant (config, secrets), /var/lib/alert-assistant (state: RustDesk/WireGuard settings,
fix history, AD clean-up key backups...), Prometheus and Alertmanager config (not the metric data), WireGuard
config. Into /var/backups/monitoring-hub/hub-YYYYmmdd-HHMM.tar.gz (root only, 600), newest 14 kept.
Optional BACKUP_COPY_DIR (e.g. a mounted NAS share) gets a copy too, newest 30 kept. From hub 2.57.0 a copy can also go
to another machine over SSH (offsite.py, set up on Settings > Hub upkeep > Off-hub safety).

Also, optionally, checks that Proxmox itself backed up the hub and the customer containers (vzdump):
/etc/alert-assistant/proxmox-backups.json, see INSTALL-GUIDE Part R.
"""
import glob
import json
import safefile
import logging
import os
import shutil
import subprocess
import sys
import tarfile
import time

import requests

STATE_DIR = os.environ.get("STATE_DIR", "/var/lib/alert-assistant")
STATUS = os.path.join(STATE_DIR, "backup-status.json")
TRIGGER_DIR = os.path.join(STATE_DIR, "triggers")
DEST = os.environ.get("BACKUP_DIR", "/var/backups/monitoring-hub")
COPY = os.environ.get("BACKUP_COPY_DIR", "")
KEEP, KEEP_COPY = 14, 30
PVE_CONF = os.environ.get("PROXMOX_BACKUPS_CONF", "/etc/alert-assistant/proxmox-backups.json")
SOURCES = ["/etc/alert-assistant", STATE_DIR, "/etc/prometheus", "/etc/alertmanager", "/etc/wireguard"]
UNITS = ["monitoring-hub", "alert-assistant", "investigate-web", "selfcheck", "hub-*", "*-report", "vuln-watch", "patch-night",
         "ad-cleanup", "prometheus", "alertmanager"]
SKIP_PARTS = ("/upgrade/", "/triggers/", "/reports/", ".tmp")   # big or throw-away
log = logging.getLogger("hub-backup")


def _filter(ti):
    p = "/" + ti.name
    if any(x in p for x in SKIP_PARTS) or p.startswith("/var/lib/prometheus") or "/data/" in p:
        return None
    if os.path.basename(p) in ("hub.db", "hub.db-journal"):     # added as a consistent snapshot instead (hub 2.57.0)
        return None
    return ti


def status():
    try:
        with open(STATUS) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _save_status(st):
    safefile.write_json(STATUS, st, mode=0o644, indent=1)


def _prune(folder, keep):
    files = sorted(glob.glob(os.path.join(folder, "hub-*.tar.gz")))
    for old in files[:-keep]:
        os.remove(os.path.abspath(old))


def make_backup():
    os.makedirs(DEST, mode=0o700, exist_ok=True)
    os.chmod(DEST, 0o700)
    name = time.strftime("hub-%Y%m%d-%H%M.tar.gz")
    path = os.path.join(DEST, name)
    old = os.umask(0o077)
    try:
        with tarfile.open(path + ".part", "w:gz") as t:
            for src in SOURCES:
                if os.path.exists(src):
                    t.add(src, arcname=src.lstrip("/"), filter=_filter)
            import store       # hub 2.57.0: the settings database, copied while nothing writes it
            snap = os.path.join(DEST, ".hub.db.snapshot")
            try:
                if store.snapshot(snap):
                    ti = t.gettarinfo(snap, arcname=os.path.join(STATE_DIR, store.DB_NAME).lstrip("/"))
                    st = os.stat(store.db_path())
                    ti.uid, ti.gid, ti.mode = st.st_uid, st.st_gid, 0o600
                    try:
                        import grp
                        import pwd
                        ti.uname, ti.gname = pwd.getpwuid(st.st_uid).pw_name, grp.getgrgid(st.st_gid).gr_name
                    except (KeyError, ImportError):
                        ti.uname = ti.gname = ""
                    with open(snap, "rb") as f:
                        t.addfile(ti, f)
            finally:
                if os.path.exists(snap):
                    os.remove(snap)
            for pat in UNITS:
                for u in sorted(glob.glob(f"/etc/systemd/system/{pat}.service") + glob.glob(f"/etc/systemd/system/{pat}.timer")
                                + glob.glob(f"/etc/systemd/system/{pat}.path")):
                    t.add(u, arcname=u.lstrip("/"))
        os.replace(path + ".part", path)
    finally:
        os.umask(old)
    os.chmod(path, 0o600)
    _prune(DEST, KEEP)
    res = {"ok": True, "at": time.time(), "file": path, "size": os.path.getsize(path)}
    if COPY:
        try:
            if not os.path.isdir(COPY):
                raise OSError(f"{COPY} isn't there (is the share mounted?)")
            shutil.copy2(path, os.path.join(COPY, name))
            _prune(COPY, KEEP_COPY)
            res["copy"] = os.path.join(COPY, name)
        except OSError as e:
            res.update(ok=False, error=f"Saved on the hub, but the copy to {COPY} failed: {e}")
    try:       # hub 2.57.0: copy to another machine over SSH (Settings > Hub upkeep > Off-hub safety)
        import offsite
        if offsite.copy_target():
            res["offsite"] = offsite.send(path)
    except Exception as e:
        res.update(ok=False, offsite_error=str(e)[:300],
                   error=f"Saved on the hub, but the copy to another machine failed: {str(e)[:300]}")
    return res


def proxmox_checks():
    """[{name, ok, detail}] for each guest listed in proxmox-backups.json. Empty when not configured."""
    try:
        with open(PVE_CONF) as f:
            conf = json.load(f)
    except (OSError, ValueError):
        return []
    out = []
    for srv in conf.get("servers", []):
        url = srv.get("url", "").rstrip("/")
        hdr = {"Authorization": f"PVEAPIToken={srv.get('token_id', '')}={srv.get('secret', '')}"}
        verify = srv.get("verify_tls", False)
        try:
            node = srv.get("node") or requests.get(f"{url}/api2/json/nodes", headers=hdr, verify=verify, timeout=15).json()["data"][0]["node"]
            tasks = requests.get(f"{url}/api2/json/nodes/{node}/tasks", headers=hdr, verify=verify, timeout=20,
                                 params={"typefilter": "vzdump", "limit": 200}).json().get("data", [])
        except Exception as e:
            for g in srv.get("guests", []):
                out.append({"name": f"Proxmox backup of {g.get('name', g.get('vmid'))}", "ok": False,
                            "detail": f"couldn't ask Proxmox at {url}: {str(e)[:120]}"})
            continue
        max_age = float(srv.get("max_age_hours", 36)) * 3600
        for g in srv.get("guests", []):
            vmid = str(g.get("vmid"))
            mine = [t for t in tasks if str(t.get("id", "")) in (vmid, "") and t.get("endtime")]
            # a vzdump task covering several guests has an empty id; only trust it if it's the only kind found
            exact = [t for t in mine if str(t.get("id", "")) == vmid] or mine
            good = [t for t in exact if t.get("status") == "OK"]
            last = max((t["endtime"] for t in good), default=0)
            failed = [t for t in exact if t.get("status") not in ("OK", None) and t["endtime"] > last]
            label = f"Proxmox backup of {g.get('name', vmid)}"
            if failed:
                out.append({"name": label, "ok": False, "detail": f"last backup failed: {failed[0].get('status')}"})
            elif time.time() - last > max_age:
                out.append({"name": label, "ok": False,
                            "detail": "no successful backup yet" if not last else
                            f"last good backup {int((time.time() - last) // 3600)} h ago"})
            else:
                out.append({"name": label, "ok": True, "detail": time.strftime("last good backup %d %b %H:%M", time.localtime(last))})
    return out


def request_backup():
    """Called by the web page (not root): ask hub-backup.path to run a backup now."""
    os.makedirs(TRIGGER_DIR, exist_ok=True)
    with open(os.path.join(TRIGGER_DIR, "backup"), "w") as f:
        f.write(str(time.time()))


def main():
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    trig = os.path.join(TRIGGER_DIR, "backup")
    if os.path.exists(trig):
        os.remove(trig)
    st = status()
    try:
        res = make_backup()
    except Exception as e:
        log.exception("backup failed")
        res = {"ok": False, "at": time.time(), "error": str(e)[:300]}
    if res.get("ok"):
        st["last_ok"] = res
    st["last"] = res
    try:
        st["proxmox"] = proxmox_checks()
        st["proxmox_at"] = time.time()
    except Exception as e:
        log.exception("proxmox check failed")
    _save_status(st)
    log.info("backup: %s", res)
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main())
