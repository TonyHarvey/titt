"""One-click hub upgrade (hub 2.14.0).

The web page (running as alert-assistant, not root) saves an uploaded hub-X.Y.Z.tar.gz to
/var/lib/alert-assistant/upgrade/incoming.tar.gz. hub-upgrade.path (root) notices it and runs this script, which:
  1. checks the bundle (only files under step3/, no links or ../ paths, has VERSION + upgrade.sh + app/version.py),
  2. backs up the hub's settings first (hub_backup.make_backup),
  3. unpacks it to /root/step3 (the same place the manual steps use) and runs step3/upgrade.sh,
  4. writes the result to upgrade-status.json and upgrade.log for the page to show.
"""
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import tarfile
import time

STATE_DIR = os.environ.get("STATE_DIR", "/var/lib/alert-assistant")
UP_DIR = os.path.join(STATE_DIR, "upgrade")
INCOMING = os.path.join(UP_DIR, "incoming.tar.gz")
STATUS = os.path.join(UP_DIR, "status.json")
LOG = os.path.join(UP_DIR, "upgrade.log")
TARGET = os.environ.get("UPGRADE_TARGET", "/root")
MAX_BYTES = 60 * 1024 * 1024
log = logging.getLogger("hub-upgrade")


def status():
    try:
        with open(STATUS) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _save(st):
    os.makedirs(UP_DIR, exist_ok=True)
    with open(STATUS + ".tmp", "w") as f:
        json.dump(st, f, indent=1)
    os.chmod(STATUS + ".tmp", 0o644)
    os.replace(STATUS + ".tmp", STATUS)


def check_bundle(path):
    """Returns the bundle's version, or raises ValueError with a plain reason."""
    if os.path.getsize(path) > MAX_BYTES:
        raise ValueError("file is too big to be a hub bundle")
    try:
        t = tarfile.open(path, "r:gz")
    except (tarfile.TarError, OSError):
        raise ValueError("not a .tar.gz file (use the hub-X.Y.Z.tar.gz I sent, not the agent .zip)")
    with t:
        names = set()
        for m in t.getmembers():
            n = m.name
            if n.startswith("/") or ".." in n.split("/") or not (n == "step3" or n.startswith("step3/")):
                raise ValueError(f"unexpected path in the bundle: {n[:80]}")
            if not (m.isfile() or m.isdir()):
                raise ValueError(f"links aren't allowed in the bundle: {n[:80]}")
            names.add(n)
        for need in ("step3/VERSION", "step3/upgrade.sh", "step3/app/version.py"):
            if need not in names:
                raise ValueError(f"this isn't a hub bundle ({need} missing)")
        ver = t.extractfile("step3/VERSION").read(40).decode(errors="replace").strip()
    if not re.fullmatch(r"\d+\.\d+\.\d+", ver):
        raise ValueError(f"bundle version '{ver[:20]}' doesn't look right")
    return ver


def save_upload(data, user):
    """Called by the web page: store the upload for the root service. Checks it first so mistakes show at once."""
    os.makedirs(UP_DIR, exist_ok=True)
    tmp = INCOMING + ".part"
    with open(tmp, "wb") as f:
        f.write(data)
    try:
        ver = check_bundle(tmp)
    except ValueError:
        os.remove(tmp)
        raise
    _save({"state": "queued", "version": ver, "user": user, "at": time.time()})
    os.replace(tmp, INCOMING)    # this is what hub-upgrade.path waits for
    return ver


def _vt(v):
    return tuple(int(x) for x in v.split("."))


def main():
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    if not os.path.exists(INCOMING):
        return 0
    st = status()
    work = INCOMING + ".running"
    os.replace(INCOMING, work)
    logf = open(LOG, "w")
    os.chmod(LOG, 0o644)
    try:
        ver = check_bundle(work)
        sys.path.insert(0, "/opt/alert-assistant/app")
        try:
            from version import HUB_VERSION as cur
        except Exception:
            cur = "0.0.0"
        st.update(state="running", version=ver, started=time.time(), previous=cur)
        _save(st)
        logf.write(f"Upgrading hub {cur} -> {ver}\n")
        try:
            import hub_backup
            b = hub_backup.make_backup()
            logf.write(f"Settings backed up first: {b.get('file')}\n")
        except Exception as e:
            logf.write(f"Warning: backup before upgrade failed: {e}\n")
        dest = os.path.join(TARGET, "step3")
        if os.path.isdir(dest):
            shutil.rmtree(os.path.abspath(dest))
        with tarfile.open(work, "r:gz") as t:
            t.extractall(TARGET, filter="data") if hasattr(tarfile, "data_filter") else t.extractall(TARGET)
        logf.flush()
        # upgrade.sh restarts monitoring-hub (this page) but not this service
        r = subprocess.run(["sh", os.path.join(dest, "upgrade.sh")], stdout=logf, stderr=subprocess.STDOUT, timeout=900)
        ok = r.returncode == 0
        st.update(state="done" if ok else "failed", finished=time.time(),
                  result=(f"Hub upgraded from {cur} to {ver}." if ok else f"upgrade.sh failed (exit {r.returncode}); see the log below."))
        if ok and _vt(ver) < _vt(cur):
            st["result"] += f" Note: {ver} is older than {cur} (downgrade)."
    except Exception as e:
        log.exception("upgrade failed")
        logf.write(f"\nFAILED: {e}\n")
        st.update(state="failed", finished=time.time(), result=f"Upgrade failed: {e}")
    finally:
        logf.close()
        if os.path.exists(work):
            os.remove(work)
        _save(st)
    return 0 if st.get("state") == "done" else 1


if __name__ == "__main__":
    sys.exit(main())
