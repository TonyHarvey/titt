"""Checks for the hub database (store.py, hub 2.57.0) and safe file writes (safefile.py). No network, stdlib only.

python3 step3/tests/test_store.py
"""
import json
import multiprocessing
import os
import sqlite3
import sys
import tempfile
import time

STATE = tempfile.mkdtemp(prefix="hub-store-")
os.environ["STATE_DIR"] = STATE
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "app"))

import safefile  # noqa: E402
import store  # noqa: E402

FAILS = []


def check(cond, what):
    print(("ok   " if cond else "FAIL ") + what)
    if not cond:
        FAILS.append(what)


def p(name):
    return os.path.join(STATE, name)


# ---- moving the old files in
with open(p("power.json"), "w") as f:
    json.dump({"bwl": {"pence": 24.5}}, f)
with open(p("alert_history.jsonl"), "w") as f:
    f.write('{"t": 100, "status": "firing"}\n{"t": 200, "status": "resol\n{"t": 300, "status": "resolved"}\n')
with open(p("actions.log"), "w") as f:
    f.write('{"time": "2026-12-01T10:00:00", "action": "a"}\n{"time": "2026-12-02T10:00:00", "action": "b"}\n')

check(store.load(p("power.json"), {}) == {"bwl": {"pence": 24.5}}, "an old JSON file is copied into hub.db on first use")
check([r["t"] for r in store.read_log(p("alert_history.jsonl"))] == [100, 300],
      "an old log is copied in, skipping a half-written line")
check([r["action"] for r in store.tail(p("actions.log"), 5)] == ["b", "a"], "the audit log's newest rows come first")
check(os.path.exists(p("power.json")), "the old file is left where it was (a downgrade still finds it)")
with open(p("power.json"), "w") as f:
    json.dump({"bwl": {"pence": 1}}, f)
check(store.load(p("power.json"))["bwl"]["pence"] == 24.5, "after the move, the old file is ignored")
check(oct(os.stat(store.db_path()).st_mode & 0o777) == "0o600", "hub.db is 600 (it holds tokens and sign-in data)")

# ---- read() behaves like json.load(open()) for the existing try/except code
try:
    store.read(p("nothing-here.json"))
    check(False, "read() of a missing name raises FileNotFoundError")
except FileNotFoundError:
    check(True, "read() of a missing name raises FileNotFoundError")
check(store.load(p("nothing-here.json"), {"x": 1}) == {"x": 1}, "load() gives the default for a missing name")

# ---- save / update / delete / changed
store.save(p("notify.json"), {"MAIL_TO": "a@example.com"})
t1 = store.changed(p("notify.json"))
time.sleep(0.01)
store.update(p("notify.json"), lambda d: d.__setitem__("SMTP_USER", "hub@example.com"), {})
check(store.load(p("notify.json")) == {"MAIL_TO": "a@example.com", "SMTP_USER": "hub@example.com"}, "update() changes in place")
check(store.changed(p("notify.json")) > t1, "changed() moves on after a save (caches re-read)")
store.delete(p("notify.json"))
check(store.load(p("notify.json")) is None and store.changed(p("notify.json")) == 0, "delete() removes it")

# ---- root's status files stay plain files
store.save(p("selfcheck.json"), {"time": 1}, mode=0o644)
check(json.load(open(p("selfcheck.json"))) == {"time": 1} and oct(os.stat(p("selfcheck.json")).st_mode & 0o777) == "0o644",
      "selfcheck.json (written by root) stays a plain 644 file")
sub = os.path.join(STATE, "onboard")
store.save(os.path.join(sub, "request.json"), {"a": 1}, mode=0o600)
check(os.path.exists(os.path.join(sub, "request.json")), "files in sub-folders (root helper requests) stay files")


# ---- two processes adding at once: no change is lost
def worker(i):
    os.environ["STATE_DIR"] = STATE
    for k in range(40):
        store.update(p("discovery.json"), lambda d: d.__setitem__(f"{i}-{k}", k), {})
        store.append(p("autoheal_log.jsonl"), {"t": time.time(), "w": i, "k": k})


procs = [multiprocessing.get_context("fork").Process(target=worker, args=(i,)) for i in range(6)]   # 3.14 defaults to forkserver
[x.start() for x in procs]
[x.join() for x in procs]
check(len(store.load(p("discovery.json"), {})) == 240, f"6 processes x 40 updates: {len(store.load(p('discovery.json'), {}))} of 240 kept")
check(len(store.read_log(p("autoheal_log.jsonl"))) == 240, "6 processes x 40 log rows all kept")
check(len(store.read_log(p("autoheal_log.jsonl"), since=time.time() + 60)) == 0, "read_log(since=) filters by time")

# ---- the backup copy is a complete, readable database
snap = os.path.join(STATE, "snap.db")
check(store.snapshot(snap), "snapshot() makes a copy")
c = sqlite3.connect(snap)
check(c.execute("SELECT COUNT(*) FROM events WHERE log='autoheal_log.jsonl'").fetchone()[0] == 240, "the copy has every row")
c.close()
ok, detail = store.check()
check(ok, f"health check: {detail}")

# ---- safefile
safefile.write_json(p("x.json"), {"a": 1}, mode=0o600)
safefile.write_json(p("x.json"), {"a": 2})
check(json.load(open(p("x.json"))) == {"a": 2} and oct(os.stat(p("x.json")).st_mode & 0o777) == "0o600",
      "write_json keeps the old file's permissions")
check(not [n for n in os.listdir(STATE) if n.endswith(".tmp")], "no temp files left behind")

print()
if FAILS:
    print(f"{len(FAILS)} store check(s) failed")
    sys.exit(1)
print("All store checks passed.")
