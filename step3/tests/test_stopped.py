"""Machines the hub stopped checking (hub 2.68.0): stopped.find() and where it shows.

The case from 16 Dec: at home, every VM the hub had added (SQL-APP, OFFICE-PC1...) stopped being checked at the same
minute. They had no up series at all, so they vanished from Overview and Machines without a word.

Run: python3 step3/tests/test_stopped.py   (no network needed)"""
import os
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "app"))
os.environ["STATE_DIR"] = tempfile.mkdtemp(prefix="hub-stopped-")
os.environ.setdefault("CONFIG_DIR", os.environ["STATE_DIR"])
import stopped  # noqa: E402

NOW = time.time()
UP = [({"customer": "home", "instance": "OWNER-DT", "job": "windows"}, 0.0),      # off, but still checked
      ({"customer": "home", "instance": "pvehome", "job": "linux"}, 1.0),
      ({"customer": "bwl", "instance": "BWLFS01", "job": "windows"}, 1.0),
      ({"customer": "bwl", "instance": "renamed-pc", "job": "windows"}, 1.0)]
SEEN = [({"customer": "home", "instance": "SQL-APP", "job": "windows"}, NOW - 18 * 3600),
        ({"customer": "home", "instance": "OFFICE-PC1", "job": "windows"}, NOW - 18 * 3600),
        ({"customer": "home", "instance": "OLDPC", "job": "windows"}, NOW - 3 * 86400),
        ({"customer": "home", "instance": "GONE-PC", "job": "windows"}, NOW - 2 * 86400),
        ({"customer": "home", "instance": "OWNER-DT", "job": "windows"}, NOW - 600),
        ({"customer": "bwl", "instance": "RENAMED-PC", "job": "windows"}, NOW - 3600),
        ({"customer": "bwl", "instance": "BWLFS01", "job": "windows"}, NOW)]
STATE = {"home": {"added": {"SQL-APP": {"job": "windows"}, "OFFICE-PC1": {"job": "windows"}}, "sd_seen": NOW - 4 * 3600,
                  "uninstalled": {"GONE-PC": {"at": NOW}}}}


def fake_prom(q, at=None):
    return SEEN if "last_over_time" in q else UP


stopped.prom = fake_prom
import discovery  # noqa: E402
discovery._load = lambda: STATE
FAIL = []


def check(ok, what):
    print(("ok   " if ok else "FAIL ") + what)
    if not ok:
        FAIL.append(what)


rows = stopped.find(fresh=True)
names = [r["name"] for r in rows]
check(set(names) == {"SQL-APP", "OFFICE-PC1", "OLDPC"}, f"lost machines are found, and only those: {names}")
check("GONE-PC" not in names, "a machine whose agent was uninstalled isn't listed")
check("OWNER-DT" not in names, "a switched-off machine that's still checked isn't listed")
check("RENAMED-PC" not in names, "a machine still checked under another case isn't listed")
by = {r["name"]: r for r in rows}
check("hasn't fetched" in by["SQL-APP"]["why"], "list on the hub but not fetched by the site: says so")
check("No longer on the hub's list" in by["OLDPC"]["why"], "machine not on the hub's list: says so")
card = stopped.card(None, lambda c: c.upper())
check("stopped checking 3 machines" in card and "SQL-APP" in card and "HOME" in card, "Overview card names them")
check(stopped.card("bwl") == "", "no card for a customer with none")
check("stopped checking SQL-APP" in stopped.notice("home", "SQL-APP"), "machine page explains it")
check(stopped.notice("home", "OWNER-DT") == "", "no notice for a machine that's still checked")
STATE["home"]["sd_seen"] = NOW - 60
stopped._CACHE[1] = None
check("isn't checking it" in stopped.one("home", "OFFICE-PC1")["why"], "list fetched recently: points at the site's Prometheus")
print(f"{len(FAIL)} problems")
sys.exit(1 if FAIL else 0)
