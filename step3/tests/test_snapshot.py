"""Test snapshot record and replay (hub 2.66.0).

1. Serves the demo hub's made-up data (tools/guide-screenshots/fakedata.py) as a fake Prometheus and Alertmanager.
2. Renders Today, Overview, machine pages and the phone app's API answers.
3. Records a test snapshot (snapshot.record) the way Settings > Hub health does.
4. Swaps the fake servers for the replayer (tools/guide-screenshots/replay.py) and renders the same things again:
   they must match, so the CI replay of a real hub's file shows what that hub showed.
5. Anonymising must leave no customer id, machine name or IP address from the original.

Run: python3 step3/tests/test_snapshot.py   (no network needed; exits 1 on a mismatch)
"""
import gzip
import json
import os
import re
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.join(HERE, "..", "app")
RIG = os.path.join(HERE, "..", "..", "tools", "guide-screenshots")
STATE = tempfile.mkdtemp(prefix="hub-snapshot-")
os.environ.update(STATE_DIR=STATE, CONFIG_DIR=STATE, AM_URL="http://am.test", PROM_URL="http://prom.test",
                  WEB_USER="admin", WEB_PASS="demo", CUSTOMER_NAMES="acme=Acme Dental,north=Northfield Accountants",
                  REMOTE_CONF=os.path.join(STATE, "remote.json"))
sys.path.insert(0, APP)
sys.path.insert(0, RIG)
open(os.path.join(STATE, "winrm.pass"), "w").write("demo")
json.dump({c: {"subnet_prefix": ["192.168.50."], "username": "DEMO\\svc", "password_file": os.path.join(STATE, "winrm.pass")}
           for c in ("acme", "north")}, open(os.path.join(STATE, "remote.json"), "w"))

import requests  # noqa: E402
import fakedata as F  # noqa: E402


class R:
    def __init__(s, d): s._d, s.status_code, s.text = d, 200, json.dumps(d)
    def json(s): return s._d
    def raise_for_status(s): pass


def fake_prometheus(url, *a, params=None, **kw):
    """The made-up data, answered the way a real Prometheus HTTP API answers."""
    if url.startswith("http://prom.test/api/v1/query_range"):
        res = [{"metric": l, "values": [[t, str(v)] for t, v in vals]}
               for l, vals in F.prom_range(params["query"], float(params["start"]), float(params["end"]), float(params["step"]))]
        return R({"status": "success", "data": {"resultType": "matrix", "result": res}})
    if url.startswith("http://prom.test/api/v1/query"):
        res = [{"metric": l, "value": [F.NOW, str(v)]} for l, v in F.prom(params["query"], params.get("time"))]
        return R({"status": "success", "data": {"resultType": "vector", "result": res}})
    return F.fake_get(url, *a, params=params, **kw)


requests.get = fake_prometheus
requests.post = F.fake_post
import investigate_web as W  # noqa: E402
import api  # noqa: E402
import snapshot  # noqa: E402

FAIL = []


def norm(s):
    s = re.sub(r"[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{8,}", "TOKEN", s)   # signed links carry their own expiry
    s = re.sub(r"\d+(\.\d+)?", "#", s)            # times and "3m ago" may move by a second
    s = re.sub(r"name=csrf value='[^']*'", "", s)
    return s


def render():
    out = {}
    out["today"] = W.today_page({})
    out["overview"] = W.overview()
    out["machines"] = W.machine_page({})
    for m in ("acme|XRAY-PC", "acme|ACME-SRV01", "north|NF-LAPTOP3"):
        out["machine " + m] = W.machine_page({"m": m, "tab": "health"})
    out["api alerts"] = json.dumps(api.alerts(W, {}, None), sort_keys=True)
    out["api machines"] = json.dumps(api.machines(W, {}, None), sort_keys=True)
    out["api machine"] = json.dumps(api.machine(W, {"c": "acme", "i": "XRAY-PC"}, None), sort_keys=True)
    return out


live = render()
for k, v in live.items():
    if not re.search(r"XRAY-PC|ACME-SRV01|NF-LAPTOP3", v):
        FAIL.append(f"live {k}: the demo machine XRAY-PC isn't on the page, so the comparison would prove nothing")

name = snapshot.record(W)
path = os.path.join(snapshot.OUT_DIR, name)
with gzip.open(path, "rt") as f:
    snap = json.load(f)
print(f"recorded {name}: {len(snap['prom'])} Prometheus answers, {len(snap['http'])} other answers, "
      f"{snap['pages']} pages ({snap['pages_failed']} failed), {os.path.getsize(path) // 1024} KB")
if oct(os.stat(path).st_mode & 0o777) != "0o600":
    FAIL.append("snapshot file should be readable by the hub only (0600)")
if not any(k.startswith("G am:/api/v2/alerts") for k in snap["http"]):
    FAIL.append("Alertmanager's alerts weren't recorded")
if snap["pages_failed"]:
    FAIL.append(f"{snap['pages_failed']} pages failed while recording")
for bad in ("demo", "svc"):
    if f'"{bad}"' in json.dumps(snap):
        FAIL.append(f"the snapshot holds a settings value ({bad})")

# ---- replay
import replay as RP  # noqa: E402
RP.load(path)
requests.get = RP.fake_get
import common  # noqa: E402
common._prom_get = lambda *a, **k: (_ for _ in ()).throw(AssertionError("replay must not reach Prometheus"))
for mod in list(sys.modules.values()):
    f = getattr(mod, "__file__", "") or ""
    if os.path.dirname(os.path.abspath(f)) == os.path.abspath(APP) or mod is common:
        if hasattr(mod, "prom"): mod.prom = RP.prom
        if hasattr(mod, "prom_range"): mod.prom_range = RP.prom_range
try:
    W.machines_cached.cache_clear()
except AttributeError:
    pass
import web_core  # noqa: E402
for attr in ("_MC", "_mc_cache"):
    if hasattr(web_core, attr):
        getattr(web_core, attr).clear()
again = render()
for k in live:
    a, b = norm(live[k]), norm(again[k])
    if a != b:
        i = next((n for n in range(min(len(a), len(b))) if a[n] != b[n]), min(len(a), len(b)))
        FAIL.append(f"replayed {k} differs at {i}: live …{a[max(0, i - 80):i + 80]!r}… replay …{b[max(0, i - 80):i + 80]!r}…")
try:
    misses = open("/tmp/titt-replay-miss.log").read().splitlines()
except OSError:
    misses = []

# ---- anonymise
anon = snapshot.anonymise(snap)
txt = json.dumps(anon)
for orig in ("XRAY-PC", "ACME-SRV01", "NF-LAPTOP3", '"acme"', '"north"', "192.168.50."):
    if orig.lower() in txt.lower():
        FAIL.append(f"anonymised snapshot still contains {orig}")
if not anon.get("anonymised") or "cust1=" not in anon["customer_names"]:
    FAIL.append("anonymised snapshot should carry made-up customer names")

for f in FAIL:
    print("FAIL", f)
print(f"{len(live)} views compared, {len(FAIL)} problems" + (f" (replay misses logged: {len(misses)})" if misses else ""))
sys.exit(1 if FAIL else 0)
