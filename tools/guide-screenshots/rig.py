"""Demo hub for guide screenshots: the real web app with made-up data (Acme Dental). Logs every Prometheus query."""
import json, os, re, sys, tempfile, time, random
HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.join(HERE, "..", "..", "step3", "app")
STATE = os.environ.get("RIG_STATE") or os.path.join(tempfile.gettempdir(), "titt-demo-state")
os.makedirs(STATE, exist_ok=True)
os.environ.update(STATE_DIR=STATE, CONFIG_DIR=STATE, AM_URL="http://am.test", PROM_URL="http://prom.test",
                  WEB_USER="admin", WEB_PASS="demo", WEB_PORT=os.environ.get("RIG_PORT", "8099"), REMOTE_CONF=os.path.join(STATE, "remote.json"), CUSTOMER_NAMES="acme=Acme Dental,north=Northfield Accountants")
sys.path.insert(0, APP)
sys.path.insert(0, HERE)
import json
open(os.path.join(STATE, "winrm.pass"), "w").write("demo")
json.dump({c: {"subnet_prefix": ["192.168.50."], "username": "DEMO\\svc-monitoring", "password_file": os.path.join(STATE, "winrm.pass")} for c in ("acme", "north")}, open(os.path.join(STATE, "remote.json"), "w"))
import fakedata as F
import requests
requests.get = F.fake_get
requests.post = F.fake_post
if os.environ.get("SNAPSHOT"):          # replay a real hub's test snapshot instead of the made-up Acme data
    import replay as RP
    snap = RP.load(os.environ["SNAPSHOT"])
    os.environ["CUSTOMER_NAMES"] = snap.get("customer_names", "")
    json.dump({c: {"subnet_prefix": ["192.0.2."], "username": "DEMO\\svc-monitoring", "password_file": os.path.join(STATE, "winrm.pass")}
               for c in RP.customers()}, open(os.path.join(STATE, "remote.json"), "w"))
    F.prom, F.prom_range, requests.get = RP.prom, RP.prom_range, RP.fake_get
    print(f"Replaying {os.environ['SNAPSHOT']}: hub {snap.get('hub_version')}, {len(snap['prom'])} queries, "
          f"recorded {time.strftime('%d %b %H:%M', time.localtime(snap['recorded_at']))}", flush=True)
import common
common.prom, common.prom_range = F.prom, F.prom_range
import investigate_web as W
import perf, web_perf  # noqa: F401 (imported now so their prom is the fake one)
for mod in list(sys.modules.values()):
    f = getattr(mod, "__file__", "") or ""
    if os.path.dirname(os.path.abspath(f)) == os.path.abspath(APP):
        if hasattr(mod, "prom"): mod.prom = F.prom
        if hasattr(mod, "prom_range"): mod.prom_range = F.prom_range
import actions
_real_ps = actions._ps
def _demo_ps(cust, machine, script):     # live mode on Machine > Performance: made-up samples, a few seconds apart
    if os.environ.get("SNAPSHOT"):
        raise actions.ActionError("Replaying a test snapshot: machines can't be asked live.")
    if "Get-Counter" in script:
        time.sleep(float(os.environ.get("DEMO_LIVE_DELAY", "2")))
        return F.fake_live()
    if "TITT exceptions" in script:      # Machine > Fix it > Firewall exceptions (hub 2.70.0)
        if "ConvertTo-Json" in script:
            return F.fake_firewall()
        return "Added 'Sage accounts': Sage.exe, in, from this PC's own network, office and home networks (1 rule(s))."
    return _real_ps(cust, machine, script)
actions._ps = _demo_ps
import firewall
_fw_list = firewall.list_rules
def _demo_fw_list(c, m):                 # the demo machines have no address, so skip the address check for this list
    real, actions.machine_ip = actions.machine_ip, (lambda c_, m_: "192.168.50.23")
    try:
        return _fw_list(c, m)
    finally:
        actions.machine_ip = real
firewall.list_rules = _demo_fw_list
import logging; logging.basicConfig(level=logging.WARNING)
W.serve()
