"""Cross-page consistency test (hub 2.47.0).

Feeds the same made-up hub state (Prometheus, Alertmanager, the hub's alert history and a Start fresh) to every view
that reports on alerts, and checks they all tell the same story:
  Overview (KPIs and machine cards), Machines list, machine page, Today (Needs you), the phone/TV app API
  (/alerts, /machines, /machine, /today), Ask's context, the alert email and the repeat counts.

The fake data includes the things that caused wrong claims before:
  * an alert that re-fired after a restart (new startsAt, same problem for 3 days),
  * an AppKeepsCrashing alert from before a Start fresh with no crash since (must be hidden everywhere),
  * a second crashing app on the same PC that DID crash after the fresh start (must show everywhere),
  * an alert whose instance label is lower case ("pc2"), while the machine reports as "PC2",
  * Alertmanager re-sending the same firing alert (must not count as "happened again"),
  * the hub's own clock zone (times must be UK time, like the pages that use ZoneInfo).

Run: python3 step3/tests/test_consistency.py   (no hub, Prometheus or network needed; exits 1 on any mismatch)
"""
import json
import os
import re
import sys
import tempfile
import time
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.join(HERE, "..", "app")
STATE = tempfile.mkdtemp(prefix="hub-consistency-")
os.environ["STATE_DIR"] = STATE
os.environ.setdefault("CONFIG_DIR", STATE)
os.environ["AM_URL"] = "http://am.test"
os.environ["PROM_URL"] = "http://prom.test"
os.environ.pop("HUB_TZ", None)
os.environ["TZ"] = "UTC"            # like a hub container on UTC: the app must still show UK time
time.tzset()
sys.path.insert(0, APP)

UK = ZoneInfo("Europe/London")
NOW = time.time()
H, D = 3600, 86400
C = "acme"


def iso(t):
    return datetime.fromtimestamp(t, timezone.utc).isoformat().replace("+00:00", "Z")


# ------------------------------------------------------------------ the made-up hub
MACHINES = {"PC1": "workstation", "PC2": "member-server", "PC3": "workstation", "PC4": "workstation"}
OFF = "SRV9"      # hub 2.52.0: a server that's switched off, and marked "switched off on purpose"

DISK = {"customer": C, "instance": "PC1", "alertname": "DiskSpaceLow", "severity": "warning", "volume": "C:"}
CPU = {"customer": C, "instance": "pc2", "alertname": "HighCpuUsage", "severity": "critical"}  # lower case on purpose
OLD_CRASH = {"customer": C, "instance": "PC3", "alertname": "AppKeepsCrashing", "severity": "info",
             "app": "old.exe", "module": "old.dll", "kind": "crash"}
NEW_CRASH = {"customer": C, "instance": "PC3", "alertname": "AppKeepsCrashing", "severity": "info",
             "app": "new.exe", "module": "new.dll", "kind": "crash"}
DISK_REAL_START = NOW - 3 * D      # the disk filled 3 days ago...
DISK_REFIRE = NOW - 10 * 60        # ...and the alert re-fired 10 minutes ago after a 5-minute blink (a restart)
CPU_START = NOW - 2 * H
FRESH = NOW - 1 * D                # PC3 was started fresh yesterday
OLD_CRASH_START, OLD_CRASH_LAST = NOW - 5 * 60, NOW - 2 * D    # re-fired, but its last crash was before the fresh start
NEW_CRASH_START, NEW_CRASH_LAST = NOW - 90 * 60, NOW - 1 * H   # really crashed after the fresh start

AM_ALERTS = [(DISK, {"summary": "PC1 C: is 92% full"}, DISK_REFIRE),
             (CPU, {"summary": "pc2 CPU above 95%"}, CPU_START),
             (OLD_CRASH, {"summary": "PC3: old.exe has crashed 40 times in 30 days"}, OLD_CRASH_START),
             (NEW_CRASH, {"summary": "PC3: new.exe has crashed 16 times in 30 days"}, NEW_CRASH_START)]
CRASH_LAST = {"old.exe": OLD_CRASH_LAST, "new.exe": NEW_CRASH_LAST}

HISTORY = [
    # an earlier, separate disk episode 10 days ago (cleared for days): the disk problem has happened twice
    {"t": NOW - 10 * D, "status": "firing", "start": iso(NOW - 10 * D), "labels": DISK, "summary": "PC1 C: is 91% full"},
    {"t": NOW - 9 * D, "status": "resolved", "start": iso(NOW - 10 * D), "end": iso(NOW - 9 * D), "labels": DISK},
    # this episode: fired 3 days ago, Alertmanager re-sent it twice (repeat_interval), blinked off 15 minutes ago
    {"t": DISK_REAL_START, "status": "firing", "start": iso(DISK_REAL_START), "labels": DISK, "summary": "PC1 C: is 92% full"},
    {"t": DISK_REAL_START + 12 * H, "status": "firing", "start": iso(DISK_REAL_START), "labels": DISK, "summary": "PC1 C: is 92% full"},
    {"t": DISK_REAL_START + 24 * H, "status": "firing", "start": iso(DISK_REAL_START), "labels": DISK, "summary": "PC1 C: is 92% full"},
    {"t": NOW - 15 * 60, "status": "resolved", "start": iso(DISK_REAL_START), "end": iso(NOW - 15 * 60), "labels": DISK},
    {"t": DISK_REFIRE, "status": "firing", "start": iso(DISK_REFIRE), "labels": DISK, "summary": "PC1 C: is 92% full"},
    {"t": CPU_START, "status": "firing", "start": iso(CPU_START), "labels": CPU, "summary": "pc2 CPU above 95%"},
    # the old crash alert was firing before the fresh start and blinked after it
    {"t": NOW - 4 * D, "status": "firing", "start": iso(NOW - 4 * D), "labels": OLD_CRASH, "summary": "old.exe crashed"},
    {"t": NOW - 10 * 60, "status": "resolved", "start": iso(NOW - 4 * D), "end": iso(NOW - 10 * 60), "labels": OLD_CRASH},
    {"t": OLD_CRASH_START, "status": "firing", "start": iso(OLD_CRASH_START), "labels": OLD_CRASH, "summary": "old.exe crashed"},
    {"t": NEW_CRASH_START, "status": "firing", "start": iso(NEW_CRASH_START), "labels": NEW_CRASH, "summary": "new.exe crashed"},
]
with open(os.path.join(STATE, "alert_history.jsonl"), "w") as f:
    for r in HISTORY:
        r = {**r, "labels": {k: v for k, v in r["labels"].items() if k != "kind"}}
        f.write(json.dumps(r) + "\n")
# auto-heal ran a clean-up on PC1 an hour ago and it "worked", but the disk alert is still firing: not "fixed"
with open(os.path.join(STATE, "autoheal_log.jsonl"), "w") as f:
    f.write(json.dumps({"t": NOW - H, "customer": C, "machine": "PC1", "alert": "DiskSpaceLow", "fix": "disk-cleanup",
                        "fix_title": "Free up disk space", "ok": True, "result": "freed 2 GB"}) + "\n")
with open(os.path.join(STATE, "fresh-start.json"), "w") as f:
    json.dump({f"{C}|PC3": FRESH}, f)
with open(os.path.join(STATE, "expected_off.json"), "w") as f:
    json.dump({f"{C}|{OFF}": {"customer": C, "instance": OFF, "days": 7, "by": "test", "at": NOW}}, f)

# What each view should say. Visible alerts per machine (HOST -> alert names); PC3's old crash is hidden.
EXPECT = {"PC1": {"DiskSpaceLow"}, "PC2": {"HighCpuUsage"}, "PC3": {"AppKeepsCrashing"}, "PC4": set()}
EXPECT_SINCE = {"PC1": DISK_REAL_START, "PC2": CPU_START, "PC3": NEW_CRASH_START}


def _sel(q, name):
    m = re.search(name + r'=~?"([^"]*)"', q)
    return m.group(1) if m else None


def fake_prom(query, at=None):
    q = query
    if "ALERTS{" in q and "count_over_time" not in q:
        return [({**l, "alertstate": "firing", "__name__": "ALERTS"}, 1.0) for l, _, _ in AM_ALERTS]
    if "monitoring_app_crash_last_timestamp_seconds" in q:
        app = _sel(q, "app")
        return [({}, CRASH_LAST[app])] if app in CRASH_LAST else []
    if re.search(r'\bup\{', q) and 'job="windows"' in q and "time()" not in q:
        cu, inst = _sel(q, "customer"), _sel(q, "instance")
        out = []
        for m, role in MACHINES.items():
            if (cu and cu != C) or (inst and inst != m):
                continue
            out.append(({"customer": C, "instance": m, "job": "windows", "role": role}, 1.0))
        if (not cu or cu == C) and (not inst or inst == OFF):
            out.append(({"customer": C, "instance": OFF, "job": "windows", "role": "server"}, 0.0))
        return out
    return []


def fake_prom_range(query, start, end, step):
    if "ALERTS{" in query:
        out = []
        for l, _, st in AM_ALERTS:
            first = max(start, st)
            out.append(({**l, "alertstate": "firing"}, [(t, 1.0) for t in range(int(first), int(end), int(step))] or [(end, 1.0)]))
        return out
    return []


class FakeResp:
    def __init__(self, data):
        self._d, self.status_code = data, 200

    def json(self):
        return self._d

    def raise_for_status(self):
        pass


def fake_get(url, *a, **kw):
    if url.startswith("http://am.test/api/v2/alerts"):
        return FakeResp([{"labels": l, "annotations": an, "startsAt": iso(s), "fingerprint": l["alertname"] + l.get("app", "")}
                         for l, an, s in AM_ALERTS])
    if url.startswith("http://am.test/api/v2/silences"):
        return FakeResp([])
    raise ConnectionError(f"no network in the consistency test: {url}")


# ------------------------------------------------------------------ wire it up
import requests  # noqa: E402
requests.get = fake_get
requests.post = lambda *a, **k: (_ for _ in ()).throw(ConnectionError("no network in the test"))
import common  # noqa: E402
common.prom, common.prom_range = fake_prom, fake_prom_range
import investigate_web as W  # noqa: E402
import today as T  # noqa: E402
import api  # noqa: E402
import chat  # noqa: E402
import alert_app  # noqa: E402
import repeats  # noqa: E402
import noise  # noqa: E402
import freshstart  # noqa: E402
for mod in list(sys.modules.values()):
    if getattr(mod, "prom", None) is common.__dict__.get("_orig_prom", None) or hasattr(mod, "prom"):
        if getattr(mod, "__file__", "") and os.path.dirname(os.path.abspath(mod.__file__)) == os.path.abspath(APP):
            if hasattr(mod, "prom"):
                mod.prom = fake_prom
            if hasattr(mod, "prom_range"):
                mod.prom_range = fake_prom_range

FAILS = []


def check(cond, what):
    print(("ok   " if cond else "FAIL ") + what)
    if not cond:
        FAILS.append(what)


def host(i):
    return (i or "").split(":")[0].upper()


def near(a, b, slack=120):
    return a and b and abs(a - b) <= slack


# ------------------------------------------------------------------ gather every view
active = W._active_alerts()
web = {}
for l, a, s in active:
    web.setdefault(host(l.get("instance")), set()).add(l.get("alertname"))

ov = W.overview()
cards = dict(re.findall(r"<a href='/machine\?m=acme%7C(PC\d)'>PC\d</a><span class='badge (\w*)'>(?:\w+)</span>", ov) or [])
ov_words = dict(re.findall(r"<a href='/machine\?m=acme%7C(PC\d)'>PC\d</a><span class='badge \w*'>(\w+)</span>", ov))
kpi_alerts = re.search(r"Active alerts</div><div class=v>(\d+)<", ov)

ml = W.machine_list("health")
ml_words = dict(re.findall(r"<b>(PC\d)</b>.*?<span class='badge \w+'>(\w+)</span></a>", ml))

pages = {m: W.machine_page({"m": f"{C}|{m}", "tab": "activity"}) for m in MACHINES}
page_n = {}
for m, h in pages.items():
    x = re.search(r"<span class='badge \w+'>(\d+) alerts?</span>", h)
    page_n[m] = int(x.group(1)) if x else 0

app_alerts = api.alerts(W, {}, None)["alerts"]
app_machines = {host(x["machine"]): x["alerts"] for x in api.machines(W, {}, None)["machines"]}
app_today = api.today(W, {}, None)
needs = {host(x["labels"].get("instance")): x for x in app_today["needs"] if x.get("kind") == "alert"}
ask = chat._alerts()

# ------------------------------------------------------------------ the checks
print(f"state in {STATE}")
check(web == {k: v for k, v in EXPECT.items() if v}, f"web alert set per machine {web} == expected")
check(kpi_alerts and int(kpi_alerts.group(1)) == sum(len(v) for v in EXPECT.values()),
      f"Overview 'Active alerts' KPI = {kpi_alerts and kpi_alerts.group(1)}")
check(len(app_alerts) == sum(len(v) for v in EXPECT.values()), f"app /alerts count = {len(app_alerts)}")
check(len(ask) == sum(len(v) for v in EXPECT.values()), f"Ask's alert list count = {len(ask)}")
for m, names in EXPECT.items():
    n = len(names)
    want_ml = ("critical" if m == "PC2" else "alert") if n else "healthy"
    check(ov_words.get(m) == want_ml, f"{m}: Overview card says {ov_words.get(m)!r} (want {want_ml!r}, like the Machines list)")
    check(ml_words.get(m) == want_ml, f"{m}: Machines list says {ml_words.get(m)!r} (want {want_ml!r})")
    check(page_n[m] == n, f"{m}: machine page header says {page_n[m]} alert(s), want {n}")
    check(app_machines.get(m) == n, f"{m}: app /machines says {app_machines.get(m)} alert(s), want {n}")
    mine = api.machine(W, {"c": C, "i": m}, None)
    got = len(mine.get("alerts", [])) if isinstance(mine.get("alerts"), list) else None
    check(got == n, f"{m}: app /machine lists {got} alert(s), want {n}")
    check((m in needs) == bool(n), f"{m}: Today 'Needs you' {'has' if m in needs else 'lacks'} it")

# Today's "what broke" rows: each alert keeps its own labels and summary (two crashing apps don't merge)
for r in app_today["broke"] + app_today["earlier"]:
    a = r["labels"].get("app")
    check(not a or not r["summary"] or a in r["summary"], f"Today row for {r['alert']} {a or ''} has its own summary ({r['summary']!r})")

# nothing from before the fresh start, with no crash since, shows anywhere
blob = ov + ml + "".join(pages.values()) + json.dumps(app_alerts) + json.dumps(app_today, default=str) + json.dumps(ask)
check("old.exe" not in blob, "PC3's old crash (no crash since the fresh start) is hidden on every page and in the app")
check("new.exe" in blob, "PC3's new crash (crashed after the fresh start) shows")
check(freshstart.Fresh().verdict(OLD_CRASH, iso(OLD_CRASH_START)) == "hide", "the alert email skips the old crash too")

# "since when": every view says when the problem began, not when its latest firing began
for a in app_alerts:
    m = host(a["machine"])
    check(near(noise._ts(a["since"]), EXPECT_SINCE[m]), f"{m}: app says since {a['since']}, want {iso(EXPECT_SINCE[m])}")
for m, x in needs.items():
    check(near(noise._ts(x.get("since")), EXPECT_SINCE[m]), f"{m}: Today 'Needs you' since {x.get('since')}")
for x in ask:
    m = host(x["machine"])
    want = datetime.fromtimestamp(EXPECT_SINCE[m], UK).strftime("%a %d %b %H:%M")
    check(x["since"] == want, f"{m}: Ask says since {x['since']!r}, want {want!r} (UK time)")
check(re.search(r"<b>(?:<span class=muted>acme</span> )?PC1</b> · DiskSpaceLow.*?<span class=when[^>]*>3d ago<", ov, re.S) is not None,
      "Overview shows PC1's disk alert as 3d ago (not 10m ago, when it re-fired)")
check(">3d ago<" in pages["PC1"], "PC1's machine page shows the disk alert as 3d ago")
disk_alert = {"labels": DISK, "startsAt": iso(DISK_REFIRE), "annotations": {}}
st = alert_app.started_text(disk_alert)
want = datetime.fromtimestamp(DISK_REAL_START, UK).strftime("%a %d %b %H:%M")
check(st.startswith("Problem began " + want), f"alert email says {st!r}")

# how many times: one episode = one time, whatever the re-sends and restarts
n_email = repeats.times_this_month(DISK)
n_card = repeats.counts(C).get((C, "DiskSpaceLow", "PC1"), {}).get("n")
n_ask = next((x["times"] for x in chat._history(30) if x["alert"] == "DiskSpaceLow"), None)
check(n_email == n_card == n_ask == 2, f"disk problem happened 2 times in 30 days: email {n_email}, card {n_card}, Ask {n_ask}")

# one id per alert in the app (two crashing apps on one PC are two alerts)
fps = [api._fp_one(l) for l, _, _ in AM_ALERTS]
check(len(set(fps)) == len(fps), "every alert has its own app id")

# "Fixed by TITT" needs the alert to have cleared: a fix that ran while the alert still fires isn't counted
today_html = W.today_page({})
k = re.search(r"Fixed by TITT</div><div class=v>(\d+)<", today_html)
check(app_today.get("fixed_count") == 0 and k and k.group(1) == "0",
      f"Fixed by TITT = 0 on Today ({k and k.group(1)}) and in the app ({app_today.get('fixed_count')}): the disk alert still fires")
check("ran, alert still open" in today_html, "Today lists the clean-up as 'ran, alert still open', not 'fixed'")

# the set-up checklist never says done without evidence (here: no agent has reported a version)
import setup_check  # noqa: E402
st = {x["key"]: x["state"] for x in setup_check.items(W) if x["group"] != "The hub"}
check(st.get("agents") == "todo", f"set-up checklist: 'Agents up to date' is {st.get('agents')!r} with no versions reported")
check(st.get("reporting") == "done", "set-up checklist: machines reporting is done (4 report)")

# the real-hub version of this check (Settings > Hub health > Run health test) agrees on the same data
import healthtest  # noqa: E402
got = []
healthtest._agree(lambda *a: got.append(a), W)
check(got and got[0][1] == "ok", f"health test 'Pages agree' check: {got and got[0][1:3]}")

# email/phone settings saved on the page are the ones every part of the hub uses (hub 2.49.0)
import notify_settings  # noqa: E402
import push  # noqa: E402
from common import CFG  # noqa: E402
notify_settings.smtp_login = lambda v, timeout=20: type("S", (), {"quit": lambda s: None})()
notify_settings.action({"op": "save", "mail_to": "boss@example.com", "smtp_user": "hub@example.com", "smtp_pass": "abcd efgh ijkl mnop",
                        "ntfy_url": "https://ntfy.sh/a-long-random-topic-0123", "sev_critical": "on"}, "test")
check(CFG["MAIL_TO"] == "boss@example.com" and CFG["SMTP_PASS"] == "abcdefghijklmnop",
      f"email sending uses the page's settings ({CFG['MAIL_TO']})")
st = {x["key"]: x["state"] for x in setup_check.items(W) if x["group"] == "The hub"}
check(st.get("email") == "done", f"set-up checklist sees the page's email settings ({st.get('email')})")
check(push.configured(), "phone push sees the page's ntfy topic")
card = notify_settings.card("x", W.esc)
check("a-long-random-topic-0123" not in card and "abcdefgh" not in card, "the settings card never shows the topic or password")
notify_settings.action({"op": "save", "mail_to": "boss@example.com", "smtp_user": "hub@example.com", "ntfy_url": ""}, "test")
check(not push.configured() and CFG["SMTP_PASS"] == "abcdefghijklmnop",
      "emptying the topic turns push off; an empty password box keeps the password")
notify_settings.action({"op": "reset"}, "test")

# monthly availability counts missing data as down (hub 2.49.0): 10 days, 1 day of no data, 12 h answering down
import monthly_report  # noqa: E402
D = 86400
S0 = 1_700_000_000 - 1_700_000_000 % 300
fake = {"count_over_time((up": [({"instance": "SRV"}, 9 * 288 - 144)], "count_over_time(up": [({"instance": "SRV"}, 9 * 288)],
        "min_over_time": [({"instance": "SRV"}, S0)], "count_over_time(count": [({}, 10 * 288)]}
monthly_report._q = lambda e, at: next((v for k, v in fake.items() if e.startswith(k)), [])
av, dark = monthly_report.availability('customer="x"', S0, S0 + 10 * D)
check(abs(av["SRV"]["availability_pct"] - 85.0) < 0.1 and av["SRV"]["no_data_h"] == 24 and av["SRV"]["down_h"] == 12 and dark == 0,
      f"monthly availability counts the missing day as down: {av['SRV']}")

# Proxmox: the host script's VM lines (hub 2.51.0) and which OS types are Windows
import pve_updates  # noqa: E402
vms = pve_updates.parse_vms("TITT 3 pve\n== 101 apt 0\nVM 200 win11 running SRV1\nVM 201 l26 running \nVM 202 w2k8 stopped\nEND\n")
check(set(vms) == {"200", "201", "202"} and vms["200"]["host"] == "SRV1" and vms["201"]["host"] == "",
      f"host script VM lines parse ({vms})")
check([pve_updates.is_windows(v["os"]) for k, v in sorted(vms.items())] == [True, False, True] and not pve_updates.is_windows("other"),
      "Windows OS types are recognised (win11, w2k8), Linux and 'other' aren't")

# installed programs come from each machine's latest inventory (hub 2.51.1): a removed program doesn't linger for 3 days
import software  # noqa: E402
_inv_now = [({"instance": "PC1", "name": "Zoom", "version": "6"}, 1)]
_inv_3d = _inv_now + [({"instance": "PC1", "name": "TeamViewer", "version": "15"}, 1), ({"instance": "PC4", "name": "7-Zip", "version": "24"}, 1)]
software_prom = lambda q, at=None: _inv_3d if q.startswith("last_over_time") else _inv_now
import common as _c  # noqa: E402
_saved = _c.prom
_c.prom = software_prom
progs = software.programs(C)
_c.prom = _saved
check(set(progs) == {"Zoom", "7-Zip"}, f"programs list: TeamViewer removed since an older inventory isn't listed; offline PC4 keeps its last ({sorted(progs)})")

# switched off on purpose (hub 2.52.0): grey everywhere, not counted as a problem, published for the alert rules
import expected_off  # noqa: E402
check(f"<a href='/machine?m=acme%7C{OFF}'>{OFF}</a><span class='badge mute'>off</span>" in ov and re.search(r"<a class='badge mute' href='[^']*only=off'[^>]*>switched off</a>", ov) is not None,
      f"Overview shows {OFF} as switched off (grey), not down")
check(re.search(r"Machines online</div><div class=v>4 / 5 \(\+1 off\)<", ov) is not None, "Overview KPI says 4 / 5 (+1 off)")
check(re.search(rf"<b>{OFF}</b>.*?<span class='badge '>switched off</span></a>", ml) is not None, f"Machines list says {OFF} is switched off")
only = W.machine_page({"m": f"{C}|{OFF}", "tab": "fix", "only": "off"})
check("id=switched-off" in only and "Windows Update and restarts" not in only,
      "Fix it with only=off shows just the switched-off setting (link from Overview cards and the app)")
offpage = W.machine_page({"m": f"{C}|{OFF}", "tab": "fix"})
check("Switched off on purpose" in offpage and "badge bad'>offline" not in offpage, f"{OFF}'s page shows the setting, no red offline")
appm = {x["name"]: x for x in api.machines(W, {}, None)["machines"]}
check(appm.get(OFF, {}).get("off_on_purpose") is True and appm["PC1"]["off_on_purpose"] is False, "app /machines says off_on_purpose")
mx = "\n".join(expected_off.metrics_lines())
check(f'monitoring_hub_switched_off_ok{{customer="acme",machine="{OFF}"}} 7' in mx, "the webhook's /metrics publishes it for the rules")
check(expected_off.is_set(C, OFF.lower() + ":9182"), "matching ignores port and letter case, like MachineMap")
expected_off.set_(C, "PC4", True, "0", "test")
check(expected_off.get(C, "PC4")["days"] == 0 and "PC4" in "\n".join(expected_off.metrics_lines()), "marking a PC with no reminder")
expected_off.set_(C, "PC4", False, "", "test")
check(not expected_off.is_set(C, "PC4"), "unmarking it")
check("Mark" in expected_off.settings_card("x", [(C, "PC4"), (C, OFF)]), "Settings card offers the unmarked machines")

# hub 2.53.0: a marked host (Proxmox or Hyper-V) passes the setting to all its containers and VMs, which can't be
# unmarked on their own; a guest of an unmarked host can be marked by itself
_hosts_up = {"pve2": 1.0}
def _pve_prom(q, at=None):
    if q.startswith("group by (customer, instance, id, name, type)"):
        return [] if _hosts_up["pve2"] == 0 else [
            ({"customer": C, "instance": "pve2", "id": "qemu/301", "name": "Win11-VM", "type": "qemu"}, 1),
            ({"customer": C, "instance": "pve2", "id": "lxc/105", "name": "web1", "type": "lxc"}, 1),
            ({"customer": C, "instance": "pve2", "id": "lxc/106", "name": "dns", "type": "lxc"}, 1)]
    if q.startswith("group by (customer, instance, vm)"):
        return [({"customer": C, "instance": "PC2", "vm": "PC3"}, 1), ({"customer": C, "instance": "PC2", "vm": "TEST01"}, 1)]
    if q.startswith("group by (customer, instance) (up"):
        return [({"customer": C, "instance": i}, 1) for i in ("PC1", "PC2", "PC3", "web1:9100")]
    return []
_saved = _c.prom
_c.prom = _pve_prom
import pve_updates as _PU  # noqa: E402
_res = _PU.results
_PU.results = lambda c, h: {"vms": {"301": {"os": "win11", "host": "PC1"}}} if h == "pve2" else {}
expected_off._GCACHE["at"] = 0
check(not expected_off.is_set(C, "PC1") and "off on purpose?" in expected_off.toggle(C, "PC1", "x", "overview"),
      "host not marked: a guest isn't covered and offers its own switch")
expected_off.set_(C, "pve2/lxc/106", True, "0", "test")
check(expected_off.guest_setting(C, "pve2", "lxc/106") and 'host="pve2",guest="lxc/106"} 1' in "\n".join(expected_off.metrics_lines()),
      "a container that isn't a checked machine can be marked by itself (ProxmoxGuestStopped then stays quiet)")
expected_off.set_(C, "pve2/lxc/106", False, "", "test")
expected_off.set_(C, "pve2", True, "7", "test")
for k in ("PC1", "web1:9100", "pve2/lxc/106"):
    e = expected_off.get(C, k)
    check(e and e.get("via") == "pve2", f"host marked: {k} follows it")
try:
    expected_off.set_(C, "PC1", False, "", "test")
    check(False, "a guest of a marked host can't be unmarked")
except ValueError:
    check(True, "a guest of a marked host can't be unmarked")
check("follows host pve2" in expected_off.toggle(C, "PC1", "x", "overview") and "<button" not in expected_off.toggle(C, "PC1", "x", "overview")
      and "<button" not in expected_off.form(C, "PC1", ""), "its switch and Fix it card say 'follows host', with no button")
mx = "\n".join(expected_off.metrics_lines())
check('machine="PC1",via_host="pve2"} 0' in mx and 'machine="web1:9100",via_host="pve2"} 0' in mx
      and 'guest="lxc/106"} 1' in mx and 'machine="pve2"} 7' in mx, "published for the rules; guests get no reminder of their own")
_hosts_up["pve2"] = 0.0; expected_off._GCACHE["at"] = 0
check(expected_off.is_set(C, "PC1"), "still covered while the host is off (its guest list is kept)")
check(expected_off.on_marked_host(C, "PC1") == "pve2", "monthly report: a guest of a marked host isn't counted as down")
_wp = W.prom
def _w_prom(q, at=None):
    if q.startswith("up{") and 'job="pve"' in q:
        return [({"customer": C, "instance": "pve2", "job": "pve"}, 0.0)]
    if q.startswith("pve_guest_info"):
        return []
    return _pve_prom(q, at)
W.patch("prom", _w_prom)
card = W.pve_guests_cards(C)
check("Containers and VMs on pve2" in card and "switched off on purpose</span>" in card and "badge bad" not in card,
      "Overview: a marked host that's off gets a grey card")
expected_off.set_(C, "pve2", False, "", "test")
card = W.pve_guests_cards(C)
check("not answering" in card and "Mark the host as switched off on purpose" in card,
      "Overview: an unmarked host that's off is red and offers the setting right there")
W.patch("prom", _wp)
# hub 2.78.6: the guests card is titled with the host's name from "Proxmox and Linux hosts", not the pve job's own name
def _n_prom(lin, pve=("pve-192.168.60.20",), nodes=()):
    def f(q, at=None):
        if q.startswith("up{") and 'job="pve"' in q:
            return [({"customer": C, "instance": p, "job": "pve"}, 1.0) for p in pve]
        if q.startswith("up{") and 'job="linux"' in q:
            return [(dict(l, customer=C, job="linux"), 1.0) for l in lin]
        if q.startswith("pve_node_info"):
            return [({"customer": C, "instance": p, "name": n}, 1.0) for p, n in nodes]
        if q.startswith("node_uname_info"):
            return [({"customer": C, "instance": l["instance"], "nodename": l.get("nodename", "")}, 1.0) for l in lin]
        return []
    return f
W.patch("prom", _n_prom([{"instance": "BWL-PROXMOX", "role": "proxmox-host", "ui": "https://192.168.60.20:8006"},
                         {"instance": "web1:9100"}]))
check(W.pve_host_names(C) == {"pve-192.168.60.20": "BWL-PROXMOX"}, "Proxmox guests card: host matched by its address")
W.patch("prom", _n_prom([{"instance": "pvehome", "nodename": "pvehome"}, {"instance": "big", "nodename": "pve"}],
                        pve=("pve-a", "pve-b"), nodes=(("pve-a", "pvehome"), ("pve-b", "pve"))))
check(W.pve_host_names(C) == {"pve-a": "pvehome", "pve-b": "big"}, "Proxmox guests card: hosts matched by node name")
W.patch("prom", _n_prom([{"instance": "web1:9100"}], pve=("pve2",)))
check(W.pve_host_names(C) == {}, "Proxmox guests card: a plain Linux server is never taken for the Proxmox host")
W.patch("prom", _wp)
check(not expected_off.is_set(C, "PC1"), "unmarking the host: its guests alert as normal again")
# Hyper-V: PC2 hosts VMs PC3 (a checked machine) and TEST01
expected_off.set_(C, "PC2", True, "0", "test")
gt = expected_off.guests_table(C, "PC2", "x", "fix")
check(expected_off.get(C, "PC3").get("via") == "PC2" and "TEST01" in gt and "follows host PC2" in gt,
      "Hyper-V host marked: its VMs follow it, listed on its Fix it card")
check('host="PC2",guest="TEST01"} 1' in "\n".join(expected_off.metrics_lines()), "HyperVVmNotRunning stays quiet for them")
expected_off.set_(C, "PC2", False, "", "test")
check("off on purpose?" in expected_off.guests_table(C, "PC2", "x", "fix"), "unmarked Hyper-V host: each VM can be marked")
_c.prom = _saved
_PU.results = _res
_c.prom = _saved
_PU.results = _res

# discovery at a workgroup (home): no Active Directory wording, a finished scan isn't shown as an error
import discovery  # noqa: E402
import actions as _A  # noqa: E402
_hd = _A.has_domain
_A.has_domain = lambda c: False
dc = discovery.card(C, "x")
check("Active Directory computers" not in dc and "no domain here" in dc, "discovery card at a workgroup doesn't talk about AD")
cp = W.customer_page({"c": C})
check("tab=ad'" not in cp and "Active Directory" not in cp, "a workgroup's Customer page has no Active Directory tab")
check(api.me(W, {}, None)["customers"][0]["domain"] is False, "app /me says the workgroup has no domain (no 'AD' in the app)")
_A.has_domain = _hd
for n in (0, 3):
    discovery.scan = lambda c, n=n: ({str(i): {} for i in range(n)}, "")
    msg = discovery.action(C, {"op": "scan"}, "test")
    check("err" not in W.notice(msg), f"scan result {msg!r} isn't shown in red")

# Wi-Fi laptops (hub 2.56.0): an AD PC the router saw lately but that answers nothing isn't called switched off
import time as _t  # noqa: E402
_pc = {"ad": True, "ports": [], "kind": "windows"}
check(discovery._action(dict(_pc, seen=_t.time() - 600)) == "silent", "AD PC seen by the router 10 min ago but silent = 'silent'")
check(discovery._action(dict(_pc, seen=_t.time() - 3 * 86400)) == "offline", "AD PC the router hasn't seen lately = 'offline'")
check(discovery._action(dict(_pc)) == "offline", "AD PC with no router data = 'offline'")
check(discovery._action(dict(_pc, ports=[5985], winrm=True, shared=["BWL-DT02"])) == "shared",
      "AD PCs that DNS puts on the same address aren't all called 'switched on, deploy' (hub 2.56.3)")
check("out of date" in discovery.ACTION_TEXT["shared"] and "name first" in discovery.ACTION_TEXT["shared"], "the shared-address row explains it and that Deploy is safe")
check("switched on" in discovery.ACTION_TEXT["silent"].lower() and "Wi-Fi" in discovery.ACTION_TEXT["silent"],
      "the 'silent' row says it's on and points at the Wi-Fi fix")
_hd = _A.has_domain
_A.has_domain = lambda c: True
_ld = discovery.settings
discovery.settings = lambda c: {"scanned": _t.time(), "found": {}}
import agent_update as _AU  # noqa: E402
_hs = _AU.has_share
_AU.has_share = lambda c: True
dc = discovery.card(C, "x")
check("Set up Wi-Fi laptop policy" in dc, "domain customer with an agent share is offered the Wi-Fi laptop policy")
discovery.settings = lambda c: {"scanned": _t.time(), "found": {}, "wifi_gpo": {"at": _t.time(), "by": "test"}}
dc = discovery.card(C, "x")
check("Wi-Fi laptop policy on" in dc and "Set up Wi-Fi laptop policy" not in dc, "once made, the card shows it's on")
discovery.settings = lambda c: {"scanned": _t.time(), "found": {}}
check("/wifi-gpo.ps1?c=" in discovery.card(C, "x"), "the Wi-Fi policy can be downloaded as a script for a Domain Admin to run")
_A.has_domain, discovery.settings, _AU.has_share = _hd, _ld, _hs
import wifi_gpo  # noqa: E402
import base64 as _b64  # noqa: E402
_ac = _A.conf
_A.conf = lambda c: {"agent_installer": "\\\\srv\\share$\\agent\\Install-Monitoring.ps1", "agent_args": "-PrometheusIP 10.1.1.1 -EnableRemoteUpdates"}
_inner = _b64.b64decode(wifi_gpo.task_arg(C).split()[-1]).decode("utf-16-le")
check("ProductType -ne 1" in _inner and "ProductType = 1" in wifi_gpo.GPO_SCRIPT, "Wi-Fi task never goes on servers (targeting + script check)")
check("Get-Service windows_exporter" in _inner and "monitoring-uninstalled.txt" in _inner and "-PrometheusIP 10.1.1.1" in _inner,
      "Wi-Fi task installs only when the agent is missing and the hub didn't uninstall it")
_sf = wifi_gpo.script_file(C)
check(_sf.startswith("# Makes the Group Policy") and "Get-GPO -Name $name" in _sf and "\r\n" in _sf, "downloadable Wi-Fi policy script")
_rn = wifi_gpo._run
wifi_gpo._run = lambda c, s: (_ for _ in ()).throw(_A.ActionError("DC1: Access is denied. (Exception from HRESULT: 0x80070005)"))
try:
    wifi_gpo.setup(C, "t")
    check(False, "access denied is explained")
except _A.ActionError as e:
    check("Download setup script" in str(e), "access denied on the DC points at Download setup script")
wifi_gpo._run = _rn
_A.conf = _ac
for _m in ("Made Group Policy 'Monitoring agent (Wi-Fi laptops)', linked to DC=x. Laptops pick it up",
           "Removed Group Policy 'Monitoring agent (Wi-Fi laptops)'. PCs delete its scheduled task at their next policy refresh; agents already installed stay."):
    check("err" not in W.notice(_m), f"Wi-Fi policy message isn't shown in red: {_m[:40]}")

# Add a machine by name or IP (hub 2.56.0)
_sv = (discovery.probe, _A._ps, _A.has_domain, discovery._monitored, discovery.deploy, discovery._upd, discovery._has_conf,
       discovery._in_site, discovery.settings, discovery.install_line)
import ad as _ad  # noqa: E402
_pdc = _ad.pick_dc
_ad.pick_dc = lambda c: "DC1"
_A.has_domain = lambda c: True
discovery._has_conf = lambda c: True
discovery._in_site = lambda c, ip: ip.startswith("192.168.")
discovery._monitored = lambda c, skip=(): ({"PC1"}, {"192.168.70.5"})
discovery._upd = lambda c, fn: fn({})
discovery.settings = lambda c: {"added": {}}
discovery.install_line = lambda c: "powershell -File X.ps1"
discovery.deploy = lambda c, k, u: f"DEPLOYED {k}"
_A._ps = lambda c, m, s: json.dumps({"name": "JDOE-LT", "dns": "JDOE-LT.x.local", "os": "Windows 11 Pro", "ip": "192.168.70.17", "ad": True})
_ports = lambda ports, winrm=False, agent=False: (lambda ip, mac="": {"kind": "windows" if ports else "unknown", "label": "Windows" if ports else "Unknown",
                                                                     "ports": ports, "hint": "", "node": False, "agent": agent, "winrm": winrm})
discovery.probe = _ports([5985, 445], winrm=True)
check(discovery.add_one(C, "jdoe-lt", "t") == "DEPLOYED JDOE-LT", "Add a machine: AD PC with WinRM gets deployed")
discovery.probe = _ports([])
_m = discovery.add_one(C, "JDOE-LT", "t")
check("nothing answers" in _m and "powershell -File X.ps1" in _m, "Add a machine: silent PC gets the one-liner to run")
discovery.probe = _ports([445, 3389])
_m = discovery.add_one(C, "192.168.70.17", "t")
check("WinRM" in _m and "X.ps1" in _m, "Add a machine by IP: on but no WinRM explains why and gives the one-liner")
_A._ps = lambda c, m, s: json.dumps({"name": "PC1", "ip": "192.168.70.5", "ad": True})
check("already checked" in discovery.add_one(C, "PC1", "t"), "Add a machine: one already checked says so")
_A._ps = lambda c, m, s: json.dumps({"name": "", "ip": "", "ad": False})
try:
    discovery.add_one(C, "NOPE", "t")
    check(False, "unknown name is refused")
except _A.ActionError as e:
    check("Type its IP" in str(e), "Add a machine: a name not in DNS asks for the IP")
_A.has_domain = lambda c: False
try:
    discovery.add_one(C, "PCNAME", "t")
    check(False, "workgroup name refused")
except _A.ActionError as e:
    check("IP address" in str(e), "Add a machine at a workgroup asks for the IP")
(discovery.probe, _A._ps, _A.has_domain, discovery._monitored, discovery.deploy, discovery._upd, discovery._has_conf,
 discovery._in_site, discovery.settings, discovery.install_line) = _sv
_ad.pick_dc = _pdc

# Live check runs in the background (hub 2.56.0): the page comes back at once, the result arrives via /live-result
_lh = W._live_html
W.patch("_live_html", lambda q: (_t.sleep(0.3), "<p>RESULT " + q["m"] + "</p>")[1])
_p1 = W.live_page({"m": C + "|PC1", "live": "1", "s": "60"})
_job = re.search(r'var job="([^"]+)"', _p1).group(1)
check("Checking PC1" in _p1 and "/live-result" in _p1 and W.live_result(_job) == "", "live check page returns at once with Checking...")
_t.sleep(0.6)
check(W.live_result(_job) == "<p>RESULT " + C + "|PC1</p>", "the finished live check is served by /live-result")
check(W.live_page({"m": C + "|PC1", "live": "1", "job": _job}).startswith("<p>RESULT"), "a refresh with job= shows the result, no new run")
check("Checking PC2" in W.live_page({"m": C + "|PC2", "live": "1", "job": _job}), "another machine's job id starts a new check")
check(W.live_result("nope") is None, "unknown job = None (404)")
W.patch("_live_html", lambda q: 1 / 0)
_j2 = re.search(r'var job="([^"]+)"', W.live_page({"m": C + "|PC1", "live": "1"})).group(1)
_t.sleep(0.3)
check("Live check failed" in (W.live_result(_j2) or ""), "a crashing live check shows an error instead of spinning forever")
W.patch("_live_html", _lh)

# one-click agent in Proxmox Windows VMs (hub 2.52.0): what the host's answer means
import pve_vm_agent  # noqa: E402
ans = ('TITT 4 pve\nEXEC {   "exitcode" : 0,   "exited" : 1,   "out-data" : "Installed\\r\\nTITT-RESULT 0 WIN11-VM\\r\\n"}\n'
       'NAME { "host-name" : "WIN11-VM"}\n'
       'NET [{"name":"Ethernet","ip-addresses":[{"ip-address-type":"ipv6","ip-address":"fe80::1"},{"ip-address-type":"ipv4","ip-address":"10.0.80.50"}]},'
       '{"name":"Loopback","ip-addresses":[{"ip-address-type":"ipv4","ip-address":"127.0.0.1"}]}]\n'
       'OS {"name":"Microsoft Windows Server 2022 Standard","pretty-name":"Windows Server 2022 Standard"}\nEND\n')
r = pve_vm_agent.parse(ans)
check(r["ok"] and r["name"] == "WIN11-VM" and r["ips"] == ["10.0.80.50"] and "Server" in r["os"], f"vm-agent answer parses ({r})")
bad = pve_vm_agent.parse('TITT 4 pve\nEXEC {"exitcode":0,"exited":1,"out-data":"TITT-RESULT 1 X\\r\\nERROR: no internet"}\nEND\n')
check(not bad["ok"] and "no internet" in bad["log"], "a failed install inside the VM is reported as failed")
slow = pve_vm_agent.parse('TITT 4 pve\nEXEC {"exited":0,"pid":1234}\nEND\n')
check(slow["still_running"] and not slow["ok"], "an install still running after the timeout isn't called done")

# off-hub safety (hub 2.57.0): the card loads, and the checklist doesn't call either part done without evidence
hub_html = W.hub_upkeep({})
check("id=offsite" in hub_html and "This card failed to load" not in hub_html.split("id=offsite")[1][:400],
      "Settings > Hub upkeep shows the Off-hub safety card")
hs = {x["key"]: x["state"] for x in setup_check.items(W) if x["group"] == "The hub"}
check(hs.get("heartbeat") == "todo" and hs.get("offsite") == "todo",
      f"set-up checklist: outside watch {hs.get('heartbeat')!r} and backup copy {hs.get('offsite')!r} are to-do when not set up")
import safefile  # noqa: E402
_p = os.path.join(STATE, "jl.jsonl")
with open(_p, "w") as f:
    f.write('{"t": 1}\n{"t": 2, "half-written\n{"t": 3}\n')
check([r["t"] for r in safefile.read_jsonl(_p)] == [1, 3], "a half-written line in an append-only log is skipped, not fatal")

# times are UK time even on a UTC host
t = NOW
check(time.strftime("%H:%M", time.localtime(t)) == datetime.fromtimestamp(t, UK).strftime("%H:%M"),
      "time.localtime() gives UK time, like the pages that use ZoneInfo")
summer = datetime(2026, 7, 1, 12, 0, tzinfo=timezone.utc).timestamp()
check(time.strftime("%H:%M", time.localtime(summer)) == "13:00", "in summer a time shows as BST (13:00 for 12:00 UTC)")

print()
if FAILS:
    print(f"{len(FAILS)} consistency check(s) failed")
    sys.exit(1)
print("All views agree.")
