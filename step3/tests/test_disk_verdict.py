"""Disk health: the check, the Health tab and the alert rules must give the same verdict (hub 2.64.0).

Each scenario below is one machine's metrics. The test
  1. builds the facts from those metrics the way the Health tab does (disk_health.from_metrics) and runs verdict(),
  2. checks the scenario's alerts have the matching severity (replace = critical, repair/keep an eye = warning,
     healthy = no disk alert),
  3. with promtool (PROMTOOL=/path/to/promtool), checks the real rule files fire exactly those alerts.
So a machine can't be "healthy" on its page while the Disk health check says "replace the disk", or the other way round.

  python3 step3/tests/test_disk_verdict.py                  (steps 1-2, plus a few direct verdict() checks)
  PROMTOOL=/tmp/prometheus-3.1.0.linux-amd64/promtool python3 step3/tests/test_disk_verdict.py
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "app"))
sys.modules.setdefault("actions", type(sys)("actions"))   # disk_health only needs actions for repair_script
import disk_health as D  # noqa: E402

RULES = [os.path.join(HERE, "..", "hub-config", f) for f in ("customer_rules.yml", "security_hygiene_rules.yml")]
DISK_ALERTS = ["DiskBadBlocks", "DiskIOErrors", "DiskUncorrectedErrors", "FileSystemErrors", "DiskIORetries", "SSDWearHigh",
               "DiskRunsHot", "WindowsDiskFailing", "WindowsDiskSmartWarning", "SSDWornOut", "DiskOrFilesystemErrors"]
T0 = 1_700_000_000          # promtool's series start at 0; "last" timestamps only need to be in the past
EVAL = "2h"                 # past every rule's "for:"
DISK = "WDC SN530 #0"


def healthy_disk(**kw):
    m = {"monitoring_physical_disk_healthy": 1, "monitoring_physical_disk_wear_percent": 0,
         "monitoring_physical_disk_temperature_celsius": 60}
    m.update(kw)
    return m


def events(**ids):
    """events(e153=(44, 0)) -> 30-day and 7-day counts per disk event id"""
    out = {"monitoring_filesystem_events_7d": 0}
    for i in ("7", "11", "51", "153"):
        n30, n7 = ids.get("e" + i, (0, 0))
        out[("monitoring_disk_events_30d", i)] = n30
        out[("monitoring_disk_events_7d", i)] = n7
        if n30:
            out[("monitoring_disk_event_last_timestamp_seconds", i)] = T0
    return out


# name: (metrics, expected verdict, expected alerts)
SCENARIOS = {
    # BWL-DT01, 16 Dec: 44 retries up to 23 Nov, nothing since, disk healthy at 60C. Was "REPLACE THE DISK".
    "OLDRETRIES": ({**healthy_disk(), **events(e153=(44, 0))}, "healthy", []),
    "RECENTRETRIES": ({**healthy_disk(), **events(e153=(44, 3))}, "watch", ["DiskIORetries"]),
    "BADBLOCK": ({**healthy_disk(), **events(e7=(1, 0))}, "replace", ["DiskBadBlocks"]),
    "IOERRORS": ({**healthy_disk(), **events(e11=(15, 0), e51=(6, 0))}, "replace", ["DiskIOErrors"]),
    "FEWIOERRORS": ({**healthy_disk(), **events(e11=(3, 1))}, "watch", ["DiskIORetries"]),
    "NTFS": ({**healthy_disk(), **events(), "monitoring_filesystem_events_7d": 2}, "repair", ["FileSystemErrors"]),
    "WEAR80": ({**healthy_disk(monitoring_physical_disk_wear_percent=80), **events()}, "watch", ["SSDWearHigh"]),
    "WEAR92": ({**healthy_disk(monitoring_physical_disk_wear_percent=92), **events()}, "replace", ["SSDWornOut"]),
    "HOT": ({**healthy_disk(monitoring_physical_disk_temperature_celsius=72), **events()}, "watch", ["DiskRunsHot"]),
    "UNCORRECTED": ({**healthy_disk(), **events(), ("monitoring_physical_disk_errors", "ReadErrorsUncorrected"): 3},
                    "replace", ["DiskUncorrectedErrors"]),
    "UNHEALTHY": ({**healthy_disk(monitoring_physical_disk_healthy=0), **events()}, "replace", ["WindowsDiskFailing"]),
    "SMART": ({**healthy_disk(), **events(), "monitoring_disk_smart_predict_failure": 1}, "replace", ["WindowsDiskSmartWarning"]),
    "QUIET": ({**healthy_disk(), **events()}, "healthy", []),
}


def series(inst, metrics):
    out = []
    for k, v in metrics.items():
        name, extra = (k if isinstance(k, tuple) else (k, None))
        lab = {"customer": "t", "instance": inst}
        if name.startswith("monitoring_physical_disk"):
            lab["disk"] = DISK
        if name == "monitoring_physical_disk_healthy":
            lab.update(media="SSD", bus="RAID", status="Healthy / OK" if v == 1 else "Unhealthy / Lost Communication")
        if name == "monitoring_physical_disk_errors":
            lab["type"] = extra
        elif extra:
            lab["event_id"] = extra
        if name == "monitoring_disk_smart_predict_failure":
            lab["drive"] = "NVME\\0"
        out.append((name, lab, v))
    return out


def fake_prom(rows):
    def prom(q):
        m = re.match(r'(?:last_over_time\()?(\w+)\{customer="([^"]*)",instance="([^"]*)"(?:,type=~"([^"]*)")?\}', q)
        name, c, i, typ = m.groups()
        return [(dict(lab, __name__=n), float(v)) for n, lab, v in rows
                if n == name and lab["customer"] == c and lab["instance"] == i
                and (not typ or re.fullmatch(typ, lab.get("type", "")))]
    return prom


def severities():
    """alertname -> severity, read from the rule files"""
    sev = {}
    for f in RULES:
        name = None
        for line in open(f, encoding="utf-8"):
            m = re.match(r"\s*- alert: (\w+)", line)
            if m:
                name = m.group(1)
            m = re.search(r"severity: (\w+)", line)
            if m and name and name not in sev:
                sev[name] = m.group(1)
    return sev


def rule_text():
    return "".join(open(f, encoding="utf-8").read() for f in RULES)


def render(tpl, lab, value):
    def one(m):
        expr = m.group(1).strip()
        if expr.startswith("$labels."):
            return lab.get(expr[8:], "")
        if expr.startswith("$value"):
            return f"{value:.0f}" if "printf" in expr else f"{value:g}"
        raise ValueError(expr)
    return re.sub(r"\{\{(.*?)\}\}", one, tpl)


def rule_block(alert):
    txt = rule_text()
    i = txt.index(f"- alert: {alert}\n")
    j = txt.find("- alert:", i + 5)
    blk = txt[i:j if j > 0 else None]
    get = lambda k: json.loads(re.search(rf"\n\s+{k}: (\".*\")\n", blk).group(1))
    return get("summary"), get("description")


failed = []


def check(cond, msg):
    if not cond:
        failed.append(msg)
        print("FAIL", msg)


# ---- 1 + 2: the verdict from metrics, and the alerts' severity ----
sev = severities()
rows = [r for inst, (m, _, _) in SCENARIOS.items() for r in series(inst, m)]
prom = fake_prom(rows)
for inst, (_, want, alerts) in SCENARIOS.items():
    v = D.verdict(D.from_metrics(prom, "t", inst))
    check(v["level"] == want, f"{inst}: verdict {v['level']}, expected {want} ({v})")
    s = {sev[a] for a in alerts}
    exp = {"replace": {"critical"}, "repair": {"warning"}, "watch": {"warning"}, "healthy": set()}[want]
    check(s == exp, f"{inst}: alerts {alerts} have severity {s}, but verdict {want} needs {exp or 'no alert'}")

# the screenshot machine: a note, no "replace"
v = D.verdict(D.from_metrics(prom, "t", "OLDRETRIES"))
check(v["notes"] and "nothing was lost" in v["notes"][0] and "none in the last 7 days" in v["notes"][0], f"note: {v['notes']}")

# ---- storage driver advice (asked 16 Dec: "does the hub suggest updating the driver?") ----
rows.append(("monitoring_storage_driver_date_timestamp_seconds",
             {"customer": "t", "instance": "OLDRETRIES", "name": "Intel RST VMD Controller 9A0B", "driver": "iaStorVD.sys",
              "provider": "Intel Corporation", "version": "19.2.0.1003"}, T0))
v = D.verdict(D.from_metrics(prom, "t", "OLDRETRIES"))
check(v["level"] == "healthy" and v["actions"] == [("update-driver", {"driver": "iaStorVD.sys"})]
      and "iaStorVD.sys" in v["advice"][0], f"Intel driver advice: {v}")
rows.append(("monitoring_storage_driver_date_timestamp_seconds",
             {"customer": "t", "instance": "RECENTRETRIES", "name": "Standard NVM Express Controller", "driver": "stornvme.sys",
              "provider": "Microsoft", "version": "10.0.26100.1"}, T0))
v = D.verdict(D.from_metrics(prom, "t", "RECENTRETRIES"))
check(v["actions"] == [] and "firmware" in v["advice"][0], f"Windows' own driver -> firmware advice: {v}")
v = D.verdict(D.from_metrics(prom, "t", "QUIET"))
check(v["advice"] == [] and v["actions"] == [], "no retries -> no driver advice")
import html  # noqa: E402
sys.modules.setdefault("fixes", type(sys)("fixes")).title = lambda f, p: f"Update driver {p['driver']}"
c = D.card(prom, "t", "OLDRETRIES", html.escape, lambda f, p: "TOKEN")
check("/fix?t=TOKEN" in c and "Update driver iaStorVD.sys" in c, c)
for r in list(rows):
    if r[0] == "monitoring_storage_driver_date_timestamp_seconds":
        rows.remove(r)

# ---- the numbers in the rules are the ones in disk_health ----
txt = rule_text()
for frag in (f'monitoring_physical_disk_wear_percent >= {D.WEAR_WATCH} and monitoring_physical_disk_wear_percent < {D.WEAR_REPLACE}',
             f'monitoring_physical_disk_wear_percent >= {D.WEAR_REPLACE}',
             f'monitoring_physical_disk_temperature_celsius >= {D.HOT_C}',
             f'(monitoring_disk_events_30d{{event_id=~"11|51"}}) >= {D.IO_ERRORS_REPLACE}',
             'monitoring_disk_events_7d{event_id=~"11|51|153"}'):
    check(frag in txt, f"rule text missing: {frag}")
check(D.RECENT_DAYS == 7, "RECENT_DAYS must match the agent's monitoring_disk_events_7d")

# ---- the check's output: facts in, verdict text out ----
facts = {"disks": [{"name": DISK, "health": "Healthy", "wear": 0, "temp": 60, "unc": 0}], "smart_fail": False,
         "events": {"7": {"n30": 0, "n7": 0, "last": 0}, "11": {"n30": 0, "n7": 0, "last": 0},
                    "51": {"n30": 0, "n7": 0, "last": 0}, "153": {"n30": 44, "n7": 0, "last": time.time() - 23 * 86400}},
         "fs7": 0, "volumes": [{"drive": "C:", "healthy": True, "scan": "NoErrorsFound"}]}
out = D.summarize("PHYSICAL DISKS\n  Disk 0: ...\nFACTS: " + json.dumps(facts) + "\n")
check(out.startswith("VERDICT: HEALTHY.") and "FACTS" not in out and "WORTH KNOWING" in out and "PHYSICAL DISKS" in out, out)
facts["controllers"] = [{"name": "Intel RST VMD Controller", "driver": "iaStorVD.sys", "provider": "Intel Corporation",
                         "version": "19.2.0.1003", "date": T0}]
out = D.summarize("FACTS: " + json.dumps(facts))
check("WORTH DOING" in out and "Update driver iaStorVD.sys" in out and out.startswith("VERDICT: HEALTHY."), out)
facts["volumes"][0]["scan"] = "SpotFixNeeded"
check(D.summarize("FACTS: " + json.dumps(facts)).startswith("VERDICT: REPAIR THE FILE SYSTEM."), "volume scan -> repair")
facts["events"]["7"] = {"n30": 2, "n7": 0, "last": time.time()}
out = D.summarize("FACTS: " + json.dumps(facts))
check(out.startswith("VERDICT: REPLACE THE DISK.") and "drive C:" in out, out)   # the lesser reasons still show
check(D.summarize("no facts line") == "no facts line", "old output passes through")
check("FACTS: " in D.CHECK_SCRIPT, "check script prints FACTS")

# ---- 3: promtool fires exactly those alerts ----
promtool = os.environ.get("PROMTOOL")
if promtool:
    tests = []
    input_series = [{"series": "%s{%s}" % (n, ",".join(f'{k}="{json.dumps(v)[1:-1]}"' for k, v in lab.items())),
                     "values": f"{v:g}x200"} for n, lab, v in rows]
    lab_of = {}
    for n, lab, v in rows:
        lab_of.setdefault((lab["instance"], n), []).append((lab, v))
    metric_of = {"DiskBadBlocks": "monitoring_disk_events_30d", "DiskIOErrors": "monitoring_disk_events_30d",
                 "DiskUncorrectedErrors": "monitoring_physical_disk_errors", "FileSystemErrors": "monitoring_filesystem_events_7d",
                 "DiskIORetries": "monitoring_disk_events_7d", "SSDWearHigh": "monitoring_physical_disk_wear_percent",
                 "SSDWornOut": "monitoring_physical_disk_wear_percent", "DiskRunsHot": "monitoring_physical_disk_temperature_celsius",
                 "WindowsDiskFailing": "monitoring_physical_disk_healthy",
                 "WindowsDiskSmartWarning": "monitoring_disk_smart_predict_failure"}
    for alert in DISK_ALERTS:
        exp = []
        for inst, (_, _, alerts) in SCENARIOS.items():
            if alert not in alerts:
                continue
            labs = lab_of[(inst, metric_of[alert])]
            if alert in ("DiskBadBlocks", "DiskIOErrors", "DiskIORetries", "DiskUncorrectedErrors"):
                ids = {"DiskBadBlocks": {"7"}, "DiskIOErrors": {"11", "51"}, "DiskIORetries": {"11", "51", "153"}}.get(alert)
                keep = [(lb, v) for lb, v in labs if ids is None or lb.get("event_id") in ids]
                value = sum(v for _, v in keep)
                lab = {k: x for k, x in keep[0][0].items() if k not in ("event_id", "type")} if alert != "DiskBadBlocks" else keep[0][0]
            else:
                lab, value = labs[0]
            summary, desc = rule_block(alert)
            exp.append({"exp_labels": {**lab, "severity": sev[alert]},
                        "exp_annotations": {"summary": render(summary, lab, value), "description": render(desc, lab, value)}})
        tests.append({"eval_time": EVAL, "alertname": alert, "exp_alerts": exp})
    doc = {"rule_files": [os.path.abspath(f) for f in RULES], "evaluation_interval": "1m",
           "tests": [{"interval": "1m", "input_series": input_series, "alert_rule_test": tests}]}
    with tempfile.NamedTemporaryFile("w", suffix=".test.yml", delete=False) as f:
        json.dump(doc, f, indent=1)   # JSON is YAML
    r = subprocess.run([promtool, "test", "rules", f.name], capture_output=True, text=True)
    check(r.returncode == 0, "promtool:\n" + r.stdout + r.stderr)
    if r.returncode == 0:
        print("promtool: the rules fire exactly the expected disk alerts")
else:
    print("PROMTOOL not set: skipped the promtool part")

if failed:
    print(f"{len(failed)} failed")
    sys.exit(1)
print("disk verdict test passed")
