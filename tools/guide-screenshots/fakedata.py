import os, re, tempfile, time, json
from datetime import datetime, timezone
LOG = open(os.path.join(tempfile.gettempdir(), "titt-demo-queries.log"), "a")
NOW = time.time()
def iso(t): return datetime.fromtimestamp(t, timezone.utc).isoformat().replace("+00:00", "Z")
MACH = {"acme": {"RECEPTION-PC": "workstation", "SURGERY1-PC": "workstation", "SURGERY2-PC": "workstation",
                 "XRAY-PC": "workstation", "ACME-SRV01": "member-server", "ACME-DC01": "domain-controller"},
        "north": {"NF-PC01": "workstation", "NF-PC02": "workstation", "NF-LAPTOP3": "workstation", "NF-SRV01": "member-server"}}
ALERTS = [({"customer": "acme", "instance": "XRAY-PC", "alertname": "DiskSpaceLow", "severity": "warning", "volume": "C:"},
           {"summary": "XRAY-PC C: is 93% full"}, NOW - 5 * 3600),
          ({"customer": "north", "instance": "NF-LAPTOP3", "alertname": "WindowsUpdatesPending", "severity": "warning"},
           {"summary": "NF-LAPTOP3 has 4 updates waiting for 12 days"}, NOW - 2 * 86400)]
def _sel(q, name):
    m = re.search(name + r'=~?"([^"]*)"', q); return m.group(1) if m else None
def _machines(q):
    cu, inst = _sel(q, "customer"), _sel(q, "instance")
    for c, ms in MACH.items():
        if cu and not re.fullmatch(cu, c): continue
        for m, role in ms.items():
            if inst and not re.fullmatch(inst, m, re.I): continue
            yield c, m, role
def prom(query, at=None):
    q = query; LOG.write("Q " + q.replace("\n", " ") + "\n"); LOG.flush()
    if "ALERTS{" in q and "count_over_time" not in q:
        return [({**l, "alertstate": "firing", "__name__": "ALERTS"}, 1.0) for l, _, _ in ALERTS]
    if 'job="linux"' in q:
        return linux(q)
    if re.search(r'\bup\{', q) and "time()" not in q and 'job="windows"' in q:
        return [({"customer": c, "instance": m, "job": "windows", "role": r}, 1.0) for c, m, r in _machines(q)]
    return answer(q)
def prom_range(query, start, end, step):
    LOG.write("R " + query.replace("\n", " ") + "\n"); LOG.flush()
    return []
class R:
    def __init__(s, d): s._d, s.status_code, s.text = d, 200, json.dumps(d)
    def json(s): return s._d
    def raise_for_status(s): pass
def fake_get(url, *a, **kw):
    if "am.test/api/v2/alerts" in url:
        return R([{"labels": l, "annotations": an, "startsAt": iso(s), "fingerprint": l["alertname"] + l["instance"], "status": {"state": "active"}} for l, an, s in ALERTS])
    if "am.test/api/v2/silences" in url: return R([])
    raise ConnectionError("offline demo: " + url)
def fake_post(*a, **k): raise ConnectionError("offline demo")

import random, math
def h(m, k):  # stable per machine
    return (sum(map(ord, m + k)) * 2654435761 % 1000) / 1000
CPU = lambda m: {"ACME-SRV01": 34, "XRAY-PC": 18}.get(m, 4 + 20 * h(m, "cpu"))
MEM = lambda m: {"ACME-SRV01": 71}.get(m, 38 + 30 * h(m, "mem"))
DISK = lambda m: {"XRAY-PC": 93}.get(m, 35 + 30 * h(m, "disk"))
UPD = {"NF-LAPTOP3": ["2026-12 Cumulative Update for Windows 11 (KB5150112)", "Microsoft Edge 143.0", ".NET 9.0.12", "Defender platform 4.18.26110"],
       "ACME-SRV01": ["2026-12 Cumulative Update for Server 2022 (KB5150118)"]}
RULES = [
    (r"windows_os_info", lambda c, m, r: ({"product": "Windows Server 2022 Standard" if r != "workstation" else "Windows 11 Pro", "version": "10.0", "build_number": "20348" if r != "workstation" else "26100"}, 1)),
    (r"windows_memory_physical_total_bytes.*/ 1e9", lambda c, m, r: ({}, 32 if r != "workstation" else 16)),
    (r"windows_logical_disk_free_bytes", lambda c, m, r: ({"volume": "C:"}, DISK(m))),
    (r"windows_memory_available_bytes", lambda c, m, r: ({}, MEM(m))),
    (r"avg_over_time\(\(100 - avg\(rate\(windows_cpu", lambda c, m, r: ({}, CPU(m) * .8)),
    (r"rate\(windows_cpu_time_seconds_total", lambda c, m, r: ({}, CPU(m))),
    (r"count\(windows_cpu_time", lambda c, m, r: ({}, 8)),
    (r"windows_pagefile_free_bytes", lambda c, m, r: ({}, 12 + 10 * h(m, "pf"))),
    (r"time\(\) - windows_system_boot_time_timestamp\S*\) / 86400", lambda c, m, r: ({}, 1 + 9 * h(m, "up"))),
    (r"^windows_system_boot_time_timestamp >", lambda c, m, r: None),
    (r"windows_update_last_search_success", lambda c, m, r: ({}, NOW - 3 * 3600)),
    (r"monitoring_cpu_temperature_celsius", lambda c, m, r: ({}, 41 + 15 * h(m, "t"))),
    (r"monitoring_physical_disk_wear_percent\S*\[2d\]\)$", lambda c, m, r: ({"disk": "Samsung SSD 980 1TB"}, 6 + 10 * h(m, "w"))),
    (r"monitoring_physical_disk_power_on_hours", lambda c, m, r: ({"disk": "Samsung SSD 980 1TB"}, 9000 + 9000 * h(m, "ph"))),
    (r"monitoring_boot_seconds", lambda c, m, r: ({}, 45 + 40 * h(m, "b"))),
    (r"monitoring_agent_version", lambda c, m, r: ({"version": "1.6.2"}, NOW - 60)),
    (r"monitoring_power_estimated_watts.*\[30d", lambda c, m, r: None),
    (r"^\(max by \(instance\) \(monitoring_power_estimated_watts", lambda c, m, r: ({}, 45 + 30 * h(m, "pw"))),
    (r"monitoring_remote_access_info", lambda c, m, r: ({"tool": "rustdesk", "id": str(100000000 + int(h(m, "rd") * 899999999))}, 1)),
]
PROCS_CPU = [("sqlservr", .9), ("MsMpEng", .45), ("Dentrix.Server", .3), ("svchost", .22), ("chrome", .18), ("TiWorker", .1), ("explorer", .04)]
PROCS_MEM = [("sqlservr", 4.8e9), ("chrome", 2.1e9), ("svchost", 1.9e9), ("Dentrix.Server", 1.4e9), ("OUTLOOK", .62e9), ("MsMpEng", .41e9)]
def _answer(q):
    if q.startswith("topk(8, sum by (process)"):
        return [({"process": p}, v) for p, v in PROCS_CPU]
    if q.startswith("topk(8, max by (process)"):
        return [({"process": p}, v) for p, v in PROCS_MEM]
    if q.startswith("(windows_update_pending_info") or q.startswith("windows_update_pending_info"):
        if "upgrades" in q.split("unless")[0] or "optional" in q.split("unless")[0]: return []
        return [({"customer": c, "instance": m, "title": t, "category": "Security Updates"}, 1) for c, m, r in _machines(q) for t in UPD.get(m, [])]
    if q.startswith("count by (instance) (((last_over_time(windows_update_pending_info"):
        return [({"instance": m}, len(UPD[m])) for c, m, r in _machines(q) if m in UPD]
    for pat, fn in RULES:
        if re.search(pat, q):
            out = []
            for c, m, r in _machines(q):
                v = fn(c, m, r)
                if v: out.append(({"customer": c, "instance": m, **v[0]}, float(v[1])))
            return out
    if q.startswith("group by (customer, instance) (up{"):
        return [({"customer": c, "instance": m}, 1.0) for c, m, r in _machines(q)]
    if q.startswith("count(max by (instance) (last_over_time(up{"):
        return [({}, float(len(list(_machines(q)))))]
    return []
# Proxmox host "acme-pve" (hub 2.61.2 phone-layout check): containers/VMs with long names, and installed programs
PVE = [("lxc/207", "stirling-pdf", 1, 735, 1280, 62, 3), ("lxc/220", "netbox", 1, 1153, 2048, 70, 5),
       ("lxc/105", "paperless-ngx-documents", 1, 1890, 2048, 91, 12), ("qemu/301", "WIN11-TESTBENCH", 1, 6100, 8192, None, 22),
       ("lxc/230", "uptime-kuma", 0, 0, 512, 40, 0), ("lxc/231", "homeassistant", 1, 410, 1024, 33, 2)]
SOFT = [("Microsoft Office Professional Plus 2021 - en-us", "16.0.20326.20468", "Microsoft Corporation"),
        ("Microsoft OneDrive", "26.218.1108.0006", "Microsoft Corporation"), ("Microsoft Edge", "143.0.3650.80", "Microsoft Corporation"),
        ("Microsoft Teams Meeting Add-in for Microsoft Office", "1.26.25904", "Microsoft"),
        ("Dentrix Enterprise Client 11.0.2", "11.0.2.344", "Henry Schein One"), ("7-Zip 24.09 (x64)", "24.09", "Igor Pavlov"),
        ("WebEx Productivity Tools", "42.6.0.1234", "Cisco WebEx LLC")]
def _pve(q):
    if "pve_" not in q and 'job="pve"' not in q: return None
    if 'customer="' in q and 'customer="acme"' not in q: return []
    def r(f): return [({"customer": "acme", "instance": "acme-pve", "id": i}, float(f(g))) for g in PVE for i in [g[0]] if f(g) is not None]
    if q.startswith("pve_guest_info"):
        return [({"customer": "acme", "instance": "acme-pve", "id": g[0], "name": g[1], "type": g[0].split("/")[0]}, 1.0) for g in PVE]
    if q.startswith("pve_up"): return r(lambda g: g[2])
    if q.startswith("pve_memory_usage"): return r(lambda g: g[3] * 1048576)
    if q.startswith("pve_memory_size"): return r(lambda g: g[4] * 1048576)
    if q.startswith("100 * pve_disk"): return r(lambda g: g[5])
    if q.startswith("100 * pve_cpu"): return r(lambda g: g[6])
    if q.startswith("pve_onboot"): return r(lambda g: 1)
    if q.startswith("up{"): return [({"customer": "acme", "instance": "acme-pve", "job": "pve"}, 1.0)]
    return []
def _soft(q):
    if "monitoring_software_info" not in q: return None
    return [({"customer": c, "instance": m, "name": n, "version": v, "publisher": p}, 1.0)
            for c, m, r in _machines(q) if r == "workstation" for n, v, p in SOFT]
def answer(q):
    for f in (_pve, _soft):
        v = f(q)
        if v is not None: return v
    return _answer(q)
def prom_range2(query, start, end, step):
    LOG.write("R " + query.replace("\n", " ") + "\n"); LOG.flush()
    if "ALERTS{" in query:
        return [({**l, "alertstate": "firing"}, [(t, 1.0) for t in range(int(max(start, st)), int(end), int(step))] or [(end, 1.0)]) for l, _, st in ALERTS]
    perf = _perf_range(query, start, end, step)
    if perf is not None:
        return perf
    if "windows_cpu_time" in query:
        out = []
        for c, m, r in _machines(query):
            base = CPU(m)
            out.append(({"customer": c, "instance": m}, [(t, max(1, base + 12 * math.sin(t / 5400 + h(m, "p") * 6) + 8 * math.sin(t / 900))) for t in range(int(start), int(end), int(step))]))
        return out
    return []
prom_range = prom_range2


def _wave(m, k, t, base, amp, spikes=0):
    """A believable resource curve: a slow daily swing, some faster wobble, and the odd spike."""
    p = h(m, k) * 6
    v = base + amp * math.sin(t / 7200 + p) + amp * .4 * math.sin(t / 340 + p * 2) + amp * .15 * math.sin(t / 37 + p)
    if spikes and (int(t / 600 + p * 10) % 9 == 0):
        v += spikes
    return v


def _perf_range(q, start, end, step):
    """Machine > Performance (hub 2.60.0) graphs."""
    if "windows_system_boot_time_timestamp" in q:
        return [({}, [(t, NOW - 2.2 * 86400) for t in range(int(start), int(end), int(step))])]
    pick = [("max_over_time((100 - avg(rate(windows_cpu", "cpupk", 30, 14, 45, 100), ("windows_cpu_time_seconds_total", "cpu", 24, 12, 35, 100),
            ("max_over_time((100 - 100 * windows_memory", "mempk", 66, 6, 4, 100), ("windows_memory_available_bytes", "mem", 62, 6, 0, 100),
            ("windows_logical_disk_read_bytes", "dr", 6, 5, 60, None), ("windows_logical_disk_write_bytes", "dw", 3, 2.5, 25, None),
            ("windows_logical_disk_idle", "busy", 9, 7, 45, 100), ("windows_net_bytes_received", "nin", 12, 9, 70, None),
            ("windows_net_bytes_sent", "nout", 3, 2.5, 12, None), ("monitoring_cpu_temperature", "temp", 52, 6, 14, None)]
    for key, k, base, amp, sp, top in pick:
        if key in q:
            m = _sel(q, "instance") or "PC"
            pts = []
            for t in range(int(start), int(end) + 1, int(step)):
                if NOW - 2.2 * 86400 - 1800 < t < NOW - 2.2 * 86400:     # switched off for a restart
                    continue
                v = max(0.0, _wave(m, k.replace("pk", ""), t, base, amp, sp))
                if k.endswith("pk"):
                    v += 10 + 8 * h(m, str(t // 3600))
                pts.append((t, min(v, top) if top else v))
            return [({}, pts)]
    return None


def fake_live(n=6):
    """What the live sampler's PowerShell sends back, made up."""
    t = time.time()
    samples = [{"t": round(t - (n - 1 - i), 1), "cpu": round(max(1, _wave("LIVE", "cpu", t - n + i, 28, 14, 30) + 9 * math.sin(i * 1.7)), 1),
                "mem": round(_wave("LIVE", "mem", t, 63, 3), 1), "dr": round(max(0, _wave("LIVE", "dr", t - n + i, 8, 7, 40)), 2),
                "dw": round(max(0, _wave("LIVE", "dw", t - n + i, 3, 3)), 2), "busy": round(min(100, max(0, _wave("LIVE", "busy", t - n + i, 12, 10, 30))), 1),
                "nin": round(max(0, _wave("LIVE", "nin", t - n + i, 14, 10, 50)), 2), "nout": round(max(0, _wave("LIVE", "nout", t - n + i, 3, 2)), 2)}
               for i in range(n)]
    j = lambda b, a: round(max(0, b + a * math.sin(t / 3 + b)), 1)
    procs = [{"n": "sqlservr", "cpu": j(11, 6), "mem": 4.81, "k": 1}, {"n": "MsMpEng", "cpu": j(6, 5), "mem": 0.41, "k": 1},
             {"n": "chrome", "cpu": j(3, 2), "mem": 2.12, "k": 23}, {"n": "Dentrix.Server", "cpu": j(2.5, 1.5), "mem": 1.36, "k": 1},
             {"n": "svchost", "cpu": j(1.8, 0.8), "mem": 1.92, "k": 84}, {"n": "TiWorker", "cpu": j(1.2, 1.1), "mem": 0.33, "k": 1},
             {"n": "explorer", "cpu": 0.4, "mem": 0.21, "k": 1}, {"n": "OUTLOOK", "cpu": 0.3, "mem": 0.62, "k": 1}]
    return json.dumps({"cores": 8, "memGB": 34.1, "samples": samples, "procs": procs})


# Linux / Proxmox hosts (hub 2.65.0 machine page)
LINUX = {"acme": {"acme-pve": "proxmox-host"}}
def linux(q):
    cu, inst = _sel(q, "customer"), _sel(q, "instance")
    hs = [(c, m, r) for c, ms in LINUX.items() for m, r in ms.items()
          if (not cu or re.fullmatch(cu, c)) and (not inst or re.fullmatch(inst.replace("(?i)", ""), m, re.I))]
    lab = lambda c, m, r, **k: {"customer": c, "instance": m, "job": "linux", "role": r, **k}
    if re.search(r"\bup\{", q) or q.startswith("max by (customer, instance, role) (up"):
        return [(lab(c, m, r, ui="https://192.168.50.5:8006"), 1.0) for c, m, r in hs]
    if "node_filesystem_size_bytes" in q:
        return [(lab(c, m, r, mountpoint=mp, fstype=fs), sz) for c, m, r in hs for mp, fs, sz, _ in FS]
    if "node_filesystem_avail_bytes" in q:
        return [(lab(c, m, r, mountpoint=mp, fstype=fs), av) for c, m, r in hs for mp, fs, _, av in FS]
    vals = [("node_cpu_seconds_total{" , 12.0), ("MemAvailable", 63.0), ("MemTotal_bytes{" , 64.0), ("SwapFree", 1.2e9),
            ("SwapTotal_bytes{", 8e9), ("node_boot_time", 23.0), ("apt_upgrades_pending", 4.0), ("node_reboot_required", 1.0),
            ("node_hwmon_temp", 54.0)]
    if q.startswith("count(node_cpu"):
        return [(lab(c, m, r), 16.0) for c, m, r in hs]
    for k, v in vals:
        if k in q:
            return [(lab(c, m, r), v) for c, m, r in hs]
    return []
FS = [("/", "ext4", 100e9, 61e9), ("/var/lib/vz", "ext4", 900e9, 95e9), ("/mnt/backup", "zfs", 4e12, 2.9e12)]


def fake_firewall():
    """Machine > Fix it > Firewall exceptions: what firewall.LIST_SCRIPT returns (hub 2.70.0)."""
    import json
    r = lambda **k: {"dir": "Inbound", "action": "Allow", "enabled": "True", "profile": "Domain, Private", "proto": "Any",
                     "lport": "Any", "rport": "Any", "remote": "LocalSubnet", "program": "Any", "desc": "", "group": "", **k}
    return json.dumps({
        "ours": [r(name="TITT: Sage accounts", program=r"C:\Program Files (x86)\Sage\Accounts\Sage.exe",
                   desc="Added from the TITT hub by admin on 17 Dec 2026: Sage needs the server", group="TITT exceptions (added from the hub)"),
                 r(name="TITT: Label printer", proto="TCP", lport="9100", remote="192.168.50.40",
                   desc="Added from the TITT hub by admin on 12 Dec 2026", group="TITT exceptions (added from the hub)")],
        "blocked": [r(name="Zoom Video Meetings", action="Block", profile="Private, Public",
                      program=r"C:\Users\sarah\AppData\Roaming\Zoom\bin\Zoom.exe")],
        "others": [r(name="Dentally Bridge", proto="TCP", lport="5050", remote="Any", profile="Any")],
        "profiles": [{"name": n, "on": "True", "local": "True"} for n in ("Domain", "Private", "Public")],
        "active": ["Domain"]})
