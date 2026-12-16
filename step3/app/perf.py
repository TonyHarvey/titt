"""Machine > Performance (hub 2.60.0): resource graphs for one Windows machine, like Task Manager's Performance tab.

* History (1 hour to 30 days) comes from Prometheus (windows_exporter), so it works for every machine the hub watches,
  with or without the job channel.
* Live mode samples the machine once a second: a short PowerShell job (Get-Counter + Get-Process) over the job channel
  when the agent is on it, WinRM otherwise (actions._ps decides). Each job returns a few seconds of samples plus the
  busiest programs; the page asks for the next batch as soon as one arrives and stops by itself after 5 minutes.
* Recordings: the page can save what it shows (history or live) under a name. The points are copied into hub.db, so a
  saved recording outlives Prometheus' retention and can be opened, compared with now, or downloaded as CSV later.

State: STATE_DIR/perfrec-index.json (list) and perfrec-<id>.json (one per recording), both in hub.db via store.py.
"""
import csv
import io
import json
import logging
import os
import re
import secrets
import threading
import time

import actions as A
import store
from common import HIDDEN_VOL, IDLE, _sel, prom, prom_range

log = logging.getLogger("perf")

# range key -> (seconds, step seconds, label)
RANGES = {
    "1h": (3600, 15, "1 hour"),
    "6h": (6 * 3600, 60, "6 hours"),
    "24h": (86400, 300, "24 hours"),
    "7d": (7 * 86400, 1800, "7 days"),
    "30d": (30 * 86400, 7200, "30 days"),
}
LIVE_WINDOW = 300           # the live view shows the last 5 minutes
LIVE_SAMPLES = 6            # one-second samples per job
LIVE_MAX_S = 300            # the page stops asking after 5 minutes (a "Keep watching" button starts it again)
PROC_NAMES = ('windows_process_cpu_time_total', 'windows_process_cpu_time_seconds_total')
MEM_NAMES = ('windows_process_working_set_private_bytes', 'windows_process_private_bytes')
NIC_SKIP = 'nic!~"(?i).*(isatap|teredo|loopback|vethernet|6to4|pseudo).*"'
MAX_RECORDINGS = 200        # across the hub; the oldest go first
MAX_POINTS = 6000           # per series in a saved recording

# Each chart: key, title, unit, fixed top (None = scale to the data), series names (in the order live samples fill them)
CHARTS = [
    ("cpu", "CPU", "%", 100, ["CPU used"]),
    ("mem", "Memory used", "%", 100, ["Memory used"]),
    ("disk", "Disk speed", "MB/s", None, ["Read", "Write"]),
    ("busy", "Disk busy (busiest drive)", "%", 100, ["Busy"]),
    ("net", "Network", "Mbit/s", None, ["Received", "Sent"]),
    ("temp", "CPU temperature", "°C", None, ["Temperature"]),
]


def _queries(cust, inst, step):
    """PromQL per chart series. Longer ranges average over each step, and CPU/memory also get the peak in each step."""
    s = _sel(cust, inst)
    w = f"{max(step, 60)}s" if step > 60 else "1m"
    busy = f'(100 - avg(rate(windows_cpu_time_seconds_total{{{_sel(cust, inst, IDLE)}}}[{w}])) * 100)'
    busy1 = f'(100 - avg(rate(windows_cpu_time_seconds_total{{{_sel(cust, inst, IDLE)}}}[2m])) * 100)'
    mem = (f"(100 - 100 * windows_memory_available_bytes{{{s}}}"
           f" / on (customer, instance) windows_memory_physical_total_bytes{{{s}}})")
    vol = _sel(cust, inst, HIDDEN_VOL)
    q = {
        "cpu": [busy],
        "mem": [mem if step <= 60 else f"avg_over_time({mem}[{step}s:1m])"],
        "disk": [f"sum(rate(windows_logical_disk_read_bytes_total{{{vol}}}[{w}])) / 1e6",
                 f"sum(rate(windows_logical_disk_write_bytes_total{{{vol}}}[{w}])) / 1e6"],
        "busy": [f"clamp(max(100 - 100 * rate(windows_logical_disk_idle_seconds_total{{{vol}}}[{w}])), 0, 100)"],
        "net": [f"sum(rate(windows_net_bytes_received_total{{{_sel(cust, inst, NIC_SKIP)}}}[{w}])) * 8 / 1e6",
                f"sum(rate(windows_net_bytes_sent_total{{{_sel(cust, inst, NIC_SKIP)}}}[{w}])) * 8 / 1e6"],
        "temp": [f"max(monitoring_cpu_temperature_celsius{{{s}}}) or max(windows_thermalzone_temperature_celsius{{{s}}})"],
    }
    peaks = {}
    if step >= 300:     # an average over 30 minutes hides a 2-minute spike, so show the peak too
        peaks["cpu"] = f"max_over_time({busy1}[{step}s:1m])"
        peaks["mem"] = f"max_over_time({mem}[{step}s:1m])"
    return q, peaks


def _rng(query, start, end, step):
    try:
        rows = prom_range(query, start, end, step)
    except Exception:
        log.exception("perf range query failed: %s", query[:120])
        return []
    if not rows:
        return []
    return [[round(t), round(v, 2)] for t, v in rows[0][1] if v == v]


def _restarts(cust, inst, start, end):
    """Times the machine started in the range (from windows_system_boot_time_timestamp)."""
    try:
        rows = prom_range(f"max(windows_system_boot_time_timestamp{{{_sel(cust, inst)}}})", start, end, max(60, (end - start) // 400))
    except Exception:
        return []
    seen = sorted({round(v) for _, pts in rows for _, v in pts})
    return [t for t in seen if start <= t <= end]


def _busiest(cust, inst, seconds, at):
    """Busiest programs over the range, from the windows_exporter process collector (empty when it isn't on)."""
    rng = f"{max(seconds, 120)}s"
    out = {"cpu": [], "mem": []}
    try:
        cores = prom(f'count(windows_cpu_time_seconds_total{{{_sel(cust, inst, IDLE)}}})', at=at)
        n = cores[0][1] if cores else 1
    except Exception:
        n = 1
    # One metric name per range selector: Prometheus refuses max_over_time/rate over {__name__=~"a|b"} when both exist
    # (after the name is dropped the series clash, 422 "vector cannot contain metrics with the same labelset").
    # Each name gets its own selector and "or" keeps the first one that has data (windows_exporter renamed them in 0.25+).
    sel = _sel(cust, inst)
    cpu = " or ".join(f"sum by (process) (rate({m}{{{sel}}}[{rng}]))" for m in PROC_NAMES)
    mem = " or ".join(f"max by (process) (max_over_time({m}{{{sel}}}[{rng}]))" for m in MEM_NAMES)
    try:
        for l, v in prom(f"topk(8, {cpu})", at=at):
            if l.get("process") and v > 0.005:
                out["cpu"].append({"n": l["process"], "v": round(100 * v / max(n, 1), 1)})
    except Exception:
        log.exception("busiest programs (CPU) query failed")
    try:
        for l, v in prom(f"topk(8, {mem})", at=at):
            if l.get("process"):
                out["mem"].append({"n": l["process"], "v": round(v / 1e9, 2)})
    except Exception:
        log.exception("busiest programs (memory) query failed")
    out["cpu"].sort(key=lambda r: -r["v"])
    out["mem"].sort(key=lambda r: -r["v"])
    return out


def _facts(cust, inst):
    s = _sel(cust, inst)
    f = {}
    try:
        r = prom(f"windows_memory_physical_total_bytes{{{s}}} / 1e9")
        if r:
            f["memGB"] = round(r[0][1], 1)
        r = prom(f'count(windows_cpu_time_seconds_total{{{_sel(cust, inst, IDLE)}}})')
        if r:
            f["cores"] = int(r[0][1])
    except Exception:
        pass
    return f


def step_for(secs):
    for s, step, _ in RANGES.values():
        if secs <= s:
            return step
    return RANGES["30d"][1]


def history(cust, inst, rng="1h", end=None, live=False, span=None):
    """The data behind the graphs: {start, end, step, range, charts: [...], restarts, procs, facts}.
    span (seconds) instead of rng: any length up to 30 days ("Compare with now" on a saved recording)."""
    if live:
        secs, step = LIVE_WINDOW, 15
    elif span:
        secs = max(300, min(int(span), RANGES["30d"][0]))
        step, rng = step_for(secs), "span"
    else:
        rng = rng if rng in RANGES else "1h"
        secs, step, _ = RANGES[rng]
    end = int(end or time.time())
    start = end - secs
    q, peaks = _queries(cust, inst, step)
    charts = []
    for key, title, unit, top, names in CHARTS:
        if live and key == "temp":      # the agent writes temperature every 5 minutes, too slow for a live graph
            continue
        series = [{"name": nm, "pts": _rng(qq, start, end, step)} for nm, qq in zip(names, q[key])]
        if key in peaks:
            series.append({"name": "Peak", "peak": True, "pts": _rng(peaks[key], start, end, step)})
        if key == "temp" and not any(s["pts"] for s in series):
            continue                    # no sensor: leave the chart out rather than show an empty one
        charts.append({"key": key, "title": title, "unit": unit, "max": top, "series": series})
    return {"start": start, "end": end, "step": step, "range": "live" if live else rng, "live": live,
            "charts": charts, "restarts": _restarts(cust, inst, start, end),
            "procs": {"cpu": [], "mem": []} if live else _busiest(cust, inst, secs, end), "facts": _facts(cust, inst)}


# ---------------------------------------------------------------- live samples
# Get-Counter returns the counters' cooked values. Counter paths are English (UK customers); a non-English Windows
# gets a clear error instead of zeros. Get-Process before and after gives each program's share of the CPU over the
# same seconds (summed by name, like Task Manager's grouped view).
LIVE_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$N = __N__
$cores = [Environment]::ProcessorCount
$total = (Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory
function Snap { $h = @{}; foreach ($p in Get-Process) { try { $h[$p.Id] = @($p.ProcessName, [double]$p.TotalProcessorTime.TotalSeconds) } catch { $h[$p.Id] = @($p.ProcessName, 0.0) } }; $h }
$p0 = Snap; $w0 = [Diagnostics.Stopwatch]::StartNew()
$paths = '\Processor(_Total)\% Processor Time', '\Memory\Available Bytes', '\LogicalDisk(*)\Disk Read Bytes/sec',
         '\LogicalDisk(*)\Disk Write Bytes/sec', '\LogicalDisk(*)\% Idle Time', '\Network Interface(*)\Bytes Received/sec',
         '\Network Interface(*)\Bytes Sent/sec'
try { $sets = Get-Counter -Counter $paths -SampleInterval 1 -MaxSamples $N -ErrorAction Stop }
catch { throw "Couldn't read the performance counters (is this an English Windows?): $($_.Exception.Message)" }
$out = foreach ($set in $sets) {
  $s = @{ t = [Math]::Round(([DateTimeOffset]$set.Timestamp).ToUnixTimeMilliseconds() / 1000.0, 1); dr = 0.0; dw = 0.0; nin = 0.0; nout = 0.0; busy = 0.0 }
  foreach ($c in $set.CounterSamples) {
    $p = $c.Path; $v = [double]$c.CookedValue; $i = $c.InstanceName
    if ($p -like '*\% processor time') { $s.cpu = [Math]::Round([Math]::Min(100, $v), 1) }
    elseif ($p -like '*\available bytes') { $s.mem = [Math]::Round(100 - 100 * $v / $total, 1) }
    elseif ($p -like '*logicaldisk*') {
      if ($i -eq '_total' -or $i -notmatch '^[a-z]:$') { continue }
      if ($p -like '*read bytes/sec') { $s.dr += $v / 1e6 } elseif ($p -like '*write bytes/sec') { $s.dw += $v / 1e6 }
      else { $b = [Math]::Max(0, [Math]::Min(100, 100 - $v)); if ($b -gt $s.busy) { $s.busy = $b } }
    }
    elseif ($p -like '*network interface*') {
      if ($i -match 'isatap|teredo|loopback|vethernet|6to4|pseudo') { continue }
      if ($p -like '*received/sec') { $s.nin += $v * 8 / 1e6 } else { $s.nout += $v * 8 / 1e6 }
    }
  }
  foreach ($k in 'dr','dw','nin','nout','busy') { $s[$k] = [Math]::Round($s[$k], 2) }
  $s
}
$secs = $w0.Elapsed.TotalSeconds; $p1 = Get-Process
$cpu = @{}; $mem = @{}; $cnt = @{}
foreach ($p in $p1) {
  $n = $p.ProcessName; if ($n -eq 'Idle') { continue }
  $t1 = 0.0; try { $t1 = [double]$p.TotalProcessorTime.TotalSeconds } catch {}
  $t0 = if ($p0.ContainsKey($p.Id) -and $p0[$p.Id][0] -eq $n) { $p0[$p.Id][1] } else { $t1 }
  $cpu[$n] = [double]$cpu[$n] + [Math]::Max(0, $t1 - $t0); $mem[$n] = [double]$mem[$n] + $p.WorkingSet64; $cnt[$n] = [int]$cnt[$n] + 1
}
$procs = foreach ($n in $cpu.Keys) { [pscustomobject]@{ n = $n; cpu = [Math]::Round(100 * $cpu[$n] / $secs / $cores, 1); mem = [Math]::Round($mem[$n] / 1e9, 2); k = $cnt[$n] } }
$top = @($procs | Sort-Object cpu -Descending | Select-Object -First 8) + @($procs | Sort-Object mem -Descending | Select-Object -First 8)
$seen = @{}; $top = foreach ($p in $top) { if (-not $seen[$p.n]) { $seen[$p.n] = 1; $p } }
[pscustomobject]@{ cores = $cores; memGB = [Math]::Round($total / 1e9, 1); samples = @($out | ForEach-Object { [pscustomobject]$_ }); procs = @($top) } | ConvertTo-Json -Depth 4 -Compress
"""

_live_lock = threading.Lock()
_live = {}      # (cust, inst) -> {"lock": Lock, "at": time, "res": dict}


def live_script(n=LIVE_SAMPLES):
    return LIVE_SCRIPT.replace("__N__", str(int(n)))


def parse_live(out):
    """The job's JSON -> {samples: [...], procs: [...], cores, memGB}. Raises ValueError on rubbish."""
    m = re.search(r"\{.*\}\s*$", out.strip(), re.S)
    if not m:
        raise ValueError("the machine sent no samples")
    d = json.loads(m.group(0))
    samples = d.get("samples") or []
    if isinstance(samples, dict):       # PowerShell 5.1 unwraps a one-item array
        samples = [samples]
    keys = ("cpu", "mem", "dr", "dw", "busy", "nin", "nout")
    clean = []
    for s in samples:
        try:
            row = {"t": float(s["t"])}
            for k in keys:
                if s.get(k) is not None:
                    row[k] = float(s[k])
            clean.append(row)
        except (KeyError, TypeError, ValueError):
            continue
    procs = d.get("procs") or []
    if isinstance(procs, dict):
        procs = [procs]
    procs = [{"n": str(p.get("n", ""))[:80], "cpu": float(p.get("cpu") or 0), "mem": float(p.get("mem") or 0),
              "k": int(p.get("k") or 1)} for p in procs if isinstance(p, dict)]
    return {"samples": clean, "procs": procs, "cores": d.get("cores"), "memGB": d.get("memGB")}


def live(cust, inst):
    """One batch of live samples from the machine. Two pages watching the same machine share the batches: the second
    caller waits for the batch already running instead of starting another job."""
    with _live_lock:
        ent = _live.setdefault((cust, inst), {"lock": threading.Lock(), "at": 0, "res": None})
    started = time.time()
    with ent["lock"]:
        if ent["res"] and ent["at"] >= started - 0.5:     # a batch finished while we waited for the lock
            return ent["res"]
        t0 = time.time()
        import agent_jobs
        via = "job channel" if agent_jobs.mode(cust) != "winrm" and agent_jobs.online(cust, inst) else "WinRM"
        out = A._ps(cust, inst, live_script())
        res = parse_live(out)
        if res["samples"]:     # the PC's clock can be off: line the batch up with the hub's clock (it ended just now)
            skew = time.time() - res["samples"][-1]["t"]
            if abs(skew) > 3:
                for x in res["samples"]:
                    x["t"] = round(x["t"] + skew, 1)
        res.update(via=via, took=round(time.time() - t0, 1))
        ent.update(at=time.time(), res=res)
        return res


# ---------------------------------------------------------------- saved recordings
def _idx_path():
    return os.path.join(A.STATE_DIR, "perfrec-index.json")


def _rec_path(rid):
    return os.path.join(A.STATE_DIR, f"perfrec-{rid}.json")


def _clean_name(s, default):
    s = re.sub(r"[\x00-\x1f<>]", "", str(s or "")).strip()[:80]
    return s or default


def save_recording(cust, inst, data, name="", note="", user=""):
    """Keep what the page shows. data is the page's own JSON (history plus any live points). Returns the id."""
    if not isinstance(data, dict) or not isinstance(data.get("charts"), list):
        raise ValueError("nothing to save")
    charts = []
    for c in data["charts"][:10]:
        if not isinstance(c, dict):
            continue
        series = []
        for s in (c.get("series") or [])[:4]:
            pts = []
            for p in (s.get("pts") or [])[-MAX_POINTS:]:
                try:
                    pts.append([round(float(p[0]), 1), round(float(p[1]), 2)])
                except (TypeError, ValueError, IndexError):
                    continue
            series.append({"name": _clean_name(s.get("name"), "value")[:40], "peak": bool(s.get("peak")), "pts": pts})
        top = c.get("max")
        charts.append({"key": re.sub(r"\W", "", str(c.get("key", "")))[:12], "title": _clean_name(c.get("title"), "Chart"),
                       "unit": _clean_name(c.get("unit"), "")[:10], "max": top if isinstance(top, (int, float)) else None,
                       "series": series})
    ts = [p[0] for c in charts for s in c["series"] for p in s["pts"]]
    if not ts:
        raise ValueError("there are no points on the graphs to save yet")
    start, end = min(ts), max(ts)

    def plist(rows, keys):
        out = []
        for r in (rows or [])[:12]:
            if isinstance(r, dict):
                out.append({k: (str(r.get(k, ""))[:80] if k == "n" else float(r.get(k) or 0)) for k in keys})
        return out
    procs = data.get("procs") or {}
    rid = time.strftime("%Y%m%d%H%M%S") + secrets.token_hex(3)
    kind = "live" if data.get("live") else str(data.get("range", ""))[:4]
    from datetime import datetime
    from zoneinfo import ZoneInfo
    when = datetime.fromtimestamp(start, ZoneInfo("Europe/London")).strftime("%d %b %H:%M")
    rec = {"id": rid, "customer": cust, "machine": inst, "name": _clean_name(name, f"{inst.split(':')[0]} {when}"),
           "note": _clean_name(note, "")[:300], "saved": time.time(), "by": user, "kind": kind,
           "step": max(1, min(int(data.get("step") or 15), 86400)) if isinstance(data.get("step"), (int, float)) else 15, "start": start, "end": end,
           "charts": charts, "restarts": [float(t) for t in (data.get("restarts") or [])[:50] if isinstance(t, (int, float))],
           "procs": {"cpu": plist(procs.get("cpu"), ("n", "v")), "mem": plist(procs.get("mem"), ("n", "v")),
                     "live": plist(procs.get("live"), ("n", "cpu", "mem", "k"))},
           "facts": {k: v for k, v in (data.get("facts") or {}).items() if k in ("cores", "memGB") and isinstance(v, (int, float))}}
    store.save(_rec_path(rid), rec)
    gone = []

    def f(idx):
        idx.append({k: rec[k] for k in ("id", "customer", "machine", "name", "note", "saved", "kind", "start", "end")})
        while len(idx) > MAX_RECORDINGS:
            gone.append(idx.pop(0)["id"])
        return idx
    store.update(_idx_path(), f, [])
    for g in gone:
        store.delete(_rec_path(g))
    A.audit({"action": "perf-save", "customer": cust, "machine": inst, "stage": "done", "user": user, "result": rec["name"]})
    return rid


def recordings(cust, inst):
    """Saved recordings for this machine, newest first."""
    return sorted((r for r in store.load(_idx_path(), []) or [] if r.get("customer") == cust and r.get("machine") == inst),
                  key=lambda r: -r.get("saved", 0))


def get_recording(rid):
    if not re.fullmatch(r"[0-9a-f]{20}", rid or ""):
        return None
    return store.load(_rec_path(rid), None)


def delete_recording(rid, user=""):
    rec = get_recording(rid)
    if not rec:
        return False
    store.update(_idx_path(), lambda idx: [r for r in idx if r.get("id") != rid], [])
    store.delete(_rec_path(rid))
    A.audit({"action": "perf-delete", "customer": rec["customer"], "machine": rec["machine"], "stage": "done", "user": user,
             "result": rec["name"]})
    return True


def to_csv(rec):
    """One row per time, one column per series (UK time first, then Unix time)."""
    from datetime import datetime
    from zoneinfo import ZoneInfo
    cols, rows = [], {}
    for c in rec.get("charts", []):
        for s in c.get("series", []):
            col = f"{c['title']} - {s['name']} ({c['unit']})" if len(c["series"]) > 1 else f"{c['title']} ({c['unit']})"
            cols.append(col)
            for t, v in s.get("pts", []):
                rows.setdefault(t, {})[col] = v
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["time (UK)", "unix time"] + cols)
    uk = ZoneInfo("Europe/London")
    for t in sorted(rows):
        w.writerow([datetime.fromtimestamp(t, uk).strftime("%Y-%m-%d %H:%M:%S"), t] + [rows[t].get(c, "") for c in cols])
    procs = rec.get("procs") or {}
    for key, title, unit in (("cpu", "Busiest programs by CPU", "% of machine"), ("mem", "Biggest programs by memory", "GB"),
                             ("live", "Busiest programs (live)", "CPU % / GB")):
        if procs.get(key):
            w.writerow([])
            w.writerow([title, unit])
            for p in procs[key]:
                w.writerow([p.get("n"), p.get("v", p.get("cpu"))] + ([p.get("mem")] if key == "live" else []))
    return buf.getvalue()
