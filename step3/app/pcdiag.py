"""Smarter PC diagnosis (hub 2.23.0 / agent 1.4.0), shown on a machine's Health tab.

* Startup and logon: how long Windows took to start and what slowed it (Diagnostics-Performance log), and how long
  Group Policy took (agent Write-Events, every 15 minutes).
* Crashes: blue screens (bugcheck code -> what it usually means) and app crashes (app + faulting module -> likely
  cause), last 30 days.
* Hardware wear: SSD wear and its trend, laptop battery health, disk error counters that are growing.
* What changed: on demand over WinRM, everything that changed on the machine in the hours before a problem
  (updates, software, drivers, services, restarts, scheduled tasks, antivirus detections, account changes), plus
  what the hub itself did to it.
* Changes from normal (drift): the hub learns each machine's startup items and its usual memory/CPU use, and flags
  new startup items or a big jump (emailed once, listed here and on Customer > Security). Runs in watchers.

Nothing here changes a machine. No data from here goes to the AI.
"""
import json
import logging
import re
import time

import cloudwatch as CW
from common import esc, prom

# ------------------------------------------------------------------ crash knowledge
BUGCHECKS = {
    "0x0000000a": ("IRQL_NOT_LESS_OR_EQUAL", "a driver touched memory it shouldn't", "update or roll back recently changed drivers (network, graphics, storage)"),
    "0x0000001a": ("MEMORY_MANAGEMENT", "memory (RAM) corruption", "run Windows Memory Diagnostic (mdsched); reseat or replace the RAM"),
    "0x0000001e": ("KMODE_EXCEPTION_NOT_HANDLED", "a driver crashed", "update drivers, especially any changed just before the crashes"),
    "0x00000019": ("BAD_POOL_HEADER", "a driver corrupted memory", "update drivers; antivirus/VPN filter drivers are common culprits"),
    "0x0000003b": ("SYSTEM_SERVICE_EXCEPTION", "a driver or system service crashed", "update graphics and antivirus drivers; run Repair system files"),
    "0x0000004e": ("PFN_LIST_CORRUPT", "memory corruption", "test the RAM; update drivers"),
    "0x00000050": ("PAGE_FAULT_IN_NONPAGED_AREA", "bad RAM or a faulty driver", "test the RAM; check drivers updated recently"),
    "0x00000077": ("KERNEL_STACK_INPAGE_ERROR", "Windows couldn't read from the disk", "check disk health and the disk cable; back up now"),
    "0x0000007a": ("KERNEL_DATA_INPAGE_ERROR", "Windows couldn't read from the disk (or RAM)", "check disk health first, then RAM; back up now"),
    "0x0000007e": ("SYSTEM_THREAD_EXCEPTION_NOT_HANDLED", "a driver crashed", "update drivers (graphics first)"),
    "0x0000007f": ("UNEXPECTED_KERNEL_MODE_TRAP", "usually hardware: overheating, RAM or CPU", "check temperatures and fans; test RAM"),
    "0x0000009c": ("MACHINE_CHECK_EXCEPTION", "the CPU reported a hardware error", "check cooling and power; update BIOS"),
    "0x0000009f": ("DRIVER_POWER_STATE_FAILURE", "a driver failed during sleep/wake", "update chipset, network, USB and graphics drivers; update BIOS"),
    "0x000000c2": ("BAD_POOL_CALLER", "a driver misused memory", "update drivers; antivirus/VPN drivers are common culprits"),
    "0x000000c5": ("DRIVER_CORRUPTED_EXPOOL", "a driver corrupted memory", "update drivers"),
    "0x000000d1": ("DRIVER_IRQL_NOT_LESS_OR_EQUAL", "a driver (often network/Wi-Fi or storage) crashed", "update network and storage drivers"),
    "0x000000ea": ("THREAD_STUCK_IN_DEVICE_DRIVER", "the graphics driver hung", "update the graphics driver"),
    "0x000000ef": ("CRITICAL_PROCESS_DIED", "a core Windows process died (system files or disk)", "Repair system files; check disk health"),
    "0x000000f4": ("CRITICAL_OBJECT_TERMINATION", "a core process died, often a failing disk", "check disk health and cable; back up"),
    "0x00000101": ("CLOCK_WATCHDOG_TIMEOUT", "a CPU core stopped responding", "check cooling; update BIOS; undo any overclock"),
    "0x00000109": ("CRITICAL_STRUCTURE_CORRUPTION", "memory or a driver corrupted Windows", "test RAM; update drivers"),
    "0x00000116": ("VIDEO_TDR_FAILURE", "the graphics driver/card stopped responding", "update the graphics driver; check the GPU isn't overheating"),
    "0x00000117": ("VIDEO_TDR_TIMEOUT_DETECTED", "the graphics driver stopped responding", "update the graphics driver"),
    "0x00000124": ("WHEA_UNCORRECTABLE_ERROR", "a hardware error (CPU, RAM, overheating or power)", "check temperatures, fans and the PSU; update BIOS"),
    "0x00000133": ("DPC_WATCHDOG_VIOLATION", "usually SSD firmware or storage driver", "update SSD firmware and the storage (SATA/NVMe) driver"),
    "0x00000139": ("KERNEL_SECURITY_CHECK_FAILURE", "a driver or memory corruption", "update drivers; test RAM"),
    "0x00000144": ("BUGCODE_USB3_DRIVER", "a USB device or USB driver", "unplug USB devices/docks one at a time; update chipset/dock drivers"),
    "0x00000154": ("UNEXPECTED_STORE_EXCEPTION", "usually the disk", "check disk health; update SSD firmware"),
}
MODULES = [
    (r"(?i)^(nvwgf2um|nvd3dum|nvoglv|nvlddmkm|atiumd|atidxx|amdxx|igd10|igdumd|igc|ig\w+icd)", "the graphics driver: update it from the PC maker or Intel/NVIDIA/AMD"),
    (r"(?i)^(ucrtbase|msvcp\d+|vcruntime\d+|msvcr\d+)", "the Visual C++ runtime: repair/reinstall 'Microsoft Visual C++ Redistributable' (x86 and x64)"),
    (r"(?i)^(clr|coreclr|clrjit|mscorwks|KERNELBASE)\.dll$", "an error inside the app (often .NET): update or repair the app"),
    (r"(?i)^(mso|mso\d+win32client|outlook|olmapi32|mapi32|emsmdb32)", "Office: run Office repair (Settings > Apps > Microsoft 365 > Modify > Quick Repair), then disable add-ins"),
    (r"(?i)^ntdll\.dll$", "inside the app itself or a plug-in: update, repair or reinstall it"),
    (r"(?i)^(unknown|)$", "unknown: update or reinstall the app"),
]
CODES = {"c0000005": "memory access error", "c0000409": "app detected corrupted memory", "e0434352": ".NET exception",
         "c0000374": "heap corruption", "c00000fd": "stack overflow", "80000003": "breakpoint (app chose to crash)"}


def module_hint(module, app=""):
    for pat, hint in MODULES:
        if re.match(pat, module or ""):
            return hint
    if module and app and module.lower().split(".")[0] == app.lower().split(".")[0]:
        return "inside the app itself: update or reinstall it"
    return f"the add-on/component {module}: update or remove whatever installed it"


def _sel(cust, inst):
    return f'customer="{cust}",instance="{inst}"'


def _rows(q):
    try:
        return prom(q)
    except Exception:
        return []


def _ago(ts):
    s = max(0, time.time() - float(ts))
    return (f"{s / 60:.0f} min ago" if s < 3600 else f"{s / 3600:.0f} h ago" if s < 172800 else f"{s / 86400:.0f} days ago")


# ------------------------------------------------------------------ cards
def startup_card(cust, inst):
    s = _sel(cust, inst)
    boot = {l.get("phase"): v for l, v in _rows(f"last_over_time(monitoring_boot_seconds{{{s}}}[2d])")}
    if not boot:
        return ""
    avg = next((v for _, v in _rows(f"last_over_time(monitoring_boot_seconds_avg30d{{{s}}}[2d])")), None)
    last = next((v for _, v in _rows(f"last_over_time(monitoring_boot_last_timestamp_seconds{{{s}}}[2d])")), None)
    slow = sorted(_rows(f"last_over_time(monitoring_boot_slowed_by_seconds{{{s}}}[2d])"), key=lambda r: -r[1])
    gp = {l.get("scope"): v for l, v in _rows(f"last_over_time(monitoring_group_policy_seconds{{{s}}}[2d])")}
    tot = boot.get("total", 0)
    tone = "bad" if tot >= 240 else "warn" if tot >= 120 else "ok"
    parts = [f"<span class='badge {tone}'>{tot / 60:.1f} min</span> last start"
             + (f" ({_ago(last)})" if last else "")
             + (f": {boot['to_desktop']:.0f} s to the desktop, then {boot.get('after_desktop', 0):.0f} s until it settled"
                if boot.get("to_desktop") else "")
             + (f". 30-day average {avg / 60:.1f} min." if avg else ".")]
    if gp:
        bits = [f"{k} policy {v:.0f} s" for k, v in sorted(gp.items())]
        warn = any(v >= 30 for v in gp.values())
        parts.append(("<span class='badge warn'>slow</span> " if warn else "") + "Group Policy: " + ", ".join(bits)
                     + (". Over 30 s usually means a slow DC/network at logon, drive mappings to servers that don't exist, "
                        "or folder redirection/roaming profiles." if warn else "."))
    rows = "".join(f"<tr><td>{esc(l.get('kind'))}</td><td>{esc(l.get('name'))}</td><td>{v:.1f} s</td></tr>" for l, v in slow)
    tip = ("<p class=muted>Windows' own boot log names these as slowing startup (worst time in the last 30 days). Apps: "
           "remove them from startup (Task Manager > Startup) or uninstall; drivers/devices: update them; services: set to "
           "Automatic (delayed start) if they aren't needed straight away.</p>")
    return ("<div class=card><h2>Startup and logon</h2>" + "".join(f"<p>{p}</p>" for p in parts)
            + (f"<table><tr><th>kind</th><th>slowed by</th><th>delay</th></tr>{rows}</table>{tip}" if rows else
               "<p class=muted>Windows didn't name anything as slowing startup.</p>") + "</div>")


def crash_card(cust, inst):
    s = _sel(cust, inst)
    bs = _rows(f"last_over_time(monitoring_bugcheck_30d{{{s}}}[2d])")
    bl = {l.get("code"): v for l, v in _rows(f"last_over_time(monitoring_bugcheck_last_timestamp_seconds{{{s}}}[2d])")}
    dumps = next((v for _, v in _rows(f"last_over_time(monitoring_minidumps_30d{{{s}}}[2d])")), None)
    ac = sorted(_rows(f"last_over_time(monitoring_app_crash_30d{{{s}}}[2d])"), key=lambda r: -r[1])
    al = {(l.get("kind"), l.get("app"), l.get("module")): v for l, v in
          _rows(f"last_over_time(monitoring_app_crash_last_timestamp_seconds{{{s}}}[2d])")}
    try:
        import bsod
        cs = bsod.crashes(cust, inst)
    except Exception:
        cs = []
    if not bs and not ac and dumps is None and not cs:
        return ""
    try:
        import fixes
        fs = fixes.fresh_since(cust, inst)
    except Exception:
        fs = None
    fs = fs if fs and fs > time.time() - 30 * 86400 else None

    def tag(last):
        """After a fresh start: is this new since then, or only from before? Both stay listed."""
        if not fs or last is None:
            return ""
        return " <span class='badge warn'>again since the fresh start</span>" if last >= fs else " <span class=muted>(before the fresh start)</span>"
    h = ["<div class=card><h2>Crashes (last 30 days)</h2>"]
    if fs:
        h.append(f"<p class=muted>Fresh start {time.strftime('%d %b %H:%M', time.localtime(fs))}: anything that has happened since is marked.</p>")
    if bs or cs:
        rows = []
        for l, v in sorted(bs, key=lambda r: -r[1]):
            code = l.get("code", "")
            name, means, fix = BUGCHECKS.get(code, (code, "not in the hub's list", "search the code on Microsoft's bug check reference"))
            rows.append(f"<tr><td><b>{int(v)}</b>&times;</td><td>{esc(name)}<div class=muted>{esc(code)}"
                        f"{(', last ' + _ago(bl[code])) if code in bl else ''}{tag(bl.get(code))}</div></td><td>{esc(means)}</td><td>{esc(fix)}</td></tr>")
        h.append("<h3>Blue screens</h3>" + ("<table><tr><th></th><th>error</th><th>usually means</th><th>what to do</th></tr>"
                 + "".join(rows) + "</table>" if rows else ""))
        try:
            import bsod
            import fixes
            if cs:
                h.append(bsod.render(cust, inst, cs, lambda f, p: fixes.sign({'c': cust, 'm': inst, 'f': f, 'p': p}, days=1)))
            elif dumps:
                h.append(f"<p class=muted>{int(dumps)} crash dump file(s) in C:\\Windows\\Minidump. Agent 1.6.0 or later reads "
                         "them and names the driver behind each blue screen: update the agent on this PC.</p>")
        except Exception:
            import logging
            logging.exception("bsod insight failed")
    elif dumps is not None:
        h.append("<p><span class='badge ok'>no blue screens</span></p>")
    if ac:
        rows = []
        for l, v in ac[:10]:
            k = (l.get("kind"), l.get("app"), l.get("module"))
            if l.get("kind") == "hang":
                why = "stopped responding (hung): often waiting on the network/a server, or a slow disk"
            else:
                why = module_hint(l.get("module"), l.get("app"))
                c = (l.get("code") or "").lower().replace("0x", "")
                if CODES.get(c):
                    why += f" ({CODES[c]})"
            acts = ""
            if v >= 5 and l.get("app"):
                try:
                    import fixes
                    acts = " ".join(f"<a class='btn sec' style='min-height:30px;padding:4px 10px;font-size:13px;margin:2px 4px 2px 0' "
                                    f"href='/fix?t={fixes.sign({'c': cust, 'm': inst, 'f': f, 'p': p}, days=1)}'>{esc(fixes.title(f, p))}</a>"
                                    for f, p in fixes.crash_actions(cust, inst, l["app"]))
                except Exception:
                    acts = ""
            rows.append(f"<tr><td><b>{int(v)}</b>&times;</td><td>{esc(l.get('app'))}<div class=muted>{esc(l.get('kind'))}"
                        f"{(' in ' + esc(l.get('module'))) if l.get('module') else ''}{(', last ' + _ago(al[k])) if k in al else ''}{tag(al.get(k))}</div></td>"
                        f"<td>{esc(why)}{('<div style=margin-top:6px>' + acts + '</div>') if acts else ''}</td></tr>")
        h.append("<h3>App crashes and hangs</h3><table><tr><th></th><th>app</th><th>likely cause / fix</th></tr>" + "".join(rows) + "</table>"
                 "<p class=muted>Each button opens a confirm page first.</p>")
    elif bs or dumps is not None:
        h.append("<p class=muted>No app crashes.</p>")
    return "".join(h) + "</div>"


RAID_RE = re.compile(r"(?i)PERC|RAID|MegaRAID|Smart Array|LOGICAL VOLUME|Virtual Disk")


def wear_card(cust, inst):
    s = _sel(cust, inst)
    wear = _rows(f"last_over_time(monitoring_physical_disk_wear_percent{{{s}}}[2d])")
    trend = {l.get("disk"): v for l, v in _rows(
        f"predict_linear(monitoring_physical_disk_wear_percent{{{s}}}[30d], 365 * 86400) - monitoring_physical_disk_wear_percent{{{s}}}")}
    errs = _rows(f"last_over_time(monitoring_physical_disk_errors{{{s}}}[2d]) > 0")
    grow = {(l.get("disk"), l.get("type")): v for l, v in _rows(f"delta(monitoring_physical_disk_errors{{{s}}}[7d]) > 0")}
    hours = {l.get("disk"): v for l, v in _rows(f"last_over_time(monitoring_physical_disk_power_on_hours{{{s}}}[2d])")}
    bat = _rows(f"last_over_time(monitoring_battery_health_percent{{{s}}}[2d])")
    cyc = {l.get("battery"): v for l, v in _rows(f"last_over_time(monitoring_battery_cycles{{{s}}}[2d])")}
    if not (wear or errs or bat or hours):
        return ""
    items = []
    raid = [l.get("disk", "") for l, v in wear if v == 0 and RAID_RE.search(l.get("disk", ""))]
    if raid:      # hub 2.64.1: a RAID controller's virtual disk reports 0% "wear", which says nothing about its drives
        items.append(f"<li><span class='badge mute'>not visible</span> {esc(', '.join(raid))}: RAID virtual disk"
                     f"{'s' if len(raid) != 1 else ''}, so Windows can't see the drives' wear. Check them in the server's "
                     "iDRAC/iLO or the RAID tool.</li>")
    for l, v in wear:
        d = l.get("disk", "")
        if d in raid:
            continue
        per_year = trend.get(d)
        tone = "bad" if v >= 90 else "warn" if v >= 75 else "ok"   # disk_health.WEAR_REPLACE / WEAR_WATCH
        extra = ""
        if per_year and per_year > 0.5:
            left = (100 - v) / per_year
            extra = f", wearing about {per_year:.0f}% a year: roughly {left:.0f} year(s) left" if left < 20 else ", wearing slowly"
        items.append(f"<li><span class='badge {tone}'>{v:.0f}% worn</span> {esc(d)}{extra}"
                     + (f" ({hours[d] / 8760:.1f} years switched on)" if hours.get(d) else "") + "</li>")
    for d, hrs in hours.items():
        if not any(l.get("disk") == d for l, _ in wear):
            items.append(f"<li>{esc(d)}: {hrs / 8760:.1f} years switched on</li>")
    for l, v in errs:
        k = (l.get("disk"), l.get("type"))
        g = grow.get(k)
        unc = "Uncorrected" in (l.get("type") or "")
        tone = "bad" if g and unc else "warn" if g else ""
        label = re.sub("([a-z])([A-Z])", r"\1 \2", l.get("type", "")).lower()
        items.append(f"<li><span class='badge {tone}'>{int(v)} {esc(label)}</span> "
                     f"{esc(l.get('disk'))}" + (f": <b>up {int(g)} this week</b>; back up and plan to replace this disk" if g else
                                               " (not growing)") + "</li>")
    for l, v in bat:
        tone = "bad" if v < 50 else "warn" if v < 70 else "ok"
        c = cyc.get(l.get("battery"))
        items.append(f"<li><span class='badge {tone}'>battery {v:.0f}%</span> of its original capacity"
                     + (f", {int(c)} charge cycles" if c else "")
                     + (". Under 50% means it barely lasts away from the charger: replace it." if v < 50 else ".") + "</li>")
    return "<div class=card><h2>Hardware wear</h2><ul>" + "".join(items) + "</ul></div>"


# ------------------------------------------------------------------ what changed
CHANGES_SCRIPT = r"""
$ErrorActionPreference = 'SilentlyContinue'
$end = if ($Until) { [datetime]::ParseExact($Until, 'yyyy-MM-ddTHH:mm', $null) } else { Get-Date }
$start = $end.AddHours(-$Hours)
$out = New-Object System.Collections.Generic.List[object]
function Add($t, $kind, $what, $detail) { $out.Add([pscustomobject]@{ time = $t.ToString('yyyy-MM-dd HH:mm'); kind = $kind; what = "$what"; detail = "$detail".Substring(0, [math]::Min(300, "$detail".Length)) }) }
function Ev($log, $ids, $prov) {
  $f = @{ LogName = $log; Id = $ids; StartTime = $start; EndTime = $end }
  if ($prov) { $f.ProviderName = $prov }
  Get-WinEvent -FilterHashtable $f -MaxEvents 300
}
try {
  $s = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
  $n = $s.GetTotalHistoryCount()
  if ($n -gt 0) { $s.QueryHistory(0, [math]::Min($n, 300)) | ForEach-Object {
    $d = $_.Date.ToLocalTime()
    if ($d -ge $start -and $d -le $end) { Add $d 'update' $_.Title $(switch ($_.ResultCode) { 2 { 'installed' } 3 { 'installed with errors' } 4 { 'FAILED' } 5 { 'cancelled' } default { "result $($_.ResultCode)" } }) } } }
} catch { }
Ev 'Application' 11707, 11724, 1033, 1034 'MsiInstaller' | ForEach-Object {
  $m = ($_.Message -split "`n")[0].Trim()
  Add $_.TimeCreated $(if ($_.Id -in 11724, 1034) { 'removed' } else { 'installed' }) $m '' }
Ev 'System' 20001, 20003 'Microsoft-Windows-UserPnp' | ForEach-Object { Add $_.TimeCreated 'driver' (($_.Message -split "`n")[0].Trim()) '' }
Ev 'System' 7045 | ForEach-Object { $x = [xml]$_.ToXml(); $d = @{}; foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
  Add $_.TimeCreated 'new service' $d['ServiceName'] $d['ImagePath'] }
Ev 'System' 7040 | ForEach-Object { Add $_.TimeCreated 'service setting' (($_.Message -split "`n")[0].Trim()) '' }
Ev 'System' 1074, 6008, 41 | ForEach-Object {
  Add $_.TimeCreated 'restart' $(switch ($_.Id) { 1074 { 'restart/shutdown requested' } 6008 { 'UNEXPECTED shutdown' } 41 { 'UNEXPECTED (power loss or crash)' } }) (($_.Message -split "`n")[0].Trim()) }
Ev 'System' 1001 'Microsoft-Windows-WER-SystemErrorReporting' | ForEach-Object { Add $_.TimeCreated 'blue screen' (($_.Message -split "`n")[0].Trim()) '' }
Ev 'Microsoft-Windows-TaskScheduler/Operational' 106, 141 | ForEach-Object { Add $_.TimeCreated $(if ($_.Id -eq 106) { 'task added' } else { 'task removed' }) (($_.Message -split "`n")[0].Trim()) '' }
Ev 'Microsoft-Windows-Windows Defender/Operational' 1116, 1117, 5001, 5007 | ForEach-Object {
  Add $_.TimeCreated $(if ($_.Id -in 1116, 1117) { 'threat' } else { 'antivirus setting' }) (($_.Message -split "`n")[0].Trim()) (($_.Message -split "`n" | Select-Object -Skip 1 -First 3) -join ' ') }
Ev 'Security' 4720, 4722, 4725, 4726, 4728, 4732, 4756, 4738 | ForEach-Object { Add $_.TimeCreated 'account' (($_.Message -split "`n")[0].Trim()) '' }
Get-ChildItem 'C:\Windows\Prefetch\*.pf' | Where-Object { $_.CreationTime -ge $start -and $_.CreationTime -le $end } | Select-Object -First 40 | ForEach-Object {
  Add $_.CreationTime 'first run' ($_.BaseName -replace '-[0-9A-F]{8}$', '') 'a program that had never run before on this PC' }
@($out | Sort-Object time) | ConvertTo-Json -Depth 3 -Compress
"""


def changes_src(customer, machine, hours=48, until="", from_pc=False):
    """(rows, "logs" or "pc"). Hub 2.62.0: from the stored logs when the machine's agent sends them (at once, and also
    when the PC is off); from the PC itself otherwise, or when asked (from_pc)."""
    hours = max(1, min(int(hours or 48), 24 * 14))
    if until and not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d", until):
        until = ""
    if not from_pc:
        try:
            import log_insight
            rows = log_insight.changes(customer, machine, hours, until)
            if rows is not None:
                return sorted(rows + _hub_rows(customer, machine, hours, until), key=lambda r: r.get("time", "")), "logs"
        except Exception:
            logging.getLogger("pcdiag").exception("what changed from the logs failed; asking the PC")
    return changes(customer, machine, hours, until), "pc"


def changes(customer, machine, hours=48, until=""):
    import actions as A
    hours = max(1, min(int(hours or 48), 24 * 14))
    if until and not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d", until):
        until = ""
    out = A._ps(customer, machine, f"$Hours = {hours}\n$Until = '{until}'\n" + CHANGES_SCRIPT)
    i = out.find("[")
    j = out.find("{")
    start = min(x for x in (i, j) if x >= 0) if max(i, j) >= 0 else -1
    data = json.loads(out[start:]) if start >= 0 else []
    data = data if isinstance(data, list) else [data]
    return sorted(data + _hub_rows(customer, machine, hours, until), key=lambda r: r.get("time", ""))


def _hub_rows(customer, machine, hours, until):
    """What the hub itself did to this machine in that window."""
    import actions as A
    data = []
    from datetime import datetime, timedelta
    end = datetime.strptime(until, "%Y-%m-%dT%H:%M") if until else datetime.now()
    begin = end - timedelta(hours=hours)
    for e in A.audit_tail(5000):
        if e.get("machine") != machine or e.get("customer") not in (customer, None):
            continue
        try:
            t = datetime.fromisoformat(e["time"])
        except (KeyError, ValueError):
            continue
        if begin <= t <= end and e.get("stage") in ("done", "failed", "started", "requested"):
            what = e.get("fix") or e.get("action") or ""
            data.append({"time": t.strftime("%Y-%m-%d %H:%M"), "kind": "hub", "what": f"{what} ({e.get('stage')})",
                         "detail": f"by {e.get('user', '?')}: {str(e.get('result') or '')[:200]}"})
    return data


KIND_TONE = {"task": "", "other": "", "FAILED": "bad", "blue screen": "bad", "threat": "bad", "restart": "warn", "driver": "warn", "new service": "warn",
             "account": "warn", "antivirus setting": "warn", "update": "", "installed": "", "removed": "", "hub": "ok"}


def render_changes(rows, hours, until="", source="pc", again=""):
    src = ""
    if source == "logs":
        src = ("<p class=muted>From the logs the hub keeps (no need to reach the PC). "
               + (f"<a href='{esc(again)}'>Ask the PC instead</a> (also lists programs run for the first time)." if again else "")
               + "</p>")
    if not rows:
        return f"<div class=card><p>Nothing changed in the {hours} hours before {esc(until.replace('T', ' ') or 'now')}.</p>{src}</div>"
    body = "".join(
        f"<tr><td style='white-space:nowrap'>{esc(r.get('time'))}</td>"
        f"<td><span class='badge {KIND_TONE.get('FAILED' if r.get('detail') == 'FAILED' else r.get('kind'), '')}'>{esc(r.get('kind'))}</span></td>"
        f"<td>{esc(r.get('what'))}<div class=muted>{esc(r.get('detail'))}</div></td></tr>" for r in rows[-300:])
    return (f"<div class=card><h3 style='margin-top:0'>{len(rows)} change(s) in the {hours} hours before "
            f"{esc(until.replace('T', ' ') or 'now')}</h3><p class=muted>Newest at the bottom. Look at what happened just "
            "before the problem started: a driver, update or new program is the usual suspect.</p>" + src
            + f"<table><tr><th>when</th><th>what</th><th></th></tr>{body}</table></div>")


# ------------------------------------------------------------------ drift (changes from normal)
STATE = "drift.json"
SEEN = "drift-seen.json"
MEM = ('100 - 100 * windows_memory_available_bytes / on (customer, instance) windows_memory_physical_total_bytes')


def _item_key(l):
    return f"{l.get('name', '')}|{l.get('location', '')}"


def check(cust, notify=True):
    """Learn/compare startup items and usual memory/CPU per machine. Returns findings."""
    allst = CW.load(STATE)
    st = allst.setdefault(cust, {})
    now = time.time()
    items = {}
    for l, _ in _rows(f'last_over_time(monitoring_startup_item_info{{customer="{cust}"}}[2d])'):
        items.setdefault(l.get("instance", ""), {})[_item_key(l)] = l.get("command", "")
    for inst, its in items.items():
        m = st.setdefault(inst, {"startup": {}, "learned": 0, "new": {}})
        if not m.get("learned"):
            m["startup"] = {k: now for k in its}
            m["learned"] = now
            continue
        for k, cmd in its.items():
            if k not in m["startup"] and k not in m["new"]:
                m["new"][k] = {"first": now, "command": cmd}
        for k in list(m["new"]):
            if k not in its:            # removed again: forget it
                del m["new"][k]
    # memory / CPU well above this machine's usual level (last 3 days vs the 4 weeks before)
    memq = MEM.replace("windows_memory_available_bytes", 'windows_memory_available_bytes{customer="%s"}' % cust)
    mem_now = {l.get("instance"): v for l, v in _rows(f"avg_over_time(({memq})[3d:30m])")}
    mem_base = {l.get("instance"): v for l, v in _rows(f"avg_over_time(({memq})[28d:2h] offset 3d)")}
    cpu_q = (f'100 - avg by (customer, instance) (rate(windows_cpu_time_total{{customer="{cust}",mode="idle"}}[30m]) '
             f'or rate(windows_cpu_time_seconds_total{{customer="{cust}",mode="idle"}}[30m])) * 100')
    cpu_now = {l.get("instance"): v for l, v in _rows(f"avg_over_time(({cpu_q})[3d:30m])")}
    cpu_base = {l.get("instance"): v for l, v in _rows(f"avg_over_time(({cpu_q})[28d:2h] offset 3d)")}
    for inst in set(mem_now) | set(cpu_now):
        m = st.setdefault(inst, {"startup": {}, "learned": 0, "new": {}})
        jumps = {}
        if inst in mem_now and inst in mem_base and mem_now[inst] - mem_base[inst] >= 20 and mem_now[inst] >= 75:
            jumps["memory"] = (round(mem_base[inst]), round(mem_now[inst]))
        if inst in cpu_now and inst in cpu_base and cpu_now[inst] - cpu_base[inst] >= 25 and cpu_now[inst] >= 40:
            jumps["cpu"] = (round(cpu_base[inst]), round(cpu_now[inst]))
        for k in list(jumps):
            if m.get("ack", {}).get(k, 0) > now - 14 * 86400:
                del jumps[k]
        m["jumps"] = jumps
    CW.save(STATE, allst)
    f = findings(cust)
    if notify:
        CW.notify_new("Changes from normal", cust, f, SEEN)
    return f


def findings(cust, inst=None):
    st = CW.load(STATE).get(cust, {})
    out = []
    for m_inst, m in st.items():
        if inst and m_inst != inst:
            continue
        name = m_inst.split(":")[0]
        for k, d in m.get("new", {}).items():
            nm, loc = (k.split("|", 1) + [""])[:2]
            out.append({"key": f"drift:{m_inst}:startup:{k}", "severity": "warning", "machine": m_inst, "kind": "startup", "item": k,
                        "title": f"{name}: new program starting with Windows: {nm}",
                        "detail": f"Added to {loc or 'startup'} ({d.get('command', '')[:100]}), first seen "
                                  f"{time.strftime('%d %b %H:%M', time.localtime(d['first']))}. If nobody installed it on purpose, "
                                  "check it isn't adware or malware; if it's fine, mark it as normal."})
        for k, (was, now) in (m.get("jumps") or {}).items():
            what = "Memory use" if k == "memory" else "CPU use"
            out.append({"key": f"drift:{m_inst}:{k}", "severity": "warning", "machine": m_inst, "kind": k, "item": k,
                        "title": f"{name}: {what.lower()} well above normal ({was}% usual, {now}% over the last 3 days)",
                        "detail": f"{what} has jumped compared with the 4 weeks before. Something new is running (see Live check "
                                  "and What changed?), or it's simply busier now; if that's expected, mark it as normal."})
    return out


def mark_normal(cust, inst, kind, item, user):
    allst = CW.load(STATE)
    m = allst.get(cust, {}).get(inst)
    if not m:
        raise ValueError("Unknown machine.")
    if kind == "startup":
        if item not in m.get("new", {}):
            raise ValueError("That item isn't flagged any more.")
        m["startup"][item] = time.time()
        del m["new"][item]
        msg = f"{item.split('|')[0]} is now normal for {inst.split(':')[0]}."
    elif kind in ("memory", "cpu"):
        m.setdefault("ack", {})[kind] = time.time()
        (m.get("jumps") or {}).pop(kind, None)
        msg = f"{'Memory' if kind == 'memory' else 'CPU'} level accepted for {inst.split(':')[0]} (not flagged again for 14 days)."
    else:
        raise ValueError("Unknown change.")
    CW.save(STATE, allst)
    import actions as A
    A.audit({"customer": cust, "machine": inst, "action": "drift-normal", "kind": kind, "item": item[:120], "user": user, "stage": "done"})
    return msg


def drift_list(cust, csrf, inst=None, back=""):
    f = findings(cust, inst)
    if not f:
        return ("<p class=muted>Nothing unusual. The hub learns each PC's startup programs and usual memory/CPU use, and "
                "flags anything new here.</p>")
    rows = []
    for x in f:
        rows.append(f"<li><b>{esc(x['title'])}</b><div class=muted>{esc(x['detail'])}</div>"
                    f"<form method=post action=/actions/drift-normal style='display:inline'>"
                    f"<input type=hidden name=csrf value='{csrf}'><input type=hidden name=c value='{esc(cust)}'>"
                    f"<input type=hidden name=machine value='{esc(x['machine'])}'><input type=hidden name=kind value='{esc(x['kind'])}'>"
                    f"<input type=hidden name=item value='{esc(x['item'])}'><input type=hidden name=back value='{esc(back)}'>"
                    f"<button class=sec style='min-height:30px;padding:4px 10px;font-size:13px'>Mark as normal</button></form></li>")
    return "<ul>" + "".join(rows) + "</ul>"
