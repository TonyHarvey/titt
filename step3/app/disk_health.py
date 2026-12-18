"""Disk health: one verdict, used by the Disk health check, the Health tab and the alert rules (hub 2.64.0).

Before 2.64.0 the check script decided its own verdict with its own thresholds: 20 "I/O retried" events (153) in 30
days said REPLACE THE DISK while the disk's own health, SMART and the hub's alerts all said healthy. Now:
* verdict(facts) below is the only place the rules live. The check script only collects facts (FACTS: {json}), and
  the Health tab builds the same facts from the agent's metrics (from_metrics).
* The alert rules in customer_rules.yml (group disk_verdict) use the same numbers; tests/test_disk_verdict.py checks
  that they agree, so a machine's badge, its alerts and the check can't say different things.
* Event 153 means Windows retried a read or write and it then worked: nothing was lost. Retries in the last 7 days
  are "keep an eye on it"; older ones are only a note. They never mean "replace" on their own.
"""
import json
import re
import time
from datetime import datetime

import actions as A

VOLUME_RE = re.compile(r"^[A-Z]:$")

# The rules. customer_rules.yml (group disk_verdict) must use the same numbers: test_disk_verdict.py checks it.
WEAR_REPLACE = 90         # % of rated life used
WEAR_WATCH = 75
HOT_C = 70                # NVMe/SATA SSDs throttle at 70-80C; 60C under load is normal
IO_ERRORS_REPLACE = 20    # disk events 11 (controller error) + 51 (paging error) in 30 days
RECENT_DAYS = 7           # retries/errors this recent are "keep an eye on it"; older ones are a note only

EVENT_NAME = {"7": "bad-block errors (disk event 7)", "11": "controller errors (disk event 11)",
              "51": "paging errors (disk event 51)", "153": "I/O retries (disk event 153)"}

LEVELS = ("healthy", "watch", "repair", "replace")
HEADLINE = {"replace": "REPLACE THE DISK", "repair": "REPAIR THE FILE SYSTEM", "watch": "KEEP AN EYE ON IT",
            "healthy": "HEALTHY"}
TONE = {"replace": "bad", "repair": "warn", "watch": "warn", "healthy": "ok"}
TODO = {
    "replace": "1. Check the last backup of this machine worked, or copy important data off now.\n"
               "2. Replace the disk (or the machine) soon; don't run a deep chkdsk /r on it, that stresses a failing disk.\n"
               "3. File-system repair is blocked on this machine until the disk is replaced.",
    "repair": "1. Press 'Repair disk errors' for the affected drive: it runs chkdsk /f at the next restart (03:00 tonight).\n"
              "2. Run this check again tomorrow. If errors come back, treat it as a failing disk.",
    "watch": "1. Make sure this machine is backed up.\n"
             "2. Update the storage driver (Intel RST/VMD on RAID-mode PCs) and the disk's firmware; on desktops reseat or "
             "replace the disk's data cable.\n"
             "3. Run this check again in a week; if the numbers grow, or bad blocks or SMART warnings appear, replace the disk.",
    "healthy": "Nothing to do now. If disk retries or errors come back, this machine gets a 'keep an eye on it' alert.",
}


def _day(t):
    return datetime.fromtimestamp(t).strftime("%d %b %H:%M") if t else ""


def verdict(f, now=None):
    """facts -> {"level": healthy|watch|repair|replace, "reasons": [..], "notes": [..]}.

    facts: {"disks": [{"name", "health" (None if unknown), "wear", "temp", "unc"}], "smart_fail": bool,
            "events": {"7"|"11"|"51"|"153": {"n30", "n7", "last"}} or None when the agent doesn't send them,
            "fs7": NTFS error events in 7 days, "volumes": [{"drive", "healthy", "scan"}] (the check only)}"""
    now = now or time.time()
    why = {k: [] for k in LEVELS}
    notes = []
    for d in f.get("disks") or []:
        n = d.get("name") or "the disk"
        if d.get("health") not in (None, "", "Healthy"):
            why["replace"].append(f"Windows reports {n} as {d['health']}")
        if (d.get("unc") or 0) > 0:
            why["replace"].append(f"{n} has {int(d['unc'])} read/write errors it couldn't correct")
        w = d.get("wear")
        if w is not None and w >= WEAR_REPLACE:
            why["replace"].append(f"{n} is {w:.0f}% worn out")
        elif w is not None and w >= WEAR_WATCH:
            why["watch"].append(f"{n} is {w:.0f}% worn")
        t = d.get("temp")
        if t is not None and t >= HOT_C:
            why["watch"].append(f"{n} runs hot ({t:.0f}C)")
    if f.get("smart_fail"):
        why["replace"].append("the disk's own SMART self-test predicts it will fail")
    ev = f.get("events")
    if ev is not None:
        g = lambda i, k: (ev.get(i) or {}).get(k) or 0
        if g("7", "n30"):
            why["replace"].append(f"{g('7', 'n30')} {EVENT_NAME['7']} in 30 days, last {_day(g('7', 'last'))}")
        io30 = g("11", "n30") + g("51", "n30")
        if io30 >= IO_ERRORS_REPLACE:
            why["replace"].append(f"{io30} disk controller/paging errors (events 11/51) in 30 days")
        for i in ("11", "51", "153"):
            n30, n7, last = g(i, "n30"), g(i, "n7"), g(i, "last")
            if not n30:
                continue
            what = f"{n30} {EVENT_NAME[i]} in 30 days, last {_day(last)}"
            if i == "153":
                what += " (Windows retried and the read/write then worked, so nothing was lost)"
            if n7:
                why["watch"].append(what + f", {n7} in the last {RECENT_DAYS} days")
            elif not (i != "153" and io30 >= IO_ERRORS_REPLACE):
                notes.append(what + f", none in the last {RECENT_DAYS} days")
    if f.get("fs7"):
        why["repair"].append(f"{f['fs7']} NTFS file-system errors in the last {RECENT_DAYS} days")
    for v in f.get("volumes") or []:
        if "NoErrorsFound" not in str(v.get("scan")) or not v.get("healthy", True):
            why["repair"].append(f"drive {v.get('drive')}: scan result '{v.get('scan')}'")
    level = next((k for k in ("replace", "repair", "watch") if why[k]), "healthy")
    reasons = why[level] + [r for k in ("repair", "watch") if k != level and LEVELS.index(k) < LEVELS.index(level) for r in why[k]]
    advice, actions = driver_advice(f)
    if ev is None:
        notes.append("This machine's agent doesn't send disk event counts yet (agent 1.8.1 does), so only the disk's own "
                     "health, SMART and wear are counted.")
    return {"level": level, "reasons": reasons, "notes": notes, "advice": advice, "actions": actions}


MS_DRIVERS = {"stornvme.sys", "storahci.sys", "storport.sys", "msahci.sys", "pciide.sys", "storvsc.sys", "vmstorfl.sys"}


def driver_advice(f):
    """When the disk logged retries/errors (events 11/51/153) in 30 days: which storage driver to update, and the
    'Update driver' fix for it. Retries like these usually come from the storage driver (Intel RST/VMD on RAID-mode
    PCs) or the disk's firmware, not from a failing disk."""
    ev = f.get("events") or {}
    if not any((ev.get(i) or {}).get("n30") for i in ("11", "51", "153")):
        return [], []
    advice, actions = [], []
    ctrl = [c for c in f.get("controllers") or [] if c.get("driver")]
    for c in ctrl:
        drv = c["driver"]
        ver = " ".join(x for x in (c.get("provider"), c.get("version")) if x)
        when = f", dated {datetime.fromtimestamp(c['date']).strftime('%d %b %Y')}" if c.get("date") else ""
        if drv.lower() in MS_DRIVERS or (c.get("provider") or "").lower().startswith("microsoft"):
            advice.append(f"The storage driver is Windows' own ({drv}{', ' + ver if ver else ''}{when}): Windows Update keeps it "
                          "current. Update the disk's firmware instead, with the PC maker's tool (Dell Command Update, "
                          "Lenovo Vantage, HP Support Assistant).")
        else:
            advice.append(f"Update the storage driver: {c.get('name') or 'the disk controller'} uses {drv}"
                          f"{' (' + ver + ')' if ver else ''}{when}. Use 'Update driver {drv}', then update the disk's "
                          "firmware with the PC maker's tool.")
            if ("update-driver", {"driver": drv}) not in actions:
                actions.append(("update-driver", {"driver": drv}))
    if not ctrl:
        advice.append("Update the storage driver (Intel RST/VMD on RAID-mode PCs) and the disk's firmware with the PC maker's "
                      "tool (Dell Command Update, Lenovo Vantage, HP Support Assistant). Run the Disk health check to see "
                      "which driver this machine uses.")
    return advice, actions


def text(v):
    """The verdict as the first lines of the check's output."""
    head = f"VERDICT: {HEADLINE[v['level']]}."
    if v["reasons"]:
        head += " " + "; ".join(v["reasons"]) + "."
    elif v["level"] == "healthy":
        head += " No signs of disk or file-system problems now."
    out = [head]
    if v["notes"]:
        out += ["", "WORTH KNOWING"] + [f"- {n}" for n in v["notes"]]
    if v.get("advice"):
        out += ["", "WORTH DOING"] + [f"- {a}" for a in v["advice"]]
        if v.get("actions"):
            out.append("- The 'Update driver' button is on this machine's Health tab, Disk health card.")
    return "\n".join(out + ["", "WHAT TO DO", TODO[v["level"]]])


def summarize(out):
    """Check script output -> verdict + what to do + the details it printed."""
    m = re.search(r"^FACTS: (\{.*\})\s*$", out, re.M)
    if not m:
        return out
    try:
        facts = json.loads(m.group(1))
    except ValueError:
        return out
    details = (out[:m.start()] + out[m.end():]).strip()
    return text(verdict(facts)) + "\n\n" + details


def from_metrics(prom, cust, inst):
    """The same facts from the agent's metrics (Write-Backup hourly, Write-Events every 15 minutes)."""
    s = f'customer="{cust}",instance="{inst}"'

    def rows(q):
        try:
            return prom(q)
        except Exception:
            return []
    disks = {}
    for l, v in rows(f"last_over_time(monitoring_physical_disk_healthy{{{s}}}[2d])"):
        disks.setdefault(l.get("disk"), {"name": l.get("disk")})["health"] = (
            "Healthy" if v == 1 else (l.get("status") or "not healthy").split(" / ")[0])
    for metric, key in (("monitoring_physical_disk_wear_percent", "wear"),
                        ("monitoring_physical_disk_temperature_celsius", "temp")):
        for l, v in rows(f"last_over_time({metric}{{{s}}}[2d])"):
            disks.setdefault(l.get("disk"), {"name": l.get("disk")})[key] = v
    for l, v in rows(f'last_over_time(monitoring_physical_disk_errors{{{s},type=~".*Uncorrected"}}[2d])'):
        d = disks.setdefault(l.get("disk"), {"name": l.get("disk")})
        d["unc"] = (d.get("unc") or 0) + v
    smart = any(v == 1 for _, v in rows(f"last_over_time(monitoring_disk_smart_predict_failure{{{s}}}[2d])"))
    ev = None
    n30 = rows(f"last_over_time(monitoring_disk_events_30d{{{s}}}[1h])")
    if n30:
        ev = {}
        for l, v in n30:
            ev.setdefault(l.get("event_id"), {})["n30"] = int(v)
        for metric, key in (("monitoring_disk_events_7d", "n7"), ("monitoring_disk_event_last_timestamp_seconds", "last")):
            for l, v in rows(f"last_over_time({metric}{{{s}}}[1h])"):
                ev.setdefault(l.get("event_id"), {})[key] = int(v)
    fs7 = sum(v for _, v in rows(f"last_over_time(monitoring_filesystem_events_7d{{{s}}}[1h])"))
    ctrl = [{"name": l.get("name"), "driver": l.get("driver"), "provider": l.get("provider"), "version": l.get("version"),
             "date": v} for l, v in rows(f"last_over_time(monitoring_storage_driver_date_timestamp_seconds{{{s}}}[1d])")]
    if not disks and ev is None:
        return None
    return {"disks": list(disks.values()), "smart_fail": smart, "events": ev, "fs7": int(fs7), "controllers": ctrl}


def card(prom, cust, inst, esc, sign=None):
    """Health tab: the disk verdict, worded exactly like the check. Hidden when healthy with nothing to note."""
    f = from_metrics(prom, cust, inst)
    if not f:
        return ""
    v = verdict(f)
    if v["level"] == "healthy" and not [n for n in v["notes"] if "agent" not in n]:
        return ""
    lis = "".join(f"<li>{esc(r)}</li>" for r in v["reasons"]) + "".join(f"<li class=muted>{esc(n)}</li>" for n in v["notes"])
    lis += "".join(f"<li>{esc(a)}</li>" for a in v["advice"])
    btns = ""
    if sign and v["actions"]:
        import fixes
        btns = "<p>" + "".join(f"<a class='btn sec' href='/fix?t={sign(fx, p)}'>{esc(fixes.title(fx, p))}</a> "
                               for fx, p in v["actions"]) + "<span class=muted>Opens a confirm page first.</span></p>"
    todo = "".join(f"<li>{esc(t[3:])}</li>" for t in TODO[v["level"]].split("\n")) if v["level"] != "healthy" else ""
    return (f"<div class=card><h2>Disk health <span class='badge {TONE[v['level']]}'>{HEADLINE[v['level']].lower()}</span></h2>"
            f"<ul>{lis}</ul>" + btns + (f"<p><b>What to do</b></p><ol>{todo}</ol>" if todo else "")
            + "<p class=muted>The same rules as the Disk health check (Fix it tab) and this machine's disk alerts.</p></div>")


# Read-only. Collects the facts for verdict(), plus the details for a person to read.
CHECK_SCRIPT = r"""$ErrorActionPreference = 'Continue'
$now = Get-Date; $d30 = $now.AddDays(-30); $d7 = $now.AddDays(-7)
function Epoch($dt) { return ([DateTimeOffset]([datetime]$dt)).ToUnixTimeSeconds() }
$facts = [ordered]@{ disks = @(); smart_fail = $false; events = [ordered]@{}; fs7 = 0; volumes = @(); controllers = @() }
$out = @()

$out += "PHYSICAL DISKS"
foreach ($d in @(Get-PhysicalDisk -ErrorAction SilentlyContinue)) {
  $r = $d | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue
  $size = [math]::Round($d.Size / 1GB)
  $bits = @("health $($d.HealthStatus)", "status $($d.OperationalStatus -join '/')")
  $f = [ordered]@{ name = "$($d.FriendlyName) #$($d.DeviceId)"; health = "$($d.HealthStatus)"; wear = $null; temp = $null; unc = 0 }
  if ($r) {
    if ($null -ne $r.Temperature -and $r.Temperature -gt 0) { $bits += "temp $($r.Temperature)C"; $f.temp = [int]$r.Temperature }
    if ($null -ne $r.Wear) { $bits += "wear $($r.Wear)%"; $f.wear = [int]$r.Wear }
    if ($null -ne $r.PowerOnHours) { $bits += "powered on $([math]::Round($r.PowerOnHours / 24 / 365, 1)) years" }
    foreach ($k in 'ReadErrorsUncorrected', 'WriteErrorsUncorrected', 'ReadErrorsTotal', 'WriteErrorsTotal') {
      if ($null -ne $r.$k) { $bits += "$k $($r.$k)" } }
    $f.unc = [int64]$r.ReadErrorsUncorrected + [int64]$r.WriteErrorsUncorrected
  }
  $facts.disks += $f
  $out += "  Disk $($d.DeviceId): $($d.FriendlyName) ($($d.MediaType), $size GB, $($d.BusType)): $($bits -join ', ')"
}
$pred = @(Get-CimInstance -Namespace root\wmi -ClassName MSStorageDriver_FailurePredictStatus -ErrorAction SilentlyContinue)
$facts.smart_fail = [bool]($pred | Where-Object PredictFailure)
$out += "  SMART failure prediction: " + $(if (-not $pred) { 'not available (RAID/virtual or NVMe without SMART via WMI)' } elseif ($facts.smart_fail) { 'FAILURE PREDICTED' } else { 'OK' })

$out += ""; $out += "EVENT LOG, LAST 30 DAYS"
$ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Level = 1, 2, 3; StartTime = $d30 } -MaxEvents 20000 -ErrorAction SilentlyContinue |
        Where-Object { $_.ProviderName -match '^(disk|Microsoft-Windows-Ntfs|Ntfs|volmgr|storahci|stornvme|iaStorAC|iaStorA|iaStorVD)$' })
foreach ($id in 7, 11, 51, 153) {
  $g = @($ev | Where-Object { $_.ProviderName -eq 'disk' -and $_.Id -eq $id })
  $facts.events["$id"] = [ordered]@{ n30 = $g.Count; n7 = @($g | Where-Object { $_.TimeCreated -gt $d7 }).Count
                                     last = $(if ($g.Count) { Epoch ($g | Sort-Object TimeCreated -Descending | Select-Object -First 1).TimeCreated } else { 0 }) }
}
$facts.fs7 = @($ev | Where-Object { $_.ProviderName -match 'Ntfs' -and $_.Id -in 55, 98, 137 -and $_.TimeCreated -gt $d7 }).Count
if (-not $ev) { $out += "  No disk or file-system warnings." }
$ev | Group-Object ProviderName, Id | Sort-Object Count -Descending | Select-Object -First 8 | ForEach-Object {
  $e = $_.Group | Sort-Object TimeCreated -Descending | Select-Object -First 1
  $msg = ($e.Message -split "`r?`n")[0]; if ($msg.Length -gt 160) { $msg = $msg.Substring(0, 160) + '...' }
  $out += "  $($_.Count) x $($e.ProviderName) $($e.Id), last $($e.TimeCreated.ToString('dd MMM HH:mm')): $msg"
}

$out += ""; $out += "STORAGE DRIVERS"
foreach ($p in @(Get-CimInstance Win32_PnPEntity -Filter "PNPClass='SCSIAdapter' OR PNPClass='HDC'" -ErrorAction SilentlyContinue)) {
  if (-not $p.Service -or $p.Service -match '^(spaceport|iScsiPrt|vhdmp|Microsoft_Bluetooth.*)$') { continue }
  $sd = Get-CimInstance Win32_SystemDriver -Filter "Name='$($p.Service)'" -ErrorAction SilentlyContinue | Select-Object -First 1
  $file = if ($sd.PathName) { (("$($sd.PathName)".Trim('"')) -split '\\')[-1] } else { "$($p.Service).sys" }
  $sig = Get-CimInstance Win32_PnPSignedDriver -Filter "DeviceID='$(($p.DeviceID) -replace '\\', '\\' -replace "'", "''")'" -ErrorAction SilentlyContinue | Select-Object -First 1
  $date = if ($sig.DriverDate) { Epoch $sig.DriverDate } else { 0 }
  $facts.controllers += [ordered]@{ name = "$($p.Name)"; driver = $file; provider = "$($sig.DriverProviderName)"; version = "$($sig.DriverVersion)"; date = $date }
  $out += "  $($p.Name): $file $($sig.DriverProviderName) $($sig.DriverVersion)$(if ($sig.DriverDate) { ', dated ' + ([datetime]$sig.DriverDate).ToString('dd MMM yyyy') })"
}

$out += ""; $out += "VOLUMES (online scan, read-only)"
foreach ($v in @(Get-Volume -ErrorAction SilentlyContinue | Where-Object { $_.DriveLetter -and $_.DriveType -eq 'Fixed' -and $_.FileSystemType -eq 'NTFS' })) {
  $scan = try { "$(Repair-Volume -DriveLetter $v.DriveLetter -Scan -ErrorAction Stop)" } catch { "scan failed: $($_.Exception.Message)" }
  $facts.volumes += [ordered]@{ drive = "$($v.DriveLetter):"; healthy = ("$($v.HealthStatus)" -eq 'Healthy'); scan = $scan }
  $out += "  $($v.DriveLetter): $([math]::Round($v.Size / 1GB)) GB, health $($v.HealthStatus), scan: $scan"
}
$out
"FACTS: " + ($facts | ConvertTo-Json -Depth 5 -Compress)
"""


def repair_script(vol):
    vol = vol.upper()
    if not VOLUME_RE.match(vol):
        raise A.ActionError("Invalid drive.")
    d = vol[0]
    return f"""$d = '{d}'
$pred = @(Get-CimInstance -Namespace root\\wmi -ClassName MSStorageDriver_FailurePredictStatus -ErrorAction SilentlyContinue) | Where-Object PredictFailure
$sick = @(Get-PhysicalDisk | Where-Object {{ "$($_.HealthStatus)" -ne 'Healthy' }})
$bad = @(Get-WinEvent -FilterHashtable @{{ LogName = 'System'; ProviderName = 'disk'; Id = 7; StartTime = (Get-Date).AddDays(-30) }} -MaxEvents 1 -ErrorAction SilentlyContinue)
if ($pred -or $sick -or $bad) {{ throw "Not repairing: the disk itself looks like it's failing. Repairing a failing disk can lose data. Back it up and replace it (run 'Disk health check' for details)." }}
$v = Get-Volume -DriveLetter $d -ErrorAction Stop
if ($v.FileSystemType -ne 'NTFS') {{ throw "Drive ${{d}}: is $($v.FileSystemType), not NTFS." }}
$r = try {{ Repair-Volume -DriveLetter $d -Scan -ErrorAction Stop }} catch {{ "scan failed" }}
fsutil dirty set "${{d}}:" | Out-Null
"Drive ${{d}}: online scan said '$r'. Marked for chkdsk /f at the next restart (it runs before Windows starts and can take 10-60 minutes)."
"RESTART_NEEDED: the repair runs at the next restart."
"""
