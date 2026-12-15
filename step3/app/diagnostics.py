"""Live check: a read-only snapshot of what's happening on a machine right now,
collected over WinRM in one go (about 15-30 seconds), plus an optional AI review
or an answer to a free-text question ("why is printing slow on BWLTS002?").

Nothing here changes the machine.
"""
import json
from typing import List

from pydantic import BaseModel

import actions as A
from common import ask_claude, esc

LIVE_SCRIPT = r"""
$ErrorActionPreference = 'SilentlyContinue'
$o = [ordered]@{}
$os = Get-CimInstance Win32_OperatingSystem
$cores = (Get-CimInstance Win32_Processor | Measure-Object NumberOfLogicalProcessors -Sum).Sum
$o.computer = $env:COMPUTERNAME
$o.os = "$($os.Caption) build $($os.BuildNumber)"
$o.uptime_hours = [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalHours, 1)
$o.memory_used_pct = [math]::Round(100 - 100 * $os.FreePhysicalMemory / $os.TotalVisibleMemorySize, 1)
$o.memory_total_gb = [math]::Round($os.TotalVisibleMemorySize / 1MB, 1)

# Sample for $Sample seconds (3 = quick look, 60 = "why is it slow?"): CPU per process, disk I/O per process,
# and Windows' own counters for CPU, disk queue/latency and memory pressure.
$a = @{}; Get-Process | ForEach-Object { $a[$_.Id] = $_.CPU }
$io0 = @{}; Get-CimInstance Win32_PerfRawData_PerfProc_Process | ForEach-Object { $io0[[int]$_.IDProcess] = [double]$_.IODataBytesPersec }
$t0 = Get-Date
$ctrs = '\Processor(_Total)\% Processor Time', '\PhysicalDisk(_Total)\Current Disk Queue Length', '\PhysicalDisk(_Total)\% Idle Time',
        '\PhysicalDisk(_Total)\Avg. Disk sec/Transfer', '\Memory\Available MBytes', '\Memory\Pages Input/sec', '\Memory\% Committed Bytes In Use'
$n = [math]::Max(1, [int]($Sample / 3)); $iv = [math]::Max(1, [int]($Sample / $n))
$samples = @(Get-Counter -Counter $ctrs -SampleInterval $iv -MaxSamples $n -ErrorAction SilentlyContinue)
$left = $Sample - ((Get-Date) - $t0).TotalSeconds; if ($left -gt 0) { Start-Sleep -Seconds ([math]::Ceiling($left)) }
$secs = [math]::Max(1, ((Get-Date) - $t0).TotalSeconds)
$cs = @{}
foreach ($sm in $samples) { foreach ($c in $sm.CounterSamples) { $k = ($c.Path -split '\\')[-1].ToLower(); if (-not $cs.ContainsKey($k)) { $cs[$k] = @() }; $cs[$k] += [double]$c.CookedValue } }
$st = [ordered]@{ seconds = [math]::Round($secs) }
foreach ($k in $cs.Keys) { $v = $cs[$k] | Measure-Object -Average -Maximum; $st[$k] = [ordered]@{ avg = [math]::Round($v.Average, 3); max = [math]::Round($v.Maximum, 3) } }
$o.sample = $st
$o.top_cpu = @(Get-Process | ForEach-Object {
    if ($a.ContainsKey($_.Id) -and $_.CPU -ne $null) {
      [pscustomobject]@{ process = $_.ProcessName; pid = $_.Id; cpu_pct = [math]::Round(($_.CPU - $a[$_.Id]) / $secs / $cores * 100, 1) } } } |
  Sort-Object cpu_pct -Descending | Select-Object -First 8)
$o.top_disk = @(Get-CimInstance Win32_PerfRawData_PerfProc_Process | Where-Object { $_.Name -notin '_Total', 'Idle' -and $io0.ContainsKey([int]$_.IDProcess) } | ForEach-Object {
    [pscustomobject]@{ process = ($_.Name -replace '#\d+$', ''); pid = [int]$_.IDProcess; mb_per_sec = [math]::Round(([double]$_.IODataBytesPersec - $io0[[int]$_.IDProcess]) / $secs / 1MB, 2) } } |
  Where-Object { $_.mb_per_sec -gt 0.05 } | Sort-Object mb_per_sec -Descending | Select-Object -First 6)
$o.pagefile_used_mb = (Get-CimInstance Win32_PageFileUsage | Measure-Object CurrentUsage -Sum).Sum
try { $mp = Get-MpComputerStatus; $o.defender = [ordered]@{ realtime = $mp.RealTimeProtectionEnabled; quick_scan_age_days = $mp.QuickScanAge; full_scan_age_days = $mp.FullScanAge } } catch { }
$o.top_memory = @(Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 8 |
  ForEach-Object { [pscustomobject]@{ process = $_.ProcessName; pid = $_.Id; memory_mb = [math]::Round($_.WorkingSet64 / 1MB) } })
$o.disks = @(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | ForEach-Object {
  [pscustomobject]@{ drive = $_.DeviceID; free_gb = [math]::Round($_.FreeSpace / 1GB, 1); used_pct = [math]::Round(100 - 100 * $_.FreeSpace / $_.Size, 1) } })

$normal = 'gupdate|edgeupdate|MicrosoftEdgeElevationService|sppsvc|RemoteRegistry|MapsBroker|tiledatamodelsvc|CDPSvc|ShellHWDetection|WbioSrvc|BITS|wuauserv|UsoSvc|TrustedInstaller|gpsvc|clr_optimization.*|sedsvc|GoogleUpdater.*|Intel.*|stisvc|DoSvc|WaaSMedicSvc'
$o.automatic_services_not_running = @(Get-CimInstance Win32_Service -Filter "StartMode='Auto' AND State<>'Running'" |
  Where-Object { $_.Name -notmatch "^($normal)$" -and -not $_.DelayedAutoStart } | ForEach-Object { "$($_.DisplayName) ($($_.Name))" })

$since = (Get-Date).AddHours(-24)
if ($FreshStart) { $fs = [DateTimeOffset]::FromUnixTimeSeconds([int64]$FreshStart).LocalDateTime   # hub's "Start fresh" time
  if ($fs -gt (Get-Date).AddDays(-7)) { $since = $fs; $o.counting_from_fresh_start = $fs.ToString('dd MMM HH:mm') } }
$ev = foreach ($log in 'System', 'Application') { Get-WinEvent -FilterHashtable @{ LogName = $log; Level = 1, 2; StartTime = $since } -MaxEvents 500 }
$before = @{}
if ($o.counting_from_fresh_start) {   # same error in the 30 days before the fresh start: recurring, not new
  foreach ($log in 'System', 'Application') { Get-WinEvent -FilterHashtable @{ LogName = $log; Level = 1, 2; StartTime = $since.AddDays(-30); EndTime = $since } -MaxEvents 3000 |
    ForEach-Object { $k = "$($_.ProviderName)|$($_.Id)"; $before[$k] = 1 + [int]$before[$k] } } }
$o.errors_last_24h = @($ev | Group-Object ProviderName, Id | Sort-Object Count -Descending | Select-Object -First 10 | ForEach-Object {
  $e = $_.Group | Sort-Object TimeCreated -Descending | Select-Object -First 1
  $r = [ordered]@{ count = $_.Count; source = $e.ProviderName; id = $e.Id; latest = $e.TimeCreated.ToString('dd MMM HH:mm'); message = (($e.Message -split "`n")[0]).Trim() }
  if ($o.counting_from_fresh_start) { $b = [int]$before["$($e.ProviderName)|$($e.Id)"]; $r.before_fresh_start = $(if ($b) { "recurring: $b in the 30 days before" } else { "new" }) }
  [pscustomobject]$r })

$o.errors_last_hour = @($ev | Where-Object { $_.TimeCreated -gt (Get-Date).AddHours(-1) }).Count
$o.disk_warnings_24h = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7, 11, 51, 129, 153, 55, 98, 140; StartTime = $since } -MaxEvents 200 |
  Where-Object { $_.ProviderName -match '^(disk|Ntfs|Microsoft-Windows-Ntfs|storahci|stornvme|iaStorA.*|storport)$' -and $_.Level -le 3 }).Count

$o.restarts = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 1074, 6008, 41 } -MaxEvents 6 | ForEach-Object {
  $m = ($_.Message -split "`n")[0].Trim()
  [pscustomobject]@{ when = $_.TimeCreated.ToString('dd MMM HH:mm'); what = $(switch ($_.Id) { 1074 { 'restart/shutdown requested' } 6008 { 'UNEXPECTED shutdown' } 41 { 'UNEXPECTED (power loss or crash)' } }); detail = $m.Substring(0, [math]::Min(200, $m.Length)) } })

$o.recent_updates = @(Get-HotFix | Where-Object InstalledOn | Sort-Object InstalledOn -Descending | Select-Object -First 6 |
  ForEach-Object { "$($_.HotFixID) on $($_.InstalledOn.ToString('dd MMM yyyy'))" })
$cut = (Get-Date).AddDays(-14).ToString('yyyyMMdd')
$o.software_installed_last_14_days = @(Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' |
  Where-Object { $_.DisplayName -and $_.InstallDate -ge $cut } | ForEach-Object { "$($_.DisplayName) $($_.DisplayVersion) ($($_.InstallDate))" } | Sort-Object -Unique)
$o.services_installed_last_7_days = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7045; StartTime = (Get-Date).AddDays(-7) } -MaxEvents 10 |
  ForEach-Object { "$($_.TimeCreated.ToString('dd MMM HH:mm')): $((([xml]$_.ToXml()).Event.EventData.Data | Where-Object Name -eq 'ServiceName').'#text')" })

$reasons = @()
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $reasons += 'Windows component servicing' }
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $reasons += 'Windows Update' }
if ((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager').PendingFileRenameOperations) { $reasons += 'pending file renames' }
$o.restart_pending_because = $reasons

$o.logged_on_sessions = @((quser 2>$null) | Select-Object -Skip 1 | ForEach-Object { ($_ -replace '\s{2,}', ' | ').Trim() })

$o.network = @(Get-NetIPConfiguration | Where-Object { $_.IPv4Address } | ForEach-Object {
  [pscustomobject]@{ adapter = $_.InterfaceAlias; ip = ($_.IPv4Address.IPAddress -join ', '); gateway = ($_.IPv4DefaultGateway.NextHop -join ', '); dns = ($_.DNSServer | Where-Object AddressFamily -eq 2).ServerAddresses -join ', ' } })
function TcpTest($h, $p) { try { $c = New-Object Net.Sockets.TcpClient; $r = $c.BeginConnect($h, $p, $null, $null); $ok = $r.AsyncWaitHandle.WaitOne(3000) -and $c.Connected; $c.Close(); $ok } catch { $false } }
$gw = ($o.network | Select-Object -First 1).gateway -split ', ' | Select-Object -First 1
$dom = (Get-CimInstance Win32_ComputerSystem).Domain
$dc = (nltest /dsgetdc:$dom 2>$null | Select-String 'DC: \\\\(\S+)').Matches.Groups[1].Value
$o.connectivity = [ordered]@{
  gateway_ping = if ($gw) { [bool](Test-Connection $gw -Count 1 -Quiet) } else { $null }
  domain = $dom
  domain_controller_found = $dc
  dc_ldap_389 = if ($dc) { TcpTest $dc 389 } else { $false }
  dns_resolves_domain = [bool](Resolve-DnsName $dom -DnsOnly -QuickTimeout)
  internet_https = TcpTest 'www.microsoft.com' 443
  secure_channel_ok = $(try { Test-ComputerSecureChannel } catch { $null })
  time_offset_from_dc = if ($dc) { ((w32tm /stripchart /computer:$dc /samples:1 /dataonly 2>$null) | Select-Object -Last 1) } else { $null }
}
$o.scheduled_tasks_failing = @(Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' -and $_.State -ne 'Disabled' } | ForEach-Object {
  $i = $_ | Get-ScheduledTaskInfo
  if ($i.LastRunTime -gt (Get-Date).AddDays(-7) -and $i.LastTaskResult -notin 0, 267009, 267011, 267014) { "$($_.TaskName): result 0x$('{0:X}' -f $i.LastTaskResult) at $($i.LastRunTime.ToString('dd MMM HH:mm'))" } })
if (Test-Path 'C:\ProgramData\monitoring\repair.log') { $o.last_system_file_repair = @(Get-Content 'C:\ProgramData\monitoring\repair.log' -Tail 4) }
if (Get-Service NTDS) {
  $o.ad_replication = @(Get-ADReplicationPartnerMetadata -Target $env:COMPUTERNAME | ForEach-Object {
    "$(($_.Partner -split ',')[1] -replace 'CN=','') last success $($_.LastReplicationSuccess.ToString('dd MMM HH:mm')), consecutive failures $($_.ConsecutiveReplicationFailures)" })
}
if (Get-Command Get-VM) {
  $o.vms = @(Get-VM | ForEach-Object { "$($_.Name): $($_.State), CPU $($_.CPUUsage)%, $([math]::Round($_.MemoryAssigned/1GB,1)) GB, checkpoints $(@(Get-VMSnapshot -VM $_).Count)" })
}
$o | ConvertTo-Json -Depth 4 -Compress
"""


def live_check(customer, machine, sample=3):
    """sample: seconds to watch the machine (3 = quick look, 60 = find what's slowing it down)."""
    sample = 60 if int(sample) >= 60 else 3
    try:
        import fixes
        fresh = int(fixes.fresh_since(customer, machine) or 0)
    except Exception:
        fresh = 0
    out = A._ps(customer, machine, f"$Sample = {sample}\n$FreshStart = {fresh}\n" + LIVE_SCRIPT)
    start = out.find("{")
    return json.loads(out[start:]) if start >= 0 else {"raw": out}


# Process names -> what they are, for the verdict.
KNOWN = [
    (r"(?i)^(MsMpEng|MpDefenderCoreService|NisSrv|MpCmdRun|Sophos.*|SAVService|SavService|SSPService|SophosFileScanner|McShield|ccSvcHst|avp|ekrn)$", "the antivirus (a scan or definition update)"),
    (r"(?i)^(TiWorker|TrustedInstaller|MoUsoCoreWorker|wuauclt|UsoClient|WaaSMedicAgent|SIHClient|DismHost|setuphost)$", "Windows Update installing updates"),
    (r"(?i)^(SearchIndexer|SearchProtocolHost|SearchFilterHost)$", "Windows Search indexing files"),
    (r"(?i)^(OneDrive|Dropbox|GoogleDriveFS|SyncTrayzor)$", "file sync (OneDrive/Dropbox) catching up"),
    (r"(?i)^(CompatTelRunner|DeviceCensus|DiagTrackRunner)$", "Windows' compatibility/telemetry scan"),
    (r"(?i)^(vmmem|vmwp|vmms)$", "virtual machines"),
    (r"(?i)^(chrome|msedge|firefox|brave|opera)$", "the web browser (lots of tabs or a heavy page)"),
    (r"(?i)^(Teams|ms-teams|Zoom|slack)$", "Teams/Zoom"),
    (r"(?i)^(OUTLOOK|olk)$", "Outlook (often indexing or syncing a large mailbox)"),
    (r"(?i)^(System|Registry|MemCompression)$", "Windows itself (drivers, memory compression)"),
]


def _what(proc):
    import re
    for pat, what in KNOWN:
        if re.match(pat, proc or ""):
            return what
    return ""


def _top(rows, key, n=3):
    rows = rows if isinstance(rows, list) else ([rows] if isinstance(rows, dict) else [])
    return [r for r in sorted(rows, key=lambda r: -(r.get(key) or 0)) if (r.get(key) or 0) > 0][:n]


def _who(rows, key, unit):
    out = []
    for r in rows:
        w = _what(r.get("process"))
        out.append(f"{r.get('process')} ({r.get(key)}{unit}{', ' + w if w else ''})")
    return ", ".join(out)


def verdict(snap):
    """Plain-English findings from a live check, worst first: [(level, headline, detail)].
    level: bad / warn / ok. No AI: rules on Windows' own numbers."""
    out = []
    smp = snap.get("sample") or {}
    secs = smp.get("seconds") or 0
    g = lambda k, f="avg": (smp.get(k) or {}).get(f)
    cpu = g("% processor time")
    if cpu is not None and cpu >= 80:
        top = _top(snap.get("top_cpu"), "cpu_pct")
        whats = [w for w in (_what(r.get("process")) for r in top) if w]
        out.append(("bad" if cpu >= 90 else "warn", f"The processor is flat out (averaged {cpu:.0f}% over {secs} seconds)",
                    f"Busiest: {_who(top, 'cpu_pct', '%')}." + (f" Mostly {whats[0]}: usually passes by itself; if it happens "
                    "every day at a busy time, reschedule it." if whats else " If that's not expected, stop it or check what it's doing.")))
    idle, q, lat = g("% idle time"), g("current disk queue length"), g("avg. disk sec/transfer")
    if (idle is not None and idle < 25) or (q is not None and q >= 2):
        top = _top(snap.get("top_disk"), "mb_per_sec")
        busy = 100 - idle if idle is not None else None
        out.append(("bad" if (busy or 0) >= 90 or (q or 0) >= 5 else "warn",
                    f"The disk is the bottleneck (busy {busy:.0f}% of the time, {q:.1f} requests waiting)" if busy is not None and q is not None
                    else "The disk is the bottleneck",
                    (f"Reading/writing most: {_who(top, 'mb_per_sec', ' MB/s')}. " if top else "")
                    + "A spinning hard disk in a PC is the most common cause of a slow PC; an SSD fixes it for good."))
    if lat is not None and lat >= 0.05:
        out.append(("bad" if lat >= 0.2 else "warn", f"The disk is answering slowly ({lat * 1000:.0f} ms per request; under 20 ms is normal)",
                    "Either it's overloaded (see above) or it's starting to fail. Check the disk health badge and the event log disk warnings."))
    avail, commit, pin = g("available mbytes"), g("% committed bytes in use"), g("pages input/sec")
    total_mb = (snap.get("memory_total_gb") or 0) * 1024
    if (avail is not None and total_mb and avail < total_mb * 0.08) or (commit or 0) >= 90 or (pin or 0) >= 200:
        top = _top(snap.get("top_memory"), "memory_mb")
        out.append(("bad", "It's run out of memory and is using the disk instead (paging)",
                    f"Free memory {avail or 0:.0f} MB, {commit or 0:.0f}% committed. Biggest users: {_who(top, 'memory_mb', ' MB')}. "
                    f"Close what isn't needed; if it's always like this, it needs more RAM (it has {snap.get('memory_total_gb')} GB)."))
    elif not smp and (snap.get("memory_used_pct") or 0) >= 92:
        out.append(("warn", f"Memory is {snap.get('memory_used_pct')}% used", "Run the 60-second check to see whether it's actually paging."))
    for d in snap.get("disks") or []:
        if isinstance(d, dict) and (d.get("used_pct") or 0) >= 90:
            out.append(("bad" if (d.get("free_gb") or 0) < 5 else "warn", f"Drive {d.get('drive')} is nearly full ({d.get('free_gb')} GB free)",
                        "Windows slows down and updates fail when the system drive is nearly full. Fix it > Free up disk space."))
    if (snap.get("disk_warnings_24h") or 0) > 0:
        window = (f"since the fresh start ({snap['counting_from_fresh_start']})" if snap.get("counting_from_fresh_start")
                  else "in the last 24 hours")      # the agent counts from the fresh start when there is one
        out.append(("bad", f"{snap['disk_warnings_24h']} disk or file-system warnings in the event log {window}",
                    "Those mean read/write errors or timeouts: the disk, its cable or controller may be failing. Back up and check disk health."))
    if (snap.get("errors_last_hour") or 0) >= 20:
        out.append(("warn", f"{snap['errors_last_hour']} errors logged in the last hour", "See the errors list below for which."))
    up = snap.get("uptime_hours") or 0
    if up >= 24 * 30:      # same as the PC page's "Up for" tile, which turns amber after 30 days
        out.append(("warn", f"It hasn't been restarted for {up / 24:.0f} days", "A restart clears leaks and finishes pending updates."))
    if snap.get("restart_pending_because"):
        out.append(("warn", "A restart is waiting", "Because: " + ", ".join(snap["restart_pending_because"]) + "."))
    if not out:
        if secs >= 30:
            out.append(("ok", f"Nothing on this machine was overloaded during the {secs}-second check (alerts, if any, are listed above)",
                        f"CPU averaged {cpu or 0:.0f}%, disk busy {100 - (idle if idle is not None else 100):.0f}%, {avail or 0:.0f} MB memory free. "
                        "If it still feels slow, look outside the PC: the network, the server or app it's waiting on, "
                        "or the user's profile (slow logon). Run it again while it's being slow."))
        else:
            out.append(("ok", "Nothing obviously wrong with its performance right now", "Alerts, if any, are listed above. For a slowness complaint, run the 60-second check while it's being slow."))
    order = {"bad": 0, "warn": 1, "ok": 2}
    return sorted(out, key=lambda x: order[x[0]])


def render_verdict(snap):
    rows = "".join(f"<li><span class='badge {lv}'>{'problem' if lv == 'bad' else 'worth a look' if lv == 'warn' else 'ok'}</span> "
                   f"<b>{esc(head)}</b><div class=muted>{esc(det)}</div></li>" for lv, head, det in verdict(snap))
    return f"<div class=card><h2 style='margin-top:0'>Verdict</h2><ul class=verdict>{rows}</ul></div>"


class ReviewParam(BaseModel):
    name: str
    value: str


class ReviewAction(BaseModel):
    task: str
    params: List[ReviewParam]
    why: str


class Review(BaseModel):
    answer: str
    likely_causes: List[str]
    next_steps: List[str]
    actions: List[ReviewAction]


SYSTEM = """You are a senior Windows/Hyper-V administrator helping a busy IT engineer who manages this machine
through a monitoring hub. You get a live snapshot of one Windows machine (collected seconds ago), what the hub knows
about it (installed programs, apps that keep crashing), the hub's one-click tasks, and optionally the engineer's
question. If there's no question, review the snapshot and point out anything wrong or worth attention, most
important first; if all is well, say so briefly.
- answer: 2-5 plain-English sentences using the real numbers.
- likely_causes: most probable first, based only on this data.
- actions: the hub tasks that would fix or help, from "hub_tasks" only, with every parameter filled in exactly
  (a program's exact name from "installed_programs"; a process as its file name, e.g. Foo.exe). Up to 4, most
  useful first. Empty if none apply. The engineer approves each one, so you can't run anything yourself.
- next_steps: short plain-English steps. When a hub task does the job, say "press <task title> below" instead of
  giving PowerShell or telling them to use Settings. Only give manual steps (consoles, commands) for things no hub
  task can do.
Never invent facts. Never suggest deleting anything from users' Desktop, Documents or Downloads."""


def review(snapshot, question="", context=None):
    return ask_claude(SYSTEM, {"question": question or None, "snapshot": snapshot, **(context or {})}, Review)


def hub_context(cust, inst):
    """What the AI should know besides the snapshot: installed programs, crashing apps, and the hub's tasks."""
    from common import prom
    ctx = {}
    try:
        import chat
        ctx["hub_tasks"] = chat._tasks()
        ctx["installed_programs"] = [p["name"] for p in chat._program_list(cust, inst)]
    except Exception:
        pass
    try:
        rows = prom(f'last_over_time(monitoring_app_crash_30d{{customer="{cust}",instance="{inst}"}}[2d]) >= 3')
        import software
        ctx["apps_crashing_last_30_days"] = [
            {"app": l.get("app"), "kind": l.get("kind"), "module": l.get("module"), "times": int(v),
             "probably_part_of_program": software.match_program(cust, inst, l.get("app", "")) or None}
            for l, v in sorted(rows, key=lambda r: -r[1])[:8]]
    except Exception:
        pass
    return ctx


def _tbl(rows, cols):
    if not rows:
        return "<p class=muted>None.</p>"
    rows = rows if isinstance(rows, list) else [rows]
    head = "".join(f"<th>{esc(c.replace('_', ' '))}</th>" for c in cols)
    body = "".join("<tr>" + "".join(f"<td>{esc(r.get(c, ''))}</td>" for c in cols) + "</tr>" for r in rows if isinstance(r, dict))
    return f"<table><tr>{head}</tr>{body}</table>"


def _list(items):
    items = items if isinstance(items, list) else ([items] if items else [])
    return "<ul>" + "".join(f"<li>{esc(i)}</li>" for i in items) + "</ul>" if items else "<p class=muted>None.</p>"


def render(snap, stop_form=None):
    """HTML for a live check. stop_form(process) returns a small form/button, or ''."""
    if "raw" in snap:
        return f"<div class=card><pre style='white-space:pre-wrap'>{esc(snap['raw'])}</pre></div>"
    c = snap.get("connectivity") or {}
    conn = "".join(
        f"<tr><td>{esc(k.replace('_', ' '))}</td><td>"
        + (f"<span class='badge {'ok' if v else 'bad'}'>{'yes' if v else 'NO'}</span>" if isinstance(v, bool) else esc(v if v is not None else '-'))
        + "</td></tr>" for k, v in c.items())
    cpu_rows = snap.get("top_cpu") or []
    if isinstance(cpu_rows, dict):
        cpu_rows = [cpu_rows]
    cpu = "".join(f"<tr><td>{esc(r.get('process'))}</td><td>{esc(r.get('pid'))}</td><td>{esc(r.get('cpu_pct'))}%</td>"
                  f"<td>{stop_form(r.get('process')) if stop_form else ''}</td></tr>" for r in cpu_rows)
    h = [f"""<div class=kpis>
<div class=kpi><div class=l>Up for</div><div class=v>{esc(snap.get('uptime_hours'))} h</div></div>
<div class=kpi><div class=l>Memory used</div><div class=v>{esc(snap.get('memory_used_pct'))}%</div></div>
<div class=kpi><div class=l>Restart pending</div><div class=v>{'yes' if snap.get('restart_pending_because') else 'no'}</div></div>
<div class=kpi><div class=l>Errors ({'since ' + esc(snap['counting_from_fresh_start']) if snap.get('counting_from_fresh_start') else '24h'})</div><div class=v>{sum(int(e.get('count', 0)) for e in (snap.get('errors_last_24h') or []) if isinstance(e, dict))}</div></div></div>""",
         f"<div class=card><h3 style='margin-top:0'>{esc(snap.get('computer'))}</h3><p class=muted>{esc(snap.get('os'))}</p>",
         "<h3>Top CPU right now</h3><table><tr><th>process</th><th>pid</th><th>cpu</th><th></th></tr>" + cpu + "</table>",
         "<h3>Top memory</h3>" + _tbl(snap.get("top_memory"), ["process", "pid", "memory_mb"]),
         ("<h3>Top disk use</h3>" + _tbl(snap.get("top_disk"), ["process", "pid", "mb_per_sec"])) if snap.get("sample") else "",
         "<h3>Disks</h3>" + _tbl(snap.get("disks"), ["drive", "free_gb", "used_pct"]),
         "<h3>Automatic services not running</h3>" + _list(snap.get("automatic_services_not_running")),
         "<h3>Connectivity</h3><table>" + conn + "</table>",
         "<h3>Network</h3>" + _tbl(snap.get("network"), ["adapter", "ip", "gateway", "dns"]),
         "</div><div class=card><h3 style='margin-top:0'>" + (f"Errors since the fresh start ({esc(snap['counting_from_fresh_start'])})"
                                                            if snap.get("counting_from_fresh_start") else "Errors in the last 24 hours") + "</h3>"
         + _tbl(snap.get("errors_last_24h"), ["count", "source", "id", "latest", "message"] + (["before_fresh_start"] if snap.get("counting_from_fresh_start") else [])),
         "<h3>Recent restarts</h3>" + _tbl(snap.get("restarts"), ["when", "what", "detail"]),
         "<h3>Restart pending because</h3>" + _list(snap.get("restart_pending_because")),
         "<h3>What changed recently</h3><p class=muted>Updates</p>" + _list(snap.get("recent_updates"))
         + "<p class=muted>Software installed (14 days)</p>" + _list(snap.get("software_installed_last_14_days"))
         + "<p class=muted>New services (7 days)</p>" + _list(snap.get("services_installed_last_7_days")),
         "<h3>Scheduled tasks failing</h3>" + _list(snap.get("scheduled_tasks_failing")),
         "<h3>Logged-on users</h3>" + _list(snap.get("logged_on_sessions"))]
    if snap.get("vms"):
        h.append("<h3>Virtual machines</h3>" + _list(snap["vms"]))
    if snap.get("ad_replication"):
        h.append("<h3>AD replication</h3>" + _list(snap["ad_replication"]))
    if snap.get("last_system_file_repair"):
        h.append("<h3>Last system file repair</h3>" + _list(snap["last_system_file_repair"]))
    h.append("</div>")
    return "".join(h)


def render_review(r: Review, question="", buttons=None, notes=None):
    """buttons: [{"title", "why", "link"}] already checked by the hub (chat.checked)."""
    from common import ul
    btns = "".join(f"<div style='margin:6px 0'><a class=btn href='{esc(b['link'])}'>{esc(b['title'])}</a>"
                   f"<div class=muted style='margin-top:2px'>{esc(b.get('why', ''))}</div></div>" for b in (buttons or []))
    return (f"<div class='card ai'><h2>{'Answer' if question else 'AI review'}</h2>"
            + (f"<p class=muted>Q: {esc(question)}</p>" if question else "")
            + f"<p>{esc(r.answer)}</p><h3>Likely causes</h3>{ul(r.likely_causes)}"
            + (f"<h3>Fix it with the hub</h3>{btns}<p class=muted>Each button opens a confirm page; nothing runs until you approve it.</p>" if btns else "")
            + f"<h3>Next steps</h3>{ul(r.next_steps)}"
            + (f"<p class=muted>Not offered: {esc('; '.join(notes))}</p>" if notes else "")
            + "<p class=muted>AI-generated: review before acting.</p></div>")
