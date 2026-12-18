<#
  Summarises important Windows events from the last 24 hours into events.prom for
  windows_exporter's textfile collector. Runs every 15 minutes as SYSTEM
  (scheduled task "Monitoring events"). No extra agent needed.
#>
param([string]$OutDir = "C:\ProgramData\monitoring\textfile")
$ErrorActionPreference = "Continue"
$since = (Get-Date).AddHours(-24)
$lines = New-Object System.Collections.Generic.List[string]
function Esc([string]$s) {
  if ($null -eq $s) { return "" }
  $s = ($s -replace '\s+', ' ').Trim()
  if ($s.Length -gt 180) { $s = $s.Substring(0, 180) + "..." }
  return ($s -replace '\\', '\\' -replace '"', '\"')
}
function Epoch($dt) { return ([DateTimeOffset]([datetime]$dt)).ToUnixTimeSeconds() }

# ---- Critical/Error events in System and Application, grouped ----
$errs = @()
foreach ($log in "System", "Application") {
  $errs += Get-WinEvent -FilterHashtable @{ LogName = $log; Level = 1, 2; StartTime = $since } -MaxEvents 2000 -ErrorAction SilentlyContinue
}
$groups = $errs | Group-Object { "$($_.LogName)|$($_.ProviderName)|$($_.Id)|$($_.LevelDisplayName)" } |
          Sort-Object Count -Descending | Select-Object -First 40
foreach ($g in $groups) {
  $e = $g.Group | Sort-Object TimeCreated -Descending | Select-Object -First 1
  $msg = Esc ($e.Message -split "`n")[0]
  $lab = 'log="{0}",provider="{1}",event_id="{2}",level="{3}",message="{4}"' -f `
         (Esc $e.LogName), (Esc $e.ProviderName), $e.Id, (Esc $e.LevelDisplayName), $msg
  $lines.Add("monitoring_eventlog_errors_24h{$lab} $($g.Count)")
  $lines.Add("monitoring_eventlog_error_last_seen_timestamp_seconds{$lab} $(Epoch $e.TimeCreated)")
}

# ---- Specific events worth alerting on ----
# Providers of the System 1001 "The computer has rebooted from a bugcheck" record (BugCheck on older Windows)
$BugcheckProviders = '^(Microsoft-Windows-WER-SystemErrorReporting|BugCheck)$'

$RoutineServicePaths = '(?i)\\(Windows Defender|Microsoft\\Edge|EdgeUpdate|EdgeWebView|Microsoft Office|Microsoft OneDrive|Sophos|windows_exporter|monitoring|WindowsApps|Mozilla Maintenance Service|Google\\Update|Common Files\\microsoft shared\\ClickToRun)\\|\\Windows\\System32\\DriverStore\\|MpKslDrv'
$RoutineServiceNames = '(?i)^(MpKsl[0-9a-f]+|edgeupdatem?|MicrosoftEdgeElevationService|gupdatem?|GoogleUpdater.*|ClickToRunSvc|OneDrive Updater Service|windows_exporter|Sophos.*|WdNisSvc|WinDefend|MDCoreSvc)$'
$watch = @(
  @{ log = "System"; ids = 41, 6008;            name = "unexpected_shutdown" },
  @{ log = "System"; ids = 7, 11, 51, 153;      name = "disk_errors";       providers = "disk";                              levels = 1, 2, 3 },
  @{ log = "System"; ids = 55, 98, 137;         name = "filesystem_errors"; providers = "Microsoft-Windows-Ntfs", "Ntfs"; levels = 1, 2, 3 },
  # agent 1.6.1: only the "rebooted from a bugcheck" record counts. Other System 1001 events (other providers) aren't
  # blue screens and made the BlueScreen alert fire with nothing on the Crashes card.
  @{ log = "System"; ids = 1001;                name = "bluescreen";        match = $BugcheckProviders },
  @{ log = "System"; ids = 7031, 7034;          name = "service_crashed" },
  @{ log = "Application"; ids = 1000, 1002;     name = "application_crash" },
  @{ log = "Security"; ids = 4625;              name = "failed_logons" },
  @{ log = "Security"; ids = 4740;              name = "account_lockouts" },
  @{ log = "Security"; ids = 4720, 4726;        name = "user_created_or_deleted" },
  @{ log = "Security"; ids = 4728, 4732, 4756;  name = "added_to_privileged_group" },
  @{ log = "Security"; ids = 1102;              name = "security_log_cleared" },
  @{ log = "System"; ids = 7045;                name = "new_service_installed" }
)
foreach ($w in $watch) {
  $f = @{ LogName = $w.log; Id = $w.ids; StartTime = $since }
  # same event IDs are reused by other sources; NTFS 98 is also logged as "volume is healthy" (information)
  if ($w.providers) { $f.ProviderName = $w.providers }
  if ($w.levels) { $f.Level = $w.levels }
  $ev = @(Get-WinEvent -FilterHashtable $f -MaxEvents 5000 -ErrorAction SilentlyContinue)
  # filtered here, not with ProviderName: a provider that isn't registered on this PC would make the whole query fail
  if ($w.match) { $ev = @($ev | Where-Object { $_.ProviderName -match $w.match }) }
  # agent 1.8.2: services that Windows, Defender, Edge, Office, Sophos and this agent (re)install on their own updates
  # (Defender's MpKslDrv comes back with every definition update, at night) aren't news. Only the others count.
  if ($w.name -eq "new_service_installed") {
    $ev = @($ev | Where-Object {
      $svc = "$($_.Properties[0].Value)"; $img = "$($_.Properties[1].Value)"
      -not ($img -match $RoutineServicePaths -or $svc -match $RoutineServiceNames)
    })
    if ($ev.Count) {
      $n = $ev[0]
      $lines.Add("monitoring_new_service_info{service=`"$(Esc "$($n.Properties[0].Value)")`",path=`"$(Esc ("$($n.Properties[1].Value)" -replace '^(.{0,150}).*$', '$1'))`"} $(Epoch $n.TimeCreated)")
    }
  }
  $lines.Add("monitoring_events_24h{type=`"$($w.name)`"} $($ev.Count)")
  if ($ev.Count -gt 0) {
    $lines.Add("monitoring_events_last_seen_timestamp_seconds{type=`"$($w.name)`"} $(Epoch ($ev | Select-Object -First 1).TimeCreated)")
  }
}

# ---- Disk events per event ID, last 30 and 7 days (agent 1.8.1) ----
# The hub's Disk health check and its disk alerts read the same counts, so a machine can't be "healthy" on its page
# while the check says "replace the disk". 7 = bad block, 11 = controller error, 51 = paging error,
# 153 = an I/O was retried and then worked.
$d30 = (Get-Date).AddDays(-30); $d7 = (Get-Date).AddDays(-7)
$dev = @(Get-WinEvent -FilterHashtable @{ LogName = "System"; ProviderName = "disk"; Id = 7, 11, 51, 153; Level = 1, 2, 3; StartTime = $d30 } -MaxEvents 5000 -ErrorAction SilentlyContinue)
foreach ($id in 7, 11, 51, 153) {
  $g = @($dev | Where-Object Id -eq $id)
  $lines.Add("monitoring_disk_events_30d{event_id=`"$id`"} $($g.Count)")
  $lines.Add("monitoring_disk_events_7d{event_id=`"$id`"} $(@($g | Where-Object { $_.TimeCreated -gt $d7 }).Count)")
  if ($g.Count) { $lines.Add("monitoring_disk_event_last_timestamp_seconds{event_id=`"$id`"} $(Epoch ($g | Sort-Object TimeCreated -Descending | Select-Object -First 1).TimeCreated)") }
}
# Which storage driver the disk uses, only when it logged retries/errors: the hub then suggests updating it
# (Intel RST/VMD drivers are the usual cause of event 153 on RAID-mode PCs).
if (@($dev | Where-Object Id -in 11, 51, 153).Count) {
  foreach ($p in @(Get-CimInstance Win32_PnPEntity -Filter "PNPClass='SCSIAdapter' OR PNPClass='HDC'" -ErrorAction SilentlyContinue)) {
    if (-not $p.Service -or $p.Service -match '^(spaceport|iScsiPrt|vhdmp)$') { continue }
    $sd = Get-CimInstance Win32_SystemDriver -Filter "Name='$($p.Service)'" -ErrorAction SilentlyContinue | Select-Object -First 1
    $file = if ($sd.PathName) { (("$($sd.PathName)".Trim('"')) -split '\\')[-1] } else { "$($p.Service).sys" }
    $sig = Get-CimInstance Win32_PnPSignedDriver -Filter "DeviceID='$(($p.DeviceID) -replace '\\', '\\' -replace "'", "''")'" -ErrorAction SilentlyContinue | Select-Object -First 1
    $date = if ($sig.DriverDate) { Epoch $sig.DriverDate } else { 0 }
    $lines.Add("monitoring_storage_driver_date_timestamp_seconds{name=`"$(Esc $p.Name)`",driver=`"$(Esc $file)`",provider=`"$(Esc $sig.DriverProviderName)`",version=`"$(Esc $sig.DriverVersion)`"} $date")
  }
}
$fs7 = @(Get-WinEvent -FilterHashtable @{ LogName = "System"; Id = 55, 98, 137; Level = 1, 2, 3; StartTime = $d7 } -MaxEvents 2000 -ErrorAction SilentlyContinue |
         Where-Object { $_.ProviderName -match 'Ntfs' })
$lines.Add("monitoring_filesystem_events_7d $($fs7.Count)")

# Failed logons: which accounts / source addresses (top 5)
$fails = @(Get-WinEvent -FilterHashtable @{ LogName = "Security"; Id = 4625; StartTime = $since } -MaxEvents 5000 -ErrorAction SilentlyContinue)
$fails | ForEach-Object {
  $x = [xml]$_.ToXml()
  $d = @{}; $x.Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
  [pscustomobject]@{ user = "$($d.TargetDomainName)\$($d.TargetUserName)"; ip = "$($d.IpAddress)" }
} | Group-Object user, ip | Sort-Object Count -Descending | Select-Object -First 5 | ForEach-Object {
  $u, $ip = $_.Name -split ', ', 2
  $lines.Add("monitoring_failed_logons_24h{user=`"$(Esc $u)`",source_ip=`"$(Esc $ip)`"} $($_.Count)")
}

# ---- Crash analysis (agent 1.4.0): blue screens and app crashes, last 30 days ----
$since30 = (Get-Date).AddDays(-30)
try {
  # WER logs "The computer has rebooted from a bugcheck. The bugcheck was: 0x0000009f (...)" after a blue screen
  $bsod = @(Get-WinEvent -FilterHashtable @{ LogName = "System"; Id = 1001; StartTime = $since30 } -MaxEvents 500 -ErrorAction SilentlyContinue |
            Where-Object { $_.ProviderName -match $BugcheckProviders } | Select-Object -First 200)
  $bsod | ForEach-Object {
    $m = [regex]::Match([string]$_.Message, '0x[0-9a-fA-F]{8}')
    [pscustomobject]@{ code = $(if ($m.Success) { $m.Value.ToLower() } else { "unknown" }); time = $_.TimeCreated }
  } | Group-Object code | ForEach-Object {
    $last = ($_.Group | Sort-Object time -Descending | Select-Object -First 1).time
    $lines.Add("monitoring_bugcheck_30d{code=`"$($_.Name)`"} $($_.Count)")
    $lines.Add("monitoring_bugcheck_last_timestamp_seconds{code=`"$($_.Name)`"} $(Epoch $last)")
  }
  $dumps = @(Get-ChildItem "$env:SystemRoot\Minidump\*.dmp" -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -gt $since30 })
  $lines.Add("monitoring_minidumps_30d $($dumps.Count)")
} catch { }
try {
  # Agent 1.6.0: read each crash dump (like WhoCrashed) and name the driver behind the blue screen. Each dump is
  # parsed once (cache); the driver's maker/version/device are looked up fresh so an updated driver shows.
  if ($dumps.Count -and (Test-Path "$PSScriptRoot\Read-Minidump.ps1")) {
    . "$PSScriptRoot\Read-Minidump.ps1"
    $cacheFile = "C:\ProgramData\monitoring\bsod-cache.json"
    $cache = @{}
    if (Test-Path $cacheFile) {
      try { (Get-Content $cacheFile -Raw | ConvertFrom-Json).PSObject.Properties | ForEach-Object { $cache[$_.Name] = $_.Value } } catch { }
    }
    $keep = @{}
    foreach ($f in ($dumps | Sort-Object LastWriteTime -Descending | Select-Object -First 10)) {
      $key = "$($f.Name)|$($f.Length)"
      $c = $cache[$key]
      if (-not $c) {
        $r = [MonDump]::Analyze($f.FullName)
        $c = [pscustomobject]@{ code = ('0x{0:x8}' -f $r.Code); p1 = ('0x{0:x}' -f $r.P1); error = $r.Error; culprit = ""; how = ""
                                stack = (@($r.Stack | Where-Object { $CoreModules -notcontains $_.ToLower() } | Select-Object -First 4) -join ',') }
        if (-not $r.Error) {
          $cu = Get-BsodCulprit $r
          if ($cu) { $c.culprit = $cu.module; $c.how = $cu.how }
        }
      }
      $keep[$key] = $c
      $dd = if ($c.culprit) { Get-DriverDetails $c.culprit } else { @{} }
      $lab = 'code="{0}",p1="{1}",culprit="{2}",how="{3}",company="{4}",description="{5}",version="{6}",driver_date="{7}",device="{8}",stack="{9}",error="{10}",dump="{11}"' -f `
             (Esc $c.code), (Esc $c.p1), (Esc $c.culprit), (Esc $c.how), (Esc $dd.company), (Esc $dd.description), (Esc $dd.version),
             (Esc $dd.date), (Esc $dd.device), (Esc $c.stack), (Esc $c.error), (Esc $f.Name)
      $lines.Add("monitoring_bugcheck_crash{$lab} $(Epoch $f.LastWriteTime)")
    }
    try { $keep | ConvertTo-Json -Depth 3 | Set-Content -Encoding UTF8 $cacheFile } catch { }
  }
} catch {
  $lines.Add("monitoring_bugcheck_crash{code=`"`",p1=`"`",culprit=`"`",how=`"`",company=`"`",description=`"`",version=`"`",driver_date=`"`",device=`"`",stack=`"`",error=`"$(Esc $_.Exception.Message)`",dump=`"`"} 0")
}
try {
  # Windows Memory Diagnostic result (hub "Test the memory" fix), last 30 days
  $md = Get-WinEvent -FilterHashtable @{ LogName = "System"; ProviderName = "Microsoft-Windows-MemoryDiagnostics-Results"; StartTime = $since30 } -MaxEvents 1 -ErrorAction SilentlyContinue
  if ($md) {
    $res = if ([string]$md.Message -match 'no errors|keine Fehler') { "ok" } else { "errors" }
    $lines.Add("monitoring_memory_test_result{result=`"$res`"} $(Epoch $md.TimeCreated)")
  }
} catch { }
try {
  # Application Error 1000: [0] app, [3] faulting module, [6] exception code. 1002 = app hang.
  $ac = @(Get-WinEvent -FilterHashtable @{ LogName = "Application"; Id = 1000, 1002; StartTime = $since30 } -MaxEvents 3000 -ErrorAction SilentlyContinue |
          Where-Object { $_.ProviderName -in "Application Error", "Application Hang" })
  $ac | ForEach-Object {
    $p = $_.Properties
    if ($_.Id -eq 1000) { [pscustomobject]@{ app = [string]$p[0].Value; module = [string]$p[3].Value; code = [string]$p[6].Value; kind = "crash"; time = $_.TimeCreated } }
    else { [pscustomobject]@{ app = [string]$p[0].Value; module = ""; code = ""; kind = "hang"; time = $_.TimeCreated } }
  } | Group-Object kind, app, module | Sort-Object Count -Descending | Select-Object -First 12 | ForEach-Object {
    $g = $_.Group[0]
    $last = ($_.Group | Sort-Object time -Descending | Select-Object -First 1).time
    $lab = "kind=`"$($g.kind)`",app=`"$(Esc $g.app)`",module=`"$(Esc $g.module)`",code=`"$(Esc $g.code)`""
    $lines.Add("monitoring_app_crash_30d{$lab} $($_.Count)")
    $lines.Add("monitoring_app_crash_last_timestamp_seconds{$lab} $(Epoch $last)")
  }
} catch { }

# ---- Boot and logon timing (agent 1.4.0) ----
# Diagnostics-Performance 100 = boot time; 101-110 = what slowed it (app, driver, service, device...).
try {
  $dp = "Microsoft-Windows-Diagnostics-Performance/Operational"
  $boots = @(Get-WinEvent -FilterHashtable @{ LogName = $dp; Id = 100; StartTime = $since30 } -MaxEvents 60 -ErrorAction SilentlyContinue)
  if ($boots.Count) {
    $x = [xml]$boots[0].ToXml()
    $d = @{}; foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
    $lines.Add("monitoring_boot_seconds{phase=`"total`"} $([math]::Round([double]$d['BootTime'] / 1000, 1))")
    if ($d['MainPathBootTime']) { $lines.Add("monitoring_boot_seconds{phase=`"to_desktop`"} $([math]::Round([double]$d['MainPathBootTime'] / 1000, 1))") }
    if ($d['BootPostBootTime']) { $lines.Add("monitoring_boot_seconds{phase=`"after_desktop`"} $([math]::Round([double]$d['BootPostBootTime'] / 1000, 1))") }
    $lines.Add("monitoring_boot_last_timestamp_seconds $(Epoch $boots[0].TimeCreated)")
    $avg = ($boots | ForEach-Object { $xx = [xml]$_.ToXml(); [double](($xx.Event.EventData.Data | Where-Object Name -eq 'BootTime').'#text') } | Measure-Object -Average).Average
    $lines.Add("monitoring_boot_seconds_avg30d $([math]::Round($avg / 1000, 1))")
  }
  $kinds = @{ 101 = "app"; 102 = "driver"; 103 = "service"; 106 = "background task"; 107 = "app"; 108 = "app"; 109 = "device"; 110 = "app" }
  Get-WinEvent -FilterHashtable @{ LogName = $dp; Id = 101, 102, 103, 106, 107, 108, 109, 110; StartTime = $since30 } -MaxEvents 300 -ErrorAction SilentlyContinue | ForEach-Object {
    $xx = [xml]$_.ToXml(); $dd = @{}; foreach ($n in $xx.Event.EventData.Data) { $dd[$n.Name] = $n.'#text' }
    $name = if ($dd['FriendlyName']) { $dd['FriendlyName'] } elseif ($dd['Name']) { $dd['Name'] } else { $dd['FileName'] }
    [pscustomobject]@{ kind = $kinds[[int]$_.Id]; name = [string]$name; ms = [double]$dd['DegradationTime'] }
  } | Where-Object { $_.name -and $_.ms -gt 0 } | Group-Object kind, name | ForEach-Object {
    [pscustomobject]@{ kind = $_.Group[0].kind; name = $_.Group[0].name; ms = ($_.Group | Measure-Object ms -Maximum).Maximum; n = $_.Count }
  } | Sort-Object ms -Descending | Select-Object -First 8 | ForEach-Object {
    $lines.Add("monitoring_boot_slowed_by_seconds{kind=`"$($_.kind)`",name=`"$(Esc $_.name)`"} $([math]::Round($_.ms / 1000, 1))")
  }
} catch { }
try {
  # Group Policy 8000 = computer policy at startup, 8001 = user policy at logon (seconds)
  foreach ($gp in @(@{ id = 8000; scope = "computer" }, @{ id = 8001; scope = "user" })) {
    $e = Get-WinEvent -FilterHashtable @{ LogName = "Microsoft-Windows-GroupPolicy/Operational"; Id = $gp.id; StartTime = $since30 } -MaxEvents 1 -ErrorAction SilentlyContinue
    if ($e) { $lines.Add("monitoring_group_policy_seconds{scope=`"$($gp.scope)`"} $([int]$e.Properties[0].Value)") }
  }
} catch { }

# ---- Staff "Report a PC problem" (agent 1.4.1): requests left by Report-Problem.ps1, last 2 days ----
$helpDir = "C:\ProgramData\monitoring\help"
if (Test-Path $helpDir) {
  Get-ChildItem "$helpDir\*.json" -ErrorAction SilentlyContinue | ForEach-Object {
    if ($_.LastWriteTime -lt (Get-Date).AddDays(-2)) { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue; return }
    try {
      $r = Get-Content -Raw -LiteralPath $_.FullName | ConvertFrom-Json
      $lines.Add("monitoring_help_request_timestamp_seconds{id=`"$(Esc $_.BaseName)`",user=`"$(Esc $r.user)`",problem=`"$(Esc $r.problem)`",text=`"$(Esc $r.text)`"} $(Epoch $_.LastWriteTime)")
    } catch { }
  }
}

$lines.Add("monitoring_events_timestamp_seconds $(Epoch (Get-Date))")
$tmp = Join-Path $OutDir "events.prom.tmp"
# One line per series: windows_exporter rejects the WHOLE file if a series appears twice
# (e.g. an app listed twice in Add/Remove Programs, or antivirus registered twice).
$seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
$clean = foreach ($ln in $lines) {
  $i = $ln.LastIndexOf(' ')
  if ($i -lt 1 -or $ln -match "[\x00-\x1f]") { continue }
  if ($seen.Add($ln.Substring(0, $i))) { $ln }
}
[IO.File]::WriteAllText($tmp, ((@($clean) -join "`n") + "`n"), (New-Object System.Text.UTF8Encoding($false)))
Move-Item -Force $tmp (Join-Path $OutDir "events.prom")
