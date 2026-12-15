<#
  Hourly health checks for windows_exporter's textfile collector: backups, Hyper-V
  checkpoints, clock offset from the domain controller, AD replication (DCs) and
  physical disk health (Windows' verdict, SMART failure prediction, SSD wear).
  Runs hourly as SYSTEM (scheduled task "Monitoring backups").

  Acronis: reads Acronis entries in the Application event log. Acronis only writes
  them when the backup plan option "Windows event log" is switched on
  (Backup plan > Backup options > Windows event log > log all events, or at least
  errors + information). Until then the hub shows "backup status unknown".
  Windows Server Backup: read from its own log if the feature is used.
#>
param([string]$OutDir = "C:\ProgramData\monitoring\textfile")
$ErrorActionPreference = "Continue"
$lines = New-Object System.Collections.Generic.List[string]
$since = (Get-Date).AddDays(-8)
function Epoch($dt) { return ([DateTimeOffset]([datetime]$dt)).ToUnixTimeSeconds() }
function Esc([string]$s) {
  if ($null -eq $s) { return "" }
  $s = ($s -replace '\s+', ' ').Trim()
  if ($s.Length -gt 160) { $s = $s.Substring(0, 160) + "..." }
  return ($s -replace '\\', '\\' -replace '"', '\"')
}

# ---- Acronis --------------------------------------------------------------
if (Get-Service -Name 'aakore', 'MMS' -ErrorAction SilentlyContinue) {
  $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; StartTime = $since } -MaxEvents 20000 -ErrorAction SilentlyContinue |
          Where-Object { $_.ProviderName -like '*Acronis*' })
  $ok  = $ev | Where-Object { $_.Level -eq 4 -and $_.Message -match 'succe|complet' -and $_.Message -notmatch 'fail|error' } |
         Sort-Object TimeCreated -Descending | Select-Object -First 1
  $bad = $ev | Where-Object { $_.Level -in 1, 2 } | Sort-Object TimeCreated -Descending | Select-Object -First 1
  $lines.Add('monitoring_backup_agent_installed{product="acronis"} 1')
  $lines.Add("monitoring_backup_events_8d{product=`"acronis`"} $($ev.Count)")
  $lines.Add("monitoring_backup_last_success_timestamp_seconds{product=`"acronis`"} $(if ($ok) { Epoch $ok.TimeCreated } else { 0 })")
  if ($bad) {
    $lines.Add("monitoring_backup_last_failure_timestamp_seconds{product=`"acronis`",message=`"$(Esc ($bad.Message -split "`n")[0])`"} $(Epoch $bad.TimeCreated)")
  }
}

# ---- Windows Server Backup -------------------------------------------------
$wsb = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Backup'; StartTime = $since } -ErrorAction SilentlyContinue)
if ($wsb.Count) {
  $failIds = 5, 8, 9, 17, 22, 49, 50, 52, 100, 517, 518, 521, 527, 528, 544, 545, 546, 561, 564, 612
  $ok  = $wsb | Where-Object { $_.Id -eq 4 } | Sort-Object TimeCreated -Descending | Select-Object -First 1
  $bad = $wsb | Where-Object { $_.Id -in $failIds } | Sort-Object TimeCreated -Descending | Select-Object -First 1
  $lines.Add('monitoring_backup_agent_installed{product="windows-server-backup"} 1')
  $lines.Add("monitoring_backup_events_8d{product=`"windows-server-backup`"} $($wsb.Count)")
  $lines.Add("monitoring_backup_last_success_timestamp_seconds{product=`"windows-server-backup`"} $(if ($ok) { Epoch $ok.TimeCreated } else { 0 })")
  if ($bad) {
    $lines.Add("monitoring_backup_last_failure_timestamp_seconds{product=`"windows-server-backup`",message=`"$(Esc ($bad.Message -split "`n")[0])`"} $(Epoch $bad.TimeCreated)")
  }
}

# ---- Hyper-V checkpoints (hosts only) ---------------------------------------
if (Get-Command Get-VM -ErrorAction SilentlyContinue) {
  foreach ($vm in @(Get-VM -ErrorAction SilentlyContinue)) {
    $cps = @(Get-VMSnapshot -VM $vm -ErrorAction SilentlyContinue)
    $lines.Add("monitoring_vm_checkpoints{vm=`"$(Esc $vm.Name)`"} $($cps.Count)")
    foreach ($na in @(Get-VMNetworkAdapter -VM $vm -ErrorAction SilentlyContinue)) {
      if ($na.MacAddress -and $na.MacAddress -ne '000000000000') {
        $mac = ($na.MacAddress -replace '(..)(?!$)', '$1:').ToUpper()
        $lines.Add("monitoring_vm_nic_info{vm=`"$(Esc $vm.Name)`",mac=`"$mac`"} 1")
      }
    }
    if ($cps.Count) {
      $oldest = $cps | Sort-Object CreationTime | Select-Object -First 1
      $lines.Add("monitoring_vm_checkpoint_oldest_timestamp_seconds{vm=`"$(Esc $vm.Name)`",checkpoint=`"$(Esc $oldest.Name)`"} $(Epoch $oldest.CreationTime)")
    }
  }
}

# ---- clock offset from a domain controller (skipped on the DC it picks) ----
try {
  $dom = (Get-CimInstance Win32_ComputerSystem).Domain
  $dc = (nltest /dsgetdc:$dom 2>$null | Select-String 'DC: \\\\([^.\s]+)').Matches.Groups[1].Value
  if ($dc -and $dc -ne $env:COMPUTERNAME) {
    $l = (w32tm /stripchart /computer:$dc /samples:1 /dataonly 2>$null) | Select-Object -Last 1
    if ($l -match ',\s*([+-]?\d+(\.\d+)?)s') { $lines.Add("monitoring_time_offset_seconds{reference=`"$(Esc $dc)`"} $($Matches[1])") }
  }
} catch { }

# ---- AD replication (domain controllers only) ----------------------------
if (Get-Service NTDS -ErrorAction SilentlyContinue) {
  try {
    foreach ($m in @(Get-ADReplicationPartnerMetadata -Target $env:COMPUTERNAME -ErrorAction Stop)) {
      $partner = Esc ((($m.Partner -split ',')[1]) -replace 'CN=', '')
      if ($m.LastReplicationSuccess) { $lines.Add("monitoring_ad_replication_last_success_timestamp_seconds{partner=`"$partner`"} $(Epoch $m.LastReplicationSuccess)") }
      $lines.Add("monitoring_ad_replication_consecutive_failures{partner=`"$partner`"} $([int]$m.ConsecutiveReplicationFailures)")
    }
  } catch { }
}

# ---- physical disk health: Windows' own verdict, SMART prediction, SSD wear ----
try {
  foreach ($d in @(Get-PhysicalDisk -ErrorAction Stop)) {
    $name = Esc "$($d.FriendlyName) #$($d.DeviceId)"
    $st = Esc "$($d.HealthStatus) / $(@($d.OperationalStatus) -join ',')"
    $ok = [int]("$($d.HealthStatus)" -eq 'Healthy')
    $lines.Add("monitoring_physical_disk_healthy{disk=`"$name`",media=`"$($d.MediaType)`",bus=`"$($d.BusType)`",status=`"$st`"} $ok")
    try {
      $r = $d | Get-StorageReliabilityCounter -ErrorAction Stop
      if ($null -ne $r.Wear) { $lines.Add("monitoring_physical_disk_wear_percent{disk=`"$name`"} $([int]$r.Wear)") }
      if ($r.Temperature -gt 0) { $lines.Add("monitoring_physical_disk_temperature_celsius{disk=`"$name`"} $([int]$r.Temperature)") }
      # agent 1.4.0: error counters (lifetime totals; the hub alerts when they grow)
      foreach ($k in "ReadErrorsUncorrected", "WriteErrorsUncorrected", "ReadErrorsTotal", "WriteErrorsTotal") {
        if ($null -ne $r.$k) { $lines.Add("monitoring_physical_disk_errors{disk=`"$name`",type=`"$k`"} $([int64]$r.$k)") }
      }
      if ($r.PowerOnHours -gt 0) { $lines.Add("monitoring_physical_disk_power_on_hours{disk=`"$name`"} $([int64]$r.PowerOnHours)") }
    } catch { }
  }
} catch { }
try {
  foreach ($p in @(Get-CimInstance -Namespace root\wmi -ClassName MSStorageDriver_FailurePredictStatus -ErrorAction Stop)) {
    $lines.Add("monitoring_disk_smart_predict_failure{drive=`"$(Esc $p.InstanceName)`"} $([int][bool]$p.PredictFailure)")
  }
} catch { }

$lines.Add("monitoring_backup_check_timestamp_seconds $(Epoch (Get-Date))")
$tmp = Join-Path $OutDir "backup.prom.tmp"
# One line per series: windows_exporter rejects the WHOLE file if a series appears twice
# (e.g. an app listed twice in Add/Remove Programs, or antivirus registered twice).
$seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
$clean = foreach ($ln in $lines) {
  $i = $ln.LastIndexOf(' ')
  if ($i -lt 1 -or $ln -match "[\x00-\x1f]") { continue }
  if ($seen.Add($ln.Substring(0, $i))) { $ln }
}
[IO.File]::WriteAllText($tmp, ((@($clean) -join "`n") + "`n"), (New-Object System.Text.UTF8Encoding($false)))
Move-Item -Force $tmp (Join-Path $OutDir "backup.prom")
