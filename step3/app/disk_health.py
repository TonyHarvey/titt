"""Disk health check (read-only) and file-system repair (scheduled for the next restart)."""
import re

import actions as A

VOLUME_RE = re.compile(r"^[A-Z]:$")

# Read-only. Prints a human summary that starts with a VERDICT line.
CHECK_SCRIPT = r"""$ErrorActionPreference = 'Continue'
$since = (Get-Date).AddDays(-30)
$replace = @(); $watch = @(); $repair = @(); $out = @()

$out += "PHYSICAL DISKS"
foreach ($d in @(Get-PhysicalDisk -ErrorAction SilentlyContinue)) {
  $r = $d | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue
  $size = [math]::Round($d.Size / 1GB)
  $bits = @("health $($d.HealthStatus)", "status $($d.OperationalStatus -join '/')")
  if ($r) {
    if ($null -ne $r.Temperature -and $r.Temperature -gt 0) { $bits += "temp $($r.Temperature)C" }
    if ($null -ne $r.Wear) { $bits += "wear $($r.Wear)%" }
    if ($null -ne $r.PowerOnHours) { $bits += "powered on $([math]::Round($r.PowerOnHours / 24 / 365, 1)) years" }
    foreach ($k in 'ReadErrorsUncorrected', 'WriteErrorsUncorrected', 'ReadErrorsTotal', 'WriteErrorsTotal') {
      if ($null -ne $r.$k) { $bits += "$k $($r.$k)" } }
    if (($r.ReadErrorsUncorrected + $r.WriteErrorsUncorrected) -gt 0) { $replace += "$($d.FriendlyName) has uncorrectable read/write errors" }
    if ($r.Wear -ge 90) { $replace += "$($d.FriendlyName) is $($r.Wear)% worn out" }
    elseif ($r.Wear -ge 75) { $watch += "$($d.FriendlyName) is $($r.Wear)% worn" }
    if ($r.Temperature -ge 60) { $watch += "$($d.FriendlyName) runs hot ($($r.Temperature)C)" }
  }
  if ("$($d.HealthStatus)" -ne 'Healthy') { $replace += "Windows reports $($d.FriendlyName) as $($d.HealthStatus)" }
  $out += "  Disk $($d.DeviceId): $($d.FriendlyName) ($($d.MediaType), $size GB, $($d.BusType)): $($bits -join ', ')"
}
$pred = @(Get-CimInstance -Namespace root\wmi -ClassName MSStorageDriver_FailurePredictStatus -ErrorAction SilentlyContinue)
if ($pred | Where-Object PredictFailure) { $replace += "the disk's own SMART self-test predicts it will fail" }
$out += "  SMART failure prediction: " + $(if (-not $pred) { 'not available (RAID/virtual or NVMe without SMART via WMI)' } elseif ($pred | Where-Object PredictFailure) { 'FAILURE PREDICTED' } else { 'OK' })

$out += ""; $out += "EVENT LOG, LAST 30 DAYS"
$ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'disk', 'Microsoft-Windows-Ntfs', 'Ntfs', 'volmgr', 'storahci', 'stornvme', 'iaStorAC', 'iaStorA'; Level = 1, 2, 3; StartTime = $since } -MaxEvents 2000 -ErrorAction SilentlyContinue)
$bad = @($ev | Where-Object { $_.ProviderName -eq 'disk' -and $_.Id -eq 7 })
$io = @($ev | Where-Object { $_.ProviderName -eq 'disk' -and $_.Id -in 11, 51, 153 })
$fs = @($ev | Where-Object { $_.ProviderName -match 'Ntfs' })
if ($bad.Count) { $replace += "$($bad.Count) bad-block errors (disk event 7)" }
if ($io.Count -ge 20) { $replace += "$($io.Count) disk I/O errors/retries (events 11/51/153)" }
elseif ($io.Count) { $watch += "$($io.Count) disk I/O errors/retries (events 11/51/153): often a loose cable or failing disk" }
if ($fs.Count) { $repair += "$($fs.Count) NTFS file-system errors" }
if (-not $ev) { $out += "  No disk or file-system warnings." }
$ev | Group-Object ProviderName, Id | Sort-Object Count -Descending | Select-Object -First 8 | ForEach-Object {
  $e = $_.Group[0]; $msg = ($e.Message -split "`r?`n")[0]; if ($msg.Length -gt 160) { $msg = $msg.Substring(0, 160) + '...' }
  $out += "  $($_.Count) x $($e.ProviderName) $($e.Id), last $($e.TimeCreated.ToString('dd MMM HH:mm')): $msg"
}

$out += ""; $out += "VOLUMES (online scan, read-only)"
foreach ($v in @(Get-Volume -ErrorAction SilentlyContinue | Where-Object { $_.DriveLetter -and $_.DriveType -eq 'Fixed' -and $_.FileSystemType -eq 'NTFS' })) {
  $scan = try { Repair-Volume -DriveLetter $v.DriveLetter -Scan -ErrorAction Stop } catch { "scan failed: $($_.Exception.Message)" }
  if ("$scan" -notmatch 'NoErrorsFound' -or "$($v.HealthStatus)" -ne 'Healthy') { $repair += "drive $($v.DriveLetter): scan result '$scan', health $($v.HealthStatus)" }
  $out += "  $($v.DriveLetter): $([math]::Round($v.Size / 1GB)) GB, health $($v.HealthStatus), scan: $scan"
}

if ($replace) {
  $verdict = "VERDICT: REPLACE THE DISK. " + ($replace -join '; ') + "."
  $todo = "1. Check the last backup of this machine worked, or copy important data off now.`n2. Replace the disk (or the machine) soon; don't run a deep chkdsk /r on it, that stresses a failing disk.`n3. File-system repair is blocked on this machine until the disk is replaced."
} elseif ($repair) {
  $verdict = "VERDICT: REPAIR THE FILE SYSTEM. The hardware looks OK, but " + ($repair -join '; ') + "."
  $todo = "1. Press 'Repair disk errors' for the affected drive: it runs chkdsk /f at the next restart (03:00 tonight).`n2. Run this check again tomorrow. If errors come back, treat it as a failing disk."
} elseif ($watch) {
  $verdict = "VERDICT: KEEP AN EYE ON IT. " + ($watch -join '; ') + "."
  $todo = "1. Make sure this machine is backed up.`n2. Reseat or replace the disk's data cable (desktops), update the storage driver/firmware.`n3. Run this check again in a week; if the numbers grow, replace the disk."
} else {
  $verdict = "VERDICT: HEALTHY. No signs of disk or file-system problems now."
  $todo = "Nothing to do. If an alert fired, it was a one-off (for example a power cut during a write)."
}
$verdict; ""; "WHAT TO DO"; $todo; ""; $out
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
