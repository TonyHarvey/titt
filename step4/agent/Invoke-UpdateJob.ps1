<#
  Runs a Windows Update job as SYSTEM (started by the monitoring hub through a
  one-off scheduled task, because the Windows Update API refuses remote sessions).
  Progress is written to C:\ProgramData\monitoring\jobs\<JobId>.json for the hub to read.
#>
param(
  [Parameter(Mandatory = $true)][string]$JobId,
  [ValidateSet("Scan", "Install")][string]$Mode = "Scan",
  [ValidateSet("Security", "All")][string]$Scope = "Security",
  [ValidateSet("Never", "IfRequired")][string]$Reboot = "Never",
  [string]$RequestedBy = "hub"
)
$ErrorActionPreference = "Stop"
$dir = "C:\ProgramData\monitoring\jobs"
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$file = Join-Path $dir "$JobId.json"
$status = [ordered]@{ job = $JobId; mode = $Mode; scope = $Scope; reboot = $Reboot; requested_by = $RequestedBy
  computer = $env:COMPUTERNAME; state = "running"; step = "searching"; started = (Get-Date).ToString("s")
  updates = @(); reboot_required = $false; error = $null; finished = $null }
function Save { $status | ConvertTo-Json -Depth 5 | Set-Content -Path $file -Encoding UTF8 }
Save
try {
  $session  = New-Object -ComObject Microsoft.Update.Session
  $searcher = $session.CreateUpdateSearcher()
  $result   = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
  $wanted = @()
  foreach ($u in $result.Updates) {
    $cats = @($u.Categories | ForEach-Object { $_.Name })
    $isSecurity = ($cats -contains "Security Updates") -or ($cats -contains "Critical Updates") -or
                  ($u.Title -match "Cumulative Update|Malicious Software Removal|Defender|\.NET Framework")
    $isDriverOrOptional = ($cats -contains "Drivers") -or ($u.BrowseOnly)
    if ($isDriverOrOptional) { continue }
    # Never install an OS upgrade offer (e.g. "Windows Server 2025", feature updates) from here.
    $isOsUpgrade = ($cats -contains "Upgrades") -or ($u.Title -match "^Windows (Server )?\d{4}$|Feature update|Windows 11, version|Upgrade to Windows")
    if ($isOsUpgrade) { continue }
    if ($Scope -eq "All" -or $isSecurity) { $wanted += $u }
  }
  $status.updates = @($wanted | ForEach-Object { @{ title = $_.Title; kb = ($_.KBArticleIDs -join ","); result = "pending" } })
  if ($Mode -eq "Scan" -or $wanted.Count -eq 0) {
    $status.state = "done"; $status.step = if ($wanted.Count) { "scan complete" } else { "nothing to install" }
  } else {
    $coll = New-Object -ComObject Microsoft.Update.UpdateColl
    foreach ($u in $wanted) { if (-not $u.EulaAccepted) { $u.AcceptEula() }; [void]$coll.Add($u) }
    $status.step = "downloading $($coll.Count) updates"; Save
    $dl = $session.CreateUpdateDownloader(); $dl.Updates = $coll; [void]$dl.Download()
    $status.step = "installing $($coll.Count) updates"; Save
    $inst = $session.CreateUpdateInstaller(); $inst.Updates = $coll
    $res = $inst.Install()
    $codes = @{ 0 = "not started"; 1 = "in progress"; 2 = "succeeded"; 3 = "succeeded with errors"; 4 = "failed"; 5 = "aborted" }
    for ($i = 0; $i -lt $coll.Count; $i++) {
      $status.updates[$i].result = $codes[[int]$res.GetUpdateResult($i).ResultCode]
    }
    $status.reboot_required = [bool]$res.RebootRequired
    $status.state = "done"; $status.step = "install finished: " + $codes[[int]$res.ResultCode]
  }
} catch {
  $status.state = "failed"; $status.error = "$_"
}
$status.finished = (Get-Date).ToString("s")
Save
# remove the one-off task that started this job
Unregister-ScheduledTask -TaskName "Monitoring update job $JobId" -Confirm:$false -ErrorAction SilentlyContinue
# refresh the inventory so the hub sees the new patch level
Start-ScheduledTask -TaskName "Monitoring inventory" -ErrorAction SilentlyContinue
if ($status.state -eq "done" -and $Mode -eq "Install" -and $Reboot -eq "IfRequired" -and $status.reboot_required) {
  $status.step += "; restarting in 2 minutes"; Save
  shutdown.exe /r /t 120 /c "Restart after updates (monitoring hub job $JobId, requested by $RequestedBy)"
}
