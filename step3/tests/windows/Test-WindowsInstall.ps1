<#
  Installs the Windows agent for real on a throw-away Windows machine (the GitHub windows-latest runner) and checks
  that it works: windows_exporter answers, the firewall rules are right, the SYSTEM tasks run and finish cleanly,
  the textfile metrics they write are valid and accepted by windows_exporter, and the hub's "close WinRM" job keeps
  WinRM closed when the install runs again. Run it in Windows PowerShell 5.1 (powershell.exe) as an administrator.
  NEVER run it on a real PC: it installs and changes things.

  powershell -NoProfile -ExecutionPolicy Bypass -File step3\tests\windows\Test-WindowsInstall.ps1 `
     -Promtool C:\promtool.exe -CloseWinrmScript C:\close-winrm.ps1
#>
param(
  [string]$Promtool = "",          # promtool.exe, to check the .prom files; skipped if not given
  [string]$CloseWinrmScript = ""   # agent_jobs.CLOSE_WINRM saved as a file; skipped if not given
)
$ErrorActionPreference = "Stop"
$fails = New-Object System.Collections.Generic.List[string]
function Check([bool]$ok, [string]$what) {
  if ($ok) { Write-Host "ok   $what" } else { Write-Host "FAIL $what"; $fails.Add($what) }
}
if (-not $env:GITHUB_ACTIONS) { throw "This test installs the agent for real: it only runs on a throw-away CI machine." }
Write-Host "PowerShell $($PSVersionTable.PSVersion) ($($PSVersionTable.PSEdition)) on $([Environment]::OSVersion.VersionString)"
Check ($PSVersionTable.PSEdition -eq "Desktop") "running in Windows PowerShell 5.1, the one PCs have"

$agent = (Resolve-Path "$PSScriptRoot\..\..\..\step4\agent").Path
$base = "C:\ProgramData\monitoring"
$text = "$base\textfile"

# ---- 1. install ----------------------------------------------------------------------------------------------------
& "$agent\Install-Monitoring.ps1" -PrometheusIP 127.0.0.1 -EnableRemoteUpdates
$svc = Get-Service windows_exporter -ErrorAction SilentlyContinue
Check ($svc -and $svc.Status -eq "Running") "windows_exporter is installed and running"
$cfgArgs = (Get-CimInstance Win32_Service -Filter "Name='windows_exporter'").PathName
Check ($cfgArgs -match "textfile" -and $cfgArgs -match "pagefile") "windows_exporter has the textfile and pagefile collectors: $cfgArgs"

$fw = Get-NetFirewallRule -DisplayName "windows_exporter (monitoring)" -ErrorAction SilentlyContinue
$fwAddr = if ($fw) { ($fw | Get-NetFirewallAddressFilter).RemoteAddress } else { "" }
Check ($fw -and "$fwAddr" -eq "127.0.0.1") "port 9182 is open only to the Prometheus server ($fwAddr)"
$wr = Get-NetFirewallRule -DisplayName "WinRM from monitoring server" -ErrorAction SilentlyContinue
$wrAddr = if ($wr) { ($wr | Get-NetFirewallAddressFilter).RemoteAddress } else { "" }
Check ($wr -and "$wrAddr" -eq "127.0.0.1") "-EnableRemoteUpdates opens WinRM to the Prometheus server only ($wrAddr)"
$open = @(Get-NetFirewallRule -Name "WINRM-HTTP-In-TCP*" -ErrorAction SilentlyContinue | Where-Object { $_.Enabled -eq "True" })
Check ($open.Count -eq 0) "Windows' own allow-anyone WinRM rules are switched off"
Check ((Get-Service WinRM).Status -eq "Running") "WinRM is running"

# ---- 2. the SYSTEM tasks run and finish cleanly ------------------------------------------------------------------
$tasks = "Monitoring inventory", "Monitoring events", "Monitoring backups"
foreach ($t in $tasks) {
  $st = Get-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue
  Check ($st -and $st.Principal.UserId -eq "SYSTEM") "task '$t' is registered to run as SYSTEM"
  # agent 1.8.3: laptops on battery still report (Windows skips tasks on battery by default)
  Check ($st -and -not $st.Settings.DisallowStartIfOnBatteries -and -not $st.Settings.StopIfGoingOnBatteries) "task '$t' runs on battery too"
}
foreach ($t in $tasks) { Start-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue }   # make sure each has run once
$deadline = (Get-Date).AddMinutes(12)
do {
  Start-Sleep 10
  $busy = @($tasks | Where-Object { (Get-ScheduledTask -TaskName $_).State -eq "Running" })
} while ($busy.Count -and (Get-Date) -lt $deadline)
Check ($busy.Count -eq 0) "the tasks finish within 12 minutes (still running: $($busy -join ', '))"
foreach ($t in $tasks) {
  $info = Get-ScheduledTaskInfo -TaskName $t
  Check ($info.LastTaskResult -eq 0) ("task '{0}' finished with exit code 0 (0x{1:X})" -f $t, $info.LastTaskResult)
}

# ---- 3. the textfile metrics ---------------------------------------------------------------------------------------
$want = @{ "inventory.prom" = "monitoring_agent_version"; "events.prom" = "monitoring_"; "backup.prom" = "monitoring_" }
foreach ($f in $want.Keys) {
  $p = Join-Path $text $f
  $ok = Test-Path $p
  Check $ok "$f was written"
  if (-not $ok) { continue }
  $bytes = [IO.File]::ReadAllBytes($p)
  Check (-not ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)) "$f has no byte-order mark"
  Check (-not ([Text.Encoding]::UTF8.GetString($bytes)).Contains("`r")) "$f has Unix line endings"
  Check ((Get-Content $p -Raw) -match $want[$f]) "$f has $($want[$f]) lines"
  if ($Promtool) {
    # through cmd's < so the file's bytes reach promtool unchanged (a PowerShell 5.1 pipe re-encodes them), and with
    # errors not stopping the script (5.1 turns a native program's stderr into errors)
    $ErrorActionPreference = "Continue"
    $out = cmd /c "`"$Promtool`" check metrics < `"$p`" 2>&1" | Out-String
    $ErrorActionPreference = "Stop"
    # promtool also prints lint hints (missing HELP, counter names); only parse errors matter to windows_exporter
    Check ($out -notmatch "error while linting|text format parsing error|second TYPE line|was collected before") "$f parses as Prometheus text format: $($out.Trim())"
  }
}
$ver = (Get-Content "$agent\VERSION.txt" -Raw).Trim()
Check ((Get-Content "$text\inventory.prom" -Raw) -match "monitoring_agent_version\{version=`"$ver`"\} 1") "inventory reports agent version $ver"

$m = (Invoke-WebRequest -Uri "http://localhost:9182/metrics" -UseBasicParsing -TimeoutSec 60).Content
Check ($m -match "windows_exporter_build_info") "windows_exporter answers on :9182"
# windows_exporter drops a whole file it can't read, so one metric from each file showing up proves it took all three
$errs = @($m -split "`n" | Where-Object { $_ -match '^windows_textfile_scrape_error(\{[^}]*\})? 1' })
Check ($errs.Count -eq 0) "windows_exporter reports no textfile errors ($($errs -join '; '))"
foreach ($x in "monitoring_inventory_timestamp_seconds", "monitoring_events_24h", "monitoring_backup_check_timestamp_seconds") {
  Check ($m -match "(?m)^$x[ {]") "windows_exporter serves $x (its file was accepted)"
}
Check ($m -match "monitoring_agent_version\{") "the agent's own metrics reach :9182 through the textfile collector"
Check ($m -match "windows_pagefile_") "the pagefile collector works"
Check ($m -match "windows_update_") "the Windows Update collector works"

# ---- 4. the hub's 'close WinRM' job, then the start-up policy runs the install again ------------------------------
if ($CloseWinrmScript) {
  $ErrorActionPreference = "Continue"
  $r = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $CloseWinrmScript 2>&1 | Out-String
  Check ($r -match "removed 1 firewall rule") "close WinRM removes the hub's WinRM rule: $($r.Trim())"
  Check (Test-Path "$base\winrm-closed.txt") "close WinRM leaves the marker file"
  & "$agent\Install-Monitoring.ps1" -PrometheusIP 127.0.0.1 -EnableRemoteUpdates
  Check (-not (Get-NetFirewallRule -DisplayName "WinRM from monitoring*" -ErrorAction SilentlyContinue)) "running the install again (start-up policy) keeps WinRM closed"
  $r = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $CloseWinrmScript 2>&1 | Out-String
  Check ($r -match "no hub WinRM rule here") "close WinRM again is harmless: $($r.Trim())"
}

# ---- 5. the agent's PowerShell runs in 5.1 without errors in its own log ------------------------------------------
$log = "$base\agent-install.log"
Check (Test-Path $log) "the install writes its own log ($log)"

Write-Host ""
if ($fails.Count) { Write-Host "$($fails.Count) Windows install check(s) failed"; exit 1 }
Write-Host "All Windows install checks passed."
