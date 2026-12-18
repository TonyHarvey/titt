<#
.SYNOPSIS
  Installs/updates monitoring on this Windows machine (run as Administrator, or via
  a Group Policy startup script). Safe to run again: it upgrades and re-applies settings.

  * windows_exporter 0.32.2 with the right collectors for this machine's role
  * firewall rule: port 9182 reachable ONLY from the site's Prometheus server
  * nightly inventory (software, roles, .NET, patches, reboot, Defender, firewall)
  * every 15 min: summary of important event log entries (errors, crashes, disk
    errors, failed logons, admin group changes, new services)
    written for windows_exporter's textfile collector

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File Install-Monitoring.ps1 -PrometheusIP 192.168.60.21
#>
param(
  [Parameter(Mandatory = $true)][string]$PrometheusIP,
  [string]$MsiPath = "",          # optional path to the MSI; default: next to this script, else downloaded
  [string]$Version = "0.32.2",
  [switch]$Force,                 # reinstall even if this version is already installed
  [switch]$EnableRemoteUpdates,   # allow the hub to run updates/restarts via WinRM (from PrometheusIP only)
  # job channel (agent 1.7.0): the PC fetches signed jobs from the hub over HTTPS instead of the hub using WinRM.
  # Customer > Agents > Job channel on the hub shows these. Once joined, later runs keep the agent up to date without them.
  [string]$HubUrl = "",
  [string]$HubPin = "",
  [string]$Customer = "",
  [string]$EnrollToken = ""
)
$ErrorActionPreference = "Stop"
$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw "Run this as an administrator: right-click PowerShell > Run as administrator (log in with an admin account if this user isn't one). Nothing was changed."
}
# Uninstalled from the hub (agent 1.5.1): the startup policy (runs as SYSTEM) leaves this PC alone. The hub's own Deploy
# and "Update the monitoring agent" delete the file first; an admin running this by hand, or -Force, reinstalls.
$removed = "C:\ProgramData\monitoring-uninstalled.txt"
if (Test-Path $removed) {
  if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -eq "S-1-5-18" -and -not $Force) {
    Write-Host "Skipped: the monitoring agent was uninstalled from this PC by the hub ($removed). Deploy from the hub to put it back."
    return
  }
  Remove-Item -Force $removed -ErrorAction SilentlyContinue
}
$base     = "C:\ProgramData\monitoring"
$textDir  = "$base\textfile"
New-Item -ItemType Directory -Force -Path $base, $textDir | Out-Null
try { Start-Transcript -Path "$base\agent-install.log" -Force | Out-Null } catch { }   # this script's own log (install.log is the MSI's)
Write-Host "Agent version: $(if (Test-Path "$PSScriptRoot\VERSION.txt") { (Get-Content "$PSScriptRoot\VERSION.txt" -Raw).Trim() } else { 'unknown' }) from $PSScriptRoot"

# ---- role detection -------------------------------------------------------
$os = Get-CimInstance Win32_OperatingSystem
$isServer = $os.ProductType -ne 1
$isHyperV = $null -ne (Get-Service vmms -ErrorAction SilentlyContinue)
# pagefile (agent 1.6.2): how full the page file is, the Windows version of swap
$collectors = "[defaults],update,process,textfile,pagefile"
if ($isHyperV) { $collectors += ",hyperv" }
# Temperature: only where Windows has ACPI thermal zones (most PCs and laptops, some servers, never VMs),
# so machines without them don't get a failing collector.
$hasThermal = $false
try { $hasThermal = @(Get-CimInstance -ClassName Win32_PerfFormattedData_Counters_ThermalZoneInformation -ErrorAction Stop).Count -gt 0 } catch { }
if ($hasThermal) { $collectors += ",thermalzone" }
Write-Host "Role: server=$isServer hyperv=$isHyperV  collectors=$collectors"

# ---- install / upgrade windows_exporter -----------------------------------
$exe = "C:\Program Files\windows_exporter\windows_exporter.exe"
$current = if (Test-Path $exe) { (Get-Item $exe).VersionInfo.ProductVersion } else { "" }
$marker = "$base\installed-collectors.txt"
# Re-check pending Windows updates hourly (offline, from Windows Update's own cache; the default is every 6 hours,
# which left the hub's update count stale after a server rebooted or Windows Update found new updates).
$extraFlags = "--collector.update.scrape-interval=1h"
$sameCollectors = (Test-Path $marker) -and ((Get-Content $marker -Raw).Trim() -eq "$collectors $extraFlags")
$needInstall = $Force -or -not ($current -like "$Version*") -or -not $sameCollectors
if ($needInstall) {
  # Find the MSI: -MsiPath, else next to this script (or its parent folder), else download
  if (-not $MsiPath) {
    $MsiPath = @("$PSScriptRoot\windows_exporter-$Version-amd64.msi",
                 "$PSScriptRoot\..\windows_exporter-$Version-amd64.msi") |
               Where-Object { Test-Path $_ } | Select-Object -First 1
  }
  $localMsi = "$base\windows_exporter-$Version-amd64.msi"
  if ($MsiPath) {
    if (-not (Test-Path $MsiPath)) {
      throw "MSI not found or not readable: $MsiPath  (check the path, and that this computer account can read the share)"
    }
    Copy-Item -Force $MsiPath $localMsi      # msiexec is unreliable from network paths
  } elseif (-not (Test-Path $localMsi)) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $url = "https://github.com/prometheus-community/windows_exporter/releases/download/v$Version/windows_exporter-$Version-amd64.msi"
    Write-Host "Downloading $url"
    Invoke-WebRequest -Uri $url -OutFile $localMsi -UseBasicParsing
  }
  if ((Get-Item $localMsi).Length -lt 1MB) { throw "$localMsi looks incomplete; delete it and try again" }
  Unblock-File $localMsi -ErrorAction SilentlyContinue
  $MsiPath = $localMsi
}
if ($needInstall) {
# Same version already installed: the MSI won't re-apply settings, so remove it first
if ($current -like "$Version*") {
  Write-Host "Reinstalling windows_exporter $current to apply collectors"
  Start-Process msiexec.exe -ArgumentList @("/x", "`"$MsiPath`"", "/qn", "/norestart") -Wait | Out-Null
}
$msiArgs = @("/i", "`"$MsiPath`"", "/qn", "/norestart",
          "ENABLED_COLLECTORS=`"$collectors`"",
          "TEXTFILE_DIRS=`"$textDir`"",
          "EXTRA_FLAGS=`"$extraFlags`"",
          "/l*v", "`"$base\install.log`"")
$p = Start-Process msiexec.exe -ArgumentList $msiArgs -Wait -PassThru
if ($p.ExitCode -notin 0, 3010) { throw "msiexec failed with $($p.ExitCode); see $base\install.log" }
Set-Content -Path $marker -Value "$collectors $extraFlags"
} else { Write-Host "windows_exporter $current already installed with the right collectors" }

# ---- firewall: only the Prometheus server may scrape ----------------------
Get-NetFirewallRule -DisplayName "windows_exporter*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
New-NetFirewallRule -DisplayName "windows_exporter (monitoring)" -Direction Inbound -Protocol TCP `
  -LocalPort 9182 -RemoteAddress $PrometheusIP -Action Allow -Profile Any | Out-Null

# ---- remote updates via WinRM (optional) ---------------------------------
Copy-Item -Force "$PSScriptRoot\Invoke-UpdateJob.ps1" "$base\Invoke-UpdateJob.ps1"
if ($EnableRemoteUpdates -and (Test-Path "$base\winrm-closed.txt")) {
  Write-Host "WinRM for the hub stays closed: this PC uses the job channel only ($base\winrm-closed.txt)"
} elseif ($EnableRemoteUpdates) {
  Enable-PSRemoting -Force -SkipNetworkProfileCheck | Out-Null
  Get-NetFirewallRule -DisplayName "WinRM from monitoring*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
  New-NetFirewallRule -DisplayName "WinRM from monitoring server" -Direction Inbound -Protocol TCP `
    -LocalPort 5985 -RemoteAddress $PrometheusIP -Action Allow -Profile Any | Out-Null
  # the built-in WinRM rules allow any address; restrict them
  Get-NetFirewallRule -Name "WINRM-HTTP-In-TCP*" -ErrorAction SilentlyContinue | Set-NetFirewallRule -Enabled False
  Write-Host "WinRM enabled for $PrometheusIP only"
}

# ---- job channel (agent 1.7.0) ---------------------------------------------------
if (Test-Path "$PSScriptRoot\TITT-Agent.ps1") {
  $joined = Test-Path "$base\agent\agent.json"
  if ($joined -or ($HubUrl -and $HubPin -and $Customer -and $EnrollToken)) {
    try {
      $ja = @{ Install = $true }
      if ($HubUrl) { $ja.HubUrl = $HubUrl; $ja.HubPin = $HubPin; $ja.Customer = $Customer; $ja.EnrollToken = $EnrollToken }
      & "$PSScriptRoot\TITT-Agent.ps1" @ja | Write-Host
    } catch { Write-Warning "Job channel: $_" }
  }
}

# ---- nightly inventory task -------------------------------------------------
Copy-Item -Force "$PSScriptRoot\Write-Inventory.ps1" "$base\Write-Inventory.ps1"
if (Test-Path "$PSScriptRoot\VERSION.txt") { Copy-Item -Force "$PSScriptRoot\VERSION.txt" "$base\VERSION.txt" }
$action   = New-ScheduledTaskAction -Execute "powershell.exe" `
            -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$base\Write-Inventory.ps1`" -OutDir `"$textDir`""
$triggers = @((New-ScheduledTaskTrigger -Daily -At 3am), (New-ScheduledTaskTrigger -AtStartup))
# -AllowStartIfOnBatteries / -DontStopIfGoingOnBatteries (agent 1.8.3): Windows skips tasks on battery by default, so a
# laptop away from its charger stopped reporting ("monitoring scripts have stopped running")
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 30) -StartWhenAvailable `
            -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName "Monitoring inventory" -Action $action -Trigger $triggers `
  -Settings $settings -User "SYSTEM" -RunLevel Highest -Force | Out-Null
Start-ScheduledTask -TaskName "Monitoring inventory"

# ---- event log summary every 15 minutes -----------------------------------
Copy-Item -Force "$PSScriptRoot\Write-Events.ps1" "$base\Write-Events.ps1"
Copy-Item -Force "$PSScriptRoot\Read-Minidump.ps1" "$base\Read-Minidump.ps1" -ErrorAction SilentlyContinue
$evAction  = New-ScheduledTaskAction -Execute "powershell.exe" `
             -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$base\Write-Events.ps1`" -OutDir `"$textDir`""
$evTrigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 15)
$evSettings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 10) -StartWhenAvailable -MultipleInstances IgnoreNew `
              -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName "Monitoring events" -Action $evAction -Trigger $evTrigger `
  -Settings $evSettings -User "SYSTEM" -RunLevel Highest -Force | Out-Null
Start-ScheduledTask -TaskName "Monitoring events"

# ---- backup + Hyper-V checkpoint status every hour ---------------------------
Copy-Item -Force "$PSScriptRoot\Write-Backup.ps1" "$base\Write-Backup.ps1"
$bkAction  = New-ScheduledTaskAction -Execute "powershell.exe" `
             -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$base\Write-Backup.ps1`" -OutDir `"$textDir`""
$bkTrigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(2) -RepetitionInterval (New-TimeSpan -Hours 1)
Register-ScheduledTask -TaskName "Monitoring backups" -Action $bkAction -Trigger $bkTrigger `
  -Settings $evSettings -User "SYSTEM" -RunLevel Highest -Force | Out-Null
Start-ScheduledTask -TaskName "Monitoring backups"

# ---- staff "Report a PC problem" (agent 1.4.1; off until the hub switches it on) ----
Copy-Item -Force "$PSScriptRoot\Report-Problem.ps1" "$base\Report-Problem.ps1" -ErrorAction SilentlyContinue
if (Test-Path "$base\help.on") {
  try {
    $hd = "$base\help"; New-Item -ItemType Directory -Force -Path $hd | Out-Null
    icacls $hd /grant "*S-1-5-32-545:(OI)(CI)(W,RD,X)" | Out-Null      # Users may drop a request file
    $ws = New-Object -ComObject WScript.Shell
    $lnk = $ws.CreateShortcut("$env:PUBLIC\Desktop\Report a PC problem.lnk")
    $lnk.TargetPath = "powershell.exe"
    $lnk.Arguments = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$base\Report-Problem.ps1`""
    $lnk.IconLocation = "$env:SystemRoot\System32\imageres.dll,99"; $lnk.Save()
  } catch { Write-Warning "Report a PC problem shortcut: $_" }
}

# ---- CPU temperature (optional, switched on per machine from the hub) -------
Copy-Item -Force "$PSScriptRoot\Write-CpuTemp.ps1" "$base\Write-CpuTemp.ps1"
if (Test-Path "$PSScriptRoot\lhm") {
  New-Item -ItemType Directory -Force -Path "$base\lhm" | Out-Null
  Copy-Item -Force "$PSScriptRoot\lhm\*" "$base\lhm\"
  Get-ChildItem "$base\lhm" -File | Unblock-File -ErrorAction SilentlyContinue
}
if (Test-Path "$base\cpu-temp.on") {
  try { & "$base\Write-CpuTemp.ps1" -Setup -OutDir $textDir | Write-Host } catch { Write-Warning "CPU temperature setup: $_" }
}

Start-Sleep 5
try {
  $m = Invoke-WebRequest -Uri "http://localhost:9182/metrics" -UseBasicParsing -TimeoutSec 20
  $ver = ($m.Content -split "`n" | Select-String 'windows_exporter_build_info').Line
  Write-Host "OK: exporter answering. $ver"
} catch { Write-Warning "Exporter not answering on :9182 yet: $_" }
Write-Host "Done. Add '$env:COMPUTERNAME' to the site's Prometheus target list if it isn't there."
try { Stop-Transcript | Out-Null } catch { }
