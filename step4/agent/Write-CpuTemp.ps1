<#
  CPU temperature and estimated power draw for the monitoring hub (agent 1.3.4+, power from 1.5.0).

  Windows itself often can't see the CPU temperature (no ACPI thermal zone), so this reads it straight
  from the CPU the way Core Temp does: LibreHardwareMonitorLib (bundled in .\lhm) through the signed
  PawnIO driver.

    Write-CpuTemp.ps1 -Setup    installs PawnIO if missing, adds the task "Monitoring CPU temperature"
                                (every 5 minutes, as SYSTEM) and takes a first reading. Run by the hub's
                                "Turn on CPU temperature" fix.
    Write-CpuTemp.ps1 -Remove   removes the task, the reading and the "on" marker (PawnIO stays installed;
                                remove it under Settings > Apps if wanted).
    Write-CpuTemp.ps1           takes one reading -> textfile\cpu_temp.prom

  Power (agent 1.5.0): the same library reads the power sensors HWInfo shows: CPU package (and DRAM / platform
  where the CPU reports them), the graphics card, and a laptop battery's discharge rate. Parts with no sensor
  (motherboard, memory, disks, fans, laptop screen) get typical figures, and the total is divided by the power
  supply's efficiency to give the draw at the wall. On battery the discharge rate is the real draw of the whole
  laptop. Monitors are not included.
#>
param(
  [string]$OutDir = "C:\ProgramData\monitoring\textfile",
  [switch]$Setup,
  [switch]$Remove
)
$ErrorActionPreference = "Stop"
$base   = "C:\ProgramData\monitoring"
$lib    = "$base\lhm"
$marker = "$base\cpu-temp.on"
$task   = "Monitoring CPU temperature"
$prom   = Join-Path $OutDir "cpu_temp.prom"
$PawnUrl  = "https://github.com/namazso/PawnIO.Setup/releases/download/2.2.0/PawnIO_setup.exe"
$PawnHash = "1F519A22E47187F70A1379A48CA604981C4FCF694F4E65B734AAA74A9FBA3032"

function Save-Prom([string[]]$lines) {
  New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
  $tmp = "$prom.tmp"
  [IO.File]::WriteAllText($tmp, (($lines | Select-Object -Unique) -join "`n") + "`n", (New-Object Text.UTF8Encoding $false))
  Move-Item -Force $tmp $prom
}
function Esc([string]$s) { $t = $s -replace '\\', '/' -replace '"', '' -replace '[\r\n]', ' '; $t.Substring(0, [Math]::Min(120, $t.Length)) }
function Test-PawnIO { Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\PawnIO" }

if ($Remove) {
  Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
  Remove-Item -Force -ErrorAction SilentlyContinue $marker, $prom
  "CPU temperature reading switched off on $env:COMPUTERNAME. PawnIO is still installed (Settings > Apps to remove it)."
  return
}

if ($Setup) {
  if (-not (Test-Path "$lib\LibreHardwareMonitorLib.dll")) {
    throw "The agent's lhm folder is missing. Update the agent to 1.3.4 or later first (Fix it > Update the agent)."
  }
  if (-not (Test-PawnIO)) {
    $exe = "$base\PawnIO_setup.exe"
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Invoke-WebRequest -Uri $PawnUrl -OutFile $exe -UseBasicParsing -TimeoutSec 120
    $h = (Get-FileHash -Algorithm SHA256 $exe).Hash
    if ($h -ne $PawnHash) { Remove-Item -Force $exe; throw "PawnIO download didn't match the expected checksum; nothing installed." }
    $p = Start-Process -FilePath $exe -ArgumentList "-install", "-silent" -Wait -PassThru
    Remove-Item -Force -ErrorAction SilentlyContinue $exe
    if ($p.ExitCode -notin 0, 3010) { throw "PawnIO setup failed with exit code $($p.ExitCode)." }
    if (-not (Test-PawnIO)) { throw "PawnIO setup finished but PawnIO isn't listed as installed." }
    "PawnIO driver installed."
  }
  Set-Content -Path $marker -Value (Get-Date -Format s)
  Copy-Item -Force $PSCommandPath "$base\Write-CpuTemp.ps1" -ErrorAction SilentlyContinue
  $a = New-ScheduledTaskAction -Execute "powershell.exe" `
       -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$base\Write-CpuTemp.ps1`" -OutDir `"$OutDir`""
  $t = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 5)
  $s = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 2) -StartWhenAvailable -MultipleInstances IgnoreNew `
       -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
  Register-ScheduledTask -TaskName $task -Action $a -Trigger $t -Settings $s -User "SYSTEM" -RunLevel Highest -Force | Out-Null
  # fall through: take the first reading now
}

# ---- one reading ---------------------------------------------------------------
$lines = @()
try {
  $resolve = [ResolveEventHandler] {
    param($sender, $e)
    $n = (New-Object Reflection.AssemblyName $e.Name).Name
    $f = Join-Path $lib "$n.dll"
    if (Test-Path $f) { return [Reflection.Assembly]::LoadFrom($f) }
    if ($n -eq "System.Management") { return [Reflection.Assembly]::LoadWithPartialName("System.Management") }
    return $null
  }.GetNewClosure()     # keeps $lib after this script ends (the handler can fire later in the installer)
  [AppDomain]::CurrentDomain.add_AssemblyResolve($resolve)
  # Files copied from a downloaded zip keep the "from the internet" mark, and .NET refuses to load them.
  Get-ChildItem $lib -File -ErrorAction SilentlyContinue | Unblock-File -ErrorAction SilentlyContinue
  Add-Type -Path "$lib\LibreHardwareMonitorLib.dll"
  $c = New-Object LibreHardwareMonitor.Hardware.Computer
  $c.IsCpuEnabled = $true
  try { $c.IsGpuEnabled = $true; $c.IsBatteryEnabled = $true } catch { }
  $c.Open()
  $temps = @()
  $pw = @()      # power sensors: Type (Cpu/GpuNvidia/GpuAmd/GpuIntel/Battery), Hw, Name, Value
  try {
    foreach ($hw in $c.Hardware) {
      $type = "$($hw.HardwareType)"
      if ($type -notin "Cpu", "GpuNvidia", "GpuAmd", "GpuIntel", "Battery") { continue }
      $hw.Update()
      foreach ($sn in $hw.Sensors) {
        if ($null -eq $sn.Value) { continue }
        $st = "$($sn.SensorType)"
        if ($type -eq "Cpu" -and $st -eq "Temperature" -and $sn.Value -gt 0 -and $sn.Value -lt 150) {
          $temps += [pscustomobject]@{ Name = "$($sn.Name)"; Value = [double]$sn.Value; Cpu = "$($hw.Name)" }
        }
        if ($st -eq "Power" -and [Math]::Abs([double]$sn.Value) -lt 2000) {
          $pw += [pscustomobject]@{ Type = $type; Hw = "$($hw.Name)"; Name = "$($sn.Name)"; Value = [double]$sn.Value }
        }
      }
    }
  } finally { $c.Close() }
  if (-not $temps) {
    $why = if (Test-PawnIO) { "no CPU temperature sensor found" } else { "PawnIO driver not installed" }
    $lines += "monitoring_cpu_temperature_ok 0"
    $lines += "monitoring_cpu_temperature_error_info{error=`"$why`"} 1"
  } else {
    $pick = $null
    foreach ($want in "CPU Package", "Core (Tctl/Tdie)", "Core Max", "Core Average") {
      $pick = $temps | Where-Object Name -eq $want | Select-Object -First 1
      if ($pick) { break }
    }
    if (-not $pick) { $pick = $temps | Sort-Object Value -Descending | Select-Object -First 1 }
    $lines += "monitoring_cpu_temperature_ok 1"
    $lines += ("monitoring_cpu_temperature_celsius{{sensor=`"{0}`",cpu=`"{1}`"}} {2}" -f (Esc $pick.Name), (Esc $pick.Cpu), [Math]::Round($pick.Value, 1))
  }
} catch {
  $lines += "monitoring_cpu_temperature_ok 0"
  $ex = $_.Exception
  $msg = $ex.GetBaseException().Message
  if ($ex -is [Reflection.ReflectionTypeLoadException]) { $msg = ($ex.LoaderExceptions | Select-Object -First 1).Message }
  $lines += "monitoring_cpu_temperature_error_info{error=`"$(Esc $msg)`"} 1"
  Set-Content -Path "$base\cpu-temp-error.txt" -Value $ex.ToString() -ErrorAction SilentlyContinue
}

# ---- estimated power draw (agent 1.5.0) -----------------------------------------
try {
  if ($null -ne $pw) {
    # What doesn't change: chassis, memory sticks and disks. Looked up once a day.
    $staticFile = "$base\power-static.json"
    $static = $null
    if ((Test-Path $staticFile) -and ((Get-Item $staticFile).LastWriteTime -gt (Get-Date).AddDays(-1))) {
      try { $static = Get-Content -Raw $staticFile | ConvertFrom-Json } catch { $static = $null }
    }
    if (-not $static) {
      $os = Get-CimInstance Win32_OperatingSystem
      $ch = @((Get-CimInstance Win32_SystemEnclosure).ChassisTypes)
      $kind = if ($os.ProductType -ne 1) { "server" }
              elseif (@($ch | Where-Object { $_ -in 8, 9, 10, 14, 30, 31, 32 }).Count -or (Get-CimInstance Win32_Battery)) { "laptop" }
              elseif (@($ch | Where-Object { $_ -in 13, 35, 36 }).Count) { "mini" } else { "desktop" }
      $sticks = @(Get-CimInstance Win32_PhysicalMemory).Count
      $ssd = 0; $hdd = 0
      foreach ($d in @(Get-CimInstance -Namespace root/Microsoft/Windows/Storage MSFT_PhysicalDisk -ErrorAction SilentlyContinue)) {
        if ($d.BusType -in 7, 15) { continue }                      # USB sticks/drives and file-backed disks
        if ($d.MediaType -eq 3) { $hdd++ } else { $ssd++ }
      }
      $static = [pscustomobject]@{ kind = $kind; sticks = $sticks; ssd = $ssd; hdd = $hdd }
      $static | ConvertTo-Json | Set-Content -Path $staticFile
    }
    $first = { param($t, $names) foreach ($n in $names) { $x = $pw | Where-Object { $_.Type -in $t -and $_.Name -eq $n -and $_.Value -gt 0 } | Select-Object -First 1; if ($x) { return $x.Value } }; return 0 }
    $cpu  = (& $first @("Cpu") @("CPU Package", "Package"))
    $dram = (& $first @("Cpu") @("CPU Memory"))
    $psys = (& $first @("Cpu") @("CPU Platform"))
    $gpu = 0
    foreach ($g in @($pw | Where-Object { $_.Type -in "GpuNvidia", "GpuAmd", "GpuIntel" } | Group-Object Hw)) {
      # Integrated Intel graphics is already inside the CPU package figure.
      if ($g.Group[0].Type -eq "GpuIntel" -and $g.Name -notmatch "Arc") { continue }
      $v = 0
      foreach ($n in "GPU Package", "GPU Board Power", "GPU Total", "GPU Power") {
        $x = $g.Group | Where-Object { $_.Name -eq $n -and $_.Value -gt 0 } | Select-Object -First 1
        if ($x) { $v = $x.Value; break }
      }
      if (-not $v) { $v = ($g.Group | Where-Object { $_.Name -in "GPU Core", "GPU SoC" -and $_.Value -gt 0 } | Measure-Object Value -Sum).Sum }
      $gpu += [double]$v
    }
    $dis = 0
    $x = $pw | Where-Object { $_.Type -eq "Battery" -and $_.Name -eq "Discharge Rate" -and $_.Value -gt 0 } | Select-Object -First 1
    if ($x) { $dis = $x.Value } else {
      $x = $pw | Where-Object { $_.Type -eq "Battery" -and $_.Name -eq "Charge/Discharge Rate" -and $_.Value -lt 0 } | Select-Object -First 1
      if ($x) { $dis = -$x.Value }
    }
    # Typical figures for the parts without a sensor, and power supply / charger efficiency.
    $k = "$($static.kind)"
    $fig = @{ desktop = @{ board = 12; stick = 1.5; ssd = 1.5; hdd = 5; fans = 2; screen = 0; eff = 0.85 }
              mini    = @{ board = 5;  stick = 0.8; ssd = 1;   hdd = 3; fans = 1; screen = 0; eff = 0.87 }
              laptop  = @{ board = 3;  stick = 0.5; ssd = 1;   hdd = 2; fans = 0.5; screen = 4; eff = 0.88 }
              server  = @{ board = 35; stick = 3;   ssd = 3;   hdd = 7; fans = 15; screen = 0; eff = 0.9 } }[$k]
    if (-not $fig) { $fig = @{ board = 12; stick = 1.5; ssd = 1.5; hdd = 5; fans = 2; screen = 0; eff = 0.85 } }
    $mem  = if ($dram -gt 0) { 0 } else { $fig.stick * [int]$static.sticks }
    $rest = $fig.board + $mem + $fig.ssd * [int]$static.ssd + $fig.hdd * [int]$static.hdd + $fig.fans + $fig.screen
    $method = $null; $total = 0
    if ($dis -gt 0) {
      $method = "battery"; $total = $dis / $fig.eff               # what it takes to put that energy back
    } elseif ($k -eq "laptop" -and $psys -gt $cpu -and $cpu -gt 0) {
      $method = "platform"; $rest = [Math]::Max(0, $fig.screen); $total = ($psys + $gpu + $rest) / $fig.eff
    } elseif ($cpu -gt 0) {
      $method = "sensors"; $total = ($cpu + $dram + $gpu + $rest) / $fig.eff
    }
    if ($method) {
      $r = { param($v) [Math]::Round([double]$v, 1) }
      $lines += "monitoring_power_estimated_watts{method=`"$method`",kind=`"$k`"} $(& $r $total)"
      if ($cpu)  { $lines += "monitoring_power_part_watts{part=`"cpu`"} $(& $r $cpu)" }
      if ($dram) { $lines += "monitoring_power_part_watts{part=`"memory`"} $(& $r $dram)" }
      if ($gpu)  { $lines += "monitoring_power_part_watts{part=`"graphics`"} $(& $r $gpu)" }
      if ($psys -and $method -eq "platform") { $lines += "monitoring_power_part_watts{part=`"platform`"} $(& $r $psys)" }
      if ($dis)  { $lines += "monitoring_power_part_watts{part=`"battery`"} $(& $r $dis)" }
      if ($method -ne "battery") { $lines += "monitoring_power_part_watts{part=`"other_estimated`"} $(& $r $rest)" }
    } else {
      $lines += "monitoring_power_error_info{error=`"no CPU power sensor`"} 1"
    }
  }
} catch {
  $lines += "monitoring_power_error_info{error=`"$(Esc $_.Exception.Message)`"} 1"
}
$lines += "monitoring_cpu_temperature_enabled $([int](Test-Path $marker))"
$lines += "monitoring_cpu_temperature_timestamp_seconds $([DateTimeOffset]::UtcNow.ToUnixTimeSeconds())"
Save-Prom $lines
if ($Setup) {
  $r = $lines | Where-Object { $_ -like "monitoring_cpu_temperature_celsius*" -or $_ -like "monitoring_cpu_temperature_error_info*" -or $_ -like "monitoring_power_estimated_watts*" }
  "CPU temperature and power task added on $env:COMPUTERNAME (every 5 minutes). First reading: $($r -join '; ')"
}
