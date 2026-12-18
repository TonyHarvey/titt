<#
  Writes inventory.prom for windows_exporter's textfile collector.
  Runs nightly as SYSTEM (scheduled task "Monitoring inventory").
#>
param([string]$OutDir = "C:\ProgramData\monitoring\textfile")
$ErrorActionPreference = "Continue"
$AgentVersion = "1.9.2"
$lines = New-Object System.Collections.Generic.List[string]

function Esc([string]$s) {
  if ($null -eq $s) { return "" }
  return ($s -replace '\\', '\\' -replace '"', '\"' -replace "`r?`n", ' ').Trim()
}
function Epoch($dt) { return ([DateTimeOffset]([datetime]$dt)).ToUnixTimeSeconds() }
function Add([string]$metric, [hashtable]$labels, $value) {
  $l = ($labels.GetEnumerator() | Sort-Object Name | ForEach-Object { '{0}="{1}"' -f $_.Name, (Esc $_.Value) }) -join ","
  $lines.Add("$metric{$l} $value")
}

# --- OS build / patch level ---
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
Add "monitoring_os_build_info" @{ product = $cv.ProductName; display_version = $cv.DisplayVersion;
    build = $cv.CurrentBuild; ubr = "$($cv.UBR)"; full_build = "$($cv.CurrentBuild).$($cv.UBR)" } 1

# --- installed software (64 + 32 bit) ---
$keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
$seen = @{}
Get-ItemProperty $keys -ErrorAction SilentlyContinue |
  Where-Object { $_.DisplayName -and -not $_.SystemComponent -and -not $_.ParentKeyName } |
  ForEach-Object {
    $k = "$($_.DisplayName)|$($_.DisplayVersion)"
    if (-not $seen[$k]) { $seen[$k] = 1
      Add "monitoring_software_info" @{ name = $_.DisplayName; version = "$($_.DisplayVersion)"; publisher = "$($_.Publisher)" } 1 }
  }

# --- .NET Framework 4.x ---
$ndp = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue
if ($ndp) { Add "monitoring_dotnet_framework_info" @{ version = "$($ndp.Version)"; release = "$($ndp.Release)" } 1 }
$ndp35 = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5' -ErrorAction SilentlyContinue
if ($ndp35 -and $ndp35.Install -eq 1) { Add "monitoring_dotnet_framework_info" @{ version = "$($ndp35.Version)"; release = "3.5" } 1 }

# --- Windows roles (servers) ---
if (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue) {
  Get-WindowsFeature | Where-Object Installed | Where-Object { $_.FeatureType -eq 'Role' -or $_.Name -like 'Web-*' } |
    ForEach-Object { Add "monitoring_windows_role_info" @{ name = $_.Name; display = $_.DisplayName } 1 }
}
# --- IIS sites ---
if (Get-Service W3SVC -ErrorAction SilentlyContinue) {
  try {
    Import-Module WebAdministration -ErrorAction Stop
    Get-ChildItem IIS:\Sites | ForEach-Object {
      $b = ($_.Bindings.Collection | ForEach-Object { "$($_.protocol) $($_.bindingInformation)" }) -join "; "
      Add "monitoring_iis_site_info" @{ site = $_.Name; state = "$($_.State)"; bindings = $b } 1 }
  } catch { Add "monitoring_iis_site_info" @{ site = "(unknown - WebAdministration missing)"; state = ""; bindings = "" } 1 }
}

# --- installed hotfixes (KBs) ---
$kbs = @{}
Get-HotFix -ErrorAction SilentlyContinue | ForEach-Object {
  if (-not $kbs[$_.HotFixID]) { $kbs[$_.HotFixID] = 1
    $t = 0; if ($_.InstalledOn) { $t = Epoch $_.InstalledOn }
    Add "monitoring_hotfix_installed_timestamp_seconds" @{ kb = $_.HotFixID } $t } }

# --- reboot pending (and why) ---
$why = @()
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $why += 'Windows Update' }
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $why += 'Windows component or feature change' }
try {
  $an = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName' -ErrorAction Stop).ComputerName
  $pn = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName' -ErrorAction Stop).ComputerName
  if ($an -ne $pn) { $why += 'Computer rename' }
} catch {}
# PendingFileRenameOperations comes in pairs (source, destination). An empty destination is just a delete
# (installers tidying temp files) and doesn't need a restart; a real destination means a file is being replaced.
$pfro = @((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue).PendingFileRenameOperations)
$repl = @()
for ($i = 0; $i + 1 -lt $pfro.Count; $i += 2) {
  if ($pfro[$i + 1]) { $repl += ($pfro[$i] -replace '^\*\d+', '' -replace '^\\\?\?\\', '') }
}
if ($repl) {
  $folders = @($repl | ForEach-Object { Split-Path $_ -Parent } | Where-Object { $_ } | Select-Object -Unique -First 2)
  $why += "Files being replaced in $($folders -join ', ')"
}
$pending = $why.Count -gt 0
$lines.Add("monitoring_reboot_pending $([int]$pending)")
foreach ($w in $why) { Add "monitoring_reboot_pending_reason" @{ reason = $w } 1 }

# --- Defender ---
try {
  $mp = Get-MpComputerStatus -ErrorAction Stop
  $lines.Add("monitoring_defender_realtime_enabled $([int]$mp.RealTimeProtectionEnabled)")
  $lines.Add("monitoring_defender_antivirus_enabled $([int]$mp.AntivirusEnabled)")
  $lines.Add("monitoring_defender_signature_age_days $($mp.AntivirusSignatureAge)")
  if ($mp.QuickScanEndTime) { $lines.Add("monitoring_defender_last_quick_scan_timestamp_seconds $(Epoch $mp.QuickScanEndTime)") }
} catch { }
try {
  $mode = (Get-MpComputerStatus -ErrorAction Stop).AMRunningMode
  if ($mode) { Add "monitoring_defender_running_mode_info" @{ mode = "$mode" } 1 }
} catch { }
# Third-party antivirus by its services (works on servers, which have no Security Center)
$avServices = [ordered]@{
  "Sophos" = "SAVService|Sophos.*|SEDService|SophosFileScanner|hmpalertsvc|SntpService"
  "ESET" = "ekrn"; "Bitdefender" = "EPSecurityService|EPProtectedService|VSSERV|bdredline"
  "Kaspersky" = "AVP.*|kavfs.*"; "Trend Micro" = "ntrtscan|TmListen|ds_agent|TMBMServer"
  "Webroot" = "WRSVC|WRCoreService"; "SentinelOne" = "SentinelAgent"; "CrowdStrike" = "CSFalconService"
  "Malwarebytes" = "MBAMService"; "Trellix/McAfee" = "mfefire|mfemms|McShield|masvc"
  "Symantec" = "SepMasterService|ccSvcHst"; "Cylance" = "CylanceSvc"; "Avast/AVG" = "AvastSvc|AVGSvc|aswbIDSAgent"
  "WithSecure/F-Secure" = "fsdevcon|FSMA|fshoster"
}
$svcs = Get-Service -ErrorAction SilentlyContinue
foreach ($prod in $avServices.Keys) {
  $found = @($svcs | Where-Object { $_.Name -match "^($($avServices[$prod]))$" -and $_.StartType -ne 'Disabled' })
  if ($found.Count) {
    $running = @($found | Where-Object Status -eq 'Running').Count
    Add "monitoring_av_service_running" @{ product = $prod } ([int]($running -gt 0))
  }
}
# Third-party AV registered with Security Center (workstations only)
try {
  Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop |
    ForEach-Object { Add "monitoring_antivirus_product_info" @{ name = $_.displayName } 1 }
} catch { }

# --- network cards, for Wake-on-LAN (the hub remembers these while the machine is off) ---
$cs = Get-CimInstance Win32_ComputerSystem
$lines.Add("monitoring_is_virtual $([int]("$($cs.Model) $($cs.Manufacturer)" -match 'Virtual|VMware|KVM|Xen|QEMU|Proxmox|Parallels'))")
# hub 2.69.0 / agent 1.9.0: the computer's own name, so the hub follows a rename (the site may still list it by an old one)
Add "monitoring_computer_info" @{ computer = "$env:COMPUTERNAME"; domain = "$($cs.Domain)"; in_domain = "$([int][bool]$cs.PartOfDomain)" } 1
Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object { $_.MacAddress } | ForEach-Object {
  $ip = (Get-NetIPAddress -InterfaceIndex $_.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1).IPAddress
  $mac = ($_.MacAddress -replace '-', ':').ToUpper()
  $wol = (Get-NetAdapterPowerManagement -Name $_.Name -ErrorAction SilentlyContinue).WakeOnMagicPacket
  Add "monitoring_nic_info" @{ adapter = $_.InterfaceDescription; mac = $mac; ip = "$ip"; status = "$($_.Status)"; media = "$($_.MediaType)" } 1
  Add "monitoring_wol_magic_packet_enabled" @{ mac = $mac } ([int]("$wol" -eq 'Enabled'))
}
$hb = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power' -ErrorAction SilentlyContinue).HiberbootEnabled
if ($null -ne $hb) { $lines.Add("monitoring_fast_startup_enabled $hb") }

# --- RustDesk ID, for the hub's one-click "Remote" button ---
try {
  $rdId = $null
  foreach ($f in @("$env:windir\ServiceProfiles\LocalService\AppData\Roaming\RustDesk\config\RustDesk.toml",
                   "$env:windir\System32\config\systemprofile\AppData\Roaming\RustDesk\config\RustDesk.toml")) {
    if (-not $rdId -and (Test-Path $f)) {
      $m = Select-String -Path $f -Pattern "^\s*id\s*=\s*['""]?(\d{6,12})['""]?" | Select-Object -First 1
      if ($m) { $rdId = $m.Matches[0].Groups[1].Value }
    }
  }
  $exe = "$env:ProgramFiles\RustDesk\rustdesk.exe"
  if (-not $rdId -and (Test-Path $exe)) {
    $o = (& $exe --get-id 2>$null | Out-String).Trim()
    if ($o -match '^\d{6,12}$') { $rdId = $o }
  }
  if ($rdId) { Add "monitoring_remote_access_info" @{ tool = "rustdesk"; id = $rdId } 1 }
} catch { }

# --- laptop?, BitLocker, TPM ---
try {
  $ch = @((Get-CimInstance Win32_SystemEnclosure -ErrorAction Stop).ChassisTypes)
  $laptop = [int]((@($ch | Where-Object { $_ -in 8, 9, 10, 11, 12, 14, 18, 21, 30, 31, 32 }).Count -gt 0) -or
                  [bool](Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue))
  $lines.Add("monitoring_is_laptop $laptop")
} catch { }
try {
  $bl = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop
  $lines.Add("monitoring_bitlocker_system_protected $([int]("$($bl.ProtectionStatus)" -eq 'On'))")
  $lines.Add("monitoring_bitlocker_system_encrypted_percent $([int]$bl.EncryptionPercentage)")
} catch { }
try { $tpm = Get-Tpm -ErrorAction Stop; $lines.Add("monitoring_tpm_ready $([int][bool]$tpm.TpmReady)") } catch { }

# --- power plan (hub: desktops and servers should run "High performance") ---
try {
  $pp = Get-CimInstance -Namespace root\cimv2\power -ClassName Win32_PowerPlan -ErrorAction Stop | Where-Object IsActive | Select-Object -First 1
  $ppGuid = ("$($pp.InstanceID)" -replace '.*\{(.*)\}.*', '$1').ToLower()
  $ppKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Power'
  $s0 = [int](((Get-ItemProperty $ppKey -ErrorAction SilentlyContinue).CsEnabled -eq 1) -or ((powercfg /a 2>$null | Out-String) -match 'S0 Low Power Idle'))
  $ovl = "$((Get-ItemProperty "$ppKey\User\PowerSchemes" -ErrorAction SilentlyContinue).ActiveOverlayAcPowerScheme)".ToLower()
  $hi = [int](($ppGuid -in '8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c', 'e9a42b02-d5df-448d-aa00-03f14749eb61') -or
              ("$($pp.ElementName)" -match 'High performance|Ultimate Performance') -or
              ($ovl -eq 'ded574b5-45a0-4f42-8737-46345c09c238'))
  Add "monitoring_power_plan_info" @{ plan = "$($pp.ElementName)"; guid = $ppGuid; modern_standby = "$s0" } 1
  $lines.Add("monitoring_power_high_performance $hi")
} catch { }

# --- "Slim down Windows" (hub fix): version of the slim-down applied, 0 = never ---
try {
  $slim = (Get-ItemProperty 'HKLM:\SOFTWARE\Monitoring' -ErrorAction SilentlyContinue).SlimVersion
  $lines.Add("monitoring_windows_slim_version $(if ($slim) { [int]$slim } else { 0 })")
} catch { }

# --- domain accounts in the local Administrators group (not on DCs; Domain/Enterprise Admins left out) ---
try {
  if ((Get-CimInstance Win32_OperatingSystem).ProductType -ne 2) {
    $gname = (New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544').Translate([Security.Principal.NTAccount]).Value.Split('\')[1]
    $g = [ADSI]"WinNT://$env:COMPUTERNAME/$gname,group"
    foreach ($m in @($g.psbase.Invoke('Members'))) {
      $path = $m.GetType().InvokeMember('AdsPath', 'GetProperty', $null, $m, $null)
      $cls = $m.GetType().InvokeMember('Class', 'GetProperty', $null, $m, $null)
      $sid = try { (New-Object Security.Principal.SecurityIdentifier($m.GetType().InvokeMember('objectSid', 'GetProperty', $null, $m, $null), 0)).Value } catch { '' }
      $parts = $path -replace '^WinNT://', '' -split '/'
      if ($parts.Count -ne 2 -or $parts[0] -eq $env:COMPUTERNAME -or $sid -match '-(512|519)$') { continue }
      $name = if ($parts[0] -match '^S-1-') { $parts[0] } else { "$($parts[0])\$($parts[1])" }
      Add "monitoring_local_admin_member" @{ member = $name; class = "$cls" } 1
    }
  }
} catch { }

# --- firewall profiles ---
Get-NetFirewallProfile -ErrorAction SilentlyContinue | ForEach-Object {
  Add "monitoring_firewall_profile_enabled" @{ profile = $_.Name } ([int]($_.Enabled -eq $true)) }

# --- SMBv1 ---
try { $smb1 = (Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol
      $lines.Add("monitoring_smb1_server_enabled $([int]$smb1)") } catch { }
# SMBv1 client: the optional feature where it exists (Win10+/2019+), else the mrxsmb10 driver's start type.
try {
  $cli = $null
  try { $cli = (Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol-Client -ErrorAction Stop).State -eq 'Enabled' } catch {}
  if ($null -eq $cli) { $st = (Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10 -ErrorAction SilentlyContinue).Start; $cli = ($null -ne $st -and $st -ne 4) }
  $lines.Add("monitoring_smb1_client_enabled $([int]$cli)")
} catch { }
$br = Get-Service Browser -ErrorAction SilentlyContinue
$lines.Add("monitoring_browser_service_running $([int]($br -and $br.Status -eq 'Running'))")

# --- hardware, Windows licence, AD admins (agent 1.4.1, for the hub's network documentation) ---
try {
  $bios = Get-CimInstance Win32_BIOS
  $cpu = (Get-CimInstance Win32_Processor | Select-Object -First 1).Name
  $ram = [math]::Round((Get-CimInstance Win32_PhysicalMemory | Measure-Object Capacity -Sum).Sum / 1GB)
  Add "monitoring_hardware_info" @{ manufacturer = "$($cs.Manufacturer)"; model = "$($cs.Model)"; serial = "$($bios.SerialNumber)";
      bios = "$($bios.SMBIOSBIOSVersion)"; cpu = "$cpu"; ram_gb = "$ram"; domain = "$($cs.Domain)" } 1
} catch { }
try {
  $lic = Get-CimInstance SoftwareLicensingProduct -Filter "PartialProductKey IS NOT NULL AND Name LIKE 'Windows%'" | Select-Object -First 1
  if ($lic) {
    $stat = @{ 0 = "unlicensed"; 1 = "activated"; 2 = "grace period"; 3 = "grace period"; 4 = "grace period"; 5 = "notification"; 6 = "grace period" }[[int]$lic.LicenseStatus]
    Add "monitoring_windows_license_info" @{ status = "$stat"; channel = (("$($lic.Description)" -split ',')[-1]).Trim(); key_end = "$($lic.PartialProductKey)" } 1
  }
} catch { }
if (Get-Service NTDS -ErrorAction SilentlyContinue) {
  foreach ($g in "Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators") {
    try { Get-ADGroupMember -Identity $g -Recursive -ErrorAction Stop | ForEach-Object {
      Add "monitoring_ad_privileged_member" @{ group = $g; member = "$($_.SamAccountName)"; class = "$($_.objectClass)" } 1 } } catch { }
  }
}
# --- startup items (agent 1.4.0): the hub learns what's normal and flags new ones ---
try {
  foreach ($si in @(Get-CimInstance Win32_StartupCommand -ErrorAction Stop)) {
    $cmd = [string]$si.Command; if ($cmd.Length -gt 120) { $cmd = $cmd.Substring(0, 120) }
    $loc = ([string]$si.Location) -replace '^HKU\\S-1-5-21-[0-9-]+', 'HKU\<user>'
    $lines.Add("monitoring_startup_item_info{name=`"$(Esc $si.Name)`",location=`"$(Esc $loc)`",command=`"$(Esc $cmd)`"} 1")
  }
} catch { }
# --- laptop battery health (agent 1.4.0) ---
try {
  $design = @(Get-CimInstance -Namespace root\wmi -ClassName BatteryStaticData -ErrorAction Stop)
  $full = @(Get-CimInstance -Namespace root\wmi -ClassName BatteryFullChargedCapacity -ErrorAction Stop)
  $cyc = @(Get-CimInstance -Namespace root\wmi -ClassName BatteryCycleCount -ErrorAction SilentlyContinue)
  for ($i = 0; $i -lt [math]::Min($design.Count, $full.Count); $i++) {
    $dc = [double]$design[$i].DesignedCapacity; $fc = [double]$full[$i].FullChargedCapacity
    if ($dc -gt 0 -and $fc -gt 0) {
      $lines.Add("monitoring_battery_design_mwh{battery=`"$i`"} $dc")
      $lines.Add("monitoring_battery_full_mwh{battery=`"$i`"} $fc")
      $lines.Add("monitoring_battery_health_percent{battery=`"$i`"} $([math]::Round([math]::Min(100, 100 * $fc / $dc), 1))")
    }
    if ($i -lt $cyc.Count -and $cyc[$i].CycleCount -gt 0) { $lines.Add("monitoring_battery_cycles{battery=`"$i`"} $([int]$cyc[$i].CycleCount)") }
  }
} catch { }

$lines.Add("monitoring_agent_version{version=`"$AgentVersion`"} 1")
$lines.Add("monitoring_inventory_timestamp_seconds $(Epoch (Get-Date))")

# write atomically, UTF-8 without BOM, LF line endings
$tmp = Join-Path $OutDir "inventory.prom.tmp"
# One line per series: windows_exporter rejects the WHOLE file if a series appears twice
# (e.g. an app listed twice in Add/Remove Programs, or antivirus registered twice).
$seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
$clean = foreach ($ln in $lines) {
  $i = $ln.LastIndexOf(' ')
  if ($i -lt 1 -or $ln -match "[\x00-\x1f]") { continue }
  if ($seen.Add($ln.Substring(0, $i))) { $ln }
}
[IO.File]::WriteAllText($tmp, ((@($clean) -join "`n") + "`n"), (New-Object System.Text.UTF8Encoding($false)))
Move-Item -Force $tmp (Join-Path $OutDir "inventory.prom")
