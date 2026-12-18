"""One-click fixes: a small, fixed catalogue of safe repairs, run over WinRM only
after a person approves them on the hub web page.

Alert emails carry a signed link (/fix?t=...) that names the fix and machine.
The link alone does nothing: the page asks for the hub login and an Approve
click. Every run is written to the audit log and emailed.
"""
import base64
import hashlib
import hmac
import json
import safefile
import store
import os
import re
import secrets
import time
from datetime import datetime

import actions as A

STATE_DIR = A.STATE_DIR
SECRET_FILE = os.path.join(STATE_DIR, "link_secret")
HUB_URL = os.environ.get("HUB_URL", "http://10.0.80.115:8080").rstrip("/")
LINK_DAYS = 7

SERVICE_RE = re.compile(r"^[A-Za-z0-9_.\-$]{1,80}$")
VOLUME_RE = re.compile(r"^[A-Za-z]:$")
VM_RE = re.compile(r"^[A-Za-z0-9 _.()\-]{1,100}$")


# ----------------------------------------------------------- signed links
def _secret():
    try:
        with open(SECRET_FILE, "rb") as f:
            return f.read()
    except OSError:
        os.makedirs(STATE_DIR, exist_ok=True)
        s = secrets.token_bytes(32)
        with open(SECRET_FILE, "wb") as f:
            f.write(s)
        os.chmod(SECRET_FILE, 0o600)
        return s


def sign(data, days=LINK_DAYS):
    body = base64.urlsafe_b64encode(json.dumps({**data, "exp": int(time.time() + days * 86400)},
                                               separators=(",", ":")).encode()).decode().rstrip("=")
    mac = hmac.new(_secret(), body.encode(), hashlib.sha256).hexdigest()[:32]
    return f"{body}.{mac}"


def verify(token):
    try:
        body, mac = token.rsplit(".", 1)
    except (ValueError, AttributeError):
        raise A.ActionError("This link is not valid.")
    if not hmac.compare_digest(mac, hmac.new(_secret(), body.encode(), hashlib.sha256).hexdigest()[:32]):
        raise A.ActionError("This link is not valid.")
    data = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    if data.get("exp", 0) < time.time():
        raise A.ActionError("This link has expired. Open the machine on the hub instead (Machines tab).")
    return data


# ---------------------------------------------------------------- catalogue
def _ps_quote(s):
    return "'" + s.replace("'", "''") + "'"


def _restart_service(p):
    svc = p.get("service", "")
    if not SERVICE_RE.match(svc):
        raise A.ActionError("Invalid service name.")
    q = _ps_quote(svc)
    return f"""$s = Get-Service -Name {q} -ErrorAction Stop
if ($s.StartType -eq 'Disabled') {{ throw "Service is disabled; not starting it." }}
Restart-Service -Name {q} -Force -ErrorAction Stop
Start-Sleep 5
"Service $((Get-Service -Name {q}).DisplayName) is now $((Get-Service -Name {q}).Status)"
"""


def _disk_cleanup(p):
    vol = p.get("volume", "C:").upper()
    if not VOLUME_RE.match(vol):
        raise A.ActionError("Invalid drive.")
    d = vol[0]
    return f"""$d = '{d}'
$before = (Get-PSDrive $d).Free
$sys = $env:SystemDrive.Substring(0,1) -eq $d
$cut = (Get-Date).AddDays(-2)
$done = @()
if ($sys) {{
  $paths = @("$env:SystemRoot\\Temp") + (Get-ChildItem "$env:SystemDrive\\Users" -Directory -ErrorAction SilentlyContinue | ForEach-Object {{ "$($_.FullName)\\AppData\\Local\\Temp" }})
  foreach ($p in $paths) {{
    Get-ChildItem $p -Recurse -Force -File -ErrorAction SilentlyContinue | Where-Object {{ $_.LastWriteTime -lt $cut }} | Remove-Item -Force -ErrorAction SilentlyContinue
  }}
  $done += "temp files older than 2 days"
  Stop-Service wuauserv, bits -Force -ErrorAction SilentlyContinue
  Remove-Item "$env:SystemRoot\\SoftwareDistribution\\Download\\*" -Recurse -Force -ErrorAction SilentlyContinue
  Start-Service wuauserv, bits -ErrorAction SilentlyContinue
  $done += "Windows Update download cache"
  Get-ChildItem "$env:SystemRoot\\Logs\\CBS\\*.cab", "$env:SystemRoot\\Temp\\*.cab" -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
  $done += "old CBS log archives"
  foreach ($w in "$env:ProgramData\\Microsoft\\Windows\\WER\\ReportArchive", "$env:ProgramData\\Microsoft\\Windows\\WER\\ReportQueue") {{
    Get-ChildItem $w -Recurse -Force -File -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue }}
  $done += "Windows error reports"
  if (Get-Command Delete-DeliveryOptimizationCache -ErrorAction SilentlyContinue) {{ Delete-DeliveryOptimizationCache -Force -ErrorAction SilentlyContinue; $done += "Delivery Optimization cache" }}
  if (Test-Path "$env:SystemDrive\\inetpub\\logs\\LogFiles") {{
    Get-ChildItem "$env:SystemDrive\\inetpub\\logs\\LogFiles" -Recurse -File -Filter *.log -ErrorAction SilentlyContinue | Where-Object {{ $_.LastWriteTime -lt (Get-Date).AddDays(-30) }} | Remove-Item -Force -ErrorAction SilentlyContinue
    $done += "IIS logs older than 30 days" }}
  Get-ChildItem "$env:SystemRoot" -Directory -Filter "SoftwareDistribution.old-*" -ErrorAction SilentlyContinue | Where-Object {{ $_.CreationTime -lt (Get-Date).AddDays(-7) }} | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
  $a = New-ScheduledTaskAction -Execute 'dism.exe' -Argument '/Online /Cleanup-Image /StartComponentCleanup'
  Register-ScheduledTask -TaskName 'Monitoring component cleanup' -Action $a -User SYSTEM -RunLevel Highest -Force | Out-Null
  Start-ScheduledTask -TaskName 'Monitoring component cleanup'
  $done += "Windows component store clean-up (started in the background, frees more space over the next 10-30 minutes)"
}}
$after = (Get-PSDrive $d).Free
"Cleaned {vol}: " + ($done -join ', ') + ". Freed $([math]::Round(($after-$before)/1GB,2)) GB; now $([math]::Round($after/1GB,1)) GB free."
if (-not $sys) {{ "This is a data drive, so nothing is deleted automatically (it may hold user files). Largest folders, to help you decide:"
  Get-ChildItem "$($d):\\" -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object {{
    [pscustomobject]@{{ f = $_.FullName; gb = [math]::Round((Get-ChildItem $_.FullName -Recurse -Force -File -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum / 1GB, 1) }} }} |
    Sort-Object gb -Descending | Select-Object -First 8 | ForEach-Object {{ "  $($_.gb) GB  $($_.f)" }} }}
"""


def _start_vm(p):
    vm = p.get("vm", "")
    if not VM_RE.match(vm):
        raise A.ActionError("Invalid VM name.")
    q = _ps_quote(vm)
    return f"""Start-VM -Name {q} -ErrorAction Stop
Start-Sleep 10
"VM {vm} is now $((Get-VM -Name {q}).State)"
"""


def _av_signatures(p):
    return """Update-MpSignature -ErrorAction Stop
$s = Get-MpComputerStatus
"Defender definitions updated: version $($s.AntivirusSignatureVersion), dated $($s.AntivirusSignatureLastUpdated)"
"""


def _defender_realtime(p):
    return """$other = Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Running' -and $_.Name -match '^(SAVService|Sophos.*|SEDService|SophosFileScanner|ekrn|EPSecurityService|AVP.*|ntrtscan|WRSVC|SentinelAgent|CSFalconService|MBAMService|mfefire|McShield|SepMasterService|CylanceSvc|AvastSvc|AVGSvc|fsdevcon)$' }
if ($other) { throw "Not changed: another antivirus is running ($(($other.DisplayName | Select-Object -First 3) -join ', ')). Defender should stay off alongside it." }
Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction Stop
Start-Sleep 3
$s = Get-MpComputerStatus
if (-not $s.RealTimeProtectionEnabled) { throw "Still off. A Group Policy or another antivirus product is probably switching it off." }
"Real-time protection is on"
"""


def _disable_smb1(p):
    from smb1 import SERVER_CHECK
    return ("" if p.get("force") else SERVER_CHECK) + r"""Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force -ErrorAction Stop
Set-SmbServerConfiguration -AuditSmb1Access $true -Force -ErrorAction SilentlyContinue
$restart = $false
if ((Get-CimInstance Win32_ComputerSystem).DomainRole -ge 4) {
  # Domain controller: turning the protocol off is enough. Don't remove the SMB1 component here (on Server 2016 it
  # also takes out the SMBv1 client driver, which the Workstation and Netlogon services can trip over).
  "SMBv1 switched off (takes effect now). Domain controller: the SMB1 component was left installed but unused; no restart needed. Workstation: $((Get-Service LanmanWorkstation).Status), Netlogon: $((Get-Service Netlogon).Status)."
  return
}
if (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue) {
  $f = Get-WindowsFeature FS-SMB1 -ErrorAction SilentlyContinue
  if ($f -and $f.Installed) { $r = Uninstall-WindowsFeature FS-SMB1 -ErrorAction Stop; $restart = "$($r.RestartNeeded)" -ne 'No' }
} else {
  $f = Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -ErrorAction SilentlyContinue
  if ($f -and $f.State -eq 'Enabled') { $r = Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart -ErrorAction Stop; $restart = [bool]$r.RestartNeeded }
}
Start-ScheduledTask -TaskName 'Monitoring inventory' -ErrorAction SilentlyContinue
"SMBv1 switched off (takes effect now). SMBv1 audit logging left on."
if ($restart) { "RESTART_NEEDED: the SMBv1 component was removed and finishes at the next restart." }
"""


def _refresh_updates(p):
    return r"""$ErrorActionPreference = 'Stop'
$sess = New-Object -ComObject Microsoft.Update.Session
$srch = $sess.CreateUpdateSearcher(); $srch.Online = $false
$res = $srch.Search("IsInstalled=0 and IsHidden=0")
$real = @(); $drv = @()
foreach ($u in $res.Updates) {
  $kb = if ($u.KBArticleIDs.Count) { " (KB$($u.KBArticleIDs.Item(0)))" } else { "" }
  $st = if ($u.IsDownloaded) { "downloaded, waiting to install" } else { "not downloaded yet" }
  $line = "  $($u.Title)${kb}: $st"
  if ($u.Type -eq 2 -or ($u.Categories | Where-Object { $_.Name -eq 'Drivers' })) { $drv += $line } else { $real += $line }
}
"Windows Update (from its last check) has $($real.Count) update(s) waiting$(if ($drv) { " plus $($drv.Count) optional driver(s)" }):"
$real; if ($drv) { "Optional drivers:"; $drv }
try { Restart-Service windows_exporter -Force -ErrorAction Stop; "The monitoring agent re-reads this list now, so the hub's count catches up within about 2 minutes." }
catch { "Couldn't restart windows_exporter to refresh the hub's count: $($_.Exception.Message)" }
"""


def _repair_wu(p):
    return r"""$stamp = Get-Date -Format yyyyMMddHHmm
Stop-Service wuauserv, bits, cryptsvc -Force -ErrorAction SilentlyContinue
Start-Sleep 3
Rename-Item "$env:SystemRoot\SoftwareDistribution" "SoftwareDistribution.old-$stamp" -ErrorAction SilentlyContinue
Rename-Item "$env:SystemRoot\System32\catroot2" "catroot2.old-$stamp" -ErrorAction SilentlyContinue
Start-Service cryptsvc, bits, wuauserv -ErrorAction Stop
"Windows Update components reset (old folders kept as *.old-$stamp; the disk clean-up removes them after 7 days)."
"""


def _run_tasks(p):
    return r"""$names = 'Monitoring inventory', 'Monitoring events', 'Monitoring backups'
$missing = @()
foreach ($n in $names) {
  $t = Get-ScheduledTask -TaskName $n -ErrorAction SilentlyContinue
  if (-not $t) { $missing += $n; continue }
  if ($t.State -eq 'Disabled') { Enable-ScheduledTask -TaskName $n | Out-Null }
  Start-ScheduledTask -TaskName $n
}
Start-Sleep 20
foreach ($n in $names) {
  $i = Get-ScheduledTaskInfo -TaskName $n -ErrorAction SilentlyContinue
  if ($i) { "${n}: last run $($i.LastRunTime), result $('0x{0:X}' -f $i.LastTaskResult)$(if ($i.LastTaskResult -in 0, 267009) {' (OK)'})" }
}
if ($missing) { "Missing tasks: $($missing -join ', '). Re-run Install-Monitoring.ps1 on this machine (the startup GPO does this at the next restart)." }
"""


def _repair_textfile(p):
    return r"""$dir = 'C:\ProgramData\monitoring\textfile'
$out = @()
Get-ChildItem $dir -Filter *.tmp -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
foreach ($f in @(Get-ChildItem $dir -Filter *.prom -ErrorAction SilentlyContinue)) {
  $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
  $dup = 0; $bad = 0; $examples = @()
  $keep = foreach ($ln in [IO.File]::ReadAllLines($f.FullName)) {
    if ($ln -match '^\s*$' -or $ln -match '^#') { $ln; continue }
    if ($ln -notmatch '^[a-zA-Z_:][a-zA-Z0-9_:]*(\{.*\})?\s+(-?[0-9.]+([eE][-+]?[0-9]+)?|NaN|[+-]?Inf)(\s+-?[0-9]+)?$') {
      $bad++; if ($examples.Count -lt 2) { $examples += "bad: $($ln.Substring(0, [math]::Min(120, $ln.Length)))" }; continue }
    $k = $ln.Substring(0, $ln.LastIndexOf(' '))
    if (-not $seen.Add($k)) { $dup++; if ($examples.Count -lt 2) { $examples += "duplicate: $($k.Substring(0, [math]::Min(120, $k.Length)))" }; continue }
    $ln
  }
  if ($dup -or $bad) {
    $tmp = "$($f.FullName).fix"
    [IO.File]::WriteAllText($tmp, ((@($keep) -join "`n") + "`n"), (New-Object System.Text.UTF8Encoding($false)))
    Move-Item -Force $tmp $f.FullName
    $out += "$($f.Name): removed $dup duplicate and $bad broken line(s). $($examples -join ' | ')"
  } else { $out += "$($f.Name): OK" }
}
Start-Sleep 3
try {
  $m = (Invoke-WebRequest 'http://localhost:9182/metrics' -UseBasicParsing -TimeoutSec 30).Content
  $ok = ($m -split "`n" | Where-Object { $_ -match '^windows_exporter_collector_success\{collector="textfile"\}' }) -replace '.*\s', ''
  $out += $(if ($ok -eq '1') { "windows_exporter reads the files again: textfile collector OK." } else { "The textfile collector still reports a failure." })
} catch { $out += "Couldn't read windows_exporter on :9182: $($_.Exception.Message)" }
if ($ok -ne '1') {
  Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'windows_exporter'; StartTime = (Get-Date).AddHours(-2) } -MaxEvents 50 -ErrorAction SilentlyContinue |
    Where-Object { $_.Message -match 'textfile|\.prom' } | Select-Object -First 3 |
    ForEach-Object { $out += "exporter log $($_.TimeCreated.ToString('HH:mm')): $(($_.Message -split "`r?`n")[0])" }
}
$v = if (Test-Path 'C:\ProgramData\monitoring\VERSION.txt') { (Get-Content 'C:\ProgramData\monitoring\VERSION.txt' -Raw).Trim() } else { 'unknown' }
$out += "Agent version on this machine: $v. Agent 1.1.2 and later remove duplicates themselves, so this doesn't come back."
$out
"""


def _enable_bitlocker(p):
    return r"""$mp = $env:SystemDrive
$v = Get-BitLockerVolume -MountPoint $mp -ErrorAction Stop
if ("$($v.ProtectionStatus)" -eq 'On') { "BitLocker is already on for $mp ($($v.EncryptionPercentage)% encrypted)."; return }
if ("$($v.VolumeStatus)" -ne 'FullyDecrypted') { throw "The drive is mid-way through encrypting/decrypting ($($v.VolumeStatus)); wait and check again." }
$tpm = Get-Tpm
if (-not $tpm.TpmPresent -or -not $tpm.TpmReady) { throw "This laptop's TPM isn't ready (present: $($tpm.TpmPresent), ready: $($tpm.TpmReady)). Turn it on in the BIOS (often 'Security > TPM / PTT'), then try again." }
Enable-BitLocker -MountPoint $mp -TpmProtector -UsedSpaceOnly -SkipHardwareTest -ErrorAction Stop | Out-Null
$rp = (Add-BitLockerKeyProtector -MountPoint $mp -RecoveryPasswordProtector -ErrorAction Stop).KeyProtector |
  Where-Object KeyProtectorType -eq 'RecoveryPassword' | Select-Object -Last 1
$saved = @()
try { Backup-BitLockerKeyProtector -MountPoint $mp -KeyProtectorId $rp.KeyProtectorId -ErrorAction Stop | Out-Null; $saved += 'Active Directory' } catch { $adErr = $_.Exception.Message }
try { BackupToAAD-BitLockerKeyProtector -MountPoint $mp -KeyProtectorId $rp.KeyProtectorId -ErrorAction Stop | Out-Null; $saved += 'Entra ID' } catch { }
if (-not $saved) {
  Disable-BitLocker -MountPoint $mp -ErrorAction SilentlyContinue | Out-Null
  throw "Couldn't save the recovery key to AD or Entra ($adErr), so BitLocker was switched back off: an encrypted laptop without a saved key is a risk. Allow 'Store BitLocker recovery information in AD DS' in Group Policy (Computer > Admin Templates > Windows Components > BitLocker > Operating System Drives > Choose how BitLocker-protected OS drives can be recovered) and try again."
}
"BitLocker turned on for $mp. Recovery key ID $($rp.KeyProtectorId) saved to: $($saved -join ' and '). Encryption runs in the background (used space only, usually under an hour); the laptop can be used normally meanwhile."
"""


def _delete_checkpoint(p):
    vm, cp = p.get("vm", ""), p.get("checkpoint", "")
    if not VM_RE.match(vm) or not re.fullmatch(r"[^\x00-\x1f]{1,200}", cp):
        raise A.ActionError("Invalid VM or checkpoint name.")
    return f"""$c = Get-VMSnapshot -VMName {_ps_quote(vm)} -Name {_ps_quote(cp)} -ErrorAction Stop
if (@($c).Count -ne 1) {{ throw "Found $(@($c).Count) checkpoints with that name; delete it in Hyper-V Manager instead." }}
$c | Remove-VMSnapshot -ErrorAction Stop
{_ps_quote("Checkpoint '" + cp + "' on VM '" + vm + "' deleted. Hyper-V is now merging it into the VM's disk in the background (the VM keeps running; nothing in the VM is lost).")}
"""


PROCESS_RE = re.compile(r"^[A-Za-z0-9_.\- ]{1,60}$")
NEVER_STOP = {"system", "idle", "smss", "csrss", "wininit", "winlogon", "services", "lsass", "lsaiso", "svchost",
              "fontdrvhost", "dwm", "registry", "memory compression", "secure system", "spoolsv", "vmms", "vmwp",
              "vmcompute", "ntds", "dns", "dfsrs", "windows_exporter", "msmpeng", "mssense", "wmiprvse"}


def _resync_time(p):
    return r"""w32tm /resync /rediscover 2>&1 | Out-String
w32tm /query /status 2>&1 | Select-String 'Source|Last Successful' | ForEach-Object { $_.Line.Trim() }
"""


def _dns_refresh(p):
    return r"""Clear-DnsClientCache
ipconfig /registerdns | Out-Null
"DNS cache cleared and the machine's DNS records re-registered (this finishes in the background within a few minutes)."
"""


def _gpupdate(p):
    return r"""$o = cmd /c "echo n | gpupdate /target:computer /force" 2>&1
($o | Where-Object { $_ -match '\S' } | Select-Object -Last 4) -join ' '
"""


def _clear_print_queue(p):
    return r"""$n = @(Get-ChildItem "$env:SystemRoot\System32\spool\PRINTERS" -File -ErrorAction SilentlyContinue).Count
Stop-Service Spooler -Force -ErrorAction Stop
Remove-Item "$env:SystemRoot\System32\spool\PRINTERS\*" -Force -ErrorAction SilentlyContinue
Start-Service Spooler -ErrorAction Stop
"Print spooler restarted and $n stuck spool file(s) cleared. Anything that was still printing will need sending again."
"""


FRESH_STORE = os.path.join(os.environ.get("STATE_DIR", "/var/lib/alert-assistant"), "fresh-start.json")


def fresh_since(customer, machine):
    """Epoch time of the machine's last 'Start fresh', or None (hub 2.45.0)."""
    try:
        return store.read(FRESH_STORE).get(f"{customer}|{machine}")
    except (OSError, ValueError):
        return None


def _fresh_record(customer, machine, on):
    k = f"{customer}|{machine}"

    def f(d):
        if on:
            d[k] = time.time()
        else:
            d.pop(k, None)
    store.update(FRESH_STORE, f, {})


def _fresh_start(p):
    return "(nothing runs on the machine: the hub just notes the time)"


def _fresh_start_undo(p):
    return "(nothing runs on the machine: the hub forgets the time)"


EVENT_LOG_SCOPES = {"main": "Application, System, Setup and the other classic logs (not Security)",
                    "all": "every event log that has entries, except Security",
                    "security": "every event log that has entries, including Security"}


def _clear_event_logs(p):
    scope = (p.get("logs") or "main").strip().lower()
    if scope not in EVENT_LOG_SCOPES:
        raise A.ActionError("Pick which logs: main, all or security.")
    return r"""$scope = '""" + scope + r"""'
$keep = 'C:\ProgramData\monitoring\eventlog-backup'
Get-ChildItem $keep -Directory -ErrorAction SilentlyContinue | Where-Object { $_.CreationTime -lt (Get-Date).AddDays(-14) } |
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
$logs = @(Get-WinEvent -ListLog * -ErrorAction SilentlyContinue | Where-Object {
    $_.RecordCount -gt 0 -and "$($_.LogType)" -in 'Administrative', 'Operational' })
if ($scope -eq 'main') { $logs = @($logs | Where-Object { $_.IsClassicLog -and $_.LogName -ne 'Security' }) }
elseif ($scope -eq 'all') { $logs = @($logs | Where-Object { $_.LogName -ne 'Security' }) }
if (-not $logs.Count) { "Nothing to clear: those event logs are already empty."; return }
$isDc = (Get-CimInstance Win32_OperatingSystem).ProductType -eq 2
if ($isDc -and ($logs.LogName -contains 'Security')) {
    throw "This is a domain controller: its Security log is the record of who logged on to the domain, so the hub won't clear it. Pick 'all except Security' instead." }
$need = ($logs | Measure-Object FileSize -Sum).Sum
$free = (Get-PSDrive ($env:SystemDrive.TrimEnd(':'))).Free
if ($free -lt $need + 1GB) {
    throw ("Not enough free space on $env:SystemDrive to back the logs up first ({0:N0} MB needed, {1:N0} MB free). Run 'Free up disk space' first." -f ($need / 1MB + 1024), ($free / 1MB)) }
$dir = Join-Path $keep (Get-Date -Format 'yyyy-MM-dd_HHmmss')
New-Item $dir -ItemType Directory -Force | Out-Null
$session = [System.Diagnostics.Eventing.Reader.EventLogSession]::GlobalSession
$ok = 0; $events = 0; $bad = @()
foreach ($l in $logs) {
    $f = Join-Path $dir (($l.LogName -replace '[\\/:*?"<>| ]', '_') + '.evtx')
    try { $session.ClearLog($l.LogName, $f); $ok++; $events += $l.RecordCount }
    catch { $bad += $l.LogName }
}
Start-ScheduledTask -TaskName 'Monitoring events' -ErrorAction SilentlyContinue
"Cleared $ok event log(s), {0:N0} entries. A copy of each is in $dir on the machine (kept 14 days; open the .evtx file in Event Viewer)." -f $events
if ($bad) { "Couldn't clear $($bad.Count): " + (($bad | Select-Object -First 5) -join ', ') + $(if ($bad.Count -gt 5) { ' ...' }) }
"""


def _repair_system_files(p):
    return r"""$f = 'C:\ProgramData\monitoring\Repair-SystemFiles.ps1'
@'
$log = 'C:\ProgramData\monitoring\repair.log'
Add-Content $log ((Get-Date -f 'dd MMM HH:mm') + ' started DISM RestoreHealth + SFC')
dism.exe /Online /Cleanup-Image /RestoreHealth | Out-Null; $d = $LASTEXITCODE
sfc.exe /scannow | Out-Null; $s = $LASTEXITCODE
Add-Content $log ((Get-Date -f 'dd MMM HH:mm') + " finished: DISM exit $d (0 = OK), SFC exit $s (0 = no problems, 1 = repaired, other = see C:\Windows\Logs\CBS\CBS.log)")
'@ | Set-Content -Path $f -Encoding UTF8
$a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$f`""
Register-ScheduledTask -TaskName 'Monitoring system file repair' -Action $a -User SYSTEM -RunLevel Highest -Force | Out-Null
Start-ScheduledTask -TaskName 'Monitoring system file repair'
"Started DISM RestoreHealth then SFC in the background (usually 15-45 minutes; the machine stays usable). Run a Live check later to see the result."
"""


KEEP_SERVICE_EXE = ("sophos", "windows_exporter", "rustdesk", "wireguard", "pawnio", "msmpeng", "mssense", "nissrv")


def _app_exe(p):
    name = (p.get("process") or "").strip()
    if not PROCESS_RE.match(name):
        raise A.ActionError("Invalid program file name.")
    base = name.lower().removesuffix(".exe")
    if base in NEVER_STOP or any(base.startswith(k) for k in KEEP_SERVICE_EXE):
        raise A.ActionError(f"{name} is part of Windows, the antivirus or the monitoring, so the hub won't switch it off.")
    return name if name.lower().endswith(".exe") else name + ".exe"


def _disable_app_service(p):
    exe = _app_exe(p)
    return f"""$exe = {_ps_quote(exe)}
$svcs = @(Get-CimInstance Win32_Service | Where-Object {{ $_.PathName -and (Split-Path -Leaf (($_.PathName -replace '^"([^"]+)".*$', '$1') -replace '^(\\S+\\.exe).*$', '$1')) -ieq $exe }})
if (-not $svcs) {{ "No Windows service runs $exe, so there's nothing to switch off. It's an ordinary program: use Uninstall (or Update all apps) instead."; return }}
$reg = 'HKLM:\\SOFTWARE\\Monitoring\\DisabledServices'
New-Item -Path $reg -Force | Out-Null
$done = @()
foreach ($s in $svcs) {{
  if ($s.PathName -match '(?i)\\\\Windows\\\\(System32|SysWOW64)\\\\') {{ "Skipped $($s.Name): it's part of Windows."; continue }}
  if (-not (Get-ItemProperty -Path $reg -Name $s.Name -ErrorAction SilentlyContinue)) {{ New-ItemProperty -Path $reg -Name $s.Name -Value $s.StartMode -Force | Out-Null }}
  Set-Service -Name $s.Name -StartupType Disabled -ErrorAction Stop
  Stop-Service -Name $s.Name -Force -ErrorAction SilentlyContinue
  Get-Process -Name ($exe -replace '\\.exe$', '') -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
  $done += "$($s.DisplayName) ($($s.Name))"
}}
if ($done) {{ "Stopped and disabled: $($done -join ', '). It won't start again, so it can't keep crashing. Undo: Fix it > Other fixes > Turn the app's service back on." }}
"""


def _enable_app_service(p):
    exe = _app_exe(p)
    return f"""$exe = {_ps_quote(exe)}
$reg = 'HKLM:\\SOFTWARE\\Monitoring\\DisabledServices'
$svcs = @(Get-CimInstance Win32_Service | Where-Object {{ $_.PathName -and (Split-Path -Leaf (($_.PathName -replace '^"([^"]+)".*$', '$1') -replace '^(\\S+\\.exe).*$', '$1')) -ieq $exe }})
if (-not $svcs) {{ "No Windows service runs $exe."; return }}
foreach ($s in $svcs) {{
  $was = (Get-ItemProperty -Path $reg -Name $s.Name -ErrorAction SilentlyContinue).($s.Name)
  $mode = @{{ Auto = 'Automatic'; Manual = 'Manual'; Disabled = 'Automatic' }}[[string]$was]
  if (-not $mode) {{ $mode = 'Automatic' }}
  Set-Service -Name $s.Name -StartupType $mode -ErrorAction Stop
  if ($mode -eq 'Automatic') {{ Start-Service -Name $s.Name -ErrorAction SilentlyContinue }}
  Remove-ItemProperty -Path $reg -Name $s.Name -ErrorAction SilentlyContinue
  "$($s.DisplayName): start type back to $mode."
}}
"""


def _stop_process(p):
    name = p.get("process", "")
    if not PROCESS_RE.match(name):
        raise A.ActionError("Invalid process name.")
    if name.lower().removesuffix(".exe") in NEVER_STOP:
        raise A.ActionError(f"{name} is part of Windows or the hypervisor and must not be stopped this way. "
                            "Restart the related service or the machine instead.")
    q = _ps_quote(name.removesuffix(".exe"))
    return f"""$p = @(Get-Process -Name {q} -ErrorAction Stop)
$p | Stop-Process -Force -ErrorAction Stop
"Stopped $($p.Count) {name} process(es) (PIDs $(($p.Id) -join ', '))."
"""


def _ad_sync(p):
    return r"""if (-not (Get-Service NTDS -ErrorAction SilentlyContinue)) { throw "This machine isn't a domain controller." }
$o = repadmin /syncall /AdeP 2>&1
($o | Where-Object { $_ -match 'error|SyncAll terminated|Callback' } | Select-Object -Last 6) -join "`n"
repadmin /replsummary 2>&1 | Select-Object -Last 8
"""


PROFILE_RE = re.compile(r"^(Domain|Private|Public)$")
REVERT_TASK = "Monitoring firewall safety revert"


def _firewall_on(p):
    prof = p.get("profile", "")
    if not PROFILE_RE.match(prof):
        raise A.ActionError("Invalid firewall profile.")
    return f"""$prof = '{prof}'
# hub 2.71.2: a PC on the job channel fetches its work over an outgoing connection, which the firewall doesn't block,
# so it doesn't need the hub's WinRM rule (it usually has WinRM off, or closed on purpose)
$chan = Test-Path "$env:ProgramData\\monitoring\\agent\\agent.json"
$need = @('windows_exporter (monitoring)') + $(if ($chan) {{ @() }} else {{ @('WinRM from monitoring server') }})
foreach ($n in $need) {{
  $r = Get-NetFirewallRule -DisplayName $n -ErrorAction SilentlyContinue
  if (-not $r) {{
    if ($n -like 'windows_exporter*') {{ throw "Not changed: firewall rule '$n' is missing, so turning the firewall on would stop the monitoring data. Update the monitoring agent first (it adds the rule)." }}
    throw "Not changed: firewall rule '$n' is missing, so turning the firewall on would cut off the hub. Set this PC up on the job channel (Customer > Agents), or re-run Install-Monitoring.ps1 -EnableRemoteUpdates first."
  }}
  $r | Set-NetFirewallRule -Enabled True -Profile Any
}}
# hub 2.71.2: keep Remote Desktop working. If RDP is switched on here, switch on Windows' own Remote Desktop rules
# (group @FirewallAPI.dll,-28752, the same ones System > Remote Desktop turns on) before the firewall goes on.
$rdp = ''
if ((Get-ItemProperty 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server' -ErrorAction SilentlyContinue).fDenyTSConnections -eq 0) {{
  $rr = @(Get-NetFirewallRule -Group '@FirewallAPI.dll,-28752' -Direction Inbound -ErrorAction SilentlyContinue)
  if ($rr.Count) {{
    $off = @($rr | Where-Object {{ $_.Enabled -ne 'True' }})
    $rr | Enable-NetFirewallRule
    $rdp = if ($off.Count) {{ "Remote Desktop is on here, so its firewall rules were switched on first ($($off.Count) of $($rr.Count) were off)." }} else {{ 'Remote Desktop is on here and its firewall rules were already on.' }}
  }} else {{
    $rdp = "Remote Desktop is on here but Windows' Remote Desktop firewall rules are missing: RDP may stop working. Add a rule for TCP 3389 if you need it."
  }}
}}
$gpo = Get-NetFirewallProfile -Name $prof -PolicyStore ActiveStore
$local = Get-NetFirewallProfile -Name $prof -PolicyStore PersistentStore
# hub 2.78.3: the listening ports are read once (one Get-NetTCPConnection per connection took minutes on a busy SQL server)
$listen = @{{}}
Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | ForEach-Object {{ $listen[[int]$_.LocalPort] = 1 }}
$inbound = Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue |
  Where-Object {{ $_.RemoteAddress -notmatch '^(127\\.|::1|0\\.0\\.0\\.0)' -and $listen.ContainsKey([int]$_.LocalPort) }} |
  Group-Object LocalPort | ForEach-Object {{ "port $($_.Name) from " + (($_.Group.RemoteAddress | Sort-Object -Unique) -join ', ') }}
# safety net: if the hub can't confirm within 10 minutes, switch the profile back off
$a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -Command Set-NetFirewallProfile -Name $prof -Enabled False; Unregister-ScheduledTask -TaskName '{REVERT_TASK}' -Confirm:`$false"
$t = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(10)
Register-ScheduledTask -TaskName '{REVERT_TASK}' -Action $a -Trigger $t -User SYSTEM -RunLevel Highest -Force | Out-Null
Set-NetFirewallProfile -Name $prof -Enabled True -ErrorAction Stop
"Windows Firewall $prof profile switched on (monitoring rule for 9182" + $(if ($chan) {{ ' checked first; the hub reaches this PC over the job channel).' }} else {{ ' and WinRM checked first).' }})
if ($rdp) {{ $rdp }}
if ($inbound) {{ "Connections into this machine just before the change (check these services still work): " + ($inbound -join '; ') }}
"""


POWER_SCRIPT = r"""$hp = '8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c'
$best = 'ded574b5-45a0-4f42-8737-46345c09c238'
function Active { ((powercfg /getactivescheme) -replace '.*:\s*([0-9a-fA-F-]{36}).*', '$1').Trim().ToLower() }
function AcIndex($scheme, $sub, $set) {
  $o = powercfg /q $scheme $sub $set 2>$null | Out-String
  if ($o -match 'Current AC Power Setting Index:\s*0x([0-9a-fA-F]+)') { [Convert]::ToInt32($Matches[1], 16) } else { $null }
}
$before = Active
$beforeName = ((powercfg /getactivescheme) -replace '.*\((.*)\).*', '$1').Trim()
$wasLaptop = [bool](Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue)
# keep the current sleep / screen-off / hibernate timeouts (e.g. the "sleep instead of shut down" set-up)
$keep = @{}
foreach ($k in @(@('SUB_SLEEP','STANDBYIDLE'), @('SUB_VIDEO','VIDEOIDLE'), @('SUB_SLEEP','HIBERNATEIDLE'))) {
  $v = AcIndex $before $k[0] $k[1]; if ($null -ne $v) { $keep[$k -join ' '] = $v }
}
$target = $null
$list = powercfg /l | Out-String
if ($list -match $hp) { $target = $hp }
elseif ($list -match '([0-9a-f-]{36})\s+\((High performance|Ultimate Performance)\)') { $target = $Matches[1] }
else {
  $d = powercfg -duplicatescheme $hp 2>$null | Out-String
  if ($d -match '([0-9a-f-]{36})') { $target = $Matches[1] }
}
$msg = @()
if ($target) { powercfg /setactive $target 2>$null | Out-Null }
if ($target -and (Active) -eq $target.ToLower()) {
  foreach ($k in $keep.Keys) { $a = $k -split ' '; powercfg /setacvalueindex $target $a[0] $a[1] $keep[$k] | Out-Null }
  powercfg /setactive $target | Out-Null
  $afterName = ((powercfg /getactivescheme) -replace '.*\((.*)\).*', '$1').Trim()
  if ($before -eq $target.ToLower()) { $msg += "Already on $afterName." } else { $msg += "Power plan: $beforeName -> $afterName." }
  $sl = $keep['SUB_SLEEP STANDBYIDLE']
  if ($null -ne $sl) { $msg += $(if ($sl -eq 0) { 'Sleep: never (unchanged).' } else { "Sleep after $([math]::Round($sl/60)) min (unchanged)." }) }
} else {
  # Modern Standby PCs only offer "Balanced"; use the "Best performance" power mode instead
  powercfg /overlaysetactive $best 2>$null | Out-Null
  $o = "$((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Power\User\PowerSchemes' -ErrorAction SilentlyContinue).ActiveOverlayAcPowerScheme)".ToLower()
  if ($o -eq $best) { $msg += "This PC only offers the Balanced plan (Modern Standby), so its power mode is now 'Best performance' (same effect)." }
  else { throw "Couldn't switch to High performance: this PC doesn't offer it and the 'Best performance' mode couldn't be set. Check Settings > System > Power." }
}
if ($wasLaptop) { $msg += 'Note: this machine has a battery; High performance shortens battery life.' }
Start-ScheduledTask -TaskName 'Monitoring inventory' -ErrorAction SilentlyContinue
$msg -join ' '
"""


def _power_high(p):
    return POWER_SCRIPT


def _cpu_temp(arg):
    return (f"""$f = 'C:\\ProgramData\\monitoring\\Write-CpuTemp.ps1'
if (-not (Test-Path $f)) {{ throw 'This machine has an older agent. Update the agent (Fix it > Monitoring agent) and try again.' }}
$o = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $f {arg} -OutDir 'C:\\ProgramData\\monitoring\\textfile' 2>&1
if ($LASTEXITCODE) {{ throw (($o | Out-String).Trim()) }}
($o | Out-String).Trim()
""")


def uninstall_all(customer, program, user):
    """Uninstall one program from every online machine that lists it (hub 2.36.0). Servers only if `servers`."""
    import software
    from common import prom
    program = (program or "").strip()
    software.uninstall_script({"program": program})          # validates the name and the protected list first
    c = customer.replace('"', '')
    esc_ = program.replace("\\", "\\\\").replace('"', '\\"')
    have = sorted({l.get("instance", "") for l, _ in prom(
        f'last_over_time(monitoring_software_info{{customer="{c}",name="{esc_}"}}[3d])')})
    up = {l.get("instance"): v for l, v in prom(f'up{{customer="{c}",job="windows"}}')}
    res = []
    for m in have:
        if A.role(customer, m) != "workstation":
            res.append(f"{m}: skipped (server: uninstall from its own Fix it tab)")
            continue
        if up.get(m) != 1:
            res.append(f"{m}: off, try again when it's on")
            continue
        try:
            out = run(customer, m, "uninstall-program", {"program": program}, user)
            res.append(f"{m}: " + out.split(": ", 1)[-1])
        except Exception as e:
            res.append(f"{m}: failed ({str(e)[:120]})")
    return res or [f"No PC lists {program}."]


def cpu_temp_all(customer, user):
    """Turn on CPU temperature on every online physical PC (servers and laptops' own choice: PCs only)."""
    from common import prom
    c = customer.replace('"', '')
    virtual = {l.get("instance") for l, v in prom(f'max by (instance) (last_over_time(monitoring_is_virtual{{customer="{c}"}}[2d]))') if v == 1}
    on = {l.get("instance") for l, v in prom(f'max by (instance) (last_over_time(monitoring_cpu_temperature_enabled{{customer="{c}"}}[1h]))') if v == 1}
    res = []
    for l, v in sorted(prom(f'up{{customer="{c}",job="windows"}}'), key=lambda r: r[0].get("instance", "")):
        m = l.get("instance", "")
        if m in virtual or A.role(customer, m) != "workstation":
            continue
        if m in on:
            res.append(f"{m}: already on")
            continue
        if v != 1:
            res.append(f"{m}: off, do it when it's on")
            continue
        try:
            out = run(customer, m, "cpu-temp-on", {}, user)
            t = re.search(r'celsius\{[^}]*\} ([0-9.]+)', out)
            w = re.search(r'estimated_watts\{[^}]*\} ([0-9.]+)', out)
            res.append(f"{m}: " + (f"on, {float(t.group(1)):.0f} C" if t else "on, no reading yet")
                       + (f", about {float(w.group(1)):.0f} W" if w else ""))
        except Exception as e:
            res.append(f"{m}: failed ({str(e)[:100]})")
    return res or ["No PCs to switch on."]


def clear_event_logs_all(customer, user):
    """Clear the main event logs (not Security) on every online PC and laptop. Servers are left to their own Fix it tab."""
    from common import prom
    c = customer.replace('"', '')
    res = []
    for l, v in sorted(prom(f'up{{customer="{c}",job="windows"}}'), key=lambda r: r[0].get("instance", "")):
        m = l.get("instance", "")
        if A.role(customer, m) != "workstation":
            continue
        if v != 1:
            res.append(f"{m}: off, do it when it's on")
            continue
        try:
            out = run(customer, m, "clear-event-logs", {"logs": "main"}, user)
            res.append(f"{m}: " + out.split(". A copy")[0].replace("Cleared ", "cleared "))
        except Exception as e:
            res.append(f"{m}: failed ({str(e)[:100]})")
    return res or ["No PCs to clear."]


def power_all(customer, user):
    """High performance on every online desktop PC and server (laptops are skipped)."""
    from common import prom
    c = customer.replace('"', '')
    laptops = {l.get("instance") for l, v in prom(f'max by (instance) (last_over_time(monitoring_is_laptop{{customer="{c}"}}[2d]))') if v == 1}
    high = {l.get("instance") for l, v in prom(f'max by (instance) (last_over_time(monitoring_power_high_performance{{customer="{c}"}}[2d]))') if v == 1}
    res = []
    for l, v in sorted(prom(f'up{{customer="{c}",job="windows"}}'), key=lambda r: r[0].get("instance", "")):
        m = l.get("instance", "")
        if m in laptops:
            continue
        if m in high:
            res.append(f"{m}: already")
            continue
        if v != 1:
            res.append(f"{m}: off, do it when it's on")
            continue
        try:
            res.append(f"{m}: " + run(customer, m, "power-high-performance", {}, user).split(".")[0])
        except Exception as e:
            res.append(f"{m}: failed ({str(e)[:100]})")
    return res or ["No desktops or servers to switch."]


def _empty_recycle_bin(p):
    """hub 2.59.0: only items deleted more than 7 days ago (the deletion time is in each $I file), every user."""
    vol = p.get("volume", "C:").upper()
    if not VOLUME_RE.match(vol):
        raise A.ActionError("Invalid drive.")
    return r"""$d = '__D__'; $cut = (Get-Date).AddDays(-7); $n = 0; $bytes = 0; $left = 0
$rb = $d + ':\$Recycle.Bin'
if (-not (Test-Path -LiteralPath $rb)) { "There's no Recycle Bin on $($d):."; return }
foreach ($u in @(Get-ChildItem -LiteralPath $rb -Directory -Force -ErrorAction SilentlyContinue)) {
  foreach ($i in @(Get-ChildItem -LiteralPath $u.FullName -Force -Filter '$I*' -ErrorAction SilentlyContinue)) {
    try { $b = [IO.File]::ReadAllBytes($i.FullName); $when = [DateTime]::FromFileTime([BitConverter]::ToInt64($b, 16)) } catch { continue }
    if ($when -gt $cut) { $left++; continue }
    $r = Join-Path $u.FullName ('$R' + $i.Name.Substring(2))
    if (Test-Path -LiteralPath $r) {
      $it = Get-Item -LiteralPath $r -Force
      $sz = if ($it.PSIsContainer) { [long](Get-ChildItem -LiteralPath $r -Recurse -Force -File -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum } else { $it.Length }
      Remove-Item -LiteralPath $r -Recurse -Force -ErrorAction SilentlyContinue
      if (Test-Path -LiteralPath $r) { continue }
      $bytes += $sz }
    Remove-Item -LiteralPath $i.FullName -Force -ErrorAction SilentlyContinue
    $n++
  }
}
"Removed $n item(s) deleted more than 7 days ago from the Recycle Bins on $($d): ($([math]::Round($bytes / 1GB, 2)) GB). $left item(s) deleted in the last 7 days are still there."
""".replace("__D__", vol[0])


def _clear_outlook_cache(p):
    """hub 2.60.1: delete the Outlook .ost caches of people who haven't signed in to this PC for N days (default 30).
    Never .pst (personal archives), never anyone signed in now, never a file Outlook has open."""
    try:
        days = int(p.get("days") or 30)
    except ValueError:
        raise A.ActionError("Invalid number of days.")
    if days not in (30, 60, 90, 180):
        raise A.ActionError("Pick 30, 60, 90 or 180 days.")
    return r"""$days = __DAYS__; $cut = (Get-Date).AddDays(-$days)
function LastLogon($p) {   # the profile service's own load/unload times (Windows 10+); LastUseTime alone is touched by other software
  $r = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$($p.SID)" -ErrorAction SilentlyContinue
  $t = @()
  foreach ($k in 'LocalProfileLoadTime', 'LocalProfileUnloadTime') {
    $hi = $r."$($k)High"; $lo = $r."$($k)Low"
    if ($null -ne $hi -and $null -ne $lo) {
      $ft = ([long][BitConverter]::ToUInt32([BitConverter]::GetBytes([int]$hi), 0) -shl 32) -bor [long][BitConverter]::ToUInt32([BitConverter]::GetBytes([int]$lo), 0)
      if ($ft -gt 0) { $t += [DateTime]::FromFileTime($ft) } } }
  if (-not $t -and $p.LastUseTime) { $t += $p.LastUseTime }
  $t | Sort-Object -Descending | Select-Object -First 1
}
$done = @(); $kept = @(); $freed = 0
foreach ($p in @(Get-CimInstance Win32_UserProfile -ErrorAction Stop | Where-Object { -not $_.Special -and $_.LocalPath })) {
  $name = Split-Path $p.LocalPath -Leaf
  $osts = @(Get-ChildItem -LiteralPath (Join-Path $p.LocalPath 'AppData\Local\Microsoft\Outlook') -Filter *.ost -File -Force -ErrorAction SilentlyContinue)
  if (-not $osts) { continue }
  $gb = [math]::Round(($osts | Measure-Object Length -Sum).Sum / 1GB, 1)
  if ($p.Loaded) { $kept += "$name ($gb GB, signed in now)"; continue }
  $last = LastLogon $p
  if (-not $last) { $kept += "$name ($gb GB, last sign-in unknown)"; continue }
  if ($last -gt $cut) { $kept += "$name ($gb GB, signed in $($last.ToString('dd MMM')))"; continue }
  $gone = 0; $busy = 0
  foreach ($f in $osts) {
    try { Remove-Item -LiteralPath $f.FullName -Force -ErrorAction Stop; $gone += $f.Length } catch { $busy++ } }
  $freed += $gone
  $done += "$name ($([math]::Round($gone / 1GB, 1)) GB, last signed in $($last.ToString('dd MMM yyyy')))" + $(if ($busy) { ", $busy file(s) in use left" } else { "" })
}
if ($done) { "Cleared the Outlook cache of " + ($done -join '; ') + ". Freed $([math]::Round($freed / 1GB, 1)) GB. Outlook downloads their mail again the next time they open it." }
else { "Nobody here has an Outlook cache and has been away for more than $days days, so nothing was deleted." }
if ($kept) { "Left alone: " + ($kept -join '; ') + "." }
""".replace("__DAYS__", str(days))


REMOVE_WINDOWS_OLD = r"""$w = "$env:SystemDrive\Windows.old"
if (-not (Test-Path -LiteralPath $w)) { "There's no Windows.old folder on this machine."; return }
$age = ((Get-Date) - (Get-Item -LiteralPath $w -Force).CreationTime).TotalDays
if ($age -lt 10) { throw "Windows.old is only $([int]$age) day(s) old. For 10 days after an upgrade Windows can use it to go back, so the hub leaves it until then." }
$cmd = "takeown /F `"$w`" /R /A /D Y >NUL 2>&1 & icacls `"$w`" /grant *S-1-5-32-544:F /T /C /Q >NUL 2>&1 & rd /s /q `"$w`""
$a = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument "/c $cmd"
$s = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Hours 2) -Priority 7 -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName 'Monitoring remove Windows.old' -Action $a -Settings $s -User SYSTEM -RunLevel Highest -Force | Out-Null
Start-ScheduledTask -TaskName 'Monitoring remove Windows.old'
"Started removing Windows.old ($([int]$age) days old) in the background. It takes 5 to 30 minutes; scan the drive again afterwards to see the space back."
"""

HIBERNATE_OFF = r"""$port = 8, 9, 10, 11, 12, 14, 18, 21, 30, 31, 32    # laptop/notebook/tablet chassis (a UPS can look like a battery, so not Win32_Battery)
if (@((Get-CimInstance Win32_SystemEnclosure -ErrorAction SilentlyContinue).ChassisTypes | Where-Object { $_ -in $port }).Count) { throw "This is a laptop: it hibernates to save work when the battery runs low, so the hub leaves hibernation on." }
$f = "$env:SystemDrive\hiberfil.sys"
$was = if (Test-Path -LiteralPath $f) { [math]::Round((Get-Item -LiteralPath $f -Force).Length / 1GB, 1) } else { 0 }
powercfg.exe /hibernate off
if ($LASTEXITCODE -ne 0) { throw "powercfg couldn't turn hibernation off (exit code $LASTEXITCODE)." }
"Hibernation is off and hiberfil.sys ($was GB) is gone. Fast Startup is off too, so shutdowns are full shutdowns. To undo, run on the machine: powercfg /hibernate on"
"""


FIXES = {
    "restart-service": ("Restart service {service}",
                        "Starts (or restarts) the Windows service. Refuses if the service is disabled.",
                        _restart_service),
    "disk-cleanup": ("Free up space on {volume}",
                     "System drive only: deletes temp files older than 2 days (Windows and each user's AppData Temp), "
                     "the Windows Update download cache, old CBS log archives, Windows error reports, the Delivery "
                     "Optimization cache and IIS logs older than 30 days, and starts the Windows component clean-up. "
                     "Never touches Desktop, Documents, Downloads or other user folders, or the recycle bin. "
                     "On a data drive it deletes nothing and lists the largest folders instead.",
                     _disk_cleanup),
    "empty-recycle-bin": ("Empty the Recycle Bins on {volume}",
                          "Removes items people deleted more than 7 days ago from every user's Recycle Bin on this drive. "
                          "Anything deleted in the last 7 days stays, so a mistake can still be undone.", _empty_recycle_bin),
    "clear-outlook-cache": ("Clear Outlook caches of people who are away",
                            "Deletes the Outlook mailbox cache (.ost) of everyone who hasn't signed in to this PC for that "
                            "long. Their mail is safe on the mail server; Outlook downloads it again if they come back. "
                            "Never touches .pst archives, anyone signed in now, or a profile whose last sign-in is unknown.",
                            _clear_outlook_cache),
    "remove-windows-old": ("Remove Windows.old",
                           "Deletes the previous Windows version that an upgrade left behind (often 10-30 GB). Refuses in the "
                           "first 10 days after the upgrade, while Windows can still go back. Runs in the background.",
                           lambda p: REMOVE_WINDOWS_OLD),
    "hibernate-off": ("Turn off hibernation",
                      "Runs powercfg /hibernate off, which deletes hiberfil.sys (often as big as the memory) and switches off "
                      "Fast Startup. Refuses on laptops, which need hibernation when the battery runs low.", lambda p: HIBERNATE_OFF),
    "start-vm": ("Start VM '{vm}'", "Starts the virtual machine on this Hyper-V host.", _start_vm),
    "av-signatures": ("Update antivirus definitions", "Downloads the latest Microsoft Defender definitions.",
                      _av_signatures),
    "defender-realtime": ("Turn Defender real-time protection back on",
                          "Re-enables real-time protection. Refuses if another antivirus such as Sophos is running "
                          "(they shouldn't both be on). If a policy turns it off, it will say so.",
                          _defender_realtime),
    "disable-smb1-client": ("Switch off SMBv1 client",
                            "Stops this machine from talking SMBv1 to other machines (removes the SMBv1 client and the "
                            "old Computer Browser service). Refuses if it's using SMBv1 right now. Checks the Workstation and Netlogon services "
                            "still run afterwards and rolls back if not. On a domain controller it only switches off Computer Browser.",
                            "disable-smb1-client"),
    "disable-smb1": ("Switch off SMBv1",
                     "First checks the SMB audit log: if any device used SMBv1 in the last 30 days it stops and names "
                     "them. Otherwise it turns SMBv1 off straight away, removes the SMBv1 component, and if Windows "
                     "needs a restart to finish, schedules one for 03:00 tonight (subject to the usual partner checks).",
                     _disable_smb1),
    "firewall-on": ("Turn on the {profile} firewall profile",
                    "Makes sure the hub's own firewall rules (exporter port 9182 and WinRM, both only from the monitoring "
                    "server; WinRM isn't needed on the job channel) are in place, and if Remote Desktop is on, switches on "
                    "Windows' Remote Desktop rules so RDP keeps working. Then turns the profile on. A safety task turns it back off after 10 minutes "
                    "unless the hub can still connect afterwards, so a mistake can't lock the hub out. It also lists the "
                    "connections coming into the machine at the time, so you can check those services still work.",
                    _firewall_on),
    "refresh-updates": ("Refresh the update list",
                        "Lists the updates Windows Update has waiting on this machine right now (from its last check) and "
                        "makes the monitoring agent re-read them, so the hub's count is up to date within a couple of minutes.",
                        _refresh_updates),
    "repair-windows-update": ("Repair Windows Update",
                              "Resets the Windows Update components (stops the update services, renames the "
                              "SoftwareDistribution and catroot2 cache folders, starts the services again), then "
                              "starts a fresh update scan. Update history in Settings will look empty afterwards; that's normal.",
                              _repair_wu),
    "install-updates": ("Install security updates now",
                        "Downloads and installs security and critical updates straight away, WITHOUT restarting. "
                        "If a restart is needed, you'll get a 'restart pending' alert with its own Fix it button.", None),
    "restart-tonight": ("Restart tonight at 03:00",
                        "Schedules a restart for 03:00 (with the usual checks: not while its partner is down or "
                        "restarted in the last hour). Can be cancelled on the machine's Fix it tab.", None),
    "restart-overdue": ("Restart this PC at 03:00 (overdue)",
                        "For PCs and laptops that have needed a restart for over a week: schedules a restart at 03:00 "
                        "with a 5-minute warning. Can be cancelled on the machine's Fix it tab.", None),
    "run-monitoring-tasks": ("Restart the monitoring scripts",
                             "Re-enables and runs the inventory, event log and backup check tasks on the machine, "
                             "then shows their results.", _run_tasks),
    "delete-checkpoint": ("Delete old checkpoint '{checkpoint}' of VM '{vm}'",
                          "Deletes this one checkpoint. Hyper-V merges it into the VM's disk while the VM keeps running, "
                          "so the VM's current data is kept; you only lose the option to roll back to that point.",
                          _delete_checkpoint),
    "resync-time": ("Resync the clock", "Makes Windows Time find its time source again and resync now "
                    "(fixes Kerberos and logon problems caused by clock drift).", _resync_time),
    "dns-use-dcs": ("Use only the domain controllers for DNS",
                    "Sets this machine's DNS servers to the domain controllers (read from AD; a DC lists the other DC first), "
                    "checks it can still find the domain and puts the old servers back if not. Not for laptops: they move "
                    "between networks, so fix the office router's DHCP DNS instead. Undo: 'DNS servers from DHCP again'.",
                    "dns-use-dcs"),
    "dns-automatic": ("DNS servers from DHCP again",
                      "Removes DNS servers set by hand on this machine's connected adapters so it takes them from the router "
                      "or DHCP server again.", lambda p: __import__("dc_resilience").AUTO_DNS_SCRIPT),
    "dns-refresh": ("Flush and re-register DNS", "Clears the DNS cache and re-registers this machine's DNS records.",
                    _dns_refresh),
    "gpupdate": ("Refresh Group Policy", "Runs gpupdate for the computer policy (doesn't log anyone off or restart).",
                 _gpupdate),
    "clear-print-queue": ("Clear stuck print jobs", "Restarts the print spooler and removes stuck jobs from the queue. "
                          "Jobs still waiting to print are lost and need sending again; no documents are touched.",
                          _clear_print_queue),
    "repair-system-files": ("Repair system files", "Runs DISM RestoreHealth and then SFC in the background as a "
                            "scheduled task. Repairs damaged Windows files; doesn't touch user files.",
                            _repair_system_files),
    "disable-app-service": ("Switch off the service that runs {process}",
                            "For a background program that keeps crashing: finds the Windows service that runs this program, "
                            "stops it and sets it to Disabled so it can't start (or crash) again. Remembers how it was set. "
                            "Refuses Windows, antivirus and monitoring services. Undo: Turn the app's service back on.",
                            _disable_app_service),
    "enable-app-service": ("Turn {process}'s service back on",
                           "Puts the service that runs this program back to how it was before the hub disabled it, and starts it.",
                           _enable_app_service),
    "stop-process": ("Stop process {process}", "Force-stops every process with this name. Unsaved work in that "
                     "program is lost. Windows and Hyper-V core processes are refused.", _stop_process),
    "force-ad-sync": ("Force AD replication", "Runs repadmin /syncall on this domain controller and shows the "
                      "replication summary.", _ad_sync),
    "wake": ("Wake up", "Switches the machine on: a Hyper-V VM is started on its host; a physical machine gets a "
             "Wake-on-LAN packet sent by another machine that's on in the same network.", None),
    "repair-textfile": ("Repair the monitoring data files",
                        "Removes duplicate or broken lines from the agent's .prom files (they're rewritten by the agent "
                        "anyway), then checks windows_exporter reads them again. Fixes 'textfile collector is failing'.",
                        _repair_textfile),
    "install-software": ("Install {package}",
                         "Installs the app for all users with winget, running as SYSTEM so nobody gets an admin prompt.",
                         "install-software"),
    "slim-windows": ("Slim down Windows",
                     "Switches off telemetry (diagnostic data at the minimum Windows allows), widgets, Edge staying loaded "
                     "after it's closed, Bing results in Start search, Copilot and Recall, Xbox services and game recording, "
                     "Fax / Maps / Retail Demo / Insider services, PowerShell 2.0 and the old Media Player, and removes "
                     "Microsoft consumer apps (Xbox, Solitaire, Clipchamp, News, Get Help, Feedback Hub, personal Teams chat; "
                     "promoted apps like Spotify and TikTok only for new users). Updates are shared between PCs on the same "
                     "network. Doesn't touch Windows Update, antivirus, search, printing, OneDrive, the Store, work Teams, "
                     "Outlook or WhatsApp. Nothing restarts. On a server (DC, file server, Hyper-V or RDS host) it does a "
                     "smaller set: it keeps the diagnostics and Fax services, PowerShell 2.0 and the update-sharing "
                     "setting, and sets diagnostic data to Required.", lambda p: __import__("slim").APPLY),
    "slim-windows-undo": ("Undo Slim down Windows",
                          "Puts the settings, services and scheduled tasks back to the Windows defaults. Removed apps aren't "
                          "reinstalled (Microsoft Store), and PowerShell 2.0 and Recall stay off.",
                          lambda p: __import__("slim").UNDO),
    "power-high-performance": ("Switch to High performance power plan",
                               "Makes Windows run at full speed instead of saving power (no overclocking: it just stops "
                               "the CPU slowing itself down). Keeps the current sleep and screen-off times. On PCs that only "
                               "offer Balanced (Modern Standby) it sets the 'Best performance' power mode instead. "
                               "To undo: powercfg /setactive SCHEME_BALANCED.", _power_high),
    "cpu-temp-on": ("Turn on CPU temperature and power",
                    "Reads the CPU temperature straight from the processor, like Core Temp does, every 5 minutes, and shows it "
                    "on the Overview card. From agent 1.5.0 it also reads the CPU, graphics and battery power sensors to "
                    "estimate the PC's power use (Customer > All PCs > Power use). Installs the small signed PawnIO driver (from its official download, checksum "
                    "checked) and uses LibreHardwareMonitor's library that comes with the agent. Nothing restarts. "
                    "Try it on one PC first and check Sophos doesn't complain.", lambda p: _cpu_temp("-Setup")),
    "cpu-temp-off": ("Turn off CPU temperature and power",
                     "Removes the 5-minute task and the readings. The PawnIO driver stays installed (remove it in "
                     "Settings > Apps if you want).", lambda p: _cpu_temp("-Remove")),
    "wg-setup": ("Set up the laptop VPN (WireGuard)",
                 "Installs WireGuard if it's missing, makes this laptop's own VPN key (it never leaves the laptop) and an "
                 "always-on tunnel to the main office that starts at boot, before anyone logs in. A small task pauses the "
                 "tunnel while the laptop is at the main office or Riverside. Safe to run again (keeps the same key and address).",
                 "wg-setup"),
    "wg-remove": ("Remove the laptop VPN",
                  "Deletes the tunnel, its key and the office-network task from this laptop (for a laptop being retired or "
                  "re-issued). Then delete its Remote Dial-in User on the main DrayTek.", "wg-remove"),
    "rustdesk-setup": ("Set up RustDesk",
                       "Installs RustDesk if it's missing (winget, as SYSTEM), points it at your own RustDesk server and "
                       "sets the permanent password saved under Customer > Remote access (if saved). Shows the RustDesk ID when done. "
                       "The password is never shown, logged or emailed.", "rustdesk-setup"),
    "uninstall-program": ("Uninstall {program}",
                          "Removes the program silently for all users, running as SYSTEM: Windows Installer (MSI) programs "
                          "with msiexec, others with their own quiet uninstaller (Inno Setup and NSIS are recognised). If a "
                          "program can only be removed by clicking through its uninstaller, the hub says so and does nothing. "
                          "No restart; anything that needs one finishes at the next restart. The hub never removes the "
                          "monitoring, Sophos, RustDesk, WireGuard, runtimes, drivers or Windows parts.", "uninstall-program"),
    "firewall-add": ("Allow {rule} through the firewall",
                     "Adds a Windows Firewall exception (for people without admin rights, who can't). It's in the firewall "
                     "group 'TITT exceptions (added from the hub)', so the hub can list and remove it later; the same name "
                     "again replaces it. Allowing a program also switches off the Block rules Windows left for it when "
                     "someone cancelled the 'allow access' prompt. Never opens Remote Desktop, file sharing, WinRM or SQL "
                     "Server to anywhere.", "firewall-add"),
    "firewall-remove": ("Remove firewall exception {rule}",
                        "Removes an exception the hub added. Rules made by Windows, Group Policy or programs are never touched.",
                        "firewall-remove"),
    "find-software": ("Find software matching '{package}'", "Searches the winget catalogue (read-only).", "find-software"),
    "update-apps": ("Update all apps",
                    "Updates every app winget knows about (Chrome, Zoom, Adobe Reader, 7-Zip, ...) silently, as SYSTEM. "
                    "Apps that are open may be closed by their installer.", "update-apps"),
    "remove-local-admin": ("Remove {member} from local Administrators",
                           "Takes this domain account out of the machine's local Administrators group. Never touches "
                           "local accounts, Domain/Enterprise Admins, the hub's account, or domain controllers.",
                           "remove-local-admin"),
    "unlock-account": ("Unlock AD account {account}", "Unlocks a locked-out Active Directory user (runs on a domain controller).",
                       "unlock-account"),
    "enable-bitlocker": ("Turn on BitLocker",
                         "Encrypts the system drive with the laptop's TPM. The recovery key is saved to Active Directory "
                         "(and Entra ID if hybrid-joined) first; if it can't be saved, BitLocker is switched back off.",
                         _enable_bitlocker),
    "disk-health": ("Disk health check",
                    "Read-only. Collects SMART/reliability data, disk and NTFS errors from the event log and an online "
                    "scan of each drive, then says whether to repair the file system, keep an eye on it, or replace the disk.",
                    "disk-health"),
    "firmware-check": ("Check firmware",
                       "Read-only. Lists BIOS, iDRAC/iLO, RAID, network and driver updates Windows Update doesn't cover: "
                       "Dell System Update on Dell servers, the Service Pack for ProLiant on HP Gen10 and later.",
                       "firmware-check"),
    "network-check": ("Network card check",
                      "Read-only. Looks at each network card's link speed, duplex, error counters (and whether they are still "
                      "rising), link drops in the event log, driver age and which Hyper-V switch uses it, then says whether to "
                      "fix the cable/switch port, keep an eye on it, or that it's healthy.",
                      "network-check"),
    "fresh-start": ("Start fresh from now",
                    "For after you've fixed a PC: the alerts it has now are treated as dealt with for 30 days (left out of the "
                    "Overview, Today, the phone app and alert emails), and Live check and the Health tab's Crashes card show what's "
                    "happened since this moment. Anything that happens again shows, marked 'again since the fresh start', so a "
                    "recurring problem is still obvious. Nothing is deleted or silenced, and reports are unchanged.", _fresh_start),
    "fresh-start-undo": ("Undo the fresh start",
                         "Its older alerts show again, and Live check and the Crashes card go back to the last 24 hours / 30 days.",
                         _fresh_start_undo),
    "clear-event-logs": ("Clear the event logs",
                         "Empties Event Viewer's logs (Start fresh from now does the same job without deleting anything). Main logs = Application, System, Setup "
                         "and the other classic logs; All = every log with entries (Security only if you pick it, and never "
                         "on a domain controller). Each log is saved to C:\\ProgramData\\monitoring\\eventlog-backup on the "
                         "machine first and kept 14 days. The hub's crash and blue screen counts for this machine start "
                         "again from zero. Antivirus such as Sophos may report a log was cleared: that's expected.",
                         _clear_event_logs),
    "repair-disk": ("Repair disk errors on {volume}",
                    "Marks the drive for chkdsk /f and restarts at 03:00 so the repair runs before Windows starts. "
                    "Refuses if the disk hardware looks like it's failing (back up and replace instead).",
                    "repair-disk"),
    "uninstall-agent": ("Uninstall the monitoring agent",
                        "Removes the agent from this machine: windows_exporter, its scheduled tasks, firewall rule and "
                        "files (and the PawnIO driver if the hub installed it). The startup Group Policy won't put it back. "
                        "Then the hub stops checking the machine and silences its alerts for 7 days. WinRM stays on, "
                        "so you can deploy the agent again later.", "uninstall-agent"),
    "update-agent": ("Update the monitoring agent now",
                     "Runs Install-Monitoring.ps1 from the share as SYSTEM, exactly like the startup Group Policy does, "
                     "so the machine gets the latest agent without a restart. Customers with no share (e.g. a workgroup): the "
                     "machine downloads the agent from the hub's GitHub release instead.", "update-agent"),
    "setup-wol": ("Set up Wake-on-LAN", "Turns on 'wake on magic packet' for the wired network card(s) in Windows "
                  "and turns off Fast Startup, so the machine can be woken from shutdown or sleep. Takes effect after "
                  "the next restart. The BIOS setting can't be changed remotely.", "setup-wol"),
    "scan-updates": ("Re-check Windows Update", "Starts a Windows Update scan (nothing is installed).", None),
    "update-driver": ("Update driver {driver}",
                      "Finds the device that uses this driver and asks Microsoft Update for a newer driver made for that "
                      "exact device (matched by hardware ID). If there is one it downloads and installs it as SYSTEM, "
                      "without restarting; if not, it says so and where to get it. Nothing else is installed.",
                      "update-driver"),
    "memory-test": ("Test the memory at the next restart",
                    "Schedules Windows Memory Diagnostic for the next restart only (10-20 minutes, the PC can't be used "
                    "meanwhile), then Windows starts normally. Doesn't restart the PC itself. The result shows on the "
                    "Blue screens card afterwards.", "memory-test"),
}

# alertname -> (fix, {param: label to copy})
FOR_ALERT = {
    "ImportantServiceStopped": ("restart-service", {"service": "service"}),
    "DiskSpaceLow": ("disk-cleanup", {"volume": "volume"}),
    "DiskOrFilesystemErrors": ("disk-health", {}),
    "DiskBadBlocks": ("disk-health", {}),
    "DiskIOErrors": ("disk-health", {}),
    "DiskIORetries": ("disk-health", {}),
    "DiskUncorrectedErrors": ("disk-health", {}),
    "FileSystemErrors": ("disk-health", {}),
    "SSDWearHigh": ("disk-health", {}),
    "DiskRunsHot": ("disk-health", {}),
    "NetworkErrors": ("network-check", {"nic": "nic"}),
    "DiskSpaceCritical": ("disk-cleanup", {"volume": "volume"}),
    "DiskWillFillWithin7Days": ("disk-cleanup", {"volume": "volume"}),
    "HyperVVmNotRunning": ("start-vm", {"vm": "vm"}),
    "AntivirusSignaturesOld": ("av-signatures", {}),
    "DefenderRealtimeOff": ("defender-realtime", {}),
    "UpdateCheckFailing": ("repair-windows-update", {}),
    "UpdatePendingOver14Days": ("install-updates", {}),
    "NoUpdatesInstalledIn45Days": ("install-updates", {}),
    "RebootPendingOver3Days": ("restart-tonight", {}),
    "PCRestartOverdue": ("restart-overdue", {}),
    "LaptopNotEncrypted": ("enable-bitlocker", {}),
    "DomainAccountIsLocalAdmin": ("remove-local-admin", {"member": "member"}),
    "NotRebootedIn60Days": ("restart-tonight", {}),
    "HyperVManagementBroken": ("restart-service", {}, {"service": "vmms"}),
    "ExporterCollectorFailing": ("restart-service", {}, {"service": "windows_exporter"}),
    "InventoryNotUpdating": ("run-monitoring-tasks", {}),
    "AgentScriptsNotRunning": ("run-monitoring-tasks", {}),
    "ADReplicationFailing": ("force-ad-sync", {}),
    "MachineDown": ("wake", {}),
    "WorkstationOfflineForDays": ("wake", {}),
    "TimeOutOfSync": ("resync-time", {}),
    "OldHyperVCheckpoint": ("delete-checkpoint", {"vm": "vm", "checkpoint": "checkpoint"}),
    "SMB1Enabled": ("disable-smb1", {}),
    "FirewallProfileOff": ("firewall-on", {"profile": "profile"}),
}


def title(fix, params):
    t = FIXES[fix][0]
    try:
        return t.format(**params)
    except KeyError:
        return t


def for_alert(labels):
    """Returns (fix, params, title, link) for an alert, or None."""
    m = FOR_ALERT.get(labels.get("alertname"))
    if labels.get("alertname") == "ExporterCollectorFailing" and labels.get("collector") == "textfile":
        m = ("repair-textfile", {})
    cust, inst = labels.get("customer"), labels.get("instance")
    if not m or not cust or not inst:
        return None
    fix, copy, const = (m + ({},))[:3]
    params = {**{p: labels.get(l, "") for p, l in copy.items()}, **const}
    if any(not v for v in params.values()):
        return None
    tok = sign({"c": cust, "m": inst, "f": fix, "p": params})
    return fix, params, title(fix, params), f"{HUB_URL}/fix?t={tok}"


FIXED_WAIT = 45 * 60      # how long an alert shows "fixed, waiting for the next report" instead of the Fix link
NOT_DONE = ("Still off", "couldn't reconnect", "switch itself back")


def recently_fixed(labels):
    """Minutes since the alert's own fix ran and succeeded on that machine (hub 2.78.4), or None. The alert itself only
    clears once the machine reports again and Prometheus re-checks it, which can take a few minutes, so until then the
    page says so instead of offering the same fix again."""
    m = FOR_ALERT.get(labels.get("alertname"))
    cust, inst = labels.get("customer"), labels.get("instance")
    if not m or not cust or not inst:
        return None
    fix, copy, const = (m + ({},))[:3]
    params = {**{p: labels.get(l, "") for p, l in copy.items()}, **const}
    now = time.time()
    for e in reversed(A.audit_tail(300)):
        if e.get("action") != "fix" or e.get("fix") != fix or e.get("customer") != cust or e.get("machine") != inst:
            continue
        try:
            t = datetime.fromisoformat(e["time"]).timestamp()
        except (KeyError, ValueError):
            continue
        if now - t > FIXED_WAIT:
            return None
        if e.get("stage") == "done" and (e.get("params") or {}) == params and not any(w in e.get("result", "") for w in NOT_DONE):
            return max(0, int((now - t) // 60))
    return None


def crash_actions(cust, inst, exe):
    """[(fix, params)] the hub can offer for an app that keeps crashing: switch its service off, uninstall the
    program it belongs to, or update all apps. Each still goes through the confirm page."""
    out = []
    try:
        _app_exe({"process": exe})
        out.append(("disable-app-service", {"process": exe}))
    except Exception:
        pass
    try:
        import software
        prog = software.match_program(cust, inst, exe)
        if prog and not software.protected(prog):
            out.append(("uninstall-program", {"program": prog}))
    except Exception:
        pass
    out.append(("update-apps", {}))
    return out


def alert_extras(labels):
    """Extra one-click actions for an alert, beyond for_alert's main fix: [(title, link)]."""
    cust, inst = labels.get("customer"), labels.get("instance")
    if not cust or not inst:
        return []
    acts = []
    if labels.get("alertname") == "AppKeepsCrashing" and labels.get("app"):
        acts = crash_actions(cust, inst, labels["app"])
    out = [(title(f, p), f"{HUB_URL}/fix?t={sign({'c': cust, 'm': inst, 'f': f, 'p': p})}") for f, p in acts]
    vol = (labels.get("volume") or "").upper()
    if labels.get("alertname") in ("DiskSpaceLow", "DiskSpaceCritical", "DiskWillFillWithin7Days") and VOLUME_RE.match(vol):
        from urllib.parse import quote     # hub 2.59.0: the WinDirStat-style breakdown (scanned when the alert fires)
        out.append(("See what's using the space", f"{HUB_URL}/machine?m={quote(cust + '|' + inst)}&tab=space&vol={vol}"))
    return out


def preview(fix, params):
    if fix not in FIXES:
        raise A.ActionError("Unknown fix.")
    fn = FIXES[fix][2]
    if fn == "disable-smb1-client":
        from smb1 import DISABLE_CLIENT
        return DISABLE_CLIENT
    if fn == "unlock-account":
        import ad
        return ad.unlock_script(params)
    if fn in ("install-software", "find-software", "update-apps", "uninstall-program"):
        import software
        return {"install-software": software.install_script, "find-software": software.search_script,
                "update-apps": software.upgrade_all_script, "uninstall-program": software.uninstall_script}[fn](params)
    if fn in ("firewall-add", "firewall-remove"):
        import firewall
        try:
            return firewall.add_script(params)[0] if fn == "firewall-add" else firewall.remove_script(params)
        except ValueError as e:
            raise A.ActionError(str(e))
    if fn == "rustdesk-setup":
        import rustdesk
        return rustdesk.preview_script()
    if fn == "dns-use-dcs":
        from dc_resilience import USE_DCS_SCRIPT
        return USE_DCS_SCRIPT.replace("{DCS}", "<domain controller IPs read from AD>")
    if fn == "wg-setup":
        return "(installs WireGuard from download.wireguard.com if missing, makes the laptop's key, installs the tunnel service and the office-network task)"
    if fn == "wg-remove":
        import wgvpn
        return wgvpn.remove_script()
    if fn == "remove-local-admin":
        return "(removes the account from the local Administrators group)"
    if fn == "disk-health":
        from disk_health import CHECK_SCRIPT
        return CHECK_SCRIPT
    if fn == "firmware-check":
        from firmware import check_script
        return check_script(params)
    if fn == "network-check":
        from net_health import check_script
        return check_script(params)
    if fn == "repair-disk":
        from disk_health import repair_script
        return repair_script(params.get("volume", "C:"))
    if fn == "uninstall-agent":
        from agent_remove import SCRIPT
        return SCRIPT
    if fn == "update-agent":
        return "(runs the agent installer as SYSTEM: from the file share like the startup Group Policy, or downloaded from GitHub where there's no share)"
    if fn == "setup-wol":
        from wol import SETUP_SCRIPT
        return SETUP_SCRIPT
    if fn == "update-driver":
        import bsod
        try:
            return bsod.update_driver_script(params)
        except ValueError as e:
            raise A.ActionError(str(e))
    if fn == "memory-test":
        from bsod import MEMORY_TEST_SCRIPT
        return MEMORY_TEST_SCRIPT
    if fn:
        return fn(params)
    return {"scan-updates": "(starts a Windows Update scan job)",
            "install-updates": "(starts a Windows Update job: install security & critical updates, no restart)",
            "restart-tonight": "(schedules: shutdown.exe /r at 03:00 with a 5-minute warning)",
            "restart-overdue": "(schedules: shutdown.exe /r at 03:00 with a 5-minute warning; PCs/laptops only)",
            "wake": "(starts the VM on its Hyper-V host, or sends a Wake-on-LAN packet from another machine on the same network)"}[fix]


def run(customer, machine, fix, params, user):
    if fix not in FIXES:
        raise A.ActionError("Unknown fix.")
    if fix == "install-software" and params.get("package", "").strip().lower().startswith("rustdesk"):
        fix, params = "rustdesk-setup", {}   # one way to install RustDesk: with your server and password
    if fix == "scan-updates":
        job = A.start_update_job(customer, machine, "Scan", "All", "Never", user)
        return f"Started Windows Update scan job {job}."
    if fix == "install-updates":
        job = A.start_update_job(customer, machine, "Install", "Security", "Never", user)
        return f"Started installing security updates (job {job}, no restart). Progress is on the machine's Activity tab."
    if fix == "uninstall-agent":
        import agent_remove
        return agent_remove.uninstall(customer, machine, params.get("confirm", ""), user)
    if fix == "wake":
        import wol
        return wol.wake(customer, machine, user)
    if fix == "restart-tonight":
        return A.restart(customer, machine, "03:00", user, machine)
    if fix == "restart-overdue":
        if A.role(customer, machine) != "workstation":
            raise A.ActionError("Overdue-restart fix is only for PCs and laptops; servers restart on patch nights.")
        return A.restart(customer, machine, "03:00", user, machine)
    script = preview(fix, params)
    if fix == "remove-local-admin":
        import local_admins
        script = local_admins.remove_script(customer, params.get("member", ""))
    if fix == "update-agent":
        import agent_update
        vm = agent_update._vm_route(customer, machine)
        if vm:            # hub 2.71.0: a Proxmox VM with WinRM off is updated through its host's guest agent
            import pve_vm_agent
            return pve_vm_agent.update(customer, [(machine, *vm)], user)[machine] + (
                ". It takes a few minutes; the badge clears when the agent reports its new version.")
        script = agent_update.script(customer)
    if fix == "firewall-add":
        import firewall
        script, fw_spec = firewall.add_script(params, user)
    if fix == "firmware-check":
        import firmware
        script = firmware.check_script(params, customer)
    if fix == "rustdesk-setup":
        import rustdesk
        script = rustdesk.setup_script(customer)
    if fix == "dns-use-dcs":
        import dc_resilience
        from common import prom as _prom
        if any(v == 1 for _, v in _prom(f'max(last_over_time(monitoring_is_laptop{{customer="{customer}",instance="{machine}"}}[2d]))')):
            raise A.ActionError("This is a laptop: it moves between networks, so setting fixed DNS servers would break it away "
                                "from the office. Fix the office router's DHCP DNS settings instead.")
        script = dc_resilience.USE_DCS_SCRIPT.replace("{DCS}", ",".join(dc_resilience.dc_order(customer, machine)))
    if fix == "wg-setup":
        import wgvpn
        if not wgvpn.gateways(customer):
            try:
                wgvpn.learn_gateways(customer, user)
            except Exception:
                pass
        script = wgvpn.setup_script(customer, machine)
    if fix in ("fresh-start", "fresh-start-undo"):
        # hub-side only (hub 2.45.1): no admin account or WinRM needed
        if not A.NAME_RE.match(machine):
            raise A.ActionError("Invalid machine name.")
        _fresh_record(customer, machine, fix == "fresh-start")
        out = (f"Fresh start from {time.strftime('%d %b %H:%M')}. Its current alerts are treated as dealt with, and Live check and the "
               "Health tab now show what's new since then, marking anything that also happened before it. Nothing is deleted."
               if fix == "fresh-start" else "Fresh start removed: its older alerts show again.")
        A.audit({"customer": customer, "machine": machine, "action": "fix", "fix": fix, "params": {}, "stage": "done",
                 "user": user, "result": out})
        return out
    A.machine_ip(customer, machine)      # checks the name and the exclude list before anything runs
    A.audit({"customer": customer, "machine": machine, "action": "fix", "fix": fix, "params": params,
             "stage": "requested", "user": user})
    try:
        out = A._ps(customer, machine, script)
    except Exception as e:
        A.audit({"customer": customer, "machine": machine, "action": "fix", "fix": fix, "stage": "failed",
                 "result": str(e)[:500]})
        A.notify(f"Fix failed on {machine}: {title(fix, params)}", f"{user} ran '{title(fix, params)}' on "
                 f"{customer}/{machine}.\nIt failed: {e}")
        raise
    if fix in ("install-software", "update-apps") and any(c in out for c in __import__("software").WINGET_BROKEN):
        import software
        try:
            A._ps(customer, machine, software.repair_script())
            out = ("winget's app catalogue on this machine was broken, so the hub reset it and tried again:\n"
                   + A._ps(customer, machine, script))
        except Exception as e:
            out += f"\nTried to repair winget's catalogue but it failed ({e})."
        if any(c in out for c in software.WINGET_BROKEN):
            out += ("\nwinget still can't find it. Either the ID is wrong (use Find first) or App Installer on this "
                    "machine is too old: update 'App Installer' from the Microsoft Store on it.")
    if fix in ("firewall-add", "firewall-remove"):
        import firewall
        firewall.record(customer, machine, fw_spec if fix == "firewall-add" else
                        {"rule": params.get("rule", "").replace(firewall.PREFIX, "", 1).strip()}, user, removed=fix == "firewall-remove")
    if fix == "uninstall-program":
        import software
        out = f"{params.get('program', '')}: " + software.summarize_uninstall(out, params.get('program', ''))
    if fix == "firewall-on":
        time.sleep(5)
        try:
            check = A._ps(customer, machine, f"""Unregister-ScheduledTask -TaskName '{REVERT_TASK}' -Confirm:$false -ErrorAction SilentlyContinue
$p = Get-NetFirewallProfile -Name '{params['profile']}' -PolicyStore ActiveStore
Start-ScheduledTask -TaskName 'Monitoring inventory' -ErrorAction SilentlyContinue
if (-not $p.Enabled) {{ "Still off: a Group Policy is turning this firewall profile off. Change it in that GPO instead." }} else {{ "Confirmed: the hub can still connect, safety revert cancelled." }}""")
            out += "\n" + check
        except Exception as e:
            out += (f"\nThe hub couldn't reconnect after the change ({e}). The firewall will switch itself back "
                    "off within 10 minutes, so nothing else is needed. Check the 'WinRM from monitoring server' rule on the machine (or, on the job channel, that its agent is online) before trying again.")
    if fix == "repair-windows-update":
        try:
            out += f"\nStarted a fresh update scan (job {A.start_update_job(customer, machine, 'Scan', 'All', 'Never', user)})."
        except Exception as e:
            out += f"\nCouldn't start the update scan: {e}"
    if fix == "disable-smb1" and out.lstrip().startswith("SMB1_BLOCKED"):
        import smb1
        if smb1.all_clients_fixed(customer, out):
            out = A._ps(customer, machine, _disable_smb1({"force": 1}))
        else:
            msg = smb1.explain(customer, machine, out)
            A.audit({"customer": customer, "machine": machine, "action": "fix", "fix": fix, "stage": "failed",
                     "result": msg[:500]})
            raise A.ActionError(msg)
    if fix == "disable-smb1-client":
        import smb1
        smb1.mark_client_fixed(customer, machine)
    if fix == "find-software":
        import software
        out = software.summarize_search(out)
    if fix == "disk-health":
        import disk_health
        out = disk_health.summarize(out)
    if fix == "wg-setup":
        import wgvpn
        out = wgvpn.record(customer, machine, out, user)
    if fix == "wg-remove":
        import wgvpn
        rec = wgvpn.forget(customer, machine, user)
        out += (f" Now delete the Remote Dial-in User '{machine}' on the main DrayTek so its old key can't connect."
                if rec else "")
    if fix == "rustdesk-setup":
        import rustdesk
        try:
            out = rustdesk.summarize(out)
        except A.ActionError as e:
            A.audit({"customer": customer, "machine": machine, "action": "fix", "fix": fix, "stage": "failed",
                     "result": str(e)[:500]})
            raise
    if "RESTART_NEEDED" in out:
        try:
            out = out.replace("RESTART_NEEDED: ", "") + "\n" + A.restart(customer, machine, "03:00", user, machine)
        except A.ActionError as e:
            out = out.replace("RESTART_NEEDED: ", "") + f"\nCouldn't schedule the restart ({e}). Restart {machine} when convenient."
    # re-read the machine's state now, after every fix (hub 2.78.4: was only a few), so its alerts clear as soon as
    # Prometheus sees the new values instead of at the next nightly or hourly run
    try:
        A._ps(customer, machine, "foreach ($n in 'Monitoring inventory', 'Monitoring events', 'Monitoring backups') "
                                 "{ Start-ScheduledTask -TaskName $n -ErrorAction SilentlyContinue }")
    except Exception:
        pass
    A.audit({"customer": customer, "machine": machine, "action": "fix", "fix": fix, "stage": "done", "params": params,
             "result": out[:500]})
    A.notify(f"Fix applied on {machine}: {title(fix, params)}",
             f"{user} ran '{title(fix, params)}' on {customer}/{machine}.\nResult:\n{out}")
    return out
