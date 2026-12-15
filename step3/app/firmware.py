"""Vendor firmware and driver updates for physical servers (BIOS, iDRAC/iLO, RAID, NICs) that Windows Update doesn't cover.

Dell:   Dell System Update (DSU). "Check firmware" runs `dsu --preview` (read-only). Approved installs are queued and
        run only on the next patch night, as part of that server's own wave (so the two Hyper-V hosts are never done
        together), with `dsu --non-interactive --apply-upgrades-only`, then the hub restarts the server if DSU says so.
HP/HPE: Gen10 and later, from the Service Pack for ProLiant (SPP), which HPE has offered without a support contract
        for Gen10+ since 2020 (notice a00094704en_us). The SPP ISO is extracted once to a file share ("spp_path" in
        remote.json). "Check firmware" runs Smart Update Manager's preview report (read-only); approved installs run
        at the next patch night the same way as Dell (`/s`, no automatic reboot; the hub restarts if SUM says so).
        Gen9 and older: read-only (their SPP still needs a contract).

Queue and history: /var/lib/alert-assistant/firmware.json
"""
import json
import os
import re
import time
from datetime import datetime

import actions as A

STATE = os.path.join(A.STATE_DIR, "firmware.json")
TASK_CHECK = "Monitoring firmware check"
TASK_APPLY = "Monitoring firmware install"
FW_TIMEOUT = 3 * 3600

_FIND = r"""$dsu = @(Get-ChildItem "$env:ProgramFiles\Dell\*System Update*\dsu.exe" -ErrorAction SilentlyContinue) | Select-Object -First 1
$dir = "$env:ProgramData\monitoring"; New-Item -ItemType Directory -Force -Path $dir | Out-Null
"""

CHECK_SCRIPT = _FIND + r"""$cs = Get-CimInstance Win32_ComputerSystem; $bios = Get-CimInstance Win32_BIOS
$make = "$($cs.Manufacturer)".Trim(); $model = "$($cs.Model)".Trim()
$bdate = $bios.ReleaseDate; $age = if ($bdate) { [math]::Round(((Get-Date) - $bdate).TotalDays / 365, 1) } else { $null }
$head = @("MACHINE", "  $make $model, serial/service tag $($bios.SerialNumber)",
          "  BIOS $($bios.SMBIOSBIOSVersion)$(if ($bdate) { ", released $($bdate.ToString('dd MMM yyyy')) ($age years ago)" })")
if ("$model $make" -match 'Virtual|VMware|KVM|Xen|QEMU') {
  "VERDICT: NOT APPLICABLE. This is a virtual machine; firmware belongs to the host it runs on."; ""; $head; return }

if ($make -match 'Dell') {
  $log = "$dir\firmware-check.log"
  if (-not $dsu) {
    "VERDICT: DELL SYSTEM UPDATE ISN'T INSTALLED."; ""; "WHAT TO DO"
    "1. Download Dell System Update (DSU) for Windows from dell.com/support (search 'Dell System Update')."
    "2. Copy it to this server and run it once (or run it with /s for a silent install)."
    "3. Press Check firmware again."; ""; $head; return }
  $t = Get-ScheduledTask -TaskName '__CHECK__' -ErrorAction SilentlyContinue
  $fresh = (Test-Path $log) -and ((Get-Item $log).LastWriteTime -gt (Get-Date).AddHours(-6)) -and -not ($t -and $t.State -eq 'Running')
  if (-not ($t -and $t.State -eq 'Running') -and ('__FRESH__' -eq '1' -or -not $fresh)) {
    Remove-Item $log -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName '__CHECK__' -Confirm:$false -ErrorAction SilentlyContinue
    $a = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument "/c `"`"$($dsu.FullName)`" --preview < NUL > `"$log`" 2>&1`""
    $p = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $st = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 45)
    Register-ScheduledTask -TaskName '__CHECK__' -Action $a -Principal $p -Settings $st -Force | Out-Null
    Start-ScheduledTask -TaskName '__CHECK__'
  }
  $deadline = (Get-Date).AddSeconds(200)
  do { Start-Sleep 4; $t = Get-ScheduledTask -TaskName '__CHECK__' -ErrorAction SilentlyContinue } while ($t -and $t.State -eq 'Running' -and (Get-Date) -lt $deadline)
  $text = if (Test-Path $log) { (Get-Content $log -Raw) -replace '[^\x20-\x7E\r\n]', '' } else { '' }
  $lines = @($text -split "`r?`n" | Where-Object { $_.Trim() -and $_ -notmatch '^\s*[\d.]+\s*%|Downloading|^\s*[-\\|/]\s*$' })
  if ($t -and $t.State -eq 'Running') {
    "VERDICT: STILL CHECKING. Dell System Update is downloading Dell's catalogue and scanning the hardware (can take 5 to 10 minutes the first time). Press Check firmware again in a few minutes."
    ""; $head; ""; "PROGRESS SO FAR"; $lines | Select-Object -Last 10; return }
  $code = if ($t) { (Get-ScheduledTaskInfo -TaskName '__CHECK__').LastTaskResult } else { $null }
  $upd = @($lines | Where-Object { $_ -match '^\s*\[\s*[\*x ]?\s*\]\s*\d+' })
  $urgent = @($upd | Where-Object { $_ -match '(?i)urgent|critical' })
  if ($code -eq 34 -or ($text -match '(?i)no applicable updates' -and -not $upd)) {
    "VERDICT: UP TO DATE. Dell System Update found no firmware or driver updates for this server."
  } elseif ($upd) {
    "VERDICT: $($upd.Count) UPDATE(S) AVAILABLE$(if ($urgent) { ", $($urgent.Count) marked urgent" })."
    ""; "WHAT TO DO"; "Press 'Install at the next patch night'. The hub installs them during that night's run (this server on its own), then restarts it if needed."
  } else {
    "VERDICT: SEE DELL SYSTEM UPDATE'S OUTPUT BELOW (exit code $code). If it lists updates, you can approve them for the next patch night."
  }
  ""; $head; ""; "DELL SYSTEM UPDATE SAYS (checked $((Get-Item $log -ErrorAction SilentlyContinue).LastWriteTime))"; $lines | Select-Object -Last 60
  return
}

if ($make -match '^HP|Hewlett') {
  $gen = if ($model -match 'Gen\s*(\d+)') { [int]$Matches[1] } else { 0 }
  $ilo = @(Get-PnpDevice -ErrorAction SilentlyContinue | Where-Object { $_.FriendlyName -match 'iLO|Integrated Lights-Out' }) | Select-Object -First 1
  $head += "  iLO: $(if ($ilo) { $ilo.FriendlyName + ' (present)' } else { 'not seen by Windows' })"
  if ($gen -and $gen -lt 10) {
    "VERDICT: CHECK BY HAND. This is a Gen$gen server; HPE only gives firmware for Gen9 and older to customers with a support contract.$(if ($age -ge 1.5) { " The BIOS is $age years old." })"
    ""; "WHAT TO DO"; "With an HPE contract: Service Pack for ProLiant for Gen9, or the iLO web page (Firmware & OS Software > Update Firmware)."; ""; $head; return }
  $spp = '__SPP__'
  $sum = if ($spp) { @(Get-ChildItem $spp -Filter smartupdate.bat -Recurse -Depth 2 -ErrorAction SilentlyContinue) + @(Get-ChildItem $spp -Filter launch_sum.bat -Depth 1 -ErrorAction SilentlyContinue) | Select-Object -First 1 } else { $null }
  if (-not $sum) {
    if ($age -ge 1.5) { "VERDICT: PROBABLY OUT OF DATE, AND THE SERVICE PACK ISN'T SET UP. The system ROM (BIOS) is $age years old." }
    else { "VERDICT: THE SERVICE PACK ISN'T SET UP. BIOS is $age years old." }
    ""; "WHAT TO DO"
    "1. Download the Service Pack for ProLiant for Gen10/Gen10 Plus (free for Gen10 and later) from support.hpe.com, or the Gen11 one for Gen11."
    "2. Extract (or copy) the ISO's contents to a folder on the file share and set ""spp_path"" for this customer in the hub's remote.json (see INSTALL-GUIDE Part L)."
    "3. Press Check firmware again."
    $(if ($spp) { "   (spp_path is '$spp' but no smartupdate.bat / launch_sum.bat was found there, or this server can't read it.)" })
    ""; $head; return }
  $rep = "$dir\spp-report"; $log = "$dir\firmware-check.log"
  $t = Get-ScheduledTask -TaskName '__CHECK__' -ErrorAction SilentlyContinue
  $fresh = (Test-Path $log) -and ((Get-Item $log).LastWriteTime -gt (Get-Date).AddHours(-6)) -and -not ($t -and $t.State -eq 'Running')
  if (-not ($t -and $t.State -eq 'Running') -and ('__FRESH__' -eq '1' -or -not $fresh)) {
    Remove-Item $log, $rep -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force -Path $rep | Out-Null
    Unregister-ScheduledTask -TaskName '__CHECK__' -Confirm:$false -ErrorAction SilentlyContinue
    $cmd = "`"$($sum.FullName)`" /s /report /reportdir `"$rep`" < NUL > `"$log`" 2>&1"
    $a = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument ('/c "' + $cmd + '"') -WorkingDirectory $sum.DirectoryName
    $p = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $st = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 60)
    Register-ScheduledTask -TaskName '__CHECK__' -Action $a -Principal $p -Settings $st -Force | Out-Null
    Start-ScheduledTask -TaskName '__CHECK__'
  }
  $deadline = (Get-Date).AddSeconds(200)
  do { Start-Sleep 4; $t = Get-ScheduledTask -TaskName '__CHECK__' -ErrorAction SilentlyContinue } while ($t -and $t.State -eq 'Running' -and (Get-Date) -lt $deadline)
  if ($t -and $t.State -eq 'Running') {
    "VERDICT: STILL CHECKING. HPE Smart Update Manager is reading the Service Pack and scanning the hardware (often 10 to 20 minutes). Press Check firmware again later."
    ""; $head; return }
  $code = (Get-ScheduledTaskInfo -TaskName '__CHECK__' -ErrorAction SilentlyContinue).LastTaskResult
  $files = @(Get-ChildItem $rep -Recurse -File -Include *.csv, *.txt, *.xml -ErrorAction SilentlyContinue)
  $csv = $files | Where-Object Extension -eq '.csv' | Select-Object -First 1
  $rows = if ($csv) { @(Import-Csv $csv.FullName -ErrorAction SilentlyContinue) } else { @() }
  $need = @($rows | Where-Object { ($_.PSObject.Properties.Value -join ' ') -match '(?i)ready|update|install' -and ($_.PSObject.Properties.Value -join ' ') -notmatch '(?i)up to date|already installed|not required|not applicable' })
  if ($rows -and -not $need) { "VERDICT: UP TO DATE. The Service Pack has nothing newer for this server." }
  elseif ($need) {
    "VERDICT: $($need.Count) UPDATE(S) AVAILABLE from the Service Pack."
    ""; "WHAT TO DO"; "Press 'Install at the next patch night'. The hub runs Smart Update Manager during that night's run (this server on its own), then restarts it if needed."
  } else { "VERDICT: SEE THE REPORT BELOW (Smart Update Manager exit code $code). If it lists updates, you can approve them for the next patch night." }
  ""; $head; "  Service Pack: $($sum.DirectoryName)"
  ""; "SMART UPDATE MANAGER REPORT"
  if ($need) { $need | Select-Object -First 40 | ForEach-Object { "  " + (($_.PSObject.Properties | Where-Object { $_.Value } | Select-Object -First 4 | ForEach-Object { "$($_.Value)" }) -join ' | ') } }
  elseif ($files) { $files | Select-Object -First 3 | ForEach-Object { "  $($_.FullName)" }; (Get-Content ($files[0].FullName) -ErrorAction SilentlyContinue | Select-Object -First 40) }
  else { (Get-Content $log -ErrorAction SilentlyContinue | Where-Object { $_.Trim() } | Select-Object -Last 30) }
  return
}

"VERDICT: NOT SUPPORTED YET. Firmware checks work for Dell and HP/HPE servers; this one is '$make'."; ""; $head
""".replace("__CHECK__", TASK_CHECK)

APPLY_START = _FIND + r"""$make = "$((Get-CimInstance Win32_ComputerSystem).Manufacturer)"
$log = "$dir\firmware-install.log"; Remove-Item $log -ErrorAction SilentlyContinue
if ($make -match 'Dell') {
  if (-not $dsu) { throw "Dell System Update isn't installed on this server (run Check firmware for how to install it)." }
  $cmd = "`"$($dsu.FullName)`" --non-interactive --apply-upgrades-only < NUL > `"$log`" 2>&1 & if errorlevel 7 if not errorlevel 8 `"$($dsu.FullName)`" --non-interactive --apply-upgrades < NUL >> `"$log`" 2>&1"
  $vendor = 'dell'; $wd = $dsu.DirectoryName
} elseif ($make -match '^HP|Hewlett') {
  $spp = '__SPP__'
  $sum = if ($spp) { @(Get-ChildItem $spp -Filter smartupdate.bat -Recurse -Depth 2 -ErrorAction SilentlyContinue) + @(Get-ChildItem $spp -Filter launch_sum.bat -Depth 1 -ErrorAction SilentlyContinue) | Select-Object -First 1 } else { $null }
  if (-not $sum) { throw "The HPE Service Pack isn't set up or this server can't read it (spp_path in remote.json)." }
  $cmd = "`"$($sum.FullName)`" /s < NUL > `"$log`" 2>&1"
  $vendor = 'hp'; $wd = $sum.DirectoryName
} else { throw "Firmware installs support Dell and HP/HPE servers only." }
Unregister-ScheduledTask -TaskName '__APPLY__' -Confirm:$false -ErrorAction SilentlyContinue
$a = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument ('/c "' + $cmd + '"') -WorkingDirectory $wd
$p = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$st = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Hours 3)
Register-ScheduledTask -TaskName '__APPLY__' -Action $a -Principal $p -Settings $st -Force | Out-Null
Start-ScheduledTask -TaskName '__APPLY__'
"started:$vendor"
""".replace("__APPLY__", TASK_APPLY)

APPLY_STATUS = r"""$t = Get-ScheduledTask -TaskName '__APPLY__' -ErrorAction SilentlyContinue
$log = "$env:ProgramData\monitoring\firmware-install.log"
$tail = if (Test-Path $log) { @((Get-Content $log -Raw) -replace '[^\x20-\x7E\r\n]', '' -split "`r?`n" | Where-Object { $_.Trim() -and $_ -notmatch '^\s*[\d.]+\s*%' } | Select-Object -Last 15) } else { @() }
$code = if ($t) { (Get-ScheduledTaskInfo -TaskName '__APPLY__').LastTaskResult } else { -1 }
@{ running = [bool]($t -and $t.State -eq 'Running'); code = $code; tail = ($tail -join "`n") } | ConvertTo-Json -Compress
""".replace("__APPLY__", TASK_APPLY)

# Exit codes. Dell: DSU user's guide. HP: Smart Update Manager CLI help (Windows: 0 success, 1 success + reboot,
# 3 nothing to install, -1/other = failure).
OK_CODES = {"dell": {0: "updated", 34: "nothing to update"}, "hp": {0: "updated", 3: "nothing to update"}}
REBOOT_CODES = {"dell": {8: "updated, restart needed", 26: "some updates failed, restart needed"},
                "hp": {1: "updated, restart needed"}}
VENDOR = {"dell": "Dell System Update", "hp": "HPE Smart Update Manager"}
SPP_RE = re.compile(r"^\\\\[A-Za-z0-9._-]+\\[A-Za-z0-9 ._$\\-]+$")


def spp_path(customer):
    p = (A.conf(customer).get("spp_path") or "").strip().rstrip("\\")
    if p and not SPP_RE.match(p):
        raise A.ActionError("spp_path in remote.json must be a UNC path like \\\\server\\share\\SPP.")
    return p


def _fill(script, customer):
    return script.replace("__SPP__", spp_path(customer).replace("'", "''") if customer else "")


def check_script(params, customer=None):
    return _fill(CHECK_SCRIPT, customer).replace("__FRESH__", "1" if params.get("fresh") else "0")


def _load():
    try:
        with open(STATE) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _save(d):
    os.makedirs(A.STATE_DIR, exist_ok=True)
    tmp = STATE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(d, f, indent=1)
    os.replace(tmp, STATE)


def queued(customer, machine=None):
    q = _load().get(customer, {}).get("queue", {})
    return q.get(machine) if machine else q


def history(customer, machine=None, n=5):
    h = [x for x in _load().get(customer, {}).get("history", []) if not machine or x.get("machine") == machine]
    return h[-n:]


def approve(customer, machine, user):
    if A.role(customer, machine) in (None, "workstation"):
        raise A.ActionError("Firmware installs are for physical servers only.")
    d = _load()
    d.setdefault(customer, {}).setdefault("queue", {})[machine] = {"at": time.time(), "user": user}
    _save(d)
    A.audit({"customer": customer, "machine": machine, "action": "firmware", "stage": "approved", "user": user})
    import patch_night as P
    c = P.get_conf(customer)
    if not c["enabled"]:
        return (f"Approved for {machine}, but patch nights are switched off, so nothing runs until you pick a night "
                f"(Customer > Patch nights).")
    return f"Approved: firmware/driver updates install on {machine} at the next patch night ({P.next_night(c):%a %d %b %H:%M})."


def cancel(customer, machine, user):
    d = _load()
    if d.get(customer, {}).get("queue", {}).pop(machine, None) is None:
        raise A.ActionError(f"Nothing was queued for {machine}.")
    _save(d)
    A.audit({"customer": customer, "machine": machine, "action": "firmware", "stage": "cancelled", "user": user})
    return f"Cancelled: no firmware install on {machine} at the next patch night."


def _record(customer, machine, result):
    d = _load()
    c = d.setdefault(customer, {})
    c.get("queue", {}).pop(machine, None)
    c.setdefault("history", []).append({"machine": machine, "time": datetime.now().isoformat(timespec="minutes"), "result": result})
    c["history"] = c["history"][-50:]
    _save(d)


# ----------------------------------------------------------- patch-night step
def patch_night_step(run, m, r, is_up, boot_time, user):
    """Called by patch_night.advance() for machine m once its Windows updates are done.
    Moves r through fw-installing -> (fw-restarting) -> done. Returns nothing; updates r in place."""
    cust = run["customer"]
    if r["state"] == "done" and "fw" not in r:
        if not queued(cust, m):
            r["fw"] = None
            return
        try:
            out = A._ps(cust, m, _fill(APPLY_START, cust))
            vendor = "hp" if "started:hp" in out else "dell"
            r.update(state="fw-installing", fw="installing", fw_started=time.time(), fw_vendor=vendor)
            run["log"].append(f"{datetime.now():%H:%M} firmware install started on {m}")
            A.audit({"customer": cust, "machine": m, "action": "firmware", "stage": "started", "user": user})
        except Exception as e:
            r["fw"] = f"failed to start: {e}"[:300]
            _record(cust, m, r["fw"])
        return
    if r["state"] == "fw-installing":
        try:
            s = json.loads(A._ps(cust, m, APPLY_STATUS) or "{}")
        except Exception:
            s = {"running": True}       # machine busy or briefly unreachable: try next tick
        if s.get("running") and time.time() - r["fw_started"] < FW_TIMEOUT:
            return
        code = s.get("code")
        v = r.get("fw_vendor", "dell")
        if isinstance(code, int) and code > 2**31:
            code -= 2**32                  # Windows reports -1 as 4294967295
        r["fw_tail"] = (s.get("tail") or "")[-1500:]
        if s.get("running"):
            r.update(state="done", fw="timed out after 3 hours (still running on the server)")
        elif code in OK_CODES[v]:
            r.update(state="done", fw=OK_CODES[v][code])
        elif code in REBOOT_CODES[v]:
            r["fw"] = REBOOT_CODES[v][code]
            try:
                A.restart(cust, m, "now", user, m)
                r.update(state="fw-restarting", fw_finished=time.time())
                return
            except A.ActionError as e:
                if "Blocked" in str(e) and time.time() - r["fw_started"] < FW_TIMEOUT:
                    r["state"] = "fw-installing"      # partner restarted recently: retry next tick
                    r["note"] = str(e)
                    return
                r.update(state="done", fw=r["fw"] + f"; couldn't restart: {e}")
        else:
            r.update(state="done", fw=f"failed ({VENDOR[v]} exit code {code}; log in C:\\ProgramData\\monitoring\\firmware-install.log)")
        _record(cust, m, r["fw"])
        A.audit({"customer": cust, "machine": m, "action": "firmware", "stage": "done", "user": user, "result": r["fw"]})
        return
    if r["state"] == "fw-restarting":
        if is_up(cust, m) and boot_time(cust, m) > r["fw_finished"]:
            r.update(state="done", fw=r["fw"].replace("restart needed", "restarted"))
        elif time.time() - r["fw_finished"] > 45 * 60:
            r.update(state="failed", error="firmware installed but the server didn't come back after restarting")
        else:
            return
        _record(cust, m, r["fw"])
        A.audit({"customer": cust, "machine": m, "action": "firmware", "stage": "done", "user": user, "result": r["fw"]})
