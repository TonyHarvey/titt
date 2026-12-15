"""Agent install that works on Wi-Fi laptops (hub 2.56.0).

The "Monitoring agent" Group Policy installs the agent with a startup script. Startup scripts run before anyone
signs in, and a laptop that's only ever on Wi-Fi has no network then (Windows joins the user's Wi-Fi at sign-in),
so it never gets the agent. With no agent there's no firewall rule for the hub either, so the hub can't push it
over WinRM: the laptop just looks switched off (JDOE-LT at Riverside, 15 Dec 2026).

The fix is a second policy, "Monitoring agent (Wi-Fi laptops)", made on a DC by the hub (approve first). It has
one Group Policy Preferences scheduled task that runs as SYSTEM five minutes after anyone signs in and once a day
(as soon as possible if missed), only with a network. Computer policy refreshes in the background every ~90
minutes while signed in, so the task arrives over Wi-Fi too. The task only installs when windows_exporter is
missing and the hub hasn't uninstalled the agent from that PC; it does nothing on machines that have it. Agent
updates still come from the startup policy or the hub's "Update agents".

It's linked wherever the "Monitoring agent" policy is linked (the domain if that policy isn't found).
Never on servers or DCs: the task has item-level targeting "Windows desktop editions only"
(WMI Win32_OperatingSystem.ProductType = 1), so Windows never creates it on a server, and the script itself also
stops if ProductType isn't 1.
"Remove" deletes the policy; PCs delete the task at their next policy refresh (removePolicy).
"""
import base64
import time

import actions as A

NAME = "Monitoring agent (Wi-Fi laptops)"
TASK = "Monitoring agent install (Wi-Fi)"
# Group Policy Preferences: [no-CSE + Scheduled Tasks tool], [Scheduled Tasks CSE + tool]
EXT = ("[{00000000-0000-0000-0000-000000000000}{CAB54552-DEEA-4691-817E-ED4A4D1AFC72}]"
       "[{AADCED64-746C-4633-A97C-D61349046527}{CAB54552-DEEA-4691-817E-ED4A4D1AFC72}]")

# Runs on the PC as SYSTEM (inside the scheduled task).
TASK_SCRIPT = """if ((Get-CimInstance Win32_OperatingSystem).ProductType -ne 1) { return }
if (Get-Service windows_exporter -ErrorAction SilentlyContinue) { return }
if (Test-Path 'C:\\ProgramData\\monitoring-uninstalled.txt') { return }
& __PATH__ __ARGS__
"""

# Runs on the DC as SYSTEM (onboard.as_system): New-GPO and SYSVOL writes can't be done from a remote session.
GPO_SCRIPT = r"""$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory, GroupPolicy
$name = __NAME__; $task = __TASK__; $arg = __ARG__; $ext = __EXT__
$dom = Get-ADDomain
# Everything on the PDC emulator: New-GPO makes the policy there, and another DC doesn't have it until replication
# (hub 2.56.2: run on a non-PDC DC, the AD object wasn't found and SYSVOL got a stray folder).
$pdc = $dom.PDCEmulator
$g = Get-GPO -Name $name -Server $pdc -ErrorAction SilentlyContinue
$made = $false
if (-not $g) { $g = New-GPO -Server $pdc -Name $name -Comment 'Installs the monitoring agent on PCs that miss the startup script (Wi-Fi laptops). Made by the monitoring hub.'; $made = $true }
$id = '{' + $g.Id.ToString().ToUpper() + '}'
$gp = "\\$pdc\SYSVOL\$($dom.DNSRoot)\Policies\$id"
for ($i = 0; $i -lt 15 -and -not (Test-Path $gp); $i++) { Start-Sleep 2 }
if (-not (Test-Path $gp)) { throw "The policy's folder $gp isn't there yet. Wait a minute and run this again." }
$dir = "$gp\Machine\Preferences\ScheduledTasks"
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$e = { param($s) [Security.SecurityElement]::Escape($s) }
$now = Get-Date
$xml = @"
<?xml version="1.0" encoding="utf-8"?>
<ScheduledTasks clsid="{CC63F200-7309-4ba0-B154-A71CD118DBCC}"><TaskV2 clsid="{D8896631-B747-47a7-84A6-C155337F3BC8}" name="$(& $e $task)" image="2" changed="$($now.ToString('yyyy-MM-dd HH:mm:ss'))" uid="$id" removePolicy="1" userContext="0"><Properties action="U" name="$(& $e $task)" runAs="NT AUTHORITY\System" logonType="S4U"><Task version="1.2"><RegistrationInfo><Author>monitoring hub</Author><Description>Installs the monitoring agent if it is missing (for PCs that are on Wi-Fi at startup).</Description></RegistrationInfo><Principals><Principal id="Author"><UserId>NT AUTHORITY\System</UserId><LogonType>S4U</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals><Settings><IdleSettings><Duration>PT10M</Duration><WaitTimeout>PT1H</WaitTimeout><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><AllowHardTerminate>true</AllowHardTerminate><StartWhenAvailable>true</StartWhenAvailable><RunOnlyIfNetworkAvailable>true</RunOnlyIfNetworkAvailable><AllowStartOnDemand>true</AllowStartOnDemand><Enabled>true</Enabled><Hidden>false</Hidden><RunOnlyIfIdle>false</RunOnlyIfIdle><WakeToRun>false</WakeToRun><ExecutionTimeLimit>PT30M</ExecutionTimeLimit><Priority>7</Priority></Settings><Triggers><LogonTrigger><Enabled>true</Enabled><Delay>PT5M</Delay></LogonTrigger><CalendarTrigger><StartBoundary>$($now.Date.AddHours(12).ToString('s'))</StartBoundary><Enabled>true</Enabled><ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay></CalendarTrigger></Triggers><Actions Context="Author"><Exec><Command>powershell.exe</Command><Arguments>$(& $e $arg)</Arguments></Exec></Actions></Task></Properties><Filters><FilterWmi bool="AND" not="0" query="SELECT * FROM Win32_OperatingSystem WHERE ProductType = 1" nameSpace="Root\cimv2" property="" variableName=""/></Filters></TaskV2></ScheduledTasks>
"@
[IO.File]::WriteAllText("$dir\ScheduledTasks.xml", $xml, (New-Object Text.UTF8Encoding $false))
$o = Get-ADObject -Server $pdc -Identity "CN=$id,CN=Policies,CN=System,$($dom.DistinguishedName)" -Properties versionNumber
$ver = [int]$o.versionNumber + 1
Set-ADObject -Server $pdc -Identity $o.DistinguishedName -Replace @{ versionNumber = $ver; gPCMachineExtensionNames = $ext }
$gpt = "$gp\GPT.INI"
$txt = if (Test-Path $gpt) { Get-Content $gpt -Raw } else { "[General]`r`n" }
if ($txt -match 'Version=\d+') { $txt = $txt -replace 'Version=\d+', "Version=$ver" } else { $txt = $txt.TrimEnd() + "`r`nVersion=$ver`r`n" }
Set-Content -Path $gpt -Value $txt -Encoding ASCII
# link it where the startup policy is linked (the domain if there isn't one)
$targets = @()
foreach ($t in @($dom.DistinguishedName) + @(Get-ADOrganizationalUnit -Server $pdc -Filter * | ForEach-Object DistinguishedName)) {
  if ((Get-GPInheritance -Server $pdc -Target $t).GpoLinks | Where-Object DisplayName -eq 'Monitoring agent') { $targets += $t }
}
if (-not $targets) { $targets = @($dom.DistinguishedName) }
foreach ($t in $targets) {
  if (-not ((Get-GPInheritance -Server $pdc -Target $t).GpoLinks | Where-Object DisplayName -eq $name)) { New-GPLink -Server $pdc -Name $name -Target $t -LinkEnabled Yes | Out-Null }
}
"$(if ($made) {'Made'} else {'Updated'}) Group Policy '$name', linked to $($targets -join '; ')."
"""

REMOVE_SCRIPT = r"""$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory, GroupPolicy
$name = __NAME__
$pdc = (Get-ADDomain).PDCEmulator
if (Get-GPO -Server $pdc -Name $name -ErrorAction SilentlyContinue) { Remove-GPO -Server $pdc -Name $name; "Removed Group Policy '$name'." }
else { "There was no Group Policy '$name' (already gone)." }
"""


def _q(s):
    return "'" + str(s).replace("'", "''") + "'"


def task_arg(cust):
    """powershell.exe arguments for the task: the share installer, only when the agent is missing."""
    import agent_update
    path, args = agent_update._installer(cust)          # validated: UNC .ps1, plain args
    inner = TASK_SCRIPT.replace("__PATH__", _q(path)).replace("__ARGS__", args)
    return "-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand " + \
        base64.b64encode(inner.encode("utf-16-le")).decode("ascii")


def gpo_script(cust):
    return (GPO_SCRIPT.replace("__NAME__", _q(NAME)).replace("__TASK__", _q(TASK)).replace("__ARG__", _q(task_arg(cust)))
            .replace("__EXT__", _q(EXT)))


def _run(cust, script):
    import ad
    import onboard
    try:
        dc = ad.pick_dc(cust)
    except A.ActionError as e:
        raise A.ActionError(f"Needs a domain controller the hub can reach: {e}")
    return A._ps(cust, dc, onboard.as_system(script)), dc


def script_file(cust):
    """The same setup as a .ps1 to run by hand on a DC as a Domain Admin (when the hub's account isn't an admin there)."""
    return ("# Makes the Group Policy '" + NAME + "' for customer " + cust + " (monitoring hub).\r\n"
            "# Run ONCE on a domain controller, in PowerShell opened with 'Run as administrator', signed in as a Domain Admin:\r\n"
            "#   powershell -ExecutionPolicy Bypass -File .\\Make-WifiAgentGpo.ps1\r\n"
            "# Run the FILE (don't paste it into the window line by line), and run it again if it stops part-way.\r\n"
            "# Safe to run again. The hub shows the policy as on after its next scan (Scan now).\r\n"
            + gpo_script(cust).replace("\r\n", "\n").replace("\n", "\r\n"))


def setup(cust, user):
    import discovery
    try:
        out, dc = _run(cust, gpo_script(cust))
    except A.ActionError as e:
        if "denied" in str(e).lower():
            raise A.ActionError("The hub's account isn't an administrator on the domain controller, so it can't make Group "
                                "Policies. Press Download setup script and run it once on a DC as a Domain Admin, then Scan now.")
        raise
    msg = (out.splitlines() or [""])[-1]
    discovery._upd(cust, lambda s: s.__setitem__("wifi_gpo", {"at": time.time(), "by": user, "result": msg[:300]}))
    A.audit({"customer": cust, "machine": dc, "action": "fix", "fix": "wifi-agent-gpo", "stage": "done", "user": user,
             "result": msg[:300]})
    return (f"{msg} Laptops pick it up within about 90 minutes of someone signing in (or straight away with "
            "gpupdate /force), then install the agent 5 minutes after the next sign-in, or at 12:00.")


def remove(cust, user):
    import discovery
    out, dc = _run(cust, REMOVE_SCRIPT.replace("__NAME__", _q(NAME)))
    discovery._upd(cust, lambda s: s.pop("wifi_gpo", None))
    msg = (out.splitlines() or [""])[-1]
    A.audit({"customer": cust, "machine": dc, "action": "fix", "fix": "wifi-agent-gpo-remove", "stage": "done", "user": user,
             "result": msg[:300]})
    return msg + " PCs delete its scheduled task at their next policy refresh; agents already installed stay."
