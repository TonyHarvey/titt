"""Uninstall the monitoring agent from a machine and stop checking it (hub 2.38.0 / agent 1.5.1).

Windows (over WinRM, as the hub's admin account):
  * leaves C:\\ProgramData\\monitoring-uninstalled.txt so the startup Group Policy doesn't put the agent back
    (Install-Monitoring.ps1 1.5.1+ skips a PC with that file when it runs as SYSTEM; the hub's own Deploy and
    "Update the monitoring agent" delete it first, and an admin running the installer by hand reinstalls as usual)
  * stops and deletes the agent's scheduled tasks (inventory, events, backups, CPU temperature, and the hub's
    one-off helper tasks)
  * uninstalls windows_exporter (its MSI; if that fails, deletes the service and its folder)
  * deletes the port 9182 firewall rule, the "Report a PC problem" shortcut, C:\\ProgramData\\monitoring
  * removes the PawnIO driver if the hub installed it for CPU temperature
  WinRM is left as it is, so the hub can still deploy the agent again later.

Then the hub stops checking it: takes it off "Added by the hub" (the site stops scraping within ~5 minutes), puts
it on discovery's ignored list (so a scan or automatic deploy doesn't reinstall it), and silences its alerts for
7 days. A machine in the site's own target files has to be taken out there too; the result says how.

Linux: the hub has no login on Linux machines, so Remove takes it off the hub's list and shows the one command to
run on it.
"""
import logging
import time

import actions as A

log = logging.getLogger("agent_remove")
MARKER = r"C:\ProgramData\monitoring-uninstalled.txt"
SILENCE_HOURS = 7 * 24
LINUX_CMD = "sudo apt remove --purge -y prometheus-node-exporter"

SCRIPT = r"""$ErrorActionPreference = 'Continue'
$base = 'C:\ProgramData\monitoring'
$done = @(); $left = @()
Set-Content -Path '__MARKER__' -Value ("The monitoring agent was removed by the hub on $(Get-Date -Format s). The startup " +
  "policy won't reinstall it while this file exists. To put it back: Deploy from the hub, or delete this file.")

# scheduled tasks
$names = 'Monitoring inventory', 'Monitoring events', 'Monitoring backups', 'Monitoring CPU temperature',
         'Monitoring agent update', 'Monitoring winget', 'Monitoring uninstall', 'Monitoring share check', 'TITT job agent'
$n = 0
foreach ($t in @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $names -contains $_.TaskName })) {
  # the job agent may be the one running this: unregister it but let it finish (it stops once its files are gone)
  if ($t.TaskName -ne 'TITT job agent') { Stop-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath -ErrorAction SilentlyContinue }
  Unregister-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath -Confirm:$false -ErrorAction SilentlyContinue
  $n++
}
if ($n) { $done += "$n scheduled tasks" }
$other = @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -like 'Monitoring*' } | ForEach-Object { $_.TaskName })
Start-Sleep 2

# windows_exporter
$keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
foreach ($a in @(Get-ItemProperty $keys -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -like 'windows_exporter*' })) {
  if ($a.PSChildName -match '^\{[0-9A-Fa-f-]{36}\}$') {
    $p = Start-Process msiexec.exe -ArgumentList '/x', $a.PSChildName, '/qn', '/norestart' -Wait -PassThru
    if ($p.ExitCode -in 0, 1605, 3010) { $done += "windows_exporter $($a.DisplayVersion)" }
    else { $left += "windows_exporter's uninstaller returned $($p.ExitCode)" }
  }
}
if (Get-Service windows_exporter -ErrorAction SilentlyContinue) {
  Stop-Service windows_exporter -Force -ErrorAction SilentlyContinue
  sc.exe delete windows_exporter | Out-Null
  Start-Sleep 2
  if (Get-Service windows_exporter -ErrorAction SilentlyContinue) { $left += 'the windows_exporter service (goes at the next restart)' }
  else { $done += 'windows_exporter service' }
}
Remove-Item -Recurse -Force 'C:\Program Files\windows_exporter' -ErrorAction SilentlyContinue

# firewall rule and shortcut
$fw = @(Get-NetFirewallRule -DisplayName 'windows_exporter*' -ErrorAction SilentlyContinue)
if ($fw) { $fw | Remove-NetFirewallRule -ErrorAction SilentlyContinue; $done += 'port 9182 firewall rule' }
$lnk = "$env:PUBLIC\Desktop\Report a PC problem.lnk"
if (Test-Path $lnk) { Remove-Item -Force $lnk -ErrorAction SilentlyContinue; $done += 'Report a PC problem shortcut' }

# PawnIO, only where the hub put it for CPU temperature
$pawn = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\PawnIO' -ErrorAction SilentlyContinue
if ($pawn -and (Test-Path "$base\cpu-temp.on")) {
  $exe = if ($pawn.UninstallString -match '^\s*"([^"]+)"') { $Matches[1] } else { ($pawn.UninstallString -split '\s+-')[0].Trim() }
  if ($exe -and (Test-Path $exe)) {
    $p = Start-Process -FilePath $exe -ArgumentList '-uninstall', '-silent' -PassThru
    if (-not $p.WaitForExit(90000)) { try { $p.Kill() } catch { } }
  }
  if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\PawnIO') { $left += 'the PawnIO driver (remove it in Settings > Apps)' }
  else { $done += 'PawnIO driver' }
}

# services the hub switched off stay off: say which
$ds = Get-ItemProperty 'HKLM:\SOFTWARE\Monitoring\DisabledServices' -ErrorAction SilentlyContinue
if ($ds) {
  $svcs = @($ds.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { $_.Name })
  if ($svcs) { $left += "services the hub switched off are still off: $($svcs -join ', ')" }
}

# files
if (Test-Path $base) {
  Remove-Item -Recurse -Force $base -ErrorAction SilentlyContinue
  if (Test-Path $base) { $left += "some files in $base were in use (delete the folder after a restart)" } else { $done += $base }
}
'UNINSTALLED: ' + $(if ($done) { $done -join ', ' } else { 'nothing was installed' })
if ($left) { 'LEFT: ' + ($left -join '; ') }
if ($other) { 'OTHER_TASKS: ' + ($other -join ', ') }
""".replace("__MARKER__", MARKER)


def summarize(out):
    lines = {k: "" for k in ("UNINSTALLED", "LEFT", "OTHER_TASKS")}
    for l in out.splitlines():
        k, _, v = l.partition(": ")
        if k in lines:
            lines[k] = v.strip()
    if not lines["UNINSTALLED"]:
        raise A.ActionError("The uninstall didn't report back: " + (out.strip()[-300:] or "no output"))
    msg = f"Removed: {lines['UNINSTALLED']}."
    if lines["LEFT"]:
        msg += f" Still there: {lines['LEFT']}."
    if lines["OTHER_TASKS"]:
        msg += f" Left as they are: {lines['OTHER_TASKS']} (tasks the hub scheduled for a restart or a safety check)."
    return msg


def _run(cust, name):
    """Runs the script by machine name (address from the agent), else by the address discovery recorded."""
    try:
        return A._ps(cust, name, SCRIPT)
    except A.ActionError as e:
        import discovery
        rec = discovery.settings(cust).get("added", {}).get(name) or {}
        if "address known" not in str(e) or not rec.get("ip") or not discovery._in_site(cust, rec["ip"]):
            raise
        sess = discovery._session_ip(cust, rec["ip"])
        script = (f"if ($env:COMPUTERNAME -ne '{name}') {{ throw \"That address ({rec['ip']}) is now $env:COMPUTERNAME, "
                  f"not {name}. Nothing was changed.\" }}\n" + SCRIPT)
        r = sess.run_ps(script) if len(script) <= A.INLINE_MAX else A._run_long(sess, script)
        out, err = r.std_out.decode(errors="replace").strip(), r.std_err.decode(errors="replace").strip()
        if r.status_code != 0:
            raise A.ActionError(f"{name}: {A.clean_ps_error(err) or out or 'remote command failed'}"[:1500])
        return out


def _stop_checking(cust, name, user, job):
    """Off the hub's list, on discovery's ignored list, alerts silenced. Returns what the person still has to do."""
    import discovery
    was_added = {}

    def f(s):
        was_added.update(s.get("added", {}).pop(name, None) or {})
        if was_added:
            s.setdefault("removed", {})[name] = {"at": time.time(), "by": user}
        if job == "windows":
            s.get("found", {}).pop(name.upper(), None)
            s.setdefault("ignored", {})[name.upper()] = {"name": name, "ip": was_added.get("ip", ""),
                                                         "label": "agent uninstalled", "by": user, "at": time.time()}
    sid = None
    try:
        import noise
        sid = noise.create_silence({"customer": cust, "instance": name}, SILENCE_HOURS,
                                   f"Monitoring agent uninstalled from {name} by {user}", user)
        quiet = " Its alerts are silenced for 7 days (lifted if you deploy it again)."
    except Exception as e:
        log.warning("silence for %s/%s failed: %s", cust, name, e)
        quiet = ""

    def g(s):
        f(s)
        if job == "windows":   # lets the scan find it again at once, though it was checked in the last 7 days
            s.setdefault("uninstalled", {})[name.upper()] = {"at": time.time(), "silence": sid}
    discovery._upd(cust, g)
    if was_added:
        return "The site stops checking it within 5 minutes." + quiet
    folder = "/etc/prometheus/targets-linux/" if job == "linux" else "/etc/prometheus/targets/"
    return (f"{name} is in the site's own list of machines, so take it out there too: on the site's Prometheus container "
            f"delete its file or entry under {folder} (Prometheus notices by itself)." + quiet)


def uninstall(cust, name, confirm, user):
    """Windows: remove the agent, then stop checking the machine."""
    if (confirm or "").strip().upper() != name.upper():
        raise A.ActionError(f"Type {name} in the box to confirm. Nothing was changed.")
    A.audit({"customer": cust, "machine": name, "action": "fix", "fix": "uninstall-agent", "stage": "requested", "user": user})
    try:
        out = summarize(_run(cust, name))
    except Exception as e:
        A.audit({"customer": cust, "machine": name, "action": "fix", "fix": "uninstall-agent", "stage": "failed",
                 "user": user, "result": str(e)[:500]})
        msg = str(e)
        if not isinstance(e, A.ActionError):
            msg = f"{name}: {e}"
        raise A.ActionError(msg + " The hub is still checking it.")
    rest = _stop_checking(cust, name, user, "windows")
    try:      # hub 2.58.0: its job-channel agent goes too
        import agent_jobs
        agent_jobs.forget_machine(cust, name)
    except Exception:
        pass
    res = (f"Monitoring agent uninstalled from {name}. {out} {rest} "
           "To monitor it again: Customer > Agents, press undo next to it under Ignored, then Deploy agent. No waiting.")
    A.audit({"customer": cust, "machine": name, "action": "fix", "fix": "uninstall-agent", "stage": "done", "user": user,
             "result": res[:500]})
    A.notify(f"Agent uninstalled from {name}", f"{user} uninstalled the monitoring agent from {cust}/{name}.\n\n{res}")
    return res


def remove_linux(cust, name, user):
    rest = _stop_checking(cust, name, user, "linux")
    A.audit({"customer": cust, "machine": name, "action": "fix", "fix": "discovery-remove", "stage": "done", "user": user,
             "result": "linux"})
    return (f"{name} is off the hub's list. {rest} The hub can't log in to Linux machines, so to remove the exporter "
            f"run this on {name}: {LINUX_CMD}")
