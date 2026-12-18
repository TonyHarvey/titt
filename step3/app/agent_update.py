"""Push the Windows agent to machines from the hub, instead of waiting for their next restart.

The hub can't read the file share itself over WinRM (that's the Kerberos "double hop"), so it
asks the machine to run Install-Monitoring.ps1 from the share as SYSTEM, exactly like the
startup GPO does (same computer account, same share, same arguments).

remote.json, per customer:
  "agent_installer": "\\\\domain\\share\\...\\agent\\Install-Monitoring.ps1",
  "agent_args": "-PrometheusIP 192.168.60.21 -EnableRemoteUpdates"

Customers with no file share (a workgroup such as home, hub 2.46.4): the machine downloads the agent zip itself from
the latest GitHub release through a short-lived link (the hub's GitHub token stays on the hub), checks its SHA256,
and runs that Install-Monitoring.ps1 with the Prometheus address it already allows in its firewall. WinRM settings
are left exactly as they are (no -EnableRemoteUpdates), so the hub keeps its way in.
"""
import re
import store

import actions as A
from common import agent_version_q, prom
from version import AGENT_VERSION

TASK = "Monitoring agent update"
ARGS_RE = re.compile(r"^[\w .:\-]{0,300}$")


def _q(s):
    return "'" + s.replace("'", "''") + "'"


def _installer(customer):
    c = A.conf(customer)
    path, args = c.get("agent_installer", ""), c.get("agent_args", "")
    if not path:
        raise A.ActionError(f"Add \"agent_installer\" and \"agent_args\" for '{customer}' to remote.json first "
                            "(see INSTALL-GUIDE Part I).")
    if not re.fullmatch(r"\\\\[^\x00-\x1f'\"]+\.ps1", path) or not ARGS_RE.match(args):
        raise A.ActionError("agent_installer / agent_args in remote.json look wrong.")
    return path, args


def has_share(customer):
    try:
        return bool(A.conf(customer).get("agent_installer"))
    except A.ActionError:
        return False


def _direct():
    """(signed url, SHA256, version) of the latest agent zip on GitHub, for machines with no share to install from."""
    import hashlib
    import agent_publish
    import github_update as G
    if not G.configured():
        raise A.ActionError("This customer has no agent file share, so the machine downloads the agent from GitHub, "
                            "and that needs Settings > Hub upkeep > Updates from GitHub set up first.")
    try:
        info = G.check(force=True)
        asset = info.get("agent_asset")
        if not asset:
            raise A.ActionError("The latest GitHub release has no agent zip.")
        _, data = G.agent_zip()
        url = G.signed_url(asset["id"])
    except G.UpdateError as e:
        raise A.ActionError(str(e))
    ver = agent_publish._check_zip(data)
    if ver != AGENT_VERSION:
        raise A.ActionError(f"GitHub's latest agent is {ver} but this hub expects {AGENT_VERSION}. Update the hub first "
                            "(Settings > Hub upkeep), so both match.")
    return url, hashlib.sha256(data).hexdigest().upper(), ver


def direct_prefix(url, sha, want):
    """PowerShell that downloads and unpacks the agent on the machine and sets $arg for the installer task."""
    return f"""$ErrorActionPreference = 'Stop'
$fw = Get-NetFirewallRule -DisplayName 'windows_exporter (monitoring)' -ErrorAction SilentlyContinue | Get-NetFirewallAddressFilter
$ips = @($fw.RemoteAddress | Where-Object {{ $_ -match '^\\d{{1,3}}(\\.\\d{{1,3}}){{3}}$' }})
if ($ips.Count -ne 1) {{ throw "Couldn't tell which Prometheus server this PC reports to (firewall rule 'windows_exporter (monitoring)' allows: $($fw.RemoteAddress -join ', ')). Run Install-Monitoring.ps1 -PrometheusIP <address> at the PC once." }}
$src = Join-Path $env:ProgramData 'monitoring-agent-src'
Remove-Item -Recurse -Force $src -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $src | Out-Null
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$ProgressPreference = 'SilentlyContinue'
Invoke-WebRequest -Uri {_q(url)} -OutFile "$src\\agent.zip" -UseBasicParsing -TimeoutSec 300
if ((Get-FileHash -Algorithm SHA256 "$src\\agent.zip").Hash -ne {_q(sha)}) {{ throw 'The downloaded agent zip did not match its checksum; nothing changed.' }}
Expand-Archive -Path "$src\\agent.zip" -DestinationPath $src -Force
$new = (Get-Content "$src\\agent\\VERSION.txt" -Raw).Trim()
if ($new -ne {_q(want)}) {{ throw "The zip holds agent $new, not {want}; nothing changed." }}
Get-ChildItem $src -Recurse -File | Unblock-File -ErrorAction SilentlyContinue
$arg = '-NoProfile -ExecutionPolicy Bypass -File "' + $src + '\\agent\\Install-Monitoring.ps1" -PrometheusIP ' + $ips[0]
"""


def script(customer, wait=True, direct=None):
    """The update script for a machine. direct = _direct()'s result to reuse for several machines (no share)."""
    if has_share(customer):
        path, args = _installer(customer)
        arg = '-NoProfile -ExecutionPolicy Bypass -File "' + path + '" ' + args
        pre = "$arg = " + _q(arg) + "\n"
    else:
        pre = direct_prefix(*(direct or _direct()))
    s = pre + f"""Remove-Item -Force -ErrorAction SilentlyContinue 'C:\\ProgramData\\monitoring-uninstalled.txt'
$ver = 'C:\\ProgramData\\monitoring\\VERSION.txt'
$before = if (Test-Path $ver) {{ (Get-Content $ver -Raw).Trim() }} else {{ 'unknown' }}
Unregister-ScheduledTask -TaskName {_q(TASK)} -Confirm:$false -ErrorAction SilentlyContinue
$a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $arg
$p = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$st = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 20) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName {_q(TASK)} -Action $a -Principal $p -Settings $st -Force | Out-Null
Start-ScheduledTask -TaskName {_q(TASK)}
"""
    if not wait:
        return s + '"Agent update started (was $before)."\n'
    return s + f"""$deadline = (Get-Date).AddSeconds(100)
do {{ Start-Sleep 5; $t = Get-ScheduledTask -TaskName {_q(TASK)} }} while ($t.State -eq 'Running' -and (Get-Date) -lt $deadline)
$i = Get-ScheduledTaskInfo -TaskName {_q(TASK)}
$after = if (Test-Path $ver) {{ (Get-Content $ver -Raw).Trim() }} else {{ 'unknown' }}
if ($t.State -eq 'Running') {{ "Still installing (was $before). It carries on in the background; the Overview badge clears when it's done."; return }}
Unregister-ScheduledTask -TaskName {_q(TASK)} -Confirm:$false -ErrorAction SilentlyContinue
Start-ScheduledTask -TaskName 'Monitoring inventory' -ErrorAction SilentlyContinue
if ($i.LastTaskResult -ne 0) {{ throw "The installer failed (result $('0x{{0:X}}' -f $i.LastTaskResult)). Details: C:\\ProgramData\\monitoring\\agent-install.log" }}
"Agent updated: $before -> $after."
"""


def outdated(customer):
    """Online Windows machines not on the latest agent."""
    vers = {l.get("instance"): l.get("version", "") for l, _ in
            prom(agent_version_q(f'customer="{customer}"'))}
    up = [l["instance"] for l, v in prom(f'up{{customer="{customer}",job="windows"}}') if v == 1]
    return sorted(m for m in up if vers.get(m) != AGENT_VERSION)


def _vm_route(c, m):
    """(host, vmid) when this machine should be updated through its Proxmox host instead: it's a Windows VM there, its
    job-channel agent isn't online, and WinRM doesn't answer (hub 2.71.0). None otherwise."""
    try:
        import agent_jobs
        if agent_jobs.mode(c) != "winrm" and agent_jobs.online(c, m):
            return None
        import pve_vm_agent
        if not pve_vm_agent.has_hosts(c):
            return None
        ip = A.machine_ip(c, m)
        vm = pve_vm_agent.find_vm(c, m, ip)
        if vm and not A.port_open(ip, 5985):
            return vm
    except Exception:
        pass
    return None


def start(c, todo, s, user, how):
    """Start the update on these machines: the job channel or WinRM (A._ps), or through the Proxmox host for VMs that have
    neither. Returns one line per machine."""
    import pve_vm_agent
    results, vms = [], []
    for m in todo:
        vm = _vm_route(c, m)
        if vm:
            vms.append((m, *vm))
            continue
        if A.no_account(c, m.split(":")[0]):
            results.append(f"{m}: skipped (no admin account for it)")
            continue
        try:
            A.machine_ip(c, m)
            A._ps(c, m, s)
            A.audit({"customer": c, "machine": m, "action": "fix", "fix": "update-agent", "stage": "done",
                     "user": user, "result": f"started ({how})"})
            results.append(f"{m}: started")
        except A.WinRMClosed:
            try:
                why = pve_vm_agent.why_not(c, m)
            except Exception:
                why = ""
            results.append(f"{m}: not reachable (WinRM is off there and it isn't on the job channel yet"
                           + (f"; {why}" if why else ": set it up on Customer > Agents, or turn WinRM on at the PC") + ")")
        except Exception as e:
            results.append(f"{m}: failed ({str(e)[:160]})")
    if vms:
        done = pve_vm_agent.update(c, vms, user)
        results += [done[m] for m, _, _ in vms]
    return results


def update_all(user, customer=None):
    """Start the agent update on every online machine that's behind: one customer's, or every customer's."""
    customers = [c for c in store.read(A.CONF_FILE) if not customer or c == customer]
    results = []
    for c in customers:
        try:
            todo = outdated(c)
            if not todo:
                continue
            s = script(c, wait=False)
        except Exception as e:
            results.append(f"{c}: {e}")
            continue
        results += start(c, todo, s, user, "bulk")
    return results or [f"Every online machine is already on agent v{AGENT_VERSION}."]
