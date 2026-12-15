"""SMBv1: explain who still uses it (and for what) before switching it off, and switch off the
SMBv1 *client* on the machines that are still talking it."""
import json
import re

import actions as A
from common import prom

# Runs on the server we want to switch SMBv1 off on. Prints SMB1_BLOCKED + JSON when it's still in use.
SERVER_CHECK = r"""$cut = (Get-Date).AddDays(-30)
$ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-SMBServer/Audit'; Id = 3000; StartTime = $cut } -ErrorAction SilentlyContinue)
if ($ev.Count) {
  $by = $ev | ForEach-Object {
    $d = @{}; ([xml]$_.ToXml()).Event.EventData.Data | ForEach-Object { $d[$_.Name] = "$($_.'#text')".Trim() }
    [pscustomobject]@{ client = ($d.ClientName -replace '^\\\\', ''); time = $_.TimeCreated } } | Group-Object client
  $clients = @($by | ForEach-Object { [pscustomobject]@{ client = $_.Name; count = $_.Count;
      first = ($_.Group.time | Measure-Object -Minimum).Minimum.ToString('dd MMM HH:mm');
      last = ($_.Group.time | Measure-Object -Maximum).Maximum.ToString('dd MMM HH:mm');
      last_ts = ([DateTimeOffset]($_.Group.time | Measure-Object -Maximum).Maximum).ToUnixTimeSeconds() } })
  $sessions = @(Get-SmbSession -ErrorAction SilentlyContinue | Where-Object { $_.Dialect -and [version]$_.Dialect -lt [version]'2.0' } | ForEach-Object {
    $s = $_
    $files = @(Get-SmbOpenFile -SessionId $s.SessionId -ErrorAction SilentlyContinue | Select-Object -First 5 | ForEach-Object { "$($_.ShareRelativePath) on $($_.Path)" })
    [pscustomobject]@{ client = $s.ClientComputerName; user = $s.ClientUserName; dialect = "$($s.Dialect)"; files = $files } })
  $shares = @(Get-SmbShare -Special $false -ErrorAction SilentlyContinue | ForEach-Object Name)
  "SMB1_BLOCKED " + ([pscustomobject]@{ clients = $clients; sessions = $sessions; shares = $shares } | ConvertTo-Json -Depth 4 -Compress)
  return
}
"""

# Runs on a client machine that was seen using SMBv1.
CLIENT_CHECK = r"""$conns = @(Get-SmbConnection -ErrorAction SilentlyContinue | Where-Object { $_.Dialect -and [version]$_.Dialect -lt [version]'2.0' } |
  ForEach-Object { "\\$($_.ServerName)\$($_.ShareName) (user $($_.UserName))" })
$cf = $null
try { $cf = (Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol-Client -ErrorAction Stop).State } catch { }
if (-not $cf -and (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue)) {
  $w = Get-WindowsFeature FS-SMB1-CLIENT, FS-SMB1 -ErrorAction SilentlyContinue | Where-Object Installed | Select-Object -First 1
  $cf = if ($w) { "Installed ($($w.Name))" } else { 'Removed' } }
$mrx = (Get-CimInstance Win32_Service -Filter "Name='mrxsmb10'" -ErrorAction SilentlyContinue).StartMode
$browser = Get-Service Browser -ErrorAction SilentlyContinue
[pscustomobject]@{ smb1_connections = $conns; client_feature = "$cf"; mrxsmb10 = "$mrx"; dc = ((Get-CimInstance Win32_ComputerSystem).DomainRole -ge 4);
  browser = if ($browser) { "$($browser.Status) / $($browser.StartType)" } else { 'not installed' } } | ConvertTo-Json -Compress
"""

DISABLE_CLIENT = r"""$open = @(Get-SmbConnection -ErrorAction SilentlyContinue | Where-Object { $_.Dialect -and [version]$_.Dialect -lt [version]'2.0' } |
  ForEach-Object { "\\$($_.ServerName)\$($_.ShareName)" })
if ($open) { throw "Not changed: this machine is using SMBv1 right now to reach $($open -join ', '). That device needs SMBv2+ first (or a firmware update), otherwise it will stop working." }
# Domain controllers: only switch off Computer Browser (the usual source of their SMBv1 traffic). Never touch the
# SMB client stack there: if the Workstation service stops, Netlogon stops and the DC stops authenticating.
if ((Get-CimInstance Win32_ComputerSystem).DomainRole -ge 4) {
  Stop-Service Browser -ErrorAction SilentlyContinue; Set-Service Browser -StartupType Disabled -ErrorAction SilentlyContinue
  "Domain controller: only the old Computer Browser service was switched off (the SMBv1 client is left alone on DCs). Workstation: $((Get-Service LanmanWorkstation).Status), Netlogon: $((Get-Service Netlogon).Status)."
  return
}
$depBefore = (Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation).DependOnService
$restart = $false; $how = ''; $driver = $false
try {
  $f = Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol-Client -ErrorAction Stop
  if ($f.State -eq 'Enabled') { $r = Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol-Client -NoRestart -ErrorAction Stop; $restart = [bool]$r.RestartNeeded; $how = 'SMB1 client feature removed' }
  else { $how = 'SMB1 client feature already off' }
} catch {
  # older Windows / Server 2016: switch the SMBv1 client driver off directly
  sc.exe config lanmanworkstation depend= bowser/mrxsmb20/nsi | Out-Null
  sc.exe config mrxsmb10 start= disabled | Out-Null
  $restart = $true; $driver = $true; $how = 'SMBv1 client driver (mrxsmb10) disabled'
}
# Workstation must not depend on the SMBv1 driver any more, or it won't start after the restart.
$dep = @((Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation).DependOnService)
if ($dep -contains 'MRxSmb10') { sc.exe config lanmanworkstation depend= ($(@($dep | Where-Object { $_ -ne 'MRxSmb10' }) -join '/')) | Out-Null }
Stop-Service Browser -ErrorAction SilentlyContinue; Set-Service Browser -StartupType Disabled -ErrorAction SilentlyContinue
# Check the Workstation service (and Netlogon, which needs it) are still up; roll back if not.
foreach ($s in 'LanmanWorkstation', 'Netlogon') {
  $svc = Get-Service $s -ErrorAction SilentlyContinue
  if ($svc -and $svc.StartType -eq 'Automatic' -and $svc.Status -ne 'Running') { Start-Service $s -ErrorAction SilentlyContinue }
}
Start-Sleep 3
$bad = @('LanmanWorkstation', 'Netlogon' | Where-Object { $x = Get-Service $_ -ErrorAction SilentlyContinue; $x -and $x.StartType -eq 'Automatic' -and $x.Status -ne 'Running' })
if ($bad) {
  if ($driver) { sc.exe config mrxsmb10 start= auto | Out-Null } else { Enable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol-Client -NoRestart -ErrorAction SilentlyContinue | Out-Null }
  sc.exe config lanmanworkstation depend= ($(@($depBefore) -join '/')) | Out-Null
  Set-Service Browser -StartupType Manual -ErrorAction SilentlyContinue
  foreach ($s in 'LanmanWorkstation', 'Netlogon') { Start-Service $s -ErrorAction SilentlyContinue }
  throw "Rolled back: after the change $($bad -join ' and ') wouldn't run, so SMBv1 client was put back. Now: Workstation $((Get-Service LanmanWorkstation).Status), Netlogon $((Get-Service Netlogon).Status)."
}
"$how; Computer Browser service (an old SMBv1-only network-browsing service) disabled. Workstation and Netlogon checked: running."
if ($restart) { "RESTART_NEEDED: the change finishes at the next restart." }
"""


import os
import time

STATE_DIR = os.environ.get("STATE_DIR", "/var/lib/alert-assistant")
FIXED = os.path.join(STATE_DIR, "smb1_client_fixed.json")


def _fixed():
    try:
        with open(FIXED) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def mark_client_fixed(customer, machine):
    d = _fixed()
    d[f"{customer}|{machine.upper()}"] = time.time()
    os.makedirs(STATE_DIR, exist_ok=True)
    with open(FIXED, "w") as f:
        json.dump(d, f)


def parse(out):
    data = json.loads(out.split("SMB1_BLOCKED", 1)[1].strip() or "{}")
    for k in ("clients", "sessions"):
        v = data.get(k) or []
        data[k] = [v] if isinstance(v, dict) else v
    return data


def _machine_for(customer, name):
    known = {l["instance"].upper(): l["instance"] for l, v in prom(f'up{{customer="{customer}",job="windows"}}')}
    ips = {l.get("address"): l["instance"] for l, _ in prom(f'windows_net_nic_address_info{{customer="{customer}",family="ipv4"}}')}
    return known.get(name.split(".")[0].upper()) or ips.get(name)


def all_clients_fixed(customer, out):
    """True if every device in the audit log has had its SMBv1 client switched off by the hub since its last use."""
    fixed = _fixed()
    for c in parse(out)["clients"]:
        m = _machine_for(customer, c.get("client", ""))
        if not m or fixed.get(f"{customer}|{m.upper()}", 0) <= c.get("last_ts", time.time()):
            return False
    return True


def explain(customer, server, out):
    """Turn SERVER_CHECK's SMB1_BLOCKED output into a readable explanation, checking each client."""
    data = parse(out)
    clients, sessions = data["clients"], data["sessions"]
    fixed = _fixed()
    known = {l["instance"].upper(): l["instance"] for l, v in prom(f'up{{customer="{customer}",job="windows"}}') if v == 1}
    ips = {l.get("address"): l["instance"] for l, _ in prom(f'windows_net_nic_address_info{{customer="{customer}",family="ipv4"}}')}
    lines = [f"Not changed: {len(clients)} device(s) used SMBv1 to talk to {server} in the last 30 days, "
             "and switching it off would cut them off. Details:"]
    fixable, dcs = [], []
    for c in clients:
        name = c.get("client", "")
        m = known.get(name.split(".")[0].upper()) or ips.get(name)
        lines.append(f"\n• {name}{f' ({m})' if m and m != name else ''}: {c.get('count')} SMBv1 connection(s), "
                     f"first {c.get('first')}, last {c.get('last')}.")
        for s in sessions:
            if s.get("client") in (name, m):
                files = "; ".join(s.get("files") or []) or "no files open right now"
                lines.append(f"  Connected right now as {s.get('user')} (SMB {s.get('dialect')}): {files}.")
        if m and fixed.get(f"{customer}|{m.upper()}", 0) > c.get("last_ts", 0):
            lines.append("  Already sorted: its SMBv1 client was switched off by the hub after this.")
            continue
        if not m:
            lines.append("  Not a monitored Windows machine: probably a printer/scanner, NAS or old device. "
                         "Update its firmware or set it to SMB2/SMB3 (often 'SMB version' in its web settings).")
            continue
        try:
            info = json.loads(A._ps(customer, m, CLIENT_CHECK) or "{}")
        except Exception as e:
            lines.append(f"  Couldn't check {m}: {str(e)[:100]}")
            continue
        conns = info.get("smb1_connections") or []
        conns = [conns] if isinstance(conns, str) else conns
        lines.append(f"  On {m}: SMBv1 client {info.get('client_feature') or 'unknown'}, "
                     f"Computer Browser service {info.get('browser')}.")
        if conns:
            lines.append(f"  It's using SMBv1 right now to reach: {', '.join(conns)}.")
        elif "Running" in str(info.get("browser")):
            lines.append("  Likely cause: the old Computer Browser service, which only speaks SMBv1 and pokes the DCs. "
                         "Nothing needs it on a modern network.")
        else:
            lines.append("  No SMBv1 connection open right now: likely an old app or service that connects now and then "
                         "(network browsing, an old backup/scan tool, or a mapped drive to an old device).")
        fixable.append(m)
        if info.get("dc"):
            dcs.append(m)
    if fixable:
        lines.append(f"\nThis is a different fix from the one you just pressed. Next step:\n"
                     f"1. Open {', '.join(fixable)} and press 'Switch off SMBv1 client' (Fix it > Security). That stops "
                     f"those machines connecting out with SMBv1; it doesn't touch their own shares.\n"
                     f"2. After they've restarted (03:00 if Windows needs it), press 'Switch off SMBv1' on {server} again. "
                     "Log entries from machines the hub has already fixed are ignored.\n"
                     "If two servers each name the other, do step 1 on both first.")
    if dcs:
        lines.append(f"\n{', '.join(dcs)} {'is a domain controller' if len(dcs) == 1 else 'are domain controllers'}: there, "
                     "'Switch off SMBv1 client' ONLY switches off the old Computer Browser service. It never touches the "
                     "SMB client or the Workstation service (since hub 2.1.0), needs no restart, and the result shows "
                     "Workstation and Netlogon still running. You can press step 2 straight after it.")
    return "\n".join(lines)
