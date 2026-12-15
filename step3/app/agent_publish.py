"""Put the Windows agent on the customer's file share from the hub (hub 2.20.0).

Agents install and update from the share (startup GPO, or the hub's "Update agents" which runs the share's
installer as SYSTEM). Before this, a new agent meant copying the zip there by hand. Now:

  1. the hub downloads agent-X.Y.Z.zip from the latest GitHub release and checks it (only agent/ files,
     VERSION.txt = this hub's AGENT_VERSION, SHA256),
  2. it asks the file server that holds the share (over WinRM, as the hub's account, which is a local admin
     there) to fetch the same zip through a 5-minute GitHub link (the hub's token never leaves the hub),
     check the SHA256 again, and copy it over the agent folder on its local disk (no "double hop"),
  3. then it starts the agent update on every online machine that's behind.

Customer > Agents: pick the file server once, then "Put agent X on the share and update all". With
"automatically" ticked, the 15-minute watcher does it by itself after the hub has updated to a new version.
Settings per customer in STATE_DIR/agent-share.json.
"""
import hashlib
import io
import json
import logging
import os
import re
import time
import zipfile

import actions as A
from version import AGENT_VERSION

STATE_DIR = os.environ.get("STATE_DIR", "/var/lib/alert-assistant")
SETTINGS = os.path.join(STATE_DIR, "agent-share.json")
RETRY = 6 * 3600
log = logging.getLogger("agent-publish")


def _load():
    try:
        with open(SETTINGS) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def settings(customer):
    return _load().get(customer, {})


def _save(customer, **kw):
    d = _load()
    d.setdefault(customer, {}).update(kw)
    os.makedirs(STATE_DIR, exist_ok=True)
    with open(SETTINGS + ".tmp", "w") as f:
        json.dump(d, f, indent=1)
    os.replace(SETTINGS + ".tmp", SETTINGS)


def configure(customer, host, path, auto, user):
    host = (host or "").strip()
    path = (path or "").strip()
    if host:
        A.machine_ip(customer, host)        # known machine, not excluded
    if path and not re.fullmatch(r"[A-Za-z]:\\[^\x00-\x1f'\"<>|*?]{1,240}", path):
        raise A.ActionError("Folder should be a local path on that server, like D:\\Data\\Shared\\IT\\agent.")
    _save(customer, host=host, path=path, auto=bool(auto))
    A.audit({"customer": customer, "action": "agent-share-settings", "host": host, "path": path, "auto": bool(auto),
             "user": user, "stage": "done"})


def _q(s):
    return "'" + str(s).replace("'", "''") + "'"


def _unc_dir(customer):
    c = A.conf(customer)
    inst = c.get("agent_installer", "")
    if not inst:
        raise A.ActionError("Add \"agent_installer\" for this customer to remote.json first (INSTALL-GUIDE Part I).")
    return inst.rsplit("\\", 1)[0]


def guess_host(customer):
    """The server named in the agent_installer path, if it's one of the customer's machines (not a domain DFS name)."""
    try:
        h = _unc_dir(customer).lstrip("\\").split("\\")[0]
        if "." in h:
            return ""       # a domain (DFS) name: it resolves to a DC, which only holds the namespace, not the files
        A.machine_ip(customer, h)
        return h
    except Exception:
        return ""


def _check_zip(data):
    """Version inside the agent zip, after checking its layout."""
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise A.ActionError("The agent file from GitHub isn't a zip.")
    for n in z.namelist():
        if n.startswith("/") or ".." in n.split("/") or not n.startswith("agent/"):
            raise A.ActionError(f"Unexpected file in the agent zip: {n[:80]}")
    for need in ("agent/Install-Monitoring.ps1", "agent/VERSION.txt"):
        if need not in z.namelist():
            raise A.ActionError(f"The agent zip has no {need}.")
    return z.read("agent/VERSION.txt").decode(errors="replace").strip()


def publish_script(unc_dir, path, url, sha, want, fresh=False):
    return f"""$ErrorActionPreference = 'Stop'
$unc = {_q(unc_dir)}; $override = {_q(path)}; $url = {_q(url)}; $sha = {_q(sha)}; $want = {_q(want)}; $fresh = ${'true' if fresh else 'false'}
if ($override) {{ $dest = $override }} else {{
  $p = $unc.TrimStart('\\').Split('\\')
  $sh = Get-SmbShare -Name $p[1] -ErrorAction SilentlyContinue
  if (-not $sh) {{ throw "$env:COMPUTERNAME has no share called '$($p[1])'. Pick the server that holds the agent share, or type the agent folder's local path." }}
  $dest = $sh.Path
  if ($p.Count -gt 2) {{ $dest = $sh.Path.TrimEnd('\\') + '\\' + (($p[2..($p.Count - 1)]) -join '\\') }}
}}
if (-not $fresh -and -not (Test-Path (Join-Path $dest 'Install-Monitoring.ps1'))) {{ throw "$dest doesn't look like the agent folder (no Install-Monitoring.ps1 there)." }}
$old = if (Test-Path "$dest\\VERSION.txt") {{ (Get-Content "$dest\\VERSION.txt" -Raw).Trim() }} else {{ 'unknown' }}
$tmp = Join-Path $env:TEMP ('hub-agent-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp | Out-Null
try {{
  $zip = "$tmp\\agent.zip"
  [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
  $ProgressPreference = 'SilentlyContinue'
  Invoke-WebRequest -Uri $url -OutFile $zip -UseBasicParsing -TimeoutSec 300
  if ((Get-FileHash -Algorithm SHA256 $zip).Hash -ne $sha) {{ throw 'The downloaded agent zip did not match its checksum; nothing changed.' }}
  Expand-Archive -Path $zip -DestinationPath "$tmp\\x"
  $new = (Get-Content "$tmp\\x\\agent\\VERSION.txt" -Raw).Trim()
  if ($new -ne $want) {{ throw "The zip holds agent $new, not $want; nothing changed." }}
  $bak = Join-Path $env:ProgramData ("monitoring-agent-backup\\" + $old)
  if (-not (Test-Path $bak)) {{ New-Item -ItemType Directory -Force -Path $bak | Out-Null; Copy-Item -Recurse -Force "$dest\\*" $bak }}
  Copy-Item -Recurse -Force "$tmp\\x\\agent\\*" $dest
  Get-ChildItem $dest -Recurse -File | Unblock-File -ErrorAction SilentlyContinue
  # Double-check through the share path the machines use (a domain/DFS path can lead to another server).
  # Read it as SYSTEM in a one-off task: this remote session can't open network paths itself (double hop).
  $chk = Join-Path $env:ProgramData 'monitoring-share-check.txt'
  Remove-Item -Force $chk -ErrorAction SilentlyContinue
  $cmd = "try {{ (Get-Content -Raw -LiteralPath '" + $unc.Replace("'", "''") + "\\VERSION.txt').Trim() | Set-Content -LiteralPath '$chk' }} catch {{ ('ERR ' + `$_.Exception.Message) | Set-Content -LiteralPath '$chk' }}"
  $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmd))
  $tn = 'Monitoring share check'
  Register-ScheduledTask -TaskName $tn -Force -Action (New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -NonInteractive -EncodedCommand $enc") -Principal (New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount) | Out-Null
  Start-ScheduledTask -TaskName $tn
  $deadline = (Get-Date).AddSeconds(40)
  while (-not (Test-Path $chk) -and (Get-Date) -lt $deadline) {{ Start-Sleep 2 }}
  Unregister-ScheduledTask -TaskName $tn -Confirm:$false -ErrorAction SilentlyContinue
  $seen = if (Test-Path $chk) {{ (Get-Content -Raw $chk).Trim() }} else {{ 'ERR no answer' }}
  Remove-Item -Force $chk -ErrorAction SilentlyContinue
  if ($seen -like 'ERR*') {{ "Agent on the share: $old -> $new ($dest on $env:COMPUTERNAME; previous copy kept in $bak). Couldn't double-check $unc ($seen)." }}
  elseif ($seen -ne $new) {{ throw "Copied agent $new into $dest on $env:COMPUTERNAME, but machines reading $unc still get $seen. That share path leads to a different folder or server (for a domain/DFS path, see the folder's Properties > DFS tab on any PC), so pick that server, or type the right local folder, under File server and automatic updates." }}
  else {{ "Agent on the share: $old -> $new ($dest on $env:COMPUTERNAME, checked via $unc; previous copy kept in $bak)" }}
}} finally {{ Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue }}
"""


def publish(customer, user):
    """Copy the agent from the latest GitHub release onto the customer's share. Returns a message."""
    import github_update as G
    s = settings(customer)
    host = s.get("host") or guess_host(customer)
    if not host:
        raise A.ActionError("Pick the file server that holds the agent share first (Customer > Agents).")
    try:
        info = G.check(force=True)
        asset = info.get("agent_asset")
        if not asset:
            raise A.ActionError("The latest GitHub release has no agent zip.")
        name, data = G.agent_zip()
        url = G.signed_url(asset["id"])
    except G.UpdateError as e:
        raise A.ActionError(str(e))
    ver = _check_zip(data)
    if ver != AGENT_VERSION:
        raise A.ActionError(f"GitHub's latest agent is {ver} but this hub expects {AGENT_VERSION}. Update the hub first "
                            "(Settings > Hub upkeep), so both match.")
    sha = hashlib.sha256(data).hexdigest().upper()
    A.machine_ip(customer, host)
    A.audit({"customer": customer, "machine": host, "action": "agent-publish", "version": ver, "stage": "requested", "user": user})
    try:
        out = A._ps(customer, host, publish_script(_unc_dir(customer), s.get("path", ""), url, sha, ver))
    except Exception as e:
        _save(customer, last_error=str(e)[:300], tried=time.time(), tried_version=ver)
        A.audit({"customer": customer, "machine": host, "action": "agent-publish", "stage": "failed", "result": str(e)[:300]})
        raise
    _save(customer, published=ver, at=time.time(), by=user, last_error="", tried=time.time(), tried_version=ver)
    A.audit({"customer": customer, "machine": host, "action": "agent-publish", "stage": "done", "result": out[:300], "user": user})
    return out.strip().splitlines()[-1] if out.strip() else f"Agent {ver} is on the share."


def update_customer(customer, user):
    import agent_update
    todo = agent_update.outdated(customer)
    if not todo:
        return [f"every online machine is already on {AGENT_VERSION}"]
    s = agent_update.script(customer, wait=False)
    res = []
    for m in todo:
        try:
            A.machine_ip(customer, m)
            A._ps(customer, m, s)
            A.audit({"customer": customer, "machine": m, "action": "fix", "fix": "update-agent", "stage": "done",
                     "user": user, "result": "started (after publish)"})
            res.append(f"{m}: started")
        except Exception as e:
            res.append(f"{m}: failed ({str(e)[:80]})")
    return res


def publish_and_update(customer, user):
    msg = publish(customer, user)
    return msg + " Updating: " + "; ".join(update_customer(customer, user))


def auto(customer):
    """Called by the watcher: publish + update once per new agent version, if switched on."""
    s = settings(customer)
    if not s.get("auto") or s.get("published") == AGENT_VERSION:
        return None
    if s.get("tried_version") == AGENT_VERSION and time.time() - s.get("tried", 0) < RETRY:
        return None
    # GitHub can be ahead of this hub (a new release is out but the hub hasn't been updated yet). That's normal:
    # wait quietly until the hub is updated, instead of failing and emailing every 15 minutes.
    import github_update as G
    try:
        m = re.fullmatch(r"agent-(\d+\.\d+\.\d+)\.zip", (G.check().get("agent_asset") or {}).get("name", ""))
    except G.UpdateError:
        return None
    if not m or m.group(1) != AGENT_VERSION:
        return None
    try:
        msg = publish_and_update(customer, "automatic")
        A.notify(f"Agent {AGENT_VERSION} rolled out ({customer})", msg)
        return msg
    except Exception as e:
        A.notify(f"Agent {AGENT_VERSION} roll-out failed ({customer})",
                 f"The hub couldn't put agent {AGENT_VERSION} on the share: {e}\nIt tries again in 6 hours, or use "
                 "Customer > Agents > Put agent on the share.")
        raise
