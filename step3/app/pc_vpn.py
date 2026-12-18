"""No site box (hub 2.74.0): option "none" on Add a customer, for small offices with no server.

Each PC talks to the hub on its own WireGuard tunnel, and the hub's own Prometheus checks it there:

* Customer > Agents (and the Add a customer card) has "Download a set-up file for a PC". Each download is one PC: the
  hub's root helper (onboard.path, like phone_vpn.py) makes a key pair and a peer on wg0 with the next free address in
  10.99.1.0/24, and the page hands over TITT-Setup-<customer>-<n>.cmd. It holds that PC's VPN key, so it is for one PC.
* Run on the PC (it asks for admin), the file installs WireGuard (MSI signed by WireGuard LLC), brings up the tunnel,
  downloads the agent zip from the hub over it (GET /site/v1/<cust>/agent.zip, SHA-256 written into the file), installs
  it for the hub (-PrometheusIP 10.99.0.1, the job channel straight to the hub's https on 10.99.0.1) and says hello
  (POST /site/v1/<cust>/pc-hello). The hub then puts the PC on the customer's machine list with its VPN address and
  deletes its copy of the PC's key.
* The hub's Prometheus has one extra job, added once by root: http_sd from http://127.0.0.1:<web>/sd/direct (localhost
  only), which lists every machine of every no-site-box customer, labelled with its customer, as job "windows".

What a site box would add and this can't: router, switch, UPS and printer checks, the network map, new-device alerts,
and telling "the whole office is down" from PCs going quiet one by one.
"""
import hashlib
import json
import logging
import os
import re
import secrets
import shutil
import subprocess
import time

import onboard as O

log = logging.getLogger("pc_vpn")
REQ = os.path.join(O.DIR, "pcvpn-request.json")     # [{op, id, cust, endpoint, user}]
STATE = os.path.join(O.DIR, "pcvpn.json")           # [{id, cust, ip, pub, at, by, name, hello}]
NET, FIRST, LAST = "10.99.1.", 2, 254
PROM_CONF = os.environ.get("HUB_PROM_CONF", "/etc/prometheus/prometheus.yml")
JOB_MARK = "titt-direct-pcs"
AGENT_CACHE = os.path.join(os.environ.get("STATE_DIR", "/var/lib/alert-assistant"), "agent-cache")


def conf_path(pid):
    return os.path.join(O.DIR, f"pc-{pid}.conf")


def pcs(cust=None):
    return [p for p in (O._read(STATE, []) or []) if cust is None or p.get("cust") == cust]


def direct_customers():
    return sorted(n for n, st in O.all_status().items() if st.get("where") == "none" and st.get("state") == "ready")


# ------------------------------------------------------------------ web side
def add(cust, user, wait=20):
    """Ask root for a new PC peer. Returns the new id (the .conf appears within seconds)."""
    if not O.NAME_RE.match(cust or "") or O.status(cust).get("where") != "none":
        raise ValueError("That customer has a site box: its PCs get the agent from Customer > Agents.")
    ep = O.settings().get("endpoint", "")
    if not O.ENDPOINT_RE.match(ep or ""):
        raise ValueError("The hub's public address isn't set (Settings > Customers > Add a customer > More options).")
    if len(pcs()) >= LAST - FIRST + 1:
        raise ValueError("Every PC VPN address is in use (10.99.1.2-254). Remove PCs that are gone first.")
    pid = secrets.token_hex(4)
    reqs = O._read(REQ, []) or []
    reqs.append({"op": "add", "id": pid, "cust": cust, "endpoint": ep, "user": user, "at": time.time()})
    O._write(REQ, reqs)
    for _ in range(int(wait * 2)):
        if os.path.exists(conf_path(pid)):
            break
        time.sleep(0.5)
    return pid


def remove(pid, user):
    reqs = O._read(REQ, []) or []
    reqs.append({"op": "remove", "id": pid, "user": user, "at": time.time()})
    O._write(REQ, reqs)


def _agent_zip():
    """(bytes, sha256, version) of the latest agent zip, kept in agent-cache (fetched from GitHub once per version)."""
    import github_update as G
    os.makedirs(AGENT_CACHE, exist_ok=True)
    try:
        name = (G.check().get("agent_asset") or {}).get("name", "")
    except Exception:
        name = ""
    have = sorted(f for f in os.listdir(AGENT_CACHE) if re.fullmatch(r"agent-\d+\.\d+\.\d+\.zip", f))
    if name and name not in have:
        name, data = G.agent_zip()
        if not re.fullmatch(r"agent-\d+\.\d+\.\d+\.zip", name):
            raise ValueError("The latest release's agent zip has an unexpected name.")
        tmp = os.path.join(AGENT_CACHE, name + ".tmp")
        with open(tmp, "wb") as f:
            f.write(data)
        os.replace(tmp, os.path.join(AGENT_CACHE, name))
        have = sorted(set(have) | {name})
    if not have:
        raise ValueError("The hub has no agent zip yet: set up Settings > Hub upkeep > Updates from GitHub.")
    name = name if name in have else have[-1]
    with open(os.path.join(AGENT_CACHE, name), "rb") as f:
        data = f.read()
    return data, hashlib.sha256(data).hexdigest(), name[6:-4]


def agent_zip_bytes():
    return _agent_zip()[0]


def setup_file(pid):
    """TITT-Setup-<cust>-<n>.cmd for one PC: (filename, bytes). None when that PC's key is gone (it said hello)."""
    import agent_jobs
    import discovery as D
    import web_core
    p = next((x for x in pcs() if x.get("id") == pid), None)
    if not p or not os.path.exists(conf_path(pid)):
        return None
    with open(conf_path(pid)) as f:
        conf = f.read()
    _, sha, ver = _agent_zip()
    cust = p["cust"]
    port = os.environ.get("WEB_TLS_PORT", "8443")
    vals = {"__CUST__": cust, "__LABEL__": O.label_of(cust) if hasattr(O, "label_of") else cust, "__ID__": pid,
            "__CONF__": conf, "__TOKEN__": D.token(cust), "__SHA__": sha.upper(), "__AGENTVER__": ver,
            "__WEBPORT__": os.environ.get("WEB_PORT", "8080"), "__HUBURL__": f"https://10.99.0.1:{port}",
            "__PIN__": web_core._cert_fp(), "__ENROLL__": agent_jobs.enroll_token(cust)}
    ps = PC_PS
    for k, v in vals.items():
        ps = ps.replace(k, "'" + str(v).replace("'", "''") + "'")
    n = p["ip"].rsplit(".", 1)[1]
    text = CMD_HEAD.replace("__LABELTXT__", re.sub(r"[^A-Za-z0-9 .&'-]", "", vals["__LABEL__"])) + ps
    return f"TITT-Setup-{cust}-{n}.cmd", text.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8")


def on_hello(cust, body, ip=""):
    """A PC finished its set-up file: put it on the machine list at its VPN address, forget its key."""
    import discovery as D
    import site_setup as S
    body = body if isinstance(body, dict) else {}
    pid, name = str(body.get("id", ""))[:8], str(body.get("name", "")).upper()[:15]
    p = next((x for x in pcs(cust) if x.get("id") == pid), None)
    if not p or not re.fullmatch(r"[A-Z0-9][A-Z0-9_-]{0,14}", name):
        raise ValueError("unknown PC")
    if ip and ip != p["ip"]:
        raise ValueError("hello from the wrong address")
    now = time.time()
    lst = O._read(STATE, []) or []
    for x in lst:
        if x.get("id") == pid:
            x.update(name=name, hello=now)
    O._write(STATE, lst, 0o644)
    try:
        os.remove(conf_path(pid))
    except OSError:
        pass

    def f(s):
        added = s.setdefault("added", {})
        old = next((k for k, a in added.items() if a.get("address") == p["ip"] and k != name), None)
        if old:
            added.pop(old)
        added[name] = {"job": "windows", "address": p["ip"], "role": "workstation", "ip": p["ip"], "at": now,
                       "by": "set-up file"}
        s.get("removed", {}).pop(name, None)
    D._upd(cust, f)
    D.list_log(cust, "added", name, f"PC set-up file, VPN {p['ip']}", "set-up file")
    S._upd(cust, lambda s: s.setdefault("progress", {}).setdefault("stages", {}).update(
        {k: s["progress"]["stages"].get(k) or now for k in ("pc", "done")}))


def sd_direct():
    """http_sd for the hub's own Prometheus: every machine of every no-site-box customer."""
    import discovery as D
    out = []
    for cust in direct_customers():
        for m in D.machine_list(cust, "windows"):
            out.append({"targets": [m["address"]], "labels": {"customer": cust, "name": m["name"], "role": m["role"]}})
    return json.dumps(out)


def stage_rows(cust):
    import site_install as SI
    p = SI.progress(cust)
    t = (p.get("stages") or {}).get("pc")
    return [("A PC set up and reporting", bool(t), t)], p


def card(cust, csrf, esc, back="agents"):
    """PCs with their own VPN: the set-up file button and each PC's state."""
    hid = (f"<input type=hidden name=csrf value='{csrf}'><input type=hidden name=c value='{esc(cust)}'>"
           f"<input type=hidden name=back value={back}>")
    rows = []
    for p in sorted(pcs(cust), key=lambda x: x.get("ip", "")):
        if p.get("hello"):
            state = f"<span class='badge ok'>set up</span> {time.strftime('%d %b %H:%M', time.localtime(p['hello']))}"
        elif os.path.exists(conf_path(p["id"])):
            state = (f"<a class='btn sec' href='/pc-setup/{esc(p['id'])}.cmd'>Download its set-up file</a>")
        else:
            state = "<span class='badge mute'>key gone</span>"
        rows.append(f"<tr><td data-l=PC>{esc(p.get('name') or 'not set up yet')}</td><td data-l=VPN>{esc(p.get('ip', ''))}</td>"
                    f"<td data-l=State>{state}</td><td><form method=post action=/actions/pc-vpn style='margin:0'>{hid}"
                    f"<input type=hidden name=op value=remove><input type=hidden name=id value='{esc(p['id'])}'>"
                    "<button class=sec>Remove</button></form></td></tr>")
    table = ("<table class=stack><tr class=h><th>PC</th><th>VPN</th><th>State</th><th></th></tr>" + "".join(rows) + "</table>"
             if rows else "<p class=muted>No PC set up yet.</p>")
    return (f"<div class=card id=pc-vpn><h2>PCs with their own VPN</h2>"
            "<p>This customer has no site box: each PC talks to the hub over its own VPN. Press the button once per PC, "
            "then run the file on that PC (it asks for admin). It installs WireGuard and the agent, and the PC shows up here. "
            "Each file holds one PC's VPN key: use it on one PC and delete it afterwards.</p>"
            f"<form method=post action=/actions/pc-vpn>{hid}<input type=hidden name=op value=add>"
            "<button>Download a set-up file for a PC</button></form>" + table +
            "<p class=muted>Without a site box there are no router, switch, UPS or printer checks, no network map and no "
            "new-device alerts.</p></div>")


def action(q, user):
    """POST /actions/pc-vpn. Returns the message for the page."""
    import agent_jobs
    cust, op = q.get("c", ""), q.get("op", "")
    if op == "add":
        pid = add(cust, user)
        # these PCs use the job channel straight to the hub's https over their VPN, approved as they join
        ch = agent_jobs.channel(cust)
        want = {"mode": "agent", "auto_approve": True,
                "hub_url": f"https://10.99.0.1:{os.environ.get('WEB_TLS_PORT', '8443')}"}
        if any(ch.get(k) != v for k, v in want.items()):
            agent_jobs._set_channel(cust, **want)
        if os.path.exists(conf_path(pid)):
            return "Set-up file made: press Download its set-up file below, and run it on the PC."
        return "Making the set-up file: it's listed below in a few seconds (refresh)."
    if op == "remove":
        pid = q.get("id", "")
        if not any(p.get("id") == pid and p.get("cust") == cust for p in pcs()):
            raise ValueError("No such PC.")
        remove(pid, user)
        return "Removed: that PC's VPN key no longer works."
    raise ValueError("Unknown request.")


# ------------------------------------------------------------------ root side (onboard.path)
def ensure_prom_job():
    """Add the direct-PCs job to the hub's own Prometheus once (checked with promtool, put back if refused)."""
    try:
        with open(PROM_CONF) as f:
            text = f.read()
    except OSError:
        return False
    if JOB_MARK in text:
        return True
    m = re.search(r"(?m)^scrape_configs:[ \t]*\n", text)
    if not m:
        log.error("no scrape_configs in %s; the direct PCs job wasn't added", PROM_CONF)
        return False
    port = os.environ.get("WEB_PORT", "8080")
    block = (f"  - job_name: \"{JOB_MARK}\"    # hub 2.74.0: PCs of customers with no site box, over their own VPN\n"
             "    scrape_interval: 30s\n"
             "    http_sd_configs:\n"
             f"      - url: \"http://127.0.0.1:{port}/sd/direct\"\n"
             "        refresh_interval: 1m\n"
             "    relabel_configs:\n"
             "      - target_label: job\n"
             "        replacement: windows\n"
             "      - source_labels: [name]\n"
             "        regex: \"(.+)\"\n"
             "        target_label: instance\n"
             "        replacement: \"$1\"\n")
    new = text[:m.end()] + block + text[m.end():]
    bak = PROM_CONF + ".before-direct-pcs"
    shutil.copy2(PROM_CONF, bak)
    with open(PROM_CONF, "w") as f:
        f.write(new)
    tool = O._promtool()
    if tool and subprocess.run([tool, "check", "config", PROM_CONF], capture_output=True).returncode != 0:
        shutil.copy2(bak, PROM_CONF)
        log.error("promtool refused the direct PCs job; %s put back", PROM_CONF)
        return False
    subprocess.run(["systemctl", "reload", "prometheus"], capture_output=True)
    return True


def root_main():
    if not os.path.exists(REQ):
        return
    reqs = O._read(REQ, []) or []
    os.remove(REQ)
    lst = O._read(STATE, []) or []
    try:
        for req in reqs:
            if req.get("op") == "add":
                pid, cust, ep = req.get("id", ""), req.get("cust", ""), req.get("endpoint", "")
                if not re.fullmatch(r"[0-9a-f]{8}", pid) or not O.NAME_RE.match(cust) or not O.ENDPOINT_RE.match(ep):
                    continue
                ensure_prom_job()
                with open(O.WG_CONF) as f:
                    conf = f.read()
                used = {int(x) for x in re.findall(r"10\.99\.1\.(\d+)/32", conf)}
                n = next((i for i in range(FIRST, LAST + 1) if i not in used), None)
                if n is None:
                    continue
                ip = f"{NET}{n}"
                key = O._run(["wg", "genkey"])
                pub = O._run(["wg", "pubkey"], key + "\n")
                with open(O.WG_PUB) as f:
                    hub_pub = f.read().strip()
                with open(O.WG_CONF, "a") as f:
                    f.write(f"\n[Peer]\n# pc: {cust} ({pid})\nPublicKey = {pub}\nAllowedIPs = {ip}/32\n")
                O._run(["wg", "set", "wg0", "peer", pub, "allowed-ips", f"{ip}/32"])
                subprocess.run(["ip", "route", "replace", f"{ip}/32", "dev", "wg0"], capture_output=True)
                client = (f"[Interface]\nPrivateKey = {key}\nAddress = {ip}/32\n\n"
                          f"[Peer]\nPublicKey = {hub_pub}\nEndpoint = {ep}\nAllowedIPs = 10.99.0.1/32\nPersistentKeepalive = 25\n")
                p = conf_path(pid)
                with open(os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
                    f.write(client)
                O._owner(p)
                lst.append({"id": pid, "cust": cust, "ip": ip, "pub": pub, "at": time.time(), "by": req.get("user")})
                log.info("PC VPN %s for %s", ip, cust)
            elif req.get("op") == "remove":
                pid = req.get("id", "")
                pc = next((p for p in lst if p.get("id") == pid), None)
                if not pc:
                    continue
                with open(O.WG_CONF) as f:
                    conf = f.read()
                block = re.compile(r"\n\[Peer\]\n# pc: [^\n]*\(" + re.escape(pid) + r"\)\n(?:(?!\[)[^\n]*\n?)*")
                with open(O.WG_CONF + ".bak", "w") as f:
                    f.write(conf)
                with open(O.WG_CONF, "w") as f:
                    f.write(block.sub("\n", conf))
                subprocess.run(["wg", "set", "wg0", "peer", pc["pub"], "remove"], capture_output=True)
                subprocess.run(["ip", "route", "del", f"{pc['ip']}/32", "dev", "wg0"], capture_output=True)
                if os.path.exists(conf_path(pid)):
                    os.remove(conf_path(pid))
                lst = [p for p in lst if p.get("id") != pid]
                log.info("PC VPN %s removed", pc.get("ip"))
    finally:
        O._write(STATE, lst, 0o644)
        O._owner(STATE)


# ------------------------------------------------------------------ the file the PC runs
CMD_HEAD = r"""@echo off
rem TITT set-up for one PC of __LABELTXT__. Made by the hub. It holds this PC's VPN key: use it on ONE PC, then delete it.
net session >nul 2>&1
if errorlevel 1 (
  powershell -NoProfile -Command "Start-Process -Verb RunAs -FilePath '%~f0'"
  exit /b
)
set "TITT_SELF=%~f0"
powershell -NoProfile -ExecutionPolicy Bypass -Command "$s=[IO.File]::ReadAllText($env:TITT_SELF); $i=$s.IndexOf('#TITT'+'-PS'); & ([scriptblock]::Create($s.Substring($i)))"
echo.
pause
exit /b
#TITT-PS
"""

PC_PS = r"""$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$Cust = __CUST__; $Label = __LABEL__; $Id = __ID__; $Conf = __CONF__; $Token = __TOKEN__; $Sha = __SHA__; $AgentVer = __AGENTVER__
$WebPort = __WEBPORT__; $HubUrl = __HUBURL__; $Pin = __PIN__; $Enroll = __ENROLL__
function Ok($m) { Write-Host " OK  $m" -ForegroundColor Green }
function Stop-Setup($m) { Write-Host " !!  $m" -ForegroundColor Red; throw "TITT set-up stopped: $m" }
function Invoke-Native([string]$exe, [string[]]$arguments) {
  $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
  try { $o = & $exe @arguments 2>&1 | ForEach-Object { "$_" } | Out-String } finally { $ErrorActionPreference = $old }
  $global:NativeExit = $LASTEXITCODE
  $o
}
Write-Host "TITT set-up for $Label, on $env:COMPUTERNAME"
try {
  # 1. WireGuard and this PC's tunnel to the hub
  $wg = Join-Path $env:ProgramFiles 'WireGuard\wireguard.exe'
  if (-not (Test-Path $wg)) {
    $list = (Invoke-WebRequest -UseBasicParsing 'https://download.wireguard.com/windows-client/').Content
    $vers = [regex]::Matches($list, 'wireguard-amd64-([0-9.]+)\.msi') | ForEach-Object { [version]$_.Groups[1].Value } | Sort-Object -Unique
    if (-not $vers) { Stop-Setup "Couldn't find WireGuard's installer on download.wireguard.com." }
    $msi = Join-Path $env:TEMP "wireguard-amd64-$($vers[-1]).msi"
    Invoke-WebRequest -UseBasicParsing "https://download.wireguard.com/windows-client/wireguard-amd64-$($vers[-1]).msi" -OutFile $msi
    $sig = Get-AuthenticodeSignature -FilePath $msi
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'WireGuard LLC') { Remove-Item -Force $msi; Stop-Setup "WireGuard's installer isn't signed by WireGuard LLC; nothing was installed." }
    $p = Start-Process msiexec.exe -ArgumentList "/i `"$msi`" /qn /norestart DO_NOT_LAUNCH=1" -Wait -PassThru
    Remove-Item -Force $msi
    if ($p.ExitCode -ne 0 -or -not (Test-Path $wg)) { Stop-Setup "WireGuard didn't install (msiexec exit $($p.ExitCode))." }
  }
  $dir = Join-Path $env:ProgramData 'titt-vpn'
  New-Item -ItemType Directory -Force -Path $dir | Out-Null
  Invoke-Native icacls.exe @($dir, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F', '/T', '/Q') | Out-Null
  $cf = Join-Path $dir 'titt.conf'
  Set-Content -Path $cf -Encoding ASCII -Value $Conf
  if (Get-Service 'WireGuardTunnel$titt' -ErrorAction SilentlyContinue) {
    Invoke-Native $wg @('/uninstalltunnelservice', 'titt') | Out-Null
    for ($i = 0; $i -lt 20 -and (Get-Service 'WireGuardTunnel$titt' -ErrorAction SilentlyContinue); $i++) { Start-Sleep 1 }
  }
  Invoke-Native $wg @('/installtunnelservice', $cf) | Out-Null
  $up = $false
  for ($i = 0; $i -lt 20; $i++) { Start-Sleep 2; Invoke-Native ping.exe @('-n', '1', '-w', '2000', '10.99.0.1') | Out-Null; if ($NativeExit -eq 0) { $up = $true; break } }
  if (-not $up) { Stop-Setup "The hub doesn't answer over the VPN. Its router must forward UDP $((($Conf -split "`n" | Where-Object { $_ -like 'Endpoint*' }) -split ':')[-1].Trim()) to the hub." }
  Ok "VPN to the hub is up (starts with Windows, works away from the office too)"

  # 2. The agent, from the hub over the VPN
  $tmp = Join-Path $env:TEMP 'titt-agent'
  if (Test-Path $tmp) { Remove-Item -Recurse -Force $tmp }
  New-Item -ItemType Directory -Force -Path $tmp | Out-Null
  $zip = Join-Path $tmp 'agent.zip'
  Invoke-WebRequest -UseBasicParsing -TimeoutSec 300 -Headers @{ Authorization = "Bearer $Token" } "http://10.99.0.1:$WebPort/site/v1/$Cust/agent.zip" -OutFile $zip
  if ((Get-FileHash -Algorithm SHA256 $zip).Hash -ne $Sha) { Stop-Setup "The agent download didn't match its checksum. Run the file again." }
  Expand-Archive -Path $zip -DestinationPath $tmp -Force
  $inst = Get-ChildItem -Path $tmp -Recurse -Filter 'Install-Monitoring.ps1' | Select-Object -First 1
  if (-not $inst) { Stop-Setup "The agent zip has no Install-Monitoring.ps1." }
  & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $inst.FullName -PrometheusIP 10.99.0.1 -HubUrl $HubUrl -HubPin $Pin -Customer $Cust -EnrollToken $Enroll
  if ($LASTEXITCODE) { Stop-Setup "The agent's installer stopped (exit $LASTEXITCODE)." }
  Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
  Ok "Monitoring agent $AgentVer installed"

  # 3. Tell the hub, which adds this PC to the customer's list and forgets this PC's key
  $body = @{ id = $Id; name = $env:COMPUTERNAME } | ConvertTo-Json -Compress
  Invoke-RestMethod -Method Post -TimeoutSec 20 -Uri "http://10.99.0.1:$WebPort/site/v1/$Cust/pc-hello" -ContentType 'application/json' `
    -Headers @{ Authorization = "Bearer $Token" } -Body $body | Out-Null
  Ok "The hub has this PC ($env:COMPUTERNAME): it shows on the hub within a few minutes"
  Write-Host ""
  Write-Host " All done. Delete this set-up file now: it holds this PC's VPN key." -ForegroundColor Cyan
} catch {
  Write-Host " !!  $($_.Exception.Message)" -ForegroundColor Red
}
"""
