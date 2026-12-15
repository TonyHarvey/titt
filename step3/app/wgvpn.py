"""Always-on WireGuard VPN for laptops, set up from the hub.

Each laptop gets: WireGuard (official signed MSI if missing), its OWN key pair made on the laptop (the private key
never leaves it), a tunnel that runs as a Windows service from boot (before anyone logs in), and a small SYSTEM task
that stops the tunnel while the laptop is on an office network (recognised by the office router's MAC address) and
starts it everywhere else.

The hub keeps per customer (STATE_DIR/wgvpn.json): the settings, each laptop's VPN address and PUBLIC key, and the
office routers' MAC addresses. The one manual step: add each laptop as a WireGuard "Remote Dial-in User" on the
main DrayTek, with the public key and address the hub shows."""
import ipaddress
import json
import os
import re
import time

import actions as A

STATE = os.path.join(A.STATE_DIR, "wgvpn.json")
TUNNEL = "BWL"
KEY_RE = re.compile(r"^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$")
HOST_RE = re.compile(r"^[A-Za-z0-9.-]{3,253}$")
DOMAIN_RE = re.compile(r"^[A-Za-z0-9.-]{0,253}$")
MAC_RE = re.compile(r"^[0-9A-F]{2}(-[0-9A-F]{2}){5}$")
DEFAULTS = {"endpoint": "203.0.113.50", "port": 51820, "network": "192.168.60.0/24", "pool_start": "192.168.60.231",
            "pool_end": "192.168.60.240", "dns": "192.168.60.6, 192.168.60.8", "domain": "brightwell.local",
            "riverside": False, "riverside_network": "192.168.70.0/24", "server_key": ""}


# ------------------------------------------------------------------ state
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
    os.chmod(tmp, 0o600)
    os.replace(tmp, STATE)


def _cust(d, customer):
    c = d.setdefault(customer, {})
    c.setdefault("settings", {})
    c.setdefault("laptops", {})
    c.setdefault("gateways", [])
    return c


def settings(customer):
    return {**DEFAULTS, **_load().get(customer, {}).get("settings", {})}


def laptops(customer):
    return _load().get(customer, {}).get("laptops", {})


def gateways(customer):
    return _load().get(customer, {}).get("gateways", [])


def ready(customer):
    return bool(KEY_RE.match(settings(customer).get("server_key", "")))


def save_settings(customer, form, user):
    s = settings(customer)
    key = "".join(form.get("server_key", "").split())
    if key:
        if not KEY_RE.match(key):
            raise A.ActionError("That isn't a WireGuard public key (44 characters ending in =). On the main DrayTek: "
                                "VPN and Remote Access >> WireGuard > Server Public Key > Copy to Clipboard.")
        s["server_key"] = key
    host = form.get("endpoint", "").strip() or s["endpoint"]
    if not HOST_RE.match(host):
        raise A.ActionError("Office address must be the main office's public IP or a DNS name.")
    s["endpoint"] = host
    try:
        s["port"] = int(form.get("port") or s["port"])
        assert 1 <= s["port"] <= 65535
        net = ipaddress.ip_network(s["network"])
        a, b = ipaddress.ip_address(form.get("pool_start", "").strip() or s["pool_start"]), ipaddress.ip_address(form.get("pool_end", "").strip() or s["pool_end"])
        assert a in net and b in net and a <= b and int(b) - int(a) < 64
        dns = [str(ipaddress.ip_address(x.strip())) for x in (form.get("dns", "") or s["dns"]).split(",") if x.strip()]
        assert dns
    except (ValueError, AssertionError):
        raise A.ActionError("Check the port, the address range (inside 192.168.60.0/24, start before end, at most 64) "
                            "and the DNS servers (IP addresses separated by commas). Nothing was saved.")
    dom = form.get("domain", s["domain"]).strip()
    if not DOMAIN_RE.match(dom):
        raise A.ActionError("Domain name can only contain letters, numbers, dots and dashes.")
    s.update(pool_start=str(a), pool_end=str(b), dns=", ".join(dns), domain=dom, riverside=form.get("riverside") == "1")
    d = _load()
    c = _cust(d, customer)
    c["settings"] = s
    _save(d)
    A.audit({"customer": customer, "action": "wgvpn-settings", "user": user,
             "settings": {k: v for k, v in s.items()}})
    return "Laptop VPN settings saved." + ("" if ready(customer) else " Still needed: the main router's WireGuard public key.")


def _next_ip(customer, machine):
    s, lap = settings(customer), laptops(customer)
    if machine in lap and lap[machine].get("ip"):
        return lap[machine]["ip"]
    used = {v.get("ip") for v in lap.values()}
    a, b = int(ipaddress.ip_address(s["pool_start"])), int(ipaddress.ip_address(s["pool_end"]))
    for i in range(a, b + 1):
        ip = str(ipaddress.ip_address(i))
        if ip not in used:
            return ip
    raise A.ActionError(f"No VPN addresses left in {s['pool_start']} - {s['pool_end']}. Widen the range in the laptop VPN settings.")


# ------------------------------------------------------------------ office networks
LEARN_SCRIPT = r"""$r = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Where-Object { $_.NextHop -ne '0.0.0.0' } | Sort-Object RouteMetric | Select-Object -First 1
if (-not $r) { throw 'No default gateway' }
$src = (Get-NetIPAddress -InterfaceIndex $r.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1).IPAddress
ping.exe -n 1 -w 1000 -S $src $r.NextHop | Out-Null
$n = Get-NetNeighbor -IPAddress $r.NextHop -InterfaceIndex $r.ifIndex -ErrorAction SilentlyContinue | Select-Object -First 1
"GW=$($r.NextHop)|$("$($n.LinkLayerAddress)".ToUpper())"
"""


def learn_gateways(customer, user="hub"):
    """Ask one desktop/server at each office for its router's MAC address (that's how laptops recognise the office)."""
    from common import prom
    c = customer.replace('"', "")
    lapt = {l.get("instance") for l, v in prom(f'max by (instance) (last_over_time(monitoring_is_laptop{{customer="{c}"}}[2d]))') if v == 1}
    by_site = {}
    for l, v in prom(f'up{{customer="{c}",job="windows"}}'):
        if v == 1 and l.get("instance") not in lapt:
            by_site.setdefault(l.get("site") or "main", []).append(l["instance"])
    found, notes = [], []
    for site, machines in sorted(by_site.items()):
        for m in sorted(machines)[:3]:
            try:
                out = A._ps(customer, m, LEARN_SCRIPT)
                g = re.search(r"GW=([\d.]+)\|([0-9A-F-]+)", out)
                if g and MAC_RE.match(g.group(2)):
                    found.append({"site": site, "gateway": g.group(1), "mac": g.group(2), "from": m})
                    notes.append(f"{site.title()}: router {g.group(1)} ({g.group(2)}), seen from {m}")
                    break
            except Exception as e:
                notes.append(f"{site.title()}: couldn't ask {m} ({str(e)[:60]})")
    if found:
        d = _load()
        _cust(d, customer)["gateways"] = found
        _save(d)
        A.audit({"customer": customer, "action": "wgvpn-gateways", "user": user, "gateways": found})
    return found, notes


# ------------------------------------------------------------------ laptop scripts
SETUP = r"""$ErrorActionPreference = 'Stop'
$name = '@@TUNNEL@@'
$dir = Join-Path $env:ProgramData 'monitoring\wg'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
icacls $dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
$wgui = Join-Path $env:ProgramFiles 'WireGuard\wireguard.exe'
$wg = Join-Path $env:ProgramFiles 'WireGuard\wg.exe'
if (-not (Test-Path $wgui)) {
  [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
  $base = 'https://download.wireguard.com/windows-client/'
  $page = Invoke-WebRequest -UseBasicParsing -Uri $base
  $msiName = @($page.Links.href | Where-Object { $_ -match '^wireguard-amd64-[\d.]+\.msi$' } |
    Sort-Object { [version](($_ -replace '^wireguard-amd64-', '') -replace '\.msi$', '') }) | Select-Object -Last 1
  if (-not $msiName) { throw "Couldn't find the WireGuard installer on download.wireguard.com." }
  $msi = Join-Path $env:TEMP $msiName
  Invoke-WebRequest -UseBasicParsing -Uri ($base + $msiName) -OutFile $msi
  $sig = Get-AuthenticodeSignature $msi
  if ($sig.Status -ne 'Valid' -or "$($sig.SignerCertificate.Subject)" -notmatch 'WireGuard LLC') {
    Remove-Item $msi -Force; throw "The WireGuard installer isn't signed by WireGuard LLC ($($sig.Status)); not installing it." }
  $p = Start-Process msiexec.exe -ArgumentList '/i', "`"$msi`"", '/qn', 'DO_NOT_LAUNCH=1' -Wait -PassThru
  Remove-Item $msi -Force -ErrorAction SilentlyContinue
  if (-not (Test-Path $wgui)) { throw "WireGuard didn't install (msiexec exit code $($p.ExitCode))." }
  'Installed WireGuard.'
}
$keyFile = Join-Path $dir 'private.key'
if (Test-Path $keyFile) { $priv = (Get-Content $keyFile -Raw).Trim(); 'Kept this laptop''s existing VPN key.' }
else { $priv = (& $wg genkey | Out-String).Trim(); Set-Content -Path $keyFile -Value $priv -NoNewline -Encoding ASCII; 'Made a new VPN key for this laptop.' }
$pub = ($priv | & $wg pubkey | Out-String).Trim()
if ($pub -notmatch '^[A-Za-z0-9+/]{43}=$') { throw "Couldn't work out the public key." }
$conf = @"
[Interface]
PrivateKey = $priv
Address = @@IP@@/32
DNS = @@DNS@@

[Peer]
PublicKey = @@SERVERKEY@@
AllowedIPs = @@ALLOWED@@
Endpoint = @@ENDPOINT@@
PersistentKeepalive = 25
"@
$cf = Join-Path $dir "$name.conf"
Set-Content -Path $cf -Value $conf -Encoding ASCII
$svc = 'WireGuardTunnel$' + $name
if (Get-Service $svc -ErrorAction SilentlyContinue) {
  Start-Process $wgui -ArgumentList '/uninstalltunnelservice', $name -Wait -WindowStyle Hidden; Start-Sleep 3 }
Start-Process $wgui -ArgumentList '/installtunnelservice', "`"$cf`"" -Wait -WindowStyle Hidden
Start-Sleep 5
if (-not (Get-Service $svc -ErrorAction SilentlyContinue)) { throw 'The VPN tunnel service was not created.' }
Set-Service $svc -StartupType Automatic
$switch = @'
$macs = @(@@MACS@@)
$svc = 'WireGuardTunnel$@@TUNNEL@@'
$office = $false
foreach ($r in @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Where-Object { $_.NextHop -ne '0.0.0.0' -and $_.InterfaceAlias -ne '@@TUNNEL@@' })) {
  $src = (Get-NetIPAddress -InterfaceIndex $r.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1).IPAddress
  if ($src) { ping.exe -n 1 -w 800 -S $src $r.NextHop | Out-Null }
  $n = Get-NetNeighbor -IPAddress $r.NextHop -InterfaceIndex $r.ifIndex -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($n -and ($macs -contains "$($n.LinkLayerAddress)".ToUpper())) { $office = $true }
}
$s = Get-Service $svc -ErrorAction SilentlyContinue
if ($s) {
  if ($office -and $s.Status -eq 'Running') { Stop-Service $svc -Force }
  elseif (-not $office -and $s.Status -ne 'Running') { Start-Service $svc }
}
"WG_WHERE=$(if ($office) { 'office' } else { 'away' })"
'@
Set-Content -Path (Join-Path $dir 'switch.ps1') -Value $switch -Encoding ASCII
$xml = @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>Stops the BWL VPN on office networks and starts it everywhere else (monitoring hub).</Description></RegistrationInfo>
  <Triggers>
    <BootTrigger><Enabled>true</Enabled><Delay>PT20S</Delay></BootTrigger>
    <EventTrigger><Enabled>true</Enabled><Delay>PT5S</Delay><Subscription>&lt;QueryList&gt;&lt;Query Id="0" Path="Microsoft-Windows-NetworkProfile/Operational"&gt;&lt;Select Path="Microsoft-Windows-NetworkProfile/Operational"&gt;*[System[(EventID=10000 or EventID=10001)]]&lt;/Select&gt;&lt;/Query&gt;&lt;/QueryList&gt;</Subscription></EventTrigger>
    <TimeTrigger><Enabled>true</Enabled><StartBoundary>2026-01-01T00:00:00</StartBoundary><Repetition><Interval>PT5M</Interval></Repetition></TimeTrigger>
  </Triggers>
  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><StartWhenAvailable>true</StartWhenAvailable>
    <ExecutionTimeLimit>PT2M</ExecutionTimeLimit><Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author"><Exec><Command>powershell.exe</Command>
    <Arguments>-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$dir\switch.ps1"</Arguments></Exec></Actions>
</Task>
"@
Register-ScheduledTask -TaskName 'Monitoring VPN switch' -Xml $xml -Force | Out-Null
$where = (& powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $dir 'switch.ps1') | Out-String).Trim()
"WG_PUBKEY=$pub"
$where
"WG_SERVICE=$((Get-Service $svc).Status)"
"""

REMOVE = r"""$name = '@@TUNNEL@@'
$dir = Join-Path $env:ProgramData 'monitoring\wg'
$wgui = Join-Path $env:ProgramFiles 'WireGuard\wireguard.exe'
Unregister-ScheduledTask -TaskName 'Monitoring VPN switch' -Confirm:$false -ErrorAction SilentlyContinue
if ((Test-Path $wgui) -and (Get-Service ('WireGuardTunnel$' + $name) -ErrorAction SilentlyContinue)) {
  Start-Process $wgui -ArgumentList '/uninstalltunnelservice', $name -Wait -WindowStyle Hidden }
if ((Test-Path -LiteralPath $dir) -and ($dir -like '*\ProgramData\monitoring\wg')) { Remove-Item -LiteralPath $dir -Recurse -Force }
'VPN tunnel, its key and the office-network task removed from this laptop (the WireGuard app itself is left installed).'
"""


def _ps_list(items):
    return ", ".join("'" + i.replace("'", "") + "'" for i in items)


def setup_script(customer, machine, ip=None):
    s = settings(customer)
    if not ready(customer):
        raise A.ActionError("First save the main router's WireGuard public key under Customer > Remote access > Laptop VPN.")
    macs = [g["mac"] for g in gateways(customer) if MAC_RE.match(g.get("mac", ""))]
    allowed = [s["network"]] + ([s["riverside_network"]] if s.get("riverside") else [])
    dns = s["dns"] + (", " + s["domain"] if s.get("domain") else "")
    rep = {"@@TUNNEL@@": TUNNEL, "@@IP@@": ip or _next_ip(customer, machine), "@@DNS@@": dns,
           "@@SERVERKEY@@": s["server_key"], "@@ALLOWED@@": ", ".join(allowed),
           "@@ENDPOINT@@": f"{s['endpoint']}:{s['port']}", "@@MACS@@": _ps_list(macs)}
    out = SETUP
    for k, v in rep.items():
        out = out.replace(k, v)
    return out


def remove_script():
    return REMOVE.replace("@@TUNNEL@@", TUNNEL)


# ------------------------------------------------------------------ actions
def record(customer, machine, out, user):
    """Store the laptop's public key + address from the set-up output; returns a short message."""
    pub = re.search(r"WG_PUBKEY=([A-Za-z0-9+/]{43}=)", out)
    if not pub:
        raise A.ActionError("VPN set-up didn't report the laptop's key: " + " ".join(out.split())[-300:])
    where = re.search(r"WG_WHERE=(\w+)", out)
    d = _load()
    c = _cust(d, customer)
    old = c["laptops"].get(machine, {})
    ip = old.get("ip") or _next_ip(customer, machine)
    changed = old.get("pubkey") != pub.group(1) or old.get("ip") != ip
    c["laptops"][machine] = {"ip": ip, "pubkey": pub.group(1), "at": time.time(), "user": user,
                             "router": bool(old.get("router")) and not changed}
    _save(d)
    A.audit({"customer": customer, "machine": machine, "action": "wgvpn-setup", "user": user, "ip": ip, "pubkey": pub.group(1)})
    steps = [l for l in out.splitlines() if l.strip() and not l.startswith(("WG_", "GW="))]
    msg = " ".join(steps[-4:])
    msg += (f" VPN address {ip}. It's {'on an office network now, so the tunnel is paused' if where and where.group(1) == 'office' else 'away from the office, so the tunnel is on'}.")
    if c["laptops"][machine]["router"]:
        msg += " The main router already has this laptop."
    else:
        msg += (f" Last step: add it on the main DrayTek (Customer > Remote access > Laptop VPN lists what to type): "
                f"Remote Dial-in User '{machine}', WireGuard, peer public key {pub.group(1)}, static IP {ip}.")
    return msg.strip()


def mark_router(customer, machine, done, user):
    d = _load()
    c = _cust(d, customer)
    if machine not in c["laptops"]:
        raise A.ActionError("That laptop isn't set up for the VPN.")
    c["laptops"][machine]["router"] = bool(done)
    _save(d)
    A.audit({"customer": customer, "machine": machine, "action": "wgvpn-router", "user": user, "done": bool(done)})
    return f"{machine}: marked as {'added to' if done else 'not yet on'} the main router."


def forget(customer, machine, user):
    d = _load()
    c = _cust(d, customer)
    rec = c["laptops"].pop(machine, None)
    _save(d)
    A.audit({"customer": customer, "machine": machine, "action": "wgvpn-forget", "user": user})
    return rec


def setup_all(customer, user):
    import fixes
    from common import prom
    if not ready(customer):
        raise A.ActionError("First save the main router's WireGuard public key.")
    c = customer.replace('"', "")
    lapt = sorted(l.get("instance") for l, v in prom(f'max by (instance) (last_over_time(monitoring_is_laptop{{customer="{c}"}}[2d]))') if v == 1)
    up = {l.get("instance"): v for l, v in prom(f'up{{customer="{c}",job="windows"}}')}
    res = []
    for m in lapt:
        if up.get(m) != 1:
            res.append(f"{m}: off, do it when it's on")
            continue
        try:
            out = fixes.run(customer, m, "wg-setup", {}, user)
            ip = re.search(r"VPN address (\d+\.\d+\.\d+\.\d+)", out)
            res.append(f"{m}: done" + (f" ({ip.group(1)})" if ip else ""))
        except Exception as e:
            res.append(f"{m}: failed ({str(e)[:100]})")
    return res or ["No laptops found (laptops are recognised by the agent: battery or laptop case)."]
