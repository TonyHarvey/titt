"""One paste per site (hub 2.72.0).

Add a customer (onboard.py) now needs only a name and where the site box runs. This module turns the site installer
that onboard.py writes into what the person pastes, and handles what the installer tells the hub while it runs:

* paste_line(cust): one bash line holding the whole installer (gzip + base64), for the customer's Proxmox host Shell or
  any Debian/Ubuntu machine. It writes the installer to a temporary file, runs it and deletes it, so nothing is left.
  For where=docker it holds site_docker.py's script instead (hub 2.77.0).
* powershell_line(cust): one line for an admin PowerShell on a Windows server with Hyper-V (option "hyperv"). It makes a
  small Debian VM from Debian's cloud image and hands the same installer to it through a cloud-init seed disk.
* hello (POST /site/v1/<cust>/hello, the site's bearer token): each stage of the installer ("vpn", "prometheus",
  "proxmox", "done"). The hub keeps the progress for the page, adds the networks the site found to the customer's VPN
  peer and remote.json (root side: root_nets, through onboard.path), and connects to the Proxmox host's script.
* kit (GET /site/v1/<cust>/kit.tar.gz): the site kit (step4/customer site, proxmox, network, ups, hardware), so the
  installer never needs a download from GitHub or a copy with WinSCP.

State: progress in site-setup.json (hub.db) under "progress"; the networks request in onboard/nets-request.json.
"""
import base64
import gzip
import io
import ipaddress
import json
import logging
import os
import re
import tarfile
import threading
import time

import onboard as O

log = logging.getLogger("site_install")
NETS_REQUEST = os.path.join(O.DIR, "nets-request.json")
HERE = os.path.dirname(os.path.abspath(__file__))
STAGES = [("vpn", "VPN to the hub"), ("prometheus", "Sending to the hub"), ("proxmox", "Proxmox host"),
          ("done", "Site helper and internet checks")]


# ------------------------------------------------------------------ what the person pastes
def _installer_text(cust):
    data = O.installer(cust)
    return data.decode() if data else None


def paste_line(cust):
    """The whole installer as one line for a root shell. None once the installer has expired or gone."""
    text = sh_script(cust)
    if text is None:
        return None
    b64 = base64.b64encode(gzip.compress(text.encode(), 9, mtime=0)).decode()
    return (f"f=$(mktemp) && echo '{b64}' | base64 -d | gunzip > \"$f\" && bash \"$f\"; rm -f \"$f\"")


def sh_script(cust, text=None):
    """The bash for a customer's site box: the Docker one (site_docker.py) for where=docker, else the installer."""
    text = text if text is not None else _installer_text(cust)
    if text is None:
        return None
    if O.status(cust).get("where") == "docker":
        import site_docker
        return site_docker.docker_script(cust, text)
    return text


def ps_script(cust, text=None):
    """The PowerShell for a customer whose site box is on Windows: a Hyper-V VM ("hyperv") or Windows services
    ("windows", site_windows.py). None once the installer has gone."""
    text = text if text is not None else _installer_text(cust)
    if text is None:
        return None
    st = O.status(cust)
    if st.get("where") == "windows":
        import site_windows
        return site_windows.windows_script(cust, text)
    return powershell_script(cust, st.get("label") or cust, text, st.get("site_ip", ""), st.get("gateway", ""))


def powershell_line(cust):
    """One line for an admin PowerShell on the customer's Windows server. None once the installer has gone."""
    script = ps_script(cust)
    if script is None:
        return None
    b64 = base64.b64encode(gzip.compress(script.encode("utf-8"), 9, mtime=0)).decode()
    return ("$s=New-Object IO.MemoryStream(,[Convert]::FromBase64String('" + b64 + "'));"
            "$g=New-Object IO.Compression.GZipStream($s,[IO.Compression.CompressionMode]::Decompress);"
            "$r=New-Object IO.StreamReader($g);& ([scriptblock]::Create($r.ReadToEnd()))")


def _ps_q(s):
    return "'" + str(s).replace("'", "''") + "'"


def powershell_script(cust, label, installer, site_ip="", gateway=""):
    """The PowerShell the hyperv line runs (also what Download gives, as a .ps1)."""
    seed = _cloud_init(cust, installer, site_ip, gateway)
    expires = int(time.time()) + O.INSTALLER_HOURS * 3600
    return (PS_TEMPLATE.replace("__CUST__", _ps_q(cust)).replace("__LABEL__", _ps_q(label))
            .replace("__EXPIRES__", str(expires))
            .replace("__USERDATA__", _ps_q(base64.b64encode(seed["user-data"].encode()).decode()))
            .replace("__METADATA__", _ps_q(base64.b64encode(seed["meta-data"].encode()).decode()))
            .replace("__NETCONFIG__", _ps_q(base64.b64encode(seed.get("network-config", "").encode()).decode())))


def _cloud_init(cust, installer, site_ip="", gateway=""):
    """cloud-init NoCloud seed: the VM writes the installer and runs it (as the site box) on its first start."""
    b64 = base64.b64encode(installer.encode()).decode()
    user = ("#cloud-config\n"
            f"hostname: monitoring-{cust}\n"
            "ssh_pwauth: false\n"
            "package_update: false\n"
            "write_files:\n"
            "  - path: /root/site-install.sh\n"
            "    permissions: '0700'\n"
            "    encoding: b64\n"
            f"    content: {b64}\n"
            "runcmd:\n"
            "  - [bash, -c, 'bash /root/site-install.sh --inside > /var/log/titt-site-install.log 2>&1; "
            "rm -f /root/site-install.sh']\n")
    meta = f"instance-id: titt-site-{cust}\nlocal-hostname: monitoring-{cust}\n"
    out = {"user-data": user, "meta-data": meta}
    if site_ip and gateway:
        out["network-config"] = ("version: 2\nethernets:\n  eth0:\n    match:\n      name: \"e*\"\n"
                                 f"    addresses: [{site_ip}]\n    routes:\n      - to: default\n        via: {gateway}\n"
                                 f"    nameservers:\n      addresses: [{gateway}, 1.1.1.1]\n")
    return out


PS_TEMPLATE = r"""# TITT site set-up for a Windows server with Hyper-V (hub 2.72.0). Made by the hub; it holds this site's VPN key.
# It makes a small Debian VM ("TITT-site-<customer>") from Debian's own cloud image and hands it the hub's site
# installer through a cloud-init seed disk. The VM then sets itself up as the site box; the hub's page shows each step.
# Safe to run again: it uses the VM it made before.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$Cust = __CUST__; $Label = __LABEL__; $Expires = __EXPIRES__
function Ok($m) { Write-Host " OK  $m" -ForegroundColor Green }
function Info($m) { Write-Host "     $m" }
function Stop-Setup($m) { Write-Host " !!  $m" -ForegroundColor Red; throw "TITT set-up stopped: $m" }
Write-Host "TITT site set-up for $Label, on $env:COMPUTERNAME"
if ([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() -gt $Expires) { Stop-Setup "This line has expired (they work for 24 hours). Make a new one on the hub: Settings > Customers, next to $Label." }
$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Stop-Setup "Run this in an admin PowerShell: right-click Start > Terminal (Admin)." }

# 1. Hyper-V
if (-not (Get-Command New-VM -ErrorAction SilentlyContinue) -or -not (Get-Service vmms -ErrorAction SilentlyContinue)) {
  Info "Hyper-V isn't on yet: switching it on."
  if (Get-Command Install-WindowsFeature -ErrorAction SilentlyContinue) { Install-WindowsFeature Hyper-V -IncludeManagementTools | Out-Null }
  else { Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V -All -NoRestart | Out-Null }
  Write-Host " !!  Hyper-V is now switched on. Restart this server, then paste the same line again." -ForegroundColor Yellow
  return
}
$os = (Get-CimInstance Win32_OperatingSystem).Caption
Ok "Hyper-V is on ($os)"

$name = "TITT-site-$Cust"
$vm = Get-VM -Name $name -ErrorAction SilentlyContinue
if ($vm) {
  Ok "VM $name is already here"
  if ($vm.State -ne 'Running') { Start-VM -Name $name; Ok "Started it" }
  Info "The hub's Settings > Customers page shows how far it has got."
  return
}

# 2. The network: an External virtual switch on the office network
$sw = Get-VMSwitch -SwitchType External -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $sw) { Stop-Setup "No External virtual switch. In Hyper-V Manager > Virtual Switch Manager, make an External switch on the network card that connects to the office network, then paste the same line again." }
Ok "Network switch found: $($sw.Name)"

# 3. Debian's cloud image (raw), checked against Debian's own SHA512SUMS
$root = Join-Path (Get-VMHost).VirtualHardDiskPath $name
New-Item -ItemType Directory -Force -Path $root | Out-Null
$base = 'https://cloud.debian.org/images/cloud/bookworm/latest'
$img = 'debian-12-generic-amd64.raw'
$raw = Join-Path $root $img
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Info "Downloading Debian 12 (about 2 GB, a few minutes)"
$sums = (Invoke-WebRequest -UseBasicParsing "$base/SHA512SUMS").Content
if ($sums -is [byte[]]) { $sums = [Text.Encoding]::ASCII.GetString($sums) }
$want = ($sums -split "`n" | Where-Object { $_ -match " $([regex]::Escape($img))\s*$" } | Select-Object -First 1) -split '\s+' | Select-Object -First 1
if (-not $want) { Stop-Setup "Debian's list of images doesn't have $img any more. Tell whoever looks after your hub." }
if (Get-Command Start-BitsTransfer -ErrorAction SilentlyContinue) { Start-BitsTransfer -Source "$base/$img" -Destination $raw }
else { Invoke-WebRequest -UseBasicParsing "$base/$img" -OutFile $raw }
$got = (Get-FileHash -Algorithm SHA512 $raw).Hash
if ($got -ne $want.ToUpper()) { Remove-Item -Force $raw; Stop-Setup "The download didn't match Debian's checksum. Paste the line again." }
Ok "Downloaded Debian 12 (checksum ok)"

# 4. raw -> fixed VHD (the raw image plus a 512-byte VHD footer) -> dynamic VHDX, 20 GB
function Add-VhdFooter([string]$path) {
  $size = (Get-Item $path).Length
  $f = New-Object byte[] 512
  function Put([int]$at, [byte[]]$b) { [Array]::Copy($b, 0, $f, $at, $b.Length) }
  function BE64([UInt64]$v) { $b = [BitConverter]::GetBytes($v); [Array]::Reverse($b); ,$b }
  function BE32([UInt32]$v) { $b = [BitConverter]::GetBytes($v); [Array]::Reverse($b); ,$b }
  Put 0 ([Text.Encoding]::ASCII.GetBytes('conectix'))
  Put 8 (BE32 2); Put 12 (BE32 0x00010000); Put 16 (BE64 ([UInt64]::MaxValue))
  Put 24 (BE32 ([UInt32]([DateTime]::UtcNow - [DateTime]'2000-01-01').TotalSeconds))
  Put 28 ([Text.Encoding]::ASCII.GetBytes('titt')); Put 32 (BE32 0x00010000); Put 36 ([Text.Encoding]::ASCII.GetBytes('Wi2k'))
  Put 40 (BE64 $size); Put 48 (BE64 $size)
  $total = [Math]::Min([UInt64]($size / 512), [UInt64](65535 * 16 * 255))
  if ($total -ge 65535 * 16 * 63) { $spt = 255; $heads = 16; $cth = [Math]::Floor($total / $spt) }
  else {
    $spt = 17; $cth = [Math]::Floor($total / $spt); $heads = [Math]::Floor(($cth + 1023) / 1024)
    if ($heads -lt 4) { $heads = 4 }
    if ($cth -ge $heads * 1024 -or $heads -gt 16) { $spt = 31; $heads = 16; $cth = [Math]::Floor($total / $spt) }
    if ($cth -ge $heads * 1024) { $spt = 63; $heads = 16; $cth = [Math]::Floor($total / $spt) }
  }
  $cyl = [UInt16][Math]::Floor($cth / $heads)
  $cb = [BitConverter]::GetBytes($cyl); [Array]::Reverse($cb)
  Put 56 $cb; $f[58] = [byte]$heads; $f[59] = [byte]$spt
  Put 60 (BE32 2)
  Put 68 ([Guid]::NewGuid().ToByteArray())
  $sum = [UInt32]0; foreach ($b in $f) { $sum += $b }
  Put 64 (BE32 ([UInt32](-bnot $sum -band 0xFFFFFFFF)))
  $s = [IO.File]::Open($path, 'Append'); $s.Write($f, 0, 512); $s.Close()
}
$vhd = Join-Path $root 'debian.vhd'; $vhdx = Join-Path $root "$name.vhdx"
Move-Item -Force $raw $vhd
Add-VhdFooter $vhd
Convert-VHD -Path $vhd -DestinationPath $vhdx -VHDType Dynamic
Remove-Item -Force $vhd
Resize-VHD -Path $vhdx -SizeBytes 20GB
Ok "Disk ready: 20 GB"

# 5. The seed disk (FAT, label CIDATA) that hands cloud-init the hub's installer
$seed = Join-Path $root 'seed.vhdx'
if (Test-Path $seed) { Remove-Item -Force $seed }
New-VHD -Path $seed -SizeBytes 64MB -Dynamic | Out-Null
$disk = Mount-VHD -Path $seed -Passthru | Get-Disk
Initialize-Disk -Number $disk.Number -PartitionStyle MBR
$part = New-Partition -DiskNumber $disk.Number -UseMaximumSize -AssignDriveLetter
Format-Volume -Partition $part -FileSystem FAT32 -NewFileSystemLabel CIDATA -Confirm:$false | Out-Null
$drive = "$((Get-Partition -DiskNumber $disk.Number | Where-Object DriveLetter | Select-Object -First 1).DriveLetter):\"
foreach ($pair in @(@('user-data', __USERDATA__), @('meta-data', __METADATA__), @('network-config', __NETCONFIG__))) {
  if ($pair[1]) { [IO.File]::WriteAllBytes((Join-Path $drive $pair[0]), [Convert]::FromBase64String($pair[1])) }
}
Dismount-VHD -Path $seed
Ok "Set-up disk made for the VM"

# 6. The VM: generation 2, Secure Boot with the template Linux uses, starts with the server
New-VM -Name $name -Generation 2 -MemoryStartupBytes 2GB -VHDPath $vhdx -SwitchName $sw.Name -Path $root | Out-Null
Set-VMFirmware -VMName $name -EnableSecureBoot On -SecureBootTemplate MicrosoftUEFICertificateAuthority
Set-VMProcessor -VMName $name -Count 2
Set-VMMemory -VMName $name -DynamicMemoryEnabled $false
Add-VMHardDiskDrive -VMName $name -Path $seed
Set-VM -Name $name -AutomaticStartAction Start -AutomaticStartDelay 30 -AutomaticStopAction ShutDown `
  -Notes "TITT site box for $Label (Prometheus + VPN to the hub). Made by the hub's set-up line. Nothing to log into: the hub looks after it."
Start-VM -Name $name
Ok "VM $name made (2 CPUs, 2 GB, 20 GB disk) and started; it starts with the server"
Write-Host ""
Write-Host " All done here. The VM now sets itself up (about 5 minutes)." -ForegroundColor Cyan
Write-Host " Go back to the hub: Settings > Customers shows each step for $Label as it finishes." -ForegroundColor Cyan
"""


# ------------------------------------------------------------------ the site kit
def kit_bytes():
    """step4/customer as a tar.gz: the release ships it as app/site-kit.tar.gz; a checkout builds it."""
    p = os.path.join(HERE, "site-kit.tar.gz")
    if os.path.exists(p):
        with open(p, "rb") as f:
            return f.read()
    src = os.path.join(HERE, "..", "..", "step4", "customer")
    if not os.path.isdir(src):
        raise FileNotFoundError("the hub has no site kit (site-kit.tar.gz)")
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for d in ("site", "proxmox", "network", "ups", "hardware"):
            if os.path.isdir(os.path.join(src, d)):
                t.add(os.path.join(src, d), arcname=d, filter=lambda ti: None if "__pycache__" in ti.name else ti)
    return buf.getvalue()


# ------------------------------------------------------------------ what the installer tells the hub
def progress(cust):
    import site_setup as S
    return S.get(cust).get("progress") or {}


def on_hello(cust, body, ip=""):
    """A stage of the site installer. Saves progress; asks root to add the site's networks; connects to the host."""
    import site_setup as S
    body = body if isinstance(body, dict) else {}
    stage = str(body.get("stage", ""))[:20]
    if stage not in {s for s, _ in STAGES}:
        raise ValueError("unknown stage")
    nets = _good_nets(body.get("networks"))
    site_ip = str(body.get("site_ip", ""))[:40]
    try:
        ipaddress.ip_address(site_ip)
    except ValueError:
        site_ip = ""
    router = str(body.get("router", ""))[:40]
    pve = body.get("pve") if isinstance(body.get("pve"), dict) else {}

    def f(s):
        p = s.setdefault("progress", {})
        p.setdefault("stages", {})[stage] = time.time()
        p.update(at=time.time(), ip=ip, networks=nets, site_ip=site_ip, router=router,
                 box=str(body.get("box", ""))[:60])
        if pve:
            p["pve"] = {"addr": str(pve.get("addr", ""))[:60], "name": str(pve.get("name", ""))[:60],
                        "host_script": bool(pve.get("host_script"))}
    S._upd(cust, f)
    if body.get("kind") in ("windows", "docker") and stage == "vpn":
        # A Windows or Docker site box can't pass the hub's WinRM through to the PCs: fixes go through the agents' job channel
        import agent_jobs
        if agent_jobs.mode(cust) != "agent":
            agent_jobs._set_channel(cust, mode="agent")
    if nets or site_ip:
        _ask_nets(cust, nets, site_ip)
    if stage == "proxmox" and pve.get("host_script") and pve.get("name") and pve.get("addr"):
        threading.Thread(target=_connect_host, args=(cust, str(pve["name"]), str(pve["addr"])), daemon=True).start()


def _good_nets(items):
    """The private site networks from what a site reported, one at a time (a public or VPN range is just left out)."""
    out = []
    for n in (items if isinstance(items, list) else [])[:8]:
        try:
            out += [x for x in O.networks(str(n), required=False, any_prefix=True) if x not in out]
        except ValueError:
            pass
    return out[:4]


def _ask_nets(cust, nets, site_ip):
    """The root side (onboard.path) adds these to the customer's VPN peer and remote.json."""
    try:
        cur = O._read(NETS_REQUEST)
    except Exception:
        cur = {}
    want = cur.get(cust) or {}
    if set(want.get("networks", [])) >= set(nets) and want.get("site_ip") == site_ip and not want.get("done"):
        return
    known = set((O.status(cust).get("networks") or []))
    if set(nets) <= known and not site_ip:
        return
    cur[cust] = {"networks": nets, "site_ip": site_ip, "at": time.time()}
    O._write(NETS_REQUEST, cur)


def _connect_host(cust, name, addr):
    """Once the site's network is on the VPN, test and save the Proxmox host's script (what Test and save did)."""
    import pve_updates as PU
    import site_setup as S
    msg, ok = "", False
    for i in range(10):
        time.sleep(15 if i else 5)
        if os.path.exists(NETS_REQUEST) and cust in O._read(NETS_REQUEST):
            continue           # root hasn't added the network to the VPN yet
        try:
            msg, ok = PU.setup(cust, name, addr, 22, "site installer"), True
            break
        except Exception as e:
            msg = str(e)
    S._upd(cust, lambda s: s.setdefault("progress", {}).update(host={"ok": ok, "msg": msg[:300], "at": time.time()}))
    log.info("host script %s/%s: %s", cust, name, msg)


def root_nets():
    """Root side: add the networks each site reported to its WireGuard peer (AllowedIPs + route) and remote.json."""
    import subprocess
    if not os.path.exists(NETS_REQUEST):
        return
    reqs = O._read(NETS_REQUEST)
    os.remove(NETS_REQUEST)
    if not reqs:
        return
    remote = O._read(O.REMOTE)
    changed_remote = False
    try:
        with open(O.WG_CONF) as f:
            conf = f.read()
    except OSError:
        conf = ""
    new_conf = conf
    for cust, r in reqs.items():
        if not O.NAME_RE.match(cust or "") or cust not in remote:
            continue
        nets = _good_nets(r.get("networks"))
        st = O._read(O.status_path(cust))
        entry = remote[cust]
        if nets:
            pre = sorted(set(entry.get("subnet_prefix") or []) | {O.prefix_of(n) for n in nets})
            if pre != sorted(entry.get("subnet_prefix") or []):
                entry["subnet_prefix"], changed_remote = pre, True
        site_ip = r.get("site_ip", "")
        if site_ip and not entry.get("agent_args"):
            entry["agent_args"], changed_remote = f"-PrometheusIP {site_ip} -EnableRemoteUpdates", True
        m = re.search(rf"(?ms)^\[Peer\]\n# customer: {re.escape(cust)}\n(.*?)(?=^\[|\Z)", new_conf)
        if m and nets:
            block = m.group(1)
            am = re.search(r"(?m)^AllowedIPs = (.*)$", block)
            pm = re.search(r"(?m)^PublicKey = (\S+)$", block)
            if am and pm:
                have = [x.strip() for x in am.group(1).split(",") if x.strip()]
                add = [n for n in nets if n not in have]
                if add:
                    allowed = ", ".join(have + add)
                    block2 = block.replace(am.group(0), f"AllowedIPs = {allowed}")
                    new_conf = new_conf[:m.start(1)] + block2 + new_conf[m.end(1):]
                    subprocess.run(["wg", "set", "wg0", "peer", pm.group(1), "allowed-ips", allowed.replace(" ", "")],
                                   capture_output=True)
                    for n in add:
                        subprocess.run(["ip", "route", "replace", n, "dev", "wg0"], capture_output=True)
        st["networks"] = sorted(set(st.get("networks") or []) | set(nets))
        if site_ip:
            st["site_ip_found"] = site_ip
        O._write(O.status_path(cust), st, 0o644)
        O._owner(O.status_path(cust))
    if new_conf != conf:
        tmp = O.WG_CONF + ".titt-new"
        with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            f.write(new_conf)
        os.replace(tmp, O.WG_CONF)
    if changed_remote:
        O._write_remote(remote)


# ------------------------------------------------------------------ what the page shows
def stage_rows(cust, where):
    if where == "none":
        import pc_vpn
        return pc_vpn.stage_rows(cust)
    p = progress(cust)
    done = p.get("stages") or {}
    stages = [s for s in STAGES if s[0] != "proxmox" or where == "proxmox" or "proxmox" in done]
    out = []
    for key, label in stages:
        t = done.get(key)
        out.append((label, bool(t), t))
    return out, p
