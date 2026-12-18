"""Test the network from this PC (hub 2.67.0): one click on Machine > Health runs a read-only network test on the PC
itself, over the job channel (WinRM where there is no agent), and gives a plain-English verdict.

What the PC checks, in about a minute (the script is SCRIPT below; nothing is changed on the PC):
  * its connection: wired or Wi-Fi, link speed, Wi-Fi signal and rate, network address from DHCP, gateway, DNS servers,
    Wi-Fi drops in the last 24 hours (WLAN-AutoConfig 8003), receive errors on the network card;
  * the router (default gateway): 20 pings, loss, delay and jitter;
  * the internet: 20 pings to 1.1.1.1 (and an optional extra address, e.g. the phone system), loss, delay, jitter;
  * the path: a pathping-style trace (every hop pinged together, 5 rounds) to see where loss starts;
  * the largest packet that gets through without being split (MTU), by halving with "don't fragment";
  * DNS: each DNS server asked for a public name and, on a domain, the domain controllers' record; whether a DC
    answers on LDAP (389);
  * speed to the hub: download, then upload, for up to 6 seconds each, through the same address the agent uses (the
    site's relay or the hub's HTTPS port), authorised by a one-off token.

The hub turns the results into findings (verdict()): the worst first, each with what to do. Results are kept per machine
in STATE_DIR/nettests.json (last 5).
"""
import json
import logging
import os
import re
import secrets
import threading
import time

import store

STATE_DIR = os.environ.get("STATE_DIR", "/var/lib/alert-assistant")
FILE = os.path.join(STATE_DIR, "nettests.json")
KEEP = 5
MAX_BYTES = 40 * 1024 * 1024
TOKEN_S = 300
HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")
log = logging.getLogger("nettest")
_tokens, _running, _lock = {}, {}, threading.Lock()

SCRIPT = r"""
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
$R = [ordered]@{ v = 1 }
$clock = [Diagnostics.Stopwatch]::StartNew()
$Extra = '__EXTRA__'
$HubUrl = '__HUB__'
$HubPin = '__PIN__'
$Token = '__TOKEN__'

function Get-Stats($rtts, [int]$sent) {
  $ok = @($rtts).Count
  $o = [ordered]@{ sent = $sent; lost = $sent - $ok }
  if ($ok) {
    $o.avg = [math]::Round((($rtts | Measure-Object -Average).Average), 1)
    $o.min = ($rtts | Measure-Object -Minimum).Minimum
    $o.max = ($rtts | Measure-Object -Maximum).Maximum
    $d = 0; for ($i = 1; $i -lt $ok; $i++) { $d += [math]::Abs($rtts[$i] - $rtts[$i - 1]) }
    $o.jitter = if ($ok -gt 1) { [math]::Round($d / ($ok - 1), 1) } else { 0 }
  }
  return $o
}

function Ping-Many([string]$Target, [int]$Count, [int]$GapMs) {
  $p = New-Object System.Net.NetworkInformation.Ping
  $buf = New-Object byte[] 32
  $opt = New-Object System.Net.NetworkInformation.PingOptions(64, $false)
  $rtts = New-Object System.Collections.Generic.List[int]
  $last = ''
  for ($i = 0; $i -lt $Count; $i++) {
    try {
      $r = $p.Send($Target, 1000, $buf, $opt)
      if ($r.Status -eq 'Success') { $rtts.Add([int]$r.RoundtripTime) } else { $last = [string]$r.Status }
    } catch {
      $ex = $_.Exception; while ($ex.InnerException) { $ex = $ex.InnerException }
      $last = [string]$ex.Message; $Count = $i + 1; break
    }
    if ($i -ge 4 -and $rtts.Count -eq 0) { $Count = $i + 1; break }    # 5 in a row unanswered: it's not there
    if ($GapMs) { Start-Sleep -Milliseconds $GapMs }
  }
  $o = Get-Stats $rtts.ToArray() $Count
  $o.target = $Target
  if ($last) { $o.error = $last }
  return $o
}

# ---- the connection
try {
  $route = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction Stop | Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1
} catch { $route = $null }
$nic = [ordered]@{}
if ($route) {
  $a = Get-NetAdapter -InterfaceIndex $route.ifIndex
  $cfg = Get-NetIPConfiguration -InterfaceIndex $route.ifIndex
  $ipi = Get-NetIPInterface -InterfaceIndex $route.ifIndex -AddressFamily IPv4
  $nic.name = [string]$a.Name
  $nic.description = [string]$a.InterfaceDescription
  $nic.wifi = ([string]$a.PhysicalMediaType -match '802\.11') -or ([string]$a.InterfaceDescription -match '(?i)wi-?fi|wireless|802\.11')
  $nic.vpn = ([string]$a.InterfaceDescription -match '(?i)wireguard|vpn|tap-|wintun|anyconnect|fortinet|forticlient')
  $nic.link_mbps = if ($a.ReceiveLinkSpeed) { [math]::Round($a.ReceiveLinkSpeed / 1e6) } else { $null }
  $nic.mac = [string]$a.MacAddress
  $nic.driver_date = if ($a.DriverDate) { [string]$a.DriverDate } else { '' }
  $nic.ip = @($cfg.IPv4Address | ForEach-Object { $_.IPAddress })
  $nic.gateway = [string]$route.NextHop
  $nic.dns = @($cfg.DNSServer | Where-Object { $_.AddressFamily -eq 2 } | ForEach-Object { $_.ServerAddresses } | Select-Object -Unique)
  $nic.dhcp = ([string]$ipi.Dhcp -eq 'Enabled')
  $st = Get-NetAdapterStatistics -Name $a.Name
  if ($st) { $nic.rx_errors = [long]$st.ReceivedPacketErrors; $nic.rx_discards = [long]$st.ReceivedDiscardedPackets }
}
$R.nic = $nic
$R.other_up = @(Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and (-not $route -or $_.ifIndex -ne $route.ifIndex) } |
  ForEach-Object { [string]$_.InterfaceDescription } | Select-Object -First 6)
if ($nic.wifi) {
  $w = [ordered]@{}
  foreach ($line in (netsh wlan show interfaces)) {
    if ($line -match '^\s*(SSID|Signal|Receive rate \(Mbps\)|Transmit rate \(Mbps\)|Channel|Radio type|Band|BSSID)\s*:\s*(.+)$') {
      $w[$matches[1]] = $matches[2].Trim()
    }
  }
  $R.wifi = $w
  $R.wifi_drops_24h = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-WLAN-AutoConfig/Operational'; Id = 8003; StartTime = (Get-Date).AddDays(-1) } -MaxEvents 200).Count
}

# ---- the router, the internet and the extra address
if ($nic.gateway -and $nic.gateway -ne '0.0.0.0') { $R.gateway = Ping-Many $nic.gateway 20 100 }
$R.internet = Ping-Many '1.1.1.1' 20 100
if ($Extra) { $R.extra = Ping-Many $Extra 20 100 }

# ---- the path: every hop pinged together, 5 rounds (like pathping, in seconds rather than minutes)
$buf = New-Object byte[] 32
$hops = [ordered]@{}
for ($round = 0; $round -lt 5; $round++) {
  $tasks = @(); $pings = @()
  for ($ttl = 1; $ttl -le 15; $ttl++) {
    $p = New-Object System.Net.NetworkInformation.Ping
    $pings += $p
    $tasks += $p.SendPingAsync('1.1.1.1', 1000, $buf, (New-Object System.Net.NetworkInformation.PingOptions($ttl, $true)))
  }
  try { [void][Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]$tasks, 3000) } catch { }
  $done = $false
  for ($i = 0; $i -lt $tasks.Count; $i++) {
    $ttl = $i + 1
    if (-not $hops.Contains("$ttl")) { $hops["$ttl"] = [ordered]@{ ttl = $ttl; addr = ''; sent = 0; lost = 0; rtts = @() } }
    $h = $hops["$ttl"]; $h.sent++
    $t = $tasks[$i]
    if ($t.Status -eq 'RanToCompletion' -and ($t.Result.Status -eq 'TtlExpired' -or $t.Result.Status -eq 'Success')) {
      $h.addr = [string]$t.Result.Address; $h.rtts += [int]$t.Result.RoundtripTime
      if ($t.Result.Status -eq 'Success') { $done = $true }
    } else { $h.lost++ }
  }
  foreach ($p in $pings) { $p.Dispose() }
}
$path = @()
$lastSeen = 0
foreach ($h in $hops.Values) { if ($h.addr) { $lastSeen = $h.ttl } }
foreach ($h in $hops.Values) {
  if ($h.ttl -gt $lastSeen + 1) { break }        # nothing answered beyond here
  $s = Get-Stats $h.rtts $h.sent
  $path += [ordered]@{ ttl = $h.ttl; addr = $h.addr; sent = $h.sent; lost = $h.lost; avg = $s.avg }
  if ($h.addr -eq '1.1.1.1') { break }
}
$R.path = $path

# ---- the largest packet that gets through unsplit (MTU)
$mt = if ($R.internet.lost -lt $R.internet.sent) { '1.1.1.1' } elseif ($R.gateway -and $R.gateway.lost -lt $R.gateway.sent) { $nic.gateway } else { '' }
if ($mt) {
  $p = New-Object System.Net.NetworkInformation.Ping
  $lo = 0; $hi = 1472
  $opt = New-Object System.Net.NetworkInformation.PingOptions(64, $true)
  $small = $false
  foreach ($try in 1..3) { try { if ($p.Send($mt, 1000, (New-Object byte[] 500), $opt).Status -eq 'Success') { $small = $true; break } } catch { } }
  if (-not $small) { $mt = '' }
}
if ($mt) {
  if ($p.Send($mt, 1000, (New-Object byte[] 1472), $opt).Status -eq 'Success') { $lo = 1472 } else {
    $lo = 500; $hi = 1472
    while ($hi - $lo -gt 4) {
      $mid = [int](($lo + $hi) / 2)
      $ok = $false
      foreach ($try in 1..2) { if ($p.Send($mt, 800, (New-Object byte[] $mid), $opt).Status -eq 'Success') { $ok = $true; break } }
      if ($ok) { $lo = $mid } else { $hi = $mid }
    }
  }
  $R.mtu = [ordered]@{ target = $mt; payload = $lo; mtu = $lo + 28 }
}

# ---- DNS, and the domain controllers on a domain
$cs = Get-CimInstance Win32_ComputerSystem
$R.domain = if ($cs.PartOfDomain) { [string]$cs.Domain } else { '' }
$dns = @()
foreach ($s in @($nic.dns | Select-Object -First 3)) {
  $one = [ordered]@{ server = [string]$s }
  $t0 = [Diagnostics.Stopwatch]::StartNew()
  $ans = Resolve-DnsName -Name 'www.microsoft.com' -Server $s -DnsOnly -QuickTimeout -Type A -ErrorAction SilentlyContinue
  $one.public_ok = [bool]$ans; $one.public_ms = $t0.ElapsedMilliseconds
  if ($R.domain) {
    $t0.Restart()
    $srv = Resolve-DnsName -Name "_ldap._tcp.dc._msdcs.$($R.domain)" -Type SRV -Server $s -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue
    $one.domain_ok = [bool]($srv | Where-Object { $_.Type -eq 'SRV' }); $one.domain_ms = $t0.ElapsedMilliseconds
    if (-not $R.dcs) { $R.dcs = @($srv | Where-Object { $_.Type -eq 'SRV' } | ForEach-Object { [string]$_.NameTarget } | Select-Object -Unique -First 3) }
  }
  $dns += $one
}
$R.dns_tests = $dns
if ($R.dcs) {
  $dcr = @()
  foreach ($dc in $R.dcs) {
    $c = New-Object System.Net.Sockets.TcpClient
    $t0 = [Diagnostics.Stopwatch]::StartNew()
    $ok = $false
    try { $ok = $c.ConnectAsync($dc, 389).Wait(2000) -and $c.Connected } catch { }
    $dcr += [ordered]@{ dc = $dc; ldap_ok = $ok; ms = $t0.ElapsedMilliseconds }
    $c.Close()
  }
  $R.dc_tests = $dcr
}

# ---- speed to the hub (one-off token; the hub's certificate is checked against its fingerprint)
if ($HubUrl -and $Token -and $clock.Elapsed.TotalSeconds -lt 60) {
  if (-not ('TittNetPin' -as [type])) {
    Add-Type -TypeDefinition @"
using System;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
public static class TittNetPin {
  public static string Pin = "";
  public static bool Check(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errors) {
    if (cert == null || String.IsNullOrEmpty(Pin)) return false;
    using (SHA256 sha = SHA256.Create()) {
      string h = BitConverter.ToString(sha.ComputeHash(cert.GetRawCertData())).Replace("-", "");
      return String.Equals(h, Pin.Replace(":", "").Trim(), StringComparison.OrdinalIgnoreCase);
    }
  }
}
"@
  }
  [TittNetPin]::Pin = $HubPin
  try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }
  $cb = [Delegate]::CreateDelegate([System.Net.Security.RemoteCertificateValidationCallback], [TittNetPin].GetMethod('Check'))
  $sp = [ordered]@{ via = $HubUrl }
  try {
    $req = [System.Net.HttpWebRequest][System.Net.WebRequest]::Create($HubUrl.TrimEnd('/') + "/agent/v1/speed?t=$Token&n=40000000")
    $req.ServerCertificateValidationCallback = $cb; $req.Proxy = $null; $req.Timeout = 10000; $req.ReadWriteTimeout = 10000
    $t0 = [Diagnostics.Stopwatch]::StartNew()
    $resp = $req.GetResponse(); $st = $resp.GetResponseStream()
    $b = New-Object byte[] 65536; $got = 0
    while ($t0.Elapsed.TotalSeconds -lt 6) { $n = $st.Read($b, 0, $b.Length); if ($n -le 0) { break }; $got += $n }
    $secs = $t0.Elapsed.TotalSeconds
    $req.Abort(); $resp.Close()
    $sp.down_mbps = [math]::Round($got * 8 / 1e6 / [math]::Max($secs, 0.05), 1); $sp.down_mb = [math]::Round($got / 1e6, 1)
  } catch { $sp.down_error = $_.Exception.Message }
  # Upload with a fixed length, not chunked: Windows PowerShell 5.1 refuses a chunked upload once it has seen the
  # hub answer in HTTP/1.0. A 1 MB try first, then one sized to take about 4 s at that speed (at most 16 MB).
  try {
    $size = 1000000
    foreach ($try in 1, 2) {
      $req = [System.Net.HttpWebRequest][System.Net.WebRequest]::Create($HubUrl.TrimEnd('/') + "/agent/v1/speed?t=$Token")
      $req.ServerCertificateValidationCallback = $cb; $req.Proxy = $null; $req.Method = 'POST'
      $req.Timeout = 15000; $req.ReadWriteTimeout = 15000; $req.ContentType = 'application/octet-stream'
      $req.AllowWriteStreamBuffering = $false; $req.ContentLength = $size
      $b = New-Object byte[] 65536; (New-Object Random).NextBytes($b)
      $t0 = [Diagnostics.Stopwatch]::StartNew()
      $st = $req.GetRequestStream(); $sent = 0
      while ($sent -lt $size) { $k = [math]::Min($b.Length, $size - $sent); $st.Write($b, 0, $k); $sent += $k }
      $st.Close()
      $resp = $req.GetResponse(); $resp.Close()
      $secs = [math]::Max($t0.Elapsed.TotalSeconds, 0.05)
      $sp.up_mbps = [math]::Round($sent * 8 / 1e6 / $secs, 1); $sp.up_mb = [math]::Round($sent / 1e6, 1)
      if ($secs -ge 1.5) { break }
      $size = [int][math]::Min(16000000, [math]::Max(1000000, $sent / $secs * 4))
    }
  } catch { $sp.up_error = $_.Exception.Message }
  $R.speed = $sp
}
$R.seconds = [math]::Round($clock.Elapsed.TotalSeconds)
'TITTNET:' + ($R | ConvertTo-Json -Depth 6 -Compress)
"""


# ------------------------------------------------------------------ the hub's speed endpoint (agent_jobs.handle)
def new_token():
    t = secrets.token_urlsafe(18)
    with _lock:
        now = time.time()
        for k in [k for k, v in _tokens.items() if v["exp"] < now]:
            del _tokens[k]
        _tokens[t] = {"exp": now + TOKEN_S, "bytes": 0}
    return t


def _token_ok(t, n=0):
    with _lock:
        v = _tokens.get(t or "")
        if not v or v["exp"] < time.time() or v["bytes"] + n > 3 * MAX_BYTES:
            return False
        v["bytes"] += n
        return True


def handle_speed(h, q):
    """GET /agent/v1/speed?t=TOKEN&n=BYTES sends n bytes (up to 40 MB); POST reads and drops the body. HTTPS only (the
    caller checked), a token from a running network test only."""
    import hmac  # noqa: F401  (tokens are random 144-bit values compared by dict lookup)
    tok = (q.get("t") or [""])[0]
    if h.command == "GET":
        try:
            n = max(0, min(MAX_BYTES, int((q.get("n") or ["0"])[0] or 0)))
        except ValueError:
            n = 0
        if not _token_ok(tok, n):
            return _plain(h, 403, b"unknown or used-up test token")
        h.send_response(200)
        h.send_header("Content-Type", "application/octet-stream")
        h.send_header("Content-Length", str(n))
        h.send_header("Cache-Control", "no-store")
        h.end_headers()
        chunk = os.urandom(65536)
        left = n
        try:
            while left > 0:
                k = min(left, len(chunk))
                h.wfile.write(chunk[:k])
                left -= k
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass          # the PC stops reading after 6 seconds
        return
    if h.command == "POST":
        if not _token_ok(tok):
            return _plain(h, 403, b"unknown or used-up test token")
        got, t0 = 0, time.time()
        try:
            if (h.headers.get("Transfer-Encoding") or "").lower() == "chunked":
                while got <= MAX_BYTES:
                    size = int(h.rfile.readline().split(b";")[0].strip() or b"0", 16)
                    if size == 0:
                        h.rfile.readline()
                        break
                    left = size
                    while left:
                        b = h.rfile.read(min(left, 65536))
                        if not b:
                            raise ConnectionError
                        left -= len(b)
                    got += size
                    h.rfile.readline()
            else:
                left = min(int(h.headers.get("Content-Length") or 0), MAX_BYTES)
                while left:
                    b = h.rfile.read(min(left, 65536))
                    if not b:
                        break
                    left -= len(b)
                    got += len(b)
        except (ValueError, ConnectionError, OSError):
            pass
        if got > MAX_BYTES:
            h.close_connection = True
        _token_ok(tok, got)
        return _plain(h, 200, json.dumps({"bytes": got, "seconds": round(time.time() - t0, 2)}).encode())
    return _plain(h, 405, b"")


def _plain(h, code, body):
    h.send_response(code)
    h.send_header("Content-Type", "text/plain")
    h.send_header("Content-Length", str(len(body)))
    h.send_header("Cache-Control", "no-store")
    h.end_headers()
    if body:
        h.wfile.write(body)


# ------------------------------------------------------------------ running it
def script(cust, extra=""):
    """The PowerShell for one test, with the hub address, its certificate fingerprint and a fresh token."""
    hub, pin, tok = "", "", ""
    try:
        import web_core
        if web_core.TLS_ON:
            import agent_jobs
            hub, pin, tok = agent_jobs.hub_url(cust), web_core._cert_fp(), new_token()
            if "HUB-ADDRESS" in hub:
                hub, tok = "", ""
    except Exception:
        log.exception("no speed test (hub address)")
    if extra and not HOST_RE.match(extra):
        raise ValueError("The extra address can only have letters, numbers, dots and dashes.")
    s = SCRIPT
    for k, v in (("__EXTRA__", extra), ("__HUB__", hub), ("__PIN__", pin), ("__TOKEN__", tok)):
        if "'" in v:
            raise ValueError("bad value")
        s = s.replace(k, v)
    return s


def parse(out):
    m = re.search(r"TITTNET:(\{.*\})\s*$", out or "", re.S)
    if not m:
        raise ValueError("The PC didn't send back a result: " + (out or "nothing")[-300:])
    return json.loads(m.group(1))


def _key(cust, machine):
    return f"{cust}|{str(machine).split(':')[0].upper()}"


def results(cust, machine):
    try:
        return (store.read(FILE) or {}).get(_key(cust, machine), [])
    except (OSError, ValueError):
        return []


def running(cust, machine):
    with _lock:
        r = _running.get(_key(cust, machine))
        return r if r and time.time() - r["at"] < 240 else None


def start(cust, machine, user, extra=""):
    """Runs the test in the background (about a minute). Raises ValueError for a bad extra address."""
    k = _key(cust, machine)
    extra = (extra or "").strip()
    s = script(cust, extra)
    with _lock:
        if _running.get(k) and time.time() - _running[k]["at"] < 240:
            return False
        _running[k] = {"at": time.time(), "by": user}

    def run():
        rec = {"at": time.time(), "by": user, "extra": extra}
        try:
            import actions as A
            A.audit({"customer": cust, "machine": machine, "action": "network-test", "stage": "requested", "user": user})
            out = A._ps(cust, machine, s)
            rec["result"] = parse(out)
            rec["verdict"] = verdict(rec["result"])
        except Exception as e:
            log.warning("network test on %s/%s failed: %s", cust, machine, e)
            rec["error"] = str(e)[:500]
        try:
            store.update(FILE, lambda d: d.__setitem__(k, ([rec] + (d.get(k) or []))[:KEEP]), {})
        finally:
            with _lock:
                _running.pop(k, None)
    threading.Thread(target=run, daemon=True, name="network-test").start()
    return True


# ------------------------------------------------------------------ the verdict
def _num(v, d=0.0):
    try:
        return float(v)
    except (TypeError, ValueError):
        return d


def _loss(p):
    return 100.0 * _num(p.get("lost")) / max(1.0, _num(p.get("sent"), 1))


def _pct(v):
    m = re.search(r"(\d+)\s*%", str(v or ""))
    return int(m.group(1)) if m else None


def verdict(r):
    """{"headline", "tone" (ok|warn|bad), "findings": [{"tone", "title", "detail"}], "facts": [(label, value)]}."""
    f, facts = [], []

    def add(tone, title, detail=""):
        f.append({"tone": tone, "title": title, "detail": detail})
    nic = r.get("nic") or {}
    wifi = bool(nic.get("wifi"))
    w = r.get("wifi") or {}
    sig = _pct(w.get("Signal"))
    if nic:
        kind = "Wi-Fi" + (f" '{w.get('SSID')}'" if w.get("SSID") else "") if wifi else "Wired"
        facts.append(("Connection", f"{kind}, {nic.get('description', '')}".strip(", ")))
        if nic.get("link_mbps"):
            facts.append(("Link speed", f"{nic['link_mbps']} Mb/s"))
        facts.append(("Address", ", ".join(nic.get("ip") or []) + (" (DHCP)" if nic.get("dhcp") else " (fixed)")))
        facts.append(("Router / DNS", f"{nic.get('gateway') or 'none'} / {', '.join(nic.get('dns') or []) or 'none'}"))
    if not nic or not nic.get("gateway") or nic.get("gateway") == "0.0.0.0":
        add("bad", "No route out of this PC", "It has no default gateway, so it can't reach anything beyond its own "
            "network. Check the cable or Wi-Fi, then that the router's DHCP is handing out addresses.")
    if any(str(ip).startswith("169.254.") for ip in nic.get("ip") or []):
        add("bad", "It didn't get an address from the router (DHCP)",
            "A 169.254 address means nobody answered its DHCP request. Usually the cable/Wi-Fi, a switch port, or the "
            "router's DHCP pool is full (DrayTek: LAN >> General Setup, check the pool size and lease time).")
    if wifi:
        if sig is not None:
            facts.append(("Wi-Fi signal", f"{sig}%" + (f", {w.get('Receive rate (Mbps)')} Mb/s" if w.get("Receive rate (Mbps)") else "")
                          + (f", channel {w.get('Channel')}" if w.get("Channel") else "")))
            if sig < 40:
                add("bad", f"Weak Wi-Fi signal ({sig}%)", "Calls will break up and things will be slow. Move closer to the "
                    "access point, add one nearer, or use a cable for a desk that doesn't move.")
            elif sig < 60:
                add("warn", f"Wi-Fi signal is only fair ({sig}%)", "Fine for email and web, marginal for calls and big files.")
        drops = int(_num(r.get("wifi_drops_24h")))
        if drops >= 3:
            add("warn", f"Wi-Fi dropped {drops} times in the last 24 hours",
                "Often weak signal, roaming between access points, or the Wi-Fi card's power saving. Update the Wi-Fi "
                "driver and set its power management to maximum performance.")
    elif nic.get("link_mbps") and _num(nic.get("link_mbps")) < 1000 and not nic.get("vpn"):
        add("warn", f"The cable is running at {int(_num(nic['link_mbps']))} Mb/s, not 1000",
            "Usually a damaged cable, a cheap patch lead with only two pairs, or a broken wire in the wall socket. "
            "Swap the patch lead first; if it stays at 100, test the socket.")
    if _num(nic.get("rx_errors")) > 100:
        add("warn", f"{int(_num(nic['rx_errors']))} damaged packets received since the PC started",
            "Points to the cable, the socket or the network card's driver.")
    g = r.get("gateway") or {}
    if g:
        gl = _loss(g)
        facts.append(("Router ping", f"{g.get('avg', '-')} ms average, {gl:.0f}% lost, jitter {g.get('jitter', '-')} ms"))
        if gl >= 10:
            add("bad", f"The link to the router is losing {gl:.0f}% of packets",
                "The problem is between this PC and the router: " + ("the Wi-Fi signal or interference." if wifi
                                                                      else "the cable, socket or switch port."))
        elif _num(g.get("avg")) > (40 if wifi else 10) or _num(g.get("jitter")) > (30 if wifi else 10):
            add("warn", "The link to the router is slow or uneven",
                f"{g.get('avg')} ms on average (jitter {g.get('jitter')} ms) for one hop: "
                + ("busy or crowded Wi-Fi." if wifi else "a busy switch, a loop, or a failing port."))
    i = r.get("internet") or {}
    if i:
        il = _loss(i)
        facts.append(("Internet ping (1.1.1.1)", f"{i.get('avg', '-')} ms average, {il:.0f}% lost, jitter {i.get('jitter', '-')} ms"))
        if il >= 99:
            add("bad", "The internet can't be reached from this PC",
                "1.1.1.1 doesn't answer. If other PCs are fine, check this PC's firewall/VPN/proxy; if not, the router or line.")
        elif il >= 3 and _loss(g) < 3:
            add("bad", f"The internet line is losing {il:.0f}% of packets (the router link is fine)",
                "So it's the router or the line, not this PC. Calls and Teams will stutter. Check the router's WAN "
                "status and line errors (Overview > Internet and network), then the provider.")
        elif _num(i.get("jitter")) > 30:
            add("warn", f"Uneven delay to the internet (jitter {i.get('jitter')} ms)",
                "Calls will sound choppy. Usually the line is full (an upload or backup): check the router's traffic "
                "and give calls priority (DrayTek: Bandwidth Management >> Quality of Service).")
        elif _num(i.get("avg")) > 100:
            add("warn", f"The internet is slow to answer ({i.get('avg')} ms)", "Normally 10 to 30 ms on fibre.")
    x = r.get("extra") or {}
    if x:
        xl = _loss(x)
        facts.append((f"Ping {x.get('target')}", f"{x.get('avg', '-')} ms average, {xl:.0f}% lost, jitter {x.get('jitter', '-')} ms"
                      + (f" ({x.get('error')})" if xl >= 99 and x.get("error") else "")))
        if xl >= 99:
            add("warn", f"{x.get('target')} doesn't answer ping", "Some servers (often phone systems) ignore ping: check "
                "it answers from a PC where calls are fine before blaming the network.")
        elif xl >= 2 or _num(x.get("jitter")) > 30:
            add("warn", f"Loss or jitter to {x.get('target')}", f"{xl:.0f}% lost, jitter {x.get('jitter')} ms: calls to it "
                "will break up.")
    path = r.get("path") or []
    if path:
        ends = path[-1]
        loss_from = None
        if _loss(ends) >= 5:
            for h in path:
                if _loss(h) >= 5 and all(_loss(k) >= 5 for k in path[path.index(h):]):
                    loss_from = h
                    break
        facts.append(("Path to the internet", " > ".join((h.get("addr") or "*") for h in path[:10])
                      + (" ..." if len(path) > 10 else "")))
        if loss_from:
            where = "the router" if loss_from.get("addr") == nic.get("gateway") else f"hop {loss_from.get('ttl')} ({loss_from.get('addr') or 'no answer'})"
            add("warn", f"Packet loss starts at {where}",
                "Every hop from there on loses packets, so that's where the trouble is. Hops before it are fine."
                if loss_from.get("ttl", 1) > 1 else "")
    mt = r.get("mtu") or {}
    if mt.get("mtu"):
        facts.append(("Largest packet (MTU)", f"{mt['mtu']} bytes"))
        if _num(mt["mtu"]) < 1400:
            add("warn", f"Only {mt['mtu']}-byte packets get through unsplit",
                "Normal is 1500 (1492 on some broadband). Lower than 1400 makes some websites, VPNs and file copies hang. "
                "Usually a VPN or the router's MTU setting (DrayTek: WAN >> Internet Access >> Details Page).")
    dt = r.get("dns_tests") or []
    dom = r.get("domain") or ""
    if dom:
        facts.append(("Domain", dom))
    pub = re.compile(r"^(8\.8\.|8\.4\.4\.|1\.1\.1\.|1\.0\.0\.|9\.9\.9\.|208\.67\.)")
    if dom and any(pub.match(s) for s in nic.get("dns") or []):
        add("bad", "This PC uses a public DNS server on a domain",
            "Domain PCs must only use the domain controllers for DNS, or sign-in, Group Policy and file shares fail "
            "at random. Fix it in the router's or DC's DHCP options (DNS servers = the DCs), not on the PC.")
    if dt:
        bad = [d for d in dt if not d.get("public_ok")]
        slow = [d for d in dt if d.get("public_ok") and _num(d.get("public_ms")) > 300]
        facts.append(("DNS", ", ".join(f"{d['server']} {'ok ' + str(d.get('public_ms')) + ' ms' if d.get('public_ok') else 'no answer'}"
                                       for d in dt)))
        if len(bad) == len(dt):
            add("bad", "No DNS server answers", "Names don't turn into addresses, so nothing opens, although the "
                "network itself may work. Check the DNS servers are up (on a domain: the DCs' DNS service).")
        elif bad:
            add("warn", f"DNS server {', '.join(d['server'] for d in bad)} doesn't answer",
                "The PC waits for it before trying the next one, so things open slowly at random. Remove it from DHCP "
                "or bring it back.")
        if slow:
            add("warn", "DNS is slow", ", ".join(f"{d['server']} took {d['public_ms']} ms" for d in slow)
                + ". Normal is under 50 ms.")
        if dom and not any(d.get("domain_ok") for d in dt):
            add("bad", "The domain controllers can't be found in DNS",
                f"No DNS server knows _ldap._tcp.dc._msdcs.{dom}, so domain sign-in and Group Policy fail.")
    for d in r.get("dc_tests") or []:
        if not d.get("ldap_ok"):
            add("bad", f"Domain controller {d.get('dc')} doesn't answer", "LDAP (port 389) didn't connect within 2 seconds: "
                "the DC is down, or a firewall or the VPN between offices is blocking it.")
    sp = r.get("speed") or {}
    if sp.get("down_mbps") is not None or sp.get("up_mbps") is not None:
        facts.append(("Speed to the hub", f"down {sp.get('down_mbps', '-')} Mb/s, up {sp.get('up_mbps', '-')} Mb/s "
                      f"(through {sp.get('via', '')})"))
        if 0 < _num(sp.get("down_mbps"), 999) < 5:
            add("warn", f"Only {sp['down_mbps']} Mb/s to the hub",
                "Through the office's link to the hub. If other PCs get much more, it's this PC's connection.")
    elif sp.get("down_error"):
        facts.append(("Speed to the hub", "couldn't test: " + str(sp["down_error"])[:120]))
    if r.get("other_up"):
        facts.append(("Other connections up", ", ".join(r["other_up"])))
    order = {"bad": 0, "warn": 1, "ok": 2}
    f.sort(key=lambda x: order.get(x["tone"], 3))
    tone = f[0]["tone"] if f else "ok"
    head = f[0]["title"] if f else "The network looks healthy from this PC"
    return {"headline": head, "tone": tone, "findings": f, "facts": facts}


# ------------------------------------------------------------------ the card (Machine > Health)
def card(cust, inst, csrf, esc, open_=False, port_line=""):
    from datetime import datetime
    from zoneinfo import ZoneInfo
    run = running(cust, inst)
    res = results(cust, inst)
    last = res[0] if res else None
    h = []
    if run:
        h.append(f"<p><b>Testing… </b><span class=muted>started {int(time.time() - run['at'])} s ago; this takes about a "
                 "minute. The result appears here by itself.</span></p>"
                 "<script>setTimeout(function(){location.reload()},8000)</script>")
    if last:
        when = datetime.fromtimestamp(last["at"], ZoneInfo("Europe/London")).strftime("%a %d %b %H:%M")
        if last.get("error"):
            h.append(f"<div class='notice err'>The test on {esc(when)} failed: {esc(last['error'])}</div>")
        else:
            v = last["verdict"]
            items = "".join(f"<li><span class='badge {x['tone']}'>{'problem' if x['tone'] == 'bad' else 'check'}</span> "
                            f"<b>{esc(x['title'])}</b><div class=muted>{esc(x['detail'])}</div></li>" for x in v["findings"])
            facts = "".join(f"<tr><td data-l=''><b>{esc(k)}</b></td><td data-l=''>{esc(val)}</td></tr>" for k, val in v["facts"])
            nb = sum(1 for x in v["findings"] if x["tone"] == "bad")
            nw = len(v["findings"]) - nb
            summ = (", ".join(x for x in (f"{nb} problem{'s' if nb != 1 else ''}" if nb else "",
                                          f"{nw} thing{'s' if nw != 1 else ''} to check" if nw else "") if x)
                    + ", most likely first") if v["findings"] else v["headline"]
            h.append(f"<p><span class='badge {v['tone']}'>{'healthy' if v['tone'] == 'ok' else 'problem' if v['tone'] == 'bad' else 'check'}</span> "
                     f"<b>{esc(summ)}</b> <span class=muted>(tested {esc(when)} by {esc(last.get('by', ''))})</span></p>"
                     + (f"<ul class=verdict>{items}</ul>" if items else "")
                     + f"<details><summary>What was measured</summary><table class=stack>{facts}</table></details>")
    extra = esc((last or {}).get("extra", ""))
    h.append(f"""<form class=f method=post action=/actions/nettest><input type=hidden name=csrf value="{esc(csrf)}">
<input type=hidden name=back value=health><input type=hidden name=m value="{esc(cust + '|' + inst)}">
<label class=fl>Also test (optional)<input name=extra value="{extra}" placeholder="e.g. the phone system's server" autocapitalize=off></label>
<button class=sec{' disabled' if run else ''}>Test the network from this PC</button></form>""")
    return (f"<details class=tool{' open' if open_ or run or last else ''} id=nettest><summary><b>Test the network from this PC</b> "
            "<span class=muted>Wi-Fi or cable, router, internet, DNS, domain, speed</span></summary>"
            "<p class=muted>Runs on the PC for about a minute and changes nothing: link speed and Wi-Fi signal, pings to the "
            "router and the internet with loss and jitter, where on the path loss starts, the largest packet that gets "
            "through, every DNS server, the domain controllers, and the speed to the hub.</p>" + port_line + "".join(h) + "</details>")
