"""The Windows site box (hub 2.73.0): option "windows" on Add a customer.

The site's monitoring box runs as Windows services on a Windows server the customer already has, with no VM and no
Linux. One admin PowerShell paste (site_install.powershell_line) installs:

  WireGuard for Windows   the VPN to the hub (tunnel service "WireGuardTunnel$titt"); its MSI is checked to be signed
                          by WireGuard LLC
  TITT Site - Prometheus  Prometheus, sending to the hub (prometheus.yml is JSON, which is YAML too)
  TITT Site - Probes      blackbox_exporter: internet, web and router checks
  TITT Site - SNMP        snmp_exporter: router/switch details once a community is set (Extras)
  TITT Site - Helper      the same site helper as on Linux (titt_site.py loop) under the embeddable Python, whose
                          python.exe is checked to be signed by the Python Software Foundation
  job relay               netsh portproxy 8444 -> the hub's 8443 over the VPN, firewall open to the local subnet only

Prometheus and the exporters come from their GitHub releases, checked against the release's sha256sums.txt. Each
service is a tiny service host (titt-service.exe) compiled on the server with the .NET Framework's own csc.exe, so
nothing third-party wraps them. It runs the program named in C:\\ProgramData\\titt-site\\services\\<name>.txt and starts
it again if it stops.

What it can't do that the Linux box can: the hub reaching the site's PCs over WinRM through the box (Windows doesn't
NAT for the VPN), so the customer's fixes go through the agents' job channel (mode "agent", set by itself).
"""
import base64
import re
import time

import onboard as O

PY_VERSION = "3.12.8"


def installer_values(text):
    """The KEY='value' lines at the top of the bash site installer (onboard.site_script), as a dict."""
    out = {}
    for line in text.splitlines():
        m = re.fullmatch(r"([A-Z_]+)='(.*)'", line)
        if m:
            out[m.group(1)] = m.group(2).replace("'\"'\"'", "'")
        elif line.startswith("[ \"$(id -u)\""):
            break
    return out


def _q(s):
    return "'" + str(s).replace("'", "''") + "'"


def windows_script(cust, installer):
    """The PowerShell the windows line runs (also what Download gives, as a .ps1)."""
    import site_setup as S
    v = installer_values(installer)
    st = O.status(cust)
    vals = {"__CUST__": cust, "__LABEL__": st.get("label") or v.get("LABEL") or cust, "__HUB__": v.get("HUB", ""),
            "__MODE__": v.get("MODE", "vpn"), "__PASS__": v.get("PASS", ""), "__TOKEN__": v.get("TOKEN", ""),
            "__VPN_IP__": v.get("VPN_IP", ""), "__WG_KEY__": v.get("WG_KEY", ""), "__HUB_PUB__": v.get("HUB_PUB", ""),
            "__ENDPOINT__": v.get("ENDPOINT", ""), "__PEM__": S.public_pem(), "__PYVER__": PY_VERSION,
            "__SVC__": base64.b64encode(SERVICE_CS.encode()).decode()}
    out = WIN_TEMPLATE.replace("__EXPIRES__", str(int(v.get("EXPIRES") or time.time() + O.INSTALLER_HOURS * 3600)))
    for k, val in vals.items():
        out = out.replace(k, _q(val))
    return out


# The service host. One exe for every TITT Site service: argument 1 is the service name, argument 2 its .txt file:
#   line 1  the program            line 2  its arguments            more lines  NAME=value environment variables
# Output goes to <data>\logs\<service>.log (kept under 5 MB).
SERVICE_CS = r"""using System;
using System.Diagnostics;
using System.IO;
using System.ServiceProcess;
using System.Threading;

public class TittService : ServiceBase {
    string conf, logPath;
    Process child;
    volatile bool stopping;
    Thread worker;
    readonly object gate = new object();

    public static void Main(string[] a) {
        if (a.Length < 2) { Console.WriteLine("titt-service.exe <service name> <config .txt>"); return; }
        ServiceBase.Run(new TittService(a[0], a[1]));
    }

    TittService(string name, string conf) {
        ServiceName = name; this.conf = conf; CanStop = true; CanShutdown = true;
        string dir = Path.Combine(Path.GetDirectoryName(Path.GetDirectoryName(conf)), "logs");
        Directory.CreateDirectory(dir);
        logPath = Path.Combine(dir, name + ".log");
    }

    void Log(string s) {
        lock (gate) {
            try {
                FileInfo fi = new FileInfo(logPath);
                if (fi.Exists && fi.Length > 5000000) { File.Copy(logPath, logPath + ".old", true); File.Delete(logPath); }
                File.AppendAllText(logPath, DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss ") + s + Environment.NewLine);
            } catch { }
        }
    }

    protected override void OnStart(string[] args) {
        worker = new Thread(Loop); worker.IsBackground = true; worker.Start();
    }

    void Loop() {
        while (!stopping) {
            try {
                string[] l = File.ReadAllLines(conf);
                ProcessStartInfo si = new ProcessStartInfo(l[0].Trim(), l.Length > 1 ? l[1].Trim() : "");
                si.UseShellExecute = false; si.CreateNoWindow = true;
                si.RedirectStandardOutput = true; si.RedirectStandardError = true;
                si.WorkingDirectory = Path.GetDirectoryName(l[0].Trim());
                for (int i = 2; i < l.Length; i++) {
                    int eq = l[i].IndexOf('=');
                    if (eq > 0) si.EnvironmentVariables[l[i].Substring(0, eq).Trim()] = l[i].Substring(eq + 1).Trim();
                }
                Process p = new Process(); p.StartInfo = si;
                p.OutputDataReceived += (s, e) => { if (e.Data != null) Log(e.Data); };
                p.ErrorDataReceived += (s, e) => { if (e.Data != null) Log(e.Data); };
                p.Start(); child = p;
                p.BeginOutputReadLine(); p.BeginErrorReadLine();
                Log("started " + l[0].Trim());
                p.WaitForExit();
                Log("stopped, exit code " + p.ExitCode);
            } catch (Exception e) { Log("couldn't start: " + e.Message); }
            for (int i = 0; i < 10 && !stopping; i++) Thread.Sleep(1000);
        }
    }

    protected override void OnStop() {
        stopping = true;
        try { if (child != null && !child.HasExited) { child.Kill(); child.WaitForExit(15000); } } catch { }
    }

    protected override void OnShutdown() { OnStop(); }
}
"""


WIN_TEMPLATE = r"""# TITT site set-up for a Windows server, as Windows services (hub 2.73.0). Made by the hub; it holds this site's VPN key.
# It installs WireGuard (the VPN to the hub), Prometheus, the internet/router checks and the site helper as services.
# Safe to run again: it updates what is there.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$Cust = __CUST__; $Label = __LABEL__; $Expires = __EXPIRES__
$Hub = __HUB__; $Mode = __MODE__; $Pass = __PASS__; $Token = __TOKEN__
$VpnIp = __VPN_IP__; $WgKey = __WG_KEY__; $HubPub = __HUB_PUB__; $Endpoint = __ENDPOINT__
$HubPem = __PEM__; $SvcSrc = __SVC__; $PyVer = __PYVER__
function Ok($m) { Write-Host " OK  $m" -ForegroundColor Green }
function Info($m) { Write-Host "     $m" }
function Warn($m) { Write-Host " !!  $m" -ForegroundColor Yellow }
function Stop-Setup($m) { Write-Host " !!  $m" -ForegroundColor Red; throw "TITT set-up stopped: $m" }
# Windows PowerShell 5.1 turns a program's error output into a stopping error when $ErrorActionPreference is Stop
function Invoke-Native([string]$exe, [string[]]$arguments) {
  $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
  try { $o = & $exe @arguments 2>&1 | ForEach-Object { "$_" } | Out-String } finally { $ErrorActionPreference = $old }
  $global:NativeExit = $LASTEXITCODE
  $o
}
$started = Get-Date
Write-Host "TITT site set-up for $Label, Windows server $env:COMPUTERNAME"
if ([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() -gt $Expires) { Stop-Setup "This line has expired (they work for 24 hours). Make a new one on the hub: Settings > Customers, next to $Label." }
$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Stop-Setup "Run this in an admin PowerShell: right-click Start > Terminal (Admin)." }
if (-not [Environment]::Is64BitOperatingSystem) { Stop-Setup "This needs 64-bit Windows." }
$build = [int](Get-CimInstance Win32_OperatingSystem).BuildNumber
if ($build -lt 17763) { Warn "This Windows is older than Server 2019 / Windows 10 1809: tar.exe may be missing." }

$App = Join-Path $env:ProgramFiles 'TITT Site'
$Data = Join-Path $env:ProgramData 'titt-site'
$D = $Data -replace '\\', '/'
foreach ($d in @($App, $Data, "$Data\services", "$Data\logs", "$Data\prometheus", "$Data\prometheus\targets", "$Data\prometheus\targets-linux",
                 "$Data\prometheus\targets-network", "$Data\blackbox", "$Data\snmp", "$Data\helper\etc", "$Data\helper\var", "$App\helper")) {
  New-Item -ItemType Directory -Force -Path $d | Out-Null
}
# Only SYSTEM and administrators can read the data folder (it holds the hub password and the VPN key)
Invoke-Native icacls.exe @($Data, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F', '/T', '/Q') | Out-Null
Ok "Folders: $App (programs) and $Data (settings and data)"

# The site's network, for the hub
$route = Find-NetRoute -RemoteIPAddress 1.1.1.1 -ErrorAction SilentlyContinue
$MyIp = ($route | Where-Object { $_.IPAddress } | Select-Object -First 1).IPAddress
$Gw = ($route | Where-Object { $_.NextHop } | Select-Object -First 1).NextHop
function Get-NetworkOf([string]$ip, [int]$len) {
  $b = ([Net.IPAddress]::Parse($ip)).GetAddressBytes(); [Array]::Reverse($b)
  $n = [UInt64][BitConverter]::ToUInt32($b, 0)
  $mask = ([UInt64]4294967295 -shl (32 - $len)) -band [UInt64]4294967295
  $nb = [BitConverter]::GetBytes([UInt32]($n -band $mask)); [Array]::Reverse($nb)
  "$(([Net.IPAddress]$nb).ToString())/$len"
}
$Found = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
  Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' -and $_.IPAddress -notlike '10.99.0.*' -and $_.PrefixLength -ge 8 -and $_.PrefixLength -le 30 } |
  ForEach-Object { Get-NetworkOf $_.IPAddress $_.PrefixLength } | Sort-Object -Unique)
Ok "Site network found: $(if ($Found) { $Found -join ', ' } else { 'none' }) (router $(if ($Gw) { $Gw } else { 'none' }), this server $MyIp)"

function Send-Hello([string]$stage) {
  $body = @{ stage = $stage; networks = @($Found); site_ip = "$MyIp"; router = "$Gw"; box = $env:COMPUTERNAME; kind = 'windows' } | ConvertTo-Json -Compress
  try { Invoke-RestMethod -Method Post -TimeoutSec 15 -Uri "http://${Hub}:8080/site/v1/$Cust/hello" -ContentType 'application/json' `
          -Headers @{ Authorization = "Bearer $Token" } -Body $body | Out-Null } catch { }
}

function Test-Signed([string]$path, [string]$who) {
  $s = Get-AuthenticodeSignature -FilePath $path
  if ($s.Status -ne 'Valid' -or $s.SignerCertificate.Subject -notmatch [regex]::Escape($who)) {
    Remove-Item -Force $path -ErrorAction SilentlyContinue
    Stop-Setup "$(Split-Path $path -Leaf) isn't signed by $who (signature: $($s.Status)). Nothing was installed from it."
  }
}

# ---------------------------------------------------------------- 1. the VPN to the hub (WireGuard)
if ($Mode -eq 'vpn') {
  $wg = Join-Path $env:ProgramFiles 'WireGuard\wireguard.exe'
  if (-not (Test-Path $wg)) {
    Info "Installing WireGuard"
    $list = (Invoke-WebRequest -UseBasicParsing 'https://download.wireguard.com/windows-client/').Content
    $vers = [regex]::Matches($list, 'wireguard-amd64-([0-9.]+)\.msi') | ForEach-Object { [version]$_.Groups[1].Value } | Sort-Object -Unique
    if (-not $vers) { Stop-Setup "Couldn't find WireGuard's installer on download.wireguard.com. Install WireGuard by hand, then paste the line again." }
    $msi = Join-Path $env:TEMP "wireguard-amd64-$($vers[-1]).msi"
    Invoke-WebRequest -UseBasicParsing "https://download.wireguard.com/windows-client/wireguard-amd64-$($vers[-1]).msi" -OutFile $msi
    Test-Signed $msi 'WireGuard LLC'
    $p = Start-Process msiexec.exe -ArgumentList "/i `"$msi`" /qn /norestart DO_NOT_LAUNCH=1" -Wait -PassThru
    Remove-Item -Force $msi
    if ($p.ExitCode -ne 0 -or -not (Test-Path $wg)) { Stop-Setup "WireGuard didn't install (msiexec exit $($p.ExitCode))." }
  }
  $conf = Join-Path $Data 'titt.conf'
  Set-Content -Path $conf -Encoding ASCII -Value @"
[Interface]
PrivateKey = $WgKey
Address = $VpnIp/32

[Peer]
PublicKey = $HubPub
Endpoint = $Endpoint
AllowedIPs = 10.99.0.1/32
PersistentKeepalive = 25
"@
  if (Get-Service 'WireGuardTunnel$titt' -ErrorAction SilentlyContinue) {
    Invoke-Native $wg @('/uninstalltunnelservice', 'titt') | Out-Null
    for ($i = 0; $i -lt 20 -and (Get-Service 'WireGuardTunnel$titt' -ErrorAction SilentlyContinue); $i++) { Start-Sleep 1 }
  }
  Invoke-Native $wg @('/installtunnelservice', $conf) | Out-Null
  $up = $false
  for ($i = 0; $i -lt 20; $i++) { Start-Sleep 2; Invoke-Native ping.exe @('-n', '1', '-w', '2000', '10.99.0.1') | Out-Null; if ($NativeExit -eq 0) { $up = $true; break } }
  if (-not $up) { Stop-Setup "The hub doesn't answer over the VPN ($VpnIp). On YOUR router, forward UDP $(($Endpoint -split ':')[-1]) to the hub, then paste the same line again." }
  Ok "VPN to the hub is up ($VpnIp), the hub answers"
  # The job channel relay, so this site's PCs can fetch their jobs from the hub (https://<this server>:8444)
  Invoke-Native netsh.exe @('interface', 'portproxy', 'delete', 'v4tov4', 'listenport=8444', 'listenaddress=0.0.0.0') | Out-Null
  Invoke-Native netsh.exe @('interface', 'portproxy', 'add', 'v4tov4', 'listenport=8444', 'listenaddress=0.0.0.0', 'connectport=8443', 'connectaddress=10.99.0.1') | Out-Null
  Set-Service iphlpsvc -StartupType Automatic; Start-Service iphlpsvc
  Get-NetFirewallRule -DisplayName 'TITT Site - job relay' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
  New-NetFirewallRule -DisplayName 'TITT Site - job relay' -Direction Inbound -Protocol TCP -LocalPort 8444 -RemoteAddress LocalSubnet -Action Allow | Out-Null
  Ok "Job channel relay on port 8444 (open to this network only)"
}
Send-Hello 'vpn'

# ---------------------------------------------------------------- 2. the service host and the programs
$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path $csc)) { Stop-Setup ".NET Framework 4 isn't on this server ($csc)." }
$svcExe = Join-Path $App 'titt-service.exe'
$cs = Join-Path $App 'titt-service.cs'
[IO.File]::WriteAllBytes($cs, [Convert]::FromBase64String($SvcSrc))
$running = @(Get-Service 'Titt*' -ErrorAction SilentlyContinue | Where-Object Status -eq 'Running')
$running | Stop-Service -Force
$out = Invoke-Native $csc @('/nologo', '/target:exe', '/optimize', "/out:$svcExe", '/r:System.ServiceProcess.dll', $cs)
if ($NativeExit -ne 0) { Stop-Setup "The service host didn't compile: $out" }

function Set-TittService([string]$name, [string]$display, [string]$desc, [string]$exe, [string]$arguments, [string[]]$envs) {
  $txt = Join-Path $Data "services\$name.txt"
  Set-Content -Path $txt -Encoding ASCII -Value (@($exe, $arguments) + @($envs | Where-Object { $_ }))
  $svc = Get-Service $name -ErrorAction SilentlyContinue
  if ($svc) { if ($svc.Status -ne 'Stopped') { Stop-Service $name -Force } }
  else {
    New-Service -Name $name -DisplayName $display -Description $desc -StartupType Automatic `
      -BinaryPathName "`"$svcExe`" $name `"$txt`"" | Out-Null
    Invoke-Native sc.exe @('failure', $name, 'reset=', '86400', 'actions=', 'restart/5000/restart/5000/restart/60000') | Out-Null
  }
  Start-Service $name
}

function Get-Release([string]$repo, [string]$name) {
  $rel = Invoke-RestMethod -UseBasicParsing "https://api.github.com/repos/prometheus/$repo/releases/latest"
  $ver = $rel.tag_name.TrimStart('v')
  $file = "$name-$ver.windows-amd64.zip"
  $dir = Join-Path $App $name
  if (Test-Path (Join-Path $dir "$name.exe")) {
    $have = Invoke-Native (Join-Path $dir "$name.exe") @('--version')
    if ($have -match "version $([regex]::Escape($ver)) ") { return $dir }
  }
  $base = "https://github.com/prometheus/$repo/releases/download/$($rel.tag_name)"
  $sums = (Invoke-WebRequest -UseBasicParsing "$base/sha256sums.txt").Content
  if ($sums -is [byte[]]) { $sums = [Text.Encoding]::ASCII.GetString($sums) }
  $want = (($sums -split "`n" | Where-Object { $_ -match " $([regex]::Escape($file))\s*$" } | Select-Object -First 1) -split '\s+')[0]
  if (-not $want) { Stop-Setup "$repo's release $ver has no $file." }
  $zip = Join-Path $env:TEMP $file
  Invoke-WebRequest -UseBasicParsing "$base/$file" -OutFile $zip
  if ((Get-FileHash -Algorithm SHA256 $zip).Hash -ne $want.ToUpper()) { Remove-Item -Force $zip; Stop-Setup "$file didn't match its checksum. Paste the line again." }
  $tmp = Join-Path $env:TEMP "titt-$name"
  if (Test-Path $tmp) { Remove-Item -Recurse -Force $tmp }
  Expand-Archive -Path $zip -DestinationPath $tmp
  Remove-Item -Force $zip
  if (Test-Path $dir) { Remove-Item -Recurse -Force $dir }
  Move-Item (Join-Path $tmp "$name-$ver.windows-amd64") $dir
  Remove-Item -Recurse -Force $tmp
  Info "$name $ver (checksum ok)"
  $dir
}

# ---------------------------------------------------------------- 3. Prometheus, sending to the hub
$promDir = Get-Release 'prometheus' 'prometheus'
$P = "$D/prometheus"
Set-Content -Path "$Data\prometheus\hub_password" -Encoding ASCII -Value $Pass -NoNewline
Set-Content -Path "$Data\prometheus\hub_list_token" -Encoding ASCII -Value $Token -NoNewline
$relabel = @(@{ source_labels = @('__address__'); regex = '([^:]+):\d+'; target_label = 'instance'; replacement = '$1' },
             @{ source_labels = @('name'); regex = '(.+)'; target_label = 'instance'; replacement = '$1' })
function Sd([string]$kind) { ,@(@{ url = "http://${Hub}:8080/sd/$Cust/$kind"; refresh_interval = '5m'; authorization = @{ type = 'Bearer'; credentials_file = "$P/hub_list_token" } }) }
function Probe([string]$job, [string]$module, [string]$glob) {
  @{ job_name = $job; scrape_interval = '30s'; metrics_path = '/probe'; params = @{ module = @($module) }
     file_sd_configs = @(@{ files = @("$P/targets-network/$glob") })
     relabel_configs = @(@{ source_labels = @('__address__'); target_label = '__param_target' },
                         @{ source_labels = @('__param_target'); target_label = 'instance' },
                         @{ source_labels = @('name'); regex = '(.+)'; target_label = 'instance' },
                         @{ target_label = '__address__'; replacement = '127.0.0.1:9115' }) }
}
$cfgPath = "$Data\prometheus\prometheus.yml"
$mark = "Written by the hub's site installer for $Cust"
if (-not ((Test-Path $cfgPath) -and ((Get-Content -Raw $cfgPath) -match [regex]::Escape($mark) -or (Get-Content -Raw $cfgPath) -match '"customer":\s*"' + [regex]::Escape($Cust) + '"'))) {
  $cfg = [ordered]@{
    global = [ordered]@{ scrape_interval = '30s'; evaluation_interval = '30s'; external_labels = @{ customer = $Cust } }
    remote_write = @(@{ url = "http://${Hub}:9090/api/v1/write"; basic_auth = @{ username = $Cust; password_file = "$P/hub_password" }; queue_config = @{ max_samples_per_send = 2000 } })
    scrape_configs = @(
      @{ job_name = 'prometheus'; static_configs = @(@{ targets = @('127.0.0.1:9090') }) },
      @{ job_name = 'windows'; file_sd_configs = @(@{ files = @("$P/targets/*.yml") }); http_sd_configs = (Sd 'windows'); relabel_configs = $relabel },
      @{ job_name = 'linux'; file_sd_configs = @(@{ files = @("$P/targets-linux/*.yml") }); http_sd_configs = (Sd 'linux'); relabel_configs = $relabel },
      (Probe 'network_ping' 'icmp' 'ping-*.yml'),
      (Probe 'network_http' 'http_2xx' 'http-*.yml'),
      @{ job_name = 'snmp'; scrape_interval = '60s'; scrape_timeout = '30s'; metrics_path = '/snmp'; params = @{ auth = @('draytek'); module = @('if_mib', 'system') }
         file_sd_configs = @(@{ files = @("$P/targets-network/snmp-*.yml") })
         relabel_configs = @(@{ source_labels = @('__address__'); target_label = '__param_target' },
                             @{ source_labels = @('__param_target'); target_label = 'instance' },
                             @{ source_labels = @('name'); regex = '(.+)'; target_label = 'instance' },
                             @{ target_label = '__address__'; replacement = '127.0.0.1:9116' })
         metric_relabel_configs = @(@{ source_labels = @('ifDescr'); regex = '(?i)(wan|lte|5g|nr).*'; target_label = 'wan'; replacement = 'yes' }) }
    )
  }
  # JSON is YAML too; the comment line says who wrote it (the site helper reads past comments)
  Set-Content -Path $cfgPath -Encoding ASCII -Value ("# $mark ($(Get-Date -Format 'dd MMM yyyy HH:mm')). The site helper keeps it.`n" + ($cfg | ConvertTo-Json -Depth 20))
}
$net = "$Data\prometheus\targets-network"
if ($Gw) {
  Set-Content -Encoding ASCII -Path "$net\ping-main.yml" -Value (ConvertTo-Json -Depth 5 @(
    @{ targets = @('1.1.1.1', '8.8.8.8'); labels = @{ kind = 'internet'; site = $Cust } },
    @{ targets = @("$Gw"); labels = @{ kind = 'router'; site = $Cust; name = "$Cust-router" } }))
  Set-Content -Encoding ASCII -Path "$net\http-main.yml" -Value (ConvertTo-Json -Depth 5 @(
    @{ targets = @('https://www.gstatic.com/generate_204'); labels = @{ kind = 'internet'; site = $Cust } }))
}
if (-not (Test-Path "$net\snmp-routers.yml")) { Set-Content -Encoding ASCII -Path "$net\snmp-routers.yml" -Value '[]' }
$check = Invoke-Native (Join-Path $promDir 'promtool.exe') @('check', 'config', $cfgPath)
if ($NativeExit -ne 0) { Stop-Setup "promtool rejected the config: $check" }
Set-TittService 'TittPrometheus' 'TITT Site - Prometheus' 'Collects this site''s monitoring and sends it to the hub.' `
  (Join-Path $promDir 'prometheus.exe') "--config.file=$P/prometheus.yml --storage.tsdb.path=$P/data --storage.tsdb.retention.time=15d --storage.tsdb.retention.size=3GB --web.listen-address=127.0.0.1:9090 --web.enable-lifecycle" @()
$code = ''
$cred = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes("${Cust}:$Pass"))
for ($i = 0; $i -lt 12; $i++) {
  try { $r = Invoke-WebRequest -UseBasicParsing -TimeoutSec 10 -Headers @{ Authorization = "Basic $cred" } "http://${Hub}:9090/api/v1/status/buildinfo"; $code = [string][int]$r.StatusCode }
  catch { $code = if ($_.Exception.Response) { [string][int]$_.Exception.Response.StatusCode } else { '' } }
  if ($code -eq '200' -or $code -eq '401') { break }; Start-Sleep 5
}
if ($code -eq '200') { Ok "Service ""TITT Site - Prometheus"" running, sending to the hub" }
elseif ($code -eq '401') { Warn "The hub refused this site's login (was the customer removed and added again? Make a new line on the hub)" }
else { Warn "Can't reach the hub at http://${Hub}:9090 (got '$code'). Data is kept and sent once it can." }
Send-Hello 'prometheus'

# ---------------------------------------------------------------- 4. internet, router and SNMP checks
$kit = Join-Path $env:TEMP 'titt-kit'
if (Test-Path $kit) { Remove-Item -Recurse -Force $kit }
New-Item -ItemType Directory -Force -Path $kit | Out-Null
try {
  Invoke-WebRequest -UseBasicParsing -TimeoutSec 120 -Headers @{ Authorization = "Bearer $Token" } "http://${Hub}:8080/site/v1/$Cust/kit.tar.gz" -OutFile "$kit\kit.tar.gz"
  Invoke-Native tar.exe @('-xzf', "$kit\kit.tar.gz", '-C', $kit, 'network/blackbox.yml', 'network/snmp-auth.yml') | Out-Null
  Copy-Item -Force "$kit\network\blackbox.yml" "$Data\blackbox\blackbox.yml"
  if (-not (Test-Path "$Data\snmp\snmp-auth.yml")) { Copy-Item "$kit\network\snmp-auth.yml" "$Data\snmp\snmp-auth.yml" }
  $bbDir = Get-Release 'blackbox_exporter' 'blackbox_exporter'
  Set-TittService 'TittProbes' 'TITT Site - Network checks' 'Internet, web and router checks for the hub.' `
    (Join-Path $bbDir 'blackbox_exporter.exe') "--config.file=$D/blackbox/blackbox.yml --web.listen-address=127.0.0.1:9115" @()
  $snDir = Get-Release 'snmp_exporter' 'snmp_exporter'
  Copy-Item -Force (Join-Path $snDir 'snmp.yml') "$Data\snmp\snmp.yml"
  $snArgs = "--config.file=$D/snmp/snmp.yml --config.file=$D/snmp/snmp-auth.yml"
  $old = "$Data\services\TittSnmp.txt"
  if (Test-Path $old) { foreach ($m in [regex]::Matches((Get-Content -Raw $old), '--config\.file=(\S*snmp-(arp|hardware|switch|switch-auth)\.yml)')) { $snArgs += " --config.file=$($m.Groups[1].Value)" } }
  Set-TittService 'TittSnmp' 'TITT Site - SNMP' 'Reads routers and switches over SNMP for the hub.' `
    (Join-Path $snDir 'snmp_exporter.exe') "$snArgs --web.listen-address=127.0.0.1:9116" @()
  Ok "Services ""TITT Site - Network checks"" and ""TITT Site - SNMP"" running$(if ($Gw) { " (router $Gw)" })"
} catch { Warn "Internet checks didn't finish: $($_.Exception.Message)" }
Remove-Item -Recurse -Force $kit -ErrorAction SilentlyContinue

# ---------------------------------------------------------------- 5. the site helper (same as on Linux)
try {
  $py = Join-Path $App 'python'
  if (-not (Test-Path (Join-Path $py 'python.exe'))) {
    $zip = Join-Path $env:TEMP "python-$PyVer-embed-amd64.zip"
    Invoke-WebRequest -UseBasicParsing "https://www.python.org/ftp/python/$PyVer/python-$PyVer-embed-amd64.zip" -OutFile $zip
    Expand-Archive -Path $zip -DestinationPath $py -Force
    Remove-Item -Force $zip
    Test-Signed (Join-Path $py 'python.exe') 'Python Software Foundation'
  }
  Invoke-WebRequest -UseBasicParsing -TimeoutSec 60 -Headers @{ Authorization = "Bearer $Token" } "http://${Hub}:8080/site/v1/$Cust/helper.py" -OutFile "$App\helper\titt_site.py"
  Set-Content -Encoding ASCII -Path "$Data\helper\etc\hub.pem" -Value $HubPem
  Set-Content -Encoding ASCII -Path "$Data\helper\etc\config.json" -Value (@{ customer = $Cust; hub = 'auto'; token_file = "$P/hub_list_token" } | ConvertTo-Json)
  Set-TittService 'TittHelper' 'TITT Site - Helper' 'Keeps this site set up the way the hub wants (checks every 2 minutes).' `
    (Join-Path $py 'python.exe') "-u `"$App\helper\titt_site.py`" loop" @(
      "TITT_SITE_ETC=$Data\helper\etc", "TITT_SITE_VAR=$Data\helper\var", "TITT_SITE_OPT=$App\helper", "PROM_DIR=$P",
      "SNMP_DIR=$D/snmp", "SNMP_UNIT=$Data\services\TittSnmp.txt", "PROMTOOL=$(Join-Path $promDir 'promtool.exe')", "PYTHONIOENCODING=utf-8")
  Ok "Service ""TITT Site - Helper"" running (keeps this server set up the way the hub wants)"
} catch { Warn "The site helper didn't install: $($_.Exception.Message). The hub's Fix site setup button retries." }
Send-Hello 'done'

$took = [int]((Get-Date) - $started).TotalSeconds
Write-Host ""
Write-Host " All done ($([int]($took / 60)) min $($took % 60) s). Go back to the hub: $Label is on Settings > Customers, with what is left." -ForegroundColor Cyan
Info "On this server: services.msc lists ""TITT Site - ..."" services; settings and logs are in $Data."
"""
