"""Install / find software with winget, run as SYSTEM (no UAC prompt for the user).

winget doesn't work in a WinRM session, so the hub registers a one-off scheduled task as
SYSTEM that runs the machine-wide winget.exe, waits for it, and returns its output."""
import re

import actions as A

PKG_RE = re.compile(r"^[A-Za-z0-9][\w.\-+]{1,99}$")
TERM_RE = re.compile(r"^[\w .\-+]{2,60}$")
TASK = "Monitoring winget"

COMMON = [("Google.Chrome", "Google Chrome"), ("Mozilla.Firefox", "Firefox"), ("Adobe.Acrobat.Reader.64-bit", "Adobe Acrobat Reader"),
          ("7zip.7zip", "7-Zip"), ("VideoLAN.VLC", "VLC"), ("Notepad++.Notepad++", "Notepad++"), ("Zoom.Zoom", "Zoom"),
          ("Microsoft.Teams", "Microsoft Teams"), ("Microsoft.PowerShell", "PowerShell 7")]


def _runner(args, wait=150, keep=6):
    return """$wg = Get-ChildItem "$env:ProgramFiles\\WindowsApps\\Microsoft.DesktopAppInstaller_*_x64__8wekyb3d8bbwe\\winget.exe" -ErrorAction SilentlyContinue |
  Sort-Object { [version](($_.Directory.Name -split '_')[1]) } | Select-Object -Last 1
if (-not $wg) { throw "winget (App Installer) isn't installed on this machine. Windows 10/11 have it; on servers install App Installer first." }
$log = "$env:ProgramData\\monitoring\\winget-last.log"
Remove-Item $log -ErrorAction SilentlyContinue
# Refresh the winget catalogue first: as SYSTEM it is often stale or never downloaded ("No package found").
$cmd = '"' + $wg.FullName + '" source update --name winget >NUL 2>&1 & "' + $wg.FullName + '" ' + '{args}' + ' > "' + $log + '" 2>&1'
Unregister-ScheduledTask -TaskName '{TASK}' -Confirm:$false -ErrorAction SilentlyContinue
# Outer quotes: cmd /c strips the first and last quote when there are more than two.
$a = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument ('/c "' + $cmd + '"')
$p = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$st = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 60) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName '{TASK}' -Action $a -Principal $p -Settings $st -Force | Out-Null
Start-ScheduledTask -TaskName '{TASK}'
$deadline = (Get-Date).AddSeconds({wait})
do {{ Start-Sleep 3; $t = Get-ScheduledTask -TaskName '{TASK}' }} while ($t.State -eq 'Running' -and (Get-Date) -lt $deadline)
$text = if (Test-Path $log) {{ (Get-Content $log -Raw) -replace '[^\\x20-\\x7E\\r\\n]', '' -replace '(?m)^\\s*[-\\\\|/]\\s*$', '' }} else {{ '' }}
$lines = @($text -split "`r?`n" | Where-Object {{ $_.Trim() -and $_ -notmatch '^\\s*[\\d.]+ [KMG]?B / ' }})
if ($t.State -eq 'Running') {{ "Still running in the background (big installs take a while). Last output:"; $lines | Select-Object -Last 8; return }}
$code = (Get-ScheduledTaskInfo -TaskName '{TASK}').LastTaskResult
Unregister-ScheduledTask -TaskName '{TASK}' -Confirm:$false -ErrorAction SilentlyContinue
$lines | Select-Object -Last {keep}
$why = @{{ 2316632084 = ' (no package with that ID in the winget catalogue)'; 2316632107 = ' (already installed)'; 2316632089 = ' (catalogue could not be opened)' }}[[int64]$code]
"winget exit code: $code$(if ($code -eq 0) {{ ' (OK)' }} else {{ $why }})"
""".replace("{args}", args.replace("'", "''")).replace("{TASK}", TASK).replace("{wait}", str(wait)).replace("{keep}", str(keep)).replace("{{", "{").replace("}}", "}")


def install_script(p):
    pkg = p.get("package", "").strip()
    if not PKG_RE.match(pkg):
        raise A.ActionError("Enter a winget package ID such as Google.Chrome (use Find to look one up).")
    return _runner(f"install --id {pkg} --exact --source winget --scope machine --silent --accept-package-agreements "
                   "--accept-source-agreements --disable-interactivity")


def repair_script():
    """winget's catalogue as SYSTEM is broken/empty: reset it (it is re-downloaded on the next run)."""
    return _runner("source reset --force --disable-interactivity", wait=120)


WINGET_BROKEN = ("2316632084", "2316632089")


def search_script(p):
    term = p.get("package", "").strip()
    if not TERM_RE.match(term):
        raise A.ActionError("Type part of the app's name to search for.")
    return _runner(f'search "{term}" --source winget --accept-source-agreements --disable-interactivity', wait=60, keep=40)


def upgrade_all_script(p):
    return _runner("upgrade --all --silent --scope machine --include-unknown --accept-package-agreements "
                   "--accept-source-agreements --disable-interactivity", wait=240)


def summarize_search(out):
    """Turn winget's search table into 'Name = Id' pairs (the page shows one line)."""
    lines = out.splitlines()
    head = next((i for i, l in enumerate(lines) if re.search(r"\bId\b", l) and re.search(r"\bVersion\b", l)), None)
    if head is None:
        return out
    h = lines[head]
    a, b = h.index("Id"), h.index("Version")
    found = []
    for l in lines[head + 1:]:
        if set(l.strip()) <= {"-"} or len(l) < b or l.startswith("winget exit"):
            continue
        name, pid = l[:a].strip(), l[a:b].strip()
        if pid and PKG_RE.match(pid):
            found.append(f"{name} = {pid}")
    return ("Found (copy the ID into Install): " + "; ".join(found[:12])) if found else "Nothing found. Try a shorter name."


# ---- uninstall (hub 2.36.0) ------------------------------------------------------
# Programs the hub won't remove: the monitoring itself, security and remote access it depends on, and runtimes /
# drivers / Windows parts other software needs. Matched against the start of the program's name (case-insensitive).
PROTECTED = (
    ("windows_exporter", "it's the monitoring agent"), ("Monitoring", "it's part of the monitoring"),
    ("PawnIO", "the CPU temperature and power reading uses it (turn that off on the Fix it tab instead)"),
    ("Sophos", "it's the antivirus (Sophos Central removes it, with tamper protection off)"),
    ("RustDesk", "it's the remote control (the RustDesk card manages it)"),
    ("WireGuard", "it's the laptop VPN (the Remote access tab removes it)"),
    ("Microsoft Visual C++", "other programs need these runtimes"), ("Microsoft .NET", "other programs need it"),
    ("Microsoft Windows Desktop Runtime", "other programs need it"), ("Microsoft ASP.NET", "other programs need it"),
    ("Microsoft Edge", "Windows needs Edge and WebView2"), ("Microsoft Update Health", "it's part of Windows Update"),
    ("Windows PC Health Check", "Windows Update uses it"), ("Update for", "it's a Windows update"),
    ("Security Update", "it's a Windows update"), ("Hotfix", "it's a Windows update"),
    ("Windows Driver Package", "it's a driver"), ("Intel(R) Management Engine", "it's a driver"),
    ("Intel(R) Chipset", "it's a driver"), ("Intel(R) Rapid Storage", "it's a storage driver"),
    ("Realtek", "it's a driver"), ("NVIDIA Graphics Driver", "it's the graphics driver"),
    ("AMD Software", "it's the graphics driver"), ("Microsoft Windows", "it's part of Windows"),
)
NAME_RE = re.compile(r"^[^\x00-\x1f'\"`$;|&<>]{2,200}$")


def protected(name):
    n = (name or "").strip().lower()
    for start, why in PROTECTED:
        if n.startswith(start.lower()):
            return why
    return ""


UNINSTALL_JOB = r"""$ErrorActionPreference = 'Continue'
$name = '{NAME}'
$log = "$env:ProgramData\monitoring\uninstall-last.log"
function Say($t) { Add-Content -Path $log -Value $t }
function Split-Cmd([string]$c) {
  $c = $c.Trim()
  if ($c -match '^"([^"]+)"\s*(.*)$') { return @($Matches[1], $Matches[2]) }
  if ($c -match '^(.+?\.exe)\s*(.*)$') { return @($Matches[1], $Matches[2]) }
  return @($c, '')
}
function Run($exe, $arg) {
  Say "Running: $exe $arg"
  $p = if ($arg) { Start-Process -FilePath $exe -ArgumentList $arg -PassThru -WindowStyle Hidden } else { Start-Process -FilePath $exe -PassThru -WindowStyle Hidden }
  if (-not $p.WaitForExit(1800000)) { try { $p.Kill() } catch { }; Say "Stopped after 30 minutes: the uninstaller was probably waiting for someone to click."; return -1 }
  return $p.ExitCode
}
Remove-Item $log -ErrorAction SilentlyContinue
$keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
$entries = @(Get-ItemProperty $keys -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -eq $name })
if (-not $entries) {
  # the hub's list comes from the nightly inventory: say what is there now, and refresh the list
  $near = @(Get-ItemProperty $keys -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -and $_.DisplayName.Trim() -like "*$($name.Trim())*" } |
            ForEach-Object { $_.DisplayName } | Select-Object -Unique -First 5)
  if ($near) { Say "SIMILAR $($near -join ' | ')" }
  Start-ScheduledTask -TaskName 'Monitoring inventory' -ErrorAction SilentlyContinue
  Say "RESULT notfound"; return
}
$restart = $false
foreach ($e in $entries) {
  $guid = $e.PSChildName
  $code = $null
  if ($guid -match '^\{[0-9A-Fa-f-]{36}\}$' -and ($e.WindowsInstaller -eq 1 -or "$($e.UninstallString)" -match '(?i)msiexec')) {
    $code = Run "$env:SystemRoot\System32\msiexec.exe" "/x $guid /qn /norestart REBOOT=ReallySuppress"
  } elseif ($e.QuietUninstallString) {
    $x = Split-Cmd $e.QuietUninstallString
    $code = Run $x[0] $x[1]
  } elseif ($e.UninstallString) {
    $x = Split-Cmd $e.UninstallString
    $exe = $x[0]
    if ($exe -match '(?i)msiexec') {
      if ("$($x[1])" -match '\{[0-9A-Fa-f-]{36}\}') { $code = Run "$env:SystemRoot\System32\msiexec.exe" "/x $($Matches[0]) /qn /norestart REBOOT=ReallySuppress" }
    } elseif (Test-Path -LiteralPath $exe) {
      $leaf = Split-Path -Leaf $exe
      $head = ''
      try { $fs = [IO.File]::OpenRead($exe); $buf = New-Object byte[] ([Math]::Min(4MB, $fs.Length)); [void]$fs.Read($buf, 0, $buf.Length); $fs.Close(); $head = [Text.Encoding]::ASCII.GetString($buf) } catch { }
      if ($leaf -match '(?i)^unins\d+\.exe$' -or $head -match 'Inno Setup') {
        $code = Run $exe "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART"
      } elseif ($head -match 'Nullsoft') {
        $code = Run $exe "/S"
      } elseif ($head -match 'InstallShield' -and "$($x[1])" -notmatch '(?i)-runfromtemp') {
        $code = $null
      }
    } else { Say "The uninstaller isn't there any more: $exe" }
  }
  if ($null -eq $code) { Say "RESULT nosilent"; Say "No way to remove $name without someone clicking through its uninstaller. Remove it by hand (Settings > Apps) or with RustDesk."; return }
  Say "Exit code $code"
  if ($code -in 3010, 1641) { $restart = $true }
  if ($code -notin 0, 3010, 1641, 1605) { Say "RESULT failed $code"; return }
}
Start-Sleep 3
$left = @(Get-ItemProperty $keys -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -eq $name })
Start-ScheduledTask -TaskName 'Monitoring inventory' -ErrorAction SilentlyContinue
if ($left) { Say "RESULT stillthere" } elseif ($restart) { Say "RESULT removed-restart" } else { Say "RESULT removed" }
"""

UNINSTALL_RUNNER = r"""$job = "$env:ProgramData\monitoring\uninstall-job.ps1"
$log = "$env:ProgramData\monitoring\uninstall-last.log"
New-Item -ItemType Directory -Force -Path "$env:ProgramData\monitoring" | Out-Null
$t0 = Get-ScheduledTask -TaskName 'Monitoring uninstall' -ErrorAction SilentlyContinue
if ($t0 -and $t0.State -eq 'Running') { throw "Another uninstall is still running on this machine; try again in a few minutes." }
[IO.File]::WriteAllText($job, @'
{JOB}
'@, (New-Object Text.UTF8Encoding $true))
Remove-Item $log -ErrorAction SilentlyContinue
$a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$job`""
$p = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$s = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 40) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName 'Monitoring uninstall' -Action $a -Principal $p -Settings $s -Force | Out-Null
Start-ScheduledTask -TaskName 'Monitoring uninstall'
$deadline = (Get-Date).AddSeconds(95)
do { Start-Sleep 3; $t = Get-ScheduledTask -TaskName 'Monitoring uninstall' } while ($t.State -eq 'Running' -and (Get-Date) -lt $deadline)
$text = if (Test-Path $log) { Get-Content $log } else { @() }
if ($t.State -eq 'Running') { "RESULT running"; $text | Select-Object -Last 3; return }
Unregister-ScheduledTask -TaskName 'Monitoring uninstall' -Confirm:$false -ErrorAction SilentlyContinue
Remove-Item $job -ErrorAction SilentlyContinue
$text
"""

RESULTS = {
    "removed": "removed", "removed-restart": "removed (finishes at the next restart)", "notfound": "it isn't installed any more (the list was from the last inventory, which runs nightly; it's being refreshed now)",
    "nosilent": "can't be removed silently: its uninstaller needs someone to click through it (Settings > Apps, or over RustDesk)",
    "stillthere": "the uninstaller ran but it's still listed (it may finish at the next restart)",
    "running": "still uninstalling in the background (big programs take a while); the list updates within the hour",
}


def uninstall_script(p):
    name = (p.get("program") or "").strip()
    if not NAME_RE.match(name):
        raise A.ActionError("Pick the program to uninstall from the list.")
    why = protected(name)
    if why:
        raise A.ActionError(f"The hub won't uninstall {name}: {why}.")
    return UNINSTALL_RUNNER.replace("{JOB}", UNINSTALL_JOB.replace("{NAME}", name.replace("'", "''")))


def summarize_uninstall(out, name=""):
    """Turn the job's log into one plain line."""
    m = re.findall(r"RESULT (\S+)(?: (\S+))?", out or "")
    if not m:
        return (out or "No output.")[-400:]
    kind, code = m[-1]
    near = re.search(r"SIMILAR (.+)", out or "")
    if kind == "notfound" and near:
        return f"no program called exactly \"{name}\" is installed now. Similar: {near.group(1).strip()[:200]}"
    if kind == "failed":
        return f"the uninstaller failed (exit code {code})"
    return RESULTS.get(kind, kind)


# Programs worth removing, with the reason shown to the engineer and the AI (hub 2.36.0). Name prefixes / patterns.
SUGGEST = (
    (r"(?i)^(McAfee|Norton|Avast|AVG |Avira|Kaspersky|Bitdefender|ESET |Malwarebytes|Total ?AV|Panda |Webroot|Trend Micro)",
     "a second antivirus next to Sophos: they fight each other and slow the PC"),
    (r"(?i)^(TeamViewer|AnyDesk|LogMeIn|Splashtop|ScreenConnect|ConnectWise Control|Supremo|Ammyy|UltraViewer|Zoho Assist|RemotePC|Chrome Remote Desktop)",
     "another remote-control tool besides RustDesk: a common way in for scammers"),
    (r"(?i)^(CCleaner|Driver Booster|IObit|Advanced SystemCare|Glary|Wise Care|ReviverSoft|Driver Easy|PC App Store|"
     r"WebDiscover|OneLaunch|Wave Browser|Shift Browser|Segurazo|ByteFence|Restoro|Fortect|PC Accelerate|WinZip Driver Updater)",
     "a 'PC cleaner' or bundled extra: no benefit, often adware"),
    (r"(?i)^(uTorrent|BitTorrent|Vuze)", "a file-sharing (torrent) program"),
    (r"(?i)^(Adobe Flash|Java 6|Java\(TM\) 6|Java 7|Java\(TM\) 7|Microsoft Silverlight|QuickTime)", "no longer supported: no security fixes"),
)


def suggestion(name):
    for rx, why in SUGGEST:
        if re.search(rx, name or ""):
            return why
    return ""


def programs(cust, inst=None):
    """{name: {"publisher", "versions": set, "machines": set}} from each machine's latest inventory.

    Hub 2.51.1: a machine that's reporting now uses only what its current inventory lists. Before, the last 3 days were
    merged, so a program removed (or upgraded) stayed in the list, with Uninstall, for up to 3 days and the uninstall
    then said "wasn't installed". A machine that's offline uses its last inventory from the past 3 days."""
    from common import prom
    c = cust.replace('"', "")
    # job="windows": an old extra scrape job for the same PC (e.g. "10.0.80.2:9182") would list every program twice
    sel = f'customer="{c}",job="windows"' + (f',instance="{inst}"' if inst else "")
    out = {}
    now = prom(f"monitoring_software_info{{{sel}}}")
    live = {l.get("instance") for l, _ in now}
    old = [(l, v) for l, v in prom(f"last_over_time(monitoring_software_info{{{sel}}}[3d])") if l.get("instance") not in live]
    for l, _ in now + old:
        n = l.get("name", "")
        if not n:
            continue
        e = out.setdefault(n, {"publisher": l.get("publisher", ""), "versions": set(), "machines": set()})
        if l.get("version"):
            e["versions"].add(l["version"])
        e["machines"].add(l.get("instance", ""))
    return out


def _words(s):
    """'DellSupportAssistRemedationService.exe' -> ['dell', 'support', 'assist', 'remedation']"""
    s = re.sub(r"(?i)\.exe$", "", s or "")
    parts = re.findall(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+", s)
    return [p.lower() for p in parts if len(p) >= 3 and p.lower() not in ("service", "svc", "host", "agent", "helper", "x64", "x86", "app", "the")]


def match_program(cust, inst, exe):
    """The installed program that most likely owns this .exe (by name), or ''. Used to offer Uninstall on crashes."""
    words = _words(exe)
    if not words:
        return ""
    best, score = "", 0
    for n in programs(cust, inst):
        flat = re.sub(r"[^a-z0-9]", "", n.lower())
        hit = sum(1 for w in words if w[:5] in flat)
        if hit > score or (hit == score and best and len(n) < len(best)):
            best, score = n, hit
    return best if score >= min(2, len(words)) else ""
