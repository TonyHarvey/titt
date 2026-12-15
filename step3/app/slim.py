"""'Slim down Windows': telemetry off plus unused consumer features (hub 2.13.0).

Runs as one PowerShell script over WinRM (as the hub's admin account, elevated). Writes
HKLM\\SOFTWARE\\Monitoring SlimVersion so the agent can report monitoring_windows_slim_version;
bump SLIM_VERSION when something is added so machines are offered the fix again.

Deliberately left alone: Windows Search indexing, SysMain, background apps, Print Spooler,
Microsoft Store / App Installer (winget), WebView2, OneDrive, Windows Update, antivirus,
error reporting, Phone Link, new Teams (MSTeams), new Outlook, WhatsApp, Weather, Photos,
Calculator, Snipping Tool, To Do.
"""

SLIM_VERSION = 1

# Servers (DCs, file servers, Hyper-V and RDS hosts; ProductType 2 or 3) get a smaller set (hub 2.29.1):
# these stay as they are, because a server may really use them.
SERVER_KEEP_SERVICES = ["DiagTrack", "Fax"]       # Defender for Endpoint / Azure Arc need DiagTrack; a fax server needs Fax
SERVER_KEEP_KEYS = ["DODownloadMode"]             # servers usually update from WSUS or their own settings
# (PowerShell 2.0 and the optional features are left alone on servers: old server software can still need PS 2.0;
#  diagnostic data is set to Required (1), not off, on servers.)

# (HKLM key, value name, value when slimmed). "LEVEL" = 0 on Server/Enterprise/Education, 1 on Pro.
HKLM_POLICIES = [
    # telemetry
    (r"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "AllowTelemetry", "LEVEL"),
    (r"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "AllowDeviceNameInTelemetry", 0),
    (r"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "DoNotShowFeedbackNotifications", 1),
    (r"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "LimitDiagnosticLogCollection", 1),
    (r"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "LimitDumpCollection", 1),
    (r"SOFTWARE\Policies\Microsoft\Windows\CloudContent", "DisableWindowsConsumerFeatures", 1),
    (r"SOFTWARE\Policies\Microsoft\Windows\CloudContent", "DisableSoftLanding", 1),
    (r"SOFTWARE\Policies\Microsoft\Windows\AdvertisingInfo", "DisabledByGroupPolicy", 1),
    (r"SOFTWARE\Policies\Microsoft\Windows\System", "EnableActivityFeed", 0),
    (r"SOFTWARE\Policies\Microsoft\Windows\System", "PublishUserActivities", 0),
    (r"SOFTWARE\Policies\Microsoft\Windows\System", "UploadUserActivities", 0),
    (r"SOFTWARE\Policies\Microsoft\SQMClient\Windows", "CEIPEnable", 0),
    (r"SOFTWARE\Policies\Microsoft\Windows\AppCompat", "AITEnable", 0),
    (r"SOFTWARE\Policies\Microsoft\Windows\AppCompat", "DisableInventory", 1),
    # 1 widgets / news and interests
    (r"SOFTWARE\Policies\Microsoft\Dsh", "AllowNewsAndInterests", 0),
    (r"SOFTWARE\Policies\Microsoft\Windows\Windows Feeds", "EnableFeeds", 0),
    # 2 Edge staying loaded after it's closed
    (r"SOFTWARE\Policies\Microsoft\Edge", "StartupBoostEnabled", 0),
    (r"SOFTWARE\Policies\Microsoft\Edge", "BackgroundModeEnabled", 0),
    # 4 game recording
    (r"SOFTWARE\Policies\Microsoft\Windows\GameDVR", "AllowGameDVR", 0),
    # 5 Bing in Start search
    (r"SOFTWARE\Policies\Microsoft\Windows\Windows Search", "DisableWebSearch", 1),
    (r"SOFTWARE\Policies\Microsoft\Windows\Windows Search", "ConnectedSearchUseWeb", 0),
    (r"SOFTWARE\Policies\Microsoft\Windows\Windows Search", "AllowCortana", 0),
    # 6 Copilot and Recall
    (r"SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot", "TurnOffWindowsCopilot", 1),
    (r"SOFTWARE\Policies\Microsoft\Windows\WindowsAI", "DisableAIDataAnalysis", 1),
    (r"SOFTWARE\Policies\Microsoft\Windows\WindowsAI", "AllowRecallEnablement", 0),
    # 9 Delivery Optimization: share updates with PCs on the same network only
    (r"SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization", "DODownloadMode", 1),
]

# per-user policies: written to every loaded user profile and to the Default profile (new users)
HKCU_POLICIES = [
    (r"Software\Policies\Microsoft\Windows\Explorer", "DisableSearchBoxSuggestions", 1),
    (r"Software\Policies\Microsoft\Windows\WindowsCopilot", "TurnOffWindowsCopilot", 1),
    (r"Software\Policies\Microsoft\Windows\WindowsAI", "DisableAIDataAnalysis", 1),
]

# service, start type to restore on undo
SERVICES = [
    ("DiagTrack", "Automatic"), ("dmwappushservice", "Manual"),
    ("XblAuthManager", "Manual"), ("XblGameSave", "Manual"), ("XboxNetApiSvc", "Manual"), ("XboxGipSvc", "Manual"),
    ("Fax", "Manual"), ("MapsBroker", "Automatic"), ("RetailDemo", "Manual"), ("wisvc", "Manual"),
]

TASKS = [
    r"\Microsoft\Windows\Application Experience\|Microsoft Compatibility Appraiser",
    r"\Microsoft\Windows\Application Experience\|ProgramDataUpdater",
    r"\Microsoft\Windows\Application Experience\|MareBackup",
    r"\Microsoft\Windows\Customer Experience Improvement Program\|Consolidator",
    r"\Microsoft\Windows\Customer Experience Improvement Program\|UsbCeip",
    r"\Microsoft\Windows\Autochk\|Proxy",
    r"\Microsoft\Windows\DiskDiagnostic\|Microsoft-Windows-DiskDiagnosticDataCollector",
    r"\Microsoft\Windows\Feedback\Siuf\|DmClient",
    r"\Microsoft\Windows\Feedback\Siuf\|DmClientOnScenarioDownload",
    r"\Microsoft\XblGameSave\|XblGameSaveTask",
]

# Microsoft consumer apps: removed for every user and from the image (new users don't get them)
APPS_REMOVE = [
    "Microsoft.XboxApp", "Microsoft.GamingApp", "Microsoft.XboxGamingOverlay", "Microsoft.XboxGameOverlay",
    "Microsoft.XboxSpeechToTextOverlay", "Microsoft.Xbox.TCUI", "Microsoft.MicrosoftSolitaireCollection",
    "Clipchamp.Clipchamp", "Microsoft.BingNews", "Microsoft.GetHelp", "Microsoft.WindowsFeedbackHub",
    "MicrosoftTeams",  # personal Teams chat only; work Teams is MSTeams and is kept
    "Microsoft.ZuneVideo", "Microsoft.People", "Microsoft.MixedReality.Portal", "Microsoft.SkypeApp",
    "Microsoft.549981C3F5F10",  # Cortana
    "Microsoft.BingSearch", "Microsoft.Copilot", "Microsoft.Windows.Ai.Copilot.Provider",
]
# Promoted third-party apps: removed from the image only, so a user who installed one on purpose keeps it
APPS_PROVISIONED_ONLY = ["SpotifyAB.SpotifyMusic", "BytedancePte.Ltd.TikTok", "Disney.*", "Facebook.*",
                         "king.com.*", "AmazonVideo.PrimeVideo", "*.Netflix"]

FEATURES_OFF = ["MicrosoftWindowsPowerShellV2Root", "MicrosoftWindowsPowerShellV2", "WindowsMediaPlayer", "Recall"]
FEATURES_RESTORE = ["WindowsMediaPlayer"]  # PowerShell 2.0 stays off (security); Recall stays off


def _ps_list(items):
    return "@(" + ",".join("'" + str(i).replace("'", "''") + "'" for i in items) + ")"


def _ps_triples(items):
    return "@(" + ",\n".join("@(" + ",".join("'" + str(x).replace("'", "''") + "'" for x in t) + ")" for t in items) + ")"


COMMON = f"""$ErrorActionPreference = 'Continue'
$hklm = {_ps_triples(HKLM_POLICIES)}
$hkcu = {_ps_triples(HKCU_POLICIES)}
$svcs = {_ps_triples(SERVICES)}
$tasks = {_ps_list(TASKS)}
$os = Get-CimInstance Win32_OperatingSystem
# Pro can't go below 1 (Required); Server, Enterprise and Education accept 0
$server = $os.ProductType -ne 1
$level = if ($server) {{ 1 }} elseif ($os.Caption -match 'Enterprise|Education') {{ 0 }} else {{ 1 }}
$keepSvc = if ($server) {{ {_ps_list(SERVER_KEEP_SERVICES)} }} else {{ @() }}
$keepKey = if ($server) {{ {_ps_list(SERVER_KEEP_KEYS)} }} else {{ @() }}
$msg = New-Object System.Collections.Generic.List[string]
function UserHives([scriptblock]$do) {{
  # every signed-in user's profile, plus the Default profile that new users are made from
  Get-ChildItem Registry::HKEY_USERS | Where-Object {{ $_.PSChildName -match '^S-1-5-21-[\\d-]+$' }} |
    ForEach-Object {{ & $do "Registry::HKEY_USERS\\$($_.PSChildName)" }}
  $def = "$env:SystemDrive\\Users\\Default\\NTUSER.DAT"
  $loaded = $false
  if (Test-Path $def) {{ reg.exe load 'HKU\\MonDefault' $def 2>$null | Out-Null; $loaded = ($LASTEXITCODE -eq 0) }}
  if ($loaded) {{
    try {{ & $do 'Registry::HKEY_USERS\\MonDefault' }} finally {{ [gc]::Collect(); Start-Sleep -Milliseconds 300; reg.exe unload 'HKU\\MonDefault' 2>$null | Out-Null }}
  }}
}}
"""

APPLY = COMMON + f"""$n = 0
foreach ($p in $hklm) {{
  if ($keepKey -contains $p[1]) {{ continue }}
  $k = "HKLM:\\$($p[0])"; $v = if ($p[2] -eq 'LEVEL') {{ $level }} else {{ [int]$p[2] }}
  if (-not (Test-Path $k)) {{ New-Item -Path $k -Force | Out-Null }}
  New-ItemProperty -Path $k -Name $p[1] -Value $v -PropertyType DWord -Force | Out-Null; $n++
}}
$cnt = @{{ u = 0 }}
UserHives {{ param($root) foreach ($p in $hkcu) {{
  $k = "$root\\$($p[0])"; if (-not (Test-Path $k)) {{ New-Item -Path $k -Force | Out-Null }}
  New-ItemProperty -Path $k -Name $p[1] -Value ([int]$p[2]) -PropertyType DWord -Force | Out-Null }}; $cnt.u++ }}
$msg.Add("Diagnostic data: $(if ($level -eq 0) {{ 'off' }} else {{ 'Required only (the lowest Windows Pro allows)' }}). $n machine settings and $($cnt.u) user profiles set (widgets, Edge background, Bing in Start, Copilot, Recall, game recording, ads ID, activity history off; updates shared on the local network only).")
$s = @()
foreach ($x in $svcs) {{
  if ($keepSvc -contains $x[0]) {{ continue }}
  if (Get-Service $x[0] -ErrorAction SilentlyContinue) {{
    Stop-Service $x[0] -Force -ErrorAction SilentlyContinue
    Set-Service $x[0] -StartupType Disabled -ErrorAction SilentlyContinue; $s += $x[0] }}
}}
if ($s) {{ $msg.Add("Services switched off: $($s -join ', ').") }}
$t = 0
foreach ($x in $tasks) {{ $a = $x -split '\\|'
  if (Get-ScheduledTask -TaskPath $a[0] -TaskName $a[1] -ErrorAction SilentlyContinue) {{
    Disable-ScheduledTask -TaskPath $a[0] -TaskName $a[1] -ErrorAction SilentlyContinue | Out-Null; $t++ }} }}
$msg.Add("$t telemetry/Xbox scheduled tasks off.")
$gone = @()
if (Get-Command Get-AppxPackage -ErrorAction SilentlyContinue) {{
  foreach ($name in {_ps_list(APPS_REMOVE)}) {{
    $pk = @(Get-AppxPackage -AllUsers -Name $name -ErrorAction SilentlyContinue)
    foreach ($p in $pk) {{ try {{ Remove-AppxPackage -Package $p.PackageFullName -AllUsers -ErrorAction Stop; $gone += $p.Name }} catch {{ }} }}
  }}
  $prov = @(Get-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue)
  foreach ($name in ({_ps_list(APPS_REMOVE)} + {_ps_list(APPS_PROVISIONED_ONLY)})) {{
    foreach ($p in ($prov | Where-Object {{ $_.DisplayName -like $name }})) {{
      try {{ Remove-AppxProvisionedPackage -Online -PackageName $p.PackageName -AllUsers -ErrorAction Stop | Out-Null; $gone += $p.DisplayName }} catch {{ }} }}
  }}
}}
$gone = $gone | Sort-Object -Unique
$msg.Add($(if ($gone) {{ "Apps removed: $(($gone | ForEach-Object {{ ($_ -split '\\.')[-1] }}) -join ', ')." }} else {{ 'No consumer apps to remove.' }}))
$f = @()
foreach ($name in $(if ($server) {{ @() }} else {{ {_ps_list(FEATURES_OFF)} }})) {{
  $o = Get-WindowsOptionalFeature -Online -FeatureName $name -ErrorAction SilentlyContinue
  if ($o -and "$($o.State)" -eq 'Enabled') {{
    try {{ Disable-WindowsOptionalFeature -Online -FeatureName $name -NoRestart -ErrorAction Stop | Out-Null; $f += $name }} catch {{ }} }}
}}
if ($f) {{ $msg.Add("Windows features off (finish at the next restart): $(($f -replace 'MicrosoftWindowsPowerShellV2(Root)?','PowerShell 2.0' | Sort-Object -Unique) -join ', ').") }}
if (-not (Test-Path 'HKLM:\\SOFTWARE\\Monitoring')) {{ New-Item 'HKLM:\\SOFTWARE\\Monitoring' -Force | Out-Null }}
New-ItemProperty -Path 'HKLM:\\SOFTWARE\\Monitoring' -Name SlimVersion -Value {SLIM_VERSION} -PropertyType DWord -Force | Out-Null
if ($server) {{ $msg.Add('Server: kept the diagnostics and Fax services, PowerShell 2.0 and its update settings; diagnostic data set to Required.') }}
$msg.Add('Nothing restarted. Windows Update, antivirus, search, printing, OneDrive and the Store are untouched.')
Start-ScheduledTask -TaskName 'Monitoring inventory' -ErrorAction SilentlyContinue
$msg -join ' '
"""

UNDO = COMMON + f"""$n = 0
foreach ($p in $hklm) {{
  $k = "HKLM:\\$($p[0])"
  if ((Get-ItemProperty $k -ErrorAction SilentlyContinue).PSObject.Properties.Name -contains $p[1]) {{
    Remove-ItemProperty -Path $k -Name $p[1] -Force -ErrorAction SilentlyContinue; $n++ }}
}}
UserHives {{ param($root) foreach ($p in $hkcu) {{
  Remove-ItemProperty -Path "$root\\$($p[0])" -Name $p[1] -Force -ErrorAction SilentlyContinue }} }}
$msg.Add("Removed $n settings (plus the per-user ones).")
foreach ($x in $svcs) {{
  if (Get-Service $x[0] -ErrorAction SilentlyContinue) {{ Set-Service $x[0] -StartupType $x[1] -ErrorAction SilentlyContinue }}
}}
Start-Service DiagTrack -ErrorAction SilentlyContinue
$msg.Add('Services set back to their Windows defaults.')
foreach ($x in $tasks) {{ $a = $x -split '\\|'
  if (Get-ScheduledTask -TaskPath $a[0] -TaskName $a[1] -ErrorAction SilentlyContinue) {{
    Enable-ScheduledTask -TaskPath $a[0] -TaskName $a[1] -ErrorAction SilentlyContinue | Out-Null }} }}
foreach ($name in {_ps_list(FEATURES_RESTORE)}) {{
  $o = Get-WindowsOptionalFeature -Online -FeatureName $name -ErrorAction SilentlyContinue
  if ($o -and "$($o.State)" -ne 'Enabled') {{ Enable-WindowsOptionalFeature -Online -FeatureName $name -NoRestart -ErrorAction SilentlyContinue | Out-Null }}
}}
Remove-ItemProperty -Path 'HKLM:\\SOFTWARE\\Monitoring' -Name SlimVersion -Force -ErrorAction SilentlyContinue
$msg.Add('Removed apps are not reinstalled (get them from the Microsoft Store if needed). PowerShell 2.0 and Recall stay off. A Group Policy may set things again.')
Start-ScheduledTask -TaskName 'Monitoring inventory' -ErrorAction SilentlyContinue
$msg -join ' '
"""


def slim_all(customer, user):
    """Slim down every online Windows PC/laptop that isn't on the current SLIM_VERSION. Servers are left out of the
    bulk run (do them one at a time from the machine's Fix tab, where they get the smaller server set)."""
    from common import prom
    from fixes import run
    c = customer.replace('"', '')
    done = {l.get("instance") for l, v in prom(f'max by (instance) (last_over_time(monitoring_windows_slim_version{{customer="{c}"}}[2d]))')
            if v >= SLIM_VERSION}
    res = []
    for l, v in sorted(prom(f'up{{customer="{c}",job="windows"}}'), key=lambda r: r[0].get("instance", "")):
        m = l.get("instance", "")
        if m in done:
            res.append(f"{m}: already")
            continue
        if l.get("role") != "workstation":
            res.append(f"{m}: server, skipped (use its Fix tab if wanted)")
            continue
        if v != 1:
            res.append(f"{m}: off, do it when it's on")
            continue
        try:
            run(customer, m, "slim-windows", {}, user)
            res.append(f"{m}: done")
        except Exception as e:
            res.append(f"{m}: failed ({str(e)[:100]})")
    return res or ["No Windows machines found."]
