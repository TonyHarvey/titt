<#
.SYNOPSIS
  TITT job agent (agent 1.8.0): fetches signed jobs from the hub over HTTPS and runs them, so the hub needs no
  password and no way in to this PC (no WinRM). Since agent 1.8.0 it also sends the important Windows event log lines
  to the hub when the hub keeps logs (Settings > Hub upkeep > Logs and dashboards): errors and warnings from System and
  Application, sign-in failures, lockouts and admin-group changes from Security, Defender detections, and the
  information-level "what changed" events (installs, drivers, new services, restarts, updates, scheduled tasks).

  Runs as the scheduled task "TITT job agent" (SYSTEM, at start-up and every 5 minutes if it isn't running).
  It asks the hub for work about every 25 seconds (the hub holds the question open until a job comes, so jobs start
  at once). Before running a job it checks that:
    * the connection is to the real hub: the hub's certificate must match the pinned SHA-256 fingerprint;
    * the job is signed by the hub's own key (RSA-3072, SHA-256), which it was given when it joined;
    * the job is for this agent and this computer, hasn't expired, and hasn't been run before.
  Each job is run in a new PowerShell with a time limit, and its output goes back to the hub.

  Files: C:\ProgramData\monitoring\agent (SYSTEM and Administrators only): agent.json (identity and the hub's key),
  agent.log, seen.txt (job ids already run), events.json (the last event record sent from each log).

.EXAMPLE
  # as an administrator, from the agent folder (the hub's Customer > Agents > Job channel shows the full line):
  powershell -NoProfile -ExecutionPolicy Bypass -File TITT-Agent.ps1 -Install -HubUrl https://192.168.60.21:8444 `
    -HubPin AB:CD:... -Customer bwl -EnrollToken xxxx
#>
param(
  [switch]$Install,            # copy this script into place, join the hub (if not joined yet) and register the task
  [string]$HubUrl = "",
  [string]$HubPin = "",        # SHA-256 fingerprint of the hub's certificate (Settings > Hub upkeep > Secure connection)
  [string]$Customer = "",
  [string]$EnrollToken = "",
  [switch]$Rejoin,             # join again even if already joined (a new identity, which needs approving again)
  [switch]$Once                # one round only (for testing)
)
$ErrorActionPreference = "Stop"
$AgentVersion = "1.8.0"
$IsWin = ($PSVersionTable.PSEdition -eq "Desktop") -or $IsWindows
$Base = if ($env:TITT_AGENT_DIR) { $env:TITT_AGENT_DIR } else { "C:\ProgramData\monitoring\agent" }
$ConfFile = Join-Path $Base "agent.json"
$LogFile = Join-Path $Base "agent.log"
$SeenFile = Join-Path $Base "seen.txt"
$Self = Join-Path $Base "TITT-Agent.ps1"
$Computer = if ($env:TITT_AGENT_COMPUTER) { $env:TITT_AGENT_COMPUTER } else { [Environment]::MachineName }
$PsExe = if ($IsWin -and $PSVersionTable.PSEdition -eq "Desktop") { "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" }
         else { (Get-Process -Id $PID).Path }

function Write-Log([string]$msg) {
  try {
    if ((Test-Path $LogFile) -and (Get-Item $LogFile).Length -gt 1MB) { Move-Item -Force $LogFile "$LogFile.old" }
    Add-Content -Path $LogFile -Value ("{0} {1}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"), $msg) -Encoding UTF8
  } catch { }
}

function Protect-Folder {
  New-Item -ItemType Directory -Force -Path $Base | Out-Null
  if ($IsWin) {
    # SYSTEM and Administrators only: the folder holds the agent's secret
    & icacls $Base /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
  }
}

# ---- talking to the hub: HTTPS with the hub's certificate pinned ----------------------------------------------
if (-not ("TittPin" -as [type])) {
  Add-Type -TypeDefinition @"
using System;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
public static class TittPin {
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
$PinCallback = [Delegate]::CreateDelegate([System.Net.Security.RemoteCertificateValidationCallback], [TittPin].GetMethod("Check"))
try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }

function Invoke-Hub([string]$Method, [string]$Path, $Body, [int]$TimeoutSec, $Conf) {
  [TittPin]::Pin = $Conf.hub_pin
  $req = [System.Net.HttpWebRequest][System.Net.WebRequest]::Create($Conf.hub_url.TrimEnd("/") + $Path)
  $req.Method = $Method
  $req.Timeout = $TimeoutSec * 1000
  $req.ReadWriteTimeout = $TimeoutSec * 1000
  $req.ServerCertificateValidationCallback = $PinCallback
  $req.UserAgent = "TITT-agent/$AgentVersion"
  $req.Proxy = $null                       # straight to the hub (or the site's relay), never a web proxy
  if ($Conf.agent_id) { $req.Headers.Add("Authorization", "Bearer $($Conf.agent_id).$($Conf.secret)") }
  if ($null -ne $Body) {
    $bytes = [Text.Encoding]::UTF8.GetBytes(($Body | ConvertTo-Json -Compress -Depth 5))
    $req.ContentType = "application/json"
    $req.ContentLength = $bytes.Length
    $s = $req.GetRequestStream(); $s.Write($bytes, 0, $bytes.Length); $s.Close()
  }
  try { $resp = $req.GetResponse() }
  catch {
    $we = $_.Exception
    while ($we -and -not ($we -is [System.Net.WebException])) { $we = $we.InnerException }
    if ($we -and $we.Response) { $resp = $we.Response } else { throw }
  }
  try {
    $code = [int]$resp.StatusCode
    $text = (New-Object IO.StreamReader($resp.GetResponseStream(), [Text.Encoding]::UTF8)).ReadToEnd()
  } finally { $resp.Close() }
  $obj = $null
  if ($text) { try { $obj = $text | ConvertFrom-Json } catch { } }
  return [pscustomobject]@{ code = $code; body = $obj }
}

function Read-Conf {
  if (-not (Test-Path $ConfFile)) { return $null }
  return Get-Content $ConfFile -Raw -Encoding UTF8 | ConvertFrom-Json
}

function Save-Conf($c) {
  Protect-Folder
  $tmp = "$ConfFile.new"
  [IO.File]::WriteAllText($tmp, ($c | ConvertTo-Json -Depth 4), (New-Object Text.UTF8Encoding $false))
  Move-Item -Force $tmp $ConfFile
}

function Join-Hub([string]$Url, [string]$Pin, [string]$Cust, [string]$Token) {
  $c = [pscustomobject]@{ hub_url = $Url; hub_pin = $Pin }
  $r = Invoke-Hub "POST" "/agent/v1/enroll" @{ customer = $Cust; token = $Token; machine = $Computer; version = $AgentVersion } 30 $c
  if ($r.code -ne 200 -or -not $r.body.agent_id) {
    $why = if ($r.body -and $r.body.error) { $r.body.error } else { "HTTP $($r.code)" }
    throw "The hub refused to let this PC join: $why"
  }
  $conf = [pscustomobject]@{
    hub_url = $Url; hub_pin = $Pin; customer = $Cust; agent_id = $r.body.agent_id; secret = $r.body.secret
    signing_n = $r.body.signing_n; signing_e = $r.body.signing_e; joined = (Get-Date).ToString("s")
  }
  Save-Conf $conf
  Write-Log "joined the hub as $($conf.agent_id) ($($r.body.state))"
  return $r.body.state
}

# ---- checking a job ---------------------------------------------------------------------------------------------
function Test-Signature([byte[]]$Data, [byte[]]$Sig, $Conf) {
  $p = New-Object System.Security.Cryptography.RSAParameters
  $p.Modulus = [Convert]::FromBase64String($Conf.signing_n)
  $p.Exponent = [Convert]::FromBase64String($Conf.signing_e)
  try {
    $rsa = [System.Security.Cryptography.RSA]::Create()
    $rsa.ImportParameters($p)
    return $rsa.VerifyData($Data, $Sig, [System.Security.Cryptography.HashAlgorithmName]::SHA256,
                           [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
  } catch {
    # .NET Framework before 4.6 has no HashAlgorithmName
    $rsa = New-Object System.Security.Cryptography.RSACryptoServiceProvider
    $rsa.ImportParameters($p)
    return $rsa.VerifyData($Data, "SHA256", $Sig)
  }
}

function Test-Job($Payload, $Conf) {
  <# The job, or $null (and a log line) if it mustn't run. #>
  try {
    $data = [Convert]::FromBase64String($Payload.payload)
    $sig = [Convert]::FromBase64String($Payload.sig)
  } catch { Write-Log "refused a job: not base64"; return $null }
  if (-not (Test-Signature $data $sig $Conf)) { Write-Log "refused a job: the signature isn't the hub's"; return $null }
  $job = [Text.Encoding]::UTF8.GetString($data) | ConvertFrom-Json
  $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
  if ($job.agent -ne $Conf.agent_id) { Write-Log "refused job $($job.id): it's for agent $($job.agent)"; return $null }
  if ($job.machine -ne $Computer) { Write-Log "refused job $($job.id): it's for $($job.machine), this is $Computer"; return $null }
  if ([long]$job.expires -lt $now - 300) { Write-Log "refused job $($job.id): it expired"; return $null }
  if ($job.id -notmatch '^[a-f0-9]{16}$') { Write-Log "refused a job: bad id"; return $null }
  $seen = @(); if (Test-Path $SeenFile) { $seen = @(Get-Content $SeenFile) }
  if ($seen -contains $job.id) { Write-Log "refused job $($job.id): already run"; return $null }
  $seen = @($seen + $job.id) | Select-Object -Last 500
  Set-Content -Path $SeenFile -Value $seen -Encoding ASCII
  return $job
}

function Invoke-Job($job) {
  $tmp = Join-Path $Base "job-$($job.id).ps1"
  $head = "`$ProgressPreference = 'SilentlyContinue'`r`n[Console]::OutputEncoding = [Text.Encoding]::UTF8`r`n`$env:TITT_AGENT_JOB = '1'`r`n" +
          "if (`$PSStyle) { `$PSStyle.OutputRendering = 'PlainText' }`r`n"
  [IO.File]::WriteAllText($tmp, $head + $job.script, (New-Object Text.UTF8Encoding $true))   # BOM: Windows PowerShell reads it as UTF-8
  $started = (Get-Date).ToString("s")
  try {
    $psi = New-Object Diagnostics.ProcessStartInfo
    $psi.FileName = $PsExe
    $psi.Arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$tmp`""
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = [Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [Text.Encoding]::UTF8
    $psi.EnvironmentVariables["NO_COLOR"] = "1"      # PowerShell 7: plain error text, no colour codes
    $p = [Diagnostics.Process]::Start($psi)
    $out = $p.StandardOutput.ReadToEndAsync()
    $err = $p.StandardError.ReadToEndAsync()
    $limit = [Math]::Max(10, [Math]::Min(3600, [int]$job.timeout))
    if (-not $p.WaitForExit($limit * 1000)) {
      try { $p.Kill() } catch { }
      $p.WaitForExit(5000) | Out-Null
      return @{ id = $job.id; exit = 124; stdout = $out.Result; stderr = "The job ran longer than $limit seconds and was stopped."
                started = $started; finished = (Get-Date).ToString("s") }
    }
    $p.WaitForExit()
    return @{ id = $job.id; exit = $p.ExitCode; stdout = $out.Result; stderr = $err.Result; started = $started; finished = (Get-Date).ToString("s") }
  } finally {
    Remove-Item -Force $tmp -ErrorAction SilentlyContinue
  }
}

# ---- event logs (agent 1.8.0) -------------------------------------------------------------------------------------
# What's sent. Everything else stays on the PC. Security events are named one by one: that log is huge and private.
$EventSources = @(
  @{ log = "System"; short = "System"; xpath = "Level=1 or Level=2 or Level=3" },
  @{ log = "Application"; short = "Application"; xpath = "Level=1 or Level=2 or Level=3" },
  @{ log = "Security"; short = "Security"
     # failed sign-in, lockout, account made/enabled/removed, added to an admin group, log cleared, audit policy changed
     xpath = "EventID=4625 or EventID=4740 or EventID=4720 or EventID=4722 or EventID=4726 or EventID=4728 or EventID=4732 or EventID=4756 or EventID=1102 or EventID=4719" },
  @{ log = "Microsoft-Windows-Windows Defender/Operational"; short = "Defender"
     xpath = "EventID=1006 or EventID=1007 or EventID=1008 or EventID=1015 or EventID=1116 or EventID=1117 or EventID=1118 or EventID=1119 or EventID=5001 or EventID=5007 or EventID=5010 or EventID=5012" },
  # "What changed" on the hub reads these instead of asking the PC (installs, drivers, services, restarts, updates, tasks).
  # Only the information-level ones: errors and warnings already come with System and Application above.
  @{ log = "Application"; short = "Changes"; key = "ChangesApp"
     xpath = "(EventID=11707 or EventID=11724 or EventID=1033 or EventID=1034) and (Level=0 or Level=4)" },
  @{ log = "System"; short = "Changes"; key = "ChangesSys"
     xpath = "(EventID=20001 or EventID=20003 or EventID=7045 or EventID=7040 or EventID=1074 or EventID=19) and (Level=0 or Level=4)" },
  @{ log = "Microsoft-Windows-TaskScheduler/Operational"; short = "Changes"; key = "ChangesTasks"; xpath = "EventID=106 or EventID=141" }
)
$EventsFile = Join-Path $Base "events.json"
$EventsEvery = 60          # seconds between sends
$EventsMax = 400           # events from one log per send (the rest go next time)
$script:EventsNext = [DateTime]::MinValue
$script:LogsOn = $false     # known only after the hub answers 200

function Get-NewEvents($src, [long]$after) {
  # Stand-in for tests off Windows: TITT_AGENT_EVENTS = a JSON file of {log, id, record, level, provider, time, message}
  if ($env:TITT_AGENT_EVENTS) {
    if (-not (Test-Path $env:TITT_AGENT_EVENTS)) { return @() }
    return @(Get-Content $env:TITT_AGENT_EVENTS -Raw | ConvertFrom-Json | Where-Object { $_.log -eq $src.log -and $_.record -gt $after -and
             ((-not $_.as) -and -not $src.key -or $_.as -eq $src.short) } |
             ForEach-Object { [pscustomobject]@{ RecordId = [long]$_.record; Id = $_.id; Level = $_.level; ProviderName = $_.provider
                                                 TimeCreated = [datetime]$_.time; Message = $_.message; KeywordsDisplayNames = @() } })
  }
  if ($after -gt 0) { $q = "*[System[($($src.xpath)) and EventRecordID > $after]]" }
  else { $q = "*[System[($($src.xpath)) and TimeCreated[timediff(@SystemTime) <= 3600000]]]" }   # first time: the last hour
  try { return @(Get-WinEvent -LogName $src.log -FilterXPath $q -MaxEvents 5000 -ErrorAction Stop | Sort-Object RecordId) }
  catch { return @() }      # no events (Get-WinEvent throws), or the log doesn't exist on this PC
}

function Send-EventLogs($Conf) {
  if ((Get-Date) -lt $script:EventsNext) { return }
  $script:EventsNext = (Get-Date).AddSeconds($EventsEvery)
  if (-not $script:LogsOn) {
    # Ask first with an empty list, so a hub that keeps no logs costs no event log reading (which can take seconds)
    $r = Invoke-Hub "POST" "/agent/v1/logs" @{ entries = @() } 30 $Conf
    if ($r.code -ne 200) {
      $wait = if ($r.code -eq 503 -and $r.body -and $r.body.retry) { [int]$r.body.retry } elseif ($r.code -eq 503) { 1800 } else { 300 }
      $script:EventsNext = (Get-Date).AddSeconds($wait)
      return
    }
    $script:LogsOn = $true
  }
  $state = @{}
  if (Test-Path $EventsFile) {
    try { (Get-Content $EventsFile -Raw | ConvertFrom-Json).PSObject.Properties | ForEach-Object { $state[$_.Name] = [long]$_.Value } } catch { }
  }
  $entries = New-Object System.Collections.Generic.List[object]
  $last = @{}
  foreach ($src in $EventSources) {
    $key = if ($src.key) { $src.key } else { $src.short }
    $after = if ($state.ContainsKey($key)) { $state[$key] } else { 0 }
    $evs = @(Get-NewEvents $src $after)
    if ($evs.Count -gt $EventsMax) { $evs = $evs[0..($EventsMax - 1)] }
    foreach ($e in $evs) {
      $lv = switch ([int]$e.Level) { 1 { "critical" } 2 { "error" } 3 { "warning" } default { "info" } }
      if ($src.short -eq "Security" -and $e.Id -in 4625, 4740, 1102, 4719) { $lv = "warning" }
      if ($src.short -eq "Defender" -and $e.Id -in 1006, 1007, 1008, 1015, 1116, 1117, 1118, 1119) { $lv = "error" }
      $msg = [string]$e.Message
      if (-not $msg) { $msg = "(no description: the program that wrote it isn't installed here)" }
      $msg = (($msg -split "`r?`n") | Where-Object { $_.Trim() } | Select-Object -First 12) -join " | "
      if ($msg.Length -gt 2000) { $msg = $msg.Substring(0, 2000) + " ..." }
      $t = ([DateTimeOffset]$e.TimeCreated.ToUniversalTime()).ToUnixTimeMilliseconds()
      $entries.Add(@{ t = $t; level = $lv; log = $src.short; msg = "$($e.ProviderName) $($e.Id): $msg" })
    }
    if ($evs.Count) { $last[$key] = [long]$evs[-1].RecordId }
    elseif ($after -eq 0) {
      # nothing in the last hour: start from the newest record, so the next look is quick
      try { $n = Get-WinEvent -LogName $src.log -MaxEvents 1 -ErrorAction Stop; if ($n) { $last[$key] = [long]$n.RecordId } } catch { }
    }
  }
  if ($entries.Count) {
    $r = Invoke-Hub "POST" "/agent/v1/logs" @{ entries = $entries.ToArray() } 60 $Conf
    if ($r.code -eq 503) {
      $wait = if ($r.body -and $r.body.retry) { [int]$r.body.retry } else { 1800 }
      $script:EventsNext = (Get-Date).AddSeconds($wait)      # logs are off on the hub: ask again later, keep our place
      $script:LogsOn = $false
      return
    }
    if ($r.code -ne 200) { Write-Log "the hub didn't take the event log lines: HTTP $($r.code)"; return }
  }
  foreach ($k in $last.Keys) { $state[$k] = $last[$k] }
  if ($last.Count) {
    Protect-Folder
    [IO.File]::WriteAllText("$EventsFile.new", ($state | ConvertTo-Json), (New-Object Text.UTF8Encoding $false))
    Move-Item -Force "$EventsFile.new" $EventsFile
  }
}

# ---- install ------------------------------------------------------------------------------------------------------
if ($Install) {
  Protect-Folder
  if ($PSCommandPath -and ((Resolve-Path $PSCommandPath).Path -ne $Self)) { Copy-Item -Force $PSCommandPath $Self }
  $conf = Read-Conf
  $state = "already joined"
  if ($Rejoin -or -not $conf -or ($HubUrl -and $conf.hub_url -ne $HubUrl) -or ($Customer -and $conf.customer -ne $Customer)) {
    if (-not ($HubUrl -and $HubPin -and $Customer -and $EnrollToken)) {
      throw "To join the hub, give -HubUrl, -HubPin, -Customer and -EnrollToken (Customer > Agents > Job channel shows them)."
    }
    $state = Join-Hub $HubUrl $HubPin $Customer $EnrollToken
  } elseif ($HubPin -and $conf.hub_pin -ne $HubPin) {
    $conf.hub_pin = $HubPin; Save-Conf $conf; $state = "already joined; the hub's certificate fingerprint was updated"
  }
  if ($IsWin) {
    $act = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$Self`""
    $trig = @((New-ScheduledTaskTrigger -AtStartup),
              (New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 5)))
    $set = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -StartWhenAvailable `
           -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1)
    Register-ScheduledTask -TaskName "TITT job agent" -Action $act -Trigger $trig -Settings $set -User "SYSTEM" -RunLevel Highest -Force | Out-Null
    if (-not $env:TITT_AGENT_JOB) { Start-ScheduledTask -TaskName "TITT job agent" }   # from a job: the running agent restarts itself
  }
  Write-Host "TITT job agent $AgentVersion installed on $Computer ($state)."
  if ($state -eq "pending") { Write-Host "Approve it on the hub: Customer > Agents > Job channel." }
  return
}

# ---- the loop -----------------------------------------------------------------------------------------------------
$conf = Read-Conf
if (-not $conf -or -not $conf.agent_id) { Write-Log "not joined to a hub yet: run with -Install"; exit 2 }
$stamp = if (Test-Path $Self) { (Get-Item $Self).LastWriteTimeUtc } else { $null }
$fails = 0
Write-Log "started (agent $AgentVersion, hub $($conf.hub_url))"
while ($true) {
  $pause = 0
  try {
    try { Send-EventLogs $conf } catch { Write-Log "event logs: $($_.Exception.Message)"; $script:EventsNext = (Get-Date).AddMinutes(5) }
    $r = Invoke-Hub "GET" "/agent/v1/next?wait=25&v=$AgentVersion" $null 45 $conf
    $fails = 0
    if ($r.code -eq 200 -and $r.body.payload) {
      $job = Test-Job $r.body $conf
      if ($job) {
        Write-Log "running job $($job.id)"
        $res = Invoke-Job $job
        $post = Invoke-Hub "POST" "/agent/v1/result" $res 60 $conf
        Write-Log "job $($job.id) finished (exit $($res.exit)); hub answered $($post.code)"
      }
    } elseif ($r.code -eq 403) {
      $st = if ($r.body) { $r.body.state } else { "" }
      Write-Log "the hub says this agent is '$st' (approve it on Customer > Agents)"; $pause = 60
    } elseif ($r.code -eq 401) {
      Write-Log "the hub doesn't know this agent any more (removed?): run -Install -Rejoin"; $pause = 300
    } elseif ($r.code -ne 204) {
      Write-Log "unexpected answer from the hub: HTTP $($r.code)"; $pause = 30
    }
  } catch {
    $fails++
    $pause = [Math]::Min(300, 5 * [Math]::Pow(2, [Math]::Min($fails, 6)))
    Write-Log "can't reach the hub ($($_.Exception.Message)); trying again in $pause s"
  }
  if ($Once) { break }
  # updated or removed (uninstalled) while running: stop; the task starts the new version within 5 minutes
  if (-not (Test-Path $ConfFile) -or ($stamp -and (Test-Path $Self) -and (Get-Item $Self).LastWriteTimeUtc -ne $stamp) -or
      ($stamp -and -not (Test-Path $Self))) {
    Write-Log "agent files changed: restarting"; exit 0
  }
  if ($pause) { Start-Sleep -Seconds $pause }
}
