"""RustDesk: install (winget) and point it at your own RustDesk server, with a permanent password.

Settings (per customer) live in STATE_DIR/rustdesk.json, mode 600: the server "config string"
(RustDesk > Settings > Network > Export server config) and the permanent password.
The password never goes into the audit log, emails, the preview or any file on the machine:
it is only inside a one-off SYSTEM scheduled task's encoded command, which is deleted straight after."""
import base64
import json
import os
import re
import time

import actions as A

STATE = os.path.join(A.STATE_DIR, "rustdesk.json")
CONFIG_RE = re.compile(r"^[A-Za-z0-9+/=_\-.]{20,4000}$")
PW_RE = re.compile(r"^[A-Za-z0-9!#$%*+,.\-/:;=?@^_~]{8,64}$")
TASK = "Monitoring RustDesk set-up"

# If winget isn't there or can't find it: the official MSI from RustDesk's GitHub releases.
MSI_FALLBACK = r"""if (-not (Test-Path $exe)) {
  "Installing RustDesk from its official download instead."
  [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
  $rel = Invoke-RestMethod -UseBasicParsing -Uri 'https://api.github.com/repos/rustdesk/rustdesk/releases/latest' -Headers @{ 'User-Agent' = 'monitoring' }
  $asset = $rel.assets | Where-Object { $_.name -match '^rustdesk-[\d.]+-x86_64\.msi$' } | Select-Object -First 1
  if (-not $asset) { throw "Couldn't find the RustDesk installer in the latest release ($($rel.tag_name))." }
  $msi = Join-Path $env:TEMP $asset.name
  Invoke-WebRequest -UseBasicParsing -Uri $asset.browser_download_url -OutFile $msi
  $sig = Get-AuthenticodeSignature $msi
  if ($sig.Status -ne 'Valid') { Remove-Item $msi -Force; throw "The downloaded RustDesk installer isn't validly signed ($($sig.Status)); not installing it." }
  $p = Start-Process msiexec.exe -ArgumentList '/i', "`"$msi`"", '/qn', '/norestart' -Wait -PassThru
  Remove-Item $msi -Force -ErrorAction SilentlyContinue
  "RustDesk $($rel.tag_name) installed (msiexec exit code $($p.ExitCode))."
  Start-Sleep 10
}
"""


def _load():
    try:
        with open(STATE) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _save(d):
    os.makedirs(A.STATE_DIR, exist_ok=True)
    tmp = STATE + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(d, f)
    os.chmod(tmp, 0o600)
    os.replace(tmp, STATE)


def settings(customer):
    """What's saved, without the secrets themselves."""
    s = _load().get(customer, {})
    return {"config": bool(s.get("config")), "password": bool(s.get("password")),
            "saved_by": s.get("user", ""), "saved_at": s.get("at")}


def save_settings(customer, config, password, password2, user):
    d = _load()
    s = dict(d.get(customer, {}))
    config = "".join(config.split())          # pasted strings often pick up line breaks
    if config:
        if not CONFIG_RE.match(config):
            raise A.ActionError("That doesn't look like a RustDesk server config string. In RustDesk on a PC that's already "
                                "set up: Settings > Network > ID/Relay server > Export server config, then paste it here.")
        s["config"] = config
    if password or password2:
        if password != password2:
            raise A.ActionError("The two passwords don't match. Nothing was saved.")
        if not PW_RE.match(password):
            raise A.ActionError("Password must be 8 to 64 characters: letters, numbers and ! # $ % * + , . - / : ; = ? @ ^ _ ~ "
                                "(no spaces or quotes). Nothing was saved.")
        s["password"] = password
    if not (config or password):
        raise A.ActionError("Nothing to save: paste the server config and/or type a password.")
    s.update(user=user, at=time.time())
    d[customer] = s
    _save(d)
    A.audit({"customer": customer, "action": "rustdesk-settings", "user": user,
             "changed": [k for k, v in (("server config", config), ("password", password)) if v]})
    return "RustDesk settings saved" + ("" if s.get("config") and s.get("password") else
                                        " (still needed: " + " and ".join(k for k, v in (("server config", s.get("config")), ("password", s.get("password"))) if not v) + ")") + "."


def _q(s):
    return "'" + s.replace("'", "''") + "'"


def _inner(config, password):
    """Runs as SYSTEM on the machine (RustDesk's service runs as SYSTEM, so its settings are applied there)."""
    lines = ["$ErrorActionPreference = 'Stop'",
             "$exe = Join-Path $env:ProgramFiles 'RustDesk\\rustdesk.exe'",
             "$log = Join-Path $env:ProgramData 'monitoring\\rustdesk-setup.log'",
             "$out = @()",
             "try {",
             "  $s = Get-Service -Name RustDesk -ErrorAction SilentlyContinue",
             "  if (-not $s) { $p = Start-Process $exe -ArgumentList '--install-service' -PassThru -WindowStyle Hidden; "
             "$null = $p.WaitForExit(60000); Start-Sleep 10; $out += 'Installed the RustDesk service.' }",
             "  elseif ($s.Status -ne 'Running') { Start-Service RustDesk; Start-Sleep 5 }"]
    if config:
        lines.append(f"  $p = Start-Process $exe -ArgumentList '--config', {_q(config)} -PassThru -WindowStyle Hidden; "
                     "if (-not $p.WaitForExit(60000)) { $p.Kill() }; $out += 'Server settings applied.'")
    if password:
        lines.append(f"  $p = Start-Process $exe -ArgumentList '--password', {_q(password)} -PassThru -WindowStyle Hidden; "
                     "if (-not $p.WaitForExit(60000)) { $p.Kill() }; $out += 'Permanent password set.'")
    lines += ["  Start-Sleep 3",
              "  $id = (& $exe --get-id | Out-String).Trim()",
              "  $out += \"RUSTDESK_ID=$id\"",
              "} catch { $out += \"ERROR: $($_.Exception.Message)\" }",
              "Set-Content -Path $log -Value $out -Encoding ASCII"]
    return "\n".join(lines)


def _script(config, password, install=True):
    import software
    enc = base64.b64encode(_inner(config, password).encode("utf_16_le")).decode("ascii")
    inst = ""
    if install:
        inst = ("if (-not (Test-Path $exe)) {\n\"RustDesk isn't installed yet: installing it with winget first.\"\n"
                "try {\n" + software.install_script({"package": "RustDesk.RustDesk"}) + "\n} catch { \"winget: $($_.Exception.Message)\" }\n}\n"
                + MSI_FALLBACK)
    return ("$exe = Join-Path $env:ProgramFiles 'RustDesk\\rustdesk.exe'\n" + inst +
            "if (-not (Test-Path $exe)) { throw \"RustDesk isn't installed in $env:ProgramFiles\\RustDesk (the install may still be running; try again in a few minutes).\" }\n"
            "$log = Join-Path $env:ProgramData 'monitoring\\rustdesk-setup.log'\n"
            "New-Item -ItemType Directory -Force -Path (Split-Path $log) | Out-Null\n"
            "Remove-Item $log -ErrorAction SilentlyContinue\n"
            f"Unregister-ScheduledTask -TaskName '{TASK}' -Confirm:$false -ErrorAction SilentlyContinue\n"
            f"$a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {enc}'\n"
            "$p = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest\n"
            "$st = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 10) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries\n"
            f"Register-ScheduledTask -TaskName '{TASK}' -Action $a -Principal $p -Settings $st -Force | Out-Null\n"
            f"Start-ScheduledTask -TaskName '{TASK}'\n"
            "$deadline = (Get-Date).AddSeconds(240)\n"
            f"do {{ Start-Sleep 3 }} while (-not (Test-Path $log) -and (Get-Date) -lt $deadline)\n"
            "Start-Sleep 1\n"
            f"Unregister-ScheduledTask -TaskName '{TASK}' -Confirm:$false -ErrorAction SilentlyContinue\n"
            "if (-not (Test-Path $log)) { throw 'RustDesk set-up did not finish within 4 minutes.' }\n"
            "$r = Get-Content $log; Remove-Item $log -ErrorAction SilentlyContinue\n"
            "Start-ScheduledTask -TaskName 'Monitoring inventory' -ErrorAction SilentlyContinue\n"
            "$r")


def preview_script():
    """What the hub runs, with the secrets blanked out (shown on the approve page)."""
    return _script("SERVER-CONFIG-FROM-HUB-SETTINGS", "********")


def setup_script(customer):
    s = _load().get(customer, {})
    return _script(s.get("config", ""), s.get("password", ""))


def summarize(out):
    """Turn the machine's output into a short, secret-free message."""
    lines = [l.strip() for l in out.splitlines() if l.strip()]
    rid = next((l.split("=", 1)[1] for l in lines if l.startswith("RUSTDESK_ID=")), "")
    err = [l for l in lines if l.startswith("ERROR:")]
    keep = [l for l in lines if not l.startswith(("RUSTDESK_ID=", "ERROR:"))]
    keep = [l for l in keep if not re.search(r"\d+(\.\d+)? [KMG]?B", l)][-6:]
    if err:
        raise A.ActionError("RustDesk set-up failed: " + " ".join(err)[:400])
    msg = " ".join(keep)
    if "Server settings applied." not in msg:
        msg += (" Installed, but it still uses RustDesk's public servers: save your server config and password under "
                "Customer > Remote access > RustDesk, then press Set up again.")
    if re.fullmatch(r"\d{6,12}", rid):
        msg += f" RustDesk ID: {rid}. The Remote control button appears within a few minutes."
    else:
        msg += " RustDesk didn't report its ID yet; check the RustDesk window on the machine."
    return msg.strip()


def _dcs(customer):
    from common import prom
    try:
        return {l.get("instance") for l, _ in prom(
            f'group by (instance) (monitoring_ad_replication_consecutive_failures{{customer="{customer.replace(chr(34), "")}"}})')}
    except Exception:
        return set()


def setup_all(customer, scope, user):
    """scope: 'pcs' = PCs and laptops; 'all' = every Windows machine except domain controllers."""
    import fixes
    from common import prom
    s = settings(customer)
    if not (s["config"] and s["password"]):
        raise A.ActionError("Save the RustDesk server config and password first.")
    role = ',role="workstation"' if scope != "all" else ""
    rows = prom(f'up{{customer="{customer.replace(chr(34), "")}",job="windows"{role}}}')
    dcs = _dcs(customer)
    res = []
    for l, v in sorted(rows, key=lambda r: r[0].get("instance", "")):
        m = l["instance"]
        if m in dcs:
            res.append(f"{m}: skipped (domain controller)")
            continue
        if v != 1:
            res.append(f"{m}: off, do it when it's on")
            continue
        try:
            out = fixes.run(customer, m, "rustdesk-setup", {}, user)
            rid = re.search(r"RustDesk ID: (\d+)", out)
            res.append(f"{m}: done" + (f" (ID {rid.group(1)})" if rid else ""))
        except Exception as e:
            res.append(f"{m}: failed ({str(e)[:100]})")
    return res or ["No machines to set up."]
