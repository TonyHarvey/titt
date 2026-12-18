"""Remote actions on customer Windows machines over WinRM: scan/install updates, restart.

Only the actions in this file can be run: never arbitrary commands.
Every request and result is appended to the audit log and emailed.

Config: /etc/alert-assistant/remote.json, e.g.
{
  "bwl": {
    "subnet_prefix": ["192.168.60.", "192.168.70."],
    "username": "BWL\\\\SvcAccount",
    "password_file": "/etc/alert-assistant/bwl-winrm.pass",
    "never_together": [["BWLHV003", "BWLHV004"], ["BWLDC001", "BWLDC-2k25"]],
    "exclude": ["BWLDC001", "BWLDC-2k25"]
  }
}
"""
import json
import logging
import safefile
import store
import os
import re
import secrets
import time
from datetime import datetime

from common import esc, prom, send_email

log = logging.getLogger("actions")

CONF_FILE = os.environ.get("REMOTE_CONF", "/etc/alert-assistant/remote.json")
STATE_DIR = os.environ.get("STATE_DIR", "/var/lib/alert-assistant")
AUDIT = os.path.join(STATE_DIR, "actions.log")
JOBS = os.path.join(STATE_DIR, "jobs.json")
NAME_RE = re.compile(r"^[A-Za-z0-9-]{1,15}$")
HHMM_RE = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")
PARTNER_GAP = 60 * 60   # don't restart a partner within 60 minutes


class ActionError(Exception):
    pass


def conf(customer):
    try:
        c = store.read(CONF_FILE)[customer]
    except (OSError, KeyError, ValueError):
        raise ActionError(f"The hub has no admin account for '{customer}' yet, so it can't run fixes there. Add one on Settings > Customers > Admin account for fixes.")
    return c


def audit(event):
    event = {"time": datetime.now().isoformat(timespec="seconds"), **event}
    store.append(AUDIT, event)       # hub 2.57.0: in hub.db
    return event


def audit_tail(n=50):
    return store.tail(AUDIT, n)


def _jobs():
    try:
        return store.read(JOBS)
    except (OSError, ValueError):
        return []


def _save_jobs(jobs):
    store.save(JOBS, jobs[-200:], indent=1)


# ------------------------------------------------------------------ targets
def prefixes(c):
    """subnet_prefix may be one prefix or a list (one per site), e.g. ["192.168.60.", "192.168.70."]."""
    p = c.get("subnet_prefix") or []
    return [p] if isinstance(p, str) else list(p)


def machine_ip(customer, machine):
    if not NAME_RE.match(machine):
        raise ActionError("Invalid machine name.")
    c = conf(customer)
    if machine.upper() in {x.upper() for x in c.get("exclude", [])}:
        raise ActionError(f"{machine} is excluded from remote actions in {CONF_FILE}.")
    cu = customer.replace('"', "")
    rows = prom(f'windows_net_nic_address_info{{customer="{cu}",instance="{machine}",family="ipv4"}}')
    pre = prefixes(c)
    for p in pre:     # first listed site wins if a machine has addresses in two
        ips = sorted({l["address"] for l, _ in rows if l.get("address", "").startswith(p)})
        if ips:
            return ips[0]
    if not pre:       # no site network saved (e.g. a LAN customer added by hand): any private address it reports
        ips = sorted({l["address"] for l, _ in rows if _private(l.get("address", ""))})
        if ips:
            return ips[0]
        raise ActionError(f"The hub doesn't know {machine}'s address yet (its agent hasn't reported a network address).")
    raise ActionError(f"No {' or '.join(x + 'x' for x in pre)} address known for {machine}. If it's on another network, add it "
                      "under Settings > Customers > Admin account for fixes > Site network(s).")


def _private(ip):
    import ipaddress
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.version == 4 and a.is_private and not a.is_loopback and not a.is_link_local


def role(customer, machine):
    r = prom(f'up{{customer="{customer}",instance="{machine}",job="windows"}}')
    return r[0][0].get("role") if r else None


def creds(customer, machine=None):
    """(username, password) for WinRM: the machine's own account if it has one (PCs not on a domain, hub 2.45.1),
    otherwise the customer's."""
    c = conf(customer)
    m = {k.upper(): v for k, v in (c.get("machines") or {}).items()}.get((machine or "").upper()) or {}
    user, pf = (m["username"], m["password_file"]) if m.get("username") else (c.get("username"), c.get("password_file"))
    if not user or not pf:
        raise ActionError(f"The hub has no admin account for {machine or customer} yet, so it can't run fixes there. "
                          "Add one on Settings > Customers > Admin account for fixes.")
    with open(pf) as f:
        return user, f.read().strip()


def no_account(customer, machine=None):
    """Why the hub can't run fixes on this machine for want of an admin account, or "" if it has one (no file is read)."""
    try:      # hub 2.58.0: an approved job-channel agent needs no account
        import agent_jobs
        if machine and agent_jobs.mode(customer) != "winrm" and agent_jobs.agent_for(customer, machine)[0]:
            return ""
    except Exception:
        pass
    try:
        c = conf(customer)
    except ActionError as e:
        return str(e)
    m = {k.upper(): v for k, v in (c.get("machines") or {}).items()}.get((machine or "").upper()) or {}
    if m.get("username") or c.get("username"):
        return ""
    return (f"The hub has no admin account for {machine or customer} yet, so the buttons that run on the machine won't work "
            "(Start fresh does). Add one on Settings > Customers > Admin account for fixes.")


def has_domain(customer):
    """True if the customer has Active Directory (a DC reports to the hub, or ad_dc is set); False for a workgroup like home."""
    try:
        if conf(customer).get("ad_dc"):
            return True
    except ActionError:
        pass
    cu = customer.replace('"', "")
    try:
        return bool(prom(f'count(monitoring_ad_replication_consecutive_failures{{customer="{cu}"}})'))
    except Exception:
        return True       # can't tell: don't hide anything


def _session(customer, machine):
    import winrm
    ip = machine_ip(customer, machine)
    user, pw = creds(customer, machine)
    return winrm.Session(f"http://{ip}:5985/wsman",
                         auth=(user, pw), transport="ntlm",
                         message_encryption="always", read_timeout_sec=120, operation_timeout_sec=100)


INLINE_MAX = 2500   # Windows command lines max out at 8191 chars; -EncodedCommand is ~2.7x the script
CHUNK = 2500        # base64 chars per upload command (stays well under the limit once encoded)


def _run_long(sess, script):
    """Run a script too long for one command line: upload it in base64 chunks to a temp
    file over the same WinRM shell, then run it in memory (no .ps1 file is executed, so
    the execution policy doesn't matter) and delete the temp file."""
    import base64
    from winrm import Response
    tmp = "hub-" + secrets.token_hex(8)
    data = base64.b64encode(script.encode("utf-8")).decode("ascii")
    p = sess.protocol
    shell = p.open_shell()
    try:
        def run(ps):
            enc = base64.b64encode(ps.encode("utf_16_le")).decode("ascii")
            cid = p.run_command(shell, "powershell -NoProfile -NonInteractive -EncodedCommand " + enc)
            try:
                return Response(p.get_command_output(shell, cid))
            finally:
                p.cleanup_command(shell, cid)
        for i in range(0, len(data), CHUNK):
            r = run(f"Add-Content -NoNewline -Path \"$env:TEMP\\{tmp}.b64\" -Value '{data[i:i + CHUNK]}'")
            if r.status_code != 0:
                return r
        r = run(f"$f = \"$env:TEMP\\{tmp}.b64\"\n"
                "$code = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String((Get-Content $f -Raw).Trim()))\n"
                "Remove-Item $f -Force -ErrorAction SilentlyContinue\n"
                "& ([ScriptBlock]::Create($code))")
        if r.std_err:
            r.std_err = sess._clean_error_msg(r.std_err)
        return r
    finally:
        try:
            p.close_shell(shell)
        except Exception:
            pass


def clean_ps_error(err):
    """PowerShell errors carry 'At line:4 char:23 + ... CategoryInfo ... FullyQualifiedErrorId'; keep the message."""
    msg = re.split(r"\s*At line:\d+ char:\d+", err or "", maxsplit=1)[0]
    msg = re.split(r"\s*\+ CategoryInfo", msg, maxsplit=1)[0]
    return " ".join(msg.split()).strip()


def _ps(customer, machine, script):
    # hub 2.58.0: the machine's agent fetches the job over the job channel when it can (agent_jobs.py); WinRM otherwise
    import agent_jobs
    try:
        r = agent_jobs.try_run(customer, machine, script)
    except agent_jobs.AgentUnavailable as e:
        raise ActionError(str(e))
    if r is not None:
        code, out, err = r
        out, err = out.lstrip("\ufeff").strip(), re.sub(r"\x1b\[[0-9;]*m", "", err).strip()
        if code != 0:
            raise ActionError(f"{machine}: {clean_ps_error(err) or out or 'remote command failed'}"[:1500])
        return out
    try:
        return _ps_winrm(customer, machine, script)
    except WinRMClosed as e:
        # hub 2.78.5: say why, and put a Proxmox VM on the job channel through its host so the next try works
        hint = agent_jobs.winrm_closed(customer, machine, getattr(e, "ip", ""))
        if hint:
            raise WinRMClosed(hint) from e
        raise


def port_open(ip, port, timeout=3.0):
    """True if something answers on ip:port within the timeout (a quick check before WinRM, hub 2.71.0)."""
    import socket
    try:
        socket.create_connection((ip, port), timeout=timeout).close()
        return True
    except OSError:
        return False


class WinRMClosed(ActionError):
    """WinRM (port 5985) doesn't answer on the machine, so nothing was tried there."""


def winrm_closed_msg(machine, ip):
    return (f"{machine}: WinRM is off at {ip} (port 5985 doesn't answer). Turn it on at the PC (INSTALL-GUIDE Part AK). "
            "A Windows VM on Proxmox is reached through its host instead once that host is set up on the hub (the "
            "host's card on Overview) and the VM runs the QEMU guest agent.")


def _ps_winrm(customer, machine, script):
    """Always over WinRM (setting up the job channel itself, and machines without an agent)."""
    ip = machine_ip(customer, machine)
    if not port_open(ip, 5985):
        e = WinRMClosed(winrm_closed_msg(machine, ip))
        e.ip = ip
        raise e
    sess = _session(customer, machine)
    r = sess.run_ps(script) if len(script) <= INLINE_MAX else _run_long(sess, script)
    out, err = r.std_out.decode(errors="replace").strip(), r.std_err.decode(errors="replace").strip()
    if r.status_code != 0:
        raise ActionError(f"{machine}: {clean_ps_error(err) or out or 'remote command failed'}"[:1500])
    return out


# ------------------------------------------------------------- safety checks
def host_vms(customer, machine):
    out = _ps(customer, machine,
              "Get-VM | Select-Object Name, @{n='State';e={$_.State.ToString()}}, "
              "@{n='StopAction';e={$_.AutomaticStopAction.ToString()}}, "
              "@{n='StartAction';e={$_.AutomaticStartAction.ToString()}} | ConvertTo-Json -Compress")
    data = json.loads(out) if out else []
    return data if isinstance(data, list) else [data]


def restart_blockers(customer, machine):
    """Reasons NOT to restart this machine right now (empty list = OK)."""
    problems = []
    for group in conf(customer).get("never_together", []):
        if machine not in group:
            continue
        for partner in group:
            if partner == machine:
                continue
            up = prom(f'up{{customer="{customer}",instance="{partner}",job="windows"}}')
            if not up or up[0][1] != 1:
                problems.append(f"{partner} (its partner) is down right now")
            boot = prom(f'time() - windows_system_boot_time_timestamp{{customer="{customer}",instance="{partner}"}}')
            if boot and boot[0][1] < PARTNER_GAP:
                problems.append(f"{partner} restarted {int(boot[0][1] // 60)} minutes ago; wait an hour")
            for e in audit_tail(200):
                restarting = e.get("action") == "restart" or (e.get("action") == "install" and e.get("reboot") == "IfRequired")
                if (e.get("machine") == partner and restarting and
                        e.get("stage") == "requested" and
                        time.time() - datetime.fromisoformat(e["time"]).timestamp() < PARTNER_GAP):
                    problems.append(f"{partner} had a restart/install requested at {e['time']}")
                    break
    return problems


# ------------------------------------------------------------------ actions
def start_update_job(customer, machine, mode, scope, reboot, user, quiet=False):
    if mode not in ("Scan", "Install") or scope not in ("Security", "All") or reboot not in ("Never", "IfRequired"):
        raise ActionError("Invalid options.")
    if reboot == "IfRequired":
        blockers = restart_blockers(customer, machine)
        if blockers:
            raise ActionError("Blocked: " + "; ".join(blockers))
    job = datetime.now().strftime("%Y%m%d-%H%M%S-") + secrets.token_hex(3)
    task = f"Monitoring update job {job}"
    script = f"""
$a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoProfile -ExecutionPolicy Bypass -File "C:\\ProgramData\\monitoring\\Invoke-UpdateJob.ps1" -JobId {job} -Mode {mode} -Scope {scope} -Reboot {reboot} -RequestedBy {re.sub(r'[^A-Za-z0-9._-]', '', user)}'
$s = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Hours 3) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName '{task}' -Action $a -Settings $s -User SYSTEM -RunLevel Highest -Force | Out-Null
Start-ScheduledTask -TaskName '{task}'
'started'
"""
    if not os.path.exists(CONF_FILE):
        raise ActionError("Remote actions not configured.")
    audit({"customer": customer, "machine": machine, "action": mode.lower(), "stage": "requested",
           "user": user, "job": job, "scope": scope, "reboot": reboot})
    _ps(customer, machine, script)
    jobs = _jobs()
    jobs.append({"job": job, "customer": customer, "machine": machine, "mode": mode, "scope": scope,
                 "reboot": reboot, "user": user, "started": time.time(), "state": "starting", "quiet": quiet})
    _save_jobs(jobs)
    if not quiet:
            notify(f"{mode} updates started on {machine}",
               f"{user} started '{mode}' ({scope} updates, reboot: {reboot}) on {customer}/{machine}. Job {job}.")
    return job


def job_status(job_entry):
    if job_entry.get("state") in ("done", "failed"):
        return job_entry
    try:
        out = _ps(job_entry["customer"], job_entry["machine"],
                  f"Get-Content 'C:\\ProgramData\\monitoring\\jobs\\{job_entry['job']}.json' -Raw -ErrorAction SilentlyContinue")
    except Exception as e:
        job_entry["step"] = f"can't reach machine yet ({str(e)[:80]})"
        return job_entry
    if out:
        st = json.loads(out.lstrip("\ufeff"))
        job_entry.update({"state": st.get("state"), "step": st.get("step"), "updates": st.get("updates"),
                          "reboot_required": st.get("reboot_required"), "error": st.get("error")})
    return job_entry


def refresh_jobs(max_age_h=48):
    jobs = _jobs()
    changed = False
    for j in jobs:
        if time.time() - j["started"] < max_age_h * 3600 and j.get("state") not in ("done", "failed"):
            before = j.get("state")
            job_status(j)
            if j.get("state") in ("done", "failed") and before != j["state"]:
                changed = True
                audit({"customer": j["customer"], "machine": j["machine"], "action": j["mode"].lower(),
                       "stage": j["state"], "job": j["job"], "step": j.get("step"), "error": j.get("error")})
                j["finished"] = time.time()
                lines = "\n".join(f"- {u.get('title')}: {u.get('result')}" for u in (j.get("updates") or []))
                if not j.get("quiet"):
                    notify(f"Update job {j['state']} on {j['machine']}",
                           f"{j['mode']} on {j['customer']}/{j['machine']}: {j.get('step')}\n{j.get('error') or ''}\n{lines}")
    if changed or jobs:
        _save_jobs(jobs)
    return sorted(jobs, key=lambda j: -j["started"])[:30]


def restart(customer, machine, when, user, confirm):
    """when: 'now' or 'HH:MM' (machine local time, today or tomorrow)."""
    if confirm.strip().upper() != machine.upper():
        raise ActionError("Type the machine name to confirm the restart.")
    blockers = restart_blockers(customer, machine)
    if blockers:
        raise ActionError("Blocked: " + "; ".join(blockers))
    reason = f"Restart requested via monitoring hub by {re.sub(r'[^A-Za-z0-9._-]', '', user)}"
    if when == "now":
        script = f'shutdown.exe /r /t 120 /c "{reason}"; "scheduled in 2 minutes"'
    elif HHMM_RE.match(when):
        script = f"""
$at = [datetime]::Today.Add([timespan]'{when}')
if ($at -lt (Get-Date)) {{ $at = $at.AddDays(1) }}
$a = New-ScheduledTaskAction -Execute 'shutdown.exe' -Argument '/r /t 300 /c "{reason}"'
$t = New-ScheduledTaskTrigger -Once -At $at
Register-ScheduledTask -TaskName 'Monitoring scheduled restart' -Action $a -Trigger $t -User SYSTEM -RunLevel Highest -Force | Out-Null
"restart scheduled for $at"
"""
    else:
        raise ActionError("Time must be 'now' or HH:MM.")
    audit({"customer": customer, "machine": machine, "action": "restart", "stage": "requested",
           "user": user, "when": when})
    out = _ps(customer, machine, script)
    audit({"customer": customer, "machine": machine, "action": "restart", "stage": "done", "result": out})
    notify(f"Restart {('scheduled ' + when) if when != 'now' else 'started'} on {machine}",
           f"{user} requested a restart of {customer}/{machine} ({when}). Result: {out}")
    return out


PLANNED_WAIT = 45 * 60      # hub 2.67.1: how long a machine the hub restarted may be down before it's a problem


def planned_restart(customer, machine, now=None):
    """hub 2.67.1: (why, until) when the hub itself is restarting this machine (a restart button, a scheduled restart,
    or an update job that restarts after installing, e.g. a patch night), else None. Used to hold back its
    'can't reach it' alerts until PLANNED_WAIT after the restart was due: if it isn't back by then, they're emailed."""
    now = now or time.time()
    host = str(machine or "").split(":")[0].upper()
    try:
        for j in _jobs()[::-1]:
            if j.get("customer") != customer or str(j.get("machine", "")).split(":")[0].upper() != host:
                continue
            if j.get("mode") != "Install" or j.get("reboot") != "IfRequired" or now - j.get("started", 0) > 6 * 3600:
                continue
            if j.get("state") not in ("done", "failed"):
                return (f"the hub is installing updates on it ({j.get('user', 'hub')}), and it restarts after them", now + PLANNED_WAIT)
            if j.get("state") == "done" and now - (j.get("finished") or 0) < PLANNED_WAIT:
                return (f"the hub installed updates on it and restarted it ({j.get('user', 'hub')})", (j.get("finished") or now) + PLANNED_WAIT)
    except Exception:
        log.exception("planned restart check (jobs) failed")
    try:
        for e in store.tail(AUDIT, 300):
            if e.get("action") != "restart" or e.get("stage") != "requested" or e.get("customer") != customer \
                    or str(e.get("machine", "")).split(":")[0].upper() != host:
                continue
            try:
                t = datetime.fromisoformat(e["time"]).timestamp()
            except (KeyError, ValueError):
                continue
            when = e.get("when", "now")
            if when != "now" and HHMM_RE.match(when):
                due = datetime.fromtimestamp(t).replace(hour=int(when[:2]), minute=int(when[3:5]), second=0)
                due = due.timestamp() + (86400 if due.timestamp() < t else 0)
            else:
                due = t
            if due - 300 <= now <= due + PLANNED_WAIT:
                return (f"{e.get('user', 'someone')} restarted it from the hub", due + PLANNED_WAIT)
            if now - t > 2 * 86400:
                break
    except Exception:
        log.exception("planned restart check (audit) failed")
    return None


def cancel_restart(customer, machine, user):
    out = _ps(customer, machine,
              "shutdown.exe /a 2>$null; Unregister-ScheduledTask -TaskName 'Monitoring scheduled restart' "
              "-Confirm:$false -ErrorAction SilentlyContinue; 'cancelled'")
    audit({"customer": customer, "machine": machine, "action": "cancel-restart", "stage": "done", "user": user})
    notify(f"Restart cancelled on {machine}", f"{user} cancelled pending restarts on {customer}/{machine}.")
    return out


def notify(subject, text):
    try:
        send_email(f"[ACTION] {subject}", f"<pre style='font-family:Segoe UI,Arial'>{esc(text)}</pre>", text)
    except Exception:
        pass
