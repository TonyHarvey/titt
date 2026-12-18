"""What the hub does with the logs it keeps (hub 2.62.0, when Logs and dashboards is on). Everything here is optional:
with logs off every function returns nothing and the hub works as before.

* ai_lines(): the machine's log lines from the minutes before a problem, for alert emails and Ask. Grouped (the same
  message 30 times is one line with a count), newest problems first, and cleaned before any AI sees them:
  e-mail addresses, IP and MAC addresses, user and account names, SIDs, GUIDs, home folders and anything that looks like
  a password or key are replaced, and Security log lines go as counts only (as Ask already does with failed sign-ins).
  Settings > Hub upkeep > Logs and dashboards > "Log lines and AI" can switch this off completely.
* email_block(): the same lines, as a short "In its log just before" part of the alert email (to you, not the AI, so
  only trimmed).
* verify_fixes(): 30 to 90 minutes after a Fix it (or auto-heal) on a machine, compares its most frequent error lines
  from the hour before the fix with the time since. The result ("errors stopped" / "still happening") goes in the
  hub's activity log, on the machine's Activity tab, and in the Zammad ticket if there is one.
* changes(): "What changed" from the stored logs (installs, drivers, new services, restarts, blue screens, updates,
  scheduled tasks, Defender, accounts), so it answers at once and also for a PC that's switched off. Agent 1.8.0 sends
  these. With older agents, or when the hub has nothing for that machine, the hub asks the PC as before.
* RULES: log-pattern alerts. Loki's ruler checks them every minute and sends them to the hub's Alertmanager, so
  they arrive like every other alert (email, Zammad, Ignore, auto-heal).
"""
import logging
import re
import time
from datetime import datetime, timedelta

import logs as L

log = logging.getLogger("log-insight")

AI_MODES = {"filtered": "Cleaned log lines (names, addresses and secrets removed; sign-in events as counts only)",
            "off": "Never: log lines stay out of AI completely"}

_REDACT = [
    (re.compile(r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|key|authorization)\s*[:=]\s*\S+"), r"\1=[hidden]"),
    (re.compile(r"(?i)\bbearer\s+\S+"), "bearer [hidden]"),
    (re.compile(r"[\w.+-]+@[\w-]+(\.[\w-]+)+"), "[email]"),
    (re.compile(r"\bS-1-5-21(-\d+){3,}\b"), "[sid]"),
    (re.compile(r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"), "[guid]"),
    (re.compile(r"(?i)\b([0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b"), "[mac]"),
    (re.compile(r"\b(\d{1,3}\.){3}\d{1,3}\b"), "[ip]"),
    (re.compile(r"(?i)\b([0-9a-f]{1,4}:){3,7}[0-9a-f]{1,4}\b"), "[ip]"),
    (re.compile(r"(?i)(\\users\\|/home/)[^\\/\s|]+"), r"\1[user]"),
    (re.compile(r"(?i)\b(account name|user name|user|username|logon account|account|target user name|subject)\s*:\s*[^\s|]+"), r"\1: [user]"),
    (re.compile(r"(?i)\b(for|by|user)\s+(invalid user\s+)?[A-Za-z][\w.$-]{1,40}(?=\s+from\b)"), r"\1 \2[user]"),
    (re.compile(r"(?i)\b[A-Z0-9-]{2,15}\\[\w.$-]+"), lambda m: "[domain\\user]"),
    (re.compile(r"\b[A-Za-z0-9+/_-]{32,}={0,2}"), "[long value]"),
]


def redact(text):
    t = str(text)
    for rx, rep in _REDACT:
        t = rx.sub(rep, t)
    return t[:600]


def ai_mode():
    m = L.conf().get("ai", "filtered")
    return m if m in AI_MODES else "filtered"


def _group(rows, clean):
    """[(t, labels, line)] -> [{level, log, message, count, last}] with the same message (numbers aside) as one."""
    out = {}
    for t, lab, line in rows:
        msg = clean(line)
        key = (lab.get("level"), lab.get("log"), re.sub(r"\d+", "#", msg)[:200])
        g = out.get(key)
        if g:
            g["count"] += 1
            g["first"] = min(g["first"], t)
        else:
            out[key] = {"level": lab.get("level"), "log": lab.get("log"), "message": msg, "count": 1, "first": t, "last": t}
    order = {"critical": 0, "error": 1, "warning": 2, "info": 3}
    return sorted(out.values(), key=lambda g: (order.get(g["level"], 4), -g["count"], -g["last"]))


def ai_lines(cust, inst, until=None, minutes=30, limit=25):
    """Cleaned, grouped log lines for the AI. None when logs are off, the setting says no, or there are none."""
    if not L.on() or ai_mode() == "off" or not cust or not inst:
        return None
    until = until or time.time()
    try:
        rows = L.machine_lines(cust, inst, minutes * 60, "warning", until=until, limit=500)
    except Exception as e:
        log.info("log lines for %s/%s: %s", cust, inst, e)
        return None
    sec = [r for r in rows if r[1].get("log") == "Security"]
    rest = [r for r in rows if r[1].get("log") != "Security"]
    out = {}
    if rest:
        out["lines"] = [{"level": g["level"], "log": g["log"], "times": g["count"],
                         "last": datetime.fromtimestamp(g["last"], L.UK).strftime("%H:%M"), "message": g["message"]}
                        for g in _group(rest, redact)[:limit]]
    if sec:
        counts = {}
        for _, _, line in sec:
            m = re.match(r"\S+ (\d+):", line)
            what = SECURITY.get(m.group(1) if m else "", "other security event")
            counts[what] = counts.get(what, 0) + 1
        out["security_event_counts"] = counts
    if not out:
        return None
    out["window"] = f"the {minutes} minutes before {datetime.fromtimestamp(until, L.UK).strftime('%d %b %H:%M')}"
    return out


SECURITY = {"4625": "failed sign-ins", "4740": "accounts locked out", "4720": "accounts created", "4722": "accounts enabled",
            "4726": "accounts deleted", "4728": "added to a global admin group", "4732": "added to a local admin group",
            "4756": "added to a universal admin group", "1102": "security log cleared", "4719": "audit policy changed"}

AI_NOTE = ("recent_log_lines (if present) are the machine's own event log / journal lines from just before the alert, "
           "grouped with a count ('times'). Names, addresses and secrets were replaced with [user], [ip] and so on. "
           "Use them for the real cause (quote the provider and event id, e.g. 'Service Control Manager 7031'), but say "
           "when they look unrelated to the alert.")


def email_block(cust, inst, esc, until=None, hub_url=""):
    """(html, text) for the alert email: the 5 most telling lines from the 30 minutes before. ('', '') if none."""
    if not L.on() or not cust or not inst:
        return "", ""
    try:
        rows = L.machine_lines(cust, inst, 1800, "warning", until=until or time.time(), limit=300)
    except Exception:
        return "", ""
    rows = [r for r in rows if r[1].get("log") != "Security"]
    if not rows:
        return "", ""
    gs = _group(rows, lambda s: s[:300])[:5]
    colour = {"critical": "#b42318", "error": "#b42318", "warning": "#b54708"}
    items = "".join(f"<li><b style='color:{colour.get(g['level'], '#475467')}'>{esc(g['level'])}</b> "
                    f"{esc(g['message'])}{f' <i>({g[chr(99) + chr(111) + chr(117) + chr(110) + chr(116)]} times)</i>' if g['count'] > 1 else ''}</li>"
                    for g in gs)
    from urllib.parse import quote
    link = (f" <a href='{esc(hub_url.rstrip('/'))}/machine?m={quote(cust + '|' + inst)}&tab=logs'>All its log lines</a>"
            if hub_url else "")
    html = (f"<h3>In its log just before</h3><ul style='font-size:13px'>{items}</ul>"
            f"<p style='color:#667085;font-size:12px'>From the 30 minutes before the alert.{link}</p>")
    text = "In its log just before:\n" + "\n".join(
        f"- {g['level']}: {g['message']}" + (f" ({g['count']} times)" if g["count"] > 1 else "") for g in gs) + "\n\n"
    return html, text


# ------------------------------------------------------------------ did the fix work?
VERIFY_AFTER = 30 * 60
VERIFY_UNTIL = 90 * 60
# Only fixes that repair something can be judged by the errors in the log afterwards (hub 2.64.1). Checks, set-ups,
# agent updates and clean-ups aren't aimed at an error, so comparing unrelated errors (DCOM 10016, .NET 1022) before
# and after them called a fine agent update "failed". Clearing the event logs would always look like a success.
VERIFY_FIXES = {
    "restart-service", "av-signatures", "defender-realtime", "firewall-on", "refresh-updates", "repair-windows-update",
    "install-updates", "restart-overdue", "run-monitoring-tasks", "resync-time", "dns-use-dcs", "dns-automatic",
    "dns-refresh", "gpupdate", "clear-print-queue", "repair-system-files", "disable-app-service", "enable-app-service",
    "stop-process", "force-ad-sync", "repair-textfile", "repair-disk", "update-driver", "update-apps",
}


def _signatures(cust, machine, start, end):
    """{'Provider id' or first words: count} of the machine's error lines in the window."""
    try:
        rows = L.query(L.not_harmless(L.selector(cust, machine, "error")), start, end, limit=2000)
    except Exception:
        return {}
    out = {}
    for _, lab, line in rows:
        if lab.get("log") == "Security":
            continue
        m = re.match(r"^(.{1,80}? \d{1,5}):", line)
        sig = m.group(1) if m else re.sub(r"\d+", "#", line)[:60]
        out[sig] = out.get(sig, 0) + 1
    return out


def verify(cust, machine, fixed_at, now=None):
    """(sentence, worked) or None when there was nothing to compare."""
    now = now or time.time()
    before = _signatures(cust, machine, fixed_at - 3600, fixed_at)
    if not before:
        return None
    after = _signatures(cust, machine, fixed_at + 120, now)
    top = sorted(before.items(), key=lambda kv: -kv[1])[:3]
    mins = int((now - fixed_at) // 60)
    stopped = [f"{s} ({n} in the hour before, none since)" for s, n in top if not after.get(s)]
    still = [f"{s} ({after[s]} in the {mins} min since, {n} in the hour before)" for s, n in top if after.get(s)]
    if still:
        return "Still in its log after the fix: " + "; ".join(still) + (". Stopped: " + "; ".join(stopped) if stopped else "."), False
    return "Errors stopped after the fix: " + "; ".join(stopped) + ".", True


def verify_fixes(now=None):
    """From watchers.py (every 15 minutes). Returns the sentences it logged."""
    if not L.on():
        return []
    import actions as A
    now = now or time.time()
    done = {(e.get("customer"), e.get("machine"), e.get("ref")) for e in A.audit_tail(3000) if e.get("action") == "fix-check"}
    out = []
    for e in A.audit_tail(3000):
        if e.get("action") not in ("fix", "autoheal") or e.get("stage") != "done" or not e.get("machine"):
            continue
        if e.get("fix") not in VERIFY_FIXES:
            continue
        try:
            t = datetime.fromisoformat(e["time"]).timestamp()
        except (KeyError, ValueError):
            continue
        if not VERIFY_AFTER <= now - t <= VERIFY_UNTIL or (e.get("customer"), e.get("machine"), e["time"]) in done:
            continue
        r = verify(e.get("customer"), e["machine"], t, now)
        what = e.get("fix") or e.get("action")
        if r is None:
            res, ok = f"No errors in its log in the hour before '{what}', so nothing to compare.", None
        else:
            res, ok = r
        A.audit({"customer": e.get("customer"), "machine": e["machine"], "action": "fix-check", "fix": what, "ref": e["time"],
                 "stage": "done" if ok is not False else "failed", "user": "hub", "result": res[:500]})
        if ok is not None:
            try:
                import zammad
                zammad.note_for_machine(e.get("customer"), e["machine"], f"Hub check after '{what}': {res}")
            except Exception:
                pass
        out.append(f"{e['machine']}: {res}")
    return out


# ------------------------------------------------------------------ what changed, from the stored logs
CHANGE_KINDS = [
    (r"^MsiInstaller (11724|1034):", "removed"), (r"^MsiInstaller (11707|1033):", "installed"),
    (r"^Microsoft-Windows-UserPnp (20001|20003):", "driver"), (r"^Service Control Manager 7045:", "new service"),
    (r"^Service Control Manager 7040:", "service setting"), (r"^User32 1074:", "restart"),
    (r"^EventLog 6008:", "restart"), (r"^Microsoft-Windows-Kernel-Power 41:", "restart"),
    (r"^Microsoft-Windows-WER-SystemErrorReporting 1001:", "blue screen"), (r"^BugCheck 1001:", "blue screen"),
    (r"^Microsoft-Windows-WindowsUpdateClient 19:", "update"), (r"^Microsoft-Windows-WindowsUpdateClient 20:", "update"),
    (r"^Microsoft-Windows-TaskScheduler (106|141):", "task"),
    (r"^Microsoft-Windows-Windows Defender (1116|1117):", "threat"), (r"^Microsoft-Windows-Windows Defender (5001|5007):", "antivirus setting"),
    (r"^Microsoft-Windows-Security-Auditing (4720|4722|4726|4728|4732|4756):", "account"),
]
_CHANGE_RX = "|".join(p[1:-1] for p, _ in CHANGE_KINDS)


def has_change_lines(cust, machine):
    """True when the machine's agent sends the 'Changes' lines (agent 1.8.0) and the hub has some from the last 2 weeks."""
    if not L.on():
        return False
    try:
        return bool(L.query(L.selector(cust, machine) + ' |= "" ', time.time() - 14 * 86400, time.time(), limit=1)
                    and L.query('{customer=%s, machine=~%s, log="Changes"}' % (L.lq(cust), L.lq("(?i)" + re.escape(L.clean_machine(machine)))),
                                time.time() - 14 * 86400, time.time(), limit=1))
    except Exception:
        return False


def changes(cust, machine, hours, until=""):
    """Rows like pcdiag.changes() (time, kind, what, detail) from Loki, or None to ask the PC instead."""
    if not has_change_lines(cust, machine):
        return None
    end = datetime.strptime(until, "%Y-%m-%dT%H:%M").replace(tzinfo=L.UK).timestamp() if until else time.time()
    q = '{customer=%s, machine=~%s} |~ %s' % (L.lq(cust), L.lq("(?i)" + re.escape(L.clean_machine(machine))), L.lq(_CHANGE_RX))
    rows = L.query(q, end - hours * 3600, end, limit=1000, direction="forward")
    out = []
    for t, lab, line in rows:
        kind = next((k for p, k in CHANGE_KINDS if re.match(p, line)), "other")
        head, _, rest = line.partition(": ")
        first, _, more = rest.partition(" | ")
        if kind == "restart" and line.startswith("Microsoft-Windows-Kernel-Power 41:"):
            first = "UNEXPECTED (power loss or crash)"
        elif kind == "restart" and line.startswith("EventLog 6008:"):
            first = "UNEXPECTED shutdown"
        out.append({"time": datetime.fromtimestamp(t, L.UK).strftime("%Y-%m-%d %H:%M"), "kind": kind, "what": first[:200],
                    "detail": (head + (": " + more if more else ""))[:300]})
    return out


# ------------------------------------------------------------------ log-pattern alerts (Loki ruler)
RULES = [
    {"alert": "LogFailedSignInBurst", "severity": "warning", "for": "0m",
     "expr": 'sum by (customer, machine) (count_over_time({log="Security"} |~ "Security-Auditing 4625:" [15m])) > 20',
     "summary": "{{ $labels.machine }}: {{ $value }} failed sign-ins in 15 minutes",
     "description": "Someone (or something with an old password, e.g. a mapped drive or a phone) is failing to sign in to "
                    "{{ $labels.machine }} again and again. Check the Logs tab for the account and where it comes from."},
    {"alert": "LogSshFailedSignInBurst", "severity": "warning", "for": "0m",
     "expr": 'sum by (customer, machine) (count_over_time({job="linux"} |~ "Failed password|authentication failure|Invalid user" [15m])) > 20',
     "summary": "{{ $labels.machine }}: {{ $value }} failed SSH / sign-in attempts in 15 minutes",
     "description": "Repeated failed sign-ins on {{ $labels.machine }} (Linux). If it's reachable from the internet, it's "
                    "being guessed at: close the port or limit it to the VPN."},
    {"alert": "LogServiceCrashLoop", "severity": "warning", "for": "0m",
     "expr": 'sum by (customer, machine, service) (count_over_time({log="System"} |~ "Service Control Manager 70(31|34):" '
             '| regexp "The (?P<service>.+?) service terminated" [1h])) > 3',
     "summary": "{{ $labels.machine }}: {{ $labels.service }} crashed {{ $value }} times in an hour",
     "description": "The {{ $labels.service }} service on {{ $labels.machine }} keeps stopping unexpectedly and Windows keeps "
                    "restarting it. The Application log lines just before each crash usually name the faulting module."},
    {"alert": "LogDiskErrors", "severity": "critical", "for": "0m",
     "expr": 'sum by (customer, machine) (count_over_time({log="System"} |~ "^(disk|storahci|stornvme|iaStorAC|iaStorA|Ntfs|volmgr) '
             '(7|11|15|51|55|98|129|153):" [1h])) > 5',
     "summary": "{{ $labels.machine }}: {{ $value }} disk or controller errors in an hour",
     "description": "Windows is logging read/write errors or controller resets on {{ $labels.machine }}. This often comes "
                    "before a drive fails: check its backup now, then the drive's health (Machine > Health)."},
    {"alert": "LogLinuxDiskErrors", "severity": "critical", "for": "0m",
     "expr": 'sum by (customer, machine) (count_over_time({job="linux"} |~ "I/O error|COMRESET failed|Buffer I/O error|'
             'blk_update_request|medium error|UNC error|ata[0-9]+.*(failed command|exception)" [1h])) > 5',
     "summary": "{{ $labels.machine }}: {{ $value }} disk errors in an hour",
     "description": "The kernel on {{ $labels.machine }} is logging disk I/O errors or link resets. Check SMART "
                    "(smartctl -a) and the cable/backplane; make sure the backups are good."},
    {"alert": "LogBackupFailed", "severity": "warning", "for": "0m",
     "expr": 'sum by (customer, machine) (count_over_time({level=~"critical|error"} |~ "(?i)(veeam|acronis|wbengine|'
             'microsoft-windows-backup|vzdump|proxmox-backup|backup job).*(fail|error|unsuccessful)" [1h])) > 0',
     "summary": "{{ $labels.machine }}: a backup job reported an error",
     "description": "A backup program on {{ $labels.machine }} logged a failure in the last hour. See the Logs tab for "
                    "which job and why."},
    {"alert": "LogDefenderThreat", "severity": "critical", "for": "0m",
     "expr": 'sum by (customer, machine) (count_over_time({log="Defender"} |~ "Windows Defender (1006|1015|1116|1117|1118|1119):" [1h])) > 0',
     "summary": "{{ $labels.machine }}: Microsoft Defender found a threat",
     "description": "Defender detected (and usually removed) malware on {{ $labels.machine }}. Check what and where on "
                    "the Logs tab, and who was signed in."},
    {"alert": "LogSecurityLogCleared", "severity": "critical", "for": "0m",
     "expr": 'sum by (customer, machine) (count_over_time({log="Security"} |~ "Security-Auditing 1102:|Eventlog 1102:" [1h])) > 0',
     "summary": "{{ $labels.machine }}: the Security log was cleared",
     "description": "Someone cleared the Security event log on {{ $labels.machine }}. Unless that was you (the hub's own "
                    "'Clear Event Viewer logs' fix leaves Security alone), treat it as suspicious."},
    {"alert": "LogAdminGroupChanged", "severity": "warning", "for": "0m",
     "expr": 'sum by (customer, machine) (count_over_time({log="Security"} |~ "Security-Auditing (4728|4732|4756):" [1h])) > 0',
     "summary": "{{ $labels.machine }}: someone was added to an administrators group",
     "description": "An account was added to an admin group on {{ $labels.machine }} in the last hour. Fine if it was "
                    "planned; otherwise check who on the Logs tab."},
]


def rules_yaml(enabled=None):
    """The Loki ruler file (tenant 'fake' = Loki without multi-tenancy). Each alert gets instance = machine, so the hub's
    pages, emails and Ignore treat it like any other alert for that machine."""
    import json
    off = set(L.conf().get("rules_off") or []) if enabled is None else set(r["alert"] for r in RULES) - set(enabled)
    lines = ["# Written by the hub (log_insight.py): Settings > Hub upkeep > Logs and dashboards > Log alerts", "groups:",
             "  - name: titt-log-patterns", "    interval: 1m", "    rules:"]
    for r in RULES:
        if r["alert"] in off:
            continue
        expr = f'label_replace({r["expr"]}, "instance", "$1", "machine", "(.*)")'
        lines += [f"      - alert: {r['alert']}", f"        expr: {json.dumps(expr)}", f"        for: {r['for']}",
                  "        labels:", f"          severity: {r['severity']}", "          source: logs",
                  "        annotations:", f"          summary: {json.dumps(r['summary'])}",
                  f"          description: {json.dumps(r['description'])}"]
    return "\n".join(lines) + "\n"
