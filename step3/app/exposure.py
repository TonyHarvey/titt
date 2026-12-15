"""Was it fixed, and did anyone get in first? (hub 2.30.0)

For each vulnerability finding (vuln_watch.py) and each affected machine:
* remediation: the fixing KB (fix_kbs from the assessment) and when it was installed (monitoring_hotfix_installed_
  timestamp_seconds carries the install date), and whether a restart is still pending;
* exposure window: from when it was known to be actively exploited (CISA KEV date; NVD publish date if it isn't in
  KEV) until the fix went on (or now, if it hasn't);
* compromise check: if the window is longer than a day, a READ-ONLY look on that machine at the event logs for that
  window: accounts created, members added to admin groups, logons from outside the network (RDP / network logons
  from public addresses), new services, new scheduled tasks, Defender detections, the security log being cleared.
  It says if the logs don't go back far enough. It runs by itself (vuln-watch, 4 times a day; at most once a week
  per machine and finding, or again when the window has changed) and from the "Check now" button.

Results are kept in the finding (STATE_DIR/vuln_findings.json, key "compromise").
"""
import json
import logging
import re
import time
from datetime import datetime, timezone

import actions as A
from common import esc, prom

log = logging.getLogger("exposure")
MAX_WINDOW_DAYS = 90
RECHECK = 7 * 86400
KB_RE = re.compile(r"^KB\d{6,8}$", re.I)


def _ts(datestr):
    try:
        return datetime.strptime(datestr[:10], "%Y-%m-%d").replace(tzinfo=timezone.utc).timestamp()
    except (ValueError, TypeError):
        return None


def _day(ts):
    return datetime.fromtimestamp(ts).strftime("%d %b %Y")


def exploited_since(f):
    """(timestamp, why) the exposure started: the CISA 'actively exploited' date, else NVD publish date."""
    k = _ts(f.get("kev_date", ""))
    if k:
        return k, "actively exploited"
    p = _ts(f.get("published", ""))
    if p:
        return p, "public"
    return None, ""


def remediation(cust, f):
    """{machine: {"state": patched|restart-pending|missing|unknown, "kb", "installed"}}"""
    kbs = [k.upper() for k in (f.get("fix_kbs") or []) if KB_RE.match(k)]
    machines = [m for m in f.get("affected_machines") or [] if A.NAME_RE.match(m)]
    out = {m: {"state": "unknown"} for m in machines}
    if not machines:
        return out
    c = cust.replace('"', "")
    mre = "|".join(machines)
    pend = {l.get("instance") for l, v in prom(f'monitoring_reboot_pending{{customer="{c}",instance=~"{mre}"}} == 1')}
    if kbs:
        inst = {}
        for l, v in prom(f'monitoring_hotfix_installed_timestamp_seconds{{customer="{c}",instance=~"{mre}",kb=~"(?i){"|".join(kbs)}"}}'):
            m = l.get("instance")
            if m in out and (m not in inst or (v and v < inst[m][1])):
                inst[m] = (l.get("kb", "").upper(), v)
        for m in machines:
            if m in inst:
                kb, t = inst[m]
                out[m] = {"state": "restart-pending" if m in pend else "patched", "kb": kb, "installed": t or None}
            else:
                out[m] = {"state": "missing", "kb": " / ".join(kbs)}
    elif f.get("status") == "patched or mitigated":
        for m in machines:
            out[m] = {"state": "patched", "kb": "", "installed": None}
    return out


def windows(cust, f):
    """{machine: (start, end, open)}: the exposure window per machine, or None if there wasn't one."""
    start, _ = exploited_since(f)
    rem = remediation(cust, f)
    out = {}
    now = time.time()
    for m, r in rem.items():
        if start is None:
            out[m] = None
            continue
        if r["state"] == "patched" and r.get("installed"):
            end, still = r["installed"], False
        elif r["state"] in ("missing", "restart-pending"):
            end, still = now, True
        else:
            out[m] = None
            continue
        if end - start < 86400:
            out[m] = None          # patched before (or within a day of) it being exploited
            continue
        out[m] = (max(start, end - MAX_WINDOW_DAYS * 86400), end, still)
    return out


COMPROMISE_SCRIPT = r"""$ErrorActionPreference = 'SilentlyContinue'
$start = [DateTimeOffset]::FromUnixTimeSeconds(__START__).LocalDateTime
$end = [DateTimeOffset]::FromUnixTimeSeconds(__END__).LocalDateTime.AddHours(1)
$r = [ordered]@{}
function Ev($log, $ids) { @(Get-WinEvent -FilterHashtable @{ LogName = $log; Id = $ids; StartTime = $start; EndTime = $end } -ErrorAction SilentlyContinue) }
function Priv($ip) { $ip -match '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|::1|fe80|-$)' -or -not $ip }
$oldest = (Get-WinEvent -LogName Security -MaxEvents 1 -Oldest).TimeCreated
$r.security_log_from = if ($oldest) { $oldest.ToString('dd MMM yyyy') } else { 'unreadable' }
$r.log_covers_window = [bool]($oldest -and $oldest -le $start)
$r.accounts_created = @(Ev Security 4720 | ForEach-Object { "$($_.TimeCreated.ToString('dd MMM HH:mm')) $($_.Properties[0].Value) by $($_.Properties[4].Value)" })
$r.added_to_admin_groups = @(Ev Security 4728, 4732, 4756 | Where-Object { $_.Properties[2].Value -match 'Admin' } |
  ForEach-Object { "$($_.TimeCreated.ToString('dd MMM HH:mm')) $($_.Properties[0].Value) -> $($_.Properties[2].Value) by $($_.Properties[6].Value)" })
$r.outside_logons = @(Ev Security 4624 | Where-Object { $_.Properties[8].Value -in 3, 10 -and -not (Priv "$($_.Properties[18].Value)") } |
  Select-Object -First 200 | ForEach-Object { "$($_.TimeCreated.ToString('dd MMM HH:mm')) $($_.Properties[5].Value) from $($_.Properties[18].Value) (type $($_.Properties[8].Value))" } | Select-Object -First 20)
$fails = @(Ev Security 4625)
$r.failed_logons = $fails.Count
$r.failed_from_outside = @($fails | Where-Object { -not (Priv "$($_.Properties[19].Value)") } | ForEach-Object { "$($_.Properties[19].Value)" } | Group-Object | Sort-Object Count -Descending | Select-Object -First 5 | ForEach-Object { "$($_.Name) x$($_.Count)" })
$r.new_services = @(Ev System 7045 | ForEach-Object { "$($_.TimeCreated.ToString('dd MMM HH:mm')) $($_.Properties[0].Value): $($_.Properties[1].Value)" } | Select-Object -First 20)
$tasks = @(Ev Security 4698 | ForEach-Object { "$($_.TimeCreated.ToString('dd MMM HH:mm')) $($_.Properties[4].Value) by $($_.Properties[1].Value)" })
if (-not $tasks) {
  $tasks = @(Get-ChildItem "$env:windir\System32\Tasks" -Recurse -File | Where-Object { $_.CreationTime -ge $start -and $_.CreationTime -le $end -and $_.FullName -notmatch '\\Microsoft\\' } |
    ForEach-Object { "$($_.CreationTime.ToString('dd MMM HH:mm')) $($_.FullName.Replace("$env:windir\System32\Tasks", ''))" })
}
$r.new_scheduled_tasks = @($tasks | Select-Object -First 20)
$r.defender_detections = @(Get-MpThreatDetection | Where-Object { $_.InitialDetectionTime -ge $start -and $_.InitialDetectionTime -le $end } |
  ForEach-Object { "$($_.InitialDetectionTime.ToString('dd MMM HH:mm')) threat $($_.ThreatID): $($_.Resources -join ', ')" } | Select-Object -First 20)
if (-not $r.defender_detections) {
  $r.defender_detections = @(Ev 'Microsoft-Windows-Windows Defender/Operational' 1116 | ForEach-Object { "$($_.TimeCreated.ToString('dd MMM HH:mm')) $($_.Properties[7].Value)" } | Select-Object -First 20)
}
$r.security_log_cleared = @(Ev Security 1102 | ForEach-Object { $_.TimeCreated.ToString('dd MMM HH:mm') })
ConvertTo-Json -InputObject $r -Depth 3 -Compress
"""

SUSPICIOUS = ["accounts_created", "added_to_admin_groups", "outside_logons", "new_services", "new_scheduled_tasks",
              "defender_detections", "security_log_cleared"]
LABELS = {"accounts_created": "accounts created", "added_to_admin_groups": "added to admin groups",
          "outside_logons": "logons from outside the network", "new_services": "new services",
          "new_scheduled_tasks": "new scheduled tasks", "defender_detections": "Defender detections",
          "security_log_cleared": "security log cleared"}


def check_machine(cust, machine, start, end):
    out = A._ps(cust, machine, COMPROMISE_SCRIPT.replace("__START__", str(int(start))).replace("__END__", str(int(end))))
    d = json.loads(out or "{}")
    for k in SUSPICIOUS:
        v = d.get(k) or []
        d[k] = [v] if isinstance(v, str) else v
    d["found"] = [k for k in SUSPICIOUS if d.get(k)]
    return d


def _save_result(cust, cve, machine, res):
    import vuln_watch as V
    allf = V._load(V.FINDINGS, {})
    for f in allf.get(cust, []):
        if f.get("cve") == cve:
            f.setdefault("compromise", {})[machine] = res
    V._save(V.FINDINGS, allf)


def run_checks(cust, only_cve=None, force=False):
    """Check every exposed machine that hasn't been checked for its current window. Returns log lines."""
    import vuln_watch as V
    lines = []
    for f in V.recent_findings(cust, days=120):
        if only_cve and f.get("cve") != only_cve:
            continue
        done = f.get("compromise") or {}
        for m, w in windows(cust, f).items():
            if not w:
                continue
            start, end, still = w
            prev = done.get(m) or {}
            same = abs(prev.get("start", 0) - start) < 3600 and abs(prev.get("end", 0) - end) < 86400
            wait = RECHECK if prev.get("ok") else 6 * 3600     # a failed check is retried after 6 hours
            if not force and prev and (same or not still) and time.time() - prev.get("at", 0) < wait:
                continue
            if not force and prev and same and not still:
                continue
            try:
                d = check_machine(cust, m, start, end)
                res = {"at": time.time(), "start": start, "end": end, "ok": True, "data": d}
                lines.append(f"{f['cve']} {m}: {', '.join(LABELS[k] for k in d['found']) or 'nothing suspicious found'}")
                if d["found"]:
                    _alert(cust, f, m, d, start, end)
            except Exception as e:
                res = {"at": time.time(), "start": start, "end": end, "ok": False, "error": str(e)[:300]}
                lines.append(f"{f['cve']} {m}: check failed ({str(e)[:100]})")
            _save_result(cust, f["cve"], m, res)
    return lines


def _alert(cust, f, m, d, start, end):
    from common import send_email
    items = "".join(f"<li><b>{esc(LABELS[k])}</b>: {esc('; '.join(d[k][:5]))}</li>" for k in d["found"])
    html = (f"<div style='font-family:Segoe UI,Arial;max-width:700px'><h3>Possible compromise on {esc(m)} ({esc(cust)})</h3>"
            f"<p>{esc(m)} was exposed to <b>{esc(f['cve'])}</b> ({esc(f.get('title', ''))}) from {_day(start)} to {_day(end)}. "
            f"The hub looked at its logs for that period and found:</p><ul>{items}</ul>{NEXT_STEPS_HTML}</div>")
    try:
        send_email(f"[CRITICAL] {cust} · {m}: signs of possible compromise during {f['cve']} exposure", html,
                   f"{m} exposed to {f['cve']} {_day(start)}-{_day(end)}. Found: " + "; ".join(LABELS[k] for k in d["found"]))
    except Exception:
        log.exception("couldn't email compromise result")


NEXT_STEPS = [
    "Look at each item above: is it something you or the customer did? If yes, nothing more to do.",
    "If not: disconnect the machine from the network (or isolate it in Sophos Central), but don't switch it off.",
    "Reset the passwords of any accounts that signed in to it during the window, starting with admin accounts.",
    "Run a full antivirus scan (Sophos or Defender offline scan) and look for new local or domain admin accounts.",
    "If anything is confirmed, treat it as an incident: tell the customer, and check backups are clean before restoring.",
]
NEXT_STEPS_HTML = "<p><b>Next steps</b></p><ol>" + "".join(f"<li>{esc(s)}</li>" for s in NEXT_STEPS) + "</ol>"


# ------------------------------------------------------------------ page
def render(cust, f, csrf):
    """One finding on Customer > Security: status, per-machine remediation, exposure and compromise check."""
    start, why = exploited_since(f)
    rem = remediation(cust, f)
    wins = windows(cust, f)
    comp = f.get("compromise") or {}
    states = {r["state"] for r in rem.values()}
    if states == {"patched"}:
        head = "<span class='badge ok'>remediated</span>"
    elif "missing" in states:
        head = "<span class='badge bad'>not fixed</span>"
    elif "restart-pending" in states:
        head = "<span class='badge warn'>fix installed, restart needed</span>"
    else:
        head = f"<span class='badge warn'>{esc(f.get('status', 'check needed'))}</span>"
    rows, alarm, worst = [], False, 0
    for m, r in rem.items():
        st = r["state"]
        if st == "patched":
            when = f" on {_day(r['installed'])}" if r.get("installed") else ""
            what = f"<span class='badge ok'>patched</span> {esc(r.get('kb', ''))}{when}"
        elif st == "restart-pending":
            what = f"<span class='badge warn'>restart needed</span> {esc(r.get('kb', ''))} installed{(' ' + _day(r['installed'])) if r.get('installed') else ''}"
        elif st == "missing":
            what = (f"<span class='badge bad'>missing</span> {esc(r.get('kb', ''))} "
                    "<span class=muted>(or a later update that includes it isn't on the list)</span>")
        else:
            what = "<span class=badge>can't tell</span> <span class=muted>(no fixing KB known: check by hand or re-check)</span>"
        w = wins.get(m)
        exp = ""
        if w:
            days = max(1, round((w[1] - w[0]) / 86400))
            worst = max(worst, days)
            exp = (f"<b style='color:#b42318'>{'Still exposed' if w[2] else 'Was exposed'} for {days} day{'s' if days != 1 else ''}</b> "
                   f"while {why} ({_day(w[0])} to {'now' if w[2] else _day(w[1])}).")
            c = comp.get(m)
            if not c:
                exp += " <span class=muted>Compromise check: not run yet (runs automatically within 6 hours).</span>"
            elif not c.get("ok"):
                exp += f" <span class=muted>Compromise check failed: {esc(c.get('error', ''))}</span>"
            else:
                d = c["data"]
                cover = "" if d.get("log_covers_window") else (
                    f" <span class='badge warn'>logs only go back to {esc(d.get('security_log_from', '?'))}</span>")
                if d["found"]:
                    alarm = True
                    exp += (" <span class='badge bad'>suspicious activity found</span>" + cover + "<ul style='margin:4px 0'>"
                            + "".join(f"<li><b>{esc(LABELS[k])}</b>: {esc('; '.join(d[k][:5]))}</li>" for k in d["found"]) + "</ul>")
                else:
                    exp += (f" <span class='badge ok'>nothing suspicious found</span>{cover} <span class=muted>(checked "
                            f"{datetime.fromtimestamp(c['at']).strftime('%d %b %H:%M')}: new accounts, admin groups, outside logons, "
                            f"services, tasks, Defender, log clearing; {d.get('failed_logons', 0)} failed logons)</span>")
        elif st == "patched" and start and r.get("installed") and r["installed"] < start + 86400:
            exp = "<span class=muted>Patched before it was being exploited: no exposure.</span>"
        rows.append(f"<tr><td><b>{esc(m)}</b></td><td>{what}</td><td>{exp}</td></tr>")
    urg = str(f.get("urgency", ""))
    hid = (f"<input type=hidden name=csrf value='{csrf}'><input type=hidden name=c value='{esc(cust)}'>"
           f"<input type=hidden name=back value=security><input type=hidden name=cve value='{esc(f.get('cve'))}'>")
    btn = (f"<form method=post action=/actions/exposure style='display:inline'>{hid}<button class=sec>Check for compromise now</button></form>"
           if any(wins.values()) else "")
    since = f"{why} since {_day(start)}" if start else ""
    warn = ""
    if alarm:
        warn = f"<div class='notice err'><b>Possible compromise: check the items below.</b>{NEXT_STEPS_HTML}</div>"
    elif worst:
        warn = (f"<div class=notice><b>Exposed for up to {worst} days while {why}.</b> "
                + ("The hub's log check found nothing suspicious, but it can't see everything: if the machine faces the "
                   "internet, also check Sophos Central for detections and review who has admin rights."
                   if comp else "The hub is checking the logs for that period.") + "</div>")
    return (f"<div class=card style='margin:10px 0'><div style='display:flex;gap:8px;align-items:center;flex-wrap:wrap'>"
            f"<span class='badge {'bad' if urg in ('act now', 'this week') else 'warn'}'>{esc(urg)}</span>{head}"
            f"<b><a href='/customer?c={esc(cust)}&tab=security&id={esc(f.get('cve'))}'>{esc(f.get('cve'))}</a></b> {esc(f.get('title', ''))}"
            f"<span class=muted style='margin-left:auto'>{esc(since)}{' · ransomware' if f.get('ransomware') == 'Known' else ''}</span></div>"
            f"<p class=muted style='margin:6px 0'>{esc(f.get('why_affected', ''))}</p>{warn}"
            f"<table><tr><th>machine</th><th>fix</th><th>exposure</th></tr>{''.join(rows)}</table>"
            f"<div style='margin-top:6px'>{btn}</div></div>")
