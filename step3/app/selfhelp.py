"""Staff self-help: "Report a PC problem" (hub 2.24.0 / agent 1.4.1). OFF by default, per customer.

While off, staff see nothing. Switching it on (Customer > All PCs) puts a "Report a PC problem" shortcut on the
desktop of each online workstation (agent marker C:\\ProgramData\\monitoring\\help.on keeps it there through agent
updates). Switching it off removes the shortcut again.

A report leaves a small file on the PC; the agent passes it to the hub (monitoring_help_request_timestamp_seconds,
within ~15 minutes); watchers.py then runs a 60-second Live check on that PC (read-only), adds what changed in the
last 24 hours and emails IT the verdict (and opens a Zammad ticket with it attached when Zammad is linked, hub 2.54.0). Nothing is sent to the member of staff or the customer, and nothing from it
goes to the AI.
"""
import json
import logging
import os
import time

import actions as A
import cloudwatch as CW
from common import esc, prom

SETTINGS = os.path.join(os.environ.get("STATE_DIR", "/var/lib/alert-assistant"), "selfhelp.json")
SEEN = "selfhelp-seen.json"
log = logging.getLogger("selfhelp")

ON_SCRIPT = r"""
$base = 'C:\ProgramData\monitoring'
if (-not (Test-Path "$base\Report-Problem.ps1")) { throw "This PC's agent is older than 1.4.1; update the agent first." }
$hd = "$base\help"; New-Item -ItemType Directory -Force -Path $hd | Out-Null
icacls $hd /grant "*S-1-5-32-545:(OI)(CI)(W,RD,X)" | Out-Null
$ws = New-Object -ComObject WScript.Shell
$lnk = $ws.CreateShortcut("$env:PUBLIC\Desktop\Report a PC problem.lnk")
$lnk.TargetPath = "powershell.exe"
$lnk.Arguments = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$base\Report-Problem.ps1`""
$lnk.IconLocation = "$env:SystemRoot\System32\imageres.dll,99"; $lnk.Save()
Set-Content "$base\help.on" "on"
"shortcut added"
"""
OFF_SCRIPT = r"""
$base = 'C:\ProgramData\monitoring'
Remove-Item -Force -ErrorAction SilentlyContinue "$env:PUBLIC\Desktop\Report a PC problem.lnk", "$base\help.on"
"shortcut removed"
"""


def _load():
    try:
        with open(SETTINGS) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _save(d):
    with open(SETTINGS + ".tmp", "w") as f:
        json.dump(d, f, indent=1)
    os.replace(SETTINGS + ".tmp", SETTINGS)


def settings(cust):
    return _load().get(cust, {})


def enabled(cust):
    return bool(settings(cust).get("enabled"))


def _workstations(cust):
    c = cust.replace('"', "")
    out = []
    for l, v in sorted(prom(f'up{{customer="{c}",job="windows"}}'), key=lambda r: r[0].get("instance", "")):
        m = l.get("instance", "")
        if A.role(cust, m) == "workstation":
            out.append((m, v == 1))
    return out


def switch(cust, on, user):
    """Turn the shortcut on/off on every online workstation. Returns per-machine results."""
    d = _load()
    s = d.setdefault(cust, {})
    s.update(enabled=bool(on), changed=time.time(), by=user)
    if on and not s.get("since"):
        s["since"] = time.time()          # older requests (before switching on) are ignored
    done = s.setdefault("machines", {})
    res = []
    for m, online in _workstations(cust):
        if not online:
            res.append(f"{m}: offline, {'add' if on else 'remove'} it later (Apply again)")
            continue
        try:
            A.machine_ip(cust, m)
            A._ps(cust, m, ON_SCRIPT if on else OFF_SCRIPT)
            done[m] = bool(on)
            res.append(f"{m}: {'shortcut added' if on else 'shortcut removed'}")
        except Exception as e:
            res.append(f"{m}: failed ({str(e)[:100]})")
    _save(d)
    A.audit({"customer": cust, "action": "selfhelp-" + ("on" if on else "off"), "user": user, "stage": "done",
             "result": "; ".join(res)[:500]})
    return res or ["No desktop PCs found."]


def check(cust):
    """watchers.py: pick up new staff reports, check the PC, email IT. Returns how many were handled."""
    s = settings(cust)
    if not s.get("enabled"):
        return 0
    seen = CW.load(SEEN)
    mine = seen.setdefault(cust, {})
    c = cust.replace('"', "")
    n = 0
    for l, ts in prom(f'last_over_time(monitoring_help_request_timestamp_seconds{{customer="{c}"}}[1d])'):
        key = f"{l.get('instance')}|{l.get('id')}"
        if key in mine or ts < s.get("since", 0):
            continue
        mine[key] = time.time()
        CW.save(SEEN, seen)          # mark first: never email the same report twice, even if the check fails
        try:
            handle(cust, l, ts)
            n += 1
        except Exception:
            log.exception("self-help report %s failed", key)
    # forget old ones
    for k in [k for k, t in mine.items() if t < time.time() - 7 * 86400]:
        del mine[k]
    CW.save(SEEN, seen)
    _record(cust, None)
    return n


def _record(cust, entry):
    d = _load()
    s = d.setdefault(cust, {})
    if entry:
        s["reports"] = ([entry] + s.get("reports", []))[:20]
    _save(d)


def handle(cust, l, ts):
    import diagnostics as D
    import pcdiag
    from common import send_email
    inst = l.get("instance", "")
    name = inst.split(":")[0]
    who, problem, text = l.get("user", "?"), l.get("problem", ""), l.get("text", "")
    verdict, changes, err = [], [], ""
    try:
        snap = D.live_check(cust, inst, 60)
        verdict = D.verdict(snap)
    except Exception as e:
        err = f"Live check failed: {e}"
    try:
        changes = pcdiag.changes(cust, inst, 24)[-12:]
    except Exception as e:
        err += f" What changed failed: {e}"
    hub = os.environ.get("HUB_URL", "").rstrip("/")
    link = f"{hub}/machine?m={cust}|{inst}&tab=health" if hub else ""
    vrows = "".join(f"<li><b>{esc(h)}</b><br><span style='color:#475467'>{esc(d)}</span></li>" for lv, h, d in verdict)
    crows = "".join(f"<li>{esc(r.get('time'))} &middot; {esc(r.get('kind'))}: {esc(r.get('what'))}</li>" for r in changes)
    html = (f"<div style='font-family:Segoe UI,Arial;max-width:680px'><h3>{esc(who)} reported a problem on {esc(name)}</h3>"
            f"<p><b>{esc(problem)}</b>{(': ' + esc(text)) if text else ''}<br><span style='color:#667085'>Reported "
            f"{time.strftime('%a %d %b %H:%M', time.localtime(ts))}</span></p>"
            f"<h3>What the hub found (60-second check)</h3><ul>{vrows or '<li>No result</li>'}</ul>"
            + (f"<h3>Changed in the last 24 hours</h3><ul>{crows}</ul>" if crows else "")
            + (f"<p style='color:#b42318'>{esc(err)}</p>" if err else "")
            + (f"<p><a href='{esc(link)}'>Open {esc(name)} in the hub</a></p>" if link else "")
            + "<p style='color:#98a2b3;font-size:11px'>Only you get this; nothing was sent to the member of staff.</p></div>")
    txt = (f"{who} reported a problem on {name}: {problem} {text}\n\n" + "\n".join(f"- {h}: {d}" for _, h, d in verdict)
           + (f"\n\n{err}" if err else "") + (f"\n\n{link}" if link else ""))
    try:   # hub 2.54.0: a Zammad ticket with the Live check attached, when Zammad is linked
        import zammad
        tk = zammad.staff_report(cust, inst, who, problem, text, html, ts)
    except Exception:
        log.exception("Zammad ticket for the staff report failed")
        tk = None
    if tk:
        html = (f"<p style='font-family:Segoe UI,Arial;color:#344054;font-size:13px'>Ticket opened: <b>#{esc(tk['number'])}</b> "
                + (f"<a href='{esc(tk['url'])}'>open it in Zammad</a>" if tk.get("url") else "") + "</p>" + html)
        txt = f"Ticket opened: #{tk['number']} {tk.get('url', '')}\n\n" + txt
    send_email(f"[STAFF REPORT] {cust} · {name}: {problem}", html, txt)
    _record(cust, {"at": ts, "machine": inst, "user": who, "problem": problem, "text": text,
                   "verdict": verdict[0][1] if verdict else err[:120]})
    A.audit({"customer": cust, "machine": inst, "action": "staff-report", "user": who, "stage": "done",
             "result": (f"{problem}: {verdict[0][1] if verdict else err}"
                        + (f" (ticket #{tk['number']})" if tk else ""))[:300]})


def card(cust, csrf):
    s = settings(cust)
    on = bool(s.get("enabled"))
    hid = f"<input type=hidden name=csrf value='{csrf}'><input type=hidden name=c value='{esc(cust)}'><input type=hidden name=back value=pcs>"
    reps = "".join(f"<tr><td>{time.strftime('%d %b %H:%M', time.localtime(r['at']))}</td><td>{esc(r['machine'].split(':')[0])}</td>"
                   f"<td>{esc(r['user'])}</td><td>{esc(r['problem'])}<div class=muted>{esc(r.get('text', ''))}</div></td>"
                   f"<td class=muted>{esc(r.get('verdict', ''))}</td></tr>" for r in s.get("reports", [])[:10])
    if on:
        btn = (f"<form method=post action=/actions/selfhelp style='display:inline' onsubmit=\"return confirm('Remove the "
               f"Report a PC problem shortcut from every PC?')\">{hid}<input type=hidden name=on value=0>"
               f"<button class=sec>Switch off</button></form> <form method=post action=/actions/selfhelp style='display:inline'>"
               f"{hid}<input type=hidden name=on value=1><button class=sec>Apply again (PCs that were off)</button></form>")
    else:
        btn = (f"<form method=post action=/actions/selfhelp onsubmit=\"return confirm('Put a Report a PC problem shortcut on "
               f"the desktop of every desktop PC? Staff will see it.')\">{hid}<input type=hidden name=on value=1>"
               f"<button>Switch on</button></form>")
    return (f"<div class=card><h2>Staff self-help: Report a PC problem</h2>"
            f"<p><span class='badge {'ok' if on else ''}'>{'on' if on else 'off'}</span> "
            + ("Staff have a <b>Report a PC problem</b> shortcut on their desktop. When they use it, the hub checks that PC "
               "for 60 seconds and emails you what it found (usually within 30 minutes). Staff only see a thank-you message."
               if on else "Off: staff see nothing. Switching on puts a <b>Report a PC problem</b> shortcut on each desktop PC "
               "(needs agent 1.4.1); their reports reach only you, with the hub's 60-second check of that PC.")
            + f"</p>{btn}"
            + (f"<h3>Recent reports</h3><table><tr><th>when</th><th>PC</th><th>who</th><th>problem</th><th>hub found</th></tr>{reps}</table>"
               if reps else "") + "</div>")
