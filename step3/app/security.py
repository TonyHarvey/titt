"""Security score per customer (hub 2.28.0): one number out of 100, worked out locally from what the hub already
measures (nothing goes to the AI). Shown small: a badge next to the customer name, a compact card on
Customer > Security with the three changes that would raise it most, and one line in the monthly report.

Parts (weight): patching 25, antivirus 15, MFA 20 (needs the Microsoft 365 check), admin accounts 10, backups 15
(needs the backup check on the agent), hardening 15 (SMBv1, firewall, laptop BitLocker). A part the hub can't
measure for a customer is left out and the rest are scaled up, so the score isn't punished for missing data.
A daily snapshot goes in STATE_DIR/security-score.json (kept 400 days) for "up 4 since last month".
"""
import time
from datetime import datetime

import cloudwatch as CW
from common import esc, prom

STATE = "security-score.json"
WEIGHTS = {"patching": 25, "antivirus": 15, "mfa": 20, "admins": 10, "backups": 15, "hardening": 15}
LABELS = {"patching": "Patching", "antivirus": "Antivirus", "mfa": "MFA", "admins": "Admin accounts",
          "backups": "Backups", "hardening": "Hardening"}


def _q(c):
    return c.replace("\\", "").replace('"', "")


def _count(expr):
    r = prom(expr)
    return int(r[0][1]) if r else 0


def _alerting(cust, names, hosts=False):
    """Distinct machines with any of these alerts firing and not silenced, the same alerts Overview counts (a Start
    fresh doesn't hide them here: the score is about how things are, e.g. SMBv1 still on)."""
    try:
        import investigate_web as W
        found = {W.MachineMap.k((0, l.get("instance"))) for l, _, _ in W._active_alerts(fresh=False)
                 if l.get("customer") == cust and l.get("alertname") in names}
        return found if hosts else len(found)
    except Exception:
        if hosts:
            raise
        rx = "|".join(names)
        return _count(f'count(count by (instance) (ALERTS{{alertstate="firing",customer="{_q(cust)}",alertname=~"{rx}"}}))')


def parts(cust):
    """{part: (score 0..1, detail, action or "")} for the parts the hub can measure."""
    c = _q(cust)
    out = {}
    win = _count(f'count(max by (instance) (last_over_time(up{{customer="{c}",job="windows"}}[1d])))')
    if win:
        from investigate_web import REAL_UPDATES
        # last_over_time: a machine that was on in the last day but is off now still counts with its updates, not as
        # "up to date" just because it isn't reporting right now
        upd = REAL_UPDATES.replace("windows_update_pending_info", f'last_over_time(windows_update_pending_info{{customer="{c}"}}[1d])', 1)
        upd = (f'({upd} unless on (customer, instance, title) windows_update_pending_info{{customer="{c}",'
               f'title=~"(?i).*(security intelligence|definition) update.*"}})')
        import investigate_web as W
        behind = {W.MachineMap.k((0, l.get("instance"))) for l, _ in prom(f"count by (instance) ({upd})")}
        # no recent update check = not known to be up to date; a machine both behind and waiting to restart counts once
        restart = _alerting(cust, ["RebootPendingOver3Days", "PCRestartOverdue", "UpdateCheckFailing"], hosts=True)
        bad = min(win, len(behind | restart))
        out["patching"] = (1 - bad / win, f"{win - bad} of {win} Windows machines up to date",
                           f"Install waiting updates / finish restarts on {bad} machine(s) (patch night or Fix tab)" if bad else "")
        av = _alerting(cust, ["DefenderRealtimeOff", "ThirdPartyAntivirusStopped", "AntivirusSignaturesOld"])
        soph = CW.load("sophos-results.json").get(cust) or {}
        sbad = sum(1 for m in (soph.get("machines") or {}).values() if m.get("health") == "bad" or m.get("tamper") is False)
        bad = min(win, av + sbad)
        out["antivirus"] = (1 - bad / win, f"{win - bad} of {win} machines protected",
                            f"Fix antivirus on {bad} machine(s) (Defender off, old definitions or Sophos health)" if bad else "")
        hard = _alerting(cust, ["SMB1Enabled", "FirewallProfileOff", "LaptopNotEncrypted"])
        out["hardening"] = (1 - min(win, hard) / win, f"{win - min(win, hard)} of {win} machines hardened",
                            f"Switch off SMBv1, turn the firewall on or encrypt laptops on {hard} machine(s)" if hard else "")
        la = _alerting(cust, ["DomainAccountIsLocalAdmin"])
        da = _count(f'count(monitoring_ad_privileged_member{{customer="{c}",group=~"Domain Admins|Enterprise Admins"}})')
        m365 = (CW.load("m365-results.json").get(cust) or {}).get("info") or {}
        ga = len(m365.get("global_admins") or [])
        s = 1.0 - min(0.6, la / win * 2) - (0.2 if da > 5 else 0) - (0.2 if ga > 4 else 0)
        acts = [x for x in [f"remove everyday accounts from local Administrators on {la} machine(s)" if la else "",
                            f"cut Domain/Enterprise Admins down from {da}" if da > 5 else "",
                            f"cut Global Administrators down from {ga} (2-4 is plenty)" if ga > 4 else ""] if x]
        import actions as _A     # a workgroup (home) has no domain admins to count
        out["admins"] = (max(0.0, s), f"{la} machine(s) with extra local admins"
                         + (f", {da or '?'} domain admins" if _A.has_domain(cust) else "")
                         + (f", {ga} global admins" if m365 else ""), ("Admin accounts: " + "; ".join(acts)) if acts else "")
    m365 = CW.load("m365-results.json").get(cust) or {}
    info = m365.get("info") or {}
    if m365.get("ok") and info.get("no_mfa") is not None:
        n = len(info["no_mfa"])
        total = max((info.get("users") or {}).get("enabled") or n, n, 1)
        admin_gap = any(f.get("key", "").startswith("admin-nomfa") for f in m365.get("findings", []))
        s = max(0.0, 1 - n / max(total, 1))
        if admin_gap:
            s = min(s, 0.3)
        act = ""
        if n:
            act = (f"Turn on MFA for the admin account(s) first, then the other users ({n} without it)" if admin_gap
                   else f"Get MFA on the {n} user(s) without it (or turn on Security defaults)")
        out["mfa"] = (s, f"{total - n} of {total} Microsoft 365 users have MFA", act)
    bk = _count(f'count(max by (instance) (monitoring_backup_agent_installed{{customer="{c}"}} == 1))')
    if bk:
        bad = _alerting(cust, ["BackupFailed", "BackupNotRunIn26Hours", "BackupStatusUnknown"])
        out["backups"] = (1 - min(bk, bad) / bk, f"{bk - min(bk, bad)} of {bk} backups OK",
                          f"Fix the backup on {bad} machine(s)" if bad else "")
    return out


def score(cust):
    p = parts(cust)
    if not p:
        return None
    tot = sum(WEIGHTS[k] for k in p)
    val = round(100 * sum(WEIGHTS[k] * v[0] for k, v in p.items()) / tot)
    actions = sorted(((WEIGHTS[k] * (1 - v[0]) / tot * 100, v[2]) for k, v in p.items() if v[2]), reverse=True)[:3]
    return {"score": val, "grade": grade(val), "parts": {k: {"score": round(100 * v[0]), "detail": v[1]} for k, v in p.items()},
            "actions": [{"gain": round(g), "text": t} for g, t in actions], "missing": [k for k in WEIGHTS if k not in p]}


def grade(v):
    return "A" if v >= 90 else "B" if v >= 75 else "C" if v >= 60 else "D" if v >= 40 else "E"


def snapshot(cust):
    """Called daily (watchers): store today's score."""
    s = score(cust)
    if s is None:
        return None
    st = CW.load(STATE)
    h = st.setdefault(cust, {})
    h[datetime.now().strftime("%Y-%m-%d")] = s["score"]
    for k in sorted(h)[:-400]:
        del h[k]
    st[cust] = h
    CW.save(STATE, st)
    return s


def history(cust):
    return CW.load(STATE).get(cust, {})


def change_since(cust, days=30):
    h = history(cust)
    if len(h) < 2:
        return None
    cut = datetime.fromtimestamp(time.time() - days * 86400).strftime("%Y-%m-%d")
    old = [v for d, v in sorted(h.items()) if d <= cut] or [list(sorted(h.items()))[0][1]]
    return h[sorted(h)[-1]] - old[-1]


_CACHE = {}


def cached(cust, ttl=900):
    c = _CACHE.get(cust)
    if c and time.time() - c[0] < ttl:
        return c[1]
    try:
        s = score(cust)
    except Exception:
        s = None
    _CACHE[cust] = (time.time(), s)
    return s


def badge(cust):
    """Small badge for the customer heading."""
    s = cached(cust)
    if not s:
        return ""
    tone = "ok" if s["score"] >= 75 else "warn" if s["score"] >= 50 else "err"
    return (f" <a href='/customer?c={esc(cust)}&tab=security' class='badge {tone}' style='font-size:12px;vertical-align:middle;"
            f"text-decoration:none' title='Security score: patching, antivirus, MFA, admin accounts, backups, hardening'>"
            f"Security {s['score']}</a>")


def card(cust):
    s = cached(cust)
    if not s:
        return ""
    ch = change_since(cust)
    trend = "" if ch is None or ch == 0 else f" <span class=muted>({'+' if ch > 0 else ''}{ch} in 30 days)</span>"
    cells = "".join(f"<td title='{esc(v['detail'])}'><div class=muted style='font-size:11px'>{esc(LABELS[k])}</div>{v['score']}</td>"
                    for k, v in s["parts"].items())
    acts = "".join(f"<li>{esc(a['text'])} <span class=muted>(+{a['gain']})</span></li>" for a in s["actions"])
    miss = (f"<div class=muted style='font-size:11px'>Not counted (the hub can't measure it here yet): "
            f"{esc(', '.join(LABELS[k] for k in s['missing']))}.</div>") if s["missing"] else ""
    return (f"<details class=card><summary><b>Security score {s['score']}</b> <span class=muted>grade {s['grade']}</span>{trend}"
            + (f" <span class=muted>· top fix: {esc(s['actions'][0]['text'])}</span>" if s["actions"] else "")
            + f"</summary><table style='margin-top:8px;text-align:center'><tr>{cells}</tr></table>"
            + (f"<p style='margin:8px 0 2px'><b>What would raise it most</b></p><ol style='margin:0'>{acts}</ol>" if acts else "<p>Nothing to fix.</p>")
            + miss + "</details>")


def report_line(cust):
    """Plain text for the monthly report."""
    s = cached(cust, ttl=0)
    if not s:
        return ""
    ch = change_since(cust)
    t = f"Security score: {s['score']}/100 (grade {s['grade']})"
    if ch:
        t += f", {'up' if ch > 0 else 'down'} {abs(ch)} since last month"
    if s["actions"]:
        t += ". Biggest improvement: " + s["actions"][0]["text"][0].lower() + s["actions"][0]["text"][1:] + "."
    return t
