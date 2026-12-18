"""Set-up checklist (hub 2.48.0): what's done and what's left, worked out from the hub's real state, never from a
tick box. Shown on Settings > Hub health, and as one line on Today until everything that matters is done.

Each item: {"key", "group", "name", "state": "done" | "todo" | "optional", "detail" (the evidence or what to do), "link"}.
A step only counts as done with evidence: a setting that's present, a file that was written, or something that happened
(a good backup, a site that fetched its machine list, an agent version reported).
"""
import os
import time
from datetime import datetime
from zoneinfo import ZoneInfo

UK = ZoneInfo("Europe/London")
DAY = 86400


def _when(t):
    return datetime.fromtimestamp(t, UK).strftime("%d %b %H:%M") if t else ""


def items(web):
    """The checklist, hub first, then one group per customer."""
    from common import CFG
    out = []

    def add(group, key, name, state, detail, link=""):
        out.append({"group": group, "key": key, "name": name, "state": state, "detail": detail, "link": link})

    # ---- the hub
    hub = "The hub"
    if CFG.get("SMTP_USER") and CFG.get("MAIL_TO") and CFG.get("SMTP_PASS"):
        add(hub, "email", "Alert emails", "done", f"Sent to {CFG['MAIL_TO']}. Settings > Hub health > Run health test signs in to check it.",
            "/settings?tab=health#healthtest")
    else:
        add(hub, "email", "Alert emails", "todo", "The email sign-in, its password (for Gmail an app password) or who to send to isn't set, "
            "so no alert reaches you by email. Fill them in on Settings > Hub upkeep > Email and phone alerts.", "/settings?tab=hub#notify")
    ai = os.environ.get("GEMINI_API_KEY") if CFG.get("PROVIDER") == "gemini" else os.environ.get("ANTHROPIC_API_KEY")
    add(hub, "ai", "AI advice and Ask", "done" if ai else "optional",
        "Alert emails include advice and Ask works." if ai else
        "No AI key in config.env: alert emails show the raw alert and Ask is off. Optional.", "/chat")
    try:
        import webauth
        add(hub, "2fa", "Two-step sign-in", "done" if webauth.twofa_on() else "todo",
            "Sign-in asks for a code from your authenticator app." if webauth.twofa_on() else
            "Anyone with the password can sign in. Turn on a code from an authenticator app.", "/settings?tab=hub")
    except Exception:
        pass
    try:
        import hub_backup
        b = hub_backup.status()
        ok_at = (b.get("last_ok") or {}).get("at", 0)
        if ok_at and time.time() - ok_at < 36 * 3600:
            add(hub, "backup", "Hub settings backed up", "done", f"Last good backup {_when(ok_at)}.", "/settings?tab=hub")
        else:
            add(hub, "backup", "Hub settings backed up", "todo",
                (f"The last good backup was {_when(ok_at)}; Settings > Hub upkeep says why the later ones failed." if ok_at else
                 "No good backup yet. It runs every night; Settings > Hub upkeep shows it."), "/settings?tab=hub")
    except Exception:
        pass
    try:   # hub 2.57.0: Settings > Hub upkeep > Off-hub safety
        import offsite
        import selfcheck
        hb = selfcheck.heartbeat()
        if offsite.heartbeat_url():
            ok = hb.get("ok") and time.time() - hb.get("at", 0) < 30 * 60
            add(hub, "heartbeat", "Outside watch", "done" if ok else "todo",
                "healthchecks.io hears from the hub every 5 minutes and emails you if it goes quiet." if ok else
                "Set up, but the last ping didn't get through: " + (hb.get("error") or "none sent yet") + ".", "/settings?tab=hub#offsite")
        else:
            add(hub, "heartbeat", "Outside watch", "todo", "If the hub's Proxmox host dies, nothing tells you. A free healthchecks.io "
                "check fixes that.", "/settings?tab=hub#offsite")
        lo = (hub_backup.status().get("last_ok") or {})
        copied = lo.get("offsite") or lo.get("copy")
        add(hub, "offsite", "Backup copy off the hub", "done" if copied else "todo",
            f"Last night's backup is also on {copied.split(':')[0] if lo.get('offsite') else copied}." if copied else
            "The backups are only on the hub's own disk. Send a copy to another machine over SSH.", "/settings?tab=hub#offsite")
    except Exception:
        pass
    try:
        import github_update as G
        add(hub, "github", "Updates from GitHub", "done" if G.configured() else "todo",
            "The hub checks for new versions and installs them with Update now." if G.configured() else
            "Without the GitHub token the hub can't tell you about new versions or install them; paste a read-only token.",
            "/settings?tab=hub")
    except Exception:
        pass
    try:
        import push
        sess = [s for s in __import__("webauth").sessions() if str(s.get("agent", "")).startswith("TITT app")]
        if push.configured() or sess:
            add(hub, "phone", "Alerts on your phone", "done",
                "TITT app signed in" + (f" on {len(sess)} device(s)" if sess else "") + ("; ntfy pushes on" if push.configured() else "") + ".")
        else:
            add(hub, "phone", "Alerts on your phone", "optional", "Install the TITT app (or ntfy) so critical alerts reach your phone.",
                "/settings?tab=hub")
    except Exception:
        pass
    tls = getattr(web, "TLS_ON", False)
    add(hub, "https", "Secure connection (HTTPS)", "done" if tls else "todo",
        "The hub has its own certificate." if tls else "The hub only answers on plain http. Run the upgrade, which makes a certificate.",
        "/settings?tab=hub")
    try:
        import healthtest
        last = healthtest.last()
        if last and time.time() - last.get("at", 0) < 7 * DAY:
            add(hub, "healthtest", "Health test", "done" if not last.get("failed") else "todo",
                f"Ran {_when(last['at'])}: " + (f"{last['failed']} not working." if last.get("failed") else "everything works."),
                "/settings?tab=health#healthtest")
        else:
            add(hub, "healthtest", "Health test", "todo", "Not run in the last 7 days. It tries every page and connection against "
                "your real customers and says what doesn't work.", "/settings?tab=health#healthtest")
    except Exception:
        pass

    # ---- each customer
    from version import AGENT_VERSION
    from urllib.parse import quote
    for cust in web.customers():
        g = f"Customer: {web.cust_label(cust)}"
        q = quote(cust)
        machines = [i for c, i in web.machines_cached() if c == cust]
        add(g, "reporting", "Machines reporting", "done" if machines else "todo",
            f"{len(machines)} Windows machine(s) report to the hub." if machines else
            "No Windows machine reports yet. Customer > Agents deploys the agent to the PCs it finds.", f"/customer?c={q}&tab=agents")
        try:
            import actions as A
            miss = [i.split(":")[0] for i in machines if A.no_account(cust, i)]
            add(g, "account", "Admin account for fixes", "done" if machines and not miss else "todo" if machines else "optional",
                "The hub can run fixes and updates on every machine." if machines and not miss else
                f"No admin account for {', '.join(miss[:6])}{' and more' if len(miss) > 6 else ''}, so fixes and updates can't run there."
                if miss else "Add one once machines report.", "/settings?tab=customers")
        except Exception:
            pass
        try:
            vers = {}
            from common import agent_version_q, prom
            for l, _ in prom(agent_version_q(f'customer="{cust}"')):
                vers[l.get("instance")] = l.get("version", "")
            old = [i.split(":")[0] for i in machines if vers.get(i) != AGENT_VERSION]    # unknown counts as not up to date
            try:      # say why it can't update yet (hub 2.64.1)
                import expected_off
                old = [m + (" switched off" if expected_off.get(cust, m) else "") for m in old]
            except Exception:
                pass
            if machines:
                add(g, "agents", "Agents up to date", "done" if not old else "todo",
                    f"All {len(machines)} report v{AGENT_VERSION}." if not old else
                    f"{len(old)} not reporting v{AGENT_VERSION} ({', '.join(old[:6])}{' and more' if len(old) > 6 else ''}).",
                    f"/customer?c={q}&tab=agents")
        except Exception:
            pass
        try:
            import discovery
            sd = discovery.settings(cust).get("sd_seen", 0)
            add(g, "discovery", "New machines found by themselves", "done" if time.time() - sd < 2 * DAY else "optional",
                f"The site fetched its machine list {_when(sd)}, so a new PC is watched without editing files." if time.time() - sd < 2 * DAY
                else "The site still uses a fixed machine list. Run the one-line site link on Customer > Agents so new PCs are "
                     "picked up by themselves.", f"/customer?c={q}&tab=agents")
        except Exception:
            pass
        try:
            import patch_night
            on = bool(patch_night.get_conf(cust).get("enabled"))
            add(g, "patch", "Patch nights", "done" if on else "optional",
                "Servers get their updates and restarts on a schedule." if on else "Off: updates wait until someone installs them.",
                f"/customer?c={q}&tab=patch")
        except Exception:
            pass
    return out


def summary(its):
    todo = [x for x in its if x["state"] == "todo"]
    done = sum(1 for x in its if x["state"] == "done")
    return done, len([x for x in its if x["state"] != "optional"]), todo


def card(web):
    from common import esc
    its = items(web)
    done, need, todo = summary(its)
    rows, group = [], None
    badge = {"done": "<span class='badge ok'>done</span>", "todo": "<span class='badge warn'>to do</span>",
             "optional": "<span class=badge>optional</span>"}
    for x in its:
        if x["group"] != group:
            group = x["group"]
            rows.append(f"<tr><td colspan=3 style='padding-top:12px'><b>{esc(group)}</b></td></tr>")
        name = f"<a href='{esc(x['link'])}'>{esc(x['name'])}</a>" if x["link"] else esc(x["name"])
        rows.append(f"<tr><td>{badge[x['state']]}</td><td>{name}</td><td class=muted>{esc(x['detail'])}</td></tr>")
    return (f"<div class=card id=setup><h2>Set-up checklist <span class=muted style='font-weight:400'>{done} of {need} done</span></h2>"
            "<p class=muted>Worked out from what the hub can see (a setting that's there, a backup that worked, a site that "
            "fetched its list), so nothing shows as done until it really is.</p>"
            f"<table>{''.join(rows)}</table></div>")


def today_line(web):
    """One line for Today while required steps are left; empty when all are done."""
    from common import esc
    try:
        its = items(web)
    except Exception:
        return ""
    done, need, todo = summary(its)
    if not todo:
        return ""
    first = todo[0]
    return (f"<div class=notice>Set-up: {done} of {need} done. Next: <b>{esc(first['name'])}</b>"
            f"{(' (' + esc(first['group']) + ')') if first['group'] != 'The hub' else ''}. "
            "<a href='/settings?tab=health#setup'>See the checklist</a></div>")
