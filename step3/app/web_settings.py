"""Settings pages: auto-heal, hub health, health test, hub upkeep (backups, GitHub updates, HTTPS, off-hub safety).

Part of the web page (hub 2.57.0 split investigate_web.py into web_*.py; investigate_web is the entry point and
re-exports every name, so other modules keep using investigate_web.X).
"""
import base64
import hmac
import json
import store
import logging
import os
import re
import secrets
import sys
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse
from zoneinfo import ZoneInfo

from common import CFG, agent_version_q, esc, os_name, prom, ul
from version import AGENT_VERSION, HUB_VERSION
from investigate import investigate, parse_when
import expected_off


def autoheal_page(msg=""):
    import autoheal
    import fixes
    pol = autoheal.policies()
    rows = []
    for fix in sorted({f for f, *_ in [(v[0] if isinstance(v, tuple) else v,) for v in fixes.FOR_ALERT.values()]} | set(autoheal.SAFE)):
        if fix not in fixes.FIXES:
            continue
        cur = autoheal.mode(fix)
        opts = [("ask", "Ask me (Approve button)"), ("off", "Off (no button)")]
        if fix in autoheal.SAFE:
            opts.insert(1, ("auto", "Automatic, then tell me"))
        sel = "".join(f"<option value={v}{' selected' if v == cur else ''}>{t}</option>" for v, t in opts)
        alerts = ", ".join(sorted(a for a, v in fixes.FOR_ALERT.items() if (v[0] if isinstance(v, tuple) else v) == fix)) or "-"
        title = AUTOHEAL_TITLES.get(fix) or re.sub(r"\s*'?\{\w+\}'?", "", fixes.FIXES[fix][0]).strip()
        rows.append(f"<tr><td><b>{esc(title)}</b><div class=muted style='font-size:12px'>{esc(alerts)}</div></td>"
                    f"<td><select name='mode:{esc(fix)}' form=ahform aria-label='{esc(title)}'>{sel}</select></td></tr>")
    note = f"<div class=notice>{esc(msg)}</div>" if msg else ""
    lim = autoheal.limit()
    hid = f"<input type=hidden name=csrf value='{CSRF}'>"
    pz = "".join(f"<tr><td><b>{esc(k.replace('|', ' / '))}</b></td><td class=muted>{esc(v.get('alert', ''))}, {v.get('runs', '?')} automatic "
                 f"fixes; paused {datetime.fromtimestamp(v.get('at', 0)).strftime('%d %b %H:%M')}</td><td><form method=post action=/actions/autoheal>"
                 f"{hid}<input type=hidden name=op value=resume><input type=hidden name=key value='{esc(k)}'><button class=sec>Resume</button></form></td></tr>"
                 for k, v in sorted(autoheal.paused().items()))
    runs = autoheal.recent_runs(7)
    OKB, BADB = "<span class='badge ok'>ok</span>", "<span class='badge bad'>failed</span>"
    rr = "".join(f"<tr><td>{datetime.fromtimestamp(r['t']).strftime('%a %d %b %H:%M')}</td><td>{esc(r['customer'])} / {esc(r['machine'])}</td>"
                 f"<td>{esc(r.get('fix_title', r['fix']))}<div class=muted style='font-size:12px'>{esc(r.get('alert', ''))}</div></td>"
                 f"<td>{OKB if r.get('ok') else BADB}</td></tr>"
                 for r in reversed(runs[-30:]))
    safety = (f"<div class=card><h2>Safeguards</h2><form method=post action=/actions/autoheal class=f>{hid}<input type=hidden name=op value=limit>"
              f"<label class=fl>Pause a machine after this many automatic fixes in 7 days<input name=limit type=number min=1 max=20 value={lim} style='width:80px'></label>"
              f"<button>Save</button></form><p class=muted style='font-size:12px'>A paused machine gets Approve buttons again and you get one "
              f"email with the likely root cause. Every automatic fix is also listed in the weekly report.</p>"
              + (f"<h3>Paused machines</h3><table>{pz}</table>" if pz else "")
              + (f"<h3>Automatic fixes in the last 7 days</h3><table><tr><th>when</th><th>machine</th><th>fix</th><th></th></tr>{rr}</table>"
                 if rr else "<p class=muted>No automatic fixes in the last 7 days.</p>") + "</div>")
    return (f"<h1>Auto-heal</h1><p class=sub>What happens when an alert has a known fix. 'Ask me' puts an Approve button in the "
            f"alert email and on the Overview; nothing runs until you click it. 'Automatic' is only offered for safe fixes: it runs "
            f"straight away and the email tells you what it did. A fix never auto-runs twice on the same machine within 6 hours: "
            f"if the problem comes back, you're asked instead.</p>{note}"
            "<div class=notice>Stale AD users and computers have their own clean-up settings on "
            "<a href='/customer?tab=ad'>Customer &gt; Active Directory</a>.</div>"
            f"<div class=card><form id=ahform method=post action=/actions/autoheal>{hid}<input type=hidden name=op value=bulk></form>"
            f"<table><tr><th>Fix (and the alerts that trigger it)</th><th>When the alert fires</th></tr>{''.join(rows)}</table>"
            "<div style='margin-top:12px'><button form=ahform>Save changes</button></div></div>"
            + safety)


def hub_health():
    import selfcheck
    st = selfcheck.status()
    try:
        vers = [l.get("version", "") for l, _ in prom(agent_version_q())]
        total = len(prom('up{job="windows"}'))
    except Exception:
        vers, total = [], 0
    current = sum(v == AGENT_VERSION for v in vers)
    verline = (f"<p class=muted>Hub v{HUB_VERSION}. Latest agent v{AGENT_VERSION}: "
               f"{current} of {total} machines on it.</p>")
    if total and current < total:
        verline += (f"<form method=post action=/actions/agent-all style='margin:6px 0 10px'><input type=hidden name=csrf value='{CSRF}'><input type=hidden name=back value=settings>"
                    "<button class=sec>Update agents on all online machines now</button></form>")
    links = verline
    if not st:
        return f"<div class=card><h2>Hub health</h2><p class=muted>Self-check hasn't run yet.</p>{links}</div>"
    checks, t = st
    bad = [(n, c) for n, c in checks.items() if not c["ok"]]
    stale = __import__("time").time() - t > 900
    body = ("".join(f"<div class=alert><span class='badge bad'>problem</span><div class=what><b>{esc(n)}</b>"
                    f"<div class=muted>{esc(c['detail'])}</div></div></div>" for n, c in bad)
            or f"<p><span class='badge ok'>all {len(checks)} checks OK</span> "
               f"<span class=muted>{esc(', '.join(checks))}</span></p>")
    if stale:
        body = "<div class='notice err'>The self-check hasn't run for over 15 minutes: systemctl status selfcheck.timer</div>" + body
    return f"<div class=card><h2>Hub health</h2>{body}{links}</div>"


def healthtest_card():
    """Settings > Hub health: run the real-hub health test and show its last result."""
    import healthtest as HT
    hid = f"<input type=hidden name=csrf value='{CSRF}'><input type=hidden name=back value=settings>"
    run = HT.running()
    res = HT.last()
    form = ("<p><span class=badge>running</span> The test is running. It takes about a minute; this page refreshes by itself.</p>"
            "<script>setTimeout(function(){location.href='/settings?tab=health#healthtest'},6000)</script>" if run else
            f"<form method=post action=/actions/healthtest class=f style='grid-template-columns:auto 1fr'>{hid}"
            "<button>Run health test</button><label class=chk><input type=checkbox name=machines value=1> Also read from one machine "
            "of each kind per customer (read-only: AD report, local administrators)</label></form>")
    h = [f"<div class=card id=healthtest><h2>Health test</h2><p class=muted>Tries every part of the hub against your real customers "
         "and reports anything that doesn't work: every page and tab, alert rules, scheduled jobs, settings files, email "
         "sign-in, GitHub updates and each site's remote management port. It only reads: no emails or pushes are sent, no "
         "settings change and no fixes run. It also runs by itself after each hub update.</p>", form]
    if res:
        when = datetime.fromtimestamp(res["at"], UK)
        stale = res.get("version") != HUB_VERSION
        h.append(f"<p><b>Last run {when:%a %d %b %H:%M}</b> on v{esc(res.get('version', '?'))}{' (before this update)' if stale else ''}, "
                 f"{res.get('secs', 0):.0f}s: <span class='badge {'bad' if res['failed'] else 'ok'}'>{res['failed']} not working</span> "
                 f"<span class='badge {'warn' if res['warned'] else 'ok'}'>{res['warned']} warnings</span> "
                 f"<span class='badge ok'>{res['passed']} OK</span>"
                 + (f" <span class=badge>{res['skipped']} skipped</span>" if res.get("skipped") else "") + "</p>")
        ST = {"fail": ("bad", "not working"), "warn": ("warn", "warning"), "ok": ("ok", "ok"), "skip": ("", "skipped")}
        groups = {}
        for c in res["checks"]:
            groups.setdefault(c["group"], []).append(c)
        for g, cs in groups.items():
            worst = "fail" if any(c["status"] == "fail" for c in cs) else "warn" if any(c["status"] == "warn" for c in cs) else "ok"
            bad = sum(c["status"] in ("fail", "warn") for c in cs)
            def row(c):
                return (f"<tr><td style='width:110px'><span class='badge {ST[c['status']][0]}'>{ST[c['status']][1]}</span></td><td><b>"
                        + (f"<a href='{esc(c['link'])}'>{esc(c['name'])}</a>" if c.get("link") else esc(c["name"]))
                        + f"</b><div class=muted>{esc(c['detail'])}</div></td><td class=muted style='white-space:nowrap;width:60px'>"
                        f"{'' if c.get('secs') is None else str(c['secs']) + ' s'}</td></tr>")
            look = [c for c in cs if c["status"] != "ok"]
            fine = [c for c in cs if c["status"] == "ok"]
            look.sort(key=lambda c: ["fail", "warn", "skip"].index(c["status"]))
            body = (f"<table>{''.join(row(c) for c in look)}</table>" if look else "")
            if fine:
                okt = f"<table>{''.join(row(c) for c in fine)}</table>"
                body += (f"<details><summary class=muted style='cursor:pointer;margin:6px 0'>{len(fine)} OK</summary>{okt}</details>"
                         if look else okt)
            h.append(f"<details class=tool{' open' if worst != 'ok' else ''}><summary><b>{esc(g)}</b> "
                     f"<span class='badge {ST[worst][0]}'>{f'{bad} to look at' if bad else f'all {len(cs)} OK'}</span></summary>"
                     f"{body}</details>")
    else:
        h.append("<p class=muted>Not run yet.</p>")
    h.append("</div>")
    return "".join(h)


def hub_upkeep(q=None):
    import hub_backup
    import hub_upgrade
    hidc = f"<input type=hidden name=csrf value='{CSRF}'><input type=hidden name=back value=hub>"
    # backups
    b = hub_backup.status()
    lo = b.get("last_ok", {})
    last = b.get("last", {})
    bline = (f"<p>Last backup <b>{_since(lo.get('at'))}</b> ({lo.get('size', 0) / 1e6:.1f} MB): <code>{esc(lo.get('file', ''))}</code>"
             + (f"<br>Copy: <code>{esc(lo.get('copy'))}</code>" if lo.get("copy") and not lo.get("offsite") else
                (f"<br>Copy: <code>{esc(lo.get('offsite'))}</code>" if lo.get("offsite") else
                 "<br><span class=muted>Only on the hub itself: set up a copy on another machine under Off-hub safety below.</span>"))
             + "</p>") if lo else "<p class=muted>No backup yet. One runs every night at 02:30.</p>"
    if last and not last.get("ok"):
        bline += f"<div class='notice err'>Last backup problem: {esc(last.get('error', 'failed'))}</div>"
    pve = b.get("proxmox", [])
    prows = ("".join(f"<li><span class='badge {'ok' if c['ok'] else 'bad'}'>{'ok' if c['ok'] else 'problem'}</span> "
                     f"{esc(c['name'])}: <span class=muted>{esc(c['detail'])}</span></li>" for c in pve)
             if pve else "<li class=muted>Not set up: add the Proxmox servers in /etc/alert-assistant/proxmox-backups.json "
                         "(INSTALL-GUIDE Part R) and the hub checks every night that Proxmox backed up the hub and the "
                         "customer containers.</li>")
    backup = f"""<div class=card><h2>Backups</h2>
<p class=muted>Every night the hub saves its own settings, secrets and history (not the metric data). 14 nights are kept.</p>{bline}
<h3>Proxmox backups</h3><ul>{prows}</ul>
<form method=post action=/actions/hub-backup>{hidc}<button class=sec>Back up now</button></form></div>"""
    try:   # hub 2.57.0
        import offsite
        backup += offsite.card(CSRF, esc, _since, b)
    except Exception:
        logging.exception("Off-hub safety card failed")
        backup += "<div class=card id=offsite><h2>Off-hub safety</h2><div class='notice err'>This card failed to load: see journalctl -u monitoring-hub.</div></div>"
    # upgrade
    u = hub_upgrade.status()
    ust = ""
    if u:
        state = u.get("state", "")
        badge = {"done": "ok", "failed": "bad"}.get(state, "warn")
        ust = (f"<p><span class='badge {badge}'>{esc(state)}</span> {esc(u.get('result') or ('Version ' + u.get('version', '')))} "
               f"<span class=muted>{_since(u.get('finished') or u.get('at'))}, by {esc(u.get('user', ''))}</span></p>")
        try:
            with open(hub_upgrade.LOG) as f:
                tail = f.read()[-4000:]
            if tail:
                ust += f"<details><summary class=muted>Upgrade log</summary><pre style='white-space:pre-wrap;font-size:12px'>{esc(tail)}</pre></details>"
        except OSError:
            pass
    upgrade = f"""<div class=card><h2>Install a bundle by hand</h2>{ust}
<details{' open' if u and u.get('state') not in ('done', None) else ''}><summary class=muted>Only needed without the GitHub token: upload a downloaded <code>hub-X.Y.Z.tar.gz</code></summary>
<p>You're on <b>v{HUB_VERSION}</b>. Pick the file and press Upgrade: the hub checks it, backs up its settings, installs it and
restarts (the page comes back in about 20 seconds).</p>
<form method=post action=/actions/hub-upgrade enctype=multipart/form-data onsubmit="return confirm({_js('Upgrade the hub with this file? It restarts itself.')})">
{hidc}<input type=file name=bundle accept=".tar.gz,.tgz,application/gzip" required> <button>Upgrade</button></form></details>
<p class=muted>Agents: Customer &gt; Agents &gt; Agent on the file share puts the new agent on the share and updates every machine.</p></div>"""
    import notify_settings
    pushc = notify_settings.card(CSRF, esc)
    try:   # hub 2.54.0
        import zammad
        pushc += zammad.card(CSRF, esc, customers(), cust_label)
    except Exception:
        logging.exception("Zammad card failed")
        pushc += "<div class=card id=zammad><h2>Zammad help desk</h2><div class='notice err'>This card failed to load: see journalctl -u monitoring-hub.</div></div>"
    # https
    if TLS_ON:
        tl = (f"<p><span class='badge ok'>on</span> Secure address: <code>https://&lt;hub&gt;:{TLS_PORT}</code>"
              + (" (plain http on :8080 now redirects there)." if REDIRECT else ". Plain http on :8080 still works; set HUB_HTTP_REDIRECT=1 to send everyone to https.")
              + "</p><p class=muted>The certificate is the hub's own. To stop the browser warning, install it once on your PC: "
              "<a href=/hub.crt>download hub.crt</a>, open it > Install Certificate > Local Machine > "
              "Trusted Root Certification Authorities. Then set HUB_URL to the https address so email links use it.</p>"
              + f"<p class=muted>Certificate fingerprint (the TITT phone app shows this when you first connect): <code style='word-break:break-all'>{esc(_cert_fp())}</code></p>")
    else:
        tl = "<p><span class='badge warn'>off</span> Run the upgrade (it makes a certificate) and restart the hub.</p>"
    tls = f"<div class=card><h2>Secure connection (HTTPS)</h2>{tl}</div>"
    import webauth
    codes, webauth.FRESH_CODES[:] = list(webauth.FRESH_CODES), []
    import phone_vpn
    try:   # hub 2.62.0
        import logs
        logc = logs.card(CSRF, esc, customers(), cust_label, TLS_CERT, TLS_ON)
    except Exception:
        logging.exception("Logs card failed")
        logc = "<div class=card id=logs><h2>Logs and dashboards</h2><div class='notice err'>This card failed to load: see journalctl -u monitoring-hub.</div></div>"
    return (pushc + github_card(hidc) + backup + logc + webauth.settings_card(CSRF, USER, codes) + tls
            + phone_vpn.card(CSRF, esc, (q or {}).get("phone", "")) + upgrade)


def github_card(hidc):
    import github_update as G
    c = G.conf()
    repo = c.get("repo", G.DEFAULT_REPO)
    if not G.configured():
        return f"""<div class=card><h2>Updates from GitHub</h2>
<p>New versions are published as releases in <b>{esc(repo)}</b>. Give the hub a read-only token and it checks for updates itself,
and installs one with a single click.</p>
<ol class=muted><li>On GitHub: your picture > Settings > Developer settings > Personal access tokens > <b>Fine-grained tokens</b> > Generate new token.</li>
<li>Repository access: <b>Only select repositories</b> > {esc(repo)}. Permissions: <b>Contents: Read-only</b>. Expiry: up to a year.</li>
<li>Paste it below. It's saved on the hub only (never shown again, logged or emailed).</li></ol>
<form method=post action=/actions/github-settings style='display:flex;gap:8px;flex-wrap:wrap'>{hidc}<input name=repo class=fxi value='{esc(repo)}' aria-label='Repository' style='flex:1 1 220px;max-width:300px'>
<input name=token type=password class=fxi placeholder='github_pat_...' aria-label='Token' autocomplete=off required style='flex:2 1 260px'> <button>Save</button></form></div>"""
    info, err = {}, ""
    try:
        info = G.check()
    except G.UpdateError as e:
        err, info = str(e), G.cached()
    newer = G.newer_available(HUB_VERSION)
    if newer:
        line = (f"<p><span class='badge warn'>update available</span> <b>v{esc(newer)}</b> is out (you're on v{HUB_VERSION}).</p>"
                + (f"<details><summary class=muted>What's new</summary><pre style='white-space:pre-wrap;font-size:12px'>{esc(info.get('notes', ''))}</pre></details>" if info.get("notes") else "")
                + f"""<form method=post action=/actions/github-update onsubmit="return confirm({_js(f'Update the hub to v{newer}? It backs up its settings, installs and restarts (about 20 seconds).')})">{hidc}<button>Update now</button></form>""")
    elif info.get("version"):
        line = (f"<p><span class='badge ok'>up to date</span> Latest release is v{esc(info.get('version'))}.</p>" if not err else
                f"<p><span class=badge>not sure</span> GitHub couldn't be reached just now; the last answer said v{esc(info.get('version'))} was the latest.</p>")
    else:
        line = ""
    if err:
        line += f"<div class='notice err'>{esc(err)}</div>"
    agent = info.get("agent_asset")
    aline = (f"<p class=muted>Agent: <a href=/github/agent.zip>download {esc(agent['name'])}</a>, unzip it into the customer's agent share "
             f"(keep the folders), then Customer > Agents > Update agents on all.</p>") if agent else ""
    return f"""<div class=card><h2>Updates from GitHub</h2>
<p class=muted>Checks <b>{esc(repo)}</b> for new releases (at most hourly, when this page opens). Last check {_since(info.get('checked'))}.</p>{line}{aline}
<form method=post action=/actions/github-check style='display:inline'>{hidc}<button class=sec>Check now</button></form>
<details style='margin-top:8px'><summary class=muted>Change repository or token</summary>
<form method=post action=/actions/github-settings>{hidc}<input name=repo class=fxi value='{esc(repo)}' style='max-width:240px'>
<input name=token type=password class=fxi placeholder='new token (leave empty to keep)' autocomplete=off> <button>Save</button></form></details></div>"""


def settings_page(q, msg="", prom_ui=""):
    tab = q.get("tab", "autoheal")
    if tab not in dict(SET_TABS):
        tab = "autoheal"
    h = ["<h1>Settings</h1><p class=sub>How the hub behaves, and the hub itself.</p>",
         subtabs("/settings?x=1", SET_TABS, tab), notice(msg)]
    if tab == "autoheal":
        h.append(demote(autoheal_page()))
    elif tab == "ignored":
        h.append(demote(silences_page()))
        try:
            ms = {(l.get("customer"), l.get("instance")) for l, _ in _safe_prom('up{job=~"windows|linux|pve"}')}
            h.append(expected_off.settings_card(CSRF, [m for m in ms if m[0] and m[1]]))
        except Exception:
            logging.exception("switched-off card failed")
    elif tab == "customers":
        import onboard
        from urllib.parse import quote as _q
        cl = customers()
        UPQ = 'up{{customer="{c}"}}'
        if cl:
            h.append("<div class=card><h2>Your customers</h2><table><tr><th>Customer</th><th>Machines</th><th></th></tr>" + "".join(
                f"<tr><td><b>{esc(cust_label(c))}</b> <span class=muted>({esc(c)})</span></td>"
                f"<td>{len(_safe_prom(UPQ.format(c=c)))}</td>"
                f"<td><a href='/customer?c={_q(c)}&tab=agents'>Agents</a> · <a href='/?c={_q(c)}'>Overview</a></td></tr>" for c in cl)
                + "</table><p class=muted>Display names come from CUSTOMER_NAMES in /etc/alert-assistant/config.env (e.g. bwl=Brightwell Ltd).</p></div>")
        h.append(onboard.page(CSRF, cl))
    elif tab == "health":
        try:
            import setup_check
            h.append(setup_check.card(sys.modules["investigate_web"]))
        except Exception:
            logging.exception("set-up checklist failed")
        h.append(hub_health())
        h.append(healthtest_card())
        try:
            import snapshot
            h.append(snapshot.card(CSRF, esc))
        except Exception:
            logging.exception("test snapshot card failed")
    elif tab == "hub":
        h.append(hub_upkeep(q))
    else:
        h.append(demote(quick_links(prom_ui)))
    return "".join(h)


# names from the other page modules, imported last so the modules can use each other's functions
from web_core import (  # noqa: E402
    AUTOHEAL_TITLES, CSRF, REDIRECT, SET_TABS, TLS_CERT, TLS_ON, TLS_PORT,
    UK, USER, _cert_fp, _js, _safe_prom, _since,
    cust_label, customers, demote, form, notice, quick_links,
    subtabs,
)
from web_actions import (  # noqa: E402
    silences_page,
)
