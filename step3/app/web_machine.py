"""Machines: the list, a machine's page and its Health / Fix it / Users & access / Activity tabs.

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


def machine_list(tab, find=""):
    from urllib.parse import quote
    ms = resolve_machine(find) if find else machines_cached()
    up = _by_machine('up{job="windows"}')
    try:
        _up = prom('up{job="windows"}')
        roles = {(l.get("customer"), l.get("instance")): l.get("role", "") for l, _ in _up}
        sites = {(l.get("customer"), l.get("instance")): l.get("site", "") for l, _ in _up}
    except Exception:
        roles, sites = {}, {}
    sev = MachineMap()
    for l, _, _ in _active_alerts():
        k = (l.get("customer"), l.get("instance", "").split(":")[0])
        sev[k] = "bad" if l.get("severity") == "critical" or sev.get(k) == "bad" else "warn"
    h = ["<h1>Machines</h1>",
         f"<p class=sub>{'No machine matches ' + esc(repr(find)) + '. ' if find and not ms else ''}"
         "Pick a machine to check it, fix it, manage its users or see what's been done to it.</p>"]
    if not find:
        try:
            import stopped
            h.append(stopped.card(None, cust_label))
        except Exception:
            logging.exception("stopped-checking card failed")
    import web_linux
    t = find.strip().lower()
    lin_all = web_linux.hosts()
    ms = [m for m in ms if (m[0], m[1]) not in {(c, i) for c, i, _ in lin_all}]
    lin = [(c, i, k) for c, i, k in lin_all if not t or t in i.lower()]
    if lin:
        lup = _by_machine('up{job="linux"}')
    if find and lin and not ms:      # the "no machine matches" line was written before the Linux hosts were looked at
        h[1] = "<p class=sub>Pick a machine to check it, fix it, manage its users or see what's been done to it.</p>"
    for cust in sorted({c for c, _ in ms} | {c for c, _, _ in lin}):
        h.append(f"<div class=card><h2>{esc(cust_label(cust))}</h2><div class=mlist>")
        order = lambda m: ({"hyperv-host": 0, "workstation": 2}.get(roles.get(m, ""), 1), m[1])
        for c, i in sorted((m for m in ms if m[0] == cust), key=order):
            down = up.get((c, i)) != 1
            off_ok = down and expected_off.is_set(c, i)
            s = "" if off_ok else "bad" if down else sev.get((c, i.split(":")[0]), "ok")
            word = "switched off" if off_ok else "offline" if down else {"bad": "critical", "warn": "alert", "ok": "healthy"}[s]
            h.append(f"<a class=mrow href='/machine?m={quote(c + '|' + i)}&tab={esc(tab)}'><b>{esc(i.split(':')[0])}</b>"
                     f"<span class=muted>{esc(ROLE_NAME.get(roles.get((c, i), ''), ''))}{' · ' + esc(sites[(c, i)].title()) if sites.get((c, i)) else ''}</span>"
                     f"<span class='badge {s}'>{word}</span></a>")
        for c, i, kind in (x for x in lin if x[0] == cust):      # hub 2.65.0: Proxmox and Linux hosts
            down = lup.get((c, i)) != 1
            off_ok = down and expected_off.is_set(c, i)
            s = "" if off_ok else "bad" if down else sev.get((c, i.split(":")[0]), "ok")
            word = "switched off" if off_ok else "offline" if down else {"bad": "critical", "warn": "alert", "ok": "healthy"}[s]
            h.append(f"<a class=mrow href='/machine?m={quote(c + '|' + i)}&tab={'logs' if tab == 'logs' else 'health'}'><b>{esc(i.split(':')[0])}</b>"
                     f"<span class=muted>{esc(kind)}</span><span class='badge {s}'>{word}</span></a>")
        h.append("</div></div>")
    return "".join(h)


def machine_page(q, msg=""):
    import actions as A
    from urllib.parse import quote
    tab = q.get("tab", "health")
    if tab not in dict(MACHINE_TABS):
        tab = "health"
    sel = q.get("m", "")
    if "|" not in sel:
        found = resolve_machine(q["find"]) if q.get("find") else []
        if len(found) != 1:
            return notice(msg) + machine_list(tab, q.get("find", ""))
        sel = f"{found[0][0]}|{found[0][1]}"
    cust, inst = sel.split("|", 1)
    name = inst.split(":")[0]
    role = A.role(cust, inst)
    if role is None:
        import web_linux     # hub 2.65.0: Proxmox and Linux hosts have a page too
        kind = web_linux.find(cust, inst)
        if kind:
            return web_linux.page(q, cust, inst, kind, msg)
        try:
            import stopped
            lost = stopped.notice(cust, inst)
        except Exception:
            lost = ""
        return (lost or f"<div class='notice err'>{esc(inst)} isn't reporting to the hub.</div>") + machine_list(tab)
    up = _by_machine(f'up{{customer="{cust}",instance="{inst}",job="windows"}}')
    down = up.get((cust, inst)) != 1
    mine = [(l, a, s) for l, a, s in _active_alerts() if same_machine(l, cust, inst)]
    hid = f"<input type=hidden name=m value='{esc(sel)}'><input type=hidden name=csrf value='{CSRF}'>"
    qs = quote(sel)
    rd = _rustdesk_id(cust, inst)
    st = (expected_off.badge(cust, inst) if down else
          f"<span class='badge {'bad' if any(l.get('severity') == 'critical' for l, _, _ in mine) else 'warn'}'>"
          f"{len(mine)} alert{'s' if len(mine) != 1 else ''}</span>" if mine else "<span class='badge ok'>healthy</span>")
    btns = []
    if down:
        btns.append(f"<form method=post action=/actions/fix>{hid}<input type=hidden name=fix value=wake>"
                    f"<input type=hidden name=back value={tab}><button>Wake up</button></form>")
    else:
        if rd:
            btns.append(f"<a class=btn href='rustdesk://{rd}' title='Opens RustDesk on this computer (ID {rd})'>Remote control</a>")
        btns.append(f"<a class='btn sec' href='/machine?m={qs}&tab=health&live=1&ai=1'>Live check</a>")
        btns.append(f"<a class='btn sec' href='/machine?m={qs}&tab=fix#restart'>Restart</a>")
    h = [f"<div class=mhead><div><h1>{esc(name)}</h1><div class=tags style='margin-top:4px'>{st}"
         f"<span class=badge>{esc(ROLE_NAME.get(role, role))}</span><span class=badge>{esc(cust_label(cust))}</span>"
         + "".join(f"<span class=badge>{esc(l.get('site', '').title())}</span>" for l, _ in _safe_prom(f'up{{customer="{cust}",instance="{inst}",job="windows"}}') if l.get("site"))
         + ("" if rd or down else "<span class=badge title='Appears once the machine runs agent 1.0.0+ with RustDesk installed'>no RustDesk ID yet</span>")
         + _off_tag(cust, inst, down, qs)
         + f"</div></div><div class=btns>{''.join(btns)}</div></div>"]
    try:   # hub 2.54.0: open Zammad tickets for this machine
        import zammad
        h.append(zammad.machine_line(cust, inst, esc))
    except Exception:
        logging.exception("tickets line failed")
    if mine:
        h.append("<div class=card style='padding:6px 18px'>" + "".join(
            f"<div class=alert><span class='badge {'bad' if l.get('severity') == 'critical' else 'warn'}'>{esc(l.get('severity', 'warning'))}</span>"
            f"<div class=what><b>{esc(l.get('alertname'))}</b>{_again(a)}<div class=muted>{esc(a.get('summary') or a.get('description') or '')}</div>"
            f"<div class=links style='margin-top:4px'>{alert_links(l)}</div></div><span class=when title='{esc(_when_tip(a, s))}'>{esc(_ago(since_of(a, s)))}</span></div>"
            for l, a, s in mine) + "</div>")
    try:   # say when a fresh start is hiding older alerts, so an emptier page isn't a mystery
        import freshstart
        F = freshstart.Fresh()
        ft = F.since(cust, inst)
        if ft and ft > time.time() - freshstart.MONTH:
            older = F.apply([(l, a, s) for l, a, s in _active_alerts(fresh=False) if same_machine(l, cust, inst)])[1]
            n = sum(len(v) for v in older.values())
            h.append(f"<p class=muted>Started fresh {datetime.fromtimestamp(ft, UK):%d %b %H:%M}"
                     + (f": {n} alert{'s' if n != 1 else ''} from before {'are' if n != 1 else 'is'} left out ({esc(', '.join(sorted(set().union(*older.values()))))})" if n else "")
                     + f". <a href='/machine?m={qs}&tab=fix#fx-fresh-start-undo'>Undo</a></p>")
    except Exception:
        logging.exception("fresh start note failed")
    h.append(subtabs(f"/machine?m={qs}", MACHINE_TABS, tab))
    h.append(notice(msg))
    try:   # a problem in one tab (e.g. no remote access for this customer) keeps the machine's header and tabs
        if tab == "health":
            h.append(health_tab(q, sel, cust, inst, down))
        elif tab == "fix" and q.get("only") == "off":
            pass        # just the switched-off setting (from an Overview card or the app)
        elif tab == "fix":
            h.append(fix_tab(q, sel, cust, inst, role, hid))
        elif tab == "perf":      # hub 2.60.0
            from web_perf import perf_tab
            h.append(perf_tab(q, sel, cust, inst, CSRF, down))
        elif tab == "space":
            from web_space import space_tab
            h.append(space_tab(q, sel, cust, inst, hid, down))
        elif tab == "logs":      # hub 2.62.0
            import logs
            h.append(logs.logs_tab(q, sel, cust, inst, esc))
        elif tab == "access":
            import local_admins
            h.append(demote(local_admins.page(cust, inst, sel, CSRF, "")))
        else:
            h.append(activity(inst))
    except A.ActionError as e:
        h.append(f"<div class='notice err'>{esc(e)}</div>")
    if tab == "fix":    # hub 2.52.0; outside the try so it works without an admin account for fixes
        try:
            vms = expected_off.guests_table(cust, inst, CSRF, "fix")
        except Exception:
            logging.exception("hyper-v guests table failed")
            vms = ""
        h.append(f"<div class=card id=switched-off><h3 style='margin-top:0'>Switched off on purpose</h3>"
                 f"<p class=muted>{esc(expected_off.CARD_TEXT)}</p>{expected_off.form(cust, inst, hid)}{vms}</div>")
    return "".join(h)


def glance_card(cust, inst, down):
    """Machine > Health, top (hub 2.35.0): the state of the machine at a glance."""
    from urllib.parse import quote
    s = f'customer="{cust}",instance="{inst}"'
    one = lambda q: _first_val(q)
    tiles = []
    if not down:
        busy = f'(100 - avg(rate(windows_cpu_time_seconds_total{{{s},mode="idle"}}[5m])) * 100)'
        cpu, cpu24 = one(busy), one(f"avg_over_time({busy}[24h:10m])")
        tiles.append(_kpi("CPU", "-" if cpu is None else f"{cpu:.0f}%", "" if cpu24 is None else f"24h average {cpu24:.0f}%",
                          "" if cpu is None else tone(cpu, *T_CPU)))
        mem = one(f"100 - 100 * windows_memory_available_bytes{{{s}}} / on (customer, instance) windows_memory_physical_total_bytes{{{s}}}")
        ram = one(f"windows_memory_physical_total_bytes{{{s}}} / 1e9")
        pf = one(PAGEFILE.replace("windows_pagefile_free_bytes", f"windows_pagefile_free_bytes{{{s}}}")
                 .replace("windows_pagefile_limit_bytes", f"windows_pagefile_limit_bytes{{{s}}}"))
        msub = ", ".join(x for x in ("" if ram is None else f"of {ram:.0f} GB",
                                     "" if pf is None else f"page file {pf:.0f}% full") if x)
        mt = "" if mem is None else tone(mem, *T_MEM)
        if pf is not None and tone(pf, *T_PAGE) and not mt:
            mt = tone(pf, *T_PAGE)          # short of memory shows in the page file even when RAM looks fine
        tiles.append(_kpi("Memory used", "-" if mem is None else f"{mem:.0f}%", msub, mt))
    disk = None
    try:
        rows = prom(f"100 * (1 - windows_logical_disk_free_bytes{{{s},{HV}}} / windows_logical_disk_size_bytes{{{s},{HV}}})")
        if rows:
            disk = max(rows, key=lambda r: r[1])
    except Exception:
        pass
    if disk:
        vol = disk[0].get("volume", "")
        free = one(f'windows_logical_disk_free_bytes{{{s},volume="{vol}"}} / 1e9')
        days = one(f'windows_logical_disk_free_bytes{{{s},volume="{vol}"}} / -deriv(windows_logical_disk_free_bytes{{{s},volume="{vol}"}}[7d]) / 86400 > 0')
        sub = f"{esc(vol)} {free:.0f} GB free" if free is not None else esc(vol)
        if days is not None and days < 60:
            sub += f", full in about {days:.0f} days"
        tiles.append(_kpi("Fullest disk", f"{disk[1]:.0f}%", sub, tone(disk[1], *T_DISK)))
    upd = one(f"(time() - windows_system_boot_time_timestamp{{{s}}}) / 86400")
    rb = one(f"monitoring_reboot_pending{{{s}}}") == 1
    if upd is not None and not down:
        tiles.append(_kpi("Up for", f"{upd:.0f} day{'s' if round(upd) != 1 else ''}" if upd >= 1 else f"{upd * 24:.0f} h",
                          "restart needed" if rb else "", "warn" if rb or upd > 30 else ""))
    try:
        titles = [l.get("title", "") for l, _ in prom(REAL_UPDATES.replace("windows_update_pending_info", f"windows_update_pending_info{{{s}}}", 1))]
        titles = list(dict.fromkeys(t for t in titles if not DEFS_RE.search(t)))
        # "up to date" only with evidence: Windows Update must have searched successfully in the last 7 days
        searched = one(f"max(windows_update_last_search_success_timestamp_seconds{{{s}}})")
        age = (time.time() - searched) / 86400 if searched else None
        if down:
            tiles.append(_kpi("Updates waiting", "-", "offline, so not known"))
        elif not titles and (age is None or age > 7):
            tiles.append(_kpi("Updates waiting", "?", "Windows Update hasn't checked " + (
                f"for {age:.0f} days" if age is not None else "yet (or the agent doesn't report it)") + ", so this can't say",
                "warn"))
        else:
            tiles.append(_kpi("Updates waiting", str(len(titles)),
                              esc(short_update(titles[0])) if len(titles) == 1 else
                              (f"up to date (checked {_ago(iso_utc(searched))})" if not titles else ""),
                              "warn" if titles else "ok"))
    except Exception:
        pass
    if not down:
        t = one(f"max(monitoring_cpu_temperature_celsius{{{s}}}) or max(windows_thermalzone_temperature_celsius{{{s}}})")
        if t is not None:
            tiles.append(_kpi("CPU temperature", f"{t:.0f}&deg;C", "worth a look above 80" if t >= 80 else "",
                              "bad" if t >= 90 else "warn" if t >= 80 else ""))
        try:
            import power
            w = _first_val(power.pc_watts(cust, inst))
            if w is not None:
                tiles.append(_kpi("Power", f"{w:.0f} W", "estimate"))
        except Exception:
            pass
    facts = []
    try:
        info = prom(f"windows_os_info{{{s}}}")
        if info:
            facts.append(esc(os_name(info[0][0])) + (f" (build {esc(info[0][0].get('build_number'))})" if info[0][0].get("build_number") else ""))
    except Exception:
        pass
    cores = one(f'count(windows_cpu_time_seconds_total{{{s},mode="idle"}})')
    if cores:
        facts.append(f"{cores:.0f} CPU threads")
    try:
        av = [l.get("version", "") for l, _ in prom(agent_version_q(s))]
        if av:
            facts.append(f"agent v{esc(av[0])}" + ("" if av[0] == AGENT_VERSION else " <span class='badge warn'>update due</span>"))
    except Exception:
        pass
    try:
        import sophos
        sm = sophos.machine(cust, inst)
        if sm:
            facts.append(f"Sophos <span class='badge {({'good': 'ok', 'bad': 'bad'}.get(sm['health'], 'warn'))}'>{esc(sm['health'])}</span>")
    except Exception:
        pass
    off = ("<p class=muted>" + ("Switched off (on purpose)" if expected_off.is_set(cust, inst) else
                                "Offline (<a href='/machine?m=" + quote(cust + "|" + inst) + "&tab=fix#switched-off'>is it switched off on purpose?</a>)")
           + ": showing what the hub last knew.</p>") if down else ""
    return (off + (f"<div class=kpis>{''.join(tiles)}</div>" if tiles else "")
            + (f"<p class=muted style='margin:-6px 0 14px'>{' &middot; '.join(facts)}</p>" if facts else ""))


def attention_cards(cust, inst):
    """Cards that only appear when there's something to look at, so a healthy machine stays short."""
    import pcdiag
    h, clear = [], []
    try:
        import repeats
        c = repeats.card(cust, inst, "This keeps happening")
        (h.append(c) if c else clear.append("no repeating alerts"))
    except Exception:
        logging.exception("repeats card failed")
    try:
        d = pcdiag.drift_list(cust, CSRF, inst, "health")
        if "Nothing unusual" in d[:80]:
            clear.append("nothing unusual compared with its normal")
        else:
            h.append("<div class=card><h2>Changes from normal</h2>" + d + "</div>")
    except Exception:
        logging.exception("drift card failed")
    try:   # hub 2.64.0: the same verdict as the Disk health check and the disk alerts
        import disk_health
        import fixes
        c = disk_health.card(prom, cust, inst, esc, lambda f, p: fixes.sign({'c': cust, 'm': inst, 'f': f, 'p': p}, days=1))
        (h.append(c) if c else None)
    except Exception:
        logging.exception("disk health card failed")
    for f, ok in ((pcdiag.crash_card, "no crashes in 30 days"), (pcdiag.wear_card, "")):
        try:
            c = f(cust, inst)
            (h.append(c) if c else (clear.append(ok) if ok else None))
        except Exception:
            logging.exception("%s failed", f.__name__)
    return h, clear


def investigate_card(q, sel, cust, inst):
    """Live check, look back and what changed: one card, each tool folded until opened."""
    qs = esc(sel)
    wins = "".join(f'<option {"selected" if q.get("w", "1h") == w else ""}>{w}</option>' for w in WINDOWS)
    now = datetime.now(UK).strftime("%Y-%m-%dT%H:00")
    hours = q.get("hours", "48") if q.get("hours", "48") in ("6", "24", "48", "168") else "48"
    opts = "".join(f"<option value={v} {'selected' if v == hours else ''}>{t}</option>"
                   for v, t in (("6", "6 hours"), ("24", "24 hours"), ("48", "48 hours"), ("168", "7 days")))
    op = lambda k: " open" if k else ""
    return f"""<div class=card id=investigate><h2>Investigate a problem</h2>
<details class=tool{op(q.get("live") == "1")}><summary><b>Live check</b> <span class=muted>what's wrong right now, in plain English</span></summary>
<p class=muted>Busiest processes, disk and memory pressure, services, errors, recent changes, network and logons. Read-only.
For "it's slow" complaints, watch it for 60 seconds while it's being slow.</p>
<form class=f method=get action=/machine><input type=hidden name=m value="{qs}"><input type=hidden name=tab value=health><input type=hidden name=live value=1>
<label class=fl>Question (optional)<input name=q value="{esc(q.get('q', ''))}" placeholder="e.g. why are users saying it's slow?"></label>
<label class=fl>Watch for<select name=s><option value=3 {"" if q.get("s") == "60" else "selected"}>a quick look (about 30 s)</option>
<option value=60 {"selected" if q.get("s") == "60" else ""}>60 seconds: why is it slow? (about 90 s)</option></select></label>
<label class=chk><input type=checkbox name=ai value=1 checked> AI review</label><button>Run live check</button></form></details>
<details class=tool{op(q.get("changes") == "1")}><summary><b>What changed?</b> <span class=muted>before a problem started</span></summary>
<p class=muted>Updates, software, drivers, services, restarts, scheduled tasks, antivirus detections, account changes,
programs run for the first time, and what the hub did. Read-only, about 20 seconds.</p>
<form class=f method=get action=/machine><input type=hidden name=m value="{qs}"><input type=hidden name=tab value=health><input type=hidden name=changes value=1>
<label class=fl>In the<select name=hours>{opts}</select></label>
<label class=fl>before (UK time, empty = now)<input type="datetime-local" name="until" value="{esc(q.get('until', ''))}"></label>
<button class=sec>Show changes</button></form></details>
<details class=tool{op(bool(q.get("t")))}><summary><b>Look back</b> <span class=muted>what used the CPU, memory, disk and network at a past time</span></summary>
<form class=f method=get action=/machine><input type=hidden name=m value="{qs}"><input type=hidden name=tab value=health>
<label class=fl>From (UK time)<input type="datetime-local" name="t" value="{esc(q.get('t', now))}"></label>
<label class=fl>For<select name="w">{wins}</select></label>
<label class=chk><input type="checkbox" name="ai" value="1" {"checked" if q.get("ai", "1") == "1" else ""}> AI analysis</label>
<button class=sec>Look back</button></form></details>{_nettest_card(q, cust, inst)}</div>"""


def _nettest_card(q, cust, inst):
    """hub 2.67.0: Test the network from this PC (nettest.py), with where it is plugged in (sitemap.py)."""
    try:
        import nettest
        import web_network
        return nettest.card(cust, inst, CSRF, esc, q.get("nettest") == "1", web_network.machine_port_line(cust, inst))
    except Exception:
        logging.exception("network test card failed")
        return ""


def health_tab(q, sel, cust, inst, down=False):
    """Hub 2.35.0 layout: at a glance, then anything that needs a look, then the investigate tools (their results
    right under them), then background detail (startup times, power, Sophos)."""
    import pcdiag
    h = [glance_card(cust, inst, down)]
    att, clear = attention_cards(cust, inst)
    h += att
    h.append(investigate_card(q, sel, cust, inst))
    if q.get("live") == "1":
        h.append(live_page(q))
    if q.get("changes") == "1":
        try:
            hours = q.get("hours", "48") if q.get("hours", "48") in ("6", "24", "48", "168") else "48"
            until = q.get("until", "")[:16]
            rows, src = pcdiag.changes_src(cust, inst, int(hours), until, from_pc=q.get("src") == "pc")
            from urllib.parse import quote
            again = f"/machine?m={quote(sel)}&tab=health&changes=1&hours={hours}&until={quote(until)}&src=pc"
            h.append(pcdiag.render_changes(rows, hours, until, src, again))
        except Exception as e:
            h.append(f"<div class='notice err'>Couldn't read the changes: {esc(e)}</div>")
    if q.get("t"):
        h.append(result_page({**q, "m": sel}))
    import power
    for f in (pcdiag.startup_card, power.machine_card):
        try:
            h.append(f(cust, inst))
        except Exception:
            logging.exception("%s failed", f.__name__)
    try:
        import sophos
        sm = sophos.machine(cust, inst)
    except Exception:
        sm = None
    if sm:
        tone_ = {"good": "ok", "bad": "bad"}.get(sm["health"], "warn")
        al = "".join(f"<li><span class='badge {'bad' if a['severity'] == 'high' else 'warn'}'>{esc(a['severity'])}</span> "
                     f"{esc(a['description'][:200])} <span class=muted>{esc(uk_text(a.get('raised')) or a.get('raised', ''))}</span></li>" for a in sm["alerts"][:8])
        h.append(f"""<div class=card><h2>Sophos</h2><p><span class='badge {tone_}'>{esc(sm['health'])}</span>
Threats: {esc(sm['threats'] or '-')} &middot; Services: {esc(sm['services'] or '-')} &middot; Tamper protection:
{'<b>on</b>' if sm.get('tamper') else "<span class='badge warn'>off</span>"} &middot; Last seen {esc(uk_text(sm.get('last_seen')) or (sm.get('last_seen') or '')[:16].replace('T', ' '))}</p>
{('<p>Stopped: ' + esc(', '.join(sm['stopped'])) + '</p>') if sm['stopped'] else ''}{('<ul>' + al + '</ul>') if al else ''}
<p class=muted>From Sophos Central, {_since(sm.get('at'))}.</p></div>""")
    if clear:
        h.append(f"<p class=muted style='margin-top:4px'>All clear: {esc(', '.join(clear))}.</p>")
    return "".join(h)


def fix_row(hid, fix, button, extra="", confirm=None, title=None, desc=None, back="fix"):
    import fixes
    t = title or fixes.FIXES[fix][0].split(" {")[0].split(" '{")[0]
    d = desc or _first(fixes.FIXES[fix][1])
    oc = f' onsubmit="return confirm({_js(confirm)})"' if confirm else ""
    return (f"<form class=fx id=fx-{fix} method=post action=/actions/fix{oc}>{hid}<input type=hidden name=back value={back}>"
            f"<input type=hidden name=fix value={fix}><div class=fxt><b>{esc(t)}</b><div class=muted>{esc(d)}</div></div>"
            f"{extra}<button class=sec>{esc(button)}</button></form>")


def wg_rows(cust, inst, hid):
    import wgvpn
    from urllib.parse import quote
    rec = wgvpn.laptops(cust).get(inst)
    link = f"<a href='/customer?c={quote(cust)}&tab=remote#wgvpn'>Customer &gt; Remote access &gt; Laptop VPN</a>"
    if not wgvpn.ready(cust):
        return f"<p class=muted>First save the main router's WireGuard key under {link}.</p>"
    if rec:
        status = (f"<p>Set up: VPN address <b>{esc(rec['ip'])}</b> &nbsp;"
                  + ("<span class='badge ok'>on the main router</span>" if rec.get("router") else
                     f"<span class='badge warn'>not on the main router yet</span> <span class=muted>(details under {link})</span>") + "</p>")
    else:
        status = "<p class=muted>Not set up on this laptop yet.</p>"
    return (status + fix_row(hid, "wg-setup", "Set up again" if rec else "Set up", title="Set up the always-on VPN")
            + (fix_row(hid, "wg-remove", "Remove", confirm="Remove the VPN from this laptop? It won't be able to reach the office from outside until it's set up again.") if rec else ""))


def rustdesk_rows(cust, inst, hid):
    """Everything RustDesk on one card: status, then one button that installs and configures it."""
    from urllib.parse import quote
    import rustdesk
    st = rustdesk.settings(cust)
    rid = _rustdesk_id(cust, inst)
    link = f"<a href='/customer?c={quote(cust)}&tab=remote#rustdesk'>Customer &gt; Remote access &gt; RustDesk</a>"
    if rid:
        status = f"<p>Installed, ID <b>{esc(rid)}</b> &nbsp;<a class=badge href='rustdesk://{esc(rid)}'>Remote control</a></p>"
    else:
        status = "<p class=muted>RustDesk isn't installed on this machine (or hasn't reported its ID yet).</p>"
    ready = st["config"] and st["password"]
    desc = ("Installs RustDesk if it's missing, points it at your RustDesk server and sets the permanent password." if ready else
            f"Installs RustDesk if it's missing. To also point it at your server and set the permanent password, save them first under {link}.")
    btn = "Set up again" if rid else "Install and set up"
    return status + (f"<form class=fx method=post action=/actions/fix>{hid}<input type=hidden name=back value=fix>"
                     f"<input type=hidden name=fix value=rustdesk-setup><div class=fxt><b>{'Apply server and password' if rid else 'Install RustDesk'}</b>"
                     f"<div class=muted>{desc}</div></div><button class=sec>{btn}</button></form>")


FW_FORM_JS = ("<script>(function(){var f=document.getElementById('fwadd');if(!f)return;function s(){var k=f.kind.value,r=f.remote.value;"
              "f.querySelectorAll('[data-k]').forEach(function(e){e.style.display=e.getAttribute('data-k').split(' ').indexOf(k)<0?'none':''});"
              "f.querySelector('[data-r]').style.display=r==='list'?'':'none'}f.kind.onchange=s;f.remote.onchange=s;s()})();</script>")


def firewall_form(hid, back, target="this PC", action="/actions/fix", extra="", heading=True):
    """The 'Add a firewall exception' form, for one machine (Fix it tab) or every PC (Customer > All PCs)."""
    return ('<h4 style="margin-bottom:0">Add an exception</h4>' if heading else "") + f"""<p class=muted style="margin:4px 0 0">For a program, the port(s) are optional:
leave them empty to let it use any port.</p><form id=fwadd class=f method=post action={action} style="margin-top:12px">{hid}<input type=hidden name=back value={back}>
<input type=hidden name=fix value=firewall-add>
<label class=fl>Name<input name=rule required maxlength=60 placeholder="e.g. Sage accounts"></label>
<label class=fl>Allow<select name=kind><option value=program>A program</option><option value=port>Port(s)</option><option value=ping>Ping (so it answers ping)</option></select></label>
<label class=fl data-k=program>Program's full path<input name=exe placeholder="C:\\Program Files\\App\\app.exe"></label>
<label class=fl data-k="port program">Port(s)<input name=ports placeholder="e.g. 443 or 8000-8010"></label>
<label class=fl data-k="port program">Protocol<select name=protocol><option value=tcp>TCP</option><option value=udp>UDP</option><option value=both>TCP and UDP</option></select></label>
<label class=fl>Connections<select name=direction><option value=in>Coming in to {esc(target)}</option><option value=out>Going out (only if outgoing is blocked)</option></select></label>
<label class=fl>From<select name=remote><option value=local>This PC's own network</option><option value=list>Only these addresses</option><option value=any>Anywhere</option></select></label>
<label class=fl data-r=1>Addresses<input name=addresses placeholder="192.168.70.20, 192.168.70.0/24"></label>
<label class=fl>On<select name=profiles><option value=dp>Office and home networks</option><option value=all>All networks, public Wi-Fi too</option><option value=d>The domain network only</option></select></label>
<label class=fl>Why (optional)<input name=why maxlength=200 placeholder="kept on the rule"></label>
{extra}<button>Add exception</button></form>{FW_FORM_JS}"""


def firewall_rows(q, sel, cust, inst, hid, name):
    """Machine > Fix it > Firewall (hub 2.70.0): the hub's exceptions, apps Windows blocked, add/remove."""
    from urllib.parse import quote
    import firewall
    rows = []
    sm = "min-height:30px;padding:3px 10px;font-size:13px"

    def rm_btn(short):
        conf = f"Remove the firewall exception '{short}' from {name}?"
        return (f"<form method=post action=/actions/fix style='display:inline' onsubmit=\"return confirm({_js(conf)})\">{hid}"
                f"<input type=hidden name=back value=firewall><input type=hidden name=fix value=firewall-remove>"
                f"<input type=hidden name=rule value='{esc(short)}'><button class=sec style='{sm}'>Remove</button></form>")

    def what(r):
        if r.get("program") and r["program"] != "Any":
            w = r["program"].split("\\")[-1]
            return w + (f" ({r['proto']} {r['lport']})" if r.get("lport") not in ("", "Any") else "")
        if r.get("proto", "").startswith("ICMP"):
            return "ping (" + r["proto"] + ")"
        port = r.get("lport") if r.get("dir") == "Inbound" else r.get("rport")
        return f"{r.get('proto', '')} {port}".strip()

    def frm(r):
        a = r.get("remote", "")
        return {"Any": "anywhere", "LocalSubnet": "own network"}.get(a, a.replace("LocalSubnet", "own network"))

    if q.get("fw"):
        try:
            d = firewall.list_rules(cust, inst)
        except Exception as e:
            d = None
            rows.append(f"<p class=err>Couldn't read the firewall on {esc(name)}: {esc(e)}</p>")
        if d is not None:
            ign = [p["name"] for p in d["profiles"] if p.get("local") == "False"]
            off = [p["name"] for p in d["profiles"] if p.get("on") == "False"]
            act = ", ".join(d.get("active") or []) or "unknown"
            rows.append(f"<p class=muted>Networks it's on now: <strong>{esc(act)}</strong>."
                        + (f" <span class='badge warn'>Firewall off on {esc('/'.join(off))}</span>" if off else "") + "</p>")
            if ign:
                rows.append(f"<div class='notice err'>A Group Policy makes Windows ignore rules made on the PC itself on the "
                            f"{esc('/'.join(ign))} network(s), so exceptions added here don't work there. Add them to that Group "
                            "Policy instead (Computer Configuration &gt; Windows Settings &gt; Security Settings &gt; Windows Defender Firewall).</div>")
            if d["ours"]:
                seen, trs = set(), []
                for r in sorted(d["ours"], key=lambda r: r["short"].lower()):
                    if r["short"] in seen:
                        continue
                    seen.add(r["short"])
                    same = [x for x in d["ours"] if x["short"] == r["short"]]
                    w = " + ".join(dict.fromkeys(what(x) for x in same))
                    trs.append(f"<tr><td><b>{esc(r['short'])}</b><div class=muted>{esc(r.get('desc', ''))}</div></td>"
                               f"<td data-l=Allows>{esc(w)}, {'in' if r['dir'] == 'Inbound' else 'out'}</td><td data-l=From>{esc(frm(r))}</td>"
                               f"<td data-l=On>{esc(r.get('profile', ''))}</td><td>{rm_btn(r['short'])}</td></tr>")
                rows.append("<h4>Added by the hub</h4><div style='overflow-x:auto'><table class=stack><tr class=h><th>Exception</th><th>Allows</th>"
                            "<th>From</th><th>On</th><th></th></tr>" + "".join(trs) + "</table></div>")
            else:
                rows.append("<p class=muted>The hub hasn't added any exceptions here yet.</p>")
            if d["blocked"]:
                trs = []
                for r in d["blocked"]:
                    conf = f"Allow {r['program'].split(chr(92))[-1]} through the firewall on {name}, from its own network, on office and home networks?"
                    nm = re.sub(r"[^A-Za-z0-9 _.()+\-]", "", r["program"].split("\\")[-1].rsplit(".", 1)[0])[:50] or "App"
                    trs.append(f"<tr><td>{esc(r['name'])}<div class=muted>{esc(r['program'])}</div></td><td data-l=On>{esc(r.get('profile', ''))}</td>"
                               f"<td><form method=post action=/actions/fix style='display:inline' onsubmit=\"return confirm({_js(conf)})\">{hid}"
                               f"<input type=hidden name=back value=firewall><input type=hidden name=fix value=firewall-add><input type=hidden name=kind value=program>"
                               f"<input type=hidden name=rule value='{esc(nm)}'><input type=hidden name=exe value='{esc(r['program'])}'>"
                               f"<input type=hidden name=why value='was blocked by the allow access prompt'><button class=sec style='{sm}'>Allow</button></form></td></tr>")
                rows.append("<h4>Programs Windows is blocking</h4><p class=muted>Windows adds these when someone without admin rights "
                            "presses Cancel on the 'allow access' prompt. Allow switches the block off and adds an exception "
                            "(own network, office and home networks; use the form below for other choices).</p>"
                            "<div style='overflow-x:auto'><table class=stack><tr class=h><th>Program</th><th>On</th><th></th></tr>"
                            + "".join(trs) + "</table></div>")
            if d["others"]:
                trs = "".join(f"<tr><td>{esc(r['name'])}</td><td data-l=Allows>{esc(what(r))}</td><td data-l=From>{esc(frm(r))}</td>"
                              f"<td data-l=On>{esc(r.get('profile', ''))}</td></tr>" for r in d["others"])
                rows.append(f"<details style='margin-top:8px'><summary>Other exceptions made on the PC ({len(d['others'])}, shown only)</summary>"
                            "<div style='overflow-x:auto'><table class=stack><tr class=h><th>Rule</th><th>Allows</th><th>From</th><th>On</th></tr>"
                            + trs + "</table></div></details>")
            rows.append(f"<p class=muted>Read from {esc(name)} just now. <a href='/machine?m={quote(sel)}&tab=fix&fw=1#firewall'>Read again</a></p>")
    else:
        rows.append(f"<p><a href='/machine?m={quote(sel)}&tab=fix&fw=1#firewall'>Show this machine's firewall exceptions</a> "
                    "<span class=muted>(also lists programs Windows is blocking)</span></p>")
    rows.append(firewall_form(hid, "firewall", name))
    rows.append("<p class=muted>Runs once, straight away, as an administrator on the machine, and is logged and emailed. "
                "The same name again replaces that exception. Remote Desktop, file sharing, WinRM, SSH and SQL Server are "
                "never opened to 'Anywhere'. Every PC at once: Customer &gt; All PCs &gt; Firewall exceptions.</p>")
    return "<div id=firewall></div>" + "".join(rows)


def fix_tab(q, sel, cust, inst, role, hid):
    import actions as A
    from urllib.parse import quote
    name = inst.split(":")[0]
    ws, host = role == "workstation", role == "hyperv-host"
    try:
        vols = sorted({l["volume"] for l, _ in prom(f'windows_logical_disk_size_bytes{{customer="{cust}",instance="{inst}",{HV}}}')})
    except Exception:
        vols = []
    vsel = "<select name=volume class=fxi>" + "".join(f"<option>{esc(v)}</option>" for v in vols or ["C:"]) + "</select>"
    card = lambda title, rows: f"<div class=card><h3 style='margin-top:0'>{title}</h3>{''.join(r for r in rows if r)}</div>"

    # Windows Update and restarts
    wu = [f"""<form class=f method=post action=/actions/update>{hid}
<label class=fl>Windows Update<select name=mode><option value=Scan>Scan only (list what's missing)</option><option value=Install>Download and install</option></select></label>
<label class=fl>Which updates<select name=scope><option value=Security>Security &amp; critical</option><option value=All>All (no drivers)</option></select></label>
<label class=fl>Afterwards<select name=reboot><option value=Never>Don't restart</option><option value=IfRequired>Restart if required</option></select></label>
<button>Start</button></form><p class=muted>Progress shows under Activity, and you get an email when it finishes.</p>""",
          fix_row(hid, "refresh-updates", "Refresh"),
          fix_row(hid, "repair-windows-update", "Repair")]
    if host:
        if q.get("vms"):
            try:
                vms = A.host_vms(cust, inst)
                wu.append("<table><tr><th>VM</th><th>state</th><th>on host shutdown</th><th>on host start</th></tr>" + "".join(
                    f"<tr><td>{esc(v.get('Name'))}</td><td>{esc(v.get('State'))}</td><td>{esc(v.get('StopAction'))}</td><td>{esc(v.get('StartAction'))}</td></tr>"
                    for v in vms) + "</table>")
            except Exception as e:
                wu.append(f"<p class=err>Couldn't list VMs: {esc(e)}</p>")
        else:
            wu.append(f"<p><a href='/machine?m={quote(sel)}&tab=fix&vms=1#restart'>Show this host's VMs and what happens to them on restart</a> "
                      "<span class=muted>(check before restarting)</span></p>")
        wu.append(fix_row(hid, "start-vm", "Start VM", "<input name=vm class=fxi placeholder='VM name'>", title="Start a VM"))
    blockers = A.restart_blockers(cust, inst)
    if blockers:
        wu.append("<div class='notice err'><b>Restart currently blocked:</b> " + esc("; ".join(blockers)) + "</div>")
    wu.append(f"""<form id=restart class=f method=post action=/actions/restart style="margin-top:12px">{hid}
<label class=fl>Restart<select name=when><option value=now>Now (2-minute warning)</option>
{''.join(f'<option>{t}</option>' for t in ('19:00', '20:00', '21:00', '22:00', '23:00', '00:00', '01:00', '02:00', '03:00', '06:00'))}</select></label>
<label class=fl>Type {esc(name)} to confirm<input name=confirm autocomplete=off autocapitalize=characters></label>
<button class=danger>Restart</button></form>
<form method=post action=/actions/cancel style="margin-top:10px">{hid}<button class=sec>Cancel any pending restart</button></form>""")

    disk = [f"<div class=fx><div class=fxt><b>What's using the space</b><div class=muted>A WinDirStat-style picture of each drive: "
            f"biggest folders and files, what grew, and what can go.</div></div><a class='btn sec' href='/machine?m={quote(sel)}&tab=space'>Open</a></div>",
            fix_row(hid, "disk-health", "Check"),
            fix_row(hid, "clear-outlook-cache", "Clear", "<select name=days class=fxi>" + "".join(
                f"<option value={d}>Away {d}+ days</option>" for d in (30, 60, 90, 180)) + "</select>",
                    confirm=f"Delete the Outlook caches of people who haven't signed in to {name} for that long?",
                    desc="Deletes the Outlook mailbox cache (.ost) of people who haven't signed in to this PC for that long. "
                         "Their mail stays on the mail server. Never touches .pst archives or anyone signed in now."),
            fix_row(hid, "disk-cleanup", "Clean up", vsel, title="Free up disk space",
                    desc="Removes temp files, old update files and logs. Never touches user folders or the recycle bin."),
            fix_row(hid, "repair-disk", "Repair", vsel, confirm=f"Schedule chkdsk on {name} at the 03:00 restart?", title="Repair disk errors")]
    f = machine_facts(cust, inst)
    hidden = []
    import freshstart
    fresh_t = freshstart.Fresh().since(cust, inst)
    domain = A.has_domain(cust)
    import agent_update as _AU
    share = _AU.has_share(cust)
    svc = [fix_row(hid, "restart-service", "Restart", "<input name=service class=fxi placeholder='e.g. Spooler'>", title="Restart a service"),
           fix_row(hid, "clear-print-queue", "Clear"),
           fix_row(hid, "fresh-start", "Start fresh" if not fresh_t else "Start fresh again",
                   desc="After fixing it: alerts already showing are treated as dealt with (for 30 days), and Live check and Health show "
                        "what happens from now. Anything that happens again shows, marked as a repeat. Nothing is deleted."
                        + (f" Started fresh {datetime.fromtimestamp(fresh_t, UK):%d %b %H:%M}." if fresh_t else "")),
           fix_row(hid, "fresh-start-undo", "Undo") if fresh_t else "",
           fix_row(hid, "clear-event-logs", "Clear", "<select name=logs class=fxi><option value=main>Main logs</option>"
                   "<option value=all>All except Security</option>" + ("" if f.get("dc") else "<option value=security>All including Security</option>")
                   + "</select>", confirm=f"Clear the event logs on {name}? A copy of each is kept on the machine for 14 days.",
                   desc="Empties Event Viewer so new problems stand out. Each log is backed up on the machine first (14 days). "
                        "The hub's crash and blue screen counts for it start again from zero."),
           fix_row(hid, "repair-system-files", "Repair"),
           f"<p class=muted>To stop a busy process, run a <a href='/machine?m={quote(sel)}&tab=health&live=1'>Live check</a> and press Stop next to it.</p>"]

    suggest = []

    def when(ok, row):
        """Show a fix only where it applies; the rest go under 'Other fixes' so nothing is out of reach. A fix that
        applies is also listed under 'Suggested for this machine' at the top (hub 2.65.0)."""
        if ok:
            if row:
                suggest.append(row)
            return row
        hidden.append(row)
        return ""
    net = [fix_row(hid, "network-check", "Check", "<input name=nic class=fxi placeholder='Card name (optional)'>"),
           fix_row(hid, "resync-time", "Resync"), fix_row(hid, "dns-refresh", "Refresh"), fix_row(hid, "gpupdate", "Refresh"),
           when(ws and f.get("wol") != 1, fix_row(hid, "setup-wol", "Set up")),
           when(False, fix_row(hid, "enable-app-service", "Turn on", "<input name=process class=fxi placeholder='e.g. Foo.exe'>",
                               title="Turn an app's service back on", desc="Undoes 'Switch off the ... service': puts it back to how it was and starts it.")),
           when(f.get("dc"), fix_row(hid, "force-ad-sync", "Sync", desc="Runs repadmin /syncall on this domain controller and shows the result.")) if f.get("dc") else "",
           when(False, fix_row(hid, "dns-use-dcs", "Set", confirm=f"Set {name} to use only the domain controllers for DNS?")) if f.get("laptop") != 1 and domain else "",
           when(False, fix_row(hid, "dns-automatic", "Reset", confirm=f"Let {name} take its DNS servers from DHCP again?"))]
    sec = [when(f.get("defender") == 1, fix_row(hid, "av-signatures", "Update")),
           (when(ws and f.get("laptop") == 1 and f.get("bitlocker") != 1,
                 fix_row(hid, "enable-bitlocker", "Turn on", confirm=f"Turn on BitLocker on {name}? The recovery key is saved to AD/Entra first."))
            if domain else
            "<p class=muted>BitLocker: the hub only turns it on where it can save the recovery key to Active Directory or Entra ID, so on "
            "PCs not on a domain turn it on at the PC (Settings &gt; Privacy &amp; security &gt; Device encryption) and keep the key "
            "in your Microsoft account or password manager.</p>" if ws and f.get("laptop") == 1 and f.get("bitlocker") != 1 else ""),
           when(f.get("smb1_client") == 1 or f.get("browser") == 1,
                fix_row(hid, "disable-smb1-client", "Switch off", confirm=f"Switch off the SMBv1 client on {name}? Old devices that only speak SMBv1 stop working from it.")
                if f.get("smb1_client") == 1 else
                fix_row(hid, "disable-smb1-client", "Switch off", title="Switch off Computer Browser",
                        desc="The SMBv1 client is already off, but the old Computer Browser service (it only works over SMBv1) is still running. This switches it off; nothing else changes.")),
           f"<p class=muted>Local administrators are under <a href='/machine?m={quote(sel)}&tab=access'>Users &amp; access</a>.</p>"]
    fw = []
    if not ws and f.get("virtual") == 0:
        import firmware
        fq = firmware.queued(cust, inst)
        fw.append(fix_row(hid, "firmware-check", "Check", "<label class=chk style='white-space:nowrap'><input type=checkbox name=fresh value=1> New scan</label>",
                          desc="Read-only. Lists BIOS, iDRAC/iLO, RAID, network and driver updates: Dell System Update on Dell, the Service Pack "
                               "for ProLiant on HP Gen10+. Results are kept for 6 hours; tick New scan to scan again."))
        if fq:
            fw.append(f"""<form class=fx method=post action=/actions/firmware>{hid}<input type=hidden name=back value=fix><input type=hidden name=op value=cancel>
<div class=fxt><b>Firmware install queued</b><div class=muted>Approved by {esc(fq.get('user', ''))} on {datetime.fromtimestamp(fq['at']):%d %b %H:%M}.
Runs at the next patch night, with this server on its own, then restarts it if needed.</div></div><button class=sec>Cancel</button></form>""")
        else:
            fw.append(f"""<form class=fx method=post action=/actions/firmware onsubmit="return confirm({_js(f'Install firmware and driver updates on {name} at the next patch night? It restarts {name} if needed.')})">{hid}
<input type=hidden name=back value=fix><input type=hidden name=op value=approve>
<div class=fxt><b>Install firmware updates at the next patch night</b><div class=muted>Dell (Dell System Update) or HP Gen10 and later (Service Pack for ProLiant). Nothing runs now:
it's done during the next patch night, in this server's own slot (so both Hyper-V hosts are never done together), then the server restarts if needed.</div></div>
<button class=sec>Approve</button></form>""")
        for x in firmware.history(cust, inst, 3):
            fw.append(f"<p class=muted>Firmware {esc(x['time'].replace('T', ' '))}: {esc(x['result'])}</p>")
    apps = [f"""<form class=fx method=post action=/actions/fix>{hid}<input type=hidden name=back value=fix>
<div class=fxt><b>Install software</b><div class=muted>Type part of the app's name and press Find, or pick one from the list and press Install. Installs for all users, no prompts. RustDesk has its own card.</div></div>
<input name=package class=fxi list=wgpk placeholder="e.g. Google.Chrome">
<datalist id=wgpk>{''.join(f"<option value='{i}'>{n}</option>" for i, n in __import__('software').COMMON)}</datalist>
<button class=sec name=fix value=find-software>Find</button><button class=sec name=fix value=install-software>Install</button></form>""",
            fix_row(hid, "update-apps", "Update all", confirm=f"Update every app on {name} now? Apps that are open may close."),
            programs_rows(cust, inst, hid, name),
            when(f.get("laptop") != 1 and f.get("power_high") == 0,
                 fix_row(hid, "power-high-performance", "Switch", title="Switch to High performance")),
            when(f.get("slim", 0) < __import__("slim").SLIM_VERSION,
                 fix_row(hid, "slim-windows", "Slim down", confirm=f"Slim down Windows on {name}? Consumer apps are removed for all users; nothing restarts.")),
            when(False, fix_row(hid, "slim-windows-undo", "Undo", confirm=f"Undo Slim down Windows on {name}?")),
            when(f.get("virtual") == 0 and f.get("cpu_temp_on") != 1,
                 fix_row(hid, "cpu-temp-on", "Turn on", confirm=f"Turn on CPU temperature and power on {name}? It installs the small signed PawnIO driver; nothing restarts.")),
            when(f.get("cpu_temp_on") == 1, fix_row(hid, "cpu-temp-off", "Turn off", confirm=f"Turn off CPU temperature and power on {name}?"))]
    try:
        import github_update as _G
        gh = _G.configured()
    except Exception:
        gh = False
    agent = [when(f.get("agent") != AGENT_VERSION, fix_row(hid, "update-agent", "Update", desc=None if share else
                  "This customer has no agent file share, so the machine downloads the agent from GitHub (checked against its "
                  "checksum) and installs it as SYSTEM, keeping its current Prometheus address and WinRM settings.")) if share or gh else
             (f"<p class=muted>Agent v{esc(f.get('agent') or '?')} here, latest is v{AGENT_VERSION}. This customer has no agent file share, "
              "so the hub updates it from GitHub: set up Settings &gt; Hub upkeep &gt; Updates from GitHub first.</p>"
              if f.get("agent") and f.get("agent") != AGENT_VERSION else ""),
             fix_row(hid, "run-monitoring-tasks", "Restart"),
             when(f.get("textfile_broken"), fix_row(hid, "repair-textfile", "Repair"))]
    if not any(agent) and f.get("agent") == AGENT_VERSION:
        agent = [f"<p class=muted>Agent v{esc(f.get('agent'))} is up to date and reporting normally.</p>"] + agent
    agent.append(f"""<form class=fx method=post action=/actions/fix>{hid}<input type=hidden name=back value=fix><input type=hidden name=fix value=uninstall-agent>
<div class=fxt><b>Uninstall the monitoring agent</b><div class=muted>For a machine being retired or that shouldn't be monitored: removes the agent and its
scheduled tasks and files, and the hub stops checking it. The startup Group Policy won't put it back.</div></div>
<input name=confirm class=fxi autocomplete=off autocapitalize=characters placeholder="type {esc(name)} to confirm"><button class=danger>Uninstall</button></form>""")
    more = (f"<details class='card fold'><summary><b>Other fixes</b> <span class=muted>({len(hidden)} not needed on this machine right now)</span></summary>"
            + "".join(hidden) + "</details>") if hidden else ""
    why = A.no_account(cust, name)
    # hub 2.65.0: what this machine needs first (fixes for its open alerts, then fixes that apply to it), and each group
    # of fixes folded with the names of its fixes on the fold, so the tab is a short list instead of 30 fixes long
    from_alerts = []
    try:
        import fixes as _F
        seen = set()
        for l, _, _ in _active_alerts():
            if not same_machine(l, cust, inst):
                continue
            fx = _F.for_alert(l)
            if fx and fx[2] not in seen and _F.recently_fixed(l) is None:
                seen.add(fx[2])
                from_alerts.append(f"<div class=fx><div class=fxt><b>{esc(fx[2])}</b><div class=muted>for its "
                                   f"{esc(l.get('alertname', ''))} alert</div></div><a class='btn sec' href='{esc(fx[3].replace(_F.HUB_URL, ''))}'>Fix</a></div>")
    except Exception:
        logging.exception("fix tab: alert fixes")
    rows = from_alerts + [re.sub(r"\bid=fx-", "id=sx-", r) for r in suggest]
    top = (card("Suggested for this machine", rows) if rows else
           "<div class=card><h3 style='margin-top:0'>Suggested for this machine</h3><p class=muted style='margin:0'>Nothing: no open "
           "alert here has a fix, and the optional fixes are already done. Everything else is below.</p></div>")

    def group(title, rows_, open_=False, lead=()):
        rows_ = [r for r in rows_ if r]
        names = list(lead) + [re.sub("<[^>]+>", "", n) for n in re.findall(r"<b>(.*?)</b>", "".join(rows_))]
        names = list(dict.fromkeys(n for n in names if n))
        hint = ", ".join(names[:6]) + (f" and {len(names) - 6} more" if len(names) > 6 else "")
        return (f"<details class='card fold fixgrp'{' open' if open_ else ''}><summary><b>{title}</b>"
                + (f"<div class=muted style='font-size:13px;margin:2px 0 0 14px'>{esc(hint)}</div>" if hint else "")
                + f"</summary>{''.join(rows_)}</details>")
    opener = ("<script>(function(){function o(){var h=location.hash&&document.getElementById(location.hash.slice(1));"
              "for(var e=h;e;e=e.parentElement){if(e.tagName==='DETAILS')e.open=true}if(h)h.scrollIntoView()}"
              "o();window.addEventListener('hashchange',o)})();</script>")
    return ((f"<div class='notice err'>{esc(why)} <a href='/settings?tab=customers#admin-account'>Add an account</a></div>" if why else "")
            + "<p class=muted>Every fix runs once, straight away, on this machine, and is logged and emailed. "
            "The ones that could disturb someone ask you to confirm first. Open a group to see its fixes.</p>"
            + top
            + group("Windows Update and restarts", wu, open_=bool(blockers), lead=("Scan or install updates", "Restart now or tonight"))
            + group("Disk", disk) + group("Services and printing", svc)
            + group("Network and time", net) + group("Security", sec)
            + group("Firewall exceptions", [firewall_rows(q, sel, cust, inst, hid, name)], open_=bool(q.get("fw")),
                    lead=("Allow a program or port", "Programs Windows is blocking"))
            + (group("Firmware (Dell / HP)", fw) if fw else "")
            + group("Apps and settings", apps) + group("Remote control (RustDesk)", [rustdesk_rows(cust, inst, hid)])
            + (group("Laptop VPN (WireGuard)", [wg_rows(cust, inst, hid)]) if f.get("laptop") == 1 else "")
            + group("Monitoring agent", agent) + more + opener)


def machine_facts(cust, inst):
    """What the agent says about this machine, to decide which fixes apply. Missing data -> key absent."""
    sel = f'customer="{cust.replace(chr(34), "")}",instance="{inst.replace(chr(34), "")}"'
    q = {"wol": f"max(last_over_time(monitoring_wol_magic_packet_enabled{{{sel}}}[2d]))",
         "defender": f"max(last_over_time(monitoring_defender_antivirus_enabled{{{sel}}}[2d]))",
         "laptop": f"max(last_over_time(monitoring_is_laptop{{{sel}}}[2d]))",
         "power_high": f"max(last_over_time(monitoring_power_high_performance{{{sel}}}[2d]))",
         "slim": f"max(last_over_time(monitoring_windows_slim_version{{{sel}}}[2d]))",
         "bitlocker": f"max(last_over_time(monitoring_bitlocker_system_protected{{{sel}}}[2d]))",
         "smb1_client": f"max(last_over_time(monitoring_smb1_client_enabled{{{sel}}}[2d]))",
         "browser": f"max(last_over_time(monitoring_browser_service_running{{{sel}}}[2d]))",
         "dc": f"count(monitoring_ad_replication_consecutive_failures{{{sel}}})",
         "virtual": f"max(last_over_time(monitoring_is_virtual{{{sel}}}[2d]))",
         "cpu_temp_on": f"max(last_over_time(monitoring_cpu_temperature_enabled{{{sel}}}[1h]))",
         "inv_age": f"time() - max(monitoring_inventory_timestamp_seconds{{{sel}}})",
         "textfile_alert": f'count(ALERTS{{{sel},alertname="ExporterCollectorFailing",collector="textfile",alertstate="firing"}})'}
    f = {}
    for k, expr in q.items():
        try:
            r = prom(expr)
            if r:
                f[k] = r[0][1]
        except Exception:
            pass
    try:
        f["agent"] = next((l.get("version") for l, _ in prom(agent_version_q(sel))), None)
    except Exception:
        f["agent"] = None
    f["textfile_broken"] = bool(f.get("textfile_alert")) or f.get("inv_age", 0) > 3 * 3600
    return f


def activity(inst=None, cust=None):
    import actions as A
    jobs = [j for j in A.refresh_jobs() if (not inst or j.get("machine") == inst) and (not cust or j.get("customer") == cust)]
    h = []
    if jobs:
        rows = "".join(
            f"<tr><td>{esc(datetime.fromtimestamp(j['started'], UK).strftime('%d %b %H:%M'))}</td>"
            + ("" if inst else f"<td>{esc(j['machine'])}</td>")
            + f"<td>{esc(j['mode'])} {esc(j['scope'])}</td><td><span class='badge {dict(done='ok', failed='bad').get(j.get('state'), '')}'>{esc(j.get('state'))}</span></td><td>{esc(j.get('step'))}"
            + (("<br><span class=muted>" + esc("; ".join(f"{u.get('title')}: {u.get('result')}" for u in j.get('updates') or [])) + "</span>") if j.get("updates") else "")
            + (f"<br><span class=err>{esc(j.get('error'))}</span>" if j.get("error") else "") + "</td></tr>"
            for j in jobs)
        h.append("<div class=card><h2>Update jobs</h2><table><tr><th>started</th>" + ("" if inst else "<th>machine</th>")
                 + "<th>job</th><th>state</th><th>progress</th></tr>" + rows + "</table>"
                 "<p class=muted>Refresh the page to update progress.</p></div>")
    log = [e for e in A.audit_tail(1000) if (not inst or e.get("machine") == inst)
           and (not cust or e.get("customer") in (cust, None))][:40]
    h.append("<div class=card><h2>What's been done</h2>" + ("<table>" + "".join(
        f"<tr><td style='white-space:nowrap'>{esc(e.get('time'))}</td><td>{esc(e.get('user', ''))}</td>"
        + ("" if inst else f"<td>{esc(e.get('machine'))}</td>")
        + f"<td>{esc(e.get('action'))} {esc(e.get('stage'))}</td><td class=muted>{esc(str(e.get('when') or e.get('step') or e.get('result') or '')[:300])}</td></tr>"
        for e in log) + "</table>" if log else "<div class=empty>Nothing yet.</div>") + "</div>")
    return "".join(h)


# names from the other page modules, imported last so the modules can use each other's functions
from web_core import (  # noqa: E402
    CSRF, DEFS_RE, HV, MACHINE_TABS, MachineMap, PAGEFILE,
    REAL_UPDATES, ROLE_NAME, T_CPU, T_DISK, T_MEM, T_PAGE,
    UK, WINDOWS, _active_alerts, _again, _ago, _by_machine,
    _first, _first_val, _js, _kpi, _off_tag, _rustdesk_id,
    _safe_prom, _since, _when_tip, cust_label, demote, iso_utc,
    machines_cached, notice, resolve_machine, same_machine, short_update, since_of,
    subtabs, tone, uk_text,
)
from web_overview import (  # noqa: E402
    alert_links,
)
from web_actions import (  # noqa: E402
    live_page, result_page,
)
from web_customer import (  # noqa: E402
    programs_rows,
)
