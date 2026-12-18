"""Overview page: machine cards per customer, network/UPS/Linux/Proxmox cards, hub problems.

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


def overview(msg="", sel=""):
    from urllib.parse import quote
    up = _by_machine('up{job="windows"}')
    try:
        _up = prom('up{job="windows"}')
        roles = {(l.get("customer"), l.get("instance")): l.get("role", "") for l, _ in _up}
        sites = {(l.get("customer"), l.get("instance")): l.get("site", "") for l, _ in _up}
    except Exception:
        roles, sites = {}, {}
    cpu = _by_machine('100 - avg by (customer, instance) (rate(windows_cpu_time_seconds_total{mode="idle"}[5m])) * 100')
    mem = _by_machine('100 - 100 * windows_memory_available_bytes / on (customer, instance) windows_memory_physical_total_bytes')
    pagef = _by_machine(PAGEFILE)
    disk = _by_machine(f'max by (customer, instance) (100 - 100 * windows_logical_disk_free_bytes{{{HV}}} / windows_logical_disk_size_bytes{{{HV}}})')
    # Pending updates by title, so the badge can say what they are. Defender virus definitions install
    # themselves within hours, so they get their own grey badge and don't count as "updates".
    upd, defs, upd_titles = {}, {}, {}
    try:
        for l, _ in prom(REAL_UPDATES):
            k = (l.get("customer"), l.get("instance"))
            t = l.get("title", "")
            if DEFS_RE.search(t):
                defs[k] = defs.get(k, 0) + 1
            elif t not in upd_titles.get(k, []):        # one update, counted once (as on the PC page)
                upd[k] = upd.get(k, 0) + 1
                upd_titles.setdefault(k, []).append(t)
    except Exception:
        pass
    drv = _by_machine(f'count by (customer, instance) {DRIVERS}')
    upg = {}
    try:
        for l, _ in prom(UPGRADES):
            upg[(l.get("customer"), l.get("instance"))] = l.get("title", "")
    except Exception:
        pass
    reboot = _by_machine('monitoring_reboot_pending == 1')
    # Temperature from Windows' ACPI thermal zones (agent 1.3.3 adds the collector where the machine has them).
    # CPU temperature: the agent's own reading (Fix it > Turn on CPU temperature) wins over Windows' thermal zone.
    temp = _by_machine('max by (customer, instance) (monitoring_cpu_temperature_celsius) '
                       'or max by (customer, instance) (windows_thermalzone_temperature_celsius)')
    temp_err = {}
    try:
        for l, _ in prom('monitoring_cpu_temperature_error_info and on (customer, instance) (monitoring_cpu_temperature_enabled == 1)'):
            temp_err[(l.get("customer"), l.get("instance"))] = l.get("error", "")
    except Exception:
        pass
    why = {}
    try:
        for l, _ in prom('monitoring_reboot_pending_reason == 1'):
            why.setdefault((l.get("customer"), l.get("instance")), []).append(l.get("reason", ""))
    except Exception:
        pass
    boot = _by_machine('(time() - windows_system_boot_time_timestamp) / 86400')
    wolready = _by_machine('max by (customer, instance) (last_over_time(monitoring_wol_magic_packet_enabled[90d]))')
    powerlo = _by_machine('max by (customer, instance) (last_over_time(monitoring_power_high_performance[2d])) == 0 '
                          'unless on (customer, instance) max by (customer, instance) (last_over_time(monitoring_is_laptop[2d])) == 1')
    wifionly = _by_machine('count by (customer, instance) (last_over_time(monitoring_nic_info{media=~"(?i).*(802\\\\.11|wireless).*"}[90d])) '
                           'unless on (customer, instance) count by (customer, instance) (last_over_time(monitoring_nic_info{media="802.3"}[90d]))')
    rdids = {}
    try:
        for l, _ in prom('last_over_time(monitoring_remote_access_info{tool="rustdesk"}[90d])'):
            if re.fullmatch(r"\d{6,12}", l.get("id", "")):
                rdids[(l.get("customer"), l.get("instance"))] = l["id"]
    except Exception:
        logging.exception("rustdesk id query failed")
    agentver = {}
    try:
        for l, _ in prom(agent_version_q()):
            agentver[(l.get("customer"), l.get("instance"))] = l.get("version", "")
    except Exception:
        logging.exception("agent version query failed")
    hw = hw_status()
    alerts = _active_alerts()
    sev = MachineMap()
    for l, _, _ in alerts:
        k = (l.get("customer"), l.get("instance", "").split(":")[0])
        s = l.get("severity", "warning")
        sev[k] = "bad" if s == "critical" or sev.get(k) == "bad" else "warn"

    lup = _by_machine('up{job="linux"}')
    pvu = _by_machine('up{job="pve"}')
    custs = sorted({c for c, _ in up} | {c for c, _ in lup} | {c for c, _ in pvu})
    sel = sel if sel in custs else ""

    def machine_card(c, inst):
        cards = []
        name = inst.split(":")[0]
        down = up[(c, inst)] != 1
        off_ok = down and expected_off.is_set(c, inst)     # switched off on purpose: grey, not red
        t = "" if off_ok else "bad" if down else sev.get((c, name), "")
        tags = []
        off_link = f"/machine?m={quote(c + '|' + inst)}&tab=fix&only=off"
        if down:
            tags.append(expected_off.badge(c, inst).replace("<span class=badge ", f"<a class='badge mute' href='{off_link}' ")
                        .replace("<span class='badge bad'>", f"<a class='badge bad' href='{off_link}' title='Is it switched off on purpose?'>")
                        .replace("</span>", "</a>"))
        elif roles.get((c, inst)) == "workstation":
            # PCs and laptops are the machines most often turned off on purpose: the setting is one tap from the card
            tags.append(f"<a class='badge mute' href='{off_link}' title='{esc(expected_off.label(expected_off.get(c, inst)))}'>switched off on purpose</a>"
                        if expected_off.is_set(c, inst) else
                        f"<a class='badge mute' href='{off_link}' title='Mark it if it is turned off regularly, so being off doesn&#39;t alert'>off on purpose?</a>")
        if sites.get((c, inst)):
            tags.append(f"<span class=badge>{esc(sites[(c, inst)].title())}</span>")
        if upd.get((c, inst)):
            n = int(upd[(c, inst)])
            titles = sorted(set(upd_titles.get((c, inst), [])))
            label = f"update: {short_update(titles[0])}" if n == 1 and titles else f"{n} updates"
            tip = "Waiting to install: " + "; ".join(titles)
            tags.append(f"<span class='badge warn' title='{esc(tip)}'>{esc(label)}</span>")
        if defs.get((c, inst)):
            tags.append("<span class=badge title='Microsoft Defender virus definitions. Windows installs these by itself "
                        "several times a day, so there is nothing to do.'>virus definitions due</span>")
        if drv.get((c, inst)):
            n = int(drv[(c, inst)])
            tags.append(f"<span class=badge title='Optional driver updates: Windows only installs these if you pick them'>"
                        f"{n} optional driver{'s' if n != 1 else ''}</span>")
        if not down and temp.get((c, inst)) is not None:
            tags.append(temp_badge(temp[(c, inst)], "CPU temperature, read every 5 minutes. "
                                   "Above 80 C is worth a look: dust, fans or airflow."))
        elif not down and temp_err.get((c, inst)):
            tags.append(f"<span class='badge warn' title='{esc('CPU temperature could not be read: ' + temp_err[(c, inst)])}'>temp: no reading</span>")
        if hw.get((c, name.upper())):
            tags.append(hw_badge(hw[(c, name.upper())]))
        if upg.get((c, inst)):
            tags.append(f"<span class=badge title='Optional: Windows Update offers this upgrade. It only installs if someone picks it; the hub never installs it.'>"
                        f"offered: {esc(upg[(c, inst)][:30])}</span>")
        if (c, inst) in reboot:
            full = [restart_reason(x) for x in why.get((c, inst), [])]
            tip = "; ".join(f for _, f in full) or "Reason not reported yet (needs agent 1.2.1 or later)"
            short = ", ".join(dict.fromkeys(sh for sh, _ in full))
            tags.append(f"<span class='badge warn' title='Why: {esc(tip)}'>restart needed{': ' + esc(short) if short else ''}</span>")
        if roles.get((c, inst)) == "workstation" and (c, inst) in wolready:
            tags.append("<span class='badge ok'>wake-ready</span>" if wolready[(c, inst)] == 1
                        else "<span class=badge>Wake-on-LAN not set up</span>")
        if roles.get((c, inst)) == "workstation" and (c, inst) in wifionly:
            tags.append("<span class=badge title='Wi-Fi can only wake a PC from sleep, not from shut down'>Wi-Fi only: wakes from sleep</span>")
        if (c, inst) in powerlo and not down:
            tags.append(f"<a class=badge href='/machine?m={quote(c + '|' + inst)}&tab=fix' title='Windows is saving power instead of running at full speed. Fix it > Switch to High performance'>power saving on</a>")
        av = agentver.get((c, inst))
        if av != AGENT_VERSION and not down:
            tags.append(f"<span class='badge warn' title='Picks up the new agent at its next restart'>"
                        f"agent {'v' + esc(av) if av else 'version unknown'}: update due</span>")
        if boot.get((c, inst)) is not None and not down:
            tags.append(f"<span class=badge>up {boot[(c, inst)]:.0f}d</span>")
        m = quote(f"{c}|{inst}")
        cards.append(f"<div class='m {t}'><div class=t><a href='/machine?m={m}'>{esc(name)}</a>"
                 + (f"<span class='badge mute'>off</span></div>" if off_ok else
                    f"<span class='badge {'bad' if down else t or 'ok'}'>{'down' if down else 'critical' if t == 'bad' else 'alert' if t else 'healthy'}</span></div>")
                 + _meter("CPU", None if down else cpu.get((c, inst)), *T_CPU)
                 + _meter("Memory", None if down else mem.get((c, inst)), *T_MEM)
                 + ("" if down or (c, inst) not in pagef else
                    f"<div title='How full the page file (Windows swap) is. Windows grows it when it needs to; "
                    f"staying over 90% means the machine is short of memory.'>" + _meter("Pagefile", pagef[(c, inst)], *T_PAGE) + "</div>")
                 + _meter("Disk", None if down else disk.get((c, inst)), *T_DISK)
                 + f"<div class=tags>{''.join(tags)}</div>"
                 + (f"<form method=post action=/actions/fix style='margin-top:10px'><input type=hidden name=m value='{esc(c)}|{esc(inst)}'>"
                    f"<input type=hidden name=csrf value='{CSRF}'><input type=hidden name=fix value=wake><button>Wake up</button></form>" if down else "")
                 + f"<div class=links>"
                 + (f"<a href='rustdesk://{rdids[(c, inst)]}' title='Opens RustDesk on this computer (ID {rdids[(c, inst)]})'>Remote</a>"
                    if (c, inst) in rdids and not down else "")
                 + f"<a href='/machine?m={m}&tab=health&live=1&ai=1'>Live check</a><a href='/machine?m={m}&tab=fix'>Fix it</a><a href='/machine?m={m}&tab=activity'>Activity</a></div></div>")
        return cards[0], bool(t)

    def stats(cust):
        keys = [k for k in up if cust in ("", k[0])] + [k for k in lup if cust in ("", k[0])]
        on = sum(1 for k in keys if (up.get(k) if k in up else lup.get(k)) == 1)
        off = sum(1 for k in keys if (up.get(k) if k in up else lup.get(k)) != 1 and expected_off.is_set(*k))
        al = [x for x in alerts if cust in ("", x[0].get("customer"))]
        return {"total": len(keys), "online": on, "off": off, "alerts": al,
                "crit": sum(1 for l, _, _ in al if l.get("severity") == "critical"),
                "upd": int(sum(v for k, v in upd.items() if cust in ("", k[0]))),
                "reboot": sum(1 for k in reboot if cust in ("", k[0]))}

    # customer tabs: All + one per customer, each with its alert count
    tabs = [("", "All customers", stats(""))] + [(c, cust_label(c), stats(c)) for c in custs]
    tb = []
    for key, label, st in tabs:
        n = len(st["alerts"])
        badge = f" <span class='badge {'bad' if st['crit'] else 'warn'}'>{n}</span>" if n else ""
        tb.append(f"<a href='/{('?c=' + quote(key)) if key else ''}' class='{'on' if key == sel else ''}'>{esc(label)}{badge}</a>")
    st = stats(sel)
    h = [notice(msg), "<h1>Overview</h1>",
         f"<p class=sub>Live status of every monitored machine. Updated {datetime.now(UK):%H:%M}, refreshes every minute.</p>",
         hub_problems()]
    try:
        import stopped      # hub 2.68.0: machines that dropped off their site's list don't vanish without a word
        h.append(stopped.card(sel or None, cust_label))
    except Exception:
        logging.exception("stopped-checking card failed")
    try:
        import site_setup      # hub 2.69.0: a site whose Prometheus box the hub can't keep set up
        for c in ([sel] if sel else custs):
            line = site_setup.overview_line(c)
            if line:
                h.append(f"<div class='notice err'><b>{esc(cust_label(c))}: site setup needs a look.</b> {esc(line)} "
                         f"<a href='/customer?tab=agents&c={quote(c)}#site-setup'>Open Site setup</a></div>")
    except Exception:
        logging.exception("site setup line failed")
    if len(custs) > 1:
        h.append("<div class=stabs>" + "".join(tb) + "</div>")
    h += ["<div class=kpis>",
          kpi("Machines online", f"{st['online']} / {st['total']}" + (f" (+{st['off']} off)" if st["off"] else ""),
              "ok" if st["total"] and st["online"] + st["off"] == st["total"] else "bad"),
          kpi("Active alerts", len(st["alerts"]), "bad" if st["crit"] else "warn" if st["alerts"] else "ok"),
          kpi("Pending updates", st["upd"], "warn" if st["upd"] else "ok"),
          kpi("Restart needed", st["reboot"], "warn" if st["reboot"] else "ok"), "</div>"]

    h.append("<div class=card><h2>Active alerts</h2>")
    if st["alerts"]:
        many = len(custs) > 1 and not sel
        for l, a, start in sorted(st["alerts"], key=lambda x: (x[0].get("severity") != "critical", x[2])):
            s = l.get("severity", "warning")
            who = esc(l.get("instance", "").split(":")[0] or l.get("customer", ""))
            if many and l.get("customer"):
                who = f"<span class=muted>{esc(cust_label(l['customer']))}</span> {who}"
            h.append(f"<div class=alert><span class='badge {'bad' if s == 'critical' else 'warn'}'>{esc(s)}</span>"
                     f"<div class=what><b>{who}</b> · {esc(l.get('alertname'))}{_again(a)}"
                     f"<div class=muted>{esc(a.get('summary') or a.get('description') or '')}</div>"
                     f"<div class=links style='margin-top:4px'>{alert_links(l)}</div></div>"
                     f"<span class=when title='{esc(_when_tip(a, start))}'>{esc(_ago(since_of(a, start)))}</span></div>")
    else:
        h.append("<div class=empty>All clear. Nothing needs attention right now.</div>")
    h.append("</div>")

    if len(custs) > 1 and not sel:
        # All customers: one summary tile each, click through for the machines
        h.append("<div class=grid>")
        for c in custs:
            cs = stats(c)
            down = cs["total"] - cs["online"] - cs["off"]      # switched off on purpose isn't a problem
            t = "bad" if cs["crit"] or down else "warn" if cs["alerts"] or cs["reboot"] else ""
            word = "problem" if t == "bad" else "check" if t else "healthy"
            off_txt = f", {cs['off']} switched off" if cs['off'] else ""   # not nested in the f-string below (Python 3.11)
            rows = [f"<div class=nrow><span class=l>Machines</span><span class=v>{cs['online']} of {cs['total']} online{off_txt}</span></div>",
                    f"<div class=nrow><span class=l>Alerts</span><span class=v>"
                    + (f"<span class='badge {'bad' if cs['crit'] else 'warn'}'>{len(cs['alerts'])}</span>" if cs["alerts"] else "none") + "</span></div>",
                    f"<div class=nrow><span class=l>Updates waiting</span><span class=v>{cs['upd'] or 'none'}</span></div>",
                    f"<div class=nrow><span class=l>Restart needed</span><span class=v>{cs['reboot'] or 'none'}</span></div>"]
            h.append(f"<a class='m {t} tile' href='/?c={quote(c)}'><div class=t><b>{esc(cust_label(c))}</b>"
                     f"<span class='badge {t or 'ok'}'>{word}</span></div>{''.join(rows)}"
                     f"<div class=links><span>Open {esc(cust_label(c))} &rarr;</span></div></a>")
        h.append("</div>")
        return "".join(h)

    for cust in ([sel] if sel else custs):
        rank = lambda k: (4 if up[k] != 1 and expected_off.is_set(*k) else 0 if up[k] != 1 else 1 if sev.get((k[0], k[1].split(":")[0])) == "bad" else
                          2 if sev.get((k[0], k[1].split(":")[0])) else 3, k[1])
        group = lambda k: {"hyperv-host": 0, "workstation": 2}.get(roles.get(k, ""), 1)
        mine = sorted((k for k in up if k[0] == cust), key=lambda k: (group(k), rank(k)))
        for g in (0, 1, 2):
            ks = [k for k in mine if group(k) == g]
            if not ks:
                continue
            made = [machine_card(*k) for k in ks]
            bulk = ""   # one-off set-up buttons live on Customer > All PCs, not on the Overview
            h.append(section(('Hyper-V hosts', 'Servers', 'PCs and laptops')[g], len(ks), "".join(c for c, _ in made),
                             sum(1 for _, p in made if p), bulk, key=cust))
        h.append(network_cards(cust, sev))
        h.append(linux_cards(cust, sev))
    if not custs:
        h.append("<div class='card empty'>No machines reporting yet.</div>")
    h.append("<script>document.querySelectorAll('details.fold[id]').forEach(function(d){var k='ov:'+d.id,v=null;"
             "try{v=localStorage.getItem(k)}catch(e){}if(v!==null&&!d.dataset.p)d.open=v==='1';"
             "d.addEventListener('toggle',function(){try{localStorage.setItem(k,d.open?'1':'0')}catch(e){}})})</script>")
    return "".join(h)


def network_cards(cust, sev):
    """Overview cards per office: internet tests, VPN, and the DrayTek router (blackbox + snmp exporters)."""
    from urllib.parse import quote
    try:
        from common import network_snapshot
        n = network_snapshot(cust)
    except Exception:
        logging.exception("network snapshot")
        return ""
    sites = sorted(set(n["sites"]) | {r["site"] or "main" for r in n["routers"]}, key=lambda x: (x != "main", x))
    if not sites:
        return ""

    def row(label, value, tone=""):
        b = f"<span class='badge {tone}'>{esc(value)}</span>" if tone else esc(value)
        return f"<div class=nrow><span class=l>{esc(label)}</span><span class=v>{b}</span></div>"

    h = []
    nprob = 0
    for site in sites:
        d = n["sites"].get(site, {})
        worst = ""
        rows, tags, links = [], [], []
        for kind, label in (("internet", "Internet"), ("vpn", "VPN to main office")):
            t = d.get(kind)
            if not t:
                continue
            if not t["working"]:
                rows.append(row(label, "down", "bad"))
                worst = "bad"
                continue
            bits = []
            if t["ping_ms_last_15m"] is not None:
                bits.append(f"{t['ping_ms_last_15m']:.0f} ms")
            tone = "ok"
            if t["packet_loss_pct_last_hour"] >= 5 or (t["ping_ms_last_15m"] or 0) > 150:
                tone = "warn"
                worst = worst or "warn"
            if t["packet_loss_pct_last_hour"] >= 0.5:
                bits.append(f"{t['packet_loss_pct_last_hour']:.0f}% loss")
            rows.append(row(label, "working" + (" \u00b7 " + ", ".join(bits) if bits else ""), tone))
            dm = t["down_minutes_last_7_days"]
            if dm:
                tags.append(f"<span class='badge warn' title='Minutes the {label.lower()} tests failed in the last 7 days'>"
                            f"{label.split()[0]} down {dm} min this week</span>")
        for ph in d.get("phones", []):     # hub 2.67.0: the phone system's server (network/add-voip.sh)
            if not ph["working"]:
                rows.append(row(f"Phones ({ph['name']})", "not answering", "bad"))
                worst = "bad"
                continue
            jit, pl = ph.get("jitter_ms_last_15m") or 0, ph.get("packet_loss_pct_last_hour", 0)
            tone = "warn" if jit > 30 or pl > 2 else "ok"
            worst = worst or ("warn" if tone == "warn" else "")
            rows.append(row(f"Phones ({ph['name']})", (f"{ph['ping_ms_last_15m']:.0f} ms" if ph.get("ping_ms_last_15m") is not None else "working")
                            + f", jitter {jit:.0f} ms" + (f", {pl:.0f}% loss" if pl >= 0.5 else ""), tone))
        for sw in n.get("switches", []):
            if sw["site"] == site and not sw["answering"]:
                rows.append(row(f"Switch {sw['name']}", "not answering", "bad"))
                worst = "bad"
        for r in n["routers"]:
            if (r["site"] or "main") != site:
                continue
            if not r["snmp_ok"]:
                rows.append(row(r["name"], "not reporting", "warn"))
                worst = worst or "warn"
            else:
                ud = r["uptime_days"]
                up = "" if ud is None else f" \u00b7 up {ud:.0f}d" if ud >= 1 else f" \u00b7 up {ud * 24:.0f}h"
                rows.append(row(r["name"], "OK" + up))
                if r["uptime_days"] is not None and r["uptime_days"] < 1:
                    tags.append("<span class='badge warn'>router restarted today</span>")
            for w in r["wans"]:
                lbl = w["name"] if w["name"] == w["port"] else f"{w['name']} ({w['port']})"
                if not w["up"]:
                    rows.append(row(lbl, "down", "bad"))
                    worst = "bad"
                    continue
                rows.append(row(lbl, f"\u2193 {w['download_mbps']:.1f}  \u2191 {w['upload_mbps']:.1f} Mbit/s"))
                if w["drops_last_24h"]:
                    tags.append(f"<span class='badge warn'>{esc(w['port'])} dropped {w['drops_last_24h']}x today</span>")
                    worst = worst or "warn"
                if w["errors_per_min"] >= 1:
                    tags.append(f"<span class='badge warn'>{esc(w['port'])} line errors</span>")
            if r["ui"].startswith("https://"):
                links.append(f"<a href='{esc(r['ui'])}' target=_blank rel=noopener>Open {esc(r['name'])}</a>")
            if sev.get((cust, r["name"])) and not worst:
                worst = sev[(cust, r["name"])]
        links.append(f"<a href='/customer?c={quote(cust)}&tab=network'>Network map</a>")
        title = ("Main office" if site == "main" else "Home" if site == "home"
                 else site.replace("-", " ").title() + " office")
        nprob += bool(worst)
        h.append(f"<div class='m {worst}'><div class=t><b>{esc(title)}</b>"
                 f"<span class='badge {worst or 'ok'}'>{'problem' if worst == 'bad' else 'check' if worst else 'healthy'}</span></div>"
                 + "".join(rows)
                 + (f"<div class=tags>{''.join(tags)}</div>" if tags else "")
                 + (f"<div class=links>{''.join(links)}</div>" if links else "") + "</div>")
    u = ups_card(cust, row)
    nprob += ("class='m warn" in u or "class='m bad" in u)
    h.append(u)
    return section("Internet and network", len(sites) + bool(u), "".join(h), nprob, key=cust)


def ups_card(cust, row):
    """Overview card for a UPS read by NUT on a Linux box (hub 2.15.0)."""
    def one(q):
        r = _safe_prom(q)
        return r[0][1] if r else None
    sel = f'customer="{cust}"'
    up = one(f"max(monitoring_ups_up{{{sel}}})")
    if up is None:
        return ""
    flags = {l.get("flag"): v for l, v in _safe_prom(f"max by (flag) (monitoring_ups_status{{{sel}}})")}
    info = _safe_prom(f"monitoring_ups_info{{{sel}}}")
    model = info[0][0].get("model", "UPS") if info else "UPS"
    host = info[0][0].get("instance", "") if info else ""
    rows, tags, worst = [], [], ""
    if up != 1:
        rows.append(row("UPS", "not readable", "warn"))
        worst = "warn"
    else:
        if flags.get("OB") == 1:
            rows.append(row("Power", "POWER CUT: on battery", "bad"))
            worst = "bad"
        else:
            rows.append(row("Power", "mains OK"))
        ch, rt, ld = (one(f"max(monitoring_ups_battery_charge_percent{{{sel}}})"),
                      one(f"max(monitoring_ups_battery_runtime_seconds{{{sel}}})"), one(f"max(monitoring_ups_load_percent{{{sel}}})"))
        if ch is not None:
            rows.append(row("Battery", f"{ch:.0f}%" + (f" \u00b7 lasts {rt / 60:.0f} min" if rt else ""),
                            "bad" if flags.get("LB") == 1 else ("warn" if rt is not None and rt < 600 else "")))
        if ld is not None:
            rows.append(row("Load", f"{ld:.0f}%", "warn" if ld > 80 else ""))
        if flags.get("RB") == 1:
            tags.append("<span class='badge warn'>replace battery</span>")
            worst = worst or "warn"
    title = esc(model.strip() or "UPS")
    return (f"<div class='m {worst}'><div class=t><b>{title}</b><span class='badge {worst or 'ok'}'>"
            f"{'problem' if worst == 'bad' else 'check' if worst else 'healthy'}</span></div>" + "".join(rows)
            + (f"<div class=tags>{''.join(tags)}</div>" if tags else "")
            + (f"<div class=muted style='font-size:12px'>USB on {esc(host)}</div>" if host else "") + "</div>")


def linux_cards(cust, sev):
    """Overview cards for Linux / Proxmox hosts (node_exporter, job "linux")."""
    from urllib.parse import quote
    try:
        rows = prom(f'up{{job="linux",customer="{cust}"}}')
    except Exception:
        return ""
    if not rows:
        return pve_guests_cards(cust)
    k = lambda e: _by_machine(e)
    cpu = k('100 - avg by (customer, instance) (rate(node_cpu_seconds_total{job="linux",mode="idle"}[5m])) * 100')
    mem = k('100 - 100 * node_memory_MemAvailable_bytes{job="linux"} / on (customer, instance) node_memory_MemTotal_bytes{job="linux"}')
    # swap (hub 2.50.0): only for hosts that have swap; a host with none shows no swap line
    swap_tot = k('node_memory_SwapTotal_bytes{job="linux"} > 0')
    swap_used = k('node_memory_SwapTotal_bytes{job="linux"} - node_memory_SwapFree_bytes{job="linux"}')
    disk = k(f'max by (customer, instance) (100 - 100 * node_filesystem_avail_bytes{{{LFS}}} / node_filesystem_size_bytes{{{LFS}}})')
    boot = k('(time() - node_boot_time_seconds{job="linux"}) / 86400')
    apt = k('sum by (customer, instance) (apt_upgrades_pending{job="linux"})')
    rbt = k('node_reboot_required{job="linux"} == 1')
    ctemp = k('max by (customer, instance) (node_hwmon_temp_celsius{job="linux", chip=~".*(coretemp|k10temp|zenpower|18_3).*"})')
    zfs = {}
    try:
        for l, _ in prom('node_zfs_zpool_state{job="linux",state!="online"} > 0'):
            zfs.setdefault((l.get("customer"), l.get("instance")), []).append(f'{l.get("zpool")} {l.get("state")}')
    except Exception:
        pass
    smart = k('count by (customer, instance) (smartmon_device_smart_healthy{job="linux"} == 0)')
    smart_ok = k('count by (customer, instance) (smartmon_device_smart_healthy{job="linux"})')
    h = []
    nprob = 0
    for l, v in sorted(rows, key=lambda r: r[0].get("instance", "")):
        key = (l.get("customer"), l.get("instance"))
        name = l.get("instance", "")
        down = v != 1
        off_ok = down and expected_off.is_set(*key)
        t = "" if off_ok else "bad" if down else sev.get((key[0], name), "")
        tags = [expected_off.badge(*key)] if down else []
        tags.append(f"<span class=badge>{'Proxmox' if l.get('role') == 'proxmox-host' else 'Linux'}</span>")
        for z in zfs.get(key, []):
            tags.append(f"<span class='badge bad'>ZFS pool {esc(z)}</span>")
        if smart.get(key):
            tags.append(f"<span class='badge bad'>{int(smart[key])} disk(s) failing</span>")
        elif key in smart_ok and not down:
            tags.append("<span class='badge ok'>disks healthy</span>")
        if apt.get(key):
            n = int(apt[key])
            tags.append(f"<span class='badge warn'>{n} update{'s' if n != 1 else ''}</span>")
        if not down and ctemp.get(key) is not None:
            tags.append(temp_badge(ctemp[key], "CPU temperature now (hottest core). Short spikes are normal; "
                                   "the hub alerts if it averages over 90 C for 15 minutes."))
        if key in rbt:
            tags.append("<span class='badge warn' title='Usually a new kernel. Restarting stops its containers and VMs.'>restart needed</span>")
        if boot.get(key) is not None and not down:
            tags.append(f"<span class=badge>up {boot[key]:.0f}d</span>")
        if not down:   # hub 2.55.0: mark it before it's ever off
            try:
                tags.append(expected_off.toggle(key[0], key[1], CSRF, "overview"))
            except Exception:
                logging.exception("linux switched-off toggle failed")
        nprob += bool(t)
        ui = l.get("ui", "")
        link = f"<a href='{esc(ui)}' target=_blank rel=noopener>Open Proxmox</a>" if ui.startswith("https://") else ""
        h.append(f"<div class='m {t}'><div class=t><a href='/machine?m={quote(key[0] + '|' + name)}'>{esc(name)}</a>"
                 + (f"<span class='badge mute'>off</span></div>" if off_ok else
                    f"<span class='badge {'bad' if down else t or 'ok'}'>{'down' if down else 'critical' if t == 'bad' else 'alert' if t else 'healthy'}</span></div>")
                 + _meter("CPU", None if down else cpu.get(key), *T_CPU)
                 + _meter("Memory", None if down else mem.get(key), *T_LMEM)
                 + _swap_meter(down, swap_tot.get(key), swap_used.get(key))
                 + _meter("Disk", None if down else disk.get(key), *T_LDISK)
                 + f"<div class=tags>{''.join(tags)}</div>"
                 + (f"<div class=links>{link}</div>" if link else "") + "</div>")
    return section("Proxmox and Linux hosts", len(rows), "".join(h), nprob, key=cust) + pve_guests_cards(cust)


def _pve_addr(cust, host):
    """Best guess at a Proxmox host's IP for SSH (hub 2.46.1): the host's own name or address if the hub can resolve it,
    else the address in its "Open Proxmox" link (ui label), else empty so the person types it."""
    import ipaddress
    import socket
    h = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
    try:
        ipaddress.ip_address(h)
        return h
    except ValueError:
        pass
    uis = []
    for l, _ in _safe_prom(f'up{{job="linux",customer="{cust}",ui=~"https://.+"}}'):
        m = re.match(r"https://\[?([^/\]]+?)\]?(:\d+)?(/|$)", l.get("ui", ""))
        if m:
            uis.append((l.get("instance", ""), m.group(1)))
    for inst, a in uis:
        if inst.split(".")[0].lower() == h.split(".")[0].lower():
            return a
    if len({a for _, a in uis}) == 1:
        return uis[0][1]
    try:
        socket.getaddrinfo(h, 22)
        return h
    except (OSError, UnicodeError):
        return ""


def pve_host_names(cust):
    """Proxmox host (pve job instance) -> the name its card shows under "Proxmox and Linux hosts" (hub 2.78.6).
    The two jobs are named separately (e.g. "pve-192.168.60.20" and "BWL-PROXMOX"), so match them by the host's
    address (the linux target's "Open Proxmox" ui link), then by Proxmox node name vs Linux hostname, then
    one-to-one when the customer has just one of each. Unmatched hosts keep their own name."""
    import ipaddress
    cs = cust.replace('"', '')
    pve = sorted({l.get("instance", "") for l, _ in _safe_prom(f'up{{customer="{cs}",job="pve"}}')} - {""})
    if not pve:
        return {}
    lin = [l for l, _ in _safe_prom(f'up{{customer="{cs}",job="linux"}}')]
    hosts = lin
    pvehosts = [l for l in lin if l.get("role") == "proxmox-host"]
    if not hosts:
        return {}
    def addr(s):
        s = s.rsplit(":", 1)[0] if s.count(":") == 1 else s
        for cand in (s, s[4:] if s.lower().startswith("pve-") else ""):
            try:
                return str(ipaddress.ip_address(cand.strip("[]")))
            except ValueError:
                pass
        return ""
    by_addr = {}
    for l in hosts:
        m = re.match(r"https?://\[?([^/\]]+?)\]?(:\d+)?(/|$)", l.get("ui", ""))
        for a in (addr(m.group(1)) if m else "", addr(l.get("instance", ""))):
            if a:
                by_addr.setdefault(a, l.get("instance", ""))
    nodes = {}      # pve instance -> its Proxmox node names
    for l, _ in _safe_prom(f'pve_node_info{{customer="{cs}",job="pve"}}'):
        nodes.setdefault(l.get("instance", ""), set()).add(l.get("name", "").lower())
    by_node = {}
    for l, _ in _safe_prom(f'node_uname_info{{customer="{cs}",job="linux"}}'):
        n = l.get("nodename", "").split(".")[0].lower()
        if n and any(h.get("instance") == l.get("instance") for h in hosts):
            by_node.setdefault(n, l.get("instance", ""))
    out = {}
    for p in pve:
        a = addr(p)
        name = by_addr.get(a) if a else None
        if not name:
            hit = {by_node[n] for n in nodes.get(p, ()) if n in by_node}
            name = hit.pop() if len(hit) == 1 else None
        if not name and len(pve) == 1 and len(pvehosts) == 1:     # only a host the kit marked as Proxmox
            name = pvehosts[0].get("instance", "")
        if name and name != p:
            out[p] = name
    return out


def pve_guests_cards(cust):
    """Every Proxmox container and VM per host: memory against its limit, disk, CPU, stopped (hub 2.16.0)."""
    from urllib.parse import quote
    c = 'customer="' + cust.replace('"', '') + '",job="pve"'
    info = _safe_prom(f'pve_guest_info{{{c},template!="1"}}')
    # hosts that don't answer (switched off, or a fault) still get a short card instead of vanishing (hub 2.52.3)
    gone = sorted({l.get("instance", "") for l, v in _safe_prom(f"up{{{c}}}") if v != 1}
                  - {l.get("instance", "") for l, _ in info})
    if not info and not gone:
        return ""
    def by(q):
        return {(l.get("instance"), l.get("id")): v for l, v in _safe_prom(q)}
    up = by(f"pve_up{{{c}}}")
    used = by(f"pve_memory_usage_bytes{{{c}}}")
    size = by(f"pve_memory_size_bytes{{{c}}}")
    dpct = by(f'100 * pve_disk_usage_bytes{{{c},id=~"lxc/.*"}} / (pve_disk_size_bytes{{{c},id=~"lxc/.*"}} > 0)')
    cpu = by(f"100 * pve_cpu_usage_ratio{{{c}}}")
    onboot = by(f"pve_onboot_status{{{c}}}")
    hosts = {}
    for l, _ in info:
        hosts.setdefault(l.get("instance", ""), []).append(l)
    try:
        import pve_updates as PU
        import pve_vm_agent as PVA
    except Exception:
        PU = PVA = None
    # Windows machines with the agent at this customer, by computer name (hub 2.51.0: Windows VMs without one)
    winpcs = {l.get("instance", "").split(":")[0].upper(): l.get("instance", "")
              for l, _ in _safe_prom(f'up{{customer="{cust.replace(chr(34), "")}",job="windows"}}')}
    shown = pve_host_names(cust)     # hub 2.78.6: same name as the host's card above
    out = [_pve_host_off_card(cust, h, shown.get(h, h)) for h in gone]
    for host in sorted(hosts):
        upd = PU is not None and PU.host_conf(cust, host) is not None
        ures = PU.results(cust, host).get("cts", {}) if upd else {}
        vms = PU.results(cust, host).get("vms", {}) if upd else {}
        script4 = upd and int(PU.results(cust, host).get("script") or 0) >= 4

        def winvm(l):
            """For a Windows VM: (machine it reports as, or "") ; None when not a Windows VM or not known."""
            v = vms.get(l.get("id", "").split("/")[-1]) if l.get("type") == "qemu" else None
            if not v or not PU.is_windows(v.get("os")):
                return None
            for n in (v.get("host"), l.get("name")):
                if n and n.upper() in winpcs:
                    return winpcs[n.upper()]
            return ""
        try:
            gmap = {x["gid"]: x["machine"] for x in expected_off.guests_of(cust, host)}
        except Exception:
            gmap = {}
        rows = []
        for l in hosts[host]:
            k = (host, l.get("id"))
            running = up.get(k) == 1
            mp = 100 * used[k] / size[k] if running and size.get(k) and k in used else None
            problem = 2 if (not running and onboot.get(k) == 1 and not expected_off.guest_setting(cust, host, l.get("id", ""))) or (mp or 0) >= 98 else 1 if (mp or 0) >= 90 or (dpct.get(k) or 0) >= 90 else 0
            has_upd = bool(running and l.get("type") != "qemu" and ures.get(l.get("id", "").split("/")[-1], {}).get("pkgs"))
            rows.append((problem, running, mp or 0, l, k, mp, has_upd))
        rows.sort(key=lambda r: (-r[0], not r[1], not r[6], -r[2], r[3].get("name", "")))
        def tr(r):
            problem, running, _, l, k, mp, _u = r
            num = l.get("id", "").split("/")[-1]
            kind = "VM" if l.get("type") == "qemu" else "CT"
            if running:
                st = "<span class='badge ok'>running</span>"
            elif onboot.get(k) == 1 and not expected_off.guest_setting(cust, host, l.get("id", "")):
                st = "<span class='badge bad' title='Set to start at boot, but stopped'>stopped</span>"
            else:
                st = "<span class='badge mute'>off</span>"
            if mp is not None:
                tone_ = "bad" if mp >= 98 else "warn" if mp >= 90 else ""
                mem = (f"<span class='badge {tone_}'>{mp:.0f}%</span> " if tone_ else f"{mp:.0f}% ") + \
                      f"<span class=muted>{used[k] / 1048576:.0f} / {size[k] / 1048576:.0f} MB</span>"
                if l.get("type") == "qemu":
                    mem += " <span class=muted title='For VMs Proxmox sees the memory the VM has touched, not what Windows/Linux inside reports as used'>(host view)</span>"
            else:
                mem = "<span class=muted>-</span>"
            d = dpct.get(k)
            disk = "-" if d is None or not running else (f"<span class='badge warn'>{d:.0f}%</span>" if d >= 90 else f"{d:.0f}%")
            cp = cpu.get(k)
            cpus = "-" if cp is None or not running else f"{cp:.0f}%"
            ucell = ""
            if upd:
                try:
                    ucell = f"<td data-l=Updates>{PU.cell(cust, host, num, running, l.get('type') == 'qemu', CSRF)}</td>"
                except Exception:
                    logging.exception("container updates cell failed")
                    ucell = "<td data-l=Updates>-</td>"
            wv = winvm(l)
            extra = ""
            if wv:
                kind = f"<a href='/machine?m={quote(cust + '|' + wv)}' title='Windows VM with the agent: open its machine page'>Windows VM</a>"
            elif wv == "":
                kind = "Windows VM"
                waiting = PVA is not None and PVA.pending(cust, host, num)
                extra = "" if waiting else (" <span class='badge warn' title='Proxmox only sees this VM from the outside. Install the agent "
                        "inside it (like any Windows PC) for disks, updates, services, alerts and fixes. If it already has the agent "
                        "under a different name, give the VM the same name as the computer, or turn on the QEMU guest agent.'>no agent inside</span>")
                if PVA is not None:
                    try:
                        v = vms.get(num, {})
                        extra += " " + PVA.cell(cust, host, num, CSRF, script4, v)
                    except Exception:
                        logging.exception("vm agent cell failed")
            try:   # switched off on purpose: follows the host if it's marked, else the guest's own setting (hub 2.55.0)
                gm = gmap.get(l.get("id", ""))
                extra += " " + expected_off.toggle(cust, gm or f"{host}/{l.get('id', '')}", CSRF, "overview")
            except Exception:
                logging.exception("guest switched-off toggle failed")
            return (f"<tr><td><b>{esc(l.get('name', ''))}</b> <span class=muted>{kind} {esc(num)}</span>{extra}</td><td>{st}</td>"
                    f"<td data-l=Memory>{mem}</td><td data-l=Disk>{disk}</td><td data-l=CPU>{cpus}</td>{ucell}</tr>")
        head = "<tr class=h><th>Name</th><th>Status</th><th>Memory (of its limit)</th><th>Disk</th><th>CPU</th>" + ("<th>Updates</th>" if upd else "") + "</tr>"
        nupd = sum(1 for r in rows if r[6])
        first = rows[:max(len([r for r in rows if r[0] or r[6]]), 8)]
        rest = rows[len(first):]
        nprob = sum(1 for r in rows if r[0])
        badge = (f"<span class='badge {'bad' if any(r[0] == 2 for r in rows) else 'warn'}'>{nprob} need attention</span>" if nprob
                 else "<span class='badge ok'>all fine</span>")
        if nupd:
            badge += f" <span class=badge>{nupd} with updates</span>"
        nwin = sum(1 for r in rows if winvm(r[3]) == ""
                   and not (PVA is not None and PVA.pending(cust, host, r[3].get("id", "").split("/")[-1])))
        if nwin:
            badge += f" <span class='badge warn'>{nwin} Windows VM{'s' if nwin != 1 else ''} without the agent</span>"
        foot = ""
        if PU is not None:
            try:
                foot = PU.footer(cust, host, _pve_addr(cust, host), CSRF)
            except Exception:
                logging.exception("container updates footer failed")
            if upd and PVA is not None:     # hub 2.52.0: one click puts the agent in every Windows VM that lacks it
                try:
                    hidden = (f"<input type=hidden name=csrf value='{CSRF}'><input type=hidden name=c value='{esc(cust)}'>"
                              f"<input type=hidden name=host value='{esc(host)}'>")
                    names = {r[3].get("id", "").split("/")[-1]: r[3].get("name", "") for r in rows}
                    busy = PVA.running(cust, host)
                    n = 0 if busy or not script4 else len(PVA.candidates(cust, host, names))
                    foot += (("<p class=muted><b>Installing the agent in Windows VMs...</b> refresh to follow it.</p>" if busy else "")
                             + PVA.form(cust, host, CSRF, n, hidden) + PVA.recent(cust, host))
                except Exception:
                    logging.exception("vm agent form failed")
        foot += _pve_host_off_form(cust, host)
        nrun = sum(1 for r in rows if r[1])
        gid = "fold-" + re.sub(r"[^a-z0-9]+", "-", f"{cust} guests {host}".lower()).strip("-")
        out.append(f"<details class='card fold' id='{gid}'{' open data-p=1' if nprob else ''}><summary><h2 style='display:inline'>Containers and VMs on {esc(shown.get(host, host))}</h2> {badge}</summary>"
                   f"<p class=muted style='margin-top:0'>{nrun} running of {len(rows)}. Busiest first. Memory is measured against each one's own limit; "
                   f"over 90% for half an hour sends an alert.</p>"
                   f"<table class=stack>{head}{''.join(tr(r) for r in first)}</table>"
                   + (f"<details><summary>{len(rest)} more</summary><table class=stack>{head}{''.join(tr(r) for r in rest)}</table></details>" if rest else "")
                   + foot + "</details>")
    return "".join(out)


def _pve_host_off_form(cust, host):
    """On a Proxmox host's card: mark the host as switched off on purpose; its containers and VMs follow it (2.55.0)."""
    try:
        e = expected_off.get(cust, host, own_only=True)
        _cov, nguests = expected_off.host_guests(cust, host)
    except Exception:
        logging.exception("host switched-off form failed")
        return ""
    hid = (f"<input type=hidden name=csrf value='{CSRF}'><input type=hidden name=m value='{esc(cust)}|{esc(host)}'>"
           "<input type=hidden name=back value=overview>")
    n = f"all {nguests} of its containers and VMs" if nguests else "its containers and VMs"
    if e:
        return (f"<p class=muted><span class=badge>host switched off on purpose</span> {esc(expected_off.label(e))}. "
                f"Being off doesn't alert for the host or {n}: they follow it.</p>"
                f"<form class=f method=post action=/actions/expected-off>{hid}<input type=hidden name=on value=0>"
                "<button class=sec>The host should be on: alert when it's off</button></form>")
    opts = "".join(f"<option value={d} {'selected' if d == expected_off.DEFAULT_DAYS else ''}>"
                   f"{'never' if not d else f'after {d} day' + ('s' if d != 1 else '')}</option>" for d in expected_off.DAYS)
    return (f"<details><summary>Is this host switched off on purpose?</summary><p class=muted>For a host that's turned off "
            f"regularly: being off then doesn't alert, for the host or {n} (they follow it and can't be changed one by "
            "one while the host is marked). To mark only some containers or VMs, use \"off on purpose?\" on their rows.</p>"
            f"<form class=f method=post action=/actions/expected-off>{hid}"
            f"<input type=hidden name=on value=1><label class=fl>Remind me if it stays off<select name=days>{opts}</select></label>"
            "<button>Mark the host as switched off on purpose</button></form></details>")


def _pve_host_off_card(cust, host, shown=None):
    """A Proxmox host that isn't answering: grey if it's switched off on purpose, red if not."""
    marked = expected_off.get(cust, host, own_only=True)
    if marked:
        badge = "<span class=badge>switched off on purpose</span>"
        txt = "It's off now, as expected, and so are its containers and VMs."
        open_ = ""
    else:
        badge = "<span class='badge bad'>not answering</span>"
        txt = ("The hub can't read this host's Proxmox API, so its containers and VMs can't be checked. If it's switched off "
               "on purpose, mark it below so it and its containers and VMs don't alert while it's off.")
        open_ = " open data-p=1"
    gid = "fold-" + re.sub(r"[^a-z0-9]+", "-", f"{cust} guests {host}".lower()).strip("-")
    return (f"<details class='card fold' id='{gid}'{open_}><summary><h2 style='display:inline'>Containers and VMs on {esc(shown or host)}</h2> "
            f"{badge}</summary><p class=muted style='margin-top:0'>{txt}</p>{_pve_host_off_form(cust, host)}</details>")


def alert_links(labels):
    import fixes
    import noise
    out = []
    try:
        fx = fixes.for_alert(labels)
        done = fixes.recently_fixed(labels) if fx else None
        if done is not None:      # hub 2.78.4: don't offer the same fix again while the machine's next report is due
            out.append(f"<span class=muted title='The alert clears once the machine reports again (a few minutes)'>"
                       f"Fixed {'just now' if done < 1 else f'{done} min ago'}: waiting for the next report</span>")
        elif fx:
            out.append(f"<a href='{esc(fx[3].replace(fixes.HUB_URL, ''))}'>Fix: {esc(fx[2])}</a>")
        for t, link in fixes.alert_extras(labels):
            out.append(f"<a href='{esc(link.replace(fixes.HUB_URL, ''))}'>{esc(t)}</a>")
        ign = noise.ignore_link(labels)
        if ign:
            out.append(f"<a href='{esc(ign.replace(fixes.HUB_URL, ''))}'>Ignore</a>")
    except Exception:
        logging.exception("alert links")
    return "".join(out)


# names from the other page modules, imported last so the modules can use each other's functions
from web_core import (  # noqa: E402
    CSRF, DEFS_RE, DRIVERS, HV, LFS, MachineMap,
    PAGEFILE, REAL_UPDATES, T_CPU, T_DISK, T_LDISK, T_LMEM,
    T_MEM, T_PAGE, UK, UPGRADES, _active_alerts, _again,
    _ago, _by_machine, _meter, _safe_prom, _swap_meter, _when_tip,
    cust_label, hub_problems, hw_badge, hw_status, kpi, notice,
    restart_reason, section, short_update, since_of, temp_badge, tone,
)
