"""Customer pages: patch nights, security (M365, Sophos, new devices), all PCs, remote access, agents, programs.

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


def m365_card(cust):
    import m365
    st, r = m365.settings(cust), m365.results(cust)
    hidc = f"<input type=hidden name=csrf value='{CSRF}'><input type=hidden name=c value='{esc(cust)}'><input type=hidden name=back value=security>"
    body = ""
    if r:
        if not r["ok"]:
            body = f"<div class='notice err'>Last check failed: {esc(r.get('error'))}</div>"
        else:
            i = r.get("info", {})
            sync = i.get("sync")
            facts = [f"Tenant <b>{esc(i.get('tenant', ''))}</b>", f"{i.get('users', {}).get('enabled', 0)} active users"]
            if sync:
                facts.append(f"Entra Connect synced {sync['hours']:.1f} h ago")
            if i.get("no_mfa") is not None:
                facts.append(f"{len(i['no_mfa'])} without MFA")
            facts.append(f"{i.get('mailboxes_checked', 0)} mailboxes' rules checked")
            body = "<p class=muted>" + " · ".join(facts) + f". Checked {_since(r['at'])}.</p>"
            body += _findings_list(r["findings"]) or "<p><span class='badge ok'>no problems found</span></p>"
            if r.get("notes"):
                body += "<p class=muted>" + "<br>".join(esc(n) for n in r["notes"]) + "</p>"
    form = f"""<details{'' if st.get('has_secret') else ' open'}><summary class=muted>{'Change the connection' if st.get('has_secret') else 'Connect Microsoft 365 (INSTALL-GUIDE Part S)'}</summary>
<form class=f method=post action=/actions/m365>{hidc}<input type=hidden name=op value=settings>
<label class=fl>Directory (tenant) ID<input name=tenant value="{esc(st.get('tenant', ''))}" autocomplete=off></label>
<label class=fl>Application (client) ID<input name=client_id value="{esc(st.get('client_id', ''))}" autocomplete=off></label>
<label class=fl>Client secret value<input name=secret type=password autocomplete=new-password placeholder="{'saved (leave empty to keep)' if st.get('has_secret') else ''}"></label>
<label class=fl>Secret expires (YYYY-MM-DD)<input name=expiry value="{esc(st.get('expiry', ''))}" placeholder="2028-12-13"></label>
<button>Save</button></form></details>"""
    chk = (f"<form method=post action=/actions/m365 style='margin-top:8px'>{hidc}<input type=hidden name=op value=check>"
           "<button class=sec>Check now</button></form>") if st.get("has_secret") else ""
    return f"<div class=card><h2>Microsoft 365</h2><p class=muted>Read-only checks every 2 hours: Entra Connect sync, MFA, mail forwarding outside the company, risky sign-ins, admins, licences.</p>{body}{chk}{form}</div>"


def sophos_card(cust):
    import sophos
    st, r = sophos.settings(cust), sophos.results(cust)
    hidc = f"<input type=hidden name=csrf value='{CSRF}'><input type=hidden name=c value='{esc(cust)}'><input type=hidden name=back value=security>"
    body = ""
    if r:
        if not r["ok"]:
            body = f"<div class='notice err'>Last check failed: {esc(r.get('error'))}</div>"
        ms = r.get("machines", {})
        if ms:
            cnt = {}
            for m in ms.values():
                cnt[m["health"]] = cnt.get(m["health"], 0) + 1
            body += ("<p>" + " ".join(f"<span class='badge {'ok' if k == 'good' else 'bad' if k == 'bad' else 'warn'}'>{v} {esc(k)}</span>"
                                      for k, v in sorted(cnt.items())) + f" <span class=muted>{len(ms)} devices, checked {_since(r.get('at'))}</span></p>")
            bad = sorted(n for n, m in ms.items() if m["health"] != "good" or m.get("tamper") is False)
            if bad:
                body += "<p>Needs a look: " + ", ".join(
                    esc(n) + (" (tamper protection off)" if ms[n].get("tamper") is False else f" ({esc(ms[n]['health'])})") for n in bad) + "</p>"
        al = [a for a in r.get("alerts", []) if a["severity"] in ("high", "medium")]
        if al:
            body += "<h3>Open alerts</h3>" + "".join(
                f"<div class=alert><span class='badge {'bad' if a['severity'] == 'high' else 'warn'}'>{esc(a['severity'])}</span>"
                f"<div class=what><b>{esc(a['machine'] or '-')}</b>: {esc(a['description'][:200])}<div class=muted>{esc(uk_text(a.get('raised')) or a.get('raised', ''))}</div></div></div>"
                for a in al[:10])
    form = f"""<details{'' if st.get('has_secret') else ' open'}><summary class=muted>{'Change the connection' if st.get('has_secret') else 'Connect Sophos Central (INSTALL-GUIDE Part S)'}</summary>
<form class=f method=post action=/actions/sophos>{hidc}<input type=hidden name=op value=settings>
<label class=fl>Client ID<input name=client_id value="{esc(st.get('client_id', ''))}" autocomplete=off></label>
<label class=fl>Client secret<input name=secret type=password autocomplete=new-password placeholder="{'saved (leave empty to keep)' if st.get('has_secret') else ''}"></label>
<button>Save</button></form></details>"""
    chk = (f"<form method=post action=/actions/sophos style='margin-top:8px'>{hidc}<input type=hidden name=op value=check>"
           "<button class=sec>Check now</button></form>") if st.get("has_secret") else ""
    return f"<div class=card><h2>Sophos Central</h2><p class=muted>Every 15 minutes: each device's Sophos health, tamper protection and open alerts.</p>{body}{chk}{form}</div>"


def devices_card(cust):
    import newdevices
    st = newdevices.devices(cust)
    devs = st.get("devices", {})
    hidc = f"<input type=hidden name=csrf value='{CSRF}'><input type=hidden name=c value='{esc(cust)}'><input type=hidden name=back value=security>"
    if not devs:
        return ("<div class=card><h2>Devices on the network</h2><p class=muted>No router ARP data yet. Run install-arp.sh on the "
                "Prometheus container (INSTALL-GUIDE Part S); the first scan learns everything as known, then new devices are emailed.</p></div>")
    import time as _t
    recent = {m: d for m, d in devs.items() if _t.time() - d.get("last", 0) < 7 * 86400}
    unknown = sorted(((m, d) for m, d in recent.items() if not d.get("known")), key=lambda x: -x[1].get("first", 0))

    def drow(m, d, buttons):
        kind = " <span class=badge title='Phones and tablets use a made-up Wi-Fi address'>phone/tablet?</span>" if newdevices.randomised(m) else ""
        return (f"<tr><td>{esc(d.get('name') or '-')}{kind}</td><td>{esc(d.get('ip', ''))}</td><td><code>{esc(m)}</code></td>"
                f"<td>{esc(d.get('site', ''))}</td><td>{_since(d.get('first'))}</td><td>{_since(d.get('last'))}</td><td>{buttons}</td></tr>")

    def btn(m, op, label, cls="sec", name_box=False):
        nb = "<input name=name placeholder='Name (e.g. Printer)' style='width:9em'> " if name_box else ""
        return (f"<form method=post action=/actions/device style='display:inline'>{hidc}<input type=hidden name=mac value='{esc(m)}'>"
                f"<input type=hidden name=op value={op}>{nb}<button class={cls}>{label}</button></form>")
    head = "<tr><th>Name</th><th>IP</th><th>MAC</th><th>Office</th><th>First seen</th><th>Last seen</th><th></th></tr>"
    unk = ""
    if unknown:
        unk = ("<h3>New devices</h3><table class=t>" + head + "".join(
            drow(m, d, btn(m, "known", "Known", name_box=True) + " " + btn(m, "forget", "Forget")) for m, d in unknown) + "</table>"
            + f"<form method=post action=/actions/device style='margin-top:6px'>{hidc}<input type=hidden name=op value=allknown><input type=hidden name=mac value=''>"
              "<button class=sec>Mark all as known</button></form>")
    known = sorted(((m, d) for m, d in recent.items() if d.get("known")), key=lambda x: (x[1].get("site", ""), x[1].get("ip", "")))
    allt = ("<details><summary class=muted>All devices seen this week (" + str(len(known)) + " known)</summary><table class=t>" + head
            + "".join(drow(m, d, btn(m, "unknown", "Unknown") + " " + btn(m, "forget", "Forget")) for m, d in known) + "</table></details>")
    learning = "" if st.get("learned") else "<p class=muted>Learning: the first scan marks everything as known.</p>"
    return (f"<div class=card><h2>Devices on the network</h2><p class=muted>From the routers' ARP tables every 15 minutes. "
            f"{len(recent)} devices this week, {len(unknown)} new. Windows machines with the agent are named automatically.</p>"
            f"{learning}{unk}{allt}</div>")


def customer_page(q, msg=""):
    from urllib.parse import quote
    cs = customers()
    cust = q.get("c") if q.get("c") in cs else (cs[0] if cs else "")
    import actions as _A
    tabs = CUST_TABS if not cust or _A.has_domain(cust) else [t for t in CUST_TABS if t[0] != "ad"]   # no AD tab at a workgroup
    tab = q.get("tab", "patch")
    if tab not in dict(tabs):
        tab = "patch"
    pick = ("<form method=get action=/customer class=custpick><input type=hidden name=tab value='" + esc(tab) + "'>"
            "<label>Customer <select name=c onchange='this.form.submit()'>" + "".join(
                f"<option value='{esc(c)}'{' selected' if c == cust else ''}>{esc(cust_label(c))}</option>" for c in cs)
            + "</select></label><noscript><button class=sec>Show</button></noscript></form>") if len(cs) > 1 else ""
    try:
        import security
        sbadge = security.badge(cust) if cust else ""
    except Exception:
        sbadge = ""
    h = [f"<div class=phead><div><h1>{esc(cust_label(cust)) if cust else 'Customer'}{sbadge}</h1><p class=sub>Things that apply to the whole "
         f"network rather than one machine.</p></div>{pick}</div>", subtabs(f"/customer?c={quote(cust)}", tabs, tab), notice(msg)]
    if not cust:
        return "".join(h) + "<div class='card empty'>No customers yet.</div>"
    if tab == "patch":
        h.append(patch_night_cards(cust))
    elif tab == "ad":
        import ad
        try:
            ad.pick_dc(cust)
            no_domain = ""
        except ad.NoDomain as e:
            no_domain = str(e)
        except Exception:
            no_domain = ""
        if no_domain:   # a workgroup (e.g. home): nothing to check, and not an error
            h.append(f"<h1>Active Directory: {esc(cust)}</h1><p class=muted>{esc(no_domain)}</p>")
        elif q.get("res") == "1":
            import dc_resilience
            try:
                h.append(dc_resilience.render(dc_resilience.check(cust)))
            except Exception as e:
                h.append(f"<div class='notice err'>Resilience check failed: {esc(e)}</div>")
        else:
            h.append(f"<div class=card style='display:flex;align-items:center;gap:12px;flex-wrap:wrap'><div style='flex:1;min-width:240px'>"
                     "<b>Domain controller resilience</b><div class=muted>If one DC goes down, does everything carry on? Checks every machine's "
                     "and DHCP scope's DNS settings, the DCs' DNS records and roles. Read-only, about 30 seconds.</div></div>"
                     f"<a class='btn sec' href='/customer?c={quote(cust)}&tab=ad&res=1'>Run resilience check</a></div>")
        if not no_domain:
            h.append(demote(ad.page(cust, CSRF, "")))
    elif tab == "security":
        try:
            import security
            h.append(security.card(cust))
        except Exception:
            logging.exception("security score card failed")
        if not q.get("id"):
            h.append(recent_security(cust))   # what was found first; the manual check below
        h.append(f"""<div class=card><h2>Check a vulnerability</h2><form class=f method=get action=/customer>
<input type=hidden name=tab value=security><input type=hidden name=c value="{esc(cust)}">
<label class=fl>CVE id<input name="id" value="{esc(q.get('id', ''))}" placeholder="CVE-2026-142748" autocapitalize=characters></label>
<button>Check my machines</button></form>
<p class=muted>Checks the inventory against the CISA exploited list and NVD. Takes about 30 seconds. The same check runs automatically every morning.</p></div>""")
        if q.get("id"):
            h.append(cve_page(q["id"]))
        h.append("<div class=grid2>" + m365_card(cust) + sophos_card(cust) + "</div>" + devices_card(cust))
        try:
            import pcdiag
            h.append("<div class=card><h2>Changes from normal</h2>" + pcdiag.drift_list(cust, CSRF, None, "security") + "</div>")
        except Exception:
            logging.exception("drift list failed")
    elif tab == "reports":
        try:
            import repeats
            h.append(repeats.card(cust))
        except Exception:
            logging.exception("repeats card failed")
        h.append(demote(reports_page()))
    elif tab == "agents":
        try:
            import site_setup
            import site_ready
            import onboard as _ob
            h.append(site_ready.card(cust, CSRF))
            h.append(__import__("extras").card(cust, CSRF, esc))
            if _ob.status(cust).get("where") == "none":      # hub 2.74.0: no site box, PCs with their own VPN
                import pc_vpn
                h.append(pc_vpn.card(cust, CSRF, esc))
            else:
                h.append(site_setup.card(cust, CSRF))
        except Exception as e:
            logging.exception("site setup card failed")
            h.append(f"<div class='notice err'>Site setup: {esc(e)}</div>")
        try:
            import discovery
            h.append(discovery.card(cust, CSRF))
        except Exception as e:
            logging.exception("discovery card failed")
            h.append(f"<div class='notice err'>Machines not monitored yet: {esc(e)}</div>")
        import agent_update as _AU
        workgroup = not _AU.has_share(cust) and not __import__("actions").has_domain(cust)
        if not workgroup:     # the share + Group Policy set-up needs a domain
            try:
                import onboard
                h.append(onboard.agent_card(cust, CSRF))
            except Exception:
                logging.exception("agent share card failed")
        h.append(agents_tab(cust, workgroup))
    elif tab == "pcs":
        h.append(pcs_tab(cust))
        try:
            import selfhelp
            h.append(selfhelp.card(cust, CSRF))
        except Exception:
            logging.exception("self-help card failed")
    elif tab == "remote":
        h.append(remote_tab(cust))
    elif tab == "network":      # hub 2.67.0: site map, incidents, switches and the phone system
        import web_network
        h.append(web_network.network_tab(cust, CSRF, q))
    elif tab == "docs":
        import docs
        from urllib.parse import quote as _qt
        h.append(f"<p><a class='btn sec' href='/docs.html?c={_qt(cust)}' target=_blank>Printable page (save as PDF)</a> "
                 f"<a class='btn sec' href='/docs.md?c={_qt(cust)}'>Download as Markdown</a></p>")
        h.append(docs.render_html(docs.build(cust)))
    else:
        h.append(activity(cust=cust))
    return "".join(h)


def agents_tab(cust, workgroup=False):
    from urllib.parse import quote
    vers = {}
    try:
        for l, _ in prom(agent_version_q(f'customer="{cust}"')):
            vers[l.get("instance")] = l.get("version", "")
    except Exception:
        pass
    up = _by_machine(f'up{{customer="{cust}",job="windows"}}')
    rows = "".join(
        f"<tr><td><a href='/machine?m={quote(cust + '|' + i)}&tab=fix'>{esc(i.split(':')[0])}</a></td>"
        f"<td>{esc(vers.get(i) or 'unknown')}</td><td>"
        + (expected_off.badge(c, i) if up[(c, i)] != 1 else
           "<span class='badge ok'>latest</span>" if vers.get(i) == AGENT_VERSION else "<span class='badge warn'>update due</span>")
        + "</td></tr>" for c, i in sorted(up))
    behind = sum(1 for (c, i), v in up.items() if v == 1 and vers.get(i) != AGENT_VERSION)
    try:   # hub 2.58.0
        import agent_jobs
        jobc = agent_jobs.card(cust, CSRF, esc, _since, _cert_fp(), TLS_ON, [i for (c, i) in up])
    except Exception:
        logging.exception("job channel card failed")
        jobc = "<div class=card id=jobchannel><h2>Job channel</h2><div class='notice err'>This card failed to load: see journalctl -u monitoring-hub.</div></div>"
    return jobc + (f"<div class=card><h2>Monitoring agent</h2><p>Latest agent is <b>v{AGENT_VERSION}</b>. "
            f"{behind} online machine{'s' if behind != 1 else ''} need{'s' if behind == 1 else ''} updating.</p>"
            f"<form method=post action=/actions/agent-all style='margin:6px 0 12px'><input type=hidden name=csrf value='{CSRF}'>"
            f"<input type=hidden name=back value=agents><input type=hidden name=c value='{esc(cust)}'>"
            "<button>Update agents on all online machines now</button></form>"
            f"<table><tr><th>Machine</th><th>Agent</th><th></th></tr>{rows}</table>"
            + ("<p class=muted>Machines also pick up the new agent from the share at their next restart.</p></div>"
               + agent_share_card(cust, up) if not workgroup else
               "<p class=muted>No domain here, so there's no file share or startup policy: the button above has each PC download the "
               "agent from the hub's GitHub release (Settings &gt; Hub upkeep &gt; Updates from GitHub) and install it, keeping its "
               "Prometheus address and WinRM settings. PCs without an admin account on the hub are skipped.</p></div>"))


def programs_rows(cust, inst, hid, name):
    """Machine > Fix it: the installed programs, each with Uninstall (hub 2.36.0). Suggested removals first."""
    import software
    try:
        progs = software.programs(cust, inst)
    except Exception:
        return ""
    if not progs:
        return "<p class=muted>Installed programs appear here once the agent has reported them.</p>"
    rows, nsug = [], 0
    inv = _first_val(f'max(monitoring_inventory_timestamp_seconds{{customer="{cust}",instance="{inst}"}})')
    for n in sorted(progs, key=lambda n: (not software.suggestion(n), n.lower())):
        e = progs[n]
        why_keep, why_go = software.protected(n), software.suggestion(n)
        nsug += bool(why_go)
        conf = f"Uninstall {n} from {name}? It runs silently as SYSTEM; open copies of it close."
        act = (f"<span class=muted title='{esc(why_keep)}'>kept</span>" if why_keep else
               f"<form method=post action=/actions/fix style='display:inline' onsubmit=\"return confirm({_js(conf)})\">{hid}"
               f"<input type=hidden name=back value=fix><input type=hidden name=fix value=uninstall-program>"
               f"<input type=hidden name=program value='{esc(n)}'><button class=sec style='min-height:30px;padding:3px 10px;font-size:13px'>Uninstall</button></form>")
        rows.append(f"<tr class=pr data-n='{esc(n.lower())}'><td>{esc(n)}"
                    + (f" <span class='badge warn' title='{esc(why_go)}'>suggest removing</span><div class=muted>{esc(why_go)}</div>" if why_go else "")
                    + f"</td><td data-l=Version>{esc(', '.join(sorted(e['versions']))[:40])}</td><td class=muted data-l=Publisher>{esc(e['publisher'][:40])}</td><td>{act}</td></tr>")
    return (f"<details{' open' if nsug else ''} style='margin-top:10px'><summary><b>Installed programs ({len(progs)})</b>"
            + (f" <span class='badge warn'>{nsug} suggested to remove</span>" if nsug else "") + "</summary>"
            + _filter_box() + "<div style='overflow-x:auto;max-height:520px;overflow-y:auto'><table class=stack><tr class=h><th>Program</th><th>Version</th><th>Publisher</th><th></th></tr>"
            + "".join(rows) + "</table></div><p class=muted>"
            + (f"As of the machine's last inventory, {_ago(inv)} (it runs nightly, at startup and after an uninstall). " if inv else "")
            + "Uninstalls run silently as SYSTEM. Programs that can only be removed by "
            "clicking through their own uninstaller are reported, not forced. Monitoring, Sophos, RustDesk, WireGuard, runtimes, "
            "drivers and Windows parts are kept.</p></details>")


def firewall_card(cust):
    """Customer > All PCs: add a firewall exception to every PC at once, and what the hub has added (hub 2.70.0)."""
    import firewall
    from web_machine import firewall_form
    hidc = f"<input type=hidden name=csrf value='{CSRF}'><input type=hidden name=c value='{esc(cust)}'>"
    try:
        have = firewall.added(cust)
    except Exception:
        have = {}
    sm = "min-height:30px;padding:3px 10px;font-size:13px"
    trs = []
    for n in sorted(have, key=str.lower):
        e = have[n]
        ms = sorted(m.split(":")[0] for m in e["machines"])
        conf = f"Remove the firewall exception '{n}' from every PC that's on now?"
        try:
            what = firewall.describe(e)
        except Exception:
            what = ""
        trs.append(f"<tr><td><b>{esc(n)}</b><div class=muted>{esc(what)}</div>"
                   + (f"<div class=muted>{esc(e.get('why', ''))}</div>" if e.get("why") else "")
                   + f"</td><td data-l=On>{esc(', '.join(ms[:8]) + (f' and {len(ms) - 8} more' if len(ms) > 8 else ''))}</td>"
                   f"<td><form method=post action=/actions/firewall-all style='display:inline' onsubmit=\"return confirm({_js(conf)})\">{hidc}"
                   f"<input type=hidden name=back value=pcs><input type=hidden name=op value=remove><input type=hidden name=servers value=1>"
                   f"<input type=hidden name=rule value='{esc(n)}'><button class=sec style='{sm}'>Remove from all</button></form></td></tr>")
    table = ("<div style='overflow-x:auto'><table class=stack><tr class=h><th>Exception</th><th>On</th><th></th></tr>"
             + "".join(trs) + "</table></div>") if trs else "<p class=muted>The hub hasn't added any firewall exceptions here yet.</p>"
    extra = "<label class=chk style='align-self:center'><input type=checkbox name=servers value=1> Servers too</label>"
    return (f"<div class=card id=firewall><h2>Firewall exceptions</h2><p class=muted>People without admin rights can't allow a "
            "program through Windows Firewall. Add the exception here for every PC that's on (one at a time), or from a "
            "machine's Fix it tab for just that one, where you also see the programs Windows is blocking.</p>" + table
            + "<details style='margin-top:10px'><summary><b>Add an exception to every PC</b></summary>"
            + firewall_form(hidc, "pcs", "the PC", action="/actions/firewall-all", extra=extra, heading=False)
            + "<p class=muted>PCs that are off are listed in the result: add it from their Fix it tab later. The same name again "
            "replaces the exception. Remote Desktop, file sharing, WinRM, SSH and SQL Server are never opened to 'Anywhere'.</p></details></div>")


def programs_card(cust):
    """Customer > All PCs: every program on the PCs, suggested removals first, uninstall from all at once."""
    import software
    try:
        progs = software.programs(cust)
    except Exception:
        return ""
    if not progs:
        return ""
    ws = {l.get("instance", "") for l, _ in _safe_prom(f'up{{customer="{cust}",job="windows",role="workstation"}}')}
    hidc = (f"<input type=hidden name=csrf value='{CSRF}'><input type=hidden name=c value='{esc(cust)}'><input type=hidden name=back value=pcs>")

    def row(n, e):
        pcs = sorted(m.split(":")[0] for m in e["machines"] if m in ws)
        srvs = sorted({m.split(":")[0] for m in e["machines"] if m not in ws})
        why_keep, why_go = software.protected(n), software.suggestion(n)
        conf = f"Uninstall {n} from {len(pcs)} PC{'s' if len(pcs) != 1 else ''} ({', '.join(pcs[:8])}{'...' if len(pcs) > 8 else ''})? Each runs silently; open copies close."
        act = ("<span class=muted>kept</span>" if why_keep else "" if not pcs else
               f"<form method=post action=/actions/uninstall-all style='display:inline' onsubmit=\"return confirm({_js(conf)})\">{hidc}"
               f"<input type=hidden name=program value='{esc(n)}'><button class=sec style='min-height:30px;padding:3px 10px;font-size:13px'>"
               f"Uninstall from {len(pcs)} PC{'s' if len(pcs) != 1 else ''}</button></form>")
        where = esc(", ".join(pcs[:6]) + (f" and {len(pcs) - 6} more PCs" if len(pcs) > 6 else ""))
        if srvs:
            where += (("<br>" if pcs else "") + f"<span class=muted>{'Servers' if len(srvs) != 1 else 'Server'}: </span>"
                      + esc(", ".join(srvs)))
        allm = " ".join(pcs + srvs).lower()
        return (f"<tr class=pr data-n='{esc(n.lower() + ' ' + allm)}' title='{esc(', '.join(pcs + srvs))}'><td>{esc(n)}<div class=muted>{esc(e['publisher'][:50])}</div>"
                + (f"<div class=muted><span class='badge warn'>suggest removing</span> {esc(why_go)}</div>" if why_go else "")
                + f"</td><td data-l=On>{where}</td><td>{act}</td></tr>")
    sug = sorted(n for n in progs if software.suggestion(n) and not software.protected(n))
    top = ("<p>Suggested to remove:</p><div style='overflow-x:auto'><table class=stack><tr class=h><th>Program</th><th>On</th><th></th></tr>"
           + "".join(row(n, progs[n]) for n in sug) + "</table></div>") if sug else "<p>Nothing on the PCs looks worth removing.</p>"
    allp = "".join(row(n, progs[n]) for n in sorted(progs, key=str.lower) if not n.startswith(__import__("docs").NOISE_SW))
    return (f"<div class=card id=programs><h2>Installed programs</h2>{top}"
            f"<details style='margin-top:10px'><summary><b>All programs ({len(progs)})</b></summary>{_filter_box('Filter by program or machine')}"
            f"<div style='overflow-x:auto;max-height:560px;overflow-y:auto'><table class=stack><tr class=h><th>Program</th><th>On</th><th></th></tr>{allp}</table></div></details>"
            "<p class=muted>Uninstalls run silently as SYSTEM, one PC at a time. Servers are left out here (use the server's Fix it tab). "
            "The hub keeps the monitoring, Sophos, RustDesk, WireGuard, runtimes, drivers and Windows parts.</p></div>")


def pcs_tab(cust):
    """Customer > All PCs: settings pushed to every PC at once."""
    return (f"<div class=card><h2>Wake-on-LAN</h2><p class=muted>Turns on Wake-on-LAN in Windows on every PC and laptop "
            "(the BIOS setting still has to be done by hand).</p>"
            f"<form method=post action=/actions/wol-all><input type=hidden name=c value='{esc(cust)}'><input type=hidden name=back value=pcs>"
            f"<input type=hidden name=csrf value='{CSRF}'><button class=sec>Set up Wake-on-LAN on all PCs</button></form></div>"
            + _power_use(cust) + programs_card(cust) + firewall_card(cust) + power_card(cust) + cpu_temp_card(cust) + slim_card(cust)
            + eventlogs_card(cust))


def eventlogs_card(cust):
    """Customer > All PCs: clear Event Viewer's main logs on every PC at once (hub 2.45.0)."""
    conf = ("Clear Application, System, Setup and the other main event logs (not Security) on every online PC and laptop? "
            "Each PC keeps a copy for 14 days. Servers are left out.")
    return (f"""<div class=card id=eventlogs><h2>Event logs</h2><p>Empties Event Viewer's main logs (Application, System, Setup and the
other classic logs, not Security) on every online PC and laptop, so problems from now on stand out. Each PC saves a copy to
C:\\ProgramData\\monitoring\\eventlog-backup first and keeps it 14 days. The hub's crash and blue screen counts start again from zero.</p>
<form method=post action=/actions/eventlogs-all onsubmit="return confirm({_js(conf)})">
<input type=hidden name=csrf value='{CSRF}'><input type=hidden name=c value='{esc(cust)}'><input type=hidden name=back value=pcs>
<button class=sec>Clear event logs on all PCs</button></form>
<p class=muted>Servers, and the Security log, only from a machine's own Fix it tab.</p></div>""")


def remote_tab(cust):
    """Customer > Remote access: laptop VPN and RustDesk."""
    return wg_card(cust) + rustdesk_card(cust)


def wg_card(cust):
    import wgvpn
    from urllib.parse import quote
    st, laps, gws = wgvpn.settings(cust), wgvpn.laptops(cust), wgvpn.gateways(cust)
    hidc = (f"<input type=hidden name=csrf value='{CSRF}'><input type=hidden name=c value='{esc(cust)}'>"
            "<input type=hidden name=back value=remote>")
    key_badge = "<span class='badge ok'>saved</span>" if wgvpn.ready(cust) else "<span class='badge warn'>needed</span>"
    gw = ("".join(f"<li>{esc(g['site'].title())}: router {esc(g['gateway'])} <span class=muted>({esc(g['mac'])})</span></li>" for g in gws)
          if gws else "<li class=muted>Not found yet: it's done automatically the first time a laptop is set up.</li>")
    rows = ""
    for m, r in sorted(laps.items()):
        btn = (f"<form method=post action=/actions/wgvpn style='display:inline'>{hidc}<input type=hidden name=op value={'unmark' if r.get('router') else 'mark'}>"
               f"<input type=hidden name=m value='{esc(cust)}|{esc(m)}'><button class=sec style='min-height:30px;padding:3px 10px;font-size:13px'>"
               f"{'Undo' if r.get('router') else 'Done'}</button></form>")
        rows += (f"<tr><td><a href='/machine?m={quote(cust + '|' + m)}&tab=fix'>{esc(m)}</a></td><td>{esc(r['ip'])}</td>"
                 f"<td style='font-family:monospace;font-size:12px;word-break:break-all'>{esc(r['pubkey'])}</td>"
                 + "<td>" + ("<span class='badge ok'>added</span>" if r.get("router") else "<span class='badge warn'>add it</span>") + f" {btn}</td></tr>")
    table = (f"<h3>Laptops <span class=badge>{len(laps)}</span></h3><p class=muted>On the main DrayTek: VPN and Remote Access &gt;&gt; "
             "Remote Dial-in User &gt; a free index: tick <b>Enable this account</b>, Username = the laptop name, Allowed Dial-In "
             "Type <b>WireGuard</b> only, paste the <b>peer public key</b>, tick <b>Assign Static IP Address</b> and enter the "
             "VPN address. Then press Done here so you know it's on the router.</p>"
             f"<div class=tw><table><tr><th>Laptop</th><th>VPN address</th><th>Peer public key (for the router)</th><th>Router</th></tr>{rows}</table></div>"
             if laps else "<p class=muted>No laptops set up yet.</p>")
    allf = (f"""<form method=post action=/actions/wgvpn style='margin-top:12px' onsubmit="return confirm({_js('Set up the always-on VPN on every online laptop? Each takes a minute or two. Their old L2TP connection keeps working.')})">{hidc}
<input type=hidden name=op value=all><button>Set up the VPN on all laptops</button></form>""" if wgvpn.ready(cust) else "")
    chk = " checked" if st.get("riverside") else ""
    return (f"""<div class=card id=wgvpn><h2>Laptop VPN (WireGuard)</h2>
<p class=muted>An always-on VPN for laptops: starts at boot (before anyone logs in), pauses itself at the main office and Riverside,
and each laptop has its own key. The old L2TP VPN keeps working until you switch it off.</p>
<p>Main router's WireGuard public key {key_badge}</p>
<form method=post action=/actions/wgvpn autocomplete=off>{hidc}<input type=hidden name=op value=settings>
<label class=fl>Main router's WireGuard public key <span class=muted>(main DrayTek: VPN and Remote Access &gt;&gt; WireGuard &gt; Server Public Key; leave empty to keep the saved one)</span>
<input name=server_key placeholder='{'(saved)' if wgvpn.ready(cust) else '44 characters ending in ='}'></label>
<div class=grid2>
<label class=fl>Office public address<input name=endpoint value='{esc(st['endpoint'])}'></label>
<label class=fl>Port<input name=port value='{esc(st['port'])}'></label>
<label class=fl>Laptop VPN addresses from <span class=muted>(outside the DHCP and L2TP ranges)</span><input name=pool_start value='{esc(st['pool_start'])}'></label>
<label class=fl>to<input name=pool_end value='{esc(st['pool_end'])}'></label>
<label class=fl>DNS servers (the DCs)<input name=dns value='{esc(st['dns'])}'></label>
<label class=fl>Domain<input name=domain value='{esc(st['domain'])}'></label></div>
<label style='display:flex;gap:8px;align-items:center;margin:8px 0'><input type=checkbox name=riverside value=1{chk}> Also reach the Riverside office's PCs (192.168.70.x) over the VPN
<span class=muted>(leave off unless needed: it clashes with any home network that uses the same range)</span></label>
<button>Save</button></form>
<h3>Office networks</h3><ul>{gw}</ul>
<form method=post action=/actions/wgvpn>{hidc}<input type=hidden name=op value=learn><button class=sec>Find the office routers again</button></form>
{table}{allf}</div>""")


def agent_share_card(cust, up):
    import agent_publish as P
    import github_update as G
    s = P.settings(cust)
    host = s.get("host") or P.guess_host(cust)
    servers = sorted(i for (c, i), v in up.items() if c == cust)
    try:
        roles = {l.get("instance"): l.get("role", "") for l, _ in prom(f'up{{customer="{cust}",job="windows"}}')}
        servers = [i for i in servers if roles.get(i) != "workstation"] or servers
    except Exception:
        pass
    opts = "".join(f"<option value='{esc(i)}'{' selected' if i == host else ''}>{esc(i)}</option>" for i in servers)
    if s.get("published") == AGENT_VERSION:
        st = f"<p><span class='badge ok'>on the share</span> Agent v{AGENT_VERSION} was put on the share {_since(s.get('at'))} by {esc(s.get('by', ''))}.</p>"
    else:
        st = (f"<p>The hub can copy agent <b>v{AGENT_VERSION}</b> from GitHub onto the share itself, then update every online machine.</p>"
              + (f"<div class='notice err'>Last try: {esc(s['last_error'])}</div>" if s.get("last_error") else ""))
    gh = "" if G.configured() else "<p class=muted>Needs the GitHub token first (Settings > Hub upkeep > Updates from GitHub).</p>"
    return f"""<div class=card><h2>Agent on the file share</h2>{st}{gh}
<form method=post action=/actions/agent-publish onsubmit="return confirm({_js(f'Put agent v{AGENT_VERSION} on the share and update every online machine?')})">
<input type=hidden name=csrf value='{CSRF}'><input type=hidden name=c value='{esc(cust)}'><input type=hidden name=back value=agents>
<button>Put agent v{AGENT_VERSION} on the share and update all</button></form>
<details style='margin-top:8px'{'' if host else ' open'}><summary class=muted>File server and automatic updates</summary>
<form method=post action=/actions/agent-share><input type=hidden name=csrf value='{CSRF}'><input type=hidden name=c value='{esc(cust)}'><input type=hidden name=back value=agents>
<p>File server that holds the agent share: <select name=host><option value=''>(pick one)</option>{opts}</select></p>
<p>Agent folder on that server <span class=muted>(only if the hub can't work it out from the share name)</span>:
<input name=path class=fxi value='{esc(s.get('path', ''))}' placeholder='e.g. D:\\Data\\Shared\\IT\\step4-agent-windows\\agent'></p>
<p><label class=chk><input type=checkbox name=auto value=1{' checked' if s.get('auto') else ''}> Automatically: after the hub updates to a new version,
put the new agent on the share and update all online machines (you get an email each time)</label></p>
<button>Save</button></form></details></div>"""


def cpu_temp_card(cust):
    try:
        on = {l.get("instance"): v for l, v in prom(f'max by (instance) (last_over_time(monitoring_cpu_temperature_enabled{{customer="{cust}"}}[1h]))')}
        t = {l.get("instance"): v for l, v in prom(f'max by (instance) (monitoring_cpu_temperature_celsius{{customer="{cust}"}})')}
    except Exception:
        on, t = {}, {}
    n_on = sum(1 for v in on.values() if v == 1)
    hot = sorted((i for i, v in t.items() if v >= 80), key=lambda i: -t[i])
    hl = ("<p>Running hot: " + ", ".join(f"{esc(i)} ({t[i]:.0f}&deg;C)" for i in hot) + "</p>") if hot else ""
    return f"""<div class=card><h2>CPU temperature and power</h2><p>{n_on} PC{'s' if n_on != 1 else ''} report their CPU temperature and power use.</p>{hl}
<form method=post action=/actions/cputemp-all onsubmit="return confirm({_js('Turn on CPU temperature on every online desktop PC? It installs the small signed PawnIO driver on each; nothing restarts.')})">
<input type=hidden name=csrf value='{CSRF}'><input type=hidden name=c value='{esc(cust)}'><input type=hidden name=back value=pcs>
<button class=sec>Turn on for all PCs</button></form>
<p class=muted>Servers and VMs are left out. One machine at a time: Machines > Fix it > Turn on CPU temperature and power.</p></div>"""


def power_card(cust):
    try:
        rows = prom(f'max by (instance) (last_over_time(monitoring_power_high_performance{{customer="{cust}"}}[2d])) '
                    f'unless on (instance) max by (instance) (last_over_time(monitoring_is_laptop{{customer="{cust}"}}[2d])) == 1')
        plans = {l.get("instance"): l.get("plan", "") for l, _ in prom(f'last_over_time(monitoring_power_plan_info{{customer="{cust}"}}[2d])')}
    except Exception:
        rows, plans = [], {}
    low = sorted(l.get("instance", "") for l, v in rows if v == 0)
    ok = sum(1 for _, v in rows if v == 1)
    lst = (f"<p>Still saving power: {', '.join(esc(i.split(':')[0]) + (' (' + esc(plans[i]) + ')' if plans.get(i) else '') for i in low)}</p>"
           if low else ("<p class=muted>Machines report their power plan from agent 1.3.0 onwards.</p>" if not rows else ""))
    return (f"""<div class=card><h2>Power plans</h2><p>{ok} of {len(rows)} desktops and servers run on <b>High performance</b> (laptops are left alone).</p>{lst}
<form method=post action=/actions/power-all onsubmit="return confirm({_js('Switch every online desktop PC and server (not laptops) to the High performance power plan? Sleep and screen-off times are kept.')})">
<input type=hidden name=csrf value='{CSRF}'><input type=hidden name=c value='{esc(cust)}'><input type=hidden name=back value=pcs>
<button class=sec>Switch all desktops and servers to High performance</button></form>
<p class=muted>To keep it that way for good, also set the Group Policy described in INSTALL-GUIDE Part O.</p></div>""")


def slim_card(cust):
    import slim
    try:
        rows = prom(f'max by (customer, instance) (last_over_time(monitoring_windows_slim_version{{customer="{cust}"}}[2d])) '
                    f'and on (customer, instance) up{{customer="{cust}",job="windows",role="workstation"}}')
    except Exception:
        rows = []
    todo = sorted(l.get("instance", "").split(":")[0] for l, v in rows if v < slim.SLIM_VERSION)
    ok = sum(1 for _, v in rows if v >= slim.SLIM_VERSION)
    lst = (f"<p>Not done yet: {esc(', '.join(todo))}</p>" if todo
           else ("<p class=muted>Machines report this from agent 1.3.1 onwards.</p>" if not rows else ""))
    return (f"""<div class=card><h2>Slim down Windows</h2><p>{ok} of {len(rows)} PCs and laptops are slimmed down: telemetry, widgets,
Edge background running, Bing in Start, Copilot, Recall, Xbox and unused services off, consumer apps removed.</p>{lst}
<form method=post action=/actions/slim-all onsubmit="return confirm({_js('Slim down Windows on every online PC and laptop (servers are skipped)? Consumer apps (Xbox, Solitaire, Clipchamp, News...) are removed for all users. Nothing restarts.')})">
<input type=hidden name=csrf value='{CSRF}'><input type=hidden name=c value='{esc(cust)}'><input type=hidden name=back value=pcs>
<button class=sec>Slim down all PCs</button></form>
<p class=muted>Frees a few hundred MB of memory and some background CPU and network on PCs; it won't fix a PC that's short of RAM.
Search, printing, OneDrive, the Store, work Teams, Outlook and WhatsApp are untouched. Undo per machine: Fix it > Other fixes. Servers aren't included here: slim one from its Fix tab and it gets a smaller, server-safe set.
To keep it that way for good, also set the Group Policies in INSTALL-GUIDE Part Q.</p></div>""")


def rustdesk_card(cust):
    import rustdesk
    st = rustdesk.settings(cust)
    ok = lambda b: "<span class='badge ok'>saved</span>" if b else "<span class='badge warn'>not set</span>"
    when_ = (f" Last changed by {esc(st['saved_by'])} on {datetime.fromtimestamp(st['saved_at']):%d %b %H:%M}."
             if st.get("saved_at") else "")
    hidc = (f"<input type=hidden name=csrf value='{CSRF}'><input type=hidden name=c value='{esc(cust)}'>"
            "<input type=hidden name=back value=remote>")
    ready = st["config"] and st["password"]
    allf = (f"""<form method=post action=/actions/rustdesk style='margin-top:12px' onsubmit="return confirm({_js('Install RustDesk where it is missing and apply your server settings and permanent password on every online machine in this group? Each takes up to a few minutes.')})">{hidc}
<input type=hidden name=op value=all><select name=scope style='width:auto;max-width:100%'><option value=pcs>PCs and laptops</option>
<option value=all>PCs, laptops and servers (not domain controllers)</option></select> <button>Set up RustDesk on all</button></form>"""
            if ready else "<p class=muted>Save both to switch on the set-up buttons (here and on each machine's Fix it tab).</p>")
    return (f"""<div class=card id=rustdesk><h2>RustDesk (remote control)</h2>
<p class=muted>Your own RustDesk server's settings and the permanent password the hub puts on every machine it sets up.
Both are kept on the hub only (readable by root), never shown again, logged or emailed.{when_}</p>
<p>Server settings {ok(st['config'])} &nbsp; Permanent password {ok(st['password'])}</p>
<form method=post action=/actions/rustdesk autocomplete=off>{hidc}<input type=hidden name=op value=settings>
<label class=fl>Server config string <span class=muted>(in RustDesk on a PC that's already set up: Settings &gt; Network &gt; ID/Relay server &gt; Export server config; leave empty to keep the saved one)</span>
<textarea name=config rows=3 style='width:100%;font-family:monospace' placeholder='{'(saved, paste a new one to replace it)' if st['config'] else 'paste the exported string here'}'></textarea></label>
<label class=fl>Permanent password <span class=muted>(8 to 64 characters, no spaces or quotes; leave empty to keep the saved one)</span>
<input type=password name=pw autocomplete=new-password></label>
<label class=fl>Same password again<input type=password name=pw2 autocomplete=new-password></label>
<button>Save</button></form>{allf}</div>""")


# names from the other page modules, imported last so the modules can use each other's functions
from web_core import (  # noqa: E402
    CSRF, CUST_TABS, _ago, _by_machine, _filter_box, _findings_list,
    _first_val, _js, _power_use, _safe_prom, _since, cust_label,
    customers, demote, form, notice, subtabs, table,
    uk_text,
)
from web_actions import (  # noqa: E402
    cve_page, patch_night_cards, recent_security, reports_page,
)
from web_machine import (  # noqa: E402
    activity,
)

from web_core import TLS_ON, _cert_fp  # noqa: E402  (hub 2.58.0 job channel card)
