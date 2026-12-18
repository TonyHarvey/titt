"""Customer > Network (hub 2.67.0): the site map (sitemap.py), recent incidents (incidents.py) and how to add switches
and the phone system. Part of the web page; imported by web_customer."""
import logging
import time
from datetime import datetime
from urllib.parse import quote
from zoneinfo import ZoneInfo

from common import esc

UK = ZoneInfo("Europe/London")
KIND = {"phone": "phone", "ap": "Wi-Fi access point", "switch": "switch", "printer": "printer", "network": "network kit"}


def _site_title(site):
    return "Main office" if site == "main" else "Home" if site == "home" else site.replace("-", " ").title() + " office"


def _when(t):
    return datetime.fromtimestamp(t, UK).strftime("%a %d %b %H:%M") if t else ""


def _dev_html(cust, d):
    if d["machine"]:
        nm = (f"<a href='/machine?m={quote(cust + '|' + d['machine'])}&tab=health'><b>{esc(d['machine'])}</b></a>")
    elif d["name"]:
        nm = f"<b>{esc(d['name'])}</b>"
    else:
        nm = "<span class=muted>unnamed device</span>"
    bits = [x for x in (d["ip"], d["mac"]) if x]
    k = KIND.get(d["kind"], "")
    tag = ""
    if k:
        tag = (f" <span class='badge mute' title='{'from its LLDP announcement' if d['how'] == 'lldp' else 'from the maker code in its address'}'>"
               f"{esc((d['maker'] + ' ') if d['maker'] else '')}{esc(k)}</span>")
    if not d["known"] and not d["machine"]:
        tag += " <span class='badge warn' title='Not marked as known on Customer &gt; Security &gt; Devices'>new</span>"
    moved = ""
    b = d.get("before")
    if b and b.get("switch"):
        moved = (f"<div class=muted>moved here {esc(_when(d.get('since')))}, was on {esc(b['switch'])} "
                 f"{esc(b.get('port_name') or '')}</div>")
    return f"<div>{nm}{tag} <span class=muted>{esc(' · '.join(bits))}</span>{moved}</div>"


def _port_row(cust, p):
    st = ("<span class='badge mute'>off (disabled)</span>" if not p.get("admin_up") else
          "<span class='badge ok'>up</span>" if p.get("up") else "<span class='badge mute'>nothing plugged in</span>"
          if p.get("up") is False else "<span class=muted>?</span>")
    if p.get("up") and p.get("mbps"):
        sp = p["mbps"]
        st += (f" <span class=muted style='white-space:nowrap'>{sp // 1000} Gb/s</span>" if sp >= 1000
               else f" <span class=muted style='white-space:nowrap'>{sp} Mb/s</span>")
    what = []
    if p.get("uplink"):
        what.append(f"<div><b>to {esc(p.get('to') or 'another switch')}</b> <span class=muted>(link between switches; "
                    f"{p['seen']} addresses pass through it)</span></div>")
    for x in p.get("neighbours", []):
        if p.get("uplink") or not (x.get("name") or x.get("desc")):
            continue
        if not p["devices"]:
            what.append(f"<div>{esc(x['name'] or x['desc'][:60])} <span class=muted>(LLDP)</span></div>")
    what += [_dev_html(cust, d) for d in p["devices"]]
    hints = "".join(f"<div class='{'bad-text' if t == 'bad' else 'warn-text' if t == 'warn' else 'muted'}'>{esc(x)}</div>"
                    for t, x in p.get("hints", []))
    name = esc(p.get("name") or p["ifIndex"]) + (f"<div class=muted>{esc(p['alias'])}</div>" if p.get("alias") else "")
    return (f"<tr><td data-l=Port><b>{name}</b></td><td data-l=Status>{st}</td>"
            f"<td data-l='Plugged in'>{''.join(what) or '<span class=muted>-</span>'}{hints}</td></tr>")


def _switch_card(cust, sw):
    busy = [p for p in sw["ports"] if p.get("up") or p["devices"] or p.get("uplink") or p.get("hints")]
    idle = [p for p in sw["ports"] if p not in busy and not str(p.get("name", "")).lower().startswith(("vlan", "lo", "cpu", "trk"))]
    warn = sum(1 for p in sw["ports"] for t, _ in p.get("hints", []) if t in ("warn", "bad"))
    head = (f"<span class='badge {'ok' if sw['answering'] else 'bad'}'>{'answering' if sw['answering'] else 'not answering'}</span>"
            + (f" <span class='badge warn'>{warn} port{'s' if warn != 1 else ''} to check</span>" if warn else ""))
    to = f"<p class=muted>Connected to {esc(', '.join(sw['to']))}.</p>" if sw.get("to") else ""
    ui = (f" <a href='{esc(sw['ui'])}' target=_blank rel=noopener style='font-size:13px;font-weight:400'>Open its web page</a>" if str(sw.get("ui", "")).startswith(("http://", "https://")) else "")
    rows = "".join(_port_row(cust, p) for p in busy)
    more = (f"<details><summary>{len(idle)} empty ports</summary><table class=stack><tr class=h><th>Port</th><th>Status</th>"
            f"<th>Plugged in</th></tr>{''.join(_port_row(cust, p) for p in idle)}</table></details>") if idle else ""
    return (f"<div class=card><h2>{esc(sw['name'])} {head}{ui}</h2>{to}"
            + (f"<table class=stack><tr class=h><th>Port</th><th>Status</th><th>Plugged in</th></tr>{rows}</table>" if rows
               else "<p class=muted>No ports in use reported yet (the switch is read every 2 minutes).</p>")
            + more + "</div>")


def _phones(cust, site, n_site):
    """The phone system line for a site: server checks (add-voip.sh) and phones seen on the network."""
    out = []
    for ph in n_site.get("phones", []):
        if not ph["working"]:
            out.append(f"<span class='badge bad'>{esc(ph['name'])}: not answering</span>")
            continue
        bits = []
        if ph.get("ping_ms_last_15m") is not None:
            bits.append(f"{ph['ping_ms_last_15m']:.0f} ms")
        if ph.get("jitter_ms_last_15m") is not None:
            bits.append(f"jitter {ph['jitter_ms_last_15m']:.0f} ms")
        if ph.get("packet_loss_pct_last_hour", 0) >= 0.5:
            bits.append(f"{ph['packet_loss_pct_last_hour']:.0f}% loss")
        bad = (ph.get("jitter_ms_last_15m") or 0) > 30 or ph.get("packet_loss_pct_last_hour", 0) > 2
        out.append(f"<span class='badge {'warn' if bad else 'ok'}'>{esc(ph['name'])}: {esc(', '.join(bits) or 'answering')}</span>")
    return " ".join(out)


def network_tab(cust, csrf, q):
    import sitemap
    h = []
    try:
        import incidents
        h.append(incidents.recent_card(cust))
    except Exception:
        logging.exception("incidents card failed")
    try:
        m = sitemap.build(cust, fresh=q.get("fresh") == "1")
    except Exception as e:
        logging.exception("site map failed")
        return "".join(h) + f"<div class='notice err'>Site map failed: {esc(e)}</div>"
    try:
        from common import network_snapshot
        snap = network_snapshot(cust)
    except Exception:
        snap = {"sites": {}}
    sites = sorted(set(m["sites"]) | set(snap.get("sites", {})), key=lambda s: (s != "main", s))
    if not sites:
        h.append("<div class='card empty'>Nothing to map yet: the routers' address tables (INSTALL-GUIDE Part S) and "
                 "managed switches (Part AT) fill this page.</div>")
    for site in sites:
        s = m["sites"].get(site, {"routers": [], "switches": [], "loose": []})
        phones_line = _phones(cust, site, snap.get("sites", {}).get(site, {}))
        n_phones = sum(1 for x in s["switches"] for p in x["ports"] for d in p["devices"] if d["kind"] == "phone") + \
            sum(1 for d in s["loose"] if d["kind"] == "phone")
        rts = " ".join(f"<span class='badge {'ok' if r['answering'] else 'warn'}'>{esc(r['name'])}</span>" for r in s["routers"])
        h.append(f"<h2 style='margin-top:18px'>{esc(_site_title(site))}</h2><div class=card><p>"
                 + (f"Router {rts}. " if rts else "")
                 + (f"{len(s['switches'])} managed switch{'es' if len(s['switches']) != 1 else ''}. " if s["switches"] else "No managed switches added. ")
                 + (f"{n_phones} phone{'s' if n_phones != 1 else ''} seen. " if n_phones else "")
                 + "</p>" + (f"<p><b>Phone system:</b> {phones_line}</p>" if phones_line else "") + "</div>")
        for sw in s["switches"]:
            h.append(_switch_card(cust, sw))
        if s["loose"]:
            title = "Not on a managed switch" if m["has_switches"] else "Devices the router knows"
            sub = ("On Wi-Fi, an unmanaged switch or the router's own ports." if m["has_switches"] else
                   "From the router's address table. Add the managed switches to see which port each one is on.")
            rows = "".join(f"<tr><td data-l=Device>{_dev_html(cust, d)}</td></tr>" for d in s["loose"][:300])
            h.append(f"<div class=card><h2>{esc(title)} <span class=muted>({len(s['loose'])})</span></h2><p class=muted>{sub}</p>"
                     f"<details{' open' if len(s['loose']) <= 15 else ''}><summary>Show them</summary>"
                     f"<table class=stack>{rows}</table></details></div>")
    h.append(f"""<div class=card><h2>Add switches and the phone system</h2>
<p>On the site's Prometheus container (site kit from the latest release, folder <code>network</code>), as root:</p>
<p><b>Managed switches</b> (once, with their read-only SNMP community; then one line per switch):<br>
<code>sh switches/install-switches.sh COMMUNITY</code><br><code>sh switches/add-switch.sh SW-MAIN-1 192.168.x.x main</code></p>
<p><b>Phone system</b> (pings its server for loss and jitter every 30 seconds):<br>
<code>sh add-voip.sh PHONES sip.provider.example main</code></p>
<p class=muted>INSTALL-GUIDE Part AT. The map refreshes every 2 minutes; <a href='/customer?c={quote(cust)}&tab=network&fresh=1'>refresh now</a>.
Built {esc(_when(m.get('built', time.time())))}.</p></div>""")
    return "".join(h)


def machine_port_line(cust, inst):
    """One line for a machine's Health tab: where it is plugged in, and anything wrong with that port."""
    try:
        import sitemap
        w = sitemap.where(cust, inst)
    except Exception:
        logging.exception("site map lookup failed")
        return ""
    if not w:
        return ""
    sp = w.get("mbps")
    speed = "" if not sp else f", {sp // 1000} Gb/s" if sp >= 1000 else f", {sp} Mb/s"
    hints = "".join(f"<div class='{'bad-text' if t == 'bad' else 'warn-text'}'>{esc(x)}</div>" for t, x in w["hints"] if t)
    moved = ""
    if w.get("before") and w["before"].get("switch"):
        moved = f" <span class=muted>(moved from {esc(w['before']['switch'])} {esc(w['before'].get('port_name') or '')})</span>"
    return (f"<p><b>Plugged into</b> <a href='/customer?c={quote(cust)}&tab=network'>{esc(w['switch'])} port "
            f"{esc(w['port_name'])}</a>{esc(speed)}{moved}</p>{hints}")
