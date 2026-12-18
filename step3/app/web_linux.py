"""Machine page for Proxmox and Linux hosts (hub 2.65.0).

Before 2.65.0 these hosts (node_exporter, job "linux") only had a card on Overview: they weren't in Machines or the
search, and the log lines their log sender keeps were only in Grafana. This page gives them a Health tab (the same
figures and alert thresholds as their Overview card, plus each file system) and a Logs tab. Windows-only tabs (Fix it,
Disk space, Performance...) aren't shown, because the hub has no way to run things on a Linux host.
"""
import logging
import time
from urllib.parse import quote

import expected_off
from common import esc, prom

TABS = [("health", "Health"), ("logs", "Logs")]
_CACHE = [0.0, []]


def hosts():
    """[(customer, instance, kind)] for every Linux / Proxmox host, kind "Proxmox host" or "Linux"."""
    if time.time() - _CACHE[0] > 60:
        try:
            rows = prom('max by (customer, instance, role) (up{job="linux"})')
            _CACHE[1] = sorted({(l.get("customer", ""), l.get("instance", ""),
                                 "Proxmox host" if l.get("role") == "proxmox-host" else "Linux") for l, _ in rows if l.get("instance")})
            _CACHE[0] = time.time()
        except Exception:
            logging.exception("linux host list failed")
    return _CACHE[1]


def find(cust, inst):
    for c, i, kind in hosts():
        if c == cust and i == inst:
            return kind
    return None


def _one(q):
    try:
        r = prom(q)
        return r[0][1] if r else None
    except Exception:
        return None


def page(q, cust, inst, kind, msg=""):
    from web_core import (CSRF, LFS, T_CPU, T_LDISK, T_LMEM, T_SWAP, _active_alerts, _ago, _again, _kpi, _when_tip,
                          cust_label, notice, same_machine, since_of, subtabs, tone)
    from web_overview import alert_links
    tab = q.get("tab", "health")
    if tab not in dict(TABS):
        tab = "health"
    sel = f"{cust}|{inst}"
    qs = quote(sel)
    s = f'customer="{cust.replace(chr(34), "")}",instance="{inst.replace(chr(34), "")}",job="linux"'
    up = _one(f"up{{{s}}}")
    down = up != 1
    mine = [(l, a, st) for l, a, st in _active_alerts() if same_machine(l, cust, inst)]
    badge = (expected_off.badge(cust, inst) if down and expected_off.is_set(cust, inst) else "<span class='badge bad'>down</span>" if down else
             f"<span class='badge {'bad' if any(l.get('severity') == 'critical' for l, _, _ in mine) else 'warn'}'>"
             f"{len(mine)} alert{'s' if len(mine) != 1 else ''}</span>" if mine else "<span class='badge ok'>healthy</span>")
    ui = ""
    try:
        for l, _ in prom(f"up{{{s}}}"):
            if l.get("ui", "").startswith("https://"):
                ui = l["ui"]
    except Exception:
        pass
    btns = f"<a class=btn href='{esc(ui)}' target=_blank rel=noopener>Open Proxmox</a>" if ui else ""
    try:
        off = "" if down else expected_off.toggle(cust, inst, CSRF, "overview")
    except Exception:
        off = ""
    h = [f"<div class=mhead><div><h1>{esc(inst.split(':')[0])}</h1><div class=tags style='margin-top:4px'>{badge}"
         f"<span class=badge>{esc(kind)}</span><span class=badge>{esc(cust_label(cust))}</span>{off}</div></div>"
         f"<div class=btns>{btns}</div></div>"]
    if mine:
        h.append("<div class=card style='padding:6px 18px'>" + "".join(
            f"<div class=alert><span class='badge {'bad' if l.get('severity') == 'critical' else 'warn'}'>{esc(l.get('severity', 'warning'))}</span>"
            f"<div class=what><b>{esc(l.get('alertname'))}</b>{_again(a)}<div class=muted>{esc(a.get('summary') or a.get('description') or '')}</div>"
            f"<div class=links style='margin-top:4px'>{alert_links(l)}</div></div><span class=when title='{esc(_when_tip(a, st))}'>{esc(_ago(since_of(a, st)))}</span></div>"
            for l, a, st in mine) + "</div>")
    h.append(subtabs(f"/machine?m={qs}", TABS, tab))
    h.append(notice(msg))
    if tab == "logs":
        import logs
        h.append(logs.logs_tab(q, sel, cust, inst, esc, job="linux"))
        return "".join(h)

    # --- Health: the same figures and thresholds as the host's Overview card
    if down:
        h.append("<div class=card><p class=muted style='margin:0'>The hub can't reach it right now, so these are its last figures.</p></div>")
    cpu = _one(f'100 - avg(rate(node_cpu_seconds_total{{{s},mode="idle"}}[5m])) * 100')
    mem = _one(f"100 - 100 * node_memory_MemAvailable_bytes{{{s}}} / node_memory_MemTotal_bytes{{{s}}}")
    memt = _one(f"node_memory_MemTotal_bytes{{{s}}} / 1e9")
    swt = _one(f"node_memory_SwapTotal_bytes{{{s}}}")
    swu = _one(f"node_memory_SwapTotal_bytes{{{s}}} - node_memory_SwapFree_bytes{{{s}}}")
    days = _one(f"(time() - node_boot_time_seconds{{{s}}}) / 86400")
    apt = _one(f"sum(apt_upgrades_pending{{{s}}})")
    rbt = _one(f"node_reboot_required{{{s}}}")
    temp = _one(f'max(node_hwmon_temp_celsius{{{s},chip=~".*(coretemp|k10temp|zenpower|18_3).*"}})')
    cores = _one(f'count(node_cpu_seconds_total{{{s},mode="idle"}})')
    sw = 100 * swu / swt if swt and swu is not None else None
    tiles = [_kpi("CPU", "-" if cpu is None else f"{cpu:.0f}%", f"{int(cores)} CPU threads" if cores else "", tone(cpu, *T_CPU)),
             _kpi("Memory used", "-" if mem is None else f"{mem:.0f}%", f"of {memt:.0f} GB" if memt else "", tone(mem, *T_LMEM)),
             _kpi("Swap used", "none" if not swt else "-" if sw is None else f"{sw:.0f}%",
                  f"of {swt / 1e9:.0f} GB" if swt else "no swap set up", tone(sw, *T_SWAP)),
             _kpi("Up for", "-" if days is None else f"{days:.0f} day{'s' if round(days) != 1 else ''}",
                  "restart needed (new kernel)" if rbt == 1 else "", "warn" if rbt == 1 else ""),
             _kpi("Updates waiting", "-" if apt is None else f"{int(apt)}", "" if apt is not None else "apt figures not sent",
                  "warn" if apt else "")]
    if temp is not None:
        tiles.append(_kpi("CPU temperature", f"{temp:.0f}°C", "", "bad" if temp >= 90 else "warn" if temp >= 80 else ""))
    h.append("<div class=kpis>" + "".join(tiles) + "</div>")
    fs = s + "," + LFS.replace('job="linux",', "")
    try:
        size = {l.get("mountpoint"): (l, v) for l, v in prom(f"node_filesystem_size_bytes{{{fs}}}")}
        avail = {l.get("mountpoint"): v for l, v in prom(f"node_filesystem_avail_bytes{{{fs}}}")}
    except Exception:
        size, avail = {}, {}
    if size:
        rows = []
        for mp, (l, sz) in sorted(size.items(), key=lambda x: -(1 - avail.get(x[0], 0) / (x[1][1] or 1))):
            pct = 100 * (1 - avail.get(mp, 0) / sz) if sz else 0
            rows.append(f"<tr><td data-l='File system'><b>{esc(mp)}</b> <span class=muted>{esc(l.get('fstype', ''))}</span></td>"
                        f"<td data-l=Used><div class=track style='min-width:120px' title='{pct:.0f}% used'><span class='{tone(pct, *T_LDISK)}' "
                        f"style='width:{max(min(pct, 100), 2):.0f}%'></span></div></td>"
                        f"<td data-l=Free style='white-space:nowrap'>{avail.get(mp, 0) / 1e9:.0f} GB free of {sz / 1e9:.0f} GB</td></tr>")
        h.append("<div class=card><h2>File systems</h2><div class=tw><table class=stack><tr class=h><th>File system</th><th>Used</th><th>Free</th></tr>"
                 + "".join(rows) + "</table></div></div>")
    if kind == "Proxmox host":
        h.append(f"<div class=card><h2>Containers and VMs</h2><p class=muted style='margin:0'>Each container's memory, disk and "
                 f"updates, and the host's own updates, are on <a href='/?c={quote(cust)}'>Overview &gt; {esc(cust_label(cust))}</a> "
                 f"under \"Containers and VMs on {esc(inst.split(':')[0])}\".</p></div>")
    h.append("<p class=muted>The hub watches this host but can't run fixes on it: Linux hosts have no agent. Its error and "
             f"warning log lines are on the <a href='/machine?m={qs}&tab=logs'>Logs</a> tab once the log sender is installed.</p>")
    return "".join(h)
