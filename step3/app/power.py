"""Power use (hub 2.34.0): estimated draw of each PC, the comms cabinet UPS and the servers, in watts, kWh and pounds.

Where the numbers come from:
  PCs      agent 1.5.0's sensor task (the one behind "Turn on CPU temperature and power") reads the power sensors HWInfo shows:
           CPU package (plus DRAM/platform where reported), graphics card, and a laptop battery's discharge rate. Parts
           without a sensor get typical figures and the total is divided by power-supply efficiency.
           -> monitoring_power_estimated_watts{method="sensors|platform|battery",kind}. An estimate, roughly +-20 %.
           Monitors aren't included.
  UPS      monitoring_ups_realpower_watts, or load % x nominal watts (APC over NUT): everything plugged into it.
  Servers  iDRAC dellAmperageReading{ptype="26"} (whole server) or iLO hpPowerSupplyWattsUsed (summed): measured.

kWh are worked out from 5-minute samples over the period; a PC that is off or asleep sends nothing and counts as 0.
"Out of hours" is before 7:00, from 19:00, and weekends (UK time). Price per kWh is set per customer on the
All PCs tab and kept in STATE_DIR/power.json.
"""
import json
import os
import time
from datetime import datetime
from zoneinfo import ZoneInfo

import actions as A
from common import esc, prom

SETTINGS = os.path.join(os.environ.get("STATE_DIR", "/var/lib/alert-assistant"), "power.json")
DEFAULT_PENCE = 25.0
UK = ZoneInfo("Europe/London")
STEP_MIN = 5
_CACHE = {}
METHODS = {"sensors": "estimate from sensors", "platform": "laptop platform sensor", "battery": "measured on battery"}
PARTS = {"cpu": "CPU", "graphics": "graphics card", "memory": "memory", "platform": "laptop platform",
         "battery": "battery drain", "other_estimated": "board, memory, disks, fans (typical figures)"}


def _q(c):
    return str(c).replace("\\", "").replace('"', "")


def _load():
    try:
        with open(SETTINGS) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def price(cust):
    try:
        return float(_load().get(cust, {}).get("pence", DEFAULT_PENCE))
    except (TypeError, ValueError):
        return DEFAULT_PENCE


def set_price(cust, value, user):
    try:
        p = round(float(str(value).strip().replace("p", "")), 2)
    except ValueError:
        raise ValueError("Enter the price in pence per kWh, e.g. 24.5")
    if not 1 <= p <= 200:
        raise ValueError("That doesn't look like a price per kWh in pence (1 to 200).")
    d = _load()
    d.setdefault(cust, {})["pence"] = p
    with open(SETTINGS + ".tmp", "w") as f:
        json.dump(d, f, indent=1)
    os.replace(SETTINGS + ".tmp", SETTINGS)
    _CACHE.clear()
    A.audit({"customer": cust, "action": "power-price", "user": user, "stage": "done", "detail": f"{p}p per kWh"})
    return f"Electricity price for {cust} set to {p:g}p per kWh."


# ---- queries -------------------------------------------------------------------
def pc_watts(cust, inst=None):
    """PromQL: estimated watts per PC, only while the sensor task is fresh (a stopped task leaves an old file)."""
    s = f'customer="{_q(cust)}"' + (f',instance="{_q(inst)}"' if inst else "")
    return (f"(max by (instance) (monitoring_power_estimated_watts{{{s}}}) and on (instance) "
            f"max by (instance) (time() - monitoring_cpu_temperature_timestamp_seconds{{{s}}} < 900))")


def ups_watts(cust):
    s = f'customer="{_q(cust)}"'
    return (f"max by (instance) (monitoring_ups_realpower_watts{{{s}}} or "
            f"(monitoring_ups_load_percent{{{s}}} / 100 * on (customer, instance, job) monitoring_ups_realpower_nominal_watts{{{s}}}))")


def server_watts(cust):
    s = f'customer="{_q(cust)}"'
    return (f'(max by (server) (dellAmperageReading{{{s},ptype="26"}}) or '
            f'sum by (server) (hpPowerSupplyWattsUsed{{{s}}}))')


def _off_hours():
    off = int((datetime.now(UK).utcoffset().total_seconds()) // 3600)
    h = f"((hour() + {off}) % 24)" if off else "hour()"
    return f"(({h} < 7) or ({h} >= 19) or (day_of_week() == 0) or (day_of_week() == 6))"


def _by(expr, key, at=None):
    try:
        return {l.get(key, ""): v for l, v in prom(expr, at=at)}
    except Exception:
        return {}


def usage(expr, key, days=30, at=None):
    """{key: {"kwh", "hours", "off_kwh"}} over the last `days` days, from STEP_MIN-minute samples."""
    k = ("u", expr, key, days, at)
    hit = _CACHE.get(k)
    if hit and hit[0] > time.time() - 600:
        return hit[1]
    r, f = f"[{days}d:{STEP_MIN}m]", STEP_MIN / 60
    kwh = _by(f"sum_over_time({expr}{r}) * {f} / 1000", key, at)
    hrs = _by(f"count_over_time({expr}{r}) * {f}", key, at)
    off = _by(f"sum_over_time(({expr} and on () {_off_hours()}){r}) * {f} / 1000", key, at)
    out = {i: {"kwh": kwh.get(i, 0.0), "hours": hrs.get(i, 0.0), "off_kwh": off.get(i, 0.0)} for i in set(kwh) | set(hrs)}
    _CACHE[k] = (time.time(), out)
    return out


def _gbp(kwh, pence):
    v = kwh * pence / 100
    return f"&pound;{v:,.2f}" if v < 100 else f"&pound;{v:,.0f}"


def _kwh(v):
    return f"{v:,.1f}" if v < 100 else f"{v:,.0f}"


# ---- pages ---------------------------------------------------------------------
def card(cust, csrf, back="pcs"):
    """Customer > All PCs: power use of every PC, the UPS and the servers over the last 30 days."""
    from urllib.parse import quote
    p = price(cust)
    c = _q(cust)
    now = _by(pc_watts(cust), "instance")
    use = usage(pc_watts(cust), "instance")
    meth = {}
    for l, _ in (prom(f'max by (instance, method, kind) (monitoring_power_estimated_watts{{customer="{c}"}})') if now else []):
        meth[l.get("instance", "")] = (l.get("method", ""), l.get("kind", ""))
    rows, tk, to, th = "", 0.0, 0.0, 0.0
    for i in sorted(set(now) | set(use), key=lambda i: -use.get(i, {}).get("kwh", 0)):
        u = use.get(i, {"kwh": 0, "hours": 0, "off_kwh": 0})
        tk += u["kwh"]; to += u["off_kwh"]; th += u["hours"]
        avg = (u["kwh"] * 1000 / u["hours"]) if u["hours"] else None
        m, kind = meth.get(i, ("", ""))
        w = (f"{now[i]:.0f} W" + (" <span class=muted>(battery)</span>" if m == "battery" else "")) if i in now else "<span class=muted>off</span>"
        name = i.split(":")[0]
        offp = f" <span class=muted>({100 * u['off_kwh'] / u['kwh']:.0f}%)</span>" if u["kwh"] >= 0.1 else ""
        rows += (f"<tr><td><a href='/machine?m={quote(cust + '|' + i)}&tab=health'>{esc(name)}</a>"
                 f"{(' <span class=muted>' + esc(kind) + '</span>') if kind and kind != 'desktop' else ''}</td>"
                 f"<td>{w}</td><td>{'' if avg is None else f'{avg:.0f} W'}</td><td>{u['hours']:.0f} h</td>"
                 f"<td>{_kwh(u['kwh'])}</td><td>{_kwh(u['off_kwh'])}{offp}</td><td>{_gbp(u['kwh'], p)}</td></tr>")
    site = ""
    ups_now, ups_use = _by(ups_watts(cust), "instance"), usage(ups_watts(cust), "instance")
    srv_now, srv_use = _by(server_watts(cust), "server"), usage(server_watts(cust), "server")
    for label, nowd, used, note in (("UPS", ups_now, ups_use, "everything plugged into it, measured by the UPS"),
                                    ("Server", srv_now, srv_use, "measured by iDRAC / iLO")):
        for k in sorted(set(nowd) | set(used)):
            u = used.get(k, {"kwh": 0})
            nm = f"UPS ({k.split(':')[0]})" if label == "UPS" else k
            site += (f"<tr><td>{esc(nm)} <span class=muted>({note})</span></td><td>{(f'{nowd[k]:.0f} W') if k in nowd else '-'}</td>"
                     f"<td>{_kwh(u['kwh'])}</td><td>{_gbp(u['kwh'], p)}</td></tr>")
    if rows:
        body = (f"<p>Last 30 days: PCs used about <b>{_kwh(tk)} kWh ({_gbp(tk, p)})</b>"
                + (f", of which <b>{_kwh(to)} kWh ({_gbp(to, p)})</b> was evenings and weekends" if to >= 0.1 else "")
                + ".</p><div style='overflow-x:auto'><table><tr><th>PC</th><th>Now</th><th>Average when on</th><th>On for</th>"
                  "<th>kWh</th><th>Out of hours kWh</th><th>Cost</th></tr>" + rows + "</table></div>")
    else:
        body = ("<p>No PC is reporting its power yet. It comes with the CPU temperature reading (agent 1.5.0 or later): "
                "turn that on in the card below, or update the agent where it's already on.</p>")
    if site:
        body += ("<h3 style='margin:14px 0 6px'>UPS and servers</h3><div style='overflow-x:auto'><table>"
                 "<tr><th></th><th>Now</th><th>kWh (30 days)</th><th>Cost</th></tr>" + site + "</table></div>")
    return f"""<div class=card id=power><h2>Power use</h2>{body}
<p class=muted>PC figures are estimates (roughly &plusmn;20%) worked out from the CPU, graphics and battery sensors, with typical
figures for the motherboard, memory, disks and fans; monitors aren't included (allow 15 to 25 W each while on). A PC that is
off or asleep counts as nothing. Out of hours means before 7:00, after 19:00 and weekends.</p>
<form method=post action=/actions/power-price style='display:flex;gap:8px;align-items:center;flex-wrap:wrap'>
<input type=hidden name=csrf value='{csrf}'><input type=hidden name=c value='{esc(cust)}'><input type=hidden name=back value={back}>
Electricity price <input name=pence value='{p:g}' style='width:80px'> pence per kWh <button class=sec>Save</button></form></div>"""


def machine_card(cust, inst):
    """Machine > Health: watts now, what makes them up, and the last 30 days."""
    s = f'customer="{_q(cust)}",instance="{_q(inst)}"'
    now = _by(pc_watts(cust, inst), "instance").get(inst)
    use = usage(pc_watts(cust, inst), "instance").get(inst)
    if now is None and not use:
        err = _by(f'monitoring_power_error_info{{{s}}}', "error")
        return (f"<div class=card><h2>Power use</h2><p class=muted>No reading: {esc(next(iter(err)))}.</p></div>" if err else "")
    meth = ""
    for l, _ in prom(f'monitoring_power_estimated_watts{{{s}}}'):
        meth = l.get("method", "")
    parts = _by(f'monitoring_power_part_watts{{{s}}}', "part") if now is not None else {}
    bits = ", ".join(f"{PARTS.get(k, k)} {v:.0f} W" for k, v in sorted(parts.items(), key=lambda kv: -kv[1]))
    p = price(cust)
    head = (f"<p><b>{now:.0f} W</b> now <span class=muted>({esc(METHODS.get(meth, meth))})</span></p>"
            + (f"<p class=muted>Made up of: {esc(bits)}, then power supply losses.</p>" if bits and meth != "battery" else "")
            if now is not None else "<p class=muted>Off or asleep right now.</p>")
    tail = ""
    if use and use["hours"]:
        tail = (f"<p>Last 30 days: on for {use['hours']:.0f} hours, averaging {use['kwh'] * 1000 / use['hours']:.0f} W: "
                f"<b>{_kwh(use['kwh'])} kWh ({_gbp(use['kwh'], p)})</b>"
                + (f", {_kwh(use['off_kwh'])} kWh of it evenings and weekends" if use["off_kwh"] >= 0.1 else "") + ".</p>")
    return f"<div class=card><h2>Power use</h2>{head}{tail}<p class=muted>Estimate; monitors aren't included.</p></div>"


def report_line(cust, start, end):
    """One line for the monthly report, or ''."""
    at = min(end, time.time())
    days = max(int((at - start) // 86400), 1)
    pcs = usage(pc_watts(cust), "instance", days, at)
    ups = usage(ups_watts(cust), "instance", days, at)
    srv = usage(server_watts(cust), "server", days, at)
    p = price(cust)
    bits = []
    tk = sum(u["kwh"] for u in pcs.values())
    if tk >= 0.1:
        to = sum(u["off_kwh"] for u in pcs.values())
        bits.append(f"PCs about {_kwh(tk)} kWh (£{tk * p / 100:,.2f})"
                    + (f", {100 * to / tk:.0f}% of it out of hours" if to >= 0.1 else ""))
    uk = sum(u["kwh"] for u in ups.values())
    if uk >= 0.1:
        bits.append(f"everything on the UPS (servers and network) {_kwh(uk)} kWh (£{uk * p / 100:,.2f})")
    elif srv:
        sk = sum(u["kwh"] for u in srv.values())
        if sk >= 0.1:
            bits.append(f"servers {_kwh(sk)} kWh (£{sk * p / 100:,.2f})")
    return ("Energy: " + "; ".join(bits) + f" at {p:g}p per kWh. PC figures are estimates.") if bits else ""
