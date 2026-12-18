"""Site map (hub 2.67.0): router -> switch -> port -> device, per office.

Where the data comes from (all read by the site's own Prometheus, nothing new runs on PCs):
  * the DrayTek routers' ARP tables (job snmp_arp, newdevices.py keeps them in devices.json): which IP has which MAC
    address, and the name the hub knows it by (Windows machines by their agent's monitoring_nic_info);
  * managed switches (job snmp_switch, step4/customer/network/switches): each switch's forwarding table (BRIDGE-MIB /
    Q-BRIDGE-MIB: which MAC address was last seen on which port), its ports (IF-MIB: up/down, speed, errors) and its
    LLDP neighbours (which switch, router, phone or access point is on each port).

How a device is placed: a MAC address is seen on every switch between it and the router, so it is put on the port
that sees the fewest devices (the edge), and never on a port that leads to another switch (LLDP says so, or the port
sees another switch's own address). A device on no managed switch port is listed under "not on a managed switch"
(Wi-Fi, or an unmanaged switch / the router's own ports). With no switches at all the map is the router's list.

Where each device was last seen is kept in STATE_DIR/sitemap.json, so the page can say "moved from port 3" and an
alert can be held back when the switch a PC hangs off is down (incidents.py).
"""
import ipaddress
import logging
import re
import threading
import time

import store
import os

STATE_DIR = os.environ.get("STATE_DIR", "/var/lib/alert-assistant")
SEEN = os.path.join(STATE_DIR, "sitemap.json")
log = logging.getLogger("sitemap")
MAC_RE = re.compile(r"^([0-9A-F]{2}:){5}[0-9A-F]{2}$")
CACHE_S = 120
_cache, _lock = {}, threading.Lock()

# Phones first (calls are what people notice), by LLDP description, then by maker code (first half of the MAC).
PHONE_WORDS = re.compile(r"(?i)\b(yealink|snom|polycom|poly|grandstream|fanvil|gigaset|auerswald|avaya|mitel|"
                         r"cisco ip phone|sip-t\d|swyx|ip phone|voip)\b")
AP_WORDS = re.compile(r"(?i)(access point|\bap\b|unifi|aruba instant|ruckus|vigorap|eap\d|omada|meraki mr|engenius)")
SWITCH_WORDS = re.compile(r"(?i)(switch|vigorswitch|procurve|catalyst|gs\d{3}|sg\d{3}|netgear|tl-sg|aruba \d{4})")
PRINTER_WORDS = re.compile(r"(?i)(printer|laserjet|officejet|ricoh|kyocera|brother|canon|xerox|konica|lexmark|epson)")
# maker codes (OUI) we are sure of; the page says "(by maker code)" when this is all it has to go on
OUI = {"00:15:65": ("Yealink", "phone"), "80:5E:C0": ("Yealink", "phone"), "00:04:F2": ("Polycom", "phone"),
       "64:16:7F": ("Polycom", "phone"), "00:04:13": ("snom", "phone"), "00:0B:82": ("Grandstream", "phone"),
       "0C:38:3E": ("Fanvil", "phone"), "00:01:E3": ("Gigaset", "phone"), "00:1D:AA": ("DrayTek", "network"),
       "00:50:7F": ("DrayTek", "network"), "14:49:BC": ("DrayTek", "network")}


def _q(s):
    return str(s).replace("\\", "").replace('"', "")


def _prom(q):
    from common import prom
    return prom(q)


def _rows(q):
    try:
        return _prom(q)
    except Exception as e:
        log.warning("site map query failed: %s (%s)", q[:80], e)
        return []


def norm_mac(v):
    """'0x0011aabbccdd', '00-11-AA-BB-CC-DD', '0011.aabb.ccdd' -> '00:11:AA:BB:CC:DD' (or '' if it isn't one)."""
    h = re.sub(r"[^0-9A-Fa-f]", "", str(v or "")[2:] if str(v or "").lower().startswith("0x") else str(v or ""))
    if len(h) != 12:
        return ""
    m = ":".join(h[i:i + 2] for i in range(0, 12, 2)).upper()
    return m if MAC_RE.match(m) else ""


def hex_text(v):
    """An LLDP OctetString label (0x...) as text when it is printable, else as a MAC address, else as given."""
    s = str(v or "")
    if not s.lower().startswith("0x"):
        return s
    try:
        b = bytes.fromhex(s[2:])
    except ValueError:
        return s
    if b and all(32 <= c < 127 for c in b):
        return b.decode("ascii").strip()
    return norm_mac(s) or s


def kind_of(name="", desc="", mac=""):
    """('phone' | 'ap' | 'switch' | 'printer' | 'network' | '', maker or '', how we know)."""
    text = f"{name} {desc}"
    for rx, k in ((PHONE_WORDS, "phone"), (AP_WORDS, "ap"), (SWITCH_WORDS, "switch"), (PRINTER_WORDS, "printer")):
        m = rx.search(text)
        if m:
            return k, m.group(1).split()[0].title() if k == "phone" else "", "lldp"
    o = OUI.get(str(mac or "")[:8].upper())
    if o:
        return o[1], o[0], "oui"
    return "", "", ""


def _devices(cust):
    """{MAC: {"ip", "name", "known", "last", "router", "site"}} from the routers' ARP (newdevices.py), plus Windows machines'
    own MACs from their agent ({"machine": name})."""
    out = {}
    try:
        import cloudwatch as CW
        for mac, d in ((CW.load("devices.json").get(cust) or {}).get("devices") or {}).items():
            if MAC_RE.match(mac):
                out[mac] = dict(d)
    except Exception:
        log.exception("devices list failed")
    for l, _ in _rows(f'max by (instance, mac) (last_over_time(monitoring_nic_info{{customer="{_q(cust)}"}}[30d]))'):
        m = norm_mac(l.get("mac"))
        if m:
            d = out.setdefault(m, {})
            d["machine"] = (l.get("instance") or "").split(":")[0]
            d.setdefault("name", d["machine"])
    for l, _ in _rows(f'max by (instance, site, ipNetToMediaNetAddress, ipNetToMediaPhysAddress) '
                      f'(last_over_time(ipNetToMediaPhysAddress{{customer="{_q(cust)}"}}[15m]))'):
        m = norm_mac(l.get("ipNetToMediaPhysAddress"))
        if m:
            d = out.setdefault(m, {})
            d.update(ip=l.get("ipNetToMediaNetAddress", d.get("ip", "")), router=l.get("instance", ""),
                     site=l.get("site", "") or d.get("site", ""), arp_now=True)
    return out


def _switch_data(cust):
    c = f'customer="{_q(cust)}",job="snmp_switch"'
    sw = {}
    for l, v in _rows(f"up{{{c}}}"):
        sw[l.get("instance", "")] = {"name": l.get("instance", ""), "site": l.get("site", "") or "main", "ui": l.get("ui", ""),
                                     "answering": v == 1, "ports": {}, "chassis": "", "uplinks": set(), "neighbours": {}}
    if not sw:
        return sw

    def port(inst, idx):
        s = sw.get(inst)
        if s is None or not idx:
            return None
        return s["ports"].setdefault(str(idx), {"ifIndex": str(idx), "name": "", "alias": "", "up": None, "admin_up": True,
                                                "mbps": None, "errors_per_min": 0.0, "changes_today": 0, "macs": set()})
    win = "[30m]"
    for l, v in _rows(f"last_over_time(ifOperStatus{{{c}}}{win})"):
        p = port(l.get("instance"), l.get("ifIndex"))
        if p is not None:
            p.update(up=v == 1, name=l.get("ifName") or l.get("ifDescr") or f"port {l.get('ifIndex')}",
                     alias=l.get("ifAlias", ""), descr=l.get("ifDescr", ""))
    for l, v in _rows(f"last_over_time(ifAdminStatus{{{c}}}{win})"):
        p = port(l.get("instance"), l.get("ifIndex"))
        if p is not None:
            p["admin_up"] = v == 1
    for l, v in _rows(f"last_over_time(ifHighSpeed{{{c}}}{win})"):
        p = port(l.get("instance"), l.get("ifIndex"))
        if p is not None and v:
            p["mbps"] = int(v)
    for l, v in _rows(f"(rate(ifInErrors{{{c}}}[15m]) + rate(ifOutErrors{{{c}}}[15m])) * 60"):
        p = port(l.get("instance"), l.get("ifIndex"))
        if p is not None:
            p["errors_per_min"] = round(v, 1)
    for l, v in _rows(f"changes(ifOperStatus{{{c}}}[1d])"):
        p = port(l.get("instance"), l.get("ifIndex"))
        if p is not None:
            p["changes_today"] = int(v)
    bp = {}
    for l, v in _rows(f"last_over_time(dot1dBasePortIfIndex{{{c}}}{win})"):
        bp[(l.get("instance"), l.get("dot1dBasePort"))] = str(int(v))
    self_macs = set()
    for name in ("dot1qTpFdbStatus", "dot1dTpFdbStatus"):
        for l, v in _rows(f"last_over_time({name}{{{c}}}{win}) == 4"):
            self_macs.add((l.get("instance"), norm_mac(l.get("mac"))))
    for name in ("dot1qTpFdbPort", "dot1dTpFdbPort"):
        for l, v in _rows(f"last_over_time({name}{{{c}}}{win}) > 0"):
            inst, mac = l.get("instance"), norm_mac(l.get("mac"))
            if not mac or (inst, mac) in self_macs:
                if mac and inst in sw:
                    sw[inst]["chassis"] = sw[inst]["chassis"] or mac
                continue
            idx = bp.get((inst, str(int(v)))) or str(int(v))     # no base-port table: the number is the ifIndex
            p = port(inst, idx)
            if p is not None:
                p["macs"].add(mac)
    for l, _ in _rows(f"last_over_time(lldpLocChassisId{{{c}}}{win})"):
        m = norm_mac(l.get("lldpLocChassisId"))
        if m and l.get("instance") in sw:
            sw[l["instance"]]["chassis"] = m
    loc = {}
    for name in ("lldpLocPortDesc", "lldpLocPortId"):
        for l, _ in _rows(f"last_over_time({name}{{{c}}}{win})"):
            t = hex_text(l.get(name, ""))
            if t:
                loc.setdefault((l.get("instance"), l.get("lldpLocPortNum")), []).append(t.lower())

    def local_if(inst, num):
        s = sw.get(inst) or {}
        names = loc.get((inst, num), [])
        for idx, p in s.get("ports", {}).items():
            if names and {p.get("name", "").lower(), p.get("descr", "").lower(), p.get("alias", "").lower()} & set(names):
                return idx
        return bp.get((inst, num)) or num
    nb = {}
    for name in ("lldpRemSysName", "lldpRemSysDesc", "lldpRemPortId", "lldpRemPortDesc", "lldpRemChassisId"):
        for l, _ in _rows(f"last_over_time({name}{{{c}}}{win})"):
            k = (l.get("instance"), l.get("lldpRemLocalPortNum"), l.get("lldpRemIndex"))
            nb.setdefault(k, {})[name] = hex_text(l.get(name, "")) if name in ("lldpRemPortId", "lldpRemChassisId") else l.get(name, "")
    for (inst, num, _), d in nb.items():
        if inst not in sw:
            continue
        idx = local_if(inst, num)
        k, maker, _how = kind_of(d.get("lldpRemSysName", ""), d.get("lldpRemSysDesc", ""), d.get("lldpRemChassisId", ""))
        sw[inst]["neighbours"].setdefault(idx, []).append(
            {"name": d.get("lldpRemSysName", ""), "port": d.get("lldpRemPortDesc") or d.get("lldpRemPortId", ""),
             "desc": d.get("lldpRemSysDesc", "")[:120], "chassis": norm_mac(d.get("lldpRemChassisId", "")), "kind": k,
             "maker": maker})
        port(inst, idx)
    return sw


def _mark_uplinks(sw, routers):
    """Ports that lead to another switch or the router: LLDP says so, or they see another switch's own address."""
    chassis = {s["chassis"]: n for n, s in sw.items() if s["chassis"]}
    names = {n.lower(): n for n in sw} | {r.lower(): r for r in routers}
    for n, s in sw.items():
        for idx, p in s["ports"].items():
            to = None
            for x in s["neighbours"].get(idx, []):
                if x["chassis"] in chassis and chassis[x["chassis"]] != n:
                    to = chassis[x["chassis"]]
                elif x["name"].lower() in names and names[x["name"].lower()] != n:
                    to = names[x["name"].lower()]
                elif x["kind"] in ("switch", "network") and not to:
                    to = x["name"] or "another switch"
            if not to:
                for m in p["macs"]:
                    if m in chassis and chassis[m] != n:
                        to = chassis[m]
                        break
            if to:
                p["to"] = to
                s["uplinks"].add(idx)


def _place(sw):
    """{MAC: (switch, ifIndex)}: the edge-most port that saw it (fewest devices), never an uplink."""
    best = {}
    for n, s in sw.items():
        for idx, p in s["ports"].items():
            if idx in s["uplinks"]:
                continue
            for m in p["macs"]:
                cnt = len(p["macs"])
                if m not in best or cnt < best[m][2]:
                    best[m] = (n, idx, cnt)
    return {m: (n, i) for m, (n, i, _) in best.items()}


def _remember(cust, placed, sw):
    """Keeps where each device was last seen, and where it was before if it moved. Returns the saved map."""
    now = time.time()

    def f(d):
        c = d.setdefault(cust, {})
        for mac, (n, idx) in placed.items():
            pn = sw[n]["ports"][idx].get("name", idx)
            old = c.get(mac)
            if old and (old.get("switch"), old.get("port")) != (n, idx) and now - old.get("at", 0) < 30 * 86400:
                c[mac] = {"switch": n, "port": idx, "port_name": pn, "at": now, "since": now,
                          "before": {"switch": old.get("switch"), "port_name": old.get("port_name"), "at": old.get("at")}}
            else:
                c[mac] = {**(old or {}), "switch": n, "port": idx, "port_name": pn, "at": now,
                          "since": (old or {}).get("since", now)}
        for mac in [m for m, v in c.items() if now - v.get("at", 0) > 90 * 86400]:
            del c[mac]
        return d
    try:
        return store.update(SEEN, f, {}).get(cust, {})
    except Exception:
        log.exception("couldn't save the site map")
        try:
            return (store.read(SEEN) or {}).get(cust, {})
        except Exception:
            return {}


def build(cust, fresh=False):
    """The map for one customer: {"sites": {site: {"routers": [...], "switches": [...], "loose": [...]}}, "has_switches"}.
    Worked out at most every 2 minutes per customer."""
    with _lock:
        hit = _cache.get(cust)
        if hit and not fresh and time.time() - hit[0] < CACHE_S:
            return hit[1]
    devs = _devices(cust)
    sw = _switch_data(cust)
    routers = {}
    for l, v in _rows(f'up{{customer="{_q(cust)}",job="snmp"}}'):
        routers[l.get("instance", "")] = {"name": l.get("instance", ""), "site": l.get("site", "") or "main",
                                          "ui": l.get("ui", ""), "answering": v == 1}
    _mark_uplinks(sw, routers)
    placed = _place(sw)
    seen = _remember(cust, placed, sw) if placed else {}
    for sname, s in sw.items():          # name the switches' own addresses so they don't show as unknown devices
        if s["chassis"] and s["chassis"] in devs:
            devs[s["chassis"]].setdefault("name", sname)

    def dev(mac):
        d = devs.get(mac, {})
        k, maker, how = kind_of(d.get("name", ""), "", mac)
        return {"mac": mac, "ip": d.get("ip", ""), "name": d.get("name", ""), "machine": d.get("machine", ""),
                "known": d.get("known", bool(d.get("machine"))), "kind": k, "maker": maker, "how": how,
                "before": (seen.get(mac) or {}).get("before"), "since": (seen.get(mac) or {}).get("since")}
    sites = {}
    for r in routers.values():
        sites.setdefault(r["site"], {"routers": [], "switches": [], "loose": []})["routers"].append(r)
    for sname in sorted(sw):
        s = sw[sname]
        site = sites.setdefault(s["site"], {"routers": [], "switches": [], "loose": []})
        ports = []
        for idx in sorted(s["ports"], key=lambda x: (len(x), x)):
            p = s["ports"][idx]
            devices = [dev(m) for m in sorted(p["macs"]) if placed.get(m) == (sname, idx)]
            for x in s["neighbours"].get(idx, []):       # a phone or AP that LLDP names: label the device on the port
                for d in devices:
                    if x["chassis"] and x["chassis"] == d["mac"] or len(devices) == 1:
                        d["kind"], d["maker"], d["how"] = x["kind"] or d["kind"], x["maker"] or d["maker"], "lldp"
                        d["name"] = d["name"] or x["name"]
            ports.append({**{k: v for k, v in p.items() if k != "macs"}, "devices": devices, "seen": len(p["macs"]),
                          "uplink": idx in s["uplinks"], "neighbours": s["neighbours"].get(idx, []),
                          "hints": port_hints(p, devices, idx in s["uplinks"])})
        site["switches"].append({"name": sname, "ui": s["ui"], "answering": s["answering"], "ports": ports,
                                 "to": sorted({p.get("to") for p in ports if p.get("uplink") and p.get("to")})})
    for mac, d in devs.items():
        if mac in placed or not d.get("ip"):
            continue
        if time.time() - float(d.get("last") or 0) > 7 * 86400 and not d.get("arp_now") and not d.get("machine"):
            continue
        site = d.get("site") or "main"
        sites.setdefault(site, {"routers": [], "switches": [], "loose": []})["loose"].append(dev(mac))
    for s in sites.values():
        s["loose"].sort(key=lambda d: (not d["machine"], d["name"] or "~", _ipkey(d["ip"])))
    out = {"sites": sites, "has_switches": bool(sw), "built": time.time()}
    with _lock:
        _cache[cust] = (time.time(), out)
    return out


def _ipkey(ip):
    try:
        return int(ipaddress.ip_address(ip))
    except ValueError:
        return 0


def port_hints(p, devices, uplink):
    """Plain-English warnings for one port: [(tone, text)]."""
    out = []
    mbps = p.get("mbps")
    has_pc = any(d["machine"] for d in devices)
    if p.get("up") and mbps and mbps < 1000 and (has_pc or uplink):
        out.append(("warn", f"running at {mbps} Mb/s, not 1000: usually a damaged cable, a cheap two-pair patch lead, "
                            "or a socket with a broken wire. Swap the patch lead first."))
    if p.get("errors_per_min", 0) >= 1:
        out.append(("bad" if p["errors_per_min"] >= 10 else "warn",
                    f"{p['errors_per_min']:.0f} damaged packets a minute: cable, socket or patch lead."))
    if p.get("changes_today", 0) > 4:
        out.append(("warn", f"went up and down {p['changes_today'] // 2} times today: loose cable, or the device's "
                            "network card going to sleep."))
    if len(devices) > 3 and not uplink:
        out.append(("", f"{len(devices)} devices on one port: an unmanaged switch or hub is plugged in here."))
    return out


def where(cust, machine):
    """Where a Windows machine is plugged in, for its Health tab and for holding back alerts:
    {"switch", "port_name", "mbps", "up", "hints", "before", "answering"} or None (Wi-Fi, or no managed switches)."""
    try:
        m = build(cust)
    except Exception:
        log.exception("site map failed")
        return None
    want = str(machine or "").split(":")[0].upper()
    for s in m["sites"].values():
        for swi in s["switches"]:
            for p in swi["ports"]:
                for d in p["devices"]:
                    if d["machine"] and d["machine"].upper() == want:
                        return {"switch": swi["name"], "port_name": p.get("name") or p["ifIndex"], "mbps": p.get("mbps"),
                                "up": p.get("up"), "hints": p["hints"], "before": d.get("before"),
                                "answering": swi["answering"]}
    return None


def last_switch(cust, machine):
    """The switch the machine was last seen on (from the saved map, so it still answers while the switch is down)."""
    try:
        seen = (store.read(SEEN) or {}).get(cust, {})
    except Exception:
        return None
    want = str(machine or "").split(":")[0].upper()
    macs = set()
    for l, _ in _rows(f'max by (mac) (last_over_time(monitoring_nic_info{{customer="{_q(cust)}",instance=~"(?i){re.escape(want)}(:.*)?"}}[30d]))'):
        m = norm_mac(l.get("mac"))
        if m:
            macs.add(m)
    best = None
    for m in macs:
        v = seen.get(m)
        if v and (best is None or v.get("at", 0) > best.get("at", 0)):
            best = v
    return best.get("switch") if best else None


def counts(cust):
    """(switches, devices placed on ports, devices not on a managed switch) for the card titles."""
    m = build(cust)
    sw = sum(len(s["switches"]) for s in m["sites"].values())
    on = sum(len(p["devices"]) for s in m["sites"].values() for x in s["switches"] for p in x["ports"])
    loose = sum(len(s["loose"]) for s in m["sites"].values())
    return sw, on, loose
