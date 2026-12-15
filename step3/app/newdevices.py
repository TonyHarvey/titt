"""New device on the network alert (hub 2.15.0).

The customer's Prometheus reads each DrayTek router's ARP table over SNMP every 5 minutes (job snmp_arp, module
"arp", INSTALL-GUIDE Part S). This job (part of watchers.py, every 15 min) keeps a list of every MAC address seen
per customer in STATE_DIR/devices.json. The first run learns everything as "known" (no alerts); after that a MAC
address that's never been seen before is emailed once and listed on Customer > Security until you mark it known.
Windows machines the agent knows (monitoring_nic_info) are named and known automatically.
"""
import ipaddress
import re
import time

import cloudwatch as CW
from common import prom

STATE = "devices.json"
SEEN = "devices-seen.json"
MAC_RE = re.compile(r"^([0-9A-F]{2}:){5}[0-9A-F]{2}$")
NAME_RE = re.compile(r"^[\w .,'()/&+-]{1,60}$")


def _q(s):
    return str(s).replace("\\", "").replace('"', "")


def _prefixes(cust):
    try:
        import actions
        return actions.prefixes(actions.conf(cust))
    except Exception:
        return []


def _wanted(ip, prefixes):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if prefixes:
        return any(ip.startswith(p) for p in prefixes)
    return a.is_private and not ip.startswith("10.99.0.") and not a.is_loopback


def randomised(mac):
    """Phones and tablets use a made-up ('private Wi-Fi') address: second hex digit 2, 6, A or E."""
    return mac[1] in "26AE"


def scan(cust):
    """Read the ARP tables now; returns (devices dict, list of new MACs). Saves state."""
    allst = CW.load(STATE)
    st = allst.get(cust, {"devices": {}, "learned": False})
    devs = st["devices"]
    prefixes = _prefixes(cust)
    rows = prom(f'max by (instance, site, ipNetToMediaNetAddress, ipNetToMediaPhysAddress) '
                f'(last_over_time(ipNetToMediaPhysAddress{{customer="{_q(cust)}"}}[15m]))')
    win = {}
    for l, _ in prom(f'max by (instance, mac) (last_over_time(monitoring_nic_info{{customer="{_q(cust)}"}}[30d]))'):
        if MAC_RE.match(l.get("mac", "").upper()):
            win[l["mac"].upper()] = l.get("instance", "").split(":")[0]
    now, new = time.time(), []
    for l, _ in rows:
        mac, ip = l.get("ipNetToMediaPhysAddress", "").upper(), l.get("ipNetToMediaNetAddress", "")
        if not MAC_RE.match(mac) or mac in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF") or not _wanted(ip, prefixes):
            continue
        d = devs.get(mac)
        if d is None:
            d = devs[mac] = {"first": now, "known": not st["learned"] or mac in win, "name": win.get(mac, ""),
                             "by": "first scan" if not st["learned"] else ("agent" if mac in win else "")}
            if not d["known"]:
                new.append(mac)
        d.update(last=now, ip=ip, router=l.get("instance", ""), site=l.get("site", ""))
        if mac in win and not d.get("name"):
            d.update(name=win[mac], known=True, by="agent")
    if rows:
        st["learned"] = True
    st["scanned"] = now
    allst[cust] = st
    CW.save(STATE, allst)
    return devs, new


def findings(cust):
    st = CW.load(STATE).get(cust, {})
    out = []
    for mac, d in st.get("devices", {}).items():
        if not d.get("known") and time.time() - d.get("last", 0) < 7 * 86400:
            kind = "a phone or tablet (private Wi-Fi address)" if randomised(mac) else "a device"
            out.append({"key": f"dev:{mac}", "severity": "warning",
                        "title": f"New device on the {d.get('site') or 'office'} network: {d.get('ip')} ({mac})",
                        "detail": f"Never seen before; looks like {kind}. First seen {time.strftime('%d %b %H:%M', time.localtime(d['first']))} "
                                  f"via {d.get('router', 'the router')}. If you recognise it, mark it as known on Customer > Security; "
                                  "if not, find it in the router's DHCP table (LAN > DHCP Table) and block it."})
    return out


def check(cust, notify=True):
    devs, new = scan(cust)
    if notify:
        CW.notify_new("New device", cust, findings(cust), SEEN)
    return devs, new


def devices(cust):
    return CW.load(STATE).get(cust, {})


def mark(cust, mac, known, name, user):
    mac = mac.upper().strip()
    name = name.strip()
    if not MAC_RE.match(mac):
        raise ValueError("Unknown device.")
    if name and not NAME_RE.match(name):
        raise ValueError("Name: letters, numbers and simple punctuation only (max 60).")
    allst = CW.load(STATE)
    d = allst.get(cust, {}).get("devices", {}).get(mac)
    if d is None:
        raise ValueError("Unknown device.")
    if known == "forget":
        del allst[cust]["devices"][mac]
        msg = f"{mac} forgotten (it'll be reported again if it comes back)."
    else:
        d.update(known=bool(known), name=name or d.get("name", ""), by=user)
        msg = f"{name or mac} marked as {'known' if known else 'unknown'}."
    CW.save(STATE, allst)
    return msg


def mark_all_known(cust, user):
    allst = CW.load(STATE)
    n = 0
    for d in allst.get(cust, {}).get("devices", {}).values():
        if not d.get("known"):
            d.update(known=True, by=user)
            n += 1
    CW.save(STATE, allst)
    return f"{n} device(s) marked as known."
