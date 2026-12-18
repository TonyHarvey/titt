"""Find machines that aren't monitored yet, work out what they are, and put the agent on them (hub 2.25.0).

Find:     once a day (watchers.py) or on "Scan now": Active Directory computers that signed in during the last
          30 days + devices in the router's ARP table (newdevices.py), minus everything the hub already monitors.
Identify: a quick TCP probe of each unmonitored address from the hub (over the site link): WinRM/SMB/RDP =
          Windows, 8006 = Proxmox, node_exporter on 9100 = Linux, IPP/LPD/JetDirect = printer, the web page
          title for routers, NAS boxes, UPS cards, iDRAC/iLO and so on.
Deploy:   domain Windows machines get "Deploy agent" (approve first). The hub connects to that address over
          WinRM, checks the computer name matches, and runs the share installer as SYSTEM (agent_update.script,
          the same thing the startup GPO does). "Automatically" (off by default) does this for up to 5 machines
          per run, at most once a day per machine, and emails a summary.
          After that the site's Prometheus has to scrape it. The hub serves the list of machines it added at
          /sd/<customer>/<windows|linux> (Prometheus http_sd, bearer token); the site links to it once with
          `sh site/discovery.sh TOKEN`. Without the link the agent is still installed, and the card shows the
          add-machine.sh line instead.
Report:   everything else is listed so you can name it or ignore it.

State: STATE_DIR/discovery.json (600), per customer:
  {token, auto, scanned, error, found: {key: {...}}, added: {NAME: {...}}, ignored: {key: {...}}, tried: {key: ts},
   sd_seen: ts}
"""
import concurrent.futures
import hashlib
import hmac
import ipaddress
import json
import store
import logging
import os
import re
import secrets
import socket
import ssl
import time
import urllib.error
import urllib.request

import actions as A
import cloudwatch as CW
from common import esc, prom

log = logging.getLogger("discovery")
STATE = "discovery.json"
SEEN = "discovery-seen.json"
SCAN_EVERY = 24 * 3600
AUTO_MAX = 5
NAME_RE = re.compile(r"^[A-Za-z0-9-]{1,15}$")
LABEL_RE = re.compile(r"^[\w .,'()/&+-]{1,60}$")
PORTS = [22, 80, 88, 135, 389, 443, 445, 515, 631, 3389, 5985, 8006, 9100, 9182, 9221]     # 88 + 389: a DC (hub 2.75.0)
TITLES = [  # (regex on web page title/server header, kind, label)
    (r"draytek|vigor", "network", "DrayTek router"), (r"unifi|ubiquiti", "network", "Ubiquiti / UniFi"),
    (r"netgear", "network", "Netgear"), (r"tp-?link|omada", "network", "TP-Link"), (r"cisco|meraki", "network", "Cisco"),
    (r"aruba|procurve", "network", "HPE Aruba switch"), (r"mikrotik|routeros", "network", "MikroTik"),
    (r"asus|zenwifi", "network", "ASUS router"), (r"fortigate|fortinet", "network", "Fortinet firewall"),
    (r"sophos", "network", "Sophos firewall"),
    (r"idrac", "bmc", "Dell iDRAC"), (r"\bilo\b|integrated lights", "bmc", "HPE iLO"),
    (r"apc|network management card|powerchute|eaton|cyberpower|\bups\b", "ups", "UPS network card"),
    (r"synology|diskstation", "nas", "Synology NAS"), (r"qnap|qts", "nas", "QNAP NAS"), (r"ugreen|ugos", "nas", "UGREEN NAS"),
    (r"truenas|freenas", "nas", "TrueNAS"),
    (r"brother|canon|ricoh|kyocera|epson|xerox|konica|sharp|lexmark|oki|laserjet|officejet|printer|\bmfp\b",
     "printer", "printer"),
    (r"hikvision|dahua|axis|reolink|nvr|camera", "camera", "camera / recorder"),
    (r"proxmox", "proxmox", "Proxmox"),
]
KINDS = {"windows": "Windows", "linux": "Linux", "proxmox": "Proxmox host", "printer": "Printer", "network": "Network device",
         "ups": "UPS", "bmc": "Server management card", "nas": "NAS", "camera": "Camera", "phone": "Phone or tablet",
         "unknown": "Unknown"}


# ------------------------------------------------------------------ state
def _load():
    return CW.load(STATE)


def _save(d):
    CW.save(STATE, d, secret=True)


def settings(cust):
    return _load().get(cust, {})


def _upd(cust, fn):
    """Change one customer's settings under the database lock (hub 2.57.0), so two changes at once both stick."""
    out = {}

    def f(d):
        d = d if isinstance(d, dict) else {}
        out["r"] = fn(d.setdefault(cust, {}))
        return d
    store.update(os.path.join(CW.STATE_DIR, STATE), f, {})
    return out.get("r")


def token(cust):
    """The site's read-only token for /sd (made on first use)."""
    def f(st):
        if not st.get("token"):
            st["token"] = secrets.token_urlsafe(24)
        return st["token"]
    return _upd(cust, f)


# ------------------------------------------------------------------ http_sd (called by the site's Prometheus)
def check_token(cust, auth_header):
    """The customer's settings if the bearer token is right, else None."""
    st = _load().get(cust)
    tok = (st or {}).get("token", "")
    got = auth_header[7:].strip() if auth_header.lower().startswith("bearer ") else ""
    if not tok or not got or not hmac.compare_digest(hashlib.sha256(got.encode()).digest(), hashlib.sha256(tok.encode()).digest()):
        return None
    return st


def seen_by_site(cust, st, client_ip):
    """Remember when (and from where) the site last fetched its list. Under the lock (hub 2.69.0): before, this saved
    the whole discovery state it had read a moment earlier, which could undo a change made in between."""
    if time.time() - st.get("sd_seen", 0) > 600 or (client_ip and st.get("sd_ip") != client_ip):
        def f(s):
            s["sd_seen"] = time.time()
            if client_ip:
                s["sd_ip"] = client_ip
        _upd(cust, f)


def machine_list(cust, job):
    """[{"name", "address" (host:port), "role"}] the site should check for this job, after guard()."""
    guard(cust)
    out = []
    port = 9182 if job == "windows" else 9100
    for name, a in sorted(settings(cust).get("added", {}).items()):
        if a.get("job") != job or not a.get("address"):
            continue
        out.append({"name": name, "address": f"{a['address']}:{port}", "role": a.get("role", "workstation" if job == "windows" else "linux")})
    return out


def sd_targets(cust, job, auth_header, client_ip=""):
    """Returns a JSON string for Prometheus http_sd, or None if the token is wrong. client_ip (the site's Prometheus,
    unless a VPN or NAT is in between) is kept as the first guess for the agent's PrometheusIP (pve_vm_agent.py)."""
    st = check_token(cust, auth_header)
    if st is None:
        return None
    seen_by_site(cust, st, client_ip)
    return json.dumps([{"targets": [m["address"]], "labels": {"name": m["name"], "role": m["role"]}}
                       for m in machine_list(cust, job)])


# ------------------------------------------------------------------ the list can't silently shrink (hub 2.69.0)
LIST_LOG = "machine-list.jsonl"
GONE_KEEP = 30 * 86400


def list_log(cust, op, name, detail="", by="hub"):
    """Every change to a site's machine list that wasn't typed by a person on a card is written here (and to the
    audit log), so "why did it drop off?" always has an answer."""
    try:
        store.append(os.path.join(CW.STATE_DIR, LIST_LOG), {"t": time.time(), "customer": cust, "op": op, "name": name,
                                                           "detail": detail, "by": by})
        A.audit({"customer": cust, "machine": name, "action": "fix", "fix": "machine-list-" + op, "stage": "done",
                 "user": by, "result": detail[:300]})
    except Exception:
        log.exception("machine list log failed")


def list_history(cust, n=30):
    return [r for r in store.tail(os.path.join(CW.STATE_DIR, LIST_LOG), 400) if r.get("customer") == cust][:n]


def gone_on_purpose(s):
    """Names (upper case) that left the list on purpose: removed, uninstalled, renamed, ignored."""
    out = set()
    for k in ("removed", "uninstalled", "renamed", "ignored"):
        out |= {n.upper() for n in (s.get(k) or {})}
    return out


def guard(cust):
    """Machines that left the hub's list without anyone removing them come back. The hub keeps a copy of the list as
    it last served it ("served"); every path that takes a machine off on purpose (Stop checking, Uninstall agent, a
    rename) records it in the same transaction. Anything else that empties the list (a bad state restore, a lost
    update, a bug) is undone here and logged. Returns the names put back."""
    restored = []

    def f(s):
        added = s.setdefault("added", {})
        now = time.time()
        for k in ("removed", "renamed"):
            for n, v in list((s.get(k) or {}).items()):
                if now - (v.get("at", 0) if isinstance(v, dict) else v) > GONE_KEEP:
                    s[k].pop(n, None)
        served = s.get("served")
        if served is None:
            s["served"] = json.loads(json.dumps(added))
            return
        ok = gone_on_purpose(s)
        have = {n.upper() for n in added}
        for n, a in served.items():
            if n.upper() not in have and n.upper() not in ok:
                added[n] = dict(a, restored=now)
                restored.append(n)
        if served != added:
            s["served"] = json.loads(json.dumps(added))
    _upd(cust, f)
    for n in restored:
        list_log(cust, "restored", n, "it left the hub's list without anyone removing it, so the hub put it back")
    if restored:
        try:
            A.notify(f"[WARNING] {cust} · {len(restored)} machine(s) put back on the hub's list",
                     "These machines dropped off the hub's list of machines for this site without anyone removing them, "
                     "so the hub put them back: " + ", ".join(restored) + ". Nothing for you to do; if you see this "
                     "again, the hub's Settings > Hub health test will help find why.")
        except Exception:
            log.exception("notify failed")
    return restored


def legacy_lost(cust):
    """Machines the old discovery.json file (left in place by the 2.57.0 move to hub.db) still lists but the database
    doesn't, and nobody removed: the likely answer to 'why did home's list go empty on 16 Dec'."""
    import safefile
    old = (safefile.read_json(os.path.join(CW.STATE_DIR, STATE), {}) or {}).get(cust, {}) if store.in_db(
        os.path.join(CW.STATE_DIR, STATE)) else {}
    s = settings(cust)
    have = {n.upper() for n in s.get("added", {})} | gone_on_purpose(s)
    return {n: a for n, a in (old.get("added") or {}).items() if n.upper() not in have and a.get("address")}


# ------------------------------------------------------------------ find
def _monitored(cust, skip=()):
    """Names and addresses the hub checks (or did in the last 7 days). skip: machines whose agent the hub
    uninstalled, so they can be found and deployed again straight away."""
    q = cust.replace('"', "")
    names, ips = set(), set()
    for l, _ in prom(f'max by (instance) (last_over_time(up{{customer="{q}"}}[7d]))'):
        inst = l.get("instance", "")
        host = inst.rsplit(":", 1)[0] if re.search(r":\d+$", inst) else inst
        if host.split(".")[0].upper() in skip:
            continue
        try:
            ipaddress.ip_address(host)
            ips.add(host)
        except ValueError:
            names.add(host.split(".")[0].upper())
    for l, _ in prom(f'max by (address, instance) (last_over_time(windows_net_nic_address_info{{customer="{q}",family="ipv4"}}[7d]))'):
        if l.get("instance", "").split(".")[0].upper() not in skip:
            ips.add(l.get("address", ""))
    for l, _ in prom(f'max by (instance) (last_over_time(ipNetToMediaPhysAddress{{customer="{q}"}}[1h]))'):
        ips.add(l.get("instance", "").rsplit(":", 1)[0])     # the routers themselves
    return names, ips


AD_SCRIPT = r"""Import-Module ActiveDirectory -ErrorAction Stop
$cut = (Get-Date).AddDays(-30).ToFileTime()
$pcs = Get-ADComputer -Filter "Enabled -eq 'True' -and lastLogonTimestamp -gt $cut" -Properties lastLogonTimestamp, OperatingSystem, DNSHostName, primaryGroupID |
  Select-Object -First 1000 | ForEach-Object {
    $ip = $null
    try { $ip = ([System.Net.Dns]::GetHostAddresses($_.DNSHostName) | Where-Object AddressFamily -eq 'InterNetwork' | Select-Object -First 1).IPAddressToString } catch {}
    [pscustomobject]@{ name = $_.Name; os = "$($_.OperatingSystem)"; dns = "$($_.DNSHostName)"; ip = $ip; dc = $_.primaryGroupID -in 516, 521
      days = [int]((Get-Date) - [DateTime]::FromFileTime($_.lastLogonTimestamp)).TotalDays }
  }
$names = @{}
foreach ($a in __IPS__) { try { $names[$a] = ([System.Net.Dns]::GetHostEntry($a).HostName) } catch {} }
$wifi = $false
try { Import-Module GroupPolicy -ErrorAction Stop; $wifi = [bool](Get-GPO -Name 'Monitoring agent (Wi-Fi laptops)' -ErrorAction SilentlyContinue) } catch {}
ConvertTo-Json -InputObject @{ computers = @($pcs); names = $names; wifi = $wifi } -Depth 4 -Compress
"""


def _ad(cust, ips):
    """AD computers (signed in within 30 days) + reverse DNS names for the given IPs, from a DC. None if no AD."""
    import ad
    try:
        dc = ad.pick_dc(cust)
    except A.ActionError:
        return None
    lst = "@(" + ",".join("'" + i + "'" for i in sorted(ips)[:300] if re.fullmatch(r"[\d.]+", i)) + ")"
    out = A._ps(cust, dc, AD_SCRIPT.replace("__IPS__", lst)) or "{}"
    d = json.loads(out)
    comps = d.get("computers") or []
    return {"computers": [comps] if isinstance(comps, dict) else comps, "names": d.get("names") or {}, "wifi": d.get("wifi")}


# ------------------------------------------------------------------ identify
def _port_open(ip, port, timeout=1.0):
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def _http_hint(ip, port):
    url = f"{'https' if port == 443 else 'http'}://{ip}:{port}/"
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "monitoring-hub-discovery"})
        with urllib.request.urlopen(req, timeout=3, context=ctx if port == 443 else None) as r:
            body = r.read(6000).decode("utf-8", "replace")
            server = r.headers.get("Server", "")
    except urllib.error.HTTPError as e:
        body, server = "", e.headers.get("Server", "") + " " + (e.headers.get("WWW-Authenticate", "") or "")
    except Exception:
        return ""
    m = re.search(r"<title[^>]*>(.*?)</title>", body, re.S | re.I)
    return " ".join(((m.group(1) if m else "") + " " + server).split())[:120]


def _node_exporter(ip):
    try:
        with urllib.request.urlopen(f"http://{ip}:9100/metrics", timeout=3) as r:
            return b"node_" in r.read(200000)
    except Exception:
        return False


def probe(ip, mac=""):
    """What is at this address? -> {kind, label, ports, hint}"""
    with concurrent.futures.ThreadPoolExecutor(len(PORTS)) as ex:
        res = dict(zip(PORTS, ex.map(lambda p: _port_open(ip, p), PORTS)))
    ports = [p for p, ok in res.items() if ok]
    hint = ""
    for p in (443, 80):
        if p in ports:
            hint = _http_hint(ip, p)
            if hint:
                break
    node = 9100 in ports and _node_exporter(ip)
    kind, label = "unknown", ""
    for rx, k, lab in TITLES:
        if hint and re.search(rx, hint, re.I):
            kind, label = k, lab
            break
    if 8006 in ports:
        kind, label = "proxmox", "Proxmox"
    elif 9182 in ports or 5985 in ports or (135 in ports and 445 in ports) or 3389 in ports:
        if kind in ("unknown", "printer"):
            kind, label = "windows", "Windows"
    elif node:
        kind, label = (kind, label) if kind in ("nas", "proxmox") else ("linux", "Linux (node_exporter running)")
    elif kind == "unknown" and (631 in ports or 515 in ports or (9100 in ports and not node)):
        kind, label = "printer", "printer"
    elif kind == "unknown" and 22 in ports:
        kind, label = "linux", "Linux or network device (SSH)"
    if kind == "unknown" and not ports and mac and mac[1:2] in ("2", "6", "A", "E"):
        kind, label = "phone", "phone or tablet (private Wi-Fi address)"
    dc = 88 in ports and 389 in ports and kind == "windows"       # Kerberos + LDAP: a domain controller
    if dc:
        label = "Windows domain controller"
    return {"kind": kind, "label": label or KINDS[kind], "ports": ports, "hint": hint, "node": node,
            "agent": 9182 in ports, "winrm": 5985 in ports, "dc": dc}


# ------------------------------------------------------------------ scan
def _in_site(cust, ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    pre = A.prefixes(A.conf(cust)) if _has_conf(cust) else []
    if pre:
        return any(ip.startswith(p) for p in pre)
    return a.is_private and not ip.startswith("10.99.0.") and not a.is_loopback


def _has_conf(cust):
    try:
        A.conf(cust)
        return True
    except Exception:
        return False


def scan(cust):
    import newdevices
    st = settings(cust)
    names, ips = _monitored(cust, set(st.get("uninstalled", {})))
    added = {n.upper() for n in st.get("added", {})}
    ips |= {a.get("ip") for a in st.get("added", {}).values() if a.get("ip")}
    arp = {}
    for mac, d in newdevices.devices(cust).get("devices", {}).items():
        if time.time() - d.get("last", 0) < 3 * 86400 and d.get("ip") and d.get("by") != "agent":
            arp[d["ip"]] = (mac, d)
    todo_ips = {ip for ip in arp if ip not in ips}
    found, error = {}, ""
    adr = None
    if _has_conf(cust) and A.has_domain(cust):     # a workgroup like home has no AD to ask
        try:
            adr = _ad(cust, todo_ips)
        except Exception as e:
            error = f"Active Directory: {A.clean_ps_error(str(e))[:200]}"
    rdns = (adr or {}).get("names", {})
    for c in (adr or {}).get("computers", []):
        n = c.get("name", "").upper()
        if not NAME_RE.match(n) or n in names or n in added:
            continue
        ip = c.get("ip") or ""
        if ip and ip in ips:
            continue                     # monitored under another name (e.g. by IP)
        found[n] = {"key": n, "name": n, "ad": True, "os": c.get("os", ""), "dns": c.get("dns", ""), "ip": ip,
                    "days": c.get("days"), "server": "server" in c.get("os", "").lower(), "mac": ""}
    # Several AD computers with the same address = old DNS records (typically VPN dial-in addresses, which every
    # remote laptop gets in turn). Only one of them, at most, is really there (hub 2.56.3).
    per_ip = {}
    for f in found.values():
        if f.get("ip"):
            per_ip.setdefault(f["ip"], []).append(f["name"])
    for f in found.values():
        if len(per_ip.get(f.get("ip"), [])) > 1:
            f["shared"] = sorted(n for n in per_ip[f["ip"]] if n != f["name"])
    by_ip = {f["ip"]: f for f in found.values() if f.get("ip")}
    for ip, (mac, d) in arp.items():
        if ip in ips:
            continue
        if ip in by_ip:
            by_ip[ip].update(mac=mac, seen=d.get("last"))
            continue
        host = (rdns.get(ip) or "").split(".")[0]
        if host.upper() in names or host.upper() in added:
            continue
        found[mac] = {"key": mac, "name": d.get("name") or host or "", "ad": False, "ip": ip, "mac": mac, "seen": d.get("last"),
                      "known": bool(d.get("known")), "site": d.get("site", "")}
    ign = st.get("ignored", {})
    targets = [f for k, f in found.items() if k not in ign and f.get("ip") and _in_site(cust, f["ip"])]
    with concurrent.futures.ThreadPoolExecutor(16) as ex:
        for f, p in zip(targets, ex.map(lambda f: probe(f["ip"], f.get("mac", "")), targets)):
            f.update(p)
    for f in found.values():
        f.setdefault("kind", "windows" if f.get("ad") else "unknown")
        f.setdefault("label", "Windows (offline)" if f.get("ad") else KINDS[f["kind"]])
        f.setdefault("ports", [])
        f["action"] = _action(f)

    def save(s):
        s.update(found=found, scanned=time.time(), error=error)
        # the Wi-Fi laptop policy may have been made by hand on a DC (Download setup script): show it as on
        if adr and adr.get("wifi") and not s.get("wifi_gpo"):
            s["wifi_gpo"] = {"at": time.time(), "by": "found in Group Policy", "result": ""}
        elif adr and adr.get("wifi") is False and s.get("wifi_gpo"):
            s.pop("wifi_gpo", None)
    _upd(cust, save)
    return found, error


def _action(f):
    if f.get("ad") and f.get("shared"):
        return "shared"
    if f.get("ad"):
        if not f.get("ports"):
            # the router saw it lately: it's on, but drops everything from the hub (no agent = no firewall rule),
            # typically a Wi-Fi laptop that never ran the startup policy (hub 2.56.0)
            return "silent" if time.time() - (f.get("seen") or 0) < 2 * 3600 else "offline"
        if f.get("agent"):
            return "add"
        return "deploy" if f.get("winrm") else "nowinrm"
    if f["kind"] == "windows":
        return "add" if f.get("agent") else "manual-windows"
    if f["kind"] in ("linux", "proxmox", "nas") and f.get("node"):
        return "add-linux"
    return {"linux": "manual-linux", "proxmox": "proxmox", "bmc": "bmc", "nas": "manual-linux"}.get(f["kind"], "info")


def findings(cust):
    """Windows machines and servers not monitored: one email each, the first time."""
    st = settings(cust)
    out = []
    for k, f in st.get("found", {}).items():
        if k in st.get("ignored", {}) or f["action"] not in ("deploy", "add", "nowinrm", "silent", "shared", "manual-windows", "add-linux",
                                                              "proxmox"):
            continue
        out.append({"key": f"disc:{k}", "severity": "warning",
                    "title": f"Not monitored: {f.get('name') or f.get('ip')} ({f.get('label')})",
                    "detail": f"{f.get('os') or ''} {f.get('ip') or ''}. {ACTION_TEXT[f['action']]} "
                              "Customer > Agents > Machines not monitored yet."})
    return out


def check(cust):
    """watchers.py, every 15 min: scan once a day, deploy automatically if switched on, email new findings."""
    st = settings(cust)
    if time.time() - st.get("scanned", 0) < SCAN_EVERY - 600:
        return None
    scan(cust)
    res = auto(cust) if settings(cust).get("auto") else []
    CW.notify_new("Not monitored yet", cust, findings(cust), SEEN)
    if res:
        A.notify(f"[INFO] {cust} · Agent deployed automatically to {len(res)} machine(s)", "\n".join(res))
    return res


# ------------------------------------------------------------------ deploy
def _session_ip(cust, ip):
    import winrm
    user, pw = A.creds(cust)
    return winrm.Session(f"http://{ip}:5985/wsman", auth=(user, pw), transport="ntlm",
                         message_encryption="always", read_timeout_sec=150, operation_timeout_sec=130)


def deploy(cust, key, user):
    import agent_update
    st = settings(cust)
    f = st.get("found", {}).get(key)
    if not f or f.get("action") not in ("deploy", "add", "nowinrm", "shared") or not f.get("ad"):
        raise A.ActionError("That machine isn't on the list any more (scan again).")
    name, ip = f["name"], f.get("ip", "")
    if not NAME_RE.match(name) or not _in_site(cust, ip):
        raise A.ActionError(f"{name}: address {ip or 'unknown'} isn't on the customer's network.")
    if name.upper() in {x.upper() for x in A.conf(cust).get("exclude", [])}:
        raise A.ActionError(f"{name} is excluded from remote actions in remote.json.")
    _upd(cust, lambda s: s.setdefault("tried", {}).__setitem__(key, time.time()))
    if f["action"] != "add":
        script = (f"if ($env:COMPUTERNAME -ne '{name}') {{ throw \"That address ({ip}) is now $env:COMPUTERNAME, not {name}. "
                  "Scan again.\" }\n" + agent_update.script(cust, wait=True))
        sess = _session_ip(cust, ip)
        try:
            r = sess.run_ps(script) if len(script) <= A.INLINE_MAX else A._run_long(sess, script)
        except (ConnectionError, OSError) as e:
            # the installer's Enable-PSRemoting restarts WinRM, which drops this connection (hub 2.56.0):
            # if the agent answers a moment later, the install worked
            r = None
            for _ in range(12):
                time.sleep(5)
                if _port_open(ip, 9182, 2):
                    break
            else:
                A.audit({"customer": cust, "machine": name, "action": "fix", "fix": "deploy-agent", "stage": "failed",
                         "user": user, "result": str(e)[:300]})
                raise A.ActionError(f"{name}: the connection dropped during the install and the agent isn't answering "
                                    f"yet. Check C:\\ProgramData\\monitoring\\agent-install.log on it, then Scan now.")
        if r is None:
            out = "Agent installed (remote management restarted at the end, which ended the hub's connection)."
        elif r.status_code != 0:
            out, err = r.std_out.decode(errors="replace").strip(), r.std_err.decode(errors="replace").strip()
            msg = A.clean_ps_error(err) or out or "remote command failed"
            A.audit({"customer": cust, "machine": name, "action": "fix", "fix": "deploy-agent", "stage": "failed",
                     "user": user, "result": msg[:300]})
            raise A.ActionError(f"{name}: {msg}"[:600])
        else:
            out = r.std_out.decode(errors="replace").strip()
    else:
        out = "agent already installed"
    role = "server" if f.get("server") else "workstation"
    address = f.get("dns") or name

    def add(s):
        s.setdefault("added", {})[name] = {"job": "windows", "address": address, "role": role, "ip": ip, "at": time.time(), "by": user}
        s.get("removed", {}).pop(name, None)
        s.get("found", {}).pop(key, None)
        return s.get("uninstalled", {}).pop(name.upper(), None)
    gone = _upd(cust, add)
    if gone and gone.get("silence"):
        try:
            import noise
            noise.expire_silence(gone["silence"])     # the 7-day silence from the uninstall
        except Exception:
            pass
    A.audit({"customer": cust, "machine": name, "action": "fix", "fix": "deploy-agent", "stage": "done", "user": user,
             "result": out[:300]})
    return f"{name}: {(out.splitlines()[-1] if out else 'done').rstrip('.')}. " + _after_add(cust, name, address, "windows", role)


# ------------------------------------------------------------------ add one machine by name or IP (hub 2.56.0)
LOOKUP_SCRIPT = r"""$ErrorActionPreference = 'SilentlyContinue'
Import-Module ActiveDirectory
$t = __T__; $n = $t; $ip = ''
if ($t -match '^\d{1,3}(\.\d{1,3}){3}$') { $ip = $t; $h = ([System.Net.Dns]::GetHostEntry($t)).HostName; $n = if ($h) { $h.Split('.')[0] } else { '' } }
$c = if ($n) { Get-ADComputer -Identity $n -Properties DNSHostName, OperatingSystem } else { $null }
if (-not $ip) {
  $h = if ($c -and $c.DNSHostName) { $c.DNSHostName } else { $t }
  $ip = ([System.Net.Dns]::GetHostAddresses($h) | Where-Object AddressFamily -eq 'InterNetwork' | Select-Object -First 1).IPAddressToString
}
ConvertTo-Json -Compress -InputObject @{ name = "$(if ($c) { $c.Name } else { $n })"; dns = "$($c.DNSHostName)"; os = "$($c.OperatingSystem)"; ip = "$ip"; ad = [bool]$c }
"""
IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def install_line(cust):
    """What to run on a PC by hand (as administrator) to install the agent."""
    import agent_update
    if agent_update.has_share(cust):
        path, args = agent_update._installer(cust)
        return f'powershell -ExecutionPolicy Bypass -File "{path}" {args}'
    return ""


def add_one(cust, target, user):
    """Add a machine the scan hasn't listed: look it up, check it, deploy if the hub can, else say what to run."""
    import ad
    target = (target or "").strip()
    is_ip = bool(IP_RE.match(target))
    if not is_ip and not NAME_RE.match(target):
        raise A.ActionError("Type the computer's name (like JDOE-LT) or its IP address.")
    info = {"name": "" if is_ip else target.upper(), "ip": target if is_ip else "", "dns": "", "os": "", "ad": False}
    if _has_conf(cust) and A.has_domain(cust):
        try:
            out = A._ps(cust, ad.pick_dc(cust), LOOKUP_SCRIPT.replace("__T__", "'" + target.replace("'", "") + "'"))
            got = json.loads(out.splitlines()[-1]) if out else {}
            info.update({k: v for k, v in got.items() if v})
            info["ad"] = bool(got.get("ad"))
        except Exception as e:
            log.warning("add_one lookup %s: %s", target, e)
    elif not is_ip:
        raise A.ActionError("There's no domain here to look the name up in, so type its IP address instead.")
    name, ip = (info.get("name") or "").upper(), info.get("ip") or ""
    if not ip:
        raise A.ActionError(f"Couldn't find an address for {target}: it isn't in the customer's DNS. Type its IP address instead.")
    if not _in_site(cust, ip):
        raise A.ActionError(f"{ip} isn't on {cust}'s network, so the hub can't check it.")
    names, ips = _monitored(cust)
    if (name and name in names) or ip in ips or name in {n.upper() for n in settings(cust).get("added", {})}:
        return f"{name or ip} is already checked by the hub."
    p = probe(ip)
    key = name or ip
    f = {"key": key, "name": name, "ad": info["ad"], "os": info.get("os", ""), "dns": info.get("dns", ""), "ip": ip,
         "server": "server" in info.get("os", "").lower(), "mac": "", "manual": True}
    f.update(p)
    if f["ad"] and f["kind"] in ("unknown", "printer"):
        f.update(kind="windows", label="Windows")
    f["action"] = _action(f)
    _upd(cust, lambda s: s.setdefault("found", {}).__setitem__(key, f))
    line = install_line(cust)
    run = (f" Run this on it as administrator: {line}" if line else
           " Install the agent on it by hand (INSTALL-GUIDE Part C).") + " Then press Add a machine again."
    a = f["action"]
    if f["ad"] and a in ("deploy", "add"):
        return deploy(cust, key, user)
    if a == "add-linux":
        return add_linux(cust, key, name or ip.replace(".", "-"), user)
    if not p["ports"]:
        return (f"{name or ip} ({ip}): nothing answers. Either it's switched off, or it's on and blocks the hub because the "
                f"agent isn't on it yet (most new PCs, and Wi-Fi laptops).{run}")
    if a in ("nowinrm", "manual-windows") or f["kind"] == "windows":
        why = "remote management (WinRM) is off" if not p["winrm"] else "it isn't in the domain"
        return f"{name or ip} ({ip}) is on, but the hub can't install the agent remotely ({why}).{run}"
    return f"{name or ip} ({ip}) looks like {p['label']}. {ACTION_TEXT.get(a, '')}".strip()


def add_linux(cust, key, name, user):
    st = settings(cust)
    f = st.get("found", {}).get(key)
    if not f or f.get("action") != "add-linux":
        raise A.ActionError("That device isn't on the list any more (scan again).")
    name = (name or f.get("name") or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,40}", name):
        raise A.ActionError("Give it a name first: letters, digits, - . _ only.")
    if not _in_site(cust, f["ip"]):
        raise A.ActionError("That address isn't on the customer's network.")

    def add(s):
        s.setdefault("added", {})[name] = {"job": "linux", "address": f["ip"], "role": "linux", "ip": f["ip"], "at": time.time(), "by": user}
        s.get("removed", {}).pop(name, None)
        s.get("found", {}).pop(key, None)
    _upd(cust, add)
    A.audit({"customer": cust, "machine": name, "action": "fix", "fix": "discovery-add", "stage": "done", "user": user, "result": f["ip"]})
    return f"{name} added. " + _after_add(cust, name, f["ip"], "linux", "linux")


def _after_add(cust, name, address, job, role):
    if time.time() - settings(cust).get("sd_seen", 0) < 3600:
        return "It appears on the hub within about 5 minutes."
    line = f"sh site/add-machine.sh {job} {name} {address}" + (f" {role}" if job == "windows" else "")
    return (f"The site isn't linked to the hub's machine list yet, so on the site's Prometheus container run once: "
            f"sh site/discovery.sh {token(cust)}  (or just for this one: {line})")


def remove(cust, name, user):
    def rm(s):
        r = s.get("added", {}).pop(name, None)
        if r:
            s.setdefault("removed", {})[name] = {"at": time.time(), "by": user}
        return r
    if not _upd(cust, rm):
        raise A.ActionError("Not on the hub's list.")
    A.audit({"customer": cust, "machine": name, "action": "fix", "fix": "discovery-remove", "stage": "done", "user": user, "result": ""})
    return (f"{name} removed from the hub's machine list (the site stops checking it within 5 minutes). The agent stays installed; "
            "Uninstall agent removes it too.")


def auto(cust):
    st = settings(cust)
    res = []
    now = time.time()
    for key, f in sorted(st.get("found", {}).items()):
        if len(res) >= AUTO_MAX:
            break
        if f.get("action") not in ("deploy", "add") or key in st.get("ignored", {}) or now - st.get("tried", {}).get(key, 0) < 23 * 3600:
            continue
        try:
            res.append(deploy(cust, key, "automatic"))
        except Exception as e:
            res.append(f"{f.get('name')}: failed ({str(e)[:200]})")
    return res


def ignore(cust, key, label, user, undo=False):
    label = (label or "").strip()
    if label and not LABEL_RE.match(label):
        raise A.ActionError("Name: letters, numbers and simple punctuation only (max 60).")

    def f(s):
        ig = s.setdefault("ignored", {})
        if undo:
            return ig.pop(key, None)
        item = s.get("found", {}).get(key)
        if not item:
            return None
        ig[key] = {"name": label or item.get("name") or item.get("ip"), "ip": item.get("ip"), "label": item.get("label"),
                   "by": user, "at": time.time()}
        return ig[key]
    r = _upd(cust, f)
    if r is None:
        raise A.ActionError("Not on the list any more.")
    if not undo and re.fullmatch(r"([0-9A-F]{2}:){5}[0-9A-F]{2}", key):
        try:
            import newdevices
            newdevices.mark(cust, key, True, label, user)
        except Exception:
            pass
    return f"{r['name']} {'back on the list' if undo else 'ignored (no more emails about it)'}."


def set_auto(cust, on, user):
    _upd(cust, lambda s: s.__setitem__("auto", bool(on)))
    A.audit({"customer": cust, "action": "setting", "fix": "discovery-auto", "stage": "done", "user": user, "result": "on" if on else "off"})
    return ("Automatic: domain Windows machines that are switched on get the agent without asking (up to 5 per run, "
            "and you get an email)." if on else "Approve first: nothing is installed until you press Deploy.")


# ------------------------------------------------------------------ page
ACTION_TEXT = {
    "deploy": "Domain PC, switched on, remote management works: Deploy puts the agent on it.",
    "add": "The agent is already installed; it just isn't in the site's list of machines to check.",
    "nowinrm": "Domain PC, switched on, but remote management (WinRM) doesn't answer. Restarting it lets the startup policy "
               "install the agent, or run Install-Monitoring.ps1 on it.",
    "shared": "Its DNS record gives the same address as other computers (listed), so the record is out of date: "
              "usually an old VPN dial-in or DHCP address. Only one of them can really be there now. Deploy checks the "
              "computer's name first, so it only installs on the right one and tells you who is really there. Fix the "
              "records by turning on DNS scavenging, or wait until each PC next connects.",
    "silent": "Switched on (the router saw it in the last 2 hours) but it ignores the hub: the agent and its firewall rule "
              "aren't on it. Usually a Wi-Fi laptop, which misses the startup policy. The Wi-Fi laptop policy below fixes "
              "it, or run Install-Monitoring.ps1 on it as administrator.",
    "offline": "In Active Directory and signed in recently, but the router hasn't seen it lately, so it looks switched off. "
               "Checked again tomorrow.",
    "manual-windows": "Windows, not in the domain: install the agent by hand (Install-Monitoring.ps1 from the share).",
    "add-linux": "node_exporter is already running on it: Add puts it on the site's list.",
    "manual-linux": "Install node_exporter on it (sudo apt install prometheus-node-exporter), then scan again.",
    "proxmox": "Proxmox host: use the Proxmox kit (INSTALL-GUIDE Part T, install-pve-exporter.sh).",
    "bmc": "Server management card: add it with site kit hardware/add-bmc.sh (INSTALL-GUIDE Part U).",
    "info": "",
}


def _js(text):
    return esc(json.dumps(text))


def card(cust, csrf):
    st = settings(cust)
    hid = f"<input type=hidden name=csrf value='{csrf}'><input type=hidden name=c value='{esc(cust)}'><input type=hidden name=back value=agents>"

    def form(op, key, label, cls="sec", extra="", confirm=""):
        conf = f" onsubmit=\"return confirm('{esc(confirm)}')\"" if confirm else ""
        return (f"<form method=post action=/actions/discovery style='display:inline'{conf}>{hid}<input type=hidden name=op value={op}>"
                f"<input type=hidden name=key value='{esc(key)}'>{extra}<button class={cls}>{esc(label)}</button></form>")
    found = {k: f for k, f in st.get("found", {}).items() if k not in st.get("ignored", {})}
    order = ["deploy", "add", "add-linux", "nowinrm", "silent", "shared", "manual-windows", "offline", "proxmox", "bmc", "manual-linux", "info"]
    rows, other = [], []
    for k, f in sorted(found.items(), key=lambda kv: (order.index(kv[1]["action"]), kv[1].get("name") or kv[1].get("ip", ""))):
        a = f["action"]
        btns = []
        if a in ("deploy", "nowinrm", "shared"):
            btns.append(form("deploy", k, "Deploy agent", "" if a == "deploy" else "sec",
                             confirm=f"Install the monitoring agent on {f['name']} now?"))
        elif a == "add":
            btns.append(form("deploy", k, "Add to monitoring", ""))
        elif a == "add-linux":
            btns.append(form("addlinux", k, "Add", "", extra=f"<input name=name value='{esc(f.get('name', ''))}' placeholder=name size=10> "))
        btns.append(form("ignore", k, "Ignore", "sec", extra="<input name=label placeholder='name (optional)' size=12> "))
        what = esc(f.get("label", ""))
        if f.get("os"):
            what += f"<div class=muted>{esc(f['os'])}</div>"
        if f.get("shared"):
            what += f"<div class=muted>same address as {esc(', '.join(f['shared'][:4]))}{' …' if len(f['shared']) > 4 else ''}</div>"
        if f.get("hint") and f.get("kind") != "windows":
            what += f"<div class=muted>{esc(f['hint'][:60])}</div>"
        (rows if a != "info" else other).append(f"<tr><td><b>{esc(f.get('name') or '-')}</b><div class=muted>{esc(f.get('ip') or 'no address')}"
                    f"{' · ' + esc(f['mac']) if f.get('mac') else ''}</div></td><td>{what}</td>"
                    f"<td class=muted>{esc(ACTION_TEXT[a])}</td><td style='white-space:nowrap'>{''.join(btns)}</td></tr>")
    scanned = st.get("scanned")
    when = time.strftime("%d %b %H:%M", time.localtime(scanned)) if scanned else "never"
    auto_on = bool(st.get("auto"))
    mode = (form("auto", "", "Switch to approve first", "sec", extra="<input type=hidden name=on value=0>") if auto_on else
            form("auto", "", "Deploy automatically", "sec", extra="<input type=hidden name=on value=1>",
                 confirm="Install the agent on domain Windows machines without asking? (up to 5 per run, you get an email)"))
    sd = st.get("sd_seen", 0)
    link = (f"<span class='badge ok'>site linked</span> the site's Prometheus last fetched the list "
            f"{int((time.time() - sd) / 60)} min ago." if time.time() - sd < 3600 else
            f"<span class=badge>site not linked</span> So machines added here get checked, run once on the site's Prometheus "
            f"container (site kit from the latest release): <code>sh site/discovery.sh {esc(token(cust))}</code>")
    added = st.get("added", {})

    def added_btns(n, a):
        if a.get("job") == "linux":
            return form("remove", n, "Remove", "sec", confirm=f"Stop checking {n}? The hub then shows the command that removes "
                        "node_exporter from it (the hub can't log in to Linux machines).")
        ask = (f"Uninstall the monitoring agent from {n}? This removes windows_exporter, the agent's scheduled tasks and files, "
               f"and the hub stops checking it. Type {n} to confirm.")
        uninst = (f"<form method=post action=/actions/discovery style='display:inline' onsubmit=\"var v=prompt({_js(ask)}); "
                  f"if(v===null)return false;this.confirm.value=v;return true\">{hid}<input type=hidden name=op value=uninstall>"
                  f"<input type=hidden name=key value='{esc(n)}'><input type=hidden name=confirm value=''>"
                  f"<button class=danger>Uninstall agent</button></form>")
        return uninst + " " + form("remove", n, "Stop checking", "sec",
                                   confirm=f"Stop checking {n}? The agent stays installed (use Uninstall agent to remove it).")
    addrows = "".join(f"<tr><td>{esc(n)}</td><td class=muted>{esc(a['address'])}</td><td class=muted>{esc(a.get('role', ''))}</td>"
                      f"<td class=muted>{time.strftime('%d %b', time.localtime(a['at']))} by {esc(a.get('by', ''))}</td>"
                      f"<td style='white-space:nowrap'>{added_btns(n, a)}</td></tr>"
                      for n, a in sorted(added.items()))
    ign = st.get("ignored", {})
    ignrows = ", ".join(f"{esc(v.get('name') or k)} {form('unignore', k, 'undo', 'sec')}" for k, v in sorted(ign.items()))
    dom = A.has_domain(cust)
    src = ("Active Directory computers that signed in during the last 30 days and devices on the router's list"
           if dom else "Devices on the router's list (no domain here, so there's no Active Directory to ask)")
    return (f"<div class=card><h2>Machines not monitored yet</h2>"
            f"<p class=muted>{src}, that the hub doesn't check yet. Scanned once a day; last scan {when}."
            + (f" <span class='notice err' style='display:inline'>{esc(st['error'])}</span>" if st.get("error") else "")
            + f"</p><p>{form('scan', '', 'Scan now', 'sec')} "
            + (f"{mode} <span class='badge {'warn' if auto_on else ''}'>{'automatic' if auto_on else 'approve first'}</span></p>"
               if dom else "</p><p class=muted>Automatic deploy needs a domain account, so here the agent goes on by hand "
               "(INSTALL-GUIDE Part C), or with one click for Windows VMs on a Proxmox host (Overview &gt; Containers and VMs).</p>")
            + ("<form method=post action=/actions/discovery class=f style='grid-template-columns:1fr auto;max-width:520px'"
               " onsubmit=\"return confirm('Check this machine and install the agent on it if the hub can reach it?')\">"
               f"{hid}<input type=hidden name=op value=addone><label class=fl>Not on the list? Add a machine"
               "<input name=target placeholder='computer name or IP address' required></label>"
               "<button class=sec>Add a machine</button></form>")
            + (f"<table><tr><th>machine</th><th>what it is</th><th>next step</th><th></th></tr>{''.join(rows)}</table>" if rows
               else "<p>No computers or servers missing." + ("" if scanned else " (No scan yet: press Scan now.)") + "</p>")
            + (f"<details><summary>Other devices on the network ({len(other)}): printers, network kit, phones, unknown</summary>"
               f"<table><tr><th>device</th><th>what it looks like</th><th></th><th></th></tr>{''.join(other)}</table></details>"
               if other else "")
            + (_wifi_html(cust, st, form) if dom else "")
            + f"<p class=muted style='margin-top:10px'>{link}</p>"
            + (f"<h3>Added by the hub</h3><table><tr><th>name</th><th>address</th><th>role</th><th>added</th><th></th></tr>{addrows}</table>"
               if addrows else "")
            + (f"<p class=muted>Ignored: {ignrows}</p>" if ignrows else "") + "</div>")


def _wifi_html(cust, st, form):
    """The Wi-Fi laptop policy (wifi_gpo.py): on/off with one click."""
    import agent_update
    import wifi_gpo
    w = st.get("wifi_gpo")
    why = ("Wi-Fi laptops: the startup policy runs before Windows joins Wi-Fi, so a laptop that's only on Wi-Fi never gets "
           "the agent (and then the hub can't reach it either). ")
    if w:
        return (f"<p class=muted style='margin-top:10px'><span class='badge ok'>Wi-Fi laptop policy on</span> "
                f"set up {time.strftime('%d %b %H:%M', time.localtime(w.get('at', 0)))} by {esc(w.get('by', ''))}. "
                f"Domain PCs without the agent install it 5 minutes after someone signs in, or at 12:00. "
                + form("wifigpo", "", "Set up again", "sec") + " "
                + form("wifigpo-off", "", "Remove", "sec", confirm=f"Delete the Group Policy '{wifi_gpo.NAME}'? Agents already "
                       "installed stay.") + "</p>")
    dl = (f" <a class='btn sec' href='/wifi-gpo.ps1?c={esc(cust)}'>Download setup script</a> <span class=muted>(to run on a DC "
          "as a Domain Admin, if the hub's account isn't an admin there)</span>")
    if not agent_update.has_share(cust):
        return (f"<p class=muted style='margin-top:10px'>{why}The fix needs the agent share first (\"agent_installer\" in "
                "remote.json, INSTALL-GUIDE Part I).</p>")
    return (f"<p class=muted style='margin-top:10px'>{why}"
            + form("wifigpo", "", "Set up Wi-Fi laptop policy", "", confirm=(
                f"Make the Group Policy '{wifi_gpo.NAME}' on a domain controller? It adds a scheduled task that installs the "
                "agent from the share on any domain PC that hasn't got it, after sign-in and once a day. It's linked where "
                "'Monitoring agent' is linked, and changes nothing on PCs that already have the agent."))
            + dl + "</p>")


def action(cust, q, user):
    op, key = q.get("op", ""), q.get("key", "")
    if op in ("wifigpo", "wifigpo-off"):
        import wifi_gpo
        if not A.has_domain(cust):
            raise A.ActionError("There's no domain at this customer, so there's no Group Policy to use.")
        return wifi_gpo.setup(cust, user) if op == "wifigpo" else wifi_gpo.remove(cust, user)
    if op == "scan":
        found, err = scan(cust)
        n = sum(1 for k in found if k not in settings(cust).get("ignored", {}))
        # worded without "not": the page shows any message with "not"/"error" in red (investigate_web.notice)
        msg = ("Scan done: nothing new to add." if not n else
               f"Scan done: found {n} device{'s' if n != 1 else ''} the hub doesn't check yet (listed below).")
        return msg + (f" Problem: {err}" if err else "")
    if op == "deploy":
        return deploy(cust, key, user)
    if op == "addone":
        return add_one(cust, q.get("target", ""), user)
    if op == "addlinux":
        return add_linux(cust, key, q.get("name", ""), user)
    if op == "ignore":
        return ignore(cust, key, q.get("label", ""), user)
    if op == "unignore":
        res = ignore(cust, key, "", user, undo=True)
        if key in settings(cust).get("uninstalled", {}):
            scan(cust)
            f = settings(cust).get("found", {}).get(key)
            if f and f.get("action") in ("deploy", "add", "nowinrm"):
                return f"{key} is back on the list above: press Deploy agent to put the agent on it again."
            return (f"{key} is back on the list" + (f" ({ACTION_TEXT[f['action']]})" if f else
                    ", but the scan didn't find it now (is it switched on?). Press Scan now when it is.") )
        return res
    if op == "remove":
        if settings(cust).get("added", {}).get(key, {}).get("job") == "linux":
            import agent_remove
            return agent_remove.remove_linux(cust, key, user)
        return remove(cust, key, user)
    if op == "uninstall":
        import agent_remove
        if key not in settings(cust).get("added", {}):
            raise A.ActionError("Not on the hub's list.")
        return agent_remove.uninstall(cust, key, q.get("confirm", ""), user)
    if op == "auto":
        return set_auto(cust, q.get("on") == "1", user)
    raise A.ActionError("Unknown action.")
