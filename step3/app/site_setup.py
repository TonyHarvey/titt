"""Self-repairing site setup (hub 2.69.0): the hub keeps each site's Prometheus set up, so nobody pastes fixes.

Before 2.69.0 every change to a site's Prometheus box was a command someone pasted: a machine list written by hand,
a sed for a renamed PC or a new IP, a module for router uptime, the ARP add-on, removing an empty job. This module is
the hub's half of the TITT site helper (step4/customer/site/titt_site.py), which runs on each site's Prometheus box.

The hub's half:
* bundle(cust): "how this site should be set up", signed with the hub's RSA key (the job channel's, agent_jobs.sign):
  the machines on the hub's list, the names removed on purpose, the hand-written target files the hub has taken over,
  a serial that "Fix site setup" bumps, and the helper's version/checksum (it updates itself from the hub).
* /site/v1/<cust>/bundle, /helper.py, /install.sh (GET) and /report (POST) with the site's existing bearer token
  (discovery.token, the same one the site uses for /sd). Served before the web sign-in, like /sd.
* on_report(): stores what the site found (jobs, targets and errors, its own target files, what it repaired) and
  takes the site's hand-written target files onto the hub's list ("adopt"), so there's one list, kept by the hub.
* follow(cust) (watchers, every 15 min): a machine whose Windows name changed is renamed on the list, and one that
  stopped answering is looked for at a new address: Proxmox VM addresses (host script 6), its network cards' MACs in
  the router's ARP table, and the job channel. Every change goes to the machine-list log (discovery.list_log).
* install(cust): puts the helper on the site's Prometheus container through the Proxmox host's hub script (script 6:
  find-prom, site-helper), or shows one line to paste where there's no Proxmox host set up.
* card(): Customer > Agents > Site setup: in sync / what it repaired / what failed and why, Fix site setup button.

State: STATE_DIR/site-setup.json (hub.db): {cust: {serial, asked, report, report_at, report_ip, adopt: {path: at},
install: {at, ok, msg}, follow: {name: {...}}}}.
"""
import base64
import hashlib
import io
import ipaddress
import json
import logging
import os
import re
import tarfile
import time

import actions as A
import cloudwatch as CW
import discovery as D
import store
from common import esc, prom

log = logging.getLogger("site_setup")
STATE = "site-setup.json"
SILENT_AFTER = 20 * 60          # no report for this long = the helper isn't running
FOLLOW_DOWN = "10m"
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")


# ------------------------------------------------------------------ state
def _all():
    return CW.load(STATE)


def get(cust):
    return _all().get(cust, {})


def _upd(cust, fn):
    out = {}

    def f(d):
        d = d if isinstance(d, dict) else {}
        out["r"] = fn(d.setdefault(cust, {}))
        return d
    store.update(os.path.join(CW.STATE_DIR, STATE), f, {})
    return out.get("r")


# ------------------------------------------------------------------ the helper and the hub's key
def helper_source():
    here = os.path.dirname(os.path.abspath(__file__))
    for p in (os.path.join(here, "titt_site.py"), os.path.join(here, "..", "..", "step4", "customer", "site", "titt_site.py")):
        if os.path.exists(p):
            with open(p, "rb") as f:
                return f.read()
    raise A.ActionError("the hub doesn't have titt_site.py (the site helper)")


def helper_info():
    src = helper_source()
    m = re.search(rb'^VERSION = "([\d.]+)"', src, re.M)
    return (m.group(1).decode() if m else "?"), hashlib.sha256(src).hexdigest()


def public_pem():
    from cryptography.hazmat.primitives import serialization
    import agent_jobs
    return agent_jobs._key().public_key().public_bytes(serialization.Encoding.PEM,
                                                       serialization.PublicFormat.SubjectPublicKeyInfo).decode()


# ------------------------------------------------------------------ what the site should look like
def bundle(cust):
    st = D.settings(cust)
    s = get(cust)
    ver, sha = helper_info()
    return {"customer": cust, "issued": time.time(), "serial": s.get("serial", 0),
            "helper": {"version": ver, "sha256": sha},
            "machines": {"windows": D.machine_list(cust, "windows"), "linux": D.machine_list(cust, "linux")},
            "removed": sorted(D.gone_on_purpose(D.settings(cust))),
            "adopt": sorted((s.get("adopt") or {}).keys()),
            "want": {"empty_jobs": True, "snmp_system": True, "arp": True},
            "skip": s.get("skip") or [], "sd_token_set": bool(st.get("token")), "extras": _extras(cust)}


def _extras(cust):
    try:
        import extras
        return extras.bundle_part(cust)
    except Exception:
        log.exception("extras for %s", cust)
        return {}


def signed_bundle(cust):
    import agent_jobs
    text = json.dumps(bundle(cust), sort_keys=True)
    return json.dumps({"bundle": text, "sig": agent_jobs.sign(text.encode())})


def kit(cust):
    """tar.gz the Proxmox host pushes into the container: helper, config, the hub's public key, the site token."""
    files = {"titt_site.py": helper_source(),
             "config.json": json.dumps({"customer": cust, "hub": "auto"}).encode(),
             "hub.pem": public_pem().encode(), "token": (D.token(cust) + "\n").encode()}
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for name, data in files.items():
            ti = tarfile.TarInfo(name)
            ti.size, ti.mode, ti.mtime = len(data), 0o600, int(time.time())
            t.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def install_script(cust):
    """Shell script served at /site/v1/<cust>/install.sh (needs the token, so it can carry it)."""
    k = base64.b64encode(kit(cust)).decode()
    return ("#!/bin/sh\n# TITT site helper installer for " + cust + " (made by the hub)\nset -eu\n"
            "[ \"$(id -u)\" = 0 ] || [ -n \"${TITT_SITE_UNIT_DIR:-}\" ] || { echo 'Run as root'; exit 1; }\n"
            "[ -f \"${PROM_DIR:-/etc/prometheus}/prometheus.yml\" ] || { echo 'No /etc/prometheus/prometheus.yml here: run this on the site Prometheus box'; exit 1; }\n"
            "command -v python3 >/dev/null || { apt-get update -qq; apt-get install -y -qq python3 python3-yaml; }\n"
            "T=$(mktemp -d); trap 'rm -rf \"$T\"' EXIT\n"
            f"echo '{k}' | base64 -d | tar xzf - -C \"$T\"\n"
            "python3 \"$T/titt_site.py\" install --from \"$T\"\n")


def install_line(cust):
    host = (os.environ.get("HUB_URL", "").split("//")[-1].split("/")[0].split(":")[0]) or "HUB-ADDRESS"
    # A site over WireGuard (its box has a 10.99.0.x address) reaches the hub at 10.99.0.1, not the hub's LAN name.
    if D.settings(cust).get("sd_ip", "").startswith("10.99.0."):
        host = "10.99.0.1"
    # Just the command: the box to run it on is said outside the copy box, so a pasted line always runs.
    return f"curl -fsS -H \"Authorization: Bearer {D.token(cust)}\" http://{host}:8080/site/v1/{cust}/install.sh | sh"


# ------------------------------------------------------------------ the site's own requests
def handle(h, method):
    """/site/v1/<cust>/(bundle|helper.py|install.sh|report). Bearer = the site's token."""
    from urllib.parse import urlparse
    from web_core import customers
    m = re.fullmatch(r"/site/v1/([a-z0-9-]{1,40})/(bundle|helper\.py|install\.sh|report|hello|kit\.tar\.gz|agent\.zip|pc-hello|pc-joined)",
                     urlparse(h.path).path)
    st = D.check_token(m.group(1), h.headers.get("Authorization", "")) if m and m.group(1) in customers() else None
    if st is None and m and m.group(2) in ("agent.zip", "pc-joined") and m.group(1) in customers():
        import site_ready            # hub 2.75.0: the site's set-up file for PCs has its own short-lived token
        st = {} if site_ready.check_join(m.group(1), h.headers.get("Authorization", "")) else None
    elif st is not None and m.group(2) == "pc-joined":
        st = None                    # only the set-up file adds PCs this way
    if st is None:
        h.send_response(403)
        h.end_headers()
        return
    cust, what = m.group(1), m.group(2)
    try:
        if method == "GET" and what == "bundle":
            D.seen_by_site(cust, st, h.client_address[0])
            body, ctype = signed_bundle(cust).encode(), "application/json"
        elif method == "GET" and what == "helper.py":
            body, ctype = helper_source(), "text/x-python"
        elif method == "GET" and what == "install.sh":
            body, ctype = install_script(cust).encode(), "text/x-shellscript"
        elif method == "GET" and what == "kit.tar.gz":       # hub 2.71.0: the site installer's kit
            import site_install
            body, ctype = site_install.kit_bytes(), "application/gzip"
        elif method == "GET" and what == "agent.zip":        # hub 2.74.0: a PC's set-up file (no site box)
            import pc_vpn
            body, ctype = pc_vpn.agent_zip_bytes(), "application/zip"
        elif method == "POST" and what == "pc-joined":
            import site_ready
            n = int(h.headers.get("Content-Length") or 0)
            if n > 2_000:
                raise ValueError("too big")
            site_ready.on_joined(cust, json.loads(h.rfile.read(n) or b"{}"), h.client_address[0])
            body, ctype = b'{"ok": true}', "application/json"
        elif method == "POST" and what == "pc-hello":
            import pc_vpn
            n = int(h.headers.get("Content-Length") or 0)
            if n > 2_000:
                raise ValueError("hello too big")
            pc_vpn.on_hello(cust, json.loads(h.rfile.read(n) or b"{}"), h.client_address[0])
            body, ctype = b'{"ok": true}', "application/json"
        elif method == "POST" and what == "hello":           # hub 2.71.0: the site installer's progress
            import site_install
            n = int(h.headers.get("Content-Length") or 0)
            if n > 20_000:
                raise ValueError("hello too big")
            site_install.on_hello(cust, json.loads(h.rfile.read(n) or b"{}"), h.client_address[0])
            body, ctype = b'{"ok": true}', "application/json"
        elif method == "POST" and what == "report":
            n = int(h.headers.get("Content-Length") or 0)
            if n > 2_000_000:
                raise ValueError("report too big")
            on_report(cust, json.loads(h.rfile.read(n) or b"{}"), h.client_address[0])
            body, ctype = b'{"ok": true}', "application/json"
        else:
            h.send_response(405)
            h.end_headers()
            return
    except Exception as e:
        log.exception("site request %s %s failed", cust, what)
        body, ctype = json.dumps({"error": str(e)[:300]}).encode(), "application/json"
        h.send_response(500)
    else:
        h.send_response(200)
    h.send_header("Content-Type", ctype)
    h.send_header("Content-Length", str(len(body)))
    h.end_headers()
    h.wfile.write(body)


# ------------------------------------------------------------------ what the site said
def _host(addr):
    return str(addr).rsplit(":", 1)[0] if re.search(r":\d+$", str(addr)) else str(addr)


def on_report(cust, rep, ip=""):
    rep = rep if isinstance(rep, dict) else {}
    for k in ("jobs", "down", "files", "applied", "notes"):
        if not isinstance(rep.get(k), list):
            rep[k] = []
    if not isinstance(rep.get("kept"), dict):
        rep["kept"] = {}
    adopted = adopt(cust, rep)
    rep["files"] = [dict(f, entries=(f.get("entries") or [])[:200]) for f in rep["files"][:100]]
    rep["down"] = rep["down"][:40]

    def f(s):
        s["report"], s["report_at"], s["report_ip"] = rep, time.time(), ip
        s["adopt"] = {p: s.get("adopt", {}).get(p, time.time()) for p in adopted}
        if rep.get("applied") and rep.get("ok") is not False:
            h = s.setdefault("history", [])
            h.insert(0, {"at": time.time(), "ok": True, "what": [a.get("text", "") for a in rep["applied"]][:20]})
            del h[20:]
        elif rep.get("ok") is False and rep.get("why"):
            h = s.setdefault("history", [])
            if not h or h[0].get("why") != rep["why"]:
                h.insert(0, {"at": time.time(), "ok": False, "why": rep["why"][:400],
                             "what": [a.get("text", "") for a in rep["applied"]][:20]})
                del h[20:]
    _upd(cust, f)


def adopt(cust, rep):
    """Take the site's hand-written target files onto the hub's list. Returns the files the site may move aside now
    (every machine in them is on the hub's list at the same address)."""
    down = {(d.get("job"), d.get("instance", "").upper()) for d in rep.get("down") or [] if isinstance(d, dict)}
    added_now, changed = [], []
    files_ok = []

    def f(s):
        added = s.setdefault("added", {})
        by_up = {n.upper(): n for n in added}
        gone = D.gone_on_purpose(s)
        for fl in rep.get("files") or []:
            if not isinstance(fl, dict) or fl.get("error") or fl.get("job") not in ("windows", "linux"):
                continue
            job, ok = fl["job"], True
            for e in fl.get("entries") or []:
                name, addr = str(e.get("name", "")), str(e.get("address", ""))
                host = _host(addr)
                if not NAME_RE.match(name) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,99}", host):
                    ok = False
                    continue
                if name.upper() in gone:
                    ok = False       # removed on the hub on purpose but still in this file: leave the file alone
                    continue
                cur = by_up.get(name.upper())
                role = e.get("role") or ("linux" if job == "linux" else "workstation")
                if cur is None:
                    added[name] = {"job": job, "address": host, "role": role, "ip": host if _is_ip(host) else "",
                                   "at": time.time(), "by": "site file", "via": "site file " + os.path.basename(fl.get("path", ""))}
                    by_up[name.upper()] = name
                    added_now.append(name)
                elif added[cur].get("address") != host and (job, name.upper()) not in down:
                    old = added[cur].get("address")
                    added[cur].update(address=host, ip=host if _is_ip(host) else "")
                    changed.append((cur, old, host))
            if ok:
                files_ok.append(fl.get("path", ""))
        for name, k in (rep.get("kept") or {}).items():
            if NAME_RE.match(str(name)) and name.upper() not in by_up and name.upper() not in gone and isinstance(k, dict):
                host = _host(k.get("address", ""))
                if host:
                    added[name] = {"job": k.get("job", "windows"), "address": host, "role": k.get("role") or "workstation",
                                   "ip": host if _is_ip(host) else "", "at": time.time(), "by": "site helper",
                                   "via": "kept by the site"}
                    by_up[name.upper()] = name
                    added_now.append(name)
    D._upd(cust, f)
    for n in added_now:
        D.list_log(cust, "adopted", n, "the site already checked it (its own target file or the helper's list), so the hub "
                                      "took it onto its list")
    for n, old, new in changed:
        D.list_log(cust, "moved", n, f"address {old} -> {new}, as in the site's own target file")
    return [p for p in files_ok if p]


def _is_ip(s):
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


# ------------------------------------------------------------------ renamed machines and new addresses
def _q(s):
    return str(s).replace("\\", "").replace('"', "")


def follow(cust):
    """Rename machines whose Windows name changed, and move ones that stopped answering to their new address.
    Returns plain-words lines of what changed."""
    st = D.settings(cust)
    added = st.get("added", {})
    if not added:
        return []
    out = []
    # --- names: what Windows says it's called now (agent 1.9.0), and Proxmox VM names from the guest agent
    names = {}
    try:
        for l, _ in prom(f'max by (instance, computer) (last_over_time(monitoring_computer_info{{customer="{_q(cust)}"}}[2h]))'):
            if l.get("computer"):
                names[l.get("instance", "").upper()] = l["computer"]
    except Exception:
        log.exception("computer names query failed")
    vms = _pve_vms(cust)
    for n, a in list(added.items()):
        via = a.get("via", "")
        m = re.match(r"proxmox (\S+) VM (\d+)", via)
        if m and (m.group(1), m.group(2)) in vms and vms[(m.group(1), m.group(2))].get("host"):
            names.setdefault(n.upper(), vms[(m.group(1), m.group(2))]["host"])
    renames = []
    for n, a in added.items():
        new = names.get(n.upper())
        if a.get("job") == "windows" and new and new.upper() != n.upper() and D.NAME_RE.match(new) \
                and new.upper() not in {x.upper() for x in added}:
            renames.append((n, new))
    if renames:
        def f(s):
            ad = s.setdefault("added", {})
            for old, new in renames:
                if old in ad and new not in ad:
                    ad[new] = dict(ad.pop(old), renamed_from=old, at_rename=time.time())
                    s.setdefault("renamed", {})[old] = {"at": time.time(), "to": new}
                    s.get("removed", {}).pop(new, None)
        D._upd(cust, f)
        for old, new in renames:
            D.list_log(cust, "renamed", new, f"Windows calls it {new} now (was {old} on the list)")
            out.append(f"{old} renamed to {new}")
        added = D.settings(cust).get("added", {})
    # --- addresses: machines on the list that haven't answered for 10 minutes
    try:
        dead = {l.get("instance", "").upper() for l, v in prom(
            f'max by (instance) (max_over_time(up{{customer="{_q(cust)}",job="windows"}}[{FOLLOW_DOWN}])) == 0')}
    except Exception:
        dead = set()
    if not dead:
        return out
    macs = {}
    arp = {}
    try:
        for l, _ in prom(f'max by (instance, mac) (last_over_time(monitoring_nic_info{{customer="{_q(cust)}"}}[30d]))'):
            if l.get("mac"):
                macs.setdefault(l.get("instance", "").upper(), set()).add(l["mac"].upper())
        for l, _ in prom(f'max by (ipNetToMediaNetAddress, ipNetToMediaPhysAddress) (last_over_time('
                         f'ipNetToMediaPhysAddress{{customer="{_q(cust)}"}}[15m]))'):
            arp.setdefault(l.get("ipNetToMediaPhysAddress", "").upper(), set()).add(l.get("ipNetToMediaNetAddress", ""))
    except Exception:
        log.exception("ARP/MAC query failed")
    agents_ip = {}
    try:
        import agent_jobs
        for a in agent_jobs.agents(cust).values():
            if time.time() - a.get("seen", 0) < 900 and a.get("ip"):
                agents_ip[(a.get("machine") or "").upper()] = a["ip"]
    except Exception:
        pass
    moves = []
    for n, a in added.items():
        if n.upper() not in dead or a.get("job") != "windows":
            continue
        cands = set()
        for (h, vid), v in vms.items():
            if (v.get("host") or "").upper() == n.upper():
                cands |= {i for i in v.get("ips", []) if D._in_site(cust, i)}
        for mac in macs.get(n.upper(), ()):
            cands |= {i for i in arp.get(mac, ()) if D._in_site(cust, i)}
        ip = agents_ip.get(n.upper())
        if ip and D._in_site(cust, ip):
            cands.add(ip)
        cands.discard(a.get("address"))
        if len(cands) == 1:
            moves.append((n, a.get("address"), cands.pop()))
    if moves:
        def g(s):
            ad = s.setdefault("added", {})
            for n, old, new in moves:
                if n in ad and ad[n].get("address") == old:
                    ad[n].update(address=new, ip=new, moved_from=old, at_move=time.time())
        D._upd(cust, g)
        for n, old, new in moves:
            D.list_log(cust, "moved", n, f"stopped answering at {old}; found it at {new}")
            out.append(f"{n} moved from {old} to {new}")
    return out


def _pve_vms(cust):
    """{(host, vmid): {"host": computer name, "ips": [...]}} from the Proxmox hosts' last checks."""
    out = {}
    try:
        import pve_updates as PU
        for k in PU._load(PU.CONF):
            c, host = k.split("|", 1)
            if c != cust:
                continue
            for vid, v in (PU.results(c, host).get("vms") or {}).items():
                out[(host, str(vid))] = v
    except Exception:
        log.exception("Proxmox VM list failed")
    return out


# ------------------------------------------------------------------ installing the helper
def install(cust, user):
    """Put the helper on the site's Prometheus container through a Proxmox host the hub already looks after."""
    import pve_updates as PU
    hosts = [k.split("|", 1)[1] for k in PU._load(PU.CONF) if k.split("|", 1)[0] == cust]
    if not hosts:
        raise A.ActionError("The hub doesn't look after a Proxmox host at this customer, so it can't put the helper on "
                            "by itself. Paste the line shown on this card into the site Prometheus box's shell once.")
    want_ip = D.settings(cust).get("sd_ip") or D.settings(cust).get("prom_ip") or ""
    tried = []
    for host in hosts:
        try:
            if int(PU.results(cust, host).get("script") or PU.host_conf(cust, host).get("script") or 0) < 6:
                tried.append(f"{host}: its hub script is too old (Overview > this customer > 'Containers and VMs on {host}' > 'update the script on the host': paste it once in Proxmox > {host} > Shell)")
                continue
            proms = PU.find_prom(cust, host)
        except PU.PveError as e:
            tried.append(f"{host}: {e}")
            continue
        pick = [p for p in proms if want_ip and want_ip in p["ips"]] or (proms if len(proms) == 1 else [])
        if not pick:
            tried.append(f"{host}: " + ("no container with a Prometheus in it" if not proms else
                                        "more than one Prometheus container (" + ", ".join(p["ct"] for p in proms) + ")"))
            continue
        ct = pick[0]["ct"]
        try:
            lines = PU.site_helper(cust, host, ct, kit(cust))
        except PU.PveError as e:
            tried.append(f"{host} CT {ct}: {e}")
            continue
        msg = f"Site helper installed in CT {ct} ({pick[0]['name']}) on {host}. Its first check ran: " + \
              (next((ln for ln in reversed(lines) if "first pass" in ln), "") or "see the card")
        _upd(cust, lambda s: s.update(install={"at": time.time(), "ok": True, "msg": msg, "host": host, "ct": ct}))
        A.audit({"customer": cust, "machine": f"{host}/CT {ct}", "action": "fix", "fix": "site-helper", "stage": "done",
                 "user": user, "result": msg[:300]})
        return msg
    msg = "Couldn't put the helper on: " + "; ".join(tried)
    _upd(cust, lambda s: s.update(install={"at": time.time(), "ok": False, "msg": msg}))
    raise A.ActionError(msg)


def ask_fix(cust, user):
    """Fix site setup: bump the serial (the helper retries anything that failed) or install the helper if it isn't there."""
    s = get(cust)
    if not s.get("report_at") or time.time() - s["report_at"] > SILENT_AFTER:
        try:
            return install(cust, user)
        except A.ActionError as e:
            if s.get("report_at"):
                return (f"The site helper hasn't reported for a while and the hub couldn't reinstall it. {e}")
            raise
    _upd(cust, lambda s: s.update(serial=int(s.get("serial", 0)) + 1, asked={"at": time.time(), "by": user}))
    A.audit({"customer": cust, "machine": "", "action": "fix", "fix": "site-setup", "stage": "queued", "user": user,
             "result": "asked the site helper to check and repair now"})
    return "Asked the site to check and repair its setup. It does that within 2 minutes; this card shows the result."


def tick():
    """watchers.py: follow renames/moves, put the helper on sites that don't have one (once a day)."""
    from web_core import customers
    out = []
    for cust in customers():
        try:
            out += [f"{cust}: {m}" for m in follow(cust)]
        except Exception:
            log.exception("follow %s failed", cust)
        s = get(cust)
        silent = not s.get("report_at") or time.time() - s["report_at"] > SILENT_AFTER
        if silent and time.time() - (s.get("install") or {}).get("at", 0) > 86400:
            try:
                import pve_updates as PU
                if any(k.startswith(cust + "|") for k in PU._load(PU.CONF)):
                    out.append(f"{cust}: " + install(cust, "hub (automatic)"))
            except A.ActionError as e:
                out.append(f"{cust}: {e}")
            except Exception:
                log.exception("helper install %s failed", cust)
    return out


# ------------------------------------------------------------------ what it looks like
def status(cust):
    """("ok"|"fixed"|"failed"|"silent"|"none", one plain sentence)."""
    s = get(cust)
    r = s.get("report") or {}
    if not s.get("report_at"):
        return "none", "The site helper isn't on this site's Prometheus box yet."
    if time.time() - s["report_at"] > SILENT_AFTER:
        return "silent", f"The site helper last reported {_age(s['report_at'])}."
    if r.get("ok") is False:
        return "failed", "The last repair didn't work, so the site was put back as it was: " + (r.get("why") or "")
    if not r.get("ready", True):
        return "failed", "The site's Prometheus isn't answering on the box itself."
    h = s.get("history") or []
    if h and h[0].get("ok") and time.time() - h[0]["at"] < 86400:
        return "fixed", "Repaired " + _age(h[0]["at"]) + ": " + "; ".join(h[0].get("what") or [])
    return "ok", "In sync with the hub."


def _age(t):
    m = int((time.time() - t) / 60)
    return "just now" if m < 1 else f"{m} min ago" if m < 90 else f"{m // 60} h ago" if m < 48 * 60 else f"{m // 1440} days ago"


def card(cust, csrf):
    s = get(cust)
    r = s.get("report") or {}
    state, line = status(cust)
    badge = {"ok": "<span class='badge ok'>in sync</span>", "fixed": "<span class='badge ok'>repaired itself</span>",
             "failed": "<span class='badge bad'>needs a look</span>", "silent": "<span class='badge warn'>helper silent</span>",
             "none": "<span class=badge>not set up</span>"}[state]
    hid = (f"<input type=hidden name=csrf value='{csrf}'><input type=hidden name=c value='{esc(cust)}'>"
           f"<input type=hidden name=back value=agents>")
    btn = (f"<form method=post action=/actions/site-setup style='display:inline'>{hid}<input type=hidden name=op value=fix>"
           f"<button>{'Fix site setup' if state != 'none' else 'Set up the site helper'}</button></form>")
    parts = [f"<div class=card id=site-setup><h2>Site setup {badge}</h2><p>{esc(line)}</p>"]
    if state != "none":
        parts.append(f"<p class=muted>The hub keeps this site's Prometheus box set up: its machine list, router checks and "
                     f"add-ons. Each change is checked with promtool and undone if anything stops answering. Box: "
                     f"{esc(r.get('host', '?'))}, Prometheus {esc(r.get('prometheus') or '?')}, helper {esc(r.get('helper', '?'))}, "
                     f"last report {_age(s['report_at'])}.</p>")
    parts.append(f"<p>{btn}</p>")
    if state in ("none", "silent"):
        inst = s.get("install") or {}
        if inst and not inst.get("ok"):
            parts.append(f"<p class=muted>Last try: {esc(inst.get('msg', ''))}</p>")
        try:
            ip = D.settings(cust).get("sd_ip", "")
            box = f"the site's Prometheus box ({esc(ip)}), not the Proxmox host" if ip else "the site's Prometheus box"
            parts.append(f"<details><summary>No Proxmox host set up here? Paste this once, as root, on {box}</summary>"
                         f"<textarea readonly rows=2 style='width:100%;font-family:monospace;font-size:11px' "
                         f"onclick='this.select()'>{esc(install_line(cust))}</textarea></details>")
        except Exception:
            pass
    asked = s.get("asked") or {}
    if asked and time.time() - asked.get("at", 0) < 600 and s.get("report_at", 0) < asked["at"]:
        parts.append(f"<p class=muted>Asked {_age(asked['at'])} by {esc(asked.get('by', ''))}; waiting for the site.</p>")
    down = r.get("down") or []
    if down:
        rows = "".join(f"<tr><td data-l=Machine>{esc(d.get('instance'))}</td><td class=muted data-l=Check>{esc(d.get('job'))}</td>"
                       f"<td class=muted data-l=Why>{esc(d.get('error') or d.get('health'))}</td></tr>" for d in down[:12])
        parts.append(f"<details><summary>{len(down)} check(s) not answering on the site</summary><table class=stack>"
                     f"<tr class=h><th>Machine</th><th>Check</th><th>Why</th></tr>{rows}</table></details>")
    hist = s.get("history") or []
    if hist:
        rows = "".join(f"<li>{time.strftime('%d %b %H:%M', time.localtime(h['at']))}: "
                       + (esc('; '.join(h.get('what') or [])) if h.get("ok") else
                          f"<span class=bad-text>couldn't {esc('; '.join(h.get('what') or ['repair']))}: {esc(h.get('why', ''))}</span>")
                       + "</li>" for h in hist[:8])
        parts.append(f"<details><summary>What the site helper changed</summary><ul>{rows}</ul></details>")
    try:
        lh = D.list_history(cust, 12)
    except Exception:
        lh = []
    if lh:
        rows = "".join(f"<li>{time.strftime('%d %b %H:%M', time.localtime(x['t']))}: {esc(x.get('name'))} "
                       f"{esc(x.get('op'))}: {esc(x.get('detail'))}</li>" for x in lh)
        parts.append(f"<details><summary>Changes to the machine list made by the hub</summary><ul>{rows}</ul></details>")
    lost = {}
    try:
        lost = D.legacy_lost(cust)
    except Exception:
        log.exception("legacy check failed")
    if lost:
        names = ", ".join(sorted(lost))
        parts.append("<div class='notice err'>Found why machines dropped off: the hub's old settings file still lists "
                     f"{esc(names)}, but its database (since the 2.57 update) doesn't, and nobody removed them. "
                     f"<form method=post action=/actions/site-setup style='display:inline'>{hid}"
                     "<input type=hidden name=op value=restore-legacy><button class=sec>Put them back</button></form></div>")
    notes = [n.get("text", "") for n in r.get("notes") or [] if isinstance(n, dict)]
    if notes:
        parts.append("<p class=muted>" + "<br>".join(esc(n) for n in notes[:6]) + "</p>")
    parts.append("</div>")
    return "".join(parts)


def overview_line(cust):
    """One line for Overview/Today when a site's setup needs a person; "" otherwise."""
    state, line = status(cust)
    if state in ("failed", "silent"):
        return line
    return ""


def action(cust, q, user):
    op = q.get("op", "")
    if op == "fix":
        return ask_fix(cust, user)
    if op == "restore-legacy":
        lost = D.legacy_lost(cust)
        if not lost:
            return "Nothing to put back."

        def f(s):
            for n, a in lost.items():
                s.setdefault("added", {}).setdefault(n, dict(a, restored=time.time()))
        D._upd(cust, f)
        for n in lost:
            D.list_log(cust, "restored", n, "put back from the hub's old settings file", by=user)
        return f"Put back {len(lost)} machine(s): {', '.join(sorted(lost))}. The site picks them up within 5 minutes."
    raise A.ActionError("Unknown request.")
