"""Site extras as forms (hub 2.76.0): phone system, switches and server hardware cards, without scripts on the site box.

The hub keeps what was asked for per customer (site-setup.json, "extras") and puts it in the site helper's signed
bundle ("extras"). The helper (titt_site.py, rule "extras") writes the target files and snmp_exporter's files, adds the
scrape jobs, checks with promtool, reloads, and puts everything back if something stops answering, as for its other
repairs. What each form replaces:

  Phone system   network/add-voip.sh NAME SERVER          -> targets-network/ping-voip-NAME.yml (job network_ping)
  Switches       network/switches/install-switches.sh C   -> snmp-switch.yml + snmp-switch-auth.yml, job snmp_switch
                 network/switches/add-switch.sh NAME IP   -> targets-network/switch-NAME.yml
  Server cards   hardware/install-hardware.sh             -> snmp-hardware.yml + snmp-bmc-auth.yml, job hardware
                 hardware/add-bmc.sh dell|hpe SERVER IP   -> targets-hardware/SERVER.yml

The UPS kit installs a program (NUT) on the site box, which the helper doesn't do: the card points to the guide.
"""
import io
import json
import os
import re
import tarfile
import time

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,39}$")
HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")
IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
COMM_RE = re.compile(r"^[A-Za-z0-9._@#%+=-]{1,64}$")
KINDS = {"dell": ("dell_idrac", "iDRAC"), "hpe": ("hpe_ilo", "iLO")}

SWITCH_JOB = {
    "job_name": "snmp_switch", "scrape_interval": "2m", "scrape_timeout": "90s", "metrics_path": "/snmp",
    "params": {"auth": ["switches"], "module": ["if_mib,bridge,lldp"]},
    "file_sd_configs": [{"files": ["{PROM_DIR}/targets-network/switch-*.yml"]}],
    "relabel_configs": [{"source_labels": ["__address__"], "target_label": "__param_target"},
                        {"source_labels": ["__param_target"], "target_label": "instance"},
                        {"source_labels": ["name"], "regex": "(.+)", "target_label": "instance"},
                        {"target_label": "__address__", "replacement": "127.0.0.1:9116"}],
    "metric_relabel_configs": [{"source_labels": ["__name__"], "action": "keep",
                                "regex": "ifOperStatus|ifAdminStatus|ifHighSpeed|ifSpeed|ifInErrors|ifOutErrors|ifInDiscards|"
                                         "ifHCInOctets|ifHCOutOctets|ifInOctets|ifOutOctets|sysUpTime|sysName|dot1.*|lldp.*"}]}
HARDWARE_JOB = {
    "job_name": "hardware", "scrape_interval": "2m", "scrape_timeout": "60s", "metrics_path": "/snmp",
    "params": {"auth": ["bmc"]},
    "file_sd_configs": [{"files": ["{PROM_DIR}/targets-hardware/*.yml"]}],
    "relabel_configs": [{"source_labels": ["__address__"], "target_label": "__param_target"},
                        {"source_labels": ["module"], "target_label": "__param_module"},
                        {"source_labels": ["__param_target"], "target_label": "instance"},
                        {"source_labels": ["name"], "regex": "(.+)", "target_label": "instance"},
                        {"target_label": "__address__", "replacement": "127.0.0.1:9116"},
                        {"action": "labeldrop", "regex": "name"}]}


def get(cust):
    import site_setup as S
    return S.get(cust).get("extras") or {}


def _save(cust, fn):
    import site_setup as S

    def f(s):
        ex = s.setdefault("extras", {})
        fn(ex)
        s["serial"] = int(s.get("serial", 0)) + 1      # the helper looks at once (within 2 minutes)
    S._upd(cust, f)


def _kit_file(rel):
    import site_install
    with tarfile.open(fileobj=io.BytesIO(site_install.kit_bytes()), mode="r:gz") as t:
        return t.extractfile(rel).read().decode()


def _tfile(targets, labels):
    return json.dumps([{"targets": targets, "labels": labels}], indent=2) + "\n"


def bundle_part(cust):
    """What the site helper should have, for the signed bundle. Empty when nothing was asked for."""
    ex = get(cust)
    files, snmp, jobs = {}, {}, []
    for n, host in sorted((ex.get("voip") or {}).items()):
        files[f"targets-network/ping-voip-{n}.yml"] = _tfile([host], {"kind": "voip", "site": "main", "name": n})
    sw = ex.get("switches") or {}
    if sw.get("list"):
        snmp["snmp-switch.yml"] = _kit_file("network/switches/snmp-switch.yml")
        snmp["snmp-switch-auth.yml"] = f"auths:\n  switches:\n    version: 2\n    community: '{sw.get('community', '')}'\n"
        jobs.append(SWITCH_JOB)
        for n, ip in sorted(sw["list"].items()):
            files[f"targets-network/switch-{n}.yml"] = _tfile([ip], {"name": n, "site": "main", "ui": f"http://{ip}"})
    hw = ex.get("hardware") or {}
    if hw.get("list"):
        snmp["snmp-hardware.yml"] = _kit_file("hardware/snmp-hardware.yml")
        snmp["snmp-bmc-auth.yml"] = f"auths:\n  bmc:\n    version: 2\n    community: '{hw.get('community', '')}'\n"
        jobs.append(HARDWARE_JOB)
        for srv, v in sorted(hw["list"].items()):
            mod, kind = KINDS[v["kind"]]
            files[f"targets-hardware/{srv}.yml"] = _tfile([v["ip"]], {"name": f"{srv}-{kind}", "server": srv, "module": mod})
    if not (files or snmp or jobs):
        return {}
    return {"files": files, "snmp": snmp, "jobs": jobs,
            "managed": ["targets-network/ping-voip-", "targets-network/switch-", "targets-hardware/"]}


def action(cust, q, user):
    import discovery as D
    import onboard as O
    if O.status(cust).get("where") == "none":
        raise ValueError("Extras need a site box: this customer has none.")
    op = q.get("op", "")
    name = (q.get("name") or "").strip()
    if op == "add-voip":
        host = (q.get("host") or "").strip()
        if not NAME_RE.match(name) or not HOST_RE.match(host):
            raise ValueError("Phone system: a name (letters, digits, - _) and the provider's server, like sip.example.com.")
        _save(cust, lambda ex: ex.setdefault("voip", {}).__setitem__(name, host))
        return f"{name} added: the site checks calls can get out within a few minutes."
    if op in ("add-switch", "add-bmc"):
        ip = (q.get("ip") or "").strip()
        comm = (q.get("community") or "").strip()
        key = "switches" if op == "add-switch" else "hardware"
        have = get(cust).get(key) or {}
        if not NAME_RE.match(name) or not IP_RE.match(ip) or not D._in_site(cust, ip):
            raise ValueError("A name (letters, digits, - _) and its address on the customer's network.")
        if comm and not COMM_RE.match(comm):
            raise ValueError("SNMP community: letters, digits and . _ @ # % + = - only.")
        if not comm and not have.get("community"):
            raise ValueError("Give the SNMP community (read-only) the first time.")
        kind = q.get("kind", "dell")
        if op == "add-bmc" and kind not in KINDS:
            raise ValueError("Dell (iDRAC) or HPE (iLO)?")

        def f(ex):
            d = ex.setdefault(key, {})
            if comm:
                d["community"] = comm
            d.setdefault("list", {})[name] = ip if op == "add-switch" else {"ip": ip, "kind": kind}
        _save(cust, f)
        return f"{name} added: the site box reads it within a few minutes (Customer > Network)."
    if op == "remove":
        what = q.get("what", "")
        if what not in ("voip", "switches", "hardware"):
            raise ValueError("Unknown request.")

        def g(ex):
            d = ex.get(what) or {}
            (d if what == "voip" else d.get("list", {})).pop(name, None)
        _save(cust, g)
        return f"{name} removed: the site stops checking it within a few minutes."
    raise ValueError("Unknown request.")


def card(cust, csrf, esc):
    import discovery as D
    import onboard as O
    if O.status(cust).get("where") == "none":
        return ""
    ex = get(cust)
    found = (D.settings(cust).get("found") or {}).values()
    hid = (f"<input type=hidden name=csrf value='{csrf}'><input type=hidden name=c value='{esc(cust)}'>"
           "<input type=hidden name=back value=agents>")

    def rm(what, n):
        return (f"<form method=post action=/actions/extras style='display:inline'>{hid}<input type=hidden name=op value=remove>"
                f"<input type=hidden name=what value={what}><input type=hidden name=name value='{esc(n)}'>"
                f"<button class=sec>Remove</button></form>")

    def have(rows):
        return "<ul>" + "".join(f"<li>{r}</li>" for r in rows) + "</ul>" if rows else ""

    bmc = [f for f in found if f.get("kind") == "bmc" and f.get("ip")]
    net = [f for f in found if f.get("kind") == "network" and f.get("ip")]
    ups = [f for f in found if f.get("kind") in ("ups", "nas") and f.get("ip")]
    hw, sw = ex.get("hardware") or {}, ex.get("switches") or {}
    sugg = lambda fs: (" <span class=muted>Found: " + ", ".join(f"{esc(f.get('label', ''))} {esc(f['ip'])}" for f in fs[:4])
                       + "</span>") if fs else ""
    comm = lambda d: ("" if d.get("community") else
                      "<input name=community placeholder='SNMP community' size=14 required>")
    parts = [
        "<h3>Server hardware cards (iDRAC, iLO)</h3>",
        have([f"{esc(s)}: {KINDS[v['kind']][1]} {esc(v['ip'])} {rm('hardware', s)}" for s, v in sorted((hw.get('list') or {}).items())]),
        f"<form method=post action=/actions/extras class=f>{hid}<input type=hidden name=op value=add-bmc>"
        "<input name=name placeholder='Server name (as on the hub)' size=22 required> <input name=ip placeholder='Card address' size=14 required> "
        "<select name=kind><option value=dell>Dell iDRAC</option><option value=hpe>HPE iLO</option></select> "
        f"{comm(hw)} <button>Add</button></form><p class=muted>Turn SNMP on in the card's own settings first (read-only community, "
        f"allowed from the site box). Disk, fan, power supply and temperature alerts.{sugg(bmc)}</p>",
        "<h3>Switches</h3>",
        have([f"{esc(n)}: {esc(ip)} {rm('switches', n)}" for n, ip in sorted((sw.get('list') or {}).items())]),
        f"<form method=post action=/actions/extras class=f>{hid}<input type=hidden name=op value=add-switch>"
        "<input name=name placeholder='Switch name' size=18 required> <input name=ip placeholder='Address' size=14 required> "
        f"{comm(sw)} <button>Add</button></form><p class=muted>Managed switches with SNMP v2c and LLDP on: which PC is on which "
        f"port, port speeds and errors, on the network map.{sugg(net)}</p>",
        "<h3>Phone system</h3>",
        have([f"{esc(n)}: {esc(h)} {rm('voip', n)}" for n, h in sorted((ex.get('voip') or {}).items())]),
        f"<form method=post action=/actions/extras class=f>{hid}<input type=hidden name=op value=add-voip>"
        "<input name=name placeholder='Name, like PHONES' size=16 required> <input name=host placeholder='sip.provider.com' size=22 required> "
        "<button>Add</button></form><p class=muted>Pings the provider's server from the site: loss and jitter mean choppy calls.</p>",
        "<h3>UPS</h3><p class=muted>A UPS on a NAS (NUT) needs a small program on the site box: see the install guide, "
        f"Part T (ups/install-ups-remote.sh).{sugg(ups)}</p>",
    ]
    return f"<details class=card id=extras><summary><b>Extras</b> <span class=muted>hardware, switches, phone system, UPS</span></summary>{''.join(parts)}</details>"
