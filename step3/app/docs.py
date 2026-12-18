"""Auto-documentation (hub 2.24.0): an always-current network document per customer, built from what the hub
already knows. Customer > Documentation shows it; download as a printable page (save as PDF) or Markdown.

Machines (role, OS, make/model/serial, CPU/RAM, IPs/MACs, BitLocker, Windows licence, agent), Linux/Proxmox hosts
and guests, network kit (routers, VPN, UPS, iDRAC/iLO), software (who has what), licences (Windows, Microsoft 365),
admin accounts (local admins, AD privileged groups, M365 global admins) and remote access IDs.

No passwords or secrets are ever included (the hub doesn't put them in metrics).
"""
import time
from collections import defaultdict

from common import agent_version_q, esc, os_name, prom

NOISE_SW = ("Update for", "Security Update", "Hotfix for", "Microsoft Visual C++", "Microsoft .NET", "Windows SDK",
            "Microsoft Edge Update", "Microsoft Update Health", "vs_", "Windows Driver Package", "Intel(R) Management",
            "Microsoft Windows Desktop Runtime", "Microsoft ASP.NET")



def m365_name(x):
    """Readable licence name; also for licence lists saved before names were stored."""
    import m365
    return x.get("name") or m365.licence_name(x.get("sku"))

def _rows(q):
    try:
        return prom(q)
    except Exception:
        return []


def _by(q, key="instance"):
    out = defaultdict(list)
    for l, v in _rows(q):
        out[l.get(key, "")].append((l, v))
    return out


def build(cust):
    import actions as A
    c = cust.replace('"', "")
    s = f'customer="{c}"'
    lo = lambda m, d="7d": f"last_over_time({m}{{{s}}}[{d}])"
    machines = {}
    for l, v in _rows(f'up{{{s},job="windows"}}'):
        m = l.get("instance", "")
        machines[m] = {"name": m.split(":")[0], "online": v == 1, "site": l.get("site", ""), "role": A.role(cust, m) or ""}
    os_ = _by(lo("monitoring_os_build_info"))
    hw = _by(lo("monitoring_hardware_info"))
    nic = _by(lo("monitoring_nic_info", "30d"))
    lic = _by(lo("monitoring_windows_license_info"))
    roles = _by(lo("monitoring_windows_role_info"))
    lap = {l.get("instance"): v for l, v in _rows(lo("monitoring_is_laptop"))}
    virt = {l.get("instance"): v for l, v in _rows(lo("monitoring_is_virtual"))}
    bl = {l.get("instance"): v for l, v in _rows(lo("monitoring_bitlocker_system_protected"))}
    av = _by(lo("monitoring_antivirus_product_info"))
    rd = {l.get("instance"): l.get("id") for l, _ in _rows(lo('monitoring_remote_access_info', "90d")) if l.get("tool") == "rustdesk"}
    agents = {l.get("instance"): l.get("version") for l, _ in _rows(agent_version_q(s))}
    admins = _by(lo("monitoring_local_admin_member"))
    for m, d in machines.items():
        o = (os_.get(m) or [({}, 0)])[0][0]
        h = (hw.get(m) or [({}, 0)])[0][0]
        li = (lic.get(m) or [({}, 0)])[0][0]
        d.update(os=f"{os_name(o)} {o.get('display_version', '')}".strip(), build=o.get("full_build", ""),
                 maker=h.get("manufacturer", ""), model=h.get("model", ""), serial=h.get("serial", ""), cpu=h.get("cpu", ""),
                 ram=h.get("ram_gb", ""), bios=h.get("bios", ""), domain=h.get("domain", ""),
                 kind="virtual machine" if virt.get(m) == 1 else "laptop" if lap.get(m) == 1 else "",
                 ips=sorted({x[0].get("ip") for x in nic.get(m, []) if x[0].get("ip")}),
                 macs=sorted({x[0].get("mac") for x in nic.get(m, []) if x[0].get("mac")}),
                 licence=(f"{li.get('status', '')} ({li.get('channel', '')}, key ...{li.get('key_end', '')})" if li else ""),
                 bitlocker={1: "on", 0: "off"}.get(bl.get(m), ""),
                 roles=sorted({x[0].get("display") or x[0].get("name") for x in roles.get(m, [])} - {""}),
                 antivirus=sorted({x[0].get("product") or x[0].get("name", "") for x in av.get(m, [])} - {""}),
                 rustdesk=rd.get(m, ""), agent=agents.get(m, ""),
                 admins=sorted({x[0].get("member") for x in admins.get(m, []) if x[0].get("member")}))
    linux = [{"name": l.get("instance", ""), "online": v == 1, "role": l.get("role", ""), "site": l.get("site", "")}
             for l, v in _rows(f'up{{{s},job="linux"}}')]
    guests = sorted(({"name": l.get("name", ""), "id": l.get("id", ""), "node": l.get("node", ""), "type": l.get("type", "")}
                     for l, _ in _rows(lo("pve_guest_info", "1d"))), key=lambda g: g["id"])
    network = []
    for job, what in (("network_ping", "ping"), ("snmp", "router (SNMP)"), ("hardware", "iDRAC/iLO"), ("ups", "UPS")):
        for l, v in _rows(f'up{{{s},job="{job}"}}') if job != "network_ping" else []:
            network.append({"name": l.get("instance", ""), "what": what, "site": l.get("site", ""), "online": v == 1,
                            "server": l.get("server", "")})
    for l, v in _rows(f'probe_success{{{s},job="network_ping"}}'):
        network.append({"name": l.get("name") or l.get("instance", ""), "what": f"ping ({l.get('kind', '')})", "site": l.get("site", ""),
                        "online": v == 1, "server": l.get("instance", "")})
    sw = defaultdict(lambda: {"versions": set(), "machines": set(), "publisher": ""})
    for l, _ in _rows(f'last_over_time(monitoring_software_info{{{s},job="windows"}}[3d])'):
        n = l.get("name", "")
        if not n or n.startswith(NOISE_SW):
            continue
        e = sw[n]
        e["versions"].add(l.get("version", ""))
        e["machines"].add(l.get("instance", "").split(":")[0])
        e["publisher"] = l.get("publisher", "")
    priv = defaultdict(set)
    for l, _ in _rows(lo("monitoring_ad_privileged_member", "3d")):
        priv[l.get("group", "")].add(l.get("member", ""))
    m365 = {}
    try:
        import cloudwatch as CW
        import m365 as M
        m365 = (CW.load(M.RESULTS).get(cust) or {}).get("info") or {}
    except Exception:
        pass
    return {"customer": cust, "at": time.time(), "machines": dict(sorted(machines.items())), "linux": linux, "guests": guests,
            "network": network, "software": dict(sorted(sw.items(), key=lambda kv: kv[0].lower())), "ad_admins": priv,
            "m365": m365}


def _t(head, rows):
    if not rows:
        return "<p class=muted>None found.</p>"
    return ("<table><tr>" + "".join(f"<th>{esc(h)}</th>" for h in head) + "</tr>"
            + "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows) + "</table>")


def render_html(d):
    ms = d["machines"].values()
    servers = [m for m in ms if m["role"] != "workstation"]
    pcs = [m for m in ms if m["role"] == "workstation"]

    def mrow(m):
        return [f"<b>{esc(m['name'])}</b><div class=muted>{esc(m['role'])}{(', ' + esc(m['kind'])) if m['kind'] else ''}"
                f"{(', ' + esc(m['site'].title())) if m['site'] else ''}</div>",
                f"{esc(m['os'])}<div class=muted>{esc(m['build'])}</div>",
                f"{esc(m['maker'])} {esc(m['model'])}<div class=muted>serial {esc(m['serial'] or '-')}, BIOS {esc(m['bios'] or '-')}</div>",
                f"{esc(m['cpu'])}<div class=muted>{esc(m['ram'])} GB RAM</div>" if m["cpu"] else "",
                "<br>".join(esc(i) for i in m["ips"]) + f"<div class=muted>{esc(', '.join(m['macs']))}</div>",
                esc(m["licence"]) + (f"<div class=muted>BitLocker {esc(m['bitlocker'])}</div>" if m["bitlocker"] else "")]
    head = ["machine", "Windows", "hardware", "CPU / RAM", "IP / MAC", "licence"]
    h = [f"<h2>{esc(d['customer'])}: network documentation</h2><p class=muted>Generated {time.strftime('%d %b %Y %H:%M', time.localtime(d['at']))} "
         f"from the monitoring hub. {len(servers)} servers, {len(pcs)} PCs, {len(d['linux'])} Linux/Proxmox hosts, "
         f"{len(d['guests'])} containers/VMs, {len(d['software'])} programs.</p>",
         "<h3>Servers</h3>" + _t(head, [mrow(m) for m in servers]),
         "<h3>PCs and laptops</h3>" + _t(head, [mrow(m) for m in pcs]),
         "<h3>Server roles</h3>" + _t(["server", "roles"], [[esc(m["name"]), esc(", ".join(m["roles"]))] for m in servers if m["roles"]]),
         "<h3>Linux and Proxmox</h3>" + _t(["host", "role", "site"], [[esc(x["name"]), esc(x["role"]), esc(x["site"])] for x in d["linux"]])
         + (_t(["id", "name", "type", "on"], [[esc(g["id"]), esc(g["name"]), esc(g["type"]), esc(g["node"])] for g in d["guests"]]) if d["guests"] else ""),
         "<h3>Network equipment</h3>" + _t(["name", "what", "site", "address / server"],
                                           [[esc(n["name"]), esc(n["what"]), esc(n["site"]), esc(n["server"])] for n in d["network"]]),
         "<h3>Admin accounts</h3>"
         + _t(["machine", "local administrators"], [[esc(m["name"]), esc(", ".join(m["admins"]))] for m in ms if m["admins"]])
         + _t(["AD group", "members"], [[esc(g), esc(", ".join(sorted(v)))] for g, v in sorted(d["ad_admins"].items())])
         + (f"<p>Microsoft 365 global admins: {esc(', '.join(d['m365'].get('global_admins', [])))}</p>" if d["m365"].get("global_admins") else ""),
         "<h3>Licences</h3>"
         + (_t(["Microsoft 365 licence", "total", "used", "free"],
               [[esc(m365_name(x)) + (f" <span class=muted>{esc(x['sku'])}</span>" if m365_name(x) != x["sku"] else ""), x["total"], x["used"], x["free"]] for x in d["m365"].get("licences", [])]) if d["m365"].get("licences") else "")
         + _t(["machine", "Windows licence"], [[esc(m["name"]), esc(m["licence"])] for m in ms if m["licence"]]),
         "<h3>Security software and remote access</h3>"
         + _t(["machine", "antivirus", "RustDesk ID", "agent"],
              [[esc(m["name"]), esc(", ".join(m["antivirus"])), esc(m["rustdesk"]), esc(m["agent"])] for m in ms]),
         "<h3>Software</h3>" + _t(["program", "publisher", "versions", "machines"],
                                  [[esc(n), esc(e["publisher"]), esc(", ".join(sorted(v for v in e["versions"] if v))[:80]),
                                    f"{len(e['machines'])}<div class=muted>{esc(', '.join(sorted(e['machines']))[:200])}</div>"]
                                   for n, e in d["software"].items()])]
    return "".join(f"<div class=card>{x}</div>" for x in h)


def standalone(d):
    """A printable page (open and Save as PDF)."""
    css = ("body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#101828;font-size:13px}table{border-collapse:collapse;"
           "width:100%;margin:6px 0 14px}td,th{border:1px solid #d0d5dd;padding:4px 6px;text-align:left;vertical-align:top}"
           "th{background:#f2f4f7}.muted{color:#667085;font-size:12px}.card{page-break-inside:auto}h3{margin:18px 0 6px}")
    return (f"<!DOCTYPE html><html><head><meta charset=utf-8><title>{esc(d['customer'])} network documentation</title>"
            f"<style>{css}</style></head><body>{render_html(d)}</body></html>")


def markdown(d):
    def tbl(head, rows):
        if not rows:
            return "_None found._\n"
        clean = lambda x: str(x).replace("|", "/").replace("\n", " ")
        return ("| " + " | ".join(head) + " |\n|" + "---|" * len(head) + "\n"
                + "".join("| " + " | ".join(clean(c) for c in r) + " |\n" for r in rows))
    ms = list(d["machines"].values())
    out = [f"# {d['customer']}: network documentation\n\nGenerated {time.strftime('%d %b %Y %H:%M', time.localtime(d['at']))} by the monitoring hub.\n"]
    head = ["machine", "role", "Windows", "make / model", "serial", "CPU", "RAM GB", "IP", "MAC", "licence", "BitLocker"]
    row = lambda m: [m["name"], m["role"] + (f" ({m['kind']})" if m["kind"] else ""), f"{m['os']} {m['build']}",
                     f"{m['maker']} {m['model']}", m["serial"], m["cpu"], m["ram"], ", ".join(m["ips"]), ", ".join(m["macs"]),
                     m["licence"], m["bitlocker"]]
    out.append("## Servers\n\n" + tbl(head, [row(m) for m in ms if m["role"] != "workstation"]))
    out.append("## PCs and laptops\n\n" + tbl(head, [row(m) for m in ms if m["role"] == "workstation"]))
    out.append("## Linux and Proxmox\n\n" + tbl(["host", "role", "site"], [[x["name"], x["role"], x["site"]] for x in d["linux"]])
               + ("\n" + tbl(["id", "name", "type", "node"], [[g["id"], g["name"], g["type"], g["node"]] for g in d["guests"]]) if d["guests"] else ""))
    out.append("## Network equipment\n\n" + tbl(["name", "what", "site", "address / server"],
                                                [[n["name"], n["what"], n["site"], n["server"]] for n in d["network"]]))
    out.append("## Admin accounts\n\n" + tbl(["machine", "local administrators"], [[m["name"], ", ".join(m["admins"])] for m in ms if m["admins"]])
               + "\n" + tbl(["AD group", "members"], [[g, ", ".join(sorted(v))] for g, v in sorted(d["ad_admins"].items())])
               + (f"\nMicrosoft 365 global admins: {', '.join(d['m365'].get('global_admins', []))}\n" if d["m365"].get("global_admins") else ""))
    out.append("## Licences\n\n" + (tbl(["Microsoft 365 licence", "total", "used", "free"],
                                         [[m365_name(x) + (f" ({x['sku']})" if m365_name(x) != x["sku"] else ""), x["total"], x["used"], x["free"]] for x in d["m365"].get("licences", [])]) + "\n" if d["m365"].get("licences") else "")
               + tbl(["machine", "Windows licence"], [[m["name"], m["licence"]] for m in ms if m["licence"]]))
    out.append("## Security software and remote access\n\n" + tbl(["machine", "antivirus", "RustDesk ID", "agent"],
                                                                  [[m["name"], ", ".join(m["antivirus"]), m["rustdesk"], m["agent"]] for m in ms]))
    out.append("## Software\n\n" + tbl(["program", "publisher", "versions", "machines"],
                                       [[n, e["publisher"], ", ".join(sorted(v for v in e["versions"] if v)), ", ".join(sorted(e["machines"]))]
                                        for n, e in d["software"].items()]))
    return "\n".join(out)
