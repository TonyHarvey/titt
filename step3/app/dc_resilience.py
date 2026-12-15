"""Domain controller resilience check (read-only).

Answers "if one DC goes down, does everything carry on?" by reading, over WinRM:
  * from a DC: every DC (IP, global catalog, DNS server), FSMO role holders, the DC records in DNS, and the
    DNS servers handed out by every Windows DHCP scope authorised in AD
  * from every online monitored machine: the DNS servers on its active network adapters
and flags single points of failure: machines (or DHCP scopes) that only know one DC, public/router DNS mixed
in with the DCs, DCs that only point at themselves, a DC missing from DNS or not a global catalog."""
import ipaddress
import json
from concurrent.futures import ThreadPoolExecutor

import actions as A
import ad
from common import esc, prom

DOMAIN_SCRIPT = r"""Import-Module ActiveDirectory -ErrorAction Stop
$d = Get-ADDomain; $f = Get-ADForest
$dcs = @(Get-ADDomainController -Filter * | ForEach-Object {
  $dns = $false; try { $dns = [bool](Resolve-DnsName $_.Domain -Server "$($_.IPv4Address)" -DnsOnly -QuickTimeout -ErrorAction Stop) } catch {}
  [pscustomobject]@{ name = $_.Name; ip = "$($_.IPv4Address)"; gc = $_.IsGlobalCatalog; os = "$($_.OperatingSystem)"; dns = $dns } })
$srv = @(); try { $srv = @(Resolve-DnsName -Type SRV "_ldap._tcp.dc._msdcs.$($d.DNSRoot)" -ErrorAction Stop |
  Where-Object Type -eq 'SRV' | ForEach-Object { $_.NameTarget.Split('.')[0].ToUpper() }) } catch {}
$dhcp = @(); $dhcpErr = ''
try {
  foreach ($s in @(Get-DhcpServerInDC -ErrorAction Stop)) {
    try {
      foreach ($sc in @(Get-DhcpServerv4Scope -ComputerName $s.DnsName -ErrorAction Stop)) {
        $o = Get-DhcpServerv4OptionValue -ComputerName $s.DnsName -ScopeId $sc.ScopeId -OptionId 6 -ErrorAction SilentlyContinue
        if (-not $o) { $o = Get-DhcpServerv4OptionValue -ComputerName $s.DnsName -OptionId 6 -ErrorAction SilentlyContinue }
        $dhcp += [pscustomobject]@{ server = $s.DnsName; scope = "$($sc.ScopeId)"; name = "$($sc.Name)"; state = "$($sc.State)"; dns = @($o.Value) }
      }
    } catch { $dhcpErr += "$($s.DnsName): $($_.Exception.Message) " }
  }
} catch { $dhcpErr = "no Windows DHCP server found in AD ($($_.Exception.Message))" }
[pscustomobject]@{ domain = $d.DNSRoot; pdc = $d.PDCEmulator.Split('.')[0]; rid = $d.RIDMaster.Split('.')[0];
  infra = $d.InfrastructureMaster.Split('.')[0]; schema = $f.SchemaMaster.Split('.')[0]; naming = $f.DomainNamingMaster.Split('.')[0];
  dcs = $dcs; srv = $srv; dhcp = $dhcp; dhcp_error = $dhcpErr } | ConvertTo-Json -Depth 5 -Compress
"""

CLIENT_SCRIPT = r"""$up = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object Status -eq 'Up' | ForEach-Object ifIndex)
@(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction Stop | Where-Object { $_.InterfaceIndex -in $up -and $_.ServerAddresses } |
  ForEach-Object { [pscustomobject]@{ nic = $_.InterfaceAlias; dns = @($_.ServerAddresses) } }) | ConvertTo-Json -Depth 3 -Compress
"""


DC_IPS_SCRIPT = r"""Import-Module ActiveDirectory -ErrorAction Stop
@(Get-ADDomainController -Filter * | ForEach-Object { [pscustomobject]@{ name = $_.Name; ip = "$($_.IPv4Address)" } }) | ConvertTo-Json -Compress
"""

# Sets this machine's DNS servers to the domain controllers only, checks it can still find the domain, and puts the
# old servers back if not. {DCS} is filled in by the hub (comma-separated, in the order to use).
USE_DCS_SCRIPT = r"""$dcs = @('{DCS}' -split ',')
$dom = (Get-CimInstance Win32_ComputerSystem).Domain
$nics = @(Get-NetIPConfiguration -ErrorAction Stop | Where-Object { $_.IPv4DefaultGateway -and $_.NetAdapter.Status -eq 'Up' })
if (-not $nics) { throw 'No connected network adapter with a gateway found.' }
$old = @{}
foreach ($n in $nics) { $old[$n.InterfaceIndex] = @((Get-DnsClientServerAddress -InterfaceIndex $n.InterfaceIndex -AddressFamily IPv4).ServerAddresses) }
foreach ($n in $nics) { Set-DnsClientServerAddress -InterfaceIndex $n.InterfaceIndex -ServerAddresses $dcs -ErrorAction Stop }
Clear-DnsClientCache
$ok = $false
try { $ok = [bool](Resolve-DnsName -Type SRV "_ldap._tcp.dc._msdcs.$dom" -DnsOnly -ErrorAction Stop | Where-Object Type -eq 'SRV') } catch {}
if (-not $ok) {
  foreach ($n in $nics) {
    if ($old[$n.InterfaceIndex]) { Set-DnsClientServerAddress -InterfaceIndex $n.InterfaceIndex -ServerAddresses $old[$n.InterfaceIndex] }
    else { Set-DnsClientServerAddress -InterfaceIndex $n.InterfaceIndex -ResetServerAddresses }
  }
  throw "Couldn't find the domain $dom through $($dcs -join ', ') (is the VPN to the main office up?). The old DNS servers were put back."
}
ipconfig /registerdns | Out-Null
($nics | ForEach-Object { "$($_.InterfaceAlias): $($old[$_.InterfaceIndex] -join ', ') -> $($dcs -join ', ')" }) -join '; '
"Domain $dom found through the DCs. Note: this machine now ignores the DNS servers from DHCP; fixing the router or DHCP scope too is still best."
"""

AUTO_DNS_SCRIPT = r"""$nics = @(Get-NetIPConfiguration | Where-Object { $_.NetAdapter.Status -eq 'Up' })
foreach ($n in $nics) { Set-DnsClientServerAddress -InterfaceIndex $n.InterfaceIndex -ResetServerAddresses }
Clear-DnsClientCache; ipconfig /renew | Out-Null; ipconfig /registerdns | Out-Null
($nics | ForEach-Object { "$($_.InterfaceAlias): " + ((Get-DnsClientServerAddress -InterfaceIndex $_.InterfaceIndex -AddressFamily IPv4).ServerAddresses -join ', ') }) -join '; '
"DNS servers now come from DHCP (the router or DHCP server) again."
"""


def dc_order(customer, machine):
    """DC IPs in the order this machine should use them (a DC lists the other DC first, then itself)."""
    dc = ad.pick_dc(customer)
    dcs = _list(json.loads(A._ps(customer, dc, DC_IPS_SCRIPT) or "[]"))
    ips = [d for d in dcs if d.get("ip")]
    if len(ips) < 1:
        raise A.ActionError("Couldn't read the domain controllers' addresses from AD.")
    name = machine.split(":")[0].upper()
    me = [d["ip"] for d in ips if d["name"].upper() == name]
    others = sorted(d["ip"] for d in ips if d["name"].upper() != name)
    return others + me


def _list(v):
    return [] if v is None else v if isinstance(v, list) else [v]


def _client_dns(customer, inst):
    try:
        return inst, [{"nic": n.get("nic"), "dns": _list(n.get("dns"))} for n in _list(json.loads(A._ps(customer, inst, CLIENT_SCRIPT) or "[]"))], None
    except Exception as e:
        return inst, None, str(e)[:200]


def judge_dns(servers, dc_ips, own_ip=None):
    """-> (severity 'ok'|'warn'|'bad', text) for one adapter's DNS server list."""
    dcs = [s for s in servers if s in dc_ips or (own_ip and s in ("127.0.0.1", own_ip) and own_ip in dc_ips)]
    other = [s for s in servers if s not in dcs]
    pub = [s for s in other if _is_public(s)]
    if not dcs:
        return "bad", "no domain controller in its DNS settings: it can't find the domain at all"
    if pub or other:
        return "warn", (f"also uses {', '.join(other)}" + (" (internet DNS)" if pub else "")
                        + ": Windows may ask that one and then fail to find the domain. List only the DCs.")
    if len({("self" if s in ("127.0.0.1", own_ip) else s) for s in dcs}) < 2:
        return "warn", "only knows one DC: if that DC has a problem, this machine stops finding the domain"
    if own_ip in dc_ips and dcs[0] in ("127.0.0.1", own_ip):
        return "warn", "a DC that asks itself first: better to list the other DC first and itself second"
    return "ok", "knows both DCs"


def _is_public(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def check(customer):
    dc = ad.pick_dc(customer)
    dom = json.loads(A._ps(customer, dc, DOMAIN_SCRIPT) or "{}")
    dcs = _list(dom.get("dcs"))
    dc_ips = {d["ip"] for d in dcs if d.get("ip")}
    findings = []   # (severity, text)
    if len(dcs) < 2:
        findings.append(("bad", "Only one domain controller: there's no second one to fall back on."))
    for d in dcs:
        if not d.get("gc"):
            findings.append(("warn", f"{d['name']} isn't a global catalog. Make both DCs global catalogs so either can serve sign-ins on its own."))
        if not d.get("dns"):
            findings.append(("warn", f"{d['name']} doesn't run DNS. Both DCs should, so DNS keeps working if one is down."))
        if d["name"].upper() not in {s.upper() for s in _list(dom.get("srv"))}:
            findings.append(("warn", f"{d['name']} isn't registered in DNS as a domain controller (restart Netlogon on it)."))
    roles = {k: dom.get(k) for k in ("pdc", "rid", "infra", "schema", "naming")}
    # DHCP
    scopes = _list(dom.get("dhcp"))
    for s in scopes:
        sev, why = judge_dns(_list(s.get("dns")), dc_ips)
        if sev != "ok" and s.get("state", "Active") == "Active":
            findings.append((sev, f"DHCP scope {s['scope']} ({s.get('name') or s['server']}) hands out DNS {', '.join(_list(s.get('dns'))) or 'none'}: {why.replace('this machine', 'its clients').rstrip('.')}."))
    if not scopes:
        findings.append(("info", "No Windows DHCP server is registered in AD, so DHCP is probably on the router or firewall. "
                                 f"Check it hands out both DCs as DNS servers ({', '.join(sorted(dc_ips))}) and nothing else. "
                                 + (dom.get("dhcp_error") or "")))
    # machines
    try:
        insts = sorted(l["instance"] for l, v in prom(f'up{{customer="{customer}",job="windows"}}') if v == 1)
    except Exception:
        insts = []
    excl = {x.upper() for x in A.conf(customer).get("exclude", [])}
    insts = [i for i in insts if i.split(":")[0].upper() not in excl or i.split(":")[0].upper() in {d["name"].upper() for d in dcs}]
    machines = []
    with ThreadPoolExecutor(6) as pool:
        for inst, nics, err in pool.map(lambda i: _client_dns(customer, i), insts):
            name = inst.split(":")[0]
            own = next((d["ip"] for d in dcs if d["name"].upper() == name.upper()), None)
            if err:
                machines.append((name, "", "info", f"couldn't check: {err}"))
                continue
            for n in nics or []:
                sev, why = judge_dns(n["dns"], dc_ips, own)
                machines.append((name, f"{n['nic']}: {', '.join(n['dns'])}", sev, why))
                if sev != "ok":
                    findings.append((sev, f"{name} ({n['nic']}): {why.rstrip('.')}."))
    order = {"bad": 0, "warn": 1, "info": 2, "ok": 3}
    findings.sort(key=lambda f: order[f[0]])
    try:
        laptops = {l["instance"] for l, v in prom(f'max by (instance) (last_over_time(monitoring_is_laptop{{customer="{customer}"}}[2d]))') if v == 1}
    except Exception:
        laptops = set()
    return {"dc": dc, "domain": dom.get("domain"), "dcs": dcs, "roles": roles, "dhcp": scopes, "machines": machines,
            "findings": findings, "customer": customer, "instances": insts, "laptops": laptops}


def _fix_button(r, text):
    """'Use only the DCs' button for a machine finding (not DHCP scopes or DCs that only list themselves)."""
    import re
    m = re.match(r"^([A-Za-z0-9-]+) \(", text)
    if not m or not r.get("customer") or ("also uses" not in text and "only knows one DC" not in text and "no domain controller" not in text):
        return ""
    from investigate_web import CSRF, _js
    name = m.group(1)
    inst = next((i for i in r.get("instances", []) if i.split(":")[0].upper() == name.upper()), name)
    if inst in r.get("laptops", set()):
        return "<span class=muted style='white-space:nowrap'>laptop: fix the office DHCP instead</span>"
    return (f"<form method=post action=/actions/fix style='margin-left:auto' onsubmit=\"return confirm({_js(f'Set {name} to use only the domain controllers for DNS?')})\">"
            f"<input type=hidden name=csrf value='{CSRF}'><input type=hidden name=m value='{esc(r['customer'] + '|' + inst)}'>"
            f"<input type=hidden name=fix value=dns-use-dcs><input type=hidden name=back value=ad>"
            f"<button class=sec>Use only the DCs</button></form>")


def render(r):
    sev_badge = {"bad": "<span class='badge bad'>problem</span>", "warn": "<span class='badge warn'>weak spot</span>",
                 "info": "<span class=badge>check</span>", "ok": "<span class='badge ok'>OK</span>"}
    real = [f for f in r["findings"] if f[0] in ("bad", "warn")]
    h = [f"<div class=card><h2>Domain controller resilience</h2><p class=muted>Read just now from {esc(r['dc'])} and every online machine. "
         "Question it answers: if one DC goes down, does everything carry on?</p>"]
    h.append(f"<p>{sev_badge['ok']} Nothing found: every machine and DHCP scope knows both DCs.</p>" if not real else
             f"<p><b>{len(real)} thing{'s' if len(real) != 1 else ''} would make a DC failure hurt:</b></p>")
    h.append("".join(f"<div class=alert>{sev_badge[s]}<div class=what>{esc(t)}</div>{_fix_button(r, t)}</div>" for s, t in r["findings"]))
    h.append("<h3>Domain controllers</h3><table><tr><th>DC</th><th>IP</th><th>Global catalog</th><th>DNS</th><th>Windows</th></tr>"
             + "".join(f"<tr><td><b>{esc(d['name'])}</b></td><td>{esc(d.get('ip'))}</td><td>{'yes' if d.get('gc') else 'no'}</td>"
                       f"<td>{'yes' if d.get('dns') else 'no'}</td><td>{esc(d.get('os'))}</td></tr>" for d in r["dcs"]) + "</table>")
    ro = r["roles"]
    h.append(f"<p class=muted>FSMO roles: PDC emulator {esc(ro['pdc'])}, RID {esc(ro['rid'])}, infrastructure {esc(ro['infra'])}, "
             f"schema {esc(ro['schema'])}, domain naming {esc(ro['naming'])}. Sign-ins carry on without the role holder; "
             "only password changes, lockouts and new accounts are slower until it's back.</p>")
    if r["dhcp"]:
        h.append("<h3>DHCP scopes</h3><table><tr><th>Scope</th><th>Server</th><th>DNS handed out</th></tr>" + "".join(
            f"<tr><td>{esc(s['scope'])} {esc(s.get('name'))}</td><td>{esc(s['server'])}</td><td>{esc(', '.join(_list(s.get('dns'))))}</td></tr>"
            for s in r["dhcp"]) + "</table>")
    h.append("<h3>Machines</h3><table><tr><th>Machine</th><th>DNS servers</th><th></th></tr>" + "".join(
        f"<tr><td><b>{esc(n)}</b></td><td>{esc(d)}</td><td>{sev_badge[s]} <span class=muted>{esc(w)}</span></td></tr>"
        for n, d, s, w in r["machines"]) + "</table>")
    h.append("<p class=muted>The real test: one evening, shut one DC down cleanly for 15 minutes and check sign-in, RDP and "
             "file shares still work. Then do the same with the other.</p></div>")
    return "".join(h)
