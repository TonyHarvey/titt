"""Firewall exceptions from the hub (hub 2.70.0).

Once people no longer have local admin rights they can't answer Windows' "allow access" prompt or add a rule
themselves, so the hub does it for them: Machine > Fix it > Firewall, and Customer > All PCs for every PC at once.

* Every rule the hub adds is in the Windows Firewall group GROUP, named "TITT: <name>", so the hub lists, replaces
  and removes only its own rules. Rules that Windows, Group Policy or a program made are shown, never changed,
  except the one case below.
* Allowing a program also switches off (not deletes) the inbound Block rules for that same program that are in no
  group. Windows makes those when someone without admin rights cancels the "allow access" prompt, and a Block rule
  beats any Allow rule.
* Safe defaults: inbound, domain and private networks only, from the PC's own network only.
* Never opens Remote Desktop, file sharing, RPC, WinRM, SSH, Telnet or SQL Server ports to "anywhere".
* Says so when a Group Policy makes Windows ignore local rules (then the exception belongs in that policy).
* Every add and remove runs as a hub fix: confirmed on the page, audited and emailed (fixes.run).
"""
import ipaddress
import json
import os
import re
import time

import actions as A
import store

GROUP = "TITT exceptions (added from the hub)"
PREFIX = "TITT: "
STORE = "firewall-exceptions.json"           # {customer: {machine: {name: {params..., at, user}}}}

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.()+\-]{0,59}$")
# a full path to an .exe, or one starting with an environment variable such as %ProgramFiles%; no quotes or wildcards
EXE_RE = re.compile(r"^(?:[A-Za-z]:\\|%[A-Za-z][A-Za-z0-9_()]{0,40}%\\)[^\"'`$<>|*?;\r\n\t%]{1,240}\.exe$", re.I)
WHY_RE = re.compile(r"^[^\"'`$<>\r\n]{0,200}$")
KINDS = ("program", "port", "ping")
PROTOCOLS = {"tcp": ["TCP"], "udp": ["UDP"], "both": ["TCP", "UDP"]}
PROFILES = {"dp": ["Domain", "Private"], "all": ["Domain", "Private", "Public"], "d": ["Domain"]}
PROFILE_TEXT = {"dp": "office and home networks", "all": "all networks, public Wi-Fi too", "d": "the domain network only"}
REMOTES = ("local", "any", "list")
# ports an attacker looks for first: never open to anyone on the internet
RISKY = {22: "SSH", 23: "Telnet", 135: "RPC", 139: "file sharing", 445: "file sharing", 1433: "SQL Server",
         3389: "Remote Desktop", 5985: "WinRM", 5986: "WinRM", 5900: "VNC"}


def _q(s):
    return "'" + str(s).replace("'", "''") + "'"


def _ports(text):
    """'80, 443,8000-8010' -> ['80', '443', '8000-8010']; ValueError when wrong."""
    out = []
    for part in [p.strip() for p in (text or "").replace(";", ",").split(",") if p.strip()]:
        m = re.fullmatch(r"(\d{1,5})(?:\s*-\s*(\d{1,5}))?", part)
        if not m:
            raise ValueError(f"'{part}' isn't a port number or range (e.g. 443 or 8000-8010)")
        a, b = int(m.group(1)), int(m.group(2) or m.group(1))
        if not (1 <= a <= b <= 65535):
            raise ValueError(f"'{part}' is outside 1-65535")
        out.append(str(a) if a == b else f"{a}-{b}")
    if not out:
        raise ValueError("type the port number(s), e.g. 443 or 8000-8010")
    if len(out) > 20:
        raise ValueError("at most 20 ports or ranges in one exception")
    return out


def _port_hits(ports):
    hits = set()
    for p in ports:
        a, _, b = p.partition("-")
        lo, hi = int(a), int(b or a)
        hits |= {n for n in RISKY if lo <= n <= hi}
    return sorted(hits)


def _addresses(text):
    """IPv4/IPv6 addresses, networks (192.168.70.0/24) and ranges (10.0.0.5-10.0.0.9)."""
    out = []
    for part in [p.strip() for p in re.split(r"[,\s;]+", text or "") if p.strip()]:
        try:
            if "-" in part:
                a, b = (ipaddress.ip_address(x.strip()) for x in part.split("-", 1))
                if a.version != b.version or a > b:
                    raise ValueError
                out.append(f"{a}-{b}")
            elif "/" in part:
                out.append(str(ipaddress.ip_network(part, strict=False)))
            else:
                out.append(str(ipaddress.ip_address(part)))
        except ValueError:
            raise ValueError(f"'{part}' isn't an IP address, network (192.168.70.0/24) or range (10.0.0.5-10.0.0.9)")
    if not out:
        raise ValueError("type the address(es) it may come from, e.g. 192.168.70.20 or 192.168.70.0/24")
    if len(out) > 20:
        raise ValueError("at most 20 addresses in one exception")
    if any(x in ("0.0.0.0/0", "::/0") for x in out):
        raise ValueError("that's everyone: choose 'Anywhere' instead")
    return out


def check(p):
    """Validate the form (dict of strings) and return a clean rule spec. ValueError says what's wrong, in plain words."""
    name = (p.get("rule") or "").strip()
    if not NAME_RE.match(name):
        raise ValueError("Give the exception a short name (letters, numbers, spaces, - _ . ( ) +), e.g. 'Sage accounts'.")
    kind = p.get("kind") or ("program" if p.get("exe") else "port")
    if kind not in KINDS:
        raise ValueError("Choose a program, port(s) or ping.")
    spec = {"rule": name, "kind": kind, "direction": "Outbound" if p.get("direction") == "out" else "Inbound"}
    if kind == "program":
        exe = (p.get("exe") or "").strip().strip('"')
        if not EXE_RE.match(exe) or ".." in exe:
            raise ValueError("Give the program's full path, ending in .exe (e.g. C:\\Program Files\\Sage\\Sage.exe or "
                             "%ProgramFiles%\\Sage\\Sage.exe).")
        spec["exe"] = exe
    if kind == "port" or (kind == "program" and (p.get("ports") or "").strip()):
        spec["ports"] = _ports(p.get("ports"))
        spec["protocol"] = (p.get("protocol") or "tcp").lower()
        if spec["protocol"] not in PROTOCOLS:
            raise ValueError("Choose TCP, UDP or both.")
    spec["profiles"] = p.get("profiles") or "dp"
    if spec["profiles"] not in PROFILES:
        raise ValueError("Choose which networks it applies on.")
    remote = p.get("remote") or "local"
    if remote not in REMOTES:
        raise ValueError("Choose where connections may come from.")
    spec["remote"] = remote
    if remote == "list":
        spec["addresses"] = _addresses(p.get("addresses"))
    if remote == "any" and spec["direction"] == "Inbound":
        risky = _port_hits(spec.get("ports", []))
        if risky:
            raise ValueError("Not added: " + ", ".join(f"{n} ({RISKY[n]})" for n in risky) + " would be open to anyone, "
                             "including the internet on public Wi-Fi. Allow it from 'This PC's own network' or from "
                             "specific addresses instead.")
    why = (p.get("why") or "").strip()
    if not WHY_RE.match(why):
        raise ValueError("The reason can't contain quotes or < >.")
    spec["why"] = why
    return spec


def describe(spec):
    """One line a person reads: 'Sage.exe, in, from the local network, office and home networks'."""
    if spec["kind"] == "ping":
        what = "ping (ICMP echo)"
    elif spec["kind"] == "program":
        what = spec["exe"].split("\\")[-1] + (f" on {spec.get('protocol', '').upper().replace('BOTH', 'TCP+UDP')} "
                                              f"{', '.join(spec['ports'])}" if spec.get("ports") else "")
    else:
        what = f"{spec['protocol'].upper().replace('BOTH', 'TCP+UDP')} {', '.join(spec['ports'])}"
    src = {"local": "from this PC's own network", "any": "from anywhere",
           "list": "from " + ", ".join(spec.get("addresses", []))}[spec["remote"]]
    if spec["direction"] == "Outbound":
        src = src.replace("from", "to", 1)
    return f"{what}, {'in' if spec['direction'] == 'Inbound' else 'out'}, {src}, {PROFILE_TEXT[spec['profiles']]}"


GPO_CHECK = r"""$ign = @(Get-NetFirewallProfile -PolicyStore ActiveStore | Where-Object { "$($_.AllowLocalFirewallRules)" -eq 'False' } | ForEach-Object { "$($_.Name)" })
if ($ign) { "WARNING: a Group Policy tells Windows to ignore rules made on the PC itself on the $($ign -join '/') network(s), so this exception has no effect there. Add it to that Group Policy instead (Computer Configuration > Windows Settings > Security Settings > Windows Defender Firewall)." }
"""


def add_script(p, user="hub"):
    spec = check(p)
    label = PREFIX + spec["rule"]
    desc = f"Added from the TITT hub by {user} on {time.strftime('%d %b %Y')}" + (f": {spec['why']}" if spec["why"] else "")
    desc = re.sub(r"[\"'`$<>\r\n]", "", desc)[:250]
    remote = {"local": "@('LocalSubnet')", "any": "@('Any')"}.get(spec["remote"]) or \
        "@(" + ",".join(_q(a) for a in spec["addresses"]) + ")"
    lines = [
        "$ErrorActionPreference = 'Stop'",
        f"$label = {_q(label)}; $group = {_q(GROUP)}",
        "$old = @(Get-NetFirewallRule -Group $group -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -eq $label })",
        "if ($old) { $old | Remove-NetFirewallRule; $again = $true } else { $again = $false }",
        f"$r = @{{ DisplayName = $label; Group = $group; Direction = '{spec['direction']}'; Action = 'Allow'; "
        f"Profile = @({','.join(_q(x) for x in PROFILES[spec['profiles']])}); RemoteAddress = {remote}; Description = {_q(desc)} }}",
    ]
    if spec["kind"] == "program":
        lines += [f"$exe = {_q(spec['exe'])}", "$full = [Environment]::ExpandEnvironmentVariables($exe)",
                  # Windows refuses an Allow rule for a short 8.3 path (C:\\PROGRA~1\\...): use the long one when the file is there
                  "if ($exe -notmatch '%' -and (Test-Path -LiteralPath $full)) { $exe = $full = (Get-Item -LiteralPath $full).FullName }",
                  "if ($exe -match '~[0-9]') { throw \"Not added: Windows doesn't take short names like PROGRA~1 in a firewall rule, and $full isn't on this machine to look up the long name. Give the full long path.\" }",
                  "$r.Program = $exe",
                  "if (-not (Test-Path -LiteralPath $full)) { \"Note: $full isn't on this machine yet. The exception is ready for when it's installed.\" }"]
    port_side = "LocalPort" if spec["direction"] == "Inbound" else "RemotePort"
    if spec["kind"] == "ping":
        lines.append("New-NetFirewallRule @r -Protocol ICMPv4 -IcmpType 8 | Out-Null")
        if spec["direction"] == "Inbound":
            lines.append("New-NetFirewallRule @r -Protocol ICMPv6 -IcmpType 128 | Out-Null")
    elif spec.get("ports"):
        ports = "@(" + ",".join(_q(x) for x in spec["ports"]) + ")"
        for proto in PROTOCOLS[spec["protocol"]]:
            lines.append(f"New-NetFirewallRule @r -Protocol {proto} -{port_side} {ports} | Out-Null")
    else:
        lines.append("New-NetFirewallRule @r | Out-Null")
    lines.append(f"$n = @(Get-NetFirewallRule -Group $group | Where-Object {{ $_.DisplayName -eq $label }}).Count")
    lines.append(f"if ($again) {{ \"Updated '{spec['rule']}': {describe(spec)} ($($n) rule(s)).\" }} "
                 f"else {{ \"Added '{spec['rule']}': {describe(spec)} ($($n) rule(s)).\" }}")
    if spec["kind"] == "program" and spec["direction"] == "Inbound":
        # the 'allow access' prompt, cancelled by someone without admin rights, leaves Block rules that beat any Allow
        lines += [
            "$blk = @(Get-NetFirewallRule -Direction Inbound -Action Block -Enabled True -ErrorAction SilentlyContinue | Where-Object { -not $_.Group } |",
            "  Where-Object { $a = ($_ | Get-NetFirewallApplicationFilter).Program; $a -and $a -ne 'Any' -and [Environment]::ExpandEnvironmentVariables($a) -ieq $full })",
            "if ($blk) { $blk | Disable-NetFirewallRule; \"Switched off $($blk.Count) rule(s) blocking this program (left by the 'allow access' prompt: \" + (($blk | ForEach-Object { $_.DisplayName } | Sort-Object -Unique) -join ', ') + ').' }",
        ]
    return "\n".join(lines) + "\n" + GPO_CHECK, spec


def remove_script(p):
    name = (p.get("rule") or "").strip()
    if name.startswith(PREFIX):
        name = name[len(PREFIX):]
    if not NAME_RE.match(name):
        raise ValueError("Unknown exception name.")
    return f"""$ErrorActionPreference = 'Stop'
$label = {_q(PREFIX + name)}; $group = {_q(GROUP)}
$r = @(Get-NetFirewallRule -Group $group -ErrorAction SilentlyContinue | Where-Object {{ $_.DisplayName -eq $label }})
if (-not $r) {{ "There's no hub-added exception called '{name}' on this machine (already removed)." ; return }}
$r | Remove-NetFirewallRule
"Removed '{name}' ($($r.Count) rule(s))."
"""


LIST_SCRIPT = r"""$ErrorActionPreference = 'Stop'
$group = '__GROUP__'
function Info($r) {
  $pf = $r | Get-NetFirewallPortFilter; $af = $r | Get-NetFirewallAddressFilter; $ap = $r | Get-NetFirewallApplicationFilter
  [pscustomobject]@{ name = "$($r.DisplayName)"; dir = "$($r.Direction)"; action = "$($r.Action)"; enabled = "$($r.Enabled)"
    profile = "$($r.Profile)"; proto = "$($pf.Protocol)"; lport = (@($pf.LocalPort) -join ','); rport = (@($pf.RemotePort) -join ',')
    remote = (@($af.RemoteAddress) -join ','); program = "$($ap.Program)"; desc = "$($r.Description)"; group = "$($r.Group)" }
}
$ours = @(Get-NetFirewallRule -Group $group -ErrorAction SilentlyContinue | ForEach-Object { Info $_ })
$local = @(Get-NetFirewallRule -Direction Inbound -Enabled True -PolicyStore PersistentStore -ErrorAction SilentlyContinue | Where-Object { -not $_.Group })
$blocked = @($local | Where-Object { "$($_.Action)" -eq 'Block' } | ForEach-Object { Info $_ } | Where-Object { $_.program -and $_.program -ne 'Any' })
$others = @($local | Where-Object { "$($_.Action)" -eq 'Allow' } | Select-Object -First 40 | ForEach-Object { Info $_ })
$prof = @(Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object { [pscustomobject]@{ name = "$($_.Name)"; on = "$($_.Enabled)"; local = "$($_.AllowLocalFirewallRules)" } })
$active = @(Get-NetConnectionProfile -ErrorAction SilentlyContinue | ForEach-Object { "$($_.NetworkCategory)" -replace 'DomainAuthenticated', 'Domain' } | Sort-Object -Unique)
[pscustomobject]@{ ours = $ours; blocked = $blocked; others = $others; profiles = $prof; active = $active } | ConvertTo-Json -Depth 4 -Compress
""".replace("__GROUP__", GROUP)


def list_rules(customer, machine):
    """What's on the machine now (runs on it, read-only)."""
    A.machine_ip(customer, machine)
    out = A._ps(customer, machine, LIST_SCRIPT)
    try:
        data = json.loads(out[out.index("{"):])
    except ValueError:
        raise A.ActionError(f"Couldn't read the firewall rules: {out[:200]}")
    for k in ("ours", "blocked", "others", "profiles", "active"):
        v = data.get(k) or []
        data[k] = v if isinstance(v, list) else [v]       # PowerShell 5.1 turns a one-item array into the item
    for r in data["ours"]:
        r["short"] = r["name"][len(PREFIX):] if r["name"].startswith(PREFIX) else r["name"]
    return data


# ------------------------------------------------------------------------------------- what the hub added, per machine
def record(customer, machine, spec, user, removed=False):
    def fn(d):
        m = d.setdefault(customer, {}).setdefault(machine, {})
        if removed:
            m.pop(spec["rule"], None)
            if not m:
                d[customer].pop(machine, None)
        else:
            m[spec["rule"]] = {**spec, "at": int(time.time()), "user": user}
        return d
    store.update(os.path.join(A.STATE_DIR, STORE), fn, {})


def added(customer):
    """{name: {spec..., machines: {machine: at}}} for the customer page."""
    out = {}
    for m, rules in (store.load(os.path.join(A.STATE_DIR, STORE), {}) or {}).get(customer, {}).items():
        for n, r in rules.items():
            e = out.setdefault(n, {**r, "machines": {}})
            e["machines"][m] = r.get("at", 0)
            if r.get("at", 0) >= e.get("at", 0):
                e.update({k: v for k, v in r.items() if k != "machines"})
    return out


def run_all(customer, params, user, servers=False):
    """Add (or remove, params['op'] == 'remove') one exception on every online PC (and servers if asked)."""
    from common import prom
    import fixes
    op = "firewall-remove" if params.get("op") == "remove" else "firewall-add"
    if op == "firewall-add":
        try:
            check(params)
        except ValueError as e:
            raise A.ActionError(str(e))
    c = customer.replace('"', '')
    res = []
    for l, v in sorted(prom(f'up{{customer="{c}",job="windows"}}'), key=lambda r: r[0].get("instance", "")):
        m = l.get("instance", "")
        if A.role(customer, m) != "workstation" and not servers:
            continue
        if v != 1:
            res.append(f"{m}: off, do it from its Fix it tab when it's on")
            continue
        try:
            out = fixes.run(customer, m, op, {k: v for k, v in params.items() if k != "op"}, user)
            head = next((x for x in out.split("\n") if re.match(r"(Added|Updated|Removed|There's)", x)), out.strip()[:80])
            res.append(f"{m}: " + head.split(": ")[0]
                       + ("; WARNING: a Group Policy ignores local rules" if "WARNING" in out else ""))
        except Exception as e:
            res.append(f"{m}: failed ({str(e)[:120]})")
    return res or ["No machines to change."]
