"""See and trim the local Administrators group of a machine, live over WinRM.

Never removed: local accounts (built-in Administrator etc.), Domain Admins, Enterprise Admins,
the hub's own WinRM account (removing it would cut the hub off), and anything on a DC
(there "Administrators" is the domain-wide Builtin group)."""
import json
import re

import actions as A
from common import esc

MEMBER_RE = re.compile(r"^[\w.\- ]{1,64}\\[\w.\-$ ]{1,104}$")

# Shared PowerShell: the Administrators group (found by SID, so it works on any language)
_GROUP = r"""$gname = (New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544').Translate([Security.Principal.NTAccount]).Value.Split('\')[1]
$g = [ADSI]"WinNT://$env:COMPUTERNAME/$gname,group"
function Members {
  foreach ($m in @($g.psbase.Invoke('Members'))) {
    $path = $m.GetType().InvokeMember('AdsPath', 'GetProperty', $null, $m, $null)
    $cls = $m.GetType().InvokeMember('Class', 'GetProperty', $null, $m, $null)
    $sid = try { (New-Object Security.Principal.SecurityIdentifier($m.GetType().InvokeMember('objectSid', 'GetProperty', $null, $m, $null), 0)).Value } catch { '' }
    $parts = $path -replace '^WinNT://', '' -split '/'
    $scope = if ($parts[0] -match '^S-1-') { 'orphan' } elseif ($parts.Count -ge 3 -or $parts[0] -eq $env:COMPUTERNAME) { 'local' } else { 'domain' }
    $name = if ($scope -eq 'orphan') { $parts[0] } else { "$($parts[0])\$($parts[-1])" }
    [pscustomobject]@{ name = $name; path = $path; class = "$cls"; sid = $sid; scope = $scope;
      protected = ($scope -eq 'local') -or ($sid -match '-(512|519)$') }
  }
}
$isDC = (Get-CimInstance Win32_OperatingSystem).ProductType -eq 2
"""

LIST_SCRIPT = _GROUP + r"""[pscustomobject]@{ dc = $isDC; group = $gname; members = @(Members) } | ConvertTo-Json -Depth 4 -Compress
"""


def _hub_account(customer):
    u = A.conf(customer).get("username", "")
    return (u.split("\\")[-1].split("@")[0]).lower()


def list_admins(customer, machine):
    data = json.loads(A._ps(customer, machine, LIST_SCRIPT) or "{}")
    members = data.get("members") or []
    if isinstance(members, dict):
        members = [members]
    hub = _hub_account(customer)
    for m in members:
        if m.get("name", "").split("\\")[-1].lower() == hub:
            m["protected"], m["why"] = True, "the hub's own account"
        elif m.get("protected"):
            m["why"] = "local account" if m.get("scope") == "local" else "Domain/Enterprise Admins"
    return data.get("dc", False), data.get("group", "Administrators"), members


def remove_script(customer, member):
    if not (MEMBER_RE.match(member) or re.fullmatch(r"S-1-5-21-[\d-]{10,80}", member)):
        raise A.ActionError("Invalid account name.")
    if member.split("\\")[-1].lower() == _hub_account(customer):
        raise A.ActionError("That's the hub's own account; removing it would cut the hub off from this machine.")
    q = "'" + member.replace("'", "''") + "'"
    return _GROUP + f"""if ($isDC) {{ throw "Not on a domain controller: its Administrators group is the domain's. Use Active Directory Users and Computers." }}
$target = @(Members) | Where-Object {{ $_.name -eq {q} }}
if (-not $target) {{ "{member.replace('"', '')} is not in the local Administrators group (already removed?)."; return }}
if ($target.protected) {{ throw "Refusing: that's a local account or Domain/Enterprise Admins." }}
$g.Remove($target.path)
$left = @(Members)
"Removed $($target.name) ($($target.class)) from local Administrators. Still admins: $(($left | ForEach-Object name) -join ', '). Takes effect at that user's next sign-in."
"""


def page(cust, inst, sel, csrf, msg=""):
    h = ["<h1>Local administrators</h1><p class=sub>Read live from the machine. Domain accounts can be removed; "
         "local accounts, Domain Admins, Enterprise Admins and the hub's own account are always kept.</p>"]
    if msg:
        h.append(f"<div class=notice>{esc(msg)}</div>")
    try:
        dc, group, members = list_admins(cust, inst)
    except Exception as e:
        return "".join(h) + f"<div class='notice err'>Couldn't read the group: {esc(e)}</div>"
    if dc:
        h.append("<div class='notice err'>This is a domain controller: its Administrators group is the domain-wide "
                 "Builtin\\Administrators group, so it's view-only here.</div>")
    rows = []
    for m in sorted(members, key=lambda m: (m.get("protected", False), m.get("name", "").lower())):
        name = m.get("name", "")
        if m.get("protected") or dc:
            act = f"<span class=muted>kept ({esc(m.get('why', 'domain controller'))})</span>"
        else:
            act = (f"<form method=post action=/actions/fix onsubmit=\"return confirm('Remove {esc(name)} from local Administrators on {esc(inst)}?')\">"
                   f"<input type=hidden name=m value='{esc(sel)}'><input type=hidden name=csrf value='{csrf}'>"
                   f"<input type=hidden name=back value=admins><input type=hidden name=fix value=remove-local-admin>"
                   f"<input type=hidden name=member value='{esc(name)}'><button class=sec style='min-height:30px;padding:4px 12px;font-size:13px'>Remove</button></form>")
        kind = {"domain": "domain", "local": "local", "orphan": "deleted account"}.get(m.get("scope"), "")
        rows.append(f"<tr><td><b>{esc(name)}</b></td><td>{esc(m.get('class', ''))}</td><td>{esc(kind)}</td><td>{act}</td></tr>")
    h.append(f"<div class=card><h2>{esc(group)} group</h2><table><tr><th>Account</th><th>Type</th><th>From</th><th></th></tr>"
             + "".join(rows) + "</table><p class=muted>Removing someone takes effect at their next sign-in. "
             "If a Group Policy (Restricted Groups) adds them, they'll come back: change that GPO instead.</p></div>")
    return "".join(h)
