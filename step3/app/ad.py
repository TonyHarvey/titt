"""Active Directory housekeeping, read live from a domain controller over WinRM.

Locked-out accounts (with Unlock), passwords expiring soon, users and computers not seen for a long
time. Works the same in a hybrid (Entra Connect) domain: these are on-prem AD objects; see notes in
the page. remote.json may name the DC to use with "ad_dc"; otherwise the first online DC is used."""
import json
import re

import actions as A
from common import esc, prom

SAM_RE = re.compile(r"^[\w.\-$ ]{1,104}$")
SKIP = r"^(krbtgt|Guest|DefaultAccount|AZUREADSSOACC\$?|MSOL_\w+|AAD_\w+|Sync_\w+|HealthMailbox\w*|SM_\w+)$"

REPORT_SCRIPT = r"""Import-Module ActiveDirectory -ErrorAction Stop
$skip = '""" + SKIP + r"""'
$now = Get-Date
$locked = @(Search-ADAccount -LockedOut -UsersOnly | Where-Object { $_.SamAccountName -notmatch $skip } | ForEach-Object {
  $u = Get-ADUser $_ -Properties LockoutTime, badPwdCount, LastBadPasswordAttempt
  [pscustomobject]@{ sam = $u.SamAccountName; name = $u.Name; since = if ($u.LockoutTime) { [DateTime]::FromFileTime($u.LockoutTime).ToString('dd MMM HH:mm') } else { '' } } })
$expiring = @(Get-ADUser -Filter 'Enabled -eq $true -and PasswordNeverExpires -eq $false' -Properties 'msDS-UserPasswordExpiryTimeComputed', mail |
  Where-Object { $_.SamAccountName -notmatch $skip -and $_.'msDS-UserPasswordExpiryTimeComputed' -gt 0 -and $_.'msDS-UserPasswordExpiryTimeComputed' -lt 9e18 } | ForEach-Object {
    $exp = [DateTime]::FromFileTime($_.'msDS-UserPasswordExpiryTimeComputed')
    if ($exp -lt $now.AddDays(14) -and $exp -gt $now.AddDays(-30)) {
      [pscustomobject]@{ sam = $_.SamAccountName; name = $_.Name; expires = $exp.ToString('dd MMM yyyy'); days = [int][math]::Floor(($exp - $now).TotalDays) } } } |
  Sort-Object days)
$staleUsers = @(Search-ADAccount -AccountInactive -TimeSpan 90.00:00:00 -UsersOnly | Where-Object { $_.Enabled -and $_.SamAccountName -notmatch $skip } | ForEach-Object {
  [pscustomobject]@{ sam = $_.SamAccountName; name = $_.Name; last = if ($_.LastLogonDate) { $_.LastLogonDate.ToString('dd MMM yyyy') } else { 'never' } } })
$staleComputers = @(Get-ADComputer -Filter 'Enabled -eq $true' -Properties LastLogonDate, OperatingSystem |
  Where-Object { $_.Name -notmatch $skip -and (-not $_.LastLogonDate -or $_.LastLogonDate -lt $now.AddDays(-60)) } | ForEach-Object {
  [pscustomobject]@{ name = $_.Name; os = "$($_.OperatingSystem)"; last = if ($_.LastLogonDate) { $_.LastLogonDate.ToString('dd MMM yyyy') } else { 'never' } } })
$sync = try { (Get-ADUser -Filter "SamAccountName -like 'MSOL_*'" | Measure-Object).Count -gt 0 } catch { $false }
[pscustomobject]@{ dc = $env:COMPUTERNAME; hybrid = $sync -or [bool](Get-ADComputer -Filter "Name -eq 'AZUREADSSOACC'" -ErrorAction SilentlyContinue);
  locked = $locked; expiring = $expiring; stale_users = $staleUsers; stale_computers = $staleComputers } | ConvertTo-Json -Depth 4 -Compress
"""


class NoDomain(A.ActionError):
    """The customer has no domain controller at all (e.g. a home network): not an error."""


def pick_dc(customer):
    c = A.conf(customer)
    if c.get("ad_dc"):
        return c["ad_dc"]
    excl = {x.upper() for x in c.get("exclude", [])}
    up = {l["instance"] for l, v in prom(f'up{{customer="{customer}",job="windows"}}') if v == 1}
    dcs = sorted({l["instance"] for l, _ in prom(f'monitoring_ad_replication_consecutive_failures{{customer="{customer}"}}')})
    for d in dcs:
        if d in up and d.upper() not in excl:
            return d
    if not dcs:
        raise NoDomain("No domain at this customer: no machine here reports as a domain controller, so there is no "
                       "Active Directory to show. (If there is one, install the agent on a DC or set \"ad_dc\" in remote.json.)")
    raise A.ActionError("No online domain controller found (set \"ad_dc\" in remote.json, or check the DCs run the agent).")


def report(customer):
    dc = pick_dc(customer)
    data = json.loads(A._ps(customer, dc, REPORT_SCRIPT) or "{}")
    for k in ("locked", "expiring", "stale_users", "stale_computers"):
        v = data.get(k) or []
        data[k] = [v] if isinstance(v, dict) else v
    return dc, data


def unlock_script(p):
    sam = p.get("account", "")
    if not SAM_RE.match(sam) or re.match(SKIP, sam):
        raise A.ActionError("Invalid account.")
    q = "'" + sam.replace("'", "''") + "'"
    return f"""Import-Module ActiveDirectory -ErrorAction Stop
Unlock-ADAccount -Identity {q} -ErrorAction Stop
$u = Get-ADUser -Identity {q} -Properties LockedOut
"{sam}: unlocked (locked out now: $($u.LockedOut)). If it locks again quickly, something (a phone, a mapped drive, a saved password) keeps trying an old password."
"""


def _table(head, rows):
    if not rows:
        return "<p class=muted>None.</p>"
    return ("<table><tr>" + "".join(f"<th>{h}</th>" for h in head) + "</tr>"
            + "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows) + "</table>")


def page(customer, csrf, msg=""):
    h = [f"<h1>Active Directory: {esc(customer)}</h1>"]
    if msg:
        h.append(f"<div class=notice>{esc(msg)}</div>")
    try:
        dc, d = report(customer)
    except NoDomain as e:
        return "".join(h) + f"<p class=muted>{esc(e)}</p>"
    except Exception as e:
        return "".join(h) + f"<div class='notice err'>Couldn't read AD: {esc(e)}</div>"
    sel = esc(f"{customer}|{dc}")

    def unlock(sam):
        return (f"<form method=post action=/actions/fix><input type=hidden name=csrf value='{csrf}'><input type=hidden name=m value='{sel}'>"
                f"<input type=hidden name=back value=ad><input type=hidden name=fix value=unlock-account><input type=hidden name=account value='{esc(sam)}'>"
                f"<button class=sec style='min-height:30px;padding:4px 12px;font-size:13px'>Unlock</button></form>")
    h.append(f"<p class=sub>Read live from {esc(dc)}. "
             + ("Hybrid domain (Entra Connect): these are the on-prem accounts that sync to Microsoft 365." if d.get("hybrid") else "") + "</p>")
    h.append("<div class=card><h2>Locked out</h2>" + _table(["User", "Account", "Locked since", ""],
             [[esc(u.get("name")), esc(u.get("sam")), esc(u.get("since")), unlock(u.get("sam", ""))] for u in d["locked"]]) + "</div>")
    h.append("<div class=card><h2>Passwords expiring in the next 14 days</h2>" + _table(["User", "Account", "Expires", ""],
             [[esc(u.get("name")), esc(u.get("sam")), esc(u.get("expires")),
               "<span class='badge bad'>expired</span>" if u.get("days", 0) < 0 else f"<span class='badge warn'>{u.get('days')} days</span>"]
              for u in d["expiring"]]) + "</div>")
    import ad_cleanup
    h.append(ad_cleanup.section(customer, d, csrf))
    return "".join(h)


def weekly_email(customer):
    """Short AD housekeeping email; sent from the weekly report timer."""
    from common import send_email
    dc, d = report(customer)
    n = {k: len(d[k]) for k in ("locked", "expiring", "stale_users", "stale_computers")}
    from fixes import HUB_URL
    import ad_cleanup
    try:
        cu, cc, cr = ad_cleanup.candidates(customer, d)
        d = {**d, "stale_users": cu, "stale_computers": cc}
        n.update(stale_users=len(cu), stale_computers=len(cc))
    except Exception:
        cr = []
    lines = ([f"Locked out now: {', '.join(u['sam'] for u in d['locked'])}"] if n["locked"] else []) + \
            [f"{u['name']} ({u['sam']}): password {'expired' if u['days'] < 0 else 'expires'} {u['expires']}" for u in d["expiring"]] + \
            ([f"Users not signed in for 90+ days: {', '.join(u['sam'] for u in d['stale_users'])}"] if n["stale_users"] else []) + \
            ([f"Computers not seen for 60+ days: {', '.join(c['name'] for c in d['stale_computers'])}"] if n["stale_computers"] else []) + \
            ([f"Disabled computers ready to delete: {', '.join(cr)}"] if cr else [])
    try:
        import dc_resilience
        weak = [t for sev, t in dc_resilience.check(customer)["findings"] if sev in ("bad", "warn")]
        if weak:
            lines += ["DC resilience weak spot: " + t for t in weak]
    except Exception as e:
        lines.append(f"DC resilience check couldn't run: {e}")
    if n["stale_users"] or n["stale_computers"] or cr:
        lines.append("Disable or delete them with one click on the Active Directory page (or set the clean-up to Automatic there).")
    if not lines:
        return
    html = ("<div style='font-family:Segoe UI,Arial,sans-serif;max-width:680px'><h2>AD housekeeping: " + esc(customer) + "</h2><ul>"
            + "".join(f"<li>{esc(l)}</li>" for l in lines) + f"</ul><p><a href='{HUB_URL}/customer?tab=ad&c={esc(customer)}'>Open the AD page on the hub</a></p></div>")
    send_email(f"AD housekeeping · {customer} · {n['expiring']} passwords expiring, {n['stale_users']} stale users",
               html, "\n".join(lines))
