"""Stale AD account clean-up (part of auto-heal).

Per customer, saved in ad_cleanup.json:
  users      ask | auto | off   stale users (no sign-in for user_days): disable
  computers  ask | auto | off   stale computers (not seen for computer_days): disable, then delete
                                delete_after days after the hub disabled them
  keep       names never touched (service accounts, scanners, kit that's intentionally off)
"ask" (default) lists them on the Active Directory page with a button; "auto" does it once a day
(ad-cleanup.timer) and emails what it did.

Safety, enforced again on the DC at the moment of the change:
  * still inactive past the threshold; created more than user_days ago
  * never: built-in/sync accounts (ad.SKIP), anything with adminCount=1 (admins, ex-admins),
    the hub's own WinRM account, domain controllers, or a computer the hub sees online
  * users whose password was changed within the threshold are skipped (signs of Microsoft 365-only use)
  * only computers the hub itself disabled are deleted, only if still disabled and not used since;
    their BitLocker recovery keys and LAPS passwords are saved on the hub first (chmod 600)
Users are only ever disabled, never deleted. Every change writes the reason into the object's Description."""
import json
import os
import re
import time

import actions as A
import ad
from common import esc, prom

STATE_DIR = os.environ.get("STATE_DIR", "/var/lib/alert-assistant")
STATE = os.path.join(STATE_DIR, "ad_cleanup.json")
BACKUP_DIR = os.path.join(STATE_DIR, "ad-deleted")
MODES = ("ask", "auto", "off")
DEFAULTS = {"users": "ask", "computers": "ask", "user_days": 90, "computer_days": 60, "delete_after": 30, "keep": []}
NAME_RE = re.compile(r"^[\w.\-$ ]{1,104}$")


def _load():
    try:
        with open(STATE) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _save(d):
    os.makedirs(STATE_DIR, exist_ok=True)
    tmp = STATE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(d, f, indent=1)
    os.replace(tmp, STATE)


def conf(customer):
    c = _load().get(customer, {})
    return {**DEFAULTS, **c.get("conf", {})}


def disabled_by_hub(customer):
    return _load().get(customer, {}).get("disabled", {})   # "user:sam" / "computer:NAME" -> {"at": ts, "last": str}


def set_conf(customer, users, computers, keep, user):
    if users not in MODES or computers not in MODES:
        raise A.ActionError("Invalid mode.")
    names = sorted({k.strip() for k in re.split(r"[,\n]", keep or "") if k.strip()}, key=str.lower)
    bad = [n for n in names if not NAME_RE.match(n)]
    if bad:
        raise A.ActionError(f"Not a valid account or computer name: {', '.join(bad)}")
    d = _load()
    d.setdefault(customer, {})["conf"] = {**conf(customer), "users": users, "computers": computers, "keep": names}
    _save(d)
    A.audit({"customer": customer, "action": "ad-cleanup-settings", "stage": "done", "user": user,
             "result": f"users={users} computers={computers} keep={', '.join(names) or '-'}"})


def _hub_account(customer):
    u = A.conf(customer).get("username", "")
    return u.split("@")[0].split("\\")[-1]


def _online(customer):
    try:
        return {l["instance"].split(":")[0].upper() for l, v in prom(f'up{{customer="{customer}",job="windows"}}') if v == 1}
    except Exception:
        return set()


def _q(names):
    return "@(" + ",".join("'" + n.replace("'", "''") + "'" for n in names) + ")"


def candidates(customer, d=None):
    """From an ad.report() result: (users, computers, ready_to_delete) the hub would act on."""
    c = conf(customer)
    keep = {k.lower() for k in c["keep"]} | {_hub_account(customer).lower()}
    online = _online(customer)
    users = [u for u in d["stale_users"] if u.get("sam", "").lower() not in keep and NAME_RE.match(u.get("sam", ""))]
    comps = [x for x in d["stale_computers"] if x.get("name", "").lower() not in keep
             and x.get("name", "").upper() not in online and NAME_RE.match(x.get("name", ""))]
    now = time.time()
    ready = sorted(k.split(":", 1)[1] for k, v in disabled_by_hub(customer).items()
                   if k.startswith("computer:") and now - v["at"] >= c["delete_after"] * 86400
                   and k.split(":", 1)[1].lower() not in keep)
    return users, comps, ready


DISABLE_USERS = r"""Import-Module ActiveDirectory -ErrorAction Stop
$skip = '__SKIP__'; $hub = '__HUB__'; $cut = (Get-Date).AddDays(-__DAYS__); $stamp = Get-Date -Format 'dd MMM yyyy'
foreach ($sam in __NAMES__) {
  try {
    $u = Get-ADUser -Identity $sam -Properties lastLogonTimestamp, whenCreated, adminCount, pwdLastSet, Description, servicePrincipalName -ErrorAction Stop
    $last = if ($u.lastLogonTimestamp) { [DateTime]::FromFileTime($u.lastLogonTimestamp) } else { $null }
    $pwd = if ($u.pwdLastSet) { [DateTime]::FromFileTime($u.pwdLastSet) } else { $null }
    $why = if (-not $u.Enabled) { 'already disabled' }
      elseif ($sam -match $skip -or $sam -eq $hub) { 'protected account' }
      elseif ($u.adminCount -eq 1) { 'is (or was) an admin: check it by hand' }
      elseif ($last -and $last -gt $cut) { "signed in on $($last.ToString('dd MMM yyyy'))" }
      elseif ($u.whenCreated -gt $cut) { 'created recently' }
      elseif ($pwd -and $pwd -gt $cut) { "password changed $($pwd.ToString('dd MMM yyyy')) (probably used in Microsoft 365)" }
      else { $null }
    if ($why) { [pscustomobject]@{ name = $sam; done = $false; note = $why }; continue }
    $was = if ($last) { $last.ToString('dd MMM yyyy') } else { 'never' }
    $desc = "Disabled by monitoring hub $stamp (no sign-in since $was). $($u.Description)".Trim()
    if ($desc.Length -gt 1000) { $desc = $desc.Substring(0, 1000) }
    Disable-ADAccount -Identity $u -ErrorAction Stop
    Set-ADUser -Identity $u -Description $desc -ErrorAction SilentlyContinue
    [pscustomobject]@{ name = $sam; done = $true; note = "last sign-in $was" }
  } catch { [pscustomobject]@{ name = $sam; done = $false; note = "$($_.Exception.Message)" } }
}
"""

DISABLE_COMPUTERS = r"""Import-Module ActiveDirectory -ErrorAction Stop
$skip = '__SKIP__'; $cut = (Get-Date).AddDays(-__DAYS__); $stamp = Get-Date -Format 'dd MMM yyyy'
foreach ($n in __NAMES__) {
  try {
    $c = Get-ADComputer -Identity $n -Properties lastLogonTimestamp, whenCreated, primaryGroupID, Description, OperatingSystem -ErrorAction Stop
    $last = if ($c.lastLogonTimestamp) { [DateTime]::FromFileTime($c.lastLogonTimestamp) } else { $null }
    $why = if (-not $c.Enabled) { 'already disabled' }
      elseif ($n -match $skip) { 'protected' }
      elseif ($c.primaryGroupID -in 516, 521) { 'domain controller' }
      elseif ($last -and $last -gt $cut) { "seen on $($last.ToString('dd MMM yyyy'))" }
      elseif ($c.whenCreated -gt $cut) { 'created recently' }
      else { $null }
    if ($why) { [pscustomobject]@{ name = $n; done = $false; note = $why }; continue }
    $was = if ($last) { $last.ToString('dd MMM yyyy') } else { 'never' }
    $desc = "Disabled by monitoring hub $stamp (not seen since $was); deleted after __DEL__ days. $($c.Description)".Trim()
    if ($desc.Length -gt 1000) { $desc = $desc.Substring(0, 1000) }
    Disable-ADAccount -Identity $c -ErrorAction Stop
    Set-ADComputer -Identity $c -Description $desc -ErrorAction SilentlyContinue
    [pscustomobject]@{ name = $n; done = $true; note = "last seen $was"; server = "$($c.OperatingSystem)" -like '*Server*' }
  } catch { [pscustomobject]@{ name = $n; done = $false; note = "$($_.Exception.Message)" } }
}
"""

DELETE_COMPUTERS = r"""Import-Module ActiveDirectory -ErrorAction Stop
$since = @{ __SINCE__ }
$bin = [bool](Get-ADOptionalFeature -Filter "Name -eq 'Recycle Bin Feature'" -ErrorAction SilentlyContinue).EnabledScopes
foreach ($n in __NAMES__) {
  try {
    $c = Get-ADComputer -Identity $n -Properties * -ErrorAction Stop
    $last = if ($c.lastLogonTimestamp) { [DateTime]::FromFileTime($c.lastLogonTimestamp) } else { $null }
    if ($c.Enabled) { [pscustomobject]@{ name = $n; done = $false; note = 'someone re-enabled it: left alone' }; continue }
    if ($c.primaryGroupID -in 516, 521) { [pscustomobject]@{ name = $n; done = $false; note = 'domain controller' }; continue }
    if ($last -and $last -gt [DateTime]$since[$n]) { [pscustomobject]@{ name = $n; done = $false; note = 'used since it was disabled: left alone' }; continue }
    $keys = @(Get-ADObject -SearchBase $c.DistinguishedName -Filter "objectClass -eq 'msFVE-RecoveryInformation'" -Properties 'msFVE-RecoveryPassword' -ErrorAction SilentlyContinue |
      ForEach-Object { [pscustomobject]@{ id = $_.Name; key = $_.'msFVE-RecoveryPassword' } })
    $backup = [pscustomobject]@{ dn = $c.DistinguishedName; sid = "$($c.SID)"; bitlocker = $keys; laps = "$($c.'ms-Mcs-AdmPwd')$($c.'msLAPS-Password')" }
    Remove-ADObject -Identity $c.DistinguishedName -Recursive -Confirm:$false -ErrorAction Stop
    [pscustomobject]@{ name = $n; done = $true; note = "deleted ($($keys.Count) BitLocker key(s) saved on the hub)"; backup = $backup; recycle_bin = $bin }
  } catch { [pscustomobject]@{ name = $n; done = $false; note = "$($_.Exception.Message)" } }
}
"""


def _run(customer, dc, script, names, **subs):
    s = (script.replace("__SKIP__", ad.SKIP.replace("'", "''")).replace("__NAMES__", _q(names)))
    for k, v in subs.items():
        s = s.replace(f"__{k}__", str(v))
    out = A._ps(customer, dc, "$r = @(\n" + s + "\n)\nConvertTo-Json -InputObject $r -Depth 6 -Compress") or "[]"
    r = json.loads(out)
    return [r] if isinstance(r, dict) else r


def disable_users(customer, names, user):
    c = conf(customer)
    dc = ad.pick_dc(customer)
    names = [n for n in names if NAME_RE.match(n) and n.lower() not in {k.lower() for k in c["keep"]}]
    if not names:
        return []
    res = _run(customer, dc, DISABLE_USERS, names, HUB=_hub_account(customer).replace("'", "''"), DAYS=c["user_days"])
    d = _load()
    mark = d.setdefault(customer, {}).setdefault("disabled", {})
    for r in res:
        if r.get("done"):
            mark[f"user:{r['name']}"] = {"at": time.time(), "last": r.get("note", "")}
    _save(d)
    A.audit({"customer": customer, "machine": dc, "action": "ad-disable-users", "stage": "done", "user": user,
             "result": "; ".join(f"{r['name']}: {'disabled' if r.get('done') else 'skipped, ' + r.get('note', '')}" for r in res)})
    return res


def disable_computers(customer, names, user):
    c = conf(customer)
    dc = ad.pick_dc(customer)
    online = _online(customer)
    names = [n for n in names if NAME_RE.match(n) and n.upper() not in online and n.lower() not in {k.lower() for k in c["keep"]}]
    if not names:
        return []
    res = _run(customer, dc, DISABLE_COMPUTERS, names, DAYS=c["computer_days"], DEL=c["delete_after"])
    d = _load()
    mark = d.setdefault(customer, {}).setdefault("disabled", {})
    for r in res:
        if r.get("done"):
            mark[f"computer:{r['name']}"] = {"at": time.time(), "last": r.get("note", ""), "server": bool(r.get("server"))}
    _save(d)
    A.audit({"customer": customer, "machine": dc, "action": "ad-disable-computers", "stage": "done", "user": user,
             "result": "; ".join(f"{r['name']}: {'disabled' if r.get('done') else 'skipped, ' + r.get('note', '')}" for r in res)})
    return res


def delete_computers(customer, names, user):
    from datetime import datetime
    c = conf(customer)
    mark = disabled_by_hub(customer)
    now = time.time()
    names = [n for n in names if f"computer:{n}" in mark and now - mark[f"computer:{n}"]["at"] >= c["delete_after"] * 86400
             and n.lower() not in {k.lower() for k in c["keep"]}]
    if not names:
        return []
    dc = ad.pick_dc(customer)
    since = "; ".join(f"'{n}' = '{datetime.fromtimestamp(mark[f'computer:{n}']['at']).strftime('%Y-%m-%dT%H:%M:%S')}'" for n in names)
    res = _run(customer, dc, DELETE_COMPUTERS, names, SINCE=since)
    backups = {r["name"]: r["backup"] for r in res if r.get("done") and r.get("backup")}
    if backups:
        os.makedirs(BACKUP_DIR, mode=0o700, exist_ok=True)
        path = os.path.join(BACKUP_DIR, f"{customer}-{datetime.now():%Y%m%d-%H%M%S}.json")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(backups, f, indent=1)
    d = _load()
    m = d.setdefault(customer, {}).setdefault("disabled", {})
    for r in res:
        if r.get("done") or "re-enabled" in r.get("note", "") or "used since" in r.get("note", "") or "Cannot find" in r.get("note", ""):
            m.pop(f"computer:{r['name']}", None)
        r.pop("backup", None)
    _save(d)
    A.audit({"customer": customer, "machine": dc, "action": "ad-delete-computers", "stage": "done", "user": user,
             "result": "; ".join(f"{r['name']}: {r.get('note', '')}" for r in res)})
    return res


def is_server(c):
    return "server" in str(c.get("os", "")).lower()


def summarize(title, res):
    done = [r["name"] for r in res if r.get("done")]
    skipped = [f"{r['name']} ({r.get('note', '')})" for r in res if not r.get("done")]
    return (f"{title}: {', '.join(done) or 'none'}." + (f"\nSkipped: {'; '.join(skipped)}." if skipped else ""))


def daily(customer):
    """ad-cleanup.timer: act on the 'auto' parts, email only when something changed."""
    from common import send_email
    from fixes import HUB_URL
    c = conf(customer)
    if c["users"] != "auto" and c["computers"] != "auto":
        return None
    dc, d = ad.report(customer)
    users, comps, ready = candidates(customer, d)
    lines = []
    if c["users"] == "auto" and users:
        lines.append(summarize("Users disabled", disable_users(customer, [u["sam"] for u in users], "auto-heal")))
    if c["computers"] == "auto":
        # Servers are never handled automatically: they're listed for a decision instead.
        pcs = [x["name"] for x in comps if not is_server(x)]
        if pcs:
            lines.append(summarize("Computers disabled", disable_computers(customer, pcs, "auto-heal")))
        mark = disabled_by_hub(customer)
        pready = [n for n in ready if not mark.get(f"computer:{n}", {}).get("server")]
        if pready:
            lines.append(summarize(f"Computers deleted ({c['delete_after']} days after disabling)", delete_computers(customer, pready, "auto-heal")))
        srv = [x["name"] for x in comps if is_server(x)] + [n for n in ready if n not in pready]
        if srv and lines:
            lines.append(f"Servers left for you to decide on the AD page (never automatic): {', '.join(srv)}.")
    if lines:
        text = "\n\n".join(lines) + ("\n\nTo undo a disable: enable the account in AD Users and Computers. To stop the hub touching "
                                     "something, add it to 'Never touch' on the Active Directory page.")
        html = (f"<div style='font-family:Segoe UI,Arial,sans-serif;max-width:680px'><h2>[AUTO-FIXED] AD clean-up: {esc(customer)}</h2>"
                + "".join(f"<p style='white-space:pre-line'>{esc(l)}</p>" for l in lines)
                + f"<p>To undo a disable, enable the account again in AD Users and Computers. <a href='{HUB_URL}/customer?tab=ad&c={esc(customer)}'>"
                  "Open the Active Directory page</a></p></div>")
        send_email(f"[AUTO-FIXED] AD clean-up · {customer}", html, text)
    return lines


def section(customer, d, csrf):
    """Card(s) for the AD page: settings + what would happen, with approve buttons."""
    c = conf(customer)
    users, comps, ready = candidates(customer, d)
    hid = (f"<input type=hidden name=csrf value='{csrf}'><input type=hidden name=c value='{esc(customer)}'>"
           "<input type=hidden name=back value=ad>")
    opt = lambda name, cur, auto_text: (f"<select name={name}>" + "".join(
        f"<option value={v}{' selected' if v == cur else ''}>{t}</option>"
        for v, t in (("ask", "Ask me (button below)"), ("auto", auto_text), ("off", "Off"))) + "</select>")
    h = [f"""<div class=card><h2>Automatic clean-up</h2>
<p class=muted>Part of auto-heal. Users are only ever disabled, never deleted. Computers are disabled, then deleted
{c['delete_after']} days later if nobody re-enabled or used them; their BitLocker keys and LAPS password are saved on the hub first.
Servers are only ever disabled or deleted when you press the button, even in Automatic.
Never touched: built-in and sync accounts, admins (and ex-admins), the hub's own account, domain controllers, machines that are
online, and users whose password changed in the last {c['user_days']} days (likely Microsoft 365 users). Everything is checked
again on the DC at the moment of the change, logged, and noted in the object's Description.</p>
<form class=f method=post action=/actions/adclean>{hid}<input type=hidden name=op value=settings>
<label class=fl>Stale users ({c['user_days']}+ days){opt('users', c['users'], 'Automatic: disable daily, email me')}</label>
<label class=fl>Stale computers ({c['computer_days']}+ days){opt('computers', c['computers'], 'Automatic: disable, delete after ' + str(c['delete_after']) + ' days')}</label>
<label class=fl style='grid-column:1/-1'>Never touch (accounts or computers, comma separated: scanners, service accounts, kit that's off on purpose)
<input name=keep value="{esc(', '.join(c['keep']))}" placeholder="e.g. copier, Ricohscans"></label>
<button>Save</button></form></div>"""]

    def bulk(op, title, rows, cols, button, confirm):
        if not rows:
            return f"<div class=card><h2>{title}</h2><p class=muted>None.</p></div>"
        body = "".join(f"<tr><td><label class=chk style='min-height:0'><input type=checkbox name=n value='{esc(r[0])}' checked> "
                       f"<b>{esc(r[0])}</b></label></td>" + "".join(f"<td>{esc(x)}</td>" for x in r[1:]) + "</tr>" for r in rows)
        return (f"<div class=card><h2>{title}</h2><form method=post action=/actions/adclean onsubmit=\"return confirm({esc(json.dumps(confirm))})\">"
                f"{hid}<input type=hidden name=op value={op}><table><tr>" + "".join(f"<th>{x}</th>" for x in cols) + f"</tr>{body}</table>"
                f"<button class=danger style='margin-top:10px'>{button}</button></form></div>")
    h.append(bulk("users", f"Users not signed in for {c['user_days']}+ days (still enabled)",
                  [(u["sam"], u.get("name", ""), u.get("last", "")) for u in users], ["Account", "Name", "Last sign-in"],
                  "Disable ticked users", "Disable the ticked users? They can't sign in (or into Microsoft 365 after the next sync) until re-enabled."))
    h.append(bulk("computers", f"Computers not seen for {c['computer_days']}+ days",
                  [(x["name"], x.get("os", "") + (" (server: never automatic)" if is_server(x) else ""), x.get("last", "")) for x in comps],
                  ["Computer", "Windows", "Last seen"],
                  "Disable ticked computers", f"Disable the ticked computers? They'll be deleted {c['delete_after']} days later unless re-enabled."))
    mark = disabled_by_hub(customer)
    pend = sorted((k.split(":", 1)[1], v) for k, v in mark.items() if k.startswith("computer:"))
    if pend:
        from datetime import datetime
        rows = [(n, datetime.fromtimestamp(v["at"]).strftime("%d %b %Y"),
                 "ready to delete" if n in ready else datetime.fromtimestamp(v["at"] + c["delete_after"] * 86400).strftime("delete from %d %b"))
                for n, v in pend]
        if ready:
            h.append(bulk("delete", "Disabled by the hub", rows, ["Computer", "Disabled", "Deletion"], "Delete ticked computers now",
                          "Delete the ticked computer objects from AD? BitLocker keys are saved on the hub first. A deleted computer has to be re-joined to the domain."))
        else:
            h.append("<div class=card><h2>Disabled by the hub</h2>" + ad._table(["Computer", "Disabled", "Deletion"], [[esc(x) for x in r] for r in rows]) + "</div>")
    return "".join(h)


if __name__ == "__main__":
    import logging
    import sys
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    with open(A.CONF_FILE) as f:
        custs = list(json.load(f))
    failed = False
    for cust in sys.argv[1:] or custs:
        try:
            logging.info("%s: %s", cust, daily(cust) or "nothing to do")
        except Exception:
            logging.exception("AD clean-up failed for %s", cust)
            failed = True
    sys.exit(1 if failed else 0)
