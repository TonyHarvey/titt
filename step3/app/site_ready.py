"""Getting this site ready (hub 2.75.0): one checklist per customer, at the top of Customer > Agents.

Every line is worked out from what the hub can really see (as setup_check.py does for the whole hub), and every line
that isn't done has one button. When every line is ticked the card folds itself away; it opens again if something
stops working.

  Site box reporting        the site's own Prometheus series arrive (or, with no site box, PCs on their own VPN)
  Proxmox host              pve_up from the site (Proxmox sites)
  Internet and router       probe_success of the internet checks
  Site helper               the helper's last report (site_setup.status)
  Machines found            the last network scan; a domain controller found by its ports (LDAP 389 + Kerberos 88)
  Agent on PCs              Windows machines reporting, out of those reporting plus those the scan found

"Put the agent on every PC" (one button) picks the way from what was found:
  * a domain (a DC found, and the admin account for fixes is set): the agent share and the startup Group Policy on that
    DC (onboard.agent_setup), then the agent installed now on the PCs that are on; new agents are approved by themselves
  * no domain (a workgroup): TITT-Setup-<customer>.cmd, one file for every PC at the site, valid 7 days. Double-clicked
    on a PC it fetches the agent from the hub through the site box's relay (https://<site box>:8444, the hub's
    certificate pinned), installs it, and adds the PC to the machine list (POST /site/v1/<cust>/pc-joined).
"""
import hashlib
import json
import logging
import os
import re
import secrets
import threading
import time

import onboard as O

log = logging.getLogger("site_ready")
JOIN_DAYS = 7


def _q(expr):
    try:
        from common import prom
        return prom(expr)
    except Exception:
        return []


def _st(cust):
    import site_setup as S
    return S.get(cust)


def _upd(cust, fn):
    import site_setup as S
    S._upd(cust, fn)


def site_ip(cust):
    import actions as A
    try:
        args = A.conf(cust).get("agent_args", "")
    except Exception:
        args = ""
    m = re.search(r"-PrometheusIP ([\d.]+)", args)
    return m.group(1) if m else ""


def dc_found(cust):
    """(name, ip) of a domain controller the scan found, else ("", "")."""
    import discovery as D
    for f in (D.settings(cust).get("found") or {}).values():
        if f.get("dc") and f.get("ip"):
            return f.get("name") or f["ip"], f["ip"]
    return "", ""


def has_domain(cust):
    import actions as A
    try:
        return bool(dc_found(cust)[1]) or A.has_domain(cust)
    except Exception:
        return bool(dc_found(cust)[1])


def items(cust):
    """[{key, name, state: done|todo|optional, detail, button}] for this customer."""
    import discovery as D
    import site_setup as S
    from common import esc
    from urllib.parse import quote
    q = quote(cust)
    cu = cust.replace('"', "")
    st = O.status(cust)
    where = st.get("where", "")
    out = []

    def add(key, name, state, detail, button=""):
        out.append({"key": key, "name": name, "state": state, "detail": detail, "button": button})

    if where == "none":
        import pc_vpn
        n = [p for p in pc_vpn.pcs(cust) if p.get("hello")]
        add("box", "PCs with their own VPN", "done" if n else "todo",
            f"{len(n)} PC(s) set up: {', '.join(p['name'] for p in n[:6])}." if n else
            "No PC set up yet. Make a set-up file for each PC (below).", "<a class=btn href='#pc-vpn'>Set-up files</a>")
    else:
        box = _q(f'up{{customer="{cu}",job="prometheus"}}')
        prog = (S.get(cust).get("progress") or {})
        add("box", "Site box reporting", "done" if box else "todo",
            f"{prog.get('box') or 'The site box'}{', ' + prog['site_ip'] if prog.get('site_ip') else ''} sends to the hub." if box else
            "Nothing from the site box yet. Paste its set-up line (Settings > Customers).",
            "" if box else "<a class=btn href='/settings?tab=customers'>Show the set-up line</a>")
        if where == "proxmox" or _q(f'pve_up{{customer="{cu}"}}'):
            pve = _q(f'pve_up{{customer="{cu}"}}')
            add("pve", "Proxmox host and its containers", "done" if pve else "todo",
                f"{len(pve)} Proxmox item(s) watched (host, containers and VMs)." if pve else
                "The Proxmox host isn't reporting. Paste the set-up line on the host's Shell again.")
        net = _q(f'probe_success{{customer="{cu}",job="network_ping"}}')
        up = [l for l, v in net if v == 1]
        add("internet", "Internet and router", "done" if up else "todo" if box else "optional",
            f"{len(up)} of {len(net)} internet and router checks answer." if net else
            "No internet checks yet: the site set-up line adds them.")
        stt, line = S.status(cust)
        add("helper", "Site helper", "done" if stt in ("ok", "fixed") else "todo" if box else "optional",
            line or "Not installed yet: the set-up line installs it.",
            "" if stt in ("ok", "fixed") or not box else
            f"<a class=btn href='/customer?c={q}&tab=agents#site-setup'>Fix site setup</a>")
    ds = D.settings(cust)
    found = ds.get("found") or {}
    win = [f for f in found.values() if f.get("kind") == "windows" and f.get("action") in ("deploy", "add", "nowinrm", "manual-windows")]
    dcn, dci = dc_found(cust)
    if where != "none":
        add("found", "Machines found", "done" if ds.get("scanned") else "todo",
            (f"Scanned {time.strftime('%d %b %H:%M', time.localtime(ds['scanned']))}: {len(win)} Windows machine(s) without the agent"
             + (f"; domain controller {dcn} ({dci})" if dci else "; no domain controller (a workgroup)") + ".")
            if ds.get("scanned") else "The hub hasn't looked at this site's network yet.",
            f"<form method=post action=/actions/discovery style='margin:0'><input type=hidden name=csrf value='__CSRF__'>"
            f"<input type=hidden name=c value='{esc(cust)}'><input type=hidden name=back value=agents>"
            "<input type=hidden name=op value=scan><button class=sec>Look now</button></form>")
    machines = [i for c, i in __import__("web_core").machines_cached() if c == cust]
    total = len(machines) + len(win)
    run = _st(cust).get("agents_run") or {}
    btn = ""
    if win or not machines:
        if where == "none":
            btn = ""
        else:
            btn = (f"<form method=post action=/actions/site-ready style='margin:0'><input type=hidden name=csrf value='__CSRF__'>"
                   f"<input type=hidden name=c value='{esc(cust)}'><input type=hidden name=op value=agents>"
                   "<button>Put the agent on every PC</button></form>")
    detail = (f"{len(machines)} of {total} report." if total else "No Windows machine found or reporting yet.")
    if run.get("msg") and time.time() - run.get("at", 0) < 7 * 86400:
        detail += f" Last run: {run['msg']}"
    if where != "none" and not has_domain(cust):
        jf = join_file_info(cust)
        if jf:
            detail += (f" Set-up file for this site's PCs works until "
                       f"{time.strftime('%d %b', time.localtime(jf['until']))}.")
    add("agents", "Agent on PCs", "done" if machines and not win else "todo", detail, btn)
    return out


def card(cust, csrf):
    from common import esc
    its = items(cust)
    need = [x for x in its if x["state"] != "optional"]
    done = sum(1 for x in need if x["state"] == "done")
    todo = len(need) - done
    mark = {"done": "<b class=ok-text>&#10003;</b>", "todo": "<b class=warn-text>!</b>", "optional": "<span class=muted>&#9675;</span>"}
    rows = "".join(
        f"<tr><td style='width:24px'>{mark[x['state']]}</td><td data-l=Step><b>{esc(x['name'])}</b><br>"
        f"<span class=muted>{esc(x['detail'])}</span></td><td>{x['button'].replace('__CSRF__', csrf) if x['state'] != 'done' else ''}</td></tr>"
        for x in its)
    extra = ""
    if any(x["key"] == "agents" and x["state"] != "done" for x in its) and O.status(cust).get("where") != "none" \
            and join_file_info(cust):
        extra = (f"<p><a class='btn sec' href='/site-join/{esc(cust)}.cmd'>Download TITT-Setup-{esc(cust)}.cmd</a> "
                 "<span class=muted>For every PC at this site: double-click it on the PC and click Yes. "
                 "Put it on a USB stick or a shared folder.</span></p>")
    head = (f"<h2>Getting this site ready <span class='badge {'ok' if not todo else 'warn'}'>"
            f"{'all done' if not todo else f'{todo} to do'}</span> <span class=muted style='font-weight:400'>{done} of {len(need)} done</span></h2>")
    body = (f"<table class=stack>{rows}</table>{extra}"
            "<p class=muted>Worked out from what the hub can see. When everything is ticked this card folds away; it opens "
            "again if something stops working.</p>")
    if not todo:
        return f"<details class=card id=ready><summary>{head}</summary>{body}</details>"
    return f"<div class=card id=ready>{head}{body}</div>"


# ------------------------------------------------------------------ the one agent button
def agents_all(cust, user):
    """Put the agent on every PC: the domain way or the set-up file way. Returns the message for the page."""
    import actions as A
    import agent_jobs
    where = O.status(cust).get("where", "")
    if where == "none":
        return "This customer has no site box: make a set-up file for each PC on the card below."
    agent_jobs._set_channel(cust, auto_approve=True)
    if not has_domain(cust):
        make_join_file(cust, user)
        return (f"No domain here, so each PC runs one file: TITT-Setup-{cust}.cmd (on the Getting this site ready card). "
                f"It works for {JOIN_DAYS} days, for every PC at this site.")
    try:
        c = A.conf(cust)
    except Exception:
        c = {}
    if not c.get("username"):
        make_join_file(cust, user)
        raise A.ActionError("This site has a domain: add its admin account (Settings > Customers > Admin account for fixes) "
                            "and press the button again for the share and the startup policy. Until then, "
                            f"TITT-Setup-{cust}.cmd on the Getting this site ready card works on any PC here.")
    dcn, dci = dc_found(cust)
    if not dci:
        raise A.ActionError("The domain controller hasn't been found on the network yet: press Look now, then try again.")
    sip = site_ip(cust) or (O.status(cust).get("site_ip_found") or "")
    _upd(cust, lambda s: s.__setitem__("agents_run", {"at": time.time(), "by": user, "msg": "started", "state": "running"}))
    threading.Thread(target=_domain_run, args=(cust, dci, sip, user), daemon=True).start()
    return (f"Putting the agent on every PC: the share and the startup policy on {dcn}, then the PCs that are on. "
            "This page shows how far it has got (refresh in a minute).")


def _domain_run(cust, dc_ip, sip, user):
    import discovery as D
    msg, ok = "", False
    try:
        out = O.agent_setup(cust, {"dc_ip": dc_ip, "site_ip": sip}, user)
        msg = "share and startup policy made. "
        D.scan(cust)
        done, failed = [], []
        for k, f in (D.settings(cust).get("found") or {}).items():
            if f.get("action") == "deploy" and f.get("ad"):
                try:
                    D.deploy(cust, k, user)
                    done.append(f["name"])
                except Exception as e:
                    failed.append(f"{f['name']} ({str(e)[:60]})")
        msg += (f"Installed now on {len(done)} PC(s)" + (f"; not on {', '.join(failed[:4])}" if failed else "") +
                ". The others get it at their next restart.")
        ok = True
        log.info("agents for %s: %s %s", cust, out[:200], msg)
    except Exception as e:
        msg = f"stopped: {str(e)[:300]}"
        log.exception("agents for %s", cust)
    _upd(cust, lambda s: s.__setitem__("agents_run", {"at": time.time(), "by": user, "msg": msg,
                                                      "state": "done" if ok else "failed"}))


# ------------------------------------------------------------------ the workgroup set-up file
def join_file_info(cust):
    j = _st(cust).get("join") or {}
    return j if j.get("until", 0) > time.time() else None


def make_join_file(cust, user):
    tok = secrets.token_urlsafe(24)
    _upd(cust, lambda s: s.__setitem__("join", {"token_sha": hashlib.sha256(tok.encode()).hexdigest(),
                                                "token": tok, "until": time.time() + JOIN_DAYS * 86400, "by": user,
                                                "at": time.time()}))
    return True


def check_join(cust, auth_header):
    """True when the bearer is this site's current set-up-file token."""
    j = join_file_info(cust)
    if not j or not auth_header or not auth_header.startswith("Bearer "):
        return False
    got = hashlib.sha256(auth_header[7:].strip().encode()).hexdigest()
    import hmac
    return hmac.compare_digest(got, j.get("token_sha", ""))


def join_file(cust):
    """(filename, bytes) of TITT-Setup-<cust>.cmd, or None."""
    import agent_jobs
    import pc_vpn
    import web_core
    j = join_file_info(cust)
    sip = site_ip(cust) or O.status(cust).get("site_ip_found", "")
    if not j or not sip:
        return None
    _, sha, ver = pc_vpn._agent_zip()
    vals = {"__CUST__": cust, "__LABEL__": O.label_of(cust) or cust, "__TOKEN__": j["token"], "__SHA__": sha.upper(),
            "__AGENTVER__": ver, "__SITE__": sip, "__PIN__": web_core._cert_fp(), "__ENROLL__": agent_jobs.enroll_token(cust),
            "__UNTIL__": str(int(j["until"]))}
    ps = JOIN_PS
    for k, v in vals.items():
        ps = ps.replace(k, "'" + str(v).replace("'", "''") + "'")
    head = pc_vpn.CMD_HEAD.replace("one PC of __LABELTXT__", "the PCs of " + re.sub(r"[^A-Za-z0-9 .&'-]", "", vals["__LABEL__"])) \
        .replace("It holds this PC's VPN key: use it on ONE PC, then delete it.", f"For every PC at this site, until it expires.")
    text = head + ps
    return f"TITT-Setup-{cust}.cmd", text.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8")


def on_joined(cust, body, ip=""):
    """A PC ran the site's set-up file: put it on the machine list at its own address."""
    import discovery as D
    body = body if isinstance(body, dict) else {}
    name, addr = str(body.get("name", "")).upper()[:15], str(body.get("ip", ""))[:40]
    if not re.fullmatch(r"[A-Z0-9][A-Z0-9_-]{0,14}", name):
        raise ValueError("bad name")
    if not D._in_site(cust, addr):
        raise ValueError("that address isn't on the customer's network")
    now = time.time()

    def f(s):
        added = s.setdefault("added", {})
        old = next((k for k, a in added.items() if a.get("address") == addr and k != name), None)
        if old:
            added.pop(old)
        added[name] = {"job": "windows", "address": addr, "role": "workstation", "ip": addr, "at": now, "by": "set-up file"}
        s.get("removed", {}).pop(name, None)
    D._upd(cust, f)
    D.list_log(cust, "added", name, f"site set-up file, {addr}", "set-up file")


def action(cust, q, user):
    if q.get("op") == "agents":
        return agents_all(cust, user)
    raise ValueError("Unknown request.")


JOIN_PS = r"""$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$Cust = __CUST__; $Label = __LABEL__; $Token = __TOKEN__; $Sha = __SHA__; $AgentVer = __AGENTVER__
$Site = __SITE__; $Pin = __PIN__; $Enroll = __ENROLL__; $Until = __UNTIL__
Write-Host "TITT set-up for $Label, on $env:COMPUTERNAME"
try {
  if ([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() -gt [int64]$Until) { throw "This set-up file has expired. Make a new one on the hub: Customer > Agents > Put the agent on every PC." }
  if (-not ("TittJoinPin" -as [type])) {
    Add-Type -TypeDefinition @"
using System;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
public static class TittJoinPin {
  public static string Pin = "";
  public static bool Check(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errors) {
    if (cert == null || String.IsNullOrEmpty(Pin)) return false;
    using (SHA256 sha = SHA256.Create()) {
      string h = BitConverter.ToString(sha.ComputeHash(cert.GetRawCertData())).Replace("-", "");
      return String.Equals(h, Pin.Replace(":", "").Trim(), StringComparison.OrdinalIgnoreCase);
    }
  }
}
"@
  }
  [TittJoinPin]::Pin = $Pin
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
  $cb = [Delegate]::CreateDelegate([System.Net.Security.RemoteCertificateValidationCallback], [TittJoinPin].GetMethod("Check"))
  function Get-Hub([string]$method, [string]$path, [byte[]]$body) {
    $req = [System.Net.HttpWebRequest][System.Net.WebRequest]::Create("https://${Site}:8444$path")
    $req.Method = $method; $req.Timeout = 300000; $req.ReadWriteTimeout = 300000; $req.Proxy = $null
    $req.ServerCertificateValidationCallback = $cb
    $req.Headers.Add("Authorization", "Bearer $Token")
    if ($body) { $req.ContentType = 'application/json'; $s = $req.GetRequestStream(); $s.Write($body, 0, $body.Length); $s.Close() }
    $resp = $req.GetResponse(); $ms = New-Object IO.MemoryStream; $resp.GetResponseStream().CopyTo($ms); $resp.Close()
    ,$ms.ToArray()
  }
  # 1. the agent, from the hub through the site box (the hub's certificate is pinned)
  $tmp = Join-Path $env:TEMP 'titt-agent'
  if (Test-Path $tmp) { Remove-Item -Recurse -Force $tmp }
  New-Item -ItemType Directory -Force -Path $tmp | Out-Null
  $zip = Join-Path $tmp 'agent.zip'
  [IO.File]::WriteAllBytes($zip, (Get-Hub 'GET' "/site/v1/$Cust/agent.zip" $null))
  if ((Get-FileHash -Algorithm SHA256 $zip).Hash -ne $Sha) { throw "The agent download didn't match its checksum. Run the file again." }
  Expand-Archive -Path $zip -DestinationPath $tmp -Force
  $inst = Get-ChildItem -Path $tmp -Recurse -Filter 'Install-Monitoring.ps1' | Select-Object -First 1
  if (-not $inst) { throw "The agent zip has no Install-Monitoring.ps1." }
  & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $inst.FullName -PrometheusIP $Site -HubUrl "https://${Site}:8444" -HubPin $Pin -Customer $Cust -EnrollToken $Enroll
  if ($LASTEXITCODE) { throw "The agent's installer stopped (exit $LASTEXITCODE)." }
  Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
  Write-Host " OK  Monitoring agent $AgentVer installed" -ForegroundColor Green
  # 2. this PC's address on the site's network, for the site box to check it
  $ip = (Find-NetRoute -RemoteIPAddress $Site -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress } | Select-Object -First 1).IPAddress
  $body = [Text.Encoding]::UTF8.GetBytes((@{ name = $env:COMPUTERNAME; ip = "$ip" } | ConvertTo-Json -Compress))
  Get-Hub 'POST' "/site/v1/$Cust/pc-joined" $body | Out-Null
  Write-Host " OK  The hub has this PC ($env:COMPUTERNAME, $ip): it shows on the hub within a few minutes" -ForegroundColor Green
} catch {
  Write-Host " !!  $($_.Exception.Message)" -ForegroundColor Red
}
"""
