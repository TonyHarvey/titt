"""One-click monitoring agent for Windows VMs on a Proxmox host (hub 2.52.0).

Proxmox only sees a VM from the outside (running or not, rough CPU/memory). The agent inside gives drive space,
Windows Update, crashes, services, security checks and the Fix it buttons, as on any PC. A Windows VM at a workgroup
(home) has no domain account the hub could use over WinRM, and a new VM usually has WinRM off, so the usual Deploy
can't reach it. The Proxmox host can: the QEMU guest agent runs commands inside the VM as SYSTEM.

How: the host script from pve_updates.py (version 4) has a "vm-agent" request. The hub sends only values: the site
Prometheus address, the agent zip's SHA256 and version, and a short-lived GitHub download link. The script checks each
one, checks the VM is a Windows VM whose guest agent answers, and runs a fixed PowerShell inside it: download the zip,
check the checksum and version, run Install-Monitoring.ps1 -PrometheusIP <site Prometheus>. It then reports the VM's
computer name, addresses and Windows edition. The hub adds the VM to the site's machine list (discovery.py "added",
served to the site's Prometheus over http_sd), so it shows up within about 5 minutes when the site is linked.

Needs: Settings > Hub upkeep > Updates from GitHub (for the download link), the host set up for container updates
(script 4: re-paste it), the QEMU guest agent in the VM (virtio guest tools, and Options > QEMU Guest Agent ticked),
and the VM able to reach github.com. The VM's Windows firewall then allows port 9182 from the site Prometheus only.

State: per host in pve-updates-results.json under "vm_agent": {vmid: {state, msg, at, name, user}}.
"""
import ipaddress
import json
import logging
import re
import threading
import time

import actions as A
import pve_updates as PU

log = logging.getLogger("pve_vm_agent")
_busy = set()
_lock = threading.Lock()
IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


# ------------------------------------------------------------------ the site Prometheus address
def prom_ip(cust):
    """(address, saved?) of the customer's site Prometheus, which the agent lets in through the firewall. Saved on
    first use; until then the address the site's Prometheus fetches the hub's machine list from is the guess."""
    import discovery
    st = discovery.settings(cust)
    if st.get("prom_ip"):
        return st["prom_ip"], True
    g = st.get("sd_ip", "")
    try:
        ok = ipaddress.ip_address(g).version == 4 and ipaddress.ip_address(g).is_private
    except ValueError:
        ok = False
    return (g if ok else ""), False


def _save_prom_ip(cust, ip):
    import discovery
    discovery._upd(cust, lambda s: s.__setitem__("prom_ip", ip))


def _valid_ip(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return bool(IP_RE.match(ip)) and a.version == 4 and not a.is_loopback and not a.is_unspecified


# ------------------------------------------------------------------ which VMs
def monitored_names(cust):
    """Upper-case computer names of the customer's Windows machines that report to the hub."""
    from common import prom
    try:
        return {l.get("instance", "").split(":")[0].upper()
                for l, _ in prom(f'up{{customer="{cust.replace(chr(34), "")}",job="windows"}}')}
    except Exception:
        return set()


def candidates(cust, host, names_by_id=None):
    """VM ids (str) on this host that are Windows, running, answer through the guest agent, and have no agent yet.
    names_by_id: {vmid: Proxmox name}, to match a VM whose agent reports under the VM's name."""
    vms = PU.results(cust, host).get("vms", {})
    have = monitored_names(cust)
    out = []
    for i, v in vms.items():
        if not PU.is_windows(v.get("os")) or v.get("status") != "running" or not v.get("host"):
            continue
        if v["host"].upper() in have or (names_by_id or {}).get(i, "").upper() in have:
            continue
        if pending(cust, host, i):       # being installed, or installed and its first data not in yet
            continue
        out.append(i)
    return sorted(out, key=int)


WAIT = 3600    # after a good install, how long the VM counts as "waiting for its first data" (not offered again)


def pending(cust, host, vmid):
    """True while an install is queued/running, or finished well under an hour ago (hub 2.52.2)."""
    s = status(cust, host).get(str(vmid)) or {}
    return s.get("state") in ("queued", "running") or (s.get("state") == "done" and time.time() - s.get("at", 0) < WAIT)


def status(cust, host):
    return PU.results(cust, host).get("vm_agent", {})


def running(cust, host):
    with _lock:
        return PU.hkey(cust, host) in _busy


# ------------------------------------------------------------------ install
def parse(out):
    """The host's answer to vm-agent -> {ok, rc, still_running, log, name, ips, os}."""
    r = {"ok": False, "rc": None, "still_running": False, "log": "", "name": "", "ips": [], "os": ""}
    for ln in out.splitlines():
        tag, _, body = ln.partition(" ")
        try:
            data = json.loads(body) if body.strip().startswith(("{", "[")) else None
        except ValueError:
            data = None
        if tag == "EXEC":
            if not isinstance(data, dict):
                r["log"] = body.strip()[:500] or "the guest agent gave no answer"
                continue
            if not data.get("exited"):
                r["still_running"] = True
            txt = (data.get("out-data") or "") + (data.get("err-data") or "")
            r["log"] = txt.replace("\r", "").strip()[-1500:]
            m = re.search(r"TITT-RESULT (\d+) (\S*)", txt)
            if m:
                r["rc"] = int(m.group(1))
                r["name"] = r["name"] or m.group(2).upper()
            r["ok"] = data.get("exitcode") == 0 and r["rc"] == 0
        elif tag == "NAME" and isinstance(data, dict):
            n = ((data.get("return") or data).get("host-name") or "").upper()
            r["name"] = n or r["name"]
        elif tag == "NET":
            ifs = data.get("return") if isinstance(data, dict) else data
            for i in ifs or []:
                for a in i.get("ip-addresses") or []:
                    ip = a.get("ip-address", "")
                    if a.get("ip-address-type") == "ipv4" and not ip.startswith(("127.", "169.254.")):
                        r["ips"].append(ip)
        elif tag == "OS" and isinstance(data, dict):
            d = data.get("return") or data
            r["os"] = d.get("pretty-name") or d.get("name") or ""
    return r


def _pick_ip(cust, ips):
    try:
        pre = A.prefixes(A.conf(cust))
    except Exception:
        pre = []
    for p in pre:
        for ip in ips:
            if ip.startswith(p):
                return ip
    priv = [ip for ip in ips if _valid_ip(ip) and ipaddress.ip_address(ip).is_private]
    return priv[0] if priv else ""


def _set(cust, host, vmid, **kw):
    def f(r):
        r.setdefault("vm_agent", {}).setdefault(vmid, {}).update(kw, at=time.time())
    PU._edit_results(PU.hkey(cust, host), f)


def explain(log):
    """The useful part of the VM's output: PowerShell's progress records (#< CLIXML ...) dropped, the ERROR line first,
    and a plain hint for the usual causes (hub 2.52.2)."""
    import re
    text = re.sub(r"#< CLIXML.*", "", log or "", flags=re.S)
    lines = [x.strip() for x in text.splitlines() if x.strip() and not x.lstrip().startswith("<")]
    err = [x for x in lines if x.startswith("ERROR")]
    msg = " / ".join((err or lines)[-3:]) or "no output"
    if re.search(r"(?i)remote name could not be resolved|No such host is known", msg):
        msg += (" (the VM can't look up internet names: check its network card and DNS server, e.g. nslookup github.com "
                "in the VM, then press 'Install the agent' again)")
    elif re.search(r"(?i)unable to connect|timed out|actively refused", msg):
        msg += " (the VM can't reach GitHub: check its internet access, then press 'Install the agent' again)"
    return msg[:500]


def install_one(cust, host, vmid, pip, user, fix="deploy-agent", join=None):
    """Install (or update: fix="update-agent") the agent in one VM. Returns a one-line result; raises PU.PveError /
    A.ActionError."""
    import agent_update
    import discovery
    c = PU._conf_or_fail(cust, host)
    url, sha, ver = agent_update._direct()        # fresh each time: the download link lasts about 5 minutes
    extra = (" " + " ".join(join)) if join else ""      # (hub url, pin, customer, token): join the job channel (script 7)
    out = PU._ssh(c, f"vm-agent {vmid} {pip} {sha} {ver} {url}{extra}", 1100)
    if "\nEND" not in out:
        raise PU.PveError("The host stopped answering part-way through.")
    r = parse(out)
    if r["still_running"]:
        raise PU.PveError("The installer was still running after 15 minutes. Check the VM, then press 'Install the agent' again.")
    if not r["ok"]:
        raise PU.PveError("The installer failed inside the VM: " + explain(r["log"]))
    name = r["name"]
    if not discovery.NAME_RE.match(name or ""):
        raise PU.PveError(f"Agent installed, but the VM's computer name ({name or 'unknown'}) can't be used as a machine name.")
    ip = _pick_ip(cust, r["ips"])
    role = "server" if "server" in r["os"].lower() else "workstation"
    if name in monitored_names(cust):
        after = "It was already on the hub under that name."
    elif not ip:
        raise PU.PveError(f"Agent installed on {name}, but the guest agent reported no usable IPv4 address, so the hub "
                          f"couldn't add it. On the site's Prometheus: sh site/add-machine.sh windows {name} <its IP> {role}")
    else:
        def add(s):
            s.setdefault("added", {})[name] = {"job": "windows", "address": ip, "role": role, "ip": ip, "at": time.time(),
                                              "by": user, "via": f"proxmox {host} VM {vmid}"}
            s.get("removed", {}).pop(name, None)
            s.get("uninstalled", {}).pop(name, None)
        discovery._upd(cust, add)
        after = discovery._after_add(cust, name, ip, "windows", role)
    A.audit({"customer": cust, "machine": name, "action": "fix", "fix": fix, "stage": "done", "user": user,
             "result": f"via Proxmox {host} VM {vmid} (QEMU guest agent), {r['os'] or 'Windows'}, {ip or 'no address'}"})
    if fix == "update-agent":
        return name, (f"{name}: agent updated to {ver} through Proxmox {host} (VM {vmid})."
                      + (" It has joined the job channel (approve it on this card if asked)." if join else ""))
    return name, f"{name}: agent {ver} installed. {after}"


def install(cust, host, ids, pip, user):
    """Start installing in the given VMs ("all" = every candidate), one at a time in the background."""
    c = PU._conf_or_fail(cust, host)
    if int(PU.results(cust, host).get("script") or c.get("script") or 0) < 4:
        m = re.match(r"TITT (\d+)", PU._ssh(c, "hello", 60))     # pasted again since the last check?
        if m and int(m.group(1)) >= 4:
            PU._edit_results(PU.hkey(cust, host), lambda r: r.__setitem__("script", int(m.group(1))))
    if int(PU.results(cust, host).get("script") or c.get("script") or 0) < 4:
        raise PU.PveError(f"Update the script on {host} first (the 'update the script on the host' paste below the table): "
                          "the agent install needs version 4.")
    pip = (pip or "").strip()
    if not _valid_ip(pip):
        raise PU.PveError("Enter the site Prometheus address (the container that collects this site's data, e.g. 10.0.80.20).")
    cand = candidates(cust, host)
    want = cand if ids == "all" else [i for i in str(ids).split(",") if i]
    if not want:
        raise PU.PveError("No running Windows VM without the agent answers through the QEMU guest agent.")
    if not set(want) <= set(cand):
        raise PU.PveError("That VM isn't one the hub can install on (stopped, no guest agent, or already has the agent).")
    import agent_update
    agent_update._direct()            # fail now, on the page, if GitHub isn't set up
    k = PU.hkey(cust, host)
    with _lock:
        if k in _busy:
            raise PU.PveError("The hub is already installing the agent on this host's VMs.")
        _busy.add(k)
    _save_prom_ip(cust, pip)
    for i in want:
        _set(cust, host, i, state="queued", msg="", user=user)

    def run():
        try:
            for i in want:
                _set(cust, host, i, state="running", msg="")
                try:
                    name, msg = install_one(cust, host, i, pip, user)
                    _set(cust, host, i, state="done", msg=msg, name=name)
                except Exception as e:
                    log.warning("agent in VM %s on %s: %s", i, host, e)
                    _set(cust, host, i, state="failed", msg=str(e)[:500])
                    A.audit({"customer": cust, "machine": f"{host} VM {i}", "action": "fix", "fix": "deploy-agent",
                             "stage": "failed", "user": user, "result": str(e)[:300]})
        finally:
            with _lock:
                _busy.discard(k)
    threading.Thread(target=run, daemon=True, name=f"vm-agent-{host}").start()
    n = len(want)
    return (f"Installing the agent in {n} Windows VM{'s' if n != 1 else ''} on {host}, one at a time (a few minutes each). "
            "This card shows the progress; refresh to update it.")


# ------------------------------------------------------------------ updates (hub 2.71.0)
# A VM the hub put the agent in through the guest agent usually has WinRM off, and a workgroup VM has no domain account,
# so "Update all agents" couldn't reach it ("port 5985 ... Max retries exceeded"). The same host route updates it:
# Install-Monitoring.ps1 over an existing agent is an upgrade, and keeps its job channel set-up if it has one.
def has_hosts(cust):
    """True when a Proxmox host of this customer is set up on the hub (checked before any slower address lookup)."""
    return any(k.split("|", 1)[0] == cust for k in PU._load(PU.CONF))


def find_vm(cust, machine, ip=""):
    """(host, vmid) of the running Windows VM on one of the customer's Proxmox hosts (script 4+) whose computer name, or
    address, is this machine's; None if it isn't one."""
    name = (machine or "").split(":")[0].upper()
    hit = None
    for k, c in PU._load(PU.CONF).items():
        cu, host = k.split("|", 1)
        if cu != cust:
            continue
        r = PU.results(cust, host)
        if int(r.get("script") or c.get("script") or 0) < 4:
            continue
        for i, v in (r.get("vms") or {}).items():
            # hub 2.78.2: not the cached running/stopped state: the VM list is refreshed every 6 hours, so a VM started
            # since then was skipped. The host checks the guest agent answers before it runs anything.
            if not PU.is_windows(v.get("os")):
                continue
            if (v.get("host") or "").upper() == name:
                return host, i
            if ip and ip in (v.get("ips") or []) and not hit:
                hit = (host, i)
    return hit


JOIN_VER = 7     # host script version whose vm-agent can also join the job channel


def _join_ready(cust, host):
    """True once the host's script can join VMs to the job channel; updates the script (6+) when it's older."""
    c = PU._conf_or_fail(cust, host)
    if int(PU.results(cust, host).get("script") or c.get("script") or 0) < JOIN_VER:
        try:
            PU.self_update(cust, host)
        except Exception as e:
            log.warning("host script update on %s: %s", host, e)
    return int(PU.results(cust, host).get("script") or c.get("script") or 0) >= JOIN_VER


def why_not(cust, machine):
    """Why find_vm didn't match this machine to a VM, in a few words for the result line (hub 2.71.2); "" if no
    Proxmox host is set up for this customer."""
    hosts, old, blind = [], [], []
    for k, c in PU._load(PU.CONF).items():
        cu, host = k.split("|", 1)
        if cu != cust:
            continue
        hosts.append(host)
        r = PU.results(cust, host)
        if int(r.get("script") or c.get("script") or 0) < 4:
            old.append(host)
        blind += [f"{host} VM {i}" for i, v in sorted((r.get("vms") or {}).items(), key=lambda x: int(x[0]))
                  if PU.is_windows(v.get("os")) and v.get("status") == "running" and not v.get("host")]
    if not hosts:
        return ""
    name, ip = (machine or "").split(":")[0].upper(), ""
    try:
        ip = A.machine_ip(cust, machine)
    except Exception:
        pass
    for k, c in PU._load(PU.CONF).items():          # hub 2.78.2: a VM that matches but isn't set up as Windows
        cu, host = k.split("|", 1)
        if cu != cust:
            continue
        for i, v in (PU.results(cust, host).get("vms") or {}).items():
            if ((v.get("host") or "").upper() == name or (ip and ip in (v.get("ips") or []))) and not PU.is_windows(v.get("os")):
                return (f"{host} VM {i} looks like it, but Proxmox has its OS type as '{v.get('os') or '?'}', not Windows. "
                        "Set Options > OS Type to the Windows version, then press Check now on the host's card")
    if blind:
        return ("no Proxmox VM answered to that name. These running Windows VMs don't report their computer name, so "
                f"the hub can't tell which is which: {', '.join(blind[:6])}. Install the QEMU guest agent in them and "
                "tick the VM's Options > QEMU Guest Agent")
    if old:
        return f"no Proxmox VM answered to that name ({', '.join(old)} runs an old TITT script: paste it again)"
    ages = []
    for h in hosts:
        at = PU.results(cust, h).get("at") or 0
        ages.append(f"{h} {int((time.time() - at) // 3600)}h ago" if at else f"{h} never")
    return (f"no Windows VM with that name or address on {', '.join(hosts)} (VM lists last read: {', '.join(ages)}; "
            "press Check now on a host's card to refresh it). If it's on another host, set that host up on the hub")


def update(cust, vms, user, join=None, on_done=None):
    """Update the agent in these VMs through their Proxmox hosts, in the background, one at a time per host.
    vms = [(machine, host, vmid)]. join = (hub url, pin, customer, token) also puts them on the job channel (hub 2.71.2).
    on_done(machine, ok, msg) is called after each one. Returns {machine: one-line result}."""
    pip, _ = prom_ip(cust)
    out = {}
    if join:
        ready = {}
        for m, host, i in vms:
            if host not in ready:
                ready[host] = _join_ready(cust, host)
        late = [(m, h, i) for m, h, i in vms if not ready[h]]
        for m, h, _ in late:
            out[m] = (f"{m}: is a VM on {h}, but that host runs an old TITT script that can't join VMs to the job channel. "
                      "Paste the host script again from the host's card (Overview), then try again.")
        vms = [v for v in vms if v not in late]
        if not vms:
            return out
    if not _valid_ip(pip):
        return {m: (f"{m}: is a Proxmox VM, but the hub doesn't know this site's Prometheus address yet. Install the agent "
                    f"in a VM once from the host's card (Overview), which saves it.") for m, _, _ in vms}
    try:
        import agent_update
        agent_update._direct()            # fail now, on the page, if GitHub isn't set up
    except A.ActionError as e:
        return {m: f"{m}: {e}" for m, _, _ in vms}
    by_host = {}
    for m, host, i in vms:
        by_host.setdefault(host, []).append((m, i))
    for host, items in by_host.items():
        k = PU.hkey(cust, host)
        with _lock:
            if k in _busy:
                out.update({m: f"{m}: skipped (the hub is already installing the agent in {host}'s VMs; try again shortly)"
                            for m, _ in items})
                continue
            _busy.add(k)
        for m, i in items:
            _set(cust, host, i, state="queued", msg="", user=user, update=True)
            out[m] = f"{m}: started through Proxmox {host} (WinRM is off there)"
            if join:
                out[m] = f"{m}: setting up through Proxmox {host} (WinRM is off there)"

        def run(host=host, items=items, k=k):
            try:
                for m, i in items:
                    _set(cust, host, i, state="running", msg="")
                    try:
                        name, msg = install_one(cust, host, i, pip, user, fix="update-agent", join=join)
                        _set(cust, host, i, state="done", msg=msg, name=name)
                        if on_done:
                            on_done(m, True, msg)
                    except Exception as e:
                        if on_done:
                            on_done(m, False, str(e))
                        log.warning("agent update in VM %s on %s: %s", i, host, e)
                        _set(cust, host, i, state="failed", msg=str(e)[:500])
                        A.audit({"customer": cust, "machine": m, "action": "fix", "fix": "update-agent", "stage": "failed",
                                 "user": user, "result": f"via Proxmox {host} VM {i}: {str(e)[:280]}"})
            finally:
                with _lock:
                    _busy.discard(k)
        threading.Thread(target=run, daemon=True, name=f"vm-agent-update-{host}").start()
    return out


# ------------------------------------------------------------------ page bits
def cell(cust, host, vmid, csrf, script_ok, vm):
    """What the guests table shows next to a Windows VM without the agent. vm = the host's VM line (parse_vms)."""
    from common import esc
    s = status(cust, host).get(vmid)
    if s and s.get("state") in ("queued", "running"):
        return f"<span class='badge warn'>agent: {'installing' if s['state'] == 'running' else 'queued'}...</span>"
    if s and s.get("state") == "failed" and time.time() - s.get("at", 0) < 7 * 86400:
        return f"<span class='badge bad' title='{esc(s.get('msg', ''))}'>agent install failed</span>"
    if s and s.get("state") == "done" and time.time() - s.get("at", 0) < WAIT:
        return f"<span class='badge ok' title='{esc(s.get('msg', ''))}'>agent installed, waiting for its first data</span>"
    if not script_ok or vm.get("status") != "running":
        return ""
    if not vm.get("host"):
        return ("<span class=muted title='Install the virtio guest tools in the VM (they include the QEMU guest agent) and tick "
                "Proxmox &gt; the VM &gt; Options &gt; QEMU Guest Agent, then restart the VM. The hub can then install the agent "
                "for you.'>needs the QEMU guest agent for one-click install</span>")
    return "<span class=muted>one-click install below</span>"


def form(cust, host, csrf, n, hidden):
    """'Install the agent on all N Windows VMs' with the site Prometheus address."""
    from common import esc
    if not n:
        return ""
    ip, saved = prom_ip(cust)
    conf = (f"Install the monitoring agent inside {n} Windows VM(s) on {host}? Each VM downloads it from GitHub and "
            "lets the site Prometheus in on port 9182.")
    field = (f"<input type=hidden name=pip value='{esc(ip)}'>" if saved else
             f"<label class=fl title='The container or machine that collects this site&#39;s data (where the site kit runs). "
             f"The agent opens port 9182 to this address only.'>Site Prometheus address"
             f"<input name=pip value='{esc(ip)}' placeholder='e.g. 10.0.80.20' size=14 required></label> ")
    return (f"<form class=f method=post action=/actions/pve-updates style='margin-top:8px' "
            f"onsubmit=\"return confirm({esc(json.dumps(conf))})\">{hidden}<input type=hidden name=op value=vm-agent>"
            f"<input type=hidden name=ids value=all>{field}<button>Install the agent in {n} Windows VM{'s' if n != 1 else ''}</button></form>"
            + (f"<p class=muted style='margin:2px 0 0'>Reports to the site Prometheus at {esc(ip)}.</p>" if saved else ""))


def recent(cust, host):
    """Results of the last installs on this host (the last day), for under the table."""
    from common import esc
    rows = [(i, s) for i, s in status(cust, host).items() if time.time() - s.get("at", 0) < 86400 and s.get("state") in ("done", "failed")]
    if not rows:
        return ""
    return ("<details><summary>Agent installs in VMs, last 24 hours</summary><ul>" + "".join(
        f"<li>VM {esc(i)}: <span class='badge {'ok' if s['state'] == 'done' else 'bad'}'>{esc(s['state'])}</span> "
        f"<span class=muted>{esc(s.get('msg', ''))}</span></li>" for i, s in sorted(rows, key=lambda r: int(r[0]))) + "</ul></details>")
