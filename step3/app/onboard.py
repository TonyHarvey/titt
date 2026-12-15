"""One-click customer onboarding (hub 2.27.0).

1. Settings > Customers > Add a customer (web, as alert-assistant): name, site network(s), optional service
   account. The page writes STATE_DIR/onboard/request.json (600) and onboard.path (root) runs
   `python onboard.py --root`, which:
     * gives the site the next free 10.99.0.N and a WireGuard peer on the hub (AllowedIPs = that address + the site
       networks, so the hub can reach the PCs through the site box), unless the site is on the hub's own network,
     * makes the site's Prometheus write login (bcrypt in /etc/prometheus/web-config.yml, promtool-checked),
     * adds the customer to remote.json (+ the service account password file, 640 root:alert-assistant),
     * writes a one-file site installer: STATE_DIR/onboard/<customer>-site-install.sh.
   Every file it touches is backed up first and put back if any step fails.
2. Download the installer and run it at the site, either on the customer's Proxmox host (it makes a small Debian
   container and installs inside it) or in any Debian/Ubuntu machine or Hyper-V VM. It installs Prometheus + node
   exporter, WireGuard (with NAT so the hub's WinRM reaches the PCs), the hub connection and the hub's machine list
   (discovery). It holds the site's VPN key and hub password, so the page deletes it after 24 hours.
3. Once the site reports in: Customer > Agents > Agent share and Group Policy. The hub (WinRM to the server's IP)
   makes the share, copies the agent from GitHub, records the installer path, and creates a "Monitoring agent"
   startup-script GPO linked to the domain (or an OU). PCs install the agent at their next restart, and discovery
   can deploy it to the ones that are switched on straight away.
"""
import ipaddress
import json
import logging
import os
import re
import secrets
import shutil
import subprocess
import sys
import time

STATE_DIR = os.environ.get("STATE_DIR", "/var/lib/alert-assistant")
DIR = os.path.join(STATE_DIR, "onboard")
ACCOUNT_REQUEST = os.path.join(DIR, "account-request.json")
REQUEST = os.path.join(DIR, "request.json")
SETTINGS = os.path.join(DIR, "settings.json")
WG_CONF = os.environ.get("WG_CONF", "/etc/wireguard/wg0.conf")
WG_PUB = os.environ.get("WG_PUB", "/etc/wireguard/hub.pub")
WEB_CONFIG = os.environ.get("PROM_WEB_CONFIG", "/etc/prometheus/web-config.yml")
REMOTE = os.environ.get("REMOTE_CONF", "/etc/alert-assistant/remote.json")
ETC = os.path.dirname(REMOTE)
NAME_RE = re.compile(r"^[a-z][a-z0-9-]{1,29}$")
ACCOUNT_RE = re.compile(r"^[A-Za-z0-9.-]{1,64}\\[A-Za-z0-9._$-]{1,64}$|^[A-Za-z0-9._$-]{1,64}@[A-Za-z0-9.-]{1,120}$")
ENDPOINT_RE = re.compile(r"^[A-Za-z0-9.-]{1,200}:\d{2,5}$")
INSTALLER_HOURS = 24
log = logging.getLogger("onboard")


# ------------------------------------------------------------------ shared helpers
def _read(path, default=None):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {} if default is None else default


def _write(path, data, mode=0o600):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path + ".tmp", "w") as f:
        json.dump(data, f, indent=1)
    os.chmod(path + ".tmp", mode)
    os.replace(path + ".tmp", path)


def status_path(cust):
    return os.path.join(DIR, f"{cust}.json")


def installer_path(cust):
    return os.path.join(DIR, f"{cust}-site-install.sh")


def networks(text):
    """'192.168.50.0/24, 192.168.51.0/24' -> ['192.168.50.0/24', ...] (private, /8 /16 or /24 only)."""
    out = []
    for part in re.split(r"[\s,;]+", (text or "").strip()):
        if not part:
            continue
        try:
            n = ipaddress.ip_network(part, strict=False)
        except ValueError:
            raise ValueError(f"'{part}' isn't a network like 192.168.50.0/24")
        if n.version != 4 or not n.is_private or n.prefixlen not in (8, 16, 24):
            raise ValueError(f"{part}: use a private network ending /24, /16 or /8")
        if n.overlaps(ipaddress.ip_network("10.99.0.0/24")):
            raise ValueError(f"{part} overlaps the hub's VPN range 10.99.0.0/24")
        out.append(str(n))
    if not out:
        raise ValueError("Give the site's network, like 192.168.50.0/24")
    return out[:4]


def prefix_of(net):
    n = ipaddress.ip_network(net)
    return ".".join(str(n.network_address).split(".")[:n.prefixlen // 8]) + "."


# ------------------------------------------------------------------ web side (alert-assistant)
def settings():
    return _read(SETTINGS)


def request(form, user, existing):
    """Validate the Add a customer form and hand it to the root helper. Returns a message."""
    import discovery
    name = (form.get("name") or "").strip().lower()
    if not NAME_RE.match(name) or name in ("admin", "hub", "all"):
        raise ValueError("Name: lower-case letters, digits and -, starting with a letter (2-30 characters).")
    if name in existing:
        raise ValueError(f"There's already a customer called {name}.")
    nets = networks(form.get("networks", ""))
    mode = "lan" if form.get("mode") == "lan" else "vpn"
    endpoint = (form.get("endpoint") or settings().get("endpoint") or "").strip()
    if mode == "vpn" and not ENDPOINT_RE.match(endpoint):
        raise ValueError("Hub's public address: like monitoring.example.com:51820 or 203.0.113.5:51820 "
                         "(the router forwards UDP 51820 to the hub).")
    site_ip = (form.get("site_ip") or "").strip()
    gw = (form.get("gateway") or "").strip()
    if site_ip:
        try:
            si = ipaddress.ip_interface(site_ip if "/" in site_ip else site_ip + "/" + nets[0].split("/")[1])
        except ValueError:
            raise ValueError("Site box address: like 192.168.50.21 (or leave empty for DHCP).")
        if not any(si.ip in ipaddress.ip_network(n) for n in nets):
            raise ValueError("The site box address must be inside the site network.")
        site_ip = str(si)
        if gw:
            try:
                if ipaddress.ip_address(gw) not in si.network:
                    raise ValueError
            except ValueError:
                raise ValueError("Gateway: the router's address on the site network, like 192.168.50.1.")
        else:
            raise ValueError("With a fixed site box address, also give the gateway (the router's address).")
    account = (form.get("account") or "").strip()
    pw = form.get("password") or ""
    if account and (not ACCOUNT_RE.match(account) or not pw or len(pw) > 256 or "\n" in pw):
        raise ValueError("Service account: DOMAIN\\name or name@domain, with its password (or leave both empty).")
    if os.path.exists(REQUEST):
        raise ValueError("Another customer is being added right now; try again in a minute.")
    s = settings()
    if endpoint:
        s["endpoint"] = endpoint
    _write(SETTINGS, s)
    req = {"name": name, "networks": nets, "mode": mode, "endpoint": endpoint, "site_ip": site_ip, "gateway": gw,
           "account": account, "password": pw, "token": discovery.token(name), "user": user, "at": time.time(),
           "hub_lan": _hub_lan()}
    _write(status_path(name), {"state": "queued", "at": time.time(), "by": user})
    _write(REQUEST, req)
    return f"Adding {name}: this takes about 20 seconds. Reload this page for the site installer."


LOCAL_RE = re.compile(r"^[A-Za-z0-9._$-]{1,64}$")


def account_request(form, user, existing):
    """Settings > Customers > Admin account: give an existing customer the account the hub uses for fixes (hub 2.45.1).
    remote.json and the password file are root's, so the root helper writes them."""
    import actions as A
    name = (form.get("c") or "").strip()
    if name not in existing or not NAME_RE.match(name):
        raise ValueError("Pick a customer.")
    account = (form.get("account") or "").strip()
    pw = form.get("password") or ""
    if not (ACCOUNT_RE.match(account) or LOCAL_RE.match(account)):
        raise ValueError("Account: DOMAIN\\name, name@domain, or for PCs not on a domain the local account's name.")
    if not pw or len(pw) > 256 or "\n" in pw or "\r" in pw:
        raise ValueError("Type the account's password.")
    machine = (form.get("machine") or "").strip().upper()
    if machine and not A.NAME_RE.match(machine):
        raise ValueError("Machine: its Windows name, like HOME-PC1 (or leave empty for every machine).")
    try:
        cur = A.conf(name)
    except A.ActionError:
        cur = None
    nets = networks(form.get("networks", "")) if (form.get("networks") or "").strip() or cur is None else []
    if os.path.exists(ACCOUNT_REQUEST):
        raise ValueError("Another account is being saved right now; try again in a minute.")
    _write(ACCOUNT_REQUEST, {"name": name, "machine": machine, "account": account, "password": pw, "networks": nets,
                            "user": user, "at": time.time()})
    for _ in range(30):
        time.sleep(1)
        if not os.path.exists(ACCOUNT_REQUEST):
            break
    else:
        try:
            os.remove(ACCOUNT_REQUEST)
        except OSError:
            pass
        raise RuntimeError("The hub's helper didn't pick up the change (is onboard.path enabled? systemctl status onboard.path)")
    try:
        c = A.conf(name)
    except A.ActionError:
        c = {}
    got = ({k.upper(): v for k, v in (c.get("machines") or {}).items()}.get(machine) or {}) if machine else c
    if got.get("username") != account:
        raise RuntimeError("The helper didn't save it: see journalctl -u onboard.service")
    A.audit({"customer": name, "machine": machine, "action": "admin-account", "stage": "done", "user": user, "result": account})
    return (f"Saved: the hub now uses {account} for {machine or ('every machine of ' + name)}. "
            f"Try it with a Live check on {machine or 'one of its machines'}.")


def account_remove_request(form, user, existing):
    """Settings > Customers > Admin account: forget one PC's own account (it then uses the customer's, if any)."""
    import actions as A
    name = (form.get("c") or "").strip()
    machine = (form.get("machine") or "").strip().upper()
    if name not in existing or not NAME_RE.match(name) or not re.fullmatch(r"[A-Z0-9-]{1,15}", machine):
        raise ValueError("Pick a machine.")
    if os.path.exists(ACCOUNT_REQUEST):
        raise ValueError("Another account is being saved right now; try again in a minute.")
    _write(ACCOUNT_REQUEST, {"name": name, "machine": machine, "remove": True, "user": user, "at": time.time()})
    for _ in range(30):
        time.sleep(1)
        if not os.path.exists(ACCOUNT_REQUEST):
            break
    else:
        try:
            os.remove(ACCOUNT_REQUEST)
        except OSError:
            pass
        raise RuntimeError("The hub's helper didn't pick up the change (is onboard.path enabled? systemctl status onboard.path)")
    try:
        c = A.conf(name)
    except A.ActionError:
        c = {}
    if machine in {k.upper() for k in (c.get("machines") or {})}:
        raise RuntimeError("The helper didn't remove it: see journalctl -u onboard.service")
    A.audit({"customer": name, "machine": machine, "action": "admin-account", "stage": "done", "user": user, "result": "removed"})
    return (f"Removed {machine}'s own account." + (f" It now uses the account for every machine of {name}." if c.get("username")
                                                  else " The hub can't run fixes on it until it has an account again."))


def _root_account_remove(d):
    name, machine = d.get("name", ""), (d.get("machine") or "").upper()
    if not NAME_RE.match(name) or not re.fullmatch(r"[A-Z0-9-]{1,15}", machine):
        return
    remote = _read(REMOTE)
    entry = remote.get(name)
    if not entry or not entry.get("machines"):
        return
    gone = [v for k, v in entry["machines"].items() if k.upper() == machine]
    entry["machines"] = {k: v for k, v in entry["machines"].items() if k.upper() != machine}
    if not entry["machines"]:
        entry.pop("machines")
    shutil.copy2(REMOTE, REMOTE + ".bak")
    tmp = REMOTE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(remote, f, indent=2)
    st = os.stat(REMOTE)
    os.chmod(tmp, st.st_mode & 0o777)
    os.chown(tmp, st.st_uid, st.st_gid)
    os.replace(tmp, REMOTE)
    for v in gone:     # only the hub's own password files for this machine
        pf = v.get("password_file", "")
        if pf == os.path.join(ETC, f"{name}-{machine.lower()}-winrm.pass"):
            try:
                os.remove(pf)
            except OSError:
                pass


def root_account():
    """Root side of account_request: write the password file and the remote.json entry."""
    if not os.path.exists(ACCOUNT_REQUEST):
        return
    d = _read(ACCOUNT_REQUEST)
    os.remove(ACCOUNT_REQUEST)
    if d.get("remove"):
        return _root_account_remove(d)
    name, account, pw = d.get("name", ""), d.get("account", ""), d.get("password", "")
    machine = (d.get("machine") or "").upper()
    if not NAME_RE.match(name) or not (ACCOUNT_RE.match(account) or LOCAL_RE.match(account)):
        return
    if machine and not re.fullmatch(r"[A-Z0-9-]{1,15}", machine):
        return
    if not pw or len(pw) > 256 or "\n" in pw or "\r" in pw:
        return
    try:
        nets = networks(", ".join(d.get("networks") or [])) if d.get("networks") else []
    except ValueError:
        return
    remote = _read(REMOTE)
    if name not in remote and not nets:
        return
    passfile = os.path.join(ETC, f"{name}-{machine.lower()}-winrm.pass" if machine else f"{name}-winrm.pass")
    if os.path.exists(REMOTE):
        shutil.copy2(REMOTE, REMOTE + ".bak")
    with open(passfile + ".tmp", "w") as f:
        f.write(pw + "\n")
    os.chmod(passfile + ".tmp", 0o640)
    try:
        shutil.chown(passfile + ".tmp", "root", "alert-assistant")
    except (LookupError, OSError):
        pass
    os.replace(passfile + ".tmp", passfile)
    entry = remote.get(name) or {"exclude": [], "never_together": []}
    if machine:
        ms = {k: v for k, v in (entry.get("machines") or {}).items() if k.upper() != machine}
        ms[machine] = {"username": account, "password_file": passfile}
        entry["machines"] = ms
    else:
        entry.update(username=account, password_file=passfile)
    if nets:
        entry["subnet_prefix"] = sorted(set(entry.get("subnet_prefix", [])) | {prefix_of(n) for n in nets})
    remote[name] = entry
    tmp = REMOTE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(remote, f, indent=2)
    if os.path.exists(REMOTE):
        st = os.stat(REMOTE)
        os.chmod(tmp, st.st_mode & 0o777)
        os.chown(tmp, st.st_uid, st.st_gid)
    else:
        os.chmod(tmp, 0o640)
        try:
            shutil.chown(tmp, "root", "alert-assistant")
        except (LookupError, OSError):
            pass
    os.replace(tmp, REMOTE)


def _hub_lan():
    try:
        out = subprocess.run(["hostname", "-I"], capture_output=True, text=True, timeout=5).stdout.split()
        return next((ip for ip in out if re.fullmatch(r"[\d.]+", ip) and not ip.startswith("10.99.")), "")
    except Exception:
        return ""


def status(cust):
    st = _read(status_path(cust))
    p = installer_path(cust)
    if os.path.exists(p) and time.time() - os.path.getmtime(p) > INSTALLER_HOURS * 3600:
        try:
            os.remove(p)
        except OSError:
            pass
    st["installer"] = os.path.exists(p)
    return st


def all_status():
    out = {}
    try:
        names = os.listdir(DIR)
    except OSError:
        return out
    for n in names:
        if n.endswith(".json") and n not in ("settings.json", "request.json"):
            out[n[:-5]] = status(n[:-5])
    return out


def installer(cust):
    if not NAME_RE.match(cust or ""):
        return None
    try:
        with open(installer_path(cust), "rb") as f:
            return f.read()
    except OSError:
        return None


def delete_installer(cust):
    try:
        os.remove(installer_path(cust))
    except OSError:
        pass


# ------------------------------------------------------------------ root side
def _backup(paths):
    saved = {}
    for p in paths:
        saved[p] = open(p, "rb").read() if os.path.exists(p) else None
    return saved


def _restore(saved):
    for p, data in saved.items():
        try:
            if data is None:
                if os.path.exists(p):
                    os.remove(p)
            else:
                with open(p, "wb") as f:
                    f.write(data)
        except OSError:
            log.exception("couldn't restore %s", p)


def _run(cmd, inp=None):
    r = subprocess.run(cmd, input=inp, capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd[:2])} failed: {(r.stderr or r.stdout).strip()[:300]}")
    return r.stdout.strip()


def next_vpn_ip(conf_text):
    used = {int(m) for m in re.findall(r"10\.99\.0\.(\d+)/32", conf_text)}
    for n in range(11, 251):
        if n not in used:
            return f"10.99.0.{n}"
    raise RuntimeError("no free VPN addresses left")


def _bcrypt(name, pw):
    if not shutil.which("htpasswd"):
        _run(["apt-get", "install", "-y", "-qq", "apache2-utils"])
    return _run(["htpasswd", "-nbBC", "12", name, pw]).split(":", 1)[1]


def _promtool():
    for p in ("promtool", "/usr/local/bin/promtool", "/usr/bin/promtool"):
        if shutil.which(p) or os.path.exists(p):
            return shutil.which(p) or p
    return None


def _owner(path, user="alert-assistant"):
    try:
        shutil.chown(path, user, user)
    except (LookupError, OSError):
        pass


def root_notify():
    """Root side of Settings > Hub upkeep > Email and phone alerts (hub 2.49.0): copy the email settings into
    Alertmanager's fallback 'email' receiver (used only when the alert assistant itself is down) and reload it."""
    import notify_settings as N
    req = N.REQUEST
    if not os.path.exists(req):
        return
    d = _read(req)
    st = {"ok": False, "at": time.time()}
    try:
        st.update(_am_email(d, N.AM_CONF))
    except Exception as e:
        st["error"] = f"{type(e).__name__}: {e}"
        logging.exception("Alertmanager email update failed")
    _write(N.AM_STATUS, st, 0o644)
    _owner(N.AM_STATUS)
    os.remove(req)       # last: the page waits for the request to go, then reads the status


def _am_email(d, conf):
    host, port, user = str(d.get("SMTP_HOST", "")), str(d.get("SMTP_PORT", "")), str(d.get("SMTP_USER", ""))
    to, frm, pw = str(d.get("MAIL_TO", "")), str(d.get("MAIL_FROM") or user), str(d.get("SMTP_PASS", ""))
    if not re.fullmatch(r"[A-Za-z0-9.-]{1,200}", host) or not port.isdigit():
        return {"error": "bad mail server"}
    for v in (to, frm, user, pw):
        if "\n" in v or "\r" in v or len(v) > 400:
            return {"error": "bad value"}
    with open(conf) as f:
        old = f.read()
    vals = {"to": to, "from": frm, "smarthost": f"{host}:{port}", "auth_username": user, "auth_password": pw}
    # only inside the email receiver's email_configs block
    m = re.search(r"(?ms)^(\s*)- name: email\s*\n(.*?)(?=^\1- name: |\Z|^\S)", old)
    if not m:
        return {"error": "no 'email' receiver in alertmanager.yml"}
    block = m.group(2)
    for k, v in vals.items():
        block, n = re.subn(rf"(?m)^(\s*(?:- )?){k}:.*$", lambda mm: f"{mm.group(1)}{k}: {json.dumps(v)}", block, count=1)
        if not n:
            return {"error": f"no {k}: line in the email receiver"}
    new = old[:m.start(2)] + block + old[m.end(2):]
    if new == old:
        return {"ok": True}
    shutil.copy2(conf, conf + ".bak")
    st = os.stat(conf)
    tmp = conf + ".tmp"
    with open(tmp, "w") as f:
        f.write(new)
    os.chmod(tmp, st.st_mode & 0o777)
    os.chown(tmp, st.st_uid, st.st_gid)
    tool = shutil.which("amtool") or ("/usr/bin/amtool" if os.path.exists("/usr/bin/amtool") else "")
    if tool:
        r = subprocess.run([tool, "check-config", tmp], capture_output=True, text=True, timeout=30)
        if r.returncode:
            os.remove(tmp)
            return {"error": "amtool refused the new file, nothing changed: " + (r.stdout + r.stderr).strip()[-300:]}
    os.replace(tmp, conf)
    import urllib.request
    try:
        urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:9093/-/reload", data=b"", method="POST"), timeout=15).read()
    except Exception as e:
        return {"ok": True, "error": f"saved, but Alertmanager didn't reload ({e}); it picks it up at its next restart"}
    return {"ok": True}


def root_main():
    if not os.path.exists(REQUEST):
        return 0
    req = _read(REQUEST)
    os.remove(REQUEST)
    name = req.get("name", "")
    if not NAME_RE.match(name):
        return 1
    st = {"state": "working", "at": time.time(), "by": req.get("user")}
    _write(status_path(name), st, 0o644)
    _owner(status_path(name))
    passfile = os.path.join(ETC, f"{name}-winrm.pass")
    saved = _backup([WG_CONF, WEB_CONFIG, REMOTE, passfile])
    steps = []
    try:
        remote = _read(REMOTE)
        if name in remote:
            raise RuntimeError(f"{name} is already in remote.json")
        # 1. Prometheus write login
        pw = secrets.token_urlsafe(24)
        with open(WEB_CONFIG) as f:
            wc = f.read()
        if re.search(rf"^\s+{re.escape(name)}:", wc, re.M):
            raise RuntimeError(f"{name} already has a hub login")
        with open(WEB_CONFIG, "a") as f:
            f.write(("" if wc.endswith("\n") else "\n") + f"  {name}: {_bcrypt(name, pw)}\n")
        tool = _promtool()
        if tool:
            _run([tool, "check", "web-config", WEB_CONFIG])
        steps.append("hub login made")
        # 2. WireGuard peer
        vpn_ip = key = hub_pub = ""
        if req.get("mode") == "vpn":
            with open(WG_CONF) as f:
                conf = f.read()
            vpn_ip = next_vpn_ip(conf)
            key = _run(["wg", "genkey"])
            pub = _run(["wg", "pubkey"], key + "\n")
            with open(WG_PUB) as f:
                hub_pub = f.read().strip()
            allowed = ", ".join([f"{vpn_ip}/32"] + req["networks"])
            with open(WG_CONF, "a") as f:
                f.write(f"\n[Peer]\n# customer: {name}\nPublicKey = {pub}\nAllowedIPs = {allowed}\n")
            _run(["wg", "set", "wg0", "peer", pub, "allowed-ips", allowed.replace(" ", "")])
            for n in req["networks"]:
                subprocess.run(["ip", "route", "replace", n, "dev", "wg0"], capture_output=True)
            steps.append(f"VPN address {vpn_ip}")
        # 3. remote.json (+ service account)
        entry = {"subnet_prefix": [prefix_of(n) for n in req["networks"]], "exclude": [], "never_together": []}
        if req.get("account"):
            with open(passfile, "w") as f:
                f.write(req["password"] + "\n")
            os.chmod(passfile, 0o640)
            try:
                shutil.chown(passfile, "root", "alert-assistant")
            except (LookupError, OSError):
                pass
            entry.update(username=req["account"], password_file=passfile)
        if req.get("site_ip"):
            entry["agent_args"] = f"-PrometheusIP {req['site_ip'].split('/')[0]} -EnableRemoteUpdates"
        remote[name] = entry
        tmp = REMOTE + ".tmp"
        with open(tmp, "w") as f:
            json.dump(remote, f, indent=2)
        os.chmod(tmp, os.stat(REMOTE).st_mode & 0o777 if os.path.exists(REMOTE) else 0o640)
        if os.path.exists(REMOTE):
            s = os.stat(REMOTE)
            os.chown(tmp, s.st_uid, s.st_gid)
        os.replace(tmp, REMOTE)
        steps.append("added to remote.json")
        # 4. the site installer
        hub_addr = "10.99.0.1" if req.get("mode") == "vpn" else req.get("hub_lan", "")
        script = site_script(name, req, hub_addr, pw, vpn_ip, key, hub_pub)
        p = installer_path(name)
        with open(p, "w") as f:
            f.write(script)
        os.chmod(p, 0o600)
        _owner(p)
        subprocess.run(["systemctl", "restart", "prometheus"], capture_output=True)
        st.update(state="ready", steps=steps, vpn_ip=vpn_ip, mode=req.get("mode"), networks=req["networks"],
                  site_ip=req.get("site_ip", ""), done=time.time())
        log.info("onboarded %s: %s", name, "; ".join(steps))
    except Exception as e:
        log.exception("onboarding %s failed", name)
        _restore(saved)
        if req.get("mode") == "vpn":
            subprocess.run(["bash", "-c", "wg syncconf wg0 <(wg-quick strip wg0)"], capture_output=True)
        subprocess.run(["systemctl", "restart", "prometheus"], capture_output=True)
        st.update(state="failed", error=str(e)[:400], steps=steps)
    _write(status_path(name), st, 0o644)
    _owner(status_path(name))
    return 0 if st["state"] == "ready" else 1


def _sh(v):
    """Single-quote for sh. Values are validated already; this is belt and braces."""
    return "'" + str(v).replace("'", "'\"'\"'") + "'"


def site_script(name, req, hub_addr, pw, vpn_ip, key, hub_pub):
    vals = {"CUST": name, "MODE": req.get("mode", "vpn"), "HUB": hub_addr, "PASS": pw, "TOKEN": req["token"],
            "VPN_IP": vpn_ip, "WG_KEY": key, "HUB_PUB": hub_pub, "ENDPOINT": req.get("endpoint", ""),
            "NETS": " ".join(req["networks"]), "SITE_IP": req.get("site_ip", ""), "GATEWAY": req.get("gateway", ""),
            "MADE": time.strftime("%d %b %Y %H:%M")}
    head = "\n".join(f"{k}={_sh(v)}" for k, v in vals.items())
    return SITE_TEMPLATE.replace("__VALUES__", head)


SITE_TEMPLATE = r"""#!/bin/bash
# Monitoring site installer, made by the hub. It holds this site's VPN key and hub password: delete it after use.
#
#   On the customer's PROXMOX host:   bash site-install.sh        (makes a small Debian container and installs in it)
#   On a Debian/Ubuntu machine or VM: bash site-install.sh        (installs here)
set -euo pipefail
__VALUES__
[ "$(id -u)" = 0 ] || { echo "Run as root"; exit 1; }
say() { printf '>> %s\n' "$*"; }
die() { printf '!! %s\n' "$*"; exit 1; }

# ---------------------------------------------------------------- on a Proxmox host: make the container first
if command -v pct >/dev/null 2>&1 && [ "${1:-}" != "--inside" ]; then
  say "Proxmox host: making a Debian container for $CUST's monitoring"
  ID=$(pvesh get /cluster/nextid)
  pveam update >/dev/null || true
  T=$(pveam available --section system | awk '{print $2}' | grep -E '^debian-1[2-9]-standard' | sort -V | tail -1)
  [ -n "$T" ] || die "No Debian template offered by pveam"
  TS=$(pvesm status --content vztmpl | awk 'NR>1 && $3=="active" {print $1; exit}')
  RS=$(pvesm status --content rootdir | awk 'NR>1 && $3=="active" {print $1; exit}')
  [ -n "$TS" ] && [ -n "$RS" ] || die "Couldn't find storage for templates/containers (pvesm status)"
  pveam list "$TS" | grep -q "$T" || pveam download "$TS" "$T" >/dev/null
  BR=$(ip -o link show | awk -F': ' '{print $2}' | grep -E '^vmbr[0-9]+$' | head -1)
  if [ -n "$SITE_IP" ]; then NET="name=eth0,bridge=$BR,ip=$SITE_IP,gw=$GATEWAY"; else NET="name=eth0,bridge=$BR,ip=dhcp"; fi
  pct create "$ID" "$TS:vztmpl/$T" --hostname "monitoring-$CUST" --cores 2 --memory 1536 --swap 512 \
    --rootfs "$RS:16" --net0 "$NET" --unprivileged 1 --features nesting=1 --onboot 1 --start 1 \
    --description "Monitoring for $CUST (Prometheus + VPN to the hub). Made by the hub's site installer." >/dev/null
  say "Container $ID made; waiting for its network"
  for i in $(seq 1 30); do pct exec "$ID" -- sh -c 'getent hosts deb.debian.org' >/dev/null 2>&1 && break; sleep 2; done
  pct push "$ID" "$0" /root/site-install.sh --perms 700
  pct exec "$ID" -- bash /root/site-install.sh --inside
  pct exec "$ID" -- rm -f /root/site-install.sh
  say "All done in container $ID. Delete this file now: rm -f $0"
  exit 0
fi

# ---------------------------------------------------------------- inside: Debian/Ubuntu
. /etc/os-release
case "${ID:-}${ID_LIKE:-}" in *debian*|*ubuntu*) ;; *) die "This needs Debian or Ubuntu";; esac
export DEBIAN_FRONTEND=noninteractive
say "Installing Prometheus and node exporter"
apt-get update -qq
PKGS="prometheus prometheus-node-exporter curl ca-certificates"
[ "$MODE" = vpn ] && PKGS="$PKGS wireguard-tools nftables iproute2"
apt-get install -y -qq $PKGS >/dev/null

if [ "$MODE" = vpn ]; then
  say "Setting up the VPN to the hub ($VPN_IP)"
  umask 077
  cat > /etc/wireguard/wg0.conf <<WG
[Interface]
Address = $VPN_IP/32
PrivateKey = $WG_KEY
# Let the hub reach this site's PCs (WinRM, probes) through this box
PostUp = sysctl -qw net.ipv4.ip_forward=1; nft -f /etc/wireguard/hubnat.nft
PreDown = nft delete table ip hubnat || true

[Peer]
PublicKey = $HUB_PUB
Endpoint = $ENDPOINT
AllowedIPs = 10.99.0.1/32
PersistentKeepalive = 25
WG
  cat > /etc/wireguard/hubnat.nft <<'NFT'
table ip hubnat {
  chain post {
    type nat hook postrouting priority 100;
    ip saddr 10.99.0.1 oifname != "wg0" masquerade
  }
}
NFT
  umask 022
  systemctl enable --now wg-quick@wg0 >/dev/null 2>&1 || { journalctl -u wg-quick@wg0 -n 20 --no-pager; die "VPN didn't start"; }
  ok=0; for i in $(seq 1 15); do ping -c1 -W2 10.99.0.1 >/dev/null 2>&1 && { ok=1; break; }; sleep 2; done
  [ $ok = 1 ] && say "VPN up: the hub answers" || say "The hub doesn't answer over the VPN yet. Check that the hub's router forwards UDP ${ENDPOINT##*:} to the hub."
fi

say "Configuring Prometheus"
P=/etc/prometheus
mkdir -p $P/targets $P/targets-linux
[ -f $P/prometheus.yml ] && cp $P/prometheus.yml "$P/prometheus.yml.before-site-install"
umask 077; printf '%s\n' "$PASS" > $P/hub_password; printf '%s\n' "$TOKEN" > $P/hub_list_token; umask 022
chown prometheus:prometheus $P/hub_password $P/hub_list_token; chmod 600 $P/hub_password $P/hub_list_token
cat > $P/targets-linux/monitoring-box.yml <<T
- targets: ["127.0.0.1:9100"]
  labels:
    name: monitoring-$CUST
    role: linux
T
relabel='    relabel_configs:
      - source_labels: [__address__]
        regex: "([^:]+):\\d+"
        target_label: instance
        replacement: "$1"
      - source_labels: [name]
        regex: "(.+)"
        target_label: instance
        replacement: "$1"'
cat > $P/prometheus.yml <<Y
# Written by the hub's site installer for $CUST ($MADE). Machines added on the hub arrive through http_sd;
# machines can also be listed by hand in $P/targets/*.yml (Windows) and $P/targets-linux/*.yml (Linux).
global:
  scrape_interval: 30s
  evaluation_interval: 30s
  external_labels:
    customer: "$CUST"
remote_write:
  - url: "http://$HUB:9090/api/v1/write"
    basic_auth:
      username: "$CUST"
      password_file: $P/hub_password
    queue_config:
      max_samples_per_send: 2000
scrape_configs:
  - job_name: "prometheus"
    static_configs:
      - targets: ["127.0.0.1:9090"]
  - job_name: "windows"
    file_sd_configs:
      - files: ["$P/targets/*.yml"]
    http_sd_configs:
      - url: "http://$HUB:8080/sd/$CUST/windows"
        refresh_interval: 5m
        authorization:
          type: Bearer
          credentials_file: $P/hub_list_token
$relabel
  - job_name: "linux"
    file_sd_configs:
      - files: ["$P/targets-linux/*.yml"]
    http_sd_configs:
      - url: "http://$HUB:8080/sd/$CUST/linux"
        refresh_interval: 5m
        authorization:
          type: Bearer
          credentials_file: $P/hub_list_token
$relabel
Y
chown -R prometheus:prometheus $P/targets $P/targets-linux
# Keep the local database small: the hub holds the history (a full disk stopped BWL's data once)
if [ -f /etc/default/prometheus ]; then
  grep -q 'retention.size' /etc/default/prometheus || sed -i 's|^ARGS="|ARGS="--storage.tsdb.retention.time=15d --storage.tsdb.retention.size=3GB |' /etc/default/prometheus
fi
promtool check config $P/prometheus.yml >/dev/null || die "promtool rejected the config (old one kept in $P/prometheus.yml.before-site-install)"
systemctl enable prometheus prometheus-node-exporter >/dev/null 2>&1
systemctl restart prometheus prometheus-node-exporter
say "Waiting for the hub to receive data"
sleep 25
code=$(curl -s -o /dev/null -w '%{http_code}' -m 10 -u "$CUST:$PASS" "http://$HUB:9090/api/v1/status/buildinfo" || true)
case "$code" in
  200) say "Hub login works. $CUST shows on the hub within a couple of minutes." ;;
  401) say "The hub refused the login (was the customer removed and added again?)" ;;
  *)   say "Can't reach the hub at http://$HUB:9090 (got '$code'). Data is kept and sent once it can." ;;
esac
MYIP=$(hostname -I | awk '{print $1}')
cat <<NEXT

>> Next, on the hub: Customer > $CUST > Agents > "Agent share and Group Policy".
   That puts the agent on every Windows PC (at their next restart), using this box's address: $MYIP
   $( [ -z "$SITE_IP" ] && echo "This box got its address from DHCP: reserve $MYIP for it in the router so it never changes." )
>> Delete this installer file now (it holds the site's VPN key and hub password).
NEXT
"""


# ------------------------------------------------------------------ step 3: agent share + Group Policy (web side)
GPO_SCRIPT = r"""$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory, GroupPolicy
$name = 'Monitoring agent'; $cmd = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
$args0 = __ARGS__; $target = __OU__
$dom = Get-ADDomain
$pdc = $dom.PDCEmulator
if (-not $target) { $target = $dom.DistinguishedName }
$g = Get-GPO -Name $name -Server $pdc -ErrorAction SilentlyContinue
$made = $false
if (-not $g) { $g = New-GPO -Server $pdc -Name $name -Comment 'Installs the monitoring agent at startup. Made by the monitoring hub.'; $made = $true }
$id = '{' + $g.Id.ToString().ToUpper() + '}'
$gp = "\\$pdc\SYSVOL\$($dom.DNSRoot)\Policies\$id"
for ($i = 0; $i -lt 15 -and -not (Test-Path $gp); $i++) { Start-Sleep 2 }
if (-not (Test-Path $gp)) { throw "The policy's folder $gp isn't there yet. Try again in a minute." }
$sd = "$gp\Machine\Scripts\Startup"
New-Item -ItemType Directory -Force -Path $sd | Out-Null
$ini = "`r`n[Startup]`r`n0CmdLine=$cmd`r`n0Parameters=$args0`r`n"
[IO.File]::WriteAllText("$gp\Machine\Scripts\scripts.ini", $ini, [Text.Encoding]::Unicode)
$ext = '[{42B5FAAE-6536-11D2-AE5A-0000F87571E3}{40B6664F-4972-11D1-A7CA-0000F87571E3}]'
$o = Get-ADObject -Server $pdc -Identity "CN=$id,CN=Policies,CN=System,$($dom.DistinguishedName)" -Properties versionNumber, gPCMachineExtensionNames
$ver = [int]$o.versionNumber + 1
$cur = "$($o.gPCMachineExtensionNames)"
$set = @{ versionNumber = $ver }
if ($cur -notlike '*42B5FAAE-6536-11D2-AE5A-0000F87571E3*') { $set['gPCMachineExtensionNames'] = $ext + $cur }
Set-ADObject -Server $pdc -Identity $o.DistinguishedName -Replace $set
$gpt = "$gp\GPT.INI"
$txt = if (Test-Path $gpt) { Get-Content $gpt -Raw } else { "[General]`r`n" }
if ($txt -match 'Version=\d+') { $txt = $txt -replace 'Version=\d+', "Version=$ver" } else { $txt = $txt.TrimEnd() + "`r`nVersion=$ver`r`n" }
Set-Content -Path $gpt -Value $txt -Encoding ASCII
$linked = (Get-GPInheritance -Server $pdc -Target $target).GpoLinks | Where-Object DisplayName -eq $name
if (-not $linked) { New-GPLink -Server $pdc -Name $name -Target $target -LinkEnabled Yes | Out-Null }
"Group Policy '$name' $(if ($made) {'made'} else {'updated'}) and linked to $target. PCs install the agent at their next restart."
"""

SHARE_SCRIPT = r"""$ErrorActionPreference = 'Stop'
$folder = __FOLDER__; $share = __SHARE__
$cs = Get-CimInstance Win32_ComputerSystem
if (-not $cs.PartOfDomain) { throw "$env:COMPUTERNAME isn't in a domain." }
New-Item -ItemType Directory -Force -Path $folder | Out-Null
if (-not (Get-SmbShare -Name $share -ErrorAction SilentlyContinue)) {
  New-SmbShare -Name $share -Path $folder -ReadAccess 'Domain Computers', 'Authenticated Users' -FullAccess 'Administrators' | Out-Null
}
$dc = (Get-CimInstance Win32_NTDomain | Where-Object DnsForestName | Select-Object -First 1).DomainName
icacls $folder /grant "${dc}\Domain Computers:(OI)(CI)RX" /T /C /Q | Out-Null
"$env:COMPUTERNAME|$($cs.Domain)"
"""


SYSTEM_WRAP = r"""$ErrorActionPreference = 'Stop'
$dir = Join-Path $env:ProgramData 'monitoring-hub'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$f = Join-Path $dir 'gpo.ps1'; $o = Join-Path $dir 'gpo.out'
Remove-Item -Force $o -ErrorAction SilentlyContinue
[IO.File]::WriteAllText($f, [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__B64__')))
$tn = 'Monitoring hub Group Policy setup'
$arg = "-NoProfile -ExecutionPolicy Bypass -Command `"try { & '$f' *>&1 | Out-String | Set-Content -LiteralPath '$o' } catch { ('ERR ' + `$_.Exception.Message) | Set-Content -LiteralPath '$o' }`""
Register-ScheduledTask -TaskName $tn -Force -Action (New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $arg) -Principal (New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest) | Out-Null
Start-ScheduledTask -TaskName $tn
$deadline = (Get-Date).AddSeconds(90)
while (-not (Test-Path $o) -and (Get-Date) -lt $deadline) { Start-Sleep 2 }
Start-Sleep 1
Unregister-ScheduledTask -TaskName $tn -Confirm:$false -ErrorAction SilentlyContinue
$out = if (Test-Path $o) { (Get-Content -Raw $o).Trim() } else { 'ERR no answer within 90 seconds' }
Remove-Item -Force $f, $o -ErrorAction SilentlyContinue
if ($out -like 'ERR*') { throw $out.Substring(4) }
$out
"""


def as_system(script):
    import base64
    return SYSTEM_WRAP.replace("__B64__", base64.b64encode(script.encode("utf-8")).decode("ascii"))


def _ps_q(s):
    return "'" + str(s).replace("'", "''") + "'"


def agent_setup(cust, form, user):
    """Make the agent share on a server, copy the agent, record the installer path and make the GPO."""
    import actions as A
    import agent_publish
    import discovery
    import github_update as G
    import hashlib
    from version import AGENT_VERSION
    c = A.conf(cust)
    if not c.get("username"):
        raise A.ActionError("This customer has no service account in remote.json yet.")
    dc_ip = (form.get("dc_ip") or "").strip()
    ip = (form.get("server_ip") or "").strip() or dc_ip
    folder = (form.get("folder") or "C:\\MonitoringAgent").strip()
    share = (form.get("share") or "MonitoringAgent$").strip()
    ou = (form.get("ou") or "").strip()
    site_ip = (form.get("site_ip") or "").strip() or (c.get("agent_args", "").replace("-PrometheusIP", "").split() or [""])[0]
    if not discovery._in_site(cust, dc_ip) or not discovery._in_site(cust, ip):
        raise A.ActionError("Addresses: the domain controller's (and file server's) IP on the customer's network.")
    if not re.fullmatch(r"[A-Za-z]:\\[A-Za-z0-9 _.\\-]{1,200}", folder):
        raise A.ActionError("Folder: a local path on that server, like D:\\MonitoringAgent.")
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,60}\$?", share):
        raise A.ActionError("Share name: letters, digits, - _ . (a $ on the end hides it).")
    if ou and not re.fullmatch(r"(OU|DC)=[^;'\"\x00-\x1f]{1,400}", ou):
        raise A.ActionError("OU: a distinguished name like OU=Computers,OU=Office,DC=example,DC=local (or empty for the whole domain).")
    if not discovery._in_site(cust, site_ip):
        raise A.ActionError("Monitoring box address: the site box's IP (the PCs only allow it to read their data).")
    cur = {"s": discovery._session_ip(cust, ip)}

    def ps(script):
        sess = cur["s"]
        r = sess.run_ps(script) if len(script) <= A.INLINE_MAX else A._run_long(sess, script)
        out, err = r.std_out.decode(errors="replace").strip(), r.std_err.decode(errors="replace").strip()
        if r.status_code != 0:
            raise A.ActionError(A.clean_ps_error(err) or out or "remote command failed")
        return out
    host, domain = ps(SHARE_SCRIPT.replace("__FOLDER__", _ps_q(folder)).replace("__SHARE__", _ps_q(share))).splitlines()[-1].split("|")
    unc_dir = f"\\\\{host}\\{share}\\agent"
    try:
        info = G.check(force=True)
        asset = info.get("agent_asset")
        if not asset:
            raise A.ActionError("The latest GitHub release has no agent zip.")
        _, data = G.agent_zip()
        url = G.signed_url(asset["id"])
    except G.UpdateError as e:
        raise A.ActionError(str(e))
    ver = agent_publish._check_zip(data)
    if ver != AGENT_VERSION:
        raise A.ActionError(f"GitHub's latest agent is {ver} but this hub expects {AGENT_VERSION}: update the hub first.")
    out1 = ps(agent_publish.publish_script(unc_dir, folder.rstrip("\\") + "\\agent", url, hashlib.sha256(data).hexdigest().upper(), ver, fresh=True))
    installer_unc = unc_dir + "\\Install-Monitoring.ps1"
    args = f"-PrometheusIP {site_ip} -EnableRemoteUpdates"
    _queue_remote(cust, {"agent_installer": installer_unc, "agent_args": args})
    agent_publish._save(cust, host=host, path=folder.rstrip("\\") + "\\agent")
    gpo_args = f'-ExecutionPolicy Bypass -File "{installer_unc}" {args}'
    if dc_ip != ip:
        cur["s"] = discovery._session_ip(cust, dc_ip)
    # New-GPO and SYSVOL writes can't be done from a remote session (double hop): run it as SYSTEM on the DC.
    out2 = ps(as_system(GPO_SCRIPT.replace("__ARGS__", _ps_q(gpo_args)).replace("__OU__", _ps_q(ou))))
    A.audit({"customer": cust, "machine": host, "action": "fix", "fix": "agent-gpo", "stage": "done", "user": user,
             "result": f"{installer_unc}; {out2[:200]}"})
    # and the Wi-Fi laptop policy (hub 2.56.0): laptops on Wi-Fi miss the startup script
    try:
        import wifi_gpo
        out3 = (ps(as_system(wifi_gpo.gpo_script(cust))).splitlines() or [""])[-1]
        discovery._upd(cust, lambda s: s.__setitem__("wifi_gpo", {"at": time.time(), "by": user, "result": out3[:300]}))
    except Exception as e:
        out3 = f"(Wi-Fi laptop policy: {A.clean_ps_error(str(e))[:200]}; set it up from Customer > Agents.)"
    return f"{out1.splitlines()[-1] if out1 else 'Agent copied.'} {out2.splitlines()[-1] if out2 else ''} {out3}"


def _queue_remote(cust, fields):
    """remote.json is root's: ask the root helper to set agent_installer/agent_args, and wait for it."""
    req = os.path.join(DIR, "remote-request.json")
    _write(req, {"name": cust, "fields": fields})
    for _ in range(30):
        time.sleep(1)
        if not os.path.exists(req):
            return
    raise RuntimeError("The hub's helper didn't pick up the change (is onboard.path enabled? systemctl status onboard.path)")


def root_remote():
    req = os.path.join(DIR, "remote-request.json")
    if not os.path.exists(req):
        return
    d = _read(req)
    os.remove(req)
    name, fields = d.get("name", ""), d.get("fields", {})
    if not NAME_RE.match(name) or set(fields) - {"agent_installer", "agent_args"}:
        return
    if not re.fullmatch(r"\\\\[A-Za-z0-9._-]+\\[A-Za-z0-9_.$-]+\\agent\\Install-Monitoring\.ps1", fields.get("agent_installer", "")):
        return
    if not re.fullmatch(r"-PrometheusIP [\d.]+ -EnableRemoteUpdates", fields.get("agent_args", "")):
        return
    remote = _read(REMOTE)
    if name not in remote:
        return
    shutil.copy2(REMOTE, REMOTE + ".bak")
    remote[name].update(fields)
    tmp = REMOTE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(remote, f, indent=2)
    s = os.stat(REMOTE)
    os.chmod(tmp, s.st_mode & 0o777)
    os.chown(tmp, s.st_uid, s.st_gid)
    os.replace(tmp, REMOTE)


# ------------------------------------------------------------------ pages
def page(csrf, existing):
    from common import esc
    s = settings()
    hid = f"<input type=hidden name=csrf value='{csrf}'><input type=hidden name=back value=customers>"
    rows = []
    for name, st in sorted(all_status().items()):
        state = st.get("state", "")
        badge = {"ready": "ok", "failed": "err", "working": "warn", "queued": "warn"}.get(state, "")
        live = name in existing
        extra = ""
        if state == "ready" and st.get("installer"):
            extra = (f"<a class=btn href='/onboard/{esc(name)}.sh'>Download site installer</a> "
                     f"<form method=post action=/actions/onboard style='display:inline'>{hid}<input type=hidden name=op value=delete>"
                     f"<input type=hidden name=name value='{esc(name)}'><button class=sec>Delete it</button></form>")
        elif state == "failed":
            extra = f"<span class=muted>{esc(st.get('error', ''))}</span>"
        rep = " <span class='badge ok'>reporting</span>" if live and state == "ready" else ""
        rows.append(f"<tr><td><b>{esc(name)}</b></td><td><span class='badge {badge}'>{esc(state)}</span>{rep}</td>"
                    f"<td class=muted>{esc(', '.join(st.get('networks', [])))} {esc(st.get('vpn_ip', ''))}</td><td>{extra}</td></tr>")
    table = (f"<table><tr><th>customer</th><th>state</th><th>network / VPN</th><th></th></tr>{''.join(rows)}</table>"
             if rows else "")
    return f"""<div class=card><h2>Add a customer</h2>
<p class=muted>Makes the hub side (VPN peer, login, remote.json) and a one-file installer for the site. Run the installer on the
customer's Proxmox host (it makes a small Debian container) or in any Debian/Ubuntu machine or Hyper-V VM. Then use
Customer &gt; Agents &gt; Agent share and Group Policy, and the PCs report in. About 15 minutes in all.</p>
<form class=f method=post action=/actions/onboard>{hid}<input type=hidden name=op value=add>
<label class=fl>Customer name<input name=name placeholder="acme" pattern="[a-z][a-z0-9-]{{1,29}}" required></label>
<label class=fl>Site network(s)<input name=networks placeholder="192.168.50.0/24" required></label>
<label class=fl>Connection<select name=mode><option value=vpn>Over the internet (WireGuard)</option><option value=lan>Same network as the hub</option></select></label>
<label class=fl>Hub's public address (VPN)<input name=endpoint value="{esc(s.get('endpoint', ''))}" placeholder="monitoring.example.com:51820"></label>
<label class=fl>Site box address (optional)<input name=site_ip placeholder="192.168.50.21 (empty = DHCP)"></label>
<label class=fl>Gateway (with a fixed address)<input name=gateway placeholder="192.168.50.1"></label>
<label class=fl>Service account (optional)<input name=account placeholder="ACME\\svc-monitoring" autocomplete=off></label>
<label class=fl>Its password<input name=password type=password autocomplete=new-password></label>
<button>Add customer</button></form>
<p class=muted style='font-size:12px'>The service account is what the hub uses for WinRM (fixes, patch nights, agent deployment); a member of
Domain Admins, or of local Administrators on every machine. Its password is kept in /etc/alert-assistant (root and the hub only).
The installer holds the site's VPN key and hub password: it's deleted after {INSTALLER_HOURS} hours.</p>
{table}</div>""" + account_card(hid, existing)


def account_card(hid, existing):
    """Admin account for a customer that's already on the hub (e.g. one added by hand or as a LAN site)."""
    import actions as A
    from common import esc
    have, missing, per, uncovered = [], [], [], []
    try:
        from common import prom
        known = {}
        for l, _ in prom('group by (customer, instance) (up{job="windows"})'):
            known.setdefault(l.get("customer", ""), set()).add(l.get("instance", "").split(":")[0].upper())
    except Exception:
        known = {}
    for c in sorted(existing):
        try:
            cc = A.conf(c)
        except A.ActionError:
            cc = {}
        own = {m.upper() for m in (cc.get("machines") or {})}
        u = cc.get("username") or own
        (have if u else missing).append((c, u))
        per += [(c, m, v.get("username", "")) for m, v in sorted((cc.get("machines") or {}).items())]
        if own and not cc.get("username"):    # PCs with their own accounts and no account for the rest
            uncovered += [f"{c}/{m}" for m in sorted(known.get(c, set()) - own)]
    opts = "".join(f"<option value='{esc(c)}'>{esc(c)}{'' if u else ' (none yet)'}</option>" for c, u in missing + have)
    now = ("<p>No admin account yet: " + ", ".join(f"<b>{esc(c)}</b>" for c, _ in missing) + ". The hub can't run fixes there.</p>"
           if missing else "" if uncovered else "<p class=muted>Every customer has one.</p>")
    if uncovered:
        now += ("<p>Machines the hub can't run fixes on yet (no account of their own, and no account for the rest of the customer): <b>"
                + esc(", ".join(uncovered)) + "</b></p>")
    if per:
        now += ("<p class=muted style='margin-bottom:4px'>Machines with their own account:</p><div class=tags style='margin-bottom:10px'>"
                + "".join(f"<form method=post action=/actions/onboard style='display:inline' onsubmit=\"return confirm('Forget the "
                          f"hub account for {esc(m)}?')\">{hid}<input type=hidden name=op value=account-remove>"
                          f"<input type=hidden name=c value='{esc(c)}'><input type=hidden name=machine value='{esc(m)}'>"
                          f"<span class=badge>{esc(c)}/{esc(m)} ({esc(u)})</span> <button class=sec style='font-size:12px;padding:2px 8px'>Remove</button></form> "
                          for c, m, u in per) + "</div>")
    names = sorted(set().union(*known.values())) if known else []
    dl = "<datalist id=acct-machines>" + "".join(f"<option value='{esc(n)}'>" for n in names) + "</datalist>"
    return f"""<div class=card id=admin-account><h2>Admin account for fixes</h2>{now}
<form class=f method=post action=/actions/onboard>{hid}<input type=hidden name=op value=account>
<label class=fl>Customer<select name=c>{opts}</select></label>
<label class=fl>Machine (optional)<input name=machine list=acct-machines placeholder="empty = every machine" autocapitalize=characters></label>{dl}
<label class=fl>Account<input name=account placeholder="ACME\\svc-monitoring, or a local admin's name" autocomplete=off required></label>
<label class=fl>Its password<input name=password type=password autocomplete=new-password required></label>
<label class=fl>Site network(s) (optional)<input name=networks placeholder="192.168.50.0/24"></label>
<button>Save</button></form>
<p class=muted style='font-size:12px'>Saving again replaces the account. On a domain, leave Machine empty and use an account in
Domain Admins (or local Administrators on every machine). PCs not on a domain: give each PC its own local administrator account
(type the PC's name in Machine; empty Machine = the account for PCs without their own). On each such PC run once as admin: <code>reg add HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System /v LocalAccountTokenFilterPolicy /t REG_DWORD /d 1 /f</code>
(Windows otherwise blocks remote admin by local accounts). The password is kept in /etc/alert-assistant (root and the hub only).</p></div>"""


def agent_card(cust, csrf):
    import actions as A
    from common import esc
    try:
        c = A.conf(cust)
    except Exception:
        return ""
    done = bool(c.get("agent_installer"))
    site = c.get("agent_args", "").replace("-PrometheusIP", "").split()
    site_ip = site[0] if site else ""
    hid = f"<input type=hidden name=csrf value='{csrf}'><input type=hidden name=c value='{esc(cust)}'><input type=hidden name=back value=agents><input type=hidden name=op value=agent>"
    body = (f"<form class=f method=post action=/actions/onboard onsubmit=\"return confirm('Make the share, copy the agent and create the "
            f"Monitoring agent Group Policy?')\">{hid}"
            f"<label class=fl>Domain controller (IP)<input name=dc_ip placeholder='192.168.50.10' required></label>"
            f"<label class=fl>File server for the share (IP, optional)<input name=server_ip placeholder='empty = the DC'></label>"
            f"<label class=fl>Folder on it<input name=folder value='C:\\MonitoringAgent'></label>"
            f"<label class=fl>Share name<input name=share value='MonitoringAgent$'></label>"
            f"<label class=fl>Monitoring box IP<input name=site_ip value='{esc(site_ip)}' required></label>"
            f"<label class=fl>Only this OU (optional)<input name=ou placeholder='OU=Computers,DC=acme,DC=local'></label>"
            f"<button>Set up</button></form>"
            f"<p class=muted style='font-size:12px'>Makes the share (Domain Computers can read), copies the agent from GitHub, saves the installer "
            f"path for updates, and creates a startup-script Group Policy \"Monitoring agent\" linked to the domain (or the OU). "
            f"PCs install the agent at their next restart; Machines not monitored yet can deploy it to the ones that are on now.</p>")
    if done:
        return (f"<details class=card><summary><b>Agent share and Group Policy</b> <span class='badge ok'>set up</span> "
                f"<span class=muted>{esc(c['agent_installer'])}</span></summary>{body}</details>")
    return f"<div class=card><h2>Agent share and Group Policy</h2>{body}</div>"


def action(q, user, existing):
    import actions as A
    op = q.get("op", "")
    if op == "add":
        try:
            return request(q, user, existing)
        except ValueError as e:
            raise A.ActionError(str(e))
    if op == "account":
        try:
            return account_request(q, user, existing)
        except (ValueError, RuntimeError) as e:
            raise A.ActionError(str(e))
    if op == "account-remove":
        try:
            return account_remove_request(q, user, existing)
        except (ValueError, RuntimeError) as e:
            raise A.ActionError(str(e))
    if op == "delete":
        delete_installer(q.get("name", ""))
        return "Installer deleted."
    if op == "agent":
        cust = q.get("c", "")
        if cust not in existing:
            raise A.ActionError("Unknown customer.")
        return agent_setup(cust, q, user)
    raise A.ActionError("Unknown action.")


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    if "--root" in sys.argv:
        root_remote()
        try:
            root_account()
        except Exception:
            logging.exception("admin account request failed")
        try:
            root_notify()
        except Exception:
            logging.exception("email settings request failed")
        try:
            __import__("phone_vpn").root_main()
        except Exception:
            logging.exception("phone VPN request failed")
        sys.exit(root_main())
