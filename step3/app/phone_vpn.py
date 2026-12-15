"""Phone access away from home (hub 2.44.0): a WireGuard tunnel from a phone straight to the hub.

Settings > Hub upkeep > "Phones and tablets (WireGuard)": type a name, press Add. The hub's root helper (the same
onboard.path unit that adds customers) makes a key pair, adds a peer to wg0 with the next free phone address
(10.99.0.251-254) and writes the phone's config. The page then shows it as a QR code for the WireGuard app and as
a .conf download (which the TITT app opens straight into WireGuard). The phone can only reach the hub itself: its
tunnel carries 10.99.0.1 and the hub's LAN address, nothing else on your network.

The phone's private key is shown until you press "Done", then deleted from the hub. Remove takes the peer off wg0.
"""
import json
import logging
import os
import re
import subprocess
import time

import onboard as O

log = logging.getLogger("phone_vpn")
REQ = os.path.join(O.DIR, "phone-request.json")
STATE = os.path.join(O.DIR, "phones.json")          # [{id, name, ip, pub, at, by}]
NAME_RE = re.compile(r"^[A-Za-z0-9 ._'-]{1,40}$")
FIRST, LAST = 251, 254


def conf_path(pid):
    return os.path.join(O.DIR, f"phone-{pid}.conf")


def phones():
    return O._read(STATE, []) or []


def endpoint():
    return (O.settings() or {}).get("endpoint", "")


# ------------------------------------------------------------------ web side (runs as alert-assistant)
def _wait(n=30):
    for _ in range(n):
        time.sleep(1)
        if not os.path.exists(REQ):
            return
    raise RuntimeError("The hub's helper didn't pick it up (is onboard.path enabled? systemctl status onboard.path)")


def add(name, ep, user):
    name = (name or "").strip()
    ep = (ep or endpoint()).strip()
    if not NAME_RE.match(name):
        raise ValueError("Give the phone a short name, e.g. My Pixel.")
    if not O.ENDPOINT_RE.match(ep):
        raise ValueError("Hub's public address: like home.example.com:51820 (your router forwards UDP 51820 to the hub).")
    if len(phones()) >= LAST - FIRST + 1:
        raise ValueError(f"All {LAST - FIRST + 1} phone addresses are in use. Remove one first.")
    pid = os.urandom(4).hex()
    O._write(REQ, {"op": "add", "id": pid, "name": name, "endpoint": ep, "user": user})
    _wait()
    if not os.path.exists(conf_path(pid)):
        raise RuntimeError("The helper couldn't add the phone; see journalctl -u onboard.service.")
    return pid


def remove(pid, user):
    if not any(p.get("id") == pid for p in phones()):
        raise ValueError("Unknown phone.")
    O._write(REQ, {"op": "remove", "id": pid, "user": user})
    _wait()


def done(pid):
    """Forget the phone's private key once it's in the WireGuard app."""
    if re.fullmatch(r"[0-9a-f]{8}", pid or "") and os.path.exists(conf_path(pid)):
        os.remove(conf_path(pid))


def conf_text(pid):
    if not re.fullmatch(r"[0-9a-f]{8}", pid or ""):
        return None
    try:
        with open(conf_path(pid)) as f:
            return f.read()
    except OSError:
        return None


# ------------------------------------------------------------------ root side (onboard.py --root)
def root_main():
    if not os.path.exists(REQ):
        return
    req = O._read(REQ)
    os.remove(REQ)
    lst = phones()
    try:
        if req.get("op") == "add":
            pid, name, ep = req.get("id", ""), req.get("name", ""), req.get("endpoint", "")
            if not re.fullmatch(r"[0-9a-f]{8}", pid) or not NAME_RE.match(name) or not O.ENDPOINT_RE.match(ep):
                return
            with open(O.WG_CONF) as f:
                conf = f.read()
            used = {int(m) for m in re.findall(r"10\.99\.0\.(\d+)/32", conf)}
            n = next((i for i in range(FIRST, LAST + 1) if i not in used), None)
            if n is None:
                return
            ip = f"10.99.0.{n}"
            key = O._run(["wg", "genkey"])
            pub = O._run(["wg", "pubkey"], key + "\n")
            with open(O.WG_PUB) as f:
                hub_pub = f.read().strip()
            lan = O._hub_lan()
            with open(O.WG_CONF, "a") as f:
                f.write(f"\n[Peer]\n# phone: {name} ({pid})\nPublicKey = {pub}\nAllowedIPs = {ip}/32\n")
            O._run(["wg", "set", "wg0", "peer", pub, "allowed-ips", f"{ip}/32"])
            allowed = "10.99.0.1/32" + (f", {lan}/32" if lan else "")
            client = (f"# TITT: {name}\n[Interface]\nPrivateKey = {key}\nAddress = {ip}/32\n\n"
                      f"[Peer]\nPublicKey = {hub_pub}\nEndpoint = {ep}\nAllowedIPs = {allowed}\nPersistentKeepalive = 25\n")
            p = conf_path(pid)
            with open(p, "w") as f:
                f.write(client)
            os.chmod(p, 0o600)
            O._owner(p)
            lst.append({"id": pid, "name": name, "ip": ip, "pub": pub, "lan": lan, "at": time.time(), "by": req.get("user")})
            log.info("phone %s added as %s", name, ip)
        elif req.get("op") == "remove":
            pid = req.get("id", "")
            ph = next((p for p in lst if p.get("id") == pid), None)
            if not ph:
                return
            with open(O.WG_CONF) as f:
                conf = f.read()
            block = re.compile(r"\n\[Peer\]\n# phone: [^\n]*\(" + re.escape(pid) + r"\)\n(?:(?!\[)[^\n]*\n?)*")
            with open(O.WG_CONF + ".bak", "w") as f:
                f.write(conf)
            with open(O.WG_CONF, "w") as f:
                f.write(block.sub("\n", conf))
            subprocess.run(["wg", "set", "wg0", "peer", ph["pub"], "remove"], capture_output=True)
            if os.path.exists(conf_path(pid)):
                os.remove(conf_path(pid))
            lst = [p for p in lst if p.get("id") != pid]
            log.info("phone %s removed", ph.get("name"))
    finally:
        O._write(STATE, lst, 0o644)
        O._owner(STATE)


# ------------------------------------------------------------------ the card on Settings > Hub upkeep
def card(csrf, esc, show=""):
    hid = f"<input type=hidden name=csrf value='{csrf}'><input type=hidden name=back value=hub>"
    rows = []
    for p in phones():
        waiting = os.path.exists(conf_path(p["id"]))
        rows.append(f"<tr><td><b>{esc(p['name'])}</b></td><td><code>{esc(p['ip'])}</code></td>"
                    f"<td>{time.strftime('%d %b %Y', time.localtime(p.get('at', 0)))}</td><td>"
                    + (f"<a href='/settings?tab=hub&phone={p['id']}#phones'>Show its setup</a> " if waiting else "")
                    + f"<form method=post action=/actions/phone-vpn style='display:inline' onsubmit=\"return confirm('Remove {esc(p['name'])}? It won\\'t reach the hub any more.')\">{hid}"
                    f"<input type=hidden name=op value=remove><input type=hidden name=id value='{p['id']}'><button class='sec danger'>Remove</button></form></td></tr>")
    setup = ""
    txt = conf_text(show) if show else None
    if txt:
        import webauth
        qr = webauth.qr_svg(txt)
        setup = (f"<div class='notice'><b>Set up the phone now.</b> On the phone, install the <b>WireGuard</b> app, then either "
                 f"scan this code (WireGuard: + &gt; Scan from QR code) or, in the TITT app, tap <a href='/phone-vpn/{show}.conf'>Download the "
                 f"tunnel file</a> and open it with WireGuard. Then press Done so the hub forgets the phone's private key.</div>"
                 + (f"<div style='max-width:260px;background:#fff;padding:8px;border-radius:8px'>{qr}</div>" if qr else "")
                 + f"<details><summary class=muted>Show the settings as text</summary><pre>{esc(txt)}</pre></details>"
                 f"<form method=post action=/actions/phone-vpn>{hid}<input type=hidden name=op value=done><input type=hidden name=id value='{show}'>"
                 f"<button>Done, it's in WireGuard</button></form>")
    ep = endpoint()
    add = (f"<form class=f method=post action=/actions/phone-vpn>{hid}<input type=hidden name=op value=add>"
           f"<label class=fl>Phone or tablet name<input name=name placeholder=\"My Pixel\" maxlength=40></label>"
           f"<label class=fl>Hub's public address<input name=endpoint value='{esc(ep)}' placeholder='home.example.com:51820'></label>"
           f"<button>Add</button></form>")
    return (f"<div class=card id=phones><h2>Phones and tablets (WireGuard)</h2>"
            f"<p class=muted>So the TITT app reaches the hub away from home. Each phone gets its own WireGuard tunnel that only reaches the "
            f"hub (10.99.0.1 and its LAN address), so the app keeps using the same hub address. Your router must forward UDP 51820 to "
            f"the hub, as it does for customer sites. At home you can leave WireGuard off.</p>{setup}"
            + (f"<table><tr><th>phone</th><th>address</th><th>added</th><th></th></tr>{''.join(rows)}</table>" if rows else "")
            + add + "</div>")


def action(q, user):
    op = q.get("op", "")
    if op == "add":
        pid = add(q.get("name", ""), q.get("endpoint", ""), user)
        return pid, "Phone added. Set it up below."
    if op == "remove":
        remove(q.get("id", ""), user)
        return "", "Phone removed: it can't reach the hub any more."
    if op == "done":
        done(q.get("id", ""))
        return "", "Done. The hub has forgotten the phone's private key."
    raise ValueError("Unknown action.")
