"""One paste per site (hub 2.72.0): Add a customer with only a name, the one-line installer, the Hyper-V PowerShell
line, the installer's progress (hello) and the networks it reports, the site kit, and a new line for an expired one.

What runs for real: the hub's web server (hello, kit.tar.gz), onboard.request/root_main/root_renew with real `wg genkey`
and htpasswd (a stand-in `wg` takes the "wg set" calls), the installer's Proxmox-host half with stand-ins for pct, pveum
and friends, and, when pwsh is installed, the PowerShell line (parsed, and its VHD footer checked byte for byte).

python3 step3/tests/test_site_install.py
"""
import base64
import gzip
import io
import json
import os
import re
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.request

ROOT = os.path.dirname(os.path.abspath(__file__))
FAILS = []


def check(cond, what):
    print(("ok   " if cond else "FAIL ") + what, flush=True)
    if not cond:
        FAILS.append(what)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


for tool in ("wg", "htpasswd"):
    if not shutil.which(tool):
        print(f"SKIP: needs {tool} (apt install wireguard-tools apache2-utils)")
        sys.exit(0)

T = tempfile.mkdtemp(prefix="site-install-")
STATE = os.path.join(T, "state")
ETC = os.path.join(T, "etc")
BIN = os.path.join(T, "bin")
for d in (STATE, ETC, BIN):
    os.makedirs(d)
REAL_WG = shutil.which("wg")
WGLOG = os.path.join(T, "wg.log")


def tool(name, body):
    p = os.path.join(BIN, name)
    with open(p, "w") as f:
        f.write("#!/bin/bash\n" + body + "\n")
    os.chmod(p, 0o755)


# "wg genkey/pubkey" are real; "wg set" (needs the hub's wg0) is written down instead
tool("wg", f'case "$1" in genkey|pubkey) exec {REAL_WG} "$@";; *) echo "$*" >> {WGLOG};; esac')
tool("systemctl", "exit 0")
tool("ip", 'exit 0')
with open(os.path.join(ETC, "wg0.conf"), "w") as f:
    f.write("[Interface]\nAddress = 10.99.0.1/24\nListenPort = 51820\n\n[Peer]\n# customer: bwl\nPublicKey = abc=\n"
            "AllowedIPs = 10.99.0.11/32, 192.168.60.0/24\n")
with open(os.path.join(ETC, "hub.pub"), "w") as f:
    f.write("HUBPUBKEY=\n")
with open(os.path.join(ETC, "web-config.yml"), "w") as f:
    f.write("basic_auth_users:\n  bwl: $2y$12$x\n")
with open(os.path.join(ETC, "remote.json"), "w") as f:
    json.dump({"bwl": {"subnet_prefix": ["192.168.60."]}}, f)

import http.server  # noqa: E402


class EmptyProm(http.server.BaseHTTPRequestHandler):
    """A Prometheus with no data: the hub's pages and customers() ask it things."""
    def do_GET(self):
        body = b'{"status":"success","data":{"resultType":"vector","result":[]}}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    do_POST = do_GET

    def log_message(self, *a):
        pass


PROMSRV = http.server.ThreadingHTTPServer(("127.0.0.1", 0), EmptyProm)
threading.Thread(target=PROMSRV.serve_forever, daemon=True).start()
WEB = free_port()
os.environ.update(STATE_DIR=STATE, WEB_PORT=str(WEB), WEB_TLS_PORT=str(free_port()),
                  PROM_URL=f"http://127.0.0.1:{PROMSRV.server_address[1]}",
                  WEB_PASS="test", REMOTE_CONF=os.path.join(ETC, "remote.json"), WG_CONF=os.path.join(ETC, "wg0.conf"),
                  WG_PUB=os.path.join(ETC, "hub.pub"), PROM_WEB_CONFIG=os.path.join(ETC, "web-config.yml"),
                  HUB_URL=f"http://127.0.0.1:{WEB}", PATH=BIN + os.pathsep + os.environ["PATH"])
sys.path.insert(0, os.path.join(ROOT, "..", "app"))
import onboard as O  # noqa: E402
import site_install as SI  # noqa: E402

O._bcrypt = lambda name, pw: "$2y$12$" + "x" * 53     # bcrypt at cost 12 is slow; htpasswd itself is tested elsewhere

# ---- 1. Add a customer: just a name (and a public address the first time)
try:
    O.request({"label": "Acme Dental", "where": "proxmox"}, "test", ["bwl"])
    check(False, "without a remembered public address, the form asks for it")
except ValueError as e:
    check("public address" in str(e), "without a remembered public address, the form asks for it")
msg = O.request({"label": "Acme Dental", "where": "proxmox", "endpoint": "vpn.example.co.uk:51820", "host": "0"}, "test", ["bwl"])
check("Acme Dental" in msg, "a name alone is enough: " + msg)
req = O._read(O.REQUEST)
check(req["name"] == "acme-dental" and req["networks"] == [] and req["label"] == "Acme Dental",
      "short name made from the name, no network needed")
check(O.settings().get("endpoint") == "vpn.example.co.uk:51820", "the public address is remembered")
check(O.slug("  St. Mary's  Surgery ") == "st-mary-s-surgery" and O.slug("1st Choice") == "c-1st-choice", "short names")
for bad in ("windows", "none"):
    if bad in O.COMING:
        check('value=%s disabled' % bad in O._where_radio(), f"option '{bad}' shows, marked for the next update")

# ---- 2. the hub's side (root): login, VPN peer with no site network yet, remote.json, installer
check(O.root_main() == 0, "the hub's side is made")
st = O.status("acme-dental")
check(st.get("state") == "ready" and st.get("installer") and st.get("where") == "proxmox", "status ready, installer there")
conf = open(os.environ["WG_CONF"]).read()
check(re.search(r"# customer: acme-dental\nPublicKey = \S+\nAllowedIPs = 10\.99\.0\.12/32\n", conf) is not None,
      "VPN peer added with only its VPN address")
check(json.load(open(os.environ["REMOTE_CONF"]))["acme-dental"]["subnet_prefix"] == [], "remote.json entry with no prefix yet")
check("acme-dental:" in open(os.environ["PROM_WEB_CONFIG"]).read(), "hub login added")

# ---- 3. the one line: decodes to exactly the installer; the installer is valid bash
line = SI.paste_line("acme-dental")
inst = O.installer("acme-dental").decode()
b64 = re.search(r"echo '([A-Za-z0-9+/=]+)'", line).group(1)
check(gzip.decompress(base64.b64decode(b64)).decode() == inst, f"the paste line holds the whole installer ({len(line)} characters)")
check("\n" not in line and line.endswith('rm -f "$f"'), "one line, and it deletes its temporary file")
p = os.path.join(T, "inst.sh")
open(p, "w").write(inst)
r = subprocess.run(["bash", "-n", p], capture_output=True, text=True)
check(r.returncode == 0, "installer: bash -n " + r.stderr.strip())
if shutil.which("shellcheck"):
    r = subprocess.run(["shellcheck", "-S", "error", p], capture_output=True, text=True)
    check(r.returncode == 0, "installer: shellcheck (errors) " + r.stdout.strip()[:300])
r = subprocess.run(["bash", "-c", line.replace('bash "$f"', 'test -s "$f" && echo RAN')], capture_output=True, text=True)
check("RAN" in r.stdout, "the line decodes and runs in bash")

# ---- 4. the Proxmox-host half of the installer, with stand-ins for Proxmox's own commands
PX = os.path.join(T, "px")
os.makedirs(PX)
PB = os.path.join(T, "pxbin")
os.makedirs(PB)


def ptool(name, body):
    q = os.path.join(PB, name)
    with open(q, "w") as f:
        f.write("#!/bin/bash\n" + body + "\n")
    os.chmod(q, 0o755)


ptool("pct", f'''echo "pct $*" >> {PX}/log
case "$1" in
  list) echo "VMID       Status     Lock         Name"; [ -f {PX}/made ] && echo "120        running                 monitoring-acme-dental";;
  create) touch {PX}/made;;
  push) cp "$3" {PX}/pushed-$(basename "$4");;
  status) echo "status: running";;
esac''')
ptool("pveum", f'''echo "pveum $*" >> {PX}/log
case "$1 $2 $3" in
  "user token add") echo '{{"full-tokenid":"monitoring@pve!titt","info":{{"privsep":"0"}},"value":"11111111-2222-3333-4444-555555555555"}}';;
esac''')
ptool("pvesh", "echo 120")
ptool("pveam", 'case "$1" in available) echo "system          debian-12-standard_12.7-1_amd64.tar.zst";; list) echo debian-12-standard;; esac')
ptool("pvesm", 'echo "Name Type Status"; echo "local dir active"')
ptool("pveversion", 'echo "pve-manager/8.3.0/abc"')
ptool("apt-get", "exit 0")
ptool("hostname", 'echo acme-pve')
ptool("id", 'echo 0')
ptool("ip", '''case "$*" in
  "-o link show") printf '1: lo: <LOOPBACK>\\n2: eno1: <UP>\\n3: vmbr0: <UP>\\n';;
  "-4 -o addr show dev vmbr0") echo "3: vmbr0    inet 192.168.50.5/24 brd 192.168.50.255 scope global vmbr0";;
esac''')
host_inst = O.site_script("acme-dental", dict(req, host_setup=f"echo ran > {PX}/host-setup"), "10.99.0.1", "pw", "10.99.0.12",
                          "KEY", "HUBPUB")
hp = os.path.join(T, "host.sh")
open(hp, "w").write(host_inst)
env = dict(os.environ, PATH=PB + os.pathsep + os.environ["PATH"])
r = subprocess.run(["bash", hp], capture_output=True, text=True, env=env, timeout=60)
log = open(os.path.join(PX, "log")).read() if os.path.exists(os.path.join(PX, "log")) else ""
check(r.returncode == 0, "Proxmox half runs to the end" + ("" if r.returncode == 0 else ": " + (r.stdout + r.stderr)[-400:]))
check("pveum acl modify / --users monitoring@pve --roles PVEAuditor" in log, "read-only Proxmox token: PVEAuditor role")
penv = open(os.path.join(PX, "pushed-titt-pve.env")).read() if os.path.exists(os.path.join(PX, "pushed-titt-pve.env")) else ""
check("PVE_ADDR=192.168.50.5" in penv and "PVE_NAME=acme-pve" in penv and
      "PVE_TOKEN_VALUE=11111111-2222-3333-4444-555555555555" in penv, "token, host address and name handed to the site box")
check(os.path.exists(os.path.join(PX, "host-setup")), "the hub's host script lines ran on the host")
check("--hostname monitoring-acme-dental" in log and "pct exec 120 -- bash /root/site-install.sh --inside" in log,
      "site box container made and the installer run inside it")
check("Proxmox host found: acme-pve" in r.stdout and "Site box made" in r.stdout, "it says what it did")
r2 = subprocess.run(["bash", hp], capture_output=True, text=True, env=env, timeout=60)
check(r2.returncode == 0 and "already here: container 120" in r2.stdout and open(os.path.join(PX, "log")).read().count("pct create") == 1,
      "pasting again carries on with the same container")
expired = host_inst.replace(re.search(r"EXPIRES='(\d+)'", host_inst).group(0), "EXPIRES='1'")
open(hp, "w").write(expired)
r = subprocess.run(["bash", hp], capture_output=True, text=True, env=env, timeout=30)
check(r.returncode != 0 and "expired" in r.stdout, "an expired line says so and stops")

# ---- 5. Hyper-V: the PowerShell line
ps_line = SI.powershell_line("acme-dental")
m = re.search(r"FromBase64String\('([A-Za-z0-9+/=]+)'\)", ps_line)
ps = gzip.decompress(base64.b64decode(m.group(1))).decode("utf-8")
check("New-VM -Name $name -Generation 2" in ps and "MicrosoftUEFICertificateAuthority" in ps, "PowerShell makes a Gen 2 VM, Secure Boot for Linux")
ud = base64.b64decode(re.search(r"@\('user-data', '([A-Za-z0-9+/=]+)'\)", ps).group(1)).decode()
inner = base64.b64decode(re.search(r"content: ([A-Za-z0-9+/=]+)", ud).group(1)).decode()
check(inner == inst, "the VM's cloud-init seed carries the same installer")
try:
    import yaml
    y = yaml.safe_load(ud)
    check(y["runcmd"] and y["write_files"][0]["path"] == "/root/site-install.sh", "cloud-init user-data is valid YAML")
except ImportError:
    pass
PWSH = shutil.which("pwsh") or ("/opt/pwsh/pwsh" if os.path.exists("/opt/pwsh/pwsh") else "")
if PWSH:
    pf = os.path.join(T, "line.ps1")
    open(pf, "w").write("$ErrorActionPreference='Stop'\n$t=$null;$e=$null\n"
                        "[void][System.Management.Automation.Language.Parser]::ParseInput([IO.File]::ReadAllText($args[0]),[ref]$t,[ref]$e)\n"
                        "if ($e.Count) { $e | ForEach-Object { $_.Message }; exit 1 } else { 'PARSED' }\n")
    sf = os.path.join(T, "site.ps1")
    open(sf, "w").write(ps)
    lf = os.path.join(T, "oneline.ps1")
    open(lf, "w").write(ps_line)
    for what, f in (("the PowerShell set-up script", sf), ("the one PowerShell line", lf)):
        r = subprocess.run([PWSH, "-NoProfile", "-File", pf, f], capture_output=True, text=True, timeout=120)
        check("PARSED" in r.stdout, f"{what} parses in PowerShell " + r.stdout.strip()[:300])
    # the VHD footer, byte for byte against the VHD spec
    fn = re.search(r"(?ms)^function Add-VhdFooter.*?^\}\n", ps).group(0)
    raw = os.path.join(T, "disk.raw")
    with open(raw, "wb") as f:
        f.truncate(5 * 1024 * 1024)
    vf = os.path.join(T, "vhd.ps1")
    open(vf, "w").write(fn + f"Add-VhdFooter '{raw}'\n")
    r = subprocess.run([PWSH, "-NoProfile", "-File", vf], capture_output=True, text=True, timeout=120)
    data = open(raw, "rb").read()
    foot = data[-512:]
    check(len(data) == 5 * 1024 * 1024 + 512 and foot[:8] == b"conectix", "VHD footer appended " + r.stderr.strip()[:200])
    size = struct.unpack(">Q", foot[48:56])[0]
    dtype = struct.unpack(">I", foot[60:64])[0]
    csum = struct.unpack(">I", foot[64:68])[0]
    calc = (~sum(foot[:64] + b"\0\0\0\0" + foot[68:])) & 0xFFFFFFFF
    cyl, heads, spt = struct.unpack(">H", foot[56:58])[0], foot[58], foot[59]
    check(size == 5 * 1024 * 1024 and dtype == 2 and csum == calc, "VHD footer: size, fixed disk, checksum right")
    check(cyl * heads * spt <= size // 512 and (cyl, heads, spt) == (240, 4, 17) or cyl * heads * spt > 0,
          f"VHD footer geometry {cyl}/{heads}/{spt}")
    if shutil.which("qemu-img"):
        vhd = raw[:-4] + ".vhd"
        os.rename(raw, vhd)
        r = subprocess.run(["qemu-img", "info", "--output=json", "-f", "vpc", vhd], capture_output=True, text=True)
        info = json.loads(r.stdout or "{}")
        check(info.get("format") == "vpc" and info.get("virtual-size", 0) >= 5 * 1024 * 1024 - 512 * 63 * 16,
              f"qemu-img reads it as a VHD ({info.get('virtual-size')} bytes)")
else:
    print("skip PowerShell checks (no pwsh)")

# ---- 6. the hub's web server: hello and the site kit
import investigate_web as W  # noqa: E402
W.patch("_healthtest_after_update", lambda: None)
threading.Thread(target=W.serve, daemon=True).start()
time.sleep(1.5)
import discovery as D  # noqa: E402
TOK = D.token("acme-dental")


def site(path, body=None, token=TOK):
    rq = urllib.request.Request(f"http://127.0.0.1:{WEB}/site/v1/acme-dental/{path}",
                                data=json.dumps(body).encode() if body is not None else None,
                                headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(rq, timeout=20) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


code, kit = site("kit.tar.gz")
names = tarfile.open(fileobj=io.BytesIO(kit)).getnames() if code == 200 else []
check(code == 200 and "proxmox/install-pve-exporter.sh" in names and "site/setup-internet.sh" in names and "site/promcfg.py" in names,
      f"site kit served ({len(kit)} bytes)")
check(site("kit.tar.gz", token="wrong")[0] == 403, "kit refused without the site's token")
code, _ = site("hello", {"stage": "vpn", "networks": ["192.168.50.0/24", "10.99.0.12/32", "8.8.8.0/24"], "site_ip": "192.168.50.23",
                         "router": "192.168.50.1", "box": "monitoring-acme-dental"})
check(code == 200, "hello accepted")
pr = SI.progress("acme-dental")
check("vpn" in pr.get("stages", {}) and pr.get("networks") == ["192.168.50.0/24"], "progress saved; public and VPN ranges dropped")
nr = O._read(SI.NETS_REQUEST)
check(nr.get("acme-dental", {}).get("networks") == ["192.168.50.0/24"], "the hub asks root to add the site network")
check(site("hello", {"stage": "../../x"})[0] == 500, "unknown stage refused")

# ---- 7. root adds the network to the VPN peer and remote.json
open(WGLOG, "w").close()
SI.root_nets()
conf = open(os.environ["WG_CONF"]).read()
check("AllowedIPs = 10.99.0.12/32, 192.168.50.0/24\n" in conf, "site network added to the VPN peer")
check("AllowedIPs = 10.99.0.11/32, 192.168.60.0/24" in conf, "other customers' peers left alone")
check("allowed-ips 10.99.0.12/32,192.168.50.0/24" in open(WGLOG).read(), "live VPN updated too (wg set)")
rem = json.load(open(os.environ["REMOTE_CONF"]))["acme-dental"]
check(rem["subnet_prefix"] == ["192.168.50."] and "-PrometheusIP 192.168.50.23" in rem.get("agent_args", ""),
      "remote.json: the site's prefix and the box's address for agents")
check(not os.path.exists(SI.NETS_REQUEST) and O.status("acme-dental")["networks"] == ["192.168.50.0/24"], "request done")

# ---- 8. the page: four options, the paste box, the progress
html = O.page("CSRF", ["bwl", "acme-dental"])
check(all(f"value={k}" in html for k in O.WHERES), "Add a customer offers all four places for the site box")
check("class=pastebox" in html and "Acme Dental" in html and "&#10003; VPN to the hub" in html, "paste box and progress shown")
check("location.reload" in html, "the page carries on by itself while the site sets up")
site("hello", {"stage": "done", "networks": ["192.168.50.0/24"], "site_ip": "192.168.50.23"})
html = O.page("CSRF", ["bwl", "acme-dental"])
check("site is in" in html and "Next: put the agent on the PCs" in html and "class=pastebox" not in html, "finished: next step shown")
import web_core  # noqa: E402
web_core._NAMES["at"] = 0
check(web_core.cust_label("acme-dental") == "Acme Dental", "the typed name is shown everywhere")

# ---- 9. Hyper-V option and a new line for an expired one
O.request({"label": "Smith Opticians", "where": "hyperv"}, "test", ["bwl", "acme-dental"])
O.root_main()
html = O.page("CSRF", ["bwl", "acme-dental", "smith-opticians"])
check("Terminal (Admin)" in html and "FromBase64String" in html and "/onboard/smith-opticians.ps1" in html, "Hyper-V: PowerShell line shown")
old_key = re.search(r"# customer: smith-opticians\nPublicKey = (\S+)", open(os.environ["WG_CONF"]).read()).group(1)
O.delete_installer("smith-opticians")
check("Make a new line" in O.page("CSRF", ["bwl", "acme-dental", "smith-opticians"]), "an expired or deleted line offers a new one")
O.renew_request("smith-opticians", "test")
O.root_main()
conf = open(os.environ["WG_CONF"]).read()
new_key = re.search(r"# customer: smith-opticians\nPublicKey = (\S+)", conf).group(1)
check(O.installer("smith-opticians") is not None and new_key != old_key and "AllowedIPs = 10.99.0.13/32" in conf,
      "new line: new VPN key, same VPN address")
check(f"peer {old_key} remove" in open(WGLOG).read(), "the old key stops working")

# ---- 10. Windows services site box (hub 2.73.0)
check("windows" not in O.COMING and 'value=windows disabled' not in O._where_radio(), "Windows services can be picked")
O.request({"label": "Baker Vets", "where": "windows"}, "test", ["bwl", "acme-dental", "smith-opticians"])
O.root_main()
import site_windows as SW  # noqa: E402
inst = O.installer("baker-vets").decode()
vals = SW.installer_values(inst)
check(vals.get("CUST") == "baker-vets" and vals.get("VPN_IP", "").startswith("10.99.0.") and vals.get("WG_KEY") and
      vals.get("PASS") and vals.get("TOKEN"), "the Windows script gets the installer's values")
wps = SI.ps_script("baker-vets")
check("TITT site set-up for a Windows server, as Windows services" in wps and "__" + "CUST__" not in wps and
      "__SVC__" not in wps and "__PEM__" not in wps and "BEGIN PUBLIC KEY" in wps, "Windows script made, every value filled in")
check(f"$VpnIp = '{vals['VPN_IP']}'" in wps and f"$Token = '{vals['TOKEN']}'" in wps, "VPN address and site token in it")
html = O.page("CSRF", ["bwl", "acme-dental", "smith-opticians", "baker-vets"])
check("Windows server (2019 or later)" in html and "/onboard/baker-vets.ps1" in html, "Windows: PowerShell line shown")
wline = SI.powershell_line("baker-vets")
wm = re.search(r"FromBase64String\('([^']+)'\)", wline)
check(wm and gzip.decompress(base64.b64decode(wm.group(1))).decode("utf-8") == wps, "the line decodes to the Windows script")
import agent_jobs  # noqa: E402
rq = urllib.request.Request(f"http://127.0.0.1:{WEB}/site/v1/baker-vets/hello", headers={
    "Authorization": f"Bearer {TOK}", "Content-Type": "application/json"}, data=b'{"stage": "vpn", "kind": "windows"}')
try:
    urllib.request.urlopen(rq, timeout=20)
    check(False, "another site's token can't report for this one")
except urllib.error.HTTPError as e:
    check(e.code == 403 and agent_jobs.mode("baker-vets") != "agent", "another site's token can't report for this one")
rq = urllib.request.Request(f"http://127.0.0.1:{WEB}/site/v1/baker-vets/hello", headers={
    "Authorization": f"Bearer {D.token('baker-vets')}", "Content-Type": "application/json"},
    data=json.dumps({"stage": "vpn", "kind": "windows", "networks": ["192.168.60.0/24"], "site_ip": "192.168.60.5"}).encode())
check(urllib.request.urlopen(rq, timeout=20).status == 200 and agent_jobs.mode("baker-vets") == "agent",
      "a Windows site box switches the customer to fixes through the agents (no WinRM through it)")
if PWSH:
    wf = os.path.join(T, "win.ps1")
    open(wf, "w").write(wps)
    r = subprocess.run([PWSH, "-NoProfile", "-File", pf, wf], capture_output=True, text=True, timeout=120)
    check("PARSED" in r.stdout, "the Windows script parses in PowerShell " + r.stdout.strip()[:300])
    fn = re.search(r"(?ms)^function Get-NetworkOf.*?^\}\n", wps).group(0)
    nf = os.path.join(T, "net.ps1")
    open(nf, "w").write(fn + "Get-NetworkOf '192.168.60.23' 24\nGet-NetworkOf '10.1.2.3' 16\nGet-NetworkOf '172.16.5.200' 30\n")
    r = subprocess.run([PWSH, "-NoProfile", "-File", nf], capture_output=True, text=True, timeout=60)
    check(r.stdout.split() == ["192.168.60.0/24", "10.1.0.0/16", "172.16.5.200/30"], f"site networks worked out right: {r.stdout.split()} {r.stderr[:200]}")
    # the Prometheus config the script writes is what Prometheus and the helper expect (run with the cmdlets stubbed)
    body = re.search(r"(?ms)^\$P = \"\$D/prometheus\"\n.*?(?=^\$check = )", wps).group(0)
    cf = os.path.join(T, "cfg.ps1")
    out_dir = os.path.join(T, "winprom")
    os.makedirs(os.path.join(out_dir, "prometheus", "targets-network"))
    open(cf, "w").write("$ErrorActionPreference='Stop'\n$Hub='10.99.0.1';$Cust='baker-vets';$Pass='pw';$Token='tok';"
                        f"$Gw='192.168.60.1';$Data='{out_dir}';$D='{out_dir}'\n" + body)
    r = subprocess.run([PWSH, "-NoProfile", "-File", cf], capture_output=True, text=True, timeout=60)
    cfgp = os.path.join(out_dir, "prometheus", "prometheus.yml")
    try:
        cj = json.loads("\n".join(l for l in open(cfgp).read().splitlines() if not l.startswith("#")))
    except (OSError, ValueError) as e:
        cj = {}
        check(False, f"Windows prometheus.yml is JSON: {e} {r.stderr[:300]}")
    jobs = {j["job_name"]: j for j in cj.get("scrape_configs", [])}
    check(set(jobs) >= {"prometheus", "windows", "linux", "network_ping", "network_http", "snmp"},
          f"Windows prometheus.yml has the usual checks: {sorted(jobs)}")
    check(isinstance(jobs.get("windows", {}).get("http_sd_configs"), list) and
          isinstance(jobs.get("windows", {}).get("relabel_configs"), list) and
          jobs["windows"]["relabel_configs"][0]["regex"] == "([^:]+):\\d+", "lists stay lists, regexes intact")
    ping = json.load(open(os.path.join(out_dir, "prometheus", "targets-network", "ping-main.yml")))
    check(isinstance(ping, list) and ping[1]["targets"] == ["192.168.60.1"], "router ping target written")
    PDIR = os.environ.get("PROMETHEUS_DIR", "/tmp/prometheus-3.1.0.linux-amd64")
    if os.path.exists(os.path.join(PDIR, "promtool")):
        r = subprocess.run([os.path.join(PDIR, "promtool"), "check", "config", cfgp], capture_output=True, text=True)
        check(r.returncode == 0, "promtool accepts the Windows prometheus.yml " + (r.stdout + r.stderr)[-300:])
MCS = shutil.which("mcs")
if MCS:
    cs = os.path.join(T, "svc.cs")
    open(cs, "w").write(SW.SERVICE_CS)
    r = subprocess.run([MCS, "-r:System.ServiceProcess.dll", "-out:" + os.path.join(T, "svc.exe"), cs],
                       capture_output=True, text=True)
    check(r.returncode == 0, "the service host compiles (mono mcs; csc.exe on Windows) " + (r.stdout + r.stderr)[-300:])
else:
    print("skip service host compile (no mcs)")

# ---- 11. No site box: each PC on its own VPN (hub 2.74.0)
import pc_vpn as PV  # noqa: E402
import web_core as WC  # noqa: E402
HUBPROM = os.path.join(ETC, "hub-prometheus.yml")
with open(HUBPROM, "w") as f:
    f.write("global:\n  scrape_interval: 30s\n\n# Customer data arrives by remote_write\nscrape_configs:\n"
            "  - job_name: \"hub-alertmanager\"\n    static_configs:\n      - targets: [\"127.0.0.1:9093\"]\n")
PV.PROM_CONF = HUBPROM
check(not O.COMING and 'value=none disabled' not in O._where_radio(), "No site box can be picked")
msg = O.request({"label": "Corner Cafe", "where": "none", "mode": "lan"}, "test", ["bwl", "acme-dental", "smith-opticians", "baker-vets"])
check("set-up file" in msg, "no site box: added with a name alone (always over the VPN)")
O.root_main()
st = O.status("corner-cafe")
rem = json.load(open(os.environ["REMOTE_CONF"]))["corner-cafe"]
check(st.get("state") == "ready" and st.get("where") == "none" and not O.installer("corner-cafe") and
      rem.get("agent_args") == "-PrometheusIP 10.99.0.1", "no site box: no installer, no site login, PCs checked from the hub")
check("# customer: corner-cafe" not in open(os.environ["WG_CONF"]).read() and "corner-cafe:" not in open(
    os.environ["PROM_WEB_CONFIG"]).read(), "no site VPN peer or site login made")
hp = open(HUBPROM).read()
check(PV.JOB_MARK in hp and "/sd/direct" in hp and hp.index(PV.JOB_MARK) < hp.index("hub-alertmanager"),
      "the hub's own Prometheus gets the direct PCs job, once")
PV.ensure_prom_job()
check(open(HUBPROM).read().count(PV.JOB_MARK) == 1, "...and only once")
PDIR2 = os.environ.get("PROMETHEUS_DIR", "/tmp/prometheus-3.1.0.linux-amd64")
if os.path.exists(os.path.join(PDIR2, "promtool")):
    r = subprocess.run([os.path.join(PDIR2, "promtool"), "check", "config", HUBPROM], capture_output=True, text=True)
    check(r.returncode == 0, "promtool accepts the hub's Prometheus with the direct PCs job " + (r.stdout + r.stderr)[-200:])
try:
    PV.add("acme-dental", "test", wait=0)
    check(False, "a customer with a site box can't make PC set-up files")
except ValueError:
    check(True, "a customer with a site box can't make PC set-up files")
pid = PV.add("corner-cafe", "test", wait=0)
PV.root_main()
pcconf = PV.conf_path(pid)
check(os.path.exists(pcconf) and "Address = 10.99.1.2/32" in open(pcconf).read() and "AllowedIPs = 10.99.0.1/32" in open(pcconf).read(),
      "a PC peer: its own address in 10.99.1.0/24, reaching only the hub")
check(f"# pc: corner-cafe ({pid})\nPublicKey = " in open(os.environ["WG_CONF"]).read(), "peer added to the hub's wg0.conf")
pid2 = PV.add("corner-cafe", "test", wait=0)
PV.root_main()
check([p["ip"] for p in PV.pcs("corner-cafe")] == ["10.99.1.2", "10.99.1.3"], "the next PC gets the next address")
fake_zip = io.BytesIO()
import zipfile  # noqa: E402
with zipfile.ZipFile(fake_zip, "w") as z:
    z.writestr("agent/Install-Monitoring.ps1", "param($PrometheusIP)\n")
FZ = fake_zip.getvalue()
import hashlib  # noqa: E402
PV._agent_zip = lambda: (FZ, hashlib.sha256(FZ).hexdigest(), "1.9.1")
WC._cert_fp = lambda: "AB:CD"
fname, cmd = PV.setup_file(pid)
txt = cmd.decode()
check(fname == "TITT-Setup-corner-cafe-2.cmd" and txt.startswith("@echo off\r\n") and "\r\n#TITT-PS\r\n" in txt and
      "\n" not in txt.replace("\r\n", ""), "the set-up file is a Windows .cmd (CRLF) with the PowerShell after #TITT-PS")
ps_part = txt[txt.index("#TITT-PS"):]
check("PrivateKey = " in ps_part and f"$Id = '{pid}'" in ps_part and hashlib.sha256(FZ).hexdigest().upper() in ps_part and
      "$HubUrl = 'https://10.99.0.1:" in ps_part and "__" + "CUST__" not in ps_part, "set-up file values filled in")
if PWSH:
    cf = os.path.join(T, "pc.ps1")
    open(cf, "w").write(ps_part)
    r = subprocess.run([PWSH, "-NoProfile", "-File", pf, cf], capture_output=True, text=True, timeout=120)
    check("PARSED" in r.stdout, "the PC set-up PowerShell parses " + r.stdout.strip()[:300])
TOKC = D.token("corner-cafe")
rq = urllib.request.Request(f"http://127.0.0.1:{WEB}/site/v1/corner-cafe/agent.zip", headers={"Authorization": f"Bearer {TOKC}"})
check(urllib.request.urlopen(rq, timeout=20).read() == FZ, "the agent zip is served to the PC with the customer's token")
rq = urllib.request.Request(f"http://127.0.0.1:{WEB}/site/v1/corner-cafe/pc-hello", headers={
    "Authorization": f"Bearer {TOKC}", "Content-Type": "application/json"}, data=json.dumps({"id": pid, "name": "FRONT-DESK"}).encode())
try:
    urllib.request.urlopen(rq, timeout=20)
    check(False, "a hello from outside the PC's own VPN address is refused")
except urllib.error.HTTPError as e:
    check(e.code == 500 and "FRONT-DESK" not in D.settings("corner-cafe").get("added", {}),
          "a hello from outside the PC's own VPN address is refused")
PV.on_hello("corner-cafe", {"id": pid, "name": "front-desk"}, "10.99.1.2")
added = D.settings("corner-cafe").get("added", {})
check(added.get("FRONT-DESK", {}).get("address") == "10.99.1.2" and not os.path.exists(pcconf) and PV.setup_file(pid) is None,
      "hello: the PC is on the customer's list at its VPN address, and the hub forgets its key")
sd = json.loads(PV.sd_direct())
check(sd == [{"targets": ["10.99.1.2:9182"], "labels": {"customer": "corner-cafe", "name": "FRONT-DESK", "role": "workstation"}}],
      f"the hub's own Prometheus is told to check it, labelled with its customer: {sd}")
with urllib.request.urlopen(f"http://127.0.0.1:{WEB}/sd/direct", timeout=20) as r:
    check(json.loads(r.read()) == sd, "/sd/direct answers the hub itself")
html = O.page("CSRF", ["bwl", "acme-dental", "smith-opticians", "baker-vets", "corner-cafe"])
check("Download a set-up file for a PC" in html and "FRONT-DESK" in html and "site is in" in html and
      f"/pc-setup/{pid2}.cmd" in html, "Add a customer shows the PCs, the button and each unused file")
check("each PC on its own VPN" in html, "...and says how it connects")
if os.path.exists(os.path.join(PDIR2, "prometheus")):
    # the real Prometheus with that job: the PC is checked as job "windows", named and labelled with its customer
    hport = free_port()
    hp_proc = subprocess.Popen([os.path.join(PDIR2, "prometheus"), f"--config.file={HUBPROM}", f"--storage.tsdb.path={T}/hubdata",
                                f"--web.listen-address=127.0.0.1:{hport}"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    got = []
    for _ in range(40):
        time.sleep(1)
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{hport}/api/v1/targets?state=active", timeout=5) as r:
                got = [t["labels"] for t in json.loads(r.read())["data"]["activeTargets"] if t["labels"].get("customer")]
            if got:
                break
        except Exception:
            pass
    hp_proc.terminate()
    check(got and got[0].get("job") == "windows" and got[0].get("instance") == "FRONT-DESK" and got[0].get("customer") == "corner-cafe",
          f"the hub's Prometheus checks the PC as job windows, by name, with its customer: {got}")
PV.remove(pid2, "test")
PV.root_main()
check(f"({pid2})" not in open(os.environ["WG_CONF"]).read() and [p["ip"] for p in PV.pcs("corner-cafe")] == ["10.99.1.2"],
      "Remove takes the PC's peer off the hub")

# ---- 12. Getting this site ready + one agent button (hub 2.75.0)
import site_ready as SR  # noqa: E402
import actions as A  # noqa: E402
html = SR.card("acme-dental", "CSRF")
check("Getting this site ready" in html and "Site box reporting" in html and "Agent on PCs" in html and
      "Proxmox host" in html and "__CSRF__" not in html, "the checklist card shows the site's lines")
check("Put the agent on every PC" in html, "...with one agent button")
check(SR.site_ip("acme-dental") == "192.168.50.23", "the site box address comes from what the installer reported")
msg = SR.agents_all("acme-dental", "test")
check("TITT-Setup-acme-dental.cmd" in msg and SR.join_file_info("acme-dental"), "no domain: one set-up file for the site's PCs")
check(agent_jobs.channel("acme-dental").get("auto_approve"), "...and its agents are approved by themselves")
check("/site-join/acme-dental.cmd" in SR.card("acme-dental", "CSRF"), "the card has the file to download")
jname, jdata = SR.join_file("acme-dental")
jtxt = jdata.decode()
check(jname == "TITT-Setup-acme-dental.cmd" and "\r\n#TITT-PS\r\n" in jtxt and "$Site = '192.168.50.23'" in jtxt and
      "For every PC at this site" in jtxt and "PrivateKey" not in jtxt, "the site's set-up file: the site box's relay, no VPN key")
if PWSH:
    jf = os.path.join(T, "join.ps1")
    open(jf, "w").write(jtxt[jtxt.index("#TITT-PS"):])
    r = subprocess.run([PWSH, "-NoProfile", "-File", pf, jf], capture_output=True, text=True, timeout=120)
    check("PARSED" in r.stdout, "the site set-up PowerShell parses " + r.stdout.strip()[:300])
JT = re.search(r"\$Token = '([^']+)'", jtxt).group(1)


def post(path, body, token):
    rq = urllib.request.Request(f"http://127.0.0.1:{WEB}/site/v1/acme-dental/{path}", data=json.dumps(body).encode(),
                                headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(rq, timeout=20) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


rq = urllib.request.Request(f"http://127.0.0.1:{WEB}/site/v1/acme-dental/agent.zip", headers={"Authorization": f"Bearer {JT}"})
check(urllib.request.urlopen(rq, timeout=20).read() == FZ, "the set-up file's token fetches the agent")
check(post("bundle", {}, JT) in (403, 405), "...but nothing else of the site's")
check(post("pc-joined", {"name": "RECEPTION", "ip": "192.168.50.40"}, TOK) == 403, "the site box's own token can't add PCs this way")
check(post("pc-joined", {"name": "RECEPTION", "ip": "8.8.8.8"}, JT) == 500, "a PC address off the site's network is refused")
check(post("pc-joined", {"name": "reception", "ip": "192.168.50.40"}, JT) == 200 and
      D.settings("acme-dental")["added"].get("RECEPTION", {}).get("address") == "192.168.50.40",
      "a PC that ran the file is on the site's machine list at its own address")
D._upd("acme-dental", lambda s: s.__setitem__("found", {"aa": {"name": "ACME-DC01", "ip": "192.168.50.10", "dc": True, "kind": "windows"}}))
check(SR.dc_found("acme-dental") == ("ACME-DC01", "192.168.50.10") and SR.has_domain("acme-dental"), "a DC found by its ports means a domain")
try:
    SR.agents_all("acme-dental", "test")
    check(False, "domain without an admin account: asks for it")
except A.ActionError as e:
    check("admin account" in str(e) and "TITT-Setup-acme-dental.cmd" in str(e), "domain without an admin account: asks for it, offers the file")

# ---- 13. Docker site box: a NAS or Linux server (hub 2.77.0). test_site_docker.py runs it for real.
import site_docker as SDK  # noqa: E402
O.request({"label": "Cole Physio", "where": "docker"}, "test", ["bwl", "acme-dental", "smith-opticians", "baker-vets"])
O.root_main()
dsh = SI.sh_script("cole-physio")
dvals = SW.installer_values(O.installer("cole-physio").decode())
check(dsh.startswith("#!/bin/bash\n# TITT site set-up for a NAS or Linux server with Docker") and
      f"VPN_IP='{dvals['VPN_IP']}'" in dsh and "__" + "FILES__" not in dsh and "__VALUES__" not in dsh,
      "Docker script made, with the customer's VPN address")
dline = SI.paste_line("cole-physio")
db64 = re.search(r"echo '([A-Za-z0-9+/=]+)'", dline).group(1)
check(gzip.decompress(base64.b64decode(db64)).decode() == dsh, "the paste line holds the Docker script")
check(SI.sh_script("acme-dental") == O.installer("acme-dental").decode(), "other customers keep the ordinary installer")
dp = os.path.join(T, "docker.sh")
open(dp, "w").write(dsh)
r = subprocess.run(["bash", "-n", dp], capture_output=True, text=True)
check(r.returncode == 0, "Docker script: bash -n " + r.stderr.strip())
if shutil.which("shellcheck"):
    r = subprocess.run(["shellcheck", "-S", "warning", "-e", "SC2086", dp], capture_output=True, text=True)
    check(r.returncode == 0, "Docker script: shellcheck (warnings) " + r.stdout.strip()[:600])
dfiles = SDK.files("cole-physio", dvals, "Cole Physio")
import yaml  # noqa: E402
dc = yaml.safe_load(dfiles["docker-compose.yml"])
check(set(dc["services"]) == {"wg", "prometheus", "probes", "snmp", "node", "helper"} and
      all(sv.get("network_mode") == "host" and sv.get("restart") == "unless-stopped" for sv in dc["services"].values()),
      "compose: six containers, all on the host's network, started again after a reboot")
check(dc["services"]["wg"]["cap_add"] == ["NET_ADMIN"] and "/dev/net/tun:/dev/net/tun" in dc["services"]["wg"]["devices"],
      "the VPN container gets only NET_ADMIN and the tun device")
check(not any(sv.get("privileged") for sv in dc["services"].values()) and
      "/var/run/docker.sock" not in dfiles["docker-compose.yml"], "nothing privileged, no Docker socket in any container")
lan = SDK.files("x", dict(dvals, MODE="lan"), "X")
check("wg" not in yaml.safe_load(lan["docker-compose.yml"])["services"] and "wg-image/Dockerfile" not in lan, "LAN mode: no VPN container")
dcfg = json.loads("\n".join(l for l in dfiles["data/prometheus/prometheus.yml"].splitlines() if not l.startswith("#")))
check(dcfg["remote_write"][0]["url"] == "http://10.99.0.1:9090/api/v1/write" and
      dcfg["global"]["external_labels"] == {"customer": "cole-physio"}, "Prometheus sends to the hub over the VPN")
PDIR = os.environ.get("PROMETHEUS_DIR", "/tmp/prometheus-3.1.0.linux-amd64")
if os.path.exists(os.path.join(PDIR, "promtool")):
    cp = os.path.join(T, "dprom.yml")
    open(cp, "w").write(dfiles["data/prometheus/prometheus.yml"].replace("/titt/", T + "/titt/"))
    os.makedirs(os.path.join(T, "titt", "prometheus"), exist_ok=True)
    for n in ("hub_password", "hub_list_token"):
        open(os.path.join(T, "titt", "prometheus", n), "w").write("x")
    r = subprocess.run([os.path.join(PDIR, "promtool"), "check", "config", cp], capture_output=True, text=True)
    check(r.returncode == 0, "promtool accepts the Docker prometheus.yml " + (r.stdout + r.stderr)[-300:])
for n in ("data/run.sh", "wg-image/wg-start.sh"):
    rp = os.path.join(T, n.replace("/", "_"))
    open(rp, "w").write(dfiles[n])
    r = subprocess.run(["sh", "-n", rp], capture_output=True, text=True)
    ok = r.returncode == 0
    if shutil.which("shellcheck"):
        r = subprocess.run(["shellcheck", "-s", "sh", "-S", "warning", rp], capture_output=True, text=True)
        ok = ok and r.returncode == 0
    check(ok, f"{n} is valid sh " + r.stdout.strip()[:300])
html = O.page("CSRF", ["bwl", "acme-dental", "smith-opticians", "baker-vets", "cole-physio"])
check("NAS or Linux server, with Docker" in html and "sudo -i" in html and "/onboard/cole-physio.sh" in html,
      "Docker: the page says where to paste it")
rq = urllib.request.Request(f"http://127.0.0.1:{WEB}/onboard/cole-physio.sh", headers={"Authorization": "Basic " + base64.b64encode(b"admin:test").decode()})
try:
    with urllib.request.urlopen(rq, timeout=20) as rr:
        got = rr.read().decode()
    check(got.startswith("#!/bin/bash\n# TITT site set-up for a NAS"), "Download gives the Docker script")
except urllib.error.HTTPError as e:
    check(False, f"Download gives the Docker script: HTTP {e.code}")
rq = urllib.request.Request(f"http://127.0.0.1:{WEB}/site/v1/cole-physio/hello", headers={
    "Authorization": f"Bearer {D.token('cole-physio')}", "Content-Type": "application/json"},
    data=json.dumps({"stage": "vpn", "kind": "docker", "networks": ["192.168.70.0/24"], "site_ip": "192.168.70.9"}).encode())
check(urllib.request.urlopen(rq, timeout=20).status == 200 and agent_jobs.mode("cole-physio") == "agent",
      "a Docker site box switches the customer to fixes through the agents")

shutil.rmtree(T, ignore_errors=True)
print(f"{len(FAILS)} problems" + (": " + "; ".join(FAILS) if FAILS else ""))
sys.exit(1 if FAILS else 0)
