# Remote updates & restarts: setup guide (WinRM)

> **Most customers don't need this any more.** Since hub 2.58.0 each PC's agent fetches its jobs from the hub over
> the **job channel** ([docs/job-channel.md](docs/job-channel.md), INSTALL-GUIDE Part AP), so the hub needs no service
> account, no Group Policy for WinRM and no way in. Updates, restarts and fixes are on each machine's **Fix it** tab
> and **Customer > Patch nights**. This guide is how the first site was set up over WinRM, kept for customers that
> still use "WinRM only" mode. Names and addresses in it are that site's.

What you get: on **http://10.0.80.115:8080 → Updates & restarts** you pick a machine and can
* **Scan** for missing updates, or **install** them (security/critical only, or all except drivers),
  optionally restarting if Windows needs it,
* **restart** now (2-minute warning to users) or at a set time tonight, or cancel a pending restart,
* see each job's progress and results, and an **audit log** of who did what.

Safety built in:
* only these actions exist: no "run any command" box
* WinRM on each machine only accepts connections from the BWL Prometheus server, and the
  tunnel only forwards WinRM (port 5985) from the hub
* a service account that is local admin on servers/PCs; domain controllers are excluded unless
  you opt in (section 6), which needs the account to be an administrator on the DCs
* restarts need the machine name typed in; partner machines (the two hosts, the two DCs)
  can't be restarted within an hour of each other, or while the partner is down
* every action and result is logged and emailed to you

Do the steps in order.

---------------------------------------------------------------------------------
## 1 + 2. Service account and Group Policy (tailored to the BWL AD)

BWL's machines live under **MyBusiness > Computers** (Desktops, Laptops, Servers,
Terminal Servers). The DCs are in **Domain Controllers**, so linking at
*MyBusiness > Computers* covers every server, terminal server, desktop and laptop and
leaves the DCs alone, which is what we want.

**a. The account: `BWL\SvcAccount`** (your existing service account).
The hub logs in to the servers as this account, and the GPO below makes it a local admin
on them. First check that it is *not* a Domain Admin. On BWLDC-2k25, in PowerShell:
```powershell
Get-ADPrincipalGroupMembership SvcAccount | Select-Object Name
```
If the list includes **Domain Admins**, **Enterprise Admins**, **Administrators** or
**Schema Admins**, don't use it for this. Its password sits on the hub, so anyone who got into
the hub would then control the whole domain, DCs included. In that case create a dedicated
account instead (e.g. `svc-monitor-patch` in MyBusiness > Users > Active Users, long random
password, *Password never expires*, no groups) and use that name wherever this guide says
SvcAccount. A dedicated account is safer anyway: if it ever leaks you can disable it without
breaking whatever else SvcAccount runs, and the audit log shows exactly what the hub did.

**b. One GPO for everything** (Group Policy Management):
1. Expand brightwell.local > MyBusiness, right-click **Computers** →
   *Create a GPO in this domain, and Link it here…* → name **Monitoring**.
2. Right-click **Monitoring** → Edit:
   * *Computer Configuration → Preferences → Control Panel Settings → Local Users and Groups*
     → right-click → New → Local Group → Action **Update**, Group name
     **Administrators (built-in)** → Members **Add…** → `BWL\SvcAccount` → OK.
   * *Computer Configuration → Policies → Windows Settings → Scripts (Startup/Shutdown)* →
     **Startup** → **Scripts** tab → Add:
     * Script Name: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
     * Script Parameters:
       `-ExecutionPolicy Bypass -File \\brightwell.local\Data\Shared\IT\step4-agent-windows\agent\Install-Monitoring.ps1 -PrometheusIP 192.168.60.21 -EnableRemoteUpdates`
3. Share permissions: the `IT\step4-agent-windows` folder must be readable by **Domain Computers**
   (startup scripts run as the computer account).

**c. Apply it now on the servers** (they rarely restart, so don't wait for the startup script):
on each of BWLHV003, BWLHV004, BWLAPP01, BWLAPP02, BWLFS01 and BWLTS002,
PowerShell as Administrator:
```powershell
gpupdate /force
powershell -ExecutionPolicy Bypass -File \\brightwell.local\Data\Shared\IT\step4-agent-windows\agent\Install-Monitoring.ps1 -PrometheusIP 192.168.60.21 -EnableRemoteUpdates
```
PCs and laptops pick up both settings at their next restart.

**d. Not live:** BWLFS02 and BWLTS001 are in AD but not in use. Leave them out of the
Prometheus target lists. AZUREADSSOACC is not a real machine (it's the Entra ID single sign-on
account), so ignore it too.

## 3. Let the hub reach the BWL network (WinRM only)

**On the BWL Prometheus container (192.168.60.21):**
```bash
apt install -y iptables
ip -br addr          # note the LAN interface name, usually eth0
echo 'net.ipv4.ip_forward=1' > /etc/sysctl.d/99-monitoring.conf && sysctl -p /etc/sysctl.d/99-monitoring.conf
nano /etc/wireguard/wg0.conf
```
Add these lines in the **[Interface]** section (change `eth0` if yours differs):
```
PostUp = iptables -A FORWARD -i wg0 -s 10.99.0.1 -o eth0 -p tcp --dport 5985 -j ACCEPT; iptables -A FORWARD -i eth0 -o wg0 -m state --state ESTABLISHED,RELATED -j ACCEPT; iptables -A FORWARD -i wg0 -j DROP; iptables -t nat -A POSTROUTING -s 10.99.0.1 -o eth0 -j MASQUERADE
PostDown = iptables -D FORWARD -i wg0 -s 10.99.0.1 -o eth0 -p tcp --dport 5985 -j ACCEPT; iptables -D FORWARD -i eth0 -o wg0 -m state --state ESTABLISHED,RELATED -j ACCEPT; iptables -D FORWARD -i wg0 -j DROP; iptables -t nat -D POSTROUTING -s 10.99.0.1 -o eth0 -j MASQUERADE
```
```bash
systemctl restart wg-quick@wg0 && ping -c2 10.99.0.1
```

**Container updates (hub 2.46.0, INSTALL-GUIDE Part AL)** also need SSH from the hub to the Proxmox host only. To allow
it (now and after restarts), on the same container run (change the address if your Proxmox host differs):
```bash
H=192.168.60.20; R="FORWARD -i wg0 -s 10.99.0.1 -o eth0 -d $H -p tcp --dport 22 -j ACCEPT"
iptables -C $R 2>/dev/null || iptables -I $R; grep -q "dport 22" /etc/wireguard/wg0.conf || sed -i "s|^PostUp = |PostUp = iptables -I $R; |; s|^PostDown = |PostDown = iptables -D $R; |" /etc/wireguard/wg0.conf
```

**On the hub (10.0.80.115):**
```bash
nano /etc/wireguard/wg0.conf
```
In the `[Peer]` block marked `# customer: bwl`, change the AllowedIPs line to:
```
AllowedIPs = 10.99.0.11/32, 192.168.60.0/24
```
```bash
systemctl restart wg-quick@wg0
nc -zv -w3 192.168.60.21 22 ; nc -zv -w3 BWLHV003-IP 5985   # second one should say "succeeded"
```
(`apt install -y netcat-openbsd` if `nc` is missing. Use BWLHV003's real 192.168.60.x address.)

## 4. Hub software and settings

Copy the latest `step3-alert-assistant.tar.gz` to the hub as usual, then:
```bash
cd /root && rm -rf step3 && tar xzf step3-alert-assistant.tar.gz && cd step3 && bash install.sh
cp remote.json.example /etc/alert-assistant/remote.json
nano /etc/alert-assistant/remote.json        # check names; anything in "exclude" is never touched
read -s -p "SvcAccount password: " P && echo "$P" > /etc/alert-assistant/bwl-winrm.pass && unset P; echo
chown root:alert-assistant /etc/alert-assistant/remote.json /etc/alert-assistant/bwl-winrm.pass
chmod 640 /etc/alert-assistant/remote.json /etc/alert-assistant/bwl-winrm.pass
systemctl restart monitoring-hub
```

## 5. Try it safely

1. Open http://10.0.80.115:8080 → **Updates & restarts** → pick a PC or BWLAPP02.
2. Windows Update: **Scan only** → Start. Refresh after a minute or two: the job should show the
   missing updates. That proves WinRM, the account and the job script all work.
3. Then try **Download and install / Security / Don't restart** on the same machine.
4. Restart test: pick a quiet machine, choose a time, type its name, Restart. Use **Cancel any
   pending restart** to undo.
5. For a Hyper-V host, click **Show this host's VMs** first and check each VM's "on host
   shutdown" action (Save or Shut down is fine; *Turn off* risks data loss and should be changed).

## If something fails
* "No 192.168.60.x address known": the machine's exporter isn't reporting its IP; check it's up.
* Timeouts: step 3 (tunnel/route) or the Windows firewall rule from step 2.
* "Access is denied": the account isn't in the machine's local Administrators yet (step 1, gpupdate).
* Hub log: `journalctl -u monitoring-hub -n 50 --no-pager`; machine side: `C:\ProgramData\monitoring\jobs\`.

## 6. Including the domain controllers (added 11 Dec 2026)

**Be aware first:** on a domain controller there is no "local" admin. To patch and restart DCs,
SvcAccount has to be in the domain's built-in **Administrators** group, which makes it as powerful
as a Domain Admin. Its password is stored on the hub, so the hub must be kept locked down:
root password only you know, Proxmox console not shared, no other services on that container.

1. **Give SvcAccount rights on the DCs.** In AD Users and Computers go to **Builtin > Administrators**,
   then Members > Add > `SvcAccount`. Also open SvcAccount > Account tab and tick
   **Account is sensitive and cannot be delegated**. Don't add it to *Protected Users*, because
   that blocks the login method the hub uses.
   Don't link the "Monitoring" GPO to the Domain Controllers OU.
2. **On each DC** (BWLDC001, then BWLDC-2k25), in PowerShell as Administrator:
   ```powershell
   powershell -ExecutionPolicy Bypass -File \\brightwell.local\Data\Shared\IT\step4-agent-windows\agent\Install-Monitoring.ps1 -PrometheusIP 192.168.60.21 -EnableRemoteUpdates
   ```
   This opens WinRM to the monitoring container only and installs the update job script.
3. **On the hub,** remove the DCs from the exclude list but keep them as a pair, so they're never
   restarted within an hour of each other:
   ```bash
   sed -i 's/"exclude": \["BWLDC001", "BWLDC-2k25"\]/"exclude": []/' /etc/alert-assistant/remote.json
   grep -A1 never_together /etc/alert-assistant/remote.json
   ```
   No restart is needed: the hub reads the file each time.
4. **Test:** open BWLDC001 (Machines, or type it in Find a machine), go to Fix it, and run **Scan only**.

Patch nights now include the DCs: they go in the first waves with the other servers, one DC per
wave, before the Hyper-V hosts. Quick fixes work on them too. To exclude them again, put the
names back in `"exclude"`.
