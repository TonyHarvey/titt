# Install guide

## Start here

**Want the short version with pictures?** See [docs/guides/INSTALL.md](docs/guides/INSTALL.md) (set-up in 9 steps) and
[docs/guides/USER-GUIDE.md](docs/guides/USER-GUIDE.md) (day-to-day use). This file is the full technical guide.

The parts below were written as the hub grew, so they read like a diary. To set up a hub from scratch you only need these,
in this order. After that, **Settings > Hub health > Set-up checklist** in the hub shows what's done and what's left,
worked out from what the hub can see, with a link to each step:

1. **Install the hub:** Part AC (Proxmox container, a VM, a Raspberry Pi or Docker). The installer asks for the admin
   password, the alert email account and an AI key.
2. **Sign-in and two-step codes:** Part AD. **Backups, phone alerts and HTTPS:** Part R. **Off-hub safety** (outside
   watch and a backup copy on another machine): Settings > Hub upkeep, see hub 2.57.0 in the CHANGELOG.
   **The phone app:** Part AI.
3. **Add a customer with one paste:** Part AW (Proxmox, Hyper-V, Windows services, Docker on a NAS, or no site box).
   It replaces Parts Y, T and the separate internet set-up for new sites.
4. **Get the agent on the PCs:** Part AW steps 5 and 6 (**Put the agent on every PC**, then **Extras** for iDRAC/iLO,
   switches and the phone system). Part W (discovery) finds any PCs that were missed; Part C is for doing one by hand.
5. **How the hub runs fixes:** the job channel, Part AP. New agents join it by themselves, so no admin passwords are
   needed. Only for customers that still use WinRM: admin accounts, Part AK.
6. The site helper (Part AU) keeps each site box set up by itself. Customer > Agents > Getting this site ready and
   Site setup show if anything needs a look.
7. Optional: patch nights (Part E), Proxmox container and host updates (Part AL), Microsoft 365, Sophos and the UPS
   (Part S), Zammad tickets (Part AN), logs and dashboards with Grafana and Loki (Part AS), firewall exceptions (Part AV).

Everything after this is the full history: what each version added and how to switch it on.

---------------------------------------------------------------------------------

Do the parts in order. Commands are copy-paste; replace anything in CAPITALS.

(The parts from here to Part AB were written for the first site in December 2026. File names such as
`step3-alert-assistant.tar.gz` are now the release files `hub-X.Y.Z.tar.gz` and `agent-X.Y.Z.zip`.)

---------------------------------------------------------------------------------
## Part A: Hub (10.0.80.115)

**A1. Copy the bundle** (Windows PowerShell on your PC):
```powershell
scp $env:USERPROFILE\Downloads\step3-alert-assistant.tar.gz root@10.0.80.115:/root/
ssh root@10.0.80.115
```

**A2. Install** (now on the hub):
```bash
cd /root && rm -rf step3 && tar xzf step3-alert-assistant.tar.gz
cd step3 && bash install.sh
```
It keeps your existing `/etc/alert-assistant/config.env` and Alertmanager email
settings. Ignore the ">> Review hub-config/alertmanager.yml" message: your
Alertmanager is already set up, so **don't** copy that file again.

**A3. Start everything:**
```bash
systemctl daemon-reload
systemctl enable --now monitoring-hub selfcheck.timer
```

**A4. Check:**
```bash
systemctl is-active prometheus alertmanager monitoring-hub
systemctl list-timers selfcheck.timer hub-backup.timer --no-pager
ls /etc/prometheus/rules/
```
Expected: three `active` lines, both timers listed, and the rules folder shows
`customer_rules.yml  hub_rules.yml  security_hygiene_rules.yml`.

**A5. First vulnerability check** (sends one catch-up `[SECURITY]` email if anything applies):
```bash
systemctl start vuln-watch && journalctl -u vuln-watch -n 20 --no-pager
```

**A6.** Open **http://10.0.80.115:8080** (admin + your hub password). You should see
the Overview dashboard, with tabs for Investigate, Updates, Security and Queries. It works on a phone too.

---------------------------------------------------------------------------------
## Part B: BWL Prometheus container (192.168.60.21)

Log in to it (from a PC on the BWL network: `ssh root@192.168.60.21`, or from the
hub through the tunnel: `ssh root@10.99.0.11`).

**B1. Back up the config:**
```bash
cp /etc/prometheus/prometheus.yml /etc/prometheus/prometheus.yml.bak-$(date +%F)
```

**B2. Create the machine lists.** Use the real Windows *computer names* (what
`hostname` shows on each machine). Add as many lines as you need.
```bash
mkdir -p /etc/prometheus/targets

cat > /etc/prometheus/targets/hosts.yml <<'X'
- targets: ["BWLHV003:9182", "BWLHV004:9182"]
  labels:
    role: hyperv-host
X

cat > /etc/prometheus/targets/servers.yml <<'X'
- targets: ["VMNAME1:9182", "VMNAME2:9182", "VMNAME3:9182"]
  labels:
    role: server
X

cat > /etc/prometheus/targets/workstations.yml <<'X'
- targets: ["PCNAME1:9182", "LAPTOP1:9182"]
  labels:
    role: workstation
X
chown -R prometheus:prometheus /etc/prometheus/targets
```
Only add a machine once the agent (Part C) is on it, otherwise it shows as "down".

**B3. Point the `windows` job at those lists:**
`nano /etc/prometheus/prometheus.yml` and find the block that starts
`- job_name: "windows"` (or the per-host `BWLHV003` / `BWLHV004` jobs if you never
switched). Delete those job blocks and put this in their place (same indentation as
the other `- job_name:` lines):
```yaml
  - job_name: "windows"
    file_sd_configs:
      - files: ["/etc/prometheus/targets/*.yml"]
    relabel_configs:
      - source_labels: [__address__]
        regex: "([^:]+):\\d+"
        target_label: instance
        replacement: "$1"
```
Leave `global:` (with `external_labels: customer: "bwl"`), `alerting:`, `rule_files:`,
the `prometheus` job and `remote_write:` exactly as they are.

**B4. Check and restart:**
```bash
/usr/local/bin/promtool check config /etc/prometheus/prometheus.yml && systemctl restart prometheus
```
From now on, adding a machine = add it to one of the list files. No restart needed.

**B5. (Recommended) Stop duplicate emails.** The hub now emails you with AI
advice, so turn off the plain emails from this container:
```bash
systemctl disable --now alertmanager
```
(If your Alertmanager runs on 192.168.60.22 instead, run that there.)

---------------------------------------------------------------------------------
## Part C: Windows machines

**C1. Put the files on a share.** Unzip `step4-agent-windows.zip`, and create a share
that all machines can read, e.g. on the file server:
`\\FILESERVER\monitoring$` (share permission: *Domain Computers* = Read, *Authenticated Users* = Read).
Copy the `agent` folder into it. Also download
`https://github.com/prometheus-community/windows_exporter/releases/download/v0.32.2/windows_exporter-0.32.2-amd64.msi`
into the same `agent` folder (next to `Install-Monitoring.ps1`; the script finds it there by itself
and copies it to the local disk before installing).

**C2. Try one PC first.** On the PC, open **PowerShell as Administrator**:
```powershell
powershell -ExecutionPolicy Bypass -File \\FILESERVER\monitoring$\agent\Install-Monitoring.ps1 -PrometheusIP 192.168.60.21
```
It should end with `OK: exporter answering` and `Done.`

**C3. Check it on the PC** (give it 1-2 minutes):
```powershell
Get-ScheduledTask -TaskName "Monitoring*" | Select TaskName, State
(Invoke-WebRequest http://localhost:9182/metrics -UseBasicParsing).Content -split "`n" |
  Select-String "windows_exporter_build_info|monitoring_inventory_timestamp|monitoring_events_timestamp"
```
Expected: two tasks (`Monitoring inventory`, `Monitoring events`) and three matching lines.

**C4. Add it to Prometheus:** add the PC name to `/etc/prometheus/targets/workstations.yml`
(Part B2). Within a minute, check on the hub: http://10.0.80.115:9090 → Query:
```
up{job="windows"}
```
The PC should show with value **1**.

**C5. Servers and Hyper-V hosts:** run the same command as C2 on each (RDP in, PowerShell as
Administrator). The script detects Hyper-V hosts by itself. It's safe on BWLHV003/004 even
though they already have 0.32.2 (it reinstalls once to add the new collectors).

**C6. All PCs automatically, with Group Policy** (on the domain controller):
1. Open **Group Policy Management** → right-click the OU containing the PCs →
   *Create a GPO in this domain, and Link it here* → name it `Monitoring agent`.
2. Edit it → *Computer Configuration → Policies → Windows Settings → Scripts (Startup/Shutdown)*
   → double-click **Startup** → **Scripts** tab (not the PowerShell tab) → **Add**:
   * Script Name: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
   * Script Parameters:
     `-ExecutionPolicy Bypass -File \\FILESERVER\monitoring$\agent\Install-Monitoring.ps1 -PrometheusIP 192.168.60.21`
3. OK → close. PCs install the agent at their next restart (it skips the install if it's already done).
4. Add each PC's name to `workstations.yml` as they come online.

---------------------------------------------------------------------------------
## Part D: Urgent (NemesIIS)
Install the December 2026 .NET Framework update (KB5139776) and the December cumulative
update on the hosts and every VM, then **restart** them, starting with any server running
IIS / RD Web Access. Afterwards, run on the hub:
```bash
cd /opt/alert-assistant/app && sudo -u alert-assistant bash -c 'set -a; . /etc/alert-assistant/config.env; /opt/alert-assistant/venv/bin/python vuln_watch.py --cve CVE-2026-142748'
```
It should report the machines as patched once the inventory has updated (overnight, or
run the "Monitoring inventory" scheduled task by hand).

## Part E: Update with fixes, patch nights, backups, self-checks, monthly report (11 Dec 2026)

**E1. Hub.** Copy the new `step3-alert-assistant.tar.gz` to the hub, then:
```bash
cd /root && rm -rf step3 && tar xzf step3-alert-assistant.tar.gz && cd step3 && bash install.sh
```
This keeps your config.env, remote.json, silences and history. It adds the PDF libraries, the new
alert rules and three timers: self-check (every 5 min), patch night (checks every 10 min, **off**
until you switch it on) and the monthly report (1st of the month, 08:00).

**E2. New settings.** Add these to `/etc/alert-assistant/config.env` (`nano /etc/alert-assistant/config.env`):
```
HUB_URL=http://10.0.80.115:8080
REPORT_PROVIDER_NAME=Your business name
CUSTOMER_NAMES=bwl=Brightwell Ltd
HEARTBEAT_URL=
```
`HEARTBEAT_URL` is optional but recommended (from hub 2.57.0 you can paste it on Settings > Hub upkeep > Off-hub safety instead). Make a free check at https://healthchecks.io
(period 5 minutes, grace 10 minutes) and paste its ping URL. If the whole hub goes down, the
hub can't email you, but healthchecks.io will. Then:
```bash
systemctl restart monitoring-hub && systemctl start selfcheck.service
cd /opt/alert-assistant/app && /opt/alert-assistant/venv/bin/python selfcheck.py --print
```
Every line should say OK.

**E3. Windows agent (backup checks).** Copy the new `agent` folder from `step4-agent-windows.zip`
over `\\brightwell.local\Data\Shared\IT\step4-agent-windows\agent\`. The new file is
`Write-Backup.ps1`. Machines pick it up at their next restart (via the GPO). To update BWLHV003
and BWLHV004 now, run the installer on each as before (it's quick when the exporter is already
installed).

**E4. Acronis.** For the hub to see backup results, open each Acronis backup plan, go to
**Backup options > Windows event log**, and switch on logging of all events (or at least errors
and information). Until then you'll get one "can't see backup results" notice per machine after 2 days.

**E5. Try it.**
* **Fix it buttons:** alert emails for a stopped service, a full disk, a stopped VM, old antivirus
  definitions or Defender turned off now have a green **Fix it** button. It opens the hub, shows
  exactly what will run, and does nothing until you press **Approve and run**. The same fixes are on
  a machine's **Fix it** tab. DCs are excluded, as before.
* **Ignore this alert:** use the button in any email, or the **Ignore** link on the Overview, to choose
  4 hours up to permanently. See and undo them under Overview > **Ignored alerts**.
* **Flapping:** an alert that fires 3 or more times in 6 hours gets one "[FLAPPING]" email, then stays
  quiet for 12 hours.
* **Patch nights:** go to Updates > **Patch night**, pick e.g. 2nd Wednesday at 22:00, tick **Enabled**,
  then press Save. Servers go first, then BWLHV003, then BWLHV004. You get one summary email at the end.
* **Monthly report:** to test it now, run
  `cd /opt/alert-assistant/app && sudo -u alert-assistant bash -c 'set -a; . /etc/alert-assistant/config.env; /opt/alert-assistant/venv/bin/python monthly_report.py --to-date'`
  The PDF is emailed to you and listed under Overview > **Monthly reports**.

## Part F: Live check, more fixes, DC and clock checks (11 Dec 2026, later)

1. **Hub:** copy the new `step3-alert-assistant.tar.gz` to the hub and run
   `cd /root && rm -rf step3 && tar xzf step3-alert-assistant.tar.gz && cd step3 && bash install.sh`
   (this loads the new alert rules too).
2. **Agent:** copy the `agent` folder from the new `step4-agent-windows.zip` over the one on the IT share.
   Machines pick it up at their next restart; run the installer on the DCs now to get AD replication checks straight away.
3. **Try it:** on the Overview, click **Live check** on any machine. Type a question (e.g. "why is it slow?")
   or leave it blank for a general AI review.

## Part G: Wake-on-LAN (11 Dec 2026, later)

1. **Hub:** copy the new `step3-alert-assistant.tar.gz` and run
   `cd /root && rm -rf step3 && tar xzf step3-alert-assistant.tar.gz && cd step3 && bash install.sh`
2. **Agent:** copy the `agent` folder from the new `step4-agent-windows.zip` over the one on the IT share.
   Each machine records its network card the next time its inventory runs (at its next restart, or 03:00).
   The hosts also record their VMs' network cards within the hour.
3. **Set it up:** on the Overview, under **PCs and laptops**, press **Set up Wake-on-LAN on all** while the PCs are on
   (or **Manage > Set up Wake-on-LAN** for one machine). It takes effect after each PC's next restart.
   If a PC still won't wake from shutdown, switch on "Wake on LAN" / "Power on by PCI-E" in its BIOS once.
   Wi-Fi-only PCs and laptops: the set-up also switches on "wake on Wi-Fi" where the card supports it, and the
   Overview marks them "Wi-Fi only: wakes from sleep". Wi-Fi can only wake a PC from sleep, not from shut down
   (the Wi-Fi radio is off when the PC is off). For those, ask users to use Sleep rather than Shut down, or plug
   them into a cable or dock when they're left overnight.
4. **Use it:** a machine that's off shows a **Wake up** button, and "machine down" alerts get a Wake up Fix it button.
   VMs are started on their Hyper-V host instead.

## Part H: One-click RustDesk "Remote" button (11 Dec 2026, later)
1. **Agent:** copy the files from the new `step4-agent-windows.zip` over the share's `agent` folder. Each machine reports
   its RustDesk ID after its next restart or at 03:00.
2. **Hub:** copy `step3-alert-assistant.tar.gz` to `/root`, then
   `cd /root && tar xzf step3-alert-assistant.tar.gz && cp step3/app/*.py /opt/alert-assistant/app/ && systemctl restart monitoring-hub`
3. Machine cards on the Overview get a **Remote** link. It opens RustDesk on the PC you're using and connects to that
   machine's ID. Your RustDesk client must be installed and pointed at your RustDesk server. You still type the
   password: it's never stored on the hub.

## Part I: Push agent updates from the hub (hub 1.1.0)
1. **Hub:** copy `step3-alert-assistant.tar.gz` to `/root`, then
   `cd /root && tar xzf step3-alert-assistant.tar.gz && cp step3/app/*.py /opt/alert-assistant/app/`
2. Add these two lines inside the `"bwl": { ... }` block of `/etc/alert-assistant/remote.json`. Put a comma after the
   line before them. They're the same path and arguments as the startup GPO:
   ```
   "agent_installer": "\\\\brightwell.local\\Data\\Shared\\IT\\step4-agent-windows\\agent\\Install-Monitoring.ps1",
   "agent_args": "-PrometheusIP 192.168.60.21 -EnableRemoteUpdates"
   ```
   Check the file with `python3 -m json.tool /etc/alert-assistant/remote.json`, then run
   `systemctl restart monitoring-hub`.
3. From now on, after you copy new agent files onto the share, use **Update agents on all online machines now** on the
   Customer > Agents tab. You can also use **Update the monitoring agent now** on a machine's Fix it tab.
   Each machine runs the installer from the share as SYSTEM, just like at startup. The badges clear within a few
   minutes. Machines that are switched off still update at their next start-up.

## If something fails
Paste the last lines of the relevant log into the chat:
* Hub: `journalctl -u monitoring-hub -n 30 --no-pager` (or `selfcheck`, `hub-backup`, `prometheus`); a scheduled job's last run is in `/var/lib/alert-assistant/scheduler-logs/<job>.log`
* Windows: `C:\ProgramData\monitoring\install.log`

## Part J: Add the Riverside office (hub 2.5.0)
Riverside's PCs (192.168.70.x) are reached over the DrayTek site-to-site VPN. The hub talks to them the same way as
the main office: through the BWL monitoring container (192.168.60.21), which forwards over the VPN.

1. **Hub:** upgrade to 2.5.0: `cd /root && rm -rf step3 && tar xzf hub-2.5.0.tar.gz && sh step3/upgrade.sh`
2. **Hub, remote.json:** `nano /etc/alert-assistant/remote.json` and change the subnet line to
   `"subnet_prefix": ["192.168.60.", "192.168.70."],`
3. **Hub, VPN route:** `nano /etc/wireguard/wg0.conf`. In the `# customer: bwl` peer, add Riverside to AllowedIPs:
   `AllowedIPs = 10.99.0.11/32, 192.168.60.0/24, 192.168.70.0/24`, then `systemctl restart wg-quick@wg0`.
   (Nothing changes on the BWL container: it already forwards WinRM to wherever the main router sends it.)
4. **Riverside router:** in LAN >> Bind IP to MAC, reserve the PCs' addresses (DT02 = .10, DT01 = .12) so they don't
   move around.
5. **Agent on the Riverside PCs:** they're in MyBusiness > Computers, so the startup GPO installs it at their next
   restart. To do it now, RDP in and run (admin):
   `powershell -ExecutionPolicy Bypass -File \\brightwell.local\Data\Shared\IT\step4-agent-windows\agent\Install-Monitoring.ps1 -PrometheusIP 192.168.60.21 -EnableRemoteUpdates`
   It opens ports 9182 and 5985 to 192.168.60.21 only.
6. **BWL Prometheus container:** copy `step4/customer/targets-riverside.yml` to `/etc/prometheus/targets/riverside.yml`.
   Prometheus picks it up by itself within a minute. If the names don't resolve from the container, use the IPs
   (`"192.168.70.12:9182", "192.168.70.10:9182"`).
7. **Check:** the PCs appear on the Overview with a "Riverside" badge. From the hub, `nc -zv -w3 192.168.70.10 5985`
   should say "succeeded"; then Fix it buttons work on them too.

## Part K: Add the Proxmox mini PC (hub 2.6.0)
The Proxmox box at 192.168.60.20 (which runs the BWL Prometheus container) is monitored with node_exporter, the
standard Linux agent. You get CPU, memory, disk space, ZFS pool health, SMART disk health, pending updates and
"restart needed" on the Overview, plus email alerts. If the whole box dies, the hub already emails
"No data from customer bwl" (Prometheus lives on it), so that case was covered before.

1. **Hub:** upgrade to 2.6.0: `cd /root && rm -rf step3 && tar xzf hub-2.6.0.tar.gz && sh step3/upgrade.sh`
   (this also loads the new Linux alert rules).
2. **Proxmox host:** in the Proxmox web UI pick the node, then **Shell**, and run:
   `apt update && apt install -y prometheus-node-exporter prometheus-node-exporter-collectors smartmontools`
   The second package adds timers that report SMART disk health, pending apt updates and "reboot required".
   Check it's running: `systemctl status prometheus-node-exporter` and `curl -s localhost:9100/metrics | grep -c ^node_`
   (a number in the hundreds).
3. **Proxmox firewall (only if you use it):** allow TCP 9100 from 192.168.60.21.
4. **BWL Prometheus container (192.168.60.21):** add the `linux` job from `step4/customer/prometheus-linux-job.yml`
   under `scrape_configs:` in `/etc/prometheus/prometheus.yml` (next to the `windows` job), then:
   `mkdir -p /etc/prometheus/targets-linux` and copy `step4/customer/targets-proxmox.yml` to
   `/etc/prometheus/targets-linux/proxmox.yml`. Change `name:` to the Proxmox host name if you prefer.
   `promtool check config /etc/prometheus/prometheus.yml && systemctl reload prometheus`
5. **Check:** within a minute or two the Overview shows a "Proxmox and Linux hosts" section with the box, and an
   "Open Proxmox" link to its web UI. It's also in the weekly report.

Fix it, Live check and the other Windows tools don't apply to Linux hosts, so the card doesn't show them.
Other Linux machines can be added the same way (another entry in the targets-linux file, `role: linux`).

## Part L: Firmware updates for the Dell and HP servers (hub 2.7.0)
Windows Update doesn't cover BIOS, iDRAC/iLO, RAID controller, network card firmware or most Dell/HP drivers.
The hub now checks these on physical servers (the card "Firmware (Dell / HP)" appears under a host's Fix it tab;
VMs don't get it, their firmware is the host's).

**Dell servers (one-time set-up per server)**
1. Download **Dell System Update (DSU)** for Windows from Dell's support site (search "Dell System Update").
   It's a file like `Systems-Management_Application_XXXXX_WN64_2.x.x.x_A00.EXE`.
2. Copy it to the server (RDP) and run it, or silently in an admin PowerShell: `.\Systems-Management_Application_...EXE /s`
   It installs to `C:\Program Files\Dell\Dell System Update`. (It also needs the Visual C++ 2015+ runtime, which
   Server 2022 normally has.)
3. In the hub: machine > Fix it > Firmware > **Check**. The first scan downloads Dell's catalogue and can take 5 to 10
   minutes; if it says "Still checking", press Check again a few minutes later. Results are kept for 6 hours
   (tick "New scan" to scan again).
4. If it lists updates, press **Approve**. Nothing runs straight away. On the next patch night, after that server's
   Windows updates, the hub runs Dell System Update and restarts the server if Dell says so. Each Hyper-V host has
   its own slot in the patch night, so both hosts are never updated or restarted at the same time. The patch night
   email says what happened, and the result shows on the machine's Fix it tab.
5. Patch nights must be switched on (Customer > Patch nights). Approve shows a warning if they're off.
   To cancel, press Cancel on the same card. Customer > Patch nights lists what's queued.

**HP / HPE servers (Gen10 and later)**
HPE has let anyone download the Service Pack for ProLiant (SPP) and System ROM for Gen10 and later since 2020,
no support contract needed. Gen9 and older still need one, so for those the hub only does a read-only check.
1. Download the SPP that matches the server: "Service Pack for ProLiant" for **Gen10/Gen10 Plus**, or the Gen11 one
   for Gen11, from support.hpe.com (search "Service Pack for ProLiant"). It's a large ISO (around 10 GB).
2. Open the ISO and copy everything in it to a folder on the file share, for example
   `\\brightwell.local\Data\Shared\IT\Firmware\SPP-Gen10`. The servers read it as their computer
   account (SYSTEM), so "Domain Computers" need read access (they already do on that share for the agent).
3. On the hub, `nano /etc/alert-assistant/remote.json` and add to the bwl section (mind the comma on the line before):
   `"spp_path": "\\\\brightwell.local\\Data\\Shared\\IT\\Firmware\\SPP-Gen10"`
   (in this file every backslash is written twice). Check with `python3 -m json.tool /etc/alert-assistant/remote.json`.
4. In the hub: the HP server > Fix it > Firmware > **Check**. HPE Smart Update Manager scans the server against the
   Service Pack (often 10 to 20 minutes; press Check again later if it says "Still checking").
5. **Approve** works the same as for Dell: it runs at the next patch night in that server's own slot, then restarts
   the server if Smart Update Manager says so.
6. When HPE releases a newer SPP (a few times a year), replace the folder's contents with the new one.

## Part M: Internet, VPN and DrayTek router monitoring (hub 2.9.0)
Two small programs on the BWL Prometheus container do the work:
* **Internet tests:** every 30 seconds it pings 1.1.1.1 and 8.8.8.8, makes a real web request, and pings the
  Riverside router across the VPN. That gives "is the internet working", ping time, packet loss and "is the VPN up".
* **Router readings (SNMP):** every minute it asks both DrayTeks for each internet connection's status, traffic
  (Mbit/s), line errors, drops and the router's uptime. Read-only, and only 192.168.60.21 is allowed to ask.

You get a new "Internet and network" section on the Overview (one card per office), email alerts (internet down,
was down, packet loss, slow, VPN to Riverside down, router restarted, internet connection down or dropping, line
errors), and the figures go into the weekly report. If the main office's only line goes down, its data can't
reach the hub, so you get "No data from customer bwl" at the time and "internet was down for about N minutes"
once it's back.

1. **Hub:** upgrade to 2.9.0 as usual: `cd /root && rm -rf step3 && tar xzf hub-2.9.0.tar.gz && sh step3/upgrade.sh`
2. **Main DrayTek (https://192.168.60.99):** System Maintenance >> **SNMP**:
   * tick **Enable SNMP Agent**
   * **Get Community:** make up a password-like word (letters and numbers, no spaces), not `public`. Note it down.
   * **Set Community:** change it to another random word too (nothing here ever writes to the router).
   * **Manager Host IP:** `192.168.60.21` (so only the monitoring container may ask)
   * leave SNMPv3 and traps off, then **OK**.
3. **Riverside DrayTek (https://192.168.70.1, through the VPN or RustDesk on a Riverside PC):** the same, with the
   **same Get Community** and Manager Host IP `192.168.60.21` (the requests arrive over the VPN from that address).
   If Riverside's router has a different LAN address, change `192.168.70.1` in `ping-riverside.yml` and `snmp-routers.yml`.
4. **Copy the files to the BWL Prometheus container (192.168.60.21):**
   `scp network-probes.tar.gz root@192.168.60.21:/root/` then on the container:
   `cd /root && rm -rf network && tar xzf network-probes.tar.gz && sh network/install-network-probes.sh`
   It downloads the official blackbox_exporter and snmp_exporter, sets them up as services that only listen on
   the container itself, and copies the target lists to `/etc/prometheus/targets-network/`.
5. **Put the community in:** `nano /etc/snmp_exporter/snmp-auth.yml`, replace `CHANGE-ME` with the Get Community
   from step 2, save, then `systemctl restart snmp_exporter`.
6. **Test** (each should print something):
   `curl -s 'http://127.0.0.1:9115/probe?module=icmp&target=1.1.1.1' | grep ^probe_success` (should end in 1)
   `curl -s 'http://127.0.0.1:9116/snmp?auth=draytek&module=if_mib&target=192.168.60.99' | grep '^ifOperStatus'`
   The second lists every router port with its name (`ifDescr="WAN1"` etc.). The hub treats ports whose name
   starts with WAN, LTE, 5G or NR as internet connections. If yours is called something else, tell me or add it to
   the `regex` under `metric_relabel_configs` in step 7. Repeat with `target=192.168.70.1` for Riverside.
7. **Prometheus jobs:** add the three jobs from `network/prometheus-network-jobs.yml` under `scrape_configs:` in
   `/etc/prometheus/prometheus.yml` (next to the `windows` and `linux` jobs, same indentation), then
   `promtool check config /etc/prometheus/prometheus.yml && systemctl reload prometheus`
8. **Check:** after a couple of minutes the Overview shows "Internet and network" with a card for the main office
   (internet, ping, router, WAN traffic) and one for Riverside (VPN, router, 5G traffic). In Prometheus on the
   container, Status >> Targets shows `network_ping`, `network_http` and `snmp` as UP.

Notes: the DrayTek's 5G signal strength isn't in the standard SNMP data, so the Riverside card shows the 5G
connection's up/down, drops, errors and traffic, not signal bars. Spare WAN ports that have never been connected
are hidden and never alert. To stop an alert you don't want (e.g. during a planned line swap), use Ignore as usual.

## Part N: Set up RustDesk from the hub (hub 2.10.0)
1. **Hub:** `cd /root && rm -rf step3 && tar xzf hub-2.10.0.tar.gz && sh step3/upgrade.sh`
2. **Get your server config string:** on a PC where RustDesk already works with your server, open RustDesk >
   Settings > Network > ID/Relay server, and press **Export server config** (it copies a long code to the clipboard).
3. **Hub:** Customer > **Agents** > RustDesk: paste the code into "Server config string", type the permanent
   password twice (8 to 64 characters, no spaces or quotes), **Save**. Both show "saved"; they're kept in
   `/var/lib/alert-assistant/rustdesk.json` (root only) and never shown again.
4. **One machine:** machine > Fix it > **Remote control (RustDesk)** > **Install and set up**. It installs RustDesk if missing (winget),
   applies the server and password as SYSTEM, and prints the RustDesk ID. The "Remote control" button appears a few
   minutes later. **All machines:** Customer > Remote access > pick "PCs and laptops" (or include servers; domain
   controllers are always skipped) > **Set up RustDesk on all**. Each machine takes up to a few minutes.
5. The machine must be on and reachable by the hub (agent installed with remote updates). Servers without winget
   (App Installer) need RustDesk installed by hand first; the set-up then just applies the settings.
To change the password later, save a new one and run "Set up RustDesk on all" again.

## Part O: High performance on desktop PCs and servers (hub 2.11.0 / agent 1.3.0)
1. **Hub and agent:** upgrade the hub, copy the `agent` folder from agent-1.3.0.zip to the share, then Customer >
   Agents > **Update agents on all online machines now**. Within a few minutes each desktop and server reports its
   power plan; the Overview shows "power saving on" on those not on High performance.
2. **Switch them now:** Customer > All PCs > Power plans > **Switch all desktops and servers to High performance**
   (or one at a time: machine > Fix it > Apps and settings > Switch to High performance). Laptops are skipped.
   Sleep and screen-off times stay as they are, so the "sleep instead of shut down" and Wake-on-LAN set-up still work.
3. **Keep it that way (Group Policy, recommended):** in Group Policy Management create a GPO "Power - High performance":
   Computer Configuration > Policies > Administrative Templates > System > Power Management >
   **Select an active power plan** = Enabled, **High Performance**. Link it to MyBusiness > Computers > **Desktops**,
   **Servers** and **Terminal Servers**, and to **Domain Controllers**. Don't link it to **Laptops**.
   Machines pick it up at the next policy refresh (or press Fix it > Refresh Group Policy). The hub keeps checking.
4. **Physical servers' BIOS (by hand, at a planned restart):** Windows can only go as fast as the BIOS allows.
   * Dell (iDRAC or F2 at boot): System BIOS > System Profile Settings > **System Profile = Performance**.
   * HP/HPE (RBSU / F9): Workload Profile = **General Peak Frequency Compute**, or Power Regulator = **Static High Performance Mode**.
   Neither is overclocking; they just stop the CPU and memory dropping into power-saving states. Do one Hyper-V host
   at a time.

## Part P: Always-on laptop VPN with WireGuard (hub 2.12.0)
Laptops get their own WireGuard tunnel to the main office. It starts when Windows starts (before anyone logs in, so
domain logon, password changes, Group Policy and monitoring all work from anywhere), pauses itself at the main office
and Riverside, and needs nothing from the user. The old L2TP VPN keeps working until you switch it off.

1. **Hub:** `cd /root && rm -rf step3 && tar xzf hub-2.12.0.tar.gz && sh step3/upgrade.sh`
2. **Main DrayTek (192.168.60.99):** VPN and Remote Access >> **WireGuard** must have a key pair (you made it for the
   Riverside tunnel). Press **Copy to Clipboard** next to **Server Public Key**. Remote Access Control must have WireGuard
   enabled (it is).
3. **Hub:** Customer > Remote access > **Laptop VPN**: paste that key and press **Save**. Check the address range
   (default 192.168.60.231 to .240) is outside the DHCP range and the L2TP pool; change it if not. Leave
   "Also reach Riverside" off unless laptop users need the Riverside PCs (many home routers use 192.168.70.x too).
4. **Try one laptop first:** that laptop > Fix it > Laptop VPN > **Set up**. The first time, the hub also finds the
   two office routers (shown under "Office networks"). The result shows the laptop's VPN address and public key.
5. **Main DrayTek, once per laptop:** VPN and Remote Access >> **Remote Dial-in User** > a free index:
   * tick **Enable this account**, Username = the laptop's name
   * Allowed Dial-In Type: **WireGuard** only
   * **Peer Public Key** = the key the hub shows for that laptop (don't use the Client Config Generator; the laptop
     already has its own key)
   * tick **Assign Static IP Address** and enter the VPN address the hub shows
   * **OK**, then press **Done** next to the laptop on the hub page so you know it's on the router. Save the router config.
6. **Test** from outside (e.g. phone hotspot): the laptop should reach `\\brightwell.local` and the main
   DrayTek's Connection Management shows the laptop under Remote Dial-in Users. Back in the office, the tunnel pauses
   within a minute (the Overview still shows the laptop as normal).
7. **The rest:** Customer > Remote access > **Set up the VPN on all laptops**, then step 5 for each. Laptops that are off are
   listed; do them when they're on.
8. **When every laptop works,** untick L2TP in Remote Access Control (or disable the L2TP dial-in users).

**Lost or stolen laptop:** delete (or untick) its Remote Dial-in User on the main DrayTek straight away; that key can
then no longer connect. **Retired laptop:** Fix it > Laptop VPN > **Remove**, then delete its Remote Dial-in User.

## Part Q: Slim down Windows (hub 2.13.0 / agent 1.3.1)
Switches off telemetry and Windows features nobody uses, to free some memory, CPU and network on PCs.

1. Upgrade the hub to 2.13.0 and copy agent 1.3.1 to the share, then press **Update agents on all** (the agent
   reports which machines are done).
2. **Try one PC first:** Machines > pick a PC > Fix it > Apps and settings > **Slim down**. Check Start, Teams,
   Outlook and printing still work as normal for that user.
3. Then Customer > All PCs > Slim down Windows > **Slim down all PCs**. Machines that are off are listed; do them later.
4. **Undo** on one machine: Fix it > Other fixes > Undo Slim down Windows. (Removed apps come back from the Microsoft Store.)

What it does: diagnostic data to the minimum (Required on Windows Pro, off on Server), telemetry service and tasks off,
widgets off, Edge doesn't stay loaded after it's closed, no Bing results in Start search, Copilot and Recall off,
Xbox services and game recording off, Fax / Maps / Retail Demo / Insider services off, PowerShell 2.0 and the old
Windows Media Player removed (finish at the next restart), Microsoft consumer apps removed for all users (Xbox,
Solitaire, Clipchamp, News, Get Help, Feedback Hub, personal Teams chat, Cortana, Copilot), promoted apps (Spotify,
TikTok, Disney+, ...) removed for new users only, and Windows updates shared between PCs on the same network.
Untouched: Windows Update, Sophos, search indexing, printing, OneDrive, Microsoft Store, work Teams, Outlook, WhatsApp.

**Keep it that way with Group Policy (optional, recommended):** new GPO "Computers - slim Windows" linked to
MyBusiness > Computers. Computer Configuration > Policies > Administrative Templates > Windows Components:
* Data Collection and Preview Builds > Allow Diagnostic Data = Enabled, "Send required diagnostic data";
  Do not show feedback notifications = Enabled.
* Widgets > Allow widgets = Disabled.
* Search > Allow Cortana = Disabled; Do not allow web search = Enabled; Don't search the web or display web results = Enabled.
* Windows AI > Turn off saving snapshots for Windows (Recall) = Enabled.
* Windows Game Recording and Broadcasting > Enables or disables Windows Game Recording = Disabled.
* Cloud Content > Turn off Microsoft consumer experiences = Enabled.
* Delivery Optimization > Download Mode = Enabled, "LAN (1)".
* Microsoft Edge (needs the Edge ADMX templates) > Startup boost = Disabled; Continue running background apps when
  Microsoft Edge is closed = Disabled.
User Configuration > Policies > Administrative Templates > Windows Components > File Explorer > Turn off display of
recent search entries in the File Explorer search box = Enabled; Windows Copilot > Turn off Windows Copilot = Enabled.

**Servers (hub 2.29.1):** "Slim down all PCs" skips servers. On a server's own Fix tab, Slim down does a smaller set: it keeps
DiagTrack, Fax, PowerShell 2.0 and Delivery Optimization as they are, and sets diagnostic data to Required.

## Part R: Hub backups, one-click upgrades, phone alerts and HTTPS (hub 2.14.0)
**Install 2.14.0 the usual way, one last time:**
`scp hub-2.14.0.tar.gz root@10.0.80.115:/root/` then on the hub
`cd /root && rm -rf step3 && tar xzf hub-2.14.0.tar.gz && sh step3/upgrade.sh`.
From now on, upgrades are done on **Settings > Hub upkeep > Upgrade the hub**: pick the hub-X.Y.Z.tar.gz file and press Upgrade.

**1. Backups (automatic).** Every night at 02:30 the hub saves its settings, secrets and history to
`/var/backups/monitoring-hub/` (14 kept). Press **Back up now** on Settings > Hub upkeep to test it.
* *Copy off the hub (recommended):* from hub 2.57.0, use **Settings > Hub upkeep > Off-hub safety > Backup copy on another
  machine**: give a second Proxmox host, a NAS with SSH or any Linux box, paste the lines it shows into that machine's
  shell, then press **Back up now**. The hub's key there can only drop backups into that one folder (newest 30 kept).
  The older way still works: mount a NAS share on the hub and set `BACKUP_COPY_DIR=/mnt/nas/monitoring-hub` in
  /etc/alert-assistant/config.env (an unprivileged Proxmox container can't mount shares, so the SSH copy is easier).
* *Proxmox backups:* in each Proxmox web UI, Datacenter > Backup > Add: nightly, mode **Snapshot**, include the hub
  container (and, on the BWL Proxmox 192.168.60.20, the Prometheus container), keep 7. To let the hub check they ran:
  Datacenter > Permissions > API Tokens > Add (user root@pam, ID `hubcheck`, leave Privilege Separation ticked; copy the
  secret it shows once), then Permissions > Add > API Token Permission: path `/`, token `root@pam!hubcheck`, role **PVEAuditor**.
  Then on the hub, in one line (fill in your values):
  `printf '{"servers":[{"url":"https://PROXMOX-IP:8006","token_id":"root@pam!hubcheck","secret":"SECRET","guests":[{"vmid":"HUB-CONTAINER-ID","name":"monitoring hub"}]}]}' > /etc/alert-assistant/proxmox-backups.json && chmod 600 /etc/alert-assistant/proxmox-backups.json && systemctl start hub-backup.service`
  Add a second server entry for the BWL Proxmox (192.168.60.20) the same way. The result shows on Settings > Hub upkeep,
  and a missing or failed Proxmox backup emails you (and pushes to your phone).

**2. Phone notifications.** Install the **ntfy** app (iPhone/Android), tap + and subscribe to a long random topic
(e.g. `bwl-hub-7Hq2x9LmP4`). On the hub page: Settings > Hub upkeep > **Email and phone alerts** > Phone notifications,
put `https://ntfy.sh/bwl-hub-7Hq2x9LmP4` (your topic) in Topic address and Save, then **Send a test notification**.
Critical alerts and hub problems now arrive on your phone (tap to open the machine). Tick warning too for more.
The same card sets the alert email (Gmail address, app password, who gets it); no config.env editing or restart
is needed since hub 2.49.0. Values saved there win over config.env; **Go back to config.env** forgets them.

**3. HTTPS.** The upgrade made a certificate; the hub now also answers on **https://10.0.80.115:8443**. To stop the
browser warning: Settings > Hub upkeep > download hub.crt, double-click > Install Certificate > Local Machine >
Place in "Trusted Root Certification Authorities". Then switch everything to https, in one line:
`sed -i 's#^HUB_URL=.*#HUB_URL=https://10.0.80.115:8443#' /etc/alert-assistant/config.env && echo HUB_HTTP_REDIRECT=1 >> /etc/alert-assistant/config.env && systemctl restart monitoring-hub`

## Part S: Microsoft 365, Sophos Central, new devices and the UPS (hub 2.15.0)
Upgrade: Settings > Hub upkeep > Upgrade the hub > pick hub-2.15.0.tar.gz. Everything below shows on
**Customer > Security** (and the UPS on the Overview, next to the offices). New problems are emailed once, and the
serious ones also go to your phone.

**1. Microsoft 365 / Entra (read-only).**
1. https://entra.microsoft.com > Applications > App registrations > **New registration**: name `Monitoring hub`,
   single tenant, no redirect URI > Register. Copy the **Application (client) ID** and **Directory (tenant) ID**.
2. API permissions > Add a permission > Microsoft Graph > **Application permissions**, add:
   `Organization.Read.All`, `User.Read.All`, `UserAuthenticationMethod.Read.All`, `MailboxSettings.Read`,
   `RoleManagement.Read.Directory`, `AuditLog.Read.All` (and `IdentityRiskyUser.Read.All` if you have Entra ID P2),
   then **Grant admin consent for Brightwell Ltd**.
3. Certificates & secrets > New client secret, 24 months. Copy the **Value** straight away (it's shown once) and note the expiry date.
4. Hub: Customer > Security > Microsoft 365 > paste the three values and the expiry date > Save > **Check now**.
It checks every 2 hours: Entra Connect sync (BWLDC001), users and admins without MFA, inbox rules forwarding mail
outside the company, risky users (P2), too many Global Admins, unused licences, and warns 30 days before the secret expires.
Tip: also block automatic forwarding to outside addresses in Microsoft Defender > Anti-spam > Outbound policy.

**2. Sophos Central (read-only).**
In the customer's Sophos Central: Global Settings > **API Credentials Management** > Add Credential, role
**Service Principal Read-Only**. Copy the client ID and secret. Hub: Customer > Security > Sophos Central > paste > Save >
**Check now**. Every 15 minutes the hub reads each device's Sophos health, tamper protection and open alerts (also shown
on each machine's Health tab).

**3. New device on the network.** Copy customer-kits.tar.gz to the BWL Prometheus container (192.168.60.21) and run:
`cd /root && tar xzf customer-kits.tar.gz && sh network/arp/install-arp.sh`. It adds the routers' ARP tables (same SNMP
community, nothing to change on the DrayTeks). The first scan learns every current device as known; after that any new
device is emailed and listed under Customer > Security > Devices with **Known** (give it a name) and **Forget** buttons.

**4. UPS (APC Smart-UPS SMT2200, USB).** Plug the UPS's USB cable into the Proxmox mini PC (192.168.60.20). Copy customer-kits.tar.gz
there (`scp customer-kits.tar.gz root@192.168.60.20:/root/`) and run, in the Proxmox Shell:
`cd /root && tar xzf customer-kits.tar.gz && sh ups/install-ups.sh`.
It installs NUT (the standard Linux UPS software), reports the UPS to the hub every 30 seconds (Overview card, alerts for
power cut, low battery, battery needs replacing, overload, short runtime) and shuts Proxmox down when the battery is low.
*Clean shutdown of the Hyper-V hosts (off until you switch it on):*
1. Enter the two hosts' IP addresses and SvcAccount's password (two one-line commands; type the answers when asked):
   `read -p "BWLHV003 IP: " A && read -p "BWLHV004 IP: " B && printf '{"enabled": false, "hosts": ["%s", "%s"], "user": "BWL\\\\SvcAccount", "password_file": "/etc/ups-guard/password"}\n' "$A" "$B" > /etc/ups-guard/hyperv.json`
   `read -rs -p "SvcAccount password: " P && printf '%s' "$P" > /etc/ups-guard/password && echo saved`
2. Test (shuts nothing down): `runuser -u nut -- /opt/ups-guard/venv/bin/python /opt/ups-guard/shutdown_hyperv.py --test`
   It shows each host and how many VMs will be saved/shut down.
3. Switch it on: `sed -i 's/"enabled": false/"enabled": true/' /etc/ups-guard/hyperv.json`. From then on, after 10 minutes on battery (or straight away on low battery)
   both hosts shut down cleanly, the VMs being saved or shut down by Hyper-V. Check each VM's Settings > Automatic Stop
   Action is "Shut down" or "Save", and Automatic Start Action is set so they come back after the power returns.

---------------------------------------------------------------------------------
## Part T: Your home network, and every Proxmox container and VM (hub 2.16.0)
Your home becomes a second customer, **home**, the same way BWL works: your home Prometheus container (CT 800 on
pvehome) collects everything and sends a copy to the hub. No VPN is needed because the hub is on the same network.
You get every container and VM with its memory against its limit, plus alerts when one is near its limit, the host's
swap fills up or the CPU stays hot. Each step is one command. Run them in order; every script is safe to run again.

**T1. Hub:** Settings > Hub upkeep > Upgrade the hub > pick `hub-2.16.0.tar.gz`. Then make home's login on the
hub (pvehome > CT 802 centralmonitoringhub > Console, as root):
`/opt/alert-assistant/add-lan-customer.sh home`
It prints a password. Keep that window open for T3.

**T2. Copy the kit to your home Prometheus container (CT 800).** From your PC (change the IP to CT 800's):
`scp customer-kits.tar.gz root@<CT-800-IP>:/root/`
Then on CT 800 (Console, as root): `cd /root && tar xzf customer-kits.tar.gz`

**T3. Connect home to the hub** (on CT 800): `cd /root && sh site/connect-hub.sh`
Answer: customer name `home`, hub address `10.0.80.115`, and paste the password from T1. It tests the login first,
then tags everything with customer=home and starts sending. It ends with "The hub is receiving data". Your old
prometheus.yml is kept as `/etc/prometheus/prometheus.yml.before-promcfg`.

**T4. Proxmox host and all its containers/VMs.** On **pvehome** itself (node > Shell), one line makes a read-only
API token, the next installs the host agent:
`pveum user add monitoring@pve --comment "Prometheus read-only" 2>/dev/null; pveum acl modify / --users monitoring@pve --roles PVEAuditor && pveum user token add monitoring@pve exporter --privsep 0`
`apt install -y prometheus-node-exporter prometheus-node-exporter-collectors smartmontools lm-sensors`
Copy the token's **value** (the long code in the table). Then on CT 800: `cd /root && sh proxmox/install-pve-exporter.sh`
Give it pvehome's IP, a name (e.g. `pvehome`) and paste the token value. It says how many containers/VMs it found.
Within two minutes the Overview has a **home** section with pvehome and a "Containers and VMs on pvehome" table.
*Same for BWL:* run the token line on the BWL Proxmox (192.168.60.20), then `sh proxmox/install-pve-exporter.sh` on
the BWL Prometheus container (192.168.60.21) with name `BWL-PROXMOX` (node_exporter is already there from Part K).

**T4b. A second Proxmox host** (hub 2.47.3). Each standalone host has its own token, so repeat T4 for it: the token
line and the `apt install` line on the **new host's** Shell, then on CT 800 with the latest kit unpacked,
`sh proxmox/install-pve-exporter.sh` with the new host's IP and its name. The script sees a host is already set up
and saves the new token next to the first one (the first host keeps working). It gets its own "Containers and VMs
on <name>" table. For container updates, open that table's setup on the Overview and paste the lines into the new
host's Shell (use its IP). If the two hosts are joined in a Proxmox cluster, set up only one of them: it already
shows every node's containers.
With container updates set up, the table also marks **Windows VMs** and tags any without the agent ("no agent
inside"): install the agent inside those like on any PC (T6).

**T5. Internet and the ASUS router** (on CT 800): `cd /root && sh site/setup-internet.sh`
Site name `home`, and press Enter to accept the router IP it found. You get a "Home" card with internet up/down,
packet loss and speed of response, and alerts if the line drops. (ASUS routers don't offer the SNMP details the
DrayTeks give; the ping checks don't need it.)

**T6. Windows PCs and laptops (no domain).** On each PC: copy `agent-1.3.1.zip` over, unzip it, and in an
**admin** PowerShell in the unzipped folder (change the IP to CT 800's):
`powershell -ExecutionPolicy Bypass -File .\agent\Install-Monitoring.ps1 -PrometheusIP <CT-800-IP>`
Then on CT 800, once per PC: `sh site/add-machine.sh windows NAME PC-IP` (e.g. `sh site/add-machine.sh windows STUDY-PC 10.0.80.50`).
Give the PCs fixed IPs (a DHCP reservation in the ASUS app) so they don't move. Updates, Fix it and Live check need
a Windows login the hub can use; those stay off for home until you want them.

**T7. Linux PCs** (Debian/Ubuntu): on the PC `sudo apt install -y prometheus-node-exporter`, then on CT 800:
`sh site/add-machine.sh linux NAME PC-IP`

**T8. UGREEN NAS and its UPS.**
* *UPS:* in UGOS's UPS settings (usually under Control Panel, power/hardware), switch on the **network UPS server**
  option and allow CT 800's IP (the exact wording varies by UGOS version). Then on CT 800: `sh ups/install-ups-remote.sh` (NAS IP, name `nas`). If it says the NAS doesn't share a
  UPS, send me the line it prints. It only reads the UPS; it never shuts anything down. You get the UPS card and the
  power-cut / battery-low / replace-battery alerts.
* *The NAS itself:* enable SSH in UGOS's settings, log in, and run node_exporter in Docker:
  `sudo docker run -d --name node-exporter --restart unless-stopped --net host --pid host -v /:/host:ro,rslave prom/node-exporter --path.rootfs=/host`
  then on CT 800: `sh site/add-machine.sh linux NAS NAS-IP`. You get disk space, RAID and temperatures like the Proxmox host.

**Check:** the Overview has a **home** section. Customer > (pick home) works like BWL's. The weekly report goes out
for home too. Nothing in this part touches the BWL setup, except T4's optional BWL step.

## Part U: Server hardware health from the iDRAC / iLO (hub 2.22.0)
The hub can already see Windows, but not what only the server's management card knows: a failed or failing RAID
disk, a degraded array, a dead fan or power supply, a hot room, bad memory or a flat RAID battery. The BWL Prometheus
container (192.168.60.21) reads these from each server's **iDRAC** (Dell) or **iLO** (HPE) over SNMP, read-only,
every 2 minutes. You get alerts by email and a **hardware ok** / **hardware: ...** badge on each server's Overview
card (hover it for details and the air temperature going in).

**Do this when the iDRAC/iLO network cables are plugged in.** Pick one read-only SNMP community (a random word, not
`public`); you use the same one on every server.

**U1. On each Dell server's iDRAC** (open https://IDRAC-IP in a browser):
- iDRAC 9: iDRAC Settings > Services > SNMP Agent: Enabled, protocol "All" (or SNMP v1/v2c), Community = your word.
  iDRAC 8: iDRAC Settings > Network > Services > SNMP Agent, same settings.
- If there's an "SNMP access" / "allowed addresses" box, put `192.168.60.21`. Apply.

**U2. On each HPE server's iLO** (https://ILO-IP): Security (iLO 5) or Management (iLO 4) > SNMP Settings: SNMP access
Enabled, Read Community = your word, "Trap" settings can stay empty. iLO 5 on Gen10: disk/RAID details come from
"Agentless Management" (on by default). Apply.

**U3. Install the reader on the BWL Prometheus container** (192.168.60.21, as root). Copy the latest
`customer-kits.tar.gz` there as in Part T (`scp customer-kits.tar.gz root@192.168.60.21:/root/`), then:
`cd /root && tar xzf customer-kits.tar.gz && sh hardware/install-hardware.sh`
It asks for the community once (typed hidden; stored only on that container, 640). Safe to run again.

**U4. Add each server, one line each** (the name must match the server's name on the Overview, so the badge lands on
its card):
`sh hardware/add-bmc.sh dell BWLHV003 IDRAC-IP`
`sh hardware/add-bmc.sh hpe BWLHV004 ILO-IP`
Each tests straight away and prints how many readings it got ("OK: 80 readings", with 3 = ok for Dell or 2 = ok for
HPE). "No readings" means: cable, ping from 192.168.60.21, SNMP not enabled, wrong community, or the allowed-address
list.

**Check:** within about 5 minutes each server's Overview card shows **hardware ok**. To stop checking a server:
`rm /etc/prometheus/targets-hardware/SERVER.yml` on the container.

## Part V: Smarter PC diagnosis, one hub service and agent mode (hub 2.23.0 / agent 1.4.0)
**V1. Update the hub** (Settings > Hub upkeep > Update now). The update moves the hub to one service,
`monitoring-hub`, and turns off the old `alert-assistant`, `investigate-web` and six timers; if the new service
doesn't start it switches back by itself. Check later with `systemctl status monitoring-hub`. A job's last output
is in `/var/lib/alert-assistant/scheduler-logs/<job>.log`; run one by hand with
`cd /opt/alert-assistant/app && sudo -u alert-assistant ../venv/bin/python hub_main.py --run watchers`.
(Jobs restart with the hub, so avoid updating the hub in the middle of a patch night.)

**V2. Agents** update to 1.4.0 by themselves if "Automatically" is ticked on Customer > Agents (otherwise click
"Put agent on the share and update all"). The new cards on each machine's Health tab fill in within 15 minutes
(startup and crash data) to a day (startup programs, battery). "Changes from normal" learns for the first day and
only flags what's new after that.

**V3. Optional: agent mode at a customer site.** On the site's Prometheus container (BWL: 192.168.60.21), with the
latest customer-kits.tar.gz unpacked in /root:
`sh site/agent-mode.sh on`
It checks the hub connection exists, removes the local alert rules (the hub already does alerting), switches
Prometheus to agent mode with a systemd drop-in, and checks it starts. `sh site/agent-mode.sh status` shows the mode,
`sh site/agent-mode.sh off` undoes it. Afterwards that container has no local Prometheus web/query page (look at the
hub instead) and its local Alertmanager (192.168.60.22) isn't used. After a day of data at the hub, the old
database folder it names can be deleted to free space.

## Part W: Find machines that aren't monitored and deploy the agent (hub 2.25.0)

Customer > Agents > **Machines not monitored yet**. Once a day (or **Scan now**) the hub lists:
* Active Directory computers that signed in during the last 30 days (asked from a DC over WinRM), and
* devices in the router's ARP table (Part S),

that it doesn't monitor yet. It probes each address from the hub to work out what it is: Windows, Linux with
node_exporter, Proxmox, printer, router/switch, UPS card, iDRAC/iLO, NAS, camera, or a phone.

* **Domain Windows PC, switched on:** press **Deploy agent**. The hub connects to that address, checks the computer
  name matches, and runs the share installer as SYSTEM (the same thing the startup policy does). Needs
  `agent_installer` in remote.json (Part I). **Deploy automatically** (off by default) does this without asking for
  up to 5 machines per run, at most once a day per machine, and emails you what it did.
* **Agent already installed / Linux with node_exporter:** **Add to monitoring** / **Add**.
* **Everything else:** next-step text, or **Ignore** (with an optional name; also marks it known for the new-device alert).
  Printers, network kit and phones are folded under "Other devices".
* New unmonitored Windows machines and servers are emailed once.

**One-time site link.** Machines added from this card need to be in the site Prometheus's list of things to check.
The card shows a line like `sh site/discovery.sh TOKEN`. Run it once as root on the site's Prometheus container
(site kit from the latest release's customer-kits.tar.gz). It adds an `http_sd_configs` entry to the `windows`
and `linux` jobs that asks the hub (`http://<hub>:8080/sd/<customer>/<job>`, the hub address taken from
remote_write) for the list every 5 minutes. It also adds a "name" relabel so the machine shows under its short
name. The token is read-only, per customer, and only gives that list. The card shows "site linked" once the site has
fetched it. Until then each added machine shows the matching `add-machine.sh` line instead.
**Remove** under "Added by the hub" stops checking a machine; the agent stays installed.

## Part X: Ask the hub (AI chat) (hub 2.26.0)

**Ask** in the top menu. Ask about any customer or machine ("what's wrong at bwl this week?", "why did BWLDC001
restart?", "which alerts keep coming back?") or ask for a basic task ("clear the print queue on BWL-DT01").
* It uses the AI provider already set for the hub (Gemini free tier: a limited number of questions a day).
* What it sees: machines and their status, alerts now and for the last 7 days, the hub's recent actions, and for
  machines named in the question the same snapshot and event summary the investigate page uses, plus restart and blue
  screen details. It never sees Microsoft 365, Sophos, staff reports, AD user lists or passwords. Failed sign-ins
  are sent as counts only.
* Tasks: it can only *suggest* the basic fixes (restart a service, free disk space, clear print jobs, Windows Update
  repair and scans, restart tonight, wake, unlock an AD account, install software, disk/network checks, and so on)
  or "ignore this alert". The hub checks each suggestion and shows it as a button that opens the normal confirm
  page with the exact commands. Nothing runs until you press **Approve and run** there. Riskier fixes (SMBv1,
  firewall, BitLocker, local admins, checkpoints, DNS changes) are never offered in the chat; use the machine's Fix tab.
* The last 20 questions are kept in STATE_DIR/chat.json; **Clear the conversation** empties it.

## Part Y: Add a new customer in about 15 minutes (hub 2.27.0)

**Once, on the hub's router:** forward UDP 51820 to the hub (10.0.80.115), if you haven't already for BWL.

1. **Settings > Customers > Add a customer.** Name, the site's network (e.g. `192.168.50.0/24`), "Over the internet"
   (or "Same network as the hub"), the hub's public address (e.g. `yourname.ddns.net:51820`, remembered after the
   first time), optionally a fixed address + gateway for the site box, and the customer's service account
   (Domain Admins member) with its password. About 20 seconds later, reload: **Download site installer**.
   The hub has made the VPN peer (with a route to the site network), the Prometheus login and the remote.json entry.
2. **At the site,** copy the file to the customer's **Proxmox host** and run `bash site-install-NAME.sh`. It makes a
   small Debian container (2 cores, 1.5 GB, 16 GB disk, starts on boot) and installs everything in it. With no Proxmox,
   make a small **Debian 12/13 VM** (Hyper-V: Generation 2, 2 GB RAM, 20 GB disk, Secure Boot template "Microsoft UEFI
   Certificate Authority") and run the same command inside it. It installs Prometheus + node exporter, WireGuard with
   NAT (so the hub's WinRM reaches the PCs), the hub connection and the hub's machine list, then checks the hub
   answers. Delete the file afterwards (the page deletes its copy after 24 hours).
3. **Customer > NAME > Agents > Agent share and Group Policy:** the domain controller's IP (and optionally a file
   server's), the folder and share name, and the site box's IP. The hub makes the share (Domain Computers can read),
   copies the agent from GitHub, records the installer path (so agent updates work), and creates a startup-script
   GPO "Monitoring agent" linked to the domain (or the OU you give). The GPO step runs as SYSTEM on the DC.
4. PCs install the agent at their next restart. For the ones that are on now: **Machines not monitored yet > Scan
   now > Deploy agent**. They appear on the hub within about 5 minutes.

Notes: remote.json is still yours to edit by hand (e.g. `exclude`, `never_together`). The customer gets
`exclude: []`, so patch nights can include the DCs until you add them there.

## Part Z: Security score (hub 2.28.0)

A small **Security NN** badge next to the customer's name (Customer pages), a folded card at the top of
Customer > Security (each part's score, and the three changes that would raise it most), and one line in the monthly
report ("Security score: 82/100 (grade B), up 4 since last month. Biggest improvement: ..."). Worked out on the hub;
nothing goes to the AI. Parts: patching 25, antivirus 15 (incl. Sophos health), MFA 20 (needs Part S Microsoft 365),
admin accounts 10, backups 15 (needs the agent's backup check), hardening 15 (SMBv1, firewall, laptop BitLocker).
Parts the hub can't measure for a customer are left out rather than counted as zero. A snapshot is saved daily for the trend.

## Part AA: Self-healing with safeguards (hub 2.29.0)

Settings > Auto-heal, as before: per fix, **Ask me**, **Automatic, then tell me** (safe fixes only) or **Off**.
"Free up space" (system drive temp files and update cache only, never Desktop/Documents/Downloads or the recycle
bin) can now be automatic too. New safeguards:
* Every automatic fix is logged, listed under **Automatic fixes in the last 7 days**, and in the weekly report.
* The email says "automatic fix 2 of 3 allowed on this machine in 7 days".
* After that many (default **3**, change it under Safeguards), the machine is **paused**: no more automatic fixes
  there (you get Approve buttons again), and one email with the likely root cause. Press **Resume** when it's sorted;
  the count starts again from then.

## Part AB: Was an exploited vulnerability fixed in time? (hub 2.30.0)

Customer > Security > **Exploited vulnerabilities found**. Nothing to set up; it uses the agent's installed-update
list and the daily vulnerability watch.
* Each finding says **remediated**, **restart needed** or **not fixed**, and per machine which update fixed it and when.
* **Exposure**: from the day CISA listed it as actively exploited to the day the fix went on. Under a day = no
  exposure ("Patched before it was being exploited"). Longer = red "Was exposed for N days" (or "Still exposed").
* **Compromise check** (read-only, WinRM, same account as the fixes): runs by itself for exposed machines within
  6 hours, weekly while still exposed, or press **Check for compromise now**. Result: "nothing suspicious found", or
  the list of what it found plus a CRITICAL email. "Logs only go back to ..." means the security log has rolled
  over: consider a bigger security log (Group Policy: Event Log > Maximum security log size, e.g. 512 MB on servers).
* "Nothing suspicious" means the obvious signs are absent, not a guarantee: for internet-facing machines also check
  Sophos Central and who has admin rights.
* If something was found: check whether it was you or the customer; if not, isolate the machine (don't switch it
  off), reset passwords of accounts used on it, run a full scan, and treat it as an incident.

## Part AC: Install a new hub anywhere: Proxmox, a VM, a Raspberry Pi or Docker (hub 2.31.0)

You only need this for a **new** hub (a second one, a move, or a rebuild after a disaster). Your hub on pvehome
keeps updating with **Update now** as before.

**Get the files.** Download `hub-X.tar.gz` (and `hub-install.sh`) from the latest release on GitHub
(github.com/TonyHarvey/titt/releases, signed in). Copy them to the new machine, for example
`scp hub-2.31.0.tar.gz root@NEW-IP:/root/`. Then on that machine:
```bash
cd /root && tar xzf hub-*.tar.gz && bash step3/hub-install.sh
```
(Got only `hub-install.sh`? It can fetch the bundle itself if you give it a read-only GitHub token.)
It asks where to install (1 Proxmox container, 2 here, 3 Docker), then the questions. To **move** a hub, give it a
backup: copy the newest `hub-*.tar.gz` from `/var/backups/monitoring-hub/` on the old hub (or from the NAS copy, if
BACKUP_COPY_DIR is set) to the new machine, for example `scp root@10.0.80.115:/var/backups/monitoring-hub/hub-2026*.tar.gz /root/`,
and enter its path at the first question. Then forward UDP 51820 on the router to the new hub, and turn the old one off.

**AC1. Proxmox (choice 1).** Run it on the Proxmox host as root. It makes an unprivileged Debian container (2 cores,
2 GB memory, 32 GB disk, starts at boot), loads the WireGuard module on the host, and installs the hub inside.
Give it a fixed IP address when asked (e.g. `192.168.70.50/24`), because the router forwards to it.

**AC2. A Hyper-V VM on a Windows server (choice 2).**
1. Hyper-V Manager > New > Virtual Machine: **Generation 2**, 4 GB memory (not dynamic), connect to your
   **External** switch, 40 GB disk, install from the Debian 12 "netinst" ISO (debian.org).
2. Before starting it: Settings > Security > Secure Boot template **Microsoft UEFI Certificate Authority**;
   Processor: 2; Automatic Start Action: **Always start**.
3. In the Debian installer choose only **SSH server** and **standard system utilities** (no desktop).
4. Give it a fixed IP address (DHCP reservation on the router, or set one in the installer).
5. Copy the files over with scp and run `bash step3/hub-install.sh`, choice **2**.

**AC3. A Raspberry Pi (choice 2).** A Pi 4 or 5 with **4 GB or more**, **Raspberry Pi OS Lite (64-bit)** (Raspberry
Pi Imager: turn on SSH and set the username there), and a **USB SSD** rather than the SD card (Prometheus writes all
day and wears SD cards out). Give it a fixed address, then copy the files and run the installer as root
(`sudo bash step3/hub-install.sh`, choice 2). A Pi is also fine as a customer's site box: run the site installer
from Settings > Customers > Add a customer on it (64-bit OS).

**AC4. Docker (choice 3).** Linux: Docker Engine with Compose. Windows: Docker Desktop (WSL 2 backend), then
open the **Ubuntu (WSL)** terminal and run the installer there. It writes `/opt/monitoring-hub-docker` (compose.yml,
the build folder) and starts the `monitoring-hub` container. Settings and data are in Docker volumes; the
container restarts by itself and **Update now** works as usual.
* When asked for "this computer's LAN IP", give the Windows/Linux machine's own address (on Windows: `ipconfig`),
  not the WSL one.
* Ports 8080, 8443, 9090 and UDP 51820 are published. On Windows, allow them in Windows Defender Firewall.
* Logs: `cd /opt/monitoring-hub-docker && docker compose logs -f hub`. Restart: `docker compose restart`.
* Without the script: put the step3 folder in `build/step3`, copy `build/step3/docker/compose.yml` next to it and
  `build/step3/docker/answers.example.sh` to `setup/answers.sh` (fill it in), then `docker compose up -d --build`.
* WireGuard in Docker needs the host's kernel to have it (it does in current Linux and in Docker Desktop's WSL 2).
  If the log says "WireGuard didn't start", sites on your own network still work, but sites over the internet won't.

**After any of them:** open `http://NEW-IP:8080`, log in as admin, add the GitHub token on Settings > Hub upkeep
(if you didn't give one), and add customers on Settings > Customers.

## Part AD: Sign-in page and two-factor codes (hub 2.33.0)

After the update the hub shows its own sign-in page. User name and password are the same as before
(`admin` and the hub password). Tick **Keep me signed in** on your own PC and phone; leave it off on shared computers.
The button at the top right signs you out.

**Turn on two-factor (recommended, 2 minutes):** Settings > Hub upkeep > **Sign-in** > **Set up two-factor**. Scan the
QR code with an authenticator app on your phone, type the 6-digit code, press **Turn on two-factor**, and save the 8
recovery codes it shows (a password manager or printed). From then on sign-in also asks for the code from the app.

**Locked out?**
* Too many wrong passwords: wait 15 minutes (it's per address, so another device still works).
* Lost the phone: use a recovery code in the code box. Lost those too: on the hub (Proxmox: `pct enter 802`), run
  `sudo -u alert-assistant /opt/alert-assistant/venv/bin/python /opt/alert-assistant/app/webauth.py --disable-2fa`
  (no sudo inside the container? use `su -s /bin/sh alert-assistant -c "..."`; in Docker: `docker exec -u alert-assistant monitoring-hub ...`).
* Sign everyone out: Settings > Hub upkeep > **Sign out everywhere**, or `webauth.py --logout-all` the same way.

With two-factor on, the old "user:password" header only works from the hub itself, so a password alone can't get in.

## Part AE: Power use (hub 2.34.0, agent 1.5.0)

**What you get:** Customer > All PCs > **Power use** (each PC, the UPS and the servers: watts now, kWh and cost for
30 days, evenings and weekends share), a Power use card on each machine's Health tab, and an Energy line in the
monthly report.

**AE1. PCs.** Nothing new to install. Power comes with the CPU temperature reading:
* PCs where CPU temperature is already on: they report power once they run agent 1.5.0. Customer > Agents >
  "Put agent v1.5.0 on the share and update all" does this.
* Others: Customer > All PCs > CPU temperature and power > **Turn on for all PCs**, or one at a time from the
  machine's Fix it tab.

**AE2. Electricity price.** On the Power use card, type your price in pence per kWh (from your electricity bill)
and press Save. The default is 25p.

**AE3. UPS (optional).** The hub already works out the UPS draw from its load % and rated watts. Some UPSes also
report their real power. To use that, copy the new `ups-metrics.sh` from the customer kit to the machine the UPS is
connected to:
`install -m 755 ups/ups-metrics.sh /usr/local/bin/ups-metrics.sh`.

**AE4. Servers (optional, needs the iDRAC/iLO cabling from Part U).** On the site's Prometheus container, unpack the
new customer kit and run `sh hardware/install-hardware.sh` again. It's safe to re-run, and it keeps your SNMP
password file.

**How accurate is it?** Server and UPS figures are measured. PC figures are estimates (roughly +-20%), worked out
from the real CPU and graphics sensors plus typical figures for everything else. A laptop on battery is measured
from the battery. Monitors aren't counted: allow 15 to 25 W each while they're on. A PC that is off or asleep counts
as 0. "Out of hours" means before 7:00, after 19:00 and weekends (UK time).

## Part AF: Uninstall the agent from a machine (hub 2.38.0, agent 1.5.1)

Use this when a PC or server is retired, given away, or just shouldn't be monitored any more.

**AF1. Put agent 1.5.1 on the share first** (Customer > Agents > "Put agent v1.5.1 on the share and update all").
From 1.5.1 the startup Group Policy skips a PC the hub uninstalled. With an older agent on the share, the PC would
reinstall itself at its next restart.

**AF2. Uninstall.** Either:
* Customer > Agents > **Added by the hub** > **Uninstall agent**, and type the machine's name, or
* the machine's **Fix it** tab > Monitoring agent > **Uninstall the monitoring agent**: type its name and press
  Uninstall.

The machine has to be switched on (the hub uses WinRM, like every other fix). It takes about half a minute. The
result lists what was removed. Afterwards the hub stops checking it, adds it to the Ignored list on Customer > Agents
and silences its alerts for 7 days.

**AF3. Machines in the site's own list.** If the machine wasn't added by the hub (it's in a targets file on the
site's Prometheus, such as `targets-workstations.yml`), take it out of that file on the site's Prometheus container
as well. Prometheus notices by itself. The result message reminds you.

**Putting it back (no waiting, hub 2.38.1):** on Customer > Agents press **undo** next to its name under Ignored. The hub scans straight away and the machine appears with **Deploy agent**: press it. That also lifts the 7-day alert silence.
You can also run Install-Monitoring.ps1 on it by hand as an admin. Either way the "uninstalled" marker is cleared.

**Linux machines:** Remove on the Added by the hub list stops checking it and shows the command to run on it:
`sudo apt remove --purge -y prometheus-node-exporter`.

**What stays:** WinRM and its firewall rule (so the hub can deploy again), a restart or firewall safety task the hub
had already scheduled, and any app services the hub switched off (the result names them; turn them back on before
uninstalling if you want them).

## Part AG: Today page and health test (hub 2.39.0)

**AG1. Today.** Press **Today** (first in the menu; it also opens after you sign in). It covers everything since
6pm the evening before, across all customers. Use the tabs for the last 24 hours or 3 days.
* **Needs you:** the three most important things first, each with **Open** and, where there is one, a fix or Ignore
  link. "N more, less urgent" lists the rest.
* **What broke:** each alert that fired, and whether it is still open, was fixed by the hub, cleared by itself or was
  ignored. Problems that were already open the evening before are counted underneath, not listed.
* **What the hub did by itself:** automatic fixes, patch nights, automatic agent updates and deploys, AD clean-up and
  restarts.

**AG2. Health test.** Settings > Hub health > **Run health test**. It takes about a minute and the page refreshes
when it's done. Anything **not working** is listed first in each group, with the page or setting to look at. Pages
marked **skipped** need a customer machine to answer: tick "Also read from one machine of each kind per customer"
and run it again to include them (they only read, for example the local Administrators group).

The test never sends email or phone pushes, changes settings or runs fixes. Email is checked by signing in to the
mail server without sending anything. The AI key is only checked for being set, so there's no charge.

It also runs by itself two minutes after the hub starts on a new version, so after each **Update now** check
Settings > Hub health (or the Today page, which lists failures under Needs you).

**Good first run:** after updating to 2.39.0, run it once with the box ticked, and send me anything marked not
working.

## Part AH: Why did it blue-screen? (hub 2.40.0, agent 1.6.0)

The machine's **Health** tab > Crashes card now says which driver caused each blue screen and why, instead of
telling you to open the dump in WinDbg.

**AH1. Put agent 1.6.0 on the share** (Customer > Agents > "Put agent v1.6.0 on the share and update all"). The new
`Read-Minidump.ps1` goes next to `Write-Events.ps1`. Every 15 minutes the agent reads any new crash dump in
`C:\Windows\Minidump` (each one once), the way WhoCrashed and BlueScreenView do: no debugger, symbols or downloads.

**AH2. What the card shows**
* **Why it blue-screened:** the likely cause in plain English, for example "Every blue screen points at
  rtwlane.sys (Realtek Wi-Fi driver, version 2024.0.10.215, dated 2019) ... Known problem: Realtek Wi-Fi drivers
  often crash on sleep/wake ... The same driver also crashed 2 other PCs, so it's the driver itself."
* It also spots: **faulty RAM** (a different driver every time, or a memory-type error), a **failing disk** (disk
  read errors plus disk error counters), **CPU/heat/power** errors (0x124 WHEA, 0x9C, 0x101, plus the CPU temperature
  if it's on), **two antivirus (or two VPN) products** on the same crash, an **old driver** (3+ years), crashes that
  point only at Windows' own kernel, and the hub's own PawnIO driver.
* One line per crash: when, the error, the driver and its maker/version, how it was found (crashed inside it, held
  the stuck sleep/wake request, on the call stack), other drivers involved, and **What changed before?**, which opens
  What changed for the 48 hours before that crash.

**AH3. Buttons** (each opens the usual confirm page):
* **Update driver X**: finds the device using that driver and asks Microsoft Update for a newer driver for that
  exact device (hardware ID). Installs it if there is one, without restarting; otherwise says to get it from the PC
  maker. Only for non-Microsoft drivers.
* **Test the memory at the next restart**: schedules Windows Memory Diagnostic for the next restart (10-20 minutes).
  The result (ok / errors) appears on the card afterwards. With BitLocker on, have the recovery key handy just in case.
* **Disk health check**, **Network card check**, **Turn on/off CPU temperature**, where they fit.

**AH4. Ask the AI:** the AI chat now gets the culprit drivers and the hub's verdict, and can suggest the same buttons.

**Limits:** only small "minidumps" from 64-bit Windows are read (Windows' default). If the dump can't be read, the
card says why and the error-code advice still shows. A driver found only on the call stack is a strong hint, not
proof; when the crash names the driver directly (crash address or stuck request) it's reliable.

## Part AI: TITT phone app (hub 2.42.0, TITT for Android 1.0.0)

1. Upgrade the hub to 2.42.0 or later (Settings > Hub upkeep > Update now).
2. On your Android phone, open the GitHub release **TITT for Android** (tag `android-v1.0.0`) and download
   `titt-android-1.0.0.apk`. Open it and allow installs from your browser or Files app when Android asks.
3. Open TITT and type the hub address you use in a browser, ideally the https one, e.g. `https://10.0.80.115:8443`.
4. TITT shows the hub's certificate fingerprint. Compare it with **Settings > Hub upkeep > Secure connection
   (HTTPS)** on the hub and tap **It matches, trust it**. TITT will only talk to that certificate from then on.
5. Sign in with the hub user name, password and your authenticator code (or a recovery code).
6. Allow notifications. In **More**, tap **Allow background use** so Android doesn't pause the alert connection.

**Alerts:** TITT keeps a connection open to the hub and notifies new critical alerts (turn on warnings and "cleared"
in More). The phone must be able to reach the hub: on the LAN, or with WireGuard connected when you're out.
**Signing out:** More > Sign out, or remove "TITT app on ..." from the hub's Signed-in devices list.
**Updates:** install the newer APK over the top; your sign-in is kept.

**Android TV (wall dashboard):** install the same APK on the TV box (Google TV: Settings > System > About, press
Android TV OS build 7 times for developer options, allow installs from unknown apps for a file manager such as
"Downloader", then open the APK). TITT appears on the TV home screen. Sign in once with the remote; it then shows
the dashboard full screen, refreshes every 30 seconds and keeps the screen on. The TV must be able to reach the hub.
From app 1.2.0 the TV is the full app: use the menu on the left with the remote's arrows, OK to open and Back to go
back. Refresh (bottom of the menu) reloads whatever is on screen.

**Everything else (app 1.1.0 / hub 2.43.0):** More > Ask the hub, Overview, Settings and Customers open every hub
page in the app with phone controls. Buttons ask "are you sure?" where the web page does. Uploading a hub bundle by
hand still needs a browser; use Update now instead.

**Away from home (hub 2.44.0 / app 1.1.1):** on the hub, Settings > Hub upkeep > **Phones and tablets (WireGuard)**:
check the hub's public address (the same one customer sites use, e.g. `home.example.com:51820`, with UDP 51820
forwarded to the hub), type the phone's name and press **Add**. Install the **WireGuard** app on the phone, then
either scan the QR code from a PC screen (WireGuard: + > Scan from QR code), or in the TITT app open the same card
and tap **Download the tunnel file** (it saves `titt-hub.conf` to Downloads and opens WireGuard: + > Import from file).
Press **Done** so the hub forgets the phone's private key, and delete the file from Downloads. Turn the tunnel on
when you're out; TITT keeps the same hub address. The tunnel only reaches the hub. **Remove** cuts a lost phone off.


## Part AJ: A clean check after fixing a PC (hub 2.45.0)

No agent update needed: the hub runs these over WinRM like any other fix.

**Start fresh (recommended).** Machines > the machine > **Fix it** > Services and printing > **Start fresh**. A Live
check then shows errors since that moment, each marked **new** or **recurring** (seen in the 30 days before), and the
Health tab's Crashes card marks each blue screen and app crash "again since the fresh start" or "before the fresh
start". Nothing is hidden or deleted. **Undo the fresh start** is under Other fixes.

**Clear the event logs** (only if you want them gone; no agent update needed):

* **One machine:** Machines > the machine > **Fix it** > Services and printing > **Clear the event logs**. Pick
  **Main logs** (Application, System, Setup and the other classic logs), **All except Security** (also every
  Applications and Services log), or **All including Security** (not on domain controllers). Press **Clear** and confirm.
* **Every PC:** Customer > **All PCs** > Event logs > **Clear event logs on all PCs**: main logs only, online PCs and
  laptops only. Servers and the Security log only from a machine's own Fix it tab.
* **Copies:** each log is saved first to `C:\ProgramData\monitoring\eventlog-backup\<date-time>\` on that machine
  and deleted after 14 days. Double-click a .evtx file to open it in Event Viewer. If the system drive hasn't room
  for the copies plus 1 GB, nothing is cleared (run Free up disk space first).
* **What else changes:** the machine's crash and blue screen counts in the hub start again from zero (they're read
  from these logs). Windows writes "the log was cleared" (event 104, or 1102 for Security), and Sophos or Defender may
  flag it, because attackers clear logs too. Every clear is in the hub's activity log and emailed, like other fixes.

## Part AK: Admin accounts for fixes, including PCs not on a domain (hub 2.45.1)

Settings > Customers > **Admin account for fixes**:
* **Domain customer:** pick the customer, leave Machine empty, type a Domain Admins account (`ACME\svc-monitoring`)
  and its password. Add the site network if the customer was never given one.
* **PCs not on a domain (e.g. home):** for each PC, pick the customer, type the PC's name in Machine, and that PC's
  local administrator name (just the name, e.g. `admin`) and password. A PC without its own account uses the
  customer's (empty Machine) one, if any.
* **On each non-domain PC, once, as administrator:** `reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v LocalAccountTokenFilterPolicy /t REG_DWORD /d 1 /f`
  (otherwise Windows strips admin rights from local accounts over the network), and make sure WinRM is on
  (`winrm quickconfig`) with port 5985 open to the hub.
* Test it with a **Live check** on that PC. Passwords are kept in `/etc/alert-assistant/<customer>[-<pc>]-winrm.pass`
  (root and the hub only). Saving again replaces an account.

## Part AL: Updates inside Proxmox containers (hub 2.46.0)

Nothing is installed in the containers. The hub logs in to the Proxmox host over SSH with its own key; on the host
that key may run only `/usr/local/sbin/titt-ct-updates` (a "forced command" in root's `authorized_keys`), which uses
`pct exec` to ask each running container's apt / apk / dnf what it would update, and installs them when you press a button.

1. Overview > the customer > **Containers and VMs on <host>** > **Check these containers for updates**.
2. In Proxmox, open **<host> > Shell**, press **Copy** on the hub and paste it all into the shell. It writes the
   script and adds one line ending `titt-hub-ct-updates` to `/root/.ssh/authorized_keys` (on a cluster it edits the
   file that symlink points to, so the cluster's keys are kept). Safe to paste again.
3. Back on the hub, type the host's address as the hub reaches it (e.g. `10.0.80.5`) and press **Test and save**.
   The first check takes a minute or two (each container runs `apt-get update`). Then every 6 hours, or **Check now**.
4. **Install** / **Install all updates**: runs on the host as the systemd job `titt-ct-upgrade`, one container at a
   time, with a snapshot `titt_before_update_<date>` first where the storage allows (local-lvm and ZFS do; a plain
   directory, or a container with bind mounts, doesn't, and the update goes ahead without one). To undo: Proxmox >
   the container > Snapshots > Rollback. Logs: `/var/log/titt-ct-updates/<id>.log` on the host.
5. **Queue** (hub 2.60.2): while one install runs, the other containers' buttons say **Queue** (and the footer has
   **Queue the rest**). Queued containers start on their own, one at a time, when the host is free, even with nobody
   on the page. **Take out of queue** removes one before it starts.
6. **The Proxmox host itself** (hub 2.61.0, host script 5: paste the setup lines again when the card says "update the
   script on the host"). Under the table, "<host> itself" shows the host's own updates from a simulated
   `apt full-upgrade`, with a **new kernel** badge when one is included. **Install host updates** runs
   `apt full-upgrade` (Proxmox's recommended way, keeping changed config files) as the systemd job `titt-host-upgrade`.
   It never runs at the same time as a container install (it queues), and it **never restarts the host**: containers
   and VMs keep running. When the host runs an older kernel than the newest installed, the card says **restart
   needed**; restart it yourself at a quiet time (Proxmox > the node > Reboot), remembering that stops every guest on
   it, including the hub if it lives there. If the upgrade would remove Proxmox packages (usually wrong package
   sources), the hub refuses and says so. With the enterprise repository and no subscription, the check says to switch
   to No-Subscription (Proxmox > node > Updates > Repositories). Log: `/var/log/titt-ct-updates/host.log`.

The hub can't log in? Port 22 from the hub to the host must be open, and root key login allowed (Proxmox's default).
For a site reached over the hub's VPN through a site box that forwards only WinRM (BWL's CT 100, 192.168.60.21),
also allow port 22 to the Proxmox host there: REMOTE-UPDATES-GUIDE section 3, "Container updates".
To stop: **Forget** on the card, then on the host delete the `titt-hub-ct-updates` line from
`/root/.ssh/authorized_keys` and `/usr/local/sbin/titt-ct-updates`.

## Part AM: Machines switched off on purpose, and the agent in Proxmox Windows VMs (hub 2.52.0)

**Switched off on purpose.** Open the machine > **Fix it** > **Switched off on purpose** > pick the reminder (or
"never") > **Mark as switched off on purpose**. Linux and Proxmox hosts: **Settings > Ignored alerts** > the same card.
Being off then never alerts and shows grey. A crash or power loss still alerts when it next starts (Windows only,
from its event log). If it stays off longer than the reminder, you get SwitchedOffLongerThanUsual. Undo with "It
should be on" (up to 15 minutes to take effect). Nothing to install: the hub's Prometheus already reads the hub's
/metrics (job `alert-assistant`).

**Hosts and their containers and VMs (hub 2.55.0).** You can mark anything before it's ever off:
* **Windows machine:** the "off on purpose?" tag at the top of its page (opens Fix it > Switched off on purpose).
* **Linux machine:** the "off on purpose?" button on its Overview card.
* **Proxmox container or VM:** "off on purpose?" on its row in Overview > Containers and VMs on <host>.
* **Proxmox host:** the same card > "Is this host switched off on purpose?". A host that's off keeps its card on the
  Overview: grey if marked, red "not answering" if not.
* **Hyper-V host and its VMs:** the host's Fix it > Switched off on purpose lists its VMs, each with its own button.

Marking a host (Proxmox or Hyper-V) marks every container and VM on it. They show "follows host <name>" and can't be
unmarked on their own, because they can't be on while the host is off; the host's reminder covers them. If the host
isn't marked, you can still mark single containers and VMs. This also quiets "stopped but set to start at boot"
(Proxmox) and "VM is not running" (Hyper-V) for them. The hub keeps each host's guest list, so this still works
while the host is off. Guests are matched to machines by the Windows VM's computer name (QEMU guest agent) or by the
guest's name; one that matches neither is still covered for the "stopped" alerts.

**Agent in every Windows VM on a Proxmox host, with one click.**
1. On the VM: install the **virtio guest tools** (they include the QEMU guest agent), then in Proxmox tick
   **the VM > Options > QEMU Guest Agent** and restart the VM. The VM needs internet access to github.com.
2. On the hub: **Settings > Hub upkeep > Updates from GitHub** set up (the VMs download the agent from the release).
3. **Overview > Containers and VMs on <host>**: paste the host script again if the card says "update the script on
   the host" (version 4 adds the `vm-agent` request). Then **Check now**.
4. Press **Install the agent in N Windows VMs**. The first time, check the **Site Prometheus address** (the container
   that collects the site's data, e.g. CT 800 at home). The VM's firewall opens port 9182 to that address only.
5. Each VM takes a few minutes. The table shows "installing...", then "agent installed, waiting for its first data".
   When the site is linked to the hub's machine list (Part W), the VM appears in about 5 minutes. Otherwise the card
   shows the `add-machine.sh` line to run once on the site's Prometheus.

The Fix it buttons on these VMs still need WinRM and an admin account (Part AK). Monitoring doesn't.
Agent updates don't (hub 2.71.0): when a VM's job-channel agent isn't online and WinRM doesn't answer, **Update all
agents** and **Update the monitoring agent now** go through the host the same way. The result shows under the host's card.
Security: with script 4, the hub's key on the host can also install the agent from a GitHub download inside a Windows
VM. The host script checks every value it's given, and the PowerShell it runs is fixed in the script.

## Part AN: Zammad help desk tickets (hub 2.54.0)

The hub can open a Zammad ticket for each problem and close it again when the alert clears.

**Set it up (about 5 minutes).**
1. In Zammad: **Manage > Users > New user**, e.g. first name *Monitoring*, last name *Hub*. Give it the **Agent** role
   and **full** access to the group the tickets should go in (e.g. *Users*). It needs no email of its own.
2. Sign in to Zammad as that user (or switch to it), then **avatar > Profile > Token Access > Create**. Tick
   **ticket.agent**. Add **admin.organization** only if you want the hub to make organisations that don't exist yet.
   Copy the token.
3. On the hub: **Settings > Hub upkeep > Zammad help desk**. Put in Zammad's address and the token. Use the address
   the hub can reach: at home the hub (CT 802) and Zammad (CT 221) are on the same Proxmox, so either the internal
   address (`http://<CT 221 IP>:<port>`) or the public name, if it resolves to the proxy from inside. Test from the hub
   with `curl -sI https://helpdesk.example/api/v1/getting_started`. Untick **Check the certificate** only for an
   internal https address with its own certificate.
4. Pick the group, which alerts open tickets (**critical**, or critical and **warning**), and what happens when an
   alert clears: **close**, **pending close** (closes itself after a day), or **only add the note**.
5. Open **Organisations** and pick the Zammad organisation for each customer (the box suggests the ones in Zammad).
   For example, bwl > *Brightwell Ltd*. Left empty, the hub uses an organisation with the
   customer's own name and makes it if it's missing.
6. **Save** (the hub signs in to check), then **Make a test ticket** for a customer. It's made and closed straight away.

**What happens.**
* A critical (or warning, if ticked) alert opens **one ticket per problem**: the same alert on the same machine is one
  problem. The ticket is in the customer's organisation, under a "Monitoring hub <organisation>" customer user that
  the hub makes. That user has **no email address**, so Zammad never emails anyone about it except your own agents (as
  for any new ticket). The ticket says the machine, what's wrong and when it began, and links to the machine's hub page
  and Live check. The tags are `monitoring-hub`, the alert name and the machine. The AI advice from the alert email is
  added as an internal note.
* If the same problem fires again while the ticket is open, the hub adds a "happened again" note. Alertmanager re-sends
  an alert that's still on every few hours. Those re-sends add at most one internal "still happening" note a day.
* When the alert clears, the hub adds **"Fixed at <time>"** with what was done: an auto-heal, a Fix it button someone
  pressed (and who), "marked as switched off on purpose", or "cleared by itself". Then it closes the ticket (or your
  choice above). If the alert came and went 3 times in 6 hours, the hub waits until it has stayed clear for an hour.
* If the same problem comes back within a day of the hub closing its ticket, that ticket is re-opened. After a day it
  gets a new one. If a person closed the ticket in Zammad, re-sends leave it alone. A real new occurrence within a
  day re-opens it.
* **Ignore this alert** in the hub closes its ticket with a note saying who ignored it and for how long.
* **Never a ticket:** info alerts, "switched off longer than usual" reminders, machines switched off on purpose, ignored
  (silenced) alerts and problems from before a Start fresh.
* Staff **Report a PC problem** (Customer > All PCs > Staff self-help) opens a ticket too, with the hub's 60-second Live check attached as an HTML
  file. The ticket is filed under that member of staff when their Windows sign-in (e.g. `BRIGHTWELL\jdoe` or
  `jane.doe`) matches exactly one Zammad user in the organisation (by email, login, or first/last name). Otherwise
  it's filed under the hub's user, and their name is in the title. Zammad's default triggers don't email a customer
  about an agent's note. If you've added triggers that do, staff may get an email.
* The **machine page** shows a **Tickets** line under its name: the hub's open tickets for that PC (and recent closed
  ones), with a link to search Zammad for the PC's name.
* If Zammad can't be reached, the change waits and the hub tries again every 15 minutes (watchers) for a day. The
  card shows the last problem and how many are waiting.

The alert email shows the ticket number at the top. Settings are saved in `/var/lib/alert-assistant/zammad.json`
(600). The token is never shown again, emailed or logged. **Remove the link** deletes the settings. Tickets stay in
Zammad.

---------------------------------------------------------------------------------
## Part AO: Wi-Fi laptops and the agent (hub 2.56.0)

The "Monitoring agent" policy (Part C6) is a **startup script**. It runs before anyone signs in, and a laptop that's
only on Wi-Fi isn't on the network then, so it never installs the agent. Without the agent there's no firewall rule
for the hub, so **Deploy agent** can't reach it either. The laptop looks switched off, even though it's on.

**Fix, once per customer:** Customer > Agents > Machines not monitored yet > **Set up Wi-Fi laptop policy**.
The hub makes the Group Policy "Monitoring agent (Wi-Fi laptops)" on a domain controller, linked wherever
"Monitoring agent" is linked (or the domain if that policy isn't found). It holds one scheduled task (Computer
Configuration > Preferences > Control Panel Settings > Scheduled Tasks, "Monitoring agent install (Wi-Fi)"):
* only on desktop Windows (PCs and laptops): item-level targeting keeps it off servers and domain controllers;
* runs as SYSTEM 5 minutes after anyone signs in, and every day at 12:00 (or as soon as the laptop is next on);
* only when there's a network;
* installs the agent from the share (the same installer and arguments as remote.json) **only if windows_exporter is
  missing** and the hub hasn't uninstalled the agent from that PC. On every other PC it does nothing.

Computer policy refreshes in the background about every 90 minutes while someone is signed in, so the task reaches
Wi-Fi laptops too. To hurry one along: `gpupdate /force` on the laptop, then sign out and back in. The agent's own
firewall rule then lets the hub in, and the laptop shows up on its own within a few minutes. Agent updates keep
coming from the startup policy or **Update agents on all**.

**Remove** deletes the policy, and PCs delete the task at their next policy refresh. Agents already installed stay.

If the button says the hub's account isn't an administrator on the DC (it usually isn't, and shouldn't be), press
**Download setup script** next to it instead. Copy Make-WifiAgentGpo.ps1 to a DC, open PowerShell with *Run as
administrator* as a Domain Admin, and run `powershell -ExecutionPolicy Bypass -File .\Make-WifiAgentGpo.ps1`. Press
**Scan now** afterwards and the card shows the policy as on.

The "Machines not monitored yet" list now also tells the two cases apart: **switched on but ignoring the hub** (the
router has seen it in the last 2 hours: missing agent, usually Wi-Fi) or **switched off** (the router hasn't seen it).

**Add a machine** (same card): type a computer name or IP for a machine the scan hasn't listed. The hub installs the
agent if it can reach it, otherwise it tells you why and shows the line to run on it as administrator. Once the
site's Prometheus is linked to the hub's list (`sh site/discovery.sh <token>`, shown at the bottom of the card), a
machine added here is checked within about 5 minutes, with no targets file to edit.

## Part AP: Job channel, so the hub needs no passwords or WinRM (hub 2.58.0, agent 1.7.0)

The full design and security notes are in [docs/job-channel.md](docs/job-channel.md).

1. **Hub:** Settings > Hub upkeep > Update now (2.58.0). HTTPS must be on.
2. **Each site behind the VPN** (e.g. BWL's monitoring container 192.168.60.21), as root:
   `sh site/agent-relay.sh` from the release's customer-kits. It ends with "Relay works" when the hub answers through it.
   A site on the hub's own network (home) needs no relay.
3. **Customer > Agents > Job channel:** check *Address the PCs use for the hub* (`https://192.168.60.21:8444` at a VPN
   site, `https://<hub>:8443` on the hub's network) and Save. Then press **Set it up on the online ones now**, or on a PC
   run the line the card shows, from the agent folder, as an administrator.
4. **Approve** each machine on the card (or *Approve all*). They show **online** within a minute.
5. Try a Live check or a fix on one machine. It now runs through the job channel (the activity log is the same).
6. When all machines are online, choose **Job channel only**, Save, press **Close the hub's WinRM way in on every PC**,
   and remove the admin accounts on Settings > Customers.

## Part AQ: What's using the disk space (hub 2.59.0)

Nothing to install: update the hub (Settings > Hub upkeep > Update now) and every Windows machine gets a **Disk space**
tab. It uses the same way in as the fixes (the job channel, or WinRM with the admin account).

1. Open a machine > **Disk space**. Each drive shows how full it is and when it was last scanned. Press **Scan**.
2. The scan runs on the machine as a low-priority background task (scheduled task *Monitoring disk scan C*, script
   `C:\ProgramData\monitoring\DiskScan.ps1`). It only reads. A PC usually takes under a minute, a big file server 10
   minutes or more; the page updates by itself when it's done, and you can leave it meanwhile.
3. Read the result from the top:
   * **What you can do:** the biggest things worth acting on, largest first. Buttons appear only for safe ones:
     *Clean up* (the usual Free up disk space), *Empty* (Recycle Bins: only items deleted more than 7 days ago),
     *Remove* (Windows.old, once the 10-day roll-back time is over) and *Turn off* (hibernation, not on laptops).
     *Clear* (hub 2.60.1) deletes the Outlook caches (.ost) of people who haven't signed in for 30 days; the same fix
     is on Fix it > Disk with 30/60/90/180 days. It never touches .pst archives or anyone signed in now.
     Everything else (other Outlook files, Downloads, old profiles, SQL logs, backups, checkpoints) is advice only.
   * **What grew** since the previous scan of that drive, down to the folder or file that explains it.
   * **What's using the space:** the treemap. Box size = space used, colour = the main kind of file in it. Click a box
     to go into that folder; the path above it takes you back. The table under it lists the same folders.
   * **Biggest files** and **Kinds of files**.
4. **Low disk space alerts** (DiskSpaceLow, DiskSpaceCritical, DiskWillFillWithin7Days) start a scan of that drive by
   themselves, at most once every 6 hours per drive, and their links say *See what's using the space*.

Notes: folders and files under 0.2% of the used space (at least 20 MB) are added up rather than listed one by one.
Junctions aren't followed, and OneDrive online-only files aren't counted, as they take no space. WinSxS looks bigger
than it is because its files are shared with System32. Space in use that no folder explains (file system tables,
shadow copies, files held open after being deleted) is shown separately.

## Part AR: Performance graphs, live mode and saved recordings (hub 2.60.0)

Nothing to install: update the hub and every Windows machine gets a **Performance** tab (next to Health). No agent
update is needed.

1. **Graphs:** CPU, memory, disk speed (read and write), disk busy (the busiest drive), network (received and sent) and,
   when the agent reports it, CPU temperature. Pick **1 hour, 6 hours, 24 hours, 7 days or 30 days**. Each graph shows
   the latest value, the average and the highest over the period.
   * From 24 hours up, each point is an average, so the **highest value in each step** is shaded behind the CPU and
     memory lines. A short spike still shows.
   * **Hover** to read every graph at the same moment. **Click** to pin a moment: the values are listed above the
     graphs, with **Look back at what was busy then** (Health > Look back for that time).
   * Dotted lines are restarts. Gaps are times the machine was off or not reporting.
   * **Busiest programs** over the period (average CPU, and the most memory at any point) needs the windows_exporter
     process collector. Without it, live mode still shows them.
2. **Live:** samples the machine every second (Get-Counter and Get-Process, read only) over the job channel, or WinRM
   when the agent isn't on it. Each job brings back about 6 seconds of samples plus the busiest programs, and the
   page asks for the next one straight away. The graphs show the last 5 minutes (the grey part on the left is the
   hub's own 15-second history). It pauses when the browser tab is hidden and stops by itself after 5 minutes
   (**Keep watching** starts it again). Two people watching the same machine share the samples.
   The counter names are the English ones, so a Windows in another language shows an error in live mode (the history
   graphs still work).
3. **Save:** keeps everything the graphs show (every point, the restarts and the busiest programs) under a name and an
   optional note. Recordings are stored in the hub's database, so they outlive Prometheus' own history. Save during a
   slow spell in live mode, or before a change (new SSD, more memory, a software update) to compare after.
4. **Saved recordings** (at the bottom of the tab): open one to see its graphs again. **Compare with now** lays the
   same length of time ending now over it as dashed lines (aligned at the start). **CSV** downloads it for Excel
   (one row per time, one column per line, then the busiest programs). **Download CSV** at the top does the same for
   what's on screen without saving it. The hub keeps the newest 200 recordings.

## Part AS: Logs and dashboards, Grafana + Loki (hub 2.62.0)

Optional. It keeps the important log lines from every machine on the hub (Windows event logs, Linux and Proxmox
journals), so you can search them, see them next to the graphs, and (from hub 2.63.0) have alert emails, Ask and Fix it
use them. It also adds Grafana with ready-made TITT dashboards.

1. **Memory first.** Grafana and Loki need about 400 MB more than the hub alone. Give the hub's container 3 GB
   (Proxmox: the hub's container > Resources > Memory > 3072, no restart needed). The card warns you if it's less.
2. **Settings > Hub upkeep > Logs and dashboards > Turn on logs and dashboards.** Pick how long to keep logs (30 days
   is the default). The hub installs Grafana and Loki from Grafana's signed download site (apt.grafana.com), sets them
   up and starts them. It takes 2 to 5 minutes and the card refreshes itself. Both listen on the hub only (127.0.0.1).
   Nothing new is opened on the network, and the hub stays private.
3. **Open Grafana** on the card (or go to `https://<hub>:8443/grafana/`). You're signed in with your hub sign-in, so
   there's no second password. The TITT folder has six dashboards: Fleet, Windows machine, Linux and Proxmox, Internet
   and network, UPS and power, and Logs. They're read-only. Use **Save as** to make your own copy to change.
4. **Windows PCs** send their event log lines through the job agent (agent 1.8.0): errors and warnings from System and
   Application, failed sign-ins, lockouts and admin-group changes from Security, and Defender detections. Machines
   join the job channel under Customer > Agents > Job channel (Part AP). They start sending within a minute of the
   agent updating, with nothing else to set up.
5. **Linux, Proxmox hosts and site boxes:** open **Send logs from Linux, Proxmox hosts and site boxes** on the card and
   paste the customer's line on each machine, as root. It installs the `titt-logs` service, which sends the journal's
   warnings and errors, sign-in failures, and Proxmox backup, replication and HA messages. At a site on the VPN, the
   line goes through the site box's agent relay (`:8444`, Customer > Agents > Job channel), so set that up first. The
   line pins the hub's certificate, so it can't be pointed at anything else. Check it with `systemctl status titt-logs`.
6. **Each machine's Logs tab** shows its lines with a level and text filter, plus **Open in Grafana**.

7. **What the hub does with them** (nothing to set up):
   * Alert emails get an "In its log just before" part.
   * The AI advice and Ask see the cleaned lines. Names, addresses and secrets are removed, and sign-ins go as counts
     only. To keep logs away from AI entirely, use Settings on the card > "Log lines in alert emails' AI advice and
     in Ask" > Never.
   * After each Fix it, the Activity tab says whether the errors stopped.
   * Nine log alerts (failed sign-in bursts, service crash loops, disk errors, backup errors, Defender detections,
     Security log cleared, admin group changes) email like any other alert. Untick any you don't want under Settings
     on the card.
   * Machine > Health > What changed reads the stored logs when the PC's agent is 1.8.0 or later, so it also works
     for a PC that's switched off.

Limits: each customer can send at most 300 MB a day (Settings on the card). Lines over 4,000 characters are cut, and
lines older than 6 days are refused. The self-check emails you if Loki or Grafana stops. **Update Grafana and Loki**
on the card upgrades both. **Turn off** stops them and keeps the logs. **Turn off and delete the logs** also deletes
them. Files: settings in `/etc/hub-logs` (rewritten by the hub), data in `/var/lib/hub-logs` (Docker:
`/opt/alert-assistant/logs-data`). Logs aren't in the nightly hub backup.

---------------------------------------------------------------------------------

## Part AT: Site incidents, the network map and "Test the network from this PC" (hub 2.67.0)

Three things that work together when the problem is the network rather than one PC.

**1. Incidents (nothing to set up).** When a switch, the VPN to a branch office or a host goes down, every PC, phone and
server behind it used to alert at once. Now:

* every new alert waits **60 seconds** to see what else starts with it. Three or more different problems on at least two
  machines at the same office become **one incident**: one email that names the likely cause (internet, VPN, switch,
  host... before the machines behind it), lists every alert, and shows the timeline. One push and one Zammad ticket
  (hub 2.67.1: the ticket lists every alert and links the timeline; alerts that join are added as a note, and it closes
  when the incident is over). Fewer than that are emailed one by one, as before. An alert that clears within the minute
  is never emailed. Alerts waiting their minute are saved, so a hub restart doesn't lose them.
* hub 2.67.1: a server the **hub itself is restarting** (a patch night, an update job that restarts after installing,
  or the Restart button) doesn't alert while it's down. If it isn't back 45 minutes later, you get the usual email,
  saying so.
* alerts for machines **behind something already down** are **held back**: a Riverside PC while the VPN to Riverside is down,
  a PC on a switch that isn't answering, a VM whose Hyper-V or Proxmox host is down. They are listed in the incident. If
  one is still down after its parent is fixed, it gets its own email then, saying so.
* more alerts at the office during the incident join it and come in one "N more alerts joined" email 5 minutes later;
  when everything has cleared, one "incident over" email.
* **Customer > Network** lists the last 30 days' incidents; each has a page with the timeline: alerts, the office's
  internet / VPN / phone-system tests going down and up, router WAN ports and restarts, switches, what TITT did (fixes,
  restarts, update jobs, patch nights), new devices and devices that moved switch port, and the machines' own error
  log lines around the start (when Logs are on, Part AS).

To switch the 60-second wait off: `INCIDENT_HOLD_S=0` in `/etc/alert-assistant/config.env`, then
`systemctl restart monitoring-hub`. Held-back alerts still work.

**2. Managed switches: the network map.** Customer > Network shows each office: the router, each managed switch, every
port (up/down, speed, errors) and what is plugged into it (PCs by name, phones, printers, access points), worked out
from the routers' address tables (Part S, `snmp_arp`) and the switches' own tables (which address is on which port,
LLDP neighbours). Ports running at 100 Mb/s with a PC on them, ports with errors and ports that keep dropping are
flagged with what to do. A PC's Health tab says where it is plugged in. Devices on Wi-Fi or unmanaged switches are listed
separately. Without managed switches the map is the router's list.

On each managed switch: SNMP v2c on with a **read-only** community, allowed from the site's Prometheus container
(BWL: 192.168.60.21), and LLDP on. Then on the site's Prometheus container, from the site kit (latest release,
`customer-kits.tar.gz`, folder `network`), as root:

```bash
cd network/switches
sh install-switches.sh THE-COMMUNITY                  # once
sh add-switch.sh SW-MAIN-1 192.168.60.250 main         # one line per switch; site = main, riverside...
```

New alerts: **SwitchUnreachable** (critical; only for a switch that answered in the last 7 days), **SwitchPortFlapping**,
**SwitchPortErrors**.

**3. The phone system.** BWL's phones (Enconvo, a hosted Swyx/Enreach system) depend on the internet line and the
office network. To watch the line to the phone system, ping its server from each office (ask Enconvo for the address
of the SIP/media server your phones use):

```bash
cd network
sh add-voip.sh PHONES sip.example.com main
sh add-voip.sh PHONES-RIVERSIDE sip.example.com riverside
```

Overview > Internet and network then shows "Phones" with delay, jitter and loss, and two alerts:
**PhoneSystemUnreachable** and **PhoneCallQualityPoor** (jitter over 30 ms or loss over 2% for 10 minutes). Phones
on managed switches are named on the map (from LLDP, or the maker code for Yealink, Polycom, snom, Grandstream, Fanvil
and Gigaset). Not measured: real call quality (MOS) inside the phone system, which needs the provider's own reports.
If calls are choppy, also check the DrayTek's **SIP ALG** (usually best off for hosted phone systems: in the router's
telnet/SSH console, `sys sip_alg 0`, after checking with Enconvo) and give calls priority (Bandwidth Management >>
Quality of Service).

**4. Test the network from this PC.** Machine > Health > Investigate a problem > **Test the network from this PC**.
Runs on the PC for about a minute (over the job channel, Part AP, or WinRM), changes nothing, and gives a verdict in
plain English, worst first: wired or Wi-Fi (signal, drops in the last day), link speed, DHCP, the router (loss, delay,
jitter), the internet and an optional extra address such as the phone system, where on the path loss starts, the
largest packet that gets through (MTU), every DNS server, the domain controllers, and the speed to the hub (through
the office's relay when the PC uses one). "Also test" takes a name or IP address.

## Part AU: The site helper, and Fix site setup (hub 2.69.0)

The hub keeps each site's Prometheus box set up, so you don't paste fixes on it.

**Getting it on.** Nothing to do at sites where the hub looks after the Proxmox host (Overview, "Containers and VMs on ..." card):
the hub finds the container that holds `/etc/prometheus/prometheus.yml` and installs the helper in it within 15
minutes (or press **Set up the site helper** on Customer > Agents). The Proxmox host needs hub script 6 for that:
if its card says "update the script on the host", paste it once more. It's the last paste: from 6 on, the hub
updates the script itself.

Where there's no Proxmox host (a Prometheus on a VM or a Pi), Customer > Agents > Site setup shows one line. Paste it
as root on the site's Prometheus box. It needs Python 3, `python3-yaml` and `openssl` (it installs them if missing).

**What it does, every 2 minutes.** Fetches the hub's signed settings (checked against the hub's public key saved at
install, `/etc/titt-site/hub.pem`), then makes the box match:

| Repair | What changes |
|---|---|
| hub-list | `targets/titt-hub.yml` and `targets-linux/titt-hub.yml` hold the hub's machines; the windows and linux jobs read them. The old direct link to the hub (`http_sd`) is taken out. |
| adopt | Hand-written files in `targets/` are put on the hub's list, then moved to `/etc/prometheus/titt-adopted/`. |
| empty-jobs | Jobs with no machines at all are removed. |
| snmp-system | The router job reads uptime too. |
| arp | The router ARP add-on (snmp_exporter module + job). |
| pve-multi | The Proxmox job can read several hosts. |

Before a change it backs up every file (`/var/lib/titt-site/backups/`, last 20 kept). After it: `promtool check
config`, reload, and a check a minute later. If promtool refuses, Prometheus doesn't come back, a whole job stops
answering, or three or more machines that answered stop, everything is put back and the card says why. The same
failed change isn't retried for an hour unless you press **Fix site setup**.

**Machines.** Change machines on the hub (Customer > Agents), not in files on the site. A machine only leaves the
site's list when you remove it on the hub (Stop checking or Uninstall agent). Renamed PCs and PCs on a new address
are followed by the hub; each change is listed on the Site setup card under "Changes to the machine list".

**On the box:** `systemctl list-timers titt-site.timer`, `journalctl -u titt-site -n 50`,
`python3 /opt/titt-site/titt_site.py status`. To remove it: `python3 /opt/titt-site/titt_site.py uninstall`
(Prometheus keeps its current settings).

## Part AV: Firewall exceptions from the hub (hub 2.70.0)

Once people don't have local admin rights, they can't allow a program through Windows Firewall. You do it from the hub.

**One PC.** Machine > Fix it > **Firewall exceptions**:
1. Press **Show this machine's firewall exceptions**. The hub reads the PC there and then and lists what it added,
   **Programs Windows is blocking** and other exceptions made on the PC.
2. A program in "Programs Windows is blocking" (someone pressed Cancel on the "allow access" prompt): press **Allow**.
   That switches the block off and allows the program from the PC's own network, on office and home networks.
3. Anything else: fill in **Add an exception**. Name it (e.g. "Sage accounts"), choose a program (full path, e.g.
   `C:\Program Files (x86)\Sage\Accounts\Sage.exe`; `%ProgramFiles%\...` works too), port(s) or ping, then where
   connections may come from and on which networks. The defaults (own network, office and home networks) suit most
   cases. Choose "Going out" only if the PC blocks outgoing connections, which Windows doesn't by default.
4. **Remove** takes out an exception the hub added. Adding the same name again replaces it.

**Every PC.** Customer > All PCs > **Firewall exceptions** > Add an exception to every PC. It runs on each PC that's on,
one at a time (tick **Servers too** to include servers); PCs that are off are listed, so add it from their Fix it tab
later. The card lists what the hub added where, with **Remove from all**.

**What the hub won't do.** It never changes or deletes rules made by Windows, Group Policy or programs (it only
switches off the prompt's Block rules for a program you allow). It won't open Remote Desktop (3389), file sharing
(139/445), RPC (135), WinRM (5985/5986), SSH (22), Telnet, VNC or SQL Server (1433) to "Anywhere": allow those from
the own network or specific addresses.

**Group Policy.** If the domain's firewall policy has "Apply local firewall rules: No", Windows ignores rules made on
the PC, and the hub says so. Then add the exception to that Group Policy (Computer Configuration > Windows Settings >
Security Settings > Windows Defender Firewall).

**On the PC:** `Get-NetFirewallRule -Group 'TITT exceptions (added from the hub)'` lists the hub's rules; each one's
description says who added it, when and why.

## Part AW: Add a customer with one paste (hub 2.72.0, Windows services 2.73.0, no site box 2.74.0, Docker 2.77.0)

This replaces the separate steps of Parts T, T4, AU and the internet set-up for a new site.

1. Settings > Customers > **Add a customer**. Type the customer's name and choose where the site box goes:
   * **Proxmox**: the box is a small container on the customer's Proxmox host.
   * **Hyper-V**: the box is a small Debian VM on a Windows server with Hyper-V.
   * **Windows services** (hub 2.73.0): no VM; the box runs as Windows services on a Windows Server 2019 or later.
   * **No site box** (hub 2.74.0): for a small office with no server. Nothing to paste: see step 3.
   * **NAS or Linux server, with Docker** (hub 2.77.0): the box runs as Docker containers on a NAS (Synology, QNAP,
     UGREEN, TrueNAS) or any Linux server that has Docker with Compose 2.

   Leave **More options** alone unless you need a fixed address for the box, the hub's public address (asked for once
   for sites over the internet), or an admin account for fixes.
2. Press **Add**. Within a minute the card shows a line to copy (and a Download link).
3. Paste it once:
   * **Proxmox**: in the Proxmox host's Shell (Datacenter > host > Shell) as root. It makes a read-only token, installs
     the Proxmox and host exporters, connects the "update containers via the host" script, makes container
     `monitoring-<name>` and sets up the VPN, Prometheus, internet checks and the site helper inside it.
   * **Hyper-V**: in PowerShell **as administrator** on the Hyper-V server. If Hyper-V isn't on yet the script turns
     it on and asks for a restart; paste the same line again afterwards. It downloads Debian 12 (checked against its
     SHA512 sum), makes VM `TITT-site-<name>` (2 CPUs, 2 GB, 20 GB disk, on the external switch) and the VM sets itself up.
   * **Windows services**: in PowerShell **as administrator** on the Windows server. It installs WireGuard, Prometheus,
     blackbox and SNMP exporters, the job relay (port 8444, open to the local network only) and the site helper.
     services.msc then lists "TITT Site - Prometheus", "- Network checks", "- SNMP" and "- Helper", plus WireGuard's
     tunnel. Settings and logs are in `C:\ProgramData\titt-site` (administrators only). Monitoring pauses while that
     server restarts, and fixes go through the agents (the hub switches Customer > Agents to job channel only).
   * **Docker**: as root on the NAS or server (Synology/UGREEN: Control Panel > Terminal > Enable SSH, `ssh` in with an
     admin account, `sudo -i`). Synology needs Container Manager (DSM 7.2 or later). It writes
     `/volume1/docker/titt-site` (or `/opt/titt-site`; set `TITT_DIR=` before the line for another folder) with a
     docker-compose.yml and starts titt-wg (VPN and job relay on 8444; wireguard-go when the kernel has no WireGuard,
     as on Synology), titt-prometheus, titt-probes, titt-snmp, titt-node (the NAS's own health) and titt-helper. All use
     the host's network and listen on 127.0.0.1 only, except the relay. Ports 9090, 9100, 9115, 9116 and 8444 must be
     free. Nothing is privileged and no container gets the Docker socket. Fixes go through the agents, as for Windows
     services. On the NAS: `cd <folder> && docker compose -p titt-site ps`, logs with `docker logs titt-helper`.
   * **No site box**: press **Download a set-up file for a PC** once per PC and run each file on its PC (double-click;
     it asks for admin). It installs WireGuard with that PC's own VPN to the hub and the agent. Use each file on one PC
     only and delete it afterwards: it holds that PC's VPN key. The hub's router must forward UDP 51820 to the hub, as for
     any VPN site. Remove on the card takes a PC's VPN key off the hub.
4. Watch the card: VPN, Prometheus, Proxmox (Proxmox only) and **Done** tick off. The networks the box finds are added
   to the VPN by themselves. Then press **Next: put the agent on the PCs**.

5. Customer > Agents now starts with **Getting this site ready** (hub 2.75.0). Press **Put the agent on every PC**:
   * at a site with a domain, it makes the agent share and the startup Group Policy on the domain controller the scan
     found and installs the agent on the PCs that are on (add the admin account for fixes first, Settings > Customers);
   * at a site with no domain, it gives **TITT-Setup-<customer>.cmd**: put it on a USB stick or a shared folder,
     double-click it on each PC and click Yes. It works for 7 days.

6. Extras (hub 2.76.0): Customer > Agents > **Extras** adds server hardware cards (iDRAC/iLO), switches and the phone
   system from forms. Turn SNMP on on the device first (read-only community, allowed from the site box). This replaces
   install-hardware.sh/add-bmc.sh, install-switches.sh/add-switch.sh and add-voip.sh for new sites.

**If it stops.** The card says where. "The hub didn't answer over the VPN": forward UDP 51820 on the hub's router
to the hub. A line is valid for 24 hours; **Make a new line** gives a new one (and a new VPN key). Pasting the line
again on the same host is safe: it reuses the container or VM.
