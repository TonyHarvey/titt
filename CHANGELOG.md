# Changelog

How to check what you're running:
* **Hub:** the version is next to "TITT" at the top of every page (or `cat /opt/alert-assistant/app/version.py`).
* **Agents:** Customer > Agents says how many machines run the latest agent. Machines on an older one
  get an "agent ...: update due" badge. They update themselves at their next restart (startup GPO).
  On a PC: `type C:\ProgramData\monitoring\VERSION.txt`.

When I send a new build, its hub and agent version numbers are listed here.

## Hub 2.79.0 / TITT for Android 1.6.0 (18 Dec 2026)

The Android app caught up with the hub. Since app 1.5.0 the hub gained incidents, the network map and test, machines
it stopped checking, firewall exceptions, new ways to add a customer and "fixed, waiting" alerts; most of it already
showed in the app as plain pages, but some of it didn't work well there. Needs both the hub and the app updated; an
older app on this hub, or this app on an older hub, works as before.

* **Incidents in the app.** Alerts that start together at one office show under one incident on Alerts (the likely
  cause first, anything held back behind it last, with "Open the timeline"), on Today (What broke lists the incidents;
  Needs you's incident item now has its "Open the timeline" button, which was missing), and on the TV dashboard.
* **One notification per incident, like the email.** The phone no longer buzzes once for every machine behind a switch
  that went down. It waits the same minute the email does to see whether alerts belong together, then posts one
  notification naming the office and the likely cause (tap: the timeline). Alerts held back behind another problem,
  and servers the hub restarted itself (patch night, update job, Restart) aren't notified unless the email would be.
* **Machines the hub stopped checking** (hub 2.68.0) are listed on Machines and the TV dashboard instead of vanishing,
  and their machine screen says why and what to do (it said "Unknown machine" before).
* **Machine screen:** a Network card says which switch port it's plugged into, at what speed, with any port problems,
  and the last network test's result, with a button to run "Test the network from this PC". "Firewall exceptions"
  opens the Fix it tab reading the PC's exceptions live. Alerts fixed a moment ago say "fixed, waiting".
* **Pages that update themselves now do in the app too:** the network test, Add a customer's steps and the health
  test reload until done. Live check no longer starts a new check every time the page reloads.
* **Forms:** Firewall exceptions only shows the boxes for what you're adding (a program's path only for a program,
  addresses only for "Only these addresses"), and doesn't send the hidden ones. Boxes with suggestions on the web page
  (the admin account's Machine) offer them in the app. Customer pickers switch as soon as you pick. Add a customer's
  "where does the site box go" choices are cards with their description, not one long run-on line.
* **Lists:** "Filter by name" over Installed programs and All programs works in the app.
* **Downloads:** "Download a set-up file for a PC" (no site box), the site's set-up file, test snapshots, the Wi-Fi
  policy script and saved recordings download instead of opening an empty page.
* More screen: Add a customer; the customer line mentions the network map and firewall.
* New test step3/tests/test_app_api.py (in hub-checks and tools/release.sh).

## Hub 2.78.6 (18 Dec 2026)

* **Overview > "Containers and VMs on ..." now uses the host's own name.** The card was titled with the name the Proxmox
  kit gave the host (e.g. "pve-192.168.60.20") instead of the name on its card under "Proxmox and Linux hosts"
  (e.g. "BWL-PROXMOX"). The hub now matches the two by the host's address, then by its Proxmox node name, so both
  cards say the same. Nothing to change on the site; a host it can't match keeps its old name.

## Hub 2.78.5 (17 Dec 2026)

Fixes now reach Windows VMs on Proxmox that have WinRM off (seen on OFFICE-PC1: "Turn on the Private firewall profile" said
"WinRM is off" although its host is set up). Agent updates already went through the host; fixes didn't. When a fix finds
WinRM off on a Windows VM that isn't on the job channel yet, the hub now puts it on the job channel through its Proxmox
host (QEMU guest agent) and says so: nothing is changed on that try, and the fix works when it's pressed again 2 to 3
minutes later, as does every later fix. If the VM's job-channel agent is waiting for approval, or hasn't been in touch,
the message says that instead. Agent updates and job-channel set-up no longer look up a machine's address in Prometheus
when the customer has no Proxmox host on the hub.

## Hub 2.78.4 (17 Dec 2026)

Alerts now update as soon as they're fixed. After any fix in Fix it succeeds, the hub asks the machine to send its
inventory, events and backups reports straight away, so the alert clears within a few minutes instead of at the next
hourly report. Until that report arrives, the alert says "Fixed N min ago: waiting for the next report" instead of
offering the same fix again (Overview, Today, the machine's Fix it tab and the app). Auto-fix also waits. If the alert
is still there 45 minutes after the fix, the fix is offered again.

## Hub 2.78.3 (17 Dec 2026)

Fix: Fix it > Turn on the firewall could run out of time on a busy server ("The job ran longer than 110 seconds and was
stopped", seen on SQL-APP). Listing the connections into the machine looked up the listening ports once per connection;
it now reads them once. The firewall wasn't changed when that happened: the step that switches it on comes after.

## Hub 2.78.2 (17 Dec 2026)

Agent updates through Proxmox (2.71.0) skipped a Windows VM that was off at the host's last check, because the hub's VM
list is only refreshed every 6 hours. It now tries any Windows VM with that name or address (the host checks the VM's
guest agent answers first). When a machine still can't be matched, the message says when each host's list was last
read, names a matching VM whose Proxmox OS type isn't Windows, and reminds you that a VM on a host the hub doesn't look
after can't be reached that way.

## Hub 2.78.1 (17 Dec 2026)

Fix: the alerts waiting to be grouped into an incident (hub 2.67.1/2.78.0) were saved to incident-pending.json in the
hub's working folder instead of its state folder, so they didn't survive an upgrade, and the 2.78.0 bundle carried an
empty copy of the file. They're now kept in the state folder (with the rest of the hub's data) and the stray copy is gone.

## Hub 2.78.0 / agent 1.9.2 (17 Dec 2026)

(Built 16 Dec as 2.67.1 / agent 1.8.3 in PR 67, merged now.)

Filling gaps between the hub's parts.

* **Zammad and incidents:** an incident now opens one ticket for the whole thing. The ticket names the office and the
  likely cause, lists every alert in it (each with a link to the machine), and links the incident's timeline. Alerts
  that join later are added as a note. When everything has cleared, a summary is added and the ticket closes, following
  your Zammad close setting. Before, the ticket was the likely-cause alert's own ticket, and it didn't list the others.
  The incident page links its ticket.
* **Restarts of servers by the hub aren't alerts:** while the hub is installing updates that restart a server (a patch
  night or an update job), or after someone presses Restart in the hub, its "down" alerts are held back. If it's back
  within 45 minutes there's no email at all. If it isn't, you get the usual email, saying it was restarted by the hub
  and hasn't come back.
* **Nothing lost on a hub restart:** alerts waiting their minute to be grouped into an incident are saved, and they're
  picked up again after a restart or upgrade. Before, they weren't emailed until Alertmanager sent them again (up to
  12 hours later).
* **Today:** "What broke" lists the incidents in the window. "Needs you" shows an open incident as one item (office,
  likely cause, timeline link), not one item for each machine in it.
* **Ask:** the AI knows the incidents of the last 7 days and each office's internet, VPN, router, switch and phone
  system status. For a machine you name, it also knows where it's plugged in and its last network test.
* **Laptops on battery kept stopping reporting (agent 1.8.3, found in your hub's data):** the agent's inventory, events
  and backups tasks used Windows' default "don't start on battery, stop when going on battery". JDOE-LT and
  BWL-LT01 showed "monitoring scripts have stopped running" while they were plainly on. The tasks now run on battery.
  The hub's update jobs and the Windows.old clean-up run on battery too, so a button pressed for a laptop away from its
  charger no longer waits for hours. Laptops pick up agent 1.8.3 at their next restart, or from Customer > Agents >
  Update now.
* **Router restarts weren't seen:** the routers' SNMP job only walked the interface tables. Newer snmp_exporter
  releases leave the router's uptime out of that module, so "router restarted" never fired and the Network cards had no
  uptime. The router and switch jobs now also read the `system` module. On each site's Prometheus container, as root,
  paste this one line:
  `sed -i.bak-uptime 's/module: \[if_mib\]$/module: [if_mib, system]/' /etc/prometheus/prometheus.yml && promtool check config /etc/prometheus/prometheus.yml && systemctl restart prometheus`
* **Site kit:** install-arp.sh and install-switches.sh now match the indent of the jobs already in prometheus.yml. BWL lists its jobs at column 0, so adding the ARP job failed promtool there (it put the old file back).
* **Health test:** new checks for Zammad (signed in, and nothing waiting to be sent) and each customer's network
  probes (internet, routers, switches, phone system).

## Hub 2.77.0 (17 Dec 2026)

* Add a customer has a fifth place for the site box: **NAS or Linux server, with Docker**. One line, pasted as root on
  a Synology, QNAP, UGREEN or TrueNAS box, or any Linux server with Docker, starts the site box as containers: the VPN
  to the hub (wireguard-go where the kernel has no WireGuard, as on Synology) with the job relay, Prometheus, the
  internet and router checks, SNMP, node exporter for the NAS's own health, and the site helper. The images are the
  Prometheus project's own, pinned. Fixes at that customer go through the agents (no WinRM through the box), set by
  itself, as for the Windows services box. INSTALL-GUIDE Part AW.
* Site helper 1.3.0: Docker mode (restarts snmp_exporter through a small file instead of systemctl).
* New test tests/test_site_docker.py runs the Docker site box for real (needs root and Docker).

## Hub 2.76.0 (17 Dec 2026)

* Customer > Agents > **Extras**: server hardware cards (Dell iDRAC, HPE iLO), switches and the phone system are now
  forms on the hub instead of scripts on the site box. Type a name, an address and, the first time, the SNMP community.
  Devices the network scan found are suggested. The site helper adds them within 2 minutes, checks with promtool and
  puts everything back if something stops answering. Remove takes them off the same way.
* Site helper 1.2.0 (rule "extras"). A UPS on a NAS still uses ups/install-ups-remote.sh (it installs a program).
* New test (tests/test_page_pointers.py): every "Settings > ...", "Customer > ..." and "Machine > ..." in the pages and
  guides names a real tab, and every copy-and-paste line runs as it is. It fixed three pointers that led nowhere.

## Hub 2.75.0 (17 Dec 2026)

* Customer > Agents starts with **Getting this site ready**: one checklist worked out from what the hub can see (site
  box reporting, Proxmox host, internet and router, site helper, machines found, agent on PCs), with one button on each
  line that isn't done. When everything is ticked it folds away, and opens again if something stops working.
* **Put the agent on every PC**, one button:
  * with a domain (a domain controller found on the network, and the admin account for fixes set): makes the agent
    share and the startup Group Policy on that DC, then installs the agent now on the PCs that are on;
  * with no domain: gives TITT-Setup-<customer>.cmd, one file for every PC at the site, valid 7 days. Double-click it
    on a PC and click Yes: it gets the agent from the hub through the site box (the hub's certificate is checked),
    installs it and puts the PC on the machine list. No admin account on the hub, no registry line, no add-machine.sh.
  * New agents are approved by themselves.
* The network scan recognises domain controllers (Kerberos and LDAP ports).

## Hub 2.74.0 (17 Dec 2026)

* Add a customer: **No site box** can now be picked, for small offices with no server (up to about 10 PCs). There is
  nothing to paste: the customer's card has **Download a set-up file for a PC**. Each file is for one PC: run it on the
  PC (it asks for admin) and it installs WireGuard, the PC's own VPN to the hub (address 10.99.1.x), and the agent,
  downloaded from the hub over that VPN and checked against its SHA-256. The PC then appears on the customer's list and
  the hub deletes its copy of the PC's key. Laptops keep reporting away from the office.
* The hub's own Prometheus checks those PCs (one job, added once, reading http://127.0.0.1:8080/sd/direct). Fixes go
  through the job channel straight to the hub, and new agents are approved by themselves.
* Without a site box there are no router, switch, UPS or printer checks, no network map and no new-device alerts.
* Fix: a hub with phones on Settings > Hub upkeep > Phones could fail to show Settings > Customers (phones.json was read
  as a customer).

## Hub 2.73.0 (17 Dec 2026)

* Add a customer: **Windows services** can now be picked, for customers with a Windows server and no Proxmox or
  Hyper-V. One admin PowerShell paste on the server installs WireGuard (the VPN to the hub), Prometheus, the internet,
  router and SNMP checks, the job relay on port 8444 and the site helper, each as a "TITT Site - ..." Windows service.
  Downloads are checked: WireGuard's and Python's installers must be signed by their makers, Prometheus and its
  exporters must match their release checksums. Settings and logs are in C:\ProgramData\titt-site.
* Such a customer is switched to fixes through the agents (Customer > Agents, job channel only), because a Windows site
  box can't pass the hub's WinRM through to the PCs.
* Site helper 1.1.0 runs on Windows too (JSON settings files, signature check without openssl, sc.exe restarts).

## Hub 2.72.0 (17 Dec 2026)

* Settings > Customers > **Add a customer** now only asks for the customer's name and where the site box goes:
  **Proxmox** (a container), **Hyper-V** (a small Debian VM the hub makes), **Windows services** or **No site box**.
  The last two are shown but come in the next hub updates. Short name, networks, router and admin account are
  under "More options" and are found by the installer if left empty.
* One paste per site. On a Proxmox host the line now also makes the read-only Proxmox token, installs the Proxmox
  and host exporters, connects the hub's "update containers via the host" script, makes the monitoring container,
  sets up the internet checks and installs the site helper. On Hyper-V the hub gives a PowerShell line (or a .ps1 to
  download) that makes the VM and does the same inside it.
* The Add a customer card shows each step as it happens (VPN, Prometheus, Proxmox, done), adds the site's networks
  to the VPN by itself, and has **Make a new line** if a line expired (24 hours) or was lost.
* Release bundles now carry the site kit, so the installer downloads it from the hub.

## Hub 2.71.2 (17 Dec 2026)

Fix: Customer > Agents > "Set it up on the online ones" (the job channel) only used WinRM, so it failed with "WinRM isn't
switched on" on Windows VMs with WinRM off, the very machines it was meant to help.
* Windows VMs on a Proxmox host the hub looks after now join the job channel through the host's QEMU guest agent: the
  host runs the agent installer in the VM with the hub address, certificate pin, customer and enrolment token. Each one
  appears on the card within a few minutes, waiting for approval unless auto-approve is on. Other machines still use WinRM.
* Host script 7 (vm-agent takes the four job-channel values, each checked on the host). Hosts on script 6 update
  themselves; older ones need the host script pasted once more.
* The "WinRM is off" message is shorter, and says that a Proxmox VM goes through its host once that host is set up on the hub.
* "Update all agents" now says why a machine with WinRM off wasn't matched to a Proxmox VM: for example, which running
  Windows VMs don't report their computer name because the QEMU guest agent isn't installed or ticked in Options.
* Customer > Agents > Job channel: the "set up a PC by hand" line now works from any folder, in PowerShell or a command
  prompt. Before, it only worked from the agent folder and failed from C:\Windows\System32 ("TITT-Agent.ps1 does not exist").
* Fix it > Turn on the firewall no longer refuses on a PC that is on the job channel because the hub's WinRM rule is
  missing: the hub doesn't need WinRM there (the agent connects out to the hub). The monitoring 9182 rule is still checked.
  If Remote Desktop is switched on at the PC, the fix also switches on Windows' own Remote Desktop firewall rules first,
  so turning the firewall on doesn't cut off RDP, and says what it did.

## Hub 2.71.1 / agent 1.9.1 (17 Dec 2026)

Fix: Windows VMs on Proxmox were counted as physical PCs. Proxmox VMs report manufacturer "QEMU" and model "Standard PC
(Q35 + ICH9, 2009)", which the agent's VM check (Virtual, VMware, KVM, Xen) didn't match, so they published
monitoring_is_virtual 0 and were offered physical-only things such as CPU temperature and Wake-on-LAN set-up. The agent
and the Wake-on-LAN fix now also recognise QEMU, Proxmox and Parallels. Each VM corrects itself when its agent updates.

## Hub 2.71.0 (17 Dec 2026)

Fix: "Update all agents" failed on Windows VMs and PCs with WinRM off, with "HTTPConnectionPool(host=..., port=5985):
Max retries exceeded". At a workgroup like home most machines have WinRM off, and VMs the hub put the agent in through
Proxmox never had it on.
* Windows VMs on a Proxmox host the hub looks after are now updated through the host's QEMU guest agent, the same way
  "Install the agent in Windows VMs" works, when their job-channel agent isn't online and WinRM doesn't answer. This
  covers "Update all agents", the per-machine "Update the monitoring agent now" fix and the auto-update after a publish.
  Progress is under the host's card ("Agent installs in VMs, last 24 hours").
* Every WinRM action first checks port 5985 answers (3 seconds). If it doesn't, the message says so in plain words and
  points to the job channel (Customer > Agents) or turning WinRM on, instead of the long connection error.
* No agent change. The host script needs no new paste (VMs use the "vm-agent" request from script 4).

## Hub 2.70.3 (17 Dec 2026)

* Customer > Agents > Site setup: the "paste this once" command no longer ends with "(on 10.0.80.75)", which made
  bash stop with "syntax error near unexpected token `on'" when the whole line was copied. The box to run it on
  (the site's Prometheus box, not the Proxmox host) is now said above the copy box. For a site over WireGuard the
  command uses the hub's VPN address 10.99.0.1 instead of "HUB-ADDRESS" when HUB_URL isn't set.

## Hub 2.70.2 (17 Dec 2026)

* Settings > Customers > Admin account for fixes: the Machine box now only suggests the machines of the customer
  picked in the Customer list. Changing customer swaps the list, and clears a machine name that belongs to another customer.

## Hub 2.70.1 (17 Dec 2026)

Fix: the hub didn't start on Python 3.11 (Debian 12, and the Docker image) since 2.66.0. Two pages used
f-string forms that only Python 3.12+ accepts. Releases are now also built without GitHub Actions
(`tools/release.sh`, README "Building a release without GitHub Actions"), and its check compiles the hub with
Python 3.11 when that is installed. No agent change.

## Hub 2.70.0 (17 Dec 2026)

Firewall exceptions from the hub, now that people at customers don't have local admin rights and can't answer
Windows' "allow access" prompt or add a rule themselves. INSTALL-GUIDE Part AV. No agent change.

* **Machine > Fix it > Firewall exceptions.** Allow a program (its full path), port(s) (TCP, UDP or both) or ping,
  coming in or going out, from the PC's own network, only some addresses, or anywhere, on office/home networks, all
  networks or the domain network only. Safe defaults: in, own network, office and home networks.
* **Show this machine's firewall exceptions** reads the PC live: what the hub added (with Remove), **Programs Windows is
  blocking** (the Block rules Windows leaves when someone without admin rights presses Cancel on the prompt, each
  with an **Allow** button), and other exceptions made on the PC (shown only).
* **Customer > All PCs > Firewall exceptions** adds one exception to every PC that's on (servers too if ticked) and
  lists what the hub has added where, with **Remove from all**.
* The hub only ever changes its own rules: they're in the Windows Firewall group "TITT exceptions (added from the
  hub)", named "TITT: name". The same name again replaces it. Allowing a program also switches off (not deletes) the
  prompt's Block rules for that program, because a Block rule beats any Allow rule.
* Refuses Remote Desktop, file sharing, RPC, WinRM, SSH, Telnet, VNC and SQL Server ports from "anywhere", and anything
  that isn't a clean name, full .exe path, port or IP address. Says so when a Group Policy makes Windows ignore
  local rules (then the exception belongs in that policy).
* Every add and remove is a normal hub fix: logged, emailed, run over the job channel or WinRM.
* `step3/tests/test_firewall.py`; on the Windows CI runner it adds, lists and removes real firewall rules.

## Hub 2.69.0 / agent 1.9.0 (16 Dec 2026)

The hub sets up and repairs each site's Prometheus box itself, so fixes stop being commands to paste. INSTALL-GUIDE
Part AU.

* **Site helper.** A small program on each site's Prometheus box (`titt_site.py`, every 2 minutes) fetches "how this
  site should be set up" from the hub, signed with the hub's key, and repairs what differs: the machine list, an empty
  extra job, router uptime (snmp module `system`), the router ARP add-on, the Proxmox job for several hosts. Every
  change is backed up, checked with promtool, reloaded and checked again a minute later; if anything stops answering,
  every file is put back and the hub says why. It reports what it found to the hub and updates itself from the hub.
* **Customer > Agents > Site setup** shows in sync / repaired itself / needs a look, what was changed and when, checks
  that don't answer, and a **Fix site setup** button. Overview and the health test say when a site needs a look.
* **The hub puts the helper on by itself** through the Proxmox host it already looks after (the host's hub script
  finds the Prometheus container and installs it with `pct`). Where there's no Proxmox host, the card shows one line.
* **One machine list.** Hand-written target files on the site (like home's `home-vms.yml`) are taken onto the hub's
  list and moved to `/etc/prometheus/titt-adopted/` (kept, not deleted). The site reads the hub's list from a local
  file, so it keeps working while the hub is away.
* **The list can't silently empty again.** Machines only leave it on purpose (Stop checking, Uninstall agent, a
  rename). Anything else that drops them (16 Dec at home) is undone by the hub, logged and emailed, and the site
  keeps checking a machine that vanished from the list without a removal. The Site setup card also compares the
  hub's database with its old settings file from before 2.57 and offers to put back anything lost there.
  The site's list fetch no longer saves a whole stale copy of the settings (it could undo a change made at the same
  moment).
* **Renamed PCs and new addresses are followed.** When Windows reports a new computer name (agent 1.9.0), the hub
  renames the machine on the list. When a machine stops answering, the hub looks for it at a new address: the
  Proxmox VM's addresses, its network card in the router's ARP table, or the job channel. Every change is logged on
  the Site setup card.
* **Proxmox host script 6 updates itself.** Paste it once more (Customer > Containers and VMs shows it); after that
  the hub sends newer versions itself, checked by checksum and `bash -n` before they replace the old one.
* Agent 1.9.0: the nightly inventory reports the computer's own name (`monitoring_computer_info`).

## Hub 2.68.0 (16 Dec 2026)

Found by replaying the real hub's test snapshot.

* **The hub now says when it stops checking a machine.** A switched-off machine still shows as down, but one that
  drops off its site's list of machines to check used to vanish from Overview, Machines and every count without a
  word. At home, every VM the hub had added (SQL-APP, OFFICE-PC1 and others) stopped being checked at 03:29 on 16 Dec and
  nothing said so. Overview and Machines now list such machines (anything checked in the last 7 days that isn't
  now), with why when the hub can tell: no longer on the hub's list, or on it but the site hasn't fetched the list
  lately. Their machine page explains it instead of "isn't reporting", and the health test fails on it.
  Machines whose agent you uninstalled, or that discovery ignores, aren't listed.
* **An old extra scrape job no longer doubles a PC** in Installed programs, Power use and Documentation (at home,
  "10.0.80.2" next to OWNER-DT). Those lists now use only the Windows agent's own job.

## Hub 2.67.0 (16 Dec 2026)

Diagnosing problems that are bigger than one PC: the network, an office, the phones. INSTALL-GUIDE Part AT.

* **Incidents.** Alerts that start together at one office (three or more, on two or more machines) become one
  incident: one email naming the likely cause, one push, one Zammad ticket, and a timeline page (alerts, internet / VPN
  / phone-system tests, router WAN ports and restarts, switches, what TITT did, new and moved devices, error log lines).
  Each new alert waits 60 seconds to be grouped (`INCIDENT_HOLD_S`, 0 = off); one that clears within it isn't emailed.
* **Held-back alerts.** A machine behind something that is already down (the VPN to its office, its switch, its
  Hyper-V or Proxmox host) doesn't get its own email; it's listed in the incident, and emailed later only if it's still
  down once the parent is fixed.
* **Network map** (Customer > Network): router, switches, every port with speed, errors and what's plugged in, from
  the routers' ARP tables and the switches' forwarding and LLDP tables. Hints for 100 Mb/s cables, port errors,
  ports that keep dropping and unmanaged switches. A PC's Health tab says where it's plugged in. New site kit:
  `network/switches` (install-switches.sh, add-switch.sh). Alerts SwitchUnreachable, SwitchPortFlapping, SwitchPortErrors.
* **Phone system checks:** `network/add-voip.sh` pings the phone system's server from each office; Overview shows delay,
  jitter and loss, with alerts PhoneSystemUnreachable and PhoneCallQualityPoor. Phones are named on the network map.
* **Test the network from this PC** (Machine > Health): Wi-Fi or cable, router, internet, path, MTU, DNS, domain
  controllers and speed to the hub, in about a minute, with a plain-English verdict.

Checked: the site map against the real snmp_exporter and Prometheus with two simulated switches (snmpsim); the network
test through the real agent (PowerShell 7 here; Windows PowerShell 5.1 in the Windows CI); incidents through the real
alert path; the new rules with promtool unit tests. Not checked: real switches, a real incident at BWL, real Wi-Fi.

## Hub 2.66.0 / app 1.5.0 (16 Dec 2026)

Testing with your real data, automatically.

* **Settings > Hub health > Record a test snapshot.** Renders every page and the phone app's screens once (like the
  health test: read-only, no customer machines contacted) and saves what the hub read from Prometheus,
  Alertmanager and Loki into one file you can download. Tick "Anonymise" to swap customer, machine and user names
  and IP addresses for made-up ones. No passwords, keys or settings are in it. The hub keeps the last 5.
* **The demo hub replays a snapshot:** `SNAPSHOT=file python3 tools/guide-screenshots/rig.py` shows your real
  machines, alerts and numbers, with times moved forward to now. A test (`step3/tests/test_snapshot.py`) checks a
  replay draws the same pages and app answers as the original.
* **The Android app is now tested in an emulator** (GitHub workflow `app-tour`): it signs in to the demo hub and to
  every snapshot in `tools/guide-screenshots/snapshots/`, opens Today, Alerts, Machines, several machines and their
  hub pages, More, Overview, Settings and each customer, in light and dark mode. It fails on a crash, a screen that
  can't load, an alert count that differs from the hub, or a machine missing from the list. Screenshots of every
  screen are kept with the run.
* Snapshots stay in the private repository: `tools/public-check.sh` fails while one is there.

## Hub 2.65.0 / agent 1.8.2 / app 1.4.1 (16 Dec 2026)

A fresh review, partly on the real hub, and the four things it found that needed building.

* **Proxmox and Linux hosts have a machine page.** They were only cards on Overview: not in Machines, not found by the
  search, and their log lines only in Grafana. Now each has a Health tab (CPU, memory, swap, uptime and "restart
  needed", updates waiting, temperature, every file system) and a Logs tab. Overview's host cards link to it.
* **Fix it tab: "Suggested for this machine" first.** The fixes for its open alerts and the ones that apply to it are
  at the top; every group (Disk, Services, Network...) is folded, with the names of its fixes on the fold, so the tab
  is a short list instead of 30 fixes long (6,000 pixels on a phone). Links to a fix (#restart) open its group.
* **Logs tab hides harmless Windows events** (DCOM 10016, .NET Runtime 1022, Firewall 2042, Kernel-EventTracing 2),
  with a count and a "Show them" link. They're also left out of the AI's view, alert emails and "did the fix work?".
* **NewServiceInstalled** no longer fires for services that Windows, Defender (MpKslDrv comes back with every
  definition update, at night), Edge, Office, OneDrive, Google and Sophos reinstall on their own updates (agent 1.8.2).
  The alert now names the service and its program.
* **Phone tables** (hub 2.61.2, PR 60, which was never merged): tables show each row as a small card on phones
  instead of squashing columns to one letter.

Fixes:

* **Today > What TITT did by itself** listed 36 lines of "Update the monitoring agent now" for one day. Two thirds of
  them weren't updates at all but the hub's own check of the log afterwards. Now the same action on many machines in
  the same 10 minutes is one line ("12 machines" with their names), and the hub's check of a fix only shows when the
  fix didn't help ("didn't help"). The app's Today card shows the same lines and is called the same.
* **"Did the fix work?"** called a fine agent update on RIVERSIDE-DT01 "failed" because unrelated Windows errors (.NET
  Runtime 1022, DCOM 10016) carried on afterwards, and it added that to the Zammad ticket. It now only checks fixes that
  repair something (restart a service, repair Windows Update, DNS, time, print queue, system files, drivers...), not
  checks, set-ups, clean-ups, agent updates or clearing the event logs (which would always look like a success).
* **Health test** failed "home: machines reporting, 0 of 1 Windows machines online" when that PC was switched off on
  purpose. A machine marked "switched off on purpose" being off is now fine there, and the set-up checklist says
  "switched off" next to it under Agents up to date.
* **Today > What broke** now uses the same "since when" as Overview, the machine page and the app. A laptop alert that
  Overview showed as "15m ago" (it came back after the laptop was off for hours) was counted under "older problems".
* **Logs tab:** long Windows events (SceCli 1202 is 1,500 characters of help text) filled the screen. The first line
  shows in full and the rest folds under "more".
* **Disk space:** an Outlook mailbox cache not opened for 2 months says so ("Not opened for 85 days, so jsmith may not
  use this PC any more"), for profiles where Windows doesn't say when they last signed in. The scan's Used and Free are
  labelled "when scanned", as they differ from the live drive bar above.
* **Container updates:** a just-started install isn't recorded as finished if Proxmox hasn't shown the job as running
  yet (the host's own updates already waited for this).
* Fix it: "Switch off the DellSupportAssistRemedationService.exe service" is now "Switch off the service that runs ...".
* **Hardware wear** on Dell servers showed "0% worn" for each PERC RAID virtual disk. Windows can't see the drives behind
  a RAID controller, so it now says "not visible: check them in iDRAC".
* **Container updates:** a container install that failed because dpkg was killed (Google Chrome in flaresolverr on 14 Dec)
  is now recognised as "ran out of memory", with the advice to give the container more memory for the update.
* Customer > Agents > Job channel spelled BWLDC-2k25 as BWLDC-2K25.

## Hub 2.64.0 / agent 1.8.1 (16 Dec 2026)

**One disk verdict everywhere.** BWL-DT01's page said **healthy** while its Disk health check said **REPLACE THE
DISK**. The check had its own rules: 20 "I/O retried" events (disk event 153) in 30 days meant "replace", even with
the disk healthy, SMART OK, 0% wear and no errors for three weeks. Event 153 means Windows retried a read or write and
it then worked, so nothing was lost. Now the check, the Health tab and the alerts use the same rules
(`disk_health.verdict`), and a test checks they agree.

* **Replace the disk** (critical alert): Windows says the disk isn't healthy, SMART predicts failure, uncorrectable
  read/write errors, 90%+ worn, any bad block (event 7) in 30 days, or 20+ controller/paging errors (events 11/51) in 30
  days. New alerts **DiskBadBlocks**, **DiskIOErrors**, **DiskUncorrectedErrors**. **SSDWornOut** is now critical.
* **Repair the file system** (warning): NTFS errors in the last 7 days, or the check's volume scan finds errors. New
  alert **FileSystemErrors**.
* **Keep an eye on it** (warning): retries or errors (events 11/51/153) in the last 7 days, 75%+ worn, or a disk at
  70C or more (was 60C, which is normal for an NVMe SSD under load). New alerts **DiskIORetries**, **SSDWearHigh**,
  **DiskRunsHot**. They clear after 7 quiet days.
* **Healthy**: older retries are shown as a note ("44 retries, last 23 Nov, none in the last 7 days"), not a verdict.
* **Health tab > Disk health** card shows the verdict, worded like the check, whenever there's something to say.
* **Suggests updating the storage driver** whenever the disk logged retries or errors in 30 days, even when the verdict
  is healthy. Retries like these usually come from the storage driver (Intel RST/VMD on RAID-mode PCs) or the disk's
  firmware. The check names the driver, its maker, version and date, and the Disk health card has an **Update driver**
  button for it (the existing fix: finds a newer driver for that exact device on Microsoft Update). Where the driver is
  Windows' own (stornvme/storahci), it says to update the disk's firmware with the PC maker's tool instead.
* **Disk health check** output: the hub writes the verdict from the facts the script collects, then "Worth knowing",
  "What to do" and the details as before. It now reads disk events even where an Intel RST provider isn't installed.
* **Agent 1.8.1**: Write-Events sends disk event counts per event ID for 30 and 7 days, and NTFS errors for 7 days, and the
  storage controller's driver (name, file, maker, version, date) when the disk has logged retries or errors.
  Until a machine has 1.8.1, the old **DiskOrFilesystemErrors** alert still covers it, now as a warning.

## Hub 2.63.0 / TITT for Android 1.4.0 (16 Dec 2026)

**The phone and TV app catch up with hub 2.57 to 2.62.**

* **Machine > Performance, native in the app.** Graphs for CPU, memory, disk speed, disk busy, network and CPU
  temperature over 1 hour to 30 days, with the latest, average and highest, restarts as dotted lines and the peak
  shaded behind CPU and memory. Tap a graph to read every graph at that moment. **Live** samples the machine every
  second for up to 5 minutes, with the busiest programs updating as you watch. Saved recordings open from the list.
  New hub API: `GET /api/v1/perf`, `POST /api/v1/perf/live` (same data as the web page).
* **Disk space** shows its treemap in the app (tap a box to go into it), the colour key, the drives' usage bars, and
  reloads by itself while a scan runs.
* The machine screen links to the new tabs: **Performance**, **Disk space** and **Logs**.
* **Open Grafana** (Logs and dashboards) opens in the phone's browser, where the hub signs you in.
* Everything else from 2.57 to 2.62 already works in the app, because it draws the hub's own pages: job channel and
  agent approvals, Outlook cache clean-up, Proxmox container queue and host updates, the Logs tab and the Logs and
  dashboards card.

## Hub 2.62.0 / agent 1.8.0 (16 Dec 2026)

**Logs and dashboards (Grafana + Loki), optional, switched on from the hub.** Settings > Hub upkeep has a new card,
**Logs and dashboards**. Its **Turn on** button installs Grafana and Loki on the hub itself from Grafana's signed apt
repository, writes their settings, starts them and checks they answer, in 2 to 5 minutes. This works the same on a
Proxmox container, a VM and Docker. INSTALL-GUIDE Part AS.

* **Grafana at /grafana/, behind the hub's sign-in.** Grafana listens on 127.0.0.1 only, and the hub signs you in as
  your hub user (auth proxy), so there's no second password. Changes must come from the hub's own pages. Prometheus
  and Loki are already connected.
* **Six TITT dashboards**, built from the hub's own metric names: Fleet, Windows machine, Linux and Proxmox (with
  guests), Internet and network, UPS and power, and Logs (search every machine).
* **Machine > Logs tab:** the machine's log lines with a time, level and text filter, plus Open in Grafana.
* **Linux, Proxmox hosts and site boxes** send their journal's warnings and errors, sign-in failures and Proxmox backup
  messages with a one-line install from the card (`titt-logs` service, Python only). It sends over HTTPS with the hub's
  certificate pinned, through the site box's agent relay. It picks up where it stopped, so nothing is lost while the
  hub is out of reach.
* **The hub stamps every line** with its customer (from the log token) and machine. A site can't post as another
  customer. There's a daily cap per customer (300 MB by default), long lines are cut, and old lines are refused.
* Self-check: emails you if Loki or Grafana stops (only when they're on). Update and Turn off buttons are on the card.
* **Alert emails use the logs.** A new "In its log just before" part lists the machine's 5 most telling lines from the
  30 minutes before the alert, grouped with counts and linked to its Logs tab. The AI advice also gets those lines
  (recent_log_lines), so it can name the real cause, for example "Service Control Manager 7031".
* **Ask uses them too.** For a machine you ask about, it gets that machine's last 24 hours of warnings and errors.
* **What goes to the AI is cleaned first.** E-mail, IP and MAC addresses, user and account names, domain\user, SIDs,
  GUIDs, home folders, and anything that looks like a password, key or token are replaced. Sign-in events go as counts
  only. A setting on the card ("Log lines in ... AI") can keep logs out of AI completely.
* **Did the fix work?** 30 to 90 minutes after a Fix it or auto-heal, the hub compares the machine's most frequent
  errors from the hour before with the time since. It writes "Errors stopped" or "Still in its log" to the Activity
  tab, and as a note on the machine's open Zammad ticket.
* **Nine log alerts**, checked every minute by Loki's ruler. They arrive like any other alert (email with AI advice,
  Zammad, Ignore). You can untick any of them on the card:
  * a failed sign-in burst on Windows, and SSH failures on Linux
  * a service crash loop
  * disk or controller errors on Windows and on Linux
  * a backup job error
  * a Defender detection
  * the Security log cleared
  * someone added to an admin group
* **What changed reads the stored logs.** Agent 1.8.0 also sends the information-level "change" events: installs,
  drivers, new services, restarts, Windows updates and scheduled tasks. Machine > Health > What changed then answers
  at once, even for a PC that's switched off. "Ask the PC instead" still asks the PC, which also lists programs run
  for the first time. With older agents, it asks the PC as before.
* **Agent 1.8.0: Windows event logs.** When the hub keeps logs, the job agent (TITT-Agent.ps1) sends new lines every
  minute over the job channel (POST /agent/v1/logs, pinned HTTPS). It sends errors and warnings from System and
  Application; failed sign-ins, lockouts, accounts made or removed, admin-group changes, a cleared Security log and
  audit policy changes from Security; and Microsoft Defender detections. Nothing else leaves the PC. It remembers the
  last record sent from each log (events.json), so nothing is sent twice and nothing is lost while the hub is away.
  The first time, it sends the last hour only. While logs are off on the hub, it asks again every 30 minutes. The hub
  files the lines under the agent's own customer and computer from its enrolment, never what the PC says.
* Checked against the real Loki: all nine log alerts' queries are valid, and a Defender line made Loki's ruler send
  LogDefenderThreat for the right customer and machine to Alertmanager.
* Tested against the real Loki 3.7.11 and Grafana 13.4.0. The test covers the hub's settings, all six dashboards
  loading, a Loki query through Grafana through the hub, the pinned sender and the Docker-style service manager. Not
  yet tried: the apt install itself on a real hub.

## Hub 2.61.1 (16 Dec 2026)

**Fix: Machine > Performance "Busiest programs" failed on real hubs** (health test: "busiest programs query failed:
422"). The memory query picked two metric names with one regex inside `max_over_time`, and Prometheus refuses that when
a machine reports both (windows_exporter sends working-set and private bytes). Each name now has its own selector,
joined with `or`; CPU and memory are queried separately so one can't hide the other. Checked against a real Prometheus
3.1 with both metrics (the old query gave the same 422). test_perf.py now fails any query that picks metrics by a
name regex.

## Hub 2.61.0 (16 Dec 2026)

**Updates for the Proxmox host itself, next to its containers.** Under the "Containers and VMs on <host>" table, a new
"<host> itself" line shows the host's own waiting updates (security counted, a **new kernel** badge) and an **Install
host updates** button. Details: INSTALL-GUIDE Part AL, step 6. Needs host script 5: paste the setup lines on the host
again when the card asks.

* Installs with `apt full-upgrade`, as Proxmox recommends, keeping changed config files, as the systemd job
  `titt-host-upgrade` on the host, so it carries on if the hub (often a container on that host) loses contact.
* **Never restarts the host.** When the running kernel is older than the newest installed (or the pinned one), the card
  says **restart needed** and that restarting stops every container and VM on it, the hub included if it runs there.
* One job at a time: host and container installs queue behind each other and start on their own.
* Refuses an upgrade that would remove Proxmox packages (proxmox-ve, pve-*, qemu-server), which usually means wrong
  package sources. A 401 from the enterprise repository is explained (switch to No-Subscription).
* Checked every 6 hours with the containers, or **Check now**. The phone app gets the same buttons.
* `step3/tests/test_pve_updates.py` now also runs the real host script against stand-in pct, apt-get and systemctl.

## Hub 2.60.2 (16 Dec 2026)

**Proxmox container updates: queue the others while one installs.** Before, starting an install in one container
took the Install buttons away from the rest until it finished. Now they stay, labelled **Queue**, and the footer offers
**Queue the rest**. Queued containers show "queued" (with *Take out of queue*) and start on their own, one at a time,
as soon as the running install finishes. Nothing to paste on the Proxmox host; the queue is kept by the hub.

* If the host was already busy with an install the hub didn't start, Install now queues instead of saying "try again".
* *Last install* lists every container from the running install and its queue together.
* The phone app shows the same Queue and Take out of queue buttons (it draws the web page's own forms).
* The watchers job (every 15 minutes) also starts a waiting queue, so it carries on with nobody on the page.
* New test: `step3/tests/test_pve_updates.py` (in CI), with a made-up Proxmox host.

## Hub 2.60.1 (16 Dec 2026)

This release also brings 2.60.0 (the Performance tab, below), which wasn't published on its own.

**Clear the Outlook caches of people who no longer use a PC.** On a shared PC, the Outlook mailbox caches (.ost) of
people who've left or moved desks can take many GB.

* **Disk space > What you can do** adds them up: "Outlook caches of people who haven't signed in for 30 days" (names,
  sizes, days away) with a **Clear** button.
* **Fix it > Disk** has the same fix with a choice of 30, 60, 90 or 180 days.
* Only .ost files (a copy of mail kept on the mail server; Outlook downloads it again if they come back). Never .pst
  archives, anyone signed in now, a profile whose last sign-in is unknown, or a file that's open. The result lists who was
  cleared and who was left alone, and why.
* "Last signed in" now comes from the profile service's own load/unload times (Windows 10 and later), not only the
  profile's last-used time, which other software also touches. The scan uses the same times.
## Hub 2.60.0 (16 Dec 2026)

**Machine > Performance: live resource graphs, and recordings you can keep.** A new tab on every Windows machine, like
Task Manager's Performance tab. Details: INSTALL-GUIDE Part AR. No agent update needed.

* **Graphs** for CPU, memory, disk speed, disk busy, network and CPU temperature over 1 hour to 30 days, from the hub's
  history (so it works for every machine, job channel or not). Latest, average and highest on each. From 24 hours up,
  the highest value in each step is shaded behind CPU and memory so short spikes aren't averaged away.
* **Hover** reads every graph at the same moment; **click** pins it and offers *Look back at what was busy then*.
  Restarts are marked. **Busiest programs** over the period (CPU and memory).
* **Live mode** samples the machine every second over the job channel (or WinRM), with the busiest programs updating
  as you watch. It pauses when the tab is hidden and stops after 5 minutes.
* **Save** keeps a recording (every point, restarts and busiest programs) with a name and note, in hub.db, so it
  outlives Prometheus' retention. Open it later, **Compare with now** (today's graphs dashed over it), or download
  **CSV**. Download CSV also works for the graphs on screen without saving.
* New: `perf.py`, `web_perf.py`, `/perf-data`, `/perf-live`, `/perf-save`, `/perf-delete`, `/perf-rec.csv`;
  `step3/tests/test_perf.py` (in CI; it runs the live sampler in PowerShell with stand-in counters). The screenshot rig
  (`tools/guide-screenshots`) has made-up graphs and live samples.
* Not yet tried on a real Windows PC: the live sampler (Get-Counter) has only run with stand-in counters.

## Hub 2.59.1 (16 Dec 2026)

**Job channel: "Set it up on the online ones" now says what went wrong.** Before, a machine that couldn't join just never
appeared, and the activity log could even say "done", because a failed join didn't pass its error back.
* Each PC first checks it can reach the hub's address. If it can't, the reason is plain: at a site on the VPN, the site's
  box needs the relay (agent-relay.sh). Sites set up before 2.58.0 don't have it.
* Under the button, Customer > Agents > Job channel lists the machines that didn't set up at the last try and why (no
  admin account, can't reach the hub, offline...). When the hub can't be reached, it shows the lines to paste on the
  site's box to add the relay.

## Hub 2.59.0 (16 Dec 2026)

**Machine > Disk space: what's filling a drive, WinDirStat-style.** A new tab on every Windows machine. Details: INSTALL-GUIDE Part AQ.

* **Scan** lists every folder and file on a drive without changing anything. It runs on the machine as a low-priority
  SYSTEM task (DiskScan.ps1), so a big file server can take as long as it needs; the hub checks back and keeps the
  result. It doesn't follow junctions or count OneDrive online-only files. No agent update needed.
* **A low disk space alert scans the drive by itself** (at most every 6 hours per drive), and the alert's links, email
  and Overview card get "See what's using the space".
* **The tab shows:** a treemap coloured by kind of file (click a box to go into it), the folder list with sizes, the 25
  biggest files (VM disks named after their VM), space by kind of file, and **what grew since the last scan**.
* **What you can do:** plain advice for the usual space hogs (hibernation file, Recycle Bins, Windows.old, update
  downloads and temp files, Hyper-V checkpoints, shadow copies, big SQL logs, old backups, Outlook files, Downloads,
  old profiles, crash dumps). Three new fixes with buttons: **Empty the Recycle Bins** (only items deleted more than 7
  days ago), **Remove Windows.old** (not in the first 10 days after an upgrade) and **Turn off hibernation** (not on
  laptops). Personal files are only pointed out.
* Tests: step3/tests/test_diskspace.py runs the real scanner (pwsh) on a made-up drive.

## Hub 2.58.0 / agent 1.7.0 (16 Dec 2026)

**The job channel: PCs fetch their work from the hub, so the hub needs no passwords and no way in.** Until now the hub
ran every fix, update and check by signing in to each PC over WinRM with an admin password it kept, using NTLM, which
Microsoft is phasing out. Now each PC's agent asks the hub for work over HTTPS, the way commercial remote-management
tools work. Details and security notes: docs/job-channel.md. Set-up: INSTALL-GUIDE Part AP.

* **Every fix works unchanged.** The hub sends the same PowerShell it used to run over WinRM. A job starts within about a
  second (the agent's question waits at the hub until there's work).
* **Safe by design.** The agent only talks to the real hub (its certificate is pinned), only runs jobs signed with the
  hub's own key and meant for that computer, never runs a job twice, and stops a job that runs too long. New agents
  wait for your approval. Each agent can be revoked.
* **Customer > Agents > Job channel:** who is online, approve/revoke, set it up on all online machines in one click, the
  line to run on a PC by hand, and how the hub runs things for that customer: *auto* (the job channel when the agent
  is online, else WinRM), *job channel only* (no WinRM, no passwords; a button closes the hub's WinRM way in on every
  PC, and the start-up policy won't open it again), or *WinRM only*.
* **Sites behind the VPN:** `site/agent-relay.sh` on the site's box passes the PCs' connections to the hub unchanged.
  New sites get it from Add a customer.
* **Agent 1.7.0:** TITT-Agent.ps1 (task "TITT job agent"). `Install-Monitoring.ps1` takes `-HubUrl -HubPin -Customer
  -EnrollToken` once, and keeps the job agent up to date after that. Uninstall removes it too.
* Tested end to end: the real hub over HTTPS with the real agent (23 checks, including a forged job, a job for another
  PC, a replayed job, a wrong certificate and a revoked agent), on Linux and on a real Windows machine in both Windows
  PowerShell 5.1 and PowerShell 7.
* **Windows checks in CI (windows-checks):** every pull request now also runs on a throw-away Windows machine. All agent
  scripts must parse in Windows PowerShell 5.1, the job channel test runs there, and `Install-Monitoring.ps1` is
  installed for real and checked: windows_exporter running, firewall rules, the SYSTEM tasks finishing cleanly, every
  textfile accepted, and "close WinRM" staying closed when the start-up policy runs the install again.

## Hub 2.57.0 (16 Dec 2026)

Changes under the hood that make the hub sturdier and easier to change. Pages look the same, apart from one new card.

* **New: Settings > Hub upkeep > Off-hub safety.** Two things that protect you if the hub's own Proxmox host dies:
  * *Outside watch:* paste a free healthchecks.io ping address. The self-check pings it every 5 minutes, and
    healthchecks.io emails you when the pings stop. Before, this was only possible by editing config.env.
  * *Backup copy on another machine:* type a second Proxmox host, a NAS with SSH or any Linux box and a folder, and
    paste the lines the page shows into that machine's shell. Each night's backup is then sent there over SSH. The
    hub's key can only save backups into that one folder (newest 30 kept) and can't run anything else. This works
    in an unprivileged container, which can't mount a NAS share for BACKUP_COPY_DIR.
  * The set-up checklist has two new to-dos for them.
* **Settings are now kept in one database (STATE_DIR/hub.db, SQLite).** The hub used to keep about 40 small JSON files
  and three logs. Two saves at the same moment could lose one of them, and a crash at the wrong moment could leave
  a log line half-written, which stopped the alert history pages working. Now every save is all-or-nothing, changes
  made at the same time by the page and a scheduled job both stick, and alert history is read by time instead of
  reading the whole log. The first time the new version runs, it copies the old files in by itself. The old files
  are left where they were and no longer used (if you ever go back to 2.56, it finds your settings as they were at
  the upgrade). The nightly backup includes a consistent copy of the database. Settings > Hub health > Run health
  test checks the database.
* **Safer writes for the files that stay files** (status files written by the root jobs, remote.json): each save
  writes a new file and swaps it in, so a power cut leaves the old or the new file, never an empty one.
* **The web page's code is split by page.** The 4,400-line investigate_web.py is now web_core, web_overview,
  web_today, web_machine, web_customer, web_actions, web_settings and web_handler. Nothing on screen changes.
* **Tidy-up:** the 14 systemd unit files that 2.23.0 replaced with monitoring-hub are no longer shipped, and the
  upgrade deletes the old copies. The guides' leftover `systemctl restart alert-assistant investigate-web` commands
  now say `systemctl restart monitoring-hub`. step3/INSTALL-GUIDE.md and step3/CHANGELOG.md are gone from the
  repository (the release still puts both in the bundle).

**To install:** Settings > Hub upkeep > Update now (or upload hub-2.57.0.tar.gz). Then set up Off-hub safety.

## Hub 2.56.4 / app 1.3.0 (15 Dec 2026)

A design pass over every page (Today, Overview, Machines, each machine tab, each Customer tab, Ask and Settings),
checked on a computer, a phone and in dark mode. Nothing about what the hub does has changed.

* **Status colours are readable and match the emails.** Green, amber and red text (badges such as "warning" and
  "healthy", and the big numbers on the summary tiles) used the bright status colours, which were hard to read on
  their pale backgrounds. They now use the same darker shades the alert emails already use. Dark mode is unchanged.
* **One button style.** Buttons and button-style links were three different heights and two different greys. They
  are now one size, and every "Save" is the dark main button (some were grey). The red buttons (Restart, Uninstall)
  are a slightly deeper red so the white text is easier to read.
* **"off" looks off.** Optional things that are switched off (Phone alerts, Zammad, a patch night, a machine
  switched off on purpose) showed a teal badge that looked like "on". They are grey now. Things you should switch on
  (Email, two-factor, HTTPS) stay amber.
* **Card titles match.** The cards on a machine's Fix it tab, Customer > Documentation and Settings > Technical
  queries had smaller titles in a different font from every other card.
* **Customer names, not short codes.** Overview's alert list, the "Open ..." link on each customer tile and the
  Machines page headings showed "bwl" or "home" instead of the customer's name.
* **Ask:** the example questions named BWL machines on every hub. They now use your own customers and machines.
* **TITT for Android 1.3.0: Overview machine cards redone.** CPU, Memory, Pagefile and Disk used to be listed
  one word per line. They now show as bars, with the figure next to each one, as on the web page. The machine's name is
  the card title (tap the card to open it), with its status badge beside it. The tags (site, updates, uptime ...)
  are rounded badges that wrap neatly. Remote / Live check / Fix it / Activity are smaller buttons, so they fit on one
  line. The hub sends the new layout, so update the hub as well as the app (older apps leave the bars out).
* **"Switched off on purpose" for PCs and laptops, one tap away.** Until now it was only on a machine's own page.
  Each PC and laptop card on Overview now has a grey "off on purpose?" badge, or "switched off on purpose" once
  it's set. An offline machine's "offline" badge does the same. Tapping it opens just that setting. The app gets the
  badge on its Overview cards, and a "Switched off on purpose" row under "More on this machine" on the machine screen.
* **App colours in dark mode.** Badges and status colours were the light-mode ones in dark mode: pale boxes with
  dark text. Every status colour (badges, tiles, notices, errors, Today's numbers, the TV dashboard) now uses the
  matching dark-mode shade, the same rule as the web pages.
* **Small fixes:** a machine's Power use card no longer shows empty brackets when the reading method isn't known;
  the Power tile no longer sits alone on a second row; "Open / Fix / Ignore" links under an alert no longer break
  mid-word on a phone; "PC / laptop" on the Machines page stays on one line; the Email and Zammad settings forms
  have the same label spacing as the other forms.

## Hub 2.56.3 (15 Dec 2026)

* **Machines not monitored yet: computers with the same address are flagged, not all called "switched on".** At BWL
  BWL-LT01, BWL-DT02, BWL-TBL01 and BWL-LT02 all showed 192.168.60.201 and "remote management works", because
  their DNS records still hold an old VPN dial-in address that each had in turn. The hub probed that one address
  once for all of them. Now, when DNS gives several AD computers the same address, each row says so ("same address
  as ..."), explains the records are out of date, and the "Not monitored" email says the same.
  Deploy agent is still offered: it checks the computer's name first, so it installs only on the one really there
  and otherwise says who is. Automatic deploy skips these rows. DNS scavenging on the DCs clears old records.

## Hub 2.56.2 (15 Dec 2026)

* **Group Policies made by the hub (Wi-Fi laptop policy, onboarding's agent policy) now work from any domain
  controller.** New-GPO makes a policy on the PDC emulator, but the rest of the script read it back from the DC it
  ran on, which doesn't have it until replication: "Directory object not found" at BWL, and a stray SYSVOL folder.
  Every step now talks to the PDC emulator (its AD object, its SYSVOL share, links), and the script stops with a
  clear message if the policy's folder isn't there yet instead of making one.

## Hub 2.56.1 (15 Dec 2026)

* **Wi-Fi laptop policy when the hub's account isn't a DC admin.** At BWL, Set up Wi-Fi laptop policy stopped with
  "Access is denied": making a Group Policy needs admin rights on a domain controller, which the hub's account
  rightly doesn't have. The card now has **Download setup script**: the same setup as a .ps1, filled in with the
  customer's share path, to run once on a DC as a Domain Admin. The error now says so too.
* **The Wi-Fi laptop policy never touches servers.** Its scheduled task now has item-level targeting "desktop
  Windows only" (WMI ProductType = 1), so servers and domain controllers never get the task even though they're in
  a linked OU, and the task's script also stops on anything that isn't desktop Windows. Press Set up again (or rerun
  the script) to update a policy made with 2.56.0.
* **The card notices the policy however it was made.** The daily scan (and Scan now) checks Group Policy for
  "Monitoring agent (Wi-Fi laptops)" and shows it as on (or off, if someone deleted it).

## Hub 2.56.0 (15 Dec 2026)

* **Wi-Fi laptops get the agent.** The "Monitoring agent" startup policy runs before Windows joins Wi-Fi, so a
  laptop that's only on Wi-Fi never got the agent, and without the agent's firewall rule the hub couldn't push it
  either (JDOE-LT at Riverside). Customer > Agents > Machines not monitored yet has a new **Set up Wi-Fi laptop
  policy** button (approve first). It makes a second Group Policy, "Monitoring agent (Wi-Fi laptops)", on a domain
  controller, linked wherever "Monitoring agent" is linked. Its scheduled task runs as SYSTEM 5 minutes after anyone
  signs in and once a day at 12:00, only with a network, and installs the agent from the share only if it's missing
  (and the hub didn't uninstall it). **Remove** deletes the policy again. New customers set up with one-click
  onboarding get it automatically. See INSTALL-GUIDE Part AO.
* **"Switched on but ignoring the hub" instead of "not switched on".** A domain PC that the router has seen in the
  last 2 hours, but that answers nothing, is no longer listed as switched off. It now says it's on, that the agent
  and its firewall rule are missing, and points at the Wi-Fi fix. These also get a "Not monitored" email.
* **Add a machine by name or IP.** Customer > Agents > Machines not monitored yet has an "Add a machine" box for
  one the daily scan hasn't listed. The hub looks the name up in Active Directory and DNS (or takes the IP), checks
  what answers, then installs the agent straight away if it can (remote management on, in the domain). If it can't,
  it says why (switched off or blocking the hub, WinRM off, not in the domain) and gives the exact line to run on the
  machine as administrator. A Linux box already running node_exporter is added as it is. At a workgroup, type the IP.
* **Live check runs in the background, so a proxy can't time it out.** A 60-second watch plus the AI review took
  longer than Nginx Proxy Manager waits (60 s), which gave a 504 Gateway Time-out. The page now comes back at once
  with "Checking <machine>…" and a seconds counter, and the result fills in by itself when it's ready (the page asks
  /live-result every 3 seconds). You can leave and come back: the result is kept for 30 minutes, and refreshing the
  page shows it again instead of running a new check. "Run again" starts a fresh one.
* **Deploy agent no longer reports "Connection reset by peer" when it worked.** The installer restarts WinRM at
  the end, which drops the hub's connection. The hub now waits up to a minute for the agent to answer and counts
  that as done.

## Hub 2.55.2 (15 Dec 2026)

* **Customer > All PCs > Installed programs now names the servers** a program is on, instead of "+1 server". PCs are
  listed first, then "Servers: ..." on a second line. Hover a row to see every machine. The filter box also matches
  machine names, so typing a server's name shows everything installed on it.

## Hub 2.55.1 (15 Dec 2026)

* **Zammad: "Login has already been taken" fixed.** If a first try failed after the hub had made its customer user
  in Zammad (e.g. a 403 before the token had ticket.agent), the next try couldn't find that user through Zammad's
  search and tried to make it again. The hub now also looks in the organisation's members and, if Zammad says the
  login exists, in all users, and reuses it. The 403 message now says the token must be made again after the user
  gets the Agent role.

## Hub 2.55.0 (15 Dec 2026)

* **Mark any machine as switched off on purpose before it's ever off.** There's an "off on purpose?" tag on every
  Windows machine's page, a button on each Linux machine's Overview card, and one on every Proxmox container and VM
  row.
* **Hosts pass the setting to their containers and VMs, for both Proxmox and Hyper-V.** Marking a host marks
  everything on it. They show "follows host <name>" and can't be unmarked on their own while the host is marked; the
  host's reminder covers them. With the host unmarked, single containers and VMs can be marked. A Hyper-V host's Fix it
  tab lists its VMs, each with its own button.
* **"Stopped but set to start at boot" (Proxmox) and "VM is not running" (Hyper-V) no longer alert** for guests that
  are switched off on purpose.
* Replaces 2.52.3's "only while the host is off, plus 20 minutes": a guest of a marked host follows it all the time.
## Hub 2.54.0 (15 Dec 2026)

* **Zammad help desk tickets.** Settings > Hub upkeep > Zammad help desk (INSTALL-GUIDE Part AN). Critical alerts
  (warnings too, if you tick them) open one ticket per problem. Each customer is a Zammad organisation, and you pick
  which one. The ticket links to the machine's hub page and Live check, and the AI advice is added as an internal
  note. A repeat adds a note to the open ticket. When the alert clears, the hub adds "Fixed at <time>" with what fixed
  it (an auto-heal, a Fix it button and who pressed it, or "cleared by itself"). Then it closes the ticket, sets it to
  pending close, or only adds the note, as you choose.
  A problem back within a day re-opens its ticket. An alert that keeps coming and going closes after an hour clear.
  Info alerts, reminders, machines switched off on purpose and ignored alerts never make tickets. Ignoring an alert
  closes its ticket. Staff "Report a PC problem" opens a ticket with the Live check attached, filed under that member
  of staff when their Windows sign-in matches a Zammad user. The machine page shows a Tickets line. Alert emails show
  the ticket number. If Zammad is down, the hub retries every 15 minutes. New test: step3/tests/test_zammad.py
  (fake Zammad API).

## Hub 2.52.3 (15 Dec 2026)

* **A Proxmox host switched off on purpose covers its containers and VMs.** Mark it on its own card: Overview >
  Containers and VMs on <host> > "Is this host switched off on purpose?". The card says which containers and VMs
  that covers. A host that's off no longer disappears from the Overview: it shows grey if it's off on purpose, red
  ("not answering") if not. The monthly report doesn't count their off time as downtime. While it's off (and for 20 minutes after it comes back, so guests can start), its containers and VMs don't
  alert and show "host switched off" instead of red. "Can't read the Proxmox API" no longer alerts for a marked host,
  and the host can have its own "still off after N days" reminder. A guest still down 20 minutes after the host is
  back alerts as normal. Guests are matched by the Windows VM's computer name or the guest's name in Proxmox. The
  list of guests is kept on the hub, so it still works while the host is off.

## Hub 2.52.2 (15 Dec 2026)

* **Clearer error when the agent can't be installed in a Proxmox VM.** The message no longer includes PowerShell's
  progress records (the "#< CLIXML <Objs ..." text). It shows the ERROR line, plus a plain hint when the VM can't look
  up or reach GitHub (check the VM's network card and DNS server, then press "Install the agent" again).
* **A VM that's installing or waiting for its first data isn't offered again.** It no longer shows "no agent inside",
  isn't counted in "Windows VMs without the agent", and isn't in "Install the agent in N Windows VMs". If no data
  arrives within an hour, it's offered again.

## Hub 2.52.1 / app 1.2.8 (15 Dec 2026)

* **No Active Directory at home.** At a customer with no domain (a workgroup, like home):
  * The Customer page hides its Active Directory tab.
  * The security score's admin line no longer mentions "? domain admins".
  * The phone app's More > Customers list no longer says "AD" under the customer's name. The hub's /api/me now
    says whether each customer has a domain.

## Hub 2.52.0 (15 Dec 2026)

* **Machines that are switched off on purpose.** A new setting on each machine's **Fix it** tab: "Switched off on
  purpose". Use it for a spare PC, a server that's only used on weekdays, or a home PC that's turned off at night.
  For a marked machine:
  * Being off doesn't alert. MachineDown, WorkstationOfflineForDays and LinuxHostDown leave it out.
  * It shows a grey **switched off** badge instead of a red "offline". The Overview counts it as "+1 off" rather than
    a problem, and the monthly report doesn't count its off time as downtime.
  * A shutdown it didn't choose still alerts. Windows records a power loss, a held power button or a blue screen
    (events 41, 6008, 1001), and UnexpectedShutdownOrCrash fires when the machine next starts, marked or not.
  * Optional reminder: **SwitchedOffLongerThanUsual** fires if it stays off for more than 1, 3, 7 (the default), 14
    or 30 days, or never.
  Linux and Proxmox hosts have no machine page, so they are marked from **Settings > Ignored alerts > Switched off on
  purpose**, which also lists every marked machine. The setting reaches the alert rules through the hub's own
  /metrics (`monitoring_hub_switched_off_ok`). Removing the mark takes up to 15 minutes to reach the rules.
* **One click puts the agent in every Windows VM on a Proxmox host.** On **Overview > Containers and VMs on <host>**, a new
  button reads **Install the agent in N Windows VMs**. The host runs the install inside each VM through the QEMU guest
  agent, so it works for VMs with no domain account and with WinRM off (home). Each VM downloads the agent from the
  GitHub release, checks its checksum and runs the normal installer, allowing the site Prometheus in on port 9182. The
  hub then adds the VM to the site's machine list, and it appears within about 5 minutes. To use it:
  * Paste the host script again (script 4, under the table).
  * The VM must run the QEMU guest agent: install the virtio guest tools in it and tick Options > QEMU Guest Agent.
  * The VM must reach github.com.
  * Settings > Hub upkeep > Updates from GitHub must be set up.
  The first time, the button asks for the site Prometheus address and fills in its best guess.
* **New devices at home.** At a customer with no domain, the "Machines not monitored yet" card no longer says it
  checks Active Directory, and it hides "Deploy automatically", which needs a domain account. "Scan done: 0 not
  monitored" showed in red as if it had failed. It now reads "Scan done: nothing new to add." in the normal colour.
* The weekly report and Ask treat a switched-off-on-purpose machine as fine. The phone app API adds `off_on_purpose`
  to /machines and /machine.
* hub-checks now also runs `promtool check rules` and the rule unit tests (step3/tests/*.test.yml).

## Hub 2.51.1 (15 Dec 2026)

* **Installed programs: no more removed programs in the list.** The list merged the last 3 days of inventory, so a
  program that had been removed (or an old version after an upgrade) stayed listed, with an Uninstall button, for up to
  3 days. Uninstall then said "wasn't installed". The list now shows only what the machine's latest inventory says
  (offline machines keep their last one), and says when that inventory ran.
* **"Not installed" explains itself.** If the program isn't there any more, the result says so, names any programs on
  the machine with a similar name, and refreshes the machine's inventory so the list corrects itself in a few minutes.

## Hub 2.51.0 (15 Dec 2026)

* **Windows VMs on Proxmox.** The Proxmox card now marks which VMs run Windows (from each VM's OS type in Proxmox).
  A Windows VM that already reports to the hub links to its machine page. One that doesn't is tagged "no agent
  inside", and the card header counts them, so a Windows VM can't go unmonitored without you noticing. Matching uses
  the computer name from the QEMU guest agent if the VM runs it, otherwise the VM's name. This needs the updated host
  script: the card shows "update the script on the host" with the lines to paste (the same as setting up container
  updates). Hosts without container updates set up show no change.

## Hub 2.50.0 / agent 1.6.2 / app 1.2.7 (15 Dec 2026)

* **Swap on Proxmox and Linux host cards.** Each host with swap now has a Swap line under Memory on the Overview. It
  turns amber at 80% and red at 95%, the same as the HostSwapNearlyFull alert. Hover over it for GB used of total. A
  host without swap shows no Swap line.
* **Page file (Windows' swap) on Windows machines (agent 1.6.2).** The agent turns on windows_exporter's pagefile
  collector. Each machine card gets a Pagefile line. The machine page and the phone app add "page file N% full" under
  Memory used, and the memory tile turns amber when the page file is over 90% even if RAM looks fine. New alert
  WindowsPageFileNearlyFull (over 90% for 30 minutes, warning). Updating the agent reinstalls windows_exporter once on
  each machine to add the collector, and the line appears after that.

## Hub 2.49.1 (15 Dec 2026)

Final pass. New checks this time, with real tools rather than reading: every alert rule file through promtool
(and its linter), both Alertmanager configs through amtool, the 159 Prometheus queries the pages run and the 29 the
weekly report, patch nights and vulnerability check run against a real Prometheus 3.1, all 8 agent scripts and 61
PowerShell scripts inside the hub through the real PowerShell parser, metrics used by rules vs metrics the agent
writes, and every field the phone app reads vs what the hub sends. All passed. Two fixes:

* **Docker hubs: a second request within a minute waited a minute.** Saving an admin account, a phone VPN or the
  email settings twice in a row could say "the hub's helper didn't answer" on Docker, because the stand-in for
  systemd waited 60 s before running the helper again even for a new request. It now only waits when the same
  request is still there after a run, like systemd.
* **The AI's alert advice now knows when the problem really began**, not only when this firing began, so it doesn't
  say "started a minute ago" about something that has been blinking on and off for hours.

## Hub 2.49.0 / agent 1.6.1 (15 Dec 2026)

* **Email and phone alerts from the web page.** Settings > Hub upkeep > Email and phone alerts sets who gets alert
  emails, the Gmail sign-in and app password (or another mail server, port 587 or 465), the ntfy topic and which alert
  levels go to the phone. Saving signs in to the mail server first and refuses a wrong password, so a typo can't
  silently stop alert emails. It works straight away, with no restart, and also updates Alertmanager's backup email
  route. Send a test email / notification buttons. Passwords and the topic are never shown back. The set-up checklist
  and health test point here instead of config.env.
* **Blue-screen alert only counts real blue screens (agent 1.6.1).** The agent counted every System event 1001 as a
  blue screen, so the BlueScreen alert could fire with nothing on the Crashes card. Now only the "rebooted from a
  bugcheck" record (Microsoft-Windows-WER-SystemErrorReporting or BugCheck) counts, the same as the Crashes card.
  Update agents from Customer > Agents.
* **Monthly report availability counts missing data as downtime.** It used to average only the data that arrived, so a
  server that sent nothing for a day still showed 100%. Now every 5 minutes of the month counts, and the table says how
  many hours had no data (and since when a server added mid-month was monitored). If the whole site sent nothing, for
  example an internet outage, the report says so.

## Hub 2.48.0 (15 Dec 2026)

From a full review of the hub and agent for bugs and for what's hard to follow when setting it up:

* **New: Set-up checklist** (Settings > Hub health, top). One list of everything a hub needs (alert email, two-step
  sign-in, backups, GitHub updates, HTTPS, phone alerts, health test) and, per customer, machines reporting, admin
  accounts for fixes, agents up to date, automatic discovery of new PCs and patch nights. Each line is worked out from
  what the hub can see (a setting that's there, a backup that worked, a site that fetched its list, the version each
  agent reports), never from a tick box, and links to where to do it. Today shows "Set-up: N of M done. Next: ..."
  until the required steps are done.
* **INSTALL-GUIDE has a "Start here"** at the top: the six parts you need for a new hub, in order, instead of 38 parts
  in the order they were written. The copy inside the hub bundle was months old; it's the current guide now.
* The consistency test also checks that the checklist doesn't call anything done without evidence.

## Hub 2.47.3 (15 Dec 2026)

* **A second Proxmox host at one site.** The Proxmox kit kept one API token for the whole site, so running
  `install-pve-exporter.sh` for a second standalone host either reused the first host's token (the new host refused
  it) or replaced it (the first host went blank). Each further host now gets its own token, saved as its own entry in
  `/etc/prometheus/pve.yml`, and its target file says which one to use (`pve_module`). The first host is unchanged.
  The script also adds one rule to the site's existing "pve" job (`promcfg.py pve-multi`, backup and promtool check
  first), and warns if the host is in a cluster, where one host already shows every node. INSTALL-GUIDE Part T4b.
  Nothing changes on the hub itself: it already shows one "Containers and VMs" table, and one container-updates
  setup, per host.
## Hub 2.47.2 / TITT for Android 1.2.6 (15 Dec 2026)

Final pass (the app screens, alert pushes, Settings and the customer tabs):

* **Phone pushes for an alert that came back after a short blink** (a restart) read like a new problem. They now
  start "Not new, back after a short break", like the email.
* **The app said "Started fresh: alerts from before it are left out"** on a PC whose fresh start was over 30 days
  old, when nothing is left out any more. It now matches the web page and only says it within the 30 days.
* **The app's Alerts screen said "All clear" / "Everything is healthy"** with no alerts firing, even with PCs
  offline (an offline PC isn't an alert). It now says "None firing" and points to Machines.
* **Sophos times** (last seen, alert raised) were shown in UTC. They show UK time.
* **The "Find a machine" box at the top was squeezed until its text was cut off** on laptop-sized windows. It keeps
  its full width now; on narrower windows it moves to its own row under the menu.

## Hub 2.47.1 / TITT for Android 1.2.5 (15 Dec 2026)

A second pass, page by page through every number and label, after 2.47.0:

* **"Fixed by TITT" counted fixes that didn't fix anything.** Today, the app and the TV counted an automatic fix as
  fixed when its command ran without an error, even while its alert was still firing. A fix now counts only when its
  alert has cleared; one that ran but left the alert firing shows as "ran, alert still open".
* **Patch night said "all patched" when servers were skipped because they were offline.** It now says how many
  were skipped.
* **Bar colours didn't match the alerts.** A machine could show a red disk or CPU bar with a "healthy" badge, because
  the bars went amber at 80-85% and red at 95%, while the alerts fire at 90% (and 97% for critical disk). The bars
  on Overview, the PC page and the app now use the alert thresholds.
* **Update counts could disagree** between Overview and the PC page when Windows listed the same update twice. Each
  update counts once. The monthly report's "updates waiting" now uses the same rules as Overview.
* **Live check:** the disk-warnings line said "today" but counted the last 24 hours, or since the fresh start when
  there was one; it now says which. "Hasn't been restarted" now starts at 30 days, like the PC page's "Up for" tile
  (it was 14). "Nothing obviously wrong" now says it's about performance, so it doesn't contradict alerts above it.
* **Ignored alerts showed times in UTC** (on the page and in the app). They show UK time.
* **Weekly report** merged two alerts of one kind on one machine (two crashing apps, two full disks) into one.
* Crash card: "0 h ago" for a crash minutes old now says "12 min ago".

The consistency test also checks "Fixed by TITT" now.

## Hub 2.47.0 / TITT for Android 1.2.4 (15 Dec 2026)

An audit of every page, the app, the emails and the reports for the same kind of mistake as 2.46.5: the hub saying
something its own evidence doesn't back up. What was wrong, and is now fixed:

* **"How long ago" used the latest firing, not when the problem began.** A hub update, Prometheus restart or a missed
  reading clears an alert and fires it again with a new start time, so a disk that filled 3 days ago showed as
  "10m ago" on Overview, the PC page, Today, the app and Ask, and Today ranked it as brand new. The hub now joins
  firings that came back within an hour of clearing into one problem ("episode", from its own alert history) and
  shows when that began. Hover the time to see both.
* **Repeat counts counted restarts and re-sends.** "This is the 5th time in 30 days" (email), the Repeat problems
  card, Ask's 7-day history and the monthly report counted every new start time, and Ask counted every re-sent
  email, as another time. They all count problems (episodes) now, the same way.
* **Two alerts of the same kind on one PC were mixed up.** Two apps crashing on one PC: Today's "what broke" showed
  the older one as still open with the other one's summary, after a Start fresh too; "Ignore" on one ignored both;
  the app gave both the same id (one notification, and a possible crash of its alert list). The app, module and
  similar labels now keep them apart.
* **A machine's alerts were missed when the alert's machine name differed in letter case or port** (e.g. "pc2" vs
  "PC2"): the alert was in Active alerts, but the machine's card, the Machines list, its page and the app said
  healthy. All of them match machines the same way now.
* **Overview's card said "alert" where the Machines list said "critical"** for the same machine. Both say critical.
* **Times could be an hour out in summer.** Some pages, the repeat card, auto-heal, discovery, reports and the job
  scheduler used the server's clock zone, which is UTC on a typical container, while the rest used UK time. The hub
  now runs in UK time everywhere (set HUB_TZ in config.env to change it). **Note:** if your hub's clock zone was UTC,
  patch nights and scheduled reports will run at the UK time you set from next summer, an hour earlier than before.
* **Alert emails showed raw UTC times** ("Started 2026-12-15T00:23:07.117Z"). They show UK time, when the problem
  began, and say "Not a new problem" when an alert came back after a short blink.
* **"Up to date" without evidence:**
  * The PC page said "Updates waiting 0, up to date" for a PC that was offline or whose Windows Update hadn't
    checked in weeks. It now says it can't tell, and when it last checked.
  * The security score counted a PC as up to date when it was off (no current report) or its update check was
    failing, counted a PC twice if it was behind and waiting to restart, and counted silenced alerts the pages don't.
  * Proxmox container updates: a failed check reset "Updates checked just now", and containers still said "up to
    date" from the check before. It now says when the last good check was and marks old results.
  * Settings > Hub upkeep said "up to date" when GitHub couldn't be reached. It says "not sure".
* **The TV dashboard said "All clear" when it couldn't reach the hub**, from old data. It now says it can't reach
  the hub and how old the screen is. The app could also leave out some alert ages (a time with "+00:00").

**New: cross-page consistency test.** `step3/tests/test_consistency.py` feeds the same made-up data (a re-fired alert,
a Start fresh, two crashing apps on one PC, a lower-case machine name, re-sent alerts, a UTC clock) to Overview,
Machines, the PC page, Today, the app's API, Ask, the alert email and the repeat counts, and fails if any two
disagree. It runs before every release and on every pull request. Settings > Hub health > Run health test has the
same check on your real data ("Pages agree").

## Hub 2.46.5 (15 Dec 2026)

* **An alert only comes back after Start fresh when something new has happened.** BWL-DT01 showed AppKeepsCrashing
  "again since the fresh start", 36 minutes old, while its Crashes card said the last crash was 17 hours ago, before
  the fresh start. The alert had only been sent again with a new start time (a hub update or Prometheus restart
  does that), and the hub took the start time as proof it had happened again. Now:
  * A crash alert (AppKeepsCrashing, RepeatedBlueScreens) shows again only when the app or PC has really crashed
    after the fresh start, going by the crash times the agent reports, whatever the alert's start time says.
  * Any other alert that was firing at the fresh start stays left out when it comes back within an hour of clearing
    (a restart or missed scrape). If it stays clear for longer and then comes back, it shows, marked "again".
  * The same rule applies on Overview, Machines, the PC page, Today (it no longer lists such an alert as "ignored"),
    Ask, the phone app and the alert emails and pushes.
* **Crash alerts say how many crashes came since the fresh start**, for example "has crashed 410 times in 30 days,
  2 crashes since the fresh start (last 15 Dec 09:12)", so the banner and the Crashes card agree.

## Hub 2.46.4 / TITT for Android 1.2.3 (14 Dec 2026)

A review of the last few days' changes (Start fresh, per-PC admin accounts, home as a workgroup, container updates),
looking for places where the hub said the wrong thing or left you guessing:

* **Start fresh says what it does now.** Since 2.45.2 it also treats the alerts a PC already has as dealt with, but the
  button and the result still said "alerts are unchanged". The texts now say so (for 30 days, repeats still show).
  The machine page says when it was started fresh and which older alerts are left out, with an Undo link, and Undo
  sits next to Start fresh on Fix it while one is in effect (it was hidden under Other fixes).
* **PCs without an admin account are flagged before you press a button.** Fix it shows a red note with a link to add
  one, instead of each button failing. Settings > Customers > Admin account lists the machines at a per-PC customer
  (home) that have no account yet (it said "Every customer has one"), and the Machine box suggests machine names.
* **Machines at a customer with no saved site network** (a LAN customer added by hand) are reached on the private
  address their agent reports. Before, every fix and the health test failed with "No  address known".
* **No domain-only fixes at a workgroup.** At a customer with no domain controller (home), Fix it no longer offers
  "Use only the domain controllers for DNS", and "Force AD replication" only appears on domain controllers. Laptops
  there get a note on turning BitLocker on at the PC, as the hub can only do it where the key can go to AD/Entra.
  Where a customer has no agent file share, "Update the monitoring agent now" (which needs it) is replaced by how
  to update at the PC, with a download link.
* **Health test:** the remote-management check tries a machine the hub has an account for (it picked LAPTOP1 at
  home, which has none), and says so when no machine has one.
* **Today > Needs you:** Proxmox containers now show up there: security updates waiting, an install that failed in
  the last 7 days, or a check that can't run. The health test entry lists the failing checks by name instead of
  raw error text.
* **Agent updates for PCs with no file share (home).** "Update the monitoring agent now" and Customer > Agents >
  "Update agents on all online machines now" work there too: the PC downloads the agent zip from the hub's GitHub
  release through a 5-minute link (the token stays on the hub), checks its SHA256 and version, and installs it as
  SYSTEM with the Prometheus address its firewall already allows. WinRM settings are left alone, so the hub keeps
  its way in. Needs Settings > Hub upkeep > Updates from GitHub. At a workgroup the Agents tab no longer offers
  the file share and Group Policy set-up, which need a domain.
* **The Agents tab's "Update agents on all online machines now" only updates that customer.** It used to start
  updates at every customer. PCs with no admin account are skipped and listed.
* **Remove a PC's own admin account:** Settings > Customers > Admin account has a Remove button by each one. The
  PC then uses the customer-wide account if there is one, and the hub's password file for it is deleted.
* **TITT for Android 1.2.3:** a machine shows the same "no admin account" note and when it was started fresh, and
  Start fresh is one of the one-tap fixes.

## Hub 2.46.3 (14 Dec 2026)

Proxmox container updates:
* **Ran out of memory is now caught and explained.** Installs that fail now record the container's free disk and
  memory, and the host's kernel log is checked for the container hitting its memory limit (that's what stopped
  Chrome's update in CT 993: dpkg-deb needed ~750 MB). The card then says "ran out of memory" and what to change.
* A failed install is **tried once more** automatically, after finishing any half-done packages (`dpkg --configure -a`,
  `apt-get -f install`). Installs also start with `dpkg --configure -a` and run with the same environment as a root
  console in the container. The card shows more of the log when something fails.
* Setup: the address box starts with the host's IP when the hub can't resolve its name (it couldn't find "pvehome"),
  the address is checked first, and a failed try keeps the setup open with the reason. Errors show red, not green,
  and a timeout says what to check (SSH allowed from the hub through the Proxmox firewall and the site's router/VPN).
* **Paste the setup lines on each Proxmox host once more** (the card shows "update the script on the host").
* REMOTE-UPDATES-GUIDE section 3: allowing SSH to the Proxmox host through a site box that only forwards WinRM.

## Hub 2.46.2 (14 Dec 2026)

* Customer > Documentation (and the Markdown export): Microsoft 365 licences show readable names, e.g.
  "Microsoft 365 Business Basic" instead of O365_BUSINESS_ESSENTIALS, with the code in grey beside it. The
  "Unused licences" finding uses the names too. Codes the hub doesn't know are shown with spaces instead of underscores.

## Hub 2.46.1 (14 Dec 2026)

* Hub health test: when a PC's WinRM port doesn't answer, the message now says to check WinRM is turned on on that
  PC (and points to INSTALL-GUIDE Part AK for PCs not on a domain) instead of only blaming the VPN, which was
  misleading for sites like home that the hub reaches over the LAN.
* Active Directory tab: a customer with no domain controller at all (a workgroup, like home) now says "No domain at
  this customer" in grey instead of a red "Couldn't read AD" error, hides the DC resilience check, and no longer
  fails the hub health test.

## Hub 2.46.0 (14 Dec 2026)

* **Updates inside Proxmox containers, with nothing installed in them.** Overview > "Containers and VMs on <host>"
  has a new **Updates** column: "3 updates (1 security)" (hover for the list), "up to date", or "restart" when a
  container wants one. Set it up once per Proxmox host from that card (**Check these containers for updates**): paste
  the lines it shows into the host's Shell, type the host's address, press **Test and save**. The hub then logs in
  with its own SSH key, which can only run one small script on the host; that script uses Proxmox's `pct exec` to
  ask each running container's apt (Debian/Ubuntu), apk (Alpine) or dnf what it would update. Checked every 6 hours,
  or **Check now**.
* **Install** (one container) and **Install all updates** run on the host, one container at a time, so they carry on
  if the hub itself is one of the containers. Before each one the host takes a Proxmox snapshot
  (`titt_before_update_<date>`, newest 2 kept) when its storage allows. apt uses `upgrade --with-new-pkgs` (never
  removes packages) and keeps your changed config files. Nothing restarts. The card shows progress, then each
  container's result and the end of its log; full logs in `/var/log/titt-ct-updates` on the host.
* VMs aren't checked (Proxmox can't look inside a VM without the QEMU guest agent). The hub now needs
  `openssh-client`; Update now installs it.

## Hub 2.45.3 (14 Dec 2026)

* Fix: after a Start fresh, the Today page and the health test failed with "'<=' not supported between instances of
  'float' and 'str'" (the alert history keeps start times as text). Alert start times with nanoseconds are read too.
* Today shows hub health test problems: Needs you lists the latest test's failures (or warnings) with what went
  wrong, and "What TITT did by itself" shows each test run as "1 not working" / "2 warnings" / "all OK" instead of "done".

## Hub 2.45.2 (14 Dec 2026)

* **Start fresh is the same everywhere.** After Start fresh on a machine, its alerts from before then are left out of
  Overview (Active alerts, counts, customer tiles), the Machines list, the machine's own page, Today, Ask, the phone
  app and its notifications, and they don't email again. Anything that happens there afterwards comes back, marked
  **again since the fresh start** when the same problem fired in the 30 days before. A crash alert that never stopped
  firing (e.g. AppKeepsCrashing) comes back as soon as that app crashes again. Nothing is silenced or deleted;
  weekly and monthly reports still count the full history.

## Hub 2.45.1 (14 Dec 2026)

* **Start fresh** no longer needs the hub's admin account: it only notes the time on the hub, so it works on any
  machine (Live check still needs the account, to look at the PC).
* **Settings > Customers > Admin account for fixes:** give an existing customer (e.g. home) the account the hub uses
  for fixes, without editing remote.json. Leave Machine empty for one account for every machine (a domain), or type
  a PC's name to give that PC its own local administrator account, for PCs not on a domain where each has a
  different one. The card lists customers with no account yet and machines with their own.
* **Today after Start fresh:** that PC's alerts from before the fresh start drop out of Needs you and What broke
  (a muted line says how many were left out). Anything that fires there afterwards still shows, marked "again since the
  fresh start" if it also happened in the 30 days before. Overview and the machine's own page are unchanged.

## Hub 2.45.0 (14 Dec 2026)

* **Start fresh from now.** After fixing a PC, Fix it > Services and printing > **Start fresh** marks the moment.
  Live check then lists errors since that moment, each marked **new** or **recurring: N in the 30 days before**, and
  the Health tab's Crashes card marks every blue screen and app crash "again since the fresh start" or "before the
  fresh start". Nothing is hidden or deleted: alerts, repeat counts and Event Viewer are unchanged, and antivirus
  doesn't mind. **Undo the fresh start** is under Other fixes. No agent update needed.
* **Clear the event logs** (when you really want them gone). A machine's Fix it tab has "Clear the event logs" with a choice of Main logs (Application,
  System, Setup and the other classic logs), All except Security, or All including Security (not offered on domain
  controllers, and refused there). Each log is saved to `C:\ProgramData\monitoring\eventlog-backup\<date>` on the
  machine first (open the .evtx in Event Viewer) and kept 14 days; it refuses if the system drive hasn't room for
  the copies. The hub's crash and blue screen counts for that machine start again from zero.
* Customer > All PCs > Event logs: "Clear event logs on all PCs" clears the main logs (never Security) on every online
  PC and laptop. Servers only from their own Fix it tab.
* The Ask chat can offer it too. Sophos or Defender may report that a log was cleared: that's expected.

## Hub 2.44.3 (14 Dec 2026)

* Web page on a phone: the bottom menu is the same on every page. A long unbroken word (e.g. a crashing program's
  file name) made some pages wider than the screen, which stretched the menu off the edge. Long words now wrap.

## Hub 2.44.2 / TITT for Android 1.2.2 (14 Dec 2026)

* App and TV: Overview's customer tiles are proper cards ("BWL" as the title, its status badge, then "Machines: 12 of
  12 online" style lines) and the whole card opens the customer, with the remote too.
* A line of links on a hub page (Fix / Ignore / Open ...) now shows as buttons. On TV, links inside a sentence also
  appear as buttons underneath, so the remote can reach every one.

## Hub 2.44.1 / TITT for Android 1.2.1 (14 Dec 2026)

* App and TV: hub pages no longer run words together. Side-by-side links are separated ("Fix: Free up space on C: ·
  Ignore"), badges get a space, and label/value lines read "Machines: 12 of 12 online". On Overview, each customer
  tile is a card again, and its "Open bwl" line opens that customer (before, the tile wasn't clickable in the app).
* TV: moving onto a text box with the remote only highlights it. The keyboard opens when you press OK on it.

## TITT for Android 1.2.0 (14 Dec 2026)

* **Android TV is now the full app, driven by the remote.** A menu down the left (Dashboard, Today, Alerts, Machines,
  More, Refresh); the arrows move a bright highlight between menu, tiles, rows and buttons, OK opens, Back goes back.
  Everything the phone app does works on the TV: machines and their tabs, fixes, ignore, Ask, customers, settings.
* TV dashboard: every tile and row opens (Needs you > Today, Alerts firing > Alerts, a row > that machine). "What's
  wrong now" uses smaller text over up to three lines, drops the repeated machine name, lists every problem and
  scrolls with the remote.
* No hub update needed.

## Hub 2.44.0 / TITT for Android 1.1.1 (14 Dec 2026)

* **The app away from home.** Settings > Hub upkeep has a new card, **Phones and tablets (WireGuard)**: type the phone's
  name and press Add. The hub gives the phone its own WireGuard tunnel (addresses 10.99.0.251-254, up to 4 phones)
  and shows it as a QR code for the WireGuard app, or as a tunnel file. The tunnel only reaches the hub itself
  (10.99.0.1 and the hub's LAN address), nothing else on your network, so the TITT app keeps using the same hub
  address at home and away. Press **Done** once it's in WireGuard and the hub deletes the phone's private key;
  **Remove** takes the phone off the hub's WireGuard straight away.
* Uses the same root helper as Add a customer (onboard.path now also watches phone-request.json; the upgrade restarts
  it). Your router must forward UDP 51820 to the hub, as it already does for customer sites.
* App 1.1.1: in the app, "Download the tunnel file" saves `titt-hub.conf` to Downloads and opens WireGuard
  (+ > Import from file). Delete the file from Downloads afterwards.
* App 1.1.1: a screen the hub doesn't have yet (hub older than the app) now says "The hub needs updating" instead of
  "Not found."
* App 1.1.1: buttons that run on many PCs (e.g. All PCs > uninstall a program everywhere) no longer fail with
  "Can't reach the hub" after 30 seconds: the app waits up to 15 minutes and shows "Working on it".

## Hub 2.43.0 / TITT for Android 1.1.0 (14 Dec 2026)

* **The whole hub in the app, natively.** Every hub page now opens in the app with phone controls: Overview, every
  customer tab (patch nights, security, all PCs, remote access, agents, Active Directory, reports, documentation,
  activity), every Settings tab (auto-heal, ignored alerts, customers and onboarding, hub health, hub upkeep,
  technical queries), **Ask the hub**, the fix and ignore confirm pages, and each machine's full Health, Fix it,
  Users & access and Activity tabs. Buttons and forms work as on the web page (drop-downs, switches, text boxes,
  "are you sure?" checks), and new hub features appear in the app as soon as the hub is updated.
* How: the hub replays the page through its own web handler, signed in with the phone's session (same checks,
  CSRF protection and audit log), and sends the page as cards, tables, tabs and forms (new api_page.py,
  `/api/v1/page`, `/api/v1/form`, `/api/v1/file`).
* Reports and documentation download and open in the phone's PDF or text viewer.
* More tab: Ask the hub, Overview, Settings and each customer. A machine's page links to its full tabs.
* Uploading a hub bundle by hand still needs the web page (Update now works from the app).
* App 1.0.1 fixes are included: readable text in dark mode, and a clear "update the hub" message on an old hub.

## Hub 2.42.0 / TITT for Android 1.0.0 (14 Dec 2026)

* **TITT for Android, a native phone app for the hub.** Sign in with your hub password and two-factor code; the
  phone gets its own sign-in that lasts 30 days while you use it and shows in Signed-in devices (sign it out there
  or with "Sign out everywhere"). Screens: **Today** (needs you, what broke, fixed by TITT), **Alerts** (with the
  one-tap fix and Ignore), **Machines** (search, per customer, problems only) and each **machine** (CPU, memory,
  disks, uptime, its alerts, quick fixes, every hub fix with "Show what it runs", Windows Update jobs, restart with
  type-the-name confirm, cancel restart, activity), plus **More** (notifications, ignored alerts, sign out).
* **Alerts on the phone without Google or ntfy.** The app keeps its own connection to the hub and shows new
  critical alerts as Android notifications within seconds (warnings and "cleared" optional), with **Fix** and
  **Ignore 1 day** buttons. It needs to reach the hub: on the office/home network, or over WireGuard when away.
  Android shows a small "Watching your hub" notification while the connection is open.
* **Hub JSON API** for the app (`/api/v1/...`, new file api.py). It uses the same sign-in checks, lock-out, fixes and
  audit log as the web page; phone actions are logged as "&lt;user&gt; (phone)".
* Settings > Hub upkeep > HTTPS shows the certificate fingerprint, so you can check it when the app first connects.
* **Android TV:** the same app installs on an Android TV / Google TV box and opens as a full-screen wall dashboard
  for the office: needs you, alerts firing, machines down, fixed by TITT, and what's wrong now in big type. It
  refreshes every 30 seconds and keeps the screen on. Sign in once with the remote.
* Install: download `titt-android-1.0.0.apk` from the GitHub release on your phone and open it. Guide Part AI.

## Hub 2.41.2 (14 Dec 2026)

* **The TITT fonts are now built in.** The hub serves Space Grotesk (headings) and Inter (everything else) itself,
  so every computer and phone sees the proper look, with no internet connection needed. Both are free fonts under
  the SIL Open Font License (licence files in app/fonts).

## Hub 2.41.1 (14 Dec 2026)

* **Blue screen wording fixes.** "The same driver also crashed 1 other PC" no longer counts the same PC twice when
  the hub sees it under two names (for example its name and its IP address): crashes with the same dump file and
  time are recognised as one machine. Windows' own drivers (such as ACPI.sys) are no longer called "20 years old":
  Windows stamps them all with a fixed 2006-06-21 date. They now point at the BIOS/chipset or the drivers underneath
  instead. When a 0x9F dump only shows the device's bus driver, the card says so instead of blaming that driver.

## Hub 2.41.0 (14 Dec 2026)

* **New name and look: TITT (Tony's IT Tool).** The hub is now called TITT on every page, the sign-in page and the
  browser tab. New "Pulse T" logo (the T's crossbar is a heartbeat line) and a matching browser-tab icon.
* **New colours:** a dark ink header with a signal-teal highlight for the page you're on, teal links and tabs, and
  dark primary buttons (teal in dark mode). Red, amber and green still mean down, needs you and OK.
* The Today page says "Fixed by TITT" and "What TITT did by itself". Alert email buttons and the monthly report pick
  up the new colours.
* Nothing else changes: service names, paths, settings and your sign-in are the same.

## Hub 2.40.0 / agent 1.6.0 (14 Dec 2026)

* **Blue screens explained, with the culprit driver.** The agent now reads each crash dump in C:\Windows\Minidump
  itself (like WhoCrashed: no WinDbg or symbols) and names the driver behind every blue screen, who makes it, its
  version and date and the device it belongs to. For DRIVER_POWER_STATE_FAILURE (0x9F) it finds the driver that was
  holding the stuck sleep/wake request. The Health tab's Crashes card gains **Why it blue-screened**: a plain-English
  likely cause from a list of known problem drivers (graphics, Wi-Fi, Realtek LAN, Intel RST, docks, antivirus, VPNs,
  tuning utilities), the same driver crashing other PCs, old drivers, and signs of failing hardware (different driver
  every time = RAM, disk read errors + disk errors, CPU/WHEA errors and heat) or two antivirus products clashing.
  Each crash links to **What changed before?** for the 48 hours before it. Guide Part AH.
* **New fixes:** **Update driver X** (newer driver for that exact device from Microsoft Update, no restart) and **Test
  the memory at the next restart** (Windows Memory Diagnostic; the agent reports the result).
* The AI chat gets the culprit drivers and the verdict and can suggest those buttons.

## Hub 2.39.0 (14 Dec 2026)

* **New Today page: one page each morning.** It's first in the menu and opens after you sign in. Since 6pm the
  evening before (or the last 24 hours / 3 days), across every customer, it shows:
  - **Needs you:** everything still wrong, ranked, with the top three first and buttons to act. Hub problems come
    first, then critical alerts (servers and offline machines ahead of PCs), automatic fixes that didn't work, machines
    where auto-heal paused itself, patch-night servers that need a look, servers waiting over a week for a restart,
    and a new hub version.
  - **What broke:** every alert that fired, marked still open, fixed by the hub, cleared by itself or ignored, with
    when it started and how long it lasted.
  - **What the hub did by itself:** automatic fixes, patch nights, automatic agent updates and deploys, AD clean-up
    and machines that restarted.
  The Overview is unchanged.
* **Health test: check every hub feature on your real hub.** Settings > Hub health > **Run health test**. In about a
  minute it checks that every hub module loads; Prometheus, Alertmanager and the alert emailer answer; every alert
  rule loads and runs without errors; every page and tab opens for every customer and one machine of each kind
  (including cards that fail quietly and only write to the log); the hub's settings files can be read; scheduled
  jobs, self-check and backups; email sign-in, phone push, GitHub updates and the AI key; the HTTPS certificate; and,
  for each customer, that machines report, agents send data and the WinRM port answers.
  It only reads: no emails or pushes are sent, no settings change, no fixes run, and by default it doesn't talk to
  customer machines at all (it only checks the port opens). Tick "Also read from one machine of each kind per
  customer" to include the AD report and local administrators pages, which read from a machine but change nothing.
  It also runs by itself two minutes after the hub starts on a new version. Failures show on the Today page.

## Hub 2.38.1 (14 Dec 2026)

* **Re-add a machine straight after uninstalling it.** The daily scan skipped any machine the hub had checked in the
  last 7 days, so after Uninstall agent you couldn't deploy it again for a week. Now, on Customer > Agents, press
  **undo** next to it under Ignored: the hub scans at once and it appears with **Deploy agent**. Deploying it again
  also lifts the 7-day alert silence from the uninstall.

## Hub 2.38.0 / agent 1.5.1 (14 Dec 2026)

* **Uninstall the agent from a machine.** Until now, Remove only stopped the hub checking a machine and left the
  agent on it. There are now two places to take it off properly:
  - Customer > Agents > **Added by the hub**: each Windows machine has **Uninstall agent** (asks you to type the
    machine's name) next to **Stop checking** (the old Remove: the agent stays).
  - Any Windows machine's **Fix it** tab > Monitoring agent > **Uninstall the monitoring agent** (type the name, press
    Uninstall). Use this for machines in the site's own target list too.
  The hub removes windows_exporter, the agent's scheduled tasks (inventory, events, backups, CPU temperature), the
  port 9182 firewall rule, the Report a PC problem shortcut and `C:\ProgramData\monitoring`, plus the PawnIO driver if
  the hub installed it for CPU temperature. WinRM is left on, so you can deploy again later. It then stops checking
  the machine, puts it on the Ignored list (so the daily scan and automatic deploy don't reinstall it) and silences
  its alerts for 7 days. The result says what was removed and anything left behind.
* **The startup Group Policy won't put it back.** The uninstall leaves `C:\ProgramData\monitoring-uninstalled.txt`,
  and Install-Monitoring.ps1 (agent 1.5.1) skips that PC when it runs at startup. The hub's Deploy and "Update the
  monitoring agent" delete the file first, and an admin running the installer by hand reinstalls as normal.
  Put agent 1.5.1 on the share (Customer > Agents) so the startup policy has this check.
* **Linux machines** added by the hub: Remove takes them off the list and shows the one command to run on the machine
  (`sudo apt remove --purge -y prometheus-node-exporter`), because the hub can't log in to Linux machines.

## Hub 2.37.0 (14 Dec 2026)

* **Crashing apps get real fixes, not just Ignore.** An "AppKeepsCrashing" alert (on the page and in the email) and
  the Health tab's Crashes card now offer up to three buttons:
  - **Switch off the <program> service:** stops and disables the Windows service that runs it, so it can't keep
    crashing. The hub remembers the old setting, and "Turn an app's service back on" undoes it.
  - **Uninstall <the program it belongs to>:** the hub matches the crashing .exe to an installed program, e.g.
    DellSupportAssistRemedationService.exe -> Dell SupportAssist Remediation.
  - **Update all apps.**
  Each button opens the usual confirm page first. Windows, antivirus and monitoring services are refused.
* **Live check's AI review offers hub buttons.** The AI now sees the hub's one-click tasks, the machine's installed
  programs and its crashing apps. It suggests actions as **Fix it with the hub** buttons (each checked by the hub,
  then confirmed by you), and its next steps say "press ... below" instead of giving PowerShell, except where no hub
  task can do the job. Alert emails' AI advice also points to the email's own buttons.
* Ask can now also offer "Switch off the ... service".

## Hub 2.36.0 (14 Dec 2026)

* **Uninstall programs.** Each machine's Fix it tab now lists its installed programs, each with an **Uninstall**
  button. Customer > All PCs has an **Installed programs** card where one click removes a program from every PC
  that has it (servers are left to their own Fix it tab).
* **How it uninstalls:** silently, as SYSTEM. MSI programs use msiexec. Others use their own quiet uninstaller
  (Inno Setup and NSIS are recognised). If a program can only be removed by clicking through its uninstaller, the
  hub says so and leaves it alone. Nothing restarts. The hub refuses to remove the monitoring, Sophos, RustDesk,
  WireGuard, PawnIO, runtimes (Visual C++, .NET), Edge/WebView2, drivers and Windows parts.
* **Suggested removals:** the hub flags a second antivirus next to Sophos, remote-control tools other than RustDesk
  (TeamViewer, AnyDesk...), "PC cleaners" and adware, torrent clients, and unsupported software (Flash, old Java,
  QuickTime). It explains why and offers the button.
* **Ask can do it too:** Ask now sees the installed programs (for the machines you name, or all of them when you ask
  about software) and the removal suggestions. It can offer "Uninstall <program> on <machine>" as a reviewed task,
  e.g. "Which PCs have TeamViewer? Remove it."

## Hub 2.35.0 (14 Dec 2026)

* **Machine Health tab reorganised.** Opening a machine now lands on **Health** instead of Fix it, and the tab
  starts with the machine's state at a glance: CPU, memory, fullest disk (with days until full), how long it's been
  up (and whether it needs a restart), updates waiting, CPU temperature and power. Under that is one line with
  Windows version, CPU threads, agent version and Sophos status.
* Cards like repeating alerts, changes from normal, crashes and disk or battery wear only appear when there's
  something to see. Everything that's fine is summed up in one "All clear" line at the bottom.
* Live check, What changed? and Look back are now folded into one **Investigate a problem** card. Results appear
  right under it. Startup times, power use and Sophos details come last.

## Hub 2.34.0 / agent 1.5.0 (14 Dec 2026)

* **Power use.** Customer > All PCs has a new **Power use** card. It shows each PC's draw now, its average while on,
  hours on, kWh and cost over the last 30 days, and how much of that was evenings and weekends. Below it are the
  UPS (everything plugged into it) and the servers. Set your electricity price (pence per kWh) on the card. Each
  machine's Health tab shows its own figures, and the monthly report gains an Energy line.
* **Where PC figures come from:** the agent's 5-minute sensor task (the CPU temperature one) now also reads the power
  sensors HWInfo shows: CPU package (plus memory or platform power where the CPU reports them), the graphics card,
  and a laptop's battery discharge rate. Parts without a sensor (motherboard, memory, disks, fans, laptop screen) get
  typical figures, and the total allows for power supply losses. It's an estimate (roughly +-20%). On battery a
  laptop's figure is measured. Monitors aren't included. "Turn on CPU temperature" is now called
  **Turn on CPU temperature and power**. PCs where it's already on start reporting power after the agent update.
* **UPS:** the UPS kit also records `ups.realpower` where the UPS gives it; otherwise the hub uses load % x rated watts.
  Re-copy `ups-metrics.sh` from the kit to pick this up (optional).
* **Servers:** the iDRAC / iLO hardware kit now reads the whole server's power draw (Dell "System Board Pwr
  Consumption", HPE watts per power supply). Re-copy `snmp-hardware.yml` (INSTALL-GUIDE Part AE).

## Hub 2.33.1 (13 Dec 2026)

* **"Windows 10" on Windows 11 PCs fixed.** Windows' own product name still says "Windows 10" on Windows 11
  (Microsoft never changed it), so Documentation showed it. The hub now goes by the build number (22000 or later
  = Windows 11) in Documentation, the AI's machine details and the vulnerability check (so it looks up Windows 11 fixes).

## Hub 2.33.0 (13 Dec 2026)

* **A proper sign-in page** instead of the browser's password pop-up. Same admin user name and password as
  before. "Keep me signed in on this device for 30 days" (otherwise a day), and a **Sign out** button at the top
  right. Links in alert emails still work: you sign in, then land on the page the link was for.
* **Lock-out:** 5 wrong passwords from one address in 15 minutes locks that address out for 15 minutes, and you get
  one email about it.
* **Optional two-factor codes** from an authenticator app (Microsoft/Google Authenticator, 1Password...):
  Settings > Hub upkeep > Sign-in > Set up two-factor (scan the QR code, type a code). You get 8 single-use
  recovery codes. The same card lists the signed-in devices and has **Sign out everywhere**.
  INSTALL-GUIDE Part AD.
* Scripts on the hub itself (upgrade checks, curl -u) keep working. The site links, Prometheus and alert webhooks
  aren't affected.

## Hub 2.32.0 (13 Dec 2026)

Screen layout review: every page checked on a PC screen and a phone.
* **Customer page split up.** The Agents tab had grown to ten cards. Now:
  **Security** (moved forward), **All PCs** (Wake-on-LAN, power plans, CPU temperature, slim down Windows, staff
  self-help), **Remote access** (laptop VPN, RustDesk), and **Agents** (finding unmonitored machines, the agent,
  the agent share and Group Policy). Tab order: Patch nights, Security, All PCs, Remote access, Agents, Active
  Directory, Reports, Documentation, Activity.
* **Customer names**: the page title and picker show "BWL" / "Home" (or your CUSTOMER_NAMES, e.g. "Brightwell Ltd")
  instead of the internal code, and the small badges are now a proper "Customer" drop-down.
* **Machine page**: if a tab can't load (e.g. no admin account for that customer), the machine's name, alerts and
  tabs stay on screen with a plain explanation, instead of a bare red error.
* **Auto-heal**: one **Save changes** button instead of 25, and readable fix names ("Free up space on the drive"
  instead of "Free up space on").
* **Security tab**: the exploited vulnerabilities found come first; the manual CVE check is below it.
* **Hub upkeep**: Updates from GitHub first; the manual bundle upload is folded away at the bottom.
* **Settings > Customers** lists your customers (name, machine count, links) above "Add a customer".
* **Overview**: the stray "Set up Wake-on-LAN on all" button is gone (it's on Customer > All PCs).
* Text boxes (e.g. on Ask) now match the other fields.

## Hub 2.31.0 (13 Dec 2026)

* **One installer for a new hub: `hub-install.sh`.** It asks the same few questions every time (business name,
  admin password, alert email and the Gmail account that sends it, AI key, or restore a hub backup instead) and
  then installs the hub where you choose:
  1. a new container on a Proxmox host (it makes the container),
  2. right there on an existing Debian/Ubuntu machine or VM (Hyper-V, VMware, a Raspberry Pi 4/5 with 64-bit OS),
  3. Docker Compose (Linux, or Windows with Docker Desktop through WSL).
  All three use the same release bundle, so **Update now** works the same everywhere. Restoring a backup brings back
  settings, customers, passwords and VPN keys (not the metric history), and updates the hub's address if it changed.
  Your current hub is not touched. The Proxmox container install (the way your hub runs now) stays as it is.
  INSTALL-GUIDE Part AC.
* Raspberry Pi (arm64) works for the hub and for a customer site box. A 32-bit Pi OS is turned down with a clear message.
* Small fix: the "Done: hub X is running" line after an upgrade no longer breaks over two lines.

## Hub 2.30.0 (13 Dec 2026)

* **Exploited vulnerabilities: fixed or not, and was there a risk?** Customer > Security now shows, for each
  exploited vulnerability found on your machines: **remediated** / **restart needed** / **not fixed**, and per machine
  the fixing update and the date it went on. If a machine stayed unpatched for more than a day after the
  vulnerability was known to be actively exploited, it says so in red, for example "Was exposed for 9 days while
  actively exploited (20 Nov to 29 Nov)", with plain next steps.
* **Automatic compromise check** for exposed machines: the hub looks (read-only) at that machine's logs for the
  exposure window: new accounts, people added to admin groups, logons from outside the network, new services and
  scheduled tasks, Defender detections, the security log being cleared. It shows "nothing suspicious found" or what
  it found (and emails you a CRITICAL alert if something turns up), and warns if the logs don't go back far enough.
  Runs with the vulnerability check 4 times a day, re-checks weekly while still exposed, and there's a
  **Check for compromise now** button. INSTALL-GUIDE Part AB.

## Hub 2.29.1 (13 Dec 2026)

* **Slim down Windows on servers:** a server (DC, file server, Hyper-V or RDS host) now gets a smaller, server-safe
  set. It keeps the diagnostics service (Defender for Endpoint / Azure Arc use it), the Fax service (it may be a fax
  server), PowerShell 2.0 (old server software can need it) and its own update settings, and diagnostic data is set
  to Required rather than off. **Slim down all PCs** now leaves servers out; slim a server from its Fix tab if you
  want to. Undo still puts everything back, including on servers slimmed with the old full set (except PowerShell 2.0:
  re-add it with `Enable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root` if an old
  program needs it).

## Hub 2.29.0 (13 Dec 2026)

* **Self-healing safeguards** (Settings > Auto-heal): every automatic fix is logged and listed (also in the
  weekly report). After 3 automatic fixes on one machine in 7 days (adjustable), the hub pauses automatic fixing
  there and emails you once with the likely root cause. Resume when sorted. "Free up space" can now be automatic.
  INSTALL-GUIDE Part AA.

## Hub 2.28.0 (13 Dec 2026)

* **Security score** per customer, kept low-key: a small badge by the customer name, a folded card on
  Customer > Security with the three changes that would raise it most, and a line in the monthly report with the
  change since last month. INSTALL-GUIDE Part Z.

## Hub 2.27.0 (13 Dec 2026)

* **Add a customer** (Settings > Customers): one form makes the hub side (VPN peer and route, Prometheus login,
  remote.json, service account) and a one-file **site installer**. Run it on the customer's Proxmox host (it makes a
  Debian container) or in any Debian/Ubuntu machine or Hyper-V VM. It installs and connects everything, including
  the hub's machine list. INSTALL-GUIDE Part Y.
* **Agent share and Group Policy** (Customer > Agents): makes the share, copies the agent, records the installer
  path and creates the "Monitoring agent" startup GPO, all from the hub.
* New root helper `onboard.path` (like the upgrade button's) for the few steps that need root on the hub.

## Hub 2.26.0 (13 Dec 2026)

* **Ask the hub** (new **Ask** menu item): an AI chat that answers from the hub's own data (machines, alerts now and
  over the last 7 days, hub actions, and details of machines you name, such as why they restarted). Ask it for a
  basic task and it lines up the hub's existing fix as a button. The button opens the usual confirm page, and nothing
  runs until you approve there. No Microsoft 365, Sophos, staff report or password data goes to the AI.
  INSTALL-GUIDE Part X.

## Hub 2.25.0 (13 Dec 2026)

* **Machines not monitored yet** (Customer > Agents): once a day the hub compares Active Directory computers
  (signed in during the last 30 days) and devices on the router's list against what it monitors. It probes each
  missing address to work out what it is (Windows, Linux, Proxmox, printer, network kit, UPS, iDRAC/iLO, NAS,
  camera, phone). Domain Windows PCs get **Deploy agent** (approve first; **Deploy automatically** is an option,
  up to 5 a run, emailed). Machines with the agent or node_exporter already running get **Add**. Everything else
  can be named or ignored. New unmonitored Windows machines and servers are emailed once.
* Sites link once with `sh site/discovery.sh TOKEN` (new in the site kit; `promcfg.py hub-list`). After that,
  machines added on the hub are checked within 5 minutes, with no target files to edit. INSTALL-GUIDE Part W.

## Hub 2.24.1 (13 Dec 2026)

* **Fix:** after 2.24.0 every hub page came back empty ("didn't send any data"). The new
  Documentation download code hid a name the rest of the page code needs. Fixed.
* `upgrade.sh` now also opens a page while logged in before it calls an upgrade good, so a
  broken web page is caught during the upgrade instead of afterwards.

## Hub 2.24.0 / agent 1.4.1 (13 Dec 2026)

* **Network documentation** (Customer > Documentation): an always-current document per customer built from what the
  hub already collects: servers and PCs (role, Windows version, make/model/serial, CPU/RAM, IPs/MACs, BitLocker,
  Windows licence), server roles, Linux/Proxmox hosts and guests, network kit, admin accounts (local admins, AD
  privileged groups, Microsoft 365 global admins), licences, antivirus/remote access IDs and all software. Printable
  page (save as PDF) or Markdown download. No passwords or secrets.
* **Staff self-help, OFF by default** (Customer > Agents > Staff self-help): when you switch it on, desktop PCs get a
  "Report a PC problem" shortcut. A report makes the hub run a 60-second Live check on that PC, add what changed in
  the last 24 hours, and email only you the verdict. Staff just see a thank-you. Switch off removes the shortcuts.
* **Repeat problems**: the same alert coming back on the same machine (3+ times in 30 days) is listed on Customer >
  Reports and the machine's Health tab with the permanent fix, and the alert email says "This is the 4th time in 30
  days" with that fix.
* Agent 1.4.1: hardware model/serial/BIOS, Windows licence status, AD privileged group members (DCs), and the
  Report-Problem shortcut script (only used once switched on).

## Hub 2.23.0 / agent 1.4.0 (13 Dec 2026)

Smarter PC diagnosis (machine > Health tab):
* **Live check can now watch for 60 seconds** ("Watch for: 60 seconds: why is it slow?"): CPU and disk use per
  process, disk queue and response time, memory pressure (paging), recent errors and disk warnings, and a
  plain-English **verdict** at the top (for example "the antivirus is scanning and the disk is nearly full").
* **What changed?**: everything that changed in the 6 hours to 7 days before a problem (updates, software, drivers,
  services, restarts, scheduled tasks, antivirus detections, account changes, programs run for the first time) plus
  what the hub itself did.
* **Startup and logon**: how long Windows took to start, what slowed it (apps, drivers, services, devices, from
  Windows' own boot log) and how long Group Policy took.
* **Crashes**: blue screens with what the error code usually means and what to do; app crashes and hangs with the
  faulting module and the likely fix. New alerts RepeatedBlueScreens, AppKeepsCrashing.
* **Changes from normal**: the hub learns each PC's startup programs and usual memory/CPU use and flags new startup
  programs or a big jump (emailed once; Health tab and Customer > Security, with "Mark as normal").
* **Hardware wear**: SSD wear and years left at the current rate, disk error counters that grow, laptop battery
  health. New alerts SSDWearingOutSoon, DiskErrorsGrowing, LaptopBatteryWorn.

Lighter hub:
* **One service**: the web page, alert emails and the regular jobs (patch nights, watchers, vulnerability check,
  AD clean-up, weekly/monthly reports) now run in a single `monitoring-hub` service with a built-in scheduler,
  instead of 2 services + 6 timers. Root jobs (backup, upgrade, self-check) stay separate. The upgrade switches over
  by itself and goes back to the old services if the new one doesn't start.
* **Agent mode for customer sites** (optional, `sh site/agent-mode.sh on` in customer-kits): the site's Prometheus
  only forwards to the hub and keeps no database, using a fraction of the memory and disk. Reversible
  (`agent-mode.sh off`); puts itself back if Prometheus won't start. INSTALL-GUIDE Part V.

Agent 1.4.0: boot/logon timing, blue screens and app crashes (every 15 min), startup items and battery health
(daily), disk error counters (hourly), and the harmless "Join-Path" line in agent-install.log is gone.

## Hub 2.22.0 (agent 1.3.6, unchanged)

* **Server hardware health from the iDRAC (Dell) and iLO (HPE)**, over read-only SNMP from the customer's Prometheus
  container (kit `hardware/` in customer-kits.tar.gz, INSTALL-GUIDE Part U). New alerts: failed disk, disk expected
  to fail, RAID degraded, RAID controller, battery, fan, power supply, temperature, memory, processor, overall health
  warning, and "can't read the iDRAC/iLO".
* Overview: servers with an iDRAC/iLO get a **hardware ok** / **hardware: ...** badge (hover for details and the
  air temperature going in).
* Re-running the network probes installer no longer drops the extra SNMP modules (new-device scan, hardware).

## Hub 2.21.3 (agent 1.3.6, unchanged)

* "Put agent on the share" now double-checks the result through the share path the machines actually use
  (remote.json agent_installer). If the chosen server/folder isn't what that path leads to, it says so instead of
  reporting success, and machines aren't told to update from a stale copy.
* The file server is no longer guessed from a domain (DFS) share name, which pointed at a domain controller.

## Hub 2.21.2 (agent 1.3.6, unchanged)

* Fixed: machines could keep showing the old agent version ("update due") for up to two days after updating,
  because the hub sometimes read the old version number instead of the newest one. Agents tab, Overview and
  the "Update agents" button now always use the most recently reported version.

## Hub 2.21.1 (agent 1.3.6, unchanged)

* Fixed: "The hub itself has a problem: Scheduled job watchers" after a new release came out on GitHub before the
  hub was updated. The automatic agent roll-out now waits quietly until the hub matches the GitHub release,
  instead of failing (and emailing) every 15 minutes.
* A failed automatic agent roll-out (for example the file server is off) is still emailed and retried in 6 hours,
  but no longer marks the hub itself as having a problem.

## Hub 2.21.0 / agent 1.3.6 (13 Dec 2026)
Update with Settings > Hub upkeep > Update now, then Customer > Agents > Put agent v1.3.6 on the share and update all.
* **Disk health on Windows machines.** The agent checks every physical disk hourly: Windows' own health verdict,
  the drive's SMART failure prediction, and SSD wear. New alerts: WindowsDiskFailing and WindowsDiskSmartWarning
  (critical: back up and replace), and SSDWornOut (90% of rated life used). Servers behind a RAID controller only show
  the RAID volume; the individual drives need the iDRAC/iLO.
* **PCCPUHot alert:** a PC whose CPU averages over 90 C for half an hour (needs CPU temperature switched on).
* The GitHub update check waits 10 minutes after a failed check instead of retrying on every page load.

## Hub 2.20.0 (13 Dec 2026)
Update with Settings > Hub upkeep > Update now. The agent stays at 1.3.5.
* **Agents update themselves from GitHub.** New card "Agent on the file share" on Customer > Agents. Pick the file server
  that holds the agent share once, then press **Put agent vX on the share and update all**. The hub downloads the agent
  zip from the GitHub release and checks it. The file server then fetches the same file through a 5-minute GitHub link
  (your token never leaves the hub), checks it again and copies it into the agent folder (the previous copy is kept in
  C:\ProgramData\monitoring-agent-backup on that server). Finally every online machine that's behind gets updated.
* Tick **Automatically** and the hub does all of this by itself whenever it has updated to a version with a new agent.
  You get an email each time, or if it fails (then it tries again after 6 hours).

## Hub 2.19.1 / agent 1.3.5 (13 Dec 2026)
Update with Settings > Hub upkeep > Update now (or upload hub-2.19.1.tar.gz). Then download agent-1.3.5.zip from the same card,
copy it to the share (with the lhm folder) and press "Update agents on all".
* **CPU temperature works on PCs** (confirmed on BWL-DT01: 73 C). Agent 1.3.5 unblocks the bundled library files itself.
  Windows had refused to load them because they came from a downloaded zip. If reading ever fails, the full reason is saved
  in C:\ProgramData\monitoring\cpu-temp-error.txt.
* **"Turn on for all PCs"** button in a new CPU temperature card on Customer > Agents. Servers, VMs and machines that are
  off are skipped. The card also lists any PC running at 80 C or more.

## Hub 2.19.0 (13 Dec 2026)
Upgrade on Settings > Hub upkeep > Upgrade the hub (pick hub-2.19.0.tar.gz). This is the last upgrade that needs a file:
from now on new versions are published on GitHub.
* **Updates from GitHub.** Settings > Hub upkeep has a new "Updates from GitHub" card. Save a read-only GitHub token
  once, and the hub checks the TonyHarvey/titt releases by itself (at most hourly). When a newer version is out,
  the header shows "update available", and **Update now** downloads and installs it through the usual safe upgrade
  (bundle checks, settings backup, restart). The card also has a download link for the matching agent .zip, to copy to the share.
* The token is stored only on the hub (/var/lib/alert-assistant/github.json, mode 600). It's never shown, logged or emailed,
  and it's only sent to GitHub's API, not to the download servers.

## Hub 2.18.0 / agent 1.3.4 (13 Dec 2026)
Upgrade on Settings > Hub upkeep > Upgrade the hub (pick hub-2.18.0.tar.gz). Then copy agent-1.3.4.zip to the share,
including its new "lhm" folder, and press "Update agents on all".
* **CPU temperature on PCs, the way Core Temp reads it.** New fix "Turn on CPU temperature" (Fix it > Apps and settings,
  physical machines only). It installs the signed PawnIO driver (official download, checksum checked) and adds the task
  "Monitoring CPU temperature", which reads the CPU every 5 minutes with LibreHardwareMonitor's library
  (bundled with the agent in agent\lhm). Nothing restarts. "Turn off CPU temperature" removes the task again.
  The Overview badge prefers this reading over Windows' own thermal zone. If a machine can't be read, the badge
  says "temp: no reading" and hovering shows why.
* The agent installer keeps the task in place on machines where it's switched on.

## Hub 2.17.1 (13 Dec 2026)
Upgrade on Settings > Hub upkeep > Upgrade the hub (pick hub-2.17.1.tar.gz).
* Fix: optional driver updates were also shown as "offered: ..." badges. "Offered" is now only for Windows upgrade offers
  such as "Windows Server 2025"; drivers keep their "optional drivers" badge.

## Hub 2.17.0 / agent 1.3.3 (13 Dec 2026)
Upgrade on Settings > Hub upkeep > Upgrade the hub (pick hub-2.17.0.tar.gz), then copy agent-1.3.3.zip to the share
and press "Update agents on all". Includes everything in 2.16.2 and 2.16.3.
* **Temperatures on the Overview cards.** Proxmox and Linux hosts show their CPU temperature now. Windows machines
  show the hottest sensor Windows reports. The badge is plain when normal, amber from 80 C and red from 90 C.
* **Agent 1.3.3** switches on windows_exporter's temperature collector, only on machines whose Windows has
  temperature sensors (most PCs and laptops, some servers, never VMs). Those machines reinstall windows_exporter once.
  Machines without sensors show no badge.

## Hub 2.16.3 (13 Dec 2026)
Upgrade on Settings > Hub upkeep > Upgrade the hub (pick hub-2.16.3.tar.gz). Includes everything in 2.16.2.
* **Update badges say what's waiting.** One update shows its name, e.g. "update: KB5143584 (cumulative)".
  Several show "3 updates", and hovering lists every title.
* **Defender virus definitions no longer count as an update.** Windows installs them by itself several times a day,
  so they show as a grey "virus definitions due" badge and are left out of update counts and reports.

## Hub 2.16.2 / agent 1.3.2 (13 Dec 2026)
Upgrade on Settings > Hub upkeep > Upgrade the hub (pick hub-2.16.2.tar.gz), then copy agent-1.3.2.zip to the share
and press "Update agents on all" (or wait for restarts).
* **Optional Windows upgrade offers no longer count as "1 update".** Microsoft offers some servers an optional
  "Windows Server 2025" upgrade. It never installs by itself, but the hub counted it as a pending update.
  It now shows as a grey "offered: Windows Server 2025" badge instead, and is left out of update counts and reports.
* **Agent 1.3.2:** patch nights and "Install all" skip OS upgrade offers and feature updates, so the hub can never
  upgrade Windows to a new version by accident.

## Hub 2.16.1 (13 Dec 2026)
Upgrade on Settings > Hub upkeep > Upgrade the hub (pick hub-2.16.1.tar.gz). Includes everything in 2.16.0.
* **Overview tabs per customer:** "All customers" shows every alert plus one summary tile per customer
  (machines online, alerts, updates, restarts); click a tile or tab (BWL, Home) for that customer's machines.
  Tab badges show each customer's alert count.
* **Sections fold away when all is well:** Hyper-V hosts, Servers, PCs, Internet, Proxmox and the containers table
  collapse to one line saying "all healthy", and open by themselves when something needs a look. Sections you open
  or close stay that way through the 1-minute refresh.
* add-lan-customer.sh: makes sure the login file ends with a new line before adding a login.

## Hub 2.16.0 (13 Dec 2026)
Upgrade on Settings > Hub upkeep > Upgrade the hub (pick hub-2.16.0.tar.gz), then INSTALL-GUIDE Part T. Agent unchanged (1.3.1).
* **Every Proxmox container and VM on the Overview** ("Containers and VMs on <host>"): memory against each one's own
  limit, disk, CPU, and stopped-but-set-to-start-at-boot, busiest first. Works for home and for the BWL Proxmox.
* **New alerts:** container near its memory limit (90% for 30 min) or out of memory (98%), container disk nearly full,
  container/VM stopped that should be running, Proxmox API unreadable, host swap nearly full, CPU hot for 15+ minutes
  (short spikes are ignored). Each says the exact `pct set` / `pct resize` command to fix it.
* **Sites on the hub's own network** (your home): `/opt/alert-assistant/add-lan-customer.sh home` makes the login, no
  WireGuard needed. Sites without Windows machines now show on the Overview. The office card says "Home" for site home.
* **Site kit** (customer-kits.tar.gz): `site/connect-hub.sh` (send a site's Prometheus to the hub),
  `site/add-machine.sh` (add a Windows or Linux PC), `site/setup-internet.sh` (internet + router checks for any router),
  `proxmox/install-pve-exporter.sh` (containers/VMs via a read-only Proxmox token), `ups/install-ups-remote.sh` (a UPS
  shared over the network by a NAS). They edit prometheus.yml safely: backup, promtool check, automatic roll-back.
* AI alert emails for Proxmox hosts now include swap, CPU temperature and containers near their limit.

## Hub 2.15.1 (13 Dec 2026)
Upgrade on Settings > Hub upkeep > Upgrade the hub (pick hub-2.15.1.tar.gz). Includes everything in 2.15.0.
* **"Use only the DCs" button** next to each DNS weak spot in the DC resilience check (Customer > Active Directory):
  sets the machine's DNS servers to the two domain controllers, checks it can still find the domain and puts the old
  servers back if not. Laptops are refused (they move between networks: fix the office router's DHCP instead).
  Also under each machine's Fix it > Other fixes, with "DNS servers from DHCP again" to undo.

## Hub 2.15.0 (13 Dec 2026)
Upgrade on Settings > Hub upkeep > Upgrade the hub (pick hub-2.15.0.tar.gz), then INSTALL-GUIDE Part S.
* **Microsoft 365 / Entra checks** (Customer > Security): Entra Connect sync stopped, admins and users without MFA,
  inbox rules forwarding mail outside the company, risky users, too many Global Admins, unused licences, app secret expiry.
* **Sophos Central link**: each device's Sophos health, tamper protection and open alerts, on Customer > Security and on
  each machine's Health tab; new high/medium alerts are emailed (high ones pushed to your phone).
* **New device alert**: the routers' ARP tables are watched; a device never seen before is emailed once and listed with
  Known / Forget buttons. Windows machines with the agent are recognised automatically.
* **UPS monitoring** (APC on USB into the Proxmox box, via NUT): Overview card, alerts for power cut, low battery,
  battery replacement, overload and short runtime, and an optional clean shutdown of the Hyper-V hosts during long power cuts.
* New problems from all of these are reported once (not every 15 minutes) and the serious ones go to your phone.

## Hub 2.14.1 (13 Dec 2026)
Upgrade on Settings > Hub upkeep > Upgrade the hub (pick hub-2.14.1.tar.gz).
* Fixed: the Overview page showed "unsupported operand type(s) for -: 'float' and 'str'" after 2.14.0.

## Hub 2.14.0 (13 Dec 2026)
Upgrade with: `cd /root && rm -rf step3 && tar xzf hub-2.14.0.tar.gz && sh step3/upgrade.sh` (the last time by hand), then INSTALL-GUIDE Part R.
New **Settings > Hub upkeep** tab:
* **Backups.** The hub backs up its own settings, secrets and history every night (14 kept, optional copy to a NAS share),
  and can check that Proxmox backed up the hub and customer containers. A missing backup is reported like any hub problem.
* **One-click upgrade.** Pick the hub-X.Y.Z.tar.gz file and press Upgrade: the hub checks the file, backs itself up,
  installs it and restarts. No more scp.
* **Phone notifications** through the free ntfy app: critical alerts (and hub problems) arrive on your phone, tap to open the machine.
* **HTTPS** on port 8443 with the hub's own certificate (install it once to stop the browser warning); plain http can
  redirect there.

## Hub 2.13.0 / Agent 1.3.1 (13 Dec 2026)
Upgrade with: `cd /root && rm -rf step3 && tar xzf hub-2.13.0.tar.gz && sh step3/upgrade.sh`, then copy agent-1.3.1 to the share
and press "Update agents on all" (then INSTALL-GUIDE Part Q).
* **Slim down Windows.** One fix (Fix it > Apps and settings, or Customer > Agents > "Slim down all machines") switches
  off telemetry, widgets, Edge running in the background, Bing in Start search, Copilot and Recall, Xbox services and
  game recording, unused services (Fax, Maps, Retail Demo, Insider) and PowerShell 2.0, removes Microsoft consumer apps
  (Xbox, Solitaire, Clipchamp, News, ...), and makes PCs share Windows updates on the local network (saves Riverside's 5G data).
  Search, printing, OneDrive, the Store, work Teams, Outlook and WhatsApp are untouched; nothing restarts. Undo is under Other fixes.
* Agent 1.3.1 reports which machines are slimmed down, so the button disappears once it's done.

## Hub 2.12.0 / Agent 1.3.0 (13 Dec 2026)
Upgrade with: `cd /root && rm -rf step3 && tar xzf hub-2.12.0.tar.gz && sh step3/upgrade.sh` (then INSTALL-GUIDE Part P).
* **Always-on laptop VPN (WireGuard), set up from the hub.** Customer > Agents > Laptop VPN: save the main router's
  WireGuard public key once, then "Set up the VPN on all laptops" (or one laptop: Fix it > Laptop VPN). Each laptop gets
  WireGuard (official signed installer), its own key made on the laptop, a tunnel that runs from boot (before logon),
  and a task that pauses the tunnel at the main office and Riverside (recognised by the office routers' MAC addresses,
  which the hub finds itself). The hub lists exactly what to add on the main DrayTek for each laptop
  (Remote Dial-in User, peer public key, static IP) and tracks which are done. "Remove the laptop VPN" for retired laptops.

## Hub 2.11.3 / Agent 1.3.0 (12 Dec 2026)
Upgrade with: `cd /root && rm -rf step3 && tar xzf hub-2.11.3.tar.gz && sh step3/upgrade.sh`
* When the SMBv1 client is already off but the old Computer Browser service still runs, the button now says
  "Switch off Computer Browser" instead of "Switch off SMBv1 client".
* After SMBv1, Wake-on-LAN, BitLocker and local-admin fixes, the machine re-reports straight away, so a fix that's done
  disappears from Fix it within a couple of minutes instead of the next morning.

## Hub 2.11.2 / Agent 1.3.0 (12 Dec 2026)
Upgrade with: `cd /root && rm -rf step3 && tar xzf hub-2.11.2.tar.gz && sh step3/upgrade.sh`
* RustDesk now has one place on each machine: Fix it > **Remote control (RustDesk)** shows whether it's installed (and
  its ID) and has one button, "Install and set up". It works even before the server settings are saved (then it just
  installs, and says what's still needed). Typing RustDesk into Install software does the same thing.
* Install software / Update all: if winget's catalogue on the machine is broken ("No package found"), the hub resets
  it and tries once more automatically, then says plainly what to do if it still fails.

## Hub 2.11.1 / Agent 1.3.0 (12 Dec 2026)
Upgrade with: `cd /root && rm -rf step3 && tar xzf hub-2.11.1.tar.gz && sh step3/upgrade.sh`
* Install software / Find / Update all apps: refresh the winget catalogue first and use the winget source only.
  As SYSTEM the catalogue was often stale, giving "No package found" (exit code 2316632084). Exit codes are explained.
* Set up RustDesk: if winget can't install it, downloads the official signed RustDesk installer from RustDesk's
  GitHub releases instead (refuses it if the signature isn't valid).

## Hub 2.11.0 / Agent 1.3.0 (12 Dec 2026)
Upgrade the hub with: `cd /root && rm -rf step3 && tar xzf hub-2.11.0.tar.gz && sh step3/upgrade.sh`, then copy the
`agent` folder from agent-1.3.0.zip to the share and press "Update agents on all online machines now" (Customer > Agents).
* **High performance power plan** for desktop PCs and servers (laptops are left alone). The agent reports each
  machine's power plan; the Overview shows "power saving on" where it isn't High performance; Fix it > Apps and settings
  > "Switch to High performance" fixes one machine and Customer > Agents > Power plans does them all. Sleep and
  screen-off times are kept. PCs that only offer Balanced (Modern Standby) get the "Best performance" power mode.
* INSTALL-GUIDE Part O: the Group Policy that keeps it that way, and the server BIOS setting.

## Hub 2.10.0 / Agent 1.2.5 (12 Dec 2026)
Upgrade with: `cd /root && rm -rf step3 && tar xzf hub-2.10.0.tar.gz && sh step3/upgrade.sh` (see INSTALL-GUIDE Part N).
* **RustDesk set-up from the hub.** Save your RustDesk server's config string and a permanent password once
  (Customer > Agents > RustDesk). Then "Set up RustDesk" on a machine's Fix it tab (Software), or "Set up RustDesk on
  all" for every PC and laptop (or PCs, laptops and servers, never domain controllers): installs RustDesk if missing,
  applies your server and the password as SYSTEM, and shows the RustDesk ID. The password is never shown, logged or emailed.

## Hub 2.9.1 / Agent 1.2.5 (12 Dec 2026)
Upgrade with: `cd /root && rm -rf step3 && tar xzf hub-2.9.1.tar.gz && sh step3/upgrade.sh`
* Router traffic figures fall back to the older 32-bit counters if a DrayTek doesn't report the 64-bit ones.

## Hub 2.9.0 / Agent 1.2.5 (12 Dec 2026)
Upgrade the hub with: `cd /root && rm -rf step3 && tar xzf hub-2.9.0.tar.gz && sh step3/upgrade.sh`, then set up the
container and routers with INSTALL-GUIDE Part M (network-probes.tar.gz). The agent is unchanged.
* **Internet, VPN and DrayTek routers.** The BWL container tests the internet every 30 seconds (ping 1.1.1.1 / 8.8.8.8
  and a web request) and pings the Riverside router across the VPN; both DrayTeks are read over SNMP (read-only) for
  internet connection status, traffic, errors, drops and uptime.
* New "Internet and network" section on the Overview, one card per office.
* New alerts: internet down / was down (with minutes), packet loss, slow internet, VPN to Riverside down, router
  restarted, internet connection down, dropping repeatedly, or with line errors. Alert emails for these explain
  the network situation and link to the router.
* The weekly report includes internet and router figures.

## Hub 2.8.4 / Agent 1.2.5 (12 Dec 2026)
Upgrade the hub with: `cd /root && rm -rf step3 && tar xzf hub-2.8.4.tar.gz && sh step3/upgrade.sh`, then copy the
`agent` folder from agent-1.2.5.zip to the share.
* The agent installer now stops straight away with a clear message if it isn't run as an administrator, instead of
  failing half-way in the Windows installer (error 1925 / 1603).

## Hub 2.8.3 / Agent 1.2.4 (12 Dec 2026)
Upgrade with: `cd /root && rm -rf step3 && tar xzf hub-2.8.3.tar.gz && sh step3/upgrade.sh`
* Emails are retried (after 15, 30 and 45 seconds) when the hub briefly can't reach the mail server, instead of being
  lost and raising "AI alert assistant failed to send an alert email". A wrong mail password still fails at once.

## Hub 2.8.2 / Agent 1.2.4 (12 Dec 2026)
Upgrade with: `cd /root && rm -rf step3 && tar xzf hub-2.8.2.tar.gz && sh step3/upgrade.sh`
* When switching off SMBv1 on a server is blocked by a domain controller, the message now says plainly that
  "Switch off SMBv1 client" on a DC only switches off Computer Browser (never the SMB client or Workstation service).

## Hub 2.8.1 / Agent 1.2.4 (12 Dec 2026)
Upgrade the hub with: `cd /root && rm -rf step3 && tar xzf hub-2.8.1.tar.gz && sh step3/upgrade.sh`, then copy the
`agent` folder from agent-1.2.4.zip to the share and press "Update agents on all online machines now" (Customer > Agents).
* **Update counts no longer go stale.** windows_exporter only re-read the pending Windows updates every 6 hours, so
  after a restart, or when Windows Update found new updates, the hub could show fewer than Windows (e.g. BWLDC001
  showed only an optional driver while 3 updates were waiting). Agent 1.2.4 makes it re-check hourly (it reinstalls
  windows_exporter once to apply this; the hub shows the machine as down for a few seconds).
* New fix **Refresh the update list** (Fix it > Windows Update): lists what Windows Update has waiting on the machine
  right now and makes the hub's count catch up within about 2 minutes.

## Hub 2.8.0 / Agent 1.2.3 (12 Dec 2026)
Upgrade with: `cd /root && rm -rf step3 && tar xzf hub-2.8.0.tar.gz && sh step3/upgrade.sh`, then see INSTALL-GUIDE Part L (HP section).
* **HP Gen10+ firmware installs.** HPE has made the Service Pack for ProLiant free for Gen10 and later (since 2020).
  Put the SPP on the file share and set `spp_path` in remote.json. "Check" then runs HPE Smart Update Manager's
  preview report, and "Approve" installs at the next patch night in that server's own slot, the same as Dell,
  restarting it if needed. Gen9 and older stay check-only (their SPP still needs a contract).

## Hub 2.7.0 / Agent 1.2.3 (12 Dec 2026)
Upgrade with: `cd /root && rm -rf step3 && tar xzf hub-2.7.0.tar.gz && sh step3/upgrade.sh`, then see INSTALL-GUIDE Part L.
* **Firmware for Dell and HP servers** (Fix it > "Firmware (Dell / HP)", physical servers only).
  * Dell: "Check" runs Dell System Update in preview mode (read-only) and lists BIOS, iDRAC, RAID, network and driver
    updates. "Approve" queues them for the next patch night: they run in that server's own slot after its Windows
    updates, then the server restarts if needed. Both Hyper-V hosts are never done together. Results go in the patch
    night email and on the machine's Fix it tab.
  * HP/HPE: read-only check (BIOS/ROM version and age, iLO, HPE Smart Update Tool status) with what to do.
* Fixed: app installs/updates from the hub (winget) could fail to start because of how Windows' cmd handles quotes
  around a path with spaces.
* Fixed: two harmless Python warnings in the "Working on it" box code.

## Hub 2.6.1 / Agent 1.2.3 (12 Dec 2026)
Upgrade with: `cd /root && rm -rf step3 && tar xzf hub-2.6.1.tar.gz && sh step3/upgrade.sh`
* **"Working on it" box.** Every button that runs something (fixes, checks, Live check, restarts, reports) now shows a
  box with a spinner, what it's doing and on which machine, a progress bar and a seconds counter. The button is
  disabled so it can't be pressed twice.

## Hub 2.6.0 / Agent 1.2.3 (12 Dec 2026)
Upgrade with: `cd /root && rm -rf step3 && tar xzf hub-2.6.0.tar.gz && sh step3/upgrade.sh`, then follow INSTALL-GUIDE Part K.
* **Proxmox and Linux hosts.** Monitored with node_exporter (new `linux` job on the customer Prometheus). The Overview has a
  "Proxmox and Linux hosts" section: CPU, memory and disk meters, ZFS pool and SMART disk health, pending updates,
  restart needed, uptime and an "Open Proxmox" link.
* New alerts: LinuxHostDown, LinuxDiskSpaceLow / Critical, LinuxMemoryLow, LinuxHighCPU, ZFSPoolDegraded,
  LinuxDiskFailing (SMART), LinuxRebootRequired (after 7 days), LinuxUpdatesPending (after 14 days), LinuxClockOutOfSync.
* AI alert emails and the weekly report understand Linux hosts. Their emails offer "Open Proxmox" instead of Live check.
* New files: `step4/customer/prometheus-linux-job.yml`, `step4/customer/targets-proxmox.yml`.
* **Network card check** (read-only, new): answers the NetworkErrors alert. Checks link speed, duplex, forced speed
  settings, whether errors are still rising (20-second sample), link drops in the last 7 days, driver age and which
  Hyper-V switch uses the card, then gives a verdict: fix the connection / keep an eye on it / healthy. It's the
  "Approve fix" button on NetworkErrors emails and alerts, and under Fix it > Network and time.

## Hub 2.5.0 / Agent 1.2.3 (12 Dec 2026)
Upgrade with: `cd /root && rm -rf step3 && tar xzf hub-2.5.0.tar.gz && sh step3/upgrade.sh`, then follow INSTALL-GUIDE Part J.
* **Several sites per customer.** `subnet_prefix` in remote.json can be a list (e.g. main office and Riverside), so
  remote actions, fixes and Wake-on-LAN work on PCs at the second office over the site-to-site VPN.
* Machines with a `site` label show it as a badge (e.g. "Riverside") on the Overview, the machine list and the machine page.
* New target file `step4/customer/targets-riverside.yml`.

## Hub 2.4.1 / Agent 1.2.3 (12 Dec 2026)
Upgrade with: `cd /root && rm -rf step3 && tar xzf hub-2.4.1.tar.gz && sh step3/upgrade.sh`
* "Switch off SMBv1" on a **domain controller** now only turns the protocol off (immediately, no restart). It no longer
  removes the SMB1 Windows component there, because on Server 2016 that also removes the SMBv1 client driver.

## Hub 2.4.0 / Agent 1.2.3 (12 Dec 2026)
Upgrade the hub with: `cd /root && rm -rf step3 && tar xzf hub-2.4.0.tar.gz && sh step3/upgrade.sh`, then copy the
`agent` folder from agent-1.2.3.zip to the share and press "Update agents on all online machines now".
* **Fix it only shows the fixes a machine needs.** These buttons now appear only where they apply:
  * Switch off SMBv1 client: only if the SMBv1 client or Computer Browser is still on
  * Turn on BitLocker: only on laptops that aren't encrypted
  * Set up Wake-on-LAN: only on PCs not yet set up
  * Update antivirus definitions: only where Defender is the active antivirus, not Sophos
  * Force AD replication: only on DCs
  * Update the agent: only when it's behind
  * Repair the monitoring data files: only when they've stopped updating

  Everything else is under a folded "Other fixes" section, so nothing is out of reach.
* Agent now reports whether the SMBv1 client and the Computer Browser service are on.

## Hub 2.3.1 / Agent 1.2.2 (12 Dec 2026)
Upgrade the hub with: `cd /root && rm -rf step3 && tar xzf hub-2.3.1.tar.gz && sh step3/upgrade.sh`, then copy the
`agent` folder from agent-1.2.2.zip to the share and press "Update agents on all online machines now".
* The "restart needed" badge is short now (e.g. "restart needed: files: Sophos"). Hover over it for the full folder
  path. Long badges no longer run outside the card.
* Fixed the odd "*1\??\" prefix on file paths in the restart reason.

## Hub 2.3.0 / Agent 1.2.1 (12 Dec 2026)
Upgrade the hub with: `cd /root && rm -rf step3 && tar xzf hub-2.3.0.tar.gz && sh step3/upgrade.sh`
Agent: copy the `agent` folder from agent-1.2.1.zip over the one on the share, then press "Update agents on all online
machines now" (Customer > Agents).
* **"Restart needed" now says why**: Windows Update, a Windows component or feature change, a computer rename, or
  "Files being replaced in <folder>" (shows which program). Entries that only delete temp files no longer count, so
  installers tidying up don't trigger it. The reason shows on the Overview badge (hover for the full text), and is
  passed to the AI.
* **Optional driver updates** (e.g. "HP - Printer - 4/22/2009") get their own grey "optional drivers" badge and no
  longer count as pending updates, in the "waiting over 14 days" alert or in the monthly report. Windows itself treats
  them as optional.

## Hub 2.2.0 / Agent 1.2.0 (12 Dec 2026)
Upgrade with: `cd /root && rm -rf step3 && tar xzf hub-2.2.0.tar.gz && sh step3/upgrade.sh`
* **Domain controller resilience check** (Customer > Active Directory > Run resilience check, read-only). It answers
  "if one DC goes down, does everything carry on?" by checking:
  * which DNS servers every online machine uses and every Windows DHCP scope hands out
  * that both DCs are global catalogs, run DNS and are registered in DNS
  * who holds the FSMO roles

  It flags anything that only knows one DC, mixes in router or internet DNS, or is a DC that only asks itself. Weak
  spots are also listed in the weekly AD email.

## Hub 2.1.0 / Agent 1.2.0 (12 Dec 2026)
Upgrade with: `cd /root && rm -rf step3 && tar xzf hub-2.1.0.tar.gz && sh step3/upgrade.sh` (includes everything in 2.0.0)
* **AD clean-up (auto-heal)** on Customer > Active Directory. Stale users (90+ days) can be disabled and stale computers
  (60+ days) disabled, then deleted 30 days later. Each can be set to Ask me (tick boxes and a button, the default),
  Automatic (runs daily at 06:45 and emails you what it did) or Off. There is a "Never touch" list for scanners, service
  accounts and kit that's off on purpose.
  Safety checks:
  * Users are never deleted.
  * Servers are never handled automatically.
  * Never touched: admins and ex-admins, built-in and sync accounts, the hub's account, DCs, and machines that are online.
  * Users whose password changed recently are skipped, since they're probably using Microsoft 365.
  * Everything is re-checked on the DC at the moment of change and noted in the object's Description.
  * Only computers the hub disabled itself get deleted. Their BitLocker keys and LAPS password are saved on the hub first
    (/var/lib/alert-assistant/ad-deleted, readable by root only).
* **Fixed (serious): "Switch off SMBv1 client" could stop the Workstation service, and with it Netlogon.** On a domain
  controller that stops it authenticating (RDP "domain controller cannot be contacted", error 1203). On a DC the fix now
  only switches off the Computer Browser service. Everywhere else it removes the SMBv1 driver from Workstation's start-up
  dependencies, checks that Workstation and Netlogon are running afterwards, and rolls the change back if they aren't.
* Scheduled jobs (vulnerability watch, reports, patch nights, clean-up) now wait up to 5 minutes for Prometheus when it's
  restarting, instead of failing with "503 Service Unavailable".

## Hub 2.0.0 / Agent 1.2.0 (12 Dec 2026)
Upgrade with: `cd /root && rm -rf step3 && tar xzf hub-2.0.0.tar.gz && sh step3/upgrade.sh`
No agent change. **New layout: four tabs plus a "Find a machine" box** in the header. Nothing was removed, and old
links (including those in emails you already have) still work: they go to the matching place in the new layout.
* **Overview:** alerts that need you (with Fix and Ignore) and the machine cards. Click a machine name to open it.
  Hub health only shows here when something is wrong.
* **Machines:** one page per machine with a header (status, Remote control, Live check, Restart, or Wake up when it's
  off), its own alerts, and four tabs:
  * *Health:* Live check and History (the old Investigate page).
  * *Fix it:* every fix grouped by topic (Windows Update and restarts, Disk, Services and printing, Network and time,
    Security, Apps, Monitoring agent), each with a one-line description. Fixes that could disturb someone ask you to
    confirm first. Only fixes that apply to that kind of machine are shown.
  * *Users & access:* local administrators.
  * *Activity:* update jobs and everything done to that machine.
* **Customer:** Patch nights, Active Directory, Security (CVE check and findings), Reports, Agents (versions per
  machine, "update all", Wake-on-LAN set-up for all PCs) and Activity.
* **Settings:** Auto-heal, Ignored alerts, Hub health, Technical queries.
* After pressing a button you come back to the same tab, with the result at the top.
* The "Switch off SMBv1" refusal now spells out that it needs the *other* fix ("Switch off SMBv1 client") on the
  named machines first, and what to do when two servers name each other.

## Hub 1.7.0 / Agent 1.2.0 (12 Dec 2026)
Upgrade with: `cd /root && rm -rf step3 && tar xzf hub-1.7.0.tar.gz && sh step3/upgrade.sh`
* **"Switch off SMBv1" now explains itself.** When devices still use SMBv1, it lists each device with how often it used
  SMBv1 and when (first and last). It also shows any open SMBv1 connection with its user and files (for example SYSVOL).
  The hub then checks each Windows client: whether its SMBv1 client is on, whether the old Computer Browser service is
  running (the usual culprit), and whether it's using SMBv1 right now and to which share. Devices that aren't monitored
  are flagged as a likely printer, scanner or NAS.
* New fix **Switch off SMBv1 client**. It refuses if the machine is using SMBv1 at that moment. Once the hub has fixed a
  client, that client's old audit entries no longer block switching SMBv1 off on the server.
* Error messages from Windows no longer include PowerShell's "At line / CategoryInfo" clutter, and long results keep their
  line breaks.

## Hub 1.6.1 / Agent 1.2.0 (12 Dec 2026)
Upgrade with: `cd /root && rm -rf step3 && tar xzf hub-1.6.1.tar.gz && sh step3/upgrade.sh`
* The Gemini free-tier limit (about 20 AI requests a day) no longer breaks things:
  * When the main model's quota runs out, the hub tries Gemini Flash-Lite once, which has its own quota. After that it
    stops asking for an hour.
  * The vulnerability watch no longer "fails" when the AI is out of quota. It keeps the new CVEs and checks them on its
    next run, which is now every 6 hours. If they're still unchecked after 2 days, it emails you.
  * Alert emails already fall back to standard advice. A new setting, `AI_ALERT_SEVERITIES=critical`, saves quota by
    only using AI for critical alerts.

## Hub 1.6.0 / Agent 1.2.0 (11 Dec 2026)
Upgrade with: `cd /root && rm -rf step3 && tar xzf hub-1.6.0.tar.gz && sh step3/upgrade.sh` (also installs the new alert rules).
* **Auto-heal** (Hub health > Auto-heal). For each fix you choose what happens when its alert fires:
  * **Ask me** (default): the email has an Approve fix button.
  * **Automatic, then tell me**: only offered for safe fixes.
  * **Off**.

  A fix never runs automatically twice in 6 hours on the same machine. If the problem comes back, you're asked instead.
* **Patch nights also update apps** (Chrome, Zoom, Adobe and so on) on all machines, PCs included. You can untick this
  per customer. App updates run before the Windows updates.
* **BitLocker**: new alert LaptopNotEncrypted and a "Turn on BitLocker" fix. The recovery key is saved to AD (and to Entra
  when possible) before anything else. If the key can't be saved, BitLocker is switched back off.
* **Admin-rights watch**: new alert DomainAccountIsLocalAdmin (PCs), with a one-click Remove.
* **Overdue restarts**: new alert PCRestartOverdue, for PCs that have needed a restart for 7+ days. Its fix restarts
  the PC at 03:00, and auto-heal can do that for you.
* **Active Directory page** (Hub health > Active Directory): locked-out users with an Unlock button, passwords expiring
  in 14 days, users inactive for 90+ days, and computers not seen for 60+ days. A weekly "AD housekeeping" email goes
  out with the weekly report.
* The Manage page layout is tidied up, and new `upgrade.sh` does a whole hub upgrade in one command.
* Agent 1.2.0 reports laptop/desktop, BitLocker and TPM status, and domain accounts in local Administrators.

## Hub 1.5.0 / Agent 1.1.2 (11 Dec 2026)
* **Install software** on the Manage page. Type a winget ID, or pick a common app from the list, and press Install.
  Or type part of a name and press Find to look up the ID. It installs for all users as SYSTEM, so there's no admin
  prompt, and it's logged and emailed.
* **Update all apps**: updates Chrome, Zoom, Adobe Reader and the other apps winget knows about, silently.
* Needs winget (App Installer), which Windows 10 and 11 have. Servers usually don't.

## Hub 1.4.0 / Agent 1.1.2 (11 Dec 2026)
* **Local administrators** page: there's a link on each machine's Manage page. It lists the Administrators group live
  from the machine, with a **Remove** button for each domain account, and for deleted accounts that only show as a
  SID. Each removal asks you to confirm and is logged and emailed.
  * It never removes local accounts, Domain or Enterprise Admins, or the hub's own WinRM account.
  * On domain controllers the page is view-only.

## Hub 1.3.1 / Agent 1.1.2 (11 Dec 2026)
* "Remote control" (RustDesk) button next to the machine name on the Manage page.

## Hub 1.3.0 / Agent 1.1.2 (11 Dec 2026)
* Fix for "windows_exporter 'textfile' collector is failing". The usual cause is a series written twice in one of the
  agent's files: for example, an app listed twice in Programs and Features, or antivirus registered twice in Security
  Center. windows_exporter then rejects the whole file.
  * Agent 1.1.2 removes duplicate and broken lines itself before saving, in all three scripts.
  * New fix **Repair the monitoring data files**. It's the Fix link on that alert, and it's also on the Manage page. It
    cleans the existing files now, checks that the exporter reads them again, and shows what was wrong.

## Hub 1.2.1 / Agent 1.1.1 (11 Dec 2026)
* The agent installer now keeps its own log, C:\ProgramData\monitoring\agent-install.log, separate from the MSI log
  in install.log. The log shows which version it installed and from where.

## Hub 1.2.0 / Agent 1.1.0 (11 Dec 2026)
* **Disk health check** (the "Fix" link on DiskOrFilesystemErrors alerts, and on every Manage page). It's read-only. It
  shows SMART and reliability data (health, wear, temperature, uncorrectable errors, failure prediction), the last 30
  days of disk and NTFS errors, and an online scan of each drive. It ends with one verdict: Healthy, Keep an eye on it,
  Repair the file system, or Replace the disk, plus what to do.
* **Repair disk errors**: runs chkdsk /f at a 03:00 restart. It refuses if the disk hardware looks like it's failing,
  because repairing a dying disk can lose data.
* Agent: disk/NTFS alerts now only count real warnings and errors from the disk and NTFS drivers. Before, they also
  counted other programs that reuse the same event numbers, and NTFS's "volume is healthy" notices. Some
  DiskOrFilesystemErrors alerts were false alarms because of this.

## Hub 1.1.1 / Agent 1.0.0 (11 Dec 2026)
* Clearer message from "Update agents on all" when nothing could be started.

## Hub 1.1.0 / Agent 1.0.0 (11 Dec 2026)
* Push agent updates from the hub, with no restart needed: "Update the monitoring agent now" on a machine's
  Manage page, or "Update agents on all online machines now" on the Overview's Hub health card. Needs two new
  lines in remote.json (INSTALL-GUIDE Part I).

## Hub 1.0.0 / Agent 1.0.0 (11 Dec 2026)
First numbered release. It includes everything built so far: alerts with AI advice, weekly and monthly reports,
Investigate, Live check, Updates and patch nights, one-click fixes, the security/CVE watch, backup checks, noise
control, self-checks, Wake-on-LAN (including Wi-Fi-only PCs), the RustDesk Remote button, and long-script support
for WinRM (the "command line is too long" fix).
