# step4: the Windows agent and the site kits

* `agent/`: the Windows agent (agent version in `agent/VERSION.txt`).
* `customer/`: the site kits that run on each site's box (Prometheus, network, switches, Proxmox, UPS, server
  hardware) and the site helper.
* `hub/`: an old copy of the security rules (the hub's live rules are in `../step3/hub-config/`).

## The normal way (hub 2.75.0 and later)

You don't need to copy anything by hand any more:

1. **Settings > Customers > Add a customer** sets up the site box with one paste (Proxmox container, Hyper-V VM,
   Windows services, Docker on a NAS, or no site box). INSTALL-GUIDE Part AW.
2. **Customer > Agents > Put the agent on every PC** puts the agent on: through the domain controller's startup
   Group Policy on a domain, or with one set-up file (`TITT-Setup-<customer>.cmd`) to double-click on each workgroup
   PC. Windows VMs on a Proxmox host the hub looks after get it through the host. New agents join the job channel
   and are approved by themselves.
3. New agent versions go out from **Customer > Agents > Update now**, or at each machine's next restart.

The **site helper** (`customer/site/titt_site.py`, every 2 minutes on the site box) keeps the site's Prometheus set
up the way the hub wants (machine list, renamed PCs, new addresses, switches, hardware cards, router uptime), so
nothing in `customer/` normally needs running by hand. Switches, iDRAC/iLO and the phone system are added from
**Customer > Agents > Extras**. A UPS on a NAS still uses `customer/ups/install-ups-remote.sh`.

## What the agent installs

`Install-Monitoring.ps1` (safe to run at every boot) installs windows_exporter with the right collectors, opens port
9182 only to the site's Prometheus, and sets up these SYSTEM tasks:

| Task | Script | What it reports |
|---|---|---|
| Monitoring inventory (03:00, at start-up, and after a fix) | `Write-Inventory.ps1` | Windows build, updates, software, roles, Defender, firewall, SMBv1, the computer's own name |
| Monitoring events (every 15 min) | `Write-Events.ps1` | Errors, crashes, disk event counts, failed sign-ins, admin-group changes, new services |
| Monitoring backups (hourly) | `Write-Backup.ps1` | Acronis and Windows Server Backup results, Hyper-V checkpoints |
| CPU temperature (optional) | `Write-CpuTemp.ps1` + `lhm/` | CPU, GPU and disk temperatures and power sensors (LibreHardwareMonitor) |
| TITT job agent | `TITT-Agent.ps1` | Fetches signed jobs from the hub over HTTPS, and sends event log lines when the hub keeps logs ([docs/job-channel.md](../docs/job-channel.md)) |

`Invoke-UpdateJob.ps1` installs Windows updates for patch nights and update jobs, `Read-Minidump.ps1` names the
driver behind a blue screen, and `Report-Problem.ps1` is the staff "Report a PC problem" shortcut (off by default).
The tasks run on battery, so laptops keep reporting.

Parameters for running it by hand: `-PrometheusIP` (the site box), `-MsiPath` (no internet on the machine), and for
the job channel `-HubUrl -HubPin -Customer -EnrollToken` (Customer > Agents > Job channel shows the exact line).
`-EnableRemoteUpdates` opens WinRM for the hub, for customers that still use it.

---

## By hand (the original notes, 11 Dec 2026)

The rest of this page is how the first site was set up before the hub did it. It still works, but the hub's
buttons above are easier. Addresses below are examples.

## On each Windows machine (hosts, VMs, PCs)

Copy the `agent` folder somewhere the machine can read (e.g. a share on the file
server: `\\FILESERVER\it$\monitoring\agent`) and run **as Administrator**:

```
powershell -ExecutionPolicy Bypass -File \\FILESERVER\it$\monitoring\agent\Install-Monitoring.ps1 -PrometheusIP 192.168.60.21
```

It detects the machine type, installs/upgrades windows_exporter 0.32.2 with the right
collectors (Hyper-V hosts get `hyperv`, everything gets `update`, `process`, `textfile`),
allows port 9182 **only** from the Prometheus server, and sets up a nightly
"Monitoring inventory" task (03:00 and at start-up) that records:

* Windows build and patch level, installed KBs, reboot pending
* installed software + versions, Windows roles, IIS sites, .NET Framework version
* Defender status / signature age / other antivirus, firewall profiles, SMBv1

and a "Monitoring events" task (every 15 min) that summarises the last 24h of the
event log: errors by source, crashes/unexpected shutdowns, disk and NTFS errors,
service crashes, failed logons (which account, from where), lockouts, accounts
added to admin groups, new services, security log cleared.

No internet on the machine? Download the MSI once and add `-MsiPath \\share\windows_exporter-0.32.2-amd64.msi`.

**Group Policy (zero-touch for PCs):** Computer Configuration → Policies → Windows
Settings → Scripts → Startup → PowerShell Scripts → add `Install-Monitoring.ps1` with
parameters `-PrometheusIP 192.168.60.21 -MsiPath \\FILESERVER\it$\monitoring\windows_exporter-0.32.2-amd64.msi`.
It's safe to run at every boot.

## On the customer Prometheus (192.168.60.21)

1. Replace the `windows` job in `/etc/prometheus/prometheus.yml` with
   `customer/prometheus-windows-job.yml`, then:
   ```
   mkdir -p /etc/prometheus/targets
   # copy targets-hosts.yml, targets-servers.yml, targets-workstations.yml there as hosts.yml etc.
   # and put the real computer names in them
   /usr/local/bin/promtool check config /etc/prometheus/prometheus.yml && systemctl restart prometheus
   ```
2. From then on, adding a machine = add its name to the right list file. No restart.

## On the hub (10.0.80.115)

```
cp hub/security_hygiene_rules.yml /etc/prometheus/rules/
chown prometheus:prometheus /etc/prometheus/rules/*.yml
promtool check config /etc/prometheus/prometheus.yml && systemctl restart prometheus
```
New alerts: restart pending 3+ days, antivirus off, old virus definitions, firewall off,
SMBv1 on, inventory not updating, crashes/unexpected shutdowns, disk/NTFS errors,
security log cleared, account added to admin group, new service on a server,
100+ failed logons a day. (Already included if you install the latest step 3 bundle.)

## Backup and checkpoint checks (Write-Backup.ps1)
Installed by Install-Monitoring.ps1 as the hourly task "Monitoring backups". Records the last
successful/failed Acronis backup (needs the backup plan option "Windows event log" switched on),
Windows Server Backup results, and Hyper-V checkpoints with their age (hosts).
