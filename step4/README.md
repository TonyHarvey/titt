# Step 4a: one-click agent install + nightly inventory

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
