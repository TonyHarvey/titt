# Step 3: AI alert emails + weekly health report

## What it does

```
customer Prometheus ──remote_write──► hub Prometheus ── evaluates customer_rules.yml for ALL customers
                                            │
                                    hub Alertmanager ──webhook──► alert-assistant (127.0.0.1:5001)
                                            │                         │ 1. pulls a snapshot of the machine from Prometheus
                                            │                         │ 2. asks Claude for diagnosis + fix + prevention
                                            │                         └ 3. emails you (plain email if Claude is unavailable)
                                            └─(assistant itself broken)──► plain email
weekly-report.timer (Mon 07:00) ──► one "health & preventative actions" email per customer
```

* Alerts now run **on the hub** for every customer, so new customers get alerts
  automatically with no rule copying.
* Each new alert costs one Claude call (cached for 24h, so repeats/reminders are free).
  Resolved alerts are a short plain email.
* What is sent to Claude: the alert, hostnames, disk/CPU/memory figures, service
  names, pending update titles and VM names. No passwords or file contents.

## Install (on the hub container, 10.0.80.115)

1. Get a Claude API key at https://platform.claude.com (Settings → API keys) and add
   a small amount of credit. Expect pence per alert and well under £1 per weekly report.
2. Copy `step3-alert-assistant.tar.gz` to the hub and run:
   ```
   tar xzf step3-alert-assistant.tar.gz && cd step3 && bash install.sh
   ```
3. Edit `/etc/alert-assistant/config.env`: API key, the hub admin password, and the
   Gmail settings (`chmod 640` is set for you).
4. Copy your email settings into `hub-config/alertmanager.yml`, then
   ```
   cp hub-config/alertmanager.yml /etc/alertmanager/
   amtool check-config /etc/alertmanager/alertmanager.yml && systemctl restart alertmanager
   systemctl start alert-assistant weekly-report.timer
   ```
5. On each **customer** Prometheus, add the `write_relabel_configs` block from
   `customer-remote-write-addition.yml` under `remote_write`, check config, restart.

## Test it

* Send a fake alert:
  ```
  amtool alert add TestAlert severity=warning customer="Brightwell Ltd" instance=BWLHV003 \
    --annotation=summary="Test alert, please ignore" --alertmanager.url=http://127.0.0.1:9093
  ```
  An AI-written email should arrive within ~1 minute. `journalctl -u alert-assistant -f` shows progress.
* Weekly report now: `systemctl start weekly-report` (or
  `sudo -u alert-assistant bash -c 'set -a; . /etc/alert-assistant/config.env; cd /opt/alert-assistant/app; /opt/alert-assistant/venv/bin/python weekly_report.py "Brightwell Ltd"'`).

## Investigate a CPU spike (or any busy period)

* Web page: **http://10.0.80.115:8080** (hub admin login). The Overview tab shows every
  machine's health and the active (non-silenced) alerts. On the Investigate tab, pick the machine, the start
  time (UK time) and a window. You get a CPU chart, CPU per VM (Hyper-V hosts),
  the top processes, and an AI explanation with causes, how to confirm and fixes.
* Command line on the hub:
  `cd /opt/alert-assistant/app && sudo -u alert-assistant bash -c 'set -a; . /etc/alert-assistant/config.env; /opt/alert-assistant/venv/bin/python investigate.py bwl BWLHV003 "2026-12-11 02:00" 1h'`
* Top processes need the windows_exporter **process** collector on that machine:
  `msiexec /i windows_exporter-0.32.2-amd64.msi ENABLED_COLLECTORS="[defaults],hyperv,update,process"`
  (leave out `hyperv` on VMs/PCs). Only periods after it's enabled can be investigated.

## Vulnerability watch

* Every day at 07:30 the hub downloads CISA's list of **actively exploited**
  vulnerabilities, compares new entries with each customer's inventory (OS, IIS and
  other roles, software versions, installed and pending updates) and emails a
  `[SECURITY]` alert only when something affects them: which machines, why, and the fix.
* First run looks back 45 days, so expect one catch-up email.
* Check a specific CVE any time on the Security tab (http://10.0.80.115:8080/cve), which also lists
  recent findings, or: `python vuln_watch.py --cve CVE-2026-142748 --email`
* Findings also appear in the weekly report's **Security** section.
* Accuracy depends on the nightly inventory from the step 4 agent; without it only OS,
  IIS and pending updates are known.

## Ignore an alert permanently (e.g. a VM that is meant to be off)

Don't edit the rule files: updates replace them. Add a permanent silence on the hub
instead (it's stored by Alertmanager and survives updates and restarts):
```
amtool --alertmanager.url=http://127.0.0.1:9093 silence add \
  alertname=HyperVVmNotRunning customer=bwl vm="Terminal Server 1" \
  --duration=87600h --author=admin --comment="Intentionally powered off"
amtool --alertmanager.url=http://127.0.0.1:9093 silence query          # list
amtool --alertmanager.url=http://127.0.0.1:9093 silence expire <ID>    # undo
```
The same works for any alert, e.g. `alertname=MachineDown instance=OLDPC`.

## Avoid double emails

The customer's own Alertmanager still emails you plain alerts. Once the hub emails
are working, either turn the customer's email receiver off, or keep it for
`severity="critical"` only as a backup for when the link to the hub is down.

## Files

| Path | Purpose |
|---|---|
| `app/alert_app.py` | webhook → snapshot → Claude → email |
| `app/weekly_report.py` | weekly per-customer report |
| `app/common.py` | Prometheus queries, machine snapshot, email, Claude call |
| `hub-config/customer_rules.yml` | the step 1 rules, adapted to run on the hub for all customers |
| `hub-config/hub_rules.yml` | site silent + assistant health alerts |
| `hub-config/alertmanager.yml` | routes everything through the assistant |

## Fixes, patch nights, noise control, self-checks, monthly report (11 Dec 2026)
* `fixes.py`: fixed catalogue of safe repairs (restart service, disk clean-up, start VM, Defender
  definitions / real-time protection, re-check Windows Update). Signed links in alert emails open
  `/fix` on the hub; nothing runs until you approve. Also under Updates > Quick fixes.
* `noise.py`: alert history, flapping (3+ firings in 6h = one email, then quiet for 12h), and
  "Ignore this alert" links that create Alertmanager silences (`/silences` to list and undo).
* `patch_night.py` + patch-night.timer: monthly patching in waves (servers, then each Hyper-V
  host on its own). Off until switched on under Updates > Patch night. Settings are in
  /var/lib/alert-assistant/patch_nights.json. Check with `python patch_night.py --status`.
* `selfcheck.py` + selfcheck.timer (root, every 5 min): hub services, disk, VPN, customer data,
  alert delivery and scheduled jobs. Emails directly over SMTP. Optional HEARTBEAT_URL (healthchecks.io).
* `monthly_report.py` + monthly-report.timer: customer-ready PDF on the 1st of each month
  (`--to-date` to test). Stored in /var/lib/alert-assistant/reports, listed at `/reports`.
* New rules in customer_rules.yml: backups (BackupFailed, BackupNotRunIn26Hours,
  BackupStatusUnknown, OldHyperVCheckpoint) and agent_health (AgentScriptsNotRunning,
  ExporterCollectorFailing).
