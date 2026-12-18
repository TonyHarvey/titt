# step3: the TITT hub

This folder is the hub: the web app, the alert rules, the installer and the services. To install or update a hub,
see the [picture install guide](../docs/guides/INSTALL.md) and [INSTALL-GUIDE.md](../INSTALL-GUIDE.md) Part AC.
This page is for reading or changing the code.

(It started on 11 Dec 2026 as "step 3: AI alert emails + weekly report". The old step-by-step notes that used to be
here are in the CHANGELOG and INSTALL-GUIDE Parts A to E.)

## How a hub runs

```
 site boxes ──remote_write over WireGuard──► Prometheus (:9090, 90 days) ── rules in hub-config/ for every customer
                                                    │
                                              Alertmanager (:9093) ──webhook──► monitoring-hub 127.0.0.1:5001
                                                                                 incidents.py groups alerts (60 s)
                                                                                 alert_app.py: snapshot + AI + email,
                                                                                 push, Zammad, auto-heal
 PCs' job agents ──HTTPS :8443 (via the site box relay :8444)──► /agent/v1/*  agent_jobs.py (signed jobs)
 site helpers ─────HTTPS──────────────────────────────────────► /site/v1/*   site_setup.py (signed bundles)
 browser ─────────:8080 / :8443─────────────────────────────────► web pages   web_*.py
 Android app ─────:8443─────────────────────────────────────────► /api/v1/*   api.py, api_page.py
 optional: Loki + Grafana on 127.0.0.1, Grafana proxied at /grafana/ behind the hub's sign-in
```

| Where | What |
|---|---|
| `/opt/alert-assistant/app` | This `app/` folder, run by the venv in `/opt/alert-assistant/venv` |
| `/etc/alert-assistant/config.env` | Settings and secrets (root and the service only). `config.env.example` lists them |
| `/var/lib/alert-assistant` (`STATE_DIR`) | `hub.db` (SQLite) with every setting, history and log; a few status files the root jobs write; backups; reports |
| `/etc/prometheus`, `/etc/alertmanager` | Prometheus and Alertmanager settings; the rules from `hub-config/` |

## Services

* **`monitoring-hub.service`** runs `hub_main.py`: the web pages, the webhook, the job channel, the app API and a
  scheduler that starts the regular jobs (watchers, reports, vulnerability watch, patch nights...) as their own
  processes. `python3 hub_main.py --run <job>` runs one by hand. Its last results are on Settings > Hub health.
* Jobs that need root stay as small systemd units in `systemd/`: `hub-backup` (nightly, 02:30), `hub-upgrade`
  (Update now), `selfcheck` (every 5 minutes, emails you directly if the hub itself is broken), `onboard`
  (Add a customer: VPN peer, logins, site installer), `hub-logs`, `hub-loki`, `hub-grafana` (Logs and dashboards).
  The `.path` units start a job when the web page drops a request file.

## Rules for changing the code

* **State goes through `store.py`** (`store.load / save / update / append`). Don't open JSON files in `STATE_DIR`
  directly. Files that must stay files are written with `safefile.py` (write a new file, then swap it in).
* **Times are UK time** (`HUB_TZ`, Europe/London by default), on every page, email and schedule.
* **Every page, the app and the emails must agree** on what's wrong and since when: use the shared helpers
  (episodes, the machine map, `disk_health.verdict`, `freshstart`, `expected_off`). `tests/test_consistency.py`
  checks this.
* **Anything that runs on a Windows machine goes through `actions._ps()`**, which uses the job channel when the
  machine's agent is online and WinRM otherwise (a Proxmox VM with WinRM off is put on the job channel through its
  host). Fixes live in the fixed catalogue in `fixes.py`: no "run any command" box.
* **New page text that points somewhere** ("Settings > ...", "Customer > ...") must name a real tab, and every
  copy-and-paste line must run as it is: `tests/test_page_pointers.py`.
* The hub must still start on **Python 3.11** (Debian 12 and the Docker image).

## The modules

| Area | Files |
|---|---|
| Service, schedule, state | `hub_main.py`, `store.py`, `safefile.py`, `common.py` (config, Prometheus, snapshots, email, AI), `version.py` |
| Web pages | `web_handler.py` (routing, sign-in, POST), `web_core.py` (shell, CSS, shared helpers), `web_today.py`, `web_overview.py`, `web_machine.py`, `web_linux.py`, `web_perf.py`, `web_space.py`, `web_customer.py`, `web_network.py`, `web_actions.py`, `web_settings.py`, `webauth.py`; `investigate_web.py` is the old entry point that re-exports them |
| Phone app | `api.py` (JSON API, device tokens), `api_page.py` (every page as data for native screens) |
| Alerts | `alert_app.py`, `incidents.py`, `noise.py` (history, flapping, silences), `repeats.py`, `freshstart.py`, `expected_off.py`, `stopped.py`, `push.py`, `zammad.py`, `weekly_report.py`, `monthly_report.py`, `today.py` |
| Running things on PCs | `actions.py`, `agent_jobs.py` (job channel), `fixes.py`, `autoheal.py`, `patch_night.py`, `firewall.py`, `software.py`, `slim.py`, `smb1.py`, `wol.py`, `rustdesk.py`, `local_admins.py`, `ad.py`, `ad_cleanup.py` |
| Diagnosis | `diagnostics.py` (live check), `pcdiag.py`, `investigate.py`, `perf.py`, `diskspace.py` + `diskscan.ps1`, `disk_health.py`, `bsod.py`, `net_health.py`, `nettest.py`, `dc_resilience.py`, `firmware.py`, `power.py` |
| Security | `vuln_watch.py`, `exposure.py`, `security.py`, `m365.py`, `sophos.py`, `newdevices.py`, `cloudwatch.py` |
| Sites and customers | `onboard.py`, `site_install.py` (one paste per site), `site_windows.py`, `site_docker.py`, `pc_vpn.py` (no site box), `site_ready.py`, `site_setup.py` (site helper's hub half), `extras.py`, `sitemap.py`, `discovery.py`, `docs.py`, `selfhelp.py`, `wgvpn.py`, `phone_vpn.py`, `wifi_gpo.py` |
| Agents | `agent_publish.py`, `agent_update.py`, `agent_remove.py`, `pve_vm_agent.py` (agent in Proxmox VMs) |
| Proxmox | `pve_updates.py` (container and host updates through the host) |
| Hub upkeep | `hub_backup.py`, `hub_upgrade.py`, `github_update.py`, `offsite.py`, `selfcheck.py`, `healthtest.py`, `setup_check.py`, `snapshot.py`, `notify_settings.py` |
| Logs (optional) | `logs.py`, `logs_setup.py`, `log_insight.py`, `log-sender.py` (runs on Linux machines), `grafana_dash.py` |
| AI | `chat.py` (Ask), plus the advice in `alert_app.py` and `investigate.py` |

## Alert rules

`hub-config/customer_rules.yml`, `security_hygiene_rules.yml` and `hub_rules.yml` are evaluated on the hub for every
customer, so a new customer gets every alert with nothing to copy. Don't edit them on a hub (updates replace them):
use **Ignore** on an alert, or mark a machine "switched off on purpose". Log alerts (when Loki is on) are written by
`logs.py`. `tests/*.test.yml` are promtool unit tests for the network and switched-off rules.

## Tests

Plain Python scripts, each runnable on its own (`python3 step3/tests/test_store.py`). `tools/release.sh build` runs
the main set before it builds a release. Some need extra tools:

* `test_agent_channel.py`, `test_diskspace.py`, `test_firewall.py`, `test_perf.py`: PowerShell (`pwsh`, or
  `PWSH=powershell.exe` on Windows). They run the real agent scripts.
* `test_site_docker.py`: root and Docker. `test_sitemap_snmp.py`: snmpsim, snmp_exporter and Prometheus (it skips
  without them).
* `tests/windows/Test-WindowsInstall.ps1`: installs the agent for real (the `windows-checks` workflow).
* `test_snapshot.py`: replays a recorded hub snapshot through the demo hub (`tools/guide-screenshots/`).

GitHub Actions only run when the repository variable `USE_ACTIONS` is `true`, so run the tests yourself before a
release.

## Docker

`docker/` has the image (`Dockerfile`, `compose.yml`, `entrypoint.sh`) and `hubctl.py`, which stands in for
systemctl inside the container. `hub-install.sh` option 3 sets it up.
