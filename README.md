<div align="center">

<img src="docs/titt-logo.svg" width="96" alt="TITT logo">

# TITT - Tony's IT Tool


**Low-maintenance monitoring for small Windows networks: one hub that looks after several sites,
explains each problem in plain English and fixes the common ones with one click.**

![Overview](docs/screenshots/overview.png)

**New here? Start with the picture guides:** [Simple install guide](docs/guides/INSTALL.md) · [Simple user guide](docs/guides/USER-GUIDE.md)

</div>

---

Small offices rarely have an IT department. They have a couple of Hyper-V or Proxmox hosts, a domain controller, a
file server and a dozen PCs, and someone who looks after them part-time. TITT is built for that person. It watches
every machine at every site and emails you only when something needs doing. Each email says what is wrong, why it
matters and what to do about it. For the everyday problems there's a button that does the fix for you.

It runs on [Prometheus](https://prometheus.io) and Alertmanager, with its own web app, a small Windows agent, an
Android app and an optional AI assistant on top. Grafana and Loki can be switched on from the hub for logs and
dashboards.

## What it does

### See everything at a glance
- **Today page**: one page each morning with what broke overnight (grouped into incidents), what the hub fixed by
  itself and the things that need you, across every site.
- **Overview** of every site and machine: online or offline, CPU, memory and disk, pending updates, restarts due,
  CPU temperatures, agent versions, Proxmox hosts with their containers and VMs, the internet line, VPN, routers,
  switches and phone system. Healthy groups fold away so problems stand out.
- **Machines that stopped being checked** are listed with the reason, instead of quietly vanishing. Machines
  switched off on purpose are shown grey and don't alert.
- **Works on a phone**, and there's a native **Android app** (below).
- **Health test**: one button checks every hub feature against your real hub (read-only) and lists anything broken.

### Alerts you can act on
- **118 alert rules** for Windows servers and PCs, Hyper-V, Proxmox hosts and containers, Active Directory, backups,
  disks (one disk verdict shared by the check, the Health tab and the alerts), certificates, the internet line and
  VPN, routers and switches, the phone system, UPS and server hardware (Dell iDRAC / HPE iLO). Nine more log-based
  alerts when Loki is on.
- **Plain-English emails**: each alert comes with the likely cause, the fix and how to stop it happening again,
  optionally written by AI from the machine's live state and its last log lines.
- **Incidents, not floods.** Alerts that start together at one office become one incident: one email naming the
  likely cause, one phone notification, one help-desk ticket and a timeline page. Machines behind something that is
  already down (the VPN, their switch, their host) are held back, and servers the hub restarted itself don't alert
  unless they fail to come back.
- **Repeat problems are flagged** ("3rd time in 30 days") along with the root cause.
- **"Fixed, waiting for the next report"**: after a fix, the alert says so and the machine reports again straight
  away, so the alert clears in minutes.
- Phone push (the Android app or [ntfy](https://ntfy.sh)), a weekly summary, a customer-ready monthly PDF report and
  optional [Zammad](https://zammad.org) help-desk tickets.

### One-click fixes
- **62 fixes**: restart a service, free up disk space, clear a stuck print queue, repair Windows Update, resync the
  clock, turn Defender or the firewall back on, add firewall exceptions, install updates, enable BitLocker (only
  after its recovery key is saved), clear old Outlook caches, update a storage driver, and more.
- **Fix it tab shows what's suggested for this machine first**, from its open alerts.
- **Nothing runs without approval.** Every fix shows what it will do and needs a click. Email links never act on
  their own.
- **Auto-heal (optional)**: you choose which safe fixes may run by themselves. A machine that keeps needing them is
  paused, and you get an email with the likely root cause.
- **Patch nights**: Windows updates installed on a schedule, never on both Hyper-V hosts at once. Proxmox hosts and
  the containers on them get their updates from the hub too, one at a time, and the host is never restarted for you.

![Machine health](docs/screenshots/machine-health.png)

### Diagnose "it's slow" and "the network's down"
- **Live check**: watches a machine for up to 60 seconds and says in plain words what's wrong.
- **Performance tab**: graphs for CPU, memory, disk, network and temperature from 1 hour to 30 days, a 1-second
  live mode, and recordings you can save, compare with now and download as CSV.
- **Disk space tab**: a WinDirStat-style treemap of what's filling a drive, what grew since the last scan and what you
  can safely clear. A low-disk alert scans the drive by itself.
- **Logs tab**: the machine's Windows event log lines (with Grafana and Loki switched on).
- **What changed?** lists everything that changed before a problem started: updates, software, drivers, services,
  scheduled tasks, antivirus detections, account changes and restarts.
- **Network map** per site: router, switches, every port with its speed, errors and what's plugged in. A PC's page
  says which switch port it's on. **Test the network from this PC** checks Wi-Fi or cable, router, internet, DNS,
  domain controllers and speed to the hub in about a minute.
- Cards for blue screens (with the culprit driver), crashing apps, slow boots, disk and battery wear.

### Security
- **Daily exploited-vulnerability check** against the CISA Known Exploited Vulnerabilities list, matched to each
  machine's OS build, installed updates and software, with **Was it fixed in time?** and a read-only compromise check
  for machines that were exposed.
- **Security score** per site, Microsoft 365 checks, Sophos Central health, new devices on the network, and stale AD
  users and computers.
- **Firewall exceptions from the hub**, for staff without admin rights: allow a program, a port or ping on one PC or
  every PC, see what Windows is blocking and allow it with one click. The hub only ever changes its own rules.

### Looks after the PCs
- One-click, site-wide settings: Wake-on-LAN, power plans, CPU temperature monitoring, and **Slim down Windows**.
- **Power use** per PC, with kWh and cost per month.
- **Installed programs** on every PC, suggestions for what to remove, and silent uninstall from one PC or all.
- **Remote access**: an always-on WireGuard VPN for laptops, and RustDesk remote control set up from the hub.
- **Auto-discovery** finds computers that aren't monitored yet and puts the agent on them (it asks first).
- **Documentation** page per site (machines, hardware, serials, licences, admins), printable or as Markdown.

![All PCs](docs/screenshots/all-pcs.png)

### Ask the hub
An optional chat page: "What's wrong at Acme this week?", "Why did the DC restart last night?". Answers come from
the hub's own monitoring data, recent incidents, network status and log lines (cleaned of names, addresses and
secrets first). The assistant can **suggest** fixes, but each one only runs when you press its confirm button.
Works with Claude or Google Gemini (the free tier is enough).

![Ask the hub](docs/screenshots/ask.png)

### The Android app
**TITT for Android** signs in to your hub (with two-factor codes if you use them) and shows Today, Alerts with
incidents, Machines with Performance, Disk space and Logs, and every hub page. One notification per incident, the
same as the email. It also works as a wall-screen dashboard on an Android TV. Away from the office, the hub gives the
phone its own WireGuard VPN. See [android/README.md](android/README.md).

## How it fits together

```
 Each customer site                                     Your network
 ┌──────────────────────────────────────┐               ┌──────────────────────────────────────────┐
 │ Windows agent on every PC and server │               │ TITT hub                                 │
 │  windows_exporter + report scripts   │               │  Prometheus   (90 days, all sites)       │
 │  TITT job agent ──── HTTPS (pinned) ─┼──┐            │  Alertmanager                            │
 │        ▲ scrape                      │  │ WireGuard  │  Hub app: web pages, app API, emails,    │
 │ Site box:  Prometheus, internet and  │  │ outbound   │    fixes, incidents, reports, scheduler  │
 │   router checks, SNMP, job relay,  ──┼──┴───────────►│  Job channel: signed jobs for the agents │
 │   site helper (keeps it set up)      │    UDP only   │  hub.db (SQLite): settings and history   │
 └──────────────────────────────────────┘               │  Optional: Grafana + Loki                │
                                                        └──────────────────────────────────────────┘
```

- **The site box** collects the readings at each site, keeps alerting if the link to the hub drops, and pushes a
  copy of everything to the hub. It can be a container on the customer's Proxmox host, a small VM the hub makes on
  their Hyper-V host, a few Windows services on their server, Docker containers on a NAS, or nothing at all for an
  office of up to about 10 PCs (each PC then has its own VPN to the hub).
- **Sites only make an outbound VPN connection**, so no ports need opening on customer firewalls.
- **The job channel.** Each PC's agent asks the hub for work over HTTPS, like commercial remote-management tools.
  Jobs are signed with the hub's key, meant for one computer, run once and time-limited, and the agent pins the hub's
  certificate. The hub then needs no admin passwords and no WinRM way into the PCs. WinRM still works where you want
  it. Windows VMs on a Proxmox host the hub looks after are reached through the host's QEMU guest agent. Details:
  [docs/job-channel.md](docs/job-channel.md).
- **The site helper** on each site box fetches a signed description of how the site should be set up and repairs
  anything that differs (machine list, renamed PCs, new addresses, switches, hardware cards), checking with
  promtool and putting everything back if something stops answering. Nobody pastes fixes on the site box.
- **Adding a customer** is: type their name, pick where the site box goes, paste one line at the site. Then
  **Put the agent on every PC** uses their domain controller's startup policy, or gives you one set-up file for
  workgroup PCs.

## Install

One installer, three ways to run it, the same questions each time:

```bash
tar xzf hub-X.Y.Z.tar.gz && bash step3/hub-install.sh
```

1. **A new container on a Proxmox host.** The installer creates it for you.
2. **An existing Debian 12/13 or Ubuntu machine or VM**, including a Hyper-V VM or a Raspberry Pi 4/5 (64-bit).
3. **Docker Compose** on Linux, or on Windows with Docker Desktop.

It asks for your business name, an admin password, where alerts should go and an AI key (optional). Instead of
starting fresh, it can **restore a hub backup**. Then follow **Settings > Hub health > set-up checklist**.
The picture guide is [docs/guides/INSTALL.md](docs/guides/INSTALL.md); the full reference is
[INSTALL-GUIDE.md](INSTALL-GUIDE.md).

**Requirements:** 2 CPU cores, 2 GB memory and 32 GB disk is plenty for around ten sites of this size (give it 3 GB
memory if you switch on Grafana and Loki). The Windows agent supports Windows 10/11 and Windows Server 2016 and later.

## Updates

Every version is published as a GitHub release. The hub checks for new ones itself and installs them with
**Update now** (Settings > Hub upkeep). It backs up its own settings first and checks the web page still works
afterwards. New agent versions are put on each site's file share or sent over the job channel, and picked up by every
machine. The site helper and the Proxmox host scripts update themselves from the hub. See [CHANGELOG.md](CHANGELOG.md).

### Building a release without GitHub Actions

GitHub Actions is optional: every workflow is off unless the repository variable `USE_ACTIONS` is `true`
(Settings > Secrets and variables > Actions > Variables), or you start it by hand with **Run workflow**.
Without it, build the same files on any Linux machine (the hub container is fine):

```
tools/release.sh build      # tests + dist/hub-X.tar.gz, agent-X.zip, customer-kits.tar.gz, hub-install.sh
GITHUB_TOKEN=... tools/release.sh publish   # same, then creates release vX with the files
```

The token is a fine-grained token with **Contents: read and write** on this repository. Releases cost nothing;
only Actions minutes are billed. Or create the release in the GitHub web page (Releases > Draft a new release,
tag `vX.Y.Z`) and drag in the four files from `dist/`, with the text of `dist/notes.md`.

## Security

- **Sign-in page** with optional two-factor codes from an authenticator app. Repeated wrong passwords lock that
  address out. The Android app uses the same sign-in and shows under Signed-in devices.
- Every change needs a click on a CSRF-protected button. Links in emails only open a confirm page.
- **Job channel**: signed, single-use, per-computer jobs over pinned HTTPS. New agents wait for approval (or are
  approved by a set-up file you made). Any agent can be revoked. In "job channel only" mode the hub holds no Windows
  passwords and a button closes its WinRM way in on every PC.
- Passwords, VPN keys and API tokens live only on the hub, in root-only or service-only files. They are never
  shown again, logged or emailed. What goes to the AI is cleaned of names, addresses and anything that looks secret.
- Fixes never delete user files (Desktop, Documents, Downloads).
- Nightly backups of the hub's own settings, optionally copied to a NAS or another machine over SSH, and an optional
  outside watch (healthchecks.io) that emails you if the hub itself goes quiet.
- Built-in HTTPS with the hub's own certificate. The hub is meant to stay on your private network: reach it from
  outside over WireGuard, not by opening it to the internet.

![Sign-in](docs/screenshots/sign-in.png)

## Under the hood

- **One service.** `monitoring-hub.service` runs the web pages (:8080, HTTPS :8443, which also serves the job
  channel and the app API), the Alertmanager webhook (127.0.0.1:5001) and a scheduler for the regular jobs. Jobs that
  need root (backups, upgrades, self-check, onboarding, Grafana/Loki set-up) are small systemd units.
- **State** lives in `/var/lib/alert-assistant/hub.db` (SQLite, all-or-nothing saves) through `store.py`. Settings
  are in `/etc/alert-assistant/config.env`. The app is in `/opt/alert-assistant/app`.
- **Web pages** are split by page (`web_today.py`, `web_overview.py`, `web_machine.py`, `web_customer.py`,
  `web_network.py`, `web_perf.py`, `web_space.py`, `web_settings.py`...) on a shared `web_core.py`.
  `api.py` is the JSON API the Android app uses.
- **Tests** in `step3/tests/` are plain Python scripts (`python3 step3/tests/test_store.py`); `tools/release.sh build`
  runs the main set. Several run the real thing: the hub with the real agent in PowerShell, the Docker site box, the Proxmox host script against
  stand-ins, promtool unit tests for the alert rules. `windows-checks` installs the agent for real on Windows.
- **Demo hub and snapshots.** `tools/guide-screenshots/rig.py` runs the real web app with made-up customers for
  screenshots and the Android emulator tour. A hub can record an anonymised test snapshot that the demo hub replays.

## Documentation

| Document | What's in it |
|---|---|
| [docs/guides/INSTALL.md](docs/guides/INSTALL.md) | Picture guide: install the hub, add a customer, put the agent on the PCs |
| [docs/guides/USER-GUIDE.md](docs/guides/USER-GUIDE.md) | Picture guide: the everyday pages and quick answers |
| [INSTALL-GUIDE.md](INSTALL-GUIDE.md) | Full reference, one part per feature (Part AC: install anywhere, Part AW: add a customer with one paste) |
| [docs/job-channel.md](docs/job-channel.md) | How the agents fetch signed jobs, and its security |
| [REMOTE-UPDATES-GUIDE.md](REMOTE-UPDATES-GUIDE.md) | Setting up WinRM by Group Policy, for customers that still use it |
| [android/README.md](android/README.md) | The Android app: what it does, building it, its tests |
| [step3/README.md](step3/README.md) | The hub's code: services, modules, state and tests |
| [step4/README.md](step4/README.md) | The Windows agent and the site kits |
| [CHANGELOG.md](CHANGELOG.md) | Every hub, agent and app version |

## Repository layout

| Folder | What's in it |
|---|---|
| `step3/` | The hub: web app (`app/`), alert rules (`hub-config/`), systemd units, `hub-install.sh`, `install.sh`, `upgrade.sh`, Docker files (`docker/`), tests (`tests/`) |
| `step4/agent/` | Windows agent: `Install-Monitoring.ps1`, the report scripts and the job agent `TITT-Agent.ps1` |
| `step4/customer/` | Site kits: site box (`site/`, including the site helper `titt_site.py` and the job relay), network probes and switches, Proxmox, UPS, server hardware |
| `android/` | TITT for Android (Kotlin) |
| `docs/` | Picture guides, screenshots, job channel notes |
| `tools/` | `release.sh`, the demo hub and screenshot rig (`guide-screenshots/`), small helpers |
| `step1/`, `step2/` | The original site and hub configuration, kept for reference |

## Status

This is in daily use looking after real sites, and it changes often. Expect rough edges, and check the changelog
before updating.

<p align="center"><img src="docs/screenshots/phone.png" width="260" alt="The hub on a phone"></p>
