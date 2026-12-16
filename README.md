<div align="center">

<img src="docs/titt-logo.svg" width="96" alt="TITT logo">

# TITT - Tony's IT Tool


**Low-maintenance monitoring for small Windows networks: one hub that looks after several sites,
explains each problem in plain English and fixes the common ones with one click.**

![Overview](docs/screenshots/overview.png)

**New here? Start with the picture guides:** [Simple install guide](docs/guides/INSTALL.md) · [Simple user guide](docs/guides/USER-GUIDE.md)

</div>

---

Small offices rarely have an IT department. They have a couple of Hyper-V hosts, a domain controller, a file
server and a dozen PCs, and someone who looks after them part-time. The monitoring hub is built for that person.
It watches every machine at every site and emails you only when something needs doing. Each email says what is
wrong, why it matters and what to do about it. For the everyday problems there's a button that does the fix for you.

It runs on [Prometheus](https://prometheus.io) and Alertmanager, with its own web app, a small Windows agent and
an optional AI assistant on top.

## What it does

### See everything at a glance
- **Today page**: one page each morning with what broke overnight, what the hub fixed by itself and the three
  things that need you, across every site.
- **Health test**: one button checks every hub feature against your real hub (read-only) and lists anything broken.
- **Overview** of every site and machine: online or offline, CPU, memory and disk, pending updates, restarts
  due, CPU temperatures and agent versions. Healthy groups fold away so problems stand out.
- **Works on a phone.** Every page is designed for a small screen as well as a desktop.
- **Find a machine** box on every page, plus per-machine pages with Health, Fix it, Users & access and Activity tabs.

### Alerts you can act on
- **81 alert rules** for Windows servers and PCs, Hyper-V, Active Directory, backups, disks, certificates, the
  internet line and VPN, UPS, Proxmox containers and server hardware (Dell iDRAC / HPE iLO).
- **Plain-English emails**: each alert comes with the likely cause, the fix and how to stop it happening again
  (optionally written by AI from the machine's live state).
- **Repeat problems are flagged** ("3rd time in 30 days") along with the root cause, so you fix the cause rather
  than the symptom.
- **Whole-site silence detection**: a power cut or a dead internet line at a site is one alert, not fifty.
- Phone push notifications through [ntfy](https://ntfy.sh), and a weekly summary plus a customer-ready monthly PDF report.

### One-click fixes
- **47 fixes**, run over WinRM: restart a service, free up disk space, clear a stuck print queue, repair Windows
  Update, resync the clock, turn Defender or the firewall back on, install security updates, enable BitLocker
  (only after its recovery key is saved), and more.
- **Nothing runs without approval.** Every fix shows what it will do and needs a click. Email links never act on
  their own.
- **Auto-heal (optional)**: you choose which safe fixes may run by themselves. Every automatic fix is logged and
  counted. A machine that keeps needing them is paused, and you get an email with the likely root cause.
- **Patch nights**: Windows updates installed on a schedule, never on both Hyper-V hosts at once.

![Machine health](docs/screenshots/machine-health.png)

### Diagnose "it's slow"
- **Live check**: watches a machine for up to 60 seconds and says in plain words what's wrong (busiest processes,
  memory pressure, disk queue, failing services, recent errors).
- **What changed?** lists everything that changed before a problem started: updates, new software, drivers,
  services, scheduled tasks, antivirus detections, account changes and restarts.
- **History**: what used the CPU, memory, disk and network at any past time.
- **Changes from normal**: the hub learns each PC's usual startup programs and resource use, and flags anything new.
- Cards for blue screens, crashing apps, slow boots and disk or battery wear.

### Security
- **Daily exploited-vulnerability check** against the CISA Known Exploited Vulnerabilities list, matched to each
  machine's OS build, installed updates and software.
- **Was it fixed in time?** For each finding, the hub shows when each machine was patched and how long it was
  exposed while the flaw was being actively exploited. For machines that were exposed, it runs a read-only
  **compromise check** of the event logs for that period: new accounts, admin group changes, logons from outside,
  new services and tasks, Defender detections, cleared logs.
- **Security score** per site, kept low-key: patching, antivirus, MFA, admin accounts, backups, hardening.
- Microsoft 365 checks (MFA gaps, mail forwarding outside the company, risky sign-ins), Sophos Central health,
  new devices on the network, and stale AD users and computers.

### Looks after the PCs
- One-click, site-wide settings: Wake-on-LAN, power plans, CPU temperature monitoring, and **Slim down Windows**
  (telemetry, widgets, consumer apps and unused services off, with a server-safe set and a full undo).
- **Power use**: each PC's draw, estimated from its CPU, graphics and battery sensors (the same ones HWInfo
  shows), plus measured figures from the UPS and from iDRAC/iLO. Shows kWh and cost per month, and how much of it
  was used out of hours.
- **Installed programs**: see what's on every PC, get suggestions for what to remove (a second antivirus,
  unknown remote-control tools, adware), and uninstall silently from one PC or all of them.
- **Remote access**: an always-on WireGuard VPN for laptops, and RustDesk remote control set up from the hub.
- **Auto-discovery** finds computers in Active Directory and on the network that aren't monitored yet, and
  deploys the agent (it asks first by default).
- **Documentation** page per site (machines, hardware, serials, licences, admins), printable or as Markdown.

![All PCs](docs/screenshots/all-pcs.png)

### Ask the hub
An optional chat page: "What's wrong at Acme this week?", "Why did the DC restart last night?". Answers come from
the hub's own monitoring data. The assistant can **suggest** fixes from the hub's list, but each one only runs
when you press its confirm button. Passwords, Microsoft 365, Sophos and staff reports are never sent to the AI.
Works with Claude or Google Gemini (the free tier is enough).

![Ask the hub](docs/screenshots/ask.png)

## How it fits together

```
 Each customer site                              Your network
 ┌────────────────────────────────┐              ┌───────────────────────────────────────┐
 │ Windows agent on every machine │              │ TITT hub                              │
 │   (windows_exporter + scripts) │   WireGuard  │  Prometheus  (90 days, all sites)     │
 │            │ scrape            │   outbound   │  Alertmanager                         │
 │ Small Prometheus box ──────────┼─────────────►│  Hub app: web page, emails, fixes,    │
 │   (keeps working offline)      │   UDP only   │           reports, scheduler          │
 └────────────────────────────────┘              │  Fixes go back over the same VPN      │
                                                 └───────────────────────────────────────┘
```

- Each site runs a small Prometheus box (a tiny Debian container or VM, or a Raspberry Pi). It keeps alerting
  locally and pushes a copy of everything to the hub.
- Sites only make an **outbound** VPN connection, so no ports need opening on customer firewalls. Sites on your
  own network can connect without the VPN.
- **Adding a customer takes about 15 minutes**: Settings > Customers > Add a customer creates the VPN peer and the
  logins, and gives you a one-file installer for the site.

## Install

One installer, three ways to run it, the same questions each time:

```bash
tar xzf hub-X.Y.Z.tar.gz && bash step3/hub-install.sh
```

1. **A new container on a Proxmox host.** The installer creates it for you.
2. **An existing Debian 12/13 or Ubuntu machine or VM**, including a Hyper-V VM or a Raspberry Pi 4/5 (64-bit).
3. **Docker Compose** on Linux, or on Windows with Docker Desktop.

It asks for your business name, an admin password, where alerts should go and an AI key (optional). Instead of
starting fresh, it can **restore a hub backup**. The full walk-through is in [INSTALL-GUIDE.md](INSTALL-GUIDE.md)
(Part AC).

**Requirements:** 2 CPU cores, 2 GB memory and 32 GB disk is plenty for around ten sites of this size. The
Windows agent supports Windows 10/11 and Windows Server 2016 and later.

## Updates

Every version is published as a GitHub release. The hub checks for new ones itself and installs them with
**Update now** (Settings > Hub upkeep). It backs up its own settings first and checks the web page still works
afterwards. New agent versions are put on each site's file share and picked up by every machine.
See [CHANGELOG.md](CHANGELOG.md).

## Security

- **Sign-in page** with optional two-factor codes from an authenticator app. Repeated wrong passwords lock that
  address out.
- Every change needs a click on a CSRF-protected button. Links in emails only open a confirm page.
- Passwords, VPN keys and API tokens live only on the hub, in root-only or service-only files. They are never
  shown again, logged or emailed.
- Fixes never delete user files (Desktop, Documents, Downloads) and never empty the recycle bin.
- Nightly backups of the hub's own settings, optionally copied to a NAS.
- Built-in HTTPS with the hub's own certificate.

![Sign-in](docs/screenshots/sign-in.png)

## Repository layout

| Folder | What's in it |
|---|---|
| `step3/` | The hub: web app (`app/`), alert rules (`hub-config/`), systemd units, `hub-install.sh`, `install.sh`, `upgrade.sh`, Docker files (`docker/`) |
| `step4/agent/` | Windows agent (`Install-Monitoring.ps1` and its scheduled scripts) |
| `step4/customer/` | Site kits: site Prometheus, network probes, Proxmox, UPS, server hardware |
| `step1/`, `step2/` | The original site and hub configuration |
| `tools/` | Small helpers |

## Status

This is in daily use looking after real sites, and it changes often. Expect rough edges, and check the changelog
before updating.

<p align="center"><img src="docs/screenshots/phone.png" width="260" alt="The hub on a phone"></p>
