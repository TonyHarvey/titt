"""Repeat problems (hub 2.24.0): the same alert coming back on the same machine.

Counts separate firings per (customer, alert, machine) from the hub's own alert history (alert_history.jsonl,
written by the alert assistant for every alert), and suggests the permanent fix instead of another restart.
Shown on Customer > Reports, the machine's Health tab and in the alert email ("5th time in 30 days").
"""
import time
from datetime import datetime
from zoneinfo import ZoneInfo

from common import esc

UK = ZoneInfo("Europe/London")
WINDOW = 30 * 86400
MIN_REPEATS = 3

# alertname (prefix match) -> the permanent fix
FIXES = [
    ("LowMemory", "It keeps running out of memory: find what grows (Live check > Top memory, History) and fix/replace it, "
                  "or add RAM. Restarting only buys time."),
    ("LinuxMemoryLow", "Keeps running out of memory: find the process that grows, or give it more RAM."),
    ("HighCpuUsage", "Something regularly maxes the CPU: run Live check (60 seconds) while it's happening; reschedule scans or "
                     "backups out of hours, or upgrade the machine."),
    ("LinuxHighCPU", "Something regularly maxes the CPU: find it (top/htop at that time) and reschedule or fix it."),
    ("DiskSpace", "The disk keeps filling: schedule clean-up (Storage Sense), move data, logs or the page file to another "
                  "drive, or give it a bigger disk."),
    ("DiskWillFill", "The disk keeps filling: schedule clean-up, move data, or a bigger disk."),
    ("LinuxDiskSpace", "The disk keeps filling: log rotation, old backups/images, or a bigger disk."),
    ("ContainerDisk", "The container disk keeps filling: grow it (pct resize) and cap what fills it (retention/log rotation)."),
    ("DiskSlow", "The disk is regularly overloaded: an SSD, or move heavy jobs (backups, scans) out of hours."),
    ("DiskIORetries", "Disk I/O retries keep coming back: update the storage driver (Intel RST/VMD) and the disk's firmware, "
                      "reseat its cable on desktops; replace the disk if bad blocks or SMART warnings appear."),
    ("DiskOrFilesystemErrors", "Disk errors keep coming back: back up, check disk health, replace the disk or its cable."),
    ("ImportantServiceStopped", "The same service keeps stopping: set its Recovery options (restart on failure), update the app "
                                "behind it, and read its own log for why it stops."),
    ("ServiceKeepsRestarting", "The service keeps crashing: update or repair the app, check its log."),
    ("MachineDown", "It keeps going offline: sleep settings, the network cable/switch port, Wi-Fi, or failing hardware. "
                    "Check What changed? and the restart history."),
    ("MachineRebooted", "It keeps restarting by itself: check Health tab > Crashes (blue screens), power (UPS/PSU) and overheating."),
    ("UnexpectedShutdownOrCrash", "Unexpected shutdowns keep happening: power (UPS, PSU, loose cable), overheating, or blue "
                                  "screens (Health tab > Crashes)."),
    ("RepeatedBlueScreens", "See Health tab > Crashes for the error code and the driver/RAM/disk fix."),
    ("TimeOutOfSync", "The clock keeps drifting: fix the time source (w32tm on the PDC; turn off Hyper-V time sync on DC VMs)."),
    ("LinuxClockOutOfSync", "The clock keeps drifting: check chrony/systemd-timesyncd and its servers."),
    ("UpdateCheckFailing", "Windows Update keeps failing: Repair Windows Update / Repair system files, check disk space."),
    ("UpdatePending", "Updates keep piling up: put it in a patch night so it installs and restarts on its own."),
    ("Backup", "Backups keep failing: check the job's own log, target space and credentials; fix the cause rather than re-running."),
    ("NetworkErrors", "Network errors keep coming back: replace the cable, try another switch port, update the NIC driver."),
    ("Internet", "The internet keeps dropping: log it with the ISP with these times, check the router's WAN log, consider a "
                 "backup line (4G/5G failover)."),
    ("SiteVPNDown", "The VPN keeps dropping: check both routers' logs, the keepalive, and the line at the remote site."),
    ("WAN", "The line keeps flapping: an ISP fault (give them these times), or the router/modem/cable."),
    ("RouterRebooted", "The router keeps restarting: power (UPS), overheating or firmware; update firmware, check its log."),
    ("PCCPUHot", "Keeps overheating: clean the dust out, check the fan, don't box it in."),
    ("HostCPUHot", "Keeps overheating: cooling and dust; check the fans."),
    ("ContainerMemory", "The container keeps hitting its memory limit: raise its limit or fix what grows inside it."),
    ("HostSwap", "The host keeps running out of memory: right-size the containers/VMs or add RAM."),
    ("UPS", "Recurring UPS events: check the battery age (replace every 3-5 years) and the mains supply."),
    ("HyperVVmNotRunning", "The VM keeps stopping: check its event log and the host's storage space; set Automatic Start."),
    ("ManyFailedLogons", "Repeated failed logons: an old saved password somewhere (phone, mapped drive, service) or an attack; "
                         "find the source on the DC (event 4625/4771) and fix or block it."),
    ("AgentScriptsNotRunning", "The agent keeps stalling: reinstall the agent and check the machine isn't sleeping."),
    ("CustomerSiteSilent", "The site keeps going quiet: check the site's internet line and the Prometheus container/its host."),
]
GENERIC = ("This keeps coming back. Look at what's common to each time (time of day, What changed? before it, the "
           "History view) and fix the cause rather than clearing it again.")


def fix_for(alertname):
    for prefix, fix in FIXES:
        if (alertname or "").startswith(prefix):
            return fix
    return GENERIC


def counts(customer=None, machine=None, window=WINDOW):
    """{(customer, alert, HOST): {n, last, summary}}: separate problems (episodes) in the window. A restart that
    re-fires an alert, or Alertmanager re-sending it, isn't the problem coming back (noise.episodes)."""
    import noise
    return noise.episode_counts(time.time() - window, customer=customer, machine=machine)


def repeats(customer=None, machine=None):
    return sorted(((k, v) for k, v in counts(customer, machine).items() if v["n"] >= MIN_REPEATS), key=lambda kv: -kv[1]["n"])


def times_this_month(labels):
    """How many separate times this alert has fired on this machine in 30 days (including now)."""
    k = (labels.get("customer", ""), labels.get("alertname", ""), (labels.get("instance") or "").split(":")[0].upper())
    return counts(k[0], k[2] or None).get(k, {}).get("n", 0)


def card(customer=None, machine=None, title="Repeat problems"):
    rows = repeats(customer, machine)
    if not rows:
        return "" if machine else (f"<div class=card><h2>{title}</h2><p class=muted>No alert has come back {MIN_REPEATS} or more "
                                   "times on the same machine in the last 30 days.</p></div>")
    body = "".join(
        f"<tr><td><b>{v['n']}</b>&times;</td><td>{esc(a)}<div class=muted>{esc(m or c)}"
        f", last {datetime.fromtimestamp(v['last'], UK).strftime('%d %b %H:%M')}</div></td><td>{esc(fix_for(a))}</td></tr>"
        for (c, a, m), v in rows[:25])
    return (f"<div class=card><h2>{title}</h2><p class=muted>The same alert on the same machine {MIN_REPEATS}+ times in 30 days. "
            "Fixing the cause saves the next call-out.</p>"
            f"<table><tr><th></th><th>alert</th><th>permanent fix</th></tr>{body}</table></div>")
