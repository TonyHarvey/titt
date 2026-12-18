"""Shared helpers: config, Prometheus queries, machine snapshots, email, Claude."""
import json
import os
import time
import smtplib
import ssl
from email.message import EmailMessage

import logging

import requests

# Every time the hub shows, logs or schedules is UK time (hub 2.47.0). The hub's container or VM is often on UTC, which
# put times from time.localtime()/datetime.now() an hour out from the rest of the pages in summer, and ran patch
# nights and reports an hour late. Set HUB_TZ in config.env for a hub somewhere else.
os.environ["TZ"] = os.environ.get("HUB_TZ") or "Europe/London"
if hasattr(time, "tzset"):  # not on Windows (only the CI test runs the hub there)
    time.tzset()

log = logging.getLogger("ai")

CFG = {
    "PROM_URL": os.environ.get("PROM_URL", "http://127.0.0.1:9090"),
    "PROM_USER": os.environ.get("PROM_USER", "admin"),
    "PROM_PASS": os.environ.get("PROM_PASS", ""),
    "SMTP_HOST": os.environ.get("SMTP_HOST", "smtp.gmail.com"),
    "SMTP_PORT": int(os.environ.get("SMTP_PORT", "587")),
    "SMTP_USER": os.environ.get("SMTP_USER", ""),
    "SMTP_PASS": os.environ.get("SMTP_PASS", ""),
    "MAIL_FROM": os.environ.get("MAIL_FROM", ""),
    "MAIL_TO": os.environ.get("MAIL_TO", ""),
    "PROVIDER": os.environ.get("AI_PROVIDER", "claude").lower(),   # claude | gemini
    "MODEL": os.environ.get("CLAUDE_MODEL", "claude-opus-5-5"),
    "GEMINI_MODEL": os.environ.get("GEMINI_MODEL", "gemini-flash-latest"),
    "EFFORT": os.environ.get("CLAUDE_EFFORT", "medium"),
}

# Email/phone settings saved on Settings > Hub upkeep (STATE_DIR/notify.json) win over config.env (hub 2.49.0)
import notify_settings as _notify
_notify.CFG_REF["cfg"] = CFG
_notify.apply()

HIDDEN_VOL = 'volume!~"HarddiskVolume.*"'
IDLE = 'mode="idle"'
RUNNING = 'state="running"'
AUTO = 'start_mode="auto"'
FIRING = 'alertstate="firing"'
LP_IDLE = 'state="idle"'


# ---------------------------------------------------------------- Prometheus
# Scheduled jobs wait (up to 5 minutes) for Prometheus while it's restarting (503 while it replays its
# data after an upgrade); the web page and the alert webhook fail fast instead.
import sys as _sys
PROM_WAIT = int(os.environ["PROM_WAIT"]) if os.environ.get("PROM_WAIT") else 0 if os.path.basename(_sys.argv[0] or "") in ("investigate_web.py", "alert_app.py") else 300


def _prom_get(path, params, timeout=20):
    import time as _t
    deadline = _t.time() + PROM_WAIT
    delay = 5
    while True:
        try:
            r = requests.get(f"{CFG['PROM_URL']}{path}", params=params,
                             auth=(CFG["PROM_USER"], CFG["PROM_PASS"]), timeout=timeout)
            if r.status_code not in (502, 503, 504):
                r.raise_for_status()
                return r
            err = requests.HTTPError(f"Prometheus answered {r.status_code} (starting up?)", response=r)
        except requests.ConnectionError as e:
            err = e
        if _t.time() + delay > deadline:
            raise err
        logging.getLogger(__name__).warning("Prometheus not ready (%s); retrying in %ss", err, delay)
        _t.sleep(delay)
        delay = min(delay * 2, 60)


def prom(query, at=None):
    """Instant query (optionally at a unix time). Returns list of (labels, float value)."""
    params = {"query": query}
    if at is not None:
        params["time"] = at
    r = _prom_get("/api/v1/query", params)
    out = []
    for s in r.json()["data"]["result"]:
        try:
            out.append((s["metric"], float(s["value"][1])))
        except (KeyError, ValueError):
            pass
    return out


def prom_range(query, start, end, step):
    """Range query. Returns list of (labels, [(t, v), ...])."""
    r = _prom_get("/api/v1/query_range", {"query": query, "start": start, "end": end, "step": step}, timeout=30)
    return [(s["metric"], [(float(t), float(v)) for t, v in s["values"]])
            for s in r.json()["data"]["result"]]


def _sel(customer, instance, extra=""):
    esc = lambda v: v.replace("\\", "\\\\").replace('"', '\\"')
    s = f'customer="{esc(customer)}",instance="{esc(instance)}"'
    return s + ("," + extra if extra else "")


def _first(rows, default=None):
    return rows[0][1] if rows else default


LINUX_FS = 'job="linux",fstype!~"tmpfs|devtmpfs|overlay|squashfs|ramfs|fuse.*|nsfs|efivarfs",mountpoint!~"/boot.*"'


def is_linux(customer, instance):
    try:
        return bool(prom("up{" + _sel(customer, instance, 'job="linux"') + "}"))
    except Exception:
        return False


def linux_snapshot(customer, instance):
    """What we know about a Linux / Proxmox host (node_exporter)."""
    m = lambda extra="": _sel(customer, instance, 'job="linux"' + ("," + extra if extra else ""))
    snap = {"customer": customer, "machine": instance, "type": "Linux / Proxmox host (node_exporter)"}
    info = prom(f"node_uname_info{{{m()}}}")
    if info:
        snap["kernel"] = info[0][0].get("release")
    osr = prom(f"node_os_info{{{m()}}}")
    if osr:
        snap["os"] = osr[0][0].get("pretty_name")
    snap["online"] = bool(_first(prom(f"up{{{m()}}}"), 0))
    d = _first(prom(f"(time() - node_boot_time_seconds{{{m()}}}) / 86400"))
    snap["days_since_restart"] = round(d, 1) if d is not None else None
    snap["cpu_cores"] = _first(prom(f'count(node_cpu_seconds_total{{{m(IDLE)}}})'))
    for when, rng in (("now", "5m"), ("avg_24h", "24h")):
        v = _first(prom(f'100 - avg(rate(node_cpu_seconds_total{{{m(IDLE)}}}[{rng}])) * 100'))
        snap[f"cpu_pct_{when}"] = round(v, 1) if v is not None else None
    v = _first(prom(f"100 * (1 - node_memory_MemAvailable_bytes{{{m()}}} / node_memory_MemTotal_bytes{{{m()}}})"))
    snap["memory_used_pct"] = round(v, 1) if v is not None else None
    v = _first(prom(f"node_memory_MemTotal_bytes{{{m()}}} / 1e9"))
    snap["memory_total_gb"] = round(v, 1) if v is not None else None
    sel = _sel(customer, instance, LINUX_FS)
    fs = {}
    for lab, v in prom(f"100 * (1 - node_filesystem_avail_bytes{{{sel}}} / node_filesystem_size_bytes{{{sel}}})"):
        fs.setdefault(lab["mountpoint"], {})["used_pct"] = round(v, 1)
    for lab, v in prom(f"node_filesystem_avail_bytes{{{sel}}} / 1e9"):
        fs.setdefault(lab["mountpoint"], {})["free_gb"] = round(v, 1)
    snap["filesystems"] = fs
    snap["zfs_pools_not_online"] = [f'{l.get("zpool")}: {l.get("state")}'
                                     for l, v in prom("node_zfs_zpool_state{" + m('state!="online"') + "} > 0")]
    snap["disks_failing_smart"] = [l.get("disk") for l, v in prom(f"smartmon_device_smart_healthy{{{m()}}} == 0")]
    v = _first(prom(f"sum(apt_upgrades_pending{{{m()}}})"))
    snap["updates_pending"] = int(v) if v is not None else None
    snap["reboot_required"] = bool(_first(prom(f"node_reboot_required{{{m()}}}"), 0))
    # hub 2.16.0: swap, CPU temperature, and (for Proxmox hosts) containers near their memory limit
    v = _first(prom(f"100 * (1 - node_memory_SwapFree_bytes{{{m()}}} / (node_memory_SwapTotal_bytes{{{m()}}} > 0))"))
    snap["swap_used_pct"] = round(v, 1) if v is not None else None
    v = _first(prom("max(node_hwmon_temp_celsius{" + m('chip=~".*(coretemp|k10temp|zenpower|18_3).*"') + "})"))
    snap["cpu_temp_c_now"] = round(v) if v is not None else None
    try:
        pv = _sel(customer, instance, 'job="pve"')
        rows = prom(f"(100 * pve_memory_usage_bytes{{{pv}}} / (pve_memory_size_bytes{{{pv}}} > 0) > 80 "
                    f"and on (id) pve_up{{{pv}}} == 1) * on (id) group_left (name) pve_guest_info{{{pv}}}")
        snap["guests_over_80pct_memory"] = sorted(
            [{"guest": f'{l.get("name")} ({l.get("id")})', "memory_used_pct_of_limit": round(v)} for l, v in rows],
            key=lambda g: -g["memory_used_pct_of_limit"])[:10]
        stopped = prom(f"(pve_up{{{pv}}} == 0 and on (id) pve_onboot_status{{{pv}}} == 1) * on (id) group_left (name) pve_guest_info{{{pv}}}")
        snap["guests_stopped_but_start_at_boot"] = [f'{l.get("name")} ({l.get("id")})' for l, _ in stopped]
    except Exception:
        pass
    return snap


NETWORK_JOBS = ("network_ping", "network_http", "snmp", "snmp_switch")
NETWORK_ALERTS = ("InternetDown", "InternetWasDown", "InternetPacketLoss", "InternetSlow", "SiteVPNDown",
                  "RouterSNMPUnreachable", "RouterRebooted", "RouterWANLinkDown", "WANLinkFlapping", "RouterWANErrors",
                  # hub 2.67.0: managed switches and the phone system
                  "SwitchUnreachable", "SwitchPortFlapping", "SwitchPortErrors", "PhoneSystemUnreachable",
                  "PhoneCallQualityPoor")


def is_network_alert(labels):
    return labels.get("alertname") in NETWORK_ALERTS or labels.get("job") in NETWORK_JOBS


def network_snapshot(customer):
    """Internet tests, VPN and DrayTek routers for one customer (blackbox + snmp exporters)."""
    c = 'customer="' + customer.replace("\\", "\\\\").replace('"', '\\"') + '"'

    def by(q, keys):
        try:
            return {tuple(l.get(k, "") for k in keys): v for l, v in prom(q)}
        except Exception:
            return {}

    sk = ("site", "kind")
    snap = {"customer": customer, "sites": {}, "routers": []}
    now = by(f"max by (site, kind) (probe_success{{{c}}})", sk)
    loss = by(f"100 * (1 - max by (site, kind) (avg_over_time(probe_success{{{c},job=\"network_ping\"}}[1h])))", sk)
    rtt = by(f"1000 * min by (site, kind) (avg_over_time(probe_icmp_duration_seconds{{{c},phase=\"rtt\"}}[15m]))", sk)
    down7 = by(f"count_over_time((max by (site, kind) (probe_success{{{c}}}) == 0)[7d:1m])", sk)
    for (site, kind), v in now.items():
        if kind not in ("internet", "vpn"):
            continue
        d = snap["sites"].setdefault(site or "main", {})
        d[kind] = {"working": v == 1,
                   "packet_loss_pct_last_hour": round(loss.get((site, kind), 0), 1),
                   "ping_ms_last_15m": round(rtt[(site, kind)], 1) if (site, kind) in rtt else None,
                   "down_minutes_last_7_days": int(down7.get((site, kind), 0))}
    # hub 2.67.0: the phone system's server (kind="voip", network/add-voip.sh): loss and jitter, as calls feel them
    vk = ("site", "instance")
    vnow = by(f"max by (site, instance) (probe_success{{{c},kind=\"voip\"}})", vk)
    vloss = by(f"100 * (1 - max by (site, instance) (avg_over_time(probe_success{{{c},kind=\"voip\"}}[1h])))", vk)
    vrtt = by(f"1000 * max by (site, instance) (avg_over_time(probe_icmp_duration_seconds{{{c},kind=\"voip\",phase=\"rtt\"}}[15m]))", vk)
    vjit = by(f"1000 * max by (site, instance) (stddev_over_time(probe_icmp_duration_seconds{{{c},kind=\"voip\",phase=\"rtt\"}}[15m]))", vk)
    for (site, inst), v in sorted(vnow.items()):
        snap["sites"].setdefault(site or "main", {}).setdefault("phones", []).append(
            {"name": inst, "working": v == 1, "packet_loss_pct_last_hour": round(vloss.get((site, inst), 0), 1),
             "ping_ms_last_15m": round(vrtt[(site, inst)], 1) if (site, inst) in vrtt else None,
             "jitter_ms_last_15m": round(vjit[(site, inst)], 1) if (site, inst) in vjit else None})
    try:   # managed switches (network/switches kit): answering or not, and ports with trouble
        for l, v in prom(f'up{{{c},job="snmp_switch"}}'):
            snap.setdefault("switches", []).append({"name": l.get("instance", ""), "site": l.get("site", "") or "main",
                                                    "answering": v == 1})
    except Exception:
        pass
    rk = ("instance",)
    try:
        routers = prom(f'up{{{c},job="snmp"}}')
    except Exception:
        routers = []
    upt = by(f'sysUpTime{{{c},job="snmp"}} / 8640000', rk)
    wk = ("instance", "ifIndex")
    wan = f'{c},job="snmp",wan="yes"'
    try:
        wans = prom(f"ifOperStatus{{{wan}}}")
    except Exception:
        wans = []
    rx = by(f"(rate(ifHCInOctets{{{wan}}}[5m]) or rate(ifInOctets{{{wan}}}[5m])) * 8 / 1e6", wk)
    tx = by(f"(rate(ifHCOutOctets{{{wan}}}[5m]) or rate(ifOutOctets{{{wan}}}[5m])) * 8 / 1e6", wk)
    err = by(f"rate(ifInErrors{{{wan}}}[15m]) * 60", wk)
    flaps = by(f"changes(ifOperStatus{{{wan}}}[1d])", wk)
    used = by(f"count_over_time((ifOperStatus{{{wan}}} == 1)[7d:5m])", wk)
    for l, v in sorted(routers, key=lambda r: r[0].get("instance", "")):
        name = l.get("instance", "")
        r = {"name": name, "site": l.get("site", ""), "ui": l.get("ui", ""), "snmp_ok": v == 1,
             "uptime_days": round(upt[(name,)], 1) if (name,) in upt else None, "wans": []}
        for wl, st in sorted(wans, key=lambda x: x[0].get("ifDescr", "")):
            if wl.get("instance") != name:
                continue
            k = (name, wl.get("ifIndex", ""))
            if st != 1 and not used.get(k):
                continue  # never-used WAN port (e.g. spare WAN2): don't show
            r["wans"].append({"name": wl.get("ifAlias") or wl.get("ifName") or wl.get("ifDescr", ""),
                              "port": wl.get("ifDescr", ""), "up": st == 1,
                              "download_mbps": round(rx.get(k, 0), 2), "upload_mbps": round(tx.get(k, 0), 2),
                              "errors_per_min": round(err.get(k, 0), 1),
                              "drops_last_24h": int(flaps.get(k, 0) // 2)})
        snap["routers"].append(r)
    return snap


def machine_snapshot(customer, instance):
    """Everything useful we know about one Windows machine right now."""
    try:
        import expected_off       # turned off by design (hub 2.52.0): being off isn't a fault, so the AI says so
        off_ok = expected_off.is_set(customer, instance)
    except Exception:
        off_ok = False
    if is_linux(customer, instance):
        snap = linux_snapshot(customer, instance)
        if off_ok and isinstance(snap, dict):
            snap["switched_off_on_purpose"] = True
        return snap
    m = lambda extra="": _sel(customer, instance, extra)
    snap = {"customer": customer, "machine": instance}
    if off_ok:
        snap["switched_off_on_purpose"] = True

    info = prom(f"windows_os_info{{{m()}}}")
    if info:
        snap["os"] = os_name(info[0][0])
    snap["online"] = bool(_first(prom(f'up{{{m()}}}'), 0))
    up_days = _first(prom(f"(time() - windows_system_boot_time_timestamp{{{m()}}}) / 86400"))
    snap["days_since_restart"] = round(up_days, 1) if up_days is not None else None

    disks = {}
    for when, off in (("now", ""), ("1_day_ago", " offset 1d"), ("7_days_ago", " offset 7d")):
        q = (f"100 * (1 - windows_logical_disk_free_bytes{{{m(HIDDEN_VOL)}}}{off}"
             f" / windows_logical_disk_size_bytes{{{m(HIDDEN_VOL)}}}{off})")
        for lab, v in prom(q):
            disks.setdefault(lab["volume"], {})[f"used_pct_{when}"] = round(v, 1)
    for lab, v in prom(f"windows_logical_disk_free_bytes{{{m(HIDDEN_VOL)}}} / 1e9"):
        disks.setdefault(lab["volume"], {})["free_gb"] = round(v, 1)
    for lab, v in prom(f"windows_logical_disk_size_bytes{{{m(HIDDEN_VOL)}}} / 1e9"):
        disks.setdefault(lab["volume"], {})["size_gb"] = round(v, 1)
    # days until full, based on the last 7 days' trend (only for shrinking disks)
    q = (f"windows_logical_disk_free_bytes{{{m(HIDDEN_VOL)}}}"
         f" / -deriv(windows_logical_disk_free_bytes{{{m(HIDDEN_VOL)}}}[7d]) / 86400 > 0")
    for lab, v in prom(q):
        disks.setdefault(lab["volume"], {})["days_until_full_at_current_rate"] = round(v, 1)
    snap["disks"] = disks

    idle = f'windows_cpu_time_seconds_total{{{m(IDLE)}}}'
    busy = f"(100 - avg(rate({idle}[5m])) * 100)"
    snap["cpu_pct_now"] = _r(_first(prom(busy)))
    # Average of 5-minute readings. (rate() over a 24h window divides by the full
    # 24h even when the hub has less history, which made CPU look ~100% busy.)
    snap["cpu_pct_avg_24h"] = _r(_first(prom(f"avg_over_time({busy}[24h:5m])")))
    snap["cpu_pct_peak_24h"] = _r(_first(prom(f"max_over_time({busy}[24h:5m])")))
    snap["hours_of_history_on_hub"] = _r(_first(prom(
        f"(time() - min_over_time((timestamp(up{{{m()}}}))[7d:10m])) / 3600")))
    snap["cpu_cores"] = int(_first(prom(f"count({idle})"), 0) or 0) or None

    # Hyper-V hosts: whole-machine CPU including VMs, and CPU per VM (in cores)
    lp_idle = f'windows_hyperv_hypervisor_logical_processor_time_seconds_total{{{m(LP_IDLE)}}}'
    phys = f"(100 - avg(rate({lp_idle}[5m])) * 100)"
    v = _first(prom(phys))
    if v is not None:
        snap["host_physical_cpu_pct_incl_vms_now"] = _r(v)
        snap["host_physical_cpu_pct_incl_vms_avg_24h"] = _r(_first(prom(f"avg_over_time({phys}[24h:5m])")))
        vmcpu = f"sum by (vm) (rate(windows_hyperv_hypervisor_virtual_processor_run_time_seconds_total{{{m()}}}[5m]))"
        snap["vm_cpu_cores_used_now"] = {l.get("vm"): _r(x) for l, x in prom(f"topk(10, {vmcpu})")}
        snap["vm_cpu_cores_used_avg_24h"] = {
            l.get("vm"): _r(x) for l, x in prom(f"topk(10, avg_over_time(({vmcpu})[24h:5m]))")}

    # Needs the windows_exporter "process" collector; empty otherwise
    proc = (f'sum by (process) (rate({{__name__=~"windows_process_cpu_time(_seconds)?_total",{m()}}}[5m]))')
    top = prom(f"topk(8, {proc})")
    if top:
        snap["top_processes_cpu_cores_now"] = {l.get("process"): _r(v) for l, v in top}
        snap["top_processes_cpu_cores_avg_24h"] = {
            l.get("process"): _r(v) for l, v in prom(f"topk(8, avg_over_time(({proc})[24h:5m]))")}
    else:
        snap["top_processes"] = "not collected (enable windows_exporter process collector)"

    mem = (f"100 * windows_memory_available_bytes{{{m()}}}"
           f" / on (customer, instance) windows_memory_physical_total_bytes{{{m()}}}")
    snap["memory_free_pct_now"] = _r(_first(prom(mem)))
    snap["memory_free_pct_lowest_24h"] = _r(_first(prom(f"min_over_time(({mem})[24h:15m])")))
    snap["ram_gb"] = _r(_first(prom(f"windows_memory_physical_total_bytes{{{m()}}} / 1e9")))

    stopped = prom(
        f'windows_service_state{{{m(RUNNING)}}} == 0'
        f' and on (customer, instance, service) windows_service_start_mode{{{m(AUTO)}}} == 1')
    snap["auto_start_services_not_running"] = sorted(l["service"] for l, _ in stopped)[:40]

    pend = prom(f"windows_update_pending_info{{{m()}}}")
    snap["pending_updates"] = [
        {"title": l.get("title"), "category": l.get("category"), "severity": l.get("severity")}
        for l, _ in pend][:30]
    snap["restart_pending_reasons"] = [l.get("reason") for l, _ in prom(f"monitoring_reboot_pending_reason{{{m()}}}")]
    last_inst = _first(prom(f"(time() - windows_update_last_installation_success_timestamp_seconds{{{m()}}}) / 86400"))
    snap["days_since_last_update_install"] = _r(last_inst)

    vms = prom(f"windows_hyperv_vm_state{{{m()}}} == 1")
    if vms:
        snap["hyperv_vms"] = {l["vm"]: l["state"] for l, _ in vms}

    try:
        snap["event_log_last_24h"] = event_summary(customer, instance)
    except Exception as e:
        snap["event_log_last_24h"] = f"unavailable: {e}"
    snap["other_active_alerts"] = sorted({
        l["alertname"] for l, _ in prom(f'ALERTS{{{m(FIRING)}}}')})
    return snap


def event_summary(customer, instance, at=None):
    """Important Windows events in the 24h before `at` (from Write-Events.ps1)."""
    sel = _sel(customer, instance)
    errs = prom(f"topk(15, monitoring_eventlog_errors_24h{{{sel}}})", at=at)
    out = {"errors_by_source": [
        {"log": l.get("log"), "source": l.get("provider"), "event_id": l.get("event_id"),
         "count": int(v), "latest_message": l.get("message")} for l, v in errs]}
    out["notable_event_counts"] = {l.get("type"): int(v) for l, v in
                                   prom(f"monitoring_events_24h{{{sel}}} > 0", at=at)}
    out["failed_logons_by_account"] = [
        {"account": l.get("user"), "from": l.get("source_ip"), "count": int(v)}
        for l, v in prom(f"monitoring_failed_logons_24h{{{sel}}}", at=at)]
    if not errs and not out["notable_event_counts"] and not prom(f"monitoring_events_timestamp_seconds{{{sel}}}", at=at):
        return "not collected (install the step 4 agent on this machine)"
    return out


def _r(v):
    return round(v, 1) if v is not None else None


# --------------------------------------------------------------------- Email
def send_email(subject, html, text, attachments=()):
    """attachments: iterable of (filename, bytes, 'type/subtype')."""
    _notify.apply()
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = CFG["MAIL_FROM"]
    msg["To"] = CFG["MAIL_TO"]
    msg.set_content(text)
    msg.add_alternative(html, subtype="html")
    for name, data, mime in attachments:
        main, sub = mime.split("/", 1)
        msg.add_attachment(data, maintype=main, subtype=sub, filename=name)
    # Retry network blips (e.g. "Network is unreachable" for a few seconds); a wrong password fails straight away.
    import time
    for attempt in range(4):
        try:
            with _notify.smtp_login(CFG, timeout=30) as s:     # STARTTLS, or SSL on port 465
                s.send_message(msg)
            return
        except (OSError, smtplib.SMTPServerDisconnected, smtplib.SMTPConnectError) as e:
            if isinstance(e, smtplib.SMTPAuthenticationError) or attempt == 3:
                raise
            logging.getLogger("email").warning("email send failed (%s), retrying in %ss", e, 15 * (attempt + 1))
            time.sleep(15 * (attempt + 1))


def esc(s):
    import html
    return html.escape(str(s if s is not None else ""))


def ul(items):
    return "<ul>" + "".join(f"<li>{esc(i)}</li>" for i in items) + "</ul>" if items else "<p>-</p>"


# ------------------------------------------------------------------------ AI
class AIQuotaError(RuntimeError):
    """The AI provider refused because a usage limit (e.g. Gemini free tier's daily cap) was reached."""


GEMINI_FALLBACK_MODEL = os.environ.get("GEMINI_FALLBACK_MODEL", "gemini-flash-lite-latest")


_QUOTA = {"until": 0}


def ask_claude(system, payload, schema):
    """Structured call to the configured AI provider.
    Returns a validated pydantic object, or None if the model declined."""
    if CFG["PROVIDER"] == "gemini":
        import time as _t
        if _t.time() < _QUOTA["until"]:
            raise AIQuotaError("Gemini limit reached recently; not retrying for an hour.")
        try:
            return _ask_gemini(system, payload, schema)
        except AIQuotaError:
            _QUOTA["until"] = _t.time() + 3600
            raise
    import anthropic
    client = anthropic.Anthropic()  # reads ANTHROPIC_API_KEY
    resp = client.messages.parse(
        model=CFG["MODEL"],
        max_tokens=16000,
        output_config={"effort": CFG["EFFORT"]},
        system=system,
        messages=[{"role": "user", "content": json.dumps(payload, indent=1, default=str)}],
        output_format=schema,
    )
    if resp.stop_reason != "end_turn":
        return None
    return resp.parsed_output


_GEMINI_PICKED = {}


def _gemini_client():
    from google import genai
    from google.genai import types
    # v1beta carries the newest models and the "-latest" aliases
    return genai.Client(http_options=types.HttpOptions(api_version="v1beta"))  # reads GEMINI_API_KEY


def _pick_gemini_model(client):
    """Newest Flash model this key can use for generateContent."""
    names = [m.name.split("/")[-1] for m in client.models.list()
             if "generateContent" in (m.supported_actions or [])]
    flash = [n for n in names if "flash" in n and not any(
        x in n for x in ("lite", "image", "tts", "live", "audio", "thinking", "exp"))]
    log.info("Gemini models available: %s", ", ".join(sorted(names)))
    if not flash:
        raise RuntimeError("no Gemini Flash model available to this API key")
    return sorted(flash)[-1]


def _ask_gemini(system, payload, schema):
    from google.genai import errors, types
    client = _gemini_client()
    model = _GEMINI_PICKED.get("model", CFG["GEMINI_MODEL"])
    cfg = types.GenerateContentConfig(
        system_instruction=system,
        response_mime_type="application/json",
        response_schema=schema,
    )
    contents = json.dumps(payload, indent=1, default=str)
    try:
        resp = client.models.generate_content(model=model, contents=contents, config=cfg)
    except errors.ClientError as e:
        if getattr(e, "code", None) == 429:
            # daily/minute cap on this model: the Lite model has its own (larger) free quota
            if model != GEMINI_FALLBACK_MODEL:
                log.warning("Gemini quota reached for %s; trying %s", model, GEMINI_FALLBACK_MODEL)
                try:
                    resp = client.models.generate_content(model=GEMINI_FALLBACK_MODEL, contents=contents, config=cfg)
                    parsed = resp.parsed
                    return parsed if parsed is not None or not resp.text else schema.model_validate_json(resp.text)
                except errors.ClientError as e2:
                    if getattr(e2, "code", None) not in (429, 404):
                        raise
            raise AIQuotaError("Gemini free-tier limit reached (it allows only a few requests a day). "
                               "It resets daily; a paid Gemini key or Claude removes the limit.") from e
        if getattr(e, "code", None) != 404:
            raise
        model = _pick_gemini_model(client)
        log.warning("Gemini model %s not found; using %s (set GEMINI_MODEL to keep it)",
                    CFG["GEMINI_MODEL"], model)
        _GEMINI_PICKED["model"] = model
        resp = client.models.generate_content(model=model, contents=contents, config=cfg)
    parsed = resp.parsed
    if parsed is None and resp.text:
        parsed = schema.model_validate_json(resp.text)
    return parsed


def agent_version_q(sel=""):
    """Newest agent version per machine. After an update the old version's series lingers for days in a
    last_over_time window, so pick the series that was seen most recently (hub 2.21.1)."""
    return (f"topk by (customer, instance) (1, last_over_time(timestamp(monitoring_agent_version{{{sel}}})[2d:5m]))")


def os_name(labels):
    """Windows' own ProductName still says "Windows 10" on Windows 11 (Microsoft never changed it). Builds 22000 and
    later are Windows 11, so name them by the build number."""
    p = labels.get("product", "") or ""
    b = str(labels.get("build_number") or labels.get("full_build") or labels.get("build") or "")
    if not b and labels.get("version", "").count(".") >= 2:
        b = labels["version"].split(".")[2]
    b = b.split(".")[0]
    if "Windows 10" in p and b.isdigit() and int(b) >= 22000:
        p = p.replace("Windows 10", "Windows 11")
    return p
