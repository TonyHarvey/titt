"""Investigate what a machine was doing during a time window: CPU, memory, disk, network, services.

CLI:  python investigate.py bwl BWLHV003 "2026-12-11 02:00" 1h
      (time is UK local time; window like 15m, 1h, 6h)
Also used by the web page in investigate_web.py.
"""
import sys
from datetime import datetime
from typing import List
from zoneinfo import ZoneInfo

from pydantic import BaseModel

from common import event_summary, AUTO, HIDDEN_VOL, IDLE, LP_IDLE, RUNNING, _sel, ask_claude, prom, prom_range

PROC = 'windows_process_cpu_time(_seconds)?_total'


class Finding(BaseModel):
    summary: str
    main_culprits: List[str]
    likely_causes: List[str]
    how_to_confirm: List[str]
    fixes: List[str]
    prevent: List[str]


SYSTEM = """You are a senior Windows/Hyper-V administrator. An engineer wants to know
what was wrong or unusual on one machine during a time window (slowness, high
CPU, memory pressure, disk or network problems, services stopping, restarts).
You get measured data for that window: CPU (average, peak, per-mode split, per
VM on Hyper-V hosts, top processes in cores; cpu_cores says how many exist),
memory (free %, paging, top processes by memory), disks (busy %, latency,
throughput, free space change), network (utilisation, errors), services that
stopped or changed state, whether the machine restarted, and a summary of
Windows event log errors/crashes/security events in the 24h before the window end
(use event timestamps and messages to link causes to the window).
Find the real problem(s) first; ignore normal-looking figures. Rough guide:
disk latency > 20 ms or busy > 80% = storage bottleneck; memory free < 10% or
high paging = memory pressure; NIC errors/discards > 0 = network/driver issue.
- summary: 2-3 sentences, plain English, with the real numbers.
- main_culprits: the processes / VMs responsible, with their share.
- likely_causes: what those processes typically do when busy (e.g. TiWorker =
  Windows Update servicing, MsMpEng = Defender scan, sqlservr = queries,
  vmmem/VM = load inside that VM, high privileged/dpc/interrupt = drivers/storage/NIC).
- how_to_confirm: exact steps (Task Manager, Resource Monitor, Event Viewer
  logs, Get-Process/Get-Counter commands, Defender scan history, scheduled tasks).
- fixes and prevent: concrete actions.
If processes aren't collected, say the process collector should be enabled and
reason from what is available. Never invent data."""


def _window_secs(w):
    n, unit = int(w[:-1]), w[-1]
    return n * {"m": 60, "h": 3600, "d": 86400}[unit]


def gather(customer, instance, end_ts, window):
    W = f"{_window_secs(window)}s"
    m = lambda extra="": _sel(customer, instance, extra)
    at = lambda q: prom(q, at=end_ts)
    first = lambda rows: round(rows[0][1], 1) if rows else None
    idle = f'windows_cpu_time_seconds_total{{{m(IDLE)}}}'
    busy = f"(100 - avg(rate({idle}[2m])) * 100)"
    cores = first(at(f"count({idle})"))
    d = {"customer": customer, "machine": instance, "window_minutes": _window_secs(window) // 60,
         "window_end": datetime.fromtimestamp(end_ts, ZoneInfo("Europe/London")).isoformat(),
         "cpu_cores": cores,
         "cpu_pct_avg": first(at(f"avg_over_time({busy}[{W}:1m])")),
         "cpu_pct_peak": first(at(f"max_over_time({busy}[{W}:1m])"))}
    modes = at(f'avg_over_time((avg by (mode) (rate(windows_cpu_time_seconds_total{{{m()}}}[2m])) * 100)[{W}:1m])')
    d["cpu_pct_by_mode"] = {l.get("mode"): round(v, 1) for l, v in modes}
    lp = f'windows_hyperv_hypervisor_logical_processor_time_seconds_total{{{m(LP_IDLE)}}}'
    phys = first(at(f"avg_over_time((100 - avg(rate({lp}[2m])) * 100)[{W}:1m])"))
    if phys is not None:
        d["host_cpu_pct_incl_vms_avg"] = phys
        vm = f"sum by (vm) (rate(windows_hyperv_hypervisor_virtual_processor_run_time_seconds_total{{{m()}}}[2m]))"
        d["vm_cpu_cores_avg"] = {l.get("vm"): round(v, 2) for l, v in at(f"topk(10, avg_over_time(({vm})[{W}:1m]))")}
        d["vm_cpu_cores_peak"] = {l.get("vm"): round(v, 2) for l, v in at(f"topk(10, max_over_time(({vm})[{W}:1m]))")}
    proc = f'sum by (process) (rate({{__name__=~"{PROC}",{m()}}}[2m]))'
    top = at(f"topk(10, avg_over_time(({proc})[{W}:1m]))")
    if top:
        d["top_processes_cores_avg"] = {l.get("process"): round(v, 2) for l, v in top}
        d["top_processes_cores_peak"] = {
            l.get("process"): round(v, 2) for l, v in at(f"topk(10, max_over_time(({proc})[{W}:1m]))")}
    else:
        d["top_processes"] = "NOT COLLECTED - enable the windows_exporter process collector on this machine"
    d["processor_queue_length_avg"] = first(at(f"avg_over_time(windows_system_processor_queue_length{{{m()}}}[{W}])"))
    d["memory_free_pct_avg"] = first(at(
        f"avg_over_time((100 * windows_memory_available_bytes{{{m()}}} / on (customer, instance) windows_memory_physical_total_bytes{{{m()}}})[{W}:1m])"))
    # ---- memory
    mem = (f"100 * windows_memory_available_bytes{{{m()}}}"
           f" / on (customer, instance) windows_memory_physical_total_bytes{{{m()}}}")
    d["memory_free_pct_min"] = first(at(f"min_over_time(({mem})[{W}:1m])"))
    d["memory_total_gb"] = first(at(f"windows_memory_physical_total_bytes{{{m()}}} / 1e9"))
    d["memory_committed_pct_of_limit_avg"] = first(at(
        f"avg_over_time((100 * windows_memory_committed_bytes{{{m()}}} / on (customer, instance) windows_memory_commit_limit{{{m()}}})[{W}:1m])"))
    d["hard_page_faults_reads_per_sec_avg"] = first(at(f"avg_over_time(rate(windows_memory_swap_page_reads_total{{{m()}}}[2m])[{W}:1m])"))
    pm = f'sum by (process) ({{__name__=~"windows_process_(working_set_private|private)_bytes",{m()}}})'
    top_mem = at(f"topk(10, max_over_time(({pm})[{W}:1m]) / 1e9)")
    if top_mem:
        d["top_processes_memory_gb_peak"] = {l.get("process"): round(v, 2) for l, v in top_mem}

    # ---- disks (logical volumes)
    vol = m(HIDDEN_VOL)
    disks = {}
    for key, q in (
        ("busy_pct_avg", f"avg_over_time((100 - 100 * rate(windows_logical_disk_idle_seconds_total{{{vol}}}[2m]))[{W}:1m])"),
        ("busy_pct_peak", f"max_over_time((100 - 100 * rate(windows_logical_disk_idle_seconds_total{{{vol}}}[2m]))[{W}:1m])"),
        ("read_latency_ms_avg", f"avg_over_time((1000 * rate(windows_logical_disk_read_seconds_total{{{vol}}}[2m]) / rate(windows_logical_disk_reads_total{{{vol}}}[2m]))[{W}:1m])"),
        ("write_latency_ms_avg", f"avg_over_time((1000 * rate(windows_logical_disk_write_seconds_total{{{vol}}}[2m]) / rate(windows_logical_disk_writes_total{{{vol}}}[2m]))[{W}:1m])"),
        ("read_mb_s_avg", f"avg_over_time(rate(windows_logical_disk_read_bytes_total{{{vol}}}[2m])[{W}:1m]) / 1e6"),
        ("write_mb_s_avg", f"avg_over_time(rate(windows_logical_disk_write_bytes_total{{{vol}}}[2m])[{W}:1m]) / 1e6"),
        ("queue_avg", f"avg_over_time(windows_logical_disk_requests_queued{{{vol}}}[{W}])"),
        ("free_gb_end", f"windows_logical_disk_free_bytes{{{vol}}} / 1e9"),
        ("free_gb_change_in_window", f"delta(windows_logical_disk_free_bytes{{{vol}}}[{W}]) / 1e9"),
    ):
        for l, v in at(q):
            if v == v:  # skip NaN (no I/O)
                disks.setdefault(l.get("volume"), {})[key] = round(v, 2)
    d["disks"] = disks
    pio = f'sum by (process) (rate({{__name__=~"windows_process_io_bytes(_total)?",{m()}}}[2m]))'
    top_io = at(f"topk(8, avg_over_time(({pio})[{W}:1m]) / 1e6)")
    if top_io:
        d["top_processes_io_mb_s_avg"] = {l.get("process"): round(v, 2) for l, v in top_io}

    # ---- network
    nets = {}
    for key, q in (
        ("in_mbit_s_avg", f"avg_over_time(rate(windows_net_bytes_received_total{{{m()}}}[2m])[{W}:1m]) * 8 / 1e6"),
        ("out_mbit_s_avg", f"avg_over_time(rate(windows_net_bytes_sent_total{{{m()}}}[2m])[{W}:1m]) * 8 / 1e6"),
        ("utilisation_pct_peak", f"max_over_time((100 * rate(windows_net_bytes_total{{{m()}}}[2m]) / windows_net_current_bandwidth_bytes{{{m()}}})[{W}:1m])"),
        ("errors_and_discards", f"increase(windows_net_packets_received_errors_total{{{m()}}}[{W}]) + increase(windows_net_packets_outbound_errors_total{{{m()}}}[{W}]) + increase(windows_net_packets_received_discarded_total{{{m()}}}[{W}]) + increase(windows_net_packets_outbound_discarded_total{{{m()}}}[{W}])"),
    ):
        for l, v in at(q):
            if v == v and l.get("nic"):
                nets.setdefault(l["nic"], {})[key] = round(v, 2)
    d["network"] = {k: v for k, v in nets.items() if any(x for x in v.values())}

    # ---- services and restarts
    changed = at(f'changes(windows_service_state{{{m(RUNNING)}}}[{W}]) > 0')
    d["services_that_changed_state"] = sorted(l.get("service", "?") for l, _ in changed)[:30]
    stopped = at(f'windows_service_state{{{m(RUNNING)}}} == 0 and on (customer, instance, service) windows_service_start_mode{{{m(AUTO)}}} == 1')
    d["auto_services_not_running_at_end"] = sorted(l.get("service", "?") for l, _ in stopped)[:40]
    d["restarted_in_window"] = bool(first(at(f"changes(windows_system_boot_time_timestamp{{{m()}}}[{W}])")) or 0)
    d["process_count_avg"] = first(at(f"avg_over_time(windows_system_processes{{{m()}}}[{W}])"))

    # ---- event log (24h up to the end of the window)
    try:
        d["event_log_24h_before_end"] = event_summary(customer, instance, at=end_ts)
    except Exception as e:
        d["event_log_24h_before_end"] = f"unavailable: {e}"

    # CPU line for the chart
    span = _window_secs(window)
    pad = max(span // 2, 900)
    series = prom_range(busy, end_ts - span - pad, end_ts + pad, max(span // 120, 30))
    d["_cpu_series"] = series[0][1] if series else []
    return d


def investigate(customer, instance, end_ts, window, use_ai=True):
    data = gather(customer, instance, end_ts, window)
    finding = None
    if use_ai:
        try:
            finding = ask_claude(SYSTEM, {k: v for k, v in data.items() if not k.startswith("_")}, Finding)
        except Exception as e:
            data["ai_error"] = str(e)
    return data, finding


def parse_when(s):
    return datetime.strptime(s, "%Y-%m-%d %H:%M").replace(tzinfo=ZoneInfo("Europe/London")).timestamp()


if __name__ == "__main__":
    if len(sys.argv) < 4:
        sys.exit(__doc__)
    cust, inst, when = sys.argv[1:4]
    window = sys.argv[4] if len(sys.argv) > 4 else "1h"
    # the time given is the START of the window
    end = parse_when(when) + _window_secs(window)
    data, f = investigate(cust, inst, end, window)
    for k, v in data.items():
        if not k.startswith("_"):
            print(f"{k}: {v}")
    if f:
        print("\n" + f.summary)
        for title, items in (("Main culprits", f.main_culprits), ("Likely causes", f.likely_causes),
                             ("How to confirm", f.how_to_confirm), ("Fixes", f.fixes), ("Prevent", f.prevent)):
            print(f"\n{title}:\n" + "\n".join("  - " + i for i in items))
