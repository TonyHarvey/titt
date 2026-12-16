"""The TITT dashboards for Grafana (hub 2.62.0), built here so they always match the hub's own metric and label names.

logs_setup.py writes them to /etc/hub-logs/dashboards/*.json and Grafana loads them from there (read-only: "Save as"
makes your own copy). Every dashboard has a customer picker; the machine dashboards also have a machine picker, and
the machine name is the same one the hub uses for logs (the computer name, without :port), so graphs and log lines
line up.

    python3 grafana_dash.py OUTDIR      writes them (logs_setup.py does this)
"""
import json
import os
import sys

PROM = {"type": "prometheus", "uid": "prometheus"}
LOKI = {"type": "loki", "uid": "loki"}
C = 'customer=~"$customer"'
M = 'instance=~"$machine(:.*)?"'


def _var_customer(multi=True):
    return {"name": "customer", "label": "Customer", "type": "query", "datasource": PROM, "refresh": 1,
            "query": {"query": "label_values(up, customer)", "refId": "customer"}, "definition": "label_values(up, customer)",
            "multi": multi, "includeAll": multi, "allValue": ".+", "current": {}, "sort": 1}


def _var_machine(job_re):
    q = f'label_values(up{{job=~"{job_re}", {C}}}, instance)'
    return {"name": "machine", "label": "Machine", "type": "query", "datasource": PROM, "refresh": 2,
            "query": {"query": q, "refId": "machine"}, "definition": q, "regex": "/^([^:]+)/", "current": {}, "sort": 1}


class Board:
    def __init__(self, uid, title, variables, desc=""):
        self.d = {"uid": uid, "title": title, "description": desc, "tags": ["titt"], "editable": True, "schemaVersion": 39,
                  "time": {"from": "now-24h", "to": "now"}, "refresh": "1m", "timezone": "browser", "graphTooltip": 1,
                  "templating": {"list": variables}, "panels": [],
                  "links": [{"title": "TITT dashboards", "type": "dashboards", "tags": ["titt"], "asDropdown": True}]}
        self.x = self.y = self.row_h = 0
        self.id = 0

    def _place(self, w, h):
        if self.x + w > 24:
            self.x, self.y, self.row_h = 0, self.y + self.row_h, 0
        pos = {"x": self.x, "y": self.y, "w": w, "h": h}
        self.x += w
        self.row_h = max(self.row_h, h)
        return pos

    def add(self, panel, w=12, h=8):
        self.id += 1
        panel.update(id=self.id, gridPos=self._place(w, h))
        self.d["panels"].append(panel)
        return self

    def row(self, title):
        self.x, self.y, self.row_h = 0, self.y + self.row_h, 0
        self.id += 1
        self.d["panels"].append({"type": "row", "title": title, "id": self.id, "collapsed": False,
                                 "gridPos": {"x": 0, "y": self.y, "w": 24, "h": 1}, "panels": []})
        self.y += 1
        return self


def _targets(exprs, ds=PROM):
    out = []
    for i, e in enumerate(exprs):
        expr, legend = e if isinstance(e, tuple) else (e, "")
        t = {"refId": chr(65 + i), "expr": expr, "datasource": ds}
        if legend:
            t["legendFormat"] = legend
        out.append(t)
    return out


def ts(title, exprs, unit="short", ds=PROM, stack=False, maxv=None, desc="", bars=False):
    p = {"type": "timeseries", "title": title, "description": desc, "datasource": ds, "targets": _targets(exprs, ds),
         "fieldConfig": {"defaults": {"unit": unit, "custom": {"fillOpacity": 60 if bars else 10, "lineWidth": 1,
                                                               "drawStyle": "bars" if bars else "line",
                                                               "stacking": {"mode": "normal" if stack else "none"}}},
                         "overrides": []},
         "options": {"legend": {"displayMode": "list", "placement": "bottom"}, "tooltip": {"mode": "multi", "sort": "desc"}}}
    if maxv is not None:
        p["fieldConfig"]["defaults"].update(min=0, max=maxv)
    return p


def stat(title, expr, unit="short", thresholds=None, desc="", color_mode="value"):
    steps = [{"color": "green", "value": None}] + [{"color": c, "value": v} for v, c in (thresholds or [])]
    return {"type": "stat", "title": title, "description": desc, "datasource": PROM, "targets": _targets([expr]),
            "fieldConfig": {"defaults": {"unit": unit, "thresholds": {"mode": "absolute", "steps": steps},
                                         "noValue": "0"}, "overrides": []},
            "options": {"reduceOptions": {"calcs": ["lastNotNull"]}, "colorMode": color_mode, "graphMode": "none"}}


def table(title, expr, desc="", hide=()):
    t = _targets([expr])
    t[0].update(instant=True, format="table")
    excl = {k: True for k in ("Time", "Value", "__name__", "job", "source", *hide)}
    return {"type": "table", "title": title, "description": desc, "datasource": PROM, "targets": t,
            "transformations": [{"id": "organize", "options": {"excludeByName": excl}}], "options": {"showHeader": True}}


def logs(title, expr, desc=""):
    return {"type": "logs", "title": title, "description": desc, "datasource": LOKI, "targets": _targets([expr], LOKI),
            "options": {"showTime": True, "wrapLogMessage": True, "sortOrder": "Descending", "enableLogDetails": True,
                        "showLabels": False, "dedupStrategy": "none"}}


LOG_MACHINE = '{customer="$customer", machine=~"(?i)$machine"}'


def fleet():
    b = Board("titt-fleet", "TITT · Fleet", [_var_customer()],
              "Every customer's machines at a glance. Pick a customer at the top.")
    b.add(stat("Machines reporting", f'count(up{{{C}, job=~"windows|linux|pve"}} == 1)'), 6, 4)
    b.add(stat("Not reporting", f'count(up{{{C}, job=~"windows|linux|pve"}} == 0)', thresholds=[(1, "red")]), 6, 4)
    b.add(stat("Alerts firing", f'count(ALERTS{{alertstate="firing", {C}}})', thresholds=[(1, "orange")]), 6, 4)
    b.add(stat("Log errors (24 h)", f'sum(count_over_time({{{C}, level=~"critical|error"}}[24h]))', thresholds=[(1, "orange")])
          | {"datasource": LOKI, "targets": _targets([f'sum(count_over_time({{{C}, level=~"critical|error"}}[24h]))'], LOKI)}, 6, 4)
    b.add(table("Alerts firing now", f'ALERTS{{alertstate="firing", {C}}}', hide=("alertstate",)), 24, 7)
    b.add(table("Machines not reporting", f'up{{{C}, job=~"windows|linux|pve"}} == 0'), 12, 7)
    b.add(ts("Busiest Windows machines (CPU %)",
             [(f'topk(10, 100 - avg by (customer, instance) (rate(windows_cpu_time_seconds_total{{{C}, mode="idle"}}[5m])) * 100)',
               "{{customer}} {{instance}}")], "percent", maxv=100), 12, 7)
    b.add(ts("Fullest drives (% used)",
             [(f'topk(10, 100 - 100 * windows_logical_disk_free_bytes{{{C}, volume=~"[A-Z]:"}} / windows_logical_disk_size_bytes{{{C}, volume=~"[A-Z]:"}})',
               "{{instance}} {{volume}}"),
              (f'topk(10, 100 - 100 * node_filesystem_avail_bytes{{{C}, fstype!~"tmpfs|devtmpfs|overlay|squashfs|ramfs|fuse.*|nsfs|efivarfs"}}'
               f' / node_filesystem_size_bytes{{{C}, fstype!~"tmpfs|devtmpfs|overlay|squashfs|ramfs|fuse.*|nsfs|efivarfs"}})',
               "{{instance}} {{mountpoint}}")], "percent", maxv=100), 12, 7)
    b.add(ts("Log errors by machine", [(f'sum by (customer, machine) (count_over_time({{{C}, level=~"critical|error"}}[$__auto]))',
                                         "{{customer}} {{machine}}")], ds=LOKI, bars=True, stack=True), 24, 7)
    b.add(logs("Latest errors from every machine", f'{{{C}, level=~"critical|error"}}'), 24, 12)
    return b.d


def windows():
    b = Board("titt-windows", "TITT · Windows machine", [_var_customer(False), _var_machine("windows")],
              "One Windows PC or server: the same numbers as the hub's Health and Performance tabs, and its event log.")
    s = f"{C}, {M}"
    b.add(stat("Up for", f'time() - windows_system_boot_time_timestamp{{{s}}}', "s"), 6, 4)
    b.add(stat("CPU now", f'100 - avg(rate(windows_cpu_time_seconds_total{{{s}, mode="idle"}}[5m])) * 100', "percent",
               [(80, "orange"), (95, "red")]), 6, 4)
    b.add(stat("Memory used", f'100 - 100 * windows_memory_available_bytes{{{s}}} / windows_memory_physical_total_bytes{{{s}}}',
               "percent", [(85, "orange"), (95, "red")]), 6, 4)
    b.add(stat("Errors in its log (24 h)", "x") | {"datasource": LOKI, "targets": _targets(
        ['sum(count_over_time({customer="$customer", machine=~"(?i)$machine", level=~"critical|error"}[24h]))'], LOKI)}, 6, 4)
    b.add(ts("CPU %", [(f'100 - avg(rate(windows_cpu_time_seconds_total{{{s}, mode="idle"}}[5m])) * 100', "CPU")], "percent", maxv=100), 12, 8)
    b.add(ts("Memory %", [(f'100 - 100 * windows_memory_available_bytes{{{s}}} / windows_memory_physical_total_bytes{{{s}}}', "memory")],
             "percent", maxv=100), 12, 8)
    b.add(ts("Drive space used %", [(f'100 - 100 * windows_logical_disk_free_bytes{{{s}, volume=~"[A-Z]:"}} / '
                                     f'windows_logical_disk_size_bytes{{{s}, volume=~"[A-Z]:"}}', "{{volume}}")], "percent", maxv=100), 12, 8)
    b.add(ts("Drive reads and writes", [(f'sum(rate(windows_logical_disk_read_bytes_total{{{s}, volume=~"[A-Z]:"}}[5m]))', "read"),
                                        (f'sum(rate(windows_logical_disk_write_bytes_total{{{s}, volume=~"[A-Z]:"}}[5m]))', "write")],
             "Bps"), 12, 8)
    b.add(ts("Network", [(f'sum(rate(windows_net_bytes_received_total{{{s}, nic!~".*(Virtual|vEthernet|Loopback|isatap|Teredo).*"}}[5m])) * 8', "in"),
                         (f'sum(rate(windows_net_bytes_sent_total{{{s}, nic!~".*(Virtual|vEthernet|Loopback|isatap|Teredo).*"}}[5m])) * 8', "out")],
             "bps"), 12, 8)
    b.add(ts("CPU temperature", [(f'max(monitoring_cpu_temperature_celsius{{{s}}}) or max(windows_thermalzone_temperature_celsius{{{s}}})',
                                  "°C")], "celsius"), 12, 8)
    b.add(table("Automatic services that are stopped",
                f'windows_service_state{{{s}, state="stopped"}} == 1 and on (customer, instance, name) '
                f'windows_service_start_mode{{{s}, start_mode="auto"}} == 1', hide=("state",)), 12, 8)
    b.add(ts("Event log lines by level", [('sum by (level) (count_over_time(' + LOG_MACHINE + '[$__auto]))', "{{level}}")],
             ds=LOKI, bars=True, stack=True), 12, 8)
    b.add(logs("Event log (warnings and errors)", LOG_MACHINE), 24, 14)
    return b.d


def linux():
    b = Board("titt-linux", "TITT · Linux and Proxmox", [_var_customer(False), _var_machine("linux|pve")],
              "A Linux server, site box or Proxmox host, its containers and VMs, and its journal.")
    s = f"{C}, {M}"
    fs = 'fstype!~"tmpfs|devtmpfs|overlay|squashfs|ramfs|fuse.*|nsfs|efivarfs"'
    b.add(stat("Up for", f'time() - node_boot_time_seconds{{{s}}}', "s"), 6, 4)
    b.add(stat("CPU now", f'100 - avg(rate(node_cpu_seconds_total{{{s}, mode="idle"}}[5m])) * 100', "percent", [(80, "orange"), (95, "red")]), 6, 4)
    b.add(stat("Memory used", f'100 - 100 * node_memory_MemAvailable_bytes{{{s}}} / node_memory_MemTotal_bytes{{{s}}}', "percent",
               [(85, "orange"), (95, "red")]), 6, 4)
    b.add(stat("Updates waiting", f'sum(apt_upgrades_pending{{{s}}})', thresholds=[(1, "orange")]), 6, 4)
    b.add(ts("CPU % and load", [(f'100 - avg(rate(node_cpu_seconds_total{{{s}, mode="idle"}}[5m])) * 100', "CPU %"),
                                (f'node_load5{{{s}}}', "load (5 min)")]), 12, 8)
    b.add(ts("Memory %", [(f'100 - 100 * node_memory_MemAvailable_bytes{{{s}}} / node_memory_MemTotal_bytes{{{s}}}', "memory"),
                          (f'100 * (1 - node_memory_SwapFree_bytes{{{s}}} / node_memory_SwapTotal_bytes{{{s}}})', "swap")], "percent", maxv=100), 12, 8)
    b.add(ts("Disk space used %", [(f'100 - 100 * node_filesystem_avail_bytes{{{s}, {fs}}} / node_filesystem_size_bytes{{{s}, {fs}}}',
                                    "{{mountpoint}}")], "percent", maxv=100), 12, 8)
    b.add(ts("Network", [(f'sum(rate(node_network_receive_bytes_total{{{s}, device!~"lo|veth.*|tap.*|fwbr.*|fwpr.*|fwln.*"}}[5m])) * 8', "in"),
                         (f'sum(rate(node_network_transmit_bytes_total{{{s}, device!~"lo|veth.*|tap.*|fwbr.*|fwpr.*|fwln.*"}}[5m])) * 8', "out")],
             "bps"), 12, 8)
    b.row("Proxmox containers and VMs (Proxmox hosts only)")
    b.add(ts("Guests: CPU %", [(f'100 * pve_cpu_usage_ratio{{{C}, id=~"(qemu|lxc)/.*"}} * on (customer, id) group_left(name) pve_guest_info{{{C}}}',
                                "{{name}}")], "percent"), 12, 8)
    b.add(ts("Guests: memory used", [(f'pve_memory_usage_bytes{{{C}, id=~"(qemu|lxc)/.*"}} * on (customer, id) group_left(name) pve_guest_info{{{C}}}',
                                      "{{name}}")], "bytes"), 12, 8)
    b.add(table("Guests not running", f'pve_up{{{C}, id=~"(qemu|lxc)/.*"}} == 0 and on (customer, id) pve_onboot_status{{{C}}} == 1'), 12, 7)
    b.add(ts("Journal lines by level", [('sum by (level) (count_over_time(' + LOG_MACHINE + '[$__auto]))', "{{level}}")],
             ds=LOKI, bars=True, stack=True), 12, 7)
    b.add(logs("Journal (warnings, errors, sign-ins, backups)", LOG_MACHINE), 24, 14)
    return b.d


def network():
    b = Board("titt-network", "TITT · Internet and network", [_var_customer()],
              "Internet and VPN checks from each site, the routers' internet lines and their traffic.")
    b.add(ts("Internet and VPN up (1 = up)", [(f'max by (customer, site, kind) (probe_success{{{C}}})', "{{customer}} {{site}} {{kind}}")],
             maxv=1), 12, 8)
    b.add(ts("Internet round trip", [(f'min by (customer, site) (probe_icmp_duration_seconds{{{C}, phase="rtt", kind="internet"}})',
                                      "{{customer}} {{site}}")], "s"), 12, 8)
    b.add(ts("Internet line download", [(f'rate(ifHCInOctets{{{C}, wan="yes"}}[5m]) * 8 or rate(ifInOctets{{{C}, wan="yes"}}[5m]) * 8',
                                         "{{instance}} {{ifDescr}}")], "bps"), 12, 8)
    b.add(ts("Internet line upload", [(f'rate(ifHCOutOctets{{{C}, wan="yes"}}[5m]) * 8 or rate(ifOutOctets{{{C}, wan="yes"}}[5m]) * 8',
                                       "{{instance}} {{ifDescr}}")], "bps"), 12, 8)
    b.add(table("Router lines that are down", f'ifOperStatus{{{C}, job="snmp", wan="yes"}} != 1'), 12, 7)
    b.add(ts("Line errors per minute", [(f'rate(ifInErrors{{{C}, wan="yes"}}[15m]) * 60', "{{instance}} {{ifDescr}}")]), 12, 7)
    return b.d


def ups():
    b = Board("titt-ups", "TITT · UPS and power", [_var_customer()],
              "The UPS at each site (from NUT through the site box) and the power the machines use.")
    b.add(ts("Battery charge", [(f'monitoring_ups_battery_charge_percent{{{C}}}', "{{customer}} {{instance}}")], "percent", maxv=100), 12, 8)
    b.add(ts("Runtime on battery", [(f'monitoring_ups_battery_runtime_seconds{{{C}}}', "{{customer}} {{instance}}")], "s"), 12, 8)
    b.add(ts("Load", [(f'monitoring_ups_load_percent{{{C}}}', "{{customer}} {{instance}}")], "percent", maxv=100), 12, 8)
    b.add(ts("Mains voltage in", [(f'monitoring_ups_input_voltage{{{C}}}', "{{customer}} {{instance}}")], "volt"), 12, 8)
    b.add(ts("On battery (1 = yes)", [(f'monitoring_ups_status{{{C}, flag="OB"}}', "{{customer}} {{instance}}")], maxv=1), 12, 7)
    b.add(ts("Power drawn", [(f'monitoring_ups_realpower_watts{{{C}}}', "UPS {{customer}} {{instance}}")], "watt"), 12, 7)
    return b.d


def logs_board():
    lv = {"name": "level", "label": "Level", "type": "custom", "query": "critical|error,critical|error|warning,.+",
          "current": {"text": "critical|error|warning", "value": "critical|error|warning"},
          "options": [{"text": t, "value": t, "selected": t == "critical|error|warning"}
                      for t in ("critical|error", "critical|error|warning", ".+")]}
    find = {"name": "find", "label": "Words to find", "type": "textbox", "query": "", "current": {"text": "", "value": ""}}
    machine = {"name": "machine", "label": "Machine", "type": "query", "datasource": LOKI, "refresh": 2,
               "query": {"label": "machine", "stream": '{customer=~"$customer"}', "type": 1, "refId": "machine"},
               "definition": 'label_values({customer=~"$customer"}, machine)', "multi": True, "includeAll": True,
               "allValue": ".+", "current": {}, "sort": 1}
    b = Board("titt-logs", "TITT · Logs", [_var_customer(), machine, lv, find],
              "Search every machine's logs: pick customers, machines and a level, and type words to find.")
    sel = '{customer=~"$customer", machine=~"$machine", level=~"$level"} |~ "(?i)$find"'
    b.add(ts("Lines by machine", [(f'sum by (machine) (count_over_time({sel}[$__auto]))', "{{machine}}")], ds=LOKI, bars=True, stack=True), 24, 7)
    b.add(logs("Log lines", sel), 24, 18)
    return b.d


BOARDS = {"fleet": fleet, "windows": windows, "linux": linux, "network": network, "ups": ups, "logs": logs_board}


def write(outdir):
    os.makedirs(outdir, exist_ok=True)
    names = []
    for name, fn in BOARDS.items():
        path = os.path.join(outdir, f"titt-{name}.json")
        with open(path + ".tmp", "w") as f:
            json.dump(fn(), f, indent=1)
        os.replace(path + ".tmp", path)
        names.append(path)
    # dashboards an older hub wrote that this one no longer has
    for f in os.listdir(outdir):
        p = os.path.join(outdir, f)
        if f.startswith("titt-") and f.endswith(".json") and p not in names:
            os.remove(p)
    return names


if __name__ == "__main__":
    print("\n".join(write(sys.argv[1] if len(sys.argv) > 1 else "dashboards")))
