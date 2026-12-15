#!/usr/bin/env python3
"""Suggest (and optionally apply) smaller memory limits for Proxmox containers that have far more than they use.

Run on the Proxmox host as root:
    python3 right-size-containers.py            # shows the plan, changes nothing
    python3 right-size-containers.py --apply    # applies it (live, no container restart needed)

How it decides, per RUNNING container:
  * looks at the highest memory use in the last week (the same data as the Memory graph in the Proxmox UI)
  * new limit = that peak x 1.5 (headroom for spikes), rounded up to 256 MB, never below 256 MB
  * only shrinks when that saves at least 25% and at least 256 MB; never grows anything automatically
    (containers whose peak is over 85% of their limit are listed so you can give them more by hand)
  * skips containers up for less than 3 days (not enough history), and anything in SKIP below
Undo: each change is printed as the exact "pct set" command with the old value, and logged to
/root/right-size-containers.log.
"""
import json
import math
import subprocess
import sys
import time

SKIP = {802}          # the monitoring hub: its Prometheus needs room for start-up replays
HEADROOM = 1.5
STEP = 256            # MB
FLOOR = 256           # MB
MIN_SAVING_PCT = 25
MIN_SAVING_MB = 256
MIN_UPTIME_DAYS = 3


def pvesh(path, **params):
    cmd = ["pvesh", "get", path, "--output-format", "json"] + [f"--{k}={v}" for k, v in params.items()]
    return json.loads(subprocess.run(cmd, capture_output=True, text=True, check=True).stdout)


def main():
    apply = "--apply" in sys.argv
    node = subprocess.run(["hostname"], capture_output=True, text=True).stdout.strip()
    cts = sorted(pvesh(f"/nodes/{node}/lxc"), key=lambda c: int(c["vmid"]))
    plan, grow, rows = [], [], []
    for c in cts:
        vmid, name = int(c["vmid"]), c.get("name", "")
        limit = int(c.get("maxmem", 0)) // 1048576
        if c.get("status") != "running":
            rows.append((vmid, name, limit, None, None, "stopped, skipped"))
            continue
        if vmid in SKIP:
            rows.append((vmid, name, limit, None, None, "skipped (hub)"))
            continue
        up_days = c.get("uptime", 0) / 86400
        rrd = pvesh(f"/nodes/{node}/lxc/{vmid}/rrddata", timeframe="week", cf="MAX")
        peak = max((p.get("mem") or 0 for p in rrd), default=0) / 1048576
        if up_days < MIN_UPTIME_DAYS:
            rows.append((vmid, name, limit, peak, None, f"up only {up_days:.1f} days, skipped"))
            continue
        new = max(FLOOR, int(math.ceil(peak * HEADROOM / STEP) * STEP))
        if limit and peak / limit > 0.85:
            grow.append((vmid, name, limit, peak))
            rows.append((vmid, name, limit, peak, None, "NEEDS MORE (peak over 85%)"))
        elif limit - new >= MIN_SAVING_MB and (limit - new) * 100 / limit >= MIN_SAVING_PCT:
            plan.append((vmid, name, limit, new))
            rows.append((vmid, name, limit, peak, new, f"shrink, frees {limit - new} MB"))
        else:
            rows.append((vmid, name, limit, peak, None, "about right"))

    print(f"{'CT':>5}  {'name':<26}{'limit MB':>9}{'week peak':>10}{'new MB':>8}  verdict")
    for vmid, name, limit, peak, new, why in rows:
        print(f"{vmid:>5}  {name[:25]:<26}{limit:>9}{'' if peak is None else f'{peak:.0f}':>10}{'' if new is None else new:>8}  {why}")
    saved = sum(l - n for _, _, l, n in plan)
    print(f"\n{len(plan)} container(s) to shrink, freeing {saved} MB ({saved / 1024:.1f} GB) of limits.")
    for vmid, name, limit, peak in grow:
        print(f"  Consider more for {vmid} {name}: peak {peak:.0f} of {limit} MB -> pct set {vmid} -memory {int(math.ceil(peak * HEADROOM / STEP) * STEP)}")
    if not plan:
        return
    if not apply:
        print("\nNothing changed. Run again with --apply to make these changes (live, no restart).")
        return
    with open("/root/right-size-containers.log", "a") as log:
        for vmid, name, limit, new in plan:
            r = subprocess.run(["pct", "set", str(vmid), "-memory", str(new)], capture_output=True, text=True)
            ok = r.returncode == 0
            line = (f"{time.strftime('%Y-%m-%d %H:%M')} CT {vmid} {name}: {limit} -> {new} MB "
                    f"{'OK' if ok else 'FAILED: ' + r.stderr.strip()}  (undo: pct set {vmid} -memory {limit})")
            print(line)
            log.write(line + "\n")
    print("Done. Undo commands are in /root/right-size-containers.log")


if __name__ == "__main__":
    main()
