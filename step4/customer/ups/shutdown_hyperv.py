#!/usr/bin/env python3
"""Shuts the Hyper-V hosts down cleanly during a long power cut. Called by NUT (upssched) on the Proxmox box:
after UPS_MINUTES on battery, or straight away when the battery is low. Hyper-V then saves or shuts down the VMs
as set in each VM's "Automatic Stop Action".

/etc/ups-guard/hyperv.json (600):
  {"enabled": false, "hosts": ["192.168.60.x", ...], "user": "BWL\\\\SvcAccount", "password_file": "/etc/ups-guard/password"}
Nothing happens until "enabled" is true. Test first:  /opt/ups-guard/venv/bin/python shutdown_hyperv.py --test
"""
import json
import os
import sys
import syslog
import time

CONF = "/etc/ups-guard/hyperv.json"


def log(msg):
    syslog.syslog(syslog.LOG_WARNING, f"ups-guard: {msg}")
    print(msg)


def main():
    import winrm
    test = "--test" in sys.argv
    with open(CONF) as f:
        c = json.load(f)
    with open(c["password_file"]) as f:
        pw = f.read().strip()
    if not test and not c.get("enabled"):
        log("power cut shutdown NOT done: enabled is false in /etc/ups-guard/hyperv.json")
        return 0
    if not test:
        os.makedirs("/var/lib/ups-guard", exist_ok=True)
        with open("/var/lib/ups-guard/last-shutdown", "w") as f:
            f.write(str(int(time.time())))
    rc = 0
    for host in c.get("hosts", []):
        try:
            s = winrm.Session(f"http://{host}:5985/wsman", auth=(c["user"], pw), transport="ntlm",
                              message_encryption="always", read_timeout_sec=40, operation_timeout_sec=30)
            if test:
                r = s.run_ps("$env:COMPUTERNAME + ': ' + ((Get-VM | Group-Object AutomaticStopAction | "
                             "ForEach-Object { \"$($_.Count) VM(s) $($_.Name)\" }) -join ', ')")
                log(f"test OK {host}: {r.std_out.decode(errors='replace').strip()}")
            else:
                s.run_ps("Stop-Computer -Force")
                log(f"power cut: shutdown sent to {host}")
        except Exception as e:
            # Stop-Computer drops the connection: that's expected
            if test:
                log(f"test FAILED {host}: {e}")
                rc = 1
            else:
                log(f"power cut: shutdown sent to {host} ({type(e).__name__})")
    return rc


if __name__ == "__main__":
    sys.exit(main())
