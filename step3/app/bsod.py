"""Blue screen insight (hub 2.40.0 / agent 1.6.0).

The agent reads every crash dump in C:\\Windows\\Minidump (Read-Minidump.ps1, like WhoCrashed) and reports, per
blue screen, the driver it points at (monitoring_bugcheck_crash{culprit, how, company, description, version,
driver_date, device, stack}). This module turns that into a plain-English verdict on the machine's Health tab:

* what the error code means, refined by its first parameter where that matters (0x9F, 0x133, 0x124...);
* the culprit driver, who makes it, its version and age and the device it belongs to;
* the likely reason: a known problem driver, the same driver crashing other PCs, signs of failing hardware
  (different drivers each time = RAM, disk read errors + disk errors, WHEA/CPU errors, heat), two security/VPN
  products clashing, an old driver;
* buttons: update that driver from Windows Update, test the memory at the next restart, disk health, What changed.

Read-only apart from the buttons, which go through the usual confirm page.
"""
import re
import time
from datetime import datetime
from urllib.parse import quote
from zoneinfo import ZoneInfo

from common import esc, prom

UK = ZoneInfo("Europe/London")
DRIVER_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,64}\.(sys|dll)$")
CORE = {"ntoskrnl.exe", "ntkrnlmp.exe", "ntkrnlpa.exe", "ntkrpamp.exe", "hal.dll"}

# Codes that point at hardware rather than a driver, or at a type of hardware
HARDWARE = {"0x00000124": "cpu", "0x0000009c": "cpu", "0x00000101": "cpu", "0x0000007f": "cpu",
            "0x0000001a": "ram", "0x0000004e": "ram", "0x00000050": "ram", "0x00000109": "ram",
            "0x0000007a": "disk", "0x00000077": "disk", "0x000000f4": "disk", "0x00000154": "disk"}

# Extra meaning from the first bugcheck parameter
SUBTYPES = {
    ("0x0000009f", "0x3"): "a device didn't finish going to sleep or waking up within 10 minutes; its driver was still holding the request",
    ("0x0000009f", "0x4"): "Windows' Plug and Play gave up waiting for a device driver while going to sleep",
    ("0x0000009f", "0x1"): "a device was removed while it still had a sleep/wake request outstanding",
    ("0x00000133", "0x0"): "one driver kept a CPU busy for too long (a single long call)",
    ("0x00000133", "0x1"): "the system was stuck waiting on drivers for over 2 minutes, usually storage (SSD firmware or SATA/NVMe driver)",
    ("0x00000124", "0x0"): "the CPU reported an internal error (machine check)",
    ("0x0000007f", "0x8"): "a double fault: often a driver overflowing the kernel stack, or faulty RAM",
    ("0x0000001a", "0x41790"): "a page table was corrupted: classic sign of faulty RAM",
    ("0x000000ef", "0x0"): "a core Windows process died",
}

# Known problem drivers: (pattern, what it is, what usually goes wrong, kind)
KNOWN = [
    (r"^nvlddmkm\.sys$", "NVIDIA graphics driver", "NVIDIA's driver is the most common cause of blue screens on PCs with NVIDIA cards (TDR/0x116 and 0x119 errors). Install the latest driver from the PC maker or NVIDIA; if it started after an update, roll back to the previous version", "graphics"),
    (r"^(atikmdag|atikmpag|amdkmdag|amdkmdap|amdkmpfd)\.sys$", "AMD graphics driver", "AMD graphics drivers often blue-screen after a Windows feature update. Install the latest Adrenalin/PC-maker driver", "graphics"),
    (r"^igdkmd(64|n64|nd64)?\.sys$", "Intel graphics driver", "old Intel graphics drivers crash on sleep/wake and with docks/multiple screens. Install the latest from the PC maker or Intel", "graphics"),
    (r"^(dxgkrnl|dxgmms[12]|watchdog)\.sys$", "Windows' graphics core (DirectX)", "Windows' own graphics layer rarely fails by itself: the graphics card driver underneath it is the usual cause", "graphics"),
    (r"^(netwtw\d+|netwbw\d+|netwsw\d+|netwlv64)\.sys$", "Intel Wi-Fi driver", "Intel Wi-Fi drivers are a well-known cause of 0xD1 and sleep/wake (0x9F) blue screens. Update from Intel or the PC maker; turning off 'Allow the computer to turn off this device to save power' also helps", "wifi"),
    (r"^(rtwlan[a-z]*|rtl8\w*|rtwlane\w*|rtkvhd64)\.sys$", "Realtek Wi-Fi driver", "Realtek Wi-Fi drivers often crash on sleep/wake. Update it; if it keeps happening, a cheap Intel Wi-Fi card or USB adapter is the cure", "wifi"),
    (r"^(athw\w*|athr\w*|qcamain\w*|qca\w+)\.sys$", "Qualcomm Atheros Wi-Fi driver", "Qualcomm/Atheros Wi-Fi drivers commonly crash with 0xD1. Update from the PC maker", "wifi"),
    (r"^(rt640x64|rt68cx21|rt65\w*|rtux64w10|rtcx21x64|rt25cx21x64)\.sys$", "Realtek network (Ethernet) driver", "Realtek Ethernet drivers crash during sleep/wake and with Energy-Efficient Ethernet on. Update it and turn off 'Energy-Efficient Ethernet' / 'Green Ethernet'", "network"),
    (r"^(e1d\w*|e1r\w*|e1i\w*|e2f\w*)\.sys$", "Intel Ethernet driver", "update the Intel network driver from the PC maker or Intel", "network"),
    (r"^(e2xw10x64|killer\w*|kfeco\w*)\.sys$", "Killer network driver", "Killer network software is a known cause of blue screens. Install the plain driver without Killer Control Center", "network"),
    (r"^(tcpip|netio|ndis|fwpkclnt|afd|wfplwfs)\.sys$", "Windows' network stack", "Windows' own networking rarely fails by itself: a VPN, antivirus web filter or network card driver hooked into it is the usual cause (see the other drivers listed)", "network"),
    (r"^(iastora\w*|iastorac|iastoravc|iastorvd|iastorv|iastor)\.sys$", "Intel Rapid Storage (RST) driver", "old Intel RST drivers cause 0x133/0x9F/0xF4 crashes. Update RST from the PC maker, and update the SSD firmware", "storage"),
    (r"^(stornvme|storahci|storport|ataport|classpnp|disk|ntfs|volmgr|partmgr)\.sys$", "Windows' storage driver", "Windows' own disk drivers point at the disk itself: SSD firmware, a failing disk or a loose cable", "storage"),
    (r"^(usbxhci|ucx01000|usbhub3|usbport|usbccgp|usbehci|usbhub)\.sys$", "Windows' USB driver", "a USB device, hub or dock is misbehaving. Unplug USB devices/docks one at a time and update the chipset and dock drivers", "usb"),
    (r"^(dlidusb\w*|dlkmd\w*|dlcdcncm\w*|displaylink\w*)\.sys$", "DisplayLink dock driver", "DisplayLink dock drivers are a known blue-screen cause. Install the latest DisplayLink driver and the dock's firmware", "usb"),
    (r"^(teedriverw\w*|heci\w*|mei\w*)\.sys$", "Intel Management Engine driver", "the Intel ME driver causes sleep/wake (0x9F) crashes when it's old. Update the ME driver and the BIOS from the PC maker", "chipset"),
    (r"^(synt\w*|etd\w*|smbusb?\w*|iaLPSS\w*)\.sys$", "touchpad / chipset driver", "update the touchpad and chipset drivers from the PC maker", "chipset"),
    (r"^acpi\.sys$", "Windows' ACPI (power management) driver", "ACPI crashes point at the BIOS: update the BIOS from the PC maker", "bios"),
    (r"^pci\.sys$", "Windows' PCI bus driver", "points at the device on that bus or the BIOS: update the BIOS and chipset drivers", "bios"),
    # security and VPN filter drivers (also used for 'two products clashing')
    (r"^(sophos\w*|savonaccess|sdcfilter|hmpalert|swi_\w*|sntp)\.sys$", "Sophos", "Sophos filter drivers can crash after a Windows update until Sophos updates. Check Sophos Central for a known issue and that the endpoint is up to date", "security"),
    (r"^csagent\.sys$", "CrowdStrike Falcon", "CrowdStrike has caused mass blue screens before (July 2024). Check the sensor version and CrowdStrike's status page", "security"),
    (r"^(mfehidk|mfefirek|mfeavfk|mfencbdc)\.sys$", "McAfee / Trellix", "McAfee drivers often clash with other antivirus and break after Windows updates. Update or remove it", "security"),
    (r"^(symefasi\w*|symevent\w*|srtsp\w*|sysplant|bhdrvx64|idsvia64|eeCtrl\w*)\.sys$", "Symantec / Norton", "Norton/Symantec drivers clash with other antivirus. Update or remove it", "security"),
    (r"^(ehdrv|eamonm|epfwwfp|edevmon|epfw)\.sys$", "ESET", "update ESET; remove any second antivirus", "security"),
    (r"^(klif|kneps|klflt|klwfp|kl1)\.sys$", "Kaspersky", "update Kaspersky; remove any second antivirus", "security"),
    (r"^(wrkrn|wrcore|wrkrnlmp)\.sys$", "Webroot", "update or remove Webroot", "security"),
    (r"^(gzflt|trufos|bdselfpr|avc3|avckf)\.sys$", "Bitdefender", "update Bitdefender; remove any second antivirus", "security"),
    (r"^(avgsp|avgidsdriver\w*|aswsp|aswsnx|aswmonflt|aswvmm)\.sys$", "Avast / AVG", "Avast/AVG drivers are a known blue-screen cause and clash with business antivirus. Remove them", "security"),
    (r"^(wdfilter|wdnisdrv|wdboot)\.sys$", "Microsoft Defender", "Defender's own driver rarely crashes; check for a second antivirus clashing with it", "security"),
    (r"^(vsdatant)\.sys$", "Check Point / ZoneAlarm firewall", "update or remove it", "vpn"),
    (r"^(acsock64|vpnva\w*|acsandbox)\.sys$", "Cisco AnyConnect / Secure Client VPN", "update Cisco Secure Client", "vpn"),
    (r"^(pangp\w*)\.sys$", "Palo Alto GlobalProtect VPN", "update GlobalProtect", "vpn"),
    (r"^(fortips|fortishield|fortimon\w*|ftvnic|fortiwf\w*)\.sys$", "FortiClient", "update FortiClient", "vpn"),
    (r"^(wintun|wireguard)\.sys$", "WireGuard VPN", "update WireGuard (the hub's laptop VPN uses it)", "vpn"),
    (r"^(npcap|npf|wanpacket)\.sys$", "Npcap / WinPcap packet capture", "old WinPcap/Npcap drivers crash on newer Windows. Update or remove it", "vpn"),
    (r"^(vboxdrv|vboxnetlwf|vboxsup|vboxusbmon|vmx86|vmnetadapter|vmnetbridge|hcmon)\.sys$", "VirtualBox / VMware", "virtual machine software drivers clash with Hyper-V/Memory Integrity. Update or remove it", "virtualisation"),
    (r"^(pawnio)\.sys$", "PawnIO (the hub's CPU temperature reader)", "this is the small driver the hub installs to read CPU temperature and power. Turn that off on this PC to remove it", "hub"),
    (r"^(winring0x64|winring0|cpuz\d+_x64|hwinfo64a|aida64driver|rtcore64|gdrv|asio\w*|atkwmiacpi\w*)\.sys$", "hardware monitoring / RGB / tuning utility", "hardware utilities (CPU-Z, HWiNFO, MSI Afterburner, RGB/fan tools, ASUS AI Suite) load low-level drivers that cause crashes. Uninstall the utility", "utility"),
]


def known(module):
    for pat, what, advice, kind in KNOWN:
        if re.match(pat, module or "", re.I):
            return {"what": what, "advice": advice, "kind": kind}
    return None


def _rows(q):
    try:
        return prom(q)
    except Exception:
        return []


def crashes(cust, inst):
    """One dict per blue screen dump in the last 30 days, newest first."""
    out = []
    for l, v in _rows(f'last_over_time(monitoring_bugcheck_crash{{customer="{cust}",instance="{inst}"}}[2d])'):
        if not l.get("code") or v <= 0 or time.time() - v > 31 * 86400:
            continue
        out.append({**{k: l.get(k, "") for k in ("code", "p1", "culprit", "how", "company", "description", "version",
                                                    "driver_date", "device", "stack", "error", "dump")}, "time": v})
    return sorted(out, key=lambda c: -c["time"])


def _years(date):
    try:
        return (datetime.now() - datetime.strptime(date[:10], "%Y-%m-%d")).days / 365.25
    except Exception:
        return None


def _other_pcs(cust, inst, culprit, mine):
    """Other machines whose crash dumps blame the same driver. A PC scraped under two names (e.g. its name and its
    IP) reports the same dump files with the same times, so those count as this PC, not another one."""
    if not culprit or culprit.lower() in CORE:
        return []
    own = {(c.get("dump"), int(c["time"])) for c in mine}
    seen, same = {}, set()
    for l, v in _rows(f'last_over_time(monitoring_bugcheck_crash{{culprit="{culprit}"}}[30d])'):
        key = (l.get("customer"), l.get("instance"))
        if key == (cust, inst):
            continue
        if (l.get("dump"), int(v)) in own:
            same.add(key)
        seen[key] = True
    return sorted(set(seen) - same)


def _disk_trouble(cust, inst):
    s = f'customer="{cust}",instance="{inst}"'
    return bool(_rows(f"last_over_time(monitoring_physical_disk_errors{{{s}}}[2d]) > 0")
                or _rows(f"last_over_time(monitoring_disk_smart_predict_failure{{{s}}}[2d]) > 0")
                or _rows(f"last_over_time(monitoring_physical_disk_healthy{{{s}}}[2d]) == 0"))


def _hot(cust, inst):
    r = _rows(f'max_over_time(monitoring_cpu_temperature_celsius{{customer="{cust}",instance="{inst}"}}[7d])')
    return max((v for _, v in r), default=0)


def _memtest(cust, inst):
    r = _rows(f'last_over_time(monitoring_memory_test_result{{customer="{cust}",instance="{inst}"}}[30d])')
    return {l.get("result"): v for l, v in r}


def verdict(cust, inst, cs):
    """[(tone, text, [(fix, params)])] most important first."""
    out = []
    if not cs:
        return out
    culprits = [c["culprit"] for c in cs if c["culprit"] and c["culprit"].lower() not in CORE]
    distinct = sorted(set(x.lower() for x in culprits))
    codes = [c["code"] for c in cs]
    kinds = {HARDWARE.get(c) for c in codes} - {None}
    mt = _memtest(cust, inst)

    # 1. hardware patterns
    if mt.get("errors"):
        out.append(("bad", "Windows Memory Diagnostic found errors in the RAM. That's the cause: replace the memory (or reseat it first).", []))
    if "cpu" in kinds and not distinct:
        hot = _hot(cust, inst)
        txt = ("Hardware, not a driver: this error comes from the CPU itself (machine check / hardware error). Usual causes are "
               "overheating, an unstable power supply, an overclock or out-of-date BIOS.")
        if hot >= 90:
            txt += f" The CPU reached {hot:.0f} °C this week, so overheating is likely: clean the fans and vents."
        out.append(("bad", txt, [] if hot else [("cpu-temp-on", {})]))
    if len(cs) >= 3 and len(distinct) >= 3:
        out.append(("bad", f"{len(cs)} blue screens blamed on {len(distinct)} different drivers ({', '.join(distinct[:4])}). When the "
                    "driver changes every time, the driver usually isn't the problem: faulty RAM (or overheating) corrupts "
                    "whatever happens to be running. Test the memory first.",
                    [] if mt else [("memory-test", {})]))
    elif "ram" in kinds and not mt.get("errors"):
        out.append(("warn", "This kind of error is often faulty RAM, even when a driver is named. Worth a memory test if it happens again.",
                    [] if mt else [("memory-test", {})]))
    if "disk" in kinds:
        if _disk_trouble(cust, inst):
            out.append(("bad", "Windows couldn't read from the disk, and the disk is also reporting errors: the disk is likely failing. "
                        "Back it up now and plan a replacement.", [("disk-health", {})]))
        else:
            out.append(("warn", "Windows couldn't read from the disk when it crashed. Check the disk's health and cable.", [("disk-health", {})]))

    # 2. the culprit driver(s)
    seen = set()
    for c in cs:
        m = c["culprit"]
        if not m or m.lower() in seen:
            continue
        seen.add(m.lower())
        n = sum(1 for x in cs if x["culprit"].lower() == m.lower())
        k = known(m)
        acts = []
        if m.lower() in CORE:
            out.append(("warn", f"The crash only points at Windows' own kernel ({m}), with no other driver involved. That usually "
                        "means hardware (RAM, disk, heat) or a driver that left no trace.", []))
            continue
        who = c["description"] or (k or {}).get("what") or m
        maker = f" by {c['company']}" if c["company"] else ""
        ver = f", version {c['version']}" if c["version"] else ""
        age = _years(c["driver_date"])
        dated = f", dated {c['driver_date'][:10]}" if c["driver_date"] else ""
        dev = f" It's the driver for: {c['device']}." if c["device"] else ""
        lead = "Every blue screen points at" if n == len(cs) and n > 1 else ("Points at" if n == 1 else f"{n} of {len(cs)} blue screens point at")
        txt = f"{lead} {m} ({who}{maker}{ver}{dated}).{dev}"
        windows_own = bool(k) and k["what"].startswith("Windows'")
        if k:
            txt += f" {'What that means' if windows_own else 'Known problem'}: {k['advice']}."
        inbox = windows_own or (c["company"] or "").lower().startswith("microsoft")
        if c["how"] == "device bus":
            txt = (f"The stuck device sits on {m} ({who}{maker}), but the dump doesn't show which driver held the request."
                   f"{dev} Update the BIOS and chipset drivers from the PC maker; if it keeps happening, check which "
                   "devices changed (What changed before?) and their power-saving settings.")
        elif inbox and k:
            pass   # Windows' own driver: the advice above already points at the BIOS / device / driver underneath
        elif inbox:
            txt += (" It's part of Windows (updated by Windows Update), so it's rarely the real cause: look at the BIOS "
                    "and at the other drivers involved.")
        # Windows' own drivers carry a fixed 2006-06-21 date, so their age means nothing
        if age and age >= 3 and not inbox:
            txt += f" The driver is {age:.0f} years old: a newer one very likely fixes it."
        others = _other_pcs(cust, inst, m, cs)
        if others:
            names = ", ".join(i.split(":")[0] for _, i in others[:5])
            if inbox:
                txt += (f" It was also named on {len(others)} other PC(s) ({names}): if they're the same model, "
                        "that model's BIOS is the likely cause.")
            else:
                txt += (f" The same driver also crashed {len(others)} other PC(s) ({names}), so it's the driver itself, "
                        "not this PC's hardware.")
        if (k or {}).get("kind") == "hub":
            acts.append(("cpu-temp-off", {}))
        elif windows_own or (c["company"] or "").lower().startswith("microsoft"):
            fx = {"storage": "disk-health", "network": "network-check"}.get((k or {}).get("kind"))
            if fx:
                acts.append((fx, {}))
        elif DRIVER_RE.match(m):
            acts.append(("update-driver", {"driver": m}))
        out.append(("bad" if (n >= 2 or others) and not inbox else "warn", txt, acts))

    # 3. two security / VPN products clashing
    # (antivirus + VPN together is normal; two antivirus products, or two VPNs, is not)
    for kind, what in (("security", "antivirus/security products"), ("vpn", "VPN/firewall products")):
        sec = set()
        for c in cs:
            for m in [c["culprit"]] + [x for x in c["stack"].split(",") if x]:
                k = known(m)
                if k and k["kind"] == kind and k["what"] != "Microsoft Defender":
                    sec.add(k["what"])
        if len(sec) >= 2:
            out.append(("bad", f"Two {what} were both on the crashing call stack ({' and '.join(sorted(sec))}). Products that hook "
                        "into the same place often clash: keep one and uninstall the other.", []))
    return out


def subtype(code, p1):
    return SUBTYPES.get((code, (p1 or "").lower()))


def what_changed_link(cust, inst, ts):
    until = datetime.fromtimestamp(ts, UK).strftime("%Y-%m-%dT%H:%M")
    return f"/machine?m={quote(cust + '|' + inst)}&tab=health&changes=1&hours=48&until={until}#investigate"


def render(cust, inst, cs, sign):
    """HTML for the crash card: verdict + one line per dump. `sign(fix, params)` -> fix link token."""
    import fixes
    if not cs:
        return ""
    btn = lambda f, p: (f"<a class='btn sec' style='min-height:30px;padding:4px 10px;font-size:13px;margin:2px 4px 2px 0' "
                        f"href='/fix?t={sign(f, p)}'>{esc(fixes.title(f, p))}</a>")
    h = ["<h3>Why it blue-screened</h3>"]
    for tone, txt, acts in verdict(cust, inst, cs):
        h.append(f"<p><span class='badge {tone}'>{'likely cause' if tone == 'bad' else 'possible'}</span> {esc(txt)}"
                 + ("<br>" + " ".join(btn(f, p) for f, p in acts) if acts else "") + "</p>")
    rows = []
    for c in cs[:10]:
        when = datetime.fromtimestamp(c["time"], UK).strftime("%a %d %b %H:%M")
        st = subtype(c["code"], c["p1"])
        drv = (f"<b>{esc(c['culprit'])}</b>" + (f"<div class=muted>{esc(c['description'] or c['company'])}"
               f"{(' ' + esc(c['version'])) if c['version'] else ''}</div>" if (c['description'] or c['company']) else "")
               if c["culprit"] else f"<span class=muted>{esc(c['error'] or 'not named')}</span>")
        how = {"crash address": "crashed inside it", "stuck power request": "held the stuck sleep/wake request",
               "exception": "crashed inside it", "stack": "on the crashing call stack", "device bus": "the device's bus",
               "device": "the device involved"}.get(c["how"], c["how"])
        extra = [x for x in c["stack"].split(",") if x and x.lower() != c["culprit"].lower()]
        rows.append(f"<tr><td>{esc(when)}<div class=muted>{esc(c['code'])}</div></td><td>{drv}"
                    f"{('<div class=muted>' + esc(how) + '</div>') if c['culprit'] else ''}</td>"
                    f"<td>{esc(st) if st else ''}{('<div class=muted>also involved: ' + esc(', '.join(extra[:3])) + '</div>') if extra else ''}</td>"
                    f"<td><a href='{what_changed_link(cust, inst, c['time'])}'>What changed before?</a></td></tr>")
    h.append("<table><tr><th>when</th><th>driver</th><th>detail</th><th></th></tr>" + "".join(rows) + "</table>"
             "<p class=muted>Read from the crash dumps on the PC by the monitoring agent (like WhoCrashed). "
             "Each button opens a confirm page first.</p>")
    return "".join(h)


def ai_summary(cust, inst):
    """Compact list for the AI chat."""
    cs = crashes(cust, inst)
    return {"crashes": [{k: c[k] for k in ("code", "culprit", "company", "description", "version", "driver_date", "device")
                         if c[k]} | {"when": datetime.fromtimestamp(c["time"], UK).strftime("%d %b %H:%M")} for c in cs[:6]],
            "hub_verdict": [t for _, t, _ in verdict(cust, inst, cs)]} if cs else None


# ------------------------------------------------------------------ fixes
UPDATE_DRIVER_SCRIPT = r"""$ErrorActionPreference = 'Stop'
$mod = '{DRIVER}'
$sd = Get-CimInstance Win32_SystemDriver | Where-Object { $_.PathName -and ([IO.Path]::GetFileName(($_.PathName -replace '^\\\?\?\\', '').Trim('"')) -ieq $mod) } | Select-Object -First 1
if (-not $sd) { throw "No driver service uses $mod on this machine any more (it may have been removed or renamed by an update)." }
$devs = @(Get-CimInstance Win32_PnPEntity -Filter "Service='$($sd.Name)'")
if (-not $devs.Count) { throw "$mod isn't the driver of a Plug and Play device, so Windows Update has no driver for it. It belongs to software: update or remove that program." }
$ids = @($devs | ForEach-Object { $_.HardwareID; $_.CompatibleID } | Where-Object { $_ } | ForEach-Object { $_.ToLower() })
$before = Get-CimInstance Win32_PnPSignedDriver -Filter "DeviceID='$(($devs[0].DeviceID) -replace '\\', '\\' -replace "'", "''")'" -ErrorAction SilentlyContinue | Select-Object -First 1
"Device: $(($devs | Select-Object -ExpandProperty Name -Unique) -join '; ')"
if ($before) { "Driver now: $($before.DriverProviderName) $($before.DriverVersion), dated $(([datetime]$before.DriverDate).ToString('dd MMM yyyy'))" }
$work = "$env:ProgramData\monitoring"
$log = "$work\update-driver.log"
@'
$ErrorActionPreference = 'Stop'
$ids = Get-Content "$env:ProgramData\monitoring\update-driver.ids"
try {
  $s = New-Object -ComObject Microsoft.Update.Session
  $srch = $s.CreateUpdateSearcher(); $srch.ServerSelection = 2   # Microsoft Update online, not WSUS
  $res = $srch.Search("IsInstalled=0 and Type='Driver'")
  $pick = New-Object -ComObject Microsoft.Update.UpdateColl
  foreach ($u in $res.Updates) { if ($u.DriverHardwareID -and ($ids -contains $u.DriverHardwareID.ToLower())) { if (-not $u.EulaAccepted) { $u.AcceptEula() }; [void]$pick.Add($u); "FOUND: $($u.Title) ($($u.DriverVerDate.ToString('dd MMM yyyy')))" } }
  if ($pick.Count -eq 0) { "NONE"; return }
  $dl = $s.CreateUpdateDownloader(); $dl.Updates = $pick; [void]$dl.Download()
  $in = $s.CreateUpdateInstaller(); $in.Updates = $pick; $r = $in.Install()
  "RESULT: $($r.ResultCode) REBOOT: $($r.RebootRequired)"
} catch { "ERROR: $($_.Exception.Message)" }
'@ | Set-Content -Encoding UTF8 "$work\update-driver.ps1"
$ids | Set-Content -Encoding UTF8 "$work\update-driver.ids"
Remove-Item $log -ErrorAction SilentlyContinue
$t = 'Monitoring driver update'
Unregister-ScheduledTask -TaskName $t -Confirm:$false -ErrorAction SilentlyContinue
$a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -Command `"& '$work\update-driver.ps1' *> '$log'`""
$p = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$st = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 30) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName $t -Action $a -Principal $p -Settings $st -Force | Out-Null
Start-ScheduledTask -TaskName $t
$deadline = (Get-Date).AddSeconds(240)
do { Start-Sleep 3; $task = Get-ScheduledTask -TaskName $t } while ($task.State -eq 'Running' -and (Get-Date) -lt $deadline)
$out = if (Test-Path $log) { Get-Content $log } else { @() }
if ($task.State -eq 'Running') { "Still downloading/installing in the background; the Blue screens card shows the new version within 15 minutes."; $out; return }
Unregister-ScheduledTask -TaskName $t -Confirm:$false -ErrorAction SilentlyContinue
$out | Where-Object { $_ -match '^(FOUND|RESULT|ERROR)' }
if ($out -match '^NONE') {
  "Windows Update has no newer driver for this device. Get the latest from the PC maker's support page (search the model and serial) or from $($before.DriverProviderName)'s website."
} elseif ($out -match 'RESULT: 2') {
  "Driver updated."; if ($out -match 'REBOOT: True') { "RESTART_NEEDED: the new driver takes over at the next restart." }
}
Start-ScheduledTask -TaskName 'Monitoring events' -ErrorAction SilentlyContinue
"""


def update_driver_script(p):
    d = (p.get("driver") or "").strip()
    if not DRIVER_RE.match(d):
        raise ValueError("Driver must be a file name such as rtwlane.sys")
    if d.lower() in CORE:
        raise ValueError("That's Windows' own kernel: it's updated by Windows Update, not as a driver.")
    return UPDATE_DRIVER_SCRIPT.replace("{DRIVER}", d)


MEMORY_TEST_SCRIPT = r"""$ErrorActionPreference = 'Stop'
$bl = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction SilentlyContinue
$o = & bcdedit /bootsequence '{memdiag}' 2>&1
if ($LASTEXITCODE -ne 0) { throw "bcdedit couldn't schedule the memory test: $o" }
"Windows Memory Diagnostic will run at the next restart (takes 10-20 minutes, the PC can't be used meanwhile), then Windows starts normally."
if ($bl -and $bl.ProtectionStatus -eq 'On') { "BitLocker is on: if this PC asks for its recovery key at that restart, the key is in Active Directory/Entra." }
"The result appears on the Blue screens card after the restart."
"""
