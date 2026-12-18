"""Wake machines that are switched off, without you needing their MAC addresses.

How it works:
* Each machine's inventory records its network cards (MAC + IP). Prometheus keeps the
  last values for 90 days, so the hub still knows them after the machine is off.
* If the machine is a Hyper-V VM (its MAC matches a VM network adapter reported by a
  host), it is started on its host with Start-VM.
* Otherwise the hub asks another machine that is online on the same network to send
  the Wake-on-LAN "magic packet" (broadcasts can't cross the VPN, so it must come
  from inside the customer's network).
* setup_wol() switches Wake-on-LAN on in Windows on a machine that's running.
"""
import re

import actions as A
from common import prom

MAC_RE = re.compile(r"^([0-9A-F]{2}:){5}[0-9A-F]{2}$")


def _q(s):
    return s.replace("\\", "").replace('"', "")


def known_nics(customer, machine):
    rows = prom(f'last_over_time(monitoring_nic_info{{customer="{_q(customer)}",instance="{_q(machine)}"}}[90d])')
    nics = []
    for l, _ in rows:
        mac = l.get("mac", "").upper()
        if MAC_RE.match(mac):
            nics.append({"mac": mac, "ip": l.get("ip", ""), "adapter": l.get("adapter", ""), "status": l.get("status", ""),
                         "media": l.get("media", "")})
    # connected adapters first
    return sorted(nics, key=lambda n: (n["status"] != "Up", not n["ip"]))


WIFI_MEDIA = ("802.11", "wireless")


def is_wifi(nic):
    return any(w in nic.get("media", "").lower() for w in WIFI_MEDIA)


def wifi_only(nics):
    return bool(nics) and all(is_wifi(n) for n in nics)


WIFI_NOTE = (" Note: this PC only has Wi-Fi. Wi-Fi can only wake a PC from sleep (not from shut down), and only if "
             "its Wi-Fi card supports it. If it was shut down, someone will need to press the power button, "
             "or plug it into a network cable or dock.")


def vm_for(customer, macs):
    rows = prom(f'last_over_time(monitoring_vm_nic_info{{customer="{_q(customer)}"}}[90d])')
    for l, _ in rows:
        if l.get("mac", "").upper() in macs:
            return l.get("instance"), l.get("vm")
    return None


def _relays(customer, ip):
    """Online machines on the same /24 as ip, best candidates first."""
    prefix = ip.rsplit(".", 1)[0] + "."
    up = {l["instance"]: l.get("role", "") for l, v in prom(f'up{{customer="{_q(customer)}",job="windows"}}') if v == 1}
    same = {l["instance"] for l, _ in prom(f'windows_net_nic_address_info{{customer="{_q(customer)}",family="ipv4"}}')
            if l.get("address", "").startswith(prefix)}
    order = {"hyperv-host": 0, "server": 1, "workstation": 2}
    return sorted((m for m in up if m in same), key=lambda m: (order.get(up[m], 1), m))


def magic_packet_script(macs, ip):
    bcast = ip.rsplit(".", 1)[0] + ".255" if ip else "255.255.255.255"
    mac_list = ",".join(f"'{m}'" for m in macs)
    return f"""$u = New-Object Net.Sockets.UdpClient
$u.EnableBroadcast = $true
foreach ($mac in @({mac_list})) {{
  $b = [byte[]]($mac -split ':' | ForEach-Object {{ [Convert]::ToByte($_, 16) }})
  $pkt = [byte[]]((@(0xFF) * 6) + ($b * 16))
  foreach ($n in 1..3) {{ foreach ($t in '{bcast}', '255.255.255.255') {{ foreach ($p in 7, 9) {{ [void]$u.Send($pkt, $pkt.Length, $t, $p) }} }} }}
}}
$u.Close()
"sent from $env:COMPUTERNAME"
"""


def wake(customer, machine, user):
    if not A.NAME_RE.match(machine):
        raise A.ActionError("Invalid machine name.")
    up = prom(f'up{{customer="{_q(customer)}",instance="{_q(machine)}",job="windows"}}')
    if up and up[0][1] == 1:
        return f"{machine} is already on."
    nics = known_nics(customer, machine)
    if not nics:
        raise A.ActionError(f"The hub doesn't know {machine}'s network card yet. Its inventory has to run once while "
                            "it's on (after the updated agent is installed).")
    macs = [n["mac"] for n in nics]
    vm = vm_for(customer, set(macs))
    if vm:
        host, name = vm
        out = A._ps(customer, host, f"Start-VM -Name '{name.replace(chr(39), chr(39) * 2)}' -ErrorAction Stop; "
                                    f"(Get-VM -Name '{name.replace(chr(39), chr(39) * 2)}').State")
        A.audit({"customer": customer, "machine": machine, "action": "wake", "stage": "done", "user": user,
                 "result": f"started VM '{name}' on {host}: {out}"})
        return f"{machine} is VM '{name}' on {host}: started it ({out.strip()}). Give it a couple of minutes to boot."
    ip = next((n["ip"] for n in nics if n["ip"]), "")
    errors = []
    for relay in _relays(customer, ip or A.prefixes(A.conf(customer))[0] + "1"):
        if relay == machine:
            continue
        try:
            out = A._ps(customer, relay, magic_packet_script(macs, ip))
        except Exception as e:
            errors.append(f"{relay}: {str(e)[:80]}")
            continue
        A.audit({"customer": customer, "machine": machine, "action": "wake", "stage": "done", "user": user,
                 "result": f"magic packet to {', '.join(macs)} {out}"})
        return (f"Wake-on-LAN packet sent to {machine} ({', '.join(macs)}) {out.strip()}. If it's set up for "
                "Wake-on-LAN it should start within a minute or two; the Overview shows it once it's up."
                + (WIFI_NOTE if wifi_only(nics) else ""))
    raise A.ActionError("No online machine on the same network could send the wake-up packet"
                        + (f" ({'; '.join(errors)})" if errors else "") + ".")


SETUP_SCRIPT = r"""$cs = Get-CimInstance Win32_ComputerSystem
if ("$($cs.Model) $($cs.Manufacturer)" -match 'Virtual|VMware|KVM|Xen|QEMU|Proxmox|Parallels') { "This is a virtual machine: no setup needed, the hub starts it on its host instead."; return }
$wired = @(); $wifi = @()
foreach ($a in @(Get-NetAdapter -Physical | Where-Object { $_.Status -eq 'Up' -or $_.MediaType -eq '802.3' -or $_.MediaType -match '802\.11|Wireless' })) {
  $n = $a.Name
  $isWifi = ($a.MediaType -match '802\.11|Wireless') -or ($a.PhysicalMediaType -match '802\.11|Wireless')
  Set-NetAdapterPowerManagement -Name $n -WakeOnMagicPacket Enabled -NoRestart -ErrorAction SilentlyContinue
  Get-NetAdapterAdvancedProperty -Name $n -ErrorAction SilentlyContinue |
    Where-Object { $_.DisplayName -match 'Wake on Magic Packet|Wake on magic|Shutdown Wake|WOL & Shutdown|Wake from S5|Wake on LAN|Wake-on-LAN|Wake on WLAN|WoWLAN|Wake on Wireless' -and $_.ValidDisplayValues -contains 'Enabled' } |
    ForEach-Object { Set-NetAdapterAdvancedProperty -Name $n -DisplayName $_.DisplayName -DisplayValue 'Enabled' -NoRestart -ErrorAction SilentlyContinue }
  powercfg /deviceenablewake "$($a.InterfaceDescription)" 2>$null | Out-Null
  if ($isWifi) { $wifi += $a.InterfaceDescription } else { $wired += $a.InterfaceDescription }
}
Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power' -Name HiberbootEnabled -Value 0 -ErrorAction SilentlyContinue
Start-ScheduledTask -TaskName 'Monitoring inventory' -ErrorAction SilentlyContinue
if (-not $wired -and -not $wifi) { throw "No network card found to set up." }
$msg = @()
if ($wired) { $msg += "Wake-on-LAN switched on for: $($wired -join ', '). Fast Startup turned off (it stops PCs waking from shutdown). Takes effect after the next restart. If it still won't wake, enable 'Wake on LAN' / 'Power on by PCI-E' in the BIOS: that part can't be changed remotely." }
if ($wifi) { $msg += "Wake on Wi-Fi switched on (where the card supports it) for: $($wifi -join ', ')." }
if ($wifi -and -not $wired) { $msg += "This PC only has Wi-Fi, so it can be woken from SLEEP but not from shut down. For remote wake-up, ask the user to use Sleep instead of Shut down, or plug it into a network cable/dock when it's left overnight." }
$msg -join ' '
"""


def setup_all_workstations(customer, user):
    import fixes
    rows = prom(f'up{{customer="{_q(customer)}",job="windows",role="workstation"}}')
    results = []
    for l, v in sorted(rows, key=lambda r: r[0]["instance"]):
        m = l["instance"]
        if v != 1:
            results.append(f"{m}: off, will need doing when it's on")
            continue
        try:
            fixes.run(customer, m, "setup-wol", {}, user)
            results.append(f"{m}: done")
        except Exception as e:
            results.append(f"{m}: failed ({str(e)[:80]})")
    return results or ["No PCs or laptops are being monitored yet."]
