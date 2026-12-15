"""Network card health check (read-only). Answers the NetworkErrors alert with a verdict and what to do."""
import re

import actions as A

NIC_RE = re.compile(r"^[A-Za-z0-9 _\-\.\[\]\(\)#/,]{0,120}$")

_SCRIPT = r"""$ErrorActionPreference = 'Continue'
$want = '__NIC__'
$norm = { param($s) ("$s" -replace '[^A-Za-z0-9]', '').ToLower() }
$wantN = & $norm $want
$since = (Get-Date).AddDays(-7)
$nics = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue)
$s1 = @{}; foreach ($n in $nics) { $s1[$n.Name] = Get-NetAdapterStatistics -Name $n.Name -ErrorAction SilentlyContinue }
if (-not $wantN) {
  # No card named: look at the connected card with the most errors.
  $worst = $nics | Where-Object Status -eq 'Up' | Sort-Object { -([int64]$s1[$_.Name].ReceivedPacketErrors + [int64]$s1[$_.Name].OutboundPacketErrors) } | Select-Object -First 1
  if ($worst) { $wantN = & $norm $worst.InterfaceDescription; $want = $worst.InterfaceDescription }
}
Start-Sleep -Seconds 20
$sw = @(Get-VMSwitch -ErrorAction SilentlyContinue)
$team = @(Get-NetLbfoTeamMember -ErrorAction SilentlyContinue)
$ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; StartTime = $since; Level = 1, 2, 3, 4 } -MaxEvents 20000 -ErrorAction SilentlyContinue |
  Where-Object { $_.ProviderName -match '^(ixg|e1|i40|ice|icea|b57|bxnd|bnx|mlx|qe|e2f|rt|Intel|Microsoft-Windows-NDIS)' -or
                 ($_.ProviderName -eq 'Microsoft-Windows-Hyper-V-VmSwitch' -and $_.Level -le 3) })
$fix = @(); $watch = @(); $out = @(); $target = $null

foreach ($n in $nics) {
  $isT = ((& $norm $n.InterfaceDescription) -eq $wantN) -or ((& $norm $n.Name) -eq $wantN)
  if ($isT) { $target = $n }
  $a = $s1[$n.Name]; $b = Get-NetAdapterStatistics -Name $n.Name -ErrorAction SilentlyContinue
  $rxErr = [int64]$b.ReceivedPacketErrors; $txErr = [int64]$b.OutboundPacketErrors
  $rxPk = [int64]$b.ReceivedUnicastPackets + [int64]$b.ReceivedMulticastPackets + [int64]$b.ReceivedBroadcastPackets
  $dRx = $rxErr - [int64]$a.ReceivedPacketErrors; $dTx = $txErr - [int64]$a.OutboundPacketErrors
  $pct = if ($rxPk -gt 0) { [math]::Round(100 * $rxErr / $rxPk, 4) } else { 0 }
  $adv = Get-NetAdapterAdvancedProperty -Name $n.Name -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -match 'Speed.*Duplex' } | Select-Object -First 1
  $vsw = @($sw | Where-Object { $_.NetAdapterInterfaceDescription -eq $n.InterfaceDescription -or $_.NetAdapterInterfaceDescriptions -contains $n.InterfaceDescription } | ForEach-Object Name)
  $inTeam = @($team | Where-Object { $_.Name -eq $n.Name -or $_.InterfaceDescription -eq $n.InterfaceDescription } | ForEach-Object Team)
  $mine = @($ev | Where-Object { $_.Message -like "*$($n.InterfaceDescription)*" })
  $down = @($mine | Where-Object { $_.Message -match '(?i)link (is |has been )?(disconnected|lost|down)|network link is disconnected|media disconnect' -or ($_.ProviderName -eq 'Microsoft-Windows-NDIS' -and $_.Id -eq 10400) })
  $drvAge = if ($n.DriverDate) { [math]::Round(((Get-Date) - [datetime]$n.DriverDate).TotalDays / 365, 1) } else { $null }

  $line = "  $($n.Name): $($n.InterfaceDescription) | $($n.Status), $($n.LinkSpeed), " + $(if ($n.FullDuplex) { 'full duplex' } else { 'HALF DUPLEX' }) +
    " | speed setting: $(if ($adv) { $adv.DisplayValue } else { 'n/a' })" +
    " | errors in/out since boot: $rxErr/$txErr ($pct% of received), in the last 20s: $dRx/$dTx" +
    " | link drops in 7 days: $($down.Count) | driver $($n.DriverVersion) ($($n.DriverProvider), $(if ($drvAge -ne $null) { "$drvAge years old" } else { 'date unknown' }))" +
    $(if ($vsw) { " | Hyper-V switch: $($vsw -join ', ')" } else { '' }) + $(if ($inTeam) { " | team: $($inTeam -join ', ')" } else { '' })
  $out += $(if ($isT) { "> " + $line.TrimStart() } else { $line })

  if (-not $isT -or $n.Status -ne 'Up') { continue }
  if (-not $n.FullDuplex) { $fix += "it is running HALF duplex, which causes errors and collisions (speed/duplex mismatch with the switch)" }
  if ($n.LinkSpeed -match '^(10|100) Mbps') { $fix += "the link only came up at $($n.LinkSpeed): usually a damaged cable, a bad switch port or a cable with a broken pair" }
  if ($adv -and $adv.DisplayValue -notmatch '(?i)auto') { $fix += "speed/duplex is forced to '$($adv.DisplayValue)' on the card; if the switch is on auto they disagree" }
  if ($down.Count -ge 3) { $fix += "the link dropped $($down.Count) times in 7 days: cable, switch port or the card itself" }
  elseif ($down.Count -gt 0) { $watch += "the link dropped $($down.Count) time(s) in 7 days" }
  if ($dRx + $dTx -gt 0) { $watch += "errors are still increasing right now ($dRx in, $dTx out in 20 seconds)" }
  if ($pct -ge 0.1) { $fix += "$pct% of received packets are bad, high enough to slow things down" }
  elseif ($rxErr + $txErr -gt 0) { $watch += "$pct% of received packets are bad (small, but not normal on a healthy cable)" }
  if ($drvAge -ge 3) { $watch += "the network driver is $drvAge years old" }
}

if (-not $target) {
  $verdict = "VERDICT: COULDN'T MATCH THE CARD. No physical adapter called '$want' was found, so all adapters are listed below."
  $todo = "Look for the adapter with errors in the list below. If none show errors now, the problem was temporary."
} elseif ($fix) {
  $verdict = "VERDICT: FIX THE CONNECTION. On $($target.Name) ($($target.InterfaceDescription)): " + ($fix -join '; ') + "."
  $todo = "1. Check the cable and the switch port this card plugs into: swap the patch cable first (cheapest, most common cause), then try another switch port.`n2. Make sure both the card and the switch port are on auto-negotiate (no fixed speed or duplex).`n3. Look at the switch's port statistics too: CRC/FCS errors there point to the cable or the card.`n4. If errors continue, update the network driver/firmware (Dell: Dell System Update or the Dell support site for this server's service tag).`n5. Run this check again afterwards; the 'last 20s' numbers should be 0."
} elseif ($watch) {
  $verdict = "VERDICT: MINOR, KEEP AN EYE ON IT. On $($target.Name) ($($target.InterfaceDescription)): " + ($watch -join '; ') + "."
  $todo = "1. No urgent action: users are unlikely to notice at this level.`n2. When convenient, swap the patch cable and check the switch port's error counters.`n3. Update the network driver/firmware at the next maintenance window (Dell: Dell System Update).`n4. If the alert keeps firing for days, treat it as 'fix the connection'."
} else {
  $verdict = "VERDICT: HEALTHY NOW. $($target.Name) ($($target.InterfaceDescription)) shows no new errors and no link problems."
  $todo = "Nothing to do. The errors that triggered the alert were a burst (for example a switch restart or a cable being moved)."
}
$verdict; ""; "WHAT TO DO"; $todo; ""; "NETWORK CARDS (> = the one in the alert)"; $out
if ($sw) { ""; "Anything connected through a Hyper-V switch on this card (its VMs) is affected by the same problem." }
"""


def check_script(params):
    nic = str(params.get("nic", "") or "")
    if not NIC_RE.match(nic):
        raise A.ActionError("Invalid network card name.")
    return _SCRIPT.replace("__NIC__", nic.replace("'", "''"))
