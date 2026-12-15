<#
  "Report a PC problem" for staff (agent 1.4.1). Only installed when IT switches it on in the monitoring hub
  (Customer > Agents > Staff self-help), as a shortcut on the desktop. The person picks what's wrong and can add a
  note; this leaves a small request file that the monitoring agent passes to the hub within about 15 minutes. The hub
  then checks the PC (read-only) and emails IT. Nothing is changed on the PC.
#>
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
$dir = "C:\ProgramData\monitoring\help"
$f = New-Object Windows.Forms.Form
$f.Text = "Report a PC problem"; $f.Width = 440; $f.Height = 330; $f.StartPosition = "CenterScreen"
$f.FormBorderStyle = "FixedDialog"; $f.MaximizeBox = $false; $f.MinimizeBox = $false; $f.TopMost = $true
$l = New-Object Windows.Forms.Label; $l.Text = "What's wrong with this PC?"; $l.Left = 16; $l.Top = 14; $l.Width = 400
$c = New-Object Windows.Forms.ComboBox; $c.Left = 16; $c.Top = 40; $c.Width = 390; $c.DropDownStyle = "DropDownList"
"It's slow", "A program keeps crashing or freezing", "No internet / network drive missing", "Printing doesn't work",
"It restarted or blue-screened", "Something else" | ForEach-Object { [void]$c.Items.Add($_) }
$c.SelectedIndex = 0
$l2 = New-Object Windows.Forms.Label; $l2.Text = "Anything else IT should know? (optional)"; $l2.Left = 16; $l2.Top = 78; $l2.Width = 400
$t = New-Object Windows.Forms.TextBox; $t.Left = 16; $t.Top = 102; $t.Width = 390; $t.Height = 110; $t.Multiline = $true; $t.MaxLength = 400
$ok = New-Object Windows.Forms.Button; $ok.Text = "Send to IT"; $ok.Left = 210; $ok.Top = 228; $ok.Width = 95; $ok.Height = 30
$cancel = New-Object Windows.Forms.Button; $cancel.Text = "Cancel"; $cancel.Left = 311; $cancel.Top = 228; $cancel.Width = 95; $cancel.Height = 30
$ok.Add_Click({ $f.Tag = "send"; $f.Close() }); $cancel.Add_Click({ $f.Close() })
$f.AcceptButton = $ok; $f.CancelButton = $cancel
$f.Controls.AddRange(@($l, $c, $l2, $t, $ok, $cancel))
[void]$f.ShowDialog()
if ($f.Tag -ne "send") { return }
try {
  $req = [ordered]@{ user = "$env:USERDOMAIN\$env:USERNAME"; problem = "$($c.SelectedItem)"; text = ($t.Text -replace '[\r\n]+', ' ').Trim(); time = (Get-Date).ToString('s') }
  $name = (Get-Date).ToString('yyyyMMdd-HHmmss') + "-" + ([guid]::NewGuid().ToString('N').Substring(0, 6))
  $req | ConvertTo-Json -Compress | Set-Content -LiteralPath (Join-Path $dir "$name.json") -Encoding UTF8
  [void][Windows.Forms.MessageBox]::Show("Thanks, IT has been told. They'll check this PC and get back to you.", "Report a PC problem")
} catch {
  [void][Windows.Forms.MessageBox]::Show("Sorry, that didn't work. Please contact IT directly.`n$($_.Exception.Message)", "Report a PC problem")
}
