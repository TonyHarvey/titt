<#
  Parses every PowerShell script under the folders given (default: step4 and step3\tests\windows) and lists any
  syntax error. CI runs it in both Windows PowerShell 5.1 and PowerShell 7: syntax that only PowerShell 7 knows
  (??, ?:, &&, ternaries, ...) fails in 5.1, which is what PCs and servers run.
#>
param([string[]]$Folders = @("$PSScriptRoot\..\..\..\step4", "$PSScriptRoot"))
$files = @(Get-ChildItem -Recurse -Filter *.ps1 -Path $Folders | ForEach-Object FullName)
$bad = 0
foreach ($f in $files) {
  $tok = $null; $err = $null
  [void][System.Management.Automation.Language.Parser]::ParseFile($f, [ref]$tok, [ref]$err)
  foreach ($e in $err) { $bad++; Write-Host ("{0}:{1}: {2}" -f $f, $e.Extent.StartLineNumber, $e.Message) }
}
Write-Host "PowerShell $($PSVersionTable.PSVersion) ($($PSVersionTable.PSEdition)): $($files.Count) scripts, $bad parse error(s)"
if ($bad -or $files.Count -lt 5) { exit 1 }
