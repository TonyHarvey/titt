# What's using the space (hub 2.59.0). The hub copies this file to C:\ProgramData\monitoring\DiskScan.ps1 and runs it
# as a SYSTEM scheduled task (low priority), so a big file server can take as long as it needs. Read-only: it lists
# folders and files and writes one JSON file, diskscan-<drive>.json, next to itself. Nothing is changed or deleted.
param([Parameter(Mandatory)][ValidatePattern('^[A-Za-z]$')][string]$Drive, [string]$OutDir = "$env:ProgramData\monitoring", [string]$Root = "")
$ErrorActionPreference = 'Stop'
$Drive = $Drive.ToUpper()
$out = Join-Path $OutDir "diskscan-$Drive.json"; $err = Join-Path $OutDir "diskscan-$Drive.err"
$utf8 = New-Object Text.UTF8Encoding $false
function Unix([datetime]$t) { [long]($t.ToUniversalTime() - [datetime]'1970-01-01').TotalSeconds }   # .NET 4.5 has no ToUnixTimeSeconds
try {
if (-not ('HubDiskScan' -as [type])) {
Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

public class HubDiskScan {
    public long Threshold = 20L << 20;
    public int MaxDepth = 16;
    public int TopN = 100;
    public long Files, Dirs, Denied, Links, CloudOnly;
    public Dictionary<string, long[]> Ext = new Dictionary<string, long[]>(StringComparer.OrdinalIgnoreCase);
    readonly List<object[]> top = new List<object[]>();   // {size, path, mtime}
    long topMin = 0;
    const FileAttributes Recall = (FileAttributes)0x00440000;   // RECALL_ON_OPEN | RECALL_ON_DATA_ACCESS: cloud-only

    class Node { public string N; public long S, F; public List<Node> C; public bool File; public string X; public long M; }

    static readonly DateTime Epoch = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc);
    static long Unix(DateTime t) { try { return (long)(t.ToUniversalTime() - Epoch).TotalSeconds; } catch { return 0; } }

    void AddTop(long size, string path, long m) {
        if (top.Count >= TopN && size <= topMin) return;
        top.Add(new object[] { size, path, m });
        if (top.Count > TopN * 2) {
            top.Sort((a, b) => ((long)b[0]).CompareTo((long)a[0]));
            top.RemoveRange(TopN, top.Count - TopN);
            topMin = (long)top[top.Count - 1][0];
        }
    }

    Node Walk(DirectoryInfo d, string name, int depth, Dictionary<string, long> extUp) {
        Node n = new Node(); n.N = name;
        List<Node> kids = new List<Node>();
        Dictionary<string, long> ext = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        try {
            foreach (FileSystemInfo fi in d.EnumerateFileSystemInfos()) {
                FileAttributes a;
                try { a = fi.Attributes; } catch { continue; }
                if ((a & FileAttributes.Directory) != 0) {
                    if ((a & FileAttributes.ReparsePoint) != 0) { Links++; continue; }   // junctions/links: counted where they point
                    Dirs++;
                    Node c = Walk((DirectoryInfo)fi, fi.Name, depth + 1, ext);
                    n.S += c.S; n.F += c.F;
                    if (c.S >= Threshold) kids.Add(c);
                } else {
                    if ((a & Recall) != 0 || (a & FileAttributes.Offline) != 0) { CloudOnly++; continue; }   // OneDrive online-only
                    long len;
                    try { len = ((FileInfo)fi).Length; } catch { continue; }
                    Files++; n.F++; n.S += len;
                    string e = Path.GetExtension(fi.Name);
                    e = string.IsNullOrEmpty(e) ? "" : e.Substring(1).ToLowerInvariant();
                    if (e.Length > 12) e = "";
                    long cur; ext.TryGetValue(e, out cur); ext[e] = cur + len;
                    long[] g; if (!Ext.TryGetValue(e, out g)) { g = new long[2]; Ext[e] = g; } g[0] += len; g[1]++;
                    long m = 0;
                    if (len >= Threshold || len > topMin) m = Unix(fi.LastWriteTimeUtc);
                    if (len > topMin || top.Count < TopN) AddTop(len, fi.FullName, m);
                    if (len >= Threshold) { Node f = new Node(); f.N = fi.Name; f.S = len; f.F = 1; f.File = true; f.X = e; f.M = m; kids.Add(f); }
                }
            }
        } catch (Exception) { Denied++; }
        long best = -1;
        foreach (KeyValuePair<string, long> kv in ext) {
            if (kv.Value > best) { best = kv.Value; n.X = kv.Key; }
            long up; extUp.TryGetValue(kv.Key, out up); extUp[kv.Key] = up + kv.Value;
        }
        if (kids.Count > 0 && depth < MaxDepth) { kids.Sort((a, b) => b.S.CompareTo(a.S)); if (kids.Count > 400) kids.RemoveRange(400, kids.Count - 400); n.C = kids; }
        return n;
    }

    static void Str(StringBuilder sb, string s) {
        sb.Append('"');
        foreach (char ch in s ?? "") {
            if (ch == '"' || ch == '\\') { sb.Append('\\').Append(ch); }
            else if (ch < 0x20 || (ch >= 0xD800 && ch <= 0xDFFF)) { sb.Append("\\u").Append(((int)ch).ToString("x4")); }
            else sb.Append(ch);
        }
        sb.Append('"');
    }

    static void Write(StringBuilder sb, Node n) {
        sb.Append("{\"n\":"); Str(sb, n.N);
        sb.Append(",\"s\":").Append(n.S).Append(",\"f\":").Append(n.F);
        if (n.X != null) { sb.Append(",\"x\":"); Str(sb, n.X); }
        if (n.File) sb.Append(",\"k\":1,\"m\":").Append(n.M);
        if (n.C != null) {
            sb.Append(",\"c\":[");
            for (int i = 0; i < n.C.Count; i++) { if (i > 0) sb.Append(','); Write(sb, n.C[i]); }
            sb.Append(']');
        }
        sb.Append('}');
    }

    // Returns {"tree":..., "top":[...], "ext":{...}, "files":N, "dirs":N, "denied":N, "links":N, "cloud":N}
    public string Run(string root) {
        Dictionary<string, long> all = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        Node t = Walk(new DirectoryInfo(root), root.TrimEnd('\\', '/'), 0, all);
        top.Sort((a, b) => ((long)b[0]).CompareTo((long)a[0]));
        if (top.Count > TopN) top.RemoveRange(TopN, top.Count - TopN);
        StringBuilder sb = new StringBuilder(1 << 16);
        sb.Append("{\"tree\":"); Write(sb, t);
        sb.Append(",\"top\":[");
        for (int i = 0; i < top.Count; i++) {
            if (i > 0) sb.Append(',');
            sb.Append("{\"p\":"); Str(sb, (string)top[i][1]);
            sb.Append(",\"s\":").Append((long)top[i][0]).Append(",\"m\":").Append((long)top[i][2]).Append('}');
        }
        sb.Append("],\"ext\":{");
        List<KeyValuePair<string, long[]>> ex = new List<KeyValuePair<string, long[]>>(Ext);
        ex.Sort((a, b) => b.Value[0].CompareTo(a.Value[0]));
        for (int i = 0; i < ex.Count && i < 60; i++) {
            if (i > 0) sb.Append(',');
            Str(sb, ex[i].Key); sb.Append(":[").Append(ex[i].Value[0]).Append(',').Append(ex[i].Value[1]).Append(']');
        }
        sb.Append("},\"files\":").Append(Files).Append(",\"dirs\":").Append(Dirs).Append(",\"denied\":").Append(Denied)
          .Append(",\"links\":").Append(Links).Append(",\"cloud\":").Append(CloudOnly).Append('}');
        return sb.ToString();
    }
}
'@
}
Remove-Item $err -ErrorAction SilentlyContinue
$root = if ($Root) { $Root } else { "$($Drive):\" }   # -Root only for the hub's own tests
$di = New-Object IO.DriveInfo $root
$size = [long]$di.TotalSize; $free = [long]$di.TotalFreeSpace; $used = $size - $free
$s = New-Object HubDiskScan
$s.Threshold = [math]::Max([long]($used * 0.002), [long]20MB)
$sw = [Diagnostics.Stopwatch]::StartNew()
$body = $s.Run($root)
$secs = [math]::Round($sw.Elapsed.TotalSeconds)

# Extras the folder scan can't see, or can't name
$shadow = $null
try {
  $vid = (Get-CimInstance Win32_Volume -Filter "DriveLetter='$($Drive):'" -ErrorAction Stop).DeviceID
  foreach ($ss in @(Get-CimInstance Win32_ShadowStorage -ErrorAction Stop)) {
    $g = ([regex]'Volume\{[^}]+\}').Match($vid).Value
    if ($g -and "$($ss.Volume)" -like "*$g*") {
      $shadow = @{ used = [long]$ss.UsedSpace; max = [long]$ss.MaxSpace; alloc = [long]$ss.AllocatedSpace } } }
  if ($shadow) { $shadow.copies = @(Get-CimInstance Win32_ShadowCopy -ErrorAction SilentlyContinue | Where-Object { $_.VolumeName -eq $vid }).Count }
} catch { }
$vms = @{}
try {
  if (Get-Command Get-VM -ErrorAction SilentlyContinue) {
    foreach ($vm in @(Get-VM -ErrorAction Stop)) {
      foreach ($hd in @($vm | Get-VMHardDiskDrive -ErrorAction SilentlyContinue)) { if ($hd.Path) { $vms[$hd.Path.ToLower()] = $vm.Name } }
      foreach ($cp in @($vm | Get-VMSnapshot -ErrorAction SilentlyContinue)) {
        foreach ($hd in @($cp.HardDrives)) { if ($hd.Path) { $vms[$hd.Path.ToLower()] = $vm.Name } } }
    }
  }
} catch { }
$profiles = @{}; $signedin = @()
function LastLogon($p) {   # the profile service's own load/unload times (Windows 10+); LastUseTime alone is touched by other software
  $r = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$($p.SID)" -ErrorAction SilentlyContinue
  $t = @()
  foreach ($k in 'LocalProfileLoadTime', 'LocalProfileUnloadTime') {
    $hi = $r."$($k)High"; $lo = $r."$($k)Low"
    if ($null -ne $hi -and $null -ne $lo) {
      $ft = ([long][BitConverter]::ToUInt32([BitConverter]::GetBytes([int]$hi), 0) -shl 32) -bor [long][BitConverter]::ToUInt32([BitConverter]::GetBytes([int]$lo), 0)
      if ($ft -gt 0) { $t += [DateTime]::FromFileTime($ft) } } }
  if (-not $t -and $p.LastUseTime) { $t += $p.LastUseTime }
  $t | Sort-Object -Descending | Select-Object -First 1
}
try {
  foreach ($p in @(Get-CimInstance Win32_UserProfile -ErrorAction Stop | Where-Object { -not $_.Special -and $_.LocalPath })) {
    $l = LastLogon $p
    $profiles[$p.LocalPath.ToLower()] = if ($l) { Unix $l } else { 0 }
    if ($p.Loaded) { $signedin += $p.LocalPath.ToLower() } }
} catch { }
$extra = @{ v = 1; drive = "$($Drive):"; size = $size; free = $free; t = Unix (Get-Date); secs = $secs
            threshold = $s.Threshold; shadow = $shadow; vms = $vms; profiles = $profiles; signedin = $signedin
            hibernate = [bool](Test-Path "$($Drive):\hiberfil.sys" -ErrorAction SilentlyContinue)
            sysdrive = ($env:SystemDrive -eq "$($Drive):"); computer = $env:COMPUTERNAME } | ConvertTo-Json -Compress -Depth 4
$json = $extra.Substring(0, $extra.Length - 1) + ',"scan":' + $body + '}'
[IO.File]::WriteAllText("$out.tmp", $json, $utf8)
Move-Item -Force "$out.tmp" $out
} catch {
  [IO.File]::WriteAllText($err, "$($_.Exception.Message)", $utf8)
  exit 1
}
