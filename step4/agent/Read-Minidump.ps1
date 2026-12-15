<#
  Blue screen analysis (agent 1.6.0). Reads the small crash dumps Windows saves in C:\Windows\Minidump and names
  the driver that most likely caused each blue screen, the way WhoCrashed / BlueScreenView do, without a debugger
  or symbols:
    1. drivers named by the crash itself: the code address in the bugcheck parameters, the exception/context
       address, and for DRIVER_POWER_STATE_FAILURE (0x9F) the driver that was holding the stuck power request (IRP);
    2. otherwise the first non-Windows driver found on the crashing thread's stack.
  Then looks up who made that driver, its version and date, and which device uses it.
  Dot-sourced by Write-Events.ps1. Read-only: never changes anything on the machine.
#>

if (-not ('MonDump' -as [type])) {
  Add-Type -Language CSharp -TypeDefinition @'
using System;
using System.IO;
using System.Text;
using System.Collections.Generic;

public class MonDumpResult {
    public uint Code; public ulong P1, P2, P3, P4; public int Build; public string Error = "";
    public List<string> Hits = new List<string>();     // "how<TAB>module" in order of confidence
    public List<string> Stack = new List<string>();    // distinct modules on the stack, most recent first
    public int Modules;
}

public static class MonDump {
    class Mod { public string Name; public ulong Base; public ulong Size; }
    class Region { public ulong Addr; public long Off; public long Size; }

    static uint U32(byte[] d, long o) { return (o < 0 || o + 4 > d.Length) ? 0u : BitConverter.ToUInt32(d, (int)o); }
    static ulong U64(byte[] d, long o) { return (o < 0 || o + 8 > d.Length) ? 0ul : BitConverter.ToUInt64(d, (int)o); }
    static bool Kernel(ulong a) { return a >= 0xFFFF800000000000UL && a < 0xFFFFFFFFFFFFF000UL; }

    static string DumpString(byte[] d, long o) {
        uint len = U32(d, o);
        if (len == 0 || len > 300 || o + 4 + len * 2 > d.Length) return null;
        string s = Encoding.Unicode.GetString(d, (int)o + 4, (int)len * 2);
        foreach (char c in s) if (c < 0x20 || c > 0x7e) return null;
        return s;
    }

    static string Find(List<Mod> mods, ulong a) {
        if (!Kernel(a)) return null;
        foreach (Mod m in mods) if (a >= m.Base && a < m.Base + m.Size) return m.Name;
        return null;
    }

    static List<Mod> Drivers(byte[] d, long off, uint count, long pool) {
        // DUMP_DRIVER_ENTRY = name offset + KLDR_DATA_TABLE_ENTRY. Its size differs between Windows versions, so find
        // where DllBase/EntryPoint/SizeOfImage sit and the entry stride by checking they make sense.
        var best = new List<Mod>();
        if (count == 0 || count > 2000 || off <= 0 || off >= d.Length) return best;
        for (long bo = 0x18; bo <= 0x60; bo += 8) {
            ulong b0 = U64(d, off + bo), e0 = U64(d, off + bo + 8); uint s0 = U32(d, off + bo + 16);
            if (!Kernel(b0) || s0 == 0 || s0 > 0x10000000 || (e0 != 0 && (e0 < b0 || e0 >= b0 + s0))) continue;
            for (long stride = bo + 0x20; stride <= 0x140; stride += 8) {
                var mods = new List<Mod>();
                bool ok = true;
                for (uint i = 0; i < count && ok; i++) {
                    long e = off + i * stride;
                    ulong b = U64(d, e + bo), ep = U64(d, e + bo + 8); uint sz = U32(d, e + bo + 16);
                    if (!Kernel(b) || sz == 0 || sz > 0x10000000 || (ep != 0 && (ep < b || ep >= b + sz))) { ok = false; break; }
                    uint no = U32(d, e);
                    string n = DumpString(d, no);
                    if (n == null && pool > 0) n = DumpString(d, pool + no);
                    if (n == null) { ok = false; break; }
                    int slash = n.LastIndexOf('\\');
                    mods.Add(new Mod { Name = slash >= 0 ? n.Substring(slash + 1) : n, Base = b, Size = sz });
                }
                if (ok) return mods;
            }
        }
        return best;
    }

    static byte[] Read(byte[] d, List<Region> regs, ulong a, int n) {
        foreach (Region r in regs) {
            if (a >= r.Addr && a + (ulong)n <= r.Addr + (ulong)r.Size) {
                long o = r.Off + (long)(a - r.Addr);
                if (o < 0 || o + n > d.Length) return null;
                byte[] x = new byte[n]; Array.Copy(d, o, x, 0, n); return x;
            }
        }
        return null;
    }
    static ulong RQ(byte[] d, List<Region> regs, ulong a) { byte[] x = Read(d, regs, a, 8); return x == null ? 0ul : BitConverter.ToUInt64(x, 0); }

    // driver object -> module name (DriverStart), else its \Driver\name
    static string DriverObjectName(byte[] d, List<Region> regs, List<Mod> mods, ulong drvObj) {
        if (!Kernel(drvObj)) return null;
        string m = Find(mods, RQ(d, regs, drvObj + 0x18));
        if (m != null) return m;
        byte[] us = Read(d, regs, drvObj + 0x38, 16);
        if (us == null) return null;
        int len = BitConverter.ToUInt16(us, 0);
        ulong buf = BitConverter.ToUInt64(us, 8);
        if (len == 0 || len > 200) return null;
        byte[] s = Read(d, regs, buf, len);
        if (s == null) return null;
        string n = Encoding.Unicode.GetString(s);
        int slash = n.LastIndexOf('\\');
        return (slash >= 0 ? n.Substring(slash + 1) : n) + ".sys";
    }

    static void Hit(MonDumpResult r, string how, string mod) {
        if (string.IsNullOrEmpty(mod)) return;
        string line = how + "\t" + mod;
        if (!r.Hits.Contains(line)) r.Hits.Add(line);
    }

    public static MonDumpResult Analyze(string path) {
        var r = new MonDumpResult();
        byte[] d;
        try {
            using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) {
                if (fs.Length > 32L * 1024 * 1024) { r.Error = "dump too big to read"; return r; }
                d = new byte[fs.Length];
                int n = 0;
                while (n < d.Length) { int k = fs.Read(d, n, d.Length - n); if (k <= 0) break; n += k; }
            }
        } catch (Exception e) { r.Error = "can't open: " + e.Message; return r; }
        if (d.Length < 0x2100 || Encoding.ASCII.GetString(d, 0, 8) != "PAGEDU64") { r.Error = "not a 64-bit kernel dump"; return r; }
        r.Build = (int)U32(d, 0x0c);
        r.Code = U32(d, 0x38);
        r.P1 = U64(d, 0x40); r.P2 = U64(d, 0x48); r.P3 = U64(d, 0x50); r.P4 = U64(d, 0x58);
        uint dumpType = U32(d, 0xf98);
        if (dumpType != 4) { r.Error = "not a small (triage) dump, type " + dumpType; return r; }

        long t = 0x2000;   // TRIAGE_DUMP follows the 8 KB 64-bit header
        long ctxOff = U32(d, t + 0x0c), excOff = U32(d, t + 0x10), csOff = U32(d, t + 0x28), csSize = U32(d, t + 0x2c);
        long drvOff = U32(d, t + 0x30); uint drvCount = U32(d, t + 0x34); long poolOff = U32(d, t + 0x38);
        ulong top = U64(d, t + 0x48);
        ulong dpAddr = U64(d, t + 0x60); long dpOff = U32(d, t + 0x68), dpSize = U32(d, t + 0x6c);
        long dbOff = U32(d, t + 0x78); uint dbCount = U32(d, t + 0x7c);

        List<Mod> mods = Drivers(d, drvOff, drvCount, poolOff);
        r.Modules = mods.Count;
        if (mods.Count == 0) { r.Error = "couldn't read the driver list"; return r; }

        var regs = new List<Region>();
        if (Kernel(top) && csOff > 0 && csSize > 0 && csOff + csSize <= d.Length) regs.Add(new Region { Addr = top, Off = csOff, Size = csSize });
        if (Kernel(dpAddr) && dpOff > 0 && dpSize > 0 && dpOff + dpSize <= d.Length) regs.Add(new Region { Addr = dpAddr, Off = dpOff, Size = dpSize });
        if (dbOff > 0 && dbCount < 10000) {
            for (uint i = 0; i < dbCount; i++) {
                long e = dbOff + i * 16;
                ulong a = U64(d, e); long o = U32(d, e + 8), s = U32(d, e + 12);
                if (Kernel(a) && o > 0 && s > 0 && o + s <= d.Length) regs.Add(new Region { Addr = a, Off = o, Size = s });
            }
        }

        // 1. addresses the bugcheck itself names
        uint code = r.Code & 0x0FFFFFFF;   // 0x1000007E etc. are the same check
        int pi = 0;
        switch (code) {
            case 0x0A: case 0xD1: pi = 4; break;
            case 0x1E: case 0x3B: case 0x7E: case 0x8E: case 0x116: case 0x117: pi = 2; break;
            case 0x50: case 0xD5: case 0xD6: case 0xCC: case 0xCD: pi = 3; break;
        }
        ulong[] ps = { 0, r.P1, r.P2, r.P3, r.P4 };
        if (pi > 0) Hit(r, "crash address", Find(mods, ps[pi]));

        // 0x9F: which driver held the power request
        if (code == 0x9F) {
            if (r.P1 == 3 && Kernel(r.P4)) {
                ulong csl = RQ(d, regs, r.P4 + 0xb8);           // IRP.Tail.Overlay.CurrentStackLocation
                ulong dev = Kernel(csl) ? RQ(d, regs, csl + 0x28) : 0;   // IO_STACK_LOCATION.DeviceObject
                ulong drv = Kernel(dev) ? RQ(d, regs, dev + 0x08) : 0;   // DEVICE_OBJECT.DriverObject
                Hit(r, "stuck power request", DriverObjectName(d, regs, mods, drv));
            }
            if ((r.P1 == 1 || r.P1 == 2 || r.P1 == 3) && Kernel(r.P2)) {
                ulong drv = RQ(d, regs, r.P2 + 0x08);
                Hit(r, r.P1 == 3 ? "device bus" : "device", DriverObjectName(d, regs, mods, drv));
            }
        }

        // 2. exception / context addresses
        if (excOff > 0) Hit(r, "exception", Find(mods, U64(d, excOff + 0x10)));
        Hit(r, "exception", Find(mods, U64(d, 0xf00 + 0x10)));
        if (ctxOff > 0) Hit(r, "crash address", Find(mods, U64(d, ctxOff + 0xf8)));

        // 3. drivers on the stack, most recent call first
        if (csOff > 0 && csSize > 0) {
            long end = Math.Min(csOff + csSize, (long)d.Length) - 8;
            for (long o = csOff; o <= end && r.Stack.Count < 12; o += 8) {
                string m = Find(mods, U64(d, o));
                if (m != null && !r.Stack.Contains(m)) r.Stack.Add(m);
            }
        }
        return r;
    }
}
'@ -ErrorAction Stop
}

# Windows' own kernel and HAL appear in nearly every crash: not a useful culprit unless nothing else is there
$script:CoreModules = 'ntoskrnl.exe', 'ntkrnlmp.exe', 'ntkrnlpa.exe', 'ntkrpamp.exe', 'hal.dll', 'nt'

$script:DrvCache = @{}
function Get-DriverDetails([string]$module) {
  # who made the driver, its version and date, and the device(s) that use it
  if ($script:DrvCache.ContainsKey($module)) { return $script:DrvCache[$module] }
  $o = [ordered]@{ file = $module; company = ""; description = ""; version = ""; date = ""; device = ""; service = ""; microsoft = $false }
  $path = $null
  foreach ($p in "$env:SystemRoot\System32\drivers\$module", "$env:SystemRoot\System32\$module") { if (Test-Path $p) { $path = $p; break } }
  $sd = $null
  try {
    $sd = Get-CimInstance Win32_SystemDriver -ErrorAction Stop | Where-Object { $_.PathName -and ([IO.Path]::GetFileName(($_.PathName -replace '^\\\?\?\\', '').Trim('"')) -ieq $module) } | Select-Object -First 1
  } catch { }
  if ($sd) {
    $o.service = [string]$sd.Name
    if (-not $path) {
      $pp = ([string]$sd.PathName -replace '^\\\?\?\\', '' -replace '^\\SystemRoot', $env:SystemRoot -replace '^System32', "$env:SystemRoot\System32").Trim('"')
      if (Test-Path $pp) { $path = $pp }
    }
  }
  if ($path) {
    $vi = (Get-Item $path -ErrorAction SilentlyContinue).VersionInfo
    if ($vi) {
      $o.company = [string]$vi.CompanyName; $o.description = [string]$vi.FileDescription
      $o.version = [string]$vi.FileVersion -replace '\s.*$', ''
    }
    $o.date = (Get-Item $path).LastWriteTime.ToString('yyyy-MM-dd')
  }
  if ($o.service) {
    try {
      $dev = @(Get-CimInstance Win32_PnPEntity -Filter "Service='$($o.service -replace "'", "''")'" -ErrorAction Stop)
      if ($dev.Count) {
        $o.device = (($dev | Select-Object -ExpandProperty Name -Unique) -join '; ')
        $sig = Get-CimInstance Win32_PnPSignedDriver -Filter "DeviceID='$(($dev[0].DeviceID) -replace '\\', '\\' -replace "'", "''")'" -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($sig) {
          if ($sig.DriverVersion) { $o.version = [string]$sig.DriverVersion }
          if ($sig.DriverDate) { $o.date = ([datetime]$sig.DriverDate).ToString('yyyy-MM-dd') }
          if ($sig.DriverProviderName -and -not $o.company) { $o.company = [string]$sig.DriverProviderName }
        }
      }
    } catch { }
  }
  $o.microsoft = ($o.company -match 'Microsoft') -or ($script:CoreModules -contains $module.ToLower())
  $script:DrvCache[$module] = $o
  return $o
}

function Get-BsodCulprit($result) {
  # pick the most likely culprit: what the crash names (unless it's Windows' kernel), else the first non-Microsoft
  # driver on the stack, else the first non-kernel one, else the kernel itself
  $named = @($result.Hits | ForEach-Object { $h, $m = $_ -split "`t", 2; [pscustomobject]@{ how = $h; module = $m } })
  foreach ($n in $named) {
    if ($n.how -eq 'device bus') { continue }
    if ($script:CoreModules -notcontains $n.module.ToLower()) { return $n }
  }
  $firstOther = $null
  foreach ($m in $result.Stack) {
    if ($script:CoreModules -contains $m.ToLower()) { continue }
    $d = Get-DriverDetails $m
    if (-not $d.microsoft) { return [pscustomobject]@{ how = 'stack'; module = $m } }
    if (-not $firstOther) { $firstOther = $m }
  }
  if ($firstOther) { return [pscustomobject]@{ how = 'stack'; module = $firstOther } }
  $bus = $named | Where-Object how -eq 'device bus' | Select-Object -First 1
  if ($bus) { return $bus }
  if ($named.Count) { return $named[0] }
  if ($result.Stack.Count) { return [pscustomobject]@{ how = 'stack'; module = $result.Stack[0] } }
  return $null
}
