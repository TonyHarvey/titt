LibreHardwareMonitorLib 0.9.6 (MPL-2.0, https://github.com/LibreHardwareMonitor/LibreHardwareMonitor)
and its .NET Framework 4.7.2 dependencies, unchanged from nuget.org:
DiskInfoToolkit 1.1.2, BlackSharp.Core 1.0.7, HidSharp 2.6.4 (Apache-2.0), RAMSPDToolkit-NDD 1.4.2,
System.Memory 4.6.3, System.Buffers 4.6.1, System.Numerics.Vectors 4.6.1,
System.Runtime.CompilerServices.Unsafe 6.1.2, System.Threading.AccessControl 10.0.3,
System.Security.AccessControl 6.0.0, System.Security.Principal.Windows 5.0.0 (MIT, Microsoft).
Used only by Write-CpuTemp.ps1 to read the CPU temperature. Reading the CPU needs the PawnIO driver
(signed, https://pawnio.eu), which Write-CpuTemp.ps1 -Setup installs.
