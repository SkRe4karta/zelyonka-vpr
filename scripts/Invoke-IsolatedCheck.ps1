#requires -Version 7.3
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Executable,
    [Parameter(Mandatory)][ValidateSet('--audit','--snapshots','--loopback-check','--verify-package')][string]$Mode,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [int]$TimeoutSeconds = 150
)
$ErrorActionPreference = 'Stop'
if (-not $IsWindows -or !$Mode.StartsWith('--',[StringComparison]::Ordinal)) { throw 'Windows required' }
if (-not ('Zelyonka.IsolatedCheck' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
namespace Zelyonka {
    // Diagnostic modes only. The test process gets an ephemeral, non-input
    // desktop. No switching, hooks, user window handles or screen capture.
    public static class IsolatedCheck {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct Startup {
            public uint Size;
            public string Reserved, Desktop, Title;
            public uint X, Y, W, H, Cols, Lines, Fill, Flags;
            public ushort Show, Count;
            public IntPtr Buffer, In, Out, Error;
        }
        [StructLayout(LayoutKind.Sequential)]
        struct Child { public IntPtr Process, Thread; public uint Id, ThreadId; }
        [DllImport("user32.dll", CharSet=CharSet.Unicode, SetLastError=true, ExactSpelling=true)]
        static extern IntPtr CreateDesktopW(string name, IntPtr device, IntPtr devmode, uint flags, uint access, IntPtr sa);
        [DllImport("user32.dll")]
        static extern bool CloseDesktop(IntPtr desk);
        [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true, ExactSpelling=true)]
        static extern bool CreateProcessW(string exe, StringBuilder cmd, IntPtr p, IntPtr t, bool inherit, uint flags,
            IntPtr env, string cwd, ref Startup startup, out Child child);
        [DllImport("kernel32.dll", SetLastError=true)] static extern uint WaitForSingleObject(IntPtr h, uint ms);
        [DllImport("kernel32.dll", SetLastError=true)] static extern bool GetExitCodeProcess(IntPtr h, out uint exit);
        [DllImport("kernel32.dll", SetLastError=true)] static extern bool TerminateProcess(IntPtr h, uint exit);
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
        public static uint Run(string exe, string mode, string folder, int seconds) {
            if (exe.Contains("\"") || folder.Contains("\"") || mode.Contains("\"") || seconds<1 || seconds>1200)
                throw new ArgumentException();
            var name="ZVChecks-"+Guid.NewGuid().ToString("N");
            IntPtr desk=CreateDesktopW(name,IntPtr.Zero,IntPtr.Zero,0,0x83,IntPtr.Zero);
            if (desk == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
            try {
                var startup = new Startup { Size=(uint)Marshal.SizeOf<Startup>(), Desktop=name, Flags=1, Show=0 };
                var cmd = new StringBuilder("\""+exe+"\" "+mode+" \""+folder.TrimEnd('\\')+"\"");
                Child child;
                if (!CreateProcessW(exe,cmd,IntPtr.Zero,IntPtr.Zero,false,0x8000000,IntPtr.Zero,
                                    Path.GetDirectoryName(exe),ref startup,out child))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                CloseHandle(child.Thread);
                try {
                    var wait=WaitForSingleObject(child.Process,checked((uint)seconds*1000));
                    if (wait==258) {
                        TerminateProcess(child.Process,124);
                        WaitForSingleObject(child.Process,5000);
                        throw new TimeoutException(mode);
                    }
                    uint exit;
                    if (wait!=0 || !GetExitCodeProcess(child.Process,out exit))
                        throw new Win32Exception(Marshal.GetLastWin32Error());
                    return exit;
                } finally { CloseHandle(child.Process); }
            } finally { CloseDesktop(desk); }
        }
    }
}
'@
}
$exePath = (Resolve-Path -LiteralPath $Executable).Path
$output = (New-Item -ItemType Directory -Force -Path $OutputDirectory).FullName
$rc = [Zelyonka.IsolatedCheck]::Run($exePath, $Mode.ToLowerInvariant(), $output, $TimeoutSeconds)
if ($rc -ne 0) { throw "Isolated check $Mode returned $rc. See $output" }
Write-Host "PASS  $Mode"
