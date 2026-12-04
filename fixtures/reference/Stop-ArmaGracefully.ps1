<#
  Servy pre-stop hook: closes an Arma 3 server / headless client gracefully.

  Servy's own stop sends Ctrl+C, which Arma (a GUI app) ignores, so Servy falls
  back to a hard kill. A hard kill leaves "ghost" headless clients on the server
  and skips Arma's clean shutdown. This hook posts WM_CLOSE to the Arma window
  (same as clicking X) and waits for the process to exit. Servy's stop sequence
  then finds nothing left to kill.

  Usage (Servy --preStopParams):
    -ExecutionPolicy Bypass -NoProfile -File "C:\Program Files\Servy-Hooks\Stop-ArmaGracefully.ps1" -ServiceName <name> [-TimeoutSeconds 60]
#>
param(
    [Parameter(Mandatory)][string]$ServiceName,
    [int]$TimeoutSeconds = 60
)

$logDir = "C:\ProgramData\Servy\logs\services\$ServiceName"
New-Item -ItemType Directory -Force $logDir | Out-Null
$log = Join-Path $logDir 'prestop-hook.log'
function Write-Log([string]$m) { "[{0:yyyy-MM-dd HH:mm:ss}] {1}" -f (Get-Date), $m | Add-Content -LiteralPath $log -Encoding UTF8 }

Add-Type -ErrorAction SilentlyContinue -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public static class ArmaWin {
    delegate bool EnumProc(IntPtr h, IntPtr l);
    [DllImport("user32.dll")] static extern bool EnumWindows(EnumProc cb, IntPtr l);
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport("user32.dll")] static extern bool PostMessage(IntPtr h, uint msg, IntPtr w, IntPtr l);
    public static int CloseWindowsOf(uint targetPid) {
        var found = new List<IntPtr>();
        EnumWindows((h, l) => { uint p; GetWindowThreadProcessId(h, out p); if (p == targetPid) found.Add(h); return true; }, IntPtr.Zero);
        foreach (var h in found) PostMessage(h, 0x0010 /* WM_CLOSE */, IntPtr.Zero, IntPtr.Zero);
        return found.Count;
    }
}
'@

try {
    $svc = Get-CimInstance Win32_Service -Filter "Name='$($ServiceName -replace "'","''")'"
    if (-not $svc -or -not $svc.ProcessId) { Write-Log "Service '$ServiceName' not running; nothing to do."; exit 0 }

    $arma = Get-CimInstance Win32_Process -Filter "ParentProcessId=$($svc.ProcessId) AND Name='arma3server_x64.exe'" | Select-Object -First 1
    if (-not $arma) { Write-Log "No arma3server_x64.exe child of wrapper PID $($svc.ProcessId); nothing to do."; exit 0 }

    $armaPid = [uint32]$arma.ProcessId
    $proc = Get-Process -Id $armaPid -ErrorAction Stop
    $n = [ArmaWin]::CloseWindowsOf($armaPid)
    Write-Log "Sent WM_CLOSE to $n window(s) of arma PID $armaPid (session $($proc.SessionId)). Waiting up to $TimeoutSeconds s."
    if ($n -eq 0) { Write-Log "WARNING: no window found for PID $armaPid; Servy will fall back to a hard kill."; exit 0 }

    if ($proc.WaitForExit($TimeoutSeconds * 1000)) {
        Write-Log "Arma PID $armaPid exited gracefully."
    } else {
        Write-Log "WARNING: Arma PID $armaPid still running after $TimeoutSeconds s; Servy will hard-kill it."
    }
    exit 0
} catch {
    Write-Log "ERROR: $($_.Exception.Message)"
    exit 0   # never block the stop
}
