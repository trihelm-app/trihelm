# Trihelm lab interactive-session helper (non-elevated task TrihelmGui).
# Runs in the logged-in admin desktop session and executes cmd scripts dropped in
# $LabDir (default C:\TrihelmLab): for each run-<job>.flag it derives <job> from the
# filename, validates ^[A-Za-z0-9._-]+$, ignores flag content and runs only
# cmd-<job>.ps1 under $LabDir, then writes out-<job>.txt and done-<job>.flag.
# .github/scripts/vm-win.sh creates those files over SSH; screenshots go to $LabDir.
param([string]$LabDir = 'C:\TrihelmLab')
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
Add-Type @"
using System;
using System.Runtime.InteropServices;
public static class TrihelmNative {
    [StructLayout(LayoutKind.Sequential)] public struct POINT { public int X; public int Y; }
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left; public int Top; public int Right; public int Bottom; }
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int X, int Y);
    [DllImport("user32.dll")] public static extern void mouse_event(uint dwFlags, uint dx, uint dy, uint dwData, UIntPtr dwExtraInfo);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out RECT rect);
    [DllImport("user32.dll")] public static extern bool GetClientRect(IntPtr hWnd, out RECT rect);
    [DllImport("user32.dll")] public static extern bool ClientToScreen(IntPtr hWnd, ref POINT pt);
    [DllImport("user32.dll")] public static extern bool MoveWindow(IntPtr hWnd, int X, int Y, int nWidth, int nHeight, bool bRepaint);
    [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
}
"@

[TrihelmNative]::SetProcessDPIAware() | Out-Null
$script:TrihelmPid = $null
$script:LastClientOrigin = $null

function Get-TrihelmProcess {
    $p = Get-Process trihelm -ErrorAction SilentlyContinue |
        Where-Object { $_.MainWindowHandle -ne 0 } |
        Select-Object -First 1
    if (-not $p) { throw 'trihelm.exe window not found' }
    return $p
}

function Focus-Trihelm {
    $p = Get-TrihelmProcess
    $h = $p.MainWindowHandle
    [TrihelmNative]::ShowWindow($h, 9) | Out-Null
    try {
        $ws = New-Object -ComObject WScript.Shell
        $ws.AppActivate($p.Id) | Out-Null
    } catch {}
    [TrihelmNative]::SetForegroundWindow($h) | Out-Null
    Start-Sleep -Milliseconds 180
    return $p
}

function Fit-Trihelm {
    param([int]$Width = 1280, [int]$Height = 800)
    $p = Focus-Trihelm
    $h = $p.MainWindowHandle
    $wr = [TrihelmNative+RECT]::new()
    $cr = [TrihelmNative+RECT]::new()
    [TrihelmNative]::GetWindowRect($h, [ref]$wr) | Out-Null
    [TrihelmNative]::GetClientRect($h, [ref]$cr) | Out-Null
    $extraW = ($wr.Right - $wr.Left) - ($cr.Right - $cr.Left)
    $extraH = ($wr.Bottom - $wr.Top) - ($cr.Bottom - $cr.Top)
    [TrihelmNative]::MoveWindow($h, 0, 0, $Width + $extraW, $Height + $extraH, $true) | Out-Null
    Start-Sleep -Milliseconds 350
    [TrihelmNative]::GetClientRect($h, [ref]$cr) | Out-Null
    $pt = [TrihelmNative+POINT]::new()
    $pt.X = 0; $pt.Y = 0
    [TrihelmNative]::ClientToScreen($h, [ref]$pt) | Out-Null
    $script:LastClientOrigin = $pt
    [pscustomobject]@{
        hwnd = $h
        client_width = $cr.Right - $cr.Left
        client_height = $cr.Bottom - $cr.Top
        origin_x = $pt.X
        origin_y = $pt.Y
    }
}

function Get-ClientOrigin {
    $p = Get-TrihelmProcess
    $h = $p.MainWindowHandle
    $pt = [TrihelmNative+POINT]::new()
    $pt.X = 0; $pt.Y = 0
    [TrihelmNative]::ClientToScreen($h, [ref]$pt) | Out-Null
    return $pt
}

function Click-Client {
    param([int]$X, [int]$Y, [int]$PauseMs = 220)
    Focus-Trihelm | Out-Null
    $pt = Get-ClientOrigin
    $sx = $pt.X + $X
    $sy = $pt.Y + $Y
    [TrihelmNative]::SetCursorPos($sx, $sy) | Out-Null
    Start-Sleep -Milliseconds 60
    [TrihelmNative]::mouse_event(0x0002, 0, 0, 0, [UIntPtr]::Zero)
    Start-Sleep -Milliseconds 60
    [TrihelmNative]::mouse_event(0x0004, 0, 0, 0, [UIntPtr]::Zero)
    Start-Sleep -Milliseconds $PauseMs
}

function Move-Client {
    param([int]$X, [int]$Y)
    Focus-Trihelm | Out-Null
    $pt = Get-ClientOrigin
    [TrihelmNative]::SetCursorPos(($pt.X + $X), ($pt.Y + $Y)) | Out-Null
    Start-Sleep -Milliseconds 120
}

function ConvertTo-SendKeysLiteral {
    param([string]$Text)
    $sb = New-Object System.Text.StringBuilder
    foreach ($ch in $Text.ToCharArray()) {
        switch ($ch) {
            "`r" { }
            "`n" { [void]$sb.Append('{ENTER}') }
            '+' { [void]$sb.Append('{+}') }
            '^' { [void]$sb.Append('{^}') }
            '%' { [void]$sb.Append('{%}') }
            '~' { [void]$sb.Append('{~}') }
            '(' { [void]$sb.Append('{(}') }
            ')' { [void]$sb.Append('{)}') }
            '{' { [void]$sb.Append('{{}') }
            '}' { [void]$sb.Append('{}}') }
            '[' { [void]$sb.Append('{[}') }
            ']' { [void]$sb.Append('{]}') }
            default { [void]$sb.Append($ch) }
        }
    }
    return $sb.ToString()
}

function Send-Text {
    param([string]$Text)
    Focus-Trihelm | Out-Null
    $lit = ConvertTo-SendKeysLiteral $Text
    [System.Windows.Forms.SendKeys]::SendWait($lit)
    Start-Sleep -Milliseconds 160
}

function Send-Key {
    param([string]$Keys, [int]$PauseMs = 200)
    Focus-Trihelm | Out-Null
    [System.Windows.Forms.SendKeys]::SendWait($Keys)
    Start-Sleep -Milliseconds $PauseMs
}

function Clear-Field {
    param([int]$X, [int]$Y, [string]$Text)
    Click-Client $X $Y 120
    Send-Key '^a'
    Send-Key '{BACKSPACE}' 120
    if ($Text) { Send-Text $Text }
}

function Shot-Client {
    param([string]$Path)
    if (-not $Path) {
        $name = if ($env:TRIHELM_JOB_ID) { "screen-$env:TRIHELM_JOB_ID.png" } else { 'screen.png' }
        $Path = Join-Path $LabDir $name
    }
    $p = Focus-Trihelm
    $h = $p.MainWindowHandle
    $cr = [TrihelmNative+RECT]::new()
    [TrihelmNative]::GetClientRect($h, [ref]$cr) | Out-Null
    $pt = Get-ClientOrigin
    $w = $cr.Right - $cr.Left
    $hh = $cr.Bottom - $cr.Top
    $bmp = New-Object System.Drawing.Bitmap($w, $hh)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.CopyFromScreen($pt.X, $pt.Y, 0, 0, (New-Object System.Drawing.Size($w, $hh)))
    $tmp = Join-Path $env:TEMP ("trihelm-shot-" + [guid]::NewGuid().ToString('N') + ".png")
    $bmp.Save($tmp, [System.Drawing.Imaging.ImageFormat]::Png)
    $g.Dispose()
    $bmp.Dispose()
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    Copy-Item -Path $tmp -Destination $Path -Force
    Remove-Item -Path $tmp -Force -ErrorAction SilentlyContinue
    return "shot $Path ${w}x${hh} at ($($pt.X),$($pt.Y))"
}

function Shot-Screen {
    param([string]$Path)
    if (-not $Path) {
        $name = if ($env:TRIHELM_JOB_ID) { "screen-full-$env:TRIHELM_JOB_ID.png" } else { 'screen-full.png' }
        $Path = Join-Path $LabDir $name
    }
    $bounds = [System.Windows.Forms.SystemInformation]::VirtualScreen
    $bmp = New-Object System.Drawing.Bitmap($bounds.Width, $bounds.Height)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.CopyFromScreen($bounds.Left, $bounds.Top, 0, 0, $bounds.Size)
    $tmp = Join-Path $env:TEMP ("trihelm-screen-" + [guid]::NewGuid().ToString('N') + ".png")
    $bmp.Save($tmp, [System.Drawing.Imaging.ImageFormat]::Png)
    $g.Dispose()
    $bmp.Dispose()
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    Copy-Item -Path $tmp -Destination $Path -Force
    Remove-Item -Path $tmp -Force -ErrorAction SilentlyContinue
    return "screen $Path $($bounds.Width)x$($bounds.Height)"
}

function Start-Trihelm {
    param([string]$Exe, [switch]$NoFit)
    if (-not $Exe) { $Exe = Join-Path $LabDir 'trihelm.exe' }
    Stop-Trihelm
    Start-Sleep -Milliseconds 300
    Start-Process -FilePath $Exe -WorkingDirectory (Split-Path $Exe)
    for ($i = 0; $i -lt 80; $i++) {
        Start-Sleep -Milliseconds 250
        $p = Get-Process trihelm -ErrorAction SilentlyContinue |
            Where-Object { $_.MainWindowHandle -ne 0 } |
            Select-Object -First 1
        if ($p) { break }
    }
    if (-not $p) { throw 'trihelm.exe did not open a window' }
    Start-Sleep -Milliseconds 1200
    Focus-Trihelm | Out-Null
    if (-not $NoFit) { $fit = Fit-Trihelm; return "started pid=$($p.Id) $($fit | ConvertTo-Json -Compress)" }
    return "started pid=$($p.Id)"
}

function Stop-Trihelm {
    Get-Process trihelm -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 300
}

function Window-List {
    Get-Process | Where-Object { $_.MainWindowHandle -ne 0 } | ForEach-Object {
        $wr = [TrihelmNative+RECT]::new()
        [TrihelmNative]::GetWindowRect($_.MainWindowHandle, [ref]$wr) | Out-Null
        $pt = [TrihelmNative+POINT]::new()
        $pt.X = 0; $pt.Y = 0
        [TrihelmNative]::ClientToScreen($_.MainWindowHandle, [ref]$pt) | Out-Null
        $cr = [TrihelmNative+RECT]::new()
        [TrihelmNative]::GetClientRect($_.MainWindowHandle, [ref]$cr) | Out-Null
        [pscustomobject]@{
            name = $_.ProcessName
            pid = $_.Id
            session = $_.SessionId
            title = $_.MainWindowTitle
            window = "$($wr.Left),$($wr.Top) $($wr.Right-$wr.Left)x$($wr.Bottom-$wr.Top)"
            client = "$($pt.X),$($pt.Y) $($cr.Right-$cr.Left)x$($cr.Bottom-$cr.Top)"
        }
    } | Format-Table -AutoSize | Out-String -Width 240
}

$agentLog = Join-Path $LabDir 'agent.log'
if (-not (Test-Path -LiteralPath $LabDir)) {
    New-Item -ItemType Directory -Force -Path $LabDir | Out-Null
}
$labRoot = [IO.Path]::GetFullPath($LabDir).TrimEnd([char[]]@('\', '/'))
$labPrefix = $labRoot + [IO.Path]::DirectorySeparatorChar

function Resolve-LabFile {
    param([string]$Name)
    if ($Name -notmatch '^[A-Za-z0-9._-]+$') { return $null }
    $full = [IO.Path]::GetFullPath((Join-Path $labRoot $Name))
    if (-not $full.StartsWith($labPrefix, [StringComparison]::OrdinalIgnoreCase)) { return $null }
    return $full
}

"gui-agent pid=$PID session=$((Get-Process -Id $PID).SessionId) user=$env:USERNAME started=$(Get-Date -Format o)" | Set-Content -Path $agentLog -Encoding UTF8

while ($true) {
    $flags = @(Get-ChildItem -LiteralPath $labRoot -Filter 'run-*.flag' -File -ErrorAction SilentlyContinue)
    foreach ($f in $flags) {
        $match = [regex]::Match($f.Name, '^run-([A-Za-z0-9._-]+)\.flag$')
        if (-not $match.Success) {
            Remove-Item -LiteralPath $f.FullName -Force -ErrorAction SilentlyContinue
            continue
        }
        $jobId = $match.Groups[1].Value
        if ($jobId -notmatch '^[A-Za-z0-9._-]+$') {
            Remove-Item -LiteralPath $f.FullName -Force -ErrorAction SilentlyContinue
            continue
        }
        # Ignore flag content completely; only cmd-<job>.ps1 from the validated job id is runnable.
        Remove-Item -LiteralPath $f.FullName -Force -ErrorAction SilentlyContinue
        $cmd = Resolve-LabFile "cmd-$jobId.ps1"
        $out = Resolve-LabFile "out-$jobId.txt"
        $done = Resolve-LabFile "done-$jobId.flag"
        if (-not $cmd -or -not $out -or -not $done) { continue }
        $result = ''
        $cmdItem = Get-Item -LiteralPath $cmd -Force -ErrorAction SilentlyContinue
        if (-not $cmdItem -or $cmdItem.PSIsContainer -or ($cmdItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            $result = "ERROR: missing or invalid command script cmd-$jobId.ps1"
        } else {
            $env:TRIHELM_JOB_ID = $jobId
            try {
                $result = (& $cmd 2>&1 | Out-String)
            } catch {
                $result = "ERROR: " + ($_ | Out-String) + "`n" + $result
            } finally {
                Remove-Item Env:\TRIHELM_JOB_ID -ErrorAction SilentlyContinue
            }
        }
        try {
            Set-Content -LiteralPath $out -Value $result -Encoding UTF8 -ErrorAction Stop
            Set-Content -LiteralPath $done -Value 'done' -Encoding ASCII -ErrorAction Stop
        } catch {}
    }
    Start-Sleep -Milliseconds 120
}
