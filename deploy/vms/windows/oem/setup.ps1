$ErrorActionPreference = 'Stop'
$passwordFile = 'C:\OEM\password.txt'
$setupFailed = $false
$transcriptStarted = $false
try {
    Start-Transcript -Path C:\OEM\setup.log -Append | Out-Null
    $transcriptStarted = $true
} catch {
    Write-Host "Transcript failed: $($_.Exception.Message)"
}

try {
    Write-Host '== Trihelm lab OEM setup =='

    # Auto-logon so the desktop session is always available for GUI tests.
    # Lab-only tradeoff: DefaultPassword is stored in plaintext in the registry.
    if (-not (Test-Path -LiteralPath $passwordFile -PathType Leaf)) {
        throw "missing $passwordFile"
    }
    $pass = (Get-Content -LiteralPath $passwordFile -Raw).Trim()
    if ([string]::IsNullOrWhiteSpace($pass)) {
        throw "empty lab password in $passwordFile"
    }
    $key = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    Set-ItemProperty -Path $key -Name AutoAdminLogon -Value '1' -ErrorAction Stop
    Set-ItemProperty -Path $key -Name DefaultUserName -Value 'admin' -ErrorAction Stop
    Set-ItemProperty -Path $key -Name DefaultPassword -Value $pass -ErrorAction Stop
    Set-ItemProperty -Path $key -Name DefaultDomainName -Value $env:COMPUTERNAME -ErrorAction Stop

    & powercfg /change monitor-timeout-ac 0
    if ($LASTEXITCODE -ne 0) { throw "powercfg monitor-timeout failed: $LASTEXITCODE" }
    & powercfg /change standby-timeout-ac 0
    if ($LASTEXITCODE -ne 0) { throw "powercfg standby-timeout failed: $LASTEXITCODE" }
    & powercfg /change hibernate-timeout-ac 0
    if ($LASTEXITCODE -ne 0) { throw "powercfg hibernate-timeout failed: $LASTEXITCODE" }

    # OpenSSH Server for host automation; install and verify it is actually running.
    $cap = Get-WindowsCapability -Online -Name 'OpenSSH.Server*' -ErrorAction Stop | Select-Object -First 1
    if (-not $cap) {
        throw 'OpenSSH.Server capability not found'
    }
    if ($cap.State -ne 'Installed') {
        Write-Host "Installing OpenSSH.Server from $($cap.State)..."
        Add-WindowsCapability -Online -Name $cap.Name -ErrorAction Stop | Out-Null
    }
    $cap = Get-WindowsCapability -Online -Name $cap.Name -ErrorAction Stop
    if ($cap.State -ne 'Installed') {
        throw "OpenSSH.Server is not installed: $($cap.State)"
    }
    $sshd = Get-Service -Name sshd -ErrorAction Stop
    Set-Service -Name sshd -StartupType Automatic -ErrorAction Stop
    if ($sshd.Status -ne 'Running') {
        Start-Service -Name sshd -ErrorAction Stop
    }
    $sshd = Get-Service -Name sshd -ErrorAction Stop
    if ($sshd.Status -ne 'Running') {
        throw "sshd is not running: $($sshd.Status)"
    }

    $sshRule = Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue
    if (-not $sshRule) {
        New-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -DisplayName 'OpenSSH Server (sshd)' `
            -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort 22 -ErrorAction Stop | Out-Null
    } else {
        Enable-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction Stop | Out-Null
    }

    $sshDir = 'C:\ProgramData\ssh'
    New-Item -ItemType Directory -Force -Path $sshDir -ErrorAction Stop | Out-Null
    $pubKey = 'C:\OEM\ssh-admin.pub'
    if (-not (Test-Path -LiteralPath $pubKey -PathType Leaf)) {
        throw "missing $pubKey"
    }
    Copy-Item -LiteralPath $pubKey -Destination "$sshDir\administrators_authorized_keys" -Force -ErrorAction Stop
    & icacls "$sshDir\administrators_authorized_keys" /inheritance:r /grant 'Administrators:F' /grant 'SYSTEM:F' | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "icacls failed: $LASTEXITCODE"
    }

    # Keep native tools and scripts in a known place.
    New-Item -ItemType Directory -Force -Path C:\TrihelmLab -ErrorAction Stop | Out-Null

    # Enable RDP and allow TCP 3389 for the lab host forward.
    Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' `
        -Name fDenyTSConnections -Value 0 -ErrorAction Stop
    $rdpRule = Get-NetFirewallRule -Name 'TrihelmLab-RDP-TCP' -ErrorAction SilentlyContinue
    if (-not $rdpRule) {
        New-NetFirewallRule -Name 'TrihelmLab-RDP-TCP' -DisplayName 'Trihelm Lab RDP (TCP 3389)' `
            -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort 3389 -ErrorAction Stop | Out-Null
    } else {
        Enable-NetFirewallRule -Name 'TrihelmLab-RDP-TCP' -ErrorAction Stop | Out-Null
    }
    if (-not (Get-NetFirewallRule -Name 'TrihelmLab-RDP-TCP' -ErrorAction SilentlyContinue)) {
        throw 'RDP firewall rule was not created'
    }

    # Remove the plaintext lab password after autologon and services are configured.
    Remove-Item -LiteralPath $passwordFile -Force -ErrorAction Stop
    if (Test-Path -LiteralPath $passwordFile) {
        throw "failed to remove $passwordFile"
    }

    Write-Host "sshd status: $((Get-Service -Name sshd -ErrorAction Stop).Status)"
    Write-Host '== Trihelm lab OEM setup done =='
} catch {
    $setupFailed = $true
    Write-Host "OEM setup FAILED: $($_.Exception.Message)"
} finally {
    if (Test-Path -LiteralPath $passwordFile) {
        Remove-Item -LiteralPath $passwordFile -Force -ErrorAction SilentlyContinue
    }
    if ($transcriptStarted) {
        try { Stop-Transcript | Out-Null } catch {}
    }
}

if ($setupFailed) {
    exit 1
}
