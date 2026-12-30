$ErrorActionPreference = 'Stop'
$dir = 'C:\TrihelmLab'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$user = "$env:COMPUTERNAME\admin"
Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" |
    Where-Object { $_.CommandLine -like '*gui-agent.ps1*' } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
Start-Sleep -Milliseconds 500
$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File C:\TrihelmLab\gui-agent.ps1'
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
# The GUI helper only drives the user desktop; it does not need elevation.
$principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName 'TrihelmGui' -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName 'TrihelmGui'
Start-Sleep -Seconds 2
Get-ScheduledTask -TaskName TrihelmGui | Select-Object TaskName, State | Format-Table -AutoSize | Out-String
Get-Content "$dir\agent.log" -ErrorAction SilentlyContinue
