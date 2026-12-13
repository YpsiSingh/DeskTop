<#
.SYNOPSIS
  Developer install of the PowerGuard service (Phase 1). The WiX installer replaces this in Phase 7.
.DESCRIPTION
  Run from an elevated PowerShell prompt in the repository root. Publishes the service and CLI,
  records the current user as the owner, registers the Event Log source, and installs the
  service (delayed auto-start, restart on failure).
#>
[CmdletBinding()]
param(
    [string]$InstallDir = "$env:ProgramFiles\PowerGuard",
    [string]$Owner = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
)
$ErrorActionPreference = 'Stop'

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script from an elevated PowerShell prompt.'
}

$ownerSid = (New-Object Security.Principal.NTAccount($Owner)).Translate([Security.Principal.SecurityIdentifier]).Value
Write-Host "Owner: $Owner ($ownerSid)"

dotnet publish src/PowerGuard.Service -c Release -o "$InstallDir" --nologo
dotnet publish src/PowerGuard.Cli -c Release -r win-x64 --self-contained false -o "$InstallDir" --nologo
dotnet publish src/PowerGuard.Tray -c Release -r win-x64 --self-contained false -o "$InstallDir" --nologo

# Owner SID for first start (HKLM\SOFTWARE\PowerGuard is writable by admins only).
New-Item -Path 'HKLM:\SOFTWARE\PowerGuard' -Force | Out-Null
Set-ItemProperty -Path 'HKLM:\SOFTWARE\PowerGuard' -Name InstallOwnerSid -Value $ownerSid

if (-not [System.Diagnostics.EventLog]::SourceExists('PowerGuard')) {
    New-EventLog -LogName Application -Source PowerGuard
}

if (Get-Service PowerGuard -ErrorAction SilentlyContinue) {
    Stop-Service PowerGuard -ErrorAction SilentlyContinue
    sc.exe delete PowerGuard | Out-Null
    Start-Sleep -Seconds 2
}
New-Service -Name PowerGuard -DisplayName 'PowerGuard' -BinaryPathName "`"$InstallDir\PowerGuard.Service.exe`"" `
    -StartupType Automatic -Description 'Shutdown, logoff and usage logging controlled by one owner.' | Out-Null
sc.exe config PowerGuard start= delayed-auto | Out-Null
sc.exe failure PowerGuard reset= 86400 actions= restart/5000/restart/5000/restart/5000 | Out-Null

# Service DACL: SYSTEM and the owner may start/stop/configure; Administrators may read and change
# the DACL (recovery); interactive users may only query status.
$sddl = "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCDCLCSWRPWPDTLOCRRC;;;$ownerSid)(A;;CCLCSWLOCRRCWD;;;BA)(A;;CCLCSWLOCRRC;;;IU)"
sc.exe sdset PowerGuard $sddl | Out-Null

Start-Service PowerGuard

# Tray app starts at the owner's sign-in only (the owner's own Run key).
$runKey = "Registry::HKEY_USERS\$ownerSid\Software\Microsoft\Windows\CurrentVersion\Run"
if (Test-Path "Registry::HKEY_USERS\$ownerSid") {
    Set-ItemProperty -Path $runKey -Name PowerGuard -Value "`"$InstallDir\PowerGuard.Tray.exe`""
} else {
    Write-Warning "The owner's registry hive isn't loaded; add $InstallDir\PowerGuard.Tray.exe to their startup manually."
}
Write-Host "Installed. Try: & '$InstallDir\pg.exe' status"
