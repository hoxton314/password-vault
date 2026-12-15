# Password Vault for Windows: removes the per-user install made by install.ps1.
#
#   powershell -ExecutionPolicy Bypass -File "$env:LOCALAPPDATA\Programs\PasswordVault\uninstall.ps1"
#       [-RemoveData | -KeepData]
#
# Stops the programs, unregisters the browser host and the logon start, removes the shortcut, the
# PATH entry and the program folder. Your data folder (%LOCALAPPDATA%\PasswordVault: this device's
# keys, local cache, config, logs) is only deleted if you confirm (or pass -RemoveData). Deleting it
# means this computer must be enrolled again; your vault on the server is not touched.

[CmdletBinding()]
param([switch]$RemoveData, [switch]$KeepData)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3

$Dest = Join-Path $env:LOCALAPPDATA 'Programs\PasswordVault'
$Data = Join-Path $env:LOCALAPPDATA 'PasswordVault'
$RunKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$RunName = 'PasswordVault'

# 1. Stop.
Get-Process -Name 'pvault-desktop', 'pvault-winsvc', 'pvault-nm-host' -ErrorAction SilentlyContinue |
    ForEach-Object { Write-Host "Stopping $($_.Name) ($($_.Id))"; Stop-Process -Id $_.Id -Force }
Start-Sleep -Milliseconds 500

# 2. Browser host registration (HKCU Edge + Chrome keys, manifest).
$nm = Join-Path $Dest 'pvault-nm-host.exe'
if (Test-Path $nm) { & $nm --unregister }
# @HOST_NAME@ is the deployment profile's app id, filled in by scripts/windows-package.sh.
foreach ($k in @('HKCU:\Software\Microsoft\Edge\NativeMessagingHosts\@HOST_NAME@',
                 'HKCU:\Software\Google\Chrome\NativeMessagingHosts\@HOST_NAME@')) {
    if (Test-Path $k) { Remove-Item -Path $k -Force }
}

# 3. Logon start.
$svc = Join-Path $Dest 'pvault-winsvc.exe'
if (Test-Path $svc) {
    $p = Start-Process -FilePath $svc -ArgumentList '--uninstall' -Wait -PassThru -WindowStyle Hidden
    if ($p.ExitCode -ne 0) { Write-Warning "pvault-winsvc --uninstall exited $($p.ExitCode)." }
}
if (Get-ItemProperty -Path $RunKey -Name $RunName -ErrorAction SilentlyContinue) {
    Remove-ItemProperty -Path $RunKey -Name $RunName
}

# 4. Shortcut, PATH, program folder.
$lnk = Join-Path ([Environment]::GetFolderPath('Programs')) 'Password Vault.lnk'
if (Test-Path $lnk) { Remove-Item -Force $lnk }
$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
if ($userPath) {
    $kept = @($userPath -split ';' | Where-Object { $_ -and ($_.TrimEnd('\') -ine $Dest) })
    [Environment]::SetEnvironmentVariable('Path', ($kept -join ';'), 'User')
}
if (Test-Path $Dest) {
    Set-Location $env:USERPROFILE  # a shell sitting in $Dest would keep it from being deleted
    # This script may live in $Dest: PowerShell has read it already, so deleting it is fine.
    Remove-Item -Recurse -Force $Dest
}
Write-Host "Removed the programs."

# 5. Data, only when confirmed.
if ((Test-Path $Data) -and -not $KeepData) {
    $delete = $RemoveData
    if (-not $delete) {
        Write-Host ""
        Write-Host "Your data folder is $Data"
        Write-Host "It holds this computer's device keys, the local vault cache, config and logs."
        Write-Host "Deleting it means enrolling this computer again. Your vault on the server stays."
        $answer = Read-Host "Type DELETE to delete it, anything else to keep it"
        $delete = ($answer -ceq 'DELETE')
    }
    if ($delete) {
        Remove-Item -Recurse -Force $Data
        Write-Host "Deleted $Data"
    } else {
        Write-Host "Kept $Data"
    }
}
Write-Host "Uninstalled."
