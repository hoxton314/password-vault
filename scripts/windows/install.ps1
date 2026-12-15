# Password Vault for Windows: per-user install (no admin rights needed or asked for).
#
#   powershell -ExecutionPolicy Bypass -File .\install.ps1 [-NoStart]
#
# Copies the programs to %LOCALAPPDATA%\Programs\PasswordVault, adds a Start-menu shortcut for
# pvault-desktop, adds that folder to your user PATH (for pvault.exe), registers the background
# process pvault-winsvc to start at logon (`pvault-winsvc --install`) and starts it.
# Run it again to upgrade: running copies are stopped first (the vault locks).

[CmdletBinding()]
param([switch]$NoStart)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3

$Src = $PSScriptRoot
$Dest = Join-Path $env:LOCALAPPDATA 'Programs\PasswordVault'
$Exes = @('pvault-desktop.exe', 'pvault-winsvc.exe', 'pvault.exe', 'pvault-nm-host.exe')
$RunKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$RunName = 'PasswordVault'

# 1. Check every file against SHA256SUMS before copying anything.
$sums = Join-Path $Src 'SHA256SUMS'
if (-not (Test-Path $sums)) { throw "SHA256SUMS is missing next to install.ps1" }
foreach ($line in Get-Content $sums) {
    if ($line -notmatch '^([0-9a-f]{64})\s+\*?(.+)$') { continue }
    $want = $Matches[1]; $name = $Matches[2].Trim()
    $have = (Get-FileHash -Algorithm SHA256 (Join-Path $Src $name)).Hash.ToLowerInvariant()
    if ($have -ne $want) { throw "Checksum mismatch for ${name}: refusing to install." }
}
Write-Host "Checksums OK."

# 2. Stop running copies (upgrade).
Get-Process -Name 'pvault-desktop', 'pvault-winsvc' -ErrorAction SilentlyContinue |
    Where-Object { $_.Path -and $_.Path.StartsWith($Dest, [StringComparison]::OrdinalIgnoreCase) } |
    ForEach-Object { Write-Host "Stopping $($_.Name) ($($_.Id))"; Stop-Process -Id $_.Id -Force }
Start-Sleep -Milliseconds 500

# 3. Copy.
New-Item -ItemType Directory -Force -Path $Dest | Out-Null
$files = $Exes + @('README-windows.txt', 'uninstall.ps1') +
    @(Get-ChildItem -Path $Src -Filter '*.dll' | ForEach-Object { $_.Name })
foreach ($f in $files) { Copy-Item -Force -Path (Join-Path $Src $f) -Destination $Dest }
Write-Host "Installed to $Dest"

# 4. Start-menu shortcut for the window.
$programs = [Environment]::GetFolderPath('Programs')
$lnk = Join-Path $programs 'Password Vault.lnk'
$shell = New-Object -ComObject WScript.Shell
$s = $shell.CreateShortcut($lnk)
$s.TargetPath = Join-Path $Dest 'pvault-desktop.exe'
$s.WorkingDirectory = $Dest
$s.Description = 'Password Vault'
$s.Save()
Write-Host "Start-menu shortcut: $lnk"

# 5. User PATH (for pvault.exe in new terminals).
$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
$parts = @($userPath -split ';' | Where-Object { $_ })
if (-not ($parts | Where-Object { $_.TrimEnd('\') -ieq $Dest })) {
    [Environment]::SetEnvironmentVariable('Path', (($parts + $Dest) -join ';'), 'User')
    Write-Host "Added $Dest to your PATH (open a new terminal to use 'pvault')."
}

# 6. Start at logon. pvault-winsvc is a GUI-subsystem program, so wait for it explicitly.
$svc = Join-Path $Dest 'pvault-winsvc.exe'
$p = Start-Process -FilePath $svc -ArgumentList '--install' -Wait -PassThru -WindowStyle Hidden
if ($p.ExitCode -ne 0) {
    # Builds without `--install` exit 2 (usage): write the Run value here instead.
    Write-Warning "pvault-winsvc --install exited $($p.ExitCode); writing the Run key directly."
    New-ItemProperty -Path $RunKey -Name $RunName -Value "`"$svc`"" -PropertyType String -Force | Out-Null
}
Write-Host "pvault-winsvc starts at logon."

# 7. Start it now.
if (-not $NoStart) {
    if (-not (Get-Process -Name 'pvault-winsvc' -ErrorAction SilentlyContinue)) {
        Start-Process -FilePath $svc -WorkingDirectory $Dest
        Write-Host "Started pvault-winsvc."
    }
}

Write-Host ""
Write-Host "Done. Open 'Password Vault' from the Start menu."
Write-Host "Browser extension (once installed in Edge or Chrome), with its id from edge://extensions:"
Write-Host "  & '$Dest\pvault-nm-host.exe' --register <extension-id>"
