Password Vault for Windows (Phase 9 test build)
================================================

What is in this folder
  pvault-desktop.exe   the window (Start menu: "Password Vault")
  pvault-winsvc.exe    the background process that holds the unlocked session; starts at logon
                       for your user only (not a Windows service; no admin rights)
  pvault.exe           the command line client
  pvault-nm-host.exe   the browser extension's native-messaging host (Edge, Chrome)
  tpm-check.exe        diagnostic, not installed: TPM timings and wrong-PIN lockout counting
                       (run before turning quick unlock on; see internal development note)
  install.ps1          per-user install into %LOCALAPPDATA%\Programs\PasswordVault
  uninstall.ps1        removes it again (asks before deleting your data)
  SHA256SUMS           checksums; install.ps1 checks them before copying anything

These programs are not code-signed. SmartScreen may warn on first start ("More info" ->
"Run anyway"). If the zip came through a browser, verify the zip's SHA-256 against the one
printed by the build first, then unblock the files:
  Get-ChildItem -Recurse | Unblock-File

Install (PowerShell, as yourself, not as administrator)
  cd <this folder>
  powershell -ExecutionPolicy Bypass -File .\install.ps1

Browser extension
  After installing the Password Vault extension in Edge (or Chrome), copy its id from
  edge://extensions (32 letters a-p) and run:
    & "$env:LOCALAPPDATA\Programs\PasswordVault\pvault-nm-host.exe" --register <id>
  This registers the host per user (HKCU) for both Edge and Chrome. Undo with --unregister.

Where things live
  %LOCALAPPDATA%\Programs\PasswordVault   programs
  %LOCALAPPDATA%\PasswordVault            data, config.toml, run\ (runtime files), logs\

Things that differ from Linux
  - Copied passwords are marked so Windows keeps them out of clipboard history (Win+V) and
    cloud clipboard sync, and are cleared after 30 s if the clipboard still holds them.
  - Quick unlock (TPM + PIN) needs a PIN of at least 6 characters on Windows, and the
    quick-unlock record is deleted when you sign out of Windows.
  - Security keys: Windows' own dialog asks for the YubiKey PIN and touch; the app never
    sees the PIN. Every approval asks for PIN + touch (no touch-only approvals on Windows).
  - Printing the recovery kit: Windows has no RAM-only temporary folder, so the printable page
    is written to disk under %LOCALAPPDATA%\PasswordVault\run (readable only by you). Delete it
    with the button in the app as soon as it has printed.

Uninstall
  powershell -ExecutionPolicy Bypass -File "$env:LOCALAPPDATA\Programs\PasswordVault\uninstall.ps1"
