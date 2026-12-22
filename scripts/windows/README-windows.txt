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
  Then pair the browser with the app:
    1. Open Password Vault and unlock it. Keep the window open: the prompts show in it.
    2. In the extension's setup page choose pairing with the desktop app. It shows a 6-character
       code.
    3. Type that code into the Password Vault window and approve with your security key
       (Windows asks for its PIN and a touch).
    4. The window shows a second code. Type it into the setup page.
  If no window was open, the pairing is refused and Password Vault opens: unlock it and start
  the pairing again. Paired browsers are listed in Settings, "Paired browsers"; remove them there.

Where things live
  %LOCALAPPDATA%\Programs\PasswordVault   programs
  %LOCALAPPDATA%\PasswordVault            data, config.toml, run\ (runtime files), logs\

When the server is away
  This PC can keep one encrypted copy of your items, at most an hour behind your changes, that a
  YubiKey opens together with your master password:
    pvault.exe rescue-copy on --yubikey yubikey-identity.txt     turn it on
    pvault.exe rescue                                            open it, read-only
  It needs age.exe and age-plugin-yubikey.exe in C:\Program Files\age (copied there as
  administrator, not moved). The steps are in docs/SELF-HOSTING.md, section 9.

Things that differ from Linux
  - Copied passwords are marked so Windows keeps them out of clipboard history (Win+V) and
    cloud clipboard sync, and are cleared after 30 s if the clipboard still holds them.
  - Quick unlock (TPM + PIN) needs a PIN of at least 6 characters on Windows, and the
    quick-unlock record is deleted when you sign out of Windows.
  - Security keys: Windows' own dialog asks for the YubiKey PIN and touch; the app never
    sees the PIN. Every approval asks for PIN + touch (no touch-only approvals on Windows).
  - In a paired browser extension Paste and password rotation don't work. Filling a card or an ID
    number, and using a passkey, ask for the master password, not the quick-unlock PIN.
  - Printing the recovery kit: Windows has no RAM-only temporary folder, so the printable page
    is written to disk under %LOCALAPPDATA%\PasswordVault\run (readable only by you). Delete it
    with the button in the app as soon as it has printed.

Uninstall
  powershell -ExecutionPolicy Bypass -File "$env:LOCALAPPDATA\Programs\PasswordVault\uninstall.ps1"
