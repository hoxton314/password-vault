//! `pvault-winsvc`: the Windows session owner (Phase 9).
//!
//! ```text
//! pvault-winsvc                 run (normally started at logon)
//! pvault-winsvc --install       start at logon (HKCU Run value; no admin)
//! pvault-winsvc --uninstall     don't start at logon any more
//! pvault-winsvc --stop          ask the running instance (this user, this session) to stop
//! pvault-winsvc --version
//! ```
//!
//! A **per-user process started at logon** (HKCU `Run` key), not a Windows service: session 0 can't
//! show the WebAuthn dialog. The Windows counterpart of `pvault-daemon`'s `main.rs`, over the same
//! library (`pvault_daemon::{session, daemon, backend}`), without the Linux-only front doors
//! (Secret Service, ssh-agent, hotkey fill, prompt overlay); logind, the tray and the unlock nudge
//! have the Windows counterparts listed below.
//!
//! - **Single instance**: the named pipe's first instance (`FILE_FLAG_FIRST_PIPE_INSTANCE`, see
//!   `pvault_win::pipe`); a second start finds the pipe taken, checks its server like a client
//!   would, and exits 1 if it is a genuine `pvault-winsvc`. If it isn't (a squatter), it logs a
//!   SECURITY error, shows a warning notification (when the tray is on) and exits 3.
//! - **IPC**: `\\.\pipe\pvault-<SID>-daemon`, DACL = the user only, remote clients rejected, every
//!   client's token checked (this user, not sandboxed: `pvault_win::peer`); then the same protocol
//!   as Linux (`pvault_native::ipc`).
//! - **Browser pairing** (D103): `pvault_daemon::nm`, the same as on Linux (D65), for the extension
//!   behind `pvault-nm-host`; no Paste, rotation or passkeys.
//! - **Hardening** first thing (`pvault_win::harden`: mitigations, no crash dumps).
//! - **Logs**: `%LOCALAPPDATA%\PasswordVault\logs\pvault-winsvc.log` (the previous run's kept as
//!   `.log.1` when it grew past 4 MiB) and stderr; never secrets. `PVAULT_LOG` sets the filter.
//! - **Locks** on screen lock, session disconnect, suspend, logoff and end of session (TM-R47, D22;
//!   `events.rs`, `pvault_win::session_window`), and on every exit path.
//!   Logoff and end of session also delete the quick-unlock record and its TPM key (crypto §8.3);
//!   a plain stop / restart keeps them. Exits on end of session, on
//!   the tray's Quit and on `--stop` (a per-user named event, `pvault_win::stop`).
//! - **Opens the vault window** (`pvault-desktop.exe` next to it) when an app waits for the locked
//!   vault or an approval has no UI (`launch.rs`). A tray icon (the key mark in the session's
//!   state, as on Linux; `tray.rs`) offers the status line, Open / Lock now / Quit
//!   (`PVAULT_TRAY=off` hides it).
//! - **Start with Windows** for the window's settings: the daemon's `GetAutostart` /
//!   `SetAutostart` (owner connection only) over the same `Run` value as `--install`
//!   (`autostart.rs`).
//! - Device keys and quick unlock: the TPM through the Platform Crypto Provider when there is a
//!   TPM 2.0 (`parts`), else the software Ed25519 key and the master password only. Security keys
//!   through `webauthn.dll` (`keys`); Windows' own dialog asks the PIN.
//!
//! Built as a GUI-subsystem program so a logon start opens no console window.

#![cfg_attr(windows, windows_subsystem = "windows")]
#![forbid(unsafe_code)]

#[cfg_attr(not(windows), allow(dead_code))]
mod autostart;
#[cfg_attr(not(windows), allow(dead_code))]
mod events;
#[cfg(windows)]
mod keys;
#[cfg_attr(not(windows), allow(dead_code))]
mod launch;
#[cfg(windows)]
mod parts;
#[cfg(windows)]
mod tray;
#[cfg(windows)]
mod win;

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    win::main()
}

#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    eprintln!("pvault-winsvc is Windows only");
    std::process::ExitCode::from(2)
}
