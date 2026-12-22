//! Windows plumbing for the Password Vault client (Phase 9). **Every Win32 call and every `unsafe`
//! block of the Windows client lives in this crate**, behind small safe functions; `pvault-native`
//! (`#![forbid(unsafe_code)]`) and `pvault-winsvc` only call those.
//!
//! - [`sddl`]: the named pipe's name and security descriptor (pure, tested on Linux).
//! - [`paths`]: `%LOCALAPPDATA%\PasswordVault\…`, the Windows layout of `pvault_native::paths`.
//! - `known_folder` (Windows): `Program Files` and the Windows folder, asked from the system.
//! - [`boot`]: the 16-byte `boot_id` of crypto §8.3 (boot counter + logon session).
//! - [`net`]: the Tailscale adapter's tailnet addresses (the HTTPS transport binds to them).
//! - [`ncrypt`]: TPM device keys and quick unlock through the Platform Crypto Provider (crypto
//!   §8.1, §8.3); its formats and HRESULT mapping are pure, the NCrypt calls Windows only.
//! - `dpapi` (Windows): `CryptProtectData`, **unused** and to stay so for keys: DPAPI must never
//!   wrap `KEK` or a key at rest in place of the TPM (D3, crypto §8.3: a software-wrapped `KEK` is
//!   not allowed; same-user code can call `CryptUnprotectData`). Kept for non-key data only.
//! - `pipe` (Windows): the daemon's named-pipe listener and the client's connect, each checking the
//!   other end's token: user SID (the analog of Linux's `SO_PEERCRED` uid check), integrity level,
//!   AppContainer / restricted flags; the client also checks the server's image path.
//! - [`peer`]: those checks and the local pipe-name rule (pure, tested on Linux).
//! - `token` (Windows): token user SID and logon session of a process.
//! - `harden` (Windows): process mitigations and crash-dump suppression (TM-R19 analog).
//! - [`private_file`]: user-only files (protected DACL) and opening a file with its default program.
//! - `clipboard` (Windows): copies kept out of clipboard history, cloud sync and monitors (D22).
//! - `window` (Windows): bring the running desktop window to the front (single instance).
//! - `console` (Windows): `CONIN$`/`CONOUT$` prompts with echo off, the computer name.
//! - `registry` (Windows): `HKCU` writes (native-messaging host registration).
//! - [`webauthn`]: security-key ceremonies through `webauthn.dll` (api.md §4.5, D52, crypto §8.4):
//!   the request/response logic is pure (tested on Linux), the `webauthn.dll` calls are Windows only.
//! - [`session`]: session / power / end-session notification codes → [`session::SessionEvent`]
//!   (pure); `session_window` (Windows): the hidden session window that delivers them, plus the tray icon.
//! - [`tray`]: the tray icon's tooltip, menu and pixel formats (pure, design board 18); `icon`
//!   (Windows): an `HICON` from the key mark's pixels, and the sizes Windows asks for.
//! - [`autostart`]: the HKCU `Run` value that starts `pvault-winsvc` at logon.
//! - [`stop`]: the per-user named event behind `pvault-winsvc --stop`.
//! - `parent_console` (Windows): attach to the parent's console for CLI output of a GUI-subsystem exe.
//! - `boot_clock_ms` (Windows): a monotonic clock that counts suspend (the daemon's idle timer).
//!
//! On other targets only the pure parts compile, so the Linux workspace gates run their tests.

#![deny(unsafe_op_in_unsafe_fn)]
#![deny(missing_docs)]
#![cfg_attr(not(windows), forbid(unsafe_code))]

pub mod autostart;
pub mod boot;
pub mod ncrypt;
pub mod net;
pub mod paths;
pub mod peer;
pub mod private_file;
pub mod sddl;
pub mod webauthn;

#[cfg(windows)]
pub mod clipboard;
#[cfg(windows)]
pub mod console;
#[cfg(windows)]
pub mod dpapi;
pub mod session;
pub mod stop;
pub mod tray;

#[cfg(windows)]
pub mod harden;
#[cfg(windows)]
pub mod icon;
#[cfg(windows)]
pub mod known_folder;
#[cfg(windows)]
pub mod parent_console;
#[cfg(windows)]
pub mod pipe;
#[cfg(windows)]
pub mod registry;
#[cfg(windows)]
pub mod session_window;
#[cfg(windows)]
pub mod token;
#[cfg(windows)]
pub mod window;

#[cfg(windows)]
mod wide;

/// Milliseconds since boot, **including** time spent asleep or hibernated (`QueryInterruptTime`,
/// 100 ns units). The analog of Linux's `CLOCK_BOOTTIME`: the daemon's idle and master-password-age
/// timers must keep running across a suspend.
#[cfg(windows)]
pub fn boot_clock_ms() -> u64 {
    let mut t = 0u64;
    // SAFETY: `t` is a valid, writable u64 for the duration of the call.
    unsafe { windows_sys::Win32::System::WindowsProgramming::QueryInterruptTime(&mut t) };
    t / 10_000
}
