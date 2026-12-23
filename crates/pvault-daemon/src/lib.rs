//! `pvault-daemon` as a library: the binary in `main.rs` wires these together; the feature agents
//! (core client, Secret Service, ssh-agent, CTAP, TPM) extend them.
//!
//! - [`session`]: the session state machine and the D22 lock policy (TM-R19).
//! - [`backend`]: the real [`daemon::Backend`] on core's client flows (device state, unlock,
//!   sign-up, enrolment, items, account operations).
//! - [`daemon`]: request handling, prompts, and the [`daemon::Backend`] hooks for core's flows.
//! - [`logind`]: screen-lock and suspend locking over the system bus (TM-R47).
//! - [`listen`]: the IPC socket, single instance, accept loop.
//! - [`secret_service`]: `org.freedesktop.secrets` over the Keyring vault (D8) and the
//!   gnome-keyring import.
//! - [`ssh_agent`]: the ssh-agent serving the vault's ssh keys (D11, TM-R22).
//! - [`bridge`]: the session behind the Secret Service and the ssh-agent (lock state, items,
//!   D46 approvals), and their start-up.
//! - [`fill`]: hotkey "fill the app that asks" (Hyprland + Wayland virtual keyboard).
//! - [`overlay`]: starts the prompt overlay (`pvault-picker --prompt-overlay`) for approvals.
//! - [`panel`]: the tray's quick-use panel (`pvault-picker --tray-panel`) on a left click.
//! - [`tray`]: the StatusNotifierItem tray icon and menu (docs/linux-tray.md).
//! - [`nudge`]: opens the window and notifies when an app waits for the locked vault (the
//!   fallback when the prompt window can't open).
//! - [`age`]: runs the `age` program for this computer's rescue copy (D119).
//! - [`rescue_notice`]: says when this computer's rescue copy (D119) is no longer kept up to date.
//! - [`unlock_prompt`]: D61, the unlock asked in the prompt window when an app waits for the
//!   locked vault.
//! - [`session_env`]: the graphical session's variables, read from the user manager at each GUI
//!   start (the daemon may start before the session exists).
//! - [`keyring_keep`]: D63, the Keyring kept open until reboot and the remembered apps.
//! - [`nm`]: D65, the browser extension paired with the daemon (native-messaging protocol
//!   v2); D103: on Windows too.
//! - [`nm_hook`]: where [`nm`] plugs into the daemon.
//! - `paste`: D72, the paste service (socket, list, notifications, auto-copy, clipboard sync);
//!   Linux only.
//! - [`paste_hook`]: where `paste` plugs into the daemon.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod age;
#[cfg(unix)]
pub mod app_icons;
pub mod backend;
#[cfg(unix)]
pub mod bridge;
/// Windows (Phase 9): only the daemon-wide approval gate; the Secret Service and ssh-agent bridges
/// are Linux only.
#[cfg(not(unix))]
#[path = "bridge_portable.rs"]
pub mod bridge;
#[cfg(unix)]
pub mod child_exe;
pub mod daemon;
#[cfg(unix)]
pub mod fill;
#[cfg(target_os = "linux")]
pub mod fprintd;
#[cfg(unix)]
pub mod keyring_keep;
/// Windows (Phase 9): D63 with nothing behind it (no Keyring); same API as on Linux.
#[cfg(not(unix))]
#[path = "keyring_keep_portable.rs"]
pub mod keyring_keep;
#[cfg(unix)]
pub mod listen;
pub mod live_policy;
#[cfg(unix)]
pub mod logind;
pub mod nm;
pub mod nm_hook;
#[cfg(unix)]
pub mod notify;
#[cfg(unix)]
pub mod nudge;
#[cfg(unix)]
pub mod overlay;
#[cfg(unix)]
pub mod panel;
#[cfg(unix)]
pub mod paste;
pub mod paste_hook;
pub mod rescue_notice;
#[cfg(unix)]
pub mod secret_service;
pub mod session;
#[cfg(unix)]
pub mod session_env;
#[cfg(unix)]
pub mod ssh_agent;
#[cfg(unix)]
pub mod sync_notice;
pub mod theme_cache;
#[cfg(unix)]
pub mod tray;
#[cfg(unix)]
pub mod window;
/// Windows (Phase 9): only the server-reachability tracker of the Linux tray (`daemon.rs` shows
/// it in the status); the tray itself is `pvault-winsvc`'s.
#[cfg(not(unix))]
pub mod tray {
    #[path = "icons.rs"]
    pub mod icons;
    /// The tray's state model and icon pixels, shared with the Windows tray (design board 18).
    #[path = "model.rs"]
    pub mod model;
    #[path = "reach.rs"]
    pub mod reach;
}
pub mod unlock_prompt;
