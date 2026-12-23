//! Linux client plumbing shared by `pvault-daemon`, `pvault-cli` and `pvault-desktop`.
//!
//! No vault logic lives here: crypto, flows and the data model are in `pvault-core`. This crate
//! brings what core leaves to the platform:
//!
//! - [`paths`]: `$XDG_RUNTIME_DIR/pvault/`, `~/.local/share/pvault/`, `~/.config/pvault/config.toml`,
//!   created and checked safely.
//! - [`config`]: the client config file (server endpoint, D22 lock policy).
//! - [`transport`] (feature `transport`): [`pvault_core::client::Transport`] over HTTPS (hyper +
//!   rustls) and, for development only, over a local server's unix socket.
//! - [`ipc`] (feature `ipc`): the daemon protocol (versioned, length-prefixed CBOR frames), the
//!   connection handler the daemon uses and the async client the CLI and the desktop use.
//! - `tpm` (feature `tpm`): the TPM 2.0 `DeviceSignKP` and quick-unlock key (crypto §8.1, §8.3).
//! - `ctap` (feature `ctap`): CTAP2 to YubiKeys through libfido2 (ceremonies, D46 approval touches).
//! - `clipboard` (feature `clipboard`): `wl-copy --sensitive` from `/usr/bin` or `/bin` and the
//!   fingerprint-checked clear (CLI, picker, the daemon's tray-panel copies).
//! - [`rescue_copy`]: the PC's own encrypted copy of the vault (D119): its files and `age` recipients.
//! - [`localtime`]: the system's time zone, for times shown to the owner.
//! - [`desktop`]: the desktop window's app id, its single-instance lock and focusing it (Hyprland).

#![forbid(unsafe_code)]
#![deny(missing_docs)]

#[cfg(feature = "clipboard")]
pub mod clipboard;
pub mod config;
#[cfg(unix)]
pub mod desktop;
#[cfg(windows)]
#[path = "desktop_windows.rs"]
pub mod desktop;
pub mod localtime;
pub mod paths;
pub mod rescue_copy;

#[cfg(feature = "ipc")]
pub mod ipc;
#[cfg(feature = "ssh")]
pub mod ssh;
#[cfg(feature = "transport")]
pub mod transport;

#[cfg(feature = "ctap")]
pub mod ctap;
#[cfg(feature = "tpm")]
pub mod tpm;

/// The version of this build, sent in the IPC handshake and as `Pvault-Client: linux/<version>`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
