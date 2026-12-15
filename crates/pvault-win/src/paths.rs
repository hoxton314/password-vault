//! The Windows client's directories: everything under `%LOCALAPPDATA%\PasswordVault\`.
//!
//! | What | Path |
//! |---|---|
//! | Base | `%LOCALAPPDATA%\PasswordVault\` |
//! | Data (device state, store) | `…\data\` |
//! | Runtime (quick-unlock record, desktop lock) | `…\run\` |
//! | Logs (`pvault-winsvc`, no secrets) | `…\logs\` |
//! | Config | `…\config.toml` |
//!
//! Linux keeps the runtime dir on a tmpfs that disappears at logout and reboot. Windows has no
//! per-session tmpfs, so `run\` is an ordinary directory; a quick-unlock record left there is bound
//! to the boot and logon session through [`crate::boot`] (a stale one fails its `boot_id` check and
//! is deleted). `%LOCALAPPDATA%` is per user and not roaming; its inherited ACL grants the user,
//! SYSTEM and Administrators.
//!
//! Built from strings with `\` separators, so the logic (and its tests) is the same on Linux.

use std::ffi::OsString;
use std::path::PathBuf;

/// The directory name under `%LOCALAPPDATA%`.
pub const APP_DIR: &str = "PasswordVault";

/// The Windows client's paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WinPaths {
    /// `%LOCALAPPDATA%\PasswordVault`.
    pub base_dir: PathBuf,
    /// `…\data`.
    pub data_dir: PathBuf,
    /// `…\run`.
    pub runtime_dir: PathBuf,
    /// `…\logs`.
    pub log_dir: PathBuf,
    /// `…\config.toml`.
    pub config_file: PathBuf,
}

/// Whether `s` is an absolute Windows path: `X:\…` or a UNC / device path `\\…`.
pub fn is_absolute_windows(s: &str) -> bool {
    let b = s.as_bytes();
    (b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/'))
        || s.starts_with(r"\\")
}

impl WinPaths {
    /// From the process environment (`LOCALAPPDATA`); `None` if it is missing or not absolute.
    pub fn from_env() -> Option<Self> {
        Self::from_vars(|k| std::env::var_os(k))
    }

    /// From a variable lookup (tests pass their own).
    pub fn from_vars(get: impl Fn(&str) -> Option<OsString>) -> Option<Self> {
        let local = get("LOCALAPPDATA")?.into_string().ok()?;
        if !is_absolute_windows(&local) {
            return None;
        }
        let base = format!("{}\\{APP_DIR}", local.trim_end_matches(['\\', '/']));
        let sub = |name: &str| PathBuf::from(format!("{base}\\{name}"));
        Some(Self {
            data_dir: sub("data"),
            runtime_dir: sub("run"),
            log_dir: sub("logs"),
            config_file: sub("config.toml"),
            base_dir: PathBuf::from(base),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout() {
        let p = WinPaths::from_vars(|k| {
            (k == "LOCALAPPDATA").then(|| OsString::from(r"C:\Users\test\AppData\Local\"))
        })
        .unwrap();
        assert_eq!(
            p.base_dir,
            PathBuf::from(r"C:\Users\test\AppData\Local\PasswordVault")
        );
        assert_eq!(
            p.data_dir,
            PathBuf::from(r"C:\Users\test\AppData\Local\PasswordVault\data")
        );
        assert_eq!(
            p.runtime_dir,
            PathBuf::from(r"C:\Users\test\AppData\Local\PasswordVault\run")
        );
        assert_eq!(
            p.config_file,
            PathBuf::from(r"C:\Users\test\AppData\Local\PasswordVault\config.toml")
        );
    }

    #[test]
    fn relative_or_missing_refused() {
        assert!(WinPaths::from_vars(|_| None).is_none());
        assert!(WinPaths::from_vars(|_| Some(OsString::from(r"AppData\Local"))).is_none());
        assert!(WinPaths::from_vars(|_| Some(OsString::from("C:rel"))).is_none());
        assert!(is_absolute_windows(r"\\?\C:\x"));
    }
}
