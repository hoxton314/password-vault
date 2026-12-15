//! Which extensions may use the host: `$XDG_CONFIG_HOME/pvault/native-messaging.toml`.
//!
//! ```toml
//! # The pinned ID of the Password Vault extension (Phase 4, TM-R45).
//! allowed_extension_ids = ["abcdefghijklmnopabcdefghijklmnop"]
//! ```
//!
//! The browser already refuses to start the host for an origin not in the manifest's
//! `allowed_origins` (exact `chrome-extension://<id>/` strings, no wildcards). The host checks the
//! origin the browser passes as its first argument against this list too, as defence in depth
//! only: **any same-uid process can start the host with any argument** (DC-6), so neither check
//! authenticates the extension. That is TM-R42's pairing (Phase 4). No file, or an empty list,
//! means no extension is allowed.

use std::path::{Path, PathBuf};

use serde::Deserialize;

/// File name next to `config.toml`.
pub const FILE_NAME: &str = "native-messaging.toml";

/// The host's settings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostConfig {
    /// Extension ids allowed to talk to the host.
    #[serde(default)]
    pub allowed_extension_ids: Vec<String>,
}

/// Config problems.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// Unreadable file.
    #[error("cannot read {path}: {source}")]
    Io {
        /// The file.
        path: PathBuf,
        /// The error.
        source: std::io::Error,
    },
    /// Bad TOML or an unknown key.
    #[error("{path}: {message}")]
    Parse {
        /// The file.
        path: PathBuf,
        /// What's wrong.
        message: String,
    },
    /// An entry isn't an extension id.
    #[error("{0:?} is not an extension id (32 letters a-p)")]
    BadId(String),
}

/// Whether `id` looks like a Chromium extension id: 32 characters `a`–`p`.
pub fn is_extension_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| (b'a'..=b'p').contains(&b))
}

/// The extension id in an origin as the browser passes it (`chrome-extension://<id>/`).
pub fn extension_id_from_origin(origin: &str) -> Option<&str> {
    let id = origin
        .strip_prefix("chrome-extension://")?
        .strip_suffix('/')?;
    is_extension_id(id).then_some(id)
}

impl HostConfig {
    /// Parses and validates.
    pub fn parse(text: &str, path: &Path) -> Result<Self, ConfigError> {
        let c: HostConfig = toml::from_str(text).map_err(|e| ConfigError::Parse {
            path: path.to_owned(),
            message: e.message().to_owned(),
        })?;
        for id in &c.allowed_extension_ids {
            if !is_extension_id(id) {
                return Err(ConfigError::BadId(id.clone()));
            }
        }
        Ok(c)
    }

    /// Loads `path`; a missing file is the empty config.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        match std::fs::read_to_string(path) {
            Ok(t) => Self::parse(&t, path),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(source) => Err(ConfigError::Io {
                path: path.to_owned(),
                source,
            }),
        }
    }

    /// Whether the browser-supplied `origin` is on the list.
    pub fn allows_origin(&self, origin: &str) -> bool {
        extension_id_from_origin(origin)
            .is_some_and(|id| self.allowed_extension_ids.iter().any(|a| a == id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "abcdefghijklmnopabcdefghijklmnop";

    #[test]
    fn origins() {
        assert_eq!(
            extension_id_from_origin(&format!("chrome-extension://{ID}/")),
            Some(ID)
        );
        for bad in [
            format!("chrome-extension://{ID}"),
            format!("chrome-extension://{ID}/x"),
            format!("https://{ID}/"),
            "chrome-extension://ABCDEFGHIJKLMNOPABCDEFGHIJKLMNOP/".to_owned(),
            "chrome-extension://qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq/".to_owned(),
            "chrome-extension://abc/".to_owned(),
            String::new(),
        ] {
            assert_eq!(extension_id_from_origin(&bad), None, "{bad}");
        }
    }

    #[test]
    fn parse_and_allow() {
        let p = Path::new("/x/native-messaging.toml");
        let c = HostConfig::parse(&format!("allowed_extension_ids = [\"{ID}\"]"), p).unwrap();
        assert!(c.allows_origin(&format!("chrome-extension://{ID}/")));
        assert!(!c.allows_origin("chrome-extension://bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/"));
        assert!(!HostConfig::default().allows_origin(&format!("chrome-extension://{ID}/")));
        assert!(matches!(
            HostConfig::parse("allowed_extension_ids = [\"nope\"]", p),
            Err(ConfigError::BadId(_))
        ));
        assert!(matches!(
            HostConfig::parse("other = 1", p),
            Err(ConfigError::Parse { .. })
        ));
    }

    #[test]
    fn missing_file_is_empty() {
        let d = tempfile::tempdir().unwrap();
        let c = HostConfig::load(&d.path().join(FILE_NAME)).unwrap();
        assert!(c.allowed_extension_ids.is_empty());
    }
}
