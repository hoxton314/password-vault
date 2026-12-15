//! D-Bus names, the `Secret` struct (spec §14.1) and the error names (spec §15).

use serde::{Deserialize, Serialize};
use zbus::{OwnedObjectPath, Type};
use zeroize::Zeroize;

/// The well-known bus name.
pub const BUS_NAME: &str = "org.freedesktop.secrets";
/// The service object.
pub const SERVICE_PATH: &str = "/org/freedesktop/secrets";
/// Our one collection (the Keyring vault). `login` is the name libsecret and seahorse treat as the
/// user's main keyring.
pub const COLLECTION_PATH: &str = "/org/freedesktop/secrets/collection/login";
/// The `default` alias path (spec §12).
pub const DEFAULT_ALIAS_PATH: &str = "/org/freedesktop/secrets/aliases/default";
/// Session paths start here.
pub const SESSION_PREFIX: &str = "/org/freedesktop/secrets/session/";
/// Prompt paths start here.
pub const PROMPT_PREFIX: &str = "/org/freedesktop/secrets/prompt/";
/// The "no object" path.
pub const NO_OBJECT: &str = "/";

/// Session algorithm without encryption (spec §7.2).
pub const ALGO_PLAIN: &str = "plain";
/// The DH session algorithm (spec §7.3), implemented in `dh.rs`.
pub const ALGO_DH: &str = "dh-ietf1024-sha256-aes128-cbc-pkcs7";

/// `Secret` (spec §14.1): `(oayays)`. The value is wiped when the struct drops; zbus's own message
/// buffers are not (a limit of any D-Bus transfer, spec §7).
#[derive(Serialize, Deserialize, Type, PartialEq, Eq)]
pub struct Secret {
    /// The session that encoded it.
    pub session: OwnedObjectPath,
    /// Algorithm parameters (empty for `plain`).
    pub parameters: Vec<u8>,
    /// The (possibly encoded) value.
    pub value: Vec<u8>,
    /// For example `text/plain`.
    pub content_type: String,
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Secret")
            .field("session", &self.session)
            .field("len", &self.value.len())
            .field("content_type", &self.content_type)
            .finish()
    }
}

/// Errors the service returns. One enum, so every method can return any of the spec's errors and
/// the standard D-Bus ones (`prefix` + per-variant `name` gives both families).
#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "org.freedesktop")]
pub enum SsError {
    /// A zbus error.
    #[zbus(error)]
    ZBus(zbus::Error),
    /// `org.freedesktop.Secret.Error.IsLocked`.
    #[zbus(name = "Secret.Error.IsLocked")]
    IsLocked(String),
    /// `org.freedesktop.Secret.Error.NoSession`.
    #[zbus(name = "Secret.Error.NoSession")]
    NoSession(String),
    /// `org.freedesktop.Secret.Error.NoSuchObject`.
    #[zbus(name = "Secret.Error.NoSuchObject")]
    NoSuchObject(String),
    /// `org.freedesktop.DBus.Error.NotSupported`.
    #[zbus(name = "DBus.Error.NotSupported")]
    NotSupported(String),
    /// `org.freedesktop.DBus.Error.AccessDenied`.
    #[zbus(name = "DBus.Error.AccessDenied")]
    AccessDenied(String),
    /// `org.freedesktop.DBus.Error.InvalidArgs`.
    #[zbus(name = "DBus.Error.InvalidArgs")]
    InvalidArgs(String),
    /// `org.freedesktop.DBus.Error.Failed`.
    #[zbus(name = "DBus.Error.Failed")]
    Failed(String),
}

impl From<super::store::StoreError> for SsError {
    fn from(e: super::store::StoreError) -> Self {
        use super::store::StoreError as E;
        match e {
            E::Locked => Self::IsLocked("the vault is locked".into()),
            E::NotFound => Self::NoSuchObject("no such item".into()),
            E::Invalid(what) => Self::InvalidArgs(format!("invalid {what}")),
            E::Failed(msg) => Self::Failed(msg),
            E::NotSupported(what) => Self::NotSupported(what.into()),
            e @ E::Unclaimed => Self::Failed(e.to_string()),
        }
    }
}
