//! The account's UI theme (data-model §2.9 `vault_settings.theme`). The apps keep the last synced
//! value as a non-secret local preference for screens before an unlock and read it back through
//! [`theme_from_cache`], which treats it as untrusted input.

use pvault_core::theme::Theme;

use crate::client::VaultClient;
use crate::error::Result;

/// A built-in theme.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ThemeId {
    /// System C v2 graphite (the default).
    Graphite,
    /// System C v2 Signal (blue ground, orange action).
    Signal,
    /// System C v2 Kreatura (plum ground, cream action).
    Kreatura,
}

impl From<Theme> for ThemeId {
    fn from(t: Theme) -> Self {
        match t {
            Theme::Graphite => Self::Graphite,
            Theme::Signal => Self::Signal,
            Theme::Kreatura => Self::Kreatura,
        }
    }
}

impl From<ThemeId> for Theme {
    fn from(t: ThemeId) -> Self {
        match t {
            ThemeId::Graphite => Self::Graphite,
            ThemeId::Signal => Self::Signal,
            ThemeId::Kreatura => Self::Kreatura,
        }
    }
}

/// Parses a cached or stored theme value: anything but an exact known id (including `None`) is the
/// default, [`ThemeId::Graphite`].
#[uniffi::export]
pub fn theme_from_cache(value: Option<String>) -> ThemeId {
    Theme::parse(value.as_deref()).into()
}

/// The value to cache for `theme` (`"graphite"` / `"signal"` / `"kreatura"`).
#[uniffi::export]
pub fn theme_cache_value(theme: ThemeId) -> String {
    Theme::from(theme).as_str().to_owned()
}

#[uniffi::export]
impl VaultClient {
    /// The account's theme from the synced vault (default when unset or unknown).
    pub async fn theme(&self) -> Result<ThemeId> {
        self.op(|g| async move { Ok(g.client.theme()?.into()) })
            .await
    }

    /// Sets the account's theme (an ordinary commit, online only). `true` when it changed (persist
    /// the device state as after any commit), `false` when it already was `theme`.
    pub async fn set_theme(&self, theme: ThemeId) -> Result<bool> {
        self.op(move |mut g| async move { Ok(g.client.set_theme(theme.into()).await?.is_some()) })
            .await
    }
}
