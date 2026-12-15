//! Client platforms and roles (api.md §4.16, D38): native apps manage, the extension fills, the web
//! viewer views. A call outside the caller's role → `403 native_app_required` (`details.role`).
//!
//! - Session routes: the role comes from the session's device ([`crate::auth::session::Authed`]
//!   checks it against a [`RoleSet`] before anything else of the endpoint runs).
//! - Routes without a session (sign-up, enrolment, recovery start): the role of the declared
//!   `device.platform` ([`require_platform`]).

use serde::{Deserialize, Serialize};

use crate::error::{ApiError, ApiResult};

/// `devices.platform` (data-model §5.2), also the `<platform>` of `Pvault-Client`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Platform {
    /// Linux desktop app / daemon (Phase 3).
    Linux,
    /// CLI (Phase 3).
    Cli,
    /// iOS / iPadOS (Phase 7).
    Ios,
    /// Android (Phase 8).
    Android,
    /// macOS (Phase 9).
    Macos,
    /// Windows (Phase 9).
    Windows,
    /// Browser extension (Phase 4).
    Extension,
    /// Web viewer (Phase 5).
    Web,
}

impl Platform {
    /// Every platform.
    pub const ALL: [Platform; 8] = [
        Self::Linux,
        Self::Cli,
        Self::Ios,
        Self::Android,
        Self::Macos,
        Self::Windows,
        Self::Extension,
        Self::Web,
    ];

    /// Stored / wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Cli => "cli",
            Self::Ios => "ios",
            Self::Android => "android",
            Self::Macos => "macos",
            Self::Windows => "windows",
            Self::Extension => "extension",
            Self::Web => "web",
        }
    }

    /// Parses the stored / wire string (exact, lower case).
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.as_str() == s)
    }

    /// The client role of this platform.
    pub const fn role(self) -> Role {
        match self {
            Self::Extension => Role::Extension,
            Self::Web => Role::Web,
            _ => Role::Native,
        }
    }
}

/// Client role (api.md §4.16).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    /// Native apps: everything.
    Native,
    /// The extension: fill, item writes, TOTP, passkeys.
    Extension,
    /// The web viewer: read and copy.
    Web,
}

impl Role {
    /// `details.role` of `native_app_required`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Extension => "extension",
            Self::Web => "web",
        }
    }

    const fn bit(self) -> u8 {
        match self {
            Self::Native => 1,
            Self::Extension => 2,
            Self::Web => 4,
        }
    }
}

/// A set of allowed roles (the Role column of api.md §8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Roles(u8);

impl Roles {
    /// N.
    pub const NATIVE: Roles = Roles(1);
    /// N E.
    pub const NATIVE_EXTENSION: Roles = Roles(1 | 2);
    /// N E V ("any").
    pub const ANY: Roles = Roles(1 | 2 | 4);

    /// Whether `role` is in the set.
    pub const fn contains(self, role: Role) -> bool {
        self.0 & role.bit() != 0
    }

    /// `Ok` if `role` is allowed, else `403 native_app_required` with `details.role`.
    pub fn check(self, role: Role) -> ApiResult<()> {
        if self.contains(role) {
            Ok(())
        } else {
            Err(ApiError::native_app_required(role.as_str()))
        }
    }
}

/// Type-level [`Roles`] for the [`Authed`](crate::auth::session::Authed) extractor.
pub trait RoleSet: Send + Sync + 'static {
    /// The allowed roles.
    const ALLOWED: Roles;
}

/// Any role (N E V).
#[derive(Debug)]
pub struct AnyRole;
impl RoleSet for AnyRole {
    const ALLOWED: Roles = Roles::ANY;
}

/// Native apps only (N).
#[derive(Debug)]
pub struct NativeOnly;
impl RoleSet for NativeOnly {
    const ALLOWED: Roles = Roles::NATIVE;
}

/// Native apps and the extension (N E).
#[derive(Debug)]
pub struct NativeOrExtension;
impl RoleSet for NativeOrExtension {
    const ALLOWED: Roles = Roles::NATIVE_EXTENSION;
}

/// For routes without a session: the declared `device.platform` (a string from the body) must parse
/// and its role be in `allowed`. Unknown platform → 400; wrong role → `403 native_app_required`.
pub fn require_platform(platform: &str, allowed: Roles) -> ApiResult<Platform> {
    let p = Platform::parse(platform).ok_or_else(ApiError::bad_request)?;
    allowed.check(p.role())?;
    Ok(p)
}
