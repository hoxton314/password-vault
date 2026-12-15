//! The one error type of the bindings. Every variant carries a stable snake_case `code` (the core's
//! or the server's code, api.md §1.7, or one of this crate's below) and an English `detail` for logs.
//! Neither ever contains a secret value; apps show their own text per `code`.

use pvault_core::client::{Error as ClientError, TransportError};
use pvault_native::ipc::{ErrorCode, IpcError};

/// Everything an FFI call can fail with. Match on the variant for the UI's reaction, on `code` for
/// the exact reason.
#[derive(Debug, Clone, PartialEq, thiserror::Error, uniffi::Error)]
pub enum PvaultError {
    /// No answer from the server: offline, timeout, broken connection (`transport_connect`,
    /// `transport_timeout`, `transport_io`, `transport_too_large`), or the request was refused
    /// before sending because the app's `RouteCheck` said the Tailscale VPN is not active
    /// (`tailscale_not_connected`: "Tailscale isn't connected", api.md §2 check (3)).
    #[error("{code}: {detail}")]
    Network {
        /// Stable code.
        code: String,
        /// Log text (English, no secrets). Not named `message`: that clashes with
        /// `Throwable.message` in Kotlin.
        detail: String,
    },
    /// The server answered with an API error (api.md §1.7): `invalid_credentials`, `mp_required`,
    /// `stepup_required`, `manifest_conflict`, `rate_limited`, `signup_closed`, …
    #[error("server answered {status} {code}")]
    Server {
        /// The server's code (`api_error` for a code this build doesn't know).
        code: String,
        /// HTTP status.
        status: u16,
        /// `details.reason`, when the code has one (`mp_required`: `mp_age`, `restart`, …).
        reason: Option<String>,
        /// Seconds to wait (`429`).
        retry_after_s: Option<u64>,
        /// Log text.
        detail: String,
    },
    /// The operation needs an unlocked vault (`locked`), a session (`not_signed_in`) or the master
    /// password of this unlock (`mp_entry_required`: a quick unlock holds no `AuthKey`), or a D24
    /// re-auth proof for a sensitive item (`reauth_required`; `no_challenge`, `challenge_expired`
    /// from the proof calls), or a passkey proof the RP requires (`uv_required`).
    #[error("{code}: {detail}")]
    Locked {
        /// Stable code.
        code: String,
        /// Log text.
        detail: String,
    },
    /// The master password (or a recovery kit, a PIN) was wrong: `wrong_master_password`,
    /// `kit_self_test_failed`, `kit_mismatch`.
    #[error("{code}: {detail}")]
    WrongCredentials {
        /// Stable code.
        code: String,
        /// Log text.
        detail: String,
    },
    /// The device key or the local-unlock key failed in the platform: `key_cancelled` (the user
    /// dismissed the biometric prompt), `key_invalidated` (biometrics changed: the key is gone, enrol
    /// again or use the master password), `key_not_authenticated` (authenticate again and retry;
    /// never delete anything for it), `key_failed`, `device_key_mismatch`, `bad_signature`,
    /// `bad_public_key`, `gate_key_missing` / `gate_key_mismatch` (D24 sensitive-gate key).
    #[error("{code}: {detail}")]
    DeviceKey {
        /// Stable code.
        code: String,
        /// Log text.
        detail: String,
    },
    /// A WebAuthn ceremony problem on the client side: `registration_mismatch` (another key answered
    /// the registration: stop, api.md §4.5), `bad_credential_json`, `not_enough_keys`.
    #[error("{code}: {detail}")]
    Ceremony {
        /// Stable code.
        code: String,
        /// Log text.
        detail: String,
    },
    /// The stored quick-unlock record can't be used (`stale_boot_id`, `expired`, `decrypt_failed`,
    /// `malformed`, `no_quick_unlock`): delete it and ask for the master password.
    #[error("{code}: {detail}")]
    QuickUnlock {
        /// Stable code.
        code: String,
        /// Log text.
        detail: String,
    },
    /// The core refused what the server sent (manifest verification, a rollback or fork suspicion,
    /// decryption, a recovery claim that doesn't verify): `rollback`, `fork_suspect`,
    /// `claim_invalid`, `decrypt_failed`, `protocol`, …
    #[error("{code}: {detail}")]
    Verification {
        /// Stable code.
        code: String,
        /// Log text.
        detail: String,
    },
    /// The item changed underneath an edit, or a commit kept conflicting: `conflict`,
    /// `conflict_retries_exhausted`, `read_only_item`.
    #[error("{code}: {detail}")]
    Conflict {
        /// Stable code.
        code: String,
        /// Log text.
        detail: String,
    },
    /// The app passed something invalid: `bad_request`, `not_found`, `weak_master_password`,
    /// `bad_id`, `unsupported`, … (`detail` says what). Refused passkey requests too:
    /// `passkey_excluded` (WebAuthn `InvalidStateError`), `passkey_no_credential`,
    /// `passkey_unsupported_algorithm`, `passkey_inconsistent`, `passkey_bad_options`,
    /// `not_a_login`, `not_writable`, `vault_choice_required`, `no_writable_vault`.
    #[error("{code}: {detail}")]
    InvalidInput {
        /// Stable code.
        code: String,
        /// Log text.
        detail: String,
    },
    /// A bug or an unexpected state (`internal`).
    #[error("{code}: {detail}")]
    Internal {
        /// Stable code.
        code: String,
        /// Log text.
        detail: String,
    },
}

/// `Result` with [`PvaultError`].
pub type Result<T, E = PvaultError> = core::result::Result<T, E>;

impl PvaultError {
    /// The stable code of any variant.
    pub fn code(&self) -> &str {
        match self {
            Self::Network { code, .. }
            | Self::Server { code, .. }
            | Self::Locked { code, .. }
            | Self::WrongCredentials { code, .. }
            | Self::DeviceKey { code, .. }
            | Self::Ceremony { code, .. }
            | Self::QuickUnlock { code, .. }
            | Self::Verification { code, .. }
            | Self::Conflict { code, .. }
            | Self::InvalidInput { code, .. }
            | Self::Internal { code, .. } => code,
        }
    }

    pub(crate) fn invalid(code: &str, message: impl Into<String>) -> Self {
        Self::InvalidInput {
            code: code.to_owned(),
            detail: message.into(),
        }
    }

    pub(crate) fn bad(message: impl Into<String>) -> Self {
        Self::invalid("bad_request", message)
    }

    pub(crate) fn internal(message: impl Into<String>) -> Self {
        Self::Internal {
            code: "internal".to_owned(),
            detail: message.into(),
        }
    }

    pub(crate) fn locked(code: &str, message: impl Into<String>) -> Self {
        Self::Locked {
            code: code.to_owned(),
            detail: message.into(),
        }
    }

    pub(crate) fn quick(code: &str, message: impl Into<String>) -> Self {
        Self::QuickUnlock {
            code: code.to_owned(),
            detail: message.into(),
        }
    }

    pub(crate) fn key(code: &str, message: impl Into<String>) -> Self {
        Self::DeviceKey {
            code: code.to_owned(),
            detail: message.into(),
        }
    }

    pub(crate) fn wrong(code: &str, message: impl Into<String>) -> Self {
        Self::WrongCredentials {
            code: code.to_owned(),
            detail: message.into(),
        }
    }

    pub(crate) fn ceremony(code: &str, message: impl Into<String>) -> Self {
        Self::Ceremony {
            code: code.to_owned(),
            detail: message.into(),
        }
    }
}

/// Prefix of a [`ClientError::Signer`] message that carries a [`crate::KeyError`] code
/// (`signer::ForeignSigner` writes it, [`From<ClientError>`] reads it back).
pub(crate) const SIGNER_CODE_PREFIX: &str = "pvault-ffi:";

impl From<ClientError> for PvaultError {
    fn from(e: ClientError) -> Self {
        let message = e.to_string();
        if let ClientError::Core(c) = &e
            && let pvault_core::Error::Passkey(p) = c.as_ref()
        {
            return passkey(*p, message);
        }
        // An item icon refused (data-model §17): `InvalidInput` with its `icon_*` code.
        if let ClientError::Core(c) = &e
            && let pvault_core::Error::Icon(i) = c.as_ref()
        {
            return Self::invalid(i.code(), message);
        }
        match &e {
            ClientError::Transport(TransportError::Connect(m))
                if m.starts_with(crate::transport::ROUTE_CHECK_PREFIX) =>
            {
                Self::Network {
                    code: crate::transport::TAILSCALE_NOT_CONNECTED.to_owned(),
                    detail: "Tailscale isn't connected".to_owned(),
                }
            }
            ClientError::Transport(t) => Self::Network {
                code: e.code().to_owned(),
                detail: match t {
                    TransportError::Timeout => "the server did not answer in time".to_owned(),
                    _ => message,
                },
            },
            ClientError::Api(a) => Self::Server {
                code: a.static_code().to_owned(),
                status: a.status,
                reason: a.reason().map(str::to_owned),
                retry_after_s: a.retry_after_s,
                detail: message,
            },
            ClientError::NotSignedIn
            | ClientError::Locked
            | ClientError::MasterPasswordRequired => Self::locked(e.code(), message),
            ClientError::Signer(s) => match s
                .strip_prefix(SIGNER_CODE_PREFIX)
                .and_then(|r| r.split_once(' '))
            {
                Some((code, msg)) => Self::key(code, msg),
                None => Self::key("key_failed", s.clone()),
            },
            ClientError::RegistrationMismatch => Self::ceremony(e.code(), message),
            // An answer lost and the device list unreadable: a network condition, not a failed
            // verification (that would lock); keep both keys and ask again.
            ClientError::DeviceKeySwapUnknown => Self::Network {
                code: e.code().to_owned(),
                detail: message,
            },
            ClientError::KitSelfTest => Self::wrong(e.code(), message),
            ClientError::ConflictRetriesExhausted
            | ClientError::ReadOnlyItem
            | ClientError::HibpDecoyKeyElsewhere => Self::Conflict {
                code: e.code().to_owned(),
                detail: message,
            },
            ClientError::UnknownVault | ClientError::UnknownItem => {
                Self::invalid("not_found", message)
            }
            // The personal vault can't be picked: the owner's choice, not a verification failure.
            ClientError::NoOwnedVault | ClientError::VaultChoiceRequired => {
                Self::invalid(e.code(), message)
            }
            _ => Self::Verification {
                code: e.code().to_owned(),
                detail: message,
            },
        }
    }
}

/// A refused passkey request (`pvault_core::passkey::PasskeyError`): `reauth_required` is `Locked`
/// (as for every D24 refusal), an RNG failure `Internal`, everything else `InvalidInput` with the
/// core's stable code (`passkey_excluded`, `passkey_no_credential`, `passkey_inconsistent`,
/// `passkey_unsupported_algorithm`, `passkey_bad_options`, `passkey_bad_key`, `passkey_ambiguous`,
/// `not_a_login`, `not_writable`, `no_writable_vault`, `vault_choice_required`, …).
fn passkey(p: pvault_core::passkey::PasskeyError, message: String) -> PvaultError {
    use pvault_core::passkey::PasskeyError as P;
    match p {
        P::ReauthRequired => PvaultError::locked(p.code(), message),
        P::Rng => PvaultError::Internal {
            code: p.code().to_owned(),
            detail: message,
        },
        _ => PvaultError::invalid(p.code(), message),
    }
}

/// The copied item mapping (`items::model`) speaks the daemon's IPC errors.
impl From<IpcError> for PvaultError {
    fn from(e: IpcError) -> Self {
        let message = e.message;
        match e.code {
            ErrorCode::NotFound => Self::invalid("not_found", message),
            ErrorCode::NotImplemented | ErrorCode::Unsupported => {
                Self::invalid("unsupported", message)
            }
            ErrorCode::Conflict => Self::Conflict {
                code: "conflict".to_owned(),
                detail: message,
            },
            ErrorCode::Locked => Self::locked("locked", message),
            ErrorCode::MasterPasswordRequired => Self::locked("mp_entry_required", message),
            ErrorCode::WrongCredentials => Self::wrong("wrong_credentials", message),
            ErrorCode::Internal => Self::internal(message),
            _ => Self::bad(message),
        }
    }
}

macro_rules! from_core {
    ($($t:ty),+ $(,)?) => {
        $(impl From<$t> for PvaultError {
            fn from(e: $t) -> Self {
                ClientError::from(pvault_core::Error::from(e)).into()
            }
        })+
    };
}

from_core!(
    pvault_core::encoding::EncodingError,
    pvault_core::kdf::KdfError,
    pvault_core::device::DeviceError,
    pvault_core::model::ModelError,
    pvault_core::manifest::ManifestError,
);

#[cfg(test)]
mod tests {
    use super::*;
    use pvault_core::client::ApiError;

    #[test]
    fn codes_survive_the_mapping() {
        let e = PvaultError::from(ClientError::from(ApiError {
            status: 401,
            code: "mp_required".into(),
            message: String::new(),
            retry_after_s: None,
            details: serde_json::json!({ "reason": "restart" }),
        }));
        assert_eq!(e.code(), "mp_required");
        assert!(
            matches!(e, PvaultError::Server { status: 401, reason: Some(ref r), .. } if r == "restart")
        );
        assert_eq!(PvaultError::from(ClientError::Locked).code(), "locked");
        assert_eq!(
            PvaultError::from(ClientError::Transport(TransportError::Timeout)).code(),
            "transport_timeout"
        );
        let e = PvaultError::from(ClientError::Signer(format!(
            "{SIGNER_CODE_PREFIX}key_cancelled the user cancelled"
        )));
        assert_eq!(e, PvaultError::key("key_cancelled", "the user cancelled"));
        assert_eq!(
            PvaultError::from(pvault_core::manifest::ManifestError::Rollback).code(),
            "rollback"
        );
        // No personal vault to pick (theme, HIBP): input for the owner, never a verification
        // failure (which locks the app).
        for (e, code) in [
            (ClientError::VaultChoiceRequired, "vault_choice_required"),
            (ClientError::NoOwnedVault, "no_owned_vault"),
        ] {
            let e = PvaultError::from(e);
            assert!(matches!(e, PvaultError::InvalidInput { .. }));
            assert_eq!(e.code(), code);
        }
    }
}
