//! Core client errors → IPC errors. Messages name what failed, never a value.

use pvault_core::client::{Error as ClientError, TransportError};
use pvault_native::ipc::{ErrorCode, IpcError};

/// Core error codes that mean the served chain doesn't verify: a fork, a rollback or tampering
/// (crypto §5, OPEN-6). A restore from backup looks the same until `meta` says `restore_pending`.
pub(crate) const CHAIN_CODES: &[&str] = &[
    "rollback",
    "fork",
    "chain_gap",
    "wrong_chain",
    "head_mismatch",
    "checkpoint_mismatch",
    "bad_signature",
    "bad_prev_signature",
    "missing_checkpoint",
    "epoch_decreased",
    "recovery_gen_decreased",
    // D72 (crypto §23.5 check 6): the server serves a paste root older than one this device
    // verified. The same alert as a manifest rollback, and like it no lock here (the paste service
    // only turns pastes off).
    "paste_root_rollback",
];

/// Server codes after which this device's session is gone for good (lock the daemon).
pub(crate) const SESSION_GONE: &[&str] = &["device_revoked", "session_ended"];

/// Whether `e` is a chain verification failure.
pub(crate) fn is_chain_error(e: &ClientError) -> bool {
    matches!(e, ClientError::Core(_)) && CHAIN_CODES.contains(&e.code())
}

/// Maps a core client error.
pub(crate) fn ipc(e: &ClientError) -> IpcError {
    let (code, message) = match e {
        ClientError::Transport(TransportError::Timeout) => {
            (ErrorCode::Timeout, "the server did not answer".to_owned())
        }
        ClientError::Transport(_) => (ErrorCode::Network, e.to_string()),
        ClientError::Api(a) => {
            let code = match a.static_code() {
                "invalid_credentials" => ErrorCode::WrongCredentials,
                "mp_required" => ErrorCode::MasterPasswordRequired,
                "manifest_conflict" | "item_conflict" => ErrorCode::Conflict,
                "not_found" => ErrorCode::NotFound,
                "rate_limited" => ErrorCode::Busy,
                "bad_request" => ErrorCode::BadRequest,
                _ => ErrorCode::Server,
            };
            let mut err = IpcError::new(code, format!("server: {}", a.static_code()));
            err.server_code = Some(a.code.clone());
            return err;
        }
        ClientError::NotSignedIn | ClientError::Locked => (ErrorCode::Locked, e.to_string()),
        ClientError::MasterPasswordRequired => (ErrorCode::MasterPasswordRequired, e.to_string()),
        ClientError::UnknownVault | ClientError::UnknownItem | ClientError::NoOwnedVault => {
            (ErrorCode::NotFound, e.to_string())
        }
        ClientError::VaultChoiceRequired => (ErrorCode::BadRequest, e.to_string()),
        ClientError::ConflictRetriesExhausted | ClientError::HibpDecoyKeyElsewhere => {
            (ErrorCode::Conflict, e.to_string())
        }
        ClientError::KitSelfTest => (ErrorCode::WrongCredentials, e.to_string()),
        ClientError::ReadOnlyItem | ClientError::RegistrationMismatch => {
            (ErrorCode::BadRequest, e.to_string())
        }
        ClientError::Core(_) if e.code() == "decrypt_failed" => (
            ErrorCode::WrongCredentials,
            "wrong master password".to_owned(),
        ),
        // A kit that doesn't parse (typo, length, checksum): what the user typed is wrong. The
        // message names the group at most, never the kit.
        ClientError::Core(_) if e.code().starts_with("recovery_") => {
            (ErrorCode::WrongCredentials, e.to_string())
        }
        // Item icons: a read-only vault, not a login, the host rule (messages carry no host).
        ClientError::Core(_) if e.code().starts_with("icon_") => {
            (ErrorCode::BadRequest, e.to_string())
        }
        ClientError::Core(_) if e.code() == "too_weak" || e.code() == "empty" => {
            (ErrorCode::BadRequest, e.to_string())
        }
        _ => (ErrorCode::Internal, format!("{} ({})", e, e.code())),
    };
    IpcError::new(code, message)
}

/// `map_err` helper.
pub(crate) fn ce(e: ClientError) -> IpcError {
    ipc(&e)
}

/// A bad request.
pub(crate) fn bad(message: impl Into<String>) -> IpcError {
    IpcError::new(ErrorCode::BadRequest, message)
}

/// An internal failure.
pub(crate) fn internal(message: impl Into<String>) -> IpcError {
    IpcError::new(ErrorCode::Internal, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pvault_core::client::ApiError;

    #[test]
    fn mapping() {
        let api = |code: &str| {
            ClientError::from(ApiError {
                status: 401,
                code: code.into(),
                message: String::new(),
                retry_after_s: None,
                details: serde_json::Value::Null,
            })
        };
        let e = ipc(&api("invalid_credentials"));
        assert_eq!(e.code, ErrorCode::WrongCredentials);
        assert_eq!(e.server_code.as_deref(), Some("invalid_credentials"));
        assert_eq!(
            ipc(&api("mp_required")).code,
            ErrorCode::MasterPasswordRequired
        );
        assert_eq!(ipc(&api("stepup_required")).code, ErrorCode::Server);
        assert_eq!(ipc(&ClientError::Locked).code, ErrorCode::Locked);
        assert_eq!(
            ipc(&ClientError::Transport(TransportError::Timeout)).code,
            ErrorCode::Timeout
        );
        let rb = ClientError::from(pvault_core::manifest::ManifestError::Rollback);
        assert!(is_chain_error(&rb));
        let prb = ClientError::from(pvault_core::paste::PasteError::RootRollback);
        assert!(prb.is_rollback_detected());
        assert!(is_chain_error(&prb));
        assert!(!is_chain_error(&api("rollback")));
    }
}
