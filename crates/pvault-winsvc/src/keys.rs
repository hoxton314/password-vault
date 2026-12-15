//! YubiKeys behind the backend's [`SecurityKeys`] seam on Windows, through `webauthn.dll`
//! (`pvault_win::webauthn`; api.md §4.5, D52, crypto §8.4). The Windows counterpart of
//! `pvault_daemon::backend::ctap::CtapKeys`.
//!
//! Windows' own dialog asks the PIN and the touch ([`SecurityKeys::platform_collects_pin`]), so the
//! `pin` arguments are ignored: the daemon passes an empty one. The PIN never enters this process.
//! Every call blocks while the dialog is up; the backend runs them on `spawn_blocking`.

use pvault_core::secret::SecretString;
use pvault_daemon::backend::{KeyError, NewApprovalKey, SecurityKeys, TouchApproval, TouchOutcome};
use pvault_win::webauthn::{self, WebAuthnError};

/// Whether a PIN approval also makes a local approval key (crypto §8.4), so later approvals need
/// only a touch. **Off on Windows** (orchestrator, Phase 9): `webauthn.dll` can't keep the second
/// dialog on the key that just proved itself with the PIN, so the approval key could be made on
/// any key someone touches then — including one that isn't the account's — and every later
/// touch on that key would approve. With it off, every approval is PIN + touch in Windows'
/// dialog on one of the account's own credentials (no weakening of §8.4, more friction).
/// Turning it on is an owner decision (handoff, "Choices").
const MAKE_APPROVAL_KEYS: bool = false;

/// [`SecurityKeys`] over `webauthn.dll`.
#[derive(Debug, Default, Clone, Copy)]
pub struct WinSecurityKeys;

impl WinSecurityKeys {
    /// Logs the WebAuthn API version (or why there is none) once at start.
    pub fn new() -> Self {
        match webauthn::api_version() {
            Ok(v) if v >= webauthn::API_VERSION_REQUIRED => {
                tracing::info!(api_version = v, "webauthn.dll ready");
            }
            Ok(v) => tracing::warn!(
                api_version = v,
                required = webauthn::API_VERSION_REQUIRED,
                "webauthn.dll too old for credProtect; security keys unavailable"
            ),
            Err(e) => tracing::warn!(error = %e, "security keys unavailable"),
        }
        Self
    }
}

/// [`WebAuthnError`] → the seam's [`KeyError`].
fn key_error(e: WebAuthnError) -> KeyError {
    match e {
        WebAuthnError::NoDevice => KeyError::NoDevice,
        WebAuthnError::Cancelled => KeyError::Timeout,
        WebAuthnError::NoCredentials => KeyError::NoCredentials,
        e @ (WebAuthnError::Unavailable(_)
        | WebAuthnError::AlreadyRegistered
        | WebAuthnError::Unsupported(_)
        | WebAuthnError::BadOptions(_)
        | WebAuthnError::InvalidParameter(_)
        | WebAuthnError::Device(_)
        | WebAuthnError::Other(_)) => KeyError::Other(e.to_string()),
    }
}

fn random<const N: usize>() -> Result<[u8; N], KeyError> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|_| KeyError::Other("no OS randomness".into()))?;
    Ok(b)
}

impl SecurityKeys for WinSecurityKeys {
    fn register(
        &self,
        options: &serde_json::Value,
        origin: &str,
        _pin: &SecretString,
    ) -> Result<serde_json::Value, KeyError> {
        let req = webauthn::create_request(options, origin).map_err(key_error)?;
        let out = webauthn::make_credential(&req).map_err(key_error)?;
        webauthn::registration_json(&req, &out).map_err(key_error)
    }

    fn assert(
        &self,
        options: &serde_json::Value,
        origin: &str,
        _pin: &SecretString,
    ) -> Result<serde_json::Value, KeyError> {
        let req = webauthn::get_request(options, origin).map_err(key_error)?;
        let out = webauthn::get_assertion(&req).map_err(key_error)?;
        webauthn::assertion_json(&req, &out).map_err(key_error)
    }

    fn approve_with_touch(
        &self,
        request: &TouchApproval,
        pin: Option<&SecretString>,
    ) -> Result<TouchOutcome, KeyError> {
        if pin.is_none() {
            // Touch only, on one of this device's approval keys. None stored, or the key in
            // hand holds none: the daemon comes back with `Some` (the UV path; Windows asks the
            // PIN, not the daemon).
            if request.approval_ids.is_empty() {
                return Err(KeyError::PinRequired);
            }
            let req = webauthn::approval_touch_request(&request.approval_ids, &request.challenge)
                .map_err(key_error)?;
            return match webauthn::get_assertion(&req) {
                Ok(out) => {
                    webauthn::check_approval_touch(&req, &out).map_err(key_error)?;
                    Ok(TouchOutcome::ApprovalKey {
                        credential_id: out.credential_id,
                        authenticator_data: out.auth_data,
                        signature: out.signature,
                    })
                }
                Err(WebAuthnError::NoCredentials) => Err(KeyError::PinRequired),
                Err(e) => Err(key_error(e)),
            };
        }
        // PIN + touch on one of the account's server credentials (Windows' dialog asks the PIN).
        let req = webauthn::approval_pin_request(
            &request.rp_id,
            &request.credential_ids,
            &request.challenge,
        )
        .map_err(key_error)?;
        let out = webauthn::get_assertion(&req).map_err(key_error)?;
        webauthn::check_approval_pin(&req, &out).map_err(key_error)?;
        let approved_at = std::time::Instant::now();
        let created = if MAKE_APPROVAL_KEYS && request.create_approval_key {
            // One more dialog (a touch; the PIN again only if the key needs it to make a
            // credential). If it fails the approval still stands; the next one asks again.
            match make_approval_key() {
                Ok(k) => Some(k),
                Err(e) => {
                    tracing::info!(error = %e, "approval key not made; the next approval asks the PIN again");
                    None
                }
            }
        } else {
            None
        };
        Ok(TouchOutcome::Verified {
            server_credential_id: out.credential_id,
            created,
            approved_at: Some(approved_at),
        })
    }

    fn pin_retries(&self) -> Result<Option<u8>, KeyError> {
        // Windows shows the retries in its own dialog; not asked (see platform_collects_pin).
        Ok(None)
    }

    fn platform_collects_pin(&self) -> bool {
        true
    }

    /// Closes Windows' dialog when the daemon gives up on the call (P9B-3).
    fn cancel(&self) {
        webauthn::cancel_current();
    }
}

/// A credProtect-2 local approval key (crypto §8.4) on the key the user touches.
///
/// SPEC-DEVIATION (crypto §8.4 "on the same key"): `webauthn.dll` can't pin a call to one device
/// (libfido2 keeps the opened device on Linux), so the approval key is made on whichever key the
/// user touches in this second dialog. Touching another key there (one that isn't the account's)
/// would give that key a working approval key, stored under the server credential that approved.
/// That needs a person at the machine touching a second, foreign key right after a PIN approval,
/// which TM-R40 (same-uid processes can't fake a touch) still holds against; recorded in api.md's
/// feedback table for the owner.
fn make_approval_key() -> Result<NewApprovalKey, KeyError> {
    let req = webauthn::approval_key_request(random::<16>()?, &random::<32>()?);
    let out = webauthn::make_credential(&req).map_err(key_error)?;
    let k = webauthn::approval_key(&req, &out).map_err(key_error)?;
    Ok(NewApprovalKey {
        credential_id: k.credential_id,
        public_key: k.public_key,
        sign_count: k.sign_count,
    })
}
