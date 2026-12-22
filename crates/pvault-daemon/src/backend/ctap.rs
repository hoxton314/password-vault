//! YubiKeys behind the backend's [`SecurityKeys`] seam (feature `ctap`; needs the system libfido2),
//! from `pvault_native::ctap`. Every call blocks; the backend runs them on `spawn_blocking`
//! (`ceremony.rs`).

use std::sync::Arc;

use pvault_core::secret::SecretString;
use pvault_native::ctap::{Ctap, CtapError, DeviceSource, Fido2Devices};

use super::seams::{KeyError, NewApprovalKey, SecurityKeys, TouchApproval, TouchOutcome};

/// [`SecurityKeys`] over [`Ctap`] (libfido2 by default; any [`DeviceSource`] in tests).
pub struct CtapKeys<S: DeviceSource = Fido2Devices> {
    ctap: Ctap<S>,
}

impl CtapKeys<Fido2Devices> {
    /// The system's keys.
    pub fn system() -> Self {
        Self {
            ctap: Ctap::system(),
        }
    }
}

impl<S: DeviceSource> CtapKeys<S> {
    /// Over `ctap`.
    pub fn new(ctap: Ctap<S>) -> Self {
        Self { ctap }
    }
}

/// [`CtapError`] → the seam's [`KeyError`].
pub fn key_error(e: CtapError) -> KeyError {
    match e {
        CtapError::NoDevice => KeyError::NoDevice,
        CtapError::PinRequired => KeyError::PinRequired,
        CtapError::PinNotSet => KeyError::PinNotSet,
        CtapError::WrongPin { retries } => KeyError::WrongPin {
            attempts_left: retries,
        },
        CtapError::PinBlocked => KeyError::PinBlocked,
        CtapError::Timeout | CtapError::Cancelled => KeyError::Timeout,
        CtapError::NoCredentials => KeyError::NoCredentials,
        CtapError::CredentialExcluded => KeyError::AlreadyRegistered,
        e @ (CtapError::SeveralDevices
        | CtapError::PinAuthBlocked
        | CtapError::Unsupported(_)
        | CtapError::BadOptions(_)
        | CtapError::Device(_)) => KeyError::Other(e.to_string()),
    }
}

impl<S: DeviceSource> SecurityKeys for CtapKeys<S> {
    fn register(
        &self,
        options: &serde_json::Value,
        origin: &str,
        pin: &SecretString,
    ) -> Result<serde_json::Value, KeyError> {
        self.ctap.register(options, origin, pin).map_err(key_error)
    }

    fn assert(
        &self,
        options: &serde_json::Value,
        origin: &str,
        pin: &SecretString,
    ) -> Result<serde_json::Value, KeyError> {
        self.ctap.assert(options, origin, pin).map_err(key_error)
    }

    fn approve_with_touch(
        &self,
        request: &TouchApproval,
        pin: Option<&SecretString>,
    ) -> Result<TouchOutcome, KeyError> {
        let Some(pin) = pin else {
            // Touch only: needs a plugged-in key holding one of this device's approval keys.
            return match self
                .ctap
                .approval_touch(&request.approval_ids, &request.challenge)
            {
                Ok(out) => Ok(TouchOutcome::ApprovalKey {
                    credential_id: out.credential_id,
                    authenticator_data: out.auth_data,
                    signature: out.signature,
                }),
                Err(CtapError::NoCredentials) => Err(KeyError::PinRequired),
                Err(e) => Err(key_error(e)),
            };
        };
        let r = self.ctap.approval_with_pin(
            &request.rp_id,
            &request.credential_ids,
            &request.challenge,
            pin,
            request.create_approval_key,
        );
        let r = r.map_err(key_error)?;
        Ok(TouchOutcome::Verified {
            server_credential_id: r.server_credential_id,
            created: r.created.map(|k| NewApprovalKey {
                credential_id: k.credential_id,
                public_key: k.public_key,
                sign_count: k.sign_count,
            }),
            approved_at: Some(r.approved_at),
        })
    }

    fn key_present(&self) -> Option<bool> {
        self.ctap.devices().ok().map(|d| !d.is_empty())
    }

    fn key_count(&self) -> Option<usize> {
        self.ctap.devices().ok().map(|d| d.len())
    }

    fn cancel(&self) {
        self.ctap.cancel();
    }

    fn for_one(&self) -> Option<Arc<dyn SecurityKeys>> {
        Some(Arc::new(Self {
            ctap: self.ctap.for_one(),
        }))
    }

    fn pin_retries(&self) -> Result<Option<u8>, KeyError> {
        self.ctap.pin_retries().map(Some).map_err(key_error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_mapping() {
        assert!(matches!(
            key_error(CtapError::WrongPin { retries: Some(5) }),
            KeyError::WrongPin {
                attempts_left: Some(5)
            }
        ));
        assert!(matches!(
            key_error(CtapError::PinRequired),
            KeyError::PinRequired
        ));
        assert!(matches!(
            key_error(CtapError::PinNotSet),
            KeyError::PinNotSet
        ));
        assert!(matches!(
            key_error(CtapError::PinBlocked),
            KeyError::PinBlocked
        ));
        assert!(matches!(key_error(CtapError::Timeout), KeyError::Timeout));
        assert!(matches!(key_error(CtapError::NoDevice), KeyError::NoDevice));
        assert!(matches!(
            key_error(CtapError::NoCredentials),
            KeyError::NoCredentials
        ));
        assert!(matches!(
            key_error(CtapError::SeveralDevices),
            KeyError::Other(_)
        ));
    }
}
