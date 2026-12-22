//! [`DeviceSource`] / [`Authenticator`] over Yubico's libfido2 (`fido2-rs` 0.6.0).

use ciborium::Value as Cbor;
use fido2_rs::assertion::AssertRequest;
use fido2_rs::credentials::{AttestationFormat, CoseType, Credential, Opt, Protection};
use fido2_rs::device::{Device, DeviceList};
use fido2_rs::error::Error as FidoErr;

use super::webauthn::{AssertOut, AssertReq, MakeCredOut, MakeCredReq};
use super::{Authenticator, CtapError, DeviceSource};

// libfido2 `fido/err.h`.
const FIDO_ERR_CREDENTIAL_EXCLUDED: i32 = 0x19;
const FIDO_ERR_UNSUPPORTED_OPTION: i32 = 0x2b;
const FIDO_ERR_KEEPALIVE_CANCEL: i32 = 0x2d;
const FIDO_ERR_NO_CREDENTIALS: i32 = 0x2e;
const FIDO_ERR_USER_ACTION_TIMEOUT: i32 = 0x2f;
const FIDO_ERR_NOT_ALLOWED: i32 = 0x30;
const FIDO_ERR_PIN_INVALID: i32 = 0x31;
const FIDO_ERR_PIN_BLOCKED: i32 = 0x32;
const FIDO_ERR_PIN_AUTH_BLOCKED: i32 = 0x34;
const FIDO_ERR_PIN_NOT_SET: i32 = 0x35;
const FIDO_ERR_PIN_REQUIRED: i32 = 0x36;
const FIDO_ERR_ACTION_TIMEOUT: i32 = 0x3a;
const FIDO_ERR_UP_REQUIRED: i32 = 0x3b;
const FIDO_ERR_UV_BLOCKED: i32 = 0x3c;
const FIDO_ERR_TX: i32 = -1;
const FIDO_ERR_RX: i32 = -2;
const FIDO_ERR_RX_NOT_CBOR: i32 = -3;
const FIDO_ERR_RX_INVALID_CBOR: i32 = -4;
const FIDO_ERR_INVALID_PARAM: i32 = -5;

/// Maps a libfido2 error code (`fido/err.h`) to [`CtapError`]. `retries` fills
/// [`CtapError::WrongPin`] (the caller asks the key after a wrong PIN). Owner's YubiKeys
/// (2026-11-15): another key / a credProtect-3 credential without PIN → `NO_CREDENTIALS`, no
/// touch → `ACTION_TIMEOUT`, unplugged → `RX`.
pub fn map_libfido2_code(code: i32, retries: Option<u8>) -> CtapError {
    match code {
        FIDO_ERR_PIN_INVALID => CtapError::WrongPin { retries },
        FIDO_ERR_PIN_NOT_SET => CtapError::PinNotSet,
        FIDO_ERR_PIN_REQUIRED | FIDO_ERR_UP_REQUIRED => CtapError::PinRequired,
        FIDO_ERR_PIN_BLOCKED | FIDO_ERR_UV_BLOCKED => CtapError::PinBlocked,
        FIDO_ERR_PIN_AUTH_BLOCKED => CtapError::PinAuthBlocked,
        FIDO_ERR_NO_CREDENTIALS => CtapError::NoCredentials,
        FIDO_ERR_CREDENTIAL_EXCLUDED => CtapError::CredentialExcluded,
        FIDO_ERR_USER_ACTION_TIMEOUT | FIDO_ERR_ACTION_TIMEOUT => CtapError::Timeout,
        FIDO_ERR_KEEPALIVE_CANCEL | FIDO_ERR_NOT_ALLOWED => CtapError::Cancelled,
        FIDO_ERR_UNSUPPORTED_OPTION => CtapError::Unsupported("option".into()),
        FIDO_ERR_TX | FIDO_ERR_RX => CtapError::NoDevice,
        FIDO_ERR_RX_NOT_CBOR | FIDO_ERR_RX_INVALID_CBOR => {
            CtapError::Device("malformed answer from the key".into())
        }
        FIDO_ERR_INVALID_PARAM => CtapError::Device("invalid parameter".into()),
        other => CtapError::Device(format!("libfido2 error {other:#x}")),
    }
}

fn map(e: FidoErr) -> CtapError {
    match e {
        FidoErr::Fido(f) => map_libfido2_code(f.code, None),
        FidoErr::Unsupported => CtapError::Unsupported("libfido2".into()),
        // A NUL inside a string (PIN, user name): our input, never shown.
        FidoErr::NulError(_) => CtapError::Device("NUL byte in a request field".into()),
        FidoErr::Openssl(_) => CtapError::Device("OpenSSL error".into()),
    }
}

/// The system's FIDO HID devices, through libfido2.
#[derive(Debug, Default, Clone, Copy)]
pub struct Fido2Devices;

impl DeviceSource for Fido2Devices {
    type Device = Fido2Device;

    fn list(&self) -> Result<Vec<String>, CtapError> {
        Ok(DeviceList::list_devices(16)
            .map_err(map)?
            .map(|d| d.path.to_string_lossy().into_owned())
            .collect())
    }

    fn open(&self, path: &str) -> Result<Fido2Device, CtapError> {
        Device::open(path).map(Fido2Device).map_err(map)
    }

    #[cfg(target_os = "linux")]
    fn cancel(&self, path: &str, waiting: &dyn Fn() -> bool) {
        use std::os::unix::fs::OpenOptionsExt;
        let flags = i32::try_from(rustix::fs::OFlags::NONBLOCK.bits()).unwrap_or(0);
        let r = std::fs::File::options()
            .read(true)
            .write(true)
            .custom_flags(flags)
            .open(path)
            .and_then(|mut node| super::cancel::cancel_waiting(&mut node, waiting));
        if let Err(e) = r {
            tracing::info!(error = %e, "the security key's request could not be cancelled");
        }
    }
}

/// An opened key.
pub struct Fido2Device(Device);

impl Fido2Device {
    /// Maps an error from a PIN-carrying call, asking the key for its retries after a wrong PIN.
    fn map_pin(&self, e: FidoErr) -> CtapError {
        match e {
            FidoErr::Fido(f) if f.code == FIDO_ERR_PIN_INVALID => CtapError::WrongPin {
                retries: self.pin_retries().ok(),
            },
            e => map(e),
        }
    }
}

impl Authenticator for Fido2Device {
    fn has_pin(&self) -> bool {
        self.0.has_pin()
    }

    fn pin_retries(&self) -> Result<u8, CtapError> {
        let n = self.0.get_retry_count().map_err(map)?;
        u8::try_from(n).map_err(|_| CtapError::Device("bad retry count".into()))
    }

    fn make_credential(
        &self,
        req: &MakeCredReq,
        pin: Option<&str>,
    ) -> Result<MakeCredOut, CtapError> {
        let build = || -> Result<Credential, FidoErr> {
            let mut c = Credential::new()?;
            c.set_client_data_hash(req.client_data_hash)?;
            c.set_rp(&req.rp_id, &req.rp_name)?;
            c.set_user(
                &req.user_id,
                &req.user_name,
                Some(req.user_display.as_str()),
                None,
            )?;
            c.set_cose_type(if req.alg == -8 {
                CoseType::EDDSA
            } else {
                CoseType::ES256
            })?;
            for id in &req.exclude {
                c.exclude_cred_id(id)?;
            }
            c.set_rk(Opt::Omit)?;
            c.set_protection(match req.cred_protect {
                1 => Protection::UvOptional,
                2 => Protection::UvOptionalWithId,
                _ => Protection::UvRequired,
            })?;
            Ok(c)
        };
        let mut c = build().map_err(map)?;
        self.0
            .make_credential(&mut c, pin)
            .map_err(|e| self.map_pin(e))?;
        let fmt = match c.attestation_format() {
            Some(AttestationFormat::Packed) => "packed",
            Some(AttestationFormat::FidoU2f) => "fido-u2f",
            Some(AttestationFormat::Tpm) => "tpm",
            _ => "none",
        };
        Ok(MakeCredOut {
            fmt: fmt.into(),
            att_stmt: c.attestation().to_vec(),
            auth_data: c.auth_data_raw().to_vec(),
        })
    }

    fn get_assertion(&self, req: &AssertReq, pin: Option<&str>) -> Result<AssertOut, CtapError> {
        let build = || -> Result<AssertRequest, FidoErr> {
            let mut r = AssertRequest::new()?;
            r.set_rp(&req.rp_id)?;
            r.set_client_data_hash(req.client_data_hash)?;
            for id in &req.allow {
                r.set_allow_credential(id)?;
            }
            r.set_up(if req.up { Opt::True } else { Opt::False })?;
            Ok(r)
        };
        let r = build().map_err(map)?;
        let asserts = self.0.get_assertion(r, pin).map_err(|e| self.map_pin(e))?;
        let a = asserts
            .iter()
            .next()
            .ok_or(CtapError::Device("no assertion returned".into()))?;
        // libfido2 keeps the assertion's authData as the CBOR byte string it received.
        let auth_data = match ciborium::from_reader::<Cbor, _>(a.auth_data()) {
            Ok(Cbor::Bytes(b)) => b,
            _ => {
                return Err(CtapError::Device(
                    "authData is not a CBOR byte string".into(),
                ));
            }
        };
        let uh = a.user_id();
        Ok(AssertOut {
            credential_id: a.id().to_vec(),
            auth_data,
            signature: a.signature().to_vec(),
            user_handle: (!uh.is_empty()).then(|| uh.to_vec()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn libfido2_codes() {
        assert_eq!(
            map_libfido2_code(0x31, Some(7)),
            CtapError::WrongPin { retries: Some(7) }
        );
        assert_eq!(map_libfido2_code(0x35, None), CtapError::PinNotSet);
        assert_eq!(map_libfido2_code(0x36, None), CtapError::PinRequired);
        assert_eq!(map_libfido2_code(0x32, None), CtapError::PinBlocked);
        assert_eq!(map_libfido2_code(0x34, None), CtapError::PinAuthBlocked);
        assert_eq!(map_libfido2_code(46, None), CtapError::NoCredentials);
        assert_eq!(map_libfido2_code(0x19, None), CtapError::CredentialExcluded);
        assert_eq!(map_libfido2_code(58, None), CtapError::Timeout);
        assert_eq!(map_libfido2_code(0x2f, None), CtapError::Timeout);
        assert_eq!(map_libfido2_code(-2, None), CtapError::NoDevice);
        assert_eq!(map_libfido2_code(-1, None), CtapError::NoDevice);
        assert_eq!(map_libfido2_code(0x2d, None), CtapError::Cancelled);
        assert!(matches!(
            map_libfido2_code(0x7f, None),
            CtapError::Device(_)
        ));
    }
}
