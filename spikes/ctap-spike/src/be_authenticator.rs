//! Backend: Mozilla `authenticator` 0.5.0 (authenticator-rs, Firefox's CTAP stack), `crypto_rust`.
//!
//! The crate only offers a WebAuthn-client-level service (`AuthenticatorService`): it picks the
//! device itself (with two keys plugged in, both blink and the touched one wins), asks for the PIN
//! through a status channel, and returns parsed structs. Its HID `Device` type is private, so there
//! is no device list and no getPinRetries call in the public API.

use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread;

use authenticator::authenticatorservice::{AuthenticatorService, RegisterArgs, SignArgs};
use authenticator::crypto::COSEAlgorithm;
use authenticator::ctap2::server::{
    AuthenticationExtensionsClientInputs, CredentialProtectionPolicy,
    PublicKeyCredentialDescriptor, PublicKeyCredentialParameters, PublicKeyCredentialUserEntity,
    RelyingParty, ResidentKeyRequirement, Transport, UserVerificationRequirement,
};
use authenticator::errors::AuthenticatorError;
use authenticator::statecallback::StateCallback;
use authenticator::{
    InteractiveRequest, InteractiveUpdate, Pin, PinError, StatusPinUv, StatusUpdate,
};

use crate::backend::{AssertOut, AssertReq, Backend, ErrClass, MakeCredReq, Res, SpikeError, note};

const NAME: &str = "authenticator";

pub struct AuthRs {
    pub timeout_ms: u64,
}

fn service() -> Res<AuthenticatorService> {
    let mut s = AuthenticatorService::new()
        .map_err(|e| SpikeError::new(ErrClass::Other, format!("{e:?}")))?;
    s.add_u2f_usb_hid_platform_transports();
    Ok(s)
}

/// Runs the status channel: prints what the library tells us and answers PIN requests.
fn status_thread(rx: Receiver<StatusUpdate>) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        while let Ok(st) = rx.recv() {
            match st {
                StatusUpdate::PresenceRequired => {
                    note(NAME, "status: PresenceRequired (touch the key)")
                }
                StatusUpdate::SelectDeviceNotice => note(
                    NAME,
                    "status: SelectDeviceNotice (several keys: touch the one to use)",
                ),
                StatusUpdate::PinUvError(StatusPinUv::PinRequired(tx)) => {
                    note(NAME, "status: PinUvError(PinRequired)");
                    send_pin(&tx, "UV");
                }
                StatusUpdate::PinUvError(StatusPinUv::InvalidPin(tx, retries)) => {
                    note(
                        NAME,
                        format!("status: PinUvError(InvalidPin, retries={retries:?})"),
                    );
                    send_pin(&tx, "UV (retry)");
                }
                StatusUpdate::PinUvError(e) => note(NAME, format!("status: PinUvError({e:?})")),
                StatusUpdate::InteractiveManagement(InteractiveUpdate::StartManagement((
                    tx,
                    info,
                ))) => {
                    match info {
                        Some(i) => println!("getInfo (authenticator's parsed view):\n{i:#?}"),
                        None => println!("getInfo: none (CTAP1-only device?)"),
                    }
                    let _ = tx.send(InteractiveRequest::Quit);
                }
                StatusUpdate::InteractiveManagement(u) => {
                    note(NAME, format!("status: InteractiveManagement({u:?})"))
                }
                StatusUpdate::SelectResultNotice(tx, _) => {
                    note(NAME, "status: SelectResultNotice (picking the first)");
                    let _ = tx.send(Some(0));
                }
            }
        }
    })
}

fn send_pin(tx: &Sender<Pin>, why: &str) {
    match crate::backend::prompt_pin(why) {
        // SPIKE NOTE: `Pin` is a plain `String` (Clone, not zeroized); the crate copies it.
        Some(p) => {
            let _ = tx.send(Pin::new(&p));
        }
        None => note(NAME, "PIN entry cancelled (sender dropped)"),
    }
}

fn classify(e: &AuthenticatorError) -> ErrClass {
    match e {
        AuthenticatorError::PinError(p) => match p {
            PinError::PinNotSet => ErrClass::PinNotSet,
            PinError::InvalidPin(_) => ErrClass::WrongPin,
            PinError::PinAuthBlocked => ErrClass::PinAuthBlocked,
            PinError::PinBlocked => ErrClass::PinBlocked,
            _ => ErrClass::Other,
        },
        AuthenticatorError::CancelledByUser => ErrClass::Cancelled,
        AuthenticatorError::UnsupportedOption(_) => ErrClass::Unsupported,
        AuthenticatorError::NoConfiguredTransports => ErrClass::NoDevice,
        other => {
            let s = format!("{other:?}");
            if s.contains("NoCredentials") {
                ErrClass::NoCredentials
            } else if s.contains("Timeout") || s.contains("U2FToken(NotAllowed)") {
                // The crate's own timeout (no touch, or no device at all) surfaces as
                // U2FToken(NotAllowed), the same error for both.
                ErrClass::Timeout
            } else {
                ErrClass::Other
            }
        }
    }
}

fn err(e: AuthenticatorError) -> SpikeError {
    SpikeError::new(classify(&e), format!("{e:?}"))
}

fn descriptors(ids: &[Vec<u8>]) -> Vec<PublicKeyCredentialDescriptor> {
    ids.iter()
        .map(|id| PublicKeyCredentialDescriptor {
            id: id.clone(),
            transports: vec![Transport::USB],
        })
        .collect()
}

impl Backend for AuthRs {
    fn name(&self) -> &'static str {
        NAME
    }

    fn info(&self) -> Res<()> {
        println!("device list: not in authenticator's public API (its HID Device type is private)");
        println!(
            "PIN retries: not in the public API (only as InvalidPin(retries) after a wrong PIN)"
        );
        let mut s = service()?;
        let (st_tx, st_rx) = channel();
        let h = status_thread(st_rx);
        let (tx, rx) = channel();
        let cb = StateCallback::new(Box::new(move |r| {
            let _ = tx.send(r);
        }));
        s.manage(self.timeout_ms, st_tx, cb).map_err(err)?;
        let r = rx
            .recv()
            .map_err(|_| SpikeError::new(ErrClass::Other, "callback dropped"))?;
        drop(s);
        let _ = h.join();
        r.map(|_| ()).map_err(err)
    }

    fn make_credential(&self, req: &MakeCredReq) -> Res<Vec<u8>> {
        let mut s = service()?;
        let policy = match req.cred_protect {
            1 => CredentialProtectionPolicy::UserVerificationOptional,
            2 => CredentialProtectionPolicy::UserVerificationOptionalWithCredentialIDList,
            _ => CredentialProtectionPolicy::UserVerificationRequired,
        };
        let pub_cred_params = req
            .algs
            .iter()
            .filter_map(|a| COSEAlgorithm::try_from(*a).ok())
            .map(|alg| PublicKeyCredentialParameters { alg })
            .collect();
        let args = RegisterArgs {
            client_data_hash: req.client_data_hash,
            relying_party: RelyingParty {
                id: req.rp_id.clone(),
                name: Some(req.rp_name.clone()),
            },
            // Unused by the crate for CTAP2 (clientDataJSON is ours; only its hash is sent).
            origin: crate::rp::LINUX_ORIGIN.to_owned(),
            user: PublicKeyCredentialUserEntity {
                id: req.user_id.clone(),
                name: Some(req.user_name.clone()),
                display_name: Some(req.user_display.clone()),
            },
            pub_cred_params,
            exclude_list: descriptors(&req.exclude),
            user_verification_req: UserVerificationRequirement::Required,
            resident_key_req: if req.rk {
                ResidentKeyRequirement::Required
            } else {
                ResidentKeyRequirement::Discouraged
            },
            extensions: AuthenticationExtensionsClientInputs {
                credential_protection_policy: Some(policy),
                enforce_credential_protection_policy: Some(true),
                ..Default::default()
            },
            pin: None,
            use_ctap1_fallback: false,
        };
        let (st_tx, st_rx) = channel();
        let h = status_thread(st_rx);
        let (tx, rx) = channel();
        let cb = StateCallback::new(Box::new(move |r| {
            let _ = tx.send(r);
        }));
        s.register(self.timeout_ms, args, st_tx, cb).map_err(err)?;
        let r = rx
            .recv()
            .map_err(|_| SpikeError::new(ErrClass::Other, "callback dropped"))?;
        drop(s);
        let _ = h.join();
        let res = r.map_err(err)?;
        println!(
            "authenticator parsed: fmt={} credProtect(parsed)={:?} client ext outputs={:?}",
            res.att_obj.att_stmt.id(),
            res.att_obj.auth_data.extensions.cred_protect,
            res.extensions
        );
        // SPIKE NOTE: the crate does not keep the raw bytes. This re-encodes its parsed structs
        // (authData is rebuilt field by field, the COSE key re-encoded with serde_cbor). The
        // attestation signature covers the original authData, so this only verifies if the
        // round trip is byte-exact.
        serde_cbor::to_vec(&res.att_obj)
            .map_err(|e| SpikeError::new(ErrClass::Other, format!("re-encode: {e}")))
    }

    fn get_assertion(&self, req: &AssertReq) -> Res<AssertOut> {
        let mut s = service()?;
        let args = SignArgs {
            client_data_hash: req.client_data_hash,
            origin: crate::rp::LINUX_ORIGIN.to_owned(),
            relying_party_id: req.rp_id.clone(),
            allow_list: descriptors(&req.allow),
            user_verification_req: if req.uv {
                UserVerificationRequirement::Required
            } else {
                UserVerificationRequirement::Discouraged
            },
            user_presence_req: true,
            extensions: AuthenticationExtensionsClientInputs::default(),
            pin: None,
            use_ctap1_fallback: false,
        };
        let (st_tx, st_rx) = channel();
        let h = status_thread(st_rx);
        let (tx, rx) = channel();
        let cb = StateCallback::new(Box::new(move |r| {
            let _ = tx.send(r);
        }));
        s.sign(self.timeout_ms, args, st_tx, cb).map_err(err)?;
        let r = rx
            .recv()
            .map_err(|_| SpikeError::new(ErrClass::Other, "callback dropped"))?;
        drop(s);
        let _ = h.join();
        let res = r.map_err(err)?;
        let a = res.assertion;
        // Same re-encoding caveat as for registration: authData is rebuilt from the parsed struct.
        let auth_data = serde_cbor::to_vec(&a.auth_data)
            .map_err(|e| SpikeError::new(ErrClass::Other, format!("re-encode: {e}")))?;
        let auth_data: serde_bytes::ByteBuf = serde_cbor::from_slice(&auth_data)
            .map_err(|e| SpikeError::new(ErrClass::Other, format!("re-decode: {e}")))?;
        let credential_id = a
            .credentials
            .map(|c| c.id)
            .or_else(|| req.allow.first().cloned())
            .unwrap_or_default();
        Ok(AssertOut {
            credential_id,
            auth_data: auth_data.into_vec(),
            signature: a.signature,
            user_handle: a.user.map(|u| u.id),
        })
    }
}
