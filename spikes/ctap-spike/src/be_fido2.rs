//! Backend: Yubico libfido2 (C, system library) through `fido2-rs` 0.6.0 / `libfido2-sys` 0.5.1.
//!
//! libfido2 is a device-level API: we list devices, open one by path, and pass the PIN as an
//! argument (it gets the pinUvAuthToken itself). Calls block; there is no library timeout setter
//! in fido2-rs, so "no touch" ends with the key's own timeout.

use std::collections::BTreeMap;

use ciborium::Value;
use fido2_rs::assertion::AssertRequest;
use fido2_rs::credentials::{CoseType, Credential, Opt, Protection};
use fido2_rs::device::{Device, DeviceInfo, DeviceList};
use fido2_rs::error::Error as FidoErr;

use crate::backend::{AssertOut, AssertReq, Backend, ErrClass, MakeCredReq, Res, SpikeError, note};

const NAME: &str = "libfido2";

pub struct Fido2 {
    /// Device path (`/dev/hidrawN`); default: the only FIDO device.
    pub device: Option<String>,
}

// libfido2 fido/err.h codes.
const FIDO_ERR_UNSUPPORTED_OPTION: i32 = 0x2b;
const FIDO_ERR_KEEPALIVE_CANCEL: i32 = 0x2d;
const FIDO_ERR_NO_CREDENTIALS: i32 = 0x2e;
const FIDO_ERR_USER_ACTION_TIMEOUT: i32 = 0x2f;
const FIDO_ERR_PIN_INVALID: i32 = 0x31;
const FIDO_ERR_PIN_BLOCKED: i32 = 0x32;
const FIDO_ERR_PIN_AUTH_BLOCKED: i32 = 0x34;
const FIDO_ERR_PIN_NOT_SET: i32 = 0x35;
const FIDO_ERR_PIN_REQUIRED: i32 = 0x36;
const FIDO_ERR_ACTION_TIMEOUT: i32 = 0x3a;
const FIDO_ERR_TX: i32 = -1;
const FIDO_ERR_RX: i32 = -2;

fn err(e: FidoErr) -> SpikeError {
    let class = match &e {
        FidoErr::Fido(f) => match f.code {
            FIDO_ERR_PIN_NOT_SET | FIDO_ERR_PIN_REQUIRED => ErrClass::PinNotSet,
            FIDO_ERR_PIN_INVALID => ErrClass::WrongPin,
            FIDO_ERR_PIN_BLOCKED => ErrClass::PinBlocked,
            FIDO_ERR_PIN_AUTH_BLOCKED => ErrClass::PinAuthBlocked,
            FIDO_ERR_NO_CREDENTIALS => ErrClass::NoCredentials,
            FIDO_ERR_USER_ACTION_TIMEOUT | FIDO_ERR_ACTION_TIMEOUT => ErrClass::Timeout,
            FIDO_ERR_KEEPALIVE_CANCEL => ErrClass::Cancelled,
            FIDO_ERR_UNSUPPORTED_OPTION => ErrClass::Unsupported,
            FIDO_ERR_TX | FIDO_ERR_RX => ErrClass::NoDevice,
            _ => ErrClass::Other,
        },
        FidoErr::Unsupported => ErrClass::Unsupported,
        _ => ErrClass::Other,
    };
    SpikeError::new(class, e.to_string())
}

fn devices() -> Res<Vec<DeviceInfo>> {
    Ok(DeviceList::list_devices(16).map_err(err)?.collect())
}

impl Fido2 {
    fn open(&self) -> Res<Device> {
        if let Some(p) = &self.device {
            return Device::open(p).map_err(err);
        }
        let list = devices()?;
        match list.as_slice() {
            [] => Err(SpikeError::new(ErrClass::NoDevice, "no FIDO device listed")),
            [one] => {
                note(NAME, format!("using {}", one.path.to_string_lossy()));
                one.open().map_err(err)
            }
            many => Err(SpikeError::new(
                ErrClass::Other,
                format!(
                    "{} FIDO devices; pick one with --device <path> (see `info --lib libfido2`)",
                    many.len()
                ),
            )),
        }
    }

    fn retries(dev: &Device) -> String {
        match dev.get_retry_count() {
            Ok(n) => n.to_string(),
            Err(e) => format!("error {e}"),
        }
    }

    /// Runs `op` with a PIN, asking again after a wrong PIN (empty input cancels).
    fn with_pin<T>(
        dev: &Device,
        why: &str,
        mut op: impl FnMut(Option<&str>) -> Result<T, FidoErr>,
    ) -> Res<T> {
        if !dev.has_pin() {
            note(
                NAME,
                "has_pin() = false: calling without a PIN to see how libfido2 reports it",
            );
            return op(None).map_err(err);
        }
        loop {
            let Some(pin) = crate::backend::prompt_pin(why) else {
                return Err(SpikeError::new(ErrClass::Cancelled, "PIN entry cancelled"));
            };
            match op(Some(pin.as_str())) {
                Err(FidoErr::Fido(f)) if f.code == FIDO_ERR_PIN_INVALID => {
                    note(
                        NAME,
                        format!("wrong PIN: {f}; retries left now {}", Self::retries(dev)),
                    );
                }
                r => return r.map_err(err),
            }
        }
    }
}

impl Backend for Fido2 {
    fn name(&self) -> &'static str {
        NAME
    }

    fn info(&self) -> Res<()> {
        let list = devices()?;
        println!("FIDO devices: {}", list.len());
        for d in &list {
            println!(
                "- path={} vid={:04x} pid={:04x} manufacturer={:?} product={:?}",
                d.path.to_string_lossy(),
                d.vendor_id as u16,
                d.product_id as u16,
                d.manufacturer,
                d.product
            );
            let dev = match d.open() {
                Ok(dev) => dev,
                Err(e) => {
                    println!("  open failed: {}", err(e));
                    continue;
                }
            };
            let h = dev.ctap_protocol();
            println!(
                "  CTAPHID: protocol={} firmware={}.{}.{} fido2={}",
                h.protocol,
                h.major,
                h.minor,
                h.build,
                dev.is_fido2()
            );
            println!(
                "  supports: pin={} uv={} credProtect={} credMgmt={} permissions={}; has_pin={} has_uv={}",
                dev.supports_pin(),
                dev.supports_uv(),
                dev.supports_cred_prot(),
                dev.supports_credman(),
                dev.supports_permission(),
                dev.has_pin(),
                dev.has_uv()
            );
            match dev.info() {
                Ok(i) => {
                    println!("  aaguid={}", crate::rp::uuid_text(i.aaguid()));
                    if let Some(m) = crate::yubikey::model(&crate::rp::uuid_text(i.aaguid())) {
                        println!(
                            "  allowlist model: {} (MDS firmware {})",
                            m.description, m.firmware
                        );
                    } else {
                        println!("  allowlist model: NOT on the D58 YubiKey 5 list");
                    }
                    println!("  versions={:?}", i.versions());
                    println!("  extensions={:?}", i.extensions());
                    let opts: BTreeMap<_, _> = i.options().into_iter().collect();
                    println!("  options={opts:?}");
                    println!(
                        "  pin protocols={:?} transports={:?}",
                        i.protocols(),
                        i.transports()
                    );
                    println!("  algorithms={:?}", i.algorithms());
                    println!(
                        "  firmwareVersion(getInfo 0x0E)={} minPinLength={} maxMsgSize={} maxCredIdLen={} maxCredCountInList={} rkRemaining={} forcePinChange={}",
                        i.fw_version(),
                        i.min_pin_len(),
                        i.max_msg_size(),
                        i.max_cred_id_len(),
                        i.max_cred_count_list(),
                        i.rk_remaining(),
                        i.new_pin_required()
                    );
                    println!("  certifications={:?}", i.certs());
                }
                Err(e) => println!("  getInfo failed: {}", err(e)),
            }
            println!("  PIN retries (getPinRetries) = {}", Self::retries(&dev));
        }
        Ok(())
    }

    fn make_credential(&self, req: &MakeCredReq) -> Res<Vec<u8>> {
        let dev = self.open()?;
        let mut cred = Credential::new().map_err(err)?;
        cred.set_client_data_hash(req.client_data_hash)
            .map_err(err)?;
        cred.set_rp(&req.rp_id, &req.rp_name).map_err(err)?;
        cred.set_user(
            &req.user_id,
            &req.user_name,
            Some(req.user_display.as_str()),
            None,
        )
        .map_err(err)?;
        // libfido2 takes one algorithm; the server lists ES256 first.
        let ty = match req.algs.first() {
            Some(-8) => CoseType::EDDSA,
            Some(-257) => CoseType::RS256,
            _ => CoseType::ES256,
        };
        cred.set_cose_type(ty).map_err(err)?;
        for id in &req.exclude {
            cred.exclude_cred_id(id).map_err(err)?;
        }
        cred.set_rk(if req.rk { Opt::True } else { Opt::Omit })
            .map_err(err)?;
        let prot = match req.cred_protect {
            1 => Protection::UvOptional,
            2 => Protection::UvOptionalWithId,
            _ => Protection::UvRequired,
        };
        cred.set_protection(prot).map_err(err)?;
        if !dev.has_pin() {
            // No PIN: the only other way to UV is built-in UV, which a YubiKey 5 doesn't have.
            cred.set_uv(Opt::True).map_err(err)?;
        }
        note(NAME, "touch the key when it blinks");
        Self::with_pin(&dev, "UV", |pin| dev.make_credential(&mut cred, pin))?;
        println!(
            "libfido2 parsed: fmt={:?} credProtect(parsed)={:?} flags=0x{:02x}",
            cred.attestation_format(),
            cred.protection(),
            cred.flags()
        );
        // Build the WebAuthn attestationObject from the raw pieces libfido2 keeps:
        // the authenticator's own authData bytes (signed) and its CBOR attStmt.
        let att_stmt: Value = ciborium::from_reader(cred.attestation())
            .map_err(|e| SpikeError::new(ErrClass::Other, format!("attStmt: {e}")))?;
        let fmt = match cred.attestation_format() {
            Some(fido2_rs::credentials::AttestationFormat::Packed) => "packed",
            Some(fido2_rs::credentials::AttestationFormat::FidoU2f) => "fido-u2f",
            Some(fido2_rs::credentials::AttestationFormat::Tpm) => "tpm",
            _ => "none",
        };
        let obj = Value::Map(vec![
            (Value::Text("fmt".into()), Value::Text(fmt.into())),
            (Value::Text("attStmt".into()), att_stmt),
            (
                Value::Text("authData".into()),
                Value::Bytes(cred.auth_data_raw().to_vec()),
            ),
        ]);
        let mut out = Vec::new();
        ciborium::into_writer(&obj, &mut out)
            .map_err(|e| SpikeError::new(ErrClass::Other, format!("encode: {e}")))?;
        Ok(out)
    }

    fn get_assertion(&self, req: &AssertReq) -> Res<AssertOut> {
        let dev = self.open()?;
        let build = || -> Result<AssertRequest, FidoErr> {
            let mut r = AssertRequest::new()?;
            r.set_rp(&req.rp_id)?;
            r.set_client_data_hash(req.client_data_hash)?;
            for id in &req.allow {
                r.set_allow_credential(id)?;
            }
            r.set_up(Opt::True)?;
            Ok(r)
        };
        note(NAME, "touch the key when it blinks");
        let asserts = if req.uv {
            Self::with_pin(&dev, "UV", |pin| {
                let mut r = build()?;
                if pin.is_none() {
                    r.set_uv(Opt::True)?;
                }
                dev.get_assertion(r, pin)
            })?
        } else {
            // UP only: no PIN, no uv option.
            dev.get_assertion(build().map_err(err)?, None)
                .map_err(err)?
        };
        let a = asserts
            .iter()
            .next()
            .ok_or_else(|| SpikeError::new(ErrClass::Other, "no assertion returned"))?;
        // `auth_data()` is the CBOR byte string as received; unwrap it to the raw bytes.
        let auth_data = match ciborium::from_reader::<Value, _>(a.auth_data()) {
            Ok(Value::Bytes(b)) => b,
            _ => return Err(SpikeError::new(ErrClass::Other, "authData not a CBOR bstr")),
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
