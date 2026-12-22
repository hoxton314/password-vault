//! [`Ctap`] against fake keys: option handling, PIN and error surfaces, touch-to-select, approval
//! keys. The fakes behave like the owner's YubiKey 5 (2026-11-15 spike): credProtect 3 hides a
//! credential from a request without the PIN (`NO_CREDENTIALS`), credProtect 2 signs with UP only
//! when named, a key without a matching credential still waits for a touch before saying so.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use ciborium::Value as Cbor;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use pvault_core::device::P256PublicKey;
use pvault_core::device::approval::{ApprovalKey, verify_approval_assertion};
use pvault_core::encoding::{decode_b64url, encode_b64url};
use pvault_core::secret::SecretString;
use serde_json::{Value, json};

use super::webauthn::{FLAG_UP, FLAG_UV, sha256};
use super::*;

const ORIGIN: &str = "https://linux.pvault.invalid";
const RP: &str = "vault.example.com";
const PIN: &str = "135790";

/// How a fake key reacts when it needs a touch.
#[derive(Clone, Copy)]
enum Touch {
    /// The user touches it after this long.
    After(Duration),
    /// Nobody touches it: the key times out after this long.
    Never(Duration),
    /// Answers at once (a key that doesn't wait for a touch on "no credentials").
    Instant,
}

struct Cred {
    rp_id: String,
    id: Vec<u8>,
    sk: SigningKey,
    protect: u8,
    counter: u32,
}

struct KeyState {
    pin: Option<&'static str>,
    retries: u8,
    touch: Touch,
    applies_cred_protect: bool,
    creds: Vec<Cred>,
    /// Requests that waited for a touch (blinks).
    blinks: usize,
    /// Set by a cancel; the waiting request takes it.
    cancel: bool,
}

#[derive(Clone)]
struct FakeKey(Arc<Mutex<KeyState>>);

impl FakeKey {
    fn new(touch: Touch) -> Self {
        Self(Arc::new(Mutex::new(KeyState {
            pin: Some(PIN),
            retries: 8,
            touch,
            applies_cred_protect: true,
            creds: Vec::new(),
            blinks: 0,
            cancel: false,
        })))
    }

    fn st(&self) -> std::sync::MutexGuard<'_, KeyState> {
        self.0.lock().unwrap()
    }

    /// Waits for the touch; `Err(Timeout)` if it never comes.
    fn touch(&self) -> Result<(), CtapError> {
        let t = {
            let mut s = self.st();
            s.blinks += 1;
            s.touch
        };
        match t {
            Touch::After(d) => self.wait(d),
            Touch::Never(d) => self.wait(d).and(Err(CtapError::Timeout)),
            Touch::Instant => Ok(()),
        }
    }

    fn wait(&self, d: Duration) -> Result<(), CtapError> {
        let t0 = std::time::Instant::now();
        while t0.elapsed() < d {
            if std::mem::take(&mut self.st().cancel) {
                return Err(CtapError::Cancelled);
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        Ok(())
    }

    fn check_pin(&self, pin: Option<&str>) -> Result<bool, CtapError> {
        let mut s = self.st();
        match (s.pin, pin) {
            (None, Some(_)) => Err(CtapError::PinNotSet),
            (_, None) => Ok(false),
            (Some(want), Some(got)) => {
                if s.retries == 0 {
                    return Err(CtapError::PinBlocked);
                }
                if want == got {
                    s.retries = 8;
                    Ok(true)
                } else {
                    s.retries -= 1;
                    Err(CtapError::WrongPin {
                        retries: Some(s.retries),
                    })
                }
            }
        }
    }
}

fn cbor(v: &Cbor) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::into_writer(v, &mut out).unwrap();
    out
}

fn cose(sk: &SigningKey) -> Vec<u8> {
    let p = sk.verifying_key().to_sec1_point(false);
    let b = p.as_bytes();
    cbor(&Cbor::Map(vec![
        (Cbor::Integer(1.into()), Cbor::Integer(2.into())),
        (Cbor::Integer(3.into()), Cbor::Integer((-7).into())),
        (Cbor::Integer((-1).into()), Cbor::Integer(1.into())),
        (Cbor::Integer((-2).into()), Cbor::Bytes(b[1..33].to_vec())),
        (Cbor::Integer((-3).into()), Cbor::Bytes(b[33..65].to_vec())),
    ]))
}

impl Authenticator for FakeKey {
    fn has_pin(&self) -> bool {
        self.st().pin.is_some()
    }

    fn pin_retries(&self) -> Result<u8, CtapError> {
        Ok(self.st().retries)
    }

    fn make_credential(
        &self,
        req: &MakeCredReq,
        pin: Option<&str>,
    ) -> Result<MakeCredOut, CtapError> {
        let uv = self.check_pin(pin)?;
        if !uv && self.has_pin() {
            return Err(CtapError::PinRequired);
        }
        self.touch()?;
        let mut s = self.st();
        if s.creds
            .iter()
            .any(|c| c.rp_id == req.rp_id && req.exclude.contains(&c.id))
        {
            return Err(CtapError::Device("credential excluded".into()));
        }
        let sk = SigningKey::from_slice(&pvault_core::rng::OsRng.array::<32>().unwrap()).unwrap();
        let id = pvault_core::rng::OsRng.array::<48>().unwrap().to_vec();
        let protect = if s.applies_cred_protect {
            req.cred_protect
        } else {
            1
        };
        let mut ad = sha256(req.rp_id.as_bytes()).to_vec();
        let ed = s.applies_cred_protect;
        ad.push(FLAG_UP | if uv { FLAG_UV } else { 0 } | 0x40 | if ed { 0x80 } else { 0 });
        ad.extend(1u32.to_be_bytes());
        ad.extend([0u8; 16]);
        ad.extend(u16::try_from(id.len()).unwrap().to_be_bytes());
        ad.extend(&id);
        ad.extend(cose(&sk));
        if ed {
            ad.extend(cbor(&Cbor::Map(vec![(
                Cbor::Text("credProtect".into()),
                Cbor::Integer(protect.into()),
            )])));
        }
        s.creds.push(Cred {
            rp_id: req.rp_id.clone(),
            id,
            sk,
            protect,
            counter: 1,
        });
        Ok(MakeCredOut {
            fmt: "none".into(),
            att_stmt: cbor(&Cbor::Map(vec![])),
            auth_data: ad,
        })
    }

    fn get_assertion(&self, req: &AssertReq, pin: Option<&str>) -> Result<AssertOut, CtapError> {
        let uv = self.check_pin(pin)?;
        let found = {
            let s = self.st();
            s.creds.iter().position(|c| {
                c.rp_id == req.rp_id && req.allow.contains(&c.id) && (uv || c.protect < 3)
            })
        };
        let Some(i) = found else {
            if req.up {
                self.touch()?;
            }
            return Err(CtapError::NoCredentials);
        };
        if req.up {
            self.touch()?;
        }
        let mut s = self.st();
        let c = &mut s.creds[i];
        c.counter += 1;
        let mut ad = sha256(c.rp_id.as_bytes()).to_vec();
        ad.push(if req.up { FLAG_UP } else { 0 } | if uv { FLAG_UV } else { 0 });
        ad.extend(c.counter.to_be_bytes());
        let mut tbs = ad.clone();
        tbs.extend(req.client_data_hash);
        let sig: Signature = c.sk.sign(&tbs);
        Ok(AssertOut {
            credential_id: c.id.clone(),
            auth_data: ad,
            signature: sig.to_der().as_bytes().to_vec(),
            user_handle: None,
        })
    }
}

struct FakeSource(Vec<(String, FakeKey)>);

impl DeviceSource for FakeSource {
    type Device = FakeKey;

    fn list(&self) -> Result<Vec<String>, CtapError> {
        Ok(self.0.iter().map(|(p, _)| p.clone()).collect())
    }

    fn open(&self, path: &str) -> Result<FakeKey, CtapError> {
        self.0
            .iter()
            .find(|(p, _)| p == path)
            .map(|(_, k)| k.clone())
            .ok_or(CtapError::NoDevice)
    }

    fn cancel(&self, path: &str, waiting: &dyn Fn() -> bool) {
        if waiting() {
            self.open(path).unwrap().st().cancel = true;
        }
    }
}

fn ctap(keys: &[&FakeKey]) -> Ctap<FakeSource> {
    Ctap::new(FakeSource(
        keys.iter()
            .enumerate()
            .map(|(i, k)| (format!("/dev/hidraw{i}"), (*k).clone()))
            .collect(),
    ))
    .with_timing(SelectTiming {
        min_touch: Duration::from_millis(100),
        timeout: Duration::from_secs(5),
    })
}

fn pin() -> SecretString {
    SecretString::from_str_copy(PIN)
}

fn creation(exclude: &[Vec<u8>]) -> Value {
    json!({
        "rp": {"id": RP, "name": "Password Vault"},
        "user": {"id": encode_b64url(&[1u8; 16]), "name": "alice", "displayName": "alice"},
        "challenge": encode_b64url(&[2u8; 32]),
        "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
        "excludeCredentials": exclude.iter().map(|i| json!({"type": "public-key", "id": encode_b64url(i)})).collect::<Vec<_>>(),
    })
}

fn request(ids: &[Vec<u8>]) -> Value {
    json!({
        "challenge": encode_b64url(&[3u8; 32]), "rpId": RP,
        "allowCredentials": ids.iter().map(|i| json!({"type": "public-key", "id": encode_b64url(i)})).collect::<Vec<_>>(),
        "userVerification": "required",
    })
}

fn quick() -> Touch {
    Touch::After(Duration::from_millis(150))
}

fn id_of(v: &Value) -> Vec<u8> {
    decode_b64url(v["rawId"].as_str().unwrap()).unwrap()
}

#[test]
fn register_and_assert_on_one_key() {
    let k = FakeKey::new(quick());
    let c = ctap(&[&k]);
    let reg = c.register(&creation(&[]), ORIGIN, &pin()).unwrap();
    let id = id_of(&reg);
    assert_eq!(k.st().creds[0].protect, 3, "credProtect 3 asked for");
    let cdj = decode_b64url(reg["response"]["clientDataJSON"].as_str().unwrap()).unwrap();
    let cdj: Value = serde_json::from_slice(&cdj).unwrap();
    assert_eq!(cdj["origin"], ORIGIN);
    assert_eq!(cdj["type"], "webauthn.create");

    let a = c
        .assert(&request(std::slice::from_ref(&id)), ORIGIN, &pin())
        .unwrap();
    assert_eq!(id_of(&a), id);
    // Without the PIN the credProtect-3 credential is invisible (as on the real keys).
    assert_eq!(
        c.approval_touch(&[id], &[0u8; 32]).unwrap_err(),
        CtapError::NoCredentials
    );
}

#[test]
fn a_key_that_ignores_cred_protect_is_refused() {
    let k = FakeKey::new(quick());
    k.st().applies_cred_protect = false;
    assert!(matches!(
        ctap(&[&k]).register(&creation(&[]), ORIGIN, &pin()),
        Err(CtapError::Unsupported(_))
    ));
}

#[test]
fn pin_surfaces() {
    let k = FakeKey::new(quick());
    let c = ctap(&[&k]);
    assert_eq!(c.pin_retries().unwrap(), 8);
    let wrong = SecretString::from_str_copy("000000");
    assert_eq!(
        c.register(&creation(&[]), ORIGIN, &wrong).unwrap_err(),
        CtapError::WrongPin { retries: Some(7) }
    );
    assert_eq!(c.pin_retries().unwrap(), 7);
    k.st().pin = None;
    assert_eq!(
        c.register(&creation(&[]), ORIGIN, &pin()).unwrap_err(),
        CtapError::PinNotSet
    );
    k.st().pin = Some(PIN);
    k.st().retries = 0;
    assert_eq!(
        c.register(&creation(&[]), ORIGIN, &pin()).unwrap_err(),
        CtapError::PinBlocked
    );
}

#[test]
fn no_key_and_no_touch() {
    let c = ctap(&[]);
    assert_eq!(
        c.register(&creation(&[]), ORIGIN, &pin()).unwrap_err(),
        CtapError::NoDevice
    );
    assert_eq!(c.pin_retries().unwrap_err(), CtapError::NoDevice);
    // An approval touch with no key plugged in says so first, also before this device has any
    // approval key (the daemon then waits for a key instead of asking a PIN; 2026-11-24).
    assert_eq!(
        c.approval_touch(&[], &[0u8; 32]).unwrap_err(),
        CtapError::NoDevice
    );
    assert_eq!(
        c.approval_touch(&[vec![1, 2, 3]], &[0u8; 32]).unwrap_err(),
        CtapError::NoDevice
    );
    let k = FakeKey::new(Touch::Never(Duration::from_millis(50)));
    assert_eq!(
        ctap(&[&k])
            .register(&creation(&[]), ORIGIN, &pin())
            .unwrap_err(),
        CtapError::Timeout
    );
}

#[test]
fn bad_options_never_reach_a_key() {
    let k = FakeKey::new(quick());
    assert!(matches!(
        ctap(&[&k]).assert(&request(&[]), ORIGIN, &pin()),
        Err(CtapError::BadOptions(_))
    ));
    assert_eq!(k.st().blinks, 0);
}

#[test]
fn touch_selects_the_key_with_two_plugged_in() {
    let a = FakeKey::new(Touch::Never(Duration::from_millis(800)));
    let b = FakeKey::new(quick());
    let c = ctap(&[&a, &b]);
    c.register(&creation(&[]), ORIGIN, &pin()).unwrap();
    assert!(a.st().creds.is_empty(), "the PIN never went to key A");
    assert_eq!(b.st().creds.len(), 1);
    assert_eq!(a.st().retries, 8);
}

#[test]
fn keys_that_answer_at_once_cannot_be_told_apart() {
    let a = FakeKey::new(Touch::Instant);
    let b = FakeKey::new(Touch::Instant);
    assert_eq!(
        ctap(&[&a, &b])
            .register(&creation(&[]), ORIGIN, &pin())
            .unwrap_err(),
        CtapError::SeveralDevices
    );
    assert!(a.st().creds.is_empty() && b.st().creds.is_empty());
}

#[test]
fn pin_retries_is_the_lowest_with_two_keys() {
    let a = FakeKey::new(quick());
    let b = FakeKey::new(quick());
    b.st().retries = 3;
    assert_eq!(ctap(&[&a, &b]).pin_retries().unwrap(), 3);
}

fn approval_key(server: &[u8], k: &NewApprovalKey) -> ApprovalKey {
    ApprovalKey {
        server_credential_id: server.to_vec(),
        credential_id: k.credential_id.clone(),
        public_key: P256PublicKey::from_sec1_uncompressed(&k.public_key).unwrap(),
        sign_count: k.sign_count,
    }
}

#[test]
fn approval_key_is_made_once_then_touch_only() {
    let k = FakeKey::new(quick());
    let c = ctap(&[&k]);
    let server_id = id_of(&c.register(&creation(&[]), ORIGIN, &pin()).unwrap());
    let ch = [5u8; 32];
    let r = c
        .approval_with_pin(RP, std::slice::from_ref(&server_id), &ch, &pin(), true)
        .unwrap();
    assert_eq!(r.server_credential_id, server_id);
    let created = r.created.expect("approval key made");
    assert_eq!(created.public_key.len(), 65);
    assert_eq!(k.st().creds[1].protect, 2, "approval key is credProtect 2");
    let mut ak = approval_key(&server_id, &created);

    // Touch only, verified by core against the stored key, counter moves.
    for round in 0..2u8 {
        let ch = [round; 32];
        let out = c
            .approval_touch(std::slice::from_ref(&ak.credential_id), &ch)
            .unwrap();
        let n = verify_approval_assertion(&ak, &ch, &out.auth_data, &out.signature).unwrap();
        assert!(n > ak.sign_count);
        ak.sign_count = n;
        // The same answer can't be replayed for another challenge or again.
        assert!(verify_approval_assertion(&ak, &ch, &out.auth_data, &out.signature).is_err());
    }
}

#[test]
fn approval_with_two_keys_blinks_only_the_holder() {
    let a = FakeKey::new(Touch::Never(Duration::from_millis(800)));
    let b = FakeKey::new(quick());
    // Key B is the only one plugged in at first: register + approval key.
    let only_b = ctap(&[&b]);
    let server_id = id_of(&only_b.register(&creation(&[]), ORIGIN, &pin()).unwrap());
    let created = only_b
        .approval_with_pin(
            RP,
            std::slice::from_ref(&server_id),
            &[1u8; 32],
            &pin(),
            true,
        )
        .unwrap()
        .created
        .unwrap();
    let blinks_a = a.st().blinks;
    let both = ctap(&[&a, &b]);
    let ch = [9u8; 32];
    let out = both
        .approval_touch(std::slice::from_ref(&created.credential_id), &ch)
        .unwrap();
    verify_approval_assertion(
        &approval_key(&server_id, &created),
        &ch,
        &out.auth_data,
        &out.signature,
    )
    .unwrap();
    assert_eq!(a.st().blinks, blinks_a, "key A was only probed silently");
}

#[test]
fn approval_touch_without_an_approval_key_says_no_credentials() {
    let k = FakeKey::new(quick());
    let c = ctap(&[&k]);
    assert_eq!(
        c.approval_touch(&[], &[0u8; 32]).unwrap_err(),
        CtapError::NoCredentials
    );
    assert_eq!(
        c.approval_touch(&[vec![1, 2, 3]], &[0u8; 32]).unwrap_err(),
        CtapError::NoCredentials
    );
}

#[test]
fn approval_with_pin_on_a_foreign_key_fails_without_making_anything() {
    let k = FakeKey::new(quick());
    let c = ctap(&[&k]);
    assert_eq!(
        c.approval_with_pin(RP, &[vec![9; 32]], &[0u8; 32], &pin(), true)
            .unwrap_err(),
        CtapError::NoCredentials
    );
    assert!(k.st().creds.is_empty());
}

#[test]
fn a_cancelled_touch_returns_at_once_and_the_next_one_works() {
    let k = FakeKey::new(Touch::After(Duration::ZERO));
    let c = Arc::new(ctap(&[&k]));
    let reg = c.register(&creation(&[]), ORIGIN, &pin()).unwrap();
    let id = decode_b64url(reg["rawId"].as_str().unwrap()).unwrap();
    // Nobody touches it; then the approval is cancelled.
    k.st().touch = Touch::Never(Duration::from_secs(20));
    let blinks = k.st().blinks;
    let t0 = std::time::Instant::now();
    let (c2, id2) = (c.clone(), id.clone());
    let waiting = std::thread::spawn(move || {
        c2.approval_with_pin(RP, &[id2], &[4; 32], &pin(), true)
            .map(|_| ())
    });
    while k.st().blinks == blinks {
        std::thread::sleep(Duration::from_millis(5));
    }
    c.cancel();
    assert_eq!(waiting.join().unwrap(), Err(CtapError::Cancelled));
    assert!(t0.elapsed() < Duration::from_secs(5));
    assert_eq!(k.st().blinks, blinks + 1, "no approval key after a cancel");
    // The next approval isn't touched by that cancel, nor by one with nothing running.
    c.cancel();
    k.st().touch = Touch::After(Duration::from_millis(20));
    c.approval_with_pin(RP, &[id], &[5; 32], &pin(), false)
        .unwrap();
}

#[test]
fn a_cancel_of_one_caller_leaves_the_others_alone() {
    let k = FakeKey::new(Touch::After(Duration::ZERO));
    let c = ctap(&[&k]);
    let reg = c.register(&creation(&[]), ORIGIN, &pin()).unwrap();
    let id = decode_b64url(reg["rawId"].as_str().unwrap()).unwrap();
    k.st().touch = Touch::After(Duration::from_millis(400));
    let blinks = k.st().blinks;
    let (mine, other) = (c.for_one(), c.for_one());
    let id2 = id.clone();
    let waiting = std::thread::spawn(move || {
        mine.approval_with_pin(RP, &[id2], &[4; 32], &pin(), false)
            .map(|_| ())
    });
    while k.st().blinks == blinks {
        std::thread::sleep(Duration::from_millis(5));
    }
    other.cancel();
    assert_eq!(waiting.join().unwrap(), Ok(()));
    // A cancelled caller starts nothing more.
    assert_eq!(
        other
            .approval_with_pin(RP, &[id], &[5; 32], &pin(), false)
            .map(|_| ()),
        Err(CtapError::Cancelled)
    );
}

#[test]
fn the_keys_not_picked_stop_blinking() {
    let a = FakeKey::new(Touch::Never(Duration::from_secs(20)));
    let b = FakeKey::new(Touch::After(Duration::from_millis(150)));
    let c = ctap(&[&a, &b]);
    c.choose().unwrap();
    // The next operation starts only when both are free again.
    let t0 = std::time::Instant::now();
    c.choose().unwrap();
    assert!(t0.elapsed() < Duration::from_secs(2));
    assert_eq!(a.st().blinks, 2);
}

#[test]
fn a_cancelled_selection_says_so() {
    let a = FakeKey::new(Touch::Never(Duration::from_secs(20)));
    let b = FakeKey::new(Touch::Never(Duration::from_secs(20)));
    let c = Arc::new(ctap(&[&a, &b]));
    let c2 = c.clone();
    let waiting = std::thread::spawn(move || c2.choose().map(|_| ()));
    while a.st().blinks + b.st().blinks < 2 {
        std::thread::sleep(Duration::from_millis(5));
    }
    c.cancel();
    assert_eq!(waiting.join().unwrap(), Err(CtapError::Cancelled));
}
