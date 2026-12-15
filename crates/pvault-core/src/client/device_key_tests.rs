//! IP-6 review M2: a row-69 key replacement whose answer is lost. The server's device list decides;
//! nothing changes locally unless it names the new key. The old key listed is final only once the
//! request's challenge window has passed (round 4); a refusal the server answered is final at once.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use p256::ecdsa::signature::Signer as _;
use serde_json::{Value, json};

use super::{KEY_SWAP_SETTLE_MS, KeySwap};
use crate::client::keyless::AndroidKeyEvidence;
use crate::client::state::{SessionToken, UnlockKeys};
use crate::client::{
    AccountState, Attestation, Client, ClientConfig, DeviceSigner, DeviceState, Error, Platform,
    Request, Response, Result, SessionKind, Transport, TransportError, key_fingerprint_text,
};
use crate::device::{SessionId, SignAlg};
use crate::encoding::{AccountId, DeviceId, encode_b64url};
use crate::kdf::{AuthKey, KdfParams, Kek};
use crate::secret::{SecretArray, SecretString};

const ACCT: AccountId = AccountId::from_bytes([1; 16]);
const DEV: DeviceId = DeviceId::from_bytes([2; 16]);

struct Key(p256::ecdsa::SigningKey);

impl Key {
    fn new(seed: u8) -> Self {
        Self(p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap())
    }
}

impl DeviceSigner for Key {
    fn sign_alg(&self) -> SignAlg {
        SignAlg::P256
    }
    fn public_key(&self) -> Vec<u8> {
        self.0
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec()
    }
    fn sign(&self, message: &[u8]) -> Result<[u8; 64]> {
        let s: p256::ecdsa::Signature = self.0.sign(message);
        Ok(s.normalize_s().to_bytes().into())
    }
}

const T0: u64 = 1_000;

/// What the fake server holds after the lost answer.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Held {
    New,
    Old,
    /// A key that is neither of the two.
    Stranger,
    /// `GET /v1/devices` can't be reached either.
    Unreachable,
}

/// How the `attest` request ends.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Attest {
    /// No answer (timeout).
    Lost,
    /// No answer, after hanging past the challenge window.
    Hung,
    /// The server answers `409 conflict`.
    Refused,
}

/// The `attest` request ends as `attest` says; the device list answers as `held` says.
#[derive(Clone)]
struct Lossy {
    held: Arc<Mutex<Held>>,
    attest: Attest,
    clock: Arc<AtomicU64>,
    old_pk: Vec<u8>,
    new_pk: Vec<u8>,
    paths: Arc<Mutex<Vec<String>>>,
}

impl Transport for Lossy {
    async fn send(&self, req: Request) -> core::result::Result<Response, TransportError> {
        self.paths.lock().unwrap().push(req.path.clone());
        let ok = |v: Value| {
            Ok(Response {
                status: 200,
                headers: vec![],
                body: serde_json::to_vec(&v).unwrap(),
            })
        };
        let held = *self.held.lock().unwrap();
        match req.path.as_str() {
            "/v1/auth/challenge" => ok(json!({ "challenge": encode_b64url(&[0xc7; 32]) })),
            "/v1/devices" if held == Held::Unreachable => Err(TransportError::Timeout),
            "/v1/devices" => {
                let stranger = Key::new(0x33).public_key();
                let pk = match held {
                    Held::New => &self.new_pk,
                    Held::Stranger => &stranger,
                    _ => &self.old_pk,
                };
                ok(json!([{
                    "device_id": encode_b64url(DEV.as_bytes()), "name": "Phone",
                    "platform": "android", "enrolled_at": 1, "quick_unlock": true,
                    "current": true, "sign_alg": 2, "key_fingerprint": key_fingerprint_text(pk),
                }]))
            }
            _ => match self.attest {
                Attest::Lost => Err(TransportError::Timeout),
                Attest::Hung => {
                    self.clock
                        .fetch_add(KEY_SWAP_SETTLE_MS + 1, Ordering::SeqCst);
                    Err(TransportError::Timeout)
                }
                Attest::Refused => Ok(Response {
                    status: 409,
                    headers: vec![],
                    body: br#"{"error":{"code":"conflict","message":""}}"#.to_vec(),
                }),
            },
        }
    }
}

fn block<F: core::future::Future>(f: F) -> F::Output {
    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    let mut f = core::pin::pin!(f);
    loop {
        if let std::task::Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

struct Case {
    client: Client<Lossy, Key>,
    transport: Lossy,
    result: Result<super::DeviceInfo>,
}

fn replace_with_lost_answer(held: Held) -> Case {
    replace(held, Attest::Lost)
}

fn replace(held: Held, attest: Attest) -> Case {
    let (old, new) = (Key::new(0x11), Key::new(0x22));
    let clock = Arc::new(AtomicU64::new(T0));
    let transport = Lossy {
        held: Arc::new(Mutex::new(held)),
        attest,
        clock: clock.clone(),
        old_pk: old.public_key(),
        new_pk: new.public_key(),
        paths: Arc::default(),
    };
    let state = DeviceState::new(
        "owner",
        ACCT,
        DEV,
        Platform::Android,
        "Phone",
        SignAlg::P256,
        old.public_key(),
    );
    let cfg = ClientConfig::new(
        "android/0.0.0",
        Arc::new(move || clock.load(Ordering::SeqCst)),
    );
    let mut client = Client::new(transport.clone(), old, cfg, state);
    client.session = Some(SessionToken {
        session_id: SessionId::from_bytes([5; 16]),
        token: Some(SecretString::from_str_copy("pvs1.synthetic")),
        kind: SessionKind::Mp,
        token_expires_at: i64::MAX,
        absolute_expires_at: i64::MAX,
        next_challenge: [0; 32],
        account_state: AccountState::Active,
    });
    client.keys = Some(UnlockKeys {
        kdf: KdfParams::new(65_536, 3, [0; 16]),
        kek: Kek::from_secret(SecretArray::from_array([3; 32])),
        auth_key: Some(AuthKey::from_secret(SecretArray::from_array([4; 32]))),
    });
    let result = block(client.attest_device_rotating(move |challenge| async move {
        let ev = Attestation::AndroidKey(AndroidKeyEvidence {
            sign_key_chain: vec![challenge.to_vec()],
            approval_key_chain: None,
        });
        Ok((new, ev))
    }));
    Case {
        client,
        transport,
        result,
    }
}

#[test]
fn a_lost_answer_the_server_applied_adopts_the_new_key() {
    let c = replace_with_lost_answer(Held::New);
    assert!(c.result.is_ok());
    assert_eq!(c.client.device.sign_pk, c.transport.new_pk);
    assert_eq!(c.client.signer.public_key(), c.transport.new_pk);
    assert_eq!(c.client.key_swap_undecided_until(), None);
    assert!(
        c.transport
            .paths
            .lock()
            .unwrap()
            .iter()
            .any(|p| p == "/v1/devices")
    );
}

#[test]
fn no_answer_and_the_old_key_listed_is_undecided_within_the_challenge_window() {
    // The request may still be in flight on the server and commit after the device list was read.
    let c = replace_with_lost_answer(Held::Old);
    assert!(matches!(c.result, Err(Error::DeviceKeySwapUnknown)));
    let until = T0 + KEY_SWAP_SETTLE_MS;
    assert_eq!(c.client.key_swap_undecided_until(), Some(until));
    assert_eq!(c.client.device.sign_pk, c.transport.old_pk);
    assert_eq!(c.client.signer.public_key(), c.transport.old_pk);
    let (state, _) = block(c.client.device_key_swap_state(&c.transport.new_pk, until)).unwrap();
    assert_eq!(state, KeySwap::Undecided);
}

#[test]
fn no_answer_and_the_old_key_listed_is_not_applied_once_the_window_passed() {
    let c = replace_with_lost_answer(Held::Old);
    let until = c.client.key_swap_undecided_until().unwrap();
    c.transport.clock.store(until + 1, Ordering::SeqCst);
    let (state, info) = block(c.client.device_key_swap_state(&c.transport.new_pk, until)).unwrap();
    assert_eq!(state, KeySwap::NotApplied);
    assert!(info.is_some());
    // A request that hung past the window itself: the old key listed is final at once.
    let c = replace(Held::Old, Attest::Hung);
    assert_eq!(c.result.unwrap_err().code(), "transport_timeout");
    assert_eq!(c.client.device.sign_pk, c.transport.old_pk);
}

#[test]
fn a_refusal_the_server_answered_is_final_without_asking_the_list() {
    let c = replace(Held::New, Attest::Refused);
    assert!(matches!(c.result, Err(Error::Api(ref a)) if a.status == 409 && a.is("conflict")));
    assert_eq!(c.client.device.sign_pk, c.transport.old_pk);
    assert!(
        !c.transport
            .paths
            .lock()
            .unwrap()
            .iter()
            .any(|p| p == "/v1/devices")
    );
}

#[test]
fn a_list_naming_neither_key_decides_nothing_and_is_no_error() {
    let c = replace_with_lost_answer(Held::Stranger);
    assert!(matches!(c.result, Err(Error::DeviceKeySwapUnknown)));
    assert_eq!(c.client.device.sign_pk, c.transport.old_pk);
    let (state, _) = block(c.client.device_key_swap_state(&c.transport.new_pk, 0)).unwrap();
    assert_eq!(state, KeySwap::Neither);
}

#[test]
fn an_unreadable_device_list_decides_nothing_until_asked_again() {
    let mut c = replace_with_lost_answer(Held::Unreachable);
    assert!(matches!(c.result, Err(Error::DeviceKeySwapUnknown)));
    assert_eq!(c.client.device.sign_pk, c.transport.old_pk);
    // Later the list is readable and names the new key: adopt it then.
    *c.transport.held.lock().unwrap() = Held::New;
    let until = c.client.key_swap_undecided_until().unwrap();
    let (state, _) = block(c.client.device_key_swap_state(&c.transport.new_pk, until)).unwrap();
    assert_eq!(state, KeySwap::Applied);
    c.client.adopt_device_key(Key::new(0x22)).unwrap();
    assert_eq!(c.client.device.sign_pk, c.transport.new_pk);
    // A settled swap leaves no undecided marker behind (IP-9 review L11).
    assert_eq!(c.client.key_swap_undecided_until(), None);
    // An unreadable list is the only error.
    *c.transport.held.lock().unwrap() = Held::Unreachable;
    assert!(block(c.client.device_key_swap_state(&c.transport.new_pk, until)).is_err());
}
