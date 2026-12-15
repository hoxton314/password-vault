//! A synthetic FIDO2 authenticator for the backend tests: a **dev-only copy** of the parts of
//! `crates/pvault-server/tests/signup_webauthn_support` the daemon needs (a test attestation CA the
//! server is told to trust, P-256 credentials, `packed` registrations, assertions). That module
//! can't be included by `#[path]` here because it depends on the server tests' `common` app.
//! Behind the daemon's [`SecurityKeys`] seam it plays the plugged-in YubiKey.

#![allow(dead_code)] // each test uses a different part

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use ciborium::value::Value as Cbor;
use p256::ecdsa::{DerSignature, Signature, SigningKey, signature::Signer};
use pvault_core::device::approval::{APPROVAL_RP_ID, approval_client_data_hash};
use pvault_core::encoding::encode_b64url;
use pvault_core::rng::{OsRng, SecureRng};
use pvault_core::secret::SecretString;
use pvault_daemon::backend::{KeyError, NewApprovalKey, SecurityKeys, TouchApproval, TouchOutcome};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::sync::atomic::AtomicBool;
use x509_cert::builder::profile::BuilderProfile;
use x509_cert::builder::{Builder, CertificateBuilder};
use x509_cert::certificate::TbsCertificate;
use x509_cert::der::Encode;
use x509_cert::ext::Extension;
use x509_cert::ext::ToExtension;
use x509_cert::ext::pkix::{BasicConstraints, KeyUsage, KeyUsages};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{SubjectPublicKeyInfoOwned, SubjectPublicKeyInfoRef};
use x509_cert::time::Validity;

/// RP ID.
const RP_ID: &str = pvault_core::client::RP_ID;
/// MDS: "YubiKey 5 Series with NFC" (on the server's allowlist).
const YK_AAGUID: [u8; 16] = [
    0xd7, 0x78, 0x1e, 0x5d, 0xe3, 0x53, 0x46, 0xaa, 0xaf, 0xe2, 0x3c, 0xa4, 0x9f, 0x13, 0x33, 0x2a,
];
/// The PIN every synthetic key has.
pub const PIN: &str = "246810";

fn rand<const N: usize>() -> [u8; N] {
    OsRng.array::<N>().unwrap()
}

fn sha256(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

struct TestCa {
    leaf_der: Vec<u8>,
    leaf_key: SigningKey,
}

struct Profile {
    issuer: Name,
    subject: Name,
    ca: bool,
}

impl BuilderProfile for Profile {
    fn get_issuer(&self, _subject: &Name) -> Name {
        self.issuer.clone()
    }
    fn get_subject(&self) -> Name {
        self.subject.clone()
    }
    fn build_extensions(
        &self,
        _spk: SubjectPublicKeyInfoRef<'_>,
        _issuer_spk: SubjectPublicKeyInfoRef<'_>,
        tbs: &TbsCertificate,
    ) -> x509_cert::builder::Result<Vec<Extension>> {
        let mut v: Vec<Extension> = Vec::new();
        let bc = BasicConstraints {
            ca: self.ca,
            path_len_constraint: None,
        };
        v.push((&bc).to_extension(tbs.subject(), &v)?);
        let ku = if self.ca {
            KeyUsage(KeyUsages::KeyCertSign | KeyUsages::CRLSign)
        } else {
            KeyUsage(KeyUsages::DigitalSignature.into())
        };
        v.push((&ku).to_extension(tbs.subject(), &v)?);
        Ok(v)
    }
}

fn cert(profile: Profile, subject_key: &SigningKey, signer: &SigningKey) -> Vec<u8> {
    let spki = SubjectPublicKeyInfoOwned::from_key(subject_key.verifying_key()).unwrap();
    let serial = SerialNumber::new(&rand::<8>()[..]).unwrap();
    let validity = Validity::from_now(Duration::from_secs(10 * 365 * 86_400)).unwrap();
    let b = CertificateBuilder::new(profile, serial, validity, spki).unwrap();
    b.build::<_, DerSignature>(signer)
        .unwrap()
        .to_der()
        .unwrap()
}

/// The CA, made once per test binary and trusted by the in-process server.
fn ca() -> &'static TestCa {
    static CA: OnceLock<TestCa> = OnceLock::new();
    CA.get_or_init(|| {
        let root_key = SigningKey::from_slice(&rand::<32>()).unwrap();
        let leaf_key = SigningKey::from_slice(&rand::<32>()).unwrap();
        let root_name: Name = "CN=pvault daemon test root,O=pvault tests,C=XX"
            .parse()
            .unwrap();
        let leaf_name: Name =
            "CN=pvault daemon test attestation,OU=Authenticator Attestation,O=pvault tests,C=XX"
                .parse()
                .unwrap();
        let root_der = cert(
            Profile {
                issuer: root_name.clone(),
                subject: root_name.clone(),
                ca: true,
            },
            &root_key,
            &root_key,
        );
        let leaf_der = cert(
            Profile {
                issuer: root_name,
                subject: leaf_name,
                ca: false,
            },
            &leaf_key,
            &root_key,
        );
        pvault_server::webauthn::trust_test_ca(&root_der);
        TestCa { leaf_der, leaf_key }
    })
}

/// Registers the test CA with the server (call before the first registration).
pub fn trust_ca() {
    ca();
}

/// One credential.
struct Key {
    cred_id: Vec<u8>,
    sk: SigningKey,
    counter: u32,
    /// The local approval key (crypto.md §8.4), once made: id, key, counter.
    approval: Option<(Vec<u8>, SigningKey, u32)>,
}

impl Key {
    fn new() -> Self {
        Self {
            cred_id: rand::<32>().to_vec(),
            sk: SigningKey::from_slice(&rand::<32>()).unwrap(),
            counter: 0,
            approval: None,
        }
    }

    fn id_b64(&self) -> String {
        encode_b64url(&self.cred_id)
    }

    fn cose(&self) -> Vec<u8> {
        let pt = self.sk.verifying_key().to_sec1_point(false);
        let b = pt.as_bytes();
        let m = Cbor::Map(vec![
            (Cbor::Integer(1.into()), Cbor::Integer(2.into())),
            (Cbor::Integer(3.into()), Cbor::Integer((-7).into())),
            (Cbor::Integer((-1).into()), Cbor::Integer(1.into())),
            (Cbor::Integer((-2).into()), Cbor::Bytes(b[1..33].to_vec())),
            (Cbor::Integer((-3).into()), Cbor::Bytes(b[33..65].to_vec())),
        ]);
        let mut out = Vec::new();
        ciborium::into_writer(&m, &mut out).unwrap();
        out
    }

    fn register(&self, options: &Value, origin: &str) -> Value {
        let challenge = options["challenge"].as_str().unwrap().to_owned();
        let cdj = serde_json::to_vec(&json!({
            "type": "webauthn.create", "challenge": challenge, "origin": origin, "crossOrigin": false
        }))
        .unwrap();
        let mut ad = sha256(RP_ID.as_bytes()).to_vec();
        ad.push(0x01 | 0x04 | 0x40); // UP, UV, AT
        ad.extend(self.counter.to_be_bytes());
        ad.extend(YK_AAGUID);
        ad.extend(u16::try_from(self.cred_id.len()).unwrap().to_be_bytes());
        ad.extend(&self.cred_id);
        ad.extend(self.cose());
        let mut tbs = ad.clone();
        tbs.extend(sha256(&cdj));
        let ca = ca();
        let sig: Signature = ca.leaf_key.sign(&tbs);
        let att_stmt = Cbor::Map(vec![
            (Cbor::Text("alg".into()), Cbor::Integer((-7).into())),
            (
                Cbor::Text("sig".into()),
                Cbor::Bytes(sig.to_der().as_bytes().to_vec()),
            ),
            (
                Cbor::Text("x5c".into()),
                Cbor::Array(vec![Cbor::Bytes(ca.leaf_der.clone())]),
            ),
        ]);
        let ao = Cbor::Map(vec![
            (Cbor::Text("fmt".into()), Cbor::Text("packed".into())),
            (Cbor::Text("attStmt".into()), att_stmt),
            (Cbor::Text("authData".into()), Cbor::Bytes(ad)),
        ]);
        let mut ao_bytes = Vec::new();
        ciborium::into_writer(&ao, &mut ao_bytes).unwrap();
        json!({
            "id": self.id_b64(), "rawId": self.id_b64(), "type": "public-key",
            "response": {
                "attestationObject": encode_b64url(&ao_bytes),
                "clientDataJSON": encode_b64url(&cdj),
                "transports": ["usb"],
            },
            "authenticatorAttachment": "cross-platform",
            "clientExtensionResults": {},
        })
    }

    fn assert(&mut self, options: &Value, origin: &str) -> Value {
        self.counter += 1;
        let challenge = options["challenge"].as_str().unwrap().to_owned();
        let cdj = serde_json::to_vec(&json!({
            "type": "webauthn.get", "challenge": challenge, "origin": origin, "crossOrigin": false
        }))
        .unwrap();
        let mut ad = sha256(RP_ID.as_bytes()).to_vec();
        ad.push(0x01 | 0x04); // UP, UV
        ad.extend(self.counter.to_be_bytes());
        let mut tbs = ad.clone();
        tbs.extend(sha256(&cdj));
        let sig: Signature = self.sk.sign(&tbs);
        json!({
            "id": self.id_b64(), "rawId": self.id_b64(), "type": "public-key",
            "response": {
                "authenticatorData": encode_b64url(&ad),
                "clientDataJSON": encode_b64url(&cdj),
                "signature": encode_b64url(sig.to_der().as_bytes()),
                "userHandle": null,
            },
            "clientExtensionResults": {},
        })
    }
}

/// A drawer of synthetic YubiKeys: a registration makes a new key and "plugs it in"; assertions use
/// the plugged-in key. Counts the ceremonies.
#[derive(Default)]
pub struct SyntheticKeys {
    keys: Mutex<Vec<Key>>,
    plugged: AtomicUsize,
    /// Registrations done.
    pub registrations: AtomicUsize,
    /// Assertions done.
    pub assertions: AtomicUsize,
    /// D46 approval touches answered.
    pub approvals: AtomicUsize,
    /// Behave like the libfido2 backend with approval keys (crypto.md §8.4): a PIN approval makes
    /// one, later approvals on that key need only a touch. Off by default (credProtect 3 only:
    /// every approval asks the PIN), which the older tests count on.
    pub approval_keys: AtomicBool,
    /// Approvals answered by a touch on an approval key (no PIN).
    pub touch_approvals: AtomicUsize,
    /// Make the next touch answers sign the wrong bytes (a forged approval).
    pub forge: AtomicBool,
    /// The next this many approval touch waits end in the key's own timeout (nobody touched).
    pub untouched: AtomicUsize,
    /// A registration leaves the plugged key as it was (a new key registered, then a step-up by
    /// one already on the account, as in a bound key add).
    pub keep_plugged: AtomicBool,
}

impl SyntheticKeys {
    /// Plugs in key number `i` (registration order).
    pub fn plug(&self, i: usize) {
        self.plugged.store(i, Ordering::SeqCst);
    }

    /// Nobody touches this time (see [`untouched`](Self::untouched)).
    fn no_touch(&self) -> Result<(), KeyError> {
        match self
            .untouched
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
        {
            Ok(_) => Err(KeyError::Timeout),
            Err(_) => Ok(()),
        }
    }

    fn check_pin(pin: &SecretString) -> Result<(), KeyError> {
        if pin.expose_secret() == PIN {
            Ok(())
        } else {
            Err(KeyError::WrongPin {
                attempts_left: Some(7),
            })
        }
    }
}

impl SecurityKeys for SyntheticKeys {
    fn register(
        &self,
        options: &Value,
        origin: &str,
        pin: &SecretString,
    ) -> Result<Value, KeyError> {
        Self::check_pin(pin)?;
        let k = Key::new();
        let cred = k.register(options, origin);
        let mut keys = self.keys.lock().unwrap();
        keys.push(k);
        if !self.keep_plugged.load(Ordering::SeqCst) {
            self.plugged.store(keys.len() - 1, Ordering::SeqCst);
        }
        self.registrations.fetch_add(1, Ordering::SeqCst);
        Ok(cred)
    }

    fn assert(&self, options: &Value, origin: &str, pin: &SecretString) -> Result<Value, KeyError> {
        Self::check_pin(pin)?;
        let mut keys = self.keys.lock().unwrap();
        let i = self.plugged.load(Ordering::SeqCst);
        let k = keys.get_mut(i).ok_or(KeyError::NoDevice)?;
        self.assertions.fetch_add(1, Ordering::SeqCst);
        Ok(k.assert(options, origin))
    }

    /// Like a credProtect-3 YubiKey: no user-presence-only answer, so the daemon must ask the PIN.
    fn approve_with_touch(
        &self,
        request: &TouchApproval,
        pin: Option<&SecretString>,
    ) -> Result<TouchOutcome, KeyError> {
        let on = self.approval_keys.load(Ordering::SeqCst);
        let mut keys = self.keys.lock().unwrap();
        let i = self.plugged.load(Ordering::SeqCst);
        let k = keys.get_mut(i).ok_or(KeyError::NoDevice)?;
        let Some(pin) = pin else {
            // Touch only: an approval key named in the request, else the PIN is needed.
            let Some((id, sk, counter)) = k
                .approval
                .as_mut()
                .filter(|(id, _, _)| on && request.approval_ids.contains(id))
            else {
                return Err(KeyError::PinRequired);
            };
            self.no_touch()?;
            *counter += 1;
            let mut ad = sha256(APPROVAL_RP_ID.as_bytes()).to_vec();
            ad.push(0x01); // UP only
            ad.extend(counter.to_be_bytes());
            let mut tbs = ad.clone();
            let ch = if self.forge.load(Ordering::SeqCst) {
                [0u8; 32]
            } else {
                request.challenge
            };
            tbs.extend(approval_client_data_hash(&ch));
            let sig: Signature = sk.sign(&tbs);
            self.approvals.fetch_add(1, Ordering::SeqCst);
            self.touch_approvals.fetch_add(1, Ordering::SeqCst);
            return Ok(TouchOutcome::ApprovalKey {
                credential_id: id.clone(),
                authenticator_data: ad,
                signature: sig.to_der().as_bytes().to_vec(),
            });
        };
        Self::check_pin(pin)?;
        assert_eq!(request.rp_id, RP_ID);
        if !request.credential_ids.contains(&k.cred_id) {
            return Err(KeyError::NoCredentials);
        }
        self.no_touch()?;
        self.approvals.fetch_add(1, Ordering::SeqCst);
        let approved_at = std::time::Instant::now();
        let created = (on && request.create_approval_key).then(|| {
            let id = rand::<32>().to_vec();
            let sk = SigningKey::from_slice(&rand::<32>()).unwrap();
            let pk = sk.verifying_key().to_sec1_point(false).as_bytes().to_vec();
            k.approval = Some((id.clone(), sk, 0));
            NewApprovalKey {
                credential_id: id,
                public_key: pk,
                sign_count: 0,
            }
        });
        Ok(TouchOutcome::Verified {
            server_credential_id: k.cred_id.clone(),
            created,
            approved_at: Some(approved_at),
        })
    }
}
