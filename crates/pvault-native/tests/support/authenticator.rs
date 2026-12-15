//! A synthetic YubiKey for the extension harness and its test: a test attestation CA the in-process
//! server is told to trust, P-256 credentials, `packed` registrations and assertions with UP+UV and
//! no BE/BS (the flags a YubiKey 5 sets). A dev-only copy of the parts of
//! `crates/pvault-server/tests/signup_webauthn_support` and `crates/pvault-daemon/tests/support/
//! authenticator.rs` needed here: neither can be included by `#[path]` (they depend on the server
//! tests' `common` app and on the daemon's `SecurityKeys` types).

#![allow(dead_code)] // each includer uses a different part

use std::sync::OnceLock;
use std::time::Duration;

use ciborium::value::Value as Cbor;
use p256::ecdsa::{DerSignature, Signature, SigningKey, signature::Signer};
use p256::pkcs8::EncodePrivateKey;
use pvault_core::encoding::encode_b64url;
use pvault_core::rng::{OsRng, SecureRng};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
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

/// RP ID (api.md §2).
pub const RP_ID: &str = pvault_core::client::RP_ID;
/// The Linux raw-CTAP origin label (server config default `linux_origin`).
pub const LINUX_ORIGIN: &str = "https://linux.pvault.invalid";
/// MDS: "YubiKey 5 Series with NFC" (on the server's allowlist).
const YK_AAGUID: [u8; 16] = [
    0xd7, 0x78, 0x1e, 0x5d, 0xe3, 0x53, 0x46, 0xaa, 0xaf, 0xe2, 0x3c, 0xa4, 0x9f, 0x13, 0x33, 0x2a,
];
/// UP | UV (no BE, no BS).
const FLAGS: u8 = 0x01 | 0x04;
/// AT.
const FLAG_AT: u8 = 0x40;

fn rand<const N: usize>() -> [u8; N] {
    OsRng.array::<N>().expect("os rng")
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
    let spki = SubjectPublicKeyInfoOwned::from_key(subject_key.verifying_key()).expect("spki");
    let serial = SerialNumber::new(&rand::<8>()[..]).expect("serial");
    let validity = Validity::from_now(Duration::from_secs(10 * 365 * 86_400)).expect("validity");
    let b = CertificateBuilder::new(profile, serial, validity, spki).expect("builder");
    b.build::<_, DerSignature>(signer)
        .expect("sign cert")
        .to_der()
        .expect("cert der")
}

/// The CA, made once per process and trusted by the in-process server.
fn ca() -> &'static TestCa {
    static CA: OnceLock<TestCa> = OnceLock::new();
    CA.get_or_init(|| {
        let root_key = SigningKey::from_slice(&rand::<32>()).expect("key");
        let leaf_key = SigningKey::from_slice(&rand::<32>()).expect("key");
        let root_name: Name = "CN=pvault ext harness test root,O=pvault tests,C=XX"
            .parse()
            .expect("name");
        let leaf_name: Name =
            "CN=pvault ext harness attestation,OU=Authenticator Attestation,O=pvault tests,C=XX"
                .parse()
                .expect("name");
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

/// Registers the test CA with the server. Call **before** the server starts: the relying party
/// copies the CA list when it is built.
pub fn trust_ca() {
    ca();
}

/// One credential on a synthetic YubiKey.
pub struct Key {
    /// Credential id.
    pub cred_id: Vec<u8>,
    /// Credential key.
    pub sk: SigningKey,
    /// The last sign counter reported (the next assertion reports one more).
    pub counter: u32,
}

impl Default for Key {
    fn default() -> Self {
        Self::new()
    }
}

impl Key {
    /// A fresh credential.
    pub fn new() -> Self {
        Self {
            cred_id: rand::<32>().to_vec(),
            sk: SigningKey::from_slice(&rand::<32>()).expect("key"),
            counter: 0,
        }
    }

    /// The credential id as base64url.
    pub fn id_b64(&self) -> String {
        encode_b64url(&self.cred_id)
    }

    /// The private key as PKCS#8 DER (what CDP `WebAuthn.addCredential` takes).
    pub fn pkcs8_der(&self) -> Vec<u8> {
        self.sk.to_pkcs8_der().expect("pkcs8").as_bytes().to_vec()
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
        ciborium::into_writer(&m, &mut out).expect("cbor");
        out
    }

    /// A registration response (`toJSON()` form) for creation `options`, made at `origin`.
    pub fn register(&self, options: &Value, origin: &str) -> Value {
        let challenge = options["challenge"].as_str().unwrap_or_default();
        let cdj = serde_json::to_vec(&json!({
            "type": "webauthn.create", "challenge": challenge, "origin": origin, "crossOrigin": false
        }))
        .expect("json");
        let mut ad = sha256(RP_ID.as_bytes()).to_vec();
        ad.push(FLAGS | FLAG_AT);
        ad.extend(self.counter.to_be_bytes());
        ad.extend(YK_AAGUID);
        ad.extend(
            u16::try_from(self.cred_id.len())
                .expect("id length")
                .to_be_bytes(),
        );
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
        ciborium::into_writer(&ao, &mut ao_bytes).expect("cbor");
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

    /// An assertion response for request `options`, made at `origin` (counter + 1).
    pub fn assert(&mut self, options: &Value, origin: &str) -> Value {
        self.counter += 1;
        let challenge = options["challenge"].as_str().unwrap_or_default();
        let cdj = serde_json::to_vec(&json!({
            "type": "webauthn.get", "challenge": challenge, "origin": origin, "crossOrigin": false
        }))
        .expect("json");
        let mut ad = sha256(RP_ID.as_bytes()).to_vec();
        ad.push(FLAGS);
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
