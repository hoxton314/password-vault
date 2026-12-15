//! A synthetic WebAuthn authenticator for the sign-up / WebAuthn tests (after the Phase 2 spike,
//! research/webauthn-spike.md): P-256 credential keys, `packed` attestation signed by a **throwaway
//! test CA** generated at run time (never checked in, never in the production allowlist: it is only
//! trusted through `pvault_server::webauthn::trust_test_ca`, which exists only with `test-support`),
//! with origin, rpIdHash, UP/UV/BE/BS flags, AAGUID, attestation format and sign counter set per case.
//!
//! Also: a complete synthetic sign-up (real `UserKeyBundle`, signed manifests made with
//! `pvault-core`; grant and item ciphertext are random bytes of the right lengths, which the server
//! can't tell apart).

#![allow(dead_code)]

use std::sync::OnceLock;
use std::time::Duration;

use ciborium::value::Value as Cbor;
use http::Method;
use p256::ecdsa::{DerSignature, Signature, SigningKey, signature::Signer};
use pvault_core::device::{Purpose, SignAlg};
use pvault_core::encoding::{AccountId, DeviceId, ItemId, VaultId, decode_b64url, encode_b64url};
use pvault_core::kdf::{AuthKey, KdfParams, Kek, RecoveryAuthKey, RecoveryWrapKey};
use pvault_core::keys::{BundleKekAd, BundleRecoveryAd, UserKeyBundle};
use pvault_core::manifest::{
    AccountManifestBody, AccountManifestKind, AccountVaultEntry, BundleBlobs, ItemRecordRef,
    VaultItemEntry, VaultManifestBody, record_hash, sign_account_manifest, sign_vault_manifest,
};
use pvault_core::rng::{OsRng, SecureRng};
use pvault_server::http::role::Platform;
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

use crate::common::{TestApp, TestDevice, TestResponse};

/// RP ID.
pub const RP_ID: &str = pvault_core::client::RP_ID;
/// Web origin.
pub const WEB: &str = pvault_core::client::WEB_ORIGIN;
/// Linux raw-CTAP label.
pub const LINUX: &str = "https://linux.pvault.invalid";
/// A synthetic extension origin (configured only by [`app_with_extension`]).
pub const EXT: &str = "chrome-extension://abcdefghijklmnopabcdefghijklmnop";
/// MDS: "YubiKey 5 Series with NFC", firmware 5.7.4 (on the allowlist).
pub const YK_AAGUID: &str = "d7781e5d-e353-46aa-afe2-3ca49f13332a";
/// MDS: Google Password Manager (not on the allowlist).
pub const OTHER_AAGUID: &str = "ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4";

fn aaguid_bytes(s: &str) -> [u8; 16] {
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    let mut out = [0u8; 16];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

fn rand<const N: usize>() -> [u8; N] {
    OsRng.array::<N>().unwrap()
}

fn sha256(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

// --- test CA ----------------------------------------------------------------------------------------

/// A throwaway attestation CA: a root and one `packed` attestation leaf with its key.
pub struct TestCa {
    /// Root certificate (DER).
    pub root_der: Vec<u8>,
    /// Attestation certificate (DER), issued by the root.
    pub leaf_der: Vec<u8>,
    /// The attestation key.
    pub leaf_key: SigningKey,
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
    let c = b.build::<_, DerSignature>(signer).unwrap();
    c.to_der().unwrap()
}

fn make_ca(label: &str) -> TestCa {
    let root_key = SigningKey::from_slice(&rand::<32>()).unwrap();
    let leaf_key = SigningKey::from_slice(&rand::<32>()).unwrap();
    let root_name: Name = format!("CN=pvault test root {label},O=pvault tests,C=XX")
        .parse()
        .unwrap();
    let leaf_name: Name = format!(
        "CN=pvault test attestation {label},OU=Authenticator Attestation,O=pvault tests,C=XX"
    )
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
    TestCa {
        root_der,
        leaf_der,
        leaf_key,
    }
}

/// The CA the server trusts in tests (registered once per test binary).
pub fn trusted_ca() -> &'static TestCa {
    static CA: OnceLock<TestCa> = OnceLock::new();
    CA.get_or_init(|| {
        let ca = make_ca("trusted");
        pvault_server::webauthn::trust_test_ca(&ca.root_der);
        ca
    })
}

/// A CA the server never trusts.
pub fn untrusted_ca() -> &'static TestCa {
    static CA: OnceLock<TestCa> = OnceLock::new();
    CA.get_or_init(|| make_ca("untrusted"))
}

/// A test app whose server trusts [`trusted_ca`].
pub async fn app() -> TestApp {
    trusted_ca();
    TestApp::new().await
}

/// As [`app`], with the extension origin [`EXT`] configured.
pub async fn app_with_extension() -> TestApp {
    trusted_ca();
    TestApp::with_config(|c| c.webauthn.extension_origin = Some(EXT.into())).await
}

// --- authenticator ----------------------------------------------------------------------------------

/// Attestation format of a registration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fmt {
    /// `packed` with `x5c` from the given CA.
    Packed,
    /// `packed` self-attestation (no `x5c`).
    PackedSelf,
    /// `none`.
    None,
}

/// What the synthetic authenticator puts in its response.
#[derive(Debug, Clone)]
pub struct Knobs {
    /// `clientDataJSON.origin`.
    pub origin: String,
    /// RP ID hashed into `rpIdHash`.
    pub rp_id: String,
    /// UP flag.
    pub up: bool,
    /// UV flag.
    pub uv: bool,
    /// BE flag.
    pub be: bool,
    /// BS flag.
    pub bs: bool,
    /// AAGUID.
    pub aaguid: [u8; 16],
    /// Attestation format.
    pub fmt: Fmt,
    /// Use the untrusted CA.
    pub untrusted: bool,
    /// Sign counter of an assertion: 1 (the default) = the key's next counter; any other value is
    /// sent as is (0 = an authenticator without a counter).
    pub counter: u32,
    /// Replace the challenge.
    pub challenge: Option<String>,
}

impl Knobs {
    /// A valid response for `origin`.
    pub fn ok(origin: &str) -> Self {
        Self {
            origin: origin.into(),
            rp_id: RP_ID.into(),
            up: true,
            uv: true,
            be: false,
            bs: false,
            aaguid: aaguid_bytes(YK_AAGUID),
            fmt: Fmt::Packed,
            untrusted: false,
            counter: 1,
            challenge: None,
        }
    }

    /// The origin the server allows for `platform`.
    pub fn for_platform(p: Platform) -> Self {
        Self::ok(match p {
            Platform::Linux | Platform::Cli => LINUX,
            Platform::Extension => EXT,
            _ => WEB,
        })
    }

    /// With another AAGUID.
    pub fn aaguid(mut self, s: &str) -> Self {
        self.aaguid = aaguid_bytes(s);
        self
    }

    fn flags(&self, at: bool) -> u8 {
        u8::from(self.up)
            | (u8::from(self.uv) << 2)
            | (u8::from(self.be) << 3)
            | (u8::from(self.bs) << 4)
            | (u8::from(at) << 6)
    }
}

/// A credential on the synthetic authenticator.
pub struct Key {
    /// Credential id.
    pub cred_id: Vec<u8>,
    /// Credential key.
    pub sk: SigningKey,
    /// The next counter it reports (incremented by [`Key::assert`]).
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
            sk: SigningKey::from_slice(&rand::<32>()).unwrap(),
            counter: 0,
        }
    }

    /// The credential id as base64url.
    pub fn id_b64(&self) -> String {
        encode_b64url(&self.cred_id)
    }

    /// The COSE_Key the authenticator reports (CTAP2 canonical order).
    pub fn cose(&self) -> Vec<u8> {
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

    /// A registration response (`toJSON()` form) for creation `options`.
    pub fn register(&self, options: &Value, k: &Knobs) -> Value {
        let challenge = k
            .challenge
            .clone()
            .unwrap_or_else(|| options["challenge"].as_str().unwrap().to_owned());
        let cdj = serde_json::to_vec(&json!({
            "type": "webauthn.create", "challenge": challenge, "origin": k.origin, "crossOrigin": false
        }))
        .unwrap();
        let mut ad = sha256(k.rp_id.as_bytes()).to_vec();
        ad.push(k.flags(true));
        ad.extend(self.counter.to_be_bytes());
        ad.extend(k.aaguid);
        ad.extend(u16::try_from(self.cred_id.len()).unwrap().to_be_bytes());
        ad.extend(&self.cred_id);
        ad.extend(self.cose());
        let mut tbs = ad.clone();
        tbs.extend(sha256(&cdj));
        let ca = if k.untrusted {
            untrusted_ca()
        } else {
            trusted_ca()
        };
        let att_stmt = match k.fmt {
            Fmt::Packed => {
                let sig: Signature = ca.leaf_key.sign(&tbs);
                Cbor::Map(vec![
                    (Cbor::Text("alg".into()), Cbor::Integer((-7).into())),
                    (
                        Cbor::Text("sig".into()),
                        Cbor::Bytes(sig.to_der().as_bytes().to_vec()),
                    ),
                    (
                        Cbor::Text("x5c".into()),
                        Cbor::Array(vec![Cbor::Bytes(ca.leaf_der.clone())]),
                    ),
                ])
            }
            Fmt::PackedSelf => {
                let sig: Signature = self.sk.sign(&tbs);
                Cbor::Map(vec![
                    (Cbor::Text("alg".into()), Cbor::Integer((-7).into())),
                    (
                        Cbor::Text("sig".into()),
                        Cbor::Bytes(sig.to_der().as_bytes().to_vec()),
                    ),
                ])
            }
            Fmt::None => Cbor::Map(vec![]),
        };
        let fmt = if k.fmt == Fmt::None { "none" } else { "packed" };
        let ao = Cbor::Map(vec![
            (Cbor::Text("fmt".into()), Cbor::Text(fmt.into())),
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
            // Extra fields of a browser's `toJSON()`, ignored by the server.
            "authenticatorAttachment": "cross-platform",
            "clientExtensionResults": {},
        })
    }

    /// An assertion response for request `options` (see [`Knobs::counter`]).
    pub fn assert(&mut self, options: &Value, k: &Knobs) -> Value {
        let counter = if k.counter != 1 {
            k.counter
        } else {
            self.counter += 1;
            self.counter
        };
        let challenge = k
            .challenge
            .clone()
            .unwrap_or_else(|| options["challenge"].as_str().unwrap().to_owned());
        let cdj = serde_json::to_vec(&json!({
            "type": "webauthn.get", "challenge": challenge, "origin": k.origin, "crossOrigin": false
        }))
        .unwrap();
        let mut ad = sha256(k.rp_id.as_bytes()).to_vec();
        ad.push(k.flags(false));
        ad.extend(counter.to_be_bytes());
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

/// `POST /v1/ceremonies/{id}` with `{credential}`.
pub async fn post_credential(app: &TestApp, ceremony: &Value, credential: Value) -> TestResponse {
    let id = ceremony["ceremony_id"].as_str().unwrap();
    app.req(Method::POST, &format!("/v1/ceremonies/{id}"))
        .json(&json!({ "credential": credential }))
        .send()
        .await
}

/// `GET /v1/ceremonies/{id}`.
pub async fn get_ceremony(app: &TestApp, ceremony_id: &str) -> TestResponse {
    app.req(Method::GET, &format!("/v1/ceremonies/{ceremony_id}"))
        .send()
        .await
}

// --- sign-up -----------------------------------------------------------------------------------------

/// A setup token as the deploy script makes it (D41): 32 random bytes, base64url, and the hash it
/// stores (raw SHA-256 of the 32 bytes).
pub fn setup_token() -> (String, [u8; 32]) {
    let raw = rand::<32>();
    (encode_b64url(&raw), sha256(&raw))
}

/// Stores the setup-token hash as the start-up code does.
pub fn install_token(app: &TestApp, hash: [u8; 32]) {
    app.db(move |c| {
        pvault_server::db::meta::set(c, pvault_server::db::meta::SETUP_TOKEN_HASH, &hash)
    });
}

/// Everything a client makes for sign-up (api.md §3), synthetic.
pub struct SignupKit {
    /// Account id.
    pub account_id: AccountId,
    /// Username.
    pub username: String,
    /// First device.
    pub device: TestDevice,
    /// `AuthKey`.
    pub auth_key: AuthKey,
    /// `RecoveryAuthKey`.
    pub recovery_auth_key: RecoveryAuthKey,
    /// `KdfParams`.
    pub kdf_params: KdfParams,
    /// The bundle.
    pub bundle: UserKeyBundle,
    /// `bundle_kek`.
    pub bundle_kek: Vec<u8>,
    /// `bundle_recovery`.
    pub bundle_recovery: Vec<u8>,
    /// Vault id.
    pub vault_id: VaultId,
    /// Grant (random, 1168 B).
    pub grant: Vec<u8>,
    /// The `vault_settings` item.
    pub item_id: ItemId,
    /// Its wrapped key.
    pub wrapped_item_key: [u8; 72],
    /// Its overview.
    pub overview: Vec<u8>,
    /// Its details.
    pub details: Vec<u8>,
    /// Signed `VaultManifest` seq 1.
    pub vault_manifest: Vec<u8>,
    /// Signed `AccountManifest` seq 1.
    pub account_manifest: Vec<u8>,
}

impl SignupKit {
    /// A fresh kit for a `platform` device.
    pub fn new(platform: Platform) -> Self {
        let mut rng = OsRng;
        let device = TestDevice::new(platform);
        let account_id = AccountId::random(&mut rng).unwrap();
        let kek = Kek::random(&mut rng).unwrap();
        let rwk = RecoveryWrapKey::random(&mut rng).unwrap();
        let kdf_params = KdfParams::default_with_fresh_salt(&mut rng).unwrap();
        let bundle = UserKeyBundle::generate(&mut rng).unwrap();
        let bundle_kek = bundle
            .seal_kek(
                &kek,
                &BundleKekAd {
                    account_id,
                    user_key_epoch: 1,
                    kdf_params,
                },
                &mut rng,
            )
            .unwrap()
            .to_vec();
        let bundle_recovery = bundle
            .seal_recovery(
                &rwk,
                &BundleRecoveryAd {
                    account_id,
                    user_key_epoch: 1,
                    recovery_gen: 1,
                },
                &mut rng,
            )
            .unwrap()
            .to_vec();
        let mut kit = Self {
            account_id,
            username: "owner".into(),
            device,
            auth_key: AuthKey::random(&mut rng).unwrap(),
            recovery_auth_key: RecoveryAuthKey::random(&mut rng).unwrap(),
            kdf_params,
            bundle,
            bundle_kek,
            bundle_recovery,
            vault_id: VaultId::random(&mut rng).unwrap(),
            grant: {
                let mut g = vec![0u8; 1168];
                OsRng.try_fill(&mut g).unwrap();
                g
            },
            item_id: ItemId::random(&mut rng).unwrap(),
            wrapped_item_key: rand::<72>(),
            overview: rand::<296>().to_vec(),
            details: rand::<296>().to_vec(),
            vault_manifest: Vec::new(),
            account_manifest: Vec::new(),
        };
        kit.sign(0x0101, None);
        kit
    }

    fn record(&self, item_type: u16) -> ItemRecordRef<'_> {
        ItemRecordRef {
            vault_id: self.vault_id,
            item_id: self.item_id,
            item_type,
            revision: 1,
            vault_key_epoch: 1,
            wrapped_item_key: &self.wrapped_item_key,
            overview: &self.overview,
            details: &self.details,
        }
    }

    /// (Re)signs both manifests for one item of `item_type`; `tweak` may change the account body.
    pub fn sign(&mut self, item_type: u16, tweak: Option<&dyn Fn(&mut AccountManifestBody)>) {
        let rh = record_hash(&self.record(item_type)).unwrap();
        let vm = sign_vault_manifest(
            &VaultManifestBody {
                vault_id: self.vault_id,
                seq: 1,
                prev_hash: [0; 32],
                vault_key_epoch: 1,
                signer_epoch: 1,
                writer_device_id: self.device.device_id,
                created_at_ms: 1,
                items: vec![VaultItemEntry {
                    item_id: self.item_id,
                    revision: 1,
                    record_hash: rh,
                }],
            },
            self.bundle.user_sign_kp(),
        )
        .unwrap();
        self.vault_manifest = vm.bytes().to_vec();
        let pks = self.bundle.public_keys();
        let mut body = AccountManifestBody {
            kind: AccountManifestKind::Normal,
            account_id: self.account_id,
            seq: 1,
            prev_hash: [0; 32],
            user_key_epoch: 1,
            recovery_gen: 1,
            kdf_params: self.kdf_params.to_bytes(),
            user_kem_pk: Box::new(*pks.kem.as_bytes()),
            user_ed25519_pk: pks.sign.to_bytes(),
            bundle_kek_hash: sha256(&self.bundle_kek),
            bundle_recovery_hash: sha256(&self.bundle_recovery),
            writer_device_id: self.device.device_id,
            created_at_ms: 1,
            abandoned: None,
            vaults: vec![AccountVaultEntry {
                vault_id: self.vault_id,
                vault_key_epoch: 1,
                grant_hash: sha256(&self.grant),
                checkpoint: None,
            }],
        };
        if let Some(f) = tweak {
            f(&mut body);
        }
        let am = sign_account_manifest(
            &body,
            self.bundle.user_sign_kp(),
            &BundleBlobs {
                bundle_kek: &self.bundle_kek,
                bundle_recovery: &self.bundle_recovery,
            },
        )
        .unwrap();
        self.account_manifest = am.bytes().to_vec();
    }

    /// The `device` object.
    pub fn device_json(&self) -> Value {
        device_json(&self.device, "Test laptop")
    }

    /// `signup/begin` body.
    pub fn begin_body(&self, token: &str) -> Value {
        json!({
            "setup_token": token,
            "account_id": self.account_id.to_b64url(),
            "username": self.username,
            "device": self.device_json(),
        })
    }

    /// `signup/finish` body (item type `item_type`, as signed by [`Self::sign`]).
    pub fn finish_body(
        &self,
        signup_id: &str,
        token: &str,
        challenge: &[u8; 32],
        item_type: u16,
    ) -> Value {
        let sig = self.device.sign_login(
            Purpose::Signup,
            *challenge,
            self.account_id,
            Some(&self.auth_key),
        );
        let pks = self.bundle.public_keys();
        json!({
            "signup_id": signup_id,
            "setup_token": token,
            "kdf_params": encode_b64url(&self.kdf_params.to_bytes()),
            "auth_key": encode_b64url(self.auth_key.expose_secret()),
            "recovery_auth_key": encode_b64url(self.recovery_auth_key.expose_secret()),
            "bundle_kek": encode_b64url(&self.bundle_kek),
            "bundle_recovery": encode_b64url(&self.bundle_recovery),
            "user_kem_pk": encode_b64url(pks.kem.as_bytes()),
            "user_ed25519_pk": encode_b64url(&pks.sign.to_bytes()),
            "account_manifest": encode_b64url(&self.account_manifest),
            "vault": {
                "vault_id": self.vault_id.to_b64url(),
                "grant": encode_b64url(&self.grant),
                "vault_manifest": encode_b64url(&self.vault_manifest),
                "puts": [{ "record": {
                    "vault_id": self.vault_id.to_b64url(),
                    "item_id": self.item_id.to_b64url(),
                    "item_type": item_type,
                    "revision": 1,
                    "vault_key_epoch": 1,
                    "wrapped_item_key": encode_b64url(&self.wrapped_item_key),
                    "overview": encode_b64url(&self.overview),
                    "details": encode_b64url(&self.details),
                }}],
            },
            "challenge": encode_b64url(challenge),
            "device_sig": encode_b64url(&sig),
        })
    }
}

/// A `device` object for `dev`.
pub fn device_json(dev: &TestDevice, name: &str) -> Value {
    json!({
        "device_id": dev.device_id.to_b64url(),
        "name": name,
        "platform": dev.platform.as_str(),
        "sign_alg": SignAlg::Ed25519.code(),
        "sign_pk": encode_b64url(&dev.sign_pk),
    })
}

/// A started sign-up.
pub struct Started {
    /// `signup_id`.
    pub signup_id: String,
    /// The `signup` challenge.
    pub challenge: [u8; 32],
    /// The current registration ceremony.
    pub ceremony: Value,
}

/// The credential fingerprint a client computes from the credential id its own WebAuthn call
/// returned: first 8 bytes of `SHA-256(credential_id)`, `"1a2b 3c4d 5e6f 7a8b"` (api.md §4.5).
pub fn credential_fingerprint(cred_id: &[u8]) -> String {
    let d = Sha256::digest(cred_id);
    d[..8]
        .chunks(2)
        .map(|c| format!("{:02x}{:02x}", c[0], c[1]))
        .collect::<Vec<_>>()
        .join(" ")
}

/// `signup/begin` (asserts 200).
pub async fn begin(app: &TestApp, kit: &SignupKit, token: &str) -> Started {
    let r = app
        .req(Method::POST, "/v1/signup/begin")
        .json(&kit.begin_body(token))
        .send()
        .await;
    r.assert_status(200);
    let v = r.json();
    Started {
        signup_id: v["signup_id"].as_str().unwrap().to_owned(),
        challenge: decode_b64url(v["challenge"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
        ceremony: v["ceremony"].clone(),
    }
}

/// Registers `key` on the current ceremony (asserts 200) and moves to `next`.
pub async fn register(app: &TestApp, s: &mut Started, key: &Key, k: &Knobs) -> Value {
    let cred = key.register(&s.ceremony["options"], k);
    let r = post_credential(app, &s.ceremony, cred).await;
    r.assert_status(200);
    let v = r.json();
    s.ceremony = v["next"].clone();
    v
}

/// A finished account: kit, its two keys, and the sign-up response.
pub struct Account {
    /// The kit.
    pub kit: SignupKit,
    /// Its keys (both registered).
    pub keys: Vec<Key>,
    /// `signup/finish` response.
    pub response: Value,
}

impl Account {
    /// The session token.
    pub fn token(&self) -> &str {
        self.response["session"]["token"].as_str().unwrap()
    }

    /// As a harness `TestAccount`-like id.
    pub fn account_id(&self) -> AccountId {
        self.kit.account_id
    }

    /// The first device.
    pub fn device_id(&self) -> DeviceId {
        self.kit.device.device_id
    }
}

/// The whole sign-up on a Linux device with two keys (asserts success).
pub async fn signup(app: &TestApp) -> Account {
    let (token, hash) = setup_token();
    install_token(app, hash);
    let kit = SignupKit::new(Platform::Linux);
    let mut s = begin(app, &kit, &token).await;
    let keys = vec![Key::new(), Key::new()];
    for k in &keys {
        register(app, &mut s, k, &Knobs::ok(LINUX)).await;
    }
    let body = kit.finish_body(&s.signup_id, &token, &s.challenge, 0x0101);
    let r = app
        .req(Method::POST, "/v1/signup/finish")
        .json(&body)
        .send()
        .await;
    r.assert_status(200);
    Account {
        kit,
        keys,
        response: r.json(),
    }
}

/// Registers `key` straight into `webauthn_credentials` of `account` (a seeded account that never went
/// through sign-up): a real registration through the server's [`RelyingParty`] (Linux origin), stored
/// with the same row shape `security-keys/finish` writes. For tests that need an account with keys
/// without running the key-add ceremony (which itself needs a step-up, i.e. a key).
pub fn seed_key(app: &TestApp, account: AccountId, key: &Key, nickname: &str) {
    use pvault_server::routes::signup_webauthn::store::{CredentialRow, insert_credential};
    use pvault_server::webauthn::{RelyingParty, write_passkey};
    use webauthn_rs::prelude::RegisterPublicKeyCredential;
    trusted_ca();
    let rp = RelyingParty::from_config(&app.state.config).unwrap();
    let (options, state) = rp
        .start_registration(*account.as_bytes(), "seeded", &[])
        .unwrap();
    let reg: RegisterPublicKeyCredential =
        serde_json::from_value(key.register(&options, &Knobs::ok(LINUX))).unwrap();
    let k = rp
        .finish_registration(&reg, &state, Platform::Linux)
        .unwrap()
        .unwrap();
    let now = app.now();
    let row = CredentialRow {
        credential_id: k.credential_id.clone(),
        account_id: account,
        credential: write_passkey(&k.passkey).unwrap(),
        aaguid: k.aaguid,
        model: k.model.to_owned(),
        nickname: nickname.to_owned(),
        created_at: now,
        last_used_at: None,
        created_origin: k.origin.clone(),
        sign_count: 0,
    };
    app.db(move |c| insert_credential(c, &row));
}
