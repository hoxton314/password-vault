//! Synthetic Android Key Attestation chains (crypto §26.11, Android row) for the tests: a test root
//! pinned as a Google root, a batch intermediate and Keystore leaves with a key description.
#![allow(dead_code)]

use std::time::{Duration, SystemTime};

use p256::ecdsa::{DerSignature, SigningKey};
use pvault_core::rng::{OsRng, SecureRng};
use pvault_server::attest::android::{self, AppIdentity};
use sha2::{Digest, Sha256};
use x509_cert::builder::profile::BuilderProfile;
use x509_cert::builder::{Builder, CertificateBuilder};
use x509_cert::certificate::TbsCertificate;
use x509_cert::der::Encode;
use x509_cert::der::asn1::OctetString;
use x509_cert::ext::pkix::BasicConstraints;
use x509_cert::ext::{Extension, ToExtension};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{SubjectPublicKeyInfoOwned, SubjectPublicKeyInfoRef};
use x509_cert::time::{Time, Validity};

pub const PKG: &str = "com.example.pvault";
pub const DIGEST: [u8; 32] = [0xD1; 32];

pub fn key() -> SigningKey {
    SigningKey::from_slice(&OsRng.array::<32>().unwrap()).unwrap()
}

pub fn sec1(k: &SigningKey) -> Vec<u8> {
    k.verifying_key().to_sec1_point(false).as_bytes().to_vec()
}

// --- minimal DER writer ---------------------------------------------------------------------------

pub fn len(n: usize) -> Vec<u8> {
    if n < 0x80 {
        vec![n as u8]
    } else {
        let b: Vec<u8> = n
            .to_be_bytes()
            .into_iter()
            .skip_while(|x| *x == 0)
            .collect();
        let mut o = vec![0x80 | b.len() as u8];
        o.extend(b);
        o
    }
}
pub fn tlv(tag: &[u8], content: &[u8]) -> Vec<u8> {
    let mut o = tag.to_vec();
    o.extend(len(content.len()));
    o.extend(content);
    o
}
pub fn int(v: u64) -> Vec<u8> {
    let mut b: Vec<u8> = v
        .to_be_bytes()
        .into_iter()
        .skip_while(|x| *x == 0)
        .collect();
    if b.is_empty() || b[0] & 0x80 != 0 {
        b.insert(0, 0);
    }
    tlv(&[0x02], &b)
}
pub fn enm(v: u64) -> Vec<u8> {
    let mut i = int(v);
    i[0] = 0x0A;
    i
}
pub fn oct(b: &[u8]) -> Vec<u8> {
    tlv(&[0x04], b)
}
pub fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(&[0x30], &parts.concat())
}
pub fn set(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(&[0x31], &parts.concat())
}
/// `[n] EXPLICIT` (context, constructed), high-tag form for n ≥ 31.
pub fn ctx(n: u32, inner: Vec<u8>) -> Vec<u8> {
    let tag = if n < 31 {
        vec![0xA0 | n as u8]
    } else {
        let mut b = vec![(n & 0x7f) as u8];
        let mut m = n >> 7;
        while m > 0 {
            b.insert(0, 0x80 | (m & 0x7f) as u8);
            m >>= 7;
        }
        let mut t = vec![0xBF];
        t.extend(b);
        t
    };
    tlv(&tag, &inner)
}

pub struct Kd {
    pub challenge: [u8; 32],
    pub user_auth_type: u64,
    pub auth_timeout: Option<u64>,
    pub locked: bool,
}

pub fn key_description(k: &Kd) -> Vec<u8> {
    let mut hw = vec![
        ctx(1, set(&[int(2)])),
        ctx(2, int(3)),
        ctx(10, int(1)),
        ctx(504, int(k.user_auth_type)),
    ];
    if let Some(t) = k.auth_timeout {
        hw.push(ctx(505, int(t)));
    }
    hw.push(ctx(702, int(0)));
    hw.push(ctx(
        704,
        seq(&[
            oct(&[7; 32]),
            tlv(&[0x01], &[if k.locked { 0xff } else { 0 }]),
            enm(0),
        ]),
    ));
    let app_id = seq(&[
        set(&[seq(&[oct(PKG.as_bytes()), int(1)])]),
        set(&[oct(&DIGEST)]),
    ]);
    let sw = vec![ctx(709, oct(&app_id))];
    seq(&[
        int(200),
        enm(1),
        int(200),
        enm(1),
        oct(&k.challenge),
        oct(&[]),
        seq(&sw),
        seq(&hw),
    ])
}

// --- certificates ---------------------------------------------------------------------------------

pub struct Prof {
    pub issuer: Name,
    pub subject: Name,
    pub ca: Option<bool>,
    pub kd: Option<Vec<u8>>,
}

impl BuilderProfile for Prof {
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
        if let Some(ca) = self.ca {
            let bc = BasicConstraints {
                ca,
                path_len_constraint: None,
            };
            v.push((&bc).to_extension(tbs.subject(), &v)?);
        }
        if let Some(kd) = &self.kd {
            v.push(Extension {
                extn_id: android::KEY_DESCRIPTION_OID,
                critical: false,
                extn_value: OctetString::new(kd.clone()).unwrap(),
            });
        }
        Ok(v)
    }
}

pub fn cert(p: Prof, subject: &SigningKey, signer: &SigningKey, serial: u8) -> Vec<u8> {
    let spki = SubjectPublicKeyInfoOwned::from_key(subject.verifying_key()).unwrap();
    let validity = Validity::new(
        Time::try_from(SystemTime::now() - Duration::from_secs(86_400)).unwrap(),
        Time::try_from(SystemTime::now() + Duration::from_secs(3650 * 86_400)).unwrap(),
    );
    CertificateBuilder::new(p, SerialNumber::new(&[serial]).unwrap(), validity, spki)
        .unwrap()
        .build::<_, DerSignature>(signer)
        .unwrap()
        .to_der()
        .unwrap()
}

pub fn name(cn: &str) -> Name {
    format!("CN={cn}").parse().unwrap()
}

pub struct Pki {
    pub root: SigningKey,
    pub root_der: Vec<u8>,
    pub inter: SigningKey,
    pub inter_der: Vec<u8>,
}

pub fn pki() -> Pki {
    let root = key();
    let root_der = cert(
        Prof {
            issuer: name("Test Root"),
            subject: name("Test Root"),
            ca: Some(true),
            kd: None,
        },
        &root,
        &root,
        1,
    );
    let spki = SubjectPublicKeyInfoOwned::from_key(root.verifying_key())
        .unwrap()
        .to_der()
        .unwrap();
    android::trust_test_root_spki(Sha256::digest(&spki).into());
    let inter = key();
    let inter_der = cert(
        Prof {
            issuer: name("Test Root"),
            subject: name("Test Batch"),
            ca: Some(true),
            kd: None,
        },
        &inter,
        &root,
        2,
    );
    Pki {
        root,
        root_der,
        inter,
        inter_der,
    }
}

pub fn leaf(p: &Pki, k: &SigningKey, kd: &Kd, ca: Option<bool>) -> Vec<u8> {
    cert(
        Prof {
            issuer: name("Test Batch"),
            subject: name("Android Keystore Key"),
            ca,
            kd: Some(key_description(kd)),
        },
        k,
        &p.inter,
        3,
    )
}

pub fn app() -> AppIdentity {
    AppIdentity {
        package: PKG.into(),
        cert_sha256: vec![DIGEST],
    }
}

pub fn approval_kd(ch: [u8; 32]) -> Kd {
    Kd {
        challenge: ch,
        user_auth_type: 3,
        auth_timeout: None,
        locked: true,
    }
}
