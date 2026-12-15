//! IP-2b: FIDO metadata (api.md §20). Synthetic BLOBs signed by a throwaway "MDS" chain (ES256,
//! trusted through the test-only `mds::trust_test_root`), CRLs from the same throwaway root, entries
//! for the synthetic authenticator of `signup_webauthn_support` (its attestation root is the test CA).
//!
//! The metadata in use and the policy are process-wide, so every test holds [`LOCK`] and starts by
//! clearing the installed metadata.

mod common;
mod signup_webauthn_support;

use std::sync::OnceLock;
use std::time::{Duration, SystemTime};

use common::TestApp;
use http::Method;
use p256::ecdsa::{DerSignature, Signature, SigningKey, signature::Signer};
use pvault_core::rng::{OsRng, SecureRng};
use pvault_server::config::Config;
use pvault_server::policy::ServerPolicyConfig;
use pvault_server::webauthn::mds::{self, MdsError, service};
use pvault_server::webauthn::{RelyingParty, Trust};
use serde_json::{Value, json};
use signup_webauthn_support as wa;
use signup_webauthn_support::{Key, Knobs, LINUX};
use x509_cert::builder::profile::BuilderProfile;
use x509_cert::builder::{Builder, CertificateBuilder};
use x509_cert::certificate::{Rfc5280, TbsCertificate, Version};
use x509_cert::crl::{CertificateList, RevokedCert, TbsCertList};
use x509_cert::der::asn1::BitString;
use x509_cert::der::{Decode, Encode};
use x509_cert::ext::pkix::crl::CrlDistributionPoints;
use x509_cert::ext::pkix::crl::dp::DistributionPoint;
use x509_cert::ext::pkix::name::{DistributionPointName, GeneralName};
use x509_cert::ext::pkix::{BasicConstraints, KeyUsage, KeyUsages};
use x509_cert::ext::{Extension, ToExtension};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{
    AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned, SubjectPublicKeyInfoRef,
};
use x509_cert::time::{Time, Validity};

static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const ECDSA_SHA256: x509_cert::der::oid::ObjectIdentifier =
    x509_cert::der::oid::ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");

fn rand<const N: usize>() -> [u8; N] {
    OsRng.array::<N>().unwrap()
}

struct Prof {
    issuer: Name,
    subject: Name,
    ca: bool,
}

/// A leaf profile with an optional `dNSName` subjectAltName (the MDS signer carries one, D94).
struct LeafProf {
    issuer: Name,
    subject: Name,
    san: Option<&'static str>,
}

impl BuilderProfile for LeafProf {
    fn get_issuer(&self, _subject: &Name) -> Name {
        self.issuer.clone()
    }

    fn get_subject(&self) -> Name {
        self.subject.clone()
    }

    fn build_extensions(
        &self,
        spk: SubjectPublicKeyInfoRef<'_>,
        issuer_spk: SubjectPublicKeyInfoRef<'_>,
        tbs: &TbsCertificate,
    ) -> x509_cert::builder::Result<Vec<Extension>> {
        let mut v = Prof {
            issuer: self.issuer.clone(),
            subject: self.subject.clone(),
            ca: false,
        }
        .build_extensions(spk, issuer_spk, tbs)?;
        if let Some(d) = self.san {
            let san = x509_cert::ext::pkix::SubjectAltName(vec![GeneralName::DnsName(
                x509_cert::der::asn1::Ia5String::new(d).unwrap(),
            )]);
            v.push((&san).to_extension(tbs.subject(), &v)?);
        }
        Ok(v)
    }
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
        if !self.ca {
            let uri =
                x509_cert::der::asn1::Ia5String::new("http://127.0.0.1:9/mds-test.crl").unwrap();
            let dp = CrlDistributionPoints(vec![DistributionPoint {
                distribution_point: Some(DistributionPointName::FullName(vec![
                    GeneralName::UniformResourceIdentifier(uri),
                ])),
                reasons: None,
                crl_issuer: None,
            }]);
            v.push((&dp).to_extension(tbs.subject(), &v)?);
        }
        Ok(v)
    }
}

/// A throwaway MDS signing chain: root (trusted as an MDS root) → signing leaf.
struct MdsChain {
    root_key: SigningKey,
    root_name: Name,
    leaf_key: SigningKey,
    leaf_der: Vec<u8>,
    leaf_serial: Vec<u8>,
}

fn cert<P: BuilderProfile>(
    p: P,
    subject: &SigningKey,
    signer: &SigningKey,
    serial: &[u8],
) -> Vec<u8> {
    let spki = SubjectPublicKeyInfoOwned::from_key(subject.verifying_key()).unwrap();
    let validity = Validity::new(
        Time::try_from(SystemTime::now() - Duration::from_secs(86_400)).unwrap(),
        Time::try_from(SystemTime::now() + Duration::from_secs(3650 * 86_400)).unwrap(),
    );
    CertificateBuilder::new(p, SerialNumber::new(serial).unwrap(), validity, spki)
        .unwrap()
        .build::<_, DerSignature>(signer)
        .unwrap()
        .to_der()
        .unwrap()
}

fn signer() -> &'static MdsChain {
    static S: OnceLock<MdsChain> = OnceLock::new();
    S.get_or_init(|| {
        let root_key = SigningKey::from_slice(&rand::<32>()).unwrap();
        let leaf_key = SigningKey::from_slice(&rand::<32>()).unwrap();
        let root_name: Name = "CN=pvault test MDS root,O=pvault tests,C=XX"
            .parse()
            .unwrap();
        // The pinned signer name (api.md §20.2, D94) under the throwaway root.
        let leaf_name: Name = "CN=mds.fidoalliance.org,O=pvault tests,C=XX"
            .parse()
            .unwrap();
        let root_der = cert(
            Prof {
                issuer: root_name.clone(),
                subject: root_name.clone(),
                ca: true,
            },
            &root_key,
            &root_key,
            &[0x01],
        );
        let leaf_serial = vec![0x42, 0x17];
        let leaf_der = cert(
            LeafProf {
                issuer: root_name.clone(),
                subject: leaf_name,
                san: Some("mds.fidoalliance.org"),
            },
            &leaf_key,
            &root_key,
            &leaf_serial,
        );
        mds::trust_test_root(&root_der);
        MdsChain {
            root_key,
            root_name,
            leaf_key,
            leaf_der,
            leaf_serial,
        }
    })
}

impl MdsChain {
    /// An ES256 JWS over `payload`.
    fn blob(&self, payload: &Value) -> String {
        let b64 = |b: &[u8]| data_encoding::BASE64URL_NOPAD.encode(b);
        let header = json!({
            "alg": "ES256", "typ": "JWT",
            "x5c": [data_encoding::BASE64.encode(&self.leaf_der)],
        });
        let h = b64(header.to_string().as_bytes());
        let p = b64(payload.to_string().as_bytes());
        let sig: Signature = self.leaf_key.sign(format!("{h}.{p}").as_bytes());
        format!("{h}.{p}.{}", b64(&sig.to_bytes()))
    }

    /// A CRL from the root, valid now, listing `revoked` serials.
    fn crl(&self, revoked: &[&[u8]], valid: bool) -> Vec<u8> {
        let (this, next) = if valid {
            (
                SystemTime::now() - Duration::from_secs(3600),
                SystemTime::now() + Duration::from_secs(7 * 86_400),
            )
        } else {
            (
                SystemTime::now() - Duration::from_secs(20 * 86_400),
                SystemTime::now() - Duration::from_secs(10 * 86_400),
            )
        };
        let alg = AlgorithmIdentifierOwned {
            oid: ECDSA_SHA256,
            parameters: None,
        };
        let tbs: TbsCertList = TbsCertList {
            version: Version::V2,
            signature: alg.clone(),
            issuer: self.root_name.clone(),
            this_update: Time::try_from(this).unwrap(),
            next_update: Some(Time::try_from(next).unwrap()),
            revoked_certificates: (!revoked.is_empty()).then(|| {
                revoked
                    .iter()
                    .map(|s| RevokedCert::<Rfc5280> {
                        serial_number: SerialNumber::new(s).unwrap(),
                        revocation_date: Time::try_from(this).unwrap(),
                        crl_entry_extensions: None,
                    })
                    .collect()
            }),
            crl_extensions: None,
        };
        let der: DerSignature = self.root_key.sign(&tbs.to_der().unwrap());
        CertificateList::<Rfc5280> {
            tbs_cert_list: tbs,
            signature_algorithm: alg,
            signature: BitString::from_bytes(der.as_bytes()).unwrap(),
        }
        .to_der()
        .unwrap()
    }
}

/// An MDS entry for `aaguid` whose attestation root is the synthetic authenticator's CA.
fn entry(aaguid: &str, statuses: &[&str]) -> Value {
    json!({
        "aaguid": aaguid,
        "statusReports": statuses.iter().map(|s| json!({"status": s, "effectiveDate": "2025-01-01"})).collect::<Vec<_>>(),
        "metadataStatement": {
            "description": format!("Test model {aaguid}"),
            "attestationRootCertificates": [data_encoding::BASE64.encode(&wa::trusted_ca().root_der)],
            "userVerificationDetails": [[{"userVerificationMethod": "presence_internal"},
                                         {"userVerificationMethod": "passcode_external"}]],
            "authenticatorGetInfo": {"options": {"clientPin": false, "up": true}},
            "keyProtection": ["hardware", "secure_element"],
            "protocolFamily": "fido2",
        }
    })
}

fn payload(no: u64, entries: Vec<Value>) -> Value {
    json!({ "legalHeader": "test", "no": no, "nextUpdate": "2099-01-01", "entries": entries })
}

fn import(app: &TestApp, jwt: &str, crls: Vec<Vec<u8>>) -> Result<u64, MdsError> {
    let policy = app.state.config.policy.clone();
    let jwt = jwt.to_owned();
    let now = app.now();
    app.state
        .db
        .blocking(move |c| {
            Ok::<_, pvault_server::ApiError>(service::import(c, &policy, &jwt, &crls, now))
        })
        .unwrap()
}

fn with_policy(text: &'static str) -> impl FnOnce(&mut Config) {
    move |c: &mut Config| c.policy = ServerPolicyConfig::from_policy_toml(text).unwrap()
}

async fn fresh(text: Option<&'static str>) -> TestApp {
    mds::install(None);
    wa::trusted_ca();
    signer();
    let app = match text {
        None => TestApp::new().await,
        Some(t) => TestApp::with_config(with_policy(t)).await,
    };
    // The test clock starts in 2027; the certificates above are dated from the real clock.
    app.clock.set(
        i64::try_from(
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_millis(),
        )
        .unwrap(),
    );
    app
}

#[tokio::test]
async fn blob_verification_steps() {
    let _g = LOCK.lock().await;
    let app = fresh(None).await;
    let s = signer();
    let good = s.blob(&payload(
        10,
        vec![entry(wa::YK_AAGUID, &["FIDO_CERTIFIED_L1"])],
    ));
    // No CRL: refused (api.md §20.2 step 3).
    assert_eq!(
        import(&app, &good, vec![]).unwrap_err(),
        MdsError::CrlMissing
    );
    // An expired CRL doesn't count either.
    assert_eq!(
        import(&app, &good, vec![s.crl(&[], false)]).unwrap_err(),
        MdsError::CrlMissing
    );
    // The signing certificate revoked.
    assert_eq!(
        import(&app, &good, vec![s.crl(&[&s.leaf_serial], true)]).unwrap_err(),
        MdsError::Revoked
    );
    // A tampered payload.
    let mut parts: Vec<&str> = good.split('.').collect();
    let other = data_encoding::BASE64URL_NOPAD.encode(payload(11, vec![]).to_string().as_bytes());
    parts[1] = &other;
    assert_eq!(
        import(&app, &parts.join("."), vec![s.crl(&[], true)]).unwrap_err(),
        MdsError::Signature
    );
    // Accepted.
    assert_eq!(import(&app, &good, vec![s.crl(&[], true)]), Ok(10));
    let m = app.req(Method::GET, "/v1/meta").send().await.json();
    assert_eq!(
        m["mds"],
        json!({ "no": 10, "next_update": "2099-01-01", "stale": false })
    );
    // Same `no`: unchanged; lower: rollback (the stored CRL is reused).
    assert_eq!(
        import(&app, &good, vec![]).unwrap_err(),
        MdsError::Unchanged
    );
    let older = s.blob(&payload(9, vec![]));
    assert_eq!(
        import(&app, &older, vec![]).unwrap_err(),
        MdsError::Rollback
    );
    let newer = s.blob(&payload(12, vec![]));
    assert_eq!(import(&app, &newer, vec![]), Ok(12));
    // The cache reloads and re-verifies.
    mds::install(None);
    let policy = app.state.config.policy.clone();
    let no = app
        .state
        .db
        .blocking(move |c| service::load_at_start(c, &policy))
        .unwrap();
    assert_eq!(no, Some(12));
    assert_eq!(mds::current().unwrap().payload.no, 12);
    mds::install(None);
}

/// D90 check (from IP-3): a BLOB that `pvault-admin mds fetch` / `import` stores while the server
/// runs (another process: the server's in-memory copy doesn't change) is picked up by the hourly
/// `mds-refresh` job without a restart. Terms not accepted here, so the job downloads nothing.
#[tokio::test]
async fn a_blob_stored_by_the_admin_tool_is_picked_up_by_the_hourly_job() {
    let _g = LOCK.lock().await;
    let app = fresh(None).await;
    let s = signer();
    let blob = s.blob(&payload(
        21,
        vec![entry(wa::YK_AAGUID, &["FIDO_CERTIFIED_L1"])],
    ));
    assert_eq!(import(&app, &blob, vec![s.crl(&[], true)]), Ok(21));
    // As if the import had run in the admin process: this server still has nothing installed.
    mds::install(None);
    service::job(app.state.clone()).await;
    assert_eq!(mds::current().unwrap().payload.no, 21);
    mds::install(None);
}

#[tokio::test]
async fn a_chain_to_an_unpinned_root_is_refused() {
    let _g = LOCK.lock().await;
    let app = fresh(None).await;
    let k = SigningKey::from_slice(&rand::<32>()).unwrap();
    let n: Name = "CN=rogue,C=XX".parse().unwrap();
    let rogue = cert(
        Prof {
            issuer: n.clone(),
            subject: n,
            ca: false,
        },
        &k,
        &k,
        &[7],
    );
    let b64 = |b: &[u8]| data_encoding::BASE64URL_NOPAD.encode(b);
    let h = b64(
        json!({"alg":"ES256","x5c":[data_encoding::BASE64.encode(&rogue)]})
            .to_string()
            .as_bytes(),
    );
    let p = b64(payload(50, vec![]).to_string().as_bytes());
    let sig: Signature = k.sign(format!("{h}.{p}").as_bytes());
    let jwt = format!("{h}.{p}.{}", b64(&sig.to_bytes()));
    assert_eq!(import(&app, &jwt, vec![]).unwrap_err(), MdsError::Chain);
    // A non-ES256/RS256 alg.
    let h = b64(
        json!({"alg":"HS256","x5c":[data_encoding::BASE64.encode(&signer().leaf_der)]})
            .to_string()
            .as_bytes(),
    );
    assert_eq!(
        import(&app, &format!("{h}.{p}.AAAA"), vec![]).unwrap_err(),
        MdsError::Header
    );
}

#[tokio::test]
async fn registrations_follow_the_metadata() {
    let _g = LOCK.lock().await;
    let app = fresh(Some("[webauthn]\nwithout_mds = \"refuse\"")).await;
    // No metadata and `without_mds = refuse`: 503 mds_unavailable at start.
    assert!(matches!(Trust::current(), Trust::Refuse));
    let rp = RelyingParty::from_config(&app.state.config).unwrap();
    let e = rp.start_registration([1; 16], "x", &[]).unwrap_err();
    assert_eq!(e.code, "mds_unavailable");
    let s = signer();
    let jwt = s.blob(&payload(
        20,
        vec![
            entry(wa::YK_AAGUID, &["FIDO_CERTIFIED_L1"]),
            entry(wa::OTHER_AAGUID, &["FIDO_CERTIFIED"]),
        ],
    ));
    assert_eq!(import(&app, &jwt, vec![s.crl(&[], true)]), Ok(20));
    assert!(matches!(Trust::current(), Trust::Mds(_)));
    let reg = |aaguid: &str| {
        let (options, state) = rp.start_registration(rand::<16>(), "x", &[]).unwrap();
        let key = Key::new();
        let resp: webauthn_rs::prelude::RegisterPublicKeyCredential =
            serde_json::from_value(key.register(&options, &Knobs::ok(LINUX).aaguid(aaguid)))
                .unwrap();
        rp.finish_registration(&resp, &state, pvault_server::http::role::Platform::Linux)
            .unwrap()
    };
    let k = reg(wa::YK_AAGUID).unwrap();
    assert_eq!(k.cert_level, Some(mds::Level::L1));
    assert_eq!(k.mds_no, Some(20));
    assert_eq!(k.model, format!("Test model {}", wa::YK_AAGUID));
    // The legacy bare FIDO_CERTIFIED: refused with its reason (rule 2).
    assert_eq!(
        reg(wa::OTHER_AAGUID).unwrap_err(),
        pvault_server::webauthn::Reason::NotCertified
    );
    // A compromise report refuses the model (rule 3).
    let jwt = s.blob(&payload(
        21,
        vec![
            entry(
                wa::YK_AAGUID,
                &["FIDO_CERTIFIED_L2", "USER_KEY_PHYSICAL_COMPROMISE"],
            ),
            entry(wa::OTHER_AAGUID, &["FIDO_CERTIFIED_L1"]),
        ],
    ));
    assert_eq!(import(&app, &jwt, vec![]), Ok(21));
    // The other model is accepted now.
    assert_eq!(
        reg(wa::OTHER_AAGUID).unwrap().cert_level,
        Some(mds::Level::L1)
    );
    assert_eq!(
        reg(wa::YK_AAGUID).unwrap_err(),
        pvault_server::webauthn::Reason::CompromisedModel
    );
    mds::install(None);
}

#[tokio::test]
async fn mds_l2_and_yubikey_options() {
    let _g = LOCK.lock().await;
    let app = fresh(Some(
        "[webauthn]\nauthenticators = \"mds_l2\"\nwithout_mds = \"refuse\"",
    ))
    .await;
    let s = signer();
    let jwt = s.blob(&payload(
        30,
        vec![entry(wa::YK_AAGUID, &["FIDO_CERTIFIED_L1"])],
    ));
    assert_eq!(import(&app, &jwt, vec![s.crl(&[], true)]), Ok(30));
    // No entry passes L2: no CA list, so registrations can't start.
    let rp = RelyingParty::from_config(&app.state.config).unwrap();
    assert_eq!(
        rp.start_registration([1; 16], "x", &[]).unwrap_err().code,
        "mds_unavailable"
    );
    let d = mds::current().unwrap();
    let a = mds::rules::parse_aaguid(wa::YK_AAGUID).unwrap();
    assert_eq!(d.judge(&a).unwrap_err(), mds::Refusal::NotCertified);
    mds::install(None);
}

#[tokio::test]
async fn legacy_config_keeps_the_yubikey_list_without_metadata() {
    let _g = LOCK.lock().await;
    let _app = fresh(None).await;
    assert!(matches!(Trust::current(), Trust::Yubikey));
    let app = fresh(Some("")).await;
    // A `[policy]` table without `without_mds`: nothing is assumed.
    assert!(matches!(Trust::current(), Trust::Refuse));
    drop(app);
    let _app = fresh(Some("[webauthn]\nwithout_mds = \"yubikey\"")).await;
    assert!(matches!(Trust::current(), Trust::Yubikey));
}

#[tokio::test]
async fn compromise_reports_flag_existing_keys() {
    let _g = LOCK.lock().await;
    let app = fresh(None).await;
    let acct = wa::signup(&app).await;
    let s = signer();
    let jwt = s.blob(&payload(
        40,
        vec![entry(wa::YK_AAGUID, &["FIDO_CERTIFIED_L1"])],
    ));
    assert_eq!(import(&app, &jwt, vec![s.crl(&[], true)]), Ok(40));
    let keys = app
        .req(Method::GET, "/v1/security-keys")
        .bearer(acct.token())
        .send()
        .await
        .json();
    // The first BLOB fills the MDS columns of the keys registered without metadata.
    assert_eq!(keys[0]["cert_level"], "L1");
    assert_eq!(keys[0]["mds_no"], 40);
    assert!(keys[0]["flag"].is_null());
    let alerts_before = outbox_titles(&app);
    let jwt = s.blob(&payload(
        41,
        vec![entry(
            wa::YK_AAGUID,
            &["FIDO_CERTIFIED_L1", "USER_VERIFICATION_BYPASS"],
        )],
    ));
    assert_eq!(import(&app, &jwt, vec![]), Ok(41));
    let keys = app
        .req(Method::GET, "/v1/security-keys")
        .bearer(acct.token())
        .send()
        .await
        .json();
    assert_eq!(keys[0]["flag"], "USER_VERIFICATION_BYPASS");
    assert_eq!(keys[1]["flag"], "USER_VERIFICATION_BYPASS");
    let new_alerts: Vec<String> = outbox_titles(&app)
        .into_iter()
        .filter(|t| !alerts_before.contains(t) || t.contains("REPLACE"))
        .collect();
    assert_eq!(
        new_alerts
            .iter()
            .filter(|t| t.contains("REPLACE A SECURITY KEY"))
            .count(),
        2,
        "one high-priority alert per flagged key"
    );
    // Nothing more on the next BLOB with the same report.
    let jwt = s.blob(&payload(
        42,
        vec![entry(
            wa::YK_AAGUID,
            &["FIDO_CERTIFIED_L1", "USER_VERIFICATION_BYPASS"],
        )],
    ));
    assert_eq!(import(&app, &jwt, vec![]), Ok(42));
    assert_eq!(
        outbox_titles(&app)
            .iter()
            .filter(|t| t.contains("REPLACE A SECURITY KEY"))
            .count(),
        2
    );
    // The account's keys no longer meet the criteria: the banner flag.
    let sess = app
        .req(Method::GET, "/v1/session")
        .bearer(acct.token())
        .send()
        .await
        .json();
    assert_eq!(sess["keys_below_authenticator_policy"], true);
    mds::install(None);
}

fn outbox_titles(app: &TestApp) -> Vec<String> {
    app.db(|c| {
        let mut st = c.prepare("SELECT title FROM push_outbox ORDER BY id")?;
        let v = st
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(v)
    })
}

#[test]
fn crl_der_round_trips() {
    let s = signer();
    let der = s.crl(&[&[1, 2, 3]], true);
    let l = <CertificateList>::from_der(&der).unwrap();
    assert_eq!(l.tbs_cert_list.revoked_certificates.unwrap().len(), 1);
}

/// The real BLOB (RS256, GlobalSign chain, real CRLs). Run by hand, never in CI (D86: no MDS data in
/// the repository): `PVAULT_MDS_LIVE_BLOB=<blob.jwt> PVAULT_MDS_LIVE_CRLS=<a.crl>:<b.crl>:<c.crl>
/// cargo test -p pvault-server --test mds_ip2b live_blob -- --ignored`.
#[test]
#[ignore = "needs a downloaded BLOB and its CRLs (PVAULT_MDS_LIVE_BLOB, PVAULT_MDS_LIVE_CRLS)"]
fn live_blob() {
    let jwt = std::fs::read_to_string(std::env::var("PVAULT_MDS_LIVE_BLOB").unwrap()).unwrap();
    let crls: Vec<pvault_server::pki::Crl> = std::env::var("PVAULT_MDS_LIVE_CRLS")
        .unwrap()
        .split(':')
        .map(|p| pvault_server::pki::Crl::parse(&std::fs::read(p).unwrap()).unwrap())
        .collect();
    let now = SystemTime::now();
    let v = mds::verify_blob(&jwt, &crls, None, now).unwrap();
    let crit = mds::Criteria::from_policy(pvault_server::policy::Authenticators::MdsL1);
    let l1 = v
        .payload
        .entries
        .values()
        .filter(|e| crit.judge(e).is_ok())
        .count();
    let crit2 = mds::Criteria::from_policy(pvault_server::policy::Authenticators::MdsL2);
    let l2 = v
        .payload
        .entries
        .values()
        .filter(|e| crit2.judge(e).is_ok())
        .count();
    println!(
        "no {} next {} fido2 {} skipped {} accepted mds_l1 {l1} mds_l2 {l2}",
        v.payload.no,
        v.payload.next_update,
        v.payload.entries.len(),
        v.payload.skipped
    );
    assert!(mds::verify_blob(&jwt, &crls, Some(v.payload.no), now).is_err());
    // Without CRLs the chain is refused (step 3).
    assert_eq!(
        mds::verify_blob(&jwt, &[], None, now).unwrap_err(),
        MdsError::CrlMissing
    );
    let d = mds::MdsData::new(v.payload, crit);
    assert!(d.ca_list.is_some());
}

/// A step-up ceremony as `stepup/begin` makes it, for the sign-up session of `acct`.
fn begin_stepup(app: &TestApp, acct: &wa::Account, purpose: &str) -> Value {
    use pvault_server::auth::session::{SessionCtx, TokenTransport};
    use pvault_server::db::accounts::AccountState;
    use pvault_server::db::sessions::SessionKind;
    let sid = pvault_core::device::SessionId::from_bytes(
        pvault_core::encoding::decode_b64url_array::<16>(
            acct.response["session"]["session_id"].as_str().unwrap(),
        )
        .unwrap(),
    );
    let now = app.now();
    let ctx = SessionCtx {
        session_id: sid,
        account_id: acct.account_id(),
        device_id: acct.device_id(),
        kind: SessionKind::Mp,
        platform: pvault_server::http::role::Platform::Linux,
        role: pvault_server::http::role::Platform::Linux.role(),
        sign_alg: pvault_core::device::SignAlg::Ed25519,
        sign_pk: acct.kit.device.sign_pk.to_vec(),
        account_state: AccountState::Active,
        node: pvault_server::gate::NodeIdentity::tailscale(
            common::PHONE.stable_id.into(),
            common::PHONE.name.into(),
            common::PHONE.addr(),
        ),
        created_at: now,
        token_expires_at: now + 300_000,
        absolute_expires_at: now + 3_600_000,
        transport: TokenTransport::Bearer,
        last_used_at: now,
    };
    let rp = RelyingParty::from_config(&app.state.config).unwrap();
    let begin = pvault_server::auth::stepup::validate_begin(purpose, None, None).unwrap();
    let rng = app.state.rng.clone();
    app.db(move |c| {
        Ok(
            pvault_server::routes::signup_webauthn::ceremony::begin_stepup(
                c,
                &rp,
                rng.as_ref(),
                now,
                &ctx,
                &begin,
            )?
            .to_json(),
        )
    })
}

#[tokio::test]
async fn blocking_mode_refuses_flagged_keys_except_to_replace_them() {
    let _g = LOCK.lock().await;
    let app = fresh(Some(
        "[webauthn]\nwithout_mds = \"yubikey\"\nmds_block_compromised_existing = true",
    ))
    .await;
    let mut acct = wa::signup(&app).await;
    // Before any report: a step-up works.
    let c = begin_stepup(&app, &acct, "policy");
    let cred = acct.keys[0].assert(&c["options"], &Knobs::ok(LINUX));
    wa::post_credential(&app, &c, cred).await.assert_status(200);
    let s = signer();
    let jwt = s.blob(&payload(
        60,
        vec![entry(
            wa::YK_AAGUID,
            &["FIDO_CERTIFIED_L1", "ATTESTATION_KEY_COMPROMISE"],
        )],
    ));
    assert_eq!(import(&app, &jwt, vec![s.crl(&[], true)]), Ok(60));
    let c = begin_stepup(&app, &acct, "policy");
    let cred = acct.keys[0].assert(&c["options"], &Knobs::ok(LINUX));
    let r = wa::post_credential(&app, &c, cred).await;
    r.assert_error(422, "webauthn_failed");
    assert_eq!(
        r.json()["error"]["details"]["reason"],
        "not_allowed_authenticator"
    );
    // A `key_add` step-up with the flagged key still works (replace it).
    let c = begin_stepup(&app, &acct, "key_add");
    let cred = acct.keys[1].assert(&c["options"], &Knobs::ok(LINUX));
    wa::post_credential(&app, &c, cred).await.assert_status(200);
    mds::install(None);
}

/// Orchestrator decision Q5: `[policy]` without `without_mds` and without a verified BLOB fails the
/// start; a legacy config (no `[policy]`) and an explicit choice start fine.
#[test]
fn start_requires_a_without_mds_choice() {
    use pvault_server::listen::{RunError, check_mds_choice};
    let chosen =
        ServerPolicyConfig::from_policy_toml("[webauthn]\nwithout_mds = \"refuse\"").unwrap();
    let unchosen =
        ServerPolicyConfig::from_policy_toml("[accounts]\nmin_security_keys = 1").unwrap();
    let legacy = ServerPolicyConfig::default();
    assert!(!legacy.present);
    assert!(check_mds_choice(None, &legacy).is_ok());
    assert!(check_mds_choice(None, &chosen).is_ok());
    assert!(check_mds_choice(Some(7), &unchosen).is_ok());
    match check_mds_choice(None, &unchosen) {
        Err(RunError::Config(m)) => assert!(m.contains("choose without_mds"), "{m}"),
        other => panic!("{other:?}"),
    }
}

/// The real BLOB captured 2026-11-25 (`tests/fixtures/mds/`, test data only, never loaded at
/// runtime), verified at its capture time.
fn fixture() -> (String, Vec<pvault_server::pki::Crl>, SystemTime) {
    use std::io::Read;
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/mds/");
    let mut jwt = String::new();
    flate2::read::GzDecoder::new(
        std::fs::File::open(format!("{dir}blob-2026-11-25.jwt.gz")).unwrap(),
    )
    .read_to_string(&mut jwt)
    .unwrap();
    let crls = ["rootr46.crl", "gsgccr46evtlsca2025.crl", "root-r3.crl"]
        .iter()
        .map(|f| {
            pvault_server::pki::Crl::parse(&std::fs::read(format!("{dir}{f}")).unwrap()).unwrap()
        })
        .collect();
    (
        jwt,
        crls,
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_795_641_996),
    )
}

/// api.md §20.2 with the real BLOB (orchestrator decision 2026-11-25): accepted as captured; a
/// tampered payload, an `alg` that doesn't fit the leaf, `alg: none` and an expired leaf are refused.
#[test]
fn real_blob_fixture() {
    let (jwt, crls, at) = fixture();
    let v = mds::verify_blob(&jwt, &crls, None, at).unwrap();
    assert!(v.payload.no > 0);
    println!(
        "fixture no {} entries {}",
        v.payload.no,
        v.payload.entries.len()
    );
    // CRLs: the known-good set passes; without the intermediate's CRL the chain is refused.
    assert_eq!(
        mds::verify_blob(&jwt, &crls[..1], None, at).unwrap_err(),
        MdsError::CrlMissing
    );
    let parts: Vec<&str> = jwt.split('.').collect();
    // A tampered payload (one character of the base64url changed).
    let mut p = parts[1].as_bytes().to_vec();
    let i = p.len() / 2;
    p[i] = if p[i] == b'A' { b'B' } else { b'A' };
    let tampered = format!(
        "{}.{}.{}",
        parts[0],
        String::from_utf8(p).unwrap(),
        parts[2]
    );
    assert_eq!(
        mds::verify_jws(&tampered, at).unwrap_err(),
        MdsError::Signature
    );
    // The header's alg swapped: the leaf is RSA, so ES256 / ES384 don't fit; none / HS256 aren't allowed.
    let b64 = |b: &[u8]| data_encoding::BASE64URL_NOPAD.encode(b);
    let mut h: Value = serde_json::from_slice(
        &data_encoding::BASE64URL_NOPAD
            .decode(parts[0].as_bytes())
            .unwrap(),
    )
    .unwrap();
    for alg in ["ES256", "ES384", "none", "HS256", "PS256"] {
        h["alg"] = json!(alg);
        let j = format!(
            "{}.{}.{}",
            b64(h.to_string().as_bytes()),
            parts[1],
            parts[2]
        );
        assert_eq!(
            mds::verify_jws(&j, at).unwrap_err(),
            MdsError::Header,
            "{alg}"
        );
    }
    // Padding is not base64url-without-padding.
    assert!(mds::verify_jws(&format!("{}.{}.{}=", parts[0], parts[1], parts[2]), at).is_err());
    // The leaf (mds.fidoalliance.org) expires 2027-03-08: after that the chain is refused.
    let later = SystemTime::UNIX_EPOCH + Duration::from_secs(1_804_550_400); // 2027-03-09
    assert_eq!(mds::verify_jws(&jwt, later).unwrap_err(), MdsError::Chain);
}

impl MdsChain {
    /// An ES256 JWS over `payload` signed by a fresh leaf `subject` (+ `san`) under the same trusted
    /// root, with valid CRLs for it.
    fn blob_by(&self, subject: &str, san: Option<&'static str>, payload: &Value) -> String {
        let k = SigningKey::from_slice(&rand::<32>()).unwrap();
        let leaf = cert(
            LeafProf {
                issuer: self.root_name.clone(),
                subject: subject.parse().unwrap(),
                san,
            },
            &k,
            &self.root_key,
            &[0x51, 0x05],
        );
        let b64 = |b: &[u8]| data_encoding::BASE64URL_NOPAD.encode(b);
        let h = b64(
            json!({"alg": "ES256", "typ": "JWT", "x5c": [data_encoding::BASE64.encode(&leaf)]})
                .to_string()
                .as_bytes(),
        );
        let p = b64(payload.to_string().as_bytes());
        let sig: Signature = k.sign(format!("{h}.{p}").as_bytes());
        format!("{h}.{p}.{}", b64(&sig.to_bytes()))
    }
}

/// D94 / IP-9 review M2: a chain to a pinned root isn't enough; the leaf must be the FIDO MDS signer
/// (subject CN and a SAN `dNSName` both `mds.fidoalliance.org`). Any other certificate under the
/// root is refused before the payload is looked at, so a forged BLOB with a huge `no` can't lock
/// genuine BLOBs out as a rollback.
#[tokio::test]
async fn only_the_mds_signer_may_sign_the_blob() {
    let _g = LOCK.lock().await;
    let app = fresh(None).await;
    let s = signer();
    let crl = || vec![s.crl(&[], true)];
    let huge = payload(u64::MAX - 1, vec![]);
    let now = SystemTime::now();
    for (subject, san) in [
        // Another GlobalSign customer's TLS certificate, in effect.
        ("CN=www.example.com,O=Example,C=XX", Some("www.example.com")),
        // The right SAN, another CN.
        (
            "CN=www.example.com,O=Example,C=XX",
            Some("mds.fidoalliance.org"),
        ),
        // The right CN, no SAN / another SAN.
        ("CN=mds.fidoalliance.org,O=Example,C=XX", None),
        (
            "CN=mds.fidoalliance.org,O=Example,C=XX",
            Some("mds.fidoalliance.org.example"),
        ),
        // A look-alike CN.
        (
            "CN=mds.fidoalliance.org.example,O=Example,C=XX",
            Some("mds.fidoalliance.org"),
        ),
        // A second CN that isn't the signer.
        (
            "CN=mds.fidoalliance.org,CN=evil.example,O=Example,C=XX",
            Some("mds.fidoalliance.org"),
        ),
    ] {
        let jwt = s.blob_by(subject, san, &huge);
        assert_eq!(
            mds::verify_jws(&jwt, now).unwrap_err(),
            MdsError::Signer,
            "{subject} {san:?}"
        );
        assert_eq!(import(&app, &jwt, crl()).unwrap_err(), MdsError::Signer);
    }
    // Nothing was stored: the genuine signer's next BLOB is accepted, the forged `no` never counted.
    let ok = s.blob_by(
        "CN=MDS.fidoalliance.org,O=FIDO,C=US",
        Some("mds.fidoalliance.org"),
        &payload(11, vec![]),
    );
    assert_eq!(import(&app, &ok, crl()), Ok(11));
}

/// The real BLOB's leaf is the pinned signer; its issuing intermediate is not.
#[test]
fn real_blob_signer_is_pinned() {
    let (jwt, _, _) = fixture();
    let h: Value = serde_json::from_slice(
        &data_encoding::BASE64URL_NOPAD
            .decode(jwt.split('.').next().unwrap().as_bytes())
            .unwrap(),
    )
    .unwrap();
    let certs: Vec<_> = h["x5c"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            pvault_server::pki::parse_cert(
                &data_encoding::BASE64
                    .decode(c.as_str().unwrap().as_bytes())
                    .unwrap(),
            )
            .unwrap()
        })
        .collect();
    assert!(mds::is_mds_signer(&certs[0]));
    assert!(certs[1..].iter().all(|c| !mds::is_mds_signer(c)));
}

/// A `jwk` (or `jku` / `x5u`) in the header is never used: a BLOB signed by a key named only there
/// fails the signature check against the `x5c` leaf.
#[tokio::test]
async fn header_keys_other_than_x5c_are_ignored() {
    let _g = LOCK.lock().await;
    let s = signer();
    let k = SigningKey::from_slice(&rand::<32>()).unwrap();
    let pt = k.verifying_key().to_sec1_point(false);
    let b64 = |b: &[u8]| data_encoding::BASE64URL_NOPAD.encode(b);
    let h = b64(json!({
        "alg": "ES256",
        "x5c": [data_encoding::BASE64.encode(&s.leaf_der)],
        "jwk": { "kty": "EC", "crv": "P-256", "x": b64(&pt.as_bytes()[1..33]), "y": b64(&pt.as_bytes()[33..]) },
        "jku": "https://attacker.example/keys",
        "x5u": "https://attacker.example/chain.pem",
    })
    .to_string()
    .as_bytes());
    let p = b64(payload(60, vec![]).to_string().as_bytes());
    let sig: Signature = k.sign(format!("{h}.{p}").as_bytes());
    let jwt = format!("{h}.{p}.{}", b64(&sig.to_bytes()));
    assert_eq!(
        mds::verify_jws(&jwt, SystemTime::now()).unwrap_err(),
        MdsError::Signature
    );
}

/// IP-9 review L6: `store_and_install` checks `no` again against the cached row inside the write, so
/// a BLOB verified against a stale `cached_no` (another writer stored a newer one meanwhile) is
/// `Unchanged` (same `no`) or `Rollback` (lower) and writes nothing.
#[tokio::test]
async fn store_and_install_rechecks_no_in_its_transaction() {
    let _g = LOCK.lock().await;
    let app = fresh(None).await;
    let s = signer();
    let crl = || vec![s.crl(&[], true)];
    let ok = |no: u64| {
        s.blob_by(
            "CN=mds.fidoalliance.org,O=FIDO,C=US",
            Some("mds.fidoalliance.org"),
            &payload(no, vec![]),
        )
    };
    let (b12, b13) = (ok(12), ok(13));
    // Verified as if nothing were cached yet (the caller's read, before the other writer).
    let crls: Vec<_> = crl()
        .iter()
        .map(|d| pvault_server::pki::Crl::parse(d).unwrap())
        .collect();
    let stale = mds::verify_blob(&b12, &crls, None, SystemTime::now()).unwrap();
    let install = |v: mds::VerifiedBlob, jwt: String| {
        let policy = app.state.config.policy.clone();
        let now = app.now();
        app.state
            .db
            .blocking(move |c| {
                service::store_and_install(c, &policy, &jwt, None, v, "imported", now)
            })
            .unwrap()
    };
    let cached = || {
        app.state
            .db
            .blocking(|c| pvault_server::db::mds::cached_no(c))
            .unwrap()
    };
    assert_eq!(import(&app, &b12, crl()), Ok(12));
    assert_eq!(
        install(stale.clone(), b12.clone()),
        Err(MdsError::Unchanged)
    );
    assert_eq!(import(&app, &b13, crl()), Ok(13));
    assert_eq!(install(stale, b12), Err(MdsError::Rollback));
    assert_eq!(cached(), Some(13));
}

/// D100 F2: a keyless sign-up (`keyless: true` at `signup/begin`) starts no security-key ceremony,
/// so it needs no FIDO metadata even under `without_mds = "refuse"`; the form is bound at begin and
/// the other form is refused at finish.
#[tokio::test]
async fn a_keyless_signup_needs_no_metadata_and_keeps_its_form() {
    use pvault_core::encoding::{decode_b64url, encode_b64url};
    use pvault_server::http::role::Platform;

    let _g = LOCK.lock().await;
    let app = fresh(Some(
        "[accounts]\nmin_security_keys = 0\n[keyless]\ndelay_default = \"24h\"\n[webauthn]\nwithout_mds = \"refuse\"",
    ))
    .await;
    assert!(matches!(Trust::current(), Trust::Refuse));
    let (token, hash) = wa::setup_token();
    wa::install_token(&app, hash);
    let hw = SigningKey::from_slice(&rand::<32>()).unwrap();
    let hw_pk = hw.verifying_key().to_sec1_point(false).as_bytes().to_vec();
    let kit = wa::SignupKit::new(Platform::Linux);
    let keyless_body = |kit: &wa::SignupKit| {
        let mut b = kit.begin_body(&token);
        b["device"]["sign_alg"] = json!(2);
        b["device"]["sign_pk"] = json!(encode_b64url(&hw_pk));
        b["keyless"] = json!(true);
        b
    };
    // Keyed: the first ceremony needs metadata (unchanged).
    app.req(Method::POST, "/v1/signup/begin")
        .json(&kit.begin_body(&token))
        .send()
        .await
        .assert_error(503, "mds_unavailable");
    // A build that refuses keyless accounts says so in its header.
    app.req(Method::POST, "/v1/signup/begin")
        .header(pvault_core::policy::CLIENT_POLICY_HEADER, "keyless=0")
        .json(&keyless_body(&kit))
        .send()
        .await
        .assert_error(409, "client_policy");
    // A software device key can't make a keyless account.
    let mut soft = kit.begin_body(&token);
    soft["keyless"] = json!(true);
    app.req(Method::POST, "/v1/signup/begin")
        .json(&soft)
        .send()
        .await
        .assert_error(403, "hardware_key_required");
    // Keyless: no ceremony, so no metadata needed.
    let r = app
        .req(Method::POST, "/v1/signup/begin")
        .json(&keyless_body(&kit))
        .send()
        .await;
    r.assert_status(200);
    let v = r.json();
    assert!(v.get("ceremony").is_none(), "{v}");
    let signup_id = v["signup_id"].as_str().unwrap().to_owned();
    let challenge: [u8; 32] = decode_b64url(v["challenge"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let ceremonies: i64 =
        app.db(|c| Ok(c.query_row("SELECT COUNT(*) FROM ceremonies", [], |r| r.get(0))?));
    assert_eq!(ceremonies, 0);
    // Its finish without an approval key (the keyed form) is refused.
    app.req(Method::POST, "/v1/signup/finish")
        .json(&kit.finish_body(&signup_id, &token, &challenge, 1))
        .send()
        .await
        .assert_error(403, "webauthn_required");
    drop(app);

    // A keyed sign-up is never finished as a keyless one (before D100 F2 an empty window plus an
    // approval key counted as keyless).
    let app = fresh(Some(
        "[accounts]\nmin_security_keys = 0\n[keyless]\ndelay_default = \"24h\"\n[webauthn]\nwithout_mds = \"yubikey\"",
    ))
    .await;
    let (token, hash) = wa::setup_token();
    wa::install_token(&app, hash);
    let kit = wa::SignupKit::new(Platform::Linux);
    let s = wa::begin(&app, &kit, &token).await;
    assert_eq!(s.ceremony["kind"], "signup_register");
    let mut fin = kit.finish_body(&s.signup_id, &token, &s.challenge, 1);
    fin["approval_key"] = json!(encode_b64url(&hw_pk));
    app.req(Method::POST, "/v1/signup/finish")
        .json(&fin)
        .send()
        .await
        .assert_error(403, "webauthn_required");
}
