//! Passkeys through the FFI (Phases 7–8 follow-up) against a real in-process `pvault-server` (dev
//! transport, synthetic data): create → identities → assert with the signature checked by an
//! independent P-256 verifier, and the UV / D24 rule (review C1): UV = 1 only when the call consumes
//! a fresh single-use `SensitivePurpose::Passkey` proof bound to that login (or new-login binding).

#[path = "support/authenticator.rs"]
mod authenticator;
#[path = "../../pvault-native/tests/support/dev_server.rs"]
mod dev_server;

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;

use authenticator::{Key, trust_ca};
use dev_server::{DEV_PEER, DevServer};
use p256::ecdsa::signature::{Signer as _, Verifier as _};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::pkcs8::DecodePublicKey as _;
use pvault_core::encoding::encode_b64url;
use pvault_core::rng::{OsRng, SecureRng as _};
use pvault_ffi::{
    AppPlatform, ClientInfo, DeviceKey, FieldDraft, ItemDraft, KeyError, PasskeyAssertRequest,
    PasskeyAssertion, PasskeyCreateRequest, PasskeyCreated, PasskeyTarget,
    PasskeyUserVerification as Uv, PvaultError, SensitivePurpose, SetupSession, UrlRule,
    VaultClient, passkey_assertion_response_json, passkey_registration_response_json,
};
use serde_json::Value;
use sha2::Digest as _;

const ORIGIN: &str = pvault_core::client::WEB_ORIGIN;
/// Synthetic, passes D56.
const MP: &str = "plaza unbounded oxidize rumble tadpole smirk overdue";
const RP: &str = "login.example.com";
const FLAG_UV: u8 = 0x04;

struct SoftKey(SigningKey);

impl DeviceKey for SoftKey {
    fn public_key(&self) -> Vec<u8> {
        self.0
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec()
    }
    fn sign(&self, message: Vec<u8>) -> Result<Vec<u8>, KeyError> {
        let s: Signature = self.0.sign(&message);
        Ok(s.to_der().as_bytes().to_vec())
    }
}

fn new_key() -> SigningKey {
    SigningKey::from_slice(&OsRng.array::<32>().unwrap()).unwrap()
}

/// A fresh server and an account signed up from an "iPhone", with a registered sensitive-gate
/// key (a software key here; a biometric-bound hardware key on a phone).
async fn signed_up(dir: &Path) -> (DevServer, Arc<VaultClient>, SigningKey, String) {
    trust_ca();
    let srv = dir.join("server");
    std::fs::create_dir(&srv).unwrap();
    std::fs::set_permissions(&srv, std::fs::Permissions::from_mode(0o700)).unwrap();
    let raw: [u8; 32] = OsRng.array().unwrap();
    let hash: [u8; 32] = sha2::Sha256::digest(raw).into();
    let server = DevServer::start(&srv, Some(hash)).await;
    let ep =
        pvault_ffi::Endpoint::dev_unix_socket(server.socket.display().to_string(), DEV_PEER.into());
    let info = ClientInfo {
        platform: AppPlatform::Ios,
        app_version: "0.7.0".into(),
    };
    let setup = SetupSession::new(
        ep,
        info,
        "Passkey iPhone".into(),
        Arc::new(SoftKey(new_key())),
        None,
    )
    .unwrap();
    let mut st = setup
        .signup_begin(encode_b64url(&raw), "owner".into())
        .await
        .unwrap();
    for k in [Key::new(), Key::new()] {
        let c = st.ceremony.clone().unwrap();
        let opts: Value = serde_json::from_str(&c.options_json).unwrap();
        st = setup
            .signup_register_key(k.register(&opts, ORIGIN).to_string())
            .await
            .unwrap();
    }
    let kit = setup.signup_prepare(MP.into()).await.unwrap();
    let client = setup
        .signup_finish(kit, "Personal".into(), vec![])
        .await
        .unwrap();
    let gate = new_key();
    client
        .set_sensitive_gate_key(
            gate.verifying_key()
                .to_sec1_point(false)
                .as_bytes()
                .to_vec(),
        )
        .unwrap();
    let vid = client.vaults().await.unwrap()[0].vault_id.clone();
    (server, client, gate, vid)
}

/// One D24 proof (gate-key signature) for (`id`, `purpose`).
fn prove(c: &VaultClient, gate: &SigningKey, id: &str, purpose: SensitivePurpose) {
    let m = c.sensitive_challenge(id.into(), purpose).unwrap();
    let s: Signature = gate.sign(&m);
    c.answer_sensitive_challenge(id.into(), purpose, s.to_der().as_bytes().to_vec())
        .unwrap();
}

/// One passkey proof (gate-key signature) on `id`, bound to the ceremony's `clientDataHash`.
fn prove_pk(c: &VaultClient, gate: &SigningKey, id: &str, hash: &[u8]) {
    let m = c.passkey_challenge(id.into(), hash.to_vec()).unwrap();
    let s: Signature = gate.sign(&m);
    c.answer_sensitive_challenge(
        id.into(),
        SensitivePurpose::Passkey,
        s.to_der().as_bytes().to_vec(),
    )
    .unwrap();
}

fn code<T>(r: Result<T, PvaultError>) -> String {
    match r {
        Ok(_) => "ok".into(),
        Err(e) => e.code().to_owned(),
    }
}

fn cdh(tag: &str) -> Vec<u8> {
    sha2::Sha256::digest(format!("{{\"type\":\"webauthn.get\",\"t\":\"{tag}\"}}")).to_vec()
}

fn create_req(target: PasskeyTarget, uv: Uv) -> PasskeyCreateRequest {
    PasskeyCreateRequest {
        rp_id: RP.into(),
        user_handle: b"user-1".to_vec(),
        user_name: "alice@example.com".into(),
        display_name: Some("Alice".into()),
        client_data_hash: cdh("create"),
        algorithms: vec![-7, -257],
        exclude_credentials: vec![],
        user_verification: uv,
        target,
        title: None,
    }
}

fn new_login(vid: &str, binding: Option<String>) -> PasskeyTarget {
    PasskeyTarget::NewLogin {
        vault_id: Some(vid.into()),
        binding,
    }
}

fn assert_req(c: &PasskeyCreated, uv: Uv, hash: Vec<u8>) -> PasskeyAssertRequest {
    PasskeyAssertRequest {
        vault_id: c.vault_id.clone(),
        item_id: c.item_id.clone(),
        rp_id: RP.into(),
        credential_id: c.credential_id.clone(),
        allow_credentials: vec![],
        client_data_hash: hash,
        user_verification: uv,
    }
}

/// The assertion verifies with the registration's SPKI over `authData ‖ clientDataHash`, and its
/// authData is for `RP`; returns the UV flag.
fn verify(created: &PasskeyCreated, a: &PasskeyAssertion, hash: &[u8]) -> bool {
    let vk = VerifyingKey::from_public_key_der(&created.public_key_spki).unwrap();
    let sig = Signature::from_der(&a.signature).unwrap();
    let mut signed = a.authenticator_data.clone();
    signed.extend_from_slice(hash);
    vk.verify(&signed, &sig)
        .expect("assertion signature verifies");
    assert_eq!(
        a.authenticator_data[..32],
        sha2::Sha256::digest(RP.as_bytes())[..]
    );
    assert_eq!(a.credential_id, created.credential_id);
    a.authenticator_data[32] & FLAG_UV != 0
}

fn sensitive_login(title: &str) -> ItemDraft {
    ItemDraft {
        kind: "login".into(),
        title: title.into(),
        fields: vec![FieldDraft {
            field_id: None,
            label: "username".into(),
            kind: "username".into(),
            value: "alice".into(),
            keep: false,
        }],
        url_rules: vec![UrlRule {
            value: format!("https://{RP}/"),
            mode: String::new(),
            cert_sha256: vec![],
        }],
        notes: None,
        keep_notes: false,
        favorite: false,
        tags: None,
        sensitive: Some(true),
    }
}

/// Create (with a proven new-login binding, UV required) → identities → assert with and without a
/// proof; the signature verifies with the returned SPKI and the UV flag follows the proof.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn create_refs_assert_and_the_uv_flag() {
    let tmp = tempfile::tempdir().unwrap();
    let (server, c, gate, vid) = signed_up(tmp.path()).await;

    // UV required, no proof: refused before anything is made.
    assert_eq!(
        code(
            c.passkey_create(create_req(new_login(&vid, None), Uv::Required))
                .await
        ),
        "uv_required"
    );
    let b = c.passkey_new_login_binding().unwrap();
    assert_eq!(
        code(
            c.passkey_create(create_req(new_login(&vid, Some(b.clone())), Uv::Required))
                .await
        ),
        "uv_required",
        "a binding without an answered challenge proves nothing"
    );
    // The binding was used up by that call.
    assert_eq!(
        code(
            c.passkey_create(create_req(new_login(&vid, Some(b)), Uv::Preferred))
                .await
        ),
        "challenge_expired"
    );
    // A binding the library never issued.
    assert_eq!(
        code(
            c.passkey_create(create_req(
                new_login(&vid, Some(encode_b64url(&[7u8; 16]))),
                Uv::Preferred
            ))
            .await
        ),
        "challenge_expired"
    );

    let b = c.passkey_new_login_binding().unwrap();
    prove_pk(&c, &gate, &b, &cdh("create"));
    let created = c
        .passkey_create(create_req(new_login(&vid, Some(b.clone())), Uv::Required))
        .await
        .unwrap();
    assert!(created.user_verified);
    assert_eq!(created.public_key_algorithm, -7);
    assert_eq!(created.vault_id, vid);
    assert_eq!(created.credential_id.len(), 32);
    assert!(created.authenticator_data[32] & FLAG_UV != 0);
    // The attestation object is `{fmt: "none", attStmt: {}, authData}` over the same authData.
    let att: ciborium::Value =
        ciborium::from_reader(created.attestation_object.as_slice()).unwrap();
    let m = att.as_map().unwrap();
    assert!(
        m.iter()
            .any(|(k, v)| k.as_text() == Some("fmt") && v.as_text() == Some("none"))
    );
    assert!(m.iter().any(|(k, v)| k.as_text() == Some("authData")
        && v.as_bytes() == Some(&created.authenticator_data)));
    // The binding proof was consumed by the create.
    assert_eq!(
        code(
            c.passkey_create(create_req(new_login(&vid, Some(b)), Uv::Preferred))
                .await
        ),
        "challenge_expired"
    );

    // Identities: metadata of the new login, titled with the RP ID.
    let all = c.all_passkey_refs().await.unwrap();
    assert_eq!(all.len(), 1);
    let r = &all[0];
    assert_eq!(
        (r.vault_id.as_str(), r.item_id.as_str(), r.title.as_str()),
        (vid.as_str(), created.item_id.as_str(), RP)
    );
    assert_eq!(r.credential_id, created.credential_id);
    assert_eq!(r.user_handle, b"user-1");
    assert_eq!(r.user_name, "alice@example.com");
    assert_eq!(r.display_name.as_deref(), Some("Alice"));
    assert!(!r.sensitive);
    assert_eq!(c.passkey_refs(RP.into(), vec![]).await.unwrap(), all);
    assert!(
        c.passkey_refs("other.example".into(), vec![])
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        c.passkey_refs(RP.into(), vec![vec![1; 32]])
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        c.passkey_refs(RP.into(), vec![created.credential_id.clone()])
            .await
            .unwrap(),
        all
    );
    assert_eq!(
        c.passkey_account(RP.into(), b"user-1".to_vec())
            .await
            .unwrap(),
        Some(r.clone())
    );
    assert_eq!(
        c.passkey_account(RP.into(), b"user-2".to_vec())
            .await
            .unwrap(),
        None
    );

    // Assert without a proof: UV = 0 (preferred), refused when required.
    let h = cdh("get-1");
    let a = c
        .passkey_assert(assert_req(&created, Uv::Preferred, h.clone()))
        .await
        .unwrap();
    assert!(!a.user_verified);
    assert!(!verify(&created, &a, &h), "no proof: UV must be 0");
    assert_eq!(a.user_handle, b"user-1");
    assert_eq!(
        code(
            c.passkey_assert(assert_req(&created, Uv::Required, h.clone()))
                .await
        ),
        "uv_required"
    );

    // A Fill proof on the same login is not a passkey proof.
    prove(&c, &gate, &created.item_id, SensitivePurpose::Fill);
    assert_eq!(
        code(
            c.passkey_assert(assert_req(&created, Uv::Required, h.clone()))
                .await
        ),
        "uv_required"
    );

    // With a proof: UV = 1, once.
    let h2 = cdh("get-2");
    prove_pk(&c, &gate, &created.item_id, &h2);
    let a = c
        .passkey_assert(assert_req(&created, Uv::Required, h2.clone()))
        .await
        .unwrap();
    assert!(a.user_verified);
    assert!(verify(&created, &a, &h2), "proof consumed: UV must be 1");
    // Replay: the proof is gone, and the old challenge can't be answered again.
    assert_eq!(
        code(
            c.passkey_assert(assert_req(&created, Uv::Required, h2.clone()))
                .await
        ),
        "uv_required"
    );
    let a = c
        .passkey_assert(assert_req(&created, Uv::Preferred, h2.clone()))
        .await
        .unwrap();
    assert!(!verify(&created, &a, &h2));

    // Response JSON helpers (Android Credential Manager).
    let reg: Value = serde_json::from_str(&passkey_registration_response_json(
        "{}".into(),
        created.clone(),
        true,
    ))
    .unwrap();
    assert_eq!(reg["rawId"], encode_b64url(&created.credential_id));
    assert_eq!(reg["response"]["publicKeyAlgorithm"], -7);
    assert_eq!(reg["clientExtensionResults"]["credProps"]["rk"], true);
    let asr: Value =
        serde_json::from_str(&passkey_assertion_response_json("{}".into(), a.clone())).unwrap();
    assert_eq!(asr["response"]["signature"], encode_b64url(&a.signature));
    assert_eq!(asr["response"]["userHandle"], encode_b64url(b"user-1"));

    // Bad input shapes.
    assert_eq!(
        code(
            c.passkey_assert(assert_req(&created, Uv::Preferred, vec![0; 31]))
                .await
        ),
        "bad_request"
    );
    let mut bad = create_req(new_login(&vid, None), Uv::Preferred);
    bad.algorithms = vec![-257];
    assert_eq!(
        code(c.passkey_create(bad).await),
        "passkey_unsupported_algorithm"
    );
    let mut bad = create_req(new_login(&vid, None), Uv::Preferred);
    bad.user_handle = vec![];
    assert_eq!(code(c.passkey_create(bad).await), "passkey_bad_options");

    // Locked: nothing is listed or signed.
    c.lock().await;
    assert_eq!(code(c.all_passkey_refs().await), "locked");
    assert_eq!(
        code(
            c.passkey_assert(assert_req(&created, Uv::Preferred, h))
                .await
        ),
        "locked"
    );
    server.stop().await;
}

/// The exclude list, an assertion only from the login the user picked, a trashed login, adding to
/// an existing login, and the D24 rule for sensitive logins (create and assert).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exclude_pick_trash_and_sensitive_logins() {
    let tmp = tempfile::tempdir().unwrap();
    let (server, c, gate, vid) = signed_up(tmp.path()).await;

    let a = c
        .passkey_create(create_req(new_login(&vid, None), Uv::Preferred))
        .await
        .unwrap();
    assert!(!a.user_verified);
    assert!(a.authenticator_data[32] & FLAG_UV == 0);

    // excludeCredentials naming a passkey the vault holds for this RP: refused.
    let mut ex = create_req(new_login(&vid, None), Uv::Preferred);
    ex.exclude_credentials = vec![vec![9; 32], a.credential_id.clone()];
    assert_eq!(code(c.passkey_create(ex).await), "passkey_excluded");
    // ... but an id of the vault listed for another RP doesn't exclude.
    let mut other = create_req(new_login(&vid, None), Uv::Preferred);
    other.rp_id = "other.example.org".into();
    other.exclude_credentials = vec![a.credential_id.clone()];
    let o = c.passkey_create(other).await.unwrap();

    // A second passkey of RP in a second login; the user picks one: only that login signs.
    let b = c
        .passkey_create(create_req(new_login(&vid, None), Uv::Preferred))
        .await
        .unwrap();
    assert_ne!(a.item_id, b.item_id);
    let h = cdh("pick");
    // A's credential claimed from B's login: refused (no implicit choice).
    let mut wrong = assert_req(&a, Uv::Preferred, h.clone());
    wrong.item_id = b.item_id.clone();
    assert_eq!(code(c.passkey_assert(wrong).await), "passkey_no_credential");
    // Another RP's passkey for RP: refused.
    let mut wrong_rp = assert_req(&o, Uv::Preferred, h.clone());
    wrong_rp.rp_id = RP.into();
    assert_eq!(
        code(c.passkey_assert(wrong_rp).await),
        "passkey_no_credential"
    );
    // An item id that doesn't exist, and a vault that doesn't.
    let mut ghost = assert_req(&a, Uv::Preferred, h.clone());
    ghost.item_id = encode_b64url(&[3u8; 16]);
    assert_eq!(code(c.passkey_assert(ghost).await), "passkey_no_credential");
    let mut ghost = assert_req(&a, Uv::Preferred, h.clone());
    ghost.vault_id = encode_b64url(&[4u8; 16]);
    assert_eq!(code(c.passkey_assert(ghost).await), "passkey_no_credential");
    // Not in allowCredentials.
    let mut allow = assert_req(&a, Uv::Preferred, h.clone());
    allow.allow_credentials = vec![b.credential_id.clone()];
    assert_eq!(code(c.passkey_assert(allow).await), "passkey_no_credential");
    let mut allow = assert_req(&a, Uv::Preferred, h.clone());
    allow.allow_credentials = vec![b.credential_id.clone(), a.credential_id.clone()];
    verify(&a, &c.passkey_assert(allow).await.unwrap(), &h);
    // A proof for login B doesn't verify a use of login A.
    prove_pk(&c, &gate, &b.item_id, &h);
    assert_eq!(
        code(
            c.passkey_assert(assert_req(&a, Uv::Required, h.clone()))
                .await
        ),
        "uv_required"
    );
    assert!(verify(
        &b,
        &c.passkey_assert(assert_req(&b, Uv::Required, h.clone()))
            .await
            .unwrap(),
        &h
    ));

    // Add a second passkey to login A (another account of the same RP): next to the first.
    let mut add = create_req(
        PasskeyTarget::Item {
            vault_id: vid.clone(),
            item_id: a.item_id.clone(),
        },
        Uv::Preferred,
    );
    add.user_handle = b"user-2".to_vec();
    let a2 = c.passkey_create(add).await.unwrap();
    assert_eq!(a2.item_id, a.item_id);
    verify(
        &a,
        &c.passkey_assert(assert_req(&a, Uv::Preferred, h.clone()))
            .await
            .unwrap(),
        &h,
    );
    verify(
        &a2,
        &c.passkey_assert(assert_req(&a2, Uv::Preferred, h.clone()))
            .await
            .unwrap(),
        &h,
    );
    assert_eq!(c.passkey_refs(RP.into(), vec![]).await.unwrap().len(), 3);

    // A trashed login is never offered or used.
    c.trash_item(b.item_id.clone()).await.unwrap();
    assert_eq!(
        code(
            c.passkey_assert(assert_req(&b, Uv::Preferred, h.clone()))
                .await
        ),
        "passkey_no_credential"
    );
    assert!(
        c.passkey_refs(RP.into(), vec![])
            .await
            .unwrap()
            .iter()
            .all(|r| r.item_id != b.item_id)
    );
    let mut into_trash = create_req(
        PasskeyTarget::Item {
            vault_id: vid.clone(),
            item_id: b.item_id.clone(),
        },
        Uv::Preferred,
    );
    into_trash.user_handle = b"user-3".to_vec();
    assert_eq!(code(c.passkey_create(into_trash).await), "not_a_login");

    // A sensitive login: adding a passkey and using it each need a passkey proof on it.
    let s = c
        .create_item(vid.clone(), sensitive_login("Bank"))
        .await
        .unwrap()
        .item_id;
    let into_s = || {
        let mut r = create_req(
            PasskeyTarget::Item {
                vault_id: vid.clone(),
                item_id: s.clone(),
            },
            Uv::Discouraged,
        );
        r.user_handle = b"bank-user".to_vec();
        r
    };
    assert_eq!(code(c.passkey_create(into_s()).await), "reauth_required");
    prove(&c, &gate, &s, SensitivePurpose::Fill);
    assert_eq!(code(c.passkey_create(into_s()).await), "reauth_required");
    prove_pk(&c, &gate, &s, &cdh("create"));
    let sp = c.passkey_create(into_s()).await.unwrap();
    assert!(sp.user_verified, "the consumed proof also sets UV");
    let r = c
        .passkey_refs(RP.into(), vec![sp.credential_id.clone()])
        .await
        .unwrap();
    assert!(r[0].sensitive);
    let h = cdh("bank");
    assert_eq!(
        code(
            c.passkey_assert(assert_req(&sp, Uv::Discouraged, h.clone()))
                .await
        ),
        "reauth_required"
    );
    // The master password answers a passkey challenge too.
    c.passkey_challenge(s.clone(), h.clone()).unwrap();
    c.answer_sensitive_challenge_with_password(s.clone(), SensitivePurpose::Passkey, MP.into())
        .await
        .unwrap();
    let got = c
        .passkey_assert(assert_req(&sp, Uv::Discouraged, h.clone()))
        .await
        .unwrap();
    assert!(verify(&sp, &got, &h));
    assert_eq!(
        code(c.passkey_assert(assert_req(&sp, Uv::Discouraged, h)).await),
        "reauth_required",
        "one proof, one passkey call"
    );

    // The login's other fields and the passkeys survive an ordinary edit of the item.
    let rev = c.item(s.clone()).await.unwrap().summary.revision;
    let mut edit = sensitive_login("Bank (renamed)");
    edit.fields[0].field_id = Some("username".into());
    edit.fields[0].keep = true;
    c.update_item(s.clone(), rev, edit).await.unwrap();
    let r = c
        .passkey_refs(RP.into(), vec![sp.credential_id.clone()])
        .await
        .unwrap();
    assert_eq!(r[0].title, "Bank (renamed)");
    server.stop().await;
}
