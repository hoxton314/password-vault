//! Security review A of Phases 7–8 (`docs/spec/review/phase7-8-ffi-ios.md`): proofs for the
//! findings that can be shown through the FFI against a real in-process `pvault-server` (dev
//! transport, synthetic data). Each test asserts the behaviour the spec asks for; they failed on
//! the reviewed code (`#[ignore]`d with the finding id) and pass since the fixes, plus the tests
//! the fixes added (D24 proofs: replay, wrong item, wrong key, unregistered key, MP fallback;
//! edit bases; `enter_master_password`).

#[path = "support/authenticator.rs"]
mod authenticator;
#[path = "../../pvault-native/tests/support/dev_server.rs"]
mod dev_server;

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use authenticator::{Key, trust_ca};
use dev_server::{DEV_PEER, DevServer};
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature, SigningKey};
use pvault_core::encoding::encode_b64url;
use pvault_core::rng::{OsRng, SecureRng as _};
use pvault_ffi::{
    AppPlatform, ClientInfo, DeviceKey, Endpoint, FieldDraft, ItemDraft, ItemFilter, KeyError,
    PvaultError, SensitivePurpose, SetupSession, UrlRule, VaultClient, android_boot_id,
};
use serde_json::Value;

const ORIGIN: &str = pvault_core::client::WEB_ORIGIN;
/// Synthetic, passes D56.
const MP: &str = "plaza unbounded oxidize rumble tadpole smirk overdue";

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

fn info() -> ClientInfo {
    ClientInfo {
        platform: AppPlatform::Ios,
        app_version: "0.7.0".into(),
    }
}

fn opts(json: &str) -> Value {
    serde_json::from_str(json).unwrap()
}

/// A fresh server and an account signed up from an "iPhone": the unlocked client, its device
/// key and its persisted state.
async fn signed_up(dir: &Path) -> (DevServer, Arc<Endpoint>, Arc<SoftKey>, Arc<VaultClient>) {
    trust_ca();
    let srv = dir.join("server");
    std::fs::create_dir(&srv).unwrap();
    std::fs::set_permissions(&srv, std::fs::Permissions::from_mode(0o700)).unwrap();
    let raw: [u8; 32] = OsRng.array().unwrap();
    let hash: [u8; 32] = {
        use sha2::Digest;
        sha2::Sha256::digest(raw).into()
    };
    let server = DevServer::start(&srv, Some(hash)).await;
    let ep = Endpoint::dev_unix_socket(server.socket.display().to_string(), DEV_PEER.into());
    let key = Arc::new(SoftKey(
        SigningKey::from_slice(&OsRng.array::<32>().unwrap()).unwrap(),
    ));
    let setup = SetupSession::new(
        ep.clone(),
        info(),
        "Review iPhone".into(),
        key.clone(),
        None,
    )
    .unwrap();
    let mut st = setup
        .signup_begin(encode_b64url(&raw), "owner".into())
        .await
        .unwrap();
    for k in [Key::new(), Key::new()] {
        let c = st.ceremony.clone().unwrap();
        st = setup
            .signup_register_key(k.register(&opts(&c.options_json), ORIGIN).to_string())
            .await
            .unwrap();
    }
    let kit = setup.signup_prepare(MP.into()).await.unwrap();
    let client = setup
        .signup_finish(kit, "Personal".into(), vec![])
        .await
        .unwrap();
    (server, ep, key, client)
}

fn sensitive_login() -> ItemDraft {
    let f = |kind: &str, v: &str| FieldDraft {
        field_id: None,
        label: kind.into(),
        kind: kind.into(),
        value: v.into(),
        keep: false,
    };
    ItemDraft {
        kind: "login".into(),
        title: "Bank".into(),
        fields: vec![
            f("username", "alice"),
            f("password", "pw-sensitive-synthetic"),
        ],
        url_rules: vec![UrlRule {
            value: "https://bank.example.com/".into(),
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

/// P78A-1 (D24, crypto §10, TM-R37): the library hands out the secrets of a `sensitive` item, and
/// lets the flag be cleared, with no re-auth proof at all; the only gate is whatever each Swift /
/// Kotlin call site remembers to do. The spec asks for the gate to be implemented once, below the
/// UI: every one of these calls must fail (e.g. `reauth_required`) until the app has passed a fresh
/// biometric / master-password proof for this item.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p78a_1_sensitive_item_needs_a_reauth_proof() {
    let tmp = tempfile::tempdir().unwrap();
    let (server, _ep, _key, client) = signed_up(tmp.path()).await;
    let vid = client.vaults().await.unwrap()[0].vault_id.clone();
    let saved = client.create_item(vid, sensitive_login()).await.unwrap();
    let detail = client.item(saved.item_id.clone()).await.unwrap();
    assert!(detail.summary.sensitive);

    let reveal = client
        .reveal_field(saved.item_id.clone(), "password".into())
        .await;
    let fill = client.fill_credential(saved.item_id.clone()).await;
    // Edit → "Sensitive" off → save: what the iOS editor lets anyone holding the unlocked phone
    // do (the Linux daemon requires the re-auth for this, P3A-5).
    let mut off = sensitive_login();
    off.sensitive = Some(false);
    off.fields = vec![FieldDraft {
        field_id: Some("username".into()),
        label: "username".into(),
        kind: "username".into(),
        value: String::new(),
        keep: true,
    }];
    let cleared = client
        .update_item(saved.item_id.clone(), detail.summary.revision, off)
        .await;
    server.stop().await;

    assert!(
        reveal.is_err() && fill.is_err() && cleared.is_err(),
        "P78A-1: with no re-auth proof, reveal ok = {}, fill ok = {}, sensitive cleared = {}",
        reveal.is_ok(),
        fill.is_ok(),
        cleared.is_ok()
    );
    for r in [reveal.map(|_| ()), fill.map(|_| ()), cleared.map(|_| ())] {
        assert_eq!(r.unwrap_err().code(), "reauth_required");
    }
}

/// The sensitive-gate key of the tests (a software P-256 key; on a phone it is a biometric-bound
/// Secure Enclave / Keystore key).
fn gate_key() -> (SigningKey, Vec<u8>) {
    let k = SigningKey::from_slice(&OsRng.array::<32>().unwrap()).unwrap();
    let pk = k.verifying_key().to_sec1_point(false).as_bytes().to_vec();
    (k, pk)
}

fn sign(k: &SigningKey, m: &[u8]) -> Vec<u8> {
    let s: Signature = k.sign(m);
    s.to_der().as_bytes().to_vec()
}

/// Challenge + gate-key answer for (item, purpose).
fn prove(c: &VaultClient, k: &SigningKey, item: &str, p: SensitivePurpose) {
    let m = c.sensitive_challenge(item.into(), p).unwrap();
    c.answer_sensitive_challenge(item.into(), p, sign(k, &m))
        .unwrap();
}

fn code<T>(r: Result<T, PvaultError>) -> String {
    match r {
        Ok(_) => "ok".into(),
        Err(e) => e.code().to_owned(),
    }
}

/// P78A-1 fix: one proof = one call, for one item and one purpose; replays, other items, other
/// keys and an unregistered key fail; the master password is the fallback; lock drops grants.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p78a_1_proofs_are_single_use_and_bound_to_item_purpose_and_key() {
    let tmp = tempfile::tempdir().unwrap();
    let (server, ep, key, client) = signed_up(tmp.path()).await;
    let vid = client.vaults().await.unwrap()[0].vault_id.clone();
    let a = client
        .create_item(vid.clone(), sensitive_login())
        .await
        .unwrap()
        .item_id;
    let b = client
        .create_item(vid.clone(), sensitive_login())
        .await
        .unwrap()
        .item_id;
    let mut plain = sensitive_login();
    plain.sensitive = Some(false);
    let p = client.create_item(vid, plain).await.unwrap().item_id;
    let (gk, gpk) = gate_key();

    // No key registered: a signature can't be checked.
    let m = client
        .sensitive_challenge(a.clone(), SensitivePurpose::Reveal)
        .unwrap();
    assert_eq!(
        code(client.answer_sensitive_challenge(a.clone(), SensitivePurpose::Reveal, sign(&gk, &m))),
        "gate_key_missing"
    );
    client.set_sensitive_gate_key(gpk.clone()).unwrap();
    client.set_sensitive_gate_key(gpk.clone()).unwrap();
    assert_eq!(
        code(client.set_sensitive_gate_key(gate_key().1)),
        "gate_key_mismatch"
    );

    // Not sensitive, or the username: no proof needed.
    assert_eq!(
        client
            .reveal_field(p.clone(), "password".into())
            .await
            .unwrap(),
        "pw-sensitive-synthetic"
    );
    assert_eq!(
        client
            .reveal_field(a.clone(), "username".into())
            .await
            .unwrap(),
        "alice"
    );

    // One proof, one reveal.
    prove(&client, &gk, &a, SensitivePurpose::Reveal);
    assert_eq!(
        client
            .reveal_field(a.clone(), "password".into())
            .await
            .unwrap(),
        "pw-sensitive-synthetic"
    );
    assert_eq!(
        code(client.reveal_field(a.clone(), "password".into()).await),
        "reauth_required"
    );
    // Replay of an answered challenge's signature.
    let m = client
        .sensitive_challenge(a.clone(), SensitivePurpose::Reveal)
        .unwrap();
    let sig = sign(&gk, &m);
    client
        .answer_sensitive_challenge(a.clone(), SensitivePurpose::Reveal, sig.clone())
        .unwrap();
    assert_eq!(
        code(client.answer_sensitive_challenge(a.clone(), SensitivePurpose::Reveal, sig)),
        "no_challenge"
    );
    // A Reveal proof doesn't fill, and a proof for item a doesn't open item b.
    assert_eq!(
        code(client.fill_credential(a.clone()).await),
        "reauth_required"
    );
    assert_eq!(
        code(client.reveal_field(b.clone(), "password".into()).await),
        "reauth_required"
    );
    client.otp_code(a.clone()).await.unwrap_err(); // consumes the grant (no OTP on this login)
    // A signature over item a's challenge doesn't answer item b's.
    let ma = client
        .sensitive_challenge(a.clone(), SensitivePurpose::Fill)
        .unwrap();
    client
        .sensitive_challenge(b.clone(), SensitivePurpose::Fill)
        .unwrap();
    assert_eq!(
        code(client.answer_sensitive_challenge(b.clone(), SensitivePurpose::Fill, sign(&gk, &ma))),
        "bad_signature"
    );
    // Another key's signature.
    let m = client
        .sensitive_challenge(a.clone(), SensitivePurpose::Fill)
        .unwrap();
    assert_eq!(
        code(client.answer_sensitive_challenge(
            a.clone(),
            SensitivePurpose::Fill,
            sign(&gate_key().0, &m)
        )),
        "bad_signature"
    );
    assert_eq!(
        code(client.fill_credential(a.clone()).await),
        "reauth_required"
    );
    prove(&client, &gk, &a, SensitivePurpose::Fill);
    let fc = client.fill_credential(a.clone()).await.unwrap();
    assert_eq!(fc.password.as_deref(), Some("pw-sensitive-synthetic"));

    // The master-password fallback: needs a challenge, refuses a wrong password (and uses the
    // challenge up), grants one call on a right one.
    assert_eq!(
        code(
            client
                .answer_sensitive_challenge_with_password(
                    b.clone(),
                    SensitivePurpose::Reveal,
                    MP.into()
                )
                .await
        ),
        "no_challenge"
    );
    client
        .sensitive_challenge(b.clone(), SensitivePurpose::Reveal)
        .unwrap();
    assert_eq!(
        code(
            client
                .answer_sensitive_challenge_with_password(
                    b.clone(),
                    SensitivePurpose::Reveal,
                    "wrong synthetic password".into()
                )
                .await
        ),
        "wrong_master_password"
    );
    assert_eq!(
        code(
            client
                .answer_sensitive_challenge_with_password(
                    b.clone(),
                    SensitivePurpose::Reveal,
                    MP.into()
                )
                .await
        ),
        "no_challenge"
    );
    client
        .sensitive_challenge(b.clone(), SensitivePurpose::Reveal)
        .unwrap();
    client
        .answer_sensitive_challenge_with_password(b.clone(), SensitivePurpose::Reveal, MP.into())
        .await
        .unwrap();
    client
        .reveal_field(b.clone(), "password".into())
        .await
        .unwrap();
    assert_eq!(
        code(client.reveal_field(b.clone(), "password".into()).await),
        "reauth_required"
    );

    // Clearing the flag needs an Unprotect proof; a Reveal proof isn't one.
    let rev = client.item(b.clone()).await.unwrap().summary.revision;
    let mut off = sensitive_login();
    off.sensitive = Some(false);
    off.fields = ["username", "password"]
        .into_iter()
        .map(|f| FieldDraft {
            field_id: Some(f.into()),
            label: f.into(),
            kind: f.into(),
            value: String::new(),
            keep: true,
        })
        .collect();
    prove(&client, &gk, &b, SensitivePurpose::Reveal);
    assert_eq!(
        code(client.update_item(b.clone(), rev, off.clone()).await),
        "reauth_required"
    );
    prove(&client, &gk, &b, SensitivePurpose::Unprotect);
    client.update_item(b.clone(), rev, off).await.unwrap();
    assert!(!client.item(b.clone()).await.unwrap().summary.sensitive);
    client
        .reveal_field(b.clone(), "password".into())
        .await
        .unwrap();

    // Lock drops unused grants; the registered key stays with the client object.
    prove(&client, &gk, &a, SensitivePurpose::Reveal);
    let state = client.device_state().await.unwrap();
    client.lock().await;
    assert_eq!(
        code(client.answer_sensitive_challenge(a.clone(), SensitivePurpose::Reveal, vec![0; 64])),
        "no_challenge"
    );
    let fresh = VaultClient::new(ep, info(), state, key).unwrap();
    fresh
        .unlock_with_password(MP.into(), android_boot_id(1), None, Arc::new(NoSeal))
        .await
        .unwrap();
    assert_eq!(
        code(fresh.reveal_field(a.clone(), "password".into()).await),
        "reauth_required"
    );
    // A new client needs its key registered again.
    let m = fresh
        .sensitive_challenge(a.clone(), SensitivePurpose::Reveal)
        .unwrap();
    assert_eq!(
        code(fresh.answer_sensitive_challenge(a.clone(), SensitivePurpose::Reveal, sign(&gk, &m))),
        "gate_key_missing"
    );
    fresh.lock().await;
    server.stop().await;
}

/// P78A-8 fix: opening an item keeps no decrypted base; only `begin_edit` does (and only for
/// non-sensitive items), so a stale save merges only from an open editor.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p78a_8_edit_bases_only_for_open_editors() {
    let tmp = tempfile::tempdir().unwrap();
    let (server, _ep, _key, client) = signed_up(tmp.path()).await;
    let vid = client.vaults().await.unwrap()[0].vault_id.clone();
    let mut d = sensitive_login();
    d.sensitive = Some(false);
    let id = client.create_item(vid, d).await.unwrap().item_id;
    let title = |t: &str| {
        let mut d = sensitive_login();
        d.sensitive = None;
        d.title = t.into();
        d.fields = vec![FieldDraft {
            field_id: Some("username".into()),
            label: "username".into(),
            kind: "username".into(),
            value: String::new(),
            keep: true,
        }];
        d
    };
    let r0 = client.item(id.clone()).await.unwrap().summary.revision;
    client
        .update_item(id.clone(), r0, title("one"))
        .await
        .unwrap();
    // Viewing at r0 kept nothing: a save from r0 can't be merged now.
    assert_eq!(
        code(client.update_item(id.clone(), r0, title("two")).await),
        "conflict"
    );
    // An open editor's base merges.
    let r1 = client.begin_edit(id.clone()).await.unwrap();
    let r2 = client
        .update_item(id.clone(), r1, title("three"))
        .await
        .unwrap()
        .revision;
    assert!(r2 > r1);
    // That save dropped its base (and the conflicting retry has nothing to merge with).
    assert_eq!(
        code(client.update_item(id.clone(), r1, title("four")).await),
        "conflict"
    );
    let r3 = client.begin_edit(id.clone()).await.unwrap();
    client.end_edit(id.clone()).await.unwrap();
    client
        .update_item(id.clone(), r3, title("five"))
        .await
        .unwrap();
    client.lock().await;
    server.stop().await;
}

/// P78A-7 (crypto §11, D22): a caller that gives up on an unlock (a cancelled Kotlin coroutine,
/// a dropped future) gets an error, but the spawned task finishes the unlock anyway and leaves
/// `KEK` and the vault keys in RAM. Nothing on the app side knows it must lock, so the client
/// must stay locked when its caller went away.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p78a_7_cancelled_unlock_leaves_the_client_locked() {
    let tmp = tempfile::tempdir().unwrap();
    let (server, ep, key, client) = signed_up(tmp.path()).await;
    let state = client.device_state().await.unwrap();
    client.lock().await;

    let fresh = VaultClient::new(ep, info(), state, key).unwrap();
    // The app cancels the unlock while Argon2id runs (~1 s): the caller sees a cancellation.
    let cancelled = tokio::time::timeout(
        Duration::from_millis(50),
        fresh.unlock_with_password(MP.into(), android_boot_id(1), None, Arc::new(NoSeal)),
    )
    .await;
    assert!(cancelled.is_err(), "the unlock should still be running");
    // Give the orphaned task time to finish (status() waits for the client's mutex anyway).
    tokio::time::sleep(Duration::from_secs(5)).await;
    let st = fresh.status().await.unwrap();
    assert!(
        !st.unlocked,
        "P78A-7: the caller cancelled the unlock, yet the vault keys are in RAM (unlocked = true)"
    );
    // The client still works afterwards: a normal unlock succeeds.
    fresh
        .unlock_with_password(MP.into(), android_boot_id(1), None, Arc::new(NoSeal))
        .await
        .unwrap();
    assert!(fresh.status().await.unwrap().unlocked);
    fresh.lock().await;

    // `lock()` while an unlock runs wins: the unlock fails and nothing stays in RAM.
    let (unlocked, ()) = tokio::join!(
        fresh.unlock_with_password(MP.into(), android_boot_id(1), None, Arc::new(NoSeal)),
        async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            fresh.lock().await;
        }
    );
    assert_eq!(unlocked.unwrap_err().code(), "locked");
    assert!(!fresh.status().await.unwrap().unlocked);
    server.stop().await;
}

/// Control for P78A-7: listing items of the unlocked client works, so the assertion above is
/// about the cancelled unlock and not a broken harness.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p78a_harness_control() {
    let tmp = tempfile::tempdir().unwrap();
    let (server, _ep, _key, client) = signed_up(tmp.path()).await;
    assert!(
        client
            .items(ItemFilter::default())
            .await
            .unwrap()
            .is_empty()
    );
    client.lock().await;
    server.stop().await;
}

/// The app's quick-unlock storage, for calls with quick unlock off (it only ever gets `Delete`).
struct NoSeal;

impl pvault_ffi::QuickUnlockSink for NoSeal {
    fn apply_seal(&self, _: pvault_ffi::QuickUnlockSeal) {}
}
