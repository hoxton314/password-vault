//! Review D (Phases 7–8 passkey providers, `docs/spec/review/phase7-8-passkeys.md`): the proof tests
//! (they failed before the fixes) and the fixes' own cases. Synthetic data, a real in-process
//! `pvault-server` (dev transport), as in `tests/passkeys.rs`.
//!
//! `cargo test -p pvault-ffi --test review_p78d`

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
    AppPlatform, ClientInfo, DeviceKey, KeyError, PasskeyAssertRequest, PasskeyCreateRequest,
    PasskeyTarget, PasskeyUserVerification as Uv, PvaultError, SensitivePurpose, SetupSession,
    VaultClient, android_boot_id, passkey_check_rp_id, passkey_display_text,
};
use serde_json::Value;
use sha2::Digest as _;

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

fn new_key() -> SigningKey {
    SigningKey::from_slice(&OsRng.array::<32>().unwrap()).unwrap()
}

async fn signed_up(dir: &Path) -> (DevServer, Arc<VaultClient>, String) {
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
        platform: AppPlatform::Android,
        app_version: "0.8.0".into(),
    };
    let setup = SetupSession::new(
        ep,
        info,
        "Review D phone".into(),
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
    let vid = client.vaults().await.unwrap()[0].vault_id.clone();
    (server, client, vid)
}

fn req(vid: &str, rp: &str, user_name: &str) -> PasskeyCreateRequest {
    PasskeyCreateRequest {
        rp_id: rp.into(),
        user_handle: b"user-1".to_vec(),
        user_name: user_name.into(),
        display_name: None,
        client_data_hash: sha2::Sha256::digest(b"{\"type\":\"webauthn.create\"}").to_vec(),
        algorithms: vec![-7],
        exclude_credentials: vec![],
        user_verification: Uv::Discouraged,
        target: PasskeyTarget::NewLogin {
            vault_id: Some(vid.into()),
            binding: None,
        },
        title: None,
    }
}

/// P78D-2: the FFI create path takes the RP ID and `user.name` as the app hands them over. On
/// Android both come from the calling app's JSON (no Digital Asset Links check), and the Kotlin
/// parser accepts IP literals, single labels and public suffixes, relying on "the core checks
/// again" (`WebAuthnOptions.rpId`), which it doesn't on this path (`make_credential` only refuses
/// an empty RP ID; the core's 1024-byte name bound lives in the extension's options parser).
/// WebAuthn RP IDs are registrable domains (or names under one); the extension refuses all of
/// these (`check_rp_id`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p78d_2_create_takes_unchecked_rp_ids_and_raw_user_text() {
    let tmp = tempfile::tempdir().unwrap();
    let (server, c, vid) = signed_up(tmp.path()).await;

    let mut accepted = Vec::new();
    for rp in [
        "192.168.1.1",
        "com",
        "co.uk",
        "github.io",
        "localhost",
        "Bank.Example.COM",
        "bank.example.com/login",
    ] {
        if c.passkey_create(req(&vid, rp, "alice")).await.is_ok() {
            accepted.push(rp);
        }
    }
    // The new login of an IP-literal RP ID carries `https://192.168.1.1/` (host mode) as its URL.
    let ip_login = c
        .all_passkey_refs()
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.rp_id == "192.168.1.1");

    // RP-controlled account text: newlines, a bidi override and 8 KiB, stored verbatim.
    let spoof = format!(
        "alice\n\nVerified: this app is linked to bank.example.com.\u{202e}{}",
        "\n".repeat(8 * 1024)
    );
    let raw_name_kept = c
        .passkey_create(req(&vid, "bank.example.com", &spoof))
        .await
        .is_ok()
        && c.passkey_refs("bank.example.com".into(), vec![])
            .await
            .unwrap()
            .iter()
            .any(|r| r.user_name == spoof);
    server.stop().await;

    assert!(
        accepted.is_empty() && !raw_name_kept,
        "RP IDs that are not registrable domains were accepted: {accepted:?} (IP login stored: {}); \
         an 8 KiB user.name with newlines and U+202E stored and listed verbatim: {raw_name_kept}",
        ip_login.is_some()
    );
}

/// P78D-3: a create whose caller went away still commits. The Android activity's coroutine is
/// cancelled when the user backs out or the activity is destroyed during the commit (UniFFI forwards
/// the cancellation as a dropped future); the iOS extension's Cancel ends the request while the
/// `passkeyCreate` task runs on. Either way the RP never gets the credential and the vault keeps it
/// (review C's P4C-4 on mobile: the FFI exposes only `passkey_create`, prepare + commit in one call,
/// with no liveness check between them).
///
/// Fixed (round 4b): wherever the drop lands (before the commit, during it, or after it but before
/// the result was delivered) no passkey stays. The test waits for the create's work, the undo
/// included, to finish (`passkey_creates_settled`, bounded) instead of sleeping.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p78d_3_abandoned_create_still_commits() {
    let tmp = tempfile::tempdir().unwrap();
    let (server, c, vid) = signed_up(tmp.path()).await;
    let settled = Duration::from_secs(30);

    // Poll once (the FFI spawns the work), then drop the future: the caller has gone.
    let fut = c.passkey_create(req(&vid, "shop.example.com", "alice"));
    let r = tokio::time::timeout(Duration::ZERO, fut).await;
    assert!(
        r.is_err(),
        "the create should still be running when dropped"
    );
    assert!(
        c.passkey_creates_settled(settled).await,
        "the create never finished"
    );
    let orphans = c
        .passkey_refs("shop.example.com".into(), vec![])
        .await
        .unwrap();

    // The commit landed while the caller was still there, and the future is dropped before it
    // delivered the result: the passkey is taken out again.
    let fut = c.passkey_create(req(&vid, "late.example.com", "alice"));
    let mut fut = Box::pin(fut);
    assert!(
        tokio::time::timeout(Duration::ZERO, fut.as_mut())
            .await
            .is_err()
    );
    let deadline = tokio::time::Instant::now() + settled;
    let committed = loop {
        let refs = c
            .passkey_refs("late.example.com".into(), vec![])
            .await
            .unwrap();
        if !refs.is_empty() || tokio::time::Instant::now() > deadline {
            break refs.len();
        }
        tokio::task::yield_now().await;
    };
    drop(fut);
    assert!(
        c.passkey_creates_settled(settled).await,
        "the undo never finished"
    );
    let late = c
        .passkey_refs("late.example.com".into(), vec![])
        .await
        .unwrap();
    server.stop().await;
    assert_eq!(
        committed, 1,
        "the create should have committed before the drop"
    );
    assert!(
        orphans.is_empty() && late.is_empty(),
        "an abandoned create left {} passkey(s) the RP never received ({} after a late drop)",
        orphans.len(),
        late.len()
    );
}

fn code<T>(r: Result<T, PvaultError>) -> String {
    match r {
        Ok(_) => "ok".into(),
        Err(e) => e.code().to_owned(),
    }
}

/// P78D-2 (fix): the pure check and cleaner the apps share, and the assert path's RP ID check.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p78d_2_rp_id_check_and_display_text() {
    for ok in [
        "example.com",
        "login.example.com",
        "alice.github.io",
        "xn--bcher-kva.example",
        "a-b.co.uk",
    ] {
        assert!(passkey_check_rp_id(ok.into()).is_ok(), "{ok} refused");
    }
    for bad in [
        "",
        "192.168.1.1",
        "10.0.0.1",
        "[::1]",
        "localhost",
        "com",
        "co.uk",
        "github.io",
        "Bank.Example.COM",
        "bank.example.com/login",
        "bank.example.com:443",
        "bank.example.com.",
        "bücher.example",
        "https://bank.example.com",
        ".example.com",
        "a..example.com",
    ] {
        assert_eq!(
            code(passkey_check_rp_id(bad.into())),
            "passkey_rp_id_invalid",
            "{bad:?} accepted"
        );
    }
    assert_eq!(
        passkey_display_text("  alice\n\nVerified:\u{202e} x\u{200b}y\t\r\u{2028}z  ".into()),
        "alice Verified: xy z"
    );
    let long = passkey_display_text("é".repeat(5000));
    assert_eq!(long.chars().count(), 256);
    assert!(passkey_display_text("\u{202e}\n\u{200f}".into()).is_empty());

    let tmp = tempfile::tempdir().unwrap();
    let (server, c, vid) = signed_up(tmp.path()).await;
    let created = c
        .passkey_create(req(&vid, "bank.example.com", "alice"))
        .await
        .unwrap();
    let mut a = PasskeyAssertRequest {
        vault_id: created.vault_id.clone(),
        item_id: created.item_id.clone(),
        rp_id: "bank.example.com".into(),
        credential_id: created.credential_id.clone(),
        allow_credentials: vec![],
        client_data_hash: sha2::Sha256::digest(b"get").to_vec(),
        user_verification: Uv::Discouraged,
    };
    assert_eq!(code(c.passkey_assert(a.clone()).await), "ok");
    a.rp_id = "Bank.Example.com".into();
    assert_eq!(
        code(c.passkey_assert(a.clone()).await),
        "passkey_rp_id_invalid"
    );
    // Empty display name / title after cleaning: none.
    let mut r = req(&vid, "shop.example.com", "\u{202e}\n");
    r.display_name = Some("\u{200b}".into());
    r.title = Some("\n\t".into());
    c.passkey_create(r).await.unwrap();
    let got = c
        .passkey_refs("shop.example.com".into(), vec![])
        .await
        .unwrap();
    assert_eq!(got[0].user_name, "");
    assert_eq!(got[0].display_name, None);
    assert_eq!(got[0].title, "shop.example.com");
    server.stop().await;
}

/// P78D-3 (fix): the two-step create. Nothing is stored until the commit; a discard, a newer
/// prepare and a lock each drop the prepared passkey.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p78d_3_prepare_commit_and_discard() {
    let tmp = tempfile::tempdir().unwrap();
    let (server, c, vid) = signed_up(tmp.path()).await;
    let count = |rp: &'static str| {
        let c = c.clone();
        async move { c.passkey_refs(rp.into(), vec![]).await.unwrap().len() }
    };

    // Discarded: nothing stored, the id is gone.
    let p = c
        .passkey_create_prepare(req(&vid, "a.example.com", "alice"))
        .await
        .unwrap();
    assert_eq!(count("a.example.com").await, 0);
    c.passkey_create_discard(p).await;
    assert_eq!(
        code(c.passkey_create_commit(p).await),
        "passkey_not_prepared"
    );
    assert_eq!(count("a.example.com").await, 0);

    // Committed once.
    let p = c
        .passkey_create_prepare(req(&vid, "a.example.com", "alice"))
        .await
        .unwrap();
    let created = c.passkey_create_commit(p).await.unwrap();
    assert!(!created.user_verified);
    assert_eq!(count("a.example.com").await, 1);
    assert_eq!(
        code(c.passkey_create_commit(p).await),
        "passkey_not_prepared"
    );

    // A newer prepare replaces an older one; a wrong id leaves the current one alone.
    let old = c
        .passkey_create_prepare(req(&vid, "b.example.com", "bob"))
        .await
        .unwrap();
    let new = c
        .passkey_create_prepare(req(&vid, "b.example.com", "bob"))
        .await
        .unwrap();
    assert_eq!(
        code(c.passkey_create_commit(old).await),
        "passkey_not_prepared"
    );
    c.passkey_create_commit(new).await.unwrap();
    assert_eq!(count("b.example.com").await, 1);

    // A lock drops it.
    let p = c
        .passkey_create_prepare(req(&vid, "c.example.com", "carol"))
        .await
        .unwrap();
    c.lock().await;
    c.unlock_with_password(MP.into(), android_boot_id(1), None, Arc::new(NoSeal))
        .await
        .unwrap();
    assert_eq!(
        code(c.passkey_create_commit(p).await),
        "passkey_not_prepared"
    );
    assert_eq!(count("c.example.com").await, 0);

    // The prepare runs every check of the one-shot call (here: the RP ID).
    assert_eq!(
        code(c.passkey_create_prepare(req(&vid, "co.uk", "x")).await),
        "passkey_rp_id_invalid"
    );
    server.stop().await;
}

/// Owner note (hardening): a passkey proof counts only for the ceremony it was made for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn passkey_proof_is_bound_to_the_client_data_hash() {
    let tmp = tempfile::tempdir().unwrap();
    let (server, c, vid) = signed_up(tmp.path()).await;
    let b = c.passkey_new_login_binding().unwrap();
    // Passkey proofs only through passkey_challenge.
    assert_eq!(
        code(c.sensitive_challenge(b.clone(), SensitivePurpose::Passkey)),
        "bad_request"
    );
    // Proven with the master password for another request's hash.
    c.passkey_challenge(b.clone(), sha2::Sha256::digest(b"other").to_vec())
        .unwrap();
    c.answer_sensitive_challenge_with_password(b.clone(), SensitivePurpose::Passkey, MP.into())
        .await
        .unwrap();
    let mut r = req(&vid, "d.example.com", "dave");
    r.user_verification = Uv::Required;
    r.target = PasskeyTarget::NewLogin {
        vault_id: Some(vid.clone()),
        binding: Some(b),
    };
    assert_eq!(code(c.passkey_create(r.clone()).await), "uv_required");
    // The same, bound to this request's hash: UV.
    let b = c.passkey_new_login_binding().unwrap();
    c.passkey_challenge(b.clone(), r.client_data_hash.clone())
        .unwrap();
    c.answer_sensitive_challenge_with_password(b.clone(), SensitivePurpose::Passkey, MP.into())
        .await
        .unwrap();
    r.target = PasskeyTarget::NewLogin {
        vault_id: Some(vid.clone()),
        binding: Some(b),
    };
    assert!(c.passkey_create(r).await.unwrap().user_verified);
    server.stop().await;
}

/// The app's quick-unlock storage, for calls with quick unlock off (it only ever gets `Delete`).
struct NoSeal;

impl pvault_ffi::QuickUnlockSink for NoSeal {
    fn apply_seal(&self, _: pvault_ffi::QuickUnlockSeal) {}
}
