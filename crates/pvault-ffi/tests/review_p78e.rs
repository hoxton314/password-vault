//! Review E (post-handoff spec fixes C3 / C4, `docs/spec/review/phase7-8-spec-fixes.md`): proof
//! tests for its findings (P78E-3 fixed: no longer ignored). Synthetic data, a real
//! in-process `pvault-server` (dev transport) behind the route check, as in `tests/flows.rs`.
//!
//! `cargo test -p pvault-ffi --test review_p78e -- --include-ignored`

#[path = "support/authenticator.rs"]
mod authenticator;
#[path = "../../pvault-native/tests/support/dev_server.rs"]
mod dev_server;

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};

use authenticator::{Key, trust_ca};
use dev_server::{DEV_PEER, DevServer};
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature, SigningKey};
use pvault_core::encoding::encode_b64url;
use pvault_core::rng::{OsRng, SecureRng as _};
use pvault_ffi::{
    AppPlatform, ClientInfo, DeviceKey, Endpoint, KeyError, LocalKeyWrapper, QuickUnlockSeal,
    QuickUnlockSink, RouteCheck, SetupSession, TAILSCALE_NOT_CONNECTED, VaultClient,
    android_boot_id,
};
use serde_json::Value;

const ORIGIN: &str = pvault_core::client::WEB_ORIGIN;
/// Seven EFF words: passes D56. Synthetic.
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

#[derive(Default)]
struct SoftWrapper {
    aad: Mutex<Option<Vec<u8>>>,
}

impl LocalKeyWrapper for SoftWrapper {
    fn wrap(&self, key: Vec<u8>, aad: Vec<u8>) -> Result<Vec<u8>, KeyError> {
        *self.aad.lock().unwrap() = Some(aad);
        Ok(key.iter().map(|b| b ^ 0xa5).collect())
    }
    fn unwrap(&self, wrapped: Vec<u8>, aad: Vec<u8>) -> Result<Vec<u8>, KeyError> {
        if self.aad.lock().unwrap().as_deref() != Some(&aad[..]) {
            return Err(KeyError::Failed {
                detail: "aad".into(),
            });
        }
        Ok(wrapped.iter().map(|b| b ^ 0xa5).collect())
    }
}

/// The app's route check: up, or up for a budget of `budget` more requests and then down
/// (Tailscale dropping in the middle of a flow).
#[derive(Default)]
struct Vpn {
    asked: AtomicUsize,
    limited: AtomicBool,
    budget: AtomicUsize,
}

impl Vpn {
    fn drop_after(&self, n: usize) {
        self.budget.store(n, SeqCst);
        self.limited.store(true, SeqCst);
    }
    fn up(&self) {
        self.limited.store(false, SeqCst);
    }
}

impl RouteCheck for Vpn {
    fn vpn_active(&self) -> bool {
        self.asked.fetch_add(1, SeqCst);
        if !self.limited.load(SeqCst) {
            return true;
        }
        self.budget
            .try_update(SeqCst, SeqCst, |b| b.checked_sub(1))
            .is_ok()
    }
}

fn info() -> ClientInfo {
    ClientInfo {
        platform: AppPlatform::Android,
        app_version: "0.8.0".into(),
    }
}

fn opts(json: &str) -> Value {
    serde_json::from_str(json).unwrap()
}

async fn server_with_token(dir: &Path) -> (DevServer, String) {
    let srv = dir.join("server");
    std::fs::create_dir(&srv).unwrap();
    std::fs::set_permissions(&srv, std::fs::Permissions::from_mode(0o700)).unwrap();
    let raw: [u8; 32] = OsRng.array().unwrap();
    let hash: [u8; 32] = {
        use sha2::Digest;
        sha2::Sha256::digest(raw).into()
    };
    (
        DevServer::start(&srv, Some(hash)).await,
        encode_b64url(&raw),
    )
}

/// The app's quick-unlock storage: records every seal the library hands it.
#[derive(Default)]
struct Seals(Mutex<Vec<QuickUnlockSeal>>);

impl QuickUnlockSink for Seals {
    fn apply_seal(&self, seal: QuickUnlockSeal) {
        self.0.lock().unwrap().push(seal);
    }
}

impl Seals {
    /// Exactly one seal since the last call, a new record: returns it.
    fn record(&self) -> Vec<u8> {
        match &std::mem::take(&mut *self.0.lock().unwrap())[..] {
            [QuickUnlockSeal::Replace { record, .. }] => record.clone(),
            other => panic!("expected one new record, got {other:?}"),
        }
    }
}

/// P78E-3 (crypto §8.3 / C4): an `MP` entry whose login the server accepted but whose follow-up
/// sync fails is still an entry (`status().mp_entered`, the server's `last_mp_login_at` /
/// `boot_marker` were rewritten), so the app's `QuickUnlockSink` gets its new record even though
/// the call fails; the old record is replaced. Here the sync is refused by the route check
/// (Tailscale dropping between the login and the sync); a `rollback` while `restore_pending`
/// (Android keeps that session unlocked) or any network error at that point takes the same path.
/// Fixed: the sink is called once the login was accepted, success or not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p78e_3_mp_entry_with_failed_sync_still_seals() {
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let vpn = Arc::new(Vpn::default());
    let ep = Endpoint::dev_unix_socket_route_checked(
        server.socket.display().to_string(),
        DEV_PEER.into(),
        vpn.clone(),
    );
    let key = Arc::new(SoftKey(
        SigningKey::from_slice(&OsRng.array::<32>().unwrap()).unwrap(),
    ));

    // Sign-up with two synthetic security keys.
    let setup =
        SetupSession::new(ep.clone(), info(), "Test phone".into(), key.clone(), None).unwrap();
    let mut st = setup.signup_begin(token, "owner".into()).await.unwrap();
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
    let state = client.device_state().await.unwrap();
    client.lock().await;

    // MP unlock with quick unlock on: record 1.
    let w = Arc::new(SoftWrapper::default());
    let sink = Arc::new(Seals::default());
    let boot = android_boot_id(1);
    let client = VaultClient::new(ep.clone(), info(), state.clone(), key.clone()).unwrap();
    client
        .unlock_with_password(MP.into(), boot.clone(), Some(w.clone()), sink.clone())
        .await
        .unwrap();
    let rec1 = sink.record();
    let state = client
        .take_device_state_update()
        .await
        .unwrap()
        .unwrap_or(state);
    client.lock().await;

    // Quick unlock with it (no MP in the session), then measure how many requests a sync and a
    // whole `enter_master_password` take.
    let client = VaultClient::new(ep.clone(), info(), state.clone(), key.clone()).unwrap();
    client
        .quick_unlock(rec1, boot.clone(), w.clone())
        .await
        .unwrap();
    let a = vpn.asked.load(SeqCst);
    client.sync().await.unwrap();
    let sync_requests = vpn.asked.load(SeqCst) - a;
    let a = vpn.asked.load(SeqCst);
    client
        .enter_master_password(MP.into(), boot.clone(), Some(w.clone()), sink.clone())
        .await
        .unwrap();
    let rec2 = sink.record();
    let entry_requests = vpn.asked.load(SeqCst) - a;
    assert!(entry_requests > sync_requests && sync_requests > 0);

    // Another MP entry on the same session, with Tailscale dropping right after the login (the
    // sync is refused before anything is sent).
    let login_requests = entry_requests - sync_requests;
    vpn.drop_after(login_requests);
    let r = client
        .enter_master_password(MP.into(), boot.clone(), Some(w.clone()), sink.clone())
        .await;
    vpn.up();
    let e = r.expect_err("the sync after the login was refused");
    assert_eq!(e.code(), TAILSCALE_NOT_CONNECTED);
    let status = client.status().await.unwrap();
    // The entry took effect: the server accepted the login and the client holds the `AuthKey`...
    assert!(status.signed_in && status.mp_entered);
    assert_eq!(status.session_kind.as_deref(), Some("mp"));
    // ... and the sink got its new record although the call failed (crypto §8.3).
    let rec3 = sink.record();
    assert_ne!(rec3, rec2, "a new LocalWrapKey and blob");
    let state = client
        .take_device_state_update()
        .await
        .unwrap()
        .unwrap_or(state);
    client.lock().await;

    // The same for an unlock from locked (`unlock_with_password`): login accepted, sync refused.
    vpn.drop_after(login_requests);
    let r = client
        .unlock_with_password(MP.into(), boot.clone(), Some(w.clone()), sink.clone())
        .await;
    vpn.up();
    assert_eq!(r.unwrap_err().code(), TAILSCALE_NOT_CONNECTED);
    let rec4 = sink.record();
    assert_ne!(rec4, rec3);
    // The accepted login left the client signed in with the `AuthKey` (P78F-1) ...
    let status = client.status().await.unwrap();
    assert!(status.signed_in && status.mp_entered);
    // ... so the apps call `lock` (the contract of `unlock_with_password`), which drops it all.
    client.lock().await;
    let status = client.status().await.unwrap();
    assert!(!status.signed_in && !status.unlocked && !status.mp_entered);

    // A failure before the login (Tailscale already down) is no entry: nothing sealed.
    vpn.drop_after(0);
    let r = client
        .unlock_with_password(MP.into(), boot.clone(), Some(w.clone()), sink.clone())
        .await;
    vpn.up();
    assert_eq!(r.unwrap_err().code(), TAILSCALE_NOT_CONNECTED);
    assert!(sink.0.lock().unwrap().is_empty());

    // The record handed out on the failed path is a working one.
    let client = VaultClient::new(ep.clone(), info(), state, key.clone()).unwrap();
    client.quick_unlock(rec4, boot, w.clone()).await.unwrap();
    assert!(client.status().await.unwrap().unlocked);
    client.lock().await;
    server.stop().await;
}
