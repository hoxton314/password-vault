//! The FFI layer end to end against a real in-process `pvault-server` (unix socket, test-support
//! fake gate) through the `dev-server` transport, as the apps would drive it: sign-up with two
//! synthetic security keys, master-password unlock, sync, items, reveal, history, quick unlock,
//! lock; enrolment of a second (Android) device through the handoff path; a key added through the
//! handoff with the "who answered" confirmation.

#[path = "support/authenticator.rs"]
mod authenticator;
#[path = "../../pvault-native/tests/support/dev_server.rs"]
mod dev_server;

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{Arc, Mutex};

use authenticator::{Key, trust_ca};
use dev_server::{DEV_PEER, DevServer};
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature, SigningKey};
use pvault_core::encoding::encode_b64url;
use pvault_core::rng::{OsRng, SecureRng as _};
use pvault_ffi::{
    AppPlatform, ClientInfo, CsvFormat, DeviceKey, Endpoint, FieldDraft, ItemDraft, ItemFilter,
    KeyError, LocalKeyWrapper, PvaultError, QuickUnlockSeal, QuickUnlockSink, RouteCheck,
    SetupSession, StepUpPurpose, TAILSCALE_NOT_CONNECTED, UrlRule, VaultClient, android_boot_id,
    check_local_unlock,
};
use serde_json::Value;

const ORIGIN: &str = pvault_core::client::WEB_ORIGIN;
/// Seven EFF words: passes D56. Synthetic.
const MP: &str = "plaza unbounded oxidize rumble tadpole smirk overdue";
const MP2: &str = "jogging velvet anchovy saturate hubcap rotunda pelican";

/// The tests' Secure Enclave: a software P-256 key behind the foreign trait. Returns DER, like the
/// platforms.
struct SoftKey(SigningKey);

impl SoftKey {
    fn new() -> Arc<Self> {
        Arc::new(Self(
            SigningKey::from_slice(&OsRng.array::<32>().unwrap()).unwrap(),
        ))
    }
}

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

/// The tests' Keystore / Secure Enclave wrap: XOR with a pad and the AAD checked, like AES-GCM.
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

fn info(platform: AppPlatform) -> ClientInfo {
    ClientInfo {
        platform,
        app_version: "0.7.0".into(),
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

/// What the `/ceremony` handoff page does on Android: `POST /v1/ceremonies/{id} {credential}`.
async fn page_answers(socket: &Path, ceremony_id: &str, credential: &Value) {
    use pvault_core::client::{Method, Request, Transport};
    use pvault_native::transport::{TransportOptions, UnixTransport};
    let t = UnixTransport::new(socket, DEV_PEER, TransportOptions::default());
    let body = serde_json::to_vec(&serde_json::json!({ "credential": credential })).unwrap();
    let r = t
        .send(Request {
            method: Method::Post,
            path: format!("/v1/ceremonies/{ceremony_id}"),
            headers: vec![
                ("pvault-client".into(), "web/0.7.0".into()),
                ("content-type".into(), "application/json".into()),
                ("pvault-csrf".into(), "1".into()),
            ],
            body: Some(body),
        })
        .await
        .unwrap();
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
}

/// A 2×2 PNG of one opaque colour, built by hand (stored deflate block): a synthetic favicon for the
/// item-icon tests (data-model §17).
fn tiny_png(rgb: [u8; 3]) -> Vec<u8> {
    fn crc32(bytes: &[u8]) -> u32 {
        let mut crc = 0xffff_ffffu32;
        for b in bytes {
            crc ^= u32::from(*b);
            for _ in 0..8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ 0xedb8_8320
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    }
    fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        let start = out.len();
        out.extend_from_slice(kind);
        out.extend_from_slice(data);
        let crc = crc32(&out[start..]);
        out.extend_from_slice(&crc.to_be_bytes());
    }
    // Two rows: filter byte 0, then two RGBA pixels.
    let row = [0, rgb[0], rgb[1], rgb[2], 255, rgb[0], rgb[1], rgb[2], 255];
    let raw = [row, row].concat();
    let (mut a, mut b) = (1u32, 0u32);
    for x in &raw {
        a = (a + u32::from(*x)) % 65521;
        b = (b + a) % 65521;
    }
    let len = raw.len() as u16;
    let mut z = vec![0x78, 0x01, 0x01];
    z.extend_from_slice(&len.to_le_bytes());
    z.extend_from_slice(&(!len).to_le_bytes());
    z.extend_from_slice(&raw);
    z.extend_from_slice(&((b << 16) | a).to_be_bytes());
    let mut png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    chunk(&mut png, b"IHDR", &[0, 0, 0, 2, 0, 0, 0, 2, 8, 6, 0, 0, 0]);
    chunk(&mut png, b"IDAT", &z);
    chunk(&mut png, b"IEND", &[]);
    png
}

fn login_draft(title: &str, user: &str, pw: &str) -> ItemDraft {
    let f = |kind: &str, v: &str| FieldDraft {
        field_id: None,
        label: kind.into(),
        kind: kind.into(),
        value: v.into(),
        keep: false,
    };
    ItemDraft {
        kind: "login".into(),
        title: title.into(),
        fields: vec![f("username", user), f("password", pw)],
        url_rules: vec![UrlRule {
            value: "https://git.example.com/".into(),
            mode: String::new(),
            cert_sha256: vec![],
        }],
        notes: Some("synthetic note".into()),
        keep_notes: false,
        favorite: false,
        tags: None,
        sensitive: None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signup_unlock_items_quick_unlock_lock() {
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let ep = Endpoint::dev_unix_socket(server.socket.display().to_string(), DEV_PEER.into());
    assert!(!ep.is_production());

    // --- sign-up on an iPhone: two keys through the "native prompt" ---------------------------
    let key = SoftKey::new();
    let setup = SetupSession::new(
        ep.clone(),
        info(AppPlatform::Ios),
        "Test iPhone".into(),
        key.clone(),
        None,
    )
    .unwrap();
    assert!(setup.meta().await.unwrap().signup_open);
    let mut st = setup
        .signup_begin(token.clone(), "owner".into())
        .await
        .unwrap();
    assert!(!st.can_finish);
    // Finishing early is refused (two-key rule).
    let e = setup.signup_prepare(MP.into()).await.unwrap_err();
    assert_eq!(e.code(), "not_enough_keys");
    let mut keys = vec![Key::new(), Key::new()];
    for k in &keys {
        let c = st.ceremony.clone().unwrap();
        let cred = k.register(&opts(&c.options_json), ORIGIN);
        st = setup.signup_register_key(cred.to_string()).await.unwrap();
    }
    assert!(st.can_finish);
    assert_eq!(st.registered.len(), 2);
    assert_eq!(st.registered[0].credential_fingerprint.len(), 19);
    // A weak master password is refused before anything is derived.
    let e = setup.signup_prepare("owner123".into()).await.unwrap_err();
    assert_eq!(e.code(), "weak_master_password");
    let kit = setup.signup_prepare(MP.into()).await.unwrap();
    // A mistyped kit fails the self-test.
    let wrong = setup.signup_finish("AAAA-BBBB".into(), "Personal".into(), vec![]);
    assert!(wrong.await.is_err());
    // The failed finish consumed the flow: start again (a fresh sign-up on the same token).
    let e = setup
        .signup_finish(kit.clone(), "Personal".into(), vec![])
        .await
        .unwrap_err();
    assert_eq!(e.code(), "bad_request");
    let mut st = setup.signup_begin(token, "owner".into()).await.unwrap();
    keys = vec![Key::new(), Key::new()];
    for k in &keys {
        let c = st.ceremony.clone().unwrap();
        st = setup
            .signup_register_key(k.register(&opts(&c.options_json), ORIGIN).to_string())
            .await
            .unwrap();
    }
    let kit = setup.signup_prepare(MP.into()).await.unwrap();
    let client = setup
        .signup_finish(
            kit,
            "Personal".into(),
            vec!["Keychain".into(), "Safe".into()],
        )
        .await
        .unwrap();
    let status = client.status().await.unwrap();
    assert!(status.unlocked && status.signed_in);
    assert_eq!(status.username, "owner");
    assert_eq!(status.security_key_count, Some(2));
    let state = client.take_device_state_update().await.unwrap().unwrap();
    assert!(client.take_device_state_update().await.unwrap().is_none());

    // --- items ---------------------------------------------------------------------------------
    let vaults = client.vaults().await.unwrap();
    assert_eq!(vaults.len(), 1);
    assert_eq!(vaults[0].name, "Personal");
    let vid = vaults[0].vault_id.clone();
    // An import plan (D117); nothing is written.
    let csv = b"Group,Title,Username,Password,URL,Notes,TOTP,Icon,Last Modified,Created\n\
        Root/Mail,Mail,alice,pw-synthetic,https://mail.example.com/,,,0,,\n\
        Root/Recycle Bin,Old,alice,pw-synthetic-2,https://old.example.com/,,,0,,\n";
    let plan = client
        .import_plan(vid.clone(), csv.to_vec(), None)
        .await
        .unwrap();
    assert_eq!(plan.format, CsvFormat::KeePassXc);
    assert_eq!((plan.entries.len(), plan.not_imported.len()), (1, 1));
    assert_eq!(plan.not_imported[0].reason, "in the recycle bin");
    let e = client
        .import_plan(vid.clone(), csv.to_vec(), Some(CsvFormat::Bitwarden))
        .await
        .unwrap_err();
    assert_eq!(e.code(), "bad_request");
    let saved = client
        .create_item(vid.clone(), login_draft("Git", "alice", "pw-one-synthetic"))
        .await
        .unwrap();
    let list = client.items(ItemFilter::default()).await.unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].subtitle.as_deref(), Some("alice"));
    let detail = client.item(saved.item_id.clone()).await.unwrap();
    let pw = detail
        .fields
        .iter()
        .find(|f| f.field_id == "password")
        .unwrap();
    assert!(
        pw.concealed && pw.value.is_none(),
        "secrets are not in the view"
    );
    assert_eq!(
        client
            .reveal_field(saved.item_id.clone(), "password".into())
            .await
            .unwrap(),
        "pw-one-synthetic"
    );
    // Codes, never seeds (D112): the built-in `otp` is refused before any lookup or gate.
    assert_eq!(
        client
            .reveal_field(saved.item_id.clone(), "otp".into())
            .await
            .unwrap_err()
            .code(),
        "bad_request"
    );
    // Edit: keep the username and notes, change the password.
    let mut draft = login_draft("Git", "", "pw-two-synthetic");
    draft.fields[0] = FieldDraft {
        field_id: Some("username".into()),
        label: "username".into(),
        kind: "username".into(),
        value: String::new(),
        keep: true,
    };
    draft.notes = None;
    draft.keep_notes = true;
    let saved2 = client
        .update_item(saved.item_id.clone(), detail.summary.revision, draft)
        .await
        .unwrap();
    assert_eq!(saved2.revision, detail.summary.revision + 1);

    // Item icons (data-model §17): the key in the list, RGBA from the core, rate-limited writes.
    let page = "https://git.example.com/login".to_owned();
    assert!(
        client
            .item_icon_wanted(saved.item_id.clone(), page.clone())
            .await
    );
    assert!(
        !client
            .item_icon_wanted(saved.item_id.clone(), "https://example.com/".into())
            .await
    );
    let refused = client
        .set_item_icon(saved.item_id.clone(), page.clone(), b"<svg/>".to_vec())
        .await
        .unwrap_err();
    assert!(matches!(&refused, PvaultError::InvalidInput { code, .. } if code == "icon_not_png"));
    assert!(
        client
            .set_item_icon(saved.item_id.clone(), page.clone(), tiny_png([3, 4, 5]))
            .await
            .unwrap()
    );
    let list = client.items(ItemFilter::default()).await.unwrap();
    assert_eq!(list[0].icon_key.as_deref().map(str::len), Some(64));
    let img = client
        .item_icon(saved.item_id.clone())
        .await
        .unwrap()
        .unwrap();
    assert_eq!((img.width, img.height, img.rgba.len()), (64, 64, 16384));
    assert_eq!(&img.rgba[..4], &[3, 4, 5, 255]);
    assert_eq!(
        pvault_ffi::icon_decode(tiny_png([3, 4, 5]))
            .unwrap_err()
            .code(),
        "icon_bad_stored"
    );
    assert!(
        client
            .remove_item_icon(saved.item_id.clone())
            .await
            .unwrap()
    );
    let limited = client
        .set_item_icon(saved.item_id.clone(), page, tiny_png([6, 7, 8]))
        .await
        .unwrap_err();
    assert_eq!(limited.code(), "icon_rate_limited");
    assert_eq!(client.item_icon(saved.item_id.clone()).await.unwrap(), None);
    assert_eq!(
        client
            .reveal_field(saved.item_id.clone(), "username".into())
            .await
            .unwrap(),
        "alice"
    );
    assert_eq!(
        client
            .reveal_field(saved.item_id.clone(), "notes".into())
            .await
            .unwrap(),
        "synthetic note"
    );
    let hist = client
        .password_history(saved.item_id.clone())
        .await
        .unwrap();
    assert_eq!(hist.len(), 1);
    assert_eq!(
        client
            .reveal_field(saved.item_id.clone(), "history:0".into())
            .await
            .unwrap(),
        "pw-one-synthetic"
    );
    // The fill path: an iOS service identifier finds it, D7 keeps other hosts out.
    let fill = client
        .fill_candidates(pvault_ffi::MatchContext::IosService {
            is_url: false,
            identifier: "git.example.com".into(),
        })
        .await
        .unwrap();
    assert_eq!(fill.outcome.matches.len(), 1);
    assert_eq!(fill.items[0].item_id, saved.item_id);
    let cred = client.fill_credential(saved.item_id.clone()).await.unwrap();
    assert_eq!(cred.password.as_deref(), Some("pw-two-synthetic"));
    let ids = client.credential_identities().await.unwrap();
    assert_eq!(ids.len(), 1);
    assert_eq!(ids[0].username, "alice");
    // Attachments.
    let s = client
        .add_attachment(
            saved.item_id.clone(),
            "note.txt".into(),
            "text/plain".into(),
            b"synthetic attachment".to_vec(),
        )
        .await
        .unwrap();
    let d = client.item(s.item_id.clone()).await.unwrap();
    assert_eq!(d.attachments.len(), 1);
    assert_eq!(
        client
            .read_attachment(s.item_id.clone(), d.attachments[0].attachment_id.clone())
            .await
            .unwrap(),
        b"synthetic attachment"
    );
    // Trash and restore.
    client.trash_item(saved.item_id.clone()).await.unwrap();
    assert!(
        client
            .items(ItemFilter::default())
            .await
            .unwrap()
            .is_empty()
    );
    client.restore_item(saved.item_id.clone()).await.unwrap();
    assert_eq!(client.items(ItemFilter::default()).await.unwrap().len(), 1);
    // A sign-up entry doesn't send a boot marker: quick unlock waits for an MP unlock.
    let w = Arc::new(SoftWrapper::default());
    let sink = Seals::new();
    let boot = android_boot_id(1);
    let e = client
        .seal_local_unlock(boot.clone(), w.clone())
        .await
        .unwrap_err();
    assert_eq!(e.code(), "mp_entry_required");
    let state = client
        .take_device_state_update()
        .await
        .unwrap()
        .unwrap_or(state);
    client.lock().await;
    let e = client.items(ItemFilter::default()).await.unwrap_err();
    assert!(matches!(e, PvaultError::Locked { .. }), "{e:?}");

    // --- a fresh process: the client from the stored state, master-password unlock ---------------
    let client = VaultClient::new(
        ep.clone(),
        info(AppPlatform::Ios),
        state.clone(),
        key.clone(),
    )
    .unwrap();
    // Another device key is refused at once.
    let e = VaultClient::new(
        ep.clone(),
        info(AppPlatform::Ios),
        state.clone(),
        SoftKey::new(),
    )
    .unwrap_err();
    assert_eq!(e.code(), "device_key_mismatch");
    let e = client
        .unlock_with_password(MP2.into(), boot.clone(), None, Seals::new())
        .await
        .unwrap_err();
    assert_eq!(e.code(), "wrong_master_password");
    assert!(matches!(e, PvaultError::WrongCredentials { .. }));
    let out = client
        .unlock_with_password(MP.into(), boot.clone(), None, sink.clone())
        .await
        .unwrap();
    assert!(!out.kdf_changed);
    assert!(client.status().await.unwrap().mp_entered);
    assert!(client.verify_master_password(MP.into()).await.unwrap());
    assert!(!client.verify_master_password(MP2.into()).await.unwrap());
    let stored = client
        .seal_local_unlock(boot.clone(), w.clone())
        .await
        .unwrap();
    assert!(check_local_unlock(stored.clone(), boot.clone(), 0).usable);
    assert_eq!(client.items(ItemFilter::default()).await.unwrap().len(), 1);
    let state = client
        .take_device_state_update()
        .await
        .unwrap()
        .unwrap_or(state);
    client.lock().await;

    // --- quick unlock ------------------------------------------------------------------------------
    let client = VaultClient::new(
        ep.clone(),
        info(AppPlatform::Ios),
        state.clone(),
        key.clone(),
    )
    .unwrap();
    // Another boot: refused locally, before any key is touched.
    let e = client
        .quick_unlock(stored.clone(), android_boot_id(2), w.clone())
        .await
        .unwrap_err();
    assert_eq!(e.code(), "stale_boot_id");
    client
        .quick_unlock(stored.clone(), boot.clone(), w.clone())
        .await
        .unwrap();
    let st = client.status().await.unwrap();
    assert!(st.unlocked && !st.mp_entered);
    assert_eq!(st.session_kind.as_deref(), Some("unlock"));
    assert_eq!(
        client.items(ItemFilter::default()).await.unwrap()[0].title,
        "Git"
    );
    // An unlock session can't seal again or change the account.
    assert_eq!(
        client
            .seal_local_unlock(boot.clone(), w.clone())
            .await
            .unwrap_err()
            .code(),
        "mp_entry_required"
    );
    // Upgrading the quick unlock with the master password: a wrong one changes nothing ...
    let e = client
        .enter_master_password(MP2.into(), boot.clone(), None, Seals::new())
        .await
        .unwrap_err();
    assert_eq!(e.code(), "wrong_master_password");
    let st = client.status().await.unwrap();
    assert!(st.unlocked && !st.mp_entered);
    // ... the right one gives a session with the AuthKey, still unlocked, and may seal again.
    client
        .enter_master_password(MP.into(), boot.clone(), None, Seals::new())
        .await
        .unwrap();
    let st = client.status().await.unwrap();
    assert!(st.unlocked && st.mp_entered);
    assert_eq!(st.session_kind.as_deref(), Some("mp"));
    client
        .seal_local_unlock(boot.clone(), w.clone())
        .await
        .unwrap();
    client.lock().await;
    assert!(!client.status().await.unwrap().unlocked);
    assert_eq!(
        client
            .enter_master_password(MP.into(), boot.clone(), None, Seals::new())
            .await
            .unwrap_err()
            .code(),
        "locked"
    );

    // --- enrol an Android device through the handoff ---------------------------------------------
    let akey = SoftKey::new();
    let aset = SetupSession::new(
        ep.clone(),
        info(AppPlatform::Android),
        "Test Pixel".into(),
        akey.clone(),
        None,
    )
    .unwrap();
    let e = aset
        .enrol_begin("owner".into(), MP2.into())
        .await
        .unwrap_err();
    assert_eq!(e.code(), "wrong_master_password");
    let en = aset.enrol_begin("owner".into(), MP.into()).await.unwrap();
    assert_eq!(en.fingerprint, aset.fingerprint());
    assert!(en.ceremony.handoff_url.is_some());
    // Finishing before the page answered is refused.
    let st = aset.ceremony_status(en.ceremony.clone()).await.unwrap();
    assert!(!st.satisfied);
    assert_eq!(st.fingerprint.as_deref(), Some(en.fingerprint.as_str()));
    let assertion = keys[0].assert(&opts(&en.ceremony.options_json), ORIGIN);
    page_answers(&server.socket, &en.ceremony.ceremony_id, &assertion).await;
    let android = aset.enrol_finish_handoff().await.unwrap();
    assert!(android.status().await.unwrap().unlocked);
    // D105 (h), crypto §5.3: the head a fresh device accepted, for the enrolment's done screen.
    let head = android
        .first_verified_head()
        .await
        .unwrap()
        .expect("a fresh device");
    assert!(head.head_seq >= 1 && head.head_created_at_ms > 0);
    assert_eq!(head.user_key_epoch, 1);
    assert!(!head.writer_device_id.is_empty());
    assert_eq!(
        android.items(ItemFilter::default()).await.unwrap()[0].title,
        "Git"
    );

    // --- add a key through the handoff: the "who answered" confirmation ------------------------
    let su = android
        .begin_stepup(StepUpPurpose::KeyAdd, None)
        .await
        .unwrap();
    let a = keys[1].assert(&opts(&su.options_json), ORIGIN);
    page_answers(&server.socket, &su.ceremony_id, &a).await;
    let reg = android.begin_key_add().await.unwrap();
    let third = Key::new();
    page_answers(
        &server.socket,
        &reg.ceremony_id,
        &third.register(&opts(&reg.options_json), ORIGIN),
    )
    .await;
    let st = android.ceremony_status(reg.clone()).await.unwrap();
    let shown = st.registered.unwrap();
    let e = android
        .finish_key_add_handoff(reg.clone(), "0000 0000 0000 0000".into(), "Spare".into())
        .await
        .unwrap_err();
    assert_eq!(e.code(), "registration_mismatch");
    let added = android
        .finish_key_add_handoff(reg, shown.credential_fingerprint.clone(), "Spare".into())
        .await
        .unwrap();
    assert_eq!(added.credential_fingerprint, shown.credential_fingerprint);
    assert_eq!(android.security_keys().await.unwrap().len(), 3);
    let devices = android.devices().await.unwrap();
    assert_eq!(devices.len(), 2);
    assert!(devices.iter().any(|d| d.current && d.platform == "android"));
    android.lock().await;

    server.stop().await;
}

/// The app's route check (api.md §2 check (3)), switchable, counting how often it is asked.
#[derive(Default)]
struct Vpn {
    up: std::sync::atomic::AtomicBool,
    asked: std::sync::atomic::AtomicUsize,
}

impl RouteCheck for Vpn {
    fn vpn_active(&self) -> bool {
        self.asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.up.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// The app's quick-unlock storage: records every seal the library hands it.
#[derive(Default)]
struct Seals(std::sync::Mutex<Vec<QuickUnlockSeal>>);

impl QuickUnlockSink for Seals {
    fn apply_seal(&self, seal: QuickUnlockSeal) {
        self.0.lock().unwrap().push(seal);
    }
}

impl Seals {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }
    fn take(&self) -> Vec<QuickUnlockSeal> {
        std::mem::take(&mut *self.0.lock().unwrap())
    }
    /// Exactly one seal since the last take, a new record.
    fn replaced(&self) -> (Vec<u8>, u64) {
        match &self.take()[..] {
            [
                QuickUnlockSeal::Replace {
                    record,
                    not_after_ms,
                },
            ] => (record.clone(), *not_after_ms),
            other => panic!("expected one new record, got {other:?}"),
        }
    }
}

/// Review C3 (api.md §2 check (3)) and C4 (crypto §8.3): every request of a route-checked endpoint
/// asks the app's check first and a "no" refuses it with `tailscale_not_connected`; every
/// master-password entry (unlock, `enter_master_password`, MP change) seals a new quick-unlock
/// record, a quick unlock keeps the old one, a setup flow seals none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn route_check_and_reseal_at_every_mp_entry() {
    use std::sync::atomic::Ordering::SeqCst;
    trust_ca();
    let tmp = tempfile::tempdir().unwrap();
    let (server, token) = server_with_token(tmp.path()).await;
    let vpn = Arc::new(Vpn::default());
    let ep = Endpoint::dev_unix_socket_route_checked(
        server.socket.display().to_string(),
        DEV_PEER.into(),
        vpn.clone(),
    );

    // --- C3: VPN down → refused before sending; up → the same call goes through -----------------
    let key = SoftKey::new();
    let setup = SetupSession::new(
        ep.clone(),
        info(AppPlatform::Ios),
        "Test iPhone".into(),
        key.clone(),
        None,
    )
    .unwrap();
    let e = setup.meta().await.unwrap_err();
    assert!(
        matches!(&e, PvaultError::Network { code, detail }
            if code == TAILSCALE_NOT_CONNECTED && detail == "Tailscale isn't connected"),
        "{e:?}"
    );
    assert_eq!(vpn.asked.load(SeqCst), 1);
    vpn.up.store(true, SeqCst);
    assert!(setup.meta().await.unwrap().signup_open);

    // --- sign-up (a setup flow: no boot marker, so nothing to seal) ------------------------------
    let mut st = setup.signup_begin(token, "owner".into()).await.unwrap();
    let mut keys = vec![Key::new(), Key::new()];
    for k in &keys {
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
    let w = Arc::new(SoftWrapper::default());
    let sink = Seals::new();
    let boot = android_boot_id(1);
    assert_eq!(
        client
            .seal_local_unlock(boot.clone(), w.clone())
            .await
            .unwrap_err()
            .code(),
        "mp_entry_required"
    );
    // Every call asks the check: the VPN going down mid-session refuses the next request.
    let asked = vpn.asked.load(SeqCst);
    vpn.up.store(false, SeqCst);
    assert_eq!(
        client.sync().await.unwrap_err().code(),
        TAILSCALE_NOT_CONNECTED
    );
    assert!(vpn.asked.load(SeqCst) > asked);
    vpn.up.store(true, SeqCst);
    let state = client.device_state().await.unwrap();
    client.lock().await;

    // --- MP unlock: with a wrapper a record is sealed; without one, "delete the old one" ---------
    let client = VaultClient::new(
        ep.clone(),
        info(AppPlatform::Ios),
        state.clone(),
        key.clone(),
    )
    .unwrap();
    client
        .unlock_with_password(MP.into(), boot.clone(), None, sink.clone())
        .await
        .unwrap();
    assert_eq!(sink.take(), [QuickUnlockSeal::Delete { reason: None }]);
    client.lock().await;
    client
        .unlock_with_password(MP.into(), boot.clone(), Some(w.clone()), sink.clone())
        .await
        .unwrap();
    let (rec1, after1) = sink.replaced();
    assert_eq!(
        check_local_unlock(rec1.clone(), boot.clone(), 0).not_after_ms,
        Some(after1)
    );
    let state = client
        .take_device_state_update()
        .await
        .unwrap()
        .unwrap_or(state);
    client.lock().await;

    // --- quick unlock keeps the record; enter_master_password replaces it with a later one -------
    let client = VaultClient::new(
        ep.clone(),
        info(AppPlatform::Ios),
        state.clone(),
        key.clone(),
    )
    .unwrap();
    client
        .quick_unlock(rec1.clone(), boot.clone(), w.clone())
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    // A wrong master password seals nothing (the call fails, the old record stays the current one).
    assert_eq!(
        client
            .enter_master_password(MP2.into(), boot.clone(), Some(w.clone()), sink.clone())
            .await
            .unwrap_err()
            .code(),
        "wrong_master_password"
    );
    assert_eq!(sink.take(), []);
    client
        .enter_master_password(MP.into(), boot.clone(), Some(w.clone()), sink.clone())
        .await
        .unwrap();
    let (rec2, after2) = sink.replaced();
    assert!(after2 > after1, "the new record counts from the new entry");
    assert_ne!(rec2, rec1, "a new LocalWrapKey and blob");

    // --- MP change (step-up, then the change): a record under the new KEK ------------------------
    let su = client
        .begin_stepup(StepUpPurpose::MpChange, None)
        .await
        .unwrap();
    client
        .answer_ceremony(
            su.clone(),
            keys[0].assert(&opts(&su.options_json), ORIGIN).to_string(),
        )
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    client
        .change_master_password(MP2.into(), boot.clone(), Some(w.clone()), sink.clone())
        .await
        .unwrap();
    let (rec3, after3) = sink.replaced();
    assert!(after3 > after2);
    let state = client
        .take_device_state_update()
        .await
        .unwrap()
        .unwrap_or(state);
    client.lock().await;

    // The record from before the change no longer opens; the new one does.
    let client = VaultClient::new(ep.clone(), info(AppPlatform::Ios), state, key.clone()).unwrap();
    assert!(
        client
            .quick_unlock(rec2, boot.clone(), w.clone())
            .await
            .is_err()
    );
    client.lock().await;
    client
        .quick_unlock(rec3, boot.clone(), w.clone())
        .await
        .unwrap();
    assert_eq!(sink.take(), [], "a quick unlock seals nothing");
    assert!(client.status().await.unwrap().unlocked);
    client.lock().await;
    server.stop().await;
}
