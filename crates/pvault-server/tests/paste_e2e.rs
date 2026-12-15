//! Pastes end to end through `pvault_core::client` (paste.md §12, server part): sign-up and enrolment
//! as in `client_e2e.rs`, then the whole paste flow on two devices (root, text and file pastes, list,
//! open, take, pin, expiry, delete, reset), the WebSocket nudges (`paste` on changes, `vault` on a
//! commit) over a real listener, and a user-key rotation that carries the paste root. Then the
//! review cases of crypto §23.5 checks 6 and 7 and the api §18.3 rotate-keys rule: a served root older
//! than the device's HWM, a rotation that loses to a concurrent reset, bound header fields changed by
//! The server, and a spoofed `taken`.

mod common;
mod signup_webauthn_support;

use std::future::poll_fn;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use common::*;
use futures_core::Stream;
use futures_sink::Sink;
use pvault_core::client::{
    Client, ClientConfig, DraftContent, ItemEdit, MaybeSend, Method, PasteDraft, PasteRootStatus,
    PasteState, Platform, Request, Response, SoftwareSigner, Transport, TransportError,
};
use pvault_core::device::StepUpPurpose;
use pvault_core::encoding::{DeviceId, VaultId, decode_b64url, encode_b64url};
use pvault_core::kdf::{AuthKey, CheckedKdfParams, Kek, derive_auth_key_and_kek};
use pvault_core::model::{
    CommonDetails, CommonOverview, Details, DetailsBody, LoginDetails, LoginOverview, Overview,
    OverviewBody,
};
use pvault_core::rng::OsRng;
use pvault_core::secret::{SecretBytes, SecretString};
use serde_json::{Value, json};
use signup_webauthn_support as wa;
use signup_webauthn_support::{Key, Knobs};
use tokio::net::UnixStream;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

const MP1: &str = "test-only Kq7vR2xL9pT4wZ8mN3sB6yD1fG5";

/// Rewrites a JSON answer (`"METHOD /path"`, body): a misbehaving server, test-only.
type Rewrite = Box<dyn Fn(&str, &mut Value) + Send + Sync>;

struct InProc {
    app: Arc<TestApp>,
    node: Node,
    rewrite: Arc<std::sync::Mutex<Option<Rewrite>>>,
}

impl InProc {
    fn set_rewrite(&self, f: Option<Rewrite>) {
        *self.rewrite.lock().unwrap() = f;
    }
}

impl Transport for InProc {
    fn send(
        &self,
        req: Request,
    ) -> impl Future<Output = Result<Response, TransportError>> + MaybeSend {
        let app = self.app.clone();
        let node = self.node;
        let rewrite = self.rewrite.clone();
        let method = match req.method {
            Method::Get => http::Method::GET,
            Method::Post => http::Method::POST,
            Method::Put => http::Method::PUT,
            Method::Delete => http::Method::DELETE,
            Method::Patch => http::Method::PATCH,
        };
        async move {
            let mut r = app
                .req(method, &req.path)
                .from(&node)
                .client(None)
                .no_csrf();
            for (k, v) in &req.headers {
                r = r.header(k, v);
            }
            if let Some(b) = req.body.clone() {
                r = r.body(b);
            }
            let resp = r.send().await;
            let mut body = resp.body.to_vec();
            if let Some(f) = rewrite.lock().unwrap().as_ref()
                && let Ok(mut v) = serde_json::from_slice::<Value>(&body)
            {
                let path = req.path.split('?').next().unwrap_or_default();
                f(&format!("{} {path}", req.method.as_str()), &mut v);
                body = serde_json::to_vec(&v).unwrap();
            }
            Ok(Response {
                status: resp.status.as_u16(),
                headers: resp
                    .headers
                    .iter()
                    .map(|(k, v)| (k.as_str().to_owned(), v.to_str().unwrap_or("").to_owned()))
                    .collect(),
                body,
            })
        }
    }
}

type C = Client<InProc, SoftwareSigner>;

fn setup(
    app: &Arc<TestApp>,
    node: Node,
    platform: Platform,
    name: &str,
) -> pvault_core::client::Setup<InProc, SoftwareSigner> {
    let a = app.clone();
    pvault_core::client::Setup::new(
        InProc {
            app: app.clone(),
            node,
            rewrite: Arc::default(),
        },
        SoftwareSigner::generate(&mut OsRng).unwrap(),
        ClientConfig::new(
            format!("{}/1.0.0", platform.as_str()),
            Arc::new(move || u64::try_from(a.now()).unwrap()),
        ),
        DeviceId::random(&mut OsRng).unwrap(),
        platform,
        name,
    )
}

fn derive(record: &CheckedKdfParams, mp: &str) -> (AuthKey, Kek) {
    derive_auth_key_and_kek(&SecretString::from_str_copy(mp), record).unwrap()
}

fn server_platform(p: Platform) -> pvault_server::http::role::Platform {
    use pvault_server::http::role::Platform as P;
    match p {
        Platform::Ios => P::Ios,
        _ => P::Linux,
    }
}

/// Sign-up on a Linux laptop, enrolment of an iPhone; both synced.
async fn two_devices(app: &Arc<TestApp>) -> (C, C, VaultId, Vec<Key>) {
    let (token, hash) = wa::setup_token();
    wa::install_token(app, hash);
    let s = setup(app, LAPTOP, Platform::Linux, "Laptop");
    let mut flow = s
        .signup_begin(&SecretString::from_str_copy(&token), "owner")
        .await
        .unwrap();
    let mut keys = vec![Key::new(), Key::new()];
    for k in &keys {
        let options = flow.ceremony.as_ref().unwrap().options.clone();
        let cred = k.register(
            &options,
            &Knobs::for_platform(server_platform(Platform::Linux)),
        );
        s.signup_register(&mut flow, &cred).await.unwrap();
    }
    let record = flow.new_kdf_record().unwrap();
    let (ak, kek) = derive(&record, MP1);
    let material = s.signup_material(&flow, &record, &kek).unwrap();
    let kit = material.printed_kit();
    let (mut l, v) = s
        .signup_finish(
            flow,
            material,
            kit.expose_secret(),
            ak,
            kek,
            "Personal",
            &[],
        )
        .await
        .unwrap();
    l.sync().await.unwrap();
    let s = setup(app, PHONE, Platform::Ios, "Phone");
    let pre = s.prelogin("owner").await.unwrap();
    let (ak, kek) = derive(&pre.params, MP1);
    let e = s.enrol_begin("owner", &pre.params, ak, kek).await.unwrap();
    let cred = keys[1].assert(
        &e.ceremony.options,
        &Knobs::for_platform(server_platform(Platform::Ios)),
    );
    let mut p = s.enrol_finish(e, &cred).await.unwrap();
    p.sync().await.unwrap();
    (l, p, v, keys)
}

type Ws = WebSocketStream<UnixStream>;

async fn open_socket(sock: &std::path::Path, node: &Node, auth: &str) -> Ws {
    let stream = UnixStream::connect(sock).await.unwrap();
    let mut req = format!("ws://{}/v1/ws?n=e2e", pvault_core::client::RP_ID)
        .into_client_request()
        .unwrap();
    req.headers_mut()
        .insert("x-pvault-peer", node.ip.parse().unwrap());
    let (mut ws, _) = tokio_tungstenite::client_async(req, stream).await.unwrap();
    poll_fn(|cx| Pin::new(&mut ws).poll_ready(cx))
        .await
        .unwrap();
    Pin::new(&mut ws).start_send(Message::text(auth)).unwrap();
    poll_fn(|cx| Pin::new(&mut ws).poll_flush(cx))
        .await
        .unwrap();
    let r = next(&mut ws).await;
    assert_eq!(r["t"], "ready", "{r}");
    ws
}

async fn next(ws: &mut Ws) -> Value {
    loop {
        let m = tokio::time::timeout(
            Duration::from_secs(5),
            poll_fn(|cx| Pin::new(&mut *ws).poll_next(cx)),
        )
        .await
        .expect("no message")
        .unwrap()
        .unwrap();
        if let Message::Text(t) = m {
            return serde_json::from_str(t.as_str()).unwrap();
        }
    }
}

fn text_draft(t: &str) -> PasteDraft {
    PasteDraft::new(DraftContent::Text(SecretString::from_str_copy(t)))
}

async fn stepup(c: &mut C, key: &mut Key, purpose: StepUpPurpose) {
    let cer = c.begin_stepup(purpose, None).await.unwrap();
    let cred = key.assert(
        &cer.options,
        &Knobs::for_platform(server_platform(Platform::Linux)),
    );
    c.answer_ceremony(&cer, &cred).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn paste_flow_through_the_core_client() {
    wa::trusted_ca();
    let app = Arc::new(TestApp::new().await);
    let sock = app.dir.path().join("server.sock");
    let l_ = tokio::net::UnixListener::bind(&sock).unwrap();
    let router = app.api.clone();
    tokio::spawn(async move { axum::serve(l_, router).await.unwrap() });

    let (mut l, mut p, v, mut keys) = two_devices(&app).await;
    let meta = setup(&app, PHONE, Platform::Ios, "x").meta().await.unwrap();
    assert_eq!(meta.paste_max_file_bytes, Some(100 << 20));

    // 1. Root: the laptop creates it, the phone verifies and opens the stored one.
    assert_eq!(
        l.paste_root_status().await.unwrap(),
        PasteRootStatus::Missing
    );
    assert_eq!(l.ensure_paste_root().await.unwrap(), 1);
    assert_eq!(p.ensure_paste_root().await.unwrap(), 1);

    // Targets and sender names (api.md §18.5a): both devices, three fields each.
    let mut names: Vec<(String, String)> = p
        .paste_devices()
        .await
        .unwrap()
        .into_iter()
        .map(|d| (d.name, d.platform))
        .collect();
    names.sort();
    assert_eq!(
        names,
        [
            ("Laptop".to_owned(), "linux".to_owned()),
            ("Phone".to_owned(), "ios".to_owned())
        ]
    );

    // The phone's socket.
    let auth = p.paste_ws_auth_message().unwrap();
    let mut ws = open_socket(&sock, &PHONE, &auth).await;

    // 2. A text paste: nudge, list, open.
    let prepared = l
        .prepare_paste(text_draft("hello from the laptop"))
        .unwrap();
    let id = prepared.paste_id;
    let h = l.upload_paste(&prepared).await.unwrap();
    assert!(h.created_at.is_some());
    let n = next(&mut ws).await;
    assert_eq!(n["t"], "paste");
    let list = p.list_pastes().await.unwrap();
    assert_eq!(list.seq, n["seq"].as_u64().unwrap());
    assert_eq!(list.to_fetch(), vec![id]);
    let got = p.open_paste(id).await.unwrap();
    assert_eq!(got.body.text_value(), Some("hello from the laptop"));

    // 3. A file paste of more than one part.
    let bytes: Vec<u8> = (0..(9 << 20) + 4321)
        .map(|i| (i * 13 % 251) as u8)
        .collect();
    let mut d = PasteDraft::new(DraftContent::File {
        name: "scan.bin".into(),
        mime: "application/octet-stream".into(),
        bytes: SecretBytes::from_vec(bytes.clone()),
        width: None,
        height: None,
    });
    d.max_file_bytes = meta.paste_max_file_bytes;
    let fp = l.prepare_paste(d).unwrap();
    let fid = fp.paste_id;
    l.upload_paste(&fp).await.unwrap();
    // A resumed upload of a finished paste is a no-op.
    l.upload_paste(&fp).await.unwrap();
    assert_eq!(next(&mut ws).await["t"], "paste");
    p.list_pastes().await.unwrap();
    p.open_paste(fid).await.unwrap();
    let file = p.download_paste_file(fid).await.unwrap();
    assert_eq!(file.expose_secret(), bytes.as_slice());

    // 4. One-time: taken by the phone, gone for the laptop.
    let mut d = text_draft("burn after reading");
    d.once = true;
    let op = l.prepare_paste(d).unwrap();
    let oid = op.paste_id;
    l.upload_paste(&op).await.unwrap();
    assert_eq!(next(&mut ws).await["t"], "paste");
    let list = p.list_pastes().await.unwrap();
    assert!(
        !list.to_fetch().contains(&oid),
        "one-time pastes are only taken"
    );
    let taken = p.take_paste(oid).await.unwrap();
    assert!(taken.header.taken);
    assert_eq!(taken.body.text_value(), Some("burn after reading"));
    assert_eq!(next(&mut ws).await["t"], "paste");
    let e = l.take_paste(oid).await.unwrap_err();
    assert!(e.is_api("not_found"), "{e:?}");

    // 5. Pin, change the lifetime (keep forever is refused under Strict's 366-day cap, D90 (2)),
    // delete.
    let h = p.set_paste_pinned(id, true).await.unwrap();
    assert!(h.pinned);
    assert_eq!(next(&mut ws).await["t"], "paste");
    let e = l.set_paste_expiry(id, None).await.unwrap_err();
    assert!(e.is_api("bad_request"), "{e:?}");
    let h = l.set_paste_expiry(id, Some(3_600_000)).await.unwrap();
    assert!(h.expires_at.is_some());
    assert_eq!(next(&mut ws).await["t"], "paste");
    let list = l.list_pastes().await.unwrap();
    assert_eq!(list.entries[0].header.paste_id, id, "pinned first");
    l.delete_paste(fid).await.unwrap();
    assert_eq!(next(&mut ws).await["t"], "paste");
    let list = p.list_pastes().await.unwrap();
    assert!(list.entries.iter().all(|e| e.header.paste_id != fid));

    // 6. A vault commit on the laptop nudges the phone with `vault` only.
    let now = u64::try_from(app.now()).unwrap();
    let ov = Overview::new(
        CommonOverview::new("Mail", now),
        OverviewBody::Login(LoginOverview {
            username: Some("alex".into()),
            has_password: true,
            ..LoginOverview::default()
        }),
    );
    let det = Details::new(
        CommonDetails::default(),
        DetailsBody::Login(LoginDetails {
            password: Some(SecretString::from_str_copy("pw-1")),
            ..LoginDetails::default()
        }),
    );
    l.commit(v, vec![ItemEdit::new_item(v, &ov, &det).unwrap()], vec![])
        .await
        .unwrap();
    assert_eq!(next(&mut ws).await, json!({ "t": "vault" }));

    // 7. A user-key rotation carries the paste root (same root epoch, new user epoch); the phone
    //    still reads the pastes after it syncs.
    stepup(&mut l, &mut keys[0], StepUpPurpose::RotateKeys).await;
    let rot = l.prepare_rotation().unwrap();
    let kit = rot.printed();
    let done = l.commit_rotation(rot, kit.expose_secret()).await.unwrap();
    assert_eq!(done.paste_root_stored, Some(true));
    assert!(!done.pastes_need_reset());
    assert_eq!(next(&mut ws).await, json!({ "t": "vault" }));
    let stored: (i64, i64) = app.db(|c| {
        Ok(c.query_row(
            "SELECT paste_root_user_epoch, paste_root_epoch FROM accounts",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?)
    });
    assert_eq!(stored, (2, 1));
    p.sync().await.unwrap();
    assert_eq!(
        p.paste_root_status().await.unwrap(),
        PasteRootStatus::Ready {
            paste_root_epoch: 1,
            user_key_epoch: 2
        }
    );
    let list = p.list_pastes().await.unwrap();
    let e = list
        .entries
        .iter()
        .find(|e| e.header.paste_id == id)
        .unwrap();
    assert_ne!(e.state, PasteState::Unreadable("paste_root_epoch_mismatch"));
    p.open_paste(id).await.unwrap();
    assert_eq!(
        p.cached_paste(&id).unwrap().body.text_value(),
        Some("hello from the laptop")
    );

    // 8. Reset: a new root epoch; every paste is deleted.
    assert_eq!(l.reset_paste_root().await.unwrap(), 2);
    assert_eq!(next(&mut ws).await["t"], "paste");
    // (ensure_paste_root keeps a root already open in the session; the status call re-reads it.)
    assert_eq!(
        p.paste_root_status().await.unwrap(),
        PasteRootStatus::Ready {
            paste_root_epoch: 2,
            user_key_epoch: 2
        }
    );
    assert!(p.list_pastes().await.unwrap().entries.is_empty());
    assert_eq!(
        app.db(|c| Ok(c.query_row("SELECT COUNT(*) FROM pastes", [], |r| r.get::<_, i64>(0))?)),
        0
    );
}

// --- review cases: crypto §23.5 checks 6 and 7, api §18.3 rotate-keys rule -----------------------

/// The stored paste-root row, in the wire shape of `GET /v1/paste-root`.
fn stored_root(app: &TestApp) -> Value {
    let (u, e, g, s): (i64, i64, Vec<u8>, Vec<u8>) = app.db(|c| {
        Ok(c.query_row(
            "SELECT paste_root_user_epoch, paste_root_epoch, paste_root_grant, paste_root_sig
             FROM accounts",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?)
    });
    json!({ "user_key_epoch": u, "paste_root_epoch": e,
            "grant": encode_b64url(&g), "sig": encode_b64url(&s) })
}

/// Puts a saved root row back (a server that serves an old grant).
fn restore_root(app: &TestApp, root: &Value) {
    let grant = decode_b64url(root["grant"].as_str().unwrap()).unwrap();
    let sig = decode_b64url(root["sig"].as_str().unwrap()).unwrap();
    let (u, e) = (
        root["user_key_epoch"].as_i64().unwrap(),
        root["paste_root_epoch"].as_i64().unwrap(),
    );
    app.db(|c| {
        c.execute(
            "UPDATE accounts SET paste_root_user_epoch = ?1, paste_root_epoch = ?2,
             paste_root_grant = ?3, paste_root_sig = ?4",
            rusqlite::params![u, e, grant, sig],
        )?;
        Ok(())
    });
}

fn paste_count(app: &TestApp) -> i64 {
    app.db(|c| Ok(c.query_row("SELECT COUNT(*) FROM pastes", [], |r| r.get::<_, i64>(0))?))
}

/// (a) Device A resets the root; the server then serves the OLD grant again. Every device that has
/// verified the newer root refuses it with `paste_root_rollback`, seals nothing, and stays unlocked.
#[tokio::test(flavor = "multi_thread")]
async fn an_old_root_served_after_a_reset_is_a_rollback() {
    wa::trusted_ca();
    let app = Arc::new(TestApp::new().await);
    let (mut a, mut b, _, _) = two_devices(&app).await;
    assert_eq!(a.ensure_paste_root().await.unwrap(), 1);
    assert_eq!(b.ensure_paste_root().await.unwrap(), 1);
    assert_eq!(b.device_state().verifier.paste_root_epoch, Some(1));
    let old = stored_root(&app);

    assert_eq!(a.reset_paste_root().await.unwrap(), 2);
    assert_eq!(
        a.device_state().verifier.paste_root_epoch,
        Some(2),
        "a reset raises the HWM"
    );
    // B sees the new root (a nudge, a list, any status call) and raises its HWM.
    assert_eq!(
        b.paste_root_status().await.unwrap(),
        PasteRootStatus::Ready {
            paste_root_epoch: 2,
            user_key_epoch: 1
        }
    );
    assert_eq!(b.device_state().verifier.paste_root_epoch, Some(2));

    // The server serves the old grant (a restored row) to both devices.
    restore_root(&app, &old);
    for (name, c) in [("B", &mut b), ("A", &mut a)] {
        let e = c.paste_root_status().await.unwrap_err();
        assert_eq!(e.code(), "paste_root_rollback", "{name}");
        assert!(
            e.is_rollback_detected(),
            "{name}: the manifest-rollback alert class"
        );
        assert!(c.is_unlocked(), "{name}: the vault stays unlocked");
        assert_eq!(
            c.device_state().verifier.paste_root_epoch,
            Some(2),
            "{name}: HWM kept"
        );
        let e = c.ensure_paste_root().await.unwrap_err();
        assert_eq!(e.code(), "paste_root_rollback", "{name}");
        let e = c.prepare_paste(text_draft("never sealed")).unwrap_err();
        assert_eq!(e.code(), "paste_root_not_open", "{name}: seals nothing");
        // The vault itself keeps working.
        c.sync().await.unwrap();
    }
    assert_eq!(paste_count(&app), 0);
    assert_eq!(
        stored_root(&app),
        old,
        "nothing was written under the old root"
    );
}

/// (b) B opened the root; A resets it while B rotates its user keys (B's re-fetch still saw the old
/// root). The rotation completes, the server answers `paste_root_stored: false`, and B's rotation
/// result says pastes need a reset.
#[tokio::test(flavor = "multi_thread")]
async fn a_rotation_that_loses_to_a_reset_reports_pastes_need_reset() {
    wa::trusted_ca();
    let app = Arc::new(TestApp::new().await);
    let (mut b, mut a, _, mut keys) = two_devices(&app).await;
    assert_eq!(b.ensure_paste_root().await.unwrap(), 1);
    assert_eq!(a.ensure_paste_root().await.unwrap(), 1);
    let old = stored_root(&app);
    // A resets; B's re-fetch right before its rotation is answered with the old root (the race).
    assert_eq!(a.reset_paste_root().await.unwrap(), 2);
    b.transport().set_rewrite(Some(Box::new(move |route, v| {
        if route == "GET /v1/paste-root" {
            *v = old.clone();
        }
    })));
    stepup(&mut b, &mut keys[0], StepUpPurpose::RotateKeys).await;
    let rot = b.prepare_rotation().unwrap();
    let kit = rot.printed();
    let done = b.commit_rotation(rot, kit.expose_secret()).await.unwrap();
    assert_eq!(done.paste_root_stored, Some(false));
    assert!(done.pastes_need_reset());
    b.transport().set_rewrite(None);
    let stored: (i64, i64) = app.db(|c| {
        Ok(c.query_row(
            "SELECT paste_root_user_epoch, paste_root_epoch FROM accounts",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?)
    });
    assert_eq!(stored, (1, 2), "A's root stays, sealed to the old user key");
    assert_eq!(
        b.paste_root_status().await.unwrap(),
        PasteRootStatus::NeedsReset {
            paste_root_epoch: 2,
            user_key_epoch: 1
        }
    );
    // The reset the user is asked for works.
    assert_eq!(b.reset_paste_root().await.unwrap(), 3);
}

/// (c) A served header that changes a field bound in the AD of an opened paste makes it unreadable.
#[tokio::test(flavor = "multi_thread")]
async fn a_changed_bound_header_field_makes_an_opened_paste_unreadable() {
    wa::trusted_ca();
    let app = Arc::new(TestApp::new().await);
    let (mut l, mut p, _, _) = two_devices(&app).await;
    l.ensure_paste_root().await.unwrap();
    p.ensure_paste_root().await.unwrap();
    let other = DeviceId::random(&mut OsRng).unwrap();
    for (what, sql) in [
        (
            "sender",
            "UPDATE pastes SET sender_device_id = ?2 WHERE paste_id = ?1",
        ),
        (
            "target",
            "UPDATE pastes SET target_device_id = ?2 WHERE paste_id = ?1",
        ),
        (
            "time",
            "UPDATE pastes SET client_created_at = client_created_at + 1 WHERE paste_id = ?1 AND ?2 IS NOT NULL",
        ),
        (
            "one-time",
            "UPDATE pastes SET burn = 1 WHERE paste_id = ?1 AND ?2 IS NOT NULL",
        ),
    ] {
        let prepared = l.prepare_paste(text_draft(what)).unwrap();
        let h = l.upload_paste(&prepared).await.unwrap();
        let id = h.paste_id;
        p.list_pastes().await.unwrap();
        assert_eq!(
            p.open_paste(id).await.unwrap().body.text_value(),
            Some(what)
        );
        app.db(|c| {
            let n = c.execute(
                sql,
                rusqlite::params![id.as_bytes().to_vec(), other.as_bytes().to_vec()],
            )?;
            assert_eq!(n, 1);
            Ok(())
        });
        let list = p.list_pastes().await.unwrap();
        let e = list
            .entries
            .iter()
            .find(|e| e.header.paste_id == id)
            .unwrap();
        assert_eq!(
            e.state,
            PasteState::Unreadable("paste_header_changed"),
            "{what}"
        );
        assert!(p.cached_paste(&id).is_none(), "{what}: plaintext dropped");
    }
}

/// (d) A spoofed `taken: true` is ignored, and a take answer for a paste that isn't one-time is
/// refused.
#[tokio::test(flavor = "multi_thread")]
async fn a_spoofed_taken_is_ignored() {
    wa::trusted_ca();
    let app = Arc::new(TestApp::new().await);
    let (mut l, mut p, _, _) = two_devices(&app).await;
    l.ensure_paste_root().await.unwrap();
    p.ensure_paste_root().await.unwrap();
    let prepared = l.prepare_paste(text_draft("normal")).unwrap();
    let h = l.upload_paste(&prepared).await.unwrap();
    let mut d = text_draft("one-time");
    d.once = true;
    let prepared = l.prepare_paste(d).unwrap();
    let once = l.upload_paste(&prepared).await.unwrap();
    p.transport().set_rewrite(Some(Box::new(|route, v| {
        if route == "GET /v1/pastes" {
            for h in v["pastes"].as_array_mut().unwrap() {
                h["taken"] = json!(true);
            }
        } else if route.ends_with("/take") {
            v["header"]["burn"] = json!(false);
        } else if let Some(h) = v.get_mut("header") {
            h["taken"] = json!(true);
        }
    })));
    let list = p.list_pastes().await.unwrap();
    assert!(list.entries.iter().all(|e| !e.header.taken));
    assert!(!p.open_paste(h.paste_id).await.unwrap().header.taken);
    let e = p.take_paste(once.paste_id).await.unwrap_err();
    assert_eq!(e.code(), "paste_not_one_time");
    assert!(p.cached_paste(&once.paste_id).is_none());
    // Not believed taken: once deleted on the server it leaves the list (a "taken" paste would stay).
    l.delete_paste(h.paste_id).await.unwrap();
    let list = p.list_pastes().await.unwrap();
    assert!(list.entries.iter().all(|e| e.header.paste_id != h.paste_id));
    assert!(p.cached_paste(&h.paste_id).is_none());
}

/// A restore from backup: device A has HWM 5 while the restored server holds the epoch-3 grant. A
/// refuses it as a rollback, then resets past it to 6 (max(stored, HWM) + 1); device B (HWM 4)
/// accepts 6. The pastes from before are gone, and new pastes round-trip both ways.
#[tokio::test(flavor = "multi_thread")]
async fn a_device_resets_past_a_restored_servers_root() {
    wa::trusted_ca();
    let app = Arc::new(TestApp::new().await);
    let (mut a, mut b, _, _) = two_devices(&app).await;
    assert_eq!(a.ensure_paste_root().await.unwrap(), 1);
    assert_eq!(a.reset_paste_root().await.unwrap(), 2);
    assert_eq!(a.reset_paste_root().await.unwrap(), 3);
    let backup = stored_root(&app);
    assert_eq!(a.reset_paste_root().await.unwrap(), 4);
    assert_eq!(b.ensure_paste_root().await.unwrap(), 4);
    assert_eq!(a.reset_paste_root().await.unwrap(), 5);
    assert_eq!(a.device_state().verifier.paste_root_epoch, Some(5));
    assert_eq!(b.device_state().verifier.paste_root_epoch, Some(4));
    let prepared = a.prepare_paste(text_draft("before the restore")).unwrap();
    let before = a.upload_paste(&prepared).await.unwrap();

    // The server is restored: its root is back at epoch 3.
    restore_root(&app, &backup);
    let e = a.paste_root_status().await.unwrap_err();
    assert_eq!(e.code(), "paste_root_rollback");
    assert!(a.is_unlocked());
    assert_eq!(
        a.reset_paste_root().await.unwrap(),
        6,
        "max(stored 3, HWM 5) + 1"
    );
    assert_eq!(stored_root(&app)["paste_root_epoch"], 6);
    assert_eq!(a.device_state().verifier.paste_root_epoch, Some(6));
    assert_eq!(paste_count(&app), 0, "the pastes from before are gone");

    assert_eq!(
        b.paste_root_status().await.unwrap(),
        PasteRootStatus::Ready {
            paste_root_epoch: 6,
            user_key_epoch: 1
        }
    );
    assert_eq!(b.device_state().verifier.paste_root_epoch, Some(6));
    let list = b.list_pastes().await.unwrap();
    assert!(
        list.entries
            .iter()
            .all(|e| e.header.paste_id != before.paste_id)
    );

    let prepared = a
        .prepare_paste(text_draft("from A after the restore"))
        .unwrap();
    let from_a = a.upload_paste(&prepared).await.unwrap();
    b.list_pastes().await.unwrap();
    assert_eq!(
        b.open_paste(from_a.paste_id)
            .await
            .unwrap()
            .body
            .text_value(),
        Some("from A after the restore")
    );
    let prepared = b
        .prepare_paste(text_draft("from B after the restore"))
        .unwrap();
    let from_b = b.upload_paste(&prepared).await.unwrap();
    a.list_pastes().await.unwrap();
    assert_eq!(
        a.open_paste(from_b.paste_id)
            .await
            .unwrap()
            .body
            .text_value(),
        Some("from B after the restore")
    );
}
