//! The WebSocket `vault` nudge after a real vault commit (api.md §18.5): the committing account and
//! every account with a grant on the vault get `{"t":"vault"}` (not the committing session's own
//! sockets); an account without a grant gets
//! nothing.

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
    ClientConfig, ItemEdit, MaybeSend, Method, Platform, Request, Response, SoftwareSigner,
    Transport, TransportError,
};
use pvault_core::encoding::DeviceId;
use pvault_core::kdf::{AuthKey, CheckedKdfParams, Kek, derive_auth_key_and_kek};
use pvault_core::model::{
    CommonDetails, CommonOverview, Details, DetailsBody, LoginDetails, LoginOverview, Overview,
    OverviewBody,
};
use pvault_core::rng::OsRng;
use pvault_core::secret::SecretString;
use pvault_server::db::sessions::SessionKind;
use serde_json::{Value, json};
use signup_webauthn_support as wa;
use signup_webauthn_support::{Key, Knobs};
use tokio::net::UnixStream;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

const MP1: &str = "test-only Kq7vR2xL9pT4wZ8mN3sB6yD1fG5";

struct InProc {
    app: Arc<TestApp>,
    node: Node,
}

impl Transport for InProc {
    fn send(
        &self,
        req: Request,
    ) -> impl Future<Output = Result<Response, TransportError>> + MaybeSend {
        let app = self.app.clone();
        let node = self.node;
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
            Ok(Response {
                status: resp.status.as_u16(),
                headers: resp
                    .headers
                    .iter()
                    .map(|(k, v)| (k.as_str().to_owned(), v.to_str().unwrap_or("").to_owned()))
                    .collect(),
                body: resp.body.to_vec(),
            })
        }
    }
}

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

fn server_platform(_: Platform) -> pvault_server::http::role::Platform {
    pvault_server::http::role::Platform::Linux
}

type Ws = WebSocketStream<UnixStream>;

async fn open_socket(sock: &std::path::Path, node: &Node, auth: &str) -> Ws {
    let stream = UnixStream::connect(sock).await.unwrap();
    let mut req = format!("ws://{}/v1/ws", pvault_core::client::RP_ID)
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
    let r = next(&mut ws, 5000).await.expect("ready");
    assert_eq!(r["t"], "ready", "{r}");
    ws
}

async fn next(ws: &mut Ws, ms: u64) -> Option<Value> {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(ms);
    loop {
        let m = tokio::time::timeout_at(deadline, poll_fn(|cx| Pin::new(&mut *ws).poll_next(cx)))
            .await
            .ok()?
            .unwrap()
            .unwrap();
        if let Message::Text(t) = m {
            return Some(serde_json::from_str(t.as_str()).unwrap());
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn vault_nudge_reaches_grantees_only() {
    wa::trusted_ca();
    let app = Arc::new(TestApp::new().await);
    let sock = app.dir.path().join("server.sock");
    let listener = tokio::net::UnixListener::bind(&sock).unwrap();
    let router = app.api.clone();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

    // The owner signs up on a laptop and gets a vault.
    let (token, hash) = wa::setup_token();
    wa::install_token(&app, hash);
    let s = setup(&app, LAPTOP, Platform::Linux, "Laptop");
    let mut flow = s
        .signup_begin(&SecretString::from_str_copy(&token), "owner")
        .await
        .unwrap();
    let mut keys = vec![Key::new(), Key::new()];
    for k in &mut keys {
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

    // Two other accounts: one holds a grant on the vault (a share, written directly), one doesn't.
    let mk = |name: &str| {
        let d = TestDevice::new(pvault_server::http::role::Platform::Linux);
        let a = app.seed_account(name, d.device_id);
        app.seed_device(&a, &d);
        let s = app.login(&a, &d, SessionKind::Mp, &PHONE);
        (a, s)
    };
    let (grantee, gs) = mk("grantee");
    let (_stranger, ss) = mk("stranger");
    let (gid, vid, now) = (grantee.account_id, v, app.now());
    app.db(move |c| {
        c.execute(
            "INSERT INTO vault_grants (vault_id, account_id, role, vault_key_epoch, grant, created_at)
             VALUES (?1, ?2, 'read', 1, zeroblob(1168), ?3)",
            rusqlite::params![&vid.as_bytes()[..], &gid.as_bytes()[..], now],
        )?;
        Ok(())
    });
    let auth = |t: &str| json!({ "t": "auth", "token": t }).to_string();
    let mut own = open_socket(&sock, &LAPTOP, &l.paste_ws_auth_message().unwrap()).await;
    let mut g = open_socket(&sock, &PHONE, &auth(&gs.token)).await;
    let mut st = open_socket(&sock, &PHONE, &auth(&ss.token)).await;

    // A real vault commit.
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
    assert_eq!(next(&mut g, 5000).await, Some(json!({ "t": "vault" })));
    // Review fix H1: the committing session already has what it wrote.
    assert_eq!(
        next(&mut own, 300).await,
        None,
        "not the committer's own socket"
    );
    assert_eq!(next(&mut st, 300).await, None, "no grant, no nudge");
}
