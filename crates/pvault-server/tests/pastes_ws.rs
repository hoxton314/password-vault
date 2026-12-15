//! `GET /v1/ws` (api.md §18.5) over a real listener: the router served on a unix socket (as Caddy
//! reaches it), a tokio-tungstenite client, the test app's fake whois behind the real gate and its
//! manual clock for token TTLs. Socket timers are shortened through `PasteHub::set_timings`.

mod common;

use std::path::{Path, PathBuf};
use std::time::Duration;

use common::*;
use futures_core::Stream;
use futures_sink::Sink;
use http::Method;
use pvault_core::device::Purpose;
use pvault_core::encoding::encode_b64url;
use pvault_core::paste::PasteId;
use pvault_core::rng::OsRng;
use pvault_server::db::sessions::SessionKind;
use pvault_server::gate::ClientsList;
use pvault_server::gate::WhoisError;
use pvault_server::http::role::Platform;
use pvault_server::routes::pastes::hub::{MAX_UNAUTHENTICATED, WsTimings};
use serde_json::{Value, json};
use std::future::poll_fn;
use std::pin::Pin;
use tokio::net::UnixStream;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};

type Ws = WebSocketStream<UnixStream>;

const MIN: i64 = 60_000;
const DAY: i64 = 24 * 60 * MIN;

fn fast() -> WsTimings {
    WsTimings {
        auth_timeout: Duration::from_millis(300),
        check_every: Duration::from_millis(50),
        ping_every: Duration::from_secs(30),
        pong_timeout: Duration::from_secs(75),
        reauth_every: Duration::from_secs(5),
    }
}

struct W {
    app: TestApp,
    acct: TestAccount,
    dev: TestDevice,
    s: TestSession,
    sock: PathBuf,
}

async fn setup() -> W {
    setup_with(TestApp::new().await).await
}

async fn setup_with(app: TestApp) -> W {
    app.state.paste_hub.set_timings(fast());
    let (acct, dev, s) = app.seed_account_with_device("owner");
    let sock = app.dir.path().join("server.sock");
    let l = tokio::net::UnixListener::bind(&sock).unwrap();
    let router = app.api.clone();
    tokio::spawn(async move { axum::serve(l, router).await.unwrap() });
    let w = W {
        app,
        acct,
        dev,
        s,
        sock,
    };
    w.app
        .req(Method::PUT, "/v1/paste-root")
        .session(&w.s)
        .idem(&idem_key())
        .json(&json!({ "user_key_epoch": 1, "paste_root_epoch": 1,
                       "grant": encode_b64url(&[1; 1168]), "sig": encode_b64url(&[2; 64]) }))
        .send()
        .await
        .assert_status(204);
    w
}

async fn connect(
    sock: &Path,
    node: &Node,
    headers: &[(&str, &str)],
    query: &str,
) -> Result<Ws, (u16, Option<String>)> {
    let stream = UnixStream::connect(sock).await.unwrap();
    let mut req = format!("ws://{}/v1/ws{query}", pvault_core::client::RP_ID)
        .into_client_request()
        .unwrap();
    req.headers_mut()
        .insert("x-pvault-peer", node.ip.parse().unwrap());
    for (k, v) in headers {
        req.headers_mut().insert(
            http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
            v.parse().unwrap(),
        );
    }
    match tokio_tungstenite::client_async(req, stream).await {
        Ok((ws, resp)) => {
            assert_eq!(resp.status(), 101);
            Ok(ws)
        }
        Err(WsError::Http(resp)) => Err(status(&resp)),
        Err(e) => panic!("handshake: {e}"),
    }
}

async fn ws(w: &W) -> Ws {
    connect(&w.sock, &PHONE, &[], "?n=abc_-1").await.unwrap()
}

async fn send(ws: &mut Ws, m: Message) {
    poll_fn(|cx| Pin::new(&mut *ws).poll_ready(cx))
        .await
        .unwrap();
    Pin::new(&mut *ws).start_send(m).unwrap();
    poll_fn(|cx| Pin::new(&mut *ws).poll_flush(cx))
        .await
        .unwrap();
}

async fn auth(ws: &mut Ws, token: &str) {
    send(
        ws,
        Message::text(json!({ "t": "auth", "token": token }).to_string()),
    )
    .await;
}

enum Got {
    Json(Value),
    Close(u16),
    Nothing,
}

/// The next data or close frame within `ms` (pings are skipped; reading answers them).
async fn recv(ws: &mut Ws, ms: u64) -> Got {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(ms);
    loop {
        let r =
            tokio::time::timeout_at(deadline, poll_fn(|cx| Pin::new(&mut *ws).poll_next(cx))).await;
        match r {
            Err(_) => return Got::Nothing,
            Ok(Some(Ok(Message::Text(t)))) => {
                return Got::Json(serde_json::from_str(t.as_str()).unwrap());
            }
            Ok(Some(Ok(Message::Close(Some(f))))) => return Got::Close(u16::from(f.code)),
            Ok(Some(Ok(Message::Close(None)))) | Ok(None) => return Got::Close(0),
            Ok(Some(Ok(_))) => {}
            Ok(Some(Err(e))) => panic!("socket error {e}"),
        }
    }
}

async fn expect_json(ws: &mut Ws) -> Value {
    match recv(ws, 3000).await {
        Got::Json(v) => v,
        Got::Close(c) => panic!("closed {c}"),
        Got::Nothing => panic!("nothing received"),
    }
}

async fn expect_close(ws: &mut Ws) -> u16 {
    loop {
        match recv(ws, 3000).await {
            Got::Close(c) => return c,
            // `alive` frames come with every ping (api.md §18.5); anything else is a failure.
            Got::Json(v) if v == json!({ "t": "alive" }) => {}
            Got::Json(v) => panic!("got {v}"),
            Got::Nothing => panic!("not closed"),
        }
    }
}

/// An authenticated socket and its `ready`.
async fn ready(w: &W, token: &str) -> (Ws, Value) {
    let mut s = ws(w).await;
    auth(&mut s, token).await;
    let r = expect_json(&mut s).await;
    assert_eq!(r["t"], "ready", "{r}");
    (s, r)
}

async fn create_text(w: &W, s: &TestSession) -> PasteId {
    let id = PasteId::random(&mut OsRng).unwrap();
    w.app
        .req(Method::POST, "/v1/pastes")
        .session(s)
        .idem(&idem_key())
        .json(&json!({
            "paste_id": id, "paste_root_epoch": 1, "client_created_at": w.app.now(),
            "expires_at": w.app.now() + DAY, "burn": false, "pinned": false,
            "record": encode_b64url(&[1u8; 400]),
        }))
        .send()
        .await
        .assert_status(201);
    id
}

fn status(r: &http::Response<Option<Vec<u8>>>) -> (u16, Option<String>) {
    let code = r
        .body()
        .as_ref()
        .and_then(|b| serde_json::from_slice::<Value>(b).ok())
        .and_then(|v| v.pointer("/error/code")?.as_str().map(str::to_owned));
    (r.status().as_u16(), code)
}

#[tokio::test(flavor = "multi_thread")]
async fn handshake_checks_before_the_upgrade() {
    let w = setup().await;
    // Origin: absent (native), the web origin, or the extension's; anything else → 403 csrf.
    let r = connect(&w.sock, &PHONE, &[("origin", "https://evil.example")], "")
        .await
        .unwrap_err();
    assert_eq!(r, (403, Some("csrf".into())));
    let r = connect(
        &w.sock,
        &PHONE,
        &[("origin", "chrome-extension://other")],
        "",
    )
    .await
    .unwrap_err();
    assert_eq!(r.0, 403);
    connect(
        &w.sock,
        &PHONE,
        &[("origin", pvault_core::client::WEB_ORIGIN)],
        "",
    )
    .await
    .unwrap();
    // Gate 2 on the upgrade.
    let r = connect(&w.sock, &MAC, &[], "").await.unwrap_err();
    assert_eq!(r, (403, Some("gate_denied".into())));
    // No token in headers; the nonce is ≤ 32 base64url characters.
    let bearer = format!("Bearer {}", w.s.token);
    let r = connect(&w.sock, &PHONE, &[("authorization", &bearer)], "")
        .await
        .unwrap_err();
    assert_eq!(r.0, 400);
    let r = connect(&w.sock, &PHONE, &[], &format!("?n={}", "a".repeat(33)))
        .await
        .unwrap_err();
    assert_eq!(r.0, 400);
    // Pvault-Client may be absent here; if sent, it is checked.
    connect(&w.sock, &PHONE, &[("pvault-client", "linux/1.0.0")], "")
        .await
        .unwrap();
    let r = connect(&w.sock, &PHONE, &[("pvault-client", "junk")], "")
        .await
        .unwrap_err();
    assert_eq!(r.0, 400);
    // A plain GET (no upgrade) is refused.
    w.app
        .req(Method::GET, "/v1/ws")
        .send()
        .await
        .assert_error(400, "bad_request");
}

#[tokio::test(flavor = "multi_thread")]
async fn extension_origin_when_configured() {
    let app = TestApp::with_config(|c| {
        c.webauthn.extension_origin = Some("chrome-extension://abcdefghijklmnop".into());
    })
    .await;
    let w = setup_with(app).await;
    connect(
        &w.sock,
        &PHONE,
        &[("origin", "chrome-extension://abcdefghijklmnop")],
        "",
    )
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn bearer_auth_timeout_and_ready() {
    let w = setup().await;
    let mut s = ws(&w).await;
    assert_eq!(expect_close(&mut s).await, 4408);
    // A first message that isn't `auth` is the same.
    let mut s = ws(&w).await;
    send(&mut s, Message::text(r#"{"t":"hello"}"#)).await;
    assert_eq!(expect_close(&mut s).await, 4408);
    // A bad token → 4403; an expired one → 4401 (refresh, then reconnect).
    let mut s = ws(&w).await;
    auth(
        &mut s,
        "pvs1.AAAAAAAAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    )
    .await;
    assert_eq!(expect_close(&mut s).await, 4403);
    let (mut s, r) = ready(&w, &w.s.token).await;
    let keys: Vec<&String> = r.as_object().unwrap().keys().collect();
    assert_eq!(keys, vec!["seq", "t", "token_expires_at"]);
    assert_eq!(r["seq"], 0);
    assert_eq!(r["token_expires_at"], w.app.now() + 5 * MIN);
    assert_eq!(w.app.state.paste_hub.socket_count(&w.acct.account_id), 1);
    drop(s.close(None).await);
    w.app.advance(6 * MIN);
    let mut s = ws(&w).await;
    auth(&mut s, &w.s.token).await;
    assert_eq!(expect_close(&mut s).await, 4401);
}

#[tokio::test(flavor = "multi_thread")]
async fn nudges_carry_only_seq() {
    let w = setup().await;
    let (mut s, _) = ready(&w, &w.s.token).await;
    // Another account's socket hears nothing.
    let odev = TestDevice::new(Platform::Linux);
    let other = w.app.seed_account("other", odev.device_id);
    w.app.seed_device(&other, &odev);
    let os = w.app.login(&other, &odev, SessionKind::Mp, &PHONE);
    let (mut o, _) = ready(&w, &os.token).await;

    let id = create_text(&w, &w.s).await;
    let n = expect_json(&mut s).await;
    assert_eq!(n, json!({ "t": "paste", "seq": 1 }));
    w.app
        .req(Method::PATCH, &format!("/v1/pastes/{id}"))
        .session(&w.s)
        .json(&json!({ "pinned": true }))
        .send()
        .await
        .assert_status(200);
    assert_eq!(expect_json(&mut s).await, json!({ "t": "paste", "seq": 2 }));
    w.app
        .req(Method::DELETE, &format!("/v1/pastes/{id}"))
        .session(&w.s)
        .send()
        .await
        .assert_status(204);
    assert_eq!(expect_json(&mut s).await, json!({ "t": "paste", "seq": 3 }));
    // The hub's vault nudge (sent after vault commits, see paste_e2e) is `{"t":"vault"}` only.
    w.app.state.paste_hub.vault(&w.acct.account_id, None);
    assert_eq!(expect_json(&mut s).await, json!({ "t": "vault" }));
    assert!(matches!(recv(&mut o, 200).await, Got::Nothing));
}

#[tokio::test(flavor = "multi_thread")]
async fn reauth_after_refresh_then_ttl() {
    let w = setup().await;
    let (mut s, r) = ready(&w, &w.s.token).await;
    let first_ttl = r["token_expires_at"].as_i64().unwrap();
    w.app.advance(3 * MIN);
    let sig = w.dev.sign_login(
        Purpose::Refresh,
        w.s.next_challenge,
        w.acct.account_id,
        None,
    );
    let rr = w
        .app
        .req(Method::POST, "/v1/session/refresh")
        .session(&w.s)
        .json(&json!({ "challenge": encode_b64url(&w.s.next_challenge),
                       "device_sig": encode_b64url(&sig) }))
        .send()
        .await;
    rr.assert_status(200);
    let token = rr.json()["session"]["token"].as_str().unwrap().to_owned();
    auth(&mut s, &token).await;
    let r = expect_json(&mut s).await;
    assert_eq!(r["t"], "ready");
    let second_ttl = r["token_expires_at"].as_i64().unwrap();
    assert_eq!(second_ttl, w.app.now() + 5 * MIN);
    // Past the first token's TTL, within the second's: still open.
    w.app.advance(first_ttl - w.app.now() + 1000);
    assert!(matches!(recv(&mut s, 300).await, Got::Nothing));
    // Past the second: 4401.
    w.app.advance(second_ttl - w.app.now());
    assert_eq!(expect_close(&mut s).await, 4401);
}

#[tokio::test(flavor = "multi_thread")]
async fn reauth_with_another_session_is_refused() {
    let w = setup().await;
    let (mut s, _) = ready(&w, &w.s.token).await;
    let s2 = w.app.login(&w.acct, &w.dev, SessionKind::Mp, &PHONE);
    auth(&mut s, &s2.token).await;
    assert_eq!(expect_close(&mut s).await, 4403);
    // A session bound to another node can't authenticate from this one.
    let s3 = w.app.login(&w.acct, &w.dev, SessionKind::Mp, &LAPTOP);
    let mut s = ws(&w).await;
    auth(&mut s, &s3.token).await;
    assert_eq!(expect_close(&mut s).await, 4403);
}

#[tokio::test(flavor = "multi_thread")]
async fn revoke_end_and_gate_close_4403() {
    let w = setup().await;
    // Session end.
    let (mut s, _) = ready(&w, &w.s.token).await;
    w.app
        .req(Method::POST, "/v1/session/end")
        .session(&w.s)
        .json(&json!({ "reason": "lock" }))
        .send()
        .await
        .assert_status(204);
    assert_eq!(expect_close(&mut s).await, 4403);
    // Device revocation.
    let s2 = w.app.login(&w.acct, &w.dev, SessionKind::Mp, &PHONE);
    let (mut s, _) = ready(&w, &s2.token).await;
    let d = w.dev.device_id;
    w.app.db(move |c| {
        c.execute(
            "UPDATE devices SET revoked_at = 1, revoke_reason = 'user' WHERE device_id = ?1",
            [&d.as_bytes()[..]],
        )?;
        Ok(())
    });
    assert_eq!(expect_close(&mut s).await, 4403);
    // A node removed from clients.conf: cut off at the next check.
    let dev2 = TestDevice::new(Platform::Ios);
    w.app.seed_device(&w.acct, &dev2);
    let s3 = w.app.login(&w.acct, &dev2, SessionKind::Unlock, &PHONE);
    let (mut s, _) = ready(&w, &s3.token).await;
    w.app.state.gate.set_clients(Some(ClientsList::from_pairs([(
        LAPTOP.stable_id,
        LAPTOP.name,
    )])));
    assert_eq!(expect_close(&mut s).await, 4403);
    assert_eq!(w.app.state.paste_hub.socket_count(&w.acct.account_id), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn two_sockets_per_session() {
    let w = setup().await;
    let (mut a, _) = ready(&w, &w.s.token).await;
    let (mut b, _) = ready(&w, &w.s.token).await;
    let (mut c, _) = ready(&w, &w.s.token).await;
    assert_eq!(expect_close(&mut a).await, 4409);
    assert_eq!(w.app.state.paste_hub.socket_count(&w.acct.account_id), 2);
    create_text(&w, &w.s).await;
    assert_eq!(expect_json(&mut b).await["t"], "paste");
    assert_eq!(expect_json(&mut c).await["t"], "paste");
}

#[tokio::test(flavor = "multi_thread")]
async fn handshake_rate_limit() {
    let w = setup().await;
    // Bearer: counted at the auth message (the session isn't known before) → close 4429.
    for _ in 0..10 {
        let (mut s, _) = ready(&w, &w.s.token).await;
        drop(s.close(None).await);
    }
    let mut s = ws(&w).await;
    auth(&mut s, &w.s.token).await;
    assert_eq!(expect_close(&mut s).await, 4429);
    // Web viewer: the cookie names the session, so it's 429 before the upgrade.
    let web = TestDevice::new(Platform::Web);
    w.app.seed_device(&w.acct, &web);
    let ws_ = w.app.login(&w.acct, &web, SessionKind::Web, &PHONE);
    let cookie = format!("__Host-pvault={}", ws_.token);
    for _ in 0..10 {
        let mut s = connect(&w.sock, &PHONE, &[("cookie", &cookie)], "")
            .await
            .unwrap();
        assert_eq!(expect_json(&mut s).await["t"], "ready");
        drop(s.close(None).await);
    }
    let r = connect(&w.sock, &PHONE, &[("cookie", &cookie)], "")
        .await
        .unwrap_err();
    assert_eq!(r, (429, Some("rate_limited".into())));
}

#[tokio::test(flavor = "multi_thread")]
async fn web_viewer_cookie() {
    let w = setup().await;
    let web = TestDevice::new(Platform::Web);
    w.app.seed_device(&w.acct, &web);
    let s = w.app.login(&w.acct, &web, SessionKind::Web, &PHONE);
    let cookie = format!("__Host-pvault={}", s.token);
    let mut sock = connect(
        &w.sock,
        &PHONE,
        &[
            ("cookie", &cookie),
            ("origin", pvault_core::client::WEB_ORIGIN),
        ],
        "",
    )
    .await
    .unwrap();
    let r = expect_json(&mut sock).await;
    assert_eq!(r["t"], "ready");
    create_text(&w, &s).await;
    assert_eq!(
        expect_json(&mut sock).await,
        json!({ "t": "paste", "seq": 1 })
    );
    // A dead cookie → 401 before the upgrade.
    let r = connect(&w.sock, &PHONE, &[("cookie", "__Host-pvault=pvs1.x.y")], "")
        .await
        .unwrap_err();
    assert_eq!(r.0, 401);
}

#[tokio::test(flavor = "multi_thread")]
async fn message_limits() {
    let w = setup().await;
    let (mut s, _) = ready(&w, &w.s.token).await;
    send(&mut s, Message::text("x".repeat(1025))).await;
    assert_eq!(expect_close(&mut s).await, 1009);
    let (mut s, _) = ready(&w, &w.s.token).await;
    send(&mut s, Message::Binary(vec![1, 2, 3].into())).await;
    assert_eq!(expect_close(&mut s).await, 1003);
    // Unknown text messages ≤ 1 KiB are ignored.
    let (mut s, _) = ready(&w, &w.s.token).await;
    send(&mut s, Message::text(r#"{"t":"whatever"}"#)).await;
    assert!(matches!(recv(&mut s, 200).await, Got::Nothing));
}

#[tokio::test(flavor = "multi_thread")]
async fn ping_pong_and_shutdown() {
    let w = setup().await;
    w.app.state.paste_hub.set_timings(WsTimings {
        ping_every: Duration::from_millis(100),
        pong_timeout: Duration::from_millis(350),
        ..fast()
    });
    // A client that keeps reading answers the pings and stays (it sees only `alive` frames).
    let (mut s, _) = ready(&w, &w.s.token).await;
    let until = tokio::time::Instant::now() + Duration::from_millis(800);
    while tokio::time::Instant::now() < until {
        match recv(&mut s, 100).await {
            Got::Json(v) => assert_eq!(v, json!({ "t": "alive" })),
            Got::Nothing => {}
            Got::Close(c) => panic!("closed {c}"),
        }
    }
    // One that stops reading (no pongs) is closed.
    let (mut quiet, _) = ready(&w, &w.s.token).await;
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(expect_close(&mut quiet).await, 1001);
    // Server shutdown closes the rest with 1001.
    w.app.state.paste_hub.shutdown();
    assert_eq!(expect_close(&mut s).await, 1001);
}

#[tokio::test(flavor = "multi_thread")]
async fn whois_outage_is_try_again_not_a_denial() {
    let w = setup().await;
    let (mut s, _) = ready(&w, &w.s.token).await;
    // The shim goes away: past the 10 s positive cache the re-check can't decide → 1013.
    w.app.whois.set_error(PHONE.addr(), WhoisError::Unavailable);
    w.app.advance(11_000);
    assert_eq!(expect_close(&mut s).await, 1013);
    // A timeout is the same; a real "no such node" is a denial.
    w.app.whois.set(PHONE.addr(), PHONE.reply());
    let (mut s, _) = ready(&w, &w.s.token).await;
    w.app.whois.set_error(PHONE.addr(), WhoisError::Timeout);
    w.app.advance(11_000);
    assert_eq!(expect_close(&mut s).await, 1013);
    w.app.whois.set(PHONE.addr(), PHONE.reply());
    let (mut s, _) = ready(&w, &w.s.token).await;
    w.app.whois.set_error(PHONE.addr(), WhoisError::NotFound);
    w.app.advance(11_000);
    assert_eq!(expect_close(&mut s).await, 4403);
}

#[tokio::test(flavor = "multi_thread")]
async fn sockets_that_never_authenticate_are_bounded() {
    let w = setup().await;
    w.app.state.paste_hub.set_timings(WsTimings {
        auth_timeout: Duration::from_secs(20),
        ..fast()
    });
    // Three more of the owner's listed nodes.
    let mut pairs = vec![(PHONE.stable_id.to_owned(), PHONE.name.to_owned())];
    let mut nodes = Vec::new();
    for i in 1..=3u8 {
        let (ip, id) = (format!("100.100.50.{i}"), format!("nEXTRA{i}CNTRL"));
        let mut reply = PHONE.reply();
        reply.node_stable_id = id.clone();
        reply.node_name = format!("extra{i}");
        w.app.whois.set(ip.parse().unwrap(), reply);
        pairs.push((id.clone(), format!("extra{i}")));
        nodes.push(Node {
            ip: Box::leak(ip.into_boxed_str()),
            stable_id: Box::leak(id.into_boxed_str()),
            name: "extra",
            login: OWNER,
            tagged: false,
            is_self: false,
        });
    }
    w.app.state.gate.set_clients(Some(ClientsList::from_pairs(
        pairs.iter().map(|(a, b)| (a.as_str(), b.as_str())),
    )));
    let mut open = Vec::new();
    // Per node: 30 upgrades a minute, then 429 before the upgrade.
    for _ in 0..30 {
        open.push(connect(&w.sock, &nodes[0], &[], "").await.unwrap());
    }
    let r = connect(&w.sock, &nodes[0], &[], "").await.unwrap_err();
    assert_eq!(r, (429, Some("rate_limited".into())));
    // Server-wide: at most 64 waiting for `auth`, then 503.
    for _ in 0..30 {
        open.push(connect(&w.sock, &nodes[1], &[], "").await.unwrap());
    }
    while open.len() < MAX_UNAUTHENTICATED {
        open.push(connect(&w.sock, &nodes[2], &[], "").await.unwrap());
    }
    assert_eq!(w.app.state.paste_hub.pending_count(), MAX_UNAUTHENTICATED);
    let r = connect(&w.sock, &nodes[2], &[], "").await.unwrap_err();
    assert_eq!(r, (503, Some("unavailable".into())));
    // An authenticated socket doesn't count: the web viewer still gets in.
    let web = TestDevice::new(Platform::Web);
    w.app.seed_device(&w.acct, &web);
    let ws_ = w.app.login(&w.acct, &web, SessionKind::Web, &PHONE);
    let cookie = format!("__Host-pvault={}", ws_.token);
    let mut v = connect(&w.sock, &PHONE, &[("cookie", &cookie)], "")
        .await
        .unwrap();
    assert_eq!(expect_json(&mut v).await["t"], "ready");
    // Waiting sockets see a shutdown too.
    w.app.state.paste_hub.shutdown();
    assert_eq!(expect_close(&mut open[0]).await, 1001);
    assert_eq!(expect_close(&mut v).await, 1001);
    drop(open);
    for _ in 0..100 {
        if w.app.state.paste_hub.pending_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(w.app.state.paste_hub.pending_count(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn failed_bearer_auths_count_per_node() {
    let w = setup().await;
    // Each attempt: one upgrade + one failed auth = 2 of the node's 30 a minute.
    for _ in 0..15 {
        let mut s = ws(&w).await;
        auth(
            &mut s,
            "pvs1.AAAAAAAAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        )
        .await;
        assert_eq!(expect_close(&mut s).await, 4403);
    }
    let r = connect(&w.sock, &PHONE, &[], "").await.unwrap_err();
    assert_eq!(r, (429, Some("rate_limited".into())));
    // Another node is unaffected.
    let s3 = w.app.login(&w.acct, &w.dev, SessionKind::Mp, &LAPTOP);
    let mut s = connect(&w.sock, &LAPTOP, &[], "").await.unwrap();
    auth(&mut s, &s3.token).await;
    assert_eq!(expect_json(&mut s).await["t"], "ready");
}

#[tokio::test(flavor = "multi_thread")]
async fn reauth_flood_closes_4429() {
    let w = setup().await;
    let (mut s, _) = ready(&w, &w.s.token).await;
    auth(&mut s, &w.s.token).await;
    assert_eq!(expect_json(&mut s).await["t"], "ready");
    // A second re-auth within 5 s.
    auth(&mut s, &w.s.token).await;
    assert_eq!(expect_close(&mut s).await, 4429);
}

/// api.md §18.5 (orchestrator 2026-11-23, D72): `{"t":"alive"}` with every ping on an authenticated
/// socket, nothing else in it, and never past the binding check (a revoked session gets `4403`, not
/// another `alive`).
#[tokio::test(flavor = "multi_thread")]
async fn alive_frames_with_every_ping_after_the_binding_check() {
    let w = setup().await;
    w.app.state.paste_hub.set_timings(WsTimings {
        ping_every: Duration::from_millis(150),
        check_every: Duration::from_secs(30),
        ..fast()
    });
    let (mut s, _) = ready(&w, &w.s.token).await;
    for _ in 0..3 {
        assert_eq!(expect_json(&mut s).await, json!({ "t": "alive" }));
    }
    // Not before `auth`: a socket that hasn't authenticated gets nothing.
    let mut pending = ws(&w).await;
    assert!(matches!(recv(&mut pending, 200).await, Got::Nothing));
    drop(pending);
    // The session ends between two ticks; the binding check before the next send closes it.
    let d = w.dev.device_id;
    w.app.db(move |c| {
        c.execute(
            "UPDATE devices SET revoked_at = 1, revoke_reason = 'user' WHERE device_id = ?1",
            [&d.as_bytes()[..]],
        )?;
        Ok(())
    });
    loop {
        match recv(&mut s, 3000).await {
            Got::Json(v) => assert_eq!(v, json!({ "t": "alive" }), "an alive already on its way"),
            Got::Close(c) => {
                assert_eq!(c, 4403);
                break;
            }
            Got::Nothing => panic!("not closed"),
        }
    }
}

/// Review fix H1: the committing session's own sockets get no `vault` nudge; the account's other
/// sessions do.
#[tokio::test(flavor = "multi_thread")]
async fn vault_nudge_skips_the_committing_session() {
    let w = setup().await;
    let (mut mine, _) = ready(&w, &w.s.token).await;
    let dev2 = TestDevice::new(Platform::Ios);
    w.app.seed_device(&w.acct, &dev2);
    let s2 = w.app.login(&w.acct, &dev2, SessionKind::Unlock, &PHONE);
    let (mut other, _) = ready(&w, &s2.token).await;
    w.app
        .state
        .paste_hub
        .vault(&w.acct.account_id, Some(w.s.session_id));
    assert_eq!(expect_json(&mut other).await, json!({ "t": "vault" }));
    assert!(matches!(recv(&mut mine, 300).await, Got::Nothing));
}
