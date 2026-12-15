//! The shim end to end over real unix sockets, against the fake LocalAPI.

use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper::{Request, StatusCode};
use hyper_util::rt::TokioIo;
use pvault_whois::WhoisReply;
use pvault_whois::fake_localapi::{FakeLocalApi, FakeNode};
use pvault_whois::shim::{Shim, ShimConfig, serve};
use pvault_whois::unix::{bind_socket, euid};

const OWNER: &str = "owner@example.com";

async fn get(sock: &Path, uri: &str) -> Result<(StatusCode, Bytes), String> {
    let stream = tokio::net::UnixStream::connect(sock)
        .await
        .map_err(|e| e.to_string())?;
    let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|e| e.to_string())?;
    tokio::spawn(conn);
    let resp = tx
        .send_request(
            Request::get(uri)
                .header("host", "pvault-whois")
                .body(Empty::<Bytes>::new())
                .unwrap(),
        )
        .await
        .map_err(|e| e.to_string())?;
    let status = resp.status();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    Ok((status, body))
}

struct Env {
    _tmp: tempfile::TempDir,
    fake: Arc<FakeLocalApi>,
    shim_sock: std::path::PathBuf,
}

fn node(id: &str, name: &str, login: &str) -> FakeNode {
    FakeNode {
        stable_id: id.into(),
        name: name.into(),
        login: login.into(),
        tags: vec![],
        sharee: false,
    }
}

async fn env(allowed_uid: u32) -> Env {
    let tmp = tempfile::tempdir().unwrap();
    let ts_sock = tmp.path().join("tailscaled.sock");
    let fake = Arc::new(FakeLocalApi::default());
    *fake.self_id.lock().unwrap() = "nSELF0CNTRL".into();
    {
        let mut n = fake.nodes.lock().unwrap();
        n.insert(
            "100.100.1.1".parse().unwrap(),
            node("nPHONE1CNTRL", "iphone", OWNER),
        );
        n.insert(
            "100.64.0.10".parse().unwrap(),
            node("nSELF0CNTRL", "server", OWNER),
        );
        let mut tagged = node("nTAG1CNTRL", "ci", "tagged-devices");
        tagged.tags = vec!["tag:ci".into()];
        n.insert("100.100.9.9".parse().unwrap(), tagged);
        let mut shared = node("nSHR1CNTRL", "laptop", "coworker@example.com");
        shared.sharee = true;
        n.insert("fd7a:115c:a1e0::77".parse::<IpAddr>().unwrap(), shared);
    }
    fake.spawn(&ts_sock).unwrap();
    let shim_sock = tmp.path().join("whois.sock");
    let listener =
        tokio::net::UnixListener::from_std(bind_socket(&shim_sock, 0o660).unwrap()).unwrap();
    let shim = Shim::new(ShimConfig {
        tailscaled_socket: ts_sock,
        allowed_uid,
        timeout: Duration::from_millis(900),
    });
    tokio::spawn(serve(listener, shim, std::future::pending()));
    Env {
        _tmp: tmp,
        fake,
        shim_sock,
    }
}

fn reply(body: &[u8]) -> WhoisReply {
    serde_json::from_slice(body).unwrap()
}

#[tokio::test]
async fn answers_whois() {
    let e = env(euid()).await;
    let (s, b) = get(&e.shim_sock, "/whois?addr=100.100.1.1").await.unwrap();
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        reply(&b),
        WhoisReply {
            login: OWNER.into(),
            node_stable_id: "nPHONE1CNTRL".into(),
            node_name: "iphone".into(),
            tagged: false,
            sharee: false,
            is_self: false,
        }
    );

    let (s, b) = get(&e.shim_sock, "/whois?addr=100.64.0.10").await.unwrap();
    assert_eq!(s, StatusCode::OK);
    assert!(reply(&b).is_self);

    let (_, b) = get(&e.shim_sock, "/whois?addr=100.100.9.9").await.unwrap();
    assert!(reply(&b).tagged);

    let (_, b) = get(&e.shim_sock, "/whois?addr=fd7a:115c:a1e0::77")
        .await
        .unwrap();
    let r = reply(&b);
    assert!(r.sharee);
    assert_eq!(r.login, "coworker@example.com");
}

#[tokio::test]
async fn refuses_everything_else() {
    let e = env(euid()).await;
    // unknown tailnet IP → 404 from tailscaled → 404
    assert_eq!(
        get(&e.shim_sock, "/whois?addr=100.100.2.2")
            .await
            .unwrap()
            .0,
        StatusCode::NOT_FOUND
    );
    // not a tailnet IP, extra params, port → 400
    for q in [
        "/whois?addr=127.0.0.1",
        "/whois?addr=100.100.1.1:443",
        "/whois?addr=100.100.1.1&x=1",
        "/whois",
        "/whois?addr=",
    ] {
        assert_eq!(
            get(&e.shim_sock, q).await.unwrap().0,
            StatusCode::BAD_REQUEST,
            "{q}"
        );
    }
    // other paths → 404
    for q in ["/", "/localapi/v0/status", "/whois/", "/dial"] {
        assert_eq!(
            get(&e.shim_sock, q).await.unwrap().0,
            StatusCode::NOT_FOUND,
            "{q}"
        );
    }
    // tailscaled errors → 502 / 503
    *e.fake.force_status.lock().unwrap() = Some(500);
    assert_eq!(
        get(&e.shim_sock, "/whois?addr=100.100.1.1")
            .await
            .unwrap()
            .0,
        StatusCode::BAD_GATEWAY
    );
}

#[tokio::test]
async fn self_id_unknown_fails_closed() {
    let e = env(euid()).await;
    // Self.ID can't be fetched → 503, never an answer with self=false.
    *e.fake.self_status.lock().unwrap() = Some(403);
    assert_eq!(
        get(&e.shim_sock, "/whois?addr=100.64.0.10")
            .await
            .unwrap()
            .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    *e.fake.self_status.lock().unwrap() = None;
    // tailscaled refusing everything → no answer either (502 from the whois call).
    *e.fake.force_status.lock().unwrap() = Some(403);
    assert_eq!(
        get(&e.shim_sock, "/whois?addr=100.64.0.10")
            .await
            .unwrap()
            .0,
        StatusCode::BAD_GATEWAY
    );
    *e.fake.force_status.lock().unwrap() = None;
    let (s, b) = get(&e.shim_sock, "/whois?addr=100.64.0.10").await.unwrap();
    assert_eq!(s, StatusCode::OK);
    assert!(reply(&b).is_self);
}

/// Review 2026-11-13, finding 4: the server's StableID is read with every lookup. After a
/// `tailscale logout` / `up` (new `Self.ID`, the new node takes the server's IP), the new node is flagged
/// `self` at once and the old id no longer is.
#[tokio::test]
async fn self_id_is_not_cached() {
    let e = env(euid()).await;
    let (s, b) = get(&e.shim_sock, "/whois?addr=100.64.0.10").await.unwrap();
    assert_eq!(s, StatusCode::OK);
    assert!(reply(&b).is_self);

    // Re-login: a new StableID for the server, same IP.
    *e.fake.self_id.lock().unwrap() = "nSELF2CNTRL".into();
    e.fake.nodes.lock().unwrap().insert(
        "100.64.0.10".parse().unwrap(),
        node("nSELF2CNTRL", "server", OWNER),
    );
    let (s, b) = get(&e.shim_sock, "/whois?addr=100.64.0.10").await.unwrap();
    assert_eq!(s, StatusCode::OK);
    let r = reply(&b);
    assert_eq!(r.node_stable_id, "nSELF2CNTRL");
    assert!(r.is_self, "the re-logged-in server must still be self");

    // The old id, if some other node now held it, is no longer self.
    e.fake.nodes.lock().unwrap().insert(
        "100.100.1.2".parse().unwrap(),
        node("nSELF0CNTRL", "old", OWNER),
    );
    let (_, b) = get(&e.shim_sock, "/whois?addr=100.100.1.2").await.unwrap();
    assert!(!reply(&b).is_self);

    // Each lookup asks tailscaled for both (status + whois).
    let before = *e.fake.hits.lock().unwrap();
    get(&e.shim_sock, "/whois?addr=100.100.1.1").await.unwrap();
    assert_eq!(*e.fake.hits.lock().unwrap() - before, 2);
}

#[tokio::test]
async fn other_peer_uid_is_dropped() {
    let e = env(euid().wrapping_add(1)).await;
    // The connection is closed before any byte is read: the request fails, no status comes back.
    assert!(get(&e.shim_sock, "/whois?addr=100.100.1.1").await.is_err());
}
