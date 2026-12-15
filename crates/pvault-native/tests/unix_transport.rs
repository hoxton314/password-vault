//! `UnixTransport` against a real `pvault-server` (in-process, real unix sockets, fake gate).

#[path = "support/dev_server.rs"]
mod dev_server;

use dev_server::{DEV_PEER, DevServer};
use pvault_core::client::{Method, Request, Transport, TransportError};
use pvault_native::transport::{TransportOptions, UnixTransport};

fn get(path: &str) -> Request {
    Request {
        method: Method::Get,
        path: path.into(),
        headers: vec![(
            "pvault-client".into(),
            format!("linux/{}", pvault_native::VERSION),
        )],
        body: None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn meta_over_the_unix_socket() {
    let tmp = tempfile::tempdir().unwrap();
    let server = DevServer::start(tmp.path(), None).await;
    let t = UnixTransport::new(&server.socket, DEV_PEER, TransportOptions::default());

    let resp = t.send(get("/v1/meta")).await.unwrap();
    assert_eq!(resp.status, 200, "{resp:?}");
    let meta: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert!(meta.is_object(), "{meta}");
    assert!(
        resp.headers.iter().any(|(k, _)| k == "content-type"),
        "headers: {:?}",
        resp.headers.iter().map(|(k, _)| k).collect::<Vec<_>>()
    );

    // An unknown peer is refused by the gate (403), proving the header is what the gate saw.
    let other = UnixTransport::new(&server.socket, "100.100.9.9", TransportOptions::default());
    assert_eq!(other.send(get("/v1/meta")).await.unwrap().status, 403);

    // A response over the size cap is refused.
    let tiny = UnixTransport::new(
        &server.socket,
        DEV_PEER,
        TransportOptions {
            max_response_bytes: 4,
            ..TransportOptions::default()
        },
    );
    assert_eq!(
        tiny.send(get("/v1/meta")).await.unwrap_err(),
        TransportError::TooLarge
    );

    server.stop().await;

    // The socket is gone: a connect error, not a hang.
    let e = t.send(get("/v1/meta")).await.unwrap_err();
    assert!(matches!(e, TransportError::Connect(_)), "{e:?}");
}
