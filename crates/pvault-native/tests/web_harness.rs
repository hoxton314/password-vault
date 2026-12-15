//! The web viewer e2e harness (`examples/web-harness.rs`) in process: it serves the built viewer
//! with the static headers of api.md §1.10 (a `.ttf` font as `font/ttf`), `state.json` is private and
//! has what Playwright needs, and a `web` device enrols through the front exactly as the viewer will:
//! the assertion made at `https://vault.example.com` by a credential loaded from `state.json`, the
//! session coming back as the `__Host-pvault` cookie (no token in the body), which then works through
//! the front, while a bearer token for it is refused.

#[path = "support/authenticator.rs"]
mod authenticator;
#[path = "support/dev_server.rs"]
mod dev_server;
#[path = "support/ext_harness.rs"]
mod ext_harness;
#[path = "support/web_harness.rs"]
mod web_harness;

use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};

use authenticator::Key;
use axum::body::Body;
use hyper_util::rt::TokioIo;
use p256::ecdsa::SigningKey;
use p256::pkcs8::DecodePrivateKey;
use pvault_core::client::{
    Method, Platform, Request, Response, Setup, SoftwareSigner, Transport, TransportError,
};
use pvault_core::encoding::{DeviceId, decode_b64url};
use pvault_core::kdf::derive_auth_key_and_kek;
use pvault_core::rng::OsRng;
use pvault_core::secret::SecretString;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The core client's transport over the front, with a one-cookie jar (what the browser does for
/// the page).
#[derive(Clone)]
struct Tcp {
    addr: SocketAddr,
    jar: Arc<Mutex<Option<String>>>,
    set_cookies: Arc<Mutex<Vec<String>>>,
}

impl Transport for Tcp {
    async fn send(&self, mut req: Request) -> Result<Response, TransportError> {
        let method = match req.method {
            Method::Get => http::Method::GET,
            Method::Post => http::Method::POST,
            Method::Put => http::Method::PUT,
            Method::Delete => http::Method::DELETE,
            Method::Patch => http::Method::PATCH,
        };
        let mut b = http::Request::builder()
            .method(method)
            .uri(req.path.clone())
            .header("host", self.addr.to_string());
        for (k, v) in &req.headers {
            b = b.header(k, v);
        }
        let cookie = self.jar.lock().unwrap().clone();
        if let Some(c) = cookie {
            b = b.header("cookie", format!("__Host-pvault={c}"));
        }
        let body = req.body.take().map(Body::from).unwrap_or_else(Body::empty);
        let up = b
            .body(body)
            .map_err(|e| TransportError::Io(e.to_string()))?;
        let stream = tokio::net::TcpStream::connect(self.addr)
            .await
            .map_err(|e| TransportError::Connect(e.to_string()))?;
        let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|e| TransportError::Connect(e.to_string()))?;
        tokio::spawn(conn);
        let resp = tx
            .send_request(up)
            .await
            .map_err(|e| TransportError::Io(e.to_string()))?;
        for v in resp.headers().get_all(http::header::SET_COOKIE) {
            let v = v.to_str().unwrap().to_owned();
            let value = v
                .split(';')
                .next()
                .and_then(|kv| kv.strip_prefix("__Host-pvault="))
                .unwrap()
                .to_owned();
            *self.jar.lock().unwrap() = (!value.is_empty()).then_some(value);
            self.set_cookies.lock().unwrap().push(v);
        }
        let status = resp.status().as_u16();
        let headers = resp
            .headers()
            .iter()
            .filter_map(|(k, v)| Some((k.as_str().to_owned(), v.to_str().ok()?.to_owned())))
            .collect();
        let body = axum::body::to_bytes(Body::new(resp.into_body()), 64 << 20)
            .await
            .map_err(|e| TransportError::Io(e.to_string()))?
            .to_vec();
        Ok(Response {
            status,
            headers,
            body,
        })
    }
}

/// A raw HTTP/1.1 exchange.
async fn raw(port: u16, request: &str) -> String {
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    s.write_all(request.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    String::from_utf8_lossy(&out).into_owned()
}

fn mode(p: &std::path::Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

fn b64_std_decode(s: &str) -> Vec<u8> {
    let t = s.trim_end_matches('=').replace('+', "-").replace('/', "_");
    decode_b64url(&t).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn harness_serves_the_viewer_and_a_web_enrolment_gets_the_cookie() {
    let tmp = tempfile::tempdir().unwrap();
    let site = tmp.path().join("site");
    std::fs::create_dir_all(site.join("assets/fonts")).unwrap();
    std::fs::write(
        site.join("index.html"),
        "<!doctype html><title>viewer</title>",
    )
    .unwrap();
    std::fs::write(
        site.join("assets/fonts/Synthetic.ttf"),
        b"\0\x01\0\0synthetic",
    )
    .unwrap();
    let out = tmp.path().join("state.json");
    let h = web_harness::start(web_harness::Options {
        dir: tmp.path().join("h"),
        port: 0,
        static_dir: site,
        out: out.clone(),
    })
    .await
    .unwrap();

    // state.json and the MP file: private, with what Playwright needs.
    assert_eq!(mode(&out), 0o600);
    let state: serde_json::Value = serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
    assert_eq!(
        state["api_base"].as_str().unwrap(),
        format!("http://127.0.0.1:{}", h.port)
    );
    assert_eq!(state["web_origin"], pvault_core::client::WEB_ORIGIN);
    let mp_file = std::path::PathBuf::from(state["mp_file"].as_str().unwrap());
    assert_eq!(mode(&mp_file), 0o600);
    let mp = SecretString::from_str_copy(std::fs::read_to_string(&mp_file).unwrap().trim_end());
    let creds = state["credentials"].as_array().unwrap();
    assert_eq!(creds.len(), 2, "D18: two keys");
    for k in [
        "login",
        "sensitive_login",
        "login_custom_field",
        "secure_note",
        "card",
        "identity",
        "keyring_secret",
        "trashed",
    ] {
        assert!(web_harness::item_id(&state, k).is_some(), "{k}");
    }

    // The viewer's files, with the security headers.
    let r = raw(
        h.port,
        "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");
    let lower = r.to_ascii_lowercase();
    assert!(
        lower.contains("content-security-policy: default-src 'none'"),
        "{r}"
    );
    assert!(lower.contains("cache-control: no-store"), "{r}");
    assert!(r.contains("<title>viewer</title>"));
    let r = raw(
        h.port,
        "GET /assets/fonts/Synthetic.ttf HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");
    assert!(
        r.to_ascii_lowercase().contains("content-type: font/ttf"),
        "{r}"
    );

    // A web device enrols through the front: MP + one assertion at the web origin.
    let addr: SocketAddr = format!("127.0.0.1:{}", h.port).parse().unwrap();
    let t = Tcp {
        addr,
        jar: Arc::default(),
        set_cookies: Arc::default(),
    };
    let s = Setup::new(
        t.clone(),
        SoftwareSigner::generate(&mut OsRng).unwrap(),
        ext_harness::client_config("web/0.5.0"),
        DeviceId::random(&mut OsRng).unwrap(),
        Platform::Web,
        "Chromium",
    );
    let c0 = &creds[0];
    let mut key = Key {
        cred_id: decode_b64url(c0["credential_id"].as_str().unwrap()).unwrap(),
        sk: SigningKey::from_pkcs8_der(&b64_std_decode(c0["private_key_pkcs8"].as_str().unwrap()))
            .unwrap(),
        counter: u32::try_from(c0["sign_count"].as_u64().unwrap()).unwrap(),
    };
    let pre = s.prelogin(&h.username).await.unwrap();
    let (ak, kek) = derive_auth_key_and_kek(&mp, &pre.params).unwrap();
    let e = s
        .enrol_begin(&h.username, &pre.params, ak, kek)
        .await
        .unwrap();
    let cred = key.assert(&e.ceremony.options, web_harness::WEB_ORIGIN);
    let mut client = s.enrol_finish(e, &cred).await.unwrap();
    let set = t.set_cookies.lock().unwrap().clone();
    assert_eq!(set.len(), 1, "{set:?}");
    assert!(
        set[0].starts_with("__Host-pvault=pvs1.")
            && set[0].ends_with("; Secure; HttpOnly; SameSite=Strict; Path=/"),
        "{}",
        set[0]
    );
    let token = t.jar.lock().unwrap().clone().unwrap();

    // The cookie works through the front (the core sends no Authorization for a web session).
    client.sync().await.unwrap();
    let items = client.overviews(&client.vault_ids()[0]).unwrap();
    assert_eq!(
        items.len(),
        9,
        "every seeded item (the trashed one too) and the vault settings item"
    );
    let r = raw(
        h.port,
        &format!(
            "GET /v1/session HTTP/1.1\r\nHost: 127.0.0.1\r\nPvault-Client: web/0.5.0\r\n\
             Cookie: __Host-pvault={token}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");
    assert!(r.contains("\"kind\":\"web\""), "{r}");
    // A bearer token is refused for a web session (api.md §4.16).
    let r = raw(
        h.port,
        &format!(
            "GET /v1/session HTTP/1.1\r\nHost: 127.0.0.1\r\nPvault-Client: web/0.5.0\r\n\
             Authorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 401"), "{r}");

    // Lock = session/end: the server expires the cookie.
    client.lock().await;
    assert_eq!(*t.jar.lock().unwrap(), None);
    assert!(
        t.set_cookies
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .starts_with("__Host-pvault=; Max-Age=0;")
    );
    h.stop().await;
}
