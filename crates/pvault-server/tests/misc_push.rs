//! The Pushover sender (api.md §7.2, OPEN-API-6) against a local fake endpoint.

mod common;

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use common::*;
use pvault_server::routes::misc::push::{self, Alert};

#[derive(Default)]
struct Fake {
    bodies: Mutex<Vec<String>>,
    status: Mutex<u16>,
}

async fn messages(State(f): State<Arc<Fake>>, body: String) -> (StatusCode, String) {
    f.bodies.lock().unwrap().push(body);
    let code = *f.status.lock().unwrap();
    let status = StatusCode::from_u16(code).unwrap();
    let json = if code == 200 {
        r#"{"status":1,"request":"r"}"#
    } else {
        r#"{"status":0}"#
    };
    (status, json.into())
}

async fn fake_pushover() -> (String, Arc<Fake>) {
    let f = Arc::new(Fake {
        bodies: Mutex::default(),
        status: Mutex::new(200),
    });
    let app = Router::new()
        .route("/1/messages.json", axum::routing::post(messages))
        .with_state(f.clone());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (format!("http://{addr}/1/messages.json"), f)
}

const TOKEN: &str = "aTestToken0000000000000000000";
const USER: &str = "uTestUser00000000000000000000";

async fn app_with(creds: Option<&str>) -> (TestApp, Arc<Fake>) {
    let (url, f) = fake_pushover().await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pushover");
    if let Some(text) = creds {
        std::fs::write(&path, text).unwrap();
    }
    let app = TestApp::with_config(move |c| {
        c.outbound.pushover_url = url;
        c.outbound.pushover_credentials = Some(path);
    })
    .await;
    // Keep the credential dir alive for the test.
    std::mem::forget(dir);
    (app, f)
}

fn row(app: &TestApp, id: i64) -> (Option<i64>, i64, i64) {
    app.db(move |c| {
        Ok(c.query_row(
            "SELECT sent_at, attempts, next_attempt_at FROM push_outbox WHERE id = ?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?)
    })
}

/// The deployed file is a verbatim copy of the server's `/etc/pushover.env`.
fn creds() -> String {
    format!("# pushover\n\nPUSHOVER_TOKEN={TOKEN}\nPUSHOVER_USER={USER}\n")
}

#[tokio::test]
async fn sends_templates() {
    let (app, f) = app_with(Some(&creds())).await;
    let now = app.now();
    let id = app.db(move |c| {
        push::enqueue_alert(
            c,
            now,
            Alert::RecoveryStarted,
            Some("Alex's\u{7} iPhone"),
            Some("iphone"),
        )
    });
    push::send_pending(app.state.clone()).await;
    let bodies = f.bodies.lock().unwrap().clone();
    assert_eq!(bodies.len(), 1);
    let b = &bodies[0];
    assert!(b.contains(&format!("token={TOKEN}")));
    assert!(b.contains(&format!("user={USER}")));
    assert!(
        b.contains("priority=1"),
        "recovery alerts are high priority"
    );
    assert!(b.contains("title=Password%20Vault%3A%20RECOVERY%20STARTED"));
    assert!(
        b.contains("Device%3A%20Alex%27s%20iPhone"),
        "control characters dropped: {b}"
    );
    assert!(b.contains("2027-01-15%2008%3A00%20UTC"));
    assert!(b.contains(&format!("timestamp={}", now / 1000)));
    assert_eq!(row(&app, id).0, Some(now));
    // Nothing left to send.
    push::send_pending(app.state.clone()).await;
    assert_eq!(f.bodies.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn retries_with_backoff() {
    let (app, f) = app_with(Some(&creds())).await;
    *f.status.lock().unwrap() = 500;
    let now = app.now();
    let id =
        app.db(move |c| push::enqueue_alert(c, now, Alert::DeviceEnrolled, Some("laptop"), None));
    push::send_pending(app.state.clone()).await;
    assert_eq!(row(&app, id), (None, 1, now + 30_000));
    // Not due yet.
    app.advance(29_999);
    push::send_pending(app.state.clone()).await;
    assert_eq!(f.bodies.lock().unwrap().len(), 1);
    app.advance(1);
    push::send_pending(app.state.clone()).await;
    assert_eq!(f.bodies.lock().unwrap().len(), 2);
    assert_eq!(row(&app, id).1, 2);
    assert_eq!(row(&app, id).2, app.now() + 60_000);
    // A 4xx is retried too (the credentials may be fixed), with the same back-off.
    *f.status.lock().unwrap() = 400;
    app.advance(60_000);
    push::send_pending(app.state.clone()).await;
    assert_eq!(row(&app, id).1, 3);
    // Then it works.
    *f.status.lock().unwrap() = 200;
    app.advance(120_000);
    push::send_pending(app.state.clone()).await;
    assert_eq!(row(&app, id).0, Some(app.now()));
    // Sent rows are pruned after 30 days.
    app.advance(31 * 86_400_000);
    push::prune_sent(app.state.clone()).await;
    let n: i64 = app.db(|c| Ok(c.query_row("SELECT count(*) FROM push_outbox", [], |r| r.get(0))?));
    assert_eq!(n, 0);
}

#[tokio::test]
async fn no_or_bad_credentials_keep_rows_queued() {
    for creds in [
        None,
        Some("PUSHOVER_TOKEN=onlytoken\n"),
        Some("garbage"),
        Some("PUSHOVER_TOKEN=abc\nPUSHOVER_USER=def\nEXTRA=1\n"),
    ] {
        let (app, f) = app_with(creds).await;
        let now = app.now();
        let id = app.db(move |c| push::enqueue_alert(c, now, Alert::Signup, None, None));
        push::send_pending(app.state.clone()).await;
        assert!(f.bodies.lock().unwrap().is_empty());
        assert_eq!(row(&app, id), (None, 0, 0));
    }
    // No credential file configured at all.
    let app = TestApp::new().await;
    let now = app.now();
    let id = app.db(move |c| push::enqueue_alert(c, now, Alert::Signup, None, None));
    push::send_pending(app.state.clone()).await;
    assert_eq!(row(&app, id), (None, 0, 0));
}
