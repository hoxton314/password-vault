//! HIBP range proxy (api.md §7.1, §8 row 41) against a local fake upstream (never the real API).

mod common;

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use common::*;
use http::Method;
use pvault_server::db::sessions::SessionKind;
use pvault_server::http::role::Platform;
use serde_json::json;

/// `(prefix, Add-Padding, User-Agent)` of one upstream request.
type Hit = (String, Option<String>, Option<String>);

#[derive(Default)]
struct Upstream {
    hits: Mutex<Vec<Hit>>,
    fail: Mutex<Option<String>>,
}

async fn range(
    State(u): State<Arc<Upstream>>,
    Path(prefix): Path<String>,
    h: HeaderMap,
) -> (StatusCode, String) {
    let get = |k: &str| h.get(k).and_then(|v| v.to_str().ok()).map(str::to_owned);
    u.hits
        .lock()
        .unwrap()
        .push((prefix.clone(), get("add-padding"), get("user-agent")));
    if u.fail.lock().unwrap().as_deref() == Some(prefix.as_str()) {
        return (StatusCode::INTERNAL_SERVER_ERROR, "boom".into());
    }
    (
        StatusCode::OK,
        format!(
            "{prefix}0000000000000000000000000000000:3\r\nFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0"
        ),
    )
}

async fn fake_upstream() -> (String, Arc<Upstream>) {
    let u = Arc::new(Upstream::default());
    let app = Router::new()
        .route("/range/{prefix}", axum::routing::get(range))
        .with_state(u.clone());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (format!("http://{addr}/range/"), u)
}

async fn app_with_upstream() -> (TestApp, Arc<Upstream>) {
    let (base, u) = fake_upstream().await;
    let app = TestApp::with_config(move |c| c.outbound.hibp_range_base = base).await;
    (app, u)
}

fn body_for(p: &str) -> String {
    format!("{p}0000000000000000000000000000000:3\r\nFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0")
}

#[tokio::test]
async fn proxies_and_caches() {
    let (app, up) = app_with_upstream().await;
    let (_, _, s) = app.seed_account_with_device("owner");
    let r = app
        .req(Method::POST, "/v1/hibp/ranges")
        .session(&s)
        .json(&json!({ "prefixes": ["21BD1", "00000", "21BD1"] }))
        .send()
        .await;
    r.assert_status(200);
    let ranges = &r.json()["ranges"];
    assert_eq!(ranges["21BD1"], body_for("21BD1"));
    assert_eq!(ranges["00000"], body_for("00000"));
    assert_eq!(ranges.as_object().unwrap().len(), 2);
    {
        let hits = up.hits.lock().unwrap();
        assert_eq!(hits.len(), 2, "duplicates fetched once");
        for (_, pad, ua) in hits.iter() {
            assert_eq!(pad.as_deref(), Some("true"));
            assert_eq!(ua.as_deref(), Some("hibp-range-client"));
        }
    }
    // The cache row holds prefix, body, time only.
    let cols: Vec<String> = app.db(|c| {
        let mut st = c.prepare("SELECT name FROM pragma_table_info('hibp_cache')")?;
        Ok(st.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?)
    });
    assert_eq!(cols, ["prefix", "body", "fetched_at"]);

    // Second call: from the cache.
    let r = app
        .req(Method::POST, "/v1/hibp/ranges")
        .session(&s)
        .json(&json!({ "prefixes": ["21BD1"] }))
        .send()
        .await;
    r.assert_status(200);
    assert_eq!(up.hits.lock().unwrap().len(), 2);

    // After 7 days it is fetched again (new session: tokens live 5 min).
    app.advance(7 * 86_400_000 + 1);
    let (acct2, dev2) = (
        app.seed_account("b", pvault_core::encoding::DeviceId::from_bytes([3; 16])),
        TestDevice::new(Platform::Linux),
    );
    app.seed_device(&acct2, &dev2);
    let s2 = app.login(&acct2, &dev2, SessionKind::Mp, &PHONE);
    let r = app
        .req(Method::POST, "/v1/hibp/ranges")
        .session(&s2)
        .json(&json!({ "prefixes": ["21BD1"] }))
        .send()
        .await;
    r.assert_status(200);
    assert_eq!(up.hits.lock().unwrap().len(), 3);

    // Pruning drops rows past the TTL.
    app.advance(7 * 86_400_000 + 1);
    pvault_server::routes::misc::jobs()
        .into_iter()
        .find(|j| j.name == "hibp-cache-prune")
        .map(|j| (j.run)(app.state.clone()))
        .unwrap()
        .await;
    let n: i64 = app.db(|c| Ok(c.query_row("SELECT count(*) FROM hibp_cache", [], |r| r.get(0))?));
    assert_eq!(n, 0);
}

#[tokio::test]
async fn upstream_failure_is_502_for_the_batch() {
    let (app, up) = app_with_upstream().await;
    let (_, _, s) = app.seed_account_with_device("owner");
    *up.fail.lock().unwrap() = Some("ABCDE".into());
    let r = app
        .req(Method::POST, "/v1/hibp/ranges")
        .session(&s)
        .json(&json!({ "prefixes": ["ABCDE", "12345"] }))
        .send()
        .await;
    r.assert_error(502, "upstream_unavailable");
    // The message never names a prefix.
    assert!(!String::from_utf8_lossy(&r.body).contains("ABCDE"));
    // The good one was cached anyway.
    *up.fail.lock().unwrap() = None;
    let r = app
        .req(Method::POST, "/v1/hibp/ranges")
        .session(&s)
        .json(&json!({ "prefixes": ["12345"] }))
        .send()
        .await;
    r.assert_status(200);
    assert_eq!(up.hits.lock().unwrap().len(), 2);

    // Unreachable upstream.
    let app2 =
        TestApp::with_config(|c| c.outbound.hibp_range_base = "http://127.0.0.1:1/range/".into())
            .await;
    let (_, _, s2) = app2.seed_account_with_device("owner");
    app2.req(Method::POST, "/v1/hibp/ranges")
        .session(&s2)
        .json(&json!({ "prefixes": ["12345"] }))
        .send()
        .await
        .assert_error(502, "upstream_unavailable");
}

#[tokio::test]
async fn validation_roles_and_rate_limit() {
    let (app, up) = app_with_upstream().await;
    let (acct, _, s) = app.seed_account_with_device("owner");
    let send = |body: serde_json::Value| {
        app.req(Method::POST, "/v1/hibp/ranges")
            .session(&s)
            .json(&body)
            .send()
    };
    let many: Vec<String> = (0..65).map(|i| format!("{i:05X}")).collect();
    for bad in [
        json!({ "prefixes": [] }),
        json!({ "prefixes": many }),
        json!({ "prefixes": ["21bd1"] }),
        json!({ "prefixes": ["21BD"] }),
        json!({ "prefixes": ["21BD1A"] }),
        json!({ "prefixes": ["21BDG"] }),
        json!({ "prefixes": ["21BD1"], "item_id": "x" }),
        json!({}),
    ] {
        send(bad).await.assert_error(400, "bad_request");
    }
    assert!(up.hits.lock().unwrap().is_empty());
    let ok: Vec<String> = (0..64).map(|i| format!("{i:05X}")).collect();
    send(json!({ "prefixes": ok })).await.assert_status(200);

    // Web viewer: no HIBP. Extension: yes.
    let web = TestDevice::new(Platform::Web);
    app.seed_device(&acct, &web);
    let ws = app.login(&acct, &web, SessionKind::Web, &PHONE);
    app.req(Method::POST, "/v1/hibp/ranges")
        .session(&ws)
        .json(&json!({ "prefixes": ["00001"] }))
        .send()
        .await
        .assert_error(403, "native_app_required");
    let ext = TestDevice::new(Platform::Extension);
    app.seed_device(&acct, &ext);
    let es = app.login(&acct, &ext, SessionKind::Mp, &PHONE);
    app.req(Method::POST, "/v1/hibp/ranges")
        .session(&es)
        .json(&json!({ "prefixes": ["00001"] }))
        .send()
        .await
        .assert_status(200);
    // No session.
    app.req(Method::POST, "/v1/hibp/ranges")
        .json(&json!({ "prefixes": ["00001"] }))
        .send()
        .await
        .assert_error(401, "unauthenticated");

    // 30 requests / min per session (10 used above, incl. the 400s).
    let mut last = None;
    for _ in 0..25 {
        last = Some(send(json!({ "prefixes": ["00001"] })).await);
    }
    let r = last.unwrap();
    r.assert_error(429, "rate_limited");
    assert!(r.headers.contains_key("retry-after"));
}

/// Audit run 1, hardening: the cache keeps only the most recently fetched rows.
#[tokio::test]
async fn cache_is_capped() {
    use pvault_server::routes::misc::hibp::trim_cache;
    let app = TestApp::new().await;
    app.db(|c| {
        for i in 0..10i64 {
            c.execute(
                "INSERT INTO hibp_cache (prefix, body, fetched_at) VALUES (?1, ?2, ?3)",
                rusqlite::params![format!("{i:05X}"), b"x".as_slice(), 1000 + i],
            )?;
        }
        Ok(())
    });
    app.db(|c| trim_cache(c, 4));
    let left: Vec<String> = app.db(|c| {
        let mut st = c.prepare("SELECT prefix FROM hibp_cache ORDER BY prefix")?;
        let v = st
            .query_map([], |r| r.get(0))?
            .collect::<Result<Vec<String>, _>>()?;
        Ok(v)
    });
    assert_eq!(left, vec!["00006", "00007", "00008", "00009"]);
    const _: () = assert!(pvault_server::routes::misc::hibp::MAX_CACHE_ROWS <= 4096);
}
