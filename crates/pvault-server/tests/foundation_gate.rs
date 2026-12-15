//! Gate 2, versioning, CSRF, errors, `/v1/meta` and the health router, through the real routers.

mod common;

use common::*;
use http::Method;
use pvault_server::gate::{ClientsList, WhoisError};
use serde_json::json;

#[tokio::test]
async fn meta_from_listed_nodes() {
    let app = TestApp::new().await;
    for node in [PHONE, LAPTOP] {
        let r = app
            .req(Method::GET, "/v1/meta")
            .from(&node)
            .client(None)
            .send()
            .await;
        r.assert_status(200);
        let j = r.json();
        assert_eq!(j["api_versions"], json!([1]));
        assert_eq!(j["rp_id"], pvault_core::client::RP_ID);
        assert_eq!(j["signup_open"], false);
        assert_eq!(j["restore_pending"], json!(null));
        assert_eq!(j["server_time"], T0);
        assert!(j["limits"]["details_max"].is_number());
        assert_eq!(r.headers["pvault-server"], pvault_server::SERVER_VERSION);
        assert!(r.headers.contains_key("pvault-request-id"));
        assert!(
            r.headers["content-type"]
                .to_str()
                .unwrap()
                .starts_with("application/json")
        );
        // No CORS header, ever (api.md §1.5).
        assert!(!r.headers.contains_key("access-control-allow-origin"));
    }
}

#[tokio::test]
async fn signup_open_needs_token_hash_and_no_account() {
    let app = TestApp::new().await;
    app.db(|c| {
        pvault_server::db::meta::set(c, pvault_server::db::meta::SETUP_TOKEN_HASH, &[1; 32])
    });
    let r = app.req(Method::GET, "/v1/meta").send().await;
    assert_eq!(r.json()["signup_open"], true);
    app.seed_account("alex", pvault_core::encoding::DeviceId::from_bytes([1; 16]));
    let r = app.req(Method::GET, "/v1/meta").send().await;
    assert_eq!(r.json()["signup_open"], false);
}

#[tokio::test]
async fn gate_refuses_every_other_caller() {
    let app = TestApp::new().await;
    // Header problems.
    for peer in [
        None,
        Some(""),
        Some("10.0.0.1"),
        Some("127.0.0.1"),
        Some("100.100.1.1:443"),
        Some("[fd7a:115c:a1e0::2]"),
        Some("100.100.1.1, 100.100.1.2"),
        Some(" 100.100.1.1"),
    ] {
        let r = app.req(Method::GET, "/v1/meta").peer(peer).send().await;
        r.assert_error(403, "gate_denied");
        assert_eq!(
            r.json()["error"]["details"],
            json!(null),
            "no detail in the body"
        );
    }
    // Two X-Pvault-Peer headers.
    let r = app
        .req(Method::GET, "/v1/meta")
        .header("x-pvault-peer", PHONE.ip)
        .send()
        .await;
    r.assert_error(403, "gate_denied");
    // X-Forwarded-For is never used for identity.
    let r = app
        .req(Method::GET, "/v1/meta")
        .peer(None)
        .header("x-forwarded-for", PHONE.ip)
        .send()
        .await;
    r.assert_error(403, "gate_denied");
    // Identities: unlisted owner node, other login, tagged, self, unknown IP.
    for node in [MAC, COWORKER, TAGGED, SELF_NODE] {
        app.req(Method::GET, "/v1/meta")
            .from(&node)
            .send()
            .await
            .assert_error(403, "gate_denied");
    }
    app.req(Method::GET, "/v1/meta")
        .peer(Some("100.100.77.77"))
        .send()
        .await
        .assert_error(403, "gate_denied");
}

#[tokio::test]
async fn gate_runs_before_routing_and_static() {
    let app = TestApp::new().await;
    for path in [
        "/",
        "/assets/x.js",
        "/no/such/path",
        "/v1/nope",
        "/.well-known/apple-app-site-association",
    ] {
        app.req(Method::GET, path)
            .from(&MAC)
            .send()
            .await
            .assert_error(403, "gate_denied");
    }
    app.req(Method::GET, "/no/such/path")
        .send()
        .await
        .assert_error(404, "not_found");
    app.req(Method::DELETE, "/v1/meta")
        .send()
        .await
        .assert_error(405, "method_not_allowed");
}

#[tokio::test]
async fn shim_failures() {
    let app = TestApp::new().await;
    app.whois.set_error(PHONE.addr(), WhoisError::Unavailable);
    app.req(Method::GET, "/v1/meta")
        .send()
        .await
        .assert_error(503, "unavailable");
    app.whois.set_error(PHONE.addr(), WhoisError::Timeout);
    app.req(Method::GET, "/v1/meta")
        .send()
        .await
        .assert_error(403, "gate_denied");
    app.whois.set_error(PHONE.addr(), WhoisError::Protocol);
    app.req(Method::GET, "/v1/meta")
        .send()
        .await
        .assert_error(403, "gate_denied");
    app.whois.remove(PHONE.addr());
    app.req(Method::GET, "/v1/meta")
        .send()
        .await
        .assert_error(403, "gate_denied");
}

#[tokio::test]
async fn clients_list_missing_denies_all_and_reload_applies() {
    let app = TestApp::new().await;
    app.state.gate.set_clients(None);
    app.req(Method::GET, "/v1/meta")
        .send()
        .await
        .assert_error(403, "gate_denied");
    app.state.gate.set_clients(Some(ClientsList::from_pairs([(
        LAPTOP.stable_id,
        "laptop",
    )])));
    app.req(Method::GET, "/v1/meta")
        .send()
        .await
        .assert_error(403, "gate_denied");
    app.req(Method::GET, "/v1/meta")
        .from(&LAPTOP)
        .send()
        .await
        .assert_status(200);
}

#[tokio::test]
async fn whois_cache_positive_only_10s() {
    let app = TestApp::new().await;
    let before = app.whois.calls();
    app.req(Method::GET, "/v1/meta")
        .send()
        .await
        .assert_status(200);
    app.req(Method::GET, "/v1/meta")
        .send()
        .await
        .assert_status(200);
    assert_eq!(app.whois.calls() - before, 1);
    app.advance(10_000);
    app.req(Method::GET, "/v1/meta")
        .send()
        .await
        .assert_status(200);
    assert_eq!(app.whois.calls() - before, 2);
    // A node removed from the netmap stops working once the cache entry is older than 10 s.
    app.whois.remove(PHONE.addr());
    app.req(Method::GET, "/v1/meta")
        .send()
        .await
        .assert_status(200);
    app.advance(10_000);
    app.req(Method::GET, "/v1/meta")
        .send()
        .await
        .assert_error(403, "gate_denied");
    // No negative cache: it works again at once.
    app.whois.set(PHONE.addr(), PHONE.reply());
    app.req(Method::GET, "/v1/meta")
        .send()
        .await
        .assert_status(200);
}

fn denials(app: &TestApp) -> Vec<(Option<String>, String)> {
    app.db(|c| {
        let mut st = c.prepare(
            "SELECT node_name, detail FROM audit_log WHERE event = 'gate_denied' ORDER BY id",
        )?;
        let v = st
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(v)
    })
}

#[tokio::test]
async fn denials_are_audited_aggregated() {
    let app = TestApp::new().await;
    for _ in 0..3 {
        app.req(Method::GET, "/v1/meta")
            .from(&MAC)
            .send()
            .await
            .assert_error(403, "gate_denied");
    }
    app.req(Method::GET, "/v1/meta")
        .from(&COWORKER)
        .send()
        .await
        .assert_error(403, "gate_denied");
    let rows = denials(&app);
    assert_eq!(rows.len(), 2, "{rows:?}");
    // The owner's unlisted node is named; another login is not.
    assert_eq!(rows[0].0.as_deref(), Some("mac-mini"));
    assert!(rows[0].1.contains("not_listed"));
    assert_eq!(rows[1].0, None);
    app.advance(10 * 60 * 1000);
    app.req(Method::GET, "/v1/meta")
        .from(&MAC)
        .send()
        .await
        .assert_error(403, "gate_denied");
    assert_eq!(denials(&app).len(), 3);
    assert_eq!(app.db(pvault_server::db::audit::verify_chain), None);
}

#[tokio::test]
async fn versioning() {
    let app = TestApp::with_config(|c| {
        c.min_client.insert("linux".into(), "2.0.0".into());
    })
    .await;
    // /v1/meta: never 426, header optional, reports min_client.
    let r = app.req(Method::GET, "/v1/meta").send().await;
    r.assert_status(200);
    assert_eq!(r.json()["min_client"]["linux"], "2.0.0");
    // Any other /v1/ path: header required, minimum enforced.
    app.req(Method::GET, "/v1/sync")
        .client(None)
        .send()
        .await
        .assert_error(400, "bad_request");
    app.req(Method::GET, "/v1/sync")
        .client(Some("linux"))
        .send()
        .await
        .assert_error(400, "bad_request");
    app.req(Method::GET, "/v1/sync")
        .client(Some("plan9/9.0.0"))
        .send()
        .await
        .assert_error(400, "bad_request");
    let r = app
        .req(Method::GET, "/v1/sync")
        .client(Some("linux/1.9.9"))
        .send()
        .await;
    r.assert_error(426, "client_too_old");
    assert_eq!(r.json()["error"]["details"]["min_client"], "2.0.0");
    // Another platform has no minimum: passes versioning (then 404, nothing mounted at this path).
    app.req(Method::GET, "/v1/no-such")
        .client(Some("ios/0.0.1"))
        .send()
        .await
        .assert_error(404, "not_found");
    // Static paths aren't versioned.
    app.req(Method::GET, "/no-such")
        .client(None)
        .send()
        .await
        .assert_error(404, "not_found");
}

#[tokio::test]
async fn csrf_on_every_non_get() {
    let app = TestApp::new().await;
    for m in [Method::POST, Method::PUT, Method::PATCH, Method::DELETE] {
        app.req(m, "/v1/meta")
            .no_csrf()
            .send()
            .await
            .assert_error(403, "csrf");
    }
    app.req(Method::POST, "/v1/meta")
        .header("pvault-csrf", "0")
        .no_csrf()
        .send()
        .await
        .assert_error(403, "csrf");
    app.req(Method::GET, "/v1/meta")
        .no_csrf()
        .send()
        .await
        .assert_status(200);
    // With the header, the request reaches routing.
    app.req(Method::POST, "/v1/meta")
        .send()
        .await
        .assert_error(405, "method_not_allowed");
}

#[tokio::test]
async fn health_router_is_separate() {
    let app = TestApp::new().await;
    app.health_req("/healthz").send().await.assert_status(200);
    let r = app.health_req("/readyz").send().await;
    r.assert_status(200);
    // The API router is never mounted on health.sock (api.md §1.1 deploy test).
    app.health_req("/v1/meta")
        .send()
        .await
        .assert_error(404, "not_found");
    // /readyz fails with "shim" when the shim can't confirm the server's own IP as self.
    app.whois
        .set_error(SELF_NODE.addr(), WhoisError::Unavailable);
    let r = app.health_req("/readyz").send().await;
    r.assert_status(503);
    assert_eq!(r.json()["failing"], json!(["shim"]));
    app.whois.set(SELF_NODE.addr(), PHONE.reply());
    assert_eq!(
        app.health_req("/readyz").send().await.json()["failing"],
        json!(["shim"])
    );
}

#[tokio::test]
async fn readyz_reports_disk() {
    let app = TestApp::with_config(|c| c.server.min_free_bytes = u64::MAX).await;
    let r = app.health_req("/readyz").send().await;
    r.assert_status(503);
    assert_eq!(r.json()["failing"], json!(["disk"]));
}
