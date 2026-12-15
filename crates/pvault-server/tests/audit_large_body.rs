//! Audit run 1, C4: a session that may not call a large-body route (a web viewer, an extension)
//! gets nothing of its body buffered before the refusal, and large bodies share a server-wide
//! budget (429 when it is used up) so concurrent ones can't exhaust the container's memory.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::body::{Body, Bytes};
use common::*;
use http::Method;
use http_body_util::{BodyExt, Full};
use pvault_server::db::sessions::SessionKind;
use pvault_server::http::ratelimit::ThrottleKind;
use pvault_server::http::role::Platform;
use pvault_server::state::BODY_BUDGET_MIB;

const N: usize = 4 << 20; // 4 MiB, above the 1 MiB default limit

/// Sends `N` bytes to `path` with `s`; the status, error code and the body bytes the server read.
async fn probe(
    app: &TestApp,
    path: &str,
    s: &TestSession,
    length: bool,
) -> (u16, Option<String>, usize) {
    probe_with(app, Method::POST, path, s, length).await
}

async fn probe_with(
    app: &TestApp,
    method: Method,
    path: &str,
    s: &TestSession,
    length: bool,
) -> (u16, Option<String>, usize) {
    probe_keyed(app, method, path, s, length, true).await
}

/// [`probe_with`], with or without an `Idempotency-Key`.
async fn probe_keyed(
    app: &TestApp,
    method: Method,
    path: &str,
    s: &TestSession,
    length: bool,
    idem: bool,
) -> (u16, Option<String>, usize) {
    let mut r = app
        .req(method, path)
        .header("content-type", "application/json")
        .session(s);
    if idem {
        r = r.idem(&idem_key());
    }
    if length {
        r = r.header("content-length", &N.to_string());
    }
    let (parts, _) = r.build().into_parts();
    let counter = Arc::new(AtomicUsize::new(0));
    let c = counter.clone();
    let body = Full::new(Bytes::from(vec![b'x'; N])).map_frame(move |f| {
        if let Some(d) = f.data_ref() {
            c.fetch_add(d.len(), Ordering::SeqCst);
        }
        f
    });
    let resp = app
        .send_raw(http::Request::from_parts(parts, Body::new(body)))
        .await;
    (
        resp.status.as_u16(),
        resp.code(),
        counter.load(Ordering::SeqCst),
    )
}

#[tokio::test]
async fn audit_c4_role_checked_before_the_body_is_read() {
    let app = TestApp::new().await;
    let (acct, _dev, _native) = app.seed_account_with_device("alex");
    let web_dev = TestDevice::new(Platform::Web);
    app.seed_device(&acct, &web_dev);
    let web = app.login(&acct, &web_dev, SessionKind::Web, &PHONE);
    let ext_dev = TestDevice::new(Platform::Extension);
    app.seed_device(&acct, &ext_dev);
    let ext = app.login(&acct, &ext_dev, SessionKind::Mp, &PHONE);

    for (path, s, label) in [
        ("/v1/account/rotate-keys", &web, "web → rotate-keys"),
        ("/v1/account/rotate-keys", &ext, "extension → rotate-keys"),
        ("/v1/account/commit", &web, "web → account commit"),
        ("/v1/account/commit", &ext, "extension → account commit"),
    ] {
        let (status, code, read) = probe(&app, path, s, false).await;
        assert_eq!(status, 403, "{label}");
        assert_eq!(code.as_deref(), Some("native_app_required"), "{label}");
        assert_eq!(read, 0, "{label}: no body bytes read before the role check");
    }
}

#[tokio::test]
async fn audit_c4_large_bodies_share_a_budget() {
    let app = TestApp::new().await;
    let (_acct, _dev, native) = app.seed_account_with_device("alex");
    // Everything but 2 MiB of the budget is taken by bodies in flight.
    let held = app
        .state
        .body_budget
        .clone()
        .try_acquire_many_owned(u32::try_from(BODY_BUDGET_MIB - 2).unwrap())
        .unwrap();
    let (status, code, read) = probe(&app, "/v1/account/rotate-keys", &native, true).await;
    assert_eq!(status, 429);
    assert_eq!(code.as_deref(), Some("rate_limited"));
    assert_eq!(read, 0, "refused before the body is read");
    // Without a Content-Length it counts as the route's whole limit.
    let (status, _, read) = probe(&app, "/v1/account/commit", &native, false).await;
    assert_eq!((status, read), (429, 0));
    drop(held);
    // With the budget free, the native session's body is read (and then refused for its content:
    // no device-op headers here).
    let (status, _, read) = probe(&app, "/v1/account/rotate-keys", &native, true).await;
    assert_ne!(status, 429);
    assert_eq!(read, N);
    assert_eq!(
        app.state.body_budget.available_permits(),
        BODY_BUDGET_MIB,
        "released"
    );
}

/// Review of the C4 fix: an attachment part (8 MiB) sent with an idempotency key by a session that
/// may not upload gets nothing buffered before the 403.
#[tokio::test]
async fn audit_c4_attachment_part_role_checked_first() {
    let app = TestApp::new().await;
    let (acct, _dev, _native) = app.seed_account_with_device("alex");
    let web_dev = TestDevice::new(Platform::Web);
    app.seed_device(&acct, &web_dev);
    let web = app.login(&acct, &web_dev, SessionKind::Web, &PHONE);
    let (status, code, read) = probe_with(
        &app,
        Method::PUT,
        "/v1/attachments/AAAAAAAAAAAAAAAAAAAAAA/parts/0",
        &web,
        false,
    )
    .await;
    assert_eq!(status, 403);
    assert_eq!(code.as_deref(), Some("native_app_required"));
    assert_eq!(read, 0);
}

/// The same for a paste part (8 MiB, `optional_checked`): a session that may not use pastes gets its
/// 403, one that isn't valid its 401 and a throttled one its 429, with nothing of the body buffered.
#[tokio::test]
async fn audit_c4_paste_part_session_checked_first() {
    const PART: &str = "/v1/pastes/AAAAAAAAAAAAAAAAAAAAAA/parts/0";
    let app = TestApp::new().await;
    let (acct, dev, native) = app.seed_account_with_device("alex");

    // A recovery session (claimed recovery, its device not yet enrolled).
    let rdev = TestDevice::new(Platform::Linux);
    let (a, d, pk, now) = (acct.account_id, rdev.device_id, rdev.sign_pk, app.now());
    app.db(move |c| {
        c.execute(
            "INSERT INTO recoveries (recovery_id, account_id, state, started_at, not_before,
                 claim_until, recovery_gen, device_id, device_name, platform, sign_alg, sign_pk,
                 started_node, started_node_name, claimed_at)
             VALUES (?1, ?2, 'claimed', ?3, ?3, ?3 + 1, 1, ?4, 'new laptop', 'linux', 1, ?5,
                 'nPHONE1CNTRL', 'iphone', ?3)",
            rusqlite::params![
                &[3u8; 16][..],
                &a.as_bytes()[..],
                now,
                &d.as_bytes()[..],
                &pk[..]
            ],
        )?;
        Ok(())
    });
    let rs = app.login(&acct, &rdev, SessionKind::Recovery, &PHONE);
    let (status, code, read) = probe_with(&app, Method::PUT, PART, &rs, false).await;
    assert_eq!((status, code.as_deref(), read), (403, Some("forbidden"), 0));

    // An ended session.
    let ended = app.login(&acct, &dev, SessionKind::Mp, &PHONE);
    let sid = ended.session_id;
    app.db(move |c| {
        c.execute(
            "UPDATE sessions SET ended_at = ?2, end_reason = 'logout' WHERE session_id = ?1",
            rusqlite::params![&sid.as_bytes()[..], now],
        )?;
        Ok(())
    });
    let (status, code, read) = probe_with(&app, Method::PUT, PART, &ended, false).await;
    assert_eq!(
        (status, code.as_deref(), read),
        (401, Some("session_ended"), 0)
    );

    // A throttled session (its per-session request budget used up): 429 before the body. This is
    // the check the plain `optional` extractor left to the handler, after buffering the part.
    let busy = app.login(&acct, &dev, SessionKind::Mp, &PHONE);
    app.state
        .throttle
        .consume(
            ThrottleKind::SessionRequests,
            &busy.session_id.to_b64url(),
            ThrottleKind::SessionRequests.policy().0,
            app.now(),
        )
        .unwrap();
    let (status, code, read) = probe_with(&app, Method::PUT, PART, &busy, false).await;
    assert_eq!(
        (status, code.as_deref(), read),
        (429, Some("rate_limited"), 0)
    );

    // needs_security_keys: the account's own native session, refused.
    app.db(move |c| {
        c.execute(
            "UPDATE accounts SET state = 'needs_security_keys' WHERE account_id = ?1",
            [&a.as_bytes()[..]],
        )?;
        Ok(())
    });
    let (status, code, read) = probe_with(&app, Method::PUT, PART, &native, false).await;
    assert_eq!((status, code.as_deref(), read), (403, Some("forbidden"), 0));
}

/// Audit run 2, D105 (i): the body budget doesn't depend on the `Idempotency-Key`. With the budget
/// used up, a paste part and an attachment part sent **without** a key are refused with 429 before
/// a byte of the body is read (before the fix the handler buffered them outside the budget); the
/// cheap checks run first without a key too.
#[tokio::test]
async fn audit2_part_without_idempotency_key_counts_against_the_budget() {
    const PASTE_PART: &str = "/v1/pastes/AAAAAAAAAAAAAAAAAAAAAA/parts/0";
    const ATT_PART: &str = "/v1/attachments/AAAAAAAAAAAAAAAAAAAAAA/parts/0";
    let app = TestApp::new().await;
    let (acct, _dev, native) = app.seed_account_with_device("alex");
    let web_dev = TestDevice::new(Platform::Web);
    app.seed_device(&acct, &web_dev);
    let web = app.login(&acct, &web_dev, SessionKind::Web, &PHONE);

    let held = app
        .state
        .body_budget
        .clone()
        .try_acquire_many_owned(u32::try_from(BODY_BUDGET_MIB - 2).unwrap())
        .unwrap();
    for (path, s, length, label) in [
        (PASTE_PART, &native, true, "native paste part"),
        (PASTE_PART, &native, false, "native paste part, no length"),
        (PASTE_PART, &web, true, "web viewer paste part"),
        (ATT_PART, &native, true, "native attachment part"),
        (
            ATT_PART,
            &native,
            false,
            "native attachment part, no length",
        ),
    ] {
        let (status, code, read) = probe_keyed(&app, Method::PUT, path, s, length, false).await;
        assert_eq!(
            (status, code.as_deref(), read),
            (429, Some("rate_limited"), 0),
            "{label}"
        );
    }
    // The role check still comes first, also without a key.
    let (status, code, read) = probe_keyed(&app, Method::PUT, ATT_PART, &web, true, false).await;
    assert_eq!(
        (status, code.as_deref(), read),
        (403, Some("native_app_required"), 0)
    );
    drop(held);
    // With the budget free the request reaches the handler (which refuses the unknown object) and
    // the permits are given back.
    for path in [PASTE_PART, ATT_PART] {
        let (status, _, _) = probe_keyed(&app, Method::PUT, path, &native, true, false).await;
        assert_ne!(status, 429, "{path}");
    }
    assert_eq!(
        app.state.body_budget.available_permits(),
        BODY_BUDGET_MIB,
        "released"
    );
}
