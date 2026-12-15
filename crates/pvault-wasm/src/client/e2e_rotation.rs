//! The rotation queue and vault health in the standalone extension (Phase 6, docs/PHASE6-IPC.md
//! §2, §4, §5), natively against the real server in-process and a fake HIBP upstream (never the
//! real API): the paced full check and its back-off, the health and queue views, the rotation of
//! one item from start to `rotated` (generate only after the server acknowledged the candidate, the
//! fill checks of `fillValues`), "unconfirmed" after a new unlock, and generate failing closed.

use std::collections::BTreeMap;
use std::sync::Mutex;

use axum::Router;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use pvault_core::health::PasswordHash;
use pvault_core::model::{RotationReason, RotationState};

use super::*;

/// `session/rotation.rs`: the 502 back-off and the re-check interval.
const HIBP_BACKOFF_UPSTREAM_MS: u64 = 5 * 60 * 1_000;
const HIBP_RECHECK_MS: u64 = 24 * 60 * 60 * 1_000;

/// The fake upstream: prefix → `[(suffix, count)]` to answer, and a switch that fails every range.
#[derive(Default)]
struct Upstream {
    known: Mutex<BTreeMap<String, Vec<(String, u64)>>>,
    fail: Mutex<bool>,
    hits: Mutex<usize>,
}

async fn range(State(u): State<Arc<Upstream>>, Path(prefix): Path<String>) -> (StatusCode, String) {
    *u.hits.lock().unwrap() += 1;
    if *u.fail.lock().unwrap() {
        return (StatusCode::INTERNAL_SERVER_ERROR, "boom".into());
    }
    let mut body = String::new();
    for (s, c) in u.known.lock().unwrap().get(&prefix).into_iter().flatten() {
        body.push_str(&format!("{s}:{c}\r\n"));
    }
    body.push_str("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0");
    (StatusCode::OK, body)
}

async fn app_with_upstream() -> (Arc<TestApp>, Arc<Upstream>) {
    let u = Arc::new(Upstream::default());
    let router = Router::new()
        .route("/range/{prefix}", axum::routing::get(range))
        .with_state(u.clone());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, router).await.unwrap() });
    wa::trusted_ca();
    let app = TestApp::with_config(move |c| {
        c.webauthn.extension_origin = Some(wa::EXT.into());
        c.outbound.hibp_range_base = format!("http://{addr}/range/");
    })
    .await;
    (Arc::new(app), u)
}

fn breach(u: &Upstream, password: &str, count: u64) {
    let h = PasswordHash::of(&secret(password));
    u.known
        .lock()
        .unwrap()
        .entry(h.prefix().as_str().to_owned())
        .or_default()
        .push((h.suffix().to_owned(), count));
}

/// A login for `url` with `password`, written by the laptop.
async fn add_login(
    laptop: &mut Client<InProc, SoftwareSigner>,
    v: VaultId,
    title: &str,
    url: &str,
    password: &str,
) -> ItemId {
    let now = (laptop.config().clock)();
    let mut lo = LoginOverview {
        urls: vec![UrlEntry::web(url)],
        username: Some("synthetic-user".into()),
        ..LoginOverview::default()
    };
    let mut ld = LoginDetails::default();
    ld.set_password(
        &mut lo,
        Some(secret(password)),
        now,
        HistoryReason::Edited,
        None,
    );
    let ov = Overview::new(CommonOverview::new(title, now), OverviewBody::Login(lo));
    let det = Details::new(CommonDetails::default(), DetailsBody::Login(ld));
    let e = ItemEdit::new_item(v, &ov, &det).unwrap();
    let id = e.item_id;
    laptop.commit(v, vec![e], vec![]).await.unwrap();
    id
}

async fn enrol(app: &Arc<TestApp>, keys: &mut [Key]) -> Session<InProc> {
    let e = Enrolling::begin(
        InProc {
            app: app.clone(),
            node: LAPTOP,
        },
        config(app, "extension"),
        "owner",
        secret(MP),
        "Edge",
        None,
        ext_signer(),
    )
    .await
    .unwrap();
    let cer = json(&e.ceremony_json());
    let cred = keys[0].assert(&cer["options"], &Knobs::ok(wa::EXT));
    e.finish(&cred.to_string()).await.unwrap()
}

/// The candidate the laptop sees on `item` after a sync (test only: the extension never reads it).
async fn laptop_candidate(
    laptop: &mut Client<InProc, SoftwareSigner>,
    v: VaultId,
    item: ItemId,
) -> Option<String> {
    laptop.sync().await.unwrap();
    match laptop.item(&v, &item).unwrap().1.body {
        DetailsBody::Login(l) => l
            .rotation_secret
            .and_then(|r| r.candidate)
            .map(|c| c.password.expose_secret().to_owned()),
        _ => None,
    }
}

fn entry<'a>(q: &'a Value, list: &str, item: &str) -> Option<&'a Value> {
    q[list].as_array()?.iter().find(|e| e["item_id"] == item)
}

#[tokio::test]
async fn rotation_and_health_end_to_end() {
    let (app, up) = app_with_upstream().await;
    let (mut laptop, v, item, mut keys) = signup(&app).await;
    let is = item.to_b64url();
    // A login reusing the first one's password, a breached one, both queued by hand like `item`.
    let reused = add_login(
        &mut laptop,
        v,
        "Reused",
        "https://reuse.example.test/",
        "synthetic-pw-1",
    )
    .await;
    let breached = add_login(
        &mut laptop,
        v,
        "Breached",
        "https://breached.example.test/",
        "synthetic-breached-9",
    )
    .await;
    breach(&up, "synthetic-breached-9", 42);
    for i in [item, breached] {
        laptop
            .rotation_flag(v, i, RotationReason::Manual)
            .await
            .unwrap();
    }
    let mut s = enrol(&app, &mut keys).await;

    // --- HIBP full check, paced (§2) -------------------------------------------------------------
    let h = json(&s.health_report(None).unwrap());
    assert_eq!(h["vault_id"], v.to_b64url(), "the only owned vault");
    assert_eq!(h["check"]["state"], "idle");
    assert!(h["checked_at"].is_null());
    assert_eq!(h["counts"]["breach_unchecked"], 3);

    // A failing upstream: retryable (502), the check backs off 5 min and keeps its place.
    *up.fail.lock().unwrap() = true;
    let st = json(&s.hibp_check_step().await.unwrap());
    assert_eq!(st["next_after_ms"], HIBP_BACKOFF_UPSTREAM_MS);
    assert_eq!(
        (st["done"].as_u64(), st["total"].as_u64()),
        (Some(0), Some(3))
    );
    assert_eq!(
        json(&s.health_report(None).unwrap())["check"],
        serde_json::json!({"state": "running", "done": 0, "total": 3})
    );
    let hits = *up.hits.lock().unwrap();
    // Too early: nothing is sent.
    let st = json(&s.hibp_check_step().await.unwrap());
    assert!(st["next_after_ms"].as_u64().unwrap() <= HIBP_BACKOFF_UPSTREAM_MS);
    assert_eq!(
        *up.hits.lock().unwrap(),
        hits,
        "no request before the back-off ends"
    );
    *up.fail.lock().unwrap() = false;
    // Wait out the back-off, keeping the 5-minute session token fresh.
    app.advance(240_000);
    s.ensure_fresh().await.unwrap();
    app.advance(61_000);
    // 3 logins = 12 prefixes = one padded batch of 16: one step finishes the check.
    let st = json(&s.hibp_check_step().await.unwrap());
    assert_eq!(
        (st["done"].as_u64(), st["total"].as_u64()),
        (Some(3), Some(3))
    );
    assert_eq!(st["next_after_ms"], HIBP_RECHECK_MS);
    let hits = *up.hits.lock().unwrap();
    let st = json(&s.hibp_check_step().await.unwrap());
    assert_eq!(
        *up.hits.lock().unwrap(),
        hits,
        "idle until the 24 h re-check"
    );
    assert!(st["next_after_ms"].as_u64().unwrap() <= HIBP_RECHECK_MS);

    // --- health (§6.4) ---------------------------------------------------------------------------
    let text = s.health_report(None).unwrap();
    assert!(!text.contains("synthetic-pw") && !text.contains("synthetic-breached"));
    let h = json(&text);
    assert_eq!(h["check"]["state"], "idle");
    assert!(h["checked_at"].is_u64());
    assert_eq!(h["counts"]["breached"], 1);
    assert_eq!(h["counts"]["reused"], 2);
    assert_eq!(h["counts"]["breach_unchecked"], 0);
    let b = h["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["item_id"] == breached.to_b64url())
        .unwrap();
    assert_eq!(b["breach_count"], 42);
    assert_eq!(b["in_queue"], true);
    assert_eq!(b["title"], "Breached");
    assert!(b["revision"].as_u64().unwrap() >= 1);
    let r = h["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["item_id"] == reused.to_b64url())
        .unwrap();
    assert!(r["findings"].as_array().unwrap().contains(&"reused".into()));
    assert_eq!(r["in_queue"], false);

    // --- queue (§6.1) ----------------------------------------------------------------------------
    let q = json(&s.rotation_queue(0, None).unwrap());
    assert_eq!(q["ready"].as_array().unwrap().len(), 2);
    assert_eq!(
        q["ready"][0]["item_id"],
        breached.to_b64url(),
        "breached first"
    );
    assert_eq!(q["health_checked_at"], h["checked_at"]);
    let e = entry(&q, "ready", &is).unwrap();
    assert_eq!(e["state"], "pending");
    assert_eq!(e["availability"]["kind"], "ready");
    assert_eq!(e["reuse_group_size"], 2, "from the health report");
    assert_eq!(q["progress"]["total"], 2);
    assert_eq!(
        s.rotation_queue(0, Some(VaultId::from_bytes([7; 16])))
            .err(),
        Some("unknown_vault")
    );

    // --- one rotation ----------------------------------------------------------------------------
    let page = "https://example.test/account/password";
    assert_eq!(s.rotation_current(page, None).unwrap(), "null", "pending");
    let m = json(&s.match_web(page, None).unwrap());
    assert_eq!(
        m["matches"][0]["rotation"],
        serde_json::json!({"in_progress": false, "unconfirmed": false})
    );
    assert_eq!(
        s.rotation_generate(v, item, page, None, None).await.err(),
        Some("wrong_rotation_state"),
        "not started"
    );
    let st = json(&s.rotation_start(v, item).await.unwrap());
    assert!(st["attempt_id"].is_string() && st["revision"].as_u64().unwrap() > 1);
    let cur = json(&s.rotation_current(page, None).unwrap());
    assert_eq!(cur["item_id"], is);
    assert_eq!(cur["state"], "in_progress");
    assert_eq!(cur["sub_step"], "locating");
    assert_eq!(cur["unconfirmed"], false);
    assert!(cur["plan"]["steps"].as_array().unwrap().len() >= 2);
    assert_eq!(
        s.rotation_current("https://evil.test/", None).unwrap(),
        "null"
    );
    s.rotation_record_discovery(v, item, "well_known", Some(1234))
        .await
        .unwrap();
    assert_eq!(
        s.rotation_record_discovery(v, item, "magic", None)
            .await
            .err(),
        Some("unknown_value")
    );
    s.rotation_set_sub_step(v, item, "signing_in")
        .await
        .unwrap();
    assert_eq!(
        s.rotation_set_sub_step(v, item, "submitted").await.err(),
        Some("bad_sub_step")
    );
    // No fill before a candidate.
    assert_eq!(
        s.rotation_fill_values(v, item, page, None).err(),
        Some("no_candidate")
    );

    // Generate: only on a page the item matches by its own rules (M2), not in a foreign frame.
    let hints = r#"{"min_length": 20, "max_length": 20}"#;
    assert_eq!(
        s.rotation_generate(v, item, "https://evil.test/", None, Some(hints))
            .await
            .err(),
        Some("no_match")
    );
    assert_eq!(
        s.rotation_generate(v, item, page, Some("https://shop.test/"), Some(hints))
            .await
            .err(),
        Some("copy_only")
    );
    assert_eq!(
        s.rotation_generate(v, item, page, None, Some("{"))
            .await
            .err(),
        Some("bad_page_hints")
    );
    let text = s
        .rotation_generate(v, item, page, None, Some(hints))
        .await
        .unwrap();
    let g = json(&text);
    assert_eq!(g["length"], 20);
    assert_eq!(g["policy_source"], "page");
    assert_eq!(g["page_rules_ignored"], false);
    // Acknowledged: the laptop sees exactly this candidate at the returned revision; the result
    // never carries it.
    let cand = laptop_candidate(&mut laptop, v, item).await.unwrap();
    assert_eq!(cand.len(), 20);
    assert!(!text.contains(&cand), "never the password");
    let rev = laptop.vault(&v).unwrap().records[&item].revision;
    assert_eq!(g["revision"], rev);
    assert_eq!(
        s.rotation_generate(v, item, page, None, None).await.err(),
        Some("wrong_rotation_state"),
        "one candidate per attempt"
    );

    // Fill: the same checks as fillValues.
    assert_eq!(
        s.rotation_fill_values(v, item, "https://evil.test/", None)
            .err(),
        Some("no_match")
    );
    assert_eq!(
        s.rotation_fill_values(v, item, "http://example.test/", None)
            .err(),
        Some("no_match"),
        "D39"
    );
    assert_eq!(
        s.rotation_fill_values(v, item, page, Some("https://shop.test/"))
            .err(),
        Some("copy_only"),
        "D49"
    );
    let f = json(&s.rotation_fill_values(v, item, page, None).unwrap());
    assert_eq!(f["username"], "alex");
    assert_eq!(f["current"], "synthetic-pw-1");
    assert_eq!(f["candidate"], cand.as_str());
    let f = json(
        &s.fill_values_which(v, item, page, None, false, Some("candidate"))
            .unwrap(),
    );
    assert_eq!(f["password"], cand.as_str());
    let f = json(
        &s.fill_values_which(v, item, page, None, false, None)
            .unwrap(),
    );
    assert_eq!(f["password"], "synthetic-pw-1");
    assert_eq!(
        s.fill_values_which(v, item, page, None, false, Some("next"))
            .err(),
        Some("bad_which")
    );
    assert_eq!(
        s.fill_values_which(
            v,
            breached,
            "https://breached.example.test/",
            None,
            false,
            Some("candidate")
        )
        .err(),
        Some("no_candidate")
    );
    // Ours, at candidate_saved: in progress, not "unconfirmed" here (§4).
    let m = json(&s.match_web(page, None).unwrap());
    assert_eq!(
        m["matches"][0]["rotation"],
        serde_json::json!({"in_progress": true, "unconfirmed": false})
    );
    let q = json(&s.rotation_queue(0, None).unwrap());
    assert_eq!(entry(&q, "ready", &is).unwrap()["unconfirmed"], false);
    assert_eq!(entry(&q, "ready", &is).unwrap()["has_candidate"], true);

    // A new unlock (the old session's RAM is gone): the same item is now unconfirmed.
    let state = decode_state(&s.device_state()).unwrap();
    s.lock().await;
    let mut s = Session::unlock(
        InProc {
            app: app.clone(),
            node: LAPTOP,
        },
        config(&app, "extension"),
        state,
        ext_signer(),
        secret(MP),
    )
    .await
    .unwrap();
    let cur = json(&s.rotation_current(page, None).unwrap());
    assert_eq!(cur["unconfirmed"], true, "not started in this session");
    assert_eq!(cur["sub_step"], "candidate_saved");
    let q = json(&s.rotation_queue(0, None).unwrap());
    assert_eq!(q["unconfirmed"], serde_json::json!([is]));
    let h = json(&s.health_report(None).unwrap());
    assert!(
        h["checked_at"].is_null(),
        "HIBP results were dropped with the old session"
    );

    s.rotation_submitted(v, item).await.unwrap();
    assert_eq!(
        s.rotation_outcome(v, item, "abandon", None, None, None)
            .await
            .err(),
        Some("unresolved_candidate")
    );
    assert_eq!(
        s.rotation_outcome(v, item, "skip", None, None, None)
            .await
            .err(),
        Some("bad_snooze")
    );
    assert_eq!(
        s.rotation_outcome(v, item, "done", None, None, None)
            .await
            .err(),
        Some("bad_outcome")
    );
    s.rotation_outcome(v, item, "rotated", None, None, None)
        .await
        .unwrap();
    laptop.sync().await.unwrap();
    let (ov, det) = laptop.item(&v, &item).unwrap();
    match (&ov.body, &det.body) {
        (OverviewBody::Login(lo), DetailsBody::Login(ld)) => {
            assert_eq!(lo.rotation.as_ref().unwrap().state, RotationState::Rotated);
            assert_eq!(ld.password.as_ref().unwrap().expose_secret(), cand);
        }
        _ => panic!("login"),
    }

    // Learn URL: stored, the UI is told when its host isn't the item's (it never widens fills).
    let l = json(
        &s.rotation_learn_url(v, item, "https://example.test/settings/security")
            .await
            .unwrap(),
    );
    assert_eq!(l["other_host"], false);
    let l = json(
        &s.rotation_learn_url(v, item, "https://accounts.other.test/pw")
            .await
            .unwrap(),
    );
    assert_eq!(l["other_host"], true);
    assert_eq!(
        s.fill_values(v, item, "https://accounts.other.test/pw", None, false)
            .err(),
        Some("no_match"),
        "a learned URL never authorises a fill"
    );
    assert_eq!(
        s.rotation_learn_url(v, item, "http://example.test/pw")
            .await
            .err(),
        Some("bad_change_url")
    );

    // --- generate fails closed when HIBP can't answer -------------------------------------------
    s.rotation_start(v, breached).await.unwrap();
    *up.fail.lock().unwrap() = true;
    let bpage = "https://breached.example.test/pw";
    assert_eq!(
        s.rotation_generate(v, breached, bpage, None, None)
            .await
            .err(),
        Some("upstream_unavailable")
    );
    assert_eq!(
        laptop_candidate(&mut laptop, v, breached).await,
        None,
        "nothing saved"
    );
    *up.fail.lock().unwrap() = false;
    let g = json(
        &s.rotation_generate(v, breached, bpage, None, None)
            .await
            .unwrap(),
    );
    assert_eq!(g["policy_source"], "default");
    assert!(laptop_candidate(&mut laptop, v, breached).await.is_some());
    s.rotation_outcome(v, breached, "abandon", None, None, None)
        .await
        .unwrap();
    assert_eq!(laptop_candidate(&mut laptop, v, breached).await, None);
}

/// Review 2: making the candidate the password of a D24 sensitive login (`rotated`, `resolve` with
/// `works: candidate`) needs the item's re-auth grant, as `updatePassword` (M-1); `rotationCurrent`
/// offers only fill matches, not a `copy_only` frame (L-4); `rotationFillValues` never fills a
/// sibling (M-3, parity with the daemon).
#[tokio::test]
async fn sensitive_rotation_needs_the_grant() {
    let (app, _up) = app_with_upstream().await;
    let (mut laptop, v, _item, mut keys) = signup(&app).await;
    let now = (laptop.config().clock)();
    let mut lo = LoginOverview {
        urls: vec![UrlEntry::web("https://bank.example.test/")],
        username: Some("synthetic-user".into()),
        ..LoginOverview::default()
    };
    let mut ld = LoginDetails::default();
    ld.set_password(
        &mut lo,
        Some(secret("synthetic-bank-pw")),
        now,
        HistoryReason::Edited,
        None,
    );
    let mut common = CommonOverview::new("Bank", now);
    common.sensitive = true;
    let ov = Overview::new(common, OverviewBody::Login(lo));
    let det = Details::new(CommonDetails::default(), DetailsBody::Login(ld));
    let e = ItemEdit::new_item(v, &ov, &det).unwrap();
    let bank = e.item_id;
    laptop.commit(v, vec![e], vec![]).await.unwrap();
    laptop
        .rotation_flag(v, bank, RotationReason::Manual)
        .await
        .unwrap();
    let mut s = enrol(&app, &mut keys).await;

    let page = "https://bank.example.test/security";
    s.rotation_start(v, bank).await.unwrap();
    assert_eq!(
        s.rotation_current(page, Some("https://shop.test/"))
            .unwrap(),
        "null",
        "L-4: not in a foreign frame"
    );
    assert_eq!(
        json(&s.rotation_current(page, None).unwrap())["item_id"],
        bank.to_b64url()
    );
    s.rotation_generate(v, bank, page, None, None)
        .await
        .unwrap();
    assert_eq!(
        s.rotation_fill_values(v, bank, "https://www.bank.example.test/", None)
            .err(),
        Some("no_match"),
        "M-3: never a sibling"
    );
    s.rotation_submitted(v, bank).await.unwrap();
    assert_eq!(
        s.rotation_outcome(v, bank, "rotated", None, None, None)
            .await
            .err(),
        Some("reauth_required")
    );
    assert_eq!(
        s.rotation_outcome(v, bank, "resolve", None, None, Some("candidate"))
            .await
            .err(),
        Some("reauth_required")
    );
    assert!(
        laptop_candidate(&mut laptop, v, bank).await.is_some(),
        "still a candidate"
    );
    // A grant for this item lets exactly one password change through.
    s.reauthenticate(v, bank, secret(MP)).unwrap();
    s.rotation_outcome(v, bank, "rotated", None, None, None)
        .await
        .unwrap();
    laptop.sync().await.unwrap();
    let (ov, _) = laptop.item(&v, &bank).unwrap();
    match &ov.body {
        OverviewBody::Login(lo) => {
            assert_eq!(lo.rotation.as_ref().unwrap().state, RotationState::Rotated);
        }
        _ => panic!("login"),
    }
}

/// Q8: a candidate typed by hand in the side panel: the page check (M2), the D24 grant, the HIBP
/// check (a hit is refused with no override), no generator floor (`weak` for the warning), saved
/// and acknowledged; never the password in the result.
#[tokio::test]
async fn typed_candidate_end_to_end() {
    let (app, up) = app_with_upstream().await;
    let (mut laptop, v, item, mut keys) = signup(&app).await;
    laptop
        .rotation_flag(v, item, RotationReason::Manual)
        .await
        .unwrap();
    breach(&up, "synthetic-typed-breached", 7);
    let mut s = enrol(&app, &mut keys).await;
    let page = "https://example.test/account/password";
    let pw = |p: &str| secret(p);
    assert_eq!(
        s.rotation_save_typed(v, item, "https://evil.test/", None, pw("synthetic-typed-1"))
            .await
            .err(),
        Some("no_match")
    );
    assert_eq!(
        s.rotation_save_typed(
            v,
            item,
            page,
            Some("https://shop.test/"),
            pw("synthetic-typed-1")
        )
        .await
        .err(),
        Some("copy_only")
    );
    assert_eq!(
        s.rotation_save_typed(v, item, page, None, pw("synthetic-typed-1"))
            .await
            .err(),
        Some("wrong_rotation_state"),
        "not started"
    );
    s.rotation_start(v, item).await.unwrap();
    assert_eq!(
        s.rotation_save_typed(v, item, page, None, pw(""))
            .await
            .err(),
        Some("empty_password")
    );
    assert_eq!(
        s.rotation_save_typed(v, item, page, None, pw("synthetic-typed-breached"))
            .await
            .err(),
        Some("candidate_breached"),
        "no override"
    );
    *up.fail.lock().unwrap() = true;
    assert!(
        s.rotation_save_typed(v, item, page, None, pw("synthetic-typed-1"))
            .await
            .is_err(),
        "fails closed"
    );
    *up.fail.lock().unwrap() = false;
    assert_eq!(
        laptop_candidate(&mut laptop, v, item).await,
        None,
        "nothing saved"
    );
    let text = s
        .rotation_save_typed(v, item, page, None, pw("synthetic-typed-1"))
        .await
        .unwrap();
    assert!(!text.contains("synthetic-typed-1"), "never the password");
    let t = json(&text);
    assert_eq!(t["policy_source"], "typed");
    assert_eq!(t["length"], "synthetic-typed-1".len());
    assert_eq!(t["weak"], t["entropy_bits"].as_f64().unwrap() < 60.0);
    assert_eq!(
        laptop_candidate(&mut laptop, v, item).await.as_deref(),
        Some("synthetic-typed-1")
    );
    assert_eq!(
        t["revision"],
        laptop.vault(&v).unwrap().records[&item].revision
    );
    let f = json(&s.rotation_fill_values(v, item, page, None).unwrap());
    assert_eq!(f["candidate"], "synthetic-typed-1");
}

/// `rotationSetGeneratorPolicy` (PHASE6-IPC §5): the side panel's presets become the item
/// override (core's path, as the desktop's `SetGeneratorPolicy`), only for an item this session
/// started; maps core refuses are `bad_request`.
#[tokio::test]
async fn set_generator_policy_from_the_panel() {
    let (app, _up) = app_with_upstream().await;
    let (mut laptop, v, item, mut keys) = signup(&app).await;
    laptop
        .rotation_flag(v, item, RotationReason::Manual)
        .await
        .unwrap();
    let mut s = enrol(&app, &mut keys).await;
    let page = "https://example.test/account/password";
    let alnum =
        r#"{"required":["ABCDEFGHIJKLMNOPQRSTUVWXYZ","abcdefghijklmnopqrstuvwxyz","0123456789"]}"#;
    let short = r#"{"max_length":16}"#;

    // Not started at all, then started elsewhere (the laptop): not this session's.
    assert_eq!(
        s.rotation_set_generator_policy(v, item, alnum).await.err(),
        Some("not_started_here")
    );
    laptop.rotation_start(v, item).await.unwrap();
    s.sync().await.unwrap();
    assert_eq!(
        s.rotation_set_generator_policy(v, item, alnum).await.err(),
        Some("not_started_here")
    );
    laptop.sync().await.unwrap();
    laptop.rotation_abandon(v, item).await.unwrap();
    s.sync().await.unwrap();
    s.rotation_start(v, item).await.unwrap();

    for bad in [
        r#""alphanumeric""#,
        r#"{"max_length":8}"#,
        r#"{"required":["é"]}"#,
        r#"{"max_consecutive":0}"#,
        r#"{"max_len":16}"#,
        "[]",
    ] {
        assert_eq!(
            s.rotation_set_generator_policy(v, item, bad).await.err(),
            Some("bad_request"),
            "{bad}"
        );
    }

    // Both presets are accepted; `null` clears; the stored one drives the generator.
    s.rotation_set_generator_policy(v, item, short)
        .await
        .unwrap();
    s.rotation_set_generator_policy(v, item, "null")
        .await
        .unwrap();
    s.rotation_set_generator_policy(v, item, alnum)
        .await
        .unwrap();
    let g = json(
        &s.rotation_generate(v, item, page, None, None)
            .await
            .unwrap(),
    );
    assert_eq!(g["policy_source"], "item_override", "{g}");
    assert_eq!(g["override_status"], "valid", "{g}");
}
