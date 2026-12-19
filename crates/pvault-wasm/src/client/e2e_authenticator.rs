//! The core client's authenticator writes against the real server in-process (Phase AP final
//! review, test gaps): `Client::otp_hotp_next` (write first, code after the commit; a two-device
//! race steps again from the merged counter, api §22) and `Client::commit_migration` when a later
//! commit chunk fails (more than 200 rows; review F8: what was written is reported, the rest isn't).
//! The failure is injected by the transport below (the core has no test hook of its own: a failed
//! chunk is any `commit` error, so failing the request is the same path).

use std::sync::atomic::{AtomicUsize, Ordering};

use pvault_core::client::{Platform, SoftwareSigner};
use pvault_core::import::migration::MigrationTarget;
use pvault_core::otp::migration::encode::{payload, uri};
use pvault_core::otp::{hotp_code, parse_otpauth_uri};

use super::*;

/// RFC 4226's seed (`12345678901234567890`), counter 0.
const HOTP_URI: &str =
    "otpauth://hotp/Bank:alex?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Bank&counter=0";

/// [`InProc`] that fails every vault commit from the `fail_from`-th on (1-based; 0 = never).
#[derive(Clone)]
struct Hooked {
    inner: InProc,
    commits: Arc<AtomicUsize>,
    fail_from: Arc<AtomicUsize>,
}

impl Transport for Hooked {
    fn send(
        &self,
        req: Request,
    ) -> impl Future<Output = Result<Response, TransportError>> + MaybeSend {
        let commit = req.method == Method::Post
            && req.path.starts_with("/v1/vaults/")
            && req.path.ends_with("/commit");
        let fail = commit && {
            let n = self.commits.fetch_add(1, Ordering::SeqCst) + 1;
            let from = self.fail_from.load(Ordering::SeqCst);
            from != 0 && n >= from
        };
        let inner = self.inner.clone();
        async move {
            if fail {
                return Err(TransportError::Timeout);
            }
            inner.send(req).await
        }
    }
}

/// A second Linux device of the account, enrolled with the master password and a key.
async fn enrol_desktop(
    app: &Arc<TestApp>,
    keys: &mut [Key],
) -> (Client<Hooked, SoftwareSigner>, Hooked) {
    let t = Hooked {
        inner: InProc {
            app: app.clone(),
            node: crate::common::PHONE,
        },
        commits: Arc::default(),
        fail_from: Arc::default(),
    };
    let s = Setup::new(
        t.clone(),
        SoftwareSigner::generate(&mut OsRng).unwrap(),
        config(app, "linux"),
        DeviceId::random(&mut OsRng).unwrap(),
        Platform::Linux,
        "Desktop",
    );
    let pre = s.prelogin("owner").await.unwrap();
    let (ak, kek) = derive_auth_key_and_kek(&secret(MP), &pre.params).unwrap();
    let e = s.enrol_begin("owner", &pre.params, ak, kek).await.unwrap();
    let cred = keys[1].assert(&e.ceremony.options, &Knobs::ok(wa::LINUX));
    let mut p = s.enrol_finish(e, &cred).await.unwrap();
    p.sync().await.unwrap();
    (p, t)
}

fn otp_in(d: Details) -> pvault_core::model::Otp {
    let DetailsBody::Login(ld) = d.body else {
        panic!("login")
    };
    ld.otp.expect("otp")
}

#[tokio::test]
async fn hotp_next_writes_first_and_steps_again_after_a_two_device_race() {
    let app = Arc::new(wa::app_with_extension().await);
    let (mut l, v, item, mut keys) = signup(&app).await;
    // The seeded login gets an HOTP `otp` (counter 0).
    let model = parse_otpauth_uri(HOTP_URI).unwrap().to_model();
    let base = l.edit_base(&v, &item).unwrap();
    let (mut ov, mut det) = base.parts().unwrap();
    if let (OverviewBody::Login(lo), DetailsBody::Login(ld)) = (&mut ov.body, &mut det.body) {
        lo.otp_kind = Some(model.kind.clone());
        ld.otp = Some(parse_otpauth_uri(HOTP_URI).unwrap().to_model());
    }
    l.commit(v, vec![ItemEdit::update(base, &ov, &det).unwrap()], vec![])
        .await
        .unwrap();
    let (mut p, _) = enrol_desktop(&app, &mut keys).await;
    assert_eq!(otp_in(p.item(&v, &item).unwrap().1).counter, Some(0));
    let code = |c: u64| hotp_code(&model, c).unwrap().expose_secret().to_owned();
    assert_eq!(
        [code(0), code(1), code(2)],
        ["755224", "287082", "359152"],
        "RFC 4226 vectors"
    );

    // The laptop steps: the code of counter 0, after the commit that stored 1.
    let n = l.otp_hotp_next(v, item, false).await.unwrap();
    assert_eq!((n.counter, n.code.expose_secret()), (0, code(0).as_str()));
    assert_eq!(n.reports.len(), 1, "one write, no race");
    assert_eq!(otp_in(l.item(&v, &item).unwrap().1).counter, Some(1));

    // The desktop hasn't seen it (stale counter 0): its first write races, the merge takes
    // max(1, 1), and it steps again from the merged counter. Counter 0 is never handed out twice.
    assert_eq!(otp_in(p.item(&v, &item).unwrap().1).counter, Some(0));
    let m = p.otp_hotp_next(v, item, false).await.unwrap();
    assert_eq!(m.counter, 1);
    assert_eq!(m.code.expose_secret(), code(1));
    assert_ne!(m.code.expose_secret(), n.code.expose_secret());
    assert!(m.reports.len() >= 2, "stepped again after the race");
    assert_eq!(otp_in(p.item(&v, &item).unwrap().1).counter, Some(2));

    // Both devices agree on the stored counter, and the next step goes on from it.
    l.sync().await.unwrap();
    assert_eq!(otp_in(l.item(&v, &item).unwrap().1).counter, Some(2));
    let n = l.otp_hotp_next(v, item, false).await.unwrap();
    assert_eq!((n.counter, n.code.expose_secret()), (2, code(2).as_str()));

    // Not HOTP: refused, nothing written.
    let other = {
        let now = (l.config().clock)();
        let ov = Overview::new(
            CommonOverview::new("No code", now),
            OverviewBody::Login(LoginOverview::default()),
        );
        let det = Details::new(
            CommonDetails::default(),
            DetailsBody::Login(LoginDetails::default()),
        );
        let e = ItemEdit::new_item(v, &ov, &det).unwrap();
        let id = e.item_id;
        l.commit(v, vec![e], vec![]).await.unwrap();
        id
    };
    let e = l.otp_hotp_next(v, other, false).await.unwrap_err();
    assert_eq!(e.code(), "not_hotp");
}

#[tokio::test]
async fn commit_migration_reports_what_was_written_when_a_later_chunk_fails() {
    let app = Arc::new(wa::app_with_extension().await);
    let (_l, v, _item, mut keys) = signup(&app).await;
    let (mut p, hook) = enrol_desktop(&app, &mut keys).await;

    // 210 new logins: two commit chunks (200 + 10). Three payloads of 70 entries (a payload's URI
    // is limited to 16 KiB).
    let seeds: Vec<Vec<u8>> = (0..210)
        .map(|i| format!("seed-{i:05}").into_bytes())
        .collect();
    let issuers: Vec<String> = (0..210).map(|i| format!("Site {i:03}")).collect();
    let payloads: Vec<SecretString> = (0..3)
        .map(|b| {
            let entries: Vec<_> = (b * 70..(b + 1) * 70)
                .map(|i| (seeds[i].as_slice(), "", issuers[i].as_str(), 1, 1, 2, 0))
                .collect();
            secret(&uri(&payload(&entries, (1, 0, 100 + b as i32))))
        })
        .collect();
    let plan = p.migration_plan(&v, &payloads).unwrap();
    assert_eq!(plan.rows.len(), 210);
    assert!(
        plan.rows
            .iter()
            .all(|r| matches!(r.target, MigrationTarget::NewLogin { .. }))
    );

    // The first commit fails: an error, nothing written.
    hook.commits.store(0, Ordering::SeqCst);
    hook.fail_from.store(1, Ordering::SeqCst);
    assert!(p.commit_migration(v, &plan).await.is_err());
    hook.fail_from.store(0, Ordering::SeqCst);
    p.sync().await.unwrap();
    let logins = |p: &Client<Hooked, SoftwareSigner>| p.overviews(&v).unwrap().len();
    let before = logins(&p);

    // The second chunk fails: the first 200 are written and reported, the error is kept.
    hook.commits.store(0, Ordering::SeqCst);
    hook.fail_from.store(2, Ordering::SeqCst);
    let applied = p.commit_migration(v, &plan).await.unwrap();
    assert!(applied.failed.is_some(), "the later chunk's error");
    assert_eq!(applied.created.len(), 200);
    assert!(applied.updated.is_empty() && applied.skipped.is_empty());
    assert_eq!(applied.reports.len(), 1);
    hook.fail_from.store(0, Ordering::SeqCst);
    p.sync().await.unwrap();
    assert_eq!(logins(&p), before + 200, "exactly the reported logins");

    // Previewing again finishes the import: the written ones are already present.
    let again = p.migration_plan(&v, &payloads).unwrap();
    let present = again
        .rows
        .iter()
        .filter(|r| matches!(r.target, MigrationTarget::AlreadyPresent { .. }))
        .count();
    assert_eq!(present, 200);
    let rest = p.commit_migration(v, &again).await.unwrap();
    assert!(rest.failed.is_none());
    assert_eq!((rest.created.len(), rest.skipped.len()), (10, 200));
    p.sync().await.unwrap();
    assert_eq!(logins(&p), before + 210);
}
