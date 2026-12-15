//! The gnome-keyring import, against a Secret Service on a private bus. Our own service stands in
//! for gnome-keyring (it speaks the same API, including the unlock prompt). Synthetic data only.

mod ss_common;

use std::sync::Arc;
use std::time::Duration;

use pvault_core::secret::SecretBytes;
use pvault_daemon::secret_service::keyring_import::{ImportError, ImportOptions, import_from_bus};
use pvault_daemon::secret_service::{Config, KeyringSecret, KeyringStore, SecretService};
use ss_common::{FakeStore, PrivateBus, attrs, text};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn import_dry_run_then_copy_then_idempotent_rerun() {
    let Some(bus) = PrivateBus::start() else {
        return;
    };
    let source = FakeStore::new(true);
    source.insert(
        "Chromium Safe Storage",
        attrs(&[
            ("application", "chromium"),
            ("xdg:schema", "chrome_libsecret_os_crypt_password_v2"),
        ]),
        text("synthetic-safe-storage"),
    );
    let binary = source.insert(
        "Synthetic binary",
        attrs(&[("service", "bin")]),
        KeyringSecret {
            value: SecretBytes::from_slice(&[0, 1, 2, 255]),
            content_type: "application/octet-stream".into(),
        },
    );
    source.insert("No attributes", attrs(&[]), text("synthetic-3"));
    let src_conn = bus.connect().await;
    let _src = SecretService::start(&src_conn, source.clone(), Config::default())
        .await
        .unwrap();

    let target = FakeStore::new(true);
    let conn = bus.connect().await;

    // Dry run: counts and labels only; nothing written, no secret fetched (no approval asked).
    let opts = ImportOptions {
        dry_run: true,
        ..ImportOptions::default()
    };
    let report = import_from_bus(&conn, target.as_ref(), &opts)
        .await
        .unwrap();
    assert!(report.dry_run);
    assert_eq!(report.collections.len(), 1);
    assert_eq!(report.collections[0].items, 3);
    assert_eq!(report.collections[0].item_labels.len(), 3);
    assert!(
        report.collections[0].was_locked,
        "not approved yet = locked for us"
    );
    assert_eq!(report.created, 0);
    assert!(target.metas().is_empty());
    assert_eq!(source.approvals(), 0);

    // Real run: the source's "unlock" prompt (here: our approval) completes, items are copied.
    let opts = ImportOptions::default();
    let report = import_from_bus(&conn, target.as_ref(), &opts)
        .await
        .unwrap();
    assert_eq!(
        (
            report.created,
            report.updated,
            report.unchanged,
            report.failed
        ),
        (3, 0, 0, 0)
    );
    let mut got = target.metas();
    let mut want = source.metas();
    got.sort_by(|a, b| a.label.cmp(&b.label));
    want.sort_by(|a, b| a.label.cmp(&b.label));
    for (g, w) in got.iter().zip(&want) {
        assert_eq!(
            (&g.label, &g.attributes, g.created, g.modified),
            (&w.label, &w.attributes, w.created, w.modified)
        );
    }
    let bin = got.iter().find(|m| m.label == "Synthetic binary").unwrap();
    assert_eq!(target.secret_of(&bin.id), vec![0, 1, 2, 255]);
    let ct = target.get_secret(&bin.id).await.unwrap().content_type;
    assert_eq!(ct, "application/octet-stream");

    // Re-run: nothing new.
    let report = import_from_bus(&conn, target.as_ref(), &opts)
        .await
        .unwrap();
    assert_eq!(
        (report.created, report.updated, report.unchanged),
        (0, 0, 3)
    );

    // A changed secret at the source is never written over the vault's copy (P3B-18): it is
    // counted as a conflict (with its label) instead.
    source
        .update(
            &binary,
            pvault_daemon::secret_service::ItemUpdate {
                secret: Some(text("synthetic-changed")),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let report = import_from_bus(&conn, target.as_ref(), &opts)
        .await
        .unwrap();
    assert_eq!(
        (
            report.created,
            report.updated,
            report.unchanged,
            report.failed,
            report.conflicts
        ),
        (0, 0, 2, 0, 1)
    );
    assert_eq!(report.conflict_labels.len(), 1);
    assert_eq!(target.metas().len(), 3);
    let kept = target
        .metas()
        .into_iter()
        .find(|m| {
            m.label
                == source
                    .metas()
                    .into_iter()
                    .find(|s| s.id == binary)
                    .unwrap()
                    .label
        })
        .unwrap();
    assert_ne!(target.secret_of(&kept.id), b"synthetic-changed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn import_waits_for_a_locked_source_and_needs_our_vault_unlocked() {
    let Some(bus) = PrivateBus::start() else {
        return;
    };
    let source = FakeStore::new(true);
    source.insert("Synthetic", attrs(&[("k", "v")]), text("synthetic"));
    let src_conn = bus.connect().await;
    let dir = tempfile::tempdir().unwrap();
    let _src = SecretService::start(
        &src_conn,
        source.clone(),
        Config {
            index_path: Some(dir.path().join("idx")),
            ..Config::default()
        },
    )
    .await
    .unwrap();
    source.lock();

    let conn = bus.connect().await;
    let locked_target = FakeStore::new(false);
    let err = import_from_bus(&conn, locked_target.as_ref(), &ImportOptions::default())
        .await
        .unwrap_err();
    assert!(matches!(err, ImportError::VaultLocked));

    let target = FakeStore::new(true);
    let t2 = target.clone();
    let c2 = conn.clone();
    let job =
        tokio::spawn(
            async move { import_from_bus(&c2, t2.as_ref(), &ImportOptions::default()).await },
        );
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(!job.is_finished(), "waits at the source's unlock prompt");
    source.unlock();
    let report = tokio::time::timeout(Duration::from_secs(10), job)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(report.collections[0].was_locked);
    assert_eq!(report.created, 1);

    // Importing from ourselves is refused.
    let err = import_from_bus(&src_conn, target.as_ref(), &ImportOptions::default())
        .await
        .unwrap_err();
    assert!(matches!(err, ImportError::SourceIsUs));
    let _ = Arc::strong_count(&target);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn import_without_a_source_says_so() {
    let Some(bus) = PrivateBus::start() else {
        return;
    };
    let conn = bus.connect().await;
    let target = FakeStore::new(true);
    let err = import_from_bus(&conn, target.as_ref(), &ImportOptions::default())
        .await
        .unwrap_err();
    assert!(matches!(err, ImportError::NoSource), "{err:?}");
}

/// D73 (data-model §19.8): the import compares with this device's own items only. A same-labelled
/// "Chromium Safe Storage" in the shared vault (or, before D73, from another device) is no
/// conflict: the device's own key is created next to it, and then wins the clash.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn import_on_a_second_device_has_no_conflict() {
    let Some(bus) = PrivateBus::start() else {
        return;
    };
    let chromium = attrs(&[
        ("application", "chromium"),
        ("xdg:schema", "chrome_libsecret_os_crypt_password_v2"),
    ]);
    let source = FakeStore::new(true);
    source.insert(
        "Chromium Safe Storage",
        chromium.clone(),
        text("synthetic-laptop-key"),
    );
    let src_conn = bus.connect().await;
    let _src = SecretService::start(&src_conn, source.clone(), Config::default())
        .await
        .unwrap();

    let target = FakeStore::new(true);
    let shared = target.insert_shared(
        "Chromium Safe Storage",
        chromium.clone(),
        text("synthetic-other-key"),
    );
    let conn = bus.connect().await;
    let report = import_from_bus(&conn, target.as_ref(), &ImportOptions::default())
        .await
        .unwrap();
    assert_eq!(
        (
            report.created,
            report.unchanged,
            report.conflicts,
            report.failed
        ),
        (1, 0, 0, 0)
    );
    // What the Secret Service now lists: the own key only (the shared one is hidden).
    let listed = target.list().await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_ne!(listed[0].id, shared);
    assert_eq!(target.secret_of(&listed[0].id), b"synthetic-laptop-key");
    // The shared item is untouched.
    assert_eq!(target.secret_of(&shared), b"synthetic-other-key");
}
