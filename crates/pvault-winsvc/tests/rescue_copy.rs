//! This PC's rescue copy (D119, `docs/spec/rescue.md` §7) on Windows: the daemon's own function runs the
//! real `age.exe` from a folder only an administrator writes to, and the rescue reader gets back what
//! went in. Synthetic data. Without `age` there it skips; CI sets `PVAULT_REQUIRE_AGE`, where a skip
//! would look green.
#![cfg(windows)]

use std::path::{Path, PathBuf};
use std::process::Command;

use pvault_core::client::{RescueCopy, RescueSnapshot};
use pvault_core::encoding::AccountId;
use pvault_native::rescue_copy::{age_dirs, age_programs};
use pvault_rescue::Backup;

fn age() -> Option<PathBuf> {
    let found = age_programs()
        .into_iter()
        .find(|p| p.is_file() && p.with_file_name("age-keygen.exe").is_file());
    assert!(
        found.is_some() || std::env::var_os("PVAULT_REQUIRE_AGE").is_none(),
        "PVAULT_REQUIRE_AGE is set, but age.exe or age-keygen.exe is in none of {:?}",
        age_dirs()
    );
    if found.is_none() {
        eprintln!("skipped: age is not installed for all users");
    }
    found
}

/// A new key file at `key`; its recipient.
fn keygen(age: &Path, key: &Path) -> String {
    let run = |args: &[&std::ffi::OsStr]| {
        let out = Command::new(age.with_file_name("age-keygen.exe"))
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success());
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };
    run(&["-o".as_ref(), key.as_ref()]);
    run(&["-y".as_ref(), key.as_ref()])
}

#[tokio::test]
async fn a_copy_goes_through_age_and_back() {
    let Some(age) = age() else { return };
    let dir = tempfile::tempdir().unwrap();
    let (key, other) = (dir.path().join("key.txt"), dir.path().join("other.txt"));
    let recipient = keygen(&age, &key);
    keygen(&age, &other);
    let copy = RescueCopy {
        made_at_ms: 1_790_000_000_000,
        snapshot: RescueSnapshot {
            username: "owner".into(),
            account_id: AccountId::from_bytes([1; 16]),
            kdf_params: vec![1; 40],
            user_key_epoch: 1,
            recovery_gen: 1,
            bundle_kek: vec![2; 60],
            bundle_recovery: vec![3; 60],
            // More than the pipes hold.
            manifests: vec![vec![4; 900_000]],
            vaults: vec![],
            heads_only: true,
        },
    };
    let file = pvault_daemon::age::encrypt(&age, &[recipient], &copy.encode())
        .await
        .unwrap();
    let path = dir.path().join("rescue-copy.age");
    std::fs::write(&path, &file).unwrap();
    let b = Backup::read(&path, Some(&key)).unwrap();
    assert_eq!(b.made_ms(), Some(1_790_000_000_000));
    assert_eq!(b.snapshot("owner").unwrap(), copy.snapshot);
    assert!(Backup::read(&path, Some(&other)).is_err());

    // What `age` refuses says why and gives no file.
    let e = pvault_daemon::age::encrypt(&age, &["age1x".into()], b"plain")
        .await
        .unwrap_err();
    assert!(e.to_string().contains("age1x"), "{e}");
}
