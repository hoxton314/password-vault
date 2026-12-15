//! `pvault-admin policy check` and `mds …` (install-policy.md §8, api.md §20.2).

use std::process::Command;

use pvault_server::db::Db;

fn admin(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_pvault-admin"))
        .args(args)
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn policy_check() {
    let dir = tempfile::tempdir().unwrap();
    let ok = dir.path().join("ok.toml");
    std::fs::write(&ok, "preset = \"strict\"\n[recovery]\ncooldown = \"48h\"\n").unwrap();
    let (code, out, _) = admin(&["policy", "check", ok.to_str().unwrap()]);
    assert_eq!(code, 0);
    assert!(out.contains("recovery.cooldown = \"2d\""), "{out}");
    let bad = dir.path().join("bad.toml");
    std::fs::write(&bad, "[recovery]\nmax_failures = 11\n").unwrap();
    let (code, _, err) = admin(&["policy", "check", bad.to_str().unwrap()]);
    assert_eq!(code, 1);
    assert!(err.contains("recovery.max_failures"), "{err}");
}

#[test]
fn mds_commands() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("pvault.db");
    drop(Db::open(&db).unwrap());
    let d = db.to_str().unwrap();
    let (code, out, _) = admin(&["mds", "status", d]);
    assert_eq!(code, 0);
    assert_eq!(out.trim(), "no FIDO metadata");
    // Nothing is downloaded without the terms (D86).
    let (code, _, err) = admin(&["mds", "fetch", d]);
    assert_eq!(code, 2);
    assert!(err.contains("--accept-terms"), "{err}");
    // An import that doesn't verify is refused and stores nothing.
    let blob = dir.path().join("blob.jwt");
    std::fs::write(&blob, "not.a.jws").unwrap();
    let (code, _, err) = admin(&["mds", "import", d, blob.to_str().unwrap()]);
    assert_eq!(code, 1);
    assert!(err.contains("refused"), "{err}");
    let (_, out, _) = admin(&["mds", "status", d]);
    assert_eq!(out.trim(), "no FIDO metadata");
}
