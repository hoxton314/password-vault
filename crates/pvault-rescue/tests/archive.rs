//! Archives as `deploy/backup.sh` writes them, a device's own copy, and hostile ones. The database and
//! the copy here hold no real account; reading a real one is tested in `pvault-server`
//! (`tests/client_e2e.rs`) and `pvault-daemon` (`tests/rescue_copy_ipc.rs`).

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use pvault_core::client::{RESCUE_COPY_MAGIC, RescueCopy, RescueSnapshot};
use pvault_core::encoding::AccountId;
use pvault_rescue::{Backup, RescueError};

const TS: i64 = 1_790_000_000_000;

/// A database with the server's tables (the columns read before an account is chosen).
fn database(dir: &Path, wal: bool) -> Vec<u8> {
    let p = dir.join("made.db");
    let c = rusqlite::Connection::open(&p).unwrap();
    c.execute_batch(
        "CREATE TABLE accounts (account_id BLOB, username TEXT);
         CREATE TABLE account_manifests (seq INTEGER);
         CREATE TABLE vaults (vault_id BLOB);
         CREATE TABLE vault_grants (vault_id BLOB);
         CREATE TABLE vault_manifests (seq INTEGER);
         CREATE TABLE items (item_id BLOB);
         INSERT INTO accounts VALUES (x'00', 'owner'), (x'01', 'guest');",
    )
    .unwrap();
    drop(c);
    let mut b = std::fs::read(&p).unwrap();
    std::fs::remove_file(&p).unwrap();
    if wal {
        b[18] = 2;
        b[19] = 2;
    }
    b
}

fn tar(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut t = tar::Builder::new(Vec::new());
    for (name, data) in files {
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_mode(0o600);
        h.set_mtime(1_700_000_000);
        t.append_data(&mut h, name, *data).unwrap();
    }
    t.into_inner().unwrap()
}

fn zstd(b: &[u8]) -> Vec<u8> {
    ruzstd::encoding::compress_to_vec(b, ruzstd::encoding::CompressionLevel::Fastest)
}

fn write(dir: &Path, name: &str, b: &[u8]) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, b).unwrap();
    p
}

fn info() -> Vec<u8> {
    format!(r#"{{"format":2,"backup_ts":{TS},"source":"test"}}"#).into_bytes()
}

#[test]
fn every_plain_form_opens() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    for wal in [false, true] {
        let db = database(d, wal);
        let arch = zstd(&tar(&[("./backup.json", &info()), ("./pvault.db", &db)]));
        let b = Backup::read(&write(d, "a.tar.zst", &arch), None).unwrap();
        assert_eq!(b.made_ms(), Some(TS));
        assert_eq!(b.accounts().unwrap(), ["guest", "owner"]);

        // The database first: its own time stands in, and the rest isn't read.
        let arch = zstd(&tar(&[("pvault.db", &db), ("backup.json", &info())]));
        let b = Backup::read(&write(d, "b.tar.zst", &arch), None).unwrap();
        assert_eq!(b.made_ms(), Some(1_700_000_000_000));

        let b = Backup::read(&write(d, "pvault.db", &db), None).unwrap();
        assert_eq!(b.accounts().unwrap().len(), 2);
        assert!(b.made_ms().is_some());

        write(d, "backup.json", &info());
        let b = Backup::read(d, None).unwrap();
        assert_eq!(b.made_ms(), Some(TS));
        assert!(!b.has_unmerged_changes());
        write(d, "pvault.db-wal", b"x");
        assert!(Backup::read(d, None).unwrap().has_unmerged_changes());
        let p = d.join("pvault.db");
        assert!(Backup::read(&p, None).unwrap().has_unmerged_changes());
        std::fs::remove_file(d.join("pvault.db-wal")).unwrap();
        // Not a time: ignored, not shown and no overflow.
        write(d, "backup.json", br#"{"backup_ts":9223372036854775807}"#);
        assert_eq!(Backup::read(d, None).unwrap().made_ms(), None);
    }
}

#[test]
fn damaged_and_hostile_copies_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let db = database(d, false);
    let whole = zstd(&tar(&[("./pvault.db", &db)]));
    let cut = write(d, "cut.tar.zst", &whole[..whole.len() / 2]);
    assert!(Backup::read(&cut, None).is_err());

    let none = write(d, "none.tar.zst", &zstd(&tar(&[("blobs/pvault.db", &db)])));
    assert!(matches!(
        Backup::read(&none, None),
        Err(RescueError::NotABackup(_))
    ));
    let not_db = write(d, "x.tar.zst", &zstd(&tar(&[("pvault.db", b"hello")])));
    assert!(matches!(
        Backup::read(&not_db, None),
        Err(RescueError::NotABackup(_))
    ));
    // The archive ends inside the database, and a header that promises more than the cap.
    let t = tar(&[("pvault.db", &db)]);
    let short = write(d, "short.tar.zst", &zstd(&t[..512 + db.len() - 4096]));
    assert!(matches!(
        Backup::read(&short, None),
        Err(RescueError::NotABackup("the archive ends inside pvault.db"))
    ));
    let mut big = t;
    big[124..136].copy_from_slice(b"77777777777\0");
    let sum: u32 = big[..512]
        .iter()
        .enumerate()
        .map(|(i, b)| u32::from(if (148..156).contains(&i) { b' ' } else { *b }))
        .sum();
    big[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    let big = write(d, "big.tar.zst", &zstd(&big));
    assert!(matches!(
        Backup::read(&big, None),
        Err(RescueError::TooLarge)
    ));

    // A long-name record that claims gigabytes isn't read.
    let mut long = tar(&[("././@LongLink", &[b'a'; 600]), ("pvault.db", &db)]);
    long[156] = b'L';
    let sum: u32 = long[..512]
        .iter()
        .enumerate()
        .map(|(i, b)| u32::from(if (148..156).contains(&i) { b' ' } else { *b }))
        .sum();
    long[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    let long = write(d, "long.tar.zst", &zstd(&long));
    assert!(Backup::read(&long, None).is_ok());

    // Something that runs when it is read, in place of a table.
    for accounts in [
        "CREATE VIEW accounts AS SELECT 'owner' AS username;",
        "CREATE VIRTUAL TABLE accounts USING fts5(username);",
        "CREATE TABLE accounts (n INTEGER, username TEXT AS (hex(zeroblob(n))));",
    ] {
        let p = d.join("odd.db");
        let c = rusqlite::Connection::open(&p).unwrap();
        c.execute_batch(accounts).unwrap();
        c.execute_batch(
            "CREATE TABLE account_manifests (seq INTEGER);
             CREATE TABLE vaults (vault_id BLOB);
             CREATE TABLE vault_grants (vault_id BLOB);
             CREATE TABLE vault_manifests (seq INTEGER);
             CREATE TABLE items (item_id BLOB);",
        )
        .unwrap();
        drop(c);
        assert!(
            matches!(
                Backup::read(&p, None).unwrap().accounts(),
                Err(RescueError::NotABackup(
                    "a table is missing or not an ordinary one"
                ))
            ),
            "{accounts}"
        );
        std::fs::remove_file(&p).unwrap();
    }
    // A name with an escape sequence, in a schema SQLite rejects: the message is safe to print.
    let p = d.join("esc.db");
    let c = rusqlite::Connection::open(&p).unwrap();
    c.execute_batch(
        "CREATE TABLE zz (a);
         PRAGMA writable_schema = ON;
         UPDATE sqlite_schema SET name = char(27) || ']0;INJECT' || char(7), sql = 'CREATE TABLE (';",
    )
    .unwrap();
    drop(c);
    let e = Backup::read(&p, None).unwrap().accounts().unwrap_err();
    let text = e.to_string();
    assert!(text.contains("INJECT"), "{text}");
    assert!(!text.chars().any(char::is_control), "{text:?}");

    // Damaged pages: an error, not a panic.
    let mut bad = db.clone();
    for b in bad.iter_mut().skip(100).take(3000) {
        *b ^= 0x5a;
    }
    let bad = write(d, "bad.db", &bad);
    assert!(Backup::read(&bad, None).unwrap().accounts().is_err());
}

/// A device's own copy. Its snapshot has the right shape and nothing that opens.
fn device_copy(made_at_ms: u64) -> Vec<u8> {
    RescueCopy {
        made_at_ms,
        snapshot: RescueSnapshot {
            username: "Owner".into(),
            account_id: AccountId::from_bytes([1; 16]),
            kdf_params: vec![1; 40],
            user_key_epoch: 1,
            recovery_gen: 1,
            bundle_kek: vec![2; 60],
            bundle_recovery: vec![3; 60],
            // More than the pipe and the reader's buffer hold.
            manifests: vec![vec![4; 900_000]],
            vaults: vec![],
            heads_only: true,
        },
    }
    .encode()
}

#[test]
fn a_device_copy_opens_and_a_damaged_one_does_not() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let good = device_copy(1_790_000_000_000);
    let b = Backup::read(&write(d, "a", &good), None).unwrap();
    assert_eq!(b.made_ms(), Some(TS));
    assert_eq!(b.accounts().unwrap(), ["Owner"]);
    let s = b.snapshot("oWNER").unwrap();
    assert!(s.heads_only && s.manifests.len() == 1);
    let Err(RescueError::NoAccount(name)) = b.snapshot("guest\u{1b}[2J") else {
        panic!()
    };
    assert!(!name.contains('\u{1b}'));
    // Not a time.
    let b = Backup::read(&write(d, "b", &device_copy(u64::MAX)), None).unwrap();
    assert_eq!(b.made_ms(), None);

    for (name, bad) in [
        ("cut", good[..good.len() - 1].to_vec()),
        ("more", [&good[..], b"x"].concat()),
        ("only the start", RESCUE_COPY_MAGIC.to_vec()),
    ] {
        assert!(
            matches!(
                Backup::read(&write(d, "c", &bad), None),
                Err(RescueError::NotABackup(_))
            ),
            "{name}"
        );
    }
    // `{"version": 2}`
    let newer = [RESCUE_COPY_MAGIC, b"\xa1\x67version\x02"].concat();
    assert!(matches!(
        Backup::read(&write(d, "d", &newer), None),
        Err(RescueError::NewerVersion)
    ));
}

#[test]
fn an_encrypted_device_copy_must_be_complete() {
    if !have_programs() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let (key, other) = (d.join("key.txt"), d.join("other.txt"));
    let recipient = keygen(&key);
    keygen(&other);
    let encrypt = |plain: &[u8]| {
        let (from, to) = (write(d, "plain", plain), d.join("rescue-copy.age"));
        let s = Command::new("age")
            .args(["-r", &recipient, "-o"])
            .arg(&to)
            .arg(&from)
            .status()
            .unwrap();
        assert!(s.success());
        to
    };
    let copy = encrypt(&device_copy(1_790_000_000_000));
    let b = Backup::read(&copy, Some(&key)).unwrap();
    assert_eq!(b.accounts().unwrap(), ["Owner"]);
    assert_eq!(b.made_ms(), Some(TS));
    assert!(matches!(
        Backup::read(&copy, None),
        Err(RescueError::IdentityNeeded)
    ));
    assert!(matches!(
        Backup::read(&copy, Some(&other)),
        Err(RescueError::AgeFailed)
    ));
    let whole = std::fs::read(&copy).unwrap();
    // Inside the content, and with bytes after its end: `age` refuses both.
    for bad in [
        whole[..whole.len() - 1].to_vec(),
        [&whole[..], b"x"].concat(),
    ] {
        assert!(matches!(
            Backup::read(&write(d, "bad.age", &bad), Some(&key)),
            Err(RescueError::AgeFailed)
        ));
    }
    let more = encrypt(&[&device_copy(1)[..], b"x"].concat());
    assert!(matches!(
        Backup::read(&more, Some(&key)),
        Err(RescueError::NotABackup(_))
    ));
}

/// The programs of `deploy/backup.sh`'s last step. Without them the test skips; CI sets
/// `PVAULT_REQUIRE_AGE`, where a skip would look green.
fn have_programs() -> bool {
    let ok = ["age", "age-keygen", "zstd", "tar"].iter().all(|p| {
        Command::new(p)
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok()
    });
    assert!(
        ok || std::env::var_os("PVAULT_REQUIRE_AGE").is_none(),
        "PVAULT_REQUIRE_AGE is set, but age, age-keygen, zstd or tar is missing"
    );
    if !ok {
        eprintln!("skipped: age, age-keygen, zstd or tar is missing");
    }
    ok
}

fn keygen(p: &Path) -> String {
    let s = Command::new("age-keygen")
        .arg("-o")
        .arg(p)
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(s.success());
    let out = Command::new("age-keygen")
        .arg("-y")
        .arg(p)
        .output()
        .unwrap();
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

#[test]
fn an_encrypted_archive_made_as_backup_sh_does() {
    if !have_programs() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let snap = d.join("snap");
    std::fs::create_dir_all(snap.join("blobs")).unwrap();
    std::fs::write(snap.join("pvault.db"), database(d, false)).unwrap();
    std::fs::write(snap.join("backup.json"), info()).unwrap();
    // More than the pipe and the decoder buffer: `age` is still writing when the reader stops.
    let noise: Vec<u8> = (0u64..1_000_000)
        .flat_map(|i| i.wrapping_mul(0x9e37_79b9_7f4a_7c15).to_le_bytes())
        .collect();
    std::fs::write(snap.join("blobs/x"), noise).unwrap();
    let (key, other) = (d.join("key.txt"), d.join("other.txt"));
    let recipient = keygen(&key);
    keygen(&other);
    let copy = d.join("pvault-20261222T000000Z.tar.zst.age");
    let sh = Command::new("bash")
        .args(["-o", "pipefail", "-c"])
        .arg(r#"tar -C "$1" -cf - . | zstd -q -T0 -3 | age -r "$2" -o "$3""#)
        .arg("bash")
        .arg(&snap)
        .arg(&recipient)
        .arg(&copy)
        .status()
        .unwrap();
    assert!(sh.success());

    let b = Backup::read(&copy, Some(&key)).unwrap();
    assert_eq!(b.accounts().unwrap(), ["guest", "owner"]);
    assert!(b.made_ms().is_some());
    assert!(matches!(
        Backup::read(&copy, None),
        Err(RescueError::IdentityNeeded)
    ));
    assert!(matches!(
        Backup::read(&copy, Some(&other)),
        Err(RescueError::AgeFailed)
    ));
    let whole = std::fs::read(&copy).unwrap();
    let cut = write(d, "cut.age", &whole[..300]);
    assert!(matches!(
        Backup::read(&cut, Some(&key)),
        Err(RescueError::AgeFailed)
    ));
}
