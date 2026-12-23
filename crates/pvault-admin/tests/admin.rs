//! `pvault-admin` (D59): the deploy helper's fixed operations, against databases made by the server's
//! own migrations and a synthetic `tailscale status --json`.

use std::path::{Path, PathBuf};
use std::process::Command;

use pvault_admin::{audit, clients, db, restore, token};
use pvault_server::db::audit::{AuditEntry, Outcome};
use pvault_server::db::{Db, meta};
use rusqlite::{Connection, params};
use serde_json::json;
use sha2::{Digest, Sha256};

const OWNER: &str = "owner@example.com";

fn netmap() -> String {
    json!({
        "Self": { "ID": "nSELF", "HostName": "server", "DNSName": "server.tail.ts.net.",
                  "UserID": 1, "TailscaleIPs": ["100.64.0.10", "fd7a:115c:a1e0::1"] },
        "Peer": {
            "k1": { "ID": "nPHONE", "HostName": "iPhone", "DNSName": "phone.tail.ts.net.", "UserID": 1,
                    "TailscaleIPs": ["100.100.1.1"], "AllowedIPs": ["100.100.1.1/32"] },
            "k2": { "ID": "nTAG", "HostName": "srv", "DNSName": "srv.tail.ts.net.", "UserID": 1,
                    "Tags": ["tag:server"], "TailscaleIPs": ["100.100.1.2"] },
            "k3": { "ID": "nOTHER", "HostName": "bob", "DNSName": "bob.tail.ts.net.", "UserID": 2,
                    "TailscaleIPs": ["100.100.1.3"] },
            "k4": { "ID": "nROUTER", "HostName": "router", "DNSName": "router.tail.ts.net.", "UserID": 1,
                    "TailscaleIPs": ["100.100.1.4"], "AllowedIPs": ["100.100.1.4/32", "192.168.1.0/24"] },
            "k5": { "ID": "nEXIT", "HostName": "exit", "DNSName": "exit.tail.ts.net.", "UserID": 1,
                    "TailscaleIPs": ["100.100.1.5"], "ExitNodeOption": true },
            "k6": { "ID": "nSHARED", "HostName": "guest", "DNSName": "guest.tail.ts.net.", "UserID": 1,
                    "TailscaleIPs": ["100.100.1.6"], "ShareeNode": true },
            "k7": { "ID": "nDUP1", "HostName": "twin", "UserID": 1, "TailscaleIPs": ["100.100.1.7"] },
            "k8": { "ID": "nDUP2", "HostName": "twin", "UserID": 1, "TailscaleIPs": ["100.100.1.8"] }
        },
        "User": { "1": { "LoginName": OWNER }, "2": { "LoginName": "bob@example.com" } }
    })
    .to_string()
}

#[test]
fn clients_check_resolve_remove() {
    let nm = clients::Netmap::parse(&netmap()).unwrap();
    assert_eq!(
        clients::resolve("phone", &nm, OWNER).unwrap(),
        "nPHONE phone"
    );
    assert_eq!(
        clients::resolve("IPHONE", &nm, OWNER).unwrap(),
        "nPHONE phone"
    );
    for (q, why) in [
        ("server", "Self"),
        ("srv", "tagged"),
        ("bob", "owned by bob@example.com"),
        ("router", "advertises routes"),
        ("exit", "exit node"),
        ("guest", "shared in"),
        ("twin", "matches 2 nodes"),
        ("nobody", "no node"),
    ] {
        let e = clients::resolve(q, &nm, OWNER).unwrap_err();
        assert!(e.contains(why), "{q}: {e}");
    }
    let conf = "# vault clients\nnPHONE phone\n";
    assert_eq!(clients::check(conf, &nm, OWNER).unwrap(), "100.100.1.1");
    assert_eq!(clients::check("# empty\n", &nm, OWNER).unwrap(), "");
    for (conf, why) in [
        ("nPHONE phone\nnTAG srv\n", "line 2 (nTAG srv): is tagged"),
        ("nGONE ghost\n", "missing from the netmap"),
        ("nSELF server\n", "Self"),
        ("nPHONE\n", "line 1 is malformed"),
        ("nPHONE a\nnPHONE b\n", "repeats a StableID"),
        ("bad-id! x\n", "malformed"),
    ] {
        let e = clients::check(conf, &nm, OWNER).unwrap_err();
        assert!(e.contains(why), "{conf:?}: {e}");
    }
    let conf = "# c\nnPHONE phone\nnEXIT exit\n";
    assert_eq!(
        clients::remove(conf, "EXIT").unwrap(),
        "# c\nnPHONE phone\n"
    );
    assert_eq!(
        clients::remove(conf, "nphone").unwrap(),
        "# c\nnEXIT exit\n"
    );
    assert!(clients::remove(conf, "c").is_err());
    assert_eq!(nm.self_ips(), ["100.64.0.10", "fd7a:115c:a1e0::1"]);
}

#[test]
fn token_round_trip() {
    let t = token::new_token().unwrap();
    let raw = pvault_core::encoding::decode_b64url(&t).unwrap();
    assert_eq!(raw.len(), 32);
    let want = pvault_core::encoding::encode_b64url(&Sha256::digest(&raw));
    assert_eq!(token::token_hash(&format!("{t}\n")).unwrap(), want);
    assert!(token::token_hash("AAAA").is_err());
    assert_ne!(token::new_token().unwrap(), t);
}

fn server_db(dir: &Path, name: &str) -> PathBuf {
    let p = dir.join(name);
    drop(Db::open(&p).unwrap());
    p
}

fn record(p: &Path, events: &[&str]) {
    let c = Connection::open(p).unwrap();
    for (i, e) in events.iter().enumerate() {
        pvault_server::db::audit::record(&c, 1_000 + i as i64, &AuditEntry::new(e, Outcome::Ok))
            .unwrap();
    }
}

#[test]
fn db_queries_backup_and_audit_anchor() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(
        db::query(&dir.path().join("none.db"), "schema-version").unwrap(),
        "0"
    );
    let live = server_db(dir.path(), "pvault.db");
    assert_eq!(
        db::query(&live, "schema-version").unwrap(),
        pvault_server::db::LATEST_SCHEMA_VERSION.to_string()
    );
    assert_eq!(db::query(&live, "signup-closed").unwrap(), "0");
    assert!(db::query(&live, "SELECT 1").is_err());
    {
        let c = Connection::open(&live).unwrap();
        meta::set(&c, meta::SIGNUP_CLOSED, b"1").unwrap();
    }
    assert_eq!(db::query(&live, "signup-closed").unwrap(), "1");

    // Backup: a consistent, checked, self-contained copy that names the audit head.
    record(&live, &["a", "b", "c"]);
    let out = dir.path().join("copy.db");
    let info = db::backup(&live, &out, 1234, "/data").unwrap();
    assert_eq!(
        info["schema_version"],
        pvault_server::db::LATEST_SCHEMA_VERSION
    );
    let head = &info["audit_head"];
    assert_eq!(head["id"], 3);
    db::check(&out).unwrap();
    assert!(
        db::backup(&live, &out, 1, "/data").is_err(),
        "never overwrites"
    );
    let mode: String = Connection::open(&out)
        .unwrap()
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .unwrap();
    assert_eq!(mode, "delete");
    let bj = dir.path().join("backup.json");
    assert_eq!(info["format"], 2);
    std::fs::write(&bj, info.to_string()).unwrap();
    assert_eq!(db::backup_info(&bj, "backup-ts").unwrap(), "1234");
    assert_eq!(
        db::backup_info(&bj, "schema-version").unwrap(),
        pvault_server::db::LATEST_SCHEMA_VERSION.to_string()
    );
    let anchor = db::backup_info(&bj, "audit-anchor").unwrap();
    let (id, hash) = anchor.split_once(' ').unwrap();
    let anchor = (id.parse().unwrap(), pvault_admin::unhex32(hash).unwrap());

    // More rows later: the anchor still holds.
    record(&live, &["d"]);
    let (ok, v) = audit::check(&live, Some(anchor)).unwrap();
    assert!(ok, "{v}");
    // Tail truncation (below the anchor) is caught by the anchor, not by the chain.
    let c = Connection::open(&live).unwrap();
    c.execute("DELETE FROM audit_log WHERE id >= 3", [])
        .unwrap();
    assert_eq!(pvault_server::db::audit::verify_chain(&c).unwrap(), None);
    let (ok, v) = audit::check(&live, Some(anchor)).unwrap();
    assert!(!ok);
    assert_eq!(v["anchor"], "missing");
    // A rewritten anchored row.
    record(&live, &["x"]);
    c.execute("UPDATE audit_log SET event = 'y' WHERE id = 1", [])
        .unwrap();
    let (ok, v) = audit::check(&live, Some((1, anchor.1))).unwrap();
    assert!(!ok);
    assert_eq!(v["chain"], "broken");
    assert_eq!(v["anchor"], "mismatch");

    // An integrity failure is reported (not a database at all).
    let junk = dir.path().join("junk.db");
    std::fs::write(&junk, b"not sqlite").unwrap();
    assert!(db::check(&junk).is_err());
    assert!(db::check(dir.path()).is_err());
}

fn seed(p: &Path, devices: &[(&[u8; 16], &str, Option<i64>)], keys: &[(&[u8], &str)], mp_at: i64) {
    let c = Connection::open(p).unwrap();
    c.execute(
        "INSERT OR REPLACE INTO accounts (account_id, username, created_at, kdf_params, auth_hash,
             recovery_auth_hash, recovery_gen, user_key_epoch, user_kem_pk, user_ed25519_pk, bundle_kek,
             bundle_recovery, state, mp_changed_at, kit_generated_at)
         VALUES (?1, 'alex', 1, ?2, 'x', 'x', 1, 1, ?3, ?4, ?5, ?5, 'active', ?6, 1)",
        params![&[1u8; 16][..], &[0u8; 29][..], &[0u8; 1216][..], &[0u8; 32][..], &[0u8; 105][..], mp_at],
    )
    .unwrap();
    for (id, name, revoked) in devices {
        c.execute(
            "INSERT INTO devices (device_id, account_id, name, platform, sign_alg, sign_pk, enrolled_at,
                 enrolled_node, enrolled_origin, revoked_at, revoke_reason)
             VALUES (?1, ?2, ?3, 'linux', 1, ?4, 10, 'n', 'o', ?5, CASE WHEN ?5 IS NULL THEN NULL ELSE 'user' END)",
            params![&id[..], &[1u8; 16][..], name, &[0u8; 32][..], revoked],
        )
        .unwrap();
    }
    for (id, nick) in keys {
        c.execute(
            "INSERT INTO webauthn_credentials (credential_id, account_id, credential, aaguid, model,
                 nickname, created_at, created_origin)
             VALUES (?1, ?2, x'00', ?3, 'YubiKey 5', ?4, 20, 'o')",
            params![id, &[1u8; 16][..], &[0u8; 16][..], nick],
        )
        .unwrap();
    }
}

#[test]
fn restore_mark_pending_and_review() {
    let dir = tempfile::tempdir().unwrap();
    let restored = server_db(dir.path(), "restored.db");
    let replaced = server_db(dir.path(), "replaced.db");
    let (laptop, phone, tablet) = ([1u8; 16], [2u8; 16], [3u8; 16]);
    // The backup: laptop + phone active, keys A and B, MP from t=100.
    seed(
        &restored,
        &[(&laptop, "Laptop", None), (&phone, "Phone", None)],
        &[(b"A", "Key A"), (b"B", "Key B")],
        100,
    );
    // Afterwards: the phone was revoked, key B removed, key C added, a tablet enrolled, MP changed.
    seed(
        &replaced,
        &[
            (&laptop, "Laptop", None),
            (&phone, "Phone", Some(5_000)),
            (&tablet, "Tablet", None),
        ],
        &[(b"A", "Key A"), (b"C", "Key C")],
        9_000,
    );
    let (text, actions) = restore::review(&restored, Some(&replaced), Some(4_000)).unwrap();
    for want in [
        "REVOKE AGAIN  device Phone",
        "ENROL AGAIN   device Tablet",
        "REMOVE AGAIN  security key Key B",
        "ADD AGAIN     security key Key C",
        "MP AGAIN      account alex",
    ] {
        assert!(text.contains(want), "missing {want:?} in:\n{text}");
    }
    assert_eq!(actions, 5);
    // Without the replaced database: the plain list, nothing counted.
    let (text, actions) = restore::review(&restored, None, Some(4_000)).unwrap();
    assert_eq!(actions, 0);
    assert!(text.contains("Phone [linux]") && text.contains("Key B (YubiKey 5)"));

    // mark-pending sets the flag the server reacts to (and forgets an earlier handled value).
    {
        let c = Connection::open(&restored).unwrap();
        meta::set(&c, meta::RESTORE_HANDLED, b"old").unwrap();
    }
    restore::mark_pending(&restored, 7_000, 4_000).unwrap();
    let c = Connection::open(&restored).unwrap();
    let v: serde_json::Value =
        serde_json::from_slice(&meta::get(&c, meta::RESTORE_PENDING).unwrap().unwrap()).unwrap();
    assert_eq!(v, json!({ "restored_at": 7_000, "backup_ts": 4_000 }));
    assert!(meta::get(&c, meta::RESTORE_HANDLED).unwrap().is_none());
    let tx = c.unchecked_transaction().unwrap();
    let r = pvault_server::routes::sync::restore::on_restore_pending(&tx, 8_000)
        .unwrap()
        .unwrap();
    tx.commit().unwrap();
    assert_eq!(r.recoveries, 0);
    // Not a server database: refused.
    let empty = dir.path().join("empty.db");
    Connection::open(&empty)
        .unwrap()
        .execute_batch("CREATE TABLE t (x)")
        .unwrap();
    assert!(restore::mark_pending(&empty, 1, 1).is_err());
}

#[test]
fn backup_times_are_recorded_and_survive_a_restore() {
    let dir = tempfile::tempdir().unwrap();
    let live = server_db(dir.path(), "live.db");
    let times = |p: &Path| {
        let c = Connection::open(p).unwrap();
        let get = |k| meta::get_ms(&c, k).unwrap();
        (
            get(meta::BACKUP_LAST_OK_MS),
            get(meta::BACKUP_LAST_ENCRYPTED_MS),
        )
    };
    let now = 1_000_000;
    db::record_backup(&live, Some(100), None, None, now).unwrap();
    assert_eq!(times(&live), (Some(100), None));
    db::record_backup(&live, None, Some(100), None, now).unwrap();
    db::record_backup(&live, Some(200), None, None, now).unwrap();
    assert_eq!(times(&live), (Some(200), Some(100)));

    // The backup of t=200 restored: the replaced database knows about later backups.
    let restored = server_db(dir.path(), "restored.db");
    db::record_backup(&restored, Some(50), Some(50), None, now).unwrap();
    db::record_backup(&live, Some(300), Some(280), None, now).unwrap();
    db::record_backup(&restored, Some(200), None, Some(&live), now).unwrap();
    assert_eq!(times(&restored), (Some(300), Some(280)));
    // A later value is never replaced by an earlier one, and a time from the future isn't believed.
    db::record_backup(&live, Some(now + 1), Some(100), None, now).unwrap();
    db::record_backup(&restored, Some(400), None, Some(&live), now).unwrap();
    assert_eq!(times(&restored), (Some(400), Some(280)));

    let empty = dir.path().join("empty.db");
    Connection::open(&empty)
        .unwrap()
        .execute_batch("CREATE TABLE t (x)")
        .unwrap();
    assert!(db::record_backup(&empty, Some(1), None, None, now).is_err());
    assert!(db::record_backup(&dir.path().join("none.db"), Some(1), None, None, now).is_err());

    let bin = env!("CARGO_BIN_EXE_pvault-admin");
    let run = |args: &[&str]| {
        let mut a = vec!["backup", "record", live.to_str().unwrap()];
        a.extend(args);
        Command::new(bin).args(a).status().unwrap().code()
    };
    assert_eq!(run(&["--ok-ms", "500", "--encrypted-ms", "500"]), Some(0));
    assert_eq!(times(&live), (Some(500), Some(500)));
    assert_eq!(run(&[]), Some(2));
    assert_eq!(run(&["--ok-ms", "-5"]), Some(2));
}

/// What a rollback would lose (D123): nothing after sign-ins and locks, one line per kind of change
/// otherwise.
#[test]
fn restore_changes_lists_what_clients_did_since() {
    let dir = tempfile::tempdir().unwrap();
    let live = server_db(dir.path(), "live.db");
    seed(&live, &[(&[1; 16], "Laptop", None)], &[(b"A", "Key A")], 1);
    let account = [1u8; 16];
    {
        let c = Connection::open(&live).unwrap();
        for (seq, id) in [(1i64, 1u8), (2, 2)] {
            c.execute(
                "INSERT INTO account_manifests (account_id, seq, kind, user_key_epoch, manifest, hash,
                     writer_device_id, created_at)
                 VALUES (?1, ?2, 0, 1, x'00', ?3, ?4, 1)",
                params![&account[..], seq, &[id; 32][..], &[1u8; 16][..]],
            )
            .unwrap();
        }
        c.execute(
            "INSERT INTO vaults (vault_id, created_by, created_at, vault_key_epoch, head_seq)
             VALUES (?1, ?2, 1, 1, 5)",
            params![&[9u8; 16][..], &account[..]],
        )
        .unwrap();
        for id in [1u8, 2] {
            c.execute(
                "INSERT INTO sessions (session_id, token_hash, account_id, device_id, kind, peer_key,
                     created_at, last_used_at, token_expires_at, absolute_expires_at)
                 VALUES (?1, ?2, ?3, ?4, 'mp', 'n', 1, 1, 9, 9)",
                params![&[id; 16][..], &[id; 32][..], &account[..], &[1u8; 16][..]],
            )
            .unwrap();
        }
        for (id, expires) in [(1u8, Some(1_000i64)), (2, None)] {
            c.execute(
                "INSERT INTO pastes (paste_id, account_id, sender_device_id, sender_session_id,
                     paste_root_epoch, client_created_at, created_at, expires_at, burn, pinned, record,
                     state, updated_at)
                 VALUES (?1, ?2, ?3, ?3, 1, 1, 1, ?4, 0, 0, x'00', 'complete', 1)",
                params![&[id; 16][..], &account[..], &[1u8; 16][..], expires],
            )
            .unwrap();
        }
    }
    record(&live, &["signup", "login"]);
    let snap = dir.path().join("snap.db");
    db::backup(&live, &snap, 1, "/data").unwrap();
    let now = 2_000;
    let changes = || restore::changes(&live, &snap, now).unwrap();
    let sql = |s: &str| {
        assert_eq!(Connection::open(&live).unwrap().execute(s, []).unwrap(), 1);
    };
    assert!(changes().is_empty());
    // Signing in, locking and an expired paste lose nothing.
    record(&live, &["login", "unlock", "stepup"]);
    sql(
        "UPDATE sessions SET ended_at = 5, end_reason = 'lock' WHERE session_id = x'01010101010101010101010101010101'",
    );
    sql("DELETE FROM pastes WHERE paste_id = x'01010101010101010101010101010101'");
    {
        let c = Connection::open(&live).unwrap();
        let e = AuditEntry::new("mp_changed", Outcome::Fail);
        pvault_server::db::audit::record(&c, 1_500, &e).unwrap();
    }
    assert_eq!(changes(), Vec::<String>::new());

    let one = |want: &str| {
        let c = changes();
        assert!(
            c.iter().any(|l| l.contains(want)),
            "missing {want:?} in {c:?}"
        );
        c.len()
    };
    sql("UPDATE vaults SET head_seq = 8");
    assert_eq!(one("entries were saved or deleted (3 change(s))"), 1);
    sql("DELETE FROM pastes WHERE paste_id = x'02020202020202020202020202020202'");
    assert_eq!(one("0 added or changed, 1 deleted or taken"), 2);
    sql(
        "UPDATE sessions SET ended_at = 5, end_reason = 'logout' WHERE session_id = x'02020202020202020202020202020202'",
    );
    assert_eq!(one("1 session(s) were signed out"), 3);
    sql("DELETE FROM account_manifests WHERE seq = 2");
    assert_eq!(one("the account changed"), 4);
    // Events this version doesn't know count as changes.
    record(&live, &["device_renamed", "something_new"]);
    assert_eq!(one("something_new"), 6);

    let bin = env!("CARGO_BIN_EXE_pvault-admin");
    let run = |a: &Path, b: &Path| {
        Command::new(bin)
            .args(["restore", "changes"])
            .arg(a)
            .arg("--since")
            .arg(b)
            .output()
            .unwrap()
    };
    let o = run(&live, &snap);
    assert_eq!(o.status.code(), Some(4));
    assert!(String::from_utf8_lossy(&o.stdout).contains("something_new"));
    let o = run(&snap, &snap);
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(
        run(&live, &dir.path().join("none.db")).status.code(),
        Some(1)
    );
    // Another history than the backup's.
    let other = server_db(dir.path(), "other.db");
    record(&other, &["signup"]);
    let c = restore::changes(&snap, &other, now).unwrap();
    assert!(
        c.iter()
            .any(|l| l.contains("the audit log doesn't continue")),
        "{c:?}"
    );
}

#[test]
fn cli_takes_only_named_operations() {
    let bin = env!("CARGO_BIN_EXE_pvault-admin");
    let run = |args: &[&str]| Command::new(bin).args(args).output().unwrap();
    let o = run(&["db", "sql", "x.db", "DELETE FROM accounts"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("usage"));
    let o = run(&["token", "new"]);
    assert!(o.status.success());
    assert_eq!(String::from_utf8_lossy(&o.stdout).trim().len(), 43);
    let dir = tempfile::tempdir().unwrap();
    let db = server_db(dir.path(), "p.db");
    let o = run(&["db", "query", db.to_str().unwrap(), "schema-version"]);
    assert!(o.status.success());
    let o = run(&["audit", "check", db.to_str().unwrap(), "--anchor-id", "5"]);
    assert_eq!(o.status.code(), Some(2));
    let o = run(&[
        "audit",
        "check",
        db.to_str().unwrap(),
        "--anchor-id",
        "5",
        "--anchor-hash",
        &"0".repeat(64),
    ]);
    assert_eq!(o.status.code(), Some(4));
    assert!(String::from_utf8_lossy(&o.stdout).contains("\"anchor\":\"missing\""));
}

/// Audit run 1, C7: `deploy/backup.sh` (its non-root test mode) with an admin shim that plays the
/// server's uid: when `audit check` runs on a staged copy under the root it can reach, it renames
/// another database over it first (the inotify race the audit reproduced). Staged inside the data
/// dir (the container's `/data`), that swap made the check pass on another file than the one
/// anchored and stored. Now the copy is staged outside the data dir, and a swap anywhere is caught
/// by comparing the recorded anchor with the checked copy's head.
#[test]
fn audit_c7_backup_stages_outside_the_data_dir() {
    use std::os::unix::fs::PermissionsExt;
    let real = env!("CARGO_BIN_EXE_pvault-admin");
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/backup.sh");
    let dir = tempfile::tempdir().unwrap();
    let array = dir.path().join("array");
    let data = array.join("password-vault");
    let dest = array.join("password-vault-backups");
    std::fs::create_dir_all(&data).unwrap();
    let live = server_db(&data, "pvault.db");
    record(&live, &["signup", "login", "recovery_started"]);
    let other = server_db(dir.path(), "other.db");
    record(&other, &["signup", "login", "login", "login"]);
    let shim = dir.path().join("admin.sh");
    std::fs::write(
        &shim,
        "#!/bin/bash\n\
         if [ \"$1 $2\" = \"audit check\" ]; then\n\
           case \"$3\" in \"$SWAP_ROOT\"/*) cp \"$OTHER\" \"$3.swap\" && mv -f \"$3.swap\" \"$3\" ;; esac\n\
         fi\n\
         exec \"$REAL\" \"$@\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).unwrap();
    // As root (a CI container) the script takes its real path and runs the admin as PVAULT_RUN_AS,
    // by default the service user, which only a deployed host has. The test names the user it runs
    // as instead, so it needs no particular account; without root the script ignores the value.
    let me = Command::new("id").arg("-un").output().unwrap();
    assert!(me.status.success());
    let me = String::from_utf8(me.stdout).unwrap().trim().to_owned();
    let run = |swap_root: &Path| {
        Command::new("bash")
            .arg(&script)
            .env("PVAULT_RUN_AS", &me)
            .env("PVAULT_ARRAY", &array)
            .env("PVAULT_DATA", &data)
            .env("PVAULT_BACKUP_DEST", &dest)
            .env("PVAULT_NVME_DEST", dir.path().join("nvme"))
            .env("PVAULT_AGE_RECIPIENTS", dir.path().join("no-recipients"))
            .env("PVAULT_LOCK", dir.path().join("lock"))
            .env("PVAULT_ADMIN", &shim)
            .env("PVAULT_NOTIFY", dir.path().join("no-notify"))
            .env("REAL", real)
            .env("OTHER", &other)
            .env("SWAP_ROOT", swap_root)
            .output()
            .unwrap()
    };

    // The server's uid reaches only the data dir: nothing it can swap.
    let o = run(&data);
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(
        o.status.code(),
        Some(3),
        "snapshot made, no recipients: {err}"
    );
    assert!(!data.join(".backup-staging").exists());
    let snap = std::fs::read_dir(dest.join("snapshots"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("pvault-")
        })
        .unwrap();
    let anchor = db::backup_info(&snap.join("backup.json"), "audit-anchor").unwrap();
    let (_, v) = audit::check(&snap.join("pvault.db"), None).unwrap();
    let stored = format!(
        "{} {}",
        v["head"]["id"],
        v["head"]["hash"].as_str().unwrap()
    );
    assert_eq!(anchor, stored, "the stored copy is the anchored one");
    let (_, v) = audit::check(&live, None).unwrap();
    assert_eq!(v["head"]["id"], 3);

    // A swap wherever the copy is staged (here: anywhere under the array) is refused.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let o = run(&array);
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(1), "{err}");
    assert!(err.contains("not the checked copy"), "{err}");
}
