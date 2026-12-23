//! `pvault-admin`: fixed, named operations for `deploy/` (D59). See the crate docs and `usage()`.
//!
//! Exit codes: 0 done; 1 the operation failed (message on stderr); 2 usage; 4 a check found a problem
//! (`audit check`, `restore review` with actions to take, `restore changes` with changes); its report
//! is still on stdout.

#![forbid(unsafe_code)]

use std::io::Read;
use std::path::Path;
use std::process::ExitCode;

use pvault_admin::{AdminResult, audit, clients, db, mds, policy, restore, token, unhex32};

const USAGE: &str = "\
usage: pvault-admin <command>
  clients check <clients.conf> <owner-login>     < tailscale status --json   listed nodes' IPs
  clients resolve <name|StableID> <owner-login>  < tailscale status --json   the line to add
  clients remove <clients.conf> <name|StableID>                             the file without it
  clients self-ips                               < tailscale status --json   the server's own IPs
  db query <db> signup-closed|schema-version
  db check <db>                                  PRAGMA integrity_check
  db backup <live.db> <out.db> --backup-ts MS --source PATH   consistent copy; prints backup.json
  backup info <backup.json> backup-ts|schema-version|audit-anchor|check-head
  backup record <db> [--ok-ms MS] [--encrypted-ms MS] [--replaced <db>]   the last good backup's times
  audit check <db> [--anchor-id N --anchor-hash HEX]
  restore mark-pending <db> --restored-at MS --backup-ts MS
  restore review <restored.db> [--replaced <db>] [--backup-ts MS]
  restore changes <live.db> --since <db>         what going back to that copy would lose
  token new
  token hash <token file>
  policy check <policy.toml>                     resolved policy, or the key that is wrong
  policy anchor <profile.env>                    client_anchor_sha256 of its PVAULT_POLICY_* lines
  mds fetch <db> --accept-terms [--url URL] [--policy FILE]   download, verify, store
  mds import <db> <blob> [--crl FILE]... [--policy FILE]      verify a BLOB file offline, store
  mds status <db>";

enum Out {
    Text(String),
    Problem(String),
}

fn stdin() -> AdminResult<String> {
    let mut s = String::new();
    std::io::stdin()
        .take(16 << 20)
        .read_to_string(&mut s)
        .map_err(|e| format!("stdin: {e}"))?;
    Ok(s)
}

fn read_small(path: &str) -> AdminResult<String> {
    let md = std::fs::metadata(path).map_err(|e| format!("{path}: {e}"))?;
    if md.len() > 64 * 1024 {
        return Err(format!("{path} is too large"));
    }
    std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))
}

/// `--name value` options after the positional arguments.
fn opts<'a>(args: &'a [String], allowed: &[&str]) -> AdminResult<Vec<(&'a str, &'a str)>> {
    let mut out = Vec::new();
    let mut it = args.iter();
    while let Some(k) = it.next() {
        if !allowed.contains(&k.as_str()) {
            return Err(format!("unknown option {k}"));
        }
        let v = it.next().ok_or_else(|| format!("{k} needs a value"))?;
        out.push((k.as_str(), v.as_str()));
    }
    Ok(out)
}

fn opt<'a>(o: &[(&'a str, &'a str)], k: &str) -> Option<&'a str> {
    o.iter().find(|(n, _)| *n == k).map(|(_, v)| *v)
}

fn ms(v: Option<&str>, name: &str) -> AdminResult<Option<i64>> {
    v.map(|s| {
        s.parse::<i64>()
            .ok()
            .filter(|t| *t > 0)
            .ok_or_else(|| format!("{name} must be a positive integer (ms)"))
    })
    .transpose()
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

fn run(args: &[String]) -> Result<Out, (u8, String)> {
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    let usage = || (2u8, USAGE.to_owned());
    let fail = |e: String| (1u8, e);
    let text = |r: AdminResult<String>| r.map(Out::Text).map_err(fail);
    match a.as_slice() {
        ["clients", "check", conf, owner] => {
            let nm = clients::Netmap::parse(&stdin().map_err(fail)?).map_err(fail)?;
            text(clients::check(&read_small(conf).map_err(fail)?, &nm, owner))
        }
        ["clients", "resolve", query, owner] => {
            let nm = clients::Netmap::parse(&stdin().map_err(fail)?).map_err(fail)?;
            text(clients::resolve(query, &nm, owner))
        }
        ["clients", "remove", conf, target] => {
            let out = clients::remove(&read_small(conf).map_err(fail)?, target).map_err(fail)?;
            Ok(Out::Text(out.trim_end_matches('\n').to_owned()))
        }
        ["clients", "self-ips"] => {
            let nm = clients::Netmap::parse(&stdin().map_err(fail)?).map_err(fail)?;
            Ok(Out::Text(nm.self_ips().join(" ")))
        }
        ["db", "query", path, name] => text(db::query(Path::new(path), name)),
        ["db", "check", path] => db::check(Path::new(path))
            .map(|()| Out::Text("ok".into()))
            .map_err(fail),
        ["db", "backup", live, out, rest @ ..] => {
            let o =
                opts(&args[4..4 + rest.len()], &["--backup-ts", "--source"]).map_err(|e| (2, e))?;
            let ts = ms(opt(&o, "--backup-ts"), "--backup-ts")
                .map_err(|e| (2, e))?
                .ok_or_else(usage)?;
            let source = opt(&o, "--source").ok_or_else(usage)?;
            text(db::backup(Path::new(live), Path::new(out), ts, source).map(|v| v.to_string()))
        }
        ["backup", "info", path, field] => text(db::backup_info(Path::new(path), field)),
        ["backup", "record", path, rest @ ..] => {
            let o = opts(
                &args[3..3 + rest.len()],
                &["--ok-ms", "--encrypted-ms", "--replaced"],
            )
            .map_err(|e| (2, e))?;
            if o.is_empty() {
                return Err(usage());
            }
            let ok = ms(opt(&o, "--ok-ms"), "--ok-ms").map_err(|e| (2, e))?;
            let encrypted = ms(opt(&o, "--encrypted-ms"), "--encrypted-ms").map_err(|e| (2, e))?;
            let replaced = opt(&o, "--replaced").map(Path::new);
            db::record_backup(Path::new(path), ok, encrypted, replaced, now_ms())
                .map(|()| Out::Text("backup time recorded".into()))
                .map_err(fail)
        }
        ["audit", "check", path, rest @ ..] => {
            let o = opts(&args[3..3 + rest.len()], &["--anchor-id", "--anchor-hash"])
                .map_err(|e| (2, e))?;
            let anchor = match (opt(&o, "--anchor-id"), opt(&o, "--anchor-hash")) {
                (Some(id), Some(h)) => Some((
                    id.parse::<i64>()
                        .map_err(|_| (2, "--anchor-id must be an integer".to_owned()))?,
                    unhex32(h).map_err(|e| (2, format!("--anchor-hash: {e}")))?,
                )),
                (None, None) => None,
                _ => return Err((2, "--anchor-id and --anchor-hash go together".into())),
            };
            let (ok, v) = audit::check(Path::new(path), anchor).map_err(fail)?;
            Ok(if ok {
                Out::Text(v.to_string())
            } else {
                Out::Problem(v.to_string())
            })
        }
        ["restore", "mark-pending", path, rest @ ..] => {
            let o = opts(&args[3..3 + rest.len()], &["--restored-at", "--backup-ts"])
                .map_err(|e| (2, e))?;
            let restored = ms(opt(&o, "--restored-at"), "--restored-at")
                .map_err(|e| (2, e))?
                .ok_or_else(usage)?;
            let backup = ms(opt(&o, "--backup-ts"), "--backup-ts")
                .map_err(|e| (2, e))?
                .ok_or_else(usage)?;
            restore::mark_pending(Path::new(path), restored, backup)
                .map(|()| Out::Text(format!("restore_pending set (backup_ts {backup})")))
                .map_err(fail)
        }
        ["restore", "review", path, rest @ ..] => {
            let o = opts(&args[3..3 + rest.len()], &["--replaced", "--backup-ts"])
                .map_err(|e| (2, e))?;
            let backup = ms(opt(&o, "--backup-ts"), "--backup-ts").map_err(|e| (2, e))?;
            let (t, actions) = restore::review(
                Path::new(path),
                opt(&o, "--replaced").map(Path::new),
                backup,
            )
            .map_err(fail)?;
            Ok(if actions > 0 {
                Out::Problem(t)
            } else {
                Out::Text(t)
            })
        }
        ["restore", "changes", path, "--since", since] => {
            let lines =
                restore::changes(Path::new(path), Path::new(since), now_ms()).map_err(fail)?;
            Ok(if lines.is_empty() {
                Out::Text("no changes".into())
            } else {
                Out::Problem(lines.join("\n"))
            })
        }
        ["mds", "status", path] => text(mds::status(Path::new(path))),
        ["mds", "fetch", path, rest @ ..] => {
            let mut accept = false;
            let mut kv: Vec<String> = Vec::new();
            for a in rest {
                if *a == "--accept-terms" {
                    accept = true;
                } else {
                    kv.push((*a).to_owned());
                }
            }
            let o = opts(&kv, &["--url", "--policy"]).map_err(|e| (2, e))?;
            if !accept {
                return Err((
                    2,
                    "mds fetch needs --accept-terms: FIDO's Metadata Legal Terms \
                     (https://fidoalliance.org/metadata/metadata-legal-terms/) must be accepted first"
                        .into(),
                ));
            }
            text(mds::fetch_and_store(
                Path::new(path),
                opt(&o, "--url"),
                opt(&o, "--policy"),
            ))
        }
        ["mds", "import", path, blob, rest @ ..] => {
            let mut crls = Vec::new();
            let mut pol = None;
            let mut it = rest.iter();
            while let Some(k) = it.next() {
                let v = it
                    .next()
                    .ok_or_else(|| (2u8, format!("{k} needs a value")))?;
                match *k {
                    "--crl" => crls.push(*v),
                    "--policy" => pol = Some(*v),
                    _ => return Err((2, format!("unknown option {k}"))),
                }
            }
            text(mds::import(Path::new(path), blob, &crls, pol))
        }
        ["policy", "check", path] => text(policy::check(&read_small(path).map_err(fail)?)),
        ["policy", "anchor", path] => text(policy::anchor(&read_small(path).map_err(fail)?)),
        ["token", "new"] => text(token::new_token()),
        ["token", "hash", path] => text(token::token_hash(&read_small(path).map_err(fail)?)),
        _ => Err(usage()),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(Out::Text(t)) => {
            println!("{t}");
            ExitCode::SUCCESS
        }
        Ok(Out::Problem(t)) => {
            println!("{t}");
            ExitCode::from(4)
        }
        Err((code, e)) => {
            eprintln!("pvault-admin: {e}");
            ExitCode::from(code)
        }
    }
}
