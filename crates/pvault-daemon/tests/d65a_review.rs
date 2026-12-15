//! D65 review A: the proof tests, turned into regression tests of the fixes (synthetic data only).
//!
//! - `d65a_1_*`: with pairing v1/v2 the 6-character code was a short authentication string with no
//!   commitment, so a relay (a shadowed native host, X9) could grind the nonce it sent the extension
//!   until the extension's code equalled the daemon's. Pairing v2.1 (commit then reveal) puts the
//!   extension's nonce into the code; the extension commits to it in `pair_begin` and reveals it
//!   only after it got `pair_pending`. The relay must fix its `daemon_nonce'` before it learns the
//!   extension's nonce, so whatever it ground against a guess matches the real code only by chance.
//! - `d65a_4_*`: a daemon key file left empty/truncated (by a crash before the write was atomic) is
//!   moved aside and replaced by a new key, instead of failing every start.

#![cfg(unix)]

use std::time::Instant;

use p256::ecdsa::SigningKey;
use pvault_core::rng::{OsRng, SecureRng};
use pvault_daemon::nm::crypto::{self, DaemonKey};

fn fresh_public() -> Vec<u8> {
    loop {
        if let Ok(k) = SigningKey::from_slice(&OsRng.array::<32>().unwrap()) {
            return k.verifying_key().to_sec1_point(false).as_bytes().to_vec();
        }
    }
}

/// The relay's grind: the extension would show `pairing_code(ext, fake_daemon, pid', n', guess)`;
/// find `n'` whose first `chars` characters equal `target`'s. The relay has to guess the
/// extension's nonce: only its commitment is known when `n'` must be sent.
fn grind(
    ext: &[u8],
    fake_daemon: &[u8],
    pid: &[u8; 16],
    guess: &[u8; 32],
    target: &str,
    chars: usize,
    threads: u64,
) -> ([u8; 32], u64) {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    let done = Arc::new(AtomicBool::new(false));
    let tries = Arc::new(AtomicU64::new(0));
    let (tx, rx) = std::sync::mpsc::channel();
    let mut hs = Vec::new();
    for t in 0..threads {
        let (ext, fake, pid, guess, target) = (
            ext.to_vec(),
            fake_daemon.to_vec(),
            *pid,
            *guess,
            target.to_owned(),
        );
        let (done, tries, tx) = (done.clone(), tries.clone(), tx.clone());
        hs.push(std::thread::spawn(move || {
            let mut nonce = [0u8; 32];
            nonce[..8].copy_from_slice(&t.to_le_bytes());
            let mut i: u64 = 0;
            while !done.load(Ordering::Relaxed) {
                nonce[8..16].copy_from_slice(&i.to_le_bytes());
                let c = crypto::pairing_code(&ext, &fake, &pid, &nonce, &guess);
                if c.as_bytes()[..chars] == target.as_bytes()[..chars] {
                    done.store(true, Ordering::Relaxed);
                    let _ = tx.send(nonce);
                }
                i += 1;
                if i.is_multiple_of(4096) {
                    tries.fetch_add(4096, Ordering::Relaxed);
                }
            }
        }));
    }
    drop(tx);
    let n = rx.recv().unwrap();
    for h in hs {
        h.join().unwrap();
    }
    (n, tries.load(Ordering::Relaxed))
}

fn scenario(chars: usize, threads: u64) {
    // The real parties. The extension commits to its nonce in pair_begin (the relay sees only the
    // commitment) and reveals it after pair_pending.
    let ext_key = fresh_public();
    let ext_nonce: [u8; 32] = OsRng.array().unwrap();
    let ext_commit = crypto::pair_commit(&ext_nonce);
    let real_daemon = DaemonKey::load_or_create(tempfile::tempdir().unwrap().path()).unwrap();
    // The relay's own keys: E' towards the daemon, D' towards the extension.
    let relay_ext = fresh_public();
    let relay_daemon = fresh_public();
    // Daemon side: the relay committed to its own nonce e' in pair_begin{E', commit'}; the daemon
    // answered with its pairing id and nonce. The code the daemon expects is known to the relay.
    let relay_nonce: [u8; 32] = OsRng.array().unwrap();
    let pid: [u8; 16] = OsRng.array().unwrap();
    let nonce: [u8; 32] = OsRng.array().unwrap();
    let expected =
        crypto::pairing_code(&relay_ext, real_daemon.public(), &pid, &nonce, &relay_nonce);
    // Extension side: the relay answered hello with D' and must send pid', n' before the
    // extension reveals its nonce, so it grinds against a guess.
    let pid2: [u8; 16] = OsRng.array().unwrap();
    let guess: [u8; 32] = OsRng.array().unwrap();
    let t = Instant::now();
    let (n2, tries) = grind(
        &ext_key,
        &relay_daemon,
        &pid2,
        &guess,
        &expected,
        chars,
        threads,
    );
    let with_guess = crypto::pairing_code(&ext_key, &relay_daemon, &pid2, &n2, &guess);
    assert_eq!(
        with_guess[..chars],
        expected[..chars],
        "the grind itself works"
    );
    // The extension reveals its real nonce (the relay can't swap it: the commitment binds it),
    // and shows the code over it.
    assert!(crypto::commit_opens(&ext_commit, &ext_nonce));
    assert!(!crypto::commit_opens(&ext_commit, &guess));
    let shown = crypto::pairing_code(&ext_key, &relay_daemon, &pid2, &n2, &ext_nonce);
    eprintln!(
        "D65A-1 (fixed): ground {chars} chars against a guessed nonce in ~{tries} hashes ({:?}); \
         the extension shows {shown}, the daemon expects {expected}",
        t.elapsed()
    );
    // A match now has probability 32^-chars (2^-20 for 4 characters).
    assert_ne!(
        shown[..chars],
        expected[..chars],
        "the code depends on the nonce revealed after the relay committed"
    );
}

/// 4 of the 6 characters (20 bits) in a debug build: seconds. Fixed: the ground value no longer
/// matches.
#[test]
fn d65a_1_relay_grinds_the_pairing_code_4_chars() {
    scenario(4, 4);
}

/// The full 6 characters (30 bits). `cargo test --release --test d65a_review -- --ignored`: well
/// under the 2-minute pairing window, and still useless against v2.1.
#[test]
#[ignore = "slow in a debug build (~2^30 SHA-256)"]
fn d65a_1_relay_grinds_the_pairing_code_full() {
    scenario(crypto::CODE_LEN, 6);
}

/// A key file left empty by a crash (before the write was atomic) is moved aside and replaced.
#[test]
fn d65a_4_truncated_daemon_key_file_is_permanent() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(crypto::KEY_FILE), b"").unwrap();
    let k = DaemonKey::load_or_create(dir.path()).expect("a new key");
    for _ in 0..3 {
        assert_eq!(
            DaemonKey::load_or_create(dir.path()).unwrap().public(),
            k.public(),
            "the new key is kept"
        );
    }
    let names: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert!(
        names
            .iter()
            .any(|n| n.starts_with(&format!("{}.corrupt-", crypto::KEY_FILE))),
        "the damaged file is kept aside: {names:?}"
    );
    assert!(!names.iter().any(|n| n.contains(".tmp-")), "{names:?}");
    // Truncated in the middle: the same.
    let der = std::fs::read(dir.path().join(crypto::KEY_FILE)).unwrap();
    std::fs::write(dir.path().join(crypto::KEY_FILE), &der[..der.len() / 2]).unwrap();
    let k2 = DaemonKey::load_or_create(dir.path()).unwrap();
    assert_ne!(k2.public(), k.public());
    use std::os::unix::fs::PermissionsExt as _;
    let mode = std::fs::metadata(dir.path().join(crypto::KEY_FILE))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
}
