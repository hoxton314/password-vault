//! Checks the Windows TPM path (Platform Crypto Provider) end to end and times it — the Windows
//! counterpart of `pvault-native/examples/tpm-check.rs`.
//!
//! ```text
//! tpm-check.exe [--rounds N] [--wrong-pins N] [--list]
//! ```
//!
//! Steps: probe PCP (TPM 2.0), create an ECDSA P-256 key, export it, sign N times (each verified
//! in-process with `p256`, low-S checked), reopen it by name, delete it; create an RSA-2048 key
//! with a PIN, encrypt 32 bytes, reopen with the PIN and decrypt, delete it. Every key it makes is
//! deleted again (names `PasswordVault-sign-ffff…` / `PasswordVault-quick-ffff…`, so they can't
//! collide with a real device's).
//!
//! `--wrong-pins N` then makes a fresh quick key and tries N wrong PINs, printing each raw HRESULT:
//! `0x8028008E`/`0x8028098E` (`TPM_20_E_AUTH_FAIL`) or `0x80290408` (PCP auth failed) = counted by
//! the TPM's dictionary-attack logic, `0x802800A2` (`TPM_20_E_BAD_AUTH`) = the key is `noDA` (wrong
//! PINs NOT counted — report this), `0x80280921` / `0x80290409` = TPM locked out. Each wrong PIN
//! costs one DA try on this TPM (Windows provisions TPM 2.0 with a threshold of 32 and one try back
//! every 10 minutes; not Linux's 2 hours), so keep N small (e.g. 3) and compare `LockoutCount`
//! in an **elevated** PowerShell `Get-Tpm` before and after. `--list` prints any leftover
//! `PasswordVault-*` PCP keys of this user and exits.
//!
//! The PIN is synthetic (`$PVAULT_TPM_CHECK_PIN`, default a fixed test value) and never printed.

#[cfg(not(windows))]
fn main() {
    eprintln!("tpm-check is Windows only");
    std::process::exit(2);
}

#[cfg(windows)]
fn main() {
    win::main();
}

#[cfg(windows)]
mod win {
    use std::time::{Duration, Instant};

    use p256::ecdsa::signature::hazmat::PrehashVerifier;
    use pvault_win::ncrypt::{
        KEY_PREFIX, NcryptError, Pin, QuickKey, SignKey, list_keys, normalize_low_s, probe,
        quick_key_name, sign_key_name,
    };
    use sha2::{Digest, Sha256};

    fn ms(d: Duration) -> String {
        format!("{:.1} ms", d.as_secs_f64() * 1000.0)
    }

    fn fail(step: &str, e: &NcryptError) -> ! {
        eprintln!("tpm-check: {step}: {e} ({:?})", e.kind());
        std::process::exit(1);
    }

    fn pin() -> String {
        std::env::var("PVAULT_TPM_CHECK_PIN").unwrap_or_else(|_| "8642-test".into())
    }

    pub fn main() {
        let mut rounds = 20u32;
        let mut wrong = 0u32;
        let mut args = std::env::args().skip(1);
        while let Some(a) = args.next() {
            match a.as_str() {
                "--rounds" => {
                    rounds = args
                        .next()
                        .and_then(|n| n.parse().ok())
                        .expect("--rounds N")
                }
                "--wrong-pins" => {
                    wrong = args
                        .next()
                        .and_then(|n| n.parse().ok())
                        .expect("--wrong-pins N")
                }
                "--list" => {
                    match list_keys(KEY_PREFIX) {
                        Ok(k) if k.is_empty() => println!("no PasswordVault keys"),
                        Ok(k) => k.iter().for_each(|n| println!("{n}")),
                        Err(e) => fail("list", &e),
                    }
                    return;
                }
                _ => {
                    eprintln!("usage: tpm-check [--rounds N] [--wrong-pins N] [--list]");
                    std::process::exit(2);
                }
            }
        }

        let t = Instant::now();
        let info = probe().unwrap_or_else(|e| fail("probe (no TPM 2.0?)", &e));
        println!("probe: {} ({})", info.platform_type, ms(t.elapsed()));

        // --- device signing key ---
        let name = sign_key_name(&[0xff; 16]);
        let t = Instant::now();
        let key = SignKey::create(&name).unwrap_or_else(|e| fail("create ECDSA P-256", &e));
        println!("sign key: create {}", ms(t.elapsed()));
        let pk = key.public_key().unwrap_or_else(|e| fail("export", &e));
        let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(&pk).expect("public key");
        let mut total = Duration::ZERO;
        let mut high_s = 0;
        for i in 0..rounds {
            let digest: [u8; 32] = Sha256::digest(format!("pvault tpm-check {i}")).into();
            let t = Instant::now();
            let raw = key
                .sign_digest(&digest)
                .unwrap_or_else(|e| fail("sign", &e));
            total += t.elapsed();
            let low = normalize_low_s(&raw).expect("signature scalars");
            if low != raw {
                high_s += 1;
            }
            let sig = p256::ecdsa::Signature::from_slice(&low).expect("signature");
            vk.verify_prehash(&digest, &sig)
                .expect("PCP signature verifies");
        }
        println!(
            "sign key: {rounds} signatures verified, avg {} ({high_s} were high-S and normalised)",
            ms(total / rounds.max(1))
        );
        drop(key);
        let t = Instant::now();
        let again = SignKey::open(&name).unwrap_or_else(|e| fail("reopen", &e));
        assert_eq!(
            again.public_key().unwrap_or_else(|e| fail("export", &e)),
            pk
        );
        println!("sign key: reopen {}", ms(t.elapsed()));
        again.delete().unwrap_or_else(|e| fail("delete", &e));
        println!("sign key: deleted");

        // --- quick unlock key ---
        let p = Pin::new(&pin()).unwrap_or_else(|_| {
            eprintln!("tpm-check: PIN must be 4-128 characters");
            std::process::exit(2)
        });
        let qname = quick_key_name(&[0xff; 16]);
        let t = Instant::now();
        let q = QuickKey::create(&qname, &p).unwrap_or_else(|e| fail("create RSA-2048 + PIN", &e));
        println!("quick key: create (RSA-2048 keygen) {}", ms(t.elapsed()));
        let secret = [0x5au8; 32];
        let t = Instant::now();
        let ct = q.encrypt(&secret).unwrap_or_else(|e| fail("encrypt", &e));
        println!("quick key: wrap {}", ms(t.elapsed()));
        drop(q);
        let t = Instant::now();
        let back = QuickKey::open(&qname, &p)
            .and_then(|k| k.decrypt(&ct))
            .unwrap_or_else(|e| fail("unwrap with the right PIN", &e));
        assert_eq!(*back, secret, "round trip");
        println!("quick key: unwrap (right PIN) {}", ms(t.elapsed()));

        if wrong > 0 {
            let bad = Pin::new(&format!("{}-wrong", pin())).expect("PIN");
            for i in 1..=wrong {
                let t = Instant::now();
                match QuickKey::open(&qname, &bad).and_then(|k| k.decrypt(&ct)) {
                    Ok(_) => println!("wrong PIN {i}: ACCEPTED (bug!)"),
                    Err(e) => {
                        println!("wrong PIN {i}: {e} -> {:?} ({})", e.kind(), ms(t.elapsed()))
                    }
                }
            }
            match QuickKey::open(&qname, &p).and_then(|k| k.decrypt(&ct)) {
                Ok(_) => println!("right PIN after the wrong ones: accepted"),
                Err(e) => println!("right PIN after the wrong ones: {e} -> {:?}", e.kind()),
            }
            println!("compare `Get-Tpm` LockoutCount (elevated PowerShell) with its value before");
        }
        QuickKey::open(&qname, &p)
            .and_then(QuickKey::delete)
            .unwrap_or_else(|e| fail("delete quick key", &e));
        println!("quick key: deleted");
    }
}
