//! Argon2id timings for the v1 parameter freeze (crypto.md §2.2, §2.3, OPEN-1, OPEN-3).
//!
//! ```sh
//! cargo run --release -p pvault-core --example kdf_bench          # 5 runs each
//! cargo run --release -p pvault-core --example kdf_bench -- 10    # 10 runs each
//! ```
//!
//! Times the production path (`new_record_for_signup_or_change` → `derive_auth_key_and_kek`, i.e. NFC + Argon2id +
//! HKDF) at the default and the ceiling, and the server's `AuthHash`. Prints milliseconds only;
//! the password and keys are synthetic and never printed.

use std::time::{Duration, Instant};

use pvault_core::encoding::AccountId;
use pvault_core::kdf::server::{SERVER_M_KIB, SERVER_T, auth_hash};
use pvault_core::kdf::{
    AuthKey, CEILING_M_KIB, CEILING_T, DEFAULT_M_KIB, DEFAULT_T, FLOOR_M_KIB, FLOOR_T,
    derive_auth_key_and_kek, new_record_for_signup_or_change,
};
use pvault_core::rng::OsRng;
use pvault_core::secret::SecretString;

fn report(label: &str, mut times: Vec<Duration>) {
    times.sort();
    let ms = |d: Duration| d.as_secs_f64() * 1000.0;
    println!(
        "{label:<44} min {:>8.1} ms   median {:>8.1} ms   max {:>8.1} ms   (n={})",
        ms(times[0]),
        ms(times[times.len() / 2]),
        ms(times[times.len() - 1]),
        times.len()
    );
}

fn main() {
    let runs: usize = std::env::args()
        .nth(1)
        .and_then(|a| a.parse().ok())
        .unwrap_or(5)
        .max(1);
    if cfg!(debug_assertions) {
        println!("warning: debug build; use --release for numbers that mean anything");
    }
    println!(
        "floor {FLOOR_M_KIB} KiB / t={FLOOR_T}; default {DEFAULT_M_KIB} KiB / t={DEFAULT_T}; \
         ceiling {CEILING_M_KIB} KiB / t={CEILING_T}; p=1"
    );

    let account = AccountId::from_bytes([0x5a; 16]);
    let mp = SecretString::from_str_copy("synthetic benchmark pass phrase, not a real one");

    for (label, m, t) in [
        (
            "client MK + split, default (64 MiB, t=3)",
            DEFAULT_M_KIB,
            DEFAULT_T,
        ),
        (
            "client MK + split, ceiling (256 MiB, t=10)",
            CEILING_M_KIB,
            CEILING_T,
        ),
    ] {
        let checked = new_record_for_signup_or_change(&account, m, t, None, &mut OsRng)
            .expect("within bounds");
        let mut times = Vec::with_capacity(runs);
        for _ in 0..runs {
            let start = Instant::now();
            let keys = derive_auth_key_and_kek(&mp, &checked).expect("derive");
            times.push(start.elapsed());
            drop(keys);
        }
        report(label, times);
    }

    let key = AuthKey::random(&mut OsRng).expect("rng");
    let mut times = Vec::with_capacity(runs);
    for _ in 0..runs {
        let start = Instant::now();
        let phc = auth_hash(&key, &mut OsRng).expect("hash");
        times.push(start.elapsed());
        drop(phc);
    }
    report(
        &format!("server AuthHash ({SERVER_M_KIB} KiB, t={SERVER_T})"),
        times,
    );
}
