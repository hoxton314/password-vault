//! Checks the TPM path end to end and times it (threat-model OPEN-10: measure on the desktop).
//!
//! ```text
//! tpm-check [--tcti <conf>] [--rounds N] [--spend-da-try]
//! ```
//!
//! Default target: `/dev/tpmrm0`. Steps: detect (and DA counters), create a signing key, reload it
//! from its blob, sign + verify with core, seal + unseal a quick-unlock record with core. Nothing is
//! kept: the key blobs live only in this process.
//!
//! The PIN is synthetic: `$PVAULT_TPM_CHECK_PIN` (tests) or a random one made here. It is never
//! printed. `--spend-da-try` also tries one wrong PIN, which costs one TPM dictionary-attack try (it
//! comes back after `TPM_PT_LOCKOUT_INTERVAL`).

use std::time::{Duration, Instant};

use pvault_core::client::DeviceSigner;
use pvault_core::device::{
    DeviceLoginMessage, DevicePublicKey, LocalUnlockContext, Purpose, SignAlg,
};
use pvault_core::encoding::{AccountId, DeviceId};
use pvault_core::kdf::{KdfParams, Kek};
use pvault_core::rng::{OsRng, SecureRng};
use pvault_native::tpm::{
    TpmError, TpmSigner, TpmTarget, UnlockPin, current_boot_id, da_status, open_quick_unlock,
    probe, seal_quick_unlock,
};

fn ms(d: Duration) -> String {
    format!("{:.1} ms", d.as_secs_f64() * 1000.0)
}

fn fail(step: &str, e: &TpmError) -> ! {
    eprintln!("tpm-check: {step}: {e} ({})", e.code());
    std::process::exit(1);
}

fn synthetic_pin() -> UnlockPin {
    if let Ok(p) = std::env::var("PVAULT_TPM_CHECK_PIN") {
        return UnlockPin::new(p.as_bytes()).unwrap_or_else(|e| fail("PIN", &e));
    }
    let mut raw = [0u8; 8];
    OsRng.try_fill(&mut raw).expect("rng");
    let digits: Vec<u8> = raw.iter().map(|b| b'0' + b % 10).collect();
    UnlockPin::new(&digits).unwrap_or_else(|e| fail("PIN", &e))
}

fn main() {
    let mut target = TpmTarget::default();
    let mut rounds = 20u32;
    let mut spend_da_try = false;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--tcti" => target = TpmTarget::Tcti(args.next().expect("--tcti <conf>")),
            "--rounds" => {
                rounds = args
                    .next()
                    .and_then(|n| n.parse().ok())
                    .expect("--rounds N")
            }
            "--spend-da-try" => spend_da_try = true,
            _ => {
                eprintln!("usage: tpm-check [--tcti <conf>] [--rounds N] [--spend-da-try]");
                std::process::exit(2);
            }
        }
    }

    // 1. Detect.
    let t = Instant::now();
    let info = match probe(&target) {
        Ok(i) => i,
        Err(e) if e.is_unavailable() => {
            println!("TPM: unavailable ({e}) -> software signer, MP-only unlock");
            return;
        }
        Err(e) => fail("probe", &e),
    };
    println!(
        "TPM: {} fw {:#x}.{:#x}, probe {}",
        info.manufacturer,
        info.firmware.0,
        info.firmware.1,
        ms(t.elapsed())
    );
    let da = info.da;
    println!(
        "DA: counter {}/{} ({} left), interval {} s, recovery {} s, in_lockout {}, ownerAuth {}, lockoutAuth {}",
        da.counter,
        da.max_tries,
        da.tries_left(),
        da.interval_s,
        da.recovery_s,
        da.in_lockout,
        da.owner_auth_set,
        da.lockout_auth_set
    );

    // 2. Signing key.
    let t = Instant::now();
    let signer = TpmSigner::create(&target).unwrap_or_else(|e| fail("create signer", &e));
    println!("signer create (incl. load): {}", ms(t.elapsed()));
    println!(
        "signer blob {} B, public key {}",
        signer.key_blob().len(),
        pvault_core::client::key_fingerprint_text(&signer.public_key())
    );
    // Drop the first handle before reloading: a simulator without a resource manager has only three
    // object slots.
    let blob = signer.key_blob().to_vec();
    drop(signer);
    let t = Instant::now();
    let signer = TpmSigner::load(&target, &blob).unwrap_or_else(|e| fail("load signer", &e));
    println!("signer load from blob: {}", ms(t.elapsed()));

    let pk = DevicePublicKey::from_bytes(SignAlg::P256, &signer.public_key()).expect("pk");
    let msg = DeviceLoginMessage::new(
        SignAlg::P256,
        Purpose::Unlock,
        [3; 32],
        AccountId::from_bytes([1; 16]),
        DeviceId::from_bytes([2; 16]),
        None,
    )
    .expect("message");
    let bytes = msg.encode();
    let t = Instant::now();
    let sig = signer.sign(&bytes).expect("sign");
    let first = t.elapsed();
    msg.verify(&pk, &sig).expect("core verify");
    let t = Instant::now();
    for _ in 0..rounds {
        let sig = signer.sign(&bytes).expect("sign");
        msg.verify(&pk, &sig).expect("core verify");
    }
    println!(
        "sign: first {}, then {} avg over {rounds} (core verify ok, low-S)",
        ms(first),
        ms(t.elapsed() / rounds.max(1))
    );

    drop(signer);

    // 3. Quick unlock.
    let pin = synthetic_pin();
    let kek = Kek::random(&mut OsRng).expect("rng");
    let ctx = LocalUnlockContext {
        account_id: AccountId::from_bytes([1; 16]),
        device_id: DeviceId::from_bytes([2; 16]),
        user_key_epoch: 1,
        kdf_params: KdfParams::new(65_536, 3, [4; 16]),
    };
    let boot = current_boot_id().unwrap_or_else(|e| fail("boot_id", &e));
    let t = Instant::now();
    let stored = seal_quick_unlock(&target, &kek, &ctx, &pin, &boot, u64::MAX)
        .unwrap_or_else(|e| fail("seal", &e));
    println!("seal: {} (stored {} B)", ms(t.elapsed()), stored.len());
    let t = Instant::now();
    let back = open_quick_unlock(&target, &stored, &ctx, &pin, &boot, 0)
        .unwrap_or_else(|e| fail("unseal", &e));
    println!("unseal (open_quick_unlock): {}", ms(t.elapsed()));
    assert!(back == kek, "KEK round trip");
    println!("quick unlock round trip ok");

    if spend_da_try {
        let wrong = UnlockPin::new(b"not-the-pin").expect("pin");
        match open_quick_unlock(&target, &stored, &ctx, &wrong, &boot, 0) {
            Err(TpmError::WrongPin { tries_left }) => {
                println!("wrong PIN refused, TPM tries left: {tries_left:?}");
            }
            Err(e) => fail("wrong PIN", &e),
            Ok(_) => {
                eprintln!("tpm-check: a wrong PIN unsealed!");
                std::process::exit(1);
            }
        }
    }
    match da_status(&target) {
        Ok(d) => println!("DA after: counter {}/{}", d.counter, d.max_tries),
        Err(e) => fail("da_status", &e),
    }
}
