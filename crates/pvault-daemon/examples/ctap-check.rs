//! Hardware check of the YubiKey path through the daemon's real seam (`CtapKeys`, libfido2),
//! fully offline: no server, nothing stored on the key (rk = false), nothing written to disk.
//!
//! ```text
//! ctap-check info     # keys, PIN retries (no touch, no PIN)
//! ctap-check run      # register (PIN, touch) → assert (PIN, touch) → approval with PIN (PIN,
//!                     # touch, touch: makes the approval key) → 2 touch-only approvals
//! ctap-check select   # two keys plugged in: touch one; prints which was picked
//! ctap-check cancel   # a waiting touch is cancelled, twice (no touch, no PIN)
//! ```
//!
//! The PIN is read from the terminal without echo and never printed. Output is non-secret.

use std::io::{BufRead, Write};

use pvault_core::client::{LINUX_ORIGIN, RP_ID};
use pvault_core::device::P256PublicKey;
use pvault_core::device::approval::{ApprovalKey, verify_approval_assertion};
use pvault_core::encoding::{decode_b64url, encode_b64url};
use pvault_core::rng::{OsRng, SecureRng};
use pvault_core::secret::SecretString;
use pvault_daemon::backend::ctap::CtapKeys;
use pvault_daemon::backend::{SecurityKeys, TouchApproval, TouchOutcome};
use pvault_native::ctap::{AuthData, Ctap};
use serde_json::json;

type Res<T> = Result<T, String>;

fn read_pin() -> Res<SecretString> {
    eprint!("YubiKey PIN (not shown): ");
    let _ = std::io::stderr().flush();
    let stty = |arg: &str| {
        std::process::Command::new("stty")
            .arg(arg)
            .stdin(std::process::Stdio::inherit())
            .status()
    };
    let _ = stty("-echo");
    let mut line = String::new();
    let r = std::io::stdin().lock().read_line(&mut line);
    let _ = stty("echo");
    eprintln!();
    r.map_err(|e| e.to_string())?;
    let pin = SecretString::from_str_copy(line.trim_end_matches(['\r', '\n']));
    zeroize::Zeroize::zeroize(&mut line);
    Ok(pin)
}

fn rand32() -> [u8; 32] {
    OsRng.array::<32>().expect("rng")
}

fn step(n: &str, what: &str) {
    eprintln!("\n== {n}: {what}");
}

fn info() -> Res<()> {
    let ctap = Ctap::system();
    let devs = ctap.devices().map_err(|e| e.to_string())?;
    println!("FIDO devices: {}", devs.len());
    for d in &devs {
        println!("- {d}");
    }
    match ctap.pin_retries() {
        Ok(n) => println!("PIN retries (lowest): {n}"),
        Err(e) => println!("PIN retries: {e}"),
    }
    Ok(())
}

fn select() -> Res<()> {
    let ctap = Ctap::system();
    let n = ctap.devices().map_err(|e| e.to_string())?.len();
    println!("{n} keys plugged in; touch the one you want (the others stop then)");
    let t0 = std::time::Instant::now();
    match ctap.choose() {
        Ok(_) => println!("RESULT: picked a key after {:?}", t0.elapsed()),
        Err(e) => println!("RESULT: {e}"),
    }
    Ok(())
}

/// Cancels a request that waits for a touch, twice in a row: the key must stop blinking at once
/// and take the second request (D114: a fingerprint match ends the touch).
fn cancel() -> Res<()> {
    println!("don't touch the key: it blinks and stops after 2 s, twice");
    let ctap = std::sync::Arc::new(Ctap::system());
    for round in 1..=2 {
        let c = ctap.clone();
        let t0 = std::time::Instant::now();
        // An id no key holds: the key blinks, then would say "no credentials".
        let waiting = std::thread::spawn(move || {
            c.approval_touch(&[rand32().to_vec()], &rand32())
                .map(|_| ())
        });
        std::thread::sleep(std::time::Duration::from_secs(2));
        ctap.cancel();
        let r = waiting.join().map_err(|_| "thread")?;
        println!("RESULT {round}: {r:?} after {:?}", t0.elapsed());
    }
    Ok(())
}

fn run() -> Res<()> {
    let keys = CtapKeys::system();
    let pin = read_pin()?;
    let user = rand32();

    step("1/5", "register (touch when it blinks)");
    let opts = json!({
        "rp": {"id": RP_ID, "name": "Password Vault"},
        "user": {"id": encode_b64url(&user[..16]), "name": "ctap-check", "displayName": "ctap-check"},
        "challenge": encode_b64url(&rand32()),
        "pubKeyCredParams": [{"type": "public-key", "alg": -7}, {"type": "public-key", "alg": -8}],
        "authenticatorSelection": {"userVerification": "required", "residentKey": "discouraged"},
        "attestation": "direct",
        "extensions": {"credentialProtectionPolicy": "userVerificationRequired",
                       "enforceCredentialProtectionPolicy": true},
    });
    let reg = keys
        .register(&opts, LINUX_ORIGIN, &pin)
        .map_err(|e| format!("register: {e}"))?;
    let id = decode_b64url(reg["rawId"].as_str().unwrap_or_default()).map_err(|_| "rawId")?;
    let ao = decode_b64url(
        reg["response"]["attestationObject"]
            .as_str()
            .unwrap_or_default(),
    )
    .map_err(|_| "attestationObject")?;
    let ao: ciborium::Value = ciborium::from_reader(ao.as_slice()).map_err(|_| "CBOR")?;
    let ad = ao
        .as_map()
        .and_then(|m| {
            m.iter()
                .find(|(k, _)| k.as_text() == Some("authData"))
                .and_then(|(_, v)| v.as_bytes().cloned())
        })
        .ok_or("no authData")?;
    let ad = AuthData::parse(&ad).map_err(|e| e.to_string())?;
    println!(
        "registered: credential {} bytes, flags 0x{:02x}, credProtect {:?}, counter {}",
        id.len(),
        ad.flags,
        ad.cred_protect,
        ad.sign_count
    );

    step("2/5", "assert with PIN (touch when it blinks)");
    let ropts = json!({
        "challenge": encode_b64url(&rand32()), "rpId": RP_ID,
        "allowCredentials": [{"type": "public-key", "id": encode_b64url(&id)}],
        "userVerification": "required",
    });
    let a = keys
        .assert(&ropts, LINUX_ORIGIN, &pin)
        .map_err(|e| format!("assert: {e}"))?;
    let ad = decode_b64url(
        a["response"]["authenticatorData"]
            .as_str()
            .unwrap_or_default(),
    )
    .map_err(|_| "authenticatorData")?;
    let ad = AuthData::parse(&ad).map_err(|e| e.to_string())?;
    println!(
        "asserted: flags 0x{:02x} (UP+UV = 0x05), counter {}",
        ad.flags, ad.sign_count
    );

    step(
        "3/5",
        "approval with PIN: touch once for the approval, once more to make the approval key",
    );
    let mut req = TouchApproval {
        rp_id: RP_ID.into(),
        credential_ids: vec![id.clone()],
        challenge: rand32(),
        origin: LINUX_ORIGIN.into(),
        approval_ids: vec![],
        create_approval_key: true,
    };
    match keys.approve_with_touch(&req, None) {
        Err(pvault_daemon::backend::KeyError::PinRequired) => {
            println!("touch-only without an approval key: PIN required (expected)")
        }
        other => println!("UNEXPECTED without an approval key: {other:?}"),
    }
    let out = keys
        .approve_with_touch(&req, Some(&pin))
        .map_err(|e| format!("approval with PIN: {e}"))?;
    let TouchOutcome::Verified {
        created: Some(new), ..
    } = out
    else {
        return Err(format!("no approval key made: {out:?}"));
    };
    let mut ak = ApprovalKey {
        server_credential_id: id.clone(),
        credential_id: new.credential_id.clone(),
        public_key: P256PublicKey::from_sec1_uncompressed(&new.public_key)
            .map_err(|e| e.code().to_string())?,
        sign_count: new.sign_count,
    };
    println!("approval key made (counter {})", ak.sign_count);

    for (i, n) in ["4/5", "5/5"].iter().enumerate() {
        step(n, "touch-only approval (no PIN; touch when it blinks)");
        req.challenge = rand32();
        req.approval_ids = vec![ak.credential_id.clone()];
        let out = keys
            .approve_with_touch(&req, None)
            .map_err(|e| format!("touch approval {}: {e}", i + 1))?;
        let TouchOutcome::ApprovalKey {
            authenticator_data,
            signature,
            ..
        } = out
        else {
            return Err(format!("unexpected answer: {out:?}"));
        };
        let c = verify_approval_assertion(&ak, &req.challenge, &authenticator_data, &signature)
            .map_err(|e| format!("approval did NOT verify: {}", e.code()))?;
        println!("touch approval VERIFIED, counter {} -> {c}", ak.sign_count);
        ak.sign_count = c;
    }
    println!("\nRESULT: OK");
    Ok(())
}

fn main() {
    let r = match std::env::args().nth(1).as_deref() {
        Some("info") => info(),
        Some("run") => run(),
        Some("select") => select(),
        Some("cancel") => cancel(),
        _ => Err("usage: ctap-check info|run|select|cancel".into()),
    };
    if let Err(e) = r {
        println!("RESULT: FAILED: {e}");
        std::process::exit(1);
    }
}
