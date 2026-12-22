//! TPM tests (feature `tpm`). They need a TPM and skip cleanly without one:
//!
//! - default: each test starts its own `swtpm` (from `$PVAULT_SWTPM` or `PATH`) on free localhost
//!   ports with a fresh state dir, so DA counters and seeds are per test;
//! - `PVAULT_TEST_TCTI=<tcti>` (e.g. `device:/dev/tpmrm0`) uses that TPM instead. On a real TPM the
//!   tests that spend DA tries (wrong PINs, lockout) run only with `PVAULT_TEST_TPM_DA=1`, because
//!   the lockout counter is shared with everything else on the machine.
//!
//! With `PVAULT_REQUIRE_SWTPM=1` a missing TPM fails the test instead of skipping it (CI).
//!
//! Test PINs are synthetic and never printed.

use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use pvault_core::client::DeviceSigner;
use pvault_core::device::{
    DeviceLoginMessage, DevicePublicKey, LocalUnlockContext, LocalWrapKey, Purpose, SignAlg,
};
use pvault_core::encoding::{AccountId, DeviceId};
use pvault_core::kdf::{KdfParams, Kek};
use pvault_core::rng::OsRng;
use pvault_native::tpm::{
    AttestationKey, TpmApprovalKey, TpmError, TpmSigner, TpmTarget, TpmUnlockKey, UnlockPin,
    da_status, open_quick_unlock, probe, read_ek, seal_quick_unlock,
};

struct Tpm {
    target: TpmTarget,
    /// A private swtpm (DA tests are safe on it).
    own: bool,
    child: Option<Child>,
    _dir: Option<tempfile::TempDir>,
}

impl Drop for Tpm {
    fn drop(&mut self) {
        if let Some(c) = self.child.as_mut() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn swtpm_binary() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("PVAULT_SWTPM") {
        return Some(PathBuf::from(p));
    }
    std::env::var_os("PATH").and_then(|path| {
        std::env::split_paths(&path)
            .map(|d| d.join("swtpm"))
            .find(|p| p.is_file())
    })
}

/// Two consecutive free ports (swtpm's TCTI uses `port` for commands, `port + 1` for control).
fn free_port_pair() -> u16 {
    loop {
        let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let p = l.local_addr().unwrap().port();
        if p < u16::MAX && TcpListener::bind((Ipv4Addr::LOCALHOST, p + 1)).is_ok() {
            return p;
        }
    }
}

fn start_swtpm(bin: &PathBuf) -> Tpm {
    for _ in 0..5 {
        let dir = tempfile::tempdir().unwrap();
        let port = free_port_pair();
        let child = Command::new(bin)
            .args(["socket", "--tpm2", "--tpmstate"])
            .arg(format!("dir={}", dir.path().display()))
            .arg("--server")
            .arg(format!("type=tcp,port={port},bindaddr=127.0.0.1"))
            .arg("--ctrl")
            .arg(format!("type=tcp,port={},bindaddr=127.0.0.1", port + 1))
            .args(["--flags", "not-need-init,startup-clear"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("start swtpm");
        let mut tpm = Tpm {
            target: TpmTarget::Tcti(format!("swtpm:host=127.0.0.1,port={port}")),
            own: true,
            child: Some(child),
            _dir: Some(dir),
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_ok()
                && TcpStream::connect((Ipv4Addr::LOCALHOST, port + 1)).is_ok()
            {
                return tpm;
            }
            if let Some(Ok(Some(_))) = tpm.child.as_mut().map(Child::try_wait) {
                break; // lost a port race; try again
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        drop(tpm);
    }
    panic!("swtpm did not come up");
}

/// `PVAULT_REQUIRE_SWTPM=1` (CI's `tpm` job): no TPM to test with is a failure, not a skip.
fn skip_allowed() -> bool {
    !std::env::var("PVAULT_REQUIRE_SWTPM").is_ok_and(|v| v == "1")
}

/// A TPM for this test, or `None` (test skipped) when there is none.
fn tpm(test: &str) -> Option<Tpm> {
    if let Ok(tcti) = std::env::var("PVAULT_TEST_TCTI") {
        return Some(Tpm {
            target: TpmTarget::Tcti(tcti),
            own: false,
            child: None,
            _dir: None,
        });
    }
    match swtpm_binary() {
        Some(bin) => Some(start_swtpm(&bin)),
        None => {
            assert!(
                skip_allowed(),
                "{test}: no swtpm, and PVAULT_REQUIRE_SWTPM=1"
            );
            eprintln!("{test}: skipped (no swtpm on PATH / PVAULT_SWTPM, no PVAULT_TEST_TCTI)");
            None
        }
    }
}

fn da_tests_allowed(t: &Tpm) -> bool {
    t.own || std::env::var("PVAULT_TEST_TPM_DA").is_ok_and(|v| v == "1")
}

fn pin(s: &str) -> UnlockPin {
    UnlockPin::new(s.as_bytes()).unwrap()
}

fn unlock_ctx() -> LocalUnlockContext {
    LocalUnlockContext {
        account_id: AccountId::from_bytes([1; 16]),
        device_id: DeviceId::from_bytes([2; 16]),
        user_key_epoch: 3,
        kdf_params: KdfParams::new(65_536, 3, [4; 16]),
    }
}

#[test]
fn probe_reports_the_tpm() {
    let Some(t) = tpm("probe_reports_the_tpm") else {
        return;
    };
    let info = probe(&t.target).unwrap();
    assert!(!info.manufacturer.is_empty());
    assert!(info.da.max_tries > 0);
    assert!(!info.da.owner_auth_set);
}

#[test]
fn signer_signs_device_messages_and_reloads() {
    let Some(t) = tpm("signer_signs_device_messages_and_reloads") else {
        return;
    };
    let signer = TpmSigner::create(&t.target).unwrap();
    assert_eq!(signer.sign_alg(), SignAlg::P256);
    let pk = DevicePublicKey::from_bytes(SignAlg::P256, &signer.public_key()).unwrap();

    let acct = AccountId::from_bytes([1; 16]);
    let dev = DeviceId::from_bytes([2; 16]);
    let msg =
        DeviceLoginMessage::new(SignAlg::P256, Purpose::Unlock, [3; 32], acct, dev, None).unwrap();
    // Many signatures, so a high-S one would turn up if normalisation were missing; core refuses
    // high-S in verify.
    for i in 0..16u8 {
        let mut m = msg.encode();
        m.push(i);
        let sig = signer.sign(&m).unwrap();
        match &pk {
            DevicePublicKey::P256(p) => p.verify(&m, &sig).unwrap(),
            DevicePublicKey::Ed25519(_) => unreachable!(),
        }
    }
    msg.verify(&pk, &signer.sign(&msg.encode()).unwrap())
        .unwrap();

    // The blob reloads to the same key, and the reloaded signer works.
    let again = TpmSigner::load(&t.target, signer.key_blob()).unwrap();
    assert_eq!(again.public_key(), signer.public_key());
    msg.verify(&pk, &again.sign(&msg.encode()).unwrap())
        .unwrap();

    // Not a different-kind blob, not garbage.
    assert!(matches!(
        TpmSigner::load(&t.target, b"pvtpm\x01\x02\x00\x00\x00\x00"),
        Err(TpmError::Malformed(_))
    ));
}

#[test]
fn blobs_do_not_work_on_another_tpm() {
    let Some(a) = tpm("blobs_do_not_work_on_another_tpm") else {
        return;
    };
    if !a.own {
        return; // needs two independent TPMs
    }
    let b = tpm("blobs_do_not_work_on_another_tpm").unwrap();
    let signer = TpmSigner::create(&a.target).unwrap();
    let e = TpmSigner::load(&b.target, signer.key_blob()).unwrap_err();
    assert!(matches!(e, TpmError::KeyUnusable), "{e}");

    let key = LocalWrapKey::random(&mut OsRng).unwrap();
    let wrap = TpmUnlockKey::new(a.target.clone())
        .seal(&key, &pin("246810"))
        .unwrap();
    let e = TpmUnlockKey::new(b.target.clone())
        .unseal(&wrap, &pin("246810"))
        .unwrap_err();
    assert!(matches!(e, TpmError::KeyUnusable), "{e}");
    assert!(e.discards_quick_unlock());
}

#[test]
fn policy_digest_matches_a_trial_session() {
    use std::str::FromStr;
    use tss_esapi::Context;
    use tss_esapi::constants::SessionType;
    use tss_esapi::interface_types::algorithm::HashingAlgorithm;
    use tss_esapi::interface_types::session_handles::PolicySession;
    use tss_esapi::structures::SymmetricDefinition;

    let Some(t) = tpm("policy_digest_matches_a_trial_session") else {
        return;
    };
    let TpmTarget::Tcti(conf) = &t.target else {
        return;
    };
    let mut ctx = Context::new(tss_esapi::TctiNameConf::from_str(conf).unwrap()).unwrap();
    let session = ctx
        .start_auth_session(
            None,
            None,
            None,
            SessionType::Trial,
            SymmetricDefinition::AES_128_CFB,
            HashingAlgorithm::Sha256,
        )
        .unwrap()
        .unwrap();
    let policy = PolicySession::try_from(session).unwrap();
    ctx.policy_auth_value(policy).unwrap();
    let digest = ctx.policy_get_digest(policy).unwrap();
    assert_eq!(
        digest.value(),
        pvault_native::tpm::unlock_policy_digest().as_slice()
    );
}

#[test]
fn unlock_key_seals_and_unseals() {
    let Some(t) = tpm("unlock_key_seals_and_unseals") else {
        return;
    };
    let uk = TpmUnlockKey::new(t.target.clone());
    let key = LocalWrapKey::random(&mut OsRng).unwrap();
    let wrap = uk.seal(&key, &pin("135791")).unwrap();
    let back = uk.unseal(&wrap, &pin("135791")).unwrap();
    assert!(back == key);
    // Signer blobs are not unlock blobs.
    let signer = TpmSigner::create(&t.target).unwrap();
    assert!(matches!(
        uk.unseal(signer.key_blob(), &pin("135791")),
        Err(TpmError::Malformed(_))
    ));
}

/// P3A-12: every blob pins the SRK's name; a blob, or a seal, against another SRK name is refused
/// before any salted session (the last blob bytes are the pinned name).
#[test]
fn srk_name_is_pinned() {
    let Some(t) = tpm("srk_name_is_pinned") else {
        return;
    };
    let signer = TpmSigner::create(&t.target).unwrap();
    let name = signer.srk_name().expect("new blobs carry the SRK name");
    // nameAlg SHA-256 (0x000b) + 32 B digest.
    assert_eq!(name.len(), 34);
    assert_eq!(&name[..2], &[0x00, 0x0b]);

    let uk = TpmUnlockKey::new(t.target.clone());
    let key = LocalWrapKey::random(&mut OsRng).unwrap();
    let wrap = uk.seal_pinned(&key, &pin("135791"), Some(&name)).unwrap();
    assert!(wrap.ends_with(&name));
    assert!(uk.unseal(&wrap, &pin("135791")).unwrap() == key);

    let mut other = name.clone();
    other[33] ^= 1;
    let e = uk
        .seal_pinned(&key, &pin("135791"), Some(&other))
        .unwrap_err();
    assert!(matches!(e, TpmError::KeyUnusable), "{e}");

    let mut bad_wrap = wrap.clone();
    *bad_wrap.last_mut().unwrap() ^= 1;
    let e = uk.unseal(&bad_wrap, &pin("135791")).unwrap_err();
    assert!(matches!(e, TpmError::KeyUnusable), "{e}");
    assert!(e.discards_quick_unlock());

    let mut bad_signer = signer.key_blob().to_vec();
    *bad_signer.last_mut().unwrap() ^= 1;
    let e = TpmSigner::load(&t.target, &bad_signer).unwrap_err();
    assert!(matches!(e, TpmError::KeyUnusable), "{e}");
}

#[test]
fn wrong_pins_count_and_lock_out() {
    let Some(t) = tpm("wrong_pins_count_and_lock_out") else {
        return;
    };
    if !da_tests_allowed(&t) {
        eprintln!("wrong_pins_count_and_lock_out: skipped on a shared TPM (PVAULT_TEST_TPM_DA=1)");
        return;
    }
    let uk = TpmUnlockKey::new(t.target.clone());
    let key = LocalWrapKey::random(&mut OsRng).unwrap();
    let wrap = uk.seal(&key, &pin("112233")).unwrap();
    let before = da_status(&t.target).unwrap();

    let e = uk.unseal(&wrap, &pin("332211")).unwrap_err();
    let TpmError::WrongPin { tries_left } = e else {
        panic!("expected WrongPin, got {e}");
    };
    assert_eq!(tries_left, Some(before.tries_left() - 1));
    assert!(!e.discards_quick_unlock());
    assert_eq!(da_status(&t.target).unwrap().counter, before.counter + 1);

    if !t.own {
        return; // never drive a real TPM into lockout
    }
    // Spend the rest of the budget, then even the right PIN is refused.
    let mut last = None;
    for _ in 0..before.tries_left() + 1 {
        match uk.unseal(&wrap, &pin("332211")) {
            Err(TpmError::WrongPin { .. }) => {}
            Err(e @ TpmError::LockedOut { .. }) => {
                last = Some(e);
                break;
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    let locked = last.expect("TPM never locked out");
    assert_eq!(locked.code(), "tpm_locked_out");
    assert!(!locked.discards_quick_unlock());
    assert!(da_status(&t.target).unwrap().in_lockout);
    assert!(matches!(
        uk.unseal(&wrap, &pin("112233")),
        Err(TpmError::LockedOut { .. })
    ));
}

#[test]
fn quick_unlock_round_trip_with_core() {
    let Some(t) = tpm("quick_unlock_round_trip_with_core") else {
        return;
    };
    let kek = Kek::random(&mut OsRng).unwrap();
    let ctx = unlock_ctx();
    let boot = [9u8; 16];
    let stored = seal_quick_unlock(&t.target, &kek, &ctx, &pin("975310"), &boot, 1_000).unwrap();

    let back = open_quick_unlock(&t.target, &stored, &ctx, &pin("975310"), &boot, 1_000).unwrap();
    assert!(back == kek);

    // Core's policy checks run before the TPM is asked (no DA try spent).
    let e = open_quick_unlock(&t.target, &stored, &ctx, &pin("975310"), &[8; 16], 0).unwrap_err();
    assert_eq!(e.code(), "stale_boot_id");
    assert!(e.discards_quick_unlock());
    let e = open_quick_unlock(&t.target, &stored, &ctx, &pin("975310"), &boot, 1_001).unwrap_err();
    assert_eq!(e.code(), "expired");

    // Another context (e.g. a new user-key epoch) fails in core's AEAD.
    let mut other = ctx;
    other.user_key_epoch = 4;
    let e = open_quick_unlock(&t.target, &stored, &other, &pin("975310"), &boot, 0).unwrap_err();
    assert_eq!(e.code(), "decrypt_failed");
    assert!(e.discards_quick_unlock());
}

// --- IP-4: approval key (crypto §26.5) and attestation evidence (§26.11) -------------------------

#[test]
fn approval_key_needs_its_pin_and_changes_it() {
    let Some(t) = tpm("approval_key_needs_its_pin_and_changes_it") else {
        return;
    };
    let signer = TpmSigner::create(&t.target).unwrap();
    let key =
        TpmApprovalKey::create(&t.target, &pin("2468"), signer.srk_name().as_deref()).unwrap();
    let pk = pvault_core::device::P256PublicKey::from_sec1_uncompressed(&key.public_key_bytes())
        .unwrap();
    let sig = key.sign(b"approve", &pin("2468")).unwrap();
    pk.verify(b"approve", &sig).unwrap();

    // Reload from the blob; same key.
    let again = TpmApprovalKey::load(&t.target, key.key_blob()).unwrap();
    assert_eq!(again.public_key_bytes(), key.public_key_bytes());

    if da_tests_allowed(&t) {
        assert!(matches!(
            key.sign(b"approve", &pin("1357")),
            Err(TpmError::WrongPin { .. })
        ));
    }

    // PIN change: same public key, the old PIN no longer works, the new one does.
    let changed = key.change_pin(&pin("2468"), &pin("97531")).unwrap();
    assert_eq!(changed.public_key_bytes(), key.public_key_bytes());
    pk.verify(b"x", &changed.sign(b"x", &pin("97531")).unwrap())
        .unwrap();
    if da_tests_allowed(&t) {
        assert!(matches!(
            changed.sign(b"x", &pin("2468")),
            Err(TpmError::WrongPin { .. })
        ));
    }

    // A pinned SRK that doesn't match refuses before the PIN is sent.
    assert!(matches!(
        TpmApprovalKey::create(&t.target, &pin("2468"), Some(&[0, 11, 1, 2, 3])),
        Err(TpmError::KeyUnusable)
    ));
}

#[test]
fn attestation_round_activates_and_certifies_both_keys() {
    use tss_esapi::structures::{Attest, AttestInfo, Public};
    use tss_esapi::traits::UnMarshall;

    let Some(t) = tpm("attestation_round_activates_and_certifies_both_keys") else {
        return;
    };
    let ek = read_ek(&t.target).unwrap();
    assert!(!ek.ek_pub.is_empty());

    let signer = TpmSigner::create(&t.target).unwrap();
    let approval =
        TpmApprovalKey::create(&t.target, &pin("8642"), signer.srk_name().as_deref()).unwrap();
    // swtpm has no resource manager: free the signer's loaded slot.
    let signer_blob = signer.key_blob().to_vec();
    drop(signer);

    let (mut ak, ek2) = AttestationKey::create(&t.target).unwrap();
    assert_eq!(ek2.ek_pub, ek.ek_pub, "the EK is the same every time");
    let ak_pub = Public::unmarshall(&ak.ak_public_area().unwrap()).unwrap();
    let attrs = ak_pub.object_attributes();
    assert!(attrs.restricted() && attrs.sign_encrypt() && !attrs.decrypt());
    assert!(attrs.fixed_tpm() && attrs.fixed_parent() && attrs.sensitive_data_origin());

    // The server's MakeCredential, done by this TPM: only the TPM holding the EK gets it back.
    let secret = [0x5Au8; 32];
    let (blob, enc) = ak.make_credential_for_test(&secret).unwrap();
    assert_eq!(ak.activate(&blob, &enc).unwrap(), secret);

    let challenge = [0x33u8; 32];
    for (c, public) in [
        (
            ak.certify_device_key(&signer_blob, &challenge).unwrap(),
            signer_blob.as_slice(),
        ),
        (
            ak.certify_approval_key(&approval, &pin("8642"), &challenge)
                .unwrap(),
            approval.key_blob(),
        ),
    ] {
        let _ = public;
        let attest = Attest::unmarshall(&c.certify_info).unwrap();
        assert_eq!(attest.extra_data().value(), challenge);
        let AttestInfo::Certify { info } = attest.attested() else {
            panic!("not a certify");
        };
        // Name = nameAlg (SHA-256 = 0x000B) ‖ SHA-256(TPMT_PUBLIC).
        use sha2::Digest as _;
        let mut name = vec![0x00, 0x0B];
        name.extend_from_slice(&sha2::Sha256::digest(&c.public_area));
        assert_eq!(info.name().value(), name.as_slice());
    }
    let ap = Public::unmarshall(
        &ak.certify_approval_key(&approval, &pin("8642"), &challenge)
            .unwrap()
            .public_area,
    )
    .unwrap();
    assert!(ap.object_attributes().user_with_auth());
    assert!(!ap.object_attributes().no_da());
}
