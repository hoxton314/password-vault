//! Android Key Attestation (crypto §26.11, Android row): synthetic chains from a test root pinned as a
//! Google root. Includes the forged-leaf attack of the 2026-11-26 review: a genuine Keystore key
//! (which can sign arbitrary bytes) issuing a certificate for a software key.

mod android_support;

use std::time::SystemTime;

use android_support::*;
use pvault_server::attest::android::{self, AndroidError, Role};

fn verify(
    chain: &[Vec<u8>],
    role: Role,
    ch: &[u8; 32],
    expected: &[u8],
) -> Result<android::Verified, AndroidError> {
    let _ = &chain;
    android::verify_chain(
        chain,
        role,
        ch,
        expected,
        Some(&app()),
        &|_| false,
        SystemTime::now(),
    )
}

#[test]
fn a_genuine_chain_verifies() {
    let p = pki();
    let ch = [3u8; 32];
    let k = key();
    let chain = vec![
        leaf(&p, &k, &approval_kd(ch), Some(false)),
        p.inter_der.clone(),
        p.root_der.clone(),
    ];
    verify(&chain, Role::ApprovalKey, &ch, &sec1(&k)).unwrap();
    // Device key: strong biometric only, 900 s.
    let dk = Kd {
        challenge: ch,
        user_auth_type: 2,
        auth_timeout: Some(900),
        locked: true,
    };
    let chain = vec![
        leaf(&p, &k, &dk, Some(false)),
        p.inter_der.clone(),
        p.root_der.clone(),
    ];
    verify(&chain, Role::DeviceKey, &ch, &sec1(&k)).unwrap();
    // Biometric *or* device credential is not enough for the device key.
    let dk3 = Kd {
        user_auth_type: 3,
        ..dk
    };
    let chain = vec![
        leaf(&p, &k, &dk3, Some(false)),
        p.inter_der.clone(),
        p.root_der.clone(),
    ];
    assert_eq!(
        verify(&chain, Role::DeviceKey, &ch, &sec1(&k)).unwrap_err(),
        AndroidError::KeyParameters
    );
    let _ = &p.root;
}

#[test]
fn checks_refuse_what_they_should() {
    let p = pki();
    let ch = [4u8; 32];
    let k = key();
    let chain = vec![
        leaf(&p, &k, &approval_kd(ch), Some(false)),
        p.inter_der.clone(),
        p.root_der.clone(),
    ];
    assert_eq!(
        verify(&chain, Role::ApprovalKey, &[5; 32], &sec1(&k)).unwrap_err(),
        AndroidError::Challenge
    );
    assert_eq!(
        verify(&chain, Role::ApprovalKey, &ch, &sec1(&key())).unwrap_err(),
        AndroidError::KeyMismatch
    );
    let unlocked = Kd {
        locked: false,
        ..approval_kd(ch)
    };
    let chain = vec![
        leaf(&p, &k, &unlocked, Some(false)),
        p.inter_der.clone(),
        p.root_der.clone(),
    ];
    assert_eq!(
        verify(&chain, Role::ApprovalKey, &ch, &sec1(&k)).unwrap_err(),
        AndroidError::BootState
    );
    // An unpinned root.
    let rogue = key();
    let rogue_root = cert(
        Prof {
            issuer: name("Test Root"),
            subject: name("Test Root"),
            ca: Some(true),
            kd: None,
        },
        &rogue,
        &rogue,
        9,
    );
    let rogue_inter = cert(
        Prof {
            issuer: name("Test Root"),
            subject: name("Test Batch"),
            ca: Some(true),
            kd: None,
        },
        &p.inter,
        &rogue,
        8,
    );
    let chain = vec![
        leaf(&p, &k, &approval_kd(ch), Some(false)),
        rogue_inter,
        rogue_root,
    ];
    assert_eq!(
        verify(&chain, Role::ApprovalKey, &ch, &sec1(&k)).unwrap_err(),
        AndroidError::Chain
    );
}

/// Review 2026-11-26 finding 1: a genuine attested key K signs a certificate for a software key S.
#[test]
fn a_keystore_key_cannot_vouch_for_a_software_key() {
    let p = pki();
    let ch = [6u8; 32];
    let k = key();
    let software = key();
    // K's certificate as KeyMint makes it (an end entity, not a CA).
    let k_cert = leaf(&p, &k, &approval_kd(ch), Some(false));
    let forged = cert(
        Prof {
            issuer: name("Android Keystore Key"),
            subject: name("software"),
            ca: Some(false),
            kd: None,
        },
        &software,
        &k,
        4,
    );
    let chain = vec![
        forged.clone(),
        k_cert,
        p.inter_der.clone(),
        p.root_der.clone(),
    ];
    assert_eq!(
        verify(&chain, Role::ApprovalKey, &ch, &sec1(&software)).unwrap_err(),
        AndroidError::Chain
    );
    // Even if K's certificate claimed to be a CA, the KeyDescription isn't the leaf's.
    let k_ca = leaf(&p, &k, &approval_kd(ch), Some(true));
    let chain = vec![forged, k_ca, p.inter_der.clone(), p.root_der.clone()];
    assert_eq!(
        verify(&chain, Role::ApprovalKey, &ch, &sec1(&software)).unwrap_err(),
        AndroidError::Chain
    );
}
