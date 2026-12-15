//! Android Key Attestation (crypto §26.11 Android row; D85 GAP-ATT-6/7). One certificate chain per
//! key, made with `setAttestationChallenge(challenge)`.
//!
//! Checks, in the spec's numbering:
//! 1. the chain verifies certificate by certificate and ends at a pinned Google root, pinned by
//!    public key (the RSA-4096 root, whose key the older 2016 certificate shares, and the P-384
//!    "Key Attestation CA1"); RKP certificates (the "Droid CA" intermediates and the CA1 chain) must be
//!    within their validity, factory certificates may be expired;
//! 2. no certificate's serial is in Google's status list (REVOKED or SUSPENDED);
//! 3. the **first** KeyDescription (OID 1.3.6.1.4.1.11129.2.1.17) counted from the root;
//! 4. `attestationSecurityLevel` and `keyMintSecurityLevel` ≥ TrustedEnvironment (StrongBox noted);
//! 5. `attestationChallenge` = the request's challenge;
//! 6. hardware-enforced: purpose SIGN, algorithm EC, curve P-256, origin GENERATED; the device key
//!    needs strong-biometric auth with `authTimeout` = 900 s (OC-10); the approval key needs per-use
//!    auth (no `authTimeout`), biometric or device credential, and no `noAuthRequired`;
//! 7. `rootOfTrust.deviceLocked` and `verifiedBootState` Verified or SelfSigned (D85);
//! 8. `attestationApplicationId` names the configured package and a configured signing digest;
//! 9. the leaf's public key is the key being registered.

use std::time::SystemTime;

use crypto_glue::traits::{EncodeDer, OwnedToRef};
use crypto_glue::x509::{BasicConstraints, Certificate, ObjectIdentifier};
use sha2::{Digest, Sha256};

use super::derlite::{Der, Tag, uint};
use crate::pki;

/// SHA-256 of the SubjectPublicKeyInfo DER of the pinned Google roots (fetched from
/// `https://android.googleapis.com/attestation/root` on 2026-11-25; see `roots/README.md`).
pub const GOOGLE_ROOT_SPKI_SHA256: [[u8; 32]; 2] = [
    // RSA-4096 root (serialNumber=f92009e853b6b045, 2022–2042; same key as the 2016 root).
    hex32("feb2ea7551ee316ed4bb443c8293b884dbfdea40b603ee3e4f4a897e4580fbae"),
    // P-384 "Key Attestation CA1" (2025-07-17 – 2035-07-15).
    hex32("3ee44512a1af2beb39c889490c60ea3f82e43f5d5a5532f5ab9419f676cd07ec"),
];

const fn hex32(s: &str) -> [u8; 32] {
    let b = s.as_bytes();
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = (nib(b[2 * i]) << 4) | nib(b[2 * i + 1]);
        i += 1;
    }
    out
}

const fn nib(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => panic!("hex"),
    }
}

/// The KeyDescription extension.
pub const KEY_DESCRIPTION_OID: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.11129.2.1.17");

/// Why Android evidence was refused (`422 attestation_invalid`, `details.reason`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AndroidError {
    /// A certificate or the KeyDescription doesn't parse.
    Malformed,
    /// The chain doesn't verify or doesn't end at a pinned Google root.
    Chain,
    /// A certificate is in the status list.
    Revoked,
    /// The status list is more than 30 days stale (D85).
    StatusListStale,
    /// Software security level.
    SecurityLevel,
    /// The attestation challenge isn't the request's.
    Challenge,
    /// Purpose, algorithm, curve, origin or the auth parameters are wrong.
    KeyParameters,
    /// Unlocked bootloader or unverified boot.
    BootState,
    /// The app id or signing digest isn't the configured one (or none is configured).
    Application,
    /// The leaf's key isn't the registered key.
    KeyMismatch,
}

impl AndroidError {
    /// The wire reason.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Malformed => "android_malformed",
            Self::Chain => "android_chain",
            Self::Revoked => "android_revoked",
            Self::StatusListStale => "status_list_stale",
            Self::SecurityLevel => "android_security_level",
            Self::Challenge => "android_challenge",
            Self::KeyParameters => "android_key_parameters",
            Self::BootState => "android_boot_state",
            Self::Application => "android_application",
            Self::KeyMismatch => "android_key_mismatch",
        }
    }
}

/// Which key a chain attests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// `DeviceSignKP` (strong biometric, 900 s window).
    DeviceKey,
    /// `ApprovalSignKP` (per-use biometric or device credential).
    ApprovalKey,
}

/// The app this server accepts (crypto §26.11 check 8; from the deployment profile).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppIdentity {
    /// The package name.
    pub package: String,
    /// SHA-256 digests of the release signing certificates.
    pub cert_sha256: Vec<[u8; 32]>,
}

/// What a verified chain says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// The key is in StrongBox.
    pub strongbox: bool,
}

fn serial_hex(c: &Certificate) -> String {
    let s = c.tbs_certificate().serial_number().as_bytes();
    let h: String = s.iter().map(|b| format!("{b:02x}")).collect();
    h.trim_start_matches('0').to_owned()
}

/// Verifies one chain (leaf first).
#[allow(clippy::too_many_arguments)]
pub fn verify_chain(
    chain_der: &[Vec<u8>],
    role: Role,
    challenge: &[u8; 32],
    expected_sec1: &[u8],
    app: Option<&AppIdentity>,
    revoked_serials: &dyn Fn(&str) -> bool,
    now: SystemTime,
) -> Result<Verified, AndroidError> {
    if chain_der.len() < 2 || chain_der.len() > 10 {
        return Err(AndroidError::Chain);
    }
    let chain: Vec<Certificate> = chain_der
        .iter()
        .map(|d| pki::parse_cert(d).map_err(|_| AndroidError::Malformed))
        .collect::<Result<_, _>>()?;
    // (1) Signatures, names, root pin.
    for i in 0..chain.len() {
        let issuer = chain.get(i + 1).unwrap_or(&chain[i]);
        let c = &chain[i];
        if c.tbs_certificate().issuer() != issuer.tbs_certificate().subject() {
            return Err(AndroidError::Chain);
        }
        let tbs = c
            .tbs_certificate()
            .to_der()
            .map_err(|_| AndroidError::Malformed)?;
        let sig = c.signature().as_bytes().ok_or(AndroidError::Malformed)?;
        pki::verify_signature(&tbs, sig, pki::cert_sig_alg(c), issuer)
            .map_err(|_| AndroidError::Chain)?;
    }
    // Every issuing certificate must be a CA: otherwise a genuine Keystore key (which can sign
    // arbitrary bytes) could issue a forged leaf for a software key (review 2026-11-26).
    for c in &chain[1..] {
        let ca = matches!(
            c.tbs_certificate().get_extension::<BasicConstraints>(),
            Ok(Some((_, b))) if b.ca
        );
        if !ca {
            return Err(AndroidError::Chain);
        }
    }
    let root = chain.last().ok_or(AndroidError::Chain)?;
    let spki = root
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .map_err(|_| AndroidError::Malformed)?;
    let spki_hash: [u8; 32] = Sha256::digest(&spki).into();
    let pinned = GOOGLE_ROOT_SPKI_SHA256.contains(&spki_hash) || test_root_pinned(&spki_hash);
    if !pinned {
        return Err(AndroidError::Chain);
    }
    let rkp_root = spki_hash == GOOGLE_ROOT_SPKI_SHA256[1];
    let now_s = pki::unix_s(now);
    for c in &chain {
        let rkp = rkp_root || is_droid_ca(c);
        if rkp {
            let v = c.tbs_certificate().validity();
            if now_s < v.not_before.to_unix_duration().as_secs()
                || now_s > v.not_after.to_unix_duration().as_secs()
            {
                return Err(AndroidError::Chain);
            }
        }
    }
    // (2) Status list.
    if chain.iter().any(|c| revoked_serials(&serial_hex(c))) {
        return Err(AndroidError::Revoked);
    }
    // (3) The first KeyDescription counted from the root, which must be the leaf's: the key it
    // describes is the key compared in (9), so no certificate below it can carry another key.
    let (kd_idx, kd) = chain
        .iter()
        .enumerate()
        .rev()
        .find_map(|(i, c)| {
            c.tbs_certificate()
                .extensions()
                .and_then(|exts| exts.iter().find(|e| e.extn_id == KEY_DESCRIPTION_OID))
                .map(|e| (i, e.extn_value.as_bytes().to_vec()))
        })
        .ok_or(AndroidError::Malformed)?;
    if kd_idx != 0 {
        return Err(AndroidError::Chain);
    }
    let desc = parse_key_description(&kd).map_err(|_| AndroidError::Malformed)?;
    // (4)
    if desc.attestation_level < 1 || desc.keymint_level < 1 {
        return Err(AndroidError::SecurityLevel);
    }
    // (5)
    if desc.challenge != challenge {
        return Err(AndroidError::Challenge);
    }
    // (6)
    let hw = &desc.hardware;
    if hw.purposes != [2]
        || hw.algorithm != Some(3)
        || hw.ec_curve != Some(1)
        || hw.origin != Some(0)
    {
        return Err(AndroidError::KeyParameters);
    }
    match role {
        Role::DeviceKey => {
            if hw.no_auth_required || hw.user_auth_type != Some(2) || hw.auth_timeout != Some(900) {
                return Err(AndroidError::KeyParameters);
            }
        }
        Role::ApprovalKey => {
            if hw.no_auth_required
                || hw.user_auth_type.unwrap_or(0) & 3 == 0
                || hw.auth_timeout.is_some()
            {
                return Err(AndroidError::KeyParameters);
            }
        }
    }
    // (7)
    let rot = hw.root_of_trust.ok_or(AndroidError::BootState)?;
    if !rot.0 || !(rot.1 == 0 || rot.1 == 1) {
        return Err(AndroidError::BootState);
    }
    // (8)
    let app = app.ok_or(AndroidError::Application)?;
    let id = desc
        .software
        .application_id
        .as_ref()
        .or(desc.hardware.application_id.as_ref())
        .ok_or(AndroidError::Application)?;
    let (packages, digests) = parse_application_id(id).map_err(|_| AndroidError::Application)?;
    if !packages
        .iter()
        .any(|p| p.as_slice() == app.package.as_bytes())
        || !digests
            .iter()
            .any(|d| app.cert_sha256.iter().any(|c| c.as_slice() == d.as_slice()))
    {
        return Err(AndroidError::Application);
    }
    // (9)
    let leaf = chain[0]
        .tbs_certificate()
        .subject_public_key_info()
        .owned_to_ref();
    if leaf.subject_public_key.as_bytes() != Some(expected_sec1) {
        return Err(AndroidError::KeyMismatch);
    }
    Ok(Verified {
        strongbox: desc.attestation_level == 2 && desc.keymint_level == 2,
    })
}

fn is_droid_ca(c: &Certificate) -> bool {
    let s = format!(
        "{}{}",
        c.tbs_certificate().subject(),
        c.tbs_certificate().issuer()
    );
    s.contains("Droid CA")
}

#[cfg(feature = "test-support")]
static TEST_ROOTS: std::sync::Mutex<Vec<[u8; 32]>> = std::sync::Mutex::new(Vec::new());

/// **Test-only**: also pin this SPKI hash as a Google root.
#[cfg(feature = "test-support")]
pub fn trust_test_root_spki(hash: [u8; 32]) {
    TEST_ROOTS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(hash);
}

#[cfg(feature = "test-support")]
fn test_root_pinned(h: &[u8; 32]) -> bool {
    TEST_ROOTS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains(h)
}

#[cfg(not(feature = "test-support"))]
fn test_root_pinned(_: &[u8; 32]) -> bool {
    false
}

#[derive(Debug, Default)]
struct AuthList {
    purposes: Vec<u64>,
    algorithm: Option<u64>,
    ec_curve: Option<u64>,
    no_auth_required: bool,
    user_auth_type: Option<u64>,
    auth_timeout: Option<u64>,
    origin: Option<u64>,
    root_of_trust: Option<(bool, u64)>,
    application_id: Option<Vec<u8>>,
}

struct KeyDescription {
    attestation_level: u64,
    keymint_level: u64,
    challenge: Vec<u8>,
    software: AuthList,
    hardware: AuthList,
}

fn parse_key_description(b: &[u8]) -> Result<KeyDescription, super::derlite::DerError> {
    let mut outer = Der::new(b);
    let seq = outer.expect(Tag::SEQUENCE)?;
    let mut d = Der::new(seq);
    let _version = uint(d.expect(Tag::INTEGER)?)?;
    let attestation_level = uint(d.expect(Tag::ENUMERATED)?)?;
    let _km_version = uint(d.expect(Tag::INTEGER)?)?;
    let keymint_level = uint(d.expect(Tag::ENUMERATED)?)?;
    let challenge = d.expect(Tag::OCTET_STRING)?.to_vec();
    let _unique = d.expect(Tag::OCTET_STRING)?;
    let software = parse_auth_list(d.expect(Tag::SEQUENCE)?)?;
    let hardware = parse_auth_list(d.expect(Tag::SEQUENCE)?)?;
    Ok(KeyDescription {
        attestation_level,
        keymint_level,
        challenge,
        software,
        hardware,
    })
}

fn parse_auth_list(b: &[u8]) -> Result<AuthList, super::derlite::DerError> {
    let mut l = AuthList::default();
    let mut d = Der::new(b);
    while !d.is_empty() {
        let (tag, inner) = d.next_tlv()?;
        if tag.class != 2 {
            continue;
        }
        let mut i = Der::new(inner);
        match tag.number {
            1 => {
                let set = i.expect(Tag::SET)?;
                let mut s = Der::new(set);
                while !s.is_empty() {
                    l.purposes.push(uint(s.expect(Tag::INTEGER)?)?);
                }
            }
            2 => l.algorithm = Some(uint(i.expect(Tag::INTEGER)?)?),
            10 => l.ec_curve = Some(uint(i.expect(Tag::INTEGER)?)?),
            503 => {
                i.expect(Tag::NULL)?;
                l.no_auth_required = true;
            }
            504 => l.user_auth_type = Some(uint(i.expect(Tag::INTEGER)?)?),
            505 => l.auth_timeout = Some(uint(i.expect(Tag::INTEGER)?)?),
            702 => l.origin = Some(uint(i.expect(Tag::INTEGER)?)?),
            704 => {
                let rot = i.expect(Tag::SEQUENCE)?;
                let mut r = Der::new(rot);
                let _boot_key = r.expect(Tag::OCTET_STRING)?;
                let locked = r.expect(Tag::BOOLEAN)?;
                let state = uint(r.expect(Tag::ENUMERATED)?)?;
                l.root_of_trust = Some((locked == [0xff], state));
            }
            709 => l.application_id = Some(i.expect(Tag::OCTET_STRING)?.to_vec()),
            _ => {}
        }
    }
    Ok(l)
}

type AppId = (Vec<Vec<u8>>, Vec<Vec<u8>>);

fn parse_application_id(b: &[u8]) -> Result<AppId, super::derlite::DerError> {
    let mut d = Der::new(b);
    let seq = d.expect(Tag::SEQUENCE)?;
    let mut s = Der::new(seq);
    let infos = s.expect(Tag::SET)?;
    let digests = s.expect(Tag::SET)?;
    let mut packages = Vec::new();
    let mut i = Der::new(infos);
    while !i.is_empty() {
        let info = i.expect(Tag::SEQUENCE)?;
        let mut p = Der::new(info);
        packages.push(p.expect(Tag::OCTET_STRING)?.to_vec());
    }
    let mut out = Vec::new();
    let mut g = Der::new(digests);
    while !g.is_empty() {
        out.push(g.expect(Tag::OCTET_STRING)?.to_vec());
    }
    Ok((packages, out))
}
