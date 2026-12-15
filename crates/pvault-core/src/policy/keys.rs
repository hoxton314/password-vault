//! The signed key list (D88, IP-4): COSE public keys from a WebAuthn registration, the parts of an
//! assertion, and the check of an account event's step-up against a key from a vetted record.

use ciborium::Value;
use serde_json::Value as Json;
use sha2::{Digest as _, Sha256};

use super::record::{AccountPolicy, LooseningEvidence};
use crate::device::{StepUpAssertion, StepUpPurpose, verify_stepup_assertion};
use crate::encoding::{AccountId, decode_b64url};

fn int(v: &Value) -> Option<i128> {
    match v {
        Value::Integer(i) => Some((*i).into()),
        _ => None,
    }
}

/// `public_key_sha256` of a keyless `key_add` action (D88; orchestrator decision (C) 2026-11-26):
/// SHA-256 of the key's uncompressed SEC1 point, so the COSE encoding doesn't matter. `None` for a
/// key that isn't ES256.
pub fn public_key_sha256(cose: &[u8]) -> Option<[u8; 32]> {
    Some(Sha256::digest(cose_es256_sec1(cose)?).into())
}

/// An ES256 COSE key (kty 2, alg −7, crv 1) as 65 B uncompressed SEC1, or `None`.
pub fn cose_es256_sec1(cose: &[u8]) -> Option<[u8; 65]> {
    let v: Value = ciborium::from_reader(cose).ok()?;
    let Value::Map(m) = v else { return None };
    let get = |k: i128| m.iter().find(|(x, _)| int(x) == Some(k)).map(|(_, v)| v);
    if get(1).and_then(int) != Some(2) || get(3).and_then(int) != Some(-7) {
        return None;
    }
    if get(-1).and_then(int) != Some(1) {
        return None;
    }
    let (Some(Value::Bytes(x)), Some(Value::Bytes(y))) = (get(-2), get(-3)) else {
        return None;
    };
    if x.len() != 32 || y.len() != 32 {
        return None;
    }
    let mut out = [0u8; 65];
    out[0] = 4;
    out[1..33].copy_from_slice(x);
    out[33..].copy_from_slice(y);
    p256::ecdsa::VerifyingKey::from_sec1_bytes(&out).ok()?;
    Some(out)
}

fn b64(j: &Json, path: &[&str]) -> Option<Vec<u8>> {
    let mut cur = j;
    for p in path {
        cur = cur.get(*p)?;
    }
    decode_b64url(cur.as_str()?.trim_end_matches('=')).ok()
}

/// The registered key of a WebAuthn registration response (the credential JSON a ceremony
/// returns): `(credential id, AAGUID, COSE public key)` from `attestationObject.authData`'s attested
/// credential data. Only ES256 keys are taken.
pub fn registration_key(credential: &Json) -> Option<(Vec<u8>, [u8; 16], Vec<u8>)> {
    let auth = registration_auth_data(credential)?;
    // rpIdHash 32 ‖ flags 1 ‖ signCount 4 ‖ AAGUID 16 ‖ credIdLen 2 ‖ credId ‖ COSE key ‖ …
    if auth.len() < 55 || auth[32] & 0x40 == 0 {
        return None;
    }
    let aaguid: [u8; 16] = auth[37..53].try_into().ok()?;
    let n = usize::from(u16::from_be_bytes([auth[53], auth[54]]));
    let id = auth.get(55..55 + n)?.to_vec();
    let mut rest = auth.get(55 + n..)?;
    let key: Value = ciborium::from_reader(&mut rest).ok()?;
    let mut cose = Vec::new();
    ciborium::into_writer(&key, &mut cose).ok()?;
    cose_es256_sec1(&cose)?;
    if let Some(raw) = b64(credential, &["rawId"]).or_else(|| b64(credential, &["id"]))
        && raw != id
    {
        return None;
    }
    Some((id, aaguid, cose))
}

/// The `authData` of an `attestationObject` (CBOR).
pub fn attestation_auth_data(attestation_object: &[u8]) -> Option<Vec<u8>> {
    let v: Value = ciborium::from_reader(attestation_object).ok()?;
    let Value::Map(m) = v else { return None };
    m.into_iter().find_map(|(k, v)| match (k, v) {
        (Value::Text(k), Value::Bytes(b)) if k == "authData" => Some(b),
        _ => None,
    })
}

/// The `authData` of a registration response (WebAuthn L3 JSON, base64url).
pub fn registration_auth_data(credential: &Json) -> Option<Vec<u8>> {
    attestation_auth_data(&b64(credential, &["response", "attestationObject"])?)
}

/// The target of a bound `key_add` step-up (D88 chain of trust, crypto §8.2; orchestrator decision
/// 2026-11-26): `SHA-256(C ‖ authData)`, `C` the registration ceremony's challenge (raw bytes) and
/// `authData` the registration's authenticator data. Binding `authData` binds the credential id
/// and public key: one touch vouches for exactly one registration.
pub fn key_add_target(challenge: &[u8], auth_data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(challenge);
    h.update(auth_data);
    h.finalize().into()
}

/// `(credential id, authenticatorData, clientDataJSON, signature)`.
pub type AssertionParts = (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);

/// The parts of a WebAuthn assertion: the credential JSON a ceremony returns
/// (`rawId`/`id`, `response.{authenticatorData, clientDataJSON, signature}`), or the flat form the
/// server stores with an evidence event (`credential_id`, `authenticator_data`,
/// `client_data_json`, `signature`; api.md §19.4).
pub fn assertion_parts(credential: &Json) -> Option<AssertionParts> {
    if credential.get("response").is_none() {
        return Some((
            b64(credential, &["credential_id"])?,
            b64(credential, &["authenticator_data"])?,
            b64(credential, &["client_data_json"])?,
            b64(credential, &["signature"])?,
        ));
    }
    Some((
        b64(credential, &["rawId"]).or_else(|| b64(credential, &["id"]))?,
        b64(credential, &["response", "authenticatorData"])?,
        b64(credential, &["response", "clientDataJSON"])?,
        b64(credential, &["response", "signature"])?,
    ))
}

/// Authenticator-data flags (WebAuthn §6.1): user present, user verified, backup eligible,
/// attested credential data.
const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_BE: u8 = 0x08;
const FLAG_AT: u8 = 0x40;

/// Whether authenticator data's flags byte has UP and UV and not BE (a backup-eligible credential is
/// a synced passkey, never a security key: api.md §2 item 2, D77).
fn hardware_flags(flags: u8) -> bool {
    flags & (FLAG_UP | FLAG_UV) == FLAG_UP | FLAG_UV && flags & FLAG_BE == 0
}

/// Checks a plain assertion (the backfill's proof, D88), with the same rules as
/// [`key_add_evidence`] where they apply (IP-9 review L12): `clientDataJSON` is `webauthn.get` from
/// one of a native device's origins ([`native_registration_origins`]) for `challenge`; `rpIdHash`;
/// UP and UV set and BE clear; and the ES256 signature under `cose` (the key the server says it
/// has). [`verify_plain_assertion_for`] also checks which credential answered.
pub fn verify_plain_assertion(
    credential: &Json,
    cose: &[u8],
    rp_id: &str,
    challenge: &[u8; 32],
) -> bool {
    use p256::ecdsa::signature::Verifier as _;
    let Some((_, ad, cdj, sig)) = assertion_parts(credential) else {
        return false;
    };
    let Some(pk) = cose_es256_sec1(cose) else {
        return false;
    };
    let origins = native_registration_origins(rp_id);
    let ok_cd = serde_json::from_slice::<Json>(&cdj).ok().is_some_and(|c| {
        c.get("type").and_then(Json::as_str) == Some("webauthn.get")
            && c.get("origin")
                .and_then(Json::as_str)
                .is_some_and(|o| origins.iter().any(|x| x == o))
            && c.get("challenge").and_then(Json::as_str).is_some_and(|s| {
                s.trim_end_matches('=') == crate::encoding::encode_b64url(challenge)
            })
    });
    let rp: [u8; 32] = Sha256::digest(rp_id.as_bytes()).into();
    if !ok_cd || ad.len() < 37 || ad[..32] != rp || !hardware_flags(ad[32]) {
        return false;
    }
    let Ok(sig) = p256::ecdsa::Signature::from_der(&sig) else {
        return false;
    };
    let mut msg = ad.clone();
    msg.extend_from_slice(&Sha256::digest(&cdj));
    p256::ecdsa::VerifyingKey::from_sec1_bytes(&pk)
        .is_ok_and(|k| k.verify(&msg, &sig.normalize_s()).is_ok())
}

/// [`verify_plain_assertion`] by exactly the credential `credential_id` (the assertion's
/// `rawId`/`credential_id`), as [`key_add_evidence`] binds the credential it vouches for.
pub fn verify_plain_assertion_for(
    credential: &Json,
    credential_id: &[u8],
    cose: &[u8],
    rp_id: &str,
    challenge: &[u8; 32],
) -> bool {
    assertion_parts(credential).is_some_and(|(id, ..)| id == credential_id)
        && verify_plain_assertion(credential, cose, rp_id, challenge)
}

/// The loosening evidence of an account event (D88, crypto §8.2): its step-up verified against an
/// **active** key of `trusted` (the keys the caller trusts, chain of trust), for the purpose and target the
/// event's kind implies, made by the event's device of this account. `native`: whether that device
/// is a native device of the account (the caller looks it up). `None` when anything doesn't check
/// out.
pub fn event_evidence(
    trusted: &AccountPolicy,
    record: &AccountPolicy,
    event: &crate::client::AccountEventDetail,
    native: bool,
    rp_id: &str,
    account_id: &AccountId,
) -> Option<LooseningEvidence> {
    let purpose = StepUpPurpose::from_name(&event.purpose)?;
    let expected = match event.kind.as_str() {
        super::record::KEYLESS_DOWNGRADE_EVENT => StepUpPurpose::KeyRemove,
        super::record::POLICY_STEP_UP_EVENT => StepUpPurpose::Policy,
        _ => return None,
    };
    if purpose != expected {
        return None;
    }
    let nonce = event.nonce?;
    let device_id = event.device_id?;
    let (cred, ad, cdj, sig) = assertion_parts(&event.assertion)?;
    // A downgrade's step-up is made by the removed key itself, for that key (crypto §26.6); a
    // `policy` step-up is made for exactly this record (its `params_hash`, crypto §8.2), so an
    // earlier event can't prove another record.
    match expected {
        StepUpPurpose::KeyRemove if event.target.as_deref() != Some(cred.as_slice()) => {
            return None;
        }
        StepUpPurpose::Policy
            if event.target.as_deref() != Some(record.params_hash().as_slice()) =>
        {
            return None;
        }
        _ => {}
    }
    // Only a key active in the vetted record proves a new event: removed entries are kept for the
    // events that are already part of a vetted record (review IP-4 2nd #3).
    let entry = trusted
        .key_entry(&cred)
        .filter(|e| e.removed_at_ms.is_none())?;
    // A backup-eligible credential is never a security key (D77).
    if ad.get(32).is_none_or(|f| f & FLAG_BE != 0) {
        return None;
    }
    let pk = cose_es256_sec1(&entry.public_key)?;
    verify_stepup_assertion(
        &StepUpAssertion {
            authenticator_data: &ad,
            client_data_json: &cdj,
            signature: &sig,
        },
        &pk,
        rp_id,
        &nonce,
        purpose,
        event.target.as_deref().unwrap_or(&[]),
        account_id,
        &device_id,
    )
    .ok()?;
    Some(LooseningEvidence::Event {
        event_id: event.event_id,
        kind: event.kind.clone(),
        by_native_device: native,
        target: event.target.clone(),
    })
}

/// Whether `event` proves the removal of `credential_id` from the signed key list (data-model
/// §20.1 `removed_evidence`; IP-9 weakness 3, D97): a `key_remove` step-up for exactly that key,
/// made with **another** key that is active in `trusted` (api.md §4.11, TM-R17), or the
/// `keyless_downgrade` step-up made with that key itself (crypto §26.6); by a native device of the
/// account (`native`, the caller looks it up), verified as [`event_evidence`] verifies a step-up.
pub fn removal_evidence(
    trusted: &AccountPolicy,
    credential_id: &[u8],
    event: &crate::client::AccountEventDetail,
    native: bool,
    rp_id: &str,
    account_id: &AccountId,
) -> bool {
    if !native
        || StepUpPurpose::from_name(&event.purpose) != Some(StepUpPurpose::KeyRemove)
        || event.target.as_deref() != Some(credential_id)
    {
        return false;
    }
    let (Some(nonce), Some(device_id)) = (event.nonce, event.device_id) else {
        return false;
    };
    let Some((cred, ad, cdj, sig)) = assertion_parts(&event.assertion) else {
        return false;
    };
    let by_itself = cred.as_slice() == credential_id;
    let kind_ok = match event.kind.as_str() {
        super::record::KEY_REMOVE_EVENT => !by_itself,
        super::record::KEYLESS_DOWNGRADE_EVENT => by_itself,
        _ => false,
    };
    if !kind_ok {
        return false;
    }
    let Some(entry) = trusted
        .key_entry(&cred)
        .filter(|e| e.removed_at_ms.is_none())
    else {
        return false;
    };
    if ad.get(32).is_none_or(|f| f & FLAG_BE != 0) {
        return false;
    }
    let Some(pk) = cose_es256_sec1(&entry.public_key) else {
        return false;
    };
    verify_stepup_assertion(
        &StepUpAssertion {
            authenticator_data: &ad,
            client_data_json: &cdj,
            signature: &sig,
        },
        &pk,
        rp_id,
        &nonce,
        StepUpPurpose::KeyRemove,
        credential_id,
        account_id,
        &device_id,
    )
    .is_ok()
}

/// The registration origins a native device's key add may carry (api.md §2 origin table): the
/// Linux and Windows labels and the web origin (iOS, Android, the `/ceremony` page).
pub fn native_registration_origins(rp_id: &str) -> Vec<String> {
    vec![
        crate::client::LINUX_ORIGIN.to_owned(),
        crate::client::WINDOWS_ORIGIN.to_owned(),
        format!("https://{rp_id}"),
    ]
}

/// What [`key_add_evidence`] found out about the registration's attestation statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttestationCheck {
    /// `packed` self attestation: its signature verified under the new credential's key.
    PackedSelfVerified,
    /// A format whose signature this check doesn't verify (`packed` with `x5c`, `tpm`, `none`…):
    /// its name. The binding never rests on it (the challenge and `authData` do).
    NotChecked(String),
}

/// The `key_add` evidence of a signed key-list entry (D88 chain of trust; crypto §8.2,
/// orchestrator decision 2026-11-25): `event` (a `key_add` evidence event) proves that the account
/// owner, touching a key **this device already trusts** (`trusted`: credential id → entry), added
/// the credential `entry_id` with exactly `entry`'s public key:
/// - the registration's `clientDataJSON` is `webauthn.create`, from one of `origins`, and its
///   challenge `C` is the one the step-up's target hashes: target = SHA-256(C ‖ authData)
///   ([`key_add_target`], `authData` the registration's authenticator data);
/// - the step-up assertion verifies under a trusted, active key (its BE flag clear), with the
///   derived challenge recomputed for purpose `key_add` and that target, for the event's device;
/// - the `attestationObject`'s `authData` names `entry_id` and carries `entry.public_key`, with UP,
///   UV and AT set and BE clear, for this relying party;
/// - a `packed` self attestation's signature is checked too; other formats are reported, not
///   trusted.
///
/// `None` when anything doesn't hold.
pub fn key_add_evidence(
    trusted: &std::collections::BTreeMap<Vec<u8>, super::KeyEntry>,
    entry_id: &[u8],
    entry: &super::KeyEntry,
    event: &crate::client::AccountEventDetail,
    rp_id: &str,
    origins: &[String],
    account_id: &AccountId,
) -> Option<AttestationCheck> {
    use p256::ecdsa::signature::Verifier as _;
    if event.kind != "key_add" || event.purpose != StepUpPurpose::KeyAdd.name() {
        return None;
    }
    let nonce = event.nonce?;
    let device_id = event.device_id?;
    let reg = event.assertion.get("registration")?;
    let rb = |k: &str| {
        reg.get(k)
            .and_then(Json::as_str)
            .and_then(|s| decode_b64url(s.trim_end_matches('=')).ok())
    };
    let (reg_cdj, att) = (rb("client_data_json")?, rb("attestation_object")?);
    // The registration: a create, from a native origin, for challenge C.
    let cd: Json = serde_json::from_slice(&reg_cdj).ok()?;
    if cd.get("type").and_then(Json::as_str) != Some("webauthn.create") {
        return None;
    }
    let origin = cd.get("origin").and_then(Json::as_str)?;
    if !origins.iter().any(|o| o == origin) {
        return None;
    }
    let challenge = decode_b64url(
        cd.get("challenge")
            .and_then(Json::as_str)?
            .trim_end_matches('='),
    )
    .ok()?;
    // The registration's authenticator data (checked below), bound into the step-up's target.
    let v: Value = ciborium::from_reader(att.as_slice()).ok()?;
    let Value::Map(m) = v else { return None };
    let field = |name: &str| {
        m.iter()
            .find(|(k, _)| matches!(k, Value::Text(t) if t == name))
            .map(|(_, v)| v)
    };
    let Some(Value::Bytes(auth)) = field("authData") else {
        return None;
    };
    let target = key_add_target(&challenge, auth);
    // The step-up: by a trusted, active key, for that target.
    let (cred, ad, cdj, sig) = assertion_parts(&event.assertion)?;
    let signer = trusted.get(&cred).filter(|e| e.removed_at_ms.is_none())?;
    if cred.as_slice() == entry_id || ad.get(32).is_none_or(|f| f & FLAG_BE != 0) {
        return None;
    }
    verify_stepup_assertion(
        &StepUpAssertion {
            authenticator_data: &ad,
            client_data_json: &cdj,
            signature: &sig,
        },
        &cose_es256_sec1(&signer.public_key)?,
        rp_id,
        &nonce,
        StepUpPurpose::KeyAdd,
        &target,
        account_id,
        &device_id,
    )
    .ok()?;
    // The registration's authenticator data: this credential, this key.
    let rp: [u8; 32] = Sha256::digest(rp_id.as_bytes()).into();
    if auth.len() < 55 || auth[..32] != rp || !hardware_flags(auth[32]) || auth[32] & FLAG_AT == 0 {
        return None;
    }
    // The AAGUID the entry names is the registration's (a writer can't relabel the model).
    if auth[37..53] != entry.aaguid {
        return None;
    }
    let n = usize::from(u16::from_be_bytes([auth[53], auth[54]]));
    if auth.get(55..55 + n)? != entry_id {
        return None;
    }
    let mut rest = auth.get(55 + n..)?;
    let key: Value = ciborium::from_reader(&mut rest).ok()?;
    let mut cose = Vec::new();
    ciborium::into_writer(&key, &mut cose).ok()?;
    if cose_es256_sec1(&cose)? != cose_es256_sec1(&entry.public_key)? {
        return None;
    }
    // The attestation statement: checked where the format allows it without trusting a CA.
    let fmt = match field("fmt") {
        Some(Value::Text(t)) => t.clone(),
        _ => return None,
    };
    let stmt = match field("attStmt") {
        Some(Value::Map(m)) => m.clone(),
        _ => Vec::new(),
    };
    let has = |k: &str| {
        stmt.iter()
            .any(|(x, _)| matches!(x, Value::Text(t) if t == k))
    };
    if fmt == "packed" && !has("x5c") {
        let sig = stmt.iter().find_map(|(k, v)| match (k, v) {
            (Value::Text(t), Value::Bytes(b)) if t == "sig" => Some(b.clone()),
            _ => None,
        })?;
        let sig = p256::ecdsa::Signature::from_der(&sig).ok()?.normalize_s();
        let mut msg = auth.clone();
        msg.extend_from_slice(&Sha256::digest(&reg_cdj));
        p256::ecdsa::VerifyingKey::from_sec1_bytes(&cose_es256_sec1(&cose)?)
            .ok()?
            .verify(&msg, &sig)
            .ok()?;
        return Some(AttestationCheck::PackedSelfVerified);
    }
    Some(AttestationCheck::NotChecked(fmt))
}

#[cfg(test)]
mod tests {
    use p256::ecdsa::SigningKey;
    use p256::ecdsa::signature::Signer as _;
    use serde_json::json;

    use super::*;
    use crate::encoding::{DeviceId, encode_b64url};
    use crate::policy::{AccountPolicy, KeyEntry};

    const RP: &str = "vault.example.com";

    fn key() -> SigningKey {
        SigningKey::from_slice(&[0x31; 32]).unwrap()
    }

    fn registration(id: &[u8], aaguid: [u8; 16]) -> Json {
        let cose = crate::passkey::cose_key_es256(&key());
        let mut ad = Sha256::digest(RP.as_bytes()).to_vec();
        ad.push(0x45); // UP | UV | AT
        ad.extend_from_slice(&[0, 0, 0, 1]);
        ad.extend_from_slice(&aaguid);
        ad.extend_from_slice(&u16::try_from(id.len()).unwrap().to_be_bytes());
        ad.extend_from_slice(id);
        ad.extend_from_slice(&cose);
        let att = Value::Map(vec![
            (Value::Text("fmt".into()), Value::Text("none".into())),
            (Value::Text("attStmt".into()), Value::Map(vec![])),
            (Value::Text("authData".into()), Value::Bytes(ad)),
        ]);
        let mut bytes = Vec::new();
        ciborium::into_writer(&att, &mut bytes).unwrap();
        json!({"id": encode_b64url(id), "rawId": encode_b64url(id), "type": "public-key",
               "response": {"attestationObject": encode_b64url(&bytes), "clientDataJSON": ""}})
    }

    fn assertion(challenge: &[u8; 32], flags: u8) -> Json {
        assertion_at(challenge, flags, "https://vault.example.com")
    }

    fn assertion_at(challenge: &[u8; 32], flags: u8, origin: &str) -> Json {
        let cdj = serde_json::to_vec(&json!({"type": "webauthn.get",
            "challenge": encode_b64url(challenge), "origin": origin}))
        .unwrap();
        let mut ad = Sha256::digest(RP.as_bytes()).to_vec();
        ad.push(flags);
        ad.extend_from_slice(&[0, 0, 0, 2]);
        let mut msg = ad.clone();
        msg.extend_from_slice(&Sha256::digest(&cdj));
        let sig: p256::ecdsa::Signature = key().sign(&msg);
        json!({"id": encode_b64url(&[7, 7]), "rawId": encode_b64url(&[7, 7]),
               "response": {"authenticatorData": encode_b64url(&ad),
                            "clientDataJSON": encode_b64url(&cdj),
                            "signature": encode_b64url(sig.to_der().as_bytes())}})
    }

    #[test]
    fn registration_key_and_cose() {
        let (id, aaguid, cose) = registration_key(&registration(&[7, 7], [0xAA; 16])).unwrap();
        assert_eq!(id, vec![7, 7]);
        assert_eq!(aaguid, [0xAA; 16]);
        let pk = cose_es256_sec1(&cose).unwrap();
        assert_eq!(
            pk.to_vec(),
            key().verifying_key().to_sec1_point(false).as_bytes()
        );
        // An id that doesn't match the authenticator data is refused.
        let mut bad = registration(&[7, 7], [0xAA; 16]);
        bad["rawId"] = json!(encode_b64url(&[8, 8]));
        assert!(registration_key(&bad).is_none());
    }

    #[test]
    fn plain_assertion_proves_the_key() {
        let cose = crate::passkey::cose_key_es256(&key());
        let ch = [0x42; 32];
        assert!(verify_plain_assertion(
            &assertion(&ch, 0x05),
            &cose,
            RP,
            &ch
        ));
        assert!(!verify_plain_assertion(
            &assertion(&ch, 0x05),
            &cose,
            RP,
            &[0; 32]
        ));
        assert!(
            !verify_plain_assertion(&assertion(&ch, 0x01), &cose, RP, &ch),
            "UV needed"
        );
        let other = crate::passkey::cose_key_es256(&SigningKey::from_slice(&[9; 32]).unwrap());
        assert!(!verify_plain_assertion(
            &assertion(&ch, 0x05),
            &other,
            RP,
            &ch
        ));
    }

    #[test]
    fn plain_assertion_checks_origin_backup_flag_and_credential() {
        // IP-9 review L12: the rules of `key_add_evidence` where they apply.
        let cose = crate::passkey::cose_key_es256(&key());
        let ch = [0x42; 32];
        for origin in [
            crate::client::LINUX_ORIGIN,
            crate::client::WINDOWS_ORIGIN,
            "https://vault.example.com",
        ] {
            assert!(
                verify_plain_assertion(&assertion_at(&ch, 0x05, origin), &cose, RP, &ch),
                "{origin}"
            );
        }
        for origin in ["https://evil.example", "chrome-extension://abc", ""] {
            assert!(
                !verify_plain_assertion(&assertion_at(&ch, 0x05, origin), &cose, RP, &ch),
                "{origin}"
            );
        }
        // Backup eligible (a synced passkey), with or without backed up: refused.
        assert!(!verify_plain_assertion(
            &assertion(&ch, 0x0D),
            &cose,
            RP,
            &ch
        ));
        assert!(!verify_plain_assertion(
            &assertion(&ch, 0x1D),
            &cose,
            RP,
            &ch
        ));
        // The credential that answered.
        assert!(verify_plain_assertion_for(
            &assertion(&ch, 0x05),
            &[7, 7],
            &cose,
            RP,
            &ch
        ));
        assert!(!verify_plain_assertion_for(
            &assertion(&ch, 0x05),
            &[7, 8],
            &cose,
            RP,
            &ch
        ));
    }

    #[test]
    fn the_key_list_round_trips_and_is_hashed() {
        let mut p = AccountPolicy::default();
        p.security_keys.insert(
            vec![7, 7],
            KeyEntry {
                public_key: crate::passkey::cose_key_es256(&key()),
                aaguid: [0xAA; 16],
                added_at_ms: 5,
                added_by: [2; 16],
                removed_at_ms: Some(9),
                evidence: None,
                removed_evidence: None,
            },
        );
        let r = AccountPolicy::successor(None, &p);
        let back = AccountPolicy::from_value(&r.to_value()).unwrap();
        assert_eq!(back.security_keys, r.security_keys);
        assert!(back.malformed_fields().is_empty());
        assert_eq!(back.record_hash(), r.record_hash());
        let mut other = r.clone();
        other
            .security_keys
            .get_mut(&vec![7, 7])
            .unwrap()
            .removed_at_ms = None;
        assert_ne!(other.record_hash(), r.record_hash());
        // A removed key made active again is a rewritten list (IP-9 weakness 3, D97).
        assert_eq!(
            other.loosened_from(&r),
            [crate::policy::LoosenedField::KeyListRewritten]
        );
    }

    #[test]
    fn event_evidence_needs_a_trusted_key_and_the_bound_challenge() {
        let acct = AccountId::from_bytes([1; 16]);
        let dev = DeviceId::from_bytes([2; 16]);
        let nonce = [0x55; 32];
        let removed = vec![7u8, 7];
        let ch = crate::device::stepup_challenge(
            &nonce,
            StepUpPurpose::KeyRemove,
            &removed,
            &acct,
            &dev,
        );
        let event = |target: &[u8], kind: &str| crate::client::AccountEventDetail {
            event_id: [3; 16],
            kind: kind.into(),
            target: Some(target.to_vec()),
            at: 1,
            device_id: Some(dev),
            purpose: "key_remove".into(),
            nonce: Some(nonce),
            assertion: assertion(&ch, 0x05),
        };
        let mut trusted = AccountPolicy::default();
        // Not in the vetted record: no evidence.
        assert!(
            event_evidence(
                &trusted,
                &AccountPolicy::default(),
                &event(&removed, "keyless_downgrade"),
                true,
                RP,
                &acct
            )
            .is_none()
        );
        trusted.security_keys.insert(
            removed.clone(),
            KeyEntry {
                public_key: crate::passkey::cose_key_es256(&key()),
                aaguid: [0; 16],
                added_at_ms: 1,
                added_by: [2; 16],
                removed_at_ms: None,
                evidence: None,
                removed_evidence: None,
            },
        );
        assert!(matches!(
            event_evidence(
                &trusted,
                &AccountPolicy::default(),
                &event(&removed, "keyless_downgrade"),
                true,
                RP,
                &acct
            ),
            Some(LooseningEvidence::Event {
                by_native_device: true,
                ..
            })
        ));
        // A backup-eligible step-up (a synced passkey) proves nothing (IP-9 review L12).
        let mut be = event(&removed, "keyless_downgrade");
        be.assertion = assertion(&ch, 0x0D);
        assert!(
            event_evidence(&trusted, &AccountPolicy::default(), &be, true, RP, &acct).is_none()
        );
        // A key removed in the vetted record proves no new event.
        let mut removed_key = trusted.clone();
        removed_key
            .security_keys
            .get_mut(&removed)
            .unwrap()
            .removed_at_ms = Some(2);
        assert!(
            event_evidence(
                &removed_key,
                &AccountPolicy::default(),
                &event(&removed, "keyless_downgrade"),
                true,
                RP,
                &acct
            )
            .is_none()
        );
        // Another target or kind: refused.
        assert!(
            event_evidence(
                &trusted,
                &AccountPolicy::default(),
                &event(&[9], "keyless_downgrade"),
                true,
                RP,
                &acct
            )
            .is_none()
        );
        assert!(
            event_evidence(
                &trusted,
                &AccountPolicy::default(),
                &event(&removed, "policy_step_up"),
                true,
                RP,
                &acct
            )
            .is_none()
        );
        // A `policy` step-up proves only the record whose `params_hash` it was made for.
        let rec = AccountPolicy::successor(None, &AccountPolicy::default());
        let pch = crate::device::stepup_challenge(
            &nonce,
            StepUpPurpose::Policy,
            &rec.params_hash(),
            &acct,
            &dev,
        );
        let pev = |target: Vec<u8>| crate::client::AccountEventDetail {
            event_id: [4; 16],
            kind: "policy_step_up".into(),
            target: Some(target),
            at: 1,
            device_id: Some(dev),
            purpose: "policy".into(),
            nonce: Some(nonce),
            assertion: assertion(&pch, 0x05),
        };
        let mut active = trusted.clone();
        active
            .security_keys
            .get_mut(&removed)
            .unwrap()
            .removed_at_ms = None;
        assert!(
            event_evidence(
                &active,
                &rec,
                &pev(rec.params_hash().to_vec()),
                true,
                RP,
                &acct
            )
            .is_some()
        );
        let other = AccountPolicy::successor(Some(&rec), &AccountPolicy::default());
        assert!(
            event_evidence(
                &active,
                &other,
                &pev(rec.params_hash().to_vec()),
                true,
                RP,
                &acct
            )
            .is_none(),
            "an event made for another record proves nothing"
        );
        // The server's JSON parses into the event.
        let wire = serde_json::json!({"event_id": encode_b64url(&[3; 16]), "kind": "keyless_downgrade",
            "target": encode_b64url(&removed), "at": 1, "device_id": encode_b64url(dev.as_bytes()),
            "purpose": "key_remove", "nonce": encode_b64url(&nonce), "assertion": assertion(&ch, 0x05)});
        let parsed: crate::client::AccountEventDetail = serde_json::from_value(wire).unwrap();
        assert!(
            event_evidence(
                &trusted,
                &AccountPolicy::default(),
                &parsed,
                true,
                RP,
                &acct
            )
            .is_some()
        );
    }

    /// The `key_add` chain of trust (D88): a key the device trusts (`key()`) vouches for a new key
    /// (`new`) by a step-up bound to the registration's challenge.
    fn reg_auth_data(new: &SigningKey, id: &[u8]) -> Vec<u8> {
        let mut ad = Sha256::digest(RP.as_bytes()).to_vec();
        ad.push(0x45);
        ad.extend_from_slice(&[0, 0, 0, 0]);
        ad.extend_from_slice(&[0xAB; 16]);
        ad.extend_from_slice(&u16::try_from(id.len()).unwrap().to_be_bytes());
        ad.extend_from_slice(id);
        ad.extend_from_slice(&crate::passkey::cose_key_es256(new));
        ad
    }

    fn key_add_fixture(
        reg_challenge: &[u8; 32],
        stepup_for: &[u8; 32],
        stepup_key: &SigningKey,
        new: &SigningKey,
        id: &[u8],
    ) -> crate::client::AccountEventDetail {
        key_add_fixture_for(reg_challenge, stepup_for, stepup_key, new, new, id)
    }

    /// `stepup_new`: the key whose registration (same id) the step-up's target hashes.
    fn key_add_fixture_for(
        reg_challenge: &[u8; 32],
        stepup_for: &[u8; 32],
        stepup_key: &SigningKey,
        new: &SigningKey,
        stepup_new: &SigningKey,
        id: &[u8],
    ) -> crate::client::AccountEventDetail {
        let acct = AccountId::from_bytes([1; 16]);
        let dev = DeviceId::from_bytes([2; 16]);
        let nonce = [0x66; 32];
        // The registration (packed self attestation by the new key).
        let reg_cdj = serde_json::to_vec(&json!({"type": "webauthn.create",
            "challenge": encode_b64url(reg_challenge), "origin": crate::client::LINUX_ORIGIN}))
        .unwrap();
        let ad = reg_auth_data(new, id);
        let mut msg = ad.clone();
        msg.extend_from_slice(&Sha256::digest(&reg_cdj));
        let asig: p256::ecdsa::Signature = new.sign(&msg);
        let att = Value::Map(vec![
            (Value::Text("fmt".into()), Value::Text("packed".into())),
            (
                Value::Text("attStmt".into()),
                Value::Map(vec![
                    (Value::Text("alg".into()), Value::Integer((-7).into())),
                    (
                        Value::Text("sig".into()),
                        Value::Bytes(asig.to_der().as_bytes().to_vec()),
                    ),
                ]),
            ),
            (Value::Text("authData".into()), Value::Bytes(ad)),
        ]);
        let mut att_bytes = Vec::new();
        ciborium::into_writer(&att, &mut att_bytes).unwrap();
        // The step-up, derived for target = SHA-256(the challenge it is for).
        let target = key_add_target(stepup_for, &reg_auth_data(stepup_new, id));
        let ch =
            crate::device::stepup_challenge(&nonce, StepUpPurpose::KeyAdd, &target, &acct, &dev);
        let scdj = serde_json::to_vec(&json!({"type": "webauthn.get",
            "challenge": encode_b64url(&ch), "origin": crate::client::LINUX_ORIGIN}))
        .unwrap();
        let mut sad = Sha256::digest(RP.as_bytes()).to_vec();
        sad.push(0x05);
        sad.extend_from_slice(&[0, 0, 0, 3]);
        let mut smsg = sad.clone();
        smsg.extend_from_slice(&Sha256::digest(&scdj));
        let ssig: p256::ecdsa::Signature = stepup_key.sign(&smsg);
        crate::client::AccountEventDetail {
            event_id: [9; 16],
            kind: "key_add".into(),
            target: Some(id.to_vec()),
            at: 1,
            device_id: Some(dev),
            purpose: "key_add".into(),
            nonce: Some(nonce),
            assertion: json!({
                "credential_id": encode_b64url(&[7, 7]),
                "authenticator_data": encode_b64url(&sad),
                "client_data_json": encode_b64url(&scdj),
                "signature": encode_b64url(ssig.to_der().as_bytes()),
                "registration": {
                    "client_data_json": encode_b64url(&reg_cdj),
                    "attestation_object": encode_b64url(&att_bytes),
                },
            }),
        }
    }

    fn trusted_set() -> std::collections::BTreeMap<Vec<u8>, KeyEntry> {
        let mut m = std::collections::BTreeMap::new();
        m.insert(
            vec![7, 7],
            KeyEntry {
                public_key: crate::passkey::cose_key_es256(&key()),
                aaguid: [0; 16],
                added_at_ms: 1,
                added_by: [2; 16],
                removed_at_ms: None,
                evidence: None,
                removed_evidence: None,
            },
        );
        m
    }

    fn entry_for(k: &SigningKey) -> KeyEntry {
        KeyEntry {
            public_key: crate::passkey::cose_key_es256(k),
            aaguid: [0xAB; 16],
            added_at_ms: 2,
            added_by: [2; 16],
            removed_at_ms: None,
            evidence: Some([9; 16]),
            removed_evidence: None,
        }
    }

    fn check(ev: &crate::client::AccountEventDetail, e: &KeyEntry) -> Option<AttestationCheck> {
        key_add_evidence(
            &trusted_set(),
            &[8, 8],
            e,
            ev,
            RP,
            &native_registration_origins(RP),
            &AccountId::from_bytes([1; 16]),
        )
    }

    #[test]
    fn public_key_sha256_ignores_the_cose_encoding() {
        let k = key();
        let canonical = crate::passkey::cose_key_es256(&k);
        let v: Value = ciborium::from_reader(canonical.as_slice()).unwrap();
        let Value::Map(mut m) = v else { panic!() };
        m.reverse();
        let mut reordered = Vec::new();
        ciborium::into_writer(&Value::Map(m), &mut reordered).unwrap();
        assert_ne!(canonical, reordered);
        assert_eq!(public_key_sha256(&canonical), public_key_sha256(&reordered));
        assert_ne!(
            public_key_sha256(&canonical),
            public_key_sha256(&crate::passkey::cose_key_es256(
                &SigningKey::from_slice(&[0x55; 32]).unwrap()
            ))
        );
    }

    #[test]
    fn key_add_chain_valid() {
        let new = SigningKey::from_slice(&[0x77; 32]).unwrap();
        let ch = [0x10; 32];
        let ev = key_add_fixture(&ch, &ch, &key(), &new, &[8, 8]);
        assert_eq!(
            check(&ev, &entry_for(&new)),
            Some(AttestationCheck::PackedSelfVerified)
        );
    }

    #[test]
    fn key_add_chain_refuses_another_credential_under_the_same_challenge() {
        // The owner's touch was made for one registration; a server serving another credential's
        // registration under the same challenge C (same id even) proves nothing.
        let owners = SigningKey::from_slice(&[0x77; 32]).unwrap();
        let attackers = SigningKey::from_slice(&[0x7A; 32]).unwrap();
        let ch = [0x10; 32];
        let ev = key_add_fixture_for(&ch, &ch, &key(), &attackers, &owners, &[8, 8]);
        assert_eq!(check(&ev, &entry_for(&attackers)), None);
        // The genuine one checks out.
        let ev = key_add_fixture_for(&ch, &ch, &key(), &owners, &owners, &[8, 8]);
        assert!(check(&ev, &entry_for(&owners)).is_some());
    }

    #[test]
    fn key_add_chain_refuses_another_aaguid() {
        let new = SigningKey::from_slice(&[0x77; 32]).unwrap();
        let ch = [0x10; 32];
        let ev = key_add_fixture(&ch, &ch, &key(), &new, &[8, 8]);
        let mut e = entry_for(&new);
        e.aaguid = [0xCD; 16];
        assert_eq!(check(&ev, &e), None);
    }

    #[test]
    fn key_add_chain_refuses_a_substituted_public_key() {
        let new = SigningKey::from_slice(&[0x77; 32]).unwrap();
        let other = SigningKey::from_slice(&[0x78; 32]).unwrap();
        let ch = [0x10; 32];
        let ev = key_add_fixture(&ch, &ch, &key(), &new, &[8, 8]);
        assert_eq!(check(&ev, &entry_for(&other)), None);
    }

    #[test]
    fn key_add_chain_refuses_an_untrusted_key() {
        let new = SigningKey::from_slice(&[0x77; 32]).unwrap();
        let stranger = SigningKey::from_slice(&[0x79; 32]).unwrap();
        let ch = [0x10; 32];
        let ev = key_add_fixture(&ch, &ch, &stranger, &new, &[8, 8]);
        assert_eq!(check(&ev, &entry_for(&new)), None);
    }

    #[test]
    fn key_add_chain_refuses_another_ceremonys_challenge() {
        let new = SigningKey::from_slice(&[0x77; 32]).unwrap();
        let ev = key_add_fixture(&[0x10; 32], &[0x11; 32], &key(), &new, &[8, 8]);
        assert_eq!(check(&ev, &entry_for(&new)), None);
    }

    /// IP-9 weakness 3 (D97): a key removal is proven by a `key_remove` step-up made with another
    /// trusted key for exactly that key, or by the downgrade step-up of the key itself.
    #[test]
    fn removal_evidence_is_bound_to_the_removed_key() {
        let acct = AccountId::from_bytes([1; 16]);
        let dev = DeviceId::from_bytes([2; 16]);
        let nonce = [0x56; 32];
        let signer = vec![7u8, 7];
        let gone = vec![9u8, 9];
        let made_for = |target: &[u8]| {
            assertion(
                &crate::device::stepup_challenge(
                    &nonce,
                    StepUpPurpose::KeyRemove,
                    target,
                    &acct,
                    &dev,
                ),
                0x05,
            )
        };
        let event =
            |kind: &str, target: &[u8], assertion: Json| crate::client::AccountEventDetail {
                event_id: [4; 16],
                kind: kind.into(),
                target: Some(target.to_vec()),
                at: 1,
                device_id: Some(dev),
                purpose: "key_remove".into(),
                nonce: Some(nonce),
                assertion,
            };
        let entry = |removed: Option<u64>| KeyEntry {
            public_key: crate::passkey::cose_key_es256(&key()),
            aaguid: [0; 16],
            added_at_ms: 1,
            added_by: [2; 16],
            removed_at_ms: removed,
            evidence: None,
            removed_evidence: None,
        };
        let mut trusted = AccountPolicy::default();
        trusted.security_keys.insert(signer.clone(), entry(None));
        let check = |t: &AccountPolicy, id: &[u8], e: &crate::client::AccountEventDetail, n| {
            removal_evidence(t, id, e, n, RP, &acct)
        };
        // A removal made with another trusted key, for exactly this key.
        let good = event(KEY_REMOVE, &gone, made_for(&gone));
        assert!(check(&trusted, &gone, &good, true));
        // Evidence for one removal can't be replayed for another key.
        assert!(!check(&trusted, &[8, 8], &good, true));
        let other = event(KEY_REMOVE, &gone, made_for(&[8, 8]));
        assert!(!check(&trusted, &gone, &other, true));
        // Not a native device, a signer this device doesn't trust (or one removed), a backup-eligible
        // touch, another purpose: refused.
        assert!(!check(&trusted, &gone, &good, false));
        assert!(!check(&AccountPolicy::default(), &gone, &good, true));
        let mut signer_gone = trusted.clone();
        signer_gone
            .security_keys
            .insert(signer.clone(), entry(Some(3)));
        assert!(!check(&signer_gone, &gone, &good, true));
        let mut be = good.clone();
        be.assertion = assertion(
            &crate::device::stepup_challenge(&nonce, StepUpPurpose::KeyRemove, &gone, &acct, &dev),
            0x0D,
        );
        assert!(!check(&trusted, &gone, &be, true));
        let mut policy = good.clone();
        policy.purpose = "policy".into();
        assert!(!check(&trusted, &gone, &policy, true));
        // A key_remove made with the removed key itself is no removal evidence; the downgrade is
        // exactly that, and nothing else.
        let by_itself = event(KEY_REMOVE, &signer, made_for(&signer));
        assert!(!check(&trusted, &signer, &by_itself, true));
        let down = event(
            super::super::record::KEYLESS_DOWNGRADE_EVENT,
            &signer,
            made_for(&signer),
        );
        assert!(check(&trusted, &signer, &down, true));
        let down_other = event(
            super::super::record::KEYLESS_DOWNGRADE_EVENT,
            &gone,
            made_for(&gone),
        );
        assert!(!check(&trusted, &gone, &down_other, true));
    }

    const KEY_REMOVE: &str = super::super::record::KEY_REMOVE_EVENT;
}
