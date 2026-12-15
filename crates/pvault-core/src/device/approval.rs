//! Local approval keys: touch-only D46 approvals on a YubiKey (crypto.md §8.4, threat-model TM-R40).
//!
//! The account's server credentials are credProtect 3 (`userVerificationRequired`, D52), so a
//! YubiKey hides them from a request without the PIN. A D46 approval (ssh signature, Secret
//! Service access, a secret released to a second IPC client) should be one touch, not PIN + touch.
//! So each device keeps, per security key, a second credential that is **local only**:
//!
//! - made on the key under the RP id [`APPROVAL_RP_ID`] with credProtect 2
//!   (`userVerificationOptionalWithCredentialIDList`, rk = false): the key signs with user presence
//!   alone, but only for a caller that names the credential id;
//! - never sent to the server; the device stores its public key and id in an [`ApprovalKeySet`],
//!   signed by the device's `DeviceSignKP` and bound to `account_id` and `device_id`;
//! - an approval is a `getAssertion` with UP over a fresh random challenge, checked here by
//!   [`verify_approval_assertion`] against the stored public key and signature counter.
//!
//! What it proves: a person touched one of the account's registered keys at this machine (the key
//! was proven to be the account's when the approval key was made: the same `getAssertion` with the
//! PIN answered for a server credential). What it does not: the PIN (anyone holding the key can
//! touch it), or anything to the server (the server never sees approval keys).

use p256::ecdsa::signature::Verifier;

use super::DeviceError;
use super::sign::{DevicePublicKey, P256_PUBLIC_KEY_LEN, P256PublicKey, SignAlg};
use crate::encoding::{AccountId, Decoder, DeviceId, Encoder, HASH_LEN, SIG_LEN, tags};

/// The WebAuthn RP id of approval keys. `.invalid` is reserved (RFC 6761 §6.4): no name under it
/// resolves and no CA issues for it, so no web origin can ever ask a browser for an assertion under
/// it, and it can never equal the server's RP id. The server never accepts these credentials.
pub const APPROVAL_RP_ID: &str = "pvault-approval.invalid";

/// The user name and display name written into approval keys (shown by key-management tools).
pub const APPROVAL_USER_NAME: &str = "pvault local approvals";

/// At most this many approval keys per device (the account has at most a handful of YubiKeys).
pub const MAX_APPROVAL_KEYS: usize = 16;

/// Longest credential id accepted (WebAuthn L3 §5.1: at most 1023 bytes).
const CREDENTIAL_ID_MAX: usize = 1023;

/// WebAuthn `authenticatorData` flag bits.
const FLAG_UP: u8 = 0x01;

/// One approval key: the local credential on one security key, and the server credential it was
/// proven against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalKey {
    /// The account's server credential on the same security key (from `allowCredentials`). The
    /// approval key is used only while this id is still among the account's registered keys.
    pub server_credential_id: Vec<u8>,
    /// The approval credential's id (what `allowCredentials` names at an approval).
    pub credential_id: Vec<u8>,
    /// Its ES256 public key.
    pub public_key: P256PublicKey,
    /// The last signature counter seen (0 = the key doesn't count).
    pub sign_count: u32,
}

/// A device's approval keys, as stored: signed by the device's `DeviceSignKP` so a same-uid
/// process can't swap in its own entries or move a removed key's entry onto a current one.
///
/// ```text
/// approval-keys = "pvault/v1/approval-keys"\0 ‖ sign_alg u8 ‖ account_id (16) ‖ device_id (16)
///                 ‖ list(key) sorted by credential_id
/// key           = server_credential_id var ‖ credential_id var ‖ public_key (65) ‖ sign_count u32
/// stored        = approval-keys ‖ signature (64)
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalKeySet {
    /// The account these keys belong to.
    pub account_id: AccountId,
    /// The device that made them.
    pub device_id: DeviceId,
    /// The keys (any order; encoding sorts by `credential_id`).
    pub keys: Vec<ApprovalKey>,
}

impl ApprovalKeySet {
    /// An empty set for this account and device.
    pub fn new(account_id: AccountId, device_id: DeviceId) -> Self {
        Self {
            account_id,
            device_id,
            keys: Vec::new(),
        }
    }

    /// The bytes the device key signs.
    pub fn message(&self, sign_alg: SignAlg) -> Result<Vec<u8>, DeviceError> {
        if self.keys.len() > MAX_APPROVAL_KEYS {
            return Err(DeviceError::InvalidField("too many approval keys"));
        }
        let mut keys: Vec<&ApprovalKey> = self.keys.iter().collect();
        keys.sort_by(|a, b| a.credential_id.cmp(&b.credential_id));
        let mut e = Encoder::new();
        e.tag(tags::APPROVAL_KEYS)
            .u8(sign_alg.code())
            .id(&self.account_id)
            .id(&self.device_id)
            .list(
                &keys,
                |k| k.credential_id.clone(),
                |e, k| {
                    e.var(&k.server_credential_id)
                        .var(&k.credential_id)
                        .fixed(&k.public_key.to_bytes())
                        .u32(k.sign_count);
                },
            );
        Ok(e.finish()?)
    }

    /// The stored form: [`message`](Self::message) ‖ `signature` (made by the device key over it).
    pub fn encode_signed(
        &self,
        sign_alg: SignAlg,
        signature: &[u8; SIG_LEN],
    ) -> Result<Vec<u8>, DeviceError> {
        let mut out = self.message(sign_alg)?;
        out.extend_from_slice(signature);
        Ok(out)
    }

    /// Parses a stored set and checks its device signature against `device_pk`, its `account_id`
    /// and `device_id`. Anything else (another account's file, an edited entry) is an error.
    pub fn decode_verified(
        stored: &[u8],
        account_id: &AccountId,
        device_id: &DeviceId,
        device_pk: &DevicePublicKey,
    ) -> Result<Self, DeviceError> {
        let split = stored
            .len()
            .checked_sub(SIG_LEN)
            .ok_or(DeviceError::InvalidField("approval keys too short"))?;
        let (msg, sig) = stored.split_at(split);
        let mut d = Decoder::new(msg);
        d.tag(tags::APPROVAL_KEYS)?;
        let alg = SignAlg::from_code(d.u8()?)?;
        if alg != device_pk.sign_alg() {
            return Err(DeviceError::SignAlgMismatch);
        }
        device_pk.verify_encoded(msg, sig)?;
        let acc: AccountId = d.id()?;
        let dev: DeviceId = d.id()?;
        if &acc != account_id || &dev != device_id {
            return Err(DeviceError::InvalidField("approval keys of another device"));
        }
        let min_item = 4 + 4 + P256_PUBLIC_KEY_LEN + 4;
        let keys = d.list(
            min_item,
            |d| {
                let server_credential_id = d.var()?.to_vec();
                let credential_id = d.var()?.to_vec();
                let pk = d.array::<P256_PUBLIC_KEY_LEN>()?;
                let sign_count = d.u32()?;
                Ok((server_credential_id, credential_id, pk, sign_count))
            },
            |k| k.1.clone(),
        )?;
        if d.remaining() != 0 {
            return Err(DeviceError::InvalidField("trailing bytes"));
        }
        if keys.len() > MAX_APPROVAL_KEYS {
            return Err(DeviceError::InvalidField("too many approval keys"));
        }
        let keys = keys
            .into_iter()
            .map(|(server_credential_id, credential_id, pk, sign_count)| {
                check_id(&server_credential_id)?;
                check_id(&credential_id)?;
                Ok(ApprovalKey {
                    server_credential_id,
                    credential_id,
                    public_key: P256PublicKey::from_sec1_uncompressed(&pk)?,
                    sign_count,
                })
            })
            .collect::<Result<Vec<_>, DeviceError>>()?;
        Ok(Self {
            account_id: acc,
            device_id: dev,
            keys,
        })
    }
}

fn check_id(id: &[u8]) -> Result<(), DeviceError> {
    if id.is_empty() || id.len() > CREDENTIAL_ID_MAX {
        return Err(DeviceError::InvalidField("credential id length"));
    }
    Ok(())
}

/// The `clientDataHash` of an approval: `SHA-256("pvault/v1/approval-touch"\0 ‖ challenge)`. There
/// is no clientDataJSON: no browser and no server is involved.
pub fn approval_client_data_hash(challenge: &[u8; 32]) -> [u8; HASH_LEN] {
    let mut e = Encoder::sha256();
    e.tag(tags::APPROVAL_TOUCH).fixed(challenge);
    e.finish()
        .unwrap_or_else(|_| unreachable!("tag() and fixed() never fail"))
}

/// The `rpIdHash` of approval keys: `SHA-256(APPROVAL_RP_ID)`.
pub fn approval_rp_id_hash() -> [u8; HASH_LEN] {
    let mut e = Encoder::sha256();
    e.fixed(APPROVAL_RP_ID.as_bytes());
    e.finish()
        .unwrap_or_else(|_| unreachable!("fixed() never fails"))
}

/// Checks an approval assertion made by `key` over `challenge`: the `rpIdHash` is
/// [`APPROVAL_RP_ID`]'s, the UP flag is set, the counter moved forward (unless the key reports 0
/// both times), and the ES256 signature (ASN.1 DER, as authenticators send it; high-S accepted, as
/// in WebAuthn) verifies over `authenticatorData ‖ clientDataHash`. Returns the new counter.
pub fn verify_approval_assertion(
    key: &ApprovalKey,
    challenge: &[u8; 32],
    authenticator_data: &[u8],
    der_signature: &[u8],
) -> Result<u32, DeviceError> {
    // rpIdHash (32) ‖ flags (1) ‖ signCount (4) ‖ extensions …
    if authenticator_data.len() < HASH_LEN + 1 + 4 {
        return Err(DeviceError::InvalidField("authenticator data too short"));
    }
    if authenticator_data[..HASH_LEN] != approval_rp_id_hash() {
        return Err(DeviceError::InvalidField("approval rp id"));
    }
    if authenticator_data[HASH_LEN] & FLAG_UP == 0 {
        return Err(DeviceError::InvalidField("approval without user presence"));
    }
    let mut count = [0u8; 4];
    count.copy_from_slice(&authenticator_data[HASH_LEN + 1..HASH_LEN + 5]);
    let count = u32::from_be_bytes(count);
    let sig = p256::ecdsa::Signature::from_der(der_signature)
        .map_err(|_| DeviceError::SignatureMalformed)?;
    let sig = sig.normalize_s();
    let mut msg = Vec::with_capacity(authenticator_data.len() + HASH_LEN);
    msg.extend_from_slice(authenticator_data);
    msg.extend_from_slice(&approval_client_data_hash(challenge));
    p256::ecdsa::VerifyingKey::from_sec1_bytes(&key.public_key.to_bytes())
        .map_err(|_| DeviceError::InvalidPublicKey)?
        .verify(&msg, &sig)
        .map_err(|_| DeviceError::SignatureInvalid)?;
    // WebAuthn L3 §7.2 step 22: a counter that doesn't grow may mean a cloned key.
    if (count != 0 || key.sign_count != 0) && count <= key.sign_count {
        return Err(DeviceError::InvalidField("approval signature counter"));
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use p256::ecdsa::SigningKey;
    use p256::ecdsa::signature::Signer;

    use super::*;
    use crate::sig::Ed25519Seed;

    fn ids() -> (AccountId, DeviceId) {
        (AccountId::from([1u8; 16]), DeviceId::from([2u8; 16]))
    }

    fn p256_key(seed: u8) -> SigningKey {
        SigningKey::from_slice(&[seed; 32]).unwrap()
    }

    fn approval_key(sk: &SigningKey, cred: u8, count: u32) -> ApprovalKey {
        let pk = sk.verifying_key().to_sec1_point(false);
        ApprovalKey {
            server_credential_id: vec![0xAA, cred],
            credential_id: vec![0xBB, cred],
            public_key: P256PublicKey::from_sec1_uncompressed(pk.as_bytes()).unwrap(),
            sign_count: count,
        }
    }

    fn auth_data(rp: &[u8; 32], flags: u8, count: u32) -> Vec<u8> {
        let mut a = rp.to_vec();
        a.push(flags);
        a.extend_from_slice(&count.to_be_bytes());
        a
    }

    fn sign(sk: &SigningKey, ad: &[u8], challenge: &[u8; 32]) -> Vec<u8> {
        let mut msg = ad.to_vec();
        msg.extend_from_slice(&approval_client_data_hash(challenge));
        let sig: p256::ecdsa::Signature = sk.sign(&msg);
        sig.to_der().as_bytes().to_vec()
    }

    #[test]
    fn rp_id_is_reserved_and_not_the_servers() {
        assert!(APPROVAL_RP_ID.ends_with(".invalid"));
        assert_ne!(APPROVAL_RP_ID, crate::client::RP_ID);
    }

    #[test]
    fn assertion_verifies_and_counter_moves() {
        let sk = p256_key(7);
        let k = approval_key(&sk, 1, 5);
        let ch = [9u8; 32];
        let ad = auth_data(&approval_rp_id_hash(), FLAG_UP, 6);
        assert_eq!(
            verify_approval_assertion(&k, &ch, &ad, &sign(&sk, &ad, &ch)),
            Ok(6)
        );
    }

    #[test]
    fn assertion_refusals() {
        let sk = p256_key(7);
        let k = approval_key(&sk, 1, 5);
        let ch = [9u8; 32];
        let rp = approval_rp_id_hash();
        // No user presence.
        let ad = auth_data(&rp, 0, 6);
        assert!(verify_approval_assertion(&k, &ch, &ad, &sign(&sk, &ad, &ch)).is_err());
        // Counter did not grow (replay / clone).
        let ad = auth_data(&rp, FLAG_UP, 5);
        assert!(verify_approval_assertion(&k, &ch, &ad, &sign(&sk, &ad, &ch)).is_err());
        // Another RP (e.g. the server's credential answered).
        let mut other = Encoder::sha256();
        other.fixed(crate::client::RP_ID.as_bytes());
        let other: [u8; 32] = other.finish().unwrap();
        let ad = auth_data(&other, FLAG_UP, 6);
        assert!(verify_approval_assertion(&k, &ch, &ad, &sign(&sk, &ad, &ch)).is_err());
        // Signature over another challenge.
        let ad = auth_data(&rp, FLAG_UP, 6);
        assert_eq!(
            verify_approval_assertion(&k, &ch, &ad, &sign(&sk, &ad, &[8u8; 32])),
            Err(DeviceError::SignatureInvalid)
        );
        // Another key.
        assert_eq!(
            verify_approval_assertion(&k, &ch, &ad, &sign(&p256_key(8), &ad, &ch)),
            Err(DeviceError::SignatureInvalid)
        );
        // Garbage signature.
        assert_eq!(
            verify_approval_assertion(&k, &ch, &ad, &[0x30, 0x01, 0x00]),
            Err(DeviceError::SignatureMalformed)
        );
    }

    #[test]
    fn zero_counter_keys_are_accepted() {
        let sk = p256_key(7);
        let k = approval_key(&sk, 1, 0);
        let ch = [3u8; 32];
        let ad = auth_data(&approval_rp_id_hash(), FLAG_UP, 0);
        assert_eq!(
            verify_approval_assertion(&k, &ch, &ad, &sign(&sk, &ad, &ch)),
            Ok(0)
        );
    }

    fn device() -> (Ed25519Seed, DevicePublicKey) {
        let seed = Ed25519Seed::from_secret(crate::secret::SecretArray::from_array([4u8; 32]));
        let pk = DevicePublicKey::Ed25519(seed.public_key().unwrap());
        (seed, pk)
    }

    #[test]
    fn key_set_round_trip_and_binding() {
        let (acc, dev) = ids();
        let (seed, pk) = device();
        let mut set = ApprovalKeySet::new(acc, dev);
        set.keys.push(approval_key(&p256_key(7), 2, 3));
        set.keys.push(approval_key(&p256_key(8), 1, 0));
        let msg = set.message(SignAlg::Ed25519).unwrap();
        let stored = set
            .encode_signed(SignAlg::Ed25519, &seed.sign(&msg))
            .unwrap();
        let back = ApprovalKeySet::decode_verified(&stored, &acc, &dev, &pk).unwrap();
        assert_eq!(back.keys.len(), 2);
        // Sorted by credential id on the wire.
        assert_eq!(back.keys[0].credential_id, vec![0xBB, 1]);

        // Another account or device: refused.
        let other = AccountId::from([9u8; 16]);
        assert!(ApprovalKeySet::decode_verified(&stored, &other, &dev, &pk).is_err());
        assert!(
            ApprovalKeySet::decode_verified(&stored, &acc, &DeviceId::from([9u8; 16]), &pk)
                .is_err()
        );
        // Another device key: refused.
        let other_pk = DevicePublicKey::Ed25519(
            Ed25519Seed::from_secret(crate::secret::SecretArray::from_array([5u8; 32]))
                .public_key()
                .unwrap(),
        );
        assert!(ApprovalKeySet::decode_verified(&stored, &acc, &dev, &other_pk).is_err());
        // Any flipped byte: refused.
        for i in 0..stored.len() {
            let mut t = stored.clone();
            t[i] ^= 1;
            assert!(
                ApprovalKeySet::decode_verified(&t, &acc, &dev, &pk).is_err(),
                "byte {i}"
            );
        }
        assert!(ApprovalKeySet::decode_verified(&stored[..10], &acc, &dev, &pk).is_err());
    }

    #[test]
    fn duplicate_credential_ids_do_not_encode() {
        let (acc, dev) = ids();
        let mut set = ApprovalKeySet::new(acc, dev);
        set.keys.push(approval_key(&p256_key(7), 1, 0));
        set.keys.push(approval_key(&p256_key(8), 1, 0));
        assert!(set.message(SignAlg::Ed25519).is_err());
    }
}
