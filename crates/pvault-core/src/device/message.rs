//! The two `DeviceSignKP` message formats (crypto.md §8.1):
//!
//! ```text
//! device-login = "pvault/v1/device-login"\0 ‖ sign_alg u8 ‖ purpose u8 ‖ challenge (32)
//!                ‖ account_id (16) ‖ device_id (16) ‖ auth_key_hash (32)
//!
//! device-op    = "pvault/v1/device-op"\0 ‖ sign_alg u8 ‖ op_code u8 ‖ challenge (32)
//!                ‖ account_id (16) ‖ device_id (16) ‖ target (u32 len ‖ bytes) ‖ SHA-256(exact request body)
//! ```

use super::DeviceError;
use super::sign::{DevicePublicKey, SignAlg};
use crate::encoding::{
    AccountId, ActionId, ApprovalId, Decoder, DeviceId, Encoder, HASH_LEN, ID_LEN, RecoveryId,
    SIG_LEN, VaultId, tags,
};
use crate::kdf::AuthKey;
use crate::sig::Ed25519Seed;

/// Length of a challenge (api.md §4.2).
pub const CHALLENGE_LEN: usize = 32;

/// Longest WebAuthn credential id accepted as an op target (WebAuthn L3 §5.1 / §6.1: a credential id is
/// at most 1023 bytes).
pub const CREDENTIAL_ID_MAX_LEN: usize = 1023;

/// The challenge purposes of crypto.md §8.1 (the single table). Each challenge is bound server-side to
/// one purpose, and the signed `purpose` byte must equal it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Purpose {
    /// `0x01`, `POST /v1/auth/login`; signs `SHA-256(auth_key)`.
    Login,
    /// `0x02`, `POST /v1/auth/unlock`; signs 32 zero bytes.
    Unlock,
    /// `0x03`, `POST /v1/session/refresh`; signs 32 zero bytes.
    Refresh,
    /// `0x04`, `POST /v1/enrol/finish`; signs 32 zero bytes (CR-11).
    Enrol,
    /// `0x05`, `POST /v1/signup/finish`; signs `SHA-256(auth_key)`.
    Signup,
    /// `0x06`, `POST /v1/recover/finish`; signs `SHA-256(auth_key)` of the new `auth_key`.
    Recover,
    /// `0x07`, every device-op endpoint; used with [`DeviceOpMessage`], never in a device-login message.
    Op,
}

impl Purpose {
    /// Every purpose, in code order.
    pub const ALL: [Purpose; 7] = [
        Self::Login,
        Self::Unlock,
        Self::Refresh,
        Self::Enrol,
        Self::Signup,
        Self::Recover,
        Self::Op,
    ];

    /// The signed byte.
    pub const fn code(self) -> u8 {
        match self {
            Self::Login => 0x01,
            Self::Unlock => 0x02,
            Self::Refresh => 0x03,
            Self::Enrol => 0x04,
            Self::Signup => 0x05,
            Self::Recover => 0x06,
            Self::Op => 0x07,
        }
    }

    /// Parses the signed byte.
    pub const fn from_code(code: u8) -> Result<Self, DeviceError> {
        match code {
            0x01 => Ok(Self::Login),
            0x02 => Ok(Self::Unlock),
            0x03 => Ok(Self::Refresh),
            0x04 => Ok(Self::Enrol),
            0x05 => Ok(Self::Signup),
            0x06 => Ok(Self::Recover),
            0x07 => Ok(Self::Op),
            other => Err(DeviceError::UnknownPurpose(other)),
        }
    }

    /// The API name (`"login"`, …, `"op"`).
    pub const fn name(self) -> &'static str {
        match self {
            Self::Login => "login",
            Self::Unlock => "unlock",
            Self::Refresh => "refresh",
            Self::Enrol => "enrol",
            Self::Signup => "signup",
            Self::Recover => "recover",
            Self::Op => "op",
        }
    }

    /// Parses the API name.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.name() == name)
    }

    /// Whether the device-login message for this purpose signs `SHA-256(auth_key)` (login, signup,
    /// recover) rather than 32 zero bytes (unlock, refresh, enrol). Meaningless for `op`.
    pub const fn binds_auth_key(self) -> bool {
        matches!(self, Self::Login | Self::Signup | Self::Recover)
    }
}

/// `SHA-256(auth_key)`, the `auth_key_hash` field for login, signup and recover (crypto.md §8.1). Plain
/// SHA-256 of the 32 key bytes, as the spec writes it.
pub fn auth_key_hash(auth_key: &AuthKey) -> [u8; HASH_LEN] {
    let mut e = Encoder::sha256();
    e.fixed(auth_key.expose_secret());
    e.finish()
        .unwrap_or_else(|_| unreachable!("fixed() never fails"))
}

fn sha256(bytes: &[u8]) -> [u8; HASH_LEN] {
    let mut e = Encoder::sha256();
    e.fixed(bytes);
    e.finish()
        .unwrap_or_else(|_| unreachable!("fixed() never fails"))
}

/// Signs `msg` with an Ed25519 device key after checking the message is for Ed25519.
fn sign_ed25519(alg: SignAlg, key: &Ed25519Seed, msg: &[u8]) -> Result<[u8; SIG_LEN], DeviceError> {
    if alg != SignAlg::Ed25519 {
        // P-256 device keys sign in platform hardware, never in the core.
        return Err(DeviceError::SignAlgMismatch);
    }
    Ok(key.sign(msg))
}

fn verify_with(
    alg: SignAlg,
    key: &DevicePublicKey,
    msg: &[u8],
    sig: &[u8],
) -> Result<(), DeviceError> {
    // The server stores `sign_alg` with the key and rejects a message whose `sign_alg` differs.
    if alg != key.sign_alg() {
        return Err(DeviceError::SignAlgMismatch);
    }
    key.verify_encoded(msg, sig)
}

// ---------------------------------------------------------------------------------------------------

/// A device-login message: login, unlock, refresh, enrol, signup and recover (crypto.md §8.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceLoginMessage {
    sign_alg: SignAlg,
    purpose: Purpose,
    challenge: [u8; CHALLENGE_LEN],
    account_id: AccountId,
    device_id: DeviceId,
    auth_key_hash: [u8; HASH_LEN],
}

impl DeviceLoginMessage {
    /// Length of the encoded message.
    pub const LEN: usize = tags::DEVICE_LOGIN.len() + 1 + 1 + CHALLENGE_LEN + 2 * ID_LEN + HASH_LEN;

    /// Builds the message. `auth_key` must be given exactly for the purposes that bind it (login,
    /// signup, recover: the `auth_key` sent in the same request) and absent for the others, which sign
    /// 32 zero bytes; otherwise [`AuthKeyBinding`](DeviceError::AuthKeyBinding). Purpose `op` is
    /// refused ([`PurposeMismatch`](DeviceError::PurposeMismatch)): it signs device-op messages.
    pub fn new(
        sign_alg: SignAlg,
        purpose: Purpose,
        challenge: [u8; CHALLENGE_LEN],
        account_id: AccountId,
        device_id: DeviceId,
        auth_key: Option<&AuthKey>,
    ) -> Result<Self, DeviceError> {
        if purpose == Purpose::Op {
            return Err(DeviceError::PurposeMismatch);
        }
        let auth_key_hash = match (purpose.binds_auth_key(), auth_key) {
            (true, Some(k)) => auth_key_hash(k),
            (false, None) => [0u8; HASH_LEN],
            _ => return Err(DeviceError::AuthKeyBinding),
        };
        Ok(Self {
            sign_alg,
            purpose,
            challenge,
            account_id,
            device_id,
            auth_key_hash,
        })
    }

    /// The signing algorithm bound into the message.
    pub fn sign_alg(&self) -> SignAlg {
        self.sign_alg
    }

    /// The purpose.
    pub fn purpose(&self) -> Purpose {
        self.purpose
    }

    /// The challenge.
    pub fn challenge(&self) -> &[u8; CHALLENGE_LEN] {
        &self.challenge
    }

    /// The account.
    pub fn account_id(&self) -> AccountId {
        self.account_id
    }

    /// The device.
    pub fn device_id(&self) -> DeviceId {
        self.device_id
    }

    /// `SHA-256(auth_key)`, or 32 zero bytes.
    pub fn auth_key_hash(&self) -> &[u8; HASH_LEN] {
        &self.auth_key_hash
    }

    /// The exact bytes the device key signs.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::with_capacity(Self::LEN);
        e.tag(tags::DEVICE_LOGIN)
            .u8(self.sign_alg.code())
            .u8(self.purpose.code())
            .fixed(&self.challenge)
            .id(&self.account_id)
            .id(&self.device_id)
            .fixed(&self.auth_key_hash);
        e.finish()
            .unwrap_or_else(|_| unreachable!("fixed-size fields only"))
    }

    /// Parses an encoded message (for logging, debugging and tests; a verifier rebuilds the message
    /// from its own state instead). Checks the same rules as [`new`](Self::new), as far as they can be
    /// seen without the `auth_key`: purpose not `op`, and zero `auth_key_hash` for the purposes that
    /// don't bind it.
    pub fn decode(bytes: &[u8]) -> Result<Self, DeviceError> {
        let mut d = Decoder::new(bytes);
        d.tag(tags::DEVICE_LOGIN)?;
        let sign_alg = SignAlg::from_code(d.u8()?)?;
        let purpose = Purpose::from_code(d.u8()?)?;
        let challenge = d.array()?;
        let account_id = d.id()?;
        let device_id = d.id()?;
        let auth_key_hash: [u8; HASH_LEN] = d.array()?;
        d.finish()?;
        if purpose == Purpose::Op {
            return Err(DeviceError::PurposeMismatch);
        }
        if !purpose.binds_auth_key() && auth_key_hash != [0u8; HASH_LEN] {
            return Err(DeviceError::AuthKeyBinding);
        }
        Ok(Self {
            sign_alg,
            purpose,
            challenge,
            account_id,
            device_id,
            auth_key_hash,
        })
    }

    /// Signs with an Ed25519 device key. A message for P-256 is refused
    /// ([`SignAlgMismatch`](DeviceError::SignAlgMismatch)): the platform signs [`encode`](Self::encode)
    /// itself.
    pub fn sign(&self, key: &Ed25519Seed) -> Result<[u8; SIG_LEN], DeviceError> {
        sign_ed25519(self.sign_alg, key, &self.encode())
    }

    /// Verifies `sig` over this (expected) message with the device's stored key. Fails with
    /// [`SignAlgMismatch`](DeviceError::SignAlgMismatch) if the message's `sign_alg` isn't the key's.
    pub fn verify(&self, key: &DevicePublicKey, sig: &[u8]) -> Result<(), DeviceError> {
        verify_with(self.sign_alg, key, &self.encode(), sig)
    }
}

// ---------------------------------------------------------------------------------------------------

/// The device-op codes of crypto.md §8.1. The server derives the code from the route it serves, never
/// from the request (CR-12).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OpCode {
    /// `0x01`, `POST /v1/devices/{id}/revoke`; target = `device_id`.
    RevokeDevice,
    /// `0x02`, `POST /v1/security-keys/begin`; no target.
    SecurityKeyBegin,
    /// `0x03`, `POST /v1/security-keys/finish`; no target.
    SecurityKeyFinish,
    /// `0x04`, `DELETE /v1/security-keys/{cred}`; target = credential id bytes.
    SecurityKeyDelete,
    /// `0x05`, `POST /v1/account/password` (MP or `KdfParams` change); no target.
    AccountPassword,
    /// `0x06`, `POST /v1/account/recovery-kit`; no target.
    RecoveryKit,
    /// `0x07`, `POST /v1/account/policy`; no target.
    AccountPolicy,
    /// `0x08`, `POST /v1/account/commit` (incl. restore, crypto.md §5.5); no target.
    AccountCommit,
    /// `0x09`, `POST /v1/account/rotate-keys`; no target.
    RotateKeys,
    /// `0x0A`, `POST /v1/recover/{id}/cancel`; target = `recovery_id`.
    RecoveryCancel,
    /// `0x0B`, `POST /v1/devices/{id}/key` (D74, crypto.md §25); target = the caller's own
    /// `device_id`.
    DeviceKey,
    /// `0x0C`, `POST /v1/approvals/{id}/approve` (keyless, crypto.md §26.4); target = `approval_id`.
    ApprovalApprove,
    /// `0x0D`, `POST /v1/actions/{id}/cancel` (keyless, crypto.md §26.3.2); target = `action_id`.
    ActionCancel,
    /// `0x0E`, `POST /v1/approvals/{id}/deny` (keyless, crypto.md §26.4); target = `approval_id`.
    ApprovalDeny,
    /// `0x0F`, `POST /v1/devices/{id}/approval-key` (crypto.md §26.5); target = the caller's own
    /// `device_id`.
    ApprovalKey,
    /// `0x10`, `POST /v1/account/reanchor` (keyless start/finish of a manual re-anchor, crypto.md
    /// §26.3); target = `vault_id`.
    Reanchor,
    /// `0x11`, `POST /v1/devices/{id}/attest` (crypto.md §26.11); target = the caller's own
    /// `device_id`.
    Attest,
}

/// What kind of target an op code takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetKind {
    None,
    /// Empty, or a 32 B record hash (op `0x07`, IP-4: the keyed `policy` step-up and the keyless
    /// `policy` action bind the record's `params_hash`).
    OptionalHash,
    Device,
    Credential,
    Recovery,
    Approval,
    Action,
    Vault,
}

impl OpCode {
    /// Every op code, in code order.
    pub const ALL: [OpCode; 17] = [
        Self::RevokeDevice,
        Self::SecurityKeyBegin,
        Self::SecurityKeyFinish,
        Self::SecurityKeyDelete,
        Self::AccountPassword,
        Self::RecoveryKit,
        Self::AccountPolicy,
        Self::AccountCommit,
        Self::RotateKeys,
        Self::RecoveryCancel,
        Self::DeviceKey,
        Self::ApprovalApprove,
        Self::ActionCancel,
        Self::ApprovalDeny,
        Self::ApprovalKey,
        Self::Reanchor,
        Self::Attest,
    ];

    /// The signed byte.
    pub const fn code(self) -> u8 {
        match self {
            Self::RevokeDevice => 0x01,
            Self::SecurityKeyBegin => 0x02,
            Self::SecurityKeyFinish => 0x03,
            Self::SecurityKeyDelete => 0x04,
            Self::AccountPassword => 0x05,
            Self::RecoveryKit => 0x06,
            Self::AccountPolicy => 0x07,
            Self::AccountCommit => 0x08,
            Self::RotateKeys => 0x09,
            Self::RecoveryCancel => 0x0A,
            Self::DeviceKey => 0x0B,
            Self::ApprovalApprove => 0x0C,
            Self::ActionCancel => 0x0D,
            Self::ApprovalDeny => 0x0E,
            Self::ApprovalKey => 0x0F,
            Self::Reanchor => 0x10,
            Self::Attest => 0x11,
        }
    }

    /// Parses the signed byte.
    pub const fn from_code(code: u8) -> Result<Self, DeviceError> {
        match code {
            0x01 => Ok(Self::RevokeDevice),
            0x02 => Ok(Self::SecurityKeyBegin),
            0x03 => Ok(Self::SecurityKeyFinish),
            0x04 => Ok(Self::SecurityKeyDelete),
            0x05 => Ok(Self::AccountPassword),
            0x06 => Ok(Self::RecoveryKit),
            0x07 => Ok(Self::AccountPolicy),
            0x08 => Ok(Self::AccountCommit),
            0x09 => Ok(Self::RotateKeys),
            0x0A => Ok(Self::RecoveryCancel),
            0x0B => Ok(Self::DeviceKey),
            0x0C => Ok(Self::ApprovalApprove),
            0x0D => Ok(Self::ActionCancel),
            0x0E => Ok(Self::ApprovalDeny),
            0x0F => Ok(Self::ApprovalKey),
            0x10 => Ok(Self::Reanchor),
            0x11 => Ok(Self::Attest),
            other => Err(DeviceError::UnknownOpCode(other)),
        }
    }

    const fn target_kind(self) -> TargetKind {
        match self {
            Self::RevokeDevice | Self::DeviceKey | Self::ApprovalKey | Self::Attest => {
                TargetKind::Device
            }
            Self::SecurityKeyDelete => TargetKind::Credential,
            Self::RecoveryCancel => TargetKind::Recovery,
            Self::ApprovalApprove | Self::ApprovalDeny => TargetKind::Approval,
            Self::ActionCancel => TargetKind::Action,
            Self::Reanchor => TargetKind::Vault,
            // IP-4: `0x02`'s step-up may be bound to SHA-256 of the registration challenge (a key
            // add's evidence, crypto §8.2); the op itself carries none, so a bound step-up can't be
            // spent here and is consumed at `finish`.
            Self::AccountPolicy | Self::SecurityKeyBegin => TargetKind::OptionalHash,
            _ => TargetKind::None,
        }
    }
}

/// The `target` of a device-op message: the endpoint's path parameter as raw bytes (crypto.md §8.1).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum OpTarget {
    /// No path parameter (empty bytes).
    None,
    /// A `device_id` (op `0x01`).
    Device(DeviceId),
    /// A WebAuthn credential id, 1 to [`CREDENTIAL_ID_MAX_LEN`] bytes (op `0x04`).
    Credential(Vec<u8>),
    /// A `recovery_id` (op `0x0A`).
    Recovery(RecoveryId),
    /// An `approval_id` (ops `0x0C`, `0x0E`).
    Approval(ApprovalId),
    /// An `action_id` (op `0x0D`).
    Action(ActionId),
    /// A `vault_id` (op `0x10`).
    Vault(VaultId),
    /// A 32 B hash a step-up or op is bound to (IP-4): the signed account policy record's
    /// `params_hash` (op `0x07`, data-model §20.1), or for a `key_add` step-up SHA-256 of the
    /// registration challenge (op `0x02`'s purpose, crypto §8.2).
    ParamsHash([u8; 32]),
}

impl OpTarget {
    /// The raw bytes that are signed (inside the `u32` length prefix).
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::None => &[],
            Self::Device(id) => id.as_bytes(),
            Self::Credential(c) => c,
            Self::Recovery(id) => id.as_bytes(),
            Self::Approval(id) => id.as_bytes(),
            Self::Action(id) => id.as_bytes(),
            Self::Vault(id) => id.as_bytes(),
            Self::ParamsHash(h) => h,
        }
    }

    /// Interprets raw target bytes for `op`: 16 B for a device or recovery id, 1–1023 B for a
    /// credential id, empty otherwise. Anything else is [`TargetMismatch`](DeviceError::TargetMismatch).
    pub fn from_bytes(op: OpCode, bytes: &[u8]) -> Result<Self, DeviceError> {
        let id = || <[u8; ID_LEN]>::try_from(bytes).map_err(|_| DeviceError::TargetMismatch);
        match op.target_kind() {
            TargetKind::None if bytes.is_empty() => Ok(Self::None),
            TargetKind::None => Err(DeviceError::TargetMismatch),
            TargetKind::Device => Ok(Self::Device(DeviceId::from_bytes(id()?))),
            TargetKind::Recovery => Ok(Self::Recovery(RecoveryId::from_bytes(id()?))),
            TargetKind::Approval => Ok(Self::Approval(ApprovalId::from_bytes(id()?))),
            TargetKind::Action => Ok(Self::Action(ActionId::from_bytes(id()?))),
            TargetKind::Vault => Ok(Self::Vault(VaultId::from_bytes(id()?))),
            TargetKind::OptionalHash if bytes.is_empty() => Ok(Self::None),
            TargetKind::OptionalHash => <[u8; 32]>::try_from(bytes)
                .map(Self::ParamsHash)
                .map_err(|_| DeviceError::TargetMismatch),
            TargetKind::Credential => {
                if bytes.is_empty() || bytes.len() > CREDENTIAL_ID_MAX_LEN {
                    Err(DeviceError::TargetMismatch)
                } else {
                    Ok(Self::Credential(bytes.to_vec()))
                }
            }
        }
    }

    fn fits(&self, op: OpCode) -> bool {
        match (op.target_kind(), self) {
            (TargetKind::None, Self::None)
            | (TargetKind::Device, Self::Device(_))
            | (TargetKind::Recovery, Self::Recovery(_))
            | (TargetKind::Approval, Self::Approval(_))
            | (TargetKind::Action, Self::Action(_))
            | (TargetKind::Vault, Self::Vault(_))
            | (TargetKind::OptionalHash, Self::None | Self::ParamsHash(_)) => true,
            (TargetKind::Credential, Self::Credential(c)) => {
                !c.is_empty() && c.len() <= CREDENTIAL_ID_MAX_LEN
            }
            _ => false,
        }
    }
}

/// A device-op message (crypto.md §8.1): binds the device to one operation, one target and one exact
/// request body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceOpMessage {
    sign_alg: SignAlg,
    op_code: OpCode,
    challenge: [u8; CHALLENGE_LEN],
    account_id: AccountId,
    device_id: DeviceId,
    target: OpTarget,
    body_hash: [u8; HASH_LEN],
}

impl DeviceOpMessage {
    /// Builds the message over the exact request body bytes (hashed with SHA-256 here). The target must
    /// fit the op code ([`TargetMismatch`](DeviceError::TargetMismatch) otherwise). `challenge` is a
    /// fresh challenge of purpose `op`.
    pub fn new(
        sign_alg: SignAlg,
        op_code: OpCode,
        challenge: [u8; CHALLENGE_LEN],
        account_id: AccountId,
        device_id: DeviceId,
        target: OpTarget,
        request_body: &[u8],
    ) -> Result<Self, DeviceError> {
        Self::with_body_hash(
            sign_alg,
            op_code,
            challenge,
            account_id,
            device_id,
            target,
            sha256(request_body),
        )
    }

    /// As [`new`](Self::new), with `SHA-256(request body)` already computed (e.g. hashed while
    /// streaming).
    pub fn with_body_hash(
        sign_alg: SignAlg,
        op_code: OpCode,
        challenge: [u8; CHALLENGE_LEN],
        account_id: AccountId,
        device_id: DeviceId,
        target: OpTarget,
        body_hash: [u8; HASH_LEN],
    ) -> Result<Self, DeviceError> {
        if !target.fits(op_code) {
            return Err(DeviceError::TargetMismatch);
        }
        Ok(Self {
            sign_alg,
            op_code,
            challenge,
            account_id,
            device_id,
            target,
            body_hash,
        })
    }

    /// The signing algorithm bound into the message.
    pub fn sign_alg(&self) -> SignAlg {
        self.sign_alg
    }

    /// The operation.
    pub fn op_code(&self) -> OpCode {
        self.op_code
    }

    /// The challenge.
    pub fn challenge(&self) -> &[u8; CHALLENGE_LEN] {
        &self.challenge
    }

    /// The account.
    pub fn account_id(&self) -> AccountId {
        self.account_id
    }

    /// The device that signs (the caller).
    pub fn device_id(&self) -> DeviceId {
        self.device_id
    }

    /// The target.
    pub fn target(&self) -> &OpTarget {
        &self.target
    }

    /// `SHA-256(exact request body)`.
    pub fn body_hash(&self) -> &[u8; HASH_LEN] {
        &self.body_hash
    }

    /// The exact bytes the device key signs.
    pub fn encode(&self) -> Vec<u8> {
        let target = self.target.as_bytes();
        let mut e = Encoder::with_capacity(
            tags::DEVICE_OP.len() + 2 + CHALLENGE_LEN + 2 * ID_LEN + 4 + target.len() + HASH_LEN,
        );
        e.tag(tags::DEVICE_OP)
            .u8(self.sign_alg.code())
            .u8(self.op_code.code())
            .fixed(&self.challenge)
            .id(&self.account_id)
            .id(&self.device_id)
            .var(target)
            .fixed(&self.body_hash);
        // The target is at most 1023 B (checked at construction), so the u32 prefix can't overflow.
        e.finish()
            .unwrap_or_else(|_| unreachable!("target length is bounded"))
    }

    /// Parses an encoded message (see [`DeviceLoginMessage::decode`]).
    pub fn decode(bytes: &[u8]) -> Result<Self, DeviceError> {
        let mut d = Decoder::new(bytes);
        d.tag(tags::DEVICE_OP)?;
        let sign_alg = SignAlg::from_code(d.u8()?)?;
        let op_code = OpCode::from_code(d.u8()?)?;
        let challenge = d.array()?;
        let account_id = d.id()?;
        let device_id = d.id()?;
        let target = OpTarget::from_bytes(op_code, d.var()?)?;
        let body_hash = d.array()?;
        d.finish()?;
        Ok(Self {
            sign_alg,
            op_code,
            challenge,
            account_id,
            device_id,
            target,
            body_hash,
        })
    }

    /// Signs with an Ed25519 device key (see [`DeviceLoginMessage::sign`]).
    pub fn sign(&self, key: &Ed25519Seed) -> Result<[u8; SIG_LEN], DeviceError> {
        sign_ed25519(self.sign_alg, key, &self.encode())
    }

    /// Verifies `sig` over this (expected) message with the device's stored key (see
    /// [`DeviceLoginMessage::verify`]).
    pub fn verify(&self, key: &DevicePublicKey, sig: &[u8]) -> Result<(), DeviceError> {
        verify_with(self.sign_alg, key, &self.encode(), sig)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret::SecretArray;

    fn ids() -> (AccountId, DeviceId) {
        (
            AccountId::from_bytes([1; 16]),
            DeviceId::from_bytes([2; 16]),
        )
    }

    #[test]
    fn purpose_table() {
        for (i, p) in Purpose::ALL.into_iter().enumerate() {
            assert_eq!(usize::from(p.code()), i + 1);
            assert_eq!(Purpose::from_code(p.code()), Ok(p));
            assert_eq!(Purpose::from_name(p.name()), Some(p));
        }
        assert_eq!(Purpose::from_code(8), Err(DeviceError::UnknownPurpose(8)));
        assert_eq!(Purpose::from_name("Login"), None);
    }

    #[test]
    fn op_code_table() {
        for (i, op) in OpCode::ALL.into_iter().enumerate() {
            assert_eq!(usize::from(op.code()), i + 1);
            assert_eq!(OpCode::from_code(op.code()), Ok(op));
        }
        assert_eq!(OpCode::from_code(0), Err(DeviceError::UnknownOpCode(0)));
        assert_eq!(
            OpCode::from_code(0x12),
            Err(DeviceError::UnknownOpCode(0x12))
        );
    }

    #[test]
    fn auth_key_binding_rules() {
        let (a, d) = ids();
        let k = AuthKey::from_secret(SecretArray::from_array([9; 32]));
        for p in Purpose::ALL {
            let with = DeviceLoginMessage::new(SignAlg::Ed25519, p, [0; 32], a, d, Some(&k));
            let without = DeviceLoginMessage::new(SignAlg::Ed25519, p, [0; 32], a, d, None);
            match p {
                Purpose::Op => {
                    assert_eq!(with, Err(DeviceError::PurposeMismatch));
                    assert_eq!(without, Err(DeviceError::PurposeMismatch));
                }
                p if p.binds_auth_key() => {
                    assert_eq!(with.unwrap().auth_key_hash(), &auth_key_hash(&k));
                    assert_eq!(without, Err(DeviceError::AuthKeyBinding));
                }
                _ => {
                    assert_eq!(with, Err(DeviceError::AuthKeyBinding));
                    assert_eq!(without.unwrap().auth_key_hash(), &[0; 32]);
                }
            }
        }
    }

    #[test]
    fn login_round_trip_and_decode_rules() {
        let (a, d) = ids();
        let m =
            DeviceLoginMessage::new(SignAlg::P256, Purpose::Refresh, [5; 32], a, d, None).unwrap();
        let bytes = m.encode();
        assert_eq!(bytes.len(), DeviceLoginMessage::LEN);
        assert_eq!(DeviceLoginMessage::decode(&bytes), Ok(m));

        let mut op = bytes.clone();
        op[tags::DEVICE_LOGIN.len() + 1] = Purpose::Op.code();
        assert_eq!(
            DeviceLoginMessage::decode(&op),
            Err(DeviceError::PurposeMismatch)
        );
        let mut nonzero = bytes.clone();
        *nonzero.last_mut().unwrap() = 1;
        assert_eq!(
            DeviceLoginMessage::decode(&nonzero),
            Err(DeviceError::AuthKeyBinding)
        );
        assert!(matches!(
            DeviceLoginMessage::decode(&bytes[..bytes.len() - 1]),
            Err(DeviceError::Malformed(_))
        ));
    }

    #[test]
    fn op_targets() {
        let (a, d) = ids();
        let dev = OpTarget::Device(DeviceId::from_bytes([3; 16]));
        let ok = |op, t: OpTarget| {
            DeviceOpMessage::new(SignAlg::Ed25519, op, [0; 32], a, d, t, b"{}").map(|_| ())
        };
        assert_eq!(ok(OpCode::RevokeDevice, dev.clone()), Ok(()));
        assert_eq!(
            ok(OpCode::RevokeDevice, OpTarget::None),
            Err(DeviceError::TargetMismatch)
        );
        assert_eq!(
            ok(OpCode::AccountPassword, dev),
            Err(DeviceError::TargetMismatch)
        );
        assert_eq!(
            ok(OpCode::SecurityKeyDelete, OpTarget::Credential(vec![])),
            Err(DeviceError::TargetMismatch)
        );
        assert_eq!(
            ok(
                OpCode::SecurityKeyDelete,
                OpTarget::Credential(vec![1; 1024])
            ),
            Err(DeviceError::TargetMismatch)
        );
        assert_eq!(
            ok(
                OpCode::SecurityKeyDelete,
                OpTarget::Credential(vec![1; 1023])
            ),
            Ok(())
        );
        assert_eq!(
            OpTarget::from_bytes(OpCode::RecoveryCancel, &[0; 15]),
            Err(DeviceError::TargetMismatch)
        );
        assert_eq!(
            OpTarget::from_bytes(OpCode::RotateKeys, &[0]),
            Err(DeviceError::TargetMismatch)
        );

        let m = DeviceOpMessage::new(
            SignAlg::Ed25519,
            OpCode::SecurityKeyDelete,
            [7; 32],
            a,
            d,
            OpTarget::Credential(vec![0xab; 40]),
            b"{\"auth_key\":\"x\"}",
        )
        .unwrap();
        assert_eq!(DeviceOpMessage::decode(&m.encode()), Ok(m));
    }

    #[test]
    fn p256_messages_are_not_signed_by_the_core() {
        let (a, d) = ids();
        let seed = Ed25519Seed::from_secret(SecretArray::from_array([4; 32]));
        let m =
            DeviceLoginMessage::new(SignAlg::P256, Purpose::Unlock, [0; 32], a, d, None).unwrap();
        assert_eq!(m.sign(&seed), Err(DeviceError::SignAlgMismatch));
        let ed = DevicePublicKey::Ed25519(seed.public_key().unwrap());
        let m2 = DeviceLoginMessage::new(SignAlg::Ed25519, Purpose::Unlock, [0; 32], a, d, None)
            .unwrap();
        let sig = m2.sign(&seed).unwrap();
        m2.verify(&ed, &sig).unwrap();
        // Same key, message claiming P-256: refused before any signature check.
        assert_eq!(m.verify(&ed, &sig), Err(DeviceError::SignAlgMismatch));
    }
}

// ---------------------------------------------------------------------------------------------------

/// The new key's proof of possession at an in-place device key upgrade (crypto.md §25, D74):
///
/// ```text
/// device-key-change = "pvault/v1/device-key-change"\0 ‖ new sign_alg u8 ‖ challenge (32)
///                     ‖ account_id (16) ‖ device_id (16)
///                     ‖ old sign_alg u8 ‖ SHA-256(old sign_pk) (32)
///                     ‖ new sign_pk (u32 len ‖ bytes)
/// ```
///
/// `challenge` is the single-use `op` challenge the current key's [`DeviceOpMessage`] (op `0x0B`)
/// covers in the same request. A verifier builds it from its own state (the stored challenge, the
/// **stored** current key) and the new key sent in the body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceKeyChangeMessage {
    new_key: DevicePublicKey,
    challenge: [u8; CHALLENGE_LEN],
    account_id: AccountId,
    device_id: DeviceId,
    old_key: DevicePublicKey,
}

impl DeviceKeyChangeMessage {
    /// Builds the message. The keys are parsed public keys, so their encodings follow §8.1's rules.
    pub fn new(
        new_key: DevicePublicKey,
        challenge: [u8; CHALLENGE_LEN],
        account_id: AccountId,
        device_id: DeviceId,
        old_key: DevicePublicKey,
    ) -> Self {
        Self {
            new_key,
            challenge,
            account_id,
            device_id,
            old_key,
        }
    }

    /// The key that signs it (the new one).
    pub fn new_key(&self) -> &DevicePublicKey {
        &self.new_key
    }

    /// The exact bytes the new device key signs.
    pub fn encode(&self) -> Vec<u8> {
        let new_pk = self.new_key.to_bytes();
        let mut e = Encoder::with_capacity(
            tags::DEVICE_KEY_CHANGE.len()
                + 2
                + CHALLENGE_LEN
                + 2 * ID_LEN
                + HASH_LEN
                + 4
                + new_pk.len(),
        );
        e.tag(tags::DEVICE_KEY_CHANGE)
            .u8(self.new_key.sign_alg().code())
            .fixed(&self.challenge)
            .id(&self.account_id)
            .id(&self.device_id)
            .u8(self.old_key.sign_alg().code())
            .fixed(&sha256(&self.old_key.to_bytes()))
            .var(&new_pk);
        e.finish()
            .unwrap_or_else(|_| unreachable!("a public key is at most 65 bytes"))
    }

    /// Signs with an Ed25519 **new** key (tests; a P-256 key signs [`encode`](Self::encode) in
    /// hardware).
    pub fn sign(&self, key: &Ed25519Seed) -> Result<[u8; SIG_LEN], DeviceError> {
        sign_ed25519(self.new_key.sign_alg(), key, &self.encode())
    }

    /// Verifies `sig` with the new key it names.
    pub fn verify(&self, sig: &[u8]) -> Result<(), DeviceError> {
        verify_with(self.new_key.sign_alg(), &self.new_key, &self.encode(), sig)
    }
}
