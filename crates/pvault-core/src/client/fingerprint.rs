//! Fork detection across devices (crypto OPEN-6, D51; crypto §5.3 "Fork / freeze", §5.6): a short,
//! human-comparable fingerprint of the verified heads, shown on two devices side by side.
//!
//! **Construction (no new crypto).** A manifest's hash, `SHA-256(manifest)` over the body and every
//! signature (crypto §5.1), already identifies a head and everything before it (each manifest chains
//! `prev_hash`). The fingerprint is the head's `seq` plus the **first 8 bytes of that hash**, written
//! like the device and credential fingerprints of api.md §4.4/§4.5 (`"1a2b 3c4d 5e6f 7a8b"`): one
//! for the account chain, one per vault chain (vault-only commits never touch the account chain, so
//! a vault fork is visible only in the vault's own fingerprint).
//!
//! Two devices that show the same `seq` must show the same fingerprint; a difference at the same
//! `seq` means the server forked them (alert, don't merge). At different `seq`s, sync the older
//! device first and compare again. 64 bits suffice: the server can't search for a collision,
//! because it can't sign manifests; it can only serve the ones the owner's devices signed.

use super::Client;
use super::device::{DeviceSigner, hex_groups};
use super::error::Result;
use super::transport::Transport;
use crate::encoding::VaultId;
use crate::manifest::ChainPoint;

/// One chain head as shown to the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadFingerprint {
    /// The head's seq.
    pub seq: u64,
    /// First 8 bytes of the head hash, `"1a2b 3c4d 5e6f 7a8b"`.
    pub fingerprint: String,
}

impl HeadFingerprint {
    /// The fingerprint of a chain point.
    pub fn of(point: &ChainPoint) -> Self {
        Self {
            seq: point.seq,
            fingerprint: hex_groups(&point.hash[..8]),
        }
    }
}

impl core::fmt::Display for HeadFingerprint {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "#{} {}", self.seq, self.fingerprint)
    }
}

/// The account head and every vault head of the last verified sync.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadFingerprints {
    /// The account chain.
    pub account: HeadFingerprint,
    /// Each vault chain, by vault id.
    pub vaults: Vec<(VaultId, HeadFingerprint)>,
}

impl<T: Transport, S: DeviceSigner> Client<T, S> {
    /// The fork-detection fingerprints of the verified heads (crypto OPEN-6). Sync first on both
    /// devices, then compare.
    pub fn head_fingerprints(&self) -> Result<HeadFingerprints> {
        let a = self.account()?;
        Ok(HeadFingerprints {
            account: HeadFingerprint::of(&a.head.point()),
            vaults: a
                .vaults
                .iter()
                .map(|(id, v)| (*id, HeadFingerprint::of(&v.head.point())))
                .collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format() {
        let mut hash = [0u8; 32];
        hash[..8].copy_from_slice(&[0x1a, 0x2b, 0x3c, 0x4d, 0x5e, 0x6f, 0x7a, 0x8b]);
        hash[8] = 0xff; // beyond the prefix: not shown
        let f = HeadFingerprint::of(&ChainPoint { seq: 42, hash });
        assert_eq!(f.fingerprint, "1a2b 3c4d 5e6f 7a8b");
        assert_eq!(f.to_string(), "#42 1a2b 3c4d 5e6f 7a8b");
        let g = HeadFingerprint::of(&ChainPoint {
            seq: 42,
            hash: [0x1a; 32],
        });
        assert_ne!(f, g, "another head at the same seq differs");
    }
}
