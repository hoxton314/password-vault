//! Which keys the daemon's ssh-agent serves: one rule, for the agent and for what the desktop says
//! about a key.

use ssh_key::PublicKey;
use ssh_key::public::KeyData;

/// The smallest RSA key the agent uses (OpenSSH's own `RequiredRSASize` default is lower: 1024).
const MIN_RSA_BITS: usize = 2048;

/// Whether the agent serves this key: Ed25519, ECDSA (P-256/384/521), RSA of at least 2048 bits.
/// `sk-*` keys need the hardware token, not the agent.
pub fn served(key: &KeyData) -> bool {
    match key {
        KeyData::Ed25519(_) | KeyData::Ecdsa(_) => true,
        KeyData::Rsa(k) => (k.n().as_positive_bytes()).is_some_and(|n| {
            let zeros = n.first().map_or(0, |b| b.leading_zeros() as usize);
            n.len() * 8 - zeros >= MIN_RSA_BITS
        }),
        _ => false,
    }
}

/// [`served`] for a public key line (`ssh-ed25519 AAAA… comment`). `None`: not a key line.
pub fn line_served(line: &str) -> Option<bool> {
    let key = PublicKey::from_openssh(line.trim()).ok()?;
    Some(served(key.key_data()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines() {
        let ed =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f me";
        assert_eq!(line_served(ed), Some(true));
        assert_eq!(line_served(""), None);
        assert_eq!(line_served("no key"), None);
    }
}
