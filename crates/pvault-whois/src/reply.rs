//! The reduced whois answer (tailscale-gate §2(b)): exactly the fields the server's rule needs
//! (api.md §1.2 step 3), nothing else from tailscaled's `WhoIsResponse`.

use serde::{Deserialize, Serialize};

/// `GET /whois` 200 body. Both sides parse it strictly (unknown fields refused).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WhoisReply {
    /// `UserProfile.LoginName` (exact; `tagged-devices` for tagged nodes).
    pub login: String,
    /// `Node.StableID`.
    pub node_stable_id: String,
    /// Short node name (`Node.ComputedName`, else the first label of `Node.Name`).
    pub node_name: String,
    /// The node carries ACL tags (or is owned by the synthetic `tagged-devices` user).
    pub tagged: bool,
    /// `Hostinfo.ShareeNode`: a node shared in from another tailnet.
    pub sharee: bool,
    /// The node is the server itself (its StableID equals `Self.ID` from `status`).
    #[serde(rename = "self")]
    pub is_self: bool,
}

/// Longest StableID accepted from tailscaled (they are ~17 characters today).
pub const MAX_STABLE_ID_LEN: usize = 64;

/// Whether `s` looks like a Tailscale StableID: 1–64 ASCII letters and digits.
pub fn is_valid_stable_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_STABLE_ID_LEN && s.bytes().all(|b| b.is_ascii_alphanumeric())
}
