//! `/etc/password-vault/clients.conf` (api.md §1.2a, D47, tailscale-gate §4.5): the vault-client node
//! list. One line per node, `<StableID> <name>`; `#` comments and blank lines allowed. Any malformed
//! line, a duplicate StableID, or a missing file → the whole list is rejected and the gate denies
//! everything (fail closed).

use std::collections::BTreeMap;
use std::path::Path;

use pvault_whois::reply::is_valid_stable_id;

/// Largest accepted file (a handful of lines in practice).
pub const MAX_FILE_LEN: u64 = 64 * 1024;

/// A parsed list: StableID → name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientsList {
    nodes: BTreeMap<String, String>,
}

/// Why the file was rejected (no file contents in it beyond a line number).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ClientsError {
    /// Couldn't read the file.
    #[error("cannot read clients.conf: {0}")]
    Read(String),
    /// Too large.
    #[error("clients.conf is too large")]
    TooLarge,
    /// A line isn't `<StableID> <name>`.
    #[error("clients.conf line {0} is malformed")]
    Malformed(usize),
    /// A StableID is listed twice.
    #[error("clients.conf line {0} repeats a StableID")]
    Duplicate(usize),
}

impl ClientsList {
    /// Parses the file contents.
    pub fn parse(text: &str) -> Result<Self, ClientsError> {
        let mut nodes = BTreeMap::new();
        for (i, raw) in text.lines().enumerate() {
            let line_no = i + 1;
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut parts = line.splitn(2, char::is_whitespace);
            let id = parts.next().unwrap_or_default();
            let name = parts.next().map(str::trim).unwrap_or_default();
            if !is_valid_stable_id(id)
                || name.is_empty()
                || name.len() > 128
                || name.chars().any(char::is_control)
            {
                return Err(ClientsError::Malformed(line_no));
            }
            if nodes.insert(id.to_owned(), name.to_owned()).is_some() {
                return Err(ClientsError::Duplicate(line_no));
            }
        }
        Ok(Self { nodes })
    }

    /// Reads and parses a file.
    pub fn load(path: &Path) -> Result<Self, ClientsError> {
        let md = std::fs::metadata(path).map_err(|e| ClientsError::Read(e.kind().to_string()))?;
        if md.len() > MAX_FILE_LEN {
            return Err(ClientsError::TooLarge);
        }
        let text =
            std::fs::read_to_string(path).map_err(|e| ClientsError::Read(e.kind().to_string()))?;
        Self::parse(&text)
    }

    /// Builds a list from `(StableID, name)` pairs (tests).
    pub fn from_pairs<'a>(pairs: impl IntoIterator<Item = (&'a str, &'a str)>) -> Self {
        Self {
            nodes: pairs
                .into_iter()
                .map(|(a, b)| (a.to_owned(), b.to_owned()))
                .collect(),
        }
    }

    /// Whether `stable_id` is listed (exact string compare).
    pub fn contains(&self, stable_id: &str) -> bool {
        self.nodes.contains_key(stable_id)
    }

    /// Number of listed nodes.
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Whether no node is listed.
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse() {
        let l = ClientsList::parse(
            "# vault clients\n\nnABC123CNTRL iphone\nnDEF456CNTRL  desktop arch \n",
        )
        .unwrap();
        assert_eq!(l.len(), 2);
        assert!(l.contains("nABC123CNTRL"));
        assert!(!l.contains("nabc123cntrl"));
        assert!(!l.contains("nABC123CNTR"));
        assert_eq!(ClientsList::parse("").unwrap().len(), 0);
        assert_eq!(
            ClientsList::parse("nABC iphone\nnABC ipad"),
            Err(ClientsError::Duplicate(2))
        );
        for bad in ["nABC", "n-ABC iphone", "nABC\u{7}x x", " nABC/1 x"] {
            assert!(ClientsList::parse(bad).is_err(), "{bad:?}");
        }
    }
}
