//! The daemon pipe's name and security descriptor, as strings. Pure: tested on Linux.
//!
//! **Name.** `\\.\pipe\pvault-<user SID>-daemon`. One pipe per user (two users on one machine each
//! get their own). The name is predictable (SIDs aren't secret), so it is no protection by itself.
//!
//! **Security descriptor** (SDDL): `O:<sid>G:<sid>D:P(A;;GA;;;<sid>)`: owner and group the user, a
//! *protected* DACL (`P`: nothing inherited) with a single entry granting `GENERIC_ALL` to the user
//! SID. No SYSTEM, no Administrators, no `ALL APPLICATION PACKAGES`, no anonymous or network
//! logons. What that buys, for **the instances `pvault-winsvc` creates**:
//!
//! - another user can't open them, nor add an instance to our pipe;
//! - an AppContainer process of the same user fails the access check (its token needs a package
//!   or capability SID in the DACL);
//! - a low-integrity process of the same user gets no write access: the pipe has no explicit
//!   label, which Windows treats as medium with no-write-up, so it can't send a request.
//!
//! What it does **not** cover: who serves the name while `pvault-winsvc` isn't running. Any
//! process able to create a named pipe (another user, or a sandboxed process of ours) can create
//! one under this name first; then `FILE_FLAG_FIRST_PIPE_INSTANCE` makes our server refuse to
//! start (it doesn't join a squatter's pipe), and clients would talk to the squatter unless they
//! check it. That is why clients check the serving process themselves (`crate::peer`: user SID,
//! integrity level, AppContainer, restricted token, image path). The server checks each client's
//! user SID, integrity level, AppContainer and restricted flags the same way, so a sandboxed client
//! is refused even if the access check above ever let one through (D103).

/// Whether `s` looks like a string SID: `S-1-<authority>(-<sub authority>)+`, digits only.
pub fn is_sid_string(s: &str) -> bool {
    let mut parts = s.split('-');
    if parts.next() != Some("S") || parts.next() != Some("1") {
        return false;
    }
    let rest: Vec<&str> = parts.collect();
    rest.len() >= 2
        && rest.len() <= 16
        && rest
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 20 && p.bytes().all(|b| b.is_ascii_digit()))
}

/// The daemon's pipe name for the user with string SID `sid`; `None` if `sid` isn't a SID string
/// (nothing else may end up in a pipe name or an SDDL string).
pub fn pipe_name(sid: &str) -> Option<String> {
    is_sid_string(sid).then(|| format!(r"\\.\pipe\pvault-{sid}-daemon"))
}

/// The pipe's security descriptor in SDDL (see the module docs); `None` for a bad SID.
pub fn pipe_sddl(sid: &str) -> Option<String> {
    is_sid_string(sid).then(|| format!("O:{sid}G:{sid}D:P(A;;GA;;;{sid})"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SID: &str = "S-1-5-21-1004336348-1177238915-682003330-1001";

    #[test]
    fn sid_strings() {
        assert!(is_sid_string(SID));
        assert!(is_sid_string("S-1-5-18"));
        for bad in [
            "",
            "S-1",
            "S-1-5",
            "S-2-5-18",
            "s-1-5-18",
            "S-1-5-18;",
            "S-1-5-18)(A;;GA;;;WD",
            "S-1-5--18",
            "S-1-5-1x",
            r"S-1-5-18\x",
        ] {
            assert!(!is_sid_string(bad), "{bad}");
        }
    }

    #[test]
    fn name_and_sddl() {
        assert_eq!(
            pipe_name(SID).unwrap(),
            r"\\.\pipe\pvault-S-1-5-21-1004336348-1177238915-682003330-1001-daemon"
        );
        assert_eq!(
            pipe_sddl(SID).unwrap(),
            format!("O:{SID}G:{SID}D:P(A;;GA;;;{SID})")
        );
        assert!(pipe_sddl("S-1-1-0)(A;;GA;;;WD").is_none());
        assert!(pipe_name("..\\x").is_none());
    }
}
