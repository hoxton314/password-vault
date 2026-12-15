//! Agent protocol messages (RFC 9987, formerly draft-ietf-sshm-ssh-agent) and OpenSSH's
//! `session-bind@openssh.com` extension (OpenSSH `PROTOCOL.agent` §1), plus the parsers that tell
//! what a signature request is for.

use super::wire::{Malformed, Reader, Writer};

/// Largest message we accept (OpenSSH's `AGENT_MAX_LEN`). A bigger length closes the connection.
pub const MAX_MESSAGE: usize = 256 * 1024;
/// Largest session identifier in a `session-bind` (OpenSSH's `AGENT_MAX_SID_LEN`).
pub const MAX_SESSION_ID: usize = 128;
/// Most `session-bind`s recorded on one connection (OpenSSH's `AGENT_MAX_SESSION_IDS`).
pub const MAX_BINDINGS: usize = 16;

/// Message numbers (RFC 9987 §6.1).
pub mod num {
    /// `SSH_AGENT_FAILURE`.
    pub const FAILURE: u8 = 5;
    /// `SSH_AGENT_SUCCESS`.
    pub const SUCCESS: u8 = 6;
    /// `SSH_AGENTC_REQUEST_IDENTITIES`.
    pub const REQUEST_IDENTITIES: u8 = 11;
    /// `SSH_AGENT_IDENTITIES_ANSWER`.
    pub const IDENTITIES_ANSWER: u8 = 12;
    /// `SSH_AGENTC_SIGN_REQUEST`.
    pub const SIGN_REQUEST: u8 = 13;
    /// `SSH_AGENT_SIGN_RESPONSE`.
    pub const SIGN_RESPONSE: u8 = 14;
    /// `SSH_AGENTC_EXTENSION`.
    pub const EXTENSION: u8 = 27;
    /// `SSH_AGENT_EXTENSION_FAILURE`.
    pub const EXTENSION_FAILURE: u8 = 28;
    /// `SSH_AGENT_EXTENSION_RESPONSE`.
    pub const EXTENSION_RESPONSE: u8 = 29;
}

/// `SSH2_MSG_USERAUTH_REQUEST` (RFC 4252).
const USERAUTH_REQUEST: u8 = 50;
/// The `session-bind` extension's name.
pub const SESSION_BIND: &str = "session-bind@openssh.com";

/// A request from a client, borrowing from the message.
#[derive(Debug, PartialEq, Eq)]
pub enum AgentRequest<'a> {
    /// List the keys.
    RequestIdentities,
    /// Sign `data` with the key `key_blob`.
    Sign {
        /// Public key blob.
        key_blob: &'a [u8],
        /// What to sign.
        data: &'a [u8],
        /// `SSH_AGENT_RSA_SHA2_*` flags.
        flags: u32,
    },
    /// `session-bind@openssh.com`.
    SessionBind {
        /// The server's host key blob.
        host_key: &'a [u8],
        /// The session identifier (exchange hash).
        session_id: &'a [u8],
        /// The host key's signature over the session identifier.
        signature: &'a [u8],
        /// Bound for forwarding rather than for authentication.
        forwarding: bool,
    },
    /// The `query` extension.
    Query,
    /// Anything else, including add/remove/lock and unknown extensions: answered with a failure.
    Unsupported(u8),
}

/// Parses one message body (type byte + contents, without the length).
pub fn parse_request(msg: &[u8]) -> Result<AgentRequest<'_>, Malformed> {
    let mut r = Reader::new(msg);
    let t = r.u8()?;
    match t {
        num::REQUEST_IDENTITIES => {
            r.finish()?;
            Ok(AgentRequest::RequestIdentities)
        }
        num::SIGN_REQUEST => {
            let key_blob = r.string()?;
            let data = r.string()?;
            let flags = r.u32()?;
            r.finish()?;
            Ok(AgentRequest::Sign {
                key_blob,
                data,
                flags,
            })
        }
        num::EXTENSION => {
            let name = r.string()?;
            if name == SESSION_BIND.as_bytes() {
                let host_key = r.string()?;
                let session_id = r.string()?;
                let signature = r.string()?;
                let forwarding = r.bool()?;
                r.finish()?;
                Ok(AgentRequest::SessionBind {
                    host_key,
                    session_id,
                    signature,
                    forwarding,
                })
            } else if name == b"query" {
                Ok(AgentRequest::Query)
            } else {
                Ok(AgentRequest::Unsupported(t))
            }
        }
        other => Ok(AgentRequest::Unsupported(other)),
    }
}

/// A one-byte status reply.
pub fn status(t: u8) -> Vec<u8> {
    vec![t]
}

/// `SSH_AGENT_IDENTITIES_ANSWER`.
pub fn identities_answer<'a>(keys: impl ExactSizeIterator<Item = (&'a [u8], &'a str)>) -> Vec<u8> {
    let mut w = Writer::new();
    w.u8(num::IDENTITIES_ANSWER)
        .u32(u32::try_from(keys.len()).unwrap_or(0));
    for (blob, comment) in keys {
        w.string(blob).string(comment.as_bytes());
    }
    w.into_vec()
}

/// `SSH_AGENT_SIGN_RESPONSE`.
pub fn sign_response(signature: &[u8]) -> Vec<u8> {
    let mut w = Writer::new();
    w.u8(num::SIGN_RESPONSE).string(signature);
    w.into_vec()
}

/// The `query` answer: the extensions we support (encoded like OpenSSH does).
pub fn query_response() -> Vec<u8> {
    let mut w = Writer::new();
    w.u8(num::EXTENSION_RESPONSE)
        .string(b"query")
        .string(SESSION_BIND.as_bytes());
    w.into_vec()
}

/// What a signature request is for.
#[derive(Debug, PartialEq, Eq)]
pub enum SignedData<'a> {
    /// A public-key user authentication request (RFC 4252 §7), as OpenSSH's
    /// `parse_userauth_request` accepts it.
    Userauth {
        /// The session identifier it is bound to.
        session_id: &'a [u8],
        /// The server-side user name.
        user: &'a str,
        /// The host key, for `publickey-hostbound-v00@openssh.com`.
        host_key: Option<&'a [u8]>,
    },
    /// An `SSHSIG` signature (`ssh-keygen -Y sign`, git commit signing).
    SshSig {
        /// The namespace, e.g. `git` or `file`.
        namespace: &'a str,
    },
    /// Neither.
    Other,
}

/// Classifies `data` signed with `key_blob`. `alg_matches` says whether a userauth request's
/// public-key algorithm name fits the key.
pub fn classify<'a>(
    data: &'a [u8],
    key_blob: &[u8],
    alg_matches: impl Fn(&str) -> bool,
) -> SignedData<'a> {
    if let Ok(u) = parse_userauth(data, key_blob, alg_matches) {
        return u;
    }
    if let Ok(namespace) = parse_sshsig(data) {
        return SignedData::SshSig { namespace };
    }
    SignedData::Other
}

fn parse_userauth<'a>(
    data: &'a [u8],
    key_blob: &[u8],
    alg_matches: impl Fn(&str) -> bool,
) -> Result<SignedData<'a>, Malformed> {
    let mut r = Reader::new(data);
    let session_id = r.string()?;
    if session_id.is_empty() || r.u8()? != USERAUTH_REQUEST {
        return Err(Malformed);
    }
    let user = r.utf8()?;
    let service = r.string()?;
    let method = r.string()?;
    let sig_follows = r.u8()?;
    let alg = r.utf8()?;
    let blob = r.string()?;
    if service != b"ssh-connection" || sig_follows != 1 || blob != key_blob || !alg_matches(alg) {
        return Err(Malformed);
    }
    let host_key = match method {
        b"publickey-hostbound-v00@openssh.com" => Some(r.string()?),
        b"publickey" => None,
        _ => return Err(Malformed),
    };
    r.finish()?;
    Ok(SignedData::Userauth {
        session_id,
        user,
        host_key,
    })
}

fn parse_sshsig(data: &[u8]) -> Result<&str, Malformed> {
    let rest = data.strip_prefix(b"SSHSIG").ok_or(Malformed)?;
    let mut r = Reader::new(rest);
    let namespace = r.utf8()?;
    let _reserved = r.string()?;
    let _hash_alg = r.string()?;
    let _hash = r.string()?;
    r.finish()?;
    Ok(namespace)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn userauth(method: &[u8], blob: &[u8], extra: Option<&[u8]>) -> Vec<u8> {
        let mut w = Writer::new();
        w.string(b"sid")
            .u8(USERAUTH_REQUEST)
            .string(b"git")
            .string(b"ssh-connection")
            .string(method)
            .u8(1)
            .string(b"ssh-ed25519")
            .string(blob);
        if let Some(h) = extra {
            w.string(h);
        }
        w.into_vec()
    }

    #[test]
    fn classifies_userauth_sshsig_other() {
        let ok = |a: &str| a == "ssh-ed25519";
        let d = userauth(b"publickey", b"KEY", None);
        assert_eq!(
            classify(&d, b"KEY", ok),
            SignedData::Userauth {
                session_id: b"sid",
                user: "git",
                host_key: None
            }
        );
        let d = userauth(b"publickey-hostbound-v00@openssh.com", b"KEY", Some(b"HK"));
        assert!(matches!(
            classify(&d, b"KEY", ok),
            SignedData::Userauth {
                host_key: Some(b"HK"),
                ..
            }
        ));
        // Another key's blob, another method, trailing bytes: not a userauth for this key.
        assert_eq!(classify(&d, b"OTHER", ok), SignedData::Other);
        assert_eq!(
            classify(&userauth(b"password", b"KEY", None), b"KEY", ok),
            SignedData::Other
        );
        assert_eq!(
            classify(&userauth(b"publickey", b"KEY", Some(b"x")), b"KEY", ok),
            SignedData::Other
        );

        let mut w = Writer::new();
        w.string(b"git")
            .string(b"")
            .string(b"sha512")
            .string(&[0; 64]);
        let mut s = b"SSHSIG".to_vec();
        s.extend(w.into_vec());
        assert_eq!(
            classify(&s, b"KEY", ok),
            SignedData::SshSig { namespace: "git" }
        );
        assert_eq!(classify(b"hello", b"KEY", ok), SignedData::Other);
    }

    #[test]
    fn parses_requests_strictly() {
        assert_eq!(parse_request(&[11]), Ok(AgentRequest::RequestIdentities));
        assert_eq!(parse_request(&[11, 0]), Err(Malformed));
        assert_eq!(parse_request(&[]), Err(Malformed));
        assert_eq!(
            parse_request(&[17, 1, 2]),
            Ok(AgentRequest::Unsupported(17))
        );
        let mut w = Writer::new();
        w.u8(13).string(b"k").string(b"d").u32(4);
        assert_eq!(
            parse_request(&w.into_vec()),
            Ok(AgentRequest::Sign {
                key_blob: b"k",
                data: b"d",
                flags: 4
            })
        );
        let mut w = Writer::new();
        w.u8(13).string(b"k").string(b"d"); // flags missing
        assert_eq!(parse_request(&w.into_vec()), Err(Malformed));
        let mut w = Writer::new();
        w.u8(27).string(b"query");
        assert_eq!(parse_request(&w.into_vec()), Ok(AgentRequest::Query));
        let mut w = Writer::new();
        w.u8(27).string(b"foo@example.com");
        assert_eq!(
            parse_request(&w.into_vec()),
            Ok(AgentRequest::Unsupported(27))
        );
    }
}
