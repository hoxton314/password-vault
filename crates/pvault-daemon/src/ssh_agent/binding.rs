//! Per-connection `session-bind@openssh.com` state, with OpenSSH's consistency rules
//! (`process_ext_session_bind` and the destination checks in `process_sign_request2`).

use signature::Verifier;
use ssh_key::PublicKey;

use super::messages::{MAX_BINDINGS, MAX_SESSION_ID};

/// One recorded binding.
#[derive(Debug, Clone)]
pub struct Binding {
    /// The server's host key.
    pub host_key: PublicKey,
    /// Its wire blob.
    pub host_key_blob: Vec<u8>,
    /// The session identifier.
    pub session_id: Vec<u8>,
    /// Bound for forwarding.
    pub forwarded: bool,
}

/// Why a `session-bind` was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BindError {
    /// Host key unreadable or of a type we can't verify (e.g. RSA, see the docs).
    #[error("host key unreadable or unsupported")]
    HostKey,
    /// Empty or too long session identifier.
    #[error("bad session identifier")]
    SessionId,
    /// The host key's signature over the session identifier does not verify.
    #[error("host key signature does not verify")]
    Signature,
    /// The connection was already bound for authentication.
    #[error("connection already bound for authentication")]
    AlreadyBoundForAuth,
    /// Same session identifier, different host key.
    #[error("session identifier recorded against another host key")]
    Conflict,
    /// Too many bindings.
    #[error("too many bindings")]
    TooMany,
}

/// Why a userauth signature doesn't fit the connection's bindings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BindMismatch {
    /// No binding at all (TM-R22: refused unless configured otherwise).
    #[error("connection not bound to a session")]
    Unbound,
    /// The request's session identifier is not the most recently bound one.
    #[error("session identifier is not the bound one")]
    SessionId,
    /// The host key in a hostbound request is not the most recently bound one.
    #[error("host key is not the bound one")]
    HostKey,
    /// A forwarded hop without a host key in the request.
    #[error("forwarded request without a host key")]
    NoHostKey,
}

/// The bindings recorded on one connection.
#[derive(Debug, Default)]
pub struct ConnBindings {
    binds: Vec<Binding>,
}

impl ConnBindings {
    /// Records a binding after checking the signature and OpenSSH's rules. Binding the same
    /// session and key twice is accepted and recorded once.
    pub fn bind(
        &mut self,
        host_key_blob: &[u8],
        session_id: &[u8],
        signature: &[u8],
        forwarding: bool,
    ) -> Result<(), BindError> {
        if session_id.is_empty() || session_id.len() > MAX_SESSION_ID {
            return Err(BindError::SessionId);
        }
        let host_key = PublicKey::from_bytes(host_key_blob).map_err(|_| BindError::HostKey)?;
        let sig = ssh_key::Signature::try_from(signature).map_err(|_| BindError::Signature)?;
        Verifier::verify(&host_key, session_id, &sig).map_err(|_| BindError::Signature)?;
        for b in &self.binds {
            if !b.forwarded {
                return Err(BindError::AlreadyBoundForAuth);
            }
            if b.session_id == session_id {
                return if b.host_key_blob == host_key_blob {
                    Ok(())
                } else {
                    Err(BindError::Conflict)
                };
            }
        }
        if self.binds.len() >= MAX_BINDINGS {
            return Err(BindError::TooMany);
        }
        self.binds.push(Binding {
            host_key,
            host_key_blob: host_key_blob.to_vec(),
            session_id: session_id.to_vec(),
            forwarded: forwarding,
        });
        Ok(())
    }

    /// All bindings, oldest first.
    pub fn all(&self) -> &[Binding] {
        &self.binds
    }

    /// Whether any binding on this connection is for forwarding: the request then comes from a
    /// remote host through a forwarded agent.
    pub fn is_forwarded(&self) -> bool {
        self.binds.iter().any(|b| b.forwarded)
    }

    /// The binding a userauth signature belongs to: the most recent one, with the same session
    /// identifier and (for hostbound requests) the same host key.
    pub fn check_userauth(
        &self,
        session_id: &[u8],
        host_key: Option<&[u8]>,
    ) -> Result<&Binding, BindMismatch> {
        let last = self.binds.last().ok_or(BindMismatch::Unbound)?;
        if last.session_id != session_id {
            return Err(BindMismatch::SessionId);
        }
        match host_key {
            Some(h) if h != last.host_key_blob.as_slice() => Err(BindMismatch::HostKey),
            None if self.binds.len() > 1 => Err(BindMismatch::NoHostKey),
            _ => Ok(last),
        }
    }
}
