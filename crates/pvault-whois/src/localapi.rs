//! Minimal client of tailscaled's LocalAPI over its unix socket (tailscale-gate §1.2, §2.1).
//!
//! Every request carries `Host: local-tailscaled.sock` and no `Origin`/`Referer` (tailscaled refuses
//! those). One connection per request; tailscaled answers whois from its in-memory netmap.

use std::path::Path;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Limited};
use hyper::{Request, StatusCode};
use hyper_util::rt::TokioIo;
use serde::Deserialize;

use crate::reply::{WhoisReply, is_valid_stable_id};

/// Largest LocalAPI response body read (a whois answer is a few KiB).
pub const MAX_BODY: usize = 1 << 20;

/// A LocalAPI call failed.
#[derive(Debug)]
pub enum LocalApiError {
    /// Couldn't connect or talk HTTP (tailscaled down, EACCES on the socket, …).
    Io(String),
    /// No answer within the timeout.
    Timeout,
    /// tailscaled answered with this status.
    Status(StatusCode),
    /// The body wasn't the expected JSON, or a field was out of range.
    Malformed(&'static str),
}

/// `GET <path_and_query>` on the LocalAPI socket; returns status and body (≤ [`MAX_BODY`]).
pub async fn get(
    socket: &Path,
    path_and_query: &str,
    timeout: Duration,
) -> Result<(StatusCode, Bytes), LocalApiError> {
    tokio::time::timeout(timeout, get_inner(socket, path_and_query))
        .await
        .map_err(|_| LocalApiError::Timeout)?
}

async fn get_inner(
    socket: &Path,
    path_and_query: &str,
) -> Result<(StatusCode, Bytes), LocalApiError> {
    let stream = tokio::net::UnixStream::connect(socket)
        .await
        .map_err(|e| LocalApiError::Io(e.kind().to_string()))?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|e| LocalApiError::Io(e.to_string()))?;
    let conn_task = tokio::spawn(conn);
    let req = Request::get(path_and_query)
        .header(hyper::header::HOST, "local-tailscaled.sock")
        .body(Empty::<Bytes>::new())
        .map_err(|_| LocalApiError::Malformed("request"))?;
    let resp = sender
        .send_request(req)
        .await
        .map_err(|e| LocalApiError::Io(e.to_string()))?;
    let status = resp.status();
    let body = Limited::new(resp.into_body(), MAX_BODY)
        .collect()
        .await
        .map_err(|_| LocalApiError::Malformed("body too large or truncated"))?
        .to_bytes();
    conn_task.abort();
    Ok((status, body))
}

// --- whois ------------------------------------------------------------------------------------------

#[derive(Deserialize)]
struct WhoIsResponse {
    #[serde(rename = "Node")]
    node: Node,
    #[serde(rename = "UserProfile")]
    user_profile: UserProfile,
}

#[derive(Deserialize)]
struct Node {
    #[serde(rename = "StableID")]
    stable_id: String,
    #[serde(rename = "Name", default)]
    name: String,
    #[serde(rename = "ComputedName", default)]
    computed_name: String,
    #[serde(rename = "Tags", default)]
    tags: Option<Vec<String>>,
    #[serde(rename = "Hostinfo", default)]
    hostinfo: Option<Hostinfo>,
}

#[derive(Deserialize)]
struct Hostinfo {
    #[serde(rename = "ShareeNode", default)]
    sharee_node: bool,
}

#[derive(Deserialize)]
struct UserProfile {
    #[serde(rename = "LoginName")]
    login_name: String,
}

/// The synthetic login of tagged nodes (tailscale-gate §2.1).
pub const TAGGED_DEVICES_LOGIN: &str = "tagged-devices";

/// Reduces a LocalAPI `WhoIsResponse` body to a [`WhoisReply`], given the server's own StableID.
pub fn reduce_whois(body: &[u8], self_stable_id: &str) -> Result<WhoisReply, LocalApiError> {
    let r: WhoIsResponse =
        serde_json::from_slice(body).map_err(|_| LocalApiError::Malformed("whois json"))?;
    if !is_valid_stable_id(&r.node.stable_id) {
        return Err(LocalApiError::Malformed("StableID"));
    }
    let node_name = if r.node.computed_name.is_empty() {
        r.node.name.split('.').next().unwrap_or_default().to_owned()
    } else {
        r.node.computed_name
    };
    let tagged = r.node.tags.as_ref().is_some_and(|t| !t.is_empty())
        || r.user_profile.login_name == TAGGED_DEVICES_LOGIN;
    Ok(WhoisReply {
        is_self: r.node.stable_id == self_stable_id,
        login: r.user_profile.login_name,
        node_stable_id: r.node.stable_id,
        node_name,
        tagged,
        sharee: r.node.hostinfo.is_some_and(|h| h.sharee_node),
    })
}

#[derive(Deserialize)]
struct Status {
    #[serde(rename = "Self")]
    self_: SelfStatus,
}

#[derive(Deserialize)]
struct SelfStatus {
    #[serde(rename = "ID")]
    id: String,
}

/// Extracts `Self.ID` (the server's StableID) from a `status?peers=false` body.
pub fn parse_self_id(body: &[u8]) -> Result<String, LocalApiError> {
    let s: Status =
        serde_json::from_slice(body).map_err(|_| LocalApiError::Malformed("status json"))?;
    if !is_valid_stable_id(&s.self_.id) {
        return Err(LocalApiError::Malformed("Self.ID"));
    }
    Ok(s.self_.id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reduce() {
        let body = br#"{"Node":{"ID":1,"StableID":"nPHONE1CNTRL","Name":"iphone.tail1234.ts.net.",
            "ComputedName":"iphone","Hostinfo":{"OS":"iOS"},"Addresses":["100.100.1.1/32"]},
            "UserProfile":{"ID":7,"LoginName":"owner@example.com","DisplayName":"O"},"CapMap":null}"#;
        let r = reduce_whois(body, "nSELF").unwrap();
        assert_eq!(r.login, "owner@example.com");
        assert_eq!(r.node_stable_id, "nPHONE1CNTRL");
        assert_eq!(r.node_name, "iphone");
        assert!(!r.tagged && !r.sharee && !r.is_self);

        let tagged = br#"{"Node":{"StableID":"nTAG","Name":"ci.tail.ts.net.","Tags":["tag:ci"]},
            "UserProfile":{"LoginName":"tagged-devices"}}"#;
        let r = reduce_whois(tagged, "nSELF").unwrap();
        assert!(r.tagged);
        assert_eq!(r.node_name, "ci");

        let me = br#"{"Node":{"StableID":"nSELF","Name":"server.t.ts.net."},
            "UserProfile":{"LoginName":"owner@example.com"}}"#;
        assert!(reduce_whois(me, "nSELF").unwrap().is_self);

        let bad = br#"{"Node":{"StableID":"n-bad/","Name":"x"},"UserProfile":{"LoginName":"a"}}"#;
        assert!(reduce_whois(bad, "nSELF").is_err());
        assert!(reduce_whois(b"{}", "nSELF").is_err());
    }

    #[test]
    fn self_id() {
        assert_eq!(
            parse_self_id(br#"{"Self":{"ID":"nSELF1","HostName":"server"},"Peer":null}"#).unwrap(),
            "nSELF1"
        );
        assert!(parse_self_id(br#"{"Self":{"ID":""}}"#).is_err());
    }
}
