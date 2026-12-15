//! A fake tailscaled LocalAPI on a unix socket, for tests only (feature `test-support`).
//!
//! Serves `GET /localapi/v0/status?peers=false` (`Self.ID`) and `GET /localapi/v0/whois?addr=<ip>`
//! from a table of nodes, in the JSON shape tailscaled v1.104 returns. Refuses requests that carry an
//! `Origin`/`Referer` or a wrong `Host`, like tailscaled.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;

/// One node as the fake's whois answers it.
#[derive(Debug, Clone)]
pub struct FakeNode {
    /// `Node.StableID`.
    pub stable_id: String,
    /// `Node.ComputedName`.
    pub name: String,
    /// `UserProfile.LoginName`.
    pub login: String,
    /// `Node.Tags`.
    pub tags: Vec<String>,
    /// `Hostinfo.ShareeNode`.
    pub sharee: bool,
}

/// The fake's state: the server's StableID and the IP → node table. Mutable while serving.
#[derive(Debug, Default)]
pub struct FakeLocalApi {
    /// `Self.ID`.
    pub self_id: Mutex<String>,
    /// Nodes by tailnet IP.
    pub nodes: Mutex<HashMap<IpAddr, FakeNode>>,
    /// When set, every response gets this status and an empty body.
    pub force_status: Mutex<Option<u16>>,
    /// When set, only `status?peers=false` gets this status and an empty body.
    pub self_status: Mutex<Option<u16>>,
    /// Requests served (for cache tests).
    pub hits: Mutex<u64>,
}

impl FakeLocalApi {
    fn respond(&self, req: &Request<Incoming>) -> Response<Full<Bytes>> {
        if let Ok(mut h) = self.hits.lock() {
            *h += 1;
        }
        let empty = |s: u16| {
            let mut r = Response::new(Full::new(Bytes::new()));
            *r.status_mut() = StatusCode::from_u16(s).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            r
        };
        let host_ok = req
            .headers()
            .get(hyper::header::HOST)
            .is_none_or(|h| h == "local-tailscaled.sock");
        if !host_ok
            || req.headers().contains_key(hyper::header::ORIGIN)
            || req.headers().contains_key(hyper::header::REFERER)
        {
            return empty(403);
        }
        if let Some(s) = *self.force_status.lock().unwrap_or_else(|e| e.into_inner()) {
            return empty(s);
        }
        let json = |v: serde_json::Value| Response::new(Full::new(Bytes::from(v.to_string())));
        match (req.uri().path(), req.uri().query()) {
            ("/localapi/v0/status", Some("peers=false")) => {
                if let Some(s) = *self.self_status.lock().unwrap_or_else(|e| e.into_inner()) {
                    return empty(s);
                }
                let id = self.self_id.lock().map(|s| s.clone()).unwrap_or_default();
                json(serde_json::json!({"Self": {"ID": id, "HostName": "server"}, "Peer": null}))
            }
            ("/localapi/v0/whois", Some(q)) => {
                let Some(ip) = q
                    .strip_prefix("addr=")
                    .and_then(|a| a.parse::<IpAddr>().ok())
                else {
                    return empty(400);
                };
                let node = self.nodes.lock().ok().and_then(|n| n.get(&ip).cloned());
                match node {
                    None => empty(404),
                    Some(n) => {
                        let mut node = serde_json::json!({
                            "ID": 1, "StableID": n.stable_id,
                            "Name": format!("{}.tail0000.ts.net.", n.name),
                            "ComputedName": n.name,
                            "Addresses": [format!("{ip}/32")],
                            "Hostinfo": {"OS": "linux", "ShareeNode": n.sharee},
                        });
                        if !n.tags.is_empty() {
                            node["Tags"] = serde_json::json!(n.tags);
                        }
                        json(serde_json::json!({
                            "Node": node,
                            "UserProfile": {"ID": 7, "LoginName": n.login, "DisplayName": "x"},
                            "CapMap": null
                        }))
                    }
                }
            }
            _ => empty(404),
        }
    }

    /// Binds `path` and serves until the returned task is aborted.
    pub fn spawn(self: &Arc<Self>, path: &Path) -> std::io::Result<tokio::task::JoinHandle<()>> {
        let listener = tokio::net::UnixListener::bind(path)?;
        let me = self.clone();
        Ok(tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let me = me.clone();
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(move |req: Request<Incoming>| {
                        let resp = me.respond(&req);
                        async move { Ok::<_, std::convert::Infallible>(resp) }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        }))
    }
}
