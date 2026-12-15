//! The vault-client node list (`/etc/password-vault/clients.conf`; api.md §1.2a, tailscale-gate §4.5,
//! D47) against the live netmap (`tailscale status --json`, read on stdin). Replaces
//! `deploy/pvault-clients.py`.
//!
//! A listed node is refused (and named) if it is missing from the netmap, is the server itself (`Self`),
//! is tagged, is not owned by the owner's login, is shared in from another tailnet, advertises routes,
//! offers itself as an exit node, or has no tailnet IP. `check` fails on the first bad line, so a bad
//! file never reaches Caddy. The file is validated by the server's own parser
//! ([`pvault_server::gate::ClientsList`]), so the two can't disagree.

use std::collections::BTreeMap;
use std::net::IpAddr;

use pvault_server::gate::ClientsList;
use serde_json::Value;

use crate::AdminResult;

/// The netmap: `Self`, the peers and the user map of `tailscale status --json`.
#[derive(Debug)]
pub struct Netmap {
    self_node: Value,
    peers: Vec<Value>,
    users: BTreeMap<i64, String>,
}

fn s<'a>(n: &'a Value, k: &str) -> &'a str {
    n.get(k).and_then(Value::as_str).unwrap_or("")
}

fn strs(n: &Value, k: &str) -> Vec<String> {
    n.get(k)
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

/// `HostName` or the first DNS label, lower-case (what `--add-client` writes as the name).
pub fn short_name(n: &Value) -> String {
    let dns = s(n, "DNSName").split('.').next().unwrap_or("");
    let name = if dns.is_empty() {
        s(n, "HostName")
    } else {
        dns
    };
    if name.is_empty() {
        "?".into()
    } else {
        name.to_lowercase()
    }
}

impl Netmap {
    /// Parses `tailscale status --json`.
    pub fn parse(text: &str) -> AdminResult<Self> {
        let v: Value =
            serde_json::from_str(text).map_err(|e| format!("tailscale status --json: {e}"))?;
        let self_node = v.get("Self").cloned().unwrap_or(Value::Null);
        let peers = v
            .get("Peer")
            .and_then(Value::as_object)
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default();
        let users = v
            .get("User")
            .and_then(Value::as_object)
            .map(|m| {
                m.iter()
                    .filter_map(|(k, u)| {
                        Some((
                            k.parse::<i64>().ok()?,
                            u.get("LoginName")?.as_str()?.to_owned(),
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default();
        Ok(Self {
            self_node,
            peers,
            users,
        })
    }

    fn is_self(&self, n: &Value) -> bool {
        let id = s(n, "ID");
        !id.is_empty() && id == s(&self.self_node, "ID")
    }

    /// A node by StableID (exact).
    pub fn by_id(&self, id: &str) -> Option<&Value> {
        std::iter::once(&self.self_node)
            .chain(&self.peers)
            .find(|n| !id.is_empty() && s(n, "ID") == id)
    }

    /// A node by StableID, `HostName` or first DNS label (case-insensitive). `Self` is included so that
    /// asking for the server is refused by name rather than reported as missing.
    pub fn find(&self, query: &str) -> AdminResult<Option<&Value>> {
        if let Some(n) = self.by_id(query) {
            return Ok(Some(n));
        }
        let q = query.to_lowercase();
        let hits: Vec<&Value> = std::iter::once(&self.self_node)
            .chain(&self.peers)
            .filter(|n| s(n, "HostName").to_lowercase() == q || short_name(n) == q)
            .collect();
        if hits.len() > 1 {
            let ids: Vec<&str> = hits.iter().map(|h| s(h, "ID")).collect();
            return Err(format!(
                "'{query}' matches {} nodes; use the StableID instead: {}",
                hits.len(),
                ids.join(", ")
            ));
        }
        Ok(hits.first().copied())
    }

    /// Why `n` can't be a vault client (empty = fine), and its tailnet IPs.
    pub fn problems(&self, n: &Value, owner: &str) -> (Vec<String>, Vec<String>) {
        let mut p = Vec::new();
        if self.is_self(n) {
            p.push("is the server itself (Self)".to_owned());
        }
        let tags = strs(n, "Tags");
        if !tags.is_empty() {
            p.push(format!("is tagged ({})", tags.join(",")));
        }
        let login = n
            .get("UserID")
            .and_then(Value::as_i64)
            .and_then(|u| self.users.get(&u));
        if login.map(String::as_str) != Some(owner) {
            p.push(format!(
                "is owned by {}, not {owner}",
                login.map_or("an unknown user", String::as_str)
            ));
        }
        if n.get("ShareeNode").and_then(Value::as_bool) == Some(true) {
            p.push("is shared in from another tailnet".into());
        }
        let own = strs(n, "TailscaleIPs");
        let routes: Vec<String> = strs(n, "AllowedIPs")
            .into_iter()
            .filter(|r| !own.iter().any(|o| r.split('/').next() == Some(o.as_str())))
            .collect();
        let primary = strs(n, "PrimaryRoutes");
        if !routes.is_empty() || !primary.is_empty() {
            let shown = if routes.is_empty() { &primary } else { &routes };
            p.push(format!("advertises routes ({})", shown.join(",")));
        }
        if n.get("ExitNodeOption").and_then(Value::as_bool) == Some(true) {
            p.push("offers itself as an exit node".into());
        }
        let ips: Vec<String> = own
            .into_iter()
            .filter(|ip| {
                ip.parse::<IpAddr>()
                    .is_ok_and(|a| pvault_whois::addr::is_tailnet_ip(&a))
            })
            .collect();
        if ips.is_empty() {
            p.push("has no tailnet IP".into());
        }
        (p, ips)
    }

    /// `Self`'s tailnet IPs (verify.sh: the server's own IPs must never be in Caddy's `remote_ip`).
    pub fn self_ips(&self) -> Vec<String> {
        strs(&self.self_node, "TailscaleIPs")
    }
}

/// `clients check <clients.conf> <owner>`: every listed node valid → its tailnet IPs, space-separated.
pub fn check(conf: &str, nm: &Netmap, owner: &str) -> AdminResult<String> {
    ClientsList::parse(conf).map_err(|e| e.to_string())?;
    let mut all = Vec::new();
    for (i, raw) in conf.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(2, char::is_whitespace);
        let id = parts.next().unwrap_or_default();
        let name = parts.next().map(str::trim).unwrap_or_default();
        let at = format!("clients.conf line {} ({id} {name})", i + 1);
        let node = nm
            .by_id(id)
            .ok_or_else(|| format!("{at}: node missing from the netmap"))?;
        let (probs, ips) = nm.problems(node, owner);
        if !probs.is_empty() {
            return Err(format!("{at}: {}", probs.join("; ")));
        }
        all.extend(ips);
    }
    let own = nm.self_ips();
    if all.iter().any(|ip| own.contains(ip)) {
        return Err("internal: Self's IP ended up in the allowlist".into());
    }
    Ok(all.join(" "))
}

/// `clients resolve <name|StableID> <owner>`: the `<StableID> <name>` line `--add-client` appends.
pub fn resolve(query: &str, nm: &Netmap, owner: &str) -> AdminResult<String> {
    let node = nm.find(query)?.ok_or_else(|| {
        format!("no node '{query}' in the tailnet netmap (tailscale status --json)")
    })?;
    let (probs, _) = nm.problems(node, owner);
    if !probs.is_empty() {
        return Err(format!(
            "refusing {} ({}): {}",
            short_name(node),
            s(node, "ID"),
            probs.join("; ")
        ));
    }
    let line = format!("{} {}", s(node, "ID"), short_name(node));
    ClientsList::parse(&line).map_err(|_| format!("'{line}' is not a valid clients.conf line"))?;
    Ok(line)
}

/// `clients remove <clients.conf> <name|StableID>`: the file without that node (by StableID or name,
/// case-insensitive); refused if it isn't listed.
pub fn remove(conf: &str, target: &str) -> AdminResult<String> {
    let t = target.to_lowercase();
    let mut kept = Vec::new();
    let mut removed = 0;
    for raw in conf.lines() {
        let mut parts = raw.trim().splitn(2, char::is_whitespace);
        let id = parts.next().unwrap_or_default();
        let name = parts.next().map(str::trim).unwrap_or_default();
        if !id.is_empty()
            && !id.starts_with('#')
            && (id.to_lowercase() == t || (!name.is_empty() && name.to_lowercase() == t))
        {
            removed += 1;
            continue;
        }
        kept.push(raw);
    }
    if removed == 0 {
        return Err(format!("'{target}' is not in clients.conf"));
    }
    let mut out = kept.join("\n");
    out.push('\n');
    Ok(out)
}
