//! Tailnet addresses (api.md §1.2 step 1, tailscale-gate §2(b)): a bare IPv4 in `100.64.0.0/10` or a
//! bare IPv6 in `fd7a:115c:a1e0::/48`. No port, no brackets, no zone id, no leading zeros.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Whether `ip` is inside one of the two tailnet ranges.
pub fn is_tailnet_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_tailnet_v4(v4),
        IpAddr::V6(v6) => is_tailnet_v6(v6),
    }
}

fn is_tailnet_v4(ip: &Ipv4Addr) -> bool {
    // 100.64.0.0/10: first octet 100, top two bits of the second octet 01.
    let o = ip.octets();
    o[0] == 100 && (o[1] & 0xC0) == 0x40
}

fn is_tailnet_v6(ip: &Ipv6Addr) -> bool {
    // fd7a:115c:a1e0::/48
    let s = ip.segments();
    s[0] == 0xfd7a && s[1] == 0x115c && s[2] == 0xa1e0
}

/// Parses a bare tailnet address. `None` for anything else: other ranges, a port, brackets, a zone id,
/// surrounding whitespace, leading zeros (Rust's parser refuses those), IPv4-mapped IPv6.
pub fn parse_tailnet_ip(s: &str) -> Option<IpAddr> {
    if s.is_empty() || s.len() > 45 {
        return None;
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_hexdigit() || b == b'.' || b == b':')
    {
        return None;
    }
    let ip: IpAddr = s.parse().ok()?;
    is_tailnet_ip(&ip).then_some(ip)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges() {
        for ok in [
            "100.64.0.0",
            "100.64.0.10",
            "100.127.255.255",
            "fd7a:115c:a1e0::1",
            "fd7a:115c:a1e0::b",
        ] {
            assert!(parse_tailnet_ip(ok).is_some(), "{ok}");
        }
        for bad in [
            "",
            "100.63.255.255",
            "100.128.0.0",
            "10.0.0.1",
            "127.0.0.1",
            "192.0.2.64",
            "100.64.0.10:443",
            "[fd7a:115c:a1e0::1]",
            "fd7a:115c:a1e0::1%eth0",
            "fd7a:115c:a1e1::1",
            "::ffff:100.64.0.10",
            " 100.64.0.10",
            "100.064.0.10",
            "100.64.0",
            "100.64.0.10.1",
            "1.2.3.4, 100.64.0.10",
        ] {
            assert!(parse_tailnet_ip(bad).is_none(), "{bad}");
        }
    }
}
