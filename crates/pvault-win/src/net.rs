//! The Tailscale adapter's tailnet addresses.
//!
//! Linux binds the HTTPS transport's sockets to `tailscale0` (`SO_BINDTODEVICE`). Windows has no
//! such option; the closest is to **bind the socket's source address** to the Tailscale adapter's
//! own tailnet address before connecting. Windows uses the strong host model for sending by default
//! (Vista and later), so a socket bound to an address only leaves through the interface that owns
//! it; with Tailscale down or the adapter gone there is no such address and the transport refuses to
//! connect (fail closed). See `pvault_native::transport` for where this is used.
//!
//! The parsing and filtering are pure and tested on Linux; the adapter walk is Windows only.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The Tailscale adapter's friendly name on Windows.
pub const TAILSCALE_ADAPTER: &str = "Tailscale";

/// One address per family from the adapter.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TailnetAddrs {
    /// The adapter's 100.64.0.0/10 address.
    pub v4: Option<Ipv4Addr>,
    /// The adapter's fd7a:115c:a1e0::/48 address.
    pub v6: Option<Ipv6Addr>,
}

impl TailnetAddrs {
    /// Neither family has an address.
    pub fn is_empty(&self) -> bool {
        self.v4.is_none() && self.v6.is_none()
    }
}

/// Whether `a` is in Tailscale's ranges: CGNAT 100.64.0.0/10 or the ULA fd7a:115c:a1e0::/48.
pub fn is_tailnet(a: IpAddr) -> bool {
    match a {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 100 && (o[1] & 0xc0) == 64
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            s[0] == 0xfd7a && s[1] == 0x115c && s[2] == 0xa1e0
        }
    }
}

/// The first tailnet address of each family in `addrs`.
pub fn pick(addrs: impl IntoIterator<Item = IpAddr>) -> TailnetAddrs {
    let mut out = TailnetAddrs::default();
    for a in addrs.into_iter().filter(|a| is_tailnet(*a)) {
        match a {
            IpAddr::V4(v4) if out.v4.is_none() => out.v4 = Some(v4),
            IpAddr::V6(v6) if out.v6.is_none() => out.v6 = Some(v6),
            _ => {}
        }
    }
    out
}

/// `AF_INET` / `AF_INET6` on Windows.
const AF_INET: u16 = 2;
const AF_INET6: u16 = 23;

/// The address in a raw Windows `SOCKADDR_IN` / `SOCKADDR_IN6` (family at 0, IPv4 at 4..8, IPv6 at
/// 8..24, all as on the wire).
pub fn parse_sockaddr(raw: &[u8]) -> Option<IpAddr> {
    let family = u16::from_le_bytes([*raw.first()?, *raw.get(1)?]);
    match family {
        AF_INET => {
            let b: [u8; 4] = raw.get(4..8)?.try_into().ok()?;
            Some(IpAddr::V4(Ipv4Addr::from(b)))
        }
        AF_INET6 => {
            let b: [u8; 16] = raw.get(8..24)?.try_into().ok()?;
            Some(IpAddr::V6(Ipv6Addr::from(b)))
        }
        _ => None,
    }
}

/// The tailnet addresses of the adapter named [`TAILSCALE_ADAPTER`], if it is up. Empty when the
/// adapter is missing, down or has no tailnet address.
#[cfg(windows)]
pub fn tailscale_addresses() -> std::io::Result<TailnetAddrs> {
    adapter_addresses(TAILSCALE_ADAPTER).map(pick)
}

/// The unicast addresses of the adapter whose friendly name is `name` (ASCII case-insensitive),
/// if its operational status is up.
#[cfg(windows)]
pub fn adapter_addresses(name: &str) -> std::io::Result<Vec<IpAddr>> {
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_NO_DATA};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
        GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;

    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut size: u32 = 16 * 1024;
    let mut buf: Vec<u64>;
    let mut tries = 0;
    loop {
        buf = vec![0u64; (size as usize).div_ceil(8)];
        // SAFETY: `buf` is 8-aligned (Vec<u64>) and `size` bytes long, as the call is told; the
        // reserved pointer is null as required.
        let rc = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_UNSPEC),
                flags,
                std::ptr::null(),
                buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                &mut size,
            )
        };
        match rc {
            0 => break,
            ERROR_NO_DATA => return Ok(Vec::new()),
            ERROR_BUFFER_OVERFLOW if tries < 4 => tries += 1,
            e => return Err(std::io::Error::from_raw_os_error(e as i32)),
        }
    }
    let mut out = Vec::new();
    let mut p = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    while !p.is_null() {
        // SAFETY: `p` is the list head inside `buf` or a `Next` link the call wrote, all pointing
        // into `buf`, which lives until the end of this function.
        let a = unsafe { &*p };
        // SAFETY: `FriendlyName` is a NUL-terminated UTF-16 string inside `buf` (or null).
        let friendly = unsafe { crate::wide::from_wide_ptr(a.FriendlyName) };
        if friendly.eq_ignore_ascii_case(name) && a.OperStatus == IfOperStatusUp {
            let mut u = a.FirstUnicastAddress;
            while !u.is_null() {
                // SAFETY: as above: a link inside `buf`.
                let ua = unsafe { &*u };
                let sa = ua.Address;
                if !sa.lpSockaddr.is_null() && sa.iSockaddrLength > 0 {
                    // SAFETY: the call wrote `iSockaddrLength` bytes of socket address there.
                    let raw = unsafe {
                        std::slice::from_raw_parts(
                            sa.lpSockaddr.cast::<u8>(),
                            sa.iSockaddrLength as usize,
                        )
                    };
                    out.extend(parse_sockaddr(raw));
                }
                u = ua.Next;
            }
        }
        p = a.Next;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges() {
        assert!(is_tailnet("100.64.0.10".parse().unwrap()));
        assert!(is_tailnet("100.64.0.1".parse().unwrap()));
        assert!(is_tailnet("100.127.255.255".parse().unwrap()));
        assert!(!is_tailnet("100.128.0.1".parse().unwrap()));
        assert!(!is_tailnet("100.63.255.255".parse().unwrap()));
        assert!(!is_tailnet("192.0.2.64".parse().unwrap()));
        assert!(is_tailnet("fd7a:115c:a1e0::a".parse().unwrap()));
        assert!(!is_tailnet("fd7a:115c:a1e1::1".parse().unwrap()));
        assert!(!is_tailnet("fe80::1".parse().unwrap()));
    }

    #[test]
    fn pick_first_of_each() {
        let p = pick([
            "fe80::1".parse().unwrap(),
            "100.70.0.1".parse().unwrap(),
            "100.70.0.2".parse().unwrap(),
            "fd7a:115c:a1e0::5".parse().unwrap(),
        ]);
        assert_eq!(p.v4, Some("100.70.0.1".parse().unwrap()));
        assert_eq!(p.v6, Some("fd7a:115c:a1e0::5".parse().unwrap()));
        assert!(pick(["10.0.0.1".parse().unwrap()]).is_empty());
    }

    #[test]
    fn sockaddrs() {
        let mut v4 = [0u8; 16];
        v4[0] = 2;
        v4[4..8].copy_from_slice(&[100, 64, 0, 10]);
        assert_eq!(parse_sockaddr(&v4), Some("100.64.0.10".parse().unwrap()));
        let mut v6 = [0u8; 28];
        v6[0] = 23;
        let a: Ipv6Addr = "fd7a:115c:a1e0::a".parse().unwrap();
        v6[8..24].copy_from_slice(&a.octets());
        assert_eq!(parse_sockaddr(&v6), Some(IpAddr::V6(a)));
        assert_eq!(parse_sockaddr(&v4[..6]), None);
        assert_eq!(parse_sockaddr(&[1, 0, 0, 0]), None);
    }
}
