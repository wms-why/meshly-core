//! Small IP network helpers shared by the configuration schema and the
//! public HTTP ingress.
//!
//! Only one thing is needed: deciding whether a TCP peer is a **trusted
//! proxy**, because that is the only condition under which
//! `CF-Connecting-IP` may be believed. Keeping the CIDR type here means the
//! config validator and the ingress cannot disagree about what
//! `173.245.48.0/20` means.

use std::net::IpAddr;

use thiserror::Error;

/// An IPv4 or IPv6 network with a prefix length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpCidr {
    addr: IpAddr,
    prefix: u8,
}

/// Errors from [`IpCidr::parse`].
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CidrError {
    #[error("invalid IP address in CIDR {0:?}")]
    BadAddr(String),
    #[error("CIDR has no network part")]
    Empty,
    #[error("invalid prefix in CIDR {0:?} (IPv4: 0..=32, IPv6: 0..=128)")]
    BadPrefix(String),
    #[error("CIDR {0:?} has more than one '/'")]
    MultipleSlashes(String),
}

impl IpCidr {
    /// Parse `a.b.c.d/len`, `v6/len`, or a bare address (host route).
    ///
    /// A bare address is accepted as `/32` or `/128`; operators paste these
    /// lists by hand, so a missing prefix on a single host should not be a
    /// startup failure.
    pub fn parse(s: &str) -> Result<Self, CidrError> {
        let s = s.trim();
        if s.is_empty() {
            return Err(CidrError::Empty);
        }
        let (addr_str, prefix) = match s.split_once('/') {
            Some((a, p)) => {
                if p.contains('/') {
                    return Err(CidrError::MultipleSlashes(s.to_string()));
                }
                let prefix: u8 = p
                    .parse()
                    .map_err(|_| CidrError::BadPrefix(s.to_string()))?;
                (a, Some(prefix))
            }
            None => (s, None),
        };
        let addr: IpAddr = addr_str
            .parse()
            .map_err(|_| CidrError::BadAddr(s.to_string()))?;
        let max = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        let prefix = prefix.unwrap_or(max);
        if prefix > max {
            return Err(CidrError::BadPrefix(s.to_string()));
        }
        Ok(Self { addr, prefix })
    }

    /// Whether `ip` is inside this network. A v4 network never matches a v6
    /// address (no v4-mapped special case: the peer address from a dual-stack
    /// socket is already the concrete family).
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = mask32(self.prefix);
                (u32::from(net) & mask) == (u32::from(ip) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = mask128(self.prefix);
                (u128::from(net) & mask) == (u128::from(ip) & mask)
            }
            _ => false,
        }
    }
}

fn mask32(prefix: u8) -> u32 {
    if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) }
}

fn mask128(prefix: u8) -> u128 {
    if prefix == 0 { 0 } else { u128::MAX << (128 - prefix) }
}

/// Parse a list of CIDRs, failing on the first typo.
pub fn parse_ip_cidrs<'a>(
    entries: impl IntoIterator<Item = &'a str>,
) -> Result<Vec<IpCidr>, CidrError> {
    entries.into_iter().map(IpCidr::parse).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cidr(s: &str) -> IpCidr {
        IpCidr::parse(s).unwrap()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn parses_v4_and_v6_prefixes() {
        assert_eq!(cidr("173.245.48.0/20").contains(ip("173.245.50.3")), true);
        assert_eq!(cidr("173.245.48.0/20").contains(ip("173.245.63.255")), true);
        assert_eq!(cidr("173.245.48.0/20").contains(ip("173.245.64.0")), false);
        assert!(cidr("2400:cb00::/32").contains(ip("2400:cb00:1::1")));
        assert!(!cidr("2400:cb00::/32").contains(ip("2400:cb01::1")));
    }

    #[test]
    fn bare_address_is_a_host_route() {
        let c = cidr("127.0.0.1");
        assert!(c.contains(ip("127.0.0.1")));
        assert!(!c.contains(ip("127.0.0.2")));
        let c = cidr("::1");
        assert!(c.contains(ip("::1")));
    }

    #[test]
    fn prefix_zero_matches_the_whole_family_only() {
        assert!(cidr("0.0.0.0/0").contains(ip("203.0.113.9")));
        assert!(!cidr("0.0.0.0/0").contains(ip("2001:db8::1")));
        assert!(cidr("::/0").contains(ip("2001:db8::1")));
        assert!(!cidr("::/0").contains(ip("203.0.113.9")));
    }

    #[test]
    fn rejects_malformed_entries() {
        assert!(IpCidr::parse("").is_err());
        assert!(IpCidr::parse("nope").is_err());
        assert!(IpCidr::parse("10.0.0.0/33").is_err());
        assert!(IpCidr::parse("::/129").is_err());
        assert!(IpCidr::parse("10.0.0.0/x").is_err());
        assert!(IpCidr::parse("10.0.0.0/8/8").is_err());
    }

    #[test]
    fn parse_list_fails_on_first_typo() {
        assert!(parse_ip_cidrs(["10.0.0.0/8", "bad"]).is_err());
        assert_eq!(
            parse_ip_cidrs(["10.0.0.0/8", "127.0.0.1"]).unwrap().len(),
            2
        );
    }
}
