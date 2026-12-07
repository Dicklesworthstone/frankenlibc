//! Address-family selection and numeric hosts for `getaddrinfo`.
//!
//! This is policy above DNS transport, not a second resolver. In particular,
//! AF_INET6 + AI_V4MAPPED completes the AAAA search before falling back to A;
//! querying both at once can incorrectly choose an earlier search suffix's A
//! record instead of a later suffix's native IPv6 address. AI_ALL requests both
//! searches. Callers supply interface lookup and the existing DNS engine.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::dns_transport::ResolveError;
use crate::resolv::dns::DnsResolution;

pub mod gai_policy;
pub mod hosts_policy;

use gai_policy::DestinationPolicy;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    Unspecified,
    Inet,
    Inet6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NumericError {
    AddressFamily,
    InvalidScope,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NumericAddress {
    pub address: IpAddr,
    pub scope_id: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct AddressPolicy {
    pub family: Family,
    mapped: bool,
    all: bool,
}

impl AddressPolicy {
    /// AI_ALL is ignored without AI_V4MAPPED, and both are ignored outside
    /// AF_INET6. Normalize once so files and DNS apply the same rules.
    pub fn new(family: Family, v4mapped: bool, all: bool) -> Self {
        let mapped = family == Family::Inet6 && v4mapped;
        Self {
            family,
            mapped,
            all: mapped && all,
        }
    }

    /// Parse a numeric host without DNS or service lookups. A nonnumeric host
    /// returns None. Invalid IPv6 zones and family mismatches are terminal.
    /// `interface_index` returns zero when the interface does not exist.
    pub fn numeric<F>(
        self,
        text: &str,
        mut interface_index: F,
    ) -> Result<Option<NumericAddress>, NumericError>
    where
        F: FnMut(&str) -> u32,
    {
        self.numeric_bytes(text.as_bytes(), |zone| {
            // A zone borrowed from a UTF-8 input remains UTF-8: '%' is ASCII.
            core::str::from_utf8(zone).map_or(0, &mut interface_index)
        })
    }

    /// Byte-oriented C host input. Only an address prefix is parsed as text;
    /// a nonnumeric key and a named IPv6 zone retain their original bytes.
    pub fn numeric_bytes<F>(
        self,
        text: &[u8],
        mut interface_index: F,
    ) -> Result<Option<NumericAddress>, NumericError>
    where
        F: FnMut(&[u8]) -> u32,
    {
        // inet_aton accepts trailing whitespace; getaddrinfo must consume the
        // whole host. Reject embedded NULs as well for safe Rust callers.
        if !text.iter().any(|&b| b == 0 || b.is_ascii_whitespace())
            && let Some(octets) = crate::inet::parse_ipv4_bsd(text)
        {
            let v4 = Ipv4Addr::from(octets);
            let address = match self.family {
                Family::Inet6 if self.mapped => IpAddr::V6(v4.to_ipv6_mapped()),
                Family::Inet6 => return Err(NumericError::AddressFamily),
                _ => IpAddr::V4(v4),
            };
            return Ok(Some(NumericAddress {
                address,
                scope_id: 0,
            }));
        }
        let (host, zone) = match text.iter().position(|&byte| byte == b'%') {
            Some(split) => (&text[..split], Some(&text[split + 1..])),
            None => (text, None),
        };
        let Some(v6) = core::str::from_utf8(host)
            .ok()
            .and_then(|host| host.parse::<Ipv6Addr>().ok())
        else {
            return Ok(None);
        };
        // glibc diagnoses a genuine family mismatch before the zone suffix.
        let address = if self.family == Family::Inet {
            IpAddr::V4(v6.to_ipv4_mapped().ok_or(NumericError::AddressFamily)?)
        } else {
            IpAddr::V6(v6)
        };
        let scope_id = match zone {
            None => 0,
            Some(zone) => {
                if zone.is_empty() || zone.contains(&0) {
                    return Err(NumericError::InvalidScope);
                }
                let octets = v6.octets();
                let named_scope = (octets[0] == 0xfe && octets[1] & 0xc0 == 0x80)
                    || (octets[0] == 0xff && matches!(octets[1] & 0x0f, 1 | 2));
                let index = if named_scope {
                    interface_index(zone)
                } else {
                    0
                };
                if index != 0 {
                    index
                } else {
                    // Strict decimal: no signs, whitespace, base prefixes, or
                    // overflowing conversion from an unsigned long to u32.
                    if !zone.iter().all(u8::is_ascii_digit) {
                        return Err(NumericError::InvalidScope);
                    }
                    zone.iter()
                        .try_fold(0u32, |value, &digit| {
                            value.checked_mul(10)?.checked_add(u32::from(digit - b'0'))
                        })
                        .ok_or(NumericError::InvalidScope)?
                }
            }
        };
        Ok(Some(NumericAddress {
            address,
            scope_id: if address.is_ipv6() { scope_id } else { 0 },
        }))
    }

    /// Apply family policy to a complete backend result, preserving its order
    /// and multiplicity. Do not decide IPv4 fallback one hosts-file row at a
    /// time: a native IPv6 row may occur later in the same file.
    pub fn select(self, addresses: &[IpAddr]) -> Vec<IpAddr> {
        let mut selected = addresses.to_vec();
        self.select_in_place(&mut selected);
        selected
    }

    /// Project a successful NSS answer into the requested family after its
    /// status has selected the provider. A positive IPv6 lookup can produce
    /// no output when all its entries were already IPv4-mapped.
    pub fn select_in_place(self, addresses: &mut Vec<IpAddr>) {
        let has_v6 = addresses.iter().any(IpAddr::is_ipv6);
        addresses.retain_mut(|address| match (self.family, *address) {
            (Family::Unspecified, _) | (Family::Inet, IpAddr::V4(_)) => true,
            (Family::Inet6, IpAddr::V6(v6)) => {
                !self.mapped || self.all || v6.to_ipv4_mapped().is_none()
            }
            (Family::Inet6, IpAddr::V4(v4)) if self.mapped && (self.all || !has_v6) => {
                *address = IpAddr::V6(v4.to_ipv6_mapped());
                true
            }
            _ => false,
        });
    }

    /// Resolve with an existing family-aware DNS engine. The callback's whole
    /// search/retry sequence finishes before mapped fallback starts. A positive
    /// result survives a failure of the other family; missing names are never
    /// replaced with loopback or another invented address.
    pub fn resolve_dns_with<F>(self, mut lookup: F) -> Result<DnsResolution, ResolveError>
    where
        F: FnMut(bool, bool) -> Result<DnsResolution, ResolveError>,
    {
        match self.family {
            Family::Unspecified => lookup(true, true),
            Family::Inet => lookup(true, false),
            Family::Inet6 if !self.mapped => lookup(false, true),
            Family::Inet6 => {
                let v6 = lookup(false, true);
                if !self.all && v6.as_ref().is_ok_and(|r| !r.ipv6.is_empty()) {
                    return v6;
                }
                let v4 = lookup(true, false);
                let mut result = DnsResolution::default();
                if let Ok(v6) = &v6 {
                    result.ipv6.extend_from_slice(&v6.ipv6);
                }
                if let Ok(v4) = &v4 {
                    result
                        .ipv6
                        .extend(v4.ipv4.iter().map(Ipv4Addr::to_ipv6_mapped));
                }
                if !result.ipv6.is_empty() {
                    return Ok(result);
                }
                // GNU gives NXDOMAIN precedence over NODATA when siblings
                // disagree. Either definitive reply supersedes TRY_AGAIN.
                let e6 = v6.err().unwrap_or(ResolveError::NotFound);
                let e4 = v4.err().unwrap_or(ResolveError::NotFound);
                Err(
                    if e6 == ResolveError::NotFound || e4 == ResolveError::NotFound {
                        ResolveError::NotFound
                    } else if e6 == ResolveError::NoData || e4 == ResolveError::NoData {
                        ResolveError::NoData
                    } else if e6 == ResolveError::Temporary || e4 == ResolveError::Temporary {
                        ResolveError::Temporary
                    } else {
                        ResolveError::Failure
                    },
                )
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Destination address selection (RFC 3484 / glibc's getaddrinfo sort)
// ---------------------------------------------------------------------------

/// Address-lifecycle facts about the source selected by the kernel.
///
/// These are address flags, not interface flags. Callers that cannot obtain
/// a matching address record leave them at their default values rather than
/// borrowing the state of another address on the same interface.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SourceAddressFlags {
    pub deprecated: bool,
    pub home: bool,
}

/// Owned address metadata from one complete interface snapshot. Keeping the
/// interface index is essential when the same scoped address occurs on two
/// links with different lifecycle flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourceAddress {
    pub address: IpAddr,
    pub interface_index: u32,
    pub prefix_len: u8,
    pub flags: SourceAddressFlags,
}

/// Extract source-address metadata from a complete RTM_GETADDR response.
/// Malformed or interrupted dumps return an error without publishing records
/// visited before the error. The socket parser distinguishes IFA_LOCAL from a
/// point-to-point peer and applies the full-width IFA_FLAGS attribute.
pub fn source_addresses_from_netlink(data: &[u8]) -> Result<Vec<SourceAddress>, i32> {
    let mut addresses = Vec::new();
    crate::socket::for_each_netlink_address(data, |record| {
        let address = match i32::from(record.family) {
            crate::socket::AF_INET => IpAddr::V4(Ipv4Addr::from(
                <[u8; 4]>::try_from(record.local).map_err(|_| crate::errno::EIO)?,
            )),
            crate::socket::AF_INET6 => IpAddr::V6(Ipv6Addr::from(
                <[u8; 16]>::try_from(record.local).map_err(|_| crate::errno::EIO)?,
            )),
            _ => return Ok(()),
        };
        addresses.try_reserve(1).map_err(|_| crate::errno::ENOMEM)?;
        addresses.push(SourceAddress {
            address,
            interface_index: record.index,
            prefix_len: record.prefix_len,
            flags: SourceAddressFlags {
                // Linux UAPI IFA_F_DEPRECATED and IFA_F_HOMEADDRESS. Other
                // address flags do not imply either sorting property.
                deprecated: record.flags & 0x20 != 0,
                home: record.flags & 0x10 != 0,
            },
        });
        Ok(())
    })?;
    Ok(addresses)
}

fn canonical_source_address(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(address, IpAddr::V4),
        _ => address,
    }
}

/// Match the source returned by getsockname to its address metadata.
/// A nonzero IPv6 scope identifies the interface; mapped IPv4 sources match
/// native IPv4 records. Without a scope, duplicate address records are usable
/// only when their prefix and flags agree, so a different interface cannot
/// silently supply conflicting lifecycle state. The returned interface index
/// alone does not establish which route an unscoped duplicate used.
pub fn source_address_metadata(
    records: &[SourceAddress],
    source: IpAddr,
    scope_id: u32,
) -> Option<&SourceAddress> {
    let source = canonical_source_address(source);
    let mut matching = records.iter().filter(|record| {
        canonical_source_address(record.address) == source
            && (scope_id == 0 || record.interface_index == scope_id)
    });
    let first = matching.next()?;
    if matching.any(|record| record.prefix_len != first.prefix_len || record.flags != first.flags) {
        None
    } else {
        Some(first)
    }
}

/// One `getaddrinfo` result for [`destination_order`]: the destination,
/// the source address a connected UDP socket would use (`None` when the
/// destination is unreachable), its lifecycle flags, and, for an IPv4 source,
/// the prefix length of the interface address it belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DestinationCandidate {
    pub dest: IpAddr,
    pub source: Option<IpAddr>,
    pub source_flags: SourceAddressFlags,
    pub source_prefix_len: Option<u8>,
}

/// (prefix, prefix length, value) in IPv6 space; IPv4 is matched as
/// `::ffff:a.b.c.d`. glibc's defaults (RFC 3484).
const PRECEDENCE: [([u8; 16], u8, u8); 5] = [
    ([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 128, 50),
    (
        [0x20, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        16,
        30,
    ),
    ([0; 16], 96, 20),
    (
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0],
        96,
        10,
    ),
    ([0; 16], 0, 40),
];

const LABELS: [([u8; 16], u8, u8); 8] = [
    ([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 128, 0),
    (
        [0x20, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        16,
        2,
    ),
    ([0; 16], 96, 3),
    (
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0],
        96,
        4,
    ),
    (
        [0xfe, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        10,
        5,
    ),
    ([0xfc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 7, 6),
    (
        [0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        32,
        7,
    ),
    ([0; 16], 0, 1),
];

fn as_v6_octets(addr: IpAddr) -> [u8; 16] {
    match addr {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    }
}

/// The first entry of `table` whose prefix matches, in table order: the
/// tables list specific prefixes before `::/0`, and the more specific of
/// two overlapping prefixes (`::1/128` vs `::/96`) first.
fn table_lookup(table: &[([u8; 16], u8, u8)], addr: IpAddr) -> u8 {
    let a = as_v6_octets(addr);
    for (prefix, len, value) in table {
        let full = usize::from(*len / 8);
        let rem = len % 8;
        if a[..full] != prefix[..full] {
            continue;
        }
        if rem != 0 {
            let mask = 0xffu8 << (8 - rem);
            if a[full] & mask != prefix[full] & mask {
                continue;
            }
        }
        return *value;
    }
    0
}

fn precedence(addr: IpAddr) -> u8 {
    table_lookup(&PRECEDENCE, addr)
}

fn label(addr: IpAddr) -> u8 {
    table_lookup(&LABELS, addr)
}

/// RFC 3484 scope: link-local and loopback 2, site-local 5, multicast its
/// scope field, IPv4 169.254/16 and 127/8 link-local, anything else global.
fn scope(addr: IpAddr) -> u8 {
    match addr {
        IpAddr::V6(v6) => {
            let o = v6.octets();
            if o[0] == 0xff {
                o[1] & 0x0f
            } else if (o[0] == 0xfe && o[1] & 0xc0 == 0x80) || v6.is_loopback() {
                2
            } else if o[0] == 0xfe && o[1] & 0xc0 == 0xc0 {
                5
            } else {
                14
            }
        }
        IpAddr::V4(v4) => {
            let o = v4.octets();
            if (o[0] == 169 && o[1] == 254) || o[0] == 127 {
                2
            } else {
                14
            }
        }
    }
}

/// Rule 9 score: larger means a longer source/destination common prefix.
/// IPv4 off-subnet destinations get zero, matching glibc's restriction of
/// longest-prefix sorting to the source subnet. Using the XOR's highest set
/// bit instead would also give off-subnet addresses zero, accidentally ranking
/// them ahead of every nonidentical on-link destination.
fn common_prefix_bits(candidate: &DestinationCandidate) -> Option<u32> {
    match (candidate.dest, candidate.source?) {
        (IpAddr::V4(destination), IpAddr::V4(source)) => {
            let (destination, source) = (u32::from(destination), u32::from(source));
            let length = u32::from(candidate.source_prefix_len.unwrap_or(0)).min(32);
            let mask = if length == 0 {
                0
            } else {
                u32::MAX << (32 - length)
            };
            Some(if source & mask == destination & mask {
                (destination ^ source).leading_zeros()
            } else {
                0
            })
        }
        (IpAddr::V6(destination), IpAddr::V6(source)) => {
            Some((u128::from(destination) ^ u128::from(source)).leading_zeros())
        }
        _ => None,
    }
}

fn compare_destinations(
    a: &DestinationCandidate,
    ia: usize,
    b: &DestinationCandidate,
    ib: usize,
    policy: &DestinationPolicy,
) -> std::cmp::Ordering {
    use std::cmp::Ordering as O;
    // Rule 1: avoid unusable destinations.
    match (a.source.is_some(), b.source.is_some()) {
        (true, false) => return O::Less,
        (false, true) => return O::Greater,
        _ => {}
    }
    if let (Some(sa), Some(sb)) = (a.source, b.source) {
        // Rule 2: prefer matching scope.
        let ma = policy.scope(a.dest) == policy.scope(sa);
        let mb = policy.scope(b.dest) == policy.scope(sb);
        if ma != mb {
            return if ma { O::Less } else { O::Greater };
        }
        // Rules 3 and 4 (RFC 3484 / RFC 6724 section 6): source lifetime
        // and home-address status precede label, precedence and prefix rules.
        // Only a selected source has meaningful address-lifecycle flags.
        if a.source_flags.deprecated != b.source_flags.deprecated {
            return a.source_flags.deprecated.cmp(&b.source_flags.deprecated);
        }
        if a.source_flags.home != b.source_flags.home {
            return b.source_flags.home.cmp(&a.source_flags.home);
        }
        // Rule 5: prefer matching label.
        let la = policy.label(a.dest) == policy.label(sa);
        let lb = policy.label(b.dest) == policy.label(sb);
        if la != lb {
            return if la { O::Less } else { O::Greater };
        }
    }
    // Rule 6: prefer higher precedence.
    let (pa, pb) = (policy.precedence(a.dest), policy.precedence(b.dest));
    if pa != pb {
        return pb.cmp(&pa);
    }
    // Rule 8: prefer smaller scope.
    let (ca, cb) = (policy.scope(a.dest), policy.scope(b.dest));
    if ca != cb {
        return ca.cmp(&cb);
    }
    // Rule 9: longest matching prefix (same family, both reachable).
    if a.dest.is_ipv4() == b.dest.is_ipv4()
        && let (Some(bits_a), Some(bits_b)) = (common_prefix_bits(a), common_prefix_bits(b))
        && bits_a != bits_b
    {
        return bits_b.cmp(&bits_a);
    }
    // Rule 10: keep the original order.
    ia.cmp(&ib)
}

/// The order in which glibc's `getaddrinfo` returns `candidates`: indices
/// into the slice, sorted by the destination address selection rules
/// (unusable last, matching scope, nondeprecated and home sources, matching
/// label, precedence, smaller scope, longest matching prefix, then original
/// order).
/// Uses one immutable `/etc/gai.conf` snapshot per call.
pub fn destination_order(candidates: &[DestinationCandidate]) -> Vec<usize> {
    if candidates.len() < 2 {
        return (0..candidates.len()).collect();
    }
    let policy = gai_policy::system_policy();
    destination_order_with_policy(candidates, &policy)
}

/// Deterministic address selection with an explicit policy, without file I/O.
pub fn destination_order_with_policy(
    candidates: &[DestinationCandidate],
    policy: &DestinationPolicy,
) -> Vec<usize> {
    let mut order: Vec<usize> = (0..candidates.len()).collect();
    order.sort_by(|&i, &j| compare_destinations(&candidates[i], i, &candidates[j], j, policy));
    order
}

#[cfg(test)]
mod tests {
    use super::{DestinationCandidate, destination_order_with_policy};

    // Existing algorithm tests must not depend on the build host's gai.conf.
    fn destination_order(candidates: &[DestinationCandidate]) -> Vec<usize> {
        destination_order_with_policy(candidates, &DestinationPolicy::default())
    }

    fn cand(dest: &str, source: Option<&str>) -> DestinationCandidate {
        DestinationCandidate {
            dest: dest.parse().unwrap(),
            source: source.map(|s| s.parse().unwrap()),
            source_flags: SourceAddressFlags::default(),
            source_prefix_len: Some(32),
        }
    }

    #[test]
    fn glibc_destination_order_matches_observed_hosts() {
        // localhost: ::1 (precedence 50) before 127.0.0.1 (10).
        let c = [
            cand("127.0.0.1", Some("127.0.0.1")),
            cand("::1", Some("::1")),
        ];
        assert_eq!(destination_order(&c), [1, 0]);
        // Dual-stack global: IPv6 (40) before IPv4 (10); family order kept.
        let c = [
            cand("142.251.14.102", Some("178.104.77.29")),
            cand("142.251.14.139", Some("178.104.77.29")),
            cand("2a00:1450:4001:c15::71", Some("2a01:4f8:1c1e:8113::1")),
            cand("2a00:1450:4001:c15::65", Some("2a01:4f8:1c1e:8113::1")),
        ];
        assert_eq!(destination_order(&c), [2, 3, 0, 1]);
        // Unreachable destinations go last.
        let c = [
            cand("2001:db8::1", None),
            cand("192.0.2.1", Some("10.0.0.2")),
        ];
        assert_eq!(destination_order(&c), [1, 0]);
        // Rule 9: the IPv6 destination sharing a longer prefix with the source first.
        let c = [
            cand("2001:db8:ffff::1", Some("2001:db8::9")),
            cand("2001:db8::1", Some("2001:db8::9")),
        ];
        assert_eq!(destination_order(&c), [1, 0]);
    }

    use super::*;

    fn netlink_message(kind: u16, flags: u16, body: &[u8]) -> Vec<u8> {
        let length = 16 + body.len();
        let mut message = vec![0; (length + 3) & !3];
        message[..4].copy_from_slice(&(length as u32).to_ne_bytes());
        message[4..6].copy_from_slice(&kind.to_ne_bytes());
        message[6..8].copy_from_slice(&flags.to_ne_bytes());
        message[16..length].copy_from_slice(body);
        message
    }

    fn address_message(
        family: u8,
        prefix: u8,
        index: u32,
        flags: u8,
        attributes: &[(u16, &[u8])],
    ) -> Vec<u8> {
        let mut body = vec![family, prefix, flags, 0, 0, 0, 0, 0];
        body[4..8].copy_from_slice(&index.to_ne_bytes());
        for &(kind, value) in attributes {
            let length = 4 + value.len();
            body.extend_from_slice(&(length as u16).to_ne_bytes());
            body.extend_from_slice(&kind.to_ne_bytes());
            body.extend_from_slice(value);
            body.resize((body.len() + 3) & !3, 0);
        }
        netlink_message(20, 0, &body)
    }

    #[test]
    fn source_snapshot_uses_local_address_full_flags_and_exact_prefixes() {
        let full_flags = 0x130u32.to_ne_bytes();
        let mut dump = address_message(
            2,
            27,
            9,
            0x80,
            &[
                (1, &[198, 51, 100, 2]),
                (2, &[192, 0, 2, 1]),
                (8, &full_flags),
            ],
        );
        let v6: Ipv6Addr = "fe80::1".parse().unwrap();
        dump.extend(address_message(10, 64, 22, 0x80, &[(1, &v6.octets())]));
        dump.extend(netlink_message(3, 0, &[]));
        assert_eq!(
            source_addresses_from_netlink(&dump).unwrap(),
            [
                SourceAddress {
                    address: "192.0.2.1".parse().unwrap(),
                    interface_index: 9,
                    prefix_len: 27,
                    flags: SourceAddressFlags {
                        deprecated: true,
                        home: true,
                    },
                },
                SourceAddress {
                    address: IpAddr::V6(v6),
                    interface_index: 22,
                    prefix_len: 64,
                    flags: SourceAddressFlags::default(),
                },
            ]
        );
    }

    #[test]
    fn source_snapshot_rejects_partial_and_interrupted_results() {
        let first = address_message(2, 24, 1, 0x20, &[(1, &[192, 0, 2, 1])]);
        assert_eq!(
            source_addresses_from_netlink(&first),
            Err(crate::errno::EIO)
        );

        let mut malformed = first.clone();
        malformed.extend(address_message(10, 64, 2, 0x10, &[(1, &[0; 15])]));
        malformed.extend(netlink_message(3, 0, &[]));
        assert_eq!(
            source_addresses_from_netlink(&malformed),
            Err(crate::errno::EIO)
        );

        let mut interrupted = first.clone();
        interrupted.extend(netlink_message(3, 0x10, &[]));
        assert_eq!(
            source_addresses_from_netlink(&interrupted),
            Err(crate::errno::EAGAIN)
        );

        let mut late_error = first;
        late_error.extend(netlink_message(3, 0, &[]));
        late_error.push(0);
        assert_eq!(
            source_addresses_from_netlink(&late_error),
            Err(crate::errno::EIO)
        );
    }

    #[test]
    fn source_metadata_respects_scope_and_rejects_conflicting_duplicates() {
        let source = "fe80::1".parse().unwrap();
        let records = [
            SourceAddress {
                address: source,
                interface_index: 3,
                prefix_len: 64,
                flags: SourceAddressFlags {
                    deprecated: true,
                    home: false,
                },
            },
            SourceAddress {
                address: source,
                interface_index: 5,
                prefix_len: 64,
                flags: SourceAddressFlags {
                    deprecated: false,
                    home: true,
                },
            },
        ];
        assert_eq!(
            source_address_metadata(&records, source, 3),
            Some(&records[0])
        );
        assert_eq!(
            source_address_metadata(&records, source, 5),
            Some(&records[1])
        );
        assert_eq!(source_address_metadata(&records, source, 9), None);
        assert_eq!(source_address_metadata(&records, source, 0), None);

        let mut equal = records;
        equal[1].flags = equal[0].flags;
        assert_eq!(source_address_metadata(&equal, source, 0), Some(&equal[0]));
        equal[1].prefix_len = 48;
        assert_eq!(source_address_metadata(&equal, source, 0), None);
    }

    #[test]
    fn source_metadata_matches_mapped_ipv4_and_never_other_interface_addresses() {
        let record = SourceAddress {
            address: "192.0.2.1".parse().unwrap(),
            interface_index: 7,
            prefix_len: 24,
            flags: SourceAddressFlags::default(),
        };
        let records = [record];
        for address in ["192.0.2.1", "::ffff:192.0.2.1"] {
            assert_eq!(
                source_address_metadata(&records, address.parse().unwrap(), 0),
                Some(&records[0])
            );
        }
        assert_eq!(
            source_address_metadata(&records, "192.0.2.2".parse().unwrap(), 7),
            None
        );
        assert_eq!(source_address_metadata(&[], record.address, 0), None);
    }

    #[test]
    fn source_snapshot_lifecycle_flags_drive_destination_order() {
        let source6: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let mut dump = address_message(10, 64, 7, 0x20, &[(1, &source6.octets())]);
        dump.extend(address_message(2, 24, 9, 0, &[(1, &[192, 0, 2, 1])]));
        dump.extend(netlink_message(3, 0, &[]));
        let records = source_addresses_from_netlink(&dump).unwrap();
        let mut candidates = [
            cand("2001:db8::2", Some("2001:db8::1")),
            cand("192.0.2.2", Some("192.0.2.1")),
        ];
        assert_eq!(destination_order(&candidates), [0, 1]);
        for candidate in &mut candidates {
            let metadata = source_address_metadata(&records, candidate.source.unwrap(), 0).unwrap();
            candidate.source_flags = metadata.flags;
            candidate.source_prefix_len = Some(metadata.prefix_len);
        }
        assert_eq!(destination_order(&candidates), [1, 0]);
        assert_eq!(candidates[0].dest, "2001:db8::2".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn nondeprecated_source_precedes_family_precedence_and_longer_prefix() {
        let mut deprecated = cand("::1", Some("::1"));
        deprecated.source_flags.deprecated = true;
        let preferred = cand("127.0.0.2", Some("127.0.0.1"));
        assert_eq!(destination_order(&[deprecated, preferred]), [1, 0]);
        assert_eq!(destination_order(&[preferred, deprecated]), [0, 1]);

        let mut exact = cand("2001:db8::1", Some("2001:db8::1"));
        exact.source_flags.deprecated = true;
        let farther = cand("2001:db8:ffff::1", Some("2001:db8:1::1"));
        assert_eq!(destination_order(&[exact, farther]), [1, 0]);
    }

    #[test]
    fn home_source_precedes_matching_label_and_longer_prefix() {
        let ordinary = cand("2001:db8::1", Some("2001:db8::1"));
        let mut home = cand("2001:db8:ffff::1", Some("fc00::1"));
        home.source_flags.home = true;
        assert_eq!(destination_order(&[ordinary, home]), [1, 0]);
        assert_eq!(destination_order(&[home, ordinary]), [0, 1]);
    }

    #[test]
    fn deprecation_precedes_home_address_preference() {
        let ordinary = cand("2001:db8::2", Some("2001:db8::3"));
        let mut home = cand("2001:db8::1", Some("2001:db8::1"));
        home.source_flags = SourceAddressFlags {
            deprecated: true,
            home: true,
        };
        assert_eq!(destination_order(&[home, ordinary]), [1, 0]);
        assert_eq!(destination_order(&[ordinary, home]), [0, 1]);
    }

    #[test]
    fn reachability_and_scope_precede_source_lifecycle() {
        let mut reachable = cand("2001:db8::1", Some("2001:db8::2"));
        reachable.source_flags.deprecated = true;
        let mut unreachable = cand("::1", None);
        unreachable.source_flags.home = true;
        assert_eq!(destination_order(&[unreachable, reachable]), [1, 0]);

        let mut mismatched_scope = cand("2001:db8:ffff::1", Some("fe80::1"));
        mismatched_scope.source_flags.home = true;
        assert_eq!(destination_order(&[mismatched_scope, reachable]), [1, 0]);
        assert_eq!(destination_order(&[reachable, mismatched_scope]), [0, 1]);
    }

    #[test]
    fn absent_sources_ignore_lifecycle_flags() {
        let mut loopback = cand("::1", None);
        loopback.source_flags.deprecated = true;
        let mut global = cand("2001:db8::1", None);
        global.source_flags.home = true;
        // With neither source available, the existing precedence table wins.
        assert_eq!(destination_order(&[global, loopback]), [1, 0]);
    }

    #[test]
    fn equal_lifecycle_flags_preserve_later_rules_and_stable_ties() {
        for deprecated in [false, true] {
            for home in [false, true] {
                let flags = SourceAddressFlags { deprecated, home };
                let mut loopback = cand("::1", Some("::1"));
                loopback.source_flags = flags;
                let mut v4 = cand("127.0.0.2", Some("127.0.0.1"));
                v4.source_flags = flags;
                assert_eq!(destination_order(&[v4, loopback]), [1, 0]);

                let mut a = cand("2001:db8::2", Some("2001:db8::"));
                let mut b = cand("2001:db8::3", Some("2001:db8::"));
                a.source_flags = flags;
                b.source_flags = flags;
                assert_eq!(destination_order(&[a, b]), [0, 1]);
                assert_eq!(destination_order(&[b, a]), [0, 1]);
            }
        }
    }

    #[test]
    fn prefix_rule_prefers_on_link_over_off_link_in_either_input_order() {
        let mut on_link = cand("192.0.2.2", Some("192.0.2.1"));
        let mut off_link = cand("198.51.100.1", Some("192.0.2.1"));
        on_link.source_prefix_len = Some(24);
        off_link.source_prefix_len = Some(24);
        assert_eq!(common_prefix_bits(&on_link), Some(30));
        assert_eq!(common_prefix_bits(&off_link), Some(0));
        assert_eq!(destination_order(&[off_link, on_link]), [1, 0]);
        assert_eq!(destination_order(&[on_link, off_link]), [0, 1]);
    }

    #[test]
    fn prefix_rule_preserves_order_between_off_link_addresses() {
        let mut a = cand("198.51.100.1", Some("192.0.2.1"));
        let mut b = cand("203.0.113.1", Some("192.0.2.1"));
        a.source_prefix_len = Some(24);
        b.source_prefix_len = Some(24);
        assert_eq!(destination_order(&[a, b]), [0, 1]);
        assert_eq!(destination_order(&[b, a]), [0, 1]);
    }

    #[test]
    fn prefix_rule_counts_every_ipv4_bit_without_reversing_the_score() {
        let source = u32::from(Ipv4Addr::new(192, 0, 2, 1));
        for bit in 0..32 {
            let candidate = DestinationCandidate {
                dest: IpAddr::V4(Ipv4Addr::from(source ^ (1u32 << (31 - bit)))),
                source: Some(IpAddr::V4(Ipv4Addr::from(source))),
                source_flags: SourceAddressFlags::default(),
                source_prefix_len: Some(0),
            };
            assert_eq!(common_prefix_bits(&candidate), Some(bit));
        }
        let exact = cand("192.0.2.1", Some("192.0.2.1"));
        assert_eq!(common_prefix_bits(&exact), Some(32));
    }

    #[test]
    fn prefix_rule_handles_host_routes_and_unknown_prefixes() {
        let mut candidate = cand("192.0.2.2", Some("192.0.2.1"));
        assert_eq!(common_prefix_bits(&candidate), Some(0));
        candidate.source_prefix_len = None;
        assert_eq!(common_prefix_bits(&candidate), Some(30));
        candidate.source_prefix_len = Some(255);
        assert_eq!(common_prefix_bits(&candidate), Some(0));
        candidate.source = None;
        assert_eq!(common_prefix_bits(&candidate), None);
        candidate.source = Some(IpAddr::V6(Ipv6Addr::LOCALHOST));
        assert_eq!(common_prefix_bits(&candidate), None);
    }

    #[test]
    fn prefix_rule_counts_all_ipv6_words_and_exact_matches() {
        let source: Ipv6Addr = "2001:db8:1234:5678:abcd:ef01:2345:6789".parse().unwrap();
        for bit in 0..128 {
            let candidate = DestinationCandidate {
                dest: IpAddr::V6(Ipv6Addr::from(u128::from(source) ^ (1u128 << (127 - bit)))),
                source: Some(IpAddr::V6(source)),
                source_flags: SourceAddressFlags::default(),
                source_prefix_len: None,
            };
            assert_eq!(common_prefix_bits(&candidate), Some(bit));
        }
        let exact = cand("2001:db8::1", Some("2001:db8::1"));
        assert_eq!(common_prefix_bits(&exact), Some(128));
    }

    #[test]
    fn prefix_rule_orders_by_score_without_disturbing_equal_prefixes() {
        let source = Some("2001:db8::1");
        let candidates = [
            cand("2001:db8:8000::1", source),
            cand("2001:db8::8000:1", source),
            cand("2001:db8::3", source),
            cand("2001:db8::2", source),
            cand("2001:db8::1", source),
        ];
        assert_eq!(destination_order(&candidates), [4, 2, 3, 1, 0]);
    }

    fn policy(family: Family, mapped: bool, all: bool) -> AddressPolicy {
        AddressPolicy::new(family, mapped, all)
    }
    fn v4() -> Ipv4Addr {
        Ipv4Addr::new(192, 0, 2, 7)
    }
    fn v6() -> Ipv6Addr {
        "2001:db8::7".parse().unwrap()
    }
    fn only_v4() -> DnsResolution {
        DnsResolution {
            ipv4: vec![v4()],
            ipv6: Vec::new(),
        }
    }
    fn only_v6() -> DnsResolution {
        DnsResolution {
            ipv4: Vec::new(),
            ipv6: vec![v6()],
        }
    }

    #[test]
    fn numeric_ipv4_mapping_requires_both_inet6_and_v4mapped() {
        for family in [Family::Unspecified, Family::Inet, Family::Inet6] {
            for mapped in [false, true] {
                for all in [false, true] {
                    let result = policy(family, mapped, all)
                        .numeric("192.0.2.7", |_| panic!("interface lookup"));
                    if family == Family::Inet6 && !mapped {
                        assert_eq!(result, Err(NumericError::AddressFamily));
                    } else {
                        let expected = if family == Family::Inet6 {
                            IpAddr::V6(v4().to_ipv6_mapped())
                        } else {
                            IpAddr::V4(v4())
                        };
                        assert_eq!(
                            result.unwrap(),
                            Some(NumericAddress {
                                address: expected,
                                scope_id: 0
                            })
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn bsd_ipv4_forms_are_numeric_but_trailing_junk_is_not() {
        let p = policy(Family::Inet, false, false);
        for text in ["127.1", "0x7f000001", "0177.0.0.1", "127.0.1", "2130706433"] {
            assert_eq!(
                p.numeric(text, |_| 0).unwrap().unwrap().address,
                IpAddr::V4(Ipv4Addr::LOCALHOST)
            );
        }
        for text in [
            "127.1 ",
            "127.1\t",
            "127.1\0junk",
            "127.1junk",
            "256.0.0.1",
            "4294967296",
            "08.0.0.1",
            "host.test",
        ] {
            assert_eq!(
                p.numeric(text, |_| panic!("interface lookup")).unwrap(),
                None,
                "{text:?}"
            );
        }
    }

    #[test]
    fn ipv6_mapped_literal_can_be_requested_as_ipv4() {
        let p = policy(Family::Inet, false, false);
        let result = p.numeric("::ffff:192.0.2.7%2", |_| 0).unwrap().unwrap();
        assert_eq!(
            result,
            NumericAddress {
                address: IpAddr::V4(v4()),
                scope_id: 0
            }
        );
        assert_eq!(
            p.numeric("::1%bad", |_| 0),
            Err(NumericError::AddressFamily)
        );
        assert_eq!(
            p.numeric("::ffff:192.0.2.7%bad", |_| 0),
            Err(NumericError::InvalidScope)
        );
    }

    #[test]
    fn named_zones_are_limited_to_link_and_interface_scopes() {
        let p = policy(Family::Inet6, false, false);
        for host in ["fe80::1", "febf::1", "ff01::1", "ff02::1"] {
            let result = p
                .numeric(&format!("{host}%eth-test"), |name| {
                    assert_eq!(name, "eth-test");
                    17
                })
                .unwrap()
                .unwrap();
            assert_eq!(result.scope_id, 17);
        }
        for host in ["2001:db8::1", "::1", "ff05::1", "::ffff:192.0.2.7"] {
            assert_eq!(
                p.numeric(&format!("{host}%eth-test"), |_| panic!("not a named scope")),
                Err(NumericError::InvalidScope)
            );
        }
    }

    #[test]
    fn numeric_zone_bounds_and_syntax() {
        let p = policy(Family::Inet6, false, false);
        for (zone, expected) in [("0", 0), ("01", 1), ("4294967295", u32::MAX)] {
            assert_eq!(
                p.numeric(&format!("2001:db8::1%{zone}"), |_| 0)
                    .unwrap()
                    .unwrap()
                    .scope_id,
                expected
            );
        }
        for zone in [
            "",
            "-1",
            "+1",
            " 1",
            "1 ",
            "0x1",
            "4294967296",
            "1%2",
            "unknown",
            "1\0",
        ] {
            assert_eq!(
                p.numeric(&format!("fe80::1%{zone}"), |_| 0),
                Err(NumericError::InvalidScope),
                "{zone:?}"
            );
        }
    }

    #[test]
    fn numeric_bytes_preserves_raw_interface_names_and_family_errors() {
        let p = policy(Family::Inet6, false, false);
        for prefix in [b"fe80::1%".as_slice(), b"ff01::1%", b"ff02::1%"] {
            let mut name = prefix.to_vec();
            name.extend_from_slice(b"eth\xff");
            let address = p
                .numeric_bytes(&name, |zone| {
                    assert_eq!(zone, b"eth\xff");
                    17
                })
                .unwrap()
                .unwrap();
            assert_eq!(address.scope_id, 17);
        }
        assert_eq!(
            policy(Family::Inet, false, false)
                .numeric_bytes(b"fe80::1%eth\xff", |_| panic!("family first")),
            Err(NumericError::AddressFamily)
        );
        for name in [b"2001:db8::1%eth\xff".as_slice(), b"fe80::1%eth\xff\0"] {
            assert_eq!(
                p.numeric_bytes(name, |_| panic!("invalid named zone")),
                Err(NumericError::InvalidScope)
            );
        }
        assert_eq!(
            p.numeric_bytes(b"fe80::1%eth\xff", |_| 0),
            Err(NumericError::InvalidScope)
        );
    }

    #[test]
    fn numeric_bytes_leaves_non_utf8_nss_keys_untouched() {
        for family in [Family::Unspecified, Family::Inet, Family::Inet6] {
            let p = policy(family, true, true);
            for byte in 128..=255 {
                let name = [b'h', byte, b'.', b'x'];
                assert_eq!(
                    p.numeric_bytes(&name, |_| panic!("not an address")),
                    Ok(None),
                    "{name:?}"
                );
            }
        }
    }

    #[test]
    fn hosts_ipv6_found_after_ipv4_suppresses_mapped_fallback() {
        let addresses = [IpAddr::V4(v4()), IpAddr::V6(v6()), IpAddr::V4(v4())];
        let p = policy(Family::Inet6, true, false);
        assert_eq!(p.select(&addresses), vec![IpAddr::V6(v6())]);
        assert_eq!(
            p.select(&addresses[..1]),
            vec![IpAddr::V6(v4().to_ipv6_mapped())]
        );
    }

    #[test]
    fn mapped_ipv6_hostent_suppresses_ipv4_fallback_before_projection() {
        let mapped = IpAddr::V6(v4().to_ipv6_mapped());
        let both = [mapped, IpAddr::V4(v4())];
        assert!(policy(Family::Inet6, true, false).select(&both).is_empty());
        assert_eq!(policy(Family::Inet6, false, false).select(&both), [mapped]);
        assert_eq!(
            policy(Family::Inet6, true, true).select(&both),
            [mapped, mapped]
        );
    }

    #[test]
    fn hosts_all_preserves_order_and_multiplicity() {
        let addresses = [IpAddr::V4(v4()), IpAddr::V6(v6()), IpAddr::V4(v4())];
        assert_eq!(
            policy(Family::Inet6, true, true).select(&addresses),
            vec![
                IpAddr::V6(v4().to_ipv6_mapped()),
                IpAddr::V6(v6()),
                IpAddr::V6(v4().to_ipv6_mapped())
            ]
        );
        assert_eq!(
            policy(Family::Unspecified, true, true).select(&addresses),
            addresses
        );
        assert_eq!(
            policy(Family::Inet, true, true).select(&addresses),
            vec![IpAddr::V4(v4()), IpAddr::V4(v4())]
        );
        assert_eq!(
            policy(Family::Inet6, false, true).select(&addresses),
            vec![IpAddr::V6(v6())]
        );
    }

    #[test]
    fn native_ipv6_avoids_a_query_entirely() {
        let mut calls = Vec::new();
        let result = policy(Family::Inet6, true, false)
            .resolve_dns_with(|a, aaaa| {
                calls.push((a, aaaa));
                assert_eq!((a, aaaa), (false, true));
                Ok(only_v6())
            })
            .unwrap();
        assert_eq!(calls, [(false, true)]);
        assert_eq!(result.ipv6, [v6()]);
    }

    #[test]
    fn mapped_fallback_runs_after_the_entire_aaaa_search() {
        let mut calls = Vec::new();
        let result = policy(Family::Inet6, true, false)
            .resolve_dns_with(|a, aaaa| {
                calls.push((a, aaaa));
                if aaaa {
                    Err(ResolveError::NotFound)
                } else {
                    Ok(only_v4())
                }
            })
            .unwrap();
        assert_eq!(calls, [(false, true), (true, false)]);
        assert!(result.ipv4.is_empty());
        assert_eq!(result.ipv6, [v4().to_ipv6_mapped()]);
    }

    #[test]
    fn mapped_fallback_can_recover_from_aaaa_failure() {
        for error in [
            ResolveError::NotFound,
            ResolveError::Temporary,
            ResolveError::Failure,
        ] {
            let result = policy(Family::Inet6, true, false)
                .resolve_dns_with(|_, aaaa| if aaaa { Err(error) } else { Ok(only_v4()) })
                .unwrap();
            assert_eq!(result.ipv6, [v4().to_ipv6_mapped()]);
        }
    }

    #[test]
    fn all_combines_native_and_mapped_addresses() {
        let mut calls = Vec::new();
        let result = policy(Family::Inet6, true, true)
            .resolve_dns_with(|a, aaaa| {
                calls.push((a, aaaa));
                Ok(if aaaa { only_v6() } else { only_v4() })
            })
            .unwrap();
        assert_eq!(calls, [(false, true), (true, false)]);
        assert!(result.ipv4.is_empty());
        assert_eq!(result.ipv6, [v6(), v4().to_ipv6_mapped()]);
    }

    #[test]
    fn all_preserves_aaaa_when_a_fails() {
        for error in [
            ResolveError::NotFound,
            ResolveError::Temporary,
            ResolveError::Failure,
        ] {
            let result = policy(Family::Inet6, true, true)
                .resolve_dns_with(|_, aaaa| if aaaa { Ok(only_v6()) } else { Err(error) })
                .unwrap();
            assert_eq!(result.ipv6, [v6()]);
        }
    }

    #[test]
    fn flags_ignored_outside_mapped_inet6_do_not_change_dns_queries() {
        for (family, expected) in [
            (Family::Inet, (true, false)),
            (Family::Unspecified, (true, true)),
            (Family::Inet6, (false, true)),
        ] {
            let mut calls = Vec::new();
            let _ = policy(family, false, true).resolve_dns_with(|a, aaaa| {
                calls.push((a, aaaa));
                Err(ResolveError::NotFound)
            });
            assert_eq!(calls, [expected]);
        }
    }

    #[test]
    fn both_failed_families_never_invent_an_address() {
        for e6 in [
            ResolveError::NotFound,
            ResolveError::Temporary,
            ResolveError::Failure,
        ] {
            for e4 in [
                ResolveError::NotFound,
                ResolveError::Temporary,
                ResolveError::Failure,
            ] {
                let result = policy(Family::Inet6, true, true)
                    .resolve_dns_with(|_, aaaa| Err(if aaaa { e6 } else { e4 }));
                assert!(result.is_err());
            }
        }
        assert!(
            policy(Family::Inet6, true, true)
                .resolve_dns_with(|_, _| Ok(DnsResolution::default()))
                .is_err()
        );
    }

    #[test]
    fn every_ipv4_octet_survives_mapping() {
        let p = policy(Family::Inet6, true, false);
        for byte in 0..=255 {
            let address = Ipv4Addr::new(byte, 255 - byte, byte, 255 - byte);
            let mapped = p.numeric(&address.to_string(), |_| 0).unwrap().unwrap();
            assert_eq!(mapped.address, IpAddr::V6(address.to_ipv6_mapped()));
            assert_eq!(p.select(&[IpAddr::V4(address)]), [mapped.address]);
        }
    }
}
