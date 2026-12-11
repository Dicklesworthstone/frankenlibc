//! /etc/resolv.conf parser.
//!
//! Clean-room implementation of resolv.conf parsing per the resolver(5) man page.
//!
//! # Supported Directives
//!
//! - `nameserver <ip>`: DNS server address (up to 3)
//! - `domain <name>`: Local domain name
//! - `search <name>...`: Search list for hostname lookup
//! - `sortlist <network>[/<mask>]...`: IPv4 DNS result preferences
//! - `options <opt>...`: Various options (ndots, timeout, attempts, rotate,
//!   use-vc, trust-ad, no-aaaa, edns0, no-tld-query, no-reload)
//!
//! # Default Behavior
//!
//! If no nameservers are specified, defaults to 127.0.0.1.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};

// ---------------------------------------------------------------------------
// Configuration Limits
// ---------------------------------------------------------------------------

/// Maximum number of nameservers (matches glibc)
pub const MAX_NAMESERVERS: usize = 3;

/// Search slots in glibc's legacy public `res_state.dnsrch` array.
///
/// Retained for callers that construct that fixed-size ABI representation.
/// Modern glibc's resolver searches beyond these slots; this is not a limit
/// on the native configuration's dynamically allocated search list.
pub const MAX_SEARCH_DOMAINS: usize = 6;

/// IPv4 network preference slots in the public resolver state.
pub const MAX_SORT_RULES: usize = 10;

/// Address and mask in the order supplied by resolv.conf.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SortRule {
    pub address: Ipv4Addr,
    pub mask: Ipv4Addr,
}

impl SortRule {
    fn parse(token: &[u8]) -> Option<Self> {
        let mut fields = token.splitn(2, |&b| b == b'/' || b == b'&');
        let address = Ipv4Addr::from(crate::inet::parse_ipv4_bsd(fields.next()?)?);
        let mask = fields.next().and_then(crate::inet::parse_ipv4_bsd);
        let mask = mask.unwrap_or_else(|| match address.octets()[0] {
            0..=127 => [255, 0, 0, 0],
            128..=191 => [255, 255, 0, 0],
            _ => [255, 255, 255, 0],
        });
        Some(Self {
            address,
            mask: Ipv4Addr::from(mask),
        })
    }
}

/// Put addresses matching the earliest configured network first. DNS wire
/// order breaks ties, including between addresses outside every listed net.
pub fn sort_ipv4_addresses(addresses: &mut [Ipv4Addr], rules: &[SortRule]) {
    if !rules.is_empty() && addresses.len() > 1 {
        addresses.sort_by_key(|address| {
            rules
                .iter()
                .position(|rule| {
                    u32::from(*address) & u32::from(rule.mask) == u32::from(rule.address)
                })
                .unwrap_or(rules.len())
        });
    }
}

/// Default DNS port
pub const DNS_PORT: u16 = 53;

/// Default timeout in seconds
pub const DEFAULT_TIMEOUT_SECS: u32 = 5;

/// Default number of retry attempts
pub const DEFAULT_ATTEMPTS: u32 = 2;

/// Default ndots threshold
pub const DEFAULT_NDOTS: u32 = 1;

// ---------------------------------------------------------------------------
// Resolver Configuration
// ---------------------------------------------------------------------------

/// Parsed resolver configuration from /etc/resolv.conf.
#[derive(Debug, Clone)]
pub struct ResolverConfig {
    /// List of nameserver IP addresses (up to MAX_NAMESERVERS)
    pub nameservers: Vec<IpAddr>,
    /// Nonzero IPv6 interface scopes, keyed by both slot and IP. The same
    /// link-local address can identify different servers on different links.
    /// Binding to the IP keeps ordinary edits to `nameservers` from applying
    /// another server's interface to a replacement address.
    pub nameserver_scopes: Vec<(usize, Ipv6Addr, u32)>,
    /// Local domain name
    pub domain: Option<String>,
    /// Search list for hostname lookup
    pub search: Vec<String>,
    /// Preferred networks for IPv4 DNS results, in declared order.
    pub sort_list: Vec<SortRule>,
    /// ndots threshold: queries with >= ndots dots are tried as absolute first
    pub ndots: u32,
    /// Timeout for each query attempt in seconds
    pub timeout: u32,
    /// Number of query attempts before giving up
    pub attempts: u32,
    /// Rotate nameservers on each query
    pub rotate: bool,
    /// Use TCP instead of UDP
    pub use_vc: bool,
    /// `options trust-ad`: set the AD bit on outgoing queries and trust it on
    /// replies.
    ///
    /// MEASURED, because the obvious reading is wrong: this is NOT on by
    /// default. Live glibc 2.42 `res_mkquery` emits header flags 0x0120 (AD=1)
    /// when resolv.conf carries `trust-ad` and 0x0100 (AD=0) when it does not,
    /// so RES_TRUSTAD is not part of RES_DEFAULT. fl previously hardcoded the
    /// bit ON, which matched every host on a systemd-resolved fleet (it writes
    /// `trust-ad`) and diverged on the default configuration (bd-b275vh).
    pub trust_ad: bool,
    /// Suppress DNS AAAA lookups. IPv6 literals, hosts-file entries and IPv6
    /// nameserver endpoints are unaffected. An IPv6-only DNS lookup still
    /// sends A to distinguish a missing name from a transient server failure.
    pub no_aaaa: bool,
    /// Advertise EDNS version 0 and a bounded UDP response size. This does
    /// not request DNSSEC records or grant trust to the response's AD bit.
    pub edns0: bool,
    /// Suppress the final bare single-label lookup after trying search domains.
    /// None leaves the option previously selected by a legacy caller intact.
    pub no_tld_query: Option<bool>,
    /// Keep the initialized configuration across automatic hostname lookups.
    /// An explicit reinitialization still reads the current configuration.
    pub no_reload: Option<bool>,
}

impl Default for ResolverConfig {
    fn default() -> Self {
        Self {
            nameservers: vec!["127.0.0.1".parse().unwrap()],
            nameserver_scopes: Vec::new(),
            domain: None,
            search: Vec::new(),
            sort_list: Vec::new(),
            ndots: DEFAULT_NDOTS,
            timeout: DEFAULT_TIMEOUT_SECS,
            attempts: DEFAULT_ATTEMPTS,
            rotate: false,
            use_vc: false,
            trust_ad: false,
            no_aaaa: false,
            edns0: false,
            no_tld_query: None,
            no_reload: None,
        }
    }
}

impl ResolverConfig {
    /// Create a new empty configuration (no nameservers).
    pub fn empty() -> Self {
        Self {
            nameservers: Vec::new(),
            nameserver_scopes: Vec::new(),
            domain: None,
            search: Vec::new(),
            sort_list: Vec::new(),
            ndots: DEFAULT_NDOTS,
            timeout: DEFAULT_TIMEOUT_SECS,
            attempts: DEFAULT_ATTEMPTS,
            rotate: false,
            use_vc: false,
            trust_ad: false,
            no_aaaa: false,
            edns0: false,
            no_tld_query: None,
            no_reload: None,
        }
    }

    /// Parse configuration from /etc/resolv.conf content.
    pub fn parse(content: &[u8]) -> Self {
        Self::parse_with_interfaces(content, |_| 0)
    }

    /// Parse with the ABI's interface-name lookup. Without a lookup, numeric
    /// scope IDs still work and unknown interface names retain scope zero.
    pub fn parse_with_interfaces(
        content: &[u8],
        interface_index: impl FnMut(&[u8]) -> u32,
    ) -> Self {
        let mut config = Self::empty();
        config.apply_file_with_interfaces(content, interface_index);
        config
    }

    /// Read the configuration file after seeding any caller-owned resolver
    /// options. Later file directives and environment overrides win in order.
    pub fn apply_file_with_interfaces(
        &mut self,
        content: &[u8],
        mut interface_index: impl FnMut(&[u8]) -> u32,
    ) {
        for line in content.split(|&b| b == b'\n') {
            self.parse_line(line, &mut interface_index);
        }

        if self.nameservers.is_empty() {
            self.nameservers.push(IpAddr::V4(Ipv4Addr::LOCALHOST));
        }
        if self.search.is_empty()
            && let Some(ref domain) = self.domain
        {
            self.search.push(domain.clone());
        }
    }

    /// Apply a caller-supplied snapshot of the standard resolver environment.
    ///
    /// `LOCALDOMAIN` replaces the file's search list, including when explicitly
    /// empty. `RES_OPTIONS` amends the file's options, with later values taking
    /// precedence. Keeping the environment read at the ABI boundary lets both
    /// address lookups and caller-owned `res_state` use the same parser.
    pub fn apply_overrides(&mut self, localdomain: Option<&[u8]>, options: Option<&[u8]>) {
        if let Some(domain) = localdomain {
            let mut domains = domain.split(u8::is_ascii_whitespace);
            // GNU retains an initial empty component as a root suffix: a
            // leading space tries the bare name before later search domains.
            // Interior/trailing whitespace does not add more root suffixes.
            self.search = domains
                .next()
                .into_iter()
                .chain(domains.filter(|part| !part.is_empty()))
                .filter_map(|part| core::str::from_utf8(part).ok().map(str::to_owned))
                .collect();
            self.domain = self.search.first().cloned();
        }
        if let Some(options) = options {
            for option in options
                .split(u8::is_ascii_whitespace)
                .filter(|part| !part.is_empty())
            {
                self.parse_option(option);
            }
        }
    }

    /// Parse a single line from resolv.conf.
    fn parse_line(&mut self, line: &[u8], interface_index: &mut impl FnMut(&[u8]) -> u32) {
        // Skip empty lines and comments
        let line = trim_whitespace(line);
        if line.is_empty() || line.starts_with(b"#") || line.starts_with(b";") {
            return;
        }

        // Split on whitespace
        let mut parts = line
            .split(|&b| b == b' ' || b == b'\t')
            .filter(|p| !p.is_empty());

        let keyword = match parts.next() {
            Some(k) => k,
            None => return,
        };

        match keyword {
            b"nameserver" => {
                if self.nameservers.len() < MAX_NAMESERVERS
                    && let Some(addr) = parts.next()
                    && let Some((ip, scope)) = parse_nameserver(addr, interface_index)
                {
                    if let IpAddr::V6(v6) = ip
                        && scope != 0
                    {
                        self.nameserver_scopes
                            .push((self.nameservers.len(), v6, scope));
                    }
                    self.nameservers.push(ip);
                }
            }
            b"domain" => {
                if let Some(name) = parts.next()
                    && let Ok(s) = core::str::from_utf8(name)
                {
                    self.domain = Some(s.to_string());
                    self.search.clear();
                }
            }
            b"search" => {
                // MAXDNSRCH limits the old public res_state array, not the
                // modern resolver's internal search list. A host glibc
                // res_nsearch probe reaches an eighth suffix even though
                // res_state.dnsrch exposes only the first six. Keep all
                // configured candidates, in order, with input-linear storage.
                let search: Vec<String> = parts
                    .filter_map(|name| core::str::from_utf8(name).ok().map(str::to_owned))
                    .collect();
                // A bare/whitespace-only directive is ignored by glibc; it
                // must not erase a preceding search list or revive a stale
                // domain directive through the final defaulting step.
                if !search.is_empty() {
                    self.search = search;
                }
            }
            b"sortlist" => {
                // A semicolon ends this directive even inside a token.
                // A hash in the list is an invalid address; later tokens
                // on the same line remain eligible. Both match GNU res_init.
                let items = line[keyword.len()..]
                    .split(|&b| b == b';')
                    .next()
                    .unwrap_or_default();
                self.sort_list.extend(
                    items
                        .split(u8::is_ascii_whitespace)
                        .filter_map(SortRule::parse),
                );
            }
            b"options" => {
                for opt in parts {
                    self.parse_option(opt);
                }
            }
            _ => {
                // Unknown directive, ignore
            }
        }
    }

    /// Parse a single option from the options directive.
    fn parse_option(&mut self, opt: &[u8]) {
        if opt.starts_with(b"ndots:")
            && let Some(val) = opt.get(6..)
            && let Ok(n) = parse_u32(val)
        {
            self.ndots = n.min(15);
        } else if opt.starts_with(b"timeout:")
            && let Some(val) = opt.get(8..)
            && let Ok(n) = parse_u32(val)
        {
            self.timeout = n.clamp(1, 30);
        } else if opt.starts_with(b"attempts:")
            && let Some(val) = opt.get(9..)
            && let Ok(n) = parse_u32(val)
        {
            self.attempts = n.clamp(1, 5);
        } else {
            // GNU boolean options match a prefix, with one leading dash
            // clearing the corresponding flag. Process tokens in input order.
            let name = opt.strip_prefix(b"-").unwrap_or(opt);
            let enabled = name.len() == opt.len();
            if name.starts_with(b"rotate") {
                self.rotate = enabled;
            } else if name.starts_with(b"use-vc") {
                self.use_vc = enabled;
            } else if name.starts_with(b"trust-ad") {
                self.trust_ad = enabled;
            } else if name.starts_with(b"edns0") {
                self.edns0 = enabled;
            } else if name.starts_with(b"no-aaaa") {
                self.no_aaaa = enabled;
            } else if name.starts_with(b"no-tld-query") || name.starts_with(b"no_tld_query") {
                self.no_tld_query = Some(enabled);
            } else if name.starts_with(b"no-reload") {
                self.no_reload = Some(enabled);
            }
        }
        // Other options are silently ignored
    }

    /// Address passed to the transport, including an IPv6 nameserver's interface.
    pub fn nameserver_endpoint(&self, index: usize) -> SocketAddr {
        let ip = self.nameservers[index];
        if let IpAddr::V6(v6) = ip
            && let Some(&(_, _, scope)) = self
                .nameserver_scopes
                .iter()
                .find(|&&(i, addr, _)| i == index && addr == v6)
        {
            return SocketAddr::V6(SocketAddrV6::new(v6, DNS_PORT, 0, scope));
        }
        SocketAddr::new(ip, DNS_PORT)
    }

    /// Get the total timeout for a single query (per nameserver).
    pub fn query_timeout(&self) -> core::time::Duration {
        core::time::Duration::from_secs(self.timeout as u64)
    }

    /// Get the total budget for resolving a name (all retries).
    pub fn total_budget(&self) -> core::time::Duration {
        let per_attempt = self.timeout as u64 * self.nameservers.len() as u64;
        core::time::Duration::from_secs(per_attempt * self.attempts as u64)
    }

    /// Check if a hostname should be tried as absolute first.
    ///
    /// Returns true if the name has >= ndots dots.
    pub fn should_try_absolute_first(&self, name: &str) -> bool {
        if self.ndots == 0 {
            return true;
        }

        let mut dots = 0u32;
        for byte in name.bytes() {
            if byte == b'.' {
                dots += 1;
                if dots >= self.ndots {
                    return true;
                }
            }
        }
        false
    }
}

// ---------------------------------------------------------------------------
// Helper Functions
// ---------------------------------------------------------------------------

/// Parse an IP address from bytes.
fn parse_nameserver(
    bytes: &[u8],
    interface_index: &mut impl FnMut(&[u8]) -> u32,
) -> Option<(IpAddr, u32)> {
    let Some(separator) = bytes.iter().position(|&byte| byte == b'%') else {
        return Some((core::str::from_utf8(bytes).ok()?.parse().ok()?, 0));
    };
    let ip: Ipv6Addr = core::str::from_utf8(&bytes[..separator])
        .ok()?
        .parse()
        .ok()?;
    let zone = &bytes[separator + 1..];
    let octets = ip.octets();
    let local =
        ip.is_unicast_link_local() || (ip.is_multicast() && matches!(octets[1] & 15, 1 | 2));
    let interface = if local && !zone.is_empty() {
        interface_index(zone)
    } else {
        0
    };
    let scope = if interface != 0 {
        interface
    } else if zone.iter().all(u8::is_ascii_digit) {
        parse_u32(zone).unwrap_or(0)
    } else {
        // res_ninit retains valid IPv6 literals with an unrecognized zone.
        0
    };
    Some((IpAddr::V6(ip), scope))
}

/// Parse a u32 from bytes.
fn parse_u32(bytes: &[u8]) -> Result<u32, ()> {
    let s = core::str::from_utf8(bytes).map_err(|_| ())?;
    s.parse().map_err(|_| ())
}

/// Trim leading and trailing ASCII whitespace.
fn trim_whitespace(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|&b| !b.is_ascii_whitespace())
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|&b| !b.is_ascii_whitespace())
        .map(|i| i + 1)
        .unwrap_or(0);
    if start >= end {
        &[]
    } else {
        &bytes[start..end]
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sortlist_parses_networks_and_stably_ranks_dns_addresses() {
        let config = ResolverConfig::parse(
            b"sortlist bad 10.2.0.0/255.255.0.0 10.0.0.0\nsortlist 172.16.0.0 # 192.0.2.0; 127.0.0.0\n",
        );
        assert_eq!(
            config
                .sort_list
                .iter()
                .map(|rule| rule.mask.octets())
                .collect::<Vec<_>>(),
            [
                [255, 255, 0, 0],
                [255, 0, 0, 0],
                [255, 255, 0, 0],
                [255, 255, 255, 0]
            ],
        );
        let mut addresses = [
            [203, 0, 113, 3],
            [10, 3, 1, 1],
            [10, 2, 1, 9],
            [203, 0, 113, 2],
            [10, 2, 1, 7],
            [192, 0, 2, 1],
        ]
        .map(Ipv4Addr::from);
        sort_ipv4_addresses(&mut addresses, &config.sort_list);
        assert_eq!(
            addresses.map(|a| a.octets()),
            [
                [10, 2, 1, 9],
                [10, 2, 1, 7],
                [10, 3, 1, 1],
                [192, 0, 2, 1],
                [203, 0, 113, 3],
                [203, 0, 113, 2],
            ]
        );
    }

    #[test]
    fn test_default_config() {
        let config = ResolverConfig::default();
        assert_eq!(config.nameservers.len(), 1);
        assert_eq!(config.nameservers[0].to_string(), "127.0.0.1");
        assert_eq!(config.ndots, 1);
        assert_eq!(config.timeout, 5);
        assert_eq!(config.attempts, 2);
        assert!(!config.no_aaaa);
        assert!(!config.edns0);
    }

    #[test]
    fn test_parse_empty() {
        let config = ResolverConfig::parse(b"");
        assert_eq!(config.nameservers.len(), 1);
        assert_eq!(config.nameservers[0].to_string(), "127.0.0.1");
    }

    #[test]
    fn environment_overrides_replace_search_and_amend_options() {
        let mut config = ResolverConfig::parse(
            b"nameserver 192.0.2.53\ndomain file.test\noptions ndots:1 timeout:9 attempts:4 rotate\n",
        );
        config.apply_overrides(
            Some(b"first.test\tsecond.test"),
            Some(b"ndots:3 timeout:2 attempts:1 use-vc trust-ad"),
        );
        assert_eq!(config.search, ["first.test", "second.test"]);
        assert_eq!(config.domain.as_deref(), Some("first.test"));
        assert_eq!((config.ndots, config.timeout, config.attempts), (3, 2, 1));
        assert!(config.rotate && config.use_vc && config.trust_ad);
        assert_eq!(
            config.nameservers,
            ["192.0.2.53".parse::<IpAddr>().unwrap()]
        );
    }

    #[test]
    fn absent_and_empty_environment_values_have_distinct_search_semantics() {
        let mut config = ResolverConfig::parse(b"domain file.test\noptions timeout:7\n");
        config.apply_overrides(None, None);
        assert_eq!(config.search, ["file.test"]);
        assert_eq!(config.domain.as_deref(), Some("file.test"));
        config.apply_overrides(Some(b""), Some(b""));
        assert_eq!(config.search, [""]);
        assert_eq!(config.domain.as_deref(), Some(""));
        assert_eq!(config.timeout, 7);
        config.apply_overrides(Some(b" \t "), None);
        assert_eq!(config.search, [""]);
    }

    #[test]
    fn environment_leading_whitespace_retains_one_root_search_suffix() {
        let mut config = ResolverConfig::parse(b"search file.test\n");
        config.apply_overrides(Some(b" \tfirst.test  second.test \t"), None);
        assert_eq!(config.search, ["", "first.test", "second.test"]);
        assert_eq!(config.domain.as_deref(), Some(""));
        config.apply_overrides(Some(b"first.test  second.test \t"), None);
        assert_eq!(config.search, ["first.test", "second.test"]);
    }

    #[test]
    fn environment_options_share_file_limits_and_ignore_invalid_values() {
        let mut config = ResolverConfig::parse(b"options ndots:2 timeout:7 attempts:3\n");
        config.apply_overrides(
            None,
            Some(b"ndots:bad timeout:-1 attempts:4294967296 unknown-option"),
        );
        assert_eq!((config.ndots, config.timeout, config.attempts), (2, 7, 3));
        config.apply_overrides(None, Some(b"ndots:99 timeout:99 attempts:99"));
        assert_eq!((config.ndots, config.timeout, config.attempts), (15, 30, 5));
        config.apply_overrides(None, Some(b"ndots:0 timeout:0 attempts:0"));
        assert_eq!((config.ndots, config.timeout, config.attempts), (0, 1, 1));
    }

    #[test]
    fn no_aaaa_file_and_environment_options_use_the_last_setting() {
        let mut config = ResolverConfig::parse(b"options no-aaaa\n");
        assert!(config.no_aaaa);
        config.apply_overrides(None, Some(b"-no-aaaa"));
        assert!(!config.no_aaaa);
        config.apply_overrides(None, Some(b"no-aaaa -no-aaaa no-aaaa"));
        assert!(config.no_aaaa);
        let config = ResolverConfig::parse(b"options no-aaaa\noptions -no-aaaa\n");
        assert!(!config.no_aaaa);

        // GNU resolver boolean options accept a matching prefix. Keep file
        // and RES_OPTIONS parsing aligned, including the negated spelling.
        let mut config = ResolverConfig::parse(b"options no-aaaa=true\n");
        assert!(config.no_aaaa);
        config.apply_overrides(None, Some(b"-no-aaaa-extra"));
        assert!(!config.no_aaaa);
    }

    #[test]
    fn search_and_reload_options_distinguish_absent_set_and_cleared() {
        let mut config = ResolverConfig::parse(b"options timeout:3\n");
        assert_eq!((config.no_tld_query, config.no_reload), (None, None));
        config.apply_overrides(None, Some(b"no_tld_query no-reload"));
        assert_eq!(config.no_tld_query, Some(true));
        assert_eq!(config.no_reload, Some(true));
        config.apply_overrides(None, Some(b"-no-tld-query -no-reload"));
        assert_eq!(config.no_tld_query, Some(false));
        assert_eq!(config.no_reload, Some(false));
    }

    #[test]
    fn edns0_file_and_environment_options_do_not_enable_ad_trust() {
        let mut config = ResolverConfig::parse(b"options edns0\n");
        assert!(config.edns0);
        assert!(!config.trust_ad);
        assert!(!config.use_vc);
        config.apply_overrides(None, Some(b"no-edns0"));
        assert!(config.edns0, "GNU does not recognize no-edns0");

        let mut config = ResolverConfig::parse(b"options no-edns0\n");
        assert!(!config.edns0);
        config.apply_overrides(None, Some(b"edns0=1"));
        assert!(config.edns0, "GNU boolean options accept a matching prefix");
        assert!(!config.trust_ad);
        config.apply_overrides(None, Some(b"trust-ad"));
        assert!(config.edns0 && config.trust_ad);
    }

    #[test]
    fn environment_search_retains_domains_beyond_the_public_state_slots() {
        let domains: Vec<String> = (0..12).map(|index| format!("d{index}.test")).collect();
        let mut config = ResolverConfig::parse(b"");
        config.apply_overrides(Some(domains.join(" ").as_bytes()), None);
        assert_eq!(config.search, domains);
        assert_eq!(config.nameservers, ["127.0.0.1".parse::<IpAddr>().unwrap()]);
    }

    #[test]
    fn test_parse_single_nameserver() {
        let config = ResolverConfig::parse(b"nameserver 8.8.8.8\n");
        assert_eq!(config.nameservers.len(), 1);
        assert_eq!(config.nameservers[0].to_string(), "8.8.8.8");
    }

    #[test]
    fn test_parse_multiple_nameservers() {
        let content = b"nameserver 8.8.8.8\nnameserver 8.8.4.4\nnameserver 1.1.1.1\n";
        let config = ResolverConfig::parse(content);
        assert_eq!(config.nameservers.len(), 3);
        assert_eq!(config.nameservers[0].to_string(), "8.8.8.8");
        assert_eq!(config.nameservers[1].to_string(), "8.8.4.4");
        assert_eq!(config.nameservers[2].to_string(), "1.1.1.1");
    }

    #[test]
    fn test_parse_max_nameservers() {
        let content =
            b"nameserver 1.1.1.1\nnameserver 2.2.2.2\nnameserver 3.3.3.3\nnameserver 4.4.4.4\n";
        let config = ResolverConfig::parse(content);
        // Should only take first 3
        assert_eq!(config.nameservers.len(), 3);
    }

    #[test]
    fn test_parse_ipv6_nameserver() {
        let config = ResolverConfig::parse(b"nameserver 2001:4860:4860::8888\n");
        assert_eq!(config.nameservers.len(), 1);
        assert!(config.nameservers[0].is_ipv6());
    }

    #[test]
    fn test_parse_domain() {
        let config = ResolverConfig::parse(b"domain example.com\n");
        assert_eq!(config.domain, Some("example.com".to_string()));
        // Domain should be added to search if search is empty
        assert_eq!(config.search, vec!["example.com".to_string()]);
    }

    #[test]
    fn test_parse_search() {
        let config = ResolverConfig::parse(b"search local.domain example.com\n");
        assert_eq!(config.search.len(), 2);
        assert_eq!(config.search[0], "local.domain");
        assert_eq!(config.search[1], "example.com");
    }

    #[test]
    fn test_domain_after_search_replaces_effective_search_list() {
        let config =
            ResolverConfig::parse(b"search stale.example old.example\ndomain corp.example\n");
        assert_eq!(config.domain, Some("corp.example".to_string()));
        assert_eq!(config.search, vec!["corp.example".to_string()]);
    }

    #[test]
    fn test_search_retains_long_lists_without_legacy_count_or_byte_caps() {
        let domains: Vec<String> = (0..64).map(|i| format!("d{i}.example")).collect();
        let content = format!("search {}\n", domains.join(" "));
        assert!(content.len() > 256);
        let config = ResolverConfig::parse(content.as_bytes());
        assert_eq!(config.search, domains);
        assert_eq!(config.search[7], "d7.example");
        assert_eq!(config.search[63], "d63.example");
    }

    #[test]
    fn test_empty_search_preserves_previous_effective_configuration() {
        for empty in ["search\n", "search \t\r\n"] {
            let content =
                format!("domain stale.example\nsearch current.example other.example\n{empty}");
            let config = ResolverConfig::parse(content.as_bytes());
            assert_eq!(config.search, vec!["current.example", "other.example"]);

            let content = format!("domain corp.example\n{empty}");
            let config = ResolverConfig::parse(content.as_bytes());
            assert_eq!(config.search, vec!["corp.example"]);
        }
    }

    #[test]
    fn test_last_nonempty_search_replaces_rather_than_appends() {
        let config = ResolverConfig::parse(
            b"search one two three four five six seven eight\nsearch new.example last.example\nsearch\n",
        );
        assert_eq!(config.search, vec!["new.example", "last.example"]);
    }

    #[test]
    fn test_inline_comment_markers_retain_glibc_token_semantics() {
        // Unlike full-line comments, these tokens are not stripped by
        // glibc's resolv.conf parser. Do not apply a shell-comment lexer.
        let config = ResolverConfig::parse(
            b"search one.example # two.example ; three.example\noptions timeout:2 # timeout:30 trust-ad\n",
        );
        assert_eq!(
            config.search,
            vec!["one.example", "#", "two.example", ";", "three.example"]
        );
        assert_eq!(config.timeout, 30);
        assert!(config.trust_ad);
    }

    #[test]
    fn test_parse_options_ndots() {
        let config = ResolverConfig::parse(b"options ndots:3\n");
        assert_eq!(config.ndots, 3);
    }

    #[test]
    fn test_parse_options_timeout() {
        let config = ResolverConfig::parse(b"options timeout:10\n");
        assert_eq!(config.timeout, 10);
    }

    #[test]
    fn test_parse_options_attempts() {
        let config = ResolverConfig::parse(b"options attempts:3\n");
        assert_eq!(config.attempts, 3);
    }

    #[test]
    fn test_parse_options_rotate() {
        let config = ResolverConfig::parse(b"options rotate\n");
        assert!(config.rotate);
    }

    #[test]
    fn test_parse_options_multiple() {
        let config = ResolverConfig::parse(b"options ndots:2 timeout:3 rotate\n");
        assert_eq!(config.ndots, 2);
        assert_eq!(config.timeout, 3);
        assert!(config.rotate);
    }

    #[test]
    fn test_parse_comments() {
        let content = b"# This is a comment\nnameserver 1.2.3.4\n; Another comment\n";
        let config = ResolverConfig::parse(content);
        assert_eq!(config.nameservers.len(), 1);
        assert_eq!(config.nameservers[0].to_string(), "1.2.3.4");
    }

    #[test]
    fn test_parse_full_file() {
        let content = b"\
# /etc/resolv.conf
nameserver 8.8.8.8
nameserver 8.8.4.4
domain corp.example.com
search corp.example.com example.com
options ndots:2 timeout:3 attempts:2 rotate
";
        let config = ResolverConfig::parse(content);
        assert_eq!(config.nameservers.len(), 2);
        assert_eq!(config.domain, Some("corp.example.com".to_string()));
        assert_eq!(config.search.len(), 2);
        assert_eq!(config.ndots, 2);
        assert_eq!(config.timeout, 3);
        assert!(config.rotate);
    }

    #[test]
    fn test_parse_line_byte_field_scanner_spacing_and_caps() {
        let config = ResolverConfig::parse(
            b"\t nameserver\t8.8.8.8 \noptions\tndots:2   timeout:3\tattempts:4\trotate  use-vc\n",
        );
        assert_eq!(config.nameservers.len(), 1);
        assert_eq!(config.nameservers[0].to_string(), "8.8.8.8");
        assert_eq!(config.ndots, 2);
        assert_eq!(config.timeout, 3);
        assert_eq!(config.attempts, 4);
        assert!(config.rotate);
        assert!(config.use_vc);

        let config = ResolverConfig::parse(b"search one two three four five six seven eight\n");
        assert_eq!(
            config.search,
            vec![
                "one", "two", "three", "four", "five", "six", "seven", "eight"
            ]
        );

        let config =
            ResolverConfig::parse(b"search stale.example old.example\ndomain\tcorp.example\n");
        assert_eq!(config.domain, Some("corp.example".to_string()));
        assert_eq!(config.search, vec!["corp.example".to_string()]);
    }

    #[test]
    fn test_should_try_absolute_first() {
        let config = ResolverConfig::parse(b"options ndots:2\n");

        // Single label (0 dots) - try search first
        assert!(!config.should_try_absolute_first("localhost"));

        // One dot - still try search first
        assert!(!config.should_try_absolute_first("host.local"));

        // Two dots - try absolute first
        assert!(config.should_try_absolute_first("host.example.com"));
    }

    #[test]
    fn test_should_try_absolute_first_early_exit_edges() {
        let config = ResolverConfig::parse(b"options ndots:0\n");
        assert!(config.should_try_absolute_first("localhost"));
        assert!(config.should_try_absolute_first(""));

        let config = ResolverConfig::parse(b"options ndots:2\n");
        assert!(config.should_try_absolute_first("api.service.prod.example.com"));
        assert!(!config.should_try_absolute_first("api.service"));
        assert!(!config.should_try_absolute_first("api-service-prod-example-com"));
    }

    #[test]
    fn test_query_timeout() {
        let config = ResolverConfig::parse(b"options timeout:7\n");
        assert_eq!(config.query_timeout(), core::time::Duration::from_secs(7));
    }

    #[test]
    fn test_total_budget() {
        let content = b"nameserver 1.1.1.1\nnameserver 2.2.2.2\noptions timeout:5 attempts:2\n";
        let config = ResolverConfig::parse(content);
        // 5 seconds * 2 nameservers * 2 attempts = 20 seconds
        assert_eq!(config.total_budget(), core::time::Duration::from_secs(20));
    }

    #[test]
    fn test_trim_whitespace() {
        assert_eq!(trim_whitespace(b"  hello  "), b"hello");
        assert_eq!(trim_whitespace(b"hello"), b"hello");
        assert_eq!(trim_whitespace(b"   "), &[] as &[u8]);
        assert_eq!(trim_whitespace(b""), &[] as &[u8]);
    }

    #[test]
    fn test_options_clamp() {
        // ndots clamped to 15
        let config = ResolverConfig::parse(b"options ndots:100\n");
        assert_eq!(config.ndots, 15);

        // timeout clamped to 1-30
        let config = ResolverConfig::parse(b"options timeout:0\n");
        assert_eq!(config.timeout, 1);
        let config = ResolverConfig::parse(b"options timeout:100\n");
        assert_eq!(config.timeout, 30);

        // attempts clamped to 1-5
        let config = ResolverConfig::parse(b"options attempts:0\n");
        assert_eq!(config.attempts, 1);
        let config = ResolverConfig::parse(b"options attempts:100\n");
        assert_eq!(config.attempts, 5);
    }

    #[test]
    fn test_options_numeric_byte_parser_edges() {
        let config = ResolverConfig::parse(b"options ndots:+4 timeout:+6 attempts:+3\n");
        assert_eq!(config.ndots, 4);
        assert_eq!(config.timeout, 6);
        assert_eq!(config.attempts, 3);

        let config = ResolverConfig::parse(b"options ndots:4x timeout:-2 attempts:+\n");
        assert_eq!(config.ndots, DEFAULT_NDOTS);
        assert_eq!(config.timeout, DEFAULT_TIMEOUT_SECS);
        assert_eq!(config.attempts, DEFAULT_ATTEMPTS);

        let config = ResolverConfig::parse(
            b"options ndots:4294967296 timeout:999999999999 attempts:999999999999\n",
        );
        assert_eq!(config.ndots, DEFAULT_NDOTS);
        assert_eq!(config.timeout, DEFAULT_TIMEOUT_SECS);
        assert_eq!(config.attempts, DEFAULT_ATTEMPTS);
    }

    // -----------------------------------------------------------------
    // resolver(5) conformance table (bd-x7jd)
    // -----------------------------------------------------------------
    //
    // Spec source: resolver(5) man page — "The resolver configuration
    // file contains information that is read by the resolver routines
    // the first time they are invoked by a process."
    //
    // Each case exercises one documented directive or limit and cites
    // the relevant clause of resolver(5) (or the MAXNS/MAXDNSRCH
    // constants in <resolv.h>) so reviewers can audit conformance.

    enum ResolvConfAssertion {
        Nameservers(&'static [&'static str]),
        NdotsEquals(u32),
        TimeoutEquals(u32),
        AttemptsEquals(u32),
        SearchEquals(&'static [&'static str]),
        DomainEquals(Option<&'static str>),
    }

    struct ResolvConfCase {
        id: &'static str,
        spec_ref: &'static str,
        input: &'static [u8],
        assertion: ResolvConfAssertion,
    }

    const RESOLV_CONF_CONFORMANCE_TABLE: &[ResolvConfCase] = &[
        // ---- nameserver directive ----
        ResolvConfCase {
            id: "RESOLV-CONF-NS-001",
            spec_ref: "resolver(5) ¶nameserver — single IPv4",
            input: b"nameserver 8.8.8.8\n",
            assertion: ResolvConfAssertion::Nameservers(&["8.8.8.8"]),
        },
        ResolvConfCase {
            id: "RESOLV-CONF-NS-002",
            spec_ref: "resolver(5) ¶nameserver — IPv6 address",
            input: b"nameserver 2001:4860:4860::8888\n",
            assertion: ResolvConfAssertion::Nameservers(&["2001:4860:4860::8888"]),
        },
        ResolvConfCase {
            id: "RESOLV-CONF-NS-003",
            // <resolv.h> MAXNS == 3; excess nameservers are silently dropped.
            spec_ref: "resolver(5) + <resolv.h> MAXNS=3 cap on nameservers",
            input:
                b"nameserver 1.1.1.1\nnameserver 2.2.2.2\nnameserver 3.3.3.3\nnameserver 4.4.4.4\n",
            assertion: ResolvConfAssertion::Nameservers(&["1.1.1.1", "2.2.2.2", "3.3.3.3"]),
        },
        // ---- options directive clamps ----
        ResolvConfCase {
            id: "RESOLV-CONF-OPT-001",
            spec_ref: "resolver(5) ¶options ndots:n — default 1",
            input: b"options ndots:3\n",
            assertion: ResolvConfAssertion::NdotsEquals(3),
        },
        ResolvConfCase {
            id: "RESOLV-CONF-OPT-002",
            // glibc clamps ndots at 15; higher values are pinned down.
            spec_ref: "resolver(5) ¶options ndots — glibc hard cap at 15",
            input: b"options ndots:100\n",
            assertion: ResolvConfAssertion::NdotsEquals(15),
        },
        ResolvConfCase {
            id: "RESOLV-CONF-OPT-003",
            // glibc clamps timeout to [1, 30] seconds.
            spec_ref: "resolver(5) ¶options timeout:n — min 1s per glibc",
            input: b"options timeout:0\n",
            assertion: ResolvConfAssertion::TimeoutEquals(1),
        },
        ResolvConfCase {
            id: "RESOLV-CONF-OPT-004",
            spec_ref: "resolver(5) ¶options timeout:n — max 30s per glibc",
            input: b"options timeout:100\n",
            assertion: ResolvConfAssertion::TimeoutEquals(30),
        },
        ResolvConfCase {
            id: "RESOLV-CONF-OPT-005",
            spec_ref: "resolver(5) ¶options attempts:n — min 1 per glibc",
            input: b"options attempts:0\n",
            assertion: ResolvConfAssertion::AttemptsEquals(1),
        },
        ResolvConfCase {
            id: "RESOLV-CONF-OPT-006",
            spec_ref: "resolver(5) ¶options attempts:n — max 5 per glibc",
            input: b"options attempts:100\n",
            assertion: ResolvConfAssertion::AttemptsEquals(5),
        },
        // ---- search + domain directives ----
        ResolvConfCase {
            id: "RESOLV-CONF-SEARCH-001",
            spec_ref: "resolver(5) ¶search — space-separated domain list",
            input: b"search example.com local.domain\n",
            assertion: ResolvConfAssertion::SearchEquals(&["example.com", "local.domain"]),
        },
        ResolvConfCase {
            id: "RESOLV-CONF-DOMAIN-001",
            spec_ref: "resolver(5) ¶domain — single local domain name",
            input: b"domain example.com\n",
            assertion: ResolvConfAssertion::DomainEquals(Some("example.com")),
        },
        ResolvConfCase {
            id: "RESOLV-CONF-DOMAIN-002",
            spec_ref: "resolver(5) ¶domain/search — later domain overrides prior search",
            input: b"search stale.example old.example\ndomain corp.example\n",
            assertion: ResolvConfAssertion::SearchEquals(&["corp.example"]),
        },
        // ---- comments and blank lines ----
        ResolvConfCase {
            id: "RESOLV-CONF-COMMENT-001",
            // resolver(5): "Lines that contain a semicolon (;) or hash
            //  character (#) in the first column are treated as comments."
            spec_ref: "resolver(5) ¶Description — '#' and ';' start comments",
            input: b"# nameserver 9.9.9.9\n; nameserver 4.4.4.4\nnameserver 1.1.1.1\n",
            assertion: ResolvConfAssertion::Nameservers(&["1.1.1.1"]),
        },
    ];

    // -----------------------------------------------------------------
    // Smoke-fuzz proptests for ResolverConfig::parse (bd-s170, Archetype 1)
    // -----------------------------------------------------------------
    //
    // ResolverConfig::parse is a full /etc/resolv.conf parser invoked
    // during libc init. A panic on malformed input would crash every
    // process that touches the resolver — this is the highest-value
    // fuzz target in the resolver module.
    //
    // Oracle:
    //   • Parser never panics on arbitrary bytes.
    //   • Returned config respects documented clamps regardless of input:
    //       - nameservers.len() ≤ MAX_NAMESERVERS
    //       - search storage is bounded by input size, not legacy ABI slots
    //       - ndots ≤ 15
    //       - timeout ∈ [1, 30]
    //       - attempts ∈ [1, 5]
    mod smoke_fuzz {
        use super::super::*;
        use proptest::prelude::*;
        use proptest::test_runner::Config as ProptestConfig;

        fn fuzz_proptest_config(default_cases: u32) -> ProptestConfig {
            let cases = std::env::var("FRANKENLIBC_PROPTEST_CASES")
                .ok()
                .and_then(|v| v.parse::<u32>().ok())
                .filter(|&v| v > 0)
                .unwrap_or(default_cases);
            ProptestConfig {
                cases,
                failure_persistence: None,
                ..ProptestConfig::default()
            }
        }

        proptest! {
            #![proptest_config(fuzz_proptest_config(512))]

            #[test]
            fn fuzz_resolv_parse_never_panics(
                bytes in proptest::collection::vec(any::<u8>(), 0..4096),
            ) {
                let _ = ResolverConfig::parse(&bytes);
            }

            /// Clamps must hold no matter what the input says. A
            /// regression that forgot to clamp (e.g., propagated
            /// `options ndots:999` directly) would be caught here.
            #[test]
            fn fuzz_resolv_parse_clamps_hold_for_arbitrary_bytes(
                bytes in proptest::collection::vec(any::<u8>(), 0..4096),
            ) {
                let config = ResolverConfig::parse(&bytes);
                prop_assert!(config.nameservers.len() <= MAX_NAMESERVERS);
                prop_assert!(config.search.iter().map(|name| name.len()).sum::<usize>() <= bytes.len());
                prop_assert!(config.ndots <= 15);
                prop_assert!(config.timeout >= 1 && config.timeout <= 30);
                prop_assert!(config.attempts >= 1 && config.attempts <= 5);
            }

            #[test]
            fn fuzz_search_keeps_every_configured_candidate_in_order(
                domains in proptest::collection::vec("[a-z]{1,16}\\.example", 1..65),
            ) {
                let content = format!("domain stale.example\nsearch {}\nsearch\n", domains.join(" "));
                let config = ResolverConfig::parse(content.as_bytes());
                prop_assert_eq!(config.search, domains);
            }

            /// Biased strategy: directives spliced together with random
            /// whitespace, newlines, and comments. This reaches the
            /// actual directive handlers rather than the early-reject
            /// "line doesn't start with a known keyword" path.
            #[test]
            fn fuzz_resolv_parse_directive_salad_never_panics(
                directives in proptest::collection::vec(
                    prop_oneof![
                        Just(&b"nameserver 1.2.3.4\n"[..]),
                        Just(&b"nameserver ::1\n"[..]),
                        Just(&b"options ndots:4\n"[..]),
                        Just(&b"options timeout:2\n"[..]),
                        Just(&b"options attempts:3\n"[..]),
                        Just(&b"options rotate\n"[..]),
                        Just(&b"options use-vc\n"[..]),
                        Just(&b"search example.com\n"[..]),
                        Just(&b"domain local\n"[..]),
                        Just(&b"# comment\n"[..]),
                        Just(&b"; comment\n"[..]),
                        Just(&b"\n"[..]),
                        Just(&b"options ndots:999\n"[..]),
                        Just(&b"options timeout:0\n"[..]),
                        Just(&b"options attempts:99\n"[..]),
                        Just(&b"nameserver 999.999.999.999\n"[..]),
                        Just(&b"garbage line with many words\n"[..]),
                    ],
                    0..32,
                ),
            ) {
                let bytes: Vec<u8> = directives.into_iter().flatten().copied().collect();
                let config = ResolverConfig::parse(&bytes);
                prop_assert!(config.nameservers.len() <= MAX_NAMESERVERS);
                prop_assert!(config.ndots <= 15);
                prop_assert!(config.timeout >= 1 && config.timeout <= 30);
                prop_assert!(config.attempts >= 1 && config.attempts <= 5);
            }
        }
    }

    #[test]
    fn resolv_conf_conformance_table() {
        let mut fails = Vec::new();
        for case in RESOLV_CONF_CONFORMANCE_TABLE {
            let config = ResolverConfig::parse(case.input);
            let pass = match &case.assertion {
                ResolvConfAssertion::Nameservers(expected) => {
                    config.nameservers.len() == expected.len()
                        && config
                            .nameservers
                            .iter()
                            .zip(expected.iter())
                            .all(|(got, want)| got.to_string() == *want)
                }
                ResolvConfAssertion::NdotsEquals(want) => config.ndots == *want,
                ResolvConfAssertion::TimeoutEquals(want) => config.timeout == *want,
                ResolvConfAssertion::AttemptsEquals(want) => config.attempts == *want,
                ResolvConfAssertion::SearchEquals(expected) => {
                    config.search.len() == expected.len()
                        && config
                            .search
                            .iter()
                            .zip(expected.iter())
                            .all(|(got, want)| got == *want)
                }
                ResolvConfAssertion::DomainEquals(want) => config.domain.as_deref() == *want,
            };
            if !pass {
                fails.push(format!(
                    "{} [{}]: expected {} — got config.nameservers={:?} ndots={} timeout={} attempts={} search={:?} domain={:?}",
                    case.id,
                    case.spec_ref,
                    match &case.assertion {
                        ResolvConfAssertion::Nameservers(e) => format!("nameservers={e:?}"),
                        ResolvConfAssertion::NdotsEquals(n) => format!("ndots={n}"),
                        ResolvConfAssertion::TimeoutEquals(t) => format!("timeout={t}"),
                        ResolvConfAssertion::AttemptsEquals(a) => format!("attempts={a}"),
                        ResolvConfAssertion::SearchEquals(s) => format!("search={s:?}"),
                        ResolvConfAssertion::DomainEquals(d) => format!("domain={d:?}"),
                    },
                    config.nameservers,
                    config.ndots,
                    config.timeout,
                    config.attempts,
                    config.search,
                    config.domain,
                ));
            }
        }
        assert!(
            fails.is_empty(),
            "resolver(5) conformance failures:\n  {}",
            fails.join("\n  ")
        );
    }
}
