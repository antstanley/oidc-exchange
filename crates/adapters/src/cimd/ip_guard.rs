//! DNS-pinned SSRF guard for CIMD fetches: the closed IP blocklist
//! ([`is_blocked_ip`]), the pluggable [`DnsLookup`] seam, and
//! [`SsrfSafeDnsResolver`], the `reqwest::dns::Resolve` hook that validates
//! every resolved address before `hyper` opens a connection.
//!
//! The resolver looks a hostname up exactly once, fails closed with a typed
//! [`SsrfBlockedError`] if **any** returned address is blocked, and hands the
//! validated `SocketAddr`s straight to `hyper`, which connects to them while
//! keeping the original hostname for TLS SNI and certificate verification.
//! No second lookup happens, so there is no DNS-rebinding window between the
//! check and the connect.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use async_trait::async_trait;

// ---------------------------------------------------------------------------
// Closed IP blocklist
// ---------------------------------------------------------------------------

/// IPv4 ranges never fetched, as `(network, prefix length)`.
const BLOCKED_V4: &[(Ipv4Addr, u8)] = &[
    (Ipv4Addr::new(0, 0, 0, 0), 8),       // unspecified / "this network"
    (Ipv4Addr::new(10, 0, 0, 0), 8),      // RFC 1918
    (Ipv4Addr::new(100, 64, 0, 0), 10),   // RFC 6598 CGNAT
    (Ipv4Addr::new(127, 0, 0, 0), 8),     // loopback
    (Ipv4Addr::new(169, 254, 0, 0), 16),  // link-local / cloud metadata
    (Ipv4Addr::new(172, 16, 0, 0), 12),   // RFC 1918
    (Ipv4Addr::new(192, 0, 0, 0), 24),    // IETF protocol assignments
    (Ipv4Addr::new(192, 0, 2, 0), 24),    // TEST-NET-1
    (Ipv4Addr::new(192, 88, 99, 0), 24),  // deprecated 6to4 relay anycast
    (Ipv4Addr::new(192, 168, 0, 0), 16),  // RFC 1918
    (Ipv4Addr::new(198, 18, 0, 0), 15),   // benchmarking
    (Ipv4Addr::new(198, 51, 100, 0), 24), // TEST-NET-2
    (Ipv4Addr::new(203, 0, 113, 0), 24),  // TEST-NET-3
    (Ipv4Addr::new(224, 0, 0, 0), 4),     // multicast
    (Ipv4Addr::new(240, 0, 0, 0), 4),     // reserved + 255.255.255.255 broadcast
];

/// Ranges blocked *inside* global unicast `2000::/3`, as `(network, prefix
/// length)`. Everything outside `2000::/3` is blocked by default.
const BLOCKED_V6_GLOBAL: &[(Ipv6Addr, u8)] = &[
    (Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 23), // IETF protocol assignments (Teredo, benchmarking, ORCHID)
    (Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0), 32), // documentation
    (Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16), // 6to4
    (Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0), 20), // documentation
];

/// Well-known NAT64 prefix `64:ff9b::/96`: the low 32 bits are an IPv4
/// address, judged by the IPv4 blocklist.
const NAT64_WELL_KNOWN: Ipv6Addr = Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0);

fn v4_in(ip: Ipv4Addr, network: Ipv4Addr, prefix: u8) -> bool {
    let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
    u32::from(ip) & mask == u32::from(network) & mask
}

fn v6_in(ip: Ipv6Addr, network: Ipv6Addr, prefix: u8) -> bool {
    let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
    u128::from(ip) & mask == u128::from(network) & mask
}

/// Whether an IPv4 address is in the closed IPv4 blocklist.
pub fn is_blocked_ipv4(ip: Ipv4Addr) -> bool {
    BLOCKED_V4
        .iter()
        .any(|(network, prefix)| v4_in(ip, *network, *prefix))
}

/// Whether an IPv6 address is blocked: fail-closed outside `2000::/3`,
/// except IPv4-mapped `::ffff:0:0/96` and NAT64 `64:ff9b::/96`, which are
/// unwrapped and judged by the IPv4 blocklist; inside `2000::/3`,
/// `2001::/23`, `2001:db8::/32`, `2002::/16`, and `3fff::/20` are blocked.
pub fn is_blocked_ipv6(ip: Ipv6Addr) -> bool {
    // `to_ipv4_mapped` only: the deprecated IPv4-compatible `::/96` form is
    // deliberately *not* unwrapped (it falls to the fail-closed default).
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_blocked_ipv4(v4);
    }
    if v6_in(ip, NAT64_WELL_KNOWN, 96) {
        let low = u32::try_from(u128::from(ip) & u128::from(u32::MAX)).unwrap_or(0);
        return is_blocked_ipv4(Ipv4Addr::from(low));
    }
    let global_unicast = v6_in(ip, Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0), 3);
    if !global_unicast {
        return true;
    }
    BLOCKED_V6_GLOBAL
        .iter()
        .any(|(network, prefix)| v6_in(ip, *network, *prefix))
}

/// The closed CIMD IP blocklist (`02-ports-and-adapters.md` → CIMD HTTP
/// boundary). Cannot be overridden by `allowed_hosts`.
pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_ipv4(v4),
        IpAddr::V6(v6) => is_blocked_ipv6(v6),
    }
}

// ---------------------------------------------------------------------------
// DNS seam
// ---------------------------------------------------------------------------

/// Hostname → addresses. The production implementation is
/// [`TokioDnsLookup`]; tests substitute deterministic answers so blocklist,
/// rebinding, and failure paths run without live DNS.
#[async_trait]
pub trait DnsLookup: Send + Sync {
    async fn lookup(&self, host: &str) -> std::io::Result<Vec<IpAddr>>;
}

/// [`DnsLookup`] over the OS resolver (`tokio::net::lookup_host`).
#[derive(Debug, Clone, Copy, Default)]
pub struct TokioDnsLookup;

#[async_trait]
impl DnsLookup for TokioDnsLookup {
    async fn lookup(&self, host: &str) -> std::io::Result<Vec<IpAddr>> {
        let addrs = tokio::net::lookup_host((host, 0)).await?;
        Ok(addrs.map(|addr| addr.ip()).collect())
    }
}

/// The typed refusal [`SsrfSafeDnsResolver`] raises when a resolved address
/// is blocked. `reqwest` wraps it in its own connect error; the fetcher
/// classifies a failed send as `ssrf_blocked` by finding this type anywhere
/// in the `source()` chain. Its message never names the address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SsrfBlockedError;

impl std::fmt::Display for SsrfBlockedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a resolved address is in a blocked range")
    }
}

impl std::error::Error for SsrfBlockedError {}

/// A lookup that produced no addresses: an ordinary resolution failure
/// (`fetch_failed`), not an SSRF signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EmptyDnsAnswerError;

impl std::fmt::Display for EmptyDnsAnswerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DNS lookup returned no addresses")
    }
}

impl std::error::Error for EmptyDnsAnswerError {}

/// Whether `error` or anything in its `source()` chain is an
/// [`SsrfBlockedError`].
pub fn is_ssrf_blocked(error: &(dyn std::error::Error + 'static)) -> bool {
    let mut current = Some(error);
    while let Some(err) = current {
        if err.is::<SsrfBlockedError>() {
            return true;
        }
        current = err.source();
    }
    false
}

/// `reqwest::dns::Resolve` that looks a name up once through a
/// [`DnsLookup`], refuses the whole answer if any address is blocked, and
/// returns the validated addresses for `hyper` to connect to (port `0`, which
/// `reqwest` replaces with the URL's explicit or default port).
#[derive(Clone)]
pub struct SsrfSafeDnsResolver {
    lookup: Arc<dyn DnsLookup>,
    /// Test-only connect redirection: after the answer has been validated,
    /// every address is replaced by this loopback IP so a unit test can
    /// reach a local fixture. Never compiled into a release build.
    #[cfg(test)]
    pub(crate) test_connect_ip: Option<IpAddr>,
}

impl std::fmt::Debug for SsrfSafeDnsResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SsrfSafeDnsResolver")
            .finish_non_exhaustive()
    }
}

impl SsrfSafeDnsResolver {
    pub fn new(lookup: Arc<dyn DnsLookup>) -> Self {
        Self {
            lookup,
            #[cfg(test)]
            test_connect_ip: None,
        }
    }

    /// Resolve and validate `host` (the same check the `Resolve` hook runs).
    pub async fn resolve_checked(
        &self,
        host: &str,
    ) -> Result<Vec<SocketAddr>, Box<dyn std::error::Error + Send + Sync>> {
        let ips = self.lookup.lookup(host).await?;
        if ips.is_empty() {
            return Err(Box::new(EmptyDnsAnswerError));
        }
        if ips.iter().any(|ip| is_blocked_ip(*ip)) {
            tracing::debug!(
                host = %host,
                addresses = ?ips,
                "CIMD DNS answer contains a blocked address"
            );
            return Err(Box::new(SsrfBlockedError));
        }
        #[cfg(test)]
        let ips = match self.test_connect_ip {
            Some(connect_ip) => vec![connect_ip; ips.len()],
            None => ips,
        };
        Ok(ips.into_iter().map(|ip| SocketAddr::new(ip, 0)).collect())
    }
}

impl reqwest::dns::Resolve for SsrfSafeDnsResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let resolver = self.clone();
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs = resolver.resolve_checked(&host).await?;
            let addrs: reqwest::dns::Addrs = Box::new(addrs.into_iter());
            Ok(addrs)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("ip literal")
    }

    #[test]
    fn every_blocked_ipv4_range_is_blocked_at_both_ends() {
        for (low, high) in [
            ("0.0.0.0", "0.255.255.255"),
            ("10.0.0.0", "10.255.255.255"),
            ("100.64.0.0", "100.127.255.255"),
            ("127.0.0.0", "127.255.255.255"),
            ("169.254.0.0", "169.254.255.255"),
            ("172.16.0.0", "172.31.255.255"),
            ("192.0.0.0", "192.0.0.255"),
            ("192.0.2.0", "192.0.2.255"),
            ("192.88.99.0", "192.88.99.255"),
            ("192.168.0.0", "192.168.255.255"),
            ("198.18.0.0", "198.19.255.255"),
            ("198.51.100.0", "198.51.100.255"),
            ("203.0.113.0", "203.0.113.255"),
            ("224.0.0.0", "239.255.255.255"),
            ("240.0.0.0", "255.255.255.255"),
        ] {
            assert!(is_blocked_ip(ip(low)), "{low} must be blocked");
            assert!(is_blocked_ip(ip(high)), "{high} must be blocked");
        }
        for named in [
            "0.0.0.0",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.168.1.1",
            "192.88.99.1",
            "224.0.0.1",
            "255.255.255.255",
        ] {
            assert!(is_blocked_ip(ip(named)), "{named} must be blocked");
        }
    }

    #[test]
    fn ipv4_neighbours_just_outside_each_range_are_allowed() {
        for public in [
            "1.0.0.0",
            "9.255.255.255",
            "11.0.0.0",
            "100.63.255.255",
            "100.128.0.0",
            "126.255.255.255",
            "128.0.0.0",
            "169.253.255.255",
            "169.255.0.0",
            "172.15.255.255",
            "172.32.0.0",
            "192.0.1.0",
            "192.0.3.0",
            "192.88.98.255",
            "192.88.100.0",
            "192.167.255.255",
            "192.169.0.0",
            "198.17.255.255",
            "198.20.0.0",
            "198.51.99.255",
            "198.51.101.0",
            "203.0.112.255",
            "203.0.114.0",
            "223.255.255.255",
            "8.8.8.8",
            "93.184.216.34",
        ] {
            assert!(!is_blocked_ip(ip(public)), "{public} must be allowed");
        }
    }

    #[test]
    fn ipv6_outside_global_unicast_is_blocked_by_default() {
        for blocked in [
            "::",
            "::1",
            "::7f00:1",       // IPv4-compatible ::/96
            "::ffff:0:a00:1", // IPv4-translated ::ffff:0:0:0/96
            "64:ff9b:1::1",   // local-use NAT64
            "100::1",         // discard-only
            "5f00::1",        // SRv6 SIDs
            "fc00::1",        // ULA
            "fd12:3456::1",   // ULA
            "fe80::1",        // link-local
            "febf:ffff::1",   // link-local upper end
            "fec0::1",        // deprecated site-local
            "ff02::1",        // multicast
            "4000::1",        // outside 2000::/3
            "1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "4000::",
        ] {
            assert!(is_blocked_ip(ip(blocked)), "{blocked} must be blocked");
        }
    }

    #[test]
    fn ipv6_special_ranges_inside_global_unicast_are_blocked() {
        for blocked in [
            "2001::1",          // Teredo
            "2001:0::",         // 2001::/23 low end
            "2001:1ff:ffff::1", // 2001::/23 high end
            "2001:2::1",        // benchmarking
            "2001:10::1",       // ORCHID
            "2001:db8::1",      // documentation
            "2001:db8:ffff::1",
            "2002::1", // 6to4
            "2002:c0a8:101::1",
            "3fff::1", // documentation
            "3fff:fff:ffff::1",
        ] {
            assert!(is_blocked_ip(ip(blocked)), "{blocked} must be blocked");
        }
        for public in [
            "2000::1",
            "2001:200::1", // just past 2001::/23
            "2001:db9::1",
            "2001:db7::1",
            "2003::1",
            "2606:4700:4700::1111",
            "2a00:1450:4001::200e",
            "3fff:1000::1", // just past 3fff::/20
            "3ffe::1",
        ] {
            assert!(!is_blocked_ip(ip(public)), "{public} must be allowed");
        }
    }

    #[test]
    fn ipv4_mapped_and_nat64_are_judged_by_the_ipv4_blocklist() {
        for blocked in [
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.1",
            "::ffff:0.0.0.0",
            "64:ff9b::169.254.169.254",
            "64:ff9b::127.0.0.1",
            "64:ff9b::10.0.0.1",
        ] {
            assert!(is_blocked_ip(ip(blocked)), "{blocked} must be blocked");
        }
        for public in [
            "::ffff:8.8.8.8",
            "64:ff9b::8.8.8.8",
            "64:ff9b::93.184.216.34",
        ] {
            assert!(!is_blocked_ip(ip(public)), "{public} must be allowed");
        }
    }

    struct Fixed(std::io::Result<Vec<IpAddr>>);

    #[async_trait]
    impl DnsLookup for Fixed {
        async fn lookup(&self, _host: &str) -> std::io::Result<Vec<IpAddr>> {
            match &self.0 {
                Ok(ips) => Ok(ips.clone()),
                Err(e) => Err(std::io::Error::new(e.kind(), e.to_string())),
            }
        }
    }

    fn resolver(answer: std::io::Result<Vec<IpAddr>>) -> SsrfSafeDnsResolver {
        SsrfSafeDnsResolver::new(Arc::new(Fixed(answer)))
    }

    #[tokio::test]
    async fn public_answers_pass_with_port_zero() {
        let addrs = resolver(Ok(vec![ip("93.184.216.34"), ip("2606:4700:4700::1111")]))
            .resolve_checked("cimd.example")
            .await
            .expect("public answer passes");
        assert_eq!(
            addrs,
            vec![
                SocketAddr::new(ip("93.184.216.34"), 0),
                SocketAddr::new(ip("2606:4700:4700::1111"), 0)
            ]
        );
    }

    #[tokio::test]
    async fn one_blocked_record_fails_the_whole_answer_closed() {
        let err = resolver(Ok(vec![ip("93.184.216.34"), ip("10.0.0.1")]))
            .resolve_checked("cimd.example")
            .await
            .expect_err("a mixed answer is refused");
        assert!(is_ssrf_blocked(err.as_ref()));
        assert!(
            !err.to_string().contains("10.0.0.1"),
            "the error must not name the address"
        );
    }

    #[tokio::test]
    async fn empty_answers_and_lookup_errors_are_not_ssrf_signals() {
        let err = resolver(Ok(vec![]))
            .resolve_checked("cimd.example")
            .await
            .expect_err("empty answer fails");
        assert!(!is_ssrf_blocked(err.as_ref()));
        assert!(err.is::<EmptyDnsAnswerError>());

        let err = resolver(Err(std::io::Error::other("NXDOMAIN")))
            .resolve_checked("cimd.example")
            .await
            .expect_err("lookup error fails");
        assert!(!is_ssrf_blocked(err.as_ref()));
    }

    #[test]
    fn source_chain_walk_finds_a_wrapped_ssrf_error() {
        #[derive(Debug)]
        struct Wrapper(Box<dyn std::error::Error + Send + Sync>);
        impl std::fmt::Display for Wrapper {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("wrapper")
            }
        }
        impl std::error::Error for Wrapper {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(self.0.as_ref())
            }
        }
        let nested = Wrapper(Box::new(Wrapper(Box::new(SsrfBlockedError))));
        assert!(is_ssrf_blocked(&nested));
        let other = Wrapper(Box::new(std::io::Error::other("refused")));
        assert!(!is_ssrf_blocked(&other));
    }
}
