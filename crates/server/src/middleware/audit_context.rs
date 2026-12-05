use std::net::{IpAddr, SocketAddr};

use axum::extract::{ConnectInfo, State};
use axum::http::Request;
use axum::middleware::Next;
use axum::response::IntoResponse;
use ipnet::IpNet;
use lambda_http::request::RequestContext;

use crate::state::AppState;
use oidc_exchange_core::config::{SessionLocationConfig, MAX_TRUSTED_PROXY_HOPS};
use oidc_exchange_core::domain::{ClientAddr, SessionLocation};

/// Maximum bytes of `X-Forwarded-For` read, counted from the right-hand end of the last line. Only
/// the rightmost `trusted_proxy_hops` entries are read, and those were written by the trusted
/// proxies: sixteen IPv6 addresses with separators fit well inside this bound. Whatever the client
/// wrote to their left is never read.
pub const MAX_FORWARDED_HEADER_LEN: usize = 1_024;
/// Maximum byte length copied from a client-authored User-Agent header.
pub const MAX_USER_AGENT_LEN: usize = 256;
/// Maximum byte length copied from a client-authored device identifier.
pub const MAX_DEVICE_ID_LEN: usize = 256;
/// Maximum byte length read from an operator-named location or address header
/// before percent-decoding. `SessionLocation::new` bounds each decoded part.
pub const MAX_LOCATION_HEADER_LEN: usize = 1_024;
/// Maximum forwarding-chain entries inspected for a trusted proxy request, counted from the right.
pub const MAX_FORWARDED_CHAIN_ENTRIES: usize = MAX_TRUSTED_PROXY_HOPS;

/// A session location supplied directly by an in-process embedder (the FFI and
/// language bindings), carried as a request extension. HTTP clients cannot set
/// request extensions, so this is trusted exactly as far as the embedder is; it
/// takes precedence over any header-derived location.
#[derive(Clone, Debug)]
pub struct SuppliedLocation(pub SessionLocation);

/// The address that connected to an in-process embedder, as the embedder or its platform saw it,
/// carried as a request extension for the same reason as [`SuppliedLocation`]. It stands in for the
/// socket peer, so `server.trusted_proxies` applies to it. It is not a `ConnectInfo`, because that
/// would turn on the admin routes' lockout.
#[derive(Clone, Copy, Debug)]
pub struct SuppliedPeer(pub IpAddr);

/// Request-scoped audit metadata with server-established address provenance.
#[derive(Clone, Debug)]
pub struct AuditContext {
    pub client_addr: ClientAddr,
    pub user_agent: Option<String>,
    pub device_id: Option<String>,
    /// Session location read from the operator-named `[session.location]`
    /// headers; `None` unless configured and the request's peer is trusted.
    pub location: Option<SessionLocation>,
}

impl AuditContext {
    pub fn ip_address(&self) -> Option<String> {
        self.client_addr.audit_address()
    }
}

/// Builds a context from an optional observed peer. Lambda can provide its platform
/// request-context address. An embedder has no socket, so it passes `None` here and supplies its
/// peer, if it has one, as a [`SuppliedPeer`] extension.
pub fn audit_context_from_request<B>(
    request: &Request<B>,
    peer: Option<SocketAddr>,
    trusted: &[IpNet],
    hops: usize,
) -> AuditContext {
    audit_context_with_location(
        request,
        peer,
        trusted,
        hops,
        &SessionLocationConfig::default(),
    )
}

/// As [`audit_context_from_request`], additionally honouring the
/// `[session.location]` header mapping. With no header named (the default)
/// this is identical to the plain form.
pub fn audit_context_with_location<B>(
    request: &Request<B>,
    peer: Option<SocketAddr>,
    trusted: &[IpNet],
    hops: usize,
    location_config: &SessionLocationConfig,
) -> AuditContext {
    let peer = lambda_platform_source_ip(request).or(peer);
    let supplied = request.extensions().get::<SuppliedPeer>();
    // A dual-stack socket reports an IPv4 client as `::ffff:192.0.2.1`, which no IPv4 range in
    // `trusted_proxies` would match.
    let peer_ip = supplied
        .map(|SuppliedPeer(address)| *address)
        .or(peer.map(|peer| peer.ip()))
        .map(|ip| ip.to_canonical());
    // Every line, in wire order: a proxy may add its own line rather than extend the client's.
    let forwarded = request
        .headers()
        .get_all("x-forwarded-for")
        .iter()
        .map(|line| line.as_bytes());
    let mut client_addr = resolve_from_lines(peer_ip, forwarded, trusted, hops);
    let mut location = None;

    if location_config.is_enabled() {
        let peer_trusted = peer_ip.is_some_and(|ip| peer_is_trusted(trusted, ip));
        if peer_trusted || location_config.trust_headers_from_any_peer {
            location = SessionLocation::new(
                decoded_header(request, location_config.city_header.as_deref()),
                decoded_header(request, location_config.region_header.as_deref()),
                decoded_header(request, location_config.country_header.as_deref()),
            );
            if let Some(reported) = decoded_header(request, location_config.ip_header.as_deref())
                .as_deref()
                .and_then(parse_header_ip)
            {
                // A trusted-CIDR peer is a verifiable fact, so its report may
                // key a rate limit; a header accepted only through the escape
                // hatch is an operator assertion and may not.
                client_addr = if peer_trusted {
                    ClientAddr::Reported(reported)
                } else {
                    ClientAddr::asserted(reported.to_string()).unwrap_or(client_addr)
                };
            }
        }
    }

    if let Some(SuppliedLocation(supplied)) = request.extensions().get::<SuppliedLocation>() {
        location = Some(supplied.clone());
    }

    AuditContext {
        client_addr,
        user_agent: bounded_header(request, "user-agent", MAX_USER_AGENT_LEN),
        device_id: bounded_header(request, "x-device-id", MAX_DEVICE_ID_LEN),
        location,
    }
}

/// Reads a named header, bounds it, and percent-decodes it (invalid UTF-8 is
/// replaced). `None` when the header is unnamed, absent, or empty.
fn decoded_header<B>(request: &Request<B>, name: Option<&str>) -> Option<String> {
    let raw = request.headers().get(name?)?.as_bytes();
    let raw = &raw[..raw.len().min(MAX_LOCATION_HEADER_LEN)];
    let decoded = percent_encoding::percent_decode(raw)
        .decode_utf8_lossy()
        .into_owned();
    (!decoded.trim().is_empty()).then_some(decoded)
}

/// Parses a reported client address, stripping a trailing `:port` and the
/// brackets around an IPv6 literal.
fn parse_header_ip(value: &str) -> Option<IpAddr> {
    let value = value.trim();
    if let Ok(ip) = value.parse::<IpAddr>() {
        return Some(ip);
    }
    if let Ok(socket) = value.parse::<SocketAddr>() {
        return Some(socket.ip());
    }
    value
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .and_then(|inner| inner.parse::<IpAddr>().ok())
}

/// Resolves only server-observed peers or forwarding chains sent by configured trusted CIDRs.
/// Selection is right-to-left: hop one is the rightmost forwarded address.
pub fn resolve_client_addr(
    peer: Option<IpAddr>,
    forwarded: Option<&str>,
    trusted: &[IpNet],
    hops: usize,
) -> ClientAddr {
    resolve_from_lines(
        peer,
        forwarded.map(str::as_bytes).into_iter(),
        trusted,
        hops,
    )
}

/// As [`resolve_client_addr`], for a forwarding header that arrived as several lines, given in
/// wire order.
fn resolve_from_lines<'a>(
    peer: Option<IpAddr>,
    forwarded: impl DoubleEndedIterator<Item = &'a [u8]>,
    trusted: &[IpNet],
    hops: usize,
) -> ClientAddr {
    let Some(peer) = peer.map(|peer| peer.to_canonical()) else {
        return ClientAddr::Unknown;
    };
    if peer_is_trusted(trusted, peer) {
        if let Some(address) = select_forwarded(forwarded, hops) {
            return ClientAddr::Forwarded(address);
        }
    }
    ClientAddr::Peer(peer)
}

/// Whether a canonical peer is in `trusted`. An IPv4 peer also matches a range written in the
/// IPv4-mapped form (`::ffff:10.0.0.0/104`), which was the only form that matched a dual-stack
/// listener's peers before they were canonicalised.
fn peer_is_trusted(trusted: &[IpNet], peer: IpAddr) -> bool {
    let mapped = match peer {
        IpAddr::V4(v4) => Some(IpAddr::V6(v4.to_ipv6_mapped())),
        IpAddr::V6(_) => None,
    };
    trusted.iter().any(|network| {
        network.contains(&peer) || mapped.is_some_and(|mapped| network.contains(&mapped))
    })
}

fn bounded_header<B>(request: &Request<B>, name: &'static str, max_len: usize) -> Option<String> {
    let value = request.headers().get(name)?.to_str().ok()?;
    Some(value.chars().take(max_len).collect())
}

/// Returns the `hops`-th forwarded entry counted from the right-hand end of the last line, or
/// `None` when there are fewer entries or that entry is not an address.
///
/// Each trusted proxy appends one entry, so the rightmost `hops` entries are the proxies' and
/// everything to their left is the client's. Reading only from the right means nothing the client
/// wrote (its length, how many entries or lines it holds, or bytes that are not UTF-8) can change
/// the result. Entries are split on the byte `,`, which never occurs inside a multi-byte UTF-8
/// sequence.
fn select_forwarded<'a>(
    lines: impl DoubleEndedIterator<Item = &'a [u8]>,
    hops: usize,
) -> Option<IpAddr> {
    if !(1..=MAX_FORWARDED_CHAIN_ENTRIES).contains(&hops) {
        return None;
    }
    let mut seen = 0;
    let mut read = 0;
    for line in lines.rev() {
        for entry in line.rsplit(|byte| *byte == b',') {
            // Bounds the work. The proxies' entries are addresses and never come near it, so
            // stopping here means they did not write addresses.
            read += entry.len() + 1;
            if read > MAX_FORWARDED_HEADER_LEN {
                return None;
            }
            seen += 1;
            if seen == hops {
                return std::str::from_utf8(entry).ok()?.trim().parse().ok();
            }
        }
    }
    None
}

/// HTTP middleware that resolves the observed connection peer using configured proxy CIDRs.
pub async fn audit_context_layer(
    State(state): State<AppState>,
    mut request: Request<axum::body::Body>,
    next: Next,
) -> impl IntoResponse {
    let peer = lambda_platform_source_ip(&request).or_else(|| {
        request
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ConnectInfo(address)| *address)
    });
    // Parsed CIDRs are a load-time product of the typed config; borrow them.
    let trusted = state.config.server.trusted_proxies.clone();
    if request.extensions().get::<AuditContext>().is_none() {
        let context = audit_context_with_location(
            &request,
            peer,
            &trusted,
            state.config.server.trusted_proxy_hops,
            &state.config.session.location,
        );
        request.extensions_mut().insert(context);
    }
    next.run(request).await
}

/// Extracts the source address provided by the Lambda platform request context, never a
/// client-controlled forwarding header. The synthesized port is immaterial because only the
/// IP component participates in provenance and rate limiting.
fn lambda_platform_source_ip<B>(request: &Request<B>) -> Option<SocketAddr> {
    let source_ip = match request.extensions().get::<RequestContext>()? {
        RequestContext::ApiGatewayV2(context) => context.http.source_ip.as_deref(),
        RequestContext::ApiGatewayV1(context) => context.identity.source_ip.as_deref(),
        // ALB request contexts do not contain a platform source IP. Do not substitute a
        // forwarding header: absent a platform source, the request remains unknown.
        RequestContext::Alb(_) => None,
        RequestContext::WebSocket(context) => context.identity.source_ip.as_deref(),
        _ => None,
    }?;
    source_ip
        .parse::<IpAddr>()
        .ok()
        .map(|ip| SocketAddr::new(ip, 0))
}

/// FFI middleware: no transport peer exists, so never trust client forwarding headers.
pub async fn ffi_audit_context_layer(
    mut request: Request<axum::body::Body>,
    next: Next,
) -> impl IntoResponse {
    let context = audit_context_from_request(&request, lambda_platform_source_ip(&request), &[], 1);
    request.extensions_mut().insert(context);
    next.run(request).await
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::*;
    use axum::body::Body;

    fn ip(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    #[test]
    fn untrusted_peer_cannot_forge_forwarded_address() {
        let address = resolve_client_addr(
            Some(ip("198.51.100.9")),
            Some("203.0.113.4"),
            &["10.0.0.0/8".parse().unwrap()],
            1,
        );
        assert_eq!(address, ClientAddr::Peer(ip("198.51.100.9")));
    }

    #[test]
    fn trusted_peer_selects_hops_from_right() {
        let address = resolve_client_addr(
            Some(ip("10.0.0.9")),
            Some("192.0.2.10, 198.51.100.7"),
            &["10.0.0.0/8".parse().unwrap()],
            2,
        );
        assert_eq!(address, ClientAddr::Forwarded(ip("192.0.2.10")));
    }

    #[test]
    fn missing_forwarded_header_uses_trusted_peer() {
        assert_eq!(
            resolve_client_addr(
                Some(ip("10.0.0.9")),
                None,
                &["10.0.0.0/8".parse().unwrap()],
                1
            ),
            ClientAddr::Peer(ip("10.0.0.9"))
        );
    }

    #[test]
    fn hop_bounds_are_inclusive_and_fail_closed() {
        let chain = (0..=MAX_FORWARDED_CHAIN_ENTRIES)
            .map(|n| format!("192.0.2.{n}"))
            .collect::<Vec<_>>()
            .join(", ");
        let select = |hops| select_forwarded(std::iter::once(chain.as_bytes()), hops);
        assert_eq!(select(1), Some(ip("192.0.2.16")));
        assert_eq!(select(MAX_FORWARDED_CHAIN_ENTRIES), Some(ip("192.0.2.1")));
        assert_eq!(select(0), None);
        assert_eq!(select(MAX_FORWARDED_CHAIN_ENTRIES + 1), None);
        // The longest chain the proxies can write fits the bound.
        let widest =
            vec!["ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255"; MAX_FORWARDED_CHAIN_ENTRIES]
                .join(", ");
        assert!(select_forwarded(
            std::iter::once(widest.as_bytes()),
            MAX_FORWARDED_CHAIN_ENTRIES
        )
        .is_some());
    }

    #[test]
    fn header_bounds_are_inclusive() {
        let request = Request::get("/")
            .header("user-agent", "x".repeat(MAX_USER_AGENT_LEN))
            .body(Body::empty())
            .unwrap();
        assert!(bounded_header(&request, "user-agent", MAX_USER_AGENT_LEN).is_some());
        let request = Request::get("/")
            .header("user-agent", "x".repeat(MAX_USER_AGENT_LEN + 1))
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            bounded_header(&request, "user-agent", MAX_USER_AGENT_LEN)
                .expect("oversize user agent is truncated")
                .len(),
            MAX_USER_AGENT_LEN
        );
    }

    fn location_config(trust_any: bool) -> SessionLocationConfig {
        SessionLocationConfig {
            city_header: Some("x-city".into()),
            region_header: Some("x-region".into()),
            country_header: Some("x-country".into()),
            ip_header: Some("x-viewer-ip".into()),
            trust_headers_from_any_peer: trust_any,
        }
    }

    fn located_request(headers: &[(&str, &str)]) -> Request<Body> {
        let mut builder = Request::get("/");
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        builder.body(Body::empty()).unwrap()
    }

    fn peer(value: &str) -> Option<SocketAddr> {
        Some(SocketAddr::new(ip(value), 443))
    }

    fn trusted() -> Vec<IpNet> {
        vec!["10.0.0.0/8".parse().unwrap()]
    }

    #[test]
    fn embedder_supplied_location_applies_without_any_header_config() {
        let mut request = located_request(&[("x-city", "Ignored")]);
        let supplied = SessionLocation::new(Some("Oslo".into()), None, Some("NO".into())).unwrap();
        request
            .extensions_mut()
            .insert(SuppliedLocation(supplied.clone()));
        let context =
            audit_context_with_location(&request, None, &[], 1, &SessionLocationConfig::default());
        assert_eq!(context.location, Some(supplied));
    }

    #[test]
    fn embedder_supplied_peer_is_used_and_trusted_proxies_apply_to_it() {
        let resolve = |supplied: Option<&str>| {
            let mut request = located_request(&[("x-forwarded-for", "203.0.113.4")]);
            if let Some(address) = supplied {
                request.extensions_mut().insert(SuppliedPeer(ip(address)));
            }
            audit_context_from_request(&request, None, &trusted(), 1).client_addr
        };
        assert_eq!(resolve(None), ClientAddr::Unknown);
        assert_eq!(
            resolve(Some("198.51.100.9")),
            ClientAddr::Peer(ip("198.51.100.9"))
        );
        assert_eq!(
            resolve(Some("10.0.0.9")),
            ClientAddr::Forwarded(ip("203.0.113.4"))
        );
    }

    #[test]
    fn no_header_named_changes_nothing() {
        let request = located_request(&[("x-city", "Paris"), ("x-viewer-ip", "192.0.2.1")]);
        let context = audit_context_with_location(
            &request,
            peer("10.0.0.9"),
            &trusted(),
            1,
            &SessionLocationConfig::default(),
        );
        assert_eq!(context.location, None);
        assert_eq!(context.client_addr, ClientAddr::Peer(ip("10.0.0.9")));
    }

    #[test]
    fn trusted_peer_location_is_percent_decoded_and_sanitised() {
        let long = "z".repeat(300);
        let request = located_request(&[
            ("x-city", "S%C3%A3o%20Paulo"),
            ("x-region", "  %00%07SP%0A "),
            ("x-country", &long),
        ]);
        let context = audit_context_with_location(
            &request,
            peer("10.0.0.9"),
            &trusted(),
            1,
            &location_config(false),
        );
        let location = context.location.expect("location");
        assert_eq!(location.city.as_deref(), Some("São Paulo"));
        assert_eq!(location.region.as_deref(), Some("SP"));
        assert_eq!(location.country.map(|c| c.chars().count()), Some(80));
    }

    #[test]
    fn invalid_utf8_is_replaced_not_rejected() {
        let request = located_request(&[("x-city", "Bad%FFCity")]);
        let context = audit_context_with_location(
            &request,
            peer("10.0.0.9"),
            &trusted(),
            1,
            &location_config(false),
        );
        assert_eq!(
            context.location.expect("location").city.as_deref(),
            Some("Bad\u{FFFD}City")
        );
    }

    #[test]
    fn untrusted_peer_headers_are_ignored() {
        let request = located_request(&[("x-city", "Paris"), ("x-viewer-ip", "192.0.2.1")]);
        let context = audit_context_with_location(
            &request,
            peer("198.51.100.9"),
            &trusted(),
            1,
            &location_config(false),
        );
        assert_eq!(context.location, None);
        assert_eq!(context.client_addr, ClientAddr::Peer(ip("198.51.100.9")));
    }

    #[test]
    fn trusted_peer_ip_header_is_reported_and_wins_over_forwarded() {
        let request = located_request(&[
            ("x-viewer-ip", "192.0.2.1"),
            ("x-forwarded-for", "198.51.100.7"),
        ]);
        let context = audit_context_with_location(
            &request,
            peer("10.0.0.9"),
            &trusted(),
            1,
            &location_config(false),
        );
        assert_eq!(context.client_addr, ClientAddr::Reported(ip("192.0.2.1")));
        assert_eq!(context.ip_address().as_deref(), Some("192.0.2.1"));
        assert_eq!(context.client_addr.rate_limit_key(), Some(ip("192.0.2.1")));
    }

    #[test]
    fn escape_hatch_honours_headers_but_records_the_address_as_asserted() {
        let request = located_request(&[("x-city", "Paris"), ("x-viewer-ip", "192.0.2.1")]);
        let context = audit_context_with_location(
            &request,
            peer("198.51.100.9"),
            &trusted(),
            1,
            &location_config(true),
        );
        assert_eq!(
            context.location.as_ref().expect("location").city.as_deref(),
            Some("Paris")
        );
        assert!(matches!(context.client_addr, ClientAddr::Asserted(_)));
        assert_eq!(context.ip_address().as_deref(), Some("192.0.2.1"));
        assert_eq!(context.client_addr.rate_limit_key(), None);
    }

    #[test]
    fn escape_hatch_with_a_trusted_peer_still_reports() {
        let request = located_request(&[("x-viewer-ip", "192.0.2.1")]);
        let context = audit_context_with_location(
            &request,
            peer("10.0.0.9"),
            &trusted(),
            1,
            &location_config(true),
        );
        assert_eq!(context.client_addr, ClientAddr::Reported(ip("192.0.2.1")));
    }

    #[test]
    fn ip_header_strips_port_and_brackets() {
        for (value, expected) in [
            ("192.0.2.1:8443", "192.0.2.1"),
            ("[2001:db8::1]:443", "2001:db8::1"),
            ("[2001:db8::1]", "2001:db8::1"),
            ("2001:db8::1", "2001:db8::1"),
        ] {
            let request = located_request(&[("x-viewer-ip", value)]);
            let context = audit_context_with_location(
                &request,
                peer("10.0.0.9"),
                &trusted(),
                1,
                &location_config(false),
            );
            assert_eq!(
                context.client_addr,
                ClientAddr::Reported(ip(expected)),
                "{value}"
            );
        }
    }

    #[test]
    fn absent_empty_or_unparseable_headers_leave_resolution_unchanged() {
        for headers in [
            vec![],
            vec![("x-city", ""), ("x-viewer-ip", "")],
            vec![("x-city", "%20%20"), ("x-viewer-ip", "not-an-ip")],
        ] {
            let request = located_request(&headers);
            let context = audit_context_with_location(
                &request,
                peer("10.0.0.9"),
                &trusted(),
                1,
                &location_config(false),
            );
            assert_eq!(context.location, None, "{headers:?}");
            assert_eq!(context.client_addr, ClientAddr::Peer(ip("10.0.0.9")));
        }
    }

    /// A request from a trusted proxy carrying the given `X-Forwarded-For` lines, in wire order.
    fn forwarded_request(lines: &[&[u8]]) -> Request<Body> {
        let mut request = Request::get("/").body(Body::empty()).unwrap();
        for line in lines {
            request.headers_mut().append(
                "x-forwarded-for",
                axum::http::HeaderValue::from_bytes(line).unwrap(),
            );
        }
        request
    }

    fn resolved(lines: &[&[u8]], hops: usize) -> ClientAddr {
        audit_context_from_request(
            &forwarded_request(lines),
            peer("10.0.0.9"),
            &trusted(),
            hops,
        )
        .client_addr
    }

    /// A client-written prefix that, together with `, 203.0.113.99`, is `len` bytes long.
    fn client_prefix(len: usize) -> String {
        let tail = ", 203.0.113.99";
        format!("{}{tail}", "x".repeat(len - tail.len()))
    }

    #[test]
    fn a_long_header_resolves_the_address_the_proxy_appended() {
        // The proxy appends the real address after whatever the client sent.
        let appended = ", 198.51.100.7";
        for total in [
            MAX_FORWARDED_HEADER_LEN - 1,
            MAX_FORWARDED_HEADER_LEN,
            MAX_FORWARDED_HEADER_LEN + 1,
            MAX_FORWARDED_HEADER_LEN + appended.len(),
            8 * MAX_FORWARDED_HEADER_LEN,
        ] {
            let header = format!("{}{appended}", client_prefix(total - appended.len()));
            assert_eq!(header.len(), total);
            assert_eq!(
                resolved(&[header.as_bytes()], 1),
                ClientAddr::Forwarded(ip("198.51.100.7")),
                "header of {total} bytes"
            );
        }
    }

    #[test]
    fn a_proxy_that_adds_its_own_line_is_read() {
        assert_eq!(
            resolved(&[b"203.0.113.99", b"198.51.100.7"], 1),
            ClientAddr::Forwarded(ip("198.51.100.7"))
        );
        // Two proxies, each adding a line: the outer one recorded the client, the inner one the
        // outer proxy.
        assert_eq!(
            resolved(&[b"203.0.113.99", b"198.51.100.7", b"192.0.2.7"], 2),
            ClientAddr::Forwarded(ip("198.51.100.7"))
        );
        // Lines and entries within a line count alike.
        assert_eq!(
            resolved(&[b"203.0.113.99, 198.51.100.7", b"192.0.2.7"], 2),
            ClientAddr::Forwarded(ip("198.51.100.7"))
        );
    }

    #[test]
    fn bytes_the_client_wrote_cannot_hide_the_appended_address() {
        assert_eq!(
            resolved(&[b"\xff\xfe", b"198.51.100.7"], 1),
            ClientAddr::Forwarded(ip("198.51.100.7"))
        );
        assert_eq!(
            resolved(&[b"\xff\xfe, 198.51.100.7"], 1),
            ClientAddr::Forwarded(ip("198.51.100.7"))
        );
    }

    #[test]
    fn many_entries_from_the_client_do_not_change_the_result() {
        let many = vec!["203.0.113.99"; 4 * MAX_FORWARDED_CHAIN_ENTRIES].join(", ");
        let header = format!("{many}, 198.51.100.7, 192.0.2.7");
        assert_eq!(
            resolved(&[header.as_bytes()], 2),
            ClientAddr::Forwarded(ip("198.51.100.7"))
        );
    }

    /// When the peer is trusted, the result depends only on the rightmost `hops` entries, which
    /// the proxies wrote. Whatever the client puts to their left changes nothing.
    #[test]
    fn only_the_entries_the_proxies_wrote_decide_the_address() {
        let long = client_prefix(4 * MAX_FORWARDED_HEADER_LEN);
        let many = vec!["203.0.113.99"; 3 * MAX_FORWARDED_CHAIN_ENTRIES].join(",");
        let client_parts: Vec<Vec<&[u8]>> = vec![
            vec![],
            vec![b""],
            vec![b"203.0.113.99"],
            vec![b"203.0.113.99,"],
            vec![long.as_bytes()],
            vec![many.as_bytes()],
            vec![b"\xff\xfe"],
            vec![b"203.0.113.99", b"203.0.113.98", long.as_bytes()],
        ];
        for (hops, proxies) in [
            (1, vec!["198.51.100.7"]),
            (2, vec!["198.51.100.7", "192.0.2.7"]),
            (3, vec!["198.51.100.7", "192.0.2.7", "192.0.2.8"]),
        ] {
            let expected = ClientAddr::Forwarded(ip(proxies[0]));
            for client in &client_parts {
                // The proxies add their own line...
                let joined = proxies.join(", ");
                let mut lines = client.clone();
                lines.push(joined.as_bytes());
                assert_eq!(resolved(&lines, hops), expected, "{hops} {lines:?}");
                // ...or extend the client's last line.
                let Some((last, rest)) = client.split_last() else {
                    continue;
                };
                let extended = [*last, b", ", joined.as_bytes()].concat();
                let mut lines = rest.to_vec();
                lines.push(&extended);
                assert_eq!(resolved(&lines, hops), expected, "{hops} {lines:?}");
            }
        }
    }

    #[test]
    fn an_ipv4_mapped_peer_matches_an_ipv4_trusted_range() {
        let mut request = forwarded_request(&[b"198.51.100.7"]);
        request
            .extensions_mut()
            .insert(SuppliedPeer(ip("::ffff:10.0.0.9")));
        assert_eq!(
            audit_context_from_request(&request, None, &trusted(), 1).client_addr,
            ClientAddr::Forwarded(ip("198.51.100.7"))
        );
        let request = forwarded_request(&[b"198.51.100.7"]);
        assert_eq!(
            audit_context_from_request(&request, peer("::ffff:10.0.0.9"), &trusted(), 1)
                .client_addr,
            ClientAddr::Forwarded(ip("198.51.100.7"))
        );
        assert_eq!(
            resolve_client_addr(
                Some(ip("::ffff:10.0.0.9")),
                Some("198.51.100.7"),
                &trusted(),
                1
            ),
            ClientAddr::Forwarded(ip("198.51.100.7"))
        );
    }

    /// An operator on a dual-stack listener may have listed the proxy in the only form that
    /// matched before peers were canonicalised. That entry must keep working.
    #[test]
    fn an_ipv4_mapped_trusted_range_still_matches_its_peer() {
        let mapped: Vec<IpNet> = vec!["::ffff:10.0.0.0/104".parse().unwrap()];
        for address in ["::ffff:10.0.0.9", "10.0.0.9"] {
            let request = forwarded_request(&[b"198.51.100.7"]);
            assert_eq!(
                audit_context_from_request(&request, peer(address), &mapped, 1).client_addr,
                ClientAddr::Forwarded(ip("198.51.100.7")),
                "{address}"
            );
            assert_eq!(
                resolve_client_addr(Some(ip(address)), Some("198.51.100.7"), &mapped, 1),
                ClientAddr::Forwarded(ip("198.51.100.7")),
                "{address}"
            );
        }
        // The location headers follow the same trust decision.
        let mut request = located_request(&[("x-city", "Lisbon")]);
        request
            .extensions_mut()
            .insert(SuppliedPeer(ip("::ffff:10.0.0.9")));
        let config = SessionLocationConfig {
            city_header: Some("x-city".into()),
            ..SessionLocationConfig::default()
        };
        let context = audit_context_with_location(&request, None, &mapped, 1, &config);
        assert!(context.location.is_some());
        // A mapped range covers only the addresses it names.
        assert_eq!(
            resolve_client_addr(Some(ip("11.0.0.9")), Some("198.51.100.7"), &mapped, 1),
            ClientAddr::Peer(ip("11.0.0.9"))
        );
    }

    #[test]
    fn proxy_entries_that_are_not_addresses_leave_the_peer() {
        let oversize = "x".repeat(MAX_FORWARDED_HEADER_LEN);
        let header = format!("198.51.100.7, {oversize}");
        assert_eq!(
            resolved(&[header.as_bytes()], 1),
            ClientAddr::Peer(ip("10.0.0.9"))
        );
        assert_eq!(
            resolved(&[b"198.51.100.7", oversize.as_bytes()], 1),
            ClientAddr::Peer(ip("10.0.0.9"))
        );
        assert_eq!(
            resolved(&[header.as_bytes(), b"192.0.2.7"], 2),
            ClientAddr::Peer(ip("10.0.0.9"))
        );
    }

    #[test]
    fn no_peer_is_unknown_and_never_a_rate_key() {
        let address = resolve_client_addr(None, Some("192.0.2.1"), &[], 1);
        assert_eq!(address, ClientAddr::Unknown);
        assert_eq!(address.rate_limit_key(), None);
    }
}
