//! HTTP-boundary, DNS-pinning, host-policy, and composite tests for
//! [`CimdClientResolver`]. Fixtures are reached only through the
//! `#[cfg(test)]` fetch-origin override: every URL, policy, and DNS/IP check
//! runs against the original `https://` `client_id` and a deterministic
//! [`DnsLookup`]; only then is the connect target swapped for loopback.

use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use super::*;
use oidc_exchange_core::config::CimdHostPattern;
use oidc_exchange_core::domain::TokenEndpointAuthMethod;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const CLIENT_ID: &str = "https://cimd.example/oauth/client.json";
const PUBLIC_IP: &str = "93.184.216.34";
const BODY_SENTINEL: &str = "BODY-SENTINEL-7f3a";

fn ip(s: &str) -> IpAddr {
    s.parse().expect("ip literal")
}

/// Scripted DNS: answers are served in order (the last one repeats), and
/// every lookup is counted.
struct ScriptedDns {
    answers: Mutex<VecDeque<std::io::Result<Vec<IpAddr>>>>,
    calls: AtomicUsize,
}

impl ScriptedDns {
    fn new(answers: Vec<std::io::Result<Vec<IpAddr>>>) -> Arc<Self> {
        Arc::new(Self {
            answers: Mutex::new(answers.into()),
            calls: AtomicUsize::new(0),
        })
    }

    fn public() -> Arc<Self> {
        Self::new(vec![Ok(vec![ip(PUBLIC_IP)])])
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl DnsLookup for ScriptedDns {
    async fn lookup(&self, _host: &str) -> std::io::Result<Vec<IpAddr>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let mut answers = self.answers.lock().expect("lock");
        let next = if answers.len() > 1 {
            answers.pop_front().expect("non-empty")
        } else {
            match answers.front().expect("at least one scripted answer") {
                Ok(ips) => Ok(ips.clone()),
                Err(e) => Err(std::io::Error::new(e.kind(), e.to_string())),
            }
        };
        next
    }
}

fn config() -> CimdConfig {
    CimdConfig {
        enabled: true,
        timeout: Duration::from_secs(3),
        ..CimdConfig::default()
    }
}

fn fixture_resolver(config: &CimdConfig, dns: Arc<ScriptedDns>, port: u16) -> CimdClientResolver {
    CimdClientResolver::for_test(
        config,
        dns,
        TestFetchOrigin {
            port,
            connect_ip: ip("127.0.0.1"),
        },
    )
}

fn server_port(server: &MockServer) -> u16 {
    server.address().port()
}

fn metadata(client_id: &str) -> serde_json::Value {
    serde_json::json!({
        "client_id": client_id,
        "client_name": "Fixture MCP Client",
        "client_uri": "https://cimd.example",
        "logo_uri": "javascript:alert(1)",
        "redirect_uris": ["http://127.0.0.1/callback"],
        "token_endpoint_auth_method": "none",
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
    })
}

fn json_ok(body: serde_json::Value) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(body)
}

async fn mount(server: &MockServer, response: ResponseTemplate, expected: u64) {
    Mock::given(method("GET"))
        .and(path("/oauth/client.json"))
        .respond_with(response)
        .expect(expected)
        .mount(server)
        .await;
}

async fn rejection(
    resolver: &CimdClientResolver,
    client_id: &str,
) -> (CimdRejectionReason, String) {
    match resolver.resolve(client_id).await {
        Err(Error::CimdRejected { reason, detail }) => (reason, detail),
        other => panic!("expected Error::CimdRejected, got {other:?}"),
    }
}

// ── happy path, headers, caching ─────────────────────────────────────────

#[tokio::test]
async fn valid_document_resolves_to_a_sanitised_public_client() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/oauth/client.json"))
        .and(header("accept", "application/json"))
        .and(header("user-agent", CIMD_USER_AGENT))
        .respond_with(json_ok(metadata(CLIENT_ID)))
        .expect(1)
        .mount(&server)
        .await;
    let dns = ScriptedDns::public();
    let resolver = fixture_resolver(&config(), dns.clone(), server_port(&server));

    let client = resolver
        .resolve(CLIENT_ID)
        .await
        .expect("resolves")
        .expect("a CIMD client");
    assert_eq!(client.client_id, CLIENT_ID);
    assert_eq!(client.client_name, "Fixture MCP Client");
    assert_eq!(client.client_uri.as_deref(), Some("https://cimd.example"));
    assert_eq!(client.logo_uri, None, "javascript: logo dropped");
    assert_eq!(client.redirect_uris, vec!["http://127.0.0.1/callback"]);
    assert_eq!(
        client.token_endpoint_auth_method,
        TokenEndpointAuthMethod::None
    );
    assert_eq!(dns.calls(), 1);

    let request = &server.received_requests().await.expect("recorded")[0];
    for forbidden in ["cookie", "authorization", "referer"] {
        assert!(
            request.headers.get(forbidden).is_none(),
            "{forbidden} must never be sent"
        );
    }
}

#[tokio::test]
async fn cached_documents_are_served_without_dns_or_http() {
    let server = MockServer::start().await;
    mount(
        &server,
        json_ok(metadata(CLIENT_ID)).insert_header("cache-control", "max-age=30"),
        1,
    )
    .await;
    let dns = ScriptedDns::public();
    let resolver = fixture_resolver(&config(), dns.clone(), server_port(&server));

    for _ in 0..3 {
        resolver
            .resolve(CLIENT_ID)
            .await
            .expect("resolves")
            .expect("client");
    }
    assert_eq!(dns.calls(), 1);
    assert_eq!(resolver.cache().len(), 1);
}

#[tokio::test]
async fn no_store_responses_are_refetched_every_time() {
    for directive in ["no-store", "no-cache", "private", "max-age=0"] {
        let server = MockServer::start().await;
        mount(
            &server,
            json_ok(metadata(CLIENT_ID)).insert_header("cache-control", directive),
            2,
        )
        .await;
        let resolver = fixture_resolver(&config(), ScriptedDns::public(), server_port(&server));
        for _ in 0..2 {
            resolver
                .resolve(CLIENT_ID)
                .await
                .expect("resolves")
                .expect("client");
        }
        assert!(
            resolver.cache().is_empty(),
            "{directive} must not be cached"
        );
    }
}

#[tokio::test]
async fn four_concurrent_cold_requests_issue_one_fetch() {
    let server = MockServer::start().await;
    mount(
        &server,
        json_ok(metadata(CLIENT_ID)).set_delay(Duration::from_millis(200)),
        1,
    )
    .await;
    let dns = ScriptedDns::public();
    let resolver = Arc::new(fixture_resolver(
        &config(),
        dns.clone(),
        server_port(&server),
    ));
    let tasks: Vec<_> = (0..4)
        .map(|_| {
            let resolver = Arc::clone(&resolver);
            tokio::spawn(async move { resolver.resolve(CLIENT_ID).await })
        })
        .collect();
    for task in tasks {
        task.await
            .expect("join")
            .expect("resolves")
            .expect("client");
    }
    assert_eq!(dns.calls(), 1);
    assert_eq!(resolver.cache().in_flight_len(), 0);
}

#[tokio::test]
async fn four_concurrent_requests_share_a_failing_leaders_reason() {
    let server = MockServer::start().await;
    mount(
        &server,
        ResponseTemplate::new(503).set_delay(Duration::from_millis(200)),
        2,
    )
    .await;
    let resolver = Arc::new(fixture_resolver(
        &config(),
        ScriptedDns::public(),
        server_port(&server),
    ));
    let tasks: Vec<_> = (0..4)
        .map(|_| {
            let resolver = Arc::clone(&resolver);
            tokio::spawn(async move { rejection(&resolver, CLIENT_ID).await.0 })
        })
        .collect();
    for task in tasks {
        assert_eq!(task.await.expect("join"), CimdRejectionReason::FetchFailed);
    }
    // The next request is not served from a negative cache: it refetches
    // (the mock's `expect(2)` asserts 1 + 1 requests on drop).
    assert_eq!(
        rejection(&resolver, CLIENT_ID).await.0,
        CimdRejectionReason::FetchFailed
    );
    assert!(resolver.cache().is_empty());
}

// ── HTTP boundary ────────────────────────────────────────────────────────

#[tokio::test]
async fn redirects_are_refused_as_ssrf_without_being_followed() {
    for status in [301, 302, 307, 308] {
        let server = MockServer::start().await;
        mount(
            &server,
            ResponseTemplate::new(status).insert_header("location", "/target"),
            1,
        )
        .await;
        Mock::given(method("GET"))
            .and(path("/target"))
            .respond_with(json_ok(metadata(CLIENT_ID)))
            .expect(0)
            .mount(&server)
            .await;
        let resolver = fixture_resolver(&config(), ScriptedDns::public(), server_port(&server));
        let (reason, _) = rejection(&resolver, CLIENT_ID).await;
        assert_eq!(reason, CimdRejectionReason::SsrfBlocked, "HTTP {status}");
    }
}

#[tokio::test]
async fn non_200_statuses_are_fetch_failed_without_echoing_the_body() {
    for status in [201, 204, 404, 500, 503] {
        let server = MockServer::start().await;
        mount(
            &server,
            ResponseTemplate::new(status).set_body_string(BODY_SENTINEL),
            1,
        )
        .await;
        let resolver = fixture_resolver(&config(), ScriptedDns::public(), server_port(&server));
        let (reason, detail) = rejection(&resolver, CLIENT_ID).await;
        assert_eq!(reason, CimdRejectionReason::FetchFailed, "HTTP {status}");
        assert!(detail.contains(&status.to_string()));
        assert!(!detail.contains(BODY_SENTINEL));
        assert!(!detail.contains("127.0.0.1") && !detail.contains(PUBLIC_IP));
    }
}

#[tokio::test]
async fn wrong_or_missing_content_type_is_refused() {
    let body = metadata(CLIENT_ID).to_string();
    for response in [
        ResponseTemplate::new(200).set_body_raw(body.clone(), "text/html"),
        ResponseTemplate::new(200).set_body_raw(body.clone(), "application/jsonp"),
        ResponseTemplate::new(200).set_body_raw(body.clone(), "application/problem+json"),
        ResponseTemplate::new(200).set_body_bytes(body.clone()),
    ] {
        let server = MockServer::start().await;
        mount(&server, response, 1).await;
        let resolver = fixture_resolver(&config(), ScriptedDns::public(), server_port(&server));
        let (reason, _) = rejection(&resolver, CLIENT_ID).await;
        assert_eq!(reason, CimdRejectionReason::InvalidContentType);
    }
}

#[tokio::test]
async fn json_content_type_parameters_and_case_are_accepted() {
    let body = metadata(CLIENT_ID).to_string();
    for mime in ["application/json; charset=utf-8", "Application/JSON"] {
        let server = MockServer::start().await;
        mount(
            &server,
            ResponseTemplate::new(200).set_body_raw(body.clone(), mime),
            1,
        )
        .await;
        let resolver = fixture_resolver(&config(), ScriptedDns::public(), server_port(&server));
        resolver
            .resolve(CLIENT_ID)
            .await
            .expect("resolves")
            .expect("client");
    }
}

#[tokio::test]
async fn honest_content_length_over_the_cap_is_oversized() {
    let server = MockServer::start().await;
    let config = CimdConfig {
        max_body_bytes: 1024,
        ..config()
    };
    let padding = "p".repeat(2000);
    let mut body = metadata(CLIENT_ID);
    body["padding"] = serde_json::json!(format!("{BODY_SENTINEL}{padding}"));
    mount(&server, json_ok(body), 1).await;
    let resolver = fixture_resolver(&config, ScriptedDns::public(), server_port(&server));
    let (reason, detail) = rejection(&resolver, CLIENT_ID).await;
    assert_eq!(reason, CimdRejectionReason::Oversized);
    assert!(detail.contains("Content-Length"), "{detail}");
    assert!(!detail.contains(BODY_SENTINEL));
}

/// Serve one HTTP/1.1 `Transfer-Encoding: chunked` JSON response from a raw
/// TCP listener (wiremock cannot force chunked encoding), counting accepted
/// connections.
async fn spawn_chunked_server(body: Vec<u8>, chunk_size: usize) -> (u16, Arc<AtomicUsize>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&accepted);
    tokio::spawn(async move {
        let Ok((mut socket, _)) = listener.accept().await else {
            return;
        };
        counter.fetch_add(1, Ordering::SeqCst);
        let mut scratch = [0u8; 4096];
        loop {
            let read = socket.read(&mut scratch).await.unwrap_or(0);
            if read == 0 || scratch[..read].windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let _ = socket
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                  Transfer-Encoding: chunked\r\n\r\n",
            )
            .await;
        for chunk in body.chunks(chunk_size.max(1)) {
            if socket
                .write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
                .await
                .is_err()
                || socket.write_all(chunk).await.is_err()
                || socket.write_all(b"\r\n").await.is_err()
            {
                return;
            }
        }
        let _ = socket.write_all(b"0\r\n\r\n").await;
    });
    (port, accepted)
}

#[tokio::test]
async fn chunked_body_over_the_cap_is_aborted_mid_stream() {
    let config = CimdConfig {
        max_body_bytes: 1024,
        ..config()
    };
    let mut body = metadata(CLIENT_ID);
    body["padding"] = serde_json::json!("q".repeat(64 * 1024));
    let (port, accepted) = spawn_chunked_server(body.to_string().into_bytes(), 512).await;
    let resolver = fixture_resolver(&config, ScriptedDns::public(), port);
    let (reason, detail) = rejection(&resolver, CLIENT_ID).await;
    assert_eq!(reason, CimdRejectionReason::Oversized);
    assert!(detail.contains("1024"), "{detail}");
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn small_chunked_body_is_accepted() {
    let (port, _) = spawn_chunked_server(metadata(CLIENT_ID).to_string().into_bytes(), 16).await;
    let resolver = fixture_resolver(&config(), ScriptedDns::public(), port);
    resolver
        .resolve(CLIENT_ID)
        .await
        .expect("resolves")
        .expect("client");
}

#[tokio::test]
async fn delayed_response_past_timeout_ms_is_timeout() {
    let server = MockServer::start().await;
    mount(
        &server,
        json_ok(metadata(CLIENT_ID)).set_delay(Duration::from_secs(3)),
        1,
    )
    .await;
    let config = CimdConfig {
        timeout: Duration::from_millis(500),
        ..config()
    };
    let resolver = fixture_resolver(&config, ScriptedDns::public(), server_port(&server));
    let started = std::time::Instant::now();
    let (reason, _) = rejection(&resolver, CLIENT_ID).await;
    assert_eq!(reason, CimdRejectionReason::Timeout);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "the budget bounds the wait"
    );
}

#[tokio::test]
async fn document_validation_failures_propagate_their_reason() {
    let cases = [
        (
            json_ok(metadata("https://cimd.example/oauth/other.json")),
            CimdRejectionReason::ClientIdMismatch,
        ),
        (
            ResponseTemplate::new(200)
                .set_body_raw(format!("{{not json {BODY_SENTINEL}"), "application/json"),
            CimdRejectionReason::InvalidJson,
        ),
        (
            json_ok({
                let mut v = metadata(CLIENT_ID);
                v["token_endpoint_auth_method"] = serde_json::json!("client_secret_basic");
                v
            }),
            CimdRejectionReason::UnsupportedAuthMethod,
        ),
        (
            json_ok({
                let mut v = metadata(CLIENT_ID);
                v["redirect_uris"] = serde_json::json!(["http://example.com/cb"]);
                v
            }),
            CimdRejectionReason::InvalidJson,
        ),
    ];
    for (response, expected) in cases {
        let server = MockServer::start().await;
        mount(&server, response, 1).await;
        let resolver = fixture_resolver(&config(), ScriptedDns::public(), server_port(&server));
        let (reason, detail) = rejection(&resolver, CLIENT_ID).await;
        assert_eq!(reason, expected);
        assert!(!detail.contains(BODY_SENTINEL));
        assert!(resolver.cache().is_empty(), "failures are never cached");
    }
}

// ── DNS pinning and blocklist ────────────────────────────────────────────

#[tokio::test]
async fn dns_rebinding_cannot_swap_the_validated_address() {
    let server = MockServer::start().await;
    mount(&server, json_ok(metadata(CLIENT_ID)), 1).await;
    // Call 1 answers public; any second lookup would answer loopback.
    let dns = ScriptedDns::new(vec![Ok(vec![ip(PUBLIC_IP)]), Ok(vec![ip("127.0.0.1")])]);
    let resolver = fixture_resolver(&config(), dns.clone(), server_port(&server));
    resolver
        .resolve(CLIENT_ID)
        .await
        .expect("resolves from the single validated lookup")
        .expect("client");
    assert_eq!(dns.calls(), 1, "exactly one lookup per fetch");
}

async fn assert_blocked_before_connect(
    answers: Vec<std::io::Result<Vec<IpAddr>>>,
    expected: CimdRejectionReason,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let dns = ScriptedDns::new(answers);
    let resolver = fixture_resolver(&config(), dns.clone(), port);
    let (reason, detail) = rejection(&resolver, CLIENT_ID).await;
    assert_eq!(reason, expected);
    assert_eq!(dns.calls(), 1);
    for addr in ["127.0.0.1", "10.0.0.1", "169.254.169.254", PUBLIC_IP] {
        assert!(!detail.contains(addr), "detail leaks {addr}: {detail}");
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err(),
        "no connection may be opened"
    );
}

#[tokio::test]
async fn blocked_dns_answers_fail_ssrf_before_any_connection() {
    assert_blocked_before_connect(
        vec![Ok(vec![ip("127.0.0.1")])],
        CimdRejectionReason::SsrfBlocked,
    )
    .await;
    assert_blocked_before_connect(
        vec![Ok(vec![ip("169.254.169.254")])],
        CimdRejectionReason::SsrfBlocked,
    )
    .await;
    assert_blocked_before_connect(
        vec![Ok(vec![ip(PUBLIC_IP), ip("10.0.0.1")])],
        CimdRejectionReason::SsrfBlocked,
    )
    .await;
    assert_blocked_before_connect(
        vec![Ok(vec![ip("::ffff:127.0.0.1")])],
        CimdRejectionReason::SsrfBlocked,
    )
    .await;
}

#[tokio::test]
async fn empty_answers_and_lookup_errors_are_fetch_failed() {
    assert_blocked_before_connect(vec![Ok(vec![])], CimdRejectionReason::FetchFailed).await;
    assert_blocked_before_connect(
        vec![Err(std::io::Error::other("NXDOMAIN"))],
        CimdRejectionReason::FetchFailed,
    )
    .await;
}

#[tokio::test]
async fn blocked_literal_ip_hosts_are_refused_without_dns_or_connection() {
    let dns = ScriptedDns::public();
    let resolver = CimdClientResolver::with_dns_lookup(&config(), dns.clone()).expect("builds");
    for client_id in [
        "https://127.1/x",
        "https://0x7f.0.0.1/x",
        "https://0177.0.0.1/x",
        "https://2130706433/x",
        "https://[::ffff:127.0.0.1]/x",
        "https://[::1]/x",
        "https://169.254.169.254/latest/meta-data",
        "https://10.0.0.1:8443/x",
        "https://[fe80::1]/x",
        "https://[64:ff9b::a9fe:a9fe]/x",
    ] {
        let (reason, _) = rejection(&resolver, client_id).await;
        assert_eq!(reason, CimdRejectionReason::SsrfBlocked, "{client_id}");
    }
    assert_eq!(dns.calls(), 0);
}

#[tokio::test]
async fn invalid_urls_are_refused_before_any_lookup() {
    let dns = ScriptedDns::public();
    let resolver = CimdClientResolver::with_dns_lookup(&config(), dns.clone()).expect("builds");
    for client_id in [
        "http://cimd.example/client.json",
        "https://cimd.example/",
        "https://cimd.example/a/../b",
        "https://cimd.example/c.json?x=1",
        "https://user@cimd.example/c.json",
    ] {
        let (reason, _) = rejection(&resolver, client_id).await;
        assert_eq!(reason, CimdRejectionReason::InvalidUrl, "{client_id}");
    }
    assert_eq!(dns.calls(), 0);
}

// ── host policy ──────────────────────────────────────────────────────────

fn patterns(entries: &[&str]) -> Vec<CimdHostPattern> {
    entries
        .iter()
        .map(|e| CimdHostPattern::parse(e).expect("pattern"))
        .collect()
}

#[tokio::test]
async fn host_policy_is_enforced_before_dns() {
    let dns = ScriptedDns::public();
    let config = CimdConfig {
        allowed_hosts: patterns(&["*.example.com", "claude.ai"]),
        blocked_hosts: patterns(&["admin.example.com"]),
        ..config()
    };
    let resolver = CimdClientResolver::with_dns_lookup(&config, dns.clone()).expect("builds");
    for client_id in [
        "https://unlisted.example/c.json",
        "https://example.com/c.json",
        "https://admin.example.com/c.json",
        "https://ADMIN.example.com/c.json",
        "https://claude.ai:8443/c.json",
        "https://8.8.8.8/c.json",
        "https://127.0.0.1/c.json",
    ] {
        let (reason, _) = rejection(&resolver, client_id).await;
        assert_eq!(reason, CimdRejectionReason::SsrfBlocked, "{client_id}");
    }
    assert_eq!(dns.calls(), 0, "policy refusals never reach DNS");

    // Admitted hosts proceed to DNS (here: a blocked answer).
    let dns = ScriptedDns::new(vec![Ok(vec![ip("10.1.2.3")])]);
    let resolver = CimdClientResolver::with_dns_lookup(&config, dns.clone()).expect("builds");
    let (reason, _) = rejection(&resolver, "https://app.example.com/c.json").await;
    assert_eq!(reason, CimdRejectionReason::SsrfBlocked);
    assert_eq!(dns.calls(), 1);
}

#[tokio::test]
async fn portless_blocked_host_blocks_every_port() {
    let dns = ScriptedDns::public();
    let config = CimdConfig {
        blocked_hosts: patterns(&["blocked.example"]),
        ..config()
    };
    let resolver = CimdClientResolver::with_dns_lookup(&config, dns.clone()).expect("builds");
    for client_id in [
        "https://blocked.example/c.json",
        "https://blocked.example:8443/c.json",
    ] {
        assert_eq!(
            rejection(&resolver, client_id).await.0,
            CimdRejectionReason::SsrfBlocked
        );
    }
    assert_eq!(dns.calls(), 0);
}

// ── ClientResolver contract ──────────────────────────────────────────────

#[tokio::test]
async fn non_url_client_ids_and_a_disabled_config_are_ok_none() {
    let dns = ScriptedDns::public();
    let resolver = CimdClientResolver::with_dns_lookup(&config(), dns.clone()).expect("builds");
    assert_eq!(resolver.resolve("mcp-inspector").await.expect("ok"), None);
    assert_eq!(resolver.resolve("").await.expect("ok"), None);

    let disabled = CimdConfig {
        enabled: false,
        ..config()
    };
    let resolver = CimdClientResolver::with_dns_lookup(&disabled, dns.clone()).expect("builds");
    assert_eq!(resolver.resolve(CLIENT_ID).await.expect("ok"), None);
    assert_eq!(dns.calls(), 0);
}

#[test]
fn production_constructor_builds_with_the_os_resolver() {
    let resolver = CimdClientResolver::new(&config()).expect("builds");
    assert!(resolver.cache().is_empty());
    assert!(CIMD_USER_AGENT.starts_with("oidc-exchange-cimd/"));
}

/// Counts calls and answers with a fixed client.
struct CountingResolver {
    calls: AtomicUsize,
}

#[async_trait]
impl ClientResolver for CountingResolver {
    async fn resolve(&self, client_id: &str) -> Result<Option<ResolvedClient>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(Some(ResolvedClient {
            client_id: client_id.to_string(),
            client_name: "dynamic".to_string(),
            client_uri: None,
            logo_uri: None,
            redirect_uris: vec!["https://dynamic.example/cb".to_string()],
            token_endpoint_auth_method: TokenEndpointAuthMethod::None,
        }))
    }
}

#[tokio::test]
async fn composite_prefers_static_clients_and_sends_only_urls_to_cimd() {
    use oidc_exchange_core::config::{OAuth21ClientConfig, OAuth21Config};

    let mut oauth21 = OAuth21Config::default();
    for (name, client_id) in [("pinned", CLIENT_ID), ("plain", "mcp-inspector")] {
        oauth21.clients.insert(
            name.to_string(),
            OAuth21ClientConfig {
                client_id: client_id.to_string(),
                client_name: format!("static {name}"),
                client_uri: None,
                logo_uri: None,
                redirect_uris: vec!["https://static.example/cb".to_string()],
                token_endpoint_auth_method: TokenEndpointAuthMethod::None,
            },
        );
    }
    let dynamic = Arc::new(CountingResolver {
        calls: AtomicUsize::new(0),
    });
    let composite = CompositeClientResolver::new(
        StaticClientResolver::new(&oauth21),
        dynamic.clone() as Arc<dyn ClientResolver>,
    );

    let pinned = composite
        .resolve(CLIENT_ID)
        .await
        .expect("ok")
        .expect("static");
    assert_eq!(
        pinned.client_name, "static pinned",
        "static wins for an https key"
    );
    let plain = composite
        .resolve("mcp-inspector")
        .await
        .expect("ok")
        .expect("static");
    assert_eq!(plain.client_name, "static plain");
    assert_eq!(composite.resolve("unknown-client").await.expect("ok"), None);
    assert_eq!(dynamic.calls.load(Ordering::SeqCst), 0);

    let dynamic_client = composite
        .resolve("https://other.example/c.json")
        .await
        .expect("ok")
        .expect("dynamic");
    assert_eq!(dynamic_client.client_name, "dynamic");
    assert_eq!(dynamic.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn composite_surfaces_cimd_rejections_unchanged() {
    let resolver =
        CimdClientResolver::with_dns_lookup(&config(), ScriptedDns::public()).expect("builds");
    let composite = CompositeClientResolver::new(
        StaticClientResolver::default(),
        Arc::new(resolver) as Arc<dyn ClientResolver>,
    );
    match composite.resolve("https://127.0.0.1/x").await {
        Err(Error::CimdRejected { reason, .. }) => {
            assert_eq!(reason, CimdRejectionReason::SsrfBlocked);
        }
        other => panic!("expected CimdRejected, got {other:?}"),
    }
}
