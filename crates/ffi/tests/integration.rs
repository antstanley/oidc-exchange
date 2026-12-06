#![allow(deprecated)]

use std::process::Command;

use oidc_exchange_ffi::{OidcExchange, TransportHints, WireRequest};

fn wire(method: &str, raw_path: &[u8]) -> WireRequest {
    WireRequest {
        method: method.to_string(),
        raw_path: raw_path.to_vec(),
        query: None,
        headers: vec![],
        body: vec![],
        hints: TransportHints { path_is_raw: true },
        location: None,
        peer_address: None,
    }
}

/// Generate an Ed25519 PEM key file at the given path using `openssl`.
fn setup_test_key(path: &std::path::Path) {
    let status = Command::new("openssl")
        .args(["genpkey", "-algorithm", "Ed25519", "-out"])
        .arg(path)
        .status()
        .expect("failed to run openssl");
    assert!(status.success(), "openssl genpkey failed");
}

/// Return a minimal TOML config string that uses sqlite, local key manager,
/// and noop audit.
fn minimal_config(key_path: &str, db_path: &str) -> String {
    format!(
        r#"
[server]
issuer = "https://auth.test.com"
role = "exchange"

[registration]
mode = "open"

[repository]
adapter = "sqlite"

[repository.sqlite]
path = "{db_path}"

[key_manager]
adapter = "local"

[key_manager.local]
private_key_path = "{key_path}"
algorithm = "EdDSA"
kid = "test-key-1"

[audit]
adapter = "noop"

[telemetry]
enabled = false
"#
    )
}

/// Per-test helper that creates a temp dir with the key and db, returning the
/// `OidcExchange` instance and the temp dir (so it stays alive for the test).
fn setup() -> (OidcExchange, tempfile::TempDir) {
    setup_with(|config| config)
}

fn setup_with(edit: impl FnOnce(String) -> String) -> (OidcExchange, tempfile::TempDir) {
    let tmp = tempfile::tempdir().expect("failed to create temp dir");
    let key_path = tmp.path().join("test-key.pem");
    let db_path = tmp.path().join("test.db");

    setup_test_key(&key_path);

    let config = edit(minimal_config(
        key_path.to_str().unwrap(),
        db_path.to_str().unwrap(),
    ));

    let exchange = OidcExchange::new(&config).expect("failed to create OidcExchange");
    (exchange, tmp)
}

#[test]
fn test_health_endpoint() {
    let (exchange, _tmp) = setup();

    let resp = exchange
        .handle_request("GET", "/health", vec![], vec![])
        .expect("handle_request failed");

    assert_eq!(resp.status, 200);
}

#[test]
fn test_jwks_endpoint() {
    let (exchange, _tmp) = setup();

    let resp = exchange
        .handle_request("GET", "/keys", vec![], vec![])
        .expect("handle_request failed");

    assert_eq!(resp.status, 200);

    let body: serde_json::Value =
        serde_json::from_slice(&resp.body).expect("response body is not valid JSON");

    let keys = body.get("keys").expect("missing 'keys' field");
    let keys_arr = keys.as_array().expect("'keys' is not an array");
    assert!(!keys_arr.is_empty(), "keys array should not be empty");
}

#[test]
fn test_openid_discovery() {
    let (exchange, _tmp) = setup();

    #[allow(deprecated)]
    let resp = exchange
        .handle_request("GET", "/.well-known/openid-configuration", vec![], vec![])
        .expect("handle_request failed");

    assert_eq!(resp.status, 200);

    let body: serde_json::Value =
        serde_json::from_slice(&resp.body).expect("response body is not valid JSON");

    let issuer = body
        .get("issuer")
        .expect("missing 'issuer' field")
        .as_str()
        .expect("issuer is not a string");

    assert_eq!(issuer, "https://auth.test.com");
}

#[test]
fn test_invalid_config() {
    match OidcExchange::new("this is not valid toml {{{") {
        Err(err) => assert_eq!(err.code, "CONFIG_ERROR"),
        Ok(_) => panic!("expected error for invalid TOML"),
    }
}

/// Well-formed TOML with a semantically invalid field (an unknown
/// `server.role`) must be rejected by load-time validation at construction,
/// not merely at parse time, and never reach request handling.
#[test]
fn test_invalid_role_rejected_at_construction() {
    let config = r#"
[server]
issuer = "https://auth.test.com"
role = "exchang"

[registration]
mode = "open"
"#;

    match OidcExchange::new(config) {
        Err(err) => {
            assert_eq!(err.code, "CONFIG_ERROR");
            assert!(
                err.message.contains("role"),
                "error message should name the offending field, got: {}",
                err.message
            );
        }
        Ok(_) => panic!("expected CONFIG_ERROR for an invalid server.role"),
    }
}

/// The same validation applies through `from_file`: an invalid config on
/// disk is rejected before `OidcExchange` is constructed.
#[test]
fn test_invalid_config_rejected_via_from_file() {
    let tmp = tempfile::tempdir().expect("failed to create temp dir");
    let config_path = tmp.path().join("bad-config.toml");
    std::fs::write(
        &config_path,
        r#"
[server]
role = "not-a-real-role"
"#,
    )
    .expect("failed to write config file");

    match OidcExchange::from_file(config_path.to_str().unwrap()) {
        Err(err) => assert_eq!(err.code, "CONFIG_ERROR"),
        Ok(_) => panic!("expected CONFIG_ERROR for an invalid server.role via from_file"),
    }
}

/// A valid config, by contrast, must still construct successfully — the
/// negative-space tests above only prove half the contract without this
/// counterpart.
#[test]
fn test_valid_config_constructs_successfully() {
    let (_exchange, _tmp) = setup();
}

/// File-backed construction uses the same resolver as string-backed
/// construction, so the same valid fixture is accepted by both entry points.
#[test]
fn test_valid_config_constructs_via_from_file() {
    let tmp = tempfile::tempdir().expect("failed to create temp dir");
    let key_path = tmp.path().join("test-key.pem");
    let db_path = tmp.path().join("test.db");
    let config_path = tmp.path().join("valid-config.toml");
    setup_test_key(&key_path);
    std::fs::write(
        &config_path,
        minimal_config(
            key_path.to_str().expect("UTF-8 key path"),
            db_path.to_str().expect("UTF-8 database path"),
        ),
    )
    .expect("failed to write config file");

    let exchange = OidcExchange::from_file(config_path.to_str().expect("UTF-8 config path"));

    assert!(exchange.is_ok(), "valid file config must construct");
}

#[test]
fn test_invalid_method() {
    let (exchange, _tmp) = setup();

    #[allow(deprecated)]
    match exchange.handle_request("NOT A METHOD", "/health", vec![], vec![]) {
        Ok(resp) => assert_eq!(resp.status, 400),
        Err(err) => panic!("invalid method has HTTP meaning, got boundary error: {err}"),
    }
}

#[test]
#[cfg(feature = "conformance")]
fn async_wire_normalises_empty_path_and_separate_query() {
    let (exchange, _tmp) = setup();
    let mut request = wire("GET", b"");
    request.query = Some(b"check=1".to_vec());
    let response = exchange
        .runtime_handle_for_conformance(request)
        .expect("wire request must produce a response");
    assert_eq!(response.status, 404);
}

#[test]
#[cfg(feature = "conformance")]
fn async_wire_preserves_encoded_delimiters_as_path_data() {
    let (exchange, _tmp) = setup();
    for path in [b"/a%2Fb".as_slice(), b"/a%3Fb", b"/a%23b", b"/a/%2E%2E/b"] {
        let response = exchange
            .runtime_handle_for_conformance(wire("GET", path))
            .expect("encoded path must produce a response");
        assert_eq!(response.status, 404, "path={path:?}");
    }
}

#[test]
#[cfg(feature = "conformance")]
fn async_wire_rejects_non_origin_form_and_invalid_method_as_400() {
    let (exchange, _tmp) = setup();
    for mut request in [
        wire("GET", b"relative"),
        wire("GET", b"//authority/path"),
        wire("NOT A METHOD", b"/health"),
    ] {
        let response = exchange
            .runtime_handle_for_conformance(request.clone())
            .expect("shaping failure must be an HTTP response");
        assert_eq!(response.status, 400);
        request.raw_path = b"/health".to_vec();
    }
}

#[test]
#[cfg(feature = "conformance")]
fn async_wire_drops_invalid_headers_and_keeps_valid_duplicates() {
    let (exchange, _tmp) = setup();
    let mut request = wire("GET", b"/health");
    request.headers = vec![
        ("x-forwarded-for".into(), "192.0.2.1".into()),
        ("bad header".into(), "ignored".into()),
        ("x-forwarded-for".into(), "198.51.100.2".into()),
    ];
    let response = exchange
        .runtime_handle_for_conformance(request)
        .expect("invalid header must be dropped, not fatal");
    assert_eq!(response.status, 200);
}

#[test]
#[cfg(feature = "conformance")]
fn async_wire_enforces_published_body_limit_at_boundary() {
    let (exchange, _tmp) = setup();
    let limit = exchange.limits().max_body_bytes;
    assert_eq!(limit, 2 * 1024 * 1024);

    let mut at_limit = wire("POST", b"/token");
    at_limit.body = vec![b'x'; limit as usize];
    assert_ne!(
        exchange
            .runtime_handle_for_conformance(at_limit)
            .expect("at-limit body reaches router")
            .status,
        413
    );

    let mut over_limit = wire("POST", b"/token");
    over_limit.body = vec![b'x'; limit as usize + 1];
    assert_eq!(
        exchange
            .runtime_handle_for_conformance(over_limit)
            .expect("over-limit body yields response")
            .status,
        413
    );
}

#[test]
fn deprecated_shim_splits_only_first_query_delimiter() {
    let (exchange, _tmp) = setup();
    #[allow(deprecated)]
    let response = exchange
        .handle_request("GET", "/health?first=1?second=2", vec![], vec![])
        .expect("legacy shim must remain compatible");
    assert_eq!(response.status, 200);
}

/// Posts a form to `/token` with the given `Content-Length` and returns the status and body.
fn token_post_with_length(exchange: &OidcExchange, length: &str) -> (u16, Vec<u8>) {
    let mut request = wire("POST", b"/token");
    request.body = b"grant_type=bogus".to_vec();
    request.headers = vec![
        (
            "content-type".into(),
            "application/x-www-form-urlencoded".into(),
        ),
        ("content-length".into(), length.into()),
    ];
    let response = exchange.handle_blocking(request).expect("routes");
    (response.status, response.body)
}

#[test]
fn a_signed_content_length_is_refused_before_the_token_endpoint_sees_it() {
    let (exchange, _tmp) = setup();
    // The exact length reaches the endpoint, which reads the form and names the bad grant.
    let (status, body) = token_post_with_length(&exchange, "16");
    assert_eq!(status, 400);
    let body: serde_json::Value = serde_json::from_slice(&body).expect("token error is JSON");
    assert_eq!(body["error"], "unsupported_grant_type");
    // RFC 9110 §8.6 allows only digits, so these are refused at the boundary with an empty 400.
    for length in [
        "+16",
        " 16",
        "16 ",
        "1_6",
        "0x10",
        "16, 16",
        "\u{0661}\u{0666}",
    ] {
        assert_eq!(
            token_post_with_length(&exchange, length),
            (400, Vec::new()),
            "content-length {length:?}"
        );
    }
}

/// Sends a request with the given peer address and `X-Forwarded-For` header, and returns its status.
fn status_from(
    exchange: &OidcExchange,
    path: &str,
    peer_address: Option<&str>,
    forwarded_for: Option<&str>,
) -> u16 {
    let mut request = wire("POST", path.as_bytes());
    request.peer_address = peer_address.map(str::to_owned);
    request.headers = forwarded_for
        .map(|value| ("x-forwarded-for".to_owned(), value.to_owned()))
        .into_iter()
        .collect();
    exchange.handle_blocking(request).expect("routes").status
}

#[test]
fn a_spent_budget_refuses_only_the_peer_address_that_spent_it() {
    let (exchange, _tmp) = setup_with(|config| config + "[rate_limit]\nper_ip = 2\n");
    let post = |peer, forwarded| status_from(&exchange, "/token", peer, forwarded);

    // An untrusted peer cannot move to another budget with a forwarding header.
    assert_ne!(post(Some("198.51.100.1"), Some("203.0.113.1")), 429);
    assert_ne!(post(Some("198.51.100.1"), Some("203.0.113.2")), 429);
    assert_eq!(post(Some("198.51.100.1"), Some("203.0.113.3")), 429);

    assert_ne!(post(Some("198.51.100.2"), None), 429);
    assert_ne!(post(Some("2001:db8::1"), None), 429);
}

#[test]
fn an_absent_or_malformed_peer_address_is_never_limited() {
    let (exchange, _tmp) = setup_with(|config| config + "[rate_limit]\nper_ip = 1\n");
    for peer in [
        None,
        Some(""),
        Some("test-invoke-source-ip"),
        Some("198.51.100.1:443"),
        Some("198.51.100.1, 198.51.100.2"),
    ] {
        for _ in 0..3 {
            let status = status_from(&exchange, "/token", peer, Some("203.0.113.1"));
            assert_eq!(status, 400, "{peer:?} must reach the token handler");
        }
    }
}

#[test]
fn a_trusted_peer_is_limited_by_the_address_it_forwards() {
    let (exchange, _tmp) = setup_with(|config| {
        config.replace(
            "role = \"exchange\"",
            "role = \"exchange\"\ntrusted_proxies = [\"192.0.2.0/24\"]\ntrusted_proxy_hops = 2",
        ) + "[rate_limit]\nper_ip = 1\n"
    });
    // API Gateway behind CloudFront: the peer is the edge server, and API Gateway adds that same
    // address after the viewer's. The viewer wrote the first entry.
    let post = |peer, viewer| {
        let forwarded = format!("203.0.113.99, {viewer}, 192.0.2.7");
        status_from(&exchange, "/token", Some(peer), Some(&forwarded))
    };

    assert_ne!(post("192.0.2.7", "198.51.100.1"), 429);
    assert_ne!(post("192.0.2.7", "198.51.100.2"), 429);
    assert_eq!(post("192.0.2.8", "198.51.100.1"), 429);
    // The IPv4-mapped form that Node reports for a dual-stack socket is the same peer.
    assert_eq!(post("::ffff:192.0.2.7", "198.51.100.2"), 429);
}

#[test]
fn a_client_cannot_choose_its_address_with_extra_forwarding_lines() {
    let (exchange, _tmp) = setup_with(|config| {
        config.replace(
            "role = \"exchange\"",
            "role = \"exchange\"\ntrusted_proxies = [\"192.0.2.0/24\"]",
        ) + "[rate_limit]\nper_ip = 1\n"
    });
    // The client writes the first line, different each time; the proxy adds its own line with
    // the real address, as a Lambda multi-value header or Node's raw headers deliver it.
    let post = |client_line: String| {
        let mut request = wire("POST", b"/token");
        request.peer_address = Some("192.0.2.7".into());
        request.headers = vec![
            ("x-forwarded-for".into(), client_line),
            ("x-forwarded-for".into(), "198.51.100.1".into()),
        ];
        exchange.handle_blocking(request).expect("routes").status
    };
    assert_ne!(post("203.0.113.1".into()), 429);
    assert_eq!(post("203.0.113.2".into()), 429);
    assert_eq!(post(format!("{}, 203.0.113.3", "x".repeat(2_000))), 429);
}

/// The startup warning in `Routers::single_plane` says this lockout is inactive here.
#[test]
fn a_peer_address_does_not_turn_on_the_admin_lockout() {
    let (exchange, _tmp) = setup_with(|config| {
        config.replace("role = \"exchange\"", "role = \"admin\"")
            + "[internal_api]\nenabled = true\nauth_methods = [\"shared_secret\"]\n\
               shared_secret = \"correct-horse-battery-staple-0123456789\"\nmax_auth_failures = 1\n"
    });
    for _ in 0..3 {
        let status = status_from(&exchange, "/internal/users", Some("198.51.100.1"), None);
        assert_eq!(status, 401);
    }
}

/// The bindings report a start-up error as its message, the same text the
/// server binary prints after `Error: `, not the error value's `Debug` form.
/// The adapter-table check runs before any store is opened, so this needs no
/// DynamoDB.
#[test]
fn a_start_up_error_reaches_the_host_as_the_servers_message() {
    let config = "[server]\nrole = \"admin\"\n[repository]\nadapter = \"dynamodb\"\n";
    match OidcExchange::new(config) {
        Err(err) => {
            assert_eq!(err.code, "SERVICE_ERROR");
            assert_eq!(
                err.message,
                "config error: repository.adapter is 'dynamodb' but [repository.dynamodb] \
                 section is missing"
            );
        }
        Ok(_) => panic!("a dynamodb store without its table must not construct"),
    }
}
