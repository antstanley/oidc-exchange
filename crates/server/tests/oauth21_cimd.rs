//! HTTP surface of CIMD client resolution
//! (`2026-12-01-oauth21_cimd_resolver.md` → 04-http-api): the RFC 8414
//! `client_id_metadata_document_supported` advertisement, and the direct,
//! non-redirecting `400 invalid_client` with one fixed description for every
//! CIMD refusal at `GET /authorize` — with its mandatory `CimdFetchRejected`
//! audit event — over the production routers.
//!
//! Most `/authorize` cases drive `MockClientResolver`; the pre-network
//! refusals (`invalid_url`, literal-IP `ssrf_blocked`) also run through the
//! real `CompositeClientResolver` + `CimdClientResolver`, which refuse them
//! without any I/O.

use std::collections::HashMap;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, Request, Response, StatusCode};
use axum::Router;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tower::ServiceExt;

use oidc_exchange::bootstrap::build_routers;
use oidc_exchange_adapters::cimd::{CimdClientResolver, CompositeClientResolver};
use oidc_exchange_adapters::static_clients::StaticClientResolver;
use oidc_exchange_core::config::{Config, RawConfig};
use oidc_exchange_core::domain::{AuditEvent, AuditEventType, CimdRejectionReason};
use oidc_exchange_core::ports::{ClientResolver, IdentityProvider};
use oidc_exchange_core::service::AppService;
use oidc_exchange_test_utils::{
    mock_resolved_client, MockAuditLog, MockClientResolver, MockIdentityProvider, MockKeyManager,
    MockRateLimiter, MockRepository, MockUserSync,
};

const ISSUER: &str = "https://auth.example.com";
const MCP: &str = "https://mcp.example.com";
const PROVIDER: &str = "corp";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-cimdhttp";
const STATIC_ID: &str = "claude-desktop";
const STATIC_REDIRECT: &str = "http://127.0.0.1:8765/callback";
const STATIC_URL_ID: &str = "https://static.example.com/client.json";
const STATIC_URL_REDIRECT: &str = "https://static.example.com/cb";
const CIMD_ID: &str = "https://app.example.com/oauth/client.json";
const CIMD_REDIRECT: &str = "http://127.0.0.1/cb";
const INVALID_CLIENT_DESCRIPTION: &str = "client authentication or identification failed";
const BODY_SENTINEL: &str = "CIMD-BODY-SENTINEL-c0ffee";
const INTERNAL_IP: &str = "10.13.37.42";

fn raw_config(cimd_enabled: bool) -> RawConfig {
    let mut raw: RawConfig = toml::from_str(include_str!("../../../config/default.toml"))
        .expect("default config parses");
    raw.server.issuer = ISSUER.to_string();
    raw.server.role = "all".to_string();
    raw.audit.emit_threshold = "debug".to_string();
    raw.oauth21 = toml::from_str(&format!(
        r#"
enabled = true
upstream_provider = "{PROVIDER}"
upstream_redirect_uri = "{ISSUER}/callback"
consent_url = "https://auth.example.com/oauth/consent"

[cimd]
enabled = {cimd_enabled}

[resources.mcp]
uri = "{MCP}"
scopes = ["mcp:read"]

[clients.desktop]
client_id = "{STATIC_ID}"
client_name = "Claude Desktop"
redirect_uris = ["{STATIC_REDIRECT}"]

[clients.pinned]
client_id = "{STATIC_URL_ID}"
client_name = "Pinned"
redirect_uris = ["{STATIC_URL_REDIRECT}"]
"#
    ))
    .expect("oauth21 fixture parses");
    raw.providers.insert(
        PROVIDER.to_string(),
        toml::from_str(
            r#"
adapter = "oidc"
issuer = "https://login.corp.example.com"
client_id = "upstream-client"
"#,
        )
        .expect("provider fixture parses"),
    );
    raw
}

fn config(cimd_enabled: bool) -> Config {
    Config::resolve(raw_config(cimd_enabled)).expect("test config resolves")
}

struct Plane {
    public: Router,
    repo: MockRepository,
    audit: MockAuditLog,
}

fn plane_with(config: Config, resolver: Box<dyn ClientResolver>) -> Plane {
    let repo = MockRepository::new();
    let audit = MockAuditLog::new();
    let provider = MockIdentityProvider::new(PROVIDER);
    let mut providers: HashMap<String, Box<dyn IdentityProvider>> = HashMap::new();
    providers.insert(PROVIDER.to_string(), Box::new(provider));
    let service = AppService::new(
        Box::new(repo.clone()),
        Box::new(repo.clone()),
        Box::new(MockKeyManager::new()),
        Box::new(audit.clone()),
        Box::new(MockUserSync::new()),
        Box::new(MockRateLimiter::new()),
        providers,
        resolver,
        config.clone(),
    );
    let routers = build_routers(&config, service).expect("routers build");
    Plane {
        public: routers.public.expect("public plane"),
        repo,
        audit,
    }
}

/// A plane over a `MockClientResolver` that knows all three clients.
fn mock_plane(config: Config) -> (Plane, MockClientResolver) {
    let resolver = MockClientResolver::new()
        .with_client(mock_resolved_client(STATIC_ID, &[STATIC_REDIRECT]))
        .with_client(mock_resolved_client(STATIC_URL_ID, &[STATIC_URL_REDIRECT]))
        .with_client(mock_resolved_client(CIMD_ID, &[CIMD_REDIRECT]));
    (plane_with(config, Box::new(resolver.clone())), resolver)
}

/// A plane over the production resolvers `build_client_resolver` composes.
fn production_plane(config: Config) -> Plane {
    let static_clients = StaticClientResolver::new(&config.oauth21);
    let resolver: Box<dyn ClientResolver> = if config.oauth21.cimd.enabled {
        let cimd = CimdClientResolver::new(&config.oauth21.cimd).expect("cimd resolver builds");
        Box::new(CompositeClientResolver::new(static_clients, Arc::new(cimd)))
    } else {
        Box::new(static_clients)
    };
    plane_with(config, resolver)
}

async fn send(app: &Router, uri: &str) -> Response<Body> {
    app.clone()
        .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
        .await
        .expect("infallible")
}

fn percent_encode(value: &str) -> String {
    value
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

fn authorize_uri(client_id: &str, redirect_uri: &str) -> String {
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(VERIFIER.as_bytes()));
    let query: Vec<String> = [
        ("client_id", client_id),
        ("redirect_uri", redirect_uri),
        ("response_type", "code"),
        ("state", "xyz"),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
        ("resource", MCP),
        ("scope", "mcp:read"),
    ]
    .iter()
    .map(|(k, v)| format!("{k}={}", percent_encode(v)))
    .collect();
    format!("/authorize?{}", query.join("&"))
}

/// The one CIMD refusal response: direct `400`, `no-store`, no `Location`,
/// and exactly the fixed `invalid_client` envelope — so no resolver detail,
/// body byte, or internal address can cross the HTTP boundary.
async fn assert_fixed_invalid_client(response: Response<Body>, what: &str) {
    assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{what}");
    assert!(
        response.headers().get(header::LOCATION).is_none(),
        "{what}: never redirects"
    );
    assert_eq!(
        response
            .headers()
            .get(header::CACHE_CONTROL)
            .map(|v| v.as_bytes()),
        Some(&b"no-store"[..]),
        "{what}: Cache-Control"
    );
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8_lossy(&bytes);
    for sentinel in [BODY_SENTINEL, INTERNAL_IP] {
        assert!(!text.contains(sentinel), "{what}: body leaks {sentinel:?}");
    }
    let body: Value = serde_json::from_slice(&bytes).expect("JSON envelope");
    assert_eq!(
        body,
        json!({"error": "invalid_client", "error_description": INVALID_CLIENT_DESCRIPTION}),
        "{what}"
    );
}

async fn cimd_events(audit: &MockAuditLog) -> Vec<AuditEvent> {
    audit
        .events()
        .await
        .into_iter()
        .filter(|e| e.event_type == AuditEventType::CimdFetchRejected)
        .collect()
}

fn assert_event_reason(event: &AuditEvent, reason: CimdRejectionReason, client_id: &str) {
    assert_eq!(event.detail["reason"], json!(reason.as_str()));
    assert_eq!(event.detail["client_id"], json!(client_id));
    assert_eq!(
        event.detail.len(),
        2,
        "detail is exactly reason + client_id"
    );
    let serialized = serde_json::to_string(event).unwrap();
    for sentinel in [BODY_SENTINEL, INTERNAL_IP] {
        assert!(
            !serialized.contains(sentinel),
            "audit event leaks {sentinel:?}: {serialized}"
        );
    }
}

// ---------------------------------------------------------------------------
// RFC 8414 advertisement
// ---------------------------------------------------------------------------

#[tokio::test]
async fn metadata_omits_the_cimd_flag_when_disabled_and_sets_it_when_enabled() {
    let (disabled, _) = mock_plane(config(false));
    let response = send(&disabled.public, "/.well-known/oauth-authorization-server").await;
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(
        body.get("client_id_metadata_document_supported").is_none(),
        "omitted, never false, when disabled: {body}"
    );

    let (enabled, _) = mock_plane(config(true));
    let response = send(&enabled.public, "/.well-known/oauth-authorization-server").await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get(header::CACHE_CONTROL).unwrap(),
        "public, max-age=300"
    );
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["client_id_metadata_document_supported"], json!(true));
    assert_eq!(body["issuer"], ISSUER);
}

#[tokio::test]
async fn openid_configuration_never_carries_the_cimd_flag() {
    let (plane, _) = mock_plane(config(true));
    let response = send(&plane.public, "/.well-known/openid-configuration").await;
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(body.get("client_id_metadata_document_supported").is_none());
}

// ---------------------------------------------------------------------------
// /authorize refusals
// ---------------------------------------------------------------------------

#[tokio::test]
async fn every_cimd_rejection_is_a_fixed_direct_400_with_an_exact_audit_reason() {
    let (plane, resolver) = mock_plane(config(true));
    for reason in CimdRejectionReason::ALL {
        let detail = format!("{} ({BODY_SENTINEL} via {INTERNAL_IP})", reason.as_str());
        resolver.set_cimd_rejection(Some((reason, &detail)));
        let response = send(&plane.public, &authorize_uri(CIMD_ID, CIMD_REDIRECT)).await;
        assert_fixed_invalid_client(response, reason.as_str()).await;
        let events = cimd_events(&plane.audit).await;
        assert_event_reason(events.last().expect("audited"), reason, CIMD_ID);
    }
    assert_eq!(
        cimd_events(&plane.audit).await.len(),
        CimdRejectionReason::ALL.len()
    );
    assert!(plane.repo.get_all_auth_transactions().await.is_empty());
}

#[tokio::test]
async fn cimd_redirect_mismatch_is_invalid_client_but_static_mismatch_is_invalid_request() {
    let (plane, _) = mock_plane(config(true));

    let response = send(
        &plane.public,
        &authorize_uri(CIMD_ID, "https://evil.example.com/cb"),
    )
    .await;
    assert_fixed_invalid_client(response, "CIMD redirect mismatch").await;
    let events = cimd_events(&plane.audit).await;
    assert_eq!(events.len(), 1);
    assert_event_reason(
        &events[0],
        CimdRejectionReason::RedirectUriMismatch,
        CIMD_ID,
    );

    for (client_id, mismatch) in [
        (STATIC_ID, "http://127.0.0.1:9999/callback"),
        (STATIC_URL_ID, "https://static.example.com/other"),
    ] {
        let response = send(&plane.public, &authorize_uri(client_id, mismatch)).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{client_id}");
        assert!(response.headers().get(header::LOCATION).is_none());
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["error"], "invalid_request", "{client_id}");
    }
    assert_eq!(
        cimd_events(&plane.audit).await.len(),
        1,
        "static mismatches never audit as CIMD"
    );

    // The RFC 8252 loopback port flexibility admits the CIMD client.
    let response = send(
        &plane.public,
        &authorize_uri(CIMD_ID, "http://127.0.0.1:50123/cb"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FOUND);
}

#[tokio::test]
async fn enforce_mode_audit_failure_still_yields_400_invalid_client() {
    let mut raw = raw_config(true);
    raw.audit.durability = "enforce".to_string();
    let (plane, resolver) = mock_plane(Config::resolve(raw).expect("resolves"));
    plane.audit.set_fail_mode(true).await;

    let response = send(
        &plane.public,
        &authorize_uri(CIMD_ID, "https://evil.example.com/cb"),
    )
    .await;
    assert_fixed_invalid_client(response, "enforce: redirect mismatch").await;

    resolver.set_cimd_rejection(Some((CimdRejectionReason::SsrfBlocked, "blocked")));
    let response = send(&plane.public, &authorize_uri(CIMD_ID, CIMD_REDIRECT)).await;
    assert_fixed_invalid_client(response, "enforce: ssrf_blocked").await;
    assert!(plane.repo.get_all_auth_transactions().await.is_empty());
}

// ---------------------------------------------------------------------------
// Production resolvers
// ---------------------------------------------------------------------------

#[tokio::test]
async fn static_https_client_resolves_with_cimd_disabled() {
    let plane = production_plane(config(false));
    let response = send(
        &plane.public,
        &authorize_uri(STATIC_URL_ID, STATIC_URL_REDIRECT),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(plane.repo.get_all_auth_transactions().await.len(), 1);

    // Any other URL-shaped id is an unknown client: no fetch, no CIMD audit.
    let response = send(&plane.public, &authorize_uri(CIMD_ID, CIMD_REDIRECT)).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(response.headers().get(header::LOCATION).is_none());
    assert!(cimd_events(&plane.audit).await.is_empty());
}

#[tokio::test]
async fn real_resolver_pre_network_refusals_are_fixed_400s_with_exact_reasons() {
    let plane = production_plane(config(true));

    // A static `https://` key still wins over CIMD.
    let response = send(
        &plane.public,
        &authorize_uri(STATIC_URL_ID, STATIC_URL_REDIRECT),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FOUND);

    let cases = [
        (
            "https://app.example.com/client.json?v=1",
            CimdRejectionReason::InvalidUrl,
        ),
        (
            "http://app.example.com/client.json",
            CimdRejectionReason::InvalidUrl,
        ),
        ("https://app.example.com/", CimdRejectionReason::InvalidUrl),
        (
            "https://127.0.0.1/client.json",
            CimdRejectionReason::SsrfBlocked,
        ),
        (
            "https://0x7f.0.0.1/client.json",
            CimdRejectionReason::SsrfBlocked,
        ),
        (
            "https://[::ffff:10.0.0.1]/client.json",
            CimdRejectionReason::SsrfBlocked,
        ),
        (
            "https://169.254.169.254/latest",
            CimdRejectionReason::SsrfBlocked,
        ),
    ];
    for (client_id, reason) in cases {
        let response = send(&plane.public, &authorize_uri(client_id, CIMD_REDIRECT)).await;
        assert_fixed_invalid_client(response, client_id).await;
        let events = cimd_events(&plane.audit).await;
        let event = events.last().expect("audited");
        assert_eq!(
            event.detail["reason"],
            json!(reason.as_str()),
            "{client_id}"
        );
    }
    assert_eq!(cimd_events(&plane.audit).await.len(), cases.len());
    assert_eq!(
        plane.repo.get_all_auth_transactions().await.len(),
        1,
        "only the static client started a transaction"
    );
}
