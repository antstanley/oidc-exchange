//! CIMD wiring in `oauth_authorize` (`2026-12-01-oauth21_cimd_resolver.md` →
//! 03-service-flows, CIMD client resolution steps 8–9): resolver
//! `CimdRejected` refusals and CIMD `redirect_uri` mismatches are audited as
//! `CimdFetchRejected` and answered `InvalidClient`, never redirected, even
//! when an enforce-mode audit sink fails; static clients keep #82's exact
//! `redirect_uri` rule and `invalid_request`.

use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::Value;
use sha2::{Digest, Sha256};

use oidc_exchange_core::config::{Config, RawConfig};
use oidc_exchange_core::domain::{
    AuditEvent, AuditEventType, AuditFailure, AuditOutcome, AuditSeverity, CimdRejectionReason,
    ClientAddr,
};
use oidc_exchange_core::error::Error;
use oidc_exchange_core::ports::IdentityProvider;
use oidc_exchange_core::secret::Secret;
use oidc_exchange_core::service::oauth21::{
    AuthorizeOutcome, AuthorizeRequest, OAuthCodeExchangeRequest,
};
use oidc_exchange_core::service::AppService;
use oidc_exchange_test_utils::{
    mock_resolved_client, MockAuditLog, MockClientResolver, MockIdentityProvider, MockKeyManager,
    MockRateLimiter, MockRepository, MockUserSync,
};

const ISSUER: &str = "https://auth.example.com";
const MCP: &str = "https://mcp.example.com";
const PROVIDER: &str = "corp";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-cimd";
/// A configured `[oauth21.clients.*]` entry with a non-URL id.
const STATIC_ID: &str = "claude-desktop";
const STATIC_REDIRECT: &str = "http://127.0.0.1:8765/callback";
/// A configured `[oauth21.clients.*]` entry whose id is an `https://` URL.
const STATIC_URL_ID: &str = "https://static.example.com/client.json";
const STATIC_URL_REDIRECT: &str = "https://static.example.com/cb";
/// A URL-shaped id with no static entry: resolved through CIMD.
const CIMD_ID: &str = "https://app.example.com/oauth/client.json";
const CIMD_REDIRECT: &str = "http://127.0.0.1/cb";
/// Strings a hostile metadata host or the network path could plant; none
/// may reach an audit event.
const BODY_SENTINEL: &str = "CIMD-BODY-SENTINEL-7f3a";
const INTERNAL_IP: &str = "10.13.37.42";

fn challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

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
consent_url = "https://app.example.com/oauth/consent"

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
    Config::resolve(raw_config(cimd_enabled)).expect("cimd test config resolves")
}

struct Harness {
    service: AppService,
    repo: MockRepository,
    audit: MockAuditLog,
    provider: MockIdentityProvider,
    resolver: MockClientResolver,
}

impl Harness {
    /// The mock resolver knows all three clients; which branch
    /// `oauth_authorize` takes is decided by the config alone.
    fn new(config: Config) -> Self {
        let repo = MockRepository::new();
        let audit = MockAuditLog::new();
        let provider = MockIdentityProvider::new(PROVIDER);
        let resolver = MockClientResolver::new()
            .with_client(mock_resolved_client(STATIC_ID, &[STATIC_REDIRECT]))
            .with_client(mock_resolved_client(STATIC_URL_ID, &[STATIC_URL_REDIRECT]))
            .with_client(mock_resolved_client(CIMD_ID, &[CIMD_REDIRECT]));
        let mut providers: HashMap<String, Box<dyn IdentityProvider>> = HashMap::new();
        providers.insert(PROVIDER.to_string(), Box::new(provider.clone()));
        let service = AppService::new(
            Box::new(repo.clone()),
            Box::new(repo.clone()),
            Box::new(MockKeyManager::new()),
            Box::new(audit.clone()),
            Box::new(MockUserSync::new()),
            Box::new(MockRateLimiter::new()),
            providers,
            Box::new(resolver.clone()),
            config,
        );
        Self {
            service,
            repo,
            audit,
            provider,
            resolver,
        }
    }

    async fn cimd_events(&self) -> Vec<AuditEvent> {
        self.audit
            .events()
            .await
            .into_iter()
            .filter(|e| e.event_type == AuditEventType::CimdFetchRejected)
            .collect()
    }

    async fn assert_nothing_started(&self) {
        assert!(self.repo.get_all_auth_transactions().await.is_empty());
        assert!(self.provider.authorization_requests().is_empty());
        assert!(self
            .audit
            .events()
            .await
            .iter()
            .all(|e| e.event_type != AuditEventType::OauthAuthorizeStarted));
    }
}

fn request(client_id: &str, redirect_uri: &str) -> AuthorizeRequest {
    let challenge = challenge(VERIFIER);
    AuthorizeRequest {
        params: [
            ("client_id", client_id),
            ("redirect_uri", redirect_uri),
            ("response_type", "code"),
            ("state", "client-state"),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
            ("resource", MCP),
            ("scope", "mcp:read"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect(),
        client_addr: ClientAddr::Peer(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))),
        user_agent: Some("cimd-test-agent/1.0".to_string()),
    }
}

/// The one `CimdFetchRejected` event shape: Warning, the closed failure
/// outcome, request context, and exactly `{reason, client_id}` in detail.
fn assert_cimd_event(event: &AuditEvent, reason: CimdRejectionReason, client_id: &str) {
    assert_eq!(event.event_type, AuditEventType::CimdFetchRejected);
    assert_eq!(event.severity, AuditSeverity::Warning);
    assert_eq!(
        event.outcome,
        AuditOutcome::Failure(AuditFailure::CimdFetchRejected)
    );
    assert_eq!(event.actor, None);
    assert_eq!(event.provider, None);
    assert_eq!(event.ip_address.as_deref(), Some("203.0.113.9"));
    assert_eq!(event.user_agent.as_deref(), Some("cimd-test-agent/1.0"));
    assert_eq!(
        event.detail.keys().cloned().collect::<BTreeSet<_>>(),
        BTreeSet::from(["client_id".to_string(), "reason".to_string()])
    );
    assert_eq!(
        event.detail["reason"],
        Value::String(reason.as_str().to_string()),
        "exact detail.reason"
    );
    assert_eq!(
        event.detail["client_id"],
        Value::String(client_id.to_string())
    );
    let serialized = serde_json::to_string(event).expect("event serializes");
    for sentinel in [BODY_SENTINEL, INTERNAL_IP] {
        assert!(
            !serialized.contains(sentinel),
            "audit event must not carry {sentinel:?}: {serialized}"
        );
    }
}

#[tokio::test]
async fn every_resolver_rejection_is_audited_and_answered_invalid_client() {
    let h = Harness::new(config(true));
    for reason in CimdRejectionReason::ALL {
        let detail = format!(
            "{} (upstream said {BODY_SENTINEL} from {INTERNAL_IP})",
            reason.as_str()
        );
        h.resolver.set_cimd_rejection(Some((reason, &detail)));
        let result = h
            .service
            .oauth_authorize(request(CIMD_ID, CIMD_REDIRECT))
            .await;
        match result {
            Err(Error::InvalidClient { reason: got }) => assert_eq!(got, detail),
            Err(other) => panic!("{reason:?}: expected InvalidClient, got {other:?}"),
            Ok(_) => panic!("{reason:?}: expected InvalidClient, got a redirect"),
        }
        let events = h.cimd_events().await;
        let event = events.last().expect("CimdFetchRejected emitted");
        assert_cimd_event(event, reason, CIMD_ID);
    }
    assert_eq!(h.cimd_events().await.len(), CimdRejectionReason::ALL.len());
    h.assert_nothing_started().await;
}

#[tokio::test]
async fn cimd_redirect_uri_uses_loopback_port_flexibility() {
    let h = Harness::new(config(true));
    // Registered `http://127.0.0.1/cb`: any port on the same IP literal.
    let outcome = h
        .service
        .oauth_authorize(request(CIMD_ID, "http://127.0.0.1:54321/cb"))
        .await
        .expect("CIMD loopback redirect matches across ports");
    assert!(matches!(outcome, AuthorizeOutcome::Upstream { .. }));
    let txs = h.repo.get_all_auth_transactions().await;
    assert_eq!(txs.len(), 1);
    assert_eq!(
        txs[0].redirect_uri, "http://127.0.0.1:54321/cb",
        "the actual requested port is snapshotted"
    );
    assert!(h.cimd_events().await.is_empty());
}

#[tokio::test]
async fn cimd_redirect_mismatch_is_invalid_client_and_audited() {
    for mismatch in [
        "http://127.0.0.1:54321/other",
        "http://[::1]:54321/cb",
        "http://127.0.0.2:54321/cb",
        "http://localhost/cb",
        "https://evil.example.com/cb",
    ] {
        let h = Harness::new(config(true));
        let result = h.service.oauth_authorize(request(CIMD_ID, mismatch)).await;
        assert!(
            matches!(result, Err(Error::InvalidClient { .. })),
            "{mismatch}: CIMD mismatch is invalid_client"
        );
        let events = h.cimd_events().await;
        assert_eq!(events.len(), 1, "{mismatch}");
        assert_cimd_event(
            &events[0],
            CimdRejectionReason::RedirectUriMismatch,
            CIMD_ID,
        );
        h.assert_nothing_started().await;
    }
}

#[tokio::test]
async fn static_client_mismatch_stays_invalid_request_with_cimd_enabled() {
    let h = Harness::new(config(true));
    for (client_id, mismatch) in [
        // A non-URL static id: exact match, no loopback port flexibility.
        (STATIC_ID, "http://127.0.0.1:9999/callback"),
        // An `https://` static id is still static: #82's rule, no CIMD audit.
        (STATIC_URL_ID, "https://static.example.com/cb/"),
    ] {
        let result = h
            .service
            .oauth_authorize(request(client_id, mismatch))
            .await;
        assert!(
            matches!(result, Err(Error::InvalidRequest { .. })),
            "{client_id}: static mismatch is invalid_request"
        );
    }
    assert!(
        h.audit.events().await.is_empty(),
        "no CIMD audit for static clients"
    );
    h.assert_nothing_started().await;
}

#[tokio::test]
async fn cimd_disabled_keeps_exact_matching_and_resolves_static_https_clients() {
    let h = Harness::new(config(false));
    let outcome = h
        .service
        .oauth_authorize(request(STATIC_URL_ID, STATIC_URL_REDIRECT))
        .await
        .expect("static https client resolves with CIMD disabled");
    assert!(matches!(outcome, AuthorizeOutcome::Upstream { .. }));

    // With CIMD disabled no client takes the CIMD branch: a near-miss is
    // #82's exact-match `invalid_request` and is never audited as CIMD.
    let result = h
        .service
        .oauth_authorize(request(CIMD_ID, "http://127.0.0.1:54321/cb"))
        .await;
    assert!(matches!(result, Err(Error::InvalidRequest { .. })));
    assert!(h.cimd_events().await.is_empty());
}

#[tokio::test]
async fn enforce_mode_audit_failure_still_answers_invalid_client() {
    let mut raw = raw_config(true);
    raw.audit.durability = "enforce".to_string();
    let h = Harness::new(Config::resolve(raw).expect("resolves"));
    h.audit.set_fail_mode(true).await;

    let mismatch = h
        .service
        .oauth_authorize(request(CIMD_ID, "https://evil.example.com/cb"))
        .await;
    assert!(
        matches!(mismatch, Err(Error::InvalidClient { .. })),
        "redirect mismatch stays invalid_client under an enforce-mode audit failure"
    );

    for reason in CimdRejectionReason::ALL {
        h.resolver.set_cimd_rejection(Some((reason, "refused")));
        let result = h
            .service
            .oauth_authorize(request(CIMD_ID, CIMD_REDIRECT))
            .await;
        assert!(
            matches!(result, Err(Error::InvalidClient { .. })),
            "{reason:?}: an audit-sink failure must not replace invalid_client"
        );
    }
    assert!(h.repo.get_all_auth_transactions().await.is_empty());
    assert!(h.provider.authorization_requests().is_empty());
}

#[tokio::test]
async fn token_endpoint_never_consults_the_client_resolver() {
    let h = Harness::new(config(true));
    let result = h
        .service
        .oauth_exchange_code(OAuthCodeExchangeRequest {
            code: Secret::new("unknown-code".to_string()),
            code_verifier: Secret::new(VERIFIER.to_string()),
            redirect_uri: CIMD_REDIRECT.to_string(),
            client_id: CIMD_ID.to_string(),
            resource: MCP.to_string(),
            client_addr: ClientAddr::default(),
            user_agent: None,
            device_id: None,
            location: None,
        })
        .await;
    assert!(matches!(result, Err(Error::InvalidGrant { .. })));
    assert_eq!(h.resolver.resolve_calls(), 0, "/token issues no CIMD fetch");
}
