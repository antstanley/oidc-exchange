//! OAuth 2.1 Authorization Server flows (`2026-12-01-oauth21_authorization_server.md`):
//! `oauth_authorize`, `oauth_callback`, the consent seam, `oauth_exchange_code`,
//! the `oauth21.enabled` refresh gate, and issuer/audience validation — all
//! over the shared mocks.

use oidc_exchange_core::time::{SignedDuration, Timestamp};
use std::cell::Cell;
use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::task::{Context, Poll, Waker};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::Value;
use sha2::{Digest, Sha256};

use oidc_exchange_core::config::{Config, RawConfig};
use oidc_exchange_core::domain::{
    is_valid_session_id, oauth21_digest, session_id_for_family, AccessTokenClaims, AuditEvent,
    AuditEventType, AuditFailure, AuditOutcome, AuditSeverity, AuthCodeConsumeResult,
    AuthTransactionState, ClientAddr, IdentityClaims, NarrowSessionScopesRequest, NewUser,
    OAuthApproveRequest, OAuthApproveResponse, OAuthDenyError, OAuthDenyRequest,
    OperatorAuthMechanism, OperatorPrincipal, SessionKind, TokenResponse, User, UserPatch,
    UserStatus,
};
use oidc_exchange_core::error::Error;
use oidc_exchange_core::ports::{IdentityProvider, KeyManager, SessionRepository, UserRepository};
use oidc_exchange_core::secret::Secret;
use oidc_exchange_core::service::exchange::{ExchangeCredential, ExchangeRequest};
use oidc_exchange_core::service::oauth21::{
    code_redemption_marker_key, parse_query, AuthorizeOutcome, AuthorizeRequest, CallbackOutcome,
    CallbackRequest, ConsentRedirect, OAuthCodeExchangeRequest,
};
use oidc_exchange_core::service::refresh::RefreshRequest;
use oidc_exchange_core::service::revoke::RevokeRequest;
use oidc_exchange_core::service::AppService;
use oidc_exchange_test_utils::telemetry::{
    assert_absent_plain_and_encoded, install_span_capture, SharedBuffer,
};
use oidc_exchange_test_utils::{
    mock_resolved_client, MockAuditLog, MockClientResolver, MockIdentityProvider, MockKeyManager,
    MockRateLimiter, MockRepository, MockUserSync, UserSyncCall,
};

const ISSUER: &str = "https://auth.example.com";
const MCP: &str = "https://mcp.example.com";
const FILES: &str = "https://files.example.com";
const CLIENT_ID: &str = "claude-desktop";
const REDIRECT_URI: &str = "http://127.0.0.1:8765/callback";
const CLIENT_STATE: &str = "client-state-1";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-verifier";
const PROVIDER: &str = "corp";

fn challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

fn raw_config() -> RawConfig {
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

[resources.mcp]
uri = "{MCP}"
refresh_token_ttl = "7d"
access_token_ttl = "5m"
scopes = ["mcp:read", "mcp:write"]

[resources.files]
uri = "{FILES}"
scopes = ["files:read"]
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

fn config() -> Config {
    Config::resolve(raw_config()).expect("oauth21 test config resolves")
}

struct Harness {
    service: AppService,
    repo: MockRepository,
    audit: MockAuditLog,
    provider: MockIdentityProvider,
    resolver: MockClientResolver,
    limiter: MockRateLimiter,
    user_sync: MockUserSync,
}

impl Harness {
    fn new(config: Config) -> Self {
        Self::over(config, MockRepository::new())
    }

    fn over(config: Config, repo: MockRepository) -> Self {
        Self::with_keys(config, repo, Box::new(MockKeyManager::new()))
    }

    fn with_keys(config: Config, repo: MockRepository, keys: Box<dyn KeyManager>) -> Self {
        let provider = MockIdentityProvider::new(PROVIDER);
        let resolver =
            MockClientResolver::new().with_client(mock_resolved_client(CLIENT_ID, &[REDIRECT_URI]));
        let audit = MockAuditLog::new();
        let limiter = MockRateLimiter::new();
        let user_sync = MockUserSync::new();
        let mut providers: HashMap<String, Box<dyn IdentityProvider>> = HashMap::new();
        providers.insert(PROVIDER.to_string(), Box::new(provider.clone()));
        let service = AppService::new(
            Box::new(repo.clone()),
            Box::new(repo.clone()),
            keys,
            Box::new(audit.clone()),
            Box::new(user_sync.clone()),
            Box::new(limiter.clone()),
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
            limiter,
            user_sync,
        }
    }

    async fn events_of(&self, event_type: AuditEventType) -> Vec<AuditEvent> {
        self.audit
            .events()
            .await
            .into_iter()
            .filter(|e| e.event_type == event_type)
            .collect()
    }
}

fn base_params() -> Vec<(String, String)> {
    let challenge = challenge(VERIFIER);
    [
        ("client_id", CLIENT_ID),
        ("redirect_uri", REDIRECT_URI),
        ("response_type", "code"),
        ("state", CLIENT_STATE),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
        ("resource", MCP),
        ("scope", "mcp:read"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect()
}

fn with_param(
    mut params: Vec<(String, String)>,
    name: &str,
    value: Option<&str>,
) -> Vec<(String, String)> {
    params.retain(|(k, _)| k != name);
    if let Some(value) = value {
        params.push((name.to_string(), value.to_string()));
    }
    params
}

fn appended(mut params: Vec<(String, String)>, name: &str, value: &str) -> Vec<(String, String)> {
    params.push((name.to_string(), value.to_string()));
    params
}

fn authorize_request(params: Vec<(String, String)>) -> AuthorizeRequest {
    AuthorizeRequest {
        params,
        ..Default::default()
    }
}

fn query_of(location: &str) -> HashMap<String, Vec<String>> {
    let query = location.split_once('?').map(|(_, q)| q);
    let mut out: HashMap<String, Vec<String>> = HashMap::new();
    for (k, v) in parse_query(query) {
        out.entry(k).or_default().push(v);
    }
    out
}

fn single(query: &HashMap<String, Vec<String>>, name: &str) -> Option<String> {
    query.get(name).map(|values| {
        assert_eq!(values.len(), 1, "{name} must appear once");
        values[0].clone()
    })
}

/// Assert a client redirect: base is the verified redirect_uri, `error`
/// matches, `state` echoed or not, `iss` always present.
fn assert_client_error(location: &str, error: &str, state: Option<&str>) {
    assert!(
        location.starts_with(&format!("{REDIRECT_URI}?")),
        "redirect must target the verified redirect_uri: {location}"
    );
    let query = query_of(location);
    assert_eq!(
        single(&query, "error").as_deref(),
        Some(error),
        "{location}"
    );
    assert_eq!(single(&query, "state").as_deref(), state, "{location}");
    assert_eq!(single(&query, "iss").as_deref(), Some(ISSUER), "{location}");
    assert!(!query.contains_key("code"));
}

fn upstream_claims(nonce: Option<&str>) -> IdentityClaims {
    let mut claims = MockIdentityProvider::default_claims();
    if let Some(nonce) = nonce {
        claims
            .raw_claims
            .insert("nonce".to_string(), Value::from(nonce));
    }
    claims
}

/// Run `/authorize` with `params`; return the upstream `(state, nonce)`.
async fn start(h: &Harness, params: Vec<(String, String)>) -> (String, String) {
    match h
        .service
        .oauth_authorize(authorize_request(params))
        .await
        .expect("authorize succeeds")
    {
        AuthorizeOutcome::Upstream { location } => {
            let request = h
                .provider
                .last_authorization_request()
                .expect("authorization_url was called");
            assert!(location.expose().contains("state="));
            (request.state, request.nonce)
        }
        AuthorizeOutcome::Client { location } => panic!("expected upstream redirect: {location}"),
    }
}

fn callback_request(state: &str, extra: &[(&str, &str)]) -> CallbackRequest {
    let mut params = vec![("state".to_string(), state.to_string())];
    params.extend(extra.iter().map(|(k, v)| (k.to_string(), v.to_string())));
    CallbackRequest {
        params,
        ..Default::default()
    }
}

/// `/authorize` + a successful `/callback`.
async fn to_consent(h: &Harness, params: Vec<(String, String)>) -> ConsentRedirect {
    let (state, nonce) = start(h, params).await;
    h.provider.set_claims(upstream_claims(Some(&nonce))).await;
    match h
        .service
        .oauth_callback(callback_request(&state, &[("code", "upstream-code")]))
        .await
        .expect("callback succeeds")
    {
        CallbackOutcome::Consent(consent) => consent,
        CallbackOutcome::Client { location } => panic!("expected consent: {location}"),
    }
}

fn operator() -> OperatorPrincipal {
    OperatorPrincipal {
        id: "usr_operator".to_string(),
        mechanism: OperatorAuthMechanism::OperatorToken,
    }
}

fn approve_body(nonce: &str, scopes: &[&str]) -> OAuthApproveRequest {
    OAuthApproveRequest {
        nonce: Secret::new(nonce.to_string()),
        approved_scopes: scopes.iter().map(|s| s.to_string()).collect(),
    }
}

async fn approve(h: &Harness, consent: &ConsentRedirect, scopes: &[&str]) -> OAuthApproveResponse {
    h.service
        .oauth_approve_transaction(
            &operator(),
            &consent.tx_id,
            &approve_body(consent.tx_nonce.expose(), scopes),
        )
        .await
        .expect("approve succeeds")
}

fn code_of(response: &OAuthApproveResponse) -> String {
    single(&query_of(response.redirect_to.expose()), "code").expect("redirect_to carries code")
}

fn exchange_request(code: &str, verifier: &str) -> OAuthCodeExchangeRequest {
    OAuthCodeExchangeRequest {
        code: Secret::new(code.to_string()),
        code_verifier: Secret::new(verifier.to_string()),
        redirect_uri: REDIRECT_URI.to_string(),
        client_id: CLIENT_ID.to_string(),
        resource: MCP.to_string(),
        client_addr: Default::default(),
        user_agent: None,
        device_id: None,
        location: None,
    }
}

/// `(query params, expected redirect error, expected echoed state)`.
type PhaseTwoCase = (Vec<(String, String)>, &'static str, Option<&'static str>);

/// A named tamper applied to an otherwise-valid redemption request.
type Mutation = Box<dyn Fn(&mut OAuthCodeExchangeRequest)>;

fn decode_claims(jwt: &str) -> AccessTokenClaims {
    let payload = jwt.split('.').nth(1).expect("payload");
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).expect("b64")).expect("claims")
}

fn detail_keys(event: &AuditEvent) -> BTreeSet<String> {
    event.detail.keys().cloned().collect()
}

fn keys(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|s| s.to_string()).collect()
}

// ---------------------------------------------------------------------------
// Disabled by default
// ---------------------------------------------------------------------------

#[tokio::test]
async fn every_flow_is_not_found_while_disabled() {
    let mut raw = raw_config();
    raw.oauth21.enabled = false;
    let h = Harness::new(Config::resolve(raw).expect("resolves"));
    let not_found = |r: Result<(), Error>| assert!(matches!(r, Err(Error::NotFound { .. })));

    not_found(
        h.service
            .oauth_authorize(authorize_request(base_params()))
            .await
            .map(|_| ()),
    );
    not_found(
        h.service
            .oauth_callback(callback_request("tx_x.y", &[]))
            .await
            .map(|_| ()),
    );
    not_found(h.service.oauth_get_transaction("tx_x").await.map(|_| ()));
    not_found(
        h.service
            .oauth_approve_transaction(&operator(), "tx_x", &approve_body("n", &[]))
            .await
            .map(|_| ()),
    );
    not_found(
        h.service
            .oauth_exchange_code(exchange_request("c", VERIFIER))
            .await
            .map(|_| ()),
    );
    assert_eq!(h.resolver.resolve_calls(), 0);
    assert!(h.repo.get_all_auth_transactions().await.is_empty());
}

// ---------------------------------------------------------------------------
// /authorize phase 1: direct errors, never a redirect
// ---------------------------------------------------------------------------

#[tokio::test]
async fn unknown_or_missing_client_is_invalid_client_without_redirect() {
    let h = Harness::new(config());
    for params in [
        with_param(base_params(), "client_id", Some("someone-else")),
        with_param(base_params(), "client_id", None),
        with_param(base_params(), "client_id", Some("")),
    ] {
        let result = h.service.oauth_authorize(authorize_request(params)).await;
        assert!(
            matches!(result, Err(Error::InvalidClient { .. })),
            "expected InvalidClient"
        );
    }
    assert!(h.repo.get_all_auth_transactions().await.is_empty());
    assert!(h.audit.events().await.is_empty());
    assert!(h.provider.authorization_requests().is_empty());
}

#[tokio::test]
async fn near_miss_redirect_uris_are_direct_invalid_request() {
    let h = Harness::new(config());
    for near_miss in [
        "http://127.0.0.1:8765/Callback",
        "HTTP://127.0.0.1:8765/callback",
        "http://127.0.0.1:8765/callback/",
        "http://127.0.0.1:8766/callback",
        "http://127.0.0.1/callback",
        "http://127.0.0.1:8765/callback?x=1",
        "http://127.0.0.1:8765/%63allback",
        "http://localhost:8765/callback",
        "http://127.0.0.1:8765/callback#frag",
        "",
    ] {
        let result = h
            .service
            .oauth_authorize(authorize_request(with_param(
                base_params(),
                "redirect_uri",
                Some(near_miss),
            )))
            .await;
        assert!(
            matches!(result, Err(Error::InvalidRequest { .. })),
            "{near_miss:?} must be a direct invalid_request"
        );
    }
    let missing = h
        .service
        .oauth_authorize(authorize_request(with_param(
            base_params(),
            "redirect_uri",
            None,
        )))
        .await;
    assert!(matches!(missing, Err(Error::InvalidRequest { .. })));
    assert!(h.repo.get_all_auth_transactions().await.is_empty());
    assert!(h.audit.events().await.is_empty());
}

#[tokio::test]
async fn duplicated_or_oversized_client_params_fail_before_the_resolver() {
    let h = Harness::new(config());
    for params in [
        appended(base_params(), "client_id", CLIENT_ID),
        appended(base_params(), "redirect_uri", REDIRECT_URI),
        with_param(base_params(), "client_id", Some(&"c".repeat(2049))),
        with_param(
            base_params(),
            "redirect_uri",
            Some(&format!("{REDIRECT_URI}{}", "a".repeat(2048))),
        ),
    ] {
        let result = h.service.oauth_authorize(authorize_request(params)).await;
        assert!(matches!(result, Err(Error::InvalidRequest { .. })));
    }
    assert_eq!(
        h.resolver.resolve_calls(),
        0,
        "no resolver call before phase 1 passes"
    );
}

#[tokio::test]
async fn resolver_errors_are_returned_directly() {
    let h = Harness::new(config());
    h.resolver.set_fail_mode(true);
    let result = h
        .service
        .oauth_authorize(authorize_request(base_params()))
        .await;
    assert!(matches!(result, Err(Error::StoreError { .. })));
    assert!(h.repo.get_all_auth_transactions().await.is_empty());
}

// ---------------------------------------------------------------------------
// /authorize phase 2: redirect with error, state, and iss
// ---------------------------------------------------------------------------

#[tokio::test]
async fn protocol_errors_redirect_to_the_verified_redirect_uri_with_iss() {
    let h = Harness::new(config());
    let bad_challenge_alphabet = format!("{}+", "a".repeat(42));
    let cases: Vec<PhaseTwoCase> = vec![
        (
            with_param(base_params(), "code_challenge_method", Some("plain")),
            "invalid_request",
            Some(CLIENT_STATE),
        ),
        (
            with_param(base_params(), "code_challenge_method", Some("s256")),
            "invalid_request",
            Some(CLIENT_STATE),
        ),
        (
            with_param(base_params(), "code_challenge_method", None),
            "invalid_request",
            Some(CLIENT_STATE),
        ),
        (
            with_param(base_params(), "code_challenge", None),
            "invalid_request",
            Some(CLIENT_STATE),
        ),
        (
            with_param(base_params(), "code_challenge", Some(&"a".repeat(42))),
            "invalid_request",
            Some(CLIENT_STATE),
        ),
        (
            with_param(base_params(), "code_challenge", Some(&"a".repeat(44))),
            "invalid_request",
            Some(CLIENT_STATE),
        ),
        (
            with_param(
                base_params(),
                "code_challenge",
                Some(&bad_challenge_alphabet),
            ),
            "invalid_request",
            Some(CLIENT_STATE),
        ),
        (
            appended(base_params(), "code_challenge", &challenge(VERIFIER)),
            "invalid_request",
            Some(CLIENT_STATE),
        ),
        (
            with_param(base_params(), "response_type", None),
            "invalid_request",
            Some(CLIENT_STATE),
        ),
        (
            with_param(base_params(), "response_type", Some("token")),
            "unsupported_response_type",
            Some(CLIENT_STATE),
        ),
        (
            appended(base_params(), "response_type", "code"),
            "invalid_request",
            Some(CLIENT_STATE),
        ),
        (
            with_param(base_params(), "resource", None),
            "invalid_target",
            Some(CLIENT_STATE),
        ),
        (
            with_param(base_params(), "resource", Some("https://mcp.example.com/")),
            "invalid_target",
            Some(CLIENT_STATE),
        ),
        (
            with_param(
                base_params(),
                "resource",
                Some("https://unknown.example.com"),
            ),
            "invalid_target",
            Some(CLIENT_STATE),
        ),
        (
            appended(base_params(), "resource", MCP),
            "invalid_target",
            Some(CLIENT_STATE),
        ),
        (
            with_param(base_params(), "scope", Some("files:read")),
            "invalid_scope",
            Some(CLIENT_STATE),
        ),
        (
            with_param(base_params(), "scope", Some("")),
            "invalid_scope",
            Some(CLIENT_STATE),
        ),
        (
            with_param(base_params(), "scope", Some("mcp:read  mcp:write")),
            "invalid_scope",
            Some(CLIENT_STATE),
        ),
        (
            appended(base_params(), "scope", "mcp:read"),
            "invalid_request",
            Some(CLIENT_STATE),
        ),
        // A rejected `state` is never echoed.
        (
            appended(
                with_param(base_params(), "response_type", Some("token")),
                "state",
                "s2",
            ),
            "invalid_request",
            None,
        ),
        (
            with_param(base_params(), "state", Some("bad\u{7}state")),
            "invalid_request",
            None,
        ),
        (
            with_param(base_params(), "state", Some(&"s".repeat(1025))),
            "invalid_request",
            None,
        ),
        // No state supplied: none echoed, iss still present.
        (
            with_param(
                with_param(base_params(), "state", None),
                "response_type",
                Some("x"),
            ),
            "unsupported_response_type",
            None,
        ),
    ];
    for (params, error, state) in cases {
        match h
            .service
            .oauth_authorize(authorize_request(params))
            .await
            .expect("phase-2 errors are redirects")
        {
            AuthorizeOutcome::Client { location } => assert_client_error(&location, error, state),
            AuthorizeOutcome::Upstream { .. } => panic!("expected an error redirect for {error}"),
        }
    }
    assert!(
        h.repo.get_all_auth_transactions().await.is_empty(),
        "phase 2 writes nothing"
    );
    assert!(
        h.audit.events().await.is_empty(),
        "phase 2 emits no audit event"
    );
    assert!(h.provider.authorization_requests().is_empty());
}

#[tokio::test]
async fn valid_authorize_persists_digests_audits_and_redirects_upstream() {
    let h = Harness::new(config());
    let params = with_param(base_params(), "scope", Some("mcp:write mcp:read mcp:write"));
    let params = appended(params, "nonce", "ignored");
    let (state, nonce) = start(&h, params).await;

    let (tx_id, secret) = state.split_once('.').expect("state is <tx_id>.<secret>");
    assert!(oidc_exchange_core::domain::is_valid_tx_id(tx_id));
    assert_eq!(secret.len(), 43);
    assert_eq!(nonce.len(), 43);
    assert_ne!(
        nonce, "ignored",
        "unrecognised parameters are never forwarded"
    );
    let request = h.provider.last_authorization_request().expect("recorded");
    assert_eq!(request.redirect_uri, format!("{ISSUER}/callback"));

    let tx = h
        .repo
        .get_auth_transaction_raw(tx_id)
        .await
        .expect("persisted");
    assert_eq!(tx.state, AuthTransactionState::PendingUpstream);
    assert!(tx.upstream_state_hash == oauth21_digest(&state));
    assert!(tx.upstream_nonce_hash == oauth21_digest(&nonce));
    assert_eq!(tx.client_id, CLIENT_ID);
    assert_eq!(tx.redirect_uri, REDIRECT_URI);
    assert_eq!(tx.resource, MCP);
    assert_eq!(tx.requested_scopes, vec!["mcp:read", "mcp:write"]);
    assert_eq!(tx.client_state.as_deref(), Some(CLIENT_STATE));
    assert_eq!(tx.code_challenge, challenge(VERIFIER));

    let started = h.events_of(AuditEventType::OauthAuthorizeStarted).await;
    assert_eq!(started.len(), 1);
    let event = &started[0];
    assert_eq!(event.severity, AuditSeverity::Info);
    assert_eq!(event.actor, None);
    assert_eq!(event.provider.as_deref(), Some(PROVIDER));
    assert_eq!(
        detail_keys(event),
        keys(&["client_id", "audience", "scopes"])
    );
    assert_eq!(event.detail["audience"], MCP);
    assert_eq!(
        event.detail["scopes"],
        serde_json::json!(["mcp:read", "mcp:write"])
    );
}

#[tokio::test]
async fn upstream_url_failure_deletes_the_transaction_and_redirects_server_error() {
    let h = Harness::new(config());
    h.provider.set_authorization_url_fails(true);
    match h
        .service
        .oauth_authorize(authorize_request(base_params()))
        .await
        .expect("redirect")
    {
        AuthorizeOutcome::Client { location } => {
            assert_client_error(&location, "server_error", Some(CLIENT_STATE))
        }
        AuthorizeOutcome::Upstream { .. } => panic!("expected server_error"),
    }
    assert!(h.repo.get_all_auth_transactions().await.is_empty());
}

#[tokio::test]
async fn enforce_mode_authorize_audit_failure_deletes_the_transaction() {
    let mut raw = raw_config();
    raw.audit.durability = "enforce".to_string();
    let h = Harness::new(Config::resolve(raw).expect("resolves"));
    h.audit.set_fail_mode(true).await;
    let result = h
        .service
        .oauth_authorize(authorize_request(base_params()))
        .await;
    assert!(matches!(result, Err(Error::SecurityAuditDurability { .. })));
    assert!(h.repo.get_all_auth_transactions().await.is_empty());
}

// ---------------------------------------------------------------------------
// /callback
// ---------------------------------------------------------------------------

#[tokio::test]
async fn malformed_callback_state_is_a_direct_invalid_request_without_store_reads() {
    let h = Harness::new(config());
    let (state, _) = start(&h, base_params()).await;
    let (tx_id, _) = state.split_once('.').unwrap();
    let cases: Vec<CallbackRequest> = vec![
        CallbackRequest::default(),
        CallbackRequest {
            params: vec![
                ("state".to_string(), state.clone()),
                ("state".to_string(), state.clone()),
            ],
            ..Default::default()
        },
        callback_request(&format!("{state}{}", "x".repeat(100)), &[("code", "c")]),
        callback_request(tx_id, &[("code", "c")]),
        callback_request("tx_NOTAVALIDID.secret", &[("code", "c")]),
        callback_request(&format!("{tx_id}.wrong-secret"), &[("code", "c")]),
    ];
    for request in cases {
        let result = h.service.oauth_callback(request).await;
        assert!(matches!(result, Err(Error::InvalidRequest { .. })));
    }
    let tx = h
        .repo
        .get_auth_transaction_raw(tx_id)
        .await
        .expect("still stored");
    assert_eq!(tx.state, AuthTransactionState::PendingUpstream);
    assert_eq!(h.provider.call_counts().exchange_code, 0);
}

#[tokio::test]
async fn wrong_state_secret_leaves_the_transaction_claimable_by_the_genuine_callback() {
    let h = Harness::new(config());
    let (state, nonce) = start(&h, base_params()).await;
    let (tx_id, _) = state.split_once('.').unwrap();
    let forged = format!("{tx_id}.{}", "A".repeat(43));
    assert!(matches!(
        h.service
            .oauth_callback(callback_request(&forged, &[("code", "c")]))
            .await,
        Err(Error::InvalidRequest { .. })
    ));
    h.provider.set_claims(upstream_claims(Some(&nonce))).await;
    let outcome = h
        .service
        .oauth_callback(callback_request(&state, &[("code", "c")]))
        .await
        .expect("genuine callback");
    assert!(matches!(outcome, CallbackOutcome::Consent(_)));
    // A second presentation of the genuine state finds nothing to claim.
    assert!(matches!(
        h.service
            .oauth_callback(callback_request(&state, &[("code", "c")]))
            .await,
        Err(Error::InvalidRequest { .. })
    ));
}

#[tokio::test]
async fn successful_callback_binds_the_consent_cookie_and_awaits_consent() {
    let h = Harness::new(config());
    let consent = to_consent(&h, base_params()).await;
    assert_eq!(consent.cookie_name, "oidc_exchange_oauth_tx");
    assert_eq!(consent.cookie_path, "/oauth/consent");
    assert_eq!(consent.max_age_secs, 600);
    assert_eq!(
        consent.location,
        format!("https://app.example.com/oauth/consent?tx={}", consent.tx_id)
    );
    let tx = h
        .repo
        .get_auth_transaction_raw(&consent.tx_id)
        .await
        .expect("stored");
    assert_eq!(tx.state, AuthTransactionState::AwaitingConsent);
    assert!(
        tx.nonce_hash.as_ref().expect("nonce hash") == &oauth21_digest(consent.tx_nonce.expose())
    );
    let user = h
        .repo
        .get_all_users()
        .await
        .pop()
        .expect("JIT-created user");
    assert_eq!(tx.user_id.as_deref(), Some(user.id.as_str()));
    assert_eq!(tx.email.as_deref(), Some("test@example.com"));
    assert_eq!(h.events_of(AuditEventType::UserCreated).await.len(), 1);

    let details = h
        .service
        .oauth_get_transaction(&consent.tx_id)
        .await
        .expect("details");
    assert_eq!(details.user_id, user.id);
    assert_eq!(details.client_id, CLIENT_ID);
    assert_eq!(details.resource, MCP);
    assert_eq!(details.requested_scopes, vec!["mcp:read"]);
}

#[tokio::test]
async fn explicit_cookie_path_overrides_the_consent_url_path() {
    let mut raw = raw_config();
    raw.oauth21.consent_cookie_path = Some("/api/oauth/consent".to_string());
    let h = Harness::new(Config::resolve(raw).expect("resolves"));
    let consent = to_consent(&h, base_params()).await;
    assert_eq!(consent.cookie_path, "/api/oauth/consent");
}

#[tokio::test]
async fn upstream_error_consumes_the_transaction_and_redirects_with_iss() {
    for (upstream, expected) in [
        ("access_denied", "access_denied"),
        ("login_required", "server_error"),
    ] {
        let h = Harness::new(config());
        let (state, _) = start(&h, base_params()).await;
        let outcome = h
            .service
            .oauth_callback(callback_request(
                &state,
                &[
                    ("error", upstream),
                    ("error_description", "secret detail"),
                    ("code", "c"),
                ],
            ))
            .await
            .expect("redirect");
        let CallbackOutcome::Client { location } = outcome else {
            panic!("expected client redirect")
        };
        assert_client_error(&location, expected, Some(CLIENT_STATE));
        assert!(
            !location.contains("secret"),
            "upstream detail is never forwarded"
        );
        assert!(h.repo.get_all_auth_transactions().await.is_empty());
        assert_eq!(h.events_of(AuditEventType::ProviderError).await.len(), 1);
        assert_eq!(
            h.provider.call_counts().exchange_code,
            0,
            "error takes precedence over code"
        );
    }
}

#[tokio::test]
async fn upstream_nonce_mismatch_or_absence_fails_the_callback() {
    for nonce in [Some("not-the-nonce"), None] {
        let h = Harness::new(config());
        let (state, _) = start(&h, base_params()).await;
        h.provider.set_claims(upstream_claims(nonce)).await;
        let outcome = h
            .service
            .oauth_callback(callback_request(&state, &[("code", "c")]))
            .await
            .expect("redirect");
        let CallbackOutcome::Client { location } = outcome else {
            panic!("expected client redirect")
        };
        assert_client_error(&location, "server_error", Some(CLIENT_STATE));
        assert!(h.repo.get_all_auth_transactions().await.is_empty());
        let failed = h.events_of(AuditEventType::ValidationFailed).await;
        assert_eq!(failed.len(), 1);
        assert_eq!(failed[0].detail["check"], "nonce");
        assert!(h.repo.get_all_users().await.is_empty(), "no user created");
    }
}

#[tokio::test]
async fn missing_code_and_upstream_exchange_failures_redirect_server_error() {
    let h = Harness::new(config());
    let (state, _) = start(&h, base_params()).await;
    let CallbackOutcome::Client { location } = h
        .service
        .oauth_callback(callback_request(&state, &[]))
        .await
        .expect("redirect")
    else {
        panic!("expected client redirect")
    };
    assert_client_error(&location, "server_error", Some(CLIENT_STATE));

    let h = Harness::new(config());
    let (state, _) = start(&h, base_params()).await;
    h.provider.set_exchange_error("upstream down").await;
    let CallbackOutcome::Client { location } = h
        .service
        .oauth_callback(callback_request(&state, &[("code", "c")]))
        .await
        .expect("redirect")
    else {
        panic!("expected client redirect")
    };
    assert_client_error(&location, "server_error", Some(CLIENT_STATE));
    assert_eq!(h.events_of(AuditEventType::ProviderError).await.len(), 1);
}

#[tokio::test]
async fn throttled_callback_redirects_temporarily_unavailable() {
    let h = Harness::new(config());
    let (state, _) = start(&h, base_params()).await;
    h.limiter
        .set_decisions(vec![oidc_exchange_core::domain::RateLimitDecision::Deny {
            retry_after_secs: 30,
        }])
        .await;
    let CallbackOutcome::Client { location } = h
        .service
        .oauth_callback(callback_request(&state, &[("code", "c")]))
        .await
        .expect("redirect")
    else {
        panic!("expected client redirect")
    };
    assert_client_error(&location, "temporarily_unavailable", Some(CLIENT_STATE));
    assert_eq!(h.events_of(AuditEventType::ThrottleExceeded).await.len(), 1);
    assert_eq!(h.provider.call_counts().exchange_code, 0);
}

#[tokio::test]
async fn domain_allowlist_denial_redirects_access_denied() {
    let mut raw = raw_config();
    raw.registration.domain_allowlist = Some(vec!["allowed.example.com".to_string()]);
    let h = Harness::new(Config::resolve(raw).expect("resolves"));
    let (state, nonce) = start(&h, base_params()).await;
    h.provider.set_claims(upstream_claims(Some(&nonce))).await;
    let CallbackOutcome::Client { location } = h
        .service
        .oauth_callback(callback_request(&state, &[("code", "c")]))
        .await
        .expect("redirect")
    else {
        panic!("expected client redirect")
    };
    assert_client_error(&location, "access_denied", Some(CLIENT_STATE));
    assert_eq!(
        h.events_of(AuditEventType::RegistrationDenied).await.len(),
        1
    );
    assert!(h.repo.get_all_users().await.is_empty());
    assert!(h.repo.get_all_auth_transactions().await.is_empty());
}

#[tokio::test]
async fn suspended_user_is_refused_at_callback() {
    let h = Harness::new(config());
    let user = h
        .repo
        .create_user(&NewUser {
            external_id: "test-subject".to_string(),
            provider: PROVIDER.to_string(),
            email: Some("test@example.com".to_string()),
            display_name: None,
        })
        .await
        .expect("create");
    h.repo
        .update_user(
            &user.id,
            &UserPatch {
                email: None,
                display_name: None,
                metadata: None,
                claims: None,
                status: Some(UserStatus::Suspended),
            },
        )
        .await
        .expect("suspend");
    let (state, nonce) = start(&h, base_params()).await;
    h.provider.set_claims(upstream_claims(Some(&nonce))).await;
    let CallbackOutcome::Client { location } = h
        .service
        .oauth_callback(callback_request(&state, &[("code", "c")]))
        .await
        .expect("redirect")
    else {
        panic!("expected client redirect")
    };
    assert_client_error(&location, "access_denied", Some(CLIENT_STATE));
    let suspended = h.events_of(AuditEventType::UserSuspended).await;
    assert_eq!(suspended.len(), 1);
    assert_eq!(suspended[0].actor.as_deref(), Some(user.id.as_str()));
}

// ---------------------------------------------------------------------------
// Consent seam
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pending_or_unknown_transactions_are_not_found_to_the_consent_seam() {
    let h = Harness::new(config());
    let (state, _) = start(&h, base_params()).await;
    let (tx_id, _) = state.split_once('.').unwrap();
    assert!(matches!(
        h.service.oauth_get_transaction(tx_id).await,
        Err(Error::NotFound { .. })
    ));
    assert!(matches!(
        h.service.oauth_get_transaction("../etc").await,
        Err(Error::NotFound { .. })
    ));
    assert!(matches!(
        h.service
            .oauth_approve_transaction(&operator(), tx_id, &approve_body("n", &[]))
            .await,
        Err(Error::NotFound { .. })
    ));
}

#[tokio::test]
async fn approve_nonce_mismatch_is_access_denied_and_preserves_the_transaction() {
    let h = Harness::new(config());
    let consent = to_consent(&h, base_params()).await;
    let forged = h
        .service
        .oauth_approve_transaction(
            &operator(),
            &consent.tx_id,
            &approve_body("forged", &["mcp:read"]),
        )
        .await;
    assert!(matches!(forged, Err(Error::AccessDenied { .. })));
    let denied = h
        .service
        .oauth_deny_transaction(
            &operator(),
            &consent.tx_id,
            &OAuthDenyRequest {
                nonce: Secret::new("forged".to_string()),
                error: OAuthDenyError::AccessDenied,
                error_description: None,
            },
        )
        .await;
    assert!(matches!(denied, Err(Error::AccessDenied { .. })));
    assert!(h.repo.get_all_authorization_codes().await.is_empty());
    assert!(h
        .events_of(AuditEventType::OauthConsentApproved)
        .await
        .is_empty());
    // The legitimate decision still succeeds.
    approve(&h, &consent, &["mcp:read"]).await;
}

#[tokio::test]
async fn approve_validates_scopes_against_the_resource_profile() {
    let h = Harness::new(config());
    let consent = to_consent(&h, with_param(base_params(), "scope", None)).await;
    for scopes in [vec!["files:read"], vec!["bad scope"], vec!["mcp:read"; 65]] {
        let result = h
            .service
            .oauth_approve_transaction(
                &operator(),
                &consent.tx_id,
                &approve_body(consent.tx_nonce.expose(), &scopes),
            )
            .await;
        assert!(matches!(result, Err(Error::InvalidRequest { .. })));
    }
    // Bounded by the profile, not the request: the client named no scope.
    let response = approve(&h, &consent, &["mcp:write", "mcp:read", "mcp:write"]).await;
    let code = h
        .repo
        .get_all_authorization_codes()
        .await
        .pop()
        .expect("stored");
    assert_eq!(code.scopes, vec!["mcp:read", "mcp:write"]);
    assert!(is_valid_session_id(&response.session_id));
}

#[tokio::test]
async fn approve_fails_closed_when_the_resource_profile_was_removed() {
    let repo = MockRepository::new();
    let h = Harness::over(config(), repo.clone());
    let consent = to_consent(&h, base_params()).await;
    let mut narrowed = config();
    narrowed.oauth21.resources.remove("mcp");
    let h2 = Harness::over(narrowed, repo.clone());
    let result = h2
        .service
        .oauth_approve_transaction(
            &operator(),
            &consent.tx_id,
            &approve_body(consent.tx_nonce.expose(), &[]),
        )
        .await;
    assert!(matches!(result, Err(Error::InvalidTarget { .. })));
    assert!(
        repo.get_auth_transaction_raw(&consent.tx_id)
            .await
            .is_some(),
        "left to expire"
    );
}

#[tokio::test]
async fn approve_returns_redirect_with_code_state_and_iss_and_audits() {
    let h = Harness::new(config());
    let consent = to_consent(&h, base_params()).await;
    let response = approve(&h, &consent, &["mcp:read"]).await;
    let redirect = response.redirect_to.expose();
    assert!(redirect.starts_with(&format!("{REDIRECT_URI}?")));
    let query = query_of(redirect);
    let code = single(&query, "code").expect("code");
    assert_eq!(code.len(), 43);
    assert_eq!(single(&query, "state").as_deref(), Some(CLIENT_STATE));
    assert_eq!(single(&query, "iss").as_deref(), Some(ISSUER));

    let stored = h.repo.get_all_authorization_codes().await;
    assert_eq!(stored.len(), 1);
    assert!(stored[0].code_hash == oauth21_digest(&code));
    assert_eq!(
        session_id_for_family(&stored[0].family_id),
        response.session_id
    );
    assert!(h
        .repo
        .get_auth_transaction_raw(&consent.tx_id)
        .await
        .is_none());

    let approved = h.events_of(AuditEventType::OauthConsentApproved).await;
    assert_eq!(approved.len(), 1);
    let event = &approved[0];
    assert_eq!(event.severity, AuditSeverity::Notice);
    assert_eq!(event.operator.as_ref(), Some(&operator()));
    assert_eq!(event.actor.as_deref(), Some(stored[0].user_id.as_str()));
    assert_eq!(
        detail_keys(event),
        keys(&["client_id", "audience", "scopes", "session_id"])
    );
    assert_eq!(event.detail["session_id"], response.session_id.as_str());

    // Consumed: a second decision finds nothing.
    assert!(matches!(
        h.service
            .oauth_approve_transaction(
                &operator(),
                &consent.tx_id,
                &approve_body(consent.tx_nonce.expose(), &[])
            )
            .await,
        Err(Error::NotFound { .. })
    ));
}

#[tokio::test]
async fn enforce_mode_approve_audit_failure_yields_no_redeemable_code() {
    let mut raw = raw_config();
    raw.audit.durability = "enforce".to_string();
    let h = Harness::new(Config::resolve(raw).expect("resolves"));
    let consent = to_consent(&h, base_params()).await;
    h.audit.set_fail_mode(true).await;
    let result = h
        .service
        .oauth_approve_transaction(
            &operator(),
            &consent.tx_id,
            &approve_body(consent.tx_nonce.expose(), &["mcp:read"]),
        )
        .await;
    assert!(matches!(result, Err(Error::SecurityAuditDurability { .. })));
    // The transaction is consumed and a code row exists, but its preimage
    // was never returned, so nothing can redeem it; no session exists.
    assert!(h
        .repo
        .get_auth_transaction_raw(&consent.tx_id)
        .await
        .is_none());
    let stored = h.repo.get_all_authorization_codes().await;
    assert_eq!(stored.len(), 1);
    assert!(stored[0].consumed_at.is_none());
    assert!(h.repo.get_all_sessions().await.is_empty());
}

#[tokio::test]
async fn approving_for_a_suspended_or_deleted_user_is_refused() {
    for status in [UserStatus::Suspended, UserStatus::Deleted] {
        let h = Harness::new(config());
        let consent = to_consent(&h, base_params()).await;
        let user_id = only_user_id(&h).await;
        set_status(&h, &user_id, status.clone())
            .await
            .expect("set status");
        let events_before = h.audit.events().await.len();

        let refused = h
            .service
            .oauth_approve_transaction(
                &operator(),
                &consent.tx_id,
                &approve_body(consent.tx_nonce.expose(), &["mcp:read"]),
            )
            .await;
        let events = h.audit.events().await.split_off(events_before);
        if status == UserStatus::Suspended {
            assert!(
                matches!(refused, Err(Error::UserSuspended { .. })),
                "{refused:?}"
            );
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].event_type, AuditEventType::UserSuspended);
            assert_eq!(
                events[0].outcome,
                AuditOutcome::Failure(AuditFailure::PrincipalSuspended)
            );
            assert_eq!(events[0].actor.as_deref(), Some(user_id.as_str()));
        } else {
            assert!(
                matches!(refused, Err(Error::NotFound { .. })),
                "{refused:?}"
            );
            assert!(events.is_empty());
        }
    }
}

#[tokio::test]
async fn deny_redirects_with_error_description_state_and_iss() {
    let h = Harness::new(config());
    let consent = to_consent(&h, base_params()).await;
    let bad = h
        .service
        .oauth_deny_transaction(
            &operator(),
            &consent.tx_id,
            &OAuthDenyRequest {
                nonce: Secret::new(consent.tx_nonce.expose().clone()),
                error: OAuthDenyError::InvalidScope,
                error_description: Some("bad \"quote\"".to_string()),
            },
        )
        .await;
    assert!(matches!(bad, Err(Error::InvalidRequest { .. })));
    let response = h
        .service
        .oauth_deny_transaction(
            &operator(),
            &consent.tx_id,
            &OAuthDenyRequest {
                nonce: Secret::new(consent.tx_nonce.expose().clone()),
                error: OAuthDenyError::InvalidScope,
                error_description: Some("not today".to_string()),
            },
        )
        .await
        .expect("deny");
    let query = query_of(&response.redirect_to);
    assert_eq!(single(&query, "error").as_deref(), Some("invalid_scope"));
    assert_eq!(
        single(&query, "error_description").as_deref(),
        Some("not today")
    );
    assert_eq!(single(&query, "state").as_deref(), Some(CLIENT_STATE));
    assert_eq!(single(&query, "iss").as_deref(), Some(ISSUER));
    assert!(h
        .repo
        .get_auth_transaction_raw(&consent.tx_id)
        .await
        .is_none());
    let denied = h.events_of(AuditEventType::OauthConsentDenied).await;
    assert_eq!(denied.len(), 1);
    assert_eq!(
        detail_keys(&denied[0]),
        keys(&["client_id", "audience", "scopes", "error"])
    );
    assert_eq!(denied[0].detail["error"], "invalid_scope");
    assert_eq!(denied[0].operator.as_ref(), Some(&operator()));
}

// ---------------------------------------------------------------------------
// POST /token authorization_code
// ---------------------------------------------------------------------------

async fn issued_code(h: &Harness, scopes: &[&str]) -> (String, OAuthApproveResponse) {
    let consent = to_consent(h, base_params()).await;
    let response = approve(h, &consent, scopes).await;
    (code_of(&response), response)
}

#[tokio::test]
async fn code_exchange_mints_an_oauth_client_session_and_bound_jwt() {
    let h = Harness::new(config());
    let (code, approved) = issued_code(&h, &["mcp:read", "mcp:write"]).await;
    let tokens = h
        .service
        .oauth_exchange_code(exchange_request(&code, VERIFIER))
        .await
        .expect("exchange");
    assert_eq!(tokens.scope.as_deref(), Some("mcp:read mcp:write"));
    assert_eq!(tokens.expires_in, 300, "resource access_token_ttl");
    let claims = decode_claims(&tokens.access_token);
    assert_eq!(claims.iss, ISSUER);
    assert_eq!(claims.aud, MCP);
    assert_eq!(claims.sid, approved.session_id);
    assert_eq!(claims.client_id.as_deref(), Some(CLIENT_ID));
    assert_eq!(claims.scope.as_deref(), Some("mcp:read mcp:write"));

    let sessions = h.repo.get_all_sessions().await;
    assert_eq!(sessions.len(), 1);
    let session = &sessions[0];
    assert_eq!(session.session_kind, SessionKind::OauthClient);
    assert_eq!(session.audience, MCP);
    assert_eq!(session.client_id.as_deref(), Some(CLIENT_ID));
    assert_eq!(session.scopes, vec!["mcp:read", "mcp:write"]);
    let ttl = session.expires_at - session.created_at;
    assert!(
        (ttl - SignedDuration::from_hours(168)).as_secs().abs() <= 2,
        "resource refresh_token_ttl"
    );

    // The pre-allocated ses_… is what the admin plane lists and revokes.
    let listed = h
        .service
        .admin_list_user_sessions(&session.user_id)
        .await
        .expect("list")
        .expect("user");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, approved.session_id);

    let exchanged = h.events_of(AuditEventType::OauthCodeExchanged).await;
    assert_eq!(exchanged.len(), 1);
    assert_eq!(exchanged[0].severity, AuditSeverity::Info);
    assert_eq!(
        detail_keys(&exchanged[0]),
        keys(&["client_id", "audience", "scopes", "session_id"])
    );
    assert_eq!(
        exchanged[0].detail["session_id"],
        approved.session_id.as_str()
    );

    // The oauth_client access token validates (revocation by access token).
    h.service
        .revoke(RevokeRequest {
            token: tokens.access_token.clone(),
            token_type_hint: Some("access_token".to_string()),
            client_addr: Default::default(),
            user_agent: None,
            device_id: None,
        })
        .await
        .expect("revoke");
    assert!(
        h.repo.get_all_sessions().await.is_empty(),
        "the ses_ family was revoked"
    );
}

#[tokio::test]
async fn admin_can_revoke_the_pre_allocated_session_id() {
    let h = Harness::new(config());
    let (code, approved) = issued_code(&h, &["mcp:read"]).await;
    h.service
        .oauth_exchange_code(exchange_request(&code, VERIFIER))
        .await
        .expect("exchange");
    let user_id = h.repo.get_all_sessions().await[0].user_id.clone();
    h.service
        .admin_revoke_user_session(&operator(), &user_id, &approved.session_id)
        .await
        .expect("revoke by ses_ id");
    assert!(h.repo.get_all_sessions().await.is_empty());
}

#[tokio::test]
async fn code_is_single_use_and_replay_revokes_the_issued_family() {
    let h = Harness::new(config());
    let (code, approved) = issued_code(&h, &["mcp:read"]).await;
    let first = h
        .service
        .oauth_exchange_code(exchange_request(&code, VERIFIER))
        .await
        .expect("first redemption");
    assert_eq!(h.repo.get_all_sessions().await.len(), 1);

    let replay = h
        .service
        .oauth_exchange_code(exchange_request(&code, VERIFIER))
        .await;
    assert!(matches!(replay, Err(Error::InvalidGrant { .. })));
    assert!(
        h.repo.get_all_sessions().await.is_empty(),
        "replay revokes the family"
    );

    let replays = h.events_of(AuditEventType::OauthCodeReplayDetected).await;
    assert_eq!(replays.len(), 1);
    let event = &replays[0];
    assert_eq!(event.severity, AuditSeverity::Warning);
    assert_eq!(
        event.outcome,
        AuditOutcome::Failure(AuditFailure::OauthCodeReplayDetected)
    );
    assert_eq!(
        detail_keys(event),
        keys(&[
            "client_id",
            "audience",
            "scopes",
            "session_id",
            "sessions_revoked"
        ])
    );
    assert_eq!(event.detail["session_id"], approved.session_id.as_str());
    assert_eq!(event.detail["sessions_revoked"], 1);

    // The first refresh token died with the family.
    let refreshed = h
        .service
        .refresh(RefreshRequest {
            refresh_token: first.refresh_token.expect("rt").expose().clone(),
            client_id: Some(CLIENT_ID.to_string()),
            ..Default::default()
        })
        .await;
    assert!(refreshed.is_err());
}

/// The replay half of the race protocol: a replay that arrives after the
/// first redemption consumed the code but before it stored its session finds
/// no session to revoke, and must leave the family's replay marker behind.
#[tokio::test]
async fn replay_before_the_first_session_is_stored_marks_the_family() {
    let h = Harness::new(config());
    let (code, _) = issued_code(&h, &["mcp:read"]).await;
    let family_id = h.repo.get_all_authorization_codes().await[0]
        .family_id
        .clone();

    // The first redemption, stopped between its consume and its store.
    let now = Timestamp::now();
    let consumed = h
        .repo
        .consume_authorization_code(
            &oauth21_digest(&code),
            now,
            now + SignedDuration::from_hours(1),
        )
        .await
        .expect("consume");
    assert!(matches!(consumed, AuthCodeConsumeResult::Consumed(_)));

    let replay = h
        .service
        .oauth_exchange_code(exchange_request(&code, VERIFIER))
        .await;
    assert!(matches!(replay, Err(Error::InvalidGrant { .. })));
    let replays = h.events_of(AuditEventType::OauthCodeReplayDetected).await;
    assert_eq!(replays[0].detail["sessions_revoked"], 0);

    let marker = h
        .repo
        .get_single_use_record(&code_redemption_marker_key(&family_id))
        .await
        .expect("the replay marks the family before revoking it");
    assert!(marker.expires_at > now);
}

/// The redemption half: a redemption that finds the family already marked by
/// a replay revokes the session it just stored and is refused, so a replay
/// landing inside the consume-to-store window can never leave a live session.
#[tokio::test]
async fn redemption_of_a_family_marked_by_a_replay_stores_no_surviving_session() {
    let h = Harness::new(config());
    let (code, _) = issued_code(&h, &["mcp:read"]).await;
    let family_id = h.repo.get_all_authorization_codes().await[0]
        .family_id
        .clone();
    // What the racing replay leaves behind before its (empty) revocation.
    assert!(h
        .repo
        .put_single_use(
            &code_redemption_marker_key(&family_id),
            Timestamp::now() + SignedDuration::from_mins(5),
        )
        .await
        .expect("mark"));

    let redeemed = h
        .service
        .oauth_exchange_code(exchange_request(&code, VERIFIER))
        .await;
    assert!(matches!(redeemed, Err(Error::InvalidGrant { .. })));
    assert!(
        h.repo.get_all_sessions().await.is_empty(),
        "the session stored for a replayed code must not survive"
    );
    assert!(h
        .events_of(AuditEventType::OauthCodeExchanged)
        .await
        .is_empty());
}

// ---------------------------------------------------------------------------
// Revoking and narrowing a session whose code has not been redeemed
// ---------------------------------------------------------------------------

/// The user the harness's consent flow signs in.
async fn only_user_id(h: &Harness) -> String {
    let users = h.repo.get_all_users().await;
    assert_eq!(users.len(), 1);
    users[0].id.clone()
}

fn narrow_to(scopes: &[&str]) -> NarrowSessionScopesRequest {
    NarrowSessionScopesRequest {
        scopes: scopes.iter().map(|s| s.to_string()).collect(),
    }
}

/// Set the user's status the way an operator does.
async fn set_status(
    h: &Harness,
    user_id: &str,
    status: UserStatus,
) -> oidc_exchange_core::error::Result<User> {
    h.service
        .admin_update_user(&operator(), user_id, &status_patch(status))
        .await
}

fn status_patch(status: UserStatus) -> UserPatch {
    UserPatch {
        email: None,
        display_name: None,
        metadata: None,
        claims: None,
        status: Some(status),
    }
}

/// Presenting `code` is refused, opens no session, and is not reported as a
/// replay.
async fn assert_code_refused(h: &Harness, code: &str) {
    let redeemed = h
        .service
        .oauth_exchange_code(exchange_request(code, VERIFIER))
        .await;
    assert!(
        matches!(redeemed, Err(Error::InvalidGrant { .. })),
        "{redeemed:?}"
    );
    assert!(h.repo.get_all_sessions().await.is_empty());
    for event_type in [
        AuditEventType::OauthCodeExchanged,
        AuditEventType::OauthCodeReplayDetected,
    ] {
        assert!(h.events_of(event_type).await.is_empty());
    }
}

#[tokio::test]
async fn revoking_by_session_id_cancels_the_unredeemed_code() {
    let h = Harness::new(config());
    let (code, approved) = issued_code(&h, &["mcp:read"]).await;
    let user_id = only_user_id(&h).await;

    h.service
        .admin_revoke_user_session(&operator(), &user_id, &approved.session_id)
        .await
        .expect("the approved session can be revoked before it is opened");

    let revoked = h.events_of(AuditEventType::SessionRevoked).await;
    assert_eq!(revoked.len(), 1);
    assert_eq!(
        revoked[0].detail["session_id"],
        approved.session_id.as_str()
    );
    assert_code_refused(&h, &code).await;

    // Nothing is left to revoke.
    let again = h
        .service
        .admin_revoke_user_session(&operator(), &user_id, &approved.session_id)
        .await;
    assert!(matches!(again, Err(Error::NotFound { .. })), "{again:?}");
}

#[tokio::test]
async fn revoking_all_or_oauth_client_sessions_cancels_unredeemed_codes() {
    for session_kind in [None, Some(SessionKind::OauthClient)] {
        let h = Harness::new(config());
        let (code, _) = issued_code(&h, &["mcp:read"]).await;
        let user_id = only_user_id(&h).await;

        let revoked = h
            .service
            .admin_revoke_user_sessions(&operator(), &user_id, session_kind)
            .await
            .expect("revoke");
        assert_eq!(revoked, 1, "the approved session counts");
        let events = h.events_of(AuditEventType::AllSessionsRevoked).await;
        assert_eq!(events[0].detail["sessions_revoked"], 1);
        assert_code_refused(&h, &code).await;

        // What the user approves afterwards is unaffected.
        let (later, _) = issued_code(&h, &["mcp:read"]).await;
        h.service
            .oauth_exchange_code(exchange_request(&later, VERIFIER))
            .await
            .expect("a code approved after the revocation is redeemable");
        assert_eq!(h.repo.get_all_sessions().await.len(), 1);
    }
}

#[tokio::test]
async fn revoking_first_party_sessions_leaves_unredeemed_codes_alone() {
    let h = Harness::new(config());
    let (code, _) = issued_code(&h, &["mcp:read"]).await;
    let user_id = only_user_id(&h).await;

    let revoked = h
        .service
        .admin_revoke_user_sessions(&operator(), &user_id, Some(SessionKind::FirstParty))
        .await
        .expect("revoke");
    assert_eq!(revoked, 0);
    h.service
        .oauth_exchange_code(exchange_request(&code, VERIFIER))
        .await
        .expect("the code is still redeemable");
}

#[tokio::test]
async fn suspending_a_user_cancels_unredeemed_codes_for_good() {
    let h = Harness::new(config());
    let (code, _) = issued_code(&h, &["mcp:read"]).await;
    let user_id = only_user_id(&h).await;
    let events_before = h.audit.events().await.len();

    set_status(&h, &user_id, UserStatus::Suspended)
        .await
        .expect("suspend");
    let events = h.audit.events().await;
    assert_eq!(
        events.len(),
        events_before + 1,
        "no event but the usual one"
    );
    assert_eq!(
        events[events_before].event_type,
        AuditEventType::UserSuspended
    );

    set_status(&h, &user_id, UserStatus::Active)
        .await
        .expect("reactivate");
    assert_code_refused(&h, &code).await;

    // What the user approves after the reactivation is unaffected.
    let (later, _) = issued_code(&h, &["mcp:read"]).await;
    h.service
        .oauth_exchange_code(exchange_request(&later, VERIFIER))
        .await
        .expect("a code approved after the reactivation is redeemable");
    assert_eq!(h.repo.get_all_sessions().await.len(), 1);
}

#[tokio::test]
async fn deleting_a_user_cancels_unredeemed_codes() {
    let h = Harness::new(config());
    issued_code(&h, &["mcp:read"]).await;
    let user_id = only_user_id(&h).await;

    h.service
        .admin_delete_user(&operator(), &user_id)
        .await
        .expect("delete");
    assert!(h.repo.get_all_authorization_codes().await.is_empty());
}

/// A suspension that could not cancel the codes reports the error and has
/// still suspended the user and revoked the stored sessions. Repeating it
/// cancels the code that was left.
#[tokio::test]
async fn a_suspension_that_cannot_cancel_codes_still_revokes_the_sessions() {
    let h = Harness::new(config());
    let (opened, _) = issued_code(&h, &["mcp:read"]).await;
    h.service
        .oauth_exchange_code(exchange_request(&opened, VERIFIER))
        .await
        .expect("redeem");
    issued_code(&h, &["mcp:read"]).await;
    let user_id = only_user_id(&h).await;

    h.repo.set_code_list_fail_mode(true);
    let suspended = set_status(&h, &user_id, UserStatus::Suspended).await;
    assert!(
        matches!(suspended, Err(Error::StoreError { .. })),
        "{suspended:?}"
    );
    h.repo.set_code_list_fail_mode(false);
    assert_eq!(
        h.repo.get_all_users().await[0].status,
        UserStatus::Suspended
    );
    assert!(h.repo.get_all_sessions().await.is_empty());

    let unredeemed = async || {
        let codes = h.repo.get_all_authorization_codes().await;
        codes.iter().filter(|c| c.consumed_at.is_none()).count()
    };
    assert_eq!(unredeemed().await, 1);
    set_status(&h, &user_id, UserStatus::Suspended)
        .await
        .expect("repeating the suspension is accepted");
    assert_eq!(unredeemed().await, 0, "and it cancels what is left");
}

/// A harness whose user has a live session and an unredeemed code, which is
/// returned with the user's id.
async fn with_session_and_code() -> (Harness, String, String) {
    let h = Harness::new(config());
    let (opened, _) = issued_code(&h, &["mcp:read"]).await;
    h.service
        .oauth_exchange_code(exchange_request(&opened, VERIFIER))
        .await
        .expect("redeem");
    let (code, _) = issued_code(&h, &["mcp:read"]).await;
    let user_id = only_user_id(&h).await;
    (h, user_id, code)
}

/// What an operator does after a deletion that did not succeed: delete the user
/// again, and if that is refused because the user is already deleted, revoke
/// their sessions. Returns how many that revoked, or `None` if it was not
/// needed. Afterwards nothing is left, and every step can be repeated.
async fn finish_deletion(h: &Harness, user_id: &str, code: &str, case: &str) -> Option<u64> {
    let revoke = async || {
        h.service
            .admin_revoke_user_sessions(&operator(), user_id, None)
            .await
            .unwrap_or_else(|e| panic!("{case}: {e:?}"))
    };
    let revoked = match h.service.admin_delete_user(&operator(), user_id).await {
        Ok(()) => None,
        Err(Error::InvalidRequest { .. }) => Some(revoke().await),
        Err(other) => panic!("{case}: {other:?}"),
    };

    assert!(h.repo.get_all_sessions().await.is_empty(), "{case}");
    let codes = h.repo.get_all_authorization_codes().await;
    assert!(codes.iter().all(|c| c.consumed_at.is_some()), "{case}");
    let redeemed = h
        .service
        .oauth_exchange_code(exchange_request(code, VERIFIER))
        .await;
    assert!(
        matches!(redeemed, Err(Error::InvalidGrant { .. })),
        "{case}: {redeemed:?}"
    );

    assert_eq!(revoke().await, 0, "{case}");
    let deleted = h.service.admin_delete_user(&operator(), user_id).await;
    assert!(
        matches!(deleted, Err(Error::InvalidRequest { .. })),
        "{case}: {deleted:?}"
    );
    let user = h.repo.get_user_by_id(user_id).await.expect("read");
    assert_eq!(user.expect("kept").status, UserStatus::Deleted, "{case}");
    revoked
}

/// A deletion that could not cancel the codes, or revoke the sessions, or do
/// either, reports the error and has still deleted the user. Once the store works again,
/// revoking the user's sessions removes what is left. The audit event and the
/// notice of the deletion itself are not sent any more.
#[tokio::test]
async fn a_deletion_that_failed_can_be_finished() {
    for (codes_fail, sessions_fail, left) in [(true, false, 1), (false, true, 1), (true, true, 2)] {
        let case = format!("codes fail: {codes_fail}, sessions fail: {sessions_fail}");
        let (h, user_id, code) = with_session_and_code().await;
        h.repo.set_code_list_fail_mode(codes_fail);
        h.repo.set_session_fail_mode(sessions_fail).await;
        let deleted = h.service.admin_delete_user(&operator(), &user_id).await;
        assert!(
            matches!(deleted, Err(Error::StoreError { .. })),
            "{case}: {deleted:?}"
        );
        let revoked = h
            .service
            .admin_revoke_user_sessions(&operator(), &user_id, None)
            .await;
        assert!(
            matches!(revoked, Err(Error::StoreError { .. })),
            "{case}: {revoked:?}"
        );

        h.repo.set_code_list_fail_mode(false);
        h.repo.set_session_fail_mode(false).await;
        let revoked = finish_deletion(&h, &user_id, &code, &case).await;
        assert_eq!(revoked, Some(left), "{case}");

        let events = h.events_of(AuditEventType::AllSessionsRevoked).await;
        assert_eq!(events[0].operator, Some(operator()), "{case}");
        assert_eq!(events[0].actor.as_deref(), Some(user_id.as_str()), "{case}");
        assert_eq!(events[0].detail["sessions_revoked"], left, "{case}");
        assert!(h.events_of(AuditEventType::UserDeleted).await.is_empty());
        let notices = h.user_sync.calls().await;
        assert!(
            !notices
                .iter()
                .any(|n| matches!(n, UserSyncCall::Deleted(_))),
            "{case}"
        );
    }
}

/// The same for a deletion that is cut off, by a timeout or a closed connection,
/// before any one of its store calls.
#[tokio::test]
async fn a_deletion_that_was_cut_off_can_be_finished() {
    let mut revoked = Vec::new();
    for calls in 0.. {
        let (h, user_id, code) = with_session_and_code().await;
        h.repo.set_step_mode(true);
        let operator = operator();
        let deletion = h.service.admin_delete_user(&operator, &user_id);
        let mut deletion = Box::pin(tokio::task::unconstrained(deletion));
        let mut cx = Context::from_waker(Waker::noop());
        // Each poll runs up to the next store call.
        let finished = (0..=calls).any(|_| deletion.as_mut().poll(&mut cx).is_ready());
        drop(deletion);
        h.repo.set_step_mode(false);
        if finished {
            break;
        }
        revoked.push(finish_deletion(&h, &user_id, &code, &format!("{calls} store calls")).await);
    }
    // Cut off before the status write, the second deletion does everything.
    // After it, both the code and the session are left at first, and at the
    // last store call only the session.
    assert_eq!(revoked.first(), Some(&None));
    assert_eq!(revoked.iter().flatten().next(), Some(&2), "{revoked:?}");
    assert_eq!(revoked.last(), Some(&Some(1)), "{revoked:?}");
}

#[tokio::test]
async fn narrowing_by_session_id_narrows_the_unredeemed_code() {
    let h = Harness::new(config());
    let (code, approved) = issued_code(&h, &["mcp:read", "mcp:write"]).await;
    let user_id = only_user_id(&h).await;

    let summary = h
        .service
        .admin_narrow_user_session_scopes(
            &operator(),
            &user_id,
            &approved.session_id,
            &narrow_to(&["mcp:read"]),
        )
        .await
        .expect("narrow");
    assert_eq!(summary.id, approved.session_id);
    assert_eq!(summary.session_kind, SessionKind::OauthClient);
    assert_eq!(summary.audience, MCP);
    assert_eq!(summary.client_id.as_deref(), Some(CLIENT_ID));
    assert_eq!(summary.scopes, vec!["mcp:read"]);

    let narrowed = h.events_of(AuditEventType::SessionScopesNarrowed).await;
    assert_eq!(narrowed.len(), 1);
    assert_eq!(
        narrowed[0].detail["removed_scopes"],
        serde_json::json!(["mcp:write"])
    );

    let tokens = h
        .service
        .oauth_exchange_code(exchange_request(&code, VERIFIER))
        .await
        .expect("exchange");
    assert_eq!(tokens.scope.as_deref(), Some("mcp:read"));
    assert_eq!(
        decode_claims(&tokens.access_token).scope.as_deref(),
        Some("mcp:read")
    );
    assert_eq!(h.repo.get_all_sessions().await[0].scopes, vec!["mcp:read"]);
}

#[tokio::test]
async fn an_expired_unredeemed_code_leaves_nothing_to_revoke_or_narrow() {
    let mut raw = raw_config();
    raw.oauth21.auth_code_ttl = "1s".to_string();
    let h = Harness::new(Config::resolve(raw).expect("resolves"));
    let (_, approved) = issued_code(&h, &["mcp:read"]).await;
    let user_id = only_user_id(&h).await;
    tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
    assert_nothing_left(&h, &user_id, &approved.session_id).await;
}

/// The id names nothing: both operations by id are `404`, the bulk call counts
/// zero, and the two `404`s are not audited.
async fn assert_nothing_left(h: &Harness, user_id: &str, session_id: &str) {
    let narrowed = h
        .service
        .admin_narrow_user_session_scopes(&operator(), user_id, session_id, &narrow_to(&[]))
        .await;
    assert!(
        matches!(narrowed, Err(Error::NotFound { .. })),
        "{narrowed:?}"
    );
    let revoked = h
        .service
        .admin_revoke_user_session(&operator(), user_id, session_id)
        .await;
    assert!(
        matches!(revoked, Err(Error::NotFound { .. })),
        "{revoked:?}"
    );
    for event_type in [
        AuditEventType::SessionRevoked,
        AuditEventType::SessionScopesNarrowed,
    ] {
        assert!(h.events_of(event_type).await.is_empty());
    }
    let count = h
        .service
        .admin_revoke_user_sessions(&operator(), user_id, None)
        .await
        .expect("bulk revocation");
    assert_eq!(count, 0);
}

#[tokio::test]
async fn ids_that_name_nothing_stay_not_found() {
    // Another user's id, while the code is still redeemable.
    let h = Harness::new(config());
    let (code, approved) = issued_code(&h, &["mcp:read"]).await;
    let other = h
        .repo
        .create_user(&NewUser {
            external_id: "someone-else".to_string(),
            provider: PROVIDER.to_string(),
            email: None,
            display_name: None,
        })
        .await
        .expect("create user");
    assert_nothing_left(&h, &other.id, &approved.session_id).await;

    // A session that was opened and has ended.
    h.service
        .oauth_exchange_code(exchange_request(&code, VERIFIER))
        .await
        .expect("the other user's calls did not touch the code");
    let session = h.repo.get_all_sessions().await.remove(0);
    h.repo
        .revoke_family(&session.user_id, &session.family_id)
        .await
        .expect("the client signs out");
    assert_nothing_left(&h, &session.user_id, &approved.session_id).await;

    // A code that a failed redemption used up.
    let h = Harness::new(config());
    let (code, approved) = issued_code(&h, &["mcp:read"]).await;
    let user_id = only_user_id(&h).await;
    let refused = h
        .service
        .oauth_exchange_code(exchange_request(&code, &"x".repeat(43)))
        .await;
    assert!(matches!(refused, Err(Error::InvalidGrant { .. })));
    assert_nothing_left(&h, &user_id, &approved.session_id).await;
}

#[tokio::test]
async fn narrowing_an_unredeemed_code_keeps_the_rules_for_scopes() {
    let h = Harness::new(config());
    let (_, approved) = issued_code(&h, &["mcp:read"]).await;
    let user_id = only_user_id(&h).await;
    for refused in [&["mcp:write"][..], &["mcp:read", "mcp:write"][..]] {
        let result = h
            .service
            .admin_narrow_user_session_scopes(
                &operator(),
                &user_id,
                &approved.session_id,
                &narrow_to(refused),
            )
            .await;
        assert!(
            matches!(result, Err(Error::InvalidRequest { .. })),
            "{result:?}"
        );
    }
    // The current scopes are an accepted no-op, which is not audited.
    let unchanged = h
        .service
        .admin_narrow_user_session_scopes(
            &operator(),
            &user_id,
            &approved.session_id,
            &narrow_to(&["mcp:read"]),
        )
        .await
        .expect("no-op");
    assert_eq!(unchanged.scopes, vec!["mcp:read"]);
    assert!(h
        .events_of(AuditEventType::SessionScopesNarrowed)
        .await
        .is_empty());
}

/// A redemption that stopped for good after consuming its code (a timeout or a
/// crash) has stored no session and never will. A revocation cannot know that,
/// so it succeeds and makes sure of it; a narrowing has nothing to write to.
#[tokio::test]
async fn a_redemption_cut_off_after_consuming_the_code_can_be_revoked_but_not_narrowed() {
    let h = Harness::new(config());
    let (code, approved) = issued_code(&h, &["mcp:read", "mcp:write"]).await;
    let user_id = only_user_id(&h).await;
    let now = Timestamp::now();
    h.repo
        .consume_authorization_code(
            &oauth21_digest(&code),
            now,
            now + SignedDuration::from_hours(1),
        )
        .await
        .expect("consume");

    let narrowed = h
        .service
        .admin_narrow_user_session_scopes(
            &operator(),
            &user_id,
            &approved.session_id,
            &narrow_to(&["mcp:read"]),
        )
        .await;
    assert!(
        matches!(narrowed, Err(Error::Conflict { .. })),
        "{narrowed:?}"
    );
    h.service
        .admin_revoke_user_session(&operator(), &user_id, &approved.session_id)
        .await
        .expect("revoke");
    let again = h
        .service
        .admin_revoke_user_session(&operator(), &user_id, &approved.session_id)
        .await;
    assert!(matches!(again, Err(Error::NotFound { .. })), "{again:?}");
}

/// A redemption that takes more than a minute from consuming its code to
/// claiming its marker is refused and removes its own session, because a
/// revocation no longer looks at a code consumed that long ago. The test holds
/// the redemption up for real, once its session is stored, so it runs for a
/// minute.
#[tokio::test]
async fn a_redemption_held_up_for_more_than_a_minute_is_refused() {
    let h = Harness::new(config());
    let (code, _) = issued_code(&h, &["mcp:read"]).await;

    h.repo.set_step_mode(true);
    let mut redemption = Box::pin(tokio::task::unconstrained(
        h.service
            .oauth_exchange_code(exchange_request(&code, VERIFIER)),
    ));
    let mut cx = Context::from_waker(Waker::noop());
    while h.repo.get_all_sessions().await.is_empty() {
        assert!(
            redemption.as_mut().poll(&mut cx).is_pending(),
            "the redemption ended before it stored a session"
        );
    }
    tokio::time::sleep(std::time::Duration::from_secs(61)).await;
    let redeemed = loop {
        if let Poll::Ready(result) = redemption.as_mut().poll(&mut cx) {
            break result;
        }
    };
    drop(redemption);
    h.repo.set_step_mode(false);

    assert!(
        matches!(redeemed, Err(Error::InvalidGrant { .. })),
        "{redeemed:?}"
    );
    assert!(h.repo.get_all_sessions().await.is_empty());
    assert!(h
        .events_of(AuditEventType::OauthCodeExchanged)
        .await
        .is_empty());
}

/// The operations that race a redemption in the tests below.
#[derive(Debug, Clone, Copy, PartialEq)]
enum OperatorCall {
    RevokeById,
    RevokeAll,
    RevokeOauthClient,
    Suspend,
    /// Both, one right after the other.
    SuspendAndReactivate,
    Narrow,
}

/// Both requests' results, and whether the redemption had finished before the
/// operator's call returned.
struct Race {
    redeemed: oidc_exchange_core::error::Result<TokenResponse>,
    /// The number of sessions revoked (`1` for a call that does not say), or `0`
    /// for a narrowing.
    operator: oidc_exchange_core::error::Result<u64>,
    redeemed_first: bool,
}

/// Run two requests against each other, one store call at a time, and return
/// both results and whether the first finished before the second. `order` says
/// who makes each next call (`true`: the second); it is extended with `false`
/// whenever it runs out while both are unfinished.
async fn interleave<A, B>(
    h: &Harness,
    order: &mut Vec<bool>,
    first: impl Future<Output = A>,
    second: impl Future<Output = B>,
) -> (A, B, bool) {
    h.repo.set_step_mode(true);
    let mut first = Box::pin(tokio::task::unconstrained(first));
    let mut second = Box::pin(tokio::task::unconstrained(second));

    let mut cx = Context::from_waker(Waker::noop());
    let (mut first_result, mut second_result) = (None, None);
    let mut first_was_first = false;
    let mut step = 0;
    while first_result.is_none() || second_result.is_none() {
        let seconds_turn = match (&first_result, &second_result) {
            (None, None) => {
                if step == order.len() {
                    order.push(false);
                }
                step += 1;
                order[step - 1]
            }
            (first_result, _) => first_result.is_some(),
        };
        if seconds_turn {
            if let Poll::Ready(result) = second.as_mut().poll(&mut cx) {
                second_result = Some(result);
            }
        } else if let Poll::Ready(result) = first.as_mut().poll(&mut cx) {
            first_result = Some(result);
            first_was_first = second_result.is_none();
        }
    }
    drop((first, second));
    h.repo.set_step_mode(false);
    (
        first_result.expect("finished"),
        second_result.expect("finished"),
        first_was_first,
    )
}

/// Turn `order` into the next one to try: the last `false` becomes `true`, and
/// what follows it is dropped. `false` when every order has been tried.
fn next_order(order: &mut Vec<bool>) -> bool {
    while order.last() == Some(&true) {
        order.pop();
    }
    match order.last_mut() {
        Some(last) => {
            *last = true;
            true
        }
        None => false,
    }
}

/// [`interleave`] one redemption and one operator call.
async fn race(
    h: &Harness,
    code: &str,
    session_id: &str,
    call: OperatorCall,
    order: &mut Vec<bool>,
) -> Race {
    let user_id = only_user_id(h).await;
    let redemption = h
        .service
        .oauth_exchange_code(exchange_request(code, VERIFIER));
    let operator_call = async {
        let operator = operator();
        match call {
            OperatorCall::RevokeById => h
                .service
                .admin_revoke_user_session(&operator, &user_id, session_id)
                .await
                .map(|()| 1),
            OperatorCall::RevokeAll => {
                h.service
                    .admin_revoke_user_sessions(&operator, &user_id, None)
                    .await
            }
            OperatorCall::RevokeOauthClient => {
                h.service
                    .admin_revoke_user_sessions(&operator, &user_id, Some(SessionKind::OauthClient))
                    .await
            }
            OperatorCall::Suspend => set_status(h, &user_id, UserStatus::Suspended)
                .await
                .map(|_| 1),
            OperatorCall::SuspendAndReactivate => {
                set_status(h, &user_id, UserStatus::Suspended).await?;
                set_status(h, &user_id, UserStatus::Active).await.map(|_| 1)
            }
            OperatorCall::Narrow => h
                .service
                .admin_narrow_user_session_scopes(
                    &operator,
                    &user_id,
                    session_id,
                    &narrow_to(&["mcp:read"]),
                )
                .await
                .map(|_| 0),
        }
    };
    let (redeemed, operator, redeemed_first) =
        interleave(h, order, redemption, operator_call).await;
    Race {
        redeemed,
        operator,
        redeemed_first,
    }
}

/// Signs nothing. The tests below run tens of thousands of redemptions, and a
/// debug build spends most of that time on real signatures.
struct UnsignedKeys;

#[async_trait::async_trait]
impl KeyManager for UnsignedKeys {
    async fn sign(&self, _payload: &[u8]) -> oidc_exchange_core::error::Result<Vec<u8>> {
        Ok(vec![0; 64])
    }
    async fn verify(&self, _: &[u8], _: &[u8]) -> oidc_exchange_core::error::Result<bool> {
        Ok(true)
    }
    async fn public_jwk(&self) -> oidc_exchange_core::error::Result<Value> {
        Ok(Value::Null)
    }
    fn algorithm(&self) -> &str {
        "EdDSA"
    }
    fn key_id(&self) -> &str {
        "unsigned"
    }
}

/// Every order in which the store calls of a redemption and of `call` can
/// interleave, including each of them running entirely before the other.
/// `check` gets the outcome of each.
async fn in_every_order<F>(call: OperatorCall, check: F)
where
    F: AsyncFn(&Harness, &str, Race, &[bool]),
{
    let config = config();
    let mut order: Vec<bool> = Vec::new();
    let mut orders = 0;
    loop {
        let h = Harness::with_keys(
            config.clone(),
            MockRepository::new(),
            Box::new(UnsignedKeys),
        );
        let (code, approved) = issued_code(&h, &["mcp:read", "mcp:write"]).await;
        let outcome = race(&h, &code, &approved.session_id, call, &mut order).await;
        check(&h, &code, outcome, &order).await;
        orders += 1;
        if !next_order(&mut order) {
            break;
        }
    }
    assert!(orders > 500, "{call:?}: only {orders} orders were tried");
}

#[tokio::test]
async fn no_order_lets_a_redemption_outlive_a_revocation() {
    for call in [
        OperatorCall::RevokeById,
        OperatorCall::RevokeAll,
        OperatorCall::RevokeOauthClient,
        OperatorCall::Suspend,
        OperatorCall::SuspendAndReactivate,
    ] {
        in_every_order(call, async |h, code, outcome, order| {
            // The grant exists from before both calls until one of them ends
            // it, so the revocation always finds it.
            let revoked = outcome
                .operator
                .unwrap_or_else(|e| panic!("{call:?} {order:?}: {e:?}"));
            assert!(
                (1..=2).contains(&revoked),
                "{call:?} {order:?}: counted {revoked}"
            );
            assert!(
                h.repo.get_all_sessions().await.is_empty(),
                "{call:?} {order:?}: a session survived"
            );
            if !outcome.redeemed_first {
                assert!(
                    matches!(
                        outcome.redeemed,
                        Err(Error::InvalidGrant { .. } | Error::UserSuspended { .. })
                    ),
                    "{call:?} {order:?}: redeemed after the revocation returned"
                );
            }
            assert_eq!(
                h.events_of(AuditEventType::OauthCodeExchanged).await.len(),
                usize::from(outcome.redeemed.is_ok()),
                "{call:?} {order:?}: the audit trail matches the response"
            );
            // The code is dead for good.
            let again = h
                .service
                .oauth_exchange_code(exchange_request(code, VERIFIER))
                .await;
            assert!(again.is_err(), "{call:?} {order:?}");
            assert!(h.repo.get_all_sessions().await.is_empty());
        })
        .await;
    }
}

/// A consent page that is approved around the time of a suspension. If the
/// approval was answered before the user was active again, its code is dead,
/// whenever the approval stored it.
#[tokio::test]
async fn no_order_lets_an_approval_outlive_a_suspension() {
    let config = config();
    let mut order: Vec<bool> = Vec::new();
    let mut orders = 0;
    loop {
        let h = Harness::with_keys(
            config.clone(),
            MockRepository::new(),
            Box::new(UnsignedKeys),
        );
        let consent = to_consent(&h, base_params()).await;
        let user_id = only_user_id(&h).await;
        let operator = operator();
        let body = approve_body(consent.tx_nonce.expose(), &["mcp:read"]);
        let approval = h
            .service
            .oauth_approve_transaction(&operator, &consent.tx_id, &body);
        let suspension = async {
            set_status(&h, &user_id, UserStatus::Suspended)
                .await
                .expect("suspend");
            set_status(&h, &user_id, UserStatus::Active)
                .await
                .expect("reactivate");
        };
        let (approved, (), approved_first) = interleave(&h, &mut order, approval, suspension).await;
        match approved {
            Ok(approved) if approved_first => {
                assert_code_refused(&h, &code_of(&approved)).await;
            }
            Ok(_) => {}
            Err(Error::UserSuspended { .. }) => {}
            Err(other) => panic!("{order:?}: {other:?}"),
        }
        orders += 1;
        if !next_order(&mut order) {
            break;
        }
    }
    assert!(orders > 50, "only {orders} orders were tried");
}

/// A status change that overlaps a deletion, after which the person signs up
/// again. The deleted user stays deleted, and each request is answered, audited
/// and sent to user sync as if one had run after the other.
#[tokio::test]
async fn no_order_lets_a_status_change_undo_a_deletion() {
    let config = config();
    for before in [UserStatus::Active, UserStatus::Suspended] {
        for to in [UserStatus::Active, UserStatus::Suspended] {
            let mut order: Vec<bool> = Vec::new();
            let (mut applied, mut refused) = (0, 0);
            loop {
                let h = Harness::new(config.clone());
                let identity = NewUser {
                    external_id: "sub".to_string(),
                    provider: PROVIDER.to_string(),
                    email: None,
                    display_name: None,
                };
                let user = h.repo.create_user(&identity).await.expect("create");
                h.repo
                    .update_user(&user.id, &status_patch(before.clone()))
                    .await
                    .expect("set up the status");

                let operator = operator();
                let change = set_status(&h, &user.id, to.clone());
                let deletion = async {
                    h.service.admin_delete_user(&operator, &user.id).await?;
                    h.service.admin_create_user(&operator, &identity).await
                };
                let (changed, recreated, _) = interleave(&h, &mut order, change, deletion).await;
                let case = format!("{before:?} to {to:?}, {order:?}");
                let recreated = recreated.unwrap_or_else(|e| panic!("{case}: {e:?}"));

                let stored = h.repo.get_user_by_id(&user.id).await.expect("read");
                assert_eq!(stored.expect("kept").status, UserStatus::Deleted, "{case}");
                let live = h.repo.get_user_by_external_id("sub", PROVIDER).await;
                assert_eq!(live.expect("read").expect("live").id, recreated.id);

                match &changed {
                    Ok(user) => {
                        assert_eq!(user.status, to, "{case}");
                        applied += 1;
                    }
                    Err(Error::InvalidRequest { reason }) => {
                        assert_eq!(
                            *reason,
                            format!("invalid status transition: Deleted -> {to:?}"),
                            "{case}"
                        );
                        refused += 1;
                    }
                    Err(other) => panic!("{case}: {other:?}"),
                }
                let event_type = match to {
                    UserStatus::Suspended => AuditEventType::UserSuspended,
                    _ => AuditEventType::UserUpdated,
                };
                assert_eq!(
                    h.events_of(event_type).await.len(),
                    usize::from(changed.is_ok()),
                    "{case}"
                );
                assert_eq!(h.events_of(AuditEventType::UserDeleted).await.len(), 1);
                let notices = h.user_sync.calls().await;
                let updated = notices
                    .iter()
                    .filter(|call| matches!(call, UserSyncCall::Updated { .. }))
                    .count();
                assert_eq!(updated, usize::from(changed.is_ok()), "{case}");
                if !next_order(&mut order) {
                    break;
                }
            }
            assert!(applied > 0 && refused > 0, "{applied} and {refused} orders");
        }
    }
}

/// Two deletions of one user: one is answered with success and reported, and
/// the other is refused.
#[tokio::test]
async fn no_order_deletes_a_user_twice() {
    let config = config();
    let mut order: Vec<bool> = Vec::new();
    loop {
        let h = Harness::new(config.clone());
        let user = h
            .repo
            .create_user(&NewUser {
                external_id: "sub".to_string(),
                provider: PROVIDER.to_string(),
                email: None,
                display_name: None,
            })
            .await
            .expect("create");
        let operator = operator();
        let (first, second, _) = interleave(
            &h,
            &mut order,
            h.service.admin_delete_user(&operator, &user.id),
            h.service.admin_delete_user(&operator, &user.id),
        )
        .await;
        match (&first, &second) {
            (Ok(()), Err(Error::InvalidRequest { reason }))
            | (Err(Error::InvalidRequest { reason }), Ok(())) => {
                assert_eq!(reason, "invalid status transition: Deleted -> Deleted");
            }
            other => panic!("{order:?}: {other:?}"),
        }
        assert_eq!(h.events_of(AuditEventType::UserDeleted).await.len(), 1);
        assert_eq!(h.user_sync.calls().await.len(), 1, "{order:?}");
        if !next_order(&mut order) {
            break;
        }
    }
}

/// A suspended user is suspended again while they are reactivated and a client
/// opens a session for them. If they end up suspended, the session is gone.
#[tokio::test]
async fn no_order_lets_a_session_outlive_a_second_suspension() {
    let config = config();
    let mut order: Vec<bool> = Vec::new();
    let (mut kept, mut revoked, mut cleaned) = (0, 0, 0);
    loop {
        let h = Harness::with_keys(
            config.clone(),
            MockRepository::new(),
            Box::new(UnsignedKeys),
        );
        let consent = to_consent(&h, base_params()).await;
        let user_id = only_user_id(&h).await;
        set_status(&h, &user_id, UserStatus::Suspended)
            .await
            .expect("suspend");

        let operator = operator();
        let body = approve_body(consent.tx_nonce.expose(), &["mcp:read"]);
        let suspension = set_status(&h, &user_id, UserStatus::Suspended);
        let sign_in = async {
            set_status(&h, &user_id, UserStatus::Active)
                .await
                .expect("reactivate");
            let approved = h
                .service
                .oauth_approve_transaction(&operator, &consent.tx_id, &body)
                .await?;
            h.service
                .oauth_exchange_code(exchange_request(&code_of(&approved), VERIFIER))
                .await
        };
        let (suspended, signed_in, _) = interleave(&h, &mut order, suspension, sign_in).await;
        suspended.unwrap_or_else(|e| panic!("{order:?}: {e:?}"));

        let sessions = h.repo.get_all_sessions().await.len();
        let user = h.repo.get_user_by_id(&user_id).await.expect("read");
        if user.expect("exists").status == UserStatus::Active {
            match &signed_in {
                Ok(_) if sessions == 1 => kept += 1,
                // The suspension wrote its status first, and cleaned up after
                // the reactivation and the approval. Like a first suspension,
                // a repeated one then removes what they left, and the client
                // has to sign in again.
                Ok(_) | Err(Error::InvalidGrant { .. }) if sessions == 0 => cleaned += 1,
                other => panic!("{order:?}: {other:?}, {sessions} sessions"),
            }
        } else {
            assert_eq!(sessions, 0, "{order:?}: a session survived");
            revoked += usize::from(signed_in.is_ok());
        }
        // A refused approval records a `UserSuspended` failure.
        let suspensions = h.events_of(AuditEventType::UserSuspended).await;
        let suspensions = suspensions
            .iter()
            .filter(|e| e.outcome == AuditOutcome::Success);
        assert_eq!(suspensions.count(), 2, "{order:?}");
        if !next_order(&mut order) {
            break;
        }
    }
    assert!(
        kept > 0 && revoked > 0 && cleaned > 0,
        "{kept}, {revoked} and {cleaned} orders"
    );
}

/// The store fails to claim the redemption marker just after it stored the
/// session. The redemption fails, and the session it stored is revoked: nobody
/// holds its token, so it would only be left stored and counted.
#[tokio::test]
async fn a_redemption_whose_marker_fails_leaves_no_session() {
    let h = Harness::new(config());
    let (code, _) = issued_code(&h, &["mcp:read"]).await;
    h.repo.set_single_use_fail_mode(true);
    let redeemed = h
        .service
        .oauth_exchange_code(exchange_request(&code, VERIFIER))
        .await;
    h.repo.set_single_use_fail_mode(false);
    assert!(
        matches!(redeemed, Err(Error::StoreError { .. })),
        "{redeemed:?}"
    );
    let sessions = h.repo.get_all_sessions().await;
    assert!(
        sessions.is_empty(),
        "the stored session survived: {sessions:?}"
    );
}

/// Signs nothing and says so.
struct FailingKeys;

#[async_trait::async_trait]
impl KeyManager for FailingKeys {
    async fn sign(&self, _payload: &[u8]) -> oidc_exchange_core::error::Result<Vec<u8>> {
        Err(Error::KeyError {
            detail: "failing fixture key".into(),
        })
    }
    async fn verify(&self, _: &[u8], _: &[u8]) -> oidc_exchange_core::error::Result<bool> {
        Ok(false)
    }
    async fn public_jwk(&self) -> oidc_exchange_core::error::Result<Value> {
        Ok(Value::Null)
    }
    fn algorithm(&self) -> &str {
        "EdDSA"
    }
    fn key_id(&self) -> &str {
        "failing"
    }
}

/// The access token cannot be signed after the session was stored. The
/// redemption fails, and the session is revoked under its owner: nobody holds
/// its token.
#[tokio::test]
async fn a_redemption_whose_signing_fails_leaves_no_session() {
    let h = Harness::with_keys(config(), MockRepository::new(), Box::new(FailingKeys));
    let (code, _) = issued_code(&h, &["mcp:read"]).await;
    let redeemed = h
        .service
        .oauth_exchange_code(exchange_request(&code, VERIFIER))
        .await;
    assert!(
        matches!(redeemed, Err(Error::KeyError { .. })),
        "{redeemed:?}"
    );
    let sessions = h.repo.get_all_sessions().await;
    assert!(
        sessions.is_empty(),
        "the stored session survived: {sessions:?}"
    );
}

/// A redemption that stopped for good between storing its session and claiming
/// its marker. A revocation of all sessions claims the marker, removes that
/// session under the owner the code names, and counts it once: the sweep of
/// the stored sessions that follows finds nothing left of it.
#[tokio::test]
async fn a_redemption_cut_off_after_storing_its_session_is_revoked_and_counted_once() {
    let h = Harness::new(config());
    let (code, _) = issued_code(&h, &["mcp:read"]).await;
    let user_id = only_user_id(&h).await;
    let now = Timestamp::now();
    let consumed = h
        .repo
        .consume_authorization_code(
            &oauth21_digest(&code),
            now,
            now + SignedDuration::from_hours(1),
        )
        .await
        .expect("consume");
    let AuthCodeConsumeResult::Consumed(consumed) = consumed else {
        panic!("{consumed:?}");
    };
    let mut session =
        oidc_exchange_test_utils::session_contract::family_chain("oauth21:cut-off", 0, &user_id)
            .gen0;
    session.family_id = consumed.family_id.clone();
    session.session_kind = SessionKind::OauthClient;
    session.audience = consumed.resource.clone();
    session.client_id = Some(consumed.client_id.clone());
    session.scopes = consumed.scopes.clone();
    h.repo.store_refresh_token(&session).await.expect("store");

    let revoked = h
        .service
        .admin_revoke_user_sessions(&operator(), &user_id, None)
        .await
        .expect("revoke");
    assert_eq!(revoked, 1, "the one session is counted once");
    assert!(h.repo.get_all_sessions().await.is_empty());
}

/// How a first suspension can stop halfway: cut off just after it wrote the
/// status, or failed because the codes could not be cancelled (the sessions
/// are still revoked then), or because the sessions could not be revoked.
#[derive(Clone, Copy, Debug)]
enum Halfway {
    CutOff,
    CodesFail,
    SessionsFail,
}

/// Suspend the user, and stop the way `halfway` says.
async fn suspend_halfway(h: &Harness, user_id: &str, halfway: Halfway) {
    match halfway {
        Halfway::CutOff => {
            h.repo
                .update_user(user_id, &status_patch(UserStatus::Suspended))
                .await
                .expect("the status write");
        }
        Halfway::CodesFail => {
            h.repo.set_code_list_fail_mode(true);
            let failed = set_status(h, user_id, UserStatus::Suspended).await;
            h.repo.set_code_list_fail_mode(false);
            assert!(
                matches!(failed, Err(Error::StoreError { .. })),
                "{failed:?}"
            );
        }
        Halfway::SessionsFail => {
            h.repo.set_session_fail_mode(true).await;
            let failed = set_status(h, user_id, UserStatus::Suspended).await;
            h.repo.set_session_fail_mode(false).await;
            assert!(
                matches!(failed, Err(Error::StoreError { .. })),
                "{failed:?}"
            );
        }
    }
}

/// The codes that a client could still redeem.
async fn unredeemed(h: &Harness) -> usize {
    let codes = h.repo.get_all_authorization_codes().await;
    codes.iter().filter(|c| c.consumed_at.is_none()).count()
}

/// A suspension that stopped halfway is sent again. The second one answers
/// `200` and removes what the first one left: every session and every code.
#[tokio::test]
async fn a_repeated_suspension_finishes_one_that_stopped_halfway() {
    for halfway in [Halfway::CutOff, Halfway::CodesFail, Halfway::SessionsFail] {
        let (h, user_id, code) = with_session_and_code().await;
        suspend_halfway(&h, &user_id, halfway).await;
        assert!(
            !h.repo.get_all_sessions().await.is_empty() || unredeemed(&h).await > 0,
            "{halfway:?}: the first suspension left something"
        );

        let repeated = set_status(&h, &user_id, UserStatus::Suspended).await;
        assert_eq!(repeated.expect("repeat").status, UserStatus::Suspended);
        let sessions = h.repo.get_all_sessions().await;
        assert!(sessions.is_empty(), "{halfway:?}: {sessions:?}");
        assert_eq!(unredeemed(&h).await, 0, "{halfway:?}");

        set_status(&h, &user_id, UserStatus::Active)
            .await
            .expect("reactivate");
        let redeemed = h
            .service
            .oauth_exchange_code(exchange_request(&code, VERIFIER))
            .await;
        assert!(
            matches!(redeemed, Err(Error::InvalidGrant { .. })),
            "{halfway:?}: {redeemed:?}"
        );
    }
}

/// A client refreshes, with rotation, while a suspension stops halfway and the
/// operator sends it again. Once the second suspension has answered `200`, no
/// session is left and the refresh returns no tokens, whichever order their
/// store calls come in.
#[tokio::test]
async fn no_order_lets_a_refresh_outlive_a_repeated_suspension() {
    let config = config();
    for halfway in [Halfway::CutOff, Halfway::CodesFail, Halfway::SessionsFail] {
        let mut order: Vec<bool> = Vec::new();
        let (mut refreshed, mut refused) = (0, 0);
        loop {
            let h = Harness::with_keys(
                config.clone(),
                MockRepository::new(),
                Box::new(UnsignedKeys),
            );
            let token = replaced_token(&h, &["mcp:read"], 0).await;
            let user_id = only_user_id(&h).await;

            let answered = Cell::new(false);
            let refresh = async {
                let result = refresh_as_client(&h, &token).await;
                (result, answered.get())
            };
            let suspensions = async {
                suspend_halfway(&h, &user_id, halfway).await;
                let repeated = set_status(&h, &user_id, UserStatus::Suspended).await;
                answered.set(true);
                repeated
            };
            let ((refresh, was_answered), repeated, _) =
                interleave(&h, &mut order, refresh, suspensions).await;

            let case = format!("{halfway:?}, {order:?}");
            assert!(
                refresh.is_err() || !was_answered,
                "{case}: returned tokens after the suspension was answered"
            );
            repeated.unwrap_or_else(|e| panic!("{case}: {e:?}"));
            let sessions = h.repo.get_all_sessions().await;
            assert!(
                sessions.is_empty(),
                "{case}: a session survived: {sessions:?}"
            );
            match refresh {
                Ok(_) => refreshed += 1,
                Err(_) => refused += 1,
            }
            if !next_order(&mut order) {
                break;
            }
        }
        assert!(
            refreshed > 0 && refused > 0,
            "{halfway:?}: {refreshed} and {refused} orders"
        );
    }
}

/// The same for a client that redeems its code meanwhile: it gets no tokens
/// once the second suspension has answered.
#[tokio::test]
async fn no_order_lets_a_redemption_outlive_a_repeated_suspension() {
    let config = config();
    for halfway in [Halfway::CutOff, Halfway::CodesFail, Halfway::SessionsFail] {
        let mut order: Vec<bool> = Vec::new();
        let (mut redeemed, mut refused) = (0, 0);
        loop {
            let h = Harness::with_keys(
                config.clone(),
                MockRepository::new(),
                Box::new(UnsignedKeys),
            );
            let (code, _) = issued_code(&h, &["mcp:read"]).await;
            let user_id = only_user_id(&h).await;

            let answered = Cell::new(false);
            let redemption = async {
                let result = h
                    .service
                    .oauth_exchange_code(exchange_request(&code, VERIFIER))
                    .await;
                (result, answered.get())
            };
            let suspensions = async {
                suspend_halfway(&h, &user_id, halfway).await;
                let repeated = set_status(&h, &user_id, UserStatus::Suspended).await;
                answered.set(true);
                repeated
            };
            let ((redemption, was_answered), repeated, _) =
                interleave(&h, &mut order, redemption, suspensions).await;

            let case = format!("{halfway:?}, {order:?}");
            assert!(
                redemption.is_err() || !was_answered,
                "{case}: returned tokens after the suspension was answered"
            );
            repeated.unwrap_or_else(|e| panic!("{case}: {e:?}"));
            let sessions = h.repo.get_all_sessions().await;
            assert!(
                sessions.is_empty(),
                "{case}: a session survived: {sessions:?}"
            );
            assert_eq!(unredeemed(&h).await, 0, "{case}");
            match redemption {
                Ok(_) => redeemed += 1,
                Err(_) => refused += 1,
            }
            if !next_order(&mut order) {
                break;
            }
        }
        assert!(
            redeemed > 0 && refused > 0,
            "{halfway:?}: {redeemed} and {refused} orders"
        );
    }
}

/// Send a refresh token of `CLIENT_ID` to `/token`, and return the new one.
async fn refresh_as_client(h: &Harness, token: &str) -> oidc_exchange_core::error::Result<String> {
    let request = RefreshRequest {
        refresh_token: token.to_string(),
        client_id: Some(CLIENT_ID.to_string()),
        ..Default::default()
    };
    let response = h.service.refresh(request).await?;
    Ok(response.refresh_token.expect("rotates").into_inner())
}

/// Sign in, and return a refresh token that was replaced `times` times.
async fn replaced_token(h: &Harness, scopes: &[&str], times: usize) -> String {
    let (code, _) = issued_code(h, scopes).await;
    let tokens = h
        .service
        .oauth_exchange_code(exchange_request(&code, VERIFIER))
        .await
        .expect("sign in");
    let token = tokens.refresh_token.expect("token").into_inner();
    for _ in 0..times {
        refresh_as_client(h, &token).await.expect("refresh earlier");
    }
    token
}

/// A client signs out with a refresh token while another copy of it refreshes
/// twice. Both start from the same token, which is live or was replaced a moment
/// ago, once or twice. The session always ends, and the sign-out is recorded as
/// what ended it.
#[tokio::test]
async fn no_order_lets_a_refresh_outlive_a_sign_out() {
    let config = config();
    for replaced in 0..=2 {
        // The second refresh presents the newest token, or the first one again.
        for again in [false, true] {
            let mut order: Vec<bool> = Vec::new();
            let mut orders_by_refreshes = [0; 3];
            loop {
                let h = Harness::with_keys(
                    config.clone(),
                    MockRepository::new(),
                    Box::new(UnsignedKeys),
                );
                let token = replaced_token(&h, &["mcp:read"], replaced).await;

                let sign_out = h.service.revoke(RevokeRequest {
                    token: token.clone(),
                    ..Default::default()
                });
                let other_copy = async {
                    let Ok(newest) = refresh_as_client(&h, &token).await else {
                        return 0;
                    };
                    let next = if again { &token } else { &newest };
                    1 + usize::from(refresh_as_client(&h, next).await.is_ok())
                };
                let (signed_out, refreshes, _) =
                    interleave(&h, &mut order, sign_out, other_copy).await;

                let case = format!("replaced: {replaced}, again: {again}, {order:?}");
                signed_out.unwrap_or_else(|e| panic!("{case}: {e:?}"));
                let sessions = h.repo.get_all_sessions().await;
                assert!(sessions.is_empty(), "{case}: {sessions:?}");
                let recorded = h.events_of(AuditEventType::TokenRevocation).await;
                assert_eq!(recorded.len(), 1, "{case}: {recorded:?}");
                let alarms = h.events_of(AuditEventType::RefreshTokenReuse).await;
                assert!(alarms.is_empty(), "{case}: {alarms:?}");
                orders_by_refreshes[refreshes] += 1;
                if !next_order(&mut order) {
                    break;
                }
            }
            let [none, one, two] = orders_by_refreshes;
            assert!(
                none > 0 && one > 0 && two > 0,
                "{replaced}, {again}: {orders_by_refreshes:?}"
            );
        }
    }
}

/// Two copies of a refresh token arrive at the same moment. The token is live or
/// was replaced a moment ago, once or twice. One of them may be refused because
/// the other was faster, but the session goes on with the token of a copy that
/// was answered last, and there is no alarm.
#[tokio::test]
async fn no_order_of_two_copies_ends_the_session() {
    let config = config();
    for replaced in 0..=2 {
        let mut order: Vec<bool> = Vec::new();
        let (mut both, mut one) = (0, 0);
        loop {
            let h = Harness::with_keys(
                config.clone(),
                MockRepository::new(),
                Box::new(UnsignedKeys),
            );
            let token = replaced_token(&h, &["mcp:read"], replaced).await;
            let (first, second, _) = interleave(
                &h,
                &mut order,
                refresh_as_client(&h, &token),
                refresh_as_client(&h, &token),
            )
            .await;

            let case = format!("replaced: {replaced}, {order:?}");
            let sessions = h.repo.get_all_sessions().await;
            assert_eq!(sessions.len(), 1, "{case}");
            let live = &sessions[0].refresh_token_hash;
            let mut answered = 0;
            let mut answered_with_live = false;
            for answer in [first, second] {
                match answer {
                    Ok(token) => {
                        answered += 1;
                        answered_with_live |= oauth21_digest(&token) == *live;
                    }
                    Err(Error::InvalidToken { .. }) => {}
                    Err(other) => panic!("{case}: {other:?}"),
                }
            }
            assert!(answered_with_live, "{case}");
            assert_eq!(sessions[0].generation as usize, replaced + answered);
            let alarms = h.events_of(AuditEventType::RefreshTokenReuse).await;
            assert!(alarms.is_empty(), "{case}: {alarms:?}");
            if answered == 2 {
                both += 1;
            } else {
                one += 1;
            }
            if !next_order(&mut order) {
                break;
            }
        }
        assert!(both > 0 && one > 0, "{replaced}: {both} and {one} orders");
    }
}

/// A token that was replaced twice, and is still in its grace period, goes
/// through the same checks as one that was replaced once, against the session as
/// it is now.
#[tokio::test]
async fn a_token_in_its_grace_period_passes_the_checks_of_the_live_session() {
    for replaced in [1, 2] {
        let repo = MockRepository::new();
        let h = Harness::over(config(), repo.clone());
        let token = replaced_token(&h, &["mcp:read", "mcp:write"], replaced).await;
        let user_id = only_user_id(&h).await;
        let request = |client_id: &str, resource: Option<&str>, scope: Option<&str>| {
            h.service.refresh(RefreshRequest {
                refresh_token: token.clone(),
                client_id: Some(client_id.to_string()),
                resource: resource.map(str::to_string),
                scope: scope.map(str::to_string),
                ..Default::default()
            })
        };

        // The operator narrows the session after the token was replaced.
        let live = repo.get_all_sessions().await.remove(0);
        h.service
            .admin_narrow_user_session_scopes(
                &operator(),
                &user_id,
                &session_id_for_family(&live.family_id),
                &narrow_to(&["mcp:read"]),
            )
            .await
            .expect("narrow");
        let live = repo.get_all_sessions().await;

        let refused = request("another-client", None, None).await;
        assert!(
            matches!(refused, Err(Error::InvalidGrant { .. })),
            "{refused:?}"
        );
        let refused = request(CLIENT_ID, Some(FILES), None).await;
        assert!(
            matches!(refused, Err(Error::InvalidTarget { .. })),
            "{refused:?}"
        );
        let refused = request(CLIENT_ID, None, Some("mcp:write")).await;
        assert!(
            matches!(refused, Err(Error::InvalidScope { .. })),
            "{refused:?}"
        );
        assert_eq!(repo.get_all_sessions().await, live, "nothing has moved");

        let response = request(CLIENT_ID, None, None).await.expect("refresh");
        assert_eq!(response.scope.as_deref(), Some("mcp:read"));
        let live = repo.get_all_sessions().await;
        assert_eq!(live[0].scopes, ["mcp:read"]);
        assert_eq!(live[0].generation as usize, replaced + 1);

        // A suspension that has not revoked the sessions yet.
        repo.update_user(&user_id, &status_patch(UserStatus::Suspended))
            .await
            .expect("suspend");
        let refused = request(CLIENT_ID, None, None).await;
        assert!(
            matches!(refused, Err(Error::UserSuspended { .. })),
            "{refused:?}"
        );
        repo.update_user(&user_id, &status_patch(UserStatus::Active))
            .await
            .expect("reactivate");

        // The session expires at its own time.
        let mut expired = live[0].clone();
        expired.expires_at = Timestamp::now() - SignedDuration::from_secs(1);
        repo.store_refresh_token(&expired).await.expect("expire");
        let refused = request(CLIENT_ID, None, None).await;
        assert!(
            matches!(refused, Err(Error::InvalidToken { .. })),
            "{refused:?}"
        );
        assert_eq!(repo.get_all_sessions().await, [expired]);

        let alarms = h.events_of(AuditEventType::RefreshTokenReuse).await;
        assert!(alarms.is_empty(), "{alarms:?}");
    }
}

/// A `/token` sign-in of a registered user.
async fn sign_in(h: &Harness) -> oidc_exchange_core::error::Result<TokenResponse> {
    h.service
        .exchange(ExchangeRequest {
            credential: ExchangeCredential::AuthorizationCode {
                code: "upstream-code".to_string(),
                redirect_uri: "https://app.example.com/callback".to_string(),
            },
            provider: PROVIDER.to_string(),
            provider_access_token: None,
            client_addr: ClientAddr::Unknown,
            user_agent: None,
            device_id: None,
            location: None,
        })
        .await
}

/// A harness that registers nobody new, and the user that [`sign_in`] signs in.
async fn with_registered_user(config: &Config) -> (Harness, User) {
    let h = Harness::with_keys(
        config.clone(),
        MockRepository::new(),
        Box::new(UnsignedKeys),
    );
    let claims = MockIdentityProvider::default_claims();
    let user = h
        .repo
        .create_user(&NewUser {
            external_id: claims.subject,
            provider: PROVIDER.to_string(),
            email: claims.email,
            display_name: None,
        })
        .await
        .expect("register");
    (h, user)
}

/// The events of `h` that say how a sign-in ended.
async fn sign_in_outcomes(h: &Harness) -> Vec<AuditEvent> {
    let mut events = h.audit.events().await;
    events.retain(|event| {
        event.event_type == AuditEventType::TokenExchange || event.outcome != AuditOutcome::Success
    });
    events
}

/// A sign-in that runs at the same time as a suspension or deletion. It leaves
/// no session, and if it is refused, the answer and the audit event are those of
/// a sign-in that arrives afterwards. If the user is reactivated as well, the
/// sign-in may also count as one that arrives after that, and keep its session.
#[tokio::test]
async fn no_order_lets_a_sign_in_outlive_a_suspension_or_deletion() {
    let mut raw = raw_config();
    raw.registration.mode = "existing_users_only".to_string();
    let config = Config::resolve(raw).expect("resolves");
    for (statuses, refusal) in [
        (&[UserStatus::Suspended][..], AuditEventType::UserSuspended),
        (
            &[UserStatus::Deleted][..],
            AuditEventType::RegistrationDenied,
        ),
        (
            &[UserStatus::Suspended, UserStatus::Active][..],
            AuditEventType::UserSuspended,
        ),
    ] {
        let reactivated = statuses.last() == Some(&UserStatus::Active);
        let mut order: Vec<bool> = Vec::new();
        let (mut revoked, mut refused, mut kept) = (0, 0, 0);
        loop {
            let (h, user) = with_registered_user(&config).await;
            let status_changes = async {
                for status in statuses {
                    set_status(&h, &user.id, status.clone())
                        .await
                        .expect("set the status");
                }
            };
            let (signed_in, (), signed_in_first) =
                interleave(&h, &mut order, sign_in(&h), status_changes).await;
            let case = format!("{statuses:?} {order:?}");

            let sessions = h.repo.get_all_sessions().await.len();
            let outcomes = sign_in_outcomes(&h).await;
            assert_eq!(outcomes.len(), 1, "{case}: {outcomes:?}");
            match signed_in {
                Ok(_) => {
                    assert_eq!(outcomes[0].event_type, AuditEventType::TokenExchange);
                    assert!(signed_in_first || reactivated, "{case}: signed in");
                    assert!(
                        sessions == 0 || (!signed_in_first && reactivated),
                        "{case}: a session survived"
                    );
                    revoked += usize::from(sessions == 0);
                    kept += sessions;
                }
                Err(error) => {
                    assert_eq!(sessions, 0, "{case}: a session survived");
                    assert_eq!(outcomes[0].event_type, refusal, "{case}");
                    if !reactivated {
                        let late = sign_in(&h).await.expect_err("refused");
                        assert_eq!(error.client_description(), late.client_description());
                        let outcomes = sign_in_outcomes(&h).await;
                        assert_eq!(outcomes[0].event_type, outcomes[1].event_type);
                        assert_eq!(outcomes[0].severity, outcomes[1].severity);
                        assert_eq!(outcomes[0].outcome, outcomes[1].outcome);
                    }
                    refused += 1;
                }
            }
            if !next_order(&mut order) {
                break;
            }
        }
        assert!(revoked > 0 && refused > 0, "{statuses:?}");
        assert_eq!(kept > 0, reactivated, "{statuses:?}");
    }
}

/// Run `meanwhile` once a sign-in has stored its session, and before it looks at
/// the user again.
async fn sign_in_with(
    h: &Harness,
    meanwhile: impl Future<Output = ()>,
) -> oidc_exchange_core::error::Result<TokenResponse> {
    h.repo.set_step_mode(true);
    let mut signing_in = Box::pin(tokio::task::unconstrained(sign_in(h)));
    let mut cx = Context::from_waker(Waker::noop());
    while h.repo.get_all_sessions().await.is_empty() {
        assert!(
            signing_in.as_mut().poll(&mut cx).is_pending(),
            "the sign-in ended without looking at the user again"
        );
    }
    h.repo.set_step_mode(false);
    meanwhile.await;
    signing_in.await
}

/// Suspends every user while it signs, the way the service does.
struct SuspendingKeys(MockRepository);

#[async_trait::async_trait]
impl KeyManager for SuspendingKeys {
    async fn sign(&self, payload: &[u8]) -> oidc_exchange_core::error::Result<Vec<u8>> {
        for user in self.0.get_all_users().await {
            self.0
                .update_user(&user.id, &status_patch(UserStatus::Suspended))
                .await?;
            self.0.revoke_all_user_sessions(&user.id).await?;
        }
        UnsignedKeys.sign(payload).await
    }
    async fn verify(&self, _: &[u8], _: &[u8]) -> oidc_exchange_core::error::Result<bool> {
        Ok(true)
    }
    async fn public_jwk(&self) -> oidc_exchange_core::error::Result<Value> {
        Ok(Value::Null)
    }
    fn algorithm(&self) -> &str {
        UnsignedKeys.algorithm()
    }
    fn key_id(&self) -> &str {
        UnsignedKeys.key_id()
    }
}

/// Signing can take a while, for example with KMS. If the user is suspended
/// meanwhile, the sign-in does not return the access token.
#[tokio::test]
async fn a_sign_in_is_refused_if_the_user_is_suspended_while_it_signs() {
    let repo = MockRepository::new();
    let keys = SuspendingKeys(repo.clone());
    let h = Harness::with_keys(config(), repo, Box::new(keys));
    let signed_in = sign_in(&h).await;
    assert!(
        matches!(signed_in, Err(Error::UserSuspended { .. })),
        "{signed_in:?}"
    );
    assert!(h.events_of(AuditEventType::TokenExchange).await.is_empty());
}

/// The second look at the user, or the removal of the session that follows it,
/// fails. The caller gets an error and no tokens. If the session could not be
/// removed, it is left behind, but nobody has its refresh token.
#[tokio::test]
async fn a_sign_in_that_cannot_finish_the_check_returns_no_tokens() {
    for (suspended, lookup_fails, revocation_fails) in [
        (false, true, false),
        (false, true, true),
        (true, false, true),
    ] {
        let (h, user) = with_registered_user(&config()).await;
        let signed_in = sign_in_with(&h, async {
            if suspended {
                h.repo
                    .update_user(&user.id, &status_patch(UserStatus::Suspended))
                    .await
                    .expect("suspend");
            }
            h.repo.set_user_lookup_fail_mode(lookup_fails);
            h.repo.set_session_fail_mode(revocation_fails).await;
        })
        .await;
        assert!(
            matches!(signed_in, Err(Error::StoreError { .. })),
            "{signed_in:?}"
        );
        let events = h.audit.events().await;
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0].event_type, AuditEventType::StoreError);
        assert_eq!(
            h.repo.get_all_sessions().await.len(),
            usize::from(revocation_fails)
        );
    }
}

/// Refreshes return no new refresh token and leave the session as it is. Only
/// possible without `oauth21`.
fn config_without_rotation() -> Config {
    let mut raw = raw_config();
    raw.oauth21.enabled = false;
    raw.token.refresh_rotation = false;
    Config::resolve(raw).expect("resolves")
}

async fn refresh(h: &Harness, token: &str) -> oidc_exchange_core::error::Result<TokenResponse> {
    h.service
        .refresh(RefreshRequest {
            refresh_token: token.to_string(),
            ..Default::default()
        })
        .await
}

/// The events of `h` that say how a refresh ended.
async fn refresh_outcomes(h: &Harness) -> Vec<AuditEvent> {
    let mut events = h.audit.events().await;
    events.retain(|event| {
        event.event_type == AuditEventType::TokenRefresh || event.outcome != AuditOutcome::Success
    });
    events
}

/// A refresh without rotation that runs at the same time as a sign-out, a
/// revocation, a suspension or a deletion. It returns no access token once that
/// is answered with success, even if the user is active again, and records one
/// event that says how it ended. This includes sessions from before rotation,
/// which have no family.
#[tokio::test]
async fn no_order_lets_a_refresh_without_rotation_outlive_its_session() {
    #[derive(Clone, Copy, Debug)]
    enum End {
        SignOut,
        Revocation,
        Suspension,
        SuspensionAndReactivation,
        Deletion,
    }
    let config = config_without_rotation();
    let ends = [
        End::SignOut,
        End::Revocation,
        End::Suspension,
        End::SuspensionAndReactivation,
        End::Deletion,
    ];
    for (end, has_family) in ends.into_iter().flat_map(|end| [(end, true), (end, false)]) {
        let mut order: Vec<bool> = Vec::new();
        let (mut refreshed, mut refused) = (0, 0);
        loop {
            let (h, user) = with_registered_user(&config).await;
            let token = sign_in(&h).await.expect("sign in").refresh_token;
            let token = token.expect("refresh token").into_inner();
            if !has_family {
                let mut session = h.repo.get_all_sessions().await.remove(0);
                session.family_id = String::new();
                h.repo
                    .revoke_session(&session.refresh_token_hash)
                    .await
                    .expect("remove");
                h.repo.store_refresh_token(&session).await.expect("store");
            }

            let answered = Cell::new(false);
            let ending = async {
                match end {
                    End::SignOut => {
                        let request = RevokeRequest {
                            token: token.clone(),
                            ..Default::default()
                        };
                        h.service.revoke(request).await.expect("sign out");
                    }
                    End::Revocation => {
                        let revoked = h
                            .service
                            .admin_revoke_user_sessions(&operator(), &user.id, None)
                            .await;
                        assert_eq!(revoked.expect("revoke"), 1);
                    }
                    End::Suspension | End::SuspensionAndReactivation => {
                        set_status(&h, &user.id, UserStatus::Suspended)
                            .await
                            .expect("suspend");
                    }
                    End::Deletion => h
                        .service
                        .admin_delete_user(&operator(), &user.id)
                        .await
                        .expect("delete"),
                }
                answered.set(true);
                if matches!(end, End::SuspensionAndReactivation) {
                    set_status(&h, &user.id, UserStatus::Active)
                        .await
                        .expect("reactivate");
                }
            };
            let overlapping = async {
                let result = refresh(&h, &token).await;
                (result, answered.get())
            };
            let ((result, was_answered), (), _) =
                interleave(&h, &mut order, overlapping, ending).await;

            let case = format!("{end:?}, family: {has_family}, {order:?}");
            let outcomes = refresh_outcomes(&h).await;
            assert_eq!(outcomes.len(), 1, "{case}: {outcomes:?}");
            let expected = match result {
                Ok(_) => {
                    assert!(!was_answered, "{case}: returned an access token");
                    refreshed += 1;
                    AuditEventType::TokenRefresh
                }
                Err(error) => {
                    refused += 1;
                    match error {
                        Error::InvalidToken { .. } => AuditEventType::ValidationFailed,
                        // The status is written, and the session was still there.
                        Error::UserSuspended { .. } => AuditEventType::UserSuspended,
                        other => panic!("{case}: {other:?}"),
                    }
                }
            };
            assert_eq!(outcomes[0].event_type, expected, "{case}");
            if !next_order(&mut order) {
                break;
            }
        }
        assert!(refreshed > 0 && refused > 0, "{end:?}");
    }
}

/// Makes the next look at the user or at the session fail, while it signs.
struct FailingLookupKeys {
    repo: MockRepository,
    user: bool,
}

#[async_trait::async_trait]
impl KeyManager for FailingLookupKeys {
    async fn sign(&self, payload: &[u8]) -> oidc_exchange_core::error::Result<Vec<u8>> {
        self.repo.set_user_lookup_fail_mode(self.user);
        self.repo.set_session_lookup_fail_mode(!self.user).await;
        UnsignedKeys.sign(payload).await
    }
    async fn verify(&self, _: &[u8], _: &[u8]) -> oidc_exchange_core::error::Result<bool> {
        Ok(true)
    }
    async fn public_jwk(&self) -> oidc_exchange_core::error::Result<Value> {
        Ok(Value::Null)
    }
    fn algorithm(&self) -> &str {
        UnsignedKeys.algorithm()
    }
    fn key_id(&self) -> &str {
        UnsignedKeys.key_id()
    }
}

/// A refresh without rotation cannot look at the user or the session again. The
/// caller gets an error and no access token, and can send the same refresh token
/// again.
#[tokio::test]
async fn a_refresh_without_rotation_that_cannot_look_again_returns_no_token() {
    for user in [true, false] {
        let repo = MockRepository::new();
        let h = Harness::over(config_without_rotation(), repo.clone());
        let token = sign_in(&h).await.expect("sign in").refresh_token;
        let token = token.expect("refresh token").into_inner();

        let keys = FailingLookupKeys {
            repo: repo.clone(),
            user,
        };
        let failing = Harness::with_keys(config_without_rotation(), repo.clone(), Box::new(keys));
        let result = refresh(&failing, &token).await;
        assert!(
            matches!(result, Err(Error::StoreError { .. })),
            "{result:?}"
        );
        assert!(refresh_outcomes(&failing).await.is_empty());

        repo.set_user_lookup_fail_mode(false);
        repo.set_session_lookup_fail_mode(false).await;
        refresh(&h, &token).await.expect("refresh again");
    }
}

#[tokio::test]
async fn no_order_lets_a_redemption_escape_a_narrowing() {
    in_every_order(OperatorCall::Narrow, async |h, _, outcome, order| {
        let tokens = outcome
            .redeemed
            .unwrap_or_else(|e| panic!("{order:?}: narrowing ended the grant: {e:?}"));
        let token_scope = decode_claims(&tokens.access_token).scope;
        assert_eq!(tokens.scope, token_scope, "{order:?}");
        let sessions = h.repo.get_all_sessions().await;
        assert_eq!(sessions.len(), 1, "{order:?}");
        let narrowed_events = h
            .events_of(AuditEventType::SessionScopesNarrowed)
            .await
            .len();
        match outcome.operator {
            Ok(_) => {
                assert_eq!(sessions[0].scopes, vec!["mcp:read"], "{order:?}");
                assert_eq!(narrowed_events, 1, "{order:?}");
                if !outcome.redeemed_first {
                    assert_eq!(token_scope.as_deref(), Some("mcp:read"), "{order:?}");
                }
            }
            // Nothing was narrowed, and the caller is told to try again.
            Err(Error::Conflict { .. }) => {
                assert_eq!(sessions[0].scopes, vec!["mcp:read", "mcp:write"]);
                assert_eq!(token_scope.as_deref(), Some("mcp:read mcp:write"));
                assert_eq!(narrowed_events, 0, "{order:?}");
            }
            Err(other) => panic!("{order:?}: {other:?}"),
        }
    })
    .await;
}

#[tokio::test]
async fn pkce_and_binding_mismatches_burn_the_code() {
    let mutations: Vec<(&str, Mutation)> = vec![
        (
            "verifier",
            Box::new(|r| r.code_verifier = Secret::new("x".repeat(43))),
        ),
        (
            "client_id",
            Box::new(|r| r.client_id = "other-client".to_string()),
        ),
        (
            "redirect_uri",
            Box::new(|r| r.redirect_uri = format!("{REDIRECT_URI}/")),
        ),
        ("resource", Box::new(|r| r.resource = FILES.to_string())),
    ];
    for (name, mutate) in mutations {
        let h = Harness::new(config());
        let (code, _) = issued_code(&h, &["mcp:read"]).await;
        let mut request = exchange_request(&code, VERIFIER);
        mutate(&mut request);
        let result = h.service.oauth_exchange_code(request).await;
        assert!(matches!(result, Err(Error::InvalidGrant { .. })), "{name}");
        assert!(
            h.repo.get_all_sessions().await.is_empty(),
            "{name}: no session"
        );
        assert_eq!(
            h.events_of(AuditEventType::ValidationFailed).await.len(),
            1,
            "{name}"
        );
        // The code is burned: the correct request now takes the replay arm.
        let retry = h
            .service
            .oauth_exchange_code(exchange_request(&code, VERIFIER))
            .await;
        assert!(matches!(retry, Err(Error::InvalidGrant { .. })), "{name}");
        let replays = h.events_of(AuditEventType::OauthCodeReplayDetected).await;
        assert_eq!(replays[0].detail["sessions_revoked"], 0, "{name}");
    }
}

#[tokio::test]
async fn unknown_resource_or_malformed_verifier_is_refused_before_consumption() {
    let h = Harness::new(config());
    let (code, _) = issued_code(&h, &["mcp:read"]).await;
    let mut unknown = exchange_request(&code, VERIFIER);
    unknown.resource = "https://unknown.example.com".to_string();
    assert!(matches!(
        h.service.oauth_exchange_code(unknown).await,
        Err(Error::InvalidTarget { .. })
    ));
    for verifier in ["short", &"a".repeat(129), &format!("{}+", "a".repeat(43))] {
        assert!(matches!(
            h.service
                .oauth_exchange_code(exchange_request(&code, verifier))
                .await,
            Err(Error::InvalidGrant { .. })
        ));
    }
    h.service
        .oauth_exchange_code(exchange_request(&code, VERIFIER))
        .await
        .expect("still redeemable");
    let unknown_code = h
        .service
        .oauth_exchange_code(exchange_request("never-issued", VERIFIER))
        .await;
    assert!(matches!(unknown_code, Err(Error::InvalidGrant { .. })));
}

#[tokio::test]
async fn suspended_user_cannot_redeem() {
    let h = Harness::new(config());
    let (code, _) = issued_code(&h, &["mcp:read"]).await;
    let user = h.repo.get_all_users().await.pop().unwrap();
    h.repo
        .update_user(
            &user.id,
            &UserPatch {
                email: None,
                display_name: None,
                metadata: None,
                claims: None,
                status: Some(UserStatus::Suspended),
            },
        )
        .await
        .unwrap();
    let result = h
        .service
        .oauth_exchange_code(exchange_request(&code, VERIFIER))
        .await;
    assert!(matches!(result, Err(Error::UserSuspended { .. })));
    assert!(h.repo.get_all_sessions().await.is_empty());
}

#[tokio::test]
async fn zero_scope_grant_omits_scope() {
    let h = Harness::new(config());
    let (code, _) = issued_code(&h, &[]).await;
    let tokens = h
        .service
        .oauth_exchange_code(exchange_request(&code, VERIFIER))
        .await
        .expect("exchange");
    assert!(tokens.scope.is_none());
    assert!(decode_claims(&tokens.access_token).scope.is_none());
}

#[tokio::test]
async fn enforce_mode_exchange_audit_failure_revokes_the_new_family() {
    let mut raw = raw_config();
    raw.audit.durability = "enforce".to_string();
    let h = Harness::new(Config::resolve(raw).expect("resolves"));
    let (code, _) = issued_code(&h, &["mcp:read"]).await;
    h.audit.set_fail_mode(true).await;
    let result = h
        .service
        .oauth_exchange_code(exchange_request(&code, VERIFIER))
        .await;
    assert!(matches!(result, Err(Error::SecurityAuditDurability { .. })));
    assert!(h.repo.get_all_sessions().await.is_empty());
}

// ---------------------------------------------------------------------------
// Issuer equality, validation, and the refresh gate
// ---------------------------------------------------------------------------

#[tokio::test]
async fn configured_issuer_is_byte_identical_on_redirects_and_jwts() {
    let mut raw = raw_config();
    raw.oauth21.issuer = Some("https://as.example.com/tenant/".to_string());
    let config = Config::resolve(raw).expect("resolves");
    let effective = config.oauth21.effective_issuer.clone();
    assert_eq!(effective, "https://as.example.com/tenant");
    let metadata = oidc_exchange_core::domain::OAuthServerMetadata::new(
        &effective,
        config.oauth21.scopes_supported(),
    );
    let h = Harness::new(config);
    let (code, approved) = issued_code(&h, &["mcp:read"]).await;
    let iss = single(&query_of(approved.redirect_to.expose()), "iss").unwrap();
    let tokens = h
        .service
        .oauth_exchange_code(exchange_request(&code, VERIFIER))
        .await
        .unwrap();
    let jwt_iss = decode_claims(&tokens.access_token).iss;
    assert_eq!(metadata.issuer, iss);
    assert_eq!(iss, jwt_iss);

    // The token validates under the OAuth issuer (access-token revocation),
    // and refresh mints with the same issuer.
    let refreshed = h
        .service
        .refresh(RefreshRequest {
            refresh_token: tokens.refresh_token.clone().unwrap().expose().clone(),
            client_id: Some(CLIENT_ID.to_string()),
            ..Default::default()
        })
        .await
        .expect("refresh");
    assert_eq!(decode_claims(&refreshed.access_token).iss, effective);
    h.service
        .revoke(RevokeRequest {
            token: tokens.access_token,
            token_type_hint: Some("access_token".to_string()),
            client_addr: Default::default(),
            user_agent: None,
            device_id: None,
        })
        .await
        .unwrap();
    assert!(h.repo.get_all_sessions().await.is_empty());
}

#[tokio::test]
async fn disabling_oauth21_stops_oauth_client_refresh_without_revoking() {
    let repo = MockRepository::new();
    let h = Harness::over(config(), repo.clone());
    let (code, _) = issued_code(&h, &["mcp:read"]).await;
    let tokens = h
        .service
        .oauth_exchange_code(exchange_request(&code, VERIFIER))
        .await
        .unwrap();
    let refresh_token = tokens.refresh_token.unwrap().expose().clone();

    let mut disabled = config();
    disabled.oauth21.enabled = false;
    let off = Harness::over(disabled, repo.clone());
    let result = off
        .service
        .refresh(RefreshRequest {
            refresh_token: refresh_token.clone(),
            client_id: Some(CLIENT_ID.to_string()),
            ..Default::default()
        })
        .await;
    assert!(matches!(result, Err(Error::InvalidToken { .. })));
    assert_eq!(
        off.events_of(AuditEventType::ValidationFailed).await.len(),
        1
    );
    assert_eq!(
        repo.get_all_sessions().await.len(),
        1,
        "family left in place"
    );

    // Re-enabled, the same family refreshes.
    h.service
        .refresh(RefreshRequest {
            refresh_token,
            client_id: Some(CLIENT_ID.to_string()),
            ..Default::default()
        })
        .await
        .expect("refresh after re-enable");
}

// ---------------------------------------------------------------------------
// Leak checks
// ---------------------------------------------------------------------------

#[tokio::test]
async fn no_code_verifier_nonce_state_or_digest_reaches_audit_or_telemetry() {
    let capture = install_span_capture(SharedBuffer::default());
    tracing::info!(target: "oidc_exchange_oauth21_corpus", "corpus-marker");
    let h = Harness::new(config());
    let (state, nonce) = start(&h, base_params()).await;
    h.provider.set_claims(upstream_claims(Some(&nonce))).await;
    let CallbackOutcome::Consent(consent) = h
        .service
        .oauth_callback(callback_request(
            &state,
            &[("code", "UPSTREAM-CODE-SENTINEL")],
        ))
        .await
        .unwrap()
    else {
        panic!("consent")
    };
    // A forged decision, then the real one, then a redemption and a replay.
    let _ = h
        .service
        .oauth_approve_transaction(
            &operator(),
            &consent.tx_id,
            &approve_body("FORGED-NONCE-SENTINEL", &[]),
        )
        .await;
    let approved = approve(&h, &consent, &["mcp:read"]).await;
    let code = code_of(&approved);
    let tokens = h
        .service
        .oauth_exchange_code(exchange_request(&code, VERIFIER))
        .await
        .unwrap();
    let _ = h
        .service
        .oauth_exchange_code(exchange_request(&code, VERIFIER))
        .await;
    let _ = h
        .service
        .oauth_exchange_code(exchange_request(
            "WRONG-CODE-SENTINEL",
            "W".repeat(43).as_str(),
        ))
        .await;

    let rendered = capture.rendered();
    assert!(rendered.contains("corpus-marker"));
    let audit = serde_json::to_string(&h.audit.events().await).unwrap();
    let state_secret = state.split_once('.').unwrap().1.to_string();
    let digests = [
        oauth21_digest(&state).expose().clone(),
        oauth21_digest(&nonce).expose().clone(),
        oauth21_digest(consent.tx_nonce.expose()).expose().clone(),
        oauth21_digest(&code).expose().clone(),
    ];
    let sentinels = [
        state_secret.as_str(),
        nonce.as_str(),
        consent.tx_nonce.expose().as_str(),
        code.as_str(),
        VERIFIER,
        challenge(VERIFIER).leak(),
        "UPSTREAM-CODE-SENTINEL",
        "FORGED-NONCE-SENTINEL",
        "WRONG-CODE-SENTINEL",
        tokens.refresh_token.as_ref().unwrap().expose().as_str(),
        digests[0].as_str(),
        digests[1].as_str(),
        digests[2].as_str(),
        digests[3].as_str(),
    ];
    for sentinel in sentinels {
        assert_absent_plain_and_encoded(&rendered, sentinel);
        assert!(
            !audit.contains(sentinel),
            "audit stream leaked a credential"
        );
    }
}
