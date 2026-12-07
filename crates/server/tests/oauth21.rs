//! HTTP surface of the OAuth 2.1 Authorization Server
//! (`2026-12-01-oauth21_authorization_server.md` → 04-http-api): conditional
//! mounting, RFC 8414 metadata, `/authorize` error safety, `/callback`
//! cookie semantics, the internal consent routes, the OAuth 2.1
//! `authorization_code` grant at `/token`, `no-store` coverage, and the
//! per-IP throttle — over the production routers and shared mocks.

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

use oidc_exchange::bootstrap::{build_router_with_rate_limiter, build_routers};
use oidc_exchange::middleware::audit_context::AuditContext;
use oidc_exchange_core::config::{Config, RawConfig};
use oidc_exchange_core::domain::{AuditEventType, ClientAddr, RateLimitDecision};
use oidc_exchange_core::ports::IdentityProvider;
use oidc_exchange_core::service::oauth21::parse_query;
use oidc_exchange_core::service::AppService;
use oidc_exchange_test_utils::{
    mock_resolved_client, MockAuditLog, MockClientResolver, MockIdentityProvider, MockKeyManager,
    MockRateLimiter, MockRepository, MockUserSync,
};

const TEST_SECRET: &str = "test-internal-secret-0123456789abcdef";
const ISSUER: &str = "https://auth.example.com";
const MCP: &str = "https://mcp.example.com";
const CLIENT_ID: &str = "claude-desktop";
const REDIRECT_URI: &str = "http://127.0.0.1:8765/callback";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-http";
const PROVIDER: &str = "corp";

fn raw_config(enabled: bool) -> RawConfig {
    let mut raw: RawConfig = toml::from_str(include_str!("../../../config/default.toml"))
        .expect("default config parses");
    raw.server.issuer = ISSUER.to_string();
    raw.server.role = "all".to_string();
    raw.internal_api.enabled = true;
    raw.internal_api.auth_methods = vec!["shared_secret".to_string()];
    raw.internal_api.shared_secret = Some(TEST_SECRET.to_string());
    raw.oauth21 = toml::from_str(&format!(
        r#"
enabled = {enabled}
upstream_provider = "{PROVIDER}"
upstream_redirect_uri = "{ISSUER}/callback"
consent_url = "https://auth.example.com/oauth/consent"

[resources.mcp]
uri = "{MCP}"
scopes = ["mcp:read", "mcp:write"]

[resources.files]
uri = "https://files.example.com"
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

fn config(enabled: bool) -> Config {
    Config::resolve(raw_config(enabled)).expect("test config resolves")
}

struct Planes {
    public: Router,
    admin: Router,
    repo: MockRepository,
    audit: MockAuditLog,
    provider: MockIdentityProvider,
    resolver: MockClientResolver,
}

fn service(
    config: &Config,
    limiter: MockRateLimiter,
) -> (
    AppService,
    MockRepository,
    MockAuditLog,
    MockIdentityProvider,
    MockClientResolver,
) {
    let repo = MockRepository::new();
    let audit = MockAuditLog::new();
    let provider = MockIdentityProvider::new(PROVIDER);
    let resolver =
        MockClientResolver::new().with_client(mock_resolved_client(CLIENT_ID, &[REDIRECT_URI]));
    let mut providers: HashMap<String, Box<dyn IdentityProvider>> = HashMap::new();
    providers.insert(PROVIDER.to_string(), Box::new(provider.clone()));
    let service = AppService::new(
        Box::new(repo.clone()),
        Box::new(repo.clone()),
        Box::new(MockKeyManager::new()),
        Box::new(audit.clone()),
        Box::new(MockUserSync::new()),
        Box::new(limiter),
        providers,
        Box::new(resolver.clone()),
        config.clone(),
    );
    (service, repo, audit, provider, resolver)
}

fn planes(config: Config) -> Planes {
    let (service, repo, audit, provider, resolver) = service(&config, MockRateLimiter::new());
    let routers = build_routers(&config, service).expect("routers build");
    Planes {
        public: routers.public.expect("public plane"),
        admin: routers.admin.expect("admin plane"),
        repo,
        audit,
        provider,
        resolver,
    }
}

async fn send(app: &Router, request: Request<Body>) -> Response<Body> {
    app.clone().oneshot(request).await.expect("infallible")
}

fn get(uri: &str) -> Request<Body> {
    Request::builder().uri(uri).body(Body::empty()).unwrap()
}

fn internal(method: &str, uri: &str, body: Option<Value>) -> Request<Body> {
    let builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {TEST_SECRET}"));
    match body {
        Some(body) => builder
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    }
}

fn token_request(form: &[(&str, &str)]) -> Request<Body> {
    let mut serializer = Vec::new();
    for (k, v) in form {
        serializer.push(format!("{}={}", k, percent_encode(v)));
    }
    Request::builder()
        .method("POST")
        .uri("/token")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(serializer.join("&")))
        .unwrap()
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

fn authorize_uri(overrides: &[(&str, Option<&str>)]) -> String {
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(VERIFIER.as_bytes()));
    let mut params: Vec<(String, String)> = [
        ("client_id", CLIENT_ID),
        ("redirect_uri", REDIRECT_URI),
        ("response_type", "code"),
        ("state", "xyz state"),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
        ("resource", MCP),
        ("scope", "mcp:read"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();
    for (name, value) in overrides {
        params.retain(|(k, _)| k != name);
        if let Some(value) = value {
            params.push((name.to_string(), value.to_string()));
        }
    }
    let query: Vec<String> = params
        .iter()
        .map(|(k, v)| format!("{k}={}", percent_encode(v)))
        .collect();
    format!("/authorize?{}", query.join("&"))
}

fn location(response: &Response<Body>) -> String {
    response
        .headers()
        .get(header::LOCATION)
        .expect("Location header")
        .to_str()
        .unwrap()
        .to_string()
}

fn query_of(url: &str) -> HashMap<String, String> {
    parse_query(url.split_once('?').map(|(_, q)| q))
        .into_iter()
        .collect()
}

async fn body_json(response: Response<Body>) -> Value {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap_or(Value::Null)
}

fn assert_no_store(response: &Response<Body>, what: &str) {
    assert_eq!(
        response
            .headers()
            .get(header::CACHE_CONTROL)
            .map(|v| v.as_bytes()),
        Some(&b"no-store"[..]),
        "{what}: Cache-Control"
    );
    assert_eq!(
        response.headers().get(header::PRAGMA).map(|v| v.as_bytes()),
        Some(&b"no-cache"[..]),
        "{what}: Pragma"
    );
}

/// Drive `/authorize` and `/callback`; returns `(tx_id, cookie value,
/// Set-Cookie header, consent Location)`.
async fn to_consent(p: &Planes) -> (String, String, String, String) {
    let response = send(&p.public, get(&authorize_uri(&[]))).await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_no_store(&response, "/authorize");
    let upstream = location(&response);
    assert!(upstream.starts_with("https://corp.mock.example/authorize?"));
    let request = p
        .provider
        .last_authorization_request()
        .expect("upstream redirect built");
    let mut claims = MockIdentityProvider::default_claims();
    claims
        .raw_claims
        .insert("nonce".to_string(), Value::from(request.nonce.clone()));
    p.provider.set_claims(claims).await;

    let response = send(
        &p.public,
        get(&format!(
            "/callback?code=up-code&state={}",
            percent_encode(&request.state)
        )),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_no_store(&response, "/callback");
    let set_cookie = response
        .headers()
        .get(header::SET_COOKIE)
        .expect("consent cookie")
        .to_str()
        .unwrap()
        .to_string();
    let consent = location(&response);
    let tx_id = query_of(&consent)["tx"].clone();
    let value = set_cookie
        .split(';')
        .next()
        .unwrap()
        .split_once('=')
        .unwrap()
        .1
        .to_string();
    (tx_id, value, set_cookie, consent)
}

// ---------------------------------------------------------------------------
// Disabled by default
// ---------------------------------------------------------------------------

#[tokio::test]
async fn all_six_routes_are_absent_by_default_and_token_is_unchanged() {
    let p = planes(config(false));
    for uri in [
        "/.well-known/oauth-authorization-server",
        "/authorize?client_id=x",
        "/callback?state=x",
    ] {
        assert_eq!(
            send(&p.public, get(uri)).await.status(),
            StatusCode::NOT_FOUND,
            "{uri}"
        );
    }
    let tx = "tx_01j2m3n4p5q6r7s8t9v0wxyzab";
    for (method, uri) in [
        ("GET", format!("/internal/oauth/transactions/{tx}")),
        ("POST", format!("/internal/oauth/transactions/{tx}/approve")),
        ("POST", format!("/internal/oauth/transactions/{tx}/deny")),
    ] {
        let response = send(
            &p.admin,
            internal(method, &uri, Some(json!({"nonce": "n"}))),
        )
        .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{method} {uri}");
    }

    // `/token`: provider stays mandatory and `code_verifier` is ignored.
    let response = send(
        &p.public,
        token_request(&[
            ("grant_type", "authorization_code"),
            ("code", "c"),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", VERIFIER),
        ]),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        body_json(response).await["error_description"],
        "missing required parameter: provider"
    );
    let response = send(
        &p.public,
        token_request(&[
            ("grant_type", "authorization_code"),
            ("provider", PROVIDER),
            ("code", "c"),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", VERIFIER),
        ]),
    )
    .await;
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "first-party exchange unaffected"
    );
}

// ---------------------------------------------------------------------------
// RFC 8414 metadata
// ---------------------------------------------------------------------------

#[tokio::test]
async fn metadata_is_cacheable_and_issuer_prefixed() {
    let p = planes(config(true));
    let response = send(&p.public, get("/.well-known/oauth-authorization-server")).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get(header::CACHE_CONTROL).unwrap(),
        "public, max-age=300"
    );
    assert!(response.headers().get(header::PRAGMA).is_none());
    let body = body_json(response).await;
    assert_eq!(body["issuer"], ISSUER);
    assert_eq!(
        body["authorization_endpoint"],
        format!("{ISSUER}/authorize")
    );
    assert_eq!(body["token_endpoint"], format!("{ISSUER}/token"));
    assert_eq!(body["revocation_endpoint"], format!("{ISSUER}/revoke"));
    assert_eq!(body["jwks_uri"], format!("{ISSUER}/keys"));
    assert_eq!(body["code_challenge_methods_supported"], json!(["S256"]));
    assert_eq!(
        body["token_endpoint_auth_methods_supported"],
        json!(["none"])
    );
    assert_eq!(
        body["revocation_endpoint_auth_methods_supported"],
        json!(["none"])
    );
    assert_eq!(body["authorization_response_iss_parameter_supported"], true);
    assert_eq!(
        body["scopes_supported"],
        json!(["files:read", "mcp:read", "mcp:write"])
    );
    assert!(body.get("registration_endpoint").is_none());
}

#[tokio::test]
async fn path_component_issuer_is_served_at_the_route_with_its_path() {
    let mut raw = raw_config(true);
    raw.oauth21.issuer = Some("https://app.example.com/auth/".to_string());
    let p = planes(Config::resolve(raw).unwrap());
    let body =
        body_json(send(&p.public, get("/.well-known/oauth-authorization-server")).await).await;
    assert_eq!(body["issuer"], "https://app.example.com/auth");
    assert_eq!(
        body["authorization_endpoint"],
        "https://app.example.com/auth/authorize"
    );
}

// ---------------------------------------------------------------------------
// /authorize
// ---------------------------------------------------------------------------

#[tokio::test]
async fn unverified_client_or_redirect_uri_is_a_direct_400_never_a_redirect() {
    let p = planes(config(true));
    let cases: Vec<(String, &str)> = vec![
        (
            authorize_uri(&[("client_id", Some("unknown"))]),
            "invalid_client",
        ),
        (authorize_uri(&[("client_id", None)]), "invalid_client"),
        (
            authorize_uri(&[("redirect_uri", Some("http://127.0.0.1:8765/callback/"))]),
            "invalid_request",
        ),
        (
            authorize_uri(&[("redirect_uri", Some("http://127.0.0.1:8765/CALLBACK"))]),
            "invalid_request",
        ),
        (
            authorize_uri(&[("redirect_uri", Some("https://evil.example.com/cb"))]),
            "invalid_request",
        ),
        (
            format!("{}&client_id={CLIENT_ID}", authorize_uri(&[])),
            "invalid_request",
        ),
        (
            format!(
                "{}&redirect_uri={}",
                authorize_uri(&[]),
                percent_encode(REDIRECT_URI)
            ),
            "invalid_request",
        ),
    ];
    for (uri, error) in cases {
        let response = send(&p.public, get(&uri)).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
        assert!(
            response.headers().get(header::LOCATION).is_none(),
            "{uri}: never redirects"
        );
        assert_no_store(&response, "/authorize error");
        assert_eq!(body_json(response).await["error"], error, "{uri}");
    }
    assert!(p.repo.get_all_auth_transactions().await.is_empty());
}

#[tokio::test]
async fn protocol_errors_and_success_are_302_with_iss_on_the_client_leg() {
    let p = planes(config(true));
    for (overrides, error) in [
        (
            vec![("code_challenge_method", Some("plain"))],
            "invalid_request",
        ),
        (vec![("code_challenge_method", None)], "invalid_request"),
        (
            vec![("code_challenge", Some("too-short"))],
            "invalid_request",
        ),
        (
            vec![("resource", Some("https://other.example.com"))],
            "invalid_target",
        ),
        (vec![("scope", Some("files:read"))], "invalid_scope"),
        (
            vec![("response_type", Some("token"))],
            "unsupported_response_type",
        ),
    ] {
        let response = send(&p.public, get(&authorize_uri(&overrides))).await;
        assert_eq!(response.status(), StatusCode::FOUND);
        assert_no_store(&response, "/authorize redirect");
        let target = location(&response);
        assert!(target.starts_with(&format!("{REDIRECT_URI}?")));
        let query = query_of(&target);
        assert_eq!(query["error"], error);
        assert_eq!(query["state"], "xyz state");
        assert_eq!(query["iss"], ISSUER);
    }
    assert!(p.repo.get_all_auth_transactions().await.is_empty());

    let response = send(&p.public, get(&authorize_uri(&[]))).await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(p.repo.get_all_auth_transactions().await.len(), 1);
}

#[tokio::test]
async fn throttled_authorize_is_429_before_any_resolver_call_or_store_write() {
    let config = config(true);
    let limiter = MockRateLimiter::new();
    let (service, repo, audit, _provider, resolver) = service(&config, MockRateLimiter::new());
    let app = build_router_with_rate_limiter(&config, service, Arc::new(limiter.clone()));
    limiter
        .set_decisions(vec![RateLimitDecision::Deny {
            retry_after_secs: 30,
        }])
        .await;
    let mut request = get(&authorize_uri(&[]));
    request.extensions_mut().insert(AuditContext {
        client_addr: ClientAddr::Peer("192.0.2.7".parse().unwrap()),
        user_agent: None,
        device_id: None,
        location: None,
    });
    let response = send(&app, request).await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body_json(response).await["error"], "slow_down");
    assert_eq!(resolver.resolve_calls(), 0);
    assert!(repo.get_all_auth_transactions().await.is_empty());
    let events = audit.events().await;
    assert!(events
        .iter()
        .all(|e| e.event_type != AuditEventType::OauthAuthorizeStarted));
    assert!(events
        .iter()
        .any(|e| e.event_type == AuditEventType::ThrottleExceeded));
}

// ---------------------------------------------------------------------------
// /callback
// ---------------------------------------------------------------------------

#[tokio::test]
async fn callback_sets_the_consent_cookie_with_the_default_path() {
    let p = planes(config(true));
    let (tx_id, value, set_cookie, consent) = to_consent(&p).await;
    assert_eq!(
        set_cookie,
        format!("oidc_exchange_oauth_tx={value}; HttpOnly; Secure; SameSite=Lax; Path=/oauth/consent; Max-Age=600")
    );
    assert!(!set_cookie.to_ascii_lowercase().contains("domain="));
    assert_eq!(
        consent,
        format!("https://auth.example.com/oauth/consent?tx={tx_id}")
    );
}

#[tokio::test]
async fn callback_cookie_honours_an_explicit_path_and_name() {
    let mut raw = raw_config(true);
    raw.oauth21.consent_cookie_path = Some("/api/consent".to_string());
    raw.oauth21.consent_cookie_name = "host_tx".to_string();
    raw.oauth21.tx_ttl = "5m".to_string();
    let p = planes(Config::resolve(raw).unwrap());
    let (_, value, set_cookie, _) = to_consent(&p).await;
    assert_eq!(
        set_cookie,
        format!("host_tx={value}; HttpOnly; Secure; SameSite=Lax; Path=/api/consent; Max-Age=300")
    );
}

#[tokio::test]
async fn callback_errors_are_direct_or_cookieless_redirects() {
    let p = planes(config(true));
    for uri in [
        "/callback",
        "/callback?state=nonsense",
        "/callback?state=tx_01j2m3n4p5q6r7s8t9v0wxyzab.x",
    ] {
        let response = send(&p.public, get(uri)).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
        assert_no_store(&response, "/callback error");
        assert_eq!(body_json(response).await["error"], "invalid_request");
    }

    send(&p.public, get(&authorize_uri(&[]))).await;
    let request = p.provider.last_authorization_request().unwrap();
    let response = send(
        &p.public,
        get(&format!(
            "/callback?error=access_denied&state={}",
            percent_encode(&request.state)
        )),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert!(response.headers().get(header::SET_COOKIE).is_none());
    let query = query_of(&location(&response));
    assert_eq!(query["error"], "access_denied");
    assert_eq!(query["iss"], ISSUER);
    assert_eq!(query["state"], "xyz state");
}

// ---------------------------------------------------------------------------
// Consent seam + /token
// ---------------------------------------------------------------------------

#[tokio::test]
async fn full_flow_issuer_equality_session_id_single_use_and_no_store() {
    let p = planes(config(true));
    let (tx_id, nonce, _, _) = to_consent(&p).await;

    // Consent details.
    let response = send(
        &p.admin,
        internal(
            "GET",
            &format!("/internal/oauth/transactions/{tx_id}"),
            None,
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let details = body_json(response).await;
    assert_eq!(details["client_id"], CLIENT_ID);
    assert_eq!(details["redirect_uri"], REDIRECT_URI);
    assert_eq!(details["resource"], MCP);
    let user_id = details["user_id"].as_str().unwrap().to_string();

    // A wrong nonce is 403 and preserves the transaction.
    let response = send(
        &p.admin,
        internal(
            "POST",
            &format!("/internal/oauth/transactions/{tx_id}/approve"),
            Some(json!({"nonce": "forged", "approved_scopes": ["mcp:read"]})),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_no_store(&response, "approve 403");
    let response = send(
        &p.admin,
        internal(
            "GET",
            &format!("/internal/oauth/transactions/{tx_id}"),
            None,
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK, "transaction preserved");

    // Approve.
    let response = send(
        &p.admin,
        internal(
            "POST",
            &format!("/internal/oauth/transactions/{tx_id}/approve"),
            Some(json!({"nonce": nonce, "approved_scopes": ["mcp:read"]})),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_no_store(&response, "approve");
    let approved = body_json(response).await;
    let session_id = approved["session_id"].as_str().unwrap().to_string();
    assert!(session_id.starts_with("ses_"));
    let redirect_to = approved["redirect_to"].as_str().unwrap().to_string();
    assert!(
        redirect_to.starts_with(&format!("{REDIRECT_URI}?")),
        "approval goes to the redirect_uri the consent page was given"
    );
    let redirect = query_of(&redirect_to);
    let code = redirect["code"].clone();
    let redirect_iss = redirect["iss"].clone();
    assert_eq!(redirect["state"], "xyz state");

    // Redeem.
    let form = [
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("code_verifier", VERIFIER),
        ("redirect_uri", REDIRECT_URI),
        ("client_id", CLIENT_ID),
        ("resource", MCP),
    ];
    let response = send(&p.public, token_request(&form)).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_no_store(&response, "/token success");
    let tokens = body_json(response).await;
    assert_eq!(tokens["scope"], "mcp:read");
    let payload = tokens["access_token"]
        .as_str()
        .unwrap()
        .split('.')
        .nth(1)
        .unwrap();
    let claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap();
    let metadata =
        body_json(send(&p.public, get("/.well-known/oauth-authorization-server")).await).await;
    assert_eq!(metadata["issuer"], redirect_iss.as_str());
    assert_eq!(claims["iss"], redirect_iss.as_str());
    assert_eq!(claims["aud"], MCP);
    assert_eq!(claims["sid"], session_id.as_str());
    assert_eq!(claims["client_id"], CLIENT_ID);

    // The pre-allocated ses_ id is listed by the admin plane.
    let response = send(
        &p.admin,
        internal("GET", &format!("/internal/users/{user_id}/sessions"), None),
    )
    .await;
    let listed = body_json(response).await;
    let ids: Vec<&str> = listed
        .as_array()
        .or_else(|| listed["sessions"].as_array())
        .expect("session list")
        .iter()
        .map(|s| s["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec![session_id.as_str()]);

    // Replay: invalid_grant (no-store), family revoked, audit emitted.
    let response = send(&p.public, token_request(&form)).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_no_store(&response, "/token error");
    let error = body_json(response).await;
    assert_eq!(error["error"], "invalid_grant");
    assert!(!error.to_string().contains(&code));
    assert!(p.repo.get_all_sessions().await.is_empty());
    let replays: Vec<_> = p
        .audit
        .events()
        .await
        .into_iter()
        .filter(|e| e.event_type == AuditEventType::OauthCodeReplayDetected)
        .collect();
    assert_eq!(replays.len(), 1);
    assert_eq!(replays[0].detail["session_id"], session_id.as_str());
}

#[tokio::test]
async fn pre_allocated_session_is_revocable_through_the_admin_plane() {
    let p = planes(config(true));
    let (tx_id, nonce, _, _) = to_consent(&p).await;
    let approved = body_json(
        send(
            &p.admin,
            internal(
                "POST",
                &format!("/internal/oauth/transactions/{tx_id}/approve"),
                Some(json!({"nonce": nonce, "approved_scopes": []})),
            ),
        )
        .await,
    )
    .await;
    let session_id = approved["session_id"].as_str().unwrap();
    let code = query_of(approved["redirect_to"].as_str().unwrap())["code"].clone();
    let response = send(
        &p.public,
        token_request(&[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("code_verifier", VERIFIER),
            ("redirect_uri", REDIRECT_URI),
            ("client_id", CLIENT_ID),
            ("resource", MCP),
        ]),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        body_json(response).await.get("scope").is_none(),
        "zero-scope grant"
    );
    let user_id = p.repo.get_all_sessions().await[0].user_id.clone();
    let response = send(
        &p.admin,
        internal(
            "DELETE",
            &format!("/internal/users/{user_id}/sessions/{session_id}"),
            None,
        ),
    )
    .await;
    assert!(response.status().is_success(), "{}", response.status());
    assert!(p.repo.get_all_sessions().await.is_empty());
}

#[tokio::test]
async fn deny_returns_a_no_store_redirect_with_iss() {
    let p = planes(config(true));
    let (tx_id, nonce, _, _) = to_consent(&p).await;
    let response = send(
        &p.admin,
        internal(
            "POST",
            &format!("/internal/oauth/transactions/{tx_id}/deny"),
            Some(json!({"nonce": nonce, "error_description": "declined"})),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_no_store(&response, "deny");
    let body = body_json(response).await;
    let query = query_of(body["redirect_to"].as_str().unwrap());
    assert_eq!(query["error"], "access_denied");
    assert_eq!(query["error_description"], "declined");
    assert_eq!(query["iss"], ISSUER);
    let response = send(
        &p.admin,
        internal(
            "GET",
            &format!("/internal/oauth/transactions/{tx_id}"),
            None,
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn token_oauth_grant_parameter_table_and_resource_mismatch() {
    let p = planes(config(true));
    // Missing code_verifier.
    let response = send(
        &p.public,
        token_request(&[
            ("grant_type", "authorization_code"),
            ("code", "c"),
            ("redirect_uri", REDIRECT_URI),
            ("client_id", CLIENT_ID),
            ("resource", MCP),
        ]),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        body_json(response).await["error_description"],
        "missing required parameter: code_verifier"
    );
    // Unknown resource is invalid_target.
    let response = send(
        &p.public,
        token_request(&[
            ("grant_type", "authorization_code"),
            ("code", "c"),
            ("code_verifier", VERIFIER),
            ("redirect_uri", REDIRECT_URI),
            ("client_id", CLIENT_ID),
            ("resource", "https://unknown.example.com"),
        ]),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_no_store(&response, "/token invalid_target");
    assert_eq!(body_json(response).await["error"], "invalid_target");
    // A code_verifier on the refresh grant is a cross-grant field.
    let response = send(
        &p.public,
        token_request(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", "rt"),
            ("code_verifier", VERIFIER),
        ]),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        body_json(response).await["error_description"],
        "code_verifier is not a parameter of the refresh_token grant"
    );
    assert_eq!(
        p.resolver.resolve_calls(),
        0,
        "/token never consults the resolver"
    );
}

/// A consent-route request with a raw body and an optional `Content-Type`,
/// so a test can send what `internal` (always valid JSON) cannot.
fn internal_raw(uri: &str, content_type: Option<&str>, body: &str) -> Request<Body> {
    let mut builder = Request::builder()
        .method("POST")
        .uri(uri)
        .header("authorization", format!("Bearer {TEST_SECRET}"));
    if let Some(content_type) = content_type {
        builder = builder.header("content-type", content_type);
    }
    builder.body(Body::from(body.to_string())).unwrap()
}

/// Assert the service's `400 invalid_request` envelope with exactly
/// `description`, and that no part of serde's or axum's plain-text refusal
/// reaches the caller.
async fn assert_invalid_request(response: Response<Body>, description: &str, what: &str) {
    assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{what}: status");
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .map(|v| v.as_bytes()),
        Some(&b"application/json"[..]),
        "{what}: content type"
    );
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8_lossy(&bytes);
    let body: Value = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| panic!("{what}: body is not JSON: {text}"));
    assert_eq!(
        body,
        json!({"error": "invalid_request", "error_description": description}),
        "{what}: body"
    );
    for leak in [
        "deserialize",
        "unknown variant",
        "unknown field",
        "missing field",
        "invalid type",
        "line 1",
        "interaction_required",
        "bogus",
    ] {
        assert!(!text.contains(leak), "{what}: body leaks {leak:?}: {text}");
    }
}

/// The decision routes answer a body they cannot use with the published
/// `400 (invalid_request)` envelope, never axum's plain-text `415`, `400` or
/// `422`; the refusal comes before the nonce is compared (a wrong nonce in a
/// malformed body is still `400`, not `403`) and leaves the transaction
/// awaiting consent, so the same nonce can still decide it.
#[tokio::test]
async fn decision_routes_refuse_unusable_bodies_with_the_json_400_and_keep_the_transaction() {
    let p = planes(config(true));
    let (tx_id, nonce, _, _) = to_consent(&p).await;
    let deny = format!("/internal/oauth/transactions/{tx_id}/deny");
    let approve = format!("/internal/oauth/transactions/{tx_id}/approve");
    const JSON: Option<&str> = Some("application/json");
    let not_deny = "malformed request body: not a valid OAuthDenyRequest";
    let not_approve = "malformed request body: not a valid OAuthApproveRequest";
    let no_json = "malformed request body: expected Content-Type: application/json";
    let n = nonce.as_str();
    let cases: Vec<(&str, &str, Option<&str>, String, &str)> = vec![
        (
            "deny: unsupported error",
            &deny,
            JSON,
            format!(r#"{{"nonce":"{n}","error":"interaction_required"}}"#),
            not_deny,
        ),
        (
            "deny: unsupported error, wrong nonce",
            &deny,
            JSON,
            r#"{"nonce":"wrong","error":"interaction_required"}"#.to_string(),
            not_deny,
        ),
        (
            "deny: unknown field",
            &deny,
            JSON,
            format!(r#"{{"nonce":"{n}","bogus":1}}"#),
            not_deny,
        ),
        (
            "deny: missing nonce",
            &deny,
            JSON,
            r#"{"error":"access_denied"}"#.to_string(),
            not_deny,
        ),
        (
            "deny: error of the wrong type",
            &deny,
            JSON,
            format!(r#"{{"nonce":"{n}","error":5}}"#),
            not_deny,
        ),
        (
            "deny: not JSON",
            &deny,
            JSON,
            "{bogus".to_string(),
            not_deny,
        ),
        ("deny: empty body", &deny, JSON, String::new(), not_deny),
        (
            "deny: no content type",
            &deny,
            None,
            format!(r#"{{"nonce":"{n}"}}"#),
            no_json,
        ),
        (
            "deny: text/plain",
            &deny,
            Some("text/plain"),
            format!(r#"{{"nonce":"{n}"}}"#),
            no_json,
        ),
        (
            "approve: missing approved_scopes",
            &approve,
            JSON,
            format!(r#"{{"nonce":"{n}"}}"#),
            not_approve,
        ),
        (
            "approve: approved_scopes of the wrong type",
            &approve,
            JSON,
            format!(r#"{{"nonce":"{n}","approved_scopes":"mcp:read"}}"#),
            not_approve,
        ),
        (
            "approve: unknown field",
            &approve,
            JSON,
            format!(r#"{{"nonce":"{n}","approved_scopes":[],"bogus":true}}"#),
            not_approve,
        ),
    ];
    for (what, uri, content_type, body, description) in cases {
        let response = send(&p.admin, internal_raw(uri, content_type, &body)).await;
        assert_no_store(&response, what);
        assert_invalid_request(response, description, what).await;
    }

    // The handler's own 400s keep their descriptions and their place before
    // the nonce comparison: a wrong nonce does not turn them into a 403.
    let response = send(
        &p.admin,
        internal(
            "POST",
            &deny,
            Some(json!({"nonce": "wrong", "error_description": "a\"b"})),
        ),
    )
    .await;
    assert_invalid_request(
        response,
        "malformed error_description",
        "deny: malformed error_description",
    )
    .await;
    let response = send(
        &p.admin,
        internal(
            "POST",
            &approve,
            Some(json!({"nonce": "wrong", "approved_scopes": ["nope"]})),
        ),
    )
    .await;
    assert_invalid_request(
        response,
        "approved_scopes must be a subset of the resource's scopes",
        "approve: scope outside the profile",
    )
    .await;
    // A well-formed body with the wrong nonce is still the 403.
    let response = send(
        &p.admin,
        internal("POST", &deny, Some(json!({"nonce": "wrong"}))),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    // Nothing above consumed the transaction.
    let response = send(
        &p.admin,
        internal(
            "GET",
            &format!("/internal/oauth/transactions/{tx_id}"),
            None,
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let response = send(
        &p.admin,
        internal(
            "POST",
            &deny,
            Some(json!({"nonce": nonce, "error": "temporarily_unavailable"})),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    let query = query_of(body["redirect_to"].as_str().unwrap());
    assert_eq!(query["error"], "temporarily_unavailable");
}

/// A `{txId}` whose percent-encoding is not valid UTF-8 is the published
/// `400 (invalid_request)` envelope on all three consent routes, never axum's
/// plain-text `Invalid URL: …`.
#[tokio::test]
async fn a_transaction_id_that_is_not_utf8_is_the_json_400() {
    let p = planes(config(true));
    let description = "malformed request path: a path parameter is not valid UTF-8";
    let get_tx = "/internal/oauth/transactions/%ff";
    let response = send(&p.admin, internal("GET", get_tx, None)).await;
    assert_invalid_request(response, description, "get: %ff").await;
    for uri in [
        "/internal/oauth/transactions/%ff/approve",
        "/internal/oauth/transactions/%ff/deny",
    ] {
        let response = send(
            &p.admin,
            internal(
                "POST",
                uri,
                Some(json!({"nonce": "n", "approved_scopes": []})),
            ),
        )
        .await;
        assert_no_store(&response, uri);
        assert_invalid_request(response, description, uri).await;
    }
}
