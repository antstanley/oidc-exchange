//! Multi-audience resource profiles and per-audience session isolation
//! (`2026-12-01-multi_audience_session_isolation.md`): first-party pinning,
//! `oauth_client` refresh binding and JWT claims, `ses_` access-token
//! revocation, kind-filtered bulk revocation, and operator scope narrowing.

use std::collections::HashMap;

use async_trait::async_trait;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use oidc_exchange_core::time::{SignedDuration, Timestamp};
use serde_json::Value;
use sha2::{Digest, Sha256};

use oidc_exchange_core::config::{
    Config, RawAuditConfig, RawConfig, RawOAuth21Config, RawProviderConfig, RawRegistrationConfig,
    RawResourceProfileConfig, RawServerConfig, RawTelemetryConfig, RawTokenConfig,
};
use oidc_exchange_core::domain::{
    is_valid_family_id, is_valid_session_id, new_family_id, session_id_for_family,
    AccessTokenClaims, AuditEventType, AuditSeverity, NarrowSessionScopesRequest,
    OperatorAuthMechanism, OperatorPrincipal, RefreshResolution, RetiredRefreshToken, Session,
    SessionKind,
};
use oidc_exchange_core::error::{Error, Result};
use oidc_exchange_core::ports::{IdentityProvider, SessionRepository};
use oidc_exchange_core::secret::Secret;
use oidc_exchange_core::service::exchange::{ExchangeCredential, ExchangeRequest};
use oidc_exchange_core::service::refresh::RefreshRequest;
use oidc_exchange_core::service::revoke::RevokeRequest;
use oidc_exchange_core::service::user_admin::MAX_LISTED_SESSIONS;
use oidc_exchange_core::service::AppService;
use oidc_exchange_test_utils::{
    MockAuditLog, MockIdentityProvider, MockKeyManager, MockRateLimiter, MockRepository,
    MockUserSync,
};

const TOKEN_AUDIENCE: &str = "https://api.test.com";
const MCP_URI: &str = "https://mcp.test.com";
const CLIENT_ID: &str = "https://client.test.com/metadata.json";

fn raw_config(resource_scopes: Option<&[&str]>, rotation: bool) -> RawConfig {
    let mut resources = HashMap::new();
    // `oauth_client` families refresh, and their access tokens validate,
    // only while the OAuth 2.1 server is enabled, which needs at least one
    // profile: a "removed" MCP profile leaves an unrelated one behind.
    resources.insert(
        "other".to_string(),
        RawResourceProfileConfig {
            uri: "https://other.test.com".to_string(),
            access_token_ttl: None,
            refresh_token_ttl: None,
            scopes: Vec::new(),
        },
    );
    if let Some(scopes) = resource_scopes {
        resources.insert(
            "mcp".to_string(),
            RawResourceProfileConfig {
                uri: MCP_URI.to_string(),
                access_token_ttl: Some("5m".to_string()),
                refresh_token_ttl: None,
                scopes: scopes.iter().map(|s| s.to_string()).collect(),
            },
        );
    }
    RawConfig {
        server: RawServerConfig {
            host: "127.0.0.1".to_string(),
            port: 8080,
            issuer: "https://auth.test.com".to_string(),
            role: "all".to_string(),
            request_timeout: "30s".to_string(),
            ..RawServerConfig::default()
        },
        registration: RawRegistrationConfig {
            mode: "open".to_string(),
            domain_allowlist: None,
        },
        token: RawTokenConfig {
            access_token_ttl: "15m".to_string(),
            refresh_token_ttl: "30d".to_string(),
            audience: TOKEN_AUDIENCE.to_string(),
            refresh_rotation: rotation,
            ..RawTokenConfig::default()
        },
        audit: RawAuditConfig {
            adapter: "noop".to_string(),
            blocking_threshold: "warning".to_string(),
            emit_threshold: "debug".to_string(),
            sqs: None,
            ..RawAuditConfig::default()
        },
        telemetry: RawTelemetryConfig {
            enabled: false,
            exporter: "none".to_string(),
            endpoint: None,
            service_name: None,
            sample_rate: None,
            protocol: None,
        },
        oauth21: RawOAuth21Config {
            enabled: true,
            upstream_provider: Some("mock".to_string()),
            upstream_redirect_uri: Some("https://auth.test.com/callback".to_string()),
            consent_url: Some("https://auth.test.com/oauth/consent".to_string()),
            resources,
            ..Default::default()
        },
        providers: HashMap::from([(
            "mock".to_string(),
            RawProviderConfig {
                adapter: "oidc".to_string(),
                extra: HashMap::from([
                    (
                        "issuer".to_string(),
                        toml::Value::String("https://upstream.test.com".to_string()),
                    ),
                    (
                        "client_id".to_string(),
                        toml::Value::String("upstream-client".to_string()),
                    ),
                ]),
            },
        )]),
        ..RawConfig::default()
    }
}

fn config(resource_scopes: Option<&[&str]>) -> Config {
    Config::resolve(raw_config(resource_scopes, true)).expect("test config resolves")
}

const ALL_SCOPES: &[&str] = &["mcp:read", "mcp:write"];

fn service(repo: &MockRepository, audit: &MockAuditLog, config: Config) -> AppService {
    let provider = MockIdentityProvider::new("mock");
    let mut providers: HashMap<String, Box<dyn IdentityProvider>> = HashMap::new();
    providers.insert("mock".to_string(), Box::new(provider));
    AppService::new(
        Box::new(repo.clone()),
        Box::new(repo.clone()),
        Box::new(MockKeyManager::new()),
        Box::new(audit.clone()),
        Box::new(MockUserSync::new()),
        Box::new(MockRateLimiter::new()),
        providers,
        Box::new(oidc_exchange_test_utils::MockClientResolver::new()),
        config,
    )
}

fn operator() -> OperatorPrincipal {
    OperatorPrincipal {
        id: "usr_operator_test".to_string(),
        mechanism: OperatorAuthMechanism::OperatorToken,
    }
}

fn decode_claims(access_token: &str) -> (AccessTokenClaims, Value) {
    let payload = access_token.split('.').nth(1).expect("payload segment");
    let bytes = URL_SAFE_NO_PAD.decode(payload).expect("base64url payload");
    (
        serde_json::from_slice(&bytes).expect("claims"),
        serde_json::from_slice(&bytes).expect("json"),
    )
}

fn hash_of(raw: &str) -> String {
    hex::encode(Sha256::digest(raw.as_bytes()))
}

fn refresh(token: &str) -> RefreshRequest {
    RefreshRequest {
        refresh_token: token.to_string(),
        ..RefreshRequest::default()
    }
}

fn oauth_refresh(token: &str) -> RefreshRequest {
    RefreshRequest {
        refresh_token: token.to_string(),
        client_id: Some(CLIENT_ID.to_string()),
        ..RefreshRequest::default()
    }
}

/// First-party exchange through the service, returning `(user_id, refresh_token)`.
async fn first_party_sign_in(svc: &AppService, repo: &MockRepository) -> (String, String) {
    let response = svc
        .exchange(ExchangeRequest {
            provider_access_token: None,
            credential: ExchangeCredential::AuthorizationCode {
                code: "auth-code".to_string(),
                redirect_uri: "https://app.test.com/callback".to_string(),
            },
            provider: "mock".to_string(),
            client_addr: Default::default(),
            user_agent: None,
            device_id: None,
            location: None,
        })
        .await
        .expect("exchange succeeds");
    let token = response.refresh_token.expect("refresh token").into_inner();
    let session = repo
        .get_session_by_refresh_token(&Secret::new(hash_of(&token)))
        .await
        .unwrap()
        .expect("stored");
    (session.user_id, token)
}

/// Store a generation-0 `oauth_client` family for `user_id`, returning
/// `(raw_refresh_token, family_id)`.
async fn seed_oauth_session(
    repo: &MockRepository,
    user_id: &str,
    label: &str,
    scopes: &[&str],
) -> (String, String) {
    let raw = format!("oauth-refresh-{label}-{}", new_family_id());
    let family_id = new_family_id();
    let now = Timestamp::now();
    repo.store_refresh_token(&Session {
        user_id: user_id.to_string(),
        refresh_token_hash: Secret::new(hash_of(&raw)),
        family_id: family_id.clone(),
        generation: 0,
        provider: "mock".to_string(),
        expires_at: now + SignedDuration::from_hours(720),
        rotated_at: None,
        device_id: None,
        user_agent: None,
        ip_address: None,
        location: None,
        session_kind: SessionKind::OauthClient,
        audience: MCP_URI.to_string(),
        client_id: Some(CLIENT_ID.to_string()),
        client_name: Some("Test Client".to_string()),
        scopes: scopes.iter().map(|s| s.to_string()).collect(),
        created_at: now,
    })
    .await
    .expect("seed oauth session");
    (raw, family_id)
}

async fn live(repo: &MockRepository, raw: &str) -> Option<Session> {
    match repo.resolve_refresh_token(&hash_of(raw)).await.unwrap() {
        RefreshResolution::Live(session) => Some(session),
        _ => None,
    }
}

async fn last_event(audit: &MockAuditLog) -> oidc_exchange_core::domain::AuditEvent {
    audit
        .events()
        .await
        .last()
        .cloned()
        .expect("an audit event")
}

// ---------------------------------------------------------------------------
// First-party pinning
// ---------------------------------------------------------------------------

#[tokio::test]
async fn first_party_exchange_binds_to_token_audience_without_oauth_claims() {
    let repo = MockRepository::new();
    let audit = MockAuditLog::new();
    let svc = service(&repo, &audit, config(Some(ALL_SCOPES)));
    let (_, token) = first_party_sign_in(&svc, &repo).await;

    let session = live(&repo, &token).await.expect("live");
    assert_eq!(session.session_kind, SessionKind::FirstParty);
    assert_eq!(session.audience, TOKEN_AUDIENCE);
    assert!(session.client_id.is_none() && session.scopes.is_empty());

    let response = svc.refresh(refresh(&token)).await.expect("refresh");
    assert!(
        response.scope.is_none(),
        "first-party responses carry no scope"
    );
    let (claims, json) = decode_claims(&response.access_token);
    assert_eq!(claims.aud, TOKEN_AUDIENCE);
    assert!(is_valid_family_id(&claims.sid));
    assert!(json.get("client_id").is_none() && json.get("scope").is_none());
    assert!(json["aud"].is_string(), "aud is a single string");
}

#[tokio::test]
async fn first_party_refresh_refuses_client_id_scope_and_foreign_resource_without_rotating() {
    let repo = MockRepository::new();
    let audit = MockAuditLog::new();
    let svc = service(&repo, &audit, config(Some(ALL_SCOPES)));
    let (_, token) = first_party_sign_in(&svc, &repo).await;

    type Case = (RefreshRequest, fn(&Error) -> bool);
    let cases: Vec<Case> = vec![
        (
            RefreshRequest {
                client_id: Some(CLIENT_ID.into()),
                ..refresh(&token)
            },
            |e| matches!(e, Error::InvalidGrant { .. }),
        ),
        (
            RefreshRequest {
                scope: Some("mcp:read".into()),
                ..refresh(&token)
            },
            |e| matches!(e, Error::InvalidScope { .. }),
        ),
        (
            RefreshRequest {
                resource: Some(MCP_URI.into()),
                ..refresh(&token)
            },
            |e| matches!(e, Error::InvalidTarget { .. }),
        ),
    ];
    for (request, expected) in cases {
        let err = svc.refresh(request).await.expect_err("refused");
        assert!(expected(&err), "unexpected error {err:?}");
        let event = last_event(&audit).await;
        assert_eq!(event.event_type, AuditEventType::ValidationFailed);
        assert_eq!(event.severity, AuditSeverity::Warning);
        assert!(live(&repo, &token).await.is_some(), "never rotated");
    }

    // Repeating the bound audience is accepted (RFC 8707).
    let ok = svc
        .refresh(RefreshRequest {
            resource: Some(TOKEN_AUDIENCE.into()),
            ..refresh(&token)
        })
        .await
        .expect("matching resource accepted");
    assert!(ok.refresh_token.is_some());
}

#[tokio::test]
async fn legacy_first_party_row_follows_token_audience_and_materializes_it_on_rotation() {
    let repo = MockRepository::new();
    let audit = MockAuditLog::new();
    let svc = service(&repo, &audit, config(None));
    let (user_id, token) = first_party_sign_in(&svc, &repo).await;
    // Rewrite the stored row as a pre-migration one: empty audience.
    let mut session = live(&repo, &token).await.unwrap();
    session.audience = String::new();
    repo.revoke_session(&session.refresh_token_hash)
        .await
        .unwrap();
    repo.store_refresh_token(&session).await.unwrap();

    let response = svc.refresh(refresh(&token)).await.expect("legacy refresh");
    let (claims, _) = decode_claims(&response.access_token);
    assert_eq!(claims.aud, TOKEN_AUDIENCE);
    let next = live(&repo, response.refresh_token.unwrap().expose())
        .await
        .unwrap();
    assert_eq!(next.audience, TOKEN_AUDIENCE, "materialized on rotation");
    assert_eq!(next.user_id, user_id);
}

// ---------------------------------------------------------------------------
// OAuth client refresh binding and claims
// ---------------------------------------------------------------------------

#[tokio::test]
async fn oauth_refresh_mints_resource_audience_ses_sid_client_id_and_scope() {
    let repo = MockRepository::new();
    let audit = MockAuditLog::new();
    let svc = service(&repo, &audit, config(Some(ALL_SCOPES)));
    let (user_id, _) = first_party_sign_in(&svc, &repo).await;
    let (raw, family_id) = seed_oauth_session(&repo, &user_id, "claims", ALL_SCOPES).await;

    let response = svc.refresh(oauth_refresh(&raw)).await.expect("refresh");
    assert_eq!(response.scope.as_deref(), Some("mcp:read mcp:write"));
    assert_eq!(
        response.expires_in, 300,
        "resource access_token_ttl override"
    );
    let (claims, json) = decode_claims(&response.access_token);
    assert_eq!(claims.aud, MCP_URI);
    assert!(json["aud"].is_string(), "aud is a single string");
    assert_eq!(claims.sid, session_id_for_family(&family_id));
    assert!(is_valid_session_id(&claims.sid));
    assert_eq!(claims.client_id.as_deref(), Some(CLIENT_ID));
    assert_eq!(claims.scope.as_deref(), Some("mcp:read mcp:write"));
    assert_eq!(claims.exp - claims.iat, 300);
    assert_eq!(claims.sub, user_id);

    let replacement = live(&repo, response.refresh_token.unwrap().expose())
        .await
        .expect("replacement live");
    assert_eq!(replacement.family_id, family_id);
    assert_eq!(replacement.session_kind, SessionKind::OauthClient);
    assert_eq!(replacement.audience, MCP_URI);
    assert_eq!(replacement.client_id.as_deref(), Some(CLIENT_ID));
    assert_eq!(replacement.client_name.as_deref(), Some("Test Client"));
    assert_eq!(replacement.scopes, vec!["mcp:read", "mcp:write"]);

    let event = last_event(&audit).await;
    assert_eq!(event.event_type, AuditEventType::TokenRefresh);
    assert_eq!(event.detail["session_kind"], "oauth_client");
    assert_eq!(event.detail["audience"], MCP_URI);
    assert_eq!(event.detail["client_id"], CLIENT_ID);
}

#[tokio::test]
async fn oauth_refresh_down_scopes_only_the_access_token() {
    let repo = MockRepository::new();
    let audit = MockAuditLog::new();
    let svc = service(&repo, &audit, config(Some(ALL_SCOPES)));
    let (user_id, _) = first_party_sign_in(&svc, &repo).await;
    let (raw, _) = seed_oauth_session(&repo, &user_id, "down", ALL_SCOPES).await;

    let response = svc
        .refresh(RefreshRequest {
            scope: Some("mcp:read mcp:read".into()),
            ..oauth_refresh(&raw)
        })
        .await
        .expect("down-scoped refresh");
    assert_eq!(response.scope.as_deref(), Some("mcp:read"));
    let (claims, _) = decode_claims(&response.access_token);
    assert_eq!(claims.scope.as_deref(), Some("mcp:read"));
    let replacement = live(&repo, response.refresh_token.unwrap().expose())
        .await
        .unwrap();
    assert_eq!(
        replacement.scopes,
        vec!["mcp:read", "mcp:write"],
        "the family grant is never rewritten by refresh"
    );
}

#[tokio::test]
async fn oauth_refresh_refusals_never_rotate() {
    let repo = MockRepository::new();
    let audit = MockAuditLog::new();
    let svc = service(&repo, &audit, config(Some(ALL_SCOPES)));
    let (user_id, _) = first_party_sign_in(&svc, &repo).await;
    let (raw, _) = seed_oauth_session(&repo, &user_id, "refuse", ALL_SCOPES).await;

    let cases: Vec<(RefreshRequest, &str)> = vec![
        (refresh(&raw), "grant"),
        (
            RefreshRequest {
                client_id: Some("other-client".into()),
                ..refresh(&raw)
            },
            "grant",
        ),
        (
            RefreshRequest {
                resource: Some(TOKEN_AUDIENCE.into()),
                ..oauth_refresh(&raw)
            },
            "target",
        ),
        (
            RefreshRequest {
                resource: Some(format!("{MCP_URI}/")),
                ..oauth_refresh(&raw)
            },
            "target",
        ),
        (
            RefreshRequest {
                scope: Some("mcp:admin".into()),
                ..oauth_refresh(&raw)
            },
            "scope",
        ),
        (
            RefreshRequest {
                scope: Some("mcp:read  mcp:write".into()),
                ..oauth_refresh(&raw)
            },
            "scope",
        ),
        (
            RefreshRequest {
                scope: Some(String::new()),
                ..oauth_refresh(&raw)
            },
            "scope",
        ),
    ];
    for (request, expected) in cases {
        let err = svc.refresh(request).await.expect_err("refused");
        let kind = match err {
            Error::InvalidGrant { .. } => "grant",
            Error::InvalidTarget { .. } => "target",
            Error::InvalidScope { .. } => "scope",
            other => panic!("unexpected {other:?}"),
        };
        assert_eq!(kind, expected);
        assert!(live(&repo, &raw).await.is_some(), "never rotated");
        assert_eq!(
            last_event(&audit).await.event_type,
            AuditEventType::ValidationFailed
        );
    }

    let ok = svc
        .refresh(RefreshRequest {
            resource: Some(MCP_URI.into()),
            ..oauth_refresh(&raw)
        })
        .await;
    assert!(ok.is_ok(), "the exact bound resource is accepted");
}

#[tokio::test]
async fn removed_resource_profile_fails_closed_with_invalid_target() {
    let repo = MockRepository::new();
    let audit = MockAuditLog::new();
    let (user_id, raw) = {
        let svc = service(&repo, &audit, config(Some(ALL_SCOPES)));
        let (user_id, _) = first_party_sign_in(&svc, &repo).await;
        let (raw, _) = seed_oauth_session(&repo, &user_id, "removed", ALL_SCOPES).await;
        (user_id, raw)
    };
    let svc = service(&repo, &audit, config(None));
    let err = svc
        .refresh(oauth_refresh(&raw))
        .await
        .expect_err("profile removed");
    assert!(matches!(err, Error::InvalidTarget { .. }), "{err:?}");
    assert!(live(&repo, &raw).await.is_some());
    assert!(!user_id.is_empty());
}

#[tokio::test]
async fn resource_profile_scopes_are_a_live_ceiling() {
    let repo = MockRepository::new();
    let audit = MockAuditLog::new();
    let (user_id, raw) = {
        let svc = service(&repo, &audit, config(Some(ALL_SCOPES)));
        let (user_id, _) = first_party_sign_in(&svc, &repo).await;
        let (raw, _) = seed_oauth_session(&repo, &user_id, "ceiling", ALL_SCOPES).await;
        (user_id, raw)
    };
    // The operator removes mcp:write from the profile.
    let svc = service(&repo, &audit, config(Some(&["mcp:read"])));
    let err = svc
        .refresh(RefreshRequest {
            scope: Some("mcp:write".into()),
            ..oauth_refresh(&raw)
        })
        .await
        .expect_err("removed scope is not mintable");
    assert!(matches!(err, Error::InvalidScope { .. }));

    let response = svc.refresh(oauth_refresh(&raw)).await.expect("refresh");
    assert_eq!(response.scope.as_deref(), Some("mcp:read"));
    let replacement = live(&repo, response.refresh_token.unwrap().expose())
        .await
        .unwrap();
    assert_eq!(
        replacement.scopes,
        vec!["mcp:read", "mcp:write"],
        "stored grant left as granted"
    );
    assert!(!user_id.is_empty());
}

#[tokio::test]
async fn oauth_session_with_no_mintable_scopes_omits_scope() {
    let repo = MockRepository::new();
    let audit = MockAuditLog::new();
    let svc = service(&repo, &audit, config(Some(ALL_SCOPES)));
    let (user_id, _) = first_party_sign_in(&svc, &repo).await;
    let (raw, _) = seed_oauth_session(&repo, &user_id, "empty", &[]).await;
    let response = svc.refresh(oauth_refresh(&raw)).await.expect("refresh");
    assert!(response.scope.is_none());
    let (_, json) = decode_claims(&response.access_token);
    assert!(json.get("scope").is_none());
    assert_eq!(json["client_id"], CLIENT_ID);
}

/// OAuth 2.1 public clients always rotate: the rotation switch cannot be
/// combined with the authorization server at load, and a `Config` that
/// carries both anyway fails closed instead of answering an `oauth_client`
/// refresh with a reusable token.
#[tokio::test]
async fn rotation_disabled_never_serves_an_oauth_client_session() {
    assert!(matches!(
        Config::resolve(raw_config(Some(ALL_SCOPES), false)),
        Err(Error::ConfigError { .. })
    ));

    let repo = MockRepository::new();
    let audit = MockAuditLog::new();
    let mut unvalidated = config(Some(ALL_SCOPES));
    unvalidated.token.refresh_rotation = false;
    let svc = service(&repo, &audit, unvalidated);
    let (user_id, _) = first_party_sign_in(&svc, &repo).await;
    let (raw, _) = seed_oauth_session(&repo, &user_id, "norot", ALL_SCOPES).await;

    let err = svc
        .refresh(oauth_refresh(&raw))
        .await
        .expect_err("fails closed");
    assert!(matches!(err, Error::ConfigError { .. }), "{err:?}");
    assert!(
        live(&repo, &raw).await.is_some(),
        "the refusal neither rotates nor revokes the family"
    );
}

#[tokio::test]
async fn malformed_oauth_row_with_empty_audience_fails_closed() {
    let repo = MockRepository::new();
    let audit = MockAuditLog::new();
    let svc = service(&repo, &audit, config(Some(ALL_SCOPES)));
    let (user_id, _) = first_party_sign_in(&svc, &repo).await;
    let (raw, _) = seed_oauth_session(&repo, &user_id, "malformed", ALL_SCOPES).await;
    let mut session = live(&repo, &raw).await.unwrap();
    session.audience = String::new();
    repo.revoke_session(&session.refresh_token_hash)
        .await
        .unwrap();
    repo.store_refresh_token(&session).await.unwrap();

    let err = svc
        .refresh(oauth_refresh(&raw))
        .await
        .expect_err("fails closed");
    assert!(matches!(err, Error::InvalidTarget { .. }), "{err:?}");
}

// ---------------------------------------------------------------------------
// /revoke access-token arm
// ---------------------------------------------------------------------------

#[tokio::test]
async fn revoke_oauth_access_token_resolves_ses_sid_and_spares_other_families() {
    let repo = MockRepository::new();
    let audit = MockAuditLog::new();
    let svc = service(&repo, &audit, config(Some(ALL_SCOPES)));
    let (user_id, fp_token) = first_party_sign_in(&svc, &repo).await;
    let (raw, family_id) = seed_oauth_session(&repo, &user_id, "revoke", ALL_SCOPES).await;
    let (other_raw, _) = seed_oauth_session(&repo, &user_id, "revoke-other", ALL_SCOPES).await;

    let response = svc.refresh(oauth_refresh(&raw)).await.expect("refresh");
    let next_raw = response.refresh_token.clone().unwrap().into_inner();
    svc.revoke(RevokeRequest {
        token: response.access_token.clone(),
        token_type_hint: Some("access_token".into()),
        ..RevokeRequest::default()
    })
    .await
    .expect("revoke");

    assert!(live(&repo, &next_raw).await.is_none(), "family revoked");
    assert!(
        repo.get_all_retired_tokens()
            .await
            .iter()
            .all(|r| r.family_id != family_id),
        "retirement records removed"
    );
    assert!(
        live(&repo, &other_raw).await.is_some(),
        "sibling oauth family survives"
    );
    assert!(
        live(&repo, &fp_token).await.is_some(),
        "first-party family survives"
    );
    let event = last_event(&audit).await;
    assert_eq!(event.event_type, AuditEventType::TokenRevocation);
    assert_eq!(event.detail["family_id"], family_id.as_str());

    // Replaying the same token now finds no live family: rejected, 200.
    svc.revoke(RevokeRequest {
        token: response.access_token,
        token_type_hint: Some("access_token".into()),
        ..RevokeRequest::default()
    })
    .await
    .expect("still Ok toward the client");
    assert_eq!(
        last_event(&audit).await.event_type,
        AuditEventType::ValidationFailed
    );
}

#[tokio::test]
async fn revoke_by_refresh_token_is_kind_independent() {
    let repo = MockRepository::new();
    let audit = MockAuditLog::new();
    let svc = service(&repo, &audit, config(Some(ALL_SCOPES)));
    let (user_id, _) = first_party_sign_in(&svc, &repo).await;
    let (raw, _) = seed_oauth_session(&repo, &user_id, "rt", ALL_SCOPES).await;
    svc.revoke(RevokeRequest {
        token: raw.clone(),
        token_type_hint: Some("refresh_token".into()),
        ..RevokeRequest::default()
    })
    .await
    .expect("revoke");
    assert!(live(&repo, &raw).await.is_none());
}

// ---------------------------------------------------------------------------
// Admin operations
// ---------------------------------------------------------------------------

#[tokio::test]
async fn admin_listing_reports_binding_and_effective_audience() {
    let repo = MockRepository::new();
    let audit = MockAuditLog::new();
    let svc = service(&repo, &audit, config(Some(ALL_SCOPES)));
    let (user_id, _) = first_party_sign_in(&svc, &repo).await;
    let (_, family_id) = seed_oauth_session(&repo, &user_id, "list", ALL_SCOPES).await;

    let sessions = svc
        .admin_list_user_sessions(&user_id)
        .await
        .unwrap()
        .expect("user exists");
    assert_eq!(sessions.len(), 2);
    let oauth = sessions
        .iter()
        .find(|s| s.id == session_id_for_family(&family_id))
        .expect("oauth listed");
    assert_eq!(oauth.session_kind, SessionKind::OauthClient);
    assert_eq!(oauth.audience, MCP_URI);
    assert_eq!(oauth.client_id.as_deref(), Some(CLIENT_ID));
    assert_eq!(oauth.scopes, vec!["mcp:read", "mcp:write"]);
    let fp = sessions
        .iter()
        .find(|s| s.session_kind == SessionKind::FirstParty)
        .expect("first-party listed");
    assert_eq!(fp.audience, TOKEN_AUDIENCE);
    assert!(fp.scopes.is_empty() && fp.client_id.is_none());
}

#[tokio::test]
async fn admin_kind_filtered_revocation_preserves_the_other_kind() {
    let repo = MockRepository::new();
    let audit = MockAuditLog::new();
    let svc = service(&repo, &audit, config(Some(ALL_SCOPES)));
    let (user_id, fp_token) = first_party_sign_in(&svc, &repo).await;
    let (raw_a, _) = seed_oauth_session(&repo, &user_id, "bulk-a", ALL_SCOPES).await;
    let (raw_b, _) = seed_oauth_session(&repo, &user_id, "bulk-b", ALL_SCOPES).await;

    let n = svc
        .admin_revoke_user_sessions(&operator(), &user_id, Some(SessionKind::OauthClient))
        .await
        .unwrap();
    assert_eq!(n, 2);
    assert!(live(&repo, &raw_a).await.is_none() && live(&repo, &raw_b).await.is_none());
    assert!(live(&repo, &fp_token).await.is_some());
    let event = last_event(&audit).await;
    assert_eq!(event.event_type, AuditEventType::AllSessionsRevoked);
    assert_eq!(event.detail["sessions_revoked"], 2);
    assert_eq!(event.detail["session_kind"], "oauth_client");
    assert!(event.operator.is_some());

    let n = svc
        .admin_revoke_user_sessions(&operator(), &user_id, None)
        .await
        .unwrap();
    assert_eq!(n, 1);
    let event = last_event(&audit).await;
    assert!(
        !event.detail.contains_key("session_kind"),
        "unfiltered revocation omits the filter key"
    );
}

#[tokio::test]
async fn admin_narrowing_is_permanent_audited_and_takes_effect_on_next_refresh() {
    let repo = MockRepository::new();
    let audit = MockAuditLog::new();
    let svc = service(&repo, &audit, config(Some(ALL_SCOPES)));
    let (user_id, _) = first_party_sign_in(&svc, &repo).await;
    let (raw, family_id) = seed_oauth_session(&repo, &user_id, "narrow", ALL_SCOPES).await;
    let session_id = session_id_for_family(&family_id);

    let summary = svc
        .admin_narrow_user_session_scopes(
            &operator(),
            &user_id,
            &session_id,
            &NarrowSessionScopesRequest {
                scopes: vec!["mcp:read".into(), "mcp:read".into()],
            },
        )
        .await
        .expect("narrow");
    assert_eq!(summary.scopes, vec!["mcp:read"]);
    assert_eq!(summary.id, session_id);
    assert_eq!(live(&repo, &raw).await.unwrap().scopes, vec!["mcp:read"]);

    let event = last_event(&audit).await;
    assert_eq!(event.event_type, AuditEventType::SessionScopesNarrowed);
    assert_eq!(event.severity, AuditSeverity::Notice);
    assert_eq!(event.actor.as_deref(), Some(user_id.as_str()));
    assert!(event.operator.is_some());
    assert_eq!(event.detail["session_id"], session_id.as_str());
    assert_eq!(event.detail["audience"], MCP_URI);
    assert_eq!(event.detail["client_id"], CLIENT_ID);
    assert_eq!(
        event.detail["previous_scopes"],
        serde_json::json!(["mcp:read", "mcp:write"])
    );
    assert_eq!(event.detail["new_scopes"], serde_json::json!(["mcp:read"]));
    assert_eq!(
        event.detail["removed_scopes"],
        serde_json::json!(["mcp:write"])
    );
    let rendered = serde_json::to_string(&event.detail).unwrap();
    assert!(!rendered.contains(&family_id), "no family id in detail");

    // A no-op narrowing writes and audits nothing.
    let events_before = audit.events().await.len();
    let same = svc
        .admin_narrow_user_session_scopes(
            &operator(),
            &user_id,
            &session_id,
            &NarrowSessionScopesRequest {
                scopes: vec!["mcp:read".into()],
            },
        )
        .await
        .expect("no-op");
    assert_eq!(same.scopes, vec!["mcp:read"]);
    assert_eq!(audit.events().await.len(), events_before);

    let response = svc.refresh(oauth_refresh(&raw)).await.expect("refresh");
    assert_eq!(response.scope.as_deref(), Some("mcp:read"));
    let err = svc
        .refresh(RefreshRequest {
            scope: Some("mcp:write".into()),
            ..oauth_refresh(response.refresh_token.unwrap().expose())
        })
        .await
        .expect_err("narrowed scope is gone");
    assert!(matches!(err, Error::InvalidScope { .. }));
}

#[tokio::test]
async fn admin_narrowing_rejections() {
    let repo = MockRepository::new();
    let audit = MockAuditLog::new();
    let svc = service(&repo, &audit, config(Some(ALL_SCOPES)));
    let (user_id, fp_token) = first_party_sign_in(&svc, &repo).await;
    let (_, family_id) = seed_oauth_session(&repo, &user_id, "reject", &["mcp:read"]).await;
    let session_id = session_id_for_family(&family_id);
    let fp_family = live(&repo, &fp_token).await.unwrap().family_id;
    let request = |scopes: Vec<String>| NarrowSessionScopesRequest { scopes };
    let events_before = audit.events().await.len();

    let adding = svc
        .admin_narrow_user_session_scopes(
            &operator(),
            &user_id,
            &session_id,
            &request(vec!["mcp:read".into(), "mcp:write".into()]),
        )
        .await
        .expect_err("adding refused");
    assert!(matches!(adding, Error::InvalidRequest { .. }));

    let first_party = svc
        .admin_narrow_user_session_scopes(
            &operator(),
            &user_id,
            &session_id_for_family(&fp_family),
            &request(vec![]),
        )
        .await
        .expect_err("first-party refused");
    assert!(matches!(first_party, Error::InvalidRequest { .. }));

    let malformed = svc
        .admin_narrow_user_session_scopes(
            &operator(),
            &user_id,
            &session_id,
            &request(vec!["bad scope".into()]),
        )
        .await
        .expect_err("malformed refused");
    match malformed {
        Error::InvalidRequest { reason } => assert!(!reason.contains("bad scope")),
        other => panic!("{other:?}"),
    }

    let too_many = svc
        .admin_narrow_user_session_scopes(
            &operator(),
            &user_id,
            &session_id,
            &request((0..65).map(|i| format!("s{i}")).collect()),
        )
        .await
        .expect_err("too many refused");
    assert!(matches!(too_many, Error::InvalidRequest { .. }));

    let unknown = svc
        .admin_narrow_user_session_scopes(
            &operator(),
            &user_id,
            "ses_AAAAAAAAAAAAAAAAAAAAAA",
            &request(vec![]),
        )
        .await
        .expect_err("unknown session");
    assert!(matches!(unknown, Error::NotFound { .. }));

    let unknown_user = svc
        .admin_narrow_user_session_scopes(&operator(), "usr_nobody", &session_id, &request(vec![]))
        .await
        .expect_err("unknown user");
    assert!(matches!(unknown_user, Error::NotFound { .. }));

    assert_eq!(
        audit.events().await.len(),
        events_before,
        "rejections audit nothing"
    );

    // Narrowing to the empty set is valid.
    let emptied = svc
        .admin_narrow_user_session_scopes(&operator(), &user_id, &session_id, &request(vec![]))
        .await
        .expect("empty allowed");
    assert!(emptied.scopes.is_empty());
}

// ---------------------------------------------------------------------------
// Sessions the listing leaves out
// ---------------------------------------------------------------------------

/// Sign the user in often enough that none of their existing sessions are in
/// the listing, then check that the listing really leaves out `session_id`.
async fn push_out_of_listing(
    svc: &AppService,
    repo: &MockRepository,
    user_id: &str,
    session_id: &str,
) {
    for _ in 0..MAX_LISTED_SESSIONS {
        let (signed_in, _) = first_party_sign_in(svc, repo).await;
        assert_eq!(signed_in, user_id, "every sign-in is the same user");
    }
    let listed = svc
        .admin_list_user_sessions(user_id)
        .await
        .expect("list")
        .expect("user exists");
    assert_eq!(
        listed.len(),
        MAX_LISTED_SESSIONS,
        "the listing stays capped"
    );
    assert!(
        listed.iter().all(|s| s.id != session_id),
        "the oldest session is not listed"
    );
}

#[tokio::test]
async fn admin_revokes_a_session_the_listing_leaves_out() {
    let repo = MockRepository::new();
    let audit = MockAuditLog::new();
    let svc = service(&repo, &audit, config(Some(ALL_SCOPES)));
    let (user_id, first_token) = first_party_sign_in(&svc, &repo).await;
    let session_id = session_id_for_family(&live(&repo, &first_token).await.unwrap().family_id);
    push_out_of_listing(&svc, &repo, &user_id, &session_id).await;

    svc.admin_revoke_user_session(&operator(), &user_id, &session_id)
        .await
        .expect("revoke");

    assert!(live(&repo, &first_token).await.is_none(), "session revoked");
    assert_eq!(
        repo.get_all_sessions().await.len(),
        MAX_LISTED_SESSIONS,
        "the other sessions survive"
    );
    let event = last_event(&audit).await;
    assert_eq!(event.event_type, AuditEventType::SessionRevoked);
    assert_eq!(event.detail["session_id"], session_id.as_str());
}

#[tokio::test]
async fn admin_narrows_a_session_the_listing_leaves_out() {
    let repo = MockRepository::new();
    let audit = MockAuditLog::new();
    let svc = service(&repo, &audit, config(Some(ALL_SCOPES)));
    let (user_id, _) = first_party_sign_in(&svc, &repo).await;
    let (raw, family_id) = seed_oauth_session(&repo, &user_id, "unlisted", ALL_SCOPES).await;
    let session_id = session_id_for_family(&family_id);
    push_out_of_listing(&svc, &repo, &user_id, &session_id).await;

    let summary = svc
        .admin_narrow_user_session_scopes(
            &operator(),
            &user_id,
            &session_id,
            &NarrowSessionScopesRequest {
                scopes: vec!["mcp:read".into()],
            },
        )
        .await
        .expect("narrow");

    assert_eq!(summary.id, session_id);
    assert_eq!(summary.scopes, vec!["mcp:read"]);
    assert_eq!(live(&repo, &raw).await.unwrap().scopes, vec!["mcp:read"]);
}

#[tokio::test]
async fn oauth_access_token_revokes_a_session_the_listing_leaves_out() {
    let repo = MockRepository::new();
    let audit = MockAuditLog::new();
    let svc = service(&repo, &audit, config(Some(ALL_SCOPES)));
    let (user_id, _) = first_party_sign_in(&svc, &repo).await;
    let (raw, family_id) = seed_oauth_session(&repo, &user_id, "unlisted", ALL_SCOPES).await;
    let response = svc.refresh(oauth_refresh(&raw)).await.expect("refresh");
    let next_raw = response.refresh_token.unwrap().into_inner();
    push_out_of_listing(&svc, &repo, &user_id, &session_id_for_family(&family_id)).await;

    svc.revoke(RevokeRequest {
        token: response.access_token,
        token_type_hint: Some("access_token".into()),
        ..RevokeRequest::default()
    })
    .await
    .expect("revoke");

    assert!(live(&repo, &next_raw).await.is_none(), "session revoked");
    let event = last_event(&audit).await;
    assert_eq!(event.event_type, AuditEventType::TokenRevocation);
    assert_eq!(event.detail["family_id"], family_id.as_str());
}

/// A store whose scope CAS always loses, as if a concurrent rotation or
/// narrowing won every time.
#[derive(Clone)]
struct AlwaysLosingScopeCas(MockRepository);

#[async_trait]
impl SessionRepository for AlwaysLosingScopeCas {
    async fn store_refresh_token(&self, session: &Session) -> Result<()> {
        self.0.store_refresh_token(session).await
    }
    async fn get_session_by_refresh_token(
        &self,
        token_hash: &Secret<String>,
    ) -> Result<Option<Session>> {
        self.0.get_session_by_refresh_token(token_hash).await
    }
    async fn resolve_refresh_token(&self, token_hash: &str) -> Result<RefreshResolution> {
        self.0.resolve_refresh_token(token_hash).await
    }
    async fn rotate_refresh_token(&self, live_hash: &str, replacement: &Session) -> Result<bool> {
        self.0.rotate_refresh_token(live_hash, replacement).await
    }
    async fn revoke_session(&self, token_hash: &Secret<String>) -> Result<bool> {
        self.0.revoke_session(token_hash).await
    }
    async fn revoke_family(&self, user_id: &str, family_id: &str) -> Result<u64> {
        self.0.revoke_family(user_id, family_id).await
    }
    async fn revoke_all_user_sessions(&self, user_id: &str) -> Result<u64> {
        self.0.revoke_all_user_sessions(user_id).await
    }
    async fn revoke_user_sessions_by_kind(
        &self,
        user_id: &str,
        session_kind: SessionKind,
    ) -> Result<u64> {
        self.0
            .revoke_user_sessions_by_kind(user_id, session_kind)
            .await
    }
    async fn update_session_scopes(
        &self,
        _token_hash: &Secret<String>,
        _family_id: &str,
        _expected_scopes: &[String],
        _new_scopes: &[String],
    ) -> Result<bool> {
        Ok(false)
    }
    async fn list_live_sessions(
        &self,
        user_id: &str,
        now: Timestamp,
        limit: usize,
    ) -> Result<Vec<Session>> {
        self.0.list_live_sessions(user_id, now, limit).await
    }
    async fn count_active_sessions(&self) -> Result<u64> {
        self.0.count_active_sessions().await
    }
    async fn cleanup_expired_sessions(&self) -> Result<u64> {
        self.0.cleanup_expired_sessions().await
    }
    async fn put_single_use(&self, key: &str, expires_at: Timestamp) -> Result<bool> {
        self.0.put_single_use(key, expires_at).await
    }
    async fn take_single_use(&self, key: &str) -> Result<bool> {
        self.0.take_single_use(key).await
    }
    async fn put_auth_transaction(
        &self,
        tx: &oidc_exchange_core::domain::AuthTransaction,
    ) -> oidc_exchange_core::error::Result<()> {
        self.0.put_auth_transaction(tx).await
    }
    async fn claim_auth_transaction_for_callback(
        &self,
        tx_id: &str,
        upstream_state_hash: &oidc_exchange_core::secret::Secret<String>,
        now: Timestamp,
    ) -> oidc_exchange_core::error::Result<Option<oidc_exchange_core::domain::AuthTransaction>>
    {
        self.0
            .claim_auth_transaction_for_callback(tx_id, upstream_state_hash, now)
            .await
    }
    async fn set_auth_transaction_awaiting_consent(
        &self,
        tx_id: &str,
        user_id: &str,
        email: Option<&str>,
        display_name: Option<&str>,
        nonce_hash: &oidc_exchange_core::secret::Secret<String>,
        expires_at: Timestamp,
        now: Timestamp,
    ) -> oidc_exchange_core::error::Result<bool> {
        self.0
            .set_auth_transaction_awaiting_consent(
                tx_id,
                user_id,
                email,
                display_name,
                nonce_hash,
                expires_at,
                now,
            )
            .await
    }
    async fn get_auth_transaction(
        &self,
        tx_id: &str,
        now: Timestamp,
    ) -> oidc_exchange_core::error::Result<Option<oidc_exchange_core::domain::AuthTransaction>>
    {
        self.0.get_auth_transaction(tx_id, now).await
    }
    async fn approve_auth_transaction(
        &self,
        tx_id: &str,
        nonce_hash: &oidc_exchange_core::secret::Secret<String>,
        code: &oidc_exchange_core::domain::AuthorizationCode,
        now: Timestamp,
    ) -> oidc_exchange_core::error::Result<oidc_exchange_core::domain::AuthTxDecisionResult> {
        self.0
            .approve_auth_transaction(tx_id, nonce_hash, code, now)
            .await
    }
    async fn deny_auth_transaction(
        &self,
        tx_id: &str,
        nonce_hash: &oidc_exchange_core::secret::Secret<String>,
        now: Timestamp,
    ) -> oidc_exchange_core::error::Result<oidc_exchange_core::domain::AuthTxDecisionResult> {
        self.0.deny_auth_transaction(tx_id, nonce_hash, now).await
    }
    async fn delete_auth_transaction(&self, tx_id: &str) -> oidc_exchange_core::error::Result<()> {
        self.0.delete_auth_transaction(tx_id).await
    }
    async fn consume_authorization_code(
        &self,
        code_hash: &oidc_exchange_core::secret::Secret<String>,
        now: Timestamp,
        retain_until: Timestamp,
    ) -> oidc_exchange_core::error::Result<oidc_exchange_core::domain::AuthCodeConsumeResult> {
        self.0
            .consume_authorization_code(code_hash, now, retain_until)
            .await
    }
    async fn single_use_exists(&self, key: &str) -> oidc_exchange_core::error::Result<bool> {
        self.0.single_use_exists(key).await
    }
    async fn list_authorization_codes(
        &self,
        user_id: &str,
        since: Timestamp,
    ) -> oidc_exchange_core::error::Result<Vec<oidc_exchange_core::domain::AuthorizationCode>> {
        self.0.list_authorization_codes(user_id, since).await
    }
    async fn cancel_authorization_code(
        &self,
        code_hash: &oidc_exchange_core::secret::Secret<String>,
    ) -> oidc_exchange_core::error::Result<bool> {
        self.0.cancel_authorization_code(code_hash).await
    }
    async fn update_authorization_code_scopes(
        &self,
        code_hash: &oidc_exchange_core::secret::Secret<String>,
        expected_scopes: &[String],
        new_scopes: &[String],
    ) -> oidc_exchange_core::error::Result<bool> {
        self.0
            .update_authorization_code_scopes(code_hash, expected_scopes, new_scopes)
            .await
    }
}

#[tokio::test]
async fn admin_narrowing_reports_conflict_when_the_retry_budget_is_exhausted() {
    let repo = MockRepository::new();
    let audit = MockAuditLog::new();
    let setup = service(&repo, &audit, config(Some(ALL_SCOPES)));
    let (user_id, _) = first_party_sign_in(&setup, &repo).await;
    let (_, family_id) = seed_oauth_session(&repo, &user_id, "conflict", ALL_SCOPES).await;

    let mut providers: HashMap<String, Box<dyn IdentityProvider>> = HashMap::new();
    providers.insert("mock".into(), Box::new(MockIdentityProvider::new("mock")));
    let svc = AppService::new(
        Box::new(repo.clone()),
        Box::new(AlwaysLosingScopeCas(repo.clone())),
        Box::new(MockKeyManager::new()),
        Box::new(audit.clone()),
        Box::new(MockUserSync::new()),
        Box::new(MockRateLimiter::new()),
        providers,
        Box::new(oidc_exchange_test_utils::MockClientResolver::new()),
        config(Some(ALL_SCOPES)),
    );
    let err = svc
        .admin_narrow_user_session_scopes(
            &operator(),
            &user_id,
            &session_id_for_family(&family_id),
            &NarrowSessionScopesRequest {
                scopes: vec!["mcp:read".into()],
            },
        )
        .await
        .expect_err("budget exhausted");
    assert!(matches!(err, Error::Conflict { .. }), "{err:?}");
}

#[test]
fn retired_records_carry_their_family_kind() {
    // Compile-time and serde shape check: the field exists and defaults.
    let record: RetiredRefreshToken = serde_json::from_value(serde_json::json!({
        "refresh_token_hash": "a", "family_id": "f", "user_id": "u", "successor_hash": "b",
        "session_kind": "oauth_client",
        "retired_at": "2026-01-01T00:00:00Z", "expires_at": "2026-01-02T00:00:00Z"
    }))
    .unwrap();
    assert_eq!(record.session_kind, SessionKind::OauthClient);
}

#[tokio::test]
async fn kind_filtered_mock_revocation_removes_matching_retirement_records() {
    let repo = MockRepository::new();
    let audit = MockAuditLog::new();
    let svc = service(&repo, &audit, config(Some(ALL_SCOPES)));
    let (user_id, fp_token) = first_party_sign_in(&svc, &repo).await;
    // Rotate both kinds once so each leaves a retirement record.
    svc.refresh(refresh(&fp_token)).await.unwrap();
    let (raw, _) = seed_oauth_session(&repo, &user_id, "retired", ALL_SCOPES).await;
    svc.refresh(oauth_refresh(&raw)).await.unwrap();
    let kinds = |records: Vec<RetiredRefreshToken>| {
        let mut kinds: Vec<SessionKind> = records.iter().map(|r| r.session_kind).collect();
        kinds.sort_by_key(|k| k.as_str());
        kinds
    };
    assert_eq!(
        kinds(repo.get_all_retired_tokens().await),
        vec![SessionKind::FirstParty, SessionKind::OauthClient]
    );
    repo.revoke_user_sessions_by_kind(&user_id, SessionKind::OauthClient)
        .await
        .unwrap();
    assert_eq!(
        kinds(repo.get_all_retired_tokens().await),
        vec![SessionKind::FirstParty]
    );
}
