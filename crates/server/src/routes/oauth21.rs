//! Public OAuth 2.1 Authorization Server routes (`04-http-api.md` → OAuth 2.1
//! public endpoints), mounted only when `oauth21.enabled = true`:
//!
//! - `GET /.well-known/oauth-authorization-server` — RFC 8414 metadata,
//!   cacheable (`Cache-Control: public, max-age=300`), outside
//!   `no_store_layer`.
//! - `GET /authorize` and `GET /callback` — inside `no_store_layer`, behind
//!   the per-IP throttle.
//!
//! The handlers only translate HTTP to the core flows: the redirect
//! `Location`s, the consent cookie, and every error decision come from
//! `oidc_exchange_core::service::oauth21`. Responses are `302 Found` or a
//! JSON `OAuthErrorEnvelope`; caller input is never rendered into HTML.

use axum::extract::{Extension, RawQuery, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;

use crate::error::ApiError;
use crate::middleware::audit_context::AuditContext;
use crate::state::AppState;
use oidc_exchange_core::domain::OAuthServerMetadata;
use oidc_exchange_core::error::Error;
use oidc_exchange_core::service::oauth21::{
    parse_query, AuthorizeOutcome, AuthorizeRequest, CallbackOutcome, CallbackRequest,
};

/// `Cache-Control` of the RFC 8414 metadata document: no credentials or
/// per-user state, so a short public cache absorbs discovery storms.
pub const METADATA_CACHE_CONTROL: &str = "public, max-age=300";

/// `GET /.well-known/oauth-authorization-server`.
///
/// Every endpoint is `oauth21.effective_issuer` plus its route path — the
/// same byte string stamped as the RFC 9207 `iss` redirect parameter and the
/// `iss` claim of `oauth_client` access JWTs. A deployment whose issuer has a
/// path component (`https://host/auth`) serves RFC 8414 §3's origin-root
/// `/.well-known/oauth-authorization-server/auth` by forwarding it here at
/// the reverse proxy. `client_id_metadata_document_supported: true` is
/// present only when `oauth21.cimd.enabled`.
pub async fn metadata_handler(State(state): State<AppState>) -> Response {
    let oauth21 = &state.config.oauth21;
    let metadata = OAuthServerMetadata::new(&oauth21.effective_issuer, oauth21.scopes_supported())
        .with_client_id_metadata_document_supported(oauth21.cimd.enabled);
    let mut response = Json(metadata).into_response();
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(METADATA_CACHE_CONTROL),
    );
    response
}

/// `302 Found` to `location`. A location that cannot be a header value
/// (only possible for a misconfigured redirect URI) is an internal error,
/// never a partially-formed redirect.
fn found(location: &str) -> Result<Response, ApiError> {
    let value = HeaderValue::from_str(location).map_err(|_| {
        ApiError::Domain(Error::ConfigError {
            detail: "oauth redirect location is not a valid header value".to_string(),
        })
    })?;
    let mut response = StatusCode::FOUND.into_response();
    response.headers_mut().insert(header::LOCATION, value);
    Ok(response)
}

/// `GET /authorize`.
pub async fn authorize_handler(
    State(state): State<AppState>,
    Extension(audit_ctx): Extension<AuditContext>,
    RawQuery(query): RawQuery,
) -> Result<Response, ApiError> {
    let outcome = state
        .service
        .oauth_authorize(AuthorizeRequest {
            params: parse_query(query.as_deref()),
            client_addr: audit_ctx.client_addr.clone(),
            user_agent: audit_ctx.user_agent.clone(),
        })
        .await?;
    match outcome {
        AuthorizeOutcome::Upstream { location } => {
            // Carries the upstream `state` secret and `nonce`.
            let mut response = found(location.expose())?;
            if let Some(value) = response.headers_mut().get_mut(header::LOCATION) {
                value.set_sensitive(true);
            }
            Ok(response)
        }
        AuthorizeOutcome::Client { location } => found(&location),
    }
}

/// `GET /callback`.
///
/// On success sets the browser-binding consent cookie —
/// `<name>=<tx_nonce>; HttpOnly; Secure; SameSite=Lax; Path=<path>;
/// Max-Age=<tx_ttl>`, host-only (no `Domain`) — and redirects to
/// `<consent_url>?tx=<txId>`.
pub async fn callback_handler(
    State(state): State<AppState>,
    Extension(audit_ctx): Extension<AuditContext>,
    RawQuery(query): RawQuery,
) -> Result<Response, ApiError> {
    let outcome = state
        .service
        .oauth_callback(CallbackRequest {
            params: parse_query(query.as_deref()),
            client_addr: audit_ctx.client_addr.clone(),
            user_agent: audit_ctx.user_agent.clone(),
        })
        .await?;
    match outcome {
        CallbackOutcome::Client { location } => found(&location),
        CallbackOutcome::Consent(consent) => {
            let mut response = found(&consent.location)?;
            let mut cookie = HeaderValue::from_str(&format!(
                "{}={}; HttpOnly; Secure; SameSite=Lax; Path={}; Max-Age={}",
                consent.cookie_name,
                consent.tx_nonce.expose(),
                consent.cookie_path,
                consent.max_age_secs
            ))
            .map_err(|_| {
                ApiError::Domain(Error::ConfigError {
                    detail: "consent cookie is not a valid header value".to_string(),
                })
            })?;
            cookie.set_sensitive(true);
            response.headers_mut().insert(header::SET_COOKIE, cookie);
            Ok(response)
        }
    }
}
