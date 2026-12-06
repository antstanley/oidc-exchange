//! OAuth 2.1 Authorization Server flows (`03-service-flows.md` → OAuth 2.1
//! authorization server flows): `GET /authorize`, the upstream `GET
//! /callback`, the internal consent seam
//! (`/internal/oauth/transactions/{txId}*`), and the OAuth 2.1
//! `authorization_code` grant at `POST /token`.
//!
//! Every flow is active only when `oauth21.enabled = true`; called on a
//! disabled service each answers `NotFound` before touching any port.
//!
//! # Credentials
//!
//! The raw upstream `state` secret, the upstream `nonce`, the browser consent
//! `tx_nonce`, the raw authorization code, and the PKCE `code_verifier` exist
//! only in memory, wrapped in [`Secret`] wherever they are held; storage only
//! ever sees their [`oauth21_digest`]. No audit event, log line, or error
//! reason produced here carries any of them, or any digest of them.

use std::collections::HashMap;

use crate::time::{saturating_add, SignedDuration, Timestamp};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::config::ResourceProfileConfig;
use crate::domain::{
    cimd_audit_detail, is_valid_family_id, is_valid_s256_code_challenge, is_valid_tx_id,
    match_cimd_redirect_uri, new_family_id, new_tx_id, normalize_scope_tokens, oauth21_digest,
    parse_scope_list, session_id_for_family, AdminMutationKind, AuditFailure, AuditOutcome,
    AuthCodeConsumeResult, AuthTransaction, AuthTransactionState, AuthTxDecisionResult,
    AuthorizationCode, CimdRejectionReason, ClientAddr, OAuthApproveRequest, OAuthApproveResponse,
    OAuthDenyRequest, OAuthDenyResponse, OAuthTransactionDetailsResponse, OperatorPrincipal,
    RateLimitDecision, RateLimitKey, RetiredRefreshToken, SecurityEvent, Session, SessionKind,
    SessionLocation, TokenResponse, UserStatus, MAX_DENY_ERROR_DESCRIPTION_LEN,
};
use crate::error::{Error, Result};
use crate::ports::repository::AUTH_CODE_LOOKBACK_MAX;
use crate::ports::IdentityProvider;
use crate::secret::Secret;
use crate::service::assertion::{AssertionBindError, AssertionContext, AssertionRejection};
use crate::service::exchange::{exchange_terminal_event, ExchangeFlowError};
use crate::service::user_admin::attributed;
use crate::service::AppService;

/// Upper bound, in bytes, on `client_id` and `redirect_uri` at `GET
/// /authorize` (longer → direct `400 invalid_request` before any resolver
/// call).
pub const MAX_AUTHORIZE_CLIENT_PARAM_LEN: usize = 2048;

/// Upper bound, in bytes, on the client `state` at `GET /authorize`.
pub const MAX_CLIENT_STATE_LEN: usize = 1024;

/// Upper bound, in bytes, on the upstream `state` at `GET /callback`
/// (`<tx_id>.<43-char secret>` is 73 bytes).
pub const MAX_UPSTREAM_STATE_LEN: usize = 128;

/// Random bytes behind every minted OAuth 2.1 secret (state secret, upstream
/// nonce, consent nonce, authorization code): 256 bits.
const OAUTH21_SECRET_BYTES: usize = 32;

/// RFC 7636 §4.1 bounds on `code_verifier`.
const MIN_CODE_VERIFIER_LEN: usize = 43;
const MAX_CODE_VERIFIER_LEN: usize = 128;

/// The recognised `GET /authorize` parameters (RFC 6749 §3.1: each may
/// appear at most once). Anything else is ignored and never forwarded.
const AUTHORIZE_PARAMS: [&str; 8] = [
    "client_id",
    "redirect_uri",
    "response_type",
    "state",
    "code_challenge",
    "code_challenge_method",
    "resource",
    "scope",
];

// Audit detail keys (`07-telemetry-and-audit.md` → OAuth 2.1 events).
const DETAIL_CLIENT_ID: &str = "client_id";
const DETAIL_AUDIENCE: &str = "audience";
const DETAIL_SCOPES: &str = "scopes";
const DETAIL_SESSION_ID: &str = "session_id";
const DETAIL_SESSIONS_REVOKED: &str = "sessions_revoked";
const DETAIL_ERROR: &str = "error";

// RFC 6749 §4.1.2.1 / RFC 8707 §2 redirect `error` values.
const ERR_INVALID_REQUEST: &str = "invalid_request";
const ERR_UNSUPPORTED_RESPONSE_TYPE: &str = "unsupported_response_type";
const ERR_INVALID_TARGET: &str = "invalid_target";
const ERR_INVALID_SCOPE: &str = "invalid_scope";
const ERR_ACCESS_DENIED: &str = "access_denied";
const ERR_SERVER_ERROR: &str = "server_error";
const ERR_TEMPORARILY_UNAVAILABLE: &str = "temporarily_unavailable";

/// Namespace of the redemption marker ([`code_redemption_marker_key`]). The
/// spelling is from when only a replay could claim the marker against a
/// redemption. It stays, so that instances of different versions share the
/// marker.
const CODE_REDEMPTION_MARKER_PREFIX: &str = "oauth_code_replay:";

/// Longest a redemption may take from consuming its code to claiming the
/// redemption marker; one that took longer is refused. It is a constant, and
/// not `server.request_timeout`, because the process that revokes has to know
/// it too and may be configured differently.
const CODE_REDEMPTION_LIMIT: SignedDuration = SignedDuration::from_mins(1);

/// How far back a revocation looks for codes that may still open a session:
/// [`CODE_REDEMPTION_LIMIT`], and as much again for instances whose clocks
/// differ.
const CODE_LOOKBACK: SignedDuration = SignedDuration::from_mins(2);
const _: () = assert!(CODE_LOOKBACK.as_secs() < AUTH_CODE_LOOKBACK_MAX.as_secs());

/// How long a redemption marker is kept. Longer than [`CODE_LOOKBACK`], because
/// for a code that a revocation still looks at, a missing marker means that the
/// redemption is running.
const CODE_REDEMPTION_MARKER_LIFETIME: SignedDuration = SignedDuration::from_mins(4);

/// The single-use key that decides what becomes of a consumed authorization
/// code, per session family. The redemption claims it once its session is
/// stored; a replay or a revocation claims it to stop the redemption. Whoever
/// is first wins. See [`AppService::oauth_exchange_code`] for the protocol.
pub fn code_redemption_marker_key(family_id: &str) -> String {
    format!("{CODE_REDEMPTION_MARKER_PREFIX}{family_id}")
}

/// Where the granted scopes of a `ses_…` id are stored at the moment
/// ([`AppService::find_scope_holder`]).
pub(crate) enum ScopeHolder {
    /// The session is live.
    Session(Session),
    /// The session is approved but not stored yet. If the code is consumed, a
    /// redemption is about to store the session: the code can no longer be
    /// narrowed, and looking again finds the session.
    Code(AuthorizationCode),
}

/// Fixed reason for every redeem-time refusal; the client sees only the
/// `invalid_grant` class, so a wrong verifier, an unknown code, and a replay
/// are indistinguishable.
const INVALID_CODE_REASON: &str = "invalid authorization code";

/// Split a raw URL query string into its decoded `(name, value)` pairs in
/// order, keeping duplicates so the at-most-once rule can be enforced. A
/// missing query is an empty list.
pub fn parse_query(raw: Option<&str>) -> Vec<(String, String)> {
    raw.map(|raw| {
        url::form_urlencoded::parse(raw.as_bytes())
            .map(|(name, value)| (name.into_owned(), value.into_owned()))
            .collect()
    })
    .unwrap_or_default()
}

/// Append `params` (in order) to `base` with standard URL query encoding,
/// preserving `base` verbatim — including any query it already carries — so
/// the redirect target is byte-for-byte the verified `redirect_uri`.
pub fn append_query(base: &str, params: &[(&str, &str)]) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for (name, value) in params {
        serializer.append_pair(name, value);
    }
    let encoded = serializer.finish();
    if encoded.is_empty() {
        return base.to_string();
    }
    let separator = if base.ends_with('?') || base.ends_with('&') {
        ""
    } else if base.contains('?') {
        "&"
    } else {
        "?"
    };
    format!("{base}{separator}{encoded}")
}

/// A fresh 256-bit secret, base64url-no-pad.
fn mint_secret() -> Secret<String> {
    Secret::new(URL_SAFE_NO_PAD.encode(rand::random::<[u8; OAUTH21_SECRET_BYTES]>()))
}

fn signed_duration(duration: std::time::Duration) -> SignedDuration {
    SignedDuration::try_from(duration).unwrap_or(SignedDuration::MAX)
}

/// `now + ttl` without the overflow panic of `Timestamp + SignedDuration`.
/// Config resolution caps every TTL far below the overflow point
/// (`MAX_DURATION_SECS`); this keeps a `Config` built any other way from
/// panicking a request.
fn deadline_after(now: Timestamp, ttl: std::time::Duration) -> Timestamp {
    saturating_add(now, signed_duration(ttl))
}

/// The parameters of one `GET /authorize` request.
#[derive(Clone, Default)]
pub struct AuthorizeRequest {
    /// Decoded query pairs in request order, duplicates kept
    /// ([`parse_query`]).
    pub params: Vec<(String, String)>,
    pub client_addr: ClientAddr,
    pub user_agent: Option<String>,
}

/// The `302 Found` a successful `oauth_authorize` call answers with.
pub enum AuthorizeOutcome {
    /// Valid request: the transaction is persisted and audited; redirect the
    /// browser to the upstream provider. The URL carries the upstream
    /// `state` secret and `nonce`, hence [`Secret`].
    Upstream { location: Secret<String> },
    /// A phase-2 protocol error delivered to the verified client
    /// `redirect_uri` (`error`, optional `state`, `iss`). Nothing persisted.
    Client { location: String },
}

/// The parameters of one upstream `GET /callback` request.
#[derive(Clone, Default)]
pub struct CallbackRequest {
    /// Decoded query pairs in request order, duplicates kept.
    pub params: Vec<(String, String)>,
    pub client_addr: ClientAddr,
    pub user_agent: Option<String>,
}

/// Everything the HTTP layer needs to bind the browser to the consent screen.
pub struct ConsentRedirect {
    pub tx_id: String,
    /// The consent cookie value; only its digest is stored.
    pub tx_nonce: Secret<String>,
    pub cookie_name: String,
    /// `oauth21.effective_consent_cookie_path()`, emitted verbatim.
    pub cookie_path: String,
    /// `oauth21.tx_ttl` in seconds — the cookie `Max-Age`.
    pub max_age_secs: u64,
    /// `<consent_url>?tx=<tx_id>`.
    pub location: String,
}

/// The `302 Found` a claimed `oauth_callback` answers with.
pub enum CallbackOutcome {
    /// Upstream login verified: set the consent cookie and send the browser
    /// to the host application's consent page.
    Consent(ConsentRedirect),
    /// The transaction was consumed by an upstream error, binding failure,
    /// or policy denial; redirect to the client with `error`, optional
    /// `state`, and `iss`. No cookie is set.
    Client { location: String },
}

/// The OAuth 2.1 `authorization_code` grant at `POST /token`.
pub struct OAuthCodeExchangeRequest {
    pub code: Secret<String>,
    pub code_verifier: Secret<String>,
    pub redirect_uri: String,
    pub client_id: String,
    pub resource: String,
    pub client_addr: ClientAddr,
    pub user_agent: Option<String>,
    pub device_id: Option<String>,
    pub location: Option<SessionLocation>,
}

/// Count and fetch the recognised `/authorize` parameters.
struct AuthorizeParams<'a> {
    values: HashMap<&'static str, Vec<&'a str>>,
}

impl<'a> AuthorizeParams<'a> {
    fn new(pairs: &'a [(String, String)]) -> Self {
        let mut values: HashMap<&'static str, Vec<&'a str>> = HashMap::new();
        for (name, value) in pairs {
            if let Some(known) = AUTHORIZE_PARAMS.iter().find(|known| **known == name) {
                values.entry(known).or_default().push(value.as_str());
            }
        }
        Self { values }
    }

    fn count(&self, name: &str) -> usize {
        self.values.get(name).map_or(0, Vec::len)
    }

    /// `Ok(None)` when absent, `Ok(Some(v))` when present once, `Err(())`
    /// when duplicated.
    fn single(&self, name: &str) -> std::result::Result<Option<&'a str>, ()> {
        match self.values.get(name).map(Vec::as_slice) {
            None | Some([]) => Ok(None),
            Some([value]) => Ok(Some(value)),
            Some(_) => Err(()),
        }
    }
}

/// Count and fetch `/callback` parameters by name.
fn callback_values<'a>(pairs: &'a [(String, String)], name: &str) -> Vec<&'a str> {
    pairs
        .iter()
        .filter(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
        .collect()
}

fn invalid_request(reason: &str) -> Error {
    Error::InvalidRequest {
        reason: reason.to_string(),
    }
}

fn not_found(detail: &str) -> Error {
    Error::NotFound {
        detail: detail.to_string(),
    }
}

/// Whether `value` is a syntactically valid RFC 7636 §4.1 `code_verifier`.
fn is_valid_code_verifier(value: &str) -> bool {
    (MIN_CODE_VERIFIER_LEN..=MAX_CODE_VERIFIER_LEN).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

/// Whether `value` fits the RFC 6749 §4.1.2.1 `error_description` set
/// (`%x20-21 / %x23-5B / %x5D-7E`) within the length bound.
fn is_valid_error_description(value: &str) -> bool {
    value.len() <= MAX_DENY_ERROR_DESCRIPTION_LEN
        && value
            .bytes()
            .all(|b| matches!(b, 0x20..=0x21 | 0x23..=0x5B | 0x5D..=0x7E))
}

/// `client_id`/`audience`/`scopes` audit detail shared by every OAuth 2.1
/// event — never a code, digest, verifier, nonce, or state.
fn oauth_detail(client_id: &str, audience: &str, scopes: &[String]) -> HashMap<String, Value> {
    HashMap::from([
        (DETAIL_CLIENT_ID.to_string(), Value::from(client_id)),
        (DETAIL_AUDIENCE.to_string(), Value::from(audience)),
        (DETAIL_SCOPES.to_string(), Value::from(scopes.to_vec())),
    ])
}

impl AppService {
    /// The effective OAuth 2.1 issuer, stamped byte-identically on RFC 8414
    /// metadata, every RFC 9207 `iss` redirect parameter, and `oauth_client`
    /// access JWTs.
    fn oauth_issuer(&self) -> &str {
        &self.config.oauth21.effective_issuer
    }

    fn require_oauth21_enabled(&self) -> Result<()> {
        if self.config.oauth21.enabled {
            Ok(())
        } else {
            Err(not_found("the OAuth 2.1 authorization server is disabled"))
        }
    }

    /// The configured upstream provider and the static callback URL it
    /// redirects to. Both are guaranteed by config validation whenever
    /// `oauth21.enabled`; a role built without providers reports
    /// `ConfigError`.
    fn oauth_upstream(&self) -> Result<(&str, &dyn IdentityProvider, &str)> {
        let oauth21 = &self.config.oauth21;
        let name = oauth21
            .upstream_provider
            .as_deref()
            .ok_or_else(|| Error::ConfigError {
                detail: "oauth21.upstream_provider is not configured".to_string(),
            })?;
        let redirect_uri = oauth21
            .upstream_redirect_uri
            .as_ref()
            .map(|url| url.as_str())
            .ok_or_else(|| Error::ConfigError {
                detail: "oauth21.upstream_redirect_uri is not configured".to_string(),
            })?;
        let provider = self.providers.get(name).ok_or_else(|| Error::ConfigError {
            detail: format!("oauth21.upstream_provider {name:?} is not built on this role"),
        })?;
        Ok((name, provider.as_ref(), redirect_uri))
    }

    /// `<redirect_uri>?…&state=…&iss=…`: the RFC 9207 `iss` rides on every
    /// client redirect, success or error.
    fn client_redirect(
        &self,
        redirect_uri: &str,
        params: &[(&str, &str)],
        state: Option<&str>,
    ) -> String {
        let mut all: Vec<(&str, &str)> = params.to_vec();
        if let Some(state) = state {
            all.push(("state", state));
        }
        all.push(("iss", self.oauth_issuer()));
        append_query(redirect_uri, &all)
    }

    fn client_error_redirect(
        &self,
        redirect_uri: &str,
        error: &str,
        state: Option<&str>,
    ) -> String {
        self.client_redirect(redirect_uri, &[("error", error)], state)
    }

    /// Consume one unit of a rate-limit budget. A limiter infrastructure
    /// failure fails open (as on the exchange path); an unbuildable key is
    /// refused.
    async fn consume_oauth_limit(&self, key: Option<RateLimitKey>) -> Result<()> {
        let Some(key) = key else {
            return Err(invalid_request("invalid provider identifier"));
        };
        match self.rate_limiter.check_and_consume(&key).await {
            Ok(RateLimitDecision::Allow) => Ok(()),
            Ok(RateLimitDecision::Deny { retry_after_secs }) => {
                Err(Error::TooManyRequests { retry_after_secs })
            }
            Err(error) => {
                tracing::warn!(error = %error, "rate limiter unavailable; allowing oauth callback");
                Ok(())
            }
        }
    }

    // -----------------------------------------------------------------
    // 1. GET /authorize
    // -----------------------------------------------------------------

    /// Start an OAuth 2.1 authorization (`GET /authorize`).
    ///
    /// Phase 1 (client and redirect verification) fails with a direct error
    /// — `InvalidClient` or `InvalidRequest`, never a redirect — and phase 2
    /// (protocol parameters) with [`AuthorizeOutcome::Client`]; neither
    /// persists anything, and only a CIMD refusal (resolver
    /// `CimdRejected` or a CIMD `redirect_uri` mismatch) audits, as
    /// `CimdFetchRejected` before answering `InvalidClient`. A valid request
    /// persists one
    /// `PendingUpstream` transaction, emits `OauthAuthorizeStarted`, and
    /// answers [`AuthorizeOutcome::Upstream`].
    pub async fn oauth_authorize(&self, request: AuthorizeRequest) -> Result<AuthorizeOutcome> {
        self.require_oauth21_enabled()?;
        let params = AuthorizeParams::new(&request.params);

        // ---- Phase 1: never redirects ----
        let client_id = params
            .single("client_id")
            .map_err(|()| invalid_request("duplicate parameter: client_id"))?;
        let redirect_uri = params
            .single("redirect_uri")
            .map_err(|()| invalid_request("duplicate parameter: redirect_uri"))?;
        if client_id.is_some_and(|v| v.len() > MAX_AUTHORIZE_CLIENT_PARAM_LEN) {
            return Err(invalid_request("client_id is too long"));
        }
        if redirect_uri.is_some_and(|v| v.len() > MAX_AUTHORIZE_CLIENT_PARAM_LEN) {
            return Err(invalid_request("redirect_uri is too long"));
        }
        let Some(client_id) = client_id.filter(|v| !v.is_empty()) else {
            return Err(Error::InvalidClient {
                reason: "missing client_id".to_string(),
            });
        };
        let Some(redirect_uri) = redirect_uri.filter(|v| !v.is_empty()) else {
            return Err(invalid_request("missing required parameter: redirect_uri"));
        };
        let client = match self.client_resolver.resolve(client_id).await {
            Ok(Some(client)) => client,
            Ok(None) => {
                return Err(Error::InvalidClient {
                    reason: "unknown client_id".to_string(),
                })
            }
            Err(Error::CimdRejected { reason, detail }) => {
                return Err(self
                    .refuse_cimd_client(reason, detail, client_id, &request)
                    .await);
            }
            Err(error) => return Err(error),
        };
        if self.is_cimd_client_id(client_id) {
            // RFC 8252 §7.3 loopback-port flexibility, otherwise exact; a
            // mismatch is the one CIMD refusal (`invalid_client`), so a caller
            // cannot probe a third party's document for its redirect URIs.
            if !match_cimd_redirect_uri(&client.redirect_uris, redirect_uri) {
                return Err(self
                    .refuse_cimd_client(
                        CimdRejectionReason::RedirectUriMismatch,
                        "redirect_uri is not registered in the client metadata document"
                            .to_string(),
                        client_id,
                        &request,
                    )
                    .await);
            }
        } else if !client
            .redirect_uris
            .iter()
            .any(|registered| registered.as_bytes() == redirect_uri.as_bytes())
        {
            // Static client: exact, case-sensitive, byte-for-byte; no
            // normalization either side.
            return Err(invalid_request(
                "redirect_uri is not registered for this client",
            ));
        }

        // ---- Phase 2: redirect to the verified redirect_uri ----
        let reject = |error: &str, state: Option<&str>| {
            Ok(AuthorizeOutcome::Client {
                location: self.client_error_redirect(redirect_uri, error, state),
            })
        };

        let client_state = match params.single("state") {
            Err(()) => return reject(ERR_INVALID_REQUEST, None),
            Ok(Some(state))
                if state.len() > MAX_CLIENT_STATE_LEN
                    || state.bytes().any(|b| b.is_ascii_control()) =>
            {
                return reject(ERR_INVALID_REQUEST, None);
            }
            Ok(state) => state,
        };

        match params.single("response_type") {
            Err(()) | Ok(None) => return reject(ERR_INVALID_REQUEST, client_state),
            Ok(Some("code")) => {}
            Ok(Some(_)) => return reject(ERR_UNSUPPORTED_RESPONSE_TYPE, client_state),
        }
        if params.single("code_challenge_method") != Ok(Some("S256")) {
            return reject(ERR_INVALID_REQUEST, client_state);
        }
        let code_challenge = match params.single("code_challenge") {
            Ok(Some(challenge)) if is_valid_s256_code_challenge(challenge) => challenge,
            _ => return reject(ERR_INVALID_REQUEST, client_state),
        };
        let resource: &ResourceProfileConfig = match params.single("resource") {
            Ok(Some(resource)) => match self.config.oauth21.find_resource_by_uri(resource) {
                Some((_, profile)) => profile,
                None => return reject(ERR_INVALID_TARGET, client_state),
            },
            _ => return reject(ERR_INVALID_TARGET, client_state),
        };
        let requested_scopes = match params.single("scope") {
            Err(()) => return reject(ERR_INVALID_REQUEST, client_state),
            Ok(None) => Vec::new(),
            Ok(Some(scope)) => match parse_scope_list(scope) {
                Ok(scopes) if scopes.iter().all(|s| resource.scopes.contains(s)) => scopes,
                _ => return reject(ERR_INVALID_SCOPE, client_state),
            },
        };
        debug_assert!(params.count("resource") == 1 && params.count("code_challenge") == 1);

        let (provider_name, provider, upstream_redirect_uri) = match self.oauth_upstream() {
            Ok(upstream) => upstream,
            Err(error) => {
                tracing::error!(error = %error, "oauth authorize: upstream provider unavailable");
                return reject(ERR_SERVER_ERROR, client_state);
            }
        };

        // ---- Phase 3: persist ----
        let now = Timestamp::now();
        let tx_id = new_tx_id();
        let state_secret = mint_secret();
        let upstream_nonce = mint_secret();
        let upstream_state = Secret::new(format!("{tx_id}.{}", state_secret.expose()));
        let tx = AuthTransaction {
            tx_id: tx_id.clone(),
            state: AuthTransactionState::PendingUpstream,
            upstream_provider: provider_name.to_string(),
            upstream_state_hash: oauth21_digest(upstream_state.expose()),
            upstream_nonce_hash: oauth21_digest(upstream_nonce.expose()),
            client_id: client.client_id.clone(),
            client_name: client.client_name.clone(),
            client_uri: client.client_uri.clone(),
            logo_uri: client.logo_uri.clone(),
            redirect_uri: redirect_uri.to_string(),
            code_challenge: code_challenge.to_string(),
            resource: resource.uri.as_str().to_string(),
            requested_scopes,
            client_state: client_state.map(str::to_string),
            user_id: None,
            email: None,
            display_name: None,
            nonce_hash: None,
            created_at: now,
            expires_at: deadline_after(now, self.config.oauth21.tx_ttl),
        };
        self.session_repo.put_auth_transaction(&tx).await?;

        // ---- Phase 4: audit and redirect upstream ----
        let location = match provider.authorization_url(
            upstream_redirect_uri,
            upstream_state.expose(),
            upstream_nonce.expose(),
        ) {
            Ok(location) => Secret::new(location),
            Err(error) => {
                tracing::error!(error = %error, tx_id = %tx_id, "oauth authorize: upstream authorization_url failed");
                self.discard_auth_transaction(&tx_id).await;
                return reject(ERR_SERVER_ERROR, client_state);
            }
        };
        let emitted = self
            .emit_security_event_with_detail(
                SecurityEvent::OauthAuthorizeStarted,
                AuditOutcome::Success,
                None,
                Some(provider_name.to_string()),
                request.client_addr.clone(),
                request.user_agent.clone(),
                oauth_detail(&tx.client_id, &tx.resource, &tx.requested_scopes),
            )
            .await;
        if let Err(error) = emitted {
            self.discard_auth_transaction(&tx_id).await;
            return Err(error);
        }
        Ok(AuthorizeOutcome::Upstream { location })
    }

    /// Whether `client_id` was resolved through CIMD (`03-service-flows.md`
    /// → CIMD client resolution, step 2): CIMD enabled, not the `client_id`
    /// of a configured `[oauth21.clients.*]` entry, and URL-shaped.
    /// `ResolvedClient` carries no provenance, so this mirrors the
    /// `CompositeClientResolver` dispatch predicate.
    fn is_cimd_client_id(&self, client_id: &str) -> bool {
        let oauth21 = &self.config.oauth21;
        oauth21.cimd.enabled
            && client_id.contains("://")
            && !oauth21
                .clients
                .values()
                .any(|client| client.client_id == client_id)
    }

    /// Audit a CIMD refusal and answer the fixed direct `invalid_client`.
    ///
    /// Emits the mandatory `CimdFetchRejected` event (`detail.reason`,
    /// bounded `detail.client_id`). An enforce-mode audit-sink failure is
    /// recorded through the durability contract (fallback log + metric) and
    /// discarded here: it must neither replace the terminal `invalid_client`
    /// nor admit the refused client.
    async fn refuse_cimd_client(
        &self,
        reason: CimdRejectionReason,
        detail: String,
        client_id: &str,
        request: &AuthorizeRequest,
    ) -> Error {
        let emitted = self
            .emit_security_event_with_detail(
                SecurityEvent::CimdFetchRejected { reason },
                AuditOutcome::Failure(AuditFailure::CimdFetchRejected),
                None,
                None,
                request.client_addr.clone(),
                request.user_agent.clone(),
                cimd_audit_detail(reason, client_id),
            )
            .await;
        if let Err(error) = emitted {
            tracing::error!(
                error = %error,
                cimd_reason = reason.as_str(),
                "oauth authorize: CIMD refusal audit failed; still refusing with invalid_client"
            );
        }
        Error::InvalidClient { reason: detail }
    }

    /// Best-effort delete of an aborted transaction: a failure is logged and
    /// the row lapses at `expires_at` (every store read honours it).
    async fn discard_auth_transaction(&self, tx_id: &str) {
        if let Err(error) = self.session_repo.delete_auth_transaction(tx_id).await {
            tracing::warn!(error = %error, tx_id = %tx_id, "failed to delete aborted oauth transaction; it will expire");
        }
    }

    // -----------------------------------------------------------------
    // 2. GET /callback
    // -----------------------------------------------------------------

    /// Handle the upstream provider's callback (`GET /callback`).
    ///
    /// A missing, duplicated, oversized, malformed, unknown, expired,
    /// already-claimed, or secret-mismatched `state` is a direct
    /// `InvalidRequest` (a mismatch leaves the transaction claimable by the
    /// genuine callback). Once claimed, every failure consumes the
    /// transaction, audits on the mandatory channel, and redirects to the
    /// client; success binds the browser with the consent cookie.
    pub async fn oauth_callback(&self, request: CallbackRequest) -> Result<CallbackOutcome> {
        self.require_oauth21_enabled()?;

        // ---- 1. Parse and claim ----
        let states = callback_values(&request.params, "state");
        let [state] = states.as_slice() else {
            return Err(invalid_request("missing or duplicated state"));
        };
        if state.len() > MAX_UPSTREAM_STATE_LEN {
            return Err(invalid_request("malformed state"));
        }
        let Some((tx_id, _)) = state.split_once('.') else {
            return Err(invalid_request("malformed state"));
        };
        if !is_valid_tx_id(tx_id) {
            return Err(invalid_request("malformed state"));
        }
        let now = Timestamp::now();
        let upstream_state_hash = oauth21_digest(state);
        let tx = self
            .session_repo
            .claim_auth_transaction_for_callback(tx_id, &upstream_state_hash, now)
            .await?
            .ok_or_else(|| invalid_request("unknown or expired state"))?;
        debug_assert_eq!(tx.state, AuthTransactionState::Exchanging);

        // ---- 2. Upstream error ----
        let errors = callback_values(&request.params, "error");
        if !errors.is_empty() {
            let error = if errors.as_slice() == [ERR_ACCESS_DENIED] {
                ERR_ACCESS_DENIED
            } else {
                ERR_SERVER_ERROR
            };
            return self
                .callback_failure(
                    &tx,
                    &request,
                    SecurityEvent::ProviderRejected,
                    AuditFailure::ProviderRejected,
                    None,
                    HashMap::new(),
                    error,
                )
                .await;
        }

        // ---- 3. Redeem the upstream code and verify identity ----
        let codes = callback_values(&request.params, "code");
        let [code] = codes.as_slice() else {
            return self
                .callback_failure(
                    &tx,
                    &request,
                    SecurityEvent::AuthenticationFailed,
                    AuditFailure::AuthenticationFailed,
                    None,
                    HashMap::new(),
                    ERR_SERVER_ERROR,
                )
                .await;
        };
        let (provider_name, provider, upstream_redirect_uri) = match self.oauth_upstream() {
            Ok(upstream) if upstream.0 == tx.upstream_provider => upstream,
            _ => {
                return self
                    .callback_failure(
                        &tx,
                        &request,
                        SecurityEvent::ProviderRejected,
                        AuditFailure::ProviderRejected,
                        None,
                        HashMap::new(),
                        ERR_SERVER_ERROR,
                    )
                    .await;
            }
        };
        let verified = async {
            self.consume_oauth_limit(RateLimitKey::provider(provider_name.to_string()))
                .await?;
            let tokens = provider.exchange_code(code, upstream_redirect_uri).await?;
            let claims = provider.validate_id_token(&tokens.id_token).await?;
            if claims.subject.is_empty() {
                return Err(Error::InvalidGrant {
                    reason: "upstream assertion has no subject".to_string(),
                });
            }
            self.consume_oauth_limit(RateLimitKey::subject(Some(provider_name), &claims.subject))
                .await?;
            Ok((tokens, claims))
        }
        .await;
        let (tokens, claims) = match verified {
            Ok(verified) => verified,
            Err(error) => {
                let (event, outcome, _) = exchange_terminal_event(&error);
                let failure = match outcome {
                    AuditOutcome::Failure(failure) => failure,
                    AuditOutcome::Success => AuditFailure::AuthenticationFailed,
                };
                let redirect_error = if matches!(error, Error::TooManyRequests { .. }) {
                    ERR_TEMPORARILY_UNAVAILABLE
                } else {
                    ERR_SERVER_ERROR
                };
                tracing::warn!(error = %error, tx_id = %tx.tx_id, "oauth callback: upstream verification failed");
                return self
                    .callback_failure(
                        &tx,
                        &request,
                        event,
                        failure,
                        None,
                        HashMap::new(),
                        redirect_error,
                    )
                    .await;
            }
        };

        // ---- 4. Bind the assertion and verify the upstream nonce ----
        let binding = crate::service::assertion::bind(
            self.session_repo.as_ref(),
            &claims,
            &AssertionContext {
                provider_id: provider.provider_id(),
                client_id: provider.client_id(),
                access_token: tokens.access_token.as_deref(),
                compact_jwt: &tokens.id_token,
                require_nonce: false,
                max_assertion_secs: self.config.grants.max_assertion_lifetime.as_secs(),
            },
        )
        .await;
        let rejection = match binding {
            Ok(()) => {
                let presented = claims
                    .raw_claims
                    .get("nonce")
                    .and_then(Value::as_str)
                    .map(oauth21_digest);
                // `Secret<String>` equality is constant-time (`subtle`).
                match presented {
                    Some(digest) if digest == tx.upstream_nonce_hash => None,
                    _ => Some(AssertionRejection {
                        check: crate::service::assertion::CHECK_NONCE,
                        reason: "upstream nonce did not match the transaction".to_string(),
                    }),
                }
            }
            Err(AssertionBindError::Rejected(rejection)) => Some(rejection),
            Err(AssertionBindError::Store(error)) => {
                self.discard_auth_transaction(&tx.tx_id).await;
                return Err(error);
            }
        };
        if let Some(rejection) = rejection {
            let detail = HashMap::from([
                ("check".to_string(), Value::from(rejection.check)),
                ("reason".to_string(), Value::from(rejection.reason)),
            ]);
            return self
                .callback_failure(
                    &tx,
                    &request,
                    SecurityEvent::AuthenticationFailed,
                    AuditFailure::AuthenticationFailed,
                    None,
                    detail,
                    ERR_SERVER_ERROR,
                )
                .await;
        }

        // ---- 5. Registration policy and user lifecycle ----
        let user = match self
            .resolve_user_for_claims(
                &claims,
                provider_name,
                &request.client_addr,
                request.user_agent.clone(),
            )
            .await
        {
            Ok(user) => user,
            Err(ExchangeFlowError::Other(Error::UserSuspended { user_id })) => {
                return self
                    .callback_failure(
                        &tx,
                        &request,
                        SecurityEvent::PrincipalSuspended,
                        AuditFailure::PrincipalSuspended,
                        Some(user_id),
                        HashMap::new(),
                        ERR_ACCESS_DENIED,
                    )
                    .await;
            }
            Err(ExchangeFlowError::Other(Error::AccessDenied { .. })) => {
                return self
                    .callback_failure(
                        &tx,
                        &request,
                        SecurityEvent::RegistrationDenied,
                        AuditFailure::RegistrationDenied,
                        None,
                        HashMap::new(),
                        ERR_ACCESS_DENIED,
                    )
                    .await;
            }
            Err(ExchangeFlowError::Attributed { actor, .. }) => {
                return self
                    .callback_failure(
                        &tx,
                        &request,
                        SecurityEvent::RegistrationDenied,
                        AuditFailure::RegistrationDenied,
                        Some(actor),
                        HashMap::new(),
                        ERR_ACCESS_DENIED,
                    )
                    .await;
            }
            Err(ExchangeFlowError::Binding(_)) => {
                unreachable!("user resolution runs no binding control")
            }
            Err(ExchangeFlowError::Other(error)) => {
                self.discard_auth_transaction(&tx.tx_id).await;
                return Err(error);
            }
        };

        // ---- 6. Bind the browser consent cookie and transition ----
        let tx_nonce = mint_secret();
        let nonce_hash = oauth21_digest(tx_nonce.expose());
        let now = Timestamp::now();
        let transitioned = self
            .session_repo
            .set_auth_transaction_awaiting_consent(
                &tx.tx_id,
                &user.id,
                user.email.as_deref(),
                user.display_name.as_deref(),
                &nonce_hash,
                deadline_after(now, self.config.oauth21.tx_ttl),
                now,
            )
            .await?;
        if !transitioned {
            self.discard_auth_transaction(&tx.tx_id).await;
            return Ok(CallbackOutcome::Client {
                location: self.client_error_redirect(
                    &tx.redirect_uri,
                    ERR_SERVER_ERROR,
                    tx.client_state.as_deref(),
                ),
            });
        }

        let oauth21 = &self.config.oauth21;
        let consent_url = oauth21
            .consent_url
            .as_ref()
            .map(|url| url.as_str())
            .ok_or_else(|| Error::ConfigError {
                detail: "oauth21.consent_url is not configured".to_string(),
            })?;
        Ok(CallbackOutcome::Consent(ConsentRedirect {
            location: append_query(consent_url, &[("tx", &tx.tx_id)]),
            tx_id: tx.tx_id,
            tx_nonce,
            cookie_name: oauth21.consent_cookie_name.as_str().to_string(),
            cookie_path: oauth21.effective_consent_cookie_path().to_string(),
            max_age_secs: oauth21.tx_ttl.as_secs(),
        }))
    }

    /// A post-claim callback failure: delete the transaction first (so an
    /// enforce-mode audit failure cannot leave it claimable), emit the
    /// mandatory event, then redirect to the client with `error`, the
    /// client's `state`, and `iss`. Never sets a cookie.
    #[allow(clippy::too_many_arguments)]
    async fn callback_failure(
        &self,
        tx: &AuthTransaction,
        request: &CallbackRequest,
        event: SecurityEvent,
        failure: AuditFailure,
        actor: Option<String>,
        detail: HashMap<String, Value>,
        redirect_error: &str,
    ) -> Result<CallbackOutcome> {
        self.discard_auth_transaction(&tx.tx_id).await;
        self.emit_security_event_with_detail(
            event,
            AuditOutcome::Failure(failure),
            actor,
            Some(tx.upstream_provider.clone()),
            request.client_addr.clone(),
            request.user_agent.clone(),
            detail,
        )
        .await?;
        Ok(CallbackOutcome::Client {
            location: self.client_error_redirect(
                &tx.redirect_uri,
                redirect_error,
                tx.client_state.as_deref(),
            ),
        })
    }

    // -----------------------------------------------------------------
    // 3. Internal consent seam
    // -----------------------------------------------------------------

    /// `GET /internal/oauth/transactions/{txId}`: the `AwaitingConsent`
    /// transaction as the consent UI sees it. Absent, expired, malformed, or
    /// in any other state → `NotFound`. Read-only; not audited.
    pub async fn oauth_get_transaction(
        &self,
        tx_id: &str,
    ) -> Result<OAuthTransactionDetailsResponse> {
        self.require_oauth21_enabled()?;
        let missing = || not_found("oauth transaction not found");
        if !is_valid_tx_id(tx_id) {
            return Err(missing());
        }
        let tx = self
            .session_repo
            .get_auth_transaction(tx_id, Timestamp::now())
            .await?
            .ok_or_else(missing)?;
        OAuthTransactionDetailsResponse::from_awaiting_consent(&tx).ok_or_else(missing)
    }

    /// `POST /internal/oauth/transactions/{txId}/approve`: atomically consume
    /// the transaction and store a single-use authorization code bound to a
    /// pre-allocated session family.
    ///
    /// `NotFound` when the transaction is absent, expired, or not awaiting
    /// consent; `AccessDenied` (transaction preserved) on a nonce mismatch;
    /// `InvalidTarget` when its resource profile has been removed (the
    /// transaction is left to expire); `InvalidRequest` for an unknown,
    /// malformed, or excess approved scope. `UserSuspended` when the user is
    /// suspended and `NotFound` when they are deleted; the transaction is
    /// consumed, and no code is returned. Under `audit.durability =
    /// "enforce"` a failed `OauthConsentApproved` emission returns the error
    /// and drops the raw code, so the stored code can never be redeemed.
    pub async fn oauth_approve_transaction(
        &self,
        operator: &OperatorPrincipal,
        tx_id: &str,
        request: &OAuthApproveRequest,
    ) -> Result<OAuthApproveResponse> {
        self.require_oauth21_enabled()?;
        let missing = || not_found("oauth transaction not found");
        if !is_valid_tx_id(tx_id) {
            return Err(missing());
        }
        let now = Timestamp::now();
        let tx = self
            .session_repo
            .get_auth_transaction(tx_id, now)
            .await?
            .ok_or_else(missing)?;
        let user_id = tx.user_id.clone().ok_or_else(missing)?;

        let (_, resource) = self
            .config
            .oauth21
            .find_resource_by_uri(&tx.resource)
            .ok_or_else(|| Error::InvalidTarget {
                reason: "the transaction's resource profile is no longer configured".to_string(),
            })?;
        let approved_scopes = normalize_scope_tokens(&request.approved_scopes)
            .map_err(|error| invalid_request(error.as_str()))?;
        if !approved_scopes.iter().all(|s| resource.scopes.contains(s)) {
            return Err(invalid_request(
                "approved_scopes must be a subset of the resource's scopes",
            ));
        }

        let nonce_hash = oauth21_digest(request.nonce.expose());
        let family_id = new_family_id();
        assert!(is_valid_family_id(&family_id));
        let session_id = session_id_for_family(&family_id);
        let code = mint_secret();
        let expires_at = deadline_after(now, self.config.oauth21.auth_code_ttl);
        let auth_code = AuthorizationCode {
            code_hash: oauth21_digest(code.expose()),
            family_id,
            user_id,
            client_id: tx.client_id.clone(),
            client_name: tx.client_name.clone(),
            redirect_uri: tx.redirect_uri.clone(),
            resource: tx.resource.clone(),
            scopes: approved_scopes,
            code_challenge: tx.code_challenge.clone(),
            provider: tx.upstream_provider.clone(),
            created_at: now,
            expires_at,
            consumed_at: None,
            retain_until: expires_at,
        };

        let tx = match self
            .session_repo
            .approve_auth_transaction(tx_id, &nonce_hash, &auth_code, now)
            .await?
        {
            AuthTxDecisionResult::Applied(applied) => applied,
            AuthTxDecisionResult::NonceMismatch => {
                return Err(Error::AccessDenied {
                    reason: "consent nonce mismatch".to_string(),
                })
            }
            AuthTxDecisionResult::NotFoundOrExpired => return Err(missing()),
        };
        debug_assert_eq!(tx.user_id.as_deref(), Some(auth_code.user_id.as_str()));

        // A suspension cancels the codes it finds, and this one may have been
        // stored after it looked. So look at the user after storing the code:
        // either the suspension finds the code, or this finds the suspension.
        // `code` is then dropped unreturned, and nobody can redeem it.
        let user = self.load_live_user(&auth_code.user_id).await?;
        if user.status == UserStatus::Suspended {
            self.emit_security_event(
                SecurityEvent::PrincipalSuspended,
                AuditOutcome::Failure(AuditFailure::PrincipalSuspended),
                Some(user.id.clone()),
                Some(auth_code.provider.clone()),
                ClientAddr::Unknown,
                None,
            )
            .await?;
            return Err(Error::UserSuspended { user_id: user.id });
        }

        let mut detail = oauth_detail(&auth_code.client_id, &auth_code.resource, &auth_code.scopes);
        detail.insert(
            DETAIL_SESSION_ID.to_string(),
            Value::from(session_id.as_str()),
        );
        let mut event = attributed(
            SecurityEvent::AdminMutation {
                kind: AdminMutationKind::OauthConsentApproved,
            }
            .into_audit_event(
                AuditOutcome::Success,
                Some(auth_code.user_id.clone()),
                Some(auth_code.provider.clone()),
                ClientAddr::Unknown,
                None,
            ),
            operator,
        );
        event.detail = detail;
        // On an enforce-mode failure `code` is dropped here unreturned: the
        // stored digest has no surviving preimage and is reaped at
        // `retain_until`.
        self.emit_mandatory_audit_event(event).await?;

        let redirect_to = self.client_redirect(
            &tx.redirect_uri,
            &[("code", code.expose())],
            tx.client_state.as_deref(),
        );
        Ok(OAuthApproveResponse {
            session_id,
            redirect_to: Secret::new(redirect_to),
        })
    }

    /// `POST /internal/oauth/transactions/{txId}/deny`: atomically consume
    /// the transaction and return the client error redirect.
    ///
    /// `InvalidRequest` for a malformed `error_description`; `NotFound` when
    /// the transaction is absent, expired, or not awaiting consent;
    /// `AccessDenied` (transaction preserved) on a nonce mismatch.
    pub async fn oauth_deny_transaction(
        &self,
        operator: &OperatorPrincipal,
        tx_id: &str,
        request: &OAuthDenyRequest,
    ) -> Result<OAuthDenyResponse> {
        self.require_oauth21_enabled()?;
        if let Some(description) = &request.error_description {
            if !is_valid_error_description(description) {
                return Err(invalid_request("malformed error_description"));
            }
        }
        let missing = || not_found("oauth transaction not found");
        if !is_valid_tx_id(tx_id) {
            return Err(missing());
        }
        let nonce_hash = oauth21_digest(request.nonce.expose());
        let tx = match self
            .session_repo
            .deny_auth_transaction(tx_id, &nonce_hash, Timestamp::now())
            .await?
        {
            AuthTxDecisionResult::Applied(applied) => applied,
            AuthTxDecisionResult::NonceMismatch => {
                return Err(Error::AccessDenied {
                    reason: "consent nonce mismatch".to_string(),
                })
            }
            AuthTxDecisionResult::NotFoundOrExpired => return Err(missing()),
        };

        let error = request.error.as_str();
        let mut detail = oauth_detail(&tx.client_id, &tx.resource, &tx.requested_scopes);
        detail.insert(DETAIL_ERROR.to_string(), Value::from(error));
        let mut event = attributed(
            SecurityEvent::AdminMutation {
                kind: AdminMutationKind::OauthConsentDenied,
            }
            .into_audit_event(
                AuditOutcome::Success,
                tx.user_id.clone(),
                Some(tx.upstream_provider.clone()),
                ClientAddr::Unknown,
                None,
            ),
            operator,
        );
        event.detail = detail;
        self.emit_mandatory_audit_event(event).await?;

        let mut params: Vec<(&str, &str)> = vec![("error", error)];
        if let Some(description) = &request.error_description {
            params.push(("error_description", description));
        }
        Ok(OAuthDenyResponse {
            redirect_to: self.client_redirect(
                &tx.redirect_uri,
                &params,
                tx.client_state.as_deref(),
            ),
        })
    }

    // -----------------------------------------------------------------
    // 4. POST /token, grant_type=authorization_code (OAuth 2.1)
    // -----------------------------------------------------------------

    /// Redeem an OAuth 2.1 authorization code for an `oauth_client` session.
    ///
    /// The code is consumed *before* any PKCE, client, redirect, or resource
    /// check, so it is single-use under concurrency and a verifier cannot be
    /// guessed online against one code. A replayed code revokes the family
    /// it issued and emits `OauthCodeReplayDetected`. Every refusal of a
    /// presented code is the same `InvalidGrant`.
    ///
    /// A replay, or a revocation by an operator
    /// ([`Self::cancel_authorization_codes`]), holds even when it races the
    /// redemption between its consume and its session store. Both sides write
    /// the family's single-use redemption marker
    /// ([`code_redemption_marker_key`]) and then act: the other side marks,
    /// then revokes the family; the redemption stores the session, then tries
    /// to claim the marker and revokes its own session if the claim fails.
    /// Whichever order the two interleave in, either the other side's
    /// revocation runs after the store (and removes the session) or its mark
    /// precedes the redemption's claim (and the redemption removes it).
    ///
    /// From the claim on, the session can be revoked or narrowed like any
    /// other. The redemption reads it back after signing, so that what it
    /// returns is never from before a revocation or narrowing that has
    /// already returned.
    pub async fn oauth_exchange_code(
        &self,
        request: OAuthCodeExchangeRequest,
    ) -> Result<TokenResponse> {
        self.require_oauth21_enabled()?;

        // ---- 1. Resource and verifier syntax ----
        let (_, resource) = self
            .config
            .oauth21
            .find_resource_by_uri(&request.resource)
            .ok_or_else(|| Error::InvalidTarget {
                reason: "unknown resource".to_string(),
            })?;
        if !is_valid_code_verifier(request.code_verifier.expose()) {
            return Err(Error::InvalidGrant {
                reason: "malformed code_verifier".to_string(),
            });
        }

        // ---- 2. Consume ----
        let now = Timestamp::now();
        let code_hash = oauth21_digest(request.code.expose());
        let refresh_ttl = resource.effective_refresh_token_ttl(&self.config.token);
        let family_expires_at = deadline_after(now, refresh_ttl);
        // Never earlier than any live code's `expires_at` (port precondition).
        let retain_until = RetiredRefreshToken::retention_deadline(
            now,
            self.config.token.refresh_reuse_retention_secs(),
            family_expires_at,
        )
        .max(deadline_after(now, self.config.oauth21.auth_code_ttl));
        let auth_code = match self
            .session_repo
            .consume_authorization_code(&code_hash, now, retain_until)
            .await?
        {
            AuthCodeConsumeResult::Consumed(code) => code,
            AuthCodeConsumeResult::NotFoundOrExpired => {
                return self.refuse_code(None, None, &request).await;
            }
            AuthCodeConsumeResult::AlreadyConsumed {
                family_id,
                user_id,
                client_id,
                resource,
                scopes,
            } => {
                // Mark the family *before* revoking it: the first redemption
                // may have consumed the code but not yet stored its session,
                // in which case this revocation finds nothing. That
                // redemption re-checks the marker after its store, so one of
                // the two always removes the session (see the method docs).
                // The result is irrelevant: `false` means an earlier replay
                // already marked the family.
                self.session_repo
                    .put_single_use(
                        &code_redemption_marker_key(&family_id),
                        saturating_add(now, CODE_REDEMPTION_MARKER_LIFETIME),
                    )
                    .await?;
                // Revoke before auditing so an enforce-mode audit failure
                // cannot leave the replayed family alive.
                let sessions_revoked = self
                    .session_repo
                    .revoke_family(&user_id, &family_id)
                    .await?;
                let mut detail = oauth_detail(&client_id, &resource, &scopes);
                detail.insert(
                    DETAIL_SESSION_ID.to_string(),
                    Value::from(session_id_for_family(&family_id)),
                );
                detail.insert(
                    DETAIL_SESSIONS_REVOKED.to_string(),
                    Value::from(sessions_revoked),
                );
                self.emit_security_event_with_detail(
                    SecurityEvent::OauthCodeReplayDetected,
                    AuditOutcome::Failure(AuditFailure::OauthCodeReplayDetected),
                    Some(user_id),
                    None,
                    request.client_addr.clone(),
                    request.user_agent.clone(),
                    detail,
                )
                .await?;
                return Err(Error::InvalidGrant {
                    reason: INVALID_CODE_REASON.to_string(),
                });
            }
        };

        // ---- 3. Bound parameters and PKCE ----
        let challenge = Secret::new(
            URL_SAFE_NO_PAD.encode(Sha256::digest(request.code_verifier.expose().as_bytes())),
        );
        let pkce_ok = challenge == Secret::new(auth_code.code_challenge.clone());
        if !(pkce_ok
            && auth_code.client_id == request.client_id
            && auth_code.redirect_uri == request.redirect_uri
            && auth_code.resource == request.resource)
        {
            self.end_redemption(&auth_code, now).await?;
            return self
                .refuse_code(
                    Some(auth_code.user_id.clone()),
                    Some(auth_code.provider.clone()),
                    &request,
                )
                .await;
        }

        // ---- 4. User ----
        let user = match self.user_repo.get_user_by_id(&auth_code.user_id).await? {
            Some(user) if user.status != UserStatus::Deleted => user,
            _ => {
                self.end_redemption(&auth_code, now).await?;
                return self
                    .refuse_code(
                        Some(auth_code.user_id.clone()),
                        Some(auth_code.provider.clone()),
                        &request,
                    )
                    .await;
            }
        };
        if user.status == UserStatus::Suspended {
            self.end_redemption(&auth_code, now).await?;
            self.emit_security_event(
                SecurityEvent::PrincipalSuspended,
                AuditOutcome::Failure(AuditFailure::PrincipalSuspended),
                Some(user.id.clone()),
                Some(auth_code.provider.clone()),
                request.client_addr.clone(),
                request.user_agent.clone(),
            )
            .await?;
            return Err(Error::UserSuspended { user_id: user.id });
        }

        // ---- 5. Store the generation-0 oauth_client session ----
        let refresh_token = mint_secret();
        let mut session = Session {
            user_id: user.id.clone(),
            refresh_token_hash: Secret::new(hex::encode(Sha256::digest(
                refresh_token.expose().as_bytes(),
            ))),
            family_id: auth_code.family_id.clone(),
            generation: 0,
            provider: auth_code.provider.clone(),
            expires_at: family_expires_at,
            rotated_at: None,
            device_id: request.device_id.clone(),
            user_agent: request.user_agent.clone(),
            ip_address: request.client_addr.audit_address(),
            location: request
                .location
                .clone()
                .and_then(|l| SessionLocation::new(l.city, l.region, l.country)),
            session_kind: SessionKind::OauthClient,
            audience: auth_code.resource.clone(),
            client_id: Some(auth_code.client_id.clone()),
            client_name: Some(auth_code.client_name.clone()),
            scopes: auth_code.scopes.clone(),
            created_at: now,
        };
        self.session_repo.store_refresh_token(&session).await?;

        // A replay or revocation that arrived after this request consumed the
        // code but before the store above revoked a family that did not exist
        // yet. It left the marker first, so claiming the marker here fails
        // exactly when that happened: the session just stored must not
        // survive. (Winning the claim is harmless: a replay or revocation
        // from now on finds the session stored and revokes it itself.)
        //
        // A revocation stops looking at a consumed code after CODE_LOOKBACK,
        // so a redemption that was held up for long (a slow store, a suspended
        // process) may have been missed by one and must not go on either.
        let claimed = self
            .session_repo
            .put_single_use(
                &code_redemption_marker_key(&session.family_id),
                saturating_add(now, CODE_REDEMPTION_MARKER_LIFETIME),
            )
            .await;
        let undisturbed = match claimed {
            Ok(undisturbed) => undisturbed,
            // Nobody holds the session's token yet, so the session is of no
            // use to anyone. Remove it rather than leave it stored and counted.
            Err(error) => {
                self.session_repo
                    .revoke_family(&session.user_id, &session.family_id)
                    .await?;
                return Err(error);
            }
        };
        let in_time = Timestamp::now() <= saturating_add(now, CODE_REDEMPTION_LIMIT);
        if !(undisturbed && in_time) {
            self.session_repo
                .revoke_family(&session.user_id, &session.family_id)
                .await?;
            return self
                .refuse_code(
                    Some(auth_code.user_id.clone()),
                    Some(auth_code.provider.clone()),
                    &request,
                )
                .await;
        }

        // ---- 6. Sign ----
        let (access_token, expires_in, effective_scopes) = loop {
            let effective_scopes: Vec<String> = session
                .scopes
                .iter()
                .filter(|scope| resource.scopes.contains(scope))
                .cloned()
                .collect();
            let (access_token, expires_in) = match self
                .build_access_token(&user, &session, &effective_scopes)
                .await
            {
                Ok(minted) => minted,
                Err(error) => {
                    self.session_repo
                        .revoke_family(&session.user_id, &session.family_id)
                        .await?;
                    return Err(error);
                }
            };
            // The session may have been revoked or narrowed since it was
            // stored. Reading it back after signing means that a token which
            // is returned was signed before any such change.
            match self
                .session_repo
                .get_session_by_refresh_token(&session.refresh_token_hash)
                .await?
            {
                Some(stored) if stored.scopes == session.scopes => {
                    break (access_token, expires_in, effective_scopes)
                }
                // Narrowed: drop the token and sign again. Stored scopes only
                // ever shrink, so this ends.
                Some(stored) => session.scopes = stored.scopes,
                None => {
                    return self
                        .refuse_code(
                            Some(auth_code.user_id.clone()),
                            Some(auth_code.provider.clone()),
                            &request,
                        )
                        .await;
                }
            }
        };

        // ---- 7. Audit ----
        let mut detail = oauth_detail(&auth_code.client_id, &auth_code.resource, &session.scopes);
        detail.insert(
            DETAIL_SESSION_ID.to_string(),
            Value::from(session_id_for_family(&auth_code.family_id)),
        );
        let emitted = self
            .emit_security_event_with_detail(
                SecurityEvent::OauthCodeExchanged,
                AuditOutcome::Success,
                Some(user.id.clone()),
                Some(auth_code.provider.clone()),
                request.client_addr.clone(),
                request.user_agent.clone(),
                detail,
            )
            .await;
        if let Err(error) = emitted {
            self.session_repo
                .revoke_family(&session.user_id, &session.family_id)
                .await?;
            return Err(error);
        }

        // ---- 8. Respond ----
        Ok(TokenResponse {
            access_token,
            refresh_token: Some(refresh_token),
            token_type: "Bearer".to_string(),
            expires_in,
            scope: (!effective_scopes.is_empty()).then(|| effective_scopes.join(" ")),
        })
    }

    /// Record that the redemption of `code` ended without opening a session,
    /// so that a revocation or narrowing reports nothing left to act on.
    async fn end_redemption(&self, code: &AuthorizationCode, now: Timestamp) -> Result<()> {
        self.session_repo
            .put_single_use(
                &code_redemption_marker_key(&code.family_id),
                saturating_add(now, CODE_REDEMPTION_MARKER_LIFETIME),
            )
            .await?;
        Ok(())
    }

    /// The codes of `user_id` that may still open a session, whether or not
    /// they have been consumed: all of them, or only the one behind
    /// `session_id`. Empty when `oauth21` is disabled, because then no code
    /// can be redeemed and the store may have no place for them.
    async fn pending_authorization_codes(
        &self,
        user_id: &str,
        session_id: Option<&str>,
    ) -> Result<Vec<AuthorizationCode>> {
        if !self.config.oauth21.enabled {
            return Ok(Vec::new());
        }
        let since = saturating_add(Timestamp::now(), -CODE_LOOKBACK);
        let mut codes = self
            .session_repo
            .list_authorization_codes(user_id, since)
            .await?;
        codes.retain(|code| {
            session_id.is_none_or(|id| session_id_for_family(&code.family_id) == id)
        });
        Ok(codes)
    }

    /// Stop approved codes of `user_id` from opening a session: all of them,
    /// or only the one behind `session_id`. Returns how many sessions that
    /// prevented. A code approved after this call has returned is unaffected.
    ///
    /// Revoke the stored sessions **after** this call. A redemption that
    /// claimed its marker first is left to finish here, and has stored its
    /// session by then.
    pub(crate) async fn cancel_authorization_codes(
        &self,
        user_id: &str,
        session_id: Option<&str>,
    ) -> Result<u64> {
        let now = Timestamp::now();
        let mut cancelled = 0;
        let mut codes = self
            .pending_authorization_codes(user_id, session_id)
            .await?;

        let mut lost_race = false;
        for code in codes.iter().filter(|code| code.consumed_at.is_none()) {
            if self
                .session_repo
                .cancel_authorization_code(&code.code_hash)
                .await?
            {
                // An expired code is deleted too, because an instance whose
                // clock runs behind could still accept it, but it was not
                // about to open a session.
                cancelled += u64::from(code.expires_at > now);
            } else {
                lost_race = true;
            }
        }
        if lost_race {
            // Redeemed, or cancelled by another call, since it was listed.
            codes = self
                .pending_authorization_codes(user_id, session_id)
                .await?;
        }

        for code in codes.iter().filter(|code| code.consumed_at.is_some()) {
            let stopped = self
                .session_repo
                .put_single_use(
                    &code_redemption_marker_key(&code.family_id),
                    saturating_add(now, CODE_REDEMPTION_MARKER_LIFETIME),
                )
                .await?;
            if stopped {
                // The redemption will find the marker and remove the session
                // itself. Removing it here as well keeps it from being counted
                // again with the stored sessions.
                self.session_repo
                    .revoke_family(&code.user_id, &code.family_id)
                    .await?;
                cancelled += 1;
            }
        }
        Ok(cancelled)
    }

    /// What narrowing the scopes of `session_id` has to write to, or `None`
    /// when the id names neither a live session of `user_id` nor one that an
    /// approved code can still open.
    pub(crate) async fn find_scope_holder(
        &self,
        user_id: &str,
        session_id: &str,
    ) -> Result<Option<ScopeHolder>> {
        let mut being_redeemed = None;
        if let Some(code) = self
            .pending_authorization_codes(user_id, Some(session_id))
            .await?
            .pop()
        {
            if code.consumed_at.is_none() {
                if code.expires_at > Timestamp::now() {
                    return Ok(Some(ScopeHolder::Code(code)));
                }
            } else if !self
                .session_repo
                .single_use_exists(&code_redemption_marker_key(&code.family_id))
                .await?
            {
                being_redeemed = Some(code);
            }
        }
        // The marker is read before the session is looked up. Once it exists,
        // the redemption has stored its session, so not finding that session
        // means that it has ended.
        Ok(self
            .find_live_session(user_id, session_id)
            .await?
            .map(ScopeHolder::Session)
            .or(being_redeemed.map(ScopeHolder::Code)))
    }

    /// Audit `AuthenticationFailed` and refuse a presented code with the one
    /// indistinguishable `InvalidGrant`.
    async fn refuse_code(
        &self,
        actor: Option<String>,
        provider: Option<String>,
        request: &OAuthCodeExchangeRequest,
    ) -> Result<TokenResponse> {
        self.emit_security_event(
            SecurityEvent::AuthenticationFailed,
            AuditOutcome::Failure(AuditFailure::AuthenticationFailed),
            actor,
            provider,
            request.client_addr.clone(),
            request.user_agent.clone(),
        )
        .await?;
        Err(Error::InvalidGrant {
            reason: INVALID_CODE_REASON.to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn append_query_preserves_the_base_verbatim() {
        assert_eq!(
            append_query(
                "http://127.0.0.1:8765/callback",
                &[("code", "a b"), ("iss", "https://x")]
            ),
            "http://127.0.0.1:8765/callback?code=a+b&iss=https%3A%2F%2Fx"
        );
        assert_eq!(
            append_query("https://c.example/cb?x=1", &[("error", "access_denied")]),
            "https://c.example/cb?x=1&error=access_denied"
        );
        assert_eq!(
            append_query("com.example.app:/cb?", &[("code", "c")]),
            "com.example.app:/cb?code=c"
        );
    }

    #[test]
    fn parse_query_keeps_duplicates_in_order() {
        assert_eq!(
            parse_query(Some("a=1&b=%20x&a=2")),
            vec![
                ("a".to_string(), "1".to_string()),
                ("b".to_string(), " x".to_string()),
                ("a".to_string(), "2".to_string())
            ]
        );
        assert!(parse_query(None).is_empty());
    }

    #[test]
    fn code_verifier_and_description_domains() {
        assert!(is_valid_code_verifier(&"a".repeat(43)));
        assert!(is_valid_code_verifier(&"a-._~".repeat(26)[..128]));
        assert!(!is_valid_code_verifier(&"a".repeat(42)));
        assert!(!is_valid_code_verifier(&"a".repeat(129)));
        assert!(!is_valid_code_verifier(&format!("{}+", "a".repeat(43))));
        assert!(is_valid_error_description("user said no!"));
        assert!(!is_valid_error_description("quote\""));
        assert!(!is_valid_error_description("back\\slash"));
        assert!(!is_valid_error_description("line\nbreak"));
        assert!(!is_valid_error_description(&"a".repeat(257)));
    }
}
