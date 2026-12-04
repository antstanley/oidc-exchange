//! OAuth 2.1 Authorization Server domain: the client record a
//! [`crate::ports::ClientResolver`] returns, the in-flight browser
//! [`AuthTransaction`], the single-use [`AuthorizationCode`], the outcomes the
//! [`crate::ports::SessionRepository`] OAuth 2.1 methods report, and the
//! internal consent-seam / RFC 8414 wire bodies.
//!
//! See `01-domain-model.md` → Entities → AuthTransaction, AuthorizationCode,
//! and ResolvedClient, and → Lifecycles → OAuth 2.1 transaction and
//! authorization code.
//!
//! # Digests
//!
//! Every OAuth 2.1 digest (`upstream_state_hash`, `upstream_nonce_hash`,
//! `nonce_hash`, `code_hash`) is the lowercase hex SHA-256 of the ASCII bytes
//! of the value's *presented string form* — the full `<tx_id>.<state_secret>`
//! string, the base64url-no-pad nonce string, the base64url-no-pad code
//! string — never of decoded random bytes. [`oauth21_digest`] is the one
//! function that computes them. Digests are always carried as
//! [`Secret<String>`], so they cannot reach a formatter or span field.

use crate::time::Timestamp;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::domain::session::{ULID_CHAR_LEN, ULID_LOWERCASE_ALPHABET};
use crate::secret::Secret;

/// Prefix every OAuth 2.1 transaction identifier carries (`tx_` + lowercase
/// ULID). See [`is_valid_tx_id`].
pub const TX_ID_PREFIX: &str = "tx_";

/// Exact length of a PKCE `S256` `code_challenge`: the unpadded base64url
/// encoding of a 32-byte SHA-256 digest (RFC 7636 §4.2).
pub const S256_CODE_CHALLENGE_LEN: usize = 43;

/// Length of every OAuth 2.1 digest: lowercase hex SHA-256.
pub const OAUTH21_DIGEST_HEX_LEN: usize = 64;

/// Whether `id` is a well-formed transaction identifier: [`TX_ID_PREFIX`] +
/// exactly 26 lowercase Crockford-base32 characters (the ULID alphabet, as
/// for `fam_` ids). `GET /callback` validates the `tx_id` half of the
/// upstream `state` with this before any store read.
pub fn is_valid_tx_id(id: &str) -> bool {
    let Some(ulid_part) = id.strip_prefix(TX_ID_PREFIX) else {
        return false;
    };
    ulid_part.len() == ULID_CHAR_LEN
        && ulid_part
            .chars()
            .all(|c| ULID_LOWERCASE_ALPHABET.contains(c))
}

/// Mint a fresh transaction identifier: [`TX_ID_PREFIX`] + lowercase ULID.
pub fn new_tx_id() -> String {
    format!(
        "{}{}",
        TX_ID_PREFIX,
        ulid::Ulid::generate().to_string().to_lowercase()
    )
}

/// The OAuth 2.1 digest of a presented value: lowercase hex SHA-256 of
/// `value`'s ASCII bytes, wrapped as a [`Secret`]. Used for
/// `upstream_state_hash`, `upstream_nonce_hash`, `nonce_hash`, and
/// `code_hash` alike (see the module docs).
pub fn oauth21_digest(value: &str) -> Secret<String> {
    Secret::new(hex::encode(Sha256::digest(value.as_bytes())))
}

/// Whether `value` is shaped like a PKCE `S256` challenge: exactly
/// [`S256_CODE_CHALLENGE_LEN`] characters from `[A-Za-z0-9_-]`.
pub fn is_valid_s256_code_challenge(value: &str) -> bool {
    value.len() == S256_CODE_CHALLENGE_LEN
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

// ---------------------------------------------------------------------------
// Clients
// ---------------------------------------------------------------------------

/// OAuth 2.1 client authentication method at `POST /token`. Every client is a
/// public PKCE client, so the closed domain has one member.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenEndpointAuthMethod {
    /// `"none"`: no client secret or assertion; proven by the PKCE verifier.
    #[default]
    None,
}

impl TokenEndpointAuthMethod {
    /// The wire / config spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
        }
    }

    /// Parse the wire / config spelling; `None` for anything outside the
    /// closed domain.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "none" => Some(Self::None),
            _ => None,
        }
    }
}

/// Normalized OAuth 2.1 client metadata returned by
/// [`crate::ports::ClientResolver::resolve`]. Static `[oauth21.clients.*]`
/// entries produce it directly; dynamic resolvers produce the same shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolvedClient {
    pub client_id: String,
    pub client_name: String,
    #[serde(default)]
    pub client_uri: Option<String>,
    #[serde(default)]
    pub logo_uri: Option<String>,
    /// Registered redirect URIs, compared verbatim (exact, case-sensitive,
    /// byte-for-byte) at `GET /authorize`. Non-empty.
    pub redirect_uris: Vec<String>,
    pub token_endpoint_auth_method: TokenEndpointAuthMethod,
}

// ---------------------------------------------------------------------------
// Transactions
// ---------------------------------------------------------------------------

/// Where an [`AuthTransaction`] stands. Transitions are strongly consistent
/// compare-and-swaps conditioned on the expected state:
///
/// ```text
/// PendingUpstream ──claim (GET /callback)──► Exchanging ──upstream verified──► AwaitingConsent
/// ```
///
/// `AwaitingConsent` ends in `approve` (atomically replaced by an
/// [`AuthorizationCode`]) or `deny` (deleted). `Exchanging` ends in the
/// transition above or deletion on error. Every state is unreachable once
/// `expires_at` passes and is removed by the reaper.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthTransactionState {
    PendingUpstream,
    Exchanging,
    AwaitingConsent,
}

impl AuthTransactionState {
    /// The stored spelling (`pending_upstream` / `exchanging` /
    /// `awaiting_consent`), identical to the serde form.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PendingUpstream => "pending_upstream",
            Self::Exchanging => "exchanging",
            Self::AwaitingConsent => "awaiting_consent",
        }
    }

    /// Parse the stored spelling; `None` for anything else.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "pending_upstream" => Some(Self::PendingUpstream),
            "exchanging" => Some(Self::Exchanging),
            "awaiting_consent" => Some(Self::AwaitingConsent),
            _ => None,
        }
    }
}

impl std::fmt::Display for AuthTransactionState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One in-flight OAuth 2.1 browser authorization, from `GET /authorize`
/// through `GET /callback` to the host application's consent decision.
///
/// Snapshots the client's display metadata and the verified `redirect_uri`
/// at `/authorize`, so the admin plane serving
/// `/internal/oauth/transactions/*` needs no `ClientResolver`. Every digest
/// is a [`Secret`]; the hand-written `Debug` redacts them (and the PKCE
/// challenge and client `state`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthTransaction {
    /// `tx_` + lowercase ULID ([`new_tx_id`]).
    pub tx_id: String,
    pub state: AuthTransactionState,
    /// Name of the upstream `[providers.<name>]` (`oauth21.upstream_provider`).
    pub upstream_provider: String,
    /// SHA-256 hex of the full upstream `state` string `"<tx_id>.<secret>"`.
    pub upstream_state_hash: Secret<String>,
    /// SHA-256 hex of the base64url upstream OIDC `nonce` string.
    pub upstream_nonce_hash: Secret<String>,
    pub client_id: String,
    pub client_name: String,
    #[serde(default)]
    pub client_uri: Option<String>,
    #[serde(default)]
    pub logo_uri: Option<String>,
    /// The exact verified client `redirect_uri`.
    pub redirect_uri: String,
    /// PKCE `S256` challenge: [`S256_CODE_CHALLENGE_LEN`] base64url characters.
    pub code_challenge: String,
    /// Canonical RFC 8707 target URI (a configured `[oauth21.resources.*].uri`).
    pub resource: String,
    /// Deduplicated scopes the client requested (empty when `scope` was omitted).
    #[serde(default)]
    pub requested_scopes: Vec<String>,
    /// The client's `state`, echoed on every redirect back to it.
    #[serde(default)]
    pub client_state: Option<String>,
    /// Populated on `AwaitingConsent`.
    #[serde(default)]
    pub user_id: Option<String>,
    /// Populated on `AwaitingConsent`.
    #[serde(default)]
    pub email: Option<String>,
    /// Populated on `AwaitingConsent`.
    #[serde(default)]
    pub display_name: Option<String>,
    /// SHA-256 hex of the browser consent cookie value (`tx_nonce`);
    /// populated on `AwaitingConsent`.
    #[serde(default)]
    pub nonce_hash: Option<Secret<String>>,
    #[serde(with = "crate::time::serde_rfc3339")]
    pub created_at: Timestamp,
    /// Hard deadline for every state; reset to `now + tx_ttl` on entering
    /// `AwaitingConsent`.
    #[serde(with = "crate::time::serde_rfc3339")]
    pub expires_at: Timestamp,
}

impl std::fmt::Debug for AuthTransaction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthTransaction")
            .field("tx_id", &self.tx_id)
            .field("state", &self.state)
            .field("upstream_provider", &self.upstream_provider)
            .field("upstream_state_hash", &"<redacted>")
            .field("upstream_nonce_hash", &"<redacted>")
            .field("client_id", &self.client_id)
            .field("client_name", &self.client_name)
            .field("client_uri", &self.client_uri)
            .field("logo_uri", &self.logo_uri)
            .field("redirect_uri", &self.redirect_uri)
            .field("code_challenge", &"<redacted>")
            .field("resource", &self.resource)
            .field("requested_scopes", &self.requested_scopes)
            .field(
                "client_state",
                &self.client_state.as_ref().map(|_| "<redacted>"),
            )
            .field("user_id", &self.user_id)
            .field("email", &self.email)
            .field("display_name", &self.display_name)
            .field(
                "nonce_hash",
                &self.nonce_hash.as_ref().map(|_| "<redacted>"),
            )
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Authorization codes
// ---------------------------------------------------------------------------

/// One single-use OAuth 2.1 authorization code. The raw 256-bit code exists
/// only in memory while `/approve` builds `redirect_to`; storage holds only
/// `code_hash`. After first redemption the record is retained with
/// `consumed_at = Some(_)` until `retain_until` so a replay is detected and
/// the family named by `family_id` revoked.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationCode {
    /// SHA-256 hex of the base64url raw code string; the storage key.
    pub code_hash: Secret<String>,
    /// `fam_…` pre-allocated at `/approve`; the redeemed session's family.
    pub family_id: String,
    pub user_id: String,
    pub client_id: String,
    /// Snapshotted from the transaction for `Session.client_name`.
    pub client_name: String,
    pub redirect_uri: String,
    pub resource: String,
    /// Approved scopes, deduplicated and lexicographically sorted.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// PKCE `S256` challenge.
    pub code_challenge: String,
    /// Upstream provider name.
    pub provider: String,
    #[serde(with = "crate::time::serde_rfc3339")]
    pub created_at: Timestamp,
    /// Redemption deadline (`created_at + auth_code_ttl`).
    #[serde(with = "crate::time::serde_rfc3339")]
    pub expires_at: Timestamp,
    /// `None` until first redemption.
    #[serde(default)]
    #[serde(with = "crate::time::serde_rfc3339::option")]
    pub consumed_at: Option<Timestamp>,
    /// Storage / reap deadline; equals `expires_at` at approval and is
    /// extended on consumption for replay detection.
    #[serde(with = "crate::time::serde_rfc3339")]
    pub retain_until: Timestamp,
}

impl AuthorizationCode {
    /// Whether `SessionRepository::list_authorization_codes` returns this code
    /// for `since`: it can still be redeemed, or was consumed, after `since`.
    #[must_use]
    pub fn pending_since(&self, since: Timestamp) -> bool {
        self.consumed_at.unwrap_or(self.expires_at) > since
    }
}

impl std::fmt::Debug for AuthorizationCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthorizationCode")
            .field("code_hash", &"<redacted>")
            .field("family_id", &self.family_id)
            .field("user_id", &self.user_id)
            .field("client_id", &self.client_id)
            .field("client_name", &self.client_name)
            .field("redirect_uri", &self.redirect_uri)
            .field("resource", &self.resource)
            .field("scopes", &self.scopes)
            .field("code_challenge", &"<redacted>")
            .field("provider", &self.provider)
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .field("consumed_at", &self.consumed_at)
            .field("retain_until", &self.retain_until)
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Port outcomes
// ---------------------------------------------------------------------------

/// Outcome of `SessionRepository::{approve,deny}_auth_transaction`.
// The spec's port shape carries the transaction by value; the value is moved
// once per consent decision, so boxing would buy nothing measurable.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthTxDecisionResult {
    /// The transaction was in `AwaitingConsent`, unexpired, and its
    /// `nonce_hash` matched: it is now consumed (deleted; on approve the code
    /// was inserted in the same atomic unit). Carries the transaction as it
    /// stood immediately before consumption.
    Applied(AuthTransaction),
    /// The transaction exists in `AwaitingConsent` and is unexpired, but the
    /// presented `nonce_hash` disagrees. Nothing was mutated or written.
    NonceMismatch,
    /// Absent, expired (`expires_at <= now`), or not in `AwaitingConsent`.
    /// Nothing was mutated or written.
    NotFoundOrExpired,
}

/// Outcome of `SessionRepository::consume_authorization_code`.
// As above: the spec's port shape carries the code by value.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthCodeConsumeResult {
    /// First redemption: `consumed_at` moved `None → Some(now)` and
    /// `retain_until` was extended. Carries the code as it now stands.
    Consumed(AuthorizationCode),
    /// The code was already consumed and `retain_until > now`: a replay.
    /// Carries what replay handling needs, never the digest.
    AlreadyConsumed {
        family_id: String,
        user_id: String,
        client_id: String,
        resource: String,
        scopes: Vec<String>,
    },
    /// Unknown, unconsumed past `expires_at`, or consumed past
    /// `retain_until`. Nothing was mutated.
    NotFoundOrExpired,
}

// ---------------------------------------------------------------------------
// Internal consent seam wire bodies
// ---------------------------------------------------------------------------

/// Response body of `GET /internal/oauth/transactions/{txId}`: an
/// `AwaitingConsent` transaction as the host application's consent UI sees
/// it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OAuthTransactionDetailsResponse {
    pub tx_id: String,
    pub user_id: String,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub display_name: Option<String>,
    pub client_id: String,
    pub client_name: String,
    #[serde(default)]
    pub client_uri: Option<String>,
    #[serde(default)]
    pub logo_uri: Option<String>,
    /// The exact verified client `redirect_uri` the decision is sent to.
    pub redirect_uri: String,
    pub resource: String,
    pub requested_scopes: Vec<String>,
    /// SHA-256 hex of the consent cookie value, so the host application can
    /// check the browser it is talking to before rendering consent.
    pub nonce_hash: Secret<String>,
    #[serde(with = "crate::time::serde_rfc3339")]
    pub expires_at: Timestamp,
}

impl OAuthTransactionDetailsResponse {
    /// Project an `AwaitingConsent` transaction; `None` when it is in any
    /// other state or lacks the consent-time fields (`user_id`, `nonce_hash`).
    pub fn from_awaiting_consent(tx: &AuthTransaction) -> Option<Self> {
        if tx.state != AuthTransactionState::AwaitingConsent {
            return None;
        }
        Some(Self {
            tx_id: tx.tx_id.clone(),
            user_id: tx.user_id.clone()?,
            email: tx.email.clone(),
            display_name: tx.display_name.clone(),
            client_id: tx.client_id.clone(),
            client_name: tx.client_name.clone(),
            client_uri: tx.client_uri.clone(),
            logo_uri: tx.logo_uri.clone(),
            redirect_uri: tx.redirect_uri.clone(),
            resource: tx.resource.clone(),
            requested_scopes: tx.requested_scopes.clone(),
            nonce_hash: tx.nonce_hash.clone()?,
            expires_at: tx.expires_at,
        })
    }
}

impl std::fmt::Debug for OAuthTransactionDetailsResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthTransactionDetailsResponse")
            .field("tx_id", &self.tx_id)
            .field("user_id", &self.user_id)
            .field("email", &self.email)
            .field("display_name", &self.display_name)
            .field("client_id", &self.client_id)
            .field("client_name", &self.client_name)
            .field("client_uri", &self.client_uri)
            .field("logo_uri", &self.logo_uri)
            .field("redirect_uri", &self.redirect_uri)
            .field("resource", &self.resource)
            .field("requested_scopes", &self.requested_scopes)
            .field("nonce_hash", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Maximum entries in [`OAuthApproveRequest::approved_scopes`].
pub const MAX_APPROVED_SCOPES: usize = 64;

/// Maximum characters in [`OAuthDenyRequest::error_description`].
pub const MAX_DENY_ERROR_DESCRIPTION_LEN: usize = 256;

/// Request body of `POST /internal/oauth/transactions/{txId}/approve`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OAuthApproveRequest {
    /// The browser's consent cookie value (`tx_nonce`), forwarded by the
    /// host application. Compared only as its digest.
    pub nonce: Secret<String>,
    /// Scopes the host application grants: a subset of the resource
    /// profile's scopes, at most [`MAX_APPROVED_SCOPES`]; may be empty.
    pub approved_scopes: Vec<String>,
}

impl std::fmt::Debug for OAuthApproveRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthApproveRequest")
            .field("nonce", &"<redacted>")
            .field("approved_scopes", &self.approved_scopes)
            .finish()
    }
}

/// Response body of `POST /internal/oauth/transactions/{txId}/approve`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OAuthApproveResponse {
    /// `ses_…`: `session_id_for_family(&family_id)` of the pre-allocated family.
    pub session_id: String,
    /// The client `redirect_uri` with `code`, optional `state`, and `iss`
    /// appended. Carries the raw authorization code, hence [`Secret`].
    pub redirect_to: Secret<String>,
}

impl std::fmt::Debug for OAuthApproveResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthApproveResponse")
            .field("session_id", &self.session_id)
            .field("redirect_to", &"<redacted>")
            .finish()
    }
}

/// The closed `error` values the host application may return to a client
/// through `POST .../deny`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OAuthDenyError {
    #[default]
    AccessDenied,
    InvalidScope,
    ServerError,
    TemporarilyUnavailable,
}

impl OAuthDenyError {
    /// The RFC 6749 §4.1.2.1 `error` query value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AccessDenied => "access_denied",
            Self::InvalidScope => "invalid_scope",
            Self::ServerError => "server_error",
            Self::TemporarilyUnavailable => "temporarily_unavailable",
        }
    }
}

/// Request body of `POST /internal/oauth/transactions/{txId}/deny`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OAuthDenyRequest {
    /// The browser's consent cookie value (`tx_nonce`).
    pub nonce: Secret<String>,
    /// Defaults to `access_denied`.
    #[serde(default)]
    pub error: OAuthDenyError,
    /// At most [`MAX_DENY_ERROR_DESCRIPTION_LEN`] characters from
    /// `%x20-21 / %x23-5B / %x5D-7E`; validated by the service.
    #[serde(default)]
    pub error_description: Option<String>,
}

impl std::fmt::Debug for OAuthDenyRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthDenyRequest")
            .field("nonce", &"<redacted>")
            .field("error", &self.error)
            .field("error_description", &self.error_description)
            .finish()
    }
}

/// Response body of `POST /internal/oauth/transactions/{txId}/deny`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OAuthDenyResponse {
    /// The client `redirect_uri` with `error`, optional `error_description`,
    /// optional `state`, and `iss` appended.
    pub redirect_to: String,
}

// ---------------------------------------------------------------------------
// RFC 8414 metadata
// ---------------------------------------------------------------------------

/// RFC 8414 metadata returned by `GET /.well-known/oauth-authorization-server`.
/// `issuer` is `oauth21.effective_issuer`, and every endpoint is that string
/// plus its route path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OAuthServerMetadata {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub revocation_endpoint: String,
    pub jwks_uri: String,
    /// Always `["code"]`.
    pub response_types_supported: Vec<String>,
    /// Always `["authorization_code", "refresh_token"]`.
    pub grant_types_supported: Vec<String>,
    /// Always `["S256"]`; never lists `plain`.
    pub code_challenge_methods_supported: Vec<String>,
    /// Always `["none"]`.
    pub token_endpoint_auth_methods_supported: Vec<TokenEndpointAuthMethod>,
    /// Always `["none"]` (RFC 8414 §2 would otherwise default to
    /// `client_secret_basic`).
    pub revocation_endpoint_auth_methods_supported: Vec<String>,
    /// Always `true` (RFC 9207).
    pub authorization_response_iss_parameter_supported: bool,
    /// Sorted, deduplicated union of every configured resource's scopes.
    pub scopes_supported: Vec<String>,
    /// `Some(true)` iff `oauth21.cimd.enabled`
    /// (`draft-ietf-oauth-client-id-metadata-document` §5); omitted, never
    /// `false`, when CIMD is disabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id_metadata_document_supported: Option<bool>,
}

impl OAuthServerMetadata {
    /// Build the document for `issuer` (the effective issuer, no trailing
    /// slash) and the supported scope union (sorted and deduplicated here).
    pub fn new(issuer: &str, scopes_supported: impl IntoIterator<Item = String>) -> Self {
        let mut scopes: Vec<String> = scopes_supported.into_iter().collect();
        scopes.sort();
        scopes.dedup();
        Self {
            issuer: issuer.to_string(),
            authorization_endpoint: format!("{issuer}/authorize"),
            token_endpoint: format!("{issuer}/token"),
            revocation_endpoint: format!("{issuer}/revoke"),
            jwks_uri: format!("{issuer}/keys"),
            response_types_supported: vec!["code".to_string()],
            grant_types_supported: vec![
                "authorization_code".to_string(),
                "refresh_token".to_string(),
            ],
            code_challenge_methods_supported: vec!["S256".to_string()],
            token_endpoint_auth_methods_supported: vec![TokenEndpointAuthMethod::None],
            revocation_endpoint_auth_methods_supported: vec!["none".to_string()],
            authorization_response_iss_parameter_supported: true,
            scopes_supported: scopes,
            client_id_metadata_document_supported: None,
        }
    }

    /// Advertise CIMD support: `true` when `enabled`, otherwise the member
    /// is omitted.
    pub fn with_client_id_metadata_document_supported(mut self, enabled: bool) -> Self {
        self.client_id_metadata_document_supported = enabled.then_some(true);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::time::SignedDuration;

    const DIGEST: &str = "deadbeefcafe0123456789abcdef7890deadbeefcafe0123456789abcdef7890";

    fn sample_tx() -> AuthTransaction {
        let now = Timestamp::now();
        AuthTransaction {
            tx_id: new_tx_id(),
            state: AuthTransactionState::AwaitingConsent,
            upstream_provider: "corp".to_string(),
            upstream_state_hash: Secret::new(format!("{DIGEST}-state")),
            upstream_nonce_hash: Secret::new(format!("{DIGEST}-unonce")),
            client_id: "claude-desktop".to_string(),
            client_name: "Claude Desktop".to_string(),
            client_uri: None,
            logo_uri: None,
            redirect_uri: "http://127.0.0.1:8765/callback".to_string(),
            code_challenge: "CHALLENGE-SENTINEL-abcdefghijklmnopqrstuvwxy".to_string(),
            resource: "https://mcp.example.com".to_string(),
            requested_scopes: vec!["mcp:read".to_string()],
            client_state: Some("CLIENT-STATE-SENTINEL".to_string()),
            user_id: Some("usr_1".to_string()),
            email: Some("a@example.com".to_string()),
            display_name: None,
            nonce_hash: Some(Secret::new(format!("{DIGEST}-nonce"))),
            created_at: now,
            expires_at: now + SignedDuration::from_mins(10),
        }
    }

    #[test]
    fn tx_ids_are_minted_well_formed() {
        for _ in 0..32 {
            let id = new_tx_id();
            assert!(is_valid_tx_id(&id), "{id} must validate");
        }
        for bad in [
            "",
            "tx_",
            "fam_01j2m3n4p5q6r7s8t9v0wxyzab",
            "tx_01J2M3N4P5Q6R7S8T9V0WXYZAB",
            "tx_01j2m3n4p5q6r7s8t9v0wxyza",
            "tx_01j2m3n4p5q6r7s8t9v0wxyzabc",
            "tx_01j2m3n4p5q6r7s8t9v0wxyzai",
        ] {
            assert!(!is_valid_tx_id(bad), "{bad:?} must be rejected");
        }
    }

    #[test]
    fn digest_is_lowercase_hex_sha256_of_the_presented_string() {
        let digest = oauth21_digest("abc");
        assert_eq!(
            digest.expose(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(digest.expose().len(), OAUTH21_DIGEST_HEX_LEN);
    }

    #[test]
    fn s256_challenge_shape_is_exact() {
        assert!(is_valid_s256_code_challenge(&"a".repeat(43)));
        assert!(is_valid_s256_code_challenge(
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        ));
        assert!(!is_valid_s256_code_challenge(&"a".repeat(42)));
        assert!(!is_valid_s256_code_challenge(&"a".repeat(44)));
        assert!(!is_valid_s256_code_challenge(&format!(
            "{}=",
            "a".repeat(42)
        )));
        assert!(!is_valid_s256_code_challenge(&format!(
            "{}.",
            "a".repeat(42)
        )));
    }

    #[test]
    fn enums_serialize_in_their_closed_snake_case_spellings() {
        assert_eq!(
            serde_json::to_string(&TokenEndpointAuthMethod::None).expect("ser"),
            "\"none\""
        );
        for state in [
            AuthTransactionState::PendingUpstream,
            AuthTransactionState::Exchanging,
            AuthTransactionState::AwaitingConsent,
        ] {
            let json = serde_json::to_string(&state).expect("ser");
            assert_eq!(json, format!("\"{}\"", state.as_str()));
            assert_eq!(AuthTransactionState::parse(state.as_str()), Some(state));
        }
        assert_eq!(AuthTransactionState::parse("approved"), None);
        let deny: OAuthDenyRequest =
            serde_json::from_str(r#"{"nonce":"n"}"#).expect("deny defaults");
        assert_eq!(deny.error, OAuthDenyError::AccessDenied);
        assert!(
            serde_json::from_str::<OAuthDenyRequest>(r#"{"nonce":"n","error":"bogus"}"#).is_err()
        );
        assert!(serde_json::from_str::<OAuthApproveRequest>(
            r#"{"nonce":"n","approved_scopes":[],"extra":1}"#
        )
        .is_err());
    }

    #[test]
    fn transaction_round_trips_through_json_with_plain_string_digests() {
        let tx = sample_tx();
        let json = serde_json::to_value(&tx).expect("ser");
        assert_eq!(json["state"], "awaiting_consent");
        assert_eq!(json["nonce_hash"], format!("{DIGEST}-nonce"));
        let back: AuthTransaction = serde_json::from_value(json).expect("de");
        assert!(back == tx);
    }

    #[test]
    fn debug_output_redacts_digests_challenge_and_client_state() {
        let tx = sample_tx();
        let rendered = format!("{tx:?}");
        for sentinel in [DIGEST, "CHALLENGE-SENTINEL", "CLIENT-STATE-SENTINEL"] {
            assert!(
                !rendered.contains(sentinel),
                "{sentinel} leaked: {rendered}"
            );
        }
        assert!(rendered.contains(&tx.tx_id));

        let code = AuthorizationCode {
            code_hash: Secret::new(DIGEST.to_string()),
            family_id: crate::domain::new_family_id(),
            user_id: "usr_1".to_string(),
            client_id: "c".to_string(),
            client_name: "C".to_string(),
            redirect_uri: "http://127.0.0.1/cb".to_string(),
            resource: "https://mcp.example.com".to_string(),
            scopes: vec![],
            code_challenge: "CHALLENGE-SENTINEL".to_string(),
            provider: "corp".to_string(),
            created_at: tx.created_at,
            expires_at: tx.expires_at,
            consumed_at: None,
            retain_until: tx.expires_at,
        };
        let rendered = format!("{code:?}");
        assert!(!rendered.contains(DIGEST) && !rendered.contains("CHALLENGE-SENTINEL"));
        let rendered = format!("{:?}", AuthCodeConsumeResult::Consumed(code));
        assert!(!rendered.contains(DIGEST));

        let details = OAuthTransactionDetailsResponse::from_awaiting_consent(&tx).expect("view");
        assert!(!format!("{details:?}").contains(DIGEST));
        let approve = OAuthApproveRequest {
            nonce: Secret::new("NONCE-SENTINEL".to_string()),
            approved_scopes: vec![],
        };
        assert!(!format!("{approve:?}").contains("NONCE-SENTINEL"));
        let deny = OAuthDenyRequest {
            nonce: Secret::new("NONCE-SENTINEL".to_string()),
            error: OAuthDenyError::default(),
            error_description: None,
        };
        assert!(!format!("{deny:?}").contains("NONCE-SENTINEL"));
        let response = OAuthApproveResponse {
            session_id: "ses_x".to_string(),
            redirect_to: Secret::new("https://c/cb?code=CODE-SENTINEL".to_string()),
        };
        assert!(!format!("{response:?}").contains("CODE-SENTINEL"));
    }

    #[test]
    fn details_view_requires_awaiting_consent_fields() {
        let mut tx = sample_tx();
        assert!(OAuthTransactionDetailsResponse::from_awaiting_consent(&tx).is_some());
        tx.state = AuthTransactionState::Exchanging;
        assert!(OAuthTransactionDetailsResponse::from_awaiting_consent(&tx).is_none());
        let mut tx = sample_tx();
        tx.nonce_hash = None;
        assert!(OAuthTransactionDetailsResponse::from_awaiting_consent(&tx).is_none());
    }

    #[test]
    fn metadata_endpoints_share_the_issuer_prefix() {
        let metadata = OAuthServerMetadata::new(
            "https://auth.example.com",
            ["b".to_string(), "a".to_string(), "b".to_string()],
        );
        assert_eq!(
            metadata.authorization_endpoint,
            "https://auth.example.com/authorize"
        );
        assert_eq!(metadata.jwks_uri, "https://auth.example.com/keys");
        assert_eq!(metadata.scopes_supported, vec!["a", "b"]);
        let json = serde_json::to_value(&metadata).expect("ser");
        assert_eq!(json["token_endpoint_auth_methods_supported"][0], "none");
        assert_eq!(json["authorization_response_iss_parameter_supported"], true);
    }
}
