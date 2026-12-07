pub mod assertion;
pub mod claims;
pub mod exchange;
pub mod maintenance;
pub mod oauth21;
pub mod refresh;
pub mod revoke;
pub mod user_admin;

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::time::Timestamp;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::Value;

use crate::config::Config;
use crate::domain::{
    is_valid_family_id, session_id_for_family, AccessTokenClaims, AuditEvent, AuditEventType,
    AuditOutcome, AuditSeverity, ClientAddr, SecurityEvent, Session, SessionKind, User,
};

/// Total mandatory audit sink failures observed by this process.
pub(crate) static AUDIT_SINK_FAILURES_TOTAL: AtomicU64 = AtomicU64::new(0);
/// Current run of consecutive mandatory audit sink failures. Any successful mandatory
/// emission resets it, so readiness can recover after a transient sink outage.
pub(crate) static AUDIT_SINK_CONSECUTIVE_FAILURES: AtomicU64 = AtomicU64::new(0);
/// A single transient failure is observable but does not fail readiness.
pub const AUDIT_SINK_DEGRADED_AFTER_CONSECUTIVE_FAILURES: u64 = 3;

pub fn audit_sink_failures_total() -> u64 {
    AUDIT_SINK_FAILURES_TOTAL.load(Ordering::Relaxed)
}

pub fn audit_sink_consecutive_failures() -> u64 {
    AUDIT_SINK_CONSECUTIVE_FAILURES.load(Ordering::Acquire)
}

pub fn audit_sink_degraded() -> bool {
    audit_sink_consecutive_failures() >= AUDIT_SINK_DEGRADED_AFTER_CONSECUTIVE_FAILURES
}

pub(crate) fn record_mandatory_audit_success() {
    AUDIT_SINK_CONSECUTIVE_FAILURES.store(0, Ordering::Release);
}

pub(crate) fn record_mandatory_audit_failure() {
    AUDIT_SINK_FAILURES_TOTAL.fetch_add(1, Ordering::Relaxed);
    let _ =
        AUDIT_SINK_CONSECUTIVE_FAILURES.try_update(Ordering::AcqRel, Ordering::Acquire, |value| {
            Some(value.saturating_add(1))
        });
}
use crate::error::{Error, Result};
use crate::ports::{
    AuditLog, ClientResolver, IdentityProvider, KeyManager, RateLimiter, SessionRepository,
    UserRepository, UserSync,
};

pub struct AppService {
    pub(crate) user_repo: Box<dyn UserRepository>,
    pub(crate) session_repo: Box<dyn SessionRepository>,
    pub(crate) keys: Box<dyn KeyManager>,
    pub(crate) audit: Box<dyn AuditLog>,
    pub(crate) user_sync: Box<dyn UserSync>,
    /// The shared rate-limit port: the exchange plane's budgets and the
    /// admin plane's `OperatorAuth` failed-authentication budget both flow
    /// through it.
    pub(crate) rate_limiter: Box<dyn RateLimiter>,
    pub(crate) providers: HashMap<String, Box<dyn IdentityProvider>>,
    /// Resolves OAuth 2.1 `client_id`s at `GET /authorize`. A resolver that
    /// knows no clients is wired when `oauth21.enabled = false` or on the
    /// `admin` role.
    pub(crate) client_resolver: Box<dyn ClientResolver>,
    pub(crate) config: Config,
}

/// What [`AppService::build_access_token`] stamps for one session: chosen
/// once from the session's kind so mint-time policy lives in one place.
struct TokenBinding {
    issuer: String,
    audience: String,
    ttl: std::time::Duration,
    sid: String,
    client_id: Option<String>,
    scope: Option<String>,
}

impl AppService {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        user_repo: Box<dyn UserRepository>,
        session_repo: Box<dyn SessionRepository>,
        keys: Box<dyn KeyManager>,
        audit: Box<dyn AuditLog>,
        user_sync: Box<dyn UserSync>,
        rate_limiter: Box<dyn RateLimiter>,
        providers: HashMap<String, Box<dyn IdentityProvider>>,
        client_resolver: Box<dyn ClientResolver>,
        config: Config,
    ) -> Self {
        Self {
            user_repo,
            session_repo,
            keys,
            audit,
            user_sync,
            rate_limiter,
            providers,
            client_resolver,
            config,
        }
    }

    /// Return every published key in JWK format for the JWKS endpoint, signing
    /// key first.
    pub async fn public_jwks(&self) -> Result<Vec<serde_json::Value>> {
        let jwks = self.keys.public_jwks().await?;
        assert!(
            !jwks.is_empty(),
            "a key manager must publish at least its signing key"
        );
        Ok(jwks)
    }

    /// Return the distinct algorithms of the published keys (e.g. "ES384"),
    /// signing algorithm first.
    pub fn published_algorithms(&self) -> Vec<&str> {
        self.keys.published_algorithms()
    }

    /// The shared [`RateLimiter`] port instance.
    ///
    /// Exposed so the server's operator-auth layer can consult the same
    /// budget this service was built with — the throttle state must be one
    /// process-wide instance, never a per-consumer copy.
    pub fn rate_limiter(&self) -> &dyn RateLimiter {
        self.rate_limiter.as_ref()
    }

    /// The [`ClientResolver`] port instance `GET /authorize` resolves OAuth
    /// 2.1 clients through.
    pub fn client_resolver(&self) -> &dyn ClientResolver {
        self.client_resolver.as_ref()
    }

    /// Build and sign an access token JWT for `user` and the session family
    /// it belongs to — the family `exchange` has just created or the one
    /// `refresh` has just rotated (or is serving under rotation disabled).
    ///
    /// The session's kind selects the binding: a `first_party` token is
    /// minted for `[token].audience` with `sid = family_id`; an
    /// `oauth_client` token for its bound `[oauth21.resources.<name>].uri`,
    /// that profile's TTL, `sid = ses_…`, `client_id`, and `scope` (when
    /// `effective_scopes` is non-empty). `effective_scopes` must lie within
    /// `session.scopes ∩ resource.scopes` (and be empty for `first_party`),
    /// or the call fails closed with `InvalidGrant` before signing. Every
    /// token carries exactly one `aud` string.
    ///
    /// Returns `(jwt_string, expires_in_seconds)`.
    pub(crate) async fn build_access_token(
        &self,
        user: &User,
        session: &Session,
        effective_scopes: &[String],
    ) -> Result<(String, u64)> {
        assert!(
            !user.id.is_empty(),
            "build_access_token: user id must not be empty"
        );

        let now = Timestamp::now();
        let selection = self.select_token_binding(session, effective_scopes)?;
        let access_ttl_secs = selection.ttl.as_secs();

        let access_claims = AccessTokenClaims {
            sub: user.id.clone(),
            iss: selection.issuer,
            aud: selection.audience,
            sid: selection.sid,
            iat: now.as_second() as u64,
            exp: (now.as_second() as u64) + access_ttl_secs,
            client_id: selection.client_id,
            scope: selection.scope,
            custom: claims::resolve_custom_claims(&self.config.token.custom_claims, user),
        };
        let claims_json = serde_json::to_vec(&access_claims).map_err(|e| Error::ConfigError {
            detail: format!("failed to serialize access token claims: {}", e),
        })?;

        let header = serde_json::json!({
            "alg": self.keys.algorithm(),
            // RFC 9068 §2.1 media type for a JWT access token; distinguishes
            // this artifact from every other JWT the same key might sign.
            "typ": ACCESS_TOKEN_TYP,
            "kid": self.keys.key_id()
        });
        let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).map_err(|e| {
            Error::ConfigError {
                detail: format!("failed to serialize JWT header: {}", e),
            }
        })?);
        let payload_b64 = URL_SAFE_NO_PAD.encode(&claims_json);
        let signing_input = format!("{}.{}", header_b64, payload_b64);
        let signature = self.keys.sign(signing_input.as_bytes()).await?;
        let sig_b64 = URL_SAFE_NO_PAD.encode(&signature);
        let access_token = format!("{}.{}", signing_input, sig_b64);

        Ok((access_token, access_ttl_secs))
    }

    /// Step 1 of *Build access token*: choose the audience, TTL, `sid`, and
    /// OAuth claims from the session's kind. Every violation fails closed
    /// with `InvalidGrant` before anything is signed.
    fn select_token_binding(
        &self,
        session: &Session,
        effective_scopes: &[String],
    ) -> Result<TokenBinding> {
        let refuse = |reason: &str| Error::InvalidGrant {
            reason: reason.to_string(),
        };
        match session.session_kind {
            SessionKind::FirstParty => {
                // Boundary precondition: callers mint well-formed families. The
                // one tolerated exception is the rotation-disabled refresh of a
                // pre-rotation legacy row, whose sentinel (empty string) would
                // otherwise break a refresh path that must keep working
                // unchanged; such a token fails closed at consumption time like
                // any hash-form sid.
                assert!(
                    session.family_id.is_empty() || is_valid_family_id(&session.family_id),
                    "build_access_token: malformed family id {:?}",
                    session.family_id
                );
                if !effective_scopes.is_empty() {
                    return Err(refuse("first-party tokens carry no scopes"));
                }
                Ok(TokenBinding {
                    issuer: self.config.server.issuer.as_ref().to_string(),
                    audience: self.config.token.audience.as_ref().to_string(),
                    ttl: self.config.token.access_token_ttl,
                    sid: session.family_id.clone(),
                    client_id: None,
                    scope: None,
                })
            }
            SessionKind::OauthClient => {
                if !is_valid_family_id(&session.family_id) {
                    return Err(refuse("oauth client session has a malformed family"));
                }
                let client_id = session
                    .client_id
                    .as_deref()
                    .filter(|c| !c.is_empty())
                    .ok_or_else(|| refuse("oauth client session has no client id"))?;
                let (_, resource) = self
                    .config
                    .oauth21
                    .find_resource_by_uri(&session.audience)
                    .ok_or_else(|| refuse("oauth client session audience is not configured"))?;
                let mintable = effective_scopes
                    .iter()
                    .all(|scope| session.scopes.contains(scope) && resource.scopes.contains(scope));
                if !mintable {
                    return Err(refuse("requested scopes exceed the mintable scopes"));
                }
                // `oauth21.effective_issuer`: byte-identical to the RFC 8414
                // metadata `issuer` and the RFC 9207 `iss` redirect parameter.
                Ok(TokenBinding {
                    issuer: self.config.oauth21.effective_issuer.clone(),
                    audience: resource.uri.as_str().to_string(),
                    ttl: resource.effective_access_token_ttl(&self.config.token),
                    sid: session_id_for_family(&session.family_id),
                    client_id: Some(client_id.to_string()),
                    scope: (!effective_scopes.is_empty()).then(|| effective_scopes.join(" ")),
                })
            }
        }
    }

    /// The only path by which a claim of a service-minted JWT becomes
    /// readable. Validates a first-party access token in the source-spec
    /// order — shape, pinned header, signature, and only then typed claims —
    /// so no caller can observe a claim without proving everything before it.
    ///
    /// The `Err` carries one fixed reason constant, used solely as the audit
    /// `reason`; it never reaches the client.
    pub(crate) async fn validate_access_token(
        &self,
        token: &str,
    ) -> std::result::Result<AccessTokenClaims, &'static str> {
        // One captured timestamp for every comparison in this validation, so
        // the exp/iat/nbf checks cannot disagree about "now".
        let now_secs = u64::try_from(Timestamp::now().as_second()).unwrap_or(0);

        let (header_seg, payload_seg, signature_seg) = split_jws_segments(token)?;

        // The header is covered by the signature but is not self-authenticating:
        // pin it to what this service mints instead of reading it for direction.
        let header_bytes = URL_SAFE_NO_PAD
            .decode(header_seg)
            .map_err(|_| REASON_MALFORMED)?;
        let header = pin_access_token_header(&header_bytes, self.keys.as_ref())?;

        // Verify over the original serialized bytes: the JWS signature covers
        // the segments exactly as received, and re-encoding could normalize
        // them into different bytes.
        let signing_input = format!("{}.{}", header_seg, payload_seg);
        let signature_bytes = URL_SAFE_NO_PAD
            .decode(signature_seg)
            .map_err(|_| REASON_MALFORMED)?;
        let verified = self
            .keys
            .verify_with(
                &header.kid,
                &header.alg,
                signing_input.as_bytes(),
                &signature_bytes,
            )
            .await
            .map_err(|_| REASON_BAD_SIGNATURE)?;
        if !verified {
            return Err(REASON_BAD_SIGNATURE);
        }

        // Signature succeeded — only now may the payload be parsed and any
        // claim read.
        let payload_bytes = URL_SAFE_NO_PAD
            .decode(payload_seg)
            .map_err(|_| REASON_MALFORMED)?;
        let claims: AccessTokenClaims =
            serde_json::from_slice(&payload_bytes).map_err(|_| REASON_INVALID_CLAIMS)?;
        check_claims(&claims, &payload_bytes, &self.config, now_secs)?;

        // Postconditions the claim checks just established; re-asserting them
        // pairs the validation with a read-side check, so a future edit that
        // drops a check fails loudly here instead of leaking an unusable
        // credential to revocation.
        assert!(
            !claims.sub.trim().is_empty(),
            "validate_access_token: subject must be non-blank after check_claims"
        );
        assert!(
            !claims.sid.trim().is_empty(),
            "validate_access_token: session id must be non-blank after check_claims"
        );

        Ok(claims)
    }

    /// Emits an operational audit event through the threshold-filtered, best-effort path.
    pub async fn emit_audit(&self, event: AuditEvent) -> Result<()> {
        let emit_threshold = self.config.audit.emit_threshold;
        if event.severity as u8 > emit_threshold as u8 {
            return Ok(());
        }

        match self.audit.emit(&event).await {
            Ok(()) => Ok(()),
            Err(error) => {
                self.log_audit_fallback(&event);
                let threshold = self.config.audit.blocking_threshold;
                if event.severity as u8 <= threshold as u8 {
                    Err(error)
                } else {
                    tracing::warn!(error = %error, "best-effort audit provider down");
                    Ok(())
                }
            }
        }
    }

    /// Emits a security event through the mandatory path, bypassing audit thresholds.
    ///
    /// The event classification is closed by [`SecurityEvent`]; callers can only supply
    /// the safe context used to construct its fixed durable representation.
    pub async fn emit_security_event(
        &self,
        event: SecurityEvent,
        outcome: AuditOutcome,
        actor: Option<String>,
        provider: Option<String>,
        client_addr: ClientAddr,
        user_agent: Option<String>,
    ) -> Result<()> {
        self.emit_security_event_with_detail(
            event,
            outcome,
            actor,
            provider,
            client_addr,
            user_agent,
            HashMap::new(),
        )
        .await
    }

    /// [`Self::emit_security_event`] with correlation `detail` attached (e.g.
    /// the admin route a rejected operator authentication targeted). The
    /// classification stays closed; detail is context, never classification.
    #[allow(clippy::too_many_arguments)]
    pub async fn emit_security_event_with_detail(
        &self,
        event: SecurityEvent,
        outcome: AuditOutcome,
        actor: Option<String>,
        provider: Option<String>,
        client_addr: ClientAddr,
        user_agent: Option<String>,
        detail: HashMap<String, Value>,
    ) -> Result<()> {
        let mut event = event.into_audit_event(outcome, actor, provider, client_addr, user_agent);
        event.detail = detail;
        self.emit_mandatory_audit_event(event).await
    }

    /// The mandatory emission path for an already-assembled event (e.g. one
    /// enriched with correlation `detail`): bypasses audit thresholds and
    /// applies the `audit.durability` policy.
    pub(crate) async fn emit_mandatory_audit_event(&self, event: AuditEvent) -> Result<()> {
        match self.audit.emit(&event).await {
            Ok(()) => {
                record_mandatory_audit_success();
                Ok(())
            }
            Err(error) => {
                record_mandatory_audit_failure();
                self.log_audit_fallback(&event);
                if self.config.audit.durability.is_enforce() {
                    Err(Error::SecurityAuditDurability {
                        detail: error.to_string(),
                    })
                } else {
                    tracing::error!(
                        error = %error,
                        audit_durability_degraded = true,
                        "mandatory security audit provider down"
                    );
                    Ok(())
                }
            }
        }
    }

    pub(crate) fn log_audit_fallback(&self, event: &AuditEvent) {
        let serialized = serde_json::to_string(event).unwrap_or_else(|_| format!("{:?}", event));
        if event.severity as u8 <= AuditSeverity::Error as u8 {
            tracing::error!(audit_fallback = true, "{serialized}");
        } else {
            tracing::info!(audit_fallback = true, "{serialized}");
        }
    }
}

/// Build an [`AuditEvent`] with no operator attribution.
///
/// `ip_address` and `user_agent` come from the caller's client context (the
/// `AuditContext` middleware at the HTTP edge); the `AuditEvent` shape has no
/// `device_id` field, so device identifiers are recorded on the `Session`
/// only, never on audit events. The `operator` field starts as `None`: this
/// constructor serves every exchange-plane event, where there is no operator,
/// and admin flows stamp the principal onto the returned event explicitly so
/// attribution is always a deliberate act, never a default.
#[allow(clippy::too_many_arguments)]
pub fn create_audit_event(
    event_type: AuditEventType,
    severity: AuditSeverity,
    outcome: AuditOutcome,
    actor: Option<String>,
    provider: Option<String>,
    client_addr: ClientAddr,
    user_agent: Option<String>,
) -> AuditEvent {
    AuditEvent {
        id: ulid::Ulid::generate().to_string(),
        timestamp: Timestamp::now(),
        severity,
        event_type,
        actor,
        operator: None,
        provider,
        ip_address: client_addr.audit_address(),
        ip_address_source: client_addr.source(),
        user_agent,
        detail: HashMap::new(),
        outcome,
    }
}

pub fn parse_severity(s: &str) -> Option<AuditSeverity> {
    match s.trim().to_lowercase().as_str() {
        "emergency" => Some(AuditSeverity::Emergency),
        "alert" => Some(AuditSeverity::Alert),
        "critical" => Some(AuditSeverity::Critical),
        "error" => Some(AuditSeverity::Error),
        "warning" => Some(AuditSeverity::Warning),
        "notice" => Some(AuditSeverity::Notice),
        "info" => Some(AuditSeverity::Info),
        "debug" => Some(AuditSeverity::Debug),
        _ => None,
    }
}

/// Typed view of the JWT header this service mints. `alg`, `kid` and `typ`
/// are required struct fields, so a header missing any of them is a parse
/// failure rather than an optional read.
#[derive(serde::Deserialize)]
struct AccessTokenHeader {
    alg: String,
    kid: String,
    typ: String,
}

/// Typed view of the optional `nbf` payload claim. `nbf` is deliberately not
/// a field of [`AccessTokenClaims`] — the service never mints one — so it is
/// parsed separately, only after the required typed claims have succeeded.
#[derive(serde::Deserialize)]
struct NotBeforeClaim {
    nbf: Option<u64>,
}

/// Split a compact JWS into its three segments, rejecting any shape that is
/// not exactly three non-empty dot-separated parts.
fn split_jws_segments(token: &str) -> std::result::Result<(&str, &str, &str), &'static str> {
    let segments: Vec<&str> = token.split('.').collect();
    if segments.len() != JWT_SEGMENT_COUNT {
        return Err(REASON_MALFORMED);
    }
    if let [header, payload, signature] = segments.as_slice() {
        if !header.is_empty() && !payload.is_empty() && !signature.is_empty() {
            return Ok((header, payload, signature));
        }
    }
    Err(REASON_MALFORMED)
}

/// Decode the access-token header and pin it to what this service mints: a
/// published key with the algorithm it was published under, and the RFC 9068
/// access-token media type. The returned header selects the verification key.
fn pin_access_token_header(
    header_bytes: &[u8],
    keys: &dyn KeyManager,
) -> std::result::Result<AccessTokenHeader, &'static str> {
    // Preconditions on the pin values themselves: an unconfigured key
    // manager would make every pin comparison vacuous.
    assert!(
        !keys.algorithm().is_empty(),
        "key manager must report an algorithm"
    );
    assert!(
        !keys.key_id().is_empty(),
        "key manager must report a key id"
    );

    let header: AccessTokenHeader =
        serde_json::from_slice(header_bytes).map_err(|_| REASON_WRONG_TYPE)?;

    if !keys.publishes(&header.kid, &header.alg) {
        return Err(REASON_WRONG_KEY);
    }
    if header.typ != ACCESS_TOKEN_TYP {
        return Err(REASON_WRONG_TYPE);
    }
    Ok(header)
}

/// Validate the typed claims of a signature-verified payload: issuer,
/// audience, validity window (with [`CLOCK_SKEW_SECS`] leeway) and non-blank
/// identifiers, in the source-spec order.
///
/// Boundary semantics, made explicit: a token is expired when
/// `now > exp + CLOCK_SKEW_SECS` (so `now == exp + skew` is still valid),
/// issued in the future when `iat > now + CLOCK_SKEW_SECS`, and not yet
/// valid when `nbf > now + CLOCK_SKEW_SECS`. All comparisons are saturating
/// in `u64` so an absurd claim value can never wrap into acceptance.
fn check_claims(
    claims: &AccessTokenClaims,
    payload_bytes: &[u8],
    config: &Config,
    now_secs: u64,
) -> std::result::Result<(), &'static str> {
    let expected_issuer = config.server.issuer.as_str();
    assert!(
        !expected_issuer.is_empty(),
        "server.issuer must be configured before tokens can be validated"
    );
    let skew = CLOCK_SKEW_SECS as u64;
    // Exactly the two `(iss, aud)` pairs `build_access_token` stamps, so mint
    // and validate agree by construction: a first-party token
    // (`server.issuer`, `token.audience`), or — only while the OAuth 2.1
    // server is enabled — an `oauth_client` token
    // (`oauth21.effective_issuer`, a configured resource `uri`). A mixed
    // pair matches neither.
    let first_party = claims.iss == expected_issuer && claims.aud == config.token.audience.as_str();
    let oauth_client = config.oauth21.enabled
        && claims.iss == config.oauth21.effective_issuer
        && config.oauth21.find_resource_by_uri(&claims.aud).is_some();

    if !first_party && !oauth_client {
        let issuer_known = claims.iss == expected_issuer
            || (config.oauth21.enabled && claims.iss == config.oauth21.effective_issuer);
        return Err(if issuer_known {
            REASON_WRONG_AUDIENCE
        } else {
            REASON_WRONG_ISSUER
        });
    }

    // `nbf` is optional and parsed only after the typed required claims
    // above succeeded; a malformed (non-numeric) value is rejected.
    let not_before: NotBeforeClaim =
        serde_json::from_slice(payload_bytes).map_err(|_| REASON_INVALID_CLAIMS)?;

    if now_secs > claims.exp.saturating_add(skew) {
        return Err(REASON_EXPIRED);
    }
    if claims.iat > now_secs.saturating_add(skew) {
        return Err(REASON_FUTURE_ISSUED_AT);
    }
    if let Some(nbf) = not_before.nbf {
        if nbf > now_secs.saturating_add(skew) {
            return Err(REASON_NOT_YET_VALID);
        }
    }

    if claims.sub.trim().is_empty() {
        return Err(REASON_BLANK_SUBJECT);
    }
    if claims.sid.trim().is_empty() {
        return Err(REASON_BLANK_SESSION);
    }
    Ok(())
}

/// Seconds in one minute, for `m`-suffixed durations (`token.access_token_ttl` /
/// `refresh_token_ttl`).
const SECONDS_PER_MINUTE: u64 = 60;
/// Seconds in one hour, for `h`-suffixed durations.
const SECONDS_PER_HOUR: u64 = 60 * SECONDS_PER_MINUTE;
/// Seconds in one day, for `d`-suffixed durations.
const SECONDS_PER_DAY: u64 = 24 * SECONDS_PER_HOUR;

/// JWT header `typ` the service mints for access tokens (RFC 9068 §2.1) and
/// the validator pins to, so an access token cannot be confused with any
/// other JWT this key signs. Shared by minting and validation so the two
/// boundaries cannot drift apart.
pub(crate) const ACCESS_TOKEN_TYP: &str = "at+jwt";

/// Clock skew, in seconds, allowed on the `exp`/`iat`/`nbf` comparisons in
/// [`AppService::validate_access_token`]. Multi-node deployments and Lambda
/// cold starts drift; the bound is negligible against the shortest access
/// token TTL but keeps near-boundary tokens working across replicas.
pub(crate) const CLOCK_SKEW_SECS: i64 = 60;

/// A compact JWS is exactly three dot-separated segments: header, payload,
/// signature.
const JWT_SEGMENT_COUNT: usize = 3;

// Fixed rejection reasons for [`AppService::validate_access_token`]. Each is
// a constant literal suitable only for the audit `reason` field: none ever
// carries token bytes, decoded header/payload content, key-manager details,
// or a serde error, because the string is derived solely from which check
// failed, never from attacker-controlled data.
const REASON_MALFORMED: &str = "malformed access token";
const REASON_WRONG_KEY: &str = "access token pinned to the wrong key";
const REASON_WRONG_TYPE: &str = "not an access token";
const REASON_BAD_SIGNATURE: &str = "invalid signature";
const REASON_INVALID_CLAIMS: &str = "malformed access token claims";
const REASON_WRONG_ISSUER: &str = "invalid issuer";
const REASON_WRONG_AUDIENCE: &str = "invalid audience";
const REASON_EXPIRED: &str = "token expired";
const REASON_FUTURE_ISSUED_AT: &str = "token issued in the future";
const REASON_NOT_YET_VALID: &str = "token not yet valid";
const REASON_BLANK_SUBJECT: &str = "blank subject";
const REASON_BLANK_SESSION: &str = "blank session identifier";

/// Parse a duration string like "15m", "1h", "30d" into seconds.
///
/// Never panics: the suffix is split on the last *character* (not byte), so a
/// multi-byte final character cannot land on a non-UTF-8 boundary, and unit
/// conversion uses checked multiplication so an overflowing value is reported
/// as a `ConfigError` rather than silently wrapping.
///
/// `pub` (not `pub(crate)`) so the `oidc-exchange` server crate can reuse the same parser for
/// `server.request_timeout` instead of duplicating duration-parsing logic for its
/// `TimeoutLayer` (`bootstrap::request_timeout_duration`).
pub fn parse_duration_secs(s: &str) -> Result<u64> {
    let s = s.trim();
    if s.is_empty() {
        return Err(Error::ConfigError {
            detail: "empty duration string".to_string(),
        });
    }

    // Split on the last *character*, not the last byte: `split_at` panics if
    // the index does not land on a char boundary, and `s.len() - 1` is only
    // safe when the final character is a single ASCII byte.
    let suffix_char = s
        .chars()
        .next_back()
        .expect("s is non-empty, checked above");
    let split_at = s.len() - suffix_char.len_utf8();
    let (num_str, suffix) = s.split_at(split_at);
    // Postcondition: the split partitions `s` exactly, and the suffix is the
    // single character we split off.
    assert_eq!(
        num_str.len() + suffix.len(),
        s.len(),
        "split_at must partition the whole string"
    );
    assert_eq!(
        suffix.chars().count(),
        1,
        "suffix must be exactly one character"
    );

    let value: u64 = num_str.parse().map_err(|_| Error::ConfigError {
        detail: format!("invalid duration number in {:?}: {}", s, num_str),
    })?;

    let secs = match suffix {
        "s" => Some(value),
        "m" => value.checked_mul(SECONDS_PER_MINUTE),
        "h" => value.checked_mul(SECONDS_PER_HOUR),
        "d" => value.checked_mul(SECONDS_PER_DAY),
        _ => {
            return Err(Error::ConfigError {
                detail: format!("unknown duration suffix in {:?}: {}", s, suffix),
            });
        }
    };

    secs.ok_or_else(|| Error::ConfigError {
        detail: format!("duration value overflows seconds when parsing {:?}", s),
    })
}

#[cfg(test)]
mod parse_duration_secs_tests {
    use super::*;

    #[test]
    fn parse_duration_secs_parses_seconds() {
        let secs = parse_duration_secs("45s").expect("valid duration");
        assert_eq!(secs, 45);
    }

    #[test]
    fn parse_duration_secs_parses_minutes() {
        let secs = parse_duration_secs("15m").expect("valid duration");
        assert_eq!(secs, 15 * SECONDS_PER_MINUTE);
        assert_eq!(secs, 900);
    }

    #[test]
    fn parse_duration_secs_parses_hours() {
        let secs = parse_duration_secs("1h").expect("valid duration");
        assert_eq!(secs, SECONDS_PER_HOUR);
        assert_eq!(secs, 3600);
    }

    #[test]
    fn parse_duration_secs_parses_days() {
        let secs = parse_duration_secs("30d").expect("valid duration");
        assert_eq!(secs, 30 * SECONDS_PER_DAY);
        assert_eq!(secs, 2_592_000);
    }

    #[test]
    fn parse_duration_secs_multi_byte_final_char_does_not_panic() {
        let err = parse_duration_secs("15€").expect_err("multi-byte suffix must be rejected");
        match err {
            Error::ConfigError { detail } => {
                assert!(
                    detail.contains("suffix"),
                    "detail should name the malformed suffix: {detail}"
                );
                assert!(
                    detail.contains("15€"),
                    "detail should name the offending input: {detail}"
                );
            }
            other => panic!("expected ConfigError, got {other:?}"),
        }
    }

    #[test]
    fn parse_duration_secs_overflowing_day_count_is_rejected() {
        let input = format!("{}d", u64::MAX);
        let err = parse_duration_secs(&input).expect_err("overflow must be rejected");
        match err {
            Error::ConfigError { detail } => {
                assert!(
                    detail.contains("overflow"),
                    "detail should call out the overflow: {detail}"
                );
            }
            other => panic!("expected ConfigError, got {other:?}"),
        }
    }

    #[test]
    fn parse_duration_secs_empty_string_is_rejected() {
        let err = parse_duration_secs("").expect_err("empty string must be rejected");
        match err {
            Error::ConfigError { detail } => {
                assert_eq!(detail, "empty duration string");
            }
            other => panic!("expected ConfigError, got {other:?}"),
        }
    }

    #[test]
    fn parse_duration_secs_unknown_suffix_is_rejected() {
        let err = parse_duration_secs("15x").expect_err("unknown suffix must be rejected");
        match err {
            Error::ConfigError { detail } => {
                assert!(
                    detail.contains("15x"),
                    "detail should name the offending input: {detail}"
                );
            }
            other => panic!("expected ConfigError, got {other:?}"),
        }
    }
}

/// Focused suite for [`AppService::validate_access_token`]. Lives beside the
/// validator because the method is `pub(crate)`: integration tests cannot
/// reach it, and every negative boundary below must drive the real check it
/// targets rather than a reimplementation.
///
/// The suite deliberately does not use `oidc-exchange-test-utils`: that crate
/// depends on this one, so its mocks would put two copies of
/// `oidc_exchange_core` into one build graph. Instead the ports the validator
/// never touches are panicking stubs — reaching one means the validator
/// performed I/O, which fails the test loudly — and signing uses a
/// deterministic toy key manager (`sign(p) == p`). Cryptographic strength is
/// the adapter's job; this suite exercises only the service's own validation
/// logic.
#[cfg(test)]
mod validate_access_token_tests {
    use std::collections::HashMap;

    use crate::time::Timestamp;
    use async_trait::async_trait;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use serde_json::{json, Value};

    use super::{
        AppService, ACCESS_TOKEN_TYP, CLOCK_SKEW_SECS, REASON_BAD_SIGNATURE, REASON_BLANK_SESSION,
        REASON_BLANK_SUBJECT, REASON_EXPIRED, REASON_FUTURE_ISSUED_AT, REASON_INVALID_CLAIMS,
        REASON_MALFORMED, REASON_NOT_YET_VALID, REASON_WRONG_AUDIENCE, REASON_WRONG_ISSUER,
        REASON_WRONG_KEY, REASON_WRONG_TYPE,
    };
    use crate::config::{Config, RawConfig};
    use crate::domain::{
        AuditEvent, IdentityClaims, NewUser, ProviderTokens, Session, User, UserPatch,
    };
    use crate::error::Result;
    use crate::ports::{
        AuditLog, IdentityProvider, KeyManager, SessionRepository, UserRepository, UserSync,
    };

    /// Stub for the user/session ports: every method panics because the
    /// validator must decide validity without consulting any store.
    struct NeverTouchedStore;

    #[async_trait]
    impl UserRepository for NeverTouchedStore {
        async fn get_user_by_id(&self, _: &str) -> Result<Option<User>> {
            unreachable!("validate_access_token must not read the user repository")
        }
        async fn get_user_by_external_id(&self, _: &str, _: &str) -> Result<Option<User>> {
            unreachable!("validate_access_token must not read the user repository")
        }
        async fn create_user(&self, _: &NewUser) -> Result<User> {
            unreachable!("validate_access_token must not create users")
        }
        async fn update_user(&self, _: &str, _: &UserPatch) -> Result<User> {
            unreachable!("validate_access_token must not update users")
        }
        async fn delete_user(&self, _: &str) -> Result<()> {
            unreachable!("validate_access_token must not delete users")
        }
        async fn count_by_status(&self) -> Result<HashMap<String, u64>> {
            unreachable!("validate_access_token must not count users")
        }
        async fn list_users(&self, _: Option<&str>, _: u32) -> Result<crate::domain::UserPage> {
            unreachable!("validate_access_token must not list users")
        }
    }

    #[async_trait]
    impl SessionRepository for NeverTouchedStore {
        async fn store_refresh_token(&self, _: &Session) -> Result<()> {
            unreachable!("validate_access_token must not write sessions")
        }
        async fn put_single_use(&self, _: &str, _: Timestamp) -> Result<bool> {
            unreachable!("validate_access_token must not write single-use markers")
        }
        async fn resolve_refresh_token(&self, _: &str) -> Result<crate::domain::RefreshResolution> {
            unreachable!("validate_access_token must not classify refresh tokens")
        }
        async fn rotate_refresh_token(&self, _: &str, _: &Session) -> Result<bool> {
            unreachable!("validate_access_token must not rotate sessions")
        }
        async fn revoke_family(&self, _: &str, _: &str) -> Result<u64> {
            unreachable!("validate_access_token must not revoke families")
        }
        async fn take_single_use(&self, _: &str) -> Result<bool> {
            unreachable!("validate_access_token must not burn single-use markers")
        }
        async fn get_session_by_refresh_token(
            &self,
            _: &crate::secret::Secret<String>,
        ) -> Result<Option<Session>> {
            unreachable!(
                "validate_access_token must not consult the session store; \
                 signature and claims alone decide validity"
            )
        }
        async fn revoke_session(&self, _: &crate::secret::Secret<String>) -> Result<bool> {
            unreachable!("validate_access_token must never mutate session state")
        }
        async fn revoke_all_user_sessions(&self, _: &str) -> Result<u64> {
            unreachable!("validate_access_token must never revoke all sessions")
        }
        async fn revoke_user_sessions_by_kind(
            &self,
            _: &str,
            _: crate::domain::SessionKind,
        ) -> Result<u64> {
            unreachable!("validate_access_token must never revoke sessions by kind")
        }
        async fn update_session_scopes(
            &self,
            _: &crate::secret::Secret<String>,
            _: &str,
            _: &[String],
            _: &[String],
        ) -> Result<bool> {
            unreachable!("validate_access_token must never update session scopes")
        }
        async fn list_live_sessions(
            &self,
            _: &str,
            _: Timestamp,
            _: usize,
        ) -> crate::error::Result<Vec<crate::domain::Session>> {
            unreachable!("list_live_sessions is not exercised by this fixture")
        }
        async fn count_active_sessions(&self) -> Result<u64> {
            unreachable!("validate_access_token must not count sessions")
        }
        async fn cleanup_expired_sessions(&self) -> Result<u64> {
            unreachable!("validate_access_token must not reap sessions")
        }
        async fn put_auth_transaction(&self, _: &crate::domain::AuthTransaction) -> Result<()> {
            unreachable!("validate_access_token must not write OAuth transactions")
        }
        async fn claim_auth_transaction_for_callback(
            &self,
            _: &str,
            _: &crate::secret::Secret<String>,
            _: Timestamp,
        ) -> Result<Option<crate::domain::AuthTransaction>> {
            unreachable!("validate_access_token must not claim OAuth transactions")
        }
        async fn set_auth_transaction_awaiting_consent(
            &self,
            _: &str,
            _: &str,
            _: Option<&str>,
            _: Option<&str>,
            _: &crate::secret::Secret<String>,
            _: Timestamp,
            _: Timestamp,
        ) -> Result<bool> {
            unreachable!("validate_access_token must not transition OAuth transactions")
        }
        async fn get_auth_transaction(
            &self,
            _: &str,
            _: Timestamp,
        ) -> Result<Option<crate::domain::AuthTransaction>> {
            unreachable!("validate_access_token must not read OAuth transactions")
        }
        async fn approve_auth_transaction(
            &self,
            _: &str,
            _: &crate::secret::Secret<String>,
            _: &crate::domain::AuthorizationCode,
            _: Timestamp,
        ) -> Result<crate::domain::AuthTxDecisionResult> {
            unreachable!("validate_access_token must not approve OAuth transactions")
        }
        async fn deny_auth_transaction(
            &self,
            _: &str,
            _: &crate::secret::Secret<String>,
            _: Timestamp,
        ) -> Result<crate::domain::AuthTxDecisionResult> {
            unreachable!("validate_access_token must not deny OAuth transactions")
        }
        async fn delete_auth_transaction(&self, _: &str) -> Result<()> {
            unreachable!("validate_access_token must not delete OAuth transactions")
        }
        async fn consume_authorization_code(
            &self,
            _: &crate::secret::Secret<String>,
            _: Timestamp,
            _: Timestamp,
        ) -> Result<crate::domain::AuthCodeConsumeResult> {
            unreachable!("validate_access_token must not consume authorization codes")
        }
        async fn single_use_exists(&self, _: &str) -> crate::error::Result<bool> {
            unreachable!("validate_access_token must not touch authorization codes")
        }
        async fn list_authorization_codes(
            &self,
            _: &str,
            _: Timestamp,
        ) -> crate::error::Result<Vec<crate::domain::AuthorizationCode>> {
            unreachable!("validate_access_token must not touch authorization codes")
        }
        async fn cancel_authorization_code(
            &self,
            _: &crate::secret::Secret<String>,
        ) -> crate::error::Result<bool> {
            unreachable!("validate_access_token must not touch authorization codes")
        }
        async fn update_authorization_code_scopes(
            &self,
            _: &crate::secret::Secret<String>,
            _: &[String],
            _: &[String],
        ) -> crate::error::Result<bool> {
            unreachable!("validate_access_token must not touch authorization codes")
        }
    }

    struct NeverTouchedClientResolver;

    #[async_trait]
    impl crate::ports::ClientResolver for NeverTouchedClientResolver {
        async fn resolve(&self, _: &str) -> Result<Option<crate::domain::ResolvedClient>> {
            unreachable!("validate_access_token must not resolve OAuth clients")
        }
    }

    /// Deterministic toy signer shared by the service under test and the
    /// token-minting helpers: the signature of a payload is the payload
    /// itself, so verification is an equality check.
    struct ToyKeyManager;

    #[async_trait]
    impl KeyManager for ToyKeyManager {
        async fn sign(&self, payload: &[u8]) -> Result<Vec<u8>> {
            Ok(payload.to_vec())
        }
        async fn verify(&self, payload: &[u8], signature: &[u8]) -> Result<bool> {
            Ok(signature == payload)
        }
        async fn public_jwk(&self) -> Result<serde_json::Value> {
            unreachable!("validate_access_token must not touch JWKS material")
        }
        fn algorithm(&self) -> &str {
            "EdDSA"
        }
        fn key_id(&self) -> &str {
            "test-key-1"
        }
    }

    struct NeverTouchedAuditLog;

    #[async_trait]
    impl AuditLog for NeverTouchedAuditLog {
        async fn emit(&self, _: &AuditEvent) -> Result<()> {
            unreachable!("validate_access_token must not audit")
        }
    }

    struct NeverTouchedUserSync;

    #[async_trait]
    impl UserSync for NeverTouchedUserSync {
        async fn notify_user_created(&self, _: &User) -> Result<()> {
            unreachable!("validate_access_token must not sync users")
        }
        async fn notify_user_updated(&self, _: &User, _: &[&str]) -> Result<()> {
            unreachable!("validate_access_token must not sync users")
        }
        async fn notify_user_deleted(&self, _: &str) -> Result<()> {
            unreachable!("validate_access_token must not sync users")
        }
    }

    struct NeverTouchedRateLimiter;

    #[async_trait]
    impl crate::ports::RateLimiter for NeverTouchedRateLimiter {
        async fn check_and_consume(
            &self,
            _: &crate::domain::RateLimitKey,
        ) -> Result<crate::domain::RateLimitDecision> {
            unreachable!("validate_access_token must not consult the rate limiter")
        }

        async fn check(
            &self,
            _: &crate::domain::RateLimitKey,
        ) -> Result<crate::domain::RateLimitDecision> {
            unreachable!("validate_access_token must not consult the rate limiter")
        }

        async fn consume(
            &self,
            _: &crate::domain::RateLimitKey,
        ) -> Result<crate::domain::RateLimitDecision> {
            unreachable!("validate_access_token must not consult the rate limiter")
        }
    }

    struct NeverTouchedProvider;

    #[async_trait]
    impl IdentityProvider for NeverTouchedProvider {
        async fn exchange_code(&self, _: &str, _: &str) -> Result<ProviderTokens> {
            unreachable!("validate_access_token must not talk to providers")
        }
        async fn validate_id_token(&self, _: &str) -> Result<IdentityClaims> {
            unreachable!("validate_access_token must not validate provider tokens")
        }
        async fn revoke_token(&self, _: &str) -> Result<()> {
            unreachable!("validate_access_token must not revoke at providers")
        }
        fn client_id(&self) -> &str {
            unreachable!("validate_access_token must not read provider client ids")
        }
        fn authorization_url(&self, _: &str, _: &str, _: &str) -> Result<String> {
            unreachable!("validate_access_token must not build upstream redirects")
        }
        fn provider_id(&self) -> &str {
            "never"
        }
    }

    fn test_config() -> Config {
        let mut raw: RawConfig = toml::from_str(include_str!("../../../../config/default.toml"))
            .expect("default config should deserialize");
        raw.server.issuer = "https://auth.test.com".to_string();
        raw.token.audience = "https://api.test.com".to_string();
        Config::resolve(raw).expect("test config should resolve")
    }

    fn test_service() -> AppService {
        AppService::new(
            Box::new(NeverTouchedStore),
            Box::new(NeverTouchedStore),
            Box::new(ToyKeyManager),
            Box::new(NeverTouchedAuditLog),
            Box::new(NeverTouchedUserSync),
            Box::new(NeverTouchedRateLimiter),
            HashMap::from([("never".to_string(), Box::new(NeverTouchedProvider) as _)]),
            Box::new(NeverTouchedClientResolver),
            test_config(),
        )
    }

    /// Sign arbitrary header/payload JSON with the service's own key manager,
    /// exactly as minting does, so mutations below isolate one check each.
    async fn signed_token(svc: &AppService, header: &Value, payload: &Value) -> String {
        let header_b64 =
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(header).expect("header serializes"));
        let payload_b64 =
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).expect("payload serializes"));
        let signing_input = format!("{}.{}", header_b64, payload_b64);
        let signature = svc
            .keys
            .sign(signing_input.as_bytes())
            .await
            .expect("signing succeeds");
        format!("{}.{}", signing_input, URL_SAFE_NO_PAD.encode(signature))
    }

    async fn valid_token(svc: &AppService, now: i64) -> String {
        signed_token(svc, &valid_header(), &valid_claims(now)).await
    }

    /// Canonical valid claims at `now`, matching `test_config`.
    fn valid_claims(now: i64) -> Value {
        json!({
            "sub": "usr_test",
            "iss": "https://auth.test.com",
            "aud": "https://api.test.com",
            "iat": now,
            "exp": now + 900,
            "sid": "a".repeat(64),
        })
    }

    /// Header exactly as the service mints it.
    fn valid_header() -> Value {
        json!({"alg": "EdDSA", "typ": ACCESS_TOKEN_TYP, "kid": "test-key-1"})
    }

    /// Flip the final character of the token while keeping every segment
    /// decodable, so the mutation reaches the verification check instead of
    /// dying at base64 decode.
    fn corrupt_signature(token: &str) -> String {
        let mut corrupted = token.to_string();
        let last = corrupted.pop().expect("token ends with signature data");
        corrupted.push(if last == 'A' { 'B' } else { 'A' });
        assert_ne!(corrupted, token, "the mutation must alter the token");
        corrupted
    }

    #[tokio::test]
    async fn accepts_a_correctly_signed_current_token() {
        let svc = test_service();
        let now = Timestamp::now().as_second();

        let claims = svc
            .validate_access_token(&valid_token(&svc, now).await)
            .await
            .expect("a well-formed current token must validate");

        assert_eq!(claims.sub, "usr_test");
        assert_eq!(claims.sid, "a".repeat(64));
        assert_eq!(claims.iss, "https://auth.test.com");
        assert_eq!(claims.aud, "https://api.test.com");
        assert_eq!(claims.exp, (now + 900) as u64);
    }

    #[tokio::test]
    async fn rejects_non_three_segment_shapes_as_malformed() {
        let svc = test_service();

        let bad_shapes = ["", "only-one", "two.segments", "a.b.c.d", "a..c.d", "a.b."];
        for shape in bad_shapes {
            let err = svc
                .validate_access_token(shape)
                .await
                .expect_err("a malformed shape must be rejected");
            assert_eq!(
                err, REASON_MALFORMED,
                "shape {shape:?} must report malformed"
            );
        }

        // Non-base64url content fails decode cleanly rather than panicking.
        let err = svc
            .validate_access_token("!!not-base64!!.e30.e30")
            .await
            .expect_err("an undecodable header must be rejected");
        assert_eq!(err, REASON_MALFORMED);
    }

    #[tokio::test]
    async fn rejects_a_header_typ_other_than_at_jwt() {
        let svc = test_service();
        let now = Timestamp::now().as_second();

        // Correctly signed generic-JWT header: the type pin fires.
        let token = signed_token(
            &svc,
            &json!({"alg": "EdDSA", "typ": "JWT", "kid": "test-key-1"}),
            &valid_claims(now),
        )
        .await;
        let err = svc
            .validate_access_token(&token)
            .await
            .expect_err("a generic JWT typ must not validate as an access token");
        assert_eq!(err, REASON_WRONG_TYPE);

        // A header missing `typ` entirely is a typed-header parse failure,
        // not an optional read.
        let token = signed_token(
            &svc,
            &json!({"alg": "EdDSA", "kid": "test-key-1"}),
            &valid_claims(now),
        )
        .await;
        let err = svc
            .validate_access_token(&token)
            .await
            .expect_err("a header without typ must be rejected");
        assert_eq!(err, REASON_WRONG_TYPE);
    }

    #[tokio::test]
    async fn rejects_headers_pinned_to_other_keys_or_algorithms() {
        let svc = test_service();
        let now = Timestamp::now().as_second();

        let token = signed_token(
            &svc,
            &json!({"alg": "EdDSA", "typ": ACCESS_TOKEN_TYP, "kid": "other-key"}),
            &valid_claims(now),
        )
        .await;
        let err = svc
            .validate_access_token(&token)
            .await
            .expect_err("an unknown kid must be rejected");
        assert_eq!(err, REASON_WRONG_KEY);

        // Right key metadata shape, wrong algorithm family.
        let token = signed_token(
            &svc,
            &json!({"alg": "HS256", "typ": ACCESS_TOKEN_TYP, "kid": "test-key-1"}),
            &valid_claims(now),
        )
        .await;
        let err = svc
            .validate_access_token(&token)
            .await
            .expect_err("a foreign algorithm must be rejected");
        assert_eq!(err, REASON_WRONG_KEY);

        // A header without `kid` never parses as this service's typed
        // access-token header, so it lands in the same fixed bucket as the
        // other header-shape failures.
        let token = signed_token(
            &svc,
            &json!({"alg": "EdDSA", "typ": ACCESS_TOKEN_TYP}),
            &valid_claims(now),
        )
        .await;
        let err = svc
            .validate_access_token(&token)
            .await
            .expect_err("a header without kid must be rejected");
        assert_eq!(err, REASON_WRONG_TYPE);
    }

    #[tokio::test]
    async fn rejects_tampered_payloads_and_forged_signatures() {
        let svc = test_service();
        let now = Timestamp::now().as_second();

        // A payload modified after signing no longer matches the signature
        // computed over the original bytes.
        let legit = signed_token(&svc, &valid_header(), &valid_claims(now)).await;
        let parts: Vec<&str> = legit.split('.').collect();
        let attacker_payload = URL_SAFE_NO_PAD.encode(
            json!({
                "sub": "usr_attacker",
                "iss": "https://auth.test.com",
                "aud": "https://api.test.com",
                "iat": now,
                "exp": now + 900,
                "sid": "b".repeat(64),
            })
            .to_string(),
        );
        let forged = format!("{}.{}.{}", parts[0], attacker_payload, parts[2]);
        let err = svc
            .validate_access_token(&forged)
            .await
            .expect_err("a tampered payload must fail signature verification");
        assert_eq!(err, REASON_BAD_SIGNATURE);

        // An intact-shape token whose signature was flipped also fails.
        let err = svc
            .validate_access_token(&corrupt_signature(&legit))
            .await
            .expect_err("a corrupted signature must fail verification");
        assert_eq!(err, REASON_BAD_SIGNATURE);
    }

    #[tokio::test]
    async fn rejects_missing_required_registered_claims() {
        let svc = test_service();
        let now = Timestamp::now().as_second();

        let mut no_exp = valid_claims(now);
        no_exp
            .as_object_mut()
            .expect("claims are an object")
            .remove("exp")
            .expect("exp was present to remove");
        let token = signed_token(&svc, &valid_header(), &no_exp).await;
        let err = svc
            .validate_access_token(&token)
            .await
            .expect_err("missing exp must be a parse failure, not an omitted check");
        assert_eq!(err, REASON_INVALID_CLAIMS);

        let mut no_sid = valid_claims(now);
        no_sid
            .as_object_mut()
            .expect("claims are an object")
            .remove("sid")
            .expect("sid was present to remove");
        let token = signed_token(&svc, &valid_header(), &no_sid).await;
        let err = svc
            .validate_access_token(&token)
            .await
            .expect_err("missing sid must be a parse failure");
        assert_eq!(err, REASON_INVALID_CLAIMS);
    }

    #[tokio::test]
    async fn rejects_foreign_issuer_and_audience() {
        let svc = test_service();
        let now = Timestamp::now().as_second();

        let mut foreign_iss = valid_claims(now);
        foreign_iss["iss"] = json!("https://evil.example.com");
        let token = signed_token(&svc, &valid_header(), &foreign_iss).await;
        let err = svc
            .validate_access_token(&token)
            .await
            .expect_err("a sibling deployment's issuer must be rejected");
        assert_eq!(err, REASON_WRONG_ISSUER);

        let mut foreign_aud = valid_claims(now);
        foreign_aud["aud"] = json!("https://other-api.example.com");
        let token = signed_token(&svc, &valid_header(), &foreign_aud).await;
        let err = svc
            .validate_access_token(&token)
            .await
            .expect_err("a mismatched audience must be rejected");
        assert_eq!(err, REASON_WRONG_AUDIENCE);
    }

    #[tokio::test]
    async fn rejects_expired_beyond_skew_but_accepts_exact_skew_edge() {
        let svc = test_service();
        let now = Timestamp::now().as_second();

        let mut boundary = valid_claims(now);
        boundary["exp"] = json!((now - CLOCK_SKEW_SECS) as u64);
        let token = signed_token(&svc, &valid_header(), &boundary).await;
        svc.validate_access_token(&token)
            .await
            .expect("expiry exactly at the skew edge is still inside the window");

        let mut past_edge = valid_claims(now);
        past_edge["exp"] = json!((now - CLOCK_SKEW_SECS - 1) as u64);
        let token = signed_token(&svc, &valid_header(), &past_edge).await;
        let err = svc
            .validate_access_token(&token)
            .await
            .expect_err("one second past the skew edge the token is expired");
        assert_eq!(err, REASON_EXPIRED);
    }

    #[tokio::test]
    async fn rejects_future_iat_beyond_skew_but_accepts_exact_skew_edge() {
        let svc = test_service();
        let now = Timestamp::now().as_second();

        let mut boundary = valid_claims(now);
        boundary["iat"] = json!((now + CLOCK_SKEW_SECS) as u64);
        let token = signed_token(&svc, &valid_header(), &boundary).await;
        svc.validate_access_token(&token)
            .await
            .expect("iat exactly at the skew edge is tolerated");

        let mut past_edge = valid_claims(now);
        past_edge["iat"] = json!((now + CLOCK_SKEW_SECS + 1) as u64);
        let token = signed_token(&svc, &valid_header(), &past_edge).await;
        let err = svc
            .validate_access_token(&token)
            .await
            .expect_err("iat one second past the skew edge is future-dated");
        assert_eq!(err, REASON_FUTURE_ISSUED_AT);
    }

    #[tokio::test]
    async fn optional_nbf_is_checked_with_the_same_skew_window() {
        let svc = test_service();
        let now = Timestamp::now().as_second();

        let mut boundary = valid_claims(now);
        boundary["nbf"] = json!((now + CLOCK_SKEW_SECS) as u64);
        let token = signed_token(&svc, &valid_header(), &boundary).await;
        svc.validate_access_token(&token)
            .await
            .expect("nbf exactly at the skew edge is tolerated");

        let mut past_edge = valid_claims(now);
        past_edge["nbf"] = json!((now + CLOCK_SKEW_SECS + 1) as u64);
        let token = signed_token(&svc, &valid_header(), &past_edge).await;
        let err = svc
            .validate_access_token(&token)
            .await
            .expect_err("nbf one second past the skew edge means not yet valid");
        assert_eq!(err, REASON_NOT_YET_VALID);

        // A present-but-non-numeric nbf is rejected even though the typed
        // required claims above it succeeded.
        let mut garbage = valid_claims(now);
        garbage["nbf"] = json!("yesterday");
        let token = signed_token(&svc, &valid_header(), &garbage).await;
        let err = svc
            .validate_access_token(&token)
            .await
            .expect_err("a non-numeric nbf must be rejected");
        assert_eq!(err, REASON_INVALID_CLAIMS);

        // And a long-past nbf simply does not obstruct validity.
        let mut historical = valid_claims(now);
        historical["nbf"] = json!((now - 3600) as u64);
        let token = signed_token(&svc, &valid_header(), &historical).await;
        svc.validate_access_token(&token)
            .await
            .expect("a historical nbf does not invalidate the token");
    }

    #[tokio::test]
    async fn rejects_blank_subject_and_blank_session_identifiers() {
        let svc = test_service();
        let now = Timestamp::now().as_second();

        let mut blank_sub = valid_claims(now);
        blank_sub["sub"] = json!("   ");
        let token = signed_token(&svc, &valid_header(), &blank_sub).await;
        let err = svc
            .validate_access_token(&token)
            .await
            .expect_err("a whitespace-only subject must be rejected");
        assert_eq!(err, REASON_BLANK_SUBJECT);

        let mut blank_sid = valid_claims(now);
        blank_sid["sid"] = json!("");
        let token = signed_token(&svc, &valid_header(), &blank_sid).await;
        let err = svc
            .validate_access_token(&token)
            .await
            .expect_err("an empty session identifier must be rejected");
        assert_eq!(err, REASON_BLANK_SESSION);
    }

    /// The port's default `recount_users`, which the SQL stores use, has
    /// nothing to recount: in either mode it answers `complete` without
    /// touching the store (every other method of this store panics).
    #[tokio::test]
    async fn the_default_recount_is_complete_in_either_mode_and_reads_nothing() {
        use crate::domain::{UserRecount, UserRecountMode, UserRecountState};
        for mode in [UserRecountMode::Continue, UserRecountMode::Start] {
            let step = UserRepository::recount_users(&NeverTouchedStore, mode)
                .await
                .expect("the default recount");
            assert_eq!(
                step,
                UserRecount {
                    state: UserRecountState::Complete,
                    examined: 0,
                    counted: 0,
                },
                "{mode:?}"
            );
        }
    }
}
