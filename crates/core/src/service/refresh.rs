use std::collections::HashMap;

use crate::time::{SignedDuration, Timestamp};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::config::MAX_REFRESH_ROTATION_GRACE_SECS;
use crate::domain::{
    is_valid_family_id, new_family_id, parse_scope_list, scopes_subset, session_id_for_family,
    AuditEventType, AuditFailure, AuditOutcome, AuditSeverity, AuthenticationKind, ClientAddr,
    RefreshResolution, SecurityEvent, Session, SessionKind, TokenResponse, User, UserStatus,
};
use crate::error::{Error, Result};
use crate::service::{create_audit_event, AppService};

/// Reason string carried by every unknown-token refusal — and, deliberately,
/// by the reuse refusal too: telling a presenter that they tripped the reuse
/// detector tells an attacker exactly when to stop. Centralized as a constant
/// so the two branches cannot drift apart.
const UNKNOWN_REFRESH_TOKEN_REASON: &str = "unknown refresh token";

/// Reason string for a live generation whose family's absolute deadline has
/// passed. Rotation never moves `expires_at`, so this is the one refusal a
/// legitimate holder can hit by waiting.
const EXPIRED_REFRESH_TOKEN_REASON: &str = "refresh token expired";

/// Reason string when the session's user no longer resolves.
const MISSING_USER_REASON: &str = "user not found";

/// Length in hex characters of a SHA-256 digest (32 bytes → 64 hex chars).
/// Named so the hashing postcondition asserts its bound instead of embedding
/// a magic number.
const REFRESH_HASH_HEX_LEN: usize = 64;

/// Entropy, in bytes, of every minted refresh token (256-bit). Named per the
/// limits rule so the mint site documents its bound.
const REFRESH_TOKEN_BYTES: usize = 32;

#[derive(Default)]
pub struct RefreshRequest {
    pub refresh_token: String,
    /// Client address with the provenance the server's audit-context middleware
    /// resolved it from (`Peer`/`Forwarded`/`Unknown`), carried so the flow's
    /// audit events record the true `ip_address_source`. Defaults to `Unknown`.
    pub client_addr: ClientAddr,
    /// Client `User-Agent` header, extracted by the server's audit-context
    /// middleware.
    pub user_agent: Option<String>,
    /// Client-supplied device identifier (`X-Device-Id`), extracted by the
    /// server's audit-context middleware.
    pub device_id: Option<String>,
    /// RFC 8707 resource indicator. When present it must equal the family's
    /// bound audience exactly.
    pub resource: Option<String>,
    /// OAuth 2.1 client identifier: required (and must match) for an
    /// `oauth_client` family, refused for a `first_party` family.
    pub client_id: Option<String>,
    /// Space-delimited requested scopes (RFC 6749 §6): narrows only the
    /// minted access token, never the family's stored grant.
    pub scope: Option<String>,
}

/// Static reasons for the binding refusals of refresh step 5. Each is an
/// internal diagnostic only; the client sees the error variant's fixed
/// description.
const RESOURCE_MISMATCH_REASON: &str = "resource does not match the session audience";
const RESOURCE_REMOVED_REASON: &str = "session resource profile is not configured";
const CLIENT_ID_FORBIDDEN_REASON: &str = "client_id is not accepted for a first-party session";
const CLIENT_ID_MISMATCH_REASON: &str = "client_id does not match the session client";
const SCOPE_MALFORMED_REASON: &str = "malformed scope parameter";
const SCOPE_EXCEEDS_REASON: &str = "requested scope exceeds the grantable scopes";
const OAUTH21_DISABLED_REASON: &str = "the OAuth 2.1 authorization server is disabled";

impl AppService {
    /// Redeem a refresh token.
    ///
    /// Redemption is a state transition, classified by the store port and
    /// decided here (the port classifies; core owns policy):
    ///
    /// - **Unknown** → refused exactly as before (`ValidationFailed` at
    ///   Debug, then `InvalidToken`).
    /// - **Live** → rotate: expiry/user gates run *before* any write, the
    ///   replacement mints through the port's atomic compare-and-swap, and a
    ///   losing CAS refuses generically without revoking anything.
    /// - **Superseded or Retired, within the configured grace period** → rotate
    ///   from the family's current live generation, however often the token was
    ///   used and the session was refreshed since. If the session has ended,
    ///   refuse like an unknown token: a token in its grace period is no sign
    ///   of theft.
    /// - **Superseded or Retired, after that** → reuse: revoke only that
    ///   family, emit `RefreshTokenReuse` at Warning with
    ///   `{family_id, sessions_revoked}`, and return the same unknown-token
    ///   error the presenter would get for a hash that never existed.
    ///
    /// The grace period of a token runs from its own replacement, and no later
    /// use extends it. So of two parties that hold tokens of one session, each
    /// has to refresh within the grace period after the other one did, or its
    /// next refresh is reuse.
    ///
    /// With `[token] refresh_rotation = false` nothing is minted or retired:
    /// leftover retirement classifications are treated as unknown (refused,
    /// no alarm, no revocation) because the switch disables the response along
    /// with the rotation.
    pub async fn refresh(&self, request: RefreshRequest) -> Result<TokenResponse> {
        // Precondition: an empty presented token is a caller bug further up
        // the stack (the HTTP form field is required) — refuse loudly here.
        assert!(
            !request.refresh_token.is_empty(),
            "refresh: presented refresh token must not be empty"
        );

        // 1. Hash the presented token; the digest length postcondition pairs
        // with the store-side lookups that key on it.
        let token_hash = hex::encode(Sha256::digest(request.refresh_token.as_bytes()));
        assert_eq!(
            token_hash.len(),
            REFRESH_HASH_HEX_LEN,
            "refresh: SHA-256 hex digest must be {REFRESH_HASH_HEX_LEN} characters"
        );

        // The grace period is compared with this, so a token that arrives in time
        // is not taken for a stolen one because its lookup was slow.
        let arrived = Timestamp::now();
        let resolution = self.session_repo.resolve_refresh_token(&token_hash).await?;

        if !self.config.token.refresh_rotation {
            return self.refresh_without_rotation(resolution, &request).await;
        }

        let grace_secs = self.rotation_grace_secs()?;
        match resolution {
            RefreshResolution::Unknown => {
                self.refuse_with_validation_failed(UNKNOWN_REFRESH_TOKEN_REASON, None, &request)
                    .await
            }
            RefreshResolution::Live(session) => {
                self.rotate_and_respond(session, false, &request).await
            }
            RefreshResolution::Superseded { live, retired_at }
                if Self::within_grace(retired_at, grace_secs, arrived) =>
            {
                self.rotate_and_respond(live, true, &request).await
            }
            // Replaced more than once, so the lookup does not name the live
            // generation.
            RefreshResolution::Retired {
                family_id,
                user_id,
                retired_at,
            } if Self::within_grace(retired_at, grace_secs, arrived) => {
                let session_id = session_id_for_family(&family_id);
                match self.find_live_session(&user_id, &session_id).await? {
                    Some(live) => self.rotate_and_respond(live, true, &request).await,
                    None => {
                        self.refuse_with_validation_failed(
                            UNKNOWN_REFRESH_TOKEN_REASON,
                            Some(user_id),
                            &request,
                        )
                        .await
                    }
                }
            }
            RefreshResolution::Superseded { live, .. } => {
                self.revoke_family_for_reuse(&live.family_id, &live.user_id, &request)
                    .await
            }
            RefreshResolution::Retired {
                family_id, user_id, ..
            } => {
                self.revoke_family_for_reuse(&family_id, &user_id, &request)
                    .await
            }
        }
    }

    /// Parse the configured grace window in seconds. Startup validation
    /// already bounds it to `(0, MAX_REFRESH_ROTATION_GRACE_SECS]`; the
    /// assertions re-check that invariant at the point of use rather than
    /// trusting config that tests may have built by hand.
    pub(crate) fn rotation_grace_secs(&self) -> Result<u64> {
        let secs = self.config.token.refresh_rotation_grace.as_secs();
        assert!(
            secs > 0 && secs <= MAX_REFRESH_ROTATION_GRACE_SECS,
            "refresh grace {}s must be within (0, {MAX_REFRESH_ROTATION_GRACE_SECS}] after validation",
            secs
        );
        Ok(secs)
    }

    /// Whether a retirement record's `retired_at` grants grace at `at`. A
    /// slightly-future `retired_at` (clock jitter between writer and reader)
    /// compares as inside the window, which is the safe direction: the record
    /// is brand-new, not stale.
    pub(crate) fn within_grace(retired_at: Timestamp, grace_secs: u64, at: Timestamp) -> bool {
        let window = SignedDuration::from_secs(grace_secs as i64);
        at - retired_at <= window
    }

    /// Shared refusal path for unknown / expired / missing-user / disabled-
    /// mode retired presentations: one `ValidationFailed` audit at Debug
    /// (below the default emit threshold), then `InvalidToken` carrying the
    /// given reason. Always returns `Err`.
    async fn refuse_with_validation_failed<T>(
        &self,
        reason: &str,
        actor: Option<String>,
        request: &RefreshRequest,
    ) -> Result<T> {
        assert!(
            !reason.is_empty(),
            "refresh refusal must always carry a reason"
        );
        self.emit_audit(create_audit_event(
            AuditEventType::ValidationFailed,
            AuditSeverity::Debug,
            AuditOutcome::Failure(AuditFailure::AuthenticationFailed),
            actor,
            None,
            request.client_addr.clone(),
            request.user_agent.clone(),
        ))
        .await?;
        Err(Error::InvalidToken {
            reason: reason.to_string(),
        })
    }

    /// The reuse branch. Revocation runs **before** the emission so a blocking
    /// audit failure cannot leave the family alive (the emission error then
    /// propagates and fails the request), and the returned error is
    /// byte-identical to the unknown-token refusal so the response does not
    /// tell the presenter that an alarm fired. Always returns `Err`.
    async fn revoke_family_for_reuse(
        &self,
        family_id: &str,
        user_id: &str,
        request: &RefreshRequest,
    ) -> Result<TokenResponse> {
        assert!(
            is_valid_family_id(family_id),
            "reuse revocation requires a well-formed family id, got {family_id:?}"
        );
        assert!(
            !user_id.is_empty(),
            "reuse revocation requires the family's user id"
        );

        let sessions_revoked = self.session_repo.revoke_family(user_id, family_id).await?;

        // Detail carries correlation data only — never a token hash or digest.
        let detail: HashMap<String, Value> = HashMap::from([
            ("family_id".to_string(), Value::from(family_id)),
            (
                "sessions_revoked".to_string(),
                Value::from(sessions_revoked),
            ),
        ]);
        assert!(
            !detail
                .values()
                .any(|v| v.as_str().is_some_and(|s| s.len() == REFRESH_HASH_HEX_LEN)),
            "audit detail must never carry a token-hash-shaped value"
        );
        // Reuse is a security outcome: emit on the mandatory channel
        // (`emit_threshold`-immune, `audit.durability`-governed), byte-compatible
        // with the previous best-effort event (`refresh_token_reuse`, warning,
        // outcome `success`, detail `{family_id, sessions_revoked}`) — only the
        // channel changes. Revocation already ran above, so a durability-enforced
        // emission failure cannot leave the reused family alive.
        self.emit_security_event_with_detail(
            SecurityEvent::RefreshTokenReuse,
            AuditOutcome::Success,
            Some(user_id.to_string()),
            None,
            request.client_addr.clone(),
            request.user_agent.clone(),
            detail,
        )
        .await?;

        // Postcondition of the indistinguishability rule: the reuse refusal
        // must carry exactly the unknown-token reason string.
        let err = Error::InvalidToken {
            reason: UNKNOWN_REFRESH_TOKEN_REASON.to_string(),
        };
        assert!(
            matches!(&err, Error::InvalidToken { reason } if reason == UNKNOWN_REFRESH_TOKEN_REASON),
            "reuse must be indistinguishable from an unknown token"
        );
        Err(err)
    }

    /// Step 5: audience, client, resource, and scope binding, evaluated before
    /// any user lookup or store write. Returns the effective scopes for the
    /// minted access token. Every refusal emits the mandatory
    /// `AuthenticationFailed` security event (`ValidationFailed` at Warning)
    /// and never rotates the family.
    async fn check_refresh_binding(
        &self,
        session: &Session,
        request: &RefreshRequest,
    ) -> Result<Vec<String>> {
        match self.evaluate_refresh_binding(session, request) {
            Ok(effective_scopes) => Ok(effective_scopes),
            Err(err) => {
                self.emit_security_event(
                    SecurityEvent::AuthenticationFailed,
                    AuditOutcome::Failure(AuditFailure::AuthenticationFailed),
                    Some(session.user_id.clone()),
                    None,
                    request.client_addr.clone(),
                    request.user_agent.clone(),
                )
                .await?;
                Err(err)
            }
        }
    }

    /// The pure decision behind [`Self::check_refresh_binding`].
    fn evaluate_refresh_binding(
        &self,
        session: &Session,
        request: &RefreshRequest,
    ) -> Result<Vec<String>> {
        // Disabling the authorization server stops `oauth_client` families
        // from refreshing without rotating or revoking them, so a later
        // re-enable resumes them.
        if session.session_kind == SessionKind::OauthClient && !self.config.oauth21.enabled {
            return Err(Error::InvalidToken {
                reason: OAUTH21_DISABLED_REASON.to_string(),
            });
        }
        let family_audience = session.effective_audience(self.config.token.audience.as_str());
        if request
            .resource
            .as_deref()
            .is_some_and(|resource| resource != family_audience)
        {
            return Err(Error::InvalidTarget {
                reason: RESOURCE_MISMATCH_REASON.to_string(),
            });
        }

        let grantable_scopes: Vec<String> = match session.session_kind {
            SessionKind::FirstParty => {
                if request.client_id.is_some() {
                    return Err(Error::InvalidGrant {
                        reason: CLIENT_ID_FORBIDDEN_REASON.to_string(),
                    });
                }
                session.scopes.clone()
            }
            SessionKind::OauthClient => {
                let client_matches = matches!(
                    (request.client_id.as_deref(), session.client_id.as_deref()),
                    (Some(presented), Some(bound)) if !bound.is_empty() && presented == bound
                );
                if !client_matches {
                    return Err(Error::InvalidGrant {
                        reason: CLIENT_ID_MISMATCH_REASON.to_string(),
                    });
                }
                // A profile removed from configuration fails closed; an empty
                // stored audience (malformed row) can match no profile.
                let Some((_, resource)) = self.config.oauth21.find_resource_by_uri(family_audience)
                else {
                    return Err(Error::InvalidTarget {
                        reason: RESOURCE_REMOVED_REASON.to_string(),
                    });
                };
                session
                    .scopes
                    .iter()
                    .filter(|scope| resource.scopes.contains(scope))
                    .cloned()
                    .collect()
            }
        };

        match request.scope.as_deref() {
            None => Ok(grantable_scopes),
            Some(raw) => {
                let requested = parse_scope_list(raw).map_err(|_| Error::InvalidScope {
                    reason: SCOPE_MALFORMED_REASON.to_string(),
                })?;
                if !scopes_subset(&requested, &grantable_scopes) {
                    return Err(Error::InvalidScope {
                        reason: SCOPE_EXCEEDS_REASON.to_string(),
                    });
                }
                Ok(requested)
            }
        }
    }

    /// Mint the next generation of `live`'s family. The replacement inherits
    /// everything identifying the sign-in — user, provider, device context,
    /// `created_at`, and the absolute `expires_at` — and advances the
    /// generation by exactly one. A pre-rotation legacy row (empty-string
    /// family sentinel) gets a freshly minted family on its first redemption:
    /// adapters never synthesize families, the caller does.
    fn mint_replacement(&self, live: &Session) -> Result<(String, Session)> {
        assert!(
            !live.refresh_token_hash.expose().is_empty(),
            "mint_replacement: live generation must carry a hash"
        );

        let raw_token = URL_SAFE_NO_PAD.encode(rand::random::<[u8; REFRESH_TOKEN_BYTES]>());
        let token_hash = hex::encode(Sha256::digest(raw_token.as_bytes()));
        assert_eq!(token_hash.len(), REFRESH_HASH_HEX_LEN);
        assert!(
            token_hash != *live.refresh_token_hash.expose(),
            "a fresh 256-bit generation colliding with the presented hash is a programmer error"
        );

        // Legacy rows read Live with the empty-string sentinel; enabled
        // rotation replaces it with a caller-minted well-formed family id.
        let family_id = if live.family_id.is_empty() {
            new_family_id()
        } else {
            live.family_id.clone()
        };
        assert!(
            is_valid_family_id(&family_id),
            "mint_replacement: replacement family {family_id:?} must be well-formed"
        );

        let replacement = Session {
            user_id: live.user_id.clone(),
            refresh_token_hash: crate::secret::Secret::new(token_hash),
            family_id,
            generation: live.generation + 1,
            provider: live.provider.clone(),
            expires_at: live.expires_at,
            rotated_at: Some(Timestamp::now()),
            device_id: live.device_id.clone(),
            user_agent: live.user_agent.clone(),
            ip_address: live.ip_address.clone(),
            location: live.location.clone(),
            // The family binding is immutable and inherited unchanged; a
            // first-party audience is written as the current effective value,
            // which also materializes a legacy empty one.
            session_kind: live.session_kind,
            audience: live
                .effective_audience(self.config.token.audience.as_str())
                .to_string(),
            client_id: live.client_id.clone(),
            client_name: live.client_name.clone(),
            scopes: live.scopes.clone(),
            created_at: live.created_at,
        };

        // Paired postconditions: rotation never slides the absolute deadline
        // nor re-dates the sign-in — recomputing either would convert a
        // bounded session into an unbounded one.
        assert_eq!(
            replacement.expires_at, live.expires_at,
            "replacement must inherit the family's absolute expires_at unchanged"
        );
        assert_eq!(
            replacement.created_at, live.created_at,
            "replacement must inherit the family's original created_at"
        );

        Ok((raw_token, replacement))
    }

    /// Rotate from the live generation and respond with the replacement.
    ///
    /// Ordering matters and matches the source spec: resolve → reuse check →
    /// expiry gate → user gate → mint → sign → atomic swap → audit → respond,
    /// so a suspended user or expired family is turned away before any write,
    /// and a signing failure (a KMS outage, a missing permission) leaves the
    /// presented token as it was: live, or replaced and in the same grace
    /// period. Swapping first would retire a token whose replacement the
    /// client never receives, and a retry after the grace period would then
    /// read as reuse and revoke the family.
    async fn rotate_and_respond(
        &self,
        live: Session,
        via_grace: bool,
        request: &RefreshRequest,
    ) -> Result<TokenResponse> {
        assert!(
            !live.refresh_token_hash.expose().is_empty(),
            "rotate_and_respond: live generation must carry a hash"
        );

        // Expiry gate before any write: the family deadline is absolute.
        if live.expires_at < Timestamp::now() {
            return self
                .refuse_with_validation_failed(
                    EXPIRED_REFRESH_TOKEN_REASON,
                    Some(live.user_id.clone()),
                    request,
                )
                .await;
        }

        // Audience, client, resource, and scope binding before any user
        // lookup or write.
        let effective_scopes = self.check_refresh_binding(&live, request).await?;

        // User gates before any write.
        let user = match self.user_repo.get_user_by_id(&live.user_id).await? {
            Some(user) => user,
            None => {
                return self
                    .refuse_with_validation_failed(
                        MISSING_USER_REASON,
                        Some(live.user_id.clone()),
                        request,
                    )
                    .await
            }
        };
        if user.status != UserStatus::Active {
            // Suspension is a security outcome: emit on the mandatory channel so
            // no configured `emit_threshold` can drop it and a sink failure
            // follows `audit.durability` (the same shape the exchange flow's
            // terminal mapping produces).
            self.emit_security_event(
                SecurityEvent::PrincipalSuspended,
                AuditOutcome::Failure(AuditFailure::PrincipalSuspended),
                Some(user.id.clone()),
                None,
                request.client_addr.clone(),
                request.user_agent.clone(),
            )
            .await?;
            return Err(Error::UserSuspended { user_id: user.id });
        }

        let (raw_token, replacement) = self.mint_replacement(&live)?;

        // Sign before the swap. The sid names the family this rotation
        // serves; the mint postcondition guarantees it is well-formed here.
        // The token leaves this function only if the swap below wins.
        debug_assert!(is_valid_family_id(&replacement.family_id));
        let (access_token, expires_in) = self
            .build_access_token(&user, &replacement, &effective_scopes)
            .await?;

        // One atomic compare-and-swap conditioned on the live generation and
        // its stored scopes. A `false` return means a concurrent redemption
        // or scope narrowing won: refuse without revoking or alarming — on a
        // redemption the loser's retry lands on the grace path; on a
        // narrowing the retry reads the narrowed scopes. The access token
        // signed above is dropped unreturned.
        let won = self
            .session_repo
            .rotate_refresh_token(live.refresh_token_hash.expose(), &replacement)
            .await?;
        if !won {
            return self
                .refuse_with_validation_failed(
                    UNKNOWN_REFRESH_TOKEN_REASON,
                    Some(user.id.clone()),
                    request,
                )
                .await;
        }

        self.audit_successful_refresh(&user.id, &replacement, via_grace, request)
            .await?;

        Ok(TokenResponse {
            access_token,
            refresh_token: Some(crate::secret::Secret::new(raw_token)),
            token_type: "Bearer".to_string(),
            expires_in,
            scope: response_scope(&replacement, &effective_scopes),
        })
    }

    /// The rotation-disabled flow: steps 1–2, 4, 5 and the signing/audit tail
    /// only, with a second look at the user and the session in between. Nothing
    /// is minted, nothing is retired, and the response carries no refresh token.
    /// Leftover retirement classifications from a rotation-enabled period
    /// resolve as unknown: refused, but silent — no alarm, no revocation.
    async fn refresh_without_rotation(
        &self,
        resolution: RefreshResolution,
        request: &RefreshRequest,
    ) -> Result<TokenResponse> {
        let session = match resolution {
            RefreshResolution::Live(session) => session,
            RefreshResolution::Unknown
            | RefreshResolution::Superseded { .. }
            | RefreshResolution::Retired { .. } => {
                return self
                    .refuse_with_validation_failed(UNKNOWN_REFRESH_TOKEN_REASON, None, request)
                    .await;
            }
        };

        assert!(
            !session.refresh_token_hash.expose().is_empty(),
            "refresh_without_rotation: stored session must carry a hash"
        );

        // Public OAuth 2.1 clients must rotate (OAuth 2.1 §4.3.1). Config
        // validation refuses `oauth21.enabled` with rotation off; a `Config`
        // built any other way fails closed here rather than handing a public
        // client a reusable refresh token. (With the server disabled, the
        // binding check below refuses the family as `InvalidToken`.)
        if session.session_kind == SessionKind::OauthClient && self.config.oauth21.enabled {
            return Err(Error::ConfigError {
                detail: "token.refresh_rotation = false cannot serve oauth_client sessions"
                    .to_string(),
            });
        }

        if session.expires_at < Timestamp::now() {
            return self
                .refuse_with_validation_failed(
                    EXPIRED_REFRESH_TOKEN_REASON,
                    Some(session.user_id.clone()),
                    request,
                )
                .await;
        }

        // Binding checks are enforced identically with rotation disabled.
        let effective_scopes = self.check_refresh_binding(&session, request).await?;

        let user = self.user_repo.get_user_by_id(&session.user_id).await?;
        let user = self.require_active_user(user, &session, request).await?;

        // The sid names the family the session already belongs to. A
        // pre-rotation legacy row carries the empty-string sentinel here:
        // minting a family would be rotation work, which this switch is off,
        // so the token is issued with an unusable sid and fails closed at
        // consumption time — the same posture as any hash-form sid.
        debug_assert!(session.family_id.is_empty() || is_valid_family_id(&session.family_id));
        let (access_token, expires_in) = self
            .build_access_token(&user, &session, &effective_scopes)
            .await?;

        // Look again, because the session may have ended, or the user may have
        // been suspended or deleted, while the token was being signed. With
        // rotation, the swap fails if the session has ended; this flow writes
        // nothing.
        //
        // The session alone would miss a suspension that has written the status
        // and has not revoked the sessions, because it failed there or is still
        // running, and that nobody has repeated yet. The user alone would miss a
        // sign-out, or a suspension that is already over. The session is read
        // last: one that has ended never comes back, so if it is there, it was
        // also there when the user was read.
        let current_user = self.user_repo.get_user_by_id(&session.user_id).await?;
        let current_session = self
            .session_repo
            .get_session_by_refresh_token(&session.refresh_token_hash)
            .await?;
        if current_session.is_none() {
            return self
                .refuse_with_validation_failed(UNKNOWN_REFRESH_TOKEN_REASON, None, request)
                .await;
        }
        self.require_active_user(current_user, &session, request)
            .await?;

        self.audit_successful_refresh(&user.id, &session, false, request)
            .await?;

        Ok(TokenResponse {
            access_token,
            refresh_token: None,
            token_type: "Bearer".to_string(),
            expires_in,
            scope: response_scope(&session, &effective_scopes),
        })
    }

    /// The user gate of the rotation-disabled flow, which looks at the user
    /// twice.
    async fn require_active_user(
        &self,
        user: Option<User>,
        session: &Session,
        request: &RefreshRequest,
    ) -> Result<User> {
        let Some(user) = user else {
            return self
                .refuse_with_validation_failed(
                    MISSING_USER_REASON,
                    Some(session.user_id.clone()),
                    request,
                )
                .await;
        };
        if user.status != UserStatus::Active {
            // Suspension is a security outcome: emit on the mandatory channel so
            // no configured `emit_threshold` can drop it and a sink failure
            // follows `audit.durability` (the same shape the exchange flow's
            // terminal mapping produces).
            self.emit_security_event(
                SecurityEvent::PrincipalSuspended,
                AuditOutcome::Failure(AuditFailure::PrincipalSuspended),
                Some(user.id.clone()),
                None,
                request.client_addr.clone(),
                request.user_agent.clone(),
            )
            .await?;
            return Err(Error::UserSuspended { user_id: user.id });
        }
        Ok(user)
    }

    /// Emit the successful-refresh audit: `TokenRefresh` at Info with
    /// `detail {family_id, generation, grace, session_kind, audience}` plus
    /// `client_id` when present. No token hash appears here — family and
    /// generation are enough to correlate redemptions of one credential
    /// chain.
    async fn audit_successful_refresh(
        &self,
        user_id: &str,
        session: &Session,
        via_grace: bool,
        request: &RefreshRequest,
    ) -> Result<()> {
        let family_id = session.family_id.as_str();
        assert!(!user_id.is_empty(), "audit needs a real actor");
        assert!(
            family_id.is_empty() || is_valid_family_id(family_id),
            "audit detail carries the session family id, got {family_id:?}"
        );

        let mut detail = HashMap::from([
            ("family_id".to_string(), Value::from(family_id)),
            ("generation".to_string(), Value::from(session.generation)),
            ("grace".to_string(), Value::from(via_grace)),
            (
                "session_kind".to_string(),
                Value::from(session.session_kind.as_str()),
            ),
            (
                "audience".to_string(),
                Value::from(session.effective_audience(self.config.token.audience.as_str())),
            ),
        ]);
        if let Some(client_id) = &session.client_id {
            detail.insert("client_id".to_string(), Value::from(client_id.as_str()));
        }
        // Refresh success is a security outcome: emit on the mandatory channel,
        // finally constructing the long-mapped
        // `AuthenticationSucceeded { kind: Refresh }` arm (`domain/audit.rs`).
        self.emit_security_event_with_detail(
            SecurityEvent::AuthenticationSucceeded {
                kind: AuthenticationKind::Refresh,
            },
            AuditOutcome::Success,
            Some(user_id.to_string()),
            None,
            request.client_addr.clone(),
            request.user_agent.clone(),
            detail,
        )
        .await
    }
}

/// `TokenResponse.scope`: the space-joined effective scopes for an
/// `oauth_client` response with a non-empty set; `None` otherwise (RFC 6749
/// §3.3 forbids an empty scope value).
fn response_scope(session: &Session, effective_scopes: &[String]) -> Option<String> {
    (session.session_kind == SessionKind::OauthClient && !effective_scopes.is_empty())
        .then(|| effective_scopes.join(" "))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A token is in its grace period until it is exactly that old. One that an
    /// instance with a faster clock has just replaced seems to come from the
    /// future, and is in its grace period too.
    #[test]
    fn the_grace_period_includes_its_end() {
        let replaced = Timestamp::now();
        let after = |millis| {
            let at = replaced + SignedDuration::from_millis(millis);
            AppService::within_grace(replaced, 10, at)
        };
        assert!(after(0) && after(10_000) && after(-5_000));
        assert!(!after(10_001));
    }
}
