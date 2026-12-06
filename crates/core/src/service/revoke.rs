use sha2::{Digest, Sha256};
use std::collections::HashMap;

use crate::domain::{
    is_valid_family_id, is_valid_session_id, session_id_for_family, AuditFailure, AuditOutcome,
    ClientAddr, RefreshResolution, SecurityEvent, Session, SessionKind,
};
use crate::error::{Error, Result};
use crate::secret::Secret;
use crate::service::AppService;
use crate::time::Timestamp;

/// Length in hex characters of a SHA-256 digest (32 bytes -> 64 hex chars).
/// Named so the `revoke_refresh_token` postcondition assertion documents its
/// bound instead of embedding a magic number.
const TOKEN_HASH_HEX_LEN: usize = 64;

/// How often `/revoke` tries to delete the session of a refresh token. An
/// attempt fails only when the session has been refreshed since the last look
/// at it, so one app does not use these up.
const REVOKE_MAX_ATTEMPTS: u32 = 5;

#[derive(Default)]
pub struct RevokeRequest {
    pub token: String,
    pub token_type_hint: Option<String>, // "refresh_token" or "access_token"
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
}

impl AppService {
    /// RFC 7009 revocation. Token-state failures always succeed toward the
    /// client (`Ok(())`); only repository/audit infrastructure failures
    /// propagate, which the server maps to 503.
    ///
    /// Revocation authority comes from the credential presented and reaches
    /// exactly the token family or session it names; every resolved terminal
    /// path emits exactly one mandatory, fixed-classification audit outcome.
    /// The mandatory contract applies identically to accepted and rejected
    /// tokens, so an enforce-mode audit failure cannot become an existence
    /// oracle.
    pub async fn revoke(&self, request: RevokeRequest) -> Result<()> {
        // Precondition: an empty token can never verify or hash to a real
        // session, but a caller-supplied empty string is still a programmer
        // error further up the stack (the HTTP form field is required).
        assert!(!request.token.is_empty(), "revoke: token must not be empty");

        // The middleware already resolved provenance; carry it through unchanged
        // instead of flattening it back to an `Asserted` string.
        let client_addr = request.client_addr.clone();
        let user_agent = request.user_agent.clone();

        match request.token_type_hint.as_deref() {
            Some("access_token") => {
                self.revoke_access_token(&request, client_addr, user_agent)
                    .await
            }
            // Unknown hints are treated as refresh tokens per RFC 7009 §2.1.
            Some("refresh_token") | Some(_) | None => {
                self.revoke_refresh_token(&request, client_addr, user_agent)
                    .await
            }
        }
    }

    /// Validate once through the access-token validator, then revoke exactly
    /// the one session family the token's `sid` names: a `fam_…` family id on
    /// a first-party token, or an opaque `ses_…` id on an OAuth client token,
    /// resolved by [`Self::find_live_session`] as on the admin API. The
    /// token's `sub` only scopes that lookup and is never authority on its
    /// own: a stateless access token is not a session credential for its whole
    /// subject, so the subject's other families — across all audiences — are
    /// untouched.
    async fn revoke_access_token(
        &self,
        request: &RevokeRequest,
        client_addr: ClientAddr,
        user_agent: Option<String>,
    ) -> Result<()> {
        let claims = match self.validate_access_token(&request.token).await {
            Ok(claims) => claims,
            Err(_reason) => {
                return self.emit_revoke_rejection(client_addr, user_agent).await;
            }
        };

        // Postconditions of `validate_access_token` needed at this boundary:
        // revocation would otherwise target nothing (or worse, an empty key).
        assert!(
            !claims.sid.is_empty(),
            "revoke: validated access token must carry a non-empty sid"
        );

        let user_id = claims.sub;
        assert!(
            !user_id.is_empty(),
            "revoke: verified token sub claim must not be empty"
        );

        // Resolve the family the token names, by audience. A first-party
        // token carries the family id directly; an OAuth client token carries
        // the opaque `ses_…` id, resolved among the subject's live families.
        // Anything else (a pre-rotation hash-form sid, a malformed id, or no
        // matching live family) is rejected audibly and mutates nothing.
        let family_id = if claims.aud == self.config.token.audience.as_str() {
            if !is_valid_family_id(&claims.sid) {
                return self.emit_revoke_rejection(client_addr, user_agent).await;
            }
            claims.sid
        } else if self
            .config
            .oauth21
            .find_resource_by_uri(&claims.aud)
            .is_some()
        {
            if !is_valid_session_id(&claims.sid) {
                return self.emit_revoke_rejection(client_addr, user_agent).await;
            }
            let found = self
                .find_live_session(&user_id, &claims.sid)
                .await?
                .filter(|s| s.session_kind == SessionKind::OauthClient && s.audience == claims.aud);
            match found {
                Some(session) => session.family_id,
                None => return self.emit_revoke_rejection(client_addr, user_agent).await,
            }
        } else {
            // `validate_access_token` admits only the audiences above; a
            // configuration change between validation and here is the only
            // way to arrive, and it names nothing revocable.
            return self.emit_revoke_rejection(client_addr, user_agent).await;
        };
        assert!(is_valid_family_id(&family_id));

        let sessions_revoked = self
            .session_repo
            .revoke_family(&user_id, &family_id)
            .await?;

        // One family is one sign-in: the terminal record is the session-scoped
        // TokenRevocation, enriched with correlation detail (never a token
        // hash), emitted through the mandatory durability-governed path.
        let mut event = SecurityEvent::SessionRevoked.into_audit_event(
            AuditOutcome::Success,
            Some(user_id),
            None,
            client_addr,
            user_agent,
        );
        event.detail = HashMap::from([
            ("family_id".to_string(), serde_json::Value::from(family_id)),
            (
                "sessions_revoked".to_string(),
                serde_json::Value::from(sessions_revoked),
            ),
        ]);
        self.emit_mandatory_audit_event(event).await
    }

    /// Hash a presented refresh token and end its session. Every resolved
    /// terminal path emits exactly one mandatory, fixed-classification audit
    /// outcome, and a success means that this request removed a session.
    /// Unlike the access-token arm above, this leaves the retirement records.
    async fn revoke_refresh_token(
        &self,
        request: &RevokeRequest,
        client_addr: ClientAddr,
        user_agent: Option<String>,
    ) -> Result<()> {
        let token_hash = Secret::new(hex::encode(Sha256::digest(request.token.as_bytes())));
        // Postcondition of SHA-256 hex-encoding: always exactly 64 hex
        // characters. Catching a malformed hash here — before it reaches the
        // store — turns a silent lookup miss into a loud programmer error.
        assert_eq!(
            token_hash.expose().len(),
            TOKEN_HASH_HEX_LEN,
            "revoke: SHA-256 hex digest must be {TOKEN_HASH_HEX_LEN} characters"
        );

        // A missing session is `Ok(None)` (unknown/invalid token, handled
        // below), but a genuine backend failure propagates so the server maps
        // it to 503 instead of a false 200.
        match self.end_session_of(&token_hash).await? {
            Some(session) => {
                // Invariant at the core-to-adapter boundary: every stored
                // session carries the user it belongs to (the audit event
                // needs a real actor, not a blank one).
                assert!(
                    !session.user_id.is_empty(),
                    "revoke: stored session must have a non-empty user_id"
                );
                self.emit_security_event(
                    SecurityEvent::SessionRevoked,
                    AuditOutcome::Success,
                    Some(session.user_id),
                    None,
                    client_addr,
                    user_agent,
                )
                .await
            }
            None => {
                // Keep the RFC 7009 response indistinguishable even when an
                // enforce-mode audit backend is unavailable: the same
                // mandatory contract applies to known and unknown tokens, and
                // the HTTP layer renders a durability failure identically on
                // both branches.
                self.emit_revoke_rejection(client_addr, user_agent).await
            }
        }
    }

    /// End the session that a refresh token belongs to, and return it as it was
    /// deleted. `None` when the token could not be used for a refresh when the
    /// request arrived, or when the session ended in another way meanwhile.
    ///
    /// The session may be refreshed at any moment, which moves it to a new
    /// hash. So a token that was replaced within the grace period still reaches
    /// its session, and a deletion that finds nothing looks for the session
    /// again. Once a deletion has succeeded, no refresh can continue the
    /// session, because each of them has to replace its live generation, or,
    /// without rotation, to find it again after signing.
    ///
    /// Makes only keyed store calls. `revoke_family` would reach the session
    /// too, but it also deletes the family's retirement records, which a
    /// sign-out keeps.
    async fn end_session_of(&self, token_hash: &Secret<String>) -> Result<Option<Session>> {
        let arrived = Timestamp::now();
        // Without rotation, `/token` accepts no replaced token. Only one that
        // was replaced after the request arrived (by an instance that does
        // rotate) could still be used then.
        let grace_secs = if self.config.token.refresh_rotation {
            self.rotation_grace_secs()?
        } else {
            0
        };

        let found = match self
            .session_repo
            .resolve_refresh_token(token_hash.expose())
            .await?
        {
            RefreshResolution::Live(session) => Some(session),
            RefreshResolution::Superseded { live, retired_at }
                if Self::within_grace(retired_at, grace_secs, arrived) =>
            {
                Some(live)
            }
            // Replaced more than once, so the lookup does not name the live
            // generation.
            RefreshResolution::Retired {
                family_id,
                user_id,
                retired_at,
            } if Self::within_grace(retired_at, grace_secs, arrived) => {
                self.find_live_session(&user_id, &session_id_for_family(&family_id))
                    .await?
            }
            RefreshResolution::Superseded { .. }
            | RefreshResolution::Retired { .. }
            | RefreshResolution::Unknown => None,
        };
        let Some(mut session) = found else {
            return Ok(None);
        };

        for _ in 0..REVOKE_MAX_ATTEMPTS {
            if self
                .session_repo
                .revoke_session(&session.refresh_token_hash)
                .await?
            {
                return Ok(Some(session));
            }
            match self.find_refreshed_session(&session).await? {
                Some(refreshed) => session = refreshed,
                None => return Ok(None),
            }
        }
        Err(Error::StoreError {
            detail: "revoke: the session was refreshed before every attempt to delete it; retry"
                .to_string(),
        })
    }

    /// Find the live generation of a session that is no longer stored under the
    /// hash in `session`. `None` when the session has ended.
    async fn find_refreshed_session(&self, session: &Session) -> Result<Option<Session>> {
        if !session.family_id.is_empty() {
            return self
                .find_live_session(&session.user_id, &session_id_for_family(&session.family_id))
                .await;
        }
        // A session from before rotation gets its family in its first refresh,
        // which leaves no record of the old hash. But the refresh keeps both
        // times, and two sign-ins of one user do not share them.
        let live = self
            .session_repo
            .list_live_sessions(&session.user_id, Timestamp::now(), usize::MAX)
            .await?;
        Ok(live.into_iter().find(|other| {
            other.created_at == session.created_at && other.expires_at == session.expires_at
        }))
    }

    /// The single rejected-credential record: a fixed-classification
    /// `ValidationFailed` at the mandatory path, actor `None` because no claim
    /// of an unvalidated token is trustworthy enough to record, then `Ok`
    /// toward the client (RFC 7009 §2.2 indistinguishability). Only an
    /// enforce-mode durability failure propagates — identically to the
    /// success branches, so neither becomes an existence oracle.
    async fn emit_revoke_rejection(
        &self,
        client_addr: ClientAddr,
        user_agent: Option<String>,
    ) -> Result<()> {
        self.emit_security_event(
            SecurityEvent::AuthenticationFailed,
            AuditOutcome::Failure(AuditFailure::AuthenticationFailed),
            None,
            None,
            client_addr,
            user_agent,
        )
        .await
    }
}
