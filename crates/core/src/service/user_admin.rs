use crate::time::Timestamp;
use std::collections::HashMap;

use serde_json::Value;

use crate::domain::{
    clamp_admin_page_limit, normalize_scope_tokens, scopes_subset, session_id_for_family,
    AdminMutationKind, AuditEvent, AuditOutcome, ClientAddr, NarrowSessionScopesRequest, NewUser,
    OperatorPrincipal, ScopeError, SecurityEvent, Session, SessionKind, SessionSummary, User,
    UserCountsRecount, UserPage, UserPatch, UserRecount, UserRecountMode, UserStatus,
    DEFAULT_ADMIN_PAGE_SIZE, MAX_ADMIN_PAGE_SIZE,
};
use crate::error::{Error, Result};
use crate::service::oauth21::ScopeHolder;
use crate::service::{claims::find_reserved_claim_key, AppService};

/// Most sessions `admin_list_user_sessions` returns.
pub const MAX_LISTED_SESSIONS: usize = 50;

/// `detail` key carrying the opaque `ses_…` id in a single-session revocation
/// audit event.
const SESSION_ID_DETAIL_KEY: &str = "session_id";

/// `detail` key carrying the removed-session count in a bulk revocation audit
/// event.
const SESSIONS_REVOKED_DETAIL_KEY: &str = "sessions_revoked";

/// `detail` key carrying the `session_kind` filter of a filtered bulk
/// revocation audit event (omitted when unfiltered).
const SESSION_KIND_DETAIL_KEY: &str = "session_kind";

/// Attempts `admin_narrow_user_session_scopes` makes before reporting
/// `Conflict` when concurrent redemptions, rotations or narrowings keep winning the
/// compare-and-swap.
pub const MAX_SCOPE_NARROWING_ATTEMPTS: usize = 5;

/// Key under which the claims-mutation operation name (`set_claims` /
/// `merge_claims` / `clear_claims`) is recorded in a `UserUpdated` audit
/// event's `detail` map.
const CLAIMS_OPERATION_DETAIL_KEY: &str = "operation";

/// Stamp the acting [`OperatorPrincipal`] onto an admin mutation's audit
/// event.
///
/// Attribution is applied by exactly this function and nowhere else, so it can
/// never happen silently: every admin mutation chooses to pass its principal
/// through here, and an event that somehow arrived pre-attributed is a
/// programmer error. The principal's invariants are re-checked at this
/// boundary (write-time validation of what the audit stream will record) —
/// in particular a shared-secret principal must be the reserved
/// `unattributed` shape, never a name.
pub(crate) fn attributed(mut event: AuditEvent, operator: &OperatorPrincipal) -> AuditEvent {
    operator.assert_invariants();
    assert!(
        event.operator.is_none(),
        "attribution must be applied exactly once, by attributed()"
    );
    event.operator = Some(operator.clone());
    assert_eq!(
        event.operator.as_ref(),
        Some(operator),
        "attribution must carry the acting principal verbatim"
    );
    event
}

/// Reject a caller-supplied claims map carrying a reserved protocol claim
/// name.
///
/// Enforced *before* persistence: a reserved name accepted here would live on
/// the user record and stay re-exportable through a `{{ user.claims.KEY }}`
/// template even though token build filters it — the write boundary is what
/// keeps the stored map and the signed token in agreement. The offending key
/// is named so the operator can fix the payload; the reason is a fixed,
/// non-secret string plus the claim name itself.
fn ensure_no_reserved_claims<V>(claims: &HashMap<String, V>) -> Result<()> {
    if let Some(key) = find_reserved_claim_key(claims) {
        return Err(Error::InvalidRequest {
            reason: format!(
                "claim name {key:?} is reserved by the token protocol and cannot be written"
            ),
        });
    }
    Ok(())
}

impl AppService {
    /// Create a new user via admin API.
    ///
    /// Calls `repo.create_user()`, emits a blocking `UserCreated` audit event
    /// attributed to `operator` (admin operations carry no client
    /// `ip`/`user_agent` context, unlike the client-facing flows), then
    /// notifies user sync (non-blocking).
    pub async fn admin_create_user(
        &self,
        operator: &OperatorPrincipal,
        new_user: &NewUser,
    ) -> Result<User> {
        let user = self.user_repo.create_user(new_user).await?;

        self.emit_admin_mutation_audit_event(
            AdminMutationKind::Created,
            &user,
            AuditOutcome::Success,
            operator,
        )
        .await?;

        if let Err(e) = self.user_sync.notify_user_created(&user).await {
            tracing::warn!(error = %e, user_id = %user.id, "user sync notify_user_created failed");
        }

        Ok(user)
    }

    /// Get a user by ID via admin API.
    ///
    /// Reads take no `OperatorPrincipal`: attribution exists only where an
    /// audit event is emitted, and the read paths emit none — there is no
    /// attribution surface for a principal to attach to.
    pub async fn admin_get_user(&self, user_id: &str) -> Result<Option<User>> {
        self.user_repo.get_user_by_id(user_id).await
    }

    /// List a user's live sessions, newest first, at most
    /// [`MAX_LISTED_SESSIONS`]. Returns `None` when the user is absent or
    /// soft-deleted. Pre-rotation rows (empty family id) have no stable id and
    /// are omitted.
    pub async fn admin_list_user_sessions(
        &self,
        user_id: &str,
    ) -> Result<Option<Vec<SessionSummary>>> {
        let Some(user) = self.user_repo.get_user_by_id(user_id).await? else {
            return Ok(None);
        };
        if user.status == UserStatus::Deleted {
            return Ok(None);
        }
        let sessions = self
            .session_repo
            .list_live_sessions(user_id, Timestamp::now(), MAX_LISTED_SESSIONS)
            .await?;
        let default_audience = self.config.token.audience.as_str();
        Ok(Some(
            sessions
                .iter()
                .filter(|s| !s.family_id.is_empty())
                .map(|s| SessionSummary::from_session(s, default_audience))
                .collect(),
        ))
    }

    /// Load a user that is present and not soft-deleted, else `NotFound`.
    pub(crate) async fn load_live_user(&self, user_id: &str) -> Result<User> {
        match self.user_repo.get_user_by_id(user_id).await? {
            Some(user) if user.status != UserStatus::Deleted => Ok(user),
            _ => Err(Error::NotFound {
                detail: format!("user not found: {}", user_id),
            }),
        }
    }

    /// Find the live session of `user_id` whose opaque id is `session_id`.
    ///
    /// Searches all of the user's live sessions, including those
    /// [`Self::admin_list_user_sessions`] leaves out. The id is a one-way
    /// digest of the family id, so no store can look it up directly. Another
    /// user's id and a malformed id are `None`. Pre-rotation rows (empty
    /// family id) have no stable id and never match.
    pub(crate) async fn find_live_session(
        &self,
        user_id: &str,
        session_id: &str,
    ) -> Result<Option<Session>> {
        let sessions = self
            .session_repo
            .list_live_sessions(user_id, Timestamp::now(), usize::MAX)
            .await?;
        Ok(sessions
            .into_iter()
            .filter(|s| !s.family_id.is_empty())
            .find(|s| session_id_for_family(&s.family_id) == session_id))
    }

    /// Revoke the one session of `user_id` whose opaque id is `session_id`: a
    /// live session (a refresh-token family, retirement records included), or
    /// one that was approved and whose authorization code has not been
    /// redeemed yet. Once this returns `Ok`, that code cannot open the
    /// session, even if a client was redeeming it at the same moment
    /// ([`Self::cancel_authorization_codes`]).
    ///
    /// Another user's id and a malformed id are both `NotFound`, as is a
    /// session that has already ended, including when a concurrent revocation
    /// was first; none of them emits anything. On success emits the
    /// operator-attributed `SessionRevoked` event with `detail.session_id`.
    pub async fn admin_revoke_user_session(
        &self,
        operator: &OperatorPrincipal,
        user_id: &str,
        session_id: &str,
    ) -> Result<()> {
        let user = self.load_live_user(user_id).await?;
        let cancelled = self
            .cancel_authorization_codes(user_id, Some(session_id))
            .await?;
        let removed = match self.find_live_session(user_id, session_id).await? {
            Some(session) => {
                self.session_repo
                    .revoke_family(&session.user_id, &session.family_id)
                    .await?
            }
            None => 0,
        };
        if cancelled == 0 && removed == 0 {
            return Err(Error::NotFound {
                detail: format!("session not found: {}", session_id),
            });
        }

        let mut event = attributed(
            SecurityEvent::AdminMutation {
                kind: AdminMutationKind::SessionRevoked,
            }
            .into_audit_event(
                AuditOutcome::Success,
                Some(user.id.clone()),
                Some(user.provider.clone()),
                ClientAddr::Unknown,
                None,
            ),
            operator,
        );
        event.detail.insert(
            SESSION_ID_DETAIL_KEY.to_string(),
            Value::String(session_id.to_string()),
        );
        self.emit_admin_mutation_with_detail(event).await
    }

    /// Revoke the sessions of `user_id` and return how many: every family when
    /// `session_kind` is `None`, or only families of that kind (preserving the
    /// other kind) when it is `Some`. Unless the filter is `FirstParty`, this
    /// includes sessions that were approved and whose authorization codes have
    /// not been redeemed yet; they count too, and once this returns `Ok` none
    /// of those codes can open a session. The user's status does not change, and
    /// what they approve afterwards is unaffected. Emits the operator-attributed
    /// `AllSessionsRevoked` event with `detail.sessions_revoked`, including
    /// when the count is zero, and `detail.session_kind` when filtered.
    ///
    /// An unknown user is `NotFound`. Unlike the other session operations, this
    /// one accepts a deleted user, so that an operator can finish a deletion that
    /// stopped after it had written the status
    /// ([`Self::apply_validated_patch`]).
    ///
    /// The count is one too high if a code being redeemed has its session
    /// stored just between the two steps below, each of which then stops it.
    pub async fn admin_revoke_user_sessions(
        &self,
        operator: &OperatorPrincipal,
        user_id: &str,
        session_kind: Option<SessionKind>,
    ) -> Result<u64> {
        let user = self
            .user_repo
            .get_user_by_id(user_id)
            .await?
            .ok_or_else(|| Error::NotFound {
                detail: format!("user not found: {}", user_id),
            })?;
        // Every authorization code opens an `oauth_client` session.
        let cancelled = match session_kind {
            Some(SessionKind::FirstParty) => 0,
            None | Some(SessionKind::OauthClient) => {
                self.cancel_authorization_codes(user_id, None).await?
            }
        };
        let removed = match session_kind {
            None => self.session_repo.revoke_all_user_sessions(user_id).await?,
            Some(kind) => {
                self.session_repo
                    .revoke_user_sessions_by_kind(user_id, kind)
                    .await?
            }
        };
        let revoked = cancelled + removed;

        let mut event = attributed(
            SecurityEvent::AdminMutation {
                kind: AdminMutationKind::SessionsRevoked,
            }
            .into_audit_event(
                AuditOutcome::Success,
                Some(user.id.clone()),
                Some(user.provider.clone()),
                ClientAddr::Unknown,
                None,
            ),
            operator,
        );
        event.detail.insert(
            SESSIONS_REVOKED_DETAIL_KEY.to_string(),
            Value::from(revoked),
        );
        if let Some(kind) = session_kind {
            event.detail.insert(
                SESSION_KIND_DETAIL_KEY.to_string(),
                Value::from(kind.as_str()),
            );
        }
        self.emit_admin_mutation_with_detail(event).await?;
        Ok(revoked)
    }

    /// Permanently narrow the granted scopes of one `oauth_client` session
    /// family of `user_id`, returning the updated summary. The session is live,
    /// or it was approved and its authorization code has not been redeemed yet
    /// ([`SessionSummary::from_authorization_code`]); redemption then opens it
    /// with the narrowed scopes.
    ///
    /// The requested scopes are validated (RFC 6749 §3.3, at most 64),
    /// deduplicated, and sorted before any store read. The session id is
    /// resolved by `find_scope_holder` (`NotFound` when absent or
    /// another user's); a `first_party` session or a scope not already
    /// granted is `InvalidRequest`. A request equal to the current scopes is
    /// an accepted no-op that writes and audits nothing. Otherwise the write
    /// is a compare-and-swap on the scopes the subset check ran against,
    /// retried (re-resolving and re-checking) up to
    /// [`MAX_SCOPE_NARROWING_ATTEMPTS`] times when a concurrent redemption,
    /// rotation, revocation, or narrowing wins; exhaustion is `Conflict`, and
    /// means that nothing was narrowed. On success emits the
    /// operator-attributed `SessionScopesNarrowed` event. The write is not
    /// rolled back if that mandatory emit then fails under enforce durability —
    /// the fail-safe direction; a repeat is a no-op.
    pub async fn admin_narrow_user_session_scopes(
        &self,
        operator: &OperatorPrincipal,
        user_id: &str,
        session_id: &str,
        request: &NarrowSessionScopesRequest,
    ) -> Result<SessionSummary> {
        let new_scopes = normalize_scope_tokens(&request.scopes).map_err(|err| match err {
            ScopeError::TooMany => Error::InvalidRequest {
                reason: "too many scopes".to_string(),
            },
            ScopeError::Malformed => Error::InvalidRequest {
                reason: "malformed scope".to_string(),
            },
        })?;
        let user = self.load_live_user(user_id).await?;
        let default_audience = self.config.token.audience.as_str();
        let not_found = || Error::NotFound {
            detail: "session not found".to_string(),
        };

        for _ in 0..MAX_SCOPE_NARROWING_ATTEMPTS {
            let holder = self
                .find_scope_holder(user_id, session_id)
                .await?
                .ok_or_else(not_found)?;
            let mut summary = match &holder {
                ScopeHolder::Session(live) => SessionSummary::from_session(live, default_audience),
                ScopeHolder::Code(code) => SessionSummary::from_authorization_code(code),
            };
            if summary.session_kind != SessionKind::OauthClient {
                return Err(Error::InvalidRequest {
                    reason: "only oauth_client session scopes can be narrowed".to_string(),
                });
            }
            if !scopes_subset(&new_scopes, &summary.scopes) {
                return Err(Error::InvalidRequest {
                    reason: "scopes can only be narrowed, not added".to_string(),
                });
            }
            if new_scopes == summary.scopes {
                return Ok(summary);
            }

            let swapped = match &holder {
                ScopeHolder::Session(live) => {
                    self.session_repo
                        .update_session_scopes(
                            &live.refresh_token_hash,
                            &live.family_id,
                            &summary.scopes,
                            &new_scopes,
                        )
                        .await?
                }
                ScopeHolder::Code(code) => {
                    self.session_repo
                        .update_authorization_code_scopes(
                            &code.code_hash,
                            &summary.scopes,
                            &new_scopes,
                        )
                        .await?
                }
            };
            if !swapped {
                // A concurrent redemption, rotation, revocation, or narrowing
                // won: re-resolve and re-check against what is stored now.
                continue;
            }

            let current_scopes = std::mem::replace(&mut summary.scopes, new_scopes.clone());
            let removed_scopes: Vec<&String> = current_scopes
                .iter()
                .filter(|scope| !new_scopes.contains(scope))
                .collect();

            let mut event = attributed(
                SecurityEvent::AdminMutation {
                    kind: AdminMutationKind::SessionScopesNarrowed,
                }
                .into_audit_event(
                    AuditOutcome::Success,
                    Some(user.id.clone()),
                    Some(user.provider.clone()),
                    ClientAddr::Unknown,
                    None,
                ),
                operator,
            );
            event.detail.insert(
                SESSION_ID_DETAIL_KEY.to_string(),
                Value::String(summary.id.clone()),
            );
            event.detail.insert(
                "audience".to_string(),
                Value::String(summary.audience.clone()),
            );
            if let Some(client_id) = &summary.client_id {
                event
                    .detail
                    .insert("client_id".to_string(), Value::String(client_id.clone()));
            }
            event.detail.insert(
                "previous_scopes".to_string(),
                Value::from(current_scopes.clone()),
            );
            event
                .detail
                .insert("new_scopes".to_string(), Value::from(new_scopes.clone()));
            event.detail.insert(
                "removed_scopes".to_string(),
                Value::from(removed_scopes.into_iter().cloned().collect::<Vec<String>>()),
            );
            self.emit_admin_mutation_with_detail(event).await?;
            return Ok(summary);
        }

        Err(Error::Conflict {
            detail: "session scopes changed concurrently; retry budget exhausted".to_string(),
        })
    }

    /// Fetch the user (missing id -> `Error::NotFound`), apply the patch via
    /// `repo.update_user()`, which refuses a status change that the lifecycle
    /// does not allow (`Error::InvalidRequest`), and, whenever the patch sets
    /// `Suspended` or `Deleted`, cancel the user's unredeemed authorization
    /// codes and revoke all their sessions. Shared by
    /// [`Self::admin_update_user`] and [`Self::admin_delete_user`] so both
    /// enforce identical transition and revocation rules.
    ///
    /// The status is written first, so an error from the cancellation or the
    /// revocation, or a request cut off after the write, leaves the user
    /// suspended or deleted with codes or sessions left. A suspended user can
    /// neither sign in nor refresh, so a repeated suspension
    /// (`Suspended -> Suspended`) removes nothing legitimate, and it does both
    /// steps again: repeating the request finishes the first one. A repeated
    /// deletion is refused, because `Deleted` is final;
    /// [`Self::admin_revoke_user_sessions`] finishes that one.
    async fn apply_validated_patch(&self, user_id: &str, patch: &UserPatch) -> Result<User> {
        // Claims patches are write-path ingress like set/merge claims: reject a
        // reserved name before anything is fetched or persisted.
        if let Some(ref patch_claims) = patch.claims {
            ensure_no_reserved_claims(patch_claims)?;
        }

        self.user_repo
            .get_user_by_id(user_id)
            .await?
            .ok_or_else(|| Error::NotFound {
                detail: format!("user not found: {}", user_id),
            })?;

        let user = self.user_repo.update_user(user_id, patch).await?;

        let suspends_or_deletes = matches!(
            patch.status,
            Some(UserStatus::Suspended | UserStatus::Deleted)
        );
        if suspends_or_deletes {
            // Codes first (see `cancel_authorization_codes`). If that fails,
            // still revoke the sessions: a repeated deletion is refused, so
            // it would not.
            let cancelled = self.cancel_authorization_codes(user_id, None).await;
            self.session_repo.revoke_all_user_sessions(user_id).await?;
            cancelled?;
        }

        Ok(user)
    }

    /// Update a user via admin API with a partial patch.
    ///
    /// See [`Self::apply_validated_patch`] for fetch/validate/revoke
    /// behaviour. On success, emits a blocking audit event — `UserSuspended`
    /// when the applied patch sets `status = Suspended`, `UserUpdated`
    /// otherwise — then notifies user sync with the list of changed fields
    /// (non-blocking).
    pub async fn admin_update_user(
        &self,
        operator: &OperatorPrincipal,
        user_id: &str,
        patch: &UserPatch,
    ) -> Result<User> {
        let user = self.apply_validated_patch(user_id, patch).await?;

        let mut changed_fields: Vec<&str> = Vec::new();
        if patch.email.is_some() {
            changed_fields.push("email");
        }
        if patch.display_name.is_some() {
            changed_fields.push("display_name");
        }
        if patch.metadata.is_some() {
            changed_fields.push("metadata");
        }
        if patch.claims.is_some() {
            changed_fields.push("claims");
        }
        if patch.status.is_some() {
            changed_fields.push("status");
        }

        let mutation_kind = if patch.status == Some(UserStatus::Suspended) {
            AdminMutationKind::Suspended
        } else {
            AdminMutationKind::Updated
        };
        self.emit_admin_mutation_audit_event(mutation_kind, &user, AuditOutcome::Success, operator)
            .await?;

        if let Err(e) = self
            .user_sync
            .notify_user_updated(&user, &changed_fields)
            .await
        {
            tracing::warn!(error = %e, user_id = %user.id, "user sync notify_user_updated failed");
        }

        Ok(user)
    }

    /// Soft-delete a user via admin API.
    ///
    /// Routes through [`Self::apply_validated_patch`] so the same lifecycle
    /// validation, code cancellation and session revocation apply: deleting a
    /// suspended user succeeds, a second delete on an already-`Deleted` user
    /// is rejected with `Error::InvalidRequest`, and an unknown id returns
    /// `Error::NotFound`.
    /// On success, emits a blocking `UserDeleted` audit event, then notifies
    /// user sync (non-blocking). If the cancellation or the revocation fails,
    /// neither is sent, also not later.
    pub async fn admin_delete_user(
        &self,
        operator: &OperatorPrincipal,
        user_id: &str,
    ) -> Result<()> {
        let patch = UserPatch {
            email: None,
            display_name: None,
            metadata: None,
            claims: None,
            status: Some(UserStatus::Deleted),
        };
        let user = self.apply_validated_patch(user_id, &patch).await?;

        self.emit_admin_mutation_audit_event(
            AdminMutationKind::Deleted,
            &user,
            AuditOutcome::Success,
            operator,
        )
        .await?;

        if let Err(e) = self.user_sync.notify_user_deleted(user_id).await {
            tracing::warn!(error = %e, user_id = %user_id, "user sync notify_user_deleted failed");
        }

        Ok(())
    }

    /// Get custom claims for a user.
    ///
    /// Returns `Error::NotFound` if user not found.
    pub async fn admin_get_claims(&self, user_id: &str) -> Result<HashMap<String, Value>> {
        let user = self
            .user_repo
            .get_user_by_id(user_id)
            .await?
            .ok_or_else(|| Error::NotFound {
                detail: format!("user not found: {}", user_id),
            })?;

        Ok(user.claims)
    }

    /// Replace all custom claims for a user.
    ///
    /// Reserved claim names are rejected with `InvalidRequest` before the map
    /// replaces the stored one. On success, emits a blocking `UserUpdated`
    /// audit event recording the `set_claims` operation in `detail`.
    pub async fn admin_set_claims(
        &self,
        operator: &OperatorPrincipal,
        user_id: &str,
        claims: HashMap<String, Value>,
    ) -> Result<()> {
        // Validate before touching the store: an invalid payload must fail at
        // the boundary, deterministically, regardless of user existence.
        ensure_no_reserved_claims(&claims)?;

        // Verify user exists
        let existing = self
            .user_repo
            .get_user_by_id(user_id)
            .await?
            .ok_or_else(|| Error::NotFound {
                detail: format!("user not found: {}", user_id),
            })?;

        let patch = UserPatch {
            email: None,
            display_name: None,
            metadata: None,
            claims: Some(claims),
            status: None,
        };
        self.user_repo.update_user(user_id, &patch).await?;

        self.emit_claims_audit_event(operator, &existing, "set_claims")
            .await?;

        Ok(())
    }

    /// Merge new claims into existing user claims.
    ///
    /// New keys override existing keys; existing keys not in the patch are
    /// preserved. Only the incoming delta is validated — a record written
    /// before the reserved-name rule existed can still receive merges, and its
    /// legacy names remain token build's defensive filter's problem, not every
    /// future merge's. On success, emits a blocking `UserUpdated` audit event
    /// recording the `merge_claims` operation in `detail`.
    pub async fn admin_merge_claims(
        &self,
        operator: &OperatorPrincipal,
        user_id: &str,
        claims: HashMap<String, Value>,
    ) -> Result<()> {
        // Validate the delta before the store roundtrip so a reserved key is
        // rejected without depending on whether the user exists.
        ensure_no_reserved_claims(&claims)?;

        let user = self
            .user_repo
            .get_user_by_id(user_id)
            .await?
            .ok_or_else(|| Error::NotFound {
                detail: format!("user not found: {}", user_id),
            })?;

        let mut merged = user.claims.clone();
        for (k, v) in claims {
            merged.insert(k, v);
        }

        let patch = UserPatch {
            email: None,
            display_name: None,
            metadata: None,
            claims: Some(merged),
            status: None,
        };
        self.user_repo.update_user(user_id, &patch).await?;

        self.emit_claims_audit_event(operator, &user, "merge_claims")
            .await?;

        Ok(())
    }

    /// Clear all custom claims for a user (set to empty map).
    ///
    /// On success, emits a blocking `UserUpdated` audit event recording the
    /// `clear_claims` operation in `detail`.
    pub async fn admin_clear_claims(
        &self,
        operator: &OperatorPrincipal,
        user_id: &str,
    ) -> Result<()> {
        // Verify user exists
        let existing = self
            .user_repo
            .get_user_by_id(user_id)
            .await?
            .ok_or_else(|| Error::NotFound {
                detail: format!("user not found: {}", user_id),
            })?;

        let patch = UserPatch {
            email: None,
            display_name: None,
            metadata: None,
            claims: Some(HashMap::new()),
            status: None,
        };
        self.user_repo.update_user(user_id, &patch).await?;

        self.emit_claims_audit_event(operator, &existing, "clear_claims")
            .await?;

        Ok(())
    }

    /// Emit the shared `UserUpdated` audit event for a claims mutation,
    /// recording `operation` in `detail` so `set_claims`/`merge_claims`/
    /// `clear_claims` are distinguishable in the audit trail, and attributing
    /// the event to `operator`. Admin operations carry no client
    /// `ip`/`user_agent` context.
    async fn emit_claims_audit_event(
        &self,
        operator: &OperatorPrincipal,
        user: &User,
        operation: &str,
    ) -> Result<()> {
        // Claims mutations add operation detail, so build the closed security
        // event, attribute it to the acting operator, and emit it through the
        // mandatory durability path with the operation-specific detail.
        let mut event = attributed(
            SecurityEvent::AdminMutation {
                kind: AdminMutationKind::Updated,
            }
            .into_audit_event(
                AuditOutcome::Success,
                Some(user.id.clone()),
                Some(user.provider.clone()),
                ClientAddr::Unknown,
                None,
            ),
            operator,
        );
        event.detail.insert(
            CLAIMS_OPERATION_DETAIL_KEY.to_string(),
            Value::String(operation.to_string()),
        );
        self.emit_admin_mutation_with_detail(event).await
    }

    /// Emits a detailed admin mutation through the mandatory durability path.
    async fn emit_admin_mutation_with_detail(
        &self,
        event: crate::domain::AuditEvent,
    ) -> Result<()> {
        match self.audit.emit(&event).await {
            Ok(()) => {
                crate::service::record_mandatory_audit_success();
                Ok(())
            }
            Err(error) => {
                crate::service::record_mandatory_audit_failure();
                self.log_audit_fallback(&event);
                if self.config.audit.durability.is_enforce() {
                    Err(Error::SecurityAuditDurability {
                        detail: error.to_string(),
                    })
                } else {
                    tracing::error!(error = %error, audit_durability_degraded = true, "mandatory admin audit provider down");
                    Ok(())
                }
            }
        }
    }

    /// Emits an admin mutation through the mandatory durability path.
    async fn emit_admin_mutation_audit_event(
        &self,
        kind: AdminMutationKind,
        user: &User,
        outcome: AuditOutcome,
        operator: &OperatorPrincipal,
    ) -> Result<()> {
        // The closed security-event classification and the operator
        // attribution compose: the event's type/severity stay fixed by the
        // enum while `attributed` stamps the acting principal exactly once.
        let event = attributed(
            SecurityEvent::AdminMutation { kind }.into_audit_event(
                outcome,
                Some(user.id.clone()),
                Some(user.provider.clone()),
                ClientAddr::Unknown,
                None,
            ),
            operator,
        );
        self.emit_mandatory_audit_event(event).await
    }

    /// Get aggregate stats for the dashboard.
    pub async fn admin_stats(&self) -> Result<AdminStats> {
        let user_counts = self.user_repo.count_users().await?;
        let active_sessions = self.session_repo.count_active_sessions().await?;

        let mut users = UserStats::from_counts(
            user_counts.active,
            user_counts.suspended,
            user_counts.deleted,
        );
        users.recount = user_counts.recount;
        Ok(AdminStats {
            users,
            sessions: SessionStats {
                active: active_sessions,
            },
        })
    }

    /// Do one bounded step of a recount of the per-status user counts
    /// ([`crate::ports::UserRepository::recount_users`]), for
    /// `POST /internal/stats/recount`. Only [`UserRecountMode::Start`] starts a
    /// recount; the operator starts one and repeats the call with
    /// [`UserRecountMode::Continue`] until the state is no longer `running`.
    ///
    /// Like the session cleanup, this changes no user, so it is logged with
    /// the operator who asked for it rather than written to the audit stream.
    pub async fn admin_recount_users(
        &self,
        operator: &OperatorPrincipal,
        mode: UserRecountMode,
    ) -> Result<UserRecount> {
        operator.assert_invariants();
        let step = self.user_repo.recount_users(mode).await;
        match &step {
            Ok(step) => tracing::info!(
                operator = %operator.id,
                ?mode,
                state = ?step.state,
                examined = step.examined,
                counted = step.counted,
                "user recount step"
            ),
            Err(error) => tracing::warn!(
                operator = %operator.id,
                ?mode,
                %error,
                "user recount step failed; the counts hold the work done so far, so it can be called again"
            ),
        }
        step
    }

    /// List users as one bounded, cursor-paginated page.
    ///
    /// The default and the clamp are applied *here*, in the core, not in an
    /// HTTP handler: `limit = None` means [`DEFAULT_ADMIN_PAGE_SIZE`], and any
    /// caller-supplied value above [`MAX_ADMIN_PAGE_SIZE`] is clamped down
    /// before the repository port is reached. Clamping in the core (rather
    /// than the handler) is what bounds every path to an adapter, including
    /// non-HTTP callers; a zero limit is rejected rather than clamped because
    /// the published schema documents `minimum: 1`.
    pub async fn admin_list_users(
        &self,
        cursor: Option<&str>,
        limit: Option<u32>,
    ) -> Result<UserPage> {
        let effective_limit = match limit {
            Some(requested) => clamp_admin_page_limit(requested)?,
            None => DEFAULT_ADMIN_PAGE_SIZE,
        };
        assert!(
            effective_limit >= 1,
            "the resolved page limit must never fall below the documented minimum"
        );
        assert!(
            effective_limit <= MAX_ADMIN_PAGE_SIZE,
            "the resolved page limit must never exceed MAX_ADMIN_PAGE_SIZE"
        );

        let page = self.user_repo.list_users(cursor, effective_limit).await?;

        // Postcondition on what the adapter returned: a page never exceeds the
        // bound that was sent downstream, and an exhausted listing carries no
        // cursor. Both would silently break the wire contract's completion
        // signal if an adapter ever violated them.
        assert!(
            page.users.len() <= effective_limit as usize,
            "adapter returned {} rows for a limit of {effective_limit}",
            page.users.len()
        );
        Ok(page)
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct AdminStats {
    pub users: UserStats,
    pub sessions: SessionStats,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct UserStats {
    pub total: u64,
    pub active: u64,
    pub suspended: u64,
    pub deleted: u64,
    /// Present when the store knows the counts to be off: `running` while a
    /// recount has not finished, `needed` when a stored count was unusable
    /// and read as 0.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recount: Option<UserCountsRecount>,
}

impl UserStats {
    /// The counts for each status and their total.
    ///
    /// A store reports what it holds, and a counter item edited by hand can
    /// hold any `u64`. The total therefore saturates: an overflowing sum must
    /// not fail the stats request, or wrap round to a small total.
    fn from_counts(active: u64, suspended: u64, deleted: u64) -> Self {
        Self {
            total: active.saturating_add(suspended).saturating_add(deleted),
            active,
            suspended,
            deleted,
            recount: None,
        }
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct SessionStats {
    pub active: u64,
}

#[cfg(test)]
mod tests {
    use super::UserStats;

    #[test]
    fn user_stats_total_saturates_instead_of_overflowing() {
        let stats = UserStats::from_counts(3, 2, 1);
        assert_eq!(stats.total, 6);

        let stats = UserStats::from_counts(u64::MAX, 1, u64::MAX);
        assert_eq!(stats.total, u64::MAX);
        assert_eq!(stats.active, u64::MAX);
        assert_eq!(stats.suspended, 1);
        assert_eq!(stats.deleted, u64::MAX);
    }
}
