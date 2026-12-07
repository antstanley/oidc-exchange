use async_trait::async_trait;

use std::collections::HashMap;

use crate::domain::{
    AuthCodeConsumeResult, AuthTransaction, AuthTxDecisionResult, AuthorizationCode, NewUser,
    RefreshResolution, Session, SessionKind, User, UserCounts, UserPage, UserPatch, UserRecount,
    UserRecountMode, UserRecountState,
};
use crate::time::{SignedDuration, Timestamp};

use crate::error::Result;
use crate::secret::Secret;

/// Furthest before the present that the `since` of
/// [`SessionRepository::list_authorization_codes`] may reach. A store that
/// keeps an index of a user's codes may drop an entry this long after the
/// code's `expires_at`.
pub const AUTH_CODE_LOOKBACK_MAX: SignedDuration = SignedDuration::from_hours(1);

#[async_trait]
pub trait UserRepository: Send + Sync {
    /// The user as of the most recent write, by any instance. The service looks
    /// at the user after it has stored a session or an authorization code, or
    /// signed the access token of a refresh without rotation. A stale answer
    /// would let any of them outlive a suspension, and refuse a user who has
    /// just registered.
    async fn get_user_by_id(&self, user_id: &str) -> Result<Option<User>>;
    async fn get_user_by_external_id(
        &self,
        external_id: &str,
        provider: &str,
    ) -> Result<Option<User>>;
    async fn create_user(&self, user: &NewUser) -> Result<User>;

    /// Apply `patch` and return the user as written.
    ///
    /// The store reads the user, sets a status with
    /// [`UserStatus::transition_to`], and writes only if the user is still the
    /// one it read; otherwise it starts again. So a status is always checked
    /// against the status it replaces, and a refused patch writes nothing.
    /// Every write raises [`User::version`] by exactly one.
    async fn update_user(&self, user_id: &str, patch: &UserPatch) -> Result<User>;

    /// Set the status to `Deleted`, as [`Self::update_user`] does.
    async fn delete_user(&self, user_id: &str) -> Result<()>;
    async fn count_by_status(&self) -> Result<HashMap<String, u64>>;

    /// The counts of [`Self::count_by_status`], with what the store knows to
    /// be wrong with them. `GET /internal/stats` reads this.
    ///
    /// The default reports nothing wrong, which is right for a store that
    /// counts the users on every call (PostgreSQL, SQLite). A store that keeps
    /// counts of its own, as DynamoDB does, overrides it.
    async fn count_users(&self) -> Result<UserCounts> {
        let counts = self.count_by_status().await?;
        let bucket = |status: &str| counts.get(status).copied().unwrap_or(0);
        Ok(UserCounts {
            active: bucket("active"),
            suspended: bucket("suspended"),
            deleted: bucket("deleted"),
            recount: None,
        })
    }

    /// Do one bounded step of a recount of the per-status user counts, and
    /// say where it stands. If a recount is running, the step carries on
    /// with it, whatever `mode` says: a running recount is never started
    /// again. If none is running, [`UserRecountMode::Start`] starts one and
    /// does its first step, and [`UserRecountMode::Continue`] changes nothing
    /// and reports the state of the counts (`complete`, `needed` or `idle`).
    /// The caller starts a recount once and repeats the call with `Continue`
    /// until the state is no longer `running`. Once it is `complete`, the
    /// counts match the users' statuses, also when users were created and
    /// changed status while it ran. Two `Start` steps at once start one
    /// recount.
    ///
    /// A step that fails leaves the counts consistent with the work done so
    /// far, so the call can simply be repeated.
    ///
    /// The default has nothing to do and reports the counts complete in
    /// either mode, which is right for a store that counts the users on every
    /// call (PostgreSQL, SQLite). A store that keeps counts of its own
    /// overrides it.
    async fn recount_users(&self, _mode: UserRecountMode) -> Result<UserRecount> {
        Ok(UserRecount {
            state: UserRecountState::Complete,
            examined: 0,
            counted: 0,
        })
    }

    /// Read one bounded page of users.
    ///
    /// `cursor` is the opaque, adapter-issued `next_cursor` from the previous
    /// page; `None` starts the listing. `limit` is the *effective* page size —
    /// the service layer clamps caller input to [`MAX_ADMIN_PAGE_SIZE`] before
    /// this port is reached, and every adapter pushes that bound into the
    /// store rather than materializing an unbounded result. The returned
    /// [`UserPage::next_cursor`] is the only completion signal: adapters may
    /// return a short page that still carries a non-null cursor.
    ///
    /// A cursor is only valid against the adapter that issued it; an
    /// unparseable or tampered cursor is [`Error::InvalidRequest`].
    async fn list_users(&self, cursor: Option<&str>, limit: u32) -> Result<UserPage>;
}

/// The persistent-session port.
///
/// A refresh token belongs to a **family**: every generation descended from
/// one sign-in shares a [`Session::family_id`], and a family has exactly one
/// live generation at any instant. Redemption is a state transition on this
/// port — classify ([`resolve_refresh_token`](Self::resolve_refresh_token)),
/// then atomically rotate ([`rotate_refresh_token`](Self::rotate_refresh_token))
/// — not a read followed by writes from the service, which would race on every
/// backend.
///
/// Five obligations attach to this port. They are contract, not description:
/// an adapter either meets them or it does not ship. The shared conformance
/// suite (`oidc_exchange_test_utils::session_contract`) asserts each one
/// against every implementation, including `MockRepository`.
///
/// | | Obligation |
/// |---|---|
/// | **SR1** | **Consistency.** [`resolve_refresh_token`](Self::resolve_refresh_token) is strongly consistent with the most recent write. Its negative and retired answers *are* security outcomes — an eventually consistent read turns a revoked token into a live one and a reuse alarm into a silent rejection. A lookup that overlaps a refresh answers as if it had come just before or just after it, or fails: an answer put together from both would end the session of an honest client as reuse. |
/// | **SR2** | **Atomicity.** [`rotate_refresh_token`](Self::rotate_refresh_token) applies its three effects — delete the live session, write the retirement record, install the replacement — as one atomic unit conditioned on `live_hash` still being live **and** its stored `scopes` still matching `replacement.scopes`, or applies none of them. A partial application either strands the old generation as still-valid or locks the holder out of a session they legitimately hold; conditioning on `scopes` prevents a concurrent refresh from overwriting a scope narrowing applied by [`update_session_scopes`](Self::update_session_scopes). |
/// | **SR3** | **Single live generation.** At most one generation of a family is live at any instant, under concurrent redemption. Two callers redeeming the same hash produce exactly one `true` return. |
/// | **SR4** | **Retirement durability.** By the time a rotation is observable, the retirement record it wrote is readable. A rotation whose replacement is visible before its retirement record leaves a window in which reuse reads as unknown. |
/// | **SR5** | **Revocation completeness.** [`revoke_family`](Self::revoke_family) removes the family's live generation and every retained retirement record, and returns the count removed, or it errors; it removes nothing of a family that belongs to another user than the one it is given. [`revoke_all_user_sessions`](Self::revoke_all_user_sessions) gives the same removal guarantee across all of a user's families and returns the number of live sessions (families with a live generation) removed. [`revoke_user_sessions_by_kind`](Self::revoke_user_sessions_by_kind) gives the same removal guarantee across every family of a user matching the given `SessionKind`, leaves families of the other kind and their retirement records untouched, and returns the number of matching live sessions removed. None reports success for work it did not do. |
///
/// # OAuth 2.1 transactions and authorization codes
///
/// The port also persists the OAuth 2.1 Authorization Server's
/// [`AuthTransaction`]s (keyed by `tx_id`) and [`AuthorizationCode`]s (keyed
/// by `code_hash`). These methods carry their own obligations, asserted by
/// `oidc_exchange_test_utils::oauth21_contract`:
///
/// | | Obligation |
/// |---|---|
/// | **OA1** | **Consistency.** Every transaction and code operation is strongly consistent with the most recent write. |
/// | **OA2** | **Clock-explicit expiry.** Operations evaluate `expires_at` / `retain_until` against the caller's `now` directly; correctness never depends on [`cleanup_expired_sessions`](Self::cleanup_expired_sessions) having swept expired rows. |
/// | **OA3** | **Compare-and-swap transitions.** Each transition is one atomic conditional write on the expected state, the digest, and `expires_at > now`; exactly one of N concurrent callers wins and a losing or non-matching call writes nothing. |
/// | **OA4** | **Atomic approval.** [`approve_auth_transaction`](Self::approve_auth_transaction) deletes the transaction and inserts the code as one unit, or applies neither. |
/// | **OA5** | **Single-use codes with replay retention.** [`consume_authorization_code`](Self::consume_authorization_code) returns `Consumed` at most once per code, then `AlreadyConsumed` until `retain_until`. |
/// | **OA6** | **No overwrite.** [`put_auth_transaction`](Self::put_auth_transaction) and the code insert inside approval never overwrite an existing row. |
/// | **OA7** | **Complete listing.** [`list_authorization_codes`](Self::list_authorization_codes) returns every matching code whose approval returned before the call started. An index that can lag behind the approval does not meet this. |
/// | **OA8** | **Cancel and narrow before redemption only.** [`cancel_authorization_code`](Self::cancel_authorization_code) and [`update_authorization_code_scopes`](Self::update_authorization_code_scopes) are atomic with [`consume_authorization_code`](Self::consume_authorization_code): they write nothing once a code is consumed, a cancelled code is never `Consumed`, and `Consumed` carries the scopes of every narrowing that returned `true`. |
///
/// Digest parameters (`upstream_state_hash`, `nonce_hash`, `code_hash`) are
/// `&Secret<String>` so an adapter that leaves one out of its span
/// `skip(...)` fails to compile. Digest comparisons that an adapter performs
/// in process (rather than inside a store-side condition) use constant-time
/// equality (`Secret<String>`'s `PartialEq`). Adapters never log, audit, or
/// embed digests, raw codes, or nonces.
///
/// Identifiers passed to this port are minted by core: refresh-token hashes
/// are SHA-256 hex digests of opaque tokens (never the raw tokens), and family
/// ids are `fam_` + lowercase ULID
/// ([`crate::domain::is_valid_family_id`]). Implementations must never log,
/// audit, or embed raw refresh tokens; hashes are the only durable form.
#[async_trait]
pub trait SessionRepository: Send + Sync {
    /// Write one generation's row. At exchange this is the generation-0 row of
    /// a brand-new family; the caller owns assigning `family_id`, `generation`,
    /// and `rotated_at`.
    async fn store_refresh_token(&self, session: &Session) -> Result<()>;

    /// Return the live session stored under `token_hash`, if any. Retirement
    /// records are not sessions: a retired hash yields `None` here. For callers
    /// that need only liveness.
    ///
    /// The answer is as of the most recent write, by any instance: the service
    /// uses it to find out whether a session ended while it signed the access
    /// token.
    ///
    /// The token-hash parameter is `&Secret<String>` rather than `&str` so an
    /// adapter that leaves it out of its span `skip(...)` fails to compile
    /// instead of publishing the session lookup key as a span field; the raw
    /// digest is reached through `expose()` only where a store key is built.
    async fn get_session_by_refresh_token(
        &self,
        token_hash: &Secret<String>,
    ) -> Result<Option<Session>>;

    /// Classify `token_hash` against the family state — the live generations
    /// and the retained [`RetiredRefreshToken`] records. Strongly consistent
    /// with the most recent write (SR1).
    ///
    /// The port classifies; it does not decide policy. Whether a retired hash
    /// leads to a rotation or to a reuse alarm depends on the grace period,
    /// which is evaluated once in the core against configuration, not once per
    /// adapter.
    async fn resolve_refresh_token(&self, token_hash: &str) -> Result<RefreshResolution>;

    /// Compare-and-swap one redemption: delete the live session named by
    /// `live_hash`, write a [`RetiredRefreshToken`] for it naming
    /// `replacement.refresh_token_hash` as successor, and install `replacement`
    /// — as one atomic unit conditioned on `live_hash` still being that
    /// family's live generation **and** its stored `scopes` still equalling
    /// `replacement.scopes` (SR2), so a concurrent
    /// [`update_session_scopes`](Self::update_session_scopes) is never
    /// overwritten by a rotation that read the pre-narrowing scopes.
    ///
    /// Returns `true` when the swap was applied, `false` when the condition
    /// failed because a concurrent redemption moved the live generation first
    /// (SR3). A `false` return must leave the store byte-identical: no partial
    /// delete, no orphaned retirement record, no installed replacement. The
    /// replacement inherits the family's absolute `expires_at`; rotation never
    /// moves the deadline.
    async fn rotate_refresh_token(&self, live_hash: &str, replacement: &Session) -> Result<bool>;

    /// Delete the live session stored under `token_hash`, and return whether
    /// this call deleted one. `false` means that nothing was stored there: the
    /// hash is unknown, the session has ended, or a refresh has replaced it, in
    /// which case it is live under another hash. Of overlapping calls of this
    /// method and [`rotate_refresh_token`](Self::rotate_refresh_token) for one
    /// hash, at most one returns `true`. Does not touch retirement records.
    async fn revoke_session(&self, token_hash: &Secret<String>) -> Result<bool>;

    /// Remove the live generation and every retained retirement record of the
    /// family `family_id` of user `user_id`, returning the total number
    /// removed (SR5). Idempotent: revoking an unknown (but well-formed) family
    /// id returns `Ok(0)`.
    ///
    /// `user_id` is the family's owner as the caller learned it together with
    /// the family: from the session or retirement record, the authorization
    /// code, or the `sub` of a verified access token. A store may need it to
    /// find the family without searching the whole store (DynamoDB reads that
    /// user's roster). A family of another user is not touched and counts `0`.
    async fn revoke_family(&self, user_id: &str, family_id: &str) -> Result<u64>;

    /// Remove every live generation and retained retirement record across all
    /// of a user's families (the SR5 guarantee, family-set-wide), returning the
    /// number of **sessions** removed: families that had a live generation
    /// (including one past `expires_at` that the reaper has not swept, and a
    /// pre-rotation row with no `family_id`, which counts as one). Retirement
    /// records are not counted. Idempotent: no live sessions returns `Ok(0)`.
    async fn revoke_all_user_sessions(&self, user_id: &str) -> Result<u64>;

    /// Remove every live generation and retained retirement record across
    /// every family of `user_id` whose `session_kind` equals `session_kind`
    /// (SR5 scoped to that kind), leaving families of the other kind and
    /// their retirement records untouched. Returns the number of matching
    /// **sessions** removed — families of that kind with a live generation
    /// (including one past `expires_at` the reaper has not swept, and a
    /// pre-rotation row with no `family_id` when `session_kind` is
    /// `FirstParty`). Retirement records and live-less families are removed
    /// but never counted. Pre-migration rows without `session_kind` match
    /// `FirstParty` only. Idempotent: no matching live sessions returns
    /// `Ok(0)`.
    async fn revoke_user_sessions_by_kind(
        &self,
        user_id: &str,
        session_kind: SessionKind,
    ) -> Result<u64>;

    /// Compare-and-swap a live family's granted scopes: atomically replace
    /// `scopes` with `new_scopes` on the live session `(token_hash,
    /// family_id)` **only if** its stored `scopes` still equal
    /// `expected_scopes`, returning `Ok(true)`. Returns `Ok(false)` and
    /// modifies nothing when no live generation matches (a concurrent
    /// rotation or revocation) or the stored scopes differ (a concurrent
    /// narrowing). Both slices are validated, deduplicated, sorted scope
    /// tokens, so equality is element-wise. The port does not check
    /// `new_scopes ⊆ expected_scopes`; that policy lives in core.
    async fn update_session_scopes(
        &self,
        token_hash: &Secret<String>,
        family_id: &str,
        expected_scopes: &[String],
        new_scopes: &[String],
    ) -> Result<bool>;

    /// List the live generation of each of `user_id`'s families whose
    /// `expires_at` is after `now`, ordered by `created_at` descending, at most
    /// `limit` entries; `usize::MAX` returns them all. Retired generations are
    /// never returned, so a rotated family appears once. Strongly consistent
    /// with the most recent write, and a family that is live for the whole call
    /// is never left out because it is rotated meanwhile: callers take a missing
    /// session to have ended. An adapter that cannot tell returns an error.
    /// Adapters do not mint ids; core maps results to
    /// [`crate::domain::SessionSummary`].
    async fn list_live_sessions(
        &self,
        user_id: &str,
        now: Timestamp,
        limit: usize,
    ) -> Result<Vec<Session>>;

    /// Count live sessions whose `expires_at` is in the future.
    async fn count_active_sessions(&self) -> Result<u64>;

    /// Delete all expired rows — sessions past their `expires_at`,
    /// retirement records past their retention deadline, OAuth 2.1
    /// [`AuthTransaction`]s with `expires_at < now`, and
    /// [`AuthorizationCode`]s with `retain_until < now` — returning the
    /// combined number deleted. Live transactions, unexpired codes, and
    /// consumed codes still inside `retain_until` (replay-retained) are never
    /// removed. Stores whose OAuth 2.1 rows expire natively (Valkey key TTLs)
    /// need not sweep them; DynamoDB sweeps what its TTL has not yet reaped.
    /// On stores without native record expiry
    /// (Postgres, SQLite, LMDB) the sweep also reclaims expired single-use
    /// records written by [`Self::put_single_use`], and the returned count
    /// covers those too; on stores with native expiry (DynamoDB TTL, Valkey
    /// `SET PX`) single-use records need no sweep. Correctness of
    /// [`Self::put_single_use`] / [`Self::take_single_use`] never depends on
    /// this having run — both evaluate `expires_at` themselves.
    async fn cleanup_expired_sessions(&self) -> Result<u64>;

    /// Atomically claim a single-use key: insert-if-absent for a nonce or
    /// assertion-replay marker ([`crate::domain::SingleUseRecord`]).
    ///
    /// Returns `Ok(true)` when *this* call wrote the record, and `Ok(false)` when a live
    /// record already held `key` (someone else claimed it first). A record whose
    /// `expires_at` has passed counts as absent: it does not block the write, so an
    /// expired marker's key is reusable without waiting for a sweep. Exactly one of N
    /// concurrent calls for one live key observes `true`.
    ///
    /// `key` must be a namespaced digest (`"nonce:<sha256hex>"` or
    /// `"assertion:<provider>:[d:]<sha256hex>"`) — storage never holds raw nonce or raw
    /// assertion material — or the OAuth 2.1 redemption marker
    /// `"oauth_code_replay:<family_id>"`, which carries only the non-secret family id.
    async fn put_single_use(&self, key: &str, expires_at: Timestamp) -> Result<bool>;

    /// Atomically burn a single-use key: remove-and-report.
    ///
    /// Returns `Ok(true)` when a live record was found and is now gone (this call
    /// consumed it), `Ok(false)` when no live record existed — an absent key, an
    /// already-burned key, and an expired one are indistinguishable to the caller. The
    /// check-and-remove is one atomic operation, so exactly one of N concurrent calls
    /// for one live key observes `true`.
    async fn take_single_use(&self, key: &str) -> Result<bool>;

    /// Whether a live single-use record holds `key`. Reads only: unlike
    /// [`Self::take_single_use`] the record stays. Strongly consistent with the
    /// most recent write; an expired record counts as absent.
    async fn single_use_exists(&self, key: &str) -> Result<bool>;

    // ------------------------------------------------------------------
    // OAuth 2.1 transactions and authorization codes (OA1–OA8)
    // ------------------------------------------------------------------

    /// Insert a new transaction (normally in `PendingUpstream`) keyed by
    /// `tx.tx_id`. Insert-only (OA6): an existing row under the same `tx_id`
    /// is never overwritten and the call fails with `Error::StoreError`.
    /// Writing a transaction whose `expires_at` has already passed is legal
    /// storage state — it simply reads as absent everywhere (stores with
    /// native TTL apply their usual `>= 1s` floor). Adapters set any native
    /// expiry from `tx.expires_at`.
    async fn put_auth_transaction(&self, tx: &AuthTransaction) -> Result<()>;

    /// Atomically claim a transaction for `GET /callback` (OA3): iff the row
    /// is in `PendingUpstream`, its `upstream_state_hash` equals
    /// `upstream_state_hash`, and `expires_at > now`, move it to `Exchanging`
    /// (no other field changes) and return `Some(tx)` as it now stands.
    ///
    /// Returns `None` — writing nothing, so a mismatched callback leaves the
    /// transaction claimable by the genuine one — when the row is absent,
    /// expired, in any other state (including already claimed), or the hash
    /// differs. The four cases are indistinguishable to the caller. Exactly
    /// one of N concurrent matching calls returns `Some`.
    async fn claim_auth_transaction_for_callback(
        &self,
        tx_id: &str,
        upstream_state_hash: &Secret<String>,
        now: Timestamp,
    ) -> Result<Option<AuthTransaction>>;

    /// Atomically move an `Exchanging` transaction to `AwaitingConsent`
    /// (OA3): iff the row is in `Exchanging` and `expires_at > now`, set
    /// `state = AwaitingConsent`, `user_id = Some(user_id)`, `email`,
    /// `display_name`, `nonce_hash = Some(nonce_hash)`, and the new
    /// `expires_at` (the consent window, `now + tx_ttl`; native expiry moves
    /// with it), and return `true`. Returns `false` and writes nothing when
    /// the row is absent, expired, or in any other state. At most one call
    /// returns `true` per transaction.
    #[allow(clippy::too_many_arguments)]
    async fn set_auth_transaction_awaiting_consent(
        &self,
        tx_id: &str,
        user_id: &str,
        email: Option<&str>,
        display_name: Option<&str>,
        nonce_hash: &Secret<String>,
        expires_at: Timestamp,
        now: Timestamp,
    ) -> Result<bool>;

    /// Strongly consistent read of a transaction for the consent UI: `Some`
    /// only when the row is in `AwaitingConsent` and `expires_at > now`;
    /// `None` when absent, expired, `PendingUpstream`, or `Exchanging`.
    /// Read-only.
    async fn get_auth_transaction(
        &self,
        tx_id: &str,
        now: Timestamp,
    ) -> Result<Option<AuthTransaction>>;

    /// Approve a consent transaction (OA3, OA4, OA6). Evaluated in order:
    ///
    /// 1. Absent, expired (`expires_at <= now`), or not in `AwaitingConsent`
    ///    → `NotFoundOrExpired`; nothing written.
    /// 2. Stored `nonce_hash` differs from `nonce_hash` (constant-time) →
    ///    `NonceMismatch`; the transaction is left intact and no code is
    ///    written, so a forged submission cannot cancel a legitimate flow.
    /// 3. Otherwise delete the transaction **and** insert `code` (keyed by
    ///    `code.code_hash`, insert-only, native expiry from
    ///    `code.retain_until`) as one atomic unit, returning `Applied(tx)`
    ///    with the transaction as it stood before deletion.
    ///
    /// If a row already exists under `code.code_hash`, the call fails with
    /// `Error::StoreError` and applies neither effect — the transaction stays
    /// in `AwaitingConsent` and the existing code is untouched. Concurrent
    /// calls on one transaction yield exactly one `Applied` and store exactly
    /// one code; the losers observe `NotFoundOrExpired`.
    async fn approve_auth_transaction(
        &self,
        tx_id: &str,
        nonce_hash: &Secret<String>,
        code: &AuthorizationCode,
        now: Timestamp,
    ) -> Result<AuthTxDecisionResult>;

    /// Deny a consent transaction (OA3): the same checks, in the same order
    /// and with the same no-write outcomes, as
    /// [`approve_auth_transaction`](Self::approve_auth_transaction) steps 1–2;
    /// on success atomically delete the transaction and return
    /// `Applied(tx)` with the transaction as it stood before deletion.
    /// Exactly one of N concurrent calls observes `Applied`.
    async fn deny_auth_transaction(
        &self,
        tx_id: &str,
        nonce_hash: &Secret<String>,
        now: Timestamp,
    ) -> Result<AuthTxDecisionResult>;

    /// Unconditionally delete a transaction in any state (used to abort an
    /// `Exchanging` transaction on an upstream, policy, or audit failure).
    /// Idempotent: deleting an absent `tx_id` succeeds without effect. Never
    /// touches authorization codes.
    async fn delete_auth_transaction(&self, tx_id: &str) -> Result<()>;

    /// Redeem an authorization code (OA3, OA5). Atomically:
    ///
    /// - unconsumed and `expires_at > now` → set `consumed_at = Some(now)` and
    ///   `retain_until = retain_until` (native expiry moves with it), return
    ///   `Consumed(code)` as it now stands. Callers pass a `retain_until` no
    ///   earlier than the code's `expires_at`.
    /// - already consumed and stored `retain_until > now` → `AlreadyConsumed`
    ///   carrying the code's `family_id`, `user_id`, `client_id`, `resource`,
    ///   and `scopes`; nothing written.
    /// - absent, unconsumed with `expires_at <= now`, or consumed with
    ///   `retain_until <= now` → `NotFoundOrExpired`; nothing written.
    ///
    /// Exactly one of N concurrent calls for one live code observes
    /// `Consumed`; every other observes `AlreadyConsumed`.
    async fn consume_authorization_code(
        &self,
        code_hash: &Secret<String>,
        now: Timestamp,
        retain_until: Timestamp,
    ) -> Result<AuthCodeConsumeResult>;

    /// List the authorization codes of `user_id` that may still open a
    /// session (OA7): unconsumed ones with `expires_at > since`, and consumed
    /// ones with `consumed_at > since`, whose redemption may still be running.
    /// In no particular order. `since` is never more than
    /// [`AUTH_CODE_LOOKBACK_MAX`] before the present.
    async fn list_authorization_codes(
        &self,
        user_id: &str,
        since: Timestamp,
    ) -> Result<Vec<AuthorizationCode>>;

    /// Delete a code that has not been consumed (OA8), so that it can never be
    /// redeemed. Returns `false` and writes nothing when the code is absent or
    /// already consumed. Exactly one of N concurrent calls returns `true`.
    ///
    /// Deliberately ignores `expires_at`: an instance whose clock runs behind
    /// may still accept a code this caller considers expired.
    async fn cancel_authorization_code(&self, code_hash: &Secret<String>) -> Result<bool>;

    /// Compare-and-swap the approved scopes of a code that has not been
    /// consumed (OA8): replace `scopes` with `new_scopes` only if they still
    /// equal `expected_scopes`, changing nothing else. Returns `false` and
    /// writes nothing when the code is absent, consumed, or holds other
    /// scopes. Both slices are validated, deduplicated, sorted scope tokens.
    /// As for [`Self::update_session_scopes`], that the new scopes are a subset
    /// is checked in core.
    async fn update_authorization_code_scopes(
        &self,
        code_hash: &Secret<String>,
        expected_scopes: &[String],
        new_scopes: &[String],
    ) -> Result<bool>;
}
