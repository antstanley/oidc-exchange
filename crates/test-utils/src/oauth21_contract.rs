//! Shared OAuth 2.1 persistence conformance harness — the OA1–OA8
//! obligations of [`oidc_exchange_core::ports::SessionRepository`]'s
//! transaction and authorization-code methods as executable, generic
//! assertions (`02-ports-and-adapters.md` → Session-store conformance suite).
//!
//! Every session adapter — DynamoDB, Postgres, SQLite, LMDB, Valkey — and
//! `MockRepository` invoke the same assertions from their own test modules.
//! As in [`crate::session_contract`], each assertion is a standalone function
//! with its own negative-space checks, so an interim adapter can run a subset
//! and a complete one runs the whole suite through
//! [`assert_full_oauth21_conformance`] (or
//! [`assert_full_oauth21_conformance_native_expiry`] for stores whose OAuth
//! rows expire natively instead of being swept — Valkey).
//!
//! ```text
//! #[tokio::test]
//! async fn sqlite_meets_oauth21_contract() {
//!     let repo = SqliteRepository::new_in_memory().await.unwrap();
//!     oidc_exchange_test_utils::oauth21_contract::assert_full_oauth21_conformance(
//!         &repo,
//!         "sqlite-oauth21-conformance",
//!     )
//!     .await;
//! }
//! ```
//!
//! # Determinism
//!
//! Identifiers (`tx_id`, digests, family ids) derive from SHA-256 of the
//! caller's `tag`, so suites sharing one physical backend never collide.
//! Time is passed to the port explicitly: each assertion captures one
//! whole-second base instant ([`oauth21_base_instant`]) and derives every
//! timestamp and every `now` argument from it by explicit offsets, so expiry
//! boundaries are exercised exactly without sleeping. Only the cleanup
//! assertions read the wall clock, because the sweep does.
//!
//! # Obligation map
//!
//! | Assertion | Spec conformance case |
//! |---|---|
//! | [`assert_transaction_fields_round_trip`] | OA1 (every field persists) |
//! | [`assert_put_rejects_duplicate_tx_id`] | duplicate `tx_id` → `StoreError`, no overwrite |
//! | [`assert_callback_claim_is_single_use_compare_and_swap`] | claim once under concurrency; `None` on mismatch, expiry, second call |
//! | [`assert_awaiting_consent_transition_is_compare_and_swap`] | `true` exactly once for unexpired `Exchanging`, `false` writing nothing otherwise |
//! | [`assert_get_returns_only_unexpired_awaiting_consent`] | `Some` only in `AwaitingConsent` before `expires_at` |
//! | [`assert_decisions_refuse_nonce_mismatch_without_mutation`] | `NonceMismatch` writes nothing |
//! | [`assert_decisions_refuse_absent_expired_or_wrong_state`] | `NotFoundOrExpired` writes nothing |
//! | [`assert_concurrent_approval_yields_exactly_one_code`] | one `Applied`, one stored code |
//! | [`assert_approve_refuses_existing_code_hash`] | existing `code_hash` → error, transaction kept |
//! | [`assert_deny_consumes_transaction_exactly_once`] | deny CAS |
//! | [`assert_delete_is_idempotent_in_any_state`] | abort path |
//! | [`assert_code_consumption_is_single_use_under_concurrency`] | `Consumed` exactly once |
//! | [`assert_consumed_code_reports_replay_until_retain_until`] | `AlreadyConsumed` with `family_id` until `retain_until` |
//! | [`assert_unconsumed_code_expires_at_expires_at`] | `NotFoundOrExpired` past `expires_at` |
//! | [`assert_codes_are_listed_while_they_may_open_a_session`] | OA7: every code of the user, as it stands, right after approval; `since` is exclusive |
//! | [`assert_concurrent_approvals_by_one_user_are_all_listed`] | OA7: approvals that run at once do not lose each other's code |
//! | [`assert_cancel_only_before_consumption`] | a cancelled code is gone for good; a consumed one is left as replay evidence |
//! | [`assert_code_scopes_are_compare_and_swap`] | narrowed once from the expected scopes, and never after consumption |
//! | [`assert_cancel_and_narrowing_race_redemption`] | OA8 under concurrency: redeemed or cancelled, never both, and no narrowing is lost |
//! | [`assert_cleanup_reaps_expired_transactions_and_codes`] | sweep reclaims expired rows, keeps live and replay-retained |
//! | [`assert_native_expiry_reclaims_transactions_and_codes`] | native-TTL stores: same reclamation without a sweep |

use std::time::Duration;

use oidc_exchange_core::domain::{
    oauth21_digest, AuthCodeConsumeResult, AuthTransaction, AuthTransactionState,
    AuthTxDecisionResult, AuthorizationCode,
};
use oidc_exchange_core::error::Error;
use oidc_exchange_core::ports::SessionRepository;
use oidc_exchange_core::secret::Secret;
use oidc_exchange_core::time::{SignedDuration, Timestamp};
use sha2::{Digest, Sha256};
use tokio::time::timeout;

use crate::session_contract::fixture_family_id;

// ---------------------------------------------------------------------------
// Named constants
// ---------------------------------------------------------------------------

/// Competing calls raced against one transaction or code.
pub const OAUTH21_CONCURRENT_CALLS: usize = 4;

/// Wall-clock bound for awaiting a race.
pub const OAUTH21_RACE_TIMEOUT: Duration = Duration::from_secs(10);

/// Fixture transaction lifetime (`tx_ttl`): `base + 10m`.
pub const FIXTURE_TX_TTL_SECS: i64 = 10 * 60;

/// Fixture consent window set on entering `AwaitingConsent`: `base + 15m`,
/// deliberately different from [`FIXTURE_TX_TTL_SECS`] so the reset is
/// observable.
pub const FIXTURE_CONSENT_TTL_SECS: i64 = 15 * 60;

/// Fixture authorization-code lifetime (`auth_code_ttl`).
pub const FIXTURE_CODE_TTL_SECS: i64 = 60;

/// Fixture replay-retention deadline passed to consumption: `base + 1h`.
pub const FIXTURE_RETAIN_SECS: i64 = 60 * 60;

/// How long [`assert_native_expiry_reclaims_transactions_and_codes`] waits
/// for native expiry of already-expired rows: past the `>= 1s` TTL floor
/// with margin for whole-second TTL rounding.
pub const NATIVE_EXPIRY_WAIT: Duration = Duration::from_millis(2_500);

/// Codes that [`assert_cancel_and_narrowing_race_redemption`] races for.
pub const CODE_RACE_ROUNDS: usize = 24;

/// The lowercase Crockford-base32 alphabet of `tx_` ids.
const CROCKFORD_LOWERCASE: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";

/// The resource fixtures bind to.
pub const FIXTURE_OAUTH_RESOURCE: &str = "https://mcp.example.com";

/// The client fixtures bind to.
pub const FIXTURE_OAUTH_CLIENT_ID: &str = "conformance-client";

// ---------------------------------------------------------------------------
// Deterministic fixtures
// ---------------------------------------------------------------------------

/// The current instant truncated to whole seconds, so stores that persist
/// expiry as epoch seconds round-trip every fixture timestamp exactly.
pub fn oauth21_base_instant() -> Timestamp {
    Timestamp::from_second(Timestamp::now().as_second()).expect("in-range timestamp")
}

fn secs(n: i64) -> SignedDuration {
    SignedDuration::from_secs(n)
}

/// A well-formed `tx_` id derived deterministically from `seed`.
pub fn fixture_tx_id(seed: &str) -> String {
    let digest = Sha256::digest(seed.as_bytes());
    let body: String = digest
        .iter()
        .take(26)
        .map(|byte| CROCKFORD_LOWERCASE[(byte % 32) as usize] as char)
        .collect();
    format!("tx_{body}")
}

/// The fixture OAuth 2.1 digest of `seed` (lowercase hex SHA-256).
pub fn fixture_digest(seed: &str) -> Secret<String> {
    oauth21_digest(seed)
}

/// The upstream `state` string a fixture transaction was minted with.
pub fn fixture_upstream_state(tx_id: &str) -> String {
    format!("{tx_id}.conformance-state-secret")
}

/// A `PendingUpstream` transaction namespaced by `tag`/`label`, created at
/// `base` and expiring at `base + FIXTURE_TX_TTL_SECS`. Every optional
/// client-supplied field is populated so round-trips are fully exercised.
pub fn pending_transaction(tag: &str, label: &str, base: Timestamp) -> AuthTransaction {
    let tx_id = fixture_tx_id(&format!("{tag}:tx:{label}"));
    AuthTransaction {
        upstream_state_hash: oauth21_digest(&fixture_upstream_state(&tx_id)),
        upstream_nonce_hash: fixture_digest(&format!("{tag}:{label}:upstream-nonce")),
        tx_id,
        state: AuthTransactionState::PendingUpstream,
        upstream_provider: "conformance".to_string(),
        client_id: FIXTURE_OAUTH_CLIENT_ID.to_string(),
        client_name: "Conformance Client".to_string(),
        client_uri: Some("https://client.example.com".to_string()),
        logo_uri: Some("https://client.example.com/logo.png".to_string()),
        redirect_uri: "http://127.0.0.1:8765/callback".to_string(),
        code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".to_string(),
        resource: FIXTURE_OAUTH_RESOURCE.to_string(),
        requested_scopes: vec!["mcp:read".to_string(), "mcp:write".to_string()],
        client_state: Some(format!("client-state-{label}")),
        user_id: None,
        email: None,
        display_name: None,
        nonce_hash: None,
        created_at: base,
        expires_at: base + secs(FIXTURE_TX_TTL_SECS),
    }
}

/// The consent-cookie digest fixtures bind `tx` to.
pub fn fixture_nonce_hash(tx: &AuthTransaction) -> Secret<String> {
    fixture_digest(&format!("{}:consent-nonce", tx.tx_id))
}

/// The user fixtures bind consent to.
pub fn fixture_oauth_user_id(tag: &str) -> String {
    format!("usr_{}", &hex::encode(Sha256::digest(tag.as_bytes()))[..16])
}

/// What `tx` looks like after a successful
/// `set_auth_transaction_awaiting_consent` with the fixture arguments used by
/// [`seed_awaiting_consent`].
pub fn expected_awaiting(tx: &AuthTransaction, tag: &str, base: Timestamp) -> AuthTransaction {
    let mut expected = tx.clone();
    expected.state = AuthTransactionState::AwaitingConsent;
    expected.user_id = Some(fixture_oauth_user_id(tag));
    expected.email = Some("consent@example.com".to_string());
    expected.display_name = Some("Consent User".to_string());
    expected.nonce_hash = Some(fixture_nonce_hash(tx));
    expected.expires_at = base + secs(FIXTURE_CONSENT_TTL_SECS);
    expected
}

/// Drive a fresh fixture transaction through the real transitions
/// (`put` → `claim` → `set_awaiting_consent`) and return it as stored in
/// `AwaitingConsent`.
pub async fn seed_awaiting_consent<S: SessionRepository + ?Sized>(
    repo: &S,
    tag: &str,
    label: &str,
    base: Timestamp,
) -> AuthTransaction {
    let tx = pending_transaction(tag, label, base);
    repo.put_auth_transaction(&tx)
        .await
        .expect("seed: put transaction");
    let claimed = repo
        .claim_auth_transaction_for_callback(&tx.tx_id, &tx.upstream_state_hash, base)
        .await
        .expect("seed: claim");
    assert!(claimed.is_some(), "seed: the fresh transaction must claim");
    let moved = repo
        .set_auth_transaction_awaiting_consent(
            &tx.tx_id,
            &fixture_oauth_user_id(tag),
            Some("consent@example.com"),
            Some("Consent User"),
            &fixture_nonce_hash(&tx),
            base + secs(FIXTURE_CONSENT_TTL_SECS),
            base,
        )
        .await
        .expect("seed: awaiting consent");
    assert!(
        moved,
        "seed: the claimed transaction must enter AwaitingConsent"
    );
    expected_awaiting(&tx, tag, base)
}

/// An unconsumed authorization code for `tx`, namespaced by `seed`, created
/// at `base`, redeemable until `base + FIXTURE_CODE_TTL_SECS`.
pub fn fixture_code(seed: &str, tx: &AuthTransaction, base: Timestamp) -> AuthorizationCode {
    let expires_at = base + secs(FIXTURE_CODE_TTL_SECS);
    AuthorizationCode {
        code_hash: fixture_digest(&format!("{seed}:code")),
        family_id: fixture_family_id(&format!("{seed}:family")),
        user_id: tx
            .user_id
            .clone()
            .unwrap_or_else(|| "usr_conformance".into()),
        client_id: tx.client_id.clone(),
        client_name: tx.client_name.clone(),
        redirect_uri: tx.redirect_uri.clone(),
        resource: tx.resource.clone(),
        scopes: vec!["mcp:read".to_string()],
        code_challenge: tx.code_challenge.clone(),
        provider: tx.upstream_provider.clone(),
        created_at: base,
        expires_at,
        consumed_at: None,
        retain_until: expires_at,
    }
}

/// Approve `tx` with `code`, asserting `Applied`.
async fn approve_ok<S: SessionRepository + ?Sized>(
    repo: &S,
    tx: &AuthTransaction,
    code: &AuthorizationCode,
    now: Timestamp,
) {
    let outcome = repo
        .approve_auth_transaction(&tx.tx_id, &fixture_nonce_hash(tx), code, now)
        .await
        .expect("approve must not error");
    assert!(
        matches!(outcome, AuthTxDecisionResult::Applied(_)),
        "approval of a live AwaitingConsent transaction must apply, got {outcome:?}"
    );
}

fn assert_store_error<T: std::fmt::Debug>(result: Result<T, Error>, what: &str) {
    match result {
        Err(Error::StoreError { .. }) => {}
        other => panic!("{what} must fail with Error::StoreError, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Transactions
// ---------------------------------------------------------------------------

/// **OA1.** Every transaction field — including all optional client fields
/// and the consent-time fields — survives storage exactly, and the `None`
/// spellings of the optional fields survive too.
pub async fn assert_transaction_fields_round_trip<S: SessionRepository + ?Sized>(
    repo: &S,
    tag: &str,
) {
    let base = oauth21_base_instant();
    let expected = seed_awaiting_consent(repo, tag, "full", base).await;
    let stored = repo
        .get_auth_transaction(&expected.tx_id, base)
        .await
        .expect("get")
        .expect("the AwaitingConsent transaction must be readable");
    assert_eq!(stored, expected, "every transaction field must round-trip");

    // Sparse variant: no optional client fields, empty scope list, no email
    // or display name.
    let mut sparse = pending_transaction(tag, "sparse", base);
    sparse.client_uri = None;
    sparse.logo_uri = None;
    sparse.requested_scopes = Vec::new();
    sparse.client_state = None;
    repo.put_auth_transaction(&sparse)
        .await
        .expect("put sparse");
    let claimed = repo
        .claim_auth_transaction_for_callback(&sparse.tx_id, &sparse.upstream_state_hash, base)
        .await
        .expect("claim sparse")
        .expect("sparse transaction must claim");
    let mut expected_claimed = sparse.clone();
    expected_claimed.state = AuthTransactionState::Exchanging;
    assert_eq!(
        claimed, expected_claimed,
        "a claim returns the transaction with only its state moved to Exchanging"
    );
    assert!(repo
        .set_auth_transaction_awaiting_consent(
            &sparse.tx_id,
            &fixture_oauth_user_id(tag),
            None,
            None,
            &fixture_nonce_hash(&sparse),
            base + secs(FIXTURE_CONSENT_TTL_SECS),
            base,
        )
        .await
        .expect("set sparse"));
    let mut expected_sparse = expected_claimed;
    expected_sparse.state = AuthTransactionState::AwaitingConsent;
    expected_sparse.user_id = Some(fixture_oauth_user_id(tag));
    expected_sparse.nonce_hash = Some(fixture_nonce_hash(&sparse));
    expected_sparse.expires_at = base + secs(FIXTURE_CONSENT_TTL_SECS);
    assert_eq!(
        repo.get_auth_transaction(&sparse.tx_id, base)
            .await
            .expect("get sparse"),
        Some(expected_sparse),
        "absent optional fields must round-trip as None / empty"
    );

    for tx_id in [&expected.tx_id, &sparse.tx_id] {
        repo.delete_auth_transaction(tx_id).await.expect("cleanup");
    }
}

/// **OA6.** `put_auth_transaction` is insert-only: a second put under the
/// same `tx_id` fails with `Error::StoreError` and the original row is
/// unchanged (still claimable with its own digest, not the intruder's).
pub async fn assert_put_rejects_duplicate_tx_id<S: SessionRepository + ?Sized>(
    repo: &S,
    tag: &str,
) {
    let base = oauth21_base_instant();
    let original = pending_transaction(tag, "dup", base);
    repo.put_auth_transaction(&original)
        .await
        .expect("first put");

    let mut intruder = original.clone();
    intruder.upstream_state_hash = fixture_digest(&format!("{tag}:intruder-state"));
    intruder.redirect_uri = "https://attacker.example/cb".to_string();
    assert_store_error(
        repo.put_auth_transaction(&intruder).await,
        "a duplicate put_auth_transaction",
    );

    assert_eq!(
        repo.claim_auth_transaction_for_callback(
            &original.tx_id,
            &intruder.upstream_state_hash,
            base
        )
        .await
        .expect("claim with intruder digest"),
        None,
        "the rejected put must not have overwritten the stored digest"
    );
    let claimed = repo
        .claim_auth_transaction_for_callback(&original.tx_id, &original.upstream_state_hash, base)
        .await
        .expect("claim with original digest")
        .expect("the original transaction must still be claimable");
    assert_eq!(
        claimed.redirect_uri, original.redirect_uri,
        "the rejected put must not have overwritten any field"
    );
    repo.delete_auth_transaction(&original.tx_id)
        .await
        .expect("cleanup");
}

/// **OA2/OA3.** The callback claim is a single-use compare-and-swap:
/// `None` for an absent id, a mismatched digest, or `now >= expires_at` —
/// each leaving the transaction claimable — then exactly one `Some` among
/// [`OAUTH21_CONCURRENT_CALLS`] concurrent matching claims, and `None` for
/// every later call. An `Exchanging` transaction is never visible to
/// `get_auth_transaction`.
pub async fn assert_callback_claim_is_single_use_compare_and_swap<S: SessionRepository + ?Sized>(
    repo: &S,
    tag: &str,
) {
    let base = oauth21_base_instant();
    let tx = pending_transaction(tag, "claim", base);
    repo.put_auth_transaction(&tx).await.expect("put");

    assert_eq!(
        repo.claim_auth_transaction_for_callback(
            &fixture_tx_id(&format!("{tag}:tx:absent")),
            &tx.upstream_state_hash,
            base
        )
        .await
        .expect("claim absent"),
        None,
        "an absent transaction must not claim"
    );
    assert_eq!(
        repo.claim_auth_transaction_for_callback(
            &tx.tx_id,
            &fixture_digest(&format!("{}.wrong-secret", tx.tx_id)),
            base
        )
        .await
        .expect("claim mismatched"),
        None,
        "a mismatched upstream_state_hash must not claim"
    );
    assert_eq!(
        repo.claim_auth_transaction_for_callback(&tx.tx_id, &tx.upstream_state_hash, tx.expires_at)
            .await
            .expect("claim at expiry"),
        None,
        "a transaction must not claim once now >= expires_at"
    );

    let now = base + secs(1);
    let hash = &tx.upstream_state_hash;
    let id = tx.tx_id.as_str();
    let results = timeout(OAUTH21_RACE_TIMEOUT, async {
        let (a, b, c, d) = tokio::join!(
            repo.claim_auth_transaction_for_callback(id, hash, now),
            repo.claim_auth_transaction_for_callback(id, hash, now),
            repo.claim_auth_transaction_for_callback(id, hash, now),
            repo.claim_auth_transaction_for_callback(id, hash, now),
        );
        [a, b, c, d]
    })
    .await
    .expect("concurrent claims must complete inside OAUTH21_RACE_TIMEOUT");
    let winners: Vec<AuthTransaction> = results
        .into_iter()
        .filter_map(|r| r.expect("a competing claim must not error"))
        .collect();
    assert_eq!(
        winners.len(),
        1,
        "exactly one of {OAUTH21_CONCURRENT_CALLS} concurrent claims may win"
    );
    let mut expected = tx.clone();
    expected.state = AuthTransactionState::Exchanging;
    assert_eq!(
        winners[0], expected,
        "the winner sees the claimed transaction"
    );

    assert_eq!(
        repo.claim_auth_transaction_for_callback(&tx.tx_id, &tx.upstream_state_hash, now)
            .await
            .expect("second claim"),
        None,
        "a claimed transaction must never claim again"
    );
    assert_eq!(
        repo.get_auth_transaction(&tx.tx_id, now)
            .await
            .expect("get exchanging"),
        None,
        "an Exchanging transaction must not be visible to get_auth_transaction"
    );
    repo.delete_auth_transaction(&tx.tx_id)
        .await
        .expect("cleanup");
}

/// **OA2/OA3.** `set_auth_transaction_awaiting_consent` returns `false` and
/// writes nothing for an absent, `PendingUpstream`, or expired transaction;
/// returns `true` exactly once among concurrent calls on an unexpired
/// `Exchanging` one (applying every consent-time field and the new
/// `expires_at`); and returns `false` without overwriting anything when
/// called again.
pub async fn assert_awaiting_consent_transition_is_compare_and_swap<
    S: SessionRepository + ?Sized,
>(
    repo: &S,
    tag: &str,
) {
    let base = oauth21_base_instant();
    let tx = pending_transaction(tag, "awaiting", base);
    let user_id = fixture_oauth_user_id(tag);
    let nonce_hash = fixture_nonce_hash(&tx);
    let consent_expiry = base + secs(FIXTURE_CONSENT_TTL_SECS);

    assert!(
        !repo
            .set_auth_transaction_awaiting_consent(
                &tx.tx_id,
                &user_id,
                None,
                None,
                &nonce_hash,
                consent_expiry,
                base
            )
            .await
            .expect("set absent"),
        "an absent transaction must not transition"
    );

    repo.put_auth_transaction(&tx).await.expect("put");
    assert!(
        !repo
            .set_auth_transaction_awaiting_consent(
                &tx.tx_id,
                &user_id,
                None,
                None,
                &nonce_hash,
                consent_expiry,
                base
            )
            .await
            .expect("set pending"),
        "a PendingUpstream transaction must not skip Exchanging"
    );
    // Negative space: the refused call wrote nothing — the transaction is
    // still PendingUpstream and claimable.
    assert!(
        repo.claim_auth_transaction_for_callback(&tx.tx_id, &tx.upstream_state_hash, base)
            .await
            .expect("claim")
            .is_some(),
        "the refused transition must leave the transaction PendingUpstream"
    );

    assert!(
        !repo
            .set_auth_transaction_awaiting_consent(
                &tx.tx_id,
                &user_id,
                None,
                None,
                &nonce_hash,
                consent_expiry,
                tx.expires_at
            )
            .await
            .expect("set expired"),
        "an Exchanging transaction must not transition once now >= expires_at"
    );

    let now = base + secs(1);
    let email = Some("consent@example.com");
    let name = Some("Consent User");
    let id = tx.tx_id.as_str();
    let user = user_id.as_str();
    let nonce = &nonce_hash;
    let results = timeout(OAUTH21_RACE_TIMEOUT, async {
        let (a, b, c, d) = tokio::join!(
            repo.set_auth_transaction_awaiting_consent(
                id,
                user,
                email,
                name,
                nonce,
                consent_expiry,
                now
            ),
            repo.set_auth_transaction_awaiting_consent(
                id,
                user,
                email,
                name,
                nonce,
                consent_expiry,
                now
            ),
            repo.set_auth_transaction_awaiting_consent(
                id,
                user,
                email,
                name,
                nonce,
                consent_expiry,
                now
            ),
            repo.set_auth_transaction_awaiting_consent(
                id,
                user,
                email,
                name,
                nonce,
                consent_expiry,
                now
            ),
        );
        [a, b, c, d]
    })
    .await
    .expect("concurrent transitions must complete inside OAUTH21_RACE_TIMEOUT");
    let wins = results
        .into_iter()
        .map(|r| r.expect("a competing transition must not error"))
        .filter(|won| *won)
        .count();
    assert_eq!(wins, 1, "exactly one concurrent transition may return true");

    let expected = expected_awaiting(&tx, tag, base);
    assert_eq!(
        repo.get_auth_transaction(&tx.tx_id, now)
            .await
            .expect("get"),
        Some(expected.clone()),
        "the transition must apply state, user fields, nonce_hash, and the new expires_at"
    );

    assert!(
        !repo
            .set_auth_transaction_awaiting_consent(
                &tx.tx_id,
                "usr_overwrite",
                Some("overwrite@example.com"),
                None,
                &fixture_digest("overwrite-nonce"),
                consent_expiry + secs(60),
                now
            )
            .await
            .expect("set again"),
        "an AwaitingConsent transaction must not transition again"
    );
    assert_eq!(
        repo.get_auth_transaction(&tx.tx_id, now)
            .await
            .expect("get after refused overwrite"),
        Some(expected),
        "the refused second transition must write nothing"
    );
    repo.delete_auth_transaction(&tx.tx_id)
        .await
        .expect("cleanup");
}

/// **OA1/OA2.** `get_auth_transaction` returns `Some` only for an
/// `AwaitingConsent` transaction strictly before its `expires_at`: never for
/// an absent id, `PendingUpstream`, `Exchanging`, or `now >= expires_at`.
pub async fn assert_get_returns_only_unexpired_awaiting_consent<S: SessionRepository + ?Sized>(
    repo: &S,
    tag: &str,
) {
    let base = oauth21_base_instant();
    let tx = pending_transaction(tag, "get", base);
    assert_eq!(
        repo.get_auth_transaction(&tx.tx_id, base)
            .await
            .expect("get absent"),
        None,
        "an absent transaction must read None"
    );
    repo.put_auth_transaction(&tx).await.expect("put");
    assert_eq!(
        repo.get_auth_transaction(&tx.tx_id, base)
            .await
            .expect("get pending"),
        None,
        "a PendingUpstream transaction must read None"
    );
    repo.delete_auth_transaction(&tx.tx_id)
        .await
        .expect("reset");

    let awaiting = seed_awaiting_consent(repo, tag, "get", base).await;
    let last_valid = awaiting.expires_at - secs(1);
    assert_eq!(
        repo.get_auth_transaction(&awaiting.tx_id, last_valid)
            .await
            .expect("get before expiry"),
        Some(awaiting.clone()),
        "AwaitingConsent must read Some until expires_at"
    );
    assert_eq!(
        repo.get_auth_transaction(&awaiting.tx_id, awaiting.expires_at)
            .await
            .expect("get at expiry"),
        None,
        "AwaitingConsent must read None once now >= expires_at"
    );
    repo.delete_auth_transaction(&awaiting.tx_id)
        .await
        .expect("cleanup");
}

// ---------------------------------------------------------------------------
// Consent decisions
// ---------------------------------------------------------------------------

/// **OA3.** A decision carrying the wrong `nonce_hash` returns
/// `NonceMismatch` for both `approve` and `deny`, mutates nothing (the
/// transaction reads back identically), and writes no code; the genuine
/// nonce still approves afterwards.
pub async fn assert_decisions_refuse_nonce_mismatch_without_mutation<
    S: SessionRepository + ?Sized,
>(
    repo: &S,
    tag: &str,
) {
    let base = oauth21_base_instant();
    let tx = seed_awaiting_consent(repo, tag, "nonce", base).await;
    let forged = fixture_digest(&format!("{tag}:forged-nonce"));
    let forged_code = fixture_code(&format!("{tag}:forged"), &tx, base);
    let now = base + secs(1);

    assert_eq!(
        repo.approve_auth_transaction(&tx.tx_id, &forged, &forged_code, now)
            .await
            .expect("approve with forged nonce"),
        AuthTxDecisionResult::NonceMismatch
    );
    assert_eq!(
        repo.deny_auth_transaction(&tx.tx_id, &forged, now)
            .await
            .expect("deny with forged nonce"),
        AuthTxDecisionResult::NonceMismatch
    );
    assert_eq!(
        repo.get_auth_transaction(&tx.tx_id, now)
            .await
            .expect("get after mismatch"),
        Some(tx.clone()),
        "a nonce mismatch must leave the transaction byte-identical"
    );
    assert_eq!(
        repo.consume_authorization_code(
            &forged_code.code_hash,
            now,
            base + secs(FIXTURE_RETAIN_SECS)
        )
        .await
        .expect("consume forged code"),
        AuthCodeConsumeResult::NotFoundOrExpired,
        "a nonce mismatch must write no authorization code"
    );

    let code = fixture_code(&format!("{tag}:genuine"), &tx, base);
    match repo
        .approve_auth_transaction(&tx.tx_id, &fixture_nonce_hash(&tx), &code, now)
        .await
        .expect("approve with genuine nonce")
    {
        AuthTxDecisionResult::Applied(applied) => assert_eq!(
            applied, tx,
            "Applied carries the transaction as it stood before consumption"
        ),
        other => panic!("the genuine nonce must still approve, got {other:?}"),
    }
}

/// **OA2/OA3.** `approve` and `deny` return `NotFoundOrExpired` — writing
/// nothing — for an absent transaction, one in `PendingUpstream` or
/// `Exchanging`, and an `AwaitingConsent` one at or past `expires_at`.
pub async fn assert_decisions_refuse_absent_expired_or_wrong_state<
    S: SessionRepository + ?Sized,
>(
    repo: &S,
    tag: &str,
) {
    let base = oauth21_base_instant();
    let pending = pending_transaction(tag, "wrongstate", base);
    let any_nonce = fixture_nonce_hash(&pending);
    let code = fixture_code(&format!("{tag}:wrongstate"), &pending, base);
    let retain = base + secs(FIXTURE_RETAIN_SECS);

    // Absent.
    assert_eq!(
        repo.approve_auth_transaction(&pending.tx_id, &any_nonce, &code, base)
            .await
            .expect("approve absent"),
        AuthTxDecisionResult::NotFoundOrExpired
    );
    assert_eq!(
        repo.deny_auth_transaction(&pending.tx_id, &any_nonce, base)
            .await
            .expect("deny absent"),
        AuthTxDecisionResult::NotFoundOrExpired
    );

    // PendingUpstream, then Exchanging.
    repo.put_auth_transaction(&pending).await.expect("put");
    for phase in ["PendingUpstream", "Exchanging"] {
        assert_eq!(
            repo.approve_auth_transaction(&pending.tx_id, &any_nonce, &code, base)
                .await
                .expect("approve wrong state"),
            AuthTxDecisionResult::NotFoundOrExpired,
            "approve must refuse a {phase} transaction"
        );
        assert_eq!(
            repo.deny_auth_transaction(&pending.tx_id, &any_nonce, base)
                .await
                .expect("deny wrong state"),
            AuthTxDecisionResult::NotFoundOrExpired,
            "deny must refuse a {phase} transaction"
        );
        if phase == "PendingUpstream" {
            assert!(
                repo.claim_auth_transaction_for_callback(
                    &pending.tx_id,
                    &pending.upstream_state_hash,
                    base
                )
                .await
                .expect("claim")
                .is_some(),
                "a refused decision must not have consumed the PendingUpstream transaction"
            );
        }
    }
    assert!(
        repo.set_auth_transaction_awaiting_consent(
            &pending.tx_id,
            &fixture_oauth_user_id(tag),
            None,
            None,
            &any_nonce,
            base + secs(FIXTURE_CONSENT_TTL_SECS),
            base
        )
        .await
        .expect("set"),
        "a refused decision must not have consumed the Exchanging transaction"
    );

    // AwaitingConsent, but at expiry.
    let at_expiry = base + secs(FIXTURE_CONSENT_TTL_SECS);
    assert_eq!(
        repo.approve_auth_transaction(&pending.tx_id, &any_nonce, &code, at_expiry)
            .await
            .expect("approve expired"),
        AuthTxDecisionResult::NotFoundOrExpired
    );
    assert_eq!(
        repo.deny_auth_transaction(&pending.tx_id, &any_nonce, at_expiry)
            .await
            .expect("deny expired"),
        AuthTxDecisionResult::NotFoundOrExpired
    );
    assert_eq!(
        repo.consume_authorization_code(&code.code_hash, base, retain)
            .await
            .expect("consume"),
        AuthCodeConsumeResult::NotFoundOrExpired,
        "no refused approval may have written its code"
    );
    assert!(
        repo.get_auth_transaction(&pending.tx_id, base)
            .await
            .expect("get")
            .is_some(),
        "refused decisions at expiry must leave the transaction in place"
    );
    repo.delete_auth_transaction(&pending.tx_id)
        .await
        .expect("cleanup");
}

/// **OA3/OA4.** [`OAUTH21_CONCURRENT_CALLS`] concurrent approvals of one
/// transaction, each carrying its own code, produce exactly one `Applied`
/// (the rest `NotFoundOrExpired`) and exactly one stored code — the
/// winner's. The transaction is gone afterwards.
pub async fn assert_concurrent_approval_yields_exactly_one_code<S: SessionRepository + ?Sized>(
    repo: &S,
    tag: &str,
) {
    let base = oauth21_base_instant();
    let tx = seed_awaiting_consent(repo, tag, "approve-race", base).await;
    let nonce = fixture_nonce_hash(&tx);
    let codes: Vec<AuthorizationCode> = (0..OAUTH21_CONCURRENT_CALLS)
        .map(|i| fixture_code(&format!("{tag}:race:{i}"), &tx, base))
        .collect();
    let now = base + secs(1);
    let id = tx.tx_id.as_str();
    let n = &nonce;

    let results = timeout(OAUTH21_RACE_TIMEOUT, async {
        let (a, b, c, d) = tokio::join!(
            repo.approve_auth_transaction(id, n, &codes[0], now),
            repo.approve_auth_transaction(id, n, &codes[1], now),
            repo.approve_auth_transaction(id, n, &codes[2], now),
            repo.approve_auth_transaction(id, n, &codes[3], now),
        );
        [a, b, c, d]
    })
    .await
    .expect("concurrent approvals must complete inside OAUTH21_RACE_TIMEOUT");

    let mut winner = None;
    for (index, result) in results.into_iter().enumerate() {
        match result.expect("a competing approval must not error") {
            AuthTxDecisionResult::Applied(applied) => {
                assert!(winner.is_none(), "a second concurrent approval applied");
                assert_eq!(applied, tx);
                winner = Some(index);
            }
            AuthTxDecisionResult::NotFoundOrExpired => {}
            other => panic!("a losing approval must observe NotFoundOrExpired, got {other:?}"),
        }
    }
    let winner = winner.expect("exactly one concurrent approval must apply");

    let retain = base + secs(FIXTURE_RETAIN_SECS);
    for (index, code) in codes.iter().enumerate() {
        let outcome = repo
            .consume_authorization_code(&code.code_hash, now, retain)
            .await
            .expect("consume");
        if index == winner {
            assert!(
                matches!(outcome, AuthCodeConsumeResult::Consumed(_)),
                "the winning approval's code must be stored, got {outcome:?}"
            );
        } else {
            assert_eq!(
                outcome,
                AuthCodeConsumeResult::NotFoundOrExpired,
                "a losing approval must store no code"
            );
        }
    }
    assert_eq!(
        repo.get_auth_transaction(&tx.tx_id, now)
            .await
            .expect("get after approval"),
        None,
        "an approved transaction must be consumed"
    );
}

/// **OA4/OA6.** Approving with a `code_hash` that already exists fails with
/// `Error::StoreError` and applies neither effect: the transaction stays in
/// `AwaitingConsent` and the existing code is untouched (still redeemable
/// for its own family).
pub async fn assert_approve_refuses_existing_code_hash<S: SessionRepository + ?Sized>(
    repo: &S,
    tag: &str,
) {
    let base = oauth21_base_instant();
    let first = seed_awaiting_consent(repo, tag, "codedup-a", base).await;
    let code = fixture_code(&format!("{tag}:codedup"), &first, base);
    approve_ok(repo, &first, &code, base).await;

    let second = seed_awaiting_consent(repo, tag, "codedup-b", base).await;
    let mut colliding = fixture_code(&format!("{tag}:codedup-other"), &second, base);
    colliding.code_hash = code.code_hash.clone();
    assert_store_error(
        repo.approve_auth_transaction(
            &second.tx_id,
            &fixture_nonce_hash(&second),
            &colliding,
            base,
        )
        .await,
        "approval with an existing code_hash",
    );
    assert_eq!(
        repo.get_auth_transaction(&second.tx_id, base)
            .await
            .expect("get"),
        Some(second.clone()),
        "the failed approval must not consume the transaction"
    );
    match repo
        .consume_authorization_code(&code.code_hash, base, base + secs(FIXTURE_RETAIN_SECS))
        .await
        .expect("consume original")
    {
        AuthCodeConsumeResult::Consumed(stored) => assert_eq!(
            stored.family_id, code.family_id,
            "the existing code must not have been overwritten"
        ),
        other => panic!("the original code must still be redeemable, got {other:?}"),
    }
    repo.delete_auth_transaction(&second.tx_id)
        .await
        .expect("cleanup");
}

/// **OA3.** Concurrent denials of one transaction yield exactly one
/// `Applied`; the transaction is gone afterwards (unreadable, unapprovable).
pub async fn assert_deny_consumes_transaction_exactly_once<S: SessionRepository + ?Sized>(
    repo: &S,
    tag: &str,
) {
    let base = oauth21_base_instant();
    let tx = seed_awaiting_consent(repo, tag, "deny", base).await;
    let nonce = fixture_nonce_hash(&tx);
    let now = base + secs(1);
    let id = tx.tx_id.as_str();
    let n = &nonce;

    let results = timeout(OAUTH21_RACE_TIMEOUT, async {
        let (a, b, c, d) = tokio::join!(
            repo.deny_auth_transaction(id, n, now),
            repo.deny_auth_transaction(id, n, now),
            repo.deny_auth_transaction(id, n, now),
            repo.deny_auth_transaction(id, n, now),
        );
        [a, b, c, d]
    })
    .await
    .expect("concurrent denials must complete inside OAUTH21_RACE_TIMEOUT");
    let mut applied = 0;
    for result in results {
        match result.expect("a competing denial must not error") {
            AuthTxDecisionResult::Applied(denied) => {
                assert_eq!(denied, tx);
                applied += 1;
            }
            AuthTxDecisionResult::NotFoundOrExpired => {}
            other => panic!("a losing denial must observe NotFoundOrExpired, got {other:?}"),
        }
    }
    assert_eq!(applied, 1, "exactly one concurrent denial may apply");

    assert_eq!(
        repo.get_auth_transaction(&tx.tx_id, now)
            .await
            .expect("get"),
        None
    );
    let code = fixture_code(&format!("{tag}:after-deny"), &tx, base);
    assert_eq!(
        repo.approve_auth_transaction(&tx.tx_id, &nonce, &code, now)
            .await
            .expect("approve after deny"),
        AuthTxDecisionResult::NotFoundOrExpired,
        "a denied transaction must never approve"
    );
}

/// `delete_auth_transaction` removes a transaction in any state, is
/// idempotent, and never touches authorization codes.
pub async fn assert_delete_is_idempotent_in_any_state<S: SessionRepository + ?Sized>(
    repo: &S,
    tag: &str,
) {
    let base = oauth21_base_instant();
    repo.delete_auth_transaction(&fixture_tx_id(&format!("{tag}:tx:never")))
        .await
        .expect("deleting an absent transaction succeeds");

    // PendingUpstream.
    let pending = pending_transaction(tag, "del-pending", base);
    repo.put_auth_transaction(&pending).await.expect("put");
    repo.delete_auth_transaction(&pending.tx_id)
        .await
        .expect("delete pending");
    assert_eq!(
        repo.claim_auth_transaction_for_callback(
            &pending.tx_id,
            &pending.upstream_state_hash,
            base
        )
        .await
        .expect("claim deleted"),
        None,
        "a deleted PendingUpstream transaction must not claim"
    );

    // Exchanging.
    let exchanging = pending_transaction(tag, "del-exchanging", base);
    repo.put_auth_transaction(&exchanging).await.expect("put");
    repo.claim_auth_transaction_for_callback(
        &exchanging.tx_id,
        &exchanging.upstream_state_hash,
        base,
    )
    .await
    .expect("claim")
    .expect("claims");
    repo.delete_auth_transaction(&exchanging.tx_id)
        .await
        .expect("delete exchanging");
    assert!(
        !repo
            .set_auth_transaction_awaiting_consent(
                &exchanging.tx_id,
                &fixture_oauth_user_id(tag),
                None,
                None,
                &fixture_nonce_hash(&exchanging),
                base + secs(FIXTURE_CONSENT_TTL_SECS),
                base
            )
            .await
            .expect("set deleted"),
        "a deleted Exchanging transaction must not transition"
    );

    // AwaitingConsent, alongside an unrelated stored code.
    let bystander_tx = seed_awaiting_consent(repo, tag, "del-bystander", base).await;
    let bystander = fixture_code(&format!("{tag}:del-bystander"), &bystander_tx, base);
    approve_ok(repo, &bystander_tx, &bystander, base).await;
    let awaiting = seed_awaiting_consent(repo, tag, "del-awaiting", base).await;
    repo.delete_auth_transaction(&awaiting.tx_id)
        .await
        .expect("delete awaiting");
    repo.delete_auth_transaction(&awaiting.tx_id)
        .await
        .expect("a repeated delete succeeds");
    assert_eq!(
        repo.get_auth_transaction(&awaiting.tx_id, base)
            .await
            .expect("get deleted"),
        None
    );
    assert!(
        matches!(
            repo.consume_authorization_code(
                &bystander.code_hash,
                base,
                base + secs(FIXTURE_RETAIN_SECS)
            )
            .await
            .expect("consume bystander"),
            AuthCodeConsumeResult::Consumed(_)
        ),
        "deleting transactions must never touch authorization codes"
    );

    // The deleted id is free again.
    repo.put_auth_transaction(&pending)
        .await
        .expect("a deleted tx_id can be reused");
    repo.delete_auth_transaction(&pending.tx_id)
        .await
        .expect("cleanup");
}

// ---------------------------------------------------------------------------
// Authorization codes
// ---------------------------------------------------------------------------

/// **OA5.** [`OAUTH21_CONCURRENT_CALLS`] concurrent redemptions of one live
/// code yield exactly one `Consumed` — carrying `consumed_at = Some(now)` and
/// the extended `retain_until` with every other field unchanged — and
/// `AlreadyConsumed` naming the code's family for every other caller.
pub async fn assert_code_consumption_is_single_use_under_concurrency<
    S: SessionRepository + ?Sized,
>(
    repo: &S,
    tag: &str,
) {
    let base = oauth21_base_instant();
    let tx = seed_awaiting_consent(repo, tag, "consume-race", base).await;
    let code = fixture_code(&format!("{tag}:consume-race"), &tx, base);
    approve_ok(repo, &tx, &code, base).await;

    let now = base + secs(1);
    let retain = base + secs(FIXTURE_RETAIN_SECS);
    let hash = &code.code_hash;
    let results = timeout(OAUTH21_RACE_TIMEOUT, async {
        let (a, b, c, d) = tokio::join!(
            repo.consume_authorization_code(hash, now, retain),
            repo.consume_authorization_code(hash, now, retain),
            repo.consume_authorization_code(hash, now, retain),
            repo.consume_authorization_code(hash, now, retain),
        );
        [a, b, c, d]
    })
    .await
    .expect("concurrent redemptions must complete inside OAUTH21_RACE_TIMEOUT");

    let mut expected = code.clone();
    expected.consumed_at = Some(now);
    expected.retain_until = retain;
    let replay = AuthCodeConsumeResult::AlreadyConsumed {
        family_id: code.family_id.clone(),
        user_id: code.user_id.clone(),
        client_id: code.client_id.clone(),
        resource: code.resource.clone(),
        scopes: code.scopes.clone(),
    };
    let mut consumed = 0;
    for result in results {
        match result.expect("a competing redemption must not error") {
            AuthCodeConsumeResult::Consumed(stored) => {
                assert_eq!(
                    stored, expected,
                    "Consumed carries the code as it now stands"
                );
                consumed += 1;
            }
            other => assert_eq!(
                other, replay,
                "every losing redemption must observe AlreadyConsumed with the code's family"
            ),
        }
    }
    assert_eq!(consumed, 1, "exactly one concurrent redemption may consume");
}

/// **OA2/OA5.** A consumed code reports `AlreadyConsumed` (with `family_id`,
/// `user_id`, `client_id`, `resource`, `scopes`) on every call strictly
/// before the extended `retain_until`, including calls past the original
/// `expires_at`, and `NotFoundOrExpired` from `retain_until` on; a
/// `NotFoundOrExpired` answer writes nothing.
pub async fn assert_consumed_code_reports_replay_until_retain_until<
    S: SessionRepository + ?Sized,
>(
    repo: &S,
    tag: &str,
) {
    let base = oauth21_base_instant();
    let tx = seed_awaiting_consent(repo, tag, "replay", base).await;
    let code = fixture_code(&format!("{tag}:replay"), &tx, base);
    approve_ok(repo, &tx, &code, base).await;

    let retain = base + secs(FIXTURE_RETAIN_SECS);
    assert!(matches!(
        repo.consume_authorization_code(&code.code_hash, base + secs(1), retain)
            .await
            .expect("first redemption"),
        AuthCodeConsumeResult::Consumed(_)
    ));
    let replay = AuthCodeConsumeResult::AlreadyConsumed {
        family_id: code.family_id.clone(),
        user_id: code.user_id.clone(),
        client_id: code.client_id.clone(),
        resource: code.resource.clone(),
        scopes: code.scopes.clone(),
    };
    for offset in [2, FIXTURE_CODE_TTL_SECS + 1, FIXTURE_RETAIN_SECS - 1] {
        assert_eq!(
            repo.consume_authorization_code(&code.code_hash, base + secs(offset), retain)
                .await
                .expect("replay"),
            replay,
            "a replay at base+{offset}s (before retain_until) must report AlreadyConsumed"
        );
    }
    for now in [retain, retain + secs(1)] {
        assert_eq!(
            repo.consume_authorization_code(&code.code_hash, now, retain + secs(60))
                .await
                .expect("replay after retention"),
            AuthCodeConsumeResult::NotFoundOrExpired,
            "a consumed code must read NotFoundOrExpired from retain_until on"
        );
    }
    assert_eq!(
        repo.consume_authorization_code(&code.code_hash, base + secs(3), retain)
            .await
            .expect("replay after refused call"),
        replay,
        "a NotFoundOrExpired answer must not have moved retain_until or consumed_at"
    );
}

/// **OA2.** An unconsumed code reads `NotFoundOrExpired` once
/// `now >= expires_at` (and so does an unknown digest), and that answer
/// writes nothing — the same code still redeems at an earlier `now`.
pub async fn assert_unconsumed_code_expires_at_expires_at<S: SessionRepository + ?Sized>(
    repo: &S,
    tag: &str,
) {
    let base = oauth21_base_instant();
    let retain = base + secs(FIXTURE_RETAIN_SECS);
    assert_eq!(
        repo.consume_authorization_code(
            &fixture_digest(&format!("{tag}:unknown-code")),
            base,
            retain
        )
        .await
        .expect("consume unknown"),
        AuthCodeConsumeResult::NotFoundOrExpired
    );

    let tx = seed_awaiting_consent(repo, tag, "code-expiry", base).await;
    let mut code = fixture_code(&format!("{tag}:code-expiry"), &tx, base);
    // Retained past its redemption deadline so the row outlives the probe.
    code.retain_until = retain;
    approve_ok(repo, &tx, &code, base).await;

    for now in [code.expires_at, code.expires_at + secs(1)] {
        assert_eq!(
            repo.consume_authorization_code(&code.code_hash, now, retain)
                .await
                .expect("consume expired"),
            AuthCodeConsumeResult::NotFoundOrExpired,
            "an unconsumed code must not redeem once now >= expires_at"
        );
    }
    assert!(
        matches!(
            repo.consume_authorization_code(&code.code_hash, code.expires_at - secs(1), retain)
                .await
                .expect("consume before expiry"),
            AuthCodeConsumeResult::Consumed(_)
        ),
        "the refused late redemption must have written nothing"
    );
}

// ---------------------------------------------------------------------------
// Reclamation
// ---------------------------------------------------------------------------

/// Fixtures for the reclamation assertions, all in wall-clock terms because
/// the sweep reads the clock: an expired transaction, a live one, a code
/// past `retain_until`, an unconsumed live code, and a consumed code past
/// its `expires_at` but inside its retention window.
struct ReclamationFixtures {
    expired_tx: AuthTransaction,
    live_tx: AuthTransaction,
    expired_code: AuthorizationCode,
    live_code: AuthorizationCode,
    retained_code: AuthorizationCode,
}

async fn seed_reclamation<S: SessionRepository + ?Sized>(
    repo: &S,
    tag: &str,
) -> ReclamationFixtures {
    let base = oauth21_base_instant();

    let mut expired_tx = pending_transaction(tag, "reap-expired", base - secs(3600));
    expired_tx.expires_at = base - secs(60);
    repo.put_auth_transaction(&expired_tx)
        .await
        .expect("an already-expired transaction is legal storage state");
    let live_tx = pending_transaction(tag, "reap-live", base);
    repo.put_auth_transaction(&live_tx).await.expect("put live");

    let carrier = seed_awaiting_consent(repo, tag, "reap-c1", base).await;
    let mut expired_code = fixture_code(&format!("{tag}:reap-expired"), &carrier, base);
    expired_code.created_at = base - secs(3600);
    expired_code.expires_at = base - secs(120);
    expired_code.retain_until = base - secs(60);
    approve_ok(repo, &carrier, &expired_code, base).await;

    let carrier = seed_awaiting_consent(repo, tag, "reap-c2", base).await;
    let live_code = fixture_code(&format!("{tag}:reap-live"), &carrier, base);
    approve_ok(repo, &carrier, &live_code, base).await;

    // Redeemed while still live (an explicit earlier `now`), now past its
    // `expires_at` but inside `retain_until`: replay evidence a sweep keyed
    // on the wrong deadline would destroy.
    let carrier = seed_awaiting_consent(repo, tag, "reap-c3", base).await;
    let mut retained_code = fixture_code(&format!("{tag}:reap-retained"), &carrier, base);
    retained_code.created_at = base - secs(120);
    retained_code.expires_at = base - secs(60);
    retained_code.retain_until = base + secs(FIXTURE_RETAIN_SECS);
    approve_ok(repo, &carrier, &retained_code, base).await;
    assert!(matches!(
        repo.consume_authorization_code(
            &retained_code.code_hash,
            base - secs(90),
            base + secs(FIXTURE_RETAIN_SECS)
        )
        .await
        .expect("consume retained"),
        AuthCodeConsumeResult::Consumed(_)
    ));

    ReclamationFixtures {
        expired_tx,
        live_tx,
        expired_code,
        live_code,
        retained_code,
    }
}

/// Assert the post-reclamation state: expired rows are physically gone (the
/// `tx_id` and `code_hash` are insertable again), live and replay-retained
/// rows survive with their semantics intact.
async fn assert_reclaimed<S: SessionRepository + ?Sized>(
    repo: &S,
    tag: &str,
    fixtures: &ReclamationFixtures,
) {
    let base = oauth21_base_instant();
    let retain = base + secs(FIXTURE_RETAIN_SECS);

    repo.put_auth_transaction(&fixtures.expired_tx)
        .await
        .expect("the expired transaction's row must be gone, freeing its tx_id");
    repo.delete_auth_transaction(&fixtures.expired_tx.tx_id)
        .await
        .expect("cleanup expired tx");

    assert_store_error(
        repo.put_auth_transaction(&fixtures.live_tx).await,
        "re-putting a live transaction after reclamation",
    );
    assert!(
        repo.claim_auth_transaction_for_callback(
            &fixtures.live_tx.tx_id,
            &fixtures.live_tx.upstream_state_hash,
            base
        )
        .await
        .expect("claim live")
        .is_some(),
        "reclamation must not remove a live transaction"
    );
    repo.delete_auth_transaction(&fixtures.live_tx.tx_id)
        .await
        .expect("cleanup live tx");

    let reuse_carrier = seed_awaiting_consent(repo, tag, "reap-reuse", base).await;
    let mut reuse = fixture_code(&format!("{tag}:reap-reuse"), &reuse_carrier, base);
    reuse.code_hash = fixtures.expired_code.code_hash.clone();
    approve_ok(repo, &reuse_carrier, &reuse, base).await;

    assert!(
        matches!(
            repo.consume_authorization_code(&fixtures.live_code.code_hash, base, retain)
                .await
                .expect("consume live code"),
            AuthCodeConsumeResult::Consumed(_)
        ),
        "reclamation must not remove an unexpired code"
    );
    assert!(
        matches!(
            repo.consume_authorization_code(&fixtures.retained_code.code_hash, base, retain)
                .await
                .expect("replay retained code"),
            AuthCodeConsumeResult::AlreadyConsumed { .. }
        ),
        "reclamation must not remove a consumed code inside retain_until"
    );
}

/// **Sweep reclamation** (stores without native OAuth-row expiry: Postgres,
/// SQLite, LMDB, DynamoDB — whose sweep covers rows TTL has not yet reaped —
/// and `MockRepository`). `cleanup_expired_sessions` removes the expired
/// transaction and the code past `retain_until`, counts them (`>= 2`: a
/// shared backend may hold other expired rows), and leaves the live
/// transaction, the live code, and the replay-retained code in place.
pub async fn assert_cleanup_reaps_expired_transactions_and_codes<S: SessionRepository + ?Sized>(
    repo: &S,
    tag: &str,
) {
    let fixtures = seed_reclamation(repo, tag).await;
    let removed = repo
        .cleanup_expired_sessions()
        .await
        .expect("cleanup_expired_sessions");
    assert!(
        removed >= 2,
        "cleanup must count the expired transaction and the expired code, got {removed}"
    );
    assert_reclaimed(repo, tag, &fixtures).await;
}

/// **Native-expiry reclamation** (Valkey). Expired rows written at the
/// store's `>= 1s` TTL floor vanish on their own within
/// [`NATIVE_EXPIRY_WAIT`]; a sweep never removes live or replay-retained
/// rows.
pub async fn assert_native_expiry_reclaims_transactions_and_codes<S: SessionRepository + ?Sized>(
    repo: &S,
    tag: &str,
) {
    let fixtures = seed_reclamation(repo, tag).await;
    tokio::time::sleep(NATIVE_EXPIRY_WAIT).await;
    repo.cleanup_expired_sessions()
        .await
        .expect("cleanup_expired_sessions");
    assert_reclaimed(repo, tag, &fixtures).await;
}

// ---------------------------------------------------------------------------
// Codes that have not opened a session yet
// ---------------------------------------------------------------------------

/// Approve a fresh code for [`fixture_oauth_user_id`]`(tag)` at `base`, and
/// return it as stored.
pub async fn approved_code<S: SessionRepository + ?Sized>(
    repo: &S,
    tag: &str,
    label: &str,
    base: Timestamp,
) -> AuthorizationCode {
    let tx = seed_awaiting_consent(repo, tag, label, base).await;
    let mut code = fixture_code(&format!("{tag}:{label}"), &tx, base);
    code.scopes = strings(&["mcp:read", "mcp:write"]);
    approve_ok(repo, &tx, &code, base).await;
    code
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_string()).collect()
}

/// The codes listed for [`fixture_oauth_user_id`]`(tag)`, in a fixed order.
async fn listed<S: SessionRepository + ?Sized>(
    repo: &S,
    tag: &str,
    since: Timestamp,
) -> Vec<AuthorizationCode> {
    let mut codes = repo
        .list_authorization_codes(&fixture_oauth_user_id(tag), since)
        .await
        .expect("list_authorization_codes");
    codes.sort_by(|a, b| a.family_id.cmp(&b.family_id));
    codes
}

/// **OA7.** Every code of the user is listed, exactly as stored, as soon as its
/// approval returns, and no other user's is. An unconsumed code is listed while
/// `expires_at > since`, and a consumed one while `consumed_at > since`.
pub async fn assert_codes_are_listed_while_they_may_open_a_session<
    S: SessionRepository + ?Sized,
>(
    repo: &S,
    tag: &str,
) {
    let base = oauth21_base_instant();
    let other = format!("{tag}:other");
    assert_eq!(listed(repo, tag, base).await, vec![], "no codes yet");

    let mut expected = Vec::new();
    for label in ["first", "second", "third"] {
        expected.push(approved_code(repo, tag, label, base).await);
        expected.sort_by(|a, b| a.family_id.cmp(&b.family_id));
        assert_eq!(listed(repo, tag, base).await, expected);
    }
    let others_code = approved_code(repo, &other, "first", base).await;
    assert_eq!(listed(repo, tag, base).await, expected);
    assert_eq!(listed(repo, &other, base).await, vec![others_code]);

    let mut consumed = expected.remove(1);
    let consumed_at = base + secs(10);
    let retain_until = base + secs(FIXTURE_RETAIN_SECS);
    repo.consume_authorization_code(&consumed.code_hash, consumed_at, retain_until)
        .await
        .expect("consume");
    consumed.consumed_at = Some(consumed_at);
    consumed.retain_until = retain_until;
    assert_eq!(
        listed(repo, tag, consumed_at).await,
        expected,
        "a code consumed at `since` is left out"
    );
    let expires_at = expected[0].expires_at;
    assert_eq!(listed(repo, tag, expires_at - secs(1)).await, expected);
    assert_eq!(
        listed(repo, tag, expires_at).await,
        vec![],
        "a code that expires at `since` is left out"
    );
    expected.insert(1, consumed);
    assert_eq!(listed(repo, tag, consumed_at - secs(1)).await, expected);
}

/// **OA7.** [`OAUTH21_CONCURRENT_CALLS`] approvals by one user at the same time
/// all apply, and every code is listed afterwards.
pub async fn assert_concurrent_approvals_by_one_user_are_all_listed<
    S: SessionRepository + ?Sized,
>(
    repo: &S,
    tag: &str,
) {
    let base = oauth21_base_instant();
    let mut expected = timeout(OAUTH21_RACE_TIMEOUT, async {
        let (a, b, c, d) = tokio::join!(
            approved_code(repo, tag, "a", base),
            approved_code(repo, tag, "b", base),
            approved_code(repo, tag, "c", base),
            approved_code(repo, tag, "d", base),
        );
        [a, b, c, d]
    })
    .await
    .expect("concurrent approvals must complete inside OAUTH21_RACE_TIMEOUT");
    expected.sort_by(|a, b| a.family_id.cmp(&b.family_id));
    assert_eq!(listed(repo, tag, base).await, expected);
}

/// **OA8.** Cancelling works once and for good, and only on a code that has not
/// been consumed. A consumed code stays as replay evidence.
pub async fn assert_cancel_only_before_consumption<S: SessionRepository + ?Sized>(
    repo: &S,
    tag: &str,
) {
    let base = oauth21_base_instant();
    let now = base + secs(1);
    let retain_until = base + secs(FIXTURE_RETAIN_SECS);
    let cancel = async |code: &AuthorizationCode| {
        repo.cancel_authorization_code(&code.code_hash)
            .await
            .expect("cancel_authorization_code")
    };
    let consume = async |code: &AuthorizationCode| {
        repo.consume_authorization_code(&code.code_hash, now, retain_until)
            .await
            .expect("consume_authorization_code")
    };

    let cancelled = approved_code(repo, tag, "cancelled", base).await;
    let kept = approved_code(repo, tag, "kept", base).await;
    assert!(cancel(&cancelled).await);
    assert!(!cancel(&cancelled).await, "a code is cancelled once");
    assert_eq!(
        consume(&cancelled).await,
        AuthCodeConsumeResult::NotFoundOrExpired
    );
    assert_eq!(
        listed(repo, tag, base).await,
        vec![kept.clone()],
        "the user's other code is untouched"
    );

    assert!(matches!(
        consume(&kept).await,
        AuthCodeConsumeResult::Consumed(_)
    ));
    assert!(!cancel(&kept).await, "a consumed code is not cancelled");
    assert!(matches!(
        consume(&kept).await,
        AuthCodeConsumeResult::AlreadyConsumed { .. }
    ));
    assert_eq!(listed(repo, tag, base).await.len(), 1);
}

/// **OA8.** Scopes are replaced only from the expected ones, only on a code
/// that has not been consumed, and nothing else changes. The empty list is a
/// value like any other.
pub async fn assert_code_scopes_are_compare_and_swap<S: SessionRepository + ?Sized>(
    repo: &S,
    tag: &str,
) {
    let base = oauth21_base_instant();
    let mut code = approved_code(repo, tag, "narrowed", base).await;
    let hash = code.code_hash.clone();
    let narrow = async |from: &[&str], to: &[&str]| {
        repo.update_authorization_code_scopes(&hash, &strings(from), &strings(to))
            .await
            .expect("update_authorization_code_scopes")
    };

    for wrong in [
        &["mcp:read"][..],
        &["mcp:write", "mcp:read"],
        &["mcp:read", "mcp:write", "mcp:x"],
        &[],
    ] {
        assert!(!narrow(wrong, &["mcp:read"]).await, "not stored: {wrong:?}");
    }
    assert_eq!(listed(repo, tag, base).await, vec![code.clone()]);

    for (from, to) in [
        (&["mcp:read", "mcp:write"][..], &["mcp:read"][..]),
        (&["mcp:read"], &[]),
        (&[], &[]),
    ] {
        assert!(narrow(from, to).await, "{from:?} to {to:?}");
        code.scopes = strings(to);
        assert_eq!(listed(repo, tag, base).await, vec![code.clone()]);
    }

    let now = base + secs(1);
    let retain_until = base + secs(FIXTURE_RETAIN_SECS);
    code.consumed_at = Some(now);
    code.retain_until = retain_until;
    assert_eq!(
        repo.consume_authorization_code(&hash, now, retain_until)
            .await
            .expect("consume"),
        AuthCodeConsumeResult::Consumed(code.clone()),
        "redemption gets the narrowed scopes"
    );
    assert!(!narrow(&[], &[]).await, "a consumed code is not narrowed");
    assert_eq!(listed(repo, tag, base).await, vec![code]);

    let absent = repo
        .update_authorization_code_scopes(&fixture_digest(&format!("{tag}:absent")), &[], &[])
        .await
        .expect("update_authorization_code_scopes");
    assert!(!absent, "an absent code is not narrowed");
}

/// **OA8.** [`CODE_RACE_ROUNDS`] codes, each with a redemption, two cancels and
/// two narrowings at once. A code is redeemed or cancelled, never both and
/// never neither; one narrowing at most wins; and a redemption gets the scopes
/// of the narrowing that did. Each call gets to start first in turn.
pub async fn assert_cancel_and_narrowing_race_redemption<S: SessionRepository + ?Sized>(
    repo: &S,
    tag: &str,
) {
    enum Outcome {
        Consume(Box<AuthCodeConsumeResult>),
        Cancel(bool),
        Narrow(&'static str, bool),
    }
    let base = oauth21_base_instant();
    let granted = strings(&["mcp:read", "mcp:write"]);
    for round in 0..CODE_RACE_ROUNDS {
        // A user per round, so that no index shared by the rounds orders them.
        let user = format!("{tag}:{round}");
        let code = approved_code(repo, &user, "raced", base).await;
        let call = async |which: usize| match which % 5 {
            0 => Outcome::Consume(Box::new(
                repo.consume_authorization_code(
                    &code.code_hash,
                    base + secs(1),
                    base + secs(FIXTURE_RETAIN_SECS),
                )
                .await
                .expect("a competing redemption must not error"),
            )),
            1 | 3 => Outcome::Cancel(
                repo.cancel_authorization_code(&code.code_hash)
                    .await
                    .expect("a competing cancel must not error"),
            ),
            which => {
                let scope = if which == 2 { "mcp:read" } else { "mcp:write" };
                let narrowed = repo
                    .update_authorization_code_scopes(&code.code_hash, &granted, &strings(&[scope]))
                    .await
                    .expect("a competing narrowing must not error");
                Outcome::Narrow(scope, narrowed)
            }
        };
        let (a, b, c, d, e) = timeout(OAUTH21_RACE_TIMEOUT, async {
            tokio::join!(
                call(round),
                call(round + 1),
                call(round + 2),
                call(round + 3),
                call(round + 4),
            )
        })
        .await
        .expect("competing calls must complete inside OAUTH21_RACE_TIMEOUT");

        let mut redeemed = None;
        let mut cancels = 0;
        let mut narrowed_to = None;
        for outcome in [a, b, c, d, e] {
            match outcome {
                Outcome::Consume(result) => match *result {
                    AuthCodeConsumeResult::Consumed(code) => redeemed = Some(code),
                    other => assert_eq!(other, AuthCodeConsumeResult::NotFoundOrExpired),
                },
                Outcome::Cancel(cancelled) => cancels += usize::from(cancelled),
                Outcome::Narrow(scope, true) => {
                    assert_eq!(narrowed_to, None, "round {round}: both narrowings won");
                    narrowed_to = Some(scope);
                }
                Outcome::Narrow(_, false) => {}
            }
        }
        assert_eq!(
            cancels + usize::from(redeemed.is_some()),
            1,
            "round {round}: a code is redeemed or cancelled, exactly once"
        );
        let left = listed(repo, &user, base).await;
        match redeemed {
            Some(redeemed) => {
                let expected = narrowed_to.map_or(granted.clone(), |scope| strings(&[scope]));
                assert_eq!(redeemed.scopes, expected, "round {round}");
                assert_eq!(left, vec![redeemed], "round {round}");
            }
            None => assert_eq!(left, vec![], "round {round}"),
        }
    }
}

// ---------------------------------------------------------------------------
// Entry points
// ---------------------------------------------------------------------------

/// Every assertion except reclamation, each under its own sub-tag.
async fn assert_oauth21_core_conformance<S: SessionRepository + Send + Sync + ?Sized>(
    repo: &S,
    tag: &str,
) {
    assert_transaction_fields_round_trip(repo, &format!("{tag}:roundtrip")).await;
    assert_put_rejects_duplicate_tx_id(repo, &format!("{tag}:dup")).await;
    assert_callback_claim_is_single_use_compare_and_swap(repo, &format!("{tag}:claim")).await;
    assert_awaiting_consent_transition_is_compare_and_swap(repo, &format!("{tag}:awaiting")).await;
    assert_get_returns_only_unexpired_awaiting_consent(repo, &format!("{tag}:get")).await;
    assert_decisions_refuse_nonce_mismatch_without_mutation(repo, &format!("{tag}:nonce")).await;
    assert_decisions_refuse_absent_expired_or_wrong_state(repo, &format!("{tag}:refuse")).await;
    assert_concurrent_approval_yields_exactly_one_code(repo, &format!("{tag}:approve")).await;
    assert_approve_refuses_existing_code_hash(repo, &format!("{tag}:codedup")).await;
    assert_deny_consumes_transaction_exactly_once(repo, &format!("{tag}:deny")).await;
    assert_delete_is_idempotent_in_any_state(repo, &format!("{tag}:delete")).await;
    assert_code_consumption_is_single_use_under_concurrency(repo, &format!("{tag}:consume")).await;
    assert_consumed_code_reports_replay_until_retain_until(repo, &format!("{tag}:replay")).await;
    assert_unconsumed_code_expires_at_expires_at(repo, &format!("{tag}:codeexpiry")).await;
    assert_codes_are_listed_while_they_may_open_a_session(repo, &format!("{tag}:list")).await;
    assert_concurrent_approvals_by_one_user_are_all_listed(repo, &format!("{tag}:listrace")).await;
    assert_cancel_only_before_consumption(repo, &format!("{tag}:cancel")).await;
    assert_code_scopes_are_compare_and_swap(repo, &format!("{tag}:scopes")).await;
    assert_cancel_and_narrowing_race_redemption(repo, &format!("{tag}:cancelrace")).await;
}

/// Run the whole OAuth 2.1 persistence suite against a store whose
/// `cleanup_expired_sessions` sweeps OAuth rows (Postgres, SQLite, LMDB,
/// DynamoDB, `MockRepository`). Every fixture derives from `tag`, so the
/// suite is safe against a shared backend and safe to re-run.
pub async fn assert_full_oauth21_conformance<S: SessionRepository + Send + Sync + ?Sized>(
    repo: &S,
    tag: &str,
) {
    assert_oauth21_core_conformance(repo, tag).await;
    assert_cleanup_reaps_expired_transactions_and_codes(repo, &format!("{tag}:cleanup")).await;
}

/// Run the whole OAuth 2.1 persistence suite against a store whose OAuth rows
/// expire natively (Valkey key TTLs) rather than through the sweep.
pub async fn assert_full_oauth21_conformance_native_expiry<
    S: SessionRepository + Send + Sync + ?Sized,
>(
    repo: &S,
    tag: &str,
) {
    assert_oauth21_core_conformance(repo, tag).await;
    assert_native_expiry_reclaims_transactions_and_codes(repo, &format!("{tag}:native")).await;
}
