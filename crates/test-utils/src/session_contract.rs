//! Shared session-store conformance harness — the SR1–SR5 obligations of
//! [`oidc_exchange_core::ports::SessionRepository`] as executable, generic
//! assertions.
//!
//! Every session adapter — DynamoDB, Postgres, SQLite, LMDB, Valkey — and
//! `MockRepository` invoke the same assertions from their own test modules, so
//! the guarantee is a property the project asserts rather than one it assumes.
//! The assertions are deliberately granular (one named function per obligation,
//! each with its own negative-space check inside) so an adapter can invoke a
//! subset while its implementation is still interim and the whole suite once
//! complete — without any of the assertions weakening.
//!
//! # Determinism
//!
//! Identifiers are fully deterministic: family ids and token hashes derive
//! from SHA-256 of the caller's `tag`, so two suites run against one shared
//! backend (a Valkey prefix, a DynamoDB table) never collide and re-runs are
//! reproducible. Time is deterministic *in relation*: each assertion captures
//! one base instant and derives every timestamp from it by explicit offsets,
//! so the relationships the contract cares about (`expires_at` equality,
//! ordering of retirements) hold exactly no matter when the suite runs.
//!
//! # Adapter-facing invocation pattern
//!
//! Normal-tier adapters (SQLite, LMDB, Valkey, `MockRepository`) call the
//! assertions directly from `#[tokio::test]`s. Environment-gated integration
//! adapters (DynamoDB) call the *same* functions from `#[ignore]`d tests —
//! the assertions are identical, only the gating differs:
//!
//! ```text
//! #[tokio::test]
//! #[ignore = "requires an AWS emulator: docker run -p 4566:4566 floci/floci"]
//! async fn dynamodb_session_store_meets_sr1_through_sr5() {
//!     let store = DynamoDbSessionStore::from_env().await.expect("dynamodb emulator");
//!     oidc_exchange_test_utils::session_contract::assert_full_conformance(
//!         &store,
//!         "dynamo-session-conformance",
//!     )
//!     .await;
//! }
//! ```
//!
//! A tag must be unique per (backend, suite) pair — it namespaces every
//! fixture the suite creates, which is what makes concurrent or repeated runs
//! against one physical backend safe.
//!
//! # Obligation map
//!
//! | Assertion | Obligation |
//! |---|---|
//! | [`assert_resolution_classifies_all_four_shapes`] | SR1 (classification surface) |
//! | [`assert_rotation_installs_successor_and_demotes_presented`] | SR2 observable effects |
//! | [`assert_failed_cas_leaves_store_byte_identical`] | SR2 (negative space) |
//! | [`assert_concurrent_rotation_yields_exactly_one_winner`] | SR3 |
//! | [`assert_retirement_readable_immediately_after_rotation`] | SR4 |
//! | [`assert_older_generation_resolves_as_retired`] | SR1/SR4 (retained history) |
//! | [`assert_family_revocation_removes_everything_and_returns_count`] | SR5 |
//! | [`assert_resolution_unknown_immediately_after_revoke`] | SR1 (negative space) |
//! | [`assert_family_revocation_without_a_live_generation_counts_its_records`] | SR5 (count without a live generation) |
//! | [`assert_rotation_preserves_absolute_expiry`] | SR2 (expiry inheritance) |
//! | [`assert_listing_returns_live_generations_newest_first`] | listing |
//! | [`assert_unlimited_listing_returns_every_session`] | listing (no limit) |
//! | [`assert_listing_is_complete_while_sessions_are_refreshed`] | listing (during refreshes) |
//! | [`assert_lookup_during_a_refresh_finds_the_session`] | SR1 (during a refresh) |
//! | [`assert_revocation_during_a_refresh_leaves_nothing_live`] | SR5 (during a refresh) |
//! | [`assert_revoke_session_says_whether_it_won`] | `revoke_session` (during a refresh) |
//! | [`assert_location_round_trips_and_survives_rotation`] | location |
//! | [`assert_bulk_revocation_returns_session_count`] | SR5 (bulk count) |
//! | [`assert_multi_audience_fields_round_trip_and_survive_rotation`] | multi-audience binding |
//! | [`assert_kind_filtered_revocation_is_isolated`] | SR5 (kind-filtered) |
//! | [`assert_update_session_scopes_is_compare_and_swap`] | scope narrowing CAS |
//! | [`assert_rotation_refused_after_scope_narrowing`] | SR2 (scope preservation) |

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use oidc_exchange_core::domain::{
    is_valid_family_id, RefreshResolution, Session, SessionKind, SessionLocation,
};
use oidc_exchange_core::ports::SessionRepository;
use oidc_exchange_core::secret::Secret;
use oidc_exchange_core::time::{SignedDuration, Timestamp};
use sha2::{Digest, Sha256};
use tokio::time::timeout;

// ---------------------------------------------------------------------------
// Named constants bounding the suite's concurrency and time budgets
// ---------------------------------------------------------------------------

/// Competing rotations raced against one live hash in
/// [`assert_concurrent_rotation_yields_exactly_one_winner`]. Exactly two: the
/// minimum race that proves single-live-generation — one winner, one loser.
pub const CONCURRENT_ROTATIONS: usize = 2;

/// Wall-clock bound for awaiting the two competing rotations. A store that
/// cannot answer two concurrent redemptions inside this budget fails the
/// suite rather than hanging the test run.
pub const RACE_JOIN_TIMEOUT: Duration = Duration::from_secs(10);

/// The family's absolute lifetime in fixture chains: `base + 24h`. Long
/// enough that no assertion runs past the deadline, and identical to the
/// retention arithmetic the mock store exercises.
pub const FIXTURE_FAMILY_TTL_SECS: i64 = 24 * 60 * 60;

/// The lowercase Crockford-base32 alphabet ULIDs render in — the same
/// alphabet `oidc_exchange_core::domain::is_valid_family_id` accepts.
const CROCKFORD_LOWERCASE: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";

// ---------------------------------------------------------------------------
// Deterministic identifiers and clock
// ---------------------------------------------------------------------------

/// SHA-256 hex digest of `seed` — the exact form a refresh-token hash takes
/// everywhere in the system (the suite only ever handles hashes).
pub fn fixture_hash(seed: &str) -> String {
    hex::encode(Sha256::digest(seed.as_bytes()))
}

/// A well-formed session-family id (`fam_` + 26 lowercase Crockford
/// characters) derived deterministically from `seed`. Distinct seeds yield
/// distinct ids with overwhelming probability, so per-suite tags keep fixture
/// families disjoint even on one shared physical backend.
pub fn fixture_family_id(seed: &str) -> String {
    let digest = Sha256::digest(seed.as_bytes());
    let mut ulid_part = String::with_capacity(26);
    for byte in digest.iter().take(26) {
        ulid_part.push(CROCKFORD_LOWERCASE[(byte % 32) as usize] as char);
    }
    format!("fam_{ulid_part}")
}

/// One captured instant from which every timestamp a suite run derives is
/// computed by explicit offsets. Callers capture it once per assertion; no
/// assertion reads the wall clock twice, so timestamp *relationships* are
/// exact even though the base itself is "now".
pub fn capture_base_instant() -> Timestamp {
    Timestamp::now()
}

/// Build one generation of a fixture family. `expires_at` and `created_at`
/// are passed in explicitly so successor generations inherit them exactly as
/// the rotation contract requires; `issued_at` backs `rotated_at` (`None` at
/// generation 0).
pub fn generation_session(
    user_id: &str,
    family_id: &str,
    generation: u32,
    token_hash: String,
    expires_at: Timestamp,
    created_at: Timestamp,
    issued_at: Option<Timestamp>,
) -> Session {
    debug_assert!(
        is_valid_family_id(family_id),
        "fixture family id must be well-formed: {family_id}"
    );
    Session {
        user_id: user_id.to_string(),
        refresh_token_hash: Secret::new(token_hash),
        family_id: family_id.to_string(),
        generation,
        provider: "conformance".to_string(),
        expires_at,
        rotated_at: issued_at,
        device_id: None,
        user_agent: None,
        ip_address: None,
        location: None,
        created_at,
        session_kind: Default::default(),
        audience: String::new(),
        client_id: None,
        client_name: None,
        scopes: Vec::new(),
    }
}

/// A three-generation fixture chain for one family: `gen0` is the live
/// generation the suite stores, `gen1` and `gen2` are prepared successors
/// that already inherit `gen0`'s absolute `expires_at` and `created_at` per
/// the rotation contract. `alt_gen1` is a second, distinct candidate for the
/// same slot as `gen1` — same family, same inheritance, different hash —
/// which is what the concurrency assertion races `gen1` against (two clients
/// redeeming one token, each minting their own replacement). All identifiers
/// derive from `tag`, so two chains built from different tags never touch
/// the same keys.
pub struct FamilyChain {
    /// The family's identifier (`fam_…`).
    pub family_id: String,
    /// The owner the suite uses for the family.
    pub user_id: String,
    /// Generation 0 — the chain's live generation when stored.
    pub gen0: Session,
    /// Successor of gen0 (inherits gen0's expiry/creation timestamps).
    pub gen1: Session,
    /// A second candidate for gen1's slot: same family, same inheritance,
    /// different hash.
    pub alt_gen1: Session,
    /// Successor of gen1 (inherits gen0's expiry/creation timestamps).
    pub gen2: Session,
}

/// Build a [`FamilyChain`] namespaced by `tag`. `index` lets one suite run
/// several disjoint families (e.g. a family under test and a sibling family
/// that must survive revocation).
pub fn family_chain(tag: &str, index: usize, user_id: &str) -> FamilyChain {
    let family_id = fixture_family_id(&format!("{tag}:family:{index}"));
    let base = capture_base_instant();
    let created_at = base;
    let expires_at = base + SignedDuration::from_secs(FIXTURE_FAMILY_TTL_SECS);
    let hash = |label: &str| fixture_hash(&format!("{tag}:family:{index}:{label}"));
    let issued = |gen: u32| (gen > 0).then(|| base + SignedDuration::from_secs(gen as i64));

    FamilyChain {
        family_id: family_id.clone(),
        user_id: user_id.to_string(),
        gen0: generation_session(
            user_id,
            &family_id,
            0,
            hash("gen0"),
            expires_at,
            created_at,
            issued(0),
        ),
        gen1: generation_session(
            user_id,
            &family_id,
            1,
            hash("gen1"),
            expires_at,
            created_at,
            issued(1),
        ),
        alt_gen1: generation_session(
            user_id,
            &family_id,
            1,
            hash("gen1-alt"),
            expires_at,
            created_at,
            issued(1),
        ),
        gen2: generation_session(
            user_id,
            &family_id,
            2,
            hash("gen2"),
            expires_at,
            created_at,
            issued(2),
        ),
    }
}

// ---------------------------------------------------------------------------
// Generic assertions — one named function per SR obligation
// ---------------------------------------------------------------------------

/// **SR1 (classification surface).** Over one family's life the four
/// classification shapes appear in the contract's order: the live generation
/// resolves `Live`; after one rotation the presented hash resolves
/// `Superseded` naming the live successor; after the successor itself falls
/// the two-generations-old hash resolves `Retired` carrying family and user;
/// a never-seen hash resolves `Unknown`. Negative space: a fallen generation
/// must *not* keep claiming grace (`Superseded`) once its successor is gone,
/// and nothing ever resolves as an error.
pub async fn assert_resolution_classifies_all_four_shapes<S: SessionRepository + ?Sized>(
    repo: &S,
    tag: &str,
) {
    let chain = family_chain(tag, 0, "usr_conformance");
    repo.store_refresh_token(&chain.gen0)
        .await
        .expect("store generation 0");

    // Live: the hash is the family's current generation.
    assert_eq!(
        repo.resolve_refresh_token(chain.gen0.refresh_token_hash.expose())
            .await
            .expect("resolve live generation"),
        RefreshResolution::Live(chain.gen0.clone()),
        "the stored generation must resolve Live before any rotation"
    );

    assert!(
        repo.rotate_refresh_token(chain.gen0.refresh_token_hash.expose(), &chain.gen1)
            .await
            .expect("first rotation"),
        "the first rotation must win its CAS"
    );

    // Superseded: gen0 is retired and its named successor is still live.
    match repo
        .resolve_refresh_token(chain.gen0.refresh_token_hash.expose())
        .await
        .expect("resolve retired generation 0")
    {
        RefreshResolution::Superseded { live, .. } => {
            assert!(
                live.refresh_token_hash == chain.gen1.refresh_token_hash,
                "Superseded must name the live successor, not the presented hash"
            );
        }
        other => panic!(
            "a retired generation whose successor is live must resolve Superseded, got {other:?}"
        ),
    }

    assert!(
        repo.rotate_refresh_token(chain.gen1.refresh_token_hash.expose(), &chain.gen2)
            .await
            .expect("second rotation"),
        "the second rotation must win its CAS"
    );

    // Retired: gen0's successor (gen1) is no longer live — reuse, not grace.
    match repo
        .resolve_refresh_token(chain.gen0.refresh_token_hash.expose())
        .await
        .expect("resolve two-generations-old hash")
    {
        RefreshResolution::Retired {
            family_id, user_id, ..
        } => {
            assert_eq!(
                family_id, chain.family_id,
                "Retired must carry the family id"
            );
            assert_eq!(user_id, chain.user_id, "Retired must carry the user id");
        }
        other => {
            panic!("a generation whose successor has fallen must resolve Retired, got {other:?}")
        }
    }
    // Unknown: nothing live and nothing retained matches.
    assert_eq!(
        repo.resolve_refresh_token(&fixture_hash(&format!("{tag}:never-seen")))
            .await
            .expect("resolve unknown hash"),
        RefreshResolution::Unknown,
        "a never-seen hash must resolve Unknown"
    );
}

/// **SR2 (observable effects).** A winning rotation installs the replacement
/// as the family's live generation and the presented hash stops resolving as
/// `Live` — it becomes a `Superseded` retirement naming the successor, and
/// `get_session_by_refresh_token` (the liveness lookup `/revoke` uses) no
/// longer returns it. Negative space: the retirement lookup must not keep
/// answering as though the presented generation were still live.
pub async fn assert_rotation_installs_successor_and_demotes_presented<
    S: SessionRepository + ?Sized,
>(
    repo: &S,
    tag: &str,
) {
    let chain = family_chain(tag, 0, "usr_conformance");
    repo.store_refresh_token(&chain.gen0)
        .await
        .expect("store generation 0");

    assert!(
        repo.rotate_refresh_token(chain.gen0.refresh_token_hash.expose(), &chain.gen1)
            .await
            .expect("rotation"),
        "the rotation must win its CAS"
    );

    assert_eq!(
        repo.resolve_refresh_token(chain.gen1.refresh_token_hash.expose())
            .await
            .expect("resolve successor"),
        RefreshResolution::Live(chain.gen1.clone()),
        "the replacement must be the family's live generation after the swap"
    );
    assert!(
        matches!(
            repo.resolve_refresh_token(chain.gen0.refresh_token_hash.expose())
                .await
                .expect("resolve presented hash"),
            RefreshResolution::Superseded { .. }
        ),
        "the presented hash must demote to Superseded, never stay Live"
    );
    assert_eq!(
        repo.get_session_by_refresh_token(&chain.gen0.refresh_token_hash)
            .await
            .expect("liveness lookup for presented hash"),
        None,
        "a retired generation must not answer the live-session lookup"
    );
}

/// **SR2 (negative space).** A losing compare-and-swap is a complete no-op:
/// every piece of state observable through the port — the classification of
/// every hash in play, the live-session lookup for each, and the active
/// count — is identical before and after. The assertion loses the race two
/// ways (against a hash whose generation already moved, and against a hash
/// that never existed); both must return `false` rather than error, and the
/// loser's proposed replacement must never appear in the store in any form.
pub async fn assert_failed_cas_leaves_store_byte_identical<S: SessionRepository + ?Sized>(
    repo: &S,
    tag: &str,
) {
    let chain = family_chain(tag, 0, "usr_conformance");
    let sibling = family_chain(tag, 1, "usr_conformance");
    repo.store_refresh_token(&chain.gen0)
        .await
        .expect("store generation 0");
    repo.store_refresh_token(&sibling.gen0)
        .await
        .expect("store sibling family");
    assert!(
        repo.rotate_refresh_token(chain.gen0.refresh_token_hash.expose(), &chain.gen1)
            .await
            .expect("rotation"),
        "the setup rotation must win"
    );

    // The losing caller proposes gen2 — a legitimate-looking next generation
    // of the same family — plus races a hash that never existed.
    let unknown_hash = fixture_hash(&format!("{tag}:unknown-cas-target"));

    /// Everything the port can observe about the hashes in play, captured as
    /// one comparable snapshot: the classification and the full live-session
    /// lookup for every hash, plus the store-wide active count. `PartialEq`
    /// on the results makes "identical before and after" exact.
    async fn snapshot<S: SessionRepository + ?Sized>(
        repo: &S,
        hashes: &[&str],
    ) -> (Vec<RefreshResolution>, Vec<Option<Session>>, u64) {
        let mut resolutions = Vec::with_capacity(hashes.len());
        let mut lookups = Vec::with_capacity(hashes.len());
        for hash in hashes {
            resolutions.push(
                repo.resolve_refresh_token(hash)
                    .await
                    .expect("snapshot resolve"),
            );
            lookups.push(
                repo.get_session_by_refresh_token(&Secret::new(hash.to_string()))
                    .await
                    .expect("snapshot liveness lookup"),
            );
        }
        let active = repo
            .count_active_sessions()
            .await
            .expect("snapshot active count");
        (resolutions, lookups, active)
    }

    let hashes = [
        chain.gen0.refresh_token_hash.expose().as_str(),
        chain.gen1.refresh_token_hash.expose().as_str(),
        sibling.gen0.refresh_token_hash.expose().as_str(),
        chain.gen2.refresh_token_hash.expose().as_str(),
        unknown_hash.as_str(),
    ];
    let before = snapshot(repo, &hashes).await;

    // Lose against a generation that already moved…
    assert!(
        !repo
            .rotate_refresh_token(chain.gen0.refresh_token_hash.expose(), &chain.gen2)
            .await
            .expect("stale CAS must report false, not error"),
        "a CAS against a moved live generation must return false"
    );
    // …and against a hash that never existed.
    assert!(
        !repo
            .rotate_refresh_token(&unknown_hash, &chain.gen2)
            .await
            .expect("unknown-hash CAS must report false, not error"),
        "a CAS against an unknown hash must return false"
    );

    let after = snapshot(repo, &hashes).await;
    assert_eq!(
        before, after,
        "a losing compare-and-swap must leave every observable byte of state identical"
    );

    // The loser's proposal must not exist as live, retired, or anything else.
    assert_eq!(
        repo.resolve_refresh_token(chain.gen2.refresh_token_hash.expose())
            .await
            .expect("resolve loser's proposal"),
        RefreshResolution::Unknown,
        "the losing caller's replacement must never be installed in any form"
    );
}

/// **SR3 (single live generation).** Two concurrent `rotate_refresh_token`
/// calls against the same live hash produce exactly one `true`. The two
/// competing operations are awaited together — each makes progress while
/// the other is suspended — under a named timeout. The assertion then
/// verifies the *store* agrees: the winner's replacement is the only live
/// generation, the loser's replacement does not exist, and the presented
/// hash names the winner as its successor. Negative space: the loser
/// observes `false`, never an error, and never a second live generation.
pub async fn assert_concurrent_rotation_yields_exactly_one_winner<S: SessionRepository + ?Sized>(
    repo: &S,
    tag: &str,
) {
    let chain = family_chain(tag, 0, "usr_conformance");
    repo.store_refresh_token(&chain.gen0)
        .await
        .expect("store generation 0");

    let live_hash = chain.gen0.refresh_token_hash.clone();
    let proposal_a = chain.gen1.clone();
    let proposal_b = chain.alt_gen1.clone();

    // Await both competitors concurrently, bounded by the suite's join
    // timeout so a wedged store fails instead of hanging the run.
    let (result_a, result_b) = timeout(RACE_JOIN_TIMEOUT, async {
        tokio::join!(
            repo.rotate_refresh_token(live_hash.expose(), &proposal_a),
            repo.rotate_refresh_token(live_hash.expose(), &proposal_b)
        )
    })
    .await
    .expect("the concurrent rotations must complete inside RACE_JOIN_TIMEOUT");
    let outcome_a = result_a.expect("first competing CAS must not error");
    let outcome_b = result_b.expect("second competing CAS must not error");
    assert!(
        outcome_a ^ outcome_b,
        "exactly one of two competing rotations may win (SR3); got {outcome_a:?} / {outcome_b:?}"
    );

    // Exactly one successor was installed: whichever proposal returned true.
    let winner = if outcome_a {
        &chain.gen1
    } else {
        &chain.alt_gen1
    };
    let loser_hash = if outcome_a {
        &chain.alt_gen1.refresh_token_hash
    } else {
        &chain.gen1.refresh_token_hash
    };
    assert_eq!(
        repo.resolve_refresh_token(winner.refresh_token_hash.expose())
            .await
            .expect("resolve winner"),
        RefreshResolution::Live(winner.clone()),
        "the winning replacement must be the family's only live generation"
    );
    assert_eq!(
        repo.resolve_refresh_token(loser_hash.expose())
            .await
            .expect("resolve loser's proposal"),
        RefreshResolution::Unknown,
        "the losing replacement must not exist in the store"
    );
    match repo
        .resolve_refresh_token(chain.gen0.refresh_token_hash.expose())
        .await
        .expect("resolve presented hash")
    {
        RefreshResolution::Superseded { live, .. } => {
            assert!(
                live.refresh_token_hash == winner.refresh_token_hash,
                "the presented hash must name the winner — and only the winner — as its successor"
            );
        }
        other => panic!("the presented hash must resolve Superseded after the race, got {other:?}"),
    }
}

/// **SR4 (retirement durability).** The retirement record a rotation writes
/// is readable the instant the rotation itself is observable: immediately
/// after a winning swap, the presented hash classifies `Superseded` — which
/// is only possible if the record exists and its successor pointer names the
/// now-live replacement. A store that installed the replacement before its
/// record would leave the presented hash reading `Unknown`, which this
/// assertion rejects.
pub async fn assert_retirement_readable_immediately_after_rotation<
    S: SessionRepository + ?Sized,
>(
    repo: &S,
    tag: &str,
) {
    let chain = family_chain(tag, 0, "usr_conformance");
    repo.store_refresh_token(&chain.gen0)
        .await
        .expect("store generation 0");

    assert!(
        repo.rotate_refresh_token(chain.gen0.refresh_token_hash.expose(), &chain.gen1)
            .await
            .expect("rotation"),
        "the rotation must win its CAS"
    );

    // The first observation after the rotation must already see the record.
    match repo
        .resolve_refresh_token(chain.gen0.refresh_token_hash.expose())
        .await
        .expect("resolve presented hash immediately after rotation")
    {
        RefreshResolution::Superseded { live, .. } => {
            assert!(
                live.refresh_token_hash == chain.gen1.refresh_token_hash,
                "the immediately-readable record must name the new live generation"
            );
        }
        RefreshResolution::Unknown => panic!(
            "the retirement record was not readable the instant the rotation was (SR4 violation: reuse would read as Unknown)"
        ),
        other => panic!(
            "immediately after rotation the presented hash must resolve Superseded, got {other:?}"
        ),
    }
}

/// **SR1/SR4 (retained history).** A generation retired more than one
/// rotation ago — its successor is no longer live — resolves as `Retired`
/// carrying the family and user, never as `Unknown` and never as
/// `Superseded`. This is the shape that turns a replayed old token into a
/// reuse alarm instead of a silent rejection.
pub async fn assert_older_generation_resolves_as_retired<S: SessionRepository + ?Sized>(
    repo: &S,
    tag: &str,
) {
    let chain = family_chain(tag, 0, "usr_conformance");
    repo.store_refresh_token(&chain.gen0)
        .await
        .expect("store generation 0");
    assert!(
        repo.rotate_refresh_token(chain.gen0.refresh_token_hash.expose(), &chain.gen1)
            .await
            .expect("first rotation"),
        "the first rotation must win"
    );
    assert!(
        repo.rotate_refresh_token(chain.gen1.refresh_token_hash.expose(), &chain.gen2)
            .await
            .expect("second rotation"),
        "the second rotation must win"
    );

    match repo
        .resolve_refresh_token(chain.gen0.refresh_token_hash.expose())
        .await
        .expect("resolve older generation")
    {
        RefreshResolution::Retired {
            family_id, user_id, ..
        } => {
            assert_eq!(
                family_id, chain.family_id,
                "Retired must carry the family id"
            );
            assert_eq!(user_id, chain.user_id, "Retired must carry the user id");
        }
        other => panic!("a two-generations-old hash must resolve Retired, got {other:?}"),
    }
}

/// **SR5 (revocation completeness).** `revoke_family` removes the family's
/// live generation *and* every retained retirement record, returns their
/// combined count, and touches nothing outside the family. Negative space:
/// a revocation that names another user as the owner removes nothing; a
/// second revocation of the same (now empty) family reports `0` — the
/// count is honest about work not done — and an unknown but well-formed
/// family id also reports `Ok(0)` rather than erroring.
pub async fn assert_family_revocation_removes_everything_and_returns_count<
    S: SessionRepository + ?Sized,
>(
    repo: &S,
    tag: &str,
) {
    let family_a = family_chain(tag, 0, "usr_shared");
    let family_b = family_chain(tag, 1, "usr_shared");
    repo.store_refresh_token(&family_a.gen0)
        .await
        .expect("store family A");
    repo.store_refresh_token(&family_b.gen0)
        .await
        .expect("store family B");
    assert!(
        repo.rotate_refresh_token(family_a.gen0.refresh_token_hash.expose(), &family_a.gen1)
            .await
            .expect("rotate family A"),
        "family A's rotation must win"
    );

    // The store-wide active count is captured before revocation so the
    // removal check below is relative — the assertion must hold even on a
    // backend that carries unrelated live families.
    let active_before = repo
        .count_active_sessions()
        .await
        .expect("active count before revocation");

    // Named with another owner, family A stays whole: neither its live
    // generation nor its retirement record is touched.
    assert_eq!(
        repo.revoke_family("usr_someone_else", &family_a.family_id)
            .await
            .expect("revoke family A as another user's"),
        0,
        "a family must not be revoked under another user's id"
    );
    assert_eq!(
        repo.resolve_refresh_token(family_a.gen1.refresh_token_hash.expose())
            .await
            .expect("resolve family A's live generation"),
        RefreshResolution::Live(family_a.gen1.clone()),
        "another user's revocation must leave the live generation"
    );
    assert!(
        matches!(
            repo.resolve_refresh_token(family_a.gen0.refresh_token_hash.expose())
                .await
                .expect("resolve family A's retired generation"),
            RefreshResolution::Superseded { .. }
        ),
        "another user's revocation must leave the retirement record"
    );

    // Family A: one live generation (gen1) + one retirement record (gen0).
    let removed = repo
        .revoke_family(&family_a.user_id, &family_a.family_id)
        .await
        .expect("revoke family A");
    assert_eq!(
        removed, 2,
        "the count must cover the live row plus the retirement record (SR5)"
    );

    // Exactly one *live* session left the active set — the store-wide count
    // is read relatively so this assertion also holds against a backend
    // carrying unrelated live families.
    let active_after = repo
        .count_active_sessions()
        .await
        .expect("active count after revocation");
    assert_eq!(
        active_after,
        active_before - 1,
        "revocation must remove exactly the family's live generation from the active set"
    );

    assert_eq!(
        repo.resolve_refresh_token(family_a.gen1.refresh_token_hash.expose())
            .await
            .expect("resolve family A's live generation"),
        RefreshResolution::Unknown,
        "the revoked family's live generation must read Unknown immediately (SR1)"
    );
    assert_eq!(
        repo.resolve_refresh_token(family_a.gen0.refresh_token_hash.expose())
            .await
            .expect("resolve family A's retired generation"),
        RefreshResolution::Unknown,
        "the revoked family's retirement record must be gone, not Retired"
    );

    // The sibling family is untouched by family A's revocation.
    assert_eq!(
        repo.resolve_refresh_token(family_b.gen0.refresh_token_hash.expose())
            .await
            .expect("resolve sibling"),
        RefreshResolution::Live(family_b.gen0.clone()),
        "a sibling family must stay live through another family's revocation"
    );

    // The count is honest: nothing left to remove, nothing reported.
    assert_eq!(
        repo.revoke_family(&family_a.user_id, &family_a.family_id)
            .await
            .expect("second revoke of family A"),
        0,
        "revoking an already-empty family must report zero removals"
    );
    assert_eq!(
        repo.revoke_family(
            &family_a.user_id,
            &fixture_family_id(&format!("{tag}:family:never-created"))
        )
        .await
        .expect("revoke of an unknown family"),
        0,
        "revoking an unknown well-formed family id must report zero, not error"
    );
}

/// **SR1 (negative space).** `resolve_refresh_token` answers from the store's
/// most recent state: immediately after `revoke_session` deletes the live
/// generation, that hash resolves `Unknown` — never `Live`, and never an
/// error. The family's retirement record for the *previous* generation
/// survives the single-session revocation (by contract `revoke_session`
/// touches only the live row), and now correctly classifies `Retired`
/// because its successor pointer no longer names a live generation.
pub async fn assert_resolution_unknown_immediately_after_revoke<S: SessionRepository + ?Sized>(
    repo: &S,
    tag: &str,
) {
    let chain = family_chain(tag, 0, "usr_conformance");
    repo.store_refresh_token(&chain.gen0)
        .await
        .expect("store generation 0");
    assert!(
        repo.rotate_refresh_token(chain.gen0.refresh_token_hash.expose(), &chain.gen1)
            .await
            .expect("rotation"),
        "the rotation must win"
    );

    for (session, revoked) in [
        (&chain.gen0, false), // replaced
        (&chain.gen1, true),
        (&chain.gen1, false), // has ended
        (&chain.gen2, false), // never stored
    ] {
        assert_eq!(
            repo.revoke_session(&session.refresh_token_hash)
                .await
                .expect("revoke_session"),
            revoked,
            "revoke_session must say whether it deleted generation {}",
            session.generation
        );
    }

    assert_eq!(
        repo.resolve_refresh_token(chain.gen1.refresh_token_hash.expose())
            .await
            .expect("resolve revoked hash immediately"),
        RefreshResolution::Unknown,
        "a just-revoked hash must resolve Unknown immediately — an eventually consistent answer would keep it Live (SR1)"
    );
    assert_eq!(
        repo.get_session_by_refresh_token(&chain.gen1.refresh_token_hash)
            .await
            .expect("liveness lookup for revoked hash"),
        None,
        "the live-session lookup must agree with the classification"
    );
    // The retained record for the predecessor survives revoke_session and
    // reclassifies: its successor is no longer live.
    match repo
        .resolve_refresh_token(chain.gen0.refresh_token_hash.expose())
        .await
        .expect("resolve predecessor after successor revocation")
    {
        RefreshResolution::Retired { family_id, user_id, .. } => {
            assert_eq!(family_id, chain.family_id);
            assert_eq!(user_id, chain.user_id);
        }
        other => panic!(
            "the predecessor's record must survive revoke_session and classify Retired, got {other:?}"
        ),
    }
}

/// **SR5 (count without a live generation).** Sign in, refresh once, sign
/// out: the family keeps the first generation's retirement record and has no
/// live generation. Revoking it (as reuse of the old token or a revocation by
/// access token does) removes that one record and counts only it: the
/// signed-out generation left nothing behind to remove.
pub async fn assert_family_revocation_without_a_live_generation_counts_its_records<
    S: SessionRepository + ?Sized,
>(
    repo: &S,
    tag: &str,
) {
    let chain = family_chain(tag, 0, "usr_conformance");
    repo.store_refresh_token(&chain.gen0)
        .await
        .expect("sign in");
    assert!(
        repo.rotate_refresh_token(chain.gen0.refresh_token_hash.expose(), &chain.gen1)
            .await
            .expect("refresh"),
        "the refresh must win"
    );
    assert!(
        repo.revoke_session(&chain.gen1.refresh_token_hash)
            .await
            .expect("sign out"),
        "the sign-out must end the live session"
    );

    assert_eq!(
        repo.revoke_family(&chain.user_id, &chain.family_id)
            .await
            .expect("revoke the family"),
        1,
        "only the retirement record was left to remove (SR5)"
    );
    assert_eq!(
        repo.resolve_refresh_token(chain.gen0.refresh_token_hash.expose())
            .await
            .expect("resolve the retired generation"),
        RefreshResolution::Unknown,
        "the retirement record must be gone"
    );
    assert_eq!(
        repo.revoke_family(&chain.user_id, &chain.family_id)
            .await
            .expect("revoke the family again"),
        0,
        "revoking an already-empty family must report zero removals"
    );
}

/// **Expiry inheritance.** The replacement inherits the family's absolute
/// `expires_at` and `created_at` unchanged: rotation advances the
/// generation, never the deadline. Recomputing either would convert a
/// bounded family into an unbounded one that never dies while used.
pub async fn assert_rotation_preserves_absolute_expiry<S: SessionRepository + ?Sized>(
    repo: &S,
    tag: &str,
) {
    let chain = family_chain(tag, 0, "usr_conformance");
    repo.store_refresh_token(&chain.gen0)
        .await
        .expect("store generation 0");

    assert!(
        repo.rotate_refresh_token(chain.gen0.refresh_token_hash.expose(), &chain.gen1)
            .await
            .expect("rotation"),
        "the rotation must win"
    );

    let replacement = repo
        .get_session_by_refresh_token(&chain.gen1.refresh_token_hash)
        .await
        .expect("fetch the installed replacement")
        .expect("the replacement must be installed as a live session");
    assert_eq!(
        replacement.expires_at, chain.gen0.expires_at,
        "rotation must not move the family's absolute expiry"
    );
    assert_eq!(
        replacement.created_at, chain.gen0.created_at,
        "rotation must not move the family's creation instant"
    );
    assert_eq!(
        replacement.generation, chain.gen1.generation,
        "the replacement must carry its own generation number"
    );
    assert_eq!(
        replacement.rotated_at, chain.gen1.rotated_at,
        "the replacement must carry its own issue instant in rotated_at"
    );
    assert_eq!(
        replacement.family_id, chain.family_id,
        "rotation must not move the family identity"
    );
}

// ---------------------------------------------------------------------------
// Listing and location
// ---------------------------------------------------------------------------

/// Owner of the listing fixtures. Adapters with a user foreign key must seed
/// this id and [`LISTING_OTHER_USER`] before running the suite.
pub const LISTING_USER: &str = "usr_listing";

/// A second owner whose families must never appear in [`LISTING_USER`]'s listing.
pub const LISTING_OTHER_USER: &str = "usr_listing_other";

/// A one-family fixture owned by `user_id`, created `age_secs` before `base`
/// and expiring `ttl_secs` after it. Stores that refuse a session whose expiry
/// is already past (Valkey) cannot hold a negative value, so "expired" fixtures
/// use a short positive TTL and the listing is evaluated at a later `now`.
fn listing_family(
    tag: &str,
    label: &str,
    user_id: &str,
    base: Timestamp,
    age_secs: i64,
    ttl_secs: i64,
) -> Session {
    generation_session(
        user_id,
        &fixture_family_id(&format!("{tag}:list:{label}")),
        0,
        fixture_hash(&format!("{tag}:list:{label}:gen0")),
        base + SignedDuration::from_secs(ttl_secs),
        base - SignedDuration::from_secs(age_secs),
        None,
    )
}

/// **Listing.** `list_live_sessions` returns the live generation of each of the
/// user's families — a rotated family exactly once, as its live generation —
/// omits expired families and other users' families, orders newest first, and
/// honours the limit.
pub async fn assert_listing_returns_live_generations_newest_first<S: SessionRepository + ?Sized>(
    repo: &S,
    tag: &str,
) {
    let base = capture_base_instant();
    let user = LISTING_USER.to_string();
    let other_user = LISTING_OTHER_USER.to_string();
    // Fixed owners (SQL stores enforce a user foreign key): start clean so a
    // re-run against a persistent backend sees only this run's families.
    repo.revoke_all_user_sessions(&user).await.expect("reset");
    repo.revoke_all_user_sessions(&other_user)
        .await
        .expect("reset");

    let oldest = listing_family(tag, "oldest", &user, base, 3_000, 86_400);
    let middle = listing_family(tag, "middle", &user, base, 2_000, 86_400);
    let newest = listing_family(tag, "newest", &user, base, 1_000, 86_400);
    let expired = listing_family(tag, "expired", &user, base, 4_000, 30);
    let foreign = listing_family(tag, "foreign", &other_user, base, 500, 86_400);
    for session in [&oldest, &middle, &newest, &expired, &foreign] {
        repo.store_refresh_token(session).await.expect("store");
    }

    // Evaluate the listing after the short-lived family's expiry.
    let at = base + SignedDuration::from_secs(60);

    // Rotate the middle family: the listing must show only generation 1.
    let rotated = generation_session(
        &user,
        &middle.family_id,
        1,
        fixture_hash(&format!("{tag}:list:middle:gen1")),
        middle.expires_at,
        middle.created_at,
        Some(base),
    );
    assert!(
        repo.rotate_refresh_token(middle.refresh_token_hash.expose(), &rotated)
            .await
            .expect("rotate"),
        "rotation must win"
    );

    let listed = repo.list_live_sessions(&user, at, 50).await.expect("list");
    let families: Vec<&str> = listed.iter().map(|s| s.family_id.as_str()).collect();
    assert_eq!(
        families,
        vec![
            newest.family_id.as_str(),
            middle.family_id.as_str(),
            oldest.family_id.as_str()
        ],
        "live families must list newest first, once each, without expired or foreign families"
    );
    let middle_listed = &listed[1];
    assert_eq!(
        middle_listed.refresh_token_hash.expose(),
        rotated.refresh_token_hash.expose(),
        "a rotated family must list its live generation, not a retired one"
    );
    assert_eq!(middle_listed.generation, 1);

    let limited = repo.list_live_sessions(&user, at, 2).await.expect("list");
    let limited_families: Vec<&str> = limited.iter().map(|s| s.family_id.as_str()).collect();
    assert_eq!(
        limited_families,
        vec![newest.family_id.as_str(), middle.family_id.as_str()],
        "the limit must keep the newest entries"
    );

    assert!(
        repo.list_live_sessions("usr_listing_nobody", at, 50)
            .await
            .expect("list")
            .is_empty(),
        "a user with no sessions lists empty"
    );

    // Revocation removes a family from the listing.
    repo.revoke_family(&user, &newest.family_id)
        .await
        .expect("revoke");
    let after = repo.list_live_sessions(&user, at, 50).await.expect("list");
    assert_eq!(after.len(), 2, "a revoked family must leave the listing");
}

/// Sessions stored by [`assert_unlimited_listing_returns_every_session`]: more
/// than the 50 the session list API returns, and more than the 100 keys
/// DynamoDB reads in one batch.
pub const UNLIMITED_LISTING_SESSIONS: usize = 120;

/// **Listing without a limit.** `list_live_sessions` with a limit of
/// `usize::MAX` returns every live session of the user, newest first, however
/// many there are. Revoking or narrowing a session by id depends on this to
/// find the oldest ones.
pub async fn assert_unlimited_listing_returns_every_session<S: SessionRepository + ?Sized>(
    repo: &S,
    tag: &str,
) {
    let base = capture_base_instant();
    let user = LISTING_USER.to_string();
    repo.revoke_all_user_sessions(&user).await.expect("reset");

    // Oldest first, so the listing must reverse the order they were stored in.
    let mut expected: Vec<String> = Vec::new();
    for n in 0..UNLIMITED_LISTING_SESSIONS {
        let age_secs = (UNLIMITED_LISTING_SESSIONS - n) as i64;
        let session = listing_family(tag, &format!("all-{n}"), &user, base, age_secs, 86_400);
        repo.store_refresh_token(&session).await.expect("store");
        expected.insert(0, session.family_id);
    }

    let listed = repo
        .list_live_sessions(&user, base, usize::MAX)
        .await
        .expect("list without a limit");
    let families: Vec<String> = listed.into_iter().map(|s| s.family_id).collect();
    assert_eq!(
        families, expected,
        "an unlimited listing must return every live session, newest first"
    );
    repo.revoke_all_user_sessions(&user).await.expect("cleanup");
}

/// Sessions refreshed and times each is refreshed by
/// [`assert_listing_is_complete_while_sessions_are_refreshed`]. A listing that
/// can lose a session to a refresh loses one within a few rounds.
pub const REFRESHED_LISTING_SESSIONS: usize = 5;
pub const REFRESHED_LISTING_ROUNDS: u32 = 40;

/// **Listing during refreshes.** A session that is live for the whole of a
/// `list_live_sessions` call is in the result, once, however often it is
/// refreshed meanwhile. Lists in a loop while another task refreshes every
/// session in turn.
pub async fn assert_listing_is_complete_while_sessions_are_refreshed<
    S: SessionRepository + ?Sized,
>(
    repo: &S,
    tag: &str,
) {
    let base = capture_base_instant();
    let user = LISTING_USER.to_string();
    repo.revoke_all_user_sessions(&user).await.expect("reset");

    let mut live: Vec<Session> = Vec::new();
    for n in 0..REFRESHED_LISTING_SESSIONS {
        let session = listing_family(
            tag,
            &format!("refreshed-{n}"),
            &user,
            base,
            n as i64,
            86_400,
        );
        repo.store_refresh_token(&session).await.expect("store");
        live.push(session);
    }
    let expected: Vec<String> = live.iter().map(|s| s.family_id.clone()).collect();

    let refreshing = AtomicBool::new(true);
    let refresh = async {
        for generation in 1..=REFRESHED_LISTING_ROUNDS {
            for session in &mut live {
                let hash = fixture_hash(&format!("{tag}:{}:{generation}", session.family_id));
                let next = successor_of(session, generation, hash);
                assert!(
                    repo.rotate_refresh_token(session.refresh_token_hash.expose(), &next)
                        .await
                        .expect("refresh"),
                    "nothing else refreshes this session"
                );
                *session = next;
                // Lets the listing run on a store that never waits.
                tokio::task::yield_now().await;
            }
        }
        refreshing.store(false, Ordering::SeqCst);
    };
    let list = async {
        let mut listings = 0_usize;
        while refreshing.load(Ordering::SeqCst) {
            let listed = repo
                .list_live_sessions(&user, base, usize::MAX)
                .await
                .expect("list during refreshes");
            let families: Vec<String> = listed.into_iter().map(|s| s.family_id).collect();
            assert_eq!(
                families, expected,
                "listing {listings}: every session is live throughout, so each must be listed once"
            );
            listings += 1;
            tokio::task::yield_now().await;
        }
        listings
    };
    let ((), listings) = tokio::join!(refresh, list);
    assert!(listings > 0, "the listings must overlap the refreshes");
    repo.revoke_all_user_sessions(&user).await.expect("cleanup");
}

/// Sessions that [`assert_lookup_during_a_refresh_finds_the_session`] refreshes.
pub const LOOKED_UP_DURING_REFRESH_ROUNDS: usize = 40;

/// **SR1 (lookup during a refresh).** A token that is looked up while it is
/// refreshed is live, or superseded by the session that replaces it. It is
/// never unknown or retired. Looks the token up in a loop until the refresh is
/// done.
pub async fn assert_lookup_during_a_refresh_finds_the_session<S: SessionRepository + ?Sized>(
    repo: &S,
    tag: &str,
) {
    let user = LISTING_USER;
    repo.revoke_all_user_sessions(user).await.expect("reset");

    for round in 0..LOOKED_UP_DURING_REFRESH_ROUNDS {
        let chain = family_chain(tag, round, user);
        let presented = chain.gen0.refresh_token_hash.expose();
        repo.store_refresh_token(&chain.gen0).await.expect("store");

        let refreshing = AtomicBool::new(true);
        let refresh = async {
            assert!(repo
                .rotate_refresh_token(presented, &chain.gen1)
                .await
                .expect("refresh"));
            refreshing.store(false, Ordering::SeqCst);
        };
        let look_up = async {
            while refreshing.load(Ordering::SeqCst) {
                match repo
                    .resolve_refresh_token(presented)
                    .await
                    .expect("look up")
                {
                    RefreshResolution::Live(session) => assert_eq!(session, chain.gen0),
                    RefreshResolution::Superseded { live, .. } => assert_eq!(live, chain.gen1),
                    other => panic!("round {round}: a lookup during a refresh answered {other:?}"),
                }
                // Lets the refresh run on a store that never waits.
                tokio::task::yield_now().await;
            }
        };
        // Alternate which of the two starts first.
        if round % 2 == 0 {
            tokio::join!(look_up, refresh);
        } else {
            tokio::join!(refresh, look_up);
        }
    }
    repo.revoke_all_user_sessions(user).await.expect("cleanup");
}

/// Times [`assert_revocation_during_a_refresh_leaves_nothing_live`] repeats
/// each of its three revocations, and [`assert_revoke_session_says_whether_it_won`]
/// its one.
pub const REVOKED_DURING_REFRESH_ROUNDS: usize = 20;

/// **SR5 (revocation during a refresh).** When a session is refreshed while it
/// is being revoked, through any of the three revocation methods, no generation
/// of it is live once the revocation has returned `Ok`. A revocation may also
/// fail, and can then be repeated.
pub async fn assert_revocation_during_a_refresh_leaves_nothing_live<
    S: SessionRepository + ?Sized,
>(
    repo: &S,
    tag: &str,
) {
    let user = LISTING_USER;
    repo.revoke_all_user_sessions(user).await.expect("reset");

    for round in 0..REVOKED_DURING_REFRESH_ROUNDS {
        for method in ["family", "all", "kind"] {
            let chain = family_chain(&format!("{tag}:{method}"), round, user);
            let gen0 = as_oauth_client(chain.gen0.clone(), &[]);
            let gen1 = as_oauth_client(chain.gen1.clone(), &[]);
            repo.store_refresh_token(&gen0).await.expect("store gen0");

            let refresh = repo.rotate_refresh_token(gen0.refresh_token_hash.expose(), &gen1);
            let revoke = async {
                match method {
                    "family" => repo.revoke_family(user, &chain.family_id).await,
                    "all" => repo.revoke_all_user_sessions(user).await,
                    _ => {
                        repo.revoke_user_sessions_by_kind(user, SessionKind::OauthClient)
                            .await
                    }
                }
            };
            // Alternate which of the two starts first.
            let revoked = if round % 2 == 0 {
                tokio::join!(revoke, refresh).0
            } else {
                tokio::join!(refresh, revoke).1
            };
            if revoked.is_err() {
                repo.revoke_all_user_sessions(user).await.expect("repeat");
            }

            for session in [&gen0, &gen1] {
                assert!(
                    repo.get_session_by_refresh_token(&session.refresh_token_hash)
                        .await
                        .expect("read after revoke")
                        .is_none(),
                    "{method} round {round}: generation {} survived the revocation",
                    session.generation
                );
            }
            assert!(
                repo.list_live_sessions(user, Timestamp::now(), usize::MAX)
                    .await
                    .expect("list after revoke")
                    .is_empty(),
                "{method} round {round}: the user still lists a live session"
            );
        }
    }
}

/// **`revoke_session` during a refresh.** When a session is refreshed while
/// `revoke_session` deletes it, exactly one of the two wins, and both say so:
/// the session has ended, or it is live under the new hash.
pub async fn assert_revoke_session_says_whether_it_won<S: SessionRepository + ?Sized>(
    repo: &S,
    tag: &str,
) {
    for round in 0..REVOKED_DURING_REFRESH_ROUNDS {
        let chain = family_chain(tag, round, LISTING_USER);
        let [old, new] = [&chain.gen0, &chain.gen1].map(|s| &s.refresh_token_hash);
        repo.store_refresh_token(&chain.gen0).await.expect("store");

        let refresh = repo.rotate_refresh_token(old.expose(), &chain.gen1);
        let revoke = repo.revoke_session(old);
        // Alternate which of the two starts first.
        let (revoked, refreshed) = if round % 2 == 0 {
            tokio::join!(revoke, refresh)
        } else {
            let (refreshed, revoked) = tokio::join!(refresh, revoke);
            (revoked, refreshed)
        };
        let (revoked, refreshed) = (revoked.expect("revoke"), refreshed.expect("refresh"));
        assert_ne!(revoked, refreshed, "round {round}: exactly one must win");

        for (hash, live) in [(old, false), (new, refreshed)] {
            let stored = repo.get_session_by_refresh_token(hash).await;
            assert_eq!(stored.expect("read").is_some(), live, "round {round}");
        }
        assert_eq!(
            repo.revoke_session(new)
                .await
                .expect("revoke the refreshed"),
            refreshed,
            "round {round}"
        );
    }
}

/// **SR5 (bulk count).** `revoke_all_user_sessions` returns the number of
/// **sessions** removed (families with a live generation), not the number of
/// records: a rotated
/// family counts once however many retirement records it left, a pre-rotation
/// row with no `family_id` counts as one, other users' families are neither
/// removed nor counted, and a repeated call returns `0`.
pub async fn assert_bulk_revocation_returns_session_count<S: SessionRepository + ?Sized>(
    repo: &S,
    tag: &str,
) {
    let base = capture_base_instant();
    let user = LISTING_USER.to_string();
    let other_user = LISTING_OTHER_USER.to_string();
    repo.revoke_all_user_sessions(&user).await.expect("reset");
    repo.revoke_all_user_sessions(&other_user)
        .await
        .expect("reset");
    assert_eq!(
        repo.revoke_all_user_sessions(&user).await.expect("empty"),
        0,
        "a user with no live sessions revokes zero"
    );

    let plain = listing_family(tag, "count-plain", &user, base, 1_000, 86_400);
    let rotating = listing_family(tag, "count-rotating", &user, base, 2_000, 86_400);
    let foreign = listing_family(tag, "count-foreign", &other_user, base, 500, 86_400);
    let orphaned = listing_family(tag, "count-orphaned", &user, base, 4_000, 86_400);
    for session in [&plain, &rotating, &foreign, &orphaned] {
        repo.store_refresh_token(session).await.expect("store");
    }

    // Rotate twice: one live generation plus two retirement records.
    let mut presented = rotating.refresh_token_hash.expose().clone();
    for generation in 1..=2u32 {
        let next = generation_session(
            &user,
            &rotating.family_id,
            generation,
            fixture_hash(&format!("{tag}:count-rotating:gen{generation}")),
            rotating.expires_at,
            rotating.created_at,
            Some(base),
        );
        assert!(
            repo.rotate_refresh_token(&presented, &next)
                .await
                .expect("rotate"),
            "rotation must win"
        );
        presented = next.refresh_token_hash.expose().clone();
    }

    // One rotation, then revoke the live generation alone: the family keeps a
    // retirement record but has no live generation, so it is not a session.
    let orphan_next = generation_session(
        &user,
        &orphaned.family_id,
        1,
        fixture_hash(&format!("{tag}:count-orphaned:gen1")),
        orphaned.expires_at,
        orphaned.created_at,
        Some(base),
    );
    assert!(
        repo.rotate_refresh_token(orphaned.refresh_token_hash.expose(), &orphan_next)
            .await
            .expect("rotate orphaned"),
        "rotation must win"
    );
    repo.revoke_session(&orphan_next.refresh_token_hash)
        .await
        .expect("revoke live generation");

    let removed = repo.revoke_all_user_sessions(&user).await.expect("revoke");
    assert_eq!(
        removed, 2,
        "plain + rotated (once); a live-less family, retirement records and other users' \
         families are not counted"
    );
    assert_eq!(
        repo.revoke_all_user_sessions(&user).await.expect("repeat"),
        0,
        "a repeated call removes nothing"
    );
    assert!(
        repo.get_session_by_refresh_token(&foreign.refresh_token_hash)
            .await
            .expect("get")
            .is_some(),
        "another user's family must survive"
    );
    assert_eq!(
        repo.revoke_all_user_sessions(&other_user)
            .await
            .expect("revoke other"),
        1,
        "the other user's single family counts once"
    );
}

/// **Location.** `location` round-trips through the store, survives rotation
/// when the replacement copies it, and a session written without one reads back
/// `None`.
pub async fn assert_location_round_trips_and_survives_rotation<S: SessionRepository + ?Sized>(
    repo: &S,
    tag: &str,
) {
    let base = capture_base_instant();
    let user = LISTING_USER.to_string();
    repo.revoke_all_user_sessions(&user).await.expect("reset");
    let location = SessionLocation::new(
        Some("Cape Town".into()),
        Some("Western Cape".into()),
        Some("ZA".into()),
    )
    .expect("non-empty location");

    let mut with_location = listing_family(tag, "with", &user, base, 2_000, 86_400);
    with_location.location = Some(location.clone());
    let without = listing_family(tag, "without", &user, base, 1_000, 86_400);
    repo.store_refresh_token(&with_location)
        .await
        .expect("store");
    repo.store_refresh_token(&without).await.expect("store");

    let fetched = repo
        .get_session_by_refresh_token(&with_location.refresh_token_hash)
        .await
        .expect("get")
        .expect("present");
    assert_eq!(
        fetched.location,
        Some(location.clone()),
        "location round-trips"
    );

    let mut replacement = generation_session(
        &user,
        &with_location.family_id,
        1,
        fixture_hash(&format!("{tag}:list:with:gen1")),
        with_location.expires_at,
        with_location.created_at,
        Some(base),
    );
    replacement.location = with_location.location.clone();
    assert!(repo
        .rotate_refresh_token(with_location.refresh_token_hash.expose(), &replacement)
        .await
        .expect("rotate"));

    let listed = repo
        .list_live_sessions(&user, base, 50)
        .await
        .expect("list");
    assert_eq!(listed.len(), 2);
    let by_family = |family: &str| {
        listed
            .iter()
            .find(|s| s.family_id == family)
            .expect("listed")
    };
    assert_eq!(
        by_family(&with_location.family_id).location,
        Some(location),
        "location must survive rotation"
    );
    assert_eq!(
        by_family(&without.family_id).location,
        None,
        "a session stored without a location lists None"
    );
}

// ---------------------------------------------------------------------------
// Orchestrator
// ---------------------------------------------------------------------------

/// Run the entire SR1–SR5 suite against one store. Every assertion builds its
/// fixture families from `tag`, so the whole suite is safe against a shared
/// backend and safe to re-run. Adapters invoke this once their implementation
/// is complete; interim adapters invoke the individual assertions they
/// already satisfy — each function stands alone and weakens nothing.
///
/// The first failing assertion panics with its obligation-specific message,
/// which is what fails the caller's `#[tokio::test]`.
pub async fn assert_full_conformance<S: SessionRepository + Send + Sync + ?Sized>(
    repo: &S,
    tag: &str,
) {
    assert_resolution_classifies_all_four_shapes(repo, &format!("{tag}:classify")).await;
    assert_rotation_installs_successor_and_demotes_presented(repo, &format!("{tag}:install")).await;
    assert_failed_cas_leaves_store_byte_identical(repo, &format!("{tag}:cas")).await;
    assert_concurrent_rotation_yields_exactly_one_winner(repo, &format!("{tag}:race")).await;
    assert_retirement_readable_immediately_after_rotation(repo, &format!("{tag}:sr4")).await;
    assert_older_generation_resolves_as_retired(repo, &format!("{tag}:older")).await;
    assert_family_revocation_removes_everything_and_returns_count(repo, &format!("{tag}:revoke"))
        .await;
    assert_resolution_unknown_immediately_after_revoke(repo, &format!("{tag}:unknown")).await;
    assert_family_revocation_without_a_live_generation_counts_its_records(
        repo,
        &format!("{tag}:liveless"),
    )
    .await;
    assert_rotation_preserves_absolute_expiry(repo, &format!("{tag}:expiry")).await;
    assert_listing_returns_live_generations_newest_first(repo, &format!("{tag}:listing")).await;
    assert_unlimited_listing_returns_every_session(repo, &format!("{tag}:listall")).await;
    assert_listing_is_complete_while_sessions_are_refreshed(repo, &format!("{tag}:listrace")).await;
    assert_lookup_during_a_refresh_finds_the_session(repo, &format!("{tag}:lookuprace")).await;
    assert_revocation_during_a_refresh_leaves_nothing_live(repo, &format!("{tag}:revokerace"))
        .await;
    assert_revoke_session_says_whether_it_won(repo, &format!("{tag}:revokeone")).await;
    assert_location_round_trips_and_survives_rotation(repo, &format!("{tag}:location")).await;
    assert_bulk_revocation_returns_session_count(repo, &format!("{tag}:bulkcount")).await;
    assert_multi_audience_fields_round_trip_and_survive_rotation(repo, &format!("{tag}:binding"))
        .await;
    assert_kind_filtered_revocation_is_isolated(repo, &format!("{tag}:bykind")).await;
    assert_update_session_scopes_is_compare_and_swap(repo, &format!("{tag}:scopes")).await;
    assert_rotation_refused_after_scope_narrowing(repo, &format!("{tag}:scoperace")).await;
}

// ---------------------------------------------------------------------------
// Multi-audience session binding
// ---------------------------------------------------------------------------

/// The resource URI multi-audience fixtures bind `oauth_client` families to.
pub const FIXTURE_RESOURCE_URI: &str = "https://mcp.example.com";

/// The client identifier multi-audience fixtures bind `oauth_client` families to.
pub const FIXTURE_CLIENT_ID: &str = "https://client.example.com/oauth/metadata.json";

/// A user id derived from `tag`, so suites sharing one physical backend never
/// see each other's per-user state.
pub fn fixture_user_id(tag: &str, label: &str) -> String {
    format!(
        "usr_{}",
        &fixture_hash(&format!("{tag}:user:{label}"))[..16]
    )
}

/// Turn a fixture generation into an `oauth_client` generation bound to
/// [`FIXTURE_RESOURCE_URI`] and [`FIXTURE_CLIENT_ID`] with `scopes`.
pub fn as_oauth_client(mut session: Session, scopes: &[&str]) -> Session {
    session.session_kind = SessionKind::OauthClient;
    session.audience = FIXTURE_RESOURCE_URI.to_string();
    session.client_id = Some(FIXTURE_CLIENT_ID.to_string());
    session.client_name = Some("Fixture Client".to_string());
    session.scopes = scopes.iter().map(|s| s.to_string()).collect();
    session
}

/// The successor of `live` at `generation`, inheriting every family field.
fn successor_of(live: &Session, generation: u32, token_hash: String) -> Session {
    let mut next = live.clone();
    next.refresh_token_hash = Secret::new(token_hash);
    next.generation = generation;
    next.rotated_at = Some(live.created_at + SignedDuration::from_secs(generation as i64));
    next
}

fn assert_binding_eq(actual: &Session, expected: &Session, context: &str) {
    assert_eq!(
        actual.session_kind, expected.session_kind,
        "{context}: session_kind"
    );
    assert_eq!(actual.audience, expected.audience, "{context}: audience");
    assert_eq!(actual.client_id, expected.client_id, "{context}: client_id");
    assert_eq!(
        actual.client_name, expected.client_name,
        "{context}: client_name"
    );
    assert_eq!(actual.scopes, expected.scopes, "{context}: scopes");
}

async fn expect_live<S: SessionRepository + ?Sized>(
    repo: &S,
    hash: &str,
    context: &str,
) -> Session {
    match repo.resolve_refresh_token(hash).await.expect("resolve") {
        RefreshResolution::Live(session) => session,
        other => panic!("{context}: expected Live, got {other:?}"),
    }
}

async fn expect_unknown<S: SessionRepository + ?Sized>(repo: &S, hash: &str, context: &str) {
    match repo.resolve_refresh_token(hash).await.expect("resolve") {
        RefreshResolution::Unknown => {}
        other => panic!("{context}: expected Unknown, got {other:?}"),
    }
}

/// **Multi-audience binding.** `session_kind`, `audience`, `client_id`,
/// `client_name`, and `scopes` round-trip through `store_refresh_token`,
/// `resolve_refresh_token`, `get_session_by_refresh_token`, and
/// `list_live_sessions`, and survive `rotate_refresh_token` (on both the live
/// successor and the `Superseded` view). A first-party row written with the
/// defaults reads back with them.
pub async fn assert_multi_audience_fields_round_trip_and_survive_rotation<
    S: SessionRepository + ?Sized,
>(
    repo: &S,
    tag: &str,
) {
    let user = fixture_user_id(tag, "owner");
    let chain = family_chain(tag, 0, &user);
    let gen0 = as_oauth_client(chain.gen0.clone(), &["mcp:read", "mcp:write"]);
    let gen1 = as_oauth_client(chain.gen1.clone(), &["mcp:read", "mcp:write"]);
    repo.store_refresh_token(&gen0)
        .await
        .expect("store oauth gen0");

    let live = expect_live(repo, gen0.refresh_token_hash.expose(), "oauth gen0").await;
    assert_binding_eq(&live, &gen0, "resolve");
    let got = repo
        .get_session_by_refresh_token(&gen0.refresh_token_hash)
        .await
        .expect("get")
        .expect("present");
    assert_binding_eq(&got, &gen0, "get_session_by_refresh_token");
    let listed = repo
        .list_live_sessions(&user, capture_base_instant(), 50)
        .await
        .expect("list");
    let listed = listed
        .iter()
        .find(|s| s.family_id == gen0.family_id)
        .expect("listed");
    assert_binding_eq(listed, &gen0, "list_live_sessions");

    assert!(
        repo.rotate_refresh_token(gen0.refresh_token_hash.expose(), &gen1)
            .await
            .expect("rotate"),
        "rotation with unchanged scopes must win"
    );
    let live = expect_live(repo, gen1.refresh_token_hash.expose(), "oauth gen1").await;
    assert_binding_eq(&live, &gen1, "rotated successor");
    match repo
        .resolve_refresh_token(gen0.refresh_token_hash.expose())
        .await
        .expect("resolve gen0")
    {
        RefreshResolution::Superseded { live, .. } => {
            assert_binding_eq(&live, &gen1, "superseded view")
        }
        other => panic!("rotated gen0 must be Superseded, got {other:?}"),
    }

    // A first-party row with the defaults.
    let fp_chain = family_chain(tag, 1, &user);
    let fp = fp_chain.gen0.clone();
    assert_eq!(fp.session_kind, SessionKind::FirstParty);
    repo.store_refresh_token(&fp)
        .await
        .expect("store first-party");
    let live = expect_live(repo, fp.refresh_token_hash.expose(), "first-party").await;
    assert_binding_eq(&live, &fp, "first-party defaults");

    repo.revoke_all_user_sessions(&user).await.expect("cleanup");
}

/// **SR5 (kind-filtered).** `revoke_user_sessions_by_kind` removes only the
/// named user's live generations and retirement records of the given kind:
/// rotated matching families count once, live-less matching families count
/// `0` (but lose their retirement records), a repeated call returns `0`, and
/// families and retirement records of the other kind and of other users stay
/// intact. Default-kind (first-party) rows match only `FirstParty`.
pub async fn assert_kind_filtered_revocation_is_isolated<S: SessionRepository + ?Sized>(
    repo: &S,
    tag: &str,
) {
    let user = fixture_user_id(tag, "owner");
    let other = fixture_user_id(tag, "other");

    // First-party: one plain, one rotated twice.
    let fp_plain = family_chain(tag, 0, &user);
    let fp_rot = family_chain(tag, 1, &user);
    // OAuth: one plain, one rotated once, one live-less (rotated, then its
    // live generation revoked).
    let oc_plain = family_chain(tag, 2, &user);
    let oc_rot = family_chain(tag, 3, &user);
    let oc_orphan = family_chain(tag, 4, &user);
    // Another user's OAuth family.
    let oc_other = family_chain(tag, 5, &other);

    let scopes = ["mcp:read"];
    let oc = |s: &Session| as_oauth_client(s.clone(), &scopes);

    repo.store_refresh_token(&fp_plain.gen0)
        .await
        .expect("store");
    repo.store_refresh_token(&fp_rot.gen0).await.expect("store");
    repo.store_refresh_token(&oc(&oc_plain.gen0))
        .await
        .expect("store");
    repo.store_refresh_token(&oc(&oc_rot.gen0))
        .await
        .expect("store");
    repo.store_refresh_token(&oc(&oc_orphan.gen0))
        .await
        .expect("store");
    repo.store_refresh_token(&oc(&oc_other.gen0))
        .await
        .expect("store");

    for (presented, next) in [(&fp_rot.gen0, &fp_rot.gen1), (&fp_rot.gen1, &fp_rot.gen2)] {
        assert!(
            repo.rotate_refresh_token(presented.refresh_token_hash.expose(), next)
                .await
                .expect("rotate fp"),
            "first-party rotation must win"
        );
    }
    assert!(
        repo.rotate_refresh_token(oc_rot.gen0.refresh_token_hash.expose(), &oc(&oc_rot.gen1))
            .await
            .expect("rotate oc"),
        "oauth rotation must win"
    );
    assert!(
        repo.rotate_refresh_token(
            oc_orphan.gen0.refresh_token_hash.expose(),
            &oc(&oc_orphan.gen1)
        )
        .await
        .expect("rotate orphan"),
        "oauth rotation must win"
    );
    repo.revoke_session(&oc_orphan.gen1.refresh_token_hash)
        .await
        .expect("revoke orphan live");

    let removed = repo
        .revoke_user_sessions_by_kind(&user, SessionKind::OauthClient)
        .await
        .expect("revoke oauth");
    assert_eq!(
        removed, 2,
        "oauth plain + oauth rotated (once); the live-less family is not counted"
    );

    // Every oauth generation of the user is gone, retired ones included.
    for hash in [
        oc_plain.gen0.refresh_token_hash.expose(),
        oc_rot.gen0.refresh_token_hash.expose(),
        oc_rot.gen1.refresh_token_hash.expose(),
        oc_orphan.gen0.refresh_token_hash.expose(),
        oc_orphan.gen1.refresh_token_hash.expose(),
    ] {
        expect_unknown(repo, hash, "oauth generation after kind revocation").await;
    }
    // First-party families and their retirement records survive.
    expect_live(repo, fp_plain.gen0.refresh_token_hash.expose(), "fp plain").await;
    expect_live(
        repo,
        fp_rot.gen2.refresh_token_hash.expose(),
        "fp rotated live",
    )
    .await;
    match repo
        .resolve_refresh_token(fp_rot.gen0.refresh_token_hash.expose())
        .await
        .expect("resolve fp gen0")
    {
        RefreshResolution::Retired { .. } => {}
        other => panic!("first-party retirement record must survive, got {other:?}"),
    }
    match repo
        .resolve_refresh_token(fp_rot.gen1.refresh_token_hash.expose())
        .await
        .expect("resolve fp gen1")
    {
        RefreshResolution::Superseded { .. } => {}
        other => panic!("first-party retirement record must survive, got {other:?}"),
    }
    // Another user's oauth family survives.
    expect_live(
        repo,
        oc_other.gen0.refresh_token_hash.expose(),
        "other user",
    )
    .await;

    assert_eq!(
        repo.revoke_user_sessions_by_kind(&user, SessionKind::OauthClient)
            .await
            .expect("repeat"),
        0,
        "a repeated call removes nothing"
    );

    let removed = repo
        .revoke_user_sessions_by_kind(&user, SessionKind::FirstParty)
        .await
        .expect("revoke first-party");
    assert_eq!(removed, 2, "first-party plain + rotated (once)");
    for hash in [
        fp_plain.gen0.refresh_token_hash.expose(),
        fp_rot.gen0.refresh_token_hash.expose(),
        fp_rot.gen1.refresh_token_hash.expose(),
        fp_rot.gen2.refresh_token_hash.expose(),
    ] {
        expect_unknown(repo, hash, "first-party generation after kind revocation").await;
    }
    assert_eq!(
        repo.revoke_user_sessions_by_kind(&user, SessionKind::FirstParty)
            .await
            .expect("repeat"),
        0
    );
    expect_live(
        repo,
        oc_other.gen0.refresh_token_hash.expose(),
        "other user",
    )
    .await;
    assert_eq!(
        repo.revoke_user_sessions_by_kind(&other, SessionKind::FirstParty)
            .await
            .expect("other user first-party"),
        0,
        "an oauth family never matches FirstParty"
    );
    assert_eq!(
        repo.revoke_user_sessions_by_kind(&other, SessionKind::OauthClient)
            .await
            .expect("other user oauth"),
        1
    );
}

/// **Scope narrowing CAS.** `update_session_scopes` replaces the live
/// generation's scopes and returns `true` only when hash, family, and the
/// expected scopes all match; any mismatch (wrong hash, wrong family, a
/// retired hash, stale expected scopes) returns `false` and changes nothing.
/// Of two concurrent narrowings from the same expected set, exactly one wins.
pub async fn assert_update_session_scopes_is_compare_and_swap<S: SessionRepository + ?Sized>(
    repo: &S,
    tag: &str,
) {
    let user = fixture_user_id(tag, "owner");
    let chain = family_chain(tag, 0, &user);
    let other_family = family_chain(tag, 1, &user).family_id;
    let to_vec = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let abc = to_vec(&["a", "b", "c"]);
    let ab = to_vec(&["a", "b"]);
    let gen0 = as_oauth_client(chain.gen0.clone(), &["a", "b", "c"]);
    repo.store_refresh_token(&gen0).await.expect("store");
    let hash = gen0.refresh_token_hash.clone();

    assert!(
        repo.update_session_scopes(&hash, &gen0.family_id, &abc, &ab)
            .await
            .expect("narrow"),
        "matching CAS must apply"
    );
    let live = expect_live(repo, hash.expose(), "after narrowing").await;
    assert_eq!(live.scopes, ab);
    assert_eq!(
        live.session_kind,
        SessionKind::OauthClient,
        "other fields untouched"
    );
    assert_eq!(live.audience, FIXTURE_RESOURCE_URI);

    let a = to_vec(&["a"]);
    assert!(
        !repo
            .update_session_scopes(&hash, &gen0.family_id, &abc, &a)
            .await
            .expect("stale expected"),
        "stale expected scopes must not apply"
    );
    assert!(
        !repo
            .update_session_scopes(&hash, &other_family, &ab, &a)
            .await
            .expect("wrong family"),
        "a wrong family must not apply"
    );
    let unknown = Secret::new(fixture_hash(&format!("{tag}:never-stored")));
    assert!(
        !repo
            .update_session_scopes(&unknown, &gen0.family_id, &ab, &a)
            .await
            .expect("unknown hash"),
        "an unknown hash must not apply"
    );
    assert_eq!(
        expect_live(repo, hash.expose(), "after refused CAS")
            .await
            .scopes,
        ab,
        "refused CAS calls leave the store unchanged"
    );

    // Two concurrent narrowings from the same expected set: exactly one wins.
    let only_a = to_vec(&["a"]);
    let only_b = to_vec(&["b"]);
    let (first, second) = timeout(RACE_JOIN_TIMEOUT, async {
        tokio::join!(
            repo.update_session_scopes(&hash, &gen0.family_id, &ab, &only_a),
            repo.update_session_scopes(&hash, &gen0.family_id, &ab, &only_b),
        )
    })
    .await
    .expect("concurrent narrowings must complete");
    let (first, second) = (first.expect("first"), second.expect("second"));
    assert!(first ^ second, "exactly one concurrent narrowing must win");
    let winner = if first { &only_a } else { &only_b };
    assert_eq!(
        &expect_live(repo, hash.expose(), "after race").await.scopes,
        winner
    );

    // After rotation the old hash is retired: narrowing through it fails.
    let gen1 = successor_of(
        &expect_live(repo, hash.expose(), "pre-rotation").await,
        1,
        chain.gen1.refresh_token_hash.expose().clone(),
    );
    assert!(
        repo.rotate_refresh_token(hash.expose(), &gen1)
            .await
            .expect("rotate"),
        "rotation with the stored scopes must win"
    );
    assert!(
        !repo
            .update_session_scopes(&hash, &gen0.family_id, winner, &[])
            .await
            .expect("retired hash"),
        "a retired hash is not live"
    );
    assert!(
        repo.update_session_scopes(&gen1.refresh_token_hash, &gen0.family_id, winner, &[])
            .await
            .expect("narrow to empty"),
        "narrowing to the empty set is allowed"
    );
    assert!(
        expect_live(repo, gen1.refresh_token_hash.expose(), "emptied")
            .await
            .scopes
            .is_empty()
    );

    repo.revoke_all_user_sessions(&user).await.expect("cleanup");
}

/// **SR2 (scope preservation).** A rotation prepared from scopes read before
/// a concurrent narrowing must lose: `rotate_refresh_token` returns `false`
/// and leaves the store byte-identical (the narrowed live generation still
/// live, no retirement record, no replacement), and a retry carrying the
/// narrowed scopes then wins.
pub async fn assert_rotation_refused_after_scope_narrowing<S: SessionRepository + ?Sized>(
    repo: &S,
    tag: &str,
) {
    let user = fixture_user_id(tag, "owner");
    let chain = family_chain(tag, 0, &user);
    let gen0 = as_oauth_client(chain.gen0.clone(), &["a", "b"]);
    repo.store_refresh_token(&gen0).await.expect("store");

    // The refresh flow read `[a, b]` and prepared its replacement...
    let stale_gen1 = as_oauth_client(chain.gen1.clone(), &["a", "b"]);
    // ...but an operator narrowed the family first.
    let narrowed = vec!["a".to_string()];
    assert!(
        repo.update_session_scopes(
            &gen0.refresh_token_hash,
            &gen0.family_id,
            &gen0.scopes,
            &narrowed
        )
        .await
        .expect("narrow"),
        "narrowing must apply"
    );

    assert!(
        !repo
            .rotate_refresh_token(gen0.refresh_token_hash.expose(), &stale_gen1)
            .await
            .expect("stale rotate"),
        "a rotation carrying pre-narrowing scopes must lose the CAS"
    );
    let live = expect_live(repo, gen0.refresh_token_hash.expose(), "after lost CAS").await;
    assert_eq!(live.scopes, narrowed, "the narrowing must survive");
    expect_unknown(
        repo,
        stale_gen1.refresh_token_hash.expose(),
        "the losing replacement must not be installed",
    )
    .await;

    let gen1 = as_oauth_client(chain.gen1.clone(), &["a"]);
    assert!(
        repo.rotate_refresh_token(gen0.refresh_token_hash.expose(), &gen1)
            .await
            .expect("retry rotate"),
        "a retry carrying the narrowed scopes must win"
    );
    assert_eq!(
        expect_live(repo, gen1.refresh_token_hash.expose(), "retried")
            .await
            .scopes,
        narrowed
    );

    repo.revoke_all_user_sessions(&user).await.expect("cleanup");
}
