pub mod schema;

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex as TokioMutex;

use async_trait::async_trait;
use aws_sdk_dynamodb::operation::transact_get_items::TransactGetItemsError;
use aws_sdk_dynamodb::operation::transact_write_items::TransactWriteItemsError;
use aws_sdk_dynamodb::operation::update_item::UpdateItemError;
use aws_sdk_dynamodb::types::{
    AttributeValue, Delete, DeleteRequest, Get, KeysAndAttributes, Put, ReturnConsumedCapacity,
    TransactGetItem, TransactWriteItem, Update, WriteRequest,
};
use oidc_exchange_core::domain::{
    is_valid_family_id, AuthCodeConsumeResult, AuthTransaction, AuthTransactionState,
    AuthTxDecisionResult, AuthorizationCode, NewUser, RefreshResolution, RetiredRefreshToken,
    Session, SessionKind, User, UserCounts, UserCountsRecount, UserPage, UserPatch, UserRecount,
    UserRecountMode, UserRecountState, UserStatus, INITIAL_USER_VERSION, MAX_ADMIN_PAGE_SIZE,
};
use oidc_exchange_core::time::{saturating_add, Rfc3339, SignedDuration, Timestamp};
use tracing::{instrument, warn};

use oidc_exchange_core::error::{Error, Result};
use oidc_exchange_core::ports::repository::AUTH_CODE_LOOKBACK_MAX;
use oidc_exchange_core::ports::{SessionRepository, UserRepository};
use oidc_exchange_core::secret::Secret;

use schema::{
    auth_code_pk, auth_code_to_item, auth_tx_pk, auth_tx_to_item, epoch_precise_attribute,
    epoch_ttl_attribute, guard_pk, guard_to_item, item_expires_at, item_single_use_expiry,
    item_to_auth_code, item_to_auth_code_index, item_to_auth_tx, item_to_retired, item_to_session,
    item_to_user, retired_to_item, scopes_attribute, session_to_item, single_use_pk,
    single_use_to_item, user_to_item, FamilyRoster, UserRoster, AUTH_CODE_INDEX_SK, AUTH_CODE_SK,
    AUTH_TX_SK, GUARD_SK, RETIRED_SK,
};

/// DynamoDB cancellation-reason code reported for a failed `attribute_not_exists(pk)`
/// condition inside a `TransactWriteItems` call — the signal that a `create_user` lost a
/// uniqueness race, mapped to `Error::Conflict` rather than `Error::StoreError`.
const CONDITIONAL_CHECK_FAILED_CODE: &str = "ConditionalCheckFailed";

/// DynamoDB cancellation-reason code for a `TransactWriteItems` statement that
/// collided with another in-flight transaction or write on the same item —
/// a lost race to be re-classified, not a store fault.
const TRANSACTION_CONFLICT_CODE: &str = "TransactionConflict";

/// DynamoDB cancellation-reason codes for a transaction that was throttled. The
/// SDK repeats a throttled request, but not a transaction cancelled for this.
const THROTTLED_CODES: [&str; 2] = ["ProvisionedThroughputExceeded", "ThrottlingError"];

/// Maximum number of read-classify-write attempts an OAuth 2.1 consent
/// decision or code redemption makes when its conditional write loses to a
/// concurrent writer. Each failure is followed by a strongly consistent
/// re-read that normally settles the outcome on the next pass; the bound
/// stops a relentlessly contested row from looping forever.
const OAUTH21_CAS_MAX_ATTEMPTS: u32 = 5;

/// How long a user's authorization-code index outlives the last code added to
/// it. Any value well above [`AUTH_CODE_LOOKBACK_MAX`] does: an index that is
/// still needed must never reach its `ttl`, whichever instance wrote it last.
const AUTH_CODE_INDEX_RETENTION: SignedDuration = SignedDuration::from_hours(24);

/// Most old entries one approval removes from the index, which keeps the
/// update expression far below DynamoDB's size limit.
const AUTH_CODE_INDEX_PRUNE_MAX: usize = 50;

/// Partition key of the transactionally-maintained user-status counter item
/// (`count_by_status` reads this item instead of scanning the table).
pub const STATS_COUNTER_PK: &str = "STATS#USERS";

/// Sort key of the user-status counter item.
pub const STATS_COUNTER_SK: &str = "COUNTS";

/// Stats-cache TTL used when a deployment has not configured
/// `internal_api.stats_cache_ttl` — the value the configuration spec documents
/// as the default.
pub const DEFAULT_STATS_CACHE_TTL: Duration = Duration::from_secs(60);

/// Upper bound on the stats-cache TTL: beyond one hour the "active sessions"
/// figure on the dashboard would be an audit-grade lie rather than a cached
/// estimate. `AppConfig::validate` refuses larger values.
pub const MAX_STATS_CACHE_TTL: Duration = Duration::from_secs(3600);

// ---------------------------------------------------------------------------
// Scan-cursor codec
// ---------------------------------------------------------------------------

/// Opaque wire form of the list-users cursor: the base64url-encoded JSON of
/// the scan's `LastEvaluatedKey` (`pk`/`sk` string attributes). Adapter-defined
/// and only decodable by this adapter — a SQL keyset cursor handed to the
/// DynamoDB adapter fails here with `InvalidRequest`, never silently starts
/// over from the first page.
struct ScanCursor {
    pk: String,
    sk: String,
}

impl ScanCursor {
    fn from_key_map(key: &HashMap<String, AttributeValue>) -> Self {
        let get_s = |name: &str| -> String {
            let value = key
                .get(name)
                .and_then(|v| v.as_s().ok())
                .map(|s| s.to_string())
                .unwrap_or_else(|| {
                    panic!("a LastEvaluatedKey must carry a string attribute named {name}")
                });
            assert!(
                !value.is_empty(),
                "a LastEvaluatedKey must carry a non-empty {name}"
            );
            value
        };
        Self {
            pk: get_s("pk"),
            sk: get_s("sk"),
        }
    }

    fn to_key_map(&self) -> HashMap<String, AttributeValue> {
        assert!(!self.pk.is_empty(), "decoded cursor carries an empty pk");
        assert!(!self.sk.is_empty(), "decoded cursor carries an empty sk");
        HashMap::from([
            ("pk".to_string(), AttributeValue::S(self.pk.clone())),
            ("sk".to_string(), AttributeValue::S(self.sk.clone())),
        ])
    }

    fn encode(&self) -> String {
        let json = serde_json::json!({ "pk": self.pk, "sk": self.sk }).to_string();
        use base64::engine::general_purpose::URL_SAFE_NO_PAD as ENCODING;
        use base64::Engine as _;
        let encoded = ENCODING.encode(json.as_bytes());
        // Round-trip assertion: what we hand out must decode to the same key.
        let decoded = Self::decode(&encoded).expect("encode output must decode cleanly");
        assert_eq!(decoded.pk, self.pk, "cursor round-trip must preserve pk");
        assert_eq!(decoded.sk, self.sk, "cursor round-trip must preserve sk");
        encoded
    }

    /// Parse a caller-supplied cursor; any structural failure is
    /// `Error::InvalidRequest` (a tampered or foreign cursor is a caller
    /// fault, never a store error).
    fn decode(raw: &str) -> Result<Self> {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD as ENCODING;
        use base64::Engine as _;

        if raw.is_empty() {
            return Err(Error::InvalidRequest {
                reason: "cursor must be a non-empty opaque token".to_string(),
            });
        }
        let json_bytes = ENCODING
            .decode(raw.as_bytes())
            .map_err(|_| Error::InvalidRequest {
                reason: "cursor is not a valid opaque token".to_string(),
            })?;
        let parsed: serde_json::Value =
            serde_json::from_slice(&json_bytes).map_err(|_| Error::InvalidRequest {
                reason: "cursor is not a valid opaque token".to_string(),
            })?;
        let pk = parsed
            .get("pk")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or(Error::InvalidRequest {
                reason: "cursor is not a valid opaque token".to_string(),
            })?;
        let sk = parsed
            .get("sk")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or(Error::InvalidRequest {
                reason: "cursor is not a valid opaque token".to_string(),
            })?;
        Ok(Self {
            pk: pk.to_string(),
            sk: sk.to_string(),
        })
    }
}

// ---------------------------------------------------------------------------
// STATS#USERS/COUNTS counter maintenance
// ---------------------------------------------------------------------------

/// Attribute of a user's `PROFILE` item that names the counting epoch the
/// user is counted in (see [`CountEpoch`]).
const COUNTED_IN_ATTR: &str = "counted_in";

/// Attribute of the counter item that names its counting epoch.
const COUNTER_EPOCH_ATTR: &str = "epoch";

/// Attribute of the counter item that says whether a recount of the current
/// epoch is `running` or `complete`. Absent on a counter that was never
/// recounted.
const RECOUNT_STATE_ATTR: &str = "recount";

/// Attribute of the counter item that holds the scan position up to which a
/// running recount has counted every user, as an encoded [`ScanCursor`].
/// Absent while the recount has not finished its first page.
const RECOUNT_CURSOR_ATTR: &str = "recount_cursor";

/// Attribute of the counter item that holds when its last recount completed.
/// Written for the operator's information; no step reads it.
const RECOUNT_COMPLETED_AT_ATTR: &str = "recount_completed_at";

const RECOUNT_RUNNING: &str = "running";
const RECOUNT_COMPLETE: &str = "complete";

/// The three buckets of the counter item, one for each user status.
const COUNTER_BUCKETS: [&str; 3] = ["active", "suspended", "deleted"];

/// Most users one recount transaction counts: a transaction holds at most
/// 100 statements, and one of them is the counter `Update`.
const RECOUNT_BATCH_USERS: usize = 99;

/// Most times a recount transaction is sent again, after a collision with a
/// writer, before the step fails (and can be called again).
const RECOUNT_MAX_ATTEMPTS: u32 = 8;

/// Most times a recount step tries to start a new epoch while the counter
/// item keeps changing under it without another step starting one (it was
/// deleted, for example).
const RECOUNT_START_ATTEMPTS: u32 = 3;

/// How one recount step paces itself. Fields, not constants, so that tests
/// can make a step small.
#[derive(Debug, Clone, Copy)]
struct RecountTuning {
    /// `Limit` of each scan page: items read, of every kind, before the
    /// `PROFILE` filter.
    scan_limit: i32,
    /// After this long a step returns `running` at the end of its current
    /// page. Well inside an API Gateway or load balancer timeout.
    step_budget: Duration,
    /// Pause after each recount transaction, so that sign-ups and status
    /// changes, which write the same counter item, are not refused one
    /// `TransactionConflict` after another while a recount runs.
    batch_pause: Duration,
}

const DEFAULT_RECOUNT_TUNING: RecountTuning = RecountTuning {
    scan_limit: 500,
    step_budget: Duration::from_secs(10),
    batch_pause: Duration::from_millis(100),
};

/// A counting epoch of the user counters.
///
/// The counter item names its epoch in `epoch`, and each user's `PROFILE`
/// item names, in `counted_in`, the epoch in which that user is counted. The
/// writers keep one invariant: in the counter's current epoch `E`, each
/// bucket holds exactly the number of users with that status whose
/// `counted_in` is `E`. Every write that moves a bucket is conditioned on the
/// counter still being in the epoch it was computed for, and every write of
/// a `PROFILE` item on the `counted_in` it read, so the invariant holds under
/// any interleaving. A recount starts a fresh epoch, which no user is counted
/// in yet, with every bucket at zero, then counts each user not yet counted
/// in it (`recount_users`).
///
/// `None` (no attribute) is the epoch of a counter that was never recounted,
/// and of the users in it: every table before the first recount. Such a
/// counter is only as right as it was before epochs existed: users from
/// before 0.3.0 have no `counted_in` either but were never counted. The
/// value is kept as it is stored, so that a hand-written one is compared and
/// written back unchanged.
#[derive(Debug, Clone, PartialEq)]
struct CountEpoch(Option<AttributeValue>);

impl CountEpoch {
    /// The epoch that `item` names in `attr`.
    fn of(item: Option<&HashMap<String, AttributeValue>>, attr: &str) -> Self {
        Self(item.and_then(|item| item.get(attr)).cloned())
    }

    /// A new epoch, which no user is counted in.
    fn fresh() -> Self {
        Self(Some(AttributeValue::S(
            ulid::Ulid::generate().to_string().to_lowercase(),
        )))
    }

    /// The condition that the attribute behind `name` holds this epoch, and
    /// the value to bind to `value` for it, if any.
    fn condition(&self, name: &str, value: &str) -> (String, Option<AttributeValue>) {
        match &self.0 {
            None => (format!("attribute_not_exists({name})"), None),
            Some(epoch) => (format!("{name} = {value}"), Some(epoch.clone())),
        }
    }

    /// Write this epoch into `item` as the epoch its user is counted in.
    fn mark(&self, item: &mut HashMap<String, AttributeValue>) {
        match &self.0 {
            Some(epoch) => {
                item.insert(COUNTED_IN_ATTR.to_string(), epoch.clone());
            }
            None => {
                item.remove(COUNTED_IN_ATTR);
            }
        }
    }
}

/// The name of the counter bucket for `status`.
fn status_bucket(status: &UserStatus) -> &'static str {
    match status {
        UserStatus::Active => "active",
        UserStatus::Suspended => "suspended",
        UserStatus::Deleted => "deleted",
    }
}

/// Builds the transactional `Update` that moves this table's user-status
/// counter item by one row: decrementing the status the row is leaving (when
/// `from` is `Some`) and incrementing the one it is entering, in a single
/// atomic item update. `from` is `None` for a new user, and for a user who is
/// not counted in `epoch` yet, whose status change counts them in the status
/// they enter.
///
/// `ADD` treats missing attributes — and a wholly missing counter item — as
/// zero and creates what it touches, so the very first user write on a table
/// bootstraps the counter without a separate migration step, and a racing
/// writer that creates the item concurrently still composes correctly. The
/// update rides inside the *same* `TransactWriteItems` call as the profile
/// and guard writes, so the counters can never record a state no committed
/// write produced (08-persistence.md): a cancelled transaction rolls its
/// counter adjustment back together with everything else.
///
/// The update is conditioned on the counter still being in `epoch`. If a
/// recount started a new epoch since the writer learnt it, the condition
/// fails and the writer starts again with the new one (see [`CountEpoch`]).
///
/// The status names go through expression-attribute-name placeholders because
/// several appear in DynamoDB's reserved-word list.
fn counter_adjustment(
    table_name: &str,
    epoch: &CountEpoch,
    from: Option<&UserStatus>,
    to: &UserStatus,
) -> Result<TransactWriteItem> {
    let to_name = status_bucket(to);
    let (condition, epoch_value) = epoch.condition("#epoch", ":epoch");
    let mut update = Update::builder()
        .table_name(table_name)
        .key("pk", AttributeValue::S(STATS_COUNTER_PK.to_string()))
        .key("sk", AttributeValue::S(STATS_COUNTER_SK.to_string()))
        .condition_expression(condition)
        .expression_attribute_names("#epoch", COUNTER_EPOCH_ATTR);
    if let Some(epoch_value) = epoch_value {
        update = update.expression_attribute_values(":epoch", epoch_value);
    }

    match from {
        Some(from_status) => {
            let from_name = status_bucket(from_status);
            assert_ne!(
                from_name, to_name,
                "a counter adjustment moves between two different statuses, got {from_name} -> {to_name}"
            );
            update = update
                .update_expression("ADD #from_status :minus_one, #to_status :plus_one")
                .expression_attribute_names("#from_status", from_name)
                .expression_attribute_names("#to_status", to_name)
                .expression_attribute_values(":minus_one", AttributeValue::N("-1".to_string()))
                .expression_attribute_values(":plus_one", AttributeValue::N("1".to_string()));
        }
        None => {
            update = update
                .update_expression("ADD #to_status :plus_one")
                .expression_attribute_names("#to_status", to_name)
                .expression_attribute_values(":plus_one", AttributeValue::N("1".to_string()));
        }
    }

    let built = update.build().map_err(|e| Error::StoreError {
        detail: e.to_string(),
    })?;
    Ok(TransactWriteItem::builder().update(built).build())
}

/// The condition of a write of a user's `PROFILE` item: it is still at
/// `read_version` (or has no `version`, as before versioning), and still
/// counted in `counted_in`. Without the second half, a write prepared before
/// a recount counted the user would put back the old `counted_in`, and the
/// user would later be counted twice.
fn profile_write_condition(
    read_version: u64,
    counted_in: &CountEpoch,
) -> (String, HashMap<String, AttributeValue>) {
    let (counted, counted_value) = counted_in.condition("#counted_in", ":counted_in");
    let mut values = HashMap::from([(
        ":read_version".to_string(),
        AttributeValue::N(read_version.to_string()),
    )]);
    if let Some(counted_value) = counted_value {
        values.insert(":counted_in".to_string(), counted_value);
    }
    (
        format!("(version = :read_version OR attribute_not_exists(version)) AND {counted}"),
        values,
    )
}

/// A user that a recount step found not yet counted in its epoch.
#[derive(Debug, Clone)]
struct RecountCandidate {
    pk: String,
    /// The counter bucket of the status the user had when read.
    bucket: &'static str,
}

impl RecountCandidate {
    /// The candidate for a `PROFILE` item (all of it, or the `pk`, `status`
    /// and `counted_in` of it).
    fn from_item(item: &HashMap<String, AttributeValue>) -> Result<Self> {
        let pk = item
            .get("pk")
            .and_then(|pk| pk.as_s().ok())
            .filter(|pk| pk.starts_with("USER#"))
            .ok_or_else(|| Error::StoreError {
                detail: "a PROFILE item without a USER# pk".to_string(),
            })?;
        let status = item
            .get("status")
            .and_then(|status| status.as_s().ok())
            .map(String::as_str);
        let bucket = COUNTER_BUCKETS
            .into_iter()
            .find(|bucket| Some(*bucket) == status)
            .ok_or_else(|| Error::StoreError {
                detail: format!("{pk} has no status that the counters know"),
            })?;
        Ok(Self {
            pk: pk.clone(),
            bucket,
        })
    }
}

/// What a recount step works on, once it has read the counter item.
enum RecountWork {
    /// The running recount in this epoch, from this position.
    Step(CountEpoch, Option<String>),
    /// No recount is running and the step starts none; it reports this.
    Idle(UserRecountState),
}

/// The epoch and position of the recount that the counter item says is
/// running, if one is. A recount runs in an epoch that a start named, so an
/// item marked running without an epoch (only a hand-written one can be) has
/// no running recount: the stats do not report one, a step that may not start
/// reports the state of the counts, and a start replaces it.
fn running_recount(
    item: Option<&HashMap<String, AttributeValue>>,
) -> Option<(CountEpoch, Option<String>)> {
    let item = item?;
    let text = |attr: &str| item.get(attr).and_then(|value| value.as_s().ok());
    let epoch = CountEpoch::of(Some(item), COUNTER_EPOCH_ATTR);
    let running = text(RECOUNT_STATE_ATTR).is_some_and(|state| state == RECOUNT_RUNNING);
    (running && epoch.0.is_some()).then(|| (epoch, text(RECOUNT_CURSOR_ATTR).cloned()))
}

/// The state of the counts when no recount is running: `needed` if a bucket
/// is unusable (as `count_users` reports it), `complete` if the counter's
/// last recount completed, and `idle` otherwise (a counter never recounted,
/// or none at all).
fn idle_recount_state(item: Option<&HashMap<String, AttributeValue>>) -> UserRecountState {
    let Some(item) = item else {
        return UserRecountState::Idle;
    };
    if COUNTER_BUCKETS
        .iter()
        .any(|bucket| counter_bucket(item.get(*bucket)).is_err())
    {
        return UserRecountState::Needed;
    }
    let completed = item
        .get(RECOUNT_STATE_ATTR)
        .and_then(|state| state.as_s().ok())
        .is_some_and(|state| state == RECOUNT_COMPLETE);
    if completed {
        UserRecountState::Complete
    } else {
        UserRecountState::Idle
    }
}

/// Where the shared recount position stands after a step tried to move it.
enum RecountPosition {
    /// The recount has gone through the whole table.
    Complete,
    /// The recount has counted every user up to this cursor (`None`: the
    /// start of the table).
    At(Option<String>),
}

/// Why [`counter_bucket`] read a bucket of the user-status counter item as 0
/// instead of as its stored value.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ClampedBucket {
    /// The stored number, or for a value that is not a number only its
    /// DynamoDB type: such a value was written by hand and can be of any size
    /// and content, so it is not copied into the log.
    observed: String,
    reason: &'static str,
}

/// Reads one bucket of the user-status counter item as a count.
///
/// A missing bucket is 0. A bucket below zero is `Err`, which
/// `count_by_status` reads as 0 and reports. It is reachable: a user written
/// before the counters existed (before 0.3.0) was never counted, so their
/// first status change adds -1 to a bucket that never held them
/// (`counter_adjustment` cannot bound an `ADD`, and a condition on it would
/// cancel the whole status change). A bucket that is not a whole number, too
/// large, or not a number at all can only have been written by hand; it is
/// `Err` too. Failing the read instead would fail every `GET /internal/stats`
/// for as long as the stored value stays put, which for a negative bucket can
/// be for good.
///
/// DynamoDB returns a number in plain notation with no leading or trailing
/// zeros, whatever was sent (`2.0` comes back as `2`, `1E2` as `100`), so a
/// whole number is always a run of digits here.
fn counter_bucket(value: Option<&AttributeValue>) -> std::result::Result<u64, ClampedBucket> {
    let Some(value) = value else {
        return Ok(0);
    };
    let Ok(n) = value.as_n() else {
        let type_name = match value {
            AttributeValue::S(_) => "S",
            AttributeValue::B(_) => "B",
            AttributeValue::Bool(_) => "BOOL",
            AttributeValue::Null(_) => "NULL",
            AttributeValue::L(_) => "L",
            AttributeValue::M(_) => "M",
            AttributeValue::Ss(_) => "SS",
            AttributeValue::Ns(_) => "NS",
            AttributeValue::Bs(_) => "BS",
            _ => "unknown",
        };
        return Err(ClampedBucket {
            observed: format!("a value of type {type_name}"),
            reason: "is not a number (a status change to or from this status \
                     fails until the bucket is a number again)",
        });
    };
    let reason = match n.parse::<i128>() {
        Ok(count) if count < 0 => {
            "is below zero (a status change of a user the counters never \
             counted, such as one written before 0.3.0)"
        }
        Ok(count) => match u64::try_from(count) {
            Ok(count) => return Ok(count),
            Err(_) => "is too large to be a count",
        },
        Err(_) => "is not a whole number",
    };
    Err(ClampedBucket {
        observed: n.clone(),
        reason,
    })
}

/// How long `count_by_status` waits before it warns again about a bucket that
/// still holds the same unusable value. A bucket below zero stays there until
/// an operator recounts, and every `GET /internal/stats` reads it, so a
/// warning on each read would repeat for good at the rate the endpoint is
/// polled.
const COUNTER_CLAMP_WARNING_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// The unusable counter buckets `count_by_status` has warned about, so that
/// it warns when a bucket turns unusable, when its stored value changes, and
/// once every [`COUNTER_CLAMP_WARNING_INTERVAL`] while it stays the same,
/// instead of on every read. Kept per process.
#[derive(Debug, Default)]
struct ClampWarnings {
    warned: std::sync::Mutex<HashMap<&'static str, (String, Instant)>>,
}

impl ClampWarnings {
    /// Whether to warn now that `bucket` holds the unusable value `observed`.
    fn due(&self, bucket: &'static str, observed: &str, now: Instant) -> bool {
        let mut warned = self
            .warned
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let repeat = warned.get(bucket).is_some_and(|(last, at)| {
            last == observed && now.duration_since(*at) < COUNTER_CLAMP_WARNING_INTERVAL
        });
        if !repeat {
            warned.insert(bucket, (observed.to_string(), now));
        }
        assert!(warned.len() <= 3, "one entry for each user status at most");
        !repeat
    }

    /// `bucket` holds a count again, so the next unusable value is new.
    fn usable(&self, bucket: &'static str) {
        self.warned
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(bucket);
    }
}

/// Maximum number of read-modify-write attempts `update_user` makes against its
/// version-conditional `PutItem` (`version = :read_version OR attribute_not_exists(version)`)
/// before giving up: the initial attempt plus retries triggered by a
/// `ConditionalCheckFailedException` (a concurrent writer already advanced the item's
/// `version`). Bounds retries so an item whose `version` keeps changing under relentless
/// concurrent writes cannot loop unbounded — it errors instead of looping forever or
/// silently overwriting the other writer's change.
const UPDATE_MAX_ATTEMPTS: u32 = 5;

/// Whether a single-use record that expires at `expires_at` still holds its
/// key: until that instant, but not at it. `put_single_use` may claim the key
/// exactly when this is `false` ([`SINGLE_USE_CLAIM_CONDITION`]), and
/// `take_single_use` and `single_use_exists` use this, so that all three agree.
fn single_use_live(expires_at: Timestamp) -> bool {
    expires_at > Timestamp::now()
}

/// The condition of `put_single_use`: no record holds the key, or the one that
/// does has expired, by the same expiry that
/// [`schema::item_single_use_expiry`] reads. That is the precise
/// `expires_at_precise` if the record has it, and otherwise the whole seconds
/// of `expires_at`, which is all that a record written by 0.7.0 or earlier
/// holds. A comparison with an attribute that the item lacks is false.
const SINGLE_USE_CLAIM_CONDITION: &str = "attribute_not_exists(pk) \
     OR expires_at_precise <= :now \
     OR (attribute_not_exists(expires_at_precise) AND expires_at <= :now)";

/// Drives `update_user`'s version-conditional read-modify-write. Calls `attempt` (1-indexed)
/// up to `UPDATE_MAX_ATTEMPTS` times; `attempt` performs one full read-patch-`PutItem` cycle
/// and returns `Ok(Some(user))` on a successful, version-conditioned write, or `Ok(None)`
/// when the write lost to a `ConditionalCheckFailedException` because a concurrent writer
/// already advanced the item's `version` (retry against the fresh value). Returns
/// `Error::Conflict` — not an unbounded loop — once the budget is exhausted without a
/// successful write.
async fn retry_on_version_conflict<F, Fut>(user_id: &str, mut attempt: F) -> Result<User>
where
    F: FnMut(u32) -> Fut,
    Fut: Future<Output = Result<Option<User>>>,
{
    for attempt_number in 1..=UPDATE_MAX_ATTEMPTS {
        if let Some(user) = attempt(attempt_number).await? {
            return Ok(user);
        }
    }

    Err(Error::Conflict {
        detail: format!(
            "update_user for {user_id} exhausted the retry budget \
             ({UPDATE_MAX_ATTEMPTS} attempts) racing concurrent version conflicts"
        ),
    })
}

/// Maximum number of `BatchWriteItem` submission attempts (the initial send plus retries)
/// allowed while draining a batch's `unprocessed_items` before the retry budget is exhausted
/// and the call errors instead of silently leaving items undeleted.
const BATCH_WRITE_MAX_ATTEMPTS: u32 = 8;

/// Maximum number of keys in one `BatchGetItem` request — the service's hard
/// limit.
const BATCH_GET_MAX_KEYS: usize = 100;

/// Maximum number of items in one `TransactGetItems` request — the service's
/// hard limit.
const TRANSACT_GET_MAX_ITEMS: usize = 100;

/// Maximum number of times a listing reads sessions again because, each time,
/// one had just been refreshed or the user's roster was being written. After
/// that it fails, so that it never leaves out a live session.
const LISTING_MAX_ATTEMPTS: u32 = 5;

/// Maximum number of `TransactGetItems` requests that the lookup of a refresh
/// token makes. One or two are enough unless DynamoDB refuses some. After that
/// the lookup fails, so that it never takes a live session for one that has
/// ended.
const LOOKUP_MAX_ATTEMPTS: u32 = 5;

/// Maximum number of items in one `BatchWriteItem` request — the service's
/// hard limit. Every delete fan-out chunks its key list by this constant.
const BATCH_WRITE_MAX_ITEMS: usize = 25;

/// Maximum number of read-delete-clear attempts a roster-driven revocation
/// makes when the condition of its clear shows that the roster changed
/// mid-flight (a concurrent transactional mutation landed). Bounded so a
/// relentlessly contested family errors instead of looping forever.
const REVOCATION_MAX_ATTEMPTS: u32 = 5;

/// Base delay, in milliseconds, for the capped exponential backoff between `BatchWriteItem`
/// retry attempts: attempt `n` (n >= 2) sleeps `BATCH_WRITE_BACKOFF_BASE_MS * 2^(n-2)` ms
/// before re-submitting whatever DynamoDB reported as `unprocessed_items`.
const BATCH_WRITE_BACKOFF_BASE_MS: u64 = 50;

/// Submit `requests` via `submit`, re-submitting only the items it reports back as still
/// unprocessed, with capped exponential backoff, until the batch drains (an empty vec comes
/// back) or `BATCH_WRITE_MAX_ATTEMPTS` is exhausted. Returns the number of items deleted (equal
/// to `requests.len()` on success — every submitted item was eventually processed) or
/// `Error::StoreError` if the retry budget is exhausted with items still unprocessed.
async fn drain_unprocessed<S, Fut>(requests: Vec<WriteRequest>, mut submit: S) -> Result<u64>
where
    S: FnMut(Vec<WriteRequest>) -> Fut,
    Fut: Future<Output = Result<Vec<WriteRequest>>>,
{
    if requests.is_empty() {
        return Ok(0);
    }

    let total = requests.len() as u64;
    let mut pending = requests;

    for attempt in 1..=BATCH_WRITE_MAX_ATTEMPTS {
        if attempt > 1 {
            let backoff_ms = BATCH_WRITE_BACKOFF_BASE_MS * (1u64 << (attempt - 2));
            tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
        }

        pending = submit(pending).await?;

        if pending.is_empty() {
            return Ok(total);
        }
    }

    Err(Error::StoreError {
        detail: format!(
            "BatchWriteItem retry budget ({BATCH_WRITE_MAX_ATTEMPTS} attempts) exhausted with \
             {} item(s) still unprocessed",
            pending.len()
        ),
    })
}

/// Maximum number of roster entries (family keys and/or live hashes) one
/// kind-filtered revocation removes per `UpdateItem`, keeping each update
/// expression and its placeholder maps well inside DynamoDB's expression
/// size limits however many families a user holds.
const ROSTER_REMOVAL_CHUNK: usize = 25;

/// Bound on `rotate_refresh_token`'s optimistic roster compare-and-swap:
/// each retry follows another committed session mutation for the same user,
/// so exhaustion needs that many interleaved writers in a row.
const ROSTER_CAS_ATTEMPTS: u32 = 5;

/// Most hashes that one pruning of a user's roster checks. The longest update
/// expression this can lead to has about 3,100 bytes, and DynamoDB allows 4,096.
const ROSTER_PRUNE_MAX: usize = 50;

/// How long ago a session or retirement record must have expired before a
/// pruning removes it. An instance whose clock is behind may still accept it
/// until then.
const ROSTER_PRUNE_MARGIN: SignedDuration = SignedDuration::from_hours(1);

/// How long one pruning may take before the sign-in or refresh goes on without
/// it. A pruning makes up to 6 requests and normally takes well under a second.
/// But while DynamoDB throttles the table, the retries of its deletes alone can
/// take 12 seconds, which is too much of `server.request_timeout`.
const ROSTER_PRUNE_TIMEOUT: Duration = Duration::from_secs(5);

/// DynamoDB cancellation-reason code for an update that it cannot apply, such
/// as one that makes an item larger than 400 KB.
const VALIDATION_ERROR_CODE: &str = "ValidationError";

/// Outcome of one `rotate_against_roster` attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RosterSwap {
    /// The transaction committed.
    Swapped,
    /// The live generation was moved or removed first (the port's `false`).
    /// Nothing was written.
    LostRace,
    /// The live generation is intact but the user's `sessions` roster set
    /// changed after it was read. Nothing was written; re-read and retry.
    RosterMoved,
    /// The transaction collided with another in-flight write on one of its
    /// items (`TransactionConflict`, e.g. a second family of the same user
    /// rotating at the same instant). Nothing was written; back off, re-read,
    /// and retry — the re-read then settles it as one of the outcomes above.
    Contended,
    /// The user's roster has no room for another hash. Nothing was written.
    RosterFull,
    /// The roster does not name the live generation, which a second read still
    /// finds. Nothing was written. Either a transaction was caught while it
    /// committed, or the roster is corrupt; read both again to tell.
    Unlisted,
}

/// The slice of a user's roster that one `SessionKind` selects: every family
/// entry of that kind and, for [`SessionKind::FirstParty`] only, each
/// pre-rotation live hash in `sessions` that no family claims (such rows
/// predate both rosters and kinds, so they are first-party by construction).
#[derive(Debug)]
struct KindSelection {
    families: HashMap<String, FamilyRoster>,
    legacy: Vec<String>,
}

impl KindSelection {
    fn of(roster: &UserRoster, session_kind: SessionKind) -> Self {
        let families: HashMap<String, FamilyRoster> = roster
            .families
            .iter()
            .filter(|(_, family)| family.session_kind == session_kind)
            .map(|(id, family)| (id.clone(), family.clone()))
            .collect();
        let legacy: Vec<String> = if session_kind == SessionKind::FirstParty {
            roster
                .sessions
                .iter()
                .filter(|hash| roster.live_family_of(hash).is_none())
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        Self { families, legacy }
    }

    fn is_empty(&self) -> bool {
        self.families.is_empty() && self.legacy.is_empty()
    }
}

/// Build the retirement record a winning rotation writes for `live`. The
/// successor inherits the family identity; the deadline is
/// `min(now + reuse_retention, family expires_at)` so no record outlives its
/// family. Legacy rows must never reach this helper — there is no prior
/// generation for them to be detected against.
fn retirement_record(
    live_hash: &str,
    live: &Session,
    replacement: &Session,
    reuse_retention_secs: u64,
    now: Timestamp,
) -> RetiredRefreshToken {
    assert!(
        live.refresh_token_hash.expose() == live_hash,
        "retirement record must name the presented hash"
    );
    assert!(
        is_valid_family_id(&live.family_id),
        "a legacy row must not produce a retirement record: {:?}",
        live.family_id
    );
    RetiredRefreshToken {
        refresh_token_hash: live_hash.to_string(),
        family_id: live.family_id.clone(),
        user_id: live.user_id.clone(),
        successor_hash: replacement.refresh_token_hash.expose().clone(),
        retired_at: now,
        expires_at: RetiredRefreshToken::retention_deadline(
            now,
            reuse_retention_secs,
            replacement.expires_at,
        ),
        session_kind: live.session_kind,
    }
}

pub struct DynamoRepository {
    client: aws_sdk_dynamodb::Client,
    table_name: String,
    /// How long [`DynamoRepository::count_active_sessions`] may serve a cached
    /// walk before re-scanning. Configured per deployment
    /// (`internal_api.stats_cache_ttl`); bounded below by
    /// [`MIN_STATS_CACHE_TTL`] so the cache can never be configured into a
    /// permanently stale answer.
    stats_cache_ttl: Duration,
    /// Cached `(fetched_at, active-session count)` pair behind
    /// `count_active_sessions`; `None` until the first walk.
    session_count_cache: Arc<TokioMutex<Option<(Instant, u64)>>>,
    /// How long a retirement record stays readable after its rotation:
    /// `retired_at + reuse_retention_secs`, capped per record at the family's
    /// absolute `expires_at` by [`RetiredRefreshToken::retention_deadline`].
    /// Resolved from `[token] refresh_reuse_retention` at bootstrap; injected
    /// here because the store, not the caller, stamps every record's deadline.
    reuse_retention_secs: u64,
    /// Which unusable user-counter buckets `count_by_status` has already
    /// warned about (see [`ClampWarnings`]).
    counter_clamp_warnings: Arc<ClampWarnings>,
    /// The counting epoch this process last read from the counter item, if
    /// any. Sign-ups need it and would otherwise read it every time. When a
    /// recount has started a new one since, the writer's condition on the
    /// counter fails and the writer reads it again (see [`CountEpoch`]).
    counter_epoch: Arc<std::sync::Mutex<Option<CountEpoch>>>,
    recount_tuning: RecountTuning,
}

/// Lower bound on the usable stats-cache TTL. A zero (or sub-millisecond) TTL
/// would make the cache useless while still reporting "cached" numbers;
/// validation refuses such a configuration rather than letting an operator
/// believe they asked for fresh counts.
pub const MIN_STATS_CACHE_TTL: Duration = Duration::from_millis(1);

impl DynamoRepository {
    pub fn new(
        client: aws_sdk_dynamodb::Client,
        table_name: String,
        reuse_retention_secs: u64,
    ) -> Self {
        assert!(
            reuse_retention_secs > 0,
            "reuse retention must be greater than zero"
        );
        Self {
            client,
            table_name,
            reuse_retention_secs,
            stats_cache_ttl: DEFAULT_STATS_CACHE_TTL,
            session_count_cache: Arc::new(TokioMutex::new(None)),
            counter_clamp_warnings: Arc::new(ClampWarnings::default()),
            counter_epoch: Arc::new(std::sync::Mutex::new(None)),
            recount_tuning: DEFAULT_RECOUNT_TUNING,
        }
    }

    /// Override the stats-cache TTL (from `internal_api.stats_cache_ttl`).
    ///
    /// The value is asserted to be within the usable range so a misconfigured
    /// TTL fails loudly at wiring time instead of silently serving stale or
    /// never-cached counts.
    pub fn with_stats_cache_ttl(mut self, ttl: Duration) -> Self {
        assert!(
            ttl >= MIN_STATS_CACHE_TTL,
            "stats_cache_ttl of {ttl:?} is below the usable minimum of {MIN_STATS_CACHE_TTL:?}"
        );
        assert!(
            ttl <= MAX_STATS_CACHE_TTL,
            "stats_cache_ttl of {ttl:?} exceeds the maximum of {MAX_STATS_CACHE_TTL:?}"
        );
        self.stats_cache_ttl = ttl;
        self
    }

    /// Map any AWS SDK error onto [`Error::StoreError`], extracting the
    /// service's own message where one exists — a bare `SdkError` Display is
    /// just "service error", which tells an operator nothing about which
    /// request failed or why.
    fn store_err(e: impl std::fmt::Debug + std::fmt::Display) -> Error {
        let detail = format!("{e:#?}");
        Error::StoreError { detail }
    }

    fn session_pk(token_hash: &str) -> AttributeValue {
        AttributeValue::S(format!("SESSION#{token_hash}"))
    }

    fn retired_pk(token_hash: &str) -> AttributeValue {
        AttributeValue::S(format!("RETIRED#{token_hash}"))
    }

    fn user_sk() -> AttributeValue {
        AttributeValue::S("USER".to_string())
    }

    fn session_sk() -> AttributeValue {
        AttributeValue::S("SESSION".to_string())
    }

    /// Strongly consistent fetch of one live-session item. Both answers this
    /// read feeds are security decisions — `/revoke`'s liveness check and
    /// rotation's identity capture — and an eventually consistent read would
    /// let a revoked token mint an access token for the width of the
    /// replication window (`g3-dynamo-session-read-eventual-consistency`).
    async fn get_session_item(&self, token_hash: &str) -> Result<Option<Session>> {
        let result = self
            .client
            .get_item()
            .table_name(&self.table_name)
            .key("pk", Self::session_pk(token_hash))
            .key("sk", Self::session_sk())
            .consistent_read(true)
            .send()
            .await
            .map_err(Self::store_err)?;

        match result.item {
            Some(item) => Ok(Some(item_to_session(&item)?)),
            None => Ok(None),
        }
    }

    /// Strongly consistent read of the user item's authoritative roster. This
    /// is what revocation enumerates instead of GSI1
    /// (`g3-dynamo-revoke-all-gsi-incompleteness`): an index can omit a
    /// session written moments earlier and strand a live credential with
    /// nothing left to find it; the roster cannot disagree with the items
    /// because every session write maintains it transactionally.
    async fn get_user_roster(&self, user_id: &str) -> Result<UserRoster> {
        Ok(self.get_user_roster_as_stored(user_id).await?.0)
    }

    /// [`Self::get_user_roster`], plus the `families` attribute exactly as it
    /// is stored (`None` if the item has none). A condition that the roster's
    /// families are unchanged compares this value: rebuilding it from the
    /// parsed roster would add the `session_kind` that a family stored before
    /// that attribute existed does not have, and the comparison would never
    /// succeed.
    async fn get_user_roster_as_stored(
        &self,
        user_id: &str,
    ) -> Result<(UserRoster, Option<AttributeValue>)> {
        let result = self
            .client
            .get_item()
            .table_name(&self.table_name)
            .key("pk", AttributeValue::S(format!("USER#{user_id}")))
            .key("sk", Self::user_sk())
            .consistent_read(true)
            .send()
            .await
            .map_err(Self::store_err)?;

        match result.item {
            Some(mut item) => {
                let roster = UserRoster::from_item(&item)?;
                Ok((roster, item.remove("families")))
            }
            None => Ok((UserRoster::default(), None)),
        }
    }

    /// Read the items under `keys` as of one moment. `None` means that DynamoDB
    /// refused just then, because one of them was being written or because the
    /// table is throttled.
    async fn read_as_of_one_moment(
        &self,
        keys: Vec<(AttributeValue, AttributeValue)>,
    ) -> Result<Option<Vec<Option<HashMap<String, AttributeValue>>>>> {
        let expected = keys.len();
        let mut request = self.client.transact_get_items();
        for (pk, sk) in keys {
            let get = Get::builder()
                .table_name(&self.table_name)
                .key("pk", pk)
                .key("sk", sk)
                .build()
                .map_err(Self::store_err)?;
            request = request.transact_items(TransactGetItem::builder().get(get).build());
        }
        let items = match request.send().await {
            Ok(output) => output.responses.unwrap_or_default(),
            Err(err) if Self::read_refused_for_now(&err) => return Ok(None),
            Err(err) => return Err(Self::store_err(err)),
        };
        if items.len() != expected {
            return Err(Error::StoreError {
                detail: "TransactGetItems must answer for every item it was asked for".to_string(),
            });
        }
        Ok(Some(
            items.into_iter().map(|response| response.item).collect(),
        ))
    }

    /// [`Self::read_as_of_one_moment`], with the user's roster.
    async fn read_with_roster(
        &self,
        user_id: &str,
        mut keys: Vec<(AttributeValue, AttributeValue)>,
    ) -> Result<Option<(UserRoster, Vec<Option<HashMap<String, AttributeValue>>>)>> {
        keys.push((
            AttributeValue::S(format!("USER#{user_id}")),
            Self::user_sk(),
        ));
        let Some(mut items) = self.read_as_of_one_moment(keys).await? else {
            return Ok(None);
        };
        let roster = match items.pop().flatten() {
            Some(item) => UserRoster::from_item(&item)?,
            None => UserRoster::default(),
        };
        Ok(Some((roster, items)))
    }

    /// Read again the sessions that a listing did not find although the roster
    /// named them, given as `(live hash, family_id)`, and return those that
    /// are live after all.
    ///
    /// Most have expired: DynamoDB removes the session, and the roster goes on
    /// naming it. But a refresh may have replaced one while the listing read
    /// it. `TransactGetItems` reads the roster and the sessions as of one
    /// moment, so a session that is missing while the roster still names it
    /// has ended. Repeating the plain reads would not show that, because while
    /// a refresh commits, they can return only some of its writes.
    async fn read_missing_sessions(
        &self,
        user_id: &str,
        mut missing: Vec<(String, String)>,
    ) -> Result<Vec<Session>> {
        assert!(
            missing.len() < TRANSACT_GET_MAX_ITEMS,
            "read_missing_sessions: the roster takes one place in the request"
        );
        let mut sessions = Vec::new();
        for attempt in 1..=LISTING_MAX_ATTEMPTS {
            let keys = missing
                .iter()
                .map(|(live, _)| (Self::session_pk(live), Self::session_sk()))
                .collect();
            let Some((roster, items)) = self.read_with_roster(user_id, keys).await? else {
                Self::oauth21_backoff(attempt + 1).await;
                continue;
            };
            let mut moved = Vec::new();
            for ((live, family_id), item) in missing.into_iter().zip(items) {
                if let Some(item) = item {
                    sessions.push(item_to_session(&item)?);
                } else if let Some(family) = roster.families.get(&family_id) {
                    if !family.live.is_empty() && family.live != live {
                        moved.push((family.live.clone(), family_id));
                    }
                }
            }
            if moved.is_empty() {
                return Ok(sessions);
            }
            missing = moved;
        }
        Err(Error::StoreError {
            detail: "list_live_sessions: the user's sessions kept changing; retry".to_string(),
        })
    }

    /// Build the roster-maintenance `Update` statement targeting
    /// `USER#<user_id> / USER`. Every session-writing transaction routes its
    /// roster arm through here so the item key, the mutual-consistency
    /// condition, and the expression wiring cannot drift between call sites.
    fn roster_update(
        &self,
        user_id: &str,
        condition: &str,
        expression: &str,
        names: &[(&str, &str)],
        values: HashMap<String, AttributeValue>,
    ) -> Result<TransactWriteItem> {
        let mut update = Update::builder()
            .table_name(&self.table_name)
            .key("pk", AttributeValue::S(format!("USER#{user_id}")))
            .key("sk", Self::user_sk())
            .update_expression(expression)
            .condition_expression(condition);
        for (placeholder, attribute) in names {
            update = update.expression_attribute_names(*placeholder, *attribute);
        }
        let update = update
            .set_expression_attribute_values(Some(values))
            .build()
            .map_err(Self::store_err)?;

        Ok(TransactWriteItem::builder().update(update).build())
    }

    /// Append the stored-scopes equality term to `prefix`. The statement must
    /// bind `#scopes` to `scopes` and `:scopes` to `scopes_attribute(scopes)`.
    /// An item written before `scopes` existed holds the empty grant, so an
    /// absent attribute is admitted only when `scopes` is empty.
    fn scopes_condition(prefix: &str, scopes: &[String]) -> String {
        if scopes.is_empty() {
            format!("{prefix} AND (#scopes = :scopes OR attribute_not_exists(#scopes))")
        } else {
            format!("{prefix} AND #scopes = :scopes")
        }
    }

    /// One attempt at the rotation transaction, built against `roster` — a
    /// strongly consistent read of the user's roster taken by the caller.
    /// See [`RosterSwap`] for the outcomes; nothing is written unless it
    /// returns [`RosterSwap::Swapped`].
    async fn rotate_against_roster(
        &self,
        live_hash: &str,
        live: &Session,
        replacement: &Session,
        retired_record: Option<&RetiredRefreshToken>,
        roster: &UserRoster,
    ) -> Result<RosterSwap> {
        let legacy_row = live.family_id.is_empty();

        // The CAS also requires the live row's stored `scopes` to still equal
        // the replacement's (SR2 scope preservation): a concurrent
        // `update_session_scopes` that narrowed the family after the caller
        // read it cancels this rotation instead of being overwritten by the
        // pre-narrowing grant. A row written before `scopes` existed holds the
        // empty grant, so an absent attribute matches only an empty list.
        let live_delete = Delete::builder()
            .table_name(&self.table_name)
            .key("pk", Self::session_pk(live_hash))
            .key("sk", Self::session_sk())
            .condition_expression(Self::scopes_condition(
                "attribute_exists(pk)",
                &replacement.scopes,
            ))
            .expression_attribute_names("#scopes", "scopes")
            .expression_attribute_values(":scopes", scopes_attribute(&replacement.scopes))
            .build()
            .map_err(Self::store_err)?;

        let replacement_put = Put::builder()
            .table_name(&self.table_name)
            .set_item(Some(session_to_item(replacement)))
            .condition_expression("attribute_not_exists(pk)")
            .build()
            .map_err(Self::store_err)?;

        // Roster: the presented hash leaves `sessions`, the replacement joins
        // it, and — for a well-formed family — the presented hash becomes a
        // remembered member while `live` moves to the replacement.
        //
        // `sessions` may only be touched by ONE clause per expression (a
        // DELETE and an ADD on the same path are rejected as overlapping), so
        // the new set is computed here from the caller's strongly consistent
        // roster read and installed with a single SET. The transaction's
        // lock does not cover that earlier read: another session of the same
        // user stored, rotated, or revoked in between would be silently
        // undone by the SET. The roster arm is therefore conditioned on
        // `sessions` still equalling the set that was read, and a failure of
        // that condition alone reports `RosterMoved` with nothing written.
        // For a legacy row, whose hash predates rosters and may be absent
        // from the set, filtering is simply a no-op.
        if !legacy_row && !roster.sessions.contains(&live_hash.to_string()) {
            // A concurrent rotation or revocation committed between the
            // session read above and this roster read: every such mutation
            // removes the item and its roster hash in one transaction, so a
            // fresh read now finds the item gone and this caller lost the
            // CAS with nothing written. An item that is still present while
            // the roster omits it is either a transaction caught half-visible
            // or corruption; the caller tells them apart.
            if self.get_session_item(live_hash).await?.is_none() {
                return Ok(RosterSwap::LostRace);
            }
            return Ok(RosterSwap::Unlisted);
        }
        let mut new_sessions: Vec<String> = roster
            .sessions
            .iter()
            .filter(|hash| *hash != live_hash)
            .cloned()
            .collect();
        assert!(
            !new_sessions.contains(replacement.refresh_token_hash.expose()),
            "rotate_refresh_token: replacement hash already present in the roster"
        );
        new_sessions.push(replacement.refresh_token_hash.expose().clone());

        // The `#f` placeholder binds the family id — the key inside the
        // `families` map this rotation's entry is filed under.
        let names: Vec<(&str, &str)> =
            vec![("#f", replacement.family_id.as_str()), ("#s", "sessions")];
        let mut values = HashMap::new();
        values.insert(
            ":sess".to_string(),
            AttributeValue::Ss(new_sessions.clone()),
        );
        // DynamoDB stores no empty set: an empty read means the attribute
        // was absent.
        let roster_condition = if roster.sessions.is_empty() {
            "attribute_exists(pk) AND attribute_not_exists(#s)"
        } else {
            values.insert(
                ":read_sess".to_string(),
                AttributeValue::Ss(roster.sessions.clone()),
            );
            "attribute_exists(pk) AND #s = :read_sess"
        };
        let expression: String = if legacy_row {
            values.insert(
                ":fresh".to_string(),
                FamilyRoster::new(
                    replacement.refresh_token_hash.expose().clone(),
                    vec![replacement.refresh_token_hash.expose().clone()],
                    replacement.session_kind,
                )
                .to_attribute(),
            );
            "SET #s = :sess, families.#f = :fresh".to_string()
        } else {
            // The family's member set remembers every generation the family
            // has held — the presented one now joins it as a retirement
            // record, and the replacement joins as the live pointer's
            // namesake. One ADD carries both.
            let mut joined_members = vec![live_hash.to_string()];
            joined_members.push(replacement.refresh_token_hash.expose().clone());
            values.insert(":joined".to_string(), AttributeValue::Ss(joined_members));
            values.insert(
                ":newhash".to_string(),
                AttributeValue::S(replacement.refresh_token_hash.expose().clone()),
            );
            // The family's kind is preserved when the entry already carries
            // it, and materialized from the live row for a family whose
            // entry predates the attribute (always first-party).
            values.insert(
                ":kind".to_string(),
                AttributeValue::S(live.session_kind.as_str().to_string()),
            );
            "SET #s = :sess, families.#f.live = :newhash, \
             families.#f.session_kind = if_not_exists(families.#f.session_kind, :kind) \
             ADD families.#f.members :joined"
                .to_string()
        };

        let mut items = vec![
            TransactWriteItem::builder().delete(live_delete).build(),
            TransactWriteItem::builder().put(replacement_put).build(),
        ];
        if let Some(record) = retired_record {
            let retired_put = Put::builder()
                .table_name(&self.table_name)
                .set_item(Some(retired_to_item(record)))
                .condition_expression("attribute_not_exists(pk)")
                .build()
                .map_err(Self::store_err)?;
            items.push(TransactWriteItem::builder().put(retired_put).build());
        }
        let roster_statement = items.len();
        items.push(self.roster_update(
            &replacement.user_id,
            roster_condition,
            &expression,
            &names,
            values,
        )?);

        // The live-generation condition (statement 0) cancelling maps to a
        // CAS loss, and takes precedence; the roster condition cancelling on
        // its own means the roster moved under this attempt. A failed
        // condition anywhere else is a caller bug or corruption and remains
        // a store error.
        match self
            .client
            .transact_write_items()
            .set_transact_items(Some(items))
            .send()
            .await
        {
            Ok(_) => {}
            Err(err) => {
                if Self::lost_race_reason(&err, 0) {
                    return Ok(RosterSwap::LostRace);
                }
                if Self::lost_race_reason(&err, roster_statement) {
                    return Ok(RosterSwap::RosterMoved);
                }
                if Self::transaction_contended(&err) {
                    return Ok(RosterSwap::Contended);
                }
                if Self::roster_full(&err, roster_statement) {
                    return Ok(RosterSwap::RosterFull);
                }
                return Err(Self::store_err(err));
            }
        }

        Ok(RosterSwap::Swapped)
    }

    /// Delete one `AUTH_TX` / `AUTH_CODE` row a sweep scan named, only if
    /// its reap deadline (`expires_at` / `retain_until`) is still before
    /// `now`. Returns whether the row was deleted; a row that is gone or
    /// whose deadline moved is `false`, not an error.
    async fn delete_oauth_row_if_expired(
        &self,
        key: &HashMap<String, AttributeValue>,
        now: Timestamp,
    ) -> Result<bool> {
        let (Some(pk), Some(sk)) = (key.get("pk"), key.get("sk")) else {
            return Ok(false);
        };
        let deadline = if *sk == Self::auth_code_key() {
            "retain_until"
        } else {
            "expires_at"
        };
        let outcome = self
            .client
            .delete_item()
            .table_name(&self.table_name)
            .key("pk", pk.clone())
            .key("sk", sk.clone())
            .condition_expression("#deadline < :now")
            .expression_attribute_names("#deadline", deadline)
            .expression_attribute_values(":now", epoch_precise_attribute(now))
            .send()
            .await;
        match outcome {
            Ok(_) => Ok(true),
            Err(err) => match err.as_service_error() {
                Some(
                    aws_sdk_dynamodb::operation::delete_item::DeleteItemError::ConditionalCheckFailedException(_)
                    | aws_sdk_dynamodb::operation::delete_item::DeleteItemError::TransactionConflictException(_),
                ) => Ok(false),
                _ => Err(Self::store_err(err)),
            },
        }
    }

    /// Whether a failed `TransactWriteItems` call was refused for colliding
    /// with another in-flight transaction or write rather than for any
    /// statement's own condition: a `TransactionConflict` cancellation
    /// reason on any statement, or the whole call refused as conflicting /
    /// in progress. Nothing was written.
    fn transaction_contended(
        err: &aws_sdk_dynamodb::error::SdkError<TransactWriteItemsError>,
    ) -> bool {
        match err.as_service_error() {
            Some(TransactWriteItemsError::TransactionCanceledException(tce)) => tce
                .cancellation_reasons()
                .iter()
                .any(|reason| reason.code() == Some(TRANSACTION_CONFLICT_CODE)),
            Some(TransactWriteItemsError::TransactionInProgressException(_)) => true,
            _ => false,
        }
    }

    /// Whether a `TransactGetItems` call was refused only for the moment:
    /// because one of its items was being written, or because of throttling.
    fn read_refused_for_now(
        err: &aws_sdk_dynamodb::error::SdkError<TransactGetItemsError>,
    ) -> bool {
        match err.as_service_error() {
            Some(TransactGetItemsError::TransactionCanceledException(tce)) => tce
                .cancellation_reasons()
                .iter()
                .filter_map(|reason| reason.code())
                .any(|code| code == TRANSACTION_CONFLICT_CODE || THROTTLED_CODES.contains(&code)),
            _ => false,
        }
    }

    /// Whether a cancelled `TransactWriteItems` call failed specifically on
    /// statement `statement_index`'s condition — and only such a failure is a
    /// compare-and-swap loss. A cancellation whose reasons are absent or name
    /// any other statement (a colliding replacement, a vanished user item) is
    /// a caller bug or corruption, not a lost race.
    fn lost_race_reason(
        err: &aws_sdk_dynamodb::error::SdkError<TransactWriteItemsError>,
        statement_index: usize,
    ) -> bool {
        match err.as_service_error() {
            Some(TransactWriteItemsError::TransactionCanceledException(tce)) => tce
                .cancellation_reasons()
                .get(statement_index)
                .is_some_and(|reason| reason.code() == Some(CONDITIONAL_CHECK_FAILED_CODE)),
            _ => false,
        }
    }

    /// Whether a `TransactWriteItems` call was refused because its roster
    /// update, the statement `roster_statement`, would make the user item
    /// larger than DynamoDB allows.
    fn roster_full(
        err: &aws_sdk_dynamodb::error::SdkError<TransactWriteItemsError>,
        roster_statement: usize,
    ) -> bool {
        match err.as_service_error() {
            Some(TransactWriteItemsError::TransactionCanceledException(tce)) => tce
                .cancellation_reasons()
                .get(roster_statement)
                .is_some_and(|reason| {
                    reason.code() == Some(VALIDATION_ERROR_CODE)
                        && reason
                            .message()
                            .is_some_and(|message| message.contains("Item size"))
                }),
            _ => false,
        }
    }

    /// Prune the user's roster in about one in 8 sign-ins and refreshes, so
    /// that the others cost no more than before. Each of them adds one hash,
    /// and a pruning can remove [`ROSTER_PRUNE_MAX`]. The hash of a new token
    /// is random, so its last digit decides.
    async fn prune_roster_in_turn(&self, new: &Session) {
        if new.refresh_token_hash.expose().ends_with(['0', '1']) {
            self.prune_roster(&new.user_id).await;
        }
    }

    /// Remove what has ended from the user's roster ([`Self::try_prune_roster`]).
    /// A failure is only logged: the sign-in or refresh can do without it. So
    /// is a pruning that takes longer than [`ROSTER_PRUNE_TIMEOUT`], which is
    /// abandoned. It can be abandoned after any of its requests, because the
    /// roster then still names everything that is in the table.
    async fn prune_roster(&self, user_id: &str) {
        match tokio::time::timeout(ROSTER_PRUNE_TIMEOUT, self.try_prune_roster(user_id)).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => warn!(%error, "pruning a user's session roster failed"),
            Err(_) => warn!("pruning a user's session roster took too long and was abandoned"),
        }
    }

    /// Check up to [`ROSTER_PRUNE_MAX`] hashes in the user's roster and remove
    /// those whose session or retirement record is gone or has expired. The
    /// roster holds no expiry times, so the items themselves are read. That
    /// works for every entry, whichever version wrote it.
    ///
    /// The items are read together with the roster, as of one moment. While a
    /// sign-in or refresh commits, plain reads can return the new roster and
    /// not yet the new item, and a live session would seem to have ended. The
    /// update then requires that no refresh or revocation has changed the same
    /// families since. If one has, this pruning removes nothing.
    async fn try_prune_roster(&self, user_id: &str) -> Result<()> {
        let roster = self.get_user_roster(user_id).await?;
        let live: HashSet<&str> = roster.sessions.iter().map(String::as_str).collect();
        // Every hash with the family that holds it. A pre-rotation session has
        // none. The order of a `HashMap` is random, so each pruning checks others.
        let mut held: HashMap<&str, Option<&str>> = live.iter().map(|hash| (*hash, None)).collect();
        for (family_id, family) in &roster.families {
            for hash in &family.members {
                held.insert(hash, Some(family_id));
            }
        }
        let checked: Vec<(&str, Option<&str>)> = held.into_iter().take(ROSTER_PRUNE_MAX).collect();
        if checked.is_empty() {
            return Ok(());
        }
        let keys: Vec<(AttributeValue, AttributeValue)> = checked
            .iter()
            .map(|(hash, _)| {
                if live.contains(hash) {
                    (Self::session_pk(hash), Self::session_sk())
                } else {
                    let sk = AttributeValue::S(RETIRED_SK.to_string());
                    (Self::retired_pk(hash), sk)
                }
            })
            .collect();
        let Some((current, items)) = self.read_with_roster(user_id, keys.clone()).await? else {
            return Ok(());
        };

        let cutoff = saturating_add(Timestamp::now(), -ROSTER_PRUNE_MARGIN);
        let mut expired: Vec<WriteRequest> = Vec::new();
        let mut ended: HashMap<Option<&str>, Vec<String>> = HashMap::new();
        for (((hash, family_id), (pk, sk)), item) in checked.into_iter().zip(keys).zip(items) {
            if let Some(item) = item {
                if item_expires_at(&item)? > cutoff {
                    continue;
                }
                let delete = DeleteRequest::builder()
                    .key("pk", pk)
                    .key("sk", sk)
                    .build()
                    .map_err(Self::store_err)?;
                expired.push(WriteRequest::builder().delete_request(delete).build());
            }
            ended.entry(family_id).or_default().push(hash.to_string());
        }
        // The roster goes on naming every item that is still in the table:
        // revocations find them only there.
        for chunk in expired.chunks(BATCH_WRITE_MAX_ITEMS) {
            self.batch_write_with_retry(chunk.to_vec()).await?;
        }

        let mut update = self
            .client
            .update_item()
            .table_name(&self.table_name)
            .key("pk", AttributeValue::S(format!("USER#{user_id}")))
            .key("sk", Self::user_sk());
        let mut condition = "attribute_exists(pk)".to_string();
        let mut ended_sessions: Vec<String> = Vec::new();
        let mut sets: Vec<String> = Vec::new();
        let mut removes: Vec<String> = Vec::new();
        for (index, (family_id, hashes)) in ended.into_iter().enumerate() {
            let Some(family_id) = family_id else {
                ended_sessions.extend(hashes);
                continue;
            };
            // If the session has been refreshed or revoked since the first
            // read, the items that were read are not the ones that matter now.
            let Some(family) = current
                .families
                .get(family_id)
                .filter(|family| family.live == roster.families[family_id].live)
            else {
                continue;
            };
            let path = format!("families.#f{index}");
            condition.push_str(&format!(" AND {path}.live = :live{index}"));
            update = update
                .expression_attribute_names(format!("#f{index}"), family_id)
                .expression_attribute_values(
                    format!(":live{index}"),
                    AttributeValue::S(family.live.clone()),
                );
            let kept: Vec<String> = family
                .members
                .iter()
                .filter(|hash| !hashes.contains(hash))
                .cloned()
                .collect();
            let live_ended = hashes.contains(&family.live);
            if live_ended {
                ended_sessions.push(family.live.clone());
            }
            if kept.is_empty() {
                removes.push(path);
                continue;
            }
            // Like `revoke_session`, keep the family for the records it has left.
            if live_ended {
                sets.push(format!("{path}.live = :none"));
                update =
                    update.expression_attribute_values(":none", AttributeValue::S(String::new()));
            }
            sets.push(format!("{path}.members = :kept{index}"));
            update = update
                .expression_attribute_values(format!(":kept{index}"), AttributeValue::Ss(kept));
        }
        let mut clauses: Vec<String> = Vec::new();
        if !sets.is_empty() {
            clauses.push(format!("SET {}", sets.join(", ")));
        }
        if !removes.is_empty() {
            clauses.push(format!("REMOVE {}", removes.join(", ")));
        }
        if !ended_sessions.is_empty() {
            clauses.push("DELETE #s :ended".to_string());
            update = update
                .expression_attribute_names("#s", "sessions")
                .expression_attribute_values(":ended", AttributeValue::Ss(ended_sessions));
        }
        if clauses.is_empty() {
            return Ok(());
        }
        let update = update
            .update_expression(clauses.join(" "))
            .condition_expression(condition);
        Self::clear_roster(update).await?;
        Ok(())
    }

    /// One-off migration step: scans every `PROFILE` item in the table and writes the
    /// uniqueness-guard item (`EXT#<provider>#<external_id>` / `UNIQUE`) for any user that
    /// does not already have one, so the `(provider, external_id)` invariant that
    /// transactional `create_user` enforces going forward also holds for rows written
    /// before the guard existed.
    ///
    /// **Ordering constraint:** this must run to completion — with no user left
    /// unguarded — before a deployment starts using [`DynamoRepository::get_user_by_external_id`],
    /// which resolves purely through the guard item (GSI1 no longer carries a User entry); a
    /// guard-less pre-existing user would otherwise become invisible to that lookup.
    ///
    /// Idempotent and safe to re-run after a partial failure: each guard write is
    /// conditioned on `attribute_not_exists(pk)`, so a user that already has a guard
    /// (backfilled by an earlier run, or created after the guard existed) is left
    /// untouched and not counted. Returns the number of guard items actually written.
    pub async fn backfill_uniqueness_guards(&self) -> Result<u64> {
        let mut written: u64 = 0;
        let mut exclusive_start_key: Option<HashMap<String, AttributeValue>> = None;

        loop {
            let mut scan = self
                .client
                .scan()
                .table_name(&self.table_name)
                .filter_expression("sk = :sk")
                .expression_attribute_values(":sk", AttributeValue::S("PROFILE".to_string()));

            if let Some(ref start_key) = exclusive_start_key {
                scan = scan.set_exclusive_start_key(Some(start_key.clone()));
            }

            let result = scan.send().await.map_err(Self::store_err)?;
            let items = result.items.unwrap_or_default();

            for item in &items {
                let user = item_to_user(item)?;
                let guard_item = guard_to_item(&user.provider, &user.external_id, &user.id);

                let outcome = self
                    .client
                    .put_item()
                    .table_name(&self.table_name)
                    .set_item(Some(guard_item))
                    .condition_expression("attribute_not_exists(pk)")
                    .send()
                    .await;

                match outcome {
                    Ok(_) => written += 1,
                    Err(err) => {
                        let already_guarded = matches!(
                            err.as_service_error(),
                            Some(
                                aws_sdk_dynamodb::operation::put_item::PutItemError::ConditionalCheckFailedException(_)
                            )
                        );
                        if !already_guarded {
                            return Err(Self::store_err(err));
                        }
                    }
                }
            }

            match result.last_evaluated_key {
                Some(key) => exclusive_start_key = Some(key),
                None => break,
            }
        }

        Ok(written)
    }

    /// One-off migration step: creates the authoritative session-roster item
    /// (`pk = USER#<id>`, `sk = USER`, empty `families`) for every user whose
    /// profile predates rosters, so the nested roster writes in
    /// `store_refresh_token` and the rotation path are valid for them. New
    /// users get the item from `create_user`.
    ///
    /// Idempotent and safe to re-run after a partial failure: each write is
    /// conditioned on `attribute_not_exists(pk)`, so a user that already has a
    /// roster item (backfilled by an earlier run, or created after rosters
    /// existed) is left untouched and not counted. Returns the number of
    /// roster items actually written.
    pub async fn backfill_session_rosters(&self) -> Result<u64> {
        let mut written: u64 = 0;
        let mut exclusive_start_key: Option<HashMap<String, AttributeValue>> = None;

        loop {
            let mut scan = self
                .client
                .scan()
                .table_name(&self.table_name)
                .filter_expression("sk = :profile")
                .expression_attribute_values(":profile", AttributeValue::S("PROFILE".to_string()));

            if let Some(ref start_key) = exclusive_start_key {
                scan = scan.set_exclusive_start_key(Some(start_key.clone()));
            }

            let result = scan.send().await.map_err(Self::store_err)?;

            for item in result.items.unwrap_or_default() {
                let Some(pk) = item.get("pk") else {
                    return Err(Error::StoreError {
                        detail: "profile item is missing its pk while backfilling rosters"
                            .to_string(),
                    });
                };
                assert!(
                    pk.as_s().is_ok_and(|value| value.starts_with("USER#")),
                    "backfill_session_rosters: profile scan returned a non-user pk"
                );

                let outcome = self
                    .client
                    .put_item()
                    .table_name(&self.table_name)
                    .set_item(Some(HashMap::from([
                        ("pk".to_string(), pk.clone()),
                        ("sk".to_string(), DynamoRepository::user_sk()),
                        ("families".to_string(), AttributeValue::M(HashMap::new())),
                    ])))
                    .condition_expression("attribute_not_exists(pk)")
                    .send()
                    .await;

                match outcome {
                    Ok(_) => written += 1,
                    Err(err) => {
                        // A conditional-check failure here means a concurrent
                        // writer (another backfill run, or create_user)
                        // already created this roster item — success from
                        // this step's point of view.
                        let already_exists = matches!(
                            err.as_service_error(),
                            Some(
                                aws_sdk_dynamodb::operation::put_item::PutItemError::ConditionalCheckFailedException(_)
                            )
                        );
                        if !already_exists {
                            return Err(Self::store_err(err));
                        }
                    }
                }
            }

            match result.last_evaluated_key {
                Some(key) => exclusive_start_key = Some(key),
                None => break,
            }
        }

        Ok(written)
    }

    /// Submit up to 25 `WriteRequest`s via `BatchWriteItem` on this repository's table,
    /// draining any `unprocessed_items` DynamoDB reports back (see [`drain_unprocessed`]).
    /// Returns the number of items actually deleted.
    async fn batch_write_with_retry(&self, requests: Vec<WriteRequest>) -> Result<u64> {
        let table_name = self.table_name.clone();
        drain_unprocessed(requests, |batch| {
            let table_name = table_name.clone();
            async move {
                let result = self
                    .client
                    .batch_write_item()
                    .request_items(&table_name, batch)
                    .send()
                    .await
                    .map_err(Self::store_err)?;

                Ok(result
                    .unprocessed_items
                    .and_then(|mut m| m.remove(&table_name))
                    .unwrap_or_default())
            }
        })
        .await
    }

    /// Send the update with which a revocation drops what it has deleted from
    /// the roster, or a pruning what has ended. Its condition is that the
    /// roster still names the same live sessions (and, for
    /// `revoke_all_user_sessions`, the same families), and `false` means that
    /// it does not: a session was refreshed or stored since the roster was read.
    /// DynamoDB also refuses the update while a transaction writes to the
    /// roster, for example a refused sign-in that removes its own session.
    ///
    /// The check and the write have to be one step. A session that comes in
    /// between them would be dropped from the roster while it is live, and no
    /// listing or revocation would find it again. A plain read can also still
    /// return the old roster while a refresh commits that has already replaced
    /// the session.
    async fn clear_roster(
        update: aws_sdk_dynamodb::operation::update_item::builders::UpdateItemFluentBuilder,
    ) -> Result<bool> {
        match update.send().await {
            Ok(_) => Ok(true),
            Err(err) => match err.as_service_error() {
                Some(
                    UpdateItemError::ConditionalCheckFailedException(_)
                    | UpdateItemError::TransactionConflictException(_),
                ) => Ok(false),
                _ => Err(Self::store_err(err)),
            },
        }
    }

    /// Delete the item under `pk` and `sk`, whatever it holds, and say whether
    /// there was one.
    ///
    /// DynamoDB refuses a `DeleteItem` while a transaction writes the same
    /// item (`TransactionConflictException`), for example the refresh of the
    /// session that a revocation is deleting. The SDK does not retry that, and
    /// nothing was written, so the delete is sent again after a backoff: the
    /// transaction has then committed or been cancelled, and the answer says
    /// which. A delete that DynamoDB throttled is sent again in the same way,
    /// after the SDK's own retries, as `BatchWriteItem`'s unprocessed items
    /// are. After [`BATCH_WRITE_MAX_ATTEMPTS`] refusals it is an error.
    ///
    /// If the SDK repeats a delete whose answer was lost, the second answer
    /// names no item, and this returns `false` for an item that it deleted.
    async fn delete_item_if_there(&self, pk: AttributeValue, sk: AttributeValue) -> Result<bool> {
        use aws_sdk_dynamodb::operation::delete_item::DeleteItemError;

        for attempt in 1..=BATCH_WRITE_MAX_ATTEMPTS {
            if attempt > 1 {
                let backoff_ms = BATCH_WRITE_BACKOFF_BASE_MS * (1u64 << (attempt - 2));
                tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
            }
            let outcome = self
                .client
                .delete_item()
                .table_name(&self.table_name)
                .key("pk", pk.clone())
                .key("sk", sk.clone())
                .return_values(aws_sdk_dynamodb::types::ReturnValue::AllOld)
                .send()
                .await;
            match outcome {
                Ok(output) => return Ok(output.attributes.is_some_and(|item| !item.is_empty())),
                Err(err) => match err.as_service_error() {
                    Some(
                        DeleteItemError::TransactionConflictException(_)
                        | DeleteItemError::ProvisionedThroughputExceededException(_)
                        | DeleteItemError::RequestLimitExceeded(_)
                        | DeleteItemError::ThrottlingException(_),
                    ) => {}
                    _ => return Err(Self::store_err(err)),
                },
            }
        }
        Err(Error::StoreError {
            detail: format!(
                "DeleteItem still refused after {BATCH_WRITE_MAX_ATTEMPTS} attempts \
                 (a transaction on the item, or throttling)"
            ),
        })
    }

    /// The body of [`SessionRepository::revoke_family`]: the converging
    /// read-delete-clear protocol described there, plus the count of the
    /// items it deleted.
    async fn revoke_family_for_user(&self, family_id: &str, user_id: &str) -> Result<u64> {
        use futures::StreamExt as _;

        // Items deleted across attempts. An item is deleted only once, so a
        // retry that names it again does not count it again.
        let mut removed: u64 = 0;

        for _attempt in 1..=REVOCATION_MAX_ATTEMPTS {
            let roster = self.get_user_roster(user_id).await?;
            let Some(family) = roster.families.get(family_id) else {
                // Nothing left under this family for this user: earlier
                // attempts (or another writer) already cleared it.
                return Ok(removed);
            };
            assert!(
                family.live.is_empty() || roster.sessions.contains(&family.live),
                "roster corruption: family {family_id}'s live pointer must name a live session"
            );

            // The deletion set is exactly what the roster names: the live
            // generation's session item, and a retirement record for every
            // remembered member that is not the live one.
            let mut entries: Vec<(AttributeValue, AttributeValue)> = Vec::new();
            if !family.live.is_empty() {
                entries.push((Self::session_pk(&family.live), Self::session_sk()));
            }
            for hash in &family.members {
                if *hash != family.live {
                    entries.push((
                        Self::retired_pk(hash),
                        AttributeValue::S(RETIRED_SK.to_string()),
                    ));
                }
            }

            // A member can name nothing: the generation that was signed out
            // (`revoke_session` keeps it among the members), or a record that
            // has expired. So each item is deleted on its own and counted only
            // if DynamoDB returns the item it deleted. That uses the same write
            // capacity as a batch and no reads; at most a batch's worth run at
            // once.
            //
            // Every delete is sent even if one of them fails, so that a failure
            // leaves as little of the family as it can. The roster is then not
            // cleared, and it still names everything: revoking the family again
            // finishes the work.
            let deleted: Vec<Result<bool>> = futures::stream::iter(entries)
                .map(|(pk, sk)| self.delete_item_if_there(pk, sk))
                .buffer_unordered(BATCH_WRITE_MAX_ITEMS)
                .collect()
                .await;
            let deleted: Vec<bool> = deleted.into_iter().collect::<Result<_>>()?;
            removed += deleted.into_iter().filter(|&was_there| was_there).count() as u64;

            // Remove the family's entry and its live hash, unless a refresh
            // moved the live pointer. The next attempt then absorbs its effects.
            let clear = self
                .client
                .update_item()
                .table_name(&self.table_name)
                .key("pk", AttributeValue::S(format!("USER#{user_id}")))
                .key("sk", Self::user_sk())
                .update_expression("DELETE #s :live REMOVE families.#f")
                .expression_attribute_names("#s", "sessions")
                .expression_attribute_names("#f", family_id)
                .expression_attribute_values(":live", AttributeValue::Ss(vec![family.live.clone()]))
                .condition_expression("families.#f.live = :deleted")
                .expression_attribute_values(":deleted", AttributeValue::S(family.live.clone()));
            if Self::clear_roster(clear).await? {
                return Ok(removed);
            }
        }

        Err(Error::StoreError {
            detail: format!(
                "revoke_family for {family_id} exhausted its retry budget \
                 ({REVOCATION_MAX_ATTEMPTS} attempts) racing concurrent session mutations"
            ),
        })
    }
}

// ---------------------------------------------------------------------------
// User counters: epochs and the recount
// ---------------------------------------------------------------------------

impl DynamoRepository {
    /// Strongly consistent read of a user's whole `PROFILE` item.
    async fn get_profile_item(
        &self,
        user_id: &str,
    ) -> Result<Option<HashMap<String, AttributeValue>>> {
        let result = self
            .client
            .get_item()
            .table_name(&self.table_name)
            .key("pk", AttributeValue::S(format!("USER#{user_id}")))
            .key("sk", AttributeValue::S("PROFILE".to_string()))
            .consistent_read(true)
            .send()
            .await
            .map_err(Self::store_err)?;
        Ok(result.item)
    }

    /// Strongly consistent read of the whole counter item.
    async fn read_counter_item(&self) -> Result<Option<HashMap<String, AttributeValue>>> {
        let result = self
            .client
            .get_item()
            .table_name(&self.table_name)
            .key("pk", AttributeValue::S(STATS_COUNTER_PK.to_string()))
            .key("sk", AttributeValue::S(STATS_COUNTER_SK.to_string()))
            .consistent_read(true)
            // Report the single-item read's capacity so callers and tests can
            // verify the stats path costs one GetItem, not a table scan.
            .return_consumed_capacity(ReturnConsumedCapacity::Total)
            .send()
            .await
            .map_err(Self::store_err)?;
        Ok(result.item)
    }

    fn cached_counter_epoch(&self) -> Option<CountEpoch> {
        self.counter_epoch
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn remember_counter_epoch(&self, epoch: &CountEpoch) {
        *self
            .counter_epoch
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(epoch.clone());
    }

    /// The counter's epoch as stored now, which this process then remembers.
    async fn read_counter_epoch(&self) -> Result<CountEpoch> {
        let item = self.read_counter_item().await?;
        let epoch = CountEpoch::of(item.as_ref(), COUNTER_EPOCH_ATTR);
        self.remember_counter_epoch(&epoch);
        Ok(epoch)
    }

    /// The counter's epoch as this process last saw it, read if it has not
    /// seen it yet. It may be out of date; the writers' conditions catch that.
    async fn known_counter_epoch(&self) -> Result<CountEpoch> {
        match self.cached_counter_epoch() {
            Some(epoch) => Ok(epoch),
            None => self.read_counter_epoch().await,
        }
    }

    /// The counts and what is known to be wrong with them, or `None` when
    /// there is no counter item.
    async fn read_user_counts(&self) -> Result<Option<UserCounts>> {
        let Some(item) = self.read_counter_item().await? else {
            return Ok(None);
        };
        let mut clamped_any = false;
        let mut counts = [0u64; 3];
        for (slot, status) in counts.iter_mut().zip(COUNTER_BUCKETS) {
            *slot = match counter_bucket(item.get(status)) {
                Ok(count) => {
                    self.counter_clamp_warnings.usable(status);
                    count
                }
                Err(clamped) => {
                    clamped_any = true;
                    if self
                        .counter_clamp_warnings
                        .due(status, &clamped.observed, Instant::now())
                    {
                        tracing::warn!(
                            counter_clamped = true,
                            bucket = status,
                            observed = %clamped.observed,
                            "user-status counter bucket {}; read as 0",
                            clamped.reason
                        );
                    } else {
                        tracing::debug!(
                            counter_clamped = true,
                            bucket = status,
                            observed = %clamped.observed,
                            "user-status counter bucket {}; read as 0",
                            clamped.reason
                        );
                    }
                    0
                }
            };
        }
        // The same test as a recount step makes, so that the stats and
        // `recount_users` say the same of one counter item.
        let recount = if running_recount(Some(&item)).is_some() {
            Some(UserCountsRecount::Running)
        } else if clamped_any {
            Some(UserCountsRecount::Needed)
        } else {
            None
        };
        let [active, suspended, deleted] = counts;
        Ok(Some(UserCounts {
            active,
            suspended,
            deleted,
            recount,
        }))
    }

    /// Send a conditional `UpdateItem` of the counter item for a recount.
    /// `true` if it was written, `false` if its condition failed.
    ///
    /// DynamoDB refuses a plain write of an item that a transaction is
    /// writing at that moment (`TransactionConflictException`), and every
    /// sign-up and status change writes the counter item in a transaction.
    /// The SDK does not send such a write again, so this does, after a
    /// backoff, at most [`RECOUNT_MAX_ATTEMPTS`] times. Nothing was written
    /// by a refused attempt.
    async fn update_counter(
        &self,
        update: aws_sdk_dynamodb::operation::update_item::builders::UpdateItemFluentBuilder,
    ) -> Result<bool> {
        for attempt in 1..=RECOUNT_MAX_ATTEMPTS {
            let Err(err) = update.clone().send().await else {
                return Ok(true);
            };
            match err.as_service_error() {
                Some(UpdateItemError::ConditionalCheckFailedException(_)) => return Ok(false),
                Some(UpdateItemError::TransactionConflictException(_)) => {
                    Self::oauth21_backoff(attempt + 1).await;
                }
                _ => return Err(Self::store_err(err)),
            }
        }
        Err(Error::Conflict {
            detail: format!(
                "a recount's write of the user counter collided with other writes \
                 {RECOUNT_MAX_ATTEMPTS} times; the counts hold the work done so far, so call again"
            ),
        })
    }

    /// What the next recount step works on: the running recount, or else,
    /// for [`UserRecountMode::Start`], a new one, started here. A running
    /// recount is carried on with in either mode and never started again.
    /// [`UserRecountMode::Continue`] with no recount running writes nothing
    /// and reports the state of the counts ([`idle_recount_state`]).
    ///
    /// Starting one is a single `UpdateItem` that names a fresh epoch, sets
    /// every bucket to zero and marks the recount running. That keeps the
    /// invariant of [`CountEpoch`]: no user is counted in a fresh epoch. It is
    /// conditioned on the counter being as read and no recount running. Only
    /// a start names a new epoch, so if the condition fails and the counter
    /// names another epoch, another step started a recount after the read.
    /// This step then works on that one, or, if it has already completed,
    /// reports its state; it does not start a second one. So two `Start`
    /// steps at once start one recount.
    async fn running_or_started_recount(&self, mode: UserRecountMode) -> Result<RecountWork> {
        let mut item = self.read_counter_item().await?;
        let mut started_elsewhere = false;
        for _ in 0..RECOUNT_START_ATTEMPTS {
            if let Some((epoch, cursor)) = running_recount(item.as_ref()) {
                self.remember_counter_epoch(&epoch);
                return Ok(RecountWork::Step(epoch, cursor));
            }
            if mode == UserRecountMode::Continue || started_elsewhere {
                return Ok(RecountWork::Idle(idle_recount_state(item.as_ref())));
            }
            let current = CountEpoch::of(item.as_ref(), COUNTER_EPOCH_ATTR);
            if let Some(fresh) = self.start_recount(&current).await? {
                return Ok(RecountWork::Step(fresh, None));
            }
            // The counter changed after the read.
            item = self.read_counter_item().await?;
            let now = CountEpoch::of(item.as_ref(), COUNTER_EPOCH_ATTR);
            started_elsewhere = now.0.is_some() && now != current;
        }
        Err(Error::Conflict {
            detail: "the user counter kept changing while a recount tried to start".to_string(),
        })
    }

    /// Start a recount in a fresh epoch, replacing `current`, with every
    /// bucket at zero. The fresh epoch, or `None` if the counter is no longer
    /// in `current` or a recount is running in it.
    async fn start_recount(&self, current: &CountEpoch) -> Result<Option<CountEpoch>> {
        let fresh = CountEpoch::fresh();
        let (as_read, as_read_value) = current.condition("#epoch", ":as_read");
        let mut start = self
            .client
            .update_item()
            .table_name(&self.table_name)
            .key("pk", AttributeValue::S(STATS_COUNTER_PK.to_string()))
            .key("sk", AttributeValue::S(STATS_COUNTER_SK.to_string()))
            .update_expression(
                "SET #epoch = :fresh, #active = :zero, #suspended = :zero, \
                 #deleted = :zero, #recount = :running, recount_started_at = :now \
                 REMOVE #cursor, #completed_at",
            )
            // A recount is running only in an epoch (`running_recount`). A
            // counter marked running without one was written by hand; no step
            // can carry on with it, so a start replaces it.
            .condition_expression(format!(
                "{as_read} AND (attribute_not_exists(#recount) OR #recount <> :running \
                 OR attribute_not_exists(#epoch))"
            ))
            .expression_attribute_names("#epoch", COUNTER_EPOCH_ATTR)
            .expression_attribute_names("#active", "active")
            .expression_attribute_names("#suspended", "suspended")
            .expression_attribute_names("#deleted", "deleted")
            .expression_attribute_names("#recount", RECOUNT_STATE_ATTR)
            .expression_attribute_names("#cursor", RECOUNT_CURSOR_ATTR)
            .expression_attribute_names("#completed_at", RECOUNT_COMPLETED_AT_ATTR)
            .expression_attribute_values(
                ":fresh",
                fresh.0.clone().expect("a fresh epoch has a value"),
            )
            .expression_attribute_values(":zero", AttributeValue::N("0".to_string()))
            .expression_attribute_values(":running", AttributeValue::S(RECOUNT_RUNNING.to_string()))
            .expression_attribute_values(":now", AttributeValue::S(Timestamp::now().to_rfc3339()));
        if let Some(as_read_value) = as_read_value {
            start = start.expression_attribute_values(":as_read", as_read_value);
        }
        if !self.update_counter(start).await? {
            return Ok(None);
        }
        self.remember_counter_epoch(&fresh);
        tracing::info!("user recount started a new counting epoch");
        Ok(Some(fresh))
    }

    /// Count `pending` in `epoch`, in one transaction: set each user's
    /// `counted_in` to `epoch`, conditioned on the user still having the
    /// status read and not yet being counted in `epoch`, and add them to the
    /// buckets of those statuses, conditioned on the counter still being in
    /// `epoch`. A user whose condition fails (a writer changed or counted
    /// them meanwhile) is read again and dropped or kept with the new status.
    /// Returns how many users were counted.
    async fn count_in_epoch(
        &self,
        epoch: &CountEpoch,
        mut pending: Vec<RecountCandidate>,
    ) -> Result<u64> {
        assert!(pending.len() <= RECOUNT_BATCH_USERS);
        let epoch_value = epoch
            .0
            .clone()
            .expect("a recount always works in an epoch that it named");
        for attempt in 1..=RECOUNT_MAX_ATTEMPTS {
            if pending.is_empty() {
                return Ok(0);
            }
            let mut transaction = self.client.transact_write_items();
            let mut adds: HashMap<&'static str, u64> = HashMap::new();
            for candidate in &pending {
                *adds.entry(candidate.bucket).or_default() += 1;
                // The condition on `counted_in` is what makes this right: a
                // writer that changes the user's status after the epoch
                // started also counts them in it. The one on the status is a
                // check on top, which costs nothing, that the bucket added to
                // is the user's.
                let mark = Update::builder()
                    .table_name(&self.table_name)
                    .key("pk", AttributeValue::S(candidate.pk.clone()))
                    .key("sk", AttributeValue::S("PROFILE".to_string()))
                    .update_expression("SET #counted_in = :epoch")
                    .condition_expression(
                        "#status = :status AND \
                         (attribute_not_exists(#counted_in) OR #counted_in <> :epoch)",
                    )
                    .expression_attribute_names("#counted_in", COUNTED_IN_ATTR)
                    .expression_attribute_names("#status", "status")
                    .expression_attribute_values(":epoch", epoch_value.clone())
                    .expression_attribute_values(
                        ":status",
                        AttributeValue::S(candidate.bucket.to_string()),
                    )
                    .build()
                    .map_err(Self::store_err)?;
                transaction =
                    transaction.transact_items(TransactWriteItem::builder().update(mark).build());
            }
            let mut add_expression = Vec::new();
            let mut counter = Update::builder()
                .table_name(&self.table_name)
                .key("pk", AttributeValue::S(STATS_COUNTER_PK.to_string()))
                .key("sk", AttributeValue::S(STATS_COUNTER_SK.to_string()))
                .condition_expression("#epoch = :epoch")
                .expression_attribute_names("#epoch", COUNTER_EPOCH_ATTR)
                .expression_attribute_values(":epoch", epoch_value.clone());
            for (bucket, count) in &adds {
                add_expression.push(format!("#{bucket} :{bucket}"));
                counter = counter
                    .expression_attribute_names(format!("#{bucket}"), *bucket)
                    .expression_attribute_values(
                        format!(":{bucket}"),
                        AttributeValue::N(count.to_string()),
                    );
            }
            let counter = counter
                .update_expression(format!("ADD {}", add_expression.join(", ")))
                .build()
                .map_err(Self::store_err)?;
            transaction =
                transaction.transact_items(TransactWriteItem::builder().update(counter).build());

            let err = match transaction.send().await {
                Ok(_) => {
                    if !self.recount_tuning.batch_pause.is_zero() {
                        tokio::time::sleep(self.recount_tuning.batch_pause).await;
                    }
                    return Ok(pending.len() as u64);
                }
                Err(err) => err,
            };
            if Self::cancellation_code(&err, pending.len()) == Some(CONDITIONAL_CHECK_FAILED_CODE) {
                return Err(Error::Conflict {
                    detail: "another recount of the user counts started while this one ran; \
                             call again to carry on with it"
                        .to_string(),
                });
            }
            let refused: Vec<usize> = (0..pending.len())
                .filter(|&index| {
                    Self::cancellation_code(&err, index) == Some(CONDITIONAL_CHECK_FAILED_CODE)
                })
                .collect();
            if !refused.is_empty() {
                // Writers changed these users since the scan read them. Read
                // them again; the others go in the next attempt unchanged.
                let mut kept = Vec::with_capacity(pending.len());
                for (index, candidate) in pending.into_iter().enumerate() {
                    if !refused.contains(&index) {
                        kept.push(candidate);
                        continue;
                    }
                    let user_id = candidate.pk.trim_start_matches("USER#");
                    let Some(item) = self.get_profile_item(user_id).await? else {
                        continue;
                    };
                    if CountEpoch::of(Some(&item), COUNTED_IN_ATTR) == *epoch {
                        continue;
                    }
                    kept.push(RecountCandidate::from_item(&item)?);
                }
                pending = kept;
                continue;
            }
            let throttled = match err.as_service_error() {
                Some(TransactWriteItemsError::TransactionCanceledException(tce)) => tce
                    .cancellation_reasons()
                    .iter()
                    .filter_map(|reason| reason.code())
                    .any(|code| THROTTLED_CODES.contains(&code)),
                _ => false,
            };
            if Self::transaction_contended(&err) || throttled {
                // A sign-up or status change is writing the counter (or one
                // of these users) at this moment. Give it time to commit.
                Self::oauth21_backoff(attempt + 1).await;
                continue;
            }
            return Err(Self::store_err(err));
        }
        Err(Error::Conflict {
            detail: format!(
                "a recount transaction collided with other writes {RECOUNT_MAX_ATTEMPTS} times; \
                 the counts hold the work done so far, so call again"
            ),
        })
    }

    /// Move the shared position of the recount in `epoch` from `from` to
    /// `to` (`None`: the end of the table, which completes the recount),
    /// once every user before `to` is counted. Conditioned on the position
    /// still being `from`: if another step moved it first, the step carries
    /// on from where that one left it.
    async fn advance_recount(
        &self,
        epoch: &CountEpoch,
        from: Option<&str>,
        to: Option<&str>,
    ) -> Result<RecountPosition> {
        let epoch_value = epoch
            .0
            .clone()
            .expect("a recount always works in an epoch that it named");
        let from_condition = match from {
            Some(_) => "#cursor = :from",
            None => "attribute_not_exists(#cursor)",
        };
        let mut advance = self
            .client
            .update_item()
            .table_name(&self.table_name)
            .key("pk", AttributeValue::S(STATS_COUNTER_PK.to_string()))
            .key("sk", AttributeValue::S(STATS_COUNTER_SK.to_string()))
            .condition_expression(format!(
                "#epoch = :epoch AND #recount = :running AND {from_condition}"
            ))
            .expression_attribute_names("#epoch", COUNTER_EPOCH_ATTR)
            .expression_attribute_names("#recount", RECOUNT_STATE_ATTR)
            .expression_attribute_names("#cursor", RECOUNT_CURSOR_ATTR)
            .expression_attribute_values(":epoch", epoch_value)
            .expression_attribute_values(
                ":running",
                AttributeValue::S(RECOUNT_RUNNING.to_string()),
            );
        if let Some(from) = from {
            advance =
                advance.expression_attribute_values(":from", AttributeValue::S(from.to_string()));
        }
        advance = match to {
            Some(to) => advance
                .update_expression("SET #cursor = :to")
                .expression_attribute_values(":to", AttributeValue::S(to.to_string())),
            None => advance
                .update_expression("SET #recount = :complete, #completed_at = :now REMOVE #cursor")
                .expression_attribute_names("#completed_at", RECOUNT_COMPLETED_AT_ATTR)
                .expression_attribute_values(
                    ":complete",
                    AttributeValue::S(RECOUNT_COMPLETE.to_string()),
                )
                .expression_attribute_values(
                    ":now",
                    AttributeValue::S(Timestamp::now().to_rfc3339()),
                ),
        };
        match self.update_counter(advance).await? {
            true => Ok(match to {
                Some(to) => RecountPosition::At(Some(to.to_string())),
                None => RecountPosition::Complete,
            }),
            false => {
                let item = self.read_counter_item().await?;
                if CountEpoch::of(item.as_ref(), COUNTER_EPOCH_ATTR) != *epoch {
                    return Err(Error::Conflict {
                        detail: "another recount of the user counts started while this one \
                                 ran; call again to carry on with it"
                            .to_string(),
                    });
                }
                let item = item.expect("an item that names the epoch exists");
                let running = item
                    .get(RECOUNT_STATE_ATTR)
                    .and_then(|state| state.as_s().ok())
                    .is_some_and(|state| state == RECOUNT_RUNNING);
                if !running {
                    return Ok(RecountPosition::Complete);
                }
                Ok(RecountPosition::At(
                    item.get(RECOUNT_CURSOR_ATTR)
                        .and_then(|cursor| cursor.as_s().ok())
                        .cloned(),
                ))
            }
        }
    }
}

#[async_trait]
impl UserRepository for DynamoRepository {
    #[instrument(skip(self), fields(user_id))]
    async fn get_user_by_id(&self, user_id: &str) -> Result<Option<User>> {
        match self.get_profile_item(user_id).await? {
            Some(item) => Ok(Some(item_to_user(&item)?)),
            None => Ok(None),
        }
    }

    /// Resolves a user by `(provider, external_id)` in two strongly-consistent `GetItem`s
    /// through the uniqueness-guard item: first `EXT#<provider>#<external_id>` / `UNIQUE` to
    /// learn the owning `user_id`, then `USER#<user_id>` / `PROFILE` for the profile. GSI1 no
    /// longer carries a User entry, and no code path queries it.
    ///
    /// **Precondition:** every existing user must have a guard item before this ships, i.e.
    /// [`DynamoRepository::backfill_uniqueness_guards`] must have run to completion; a
    /// guard-less pre-existing user would otherwise be invisible to this lookup even though
    /// its profile item still exists.
    #[instrument(skip(self), fields(external_id, provider))]
    async fn get_user_by_external_id(
        &self,
        external_id: &str,
        provider: &str,
    ) -> Result<Option<User>> {
        let guard = self
            .client
            .get_item()
            .table_name(&self.table_name)
            .key("pk", AttributeValue::S(guard_pk(provider, external_id)))
            .key("sk", AttributeValue::S(GUARD_SK.to_string()))
            .consistent_read(true)
            .send()
            .await
            .map_err(Self::store_err)?;

        let Some(guard_item) = guard.item else {
            return Ok(None);
        };

        let user_id = guard_item
            .get("user_id")
            .and_then(|v| v.as_s().ok())
            .ok_or_else(|| Error::StoreError {
                detail: format!(
                    "guard item EXT#{provider}#{external_id}/UNIQUE is missing its user_id \
                     attribute"
                ),
            })?;

        let profile = self
            .client
            .get_item()
            .table_name(&self.table_name)
            .key("pk", AttributeValue::S(format!("USER#{user_id}")))
            .key("sk", AttributeValue::S("PROFILE".to_string()))
            .consistent_read(true)
            .send()
            .await
            .map_err(Self::store_err)?;

        match profile.item {
            Some(item) => Ok(Some(item_to_user(&item)?)),
            None => Ok(None),
        }
    }

    #[instrument(skip(self, user), fields(external_id = %user.external_id, provider = %user.provider))]
    async fn create_user(&self, user: &NewUser) -> Result<User> {
        let now = Timestamp::now();
        let id = format!("usr_{}", ulid::Ulid::generate().to_string().to_lowercase());

        let full_user = User {
            id,
            external_id: user.external_id.clone(),
            provider: user.provider.clone(),
            email: user.email.clone(),
            display_name: user.display_name.clone(),
            metadata: HashMap::new(),
            claims: HashMap::new(),
            status: UserStatus::Active,
            version: INITIAL_USER_VERSION,
            created_at: now,
            updated_at: now,
        };

        // The epoch the new user is counted in (see `CountEpoch`). If a
        // recount has started a new one since this process read it, the
        // counter's condition fails and the sign-up is sent again with the
        // new one.
        let mut epoch = self.known_counter_epoch().await?;
        let mut attempt = 0;
        loop {
            attempt += 1;
            let mut user_item = user_to_item(&full_user);
            epoch.mark(&mut user_item);
            let guard_item =
                guard_to_item(&full_user.provider, &full_user.external_id, &full_user.id);
            // The authoritative session roster lives on a dedicated item
            // (`pk = USER#<id>`, `sk = USER`), distinct from the `PROFILE` item.
            // Creating it here — in the same transaction as the profile and the
            // uniqueness guard, with an empty `families` map — is what lets every
            // later roster write succeed: `store_refresh_token` files a family
            // entry at the nested path `families.#fid`, and DynamoDB refuses a
            // nested SET whose root attribute is absent. Users predating rosters
            // are covered by `backfill_session_rosters`.
            let roster_seed = Put::builder()
                .table_name(&self.table_name)
                .set_item(Some(HashMap::from([
                    (
                        "pk".to_string(),
                        AttributeValue::S(format!("USER#{}", full_user.id)),
                    ),
                    ("sk".to_string(), Self::user_sk()),
                    ("families".to_string(), AttributeValue::M(HashMap::new())),
                ])))
                .condition_expression("attribute_not_exists(pk)")
                .build()
                .map_err(Self::store_err)?;

            let user_put = Put::builder()
                .table_name(&self.table_name)
                .set_item(Some(user_item))
                .condition_expression("attribute_not_exists(pk)")
                .build()
                .map_err(Self::store_err)?;

            let guard_put = Put::builder()
                .table_name(&self.table_name)
                .set_item(Some(guard_item))
                .condition_expression("attribute_not_exists(pk)")
                .build()
                .map_err(Self::store_err)?;

            // Every user create also moves the STATS#USERS/COUNTS counter: the
            // adjustment is transactional with the profile+guard writes, so a
            // lost uniqueness race cancels the counter increment along with the
            // rest of the aborted transaction.
            let counter_adjust =
                counter_adjustment(&self.table_name, &epoch, None, &UserStatus::Active)?;

            // Every sign-up and status change writes the user counters, so two at
            // the same moment collide there, and DynamoDB refuses one with nothing
            // written. Wait and try again.
            let Err(err) = self
                .client
                .transact_write_items()
                .transact_items(TransactWriteItem::builder().put(user_put).build())
                .transact_items(TransactWriteItem::builder().put(guard_put).build())
                .transact_items(TransactWriteItem::builder().put(roster_seed).build())
                .transact_items(counter_adjust)
                .send()
                .await
            else {
                return Ok(full_user);
            };
            // Statement 3 is the counter: its epoch is not the one used.
            let epoch_moved =
                Self::cancellation_code(&err, 3) == Some(CONDITIONAL_CHECK_FAILED_CODE);
            let is_uniqueness_conflict = (0..3).any(|index| {
                Self::cancellation_code(&err, index) == Some(CONDITIONAL_CHECK_FAILED_CODE)
            });
            if is_uniqueness_conflict {
                return Err(Error::Conflict {
                    detail: format!(
                        "user already exists for external_id={} provider={}",
                        user.external_id, user.provider
                    ),
                });
            }
            if attempt < UPDATE_MAX_ATTEMPTS && epoch_moved {
                epoch = self.read_counter_epoch().await?;
                continue;
            }
            if attempt < UPDATE_MAX_ATTEMPTS && Self::transaction_contended(&err) {
                Self::oauth21_backoff(attempt + 1).await;
                continue;
            }
            return Err(Self::store_err(err));
        }
    }

    #[instrument(skip(self, patch), fields(user_id))]
    async fn update_user(&self, user_id: &str, patch: &UserPatch) -> Result<User> {
        // Get-modify-put pattern, made concurrency-safe with a version-conditional write:
        // each attempt re-reads the current item, applies the patch on top of it, and puts
        // the result back conditioned on `version` still matching what was just read. A
        // concurrent writer that already advanced `version` cancels the condition instead
        // of letting this write silently clobber the other writer's change; the loop
        // re-reads and retries against the new version, up to `UPDATE_MAX_ATTEMPTS`.
        retry_on_version_conflict(user_id, |attempt_number| async move {
            let item = self
                .get_profile_item(user_id)
                .await?
                .ok_or_else(|| Error::StoreError {
                    detail: format!("user not found: {user_id}"),
                })?;
            let mut user = item_to_user(&item)?;
            // The epoch the user is counted in, as read. Every write below is
            // conditioned on it, so that a recount that counts the user in
            // between makes it start again (see `CountEpoch`).
            let counted_in = CountEpoch::of(Some(&item), COUNTED_IN_ATTR);
            let read_version = user.version;
            // The pre-patch status, for the counter adjustment below.
            let status_before = user.status.clone();

            if let Some(ref email) = patch.email {
                user.email = Some(email.clone());
            }
            if let Some(ref display_name) = patch.display_name {
                user.display_name = Some(display_name.clone());
            }
            if let Some(ref metadata) = patch.metadata {
                user.metadata = metadata.clone();
            }
            if let Some(ref claims) = patch.claims {
                user.claims = claims.clone();
            }
            if let Some(ref status) = patch.status {
                user.status = user.status.transition_to(status)?;
            }
            user.updated_at = Timestamp::now();
            user.version = read_version + 1;

            // The counter delta this patch implies: only an actual status
            // *change* moves a row between buckets — a same-status patch (or
            // a pure email/claims patch) adjusts nothing. Computed from the
            // fresh read each attempt, so a retry after a version conflict
            // recomputes the delta from the row it actually won.
            let status_transition = match &patch.status {
                Some(target) if *target != status_before => {
                    Some((status_before.clone(), target.clone()))
                }
                _ => None,
            };

            let mut item = user_to_item(&user);
            // A transition to `Deleted` frees `(provider, external_id)` for
            // re-registration (see 01-domain-model.md §Lifecycles): the guard item
            // that enforces uniqueness must be removed in the same atomic write as
            // the status change, so a reader can never observe a `Deleted` user
            // whose guard is still standing (or vice versa). Every other patch keeps
            // the plain, cheaper version-conditional `PutItem`.
            //
            // `transition_to` above has refused a user who was already deleted. The
            // guard could belong to a new user by now, who signed up with the same
            // identity.
            let is_delete_transition = matches!(patch.status, Some(UserStatus::Deleted));
            // A status change that keeps the guard in place still moves the row
            // between counter buckets, so its version-conditional write is
            // promoted from a plain `PutItem` into a one-item transaction that
            // carries the counter adjustment atomically (08-persistence.md).
            let needs_transaction = is_delete_transition || status_transition.is_some();

            let (condition, condition_values) = profile_write_condition(read_version, &counted_in);

            if needs_transaction {
                // The counters' epoch: the one this process last saw, or else
                // the user's own, which it nearly always is. A user counted in
                // it moves between buckets; one who is not (from before 0.3.0,
                // or not yet reached by a running recount) is counted now, in
                // the status they enter. If the epoch is out of date, the
                // counter's condition fails and the change starts again.
                let epoch = self
                    .cached_counter_epoch()
                    .unwrap_or_else(|| counted_in.clone());
                let counted = epoch == counted_in;
                if status_transition.is_some() {
                    epoch.mark(&mut item);
                } else {
                    counted_in.mark(&mut item);
                }
                let user_put = Put::builder()
                    .table_name(&self.table_name)
                    .set_item(Some(item))
                    .condition_expression(condition)
                    .set_expression_attribute_names(Some(HashMap::from([(
                        "#counted_in".to_string(),
                        COUNTED_IN_ATTR.to_string(),
                    )])))
                    .set_expression_attribute_values(Some(condition_values))
                    .build()
                    .map_err(Self::store_err)?;

                let mut transaction = self
                    .client
                    .transact_write_items()
                    .transact_items(TransactWriteItem::builder().put(user_put).build());

                if let Some((from, to)) = &status_transition {
                    transaction = transaction.transact_items(counter_adjustment(
                        &self.table_name,
                        &epoch,
                        counted.then_some(from),
                        to,
                    )?);
                }

                if is_delete_transition {
                    // Defense in depth alongside `transition_to` above: even if this
                    // delete somehow still fired for a stale/retried request, condition it on
                    // the guard item's `user_id` still being *this* user's id, so it can never
                    // remove a guard that has since come to belong to a re-registered user for
                    // the same `(provider, external_id)`.
                    let guard_delete = Delete::builder()
                        .table_name(&self.table_name)
                        .key(
                            "pk",
                            AttributeValue::S(guard_pk(&user.provider, &user.external_id)),
                        )
                        .key("sk", AttributeValue::S(GUARD_SK.to_string()))
                        .condition_expression("user_id = :user_id")
                        .expression_attribute_values(":user_id", AttributeValue::S(user.id.clone()))
                        .build()
                        .map_err(Self::store_err)?;
                    transaction = transaction
                        .transact_items(TransactWriteItem::builder().delete(guard_delete).build());
                }

                let outcome = transaction.send().await;

                match outcome {
                    Ok(_) => Ok(Some(user)),
                    Err(err) => {
                        // Statement 1 is the counter: its epoch is not the one
                        // used. Learn the new one and start again.
                        if status_transition.is_some()
                            && Self::cancellation_code(&err, 1)
                                == Some(CONDITIONAL_CHECK_FAILED_CODE)
                        {
                            self.read_counter_epoch().await?;
                            tracing::debug!(
                                attempt = attempt_number,
                                "update_user found a new counting epoch, retrying"
                            );
                            return Ok(None);
                        }
                        let is_version_conflict = match err.as_service_error() {
                            Some(TransactWriteItemsError::TransactionCanceledException(tce)) => tce
                                .cancellation_reasons()
                                .iter()
                                .any(|reason| reason.code() == Some(CONDITIONAL_CHECK_FAILED_CODE)),
                            _ => false,
                        };
                        if !is_version_conflict && !Self::transaction_contended(&err) {
                            return Err(Self::store_err(err));
                        }
                        // `TransactionConflict`: another write to the user or to the
                        // counters is still in progress, and nothing was written here.
                        // Give it time to commit, or the next attempt only collides
                        // again. A failed condition means that the other write has
                        // committed, so that is read again at once.
                        if !is_version_conflict && attempt_number < UPDATE_MAX_ATTEMPTS {
                            Self::oauth21_backoff(attempt_number + 1).await;
                        }
                        tracing::debug!(
                            attempt = attempt_number,
                            max_attempts = UPDATE_MAX_ATTEMPTS,
                            "update_user (transactional status write) version conflict, retrying"
                        );
                        Ok(None)
                    }
                }
            } else {
                // No status change: the user stays counted as they were.
                counted_in.mark(&mut item);
                let outcome = self
                    .client
                    .put_item()
                    .table_name(&self.table_name)
                    .set_item(Some(item))
                    .condition_expression(condition)
                    .expression_attribute_names("#counted_in", COUNTED_IN_ATTR)
                    .set_expression_attribute_values(Some(condition_values))
                    .send()
                    .await;

                match outcome {
                    Ok(_) => Ok(Some(user)),
                    Err(err) => {
                        use aws_sdk_dynamodb::operation::put_item::PutItemError;
                        match err.as_service_error() {
                            Some(PutItemError::ConditionalCheckFailedException(_)) => {}
                            // As above: wait for the other write to commit.
                            Some(PutItemError::TransactionConflictException(_)) => {
                                if attempt_number < UPDATE_MAX_ATTEMPTS {
                                    Self::oauth21_backoff(attempt_number + 1).await;
                                }
                            }
                            _ => return Err(Self::store_err(err)),
                        }
                        tracing::debug!(
                            attempt = attempt_number,
                            max_attempts = UPDATE_MAX_ATTEMPTS,
                            "update_user version conflict, retrying"
                        );
                        Ok(None)
                    }
                }
            }
        })
        .await
    }

    #[instrument(skip(self), fields(user_id))]
    async fn delete_user(&self, user_id: &str) -> Result<()> {
        self.update_user(
            user_id,
            &UserPatch {
                email: None,
                display_name: None,
                metadata: None,
                claims: None,
                status: Some(UserStatus::Deleted),
            },
        )
        .await?;
        Ok(())
    }

    /// Read the user-status counters from the transactionally-maintained
    /// `STATS#USERS`/`COUNTS` item — a single strongly-consistent `GetItem`,
    /// never a table walk.
    ///
    /// A missing item (a table that has seen no user write since the counter
    /// shipped) reads as all-zero rather than triggering a fallback scan: the
    /// fallback would reintroduce exactly the unbounded admin read this
    /// adapter removed, and the counters are maintained transactionally with
    /// every write that changes a status going forward. Users written before
    /// the counter item existed (before 0.3.0) are not counted until an
    /// operator runs a recount (`recount_users`, `POST /internal/stats/recount`).
    ///
    /// A bucket can be below zero: a status change of a user who was never
    /// counted, on a table that was never recounted, takes one from a bucket
    /// that never held them. Such a bucket, or one that is not a whole
    /// number, reads as 0 (see [`counter_bucket`]) instead of failing the
    /// read, which would fail every stats request from then on. The warning
    /// for it is logged when the bucket is first read that way, when its
    /// stored value changes, and once every [`COUNTER_CLAMP_WARNING_INTERVAL`]
    /// after that; the reads in between log at debug level.
    #[instrument(skip(self))]
    async fn count_by_status(&self) -> Result<HashMap<String, u64>> {
        let Some(counts) = self.read_user_counts().await? else {
            return Ok(HashMap::new());
        };
        let counts = HashMap::from([
            ("active".to_string(), counts.active),
            ("suspended".to_string(), counts.suspended),
            ("deleted".to_string(), counts.deleted),
        ]);
        assert_eq!(
            counts.len(),
            3,
            "the counter item must report exactly the three UserStatus buckets"
        );
        Ok(counts)
    }

    /// [`Self::count_by_status`], with `recount` set to `running` while a
    /// recount has not finished (the counts are partial) and to `needed` when
    /// a bucket was read as 0 because its stored value was unusable. The same
    /// single `GetItem`.
    #[instrument(skip(self))]
    async fn count_users(&self) -> Result<UserCounts> {
        Ok(self.read_user_counts().await?.unwrap_or(UserCounts {
            active: 0,
            suspended: 0,
            deleted: 0,
            recount: None,
        }))
    }

    /// One step of a recount of the user counters, safe while the service
    /// keeps creating users and changing their statuses.
    ///
    /// Only a [`UserRecountMode::Start`] step starts a recount, and only when
    /// none is running; a [`UserRecountMode::Continue`] step with none running
    /// writes nothing and reports the state of the counts (see
    /// [`Self::running_or_started_recount`]).
    ///
    /// The first step starts a new counting epoch (see [`CountEpoch`]): one
    /// `UpdateItem` names it on the counter item, sets every bucket to zero
    /// and marks the recount `running`. Each step then reads the table with
    /// strongly consistent `Scan` pages (`Limit` 500, filtered on
    /// `sk = PROFILE`) from the position the last step reached, which is
    /// kept on the counter item. It counts every user on the page who is not
    /// counted in the epoch yet, up to 99 in one `TransactWriteItems`
    /// (`counted_in` on each `PROFILE` item, conditioned on the status read,
    /// and an `ADD` to the buckets, conditioned on the epoch), and then
    /// moves the position past the page. After about ten seconds it returns
    /// `running` at the end of its page; the step that reaches the end of
    /// the table marks the recount `complete`.
    ///
    /// Why the result is right: no user is counted in a fresh epoch, and
    /// every write that counts or moves a user is conditioned on the epoch
    /// and on the user's `counted_in`, so each bucket always holds exactly
    /// the users with that status counted in the epoch. Writers count a user
    /// that a recount has not reached yet when they change the user's
    /// status, and sign-ups are counted in the epoch from the start. Profile
    /// items are never deleted and keep their keys, so the scan, which
    /// starts after the epoch did, reaches every user who existed when it
    /// started, and the position only moves past a page once every user on
    /// it is counted. When the recount is complete, every user is counted
    /// in the epoch, once.
    ///
    /// Steps may run at once, from several processes: they share the
    /// position and the epoch, and each user is counted by one conditional
    /// write. A step that fails leaves everything consistent, so it can be
    /// called again.
    #[instrument(skip(self))]
    async fn recount_users(&self, mode: UserRecountMode) -> Result<UserRecount> {
        let deadline = Instant::now() + self.recount_tuning.step_budget;
        let (epoch, mut cursor) = match self.running_or_started_recount(mode).await? {
            RecountWork::Step(epoch, cursor) => (epoch, cursor),
            RecountWork::Idle(state) => {
                return Ok(UserRecount {
                    state,
                    examined: 0,
                    counted: 0,
                });
            }
        };
        let mut examined: u64 = 0;
        let mut counted: u64 = 0;
        loop {
            let mut scan = self
                .client
                .scan()
                .table_name(&self.table_name)
                // A user created just before the epoch started must be seen.
                .consistent_read(true)
                .filter_expression("sk = :profile")
                .projection_expression("pk, #status, #counted_in")
                .expression_attribute_names("#status", "status")
                .expression_attribute_names("#counted_in", COUNTED_IN_ATTR)
                .expression_attribute_values(":profile", AttributeValue::S("PROFILE".to_string()))
                .limit(self.recount_tuning.scan_limit);
            if let Some(position) = &cursor {
                scan =
                    scan.set_exclusive_start_key(Some(ScanCursor::decode(position)?.to_key_map()));
            }
            let page = scan.send().await.map_err(Self::store_err)?;
            let items = page.items.unwrap_or_default();
            examined += items.len() as u64;

            let mut uncounted = Vec::new();
            for item in &items {
                if CountEpoch::of(Some(item), COUNTED_IN_ATTR) != epoch {
                    uncounted.push(RecountCandidate::from_item(item)?);
                }
            }
            for batch in uncounted.chunks(RECOUNT_BATCH_USERS) {
                counted += self.count_in_epoch(&epoch, batch.to_vec()).await?;
            }

            let next = page
                .last_evaluated_key
                .map(|key| ScanCursor::from_key_map(&key).encode());
            match self
                .advance_recount(&epoch, cursor.as_deref(), next.as_deref())
                .await?
            {
                RecountPosition::Complete => {
                    return Ok(UserRecount {
                        state: UserRecountState::Complete,
                        examined,
                        counted,
                    });
                }
                RecountPosition::At(position) => cursor = position,
            }
            if Instant::now() >= deadline {
                return Ok(UserRecount {
                    state: UserRecountState::Running,
                    examined,
                    counted,
                });
            }
        }
    }

    /// One bounded `Scan` per page — never a full-table materialization.
    ///
    /// The page size rides to DynamoDB as the scan's `Limit` and the caller's
    /// cursor (the previous response's encoded `LastEvaluatedKey`) as its
    /// `ExclusiveStartKey`. Because DynamoDB applies `Limit` *before* the
    /// `sk = PROFILE` filter, a page may be shorter than the requested limit
    /// while more matching rows remain — the source-specified short-page /
    /// non-null-cursor behaviour — so the next cursor is derived purely from
    /// whether DynamoDB returned a `LastEvaluatedKey`, never from how many
    /// rows happened to survive the filter. Ordering is scan order (store
    /// key distribution), not `created_at`; cursor paging is stable and
    /// complete regardless.
    #[instrument(skip(self))]
    async fn list_users(&self, cursor: Option<&str>, limit: u32) -> Result<UserPage> {
        // Defense in depth alongside the core's clamp: this adapter is public
        // to any embedder that may not have passed the value through
        // `admin_list_users`, so the bound is re-asserted at the boundary.
        assert!(
            (1..=MAX_ADMIN_PAGE_SIZE).contains(&limit),
            "list_users limit must arrive pre-clamped within 1..={MAX_ADMIN_PAGE_SIZE}, got {limit}"
        );
        let exclusive_start_key = match cursor {
            Some(raw) => Some(ScanCursor::decode(raw)?.to_key_map()),
            None => None,
        };

        let mut scan = self
            .client
            .scan()
            .table_name(&self.table_name)
            .filter_expression("sk = :sk")
            .expression_attribute_values(":sk", AttributeValue::S("PROFILE".to_string()))
            // Report the page's consumed read capacity so callers and tests
            // can verify the read stayed bounded (the spec's capacity-based
            // verification, not wall-clock timing).
            .return_consumed_capacity(ReturnConsumedCapacity::Total)
            .limit(limit as i32);
        if let Some(start_key) = exclusive_start_key {
            scan = scan.set_exclusive_start_key(Some(start_key));
        }

        let result = scan.send().await.map_err(Self::store_err)?;
        let items = result.items.unwrap_or_default();

        let mut users = Vec::with_capacity(items.len());
        for item in &items {
            users.push(item_to_user(item)?);
        }
        assert!(
            users.len() <= limit as usize,
            "a single bounded scan returned {} rows against a Limit of {limit}",
            users.len()
        );

        // A present LastEvaluatedKey means "more pages may follow", even when
        // the filtered page came back empty; its absence is the only
        // exhaustion signal.
        let next_cursor = match result.last_evaluated_key {
            Some(key) => {
                assert!(
                    !key.is_empty(),
                    "DynamoDB must never report an empty LastEvaluatedKey"
                );
                Some(ScanCursor::from_key_map(&key).encode())
            }
            None => None,
        };

        Ok(UserPage { users, next_cursor })
    }
}

impl DynamoRepository {
    /// The uncached walk behind [`Self::count_active_sessions`]: one paginated
    /// scan of the session items, counting those not yet expired.
    async fn scan_active_session_count(&self) -> Result<u64> {
        let now = Timestamp::now();
        let mut count: u64 = 0;
        let mut exclusive_start_key: Option<HashMap<String, AttributeValue>> = None;

        loop {
            let mut scan = self
                .client
                .scan()
                .table_name(&self.table_name)
                .filter_expression("sk = :sk")
                .expression_attribute_values(":sk", AttributeValue::S("SESSION".to_string()))
                // Capacity reporting for the same reason as the admin reads:
                // the cache-miss walk is bounded by nothing but the table, so
                // its cost must stay observable.
                .return_consumed_capacity(ReturnConsumedCapacity::Total);

            if let Some(ref start_key) = exclusive_start_key {
                scan = scan.set_exclusive_start_key(Some(start_key.clone()));
            }

            let result = scan.send().await.map_err(Self::store_err)?;
            let items = result.items.unwrap_or_default();

            for item in &items {
                if let Ok(session) = item_to_session(item) {
                    if session.expires_at > now {
                        count += 1;
                    }
                }
            }

            match result.last_evaluated_key {
                Some(key) => exclusive_start_key = Some(key),
                None => break,
            }
        }

        Ok(count)
    }
}

// ---------------------------------------------------------------------------
// OAuth 2.1 transaction / authorization-code helpers
// ---------------------------------------------------------------------------

/// The store-side condition every consent decision's delete carries (OA3):
/// still `AwaitingConsent`, still bound to the presented consent-cookie
/// digest, still before its deadline. Binds `#state`, `:awaiting`, `:nonce`,
/// and `:now` (see [`DynamoRepository::decision_condition_values`]).
const DECISION_CONDITION: &str = "#state = :awaiting AND nonce_hash = :nonce AND expires_at > :now";

/// The store-side condition of everything that may only happen to a code that
/// has not been redeemed.
const UNCONSUMED_CODE_CONDITION: &str =
    "attribute_exists(pk) AND attribute_not_exists(consumed_at)";

/// How a strongly consistent read classifies a consent decision before any
/// write (`approve`/`deny` steps 1–2): either the transaction is decidable,
/// or the read alone settles the outcome and nothing is written.
enum DecisionRead {
    Decidable(AuthTransaction),
    Settled(AuthTxDecisionResult),
}

impl DynamoRepository {
    fn auth_tx_key() -> AttributeValue {
        AttributeValue::S(AUTH_TX_SK.to_string())
    }

    fn auth_code_key() -> AttributeValue {
        AttributeValue::S(AUTH_CODE_SK.to_string())
    }

    /// Strongly consistent read of one transaction row (OA1). Absent reads
    /// `None`; a present row decodes strictly.
    async fn get_auth_tx_item(&self, tx_id: &str) -> Result<Option<AuthTransaction>> {
        let result = self
            .client
            .get_item()
            .table_name(&self.table_name)
            .key("pk", AttributeValue::S(auth_tx_pk(tx_id)))
            .key("sk", Self::auth_tx_key())
            .consistent_read(true)
            .send()
            .await
            .map_err(Self::store_err)?;
        result.item.as_ref().map(item_to_auth_tx).transpose()
    }

    /// Strongly consistent read of one authorization-code row (OA1).
    async fn get_auth_code_item(&self, code_hash: &str) -> Result<Option<AuthorizationCode>> {
        let result = self
            .client
            .get_item()
            .table_name(&self.table_name)
            .key("pk", AttributeValue::S(auth_code_pk(code_hash)))
            .key("sk", Self::auth_code_key())
            .consistent_read(true)
            .send()
            .await
            .map_err(Self::store_err)?;
        result.item.as_ref().map(item_to_auth_code).transpose()
    }

    /// Strongly consistent read of the user's authorization-code index, as
    /// `(code_hash, expires_at)` pairs. An absent item is an empty index.
    async fn get_auth_code_index(&self, user_id: &str) -> Result<Vec<(String, Timestamp)>> {
        let result = self
            .client
            .get_item()
            .table_name(&self.table_name)
            .key("pk", AttributeValue::S(format!("USER#{user_id}")))
            .key("sk", AttributeValue::S(AUTH_CODE_INDEX_SK.to_string()))
            .consistent_read(true)
            .send()
            .await
            .map_err(Self::store_err)?;
        result
            .item
            .as_ref()
            .map_or_else(|| Ok(Vec::new()), item_to_auth_code_index)
    }

    /// The statement that adds `code` to its user's index, which approval runs
    /// in the transaction that stores the code (OA7). It also drops entries
    /// that no listing can want any more. They are never written again, so
    /// removing what an earlier read saw needs no condition.
    async fn auth_code_index_update(
        &self,
        code: &AuthorizationCode,
        now: Timestamp,
    ) -> Result<Update> {
        let mut expression = "SET #code = :expires_at, #ttl = :ttl".to_string();
        let mut names = HashMap::from([
            ("#code".to_string(), code.code_hash.expose().clone()),
            ("#ttl".to_string(), "ttl".to_string()),
        ]);
        let oldest_wanted = saturating_add(now, -AUTH_CODE_LOOKBACK_MAX);
        let outdated = self
            .get_auth_code_index(&code.user_id)
            .await?
            .into_iter()
            .filter(|(_, expires_at)| *expires_at <= oldest_wanted)
            .take(AUTH_CODE_INDEX_PRUNE_MAX);
        for (i, (code_hash, _)) in outdated.enumerate() {
            expression.push_str(if i == 0 { " REMOVE " } else { ", " });
            expression.push_str(&format!("#old{i}"));
            names.insert(format!("#old{i}"), code_hash);
        }
        Update::builder()
            .table_name(&self.table_name)
            .key("pk", AttributeValue::S(format!("USER#{}", code.user_id)))
            .key("sk", AttributeValue::S(AUTH_CODE_INDEX_SK.to_string()))
            .update_expression(expression)
            .set_expression_attribute_names(Some(names))
            .expression_attribute_values(":expires_at", epoch_precise_attribute(code.expires_at))
            .expression_attribute_values(
                ":ttl",
                epoch_ttl_attribute(saturating_add(code.expires_at, AUTH_CODE_INDEX_RETENTION)),
            )
            .build()
            .map_err(Self::store_err)
    }

    /// Steps 1–2 of a consent decision, evaluated against a strongly
    /// consistent read: absent, expired, or not `AwaitingConsent` settles as
    /// `NotFoundOrExpired`; a stored `nonce_hash` that differs (compared in
    /// constant time through `Secret`'s `PartialEq`) settles as
    /// `NonceMismatch`. Either way nothing is written.
    async fn read_decision(
        &self,
        tx_id: &str,
        nonce_hash: &Secret<String>,
        now: Timestamp,
    ) -> Result<DecisionRead> {
        let Some(tx) = self.get_auth_tx_item(tx_id).await? else {
            return Ok(DecisionRead::Settled(
                AuthTxDecisionResult::NotFoundOrExpired,
            ));
        };
        if tx.state != AuthTransactionState::AwaitingConsent || tx.expires_at <= now {
            return Ok(DecisionRead::Settled(
                AuthTxDecisionResult::NotFoundOrExpired,
            ));
        }
        // The strict decoder refuses an AwaitingConsent row without a nonce
        // digest, so the stored digest is always present here.
        let stored = tx.nonce_hash.as_ref().ok_or_else(|| Error::StoreError {
            detail: "AwaitingConsent transaction lacks nonce_hash".to_string(),
        })?;
        if stored != nonce_hash {
            return Ok(DecisionRead::Settled(AuthTxDecisionResult::NonceMismatch));
        }
        Ok(DecisionRead::Decidable(tx))
    }

    /// Expression values for [`DECISION_CONDITION`]. `:now` carries the same
    /// nanosecond-exact decimal encoding as the stored deadline.
    fn decision_condition_values(
        nonce_hash: &Secret<String>,
        now: Timestamp,
    ) -> HashMap<String, AttributeValue> {
        HashMap::from([
            (
                ":awaiting".to_string(),
                AttributeValue::S(AuthTransactionState::AwaitingConsent.as_str().to_string()),
            ),
            (
                ":nonce".to_string(),
                AttributeValue::S(nonce_hash.expose().clone()),
            ),
            (":now".to_string(), epoch_precise_attribute(now)),
        ])
    }

    /// Sleep before re-attempting a contested OAuth 2.1 compare-and-swap:
    /// attempt `n` (n >= 2) waits `BATCH_WRITE_BACKOFF_BASE_MS * (n - 1)` ms,
    /// long enough for a conflicting in-flight transaction to commit.
    async fn oauth21_backoff(attempt: u32) {
        if attempt > 1 {
            let backoff_ms = BATCH_WRITE_BACKOFF_BASE_MS * u64::from(attempt - 1);
            tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
        }
    }

    /// The cancellation-reason code `TransactWriteItems` reported for
    /// statement `statement_index`, if the call was cancelled.
    fn cancellation_code(
        err: &aws_sdk_dynamodb::error::SdkError<TransactWriteItemsError>,
        statement_index: usize,
    ) -> Option<&str> {
        match err.as_service_error() {
            Some(TransactWriteItemsError::TransactionCanceledException(tce)) => tce
                .cancellation_reasons()
                .get(statement_index)
                .and_then(|reason| reason.code()),
            _ => None,
        }
    }
}

#[async_trait]
impl SessionRepository for DynamoRepository {
    /// Write one generation-0 row as a single transaction with its roster
    /// maintenance: the session item (conditional on being fresh) plus the
    /// user item gaining the hash in `sessions` and a fresh `families` entry.
    /// The conditional user-item update is what keeps the authoritative
    /// roster trustworthy — storing a credential for a user whose profile
    /// item does not exist is a caller bug, mirroring the SQL adapters'
    /// foreign-key discipline.
    #[instrument(skip(self, session), fields(user_id = %session.user_id))]
    async fn store_refresh_token(&self, session: &Session) -> Result<()> {
        assert!(
            is_valid_family_id(&session.family_id),
            "store_refresh_token: malformed family id {:?}",
            session.family_id
        );
        assert!(
            !session.refresh_token_hash.expose().is_empty(),
            "store_refresh_token: refresh_token_hash must not be empty"
        );

        let session_put = Put::builder()
            .table_name(&self.table_name)
            .set_item(Some(session_to_item(session)))
            .condition_expression("attribute_not_exists(pk)")
            .build()
            .map_err(Self::store_err)?;

        // Roster arm: `sessions` gains the fresh generation and its family
        // entry is created wholesale. Set-typed attribute operands take
        // string-set values even for a single member.
        let mut values = HashMap::new();
        values.insert(
            ":hash".to_string(),
            AttributeValue::Ss(vec![session.refresh_token_hash.expose().clone()]),
        );
        values.insert(
            ":family".to_string(),
            FamilyRoster::new(
                session.refresh_token_hash.expose().clone(),
                vec![session.refresh_token_hash.expose().clone()],
                session.session_kind,
            )
            .to_attribute(),
        );
        let roster_arm = self.roster_update(
            &session.user_id,
            "attribute_exists(pk)",
            "ADD sessions :hash SET families.#f = :family",
            // The placeholder binds the *family id* — the key inside the
            // `families` map under which this session's entry is filed.
            &[("#f", session.family_id.as_str())],
            values,
        )?;

        let store = self
            .client
            .transact_write_items()
            .transact_items(TransactWriteItem::builder().put(session_put).build())
            .transact_items(roster_arm);
        self.prune_roster_in_turn(session).await;
        // A refresh, sign-out or pruning of another of the user's sessions can
        // write the roster at the same moment, and DynamoDB then refuses this
        // transaction with nothing written. Wait and try again, as a rotation
        // does: the caller may have used up a single-use code or assertion
        // already, so its client cannot simply send the request again.
        let mut pruned = false;
        let mut attempt = 0;
        loop {
            attempt += 1;
            let Err(err) = store.clone().send().await else {
                return Ok(());
            };
            let again = attempt < ROSTER_CAS_ATTEMPTS;
            if again && Self::transaction_contended(&err) {
                Self::oauth21_backoff(attempt + 1).await;
            } else if again && !pruned && Self::roster_full(&err, 1) {
                pruned = true;
                self.prune_roster(&session.user_id).await;
            } else {
                return Err(Self::store_err(err));
            }
        }
    }

    #[instrument(skip(self, token_hash), fields(token_hash))]
    async fn get_session_by_refresh_token(
        &self,
        token_hash: &Secret<String>,
    ) -> Result<Option<Session>> {
        let token_hash = token_hash.expose().as_str();
        assert!(
            !token_hash.is_empty(),
            "get_session_by_refresh_token: token_hash must not be empty"
        );
        self.get_session_item(token_hash).await
    }

    /// Classify against live generations and retained retirement records (SR1).
    /// The token of a live session takes one strongly consistent `GetItem`.
    ///
    /// Every other answer comes from `TransactGetItems`, which returns all its
    /// items as of one moment. A refresh writes three items that matter here: it
    /// deletes the session, and puts the retirement record and the successor.
    /// While it commits, separate reads can return some of these writes and not
    /// the others. A token that was refreshed a moment ago would then seem
    /// unknown, or it would seem that its successor has been replaced too. The
    /// items that the answer depends on are therefore read together,
    /// and DynamoDB refuses that while a refresh is writing any of them:
    ///
    /// - `Unknown`: neither the session nor its record is there.
    /// - `Superseded`: the record and the successor are there.
    /// - `Retired`: the record is there and the successor is gone. One refresh
    ///   wrote both, so the successor has been replaced or revoked since.
    ///
    /// The record names the successor, so a first read finds the record and a
    /// second one adds the successor. A record past its retention deadline
    /// answers `Unknown` until TTL or sweep physically removes it — reuse
    /// detection must not fire on a window that has closed.
    #[instrument(skip(self, token_hash), fields(token_hash))]
    async fn resolve_refresh_token(&self, token_hash: &str) -> Result<RefreshResolution> {
        assert!(
            !token_hash.is_empty(),
            "resolve_refresh_token: token_hash must not be empty"
        );

        if let Some(session) = self.get_session_item(token_hash).await? {
            return Ok(RefreshResolution::Live(session));
        }

        let mut successor_hash: Option<String> = None;
        for attempt in 1..=LOOKUP_MAX_ATTEMPTS {
            let mut keys = vec![
                (Self::session_pk(token_hash), Self::session_sk()),
                (
                    Self::retired_pk(token_hash),
                    AttributeValue::S(RETIRED_SK.to_string()),
                ),
            ];
            if let Some(successor_hash) = &successor_hash {
                keys.push((Self::session_pk(successor_hash), Self::session_sk()));
            }
            let Some(items) = self.read_as_of_one_moment(keys).await? else {
                // No request follows the last one, so there is nothing to wait for.
                if attempt < LOOKUP_MAX_ATTEMPTS {
                    Self::oauth21_backoff(attempt + 1).await;
                }
                continue;
            };

            let mut items = items.into_iter();
            if let Some(item) = items.next().flatten() {
                return Ok(RefreshResolution::Live(item_to_session(&item)?));
            }
            let Some(item) = items.next().flatten() else {
                return Ok(RefreshResolution::Unknown);
            };
            let record = item_to_retired(&item)?;
            if record.expires_at <= Timestamp::now() {
                return Ok(RefreshResolution::Unknown);
            }
            let Some(successor) = items.next() else {
                successor_hash = Some(record.successor_hash);
                continue;
            };
            return match successor {
                Some(item) => Ok(RefreshResolution::Superseded {
                    live: item_to_session(&item)?,
                    retired_at: record.retired_at,
                }),
                None => Ok(RefreshResolution::Retired {
                    family_id: record.family_id,
                    user_id: record.user_id,
                    retired_at: record.retired_at,
                }),
            };
        }
        Err(Error::StoreError {
            detail: "resolve_refresh_token: DynamoDB kept refusing the read, because the session \
                     was being written or because of throttling; retry"
                .to_string(),
        })
    }

    /// One `TransactWriteItems` performing the whole swap — delete the live
    /// item (conditioned on still existing: THE compare-and-swap), write the
    /// retirement item, install the replacement, and move both roster entries
    /// — so item storage and the authoritative roster can never disagree
    /// about a rotation. Only the live-generation condition cancelling maps
    /// to `false`; every other failure surfaces as a store error.
    ///
    /// The live row is read first (strongly consistent) to capture its family
    /// identity; a concurrent rotation that moves it between that read and
    /// the transaction still loses cleanly through the delete's condition. A
    /// live row carrying the empty-family sentinel is a pre-rotation legacy
    /// row: its first redemption swaps without writing any retirement record
    /// — there is no prior generation to detect reuse against — and the
    /// replacement carries whatever family the caller minted. Nothing here
    /// synthesizes one.
    #[instrument(skip(self, live_hash, replacement), fields(token_hash, user_id = %replacement.user_id))]
    async fn rotate_refresh_token(&self, live_hash: &str, replacement: &Session) -> Result<bool> {
        assert!(
            is_valid_family_id(&replacement.family_id),
            "rotate_refresh_token: malformed replacement family id {:?}",
            replacement.family_id
        );
        assert!(
            live_hash != replacement.refresh_token_hash.expose().as_str(),
            "rotate_refresh_token: replacement must be a fresh generation"
        );

        // Identity capture for the retirement record and the roster arm. If
        // the row vanishes before the transaction, the delete's condition
        // fails and this returns false — the read only shapes the statements,
        // never the race.
        let Some(live) = self.get_session_item(live_hash).await? else {
            // CAS condition failed: a concurrent redemption moved (or
            // removed) the live generation first. Nothing has been written.
            return Ok(false);
        };
        let legacy_row = live.family_id.is_empty();
        if !legacy_row {
            assert_eq!(
                live.family_id, replacement.family_id,
                "rotate_refresh_token: family mismatch between live and replacement"
            );
        }
        assert_eq!(
            live.user_id, replacement.user_id,
            "rotate_refresh_token: user mismatch between live and replacement"
        );

        self.prune_roster_in_turn(replacement).await;

        // The roster arm is optimistic (see `rotate_against_roster`): when
        // another session of this user was stored, rotated, or revoked
        // between the roster read and the transaction, nothing is written
        // and the read is repeated.
        let mut roster_full = false;
        let mut unlisted = false;
        for attempt in 1..=ROSTER_CAS_ATTEMPTS {
            let roster = self.get_user_roster(&replacement.user_id).await?;
            // Dated by each attempt, just before it writes. The grace period
            // runs from here, so a pruning or a wait before this point must not
            // shorten it.
            let retired_record = (!legacy_row).then(|| {
                retirement_record(
                    live_hash,
                    &live,
                    replacement,
                    self.reuse_retention_secs,
                    Timestamp::now(),
                )
            });
            match self
                .rotate_against_roster(
                    live_hash,
                    &live,
                    replacement,
                    retired_record.as_ref(),
                    &roster,
                )
                .await?
            {
                RosterSwap::Swapped => return Ok(true),
                RosterSwap::LostRace => return Ok(false),
                RosterSwap::RosterMoved => {}
                RosterSwap::Contended => Self::oauth21_backoff(attempt + 1).await,
                // Separate reads can see a transaction that is committing in
                // part: the roster already without the hash, the session not yet
                // deleted. Read both again once; if they still disagree, the
                // roster is corrupt.
                RosterSwap::Unlisted if unlisted => {
                    return Err(Error::StoreError {
                        detail: "rotate_refresh_token: roster does not name the live \
                                 generation it rotates"
                            .to_string(),
                    });
                }
                RosterSwap::Unlisted => {
                    unlisted = true;
                    Self::oauth21_backoff(attempt + 1).await;
                }
                RosterSwap::RosterFull if roster_full => {
                    return Err(Error::StoreError {
                        detail: "rotate_refresh_token: the user's session roster is full; revoke \
                                 some of the user's sessions"
                            .to_string(),
                    });
                }
                RosterSwap::RosterFull => {
                    roster_full = true;
                    self.prune_roster(&replacement.user_id).await;
                }
            }
        }
        Err(Error::StoreError {
            detail: "rotate_refresh_token: the user's session roster kept changing; retry"
                .to_string(),
        })
    }

    /// Delete one live session by hash, keeping the roster in the same
    /// transaction. An unknown hash (or one naming a retirement record, which
    /// is not a session) is `false`, and so is a session that a refresh or
    /// another revocation removes before the transaction: if the transaction
    /// fails, the session is read again. Retirement records are deliberately
    /// untouched.
    #[instrument(skip(self, token_hash), fields(token_hash))]
    async fn revoke_session(&self, token_hash: &Secret<String>) -> Result<bool> {
        let token_hash = token_hash.expose().as_str();
        assert!(
            !token_hash.is_empty(),
            "revoke_session: token_hash must not be empty"
        );

        let Some(session) = self.get_session_item(token_hash).await? else {
            return Ok(false);
        };
        assert!(
            session.family_id.is_empty() || is_valid_family_id(&session.family_id),
            "stored session carries a malformed family id {:?}",
            session.family_id
        );

        let session_delete = Delete::builder()
            .table_name(&self.table_name)
            .key("pk", Self::session_pk(token_hash))
            .key("sk", Self::session_sk())
            .condition_expression("attribute_exists(pk)")
            .build()
            .map_err(Self::store_err)?;

        // Mutual consistency in one unit: if the revoked hash was the
        // family's live pointer, the roster must stop naming it. The pointer
        // is set to the empty sentinel rather than removed — a family whose
        // live generation fell while retirement records remain still has
        // members to remember, and a live-less entry would fail the roster's
        // own parse (every entry always carries its live pointer, empty or
        // not).
        let (expression, names, values) = if session.family_id.is_empty() {
            (
                "DELETE sessions :old",
                vec![],
                HashMap::from([(
                    ":old".to_string(),
                    AttributeValue::Ss(vec![token_hash.to_string()]),
                )]),
            )
        } else {
            (
                "DELETE sessions :old SET families.#f.live = :none",
                vec![("#f", session.family_id.as_str())],
                HashMap::from([
                    (
                        ":old".to_string(),
                        AttributeValue::Ss(vec![token_hash.to_string()]),
                    ),
                    (":none".to_string(), AttributeValue::S(String::new())),
                ]),
            )
        };

        let revocation = self
            .client
            .transact_write_items()
            .transact_items(TransactWriteItem::builder().delete(session_delete).build())
            .transact_items(self.roster_update(
                &session.user_id,
                "attribute_exists(pk)",
                expression,
                &names,
                values,
            )?);
        for attempt in 1..=REVOCATION_MAX_ATTEMPTS {
            Self::oauth21_backoff(attempt).await;
            match revocation.clone().send().await {
                Ok(_) => return Ok(true),
                Err(err) if Self::lost_race_reason(&err, 0) => return Ok(false),
                // Another write to the session or the user's roster is in
                // progress. The next attempt shows what became of the session.
                Err(err) if Self::transaction_contended(&err) => {}
                // A revocation of the family or of all the user's sessions
                // also takes the family out of the roster. The update above
                // is then invalid, and the transaction can fail for that
                // instead of for the condition on the delete.
                Err(err) => {
                    return match self.get_session_item(token_hash).await? {
                        Some(_) => Err(Self::store_err(err)),
                        None => Ok(false),
                    };
                }
            }
        }
        Err(Error::StoreError {
            detail: "revoke_session: the user's sessions kept changing; retry".to_string(),
        })
    }

    /// Remove the family's live generation and every retained retirement
    /// record (SR5), enumerating the owner's authoritative user-item roster
    /// under a strongly consistent read rather than the eventually consistent
    /// GSI — an index can omit a session written moments earlier and strand a
    /// live credential with nothing left to find it. Idempotent: an unknown
    /// (but well-formed) family id removes nothing and returns `Ok(0)`, and so
    /// does a family that `user_id`'s roster does not name, such as one of
    /// another user.
    ///
    /// The caller names the owner, so the family is found with key reads of
    /// that user's roster and nothing scans the table. Every write that creates
    /// a family or a member of it updates the owner's roster in the same
    /// transaction, so the roster names every item this has to delete.
    ///
    /// Each attempt reads the family's roster entry, deletes exactly the
    /// items it names, then removes the family's roster state on condition
    /// that its live pointer has not moved. If it has, a rotation committed
    /// before the deletes, so the attempt retries against the fresh roster —
    /// bounded by [`REVOCATION_MAX_ATTEMPTS`], erroring rather than reporting
    /// partial success. Once the live item is deleted, any concurrent rotation
    /// loses its own CAS (its delete condition needs that item).
    #[instrument(skip(self), fields(user_id, family_id))]
    async fn revoke_family(&self, user_id: &str, family_id: &str) -> Result<u64> {
        assert!(
            is_valid_family_id(family_id),
            "revoke_family: malformed family id {family_id:?}"
        );
        assert!(
            !user_id.is_empty(),
            "revoke_family: user_id must not be empty"
        );

        self.revoke_family_for_user(family_id, user_id).await
    }

    #[instrument(skip(self), fields(user_id))]
    async fn list_live_sessions(
        &self,
        user_id: &str,
        now: Timestamp,
        limit: usize,
    ) -> Result<Vec<Session>> {
        // Enumerate through the strongly consistent roster, never GSI1 (an
        // eventually consistent index can omit a session written moments
        // earlier — see `get_user_roster`).
        let roster = self.get_user_roster(user_id).await?;
        let mut missing: HashMap<String, String> = roster
            .families
            .into_iter()
            .filter(|(_, family)| !family.live.is_empty())
            .map(|(family_id, family)| (family.live, family_id))
            .collect();
        let pending: Vec<HashMap<String, AttributeValue>> = missing
            .keys()
            .map(|live| {
                HashMap::from([
                    ("pk".to_string(), Self::session_pk(live)),
                    ("sk".to_string(), Self::session_sk()),
                ])
            })
            .collect();

        let mut sessions: Vec<Session> = Vec::new();
        for chunk in pending.chunks(BATCH_GET_MAX_KEYS) {
            let mut keys: Vec<HashMap<String, AttributeValue>> = chunk.to_vec();
            for attempt in 1..=BATCH_WRITE_MAX_ATTEMPTS {
                if attempt > 1 {
                    let backoff_ms = BATCH_WRITE_BACKOFF_BASE_MS * (1u64 << (attempt - 2));
                    tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                }
                let request = KeysAndAttributes::builder()
                    .set_keys(Some(keys))
                    .consistent_read(true)
                    .build()
                    .map_err(Self::store_err)?;
                let output = self
                    .client
                    .batch_get_item()
                    .request_items(self.table_name.clone(), request)
                    .send()
                    .await
                    .map_err(Self::store_err)?;
                if let Some(items) = output
                    .responses
                    .and_then(|mut responses| responses.remove(&self.table_name))
                {
                    for item in &items {
                        let session = item_to_session(item)?;
                        missing.remove(session.refresh_token_hash.expose());
                        sessions.push(session);
                    }
                }
                keys = output
                    .unprocessed_keys
                    .and_then(|mut unprocessed| unprocessed.remove(&self.table_name))
                    .map(|ka| ka.keys)
                    .unwrap_or_default();
                if keys.is_empty() {
                    break;
                }
                if attempt == BATCH_WRITE_MAX_ATTEMPTS {
                    return Err(Error::StoreError {
                        detail: format!(
                            "BatchGetItem retry budget exhausted with {} key(s) unprocessed",
                            keys.len()
                        ),
                    });
                }
            }
        }

        // The roster itself takes one place in each request.
        let missing: Vec<(String, String)> = missing.into_iter().collect();
        for chunk in missing.chunks(TRANSACT_GET_MAX_ITEMS - 1) {
            sessions.extend(self.read_missing_sessions(user_id, chunk.to_vec()).await?);
        }

        sessions.retain(|s| s.expires_at > now);
        sessions.sort_by_key(|a| std::cmp::Reverse(a.created_at));
        sessions.truncate(limit);
        Ok(sessions)
    }

    /// Active-session count, cached per [`DynamoRepository::stats_cache_ttl`].
    ///
    /// The count still comes from a walk (a scan over `sk = SESSION` counting
    /// unexpired items) — DynamoDB's TTL reaper deletes sessions without
    /// passing through this adapter, so a maintained counter would drift
    /// downward with nothing to correct it — but the walk runs at most once
    /// per configured TTL window per process, however many
    /// `GET /internal/stats` calls arrive.
    ///
    /// The cache guard is never held across the scan (the committed
    /// `clippy.toml` bans tokio guards across awaits — the same cache-lock
    /// discipline the JWKS cache follows). Election is by re-stamping: a
    /// caller that finds a stale entry refreshes its timestamp *before*
    /// scanning, so concurrent callers arriving during the refresh serve the
    /// stale count — one refresh late is exactly what a TTL'd cache promises —
    /// instead of stampeding into their own full-table reads. Only a cold
    /// cache can admit concurrent walks.
    #[instrument(skip(self))]
    async fn count_active_sessions(&self) -> Result<u64> {
        {
            let mut cache = self.session_count_cache.lock().await;
            if let Some((fetched_at, count)) = *cache {
                // Instant is monotonic, so `elapsed` cannot go negative.
                assert!(
                    fetched_at <= std::time::Instant::now(),
                    "cache timestamps must come from the monotonic clock"
                );
                if fetched_at.elapsed() < self.stats_cache_ttl {
                    return Ok(count);
                }
                // Stale: elect this caller by re-stamping the entry under the
                // guard, then release before the walk below.
                *cache = Some((std::time::Instant::now(), count));
            }
        }

        let count = self.scan_active_session_count().await?;
        assert!(
            self.stats_cache_ttl >= MIN_STATS_CACHE_TTL,
            "the cache TTL is validated at construction and never zero"
        );
        *self.session_count_cache.lock().await = Some((std::time::Instant::now(), count));
        Ok(count)
    }

    /// DynamoDB TTL reaps every item natively, but only eventually; this
    /// manual sweep removes what TTL has not yet fired on, in one paginated
    /// scan: sessions past `expires_at` (RFC 3339), OAuth 2.1 transactions
    /// past `expires_at`, and authorization codes past `retain_until` (both
    /// numeric epoch seconds). A consumed code inside `retain_until` is
    /// replay evidence and is kept. The scan is only a candidate list: a
    /// request holding a slightly earlier `now` than this sweep can still
    /// consume a code, or move a transaction to `AwaitingConsent`, after the
    /// scan saw it expired — extending its deadline. Each OAuth row is
    /// therefore deleted by its own `DeleteItem` conditioned on the deadline
    /// still being past (`delete_oauth_row_if_expired`), so a row that came
    /// back to life is left alone. Single-use records rely on TTL alone.
    #[instrument(skip(self))]
    async fn cleanup_expired_sessions(&self) -> Result<u64> {
        let now = Timestamp::now();
        let mut deleted: u64 = 0;
        let mut exclusive_start_key: Option<HashMap<String, AttributeValue>> = None;

        loop {
            let mut scan = self
                .client
                .scan()
                .table_name(&self.table_name)
                .filter_expression(
                    "(sk = :session AND expires_at < :now) \
                     OR (sk = :auth_tx AND expires_at < :now_epoch) \
                     OR (sk = :auth_code AND retain_until < :now_epoch)",
                )
                .expression_attribute_values(":session", AttributeValue::S("SESSION".to_string()))
                .expression_attribute_values(":auth_tx", Self::auth_tx_key())
                .expression_attribute_values(":auth_code", Self::auth_code_key())
                .expression_attribute_values(":now", AttributeValue::S(now.to_rfc3339()))
                .expression_attribute_values(":now_epoch", epoch_precise_attribute(now))
                .projection_expression("pk, sk");

            if let Some(ref start_key) = exclusive_start_key {
                scan = scan.set_exclusive_start_key(Some(start_key.clone()));
            }

            let result = scan.send().await.map_err(Self::store_err)?;
            let items = result.items.unwrap_or_default();

            // OAuth 2.1 rows are deleted one conditional `DeleteItem` at a
            // time (below); only session rows go through the batch.
            let (oauth_rows, session_rows): (Vec<_>, Vec<_>) =
                items.into_iter().partition(|item| {
                    item.get("sk").is_some_and(|sk| {
                        *sk == Self::auth_tx_key() || *sk == Self::auth_code_key()
                    })
                });

            for chunk in session_rows.chunks(25) {
                let delete_requests: Vec<_> = chunk
                    .iter()
                    .map(|item| {
                        let pk = item
                            .get("pk")
                            .cloned()
                            .unwrap_or_else(|| AttributeValue::S("UNKNOWN".to_string()));
                        let sk = item
                            .get("sk")
                            .cloned()
                            .unwrap_or_else(|| AttributeValue::S("UNKNOWN".to_string()));

                        aws_sdk_dynamodb::types::WriteRequest::builder()
                            .delete_request(
                                aws_sdk_dynamodb::types::DeleteRequest::builder()
                                    .key("pk", pk)
                                    .key("sk", sk)
                                    .build()
                                    .expect("valid delete request"),
                            )
                            .build()
                    })
                    .collect();

                // Count deletions from the batch actually drained (every unprocessed item
                // retried until it succeeds), not from the number submitted.
                deleted += self.batch_write_with_retry(delete_requests).await?;
            }

            for item in &oauth_rows {
                if self.delete_oauth_row_if_expired(item, now).await? {
                    deleted += 1;
                }
            }

            match result.last_evaluated_key {
                Some(key) => exclusive_start_key = Some(key),
                None => break,
            }
        }

        Ok(deleted)
    }

    /// Revoke every family the user holds (SR5 across all of them),
    /// enumerating the authoritative user-item roster under a strongly
    /// consistent read rather than the eventually consistent GSI — an index
    /// can omit a session written moments earlier and strand that credential
    /// forever (`g3-dynamo-revoke-all-gsi-incompleteness`).
    ///
    /// The same converging protocol as `revoke_family`, scoped to the whole
    /// roster: read, delete exactly what is named, then clear the roster on
    /// condition that it did not change mid-flight — retrying bounded times
    /// when a transactional mutation landed after the read, erroring once the
    /// budget is exhausted rather than reporting incomplete success.
    #[instrument(skip(self), fields(user_id))]
    async fn revoke_all_user_sessions(&self, user_id: &str) -> Result<u64> {
        assert!(
            !user_id.is_empty(),
            "revoke_all_user_sessions: user_id must not be empty"
        );

        // Sessions whose deletion has been counted, by family id, or by hash if
        // they have none. They count even if a pruning drops them from the
        // roster before the clear below, which then starts the next attempt.
        // A session without a family that is refreshed between two attempts is
        // counted twice, under its hash and under its new family, as in
        // `revoke_user_sessions_by_kind`.
        let mut counted: HashSet<String> = HashSet::new();

        for _attempt in 1..=REVOCATION_MAX_ATTEMPTS {
            let (roster, stored_families) = self.get_user_roster_as_stored(user_id).await?;
            if roster.sessions.is_empty() && roster.families.is_empty() {
                // Nothing to revoke; also the post-clear steady state, so a
                // repeated call is a cheap no-op.
                return Ok(counted.len() as u64);
            }

            // Every live generation the roster names, plus a retirement record
            // for every remembered member that is not some family's live hash.
            let live_hashes: std::collections::HashSet<&String> =
                roster.families.values().map(|f| &f.live).collect();
            let mut delete_keys: Vec<(AttributeValue, AttributeValue)> = Vec::new();
            for hash in &roster.sessions {
                delete_keys.push((Self::session_pk(hash), Self::session_sk()));
            }
            for family in roster.families.values() {
                for hash in &family.members {
                    if !live_hashes.contains(hash) {
                        delete_keys.push((
                            Self::retired_pk(hash),
                            AttributeValue::S(RETIRED_SK.to_string()),
                        ));
                    }
                }
            }
            assert!(
                !delete_keys.is_empty(),
                "non-empty roster must name at least one deletable entry"
            );
            // Sessions removed: one per family that still has a live generation
            // (a live-less family, `live` empty, kept only retirement records),
            // plus each live hash no family claims (a pre-rotation row). Hashes
            // deleted and retirement records are not counted.
            counted.extend(
                roster
                    .families
                    .iter()
                    .filter(|(_, family)| !family.live.is_empty())
                    .map(|(family_id, _)| family_id.clone()),
            );
            counted.extend(
                roster
                    .sessions
                    .iter()
                    .filter(|hash| !live_hashes.contains(hash))
                    .cloned(),
            );

            for chunk in delete_keys.chunks(BATCH_WRITE_MAX_ITEMS) {
                let requests = chunk
                    .iter()
                    .map(|(pk, sk)| {
                        WriteRequest::builder()
                            .delete_request(
                                DeleteRequest::builder()
                                    .key("pk", pk.clone())
                                    .key("sk", sk.clone())
                                    .build()
                                    .expect("valid delete request"),
                            )
                            .build()
                    })
                    .collect();
                self.batch_write_with_retry(requests).await?;
            }

            // The roster is cleared only if both `sessions` and `families` are
            // still what was read, so it names nothing that was not deleted.
            // `sessions` alone is not enough: a sign-in, a refresh of that
            // session and its sign-out can together put `sessions` back as it
            // was, while `families` has gained a family whose retirement
            // record was not deleted. Clearing it then would leave that record
            // where no revocation finds it until its TTL.
            //
            // `families` is compared with the map as it was read, which
            // DynamoDB compares by value: the order of map keys and of set
            // members does not matter.
            //
            // `families` is reset to an empty map rather than removed: the
            // nested `SET families.#f = …` that `store_refresh_token` and a
            // legacy rotation issue needs the parent map to exist, so removing
            // it would leave the user unable to sign in again.
            let clear = self
                .client
                .update_item()
                .table_name(&self.table_name)
                .key("pk", AttributeValue::S(format!("USER#{user_id}")))
                .key("sk", Self::user_sk())
                .update_expression("REMOVE #s SET families = :empty")
                .expression_attribute_names("#s", "sessions")
                .expression_attribute_values(":empty", AttributeValue::M(HashMap::new()));
            // DynamoDB stores no empty set.
            let (sessions_condition, clear) = if roster.sessions.is_empty() {
                ("attribute_exists(pk) AND attribute_not_exists(#s)", clear)
            } else {
                (
                    "#s = :deleted",
                    clear.expression_attribute_values(
                        ":deleted",
                        AttributeValue::Ss(roster.sessions),
                    ),
                )
            };
            let (families_condition, clear) = match stored_families {
                Some(families) => (
                    "families = :read_families",
                    clear.expression_attribute_values(":read_families", families),
                ),
                None => ("attribute_not_exists(families)", clear),
            };
            let clear = clear
                .condition_expression(format!("{sessions_condition} AND {families_condition}"));
            if Self::clear_roster(clear).await? {
                return Ok(counted.len() as u64);
            }
        }

        Err(Error::StoreError {
            detail: format!(
                "revoke_all_user_sessions for {user_id} exhausted its retry budget \
                 ({REVOCATION_MAX_ATTEMPTS} attempts) racing concurrent session mutations"
            ),
        })
    }

    /// Revoke every family of one kind the user holds (SR5 scoped to that
    /// kind), leaving families of the other kind and their retirement records
    /// untouched. The same converging read-delete-clear protocol as
    /// `revoke_all_user_sessions`, driven by the strongly consistent roster:
    /// each attempt selects the matching families (by their roster
    /// `session_kind`) plus — for `FirstParty` only — any pre-rotation live
    /// hash no family claims, deletes exactly the `SESSION#`/`RETIRED#` items
    /// they name, and removes their family keys and live hashes from the
    /// roster on condition that those hashes are still live there. A refresh
    /// or sign-out of a matching session, a pruning that ended it, or another
    /// revocation retries (bounded by [`REVOCATION_MAX_ATTEMPTS`]), while
    /// everything else that happens to the roster is ignored.
    ///
    /// The count is deduplicated across attempts by family id (and legacy
    /// hash), so a retry that re-names an already-deleted family cannot
    /// double-report it. Live-less families are removed but never counted.
    #[instrument(skip(self), fields(user_id, session_kind = %session_kind))]
    async fn revoke_user_sessions_by_kind(
        &self,
        user_id: &str,
        session_kind: SessionKind,
    ) -> Result<u64> {
        assert!(
            !user_id.is_empty(),
            "revoke_user_sessions_by_kind: user_id must not be empty"
        );

        // Live sessions whose deletion has been counted across attempts:
        // `FAM#<family_id>` for a family with a live generation and
        // `SESSION#<hash>` for an unclaimed pre-rotation row.
        let mut counted: std::collections::HashSet<String> = std::collections::HashSet::new();

        for _attempt in 1..=REVOCATION_MAX_ATTEMPTS {
            let roster = self.get_user_roster(user_id).await?;
            let selection = KindSelection::of(&roster, session_kind);
            if selection.is_empty() {
                // Nothing (left) of this kind; also the steady state after a
                // completed call, so a repeat is a cheap no-op.
                return Ok(counted.len() as u64);
            }

            let mut delete_keys: Vec<(AttributeValue, AttributeValue)> = Vec::new();
            for (family_id, family) in &selection.families {
                assert!(
                    family.live.is_empty() || roster.sessions.contains(&family.live),
                    "roster corruption: family {family_id}'s live pointer must name a live session"
                );
                if !family.live.is_empty() {
                    delete_keys.push((Self::session_pk(&family.live), Self::session_sk()));
                    counted.insert(format!("FAM#{family_id}"));
                }
                for hash in &family.members {
                    if *hash != family.live {
                        delete_keys.push((
                            Self::retired_pk(hash),
                            AttributeValue::S(RETIRED_SK.to_string()),
                        ));
                    }
                }
            }
            for hash in &selection.legacy {
                delete_keys.push((Self::session_pk(hash), Self::session_sk()));
                counted.insert(format!("SESSION#{hash}"));
            }

            for chunk in delete_keys.chunks(BATCH_WRITE_MAX_ITEMS) {
                let requests = chunk
                    .iter()
                    .map(|(pk, sk)| {
                        WriteRequest::builder()
                            .delete_request(
                                DeleteRequest::builder()
                                    .key("pk", pk.clone())
                                    .key("sk", sk.clone())
                                    .build()
                                    .expect("valid delete request"),
                            )
                            .build()
                    })
                    .collect();
                self.batch_write_with_retry(requests).await?;
            }

            // Remove only the matching roster state: each matching family's
            // key and every non-empty live hash (a `DELETE` operand must be a
            // non-empty string set). Chunked so the expression stays bounded
            // however many families match. If one of them was refreshed, the
            // next attempt takes care of what is left.
            let mut removals: Vec<(Option<&str>, Option<&str>)> = selection
                .families
                .iter()
                .map(|(id, family)| {
                    (
                        Some(id.as_str()),
                        (!family.live.is_empty()).then_some(family.live.as_str()),
                    )
                })
                .collect();
            removals.extend(
                selection
                    .legacy
                    .iter()
                    .map(|hash| (None, Some(hash.as_str()))),
            );

            let mut cleared = true;
            for chunk in removals.chunks(ROSTER_REMOVAL_CHUNK) {
                let mut condition = "attribute_exists(pk)".to_string();
                let mut update = self
                    .client
                    .update_item()
                    .table_name(&self.table_name)
                    .key("pk", AttributeValue::S(format!("USER#{user_id}")))
                    .key("sk", Self::user_sk());
                let mut family_paths: Vec<String> = Vec::new();
                let mut live_hashes: Vec<String> = Vec::new();
                for (index, (family_id, live)) in chunk.iter().enumerate() {
                    if let Some(family_id) = family_id {
                        let placeholder = format!("#f{index}");
                        family_paths.push(format!("families.{placeholder}"));
                        update = update.expression_attribute_names(placeholder, *family_id);
                    }
                    if let Some(live) = live {
                        // A refresh takes the hash out of `sessions`.
                        let placeholder = format!(":deleted{index}");
                        condition.push_str(&format!(" AND contains(#s, {placeholder})"));
                        update = update.expression_attribute_values(
                            placeholder,
                            AttributeValue::S(live.to_string()),
                        );
                        live_hashes.push(live.to_string());
                    }
                }

                let mut clauses: Vec<String> = Vec::new();
                if !live_hashes.is_empty() {
                    clauses.push("DELETE #s :live".to_string());
                    update = update
                        .expression_attribute_names("#s", "sessions")
                        .expression_attribute_values(":live", AttributeValue::Ss(live_hashes));
                }
                if !family_paths.is_empty() {
                    clauses.push(format!("REMOVE {}", family_paths.join(", ")));
                }
                assert!(
                    !clauses.is_empty(),
                    "every roster removal names a family key or a live hash"
                );

                let clear = update
                    .update_expression(clauses.join(" "))
                    .condition_expression(condition);
                if !Self::clear_roster(clear).await? {
                    cleared = false;
                    break;
                }
            }
            if cleared {
                return Ok(counted.len() as u64);
            }
        }

        Err(Error::StoreError {
            detail: format!(
                "revoke_user_sessions_by_kind ({session_kind}) for {user_id} exhausted its retry \
                 budget ({REVOCATION_MAX_ATTEMPTS} attempts) racing concurrent session mutations"
            ),
        })
    }

    /// Compare-and-swap the live generation's granted scopes: one `UpdateItem`
    /// on `SESSION#<hash>` / `SESSION` conditioned on the item existing,
    /// belonging to `family_id`, and still holding exactly `expected_scopes`
    /// (an absent `scopes` attribute matching only an empty expectation). A
    /// failed condition — the hash rotated away or was revoked, the family
    /// differs, or a concurrent narrowing already landed — writes nothing and
    /// returns `false`. The roster is untouched: neither the live hash nor
    /// family membership changes.
    #[instrument(skip(self, token_hash, expected_scopes, new_scopes), fields(family_id))]
    async fn update_session_scopes(
        &self,
        token_hash: &Secret<String>,
        family_id: &str,
        expected_scopes: &[String],
        new_scopes: &[String],
    ) -> Result<bool> {
        let token_hash = token_hash.expose().as_str();
        assert!(
            !token_hash.is_empty(),
            "update_session_scopes: token_hash must not be empty"
        );

        use aws_sdk_dynamodb::operation::update_item::UpdateItemError;
        let update = self
            .client
            .update_item()
            .table_name(&self.table_name)
            .key("pk", Self::session_pk(token_hash))
            .key("sk", Self::session_sk())
            .update_expression("SET #scopes = :new")
            .condition_expression(Self::scopes_condition(
                "attribute_exists(pk) AND family_id = :family_id",
                expected_scopes,
            ))
            .expression_attribute_names("#scopes", "scopes")
            .expression_attribute_values(":new", scopes_attribute(new_scopes))
            .expression_attribute_values(":scopes", scopes_attribute(expected_scopes))
            .expression_attribute_values(":family_id", AttributeValue::S(family_id.to_string()));
        // A refresh of this session that is committing refuses the update with
        // `TransactionConflict` and nothing written. Wait and try again, as
        // `update_authorization_code_scopes` does; the condition then decides.
        for attempt in 1..=OAUTH21_CAS_MAX_ATTEMPTS {
            Self::oauth21_backoff(attempt).await;
            let Err(err) = update.clone().send().await else {
                return Ok(true);
            };
            match err.as_service_error() {
                Some(UpdateItemError::ConditionalCheckFailedException(_)) => return Ok(false),
                Some(UpdateItemError::TransactionConflictException(_)) => {}
                _ => return Err(Self::store_err(err)),
            }
        }
        Err(Error::StoreError {
            detail: format!(
                "update_session_scopes: still contested after {OAUTH21_CAS_MAX_ATTEMPTS} attempts"
            ),
        })
    }

    #[instrument(skip(self, key))]
    async fn put_single_use(&self, key: &str, expires_at: Timestamp) -> Result<bool> {
        assert!(!key.is_empty(), "single-use key must be non-empty");

        let now = Timestamp::now();
        let outcome = self
            .client
            .put_item()
            .table_name(&self.table_name)
            .set_item(Some(single_use_to_item(key, expires_at)))
            // One conditional PutItem is the whole claim: it succeeds only when no item
            // exists at the key, or the one that does has already expired — so exactly
            // one of N racing claims can win, and an expired marker's key stays
            // reusable without any sweep having run.
            .condition_expression(SINGLE_USE_CLAIM_CONDITION)
            .expression_attribute_values(":now", epoch_precise_attribute(now))
            .send()
            .await;

        match outcome {
            Ok(_) => Ok(true),
            Err(err) => {
                let lost_race = matches!(
                    err.as_service_error(),
                    Some(aws_sdk_dynamodb::operation::put_item::PutItemError::ConditionalCheckFailedException(_))
                );
                if lost_race {
                    Ok(false)
                } else {
                    Err(Self::store_err(err))
                }
            }
        }
    }

    #[instrument(skip(self, key))]
    async fn take_single_use(&self, key: &str) -> Result<bool> {
        assert!(!key.is_empty(), "single-use key must be non-empty");

        // Delete-and-inspect in one atomic call: ALL_OLD returns the deleted item, so
        // liveness of what this call removed is decided from its stored `expires_at`.
        // An absent key reports false; an expired one (TTL not yet fired) returns
        // attributes whose expiry has passed, which also reports false.
        //
        // The delete is conditioned on the item existing so that exactly one of N
        // racing consumers can remove it: the losers fail the condition instead of
        // relying on every store to hand ALL_OLD only to the first unconditional
        // delete (local emulators do not all guarantee that).
        let outcome = self
            .client
            .delete_item()
            .table_name(&self.table_name)
            .key("pk", AttributeValue::S(single_use_pk(key)))
            .key("sk", AttributeValue::S(schema::SINGLE_USE_SK.to_string()))
            .condition_expression("attribute_exists(pk)")
            .return_values(aws_sdk_dynamodb::types::ReturnValue::AllOld)
            .send()
            .await;

        let result = match outcome {
            Ok(result) => result,
            Err(err) => {
                let absent = matches!(
                    err.as_service_error(),
                    Some(aws_sdk_dynamodb::operation::delete_item::DeleteItemError::ConditionalCheckFailedException(_))
                );
                return if absent {
                    Ok(false)
                } else {
                    Err(Self::store_err(err))
                };
            }
        };

        match result.attributes {
            Some(item) => {
                // Re-validate the stored expiry (store reads never trust stored data),
                // then report liveness: an item whose expiry has passed but which TTL
                // has not yet reaped counts as absent.
                Ok(single_use_live(item_single_use_expiry(&item)?))
            }
            None => Ok(false),
        }
    }

    /// Strongly consistent `GetItem`. An expired record that TTL has not yet
    /// removed counts as absent, by the same comparison that lets
    /// `put_single_use` claim its key again ([`single_use_live`]).
    #[instrument(skip(self, key))]
    async fn single_use_exists(&self, key: &str) -> Result<bool> {
        assert!(!key.is_empty(), "single-use key must be non-empty");

        let result = self
            .client
            .get_item()
            .table_name(&self.table_name)
            .key("pk", AttributeValue::S(single_use_pk(key)))
            .key("sk", AttributeValue::S(schema::SINGLE_USE_SK.to_string()))
            .consistent_read(true)
            .send()
            .await
            .map_err(Self::store_err)?;
        match result.item {
            Some(item) => Ok(single_use_live(item_single_use_expiry(&item)?)),
            None => Ok(false),
        }
    }

    // ------------------------------------------------------------------
    // OAuth 2.1 transactions and authorization codes (contract: the
    // `SessionRepository` OA1–OA8 docs; conformance:
    // `oidc_exchange_test_utils::oauth21_contract`). Every read is a strongly
    // consistent primary-key GetItem (OA1); every transition is one
    // conditioned write evaluated against the caller's `now` (OA2, OA3).
    // ------------------------------------------------------------------

    /// Insert-only `PutItem` (OA6): `attribute_not_exists(pk)` refuses any
    /// existing row — live or expired-but-unreaped — as a store error.
    #[instrument(skip(self, tx), fields(tx_id = %tx.tx_id))]
    async fn put_auth_transaction(&self, tx: &AuthTransaction) -> Result<()> {
        assert!(!tx.tx_id.is_empty(), "put_auth_transaction: empty tx_id");

        let outcome = self
            .client
            .put_item()
            .table_name(&self.table_name)
            .set_item(Some(auth_tx_to_item(tx)))
            .condition_expression("attribute_not_exists(pk)")
            .send()
            .await;
        match outcome {
            Ok(_) => Ok(()),
            Err(err)
                if matches!(
                    err.as_service_error(),
                    Some(aws_sdk_dynamodb::operation::put_item::PutItemError::ConditionalCheckFailedException(_))
                ) =>
            {
                Err(Error::StoreError {
                    detail: "put_auth_transaction: a transaction already exists under this tx_id"
                        .to_string(),
                })
            }
            Err(err) => Err(Self::store_err(err)),
        }
    }

    /// One conditioned `UpdateItem` (OA3) moving `PendingUpstream` →
    /// `Exchanging` iff the stored `upstream_state_hash` matches and the row
    /// is unexpired, returning the row as it now stands (`ALL_NEW`). Every
    /// refusal is a failed condition and writes nothing.
    #[instrument(skip(self, upstream_state_hash), fields(tx_id))]
    async fn claim_auth_transaction_for_callback(
        &self,
        tx_id: &str,
        upstream_state_hash: &Secret<String>,
        now: Timestamp,
    ) -> Result<Option<AuthTransaction>> {
        let outcome = self
            .client
            .update_item()
            .table_name(&self.table_name)
            .key("pk", AttributeValue::S(auth_tx_pk(tx_id)))
            .key("sk", Self::auth_tx_key())
            .update_expression("SET #state = :exchanging")
            .condition_expression(
                "#state = :pending AND upstream_state_hash = :hash AND expires_at > :now",
            )
            .expression_attribute_names("#state", "state")
            .expression_attribute_values(
                ":pending",
                AttributeValue::S(AuthTransactionState::PendingUpstream.as_str().to_string()),
            )
            .expression_attribute_values(
                ":exchanging",
                AttributeValue::S(AuthTransactionState::Exchanging.as_str().to_string()),
            )
            .expression_attribute_values(
                ":hash",
                AttributeValue::S(upstream_state_hash.expose().clone()),
            )
            .expression_attribute_values(":now", epoch_precise_attribute(now))
            .return_values(aws_sdk_dynamodb::types::ReturnValue::AllNew)
            .send()
            .await;
        use aws_sdk_dynamodb::operation::update_item::UpdateItemError;
        match outcome {
            Ok(output) => {
                let item = output.attributes.ok_or_else(|| Error::StoreError {
                    detail: "claim_auth_transaction_for_callback: UpdateItem returned no \
                             attributes"
                        .to_string(),
                })?;
                Ok(Some(item_to_auth_tx(&item)?))
            }
            // A transaction conflict means the row is inside an in-flight
            // approval — which only ever targets an `AwaitingConsent` row, so
            // this claim's condition could not have held either.
            Err(err)
                if matches!(
                    err.as_service_error(),
                    Some(
                        UpdateItemError::ConditionalCheckFailedException(_)
                            | UpdateItemError::TransactionConflictException(_)
                    )
                ) =>
            {
                Ok(None)
            }
            Err(err) => Err(Self::store_err(err)),
        }
    }

    /// One conditioned `UpdateItem` (OA3) moving `Exchanging` →
    /// `AwaitingConsent` with the consent-time fields and the new deadline;
    /// native expiry (`ttl`) moves with `expires_at`. Absent optional profile
    /// fields are removed, so the row reads back exactly as requested.
    #[instrument(skip(self, email, display_name, nonce_hash), fields(tx_id, user_id))]
    async fn set_auth_transaction_awaiting_consent(
        &self,
        tx_id: &str,
        user_id: &str,
        email: Option<&str>,
        display_name: Option<&str>,
        nonce_hash: &Secret<String>,
        expires_at: Timestamp,
        now: Timestamp,
    ) -> Result<bool> {
        assert!(
            !user_id.is_empty(),
            "set_auth_transaction_awaiting_consent: empty user_id"
        );

        let mut set_clauses = vec![
            "#state = :awaiting",
            "user_id = :user",
            "nonce_hash = :nonce",
            "expires_at = :exp",
            "#ttl = :ttl",
        ];
        let mut remove_clauses = Vec::new();
        let mut values = HashMap::from([
            (
                ":exchanging".to_string(),
                AttributeValue::S(AuthTransactionState::Exchanging.as_str().to_string()),
            ),
            (
                ":awaiting".to_string(),
                AttributeValue::S(AuthTransactionState::AwaitingConsent.as_str().to_string()),
            ),
            (":user".to_string(), AttributeValue::S(user_id.to_string())),
            (
                ":nonce".to_string(),
                AttributeValue::S(nonce_hash.expose().clone()),
            ),
            (":exp".to_string(), epoch_precise_attribute(expires_at)),
            (":ttl".to_string(), epoch_ttl_attribute(expires_at)),
            (":now".to_string(), epoch_precise_attribute(now)),
        ]);
        for (attribute, clause, placeholder, value) in [
            ("email", "email = :email", ":email", email),
            (
                "display_name",
                "display_name = :display_name",
                ":display_name",
                display_name,
            ),
        ] {
            match value {
                Some(value) => {
                    set_clauses.push(clause);
                    values.insert(
                        placeholder.to_string(),
                        AttributeValue::S(value.to_string()),
                    );
                }
                None => remove_clauses.push(attribute),
            }
        }
        let mut update_expression = format!("SET {}", set_clauses.join(", "));
        if !remove_clauses.is_empty() {
            update_expression.push_str(&format!(" REMOVE {}", remove_clauses.join(", ")));
        }

        let outcome = self
            .client
            .update_item()
            .table_name(&self.table_name)
            .key("pk", AttributeValue::S(auth_tx_pk(tx_id)))
            .key("sk", Self::auth_tx_key())
            .update_expression(update_expression)
            .condition_expression("#state = :exchanging AND expires_at > :now")
            .expression_attribute_names("#state", "state")
            .expression_attribute_names("#ttl", "ttl")
            .set_expression_attribute_values(Some(values))
            .send()
            .await;
        use aws_sdk_dynamodb::operation::update_item::UpdateItemError;
        match outcome {
            Ok(_) => Ok(true),
            // As for the claim: a conflicting in-flight approval implies the
            // row is already `AwaitingConsent`, so this transition is refused.
            Err(err)
                if matches!(
                    err.as_service_error(),
                    Some(
                        UpdateItemError::ConditionalCheckFailedException(_)
                            | UpdateItemError::TransactionConflictException(_)
                    )
                ) =>
            {
                Ok(false)
            }
            Err(err) => Err(Self::store_err(err)),
        }
    }

    /// Strongly consistent `GetItem`, filtered in process on
    /// `AwaitingConsent` and `expires_at > now`. Read-only.
    #[instrument(skip(self), fields(tx_id))]
    async fn get_auth_transaction(
        &self,
        tx_id: &str,
        now: Timestamp,
    ) -> Result<Option<AuthTransaction>> {
        Ok(self
            .get_auth_tx_item(tx_id)
            .await?
            .filter(|tx| tx.state == AuthTransactionState::AwaitingConsent && tx.expires_at > now))
    }

    /// Strongly consistent read for steps 1–2 (state, expiry, constant-time
    /// nonce check), then one `TransactWriteItems` (OA4): the transaction's
    /// `Delete` conditioned on [`DECISION_CONDITION`], the code's insert-only
    /// `Put` (OA6), and the code's entry in its user's index. A cancelled
    /// delete (condition failed, or a
    /// conflict with a concurrent decision) is re-classified by a fresh
    /// strongly consistent read — normally `NotFoundOrExpired`, the loser's
    /// answer. A cancelled code insert with the delete's condition intact is
    /// an existing `code_hash`: a store error with neither effect applied.
    #[instrument(skip(self, nonce_hash, code), fields(tx_id))]
    async fn approve_auth_transaction(
        &self,
        tx_id: &str,
        nonce_hash: &Secret<String>,
        code: &AuthorizationCode,
        now: Timestamp,
    ) -> Result<AuthTxDecisionResult> {
        for attempt in 1..=OAUTH21_CAS_MAX_ATTEMPTS {
            Self::oauth21_backoff(attempt).await;
            let tx = match self.read_decision(tx_id, nonce_hash, now).await? {
                DecisionRead::Decidable(tx) => tx,
                DecisionRead::Settled(outcome) => return Ok(outcome),
            };

            let tx_delete = Delete::builder()
                .table_name(&self.table_name)
                .key("pk", AttributeValue::S(auth_tx_pk(tx_id)))
                .key("sk", Self::auth_tx_key())
                .condition_expression(DECISION_CONDITION)
                .expression_attribute_names("#state", "state")
                .set_expression_attribute_values(Some(Self::decision_condition_values(
                    nonce_hash, now,
                )))
                .build()
                .map_err(Self::store_err)?;
            let code_put = Put::builder()
                .table_name(&self.table_name)
                .set_item(Some(auth_code_to_item(code)))
                .condition_expression("attribute_not_exists(pk)")
                .build()
                .map_err(Self::store_err)?;
            let index_update = self.auth_code_index_update(code, now).await?;

            let outcome = self
                .client
                .transact_write_items()
                .transact_items(TransactWriteItem::builder().delete(tx_delete).build())
                .transact_items(TransactWriteItem::builder().put(code_put).build())
                .transact_items(TransactWriteItem::builder().update(index_update).build())
                .send()
                .await;
            let err = match outcome {
                // The delete's condition pins state, nonce, and deadline, and
                // an `AwaitingConsent` row is immutable until deleted, so the
                // row read above is exactly the row this call consumed.
                Ok(_) => return Ok(AuthTxDecisionResult::Applied(tx)),
                Err(err) => err,
            };
            let tx_reason = Self::cancellation_code(&err, 0);
            let code_reason = Self::cancellation_code(&err, 1);
            if matches!(
                tx_reason,
                Some(CONDITIONAL_CHECK_FAILED_CODE | TRANSACTION_CONFLICT_CODE)
            ) || code_reason == Some(TRANSACTION_CONFLICT_CODE)
                || Self::cancellation_code(&err, 2) == Some(TRANSACTION_CONFLICT_CODE)
            {
                // Lost (or collided in) a race on the transaction, or collided
                // with another approval by the same user: re-read.
                continue;
            }
            if code_reason == Some(CONDITIONAL_CHECK_FAILED_CODE) {
                return Err(Error::StoreError {
                    detail: "approve_auth_transaction: an authorization code already exists \
                             under this code_hash; neither effect applied"
                        .to_string(),
                });
            }
            return Err(Self::store_err(err));
        }
        Err(Error::StoreError {
            detail: format!(
                "approve_auth_transaction: still contested after {OAUTH21_CAS_MAX_ATTEMPTS} \
                 attempts"
            ),
        })
    }

    /// Strongly consistent read for steps 1–2, then one `DeleteItem`
    /// conditioned on [`DECISION_CONDITION`] returning the deleted row
    /// (`ALL_OLD`). A failed condition or conflict re-classifies through a
    /// fresh read, so concurrent denials yield exactly one `Applied`.
    #[instrument(skip(self, nonce_hash), fields(tx_id))]
    async fn deny_auth_transaction(
        &self,
        tx_id: &str,
        nonce_hash: &Secret<String>,
        now: Timestamp,
    ) -> Result<AuthTxDecisionResult> {
        use aws_sdk_dynamodb::operation::delete_item::DeleteItemError;
        for attempt in 1..=OAUTH21_CAS_MAX_ATTEMPTS {
            Self::oauth21_backoff(attempt).await;
            if let DecisionRead::Settled(outcome) =
                self.read_decision(tx_id, nonce_hash, now).await?
            {
                return Ok(outcome);
            }

            let outcome = self
                .client
                .delete_item()
                .table_name(&self.table_name)
                .key("pk", AttributeValue::S(auth_tx_pk(tx_id)))
                .key("sk", Self::auth_tx_key())
                .condition_expression(DECISION_CONDITION)
                .expression_attribute_names("#state", "state")
                .set_expression_attribute_values(Some(Self::decision_condition_values(
                    nonce_hash, now,
                )))
                .return_values(aws_sdk_dynamodb::types::ReturnValue::AllOld)
                .send()
                .await;
            match outcome {
                Ok(output) => {
                    let item = output.attributes.ok_or_else(|| Error::StoreError {
                        detail: "deny_auth_transaction: DeleteItem returned no attributes"
                            .to_string(),
                    })?;
                    return Ok(AuthTxDecisionResult::Applied(item_to_auth_tx(&item)?));
                }
                Err(err)
                    if matches!(
                        err.as_service_error(),
                        Some(
                            DeleteItemError::ConditionalCheckFailedException(_)
                                | DeleteItemError::TransactionConflictException(_)
                        )
                    ) =>
                {
                    continue;
                }
                Err(err) => return Err(Self::store_err(err)),
            }
        }
        Err(Error::StoreError {
            detail: format!(
                "deny_auth_transaction: still contested after {OAUTH21_CAS_MAX_ATTEMPTS} attempts"
            ),
        })
    }

    /// Unconditional `DeleteItem` on the transaction key: idempotent, and
    /// never touches `AUTH_CODE#` items.
    #[instrument(skip(self), fields(tx_id))]
    async fn delete_auth_transaction(&self, tx_id: &str) -> Result<()> {
        self.client
            .delete_item()
            .table_name(&self.table_name)
            .key("pk", AttributeValue::S(auth_tx_pk(tx_id)))
            .key("sk", Self::auth_tx_key())
            .send()
            .await
            .map_err(Self::store_err)?;
        Ok(())
    }

    /// One conditioned `UpdateItem` (OA3, OA5): iff the code exists, is
    /// unconsumed, and is before `expires_at`, set `consumed_at`, the
    /// extended `retain_until`, and the matching `ttl`, returning the row as
    /// it now stands. A failed condition is classified by a strongly
    /// consistent re-read: consumed and inside `retain_until` →
    /// `AlreadyConsumed`; absent or past its deadline → `NotFoundOrExpired`.
    #[instrument(skip(self, code_hash))]
    async fn consume_authorization_code(
        &self,
        code_hash: &Secret<String>,
        now: Timestamp,
        retain_until: Timestamp,
    ) -> Result<AuthCodeConsumeResult> {
        use aws_sdk_dynamodb::operation::update_item::UpdateItemError;
        let code_hash = code_hash.expose().as_str();
        for attempt in 1..=OAUTH21_CAS_MAX_ATTEMPTS {
            Self::oauth21_backoff(attempt).await;
            let outcome = self
                .client
                .update_item()
                .table_name(&self.table_name)
                .key("pk", AttributeValue::S(auth_code_pk(code_hash)))
                .key("sk", Self::auth_code_key())
                .update_expression(
                    "SET consumed_at = :consumed, retain_until = :retain, #ttl = :ttl",
                )
                .condition_expression(format!("{UNCONSUMED_CODE_CONDITION} AND expires_at > :now"))
                .expression_attribute_names("#ttl", "ttl")
                .expression_attribute_values(":consumed", AttributeValue::S(now.to_rfc3339()))
                .expression_attribute_values(":retain", epoch_precise_attribute(retain_until))
                .expression_attribute_values(":ttl", epoch_ttl_attribute(retain_until))
                .expression_attribute_values(":now", epoch_precise_attribute(now))
                .return_values(aws_sdk_dynamodb::types::ReturnValue::AllNew)
                .send()
                .await;
            match outcome {
                Ok(output) => {
                    let item = output.attributes.ok_or_else(|| Error::StoreError {
                        detail: "consume_authorization_code: UpdateItem returned no attributes"
                            .to_string(),
                    })?;
                    return Ok(AuthCodeConsumeResult::Consumed(item_to_auth_code(&item)?));
                }
                Err(err)
                    if matches!(
                        err.as_service_error(),
                        Some(
                            UpdateItemError::ConditionalCheckFailedException(_)
                                | UpdateItemError::TransactionConflictException(_)
                        )
                    ) => {}
                Err(err) => return Err(Self::store_err(err)),
            }

            // The redemption was refused: classify against the row as it now
            // stands. Nothing has been written.
            match self.get_auth_code_item(code_hash).await? {
                None => return Ok(AuthCodeConsumeResult::NotFoundOrExpired),
                Some(code) if code.consumed_at.is_some() => {
                    if code.retain_until > now {
                        return Ok(AuthCodeConsumeResult::AlreadyConsumed {
                            family_id: code.family_id,
                            user_id: code.user_id,
                            client_id: code.client_id,
                            resource: code.resource,
                            scopes: code.scopes,
                        });
                    }
                    return Ok(AuthCodeConsumeResult::NotFoundOrExpired);
                }
                Some(code) if code.expires_at <= now => {
                    return Ok(AuthCodeConsumeResult::NotFoundOrExpired);
                }
                // Unconsumed and live: the refusal was a conflict with the
                // code's own in-flight insert. Retry the redemption.
                Some(_) => {}
            }
        }
        Err(Error::StoreError {
            detail: format!(
                "consume_authorization_code: still contested after {OAUTH21_CAS_MAX_ATTEMPTS} \
                 attempts"
            ),
        })
    }

    /// Strongly consistent read of the user's code index, then of each code
    /// that the listing can want. A code is only ever consumed before it
    /// expires, so the `expires_at` in the index rules out the others.
    #[instrument(skip(self), fields(user_id))]
    async fn list_authorization_codes(
        &self,
        user_id: &str,
        since: Timestamp,
    ) -> Result<Vec<AuthorizationCode>> {
        let mut codes = Vec::new();
        for (code_hash, expires_at) in self.get_auth_code_index(user_id).await? {
            if expires_at <= since {
                continue;
            }
            // Absent once cancelled or swept.
            if let Some(code) = self.get_auth_code_item(&code_hash).await? {
                if code.pending_since(since) {
                    codes.push(code);
                }
            }
        }
        Ok(codes)
    }

    /// One `DeleteItem` (OA8), conditioned on the code existing and being
    /// unconsumed. The index entry stays until it is outdated.
    #[instrument(skip(self, code_hash))]
    async fn cancel_authorization_code(&self, code_hash: &Secret<String>) -> Result<bool> {
        use aws_sdk_dynamodb::operation::delete_item::DeleteItemError;
        for attempt in 1..=OAUTH21_CAS_MAX_ATTEMPTS {
            Self::oauth21_backoff(attempt).await;
            let outcome = self
                .client
                .delete_item()
                .table_name(&self.table_name)
                .key("pk", AttributeValue::S(auth_code_pk(code_hash.expose())))
                .key("sk", Self::auth_code_key())
                .condition_expression(UNCONSUMED_CODE_CONDITION)
                .send()
                .await;
            let Err(err) = outcome else { return Ok(true) };
            match err.as_service_error() {
                Some(DeleteItemError::ConditionalCheckFailedException(_)) => return Ok(false),
                // The transaction that inserts the code is still settling.
                Some(DeleteItemError::TransactionConflictException(_)) => {}
                _ => return Err(Self::store_err(err)),
            }
        }
        Err(Error::StoreError {
            detail: format!(
                "cancel_authorization_code: still contested after {OAUTH21_CAS_MAX_ATTEMPTS} \
                 attempts"
            ),
        })
    }

    /// One `UpdateItem` (OA8), conditioned on the code existing, being
    /// unconsumed, and still holding exactly `expected_scopes`.
    #[instrument(skip(self, code_hash, expected_scopes, new_scopes))]
    async fn update_authorization_code_scopes(
        &self,
        code_hash: &Secret<String>,
        expected_scopes: &[String],
        new_scopes: &[String],
    ) -> Result<bool> {
        use aws_sdk_dynamodb::operation::update_item::UpdateItemError;
        for attempt in 1..=OAUTH21_CAS_MAX_ATTEMPTS {
            Self::oauth21_backoff(attempt).await;
            let outcome = self
                .client
                .update_item()
                .table_name(&self.table_name)
                .key("pk", AttributeValue::S(auth_code_pk(code_hash.expose())))
                .key("sk", Self::auth_code_key())
                .update_expression("SET #scopes = :new")
                .condition_expression(format!("{UNCONSUMED_CODE_CONDITION} AND #scopes = :scopes"))
                .expression_attribute_names("#scopes", "scopes")
                .expression_attribute_values(":new", scopes_attribute(new_scopes))
                .expression_attribute_values(":scopes", scopes_attribute(expected_scopes))
                .send()
                .await;
            let Err(err) = outcome else { return Ok(true) };
            match err.as_service_error() {
                Some(UpdateItemError::ConditionalCheckFailedException(_)) => return Ok(false),
                Some(UpdateItemError::TransactionConflictException(_)) => {}
                _ => return Err(Self::store_err(err)),
            }
        }
        Err(Error::StoreError {
            detail: format!(
                "update_authorization_code_scopes: still contested after \
                 {OAUTH21_CAS_MAX_ATTEMPTS} attempts"
            ),
        })
    }
}

// ---------------------------------------------------------------------------
// Unit tests for the BatchWriteItem retry helper (no DynamoDB emulator required)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod contention_tests {
    use super::*;
    use aws_sdk_dynamodb::error::SdkError;
    use aws_sdk_dynamodb::types::error::TransactionCanceledException;
    use aws_sdk_dynamodb::types::CancellationReason;

    fn cancelled(codes: &[&str]) -> SdkError<TransactWriteItemsError> {
        let mut builder = TransactionCanceledException::builder();
        for code in codes {
            builder =
                builder.cancellation_reasons(CancellationReason::builder().code(*code).build());
        }
        SdkError::service_error(
            TransactWriteItemsError::TransactionCanceledException(builder.build()),
            aws_sdk_dynamodb::config::http::HttpResponse::new(
                400u16.try_into().expect("status"),
                aws_smithy_types::body::SdkBody::empty(),
            ),
        )
    }

    /// `rotate_refresh_token` retries a transaction refused for colliding
    /// with another in-flight write, on whichever statement the collision is
    /// reported; a failed condition is never mistaken for contention.
    #[test]
    fn transaction_conflict_on_any_statement_is_contention() {
        assert!(DynamoRepository::transaction_contended(&cancelled(&[
            "None",
            "None",
            "None",
            TRANSACTION_CONFLICT_CODE
        ])));
        assert!(DynamoRepository::transaction_contended(&cancelled(&[
            TRANSACTION_CONFLICT_CODE,
            "None"
        ])));
        let condition = cancelled(&[CONDITIONAL_CHECK_FAILED_CODE, "None"]);
        assert!(!DynamoRepository::transaction_contended(&condition));
        assert!(DynamoRepository::lost_race_reason(&condition, 0));
    }
}

#[cfg(test)]
mod retry_tests {
    use oidc_exchange_core::time::Timestamp;
    use std::cell::Cell;

    use aws_sdk_dynamodb::types::{AttributeValue, DeleteRequest, WriteRequest};

    use super::{drain_unprocessed, BATCH_WRITE_MAX_ATTEMPTS};
    use oidc_exchange_core::error::Error;

    fn write_request(id: &str) -> WriteRequest {
        WriteRequest::builder()
            .delete_request(
                DeleteRequest::builder()
                    .key("pk", AttributeValue::S(format!("SESSION#{id}")))
                    .key("sk", AttributeValue::S("SESSION".to_string()))
                    .build()
                    .expect("valid delete request"),
            )
            .build()
    }

    /// A fake client that reports the last `unprocessed_after` items of a batch as
    /// `unprocessed_items` for its first `attempts_before_drain - 1` calls, then reports the
    /// whole batch as processed (an empty vec) from that attempt onward.
    fn flaky_submit(
        attempts_before_drain: u32,
        calls: &Cell<u32>,
    ) -> impl FnMut(
        Vec<WriteRequest>,
    ) -> std::future::Ready<oidc_exchange_core::error::Result<Vec<WriteRequest>>>
           + '_ {
        move |pending| {
            let attempt = calls.get() + 1;
            calls.set(attempt);
            let outcome = if attempt < attempts_before_drain {
                // Only the last item in the batch is still unprocessed.
                pending.into_iter().rev().take(1).collect()
            } else {
                Vec::new()
            };
            std::future::ready(Ok(outcome))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn drains_within_budget_and_reports_true_deleted_count() {
        let requests = vec![write_request("a"), write_request("b"), write_request("c")];
        let submitted = requests.len() as u64;

        let calls = Cell::new(0u32);
        let attempts_before_drain = 4u32;
        assert!(
            attempts_before_drain <= BATCH_WRITE_MAX_ATTEMPTS,
            "test setup must fit inside the retry budget"
        );

        let result = drain_unprocessed(requests, flaky_submit(attempts_before_drain, &calls)).await;

        assert_eq!(
            result.expect("retry loop should drain within the budget"),
            submitted,
            "should report every originally submitted item as deleted"
        );
        assert_eq!(
            calls.get(),
            attempts_before_drain,
            "should stop retrying as soon as the batch drains, not keep spinning"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn errors_when_retry_budget_is_exhausted_without_draining() {
        let requests = vec![write_request("a")];

        // Every submission reports the item as still unprocessed — it never drains.
        let result = drain_unprocessed(requests, |pending| std::future::ready(Ok(pending))).await;

        match result {
            Err(Error::StoreError { detail }) => {
                assert!(
                    detail.contains("unprocessed"),
                    "error should explain the batch never drained: {detail}"
                );
            }
            other => panic!("expected Error::StoreError on budget exhaustion, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn empty_batch_is_a_no_op() {
        let calls = Cell::new(0u32);
        let result = drain_unprocessed(Vec::new(), |pending| {
            calls.set(calls.get() + 1);
            std::future::ready(Ok(pending))
        })
        .await;

        assert_eq!(result.expect("empty batch should succeed"), 0);
        assert_eq!(calls.get(), 0, "an empty batch should never call submit");
    }

    // -----------------------------------------------------------------------
    // `retry_on_version_conflict` (update_user's retry driver)
    // -----------------------------------------------------------------------

    use super::{
        counter_bucket, retry_on_version_conflict, ClampWarnings, COUNTER_CLAMP_WARNING_INTERVAL,
        UPDATE_MAX_ATTEMPTS,
    };
    use oidc_exchange_core::domain::{User, UserStatus};
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::{Duration, Instant};

    /// A counter bucket that is below zero (a status change of a user the
    /// counters never counted) or not a whole number is reported as unusable
    /// with what was stored, never as an error that would fail every stats
    /// request. A value that is not a number is reported by its type only.
    #[test]
    fn counter_bucket_reports_negative_and_malformed_values() {
        let n = |s: &str| AttributeValue::N(s.to_string());
        let observed = |value: &AttributeValue| {
            counter_bucket(Some(value))
                .expect_err("the bucket is not a count")
                .observed
        };
        assert_eq!(counter_bucket(None), Ok(0));
        assert_eq!(counter_bucket(Some(&n("0"))), Ok(0));
        assert_eq!(counter_bucket(Some(&n("42"))), Ok(42));
        assert_eq!(
            counter_bucket(Some(&n("18446744073709551615"))),
            Ok(u64::MAX)
        );
        assert_eq!(observed(&n("-1")), "-1");
        assert_eq!(observed(&n("-3")), "-3");
        assert_eq!(observed(&n("2.5")), "2.5");
        assert_eq!(observed(&n("18446744073709551616")), "18446744073709551616");
        let hand_written = "x".repeat(10_000);
        let reported = observed(&AttributeValue::S(hand_written.clone()));
        assert_eq!(reported, "a value of type S");
        assert!(!reported.contains(&hand_written));
    }

    /// A bucket that stays unusable is warned about when it is first read,
    /// when its stored value changes, and once an interval after that: not on
    /// every stats request.
    #[test]
    fn clamp_warning_is_not_repeated_on_every_read() {
        let warnings = ClampWarnings::default();
        let start = Instant::now();
        let just_inside = start + COUNTER_CLAMP_WARNING_INTERVAL - Duration::from_secs(1);
        let at_interval = start + COUNTER_CLAMP_WARNING_INTERVAL;

        assert!(warnings.due("active", "-2", start), "first read warns");
        assert!(!warnings.due("active", "-2", start));
        assert!(!warnings.due("active", "-2", just_inside));
        assert!(
            warnings.due("suspended", "-2", just_inside),
            "each bucket is tracked on its own"
        );
        assert!(
            warnings.due("active", "-3", just_inside),
            "a changed value warns"
        );
        assert!(!warnings.due("active", "-3", just_inside));
        assert!(
            warnings.due(
                "suspended",
                "-2",
                just_inside + COUNTER_CLAMP_WARNING_INTERVAL
            ),
            "an unchanged value warns again after the interval"
        );
        assert!(warnings.due("active", "-2", at_interval));

        // A bucket that held a count in between is new when it goes wrong again.
        warnings.usable("active");
        assert!(warnings.due("active", "-2", at_interval));
    }

    /// Negative-space: when every attempt's version-conditioned write loses the race (the
    /// item's `version` "keeps changing" out from under it), `retry_on_version_conflict`
    /// must exhaust `UPDATE_MAX_ATTEMPTS` and return `Error::Conflict` — not loop unbounded
    /// or silently report success. Mirrors [`errors_when_retry_budget_is_exhausted_without_draining`]'s
    /// technique for `drain_unprocessed`: inject a closure that always reports a conflict so
    /// budget exhaustion is deterministically testable without a live, racing table.
    #[tokio::test]
    async fn retry_on_version_conflict_errors_when_every_attempt_conflicts() {
        let calls = AtomicU32::new(0);

        let result = retry_on_version_conflict("usr_relentless", |attempt_number| {
            calls.fetch_add(1, Ordering::Relaxed);
            assert!(
                (1..=UPDATE_MAX_ATTEMPTS).contains(&attempt_number),
                "attempt numbers should stay within the bound"
            );
            std::future::ready(Ok(None))
        })
        .await;

        match result {
            Err(Error::Conflict { detail }) => {
                assert!(
                    detail.contains("usr_relentless") && detail.contains("exhausted"),
                    "error should name the user and explain budget exhaustion: {detail}"
                );
            }
            other => panic!("expected Error::Conflict on retry-budget exhaustion, got {other:?}"),
        }
        assert_eq!(
            calls.load(Ordering::Relaxed),
            UPDATE_MAX_ATTEMPTS,
            "should make exactly UPDATE_MAX_ATTEMPTS attempts, no more and no fewer"
        );
    }

    /// The mirror-image happy path: a conflict on the first attempts must not abort the
    /// retry — it should keep trying and return the eventual success once the write stops
    /// losing the race, well within the budget.
    #[tokio::test]
    async fn retry_on_version_conflict_succeeds_once_a_later_attempt_wins() {
        let calls = AtomicU32::new(0);
        let winning_attempt = 3u32;

        let result = retry_on_version_conflict("usr_eventually_wins", |attempt_number| {
            calls.fetch_add(1, Ordering::Relaxed);
            std::future::ready(if attempt_number == winning_attempt {
                Ok(Some(User {
                    id: "usr_eventually_wins".to_string(),
                    external_id: "google|eventual".to_string(),
                    provider: "google".to_string(),
                    email: None,
                    display_name: None,
                    metadata: std::collections::HashMap::new(),
                    claims: std::collections::HashMap::new(),
                    status: UserStatus::Active,
                    version: attempt_number as u64 + 1,
                    created_at: Timestamp::now(),
                    updated_at: Timestamp::now(),
                }))
            } else {
                Ok(None)
            })
        })
        .await
        .expect("should eventually succeed within the budget");

        assert_eq!(result.id, "usr_eventually_wins");
        assert_eq!(
            calls.load(Ordering::Relaxed),
            winning_attempt,
            "should stop retrying as soon as an attempt succeeds, not keep spinning"
        );
    }
}

// ---------------------------------------------------------------------------
// Integration tests (require a DynamoDB emulator: floci, see `aws_test_endpoint`)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use aws_sdk_dynamodb::types::{
        AttributeDefinition, GlobalSecondaryIndex, KeySchemaElement, KeyType, Projection,
        ProjectionType, ProvisionedThroughput, PutRequest, ScalarAttributeType,
    };
    use oidc_exchange_core::time::SignedDuration;
    use oidc_exchange_test_utils::{
        grace_contract, refresh_contract, revoke_contract, user_status_contract,
    };

    /// Reuse-retention window used by every test repository: one hour — short
    /// enough that deadline arithmetic stays inside a test's lifetime, and
    /// positive per the constructor's precondition.
    const TEST_REUSE_RETENTION_SECS: u64 = 3600;

    /// Name of the global secondary index the test tables create, as a table
    /// from an earlier deployment may have it. No code path reads it (listings
    /// and revocations enumerate the user-item roster), and no item this
    /// version writes carries its keys.
    const GSI1_NAME: &str = "GSI1";

    /// Endpoint of the AWS emulator the `#[ignore]`d tests run against:
    /// `AWS_TEST_ENDPOINT`, defaulting to a local floci
    /// (`docker run -p 4566:4566 floci/floci`).
    fn aws_test_endpoint() -> String {
        std::env::var("AWS_TEST_ENDPOINT").unwrap_or_else(|_| "http://localhost:4566".to_string())
    }

    async fn create_test_client() -> aws_sdk_dynamodb::Client {
        let config = aws_config::defaults(aws_config::BehaviorVersion::latest())
            .endpoint_url(aws_test_endpoint())
            .region(aws_config::Region::new("us-east-1"))
            .credentials_provider(aws_sdk_dynamodb::config::Credentials::new(
                "fakeAccessKey",
                "fakeSecretKey",
                None,
                None,
                "test",
            ))
            .load()
            .await;

        aws_sdk_dynamodb::Client::new(&config)
    }

    async fn create_test_table(client: &aws_sdk_dynamodb::Client, table_name: &str) {
        // Delete if exists (ignore errors)
        let _ = client.delete_table().table_name(table_name).send().await;

        client
            .create_table()
            .table_name(table_name)
            .attribute_definitions(
                AttributeDefinition::builder()
                    .attribute_name("pk")
                    .attribute_type(ScalarAttributeType::S)
                    .build()
                    .unwrap(),
            )
            .attribute_definitions(
                AttributeDefinition::builder()
                    .attribute_name("sk")
                    .attribute_type(ScalarAttributeType::S)
                    .build()
                    .unwrap(),
            )
            .attribute_definitions(
                AttributeDefinition::builder()
                    .attribute_name("GSI1pk")
                    .attribute_type(ScalarAttributeType::S)
                    .build()
                    .unwrap(),
            )
            .attribute_definitions(
                AttributeDefinition::builder()
                    .attribute_name("GSI1sk")
                    .attribute_type(ScalarAttributeType::S)
                    .build()
                    .unwrap(),
            )
            .key_schema(
                KeySchemaElement::builder()
                    .attribute_name("pk")
                    .key_type(KeyType::Hash)
                    .build()
                    .unwrap(),
            )
            .key_schema(
                KeySchemaElement::builder()
                    .attribute_name("sk")
                    .key_type(KeyType::Range)
                    .build()
                    .unwrap(),
            )
            .global_secondary_indexes(
                GlobalSecondaryIndex::builder()
                    .index_name(GSI1_NAME)
                    .key_schema(
                        KeySchemaElement::builder()
                            .attribute_name("GSI1pk")
                            .key_type(KeyType::Hash)
                            .build()
                            .unwrap(),
                    )
                    .key_schema(
                        KeySchemaElement::builder()
                            .attribute_name("GSI1sk")
                            .key_type(KeyType::Range)
                            .build()
                            .unwrap(),
                    )
                    .projection(
                        Projection::builder()
                            .projection_type(ProjectionType::All)
                            .build(),
                    )
                    .provisioned_throughput(
                        ProvisionedThroughput::builder()
                            .read_capacity_units(5)
                            .write_capacity_units(5)
                            .build()
                            .unwrap(),
                    )
                    .build()
                    .unwrap(),
            )
            .provisioned_throughput(
                ProvisionedThroughput::builder()
                    .read_capacity_units(5)
                    .write_capacity_units(5)
                    .build()
                    .unwrap(),
            )
            .send()
            .await
            .expect("failed to create test table");
    }

    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn dynamo_repository_crud() {
        let table_name = "oidc-exchange-test";
        let client = create_test_client().await;
        create_test_table(&client, table_name).await;

        let repo = DynamoRepository::new(
            client.clone(),
            table_name.to_string(),
            TEST_REUSE_RETENTION_SECS,
        );

        // --- User CRUD ---

        // Create user
        let new_user = NewUser {
            external_id: "google|user123".to_string(),
            provider: "google".to_string(),
            email: Some("alice@example.com".to_string()),
            display_name: Some("Alice".to_string()),
        };
        let created = repo.create_user(&new_user).await.expect("create_user");
        assert!(created.id.starts_with("usr_"));
        assert_eq!(created.external_id, "google|user123");
        assert_eq!(created.provider, "google");
        assert_eq!(created.email.as_deref(), Some("alice@example.com"));
        assert_eq!(created.status, UserStatus::Active);
        assert_eq!(created.version, INITIAL_USER_VERSION);

        // Get user by ID
        let fetched = repo
            .get_user_by_id(&created.id)
            .await
            .expect("get_user_by_id")
            .expect("user should exist");
        assert_eq!(fetched.id, created.id);
        assert_eq!(fetched.external_id, "google|user123");
        assert_eq!(fetched.version, created.version);

        // Get user by external ID
        let fetched_ext = repo
            .get_user_by_external_id("google|user123", "google")
            .await
            .expect("get_user_by_external_id")
            .expect("user should exist");
        assert_eq!(fetched_ext.id, created.id);

        // Get non-existent user
        let none = repo
            .get_user_by_id("usr_nonexistent")
            .await
            .expect("get_user_by_id");
        assert!(none.is_none());

        // Update user
        let patch = UserPatch {
            email: Some("alice-new@example.com".to_string()),
            display_name: None,
            metadata: Some({
                let mut m = HashMap::new();
                m.insert(
                    "key".to_string(),
                    serde_json::Value::String("val".to_string()),
                );
                m
            }),
            claims: None,
            status: None,
        };
        let updated = repo
            .update_user(&created.id, &patch)
            .await
            .expect("update_user");
        assert_eq!(updated.email.as_deref(), Some("alice-new@example.com"));
        assert_eq!(
            updated.metadata.get("key"),
            Some(&serde_json::Value::String("val".to_string()))
        );

        // Delete user (soft delete)
        repo.delete_user(&created.id).await.expect("delete_user");
        let deleted = repo
            .get_user_by_id(&created.id)
            .await
            .expect("get_user_by_id")
            .expect("user should still exist");
        assert_eq!(deleted.status, UserStatus::Deleted);

        // --- Session CRUD ---

        let now = Timestamp::now();
        let session = Session {
            user_id: created.id.clone(),
            refresh_token_hash: Secret::new("hash_abc123".to_string()),
            family_id: "fam_0000000000000000000000000a".to_string(),
            generation: 0,
            provider: "google".to_string(),
            expires_at: now + SignedDuration::from_hours(24),
            rotated_at: None,
            device_id: Some("device-1".to_string()),
            user_agent: Some("test-agent".to_string()),
            ip_address: Some("10.0.0.1".to_string()),
            location: None,
            created_at: now,
            session_kind: Default::default(),
            audience: String::new(),
            client_id: None,
            client_name: None,
            scopes: Vec::new(),
        };

        // Store session
        repo.store_refresh_token(&session)
            .await
            .expect("store_refresh_token");

        // Get session
        let fetched_session = repo
            .get_session_by_refresh_token(&Secret::new("hash_abc123".to_string()))
            .await
            .expect("get_session_by_refresh_token")
            .expect("session should exist");
        assert_eq!(fetched_session.user_id, created.id);
        assert!(
            fetched_session.refresh_token_hash == Secret::new("hash_abc123".to_string()),
            "fetched digest must match the stored one"
        );
        assert_eq!(fetched_session.device_id.as_deref(), Some("device-1"));

        // Get non-existent session
        let none = repo
            .get_session_by_refresh_token(&Secret::new("hash_nonexistent".to_string()))
            .await
            .expect("get_session_by_refresh_token");
        assert!(none.is_none());

        // Store a second session for the same user
        let session2 = Session {
            user_id: created.id.clone(),
            refresh_token_hash: Secret::new("hash_def456".to_string()),
            family_id: "fam_0000000000000000000000000b".to_string(),
            generation: 0,
            provider: "google".to_string(),
            expires_at: now + SignedDuration::from_hours(24),
            rotated_at: None,
            device_id: None,
            user_agent: None,
            ip_address: None,
            location: None,
            created_at: now,
            session_kind: Default::default(),
            audience: String::new(),
            client_id: None,
            client_name: None,
            scopes: Vec::new(),
        };
        repo.store_refresh_token(&session2)
            .await
            .expect("store second session");

        // Revoke single session
        repo.revoke_session(&Secret::new("hash_abc123".to_string()))
            .await
            .expect("revoke_session");
        let revoked = repo
            .get_session_by_refresh_token(&Secret::new("hash_abc123".to_string()))
            .await
            .expect("get after revoke");
        assert!(revoked.is_none());

        // The other session should still exist
        let still_exists = repo
            .get_session_by_refresh_token(&Secret::new("hash_def456".to_string()))
            .await
            .expect("get other session");
        assert!(still_exists.is_some());

        // Revoke all user sessions
        // First re-create the first session
        repo.store_refresh_token(&session)
            .await
            .expect("re-store session");

        repo.revoke_all_user_sessions(&created.id)
            .await
            .expect("revoke_all_user_sessions");

        let s1 = repo
            .get_session_by_refresh_token(&Secret::new("hash_abc123".to_string()))
            .await
            .expect("get after revoke_all");
        let s2 = repo
            .get_session_by_refresh_token(&Secret::new("hash_def456".to_string()))
            .await
            .expect("get after revoke_all");
        assert!(s1.is_none());
        assert!(s2.is_none());

        // Clean up
        let _ = client.delete_table().table_name(table_name).send().await;
    }

    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn create_user_writes_profile_and_guard_items() {
        let table_name = "oidc-exchange-test-guard-write";
        let client = create_test_client().await;
        create_test_table(&client, table_name).await;

        let repo = DynamoRepository::new(
            client.clone(),
            table_name.to_string(),
            TEST_REUSE_RETENTION_SECS,
        );

        let new_user = NewUser {
            external_id: "google|guard_write_test".to_string(),
            provider: "google".to_string(),
            email: Some("guard_write@example.com".to_string()),
            display_name: None,
        };
        let created = repo.create_user(&new_user).await.expect("create_user");

        // The profile item exists under USER#<id> / PROFILE.
        let profile = client
            .get_item()
            .table_name(table_name)
            .key("pk", AttributeValue::S(format!("USER#{}", created.id)))
            .key("sk", AttributeValue::S("PROFILE".to_string()))
            .send()
            .await
            .expect("get profile item")
            .item
            .expect("profile item should exist");
        assert_eq!(
            profile.get("id").and_then(|v| v.as_s().ok()),
            Some(&created.id)
        );

        // The uniqueness-guard item exists under EXT#<provider>#<external_id> / UNIQUE and
        // carries the same user_id as the profile item just written.
        let guard = client
            .get_item()
            .table_name(table_name)
            .key(
                "pk",
                AttributeValue::S("EXT#google#google|guard_write_test".to_string()),
            )
            .key("sk", AttributeValue::S("UNIQUE".to_string()))
            .send()
            .await
            .expect("get guard item")
            .item
            .expect("guard item should exist");
        assert_eq!(
            guard.get("user_id").and_then(|v| v.as_s().ok()),
            Some(&created.id),
            "guard item should carry the owning user_id"
        );

        // Clean up
        let _ = client.delete_table().table_name(table_name).send().await;
    }

    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn concurrent_create_user_same_identity_yields_one_user_and_one_conflict() {
        let table_name = "oidc-exchange-test-guard-conflict";
        let client = create_test_client().await;
        create_test_table(&client, table_name).await;

        let new_user = NewUser {
            external_id: "google|guard_conflict_test".to_string(),
            provider: "google".to_string(),
            email: Some("guard_conflict@example.com".to_string()),
            display_name: None,
        };

        let repo_a = DynamoRepository::new(
            client.clone(),
            table_name.to_string(),
            TEST_REUSE_RETENTION_SECS,
        );
        let repo_b = DynamoRepository::new(
            client.clone(),
            table_name.to_string(),
            TEST_REUSE_RETENTION_SECS,
        );
        let user_a = new_user.clone();
        let user_b = new_user.clone();

        // Race two create_user calls for the same (provider, external_id) so the guard's
        // `attribute_not_exists(pk)` condition decides exactly one winner.
        let (result_a, result_b) = tokio::join!(
            tokio::spawn(async move { repo_a.create_user(&user_a).await }),
            tokio::spawn(async move { repo_b.create_user(&user_b).await })
        );
        let result_a = result_a.expect("task a should not panic");
        let result_b = result_b.expect("task b should not panic");

        let outcomes = [result_a, result_b];
        let successes: Vec<_> = outcomes.iter().filter(|r| r.is_ok()).collect();
        let conflicts: Vec<_> = outcomes
            .iter()
            .filter(|r| matches!(r, Err(Error::Conflict { .. })))
            .collect();

        assert_eq!(
            successes.len(),
            1,
            "exactly one racer should create the user"
        );
        assert_eq!(
            conflicts.len(),
            1,
            "exactly one racer should lose to the guard's condition with Conflict"
        );

        let winner = successes[0].as_ref().expect("checked is_ok above");
        assert_eq!(winner.external_id, "google|guard_conflict_test");
        if let Err(Error::Conflict { detail }) = conflicts[0] {
            assert!(
                !detail.is_empty(),
                "Conflict detail should describe the collision"
            );
        }

        // The persisted guard item points at the single winner, not the loser.
        let guard = client
            .get_item()
            .table_name(table_name)
            .key(
                "pk",
                AttributeValue::S("EXT#google#google|guard_conflict_test".to_string()),
            )
            .key("sk", AttributeValue::S("UNIQUE".to_string()))
            .send()
            .await
            .expect("get guard item")
            .item
            .expect("guard item should exist after the race resolves");
        assert_eq!(
            guard.get("user_id").and_then(|v| v.as_s().ok()),
            Some(&winner.id),
            "guard item should carry the winning racer's user_id"
        );

        // Counter integrity under conditional failure: the losing racer's
        // cancelled transaction must not have moved STATS#USERS — one live
        // user means exactly one counted user.
        let repo_after = DynamoRepository::new(client.clone(), table_name.to_string(), 60);
        let counts = repo_after
            .count_by_status()
            .await
            .expect("count_by_status after the create race");
        assert_eq!(
            counts.get("active"),
            Some(&1),
            "the losing create's conditional failure must not double-count"
        );
        assert_eq!(counts.get("deleted").copied().unwrap_or(0), 0);
        assert_eq!(counts.get("suspended").copied().unwrap_or(0), 0);

        // Clean up
        let _ = client.delete_table().table_name(table_name).send().await;
    }

    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn create_user_non_conditional_failure_maps_to_store_error() {
        // Point the repository at a table that was never created, so `TransactWriteItems`
        // fails with `ResourceNotFoundException` — a transaction failure that is not a
        // conditional-check cancellation — and must map to `StoreError`, not `Conflict`.
        let client = create_test_client().await;
        let repo = DynamoRepository::new(
            client,
            "oidc-exchange-test-nonexistent".to_string(),
            TEST_REUSE_RETENTION_SECS,
        );

        let new_user = NewUser {
            external_id: "google|guard_store_error_test".to_string(),
            provider: "google".to_string(),
            email: None,
            display_name: None,
        };

        let err = repo
            .create_user(&new_user)
            .await
            .expect_err("create_user against a missing table should fail");

        match err {
            Error::StoreError { detail } => {
                assert!(!detail.is_empty(), "StoreError detail should not be empty");
            }
            other => panic!("expected Error::StoreError, got {other:?}"),
        }
    }

    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn backfill_writes_guards_for_legacy_users_and_is_idempotent() {
        let table_name = "oidc-exchange-test-guard-backfill";
        let client = create_test_client().await;
        create_test_table(&client, table_name).await;

        let repo = DynamoRepository::new(
            client.clone(),
            table_name.to_string(),
            TEST_REUSE_RETENTION_SECS,
        );

        // Simulate a user written before the guard existed: a profile item written
        // directly, bypassing `create_user`'s transactional guard write.
        let now = Timestamp::now();
        let legacy_user = User {
            id: "usr_legacy_backfill".to_string(),
            external_id: "google|legacy_backfill_test".to_string(),
            provider: "google".to_string(),
            email: None,
            display_name: None,
            metadata: HashMap::new(),
            claims: HashMap::new(),
            status: UserStatus::Active,
            version: INITIAL_USER_VERSION,
            created_at: now,
            updated_at: now,
        };
        client
            .put_item()
            .table_name(table_name)
            .set_item(Some(user_to_item(&legacy_user)))
            .send()
            .await
            .expect("write legacy profile item without a guard");

        // A user created through the normal path already carries a guard; the backfill
        // must not double-write or error on it.
        let created = repo
            .create_user(&NewUser {
                external_id: "google|backfill_already_guarded".to_string(),
                provider: "google".to_string(),
                email: None,
                display_name: None,
            })
            .await
            .expect("create_user");

        let first_run = repo
            .backfill_uniqueness_guards()
            .await
            .expect("first backfill run");
        assert_eq!(
            first_run, 1,
            "backfill should write exactly one guard, for the legacy user only"
        );

        let guard = client
            .get_item()
            .table_name(table_name)
            .key(
                "pk",
                AttributeValue::S("EXT#google#google|legacy_backfill_test".to_string()),
            )
            .key("sk", AttributeValue::S("UNIQUE".to_string()))
            .send()
            .await
            .expect("get backfilled guard item")
            .item
            .expect("backfilled guard item should exist");
        assert_eq!(
            guard.get("user_id").and_then(|v| v.as_s().ok()),
            Some(&legacy_user.id),
            "backfilled guard should carry the legacy user's id"
        );

        // Re-running is a no-op: every user now has a guard, so nothing new is written.
        let second_run = repo
            .backfill_uniqueness_guards()
            .await
            .expect("second backfill run should be idempotent");
        assert_eq!(
            second_run, 0,
            "re-running backfill should write nothing new"
        );

        // The already-guarded user's original guard is untouched (still points at its
        // own id, not overwritten by anything from the backfill pass).
        let untouched_guard = client
            .get_item()
            .table_name(table_name)
            .key(
                "pk",
                AttributeValue::S("EXT#google#google|backfill_already_guarded".to_string()),
            )
            .key("sk", AttributeValue::S("UNIQUE".to_string()))
            .send()
            .await
            .expect("get pre-existing guard item")
            .item
            .expect("pre-existing guard item should still exist");
        assert_eq!(
            untouched_guard.get("user_id").and_then(|v| v.as_s().ok()),
            Some(&created.id)
        );

        // Clean up
        let _ = client.delete_table().table_name(table_name).send().await;
    }

    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn get_user_by_external_id_resolves_through_guard_then_profile() {
        let table_name = "oidc-exchange-test-guard-lookup";
        let client = create_test_client().await;
        create_test_table(&client, table_name).await;

        let repo = DynamoRepository::new(
            client.clone(),
            table_name.to_string(),
            TEST_REUSE_RETENTION_SECS,
        );

        // Create via the normal transactional path (task 06), which writes both the
        // profile item and the uniqueness-guard item in one transaction.
        let created = repo
            .create_user(&NewUser {
                external_id: "google|guard_lookup_test".to_string(),
                provider: "google".to_string(),
                email: Some("guard_lookup@example.com".to_string()),
                display_name: Some("Guard Lookup".to_string()),
            })
            .await
            .expect("create_user");

        // The lookup must resolve the guard item to a user_id, then read the profile at
        // USER#<id>/PROFILE, and return the same user that was created.
        let found = repo
            .get_user_by_external_id("google|guard_lookup_test", "google")
            .await
            .expect("get_user_by_external_id")
            .expect("user should be found via the guard");
        assert_eq!(found.id, created.id);
        assert_eq!(found.external_id, "google|guard_lookup_test");
        assert_eq!(found.provider, "google");
        assert_eq!(found.email.as_deref(), Some("guard_lookup@example.com"));
        assert_eq!(found.display_name.as_deref(), Some("Guard Lookup"));

        // Clean up
        let _ = client.delete_table().table_name(table_name).send().await;
    }

    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn get_user_by_external_id_with_no_guard_item_returns_none() {
        let table_name = "oidc-exchange-test-guard-lookup-miss";
        let client = create_test_client().await;
        create_test_table(&client, table_name).await;

        let repo = DynamoRepository::new(
            client.clone(),
            table_name.to_string(),
            TEST_REUSE_RETENTION_SECS,
        );

        // Create an unrelated user so the table is non-empty, but never a guard for the
        // identity being looked up.
        repo.create_user(&NewUser {
            external_id: "google|some_other_identity".to_string(),
            provider: "google".to_string(),
            email: None,
            display_name: None,
        })
        .await
        .expect("create_user for unrelated identity");

        // No guard item exists for this (provider, external_id) pair, so the lookup must
        // return `None` rather than an error or an arbitrary user.
        let missing = repo
            .get_user_by_external_id("google|no_such_identity", "google")
            .await
            .expect("get_user_by_external_id should not error on a missing guard");
        assert!(
            missing.is_none(),
            "lookup for an identity with no guard item must return None"
        );

        // Clean up
        let _ = client.delete_table().table_name(table_name).send().await;
    }

    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn racing_suspend_and_claims_patch_ends_suspended() {
        let table_name = "oidc-exchange-test-version-race";
        let client = create_test_client().await;
        create_test_table(&client, table_name).await;

        let repo = DynamoRepository::new(
            client.clone(),
            table_name.to_string(),
            TEST_REUSE_RETENTION_SECS,
        );

        let created = repo
            .create_user(&NewUser {
                external_id: "google|version_race_test".to_string(),
                provider: "google".to_string(),
                email: Some("race@example.com".to_string()),
                display_name: None,
            })
            .await
            .expect("create_user");
        assert_eq!(created.version, INITIAL_USER_VERSION);

        let repo_a = DynamoRepository::new(
            client.clone(),
            table_name.to_string(),
            TEST_REUSE_RETENTION_SECS,
        );
        let repo_b = DynamoRepository::new(
            client.clone(),
            table_name.to_string(),
            TEST_REUSE_RETENTION_SECS,
        );
        let user_id_a = created.id.clone();
        let user_id_b = created.id.clone();

        let suspend_patch = UserPatch {
            email: None,
            display_name: None,
            metadata: None,
            claims: None,
            status: Some(UserStatus::Suspended),
        };
        let mut claims = HashMap::new();
        claims.insert(
            "org_id".to_string(),
            serde_json::Value::String("org_racing".to_string()),
        );
        let claims_patch = UserPatch {
            email: None,
            display_name: None,
            metadata: None,
            claims: Some(claims),
            status: None,
        };

        // Race a suspend patch against an unrelated claims patch, both reading the same
        // starting `version`. The version-conditional write lets exactly one land per
        // attempt; the other retries against the fresh version until it too succeeds.
        let (result_a, result_b) = tokio::join!(
            tokio::spawn(async move { repo_a.update_user(&user_id_a, &suspend_patch).await }),
            tokio::spawn(async move { repo_b.update_user(&user_id_b, &claims_patch).await })
        );

        result_a
            .expect("task a should not panic")
            .expect("suspend patch should eventually succeed");
        result_b
            .expect("task b should not panic")
            .expect("claims patch should eventually succeed");

        let final_user = repo
            .get_user_by_id(&created.id)
            .await
            .expect("get_user_by_id")
            .expect("user should exist");

        // Both racing writes landed — neither silently reverted the other — and `version`
        // advanced by exactly one per successful write.
        assert_eq!(final_user.status, UserStatus::Suspended);
        assert_eq!(
            final_user.claims.get("org_id"),
            Some(&serde_json::Value::String("org_racing".to_string()))
        );
        assert_eq!(final_user.version, INITIAL_USER_VERSION + 2);

        // Clean up
        let _ = client.delete_table().table_name(table_name).send().await;
    }

    /// A status change that collides with a deletion in DynamoDB itself is told
    /// so in one of two ways, depending on whether it changes the status. Both
    /// are retried, and it gets the answer it would get after the deletion.
    #[tokio::test]
    async fn status_change_that_collides_with_a_deletion_is_refused() {
        use wiremock::matchers::header;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let transaction = serde_json::json!({
            "__type": "com.amazonaws.dynamodb.v20120810#TransactionCanceledException",
            "message": "Transaction cancelled",
            "CancellationReasons": [{ "Code": "TransactionConflict" }, { "Code": "None" }],
        });
        let put = serde_json::json!({
            "__type": "com.amazonaws.dynamodb.v20120810#TransactionConflictException",
            "message": "Transaction is ongoing for the item",
        });
        for (before, operation, collision) in [
            ("active", "TransactWriteItems", transaction),
            ("suspended", "PutItem", put),
        ] {
            let user = |status: &str, version: &str| {
                let text = |value: &str| serde_json::json!({ "S": value });
                let body = serde_json::json!({ "Item": {
                    "id": text("usr_collision"),
                    "external_id": text("google|collision"),
                    "provider": text("google"),
                    "metadata": text("{}"),
                    "claims": text("{}"),
                    "status": text(status),
                    "version": { "N": version },
                    "created_at": text("2026-01-01T00:00:00Z"),
                    "updated_at": text("2026-01-01T00:00:00Z"),
                }});
                ResponseTemplate::new(200).set_body_json(body)
            };
            let calls = |operation: &str| {
                Mock::given(header(
                    "x-amz-target",
                    format!("DynamoDB_20120810.{operation}"),
                ))
            };
            let server = MockServer::start().await;
            calls("GetItem")
                .respond_with(user(before, "1"))
                .up_to_n_times(1)
                .expect(1)
                .mount(&server)
                .await;
            calls("GetItem")
                .respond_with(user("deleted", "2"))
                .expect(1)
                .mount(&server)
                .await;
            calls(operation)
                .respond_with(ResponseTemplate::new(400).set_body_json(collision))
                .expect(1)
                .mount(&server)
                .await;

            let config = aws_sdk_dynamodb::config::Builder::new()
                .behavior_version(aws_sdk_dynamodb::config::BehaviorVersion::latest())
                .endpoint_url(server.uri())
                .region(aws_sdk_dynamodb::config::Region::new("us-east-1"))
                .credentials_provider(aws_sdk_dynamodb::config::Credentials::new(
                    "fakeAccessKey",
                    "fakeSecretKey",
                    None,
                    None,
                    "test",
                ))
                .build();
            let repo = DynamoRepository::new(
                aws_sdk_dynamodb::Client::from_conf(config),
                "users".to_string(),
                TEST_REUSE_RETENTION_SECS,
            );
            let patch = UserPatch {
                email: None,
                display_name: None,
                metadata: None,
                claims: None,
                status: Some(UserStatus::Suspended),
            };
            let refused = repo.update_user("usr_collision", &patch).await;
            assert!(
                matches!(refused, Err(Error::InvalidRequest { .. })),
                "{operation}: {refused:?}"
            );
        }
    }

    /// A suspension revokes the user's sessions while a refused sign-in removes
    /// its own from the roster, which DynamoDB answers with a conflict.
    #[tokio::test]
    async fn revocation_that_collides_with_a_transaction_is_retried() {
        use wiremock::matchers::header;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let calls = |operation: &str| {
            let target = format!("DynamoDB_20120810.{operation}");
            Mock::given(header("x-amz-target", target))
        };
        let answer = |body| ResponseTemplate::new(200).set_body_json(body);
        let server = MockServer::start().await;
        let roster = serde_json::json!({ "Item": {
            "sessions": { "SS": ["hash"] },
            "families": { "M": {} },
        }});
        calls("GetItem")
            .respond_with(answer(roster))
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;
        calls("GetItem")
            .respond_with(answer(
                serde_json::json!({ "Item": { "families": { "M": {} } } }),
            ))
            .expect(1)
            .mount(&server)
            .await;
        calls("BatchWriteItem")
            .respond_with(answer(serde_json::json!({ "UnprocessedItems": {} })))
            .expect(1)
            .mount(&server)
            .await;
        let conflict = serde_json::json!({
            "__type": "com.amazonaws.dynamodb.v20120810#TransactionConflictException",
            "message": "Transaction is ongoing for the item",
        });
        calls("UpdateItem")
            .respond_with(ResponseTemplate::new(400).set_body_json(conflict))
            .expect(1)
            .mount(&server)
            .await;

        let config = aws_sdk_dynamodb::config::Builder::new()
            .behavior_version(aws_sdk_dynamodb::config::BehaviorVersion::latest())
            .endpoint_url(server.uri())
            .region(aws_sdk_dynamodb::config::Region::new("us-east-1"))
            .credentials_provider(aws_sdk_dynamodb::config::Credentials::new(
                "fakeAccessKey",
                "fakeSecretKey",
                None,
                None,
                "test",
            ))
            .build();
        let repo = DynamoRepository::new(
            aws_sdk_dynamodb::Client::from_conf(config),
            "users".to_string(),
            TEST_REUSE_RETENTION_SECS,
        );
        let revoked = repo.revoke_all_user_sessions("usr_collision").await;
        assert_eq!(revoked.expect("retried"), 1);
    }

    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn overlapped_deletion_is_final() {
        let table_name = "oidc-exchange-test-overlapped-deletion";
        let client = create_test_client().await;
        create_test_table(&client, table_name).await;
        let repo = || {
            DynamoRepository::new(
                client.clone(),
                table_name.to_string(),
                TEST_REUSE_RETENTION_SECS,
            )
        };
        user_status_contract::assert_overlapped_deletion_is_final(repo(), repo()).await;

        // Clean up
        let _ = client.delete_table().table_name(table_name).send().await;
    }

    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn overlapped_suspension_revokes_sessions() {
        let table_name = "oidc-exchange-test-overlapped-suspension";
        let client = create_test_client().await;
        create_test_table(&client, table_name).await;
        let repo = || {
            DynamoRepository::new(
                client.clone(),
                table_name.to_string(),
                TEST_REUSE_RETENTION_SECS,
            )
        };
        user_status_contract::assert_overlapped_suspension_revokes_sessions(repo(), repo()).await;

        // Clean up
        let _ = client.delete_table().table_name(table_name).send().await;
    }

    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn overlapped_sign_in_is_refused() {
        let table_name = "oidc-exchange-test-overlapped-sign-in";
        let client = create_test_client().await;
        create_test_table(&client, table_name).await;
        let repo = || {
            DynamoRepository::new(
                client.clone(),
                table_name.to_string(),
                TEST_REUSE_RETENTION_SECS,
            )
        };
        user_status_contract::assert_overlapped_sign_in_is_refused(repo(), repo()).await;

        // Clean up
        let _ = client.delete_table().table_name(table_name).send().await;
    }

    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn stopped_deletion_can_be_finished() {
        let table_name = "oidc-exchange-test-stopped-deletion";
        let client = create_test_client().await;
        create_test_table(&client, table_name).await;
        let repo = || {
            DynamoRepository::new(
                client.clone(),
                table_name.to_string(),
                TEST_REUSE_RETENTION_SECS,
            )
        };
        user_status_contract::assert_stopped_deletion_can_be_finished(repo(), repo()).await;

        // Clean up
        let _ = client.delete_table().table_name(table_name).send().await;
    }

    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn overtaken_refresh_is_refused() {
        let table_name = "oidc-exchange-test-overtaken-refresh";
        let client = create_test_client().await;
        create_test_table(&client, table_name).await;
        let repo = || {
            DynamoRepository::new(
                client.clone(),
                table_name.to_string(),
                TEST_REUSE_RETENTION_SECS,
            )
        };
        refresh_contract::assert_overtaken_refresh_is_refused(repo, repo()).await;

        // Clean up
        let _ = client.delete_table().table_name(table_name).send().await;
    }

    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn delete_user_removes_guard_and_frees_identity_for_recreation() {
        let table_name = "oidc-exchange-test-delete-frees-identity";
        let client = create_test_client().await;
        create_test_table(&client, table_name).await;

        let repo = DynamoRepository::new(
            client.clone(),
            table_name.to_string(),
            TEST_REUSE_RETENTION_SECS,
        );

        let new_user = NewUser {
            external_id: "google|delete_frees_test".to_string(),
            provider: "google".to_string(),
            email: Some("delete_frees@example.com".to_string()),
            display_name: None,
        };
        let original = repo.create_user(&new_user).await.expect("create_user");

        repo.delete_user(&original.id).await.expect("delete_user");

        // The guard item must be removed by the very same `TransactWriteItems` call as
        // the status write — both succeed or neither does.
        let guard_after_delete = client
            .get_item()
            .table_name(table_name)
            .key(
                "pk",
                AttributeValue::S(guard_pk("google", "google|delete_frees_test")),
            )
            .key("sk", AttributeValue::S(GUARD_SK.to_string()))
            .send()
            .await
            .expect("get guard item after delete")
            .item;
        assert!(
            guard_after_delete.is_none(),
            "guard item should be removed in the same transaction as the status write"
        );

        // The profile row is retained (soft delete), not purged.
        let profile_after_delete = repo
            .get_user_by_id(&original.id)
            .await
            .expect("get_user_by_id")
            .expect("deleted row should still exist");
        assert_eq!(profile_after_delete.status, UserStatus::Deleted);

        // A deleted user must not satisfy the external-id lookup.
        let looked_up = repo
            .get_user_by_external_id("google|delete_frees_test", "google")
            .await
            .expect("get_user_by_external_id");
        assert!(
            looked_up.is_none(),
            "deleted user must not be returned by external-id lookup"
        );

        // The identity is free: create_user for the same (provider, external_id) succeeds
        // as a brand-new user with a fresh id and no carried-over claims.
        let recreated = repo
            .create_user(&new_user)
            .await
            .expect("recreate after delete should succeed, not conflict");
        assert_ne!(
            recreated.id, original.id,
            "recreated user must get a fresh id"
        );
        assert!(
            recreated.claims.is_empty(),
            "recreated user must start with no carried-over claims"
        );

        // Lookup now resolves to the recreated user via the fresh guard item.
        let found = repo
            .get_user_by_external_id("google|delete_frees_test", "google")
            .await
            .expect("get_user_by_external_id")
            .expect("recreated user should be found");
        assert_eq!(found.id, recreated.id);

        // Negative-space: a live duplicate against the recreated user still conflicts —
        // deletion frees the id, it does not disable uniqueness among live users.
        let err = repo
            .create_user(&new_user)
            .await
            .expect_err("a second live duplicate must still conflict");
        match err {
            Error::Conflict { .. } => {}
            other => panic!("expected Error::Conflict, got {other:?}"),
        }

        // Clean up
        let _ = client.delete_table().table_name(table_name).send().await;
    }

    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn retried_delete_of_already_deleted_user_does_not_evict_a_recreated_users_guard() {
        // Regression test: create A -> delete A -> recreate B for the same identity ->
        // delete_user(A.id) again (simulating a retried DELETE /internal/users/:id or a
        // duplicate PATCH status=deleted). The second delete must be a no-op with respect
        // to B's guard: it must NOT remove the guard that now belongs to the recreated,
        // still-`Active` user B. Before the fix, `is_delete_transition` was computed from
        // `patch.status` alone (ignoring the user's pre-patch status), so the second
        // delete unconditionally deleted the `EXT#<provider>#<external_id>` guard item —
        // which by then belonged to B — freeing the identity while B was still live and
        // allowing a third `create_user` to produce a second, simultaneously-live user for
        // the same `(provider, external_id)`.
        let table_name = "oidc-exchange-test-retried-delete-guard-safety";
        let client = create_test_client().await;
        create_test_table(&client, table_name).await;

        let repo = DynamoRepository::new(
            client.clone(),
            table_name.to_string(),
            TEST_REUSE_RETENTION_SECS,
        );

        let new_user = NewUser {
            external_id: "google|retried_delete_test".to_string(),
            provider: "google".to_string(),
            email: Some("retried_delete@example.com".to_string()),
            display_name: None,
        };

        let user_a = repo.create_user(&new_user).await.expect("create A");
        repo.delete_user(&user_a.id).await.expect("delete A");

        let user_b = repo
            .create_user(&new_user)
            .await
            .expect("recreate B after A's delete freed the identity");
        assert_ne!(user_b.id, user_a.id, "B must be a fresh user, not A");

        // Re-delete A. This must succeed (or at least not corrupt state) but must not
        // touch B's guard, since the pre-patch status read for A is already `Deleted`.
        let _ = repo.delete_user(&user_a.id).await;

        // B's guard must be intact: B is still resolvable by external-id lookup.
        let looked_up = repo
            .get_user_by_external_id("google|retried_delete_test", "google")
            .await
            .expect("get_user_by_external_id after repeated delete of A");
        assert!(
            looked_up.is_some(),
            "B's guard must survive a repeated delete of the unrelated, already-deleted A"
        );
        let looked_up = looked_up.expect("checked above");
        assert_eq!(
            looked_up.id, user_b.id,
            "lookup must resolve to B, not a ghost"
        );
        assert_eq!(
            looked_up.status,
            UserStatus::Active,
            "B must still be Active — the repeated delete of A must not have deleted B"
        );

        // A third create for the same identity must conflict with the still-live B, not
        // silently create a second live user sharing the identity.
        let err = repo
            .create_user(&new_user)
            .await
            .expect_err("a third create while B is still live must conflict, not succeed");
        match err {
            Error::Conflict { .. } => {}
            other => panic!("expected Error::Conflict, got {other:?}"),
        }

        // Counter integrity across the whole delete/recreate cycle: one live
        // user and one soft-deleted user must be exactly what the
        // transactionally-maintained counter reports.
        let counts = repo.count_by_status().await.expect("count_by_status");
        assert_eq!(counts.get("active").copied().unwrap_or(0), 1);
        assert_eq!(counts.get("deleted").copied().unwrap_or(0), 1);
        assert_eq!(
            counts.get("suspended").copied().unwrap_or(0),
            0,
            "no suspended users exist in this scenario"
        );

        // Clean up
        let _ = client.delete_table().table_name(table_name).send().await;
    }

    // -----------------------------------------------------------------
    // Bounded admin reads, measured by consumed capacity (task 08)
    // -----------------------------------------------------------------

    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    /// Cache TTL used by the session-cache test, with its expiry probe set
    /// just past it. Named constants because the TTL *is* the behaviour under
    /// test; the minimum the builder accepts is [`MIN_STATS_CACHE_TTL`].
    const TEST_STATS_CACHE_TTL: Duration = Duration::from_secs(1);
    /// How long the cache test waits to observe TTL expiry (TTL plus margin).
    const TEST_STATS_CACHE_EXPIRY_WAIT: Duration = Duration::from_millis(1100);

    /// The `[internal_api] stats_cache_ttl` bounds validated by
    /// `AppConfig` must stay within the range this adapter's builder accepts:
    /// a config value that passes validation must never panic at wiring time.
    #[test]
    fn config_stats_cache_bounds_stay_within_adapter_bounds() {
        use oidc_exchange_core::config::{MAX_STATS_CACHE_TTL_SECS, MIN_STATS_CACHE_TTL_SECS};

        assert!(
            Duration::from_secs(MIN_STATS_CACHE_TTL_SECS) >= MIN_STATS_CACHE_TTL,
            "the config minimum must satisfy the builder's own floor"
        );
        assert_eq!(
            Duration::from_secs(MAX_STATS_CACHE_TTL_SECS),
            MAX_STATS_CACHE_TTL,
            "the config maximum must equal the adapter's documented ceiling"
        );
        // The documented default sits inside the accepted window too.
        let default = Duration::from_secs(
            oidc_exchange_core::service::parse_duration_secs(
                oidc_exchange_core::config::DEFAULT_STATS_CACHE_TTL,
            )
            .expect("the documented default parses"),
        );
        assert!(default >= MIN_STATS_CACHE_TTL && default <= MAX_STATS_CACHE_TTL);
    }

    /// Records every request the SDK issues and every ConsumedCapacity the
    /// responses report, so tests can assert how much an admin read cost —
    /// the spec's capacity-based verification — instead of wall-clock time.
    #[derive(Debug, Default)]
    struct CapacityProbe {
        requests: std::sync::atomic::AtomicUsize,
        units: Mutex<Vec<f64>>,
    }

    impl CapacityProbe {
        fn reset(&self) {
            self.requests.store(0, std::sync::atomic::Ordering::Relaxed);
            self.units.lock().expect("capacity mutex").clear();
        }

        fn request_count(&self) -> usize {
            self.requests.load(std::sync::atomic::Ordering::Relaxed)
        }

        fn captured_units(&self) -> Vec<f64> {
            self.units.lock().expect("capacity mutex").clone()
        }
    }

    /// Shared handle registered as an SDK interceptor. The inner probe is
    /// interior-mutable, so the handle's view of traffic matches the
    /// interceptor's exactly.
    #[derive(Debug, Clone)]
    struct ProbeHandle(Arc<CapacityProbe>);

    impl ProbeHandle {
        fn reset(&self) {
            self.0.reset();
        }

        fn request_count(&self) -> usize {
            self.0.request_count()
        }

        fn captured_units(&self) -> Vec<f64> {
            self.0.captured_units()
        }
    }

    impl aws_sdk_dynamodb::config::Intercept for ProbeHandle {
        fn name(&self) -> &'static str {
            "capacity_probe"
        }

        fn read_before_transmit(
            &self,
            _context: &aws_smithy_runtime_api::client::interceptors::context::BeforeTransmitInterceptorContextRef<
                '_,
            >,
            _runtime_components: &aws_sdk_dynamodb::config::RuntimeComponents,
            _cfg: &mut aws_smithy_types::config_bag::ConfigBag,
        ) -> std::result::Result<(), aws_smithy_runtime_api::box_error::BoxError> {
            self.0
                .requests
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(())
        }

        fn read_after_deserialization(
            &self,
            context: &aws_smithy_runtime_api::client::interceptors::context::AfterDeserializationInterceptorContextRef<
                '_,
            >,
            _runtime_components: &aws_sdk_dynamodb::config::RuntimeComponents,
            _cfg: &mut aws_smithy_types::config_bag::ConfigBag,
        ) -> std::result::Result<(), aws_smithy_runtime_api::box_error::BoxError> {
            // The deserialized output carries the response's reported
            // ConsumedCapacity; downcast to the two admin-read operation
            // types this adapter issues.
            if let Ok(output) = context.output_or_error() {
                let units = output
                    .downcast_ref::<aws_sdk_dynamodb::operation::scan::ScanOutput>()
                    .and_then(|out| {
                        out.consumed_capacity
                            .as_ref()
                            .and_then(|c| c.capacity_units)
                    })
                    .or_else(|| {
                        output
                            .downcast_ref::<aws_sdk_dynamodb::operation::get_item::GetItemOutput>()
                            .and_then(|out| {
                                out.consumed_capacity
                                    .as_ref()
                                    .and_then(|c| c.capacity_units)
                            })
                    });
                if let Some(unit) = units {
                    self.0.units.lock().expect("capacity mutex").push(unit);
                }
            }
            Ok(())
        }
    }

    /// A client wired to the DynamoDB emulator through a [`ProbeHandle`], returned
    /// alongside the handle so tests can reset and read captured traffic.
    async fn create_probed_client() -> (aws_sdk_dynamodb::Client, ProbeHandle) {
        let probe = ProbeHandle(Arc::new(CapacityProbe::default()));
        let config = aws_sdk_dynamodb::config::Builder::new()
            .behavior_version(aws_sdk_dynamodb::config::BehaviorVersion::latest())
            .endpoint_url(aws_test_endpoint())
            .region(aws_sdk_dynamodb::config::Region::new("us-east-1"))
            .credentials_provider(aws_sdk_dynamodb::config::Credentials::new(
                "fakeAccessKey",
                "fakeSecretKey",
                None,
                None,
                "test",
            ))
            .interceptor(probe.clone())
            .build();
        let client = aws_sdk_dynamodb::Client::from_conf(config);
        (client, probe)
    }

    /// Total read capacity of one unbounded scan over every `PROFILE` item —
    /// a live measurement of exactly the whole-table walk this task removed.
    async fn full_profile_scan_units(client: &aws_sdk_dynamodb::Client, table: &str) -> f64 {
        let mut total = 0.0;
        let mut exclusive_start_key: Option<HashMap<String, AttributeValue>> = None;
        loop {
            let mut scan = client
                .scan()
                .table_name(table)
                .filter_expression("sk = :sk")
                .expression_attribute_values(":sk", AttributeValue::S("PROFILE".to_string()))
                .return_consumed_capacity(ReturnConsumedCapacity::Total);
            if let Some(start_key) = exclusive_start_key.clone() {
                scan = scan.set_exclusive_start_key(Some(start_key));
            }
            let result = scan.send().await.expect("baseline full scan succeeds");
            if let Some(capacity) = result.consumed_capacity {
                total += capacity.capacity_units.unwrap_or(0.0);
            }
            match result.last_evaluated_key {
                Some(key) => exclusive_start_key = Some(key),
                None => return total,
            }
        }
    }

    async fn seed_users(repo: &DynamoRepository, count: usize, tag: &str) -> Vec<String> {
        let mut ids = Vec::with_capacity(count);
        for i in 0..count {
            let created = repo
                .create_user(&NewUser {
                    external_id: format!("google|{tag}_{i}"),
                    provider: "google".to_string(),
                    email: Some(format!("{tag}_{i}@example.com")),
                    display_name: None,
                })
                .await
                .expect("seed create_user");
            ids.push(created.id);
        }
        ids
    }

    /// Users seeded by the bounded-list test. Sized so the whole listing's
    /// capacity measurably exceeds one page under the emulator's
    /// size-based accounting (0.5 RCUs per started 4KB of returned items).
    const LIST_TEST_USERS: usize = 120;
    /// Page size requested by the bounded-list test.
    const LIST_TEST_PAGE_SIZE: i32 = 10;
    /// Users seeded by the stats test, sized so a hypothetical table walk
    /// would report at least twice a single-item read's capacity.
    const STATS_TEST_USERS: usize = 80;

    /// Consumed capacity of one scan exactly matching the adapter's first
    /// page — same `Limit`, same filter, same start — for an equality probe:
    /// if `list_users` ever issued more or larger reads than its declared
    /// single bounded scan, this replication would diverge from what the
    /// interceptor captured.
    async fn one_bounded_scan_units(client: &aws_sdk_dynamodb::Client, table: &str) -> f64 {
        client
            .scan()
            .table_name(table)
            .filter_expression("sk = :sk")
            .expression_attribute_values(":sk", AttributeValue::S("PROFILE".to_string()))
            .return_consumed_capacity(ReturnConsumedCapacity::Total)
            .limit(LIST_TEST_PAGE_SIZE)
            .send()
            .await
            .expect("replicated bounded scan succeeds")
            .consumed_capacity
            .and_then(|c| c.capacity_units)
            .unwrap_or(0.0)
    }

    /// The list page must be ONE bounded scan whose reported capacity matches
    /// a replicated page-shaped scan and sits strictly below walking every
    /// profile, and following cursors to exhaustion must be duplicate-free and
    /// skip-free regardless of the emulator's key order.
    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn list_users_executes_one_bounded_scan_per_page_measured_by_consumed_capacity() {
        let table_name = "oidc-exchange-test-capacity-list";
        let (client, probe) = create_probed_client().await;
        create_test_table(&client, table_name).await;
        let repo = DynamoRepository::new(client.clone(), table_name.to_string(), 60);

        let seeded = seed_users(&repo, LIST_TEST_USERS, "capacity_list").await;
        let full_scan_units = full_profile_scan_units(&client, table_name).await;
        assert!(
            full_scan_units >= 1.0,
            "the baseline walk over {seeded_len} profiles must cost measurable capacity",
            seeded_len = seeded.len()
        );
        let replicated_page_units = one_bounded_scan_units(&client, table_name).await;

        // Page one: exactly one request, capped by Limit, reporting capacity.
        probe.reset();
        let page_one = repo
            .list_users(None, LIST_TEST_PAGE_SIZE as u32)
            .await
            .expect("page one");
        assert_eq!(
            probe.request_count(),
            1,
            "a list page must be exactly one scan request"
        );
        assert!(
            page_one.users.len() <= LIST_TEST_PAGE_SIZE as usize,
            "the page honours the limit"
        );
        assert!(
            page_one.next_cursor.is_some(),
            "{LIST_TEST_USERS} users cannot fit inside one page"
        );
        let page_one_units: f64 = probe.captured_units().iter().sum();
        assert!(
            page_one_units > 0.0,
            "the scan must report its consumed read capacity"
        );
        assert!(
            (page_one_units - replicated_page_units).abs() < 0.01,
            "the adapter page cost {page_one_units} RCUs against \
             {replicated_page_units} for one replicated page-shaped scan"
        );
        assert!(
            page_one_units < full_scan_units / 2.0,
            "one page cost {page_one_units} RCUs against {full_scan_units} for the \
             unbounded walk — bounding by page size must bound capacity"
        );

        // Walk to exhaustion through short pages too: every continuation is
        // still exactly one request, and the union is complete and unique.
        let mut seen: Vec<String> = page_one.users.iter().map(|u| u.id.clone()).collect();
        let mut cursor = page_one.next_cursor;
        let mut pages = 1usize;
        while let Some(c) = cursor {
            probe.reset();
            let page = repo
                .list_users(Some(&c), LIST_TEST_PAGE_SIZE as u32)
                .await
                .expect("continuation page");
            assert_eq!(
                probe.request_count(),
                1,
                "each continuation page must also be one scan request"
            );
            seen.extend(page.users.iter().map(|u| u.id.clone()));
            cursor = page.next_cursor;
            pages += 1;
            assert!(pages <= 1000, "traversal must terminate at a null cursor");
        }

        assert_eq!(seen.len(), seeded.len(), "no duplicates across pages");
        let mut sorted_seen = seen.clone();
        sorted_seen.sort();
        let mut sorted_seeded = seeded.clone();
        sorted_seeded.sort();
        assert_eq!(
            sorted_seen, sorted_seeded,
            "no user may be skipped between adjacent pages"
        );

        // Clean up
        let _ = client.delete_table().table_name(table_name).send().await;
    }

    /// The stats path must cost one strongly-consistent GetItem — measured in
    /// consumed capacity, not wall clock — and the transactionally-maintained
    /// counters must track create/status/delete transitions exactly.
    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn stats_counter_costs_one_item_read_and_tracks_status_transitions() {
        let table_name = "oidc-exchange-test-capacity-stats";
        let (client, probe) = create_probed_client().await;
        create_test_table(&client, table_name).await;
        let repo = DynamoRepository::new(client.clone(), table_name.to_string(), 60);

        let seeded = seed_users(&repo, STATS_TEST_USERS, "capacity_stats").await;
        let full_scan_units = full_profile_scan_units(&client, table_name).await;

        probe.reset();
        let counts = repo.count_by_status().await.expect("count_by_status");
        assert_eq!(
            probe.request_count(),
            1,
            "stats must be one GetItem request, never a table walk"
        );
        assert_eq!(
            counts.get("active"),
            Some(&(STATS_TEST_USERS as u64)),
            "the counter reflects every seeded create"
        );
        let units = probe.captured_units();
        assert_eq!(
            units.len(),
            1,
            "one request must produce exactly one ConsumedCapacity entry"
        );
        assert!(
            (units[0] - 1.0).abs() < 0.05,
            "a consistent read of one sub-4KB item costs {} RCUs, expected ~1.0",
            units[0]
        );
        assert!(
            units[0] * 2.0 < full_scan_units,
            "counter read ({}) must stay below half a full-table walk \
             ({full_scan_units}) at this table size — a scan would cost more",
            units[0]
        );

        // Suspend: active drains, suspended fills — atomically with the write.
        repo.update_user(
            &seeded[0],
            &UserPatch {
                email: None,
                display_name: None,
                metadata: None,
                claims: None,
                status: Some(UserStatus::Suspended),
            },
        )
        .await
        .expect("suspend first user");
        let counts = repo.count_by_status().await.expect("counts after suspend");
        assert_eq!(counts.get("active"), Some(&(STATS_TEST_USERS as u64 - 1)));
        assert_eq!(counts.get("suspended"), Some(&1));

        // Delete an active user: the transition into Deleted carries the
        // counter adjustment in the same transaction as the status write.
        repo.delete_user(&seeded[1])
            .await
            .expect("delete second user");
        let counts = repo.count_by_status().await.expect("counts after delete");
        assert_eq!(counts.get("active"), Some(&(STATS_TEST_USERS as u64 - 2)));
        assert_eq!(counts.get("deleted"), Some(&1));
        assert_eq!(counts.get("suspended"), Some(&1));

        // A same-status patch adjusts nothing.
        repo.update_user(
            &seeded[2],
            &UserPatch {
                email: None,
                display_name: None,
                metadata: None,
                claims: None,
                status: Some(UserStatus::Active),
            },
        )
        .await
        .expect("no-op active patch on third user");
        let counts = repo
            .count_by_status()
            .await
            .expect("counts after no-op patch");
        assert_eq!(
            counts.get("active"),
            Some(&(STATS_TEST_USERS as u64 - 2)),
            "same-status patch moves nothing"
        );

        // Reactivating the suspended user restores the buckets symmetrically.
        repo.update_user(
            &seeded[0],
            &UserPatch {
                email: None,
                display_name: None,
                metadata: None,
                claims: None,
                status: Some(UserStatus::Active),
            },
        )
        .await
        .expect("reactivate first user");
        let counts = repo
            .count_by_status()
            .await
            .expect("counts after reactivate");
        assert_eq!(counts.get("active"), Some(&(STATS_TEST_USERS as u64 - 1)));
        assert_eq!(
            counts.get("suspended").copied().unwrap_or(0),
            0,
            "the suspended bucket must be empty again"
        );
        assert_eq!(counts.get("deleted"), Some(&1));

        // Clean up
        let _ = client.delete_table().table_name(table_name).send().await;
    }

    /// A user written before the counters existed (0.2.x) was never counted,
    /// so the `-1` its first status change adds to its old bucket can take
    /// that bucket below zero. The stats read must still answer — the
    /// negative bucket reads as zero — instead of failing every
    /// `GET /internal/stats` from then on.
    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn stats_counter_survives_status_changes_of_uncounted_users() {
        let table_name = "oidc-exchange-test-stats-uncounted";
        let client = create_test_client().await;
        create_test_table(&client, table_name).await;
        let repo = DynamoRepository::new(
            client.clone(),
            table_name.to_string(),
            TEST_REUSE_RETENTION_SECS,
        );

        // Two users as a 0.2.x table holds them: a profile and its guard (the
        // guard backfill has run), and no STATS#USERS/COUNTS item at all.
        let now = Timestamp::now();
        let mut legacy_ids = Vec::new();
        for n in 0..2 {
            let legacy = User {
                id: format!("usr_uncounted_{n}"),
                external_id: format!("google|uncounted_{n}"),
                provider: "google".to_string(),
                email: None,
                display_name: None,
                metadata: HashMap::new(),
                claims: HashMap::new(),
                status: UserStatus::Active,
                version: INITIAL_USER_VERSION,
                created_at: now,
                updated_at: now,
            };
            for item in [
                user_to_item(&legacy),
                guard_to_item(&legacy.provider, &legacy.external_id, &legacy.id),
            ] {
                client
                    .put_item()
                    .table_name(table_name)
                    .set_item(Some(item))
                    .send()
                    .await
                    .expect("write a pre-counter user item");
            }
            legacy_ids.push(legacy.id);
        }

        let suspend = UserPatch {
            email: None,
            display_name: None,
            metadata: None,
            claims: None,
            status: Some(UserStatus::Suspended),
        };
        repo.update_user(&legacy_ids[0], &suspend)
            .await
            .expect("suspend an uncounted user");
        repo.delete_user(&legacy_ids[1])
            .await
            .expect("delete an uncounted user");

        // The stored bucket really is negative: the writers are unchanged.
        let raw = client
            .get_item()
            .table_name(table_name)
            .key("pk", AttributeValue::S(STATS_COUNTER_PK.to_string()))
            .key("sk", AttributeValue::S(STATS_COUNTER_SK.to_string()))
            .consistent_read(true)
            .send()
            .await
            .expect("read the counter item")
            .item
            .expect("the first status change creates the counter item");
        assert_eq!(
            raw.get("active")
                .and_then(|v| v.as_n().ok())
                .map(String::as_str),
            Some("-2"),
            "two uncounted actives left a bucket that never held them"
        );

        let counts = repo
            .count_by_status()
            .await
            .expect("a negative bucket must not fail the stats read");
        assert_eq!(
            counts.get("active"),
            Some(&0),
            "a negative bucket reads as 0"
        );
        assert_eq!(counts.get("suspended"), Some(&1));
        assert_eq!(counts.get("deleted"), Some(&1));

        // A user created now is counted from the stored value, so the bucket
        // stays below zero until enough creates pay the deficit back.
        repo.create_user(&NewUser {
            external_id: "google|counted_after".to_string(),
            provider: "google".to_string(),
            email: None,
            display_name: None,
        })
        .await
        .expect("create a counted user");
        let counts = repo.count_by_status().await.expect("counts after a create");
        assert_eq!(counts.get("active"), Some(&0), "-1 still reads as 0");

        // The recount the changeset describes: with no user being written,
        // count the `PROFILE` items by status with a strongly consistent scan
        // and write the totals to the counter item as numbers. `status` is a
        // reserved word, so the filter names it through a placeholder.
        let mut totals: HashMap<&str, u64> = HashMap::new();
        for bucket in ["active", "suspended", "deleted"] {
            let mut total = 0u64;
            let mut start_key = None;
            loop {
                let page = client
                    .scan()
                    .table_name(table_name)
                    .consistent_read(true)
                    .select(aws_sdk_dynamodb::types::Select::Count)
                    .filter_expression("sk = :profile AND #status = :status")
                    .expression_attribute_names("#status", "status")
                    .expression_attribute_values(
                        ":profile",
                        AttributeValue::S("PROFILE".to_string()),
                    )
                    .expression_attribute_values(":status", AttributeValue::S(bucket.to_string()))
                    .set_exclusive_start_key(start_key)
                    .send()
                    .await
                    .expect("count the profiles of one status");
                total += u64::try_from(page.count()).expect("a count is not negative");
                start_key = page.last_evaluated_key().cloned();
                if start_key.is_none() {
                    break;
                }
            }
            totals.insert(bucket, total);
        }
        client
            .put_item()
            .table_name(table_name)
            .item("pk", AttributeValue::S(STATS_COUNTER_PK.to_string()))
            .item("sk", AttributeValue::S(STATS_COUNTER_SK.to_string()))
            .item("active", AttributeValue::N(totals["active"].to_string()))
            .item(
                "suspended",
                AttributeValue::N(totals["suspended"].to_string()),
            )
            .item("deleted", AttributeValue::N(totals["deleted"].to_string()))
            .send()
            .await
            .expect("write the recounted totals");
        let counts = repo.count_by_status().await.expect("counts after recount");
        assert_eq!(counts.get("active"), Some(&1));
        assert_eq!(counts.get("suspended"), Some(&1));
        assert_eq!(counts.get("deleted"), Some(&1));
        // The writers carry on from the recounted totals.
        repo.delete_user(&legacy_ids[0])
            .await
            .expect("delete the suspended user");
        let counts = repo.count_by_status().await.expect("counts after delete");
        assert_eq!(counts.get("active"), Some(&1));
        assert_eq!(counts.get("suspended"), Some(&0));
        assert_eq!(counts.get("deleted"), Some(&2));

        // Clean up
        let _ = client.delete_table().table_name(table_name).send().await;
    }

    /// Without users from before the counters, the adapter's own writes keep
    /// the counters equal to the users' statuses, also when sign-ups and
    /// status changes overlap and are retried after a `TransactionConflict`
    /// or a failed `version` condition.
    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn stats_counter_matches_statuses_after_overlapping_writes() {
        let table_name = "oidc-exchange-test-stats-overlap";
        let client = create_test_client().await;
        create_test_table(&client, table_name).await;
        let repo = DynamoRepository::new(
            client.clone(),
            table_name.to_string(),
            TEST_REUSE_RETENTION_SECS,
        );
        let patch = |status: UserStatus| UserPatch {
            email: None,
            display_name: None,
            metadata: None,
            claims: None,
            status: Some(status),
        };

        let created = futures::future::join_all((0..6).map(|n| {
            let repo = &repo;
            async move {
                let new_user = NewUser {
                    external_id: format!("google|overlap_{n}"),
                    provider: "google".to_string(),
                    email: None,
                    display_name: None,
                };
                repo.create_user(&new_user).await
            }
        }))
        .await;
        let ids: Vec<String> = created
            .into_iter()
            .map(|r| r.expect("overlapping sign-ups all succeed").id)
            .collect();

        for round in 0..3 {
            // Each user gets overlapping changes; some lose and are refused,
            // and a third of them are also deleted in the last round.
            let writes = ids.iter().enumerate().flat_map(|(n, id)| {
                let mut targets = vec![
                    UserStatus::Suspended,
                    UserStatus::Active,
                    UserStatus::Suspended,
                ];
                if round == 2 && n % 3 == 0 {
                    targets.push(UserStatus::Deleted);
                }
                let repo = &repo;
                targets.into_iter().map(move |target| async move {
                    let change = patch(target);
                    repo.update_user(id, &change).await
                })
            });
            // Losing writes return `Conflict` or a refused transition; only
            // the counters' agreement with what committed is checked.
            let outcomes = futures::future::join_all(writes).await;
            assert!(
                outcomes.iter().any(Result::is_ok),
                "round {round}: no write committed, so nothing was checked"
            );
        }

        let mut expected: HashMap<&str, u64> = HashMap::new();
        for id in &ids {
            let user = repo
                .get_user_by_id(id)
                .await
                .expect("read user")
                .expect("user exists");
            let bucket = match user.status {
                UserStatus::Active => "active",
                UserStatus::Suspended => "suspended",
                UserStatus::Deleted => "deleted",
            };
            *expected.entry(bucket).or_insert(0) += 1;
        }
        let counts = repo.count_by_status().await.expect("count_by_status");
        for bucket in ["active", "suspended", "deleted"] {
            assert_eq!(
                counts.get(bucket).copied().unwrap_or(0),
                expected.get(bucket).copied().unwrap_or(0),
                "bucket {bucket}: counters {counts:?}, statuses {expected:?}"
            );
        }

        let _ = client.delete_table().table_name(table_name).send().await;
    }

    /// A bucket that is not a whole number (written by hand, say) reads as 0
    /// rather than failing the stats read.
    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn stats_counter_reads_a_malformed_bucket_as_zero() {
        let table_name = "oidc-exchange-test-stats-malformed";
        let client = create_test_client().await;
        create_test_table(&client, table_name).await;
        let repo = DynamoRepository::new(
            client.clone(),
            table_name.to_string(),
            TEST_REUSE_RETENTION_SECS,
        );

        client
            .put_item()
            .table_name(table_name)
            .item("pk", AttributeValue::S(STATS_COUNTER_PK.to_string()))
            .item("sk", AttributeValue::S(STATS_COUNTER_SK.to_string()))
            .item("active", AttributeValue::N("2.5".to_string()))
            .item("suspended", AttributeValue::S("3".to_string()))
            .item("deleted", AttributeValue::N("4".to_string()))
            .send()
            .await
            .expect("write a hand-edited counter item");

        let counts = repo
            .count_by_status()
            .await
            .expect("a malformed bucket must not fail the stats read");
        assert_eq!(counts.get("active"), Some(&0));
        assert_eq!(counts.get("suspended"), Some(&0));
        assert_eq!(counts.get("deleted"), Some(&4));

        // Reading is all that tolerates a bucket of the wrong type. DynamoDB
        // refuses an `ADD` to a string, so a status change into that bucket
        // fails with its whole transaction: totals written by hand have to be
        // numbers.
        let user = repo
            .create_user(&NewUser {
                external_id: "google|malformed_bucket".to_string(),
                provider: "google".to_string(),
                email: None,
                display_name: None,
            })
            .await
            .expect("the active bucket is a number, so a sign-up still works");
        let suspend = UserPatch {
            email: None,
            display_name: None,
            metadata: None,
            claims: None,
            status: Some(UserStatus::Suspended),
        };
        let refused = repo.update_user(&user.id, &suspend).await;
        assert!(
            matches!(refused, Err(Error::StoreError { .. })),
            "a string bucket refuses the status change, got {refused:?}"
        );
        let stored = repo
            .get_user_by_id(&user.id)
            .await
            .expect("read user")
            .expect("user exists");
        assert_eq!(stored.status, UserStatus::Active, "nothing was written");

        let _ = client.delete_table().table_name(table_name).send().await;
    }

    // -----------------------------------------------------------------
    // Recount of the user counters
    // -----------------------------------------------------------------

    /// A recount step small enough that a few users take several steps and
    /// several transactions.
    const SMALL_STEPS: RecountTuning = RecountTuning {
        scan_limit: 7,
        step_budget: Duration::ZERO,
        batch_pause: Duration::ZERO,
    };

    fn status_patch(status: UserStatus) -> UserPatch {
        UserPatch {
            email: None,
            display_name: None,
            metadata: None,
            claims: None,
            status: Some(status),
        }
    }

    fn claims_patch(n: u64) -> UserPatch {
        UserPatch {
            email: None,
            display_name: None,
            metadata: None,
            claims: Some(HashMap::from([(
                "n".to_string(),
                serde_json::Value::from(n),
            )])),
            status: None,
        }
    }

    /// `count` users written the way a table from before 0.3.0 holds them:
    /// a profile and its guard, and nothing in the counters.
    async fn seed_uncounted_users(
        client: &aws_sdk_dynamodb::Client,
        table: &str,
        count: usize,
        tag: &str,
    ) -> Vec<String> {
        let now = Timestamp::now();
        let mut ids = Vec::with_capacity(count);
        for n in 0..count {
            let user = User {
                id: format!("usr_{tag}_{n}"),
                external_id: format!("google|{tag}_{n}"),
                provider: "google".to_string(),
                email: None,
                display_name: None,
                metadata: HashMap::new(),
                claims: HashMap::new(),
                status: UserStatus::Active,
                version: INITIAL_USER_VERSION,
                created_at: now,
                updated_at: now,
            };
            for item in [
                user_to_item(&user),
                guard_to_item(&user.provider, &user.external_id, &user.id),
            ] {
                client
                    .put_item()
                    .table_name(table)
                    .set_item(Some(item))
                    .send()
                    .await
                    .expect("write a user from before the counters");
            }
            ids.push(user.id);
        }
        ids
    }

    /// The users' statuses, counted afresh from the `PROFILE` items with a
    /// strongly consistent scan, and the epochs they are counted in.
    async fn fresh_count(
        client: &aws_sdk_dynamodb::Client,
        table: &str,
    ) -> (HashMap<String, u64>, HashSet<Option<String>>) {
        let mut counts: HashMap<String, u64> = COUNTER_BUCKETS
            .iter()
            .map(|bucket| (bucket.to_string(), 0))
            .collect();
        let mut epochs = HashSet::new();
        let mut start_key = None;
        loop {
            let page = client
                .scan()
                .table_name(table)
                .consistent_read(true)
                .filter_expression("sk = :profile")
                .expression_attribute_values(":profile", AttributeValue::S("PROFILE".to_string()))
                .set_exclusive_start_key(start_key)
                .send()
                .await
                .expect("scan the profiles");
            for item in page.items() {
                let status = item["status"].as_s().expect("status").clone();
                *counts.get_mut(&status).expect("a known status") += 1;
                epochs.insert(
                    item.get(COUNTED_IN_ATTR)
                        .map(|epoch| epoch.as_s().expect("an S epoch").clone()),
                );
            }
            start_key = page.last_evaluated_key().cloned();
            if start_key.is_none() {
                break;
            }
        }
        (counts, epochs)
    }

    /// The counter item's `epoch`.
    async fn counter_epoch(client: &aws_sdk_dynamodb::Client, table: &str) -> Option<String> {
        client
            .get_item()
            .table_name(table)
            .key("pk", AttributeValue::S(STATS_COUNTER_PK.to_string()))
            .key("sk", AttributeValue::S(STATS_COUNTER_SK.to_string()))
            .consistent_read(true)
            .send()
            .await
            .expect("read the counter")
            .item
            .and_then(|item| item.get(COUNTER_EPOCH_ATTR).cloned())
            .map(|epoch| epoch.as_s().expect("an S epoch").clone())
    }

    /// The counters equal a fresh count, and every user is counted in the
    /// counter's epoch.
    async fn assert_counts_are_right(
        repo: &DynamoRepository,
        client: &aws_sdk_dynamodb::Client,
        table: &str,
    ) {
        let (expected, epochs) = fresh_count(client, table).await;
        let counts = repo.count_by_status().await.expect("count_by_status");
        assert_eq!(counts, expected, "the counters against a fresh count");
        let epoch = counter_epoch(client, table).await;
        assert!(epoch.is_some(), "a recounted counter names its epoch");
        assert_eq!(
            epochs,
            HashSet::from([epoch]),
            "every user is counted in the counter's epoch"
        );
        let users = repo.count_users().await.expect("count_users");
        assert_eq!(users.recount, None, "nothing is known to be wrong");
    }

    /// Start a recount (or carry on with the running one), then step it until
    /// a step reports it complete, the way an operator's loop does. Returns
    /// the steps and the users they counted.
    async fn recount_to_completion(repo: &DynamoRepository) -> (u32, u64) {
        let mut counted = 0;
        let mut mode = UserRecountMode::Start;
        for steps in 1..=500 {
            let step = repo.recount_users(mode).await.expect("a recount step");
            counted += step.counted;
            match step.state {
                UserRecountState::Complete => return (steps, counted),
                UserRecountState::Running => mode = UserRecountMode::Continue,
                other => panic!("a recount that was started reported {other:?}"),
            }
        }
        panic!("the recount did not complete in 500 steps");
    }

    /// A repository on `table` that counts every request it sends other than
    /// a `GetItem`.
    async fn repo_counting_requests_beyond_reads(
        table: &'static str,
    ) -> (DynamoRepository, Arc<AtomicUsize>) {
        let beyond_reads = Arc::new(AtomicUsize::new(0));
        let counter = beyond_reads.clone();
        let repo = repo_with_hook(table, move |operation, _| {
            if operation != "GetItem" {
                counter.fetch_add(1, Ordering::SeqCst);
            }
        })
        .await;
        (repo, beyond_reads)
    }

    #[test]
    fn epochs_compare_and_condition_as_stored() {
        let legacy = CountEpoch(None);
        let fresh = CountEpoch::fresh();
        assert_ne!(
            fresh,
            CountEpoch::fresh(),
            "a fresh epoch is new every time"
        );
        assert_ne!(legacy, fresh);

        assert_eq!(
            legacy.condition("#e", ":e"),
            ("attribute_not_exists(#e)".to_string(), None)
        );
        let (condition, value) = fresh.condition("#e", ":e");
        assert_eq!(condition, "#e = :e");
        assert_eq!(value, fresh.0);

        let mut item = HashMap::new();
        fresh.mark(&mut item);
        assert_eq!(CountEpoch::of(Some(&item), COUNTED_IN_ATTR), fresh);
        legacy.mark(&mut item);
        assert_eq!(CountEpoch::of(Some(&item), COUNTED_IN_ATTR), legacy);
        assert!(!item.contains_key(COUNTED_IN_ATTR));

        let (condition, values) = profile_write_condition(4, &fresh);
        assert_eq!(
            condition,
            "(version = :read_version OR attribute_not_exists(version)) \
             AND #counted_in = :counted_in"
        );
        assert_eq!(values.len(), 2);
        let (condition, values) = profile_write_condition(4, &legacy);
        assert!(condition.ends_with("AND attribute_not_exists(#counted_in)"));
        assert_eq!(values.len(), 1);
    }

    /// On a table from before 0.3.0 the stats are wrong in the three ways a
    /// legacy table can make them: users never counted, a bucket below zero
    /// and a lost counter item. A recount makes them right, the writers carry
    /// on from it, and a second recount gets the same answer.
    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn a_recount_corrects_the_counts_of_a_table_from_before_the_counters() {
        let table_name = "oidc-exchange-test-recount-legacy";
        let client = create_test_client().await;
        create_test_table(&client, table_name).await;
        let mut repo = DynamoRepository::new(
            client.clone(),
            table_name.to_string(),
            TEST_REUSE_RETENTION_SECS,
        );
        repo.recount_tuning = SMALL_STEPS;

        let legacy = seed_uncounted_users(&client, table_name, 12, "recount_legacy").await;
        let counts = repo.count_users().await.expect("count_users");
        assert_eq!(
            (counts.active, counts.recount),
            (0, None),
            "12 users, none of them counted, and nothing known to be wrong"
        );
        // Asking without `start` starts nothing: a recount is only started
        // on purpose.
        let (watcher, beyond_reads) = repo_counting_requests_beyond_reads(table_name).await;
        assert_eq!(
            watcher
                .recount_users(UserRecountMode::Continue)
                .await
                .expect("a step that may not start"),
            UserRecount {
                state: UserRecountState::Idle,
                examined: 0,
                counted: 0,
            },
            "never recounted, and nothing known to be wrong"
        );
        let created = repo
            .create_user(&NewUser {
                external_id: "google|recount_legacy_new".to_string(),
                provider: "google".to_string(),
                email: None,
                display_name: None,
            })
            .await
            .expect("create a counted user");
        for id in &legacy[..3] {
            repo.update_user(id, &status_patch(UserStatus::Suspended))
                .await
                .expect("suspend an uncounted user");
        }
        let counts = repo.count_users().await.expect("count_users");
        assert_eq!(
            (counts.active, counts.suspended, counts.recount),
            (0, 3, Some(UserCountsRecount::Needed)),
            "active went to 1 - 3 = -2, read as 0, and that is known"
        );
        let step = watcher
            .recount_users(UserRecountMode::Continue)
            .await
            .expect("a step that may not start");
        assert_eq!(step.state, UserRecountState::Needed, "as the stats say");
        assert_eq!(
            beyond_reads.load(Ordering::SeqCst),
            0,
            "steps that may not start read the counter and nothing else"
        );
        assert_eq!(counter_epoch(&client, table_name).await, None);

        // Steps of a few users each: running until the last one.
        let first = repo
            .recount_users(UserRecountMode::Start)
            .await
            .expect("first step");
        assert_eq!(first.state, UserRecountState::Running);
        assert_eq!(
            repo.count_users().await.expect("count_users").recount,
            Some(UserCountsRecount::Running),
            "the stats say the counts are partial"
        );
        let (steps, counted) = recount_to_completion(&repo).await;
        assert!(steps > 1, "the table takes several steps");
        assert_eq!(
            counted + first.counted,
            13,
            "every user is counted once: `start` carried on with the running recount"
        );
        assert_counts_are_right(&repo, &client, table_name).await;
        assert_eq!(
            repo.count_by_status().await.expect("counts"),
            HashMap::from([
                ("active".to_string(), 10),
                ("suspended".to_string(), 3),
                ("deleted".to_string(), 0),
            ])
        );

        // The last call sent again, or a second client's next step, however
        // late: it answers `complete` and leaves the counts alone.
        let recounted = counter_epoch(&client, table_name).await;
        for _ in 0..2 {
            assert_eq!(
                watcher
                    .recount_users(UserRecountMode::Continue)
                    .await
                    .expect("a step after the end"),
                UserRecount {
                    state: UserRecountState::Complete,
                    examined: 0,
                    counted: 0,
                }
            );
        }
        assert_eq!(beyond_reads.load(Ordering::SeqCst), 0, "nothing written");
        assert_eq!(counter_epoch(&client, table_name).await, recounted);
        assert_counts_are_right(&repo, &client, table_name).await;

        // The writers carry on from the recount.
        repo.delete_user(&legacy[0]).await.expect("delete");
        repo.update_user(&legacy[5], &status_patch(UserStatus::Suspended))
            .await
            .expect("suspend");
        repo.update_user(&created.id, &claims_patch(1))
            .await
            .expect("claims");
        assert_counts_are_right(&repo, &client, table_name).await;

        // A new recount starts a new epoch and comes to the same counts.
        let before = counter_epoch(&client, table_name).await;
        recount_to_completion(&repo).await;
        assert_ne!(counter_epoch(&client, table_name).await, before);
        assert_counts_are_right(&repo, &client, table_name).await;

        // A lost counter item: the next status changes count the users they
        // change, and a recount makes the counts whole again.
        client
            .delete_item()
            .table_name(table_name)
            .key("pk", AttributeValue::S(STATS_COUNTER_PK.to_string()))
            .key("sk", AttributeValue::S(STATS_COUNTER_SK.to_string()))
            .send()
            .await
            .expect("lose the counter item");
        let other = DynamoRepository::new(
            client.clone(),
            table_name.to_string(),
            TEST_REUSE_RETENTION_SECS,
        );
        other
            .update_user(&legacy[1], &status_patch(UserStatus::Active))
            .await
            .expect("reactivate after the loss");
        repo.update_user(&legacy[6], &status_patch(UserStatus::Suspended))
            .await
            .expect("suspend after the loss, with the old epoch in mind");
        let counts = repo.count_users().await.expect("count_users");
        assert_eq!(
            (counts.active, counts.suspended, counts.recount),
            (1, 1, None),
            "each change counted its user once, in the status entered"
        );
        recount_to_completion(&repo).await;
        assert_counts_are_right(&repo, &client, table_name).await;

        let _ = client.delete_table().table_name(table_name).send().await;
    }

    /// While a recount runs, from two processes at once, other processes
    /// keep signing users up, changing their statuses and their claims. Some
    /// of them learnt the counters' epoch before the recount started. When
    /// the recount is complete, and once the writers stop, the counters
    /// equal a fresh count.
    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn a_recount_is_right_while_users_are_written() {
        let table_name = "oidc-exchange-test-recount-concurrent";
        let client = create_test_client().await;
        create_test_table(&client, table_name).await;
        let new_repo = || {
            DynamoRepository::new(
                client.clone(),
                table_name.to_string(),
                TEST_REUSE_RETENTION_SECS,
            )
        };

        let mut ids = seed_uncounted_users(&client, table_name, 60, "recount_busy").await;
        let writers: Vec<DynamoRepository> = (0..4).map(|_| new_repo()).collect();
        for (n, writer) in writers.iter().enumerate() {
            // Each writer learns the epoch from before the recount.
            let user = writer
                .create_user(&NewUser {
                    external_id: format!("google|recount_busy_seed_{n}"),
                    provider: "google".to_string(),
                    email: None,
                    display_name: None,
                })
                .await
                .expect("a counted user");
            ids.push(user.id);
        }
        let ids = Arc::new(std::sync::Mutex::new(ids));

        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let writes_during = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let mut writer_tasks = Vec::new();
        for (n, writer) in writers.into_iter().enumerate() {
            let ids = ids.clone();
            let done = done.clone();
            let writes_during = writes_during.clone();
            writer_tasks.push(tokio::spawn(async move {
                // A small xorshift, so that each writer does its own mix.
                let mut state = 0x9E37_79B9_7F4A_7C15_u64 ^ (n as u64 + 1);
                let mut next = move || {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    state
                };
                let mut created = 0;
                while !done.load(std::sync::atomic::Ordering::SeqCst) {
                    let pick = next();
                    let id = {
                        let ids = ids.lock().expect("ids");
                        ids[(pick % ids.len() as u64) as usize].clone()
                    };
                    let outcome = match pick % 10 {
                        0 | 1 => {
                            created += 1;
                            writer
                                .create_user(&NewUser {
                                    external_id: format!("google|recount_busy_{n}_{created}"),
                                    provider: "google".to_string(),
                                    email: None,
                                    display_name: None,
                                })
                                .await
                                .map(|user| ids.lock().expect("ids").push(user.id))
                        }
                        2 => writer.delete_user(&id).await,
                        3..=5 => writer
                            .update_user(&id, &status_patch(UserStatus::Suspended))
                            .await
                            .map(drop),
                        6 | 7 => writer
                            .update_user(&id, &status_patch(UserStatus::Active))
                            .await
                            .map(drop),
                        _ => writer.update_user(&id, &claims_patch(pick)).await.map(drop),
                    };
                    match outcome {
                        Ok(()) => {
                            writes_during.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        }
                        // A deleted user can change no more, and a write that
                        // loses every attempt to the others gives up. Neither
                        // wrote anything; only what committed is checked.
                        Err(Error::InvalidRequest { .. } | Error::Conflict { .. }) => {}
                        Err(other) => panic!("writer {n}: {other:?}"),
                    }
                }
            }));
        }

        // Let the writers get going, then recount from two processes.
        tokio::time::sleep(Duration::from_millis(200)).await;
        let before = writes_during.load(std::sync::atomic::Ordering::SeqCst);
        let mut recounters = Vec::new();
        for _ in 0..2 {
            let mut recounter = new_repo();
            recounter.recount_tuning = SMALL_STEPS;
            recounters.push(tokio::spawn(async move {
                // Both clients start the recount, as an operator's loop
                // does, and both then step it.
                let mut mode = UserRecountMode::Start;
                let mut steps = 0;
                loop {
                    steps += 1;
                    assert!(steps < 1000, "the recount did not complete");
                    match recounter.recount_users(mode).await {
                        Ok(step) if step.state == UserRecountState::Complete => break,
                        Ok(step) => {
                            assert_eq!(step.state, UserRecountState::Running);
                            mode = UserRecountMode::Continue;
                        }
                        // A step that collided too often with the writers.
                        Err(Error::Conflict { .. }) => {}
                        Err(other) => panic!("recount step: {other:?}"),
                    }
                }
            }));
        }
        for recounter in recounters {
            recounter.await.expect("recounter");
        }
        let during = writes_during.load(std::sync::atomic::Ordering::SeqCst) - before;
        assert!(during > 20, "only {during} writes ran during the recount");

        // The writers carry on a little after the recount, then stop.
        tokio::time::sleep(Duration::from_millis(200)).await;
        done.store(true, std::sync::atomic::Ordering::SeqCst);
        for task in writer_tasks {
            task.await.expect("writer");
        }

        let repo = new_repo();
        assert_counts_are_right(&repo, &client, table_name).await;

        let _ = client.delete_table().table_name(table_name).send().await;
    }

    /// A claims update read the user before a recount counted them, and is
    /// written after. Its condition on `counted_in` makes it read again, so
    /// it does not put back the user's old `counted_in`, which would have the
    /// user counted twice by the next status change.
    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn an_update_prepared_before_a_recount_does_not_uncount_the_user() {
        const TABLE: &str = "oidc-exchange-test-recount-stale-update";
        let client = create_test_client().await;
        create_test_table(&client, TABLE).await;
        let ids = seed_uncounted_users(&client, TABLE, 3, "recount_stale").await;

        let recounted = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let hook_recounted = recounted.clone();
        let writer = repo_with_hook(TABLE, move |operation, earlier| {
            if operation == "PutItem" && earlier == 0 {
                run_on_table(TABLE, |repo| async move {
                    recount_to_completion(&repo).await;
                });
                hook_recounted.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        })
        .await;
        writer
            .update_user(&ids[0], &claims_patch(7))
            .await
            .expect("the update is read again and written");
        assert!(recounted.load(std::sync::atomic::Ordering::SeqCst));
        let user = writer
            .get_user_by_id(&ids[0])
            .await
            .expect("read")
            .expect("user");
        assert_eq!(user.claims.get("n"), Some(&serde_json::Value::from(7)));
        assert_eq!(user.version, INITIAL_USER_VERSION + 1, "written once");

        writer
            .update_user(&ids[0], &status_patch(UserStatus::Suspended))
            .await
            .expect("suspend");
        assert_counts_are_right(&writer, &client, TABLE).await;

        let _ = client.delete_table().table_name(TABLE).send().await;
    }

    /// A status change prepared in the counters' old epoch is written after a
    /// recount started a new one, before the recount reached the user. Only
    /// the counter's condition on the epoch can tell: it sends the change
    /// back, and the change is written again in the new epoch, where it
    /// counts the user in the status entered.
    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn a_status_change_prepared_before_a_recount_is_redone_in_its_epoch() {
        const TABLE: &str = "oidc-exchange-test-recount-stale-status";
        let client = create_test_client().await;
        create_test_table(&client, TABLE).await;
        let ids = seed_uncounted_users(&client, TABLE, 3, "recount_status").await;

        let writer = repo_with_hook(TABLE, move |operation, earlier| {
            if operation == "TransactWriteItems" && earlier == 0 {
                run_on_table(TABLE, |repo| async move {
                    repo.running_or_started_recount(UserRecountMode::Start)
                        .await
                        .expect("start a recount, and count no one yet");
                });
            }
        })
        .await;
        writer
            .update_user(&ids[0], &status_patch(UserStatus::Suspended))
            .await
            .expect("the status change is redone");
        let counts = writer.count_users().await.expect("counts");
        assert_eq!(
            (counts.active, counts.suspended),
            (0, 1),
            "the change counted its user, and no one else is counted yet"
        );
        recount_to_completion(&writer).await;
        assert_counts_are_right(&writer, &client, TABLE).await;
        let counts = writer.count_by_status().await.expect("counts");
        assert_eq!(counts["suspended"], 1);
        assert_eq!(counts["active"], 2);

        let _ = client.delete_table().table_name(TABLE).send().await;
    }

    /// A status change commits between the recount's scan and its
    /// transaction. The recount's condition on the user fails; it reads the
    /// user again, finds them counted by the status change, and counts the
    /// others.
    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn a_user_changed_under_a_recount_is_read_again() {
        const TABLE: &str = "oidc-exchange-test-recount-changed-under";
        let client = create_test_client().await;
        create_test_table(&client, TABLE).await;
        let ids = seed_uncounted_users(&client, TABLE, 5, "recount_under").await;

        let changed = ids[2].clone();
        let mut recounter = repo_with_hook(TABLE, move |operation, earlier| {
            if operation == "TransactWriteItems" && earlier == 0 {
                let changed = changed.clone();
                run_on_table(TABLE, |repo| async move {
                    repo.update_user(&changed, &status_patch(UserStatus::Suspended))
                        .await
                        .expect("change a user the recount has read");
                });
            }
        })
        .await;
        recounter.recount_tuning = RecountTuning {
            scan_limit: 100,
            ..SMALL_STEPS
        };
        let step = recounter
            .recount_users(UserRecountMode::Start)
            .await
            .expect("one step");
        assert_eq!(step.state, UserRecountState::Complete);
        assert_eq!(
            step.counted, 4,
            "the changed user was counted by its change"
        );
        assert_counts_are_right(&recounter, &client, TABLE).await;

        let _ = client.delete_table().table_name(TABLE).send().await;
    }

    /// `start` sent twice at once: both steps read the counter before either
    /// started a recount. The other start reaches the table first. Whether
    /// its recount is still running or already complete when this step's
    /// start arrives, this one is refused and starts no second epoch: it
    /// carries on with the other recount, or answers `complete`.
    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn start_sent_twice_at_once_starts_one_recount() {
        const TABLE: &str = "oidc-exchange-test-recount-start-twice";
        let client = create_test_client().await;
        for other_finishes in [false, true] {
            let _ = client.delete_table().table_name(TABLE).send().await;
            create_test_table(&client, TABLE).await;
            let ids = seed_uncounted_users(&client, TABLE, 20, "recount_twice").await;

            let other_counted = Arc::new(std::sync::atomic::AtomicU64::new(0));
            let other_epoch = Arc::new(Mutex::new(None));
            let (counted, epoch) = (other_counted.clone(), other_epoch.clone());
            let mut this = repo_with_hook(TABLE, move |operation, earlier| {
                // This step's start, after its read of the counter.
                if operation == "UpdateItem" && earlier == 0 {
                    let (counted, epoch) = (counted.clone(), epoch.clone());
                    run_on_table(TABLE, move |mut other| async move {
                        other.recount_tuning = SMALL_STEPS;
                        let total = if other_finishes {
                            recount_to_completion(&other).await.1
                        } else {
                            let step = other
                                .recount_users(UserRecountMode::Start)
                                .await
                                .expect("the other start");
                            assert_eq!(step.state, UserRecountState::Running);
                            step.counted
                        };
                        counted.store(total, Ordering::SeqCst);
                        *epoch.lock().expect("epoch") =
                            counter_epoch(&create_test_client().await, TABLE).await;
                    });
                }
            })
            .await;
            this.recount_tuning = SMALL_STEPS;

            let first = this
                .recount_users(UserRecountMode::Start)
                .await
                .expect("this start");
            let started = other_epoch.lock().expect("epoch").clone();
            assert!(started.is_some(), "the other start began an epoch");
            if other_finishes {
                assert_eq!(
                    first,
                    UserRecount {
                        state: UserRecountState::Complete,
                        examined: 0,
                        counted: 0,
                    },
                    "the other recount is complete, and no second one starts"
                );
            } else {
                assert_eq!(first.state, UserRecountState::Running);
                let (_, rest) = recount_to_completion(&this).await;
                assert_eq!(
                    other_counted.load(Ordering::SeqCst) + first.counted + rest,
                    ids.len() as u64,
                    "both steps worked on one recount, and each user was counted once"
                );
            }
            assert_eq!(
                counter_epoch(&client, TABLE).await,
                started,
                "one epoch started (other finishes: {other_finishes})"
            );
            assert_counts_are_right(&this, &client, TABLE).await;
        }

        let _ = client.delete_table().table_name(TABLE).send().await;
    }

    /// A counter item marked `running` without an epoch, which only a hand
    /// edit can leave behind, has no recount that a step could carry on with.
    /// The stats and a step that may not start say so, and a start replaces
    /// it instead of being refused for ever.
    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn a_start_replaces_a_counter_marked_running_without_an_epoch() {
        const TABLE: &str = "oidc-exchange-test-recount-no-epoch";
        let client = create_test_client().await;
        create_test_table(&client, TABLE).await;
        let ids = seed_uncounted_users(&client, TABLE, 9, "recount_no_epoch").await;
        client
            .put_item()
            .table_name(TABLE)
            .item("pk", AttributeValue::S(STATS_COUNTER_PK.to_string()))
            .item("sk", AttributeValue::S(STATS_COUNTER_SK.to_string()))
            .item("active", AttributeValue::N("4".to_string()))
            .item(
                RECOUNT_STATE_ATTR,
                AttributeValue::S(RECOUNT_RUNNING.to_string()),
            )
            .send()
            .await
            .expect("write the counter by hand");

        let mut repo =
            DynamoRepository::new(client.clone(), TABLE.to_string(), TEST_REUSE_RETENTION_SECS);
        repo.recount_tuning = SMALL_STEPS;
        assert_eq!(
            repo.count_users().await.expect("count_users").recount,
            None,
            "no recount runs without an epoch"
        );
        assert_eq!(
            repo.recount_users(UserRecountMode::Continue)
                .await
                .expect("a step that may not start")
                .state,
            UserRecountState::Idle,
            "as the stats say"
        );
        assert_eq!(counter_epoch(&client, TABLE).await, None, "nothing written");

        let (_, counted) = recount_to_completion(&repo).await;
        assert_eq!(counted, ids.len() as u64);
        assert_counts_are_right(&repo, &client, TABLE).await;

        let _ = client.delete_table().table_name(TABLE).send().await;
    }

    /// The active-session count obeys its named TTL: one walk populates the
    /// cache, calls inside the window are served without touching DynamoDB,
    /// and expiry forces exactly one refresh that sees newer sessions.
    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn active_session_cache_serves_within_ttl_and_refreshes_after_expiry() {
        let table_name = "oidc-exchange-test-capacity-session-cache";
        let (client, probe) = create_probed_client().await;
        create_test_table(&client, table_name).await;

        let repo = DynamoRepository::new(client.clone(), table_name.to_string(), 60)
            .with_stats_cache_ttl(TEST_STATS_CACHE_TTL);

        let user = repo
            .create_user(&NewUser {
                external_id: "google|session_cache_test".to_string(),
                provider: "google".to_string(),
                email: Some("session_cache@example.com".to_string()),
                display_name: None,
            })
            .await
            .expect("create_user");
        let session_for = |hash: String| Session {
            user_id: user.id.clone(),
            refresh_token_hash: oidc_exchange_core::Secret::new(hash),
            family_id: oidc_exchange_core::domain::new_family_id(),
            generation: 0,
            rotated_at: None,
            provider: "google".to_string(),
            expires_at: Timestamp::now() + SignedDuration::from_hours(1),
            device_id: None,
            user_agent: None,
            ip_address: None,
            location: None,
            created_at: Timestamp::now(),
            session_kind: Default::default(),
            audience: String::new(),
            client_id: None,
            client_name: None,
            scopes: Vec::new(),
        };
        repo.store_refresh_token(&session_for("cache_hash_a".to_string()))
            .await
            .expect("store session a");
        repo.store_refresh_token(&session_for("cache_hash_b".to_string()))
            .await
            .expect("store session b");

        // Cold cache: the walk runs once.
        probe.reset();
        let count = repo.count_active_sessions().await.expect("first count");
        assert_eq!(count, 2, "both stored sessions are active");
        assert_eq!(
            probe.request_count(),
            1,
            "the cache-miss walk is a single paginated scan at this table size"
        );

        // Inside the TTL window the cached value serves and no request fires,
        // even though the underlying truth has changed.
        repo.store_refresh_token(&session_for("cache_hash_c".to_string()))
            .await
            .expect("store session c");
        probe.reset();
        let cached = repo.count_active_sessions().await.expect("cached count");
        assert_eq!(cached, 2, "within the TTL the cached count serves");
        assert_eq!(
            probe.request_count(),
            0,
            "no walk may run inside the named TTL window"
        );

        // After expiry the next call refreshes and sees the newer session.
        tokio::time::sleep(TEST_STATS_CACHE_EXPIRY_WAIT).await;
        probe.reset();
        let refreshed = repo.count_active_sessions().await.expect("refreshed count");
        assert_eq!(refreshed, 3, "expiry forces the walk to see session c");
        assert_eq!(
            probe.request_count(),
            1,
            "expiry triggers exactly one refresh walk"
        );

        // Clean up
        let _ = client.delete_table().table_name(table_name).send().await;
    }

    // -----------------------------------------------------------------------
    // Refresh-token rotation and reuse detection (task 06)
    // -----------------------------------------------------------------------

    use oidc_exchange_test_utils::session_contract;

    /// The roster-maintenance conditions require the fixture users the shared
    /// suite writes sessions for to exist first. Seeds their profile items
    /// directly (their ids are fixed by the harness, while `create_user`
    /// mints its own) — the same pattern `seed_fixture_users` uses on
    /// Postgres.
    async fn seed_fixture_users(client: &aws_sdk_dynamodb::Client, table: &str, user_ids: &[&str]) {
        for user_id in user_ids {
            let user = User {
                id: user_id.to_string(),
                external_id: format!("external|{user_id}"),
                provider: "conformance".to_string(),
                email: None,
                display_name: None,
                metadata: HashMap::new(),
                claims: HashMap::new(),
                status: UserStatus::Active,
                version: INITIAL_USER_VERSION,
                created_at: Timestamp::now(),
                updated_at: Timestamp::now(),
            };
            client
                .put_item()
                .table_name(table)
                .set_item(Some(user_to_item(&user)))
                .condition_expression("attribute_not_exists(pk)")
                .send()
                .await
                .expect("seed fixture user item");

            // The dedicated roster item `create_user` would have written (the
            // suite fixes the user ids, so the items are seeded directly).
            client
                .put_item()
                .table_name(table)
                .set_item(Some(HashMap::from([
                    (
                        "pk".to_string(),
                        AttributeValue::S(format!("USER#{user_id}")),
                    ),
                    ("sk".to_string(), DynamoRepository::user_sk()),
                    ("families".to_string(), AttributeValue::M(HashMap::new())),
                ])))
                .condition_expression("attribute_not_exists(pk)")
                .send()
                .await
                .expect("seed fixture roster item");
        }
    }

    /// Write a pre-rotation session item exactly as a pre-rotation deployment
    /// would have: no `family_id`, no `generation`, no `rotated_at`, and none
    /// of the later multi-audience attributes.
    async fn seed_legacy_session(
        client: &aws_sdk_dynamodb::Client,
        table: &str,
        token_hash: &str,
        user_id: &str,
    ) {
        seed_fixture_users(client, table, &[user_id]).await;
        let mut session = session_contract::generation_session(
            user_id,
            &session_contract::fixture_family_id("dynamo-legacy:placeholder"),
            0,
            token_hash.to_string(),
            Timestamp::now() + SignedDuration::from_hours(24),
            Timestamp::now(),
            None,
        );
        session.family_id = String::new();
        let mut item = schema::session_to_item(&session);
        assert!(item.remove("family_id").is_some());
        assert!(item.remove("generation").is_some());
        assert!(item.remove("rotated_at").is_none(), "gen 0 has none");
        strip_multi_audience_attributes(&mut item);
        client
            .put_item()
            .table_name(table)
            .set_item(Some(item))
            .condition_expression("attribute_not_exists(pk)")
            .send()
            .await
            .expect("seed legacy session item");
    }

    /// Remove the attributes a pre-multi-audience deployment never wrote.
    fn strip_multi_audience_attributes(item: &mut HashMap<String, AttributeValue>) {
        for field in [
            "session_kind",
            "audience",
            "client_id",
            "client_name",
            "scopes",
        ] {
            item.remove(field);
        }
    }

    async fn retired_item_count(client: &aws_sdk_dynamodb::Client, table: &str) -> u64 {
        let result = client
            .scan()
            .table_name(table)
            .filter_expression("#sk = :sk")
            .expression_attribute_names("#sk", "sk")
            .expression_attribute_values(":sk", AttributeValue::S(schema::RETIRED_SK.to_string()))
            .select(aws_sdk_dynamodb::types::Select::Count)
            .send()
            .await
            .expect("count retirement items");
        result.count().try_into().expect("non-negative count")
    }

    /// The full SR1–SR5 shared suite against the DynamoDB store. One tag
    /// namespaces every fixture the suite creates; each test gets its own
    /// table so concurrent ignored runs cannot collide.
    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn dynamo_session_store_meets_sr1_through_sr5() {
        let table_name = "oidc-exchange-test-session-conformance";
        let client = create_test_client().await;
        create_test_table(&client, table_name).await;
        seed_fixture_users(
            &client,
            table_name,
            &[
                "usr_conformance",
                "usr_shared",
                session_contract::LISTING_USER,
                session_contract::LISTING_OTHER_USER,
            ],
        )
        .await;
        // The multi-audience assertions derive their owners from the tag.
        let tag = "dynamo-session-conformance";
        let multi_audience_users: Vec<String> = [
            ("binding", "owner"),
            ("bykind", "owner"),
            ("bykind", "other"),
            ("scopes", "owner"),
            ("scoperace", "owner"),
        ]
        .iter()
        .map(|(suffix, label)| session_contract::fixture_user_id(&format!("{tag}:{suffix}"), label))
        .collect();
        let multi_audience_refs: Vec<&str> =
            multi_audience_users.iter().map(String::as_str).collect();
        seed_fixture_users(&client, table_name, &multi_audience_refs).await;

        // The suite reads `count_active_sessions` before and after a
        // revocation within one second; a minimal stats-cache TTL keeps that
        // read a fresh walk instead of the cached pre-revocation count.
        let repo = DynamoRepository::new(
            client.clone(),
            table_name.to_string(),
            TEST_REUSE_RETENTION_SECS,
        )
        .with_stats_cache_ttl(MIN_STATS_CACHE_TTL);
        session_contract::assert_full_conformance(&repo, tag).await;

        // Clean up
        let _ = client.delete_table().table_name(table_name).send().await;
    }

    /// The full OA1–OA8 OAuth 2.1 persistence suite against the DynamoDB
    /// store, including the sweep-reclamation case: DynamoDB TTL is eventual,
    /// so `cleanup_expired_sessions` must reap expired `AUTH_TX#` /
    /// `AUTH_CODE#` items itself. Own table, so concurrent ignored runs and
    /// re-runs cannot collide.
    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn dynamo_oauth21_store_meets_oa1_through_oa8() {
        let table_name = "oidc-exchange-test-oauth21-conformance";
        let client = create_test_client().await;
        create_test_table(&client, table_name).await;
        let repo = DynamoRepository::new(
            client.clone(),
            table_name.to_string(),
            TEST_REUSE_RETENTION_SECS,
        );
        oidc_exchange_test_utils::oauth21_contract::assert_full_oauth21_conformance(
            &repo,
            "dynamo-oauth21-conformance",
        )
        .await;

        // Clean up
        let _ = client.delete_table().table_name(table_name).send().await;
    }

    /// A user's code index carries a `ttl` well past the last code it lists; an
    /// approval drops the entries that no listing can want any more, and the
    /// sweep leaves the item alone.
    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn the_code_index_is_pruned_and_expires() {
        use oidc_exchange_test_utils::oauth21_contract as oauth;

        let table_name = "oidc-exchange-test-oauth21-code-index";
        let client = create_test_client().await;
        create_test_table(&client, table_name).await;
        let repo = DynamoRepository::new(
            client.clone(),
            table_name.to_string(),
            TEST_REUSE_RETENTION_SECS,
        );
        let tag = "dynamo-code-index";
        let user_id = oauth::fixture_oauth_user_id(tag);
        let base = oauth::oauth21_base_instant();
        let indexed = async || {
            let mut index = repo.get_auth_code_index(&user_id).await.expect("index");
            index.sort();
            index
        };
        let entries = |codes: &[&AuthorizationCode]| {
            let mut entries: Vec<_> = codes
                .iter()
                .map(|code| (code.code_hash.expose().clone(), code.expires_at))
                .collect();
            entries.sort();
            entries
        };

        let first = oauth::approved_code(&repo, tag, "first", base).await;
        let second =
            oauth::approved_code(&repo, tag, "second", base + SignedDuration::from_mins(1)).await;
        repo.cleanup_expired_sessions().await.expect("sweep");
        assert_eq!(indexed().await, entries(&[&first, &second]));

        let later = first.expires_at + AUTH_CODE_LOOKBACK_MAX;
        let third = oauth::approved_code(&repo, tag, "third", later).await;
        assert_eq!(indexed().await, entries(&[&second, &third]));

        let item = client
            .get_item()
            .table_name(table_name)
            .key("pk", AttributeValue::S(format!("USER#{user_id}")))
            .key("sk", AttributeValue::S(AUTH_CODE_INDEX_SK.to_string()))
            .send()
            .await
            .expect("get index")
            .item
            .expect("index item");
        assert_eq!(
            item["ttl"],
            epoch_ttl_attribute(third.expires_at + AUTH_CODE_INDEX_RETENTION)
        );

        // Clean up
        let _ = client.delete_table().table_name(table_name).send().await;
    }

    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn sign_out_ends_a_session_that_is_being_refreshed() {
        let table_name = "oidc-exchange-test-dynamo-sign-out";
        let client = create_test_client().await;
        create_test_table(&client, table_name).await;
        let repo = || {
            DynamoRepository::new(
                client.clone(),
                table_name.to_string(),
                TEST_REUSE_RETENTION_SECS,
            )
        };
        revoke_contract::assert_sign_out_ends_a_session_that_is_being_refreshed(repo(), repo())
            .await;

        // Clean up
        let _ = client.delete_table().table_name(table_name).send().await;
    }

    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn a_replaced_token_works_in_its_grace_period() {
        let table_name = "oidc-exchange-test-dynamo-grace";
        let client = create_test_client().await;
        create_test_table(&client, table_name).await;
        let repo = || {
            DynamoRepository::new(
                client.clone(),
                table_name.to_string(),
                TEST_REUSE_RETENTION_SECS,
            )
        };
        grace_contract::assert_a_replaced_token_works_in_its_grace_period(repo(), repo()).await;

        // Clean up
        let _ = client.delete_table().table_name(table_name).send().await;
    }

    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn a_replaced_token_is_reuse_after_its_grace_period() {
        let table_name = "oidc-exchange-test-dynamo-grace-over";
        let client = create_test_client().await;
        create_test_table(&client, table_name).await;
        let repo = || {
            DynamoRepository::new(
                client.clone(),
                table_name.to_string(),
                TEST_REUSE_RETENTION_SECS,
            )
        };
        grace_contract::assert_a_replaced_token_is_reuse_after_its_grace_period(repo(), repo())
            .await;

        // Clean up
        let _ = client.delete_table().table_name(table_name).send().await;
    }

    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn sign_out_ends_a_session_from_before_rotation() {
        let table_name = "oidc-exchange-test-dynamo-sign-out-legacy";
        let client = create_test_client().await;
        create_test_table(&client, table_name).await;
        for token in revoke_contract::PRE_ROTATION_TOKENS {
            let hash = session_contract::fixture_hash(token);
            seed_legacy_session(&client, table_name, &hash, &format!("usr_{token}")).await;
        }
        let repo = || {
            DynamoRepository::new(
                client.clone(),
                table_name.to_string(),
                TEST_REUSE_RETENTION_SECS,
            )
        };
        revoke_contract::assert_sign_out_ends_a_session_from_before_rotation(repo(), repo()).await;

        // Clean up
        let _ = client.delete_table().table_name(table_name).send().await;
    }

    /// A legacy row's first redemption swaps atomically but writes no
    /// retirement record — there is no prior generation to detect reuse
    /// against — and the presented hash reads Unknown afterwards. The
    /// replacement carries the caller's newly-minted family; nothing here
    /// synthesizes one.
    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn legacy_row_first_redemption_swaps_without_retirement_record() {
        let table_name = "oidc-exchange-test-dynamo-legacy-first-redemption";
        let client = create_test_client().await;
        create_test_table(&client, table_name).await;
        let repo = DynamoRepository::new(
            client.clone(),
            table_name.to_string(),
            TEST_REUSE_RETENTION_SECS,
        );

        let legacy_hash = session_contract::fixture_hash("dynamo-legacy:first-redemption");
        seed_legacy_session(&client, table_name, &legacy_hash, "usr_legacy").await;

        // Classification is storage-factual: the sentinel-carrying row is Live.
        let live = repo
            .resolve_refresh_token(&legacy_hash)
            .await
            .expect("resolve legacy row");
        match &live {
            RefreshResolution::Live(session) => {
                assert_eq!(session.family_id, "", "sentinel family on read");
                assert_eq!(session.generation, 0);
                assert_eq!(session.rotated_at, None);
            }
            other => panic!("the stored legacy row must resolve Live, got {other:?}"),
        }

        let base = Timestamp::now();
        let new_family = session_contract::fixture_family_id("dynamo-legacy:new-fam");
        assert!(is_valid_family_id(&new_family));
        if let RefreshResolution::Live(legacy) = &live {
            let replacement = Session {
                refresh_token_hash: Secret::new(format!("{legacy_hash}-next")),
                family_id: new_family.clone(),
                generation: 0,
                rotated_at: None,
                expires_at: base + SignedDuration::from_hours(24),
                created_at: base,
                ..legacy.clone()
            };

            let won = repo
                .rotate_refresh_token(&legacy_hash, &replacement)
                .await
                .expect("legacy first-redemption swap");
            assert!(won, "an uncontended legacy redemption must win its CAS");

            assert_eq!(
                repo.resolve_refresh_token(&legacy_hash)
                    .await
                    .expect("resolve consumed hash"),
                RefreshResolution::Unknown,
                "a consumed legacy row has no retained record and must read Unknown"
            );
            match repo
                .resolve_refresh_token(replacement.refresh_token_hash.expose())
                .await
                .expect("resolve replacement")
            {
                RefreshResolution::Live(session) => {
                    assert_eq!(session.family_id, new_family);
                    assert_eq!(session.user_id, "usr_legacy");
                }
                other => panic!("replacement must be Live, got {other:?}"),
            }
            assert_eq!(
                retired_item_count(&client, table_name).await,
                0,
                "a legacy first redemption must not leave a retirement record"
            );
        } else {
            unreachable!("checked Live above");
        }

        // Clean up
        let _ = client.delete_table().table_name(table_name).send().await;
    }

    /// Negative space: a losing CAS against a legacy row writes nothing at all.
    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn legacy_row_failed_cas_leaves_store_untouched() {
        let table_name = "oidc-exchange-test-dynamo-legacy-failed-cas";
        let client = create_test_client().await;
        create_test_table(&client, table_name).await;
        let repo = DynamoRepository::new(
            client.clone(),
            table_name.to_string(),
            TEST_REUSE_RETENTION_SECS,
        );

        let legacy_hash = session_contract::fixture_hash("dynamo-legacy:cas-failure");
        seed_legacy_session(&client, table_name, &legacy_hash, "usr_legacy").await;

        let base = Timestamp::now();
        let replacement = Session {
            refresh_token_hash: Secret::new(format!("{legacy_hash}-next")),
            family_id: session_contract::fixture_family_id("dynamo-legacy:cas-fam"),
            user_id: "usr_legacy".to_string(),
            provider: "google".to_string(),
            expires_at: base + SignedDuration::from_hours(24),
            rotated_at: None,
            device_id: None,
            user_agent: None,
            ip_address: None,
            location: None,
            created_at: base,
            generation: 0,
            session_kind: Default::default(),
            audience: String::new(),
            client_id: None,
            client_name: None,
            scopes: Vec::new(),
        };

        let won = repo
            .rotate_refresh_token("no-such-live-hash", &replacement)
            .await
            .expect("rotation against an unknown live hash");
        assert!(!won, "a missing live generation must lose the CAS");
        assert!(
            repo.get_session_by_refresh_token(&Secret::new(legacy_hash.clone()))
                .await
                .expect("read legacy row")
                .is_some(),
            "the legacy row must survive the lost race"
        );
        assert_eq!(
            retired_item_count(&client, table_name).await,
            0,
            "no retirement record may appear when the CAS fails"
        );
        assert!(
            repo.get_session_by_refresh_token(&replacement.refresh_token_hash)
                .await
                .expect("read replacement")
                .is_none(),
            "the loser's replacement must never be installed"
        );

        // Clean up
        let _ = client.delete_table().table_name(table_name).send().await;
    }

    /// Transaction rollback: when the replacement's condition fails
    /// mid-transaction (its hash colliding with an existing live row), the
    /// whole unit cancels — the live generation is untouched, no orphaned
    /// retirement record exists, and — per the DoD — only the *live*
    /// generation's cancellation maps to `false`; this one is a store error.
    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn failed_replacement_insert_rolls_back_delete_and_retirement() {
        let table_name = "oidc-exchange-test-dynamo-rollback";
        let client = create_test_client().await;
        create_test_table(&client, table_name).await;
        seed_fixture_users(&client, table_name, &["usr_rollback", "usr_blocker"]).await;
        let repo = DynamoRepository::new(
            client.clone(),
            table_name.to_string(),
            TEST_REUSE_RETENTION_SECS,
        );

        let chain = session_contract::family_chain("dynamo:rollback", 0, "usr_rollback");
        repo.store_refresh_token(&chain.gen0)
            .await
            .expect("store gen0");

        // An unrelated live row already occupying the replacement's hash: the
        // mid-transaction collision that forces the rollback.
        let blocker = Session {
            refresh_token_hash: chain.gen1.refresh_token_hash.clone(),
            family_id: session_contract::fixture_family_id("dynamo:rollback:blocker-fam"),
            user_id: "usr_blocker".to_string(),
            ..chain.gen1.clone()
        };
        repo.store_refresh_token(&blocker)
            .await
            .expect("store blocker");

        let result = repo
            .rotate_refresh_token(chain.gen0.refresh_token_hash.expose(), &chain.gen1)
            .await;
        // The collision fails statement 1 (the replacement put), not
        // statement 0 (the live delete), so it must surface as an error —
        // never silently as a lost race.
        match &result {
            Err(Error::StoreError { detail }) => {
                assert!(!detail.is_empty(), "StoreError detail should explain it");
            }
            Ok(won) => panic!("the colliding insert must fail, got rotate={won}"),
            Err(other) => panic!("expected Error::StoreError, got {other:?}"),
        }

        // Rollback completeness: the live generation is still there with its
        // roster entry, no retirement record was written, the blocker is
        // untouched.
        assert_eq!(
            repo.get_session_by_refresh_token(&chain.gen0.refresh_token_hash)
                .await
                .expect("read gen0 after rollback"),
            Some(chain.gen0),
            "the cancelled transaction must have left the live generation intact"
        );
        assert_eq!(
            retired_item_count(&client, table_name).await,
            0,
            "no orphaned retirement record may survive the rollback"
        );
        assert!(
            repo.get_session_by_refresh_token(&blocker.refresh_token_hash)
                .await
                .expect("read blocker after rollback")
                .is_some(),
            "the blocking row must be untouched"
        );

        // Clean up
        let _ = client.delete_table().table_name(table_name).send().await;
    }

    /// `revoke_all_user_sessions` removes the user's live generations *and*
    /// their retained retirement records from the authoritative roster,
    /// leaving other users untouched.
    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn revoke_all_user_sessions_sweeps_retired_records_of_that_user_only() {
        let table_name = "oidc-exchange-test-dynamo-revoke-all";
        let client = create_test_client().await;
        create_test_table(&client, table_name).await;
        seed_fixture_users(&client, table_name, &["usr_mine", "usr_theirs"]).await;
        let repo = DynamoRepository::new(
            client.clone(),
            table_name.to_string(),
            TEST_REUSE_RETENTION_SECS,
        );

        let mine = session_contract::family_chain("dynamo:revoke-all", 0, "usr_mine");
        let theirs = session_contract::family_chain("dynamo:revoke-all", 1, "usr_theirs");
        repo.store_refresh_token(&mine.gen0)
            .await
            .expect("store mine");
        repo.store_refresh_token(&theirs.gen0)
            .await
            .expect("store theirs");
        assert!(
            repo.rotate_refresh_token(mine.gen0.refresh_token_hash.expose(), &mine.gen1)
                .await
                .expect("rotate mine"),
            "my rotation must win"
        );
        assert!(
            repo.rotate_refresh_token(theirs.gen0.refresh_token_hash.expose(), &theirs.gen1)
                .await
                .expect("rotate theirs"),
            "their rotation must win"
        );
        assert_eq!(
            retired_item_count(&client, table_name).await,
            2,
            "one retirement record per rotation"
        );

        repo.revoke_all_user_sessions("usr_mine")
            .await
            .expect("revoke all mine");

        assert_eq!(
            repo.resolve_refresh_token(mine.gen1.refresh_token_hash.expose())
                .await
                .expect("resolve my live"),
            RefreshResolution::Unknown,
            "my live generation must be gone"
        );
        assert_eq!(
            repo.resolve_refresh_token(mine.gen0.refresh_token_hash.expose())
                .await
                .expect("resolve my retired"),
            RefreshResolution::Unknown,
            "my retirement record must be gone"
        );
        match repo
            .resolve_refresh_token(theirs.gen1.refresh_token_hash.expose())
            .await
            .expect("resolve their live")
        {
            RefreshResolution::Live(session) => assert_eq!(session.user_id, "usr_theirs"),
            other => panic!("another user's family must survive my revocation, got {other:?}"),
        }
        assert_eq!(
            retired_item_count(&client, table_name).await,
            1,
            "only the other user's retirement record remains"
        );

        // Clean up
        let _ = client.delete_table().table_name(table_name).send().await;
    }

    /// **GSI-staleness regression.** Revocation runs immediately after the
    /// writes it revokes — inside the window where GSI1 replication lag could
    /// hide them from an index query — and must still remove everything and
    /// report it honestly. This pins the sequencing that breaks a GSI-only
    /// implementation (`g3-dynamo-revoke-all-gsi-incompleteness`): owner
    /// discovery scans the base table under strong consistency and member
    /// enumeration reads the user-item roster, so index freshness is
    /// irrelevant to completeness. (An emulator cannot *manufacture* real
    /// replication lag; what it proves is that nothing in the implementation
    /// depends on waiting one out.)
    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn revoke_immediately_after_writes_is_complete_despite_gsi_lag_window() {
        let table_name = "oidc-exchange-test-dynamo-gsi-staleness";
        let client = create_test_client().await;
        create_test_table(&client, table_name).await;
        seed_fixture_users(&client, table_name, &["usr_stale_gsi"]).await;
        let repo = DynamoRepository::new(
            client.clone(),
            table_name.to_string(),
            TEST_REUSE_RETENTION_SECS,
        );

        let chain = session_contract::family_chain("dynamo:stale-gsi", 0, "usr_stale_gsi");
        let sibling = session_contract::family_chain("dynamo:stale-gsi", 1, "usr_stale_gsi");

        // Store and rotate back-to-back, then revoke with zero delay: the
        // freshest possible state, i.e. maximal staleness for any index read.
        repo.store_refresh_token(&chain.gen0)
            .await
            .expect("store gen0");
        assert!(
            repo.rotate_refresh_token(chain.gen0.refresh_token_hash.expose(), &chain.gen1)
                .await
                .expect("rotate"),
            "the rotation must win"
        );
        repo.store_refresh_token(&sibling.gen0)
            .await
            .expect("store sibling");

        // Family revocation: one live generation + one retirement record.
        let removed = repo
            .revoke_family(&chain.user_id, &chain.family_id)
            .await
            .expect("revoke family immediately after writes");
        assert_eq!(
            removed, 2,
            "revocation must count exactly the roster-named entries despite the GSI window"
        );
        assert_eq!(
            repo.resolve_refresh_token(chain.gen1.refresh_token_hash.expose())
                .await
                .expect("resolve revoked live"),
            RefreshResolution::Unknown,
            "a just-written generation must not survive an immediate family revocation"
        );
        assert_eq!(
            repo.resolve_refresh_token(chain.gen0.refresh_token_hash.expose())
                .await
                .expect("resolve revoked retired"),
            RefreshResolution::Unknown,
            "a just-written retirement record must not survive either"
        );

        // All-user revocation over the sibling, same freshness regime.
        repo.revoke_all_user_sessions("usr_stale_gsi")
            .await
            .expect("revoke all immediately after write");
        assert_eq!(
            repo.resolve_refresh_token(sibling.gen0.refresh_token_hash.expose())
                .await
                .expect("resolve sibling after revoke-all"),
            RefreshResolution::Unknown,
            "an immediately-revoked fresh session must be removed by revoke_all too"
        );
        assert_eq!(
            repo.count_active_sessions().await.expect("active count"),
            0,
            "nothing survives the two immediate revocations"
        );

        // Clean up
        let _ = client.delete_table().table_name(table_name).send().await;
    }

    /// Every session mutation leaves the item and the authoritative roster
    /// mutually consistent: storing files both, rotating moves both, and a
    /// strongly consistent roster read reflects each step. Negative space:
    /// storing for a user whose profile item does not exist is refused (the
    /// roster arm's condition cancels the transaction) rather than writing an
    /// unfindable credential.
    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn session_mutations_leave_storage_and_roster_mutually_consistent() {
        let table_name = "oidc-exchange-test-dynamo-roster-consistency";
        let client = create_test_client().await;
        create_test_table(&client, table_name).await;
        seed_fixture_users(&client, table_name, &["usr_roster"]).await;
        let repo = DynamoRepository::new(
            client.clone(),
            table_name.to_string(),
            TEST_REUSE_RETENTION_SECS,
        );

        let chain = session_contract::family_chain("dynamo:roster", 0, "usr_roster");

        // Negative space first: no profile item exists for a phantom user.
        let phantom = session_contract::generation_session(
            "usr_phantom",
            &chain.family_id,
            0,
            format!("{}-phantom", chain.gen0.refresh_token_hash.expose()),
            chain.gen0.expires_at,
            chain.gen0.created_at,
            None,
        );
        let err = repo
            .store_refresh_token(&phantom)
            .await
            .expect_err("storing for a nonexistent user must fail");
        match err {
            Error::StoreError { .. } => {}
            other => panic!("expected Error::StoreError for phantom-user store, got {other:?}"),
        }
        assert!(
            repo.get_session_by_refresh_token(&phantom.refresh_token_hash)
                .await
                .expect("read phantom session")
                .is_none(),
            "the refused store must not have written the session item"
        );

        // Store gen0 → the roster names it as the family's only member/live.
        repo.store_refresh_token(&chain.gen0)
            .await
            .expect("store gen0");
        let roster = repo
            .get_user_roster("usr_roster")
            .await
            .expect("read roster after store");
        assert_eq!(
            roster.sessions,
            vec![chain.gen0.refresh_token_hash.expose().clone()]
        );
        let family = roster
            .families
            .get(&chain.family_id)
            .expect("store must create the family entry");
        assert!(family.live == *chain.gen0.refresh_token_hash.expose());
        assert_eq!(
            family.members,
            vec![chain.gen0.refresh_token_hash.expose().clone()]
        );

        // Rotate → the roster swaps live to gen1 and remembers gen0.
        assert!(
            repo.rotate_refresh_token(chain.gen0.refresh_token_hash.expose(), &chain.gen1)
                .await
                .expect("rotate"),
            "the rotation must win"
        );
        let roster = repo
            .get_user_roster("usr_roster")
            .await
            .expect("read roster after rotation");
        assert_eq!(
            roster.sessions,
            vec![chain.gen1.refresh_token_hash.expose().clone()]
        );
        let family = roster
            .families
            .get(&chain.family_id)
            .expect("rotation keeps the family entry");
        assert!(family.live == *chain.gen1.refresh_token_hash.expose());
        assert_eq!(family.members.len(), 2, "gen0 joins the remembered members");
        assert!(
            family
                .members
                .contains(chain.gen0.refresh_token_hash.expose()),
            "the retired generation must join the family's member set"
        );
        assert!(
            repo.revoke_family(&chain.user_id, &chain.family_id)
                .await
                .expect("final revoke")
                >= 2,
            "the family now holds one live plus one retained record to remove"
        );

        // After revocation the roster is clean again.
        let roster = repo
            .get_user_roster("usr_roster")
            .await
            .expect("read roster after revoke");
        assert!(
            !roster.families.contains_key(&chain.family_id),
            "revocation removes the family's roster entry"
        );

        // Clean up
        let _ = client.delete_table().table_name(table_name).send().await;
    }

    /// A rotation builds the roster's new `sessions` set from a read taken
    /// before its transaction. A session of another family stored for the
    /// same user in between must not be dropped from the roster by that
    /// stale set: the attempt reports `RosterMoved` with nothing written,
    /// and `rotate_refresh_token` retries against a fresh read.
    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn rotation_against_a_stale_roster_read_never_drops_a_concurrent_session() {
        let table_name = "oidc-exchange-test-dynamo-roster-stale-read";
        let client = create_test_client().await;
        create_test_table(&client, table_name).await;
        let user = "usr_stale_roster";
        seed_fixture_users(&client, table_name, &[user]).await;
        let repo = DynamoRepository::new(
            client.clone(),
            table_name.to_string(),
            TEST_REUSE_RETENTION_SECS,
        );

        let rotating = session_contract::family_chain("dynamo:stale-roster", 0, user);
        let other = session_contract::family_chain("dynamo:stale-roster", 1, user);
        let live_hash = rotating.gen0.refresh_token_hash.expose().clone();
        let other_hash = other.gen0.refresh_token_hash.expose().clone();
        repo.store_refresh_token(&rotating.gen0)
            .await
            .expect("store rotating gen0");

        // The interleaving: the rotation reads the roster, then another
        // family's session commits, then the rotation's transaction runs.
        let stale = repo.get_user_roster(user).await.expect("stale roster read");
        repo.store_refresh_token(&other.gen0)
            .await
            .expect("store the other family");

        let attempt = repo
            .rotate_against_roster(&live_hash, &rotating.gen0, &rotating.gen1, None, &stale)
            .await
            .expect("stale attempt");
        assert_eq!(attempt, RosterSwap::RosterMoved);
        let roster = repo.get_user_roster(user).await.expect("roster");
        assert!(
            roster.sessions.contains(&other_hash) && roster.sessions.contains(&live_hash),
            "a refused attempt writes nothing: {:?}",
            roster.sessions
        );
        assert!(
            repo.get_session_by_refresh_token(&rotating.gen1.refresh_token_hash)
                .await
                .expect("read gen1")
                .is_none(),
            "a refused attempt must not install the replacement"
        );

        // The public method re-reads and completes; both sessions stay named.
        assert!(repo
            .rotate_refresh_token(&live_hash, &rotating.gen1)
            .await
            .expect("rotate"));
        let roster = repo.get_user_roster(user).await.expect("roster");
        let mut sessions = roster.sessions.clone();
        sessions.sort();
        let mut expected = vec![
            other_hash.clone(),
            rotating.gen1.refresh_token_hash.expose().clone(),
        ];
        expected.sort();
        assert_eq!(sessions, expected);

        // The other family is still rotatable and revocable through the
        // roster (a dropped hash made both fail).
        assert!(repo
            .rotate_refresh_token(&other_hash, &other.gen1)
            .await
            .expect("rotate the other family"));
        assert_eq!(
            repo.revoke_all_user_sessions(user)
                .await
                .expect("revoke all"),
            2
        );
        for session in [&rotating.gen1, &other.gen1] {
            assert!(repo
                .get_session_by_refresh_token(&session.refresh_token_hash)
                .await
                .expect("read after revoke-all")
                .is_none());
        }

        let _ = client.delete_table().table_name(table_name).send().await;
    }

    /// Calls `before` ahead of each request with the operation's name and how
    /// many requests for it came earlier, so that a test can change the table
    /// in the middle of a repository call.
    struct BeforeRequest<F> {
        seen: Mutex<HashMap<String, usize>>,
        before: F,
    }

    impl<F> std::fmt::Debug for BeforeRequest<F> {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("BeforeRequest")
        }
    }

    impl<F: Fn(&str, usize) + Send + Sync> aws_sdk_dynamodb::config::Intercept for BeforeRequest<F> {
        fn name(&self) -> &'static str {
            "before_request"
        }

        fn read_before_transmit(
            &self,
            context: &aws_smithy_runtime_api::client::interceptors::context::BeforeTransmitInterceptorContextRef<
                '_,
            >,
            _runtime_components: &aws_sdk_dynamodb::config::RuntimeComponents,
            _cfg: &mut aws_smithy_types::config_bag::ConfigBag,
        ) -> std::result::Result<(), aws_smithy_runtime_api::box_error::BoxError> {
            let target = context
                .request()
                .headers()
                .get("x-amz-target")
                .expect("every DynamoDB request names its operation");
            let operation = target.rsplit('.').next().unwrap_or(target).to_string();
            let earlier = {
                let mut seen = self.seen.lock().expect("seen mutex");
                let count = seen.entry(operation.clone()).or_default();
                *count += 1;
                *count - 1
            };
            (self.before)(&operation, earlier);
            Ok(())
        }
    }

    /// Replaces the answer to the first `refusals` `TransactGetItems` requests
    /// with the one that AWS documents for a cancelled transaction, with `code`
    /// as the reason. Floci applies a transaction in one step, so it has no
    /// moment at which it would refuse one.
    #[derive(Debug)]
    struct RefuseReads {
        code: &'static str,
        refusals: AtomicUsize,
    }

    impl aws_sdk_dynamodb::config::Intercept for RefuseReads {
        fn name(&self) -> &'static str {
            "refuse_reads"
        }

        fn modify_before_deserialization(
            &self,
            context: &mut aws_smithy_runtime_api::client::interceptors::context::BeforeDeserializationInterceptorContextMut<
                '_,
            >,
            _runtime_components: &aws_sdk_dynamodb::config::RuntimeComponents,
            cfg: &mut aws_smithy_types::config_bag::ConfigBag,
        ) -> std::result::Result<(), aws_smithy_runtime_api::box_error::BoxError> {
            let is_read = cfg
                .load::<aws_smithy_runtime_api::client::orchestrator::Metadata>()
                .is_some_and(|operation| operation.name() == "TransactGetItems");
            let left = self.refusals.load(Ordering::SeqCst);
            if !is_read || left == 0 {
                return Ok(());
            }
            self.refusals.store(left - 1, Ordering::SeqCst);
            let body = serde_json::json!({
                "__type": "com.amazonaws.dynamodb.v20120810#TransactionCanceledException",
                "Message": "Transaction cancelled, please refer cancellation reasons for specific \
                            reasons",
                "CancellationReasons": [{ "Code": self.code }, { "Code": "None" }],
            });
            *context.response_mut() =
                aws_smithy_runtime_api::client::orchestrator::HttpResponse::new(
                    400.try_into()?,
                    aws_smithy_types::body::SdkBody::from(body.to_string()),
                );
            Ok(())
        }
    }

    /// A repository on `table_name` whose requests first go through `before`.
    async fn repo_with_hook(
        table_name: &str,
        before: impl Fn(&str, usize) + Send + Sync + 'static,
    ) -> DynamoRepository {
        repo_with_refused_reads(table_name, TRANSACTION_CONFLICT_CODE, 0, before).await
    }

    /// [`repo_with_hook`], with the first `refusals` `TransactGetItems` requests
    /// refused for the reason `code`.
    async fn repo_with_refused_reads(
        table_name: &str,
        code: &'static str,
        refusals: usize,
        before: impl Fn(&str, usize) + Send + Sync + 'static,
    ) -> DynamoRepository {
        let config = create_test_client()
            .await
            .config()
            .to_builder()
            .interceptor(BeforeRequest {
                seen: Mutex::default(),
                before,
            })
            .interceptor(RefuseReads {
                code,
                refusals: AtomicUsize::new(refusals),
            })
            .build();
        DynamoRepository::new(
            aws_sdk_dynamodb::Client::from_conf(config),
            table_name.to_string(),
            TEST_REUSE_RETENTION_SECS,
        )
    }

    /// Run `work` against `table_name` to completion on a thread of its own,
    /// which a hook of [`repo_with_hook`] can wait for.
    fn run_on_table<Fut: Future<Output = ()>>(
        table_name: &'static str,
        work: impl FnOnce(DynamoRepository) -> Fut + Send + 'static,
    ) {
        std::thread::spawn(move || {
            tokio::runtime::Runtime::new()
                .expect("runtime")
                .block_on(async {
                    work(DynamoRepository::new(
                        create_test_client().await,
                        table_name.to_string(),
                        TEST_REUSE_RETENTION_SECS,
                    ))
                    .await;
                });
        })
        .join()
        .expect("the work of a hook must succeed");
    }

    /// The next generation of `live`, whose hash starts with `prefix`.
    fn refreshed(live: &Session, prefix: &str) -> Session {
        let generation = live.generation + 1;
        let mut next = live.clone();
        next.generation = generation;
        next.rotated_at = Some(Timestamp::now());
        next.refresh_token_hash = Secret::new(format!(
            "{prefix}{}",
            session_contract::fixture_hash(&format!("{}:{generation}", live.family_id))
        ));
        next
    }

    /// A session is listed even if it is refreshed before each read of it,
    /// and a listing that cannot catch up with the refreshes fails. It must
    /// not answer that the session is not there.
    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn a_listing_follows_a_session_that_keeps_being_refreshed() {
        const TABLE: &str = "oidc-exchange-test-dynamo-list-refresh";
        let client = create_test_client().await;
        create_test_table(&client, TABLE).await;
        let user = "usr_list_refresh";
        seed_fixture_users(&client, TABLE, &[user]).await;
        let repo =
            DynamoRepository::new(client.clone(), TABLE.to_string(), TEST_REUSE_RETENTION_SECS);
        let chain = session_contract::family_chain("dynamo:list-refresh", 0, user);
        repo.store_refresh_token(&chain.gen0).await.expect("store");
        let live = Arc::new(Mutex::new(chain.gen0.clone()));

        for (refreshed_reads, expect_found) in [
            (LISTING_MAX_ATTEMPTS as usize - 1, true),
            (LISTING_MAX_ATTEMPTS as usize, false),
        ] {
            let hook_live = live.clone();
            let listing = repo_with_hook(TABLE, move |operation, earlier| {
                let refresh = operation == "BatchGetItem"
                    || (operation == "TransactGetItems" && earlier < refreshed_reads);
                if refresh {
                    let mut live = hook_live.lock().expect("live mutex");
                    let next = refreshed(&live, "");
                    let (old, new) = (live.clone(), next.clone());
                    run_on_table(TABLE, |repo| async move {
                        assert!(repo
                            .rotate_refresh_token(old.refresh_token_hash.expose(), &new)
                            .await
                            .expect("refresh"));
                    });
                    *live = next;
                }
            })
            .await;

            let listed = listing
                .list_live_sessions(user, Timestamp::now(), usize::MAX)
                .await;
            if expect_found {
                assert_eq!(
                    listed.expect("list"),
                    vec![live.lock().expect("live mutex").clone()]
                );
            } else {
                assert!(matches!(listed, Err(Error::StoreError { .. })));
            }
        }

        let _ = client.delete_table().table_name(TABLE).send().await;
    }

    /// The roster goes on naming sessions that DynamoDB has removed. They cost
    /// a listing one request for every 99 of them, and a listing that finds
    /// every session costs no more than it did.
    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn expired_roster_entries_cost_a_listing_few_requests() {
        const EXPIRED: usize = 120;
        let table_name = "oidc-exchange-test-dynamo-list-expired";
        let (client, probe) = create_probed_client().await;
        create_test_table(&client, table_name).await;
        let user = "usr_list_expired";
        seed_fixture_users(&client, table_name, &[user]).await;
        let repo = DynamoRepository::new(
            client.clone(),
            table_name.to_string(),
            TEST_REUSE_RETENTION_SECS,
        );
        let live = session_contract::family_chain("dynamo:list-expired", EXPIRED, user).gen0;
        repo.store_refresh_token(&live).await.expect("store live");

        probe.reset();
        let listed = repo
            .list_live_sessions(user, Timestamp::now(), usize::MAX)
            .await
            .expect("list");
        assert_eq!(listed, vec![live.clone()]);
        assert_eq!(
            probe.request_count(),
            2,
            "GetItem for the roster and BatchGetItem for the sessions"
        );

        for index in 0..EXPIRED {
            let session = session_contract::family_chain("dynamo:list-expired", index, user).gen0;
            let session = with_last_digit(session, 'f');
            repo.store_refresh_token(&session).await.expect("store");
            expire(
                &client,
                table_name,
                DynamoRepository::session_pk(session.refresh_token_hash.expose()),
                DynamoRepository::session_sk(),
            )
            .await;
        }

        probe.reset();
        let listed = repo
            .list_live_sessions(user, Timestamp::now(), usize::MAX)
            .await
            .expect("list");
        assert_eq!(listed, vec![live]);
        assert_eq!(
            probe.request_count(),
            5,
            "GetItem, two BatchGetItem for 121 sessions, two TransactGetItems for 120 missing ones"
        );

        let _ = client.delete_table().table_name(table_name).send().await;
    }

    /// `session` with the last digit of its hash replaced. A sign-in or refresh
    /// that stores a hash ending in `0` or `1` prunes the roster first.
    fn with_last_digit(mut session: Session, digit: char) -> Session {
        let mut hash = session.refresh_token_hash.expose().clone();
        hash.pop();
        hash.push(digit);
        session.refresh_token_hash = Secret::new(hash);
        session
    }

    /// Delete an item the way DynamoDB's own expiry does, which leaves the
    /// roster as it is.
    async fn expire(
        client: &aws_sdk_dynamodb::Client,
        table: &str,
        pk: AttributeValue,
        sk: AttributeValue,
    ) {
        client
            .delete_item()
            .table_name(table)
            .key("pk", pk)
            .key("sk", sk)
            .send()
            .await
            .expect("expire");
    }

    async fn expire_record(client: &aws_sdk_dynamodb::Client, table: &str, retired: &Session) {
        let pk = DynamoRepository::retired_pk(retired.refresh_token_hash.expose());
        let sk = AttributeValue::S(RETIRED_SK.to_string());
        expire(client, table, pk, sk).await;
    }

    /// The stored retirement record of `retired`.
    async fn stored_record(
        client: &aws_sdk_dynamodb::Client,
        table: &str,
        retired: &Session,
    ) -> Option<RetiredRefreshToken> {
        let output = client
            .get_item()
            .table_name(table)
            .key("pk", DynamoRepository::retired_pk(&hash_of(retired)))
            .key("sk", AttributeValue::S(RETIRED_SK.to_string()))
            .send()
            .await
            .expect("read record");
        output
            .item
            .map(|item| item_to_retired(&item).expect("record"))
    }

    /// Put `expires_at` on the stored session or retirement record under `pk`.
    async fn set_expiry(
        client: &aws_sdk_dynamodb::Client,
        table: &str,
        pk: AttributeValue,
        sk: &str,
        expires_at: &str,
    ) {
        client
            .update_item()
            .table_name(table)
            .key("pk", pk)
            .key("sk", AttributeValue::S(sk.to_string()))
            .update_expression("SET expires_at = :e")
            .condition_expression("attribute_exists(pk)")
            .expression_attribute_values(":e", AttributeValue::S(expires_at.to_string()))
            .send()
            .await
            .expect("set expiry");
    }

    async fn store_and_refresh(repo: &DynamoRepository, from: &Session, to: &Session) {
        repo.store_refresh_token(from).await.expect("store");
        refresh(repo, from, to).await;
    }

    async fn refresh(repo: &DynamoRepository, from: &Session, to: &Session) {
        assert!(repo
            .rotate_refresh_token(from.refresh_token_hash.expose(), to)
            .await
            .expect("refresh"));
    }

    fn sorted(mut hashes: Vec<String>) -> Vec<String> {
        hashes.sort();
        hashes
    }

    fn hash_of(session: &Session) -> String {
        session.refresh_token_hash.expose().clone()
    }

    /// Give the user a roster that has no room for another hash, the way older
    /// versions left it: nothing but sessions that expired long ago, besides
    /// what is there already.
    async fn fill_roster(client: &aws_sdk_dynamodb::Client, table: &str, user: &str, tag: &str) {
        let key = [
            ("pk", AttributeValue::S(format!("USER#{user}"))),
            ("sk", DynamoRepository::user_sk()),
        ];
        let mut item = client
            .get_item()
            .table_name(table)
            .set_key(Some(key.clone().map(|(k, v)| (k.to_string(), v)).into()))
            .consistent_read(true)
            .send()
            .await
            .expect("get roster")
            .item
            .expect("roster item");
        let mut roster = UserRoster::from_item(&item).expect("roster");
        let ended = |n: usize| session_contract::family_chain(tag, n, user).gen0;
        // An entry takes 263 bytes, and DynamoDB allows 409,600.
        for n in 0..1555 - roster.families.len() {
            let session = ended(n);
            roster.sessions.push(hash_of(&session));
            roster.families.insert(
                session.family_id.clone(),
                FamilyRoster::new(
                    hash_of(&session),
                    vec![hash_of(&session)],
                    session.session_kind,
                ),
            );
        }
        let families = roster
            .families
            .iter()
            .map(|(id, family)| (id.clone(), family.to_attribute()))
            .collect();
        item.insert("sessions".to_string(), AttributeValue::Ss(roster.sessions));
        item.insert("families".to_string(), AttributeValue::M(families));
        client
            .put_item()
            .table_name(table)
            .set_item(Some(item))
            .send()
            .await
            .expect("put roster");

        for n in 0.. {
            let added = client
                .update_item()
                .table_name(table)
                .set_key(Some(key.clone().map(|(k, v)| (k.to_string(), v)).into()))
                .update_expression("ADD families.#f.members :h")
                .expression_attribute_names("#f", ended(0).family_id)
                .expression_attribute_values(
                    ":h",
                    AttributeValue::Ss(vec![session_contract::fixture_hash(&format!(
                        "{tag}:member:{n}"
                    ))]),
                )
                .send()
                .await;
            if added.is_err() {
                break;
            }
            assert!(n < 20, "the roster should be full by now");
        }
    }

    /// The roster must name the sessions that are live, nothing else, and every
    /// retirement record that is still in the table.
    async fn assert_roster_is_exact(
        client: &aws_sdk_dynamodb::Client,
        table: &str,
        user: &str,
        live: &[&Session],
    ) {
        let repo =
            DynamoRepository::new(client.clone(), table.to_string(), TEST_REUSE_RETENTION_SECS);
        let roster = repo.get_user_roster(user).await.expect("roster");
        let expected = sorted(live.iter().map(|session| hash_of(session)).collect());
        assert_eq!(sorted(roster.sessions.clone()), expected);
        assert_eq!(
            sorted(
                roster
                    .families
                    .values()
                    .map(|family| family.live.clone())
                    .filter(|live| !live.is_empty())
                    .collect()
            ),
            expected
        );
        let listed = repo
            .list_live_sessions(user, Timestamp::now(), usize::MAX)
            .await
            .expect("list");
        assert_eq!(sorted(listed.iter().map(hash_of).collect()), expected);

        let records = client
            .scan()
            .table_name(table)
            .filter_expression("sk = :retired AND user_id = :user")
            .expression_attribute_values(":retired", AttributeValue::S(RETIRED_SK.to_string()))
            .expression_attribute_values(":user", AttributeValue::S(user.to_string()))
            .send()
            .await
            .expect("scan records")
            .items
            .unwrap_or_default();
        for record in records {
            let record = item_to_retired(&record).expect("record");
            assert!(
                roster
                    .families
                    .get(&record.family_id)
                    .is_some_and(|family| family.members.contains(&record.refresh_token_hash)),
                "a revocation finds a retirement record only through the roster"
            );
        }
    }

    /// However a session ends, its entry leaves the roster when the user signs
    /// in again, and sessions that are live stay.
    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn ended_sessions_leave_the_roster() {
        const SIGN_INS: usize = 150;
        let table = "oidc-exchange-test-dynamo-prune-sign-ins";
        let client = create_test_client().await;
        create_test_table(&client, table).await;
        let user = "usr_prune_sign_ins";
        seed_fixture_users(&client, table, &[user]).await;
        let repo =
            DynamoRepository::new(client.clone(), table.to_string(), TEST_REUSE_RETENTION_SECS);
        let live = session_contract::family_chain("dynamo:prune-sign-ins", SIGN_INS, user).gen0;
        repo.store_refresh_token(&live).await.expect("store live");

        for n in 0..SIGN_INS {
            let mut session = session_contract::family_chain("dynamo:prune-sign-ins", n, user).gen0;
            if n % 3 == 0 {
                // It has expired, and DynamoDB has not removed it yet.
                session.expires_at = Timestamp::now() - SignedDuration::from_hours(2);
            }
            repo.store_refresh_token(&session).await.expect("sign in");
            if n % 3 == 1 {
                let pk = DynamoRepository::session_pk(session.refresh_token_hash.expose());
                expire(&client, table, pk, DynamoRepository::session_sk()).await;
            }
            if n % 3 == 2 {
                repo.revoke_session(&session.refresh_token_hash)
                    .await
                    .expect("sign out");
            }
        }

        let roster = repo.get_user_roster(user).await.expect("roster");
        assert!(
            roster.families.len() < 50,
            "{} entries are left of {SIGN_INS} sessions that have ended",
            roster.families.len()
        );
        let listed = repo
            .list_live_sessions(user, Timestamp::now(), usize::MAX)
            .await
            .expect("list");
        assert_eq!(listed, vec![live]);

        let _ = client.delete_table().table_name(table).send().await;
    }

    /// A session that keeps being refreshed forgets its old hashes once their
    /// retirement records are gone, and not before: revoking the session has to
    /// delete the records that are left.
    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn replaced_hashes_leave_the_roster() {
        const REFRESHES: usize = 150;
        const RETAINED: usize = 5;
        let table = "oidc-exchange-test-dynamo-prune-refreshes";
        let client = create_test_client().await;
        create_test_table(&client, table).await;
        let user = "usr_prune_refreshes";
        seed_fixture_users(&client, table, &[user]).await;
        let repo =
            DynamoRepository::new(client.clone(), table.to_string(), TEST_REUSE_RETENTION_SECS);

        let first = session_contract::family_chain("dynamo:prune-refreshes", 0, user).gen0;
        repo.store_refresh_token(&first).await.expect("store");
        let mut generations = vec![first];
        for n in 0..REFRESHES {
            let next = refreshed(&generations[n], "");
            refresh(&repo, &generations[n], &next).await;
            generations.push(next);
            if n >= RETAINED {
                expire_record(&client, table, &generations[n - RETAINED]).await;
            }
        }

        let roster = repo.get_user_roster(user).await.expect("roster");
        let family = &roster.families[&generations[0].family_id];
        assert!(
            family.members.len() < 50,
            "{} hashes are left of {REFRESHES} refreshes",
            family.members.len()
        );
        let live = &generations[REFRESHES];
        assert_roster_is_exact(&client, table, user, &[live]).await;

        repo.revoke_family(&live.user_id, &live.family_id)
            .await
            .expect("revoke");
        assert_eq!(retired_item_count(&client, table).await, 0);

        let _ = client.delete_table().table_name(table).send().await;
    }

    /// A user whose roster was already full can sign in and refresh again
    /// straight away.
    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn a_full_roster_makes_room() {
        let table = "oidc-exchange-test-dynamo-prune-full";
        let client = create_test_client().await;
        create_test_table(&client, table).await;
        let user = "usr_prune_full";
        seed_fixture_users(&client, table, &[user]).await;
        let repo =
            DynamoRepository::new(client.clone(), table.to_string(), TEST_REUSE_RETENTION_SECS);
        // None of them is due to prune the roster, so they must notice that it
        // is full.
        let session = |n| {
            let session = session_contract::family_chain("dynamo:prune-full", n, user).gen0;
            with_last_digit(session, 'f')
        };
        let first = session(0);
        repo.store_refresh_token(&first).await.expect("store");

        fill_roster(&client, table, user, "dynamo:prune-full-a").await;
        let second = session(1);
        repo.store_refresh_token(&second).await.expect("sign in");
        let roster = repo.get_user_roster(user).await.expect("roster");
        assert!(roster.families.len() <= 1507, "{}", roster.families.len());

        fill_roster(&client, table, user, "dynamo:prune-full-b").await;
        let third = with_last_digit(refreshed(&first, ""), 'f');
        refresh(&repo, &first, &third).await;

        for session in [&second, &third] {
            let found = repo
                .get_session_by_refresh_token(&session.refresh_token_hash)
                .await
                .expect("read");
            assert_eq!(found.as_ref(), Some(session));
        }
        let listed = repo
            .list_live_sessions(user, Timestamp::now(), usize::MAX)
            .await
            .expect("list");
        assert_eq!(
            sorted(listed.iter().map(hash_of).collect()),
            sorted(vec![hash_of(&second), hash_of(&third)])
        );

        let _ = client.delete_table().table_name(table).send().await;
    }

    /// Which entries a pruning removes, for everything that can be in a roster.
    /// Entries of older versions look the same, apart from the sessions from
    /// before refresh rotation, which no family holds.
    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn pruning_removes_only_what_has_ended() {
        let table = "oidc-exchange-test-dynamo-prune-rules";
        let client = create_test_client().await;
        create_test_table(&client, table).await;
        let user = "usr_prune_rules";
        seed_fixture_users(&client, table, &[user]).await;
        let repo =
            DynamoRepository::new(client.clone(), table.to_string(), TEST_REUSE_RETENTION_SECS);
        let session = |label: &str, n| {
            let mut session = session_contract::family_chain("dynamo:prune-rules", n, user).gen0;
            session.refresh_token_hash =
                Secret::new(session_contract::fixture_hash(&format!("prune:{label}")));
            with_last_digit(session, 'f')
        };
        let next = |session: &Session| with_last_digit(refreshed(session, ""), 'f');
        let now = Timestamp::now();
        let past = (now - SignedDuration::from_mins(70)).to_rfc3339();
        let recent = (now - SignedDuration::from_mins(50)).to_rfc3339();
        let session_key = |s: &Session| DynamoRepository::session_pk(s.refresh_token_hash.expose());
        let record_key = |s: &Session| DynamoRepository::retired_pk(s.refresh_token_hash.expose());

        // A live session with one record of each sort.
        let gone = session("live", 0);
        let expired = next(&gone);
        let just_expired = next(&expired);
        let kept = next(&just_expired);
        let live = next(&kept);
        store_and_refresh(&repo, &gone, &expired).await;
        refresh(&repo, &expired, &just_expired).await;
        refresh(&repo, &just_expired, &kept).await;
        refresh(&repo, &kept, &live).await;
        expire_record(&client, table, &gone).await;
        set_expiry(&client, table, record_key(&expired), RETIRED_SK, &past).await;
        set_expiry(
            &client,
            table,
            record_key(&just_expired),
            RETIRED_SK,
            &recent,
        )
        .await;

        // Sessions that are gone. The second still has a record, which happens
        // if a revocation was cut short.
        let expired_before = session("expired", 1);
        let expired_live = next(&expired_before);
        let cut_short_before = session("cut-short", 8);
        let cut_short = next(&cut_short_before);
        for (before, live) in [
            (&expired_before, &expired_live),
            (&cut_short_before, &cut_short),
        ] {
            store_and_refresh(&repo, before, live).await;
            let sk = DynamoRepository::session_sk();
            expire(&client, table, session_key(live), sk).await;
        }
        expire_record(&client, table, &expired_before).await;

        // Expired sessions that DynamoDB has not removed yet.
        let still_there = session("still-there", 2);
        repo.store_refresh_token(&still_there).await.expect("store");
        set_expiry(&client, table, session_key(&still_there), "SESSION", &past).await;
        let within_margin = session("within-margin", 3);
        repo.store_refresh_token(&within_margin)
            .await
            .expect("store");
        set_expiry(
            &client,
            table,
            session_key(&within_margin),
            "SESSION",
            &recent,
        )
        .await;

        // Sessions that were revoked, with and without a record left.
        let revoked_before = session("revoked", 4);
        let revoked = next(&revoked_before);
        store_and_refresh(&repo, &revoked_before, &revoked).await;
        let signed_out = session("signed-out", 5);
        repo.store_refresh_token(&signed_out).await.expect("store");
        for session in [&revoked, &signed_out] {
            repo.revoke_session(&session.refresh_token_hash)
                .await
                .expect("revoke");
        }

        // Sessions from before refresh rotation.
        let mut old_live = session("old-live", 6);
        old_live.family_id = String::new();
        client
            .put_item()
            .table_name(table)
            .set_item(Some(session_to_item(&old_live)))
            .send()
            .await
            .expect("put");
        let old_ended = session("old-ended", 7);
        for session in [&old_live, &old_ended] {
            add_unclaimed_roster_hash(&client, table, user, &hash_of(session)).await;
        }

        repo.try_prune_roster(user).await.expect("prune");

        let roster = repo.get_user_roster(user).await.expect("roster");
        assert_eq!(
            sorted(roster.sessions),
            sorted(vec![
                hash_of(&live),
                hash_of(&within_margin),
                hash_of(&old_live)
            ])
        );
        let mut families: Vec<(String, String, Vec<String>)> = roster
            .families
            .into_iter()
            .map(|(id, family)| (id, family.live, sorted(family.members)))
            .collect();
        families.sort();
        let mut expected = vec![
            (
                live.family_id.clone(),
                hash_of(&live),
                sorted(vec![hash_of(&just_expired), hash_of(&kept), hash_of(&live)]),
            ),
            (
                within_margin.family_id.clone(),
                hash_of(&within_margin),
                vec![hash_of(&within_margin)],
            ),
            (
                revoked.family_id.clone(),
                String::new(),
                vec![hash_of(&revoked_before)],
            ),
            (
                cut_short.family_id.clone(),
                String::new(),
                vec![hash_of(&cut_short_before)],
            ),
        ];
        expected.sort();
        assert_eq!(families, expected);

        // What has left the roster has left the table too.
        assert!(repo
            .get_session_by_refresh_token(&still_there.refresh_token_hash)
            .await
            .expect("read")
            .is_none());
        assert!(stored_record(&client, table, &expired).await.is_none());

        // The records that are left can still be found and deleted.
        for session in [&revoked, &cut_short] {
            assert_eq!(
                repo.revoke_family(&session.user_id, &session.family_id)
                    .await
                    .expect("revoke"),
                1
            );
        }

        let _ = client.delete_table().table_name(table).send().await;
    }

    /// A sign-in, refresh, revocation or second pruning that comes between the
    /// reads of a pruning, or between its reads and its write, must find the
    /// roster exact afterwards.
    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn the_roster_stays_exact_if_it_changes_during_a_pruning() {
        const TABLE: &str = "oidc-exchange-test-dynamo-prune-races";
        let client = create_test_client().await;
        create_test_table(&client, TABLE).await;

        let mut round = 0;
        for moment in ["TransactGetItems", "UpdateItem"] {
            for change in [
                "sign in",
                "refresh",
                "revoke session",
                "revoke family",
                "revoke all",
                "prune",
            ] {
                round += 1;
                let user = format!("usr_prune_races_{round}");
                seed_fixture_users(&client, TABLE, &[&user]).await;
                let repo = DynamoRepository::new(
                    client.clone(),
                    TABLE.to_string(),
                    TEST_REUSE_RETENTION_SECS,
                );
                let session = |n| {
                    let tag = format!("dynamo:prune-races:{round}");
                    with_last_digit(session_contract::family_chain(&tag, n, &user).gen0, 'f')
                };
                let next = |session: &Session| with_last_digit(refreshed(session, ""), 'f');

                // Two live sessions, of which one has an old hash to forget and
                // one to keep, and a session that has expired.
                let old = session(0);
                let kept = next(&old);
                let changing = next(&kept);
                store_and_refresh(&repo, &old, &kept).await;
                refresh(&repo, &kept, &changing).await;
                expire_record(&client, TABLE, &old).await;
                let other = session(1);
                repo.store_refresh_token(&other).await.expect("store");
                let expired = session(2);
                repo.store_refresh_token(&expired).await.expect("store");
                let pk = DynamoRepository::session_pk(expired.refresh_token_hash.expose());
                expire(&client, TABLE, pk, DynamoRepository::session_sk()).await;

                let (replacement, new) = (next(&changing), session(3));
                let live: Vec<&Session> = match change {
                    "sign in" => vec![&changing, &other, &new],
                    "refresh" => vec![&replacement, &other],
                    "revoke session" | "revoke family" => vec![&other],
                    "revoke all" => vec![],
                    _ => vec![&changing, &other],
                };
                let (changing, replacement, new) =
                    (changing.clone(), replacement.clone(), new.clone());
                let pruning = repo_with_hook(TABLE, move |operation, earlier| {
                    if (operation, earlier) != (moment, 0) {
                        return;
                    }
                    let (changing, replacement, new) =
                        (changing.clone(), replacement.clone(), new.clone());
                    run_on_table(TABLE, move |repo| async move {
                        match change {
                            "sign in" => repo.store_refresh_token(&new).await.expect(change),
                            "refresh" => refresh(&repo, &changing, &replacement).await,
                            "revoke session" => {
                                let hash = &changing.refresh_token_hash;
                                assert!(repo.revoke_session(hash).await.expect(change));
                            }
                            "revoke family" => {
                                repo.revoke_family(&changing.user_id, &changing.family_id)
                                    .await
                                    .expect(change);
                            }
                            "revoke all" => {
                                repo.revoke_all_user_sessions(&changing.user_id)
                                    .await
                                    .expect(change);
                            }
                            _ => repo
                                .try_prune_roster(&changing.user_id)
                                .await
                                .expect(change),
                        }
                    });
                })
                .await;
                pruning.try_prune_roster(&user).await.expect("prune");

                // Whatever this pruning left behind, the next one removes.
                repo.try_prune_roster(&user).await.expect("prune again");
                assert_roster_is_exact(&client, TABLE, &user, &live).await;
            }
        }

        let _ = client.delete_table().table_name(TABLE).send().await;
    }

    /// A pruning can remove sessions from the roster that
    /// `revoke_all_user_sessions` has just deleted. They still count, whether or
    /// not the user has signed in again by then.
    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn revoke_all_user_sessions_counts_sessions_that_a_pruning_removes() {
        const TABLE: &str = "oidc-exchange-test-dynamo-prune-revoke-all";
        let client = create_test_client().await;
        create_test_table(&client, TABLE).await;

        for (user, signs_in, count) in [
            ("usr_prune_revoke_all_1", false, 3),
            ("usr_prune_revoke_all_2", true, 4),
        ] {
            seed_fixture_users(&client, TABLE, &[user]).await;
            let session = move |n| {
                let chain = session_contract::family_chain("dynamo:prune-revoke-all", n, user);
                with_last_digit(chain.gen0, 'f')
            };
            let repo = repo_with_hook(TABLE, move |operation, earlier| {
                if (operation, earlier) == ("UpdateItem", 0) {
                    run_on_table(TABLE, move |repo| async move {
                        repo.try_prune_roster(user).await.expect("prune");
                        if signs_in {
                            let new = session(3);
                            repo.store_refresh_token(&new).await.expect("sign in");
                        }
                    });
                }
            })
            .await;
            for n in 0..3 {
                repo.store_refresh_token(&session(n)).await.expect("store");
            }

            assert_eq!(
                repo.revoke_all_user_sessions(user).await.expect("revoke"),
                count
            );
            assert_roster_is_exact(&client, TABLE, user, &[]).await;
        }

        let _ = client.delete_table().table_name(TABLE).send().await;
    }

    /// Sign-ins and refreshes work even if the pruning before them fails.
    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn a_failed_pruning_stops_neither_sign_ins_nor_refreshes() {
        let table = "oidc-exchange-test-dynamo-prune-fails";
        let client = create_test_client().await;
        create_test_table(&client, table).await;
        let user = "usr_prune_fails";
        seed_fixture_users(&client, table, &[user]).await;
        let repo =
            DynamoRepository::new(client.clone(), table.to_string(), TEST_REUSE_RETENTION_SECS);
        let chain = session_contract::family_chain("dynamo:prune-fails", 0, user);
        store_and_refresh(&repo, &chain.gen0, &chain.gen1).await;
        set_expiry(
            &client,
            table,
            DynamoRepository::retired_pk(chain.gen0.refresh_token_hash.expose()),
            RETIRED_SK,
            "not a time",
        )
        .await;
        repo.try_prune_roster(user)
            .await
            .expect_err("the record cannot be read");

        let other = session_contract::family_chain("dynamo:prune-fails", 1, user).gen0;
        let other = with_last_digit(other, '0');
        repo.store_refresh_token(&other).await.expect("sign in");
        let gen2 = with_last_digit(chain.gen2.clone(), '0');
        refresh(&repo, &chain.gen1, &gen2).await;

        let _ = client.delete_table().table_name(table).send().await;
    }

    /// A pruning that takes too long is abandoned, and the sign-in goes on.
    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn a_slow_pruning_is_abandoned() {
        const TABLE: &str = "oidc-exchange-test-dynamo-prune-slow";
        let client = create_test_client().await;
        create_test_table(&client, TABLE).await;
        let user = "usr_prune_slow";
        seed_fixture_users(&client, TABLE, &[user]).await;
        // The pruning's second request is held back for longer than a pruning
        // may take.
        let repo = repo_with_hook(TABLE, |operation, earlier| {
            if (operation, earlier) == ("TransactGetItems", 0) {
                std::thread::sleep(ROSTER_PRUNE_TIMEOUT + Duration::from_millis(100));
            }
        })
        .await;
        let session = |n| session_contract::family_chain("dynamo:prune-slow", n, user).gen0;
        // An expired session that is still in the table. The pruning has to
        // delete it before it updates the roster, so it cannot get that far.
        let mut expired = with_last_digit(session(0), 'f');
        expired.expires_at = Timestamp::now() - SignedDuration::from_hours(2);
        repo.store_refresh_token(&expired).await.expect("store");

        let new = with_last_digit(session(1), '0');
        repo.store_refresh_token(&new).await.expect("sign in");

        let roster = repo.get_user_roster(user).await.expect("roster");
        assert_eq!(
            sorted(roster.sessions),
            sorted(vec![hash_of(&expired), hash_of(&new)])
        );

        let _ = client.delete_table().table_name(TABLE).send().await;
    }

    /// What sign-ins and refreshes cost, with and without a pruning.
    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn one_sign_in_or_refresh_in_eight_pays_for_a_pruning() {
        let table = "oidc-exchange-test-dynamo-prune-cost";
        let (client, probe) = create_probed_client().await;
        create_test_table(&client, table).await;
        let user = "usr_prune_cost";
        seed_fixture_users(&client, table, &[user]).await;
        let repo =
            DynamoRepository::new(client.clone(), table.to_string(), TEST_REUSE_RETENTION_SECS);
        let session = |n| session_contract::family_chain("dynamo:prune-cost", n, user).gen0;
        let mut live = with_last_digit(session(0), 'f');
        repo.store_refresh_token(&live).await.expect("store");

        for (n, digit, something_ended, extra) in [
            (1, 'f', false, 0),
            // GetItem and TransactGetItems, and UpdateItem if anything goes.
            (2, '0', false, 2),
            (3, '1', true, 3),
        ] {
            for (what, plain) in [("sign-in", 1), ("refresh", 3)] {
                if something_ended {
                    let ended = with_last_digit(session(10 + plain), 'f');
                    repo.store_refresh_token(&ended).await.expect("store");
                    repo.revoke_session(&ended.refresh_token_hash)
                        .await
                        .expect("sign out");
                }
                probe.reset();
                if what == "sign-in" {
                    let session = with_last_digit(session(n), digit);
                    repo.store_refresh_token(&session).await.expect("sign in");
                } else {
                    let next = with_last_digit(refreshed(&live, ""), digit);
                    refresh(&repo, &live, &next).await;
                    live = next;
                }
                assert_eq!(probe.request_count(), plain + extra, "{what} with {digit}");
            }
        }

        let _ = client.delete_table().table_name(table).send().await;
    }

    /// A lookup that overlaps a refresh must answer as if it had come just
    /// before it or just after it, whichever of the refresh's writes it sees.
    ///
    /// AWS documents that while a `TransactWriteItems` is in flight, separate
    /// reads can return the new state of some of its items and the old state of
    /// others, and that a `TransactGetItems` of such items is refused. Floci
    /// applies a transaction in one step, so this test imitates both: it takes
    /// back some of the three writes of a refresh, refuses the transactional
    /// reads, and restores the writes before the first one it lets through. This
    /// follows the documentation. It has not been seen on real DynamoDB.
    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn a_lookup_never_answers_from_half_a_refresh() {
        const TABLE: &str = "oidc-exchange-test-dynamo-half-refresh";
        let client = create_test_client().await;
        create_test_table(&client, TABLE).await;
        let user = "usr_half_refresh";
        seed_fixture_users(&client, TABLE, &[user]).await;
        let repo =
            DynamoRepository::new(client.clone(), TABLE.to_string(), TEST_REUSE_RETENTION_SECS);
        let put = |item: &HashMap<String, AttributeValue>| {
            let put = PutRequest::builder().set_item(Some(item.clone()));
            WriteRequest::builder()
                .put_request(put.build().expect("put"))
                .build()
        };
        let delete = |item: &HashMap<String, AttributeValue>| {
            let delete = DeleteRequest::builder()
                .key("pk", item["pk"].clone())
                .key("sk", item["sk"].clone());
            WriteRequest::builder()
                .delete_request(delete.build().expect("delete"))
                .build()
        };

        let mut round = 0;
        for refusals in [0, 2] {
            // Every combination of the three writes that can be visible.
            for visible in 0..8 {
                round += 1;
                let chain = session_contract::family_chain("dynamo:half-refresh", round, user);
                store_and_refresh(&repo, &chain.gen0, &chain.gen1).await;
                let record = stored_record(&client, TABLE, &chain.gen0)
                    .await
                    .expect("the refresh wrote a record");
                let old = session_to_item(&chain.gen0);
                let record = retired_to_item(&record);
                let new = session_to_item(&chain.gen1);

                let mut take_back = Vec::new();
                let mut restore = Vec::new();
                let writes = [
                    (delete(&old), put(&old)),
                    (put(&record), delete(&record)),
                    (put(&new), delete(&new)),
                ];
                for (bit, (write, undo)) in writes.into_iter().enumerate() {
                    if visible & (1 << bit) == 0 {
                        take_back.push(undo);
                        restore.push(write);
                    }
                }
                repo.batch_write_with_retry(take_back)
                    .await
                    .expect("take back");

                let lookup = repo_with_refused_reads(
                    TABLE,
                    TRANSACTION_CONFLICT_CODE,
                    refusals,
                    move |operation, earlier| {
                        if (operation, earlier) == ("TransactGetItems", refusals) {
                            let restore = restore.clone();
                            run_on_table(TABLE, |repo| async move {
                                repo.batch_write_with_retry(restore).await.expect("restore");
                            });
                        }
                    },
                )
                .await;
                let answer = lookup
                    .resolve_refresh_token(&hash_of(&chain.gen0))
                    .await
                    .expect("look up");
                let session_deleted = visible & 1 != 0;
                match answer {
                    RefreshResolution::Live(session) if !session_deleted => {
                        assert_eq!(session, chain.gen0);
                    }
                    RefreshResolution::Superseded { live, .. } if session_deleted => {
                        assert_eq!(live, chain.gen1);
                    }
                    other => panic!("writes {visible:03b}, {refusals} refusals: {other:?}"),
                }
            }
        }

        let _ = client.delete_table().table_name(TABLE).send().await;
    }

    /// Whatever happens to a session between the reads of a lookup, the answer
    /// is the one that a lookup afterwards gives. Reuse is therefore always
    /// detected: once the successor of a token has been replaced or revoked, the
    /// token is retired as long as its record is there.
    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn a_lookup_detects_reuse_whatever_lands_between_its_reads() {
        const TABLE: &str = "oidc-exchange-test-dynamo-lookup-overlaps";
        let client = create_test_client().await;
        create_test_table(&client, TABLE).await;
        let user = "usr_lookup_overlaps";
        seed_fixture_users(&client, TABLE, &[user]).await;
        let repo =
            DynamoRepository::new(client.clone(), TABLE.to_string(), TEST_REUSE_RETENTION_SECS);

        let changes = ["nothing", "refresh", "revoke session", "revoke family"];
        let mut retired = 0;
        for round in 0..changes.len().pow(3) {
            // What lands before the first, second and third read.
            let landing = [round / 16, round / 4 % 4, round % 4].map(|change| changes[change]);
            let presented =
                session_contract::family_chain("dynamo:lookup-overlaps", round, user).gen0;
            repo.store_refresh_token(&presented).await.expect("store");

            // The latest generation, and how the session was revoked, if it was.
            let state = Arc::new(Mutex::new((presented.clone(), None)));
            let hook_state = state.clone();
            let lookup = repo_with_hook(TABLE, move |operation, earlier| {
                let change = match (operation, earlier) {
                    ("GetItem", 0) => landing[0],
                    ("TransactGetItems", 0) => landing[1],
                    ("TransactGetItems", 1) => landing[2],
                    other => panic!("unexpected request {other:?}"),
                };
                let mut state = hook_state.lock().expect("state mutex");
                let (latest, revoked) = &mut *state;
                if change == "nothing" || revoked.is_some() {
                    return;
                }
                let (from, to) = (latest.clone(), refreshed(latest, ""));
                if change == "refresh" {
                    *latest = to.clone();
                } else {
                    *revoked = Some(change);
                }
                run_on_table(TABLE, move |repo| async move {
                    match change {
                        "refresh" => refresh(&repo, &from, &to).await,
                        "revoke session" => {
                            let revoked = repo.revoke_session(&from.refresh_token_hash).await;
                            assert!(revoked.expect("revoke session"));
                        }
                        _ => {
                            let removed = repo.revoke_family(&from.user_id, &from.family_id).await;
                            assert!(removed.expect("revoke family") > 0);
                        }
                    }
                });
            })
            .await;

            let hash = hash_of(&presented);
            let answer = lookup.resolve_refresh_token(&hash).await.expect("look up");
            assert_eq!(
                answer,
                repo.resolve_refresh_token(&hash).await.expect("look up"),
                "{landing:?}: the answer must be the one that a later lookup gets"
            );
            let (latest, revoked) = state.lock().expect("state mutex").clone();
            let reused = match revoked {
                None => latest.generation >= 2,
                Some("revoke session") => latest.generation >= 1,
                Some(_) => false,
            };
            assert_eq!(
                matches!(answer, RefreshResolution::Retired { .. }),
                reused,
                "{landing:?}: {answer:?}"
            );
            retired += usize::from(reused);
        }
        assert!(retired > 0, "some of the rounds must be reuse");

        let _ = client.delete_table().table_name(TABLE).send().await;
    }

    /// A lookup that DynamoDB refuses, because a refresh is being written or
    /// because the table is throttled, tries again. If that does not help, it
    /// fails. It must not answer that the token is unknown or retired.
    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn a_lookup_that_is_refused_tries_again_and_then_fails() {
        const TABLE: &str = "oidc-exchange-test-dynamo-lookup-refused";
        let client = create_test_client().await;
        create_test_table(&client, TABLE).await;
        let user = "usr_lookup_refused";
        seed_fixture_users(&client, TABLE, &[user]).await;
        let repo =
            DynamoRepository::new(client.clone(), TABLE.to_string(), TEST_REUSE_RETENTION_SECS);
        let chain = session_contract::family_chain("dynamo:lookup-refused", 0, user);
        store_and_refresh(&repo, &chain.gen0, &chain.gen1).await;

        let attempts = LOOKUP_MAX_ATTEMPTS as usize;
        for code in [
            TRANSACTION_CONFLICT_CODE,
            THROTTLED_CODES[0],
            THROTTLED_CODES[1],
        ] {
            let look_up = |refusals, hash: String| async move {
                repo_with_refused_reads(TABLE, code, refusals, |_, _| {})
                    .await
                    .resolve_refresh_token(&hash)
                    .await
            };
            // The last two attempts read the record and then the successor.
            match look_up(attempts - 2, hash_of(&chain.gen0)).await {
                Ok(RefreshResolution::Superseded { live, .. }) => assert_eq!(live, chain.gen1),
                other => panic!("{code}: {other:?}"),
            }
            for hash in [hash_of(&chain.gen0), hash_of(&chain.gen2)] {
                let refused = look_up(attempts, hash).await;
                assert!(
                    matches!(refused, Err(Error::StoreError { .. })),
                    "{code}: {refused:?}"
                );
            }
        }

        let _ = client.delete_table().table_name(TABLE).send().await;
    }

    /// `revoke_family` finds the family in the roster of the owner it is given:
    /// one strongly consistent `GetItem`, the deletes and the roster update,
    /// and never a `Scan`, whatever the table holds. That holds for a family
    /// written before this version too: its items carry the GSI1 attributes
    /// and its roster entry has no `session_kind`. A family named with
    /// another owner, and one that does not exist, cost one `GetItem` and
    /// remove nothing.
    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn revoke_family_reads_the_owners_roster_and_never_scans() {
        const TABLE: &str = "oidc-exchange-test-dynamo-revoke-no-scan";
        let client = create_test_client().await;
        create_test_table(&client, TABLE).await;
        let (user, other) = ("usr_revoke_no_scan", "usr_revoke_no_scan_other");
        seed_fixture_users(&client, TABLE, &[user, other]).await;

        let requests: Arc<Mutex<Vec<String>>> = Arc::default();
        let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (seen, on) = (Arc::clone(&requests), Arc::clone(&armed));
        let repo = repo_with_hook(TABLE, move |operation, _| {
            if on.load(Ordering::SeqCst) {
                seen.lock().expect("requests").push(operation.to_string());
            }
        })
        .await;
        let revoke = async |owner: &str, family_id: &str| {
            requests.lock().expect("requests").clear();
            armed.store(true, Ordering::SeqCst);
            let removed = repo.revoke_family(owner, family_id).await.expect("revoke");
            armed.store(false, Ordering::SeqCst);
            (removed, requests.lock().expect("requests").clone())
        };

        // A family as 0.7.0 left it: refreshed once, both items carrying the
        // GSI1 keys, and a roster entry from before `session_kind`.
        let chain = session_contract::family_chain("dynamo:revoke-no-scan", 0, user);
        repo.store_refresh_token(&chain.gen0).await.expect("store");
        assert!(repo
            .rotate_refresh_token(chain.gen0.refresh_token_hash.expose(), &chain.gen1)
            .await
            .expect("refresh"));
        for (pk, sk, kind) in [
            (
                DynamoRepository::session_pk(chain.gen1.refresh_token_hash.expose()),
                "SESSION",
                "SESSION",
            ),
            (
                DynamoRepository::retired_pk(chain.gen0.refresh_token_hash.expose()),
                RETIRED_SK,
                "RETIRED",
            ),
        ] {
            client
                .update_item()
                .table_name(TABLE)
                .key("pk", pk)
                .key("sk", AttributeValue::S(sk.to_string()))
                .update_expression("SET GSI1pk = :gpk, GSI1sk = :gsk")
                .expression_attribute_values(":gpk", AttributeValue::S(format!("USER#{user}")))
                .expression_attribute_values(
                    ":gsk",
                    AttributeValue::S(format!(
                        "FAM#{}#{kind}#2026-01-01T00:00:00Z",
                        chain.family_id
                    )),
                )
                .send()
                .await
                .expect("add the GSI1 keys 0.7.0 wrote");
        }
        client
            .update_item()
            .table_name(TABLE)
            .key("pk", AttributeValue::S(format!("USER#{user}")))
            .key("sk", DynamoRepository::user_sk())
            .update_expression("REMOVE families.#f.session_kind")
            .expression_attribute_names("#f", &chain.family_id)
            .send()
            .await
            .expect("drop session_kind from the roster entry");

        let (removed, sent) = revoke(other, &chain.family_id).await;
        assert_eq!(removed, 0, "another user's revocation removes nothing");
        assert_eq!(
            sent,
            ["GetItem"],
            "another user's revocation reads one roster"
        );
        assert!(matches!(
            repo.resolve_refresh_token(chain.gen1.refresh_token_hash.expose())
                .await
                .expect("resolve"),
            RefreshResolution::Live(_)
        ));

        let (removed, sent) = revoke(user, &chain.family_id).await;
        assert_eq!(removed, 2, "the live generation and the retirement record");
        assert_eq!(sent, ["GetItem", "DeleteItem", "DeleteItem", "UpdateItem"]);
        for hash in [&chain.gen0, &chain.gen1] {
            assert_eq!(
                repo.resolve_refresh_token(hash.refresh_token_hash.expose())
                    .await
                    .expect("resolve"),
                RefreshResolution::Unknown
            );
        }
        assert_eq!(
            repo.get_user_roster(user).await.expect("roster"),
            UserRoster::default()
        );

        // Revoked already, and never stored: one read each.
        let (removed, sent) = revoke(user, &chain.family_id).await;
        assert_eq!((removed, sent), (0, vec!["GetItem".to_string()]));
        let unknown = session_contract::fixture_family_id("dynamo:revoke-no-scan:unknown");
        let (removed, sent) = revoke(user, &unknown).await;
        assert_eq!((removed, sent), (0, vec!["GetItem".to_string()]));

        let _ = client.delete_table().table_name(TABLE).send().await;
    }

    /// A refresh that lands after `revoke_family` has deleted the items its
    /// roster read named, and before it clears the roster, finds no live
    /// session to replace and loses. Nothing of the family is left.
    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn a_refresh_after_the_deletes_of_a_family_revocation_loses() {
        const TABLE: &str = "oidc-exchange-test-dynamo-revoke-then-refresh";
        let client = create_test_client().await;
        create_test_table(&client, TABLE).await;
        let user = "usr_revoke_then_refresh";
        seed_fixture_users(&client, TABLE, &[user]).await;

        let chain = session_contract::family_chain("dynamo:revoke-then-refresh", 0, user);
        let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let lost = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (on, refused) = (Arc::clone(&armed), Arc::clone(&lost));
        let (old, new) = (chain.gen1.clone(), chain.gen2.clone());
        let repo = repo_with_hook(TABLE, move |operation, _| {
            if operation == "UpdateItem" && on.swap(false, Ordering::SeqCst) {
                let (old, new, refused) = (old.clone(), new.clone(), Arc::clone(&refused));
                run_on_table(TABLE, |repo| async move {
                    let swapped = repo
                        .rotate_refresh_token(old.refresh_token_hash.expose(), &new)
                        .await
                        .expect("refresh");
                    refused.store(!swapped, Ordering::SeqCst);
                });
            }
        })
        .await;
        repo.store_refresh_token(&chain.gen0).await.expect("store");
        assert!(repo
            .rotate_refresh_token(chain.gen0.refresh_token_hash.expose(), &chain.gen1)
            .await
            .expect("refresh"));

        armed.store(true, Ordering::SeqCst);
        assert_eq!(
            repo.revoke_family(user, &chain.family_id)
                .await
                .expect("revoke"),
            2
        );
        assert!(
            lost.load(Ordering::SeqCst),
            "the refresh must find the live session gone"
        );
        for session in [&chain.gen0, &chain.gen1, &chain.gen2] {
            assert_eq!(
                repo.resolve_refresh_token(session.refresh_token_hash.expose())
                    .await
                    .expect("resolve"),
                RefreshResolution::Unknown,
                "generation {} survived",
                session.generation
            );
        }
        assert_eq!(
            repo.get_user_roster(user).await.expect("roster"),
            UserRoster::default()
        );

        let _ = client.delete_table().table_name(TABLE).send().await;
    }

    /// A family whose live session has ended (signed out here; a pruning
    /// leaves the same state) keeps its entry and the retirement records of
    /// earlier generations. Revoking it, as reuse of one of those tokens or a
    /// revocation by access token does, must clear the entry and the records.
    /// `sibling` gives the user another live session, so that `sessions` is
    /// present while the family is cleared; without it `sessions` is absent.
    ///
    /// The clear step then sends `DELETE sessions :live` with
    /// `:live = {"SS":[""]}`. Real DynamoDB was checked by hand to accept that
    /// and to remove the family correctly. These tests run only on an
    /// emulator (and CI does not run them), so they cannot check that again.
    async fn revoke_family_without_a_live_session(table: &'static str, sibling: bool) {
        let client = create_test_client().await;
        create_test_table(&client, table).await;
        let user = "usr_revoke_family_live_less";
        seed_fixture_users(&client, table, &[user]).await;
        let chain = session_contract::family_chain("dynamo:revoke-live-less", 0, user);
        let other = session_contract::family_chain("dynamo:revoke-live-less", 1, user);

        let repo =
            DynamoRepository::new(client.clone(), table.to_string(), TEST_REUSE_RETENTION_SECS);
        repo.store_refresh_token(&chain.gen0).await.expect("store");
        assert!(repo
            .rotate_refresh_token(chain.gen0.refresh_token_hash.expose(), &chain.gen1)
            .await
            .expect("refresh"));
        assert!(repo
            .revoke_session(&chain.gen1.refresh_token_hash)
            .await
            .expect("sign out"));
        if sibling {
            repo.store_refresh_token(&other.gen0)
                .await
                .expect("sign in");
        }
        let before = repo.get_user_roster(user).await.expect("roster");
        assert_eq!(
            before.families[&chain.family_id].live, "",
            "no live session"
        );
        assert_eq!(before.sessions.is_empty(), !sibling);

        assert_eq!(
            repo.revoke_family(user, &chain.family_id)
                .await
                .expect("revoking a family without a live session"),
            1,
            "gen0's retirement record is the only item left; the signed-out gen1 has none"
        );

        assert!(
            !retired_item_exists(&client, table, chain.gen0.refresh_token_hash.expose()).await,
            "the retirement record must not outlive the revocation"
        );
        assert_eq!(
            repo.resolve_refresh_token(chain.gen0.refresh_token_hash.expose())
                .await
                .expect("resolve"),
            RefreshResolution::Unknown
        );
        let after = repo.get_user_roster(user).await.expect("roster");
        assert!(
            !after.families.contains_key(&chain.family_id),
            "the family's entry must be gone"
        );
        if sibling {
            assert_eq!(
                after.sessions,
                vec![other.gen0.refresh_token_hash.expose().clone()]
            );
            assert!(after.families.contains_key(&other.family_id));
            assert!(matches!(
                repo.resolve_refresh_token(other.gen0.refresh_token_hash.expose())
                    .await
                    .expect("resolve sibling"),
                RefreshResolution::Live(_)
            ));
        } else {
            assert_eq!(after, UserRoster::default());
        }

        let _ = client.delete_table().table_name(table).send().await;
    }

    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn revoke_family_clears_a_family_without_a_live_session() {
        revoke_family_without_a_live_session("oidc-exchange-test-dynamo-revoke-live-less", false)
            .await;
    }

    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn revoke_family_clears_a_family_without_a_live_session_beside_another() {
        revoke_family_without_a_live_session(
            "oidc-exchange-test-dynamo-revoke-live-less-sibling",
            true,
        )
        .await;
    }

    /// A sign-in that lands just before `revoke_all_user_sessions` empties the
    /// roster must not leave a live session that the roster does not name.
    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn revoke_all_user_sessions_keeps_the_roster_complete_during_a_sign_in() {
        const TABLE: &str = "oidc-exchange-test-dynamo-revoke-all-sign-in";
        let client = create_test_client().await;
        create_test_table(&client, TABLE).await;
        let user = "usr_revoke_all_sign_in";
        seed_fixture_users(&client, TABLE, &[user]).await;

        let old = session_contract::family_chain("dynamo:revoke-all-sign-in", 0, user).gen0;
        let new = session_contract::family_chain("dynamo:revoke-all-sign-in", 1, user).gen0;
        let signing_in = new.clone();
        let repo = repo_with_hook(TABLE, move |operation, earlier| {
            if (operation, earlier) == ("UpdateItem", 0) {
                let session = signing_in.clone();
                run_on_table(TABLE, |repo| async move {
                    repo.store_refresh_token(&session).await.expect("sign in");
                });
            }
        })
        .await;
        repo.store_refresh_token(&old).await.expect("store");

        assert_eq!(
            repo.revoke_all_user_sessions(user).await.expect("revoke"),
            2,
            "both sessions were there before the call returned"
        );
        for session in [&old, &new] {
            assert!(repo
                .get_session_by_refresh_token(&session.refresh_token_hash)
                .await
                .expect("read")
                .is_none());
        }

        let _ = client.delete_table().table_name(TABLE).send().await;
    }

    /// Whether the retirement record of `hash` is stored, read consistently.
    async fn retired_item_exists(
        client: &aws_sdk_dynamodb::Client,
        table: &str,
        hash: &str,
    ) -> bool {
        client
            .get_item()
            .table_name(table)
            .key("pk", DynamoRepository::retired_pk(hash))
            .key("sk", AttributeValue::S(RETIRED_SK.to_string()))
            .consistent_read(true)
            .send()
            .await
            .expect("read retirement record")
            .item
            .is_some()
    }

    /// Between the roster read of `revoke_all_user_sessions` and its clear, a
    /// sign-in (H2), a refresh of it (H2 -> H3) and its sign-out (H3) put
    /// `sessions` back as it was read, while `families` gains a family with no
    /// live session and the retirement record of H2. The clear must fail its
    /// condition and the call start again, or the record is left where no
    /// revocation finds it until its TTL. `initially_live` chooses whether
    /// `sessions` names a session when it is read, or is absent.
    async fn revoke_all_while_a_session_comes_and_goes(table: &'static str, initially_live: bool) {
        let client = create_test_client().await;
        create_test_table(&client, table).await;
        let user = "usr_revoke_all_comes_and_goes";
        seed_fixture_users(&client, table, &[user]).await;
        let first = session_contract::family_chain("dynamo:revoke-all-aba", 0, user);
        let second = session_contract::family_chain("dynamo:revoke-all-aba", 1, user);

        let plain =
            DynamoRepository::new(client.clone(), table.to_string(), TEST_REUSE_RETENTION_SECS);
        plain.store_refresh_token(&first.gen0).await.expect("store");
        if !initially_live {
            // The first family keeps only the retirement record of gen0.
            assert!(plain
                .rotate_refresh_token(first.gen0.refresh_token_hash.expose(), &first.gen1)
                .await
                .expect("refresh"));
            assert!(plain
                .revoke_session(&first.gen1.refresh_token_hash)
                .await
                .expect("sign out"));
        }
        let read = plain.get_user_roster(user).await.expect("roster");
        assert_eq!(read.sessions.is_empty(), !initially_live);
        assert_eq!(read.families.len(), 1);

        let clears = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&clears);
        let (h2, h3) = (second.gen0.clone(), second.gen1.clone());
        let repo = repo_with_hook(table, move |operation, earlier| {
            if operation != "UpdateItem" {
                return;
            }
            counter.fetch_add(1, Ordering::SeqCst);
            if earlier == 0 {
                let (h2, h3, sessions) = (h2.clone(), h3.clone(), read.sessions.clone());
                run_on_table(table, move |repo| async move {
                    repo.store_refresh_token(&h2).await.expect("sign in");
                    assert!(repo
                        .rotate_refresh_token(h2.refresh_token_hash.expose(), &h3)
                        .await
                        .expect("refresh"));
                    assert!(repo
                        .revoke_session(&h3.refresh_token_hash)
                        .await
                        .expect("sign out"));
                    let now = repo.get_user_roster(user).await.expect("roster");
                    assert_eq!(now.sessions, sessions, "`sessions` is as it was read");
                    assert_eq!(now.families.len(), 2, "`families` is not");
                });
            }
        })
        .await;

        let revoked = repo
            .revoke_all_user_sessions(user)
            .await
            .expect("revoke all");

        assert_eq!(
            clears.load(Ordering::SeqCst),
            2,
            "`families` changed after the roster was read, so the first clear must fail \
             its condition and the call start again"
        );
        assert!(
            !retired_item_exists(&client, table, second.gen0.refresh_token_hash.expose()).await,
            "the retirement record of H2 must not outlive the revocation"
        );
        assert_eq!(
            repo.resolve_refresh_token(second.gen0.refresh_token_hash.expose())
                .await
                .expect("resolve H2"),
            RefreshResolution::Unknown
        );
        assert_eq!(
            repo.get_user_roster(user).await.expect("roster"),
            UserRoster::default()
        );
        assert_eq!(
            revoked,
            u64::from(initially_live),
            "only the first family had a live session"
        );

        let _ = client.delete_table().table_name(table).send().await;
    }

    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn revoke_all_user_sessions_notices_a_family_that_came_and_went() {
        revoke_all_while_a_session_comes_and_goes(
            "oidc-exchange-test-dynamo-revoke-all-came-and-went",
            true,
        )
        .await;
    }

    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn revoke_all_user_sessions_notices_a_family_that_came_and_went_with_no_sessions() {
        revoke_all_while_a_session_comes_and_goes(
            "oidc-exchange-test-dynamo-revoke-all-came-and-went-none",
            false,
        )
        .await;
    }

    /// With nothing in between, `revoke_all_user_sessions` clears a roster of
    /// several families on its first try, a family stored before
    /// `session_kind` existed included: the condition compares `families` as
    /// stored, not as parsed.
    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn revoke_all_user_sessions_clears_several_families_at_once() {
        const TABLE: &str = "oidc-exchange-test-dynamo-revoke-all-families";
        let client = create_test_client().await;
        create_test_table(&client, TABLE).await;
        let user = "usr_revoke_all_families";
        seed_fixture_users(&client, TABLE, &[user]).await;
        let plain =
            DynamoRepository::new(client.clone(), TABLE.to_string(), TEST_REUSE_RETENTION_SECS);
        let chain =
            |index| session_contract::family_chain("dynamo:revoke-all-families", index, user);
        let (refreshed, fresh, legacy, ended) = (chain(0), chain(1), chain(2), chain(3));
        let oauth = session_contract::as_oauth_client(chain(4).gen0, &[]);

        for session in [
            &refreshed.gen0,
            &fresh.gen0,
            &legacy.gen0,
            &ended.gen0,
            &oauth,
        ] {
            plain.store_refresh_token(session).await.expect("store");
        }
        for family in [&refreshed, &ended] {
            assert!(plain
                .rotate_refresh_token(family.gen0.refresh_token_hash.expose(), &family.gen1)
                .await
                .expect("refresh"));
        }
        assert!(plain
            .revoke_session(&ended.gen1.refresh_token_hash)
            .await
            .expect("sign out"));
        client
            .update_item()
            .table_name(TABLE)
            .key("pk", AttributeValue::S(format!("USER#{user}")))
            .key("sk", DynamoRepository::user_sk())
            .update_expression("REMOVE families.#f.session_kind")
            .expression_attribute_names("#f", legacy.family_id.as_str())
            .send()
            .await
            .expect("strip roster kind");
        let (_, stored) = plain.get_user_roster_as_stored(user).await.expect("roster");
        let stored = stored.expect("families");
        let entries = stored.as_m().expect("map");
        assert_eq!(entries.len(), 5);
        assert!(!entries[&legacy.family_id]
            .as_m()
            .expect("entry")
            .contains_key("session_kind"));

        let clears = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&clears);
        let repo = repo_with_hook(TABLE, move |operation, _| {
            if operation == "UpdateItem" {
                counter.fetch_add(1, Ordering::SeqCst);
            }
        })
        .await;

        assert_eq!(
            repo.revoke_all_user_sessions(user)
                .await
                .expect("revoke all"),
            4,
            "one session for each family with a live one"
        );
        assert_eq!(
            clears.load(Ordering::SeqCst),
            1,
            "nothing changed the roster, so the first clear must succeed"
        );
        assert_eq!(
            repo.get_user_roster(user).await.expect("roster"),
            UserRoster::default()
        );
        let hashes = [
            &refreshed.gen0,
            &refreshed.gen1,
            &fresh.gen0,
            &legacy.gen0,
            &ended.gen0,
            &ended.gen1,
            &oauth,
        ];
        for session in hashes {
            assert_eq!(
                repo.resolve_refresh_token(session.refresh_token_hash.expose())
                    .await
                    .expect("resolve"),
                RefreshResolution::Unknown
            );
        }

        let _ = client.delete_table().table_name(TABLE).send().await;
    }

    /// A sign-in that is overtaken by a suspension removes its session, and the
    /// suspension revokes the same one. `revoke_session` returns `false` if
    /// that happens between its read and its transaction, and the sign-in is
    /// refused as usual.
    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn a_refused_sign_in_may_lose_its_session_to_the_suspension() {
        const TABLE: &str = "oidc-exchange-test-dynamo-sign-in-removal";
        const SUBJECT: &str = "removed-by-both";
        let client = create_test_client().await;
        create_test_table(&client, TABLE).await;

        let users =
            DynamoRepository::new(client.clone(), TABLE.to_string(), TEST_REUSE_RETENTION_SECS);
        let sessions = repo_with_hook(TABLE, |operation, earlier| {
            // Two sign-ins store a session, then the second one removes its own.
            if (operation, earlier) == ("TransactWriteItems", 2) {
                run_on_table(TABLE, |repo| async move {
                    let user = repo
                        .get_user_by_external_id(SUBJECT, user_status_contract::PROVIDER)
                        .await
                        .expect("read")
                        .expect("registered");
                    let revoked = repo.revoke_all_user_sessions(&user.id).await;
                    assert_eq!(revoked.expect("revoke all"), 2);
                });
            }
        })
        .await;
        user_status_contract::assert_sign_in_is_refused_after_the_status_write(
            users, sessions, SUBJECT,
        )
        .await;

        let _ = client.delete_table().table_name(TABLE).send().await;
    }

    /// A refresh that lands after a revocation has read the roster, and before
    /// it deletes what the roster named, must not survive it. The revocation
    /// deletes the old generation, which is gone already, so only the condition
    /// on its roster update shows that there is a new one.
    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn a_refresh_after_the_roster_read_does_not_survive_a_revocation() {
        const TABLE: &str = "oidc-exchange-test-dynamo-revoke-after-read";
        let client = create_test_client().await;
        create_test_table(&client, TABLE).await;
        let user = "usr_revoke_after_read";
        seed_fixture_users(&client, TABLE, &[user]).await;

        for (index, method) in ["family", "all", "kind"].into_iter().enumerate() {
            let chain = session_contract::family_chain("dynamo:revoke-after-read", index, user);
            let gen0 = session_contract::as_oauth_client(chain.gen0.clone(), &[]);
            let gen1 = session_contract::as_oauth_client(chain.gen1.clone(), &[]);
            let (old, new) = (gen0.clone(), gen1.clone());
            let repo = repo_with_hook(TABLE, move |operation, earlier| {
                if (operation, earlier) == ("BatchWriteItem", 0) {
                    let (old, new) = (old.clone(), new.clone());
                    run_on_table(TABLE, |repo| async move {
                        assert!(repo
                            .rotate_refresh_token(old.refresh_token_hash.expose(), &new)
                            .await
                            .expect("refresh"));
                    });
                }
            })
            .await;
            repo.store_refresh_token(&gen0).await.expect("store");

            match method {
                "family" => repo.revoke_family(&chain.user_id, &chain.family_id).await,
                "all" => repo.revoke_all_user_sessions(user).await,
                _ => {
                    repo.revoke_user_sessions_by_kind(user, SessionKind::OauthClient)
                        .await
                }
            }
            .expect("revoke");

            for session in [&gen0, &gen1] {
                assert!(
                    repo.get_session_by_refresh_token(&session.refresh_token_hash)
                        .await
                        .expect("read")
                        .is_none(),
                    "{method}: generation {} survived the revocation",
                    session.generation
                );
            }
            assert_eq!(
                repo.get_user_roster(user).await.expect("roster"),
                UserRoster::default(),
                "{method}: the roster must name nothing afterwards"
            );
        }

        let _ = client.delete_table().table_name(TABLE).send().await;
    }

    /// A refresh that lands after `revoke_session` has read the session, and
    /// before it deletes it, leaves nothing to delete.
    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn revoke_session_says_that_a_refresh_was_first() {
        const TABLE: &str = "oidc-exchange-test-dynamo-revoke-session-race";
        let client = create_test_client().await;
        create_test_table(&client, TABLE).await;
        let user = "usr_revoke_session_race";
        seed_fixture_users(&client, TABLE, &[user]).await;
        let chain = session_contract::family_chain("dynamo:revoke-session-race", 0, user);
        let (old, new) = (chain.gen0.clone(), chain.gen1.clone());
        let repo = repo_with_hook(TABLE, move |operation, earlier| {
            if (operation, earlier) == ("TransactWriteItems", 0) {
                let (old, new) = (old.clone(), new.clone());
                run_on_table(
                    TABLE,
                    |repo| async move { refresh(&repo, &old, &new).await },
                );
            }
        })
        .await;
        let other =
            DynamoRepository::new(client.clone(), TABLE.to_string(), TEST_REUSE_RETENTION_SECS);
        other.store_refresh_token(&chain.gen0).await.expect("store");

        let revoked = repo.revoke_session(&chain.gen0.refresh_token_hash).await;
        assert!(!revoked.expect("a lost race is not an error"));
        assert_roster_is_exact(&client, TABLE, user, &[&chain.gen1]).await;
        let revoked = repo.revoke_session(&chain.gen1.refresh_token_hash).await;
        assert!(revoked.expect("revoke"));
        assert_roster_is_exact(&client, TABLE, user, &[]).await;

        let _ = client.delete_table().table_name(TABLE).send().await;
    }

    /// A repository whose requests go to `server`.
    fn repo_at(server: &wiremock::MockServer) -> DynamoRepository {
        let config = aws_sdk_dynamodb::config::Builder::new()
            .behavior_version(aws_sdk_dynamodb::config::BehaviorVersion::latest())
            .endpoint_url(server.uri())
            .region(aws_sdk_dynamodb::config::Region::new("us-east-1"))
            .credentials_provider(aws_sdk_dynamodb::config::Credentials::new(
                "fakeAccessKey",
                "fakeSecretKey",
                None,
                None,
                "test",
            ))
            .build();
        DynamoRepository::new(
            aws_sdk_dynamodb::Client::from_conf(config),
            "sessions".to_string(),
            TEST_REUSE_RETENTION_SECS,
        )
    }

    /// The answer to a `GetItem` that finds `session`.
    fn found(session: &Session) -> serde_json::Value {
        let text = |value: &str| serde_json::json!({ "S": value });
        serde_json::json!({ "Item": {
            "user_id": text(&session.user_id),
            "refresh_token_hash": text(session.refresh_token_hash.expose()),
            "family_id": text(&session.family_id),
            "generation": { "N": "0" },
            "provider": text("google"),
            "expires_at": text("2126-01-01T00:00:00+00:00"),
            "created_at": text("2026-01-01T00:00:00+00:00"),
        }})
    }

    /// The requests to `server` for one DynamoDB operation.
    fn calls(operation: &str) -> wiremock::MockBuilder {
        let target = format!("DynamoDB_20120810.{operation}");
        wiremock::Mock::given(wiremock::matchers::header("x-amz-target", target))
    }

    /// Mount on `server` the answers that lead `revoke_family` to the deletes
    /// of a family that has no live session and remembers `members`.
    async fn mount_family_without_a_live_session(
        server: &wiremock::MockServer,
        family_id: &str,
        members: &[String],
    ) {
        let answer = |body| wiremock::ResponseTemplate::new(200).set_body_json(body);
        calls("GetItem")
            .respond_with(answer(serde_json::json!({ "Item": { "families": { "M": {
                family_id: { "M": { "live": { "S": "" }, "members": { "SS": members } } },
            }}}})))
            .expect(1)
            .mount(server)
            .await;
    }

    /// DynamoDB refuses a `DeleteItem` while a transaction writes the same
    /// item, for example the refresh of the session that the revocation is
    /// deleting. The SDK does not retry that. The revocation must, instead of
    /// failing and leaving the family in place.
    #[tokio::test]
    async fn revoke_family_delete_that_collides_with_a_transaction_is_retried() {
        use wiremock::{MockServer, ResponseTemplate};

        let chain = session_contract::family_chain("dynamo:delete-collision", 0, "usr_collision");
        let server = MockServer::start().await;
        let members = [chain.gen0.refresh_token_hash.expose().clone()];
        mount_family_without_a_live_session(&server, &chain.family_id, &members).await;
        let conflict = serde_json::json!({
            "__type": "com.amazonaws.dynamodb.v20120810#TransactionConflictException",
            "message": "Transaction is ongoing for the item",
        });
        calls("DeleteItem")
            .respond_with(ResponseTemplate::new(400).set_body_json(conflict))
            .up_to_n_times(2)
            .expect(2)
            .mount(&server)
            .await;
        calls("DeleteItem")
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "Attributes": { "pk": { "S": "RETIRED#hash" }, "sk": { "S": "RETIRED" } },
            })))
            .expect(1)
            .mount(&server)
            .await;
        calls("UpdateItem")
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .expect(1)
            .mount(&server)
            .await;

        let removed = repo_at(&server)
            .revoke_family(&chain.user_id, &chain.family_id)
            .await;
        assert_eq!(
            removed.expect("the delete is sent again"),
            1,
            "the item is counted once, however often its delete was refused"
        );
    }

    /// One delete of a family's revocation fails. The others must still be
    /// sent, more than one batch's worth of them too, so that as little as
    /// possible is left of the family. The revocation fails and does not clear
    /// the roster, which still names everything for the next revocation.
    #[tokio::test]
    async fn revoke_family_sends_every_delete_when_one_fails() {
        use wiremock::matchers::body_string_contains;
        use wiremock::{MockServer, ResponseTemplate};

        const MEMBERS: usize = BATCH_WRITE_MAX_ITEMS + 2;
        let family_id = session_contract::fixture_family_id("dynamo:delete-failure");
        let members: Vec<String> = (0..MEMBERS)
            .map(|n| session_contract::fixture_hash(&format!("dynamo:delete-failure:{n}")))
            .collect();
        let server = MockServer::start().await;
        mount_family_without_a_live_session(&server, &family_id, &members).await;
        let failure = serde_json::json!({
            "__type": "com.amazonaws.dynamodb.v20120810#ValidationException",
            "message": "refused",
        });
        calls("DeleteItem")
            .and(body_string_contains(&members[0]))
            .respond_with(ResponseTemplate::new(400).set_body_json(failure))
            .with_priority(1)
            .expect(1)
            .mount(&server)
            .await;
        calls("DeleteItem")
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .expect(MEMBERS as u64 - 1)
            .mount(&server)
            .await;
        calls("UpdateItem")
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .expect(0)
            .mount(&server)
            .await;

        let removed = repo_at(&server)
            .revoke_family("usr_failure", &family_id)
            .await;
        assert!(
            matches!(removed, Err(Error::StoreError { .. })),
            "{removed:?}"
        );
    }

    /// A sign-out that collides in DynamoDB itself with another write of the
    /// same user is tried again, and fails if that goes on.
    #[tokio::test]
    async fn revoke_session_that_collides_is_retried() {
        use wiremock::{MockServer, ResponseTemplate};

        let chain = session_contract::family_chain("dynamo:collision", 0, "usr_collision");
        let collision = serde_json::json!({
            "__type": "com.amazonaws.dynamodb.v20120810#TransactionCanceledException",
            "message": "Transaction cancelled",
            "CancellationReasons": [{ "Code": "None" }, { "Code": "TransactionConflict" }],
        });
        for (collisions, succeeds) in [
            (u64::from(REVOCATION_MAX_ATTEMPTS) - 1, true),
            (u64::from(REVOCATION_MAX_ATTEMPTS), false),
        ] {
            let server = MockServer::start().await;
            calls("GetItem")
                .respond_with(ResponseTemplate::new(200).set_body_json(found(&chain.gen0)))
                .expect(1)
                .mount(&server)
                .await;
            calls("TransactWriteItems")
                .respond_with(ResponseTemplate::new(400).set_body_json(&collision))
                .up_to_n_times(collisions)
                .expect(collisions)
                .mount(&server)
                .await;
            calls("TransactWriteItems")
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
                .expect(u64::from(succeeds))
                .mount(&server)
                .await;

            let revoked = repo_at(&server)
                .revoke_session(&chain.gen0.refresh_token_hash)
                .await;
            assert_eq!(revoked.is_ok(), succeeds, "{revoked:?}");
            assert!(revoked.unwrap_or(true));
        }
    }

    /// The transaction of a sign-out fails for another reason than a lost race
    /// or a collision. `revoke_session` answers `false` only if it then finds
    /// the session gone. If the session is still there, or cannot be read, the
    /// caller gets an error.
    #[tokio::test]
    async fn revoke_session_that_fails_looks_whether_the_session_is_gone() {
        use wiremock::{MockServer, ResponseTemplate};

        let chain = session_contract::family_chain("dynamo:failure", 0, "usr_failure");
        let error = |kind: &str| {
            let body = serde_json::json!({
                "__type": format!("com.amazonaws.dynamodb.v20120810#{kind}"),
                "message": kind,
            });
            ResponseTemplate::new(400).set_body_json(body)
        };
        let gone = ResponseTemplate::new(200).set_body_json(serde_json::json!({}));
        let still_there = ResponseTemplate::new(200).set_body_json(found(&chain.gen0));
        for (second_read, answer) in [
            (gone, Some(false)),
            (still_there, None),
            (error("ResourceNotFoundException"), None),
        ] {
            let server = MockServer::start().await;
            calls("GetItem")
                .respond_with(ResponseTemplate::new(200).set_body_json(found(&chain.gen0)))
                .up_to_n_times(1)
                .mount(&server)
                .await;
            calls("GetItem")
                .respond_with(second_read)
                .expect(1)
                .mount(&server)
                .await;
            calls("TransactWriteItems")
                .respond_with(error("ValidationException"))
                .expect(1)
                .mount(&server)
                .await;

            let revoked = repo_at(&server)
                .revoke_session(&chain.gen0.refresh_token_hash)
                .await;
            assert_eq!(revoked.as_ref().ok(), answer.as_ref(), "{revoked:?}");
        }
    }

    /// The sweep's scan is a stale candidate list: a code it saw past
    /// `retain_until` may be consumed (extending `retain_until`) before the
    /// delete lands. The per-row delete re-checks the deadline, so such a row
    /// — replay evidence — is kept, while a still-expired row is removed.
    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn sweep_delete_spares_an_oauth_row_whose_deadline_moved_after_the_scan() {
        use oidc_exchange_test_utils::oauth21_contract as oc;

        let table_name = "oidc-exchange-test-dynamo-sweep-conditional";
        let client = create_test_client().await;
        create_test_table(&client, table_name).await;
        let repo = DynamoRepository::new(
            client.clone(),
            table_name.to_string(),
            TEST_REUSE_RETENTION_SECS,
        );
        let now = Timestamp::now();
        let base = now - SignedDuration::from_hours(1);
        let tx = oc::pending_transaction("dynamo-sweep", "tx", base);

        // What the scan saw: a code whose reap deadline has passed.
        let mut code = oc::fixture_code("dynamo-sweep:code", &tx, base);
        code.expires_at = now - SignedDuration::from_secs(2);
        code.retain_until = code.expires_at;
        let key = HashMap::from([
            (
                "pk".to_string(),
                AttributeValue::S(auth_code_pk(code.code_hash.expose())),
            ),
            ("sk".to_string(), DynamoRepository::auth_code_key()),
        ]);
        let put = |code: AuthorizationCode| {
            let client = client.clone();
            async move {
                client
                    .put_item()
                    .table_name(table_name)
                    .set_item(Some(auth_code_to_item(&code)))
                    .send()
                    .await
                    .expect("put code");
            }
        };

        // Between scan and delete the code is consumed and retained.
        let mut consumed = code.clone();
        consumed.consumed_at = Some(now);
        consumed.retain_until = now + SignedDuration::from_hours(1);
        put(consumed).await;
        assert!(!repo
            .delete_oauth_row_if_expired(&key, now)
            .await
            .expect("conditional delete"));
        assert!(
            matches!(
                repo.consume_authorization_code(&code.code_hash, now, now)
                    .await
                    .expect("consume"),
                AuthCodeConsumeResult::AlreadyConsumed { .. }
            ),
            "the retained code must still report the replay"
        );

        // A row that is still expired is removed, exactly once.
        put(code).await;
        assert!(repo
            .delete_oauth_row_if_expired(&key, now)
            .await
            .expect("conditional delete"));
        assert!(!repo
            .delete_oauth_row_if_expired(&key, now)
            .await
            .expect("repeat delete of an absent row"));

        let _ = client.delete_table().table_name(table_name).send().await;
    }

    /// Add `hash` to the user item's `sessions` set without any `families`
    /// entry — the roster shape a pre-rotation row backfilled into the
    /// roster has (DynamoDB's `store_refresh_token` refuses to store a row
    /// without a family id, so the shape is written directly).
    async fn add_unclaimed_roster_hash(
        client: &aws_sdk_dynamodb::Client,
        table: &str,
        user_id: &str,
        hash: &str,
    ) {
        client
            .update_item()
            .table_name(table)
            .key("pk", AttributeValue::S(format!("USER#{user_id}")))
            .key("sk", DynamoRepository::user_sk())
            .update_expression("ADD sessions :h")
            .expression_attribute_values(":h", AttributeValue::Ss(vec![hash.to_string()]))
            .condition_expression("attribute_exists(pk)")
            .send()
            .await
            .expect("add unclaimed roster hash");
    }

    /// A pre-rotation row (no `family_id`, no roster family, no
    /// multi-audience attributes) is first-party by construction: an
    /// `OauthClient` kind revocation leaves it live, and a `FirstParty` one
    /// removes and counts it alongside the user's first-party families.
    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn kind_revocation_treats_pre_rotation_rows_as_first_party() {
        let table_name = "oidc-exchange-test-dynamo-kind-legacy";
        let client = create_test_client().await;
        create_test_table(&client, table_name).await;
        let repo = DynamoRepository::new(
            client.clone(),
            table_name.to_string(),
            TEST_REUSE_RETENTION_SECS,
        );
        let user = "usr_kind_legacy";

        let legacy_hash = session_contract::fixture_hash("dynamo-kind:legacy");
        seed_legacy_session(&client, table_name, &legacy_hash, user).await;
        add_unclaimed_roster_hash(&client, table_name, user, &legacy_hash).await;

        let fp = session_contract::family_chain("dynamo-kind", 0, user);
        let oc = session_contract::family_chain("dynamo-kind", 1, user);
        repo.store_refresh_token(&fp.gen0).await.expect("store fp");
        repo.store_refresh_token(&session_contract::as_oauth_client(
            oc.gen0.clone(),
            &["mcp:read"],
        ))
        .await
        .expect("store oauth");

        match repo
            .resolve_refresh_token(&legacy_hash)
            .await
            .expect("resolve legacy")
        {
            RefreshResolution::Live(session) => {
                assert_eq!(session.family_id, "");
                assert_eq!(session.session_kind, SessionKind::FirstParty);
                assert_eq!(session.audience, "");
                assert!(session.scopes.is_empty());
            }
            other => panic!("legacy row must resolve Live, got {other:?}"),
        }

        assert_eq!(
            repo.revoke_user_sessions_by_kind(user, SessionKind::OauthClient)
                .await
                .expect("revoke oauth"),
            1,
            "only the oauth family matches OauthClient"
        );
        assert!(
            matches!(
                repo.resolve_refresh_token(&legacy_hash)
                    .await
                    .expect("resolve legacy"),
                RefreshResolution::Live(_)
            ),
            "a pre-rotation row must survive an OauthClient revocation"
        );
        let roster = repo.get_user_roster(user).await.expect("roster");
        assert!(roster.sessions.contains(&legacy_hash));
        assert!(roster.families.contains_key(&fp.family_id));
        assert!(!roster.families.contains_key(&oc.family_id));

        assert_eq!(
            repo.revoke_user_sessions_by_kind(user, SessionKind::FirstParty)
                .await
                .expect("revoke first-party"),
            2,
            "the legacy row and the first-party family both count"
        );
        assert_eq!(
            repo.resolve_refresh_token(&legacy_hash)
                .await
                .expect("resolve legacy after revoke"),
            RefreshResolution::Unknown
        );
        assert_eq!(
            repo.resolve_refresh_token(fp.gen0.refresh_token_hash.expose())
                .await
                .expect("resolve fp after revoke"),
            RefreshResolution::Unknown
        );
        let roster = repo.get_user_roster(user).await.expect("roster");
        assert!(roster.sessions.is_empty(), "every live hash is cleared");
        assert!(roster.families.is_empty(), "every family key is cleared");
        assert_eq!(
            repo.revoke_user_sessions_by_kind(user, SessionKind::FirstParty)
                .await
                .expect("repeat"),
            0
        );

        // Clean up
        let _ = client.delete_table().table_name(table_name).send().await;
    }

    /// A family stored before multi-audience sessions existed — session item
    /// and roster entry both without the new attributes — reads back with
    /// the defaults, matches only `FirstParty`, rotates (the absent `scopes`
    /// attribute matching an empty replacement grant), and has its roster
    /// `session_kind` materialized by that rotation; the retirement record
    /// carries the live row's kind.
    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn pre_migration_family_defaults_rotates_and_materializes_roster_kind() {
        let table_name = "oidc-exchange-test-dynamo-kind-premigration";
        let client = create_test_client().await;
        create_test_table(&client, table_name).await;
        let user = "usr_premigration";
        seed_fixture_users(&client, table_name, &[user]).await;
        let repo = DynamoRepository::new(
            client.clone(),
            table_name.to_string(),
            TEST_REUSE_RETENTION_SECS,
        );

        let chain = session_contract::family_chain("dynamo-premigration", 0, user);
        repo.store_refresh_token(&chain.gen0).await.expect("store");

        // Rewrite both the session item and its roster entry into the
        // pre-migration shape.
        let mut item = session_to_item(&chain.gen0);
        strip_multi_audience_attributes(&mut item);
        client
            .put_item()
            .table_name(table_name)
            .set_item(Some(item))
            .send()
            .await
            .expect("rewrite legacy session item");
        client
            .update_item()
            .table_name(table_name)
            .key("pk", AttributeValue::S(format!("USER#{user}")))
            .key("sk", DynamoRepository::user_sk())
            .update_expression("REMOVE families.#f.session_kind")
            .expression_attribute_names("#f", chain.family_id.as_str())
            .send()
            .await
            .expect("strip roster kind");

        let roster_kind_attribute = |client: aws_sdk_dynamodb::Client| {
            let family_id = chain.family_id.clone();
            async move {
                let item = client
                    .get_item()
                    .table_name(table_name)
                    .key("pk", AttributeValue::S(format!("USER#{user}")))
                    .key("sk", DynamoRepository::user_sk())
                    .consistent_read(true)
                    .send()
                    .await
                    .expect("read user item")
                    .item
                    .expect("user item exists");
                item.get("families")
                    .and_then(|f| f.as_m().ok())
                    .and_then(|f| f.get(&family_id))
                    .and_then(|entry| entry.as_m().ok())
                    .and_then(|entry| entry.get("session_kind"))
                    .cloned()
            }
        };
        assert_eq!(roster_kind_attribute(client.clone()).await, None);
        assert_eq!(
            repo.get_user_roster(user).await.expect("roster").families[&chain.family_id]
                .session_kind,
            SessionKind::FirstParty,
            "an entry without session_kind reads as first-party"
        );

        let live = repo
            .get_session_by_refresh_token(&chain.gen0.refresh_token_hash)
            .await
            .expect("read")
            .expect("present");
        assert_eq!(live.session_kind, SessionKind::FirstParty);
        assert!(live.scopes.is_empty());

        assert_eq!(
            repo.revoke_user_sessions_by_kind(user, SessionKind::OauthClient)
                .await
                .expect("revoke oauth"),
            0,
            "a pre-migration family never matches OauthClient"
        );

        assert!(
            repo.rotate_refresh_token(chain.gen0.refresh_token_hash.expose(), &chain.gen1)
                .await
                .expect("rotate"),
            "an absent scopes attribute matches the empty replacement grant"
        );
        assert_eq!(
            roster_kind_attribute(client.clone()).await,
            Some(AttributeValue::S("first_party".to_string())),
            "rotation materializes the roster kind"
        );
        let retired = stored_record(&client, table_name, &chain.gen0)
            .await
            .expect("retirement record written");
        assert_eq!(retired.session_kind, SessionKind::FirstParty);

        assert_eq!(
            repo.revoke_user_sessions_by_kind(user, SessionKind::FirstParty)
                .await
                .expect("revoke first-party"),
            1
        );
        assert_eq!(retired_item_count(&client, table_name).await, 0);

        // Clean up
        let _ = client.delete_table().table_name(table_name).send().await;
    }

    /// The scope-narrowing CAS and the rotation condition treat a row
    /// without a `scopes` attribute as the empty grant, and only as that: a
    /// non-empty expectation fails against it, an empty one succeeds.
    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn absent_scopes_attribute_matches_only_the_empty_grant() {
        let table_name = "oidc-exchange-test-dynamo-absent-scopes";
        let client = create_test_client().await;
        create_test_table(&client, table_name).await;
        let user = "usr_absent_scopes";
        seed_fixture_users(&client, table_name, &[user]).await;
        let repo = DynamoRepository::new(
            client.clone(),
            table_name.to_string(),
            TEST_REUSE_RETENTION_SECS,
        );

        let chain = session_contract::family_chain("dynamo-absent-scopes", 0, user);
        repo.store_refresh_token(&chain.gen0).await.expect("store");
        let mut item = session_to_item(&chain.gen0);
        assert!(item.remove("scopes").is_some());
        client
            .put_item()
            .table_name(table_name)
            .set_item(Some(item))
            .send()
            .await
            .expect("rewrite without scopes");

        let hash = &chain.gen0.refresh_token_hash;
        let one = vec!["mcp:read".to_string()];
        assert!(
            !repo
                .update_session_scopes(hash, &chain.family_id, &one, &[])
                .await
                .expect("non-empty expectation"),
            "an absent attribute is not a non-empty grant"
        );
        let stale_replacement = Session {
            scopes: one.clone(),
            ..chain.gen1.clone()
        };
        assert!(
            !repo
                .rotate_refresh_token(hash.expose(), &stale_replacement)
                .await
                .expect("rotate with non-empty grant"),
            "an absent attribute does not match a non-empty replacement grant"
        );
        assert!(
            repo.update_session_scopes(hash, &chain.family_id, &[], &[])
                .await
                .expect("empty expectation"),
            "an absent attribute matches the empty expectation"
        );
        assert!(repo
            .get_session_by_refresh_token(hash)
            .await
            .expect("read")
            .expect("still live")
            .scopes
            .is_empty());

        // Clean up
        let _ = client.delete_table().table_name(table_name).send().await;
    }

    // -- Single-use conformance (shared suite in test-utils) --------------------
    // DynamoDB expires single-use records natively via the numeric `ttl` attribute, so
    // the cleanup-sweep scenario does not apply and is deliberately not invoked here.

    use oidc_exchange_test_utils::single_use_conformance as conformance;

    /// Each test gets its own table: `create_test_table` drops and recreates the
    /// table it is given, so tests sharing one name would wipe each other's
    /// records when they run in parallel.
    async fn create_single_use_test_repo(test_name: &str) -> DynamoRepository {
        let table_name = format!("oidc-exchange-single-use-test-{test_name}");
        let client = create_test_client().await;
        create_test_table(&client, &table_name).await;
        DynamoRepository::new(client, table_name, 3600)
    }

    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn single_use_first_claim_wins_duplicate_loses() {
        let repo = create_single_use_test_repo("first-claim-wins-duplicate-loses").await;
        conformance::first_claim_wins_duplicate_loses(&repo).await;
    }

    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn single_use_consume_live_record_exactly_once() {
        let repo = create_single_use_test_repo("consume-live-record-exactly-once").await;
        conformance::consume_live_record_exactly_once(&repo).await;
    }

    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn single_use_answers_agree_around_expiry() {
        let repo = create_single_use_test_repo("answers-agree-around-expiry").await;
        conformance::answers_agree_around_expiry(&repo).await;
    }

    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn single_use_expired_record_is_absent_to_put_and_take() {
        let repo = create_single_use_test_repo("expired-record-is-absent-to-put-and-take").await;
        conformance::expired_record_is_absent_to_put_and_take(&repo).await;
    }

    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn single_use_short_and_past_expiries_are_accepted() {
        let repo = create_single_use_test_repo("short-and-past-expiries-are-accepted").await;
        conformance::short_and_past_expiries_are_accepted(&repo).await;
    }

    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn single_use_concurrent_put_has_exactly_one_winner() {
        let repo = std::sync::Arc::new(
            create_single_use_test_repo("concurrent-put-has-exactly-one-winner").await,
        );
        conformance::concurrent_put_has_exactly_one_winner(repo).await;
    }

    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn single_use_concurrent_take_has_exactly_one_winner() {
        let repo = std::sync::Arc::new(
            create_single_use_test_repo("concurrent-take-has-exactly-one-winner").await,
        );
        conformance::concurrent_take_has_exactly_one_winner(repo).await;
    }

    // -- Retries, and dates written at the right moment ------------------------

    /// `item` in the JSON form of the DynamoDB API, for a mocked answer.
    fn item_json(item: &HashMap<String, AttributeValue>) -> serde_json::Value {
        fn value(attribute: &AttributeValue) -> serde_json::Value {
            match attribute {
                AttributeValue::S(text) => serde_json::json!({ "S": text }),
                AttributeValue::N(number) => serde_json::json!({ "N": number }),
                AttributeValue::Ss(set) => serde_json::json!({ "SS": set }),
                AttributeValue::Ns(set) => serde_json::json!({ "NS": set }),
                AttributeValue::Bool(flag) => serde_json::json!({ "BOOL": flag }),
                AttributeValue::Null(_) => serde_json::json!({ "NULL": true }),
                AttributeValue::L(list) => {
                    serde_json::json!({ "L": list.iter().map(value).collect::<Vec<_>>() })
                }
                AttributeValue::M(map) => serde_json::json!({ "M": item_json(map) }),
                other => panic!("no JSON form for {other:?} in these tests"),
            }
        }
        serde_json::Value::Object(
            item.iter()
                .map(|(name, attribute)| (name.clone(), value(attribute)))
                .collect(),
        )
    }

    /// The answer to a `TransactWriteItems` that collided with another write on
    /// statement `statement` of `statements`.
    fn collided(statements: usize, statement: usize) -> wiremock::ResponseTemplate {
        let reasons: Vec<_> = (0..statements)
            .map(|index| {
                let code = if index == statement {
                    "TransactionConflict"
                } else {
                    "None"
                };
                serde_json::json!({ "Code": code })
            })
            .collect();
        wiremock::ResponseTemplate::new(400).set_body_json(serde_json::json!({
            "__type": "com.amazonaws.dynamodb.v20120810#TransactionCanceledException",
            "message": "Transaction cancelled",
            "CancellationReasons": reasons,
        }))
    }

    /// A first-generation session whose hash makes `prune_roster_in_turn` prune
    /// (`prune`) or not.
    fn session_that_prunes(tag: &str, prune: bool) -> Session {
        let mut session = session_contract::family_chain(tag, 0, "usr_retry").gen0;
        let hash = (0..)
            .map(|n| session_contract::fixture_hash(&format!("{tag}:{n}")))
            .find(|hash| hash.ends_with(['0', '1']) == prune)
            .expect("some hash");
        session.refresh_token_hash = Secret::new(hash);
        session
    }

    /// A sign-in that collides in DynamoDB with another write to the user's
    /// roster is tried again, and fails if that goes on.
    #[tokio::test]
    async fn a_sign_in_that_collides_is_retried() {
        use wiremock::{MockServer, ResponseTemplate};

        let session = session_that_prunes("dynamo:sign-in-collision", false);
        for (collisions, succeeds) in [
            (u64::from(ROSTER_CAS_ATTEMPTS) - 1, true),
            (u64::from(ROSTER_CAS_ATTEMPTS), false),
        ] {
            let server = MockServer::start().await;
            calls("TransactWriteItems")
                .respond_with(collided(2, 1))
                .up_to_n_times(collisions)
                .expect(collisions)
                .mount(&server)
                .await;
            calls("TransactWriteItems")
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
                .expect(u64::from(succeeds))
                .mount(&server)
                .await;

            let stored = repo_at(&server).store_refresh_token(&session).await;
            assert_eq!(stored.is_ok(), succeeds, "{collisions}: {stored:?}");
        }
    }

    /// A sign-up that collides on the user counters with another sign-up is
    /// tried again. A sign-up that finds the identity taken is not.
    #[tokio::test]
    async fn a_sign_up_that_collides_is_retried() {
        use wiremock::{MockServer, ResponseTemplate};

        let new_user = NewUser {
            external_id: "ext-collision".to_string(),
            provider: "google".to_string(),
            email: None,
            display_name: None,
        };
        for (collisions, succeeds) in [
            (u64::from(UPDATE_MAX_ATTEMPTS) - 1, true),
            (u64::from(UPDATE_MAX_ATTEMPTS), false),
        ] {
            let server = MockServer::start().await;
            // The counter's epoch, read once: there is no counter item yet.
            calls("GetItem")
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
                .expect(1)
                .mount(&server)
                .await;
            calls("TransactWriteItems")
                .respond_with(collided(4, 3))
                .up_to_n_times(collisions)
                .expect(collisions)
                .mount(&server)
                .await;
            calls("TransactWriteItems")
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
                .expect(u64::from(succeeds))
                .mount(&server)
                .await;

            let created = repo_at(&server).create_user(&new_user).await;
            assert_eq!(created.is_ok(), succeeds, "{collisions}: {created:?}");
            if !succeeds {
                assert!(matches!(created, Err(Error::StoreError { .. })));
            }
        }

        let server = MockServer::start().await;
        let taken = serde_json::json!({
            "__type": "com.amazonaws.dynamodb.v20120810#TransactionCanceledException",
            "message": "Transaction cancelled",
            "CancellationReasons": [
                { "Code": "None" },
                { "Code": "ConditionalCheckFailed" },
                { "Code": "None" },
                { "Code": "None" },
            ],
        });
        calls("GetItem")
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .mount(&server)
            .await;
        calls("TransactWriteItems")
            .respond_with(ResponseTemplate::new(400).set_body_json(taken))
            .expect(1)
            .mount(&server)
            .await;
        let created = repo_at(&server).create_user(&new_user).await;
        assert!(
            matches!(created, Err(Error::Conflict { .. })),
            "{created:?}"
        );
    }

    /// A sign-up whose condition on the counter fails was prepared for a
    /// counting epoch that a recount has replaced. It is not a taken
    /// identity: it reads the epoch again and is sent again in the new one.
    #[tokio::test]
    async fn a_sign_up_in_a_replaced_epoch_is_sent_again_in_the_new_one() {
        use wiremock::{MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let counter = |epoch: Option<&str>| {
            let mut item = serde_json::json!({
                "pk": { "S": STATS_COUNTER_PK },
                "sk": { "S": STATS_COUNTER_SK },
            });
            if let Some(epoch) = epoch {
                item["epoch"] = serde_json::json!({ "S": epoch });
            }
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "Item": item }))
        };
        calls("GetItem")
            .respond_with(counter(None))
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;
        calls("GetItem")
            .respond_with(counter(Some("epoch-2")))
            .expect(1)
            .mount(&server)
            .await;
        let epoch_moved = serde_json::json!({
            "__type": "com.amazonaws.dynamodb.v20120810#TransactionCanceledException",
            "message": "Transaction cancelled",
            "CancellationReasons": [
                { "Code": "None" },
                { "Code": "None" },
                { "Code": "None" },
                { "Code": "ConditionalCheckFailed" },
            ],
        });
        calls("TransactWriteItems")
            .respond_with(ResponseTemplate::new(400).set_body_json(epoch_moved))
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;
        calls("TransactWriteItems")
            .and(wiremock::matchers::body_string_contains("epoch-2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .expect(1)
            .mount(&server)
            .await;

        let created = repo_at(&server)
            .create_user(&NewUser {
                external_id: "ext-new-epoch".to_string(),
                provider: "google".to_string(),
                email: None,
                display_name: None,
            })
            .await;
        assert!(created.is_ok(), "{created:?}");
    }

    /// The answer to a strongly consistent `GetItem` of the counter item with
    /// `fields` besides its key, in the wire format.
    fn counter_answer(fields: serde_json::Value) -> wiremock::ResponseTemplate {
        let mut item = serde_json::json!({
            "pk": { "S": STATS_COUNTER_PK },
            "sk": { "S": STATS_COUNTER_SK },
        });
        for (name, value) in fields.as_object().expect("an object of attributes") {
            item[name] = value.clone();
        }
        wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({ "Item": item }))
    }

    /// The answer to a `GetItem` of a counter item in epoch `epoch-1` whose
    /// recount is in `state`.
    fn recount_counter(state: &str) -> wiremock::ResponseTemplate {
        counter_answer(serde_json::json!({
            "epoch": { "S": "epoch-1" },
            "recount": { "S": state },
            "active": { "N": "3" },
        }))
    }

    /// The answer to a `Scan` that read the last page of the table, with no
    /// users on it.
    fn last_empty_page() -> wiremock::ResponseTemplate {
        wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "Items": [],
            "Count": 0,
            "ScannedCount": 0,
        }))
    }

    /// A recount moves its position with a plain `UpdateItem` of the counter
    /// item, which DynamoDB refuses while a sign-up's transaction is writing
    /// that item. The SDK does not send it again, so the step does, instead
    /// of failing on a table that is busy.
    #[tokio::test]
    async fn a_recount_whose_counter_write_collides_with_a_sign_up_sends_it_again() {
        use wiremock::{MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        calls("GetItem")
            .respond_with(recount_counter(RECOUNT_RUNNING))
            .mount(&server)
            .await;
        calls("Scan")
            .respond_with(last_empty_page())
            .expect(1)
            .mount(&server)
            .await;
        calls("UpdateItem")
            .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
                "__type": "com.amazonaws.dynamodb.v20120810#TransactionConflictException",
                "message": "Transaction is ongoing for the item",
            })))
            .up_to_n_times(2)
            .expect(2)
            .mount(&server)
            .await;
        calls("UpdateItem")
            .and(wiremock::matchers::body_string_contains(RECOUNT_COMPLETE))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .expect(1)
            .mount(&server)
            .await;

        let step = repo_at(&server)
            .recount_users(UserRecountMode::Continue)
            .await;
        assert!(
            matches!(&step, Ok(step) if step.state == UserRecountState::Complete),
            "{step:?}"
        );
    }

    /// A step without `start` when no recount is running reads the counter
    /// item and nothing else: it sends no write, and no scan, whatever the
    /// counter holds and however long ago a recount completed. It reports
    /// the state of the counts, in the words of `GET /internal/stats`.
    #[tokio::test]
    async fn a_step_that_may_not_start_writes_nothing_when_no_recount_runs() {
        use wiremock::MockServer;

        let long_ago = (Timestamp::now() - SignedDuration::from_hours(24)).to_rfc3339();
        let just_now = Timestamp::now().to_rfc3339();
        for (counter, expected) in [
            // No counter item: a table that has seen no user write.
            (None, UserRecountState::Idle),
            // A counter from before counting epochs, never recounted.
            (
                Some(serde_json::json!({ "active": { "N": "4" } })),
                UserRecountState::Idle,
            ),
            // The same, after a status change of a user never counted.
            (
                Some(serde_json::json!({ "active": { "N": "-2" }, "suspended": { "N": "3" } })),
                UserRecountState::Needed,
            ),
            // A recount completed, long ago or just now.
            (
                Some(serde_json::json!({
                    "epoch": { "S": "epoch-1" },
                    "recount": { "S": RECOUNT_COMPLETE },
                    "recount_completed_at": { "S": long_ago },
                    "active": { "N": "4" },
                })),
                UserRecountState::Complete,
            ),
            (
                Some(serde_json::json!({
                    "epoch": { "S": "epoch-1" },
                    "recount": { "S": RECOUNT_COMPLETE },
                    "recount_completed_at": { "S": just_now },
                })),
                UserRecountState::Complete,
            ),
            // A completed recount whose counts went wrong since.
            (
                Some(serde_json::json!({
                    "epoch": { "S": "epoch-1" },
                    "recount": { "S": RECOUNT_COMPLETE },
                    "deleted": { "N": "-1" },
                })),
                UserRecountState::Needed,
            ),
        ] {
            let server = MockServer::start().await;
            let answer = match &counter {
                Some(fields) => counter_answer(fields.clone()),
                None => wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({})),
            };
            calls("GetItem")
                .respond_with(answer)
                .expect(1)
                .mount(&server)
                .await;
            for operation in [
                "UpdateItem",
                "PutItem",
                "DeleteItem",
                "TransactWriteItems",
                "BatchWriteItem",
                "Scan",
                "Query",
            ] {
                calls(operation)
                    .respond_with(
                        wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({})),
                    )
                    .expect(0)
                    .named(format!("{operation} by a step that may not start"))
                    .mount(&server)
                    .await;
            }

            let step = repo_at(&server)
                .recount_users(UserRecountMode::Continue)
                .await
                .expect("a step");
            assert_eq!(
                step,
                UserRecount {
                    state: expected,
                    examined: 0,
                    counted: 0,
                },
                "counter {counter:?}"
            );
            server.verify().await;
        }
    }

    /// A running recount is carried on with whether or not the step may
    /// start one: `start` never sets the counts of a running recount to zero.
    #[tokio::test]
    async fn a_step_that_may_start_carries_on_with_a_running_recount() {
        use wiremock::{MockServer, ResponseTemplate};

        for mode in [UserRecountMode::Start, UserRecountMode::Continue] {
            let server = MockServer::start().await;
            calls("GetItem")
                .respond_with(recount_counter(RECOUNT_RUNNING))
                .expect(1)
                .mount(&server)
                .await;
            calls("UpdateItem")
                .and(wiremock::matchers::body_string_contains(":zero"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
                .expect(0)
                .named("the start of a new epoch")
                .mount(&server)
                .await;
            calls("Scan")
                .respond_with(last_empty_page())
                .expect(1)
                .mount(&server)
                .await;
            calls("UpdateItem")
                .and(wiremock::matchers::body_string_contains("epoch-1"))
                .and(wiremock::matchers::body_string_contains(RECOUNT_COMPLETE))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
                .expect(1)
                .named("the completion of the running recount")
                .mount(&server)
                .await;

            let step = repo_at(&server).recount_users(mode).await.expect("a step");
            assert_eq!(step.state, UserRecountState::Complete, "{mode:?}");
            server.verify().await;
        }
    }

    /// Two steps with `start` read the counter at once, before either started
    /// a recount. The other one's start wins and its recount completes
    /// before this step's start reaches the table. This step's start is
    /// refused, it reads the counter again, finds the other recount
    /// complete, and answers `complete` without starting a second one.
    #[tokio::test]
    async fn a_start_that_loses_to_another_start_starts_no_second_recount() {
        use wiremock::{MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        calls("GetItem")
            .respond_with(counter_answer(
                serde_json::json!({ "active": { "N": "3" } }),
            ))
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;
        calls("GetItem")
            .respond_with(counter_answer(serde_json::json!({
                "epoch": { "S": "epoch-2" },
                "recount": { "S": RECOUNT_COMPLETE },
                "active": { "N": "3" },
            })))
            .expect(1)
            .mount(&server)
            .await;
        calls("UpdateItem")
            .and(wiremock::matchers::body_string_contains(":zero"))
            .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
                "__type": "com.amazonaws.dynamodb.v20120810#ConditionalCheckFailedException",
                "message": "The conditional request failed",
            })))
            .expect(1)
            .named("the one start this step sends")
            .mount(&server)
            .await;
        calls("Scan")
            .respond_with(last_empty_page())
            .expect(0)
            .mount(&server)
            .await;

        let step = repo_at(&server)
            .recount_users(UserRecountMode::Start)
            .await
            .expect("a step");
        assert_eq!(
            step,
            UserRecount {
                state: UserRecountState::Complete,
                examined: 0,
                counted: 0,
            }
        );
    }

    /// The start of a recount is a plain `UpdateItem` of the counter item,
    /// which DynamoDB refuses while a sign-up's transaction is writing that
    /// item. The step sends it again; if it is refused every time, the step
    /// fails as a conflict (a `409`, which the caller repeats), having
    /// started nothing.
    #[tokio::test]
    async fn a_start_that_collides_with_a_sign_up_is_sent_again() {
        use wiremock::{MockServer, ResponseTemplate};

        let transaction_conflict = || {
            ResponseTemplate::new(400).set_body_json(serde_json::json!({
                "__type": "com.amazonaws.dynamodb.v20120810#TransactionConflictException",
                "message": "Transaction is ongoing for the item",
            }))
        };
        let never_recounted = || counter_answer(serde_json::json!({ "active": { "N": "3" } }));

        // Refused twice, then written: the step goes on with its recount.
        let server = MockServer::start().await;
        calls("GetItem")
            .respond_with(never_recounted())
            .expect(1)
            .mount(&server)
            .await;
        calls("UpdateItem")
            .and(wiremock::matchers::body_string_contains(":zero"))
            .respond_with(transaction_conflict())
            .up_to_n_times(2)
            .expect(2)
            .mount(&server)
            .await;
        calls("UpdateItem")
            .and(wiremock::matchers::body_string_contains(":zero"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .expect(1)
            .named("the start, sent a third time")
            .mount(&server)
            .await;
        calls("Scan")
            .respond_with(last_empty_page())
            .expect(1)
            .mount(&server)
            .await;
        calls("UpdateItem")
            .and(wiremock::matchers::body_string_contains(RECOUNT_COMPLETE))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .expect(1)
            .mount(&server)
            .await;
        let step = repo_at(&server)
            .recount_users(UserRecountMode::Start)
            .await
            .expect("a start that was sent again");
        assert_eq!(step.state, UserRecountState::Complete);
        server.verify().await;

        // Refused every time: a conflict, after a bounded number of tries.
        let server = MockServer::start().await;
        calls("GetItem")
            .respond_with(never_recounted())
            .expect(1)
            .mount(&server)
            .await;
        calls("UpdateItem")
            .respond_with(transaction_conflict())
            .expect(u64::from(RECOUNT_MAX_ATTEMPTS))
            .mount(&server)
            .await;
        calls("Scan")
            .respond_with(last_empty_page())
            .expect(0)
            .mount(&server)
            .await;
        let step = repo_at(&server).recount_users(UserRecountMode::Start).await;
        assert!(matches!(step, Err(Error::Conflict { .. })), "{step:?}");
        server.verify().await;
    }

    /// A counter that keeps changing under a start without another step
    /// starting a recount (here it is refused while it names no epoch at
    /// all) is tried a bounded number of times, then reported as a conflict.
    #[tokio::test]
    async fn a_start_that_is_refused_without_another_start_gives_up() {
        use wiremock::{MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        calls("GetItem")
            .respond_with(counter_answer(
                serde_json::json!({ "active": { "N": "3" } }),
            ))
            .expect(1 + u64::from(RECOUNT_START_ATTEMPTS))
            .mount(&server)
            .await;
        calls("UpdateItem")
            .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
                "__type": "com.amazonaws.dynamodb.v20120810#ConditionalCheckFailedException",
                "message": "The conditional request failed",
            })))
            .expect(u64::from(RECOUNT_START_ATTEMPTS))
            .mount(&server)
            .await;
        calls("Scan")
            .respond_with(last_empty_page())
            .expect(0)
            .mount(&server)
            .await;

        let step = repo_at(&server).recount_users(UserRecountMode::Start).await;
        assert!(matches!(step, Err(Error::Conflict { .. })), "{step:?}");
        server.verify().await;
    }

    /// For one counter item, a step that may not start and the stats
    /// (`users.recount` on `GET /internal/stats`) say the same: `needed`
    /// together, and `complete` or `idle` only when the stats report nothing
    /// wrong. That includes a counter marked `running` without an epoch,
    /// which has no recount to carry on with.
    #[tokio::test]
    async fn a_step_that_may_not_start_agrees_with_the_stats() {
        use wiremock::MockServer;

        let running = serde_json::json!({ "S": RECOUNT_RUNNING });
        let complete = serde_json::json!({ "S": RECOUNT_COMPLETE });
        for (counter, expected) in [
            (None, UserRecountState::Idle),
            (
                Some(serde_json::json!({ "active": { "N": "4" } })),
                UserRecountState::Idle,
            ),
            (
                Some(serde_json::json!({ "active": { "N": "-2" } })),
                UserRecountState::Needed,
            ),
            (
                Some(serde_json::json!({ "active": { "S": "four" } })),
                UserRecountState::Needed,
            ),
            (
                Some(serde_json::json!({
                    "epoch": { "S": "epoch-1" }, "recount": complete, "active": { "N": "4" },
                })),
                UserRecountState::Complete,
            ),
            (
                Some(serde_json::json!({
                    "epoch": { "S": "epoch-1" }, "recount": complete, "deleted": { "N": "-1" },
                })),
                UserRecountState::Needed,
            ),
            // Marked running by hand, in no epoch.
            (
                Some(serde_json::json!({ "recount": running, "active": { "N": "4" } })),
                UserRecountState::Idle,
            ),
            (
                Some(serde_json::json!({ "recount": running, "active": { "N": "-4" } })),
                UserRecountState::Needed,
            ),
            // A recount state that is not text, or not one the service writes.
            (
                Some(serde_json::json!({ "epoch": { "S": "epoch-1" }, "recount": { "N": "1" } })),
                UserRecountState::Idle,
            ),
            (
                Some(
                    serde_json::json!({ "epoch": { "S": "epoch-1" }, "recount": { "S": "paused" } }),
                ),
                UserRecountState::Idle,
            ),
        ] {
            let server = MockServer::start().await;
            let answer = match &counter {
                Some(fields) => counter_answer(fields.clone()),
                None => wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({})),
            };
            calls("GetItem")
                .respond_with(answer)
                .expect(2)
                .mount(&server)
                .await;
            let repo = repo_at(&server);
            let step = repo
                .recount_users(UserRecountMode::Continue)
                .await
                .expect("a step");
            assert_eq!(step.state, expected, "counter {counter:?}");
            let stats = repo.count_users().await.expect("count_users").recount;
            let agreed = match expected {
                UserRecountState::Needed => Some(UserCountsRecount::Needed),
                _ => None,
            };
            assert_eq!(stats, agreed, "counter {counter:?}");
            // Nothing but the two reads of the counter item.
            let requests = server.received_requests().await.expect("requests");
            assert_eq!(requests.len(), 2, "counter {counter:?}");
            server.verify().await;
        }

        // And a recount that is running, in an epoch, is `running` in both.
        let server = MockServer::start().await;
        calls("GetItem")
            .respond_with(recount_counter(RECOUNT_RUNNING))
            .mount(&server)
            .await;
        let stats = repo_at(&server).count_users().await.expect("count_users");
        assert_eq!(stats.recount, Some(UserCountsRecount::Running));
        assert!(running_recount(Some(&HashMap::from([
            (
                COUNTER_EPOCH_ATTR.to_string(),
                AttributeValue::S("epoch-1".to_string())
            ),
            (
                RECOUNT_STATE_ATTR.to_string(),
                AttributeValue::S(RECOUNT_RUNNING.to_string())
            ),
        ])))
        .is_some());
    }

    /// A status change that collides with another write to the user or the
    /// counters waits before it tries again, instead of colliding again at once.
    #[tokio::test]
    async fn a_status_change_that_collides_waits_before_it_tries_again() {
        use wiremock::{MockServer, ResponseTemplate};

        let user = User {
            id: "usr_wait".to_string(),
            external_id: "ext-wait".to_string(),
            provider: "google".to_string(),
            email: None,
            display_name: None,
            metadata: HashMap::new(),
            claims: HashMap::new(),
            status: UserStatus::Active,
            version: 1,
            created_at: Timestamp::now(),
            updated_at: Timestamp::now(),
        };
        let server = MockServer::start().await;
        calls("GetItem")
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "Item": item_json(&user_to_item(&user)) })),
            )
            .mount(&server)
            .await;
        calls("TransactWriteItems")
            .respond_with(collided(2, 1))
            .up_to_n_times(2)
            .expect(2)
            .mount(&server)
            .await;
        calls("TransactWriteItems")
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .expect(1)
            .mount(&server)
            .await;

        let patch = UserPatch {
            email: None,
            display_name: None,
            metadata: None,
            claims: None,
            status: Some(UserStatus::Suspended),
        };
        let started = std::time::Instant::now();
        let updated = repo_at(&server)
            .update_user(&user.id, &patch)
            .await
            .expect("the third attempt is written");
        assert_eq!(updated.status, UserStatus::Suspended);
        // The waits before attempts 2 and 3.
        let waited = Duration::from_millis(BATCH_WRITE_BACKOFF_BASE_MS * 3);
        assert!(
            started.elapsed() >= waited,
            "tried again after {:?}, sooner than {waited:?}",
            started.elapsed()
        );
    }

    /// Narrowing the scopes of a session that a refresh is writing at that
    /// moment is tried again, as narrowing a code is.
    #[tokio::test]
    async fn narrowing_scopes_that_collides_is_retried() {
        use wiremock::{MockServer, ResponseTemplate};

        let collision = serde_json::json!({
            "__type": "com.amazonaws.dynamodb.v20120810#TransactionConflictException",
            "message": "Transaction is ongoing for the item",
        });
        let session = session_that_prunes("dynamo:narrow-collision", false);
        let server = MockServer::start().await;
        calls("UpdateItem")
            .respond_with(ResponseTemplate::new(400).set_body_json(collision))
            .up_to_n_times(2)
            .expect(2)
            .mount(&server)
            .await;
        calls("UpdateItem")
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
            .expect(1)
            .mount(&server)
            .await;

        let narrowed = repo_at(&server)
            .update_session_scopes(
                &session.refresh_token_hash,
                &session.family_id,
                &["read".to_string(), "write".to_string()],
                &["read".to_string()],
            )
            .await;
        assert!(narrowed.expect("narrowed once the refresh has committed"));
    }

    /// A roster read can catch a refresh or sign-out of the session while it
    /// commits: the roster no longer names the session, which is still there.
    /// The rotation reads again instead of reporting corruption, and does so
    /// only if the two still disagree.
    #[tokio::test]
    async fn a_rotation_reads_a_roster_again_that_omits_its_session_once() {
        use wiremock::matchers::body_string_contains;
        use wiremock::{MockServer, ResponseTemplate};

        let chain = session_contract::family_chain("dynamo:half-visible", 0, "usr_half");
        let mut replacement = chain.gen1.clone();
        replacement.refresh_token_hash =
            session_that_prunes("dynamo:half-visible", false).refresh_token_hash;
        let roster = |sessions: &[&Session]| {
            let mut item = HashMap::from([
                (
                    "pk".to_string(),
                    AttributeValue::S("USER#usr_half".to_string()),
                ),
                ("sk".to_string(), AttributeValue::S("USER".to_string())),
                (
                    "families".to_string(),
                    AttributeValue::M(HashMap::from([(
                        chain.family_id.clone(),
                        FamilyRoster::new(
                            chain.gen0.refresh_token_hash.expose().clone(),
                            vec![chain.gen0.refresh_token_hash.expose().clone()],
                            SessionKind::FirstParty,
                        )
                        .to_attribute(),
                    )])),
                ),
            ]);
            if !sessions.is_empty() {
                item.insert(
                    "sessions".to_string(),
                    AttributeValue::Ss(
                        sessions
                            .iter()
                            .map(|session| session.refresh_token_hash.expose().clone())
                            .collect(),
                    ),
                );
            }
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "Item": item_json(&item) }))
        };

        for (omissions, succeeds) in [(1, true), (2, false)] {
            let server = MockServer::start().await;
            calls("GetItem")
                .and(body_string_contains("SESSION#"))
                .respond_with(ResponseTemplate::new(200).set_body_json(found(&chain.gen0)))
                .mount(&server)
                .await;
            calls("GetItem")
                .and(body_string_contains("USER#usr_half"))
                .respond_with(roster(&[]))
                .up_to_n_times(omissions)
                .expect(omissions)
                .mount(&server)
                .await;
            calls("GetItem")
                .and(body_string_contains("USER#usr_half"))
                .respond_with(roster(&[&chain.gen0]))
                .mount(&server)
                .await;
            calls("TransactWriteItems")
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({})))
                .expect(u64::from(succeeds))
                .mount(&server)
                .await;

            let rotated = repo_at(&server)
                .rotate_refresh_token(chain.gen0.refresh_token_hash.expose(), &replacement)
                .await;
            if succeeds {
                assert!(rotated.expect("rotated after one more read"));
            } else {
                let error = rotated.expect_err("a roster that keeps omitting it is corrupt");
                assert!(
                    error.to_string().contains("roster does not name"),
                    "{error}"
                );
            }
        }
    }

    /// A pruning that takes a while runs before the rotation is written. The
    /// retirement record is dated when it is written, so the grace period of
    /// the replaced token is not shortened by the pruning.
    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn a_slow_pruning_does_not_date_the_replacement_early() {
        const TABLE: &str = "oidc-exchange-test-dynamo-slow-pruning";
        const PRUNING: Duration = Duration::from_millis(1_500);
        let client = create_test_client().await;
        create_test_table(&client, TABLE).await;
        let user = "usr_slow_pruning";
        seed_fixture_users(&client, TABLE, &[user]).await;
        let chain = session_contract::family_chain("dynamo:slow-pruning", 0, user);
        let mut replacement = chain.gen1.clone();
        replacement.refresh_token_hash =
            session_that_prunes("dynamo:slow-pruning", true).refresh_token_hash;

        // The rotation reads the session with `GetItem`; everything the
        // pruning reads comes after that.
        let repo = repo_with_hook(TABLE, |operation, earlier| {
            if (operation, earlier) == ("GetItem", 1) {
                std::thread::sleep(PRUNING);
            }
        })
        .await;
        let plain =
            DynamoRepository::new(client.clone(), TABLE.to_string(), TEST_REUSE_RETENTION_SECS);
        plain.store_refresh_token(&chain.gen0).await.expect("store");

        let started = Timestamp::now();
        assert!(repo
            .rotate_refresh_token(chain.gen0.refresh_token_hash.expose(), &replacement)
            .await
            .expect("rotate"));
        let retired_at = match plain
            .resolve_refresh_token(chain.gen0.refresh_token_hash.expose())
            .await
            .expect("resolve")
        {
            RefreshResolution::Superseded { retired_at, .. } => retired_at,
            other => panic!("expected the replaced token, got {other:?}"),
        };
        let earliest = started + SignedDuration::try_from(PRUNING).expect("duration");
        assert!(
            retired_at >= earliest,
            "dated {retired_at}, before the pruning ended at {earliest}"
        );

        let _ = client.delete_table().table_name(TABLE).send().await;
    }

    /// `put_single_use`, `take_single_use` and `single_use_exists` agree about
    /// a record that expires within the current second: it holds its key until
    /// it expires, and not after.
    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn single_use_answers_agree_within_a_second_of_expiry() {
        let repo = create_single_use_test_repo("answers-agree-within-a-second").await;
        const LEFT: Duration = Duration::from_millis(400);
        // Start early in a second, so that the record expires within it.
        while Timestamp::now().subsec_nanosecond() > 300_000_000 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let expires_at = Timestamp::now() + SignedDuration::try_from(LEFT).expect("duration");
        let (a, b) = (
            "single_use:within-a-second:a",
            "single_use:within-a-second:b",
        );
        for key in [a, b] {
            assert!(repo.put_single_use(key, expires_at).await.expect("put"));
        }
        let exists = repo.single_use_exists(a).await.expect("exists");
        let claimed = repo.put_single_use(a, expires_at).await.expect("put again");
        let taken = repo.take_single_use(b).await.expect("take");
        assert!(Timestamp::now() < expires_at, "the checks took too long");
        assert!(exists, "a record holds its key until it expires");
        assert!(!claimed, "a live record cannot be claimed again");
        assert!(taken, "a live record can be taken");

        tokio::time::sleep(LEFT).await;
        assert!(!repo.single_use_exists(a).await.expect("exists"));
        assert!(repo
            .put_single_use(a, Timestamp::now() + SignedDuration::from_mins(1))
            .await
            .expect("claim after expiry"));
    }

    /// During an upgrade, and after a rollback, instances of 0.7.0 and of this
    /// version share the table. 0.7.0 reads `expires_at` as a whole number of
    /// seconds, and fails on anything else after it has deleted the record, so
    /// that is what this version still writes there. Each version honours a
    /// record of the other: a live one holds its key, an expired one does not.
    #[tokio::test]
    #[ignore] // Requires an AWS emulator: docker run -p 4566:4566 floci/floci
    async fn single_use_records_are_shared_with_an_earlier_version() {
        const TABLE: &str = "oidc-exchange-single-use-test-shared-with-an-earlier-version";
        let client = create_test_client().await;
        create_test_table(&client, TABLE).await;
        let repo = DynamoRepository::new(client.clone(), TABLE.to_string(), 3600);

        // What 0.7.0's `put_single_use` sends.
        let earlier_put = |key: &'static str, expires_at: Timestamp| {
            let item = HashMap::from([
                ("pk".to_string(), AttributeValue::S(single_use_pk(key))),
                (
                    "sk".to_string(),
                    AttributeValue::S(schema::SINGLE_USE_SK.to_string()),
                ),
                (
                    "expires_at".to_string(),
                    AttributeValue::N(expires_at.as_second().to_string()),
                ),
                (
                    "ttl".to_string(),
                    AttributeValue::N(expires_at.as_second().to_string()),
                ),
            ]);
            let put = client
                .put_item()
                .table_name(TABLE)
                .set_item(Some(item))
                .condition_expression("attribute_not_exists(pk) OR expires_at < :now")
                .expression_attribute_values(
                    ":now",
                    AttributeValue::N(Timestamp::now().as_second().to_string()),
                );
            async move { put.send().await.is_ok() }
        };
        // What 0.7.0's `take_single_use` and `single_use_exists` make of the
        // item they get: `Err` is its store error.
        let earlier_expiry = |item: &HashMap<String, AttributeValue>| {
            item["expires_at"]
                .as_n()
                .expect("a number")
                .parse::<i64>()
                .map(|seconds| Timestamp::from_second(seconds).expect("in range"))
        };
        let stored = |key: &'static str| {
            let get = client
                .get_item()
                .table_name(TABLE)
                .key("pk", AttributeValue::S(single_use_pk(key)))
                .key("sk", AttributeValue::S(schema::SINGLE_USE_SK.to_string()))
                .consistent_read(true);
            async move { get.send().await.expect("get").item.expect("stored") }
        };
        let later = Timestamp::now() + SignedDuration::from_mins(5);
        let earlier = Timestamp::now() - SignedDuration::from_secs(5);

        // A record of this version, read and claimed by 0.7.0.
        let (live, expired) = (
            "single_use:shared:new-live",
            "single_use:shared:new-expired",
        );
        assert!(repo.put_single_use(live, later).await.expect("put"));
        assert!(repo.put_single_use(expired, earlier).await.expect("put"));
        let read = earlier_expiry(&stored(live).await).expect("0.7.0 can read the record");
        assert!(read > Timestamp::now(), "0.7.0 finds the record live");
        assert!(
            !earlier_put(live, later).await,
            "0.7.0 does not claim a live key"
        );
        assert!(
            earlier_put(expired, later).await,
            "0.7.0 claims an expired key"
        );
        // 0.7.0 replaced the whole item, so nothing of the expired record is
        // left to make this version think that the key is free.
        assert!(repo.single_use_exists(expired).await.expect("exists"));
        assert!(!repo.put_single_use(expired, later).await.expect("put"));
        assert!(repo.take_single_use(expired).await.expect("take"));

        // A record of 0.7.0, read and claimed by this version.
        let (live, expired) = (
            "single_use:shared:old-live",
            "single_use:shared:old-expired",
        );
        assert!(earlier_put(live, later).await);
        assert!(earlier_put(expired, earlier).await);
        assert!(repo.single_use_exists(live).await.expect("exists"));
        assert!(!repo.put_single_use(live, later).await.expect("put"));
        assert!(repo.take_single_use(live).await.expect("take"));
        assert!(!repo.single_use_exists(expired).await.expect("exists"));
        assert!(repo.put_single_use(expired, later).await.expect("put"));
        assert!(repo.single_use_exists(expired).await.expect("exists"));

        let _ = client.delete_table().table_name(TABLE).send().await;
    }
}
