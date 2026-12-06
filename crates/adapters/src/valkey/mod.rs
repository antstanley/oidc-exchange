use async_trait::async_trait;
use fred::prelude::*;
use fred::types::ExpireOptions;
use oidc_exchange_core::domain::{
    is_valid_family_id, AuthCodeConsumeResult, AuthTransaction, AuthTransactionState,
    AuthTxDecisionResult, AuthorizationCode, RefreshResolution, RetiredRefreshToken, Session,
    SessionKind,
};
use oidc_exchange_core::error::{Error, Result};
use oidc_exchange_core::ports::repository::AUTH_CODE_LOOKBACK_MAX;
use oidc_exchange_core::ports::SessionRepository;
use oidc_exchange_core::secret::Secret;
use oidc_exchange_core::time::{parse_rfc3339, saturating_add, Rfc3339, SignedDuration, Timestamp};
use tracing::instrument;

/// The minimum TTL, in seconds, a session may be stored with. `store_refresh_token` computes
/// `ttl_seconds` from `expires_at - now`; a value below this floor means `expires_at` is not
/// strictly in the future, so the write is rejected before any key is created (no immortal or
/// already-expired Valkey key is ever written).
const SESSION_TTL_SECONDS_MIN: i64 = 1;

/// The `COUNT` hint, in keys per page, passed to every `SCAN` issued by `cleanup_expired_sessions`.
/// This only advises the server on page size; it does not bound the total number of keys
/// visited (the client keeps paging until the cursor returns to 0).
const SCAN_BATCH_COUNT: u32 = 256;

/// The whole of `revoke_family` as one script, so it is atomic with respect
/// to [`ROTATION_SCRIPT`]: a rotation either committed before it (then the
/// replacement is already a member of the family set and is removed) or runs
/// after it (then the live row it would swap is gone and its CAS fails). No
/// interleaving can leave a generation of the family alive.
///
/// KEYS[1] `{prefix}family:{family_id}`. ARGV[1] `{prefix}session:` ·
/// ARGV[2] `{prefix}retired:` · ARGV[3] `{prefix}user_sessions:` · ARGV[4] the
/// owner the caller names.
///
/// If a member's session or record names another owner, the family is left
/// whole and the script returns `{0, 0}`. Otherwise each member is classified
/// by which of its two keys still exists: a live session (deleted and
/// unhooked from its owner's user set) or a retirement record (deleted); a
/// member with neither is stale. The family set is then
/// dropped. Returns `{records removed, live sessions deleted}`; the caller
/// applies the clamped counter decrement for the latter.
const REVOKE_FAMILY_SCRIPT: &str = r#"
local members = redis.call('SMEMBERS', KEYS[1])
for _, hash in ipairs(members) do
  local owner = redis.call('HGET', ARGV[1] .. hash, 'user_id')
  if not owner then
    owner = redis.call('HGET', ARGV[2] .. hash, 'user_id')
  end
  if owner and owner ~= ARGV[4] then
    return {0, 0}
  end
end
local removed = 0
local live = 0
for _, hash in ipairs(members) do
  local session_key = ARGV[1] .. hash
  local user_id = redis.call('HGET', session_key, 'user_id')
  if redis.call('DEL', session_key) == 1 then
    removed = removed + 1
    live = live + 1
    if user_id then
      redis.call('SREM', ARGV[3] .. user_id, hash)
    end
  elseif redis.call('DEL', ARGV[2] .. hash) == 1 then
    removed = removed + 1
  end
end
redis.call('DEL', KEYS[1])
return {removed, live}
"#;

/// The live half of `revoke_all_user_sessions` (ARGV[3] empty) and
/// `revoke_user_sessions_by_kind` (ARGV[3] the kind's stored spelling) as one
/// script, atomic with respect to [`ROTATION_SCRIPT`] for the same reason as
/// [`REVOKE_FAMILY_SCRIPT`]: once it returns, no live session it was asked to
/// remove exists for a rotation to swap.
///
/// KEYS[1] `{prefix}user_sessions:{user_id}`. ARGV[1] `{prefix}session:` ·
/// ARGV[2] `{prefix}family:` · ARGV[3] the kind filter.
///
/// A member whose session key is gone is stale index state, never a session
/// of either kind. An absent or empty `session_kind` reads as `first_party`;
/// with a filter, any other unrecognised value is an error raised before
/// anything is deleted. Every removed session is unhooked from the user set
/// and its family set (an emptied set key disappears on its own); without a
/// filter the whole user set is dropped. Returns the number of live session
/// keys deleted; the caller applies the clamped counter decrement.
const REVOKE_USER_SESSIONS_SCRIPT: &str = r#"
local filter = ARGV[3]
local doomed = {}
for _, hash in ipairs(redis.call('SMEMBERS', KEYS[1])) do
  local session_key = ARGV[1] .. hash
  if redis.call('EXISTS', session_key) == 1 then
    local kind = redis.call('HGET', session_key, 'session_kind')
    if (not kind) or kind == '' then
      kind = 'first_party'
    end
    if filter ~= '' and kind ~= 'first_party' and kind ~= 'oauth_client' then
      return redis.error_reply('unrecognized session_kind field')
    end
    if filter == '' or kind == filter then
      doomed[#doomed + 1] = hash
    end
  end
end
for _, hash in ipairs(doomed) do
  local session_key = ARGV[1] .. hash
  local family_id = redis.call('HGET', session_key, 'family_id')
  redis.call('DEL', session_key)
  redis.call('SREM', KEYS[1], hash)
  if family_id and family_id ~= '' then
    redis.call('SREM', ARGV[2] .. family_id, hash)
  end
end
if filter == '' then
  redis.call('DEL', KEYS[1])
end
return #doomed
"#;

/// Read every session a user's set names, as one script and so as of one
/// moment. A refresh replaces a session's key and its member of the set
/// ([`ROTATION_SCRIPT`]), so reading the set first and the sessions afterwards
/// would miss a session that was refreshed in between.
///
/// KEYS[1] `{prefix}user_sessions:{user_id}`. ARGV[1] `{prefix}session:`.
/// Returns the fields of each session that exists. The set outlives the
/// sessions it names, so a missing one has expired.
const LIST_USER_SESSIONS_SCRIPT: &str = r#"
local sessions = {}
for _, hash in ipairs(redis.call('SMEMBERS', KEYS[1])) do
  local fields = redis.call('HGETALL', ARGV[1] .. hash)
  if #fields > 0 then
    sessions[#sessions + 1] = fields
  end
end
return sessions
"#;

/// The conditional rotation swap, run as one `EVAL`'d script (a pipeline
/// batches without atomicity or a condition; this operation's writes are
/// conditional, so it gets a script).
///
/// KEYS[1] live session hash · KEYS[2] retirement record for the presented
/// hash · KEYS[3] replacement session hash · KEYS[4] family set · KEYS[5]
/// user set. ARGV[1] replacement hash · ARGV[2] presented (live) hash ·
/// ARGV[3] owner user id · ARGV[4] replacement TTL seconds · ARGV[5]
/// retirement-record TTL seconds · ARGV[6] retired_at timestamp · ARGV[7]
/// retirement deadline timestamp · ARGV[8] family-set TTL seconds · ARGV[9]
/// the replacement's canonical `scopes` JSON · ARGV[10..] the replacement's
/// field name/value pairs.
///
/// Returns `0` when the CAS condition fails (the live generation moved, or
/// its stored `scopes` — absent/empty read as `"[]"` — no longer equal the
/// replacement's because a concurrent `update_session_scopes` narrowed them;
/// nothing has been written), `-1` when the proposed replacement already
/// exists (a caller bug, surfaced to the caller as a store error), and `1`
/// after installing every effect of the swap: delete the live row, write the
/// retirement record naming its successor, install the replacement, and move
/// both set memberships. The `active_sessions` counter is deliberately
/// untouched: the swap removes one live generation and installs exactly one,
/// so its net effect on the counter is zero by construction, and a counter
/// comparison inside this script could only reintroduce the panic the clamp
/// elsewhere in this module exists to remove. A live row whose `family_id`
/// field is absent or empty is a pre-rotation legacy row: the swap installs
/// the replacement under whatever family the caller minted and writes *no*
/// retirement record — there is no prior generation to detect reuse against.
/// The retirement record carries the live row's `session_kind` (absent/empty
/// normalised to `first_party`) so kind-filtered bulk revocation can find it.
///
/// Every expiry is bumped with greatest-of semantics (`bump_ttl`), mirroring
/// the store path: no concurrent shorter-lived write may shorten a set's
/// life, and a brand-new set gets its first TTL here.
const ROTATION_SCRIPT: &str = r#"
local function bump_ttl(key, secs)
  local current = redis.call('TTL', key)
  if current < 0 or secs > current then
    redis.call('EXPIRE', key, secs)
  end
end

if redis.call('EXISTS', KEYS[1]) == 0 then
  return 0
end
local user_id = redis.call('HGET', KEYS[1], 'user_id')
if user_id ~= ARGV[3] then
  return redis.error_reply('rotate_refresh_token: live row belongs to a different user')
end
local live_scopes = redis.call('HGET', KEYS[1], 'scopes')
if (not live_scopes) or live_scopes == '' then
  live_scopes = '[]'
end
if live_scopes ~= ARGV[9] then
  return 0
end
if redis.call('EXISTS', KEYS[3]) == 1 then
  return -1
end

local live_family = redis.call('HGET', KEYS[1], 'family_id')
local is_legacy = (not live_family) or live_family == ''
local live_kind = redis.call('HGET', KEYS[1], 'session_kind')
if (not live_kind) or live_kind == '' then
  live_kind = 'first_party'
end

redis.call('DEL', KEYS[1])
redis.call('SREM', KEYS[5], ARGV[2])

for i = 10, #ARGV, 2 do
  redis.call('HSET', KEYS[3], ARGV[i], ARGV[i + 1])
end
redis.call('EXPIRE', KEYS[3], tonumber(ARGV[4]))
redis.call('SADD', KEYS[5], ARGV[1])
bump_ttl(KEYS[5], tonumber(ARGV[4]))

if not is_legacy then
  redis.call('HSET', KEYS[2],
    'user_id', user_id,
    'family_id', live_family,
    'successor_hash', ARGV[1],
    'retired_at', ARGV[6],
    'expires_at', ARGV[7],
    'session_kind', live_kind)
  redis.call('EXPIRE', KEYS[2], tonumber(ARGV[5]))
  redis.call('SADD', KEYS[4], ARGV[2])
end
redis.call('SADD', KEYS[4], ARGV[1])
bump_ttl(KEYS[4], tonumber(ARGV[8]))

return 1
"#;

/// The minimum native TTL, in milliseconds, an OAuth 2.1 key is written with:
/// the same `>= 1s` floor as sessions, so no immortal key is ever written.
/// Unlike sessions, a transaction or code whose deadline has already passed is
/// legal storage state (the port says it simply reads as absent), so its TTL
/// is clamped up to this floor rather than refused; every read evaluates the
/// stored deadline against the caller's `now`, so the floor never extends a
/// row's logical life.
const OAUTH_TTL_MILLIS_MIN: i64 = 1_000;

/// Field carrying a stored row's `expires_at` as a `[seconds, nanoseconds]`
/// epoch pair, which the Lua scripts compare exactly (an RFC 3339 string does
/// not order lexicographically across fractional-second widths, and a single
/// nanosecond count exceeds a Lua double's exact range). Written beside the
/// serde fields; `AuthTransaction`/`AuthorizationCode` ignore it on decode.
const EXPIRES_AT_EPOCH_FIELD: &str = "expires_at_epoch";

/// [`EXPIRES_AT_EPOCH_FIELD`]'s counterpart for a code's `retain_until`.
const RETAIN_UNTIL_EPOCH_FIELD: &str = "retain_until_epoch";

/// Lua shared by every OAuth 2.1 script. Rows are JSON strings authored by
/// serde; scripts decode them with `cjson`, compare, and — for transitions —
/// merge a Rust-authored JSON patch (so every value the script writes was
/// formatted by serde, never by Lua) and re-encode.
///
/// - `is_after(pair, now_s, now_ns)`: the stored `[s, ns]` deadline is
///   strictly after `now` (exact at these magnitudes).
/// - `merge(rec, patch_json)`: overwrite `rec`'s fields with the patch's.
/// - `encode(rec)`: `cjson` cannot tell an empty array from an empty object
///   and would write `{}`; the two array fields (`requested_scopes`,
///   `scopes`) are `#[serde(default)]`, so an empty one is dropped and reads
///   back as `[]`.
/// - `decide(raw, awaiting, nonce_hash, now_s, now_ns)`: the approve/deny
///   pre-check — `0` absent/expired/not awaiting consent, `1` nonce
///   mismatch, `2` proceed.
macro_rules! oauth_lua_prelude {
    () => {
        r#"
local function is_after(pair, now_s, now_ns)
  local s = tonumber(pair[1])
  local ns = tonumber(pair[2])
  return s > now_s or (s == now_s and ns > now_ns)
end
local function merge(rec, patch_json)
  for k, v in pairs(cjson.decode(patch_json)) do
    rec[k] = v
  end
end
local function encode(rec)
  for _, k in ipairs({'requested_scopes', 'scopes'}) do
    if type(rec[k]) == 'table' and next(rec[k]) == nil then
      rec[k] = nil
    end
  end
  return cjson.encode(rec)
end
local function decide(raw, awaiting, nonce_hash, now_s, now_ns)
  if not raw then
    return 0
  end
  local rec = cjson.decode(raw)
  if rec.state ~= awaiting or not is_after(rec.expires_at_epoch, now_s, now_ns) then
    return 0
  end
  if type(rec.nonce_hash) ~= 'string' or rec.nonce_hash ~= nonce_hash then
    return 1
  end
  return 2
end
"#
    };
}

/// `claim_auth_transaction_for_callback`'s compare-and-swap.
///
/// KEYS[1] transaction key. ARGV[1] presented `upstream_state_hash` ·
/// ARGV[2]/ARGV[3] `now` as epoch seconds/nanoseconds · ARGV[4] the
/// `pending_upstream` state spelling · ARGV[5] JSON patch (`state:
/// exchanging`). Returns `{1, row}` with the row as it now stands, or `{0,
/// ''}` having written nothing. The key keeps its TTL (`expires_at` is
/// unchanged).
const OAUTH_CLAIM_SCRIPT: &str = concat!(
    oauth_lua_prelude!(),
    r#"
local raw = redis.call('GET', KEYS[1])
if not raw then
  return {0, ''}
end
local rec = cjson.decode(raw)
if rec.state ~= ARGV[4]
  or not is_after(rec.expires_at_epoch, tonumber(ARGV[2]), tonumber(ARGV[3]))
  or rec.upstream_state_hash ~= ARGV[1] then
  return {0, ''}
end
merge(rec, ARGV[5])
local out = encode(rec)
redis.call('SET', KEYS[1], out, 'KEEPTTL')
return {1, out}
"#
);

/// `set_auth_transaction_awaiting_consent`'s compare-and-swap.
///
/// KEYS[1] transaction key. ARGV[1]/ARGV[2] `now` as epoch
/// seconds/nanoseconds · ARGV[3] the `exchanging` state spelling · ARGV[4]
/// JSON patch (state, consent-time fields, new `expires_at` and its epoch
/// pair) · ARGV[5] new TTL in milliseconds (native expiry moves with
/// `expires_at`). Returns `1` after the write, `0` having written nothing.
const OAUTH_AWAITING_CONSENT_SCRIPT: &str = concat!(
    oauth_lua_prelude!(),
    r#"
local raw = redis.call('GET', KEYS[1])
if not raw then
  return 0
end
local rec = cjson.decode(raw)
if rec.state ~= ARGV[3]
  or not is_after(rec.expires_at_epoch, tonumber(ARGV[1]), tonumber(ARGV[2])) then
  return 0
end
merge(rec, ARGV[4])
redis.call('SET', KEYS[1], encode(rec), 'PX', ARGV[5])
return 1
"#
);

/// `approve_auth_transaction`: the pre-check, then delete the transaction,
/// insert the code, and add it to the user's code index as one unit (OA4),
/// never overwriting a code (OA6).
///
/// KEYS[1] transaction key · KEYS[2] code key · KEYS[3] the user's code index
/// ([`ValkeySessionRepository::user_codes_key`]). ARGV[1] presented
/// `nonce_hash` · ARGV[2]/ARGV[3] `now` as epoch seconds/nanoseconds ·
/// ARGV[4] the `awaiting_consent` state spelling · ARGV[5] the code row ·
/// ARGV[6] the code's TTL in milliseconds · ARGV[7] the code's index member
/// ([`code_index_member`]) · ARGV[8] the index key's TTL in seconds · ARGV[9]
/// epoch seconds before which an indexed `expires_at` is out of every
/// listing's reach; those members are dropped, and so is a member that is
/// not a whole number followed by `:`, which `list_authorization_codes` would
/// refuse to read. Returns `{0, ''}` (absent,
/// expired, or wrong state), `{1, ''}` (nonce mismatch), `{3, ''}` (a code
/// already exists under the hash) — all having written nothing — or `{2,
/// row}` with the transaction as it stood before deletion.
const OAUTH_APPROVE_SCRIPT: &str = concat!(
    oauth_lua_prelude!(),
    r#"
local raw = redis.call('GET', KEYS[1])
local verdict = decide(raw, ARGV[4], ARGV[1], tonumber(ARGV[2]), tonumber(ARGV[3]))
if verdict ~= 2 then
  return {verdict, ''}
end
if redis.call('EXISTS', KEYS[2]) == 1 then
  return {3, ''}
end
redis.call('DEL', KEYS[1])
redis.call('SET', KEYS[2], ARGV[5], 'PX', ARGV[6])
for _, member in ipairs(redis.call('SMEMBERS', KEYS[3])) do
  local expires = tonumber(string.match(member, '^(-?%d+):'))
  if expires == nil or expires < tonumber(ARGV[9]) then
    redis.call('SREM', KEYS[3], member)
  end
end
redis.call('SADD', KEYS[3], ARGV[7])
if redis.call('TTL', KEYS[3]) < tonumber(ARGV[8]) then
  redis.call('EXPIRE', KEYS[3], ARGV[8])
end
return {2, raw}
"#
);

/// `deny_auth_transaction`: the same pre-check as [`OAUTH_APPROVE_SCRIPT`],
/// then delete the transaction.
///
/// KEYS[1] transaction key. ARGV[1] presented `nonce_hash` · ARGV[2]/ARGV[3]
/// `now` as epoch seconds/nanoseconds · ARGV[4] the `awaiting_consent` state
/// spelling. Returns `{0, ''}` / `{1, ''}` as approval does, or `{2, row}`
/// with the transaction as it stood before deletion.
const OAUTH_DENY_SCRIPT: &str = concat!(
    oauth_lua_prelude!(),
    r#"
local raw = redis.call('GET', KEYS[1])
local verdict = decide(raw, ARGV[4], ARGV[1], tonumber(ARGV[2]), tonumber(ARGV[3]))
if verdict ~= 2 then
  return {verdict, ''}
end
redis.call('DEL', KEYS[1])
return {2, raw}
"#
);

/// `consume_authorization_code`: single-use redemption and replay
/// classification in one atomic step (OA3/OA5).
///
/// KEYS[1] code key. ARGV[1]/ARGV[2] `now` as epoch seconds/nanoseconds ·
/// ARGV[3] JSON patch (`consumed_at`, `retain_until` and its epoch pair) ·
/// ARGV[4] the new TTL in milliseconds (`retain_until - now`). Returns `{1,
/// row}` after consuming (the row as it now stands), `{2, row}` for a replay
/// inside `retain_until` (nothing written), or `{0, ''}` for absent,
/// unconsumed past `expires_at`, or consumed past `retain_until` (nothing
/// written).
const OAUTH_CONSUME_SCRIPT: &str = concat!(
    oauth_lua_prelude!(),
    r#"
local raw = redis.call('GET', KEYS[1])
if not raw then
  return {0, ''}
end
local rec = cjson.decode(raw)
local now_s = tonumber(ARGV[1])
local now_ns = tonumber(ARGV[2])
if rec.consumed_at == nil or rec.consumed_at == cjson.null then
  if not is_after(rec.expires_at_epoch, now_s, now_ns) then
    return {0, ''}
  end
  merge(rec, ARGV[3])
  local out = encode(rec)
  redis.call('SET', KEYS[1], out, 'PX', ARGV[4])
  return {1, out}
end
if is_after(rec.retain_until_epoch, now_s, now_ns) then
  return {2, raw}
end
return {0, ''}
"#
);

/// `cancel_authorization_code`: delete the code unless it is consumed (OA8).
/// Its index member stays behind; a member without a code is skipped when
/// listing, and dropped like any other old one.
///
/// KEYS[1] code key. Returns `1` after the delete, `0` having written nothing.
const OAUTH_CANCEL_SCRIPT: &str = r#"
local raw = redis.call('GET', KEYS[1])
if not raw then
  return 0
end
local rec = cjson.decode(raw)
if rec.consumed_at ~= nil and rec.consumed_at ~= cjson.null then
  return 0
end
return redis.call('DEL', KEYS[1])
"#;

/// `update_authorization_code_scopes`'s compare-and-swap (OA8).
///
/// KEYS[1] code key. ARGV[1] JSON patch (`scopes`) · ARGV[2..] the expected
/// scopes, in order. Returns `1` after the write, `0` having written nothing.
/// The key keeps its TTL.
const OAUTH_CODE_SCOPES_SCRIPT: &str = concat!(
    oauth_lua_prelude!(),
    r#"
local raw = redis.call('GET', KEYS[1])
if not raw then
  return 0
end
local rec = cjson.decode(raw)
if rec.consumed_at ~= nil and rec.consumed_at ~= cjson.null then
  return 0
end
local scopes = rec.scopes or {}
if #scopes ~= #ARGV - 1 then
  return 0
end
for i, scope in ipairs(scopes) do
  if scope ~= ARGV[i + 1] then
    return 0
  end
end
merge(rec, ARGV[1])
redis.call('SET', KEYS[1], encode(rec), 'KEEPTTL')
return 1
"#
);

/// Script status codes shared by the OAuth 2.1 scripts above.
const OAUTH_SCRIPT_REFUSED: i64 = 0;
const OAUTH_SCRIPT_NONCE_MISMATCH: i64 = 1;
const OAUTH_SCRIPT_APPLIED: i64 = 2;
const OAUTH_SCRIPT_CODE_EXISTS: i64 = 3;
/// `OAUTH_CONSUME_SCRIPT`'s first-redemption status.
const OAUTH_SCRIPT_CONSUMED: i64 = 1;
/// `OAUTH_CONSUME_SCRIPT`'s replay status.
const OAUTH_SCRIPT_REPLAYED: i64 = 2;

/// `t` as the `[seconds, nanoseconds]` epoch pair the scripts compare.
fn epoch_pair(t: Timestamp) -> serde_json::Value {
    serde_json::json!([t.as_second(), t.subsec_nanosecond()])
}

/// `t` as the two ARGV strings (`seconds`, `nanoseconds`) a script reads
/// `now` from.
fn epoch_args(t: Timestamp) -> [String; 2] {
    [t.as_second().to_string(), t.subsec_nanosecond().to_string()]
}

/// Native TTL, in milliseconds, for a row whose deadline is `deadline`,
/// measured against the wall clock (the server's expiry clock) and clamped
/// to [`OAUTH_TTL_MILLIS_MIN`].
fn oauth_ttl_millis(deadline: Timestamp) -> i64 {
    // jiff's full range is about 6e14 ms, so the i128 always fits.
    i64::try_from((deadline - Timestamp::now()).as_millis())
        .unwrap_or(i64::MAX)
        .max(OAUTH_TTL_MILLIS_MIN)
}

/// A code's member in its user's code index: `{expires_at}:{code_hash}`, with
/// `expires_at` in epoch seconds, rounded up. A code is only ever consumed
/// before it expires, so the member alone tells whether a listing can want it.
fn code_index_member(code: &AuthorizationCode) -> String {
    format!(
        "{}:{}",
        code.expires_at.as_second() + 1,
        code.code_hash.expose()
    )
}

fn oauth_encode_err(e: serde_json::Error) -> Error {
    Error::StoreError {
        detail: format!("failed to encode OAuth 2.1 row: {e}"),
    }
}

/// A store error for an OAuth 2.1 row that does not decode. The serde message
/// is deliberately withheld (it can quote field values, digests included);
/// only the position survives.
fn oauth_decode_err(what: &str, e: &serde_json::Error) -> Error {
    Error::StoreError {
        detail: format!(
            "undecodable {what} row (line {}, column {}; content withheld)",
            e.line(),
            e.column()
        ),
    }
}

/// Serialize `row` (a serde struct) to a JSON object with the epoch-pair
/// fields the scripts compare added beside the serde fields.
fn encode_oauth_record<T: serde::Serialize>(
    row: &T,
    epochs: &[(&str, Timestamp)],
) -> Result<String> {
    let mut value = serde_json::to_value(row).map_err(oauth_encode_err)?;
    let object = value.as_object_mut().ok_or_else(|| Error::StoreError {
        detail: "OAuth 2.1 row did not serialize to a JSON object".to_string(),
    })?;
    for (field, at) in epochs {
        object.insert((*field).to_string(), epoch_pair(*at));
    }
    serde_json::to_string(&value).map_err(oauth_encode_err)
}

fn encode_auth_tx(tx: &AuthTransaction) -> Result<String> {
    encode_oauth_record(tx, &[(EXPIRES_AT_EPOCH_FIELD, tx.expires_at)])
}

fn encode_auth_code(code: &AuthorizationCode) -> Result<String> {
    encode_oauth_record(
        code,
        &[
            (EXPIRES_AT_EPOCH_FIELD, code.expires_at),
            (RETAIN_UNTIL_EPOCH_FIELD, code.retain_until),
        ],
    )
}

fn decode_auth_tx(raw: &str) -> Result<AuthTransaction> {
    serde_json::from_str(raw).map_err(|e| oauth_decode_err("oauth_tx", &e))
}

fn decode_auth_code(raw: &str) -> Result<AuthorizationCode> {
    serde_json::from_str(raw).map_err(|e| oauth_decode_err("oauth_code", &e))
}

/// A JSON patch value for a timestamp, byte-identical to what the struct
/// field's `serde_rfc3339` adapter writes ([`Rfc3339::to_rfc3339_z`]).
///
/// Deliberately not `serde_json::to_value(t)`: that goes through jiff's own
/// `Serialize`, which trims trailing zeros (`.12Z` where the field writes
/// `.120Z`), so a patched row would differ from a freshly encoded one.
fn json_timestamp(t: Timestamp) -> serde_json::Value {
    serde_json::Value::String(t.to_rfc3339_z())
}

/// Parse a timestamp read back from a hash field or string value. The error
/// text is fixed and never quotes the stored value.
fn parse_stored_timestamp(value: &str, field: &str) -> Result<Timestamp> {
    parse_rfc3339(value).map_err(|e| Error::StoreError {
        detail: format!("invalid {field}: {e}"),
    })
}

fn unexpected_script_status(script: &str, status: i64) -> Error {
    Error::StoreError {
        detail: format!("{script}: unexpected script status {status}"),
    }
}

/// JSON form of a session's location as stored in the hash's `location` field;
/// the empty string when none was recorded (hashes written before the field
/// existed carry no field at all and read back the same way).
fn encode_location(session: &Session) -> Result<String> {
    session
        .location
        .as_ref()
        .map(serde_json::to_string)
        .transpose()
        .map(Option::unwrap_or_default)
        .map_err(|e| Error::StoreError {
            detail: format!("failed to encode session location: {e}"),
        })
}

/// The scope-narrowing compare-and-swap, run as one `EVAL`'d script so the
/// condition and the write cannot interleave with a rotation or another
/// narrowing.
///
/// KEYS[1] live session hash. ARGV[1] expected `family_id` · ARGV[2]
/// canonical JSON of `expected_scopes` · ARGV[3] canonical JSON of
/// `new_scopes`.
///
/// Returns `1` after replacing the `scopes` field, `0` (nothing written) when
/// the key is gone, belongs to another family, or its stored `scopes`
/// (absent/empty read as `"[]"`) differ from ARGV[2]. `HSET` on an existing
/// key leaves its TTL untouched, so the family's absolute deadline holds.
const UPDATE_SCOPES_SCRIPT: &str = r#"
if redis.call('EXISTS', KEYS[1]) == 0 then
  return 0
end
local family = redis.call('HGET', KEYS[1], 'family_id')
if (not family) or family ~= ARGV[1] then
  return 0
end
local scopes = redis.call('HGET', KEYS[1], 'scopes')
if (not scopes) or scopes == '' then
  scopes = '[]'
end
if scopes ~= ARGV[2] then
  return 0
end
redis.call('HSET', KEYS[1], 'scopes', ARGV[3])
return 1
"#;

/// Canonical text form of a scope list as stored in the hash's `scopes`
/// field: compact JSON from `serde_json::to_string` (`"[]"` when empty). The
/// rotation and narrowing scripts compare this text byte-for-byte, so every
/// writer and every expected value must go through this one encoder.
fn encode_scopes(scopes: &[String]) -> Result<String> {
    serde_json::to_string(scopes).map_err(|e| Error::StoreError {
        detail: format!("failed to encode session scopes: {e}"),
    })
}

/// The multi-audience binding fields every session hash carries, in the
/// shape `store_refresh_token` and `ROTATION_SCRIPT` both write. Absent
/// optional values are stored as the empty string and read back as `None`.
fn binding_fields(session: &Session) -> Result<[(&'static str, String); 5]> {
    Ok([
        ("session_kind", session.session_kind.as_str().to_string()),
        ("audience", session.audience.clone()),
        ("client_id", session.client_id.clone().unwrap_or_default()),
        (
            "client_name",
            session.client_name.clone().unwrap_or_default(),
        ),
        ("scopes", encode_scopes(&session.scopes)?),
    ])
}

/// Decode a stored `session_kind` field: absent or empty (hashes written
/// before the field existed) is `FirstParty`; any other unrecognised value
/// is corruption and surfaces as a store error.
fn decode_session_kind(value: Option<&String>) -> Result<SessionKind> {
    match value {
        None => Ok(SessionKind::FirstParty),
        Some(v) if v.is_empty() => Ok(SessionKind::FirstParty),
        Some(v) => SessionKind::parse(v).ok_or_else(|| Error::StoreError {
            detail: format!("unrecognized session_kind field: {v:?}"),
        }),
    }
}

/// Decode a stored `scopes` field: absent or empty is the empty list; text
/// that is not a JSON array of strings is a store error.
fn decode_scopes(value: Option<&String>) -> Result<Vec<String>> {
    match value {
        Some(json) if !json.is_empty() => {
            serde_json::from_str(json).map_err(|e| Error::StoreError {
                detail: format!("invalid scopes field: {e}"),
            })
        }
        _ => Ok(Vec::new()),
    }
}

/// An optional string field: absent or empty is `None`.
fn decode_optional(value: Option<&String>) -> Option<String> {
    value.filter(|v| !v.is_empty()).cloned()
}

/// Decode the fields of a stored session.
fn decode_session(values: &std::collections::HashMap<String, String>) -> Result<Session> {
    let get_field = |name: &str| -> Result<String> {
        values.get(name).cloned().ok_or_else(|| Error::StoreError {
            detail: format!("missing field: {}", name),
        })
    };

    let parse_dt = |s: &str, field: &str| -> Result<Timestamp> { parse_stored_timestamp(s, field) };

    let device_id =
        values
            .get("device_id")
            .and_then(|v| if v.is_empty() { None } else { Some(v.clone()) });
    let user_agent =
        values
            .get("user_agent")
            .and_then(|v| if v.is_empty() { None } else { Some(v.clone()) });
    let ip_address =
        values
            .get("ip_address")
            .and_then(|v| if v.is_empty() { None } else { Some(v.clone()) });

    let expires_at_str = get_field("expires_at")?;
    let created_at_str = get_field("created_at")?;

    // A hash written before rotation shipped has no family fields (the
    // hash write is not migratable in place). They read back with the same
    // sentinel values the SQL adapters use for a NULL `family_id` column —
    // an empty string that deliberately fails `is_valid_family_id`, so
    // downstream family operations visibly fail rather than silently
    // matching a family that does not exist.
    let legacy_family_id = values.get("family_id").cloned().unwrap_or_default();
    let legacy_generation = values
        .get("generation")
        .map(|g| g.parse::<u32>())
        .transpose()
        .map_err(|e| Error::StoreError {
            detail: format!("invalid generation field: {e}"),
        })?
        .unwrap_or(0);
    let rotated_at = match values.get("rotated_at") {
        Some(s) if !s.is_empty() => Some(parse_stored_timestamp(s, "rotated_at field")?),
        _ => None,
    };

    Ok(Session {
        user_id: get_field("user_id")?,
        refresh_token_hash: Secret::new(get_field("refresh_token_hash")?),
        family_id: legacy_family_id,
        generation: legacy_generation,
        provider: get_field("provider")?,
        expires_at: parse_dt(&expires_at_str, "expires_at field")?,
        rotated_at,
        device_id,
        user_agent,
        ip_address,
        location: match values.get("location") {
            Some(json) if !json.is_empty() => {
                Some(serde_json::from_str(json).map_err(|e| Error::StoreError {
                    detail: format!("invalid location field: {e}"),
                })?)
            }
            _ => None,
        },
        created_at: parse_dt(&created_at_str, "created_at field")?,
        // Hashes written before multi-audience sessions carry none of
        // these fields and read back as a first-party row with defaults.
        session_kind: decode_session_kind(values.get("session_kind"))?,
        audience: values.get("audience").cloned().unwrap_or_default(),
        client_id: decode_optional(values.get("client_id")),
        client_name: decode_optional(values.get("client_name")),
        scopes: decode_scopes(values.get("scopes"))?,
    })
}

pub struct ValkeySessionRepository {
    client: fred::clients::Client,
    key_prefix: String,
    /// How long a retirement record stays readable after its rotation:
    /// `retired_at + reuse_retention_secs`, capped per record at the family's
    /// absolute `expires_at` by [`RetiredRefreshToken::retention_deadline`].
    /// Resolved from `[token] refresh_reuse_retention` at bootstrap; injected
    /// here because the store, not the caller, stamps every record's deadline.
    reuse_retention_secs: u64,
}

impl ValkeySessionRepository {
    pub async fn new(
        url: &str,
        key_prefix: String,
        reuse_retention_secs: u64,
    ) -> std::result::Result<Self, Box<dyn std::error::Error>> {
        assert!(
            reuse_retention_secs > 0,
            "reuse retention must be greater than zero"
        );
        let config = Config::from_url(url)?;
        let client = fred::clients::Client::new(config, None, None, None);
        client.init().await?;
        Ok(Self {
            client,
            key_prefix,
            reuse_retention_secs,
        })
    }

    fn session_key(&self, token_hash: &str) -> String {
        format!("{}session:{}", self.key_prefix, token_hash)
    }

    fn retired_key(&self, token_hash: &str) -> String {
        format!("{}retired:{}", self.key_prefix, token_hash)
    }

    fn family_key(&self, family_id: &str) -> String {
        format!("{}family:{}", self.key_prefix, family_id)
    }

    fn user_sessions_key(&self, user_id: &str) -> String {
        format!("{}user_sessions:{}", self.key_prefix, user_id)
    }

    fn active_sessions_key(&self) -> String {
        format!("{}active_sessions", self.key_prefix)
    }

    /// Decrement the active-sessions counter by `amount`, clamping a negative
    /// observed value back to zero with one structured warning instead of
    /// asserting. The counter is reconciled state, not an invariant the
    /// adapter establishes (natural TTL expiry drives it above the live
    /// count; external administration can drive it below zero), and the
    /// shipped `assert!(counter >= 0)` panicked on exactly that drift —
    /// reachable from unauthenticated `POST /revoke`. No decrement path may
    /// unwind.
    async fn decr_counter_clamped(&self, amount: i64) -> Result<()> {
        debug_assert!(amount > 0, "decr_counter_clamped: amount must be positive");
        let active_sessions_key = self.active_sessions_key();
        let counter: i64 = self
            .client
            .decr_by(&active_sessions_key, amount)
            .await
            .map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })?;
        if counter < 0 {
            self.client
                .set::<(), _, _>(&active_sessions_key, 0_i64, None, None, false)
                .await
                .map_err(|e| Error::StoreError {
                    detail: e.to_string(),
                })?;
            tracing::warn!(
                counter_clamped = true,
                observed = counter,
                amount,
                "active_sessions counter drifted below zero on a revoke path; \
                 clamped to 0 (the counter is reconciled state, repaired exactly \
                 by cleanup_expired_sessions)"
            );
        }
        Ok(())
    }

    /// Log a failure of the bookkeeping that follows a committed delete: the
    /// counter decrement or an index-set removal. The delete stands, so the
    /// revocation is reported as done. The counter is reconciled state that
    /// `cleanup_expired_sessions` repairs, and a set member whose session or
    /// retirement record is gone is skipped by every reader and pruned by the
    /// same cleanup.
    fn log_after_delete(step: &'static str, result: Result<()>) {
        if let Err(error) = result {
            tracing::warn!(
                step,
                %error,
                "a session or retirement record was deleted, but the bookkeeping \
                 after it failed; cleanup_expired_sessions repairs it"
            );
        }
    }

    /// Fetch one retirement record by hash, if it is still retained. Inherent
    /// helper (not a port method): `resolve_refresh_token` needs the raw
    /// record to evaluate the successor pointer, while `/revoke`'s liveness
    /// lookup deliberately does not see retirement records as sessions.
    async fn get_retired_record(&self, token_hash: &str) -> Result<Option<RetiredRefreshToken>> {
        let values: std::collections::HashMap<String, String> = self
            .client
            .hgetall(self.retired_key(token_hash))
            .await
            .map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })?;

        if values.is_empty() {
            return Ok(None);
        }

        let get_field = |name: &str| -> Result<String> {
            values.get(name).cloned().ok_or_else(|| Error::StoreError {
                detail: format!("retired record is missing field: {name}"),
            })
        };
        let parse_dt = |name: &str| -> Result<Timestamp> {
            parse_stored_timestamp(&get_field(name)?, &format!("{name} in retired record"))
        };

        // Round-trip revalidation (store-read boundary): the script writes
        // every field, so a missing or mistyped field is corruption and must
        // surface as a store error rather than a half-record.
        Ok(Some(RetiredRefreshToken {
            refresh_token_hash: token_hash.to_string(),
            family_id: get_field("family_id")?,
            user_id: get_field("user_id")?,
            successor_hash: get_field("successor_hash")?,
            retired_at: parse_dt("retired_at")?,
            expires_at: parse_dt("expires_at")?,
            // Records written before the field existed carry none: they read
            // as `first_party`, like the live hashes they were retired from.
            session_kind: decode_session_kind(values.get("session_kind"))?,
        }))
    }

    /// Remove `token_hash` from `{prefix}family:{family_id}`. Valkey deletes
    /// the set with its last member.
    async fn remove_family_member(&self, family_id: &str, token_hash: &str) -> Result<()> {
        self.client
            .srem::<(), _, _>(self.family_key(family_id), token_hash)
            .await
            .map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })
    }

    /// One `EVAL` of [`REVOKE_USER_SESSIONS_SCRIPT`] for `user_id`, with
    /// `kind_filter` empty (every session) or a `SessionKind` spelling, then
    /// the clamped counter decrement for what it deleted. Returns the number
    /// of live sessions removed.
    async fn revoke_live_user_sessions(&self, user_id: &str, kind_filter: &str) -> Result<u64> {
        let deleted_count: u64 = self
            .client
            .eval(
                REVOKE_USER_SESSIONS_SCRIPT,
                vec![self.user_sessions_key(user_id)],
                vec![
                    format!("{}session:", self.key_prefix),
                    format!("{}family:", self.key_prefix),
                    kind_filter.to_string(),
                ],
            )
            .await
            .map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })?;
        if deleted_count > 0 {
            let deleted_count_i64 =
                i64::try_from(deleted_count).map_err(|_| Error::StoreError {
                    detail: format!(
                        "deleted session-key count {deleted_count} overflows i64 for DECRBY"
                    ),
                })?;
            // Reconciled state, not an invariant: clamped, never asserted
            // (see `decr_counter_clamped`).
            Self::log_after_delete(
                "decrement the session counter",
                self.decr_counter_clamped(deleted_count_i64).await,
            );
        }
        Ok(deleted_count)
    }

    fn single_use_key(&self, key: &str) -> String {
        format!("{}single_use:{}", self.key_prefix, key)
    }

    fn oauth_tx_key(&self, tx_id: &str) -> String {
        format!("{}oauth_tx:{}", self.key_prefix, tx_id)
    }

    fn oauth_code_key(&self, code_hash: &Secret<String>) -> String {
        format!("{}oauth_code:{}", self.key_prefix, code_hash.expose())
    }

    /// The set of [`code_index_member`]s of one user's recent codes. Must not
    /// match the key patterns `cleanup_expired_sessions` scans for.
    fn user_codes_key(&self, user_id: &str) -> String {
        format!("{}user_oauth_codes:{}", self.key_prefix, user_id)
    }

    /// `EVAL` an OAuth 2.1 script returning whether it wrote.
    async fn eval_oauth_write(
        &self,
        operation: &str,
        script: &str,
        key: String,
        args: Vec<String>,
    ) -> Result<bool> {
        let status: i64 = self
            .client
            .eval(script, vec![key], args)
            .await
            .map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })?;
        match status {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(unexpected_script_status(operation, other)),
        }
    }

    /// `EVAL` an OAuth 2.1 script returning `{status, payload}`.
    async fn eval_oauth(
        &self,
        script: &str,
        keys: Vec<String>,
        args: Vec<String>,
    ) -> Result<(i64, String)> {
        self.client
            .eval(script, keys, args)
            .await
            .map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })
    }
}

#[async_trait]
impl SessionRepository for ValkeySessionRepository {
    // The whole `Session` carries the lookup-key digest and client provenance
    // (`ip_address`, `user_agent`, `device_id`), so it must be skipped wholesale rather
    // than left to `#[instrument]`'s default argument recording; only the permitted
    // `user_id` is captured, by value-shaping reference before any skip applies.
    #[instrument(skip(self, session), fields(user_id = %session.user_id))]
    async fn store_refresh_token(&self, session: &Session) -> Result<()> {
        // Compute TTL from expires_at first and reject before issuing any write: a session
        // whose expires_at is not strictly in the future would otherwise leave a TTL-less (or
        // already-dead) hash behind.
        let ttl_seconds = (session.expires_at - Timestamp::now()).as_secs();
        if ttl_seconds < SESSION_TTL_SECONDS_MIN {
            return Err(Error::StoreError {
                detail: format!(
                    "refusing to store session with non-future expires_at (ttl_seconds={ttl_seconds})"
                ),
            });
        }
        debug_assert!(ttl_seconds >= SESSION_TTL_SECONDS_MIN);

        let key = self.session_key(session.refresh_token_hash.expose());
        let user_sessions_key = self.user_sessions_key(&session.user_id);
        let active_sessions_key = self.active_sessions_key();

        assert!(!key.is_empty(), "session key must not be empty");
        assert!(
            !user_sessions_key.is_empty(),
            "user_sessions key must not be empty"
        );
        assert!(
            session.family_id.is_empty() || is_valid_family_id(&session.family_id),
            "store_refresh_token: malformed family id {:?}",
            session.family_id
        );

        let mut fields: Vec<(&str, String)> = vec![
            ("user_id", session.user_id.clone()),
            (
                "refresh_token_hash",
                session.refresh_token_hash.expose().clone(),
            ),
            ("family_id", session.family_id.clone()),
            ("generation", session.generation.to_string()),
            ("provider", session.provider.clone()),
            (
                "rotated_at",
                session
                    .rotated_at
                    .map(|ts| ts.to_rfc3339())
                    .unwrap_or_default(),
            ),
            ("expires_at", session.expires_at.to_rfc3339()),
            ("device_id", session.device_id.clone().unwrap_or_default()),
            ("user_agent", session.user_agent.clone().unwrap_or_default()),
            ("ip_address", session.ip_address.clone().unwrap_or_default()),
            ("location", encode_location(session)?),
            ("created_at", session.created_at.to_rfc3339()),
        ];
        fields.extend(binding_fields(session)?);

        // Batch the hash write, both TTLs, the user-set membership, and the counter INCR into
        // a single pipeline so a crash between commands can never leave a TTL-less hash, a
        // half-written index, or a missed count.
        let pipeline = self.client.pipeline();
        let _: () = pipeline
            .hset(&key, fields)
            .await
            .map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })?;
        let _: () = pipeline
            .expire(&key, ttl_seconds, None)
            .await
            .map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })?;
        let _: () = pipeline
            .sadd(&user_sessions_key, session.refresh_token_hash.expose())
            .await
            .map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })?;
        // Bootstrap the set's TTL on its first-ever member (NX: only when the set currently
        // has no expiry — SADD above may have just created it with none), then only-extend on
        // every write (GT: Valkey treats "no expiry" as infinite for GT, so GT alone would
        // never TTL a brand-new set). Together these give "TTL bumped to the greatest member
        // expiry" without a concurrent shorter-lived write ever shortening the set's life.
        let _: () = pipeline
            .expire(&user_sessions_key, ttl_seconds, Some(ExpireOptions::NX))
            .await
            .map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })?;
        let _: () = pipeline
            .expire(&user_sessions_key, ttl_seconds, Some(ExpireOptions::GT))
            .await
            .map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })?;
        let _: () = pipeline
            .incr(&active_sessions_key)
            .await
            .map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })?;

        // Family-set membership indexes `revoke_family`: one SADD per store,
        // TTL'd by the same family bound. A sentinel-family (legacy) row
        // belongs to no family and gets no membership — `revoke_family`
        // rejects the empty id, so an entry filed under "" could never be
        // addressed.
        if !session.family_id.is_empty() {
            let family_key = self.family_key(&session.family_id);
            let _: () = pipeline
                .sadd(&family_key, session.refresh_token_hash.expose())
                .await
                .map_err(|e| Error::StoreError {
                    detail: e.to_string(),
                })?;
            let _: () = pipeline
                .expire(&family_key, ttl_seconds, Some(ExpireOptions::NX))
                .await
                .map_err(|e| Error::StoreError {
                    detail: e.to_string(),
                })?;
            let _: () = pipeline
                .expire(&family_key, ttl_seconds, Some(ExpireOptions::GT))
                .await
                .map_err(|e| Error::StoreError {
                    detail: e.to_string(),
                })?;
        }

        pipeline.all::<()>().await.map_err(|e| Error::StoreError {
            detail: e.to_string(),
        })?;

        Ok(())
    }

    // The digest is skipped explicitly (not left to a name collision with the schema
    // field), so a parameter rename cannot silently re-expose the session lookup key.
    #[instrument(skip(self, token_hash), fields(token_hash))]
    async fn get_session_by_refresh_token(
        &self,
        token_hash: &Secret<String>,
    ) -> Result<Option<Session>> {
        let key = self.session_key(token_hash.expose());

        let values: std::collections::HashMap<String, String> = self
            .client
            .hgetall(&key)
            .await
            .map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })?;

        if values.is_empty() {
            return Ok(None);
        }
        decode_session(&values).map(Some)
    }

    /// Classify `token_hash` against live generations first, then retained
    /// retirement records (SR1). Valkey key reads are strongly consistent. A
    /// record past its retention deadline answers `Unknown` until its key
    /// expires natively or the sweep prunes it — reuse detection must not
    /// fire on a window that has closed.
    #[instrument(skip(self, token_hash), fields(token_hash))]
    async fn resolve_refresh_token(&self, token_hash: &str) -> Result<RefreshResolution> {
        assert!(
            !token_hash.is_empty(),
            "resolve_refresh_token: token_hash must not be empty"
        );
        if let Some(session) = self
            .get_session_by_refresh_token(&Secret::new(token_hash.to_string()))
            .await?
        {
            return Ok(RefreshResolution::Live(session));
        }

        let Some(record) = self.get_retired_record(token_hash).await? else {
            return Ok(RefreshResolution::Unknown);
        };
        if record.expires_at <= Timestamp::now() {
            return Ok(RefreshResolution::Unknown);
        }

        match self
            .get_session_by_refresh_token(&Secret::new(record.successor_hash.clone()))
            .await?
        {
            Some(successor_live) => Ok(RefreshResolution::Superseded {
                live: successor_live,
                retired_at: record.retired_at,
            }),
            None => Ok(RefreshResolution::Retired {
                family_id: record.family_id,
                user_id: record.user_id,
                retired_at: record.retired_at,
            }),
        }
    }

    /// One `EVAL`'d script performing the whole conditional swap — delete the
    /// live row, write the retirement record, install the replacement, move
    /// both set memberships — or nothing (SR2/SR3/SR4). The CAS condition is
    /// the live key's existence inside the atomic script: a concurrent
    /// redemption that moved it first makes the script answer `0` and this
    /// returns `false` with no partial swap. The script also refuses (`false`)
    /// when the live row's stored `scopes` no longer equal
    /// `replacement.scopes`, so a concurrent narrowing is never overwritten.
    /// See [`ROTATION_SCRIPT`] for the legacy-row rule and why the counter is
    /// deliberately untouched.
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

        // Same future-expiry gate as the store path: a replacement whose
        // deadline is not strictly in the future must fail before any key is
        // touched, not halfway through a swap.
        let ttl_seconds = (replacement.expires_at - Timestamp::now()).as_secs();
        if ttl_seconds < SESSION_TTL_SECONDS_MIN {
            return Err(Error::StoreError {
                detail: format!(
                    "refusing to rotate to a session with non-future expires_at \
                     (ttl_seconds={ttl_seconds})"
                ),
            });
        }
        debug_assert!(ttl_seconds >= SESSION_TTL_SECONDS_MIN);

        let now = Timestamp::now();
        let retired_expires_at = RetiredRefreshToken::retention_deadline(
            now,
            self.reuse_retention_secs,
            replacement.expires_at,
        );
        let retired_ttl_seconds = (retired_expires_at - now)
            .as_secs()
            .max(SESSION_TTL_SECONDS_MIN);

        let mut args: Vec<String> = vec![
            /* ARGV[1] */ replacement.refresh_token_hash.expose().clone(),
            /* ARGV[2] */ live_hash.to_string(),
            /* ARGV[3] */ replacement.user_id.clone(),
            /* ARGV[4] */ ttl_seconds.to_string(),
            /* ARGV[5] */ retired_ttl_seconds.to_string(),
            /* ARGV[6] */ now.to_rfc3339(),
            /* ARGV[7] */ retired_expires_at.to_rfc3339(),
            /* ARGV[8] */ ttl_seconds.to_string(),
            /* ARGV[9] */ encode_scopes(&replacement.scopes)?,
        ];
        // ARGV[10..]: the replacement's field pairs, HSET'ed verbatim so the
        // script's install writes exactly what `store_refresh_token` would.
        args.push("user_id".to_string());
        args.push(replacement.user_id.clone());
        args.push("refresh_token_hash".to_string());
        args.push(replacement.refresh_token_hash.expose().clone());
        args.push("family_id".to_string());
        args.push(replacement.family_id.clone());
        args.push("generation".to_string());
        args.push(replacement.generation.to_string());
        args.push("provider".to_string());
        args.push(replacement.provider.clone());
        args.push("rotated_at".to_string());
        args.push(
            replacement
                .rotated_at
                .map(|ts| ts.to_rfc3339())
                .unwrap_or_default(),
        );
        args.push("expires_at".to_string());
        args.push(replacement.expires_at.to_rfc3339());
        args.push("device_id".to_string());
        args.push(replacement.device_id.clone().unwrap_or_default());
        args.push("user_agent".to_string());
        args.push(replacement.user_agent.clone().unwrap_or_default());
        args.push("ip_address".to_string());
        args.push(replacement.ip_address.clone().unwrap_or_default());
        args.push("location".to_string());
        args.push(encode_location(replacement)?);
        args.push("created_at".to_string());
        args.push(replacement.created_at.to_rfc3339());
        for (name, value) in binding_fields(replacement)? {
            args.push(name.to_string());
            args.push(value);
        }

        let keys: Vec<String> = vec![
            self.session_key(live_hash),
            self.retired_key(live_hash),
            self.session_key(replacement.refresh_token_hash.expose()),
            self.family_key(&replacement.family_id),
            self.user_sessions_key(&replacement.user_id),
        ];

        let outcome: i64 = self
            .client
            .eval(ROTATION_SCRIPT, keys, args)
            .await
            .map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })?;

        match outcome {
            0 => Ok(false),
            1 => Ok(true),
            -1 => Err(Error::StoreError {
                detail: "rotate_refresh_token: proposed replacement already exists in the store"
                    .to_string(),
            }),
            other => unreachable!("ROTATION_SCRIPT returns only -1, 0, 1; got {other}"),
        }
    }

    #[instrument(skip(self), fields(user_id))]
    async fn list_live_sessions(
        &self,
        user_id: &str,
        now: Timestamp,
        limit: usize,
    ) -> Result<Vec<Session>> {
        let stored: Vec<std::collections::HashMap<String, String>> = self
            .client
            .eval(
                LIST_USER_SESSIONS_SCRIPT,
                vec![self.user_sessions_key(user_id)],
                vec![format!("{}session:", self.key_prefix)],
            )
            .await
            .map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })?;

        let mut live: Vec<Session> = Vec::new();
        for fields in &stored {
            let session = decode_session(fields)?;
            if session.user_id == user_id && session.expires_at > now {
                live.push(session);
            }
        }
        live.sort_by_key(|a| std::cmp::Reverse(a.created_at));
        live.truncate(limit);
        Ok(live)
    }

    #[instrument(skip(self, token_hash), fields(token_hash))]
    async fn revoke_session(&self, token_hash: &Secret<String>) -> Result<bool> {
        let token_hash = token_hash.expose().as_str();
        let key = self.session_key(token_hash);

        // Get user_id before deleting so we can clean up the user set
        let user_id: Option<String> =
            self.client
                .hget(&key, "user_id")
                .await
                .map_err(|e| Error::StoreError {
                    detail: e.to_string(),
                })?;

        // Capture DEL's return count: it is 0 when the key was already gone (already
        // revoked or naturally expired) and 1 when this call actually removed it. Only
        // decrement the counter on an actual delete, so a repeated or already-expired
        // revoke does not double-decrement.
        let deleted_count: u64 = self.client.del(&key).await.map_err(|e| Error::StoreError {
            detail: e.to_string(),
        })?;
        assert!(
            deleted_count <= 1,
            "DEL of a single key must return 0 or 1, got {deleted_count}"
        );

        // The session is gone from here on, so nothing after this fails the
        // revocation (see `log_after_delete`).
        if deleted_count == 1 {
            // Reconciled state, not an invariant: a decrement landing below
            // zero is drift that cleanup repairs — clamped to zero with one
            // structured warning, never an assert (see `decr_counter_clamped`).
            Self::log_after_delete(
                "decrement the session counter",
                self.decr_counter_clamped(1).await,
            );
        }

        if let Some(user_id) = user_id {
            let removed = self
                .client
                .srem::<(), _, _>(self.user_sessions_key(&user_id), token_hash)
                .await
                .map_err(|e| Error::StoreError {
                    detail: e.to_string(),
                });
            Self::log_after_delete("remove the session from the user's set", removed);
        }

        Ok(deleted_count == 1)
    }

    /// Remove the family's live generation and every retained retirement
    /// record, returning the combined count (SR5), enumerating through the
    /// `{prefix}family:{family_id}` set in one atomic
    /// [`REVOKE_FAMILY_SCRIPT`]. Each member is classified by which
    /// of its two keys still exists — a live session (deleted with full
    /// `revoke_session` bookkeeping) or a retirement record (deleted without
    /// touching the counter, which never counted it). Idempotent: an unknown
    /// (but well-formed) family id removes nothing and returns `Ok(0)`, and so
    /// does a family of another user than `user_id`.
    #[instrument(skip(self), fields(user_id, family_id))]
    async fn revoke_family(&self, user_id: &str, family_id: &str) -> Result<u64> {
        assert!(
            is_valid_family_id(family_id),
            "revoke_family: malformed family id {family_id:?}"
        );

        let outcome: Vec<i64> = self
            .client
            .eval(
                REVOKE_FAMILY_SCRIPT,
                vec![self.family_key(family_id)],
                vec![
                    format!("{}session:", self.key_prefix),
                    format!("{}retired:", self.key_prefix),
                    format!("{}user_sessions:", self.key_prefix),
                    user_id.to_string(),
                ],
            )
            .await
            .map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })?;
        let [removed, live_deleted] = outcome[..] else {
            return Err(Error::StoreError {
                detail: "REVOKE_FAMILY_SCRIPT returned an unexpected shape".to_string(),
            });
        };
        assert!(
            0 <= live_deleted && live_deleted <= removed,
            "REVOKE_FAMILY_SCRIPT: live={live_deleted} must lie within removed={removed}"
        );

        // One clamped decrement for the whole family, not per delete.
        if live_deleted > 0 {
            Self::log_after_delete(
                "decrement the session counter",
                self.decr_counter_clamped(live_deleted).await,
            );
        }

        Ok(removed.unsigned_abs())
    }

    #[instrument(skip(self))]
    async fn count_active_sessions(&self) -> Result<u64> {
        // Read the maintained counter rather than DBSIZE (which would count every key in
        // the database, including the user_sessions index sets and any keys outside
        // key_prefix). A missing key (nothing ever stored under this prefix) reads as 0
        // rather than erroring.
        let active_sessions_key = self.active_sessions_key();
        assert!(
            !active_sessions_key.is_empty(),
            "active_sessions key must not be empty"
        );

        let count: Option<u64> =
            self.client
                .get(&active_sessions_key)
                .await
                .map_err(|e| Error::StoreError {
                    detail: e.to_string(),
                })?;

        let result = count.unwrap_or(0);
        assert!(
            count.is_some() || result == 0,
            "a missing active_sessions key must report 0, not an arbitrary count"
        );
        Ok(result)
    }

    #[instrument(skip(self))]
    async fn cleanup_expired_sessions(&self) -> Result<u64> {
        use futures::stream::TryStreamExt;

        // Pass 1: prune dead members out of every `{prefix}user_sessions:*` index set. A
        // member is dead when its `{prefix}session:{hash}` key has already expired (or was
        // otherwise removed) server-side, so natural TTL expiry never shrinks the set on its
        // own — this pass is what reaps them.
        let user_sessions_pattern = format!("{}user_sessions:*", self.key_prefix);
        let set_keys: Vec<Key> = self
            .client
            .scan_buffered(user_sessions_pattern.as_str(), Some(SCAN_BATCH_COUNT), None)
            .try_collect()
            .await
            .map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })?;

        let mut removed_members: u64 = 0;
        let mut members_scanned: u64 = 0;

        for set_key in set_keys {
            let set_key = set_key.as_str_lossy().into_owned();
            let members: Vec<String> =
                self.client
                    .smembers(&set_key)
                    .await
                    .map_err(|e| Error::StoreError {
                        detail: e.to_string(),
                    })?;
            members_scanned += members.len() as u64;

            let mut dead_members = Vec::new();
            for member in &members {
                let session_key = self.session_key(member);
                let exists: bool =
                    self.client
                        .exists(&session_key)
                        .await
                        .map_err(|e| Error::StoreError {
                            detail: e.to_string(),
                        })?;
                if !exists {
                    dead_members.push(member.clone());
                }
            }

            if !dead_members.is_empty() {
                let dead_count = dead_members.len() as u64;
                let srem_count: u64 =
                    self.client
                        .srem(&set_key, dead_members)
                        .await
                        .map_err(|e| Error::StoreError {
                            detail: e.to_string(),
                        })?;
                assert!(
                    srem_count <= dead_count,
                    "SREM must not remove more members than were identified as dead, \
                     removed={srem_count} dead={dead_count}"
                );
                removed_members += srem_count;
            }

            // Valkey deletes a set with its last member. Deleting it here as well could
            // drop the session of a user who has just signed in again.
        }

        assert!(
            removed_members <= members_scanned,
            "the returned removed-count must not exceed the total members scanned across \
             all user_sessions sets, removed={removed_members} scanned={members_scanned}"
        );

        // Pass 1b: prune dead members out of every `{prefix}family:*` set. A
        // member is dead when neither its session key nor its retirement
        // record exists any more (both expire natively; the set membership
        // never does on its own). The count covers these prunes together with
        // the user-set prunes above — the sweep's work across both index
        // structures.
        let family_pattern = format!("{}family:*", self.key_prefix);
        let family_set_keys: Vec<Key> = self
            .client
            .scan_buffered(family_pattern.as_str(), Some(SCAN_BATCH_COUNT), None)
            .try_collect()
            .await
            .map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })?;

        for set_key in family_set_keys {
            let set_key = set_key.as_str_lossy().into_owned();
            let members: Vec<String> =
                self.client
                    .smembers(&set_key)
                    .await
                    .map_err(|e| Error::StoreError {
                        detail: e.to_string(),
                    })?;

            let mut dead_members = Vec::new();
            for member in &members {
                // Pipeline both existence probes so one member costs one round trip.
                let session_exists: bool = self
                    .client
                    .exists(self.session_key(member))
                    .await
                    .map_err(|e| Error::StoreError {
                        detail: e.to_string(),
                    })?;
                if session_exists {
                    continue;
                }
                let retired_exists: bool = self
                    .client
                    .exists(self.retired_key(member))
                    .await
                    .map_err(|e| Error::StoreError {
                        detail: e.to_string(),
                    })?;
                if !retired_exists {
                    dead_members.push(member.clone());
                }
            }

            if !dead_members.is_empty() {
                let dead_count = dead_members.len();
                let srem_count: u64 =
                    self.client
                        .srem(&set_key, dead_members)
                        .await
                        .map_err(|e| Error::StoreError {
                            detail: e.to_string(),
                        })?;
                assert!(
                    srem_count <= dead_count as u64,
                    "SREM must not remove more members than were identified as dead, \
                     removed={srem_count} dead={dead_count}"
                );
                removed_members += srem_count;
            }

            // Valkey deletes a set with its last member. Deleting it here as well could
            // drop a session that was stored in the family meanwhile, which
            // revoking the family would then miss.
        }

        // Pass 2: reconcile the counter. INCR (on store) and DECR (on explicit revoke) never
        // account for natural TTL expiry, so the counter can only drift upward between
        // cleanups; recompute it here from a live SCAN of `{prefix}session:*` and SET it to
        // that exact count.
        let session_pattern = format!("{}session:*", self.key_prefix);
        let live_keys: Vec<Key> = self
            .client
            .scan_buffered(session_pattern.as_str(), Some(SCAN_BATCH_COUNT), None)
            .try_collect()
            .await
            .map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })?;
        let live_count = live_keys.len() as u64;

        // A sign-in or revocation may change the counter as soon as it is set,
        // so it is not read back: it is reconciled state, not an invariant.
        let active_sessions_key = self.active_sessions_key();
        self.client
            .set::<(), _, _>(&active_sessions_key, live_count, None, None, false)
            .await
            .map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })?;

        Ok(removed_members)
    }

    #[instrument(skip(self))]
    async fn revoke_all_user_sessions(&self, user_id: &str) -> Result<u64> {
        // The live half is one atomic script; nothing of this user is left
        // for a rotation to swap once it returns, so the retirement records
        // swept below are final.
        let deleted_count = self.revoke_live_user_sessions(user_id, "").await?;

        // The SR5 removal guarantee applied across all of the user's families:
        // their retained retirement records leave too. Retirement records are
        // keyed by hash with the owner stored inside, so the sweep scans this
        // prefix's `{prefix}retired:*` keys (bounded by the retention window's
        // steady-state size) and removes every record naming this user, plus
        // its family-set membership.
        let retired_pattern = format!("{}retired:*", self.key_prefix);
        let retired_keys: Vec<Key> = {
            use futures::stream::TryStreamExt;
            self.client
                .scan_buffered(retired_pattern.as_str(), Some(SCAN_BATCH_COUNT), None)
                .try_collect()
                .await
                .map_err(|e| Error::StoreError {
                    detail: e.to_string(),
                })?
        };
        for key in retired_keys {
            let key = key.as_str_lossy().into_owned();
            let fields: std::collections::HashMap<String, String> = self
                .client
                .hgetall(&key)
                .await
                .map_err(|e| Error::StoreError {
                    detail: e.to_string(),
                })?;
            if fields.get("user_id").map(String::as_str) != Some(user_id) {
                continue;
            }
            let record_hash = key
                .strip_prefix(&format!("{}retired:", self.key_prefix))
                .unwrap_or(&key)
                .to_string();
            let deleted: u64 = self.client.del(&key).await.map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })?;
            assert!(
                deleted <= 1,
                "DEL of a single key must return 0 or 1, got {deleted}"
            );
            if deleted == 1 {
                if let Some(family_id) = fields.get("family_id").filter(|f| !f.is_empty()) {
                    // The record is gone, so this no longer fails the
                    // revocation, and the sweep goes on to the user's other
                    // records (see `log_after_delete`).
                    Self::log_after_delete(
                        "remove the retirement record from its family's set",
                        self.remove_family_member(family_id, &record_hash).await,
                    );
                }
            }
        }

        // One session key per live generation, one live generation per family:
        // the keys that actually existed are the sessions removed.
        Ok(deleted_count)
    }

    /// The kind-filtered sibling of `revoke_all_user_sessions` (SR5 scoped to
    /// `session_kind`): one atomic [`REVOKE_USER_SESSIONS_SCRIPT`] inspects
    /// every session the user set names, deletes only the matching live
    /// keys, and unhooks only the matching hashes from the user and family
    /// sets; the counter is then decremented by what was actually deleted and
    /// `{prefix}retired:*` swept for this user's matching retirement records. A
    /// missing or expired key is skipped (never treated as a live
    /// `first_party` session); absent/empty `session_kind` reads as
    /// `FirstParty`, so legacy and pre-rotation rows match only `FirstParty`.
    #[instrument(skip(self))]
    async fn revoke_user_sessions_by_kind(
        &self,
        user_id: &str,
        session_kind: SessionKind,
    ) -> Result<u64> {
        assert!(
            !user_id.is_empty(),
            "revoke_user_sessions_by_kind: user_id must not be empty"
        );
        // The live half is one atomic script; no matching session is left
        // for a rotation to swap once it returns, so the matching retirement
        // records swept below are final.
        let deleted_count = self
            .revoke_live_user_sessions(user_id, session_kind.as_str())
            .await?;

        // The same removal guarantee for retained retirement records: sweep
        // this prefix's `{prefix}retired:*` keys and remove only records of
        // this user whose (defaulted) kind matches, plus their family-set
        // memberships.
        let retired_prefix = format!("{}retired:", self.key_prefix);
        let retired_pattern = format!("{retired_prefix}*");
        let retired_keys: Vec<Key> = {
            use futures::stream::TryStreamExt;
            self.client
                .scan_buffered(retired_pattern.as_str(), Some(SCAN_BATCH_COUNT), None)
                .try_collect()
                .await
                .map_err(|e| Error::StoreError {
                    detail: e.to_string(),
                })?
        };
        for key in retired_keys {
            let key = key.as_str_lossy().into_owned();
            let fields: std::collections::HashMap<String, String> = self
                .client
                .hgetall(&key)
                .await
                .map_err(|e| Error::StoreError {
                    detail: e.to_string(),
                })?;
            if fields.get("user_id").map(String::as_str) != Some(user_id) {
                continue;
            }
            if decode_session_kind(fields.get("session_kind"))? != session_kind {
                continue;
            }
            let record_hash = key
                .strip_prefix(&retired_prefix)
                .unwrap_or(&key)
                .to_string();
            let deleted: u64 = self.client.del(&key).await.map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })?;
            assert!(
                deleted <= 1,
                "DEL of a single key must return 0 or 1, got {deleted}"
            );
            if deleted == 1 {
                if let Some(family_id) = fields.get("family_id").filter(|f| !f.is_empty()) {
                    Self::log_after_delete(
                        "remove the retirement record from its family's set",
                        self.remove_family_member(family_id, &record_hash).await,
                    );
                }
            }
        }

        // One session key per live generation, one live generation per
        // family: the matching keys that actually existed are the sessions
        // removed.
        Ok(deleted_count)
    }

    /// One `EVAL` of [`UPDATE_SCOPES_SCRIPT`]: replace the live generation's
    /// `scopes` only while it is still live under `token_hash`, belongs to
    /// `family_id`, and carries exactly `expected_scopes`. The key's TTL is
    /// preserved.
    #[instrument(skip(self, token_hash, expected_scopes, new_scopes))]
    async fn update_session_scopes(
        &self,
        token_hash: &Secret<String>,
        family_id: &str,
        expected_scopes: &[String],
        new_scopes: &[String],
    ) -> Result<bool> {
        assert!(
            !token_hash.expose().is_empty(),
            "update_session_scopes: token_hash must not be empty"
        );
        let keys: Vec<String> = vec![self.session_key(token_hash.expose())];
        let args: Vec<String> = vec![
            family_id.to_string(),
            encode_scopes(expected_scopes)?,
            encode_scopes(new_scopes)?,
        ];
        let outcome: i64 = self
            .client
            .eval(UPDATE_SCOPES_SCRIPT, keys, args)
            .await
            .map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })?;
        match outcome {
            0 => Ok(false),
            1 => Ok(true),
            other => unreachable!("UPDATE_SCOPES_SCRIPT returns only 0 or 1; got {other}"),
        }
    }

    #[instrument(skip(self, key))]
    async fn put_single_use(&self, key: &str, expires_at: Timestamp) -> Result<bool> {
        assert!(!key.is_empty(), "single-use key must be non-empty");

        // A record whose expiry has passed is absent as soon as it is written,
        // so such a claim writes nothing. Like the other stores, it wins exactly
        // when no live record holds the key.
        let ttl = expires_at - Timestamp::now();
        if ttl <= SignedDuration::ZERO {
            let present: i64 = self
                .client
                .exists(self.single_use_key(key))
                .await
                .map_err(|e| Error::StoreError {
                    detail: e.to_string(),
                })?;
            return Ok(present == 0);
        }
        // Rounded up to the millisecond, so the key never expires before the
        // record does.
        let ttl_millis = i64::try_from((ttl.as_nanos() + 999_999) / 1_000_000).unwrap_or(i64::MAX);
        debug_assert!(ttl_millis >= 1);

        // SET … NX PX is one atomic server-side operation: it writes only when the key
        // is absent and arms the native TTL in the same breath, so a lost race leaves
        // no partial state and an unswept record can never outlive its expiry.
        let value = expires_at.to_rfc3339();
        let outcome: Option<String> = self
            .client
            .set(
                self.single_use_key(key),
                value,
                Some(Expiration::PX(ttl_millis)),
                Some(SetOptions::NX),
                false,
            )
            .await
            .map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })?;

        Ok(outcome.is_some())
    }

    #[instrument(skip(self, key))]
    async fn take_single_use(&self, key: &str) -> Result<bool> {
        assert!(!key.is_empty(), "single-use key must be non-empty");

        // GETDEL reads-and-removes atomically. The key carries the record's TTL, so any
        // value GETDEL returns is definitionally live — an expired record has already
        // been removed by the server, making expired indistinguishable from absent.
        let removed: Option<String> =
            self.client
                .getdel(self.single_use_key(key))
                .await
                .map_err(|e| Error::StoreError {
                    detail: e.to_string(),
                })?;

        debug_assert!(
            removed
                .as_deref()
                .map(|v| parse_rfc3339(v).is_ok())
                .unwrap_or(true),
            "a stored single-use value must be the RFC3339 expiry it was written with"
        );

        Ok(removed.is_some())
    }

    /// The key's TTL is the record's, so a key that exists is live.
    #[instrument(skip(self, key))]
    async fn single_use_exists(&self, key: &str) -> Result<bool> {
        assert!(!key.is_empty(), "single-use key must be non-empty");

        let present: i64 = self
            .client
            .exists(self.single_use_key(key))
            .await
            .map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })?;
        Ok(present == 1)
    }

    // ------------------------------------------------------------------
    // OAuth 2.1 transactions and authorization codes (contract: the
    // `SessionRepository` OA1–OA8 docs; conformance:
    // `oidc_exchange_test_utils::oauth21_contract`). Rows are JSON strings
    // under `{prefix}oauth_tx:{tx_id}` (TTL `expires_at - now`) and
    // `{prefix}oauth_code:{code_hash}` (TTL `retain_until - now`), both
    // floored at `OAUTH_TTL_MILLIS_MIN` and expiring natively; neither family
    // touches `{prefix}active_sessions`. Every conditional transition is one
    // `EVAL`'d script, so read-check-write is atomic server-side (OA3/OA4),
    // and every deadline is evaluated against the caller's `now` (OA2), never
    // against whether native expiry has fired. Spans record no argument
    // values beyond `tx_id`: digests never reach telemetry.
    // ------------------------------------------------------------------

    /// `SET … NX PX`: insert-only (OA6) and arms the native TTL in the same
    /// atomic step.
    #[instrument(skip_all, fields(tx_id = %tx.tx_id))]
    async fn put_auth_transaction(&self, tx: &AuthTransaction) -> Result<()> {
        assert!(!tx.tx_id.is_empty(), "transaction id must be non-empty");
        let ttl_millis = oauth_ttl_millis(tx.expires_at);
        debug_assert!(ttl_millis >= OAUTH_TTL_MILLIS_MIN);
        let outcome: Option<String> = self
            .client
            .set(
                self.oauth_tx_key(&tx.tx_id),
                encode_auth_tx(tx)?,
                Some(Expiration::PX(ttl_millis)),
                Some(SetOptions::NX),
                false,
            )
            .await
            .map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })?;
        if outcome.is_none() {
            return Err(Error::StoreError {
                detail: "auth transaction already exists".to_string(),
            });
        }
        Ok(())
    }

    /// One `EVAL` of [`OAUTH_CLAIM_SCRIPT`].
    #[instrument(skip_all, fields(tx_id = %tx_id))]
    async fn claim_auth_transaction_for_callback(
        &self,
        tx_id: &str,
        upstream_state_hash: &Secret<String>,
        now: Timestamp,
    ) -> Result<Option<AuthTransaction>> {
        let [now_s, now_ns] = epoch_args(now);
        let patch = serde_json::json!({
            "state": AuthTransactionState::Exchanging.as_str(),
        });
        let (status, row) = self
            .eval_oauth(
                OAUTH_CLAIM_SCRIPT,
                vec![self.oauth_tx_key(tx_id)],
                vec![
                    /* ARGV[1] */ upstream_state_hash.expose().clone(),
                    /* ARGV[2] */ now_s,
                    /* ARGV[3] */ now_ns,
                    /* ARGV[4] */ AuthTransactionState::PendingUpstream.as_str().to_string(),
                    /* ARGV[5] */ patch.to_string(),
                ],
            )
            .await?;
        match status {
            OAUTH_SCRIPT_REFUSED => Ok(None),
            1 => decode_auth_tx(&row).map(Some),
            other => Err(unexpected_script_status(
                "claim_auth_transaction_for_callback",
                other,
            )),
        }
    }

    /// One `EVAL` of [`OAUTH_AWAITING_CONSENT_SCRIPT`]; the key's TTL moves
    /// to the new `expires_at`.
    #[instrument(skip_all, fields(tx_id = %tx_id))]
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
        let [now_s, now_ns] = epoch_args(now);
        let mut patch = serde_json::Map::new();
        patch.insert(
            "state".to_string(),
            AuthTransactionState::AwaitingConsent.as_str().into(),
        );
        patch.insert("user_id".to_string(), user_id.into());
        patch.insert("email".to_string(), email.into());
        patch.insert("display_name".to_string(), display_name.into());
        patch.insert(
            "nonce_hash".to_string(),
            nonce_hash.expose().as_str().into(),
        );
        patch.insert("expires_at".to_string(), json_timestamp(expires_at));
        patch.insert(EXPIRES_AT_EPOCH_FIELD.to_string(), epoch_pair(expires_at));
        let applied: i64 = self
            .client
            .eval(
                OAUTH_AWAITING_CONSENT_SCRIPT,
                vec![self.oauth_tx_key(tx_id)],
                vec![
                    /* ARGV[1] */ now_s,
                    /* ARGV[2] */ now_ns,
                    /* ARGV[3] */ AuthTransactionState::Exchanging.as_str().to_string(),
                    /* ARGV[4] */ serde_json::Value::Object(patch).to_string(),
                    /* ARGV[5] */ oauth_ttl_millis(expires_at).to_string(),
                ],
            )
            .await
            .map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })?;
        match applied {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(unexpected_script_status(
                "set_auth_transaction_awaiting_consent",
                other,
            )),
        }
    }

    /// One `GET`: Valkey reads are strongly consistent with the last write
    /// on the same server (OA1).
    #[instrument(skip_all, fields(tx_id = %tx_id))]
    async fn get_auth_transaction(
        &self,
        tx_id: &str,
        now: Timestamp,
    ) -> Result<Option<AuthTransaction>> {
        let raw: Option<String> = self
            .client
            .get(self.oauth_tx_key(tx_id))
            .await
            .map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })?;
        let Some(raw) = raw else {
            return Ok(None);
        };
        let tx = decode_auth_tx(&raw)?;
        Ok(
            (tx.state == AuthTransactionState::AwaitingConsent && tx.expires_at > now)
                .then_some(tx),
        )
    }

    /// One `EVAL` of [`OAUTH_APPROVE_SCRIPT`].
    #[instrument(skip_all, fields(tx_id = %tx_id))]
    async fn approve_auth_transaction(
        &self,
        tx_id: &str,
        nonce_hash: &Secret<String>,
        code: &AuthorizationCode,
        now: Timestamp,
    ) -> Result<AuthTxDecisionResult> {
        assert!(
            !code.code_hash.expose().is_empty(),
            "authorization code hash must be non-empty"
        );
        let [now_s, now_ns] = epoch_args(now);
        let index_ttl_millis =
            oauth_ttl_millis(saturating_add(code.expires_at, AUTH_CODE_LOOKBACK_MAX));
        let (status, row) = self
            .eval_oauth(
                OAUTH_APPROVE_SCRIPT,
                vec![
                    self.oauth_tx_key(tx_id),
                    self.oauth_code_key(&code.code_hash),
                    self.user_codes_key(&code.user_id),
                ],
                vec![
                    /* ARGV[1] */ nonce_hash.expose().clone(),
                    /* ARGV[2] */ now_s,
                    /* ARGV[3] */ now_ns,
                    /* ARGV[4] */ AuthTransactionState::AwaitingConsent.as_str().to_string(),
                    /* ARGV[5] */ encode_auth_code(code)?,
                    /* ARGV[6] */ oauth_ttl_millis(code.retain_until).to_string(),
                    /* ARGV[7] */ code_index_member(code),
                    /* ARGV[8] */ (index_ttl_millis / 1_000 + 1).to_string(),
                    /* ARGV[9] */
                    saturating_add(now, -AUTH_CODE_LOOKBACK_MAX)
                        .as_second()
                        .to_string(),
                ],
            )
            .await?;
        match status {
            OAUTH_SCRIPT_REFUSED => Ok(AuthTxDecisionResult::NotFoundOrExpired),
            OAUTH_SCRIPT_NONCE_MISMATCH => Ok(AuthTxDecisionResult::NonceMismatch),
            OAUTH_SCRIPT_APPLIED => decode_auth_tx(&row).map(AuthTxDecisionResult::Applied),
            OAUTH_SCRIPT_CODE_EXISTS => Err(Error::StoreError {
                detail: "authorization code already exists".to_string(),
            }),
            other => Err(unexpected_script_status("approve_auth_transaction", other)),
        }
    }

    /// One `EVAL` of [`OAUTH_DENY_SCRIPT`].
    #[instrument(skip_all, fields(tx_id = %tx_id))]
    async fn deny_auth_transaction(
        &self,
        tx_id: &str,
        nonce_hash: &Secret<String>,
        now: Timestamp,
    ) -> Result<AuthTxDecisionResult> {
        let [now_s, now_ns] = epoch_args(now);
        let (status, row) = self
            .eval_oauth(
                OAUTH_DENY_SCRIPT,
                vec![self.oauth_tx_key(tx_id)],
                vec![
                    /* ARGV[1] */ nonce_hash.expose().clone(),
                    /* ARGV[2] */ now_s,
                    /* ARGV[3] */ now_ns,
                    /* ARGV[4] */ AuthTransactionState::AwaitingConsent.as_str().to_string(),
                ],
            )
            .await?;
        match status {
            OAUTH_SCRIPT_REFUSED => Ok(AuthTxDecisionResult::NotFoundOrExpired),
            OAUTH_SCRIPT_NONCE_MISMATCH => Ok(AuthTxDecisionResult::NonceMismatch),
            OAUTH_SCRIPT_APPLIED => decode_auth_tx(&row).map(AuthTxDecisionResult::Applied),
            other => Err(unexpected_script_status("deny_auth_transaction", other)),
        }
    }

    /// Unconditional `DEL` of the transaction key; never touches codes.
    #[instrument(skip_all, fields(tx_id = %tx_id))]
    async fn delete_auth_transaction(&self, tx_id: &str) -> Result<()> {
        self.client
            .del::<(), _>(self.oauth_tx_key(tx_id))
            .await
            .map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })
    }

    /// One `EVAL` of [`OAUTH_CONSUME_SCRIPT`]: redemption and replay
    /// classification in one atomic step; on redemption the key's TTL moves
    /// to `retain_until`.
    #[instrument(skip_all)]
    async fn consume_authorization_code(
        &self,
        code_hash: &Secret<String>,
        now: Timestamp,
        retain_until: Timestamp,
    ) -> Result<AuthCodeConsumeResult> {
        let [now_s, now_ns] = epoch_args(now);
        let mut patch = serde_json::Map::new();
        patch.insert("consumed_at".to_string(), json_timestamp(now));
        patch.insert("retain_until".to_string(), json_timestamp(retain_until));
        patch.insert(
            RETAIN_UNTIL_EPOCH_FIELD.to_string(),
            epoch_pair(retain_until),
        );
        let (status, row) = self
            .eval_oauth(
                OAUTH_CONSUME_SCRIPT,
                vec![self.oauth_code_key(code_hash)],
                vec![
                    /* ARGV[1] */ now_s,
                    /* ARGV[2] */ now_ns,
                    /* ARGV[3] */ serde_json::Value::Object(patch).to_string(),
                    /* ARGV[4] */ oauth_ttl_millis(retain_until).to_string(),
                ],
            )
            .await?;
        match status {
            OAUTH_SCRIPT_REFUSED => Ok(AuthCodeConsumeResult::NotFoundOrExpired),
            OAUTH_SCRIPT_CONSUMED => decode_auth_code(&row).map(AuthCodeConsumeResult::Consumed),
            OAUTH_SCRIPT_REPLAYED => {
                let code = decode_auth_code(&row)?;
                Ok(AuthCodeConsumeResult::AlreadyConsumed {
                    family_id: code.family_id,
                    user_id: code.user_id,
                    client_id: code.client_id,
                    resource: code.resource,
                    scopes: code.scopes,
                })
            }
            other => Err(unexpected_script_status(
                "consume_authorization_code",
                other,
            )),
        }
    }

    /// `SMEMBERS` of the user's code index, then one `GET` per code that the
    /// listing can want. Approval adds the member in the script that stores the
    /// code, so the index never lags behind (OA7).
    #[instrument(skip_all, fields(user_id = %user_id))]
    async fn list_authorization_codes(
        &self,
        user_id: &str,
        since: Timestamp,
    ) -> Result<Vec<AuthorizationCode>> {
        let members: Vec<String> = self
            .client
            .smembers(self.user_codes_key(user_id))
            .await
            .map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })?;
        let mut codes = Vec::new();
        for member in members {
            let (expires_at, code_hash) = member
                .split_once(':')
                .and_then(|(seconds, hash)| Some((seconds.parse::<i64>().ok()?, hash)))
                .ok_or_else(|| Error::StoreError {
                    detail: "malformed user_oauth_codes member".to_string(),
                })?;
            if expires_at < since.as_second() {
                continue;
            }
            let raw: Option<String> = self
                .client
                .get(self.oauth_code_key(&Secret::new(code_hash.to_string())))
                .await
                .map_err(|e| Error::StoreError {
                    detail: e.to_string(),
                })?;
            // Cancelled, or expired natively.
            let Some(raw) = raw else { continue };
            let code = decode_auth_code(&raw)?;
            if code.pending_since(since) {
                codes.push(code);
            }
        }
        Ok(codes)
    }

    /// One `EVAL` of [`OAUTH_CANCEL_SCRIPT`].
    #[instrument(skip_all)]
    async fn cancel_authorization_code(&self, code_hash: &Secret<String>) -> Result<bool> {
        self.eval_oauth_write(
            "cancel_authorization_code",
            OAUTH_CANCEL_SCRIPT,
            self.oauth_code_key(code_hash),
            Vec::new(),
        )
        .await
    }

    /// One `EVAL` of [`OAUTH_CODE_SCOPES_SCRIPT`].
    #[instrument(skip_all)]
    async fn update_authorization_code_scopes(
        &self,
        code_hash: &Secret<String>,
        expected_scopes: &[String],
        new_scopes: &[String],
    ) -> Result<bool> {
        let mut args = vec![serde_json::json!({ "scopes": new_scopes }).to_string()];
        args.extend_from_slice(expected_scopes);
        self.eval_oauth_write(
            "update_authorization_code_scopes",
            OAUTH_CODE_SCOPES_SCRIPT,
            self.oauth_code_key(code_hash),
            args,
        )
        .await
    }
}

// ---------------------------------------------------------------------------
// Integration tests (require a live Valkey/Redis)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::HashSet;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use tracing_subscriber::fmt::format::FmtSpan;
    use tracing_subscriber::layer::{Context, Layer};
    use tracing_subscriber::prelude::*;
    use tracing_subscriber::registry::LookupSpan;

    /// Reuse-retention window used by every test repository: one hour — short
    /// enough that deadline arithmetic stays inside a test's lifetime, and
    /// positive per the constructor's precondition.
    const TEST_REUSE_RETENTION_SECS: u64 = 3600;

    /// Env var carrying the Valkey/Redis URL used by the `#[ignore]`d tests below; defaults to
    /// a local server, matching how the DynamoDB tests default theirs.
    fn valkey_test_url() -> String {
        std::env::var("VALKEY_TEST_URL").unwrap_or_else(|_| "redis://localhost:6379".to_string())
    }

    /// Builds a repository against a unique `key_prefix` per call so concurrent/successive test
    /// runs never collide and self-clean (a fresh prefix has no pre-existing keys).
    async fn create_test_repo() -> ValkeySessionRepository {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let prefix = format!(
            "oidc_exchange_test:{}:{}:",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system clock before epoch")
                .as_nanos(),
        );
        let prefix = format!("{prefix}{n}:");

        ValkeySessionRepository::new(&valkey_test_url(), prefix, TEST_REUSE_RETENTION_SECS)
            .await
            .expect("connect to local Valkey (VALKEY_TEST_URL or redis://localhost:6379)")
    }

    fn sample_session(user_id: &str, hash: &str, ttl_seconds: i64) -> Session {
        let now = Timestamp::now();
        Session {
            user_id: user_id.to_string(),
            refresh_token_hash: Secret::new(hash.to_string()),
            family_id: "fam_0000000000000000000000000a".to_string(),
            generation: 0,
            provider: "google".to_string(),
            expires_at: now + SignedDuration::from_secs(ttl_seconds),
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
        }
    }

    #[tokio::test]
    #[ignore] // Requires a local Valkey: docker run -p 6379:6379 valkey/valkey:8-alpine
    async fn store_refresh_token_writes_ttld_hash_set_member_and_counter() {
        let repo = create_test_repo().await;
        let session = sample_session("usr_1", "hash_abc", 3600);

        repo.store_refresh_token(&session)
            .await
            .expect("store_refresh_token");

        let key = repo.session_key(session.refresh_token_hash.expose());
        let user_set_key = repo.user_sessions_key(&session.user_id);
        let counter_key = repo.active_sessions_key();

        let hash_ttl: i64 = repo.client.ttl(&key).await.expect("ttl on session hash");
        assert!(
            hash_ttl > 0 && hash_ttl <= 3600,
            "session hash TTL should be positive and bounded by the stored TTL, got {hash_ttl}"
        );

        let members: Vec<String> = repo
            .client
            .smembers(&user_set_key)
            .await
            .expect("smembers on user set");
        assert!(
            members.contains(session.refresh_token_hash.expose()),
            "user set should contain the stored session's hash"
        );

        let set_ttl: i64 = repo
            .client
            .ttl(&user_set_key)
            .await
            .expect("ttl on user set");
        assert!(
            set_ttl > 0 && set_ttl <= 3600,
            "user set TTL should be bumped to a positive value, got {set_ttl}"
        );

        let counter: u64 = repo.client.get(&counter_key).await.expect("get counter");
        assert_eq!(counter, 1, "counter should read 1 after one store");
    }

    #[tokio::test]
    #[ignore] // Requires a local Valkey: docker run -p 6379:6379 valkey/valkey:8-alpine
    async fn store_refresh_token_set_ttl_only_extends() {
        let repo = create_test_repo().await;
        let user_id = "usr_2";

        let long_session = sample_session(user_id, "hash_long", 3600);
        repo.store_refresh_token(&long_session)
            .await
            .expect("store long-lived session");

        let user_set_key = repo.user_sessions_key(user_id);
        let ttl_after_long: i64 = repo
            .client
            .ttl(&user_set_key)
            .await
            .expect("ttl after long-lived write");

        // A second store for the same user with a much shorter TTL must not shorten the
        // already-longer set TTL (EXPIRE ... GT is only-extend).
        let short_session = sample_session(user_id, "hash_short", 5);
        repo.store_refresh_token(&short_session)
            .await
            .expect("store short-lived session");

        let ttl_after_short: i64 = repo
            .client
            .ttl(&user_set_key)
            .await
            .expect("ttl after short-lived write");

        assert!(
            ttl_after_short > 5,
            "GT bump must not shorten the set TTL down to the shorter write's TTL, got {ttl_after_short}"
        );
        assert!(
            ttl_after_short <= ttl_after_long,
            "set TTL should never exceed the longest TTL ever applied (allowing for clock drift), \
             got before={ttl_after_long} after={ttl_after_short}"
        );

        let counter: u64 = repo
            .client
            .get(&repo.active_sessions_key())
            .await
            .expect("get counter");
        assert_eq!(counter, 2, "counter should read 2 after two stores");
    }

    #[tokio::test]
    #[ignore] // Requires a local Valkey: docker run -p 6379:6379 valkey/valkey:8-alpine
    async fn store_refresh_token_rejects_non_future_expiry() {
        let repo = create_test_repo().await;

        // expires_at at "now" (ttl_seconds == 0, below the floor of 1).
        let at_now = sample_session("usr_3", "hash_at_now", 0);
        let err = repo
            .store_refresh_token(&at_now)
            .await
            .expect_err("expires_at at now should be rejected");
        assert!(matches!(err, Error::StoreError { .. }));

        // expires_at in the past.
        let in_past = sample_session("usr_3", "hash_in_past", -60);
        let err = repo
            .store_refresh_token(&in_past)
            .await
            .expect_err("expires_at in the past should be rejected");
        assert!(matches!(err, Error::StoreError { .. }));

        let key = repo.session_key(at_now.refresh_token_hash.expose());
        let exists: bool = repo
            .client
            .exists(&key)
            .await
            .expect("exists on session hash");
        assert!(!exists, "rejected session must not create a hash key");

        let counter_key = repo.active_sessions_key();
        let counter_exists: bool = repo
            .client
            .exists(&counter_key)
            .await
            .expect("exists on counter key");
        assert!(
            !counter_exists,
            "rejected session must not increment (or create) the counter"
        );
    }

    #[tokio::test]
    #[ignore] // Requires a local Valkey: docker run -p 6379:6379 valkey/valkey:8-alpine
    async fn count_active_sessions_on_untouched_prefix_returns_zero() {
        let repo = create_test_repo().await;

        let count = repo
            .count_active_sessions()
            .await
            .expect("count_active_sessions on a prefix with no counter key");

        assert_eq!(
            count, 0,
            "a prefix nothing has ever been stored under should report 0, not error"
        );
        let counter_exists: bool = repo
            .client
            .exists(&repo.active_sessions_key())
            .await
            .expect("exists on counter key");
        assert!(
            !counter_exists,
            "an untouched prefix must not have created a counter key as a side effect"
        );
    }

    #[tokio::test]
    #[ignore] // Requires a local Valkey: docker run -p 6379:6379 valkey/valkey:8-alpine
    async fn revoke_session_decrements_counter_exactly_once() {
        let repo = create_test_repo().await;
        let session = sample_session("usr_revoke", "hash_revoke", 3600);

        repo.store_refresh_token(&session)
            .await
            .expect("store_refresh_token");
        assert_eq!(
            repo.count_active_sessions()
                .await
                .expect("count after store"),
            1,
            "counter should read 1 after one store"
        );

        repo.revoke_session(&session.refresh_token_hash)
            .await
            .expect("first revoke_session");
        let count_after_first_revoke = repo
            .count_active_sessions()
            .await
            .expect("count after first revoke");
        assert_eq!(
            count_after_first_revoke, 0,
            "counter should drop from 1 to 0 after the session is revoked"
        );

        let key = repo.session_key(session.refresh_token_hash.expose());
        let exists: bool = repo
            .client
            .exists(&key)
            .await
            .expect("exists on session hash after revoke");
        assert!(!exists, "revoked session hash key must be gone");

        // A second revoke of the same (already-gone) token must not double-decrement: DEL
        // returns 0 because the key no longer exists, so the counter must stay at 0.
        repo.revoke_session(&session.refresh_token_hash)
            .await
            .expect("second revoke_session on an already-revoked token");
        let count_after_second_revoke = repo
            .count_active_sessions()
            .await
            .expect("count after second revoke");
        assert_eq!(
            count_after_second_revoke, 0,
            "a repeated revoke of an already-deleted session must not decrement the counter again"
        );
    }

    #[tokio::test]
    #[ignore] // Requires a local Valkey: docker run -p 6379:6379 valkey/valkey:8-alpine
    async fn listing_skips_user_set_members_whose_session_is_gone() {
        let repo = create_test_repo().await;
        let user_id = "usr_list_stale";
        let kept = sample_session(user_id, "hash_list_kept", 3600);
        let gone = sample_session(user_id, "hash_list_gone", 3600);
        repo.store_refresh_token(&kept).await.expect("store kept");
        repo.store_refresh_token(&gone).await.expect("store gone");

        // Remove the hash but leave the user-set member, as natural TTL expiry does.
        repo.client
            .del::<(), _>(repo.session_key("hash_list_gone"))
            .await
            .expect("delete session hash");

        let listed = repo
            .list_live_sessions(user_id, Timestamp::now(), 50)
            .await
            .expect("list");
        assert_eq!(listed.len(), 1, "the stale set member is skipped");
        assert_eq!(listed[0].refresh_token_hash.expose(), "hash_list_kept");
    }

    #[tokio::test]
    #[ignore] // Requires a local Valkey: docker run -p 6379:6379 valkey/valkey:8-alpine
    async fn revoke_all_user_sessions_decrements_by_live_key_count() {
        let repo = create_test_repo().await;
        let user_id = "usr_revoke_all";

        let session_a = sample_session(user_id, "hash_all_a", 3600);
        let session_b = sample_session(user_id, "hash_all_b", 3600);
        let session_c = sample_session(user_id, "hash_all_c", 3600);
        repo.store_refresh_token(&session_a)
            .await
            .expect("store session a");
        repo.store_refresh_token(&session_b)
            .await
            .expect("store session b");
        repo.store_refresh_token(&session_c)
            .await
            .expect("store session c");
        assert_eq!(
            repo.count_active_sessions()
                .await
                .expect("count after 3 stores"),
            3,
            "counter should read 3 after three stores for the same user"
        );

        // Revoke one session individually first. revoke_session also SREMs the user set, so
        // after this the set holds exactly the two remaining live members (hash_all_b,
        // hash_all_c) — not all three with one stale.
        repo.revoke_session(&session_a.refresh_token_hash)
            .await
            .expect("revoke session a individually");
        assert_eq!(
            repo.count_active_sessions()
                .await
                .expect("count after single revoke"),
            2,
            "counter should read 2 after individually revoking one of three sessions"
        );

        // Delete session_b's hash directly through the client, bypassing revoke_session, so
        // the counter is NOT decremented for it. This leaves the user set naming a member
        // (hash_all_b) whose session key no longer exists — a stale member — while the
        // counter still reads 2 even though only one live key (session_c) remains. This
        // reproduces the exact drift revoke_all_user_sessions must handle: it must DECRBY
        // the counter by the number of keys its own DEL actually removed (1, for
        // session_c), not by the number of members read from the set (2).
        let deleted_directly: u64 = repo
            .client
            .del(repo.session_key("hash_all_b"))
            .await
            .expect("delete session_b's hash directly, bypassing revoke_session");
        assert_eq!(
            deleted_directly, 1,
            "the direct DEL of session_b's hash must have removed exactly one key"
        );
        assert_eq!(
            repo.count_active_sessions()
                .await
                .expect("count before revoke_all_user_sessions"),
            2,
            "the counter must still read 2: the direct DEL above bypassed revoke_session, so \
             it never decremented the counter, leaving it stale relative to the one truly \
             live key (session_c)"
        );

        repo.revoke_all_user_sessions(user_id)
            .await
            .expect("revoke_all_user_sessions");

        let count_after_revoke_all = repo
            .count_active_sessions()
            .await
            .expect("count after revoke_all_user_sessions");
        assert_eq!(
            count_after_revoke_all, 1,
            "counter should drop from 2 to 1: revoke_all_user_sessions read two members from \
             the set (hash_all_b, hash_all_c) but its DEL only actually removed one live key \
             (session_c, since session_b's hash was already gone), so it must DECRBY 1 — the \
             actual delete count — not DECRBY 2, the set-membership count"
        );

        let user_set_key = repo.user_sessions_key(user_id);
        let set_exists: bool = repo
            .client
            .exists(&user_set_key)
            .await
            .expect("exists on user set after revoke_all_user_sessions");
        assert!(
            !set_exists,
            "the user set itself must be deleted by revoke_all_user_sessions"
        );

        for hash in ["hash_all_a", "hash_all_b", "hash_all_c"] {
            let key = repo.session_key(hash);
            let exists: bool = repo
                .client
                .exists(&key)
                .await
                .expect("exists on session hash after revoke_all_user_sessions");
            assert!(
                !exists,
                "session hash {hash} must be gone after revoke_all_user_sessions"
            );
        }
    }

    #[tokio::test]
    #[ignore] // Requires a local Valkey: docker run -p 6379:6379 valkey/valkey:8-alpine
    async fn cleanup_expired_sessions_prunes_only_member_deletes_set_and_resets_counter() {
        let repo = create_test_repo().await;
        let user_id = "usr_cleanup_solo";

        // A 2s TTL (rather than the theoretical 1s floor) tolerates the sub-second delay
        // between computing `expires_at` here and `store_refresh_token` truncating it down
        // to whole seconds via `num_seconds()`, so the write is never spuriously rejected.
        let session = sample_session(user_id, "hash_cleanup_solo", 2);
        repo.store_refresh_token(&session)
            .await
            .expect("store short-lived session");

        let user_set_key = repo.user_sessions_key(user_id);
        // Extend the set's own TTL well beyond the session's short TTL so the set (with its
        // now-stale sole member) is still present when cleanup runs, decoupling this test
        // from a race against Valkey's own TTL expiry of the set itself.
        let _: bool = repo
            .client
            .expire(&user_set_key, 10, None)
            .await
            .expect("extend user set TTL for deterministic test setup");

        assert_eq!(
            repo.count_active_sessions()
                .await
                .expect("count after store"),
            1,
            "counter should read 1 after one store"
        );

        tokio::time::sleep(std::time::Duration::from_millis(2500)).await;

        let key = repo.session_key(session.refresh_token_hash.expose());
        let exists: bool = repo
            .client
            .exists(&key)
            .await
            .expect("exists on session hash after TTL expiry");
        assert!(!exists, "the short-TTL session hash must have expired");

        let set_exists_before: bool = repo
            .client
            .exists(&user_set_key)
            .await
            .expect("exists on user set before cleanup");
        assert!(
            set_exists_before,
            "the extended set TTL must have kept the set (with its stale member) alive"
        );

        // Natural TTL expiry never decrements the counter: it still over-reports the one
        // session that has since expired.
        assert_eq!(
            repo.count_active_sessions()
                .await
                .expect("count before cleanup"),
            1,
            "the counter must still read 1, drifted above the zero truly live sessions"
        );

        let removed = repo
            .cleanup_expired_sessions()
            .await
            .expect("cleanup_expired_sessions");
        assert_eq!(
            removed, 1,
            "cleanup should prune exactly the one stale user_sessions member"
        );

        let set_exists_after: bool = repo
            .client
            .exists(&user_set_key)
            .await
            .expect("exists on user set after cleanup");
        assert!(
            !set_exists_after,
            "the now-empty user_sessions set must be deleted by cleanup"
        );

        let counter_after = repo
            .count_active_sessions()
            .await
            .expect("count after cleanup");
        assert_eq!(
            counter_after, 0,
            "the reconciled counter must equal the zero live session keys, resetting the drift"
        );
    }

    /// Replace `key` with a list, so that every set or counter command on it
    /// fails with `WRONGTYPE`.
    async fn break_key(repo: &ValkeySessionRepository, key: &str) {
        let _: () = repo.client.del(key).await.expect("del");
        let _: () = repo
            .client
            .rpush(key, "not a set or a counter")
            .await
            .expect("rpush");
    }

    /// A revocation that has deleted the session reports success, even if the
    /// bookkeeping after the delete fails: the session is gone, and a client
    /// that is told otherwise retries and is answered as if its token were
    /// unknown. The counter is repaired by the next cleanup.
    #[tokio::test]
    #[ignore] // Requires a local Valkey: docker run -p 6379:6379 valkey/valkey:8-alpine
    async fn a_revocation_that_deleted_the_session_succeeds() {
        let repo = create_test_repo().await;
        let user = "usr_revoked_with_broken_bookkeeping";
        let user_set = repo.user_sessions_key(user);
        let counter = repo.active_sessions_key();
        let hash = |case: usize| format!("hash_broken_bookkeeping_{case}");
        let fresh = async |case: usize| {
            let session = sample_session(user, &hash(case), 600);
            repo.store_refresh_token(&session).await.expect("store");
            session.refresh_token_hash
        };

        for (case, broken) in [counter.clone(), user_set.clone()].iter().enumerate() {
            let token_hash = fresh(case).await;
            break_key(&repo, broken).await;
            let revoked = repo.revoke_session(&token_hash).await;
            assert!(matches!(revoked, Ok(true)), "{broken}: {revoked:?}");
            let found = repo.get_session_by_refresh_token(&token_hash).await;
            assert!(matches!(found, Ok(None)), "{broken}: {found:?}");
            let _: () = repo.client.del(broken).await.expect("repair");
        }

        fresh(2).await;
        break_key(&repo, &counter).await;
        let revoked = repo
            .revoke_family(user, "fam_0000000000000000000000000a")
            .await;
        assert!(matches!(revoked, Ok(1)), "{revoked:?}");
        let _: () = repo.client.del(&counter).await.expect("repair");

        fresh(3).await;
        break_key(&repo, &counter).await;
        let revoked = repo.revoke_all_user_sessions(user).await;
        assert!(matches!(revoked, Ok(1)), "{revoked:?}");
        let live = repo
            .list_live_sessions(user, Timestamp::now(), usize::MAX)
            .await;
        assert!(live.expect("list").is_empty());

        repo.cleanup_expired_sessions().await.expect("cleanup");
        assert_eq!(repo.count_active_sessions().await.expect("count"), 0);
        cleanup_prefix(&repo).await;
    }

    /// The bulk revocations also delete the user's retirement records. Once
    /// one is deleted, failing to take it out of its family's set does not
    /// fail the revocation, and does not stop it before the user's other
    /// records.
    #[tokio::test]
    #[ignore] // Requires a local Valkey: docker run -p 6379:6379 valkey/valkey:8-alpine
    async fn a_bulk_revocation_that_deleted_a_retirement_record_succeeds() {
        let repo = create_test_repo().await;
        let user = "usr_bulk_with_broken_family_set";

        for by_kind in [false, true] {
            // Two families, each left with only a retirement record, and each
            // with a family set that refuses `SREM`.
            let chains = [0, 1].map(|n| {
                family_chain(
                    "valkey:bulk-broken-family",
                    n + 2 * usize::from(by_kind),
                    user,
                )
            });
            for chain in &chains {
                repo.store_refresh_token(&chain.gen0).await.expect("store");
                let rotated = repo
                    .rotate_refresh_token(chain.gen0.refresh_token_hash.expose(), &chain.gen1)
                    .await
                    .expect("rotate");
                assert!(rotated);
                let ended = repo.revoke_session(&chain.gen1.refresh_token_hash).await;
                assert!(matches!(ended, Ok(true)), "{ended:?}");
                break_key(&repo, &repo.family_key(&chain.family_id)).await;
            }

            let revoked = if by_kind {
                repo.revoke_user_sessions_by_kind(user, SessionKind::FirstParty)
                    .await
            } else {
                repo.revoke_all_user_sessions(user).await
            };
            assert!(matches!(revoked, Ok(0)), "by_kind={by_kind}: {revoked:?}");
            for chain in &chains {
                let record = repo
                    .get_retired_record(chain.gen0.refresh_token_hash.expose())
                    .await
                    .expect("read");
                assert!(record.is_none(), "by_kind={by_kind}: a record was left");
                let _: () = repo
                    .client
                    .del(repo.family_key(&chain.family_id))
                    .await
                    .expect("repair");
            }
        }
        cleanup_prefix(&repo).await;
    }

    /// A session is stored in a family while the cleanup prunes that family's
    /// set of an expired member. Revoking the family afterwards must still end
    /// the session: the cleanup must not drop the set once it looked empty.
    #[tokio::test]
    #[ignore] // Requires a local Valkey: docker run -p 6379:6379 valkey/valkey:8-alpine
    async fn a_session_stored_during_cleanup_stays_in_its_family() {
        let repo = create_test_repo().await;
        let family = "fam_0000000000000000000000000a";
        for round in 0..24_usize {
            let _: () = repo
                .client
                .sadd(repo.family_key(family), "hash_of_an_expired_session")
                .await
                .expect("seed a family set that only names an expired session");

            let user = format!("usr_cleanup_family_{round}");
            let hash = format!("hash_family_{round}");
            let sign_in = async {
                for _ in 0..round % 12 {
                    repo.count_active_sessions().await.expect("round trip");
                }
                repo.store_refresh_token(&sample_session(&user, &hash, 60))
                    .await
            };
            let (cleaned, stored) = tokio::join!(repo.cleanup_expired_sessions(), sign_in);
            cleaned.expect("cleanup");
            stored.expect("store");

            let revoked = repo.revoke_family(&user, family).await.expect("revoke");
            let found = repo
                .get_session_by_refresh_token(&Secret::new(hash))
                .await
                .expect("read");
            assert!(
                found.is_none(),
                "round {round}: the session outlived its family"
            );
            assert_eq!(revoked, 1, "round {round}");
        }
        cleanup_prefix(&repo).await;
    }

    /// A user whose sessions have all expired signs in while the cleanup is
    /// emptying their set, or while it resets the session counter. The set
    /// must still name the new session afterwards: otherwise no listing finds
    /// it and no bulk revocation ends it. And the cleanup must not fail
    /// because the counter changed after it reset it.
    #[tokio::test]
    #[ignore] // Requires a local Valkey: docker run -p 6379:6379 valkey/valkey:8-alpine
    async fn a_sign_in_during_cleanup_stays_listed() {
        let repo = create_test_repo().await;
        for round in 0..48_usize {
            let user = format!("usr_cleanup_sign_in_{round}");
            let _: () = repo
                .client
                .sadd(repo.user_sessions_key(&user), "hash_of_an_expired_session")
                .await
                .expect("seed a set that only names an expired session");

            // Both sides share one connection and advance one round trip at a
            // time, so this places the sign-in after each step of the cleanup.
            let sign_in = async {
                for _ in 0..round % 12 {
                    repo.count_active_sessions().await.expect("round trip");
                }
                repo.store_refresh_token(&sample_session(&user, &format!("hash_{round}"), 60))
                    .await
            };
            let (cleaned, stored) = tokio::join!(repo.cleanup_expired_sessions(), sign_in);
            cleaned.expect("cleanup");
            stored.expect("store");

            assert_eq!(
                repo.list_live_sessions(&user, Timestamp::now(), usize::MAX)
                    .await
                    .expect("list")
                    .len(),
                1,
                "round {round}: the new session must be listed"
            );
            repo.revoke_all_user_sessions(&user).await.expect("reset");
        }
        cleanup_prefix(&repo).await;
    }

    #[tokio::test]
    #[ignore] // Requires a local Valkey: docker run -p 6379:6379 valkey/valkey:8-alpine
    async fn cleanup_expired_sessions_with_no_dead_members_returns_zero_and_matches_live_count() {
        let repo = create_test_repo().await;
        let user_id = "usr_cleanup_clean";

        let session = sample_session(user_id, "hash_cleanup_clean", 3600);
        repo.store_refresh_token(&session)
            .await
            .expect("store live session");

        let removed = repo
            .cleanup_expired_sessions()
            .await
            .expect("cleanup_expired_sessions over a clean prefix");
        assert_eq!(
            removed, 0,
            "cleanup over a prefix with no dead members must return 0"
        );

        let user_set_key = repo.user_sessions_key(user_id);
        let members: Vec<String> = repo
            .client
            .smembers(&user_set_key)
            .await
            .expect("smembers on user set after cleanup");
        assert!(
            members.contains(session.refresh_token_hash.expose()),
            "the live member must be untouched by cleanup"
        );

        let counter_after = repo
            .count_active_sessions()
            .await
            .expect("count after cleanup");
        assert_eq!(
            counter_after, 1,
            "the counter must equal the live-key count (1) after cleanup with no drift"
        );
    }

    // -----------------------------------------------------------------------
    // Rotation, reuse detection, and counter clamping (task 05)
    // -----------------------------------------------------------------------

    use oidc_exchange_test_utils::refresh_contract;
    use oidc_exchange_test_utils::session_contract::{self, family_chain, fixture_family_id};
    use oidc_exchange_test_utils::user_status_contract;
    use oidc_exchange_test_utils::{grace_contract, revoke_contract, MockRepository};

    /// Users in SQLite, sessions in Valkey.
    #[tokio::test]
    #[ignore] // Requires a local Valkey: docker run -p 6379:6379 valkey/valkey:8-alpine
    async fn overlapped_sign_in_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("users.sqlite3");
        let pool = crate::sqlite::create_pool(path.to_str().expect("utf8 path"))
            .await
            .expect("open SQLite");
        let users = crate::sqlite::SqliteRepository::new(pool, TEST_REUSE_RETENTION_SECS);
        user_status_contract::assert_overlapped_sign_in_is_refused(users, create_test_repo().await)
            .await;
    }

    /// Users in SQLite, sessions in Valkey.
    #[tokio::test]
    #[ignore] // Requires a local Valkey: docker run -p 6379:6379 valkey/valkey:8-alpine
    async fn stopped_deletion_can_be_finished() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("users.sqlite3");
        let pool = crate::sqlite::create_pool(path.to_str().expect("utf8 path"))
            .await
            .expect("open SQLite");
        let users = crate::sqlite::SqliteRepository::new(pool, TEST_REUSE_RETENTION_SECS);
        let sessions = create_test_repo().await;
        user_status_contract::assert_stopped_deletion_can_be_finished(users, sessions).await;
    }

    /// Users in SQLite, sessions in Valkey.
    #[tokio::test]
    #[ignore] // Requires a local Valkey: docker run -p 6379:6379 valkey/valkey:8-alpine
    async fn overtaken_refresh_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("users.sqlite3");
        let pool = crate::sqlite::create_pool(path.to_str().expect("utf8 path"))
            .await
            .expect("open SQLite");
        let users =
            || crate::sqlite::SqliteRepository::new(pool.clone(), TEST_REUSE_RETENTION_SECS);
        refresh_contract::assert_overtaken_refresh_is_refused(users, create_test_repo().await)
            .await;
    }

    /// The full SR1–SR5 shared suite against the Valkey store. One tag
    /// namespaces every fixture under one key prefix.
    #[tokio::test]
    #[ignore] // Requires a local Valkey: docker run -p 6379:6379 valkey/valkey:8-alpine
    async fn valkey_session_store_meets_sr1_through_sr5() {
        let repo = create_test_repo().await;
        session_contract::assert_full_conformance(&repo, "valkey-session-conformance").await;

        // Self-clean: drop the prefix this suite created.
        let pattern = format!("{}*", repo.key_prefix);
        let keys: Vec<Key> = {
            use futures::stream::TryStreamExt;
            repo.client
                .scan_buffered(pattern.as_str(), Some(SCAN_BATCH_COUNT), None)
                .try_collect()
                .await
                .expect("scan own prefix for cleanup")
        };
        if !keys.is_empty() {
            repo.client
                .del::<(), _>(keys)
                .await
                .expect("delete own prefix");
        }
    }

    /// A second connection to the keys of `repo`, for what outlives it.
    async fn same_prefix(repo: &ValkeySessionRepository) -> ValkeySessionRepository {
        ValkeySessionRepository::new(
            &valkey_test_url(),
            repo.key_prefix.clone(),
            TEST_REUSE_RETENTION_SECS,
        )
        .await
        .expect("connect again")
    }

    #[tokio::test]
    #[ignore] // Requires a local Valkey: docker run -p 6379:6379 valkey/valkey:8-alpine
    async fn sign_out_ends_a_session_that_is_being_refreshed() {
        let repo = create_test_repo().await;
        let users = MockRepository::new();
        revoke_contract::assert_sign_out_ends_a_session_that_is_being_refreshed(
            users,
            same_prefix(&repo).await,
        )
        .await;
        cleanup_prefix(&repo).await;
    }

    #[tokio::test]
    #[ignore] // Requires a local Valkey: docker run -p 6379:6379 valkey/valkey:8-alpine
    async fn a_replaced_token_works_in_its_grace_period() {
        let repo = create_test_repo().await;
        let users = MockRepository::new();
        grace_contract::assert_a_replaced_token_works_in_its_grace_period(
            users,
            same_prefix(&repo).await,
        )
        .await;
        cleanup_prefix(&repo).await;
    }

    #[tokio::test]
    #[ignore] // Requires a local Valkey: docker run -p 6379:6379 valkey/valkey:8-alpine
    async fn a_replaced_token_is_reuse_after_its_grace_period() {
        let repo = create_test_repo().await;
        let users = MockRepository::new();
        grace_contract::assert_a_replaced_token_is_reuse_after_its_grace_period(
            users,
            same_prefix(&repo).await,
        )
        .await;
        cleanup_prefix(&repo).await;
    }

    #[tokio::test]
    #[ignore] // Requires a local Valkey: docker run -p 6379:6379 valkey/valkey:8-alpine
    async fn sign_out_ends_a_session_from_before_rotation() {
        let repo = create_test_repo().await;
        let users = MockRepository::new();
        let user = revoke_contract::create_user(&users).await;
        revoke_contract::store_pre_rotation_sessions(&repo, &user).await;
        revoke_contract::assert_sign_out_ends_a_session_from_before_rotation(
            users,
            same_prefix(&repo).await,
        )
        .await;
        cleanup_prefix(&repo).await;
    }

    /// The full OAuth 2.1 persistence suite (OA1–OA8) against the Valkey
    /// store, with native-TTL reclamation in place of the sweep. A fresh key
    /// prefix per run keeps re-runs independent (fixture ids derive from the
    /// tag alone).
    #[tokio::test]
    #[ignore] // Requires a local Valkey: docker run -p 6379:6379 valkey/valkey:8-alpine
    async fn valkey_oauth21_store_meets_oa1_through_oa8() {
        let repo = create_test_repo().await;
        oidc_exchange_test_utils::oauth21_contract::assert_full_oauth21_conformance_native_expiry(
            &repo,
            "valkey-oauth21-conformance",
        )
        .await;
        cleanup_prefix(&repo).await;
    }

    /// A user's code index expires on its own, some time after the last code in
    /// it could matter; until then an approval drops the members that no longer
    /// do, and the sweep leaves the index alone.
    #[tokio::test]
    #[ignore] // Requires a local Valkey: docker run -p 6379:6379 valkey/valkey:8-alpine
    async fn the_code_index_is_pruned_and_expires() {
        use oidc_exchange_test_utils::oauth21_contract as oauth;

        let repo = create_test_repo().await;
        let tag = "valkey-code-index";
        let index = repo.user_codes_key(&oauth::fixture_oauth_user_id(tag));
        let base = oauth::oauth21_base_instant();
        let lookback = AUTH_CODE_LOOKBACK_MAX;
        let members = async || -> HashSet<String> {
            repo.client.smembers(&index).await.expect("SMEMBERS probe")
        };
        let ttl = async || -> i64 { repo.client.ttl(&index).await.expect("TTL probe") };

        let first = oauth::approved_code(&repo, tag, "first", base).await;
        let first_ttl = ttl().await;
        let wanted = lookback.as_secs() + oauth::FIXTURE_CODE_TTL_SECS;
        assert!(
            (wanted - 5..=wanted + 1).contains(&first_ttl),
            "TTL={first_ttl}"
        );
        repo.cleanup_expired_sessions().await.expect("sweep");
        assert_eq!(members().await, HashSet::from([code_index_member(&first)]));

        // An approval from an instance whose clock is behind does not shorten
        // the index's life.
        let earlier = base - SignedDuration::from_mins(30);
        let second = oauth::approved_code(&repo, tag, "second", earlier).await;
        assert!(ttl().await > first_ttl - 5);
        assert_eq!(members().await.len(), 2);

        // Now out of every listing's reach: the older code but not the newer.
        let later = first.expires_at + lookback;
        let third = oauth::approved_code(&repo, tag, "third", later).await;
        assert!(second.expires_at < first.expires_at);
        assert_eq!(
            members().await,
            HashSet::from([code_index_member(&first), code_index_member(&third)])
        );
        cleanup_prefix(&repo).await;
    }

    /// A user's code index that names a member the approval cannot date, such
    /// as one written by hand or before 1970, does not make approvals fail:
    /// the approval drops it with the expired members and stores the code.
    /// That covers every member the listing would refuse, so the index can be
    /// listed afterwards.
    #[tokio::test]
    #[ignore] // Requires a local Valkey: docker run -p 6379:6379 valkey/valkey:8-alpine
    async fn an_undatable_code_index_member_does_not_stop_an_approval() {
        use oidc_exchange_test_utils::oauth21_contract as oauth;

        let repo = create_test_repo().await;
        let tag = "valkey-undatable-member";
        let base = oauth::oauth21_base_instant();
        let index = repo.user_codes_key(&oauth::fixture_oauth_user_id(tag));
        let _: () = repo
            .client
            .sadd(
                &index,
                vec![
                    "not-a-date:hash",
                    "-5:hash_from_before_1970",
                    // Far in the future by their leading digits, but not
                    // members the listing can read.
                    "99999999999x:hash_after_a_number_and_more",
                    "99999999999",
                ],
            )
            .await
            .expect("seed the index");

        let tx = oauth::seed_awaiting_consent(&repo, tag, "approve", base).await;
        let code = oauth::fixture_code(&format!("{tag}:approve"), &tx, base);
        let outcome = repo
            .approve_auth_transaction(&tx.tx_id, &oauth::fixture_nonce_hash(&tx), &code, base)
            .await;
        assert!(
            matches!(outcome, Ok(AuthTxDecisionResult::Applied(_))),
            "{outcome:?}"
        );
        let listed = repo
            .list_authorization_codes(&code.user_id, base)
            .await
            .expect("the index can be listed again");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].code_hash.expose(), code.code_hash.expose());
        cleanup_prefix(&repo).await;
    }

    /// Valkey-specific OAuth 2.1 storage shape: each key family carries a
    /// native TTL tracking its deadline (kept on claim, moved on entering
    /// consent and on redemption, floored at 1s for an already-expired row),
    /// neither touches `{prefix}active_sessions`, and rows re-encoded by the
    /// Lua scripts (`cjson`) still decode exactly — including an empty
    /// `scopes` array and non-ASCII / `/`-bearing strings.
    #[tokio::test]
    #[ignore] // Requires a local Valkey: docker run -p 6379:6379 valkey/valkey:8-alpine
    async fn oauth_keys_carry_native_ttls_and_survive_script_reencoding() {
        use oidc_exchange_test_utils::oauth21_contract as oauth;

        let repo = create_test_repo().await;
        let tag = "valkey-oauth-shape";
        let base = oauth::oauth21_base_instant();
        let pttl = |key: String| {
            let client = repo.client.clone();
            async move { client.pttl::<i64, _>(key).await.expect("PTTL probe") }
        };

        let mut tx = oauth::pending_transaction(tag, "shape", base);
        tx.client_name = "Clïent / Ünïcode".to_string();
        let tx_key = repo.oauth_tx_key(&tx.tx_id);
        repo.put_auth_transaction(&tx).await.expect("put");
        let put_ttl = pttl(tx_key.clone()).await;
        assert!(
            put_ttl > 0 && put_ttl <= oauth::FIXTURE_TX_TTL_SECS * 1_000,
            "the transaction key must expire with expires_at, PTTL={put_ttl}"
        );

        repo.claim_auth_transaction_for_callback(&tx.tx_id, &tx.upstream_state_hash, base)
            .await
            .expect("claim")
            .expect("fresh transaction claims");
        let claimed_ttl = pttl(tx_key.clone()).await;
        assert!(
            claimed_ttl > 0 && claimed_ttl <= put_ttl,
            "a claim keeps the key's TTL, PTTL={claimed_ttl}"
        );

        let nonce_hash = oauth::fixture_nonce_hash(&tx);
        let consent_deadline = base + SignedDuration::from_secs(oauth::FIXTURE_CONSENT_TTL_SECS);
        assert!(repo
            .set_auth_transaction_awaiting_consent(
                &tx.tx_id,
                &oauth::fixture_oauth_user_id(tag),
                Some("ü@example.com"),
                None,
                &nonce_hash,
                consent_deadline,
                base,
            )
            .await
            .expect("awaiting consent"));
        let consent_ttl = pttl(tx_key.clone()).await;
        assert!(
            consent_ttl > oauth::FIXTURE_TX_TTL_SECS * 1_000,
            "entering consent moves the TTL to the new expires_at, PTTL={consent_ttl}"
        );
        let stored = repo
            .get_auth_transaction(&tx.tx_id, base)
            .await
            .expect("get")
            .expect("awaiting consent is readable");
        assert_eq!(stored.client_name, "Clïent / Ünïcode");
        assert_eq!(stored.email.as_deref(), Some("ü@example.com"));
        assert_eq!(stored.display_name, None);

        let mut code = oauth::fixture_code(&format!("{tag}:code"), &stored, base);
        code.scopes = Vec::new();
        let code_key = repo.oauth_code_key(&code.code_hash);
        assert!(matches!(
            repo.approve_auth_transaction(&tx.tx_id, &nonce_hash, &code, base)
                .await
                .expect("approve"),
            AuthTxDecisionResult::Applied(_)
        ));
        let exists: bool = repo.client.exists(&tx_key).await.expect("exists probe");
        assert!(!exists, "approval deletes the transaction key");
        let code_ttl = pttl(code_key.clone()).await;
        assert!(
            code_ttl > 0 && code_ttl <= oauth::FIXTURE_CODE_TTL_SECS * 1_000,
            "the code key expires with retain_until, PTTL={code_ttl}"
        );

        let retain_until = base + SignedDuration::from_secs(oauth::FIXTURE_RETAIN_SECS);
        let mut expected = code.clone();
        expected.consumed_at = Some(base);
        expected.retain_until = retain_until;
        assert_eq!(
            repo.consume_authorization_code(&code.code_hash, base, retain_until)
                .await
                .expect("consume"),
            AuthCodeConsumeResult::Consumed(expected),
            "the script-rewritten code (empty scopes included) decodes exactly"
        );
        let retained_ttl = pttl(code_key).await;
        assert!(
            retained_ttl > oauth::FIXTURE_CODE_TTL_SECS * 1_000,
            "redemption moves the TTL to retain_until, PTTL={retained_ttl}"
        );
        assert_eq!(
            repo.consume_authorization_code(&code.code_hash, base, retain_until)
                .await
                .expect("replay"),
            AuthCodeConsumeResult::AlreadyConsumed {
                family_id: code.family_id.clone(),
                user_id: code.user_id.clone(),
                client_id: code.client_id.clone(),
                resource: code.resource.clone(),
                scopes: Vec::new(),
            }
        );

        let mut expired = oauth::pending_transaction(tag, "expired", base);
        expired.expires_at = base - SignedDuration::from_secs(60);
        repo.put_auth_transaction(&expired)
            .await
            .expect("an already-expired transaction is legal storage state");
        let floor_ttl = pttl(repo.oauth_tx_key(&expired.tx_id)).await;
        assert!(
            floor_ttl > 0 && floor_ttl <= OAUTH_TTL_MILLIS_MIN,
            "an already-expired row gets the 1s floor, never an immortal key, PTTL={floor_ttl}"
        );

        let counter: Option<i64> = repo
            .client
            .get(repo.active_sessions_key())
            .await
            .expect("counter probe");
        assert_eq!(counter, None, "OAuth 2.1 keys never touch active_sessions");

        cleanup_prefix(&repo).await;
    }

    /// A legacy row's first redemption swaps atomically but writes no
    /// retirement record — there is no prior generation to detect reuse
    /// against — and the presented hash reads Unknown afterwards. The
    /// honest-count probe: revoking the replacement's family afterwards
    /// removes exactly one entry (the replacement itself); a stray retirement
    /// record would make it two.
    #[tokio::test]
    #[ignore] // Requires a local Valkey: docker run -p 6379:6379 valkey/valkey:8-alpine
    async fn legacy_row_first_redemption_swaps_without_retirement_record() {
        let repo = create_test_repo().await;
        let legacy_hash = session_contract::fixture_hash("valkey-legacy:first-redemption");

        let mut legacy = sample_session("usr_legacy", &legacy_hash, 3600);
        legacy.family_id = String::new();
        repo.store_refresh_token(&legacy)
            .await
            .expect("store legacy row");

        match repo
            .resolve_refresh_token(&legacy_hash)
            .await
            .expect("resolve legacy")
        {
            RefreshResolution::Live(session) => {
                assert_eq!(session.family_id, "", "sentinel family on read");
                assert_eq!(session.generation, 0);
                assert_eq!(session.rotated_at, None);
            }
            other => panic!("the stored legacy row must resolve Live, got {other:?}"),
        }

        let new_family = fixture_family_id("valkey-legacy:new-fam");
        assert!(is_valid_family_id(&new_family));
        let replacement = Session {
            refresh_token_hash: Secret::new(format!("{legacy_hash}-next")),
            family_id: new_family.clone(),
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

        // No retired key was written...
        let retired_exists: bool = repo
            .client
            .exists(repo.retired_key(&legacy_hash))
            .await
            .expect("exists on retired key");
        assert!(
            !retired_exists,
            "a legacy swap must not write a retirement record"
        );

        // ...proven again through the honest count: the new family holds
        // exactly one removable thing (the replacement itself).
        let revoked = repo
            .revoke_family("usr_legacy", &new_family)
            .await
            .expect("revoke new family");
        assert_eq!(
            revoked, 1,
            "only the replacement may exist for the new family"
        );

        cleanup_prefix(&repo).await;
    }

    /// Negative space: a losing CAS against a missing live generation writes
    /// nothing at all.
    #[tokio::test]
    #[ignore] // Requires a local Valkey: docker run -p 6379:6379 valkey/valkey:8-alpine
    async fn legacy_row_failed_cas_leaves_store_untouched() {
        let repo = create_test_repo().await;
        let legacy_hash = session_contract::fixture_hash("valkey-legacy:cas-failure");

        let mut legacy = sample_session("usr_legacy", &legacy_hash, 3600);
        legacy.family_id = String::new();
        repo.store_refresh_token(&legacy)
            .await
            .expect("store legacy row");

        let replacement = Session {
            refresh_token_hash: Secret::new(format!("{legacy_hash}-next")),
            family_id: fixture_family_id("valkey-legacy:cas-fam"),
            ..legacy.clone()
        };

        let won = repo
            .rotate_refresh_token("no-such-live-hash", &replacement)
            .await
            .expect("rotation against an unknown live hash");
        assert!(!won, "a missing live generation must lose the CAS");
        assert_eq!(
            repo.resolve_refresh_token(&legacy_hash)
                .await
                .expect("resolve legacy"),
            RefreshResolution::Live(legacy.clone()),
            "the legacy row must survive the lost race"
        );
        assert_eq!(
            repo.resolve_refresh_token(replacement.refresh_token_hash.expose())
                .await
                .expect("resolve loser's proposal"),
            RefreshResolution::Unknown,
            "the loser's replacement must never be installed"
        );

        cleanup_prefix(&repo).await;
    }

    /// A winning rotation writes every effect atomically: retirement record,
    /// successor pointer, family membership for both generations, and user-set
    /// membership for the replacement.
    #[tokio::test]
    #[ignore] // Requires a local Valkey: docker run -p 6379:6379 valkey/valkey:8-alpine
    async fn rotation_writes_retired_record_and_both_set_memberships() {
        let repo = create_test_repo().await;
        let chain = family_chain("valkey:rotate-effects", 0, "usr_rotate_effects");
        repo.store_refresh_token(&chain.gen0)
            .await
            .expect("store gen0");

        let won = repo
            .rotate_refresh_token(chain.gen0.refresh_token_hash.expose(), &chain.gen1)
            .await
            .expect("rotate");
        assert!(won, "uncontended rotation must win");

        // Retirement record readable immediately (SR4) with the right shape.
        match repo
            .resolve_refresh_token(chain.gen0.refresh_token_hash.expose())
            .await
            .expect("resolve presented hash")
        {
            RefreshResolution::Superseded { live, .. } => {
                assert!(live.refresh_token_hash == chain.gen1.refresh_token_hash);
            }
            other => panic!("presented hash must resolve Superseded, got {other:?}"),
        }
        let record = repo
            .get_retired_record(chain.gen0.refresh_token_hash.expose())
            .await
            .expect("read retired record")
            .expect("retirement record must exist");
        assert!(record.successor_hash == *chain.gen1.refresh_token_hash.expose());
        assert_eq!(record.family_id, chain.family_id);
        assert_eq!(record.user_id, "usr_rotate_effects");
        assert!(
            record.expires_at > record.retired_at,
            "the retention deadline must lie strictly after the retirement instant"
        );
        assert!(
            record.expires_at <= chain.gen0.expires_at,
            "no record may outlive its family"
        );

        // Family set holds both generations; user set holds only the live one.
        let family_members: Vec<String> = repo
            .client
            .smembers(repo.family_key(&chain.family_id))
            .await
            .expect("smembers family set");
        assert!(family_members.contains(chain.gen0.refresh_token_hash.expose()));
        assert!(family_members.contains(chain.gen1.refresh_token_hash.expose()));

        // Counter untouched by the net-zero swap.
        assert_eq!(
            repo.count_active_sessions().await.expect("count"),
            1,
            "rotation must not move the active-sessions counter"
        );

        cleanup_prefix(&repo).await;
    }

    /// Expiry is never omitted and never extended past the family bound: a
    /// retirement record inside the retention window carries roughly the full
    /// retention TTL, while one whose family dies sooner is capped at the
    /// family's remaining life.
    #[tokio::test]
    #[ignore] // Requires a local Valkey: docker run -p 6379:6379 valkey/valkey:8-alpine
    async fn retired_key_ttl_is_capped_at_family_expiry() {
        // Case 1: long-lived family -> TTL tracks the retention window.
        let repo = create_test_repo().await;
        let chain = family_chain("valkey:ttl-long", 0, "usr_ttl_long");
        repo.store_refresh_token(&chain.gen0)
            .await
            .expect("store gen0");
        assert!(
            repo.rotate_refresh_token(chain.gen0.refresh_token_hash.expose(), &chain.gen1)
                .await
                .expect("rotate"),
            "rotation must win"
        );
        let long_ttl: i64 = repo
            .client
            .ttl(repo.retired_key(chain.gen0.refresh_token_hash.expose()))
            .await
            .expect("ttl of retired key");
        assert!(
            long_ttl > 3000 && long_ttl <= TEST_REUSE_RETENTION_SECS as i64,
            "retention-bounded TTL should be just under {TEST_REUSE_RETENTION_SECS}s, got {long_ttl}s"
        );

        // Case 2: family expiring in ~5s -> the record's TTL is capped at the
        // family's remaining life (well under the retention window).
        let short_chain = family_chain("valkey:ttl-short", 0, "usr_ttl_short");
        let mut dying = short_chain.gen0.clone();
        dying.expires_at = Timestamp::now() + SignedDuration::from_secs(5);
        repo.store_refresh_token(&dying)
            .await
            .expect("store dying gen0");
        let mut successor = short_chain.gen1.clone();
        successor.expires_at = dying.expires_at;
        assert!(
            repo.rotate_refresh_token(dying.refresh_token_hash.expose(), &successor)
                .await
                .expect("rotate dying family"),
            "rotation must win"
        );
        let short_ttl: i64 = repo
            .client
            .ttl(repo.retired_key(dying.refresh_token_hash.expose()))
            .await
            .expect("ttl of capped retired key");
        assert!(
            (SESSION_TTL_SECONDS_MIN..=5).contains(&short_ttl),
            "a record whose family dies sooner must be capped at the family bound \
             (<=5s), got {short_ttl}s"
        );

        cleanup_prefix(&repo).await;
    }

    /// Seeding the counter below its true value and then revoking must clamp:
    /// the call returns `Ok`, the key reads zero, and no panic escapes an
    /// unauthenticated revoke. Covers `revoke_session`.
    #[tokio::test]
    #[ignore] // Requires a local Valkey: docker run -p 6379:6379 valkey/valkey:8-alpine
    async fn counter_drift_below_zero_clamps_on_revoke_session() {
        let repo = create_test_repo().await;
        let session = sample_session("usr_clamp", "hash_clamp", 3600);
        repo.store_refresh_token(&session)
            .await
            .expect("store session");

        // Simulate drift: the counter says zero even though one session is live.
        let counter_key = repo.active_sessions_key();
        let _: () = repo
            .client
            .set::<(), _, _>(&counter_key, 0_i64, None, None, false)
            .await
            .expect("seed drifted counter");

        repo.revoke_session(&session.refresh_token_hash)
            .await
            .expect("revoking with a drifted counter must succeed, not panic");

        let observed: Option<i64> = repo.client.get(&counter_key).await.expect("read counter");
        assert_eq!(
            observed,
            Some(0),
            "the clamped counter must read exactly zero after the revoke"
        );

        cleanup_prefix(&repo).await;
    }

    /// Same clamp discipline through the family-revocation path.
    #[tokio::test]
    #[ignore] // Requires a local Valkey: docker run -p 6379:6379 valkey/valkey:8-alpine
    async fn counter_drift_below_zero_clamps_on_revoke_family() {
        let repo = create_test_repo().await;
        let chain = family_chain("valkey:clamp-family", 0, "usr_clamp_family");
        repo.store_refresh_token(&chain.gen0)
            .await
            .expect("store gen0");

        let counter_key = repo.active_sessions_key();
        let _: () = repo
            .client
            .set::<(), _, _>(&counter_key, 0_i64, None, None, false)
            .await
            .expect("seed drifted counter");

        let removed = repo
            .revoke_family(&chain.user_id, &chain.family_id)
            .await
            .expect("family revocation with a drifted counter must succeed, not panic");
        assert_eq!(removed, 1, "exactly the live generation is removed");

        let observed: Option<i64> = repo.client.get(&counter_key).await.expect("read counter");
        assert_eq!(observed, Some(0), "the clamped counter must read zero");

        cleanup_prefix(&repo).await;
    }

    /// `revoke_family` removes the live generation *and* retained retirement
    /// records, returns their combined count, and leaves sibling families
    /// alone.
    #[tokio::test]
    #[ignore] // Requires a local Valkey: docker run -p 6379:6379 valkey/valkey:8-alpine
    async fn revoke_family_removes_live_generation_and_retired_records() {
        let repo = create_test_repo().await;
        let target = family_chain("valkey:revoke-family", 0, "usr_shared");
        let sibling = family_chain("valkey:revoke-family", 1, "usr_shared");
        repo.store_refresh_token(&target.gen0)
            .await
            .expect("store target");
        repo.store_refresh_token(&sibling.gen0)
            .await
            .expect("store sibling");
        assert!(
            repo.rotate_refresh_token(target.gen0.refresh_token_hash.expose(), &target.gen1)
                .await
                .expect("rotate target"),
            "target rotation must win"
        );
        assert!(
            repo.rotate_refresh_token(sibling.gen0.refresh_token_hash.expose(), &sibling.gen1)
                .await
                .expect("rotate sibling"),
            "sibling rotation must win"
        );

        let removed = repo
            .revoke_family(&target.user_id, &target.family_id)
            .await
            .expect("revoke family");
        assert_eq!(
            removed, 2,
            "one live generation plus one retirement record must be removed"
        );
        assert_eq!(
            repo.resolve_refresh_token(target.gen1.refresh_token_hash.expose())
                .await
                .expect("resolve revoked live"),
            RefreshResolution::Unknown,
            "the revoked live generation must read Unknown"
        );
        assert_eq!(
            repo.resolve_refresh_token(target.gen0.refresh_token_hash.expose())
                .await
                .expect("resolve revoked record"),
            RefreshResolution::Unknown,
            "the revoked retirement record must be gone"
        );
        assert_eq!(
            repo.revoke_family(&target.user_id, &target.family_id)
                .await
                .expect("second revoke"),
            0,
            "an already-empty family reports zero removals"
        );
        match repo
            .resolve_refresh_token(sibling.gen1.refresh_token_hash.expose())
            .await
            .expect("resolve sibling")
        {
            RefreshResolution::Live(session) => assert_eq!(session.user_id, "usr_shared"),
            other => panic!("sibling family must survive, got {other:?}"),
        }

        cleanup_prefix(&repo).await;
    }

    /// `revoke_all_user_sessions` sweeps the user's retirement records too,
    /// leaving another user's state alone.
    #[tokio::test]
    #[ignore] // Requires a local Valkey: docker run -p 6379:6379 valkey/valkey:8-alpine
    async fn revoke_all_user_sessions_sweeps_retired_records_of_that_user_only() {
        let repo = create_test_repo().await;
        let mine = family_chain("valkey:revoke-all", 0, "usr_mine");
        let theirs = family_chain("valkey:revoke-all", 1, "usr_theirs");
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
        let their_record = repo
            .get_retired_record(theirs.gen0.refresh_token_hash.expose())
            .await
            .expect("read their record");
        assert!(
            their_record.is_some(),
            "another user's retirement record must survive my revoke-all"
        );

        cleanup_prefix(&repo).await;
    }

    /// Cleanup prunes dead members from `{prefix}family:*` sets (whose
    /// memberships never expire on their own), deletes emptied sets, and
    /// counts the pruned memberships together with the user-set work.
    #[tokio::test]
    #[ignore] // Requires a local Valkey: docker run -p 6379:6379 valkey/valkey:8-alpine
    async fn cleanup_prunes_dead_family_set_members() {
        let repo = create_test_repo().await;
        let chain = family_chain("valkey:cleanup-family", 0, "usr_cleanup_family");
        repo.store_refresh_token(&chain.gen0)
            .await
            .expect("store gen0");
        assert!(
            repo.rotate_refresh_token(chain.gen0.refresh_token_hash.expose(), &chain.gen1)
                .await
                .expect("rotate"),
            "rotation must win"
        );

        // Kill both generations directly (bypassing the port) so their index
        // memberships go stale: natural TTL expiry never shrinks a set on its
        // own, which is exactly what cleanup exists to reap. Afterwards the
        // user set holds one dead member (gen1) and the family set holds two
        // (gen0's retirement and gen1) — three stale memberships total.
        let deleted: u64 = repo
            .client
            .del(vec![
                repo.session_key(chain.gen0.refresh_token_hash.expose()),
                repo.retired_key(chain.gen0.refresh_token_hash.expose()),
                repo.session_key(chain.gen1.refresh_token_hash.expose()),
            ])
            .await
            .expect("delete both generations");
        assert_eq!(
            deleted, 2,
            "two keys existed (record + live); the third was absent"
        );

        let removed = repo.cleanup_expired_sessions().await.expect("cleanup");
        assert_eq!(
            removed, 3,
            "cleanup must prune exactly the stale memberships across both index \
             structures: one in the user set plus two in the family set"
        );

        let set_exists: bool = repo
            .client
            .exists(repo.family_key(&chain.family_id))
            .await
            .expect("exists on family set");
        assert!(
            !set_exists,
            "the emptied family set must be deleted by cleanup"
        );

        cleanup_prefix(&repo).await;
    }

    /// Hashes written before multi-audience sessions carry none of the new
    /// fields: a legacy live hash (HSET field by field, exactly as the old
    /// store path wrote it) reads back as a first-party row with defaults, a
    /// retirement record without `session_kind` reads as `FirstParty`, and
    /// both match only `FirstParty` in kind-filtered revocation.
    #[tokio::test]
    #[ignore] // Requires a local Valkey: docker run -p 6379:6379 valkey/valkey:8-alpine
    async fn legacy_hashes_without_multi_audience_fields_read_as_first_party() {
        let repo = create_test_repo().await;
        let user = "usr_valkey_legacy_kind";
        let chain = family_chain("valkey:legacy-kind", 0, user);
        repo.store_refresh_token(&chain.gen0).await.expect("store");
        assert!(
            repo.rotate_refresh_token(chain.gen0.refresh_token_hash.expose(), &chain.gen1)
                .await
                .expect("rotate"),
            "rotation must win"
        );

        // Rewrite the live generation as a pre-multi-audience hash.
        let live = &chain.gen1;
        let live_key = repo.session_key(live.refresh_token_hash.expose());
        repo.client
            .del::<(), _>(&live_key)
            .await
            .expect("drop live hash");
        let legacy_fields: Vec<(&str, String)> = vec![
            ("user_id", live.user_id.clone()),
            (
                "refresh_token_hash",
                live.refresh_token_hash.expose().clone(),
            ),
            ("family_id", live.family_id.clone()),
            ("generation", live.generation.to_string()),
            ("provider", live.provider.clone()),
            ("rotated_at", String::new()),
            ("expires_at", live.expires_at.to_rfc3339()),
            ("device_id", String::new()),
            ("user_agent", String::new()),
            ("ip_address", String::new()),
            ("created_at", live.created_at.to_rfc3339()),
        ];
        repo.client
            .hset::<(), _, _>(&live_key, legacy_fields)
            .await
            .expect("hset legacy hash");
        repo.client
            .expire::<(), _>(&live_key, 3600, None)
            .await
            .expect("ttl legacy hash");
        let retired_key = repo.retired_key(chain.gen0.refresh_token_hash.expose());
        let removed: u64 = repo
            .client
            .hdel(&retired_key, "session_kind")
            .await
            .expect("hdel retired session_kind");
        assert_eq!(removed, 1, "rotation must have stamped session_kind");

        let session = repo
            .get_session_by_refresh_token(&live.refresh_token_hash)
            .await
            .expect("read legacy hash")
            .expect("legacy hash present");
        assert_eq!(session.session_kind, SessionKind::FirstParty);
        assert_eq!(session.audience, "");
        assert_eq!(session.client_id, None);
        assert_eq!(session.client_name, None);
        assert!(session.scopes.is_empty());
        let record = repo
            .get_retired_record(chain.gen0.refresh_token_hash.expose())
            .await
            .expect("read legacy record")
            .expect("record present");
        assert_eq!(record.session_kind, SessionKind::FirstParty);

        assert_eq!(
            repo.revoke_user_sessions_by_kind(user, SessionKind::OauthClient)
                .await
                .expect("revoke oauth"),
            0,
            "legacy hashes never match OauthClient"
        );
        assert!(repo
            .get_retired_record(chain.gen0.refresh_token_hash.expose())
            .await
            .expect("read record")
            .is_some());
        assert_eq!(
            repo.revoke_user_sessions_by_kind(user, SessionKind::FirstParty)
                .await
                .expect("revoke first-party"),
            1
        );
        for key in [
            live_key,
            retired_key,
            repo.family_key(&chain.family_id),
            repo.user_sessions_key(user),
        ] {
            let exists: bool = repo.client.exists(&key).await.expect("exists");
            assert!(!exists, "kind-filtered revocation must leave no {key}");
        }

        cleanup_prefix(&repo).await;
    }

    /// Multi-audience fields are stored as hash fields: `scopes` as compact
    /// canonical JSON (`"[]"` when empty), absent optionals as empty strings,
    /// and the retirement record stamped with the live row's kind.
    #[tokio::test]
    #[ignore] // Requires a local Valkey: docker run -p 6379:6379 valkey/valkey:8-alpine
    async fn multi_audience_fields_are_stored_as_hash_fields() {
        let repo = create_test_repo().await;
        let chain = family_chain("valkey:binding-fields", 0, "usr_binding_fields");
        let mut gen0 = chain.gen0.clone();
        gen0.session_kind = SessionKind::OauthClient;
        gen0.audience = "https://mcp.example.com".to_string();
        gen0.client_id = Some("client-1".to_string());
        gen0.scopes = vec!["mcp:read".to_string(), "mcp:write".to_string()];
        let mut gen1 = chain.gen1.clone();
        gen1.session_kind = gen0.session_kind;
        gen1.audience = gen0.audience.clone();
        gen1.client_id = gen0.client_id.clone();
        gen1.scopes = gen0.scopes.clone();
        repo.store_refresh_token(&gen0).await.expect("store");

        let key = repo.session_key(gen0.refresh_token_hash.expose());
        let stored: std::collections::HashMap<String, String> =
            repo.client.hgetall(&key).await.expect("hgetall");
        assert_eq!(stored["session_kind"], "oauth_client");
        assert_eq!(stored["audience"], "https://mcp.example.com");
        assert_eq!(stored["client_id"], "client-1");
        assert_eq!(stored["client_name"], "");
        assert_eq!(stored["scopes"], r#"["mcp:read","mcp:write"]"#);

        assert!(
            repo.rotate_refresh_token(gen0.refresh_token_hash.expose(), &gen1)
                .await
                .expect("rotate"),
            "rotation must win"
        );
        let retired_kind: Option<String> = repo
            .client
            .hget(
                repo.retired_key(gen0.refresh_token_hash.expose()),
                "session_kind",
            )
            .await
            .expect("hget retired kind");
        assert_eq!(retired_kind.as_deref(), Some("oauth_client"));
        let replacement = repo
            .get_session_by_refresh_token(&gen1.refresh_token_hash)
            .await
            .expect("read replacement")
            .expect("replacement present");
        assert_eq!(replacement.client_name, None);
        assert_eq!(replacement.scopes, gen1.scopes);

        let first_party = family_chain("valkey:binding-fields", 1, "usr_binding_fields").gen0;
        repo.store_refresh_token(&first_party)
            .await
            .expect("store first-party");
        let empty_scopes: Option<String> = repo
            .client
            .hget(
                repo.session_key(first_party.refresh_token_hash.expose()),
                "scopes",
            )
            .await
            .expect("hget scopes");
        assert_eq!(empty_scopes.as_deref(), Some("[]"));

        cleanup_prefix(&repo).await;
    }

    /// An unrecognised non-empty `session_kind` on a live or retired hash is
    /// corruption: every read and the kind-filtered revocation surface it as
    /// a store error instead of guessing a kind.
    #[tokio::test]
    #[ignore] // Requires a local Valkey: docker run -p 6379:6379 valkey/valkey:8-alpine
    async fn unknown_session_kind_is_a_store_error() {
        let repo = create_test_repo().await;
        let user = "usr_valkey_bad_kind";
        let chain = family_chain("valkey:bad-kind", 0, user);
        repo.store_refresh_token(&chain.gen0).await.expect("store");
        assert!(
            repo.rotate_refresh_token(chain.gen0.refresh_token_hash.expose(), &chain.gen1)
                .await
                .expect("rotate"),
            "rotation must win"
        );

        let retired_key = repo.retired_key(chain.gen0.refresh_token_hash.expose());
        repo.client
            .hset::<(), _, _>(&retired_key, ("session_kind", "third_party"))
            .await
            .expect("corrupt retired kind");
        assert!(matches!(
            repo.get_retired_record(chain.gen0.refresh_token_hash.expose())
                .await,
            Err(Error::StoreError { .. })
        ));

        let live_key = repo.session_key(chain.gen1.refresh_token_hash.expose());
        repo.client
            .hset::<(), _, _>(&live_key, ("session_kind", "third_party"))
            .await
            .expect("corrupt live kind");
        assert!(matches!(
            repo.get_session_by_refresh_token(&chain.gen1.refresh_token_hash)
                .await,
            Err(Error::StoreError { .. })
        ));
        assert!(matches!(
            repo.resolve_refresh_token(chain.gen1.refresh_token_hash.expose())
                .await,
            Err(Error::StoreError { .. })
        ));
        assert!(matches!(
            repo.revoke_user_sessions_by_kind(user, SessionKind::FirstParty)
                .await,
            Err(Error::StoreError { .. })
        ));

        // Unparseable scopes are corruption too.
        repo.client
            .hset::<(), _, _>(
                &live_key,
                vec![("session_kind", ""), ("scopes", "mcp:read")],
            )
            .await
            .expect("corrupt scopes");
        assert!(matches!(
            repo.get_session_by_refresh_token(&chain.gen1.refresh_token_hash)
                .await,
            Err(Error::StoreError { .. })
        ));

        cleanup_prefix(&repo).await;
    }

    /// A pre-rotation row (empty `family_id`, no family-set membership) is a
    /// first-party session: `OauthClient` leaves it alone and `FirstParty`
    /// removes, counts, and unindexes it.
    #[tokio::test]
    #[ignore] // Requires a local Valkey: docker run -p 6379:6379 valkey/valkey:8-alpine
    async fn pre_rotation_row_matches_first_party_and_survives_oauth_client() {
        let repo = create_test_repo().await;
        let user = "usr_valkey_pre_rotation";
        let mut legacy = sample_session(user, "hash_pre_rotation", 3600);
        legacy.family_id = String::new();
        repo.store_refresh_token(&legacy).await.expect("store");

        assert_eq!(
            repo.revoke_user_sessions_by_kind(user, SessionKind::OauthClient)
                .await
                .expect("revoke oauth"),
            0
        );
        assert!(repo
            .get_session_by_refresh_token(&legacy.refresh_token_hash)
            .await
            .expect("read")
            .is_some());
        let counter: u64 = repo
            .client
            .get(repo.active_sessions_key())
            .await
            .expect("counter");
        assert_eq!(
            counter, 1,
            "a non-matching sweep must not touch the counter"
        );

        assert_eq!(
            repo.revoke_user_sessions_by_kind(user, SessionKind::FirstParty)
                .await
                .expect("revoke first-party"),
            1
        );
        assert!(repo
            .get_session_by_refresh_token(&legacy.refresh_token_hash)
            .await
            .expect("read")
            .is_none());
        let counter: u64 = repo
            .client
            .get(repo.active_sessions_key())
            .await
            .expect("counter");
        assert_eq!(counter, 0);
        let user_set_exists: bool = repo
            .client
            .exists(repo.user_sessions_key(user))
            .await
            .expect("exists");
        assert!(!user_set_exists, "the emptied user set must be dropped");

        cleanup_prefix(&repo).await;
    }

    /// `update_session_scopes` rewrites only the `scopes` field: the key's
    /// TTL (the family's absolute deadline) is untouched.
    #[tokio::test]
    #[ignore] // Requires a local Valkey: docker run -p 6379:6379 valkey/valkey:8-alpine
    async fn update_session_scopes_preserves_key_ttl() {
        let repo = create_test_repo().await;
        let mut session = sample_session("usr_valkey_scopes_ttl", "hash_scopes_ttl", 3600);
        session.session_kind = SessionKind::OauthClient;
        session.audience = "https://mcp.example.com".to_string();
        session.client_id = Some("client-1".to_string());
        session.scopes = vec!["a".to_string(), "b".to_string()];
        repo.store_refresh_token(&session).await.expect("store");

        let key = repo.session_key(session.refresh_token_hash.expose());
        repo.client
            .expire::<(), _>(&key, 1234, None)
            .await
            .expect("set distinctive ttl");

        let narrowed = vec!["a".to_string()];
        assert!(repo
            .update_session_scopes(
                &session.refresh_token_hash,
                &session.family_id,
                &session.scopes,
                &narrowed,
            )
            .await
            .expect("narrow"));

        let ttl: i64 = repo.client.ttl(&key).await.expect("ttl");
        assert!(
            (1200..=1234).contains(&ttl),
            "narrowing must keep the key's TTL, got {ttl}"
        );
        let stored: Option<String> = repo.client.hget(&key, "scopes").await.expect("hget");
        assert_eq!(stored.as_deref(), Some(r#"["a"]"#));

        // A legacy hash with no `scopes` field compares as `"[]"`.
        let removed: u64 = repo.client.hdel(&key, "scopes").await.expect("hdel");
        assert_eq!(removed, 1);
        assert!(repo
            .update_session_scopes(&session.refresh_token_hash, &session.family_id, &[], &[])
            .await
            .expect("narrow legacy"));
        let ttl: i64 = repo.client.ttl(&key).await.expect("ttl");
        assert!((1200..=1234).contains(&ttl), "got {ttl}");

        cleanup_prefix(&repo).await;
    }

    /// Drop every key under a test repository's prefix so successive runs
    /// leave nothing behind.
    async fn cleanup_prefix(repo: &ValkeySessionRepository) {
        let pattern = format!("{}*", repo.key_prefix);
        let keys: Vec<Key> = {
            use futures::stream::TryStreamExt;
            repo.client
                .scan_buffered(pattern.as_str(), Some(SCAN_BATCH_COUNT), None)
                .try_collect()
                .await
                .expect("scan own prefix for cleanup")
        };
        if !keys.is_empty() {
            repo.client
                .del::<(), _>(keys)
                .await
                .expect("delete own prefix");
        }
    }

    // -- Single-use conformance (shared suite in test-utils) --------------------
    // Valkey expires single-use records natively (`SET … EX`), so the cleanup-sweep
    // scenario does not apply and is deliberately not invoked here.

    use oidc_exchange_test_utils::single_use_conformance as conformance;

    #[tokio::test]
    #[ignore] // Requires a local Valkey: docker run -p 6379:6379 valkey/valkey:8-alpine
    async fn single_use_first_claim_wins_duplicate_loses() {
        let repo = create_test_repo().await;
        conformance::first_claim_wins_duplicate_loses(&repo).await;
    }

    #[tokio::test]
    #[ignore] // Requires a local Valkey: docker run -p 6379:6379 valkey/valkey:8-alpine
    async fn single_use_consume_live_record_exactly_once() {
        let repo = create_test_repo().await;
        conformance::consume_live_record_exactly_once(&repo).await;
    }

    #[tokio::test]
    #[ignore] // Requires a local Valkey: docker run -p 6379:6379 valkey/valkey:8-alpine
    async fn single_use_answers_agree_around_expiry() {
        let repo = create_test_repo().await;
        conformance::answers_agree_around_expiry(&repo).await;
    }

    #[tokio::test]
    #[ignore] // Requires a local Valkey: docker run -p 6379:6379 valkey/valkey:8-alpine
    async fn single_use_expired_record_is_absent_to_put_and_take() {
        let repo = create_test_repo().await;
        conformance::expired_record_is_absent_to_put_and_take(&repo).await;
    }

    #[tokio::test]
    #[ignore] // Requires a local Valkey: docker run -p 6379:6379 valkey/valkey:8-alpine
    async fn single_use_short_and_past_expiries_are_accepted() {
        let repo = create_test_repo().await;
        conformance::short_and_past_expiries_are_accepted(&repo).await;
    }

    #[tokio::test]
    #[ignore] // Requires a local Valkey: docker run -p 6379:6379 valkey/valkey:8-alpine
    async fn single_use_concurrent_put_has_exactly_one_winner() {
        let repo = std::sync::Arc::new(create_test_repo().await);
        conformance::concurrent_put_has_exactly_one_winner(repo).await;
    }

    #[tokio::test]
    #[ignore] // Requires a local Valkey: docker run -p 6379:6379 valkey/valkey:8-alpine
    async fn single_use_concurrent_take_has_exactly_one_winner() {
        let repo = std::sync::Arc::new(create_test_repo().await);
        conformance::concurrent_take_has_exactly_one_winner(repo).await;
    }

    /// Valkey arms the record's lifetime to the millisecond: a claim that
    /// expires in less than a second is live until then and gone afterwards,
    /// and a claim whose expiry has passed writes no key at all.
    #[tokio::test]
    #[ignore] // Requires a local Valkey: docker run -p 6379:6379 valkey/valkey:8-alpine
    async fn single_use_lives_to_the_millisecond() {
        let repo = create_test_repo().await;

        let claimed = repo
            .put_single_use(
                "nonce:short",
                Timestamp::now() + SignedDuration::from_millis(400),
            )
            .await
            .expect("claim");
        assert!(claimed);
        assert!(repo.single_use_exists("nonce:short").await.expect("exists"));
        let pttl: i64 = repo
            .client
            .pttl(repo.single_use_key("nonce:short"))
            .await
            .expect("pttl");
        assert!((1..=400).contains(&pttl), "pttl {pttl}");
        tokio::time::sleep(std::time::Duration::from_millis(600)).await;
        assert!(!repo.single_use_exists("nonce:short").await.expect("exists"));

        let claimed = repo
            .put_single_use(
                "nonce:past",
                Timestamp::now() - SignedDuration::from_secs(1),
            )
            .await
            .expect("a past claim is answered");
        assert!(claimed);
        let key = repo.single_use_key("nonce:past");
        let exists: bool = repo.client.exists(&key).await.expect("exists probe");
        assert!(!exists, "a past claim must not leave any key behind");
        cleanup_prefix(&repo).await;
    }

    // ---------------------------------------------------------------
    // Span-redaction regression tests (same capture technique as LMDB's)
    // ---------------------------------------------------------------

    /// Distinctive marker strings planted in a session's sensitive fields; none of them may
    /// ever surface in captured span output.
    const HASH_SENTINEL: &str = "feedface0123456789abcdefcafebabefeedface0123456789abcdef0987";
    const DEVICE_SENTINEL: &str = "valkey-span-device-sentinel";
    const USER_AGENT_SENTINEL: &str = "valkey-span-user-agent/1.0";
    const IP_SENTINEL: &str = "198.51.100.7";
    const USER_ID_SENTINEL: &str = "usr_valkey_span_redaction";

    /// All client-provenance values carried by a session; no span may record any of them,
    /// nor the hash.
    const PROVENANCE_SENTINELS: [&str; 3] = [DEVICE_SENTINEL, USER_AGENT_SENTINEL, IP_SENTINEL];

    /// A clonable in-memory writer the fmt subscriber renders into, so tests can assert on
    /// exactly what was produced rather than scraping stdout.
    #[derive(Clone, Default)]
    struct SharedBuffer(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for SharedBuffer {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .expect("capture mutex must not be poisoned")
                .extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Records the *declared* field schema `(span name, field name)` of every span created
    /// while installed. The fmt formatter renders only fields that actually received a
    /// value — an empty-but-declared schema field like `token_hash` never appears in the
    /// text stream — so schema observability can only be proven against the metadata.
    struct DeclaredFieldsLayer {
        declared: Arc<Mutex<HashSet<(String, String)>>>,
    }

    impl<S> Layer<S> for DeclaredFieldsLayer
    where
        S: tracing::Subscriber + for<'lookup> LookupSpan<'lookup>,
    {
        fn on_new_span(
            &self,
            attrs: &tracing::span::Attributes<'_>,
            _id: &tracing::span::Id,
            _ctx: Context<'_, S>,
        ) {
            let span_name = attrs.metadata().name().to_string();
            let mut declared = self
                .declared
                .lock()
                .expect("capture mutex must not be poisoned");
            for field in attrs.metadata().fields() {
                declared.insert((span_name.clone(), field.name().to_string()));
            }
            assert!(
                !declared.is_empty(),
                "every instrumented span must declare its field schema"
            );
        }
    }

    /// The capture bundle a span-leak test needs: hold `_guard` for the whole test body,
    /// read rendered telemetry from `buffer`, and assert declared schema via `declared`.
    struct SpanCapture {
        // Field order is load-bearing: the subscriber guard must drop (uninstall)
        // BEFORE the gate releases, or the next capture's install races this
        // teardown of tracing's dispatcher registry.
        _guard: tracing::subscriber::DefaultGuard,
        _gate: std::sync::MutexGuard<'static, ()>,
        buffer: SharedBuffer,
        declared: Arc<Mutex<HashSet<(String, String)>>>,
    }

    /// Install a fmt subscriber writing into `buffer` with explicit span-open/close events
    /// enabled, alongside the schema-capture layer. Without `FmtSpan::CLOSE` the stock
    /// subscriber would never render span teardown, letting a broken skip look clean
    /// because nothing was asserted against.
    ///
    /// Keep the returned handle alive for the whole test body: dropping it uninstalls the
    /// thread-local subscriber.
    fn install_span_capture(buffer: SharedBuffer) -> SpanCapture {
        let declared = Arc::new(Mutex::new(HashSet::new()));
        // The writer closure owns a clone; the test keeps the original for assertions.
        let writer_buffer = buffer.clone();
        let subscriber = tracing_subscriber::registry()
            .with(
                tracing_subscriber::fmt::layer()
                    .with_writer(move || writer_buffer.clone())
                    .with_span_events(FmtSpan::NEW | FmtSpan::CLOSE)
                    .with_ansi(false),
            )
            .with(DeclaredFieldsLayer {
                declared: declared.clone(),
            });
        // Serialize capture tests process-wide (concurrent thread-local
        // subscriber installs race tracing's callsite interest cache), then
        // rebuild the cache under the installed subscriber.
        let gate = oidc_exchange_test_utils::telemetry::CAPTURE_GATE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let guard = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();
        SpanCapture {
            _gate: gate,
            _guard: guard,
            buffer,
            declared,
        }
    }

    /// Asserts a span declared exactly one of its expected schema fields, so the log-schema
    /// contract survives even though the formatter prints nothing for empty fields.
    fn assert_declares(
        declared: &Mutex<HashSet<(String, String)>>,
        span_name: &str,
        field_name: &str,
    ) {
        let key = (span_name.to_string(), field_name.to_string());
        assert!(
            declared
                .lock()
                .expect("capture mutex must not be poisoned")
                .contains(&key),
            "span {span_name} must keep declaring the {field_name} schema field"
        );
    }

    fn sentinel_session() -> Session {
        let now = Timestamp::now();
        Session {
            user_id: USER_ID_SENTINEL.to_string(),
            refresh_token_hash: Secret::new(HASH_SENTINEL.to_string()),
            family_id: oidc_exchange_core::domain::new_family_id(),
            generation: 0,
            rotated_at: None,
            provider: "google".to_string(),
            expires_at: now + SignedDuration::from_hours(1),
            device_id: Some(DEVICE_SENTINEL.to_string()),
            user_agent: Some(USER_AGENT_SENTINEL.to_string()),
            ip_address: Some(IP_SENTINEL.to_string()),
            location: None,
            created_at: now,
            session_kind: Default::default(),
            audience: String::new(),
            client_id: None,
            client_name: None,
            scopes: Vec::new(),
        }
    }

    fn rendered_output(buffer: &SharedBuffer) -> String {
        let bytes = buffer
            .0
            .lock()
            .expect("capture mutex must not be poisoned")
            .clone();
        String::from_utf8(bytes).expect("captured telemetry is utf-8")
    }

    /// Regression for the Valkey whole-session span exposure: across write, lookup, and
    /// revoke, neither the refresh-token hash nor the client provenance recorded on the
    /// session may render, while `user_id` and the declared-but-empty `token_hash` schema
    /// field stay observable. Requires a live Valkey like its sibling integration tests.
    #[tokio::test]
    #[ignore] // Requires a local Valkey: docker run -p 6379:6379 valkey/valkey:8-alpine
    async fn session_spans_exclude_hash_and_provenance_but_keep_permitted_fields() {
        let buffer = SharedBuffer::default();
        // Single-threaded `#[tokio::test]`: every poll happens on this thread, so the
        // thread-local default subscriber sees every span open and close below.
        let capture = install_span_capture(buffer);
        let repo = create_test_repo().await;
        let session = sentinel_session();

        repo.store_refresh_token(&session)
            .await
            .expect("store_refresh_token");
        let fetched = repo
            .get_session_by_refresh_token(&session.refresh_token_hash)
            .await
            .expect("get_session_by_refresh_token")
            .expect("stored session must be retrievable");
        assert_eq!(fetched.user_id, session.user_id, "lookup must find the row");
        repo.revoke_session(&session.refresh_token_hash)
            .await
            .expect("revoke_session");

        let rendered = rendered_output(&capture.buffer);

        // Non-vacuousness: all three instrumented spans must have both opened and closed
        // inside this capture before any absence claim means anything.
        for span_name in [
            "store_refresh_token",
            "get_session_by_refresh_token",
            "revoke_session",
        ] {
            let mentions = rendered.matches(span_name).count();
            assert!(
                mentions >= 2,
                "span {span_name} must appear at both open and close, found {mentions}"
            );
        }
        assert_eq!(
            rendered.matches("close").count(),
            3,
            "exactly the three driven spans must have closed in this capture"
        );

        // Permitted observability survives: the write span records `user_id`, and the
        // lookup/revoke spans keep their (value-less) `token_hash` log-schema field.
        assert!(
            rendered.contains(&format!("user_id={USER_ID_SENTINEL}")),
            "the write span must still record user_id"
        );
        assert_declares(&capture.declared, "store_refresh_token", "user_id");
        assert_declares(
            &capture.declared,
            "get_session_by_refresh_token",
            "token_hash",
        );
        assert_declares(&capture.declared, "revoke_session", "token_hash");

        // Negative space: no sensitive value anywhere in the rendered telemetry.
        assert!(
            !rendered.contains(HASH_SENTINEL),
            "refresh-token hash must never reach span output"
        );
        for provenance in PROVENANCE_SENTINELS {
            assert!(
                !rendered.contains(provenance),
                "client provenance value ({provenance}) must never reach span output"
            );
        }
    }
}

/// Pure encoding tests: no Valkey connection.
#[cfg(test)]
mod timestamp_encoding_tests {
    use super::*;
    use oidc_exchange_test_utils::oauth21_contract as oauth;

    /// 2026-08-05T12:34:56Z.
    const BASE_EPOCH_SECS: i64 = 1_785_933_296;

    /// Nanosecond parts whose rendering ends in zeros — where jiff's own
    /// `Serialize` (`.12Z`) and the field adapter (`.120Z`) part ways — plus
    /// the unambiguous whole-second and full-precision cases.
    const NANOS: [i32; 6] = [
        120_000_000,
        100_000_000,
        123_450_000,
        123_456_780,
        0,
        123_456_789,
    ];

    /// The scripts overwrite `expires_at`, `consumed_at` and `retain_until`
    /// in a stored row with `json_timestamp` values. Each must be the exact
    /// string `serde_rfc3339` writes for the struct field, so a patched row
    /// is byte-identical to a freshly encoded one.
    #[test]
    fn json_timestamp_matches_the_struct_field_encoding() {
        for nanos in NANOS {
            let at = Timestamp::new(BASE_EPOCH_SECS, nanos).expect("in-range instant");

            let mut tx = oauth::pending_transaction("valkey-json-ts", "tx", at);
            tx.expires_at = at;
            let mut code = oauth::fixture_code("valkey-json-ts", &tx, at);
            code.consumed_at = Some(at);
            code.retain_until = at;

            let tx_row: serde_json::Value =
                serde_json::from_str(&encode_auth_tx(&tx).expect("encode tx")).expect("tx JSON");
            let code_row: serde_json::Value =
                serde_json::from_str(&encode_auth_code(&code).expect("encode code"))
                    .expect("code JSON");

            let patch = json_timestamp(at);
            assert_eq!(patch, tx_row["expires_at"], "expires_at, nanos={nanos}");
            assert_eq!(patch, code_row["consumed_at"], "consumed_at, nanos={nanos}");
            assert_eq!(
                patch, code_row["retain_until"],
                "retain_until, nanos={nanos}"
            );

            // And a row patched this way still decodes to the same instant.
            let mut patched = code_row.clone();
            patched["retain_until"] = patch;
            let decoded = decode_auth_code(&patched.to_string()).expect("patched row decodes");
            assert_eq!(decoded.retain_until, at);
        }
    }

    /// The chrono-compatible form, pinned literally: trailing zeros are kept
    /// to a 3-, 6- or 9-digit fraction and the offset is `Z`.
    #[test]
    fn json_timestamp_keeps_trailing_zeros() {
        let at = Timestamp::new(BASE_EPOCH_SECS, 120_000_000).expect("in-range instant");
        assert_eq!(
            json_timestamp(at),
            serde_json::json!("2026-08-05T12:34:56.120Z")
        );
        // jiff's own serde, which the helper used to go through, trims them.
        assert_eq!(
            serde_json::to_value(at).expect("jiff serde"),
            serde_json::json!("2026-08-05T12:34:56.12Z")
        );
    }

    #[test]
    fn stored_timestamp_errors_name_the_field_and_withhold_the_value() {
        let err = parse_stored_timestamp("2026-08-05T12:34:56+00:00SENTINEL", "expires_at field")
            .expect_err("trailing garbage is not a timestamp");
        let Error::StoreError { detail } = err else {
            panic!("expected StoreError");
        };
        assert!(detail.contains("expires_at field"), "{detail}");
        assert!(!detail.contains("SENTINEL"), "{detail}");
        assert!(!detail.contains("2026"), "{detail}");
    }
}
