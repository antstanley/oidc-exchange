# Persistence

**Status:** Implemented · **Date:** 2026-12-04 · **Owner:** Ant Stanley · **Scope:** crates/adapters storage, schemas/

How the domain entities ([01-domain-model.md](01-domain-model.md)) are stored by each
repository adapter. The adapter-agnostic logical model is `schemas/datamodel.schema.json`; the
DynamoDB physical layout is `schemas/dynamodb/table-design.json`.

## Timestamp encoding

Timestamps are `jiff::Timestamp` values. Stores that keep them as text (DynamoDB string
attributes and GSI sort keys, SQLite `TEXT` columns, Valkey hash fields, LMDB values) write
them through `oidc_exchange_core::time::Rfc3339::to_rfc3339`. It produces
`2026-08-05T12:34:56.789+00:00`: a `+00:00` offset and 0, 3, 6 or 9 fractional digits. This is
byte-for-byte the format chrono wrote before the move to jiff, so existing rows stay
comparable. In this form, comparing two strings gives the same order as comparing the
instants, and the SQLite range predicates and DynamoDB sort keys rely on that. Serialised
domain types (JSON over the admin API, audit events, the binding wire, and the JSON rows the
LMDB and Valkey stores keep) use the same digits with a `Z` suffix (`serde_rfc3339`). A
timestamp patched into a stored JSON row (the Valkey OAuth 2.1 scripts rewrite `expires_at`,
`consumed_at` and `retain_until`) is written with `Rfc3339::to_rfc3339_z`, never with jiff's
own `Serialize`, so a patched row is byte-identical to a freshly encoded one. PostgreSQL
stores `TIMESTAMPTZ` natively through `jiff-sqlx`, truncating to microseconds.

Every text read — store columns, attributes, hash fields and values, serde fields, and the
pagination cursor — goes through `oidc_exchange_core::time::parse_rfc3339`. It accepts exactly
`YYYY-MM-DDTHH:MM:SS[.f]` with 1 to 9 fractional digits, followed by `Z` or a numeric `±HH:MM`
offset: the two written forms, at any offset. jiff has no strict RFC 3339 parser and its
default one takes the wider Temporal grammar, so the shape is checked before jiff validates
the field ranges. Space separators, lowercase `t`/`z`, missing seconds, the basic format,
`+HH` and `+HHMM` offsets, `[Zone]` annotations, comma fractions, leap seconds (`:60`),
surrounding whitespace and years outside `0000`–`9999` are all rejected. A value that fails
surfaces as a `StoreError` naming the field with a fixed message; neither the stored value
nor jiff's own error text (which quotes its input) appears in the detail.

A `jiff::Timestamp` ends at year 9999 and `Timestamp + SignedDuration` panics past it.
Configuration therefore caps every duration at 1000 years (`MAX_DURATION_SECS`,
`06-configuration.md` → Validation at load), and deadline arithmetic on configured TTLs uses
`oidc_exchange_core::time::saturating_add`, which clamps instead of panicking.

## DynamoDB (`adapters/dynamo`)

Single-table design. Keys `pk`/`sk`. Session and retirement items written by earlier versions
also carry `GSI1pk`/`GSI1sk`, the keys of a global secondary index `GSI1` (projection `ALL`)
that the table does not need (below). This version writes them on no item.

| Item | pk | sk | GSI1pk | GSI1sk |
|---|---|---|---|---|
| User | `USER#<id>` | `PROFILE` | — | — |
| User uniqueness guard | `EXT#<provider>#<external_id>` | `UNIQUE` | — | — |
| Session | `SESSION#<refresh_token_hash>` | `SESSION` | — (earlier versions: `USER#<user_id>`) | — (earlier versions: `FAM#<family_id>#SESSION#<created_at>`) |
| Retired refresh token | `RETIRED#<refresh_token_hash>` | `RETIRED` | — (earlier versions: `USER#<user_id>`) | — (earlier versions: `FAM#<family_id>#RETIRED#<retired_at>`) |
| OAuth 2.1 transaction | `AUTH_TX#<tx_id>` | `AUTH_TX` | — | — |
| OAuth 2.1 auth code | `AUTH_CODE#<code_hash>` | `AUTH_CODE` | — | — |
| A user's recent auth codes | `USER#<user_id>` | `AUTH_CODES` | — | — |
| A user's session roster | `USER#<user_id>` | `USER` | — | — |
| User counts by status | `STATS#USERS` | `COUNTS` | — | — |
| Single-use record | `SINGLEUSE#<key>` | `SINGLEUSE` | — | — |

No code path queries GSI1 any more: listings and revocations read the per-user roster
(below), and a user is looked up through the guard item. The table does not need the index:
the reference tables no longer define it, and a table that has it from an earlier deployment
can keep or drop it. No release since 0.3.0 queries it; 0.2.0 and earlier do, but only for
sort keys that begin with `SESSION#` (their `revoke_all_user_sessions`), and no item written
since 0.3.0 has such a key. So no version reads the GSI1 keys of an item written since 0.3.0,
and this version no longer writes them: they made each session item about 120 bytes larger
(811 instead of 689 bytes for a typical one) and, on a table that kept the index, cost an index
write for each put and delete of a session or retirement item, three for each refresh. Items
written by earlier versions keep their GSI1 keys until they expire. `schemas/dynamodb/table-design.json`
lists every item and access pattern.

Access patterns:

| Operation | DynamoDB call |
|---|---|
| `get_user_by_id` | strongly consistent `GetItem` on `USER#<id>` / `PROFILE` |
| `get_user_by_external_id` | two strongly consistent `GetItem`s: the guard (`EXT#<provider>#<external_id>` / `UNIQUE`) to resolve `user_id`, then `USER#<user_id>` / `PROFILE` |
| `get_session_by_refresh_token` | `GetItem` on `SESSION#<hash>` |
| `resolve_refresh_token` | strongly consistent `GetItem` on `SESSION#<hash>`; if it is not there, `TransactGetItems` of `SESSION#<hash>` and `RETIRED#<hash>`, and if the second is there, another one that adds `SESSION#<successor_hash>` (below) |
| `revoke_session` | strongly consistent `GetItem` on `SESSION#<hash>`, then one `TransactWriteItems`: conditioned delete of the session and roster update |
| `store_refresh_token` | one `TransactWriteItems`: conditioned put of the session and roster update; in about 1 of 8 calls, and when the roster is full, a pruning of the roster first (below). A `TransactionConflict` cancellation (another write to the user's roster in progress) writes nothing and is retried with backoff, bounded by `ROSTER_CAS_ATTEMPTS`, because the caller may already have used up a single-use code or assertion |
| `rotate_refresh_token` | in about 1 of 8 calls, and when the roster is full, a pruning of the roster first (below); then one `TransactWriteItems`: conditioned delete of the live session (`attribute_exists(pk)` and `scopes` matching `replacement.scopes`), put of the retirement item, conditioned put of the replacement, and roster update conditioned on the roster's `sessions` set still equalling the strongly consistent read the new set was computed from (a failure of that condition alone writes nothing and re-reads, bounded by `ROSTER_CAS_ATTEMPTS`, so a session of another family stored or revoked for the same user in between is never dropped from or resurrected in the roster); a `TransactionConflict` cancellation on any statement (another in-flight write on one of the items, e.g. a second family of the same user rotating at the same instant) likewise writes nothing and is retried with backoff inside the same bound instead of surfacing as a store error. The retirement item's `retired_at` is taken on each attempt just before its transaction, after any pruning and backoff, because the grace period runs from it. A roster that does not name the live session while a second read still finds the session is read again once after a backoff, since separate reads can catch another transaction half-committed; only a second such read is a store error |
| `revoke_family` / `revoke_all_user_sessions` / `revoke_user_sessions_by_kind` | strongly consistent `GetItem` of the user item's roster, deletes (for `revoke_family` one `DeleteItem` per item with `ReturnValues = ALL_OLD`, up to 25 at once, so that only items that existed are counted; a delete that DynamoDB refuses with `TransactionConflictException` because a transaction is writing the item, such as the refresh of the session being revoked, or that it throttles, is sent again with backoff, bounded by `BATCH_WRITE_MAX_ATTEMPTS`; every delete is sent even if one fails, and a failure leaves the roster as it was, so that revoking the family again finishes the work; for the others `BatchWrite`, unprocessed items retried), and a roster `UpdateItem` conditioned on the roster still being as read: for `revoke_family`, the family's `live` hash is unchanged; for `revoke_all_user_sessions`, the whole `sessions` set and the whole `families` map are unchanged; for `revoke_user_sessions_by_kind`, which removes only matching families and their live hashes in chunks, `sessions` still contains the deleted live hashes (below); a failed condition, or a conflict with a transaction on the roster, starts again, bounded by `REVOCATION_MAX_ATTEMPTS`. `revoke_family` reads the roster of the owner its caller names, and makes no `Scan` |
| `update_session_scopes` | one `UpdateItem` on `SESSION#<hash>` / `SESSION` setting `scopes`, conditioned on `attribute_exists(pk) AND family_id = :family_id AND scopes = :expected`; a `TransactionConflictException` (a refresh of the session committing) writes nothing and is retried with backoff, bounded by `OAUTH21_CAS_MAX_ATTEMPTS` |
| `list_live_sessions` | strongly consistent `GetItem` of the user item's `families` roster, then `BatchGetItem` of the live generations; if any are missing, `TransactGetItems` of the user item and the missing ones, at most 99 at a time; GSI1 is never queried |
| `count_by_status` / `count_users` | strongly consistent `GetItem` on `STATS#USERS` / `COUNTS`; a missing item reads as no users, and a bucket below zero or not a whole number reads as `0` with a warning. `count_users` also reports `recount = running` while the item's `recount` is `running` and it names an `epoch`, and otherwise `needed` if a bucket was read as `0` that way (see the counters paragraphs after `update_user`) |
| `recount_users` | strongly consistent `GetItem` on `STATS#USERS` / `COUNTS`, and nothing else when no recount is running and the mode is `Continue`; to start a recount (mode `Start`), an `UpdateItem` of it conditioned on it being as read; then strongly consistent `Scan` pages (`Limit` 500, filtered on `sk = PROFILE`, projecting `pk`, `status`, `counted_in`), a `TransactWriteItems` for each 99 users not yet counted (an `Update` of each `PROFILE` item and of the counter item), with a `GetItem` of each user whose condition failed, and an `UpdateItem` of the counter item after each page (below) |
| `count_active_sessions` | paginated `Scan` filtered on `sk = SESSION`, counting the sessions that have not expired; the count is cached in the process for `internal_api.stats_cache_ttl` |
| `list_users` | one `Scan` for each page, filtered on `sk = PROFILE`, with the page size as its `Limit` and the cursor (the previous page's `LastEvaluatedKey` as base64url JSON) as its `ExclusiveStartKey`. `Limit` counts items before the filter, so a page can be short or empty while `next_cursor` is set. The order is the table's scan order, not `created_at` |
| `put_auth_transaction` | `PutItem` on `AUTH_TX#<tx_id>` / `AUTH_TX` conditioned on `attribute_not_exists(pk)`, numeric `expires_at` (decimal epoch seconds, nanosecond-exact) and `ttl` (whole epoch seconds, rounded up) |
| `claim_auth_transaction_for_callback` | `UpdateItem` conditioned on `state = :pending AND upstream_state_hash = :hash AND expires_at > :now`, setting `state = :exchanging`, `ReturnValues=ALL_NEW` |
| `set_auth_transaction_awaiting_consent` | `UpdateItem` conditioned on `state = :exchanging AND expires_at > :now`, setting `state = :awaiting`, user fields, `nonce_hash`, numeric `expires_at`, and `ttl` |
| `get_auth_transaction` | strongly consistent `GetItem` on `AUTH_TX#<tx_id>` / `AUTH_TX`, filtered on `state == AwaitingConsent` and `expires_at > now` |
| `approve_auth_transaction` | strongly consistent `GetItem` to check state/expiry and constant-time `nonce_hash`, then `TransactWriteItems` (`Delete` of `AUTH_TX#<tx_id>` conditioned on `state = :awaiting AND nonce_hash = :hash AND expires_at > :now` + `Put` of `AUTH_CODE#<code_hash>` conditioned on `attribute_not_exists(pk)` + `Update` of `USER#<user_id>` / `AUTH_CODES` adding the code; a strongly consistent `GetItem` of that item first finds outdated entries for the same `Update` to remove) |
| `deny_auth_transaction` | strongly consistent `GetItem` for constant-time `nonce_hash` check, then `DeleteItem` on `AUTH_TX#<tx_id>` conditioned on `state = :awaiting AND nonce_hash = :hash AND expires_at > :now` |
| `delete_auth_transaction` | `DeleteItem` on `AUTH_TX#<tx_id>` / `AUTH_TX` |
| `consume_authorization_code` | conditioned `UpdateItem` (`attribute_exists(pk) AND attribute_not_exists(consumed_at) AND expires_at > :now`) setting `consumed_at`, numeric `retain_until`, and `ttl`; on `ConditionalCheckFailed`, strongly consistent `GetItem` distinguishes `AlreadyConsumed` (`consumed_at` present and `retain_until > now`) from `NotFoundOrExpired` |
| `list_authorization_codes` | strongly consistent `GetItem` on `USER#<user_id>` / `AUTH_CODES`, then one on `AUTH_CODE#<code_hash>` for each code in it with `expires_at > since` |
| `cancel_authorization_code` | `DeleteItem` conditioned on `attribute_exists(pk) AND attribute_not_exists(consumed_at)` |
| `update_authorization_code_scopes` | `UpdateItem` setting `scopes`, conditioned on `attribute_exists(pk) AND attribute_not_exists(consumed_at) AND scopes = :expected` |

Session items carry an optional `location` map attribute (`city`, `region`, `country`; absent when
none was recorded). `list_live_sessions` reads the roster with a strongly consistent read for the
same reason the revocation paths do, drops families whose live generation is expired, and sorts by
`created_at` descending up to `limit`.

A session that the roster names and `BatchGetItem` does not return has usually expired: DynamoDB removes
the item, and the roster goes on naming it until a pruning (below). But a refresh may also have replaced
it since the roster was read. `list_live_sessions` therefore reads the missing sessions again together with the roster, in one
`TransactGetItems`, which returns them all as of one moment. A session that is missing there while the
roster still names it has ended. If the roster now names another one for that family, the listing reads
that one in the same way. Plain reads could not settle this, because while a refresh commits they can
return the new state of one item and the old state of another. A `TransactionConflict` (the user's roster
or one of the sessions is being written) is retried with backoff, and so is a transaction that is
cancelled because of throttling. After 5 attempts in all (`LISTING_MAX_ATTEMPTS`) the listing fails with
`Error::StoreError`, because an incomplete list would report a live session as ended. A listing that finds
every session makes no extra request, and expired entries cost one for every 99 of them.
`TransactGetItems` needs only the `dynamodb:GetItem` permission.

Session items also carry `session_kind` (`S`: `"first_party"` or `"oauth_client"`), `audience` (`S`), optional `client_id` (`S`), optional `client_name` (`S`), and `scopes` (`L` of `S`). Retirement items (`RETIRED#<hash>` / `RETIRED`) carry `session_kind` (`S`). Items written before these attributes existed omit them and read back as `session_kind = FirstParty`, `audience = ""` (resolved in core to `[token].audience`), `client_id = None`, `client_name = None`, and `scopes = []`; a present attribute with a wrong DynamoDB type or unknown `session_kind` surfaces as `Error::StoreError`.

`resolve_refresh_token` first reads `SESSION#<hash>` with a strongly consistent `GetItem`. The token
of a live session costs nothing more. An eventually consistent read here would let a revoked token
mint an access token for the width of the replication window.

Every other answer comes from `TransactGetItems`, which returns all its items as of one moment. A
refresh deletes the session and puts the retirement record and the successor in one
`TransactWriteItems`, but AWS documents that separate reads made while it is in flight can return the
new state of some of these items and the old state of the others. A lookup with separate reads could
find the session gone and the record not there yet, and answer `Unknown`, for which core refuses a
token that works. Or it could find the record and not yet the successor, and answer `Retired` although
the successor is live. An honest client gets there by sending the same token twice. So the items that
an answer depends on are read together:

| Session | Retirement record | Successor | Answer |
|---|---|---|---|
| there | | | `Live` |
| gone | not there, or past its retention | | `Unknown` |
| gone | there | there | `Superseded` |
| gone | there | gone | `Retired` |

The successor's hash is in the record, so one `TransactGetItems` reads the session and the record, and
a second one reads them again with the successor. The record of the successor is not needed to tell
"has been replaced" from "is not visible yet": the record and the successor were written by the same
refresh, so a read as of one moment that has the record and not the successor comes after the successor
was replaced or revoked.

Reuse is therefore always detected. Once the successor of a token has been replaced, or revoked by
`revoke_session`, a lookup that starts later answers `Retired` as long as the record is retained,
whatever other writes overlap it, or it fails. It never answers `Live`, `Superseded` or `Unknown`.

DynamoDB cancels a `TransactGetItems` while one of its items is being written (`TransactionConflict`).
The lookup tries again after 50 ms, and waits 50 ms longer each time. It does the same if the
transaction is cancelled because of throttling (`ProvisionedThroughputExceeded`, `ThrottlingError`),
which the SDK does not repeat by itself. After 5 requests in all (`LOOKUP_MAX_ATTEMPTS`) it fails with
`Error::StoreError`, which `POST /token` returns as `500 server_error`. The token is unchanged, and the
client can send it again.

`get_session_by_refresh_token`, and the read with which `rotate_refresh_token` and `revoke_session`
begin, stay single `GetItem`s. Each of them decides only whether one item is there, and AWS documents that
a single `GetItem` sees a transaction either completely or not at all.

`revoke_session` needs the session's user and family for the roster update, so it reads the item first. A
missing item means `false`, and so does `ConditionalCheckFailed` on the `Delete`: a refresh or another
revocation was first. A `TransactionConflict` (another write of the same user) is retried with backoff, at
most 5 times in all (`REVOCATION_MAX_ATTEMPTS`) before it fails with `Error::StoreError`. After any other
failure of the transaction it reads the item again, and answers `false` if it is gone. `revoke_family` and
the revocation of all of a user's sessions take the family out of the roster. The roster update is then
invalid, and the transaction can fail for that instead of for the condition on the `Delete` (Floci
reports it so).

`rotate_refresh_token` is one `TransactWriteItems`: a `Delete` of the live session item
conditioned on `attribute_exists(pk)`, a `Put` of the replacement session and a `Put` of the
retirement item, each conditioned on `attribute_not_exists(pk)`, and the roster `Update` (see the
table above). A session from before rotation has no family, and its refresh writes no retirement
item. A `ConditionalCheckFailed` on the `Delete` means the live generation moved and maps to a
`false` return, not an error. One on the roster `Update` alone, a `TransactionConflict`, and a
full roster are handled as the table describes; any other transaction failure maps to
`Error::StoreError`.
Retirement items carry the same numeric `ttl` attribute as sessions, so DynamoDB reaps them
natively. `revoke_family` deletes by family id from the same roster (below). The `Delete` of the live session item in `TransactWriteItems` additionally conditions on the stored `scopes` list matching `replacement.scopes` (treating an absent `scopes` attribute as empty when `replacement.scopes` is empty), so a concurrent `update_session_scopes` cancels the rotation with `ConditionalCheckFailed` (`Ok(false)`) instead of resurrecting narrowed scopes. `update_session_scopes` issues one `UpdateItem` on `pk = SESSION#<hash>, sk = SESSION` setting `scopes = :new_scopes` conditioned on `attribute_exists(pk) AND family_id = :family_id AND scopes = :expected` (with `OR attribute_not_exists(scopes)` admitted on the last term only when `expected_scopes` is empty, mirroring the rotation condition), mapping `ConditionalCheckFailedException` to `Ok(false)` (the per-user roster item is untouched because neither the live hash nor family membership changes).

OAuth 2.1 items (`AUTH_TX#`, `AUTH_CODE#`): Neither item uses GSI1: embedding `tx_id` in `upstream_state` keeps every lookup a strongly consistent primary-key operation. Both store `expires_at` (and `retain_until` on `AUTH_CODE`) as a DynamoDB number of **decimal epoch seconds with nine fractional digits** (`1767225600.123456789`), and every `:now` they are compared against uses the same encoding, so `ConditionExpression` comparisons are numeric and unambiguous and a deadline round-trips to the nanosecond — the consent UI and every expiry check see exactly the deadline the service computed, as on the other stores. The separate numeric `ttl` attribute DynamoDB's native expiry reaps on must be whole epoch seconds, so it is the deadline **rounded up** (the table never reaps a row before its precise deadline; TTL reaping is lazy in any case and every read evaluates the precise attribute). `cleanup_expired_sessions` removes any expired `AUTH_TX#` (`expires_at < now`) and `AUTH_CODE#` (`retain_until < now`) items TTL has not yet reaped, but treats its scan only as a candidate list: each such row is deleted by its own `DeleteItem` conditioned on the deadline still being past (`ConditionalCheckFailed` → skipped, not counted), because a request holding a slightly earlier `now` can consume a code or move a transaction to `AwaitingConsent` — extending its deadline — after the scan saw it expired, and an unconditioned delete would then destroy replay evidence or a live transaction. Expired session rows are still batch-deleted.

**The index of a user's codes.** The code's own key is a digest, so revoking a user's sessions needs another way to their codes. The item `USER#<user_id>` / `AUTH_CODES` holds one attribute per code, named by the `code_hash`, with the code's `expires_at` as its value. Approval writes the entry in the transaction that stores the code, so the index never lags behind (OA7); a GSI would, and would have to be added to every deployed table. Concurrent approvals by one user meet on this item, and a cancellation with `TransactionConflict` there is retried like one on the transaction row. Cancelling or redeeming a code leaves its entry in place, and a listing skips an entry whose code is gone. An approval removes up to 50 entries that expired more than `AUTH_CODE_LOOKBACK_MAX` (1 hour) ago, and the item's `ttl` is 24 hours after the last code expires. All of this uses actions the adapter already needed: `GetItem`, `UpdateItem`, `DeleteItem`.

A code approved by an older version has no entry. Revoking or narrowing its session misses it until it expires, as it did in that version.

**The GSI is an index, not the roster.** GSI1 is eventually consistent, so a session written
moments before a revocation can be absent from the index at query time and survive the sweep
permanently — the token stays live with nothing left to find it. Enumeration for the
revocation paths therefore reads an authoritative list instead: the user item
(`pk = USER#<user_id>`, `sk = USER`) carries a `sessions` attribute, a string set of the live
`refresh_token_hash` values, and a `families` attribute mapping each `family_id` to its
member hashes. Every write that creates or removes a session updates that list **inside the
same `TransactWriteItems`** as the session item itself — creation on exchange, the
delete-plus-put of a rotation, retirement, and revocation — so the list and the items cannot
disagree, and a strongly consistent `GetItem` on the user item is a complete roster.
`revoke_family` and `revoke_all_user_sessions` read that roster with `consistent_read(true)`,
delete exactly the hashes it names, and then drop them from the roster in an `UpdateItem` that fails if
the roster has changed by then: for `revoke_family` the family's `live` hash must be unchanged, and for
`revoke_all_user_sessions` the whole `sessions` set and the whole `families` map. If it fails, another
write to the roster has come in between: for `revoke_family`, a refresh or sign-out of that family, a
pruning that ended its live session or removed it, or another revocation that removed it; for
`revoke_all_user_sessions`, any write that changes `sessions` or `families`, such as a sign-in, a
refresh, a sign-out, a pruning or another revocation. The revocation then starts again from the new
roster. The check is part of the write because a session stored between the two would
disappear from the roster while it is live, and no listing or revocation would find it again.
`revoke_all_user_sessions` compares `families` as well because `sessions` alone can return to what was
read: a sign-in, a refresh of it and its sign-out leave `sessions` as it was, and add a family with no
live session whose retirement record the revocation has not deleted. Clearing the roster then would leave
that record where no revocation finds it until its TTL. The condition sends `families` exactly as the
read returned it (`families = :read_families`, or `attribute_not_exists(families)` if the item had
none), not rebuilt from the parsed roster, so a family stored before `session_kind` existed still
matches. DynamoDB compares the map by value: the order of map keys and of set members does not matter,
and any added, removed or changed family fails the condition.

`revoke_family` is given the family's owner as well as its id. Every caller learns the owner together
with the family: from the session or the retirement record it resolved, from the authorization code, or
from the `sub` of the verified access token that names the family. So it reads that user's roster, and
finds the family there or nowhere. A family that the roster does not name, such as one of another user,
one already revoked, or one that never existed, costs that one `GetItem` and removes nothing. Before
this change the adapter got only the family id and scanned the whole table, under strong consistency,
for an item of the family to learn its owner, and scanned it twice when it found none. On a table of 50,000
items (21 MB) in Floci one such scan read 21 pages and reported 5,334 read units; a revocation by
access token, a reused refresh token and a replayed authorization code each started one, and anyone
holding a valid access token could repeat the first as often as the rate limit allows. Coverage did not
change: the scan only learned the owner, and the deletion was always driven by the owner's roster, as it
is now, so a family the roster does not name was not removed then either.

Both return the count: for `revoke_family` the count is records removed (live plus retired), counting only the items a delete found: the roster also names hashes that have no item, such as the generation that `revoke_session` signed out, or a retirement record that has expired. If the SDK repeats a delete whose answer was lost, that item is deleted and not counted. For `revoke_all_user_sessions` the count is the number of families in the roster that had a live generation, each counted once however often the revocation starts again, not the number of hashes deleted. One case counts twice: a session from before refresh rotation that is refreshed while the revocation runs, once under its hash and once under its new family. `revoke_user_sessions_by_kind` does the same. The cost is stated plainly: every
session write becomes a transaction touching the user item, so a single user's concurrent
logins now contend on one item, and that item grows with the user's sessions and retirement
items. That is the price of a revocation that means what it says; SR5 in the conformance suite
([02-ports-and-adapters.md](02-ports-and-adapters.md)) is what proves it. Each entry under `families.<family_id>` in the user item (`pk = USER#<user_id>`, `sk = USER`) also carries `session_kind` (`S`: `"first_party"` or `"oauth_client"`), written transactionally by `store_refresh_token` and preserved (or materialized for pre-migration families) by `rotate_refresh_token`; pre-migration roster entries omitting `session_kind` read back as `SessionKind::FirstParty`, and any pre-rotation hash in `sessions` unclaimed by `families` likewise counts as `SessionKind::FirstParty`. `revoke_user_sessions_by_kind` runs the same strongly consistent read-delete-update loop bounded by `REVOCATION_MAX_ATTEMPTS`: it filters `roster.families` (and unclaimed `sessions` hashes when `session_kind == FirstParty`) by `session_kind`, batch-deletes only matching `SESSION#` and `RETIRED#` items, and removes only the matching `families.#f…` keys and (when non-empty, respecting DynamoDB's non-empty `SS` constraint) their live hashes from `sessions` via chunked `UpdateItem`s, each conditioned on `sessions` still containing those hashes (whatever takes one of them out of `sessions` in between fails it and starts the next attempt: a refresh or sign-out of that session, a pruning that ended it, or another revocation; other changes to the roster are ignored), leaving all non-matching families and retirement records intact. Live-family counts are deduplicated by family id (and legacy hash) across retries so a retry never double-counts an already-deleted family.

**Pruning the roster.** A sign-in adds about 260 bytes to the roster item and a refresh adds 64. DynamoDB
refuses to let an item grow beyond 400 KB, and then the user can neither sign in nor refresh. But it does
not touch the roster when it removes expired sessions and retirement items, and `revoke_session` leaves
the hashes of the family's retirement items there. So sign-ins and refreshes prune the roster, because
those are what makes it grow, and a deployment without a background clean-up has them too.

A pruning runs before the write in about 1 of 8 sign-ins and refreshes: those whose new token hash ends
in `0` or `1`. It checks up to 50 hashes (`ROSTER_PRUNE_MAX`), chosen at random. About 8 are added in the
meantime, so a roster that is already large shrinks too. One pruning takes:

1. a strongly consistent `GetItem` of the roster;
2. one `TransactGetItems` of the roster and the 50 items: `SESSION#<hash>` for a live hash, and
   `RETIRED#<hash>` for an old one;
3. if any of those items expired more than 1 hour ago (`ROSTER_PRUNE_MARGIN`, for instances whose clocks
   differ) and DynamoDB has not removed them yet, at most 2 `BatchWriteItem`s to delete them;
4. if anything has ended, one `UpdateItem` that removes it from the roster.

Step 2 uses 2 read units per hash, whether its item exists or not, and so about 100 for 50 hashes. Steps 1
and 2 also use 3 for every 4 KB of the roster. For a roster of 50 to 200 hashes that is about 13 per
sign-in or refresh on average, and less for a user with fewer.

A hash has ended if its item is missing in step 2, or was deleted in step 3. The roster stores no expiry
times, so this is the only way to tell, and it works for the entries of every version. Step 2 reads
everything as of one moment, because while a sign-in or refresh commits, plain reads can return the new
roster and not yet the new session. The update removes a family once none of its hashes are left. If only
the live session has ended, it empties `live` and keeps the rest, as `revoke_session` does. It is
conditioned on the `live` hash of every family it changes. If one of them has been refreshed or revoked
since step 2, the pruning removes nothing.

A pruning that fails is logged as a warning, and the sign-in or refresh goes on without it. So is one
that takes longer than 5 seconds (`ROSTER_PRUNE_TIMEOUT`), which is abandoned: while DynamoDB throttles the
table, the retries of step 3 alone can take 12 seconds. Step 3 comes before step 4, so a pruning that
stops after any step leaves a roster that still names every item in the table. If DynamoDB
refuses the write because the roster is full, the call prunes the roster, whether it is its turn or not,
and tries the write once more. So a user whose roster was filled by an older version can sign in again
without any other step.

What has not ended stays, and it can still fill the roster: about 1,500 live sessions of one user, or
about 6,000 refreshes by one user within `refresh_reuse_retention`. Sign-ins and refreshes of that user
then fail with `Error::StoreError` until sessions expire or are revoked. The revocations work on a full
roster.

`metadata` and `claims` are stored as JSON in string attributes; `created_at`/`updated_at`, and
`expires_at` on sessions and retirement items, are ISO-8601 strings. Sessions carry a numeric `ttl` (epoch seconds) so DynamoDB expires them
natively — `cleanup_expired_sessions` batch-deletes whatever TTL has not yet reaped, retrying
any `BatchWriteItem` `unprocessed_items` with capped exponential backoff until the batch drains
or a bounded retry budget is exhausted (then error), so a successful return means every expired
session found is gone. `revoke_all_user_sessions` retries the same way, so a successful return
means every targeted session item was deleted. The provider prefix that keeps the same external
id from two providers from colliding now lives on the guard item's `pk` (`EXT#<provider>#<external_id>`),
since the User item no longer carries a GSI1 key.

`create_user` is one `TransactWriteItems` of four statements: `Put`s of the user item, a uniqueness-guard
item (`EXT#<provider>#<external_id>` / `UNIQUE`, attribute `user_id`) and an empty session roster
(`USER#<id>` / `USER`, `families = {}`), and an `Update` that adds 1 to `active` on the
`STATS#USERS` / `COUNTS` counters. The user item's `counted_in` names the counters' epoch, and the
counter `Update` is conditioned on the counter still being in it (see the counters paragraphs
below). The process remembers the epoch it last read; it reads it with a `GetItem` of the counter
item before its first sign-up. The three `Put`s are each conditioned on
`attribute_not_exists(pk)`, making `(provider, external_id)` unique at write time. A
`TransactionCanceledException` whose cancellation reasons have `ConditionalCheckFailed` on one of
the three `Put`s means the guard already existed (a racing duplicate `create_user`) and is mapped to
`Error::Conflict`. `ConditionalCheckFailed` on the counter `Update` alone means a recount started a
new epoch: the epoch is read again and the sign-up sent again, within the same
`UPDATE_MAX_ATTEMPTS`. A `TransactionConflict` cancellation or a `TransactionInProgressException` (another
sign-up or status change writing the `STATS#USERS` counters at that moment) writes nothing and is retried with backoff, up to
`UPDATE_MAX_ATTEMPTS`; any other transaction failure (e.g. a missing table, throttling) maps to
`Error::StoreError`. Guard items for users written before this invariant existed are backfilled
by `DynamoRepository::backfill_uniqueness_guards`, a one-off, idempotent migration step (each
write conditioned on `attribute_not_exists(pk)`, so re-running after a partial failure is safe).
Deployments must run that backfill to completion — leaving no user unguarded — before deploying
this guard-based `get_user_by_external_id`; a guard-less pre-existing user is invisible to it
even though its profile item still exists.

`update_user` writes conditionally on the integer `version` read at the start of the
read-modify-write (`ConditionExpression: (version = :read_version OR attribute_not_exists(version))
AND <counted_in as read>`, a missing `version` counting as the migration default `1`, and
`counted_in` compared with `=` or, when it was absent, `attribute_not_exists`), incrementing
`version` on every write; a `ConditionalCheckFailedException` means a concurrent writer already advanced the
item's `version`, and the read-modify-write is retried against the fresh value up to
`UPDATE_MAX_ATTEMPTS` before erroring with `Conflict` — a lost update cannot silently revert a
concurrent status change. DynamoDB can also refuse a write because another transaction on the same
item is in progress (`TransactionConflict`, which writes nothing); that is retried in the same way,
after a backoff so that the other write can commit.
Each attempt checks the status again (`UserStatus::transition_to`), as in the other stores, so a
status change that loses to a deletion is refused.

A patch that changes `status` writes the same version-conditioned user item through a
`TransactWriteItems` call instead of a plain `PutItem`, together with the adjustment of the
per-status counters. On a change to `Deleted` the transaction also has a `Delete` of the
uniqueness-guard item (`EXT#<provider>#<external_id>` / `UNIQUE`). All of these writes
succeed or none does, so a reader can never observe a `Deleted` user whose guard is
still standing (which would keep blocking re-registration) or a removed guard whose
status write did not land. A patch that does not change the status keeps the cheaper plain
versioned `PutItem`, and the guard is only ever touched
on the transition into `Deleted`. Removing the guard is what frees `(provider,
external_id)`: with no guard item, `get_user_by_external_id` returns `None` for that
identity and a subsequent `create_user` for the same pair writes a fresh guard rather than
losing to the guard's `attribute_not_exists(pk)` condition. The deleted user's profile item
itself is never removed — only its guard.

The `STATS#USERS` / `COUNTS` counters arrived in 0.3.0 and count only the users whose create
went through them. A user written before that (or written outside the adapter, by a restore or an
import) is not in them, and a status change of such a user on a table that was never recounted
adds -1 to its old bucket, which can take that bucket below zero. The adapter's own writes cannot
cause drift: every counter adjustment commits or is cancelled with its user write, and the
conditions on the user item make a retried status change find the new status and adjust nothing.
`count_by_status` reads a bucket below zero, or one that is not a whole number, as `0` and logs
a warning (`counter_clamped = true`, with `bucket` and the `observed` value) rather than
failing, so `GET /internal/stats` keeps answering, and `count_users` then reports
`recount = needed`. The bucket keeps its stored value, so the warning is not logged on every read:
a process logs it when it first reads the bucket that way, when the stored value changes, and once
an hour while it stays the same (`COUNTER_CLAMP_WARNING_INTERVAL`); the reads in between log at
debug level. A bucket that is not a number at all (written by hand) also reads as `0`, and
`observed` then names only its type; the writers do not tolerate it, because DynamoDB refuses the
`ADD` and with it the user write in the same transaction. A recount sets every bucket to a number.

**Counting epochs.** The counter item has an `epoch` (a ULID string, written by a recount), and each
`PROFILE` item has `counted_in`, the epoch in which that user is counted. An absent attribute is
the epoch of a counter that was never recounted, so a table that has never been recounted works
as before. The adapter keeps one invariant: in the counter's current epoch `E`, each bucket holds
exactly the number of users with that status whose `counted_in` is `E`. Every write keeps it:

- `create_user` writes `counted_in = E` and adds 1 to `active`, conditioned on the counter's
  `epoch` being `E`.
- A status change of a user counted in `E` adds -1 and 1 as before; of a user not counted in `E`, it
  only adds 1 to the new status and sets `counted_in = E`. Either way the counter `Update` is
  conditioned on `epoch = E` and the user `Put` on the `counted_in` read. The writer takes `E` to be
  the epoch its process last read, or else the user's own `counted_in`; if the condition on the
  counter fails, it reads the epoch again and starts again.
- A patch that does not change the status writes `counted_in` back as read, conditioned on it.
- Starting a recount is one `UpdateItem` that sets a fresh `epoch`, every bucket to `0`, `recount` to
  `running` and `recount_started_at`, and removes `recount_cursor` and `recount_completed_at`,
  conditioned on the counter's `epoch` being as read and no recount running in it. No user is
  counted in a fresh epoch, so the invariant holds. A recount runs in an epoch: a counter whose
  `recount` is `running` but that names no `epoch` (only a hand edit leaves one) has no running
  recount, for `count_users` and for a step alike, and a start replaces it.
- A recount transaction sets `counted_in = E` on up to 99 users, each conditioned on its status
  being the one the scan read and `counted_in` not being `E`, and adds them to the buckets of those
  statuses, conditioned on `epoch = E`.

**Recount (`recount_users`, `POST /internal/stats/recount`).** Each call is one step, and the
caller says whether it may start a recount (`UserRecountMode`). Every step reads the counter item
first. If its `recount` is `running` (in an `epoch`), the step carries on with that recount, whatever the mode: a
running recount is never started again. Otherwise a `Continue` step (no `start`) writes nothing
and answers with `examined` and `counted` at `0` and the state of the counts: `needed` if a bucket
is unusable (as `count_users` reports it), else `complete` if the counter's `recount` is
`complete`, else `idle` (never recounted, or no counter item). A `Start` step (`start=true`)
starts a recount with the conditional `UpdateItem` above. If that condition fails, another step
started a recount after the read: the step reads the counter again and carries on with that
recount if it is still running, or answers its state as a `Continue` step would (`complete` when
that recount has already finished). It never starts a second one, so `start=true` sent twice at
once starts exactly one epoch. A last call sent twice, the next call of a second client stepping
the same recount, or a call that only asks for the state cannot start a recount, because only
`Start` starts one. The step then reads strongly consistent
`Scan` pages from `recount_cursor` (the encoded `LastEvaluatedKey` of the last page done), counts
the users on the page whose `counted_in` is not `E`, and moves `recount_cursor` past the page with
an `UpdateItem` conditioned on `epoch = E`, `recount = running` and the cursor it started from. A
user whose condition fails in a recount transaction is read again (`GetItem`) and dropped if a
writer counted them meanwhile, or kept with the status read; a `TransactionConflict` or throttling
is retried after a backoff, at most `RECOUNT_MAX_ATTEMPTS` (8) times, then the step fails with
`Error::Conflict`. The step's plain `UpdateItem`s of the counter item (the start, and each move of
the cursor) are refused with `TransactionConflictException` while a sign-up or status change is
writing that item in its transaction; the SDK does not retry that, so the step does, within the
same limit. After each transaction the step pauses 100 ms, so that sign-ups and status
changes, which write the same counter item, are not refused while it runs. After about ten
seconds a step returns `running` at the end of its page; the step that reads the last page sets
`recount = complete` and `recount_completed_at` and removes `recount_cursor`. A step whose move of
the cursor fails because another step moved it carries on from there; one that finds a different
`epoch` fails with `Error::Conflict`. Steps from several processes may run at once.

Why a complete recount is right: once `E` starts, no user item leaves `counted_in = E` (writers set
or keep it, and writes prepared in an older epoch fail their condition), `PROFILE` items are never
deleted and keep their keys, and the scan pages, which are read after `E` started, cover the
whole table. `recount_cursor` only moves past a page once every user on it has `counted_in = E`,
and users created after `E` started have it from the start. So when the recount is complete,
every user is counted in `E`, once, and by the invariant the buckets equal the users' statuses.
While it runs, the buckets count only the users counted so far, and `count_users` reports
`recount = running`.

Cost: every step reads the counter item, and the recount as a whole reads the whole table once with
strongly consistent reads (1 RCU for each 4 KB of items of every kind, since the filter applies after
the read), plus about 2 WCU for each 1 KB of each user's `PROFILE` item and 2 WCU for the counter
for each transaction of up to 99 users. A step that fails, or a recount that is started again, does
not count anyone twice. It needs only `Scan`, `GetItem`, `UpdateItem` and the item actions of
`TransactWriteItems`.

Instances from before counting epochs must not write to a table once it has been recounted. Their
writes carry no condition on `epoch` or `counted_in`: a sign-up adds to the counter without
`counted_in`, so a running recount counts that user again, and an update replaces the whole
`PROFILE` item and so drops `counted_in`, after which the user's next status change is counted as
that of a user not yet counted. Neither breaks anything but the counts, and another recount, run
once only current instances write, corrects them. Until the first recount there is no difference:
no item has `epoch` or `counted_in`, and both versions write the same items.

## PostgreSQL (`adapters/postgres`)

Two tables via `sqlx`: `users` and `sessions`. `metadata` and `claims` are `JSONB`; `users`
carries a `version BIGINT NOT NULL DEFAULT 1` column — a store-managed optimistic-concurrency
counter that `create_user` writes as `1` and every read carries through unchanged. The
migration DDL adds the column with an idempotent `ALTER TABLE … ADD COLUMN IF NOT EXISTS`
step alongside the inline `CREATE TABLE`, so a `users` table that predates the column gets
it and an existing row reads back as `1`. Indexes cover `(external_id, provider)` and
`sessions.user_id`. A unique violation on insert (SQLSTATE `23505`) maps to
`Error::Conflict` rather than `Error::StoreError`, so a racing duplicate `create_user` is
distinguishable from an infrastructure failure. `create_pool(url, max_connections,
run_migrations)` builds the connection pool and, unless `run_migrations` is `false`, executes
the adapter's idempotent migrations (`CREATE TABLE IF NOT EXISTS …`, run via sqlx's raw
simple-query path since the migration DDL is multi-statement) before returning — like
SQLite, a fresh database is ready to serve after startup with no external migration step.
With `run_migrations = false`, `create_pool` only connects, leaving DDL to an out-of-band
process — for locked-down deployments where the app role has no DDL rights. When the migration
is instead denied by Postgres itself — the connected role lacks DDL rights and the DDL fails
with SQLSTATE `42501` (`insufficient_privilege`) — `create_pool` degrades only after verifying
the invariants the migration would have established. It logs a structured warning and probes
for the `users` and `sessions` tables; the `idx_users_external_id_provider` index, which must
exist on the service's own `users` table (not on a table with the same name in another schema), be **unique**, and be **partial** (`indisunique` and a non-null `indpred` in `pg_index`);
and the `users.version` column. The pool is returned only when every probe passes. If any is
missing or the probe itself fails, `create_pool` returns the **original** migration error and
startup fails — an inconclusive probe must not mask denied DDL. Table presence alone is not
sufficient: the partial unique index is the only enforcer of one live user per
`(provider, external_id)`, and the registration path depends on the database raising `23505`.
Every other migration failure still fails fast. Implements both repository traits.

The `(external_id, provider)` index is a *partial* unique index, `WHERE status !=
'deleted'`: uniqueness is enforced only among live users, so a soft-deleted row frees its
identity for re-registration rather than permanently occupying the slot. Because
`CREATE UNIQUE INDEX IF NOT EXISTS` cannot turn a pre-existing full index into a partial
one, the inline DDL also runs an explicit `DROP INDEX IF EXISTS idx_users_external_id_provider`
immediately before recreating it with the `WHERE` predicate — idempotent on both a fresh
database (the `DROP` is a no-op) and one that predates this migration (the full index is
replaced). `get_user_by_external_id` adds `AND status != 'deleted'` so a deleted row is
never returned to the exchange flow, matching the index's own predicate.

`sessions` carries `family_id TEXT`, `generation INTEGER NOT NULL DEFAULT 0` and
`rotated_at` alongside the existing columns, added by the same idempotent `ALTER TABLE` step
that added `users.version` (`ADD COLUMN IF NOT EXISTS` on Postgres, a bare `ADD COLUMN` on
SQLite). `family_id` is nullable: a session row written before rotation shipped needs no
backfill, and its first redemption mints a family for the replacement and deletes the legacy
row without writing a retirement record — there is no prior generation to detect reuse
against. A second table holds the retirement records:

```sql
CREATE TABLE IF NOT EXISTS retired_refresh_tokens (
    refresh_token_hash  TEXT PRIMARY KEY,
    family_id           TEXT NOT NULL,
    user_id             TEXT NOT NULL,
    successor_hash      TEXT NOT NULL,
    session_kind        TEXT NOT NULL DEFAULT 'first_party',
    retired_at          TIMESTAMPTZ NOT NULL,
    expires_at          TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_retired_family ON retired_refresh_tokens (family_id);
CREATE INDEX IF NOT EXISTS idx_retired_expires_at ON retired_refresh_tokens (expires_at);
```

(On SQLite, `retired_at` and `expires_at` are `TEXT`, matching its `sessions` table.)
`sessions` also carries a nullable `location` column (JSON text on SQLite, `JSONB` on PostgreSQL),
added by the same idempotent `ALTER TABLE … ADD COLUMN` step as `family_id`, `generation`, and
`rotated_at`; existing rows keep `NULL`, which reads back as no location. `list_live_sessions` selects
the user's unexpired rows, newest `created_at` first, bounded by `limit`.
`rotate_refresh_token` runs its delete, retirement insert and replacement insert inside one
`BEGIN … COMMIT`. The compare-and-swap condition is the delete's affected-row count: zero
rows means the live generation moved, the transaction rolls back and the method returns
`false`. `cleanup_expired_sessions` sweeps both tables and its count covers both.

Every comparison with the current time, in every table, uses the service's clock, never the
database's. On PostgreSQL, `cleanup_expired_sessions` and `count_active_sessions` bind the
service's `now` (`expires_at < $1`, `expires_at > $1`) instead of reading `NOW()`, as the reads
do: a database clock that runs ahead would otherwise remove a session, a retirement record, a
transaction or a code that the service still treats as live, and one that runs behind would
count sessions that have ended. The clock is that of the instance that runs the sweep: when
several instances share a database and their clocks differ, an instance whose clock is ahead
removes a row up to that difference before an instance that is behind stops treating it as
live. An older instance that still sweeps by `NOW()` during a rolling upgrade keeps doing so
until it is replaced. Column defaults such as `created_at DEFAULT now()` are never relied on:
every write binds its timestamps.

On PostgreSQL, `revoke_family`, `revoke_all_user_sessions` and `revoke_user_sessions_by_kind` run their
two `DELETE`s in a `REPEATABLE READ` transaction. Under the default `READ COMMITTED`, a `DELETE` that had
to wait for a refresh finds the old row gone and does not see the row that replaced it, so the session
would stay live after a reported success. Under `REPEATABLE READ` PostgreSQL refuses that `DELETE` with
SQLSTATE `40001`, and the transaction is run again, at most 5 times in all (`REVOCATION_MAX_ATTEMPTS`)
before it fails with `Error::StoreError`. A transaction that PostgreSQL aborts to break a deadlock
(`40P01`) is run again the same way. SQLite has one writer at a time, so its revocations wait for a
refresh and then see what it wrote.

`sessions` also carries `session_kind TEXT NOT NULL DEFAULT 'first_party'`, `audience TEXT NOT NULL DEFAULT ''`, `client_id TEXT`, `client_name TEXT`, and `scopes JSONB NOT NULL DEFAULT '[]'::jsonb`, and `retired_refresh_tokens` carries `session_kind TEXT NOT NULL DEFAULT 'first_party'`, added by idempotent `ALTER TABLE … ADD COLUMN IF NOT EXISTS` statements in `MIGRATIONS`. The `42501` `migration_invariants_hold` probe, which today checks only the tables, the partial unique index, and `users.version`, is extended to require all six new columns, so a role without DDL rights starts only against a schema an operator has already migrated out of band. Existing rows read back with `session_kind = FirstParty`, `audience = ""` (resolved in core to `[token].audience`), `client_id = None`, `client_name = None`, and `scopes = []`. `rotate_refresh_token` conditions its `DELETE FROM sessions` on `refresh_token_hash = $1 AND scopes = $2` inside the same `BEGIN … COMMIT` and copies `live.session_kind` onto the inserted `retired_refresh_tokens` row. `revoke_user_sessions_by_kind` runs inside one transaction: `DELETE FROM sessions WHERE user_id = $1 AND session_kind = $2` and `DELETE FROM retired_refresh_tokens WHERE user_id = $1 AND session_kind = $2`, returning `sessions` rows affected (legacy rows and empty-`family_id` rows carry column default `'first_party'`, so they match `FirstParty` and are untouched by `OauthClient`). `update_session_scopes` runs `UPDATE sessions SET scopes = $1 WHERE refresh_token_hash = $2 AND family_id = $3 AND scopes = $4` (`$4` = `expected_scopes`) and reports `rows_affected == 1`.

OAuth 2.1 transactions and authorization codes live in two further tables in `MIGRATIONS`:

```sql
CREATE TABLE IF NOT EXISTS oauth_auth_transactions (
    tx_id               TEXT PRIMARY KEY,
    state               TEXT NOT NULL,
    upstream_provider   TEXT NOT NULL,
    upstream_state_hash TEXT NOT NULL,
    upstream_nonce_hash TEXT NOT NULL,
    client_id           TEXT NOT NULL,
    client_name         TEXT NOT NULL,
    client_uri          TEXT,
    logo_uri            TEXT,
    redirect_uri        TEXT NOT NULL,
    code_challenge      TEXT NOT NULL,
    resource            TEXT NOT NULL,
    requested_scopes    JSONB NOT NULL DEFAULT '[]',
    client_state        TEXT,
    user_id             TEXT,
    email               TEXT,
    display_name        TEXT,
    nonce_hash          TEXT,
    created_at          TIMESTAMPTZ NOT NULL,
    expires_at          TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_oauth_auth_tx_expires_at ON oauth_auth_transactions (expires_at);

CREATE TABLE IF NOT EXISTS oauth_auth_codes (
    code_hash           TEXT PRIMARY KEY,
    family_id           TEXT NOT NULL,
    user_id             TEXT NOT NULL,
    client_id           TEXT NOT NULL,
    client_name         TEXT NOT NULL,
    redirect_uri        TEXT NOT NULL,
    resource            TEXT NOT NULL,
    scopes              JSONB NOT NULL DEFAULT '[]',
    code_challenge      TEXT NOT NULL,
    provider            TEXT NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL,
    expires_at          TIMESTAMPTZ NOT NULL,
    consumed_at         TIMESTAMPTZ,
    retain_until        TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_oauth_auth_codes_retain_until ON oauth_auth_codes (retain_until);
CREATE INDEX IF NOT EXISTS idx_oauth_auth_codes_user_id ON oauth_auth_codes (user_id);
```

`approve_auth_transaction`, `deny_auth_transaction`, and `consume_authorization_code` execute inside `BEGIN … COMMIT` transactions (`SELECT … FOR UPDATE` for constant-time `nonce_hash` verification so a mismatch leaves the row intact, and atomic consume/insert). `cleanup_expired_sessions` additionally deletes from `oauth_auth_transactions WHERE expires_at < $1` and `oauth_auth_codes WHERE retain_until < $1` (`$1` is the service's `now`), folding both row counts into its return value. The `42501` privilege-degradation probe in `create_pool` also verifies that `oauth_auth_transactions` and `oauth_auth_codes` exist when DDL is denied.

`list_authorization_codes` selects `WHERE user_id = $1 AND COALESCE(consumed_at, expires_at) > $2`. `cancel_authorization_code` is one `DELETE … WHERE code_hash = $1 AND consumed_at IS NULL`, and `update_authorization_code_scopes` one `UPDATE … WHERE code_hash = $2 AND consumed_at IS NULL AND scopes = $3`; against a concurrent consumption, the statement that gets the row lock second matches nothing. `idx_oauth_auth_codes_user_id` only makes the listing faster: without it (`run_migrations = false`, or DDL denied) the listing reads the whole table, and the probe does not look for it.

## SQLite (`adapters/sqlite`)

Single-file `sqlx` store with WAL mode and foreign-key enforcement; `metadata`/`claims` stored
as JSON `TEXT`. `users` carries the same store-managed `version INTEGER NOT NULL DEFAULT 1`
column as PostgreSQL; `create_pool(path)` runs the inline DDL and then an idempotent
`ALTER TABLE` step (SQLite's `ADD COLUMN` has no `IF NOT EXISTS` form) that adds the column
to a `users` table that predates it, defaulting existing rows to `1`. The same
partial `(external_id, provider)` unique index (`WHERE status != 'deleted'`, with the same
`DROP INDEX IF EXISTS` + recreate upgrade step for a database that predates it) and
`get_user_by_external_id` deleted-exclusion apply as Postgres, and SQLite's unique-violation
extended result code (`2067`, `SQLITE_CONSTRAINT_UNIQUE`) maps to `Error::Conflict` the same
way as Postgres's `23505`.

As in Postgres, `sessions` carries `family_id TEXT`, `generation INTEGER NOT NULL DEFAULT 0`
and `rotated_at` (added by the same idempotent `ALTER TABLE` upgrade step; nullable
`family_id`, legacy rows migrated on first redemption), a `retired_refresh_tokens` table
holds the retirement records — same DDL, with `retired_at`/`expires_at` as `TEXT` matching
its `sessions` table — rotation is one `BEGIN IMMEDIATE … COMMIT` whose compare-and-swap
condition is that the live row is found and the delete then removes it, and
`cleanup_expired_sessions` sweeps both tables with its count covering both. Implements both
repository traits — the zero-dependency single-host option.

A file database uses a pool of up to 5 connections. The path `:memory:`, or a `file:` URI whose
path is `:memory:` or whose query sets `mode=memory` (sqlx opens every path with URI support), opens
an in-memory database instead, on a pool of one connection that has no idle timeout and no maximum
lifetime, and that is not tested before each use. Its data lasts as long as the pool. `create_pool`
does not parse the path to tell the two apart: it opens one connection, asks SQLite whether the
database has a file (`pragma_database_list`), and closes it. So the pool always matches what SQLite
opened, whatever the URI's percent-escapes, fragment or repeated `mode=`; an empty path, which
SQLite opens as a private temporary database, is treated like `:memory:`. The server
opens one pool for users and one for sessions, so in memory these are two separate databases;
neither repository reads the other's tables. The exception is a URI with `cache=shared`, which
both pools open as one database, as they do a file.

As in Postgres, `sessions` carries `session_kind TEXT NOT NULL DEFAULT 'first_party'`, `audience TEXT NOT NULL DEFAULT ''`, `client_id TEXT`, `client_name TEXT`, and `scopes TEXT NOT NULL DEFAULT '[]'` (compact canonical JSON array text produced by `serde_json::to_string`, `"[]"` when empty), and `retired_refresh_tokens` carries `session_kind TEXT NOT NULL DEFAULT 'first_party'`, added by the same `pragma_table_info`-guarded idempotent `ALTER TABLE` upgrade step (`SESSION_FAMILY_COLUMNS` and a matching `retired_refresh_tokens` column guard). `rotate_refresh_token` conditions its `DELETE FROM sessions` on `refresh_token_hash = ?1 AND scopes = ?2` inside `BEGIN IMMEDIATE … COMMIT` and copies `live.session_kind` onto the inserted `retired_refresh_tokens` row. `revoke_user_sessions_by_kind` runs `DELETE FROM sessions WHERE user_id = ?1 AND session_kind = ?2` and `DELETE FROM retired_refresh_tokens WHERE user_id = ?1 AND session_kind = ?2` inside one `BEGIN … COMMIT` and returns `sessions` rows affected. `update_session_scopes` runs `UPDATE sessions SET scopes = ?1 WHERE refresh_token_hash = ?2 AND family_id = ?3 AND scopes = ?4` (`?4` = the canonical JSON text of `expected_scopes`) and reports `rows_affected == 1`.

`MIGRATIONS` also creates the same `oauth_auth_transactions` and `oauth_auth_codes` tables (with `TEXT` ISO-8601 timestamps and `TEXT` JSON arrays for `requested_scopes` / `scopes`, plus the three indexes). Atomic transitions (`claim_auth_transaction_for_callback`, `approve_auth_transaction`, `deny_auth_transaction`, `consume_authorization_code`) execute inside `BEGIN … COMMIT` transactions, and `cleanup_expired_sessions` sweeps both tables alongside `sessions`, `retired_refresh_tokens`, and `single_use`. Listing, cancelling and narrowing codes are the same single statements as in Postgres.

## Session-only stores

- **LMDB (`adapters/lmdb`)** — embedded `heed` store with seven named databases (`max_dbs(7)`): `sessions`
  (hash → session), `user_sessions` (user → set of hashes for revoke-all), `retired_tokens`
  (hash → retirement record), `family_index` (`{family_id}\0{hash}` → kind, for
  `revoke_family`), `single_use` (digest key → RFC 3339 expiry), `oauth_auth_tx`, and
  `oauth_auth_codes` (OAuth 2.1; below). `rotate_refresh_token` performs all of its reads and writes inside a
  single `heed` write transaction, which is where its compare-and-swap condition is
  evaluated. Constructed with a path and a max map size in MB.
  `cleanup_expired_sessions` commits its deletes in fixed-size batches (256 keys per
  write transaction) rather than one all-or-nothing transaction. LMDB is copy-on-write,
  so a delete must allocate dirty pages before it frees old ones: the shipped
  single-transaction sweep itself fails `MDB_MAP_FULL` on a map filled past roughly 95%,
  which means a reaper wired up after the store has wedged cannot rescue it — recovery
  from a full map is raising `max_size_mb` and restarting, then reaping. Batching keeps
  the reaper effective up to the boundary; the scheduled reaper is what keeps a healthy
  deployment from ever reaching it.
- **Valkey/Redis (`adapters/valkey`)** — `fred` client; keys `{prefix}session:{hash}`,
  `{prefix}retired:{hash}` hashes, a `{prefix}family:{family_id}` set, and a
  `{prefix}user_sessions:{user_id}` set, all TTL'd like the session keys they accompany,
  plus a `{prefix}active_sessions` counter and `{prefix}single_use:{digest}` claims
  (`SET NX PX` / `GETDEL`, natively expiring). A session write applies the hash, its TTL, the
  user-set membership, an `INCR` of the counter, and a bump of the user set's own TTL —
  atomically (single pipeline). The rotation swap runs as one `EVAL`'d Lua script rather
  than a pipeline: it is conditional on the live hash still existing, and a pipeline gives
  batching without atomicity or a condition (the unconditional writes on the
  `store_refresh_token` path keep their pipeline). The set-TTL bump uses `EXPIRE … GT`
  (only-extend), so a concurrent shorter-lived write can never shorten the set's life, and
  idle users' index sets expire on their own. A session whose `expires_at` is not in the
  future is rejected, so no TTL-less key is ever created. `count_active_sessions` reads the
  counter, which is maintained by `INCR` on store and decrement on explicit revoke; natural
  TTL expiry cannot decrement it, so it drifts upward between cleanups. The counter is
  reconciled state, not an invariant the adapter establishes, so a decrement that would go
  negative **clamps the key to zero and emits one structured warning** (`counter_clamped =
  true`, with the observed value) instead of asserting — no counter comparison may unwind;
  the same rule binds `revoke_family` and the rotation script. Once a revocation's delete has
  committed, it reports success: a failure of the counter decrement or of an index-set `SREM`
  after it is logged as a warning and left to the cleanup, because the session is gone either
  way. The same holds for the `family` set `SREM` that follows each retirement record a bulk
  revocation deletes; a failure to scan, read or delete those records still fails it. `cleanup_expired_sessions`
  prunes `user_sessions` and `family` set members whose keys no longer exist, reconciles the
  counter by recomputing it from a SCAN of live `{prefix}session:*` keys with one `SET`, and
  returns the number of members pruned; session bodies themselves need no sweep. It does not
  read the counter back, because a sign-in or revocation may change it at once. It leaves it to
  Valkey to delete a `user_sessions` or `family` set with its last member, and so does the
  retirement-record sweep. Deleting an empty set itself could drop a session stored at that
  moment, and no listing, bulk revocation or family revocation would find it.
  `revoke_family`, `revoke_all_user_sessions`, and `revoke_user_sessions_by_kind` each run
  their live half as **one `EVAL`'d Lua script** (`REVOKE_FAMILY_SCRIPT`,
  `REVOKE_USER_SESSIONS_SCRIPT`), for the same reason rotation does: enumerating an index set
  and deleting what it names in separate round trips lets a rotation commit in between, swap a
  fresh hash into the same sets, and leave the replacement live behind a reported success. As
  scripts they are atomic with respect to `ROTATION_SCRIPT` — a rotation either committed
  first (its replacement is already indexed and is removed) or runs afterwards (its live row
  is gone and its compare-and-swap fails) (SR5). The counter decrement and the
  `{prefix}retired:*` sweep stay outside the script: once it returns, no matching live session
  exists for a rotation to retire, so the records the sweep finds are final.
  `list_live_sessions` is one script too (`LIST_USER_SESSIONS_SCRIPT`), which reads the
  `user_sessions` set and every session it names. Reading them in separate round trips would miss a
  session that is refreshed in between, because the old key is gone and the set that was read does not
  name the new one.

Both serialize `location` inside the stored session record (absent in older records). They list
through the same per-user index `revoke_all_user_sessions` uses (`user_sessions`), skipping members
whose session record is missing or expired, since those indexes can outlive the sessions they name.
LMDB reads the index and the records in one read transaction.
Both stores persist `session_kind`, `audience`, `client_id`, `client_name`, and `scopes` on every session record and `session_kind` on every retirement record: LMDB via JSON serialization of `Session` and `RetiredRefreshToken` (older records deserialize via `#[serde(default)]` as `FirstParty`, `""`, `None`, `None`, `[]`) and Valkey as hash fields on `{prefix}session:{hash}` (with `scopes` stored as a compact canonical JSON array string produced by `serde_json::to_string`; absent fields on older hashes read back with the same defaults) and `session_kind` on `{prefix}retired:{hash}` (written by `ROTATION_SCRIPT`; absent/empty reads as `"first_party"`, and any unrecognized non-empty `session_kind` on a live or retired hash surfaces as `Error::StoreError`). LMDB's `rotate_refresh_token` checks `live.scopes == replacement.scopes` inside its single write transaction before rotating, `revoke_user_sessions_by_kind` runs inside one exclusive write transaction scanning `user_sessions` (prefix `{user_id}:`) and `retired_tokens` and deleting only live and retired entries whose `session_kind` matches (plus their `user_sessions` and `family_index` filings) while returning the matching live count, and `update_session_scopes` mutates `session.scopes` inside one write transaction conditioned on `(token_hash, family_id)` and on `session.scopes == expected_scopes`. Valkey's `ROTATION_SCRIPT` checks that the live hash's `scopes` field (defaulting absent/empty to `"[]"`) equals `replacement.scopes` before swapping and stamps `session_kind` onto `{prefix}retired:{hash}`; `revoke_user_sessions_by_kind` (inside the single `REVOKE_USER_SESSIONS_SCRIPT` for its live half) reads `SMEMBERS {prefix}user_sessions:{user_id}`, inspects each existing `{prefix}session:{hash}` (skipping missing/expired keys so an expired key is never treated as a live `first_party` session, defaulting absent/empty `session_kind` to `FirstParty`, and failing with `Error::StoreError` on an unrecognized value), multi-key `DEL`s matching live keys, clamps `{prefix}active_sessions` by the actual deleted count, `SREM`s only matching hashes from `{prefix}user_sessions:{user_id}` and — when `family_id` is non-empty — from `{prefix}family:{family_id}`, and sweeps `{prefix}retired:*` removing only records matching `(user_id, session_kind)` (defaulting absent/empty `session_kind` to `FirstParty`) plus their `{prefix}family:{family_id}` memberships (Valkey deletes each set with its last member) while returning the deleted live-key count; `update_session_scopes` runs a single `EVAL`'d Lua script conditioned on `EXISTS KEYS[1]`, `HGET KEYS[1] 'family_id' == ARGV[1]`, and the `scopes` field (defaulting absent/empty to `"[]"`) equalling the canonical JSON text of `expected_scopes`; it preserves the key's TTL.

OAuth 2.1 transactions and authorization codes in the session-only stores:

- **LMDB (`adapters/lmdb`)** — OAuth 2.1 storage: `oauth_auth_tx` (`tx_id` → JSON `AuthTransaction`) and `oauth_auth_codes` (`code_hash` → JSON `AuthorizationCode`). Every transition, `approve_auth_transaction`, `consume_authorization_code`, `cancel_authorization_code`, and `update_authorization_code_scopes` runs inside a single `heed::RwTxn`. `list_authorization_codes` reads every stored code in one read transaction, since there is no index by user; it skips rows that do not decode, as the sweep does. `cleanup_expired_sessions` sweeps expired entries from both databases in the existing `LMDB_CLEANUP_BATCH_SIZE` (256-key) batched write transactions.
- **Valkey/Redis (`adapters/valkey`)** — adds JSON string keys `{prefix}oauth_tx:{tx_id}` (TTL `expires_at - now`) and `{prefix}oauth_code:{code_hash}` (TTL `retain_until - now`), enforcing the same `>= 1s` TTL floor as sessions so no immortal key is written. Conditional transitions (`claim_auth_transaction_for_callback`, `set_auth_transaction_awaiting_consent`, `approve_auth_transaction`, `deny_auth_transaction`, `consume_authorization_code`, `cancel_authorization_code`, `update_authorization_code_scopes`) execute as `EVAL`'d Lua scripts so read-check-write is atomic (`consume_authorization_code` updates the key's `EXPIRE` to `retain_until - now`). Both key families expire natively and do not touch `{prefix}active_sessions`. The set `{prefix}user_oauth_codes:{user_id}` indexes a user's recent codes. Its members are `{expires_at}:{code_hash}`, with `expires_at` in whole epoch seconds rounded up. The approval script adds the member together with the code, drops members that expired more than `AUTH_CODE_LOOKBACK_MAX` (1 hour) ago and members that are not a whole number followed by `:` (which `list_authorization_codes` refuses to read), and keeps the set's TTL at least that long after the last code expires. `list_authorization_codes` reads the set and then the codes that can match, and skips members whose code is gone. A code approved by an older version is not in the set, so revoking or narrowing its session misses it until it expires, as it did in that version.

Both implement `SessionRepository` only and are selected via `[session_repository]`. Every
session adapter stores retirement records alongside sessions and passes the session-store
conformance suite ([02-ports-and-adapters.md](02-ports-and-adapters.md)), which is what
makes rotation and reuse detection a property of the port rather than of whichever backend
a deployment happens to configure.

## Single-use records

Every store holds the [`SingleUseRecord`](01-domain-model.md) entities behind the
`SessionRepository` single-use operations, using each adapter's natural atomic primitive, so
each is one round trip everywhere. `single_use_exists` is a strongly consistent `GetItem`, a
`SELECT`, an `EXISTS`, or a read transaction, and evaluates `expires_at` like the other two. A
record is live while `expires_at > now` and claimable once `expires_at <= now`, so the three agree
on every key (`single_use_conformance::answers_agree_around_expiry`). Every store but Valkey
compares with the service's clock (`$now`), never the database's; Valkey lets the record expire
by its own TTL:

| Adapter | Layout | `put_single_use` | `take_single_use` |
|---|---|---|---|
| DynamoDB | `pk = SINGLEUSE#<key>`, `sk = SINGLEUSE`, `expires_at_precise` in epoch seconds to the nanosecond, `expires_at` in whole epoch seconds rounded down, numeric `ttl` rounded up | `PutItem` conditioned on `attribute_not_exists(pk) OR expires_at_precise <= :now OR (attribute_not_exists(expires_at_precise) AND expires_at <= :now)` | `DeleteItem` conditioned on `attribute_exists(pk)`, with `ReturnValues=ALL_OLD` (a failed condition is not-found), live if the returned item's expiry is after now (`expires_at_precise` if it has one, else `expires_at`) |
| Postgres / SQLite | `single_use(key PRIMARY KEY, expires_at)` | `INSERT … ON CONFLICT (key) DO UPDATE … WHERE single_use.expires_at <= $now`, rows affected reports the result | `DELETE … WHERE key = $1 AND expires_at > $now RETURNING 1` |
| Valkey | `{prefix}single_use:{key}` | `SET … NX PX <ttl>`, the time left rounded up to the millisecond; a past expiry writes nothing and is answered by `EXISTS` | `GETDEL` |
| LMDB | `single_use` named DB | one write txn: read, treat an expired value as absent, write | one write txn: read, delete, report whether the value was live |

In DynamoDB, `expires_at_precise` is the expiry that this version compares. `expires_at` is kept in
the form that 0.7.0 and earlier wrote, because an instance of such a version that shares the table
during an upgrade or after a rollback parses it as an integer, and fails on anything else after its
`take_single_use` has deleted the record. A record written by such a version has no
`expires_at_precise`, and expires at its `expires_at`.

DynamoDB and Valkey expire records natively; Postgres, SQLite and LMDB rely on the
`cleanup_expired_sessions` sweep for space reclamation only — both operations already
evaluate `expires_at`, so an unswept record is never mistaken for a live one. The sweep removes
single-use records by the service's clock too (Postgres binds `$now`, not `NOW()`, as it does
for every table it sweeps), so a database clock that runs ahead cannot remove a record that is
still live. Storage keeps only the namespaced digest key and the expiry: no raw nonce or raw
assertion material is ever written.

Every session adapter instruments its three session methods identically:
`#[instrument(skip(self, session), fields(user_id = %session.user_id))]` on the write path and
`#[instrument(skip(self, token_hash), fields(token_hash))]` on the lookup and revoke paths. The
token hash and the session's client provenance (`ip_address`, `user_agent`, `device_id`) never
become span field values on any backend.

## Logical schema (`schemas/datamodel.schema.json`)

The adapter-agnostic contract every store satisfies, defining `User`, `Session`,
`RetiredRefreshToken`, `AuditEvent`, `SingleUseRecord`, `AuthTransaction`, and
`AuthorizationCode` with their required fields and
the `status` / `severity` / `outcome` enums. It is the cross-adapter source of truth; the
service's typed entities and [canonical-types.schema.json](canonical-types.schema.json)
mirror it.

## Assumptions and open questions

### Assumptions

- DynamoDB TTL is enabled on the `ttl` attribute in deployments that rely on automatic
  expiry; long-lived runtimes schedule their own sweeps regardless (the session reaper,
  [04-http-api.md](04-http-api.md) → Bootstrap), and Lambda deployments drive
  `POST /internal/sessions/cleanup` from an external scheduler.
- The DynamoDB table exists before the service starts (created by the deployment's IaC, not by
  the adapter). The adapter makes no `Query` call and reads no index, so the table needs no GSI and the
  IAM policy needs no `dynamodb:Query` and no `index/*` resource. The actions it does need are
  `GetItem`, `BatchGetItem`, `PutItem`, `UpdateItem`, `DeleteItem`, `BatchWriteItem` and `Scan`
  on the table; `TransactGetItems` and `TransactWriteItems` are authorized per item against
  `GetItem`, `PutItem`, `UpdateItem` and `DeleteItem`, and no transaction uses `ConditionCheck`.

### Decisions

- *Single-table DynamoDB.* **Users and sessions share one table.** Direct `GetItem`
  on the token hash for refresh, a strongly consistent read of the user's roster for revoke-all,
  and TTL-driven cleanup with no extra infrastructure. Nothing reads GSI1, nothing writes its keys
  any more, and the reference tables no longer define it.
- *JSON columns for extensible maps.* **`metadata`/`claims` are JSONB (Postgres) / TEXT JSON
  (SQLite) / JSON strings (DynamoDB).** Schema-less extension fields without migrations per claim.
- *SQLite write lock before the first read.* **A SQLite transaction that reads before it writes
  opens with `BEGIN IMMEDIATE`; one that opens with a write uses plain `BEGIN`.** SQLite does not
  apply the busy timeout when a read transaction upgrades to a write: if another connection is
  writing, or has committed since the read, the upgrade fails at once with `database is locked`.
  Rotation is the only transaction that reads first, and under a plain `BEGIN` unrelated users
  refreshing at the same moment failed each other's requests. The wait is sqlx's default busy
  timeout of 5 seconds; a transaction that cannot get the lock in that time still fails with
  `database is locked`.
- *One connection for `:memory:`.* **An in-memory SQLite pool, also one opened by a `file:` URI, holds a single connection and never
  closes it.** SQLite gives each connection to `:memory:` its own empty database and deletes it
  when the connection closes (with `cache=shared`, when the last connection closes). With several connections the startup migrations ran against
  different databases and failed with `duplicate column name`, and sqlx's default idle timeout
  (10 minutes) and maximum lifetime (30 minutes) would discard the data of a running service. So
  would sqlx's default test of a connection before each use: a caller cancelled during the test,
  as when a client disconnects, makes sqlx close the connection.
- *Embedded/in-memory session stores.* **LMDB and Valkey cover session-only topologies.** A
  single-host SQLite+LMDB or a fleet with SQL+Valkey can each be expressed in config.

### Open questions

- `count_active_sessions` on DynamoDB relies on a scan, cached for `internal_api.stats_cache_ttl`;
  at large table sizes a maintained counter item or a stream-fed aggregate may be needed. Not yet
  addressed. (`count_by_status` reads the `STATS#USERS` counters. On a table from before 0.3.0
  they are wrong until an operator runs a recount, `POST /internal/stats/recount?start=true`, which can run
  while the service does.)
