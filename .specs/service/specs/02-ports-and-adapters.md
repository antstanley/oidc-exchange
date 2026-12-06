# Ports and Adapters

**Status:** Implemented · **Date:** 2026-12-04 · **Owner:** Ant Stanley · **Scope:** crates/core/src/ports, crates/adapters

> **Read first:** [.specs/architecture-principles.md](../../architecture-principles.md) for
> the inward-dependency rule and why ports are `Box<dyn Trait>`.

The core declares eight port traits in `crates/core/src/ports/`. Adapters in
`crates/adapters/`, `crates/providers/`, and — for the in-process rate limiter —
`crates/server/` implement them. Every method returns the core's `Result<T>`; adapters
convert native errors into the domain [`Error`](04-http-api.md) at the boundary.

## Port traits

### UserRepository (`ports/repository.rs`)

```rust
async fn get_user_by_id(&self, user_id: &str) -> Result<Option<User>>;
async fn get_user_by_external_id(&self, external_id: &str, provider: &str) -> Result<Option<User>>;
async fn create_user(&self, user: &NewUser) -> Result<User>;
async fn update_user(&self, user_id: &str, patch: &UserPatch) -> Result<User>;
async fn delete_user(&self, user_id: &str) -> Result<()>;
async fn count_by_status(&self) -> Result<HashMap<String, u64>>;
async fn count_users(&self) -> Result<UserCounts>;      // default: count_by_status, recount None
async fn recount_users(&self, mode: UserRecountMode) -> Result<UserRecount>; // default: complete, nothing examined
async fn list_users(&self, cursor: Option<&str>, limit: u32) -> Result<UserPage>;
```

`count_users` and `recount_users` have default implementations, which are right for a store that
counts its users on every read (PostgreSQL, SQLite): nothing is known to be wrong, and there is
nothing to recount. A store that keeps counts of its own (DynamoDB) overrides both. `recount_users`
does one bounded step of the running recount and reports whether it is complete; the caller
repeats it with `UserRecountMode::Continue` until it is. Only `UserRecountMode::Start` starts a
recount, and only when none is running; a `Continue` step with none running writes nothing and
reports the state of the counts (`complete`, `needed` or `idle`). Once complete, the counts match the users' statuses, also when users were written while it
ran; a failed step leaves the counts consistent with the work done so far, so it can be repeated.

`list_users` reads one page. `cursor` is the opaque `next_cursor` of the previous page (`None` starts
the listing), valid only against the adapter that issued it; an unparseable or tampered one is
`Error::InvalidRequest`. `limit` has already been clamped by the service to at most
`MAX_ADMIN_PAGE_SIZE` (200), and every adapter pushes it into the store. `UserPage.next_cursor` is
`None` only after the last page; a page can be shorter than `limit` before then.

`get_user_by_id` returns the user as of the most recent write, by any instance. The service looks at
the user after it has stored a session or an authorization code, so a stale answer would let either
outlive a suspension, and refuse a user who has just registered. A refresh without rotation looks at
the user after it has signed the access token.

`create_user` fails with `Error::Conflict` when a live user with the same
`(provider, external_id)` already exists — every adapter maps its native uniqueness
violation (SQL unique index, DynamoDB transaction cancellation) to this variant so callers
can distinguish "already registered" from an infrastructure failure. `update_user` applies
a patch atomically with respect to concurrent updates using the user's integer `version`:
the write is conditioned on the version that was read and increments it, so two racing
patches serialize and neither silently overwrites the other's fields. A status in the patch is
set with `UserStatus::transition_to` on the user that this write replaces, so a change that the
[user lifecycle](01-domain-model.md) does not allow is refused with `InvalidRequest` and writes
nothing. Every write raises `version` by exactly one; the service uses that to see whether another
request came in between. `delete_user` is `update_user` with the status `Deleted`. It frees
the `(provider, external_id)` key: after a delete, `get_user_by_external_id` returns
nothing for that identity and `create_user` succeeds as a new user.

### SessionRepository (`ports/repository.rs`)

```rust
async fn store_refresh_token(&self, session: &Session) -> Result<()>;
async fn get_session_by_refresh_token(&self, token_hash: &Secret<String>) -> Result<Option<Session>>;
async fn revoke_session(&self, token_hash: &Secret<String>) -> Result<bool>;
async fn resolve_refresh_token(&self, token_hash: &str) -> Result<RefreshResolution>;
async fn rotate_refresh_token(&self, live_hash: &str, replacement: &Session) -> Result<bool>;
async fn revoke_family(&self, user_id: &str, family_id: &str) -> Result<u64>;
async fn revoke_all_user_sessions(&self, user_id: &str) -> Result<u64>;
async fn revoke_user_sessions_by_kind(
    &self,
    user_id: &str,
    session_kind: SessionKind,
) -> Result<u64>;
async fn update_session_scopes(
    &self,
    token_hash: &Secret<String>,
    family_id: &str,
    expected_scopes: &[String],
    new_scopes: &[String],
) -> Result<bool>;
async fn list_live_sessions(&self, user_id: &str, now: Timestamp, limit: usize) -> Result<Vec<Session>>;
async fn count_active_sessions(&self) -> Result<u64>;
async fn cleanup_expired_sessions(&self) -> Result<u64>;  // returns rows deleted
async fn put_single_use(&self, key: &str, expires_at: Timestamp) -> Result<bool>;
async fn take_single_use(&self, key: &str) -> Result<bool>;
async fn single_use_exists(&self, key: &str) -> Result<bool>;
```

```rust
pub enum RefreshResolution {
    /// The hash is the family's live generation.
    Live(Session),
    /// The hash is retired and the successor it names is still the family's
    /// live generation. `live` is that successor.
    Superseded { live: Session, retired_at: Timestamp },
    /// The hash is retired and its successor is no longer live.
    Retired { family_id: String, user_id: String, retired_at: Timestamp },
    /// No live generation and no retained retirement record matches.
    Unknown,
}
```

The port classifies; it does not decide policy. Whether a retired hash leads to a rotation or to a
reuse alarm depends on the grace period, which is evaluated once in the core against
`token.refresh_rotation_grace`, not five times across the adapters.

Five obligations attach to the session port. They are contract, not description: an adapter
either meets them or it does not ship.

| | Obligation |
|---|---|
| **SR1** | **Consistency.** `resolve_refresh_token` is strongly consistent with the most recent write. Its negative and retired answers *are* security outcomes — an eventually consistent read turns a revoked token into a live one and a reuse alarm into a silent rejection. A lookup that overlaps a refresh answers as if it had come just before or just after it, or fails: an answer put together from both can refuse a token that works. |
| **SR2** | **Atomicity.** `rotate_refresh_token` applies its three effects — delete the live session, write the retirement record, install the replacement — as one atomic unit conditioned on `live_hash` still being live **and** its stored `scopes` still matching `replacement.scopes`, or applies none of them. A partial application either strands the old generation as still-valid or locks the holder out of a session they legitimately hold; conditioning on `scopes` prevents a concurrent refresh from overwriting a scope narrowing applied by `update_session_scopes`. |
| **SR3** | **Single live generation.** At most one generation of a family is live at any instant, under concurrent redemption. Two callers redeeming the same hash produce exactly one `true` return. |
| **SR4** | **Retirement durability.** By the time a rotation is observable, the retirement record it wrote is readable. A rotation whose replacement is visible before its retirement record leaves a window in which reuse reads as `Unknown`. |
| **SR5** | **Revocation completeness.** `revoke_family` removes the family's live generation and every retained retirement record, and returns the count removed, or it errors; it removes nothing of a family that belongs to another user than the one it is given. `revoke_all_user_sessions` gives the same removal guarantee across all of a user's families and returns the number of live sessions (families with a live generation) removed. `revoke_user_sessions_by_kind` gives the same removal guarantee across every family of a user matching the given `SessionKind`, leaves families of the other kind and their retirement records untouched, and returns the number of matching live sessions removed. None reports success for work it did not do. |

`list_live_sessions` returns the live generation of each of the user's families whose `expires_at`
is after `now`, ordered by `created_at` descending, at most `limit` entries. A `limit` of
`usize::MAX` returns them all; core uses it to find a session by its opaque id, which is a one-way
digest no store can look up. Retired generations are never returned, so a rotated family appears
once. The result is strongly consistent with the most recent write. A family that is live for the
whole call is never left out because it is rotated meanwhile, since callers take a missing session to
have ended. An adapter that cannot tell returns an error. Adapters do not mint ids; core maps results
to `SessionSummary` (see
[01-domain-model.md](01-domain-model.md) → SessionLocation and SessionSummary).

`revoke_all_user_sessions` removes every live generation and retained retirement record across all
of the user's families (the SR5 guarantee, family-set-wide) and returns the number of **sessions**
removed, that is, families that had a live generation (including one whose `expires_at` has passed
but that the reaper has not yet swept, and a pre-rotation row with no `family_id`, which counts as
one). Retirement records are not counted. Idempotent: a user with no live sessions returns `Ok(0)`.
Callers that ignore the value (suspend, delete) are unchanged.

`revoke_user_sessions_by_kind` removes every live generation and retained retirement record across every family of `user_id` whose `session_kind` equals `session_kind` (the SR5 guarantee, scoped to that kind), while leaving families of the other `SessionKind` and their retained retirement records untouched. It returns the number of matching **sessions** removed — families of that kind that had a live generation (including one whose `expires_at` has passed but that the reaper has not yet swept, and a pre-rotation row with no `family_id` when `session_kind == SessionKind::FirstParty`). Retirement records and live-less families of the matching kind are removed but never counted. Pre-migration rows without `session_kind` and pre-rotation rows with an empty `family_id` match `SessionKind::FirstParty` and are never touched by `SessionKind::OauthClient`. Idempotent: a user with no matching live sessions returns `Ok(0)`.

`update_session_scopes` is a compare-and-swap: it atomically replaces `scopes` with `new_scopes` on the live session identified by `(token_hash, family_id)` **only if its stored `scopes` still equal `expected_scopes`**, and returns `Ok(true)`. Callers supply both slices as validated, deduplicated, lexicographically sorted RFC 6749 §3.3 scope tokens, so equality is element-wise. When no live generation matches — because a concurrent rotation advanced the live hash or the family was revoked — or the stored `scopes` differ from `expected_scopes` because a concurrent narrowing already landed, it modifies nothing and returns `Ok(false)`. The port does not check that `new_scopes ⊆ expected_scopes`; that policy lives in core, and conditioning the write on the exact set core validated against is what keeps two concurrent narrowings from re-adding a scope the other removed. The `token_hash` parameter is `&Secret<String>` so adapter instrumentation cannot log it.

`store_refresh_token` writes the generation-0 row of a new family. `get_session_by_refresh_token`
is for callers that need only liveness. It returns the session as of the most recent write, by any
instance: a refresh without rotation and the redemption of a code use it to find out whether the
session has ended while they signed the access token.

`revoke_session` deletes the session stored under exactly this hash and returns whether it did. `false`
means that nothing was stored there: the token is unknown, the session has ended, or a refresh has
replaced the hash, and then the session is live under another one. Of overlapping calls of
`revoke_session` and `rotate_refresh_token` for one hash, at most one returns `true`. Retirement records
stay.

The token-hash parameters are `&Secret<String>` rather than `&str`, so an adapter that leaves
them out of its span `skip(...)` fails to compile instead of publishing the session lookup
key as a span field. An adapter reaches the raw digest through `expose()` at the point it
builds a store key.

User and session storage are separate traits so a deployment can back sessions with a fast
embedded or in-memory store while keeping users in a durable SQL/DynamoDB table. A single
adapter (DynamoDB, Postgres, SQLite) may implement both.

`SessionRepository` also carries the OAuth 2.1 transaction and authorization-code methods (see
[01-domain-model.md](01-domain-model.md) → AuthTransaction, AuthorizationCode, and
ResolvedClient):

```rust
async fn put_auth_transaction(&self, tx: &AuthTransaction) -> Result<()>;
async fn claim_auth_transaction_for_callback(
    &self,
    tx_id: &str,
    upstream_state_hash: &Secret<String>,
    now: Timestamp,
) -> Result<Option<AuthTransaction>>;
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
async fn get_auth_transaction(&self, tx_id: &str, now: Timestamp) -> Result<Option<AuthTransaction>>;
async fn approve_auth_transaction(
    &self,
    tx_id: &str,
    nonce_hash: &Secret<String>,
    code: &AuthorizationCode,
    now: Timestamp,
) -> Result<AuthTxDecisionResult>;
async fn deny_auth_transaction(
    &self,
    tx_id: &str,
    nonce_hash: &Secret<String>,
    now: Timestamp,
) -> Result<AuthTxDecisionResult>;
async fn delete_auth_transaction(&self, tx_id: &str) -> Result<()>;
async fn consume_authorization_code(
    &self,
    code_hash: &Secret<String>,
    now: Timestamp,
    retain_until: Timestamp,
) -> Result<AuthCodeConsumeResult>;
async fn list_authorization_codes(
    &self,
    user_id: &str,
    since: Timestamp,
) -> Result<Vec<AuthorizationCode>>;
async fn cancel_authorization_code(&self, code_hash: &Secret<String>) -> Result<bool>;
async fn update_authorization_code_scopes(
    &self,
    code_hash: &Secret<String>,
    expected_scopes: &[String],
    new_scopes: &[String],
) -> Result<bool>;
```

```rust
pub enum AuthTxDecisionResult {
    Applied(AuthTransaction),
    NonceMismatch,
    NotFoundOrExpired,
}

pub enum AuthCodeConsumeResult {
    Consumed(AuthorizationCode),
    AlreadyConsumed {
        family_id: String,
        user_id: String,
        client_id: String,
        resource: String,
        scopes: Vec<String>,
    },
    NotFoundOrExpired,
}
```

Every OAuth 2.1 transaction and authorization-code operation is strongly consistent with the most recent write and evaluates `expires_at` / `retain_until` against `now` directly, so correctness never depends on the reaper having swept expired rows. Digest parameters (`upstream_state_hash`, `nonce_hash`, `code_hash`) are `&Secret<String>`, preserving the compile-time span-redaction guarantee. `approve_auth_transaction` deletes `tx_id` and inserts `code` as one atomic unit; `consume_authorization_code` atomically transitions `consumed_at` from `None` to `Some(now)` and extends `retain_until`, returning `AlreadyConsumed` on any subsequent call until `retain_until`. `cleanup_expired_sessions` also reaps expired `AuthTransaction` rows (`expires_at < now`) and expired `AuthorizationCode` rows (`retain_until < now`), and its returned count includes them.

Three operations let an operator reach a session whose code has not been redeemed. Core's use of them is described in [03-service-flows.md](03-service-flows.md) → Revoking or narrowing a session before its code is redeemed.

- `list_authorization_codes` returns the codes of `user_id` that may still open a session: unconsumed ones with `expires_at > since`, and consumed ones with `consumed_at > since`, whose redemption may still be running. It returns every matching code whose approval returned before the call started, so an index that lags behind the approval does not qualify. `since` is never more than `AUTH_CODE_LOOKBACK_MAX` (1 hour) in the past; a store that keeps an index of a user's codes may drop an entry that long after the code's `expires_at`.
- `cancel_authorization_code` deletes a code that has not been consumed and returns `true`, or returns `false` and writes nothing when the code is absent or consumed. It ignores `expires_at`, because an instance whose clock runs behind may still accept a code that the caller considers expired.
- `update_authorization_code_scopes` is a compare-and-swap on a code that has not been consumed: it replaces `scopes` with `new_scopes` only if they still equal `expected_scopes`, and otherwise returns `false` and writes nothing. The slices and the division of work with core are those of `update_session_scopes`.

Cancelling and narrowing are atomic with `consume_authorization_code`. A cancelled code is never `Consumed`, and `Consumed` carries the scopes of every narrowing that returned `true`.

## Session-store conformance suite

`crates/test-utils/src/session_contract.rs` exports the obligations above as generic
assertions over any `impl SessionRepository`. Every session adapter — DynamoDB, Postgres,
SQLite, LMDB, Valkey — and `MockRepository` invoke the same suite from their own test
module, so the guarantee is a property the project asserts rather than one it assumes. The
suite covers, at minimum:

- a redemption returns a new generation and the presented one no longer resolves as `Live`;
- two concurrent `rotate_refresh_token` calls against the same `live_hash` produce exactly
  one `true` (SR3);
- a failed compare-and-swap leaves the store byte-identical (SR2);
- a retirement record is readable the instant its rotation is (SR4);
- a generation retired more than one rotation ago resolves as `Retired`, not `Unknown`;
- `revoke_family` removes the live generation and every retirement record, and its count
  matches, and named with another user as the owner it removes nothing (SR5); after a sign-in, a refresh and a sign-out it counts the one retirement record
  left, and nothing for the generation that was signed out;
- `resolve_refresh_token` immediately after `revoke_session` returns `Unknown` (SR1);
- `resolve_refresh_token`, repeated while the token is refreshed, returns `Live` or `Superseded` with
  the replacement each time (SR1);
- `revoke_session` returns `true` for a live hash and `false` for one that was replaced, has ended or was
  never stored; of a `revoke_session` and a `rotate_refresh_token` of the same hash that overlap, exactly
  one returns `true`, and the new session is live only if that was the refresh;
- the replacement's `expires_at` equals the retired generation's;
- `list_live_sessions`: a rotated family lists once with its live generation; expired families are
  omitted; ordering is newest first and the limit is honoured; a limit of `usize::MAX` returns every
  live session, tested with 120 (more than the 50 the list API returns and the 100 keys DynamoDB reads
  in one batch); every session is listed once each time while all of them are being refreshed;
- each of the three revocation methods, run while the session is being refreshed, leaves no generation
  of it live once it has returned `Ok` (SR5);
- `revoke_all_user_sessions` returns the number of live families removed and not the number of
  records; a repeated call returns `0`; it counts only the named user's families; a rotated family
  counts once; a family whose live generation was already revoked (retirement records only) counts zero; the pre-rotation row with no `family_id` (one session) is covered by adapter-local tests, since DynamoDB refuses to store a row without a family id;
- `location` round-trips and survives rotation, and a row written without `location` lists with
  `None`;
- on LMDB and Valkey, an index member whose session is missing or expired is skipped;
- `session_kind`, `audience`, `client_id`, `client_name`, and `scopes` round-trip on
  `store_refresh_token`, `resolve_refresh_token`, and `list_live_sessions`, and survive
  `rotate_refresh_token`;
- a row persisted without the multi-audience fields reads back with `session_kind = FirstParty`,
  `audience = ""`, `client_id = None`, `client_name = None`, and `scopes = []`;
- `revoke_user_sessions_by_kind` removes only the named user's live generations and retained retirement records matching `session_kind` (counting rotated matching families once, counting live-less matching families as `0`, returning `0` on a repeated call, leaving families and retirement records of the other `SessionKind` and of other users intact, and matching legacy pre-migration default-`FirstParty` rows only under `FirstParty`); pre-rotation rows with no `family_id` matching `FirstParty` and surviving `OauthClient` are covered by adapter-local tests, since DynamoDB refuses to store a row without a family id via `store_refresh_token`;
- `update_session_scopes` updates a live generation's scopes and returns `true`, returns `false` when the hash or `family_id` does not match a live generation or when the stored `scopes` differ from `expected_scopes`, and leaves the store unchanged on `false`; of two concurrent calls made with the same `expected_scopes` and different `new_scopes`, exactly one returns `true`;
- `rotate_refresh_token` returns `false` and leaves the store byte-identical when
  `update_session_scopes` narrowed the live generation's scopes after the caller read it (SR2
  scope-preservation race);
- `claim_auth_transaction_for_callback` succeeds once under concurrent calls with the matching `upstream_state_hash` and returns `None` on mismatch, expiry, or second call;
- `put_auth_transaction` rejects a duplicate `tx_id` with `Error::StoreError` rather than overwriting, and `approve_auth_transaction` fails without consuming the transaction when `code.code_hash` already exists;
- `set_auth_transaction_awaiting_consent` returns `true` exactly once for an unexpired `Exchanging` transaction and `false` — writing nothing — for a transaction that is absent, expired, or in any other state;
- `get_auth_transaction` returns `Some` only in `AwaitingConsent` before `expires_at` (never in `PendingUpstream` or `Exchanging`);
- `approve_auth_transaction` and `deny_auth_transaction` return `NonceMismatch` without mutating the transaction or writing a code when `nonce_hash` disagrees;
- concurrent `approve_auth_transaction` calls on one transaction produce exactly one `Applied` and store one `AuthorizationCode`;
- `consume_authorization_code` returns `Consumed` exactly once under concurrent calls, returns `AlreadyConsumed` with the code's `family_id` on subsequent calls before `retain_until`, and returns `NotFoundOrExpired` for unconsumed codes past `expires_at`;
- `list_authorization_codes` returns every code of the user as it stands, right after each approval and after several approvals at once, and no other user's; `since` is exclusive for both deadlines;
- `cancel_authorization_code` returns `true` once, after which the code reads as absent, and `false` for an absent or consumed code, which stays as replay evidence;
- `update_authorization_code_scopes` writes only from exactly the expected scopes and only before consumption, changes nothing but `scopes`, and redemption gets the new ones;
- a redemption, two cancels and two narrowings of one code at once, repeated for 24 codes, end with the code redeemed or cancelled and never both, with at most one narrowing applied, and with a redemption that carries its scopes;
- `cleanup_expired_sessions` reclaims expired `AuthTransaction` rows and `AuthorizationCode`
  rows past `retain_until` without removing live or replay-retained rows.

Adapters needing a live backend keep their existing `#[ignore]` gating and environment-variable
URLs; the suite runs against them in the integration job, and against SQLite, LMDB and
`MockRepository` on every build.

The single-use operations back nonces, assertion-replay markers and the redemption markers of
OAuth 2.1 codes (see [01-domain-model.md](01-domain-model.md) → SingleUseRecord). `put_single_use` is an atomic
insert-if-absent returning `true` when *this* call wrote the record and `false` when a live
record already held the key; `take_single_use` is an atomic remove-and-report returning
`true` when a live record was found and is now gone; `single_use_exists` reports, strongly
consistently, whether a live record holds the key, and leaves it there. **All three treat a
record whose `expires_at` has passed as absent**, so correctness never depends on the reaper having run:
an expired nonce cannot be taken, and an expired marker's key is reusable.
`cleanup_expired_sessions` also reclaims expired single-use records where the store has no
native expiry, and its return count covers sessions and single-use records. Nonces and
markers are short-lived and high-churn, exactly like sessions, so they live wherever
sessions live — the `[session_repository]` store when one is configured, otherwise the
`[repository]` store — with no new configuration surface. `key` is always a namespaced
digest (`"nonce:<sha256hex>"` or `"assertion:<provider>:[d:]<sha256hex>"`) or a redemption
marker (`"oauth_code_replay:<family_id>"`); storage never holds raw nonce or raw assertion
material.

### KeyManager (`ports/key_manager.rs`)

```rust
async fn sign(&self, payload: &[u8]) -> Result<Vec<u8>>;
async fn verify(&self, payload: &[u8], signature: &[u8]) -> Result<bool>;
async fn public_jwk(&self) -> Result<serde_json::Value>;
fn algorithm(&self) -> &str;     // "EdDSA", "ES384", …
fn key_id(&self) -> &str;        // JWT kid

// Published key set. The default implementations cover only the active signing key.
async fn public_jwks(&self) -> Result<Vec<serde_json::Value>>;
fn published_algorithms(&self) -> Vec<&str>;
fn publishes(&self, kid: &str, algorithm: &str) -> bool;
async fn verify_with(&self, kid: &str, algorithm: &str, payload: &[u8], signature: &[u8]) -> Result<bool>;
```

The first five methods apply to the active signing key. The last four cover every key the service
publishes: the active signing key first, followed by any verification-only keys. Keys are matched
by both `kid` and `alg` together, so a token cannot pair a published key with a different
algorithm. `verify_with` returns `Ok(false)` if the `(kid, algorithm)` pair is not published.
`verify` and `verify_with` return `Ok(false)` for a signature that does not verify, including one
of the wrong length or form, and `Err` only when the key cannot be used or reached. A caller can
therefore log an `Err` without logging every bad token: operator-token authentication answers
both the same way and logs the `Err` at error level.

`verify_with` lets `AppService::validate_access_token` check the signature on a service-issued
access token before reading any of its claims. Signature verification is only the first step: it
proves the token came from this service, while the claim checks that follow verify token type,
issuer, audience, and lifetime ([03-service-flows.md](03-service-flows.md)).

`algorithm()` returns the algorithm **derived from the key material the adapter loaded**, not
just the string in config. The local adapter loads a PKCS#8 PEM file containing an Ed25519 or
P-384 key and reports `EdDSA` or `ES384`; if the key type does not match the configured
`algorithm`, loading fails at startup. The KMS adapter reports the algorithm its configured JWS name
maps to. It does not contact KMS at startup, so a mismatch fails later: the first `Sign` is refused
by KMS, and the first `GET /keys` fails when the fetched SPKI does not parse as that algorithm's
key. An EC SPKI is parsed by the curve's own crate, so a key of another curve or a point off the
curve is refused, and a compressed point (from KMS or a verification-only PEM) is published with
its uncompressed `x` and `y`. The `alg` in every issued JWT header, the first JWK at `GET /keys`, and the first entry of
`id_token_signing_alg_values_supported` in the discovery document therefore describe the key that
actually signs. Later entries describe the verification-only keys.

`sign` returns signature bytes in the form the JWS serialization uses directly. For the ES\*
algorithms the KMS adapter converts the DER-encoded `Ecdsa-Sig-Value` returned by KMS Sign
into raw fixed-length `r || s` (64/96/132 bytes for ES256/384/512). RSA and PSS signatures
are already in JWS form and pass through unchanged. `verify` does not call KMS: it checks
the signature locally against the cached public key (the same SPKI fetched once for the
JWK), so revoking an access token costs no KMS round-trip. Local verification consumes the
raw `r || s` form directly, so no raw→DER conversion exists anywhere in the adapter.

### IdentityProvider (`ports/identity_provider.rs`)

```rust
async fn exchange_code(&self, code: &str, redirect_uri: &str) -> Result<ProviderTokens>;
async fn validate_id_token(&self, id_token: &str) -> Result<IdentityClaims>;
async fn revoke_token(&self, token: &str) -> Result<()>;
fn provider_id(&self) -> &str;
fn client_id(&self) -> &str;
fn authorization_url(&self, redirect_uri: &str, state: &str, nonce: &str) -> Result<String>;
```

Builds the upstream provider's authorization redirect URL with `response_type=code`, `client_id`, `redirect_uri`, configured `scopes`, `state`, `nonce`, and any provider `additional_params`. Returns `Error::ConfigError` for providers that do not support browser `GET /callback` redirects (such as Apple, which requires `response_mode=form_post` for email/name scopes).

### RateLimiter (`ports/rate_limit.rs`)

```rust
async fn check_and_consume(&self, key: &RateLimitKey) -> Result<RateLimitDecision>;
async fn check(&self, key: &RateLimitKey) -> Result<RateLimitDecision>;
async fn consume(&self, key: &RateLimitKey) -> Result<RateLimitDecision>;
async fn reserve(&self, key: &RateLimitKey) -> Result<RateLimitDecision>; // default: check
async fn release(&self, key: &RateLimitKey) -> Result<()>;                // default: nothing

enum RateLimitKey {
    ClientAddr(IpAddr),
    ClientAddrFailure(IpAddr),
    OperatorAuth(IpAddr),
    Subject { provider: Option<String>, subject_hash: String },
    Provider(String),
}

enum RateLimitDecision {
    Allow,
    Deny { retry_after_secs: u64 },
}
```

`check_and_consume` consumes one unit against one key and reports whether the caller may
proceed. `check` reports whether the key's budget is already spent and consumes nothing; it
guards the two budgets that only failed authentications draw down (`ClientAddrFailure`,
`OperatorAuth`). `consume` draws down one unit after such a failure.
`reserve` is `check` for attempts that run in parallel: if it allows, it also holds one unit
until `release` gives it back, and units held count as spent, so the failures counted and the
attempts still running cannot together exceed the budget. Held units outlive the window that
they were taken in, and holding one opens no window: a window opens with the first unit
consumed. The defaults only consult and hold nothing; the in-process fixed window overrides
both. A denial's `retry_after_secs` is the time left rounded up to whole seconds.
`Subject.subject_hash` is a SHA-256 hex digest of the provider subject, so limiter state never
holds a raw provider subject. A limiter error is logged and callers proceed; the in-process
limiter is a backstop, not a global control.

`client_id` reports the audience the provider pins, so the core's `azp` check does not
have to reach into `[providers.<name>]` config. `validate_id_token`'s signature is
unchanged — the binding controls read the claims it already returns.

### AuditLog (`ports/audit.rs`)

```rust
async fn emit(&self, event: &AuditEvent) -> Result<()>;
```

### UserSync (`ports/user_sync.rs`)

```rust
async fn notify_user_created(&self, user: &User) -> Result<()>;
async fn notify_user_updated(&self, user: &User, changed_fields: &[&str]) -> Result<()>;
async fn notify_user_deleted(&self, user_id: &str) -> Result<()>;
```

### ClientResolver (`ports/client_resolver.rs`)

The eighth port trait in `crates/core/src/ports/`. Resolves an OAuth 2.1 `client_id` to its verified client metadata:

```rust
#[async_trait]
pub trait ClientResolver: Send + Sync {
    async fn resolve(&self, client_id: &str) -> Result<Option<ResolvedClient>>;
}
```

`Ok(Some(client))` reports a registered or verified client; `Ok(None)` reports an unknown `client_id`. `Err(_)` is reserved for dynamic resolvers whose remote metadata is malformed, refused, or unreachable; the static resolver never errors. The port does not enumerate the error variants: each dynamic resolver owns its own typed variant (`CimdClientResolver` returns `Error::CimdRejected`, which `oauth_authorize` intercepts, audits, and returns as `InvalidClient`; see [CIMD HTTP boundary and bounded cache](#cimd-http-boundary-and-bounded-cache-adapterscimd)). `oauth_authorize` treats every resolver error as a non-redirecting failure. `StaticClientResolver` serves `[oauth21.clients.*]` in O(1) from a startup-validated map; `NoopClientResolver` always returns `Ok(None)` and is wired when `oauth21.enabled = false` or `server.role = "admin"`. When `oauth21.cimd.enabled = true`, `CompositeClientResolver` asks `StaticClientResolver` first and falls through to `CimdClientResolver`.

## Adapter inventory

| Port | Adapter | Module | Notes |
|---|---|---|---|
| UserRepository + SessionRepository | DynamoDB | `adapters/dynamo` | single-table, no index needed; sessions, retirement items, single-use records, OAuth 2.1 `AUTH_TX#` and `AUTH_CODE#` items, and a transactionally maintained per-user roster of sessions and index of codes; see [08-persistence.md](08-persistence.md) |
| UserRepository + SessionRepository | Postgres | `adapters/postgres` | `users` + `sessions` + `retired_refresh_tokens` + `single_use` + `oauth_auth_transactions` + `oauth_auth_codes` tables, JSONB columns, `sqlx` |
| UserRepository + SessionRepository | SQLite | `adapters/sqlite` | JSON-as-TEXT, WAL mode, `sqlx`; same six tables |
| SessionRepository | LMDB | `adapters/lmdb` | embedded; `heed`; seven DBs — `sessions`, `user_sessions`, `retired_tokens`, `family_index`, `single_use`, `oauth_auth_tx`, `oauth_auth_codes`; batched cleanup |
| SessionRepository | Valkey/Redis | `adapters/valkey` | `fred`; `{prefix}session:{hash}`, `{prefix}retired:{hash}`, `{prefix}family:{family_id}` set, `{prefix}user_sessions:{user_id}` set (TTL bumped via `EXPIRE … GT`), `{prefix}active_sessions` counter, `{prefix}single_use:{digest}` (`SET NX PX` claim / `GETDEL` burn), `{prefix}oauth_tx:{tx_id}` and `{prefix}oauth_code:{code_hash}` JSON keys with Lua conditional transitions, `{prefix}user_oauth_codes:{user_id}` set; Lua rotation and pipelined writes; cleanup prunes index sets and reconciles the counter |
| KeyManager | AWS KMS | `adapters/kms` | RS/PS/ES 256/384/512; ECDSA DER→raw JWS conversion on sign; local verify against the cached public key; JWK cached on `OnceCell`; `Sign`/`GetPublicKey` |
| KeyManager | Local | `adapters/local_keys` | Ed25519 (`EdDSA`) or P-384 (`ES384`) private keys in PKCS#8 PEM format (from a file or raw bytes) |
| KeyManager | Key ring | `adapters/key_ring` | wraps the active signing adapter and adds verification-only public keys from SPKI PEM files; enabled only when `[key_manager.verification_keys.*]` is configured |
| KeyManager | Noop | `adapters/noop` | every op errors; used in admin-only role |
| RateLimiter | In-process | `server/middleware/throttle` | fixed window per key, bounded map with expiry eviction; per-process, not global |
| RateLimiter | Noop | `adapters/noop` | always `Allow`; selected when `rate_limit.enabled = false` |
| AuditLog | Stdout/stderr | `adapters/stdout_audit` | JSON lines; `Auto` routes error+ to stderr, else stdout |
| AuditLog | AWS SQS | `adapters/sqs_audit` | JSON message + `severity` attribute; FIFO auto-detected by `.fifo` suffix |
| AuditLog | Noop | `adapters/noop` | always `Ok(())` |
| IdentityProvider | Standard OIDC | `adapters/oidc` | Tier 1; discovery + JWKS cache |
| IdentityProvider | Apple | `providers/apple` | Tier 2; ES256 client JWT |
| UserSync | Webhook | `adapters/webhook` | HMAC-SHA256 over timestamp + delivery id + body; one signature per delivery, reused across the retry burst |
| UserSync | Noop | `adapters/noop` | always `Ok(())` |
| ClientResolver | Static clients | `adapters/static_clients` | O(1) lookup over validated `[oauth21.clients.*]` config |
| ClientResolver | Noop | `adapters/noop` | always `Ok(None)`; used when `oauth21.enabled = false` or in `admin`-only role |
| ClientResolver | CIMD (HTTP) | `adapters/cimd` | SSRF-hardened `reqwest::Client` with DNS-pinned IP validation, 0 redirects, `.no_proxy()`, streaming byte cap, and bounded LRU/TTL cache |

The KMS adapter's JWKs are strict RFC 7517/7518: RSA `n`/`e` are Base64urlUInt with no
leading zero octets (`e = 65537` encodes as `AQAB`), and EC keys cover P-256, P-384, and
P-521, so every algorithm the adapter signs with has a published JWK at `/keys`.

The previous CloudTrail audit adapter has been removed; structured audit now flows through
the stdout/SQS/noop adapters (`crates/adapters/src/stdout_audit`, `sqs_audit`, `noop`).

## Webhook adapter contract

`POST` `application/json`, body `{ "event": "user.created"|"user.updated"|"user.deleted",
"timestamp": <RFC3339>, "data": <User> }`. Three headers authenticate and identify the
delivery: `X-Webhook-Timestamp` carrying the RFC3339 instant the delivery was minted,
`X-Webhook-Delivery-Id` carrying a ULID unique per delivery, and `X-Signature-256` carrying
`sha256=` followed by the hex HMAC-SHA256, under the configured secret, of the canonical
string `<timestamp> "." <delivery-id> "." <raw body>`. The separators make the input
unambiguous, and the algorithm prefix makes a future algorithm change expressible. The
signature and the delivery id are minted **once**, outside the retry loop, so every attempt
in a retry burst carries the same id and the same signature. The in-body `timestamp`
remains, so a receiver written against the previous contract keeps parsing.

A conforming receiver **must** reject a delivery whose `X-Webhook-Timestamp` is outside a
±5-minute tolerance of its own clock; **must** deduplicate on `X-Webhook-Delivery-Id`,
retaining seen ids for at least the tolerance window; and **must** treat a repeated delivery
id as a retry of one delivery rather than as an anomaly. It should verify the signature
before parsing the body, which makes the header timestamp an authenticated value. Any 2xx is
success; 5xx or timeout retries up to `retries` with exponential backoff; 4xx is not
retried. The client follows no redirects: re-signing semantics across hosts are undefined,
and forwarding a signed body to an unconfigured host is a credential-adjacent leak.

## Shared OIDC utilities (`adapters/shared`)

Reused by the OIDC and Apple providers. Every outbound request to a provider endpoint is
issued by `transport::ProviderTransport` and by nothing else — no adapter calls `reqwest`
against a provider directly. The transport issues the request through the single shared
process-wide `reqwest::Client` (5s connect timeout, 10s total request timeout —
compile-time constants, not configuration — redirects disabled), reads the response status
**before** any body is read, and reads every body under the shared 64 KiB ceiling: a
success body feeds a parser, so it fails at the limit rather than after it; a failure body
is diagnostics only, so it is truncated at the same ceiling and reaches nothing but
`upstream::error_detail`. It returns an `UpstreamBody`, which exposes `parsed::<T>()` for a
known success shape and hands a non-success response to `upstream::error_detail`. A success
body that exceeds the ceiling is a distinct `ProviderError` naming the limit and the
endpoint, so it is alertable as a provider fault rather than indistinguishable from a parse
failure.

- `transport::ProviderTransport` — `get_json::<T>(url)` and `post_form::<T>(url, params)`.
  The four provider fetch shapes — discovery, JWKS, token endpoint, revocation — are its
  only callers, across five call sites (`discovery::discover`, `JwksCache::fetch_keys`,
  `token_endpoint::exchange_code`, and each provider's `revoke_token`).
- `keys::VerificationKeySet` — the only way a JWK becomes something a signature is verified
  with. Built from a fetched JWKS and an admitted-algorithm set; held behind an `Arc` and
  handed out by cheap clone, never deep-cloned per request. Its constructor is where key
  eligibility lives: an entry is dropped when `use` is present and is not `"sig"`, when
  `key_ops` is present and does not contain `"verify"`, when its declared `alg` is outside
  the caller's admitted set, or when its `alg` is inconsistent with its `kty`/`crv`. Lookup
  by `kid` returns a `VerificationKey` carrying its algorithm as data, so no caller
  re-derives one. When entries share a `kid`, exactly one may be eligible: the eligible
  entry is returned regardless of array order, and several *eligible* entries under one
  `kid` are an ambiguity error for the whole set rather than a silent pick.
- `jwks::JwksCache` — fetches and caches a remote JWKS as an `Arc<VerificationKeySet>`
  behind a TTL (default 1h); `with_ttl` overrides; the constructor takes the provider's
  admitted-algorithm set. A non-2xx, oversized, or malformed JWKS response is a
  `ProviderError` and is never cached. No lock that protects the cached value is held
  across the fetch: refill elects one fetcher through a single-flight permit, releases the
  cache guard, fetches, and re-acquires the guard only to store. Callers that arrive during
  an in-flight refill are served the stale-but-parsable set if one exists and otherwise
  await the permit; a `kid` absent from a stale set still falls through to the rate-limited
  forced refetch, so staleness fails closed. `refresh()` records its rate-limit timestamp,
  releases that guard, and only then fetches. When a token's `kid` is not in the cached
  set, the cache refetches once (rate-limited by a 30s minimum refresh interval) before the
  provider rejects the token, so upstream key rotation takes effect immediately instead of
  at TTL expiry.
- `discovery::discover(issuer, permitted)` — fetches and parses
  `.well-known/openid-configuration` into
  `DiscoveryDocument { issuer, authorization_endpoint, token_endpoint, jwks_uri, revocation_endpoint }`
  (`authorization_endpoint: Option<HttpsUrl>`; when present, it passes through the same
  `check_pinned_origin` check and `parse_discovered_endpoint` validation as `token_endpoint`,
  `jwks_uri`, and `revocation_endpoint`). A
  non-success HTTP status is rejected before the body is read, and the body is read through
  the transport's ceiling, so an oversized document is rejected before it is materialised.
  The parsed `issuer` must equal the configured issuer per RFC 8414 §3.3. Each endpoint the
  document supplies must have an origin in the provider's pinned endpoint-origin set; a
  document naming an origin outside it is rejected — once enforcement is enabled — with a
  `ProviderError` naming the endpoint, the origin, and the permitted set.
- `origins` — the pinned endpoint-origin set and its vocabulary:
  `EndpointOrigins` (built once from the issuer's origin, the origins of explicitly
  configured endpoint overrides, and every declared `endpoint_origins` entry; capped at
  `MAX_ENDPOINT_ORIGINS = 16`), `parse_https_origin` (strict `https` bare-origin parse for
  operator-declared entries), `origin_of` (lenient normalized-origin extraction for the
  issuer, configured overrides, and observed endpoints), `check_pinned_origin` (the
  warn-or-reject decision), and `OriginCheckMode::{Warn, Enforce}` behind the shipped
  `ENDPOINT_ORIGIN_CHECK_MODE = Warn` release constant. The service ships in warning mode
  for one release: an undeclared origin produces a structured warning naming the endpoint,
  its observed origin, and the permitted set, and the deployment is served unchanged.
  Flipping the constant to `Enforce` is a separate release-owner decision made after that
  warning window — it is not part of this change.
- `token_endpoint::exchange_code(endpoint, client_id, client_secret, code, redirect_uri)` —
  the standard form-encoded `grant_type=authorization_code` POST. Both outcomes ride the
  transport's single bounded read; a non-2xx response becomes a `ProviderError` detail via
  `upstream::error_detail`, and an over-ceiling 2xx payload fails closed rather than
  parsing truncated JSON. A 2xx response without an `id_token` is an error, not an empty
  string.
- `http::read_bounded_bytes_with_limit(response, max_bytes)` — generalises
  `http::read_bounded_bytes` over an explicit byte ceiling: it rejects an honest
  `Content-Length` above `max_bytes` before reading a byte, and aborts mid-stream the instant
  the running chunk total exceeds `max_bytes`, returning
  `BoundedBodyError::OverLimit { limit_bytes: max_bytes }` — it fails at the ceiling rather
  than after it, because a truncated success payload is garbage that must never reach a
  parser. `http::read_bounded_bytes(response)`, the transport's success-body accumulator,
  delegates to it with `MAX_UPSTREAM_BODY_BYTES` (64 KiB); the CIMD fetcher calls it with
  `oauth21.cimd.max_body_bytes` (default 16 KiB).
- `http::read_bounded(provider, response)` — the diagnostics counterpart for failure
  bodies: reads to at most the same ceiling and returns the body as `Secret<String>`, so an
  upstream cannot choose how many bytes the service retains and the body cannot be
  formatted by accident. Reaching the ceiling truncates (with a structured, body-free
  warning naming the provider); non-UTF-8 bytes convert lossily; stream failures yield a
  `ProviderError` carrying only transport text.
- `upstream::error_detail(status, body)` — the only way to build a `ProviderError` detail
  from upstream bytes. It prefers the structured RFC 6749 error object (`error`, optionally
  `error_description`); failing that it returns the status, the body's byte length, and a
  bounded excerpt (256 characters) produced by a redacting function that percent-decodes first
  and then masks the values of `token`, `refresh_token`, `client_secret`, `code`, and any bare
  compact JWS. Every field it emits passes the same redact-and-clamp pipeline. It consumes
  the `Secret<String>` and returns a plain `String`, so it is the single audited point at
  which upstream text becomes loggable.

### Cache lock discipline

The cache's correctness rules, in one place:

- **Single-flight election.** Expired-TTL callers race for a one-permit
  `tokio::sync::Semaphore` (`MAX_CONCURRENT_REFILLS = 1`); `try_acquire` before `acquire`
  keeps the cold-cache case correct, so the first arrival is elected without yielding.
- **No guard across the network await.** The elected caller re-checks freshness under the
  write guard, releases it, fetches with no data-lock guard alive across the network
  await, then re-acquires the guard only to store. The committed `clippy.toml`
  (`await-holding-invalid-types` for tokio's guard types) makes a regression a compile-time
  failure at the binding site.
- **Stale-serving rule.** A caller that loses the election is served the
  stale-but-parsable set when one exists and returns immediately: an expired entry is
  stale, not untrusted, and a `kid` absent from it still fails closed through the
  rate-limited forced refetch. Only a cold cache queues on the permit.
- **Store before the permit is released.** The winner stores the fresh entry before
  letting the permit drop, so everyone queued behind a successful wave finds the entry and
  spends no request of their own.
- **Forced refresh is time-serialized outside the permit.** `refresh()` writes its
  `MIN_REFRESH_INTERVAL` timestamp before the fetch, releases that guard before the await,
  and racing callers are declined by the timestamp alone — the TTL-refill and kid-miss
  triggers stay independently bounded.

## CIMD HTTP boundary and bounded cache (`adapters/cimd`)

Every outbound fetch of a Client ID Metadata Document is issued by `adapters/cimd::CimdClientResolver` and by nothing else — it never shares `ProviderTransport`'s client. `ProviderTransport` calls operator-configured identity providers on compile-time 5s/10s timeouts and a 64 KiB cap; `CimdClientResolver` fetches untrusted, caller-supplied URLs and owns five controls:

- **Dedicated hardened client.** Built once per resolver instance from `[oauth21.cimd]` with `https_only(true)` (overridable only under `#[cfg(test)]` for loopback fixtures), `redirect::Policy::none()` (0 redirects), `.no_proxy()` (disabling ambient `HTTP_PROXY`/`HTTPS_PROXY` environment variables so proxies cannot bypass DNS/IP checks), `connect_timeout` clamped to `timeout_ms`, and total request `timeout` set to `timeout_ms`. No cookie store, no default credentials or `Authorization`/`Referer` headers, and no automatic response decompression are enabled (the `gzip`/`brotli`/`deflate`/`zstd` reqwest features stay off for this client, so the byte cap applies to exactly the bytes that are parsed); every request carries the fixed `User-Agent: oidc-exchange-cimd/<crate version>`. One `timeout_ms` budget, enforced by a single outer `tokio::time::timeout(timeout_ms)`, covers the whole cold resolution: waiting on the per-key single-flight gate, waiting for a concurrency permit, DNS lookup, connect, TLS handshake, status/header inspection, and the bounded body stream. Expiry anywhere in that span is `CimdRejectionReason::Timeout`. A `#[cfg(test)]`-only fetch-origin override (never compiled into a release build) lets the adapter's own unit tests send the already-validated request to a loopback `http://` fixture; it replaces only the connect target, after every URL, host-policy, and DNS/IP check has run against the original `client_id`.
- **DNS-pinned SSRF guard (`SsrfSafeDnsResolver`).** Implements `reqwest::dns::Resolve` over a pluggable `DnsLookup` trait (backed by `tokio::net::lookup_host` in production). Before any TCP connection is opened, the resolver looks up the hostname once, checks every returned `IpAddr` against the closed IP blocklist, and fails closed with a typed `SsrfBlockedError` if **any** returned address is blocked (an empty answer or a lookup error is an ordinary resolution failure, `fetch_failed`). On success it hands the validated `SocketAddr` list directly to `reqwest`/`hyper`, which connects to the validated IP while preserving the original hostname for TLS SNI and certificate hostname verification. No second DNS lookup occurs, closing the DNS-rebinding TOCTOU window; a pooled connection is only ever reused toward an address that passed this check. `reqwest` wraps resolver errors in its own connect error, so the adapter classifies a failed send by walking the `std::error::Error::source()` chain: an `SsrfBlockedError` anywhere in the chain is `SsrfBlocked`, anything else that is not a timeout is `FetchFailed`. `reqwest` never consults a DNS resolver for an IP-literal host, so literal hosts are checked against the same blocklist before the request is built (see *CIMD client resolution*, step 4, in [03-service-flows.md](03-service-flows.md#cimd-client-resolution-serviceoauth21rs--adapterscimd)).
- **Closed IP blocklist.** Rejects:
  - IPv4: `0.0.0.0/8` (unspecified / "this network"), `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` (RFC 1918 private), `100.64.0.0/10` (RFC 6598 CGNAT), `127.0.0.0/8` (loopback), `169.254.0.0/16` (link-local / cloud metadata), `192.0.0.0/24` (IETF protocol assignments), `192.88.99.0/24` (deprecated 6to4 relay anycast), `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` (documentation), `198.18.0.0/15` (benchmarking), `224.0.0.0/4` (multicast), and `240.0.0.0/4` (reserved and `255.255.255.255/32` broadcast).
  - IPv6: fail-closed by default — every address outside global unicast `2000::/3` is blocked, with exactly two exceptions that are unwrapped to their embedded IPv4 address and judged by the full IPv4 blocklist: `::ffff:0:0/96` (IPv4-mapped IPv6) and `64:ff9b::/96` (well-known NAT64, low 32 bits). That default covers `::/128` (unspecified), `::1/128` (loopback), `::/96` (deprecated IPv4-compatible), `::ffff:0:0:0/96` (IPv4-translated), `64:ff9b:1::/48` (local-use NAT64), `100::/64` (discard-only), `5f00::/16` (SRv6 SIDs), `fc00::/7` (unique local), `fe80::/10` (link-local), `fec0::/10` (deprecated site-local), and `ff00::/8` (multicast). Inside `2000::/3` it additionally blocks `2001::/23` (IETF protocol assignments, including Teredo `2001::/32`, benchmarking `2001:2::/48`, and ORCHID), `2001:db8::/32` and `3fff::/20` (documentation), and `2002::/16` (6to4).
- **Bounded in-memory cache (`CimdCache`) and single-flight discipline.** Stores `Arc<ClientMetadataDocument>` keyed by exact `client_id` URL up to `oauth21.cimd.max_cache_entries` (default `256`). Every insert first purges expired entries (`expires_at <= now`) and, if still at capacity, evicts the least-recently-used entry (`last_accessed`, breaking ties deterministically by earliest `expires_at` then key), asserting `len() <= max_cache_entries` as a postcondition. Only validated documents are ever stored: there is no negative cache, and a failed refresh neither evicts nor extends an existing entry. Concurrent cold fetches for the same `client_id` coalesce behind a per-key single-flight gate: one leader fetches, and every waiter receives the leader's outcome — the validated document, or the same `CimdRejectionReason` — without issuing its own request; the next request after a failure starts a fresh fetch. The in-flight entry is removed when the leader finishes or is dropped (cancellation-safe guard), so the in-flight map never outgrows the number of requests currently waiting. Total concurrent outbound CIMD fetches across distinct keys are capped by a `tokio::sync::Semaphore` (`MAX_CONCURRENT_CIMD_FETCHES = 32`); a request that cannot obtain a permit inside its `timeout_ms` budget is refused as `timeout`. No lock guard is ever held across an `.await` that performs DNS or HTTP I/O, matching the workspace's `clippy.toml` `await-holding-invalid-types` rule.
- **Pure adapter error return over `ClientResolver`.** `CimdClientResolver` implements the `ClientResolver::resolve(&self, client_id: &str) -> Result<Option<ResolvedClient>>` signature unchanged. It holds no `AuditLog` and emits no audit events itself; every CIMD refusal returns `Err(Error::CimdRejected { reason: CimdRejectionReason, detail: String })` so `AppService` receives the exact typed `CimdRejectionReason` without string parsing and emits the mandatory security audit event with full request `ClientAddr` and `user_agent` context. `detail` is an operator-facing string for the tracing warn line only: it may name the `client_id` host, the HTTP status, a declared `Content-Length`, or the violated rule, and never contains response body bytes or resolved IP addresses. `Ok(None)` remains reserved for a `client_id` that is simply unknown (no `"://"`, so never a CIMD candidate). This is the arrangement the [`ClientResolver` port](#clientresolver-portsclient_resolverrs) describes: the port does not enumerate error variants, each dynamic resolver owns its own typed one, and `oauth_authorize` intercepts `CimdRejected`, audits it, and returns `InvalidClient`. `CimdClientResolver` returns no other error variant. `CompositeClientResolver` (same module) is the `ClientResolver` that `AppService` holds when CIMD is enabled: it asks `StaticClientResolver` first and consults `CimdClientResolver` only for a non-static `client_id` containing `"://"`.

## Mock adapters (`crates/test-utils`)

`MockRepository` (in-memory `HashMap`, implements both repository traits, runs the
session-store conformance suite), `MockKeyManager`
(deterministic Ed25519 seed), `MockAuditLog` (collects events, `set_fail_mode` to inject
failures), `MockUserSync` (records calls), `MockIdentityProvider` (configurable exchange and
claims responses). These back the core unit tests and server E2E tests. `crates/adapters/src/cimd` additionally exposes a `DnsLookup` test seam (and `crates/test-utils` provides deterministic CIMD metadata fixtures) so the adapter's unit tests exercise IP blocklists, DNS rebinding, redirects, timeouts, chunked byte caps, and cache eviction without live network DNS; together with the `#[cfg(test)]` fetch-origin override they are the only way a loopback fixture is ever reached. Server E2E tests cannot see `#[cfg(test)]` items of another crate, so they drive `/authorize` through `MockClientResolver` returning `Ok(Some(..))` or `Err(Error::CimdRejected { .. })`.

## Assumptions and open questions

### Assumptions

- Exactly one `KeyManager`, one `AuditLog`, and one `UserSync` are active per process; the
  user and session repositories may be the same adapter or two different ones.

### Decisions

- *Session-only stores.* **LMDB and Valkey implement `SessionRepository` only.** Sessions are
  high-churn and short-lived; pairing a fast session store with a durable user store is a
  supported topology (see the linux-sqlite and linux-postgres examples).
- *Noop adapters for role splitting.* **`NoopKeyManager`/`NoopUserSync` stand in for ports an
  admin- or exchange-only process doesn't need.** Lets the bootstrap skip building unused
  infrastructure without making the ports optional on `AppService`.
- *Errors mapped at the boundary.* **Each adapter converts its SDK/driver error into the
  domain `Error`.** Keeps cloud and SQL types out of `crates/core`.
- *One transport for provider traffic, one client for webhook delivery.* **Every provider
  request goes through `ProviderTransport`; webhook delivery keeps its own
  `reqwest::Client`.** The provider client's timeouts are compile-time constants because a
  provider is infrastructure this service does not control; the webhook client's timeout is
  operator-configured because the receiver is the operator's own. Two clients, two owners —
  but the same rule about who may issue a request applies to both, and neither is called
  from an adapter directly.
- *Key eligibility is a constructor, not a call-site check.* **`VerificationKeySet` is the
  only way a JWK becomes a verification key, and its constructor applies the RFC 7517
  §4.2–4.3 purpose filter.** Two independent `find_jwk` implementations both selected on
  `kid` alone and had already drifted on algorithm handling; fixing both copies leaves the
  copies. Concentrating the filter makes it worth testing exhaustively, which is not true of
  two copies — at the cost of it becoming a single trusted component, which the
  cross-provider corpus exists to hold.
- *A signed delivery is bound to one occasion.* **The webhook HMAC covers the timestamp and
  the delivery id as well as the body.** Origin authenticity ("this came from the holder of
  the secret") was already established; this adds "and this is the first time you have been
  asked to act on it". The sender emits byte-identical POSTs on retry, so without a
  delivery id a receiver cannot distinguish a retry from an injected replay — the one gap
  no receiver-side diligence closes.
- *Dedicated HTTP client for CIMD, separate from `ProviderTransport`.* **`CimdClientResolver` builds its own `reqwest::Client` with `.no_proxy()`, `https_only(true)`, custom `SsrfSafeDnsResolver`, `redirect::Policy::none()`, and operator-configured `timeout_ms`.** `ProviderTransport` serves operator-trusted identity providers on compile-time 5s/10s timeouts and a 64 KiB cap; CIMD fetches caller-supplied URLs and requires DNS-pinned IP validation, proxy suppression, and tighter per-deployment bounds.
- *DNS pinning via `reqwest::dns::Resolve`, not pre-check plus normal connect.* **DNS resolution and IP blocklist checks run inside a custom `Resolve` hook that hands validated `SocketAddr`s directly to `hyper`.** Pre-resolving and then passing the hostname back to a standard client leaves a DNS-rebinding TOCTOU window; rewriting the URL to an IP literal breaks TLS SNI and certificate verification. A custom `Resolve` closes rebinding while preserving standard TLS hostname verification.
- *Reject the host if any resolved IP is blocked.* **A multi-record A/AAAA answer containing even one blocked address fails closed with `ssrf_blocked`.** Filtering out blocked addresses and connecting to a remaining public address would let split-horizon or attacker-crafted dual records slip past monitoring without alerting, and legitimate public metadata hosts do not advertise RFC 1918 or link-local records.
- *Disable ambient HTTP proxies on CIMD fetches.* **The CIMD client sets `.no_proxy()`.** Standard `HTTP_PROXY`/`HTTPS_PROXY` resolution delegates hostname lookup to the proxy, bypassing `SsrfSafeDnsResolver` and potentially exposing proxy-reachable internal hosts.

### Open questions

- Audit currently has stdout and SQS network adapters; whether a generic HTTP/webhook audit
  sink (distinct from `UserSync`) is wanted is open.
