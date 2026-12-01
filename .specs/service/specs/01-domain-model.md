# Domain Model

**Status:** Implemented · **Date:** 2026-12-01 · **Owner:** Ant Stanley · **Scope:** crates/core/src/domain

The entities that flow through the service, their identifiers, and their lifecycles. Types
live in `crates/core/src/domain/`; the JSON Schema in
[canonical-types.schema.json](canonical-types.schema.json) is the machine-readable mirror of
this page.

## ID scheme

| Entity | Identifier | Form | Generated where |
|---|---|---|---|
| User | `User.id` | `usr_` + lowercase ULID | the repository adapter on `create_user` |
| Session family | `Session.family_id` | `fam_` + lowercase ULID | core (`exchange`) |
| Session generation | `Session.refresh_token_hash` | SHA-256 hex of the opaque refresh token | core (`exchange`, `refresh`) |
| AuditEvent | `AuditEvent.id` | bare ULID | core (`create_audit_event`) |

User IDs are minted by each repository adapter (`dynamo`, `postgres`, `sqlite`), not by the
core service — every adapter independently formats `usr_{ulid}` in its `create_user`. The
external identifier (`User.external_id`) is the provider's `sub` claim (or DID), namespaced
by `provider` so the same subject from two providers cannot collide.

## Entities

### User (`domain/user.rs`)

```rust
struct User {
    id: String,                       // "usr_…"
    external_id: String,              // provider sub / DID
    provider: String,                 // "google", "apple"
    email: Option<String>,
    display_name: Option<String>,
    metadata: HashMap<String, Value>, // extensible sync data
    claims: HashMap<String, Value>,   // per-user private claims merged into the access JWT
    status: UserStatus,
    version: u64,                     // optimistic-concurrency counter; 1 on create
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}
```

`metadata` is operator/sync data and is readable by claim templates; `claims` is the set of
private claims injected into the access token, managed through the internal API. `NewUser`
(creation input) carries `external_id`, `provider`, `email`, `display_name`. `UserPatch`
(update input) carries optional `email`, `display_name`, `metadata`, `claims`, `status`; a
`Some(claims)` patch **replaces** the entire claims map.

`version` is store-managed, never caller-supplied: `create_user` writes `1`, every
`update_user` increments it, and the write is conditioned on the version that was read
(see [08-persistence.md](08-persistence.md)). It appears in neither `NewUser` nor
`UserPatch`.

### Session (`domain/session.rs`)

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum SessionKind {
    #[default]
    FirstParty,
    OauthClient,
}

struct Session {
    user_id: String,
    refresh_token_hash: Secret<String>,   // SHA-256 hex; never the raw token
    family_id: String,                    // "fam_…"; stable across every rotation
    generation: u32,                      // 0 at exchange, +1 per rotation
    provider: String,
    expires_at: DateTime<Utc>,            // absolute; set at exchange, never moved
    rotated_at: Option<DateTime<Utc>>,    // when this generation was issued; None at generation 0
    device_id: Option<String>,
    user_agent: Option<String>,
    ip_address: Option<String>,
    location: Option<SessionLocation>,    // #[serde(default)]; None for older rows or when none supplied
    session_kind: SessionKind,            // #[serde(default)]; FirstParty for older rows
    audience: String,                     // #[serde(default)]; "" on older rows; see effective_audience
    client_id: Option<String>,            // #[serde(default)]; None for first_party and older rows
    client_name: Option<String>,          // #[serde(default)]; optional display name for oauth_client
    scopes: Vec<String>,                  // #[serde(default)]; deduplicated sorted RFC 6749 §3.3 tokens
    created_at: DateTime<Utc>,            // when the family was created
}
```

A `Session` is one **generation** of a token family. The raw refresh token exists only in
memory during issuance and in the response to the client; only the hash is stored.
`family_id` and `created_at` identify the sign-in and survive rotation; `expires_at` is the
family's absolute deadline and is copied unchanged into every replacement. `device_id`,
`user_agent`, and `ip_address` are populated from the request context: the audit-context
middleware captures them at the HTTP edge and the exchange flow threads them into the
stored session. `refresh_token_hash` is the *generation's* lookup key — every
`SessionRepository` lookup takes it — while `family_id` is the *stable* internal family
identity: `first_party` access tokens carry `family_id` (`fam_…`) as their `sid` claim, and
`oauth_client` access tokens carry `session_id_for_family(&family_id)` (`ses_…`) as their `sid`
claim, so every presented access token names the one token family it belongs to across every
rotation.

`location` is `Option<SessionLocation>` (`#[serde(default)]`; `None` for rows written before
this field existed and whenever the caller supplied none). It is set at exchange from
`ExchangeRequest.location` and copied unchanged into every replacement generation at rotation,
exactly as `device_id`, `user_agent`, and `ip_address` are.

Every session family is bound at creation to a `session_kind` (`first_party` or `oauth_client`), a single `audience`, optional `client_id` and `client_name`, and a granted `scopes` list. Rows persisted before these fields existed read as `session_kind = FirstParty`, `audience = ""`, `client_id = None`, `client_name = None`, and `scopes = []`. `Session::effective_audience(&self, default_audience: &str) -> &str` is the only way core reads the binding: for `SessionKind::FirstParty` it returns `default_audience` (the current `[token].audience`) whatever is stored, so a first-party family is bound to the first-party *profile* and follows an operator's change of `[token].audience` exactly as it does today (and a legacy `""` row needs no special case); for `SessionKind::OauthClient` it returns the stored `audience`, which is the resource URI fixed at creation and never re-resolved. An `oauth_client` row whose stored `audience` is empty is malformed and fails closed wherever it is refreshed, minted for, or revoked by access token (no configured profile can match `""`). Every newly created or rotated generation writes the concrete non-empty effective audience. `session_kind`, `client_id`, and `client_name` are immutable for the life of the family and copied unchanged into every replacement generation, as is an `oauth_client` family's `audience`; a `first_party` generation's stored `audience` is the `[token].audience` in force when that generation was written. `client_id` and `client_name` are stored as supplied by the flow that creates the session (#82), which owns their validation and length bounds; this change adds no flow that creates an `oauth_client` session. `scopes` is stored in deduplicated lexicographical order (each entry a valid RFC 6749 §3.3 `scope-token`, 1–128 ASCII characters, at most 64 entries) and is copied into every replacement generation; only `PATCH /internal/users/{id}/sessions/{sessionId}/scopes` narrows the family's stored `scopes`.

Every session family — both `first_party` and `oauth_client` — uses a `fam_` + lowercase ULID `family_id` as its internal key in storage. External surfaces derive its opaque `ses_` identifier deterministically through `session_id_for_family(&family_id)`. Callers that pre-allocate a session identity before persisting generation 0 mint `family_id = new_family_id()`, derive the opaque `ses_` identifier through `session_id_for_family(&family_id)`, and pass that `family_id` when constructing the generation-0 `Session`.

### SessionLocation and SessionSummary (`domain/session.rs`)

```rust
struct SessionLocation {
    city: Option<String>,
    region: Option<String>,
    country: Option<String>,
}

struct SessionSummary {
    id: String,                         // "ses_…", opaque and stable per family
    provider: String,
    session_kind: SessionKind,          // "first_party" | "oauth_client"
    audience: String,                   // Session::effective_audience; never empty
    client_id: Option<String>,          // OAuth client identifier; null for first_party
    client_name: Option<String>,        // optional OAuth client display name; null for first_party
    scopes: Vec<String>,                // granted scopes; [] for first_party
    user_agent: Option<String>,
    ip_address: Option<String>,
    location: Option<SessionLocation>,
    created_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
}

struct NarrowSessionScopesRequest {
    scopes: Vec<String>,
}
```

`SessionLocation` is plain data with no knowledge of headers or providers. Its only constructor,
`SessionLocation::new(city, region, country) -> Option<Self>`, strips control characters, trims
whitespace, truncates each part to 80 characters, drops parts that are empty afterwards, and returns
`None` when no part remains. Core records the value as given and makes no trust decision: the caller
must pass only data it has established.

`SessionSummary` is a read model derived from the live `Session` of one family. It has no refresh-token
hash, `device_id`, or `family_id`. Its `id` is `"ses_"` followed by the unpadded base64url encoding of
the first 16 bytes of `SHA-256("oidc-exchange/session-id/v1:" ‖ family_id)`. The id is a pure function
of the family, so it is stable across reads and rotations; it is one-way and shares no input with the
refresh token or its hash.

`SessionSummary::from_session(session, default_audience)` builds the read model from a live `Session`, setting `audience = session.effective_audience(default_audience)` (`[token].audience` for every `first_party` family, the stored resource URI for an `oauth_client` family) so `SessionSummary.audience` is always non-empty for a well-formed row. `NarrowSessionScopesRequest` is the JSON body accepted by `PATCH /internal/users/{id}/sessions/{sessionId}/scopes`; `scopes` must be a list of valid RFC 6749 §3.3 `scope-token` strings that is a subset of the session family's currently granted `scopes` (the empty list is valid and removes all scopes).

### RetiredRefreshToken (`domain/session.rs`)

```rust
struct RetiredRefreshToken {
    refresh_token_hash: String,       // SHA-256 hex of the retired generation
    family_id: String,
    user_id: String,
    successor_hash: String,           // the generation that replaced it
    session_kind: SessionKind,        // #[serde(default)]; copied from retired live generation
    retired_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,        // min(retired_at + reuse retention, family expires_at)
}
```

The record that makes reuse detectable. It is written by the same atomic operation that
retires the generation it names, and reaped by the same expiry machinery as sessions —
DynamoDB and Valkey natively, SQL and LMDB through `cleanup_expired_sessions`. A generation
presented after its record has expired resolves as `Unknown`: it is refused, but it raises
no alarm. `session_kind` is copied from the retired live generation during `rotate_refresh_token` (`#[serde(default)]`; pre-migration records without this field read as `SessionKind::FirstParty`) so kind-filtered bulk revocation removes matching retirement records even for families whose live generation was already revoked via `revoke_session`, while leaving retirement records of the other kind intact.

### SingleUseRecord (`domain/single_use.rs`)

```rust
struct SingleUseRecord {
    key: String,                  // "nonce:<sha256hex>" | "assertion:<provider>:…"
    expires_at: DateTime<Utc>,
}
```

The raw refresh token exists only in memory during issuance and in the response to the
client. Only the hash is stored, and it is stored as `Secret<String>` — a newtype that
implements neither `Debug` nor `Display`, so no formatter, tracing macro, or `#[instrument]`
argument capture can render it. `Session` therefore cannot derive `Debug`; it hand-implements
one that prints `refresh_token_hash: "<redacted>"` and passes the remaining fields through.
The serialized form is unchanged: `Secret<T>` is transparent to `serde`, so every store writes
and reads the same 64-character hex string it did before. `device_id`, `user_agent`, and
`ip_address` are still populated from the request context: the audit-context middleware
captures them at the HTTP edge and the exchange flow threads them into the stored session.

### Token types (`domain/token.rs`)

- **`TokenResponse`** — the `/token` body: `access_token`, optional `refresh_token`
  (present on exchange and on refresh; absent on refresh only when
  `token.refresh_rotation = false`), `token_type` (always `"Bearer"`), `expires_in` seconds,
  and optional `scope` (space-delimited granted scopes; omitted on `first_party` responses and
  whenever an `oauth_client` token carries no scopes).
- **`AccessTokenClaims`** — JWT payload: `sub` (internal user id), `iss`, `aud` (always a
  single string, never an array: `[token].audience` for `first_party` sessions or
  `[oauth21.resources.<name>].uri` for `oauth_client` sessions), `sid` (`family_id` `fam_…`
  for `first_party` sessions; opaque `ses_…` from `session_id_for_family` for `oauth_client`
  sessions), `iat`, `exp`, optional `client_id` (present on `oauth_client` tokens, omitted on
  `first_party` tokens), optional `scope` (space-delimited granted scopes on `oauth_client`
  tokens when non-empty; omitted on `first_party` tokens and when an `oauth_client` session has
  no granted scopes), plus a flattened `custom: HashMap<String, Value>` of resolved claims. All
  six core registered fields (`sub`, `iss`, `aud`, `sid`, `iat`, `exp`) remain required on
  serialization and deserialization.
- **`ProviderTokens`** — what a provider returns from code exchange: `id_token`, optional
  `refresh_token`, optional `access_token`.
- **`IdentityClaims`** — verified claims from a provider ID token: `subject`, optional
  `email`, `email_verified`, `name`, `is_private_email` (Apple private-relay flag;
  `None` for other providers), `signing_alg` (the algorithm the resolved JWK verified
  with, e.g. `"ES256"`), and `raw_claims`. `email_verified` is the adapter-derived
  verification signal the registration policy reads: an explicit `email_verified`
  claim passes through (bool-or-string coerced), and for the generic OIDC adapter an
  absent claim may be filled by that provider's configured email-verification override
  ([05-provider-system.md](05-provider-system.md#email-verification-overrides)).

### Exchange request types (`service/exchange.rs`)

```rust
enum ExchangeCredential {
    AuthorizationCode { code: String, redirect_uri: String },
    IdTokenAssertion { id_token: String },
}

struct ExchangeRequest {
    credential: ExchangeCredential,
    provider: String,
    ip_address: Option<String>,
    user_agent: Option<String>,
    device_id: Option<String>,
    location: Option<SessionLocation>,
}
```

`ExchangeCredential` is the typed form of the declared `grant_type`: one variant per exchange
grant, each owning that grant's required parameters as non-optional fields. The refresh grant
has its own input type, `RefreshRequest`. `ExchangeRequest` derives no `Default` — a request
with no credential is not constructible. The trailing client-context fields are captured
by the audit-context middleware (or supplied by a non-HTTP embedder), not grant parameters.
`location` is supplied by the caller and stored on the resulting session. `RefreshRequest` has no
`location`: rotation inherits the live generation's location.

`RefreshRequest` carries `refresh_token`, optional `resource: Option<String>` (RFC 8707 resource
indicator), optional `client_id: Option<String>`, optional `scope: Option<String>`
(space-delimited requested scopes), and the client context fields (`client_addr`, `user_agent`,
`device_id`). `ExchangeRequest` carries no `resource`, `client_id`, or `scope`: first-party
exchange always creates a `first_party` session bound to `[token].audience`.

### AuditEvent (`domain/audit.rs`)

```rust
struct AuditEvent {
    id: String,                       // ULID
    timestamp: DateTime<Utc>,
    severity: AuditSeverity,          // RFC 5424 syslog levels, emergency(0)..debug(7)
    event_type: AuditEventType,
    actor: Option<String>,            // user id if known
    provider: Option<String>,
    ip_address: Option<String>,
    ip_address_source: ClientAddrSource, // peer | forwarded | reported | asserted | unknown
    user_agent: Option<String>,
    detail: HashMap<String, Value>,
    outcome: AuditOutcome,            // Success | Failure { reason }
}
```

`AuditEventType` variants: `TokenExchange`, `TokenRefresh`, `TokenRevocation`,
`SessionRevoked`, `AllSessionsRevoked`, `SessionScopesNarrowed`, `UserCreated`, `UserUpdated`,
`UserSuspended`, `UserDeleted`, `ValidationFailed`, `RegistrationDenied`, `ProviderError`,
`Unauthorized`, `ThrottleExceeded`, `RefreshTokenReuse`, `MissingCredential`,
`InvalidCredential`, `NotConfigured`, `StoreError`. `ip_address_source` records whether the optional address was server-observed
(`peer`), established by a trusted proxy (`forwarded`), read from a configured header behind a trusted proxy (`reported`), client-asserted (`asserted`), or unavailable
(`unknown`). `AuditOutcome` serializes to `{ "status": "success" }` or
`{ "status": "failure", "reason": … }`.

### SecurityEvent and ClientAddr (`domain/audit.rs`)

`SecurityEvent` is the closed set of security-relevant outcomes. Its `severity()` and
`event_type()` mappings are exhaustive: exchange/refresh success and session revocation are
`Info`; authentication failure, registration denial, principal suspension, provider rejection,
and `ThrottleExceeded` are `Warning`; principal creation, all-session revocation, and admin
mutations are `Notice`. `ClientAddr` retains address provenance: `Peer(IpAddr)` and
`Forwarded(IpAddr)` and `Reported(IpAddr)` may become rate-limit keys; `Asserted(value)` and
`Unknown` may not. `Reported(IpAddr)` is an address read from a configured header
(`session.location.ip_header`) on a request whose observed peer is in `server.trusted_proxies`.
Because the peer is trusted, it is eligible as a rate-limit key, like `Peer` and `Forwarded`. A header
value accepted only through `session.location.trust_headers_from_any_peer` is recorded as `Asserted`
instead (never a rate-limit key). In both cases `audit_address()` returns the address, so it is stored
as the session's `ip_address`. When both a `Reported` and a `Forwarded` address are available,
`Reported` wins. `ClientAddrSource` serializes as `peer`, `forwarded`, `reported`, `asserted`, or
`unknown`, and `ThrottleExceeded` serializes in `AuditEventType` as `throttle_exceeded`. Audit serialization
retains the address value, when available, and its source.

`AdminMutationKind` gains `SessionRevoked` and `SessionsRevoked`. `SecurityEvent::AdminMutation` with
these kinds renders as `AuditEventType::SessionRevoked` and `AuditEventType::AllSessionsRevoked` at
`Notice` severity. These are distinct from the existing top-level `SecurityEvent::SessionRevoked`
(renders as `TokenRevocation`, `Info`, emitted by `POST /revoke`) and `SecurityEvent::SessionsRevoked`
(renders as `AllSessionsRevoked`, `Notice`, currently emitted by no flow); the `AuditEventType`
variants themselves already exist. `AdminMutationKind` also includes `SessionScopesNarrowed`,
which renders as `AuditEventType::SessionScopesNarrowed` at `Notice` severity on the mandatory
operator-attributed channel.

### OidcProviderConfig (`domain/provider.rs`)

The normalized config the standard OIDC adapter consumes: `provider_id`, `issuer`,
`client_id`, optional `client_secret` (a `Secret<String>` — unprintable by type), optional
`jwks_uri` / `token_endpoint` / `revocation_endpoint` (discovered from the issuer if
absent), optional `endpoint_origins` (extra origins a discovery document may name; see
[05-provider-system.md](05-provider-system.md)), `scopes`, `additional_params`, and
`email_verification` — the per-provider email-verification derivation mode, default
`Standard` ([05-provider-system.md](05-provider-system.md#email-verification-overrides)).

### AdminStats (`service/user_admin.rs`)

Aggregate returned by `/internal/stats`: `users { total, active, suspended, deleted }` and
`sessions { active }`, computed from `UserRepository::count_by_status` and
`SessionRepository::count_active_sessions`.

### ResourceProfileConfig (`config.rs`)

```rust
struct ResourceProfileConfig {
    uri: CanonicalResourceUri,            // canonical RFC 8707 https URI; becomes JWT aud
    access_token_ttl: Option<Duration>,   // falls back to token.access_token_ttl
    refresh_token_ttl: Option<Duration>,  // falls back to token.refresh_token_ttl
    scopes: Vec<String>,                  // allowed RFC 6749 §3.3 scope tokens, unique
}
```

A named OAuth 2.1 resource/audience profile declared under `[oauth21.resources.<name>]`. `effective_access_token_ttl(&token_config)` and `effective_refresh_token_ttl(&token_config)` resolve optional overrides against `[token]`. `refresh_token_ttl` sets the absolute family expiry of an `oauth_client` session at creation, which is #82's code-exchange flow; nothing in this change reads it, and changing it never moves the `expires_at` of an existing family. `scopes` is the ceiling on what any family bound to this resource may be granted or minted: a scope removed from the profile stops appearing in access tokens at the next refresh (see *Token refresh*, step 5, in [03-service-flows.md](03-service-flows.md)). Every configured resource `uri` is unique across `[oauth21.resources.*]`, distinct from `[token].audience`, and — when `operator_token` internal auth is enabled — distinct from `[internal_api].token_audience`.

## Relationships

```
User 1 ──────< Session        (Session.user_id → User.id; revoke-all walks them)
User 1 ──────< AuditEvent      (AuditEvent.actor → User.id, when known)
User.provider / external_id ── upstream provider subject
```

## Lifecycles

### User status

```
        create_user
            │
            ▼
        ┌────────┐  admin suspend   ┌───────────┐
        │ Active │ ───────────────► │ Suspended │
        └───┬────┘ ◄─────────────── └─────┬─────┘
            │        admin reactivate     │
            │ admin delete (soft)         │ admin delete (soft)
            ▼                             │
        ┌─────────┐                       │
        │ Deleted │ ◄─────────────────────┘
        └─────────┘  record retained, all sessions revoked
```

- **Active** — may obtain and refresh tokens.
- **Suspended** — exchange and refresh are rejected (`UserSuspended`); entering `Suspended`
  revokes all the user's sessions, so reactivation does not restore existing refresh
  tokens — the user signs in again. Already-issued access JWTs remain valid until they
  expire (JWTs are not individually revocable).
- **Deleted** — soft delete via `UserPatch { status: Deleted }` or `admin_delete_user`,
  permitted from any non-`Deleted` status (`Active` or `Suspended`); the service revokes all
  the user's sessions on delete. `Deleted` is strictly terminal: any status patch on a deleted
  user — to any status, including `Deleted` itself — and any other transition not drawn above
  are rejected with `InvalidRequest`. The row is kept, but the identity is freed:
  `get_user_by_external_id` no longer returns the deleted user, and a later first login
  for the same `(provider, external_id)` re-registers as a brand-new user with no claims
  or sessions carried over.

A status patch equal to the user's current status is not a transition: it is accepted as a
no-op with no side effects — in particular, a `Suspended → Suspended` patch does not
re-trigger session revocation. The one exception is `Deleted`, which admits no status
patch at all (see above): `Deleted → Deleted` is rejected, not a no-op.

### Session

```
  exchange                refresh                    refresh
     │                       │                          │
     ▼                       ▼                          ▼
 ┌────────┐  rotate     ┌────────┐  rotate         ┌────────┐
 │ gen 0  │ ──────────► │ gen 1  │ ──────────────► │ gen 2  │  ◄── live
 └───┬────┘             └───┬────┘                 └────────┘
     │ retired              │ retired
     ▼                      ▼
 ┌──────────────────────────────────┐
 │ RetiredRefreshToken records      │  presenting one of these:
 │ (kept for the reuse-retention    │   · successor still live, inside grace → rotate
 │  window, capped at family expiry)│   · otherwise → reuse: revoke the whole family
 └──────────────────────────────────┘
```

A family is created on token exchange with `expires_at = now + refresh_token_ttl` and
generation 0. Each refresh advances the live generation and retires its predecessor; the
absolute `expires_at` never moves, so the family dies at the deadline set at sign-in however
often it rotates. A rotated generation inherits the family's `location` unchanged, so
the place a sign-in was created from is stable for the life of the family. A family ends at that deadline, on explicit revocation (`/revoke`,
delete-user, revoke-all-user-sessions, or a status change to `Suspended` or `Deleted`), or
on reuse detection. A rotated generation also inherits the family's `session_kind`, `audience`, `client_id`, `client_name`, and stored `scopes` unchanged, and its `audience` is written as `Session::effective_audience` (the stored resource URI for `oauth_client`; the current `[token].audience` for `first_party`, which also materializes a legacy empty value). Down-scoping a `refresh_token` request narrows only the minted access token; narrowing the family's stored `scopes` happens solely through `PATCH /internal/users/{id}/sessions/{sessionId}/scopes` and takes effect on the next refresh immediately.

## Required query patterns

| Pattern | Port method |
|---|---|
| Look up a user by internal id | `UserRepository::get_user_by_id` |
| Look up a user by provider subject | `UserRepository::get_user_by_external_id(external_id, provider)` |
| Count users by status | `UserRepository::count_by_status` |
| List users (paged) | `UserRepository::list_users(offset, limit)` |
| Classify a presented refresh token | `SessionRepository::resolve_refresh_token(hash)` |
| Rotate the live generation | `SessionRepository::rotate_refresh_token(live_hash, replacement)` |
| Revoke one family | `SessionRepository::revoke_family(family_id)` |
| Revoke one / all sessions | `SessionRepository::revoke_session` / `revoke_all_user_sessions` |
| Revoke all sessions of one kind for a user | `SessionRepository::revoke_user_sessions_by_kind(user_id, session_kind)` |
| Narrow a live session family's scopes | `SessionRepository::update_session_scopes(token_hash, family_id, expected_scopes, new_scopes)` |
| Count active sessions | `SessionRepository::count_active_sessions` |
| Reap expired sessions | `SessionRepository::cleanup_expired_sessions` |
| Claim a single-use key | `SessionRepository::put_single_use(key, expires_at)` |
| Burn a single-use key | `SessionRepository::take_single_use(key)` |

## Assumptions and open questions

### Assumptions

- At most one **non-deleted** user exists per `(provider, external_id)`; provider
  namespacing prevents cross-provider subject collisions. Deleting a user frees the
  identity for re-registration — the deleted record is retained but no longer occupies
  the key.

### Decisions

- *User IDs minted in the adapter.* **Each repository adapter generates `usr_{ulid}` in
  `create_user`.** Keeps ID creation next to the write that persists it; the trade-off is the
  `usr_` + lowercase-ULID convention is duplicated across three adapters rather than owned by
  the core.
- *Suspension keeps outstanding access JWTs valid.* **Suspension revokes the user's stored
  sessions but not outstanding access JWTs.** Access JWTs are stateless and short-lived;
  revoking them would require introspection, which is out of scope.
- *Claims vs metadata split.* **`claims` feeds the JWT, `metadata` feeds templates/sync.**
  Separating the injected claim set from general profile data keeps token contents explicit.

### Open questions

- None.
