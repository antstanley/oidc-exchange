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
| AuthTransaction | `AuthTransaction.tx_id` | `tx_` + lowercase ULID | core (`oauth_authorize`) |
| AuthorizationCode | `AuthorizationCode.code_hash` | SHA-256 hex of the 256-bit opaque authorization code | core (`oauth_approve_transaction`) |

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
    created_at: Timestamp,
    updated_at: Timestamp,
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
    expires_at: Timestamp,            // absolute; set at exchange, never moved
    rotated_at: Option<Timestamp>,    // when this generation was issued; None at generation 0
    device_id: Option<String>,
    user_agent: Option<String>,
    ip_address: Option<String>,
    location: Option<SessionLocation>,    // #[serde(default)]; None for older rows or when none supplied
    session_kind: SessionKind,            // #[serde(default)]; FirstParty for older rows
    audience: String,                     // #[serde(default)]; "" on older rows; see effective_audience
    client_id: Option<String>,            // #[serde(default)]; None for first_party and older rows
    client_name: Option<String>,          // #[serde(default)]; optional display name for oauth_client
    scopes: Vec<String>,                  // #[serde(default)]; deduplicated sorted RFC 6749 §3.3 tokens
    created_at: Timestamp,            // when the family was created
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

Every session family is bound at creation to a `session_kind` (`first_party` or `oauth_client`), a single `audience`, optional `client_id` and `client_name`, and a granted `scopes` list. Rows persisted before these fields existed read as `session_kind = FirstParty`, `audience = ""`, `client_id = None`, `client_name = None`, and `scopes = []`. `Session::effective_audience(&self, default_audience: &str) -> &str` is the only way core reads the binding: for `SessionKind::FirstParty` it returns `default_audience` (the current `[token].audience`) whatever is stored, so a first-party family is bound to the first-party *profile* and follows an operator's change of `[token].audience` exactly as it does today (and a legacy `""` row needs no special case); for `SessionKind::OauthClient` it returns the stored `audience`, which is the resource URI fixed at creation and never re-resolved. An `oauth_client` row whose stored `audience` is empty is malformed and fails closed wherever it is refreshed, minted for, or revoked by access token (no configured profile can match `""`). Every newly created or rotated generation writes the concrete non-empty effective audience. `session_kind`, `client_id`, and `client_name` are immutable for the life of the family and copied unchanged into every replacement generation, as is an `oauth_client` family's `audience`; a `first_party` generation's stored `audience` is the `[token].audience` in force when that generation was written. `client_id` and `client_name` are stored as supplied by the flow that creates the session — the OAuth 2.1 code-exchange flow (`oauth_exchange_code`, [03-service-flows.md](03-service-flows.md)), which copies them from the `AuthorizationCode` and owns their validation and length bounds; it is the only flow that creates an `oauth_client` session. `scopes` is stored in deduplicated lexicographical order (each entry a valid RFC 6749 §3.3 `scope-token`, 1–128 ASCII characters, at most 64 entries) and is copied into every replacement generation; only `PATCH /internal/users/{id}/sessions/{sessionId}/scopes` narrows the family's stored `scopes`.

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
    created_at: Timestamp,
    expires_at: Timestamp,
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

`SessionSummary::from_authorization_code(code)` builds the same read model for a session that was
approved and whose code has not been redeemed yet. No client has connected, so `user_agent`,
`ip_address` and `location` are `None`; `created_at` is the time of approval, and `expires_at` the time
by which the code must be redeemed. Redemption sets all five. Only a scope narrowing returns such a
summary; the session list does not.

### RetiredRefreshToken (`domain/session.rs`)

```rust
struct RetiredRefreshToken {
    refresh_token_hash: String,       // SHA-256 hex of the retired generation
    family_id: String,
    user_id: String,
    successor_hash: String,           // the generation that replaced it
    session_kind: SessionKind,        // #[serde(default)]; copied from retired live generation
    retired_at: Timestamp,
    expires_at: Timestamp,        // min(retired_at + reuse retention, family expires_at)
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
                                  // | "oauth_code_replay:<family_id>" (redemption marker)
    expires_at: Timestamp,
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
  whenever an `oauth_client` token carries no scopes). `scope` is also populated on OAuth 2.1
  `authorization_code` responses when the approved scope set is non-empty; it stays omitted on
  `first_party` exchange and refresh responses so existing wire bodies are unchanged.
- **`AccessTokenClaims`** — JWT payload: `sub` (internal user id), `iss`, `aud` (always a
  single string, never an array: `[token].audience` for `first_party` sessions or
  `[oauth21.resources.<name>].uri` for `oauth_client` sessions), `sid` (`family_id` `fam_…`
  for `first_party` sessions; opaque `ses_…` from `session_id_for_family` for `oauth_client`
  sessions), `iat`, `exp`, optional `client_id` (present on `oauth_client` tokens, omitted on
  `first_party` tokens), optional `scope` (space-delimited granted scopes on `oauth_client`
  tokens when non-empty; omitted on `first_party` tokens and when an `oauth_client` session has
  no granted scopes), plus a flattened `custom: HashMap<String, Value>` of resolved claims. All
  six core registered fields (`sub`, `iss`, `aud`, `sid`, `iat`, `exp`) remain required on
  serialization and deserialization. For OAuth 2.1 `oauth_client` sessions, minted access JWTs
  set `iss` to the effective OAuth 2.1 issuer (`oauth21.issuer` when configured, else
  `server.issuer`, trailing slash trimmed), `aud` to the bound RFC 8707 `resource` URI, `sid` to
  `session_id_for_family(&session.family_id)` (`ses_…`), and include the protocol-owned
  `client_id` and optional `scope` claims alongside resolved custom claims.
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
    timestamp: Timestamp,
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
`InvalidCredential`, `NotConfigured`, `StoreError`, `OauthAuthorizeStarted`
(`oauth_authorize_started`), `OauthConsentApproved` (`oauth_consent_approved`),
`OauthConsentDenied` (`oauth_consent_denied`), `OauthCodeExchanged` (`oauth_code_exchanged`),
`OauthCodeReplayDetected` (`oauth_code_replay_detected`), and `CimdFetchRejected`
(`cimd_fetch_rejected`). `AuditFailure` includes `OauthCodeReplayDetected`
(`oauth_code_replay_detected`) and `CimdFetchRejected` (`cimd_fetch_rejected`). `ip_address_source` records whether the optional address was server-observed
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

`SecurityEvent` includes three public-plane OAuth 2.1 variants:
- `OauthAuthorizeStarted` → `AuditEventType::OauthAuthorizeStarted`, `AuditSeverity::Info`.
- `OauthCodeExchanged` → `AuditEventType::OauthCodeExchanged`, `AuditSeverity::Info`.
- `OauthCodeReplayDetected` → `AuditEventType::OauthCodeReplayDetected`, `AuditSeverity::Warning`
  (`AuditOutcome::Failure(AuditFailure::OauthCodeReplayDetected)`).

`AdminMutationKind` includes `OauthConsentApproved` (renders as
`AuditEventType::OauthConsentApproved`, `AuditSeverity::Notice`) and `OauthConsentDenied` (renders
as `AuditEventType::OauthConsentDenied`, `AuditSeverity::Notice`). Both carry the authenticated
`OperatorPrincipal` on `/internal/oauth/transactions/{txId}/{approve,deny}` and the subject
`user_id` as `actor`.

`SecurityEvent` gains `CimdFetchRejected { reason: CimdRejectionReason }`. It renders as
`AuditEventType::CimdFetchRejected` at `AuditSeverity::Warning` with
`AuditOutcome::Failure(AuditFailure::CimdFetchRejected)`. The emitted event carries
`detail.reason` set to the `CimdRejectionReason` snake_case string and `detail.client_id` set to
the requested `client_id` (control characters stripped and truncated to 256 characters). It never
carries upstream response bodies or resolved internal IP addresses. See *CIMD client resolution* in
[03-service-flows.md](03-service-flows.md#cimd-client-resolution-serviceoauth21rs--adapterscimd).

### OidcProviderConfig (`domain/provider.rs`)

The normalized config the standard OIDC adapter consumes: `provider_id`, `issuer`,
`client_id`, optional `client_secret` (a `Secret<String>` — unprintable by type), optional
`authorization_endpoint` / `jwks_uri` / `token_endpoint` / `revocation_endpoint` (discovered
from the issuer's `.well-known/openid-configuration` if absent, and pinned against
`endpoint_origins`), optional `endpoint_origins` (extra origins a discovery document may name; see
[05-provider-system.md](05-provider-system.md)), `scopes`, `additional_params`, and
`email_verification` — the per-provider email-verification derivation mode, default
`Standard` ([05-provider-system.md](05-provider-system.md#email-verification-overrides)).

### AuthTransaction, AuthorizationCode, and ResolvedClient (`domain/oauth21.rs`)

```rust
enum TokenEndpointAuthMethod {
    None,
}

struct ResolvedClient {
    client_id: String,
    client_name: String,
    client_uri: Option<String>,
    logo_uri: Option<String>,
    redirect_uris: Vec<String>,
    token_endpoint_auth_method: TokenEndpointAuthMethod,
}

enum AuthTransactionState {
    PendingUpstream,
    Exchanging,
    AwaitingConsent,
}

struct AuthTransaction {
    tx_id: String,                          // "tx_" + lowercase ULID
    state: AuthTransactionState,
    upstream_provider: String,
    upstream_state_hash: Secret<String>,    // SHA-256 hex of "<tx_id>.<random>"
    upstream_nonce_hash: Secret<String>,    // SHA-256 hex of 256-bit upstream OIDC nonce
    client_id: String,
    client_name: String,
    client_uri: Option<String>,
    logo_uri: Option<String>,
    redirect_uri: String,                   // exact verified client redirect_uri
    code_challenge: String,                 // PKCE S256 challenge: 43 base64url characters
    resource: String,                       // canonical RFC 8707 target URI
    requested_scopes: Vec<String>,
    client_state: Option<String>,
    user_id: Option<String>,                // populated on AwaitingConsent
    email: Option<String>,                  // populated on AwaitingConsent
    display_name: Option<String>,           // populated on AwaitingConsent
    nonce_hash: Option<Secret<String>>,     // SHA-256 hex of browser consent cookie; populated on AwaitingConsent
    created_at: Timestamp,
    expires_at: Timestamp,
}

struct AuthorizationCode {
    code_hash: Secret<String>,              // SHA-256 hex of 256-bit opaque code
    family_id: String,                      // "fam_..." pre-allocated at /approve
    user_id: String,
    client_id: String,
    client_name: String,                    // snapshotted from AuthTransaction for Session.client_name
    redirect_uri: String,
    resource: String,
    scopes: Vec<String>,                    // approved scopes, deduplicated and lexicographically sorted
    code_challenge: String,                 // PKCE S256 challenge
    provider: String,                       // upstream provider name
    created_at: Timestamp,
    expires_at: Timestamp,              // redemption deadline (created_at + auth_code_ttl)
    consumed_at: Option<Timestamp>,     // None until first redemption
    retain_until: Timestamp,            // storage/reap deadline; extended on consume for replay detection
}
```

`ResolvedClient` is the normalized client record returned by `ClientResolver`. Static `[oauth21.clients.*]` entries produce it directly; external resolvers implement the same port without altering the authorization flow — `CimdClientResolver` builds it from a validated `ClientMetadataDocument` (below).

`AuthTransaction` tracks one in-flight browser authorization from `GET /authorize` through `GET /callback` to the host application's consent decision. It snapshots client display metadata (`client_name`, `client_uri`, `logo_uri`) and the verified `redirect_uri` at `/authorize` so the admin plane serving `/internal/oauth/transactions/*` needs no `ClientResolver` or outbound network access. All digest-bearing fields (`upstream_state_hash`, `upstream_nonce_hash`, `nonce_hash`) are `Secret<String>`; `AuthTransaction` hand-implements `Debug` to redact them.

Every OAuth 2.1 digest (`upstream_state_hash`, `upstream_nonce_hash`, `nonce_hash`, `code_hash`) is the lowercase hex SHA-256 of the ASCII bytes of the value's presented string form — the full `<tx_id>.<state_secret>` string, the base64url-no-pad nonce string, and the base64url-no-pad code string — never of the decoded random bytes, so the service hashes exactly what a caller sends back without a decode step that could fail or be malleable.

`AuthorizationCode` represents one single-use OAuth 2.1 authorization code. The raw 256-bit code exists only in memory when `/approve` builds `redirect_to`; storage holds only `code_hash` as `Secret<String>`. `family_id` (`fam_` + lowercase ULID) is pre-allocated at `/approve`, so `session_id_for_family(&family_id)` yields the exact opaque `ses_…` identifier returned by `/approve`, stamped as `sid` on `oauth_client` access JWTs, listed by `GET /internal/users/{id}/sessions`, and accepted by `DELETE /internal/users/{id}/sessions/{sessionId}`. After first redemption, the record is retained with `consumed_at = Some(now)` until `retain_until` so a replay can be detected and the session family named by `family_id` revoked.

### ClientMetadataDocument and CimdRejectionReason (`domain/cimd.rs`)

```rust
struct ClientMetadataDocument {
    client_id: String,                                  // validated canonical https:// URL; exact match to fetch URL
    redirect_uris: Vec<String>,                         // non-empty, validated URIs (at most 32 entries)
    token_endpoint_auth_method: TokenEndpointAuthMethod, // always TokenEndpointAuthMethod::None ("none")
    client_name: Option<String>,                        // sanitised: control chars stripped, trimmed, <= 120 chars
    client_uri: Option<HttpsUrl>,                       // sanitised: valid https:// URL, <= 2048 bytes, no userinfo
    logo_uri: Option<HttpsUrl>,                         // sanitised: valid https:// URL, <= 2048 bytes, no userinfo
}

enum CimdRejectionReason {
    SsrfBlocked,
    InvalidUrl,
    Timeout,
    Oversized,
    FetchFailed,
    InvalidContentType,
    InvalidJson,
    ClientIdMismatch,
    RedirectUriMismatch,
    UnsupportedAuthMethod,
}
```

`ClientMetadataDocument` is the validated, sanitised representation of a fetched OAuth 2.1 Client ID Metadata Document. Validation is pure and lives in `crates/core`: only documents whose `client_id` matches the requested URL verbatim, whose `redirect_uris` array is non-empty and contains only valid redirect URIs, whose `token_endpoint_auth_method` is `"none"` or omitted, and which carry neither a `client_secret` nor a `client_secret_expires_at` member can construct one. Optional display fields (`client_name`, `client_uri`, `logo_uri`) are sanitised during construction so control characters, over-length text, and non-`https://` URIs are unrepresentable in the validated entity.

Converting a `ClientMetadataDocument` into `ResolvedClient` copies `client_id`, `redirect_uris`, and `token_endpoint_auth_method` (`TokenEndpointAuthMethod::None`), converts `client_uri` and `logo_uri` to `Option<String>`, and populates the required non-empty `ResolvedClient.client_name` from `doc.client_name` when present or falls back to the `client_id` URL's ASCII-lowercase host (truncated to 120 characters) when absent. Those display fields feed the consent transaction (`AuthTransaction`), and `client_name` additionally populates the `oauth_client` session record and session list.

`CimdRejectionReason` (`Copy`) is the closed classification enum for every CIMD fetch or validation refusal. It serialises as lowercase `snake_case` (`ssrf_blocked`, `invalid_url`, `timeout`, `oversized`, `fetch_failed`, `invalid_content_type`, `invalid_json`, `client_id_mismatch`, `redirect_uri_mismatch`, `unsupported_auth_method`) and populates `AuditEvent.detail.reason` on mandatory audit events.

### AdminStats (`service/user_admin.rs`)

Aggregate returned by `/internal/stats`: `users { total, active, suspended, deleted, recount? }` and
`sessions { active }`, computed from `UserRepository::count_users` (`UserCounts`) and
`SessionRepository::count_active_sessions`. `recount` is omitted unless the store knows the counts
to be off (`UserCountsRecount`: `running`, `needed`).

### UserRecount (`domain/user.rs`)

One step of a recount of the user counts, returned by `UserRepository::recount_users` and
`POST /internal/stats/recount`: `state`, `examined` (users the step looked at) and `counted` (users
it added to the counts). `UserRecountState` is `running` (a recount is running: call again),
`complete` (no recount is running, and the last one completed, or the store counts on every read),
`needed` (no recount is running, and a stored count is unusable, as `UserCountsRecount::Needed`) or
`idle` (no recount is running, none has completed on these counts, and nothing is known to be
wrong). Only a step that started no recount and found none running answers `needed` or `idle`.

`UserRecountMode` says what a step may do when no recount is running: `Continue` (the default of
the route) changes nothing and reports the state; `Start` (`?start=true`) starts a recount. Either
mode carries on with a recount that is running; neither starts it again.

### UserPage (`domain/user.rs`)

One page of the user listing, returned by `UserRepository::list_users` and `GET /internal/users`:
`users` (at most the requested `limit`) and `next_cursor`, an opaque string issued by the store
adapter and serialised as `null`, never omitted, after the last page. A page can be shorter than
`limit` while `next_cursor` is set, so a caller pages until it is `null`.

### ResourceProfileConfig (`config.rs`)

```rust
struct ResourceProfileConfig {
    uri: CanonicalResourceUri,            // canonical RFC 8707 https URI; becomes JWT aud
    access_token_ttl: Option<Duration>,   // falls back to token.access_token_ttl
    refresh_token_ttl: Option<Duration>,  // falls back to token.refresh_token_ttl
    scopes: Vec<String>,                  // allowed RFC 6749 §3.3 scope tokens, unique
}
```

A named OAuth 2.1 resource/audience profile declared under `[oauth21.resources.<name>]`. `effective_access_token_ttl(&token_config)` and `effective_refresh_token_ttl(&token_config)` resolve optional overrides against `[token]`. `refresh_token_ttl` sets the absolute family expiry of an `oauth_client` session at creation, which is the OAuth 2.1 code-exchange flow (`oauth_exchange_code`); changing it never moves the `expires_at` of an existing family. `scopes` is the ceiling on what any family bound to this resource may be granted or minted: a scope removed from the profile stops appearing in access tokens at the next refresh (see *Token refresh*, step 5, in [03-service-flows.md](03-service-flows.md)). Every configured resource `uri` is unique across `[oauth21.resources.*]`, distinct from `[token].audience`, and — when `operator_token` internal auth is enabled — distinct from `[internal_api].token_audience`.

## Relationships

```
User 1 ──────< Session        (Session.user_id → User.id; revoke-all walks them)
User 1 ──────< AuditEvent      (AuditEvent.actor → User.id, when known)
User.provider / external_id ── upstream provider subject
AuthTransaction (AwaitingConsent) ──► User          (AuthTransaction.user_id → User.id)
AuthTransaction ──approve (atomic)──► AuthorizationCode (pre-allocates Session.family_id)
AuthorizationCode ──redeem (atomic)─► Session       (oauth_client family with code.family_id)
User 1 ──────< AuthorizationCode   (AuthorizationCode.user_id → User.id; revoking sessions cancels them)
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
- **Suspended** — exchange, refresh and the approval of an OAuth client are rejected
  (`UserSuspended`); entering `Suspended` revokes all the user's sessions and cancels their
  unredeemed authorization codes, so reactivation does not restore existing refresh
  tokens or approvals — the user signs in again. An exchange that is running at that moment is
  rejected too. Already-issued access JWTs remain valid until they expire (JWTs are not
  individually revocable).
- **Deleted** — soft delete via `UserPatch { status: Deleted }` or `admin_delete_user`,
  permitted from any non-`Deleted` status (`Active` or `Suspended`); the service revokes all
  the user's sessions and cancels their unredeemed authorization codes on delete. `Deleted` is
  strictly terminal: any status patch on a deleted user — to any status, including `Deleted`
  itself — and any other transition not drawn above are rejected with `InvalidRequest`. The row
  is kept, but the identity is freed: `get_user_by_external_id` no longer returns the deleted
  user, and a later first login for the same `(provider, external_id)` re-registers as a
  brand-new user with no claims or sessions carried over.

A status patch equal to the user's current status is not a transition: it is accepted and leaves
the status as it is. A `Suspended → Suspended` patch still cancels the user's codes and revokes
their sessions, which finishes a suspension that failed after it wrote the status. The one
exception is `Deleted`, which admits no status patch at all (see above): `Deleted → Deleted` is
rejected.

These rules apply to the status that a patch replaces when it is written, not to the one the service
read before. When two requests overlap, the second to be written is checked and answered as if it had
arrived after the first. `UserStatus::transition_to` holds the rules, and every store applies it.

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
 │ (kept for the reuse-retention    │   · within its grace period → rotate the live one
 │  window, capped at family expiry)│   · after that → reuse: revoke the whole family
 └──────────────────────────────────┘
```

A family is created on token exchange with `expires_at = now + refresh_token_ttl` and
generation 0. Each refresh advances the live generation and retires its predecessor; the
absolute `expires_at` never moves, so the family dies at the deadline set at sign-in however
often it rotates. A rotated generation inherits the family's `location` unchanged, so
the place a sign-in was created from is stable for the life of the family. A family ends at that deadline, on explicit revocation (`/revoke`,
delete-user, revoke-all-user-sessions, or a status change to `Suspended` or `Deleted`), or
on reuse detection. A rotated generation also inherits the family's `session_kind`, `audience`, `client_id`, `client_name`, and stored `scopes` unchanged, and its `audience` is written as `Session::effective_audience` (the stored resource URI for `oauth_client`; the current `[token].audience` for `first_party`, which also materializes a legacy empty value). Down-scoping a `refresh_token` request narrows only the minted access token; narrowing the family's stored `scopes` happens solely through `PATCH /internal/users/{id}/sessions/{sessionId}/scopes` and takes effect on the next refresh immediately.

### OAuth 2.1 transaction and authorization code

```
  GET /authorize             GET /callback (CAS)         upstream verified (CAS)
       │                            │                              │
       ▼                            ▼                              ▼
┌─────────────────┐         ┌────────────┐                ┌─────────────────┐
│ PendingUpstream │ ──────► │ Exchanging │ ─────────────► │ AwaitingConsent │
└────────┬────────┘         └─────┬──────┘                └────┬───────┬────┘
         │ TTL                    │ error / policy deny        │       │
         ▼                        ▼                            │       │
      (reaped)                 (deleted)                       │       │
                                                               │       │
                                       POST /deny (CAS)        │       │ POST /approve (atomic)
                                   ┌───────────────────────────┘       │
                                   ▼                                   ▼
                               (deleted)                      ┌───────────────────┐
                                                              │ AuthorizationCode │
                                                              │ consumed_at=None  │
                                                              └─────────┬─────────┘
                                                                        │ POST /token (CAS)
                                                                        ▼
                                                              ┌───────────────────┐
                                                              │ AuthorizationCode │  replay before retain_until:
                                                              │ consumed_at=Some  │  revoke_family(user, family) +
                                                              │ (until retain)    │  oauth_code_replay_detected
                                                              └───────────────────┘
```

Every state transition is a strongly consistent compare-and-swap conditioned on the expected state, digest match, and `expires_at > now`. A nonce mismatch on `/approve` or `/deny` leaves the `AwaitingConsent` transaction intact so a forged submission cannot cancel a victim's legitimate consent flow. A transaction abandoned in any state — including one left in `Exchanging` by a process that died mid-callback, and an `AwaitingConsent` transaction the user never decides — is unreachable once `expires_at` passes and is removed by the reaper; no state has an unbounded lifetime. An unredeemed `AuthorizationCode` likewise becomes unredeemable at `expires_at` and is reaped at `retain_until`.

An operator who revokes the session named by an unredeemed code, or suspends or deletes its user, deletes the code, and one who narrows that session's scopes changes the code's `scopes` (each a compare-and-swap on `consumed_at` being `None`). A consumed code is never changed or deleted before `retain_until`. See [03-service-flows.md](03-service-flows.md) → Revoking or narrowing a session before its code is redeemed.


## Required query patterns

| Pattern | Port method |
|---|---|
| Look up a user by internal id | `UserRepository::get_user_by_id` |
| Look up a user by provider subject | `UserRepository::get_user_by_external_id(external_id, provider)` |
| Count users by status | `UserRepository::count_by_status` |
| List users (paged) | `UserRepository::list_users(cursor, limit)` |
| Classify a presented refresh token | `SessionRepository::resolve_refresh_token(hash)` |
| Rotate the live generation | `SessionRepository::rotate_refresh_token(live_hash, replacement)` |
| Revoke one family | `SessionRepository::revoke_family(user_id, family_id)` |
| Revoke one / all sessions | `SessionRepository::revoke_session` / `revoke_all_user_sessions` |
| Revoke all sessions of one kind for a user | `SessionRepository::revoke_user_sessions_by_kind(user_id, session_kind)` |
| Narrow a live session family's scopes | `SessionRepository::update_session_scopes(token_hash, family_id, expected_scopes, new_scopes)` |
| Count active sessions | `SessionRepository::count_active_sessions` |
| Reap expired sessions | `SessionRepository::cleanup_expired_sessions` |
| Claim a single-use key | `SessionRepository::put_single_use(key, expires_at)` |
| Burn a single-use key | `SessionRepository::take_single_use(key)` |
| Check a single-use key without burning it | `SessionRepository::single_use_exists(key)` |
| Resolve an OAuth 2.1 client by `client_id` | `ClientResolver::resolve(client_id)` |
| Persist a new OAuth 2.1 transaction | `SessionRepository::put_auth_transaction` |
| Atomically claim a `PendingUpstream` transaction for callback | `SessionRepository::claim_auth_transaction_for_callback` |
| Transition an `Exchanging` transaction to `AwaitingConsent` | `SessionRepository::set_auth_transaction_awaiting_consent` |
| Read an `AwaitingConsent` transaction for consent UI | `SessionRepository::get_auth_transaction` |
| Atomically consume a transaction and store an `AuthorizationCode` | `SessionRepository::approve_auth_transaction` |
| Atomically consume a transaction on denial | `SessionRepository::deny_auth_transaction` |
| Remove an aborted `Exchanging` transaction | `SessionRepository::delete_auth_transaction` |
| Atomically consume or detect replay of an `AuthorizationCode` | `SessionRepository::consume_authorization_code` |
| List a user's codes that may still open a session | `SessionRepository::list_authorization_codes(user_id, since)` |
| Cancel a code that has not been redeemed | `SessionRepository::cancel_authorization_code(code_hash)` |
| Narrow the scopes of a code that has not been redeemed | `SessionRepository::update_authorization_code_scopes(code_hash, expected_scopes, new_scopes)` |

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
