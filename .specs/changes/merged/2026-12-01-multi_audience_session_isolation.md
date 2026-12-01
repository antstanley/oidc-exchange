# Change: Multi-audience resource profiles and strict per-audience session isolation

**Status:** Merged · **Date:** 2026-12-01 · **Merged:** 2026-12-01 · **Owner:** Ant Stanley · **Target:** service (crates/core, crates/adapters, crates/server, crates/test-utils)

Add named OAuth 2.1 resource/audience profiles under `[oauth21.resources.<name>]` alongside the existing `[token]` first-party profile, and bind every refresh-token family to its `session_kind` (`first_party` or `oauth_client`), single `audience`, optional `client_id`, optional `client_name`, and granted `scopes`. Every issued access JWT carries exactly one `aud` string; `oauth_client` access JWTs additionally carry the opaque `ses_` session identifier as `sid`, `client_id`, and space-delimited `scope` when non-empty. Refreshing a session enforces strict audience, client, and scope-subset isolation before rotating, existing first-party exchange paths can never target an `[oauth21.resources.*]` URI, `GET /internal/users/{id}/sessions` surfaces the new family metadata, `DELETE /internal/users/{id}/sessions?session_kind=<kind>` adds optional kind-filtered bulk revocation alongside unfiltered bulk revocation, and `PATCH /internal/users/{id}/sessions/{sessionId}/scopes` lets an operator permanently narrow an `oauth_client` session's granted scopes with mandatory operator-attributed auditing. Pre-existing session rows remain backward compatible across all five storage adapters (SQLite, PostgreSQL, DynamoDB, LMDB, and Valkey). Resolves GitHub issue #81 and establishes the multi-audience session foundation consumed by sibling change specs `2026-12-01-oauth21_authorization_server.md` (#82) and `2026-12-01-oauth21_cimd_resolver.md` (#83).

---

## Motivation

Today `oidc-exchange` configures a single static `[token].audience` and mints every access token for that audience. Supporting downstream OAuth 2.1 resource servers — specifically a remote MCP (`2026-07-28`) endpoint alongside an existing first-party web API — requires distinct audience profiles with independent token lifetimes and allowed scope sets. Without strict per-audience session binding, a refresh token minted for a third-party MCP client could be refreshed for a first-party admin API audience, or an operator could not inspect, narrow the scopes of, or bulk-revoke a user's OAuth client sessions independently of the user's first-party sessions.

This change introduces the resource-profile configuration, session-family isolation invariants, JWT claim layout, storage migrations across all five session adapters, and operator session-management controls (listing, filtered bulk revocation by `session_kind`, and permanent scope narrowing). Downstream OAuth 2.1 authorization endpoints (`/authorize`, `/callback`, PKCE, consent transactions) and Client ID Metadata Document resolution are specified separately in #82 and #83 and build directly on the `oauth_client` session model and `[oauth21.resources.*]` profiles defined here.

---

## Affected spec pages

| Canonical page | Nature of change |
|---|---|
| [`.specs/service/specs/00-overview.md`](../../service/specs/00-overview.md) | Update the single-`aud` decision to note named per-resource profiles alongside `[token].audience` |
| [`.specs/service/specs/01-domain-model.md`](../../service/specs/01-domain-model.md) | Add `SessionKind`, `NarrowSessionScopesRequest`, and `ResourceProfileConfig`; extend `Session`, `SessionSummary`, `RetiredRefreshToken`, `AccessTokenClaims`, `TokenResponse`, `AuditEventType`, `AdminMutationKind`, session lifecycle, and required query patterns |
| [`.specs/service/specs/02-ports-and-adapters.md`](../../service/specs/02-ports-and-adapters.md) | Add `SessionRepository::revoke_user_sessions_by_kind` and `SessionRepository::update_session_scopes`; extend SR2 compare-and-swap condition and SR5 filtered bulk-revocation guarantee; extend the session-store conformance suite |
| [`.specs/service/specs/03-service-flows.md`](../../service/specs/03-service-flows.md) | Pin first-party exchange to `first_party` and `[token].audience`; enforce audience, `client_id`, resource-existence, and scope-subset binding on refresh; support `oauth_client` JWT building, validation, and `/revoke`; extend `admin_revoke_user_sessions` with optional `session_kind` filtering; add `admin_narrow_user_session_scopes`; update the `sid` decision |
| [`.specs/service/specs/04-http-api.md`](../../service/specs/04-http-api.md) | Extend `GET /internal/users/{id}/sessions` response; extend `DELETE /internal/users/{id}/sessions` with optional `session_kind` query filter (`400 invalid_request` on invalid values); add `PATCH /internal/users/{id}/sessions/{sessionId}/scopes`; extend `POST /token` parameter table and error mapping with `invalid_target` and `invalid_scope` |
| [`.specs/service/specs/06-configuration.md`](../../service/specs/06-configuration.md) | Clarify `[token].audience` as the first-party profile; add `[oauth21]` and `[oauth21.resources.<name>]` section, validation rules, audience-collision checks, and defaults summary row |
| [`.specs/service/specs/07-telemetry-and-audit.md`](../../service/specs/07-telemetry-and-audit.md) | Record optional `detail.session_kind` on `DELETE /internal/users/{id}/sessions` (`AllSessionsRevoked`) and mandatory operator-attributed `SessionScopesNarrowed` audit emission and `detail` keys |
| [`.specs/service/specs/08-persistence.md`](../../service/specs/08-persistence.md) | Document the five new session fields, `RetiredRefreshToken.session_kind`, DynamoDB `FamilyRoster.session_kind`, backward-compatible defaults, scope-conditioned rotation CAS, `revoke_user_sessions_by_kind`, and `update_session_scopes` across DynamoDB, PostgreSQL, SQLite, LMDB, and Valkey |
| [`.specs/service/specs/canonical-types.schema.json`](../../service/specs/canonical-types.schema.json) | Covered in `Type changes`: add `SessionKind`, `NarrowSessionScopesRequest`, `ResourceProfileConfig`; extend `Session`, `SessionSummary`, `RetiredRefreshToken`, `TokenResponse`, `AccessTokenClaims`, and `AuditEventType` |
| [`.specs/canonical-types.schema.json`](../../canonical-types.schema.json) | Covered in `Type changes`: add `invalid_target` and `invalid_scope` to `OAuthErrorEnvelope` |

---

## Proposed changes

### `.specs/service/specs/00-overview.md` → Assumptions and open questions (Modify)

Replace the `*Single \`aud\` string.*` decision under `### Decisions` with:

> - *Single `aud` string per token, multi-audience by profile.* **Every issued access JWT carries exactly one `aud` string, never an array.** First-party sessions bind to `[token].audience`; OAuth 2.1 client sessions bind to one named `[oauth21.resources.<name>].uri` profile. Each session family is isolated to its bound audience for its entire lifetime.

### `.specs/service/specs/01-domain-model.md` → Entities → Session (`domain/session.rs`) (Modify)

Replace the `struct Session` code block and update the `sid` clause in the first paragraph (keeping the `refresh_token_hash`, request-context, and `location` prose intact), then append the multi-audience binding and pre-allocation paragraphs:

> ```rust
> #[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
> #[serde(rename_all = "snake_case")]
> enum SessionKind {
>     #[default]
>     FirstParty,
>     OauthClient,
> }
>
> struct Session {
>     user_id: String,
>     refresh_token_hash: Secret<String>,   // SHA-256 hex; never the raw token
>     family_id: String,                    // "fam_…"; stable across every rotation
>     generation: u32,                      // 0 at exchange, +1 per rotation
>     provider: String,
>     expires_at: DateTime<Utc>,            // absolute; set at exchange, never moved
>     rotated_at: Option<DateTime<Utc>>,    // when this generation was issued; None at generation 0
>     device_id: Option<String>,
>     user_agent: Option<String>,
>     ip_address: Option<String>,
>     location: Option<SessionLocation>,    // #[serde(default)]; None for older rows or when none supplied
>     session_kind: SessionKind,            // #[serde(default)]; FirstParty for older rows
>     audience: String,                     // #[serde(default)]; "" on older rows; see effective_audience
>     client_id: Option<String>,            // #[serde(default)]; None for first_party and older rows
>     client_name: Option<String>,          // #[serde(default)]; optional display name for oauth_client
>     scopes: Vec<String>,                  // #[serde(default)]; deduplicated sorted RFC 6749 §3.3 tokens
>     created_at: DateTime<Utc>,            // when the family was created
> }
> ```
>
> A `Session` is one **generation** of a token family. The raw refresh token exists only in memory during issuance and in the response to the client; only the hash is stored. `family_id` and `created_at` identify the sign-in and survive rotation; `expires_at` is the family's absolute deadline and is copied unchanged into every replacement. `device_id`, `user_agent`, and `ip_address` are populated from the request context: the audit-context middleware captures them at the HTTP edge and the exchange flow threads them into the stored session. `refresh_token_hash` is the *generation's* lookup key — every `SessionRepository` lookup takes it — while `family_id` is the *stable* internal family identity: `first_party` access tokens carry `family_id` (`fam_…`) as their `sid` claim, and `oauth_client` access tokens carry `session_id_for_family(&family_id)` (`ses_…`) as their `sid` claim, so every presented access token names the one token family it belongs to across every rotation.
>
> `location` is `Option<SessionLocation>` (`#[serde(default)]`; `None` for rows written before this field existed and whenever the caller supplied none). It is set at exchange from `ExchangeRequest.location` and copied unchanged into every replacement generation at rotation, exactly as `device_id`, `user_agent`, and `ip_address` are.
>
> Every session family is bound at creation to a `session_kind` (`first_party` or `oauth_client`), a single `audience`, optional `client_id` and `client_name`, and a granted `scopes` list. Rows persisted before these fields existed read as `session_kind = FirstParty`, `audience = ""`, `client_id = None`, `client_name = None`, and `scopes = []`. `Session::effective_audience(&self, default_audience: &str) -> &str` is the only way core reads the binding: for `SessionKind::FirstParty` it returns `default_audience` (the current `[token].audience`) whatever is stored, so a first-party family is bound to the first-party *profile* and follows an operator's change of `[token].audience` exactly as it does today (and a legacy `""` row needs no special case); for `SessionKind::OauthClient` it returns the stored `audience`, which is the resource URI fixed at creation and never re-resolved. An `oauth_client` row whose stored `audience` is empty is malformed and fails closed wherever it is refreshed, minted for, or revoked by access token (no configured profile can match `""`). Every newly created or rotated generation writes the concrete non-empty effective audience. `session_kind`, `client_id`, and `client_name` are immutable for the life of the family and copied unchanged into every replacement generation, as is an `oauth_client` family's `audience`; a `first_party` generation's stored `audience` is the `[token].audience` in force when that generation was written. `client_id` and `client_name` are stored as supplied by the flow that creates the session (#82), which owns their validation and length bounds; this change adds no flow that creates an `oauth_client` session. `scopes` is stored in deduplicated lexicographical order (each entry a valid RFC 6749 §3.3 `scope-token`, 1–128 ASCII characters, at most 64 entries) and is copied into every replacement generation; only `PATCH /internal/users/{id}/sessions/{sessionId}/scopes` narrows the family's stored `scopes`.
>
> Every session family — both `first_party` and `oauth_client` — uses a `fam_` + lowercase ULID `family_id` as its internal key in storage. External surfaces derive its opaque `ses_` identifier deterministically through `session_id_for_family(&family_id)`. Callers that pre-allocate a session identity before persisting generation 0 mint `family_id = new_family_id()`, derive the opaque `ses_` identifier through `session_id_for_family(&family_id)`, and pass that `family_id` when constructing the generation-0 `Session`.

### `.specs/service/specs/01-domain-model.md` → Entities → SessionLocation and SessionSummary (`domain/session.rs`) (Modify)

Replace `struct SessionSummary` (keeping `SessionLocation`, its `SessionLocation::new` paragraph, and the existing `SessionSummary` opaque-id derivation paragraph unchanged), add `NarrowSessionScopesRequest`, and append the constructor/request paragraph:

> ```rust
> struct SessionSummary {
>     id: String,                         // "ses_…", opaque and stable per family
>     provider: String,
>     session_kind: SessionKind,          // "first_party" | "oauth_client"
>     audience: String,                   // Session::effective_audience; never empty
>     client_id: Option<String>,          // OAuth client identifier; null for first_party
>     client_name: Option<String>,        // optional OAuth client display name; null for first_party
>     scopes: Vec<String>,                // granted scopes; [] for first_party
>     user_agent: Option<String>,
>     ip_address: Option<String>,
>     location: Option<SessionLocation>,
>     created_at: DateTime<Utc>,
>     expires_at: DateTime<Utc>,
> }
>
> struct NarrowSessionScopesRequest {
>     scopes: Vec<String>,
> }
> ```
>
> `SessionSummary::from_session(session, default_audience)` builds the read model from a live `Session`, setting `audience = session.effective_audience(default_audience)` (`[token].audience` for every `first_party` family, the stored resource URI for an `oauth_client` family) so `SessionSummary.audience` is always non-empty for a well-formed row. `NarrowSessionScopesRequest` is the JSON body accepted by `PATCH /internal/users/{id}/sessions/{sessionId}/scopes`; `scopes` must be a list of valid RFC 6749 §3.3 `scope-token` strings that is a subset of the session family's currently granted `scopes` (the empty list is valid and removes all scopes).

### `.specs/service/specs/01-domain-model.md` → Entities → RetiredRefreshToken (`domain/session.rs`) (Modify)

Replace the `struct RetiredRefreshToken` code block and append one sentence to its paragraph:

> ```rust
> struct RetiredRefreshToken {
>     refresh_token_hash: String,       // SHA-256 hex of the retired generation
>     family_id: String,
>     user_id: String,
>     successor_hash: String,           // the generation that replaced it
>     session_kind: SessionKind,        // #[serde(default)]; copied from retired live generation
>     retired_at: DateTime<Utc>,
>     expires_at: DateTime<Utc>,        // min(retired_at + reuse retention, family expires_at)
> }
> ```
>
> `session_kind` is copied from the retired live generation during `rotate_refresh_token` (`#[serde(default)]`; pre-migration records without this field read as `SessionKind::FirstParty`) so kind-filtered bulk revocation removes matching retirement records even for families whose live generation was already revoked via `revoke_session`, while leaving retirement records of the other kind intact.

### `.specs/service/specs/01-domain-model.md` → Entities → Token types (`domain/token.rs`) (Modify)

Replace the `TokenResponse` and `AccessTokenClaims` bullets (keeping `ProviderTokens` and `IdentityClaims` unchanged):

> - **`TokenResponse`** — the `/token` body: `access_token`, optional `refresh_token` (present on exchange and on refresh; absent on refresh only when `token.refresh_rotation = false`), `token_type` (always `"Bearer"`), `expires_in` seconds, and optional `scope` (space-delimited granted scopes; omitted on `first_party` responses and whenever an `oauth_client` token carries no scopes).
> - **`AccessTokenClaims`** — JWT payload: `sub` (internal user id), `iss`, `aud` (always a single string, never an array: `[token].audience` for `first_party` sessions or `[oauth21.resources.<name>].uri` for `oauth_client` sessions), `sid` (`family_id` `fam_…` for `first_party` sessions; opaque `ses_…` from `session_id_for_family` for `oauth_client` sessions), `iat`, `exp`, optional `client_id` (present on `oauth_client` tokens, omitted on `first_party` tokens), optional `scope` (space-delimited granted scopes on `oauth_client` tokens when non-empty; omitted on `first_party` tokens and when an `oauth_client` session has no granted scopes), plus a flattened `custom: HashMap<String, Value>` of resolved claims. All six core registered fields (`sub`, `iss`, `aud`, `sid`, `iat`, `exp`) remain required on serialization and deserialization.

### `.specs/service/specs/01-domain-model.md` → Entities → Exchange request types (`service/exchange.rs`) (Modify)

Append after the existing paragraph:

> `RefreshRequest` carries `refresh_token`, optional `resource: Option<String>` (RFC 8707 resource indicator), optional `client_id: Option<String>`, optional `scope: Option<String>` (space-delimited requested scopes), and the client context fields (`client_addr`, `user_agent`, `device_id`). `ExchangeRequest` carries no `resource`, `client_id`, or `scope`: first-party exchange always creates a `first_party` session bound to `[token].audience`.

### `.specs/service/specs/01-domain-model.md` → Entities → AuditEvent (`domain/audit.rs`) (Modify)

Replace the `AuditEventType` variant sentence (adding `SessionScopesNarrowed` directly after `AllSessionsRevoked`):

> `AuditEventType` variants: `TokenExchange`, `TokenRefresh`, `TokenRevocation`, `SessionRevoked`, `AllSessionsRevoked`, `SessionScopesNarrowed`, `UserCreated`, `UserUpdated`, `UserSuspended`, `UserDeleted`, `ValidationFailed`, `RegistrationDenied`, `ProviderError`, `Unauthorized`, `ThrottleExceeded`, `RefreshTokenReuse`, `MissingCredential`, `InvalidCredential`, `NotConfigured`, `StoreError`.

### `.specs/service/specs/01-domain-model.md` → Entities → SecurityEvent and ClientAddr (`domain/audit.rs`) (Modify)

Append to the `AdminMutationKind` paragraph:

> `AdminMutationKind` also includes `SessionScopesNarrowed`, which renders as `AuditEventType::SessionScopesNarrowed` at `Notice` severity on the mandatory operator-attributed channel.

### `.specs/service/specs/01-domain-model.md` → Entities (Add)

> ### ResourceProfileConfig (`config.rs`)
>
> ```rust
> struct ResourceProfileConfig {
>     uri: CanonicalResourceUri,            // canonical RFC 8707 https URI; becomes JWT aud
>     access_token_ttl: Option<Duration>,   // falls back to token.access_token_ttl
>     refresh_token_ttl: Option<Duration>,  // falls back to token.refresh_token_ttl
>     scopes: Vec<String>,                  // allowed RFC 6749 §3.3 scope tokens, unique
> }
> ```
>
> A named OAuth 2.1 resource/audience profile declared under `[oauth21.resources.<name>]`. `effective_access_token_ttl(&token_config)` and `effective_refresh_token_ttl(&token_config)` resolve optional overrides against `[token]`. `refresh_token_ttl` sets the absolute family expiry of an `oauth_client` session at creation, which is #82's code-exchange flow; nothing in this change reads it, and changing it never moves the `expires_at` of an existing family. `scopes` is the ceiling on what any family bound to this resource may be granted or minted: a scope removed from the profile stops appearing in access tokens at the next refresh (see *Token refresh*, step 5). Every configured resource `uri` is unique across `[oauth21.resources.*]`, distinct from `[token].audience`, and — when `operator_token` internal auth is enabled — distinct from `[internal_api].token_audience`.

### `.specs/service/specs/01-domain-model.md` → Lifecycles → Session (Modify)

Append to the rotation paragraph:

> A rotated generation also inherits the family's `session_kind`, `audience`, `client_id`, `client_name`, and stored `scopes` unchanged, and its `audience` is written as `Session::effective_audience` (the stored resource URI for `oauth_client`; the current `[token].audience` for `first_party`, which also materializes a legacy empty value). Down-scoping a `refresh_token` request narrows only the minted access token; narrowing the family's stored `scopes` happens solely through `PATCH /internal/users/{id}/sessions/{sessionId}/scopes` and takes effect on the next refresh immediately.

### `.specs/service/specs/01-domain-model.md` → Required query patterns (Modify)

Add rows to the query-patterns table:

> | Revoke all sessions of one kind for a user | `SessionRepository::revoke_user_sessions_by_kind(user_id, session_kind)` |
> | Narrow a live session family's scopes | `SessionRepository::update_session_scopes(token_hash, family_id, expected_scopes, new_scopes)` |

### `.specs/service/specs/02-ports-and-adapters.md` → Port traits → SessionRepository (`ports/repository.rs`) (Modify)

Add methods to the `SessionRepository` trait signature block:

> ```rust
> async fn revoke_user_sessions_by_kind(
>     &self,
>     user_id: &str,
>     session_kind: SessionKind,
> ) -> Result<u64>;
> async fn update_session_scopes(
>     &self,
>     token_hash: &Secret<String>,
>     family_id: &str,
>     expected_scopes: &[String],
>     new_scopes: &[String],
> ) -> Result<bool>;
> ```

Update **SR2** and **SR5** in the five-obligations table:

> | **SR2** | **Atomicity.** `rotate_refresh_token` applies its three effects — delete the live session, write the retirement record, install the replacement — as one atomic unit conditioned on `live_hash` still being live **and** its stored `scopes` still matching `replacement.scopes`, or applies none of them. A partial application either strands the old generation as still-valid or locks the holder out of a session they legitimately hold; conditioning on `scopes` prevents a concurrent refresh from overwriting a scope narrowing applied by `update_session_scopes`. |
> | **SR5** | **Revocation completeness.** `revoke_family` removes the family's live generation and every retained retirement record, and returns the count removed, or it errors. `revoke_all_user_sessions` gives the same removal guarantee across all of a user's families and returns the number of live sessions (families with a live generation) removed. `revoke_user_sessions_by_kind` gives the same removal guarantee across every family of a user matching the given `SessionKind`, leaves families of the other kind and their retirement records untouched, and returns the number of matching live sessions removed. None reports success for work it did not do. |

Append method descriptions after `revoke_all_user_sessions`:

> `revoke_user_sessions_by_kind` removes every live generation and retained retirement record across every family of `user_id` whose `session_kind` equals `session_kind` (the SR5 guarantee, scoped to that kind), while leaving families of the other `SessionKind` and their retained retirement records untouched. It returns the number of matching **sessions** removed — families of that kind that had a live generation (including one whose `expires_at` has passed but that the reaper has not yet swept, and a pre-rotation row with no `family_id` when `session_kind == SessionKind::FirstParty`). Retirement records and live-less families of the matching kind are removed but never counted. Pre-migration rows without `session_kind` and pre-rotation rows with an empty `family_id` match `SessionKind::FirstParty` and are never touched by `SessionKind::OauthClient`. Idempotent: a user with no matching live sessions returns `Ok(0)`.
>
> `update_session_scopes` is a compare-and-swap: it atomically replaces `scopes` with `new_scopes` on the live session identified by `(token_hash, family_id)` **only if its stored `scopes` still equal `expected_scopes`**, and returns `Ok(true)`. Callers supply both slices as validated, deduplicated, lexicographically sorted RFC 6749 §3.3 scope tokens, so equality is element-wise. When no live generation matches — because a concurrent rotation advanced the live hash or the family was revoked — or the stored `scopes` differ from `expected_scopes` because a concurrent narrowing already landed, it modifies nothing and returns `Ok(false)`. The port does not check that `new_scopes ⊆ expected_scopes`; that policy lives in core, and conditioning the write on the exact set core validated against is what keeps two concurrent narrowings from re-adding a scope the other removed. The `token_hash` parameter is `&Secret<String>` so adapter instrumentation cannot log it.

### `.specs/service/specs/02-ports-and-adapters.md` → Session-store conformance suite (Modify)

Append to the conformance-suite bullet list:

> - `session_kind`, `audience`, `client_id`, `client_name`, and `scopes` round-trip on `store_refresh_token`, `resolve_refresh_token`, and `list_live_sessions`, and survive `rotate_refresh_token`;
> - a row persisted without the multi-audience fields reads back with `session_kind = FirstParty`, `audience = ""`, `client_id = None`, `client_name = None`, and `scopes = []`;
> - `revoke_user_sessions_by_kind` removes only the named user's live generations and retained retirement records matching `session_kind` (counting rotated matching families once, counting live-less matching families as `0`, returning `0` on a repeated call, leaving families and retirement records of the other `SessionKind` and of other users intact, and matching legacy pre-migration default-`FirstParty` rows only under `FirstParty`); pre-rotation rows with no `family_id` matching `FirstParty` and surviving `OauthClient` are covered by adapter-local tests, since DynamoDB refuses to store a row without a family id via `store_refresh_token`;
> - `update_session_scopes` updates a live generation's scopes and returns `true`, returns `false` when the hash or `family_id` does not match a live generation or when the stored `scopes` differ from `expected_scopes`, and leaves the store unchanged on `false`; of two concurrent calls made with the same `expected_scopes` and different `new_scopes`, exactly one returns `true`;
> - `rotate_refresh_token` returns `false` and leaves the store byte-identical when `update_session_scopes` narrowed the live generation's scopes after the caller read it (SR2 scope-preservation race).

### `.specs/service/specs/03-service-flows.md` → Token exchange (`exchange.rs`) (Modify)

Replace steps 6–8 with:

> 6. **Store session** — mint the family id (`fam_` + lowercase ULID), set `generation = 0`, `rotated_at = None`, `expires_at = now + refresh_token_ttl`, `session_kind = SessionKind::FirstParty`, `audience = config.token.audience`, `client_id = None`, `client_name = None`, `scopes = []`; `store_refresh_token`. First-party exchange never accepts a resource indicator and can never target an `[oauth21.resources.*]` URI.
> 7. **Sign access token** — `build_access_token(&user, &session, &[])` (below): the token is minted for `[token].audience` with `sid = session.family_id`.
> 8. **Respond** — `TokenResponse { access_token, refresh_token: Some(opaque), token_type: "Bearer", expires_in, scope: None }` (`scope` omitted on serialization).

### `.specs/service/specs/03-service-flows.md` → Token refresh (`refresh.rs`) (Modify)

Replace steps 4–10 and update the **Rotation disabled** paragraph:

> 4. `session.expires_at < now` → `InvalidToken`. The family's absolute expiry is fixed at exchange; rotation never moves it.
> 5. **Audience, client, resource, and scope binding** (evaluated before any user lookup or store write; failure never rotates the family and emits mandatory `SecurityEvent::AuthenticationFailed` — rendered as `ValidationFailed` at `Warning` with `AuditOutcome::Failure(AuditFailure::AuthenticationFailed)`):
>    - Resolve `family_audience = session.effective_audience(config.token.audience.as_str())`.
>    - If `request.resource` is present and differs from `family_audience` → emit `ValidationFailed` (`Warning`) and return `Error::InvalidTarget` (`400 invalid_target`).
>    - For `SessionKind::FirstParty`: if `request.client_id` is present → emit `ValidationFailed` (`Warning`) and return `Error::InvalidGrant` (`400 invalid_grant`).
>    - For `SessionKind::OauthClient`:
>      - `request.client_id` must be present and equal to `session.client_id`; absence or mismatch → emit `ValidationFailed` (`Warning`) and return `Error::InvalidGrant` (`400 invalid_grant`).
>      - Look up the configured `[oauth21.resources.<name>]` profile whose `uri == family_audience`. If the profile was removed from configuration, fail closed: emit `ValidationFailed` (`Warning`) and return `Error::InvalidTarget` (`400 invalid_target`).
>    - Scope check. Let `grantable_scopes` be `session.scopes` for a `first_party` family (always `[]`) and `session.scopes ∩ resource.scopes` for an `oauth_client` family, so a scope the operator has since removed from the resource profile is no longer mintable even though the family still stores it. If `request.scope` is present, parse it with `parse_scope_list` under the strict RFC 6749 §3.3 grammar `scope-token *( SP scope-token )`: an empty value, a leading, trailing, or doubled space, a token outside `%x21 / %x23-5B / %x5D-7E`, a token longer than 128 characters, or more than 64 tokens is malformed → emit `ValidationFailed` (`Warning`) and return `Error::InvalidScope`; duplicate tokens are accepted and deduplicated. Then verify `requested_scopes ⊆ grantable_scopes` (any other scope, including any scope requested on a `first_party` session → emit `ValidationFailed` (`Warning`) and return `Error::InvalidScope`). Set `effective_scopes` to the deduplicated sorted requested scopes, or to `grantable_scopes` when `request.scope` is absent. `effective_scopes` shapes only the access token and `TokenResponse.scope`; the family's stored `scopes` are never rewritten by a refresh.
> 6. `get_user_by_id(session.user_id)`; missing → `InvalidToken`; suspended → `UserSuspended`. Both are decided before anything is written.
> 7. Mint the replacement — 32 random bytes, base64url-no-pad for the opaque token, SHA-256 hex of the bytes for the new hash. The replacement `Session` inherits `family_id`, `user_id`, `provider`, `created_at`, `expires_at`, `location`, device fields, `session_kind`, `audience` (written as `family_audience`), `client_id`, `client_name`, and `scopes` (`live.scopes` unchanged) from the live generation, and sets `generation = live.generation + 1` and `rotated_at = now`.
> 8. `rotate_refresh_token(live_hash, replacement)` — one atomic compare-and-swap conditioned on `live_hash` still being the family's live generation and its stored `scopes` still equalling `replacement.scopes`. It deletes the live session, writes a `RetiredRefreshToken` for `live_hash` naming the replacement as its successor, and installs the replacement, or it writes nothing. A `false` return means a concurrent redemption or scope narrowing won the race; the caller returns `InvalidToken` without revoking the family (on a concurrent redemption, the loser's retry lands on the grace path; on a concurrent scope narrowing, the retry reads the narrowed scopes).
> 9. `build_access_token(&user, &replacement, &effective_scopes)` — signs the access token with the family's bound audience, TTL, `sid`, optional `client_id`, and optional `scope` (see *Build access token*).
> 10. Audit `TokenRefresh` at `Info` with `detail { family_id, generation, grace, session_kind, audience }` (where `audience` is the resolved non-empty `family_audience`, plus `client_id` when present). No token hash appears in an audit event.
> 11. Respond `TokenResponse { access_token, refresh_token: Some(replacement), token_type: "Bearer", expires_in, scope }` (`scope` is `effective_scopes.join(" ")` for `oauth_client` responses with non-empty `effective_scopes`, and `None` otherwise).
>
> **Rotation disabled.** With `token.refresh_rotation = false` the flow runs steps 1–2, 4, 5, 6, 9 (passing `&session` instead of `&replacement`), and 10 and responds with `refresh_token: None` (and optional `scope` for `oauth_client`). Audience, `client_id`, resource-profile existence, and scope-subset checks remain enforced identically. Nothing is minted and nothing is retired. Retirement records left over from a rotation-enabled period still resolve until they expire; while rotation is off, `Superseded` and `Retired` are treated as `Unknown` — refused as `InvalidToken`, no alarm, no family revocation — because the switch disables the response along with the rotation.

### `.specs/service/specs/03-service-flows.md` → Revocation (`revoke.rs`) (Modify)

Replace the `hint access_token` bullet with:

> - hint `access_token` → `validate_access_token(token)` (below).
>   - When `claims.aud == config.token.audience` (a `first_party` token), `claims.sid` must be a well-formed family identifier (`fam_` + lowercase ULID) — a validated token whose `sid` is not (including one minted before rotation shipped, carrying a 64-hex refresh-token hash) fails closed with the same fixed-reason rejection and revokes nothing. `revoke_family(claims.sid)` removes the live generation and every retained retirement record of that family and audits `TokenRevocation` with `family_id` and `sessions_revoked` in `detail`.
>   - When `claims.aud` matches a configured `[oauth21.resources.<name>].uri` (an `oauth_client` token), `claims.sid` must be a well-formed opaque session identifier (`ses_` + 22 base64url characters). The flow resolves `claims.sid` against `list_live_sessions(&claims.sub, now, 50)` requiring `!s.family_id.is_empty()`, `s.session_kind == SessionKind::OauthClient`, `session_id_for_family(&s.family_id) == claims.sid`, and `s.audience == claims.aud`, then calls `revoke_family(&family_id)` and audits `TokenRevocation` with `family_id` and `sessions_revoked` in `detail`. If no matching live family exists, it emits the same `ValidationFailed` rejection and returns 200.
>   - The `ses_…` lookup shares the 50-entry `list_live_sessions` window with `admin_revoke_user_session`: an `oauth_client` family older than the subject's 50 newest live families is not found, so the call revokes nothing, emits the `ValidationFailed` rejection, and returns 200. The refresh-token arm has no such bound and is the arm an OAuth client holding a refresh token should use.
>   - In both arms, the subject's other families — across all audiences — are untouched, and `revoke_all_user_sessions` is not reachable from `/revoke`.
>
> The refresh-token arm (hint `refresh_token`, absent, or unknown) is unchanged and independent of `session_kind`: possession of the live refresh token is the authority, for `first_party` and `oauth_client` families alike, and no `client_id` is read from a `/revoke` request.

### `.specs/service/specs/03-service-flows.md` → Build access token (`service/mod.rs::build_access_token`) (Modify)

Replace steps 1–2 with:

> 1. Select the TTL, audience, and OAuth claims from the session:
>    - `SessionKind::FirstParty` → `aud = config.token.audience`, `ttl = config.token.access_token_ttl`, `sid = session.family_id`, `client_id = None`, `scope = None` (`effective_scopes` must be empty; a non-empty slice fails closed with `Error::InvalidGrant` before anything is signed).
>    - `SessionKind::OauthClient` → require a well-formed `session.family_id` (`fam_` + lowercase ULID), a present non-empty `session.client_id`, and a configured `[oauth21.resources.<name>]` profile matching `session.audience` and `effective_scopes ⊆ session.scopes ∩ resource.scopes` (any violation fails closed with `Error::InvalidGrant` before anything is signed); `aud = resource.uri`, `ttl = resource.effective_access_token_ttl(&config.token)`, `sid = session_id_for_family(&session.family_id)`, `client_id = session.client_id`, `scope = (!effective_scopes.is_empty()).then(|| effective_scopes.join(" "))`.
> 2. Assemble `AccessTokenClaims { sub: user.id, iss: server.issuer, aud, sid, iat, exp, client_id, scope, custom }`, where `custom` comes from `resolve_custom_claims(&config.token.custom_claims, user)`. Every issued access JWT carries exactly one `aud` string — never an array.

### `.specs/service/specs/03-service-flows.md` → Validate access token (`service/mod.rs::validate_access_token`) (Modify)

Replace step 5 with:

> 5. `iss == server.issuer`; `aud` equals `token.audience` or a configured `[oauth21.resources.<name>].uri`.

### `.specs/service/specs/03-service-flows.md` → Custom claims (`claims.rs`) (Modify)

Replace the reserved-names paragraph with:

> The closed 24-name `RESERVED_CLAIMS` set — covering the RFC 7519 §4.1 registered claims (`iss`, `sub`, `aud`, `exp`, `nbf`, `iat`, `jti`), OpenID Connect / RFC 9068 / RFC 7800 claims (`acr`, `amr`, `at_hash`, `auth_time`, `azp`, `c_hash`, `cnf`, `nonce`, `sid`, `typ`, `client_id`), and de-facto authorization claims (`scope`, `scp`, `roles`, `groups`, `entitlements`, `permissions`) — is rejected at config validation and admin claim-write boundaries and defensively dropped from both sources at token build. `[token.custom_claims]` and `user.claims` render for both `first_party` and `oauth_client` access tokens; because `client_id`, `scope`, `sid`, and `aud` are in `RESERVED_CLAIMS`, neither config templates nor per-user claims can shadow or forge OAuth 2.1 access-token claims.

### `.specs/service/specs/03-service-flows.md` → Admin operations (`user_admin.rs`) (Modify)

Replace the `admin_list_user_sessions` and `admin_revoke_user_sessions` rows, insert `admin_narrow_user_session_scopes`, and append the `session_kind`-independence sentence to the existing `admin_revoke_user_session` row:

> | `admin_list_user_sessions` | `get_user_by_id`; `None` when the user is absent or soft-deleted, otherwise `list_live_sessions(user_id, now, 50)` mapped via `SessionSummary::from_session(s, config.token.audience)` (one per family, newest first, including `session_kind`, `audience`, `client_id`, `client_name`, and `scopes`); a pre-rotation row with no `family_id` has no stable id and is omitted |
> | `admin_revoke_user_sessions` | Takes `(operator, user_id, session_kind: Option<SessionKind>)`. `get_user_by_id`; `NotFound` when the user is absent or soft-deleted. When `session_kind` is `None`, calls `revoke_all_user_sessions(user_id)` to revoke every live session family (and retained retirement records) of the user regardless of `session_kind`; when `Some(kind)`, calls `revoke_user_sessions_by_kind(user_id, kind)` to revoke only live session families (and retained retirement records) matching `kind`, preserving families of the other kind. Returns `n` (matching live families removed) and emits the operator-attributed `AllSessionsRevoked` event with `detail.sessions_revoked = n` (including when `n = 0`) and, when filtered, `detail.session_kind`. The user's status is unchanged. `admin_delete_user` and `admin_update_user` (on transition to `Suspended` or `Deleted`) always call `revoke_all_user_sessions` and revoke every family regardless of `session_kind`. |
> | `admin_narrow_user_session_scopes` | Takes `(operator, user_id, session_id, request: NarrowSessionScopesRequest)`. Validate every requested scope token per RFC 6749 §3.3 (malformed, longer than 128 characters, or more than 64 entries → `InvalidRequest`), deduplicate, and sort, before any store read. `load_live_user(user_id)` (`NotFound` if absent or soft-deleted). Retry up to 5 times on concurrent rotation: resolve `session_id` among `list_live_sessions(user_id, now, 50)` (skipping rows with an empty `family_id`; `NotFound` when absent, malformed, or owned by another user); require `session_kind == OauthClient` (`InvalidRequest` on `first_party`); require `new_scopes ⊆ current_scopes` (`InvalidRequest` if adding any scope not already granted); when `new_scopes == current_scopes` return the unchanged `SessionSummary` without writing or auditing (an accepted no-op, like a status patch to the current status); otherwise call `update_session_scopes(&live.refresh_token_hash, &live.family_id, &current_scopes, &new_scopes)`. On `true`, emit the operator-attributed `SessionScopesNarrowed` event with `previous_scopes = current_scopes` and return the updated `SessionSummary`; on `false` (a concurrent rotation, revocation, or narrowing won), retry from the resolve step so the subset check is re-evaluated against the scopes now stored (returning `NotFound` if the family was revoked or `Conflict` if the retry budget exhausts). The store write is not rolled back if the mandatory audit emit then fails under `audit.durability = "enforce"`: the call returns the audit error with the narrowing applied, the fail-safe direction, and a repeat of the same request is then a no-op `200`. |

Append to the existing `admin_revoke_user_session` row:

> Revokes only the named session family regardless of `session_kind`, leaving all other families of the user (across all audiences) intact.

Update the session-events portion of the audit paragraph (replacing the sentences from "`admin_revoke_user_session` → `SessionRevoked`" through "emits nothing."):

> `admin_revoke_user_session` → `SessionRevoked` with `detail.session_id`; `admin_revoke_user_sessions` → `AllSessionsRevoked` with `detail.sessions_revoked` (and `detail.session_kind` when a `session_kind` filter is supplied; omitted on unfiltered bulk revocation); `admin_narrow_user_session_scopes` → `SessionScopesNarrowed` (`Notice`) with `detail { session_id, audience, client_id?, previous_scopes, new_scopes, removed_scopes }`. All three session events are operator-attributed, mandatory-channel, and carry the user id as the subject. None of those `detail` maps ever holds a token, hash, or family id. A single revocation that finds no matching session, a rejected scope-narrowing call (`404`, `400`, `409`), and a no-op scope-narrowing call (requested scopes equal to the stored scopes) mutate nothing and emit no session audit event. Scope narrowing takes effect on the next refresh immediately and does not invalidate already-issued access JWTs before their `exp`.

### `.specs/service/specs/03-service-flows.md` → Assumptions and open questions (Modify)

Replace the ``*`sid` is the session's family identifier.*`` decision under `### Decisions` with:

> - *`sid` is a rotation-independent session-family identifier.* **`first_party` access tokens carry `family_id` (`fam_…`) as their `sid` claim and `oauth_client` access tokens carry the deterministic opaque `session_id_for_family(&family_id)` (`ses_…`), and `/revoke`'s access-token arm resolves `fam_…` directly or `ses_…` against the subject's live sessions before calling `revoke_family`.** A refresh-token hash is orphaned after one rotation, whereas a rotation-independent family identifier stays resolvable for the token's full TTL while avoiding exposure of internal `fam_` keys to third-party OAuth clients.

### `.specs/service/specs/04-http-api.md` → Routes → Internal (mounted for roles `admin` and `all` only when `internal_api.enabled = true`, behind Bearer auth) (Modify)

Replace the `DELETE /internal/users/{id}/sessions` row and add the `PATCH /internal/users/{id}/sessions/{sessionId}/scopes` row in the internal routes table:

> | DELETE | `/internal/users/{id}/sessions` | revoke live sessions of the user — all families when `session_kind` is omitted, or only families matching optional query `session_kind=first_party\|oauth_client` (preserving families of the other kind); `200 { "sessions_revoked": <n> }` (`0` when none matched); `400` (`invalid_request`) for any invalid `session_kind` value (including empty string); `404` for an unknown or soft-deleted user |
> | PATCH | `/internal/users/{id}/sessions/{sessionId}/scopes` | narrow the granted `scopes` of a live `oauth_client` session (`{ "scopes": string[] }`); `200` updated `SessionSummary`; `404` for an unknown or soft-deleted user or an id not among that user's live sessions; `400` (`invalid_request`) for a `first_party` session, malformed scope syntax, more than 64 scopes, or adding any scope not already granted; `409` (`conflict`) if concurrent rotations or narrowings exhaust the update retry budget; a body equal to the current scopes is a `200` no-op that writes and audits nothing |

Replace the two session response/error paragraphs below the internal routes table with:

> `GET /internal/users/{id}/sessions` responds `200` with `{ "sessions": [SessionSummary…] }`. Each item carries `id`, `provider`, `session_kind`, `audience`, `client_id` (`null` for `first_party`), `client_name` (`null` for `first_party`), `scopes` (`[]` for `first_party`), `user_agent`, `ip_address`, optional `location` (omitted when none was recorded), `created_at`, and `expires_at`. `PATCH /internal/users/{id}/sessions/{sessionId}/scopes` returns the same `SessionSummary` object (`200`) reflecting the narrowed `scopes`, which take effect on the next refresh immediately.
>
> `DELETE /internal/users/{id}/sessions/{sessionId}` revokes only that family (`204`; repeating after success or targeting another user's id is `404`). `DELETE /internal/users/{id}/sessions?session_kind=<kind>` validates `session_kind` (`first_party` or `oauth_client`) before user lookup, returning `400` (`invalid_request`) on any unrecognized or empty value without probing user existence; when valid, it revokes only live sessions (and retained retirement records) of that kind while preserving families of the other kind and returns `200 { "sessions_revoked": <n> }` (repeating or matching none returns `{ "sessions_revoked": 0 }`). Unfiltered `DELETE /internal/users/{id}/sessions` and `DELETE /internal/users/{id}` revoke every family of the user regardless of `session_kind`. Auth and other error behaviour are those of every internal route; the `404` body is the existing `not_found` error.

### `.specs/service/specs/04-http-api.md` → Routes → POST /token request (Modify)

Replace the form examples and per-grant parameter table with:

> ```
> # code exchange:  grant_type=authorization_code & code=… & redirect_uri=… & provider=google
> # direct token:   grant_type=id_token & id_token=… & provider=google
> #                 [& provider_access_token=…]
> # refresh:        grant_type=refresh_token & refresh_token=…
> #                 [& resource=…] [& client_id=…] [& scope=…]
> ```
>
> | `grant_type` | Required parameters | Optional parameters | Rejected if present |
> |---|---|---|---|
> | `authorization_code` | `provider`, `code`, `redirect_uri` | — | `id_token`, `refresh_token`, `provider_access_token`, `resource` (`invalid_target`), `client_id`, `scope` |
> | `id_token` | `provider`, `id_token` | `provider_access_token` | `code`, `redirect_uri`, `refresh_token`, `resource` (`invalid_target`), `client_id`, `scope` |
> | `refresh_token` | `refresh_token` | `resource`, `client_id`, `scope` | `provider`, `code`, `redirect_uri`, `id_token`, `provider_access_token` |

Append after the paragraph that follows the table ("A parameter this server knows but that belongs to another grant is **rejected**…"):

> `resource`, `client_id`, and `scope` join the set of parameters this server knows. Before this change they were outside that set and silently ignored on every grant; a first-party caller that sent any of them now gets the rejection tabulated above on the exchange grants, and on `refresh_token` gets `invalid_grant` for `client_id`, `invalid_scope` for `scope`, and `invalid_target` for a `resource` other than `[token].audience`. A caller that sends none of them sees no change.

Append rows to the token-endpoint errors table:

> | Condition | HTTP | `error` | `error_description` |
> |---|---|---|---|
> | `resource` present on an exchange grant (`authorization_code` or `id_token`) | 400 | `invalid_target` | `the requested resource target is invalid or not permitted for this grant` |
> | `resource` on `refresh_token` does not match the family's bound `audience`, or the family's resource profile was removed from config | 400 | `invalid_target` | `the requested resource target is invalid or not permitted for this grant` |
> | `client_id` on `refresh_token` is present for a `first_party` family, or absent/mismatched for an `oauth_client` family | 400 | `invalid_grant` | `the provided grant could not be validated` |
> | `scope` on `refresh_token` is malformed, or names any scope not in the family's granted `scopes` or no longer allowed by its resource profile | 400 | `invalid_scope` | `the requested scope is invalid, unknown, or exceeds the granted scopes` |

### `.specs/service/specs/04-http-api.md` → Error mapping (`error.rs`) (Modify)

Add two rows to the domain-error mapping table:

> | Domain error | HTTP | `error` |
> |---|---|---|
> | `InvalidTarget` | 400 | `invalid_target` |
> | `InvalidScope` | 400 | `invalid_scope` |

### `.specs/service/specs/06-configuration.md` → Sections → `[token]` (Modify)

Replace the `audience` parenthetical in the opening sentence with:

> `audience` (**required**, non-empty — the default first-party `aud` claim stamped on every `first_party` access token; named OAuth 2.1 resource profiles define separate audiences under `[oauth21.resources.<name>]`)

### `.specs/service/specs/06-configuration.md` → Sections (Add)

> ### `[oauth21]` and `[oauth21.resources.<name>]`
>
> Optional named resource/audience profiles for OAuth 2.1 downstream resource servers (such as a remote MCP server). `[oauth21].resources` defaults to an empty map; when empty, only the `[token]` first-party profile exists.
>
> ```toml
> [oauth21.resources.mcp]
> uri = "https://mcp.example.com"
> access_token_ttl = "15m"   # optional; falls back to [token].access_token_ttl
> refresh_token_ttl = "30d"  # optional; falls back to [token].refresh_token_ttl
> scopes = ["mcp:read", "mcp:write"]
> ```
>
> Each `[oauth21.resources.<name>]` entry defines:
>
> - `<name>` — non-empty ASCII profile identifier (`[A-Za-z0-9_-]`, at most 64 characters).
> - `uri` (**required**) — canonical RFC 8707 §2 resource URI: absolute `https` URL with a host, no userinfo, no query component (`?`), and no fragment (`#`). Because the value is compared byte-for-byte and never normalized, only one spelling of a resource is accepted at load: ASCII only, at most 2048 bytes, lowercase scheme and host (an internationalized host in its `xn--` form), no explicit default port (`:443`), and no `.` or `..` path segments; any other spelling is a `ConfigError` rather than being silently rewritten. A trailing slash is significant (`https://mcp.example.com` and `https://mcp.example.com/` are different resources), and the operator must configure the exact string the resource server expects as `aud`. It is matched verbatim against incoming `resource` parameters (no implicit trailing-slash or path normalization) and stamped verbatim as the single `aud` claim in access tokens minted for this resource.
> - `access_token_ttl` (optional duration string) — overrides `[token].access_token_ttl` for this resource when set; must be strictly positive.
> - `refresh_token_ttl` (optional duration string) — overrides `[token].refresh_token_ttl` for this resource when set; must be strictly positive.
> - `scopes` (list of strings, default `[]`, at most 64 entries) — allowed RFC 6749 §3.3 `scope-token` values (printable ASCII excluding space, `"`, and `\`, 1–128 characters each). Duplicate scope names within a single resource profile are rejected at load. The list is the ceiling on what a session bound to this resource can be granted and, on every refresh, on what it can mint: removing a scope here stops it appearing in newly issued access tokens without touching stored sessions.
>
> Audience isolation is enforced at config load: duplicate `uri` values across two `[oauth21.resources.*]` profiles, any resource `uri` equal to `[token].audience`, and (when `internal_api` serves `operator_token`) any resource `uri` equal to `[internal_api].token_audience` fail resolution with a `ConfigError`.

### `.specs/service/specs/06-configuration.md` → Validation at load (Modify)

Add rows to the closed-domains table:

> | Field | Type | Domain |
> |---|---|---|
> | `oauth21.resources.<name>` key | `ResourceName` | non-empty ASCII `[A-Za-z0-9_-]`, at most 64 characters |
> | `oauth21.resources.<name>.uri` | `CanonicalResourceUri` | required, absolute `https` URI with host, no userinfo, no query, no fragment; ASCII, at most 2048 bytes, lowercase scheme and host, no explicit `:443`, no dot segments; stored and compared verbatim |
> | `oauth21.resources.<name>.{access_token_ttl,refresh_token_ttl}` | `Option<Duration>` | strictly positive when set; inherits `[token]` value when omitted |
> | `oauth21.resources.<name>.scopes[]` | `String` | RFC 6749 §3.3 `scope-token` (1–128 chars), unique per resource, at most 64 entries |

Update `"Three cross-field checks run in the same pass:"` to `"Four cross-field checks run in the same pass:"` and append a fourth bullet:

> Four cross-field checks run in the same pass:
>
> - **Resource audience uniqueness.** Every `[oauth21.resources.<name>].uri` must be distinct from every other resource's `uri`, distinct from `token.audience`, and — whenever `internal_api` serves `operator_token` — distinct from `internal_api.token_audience`.

### `.specs/service/specs/06-configuration.md` → Defaults summary (Modify)

Add row to the defaults table:

> | `oauth21.resources` | `{}` (empty; per-resource TTLs inherit `token.access_token_ttl` / `token.refresh_token_ttl`) |

### `.specs/service/specs/07-telemetry-and-audit.md` → Audit (Modify)

Replace the final three sentences of the first paragraph (covering the internal session routes) with:

> The internal session-management routes emit on the mandatory channel with the operator principal stamped. `DELETE /internal/users/{id}/sessions/{sessionId}` emits `SessionRevoked` for the subject user id with `detail.session_id`; `DELETE /internal/users/{id}/sessions` emits `AllSessionsRevoked` with `detail.sessions_revoked` (and `detail.session_kind` when filtered by the optional `session_kind` query parameter); `PATCH /internal/users/{id}/sessions/{sessionId}/scopes` emits `SessionScopesNarrowed` (`Notice`) for the subject user id with `detail.session_id`, `detail.audience`, optional `detail.client_id`, `detail.previous_scopes`, `detail.new_scopes`, and `detail.removed_scopes`. None of those `detail` maps ever holds a token, hash, or family id.

### `.specs/service/specs/08-persistence.md` → DynamoDB (`adapters/dynamo`) (Modify)

Update the `rotate_refresh_token` and `revoke_family` / `revoke_all_user_sessions` rows and add `update_session_scopes` in the `Access patterns` table:

> | Operation | DynamoDB call |
> |---|---|
> | `rotate_refresh_token` | one `TransactWriteItems`: conditioned delete of the live session (`attribute_exists(pk)` and `scopes` matching `replacement.scopes`), put of the retirement item, conditioned put of the replacement, and roster update |
> | `revoke_family` / `revoke_all_user_sessions` / `revoke_user_sessions_by_kind` | strongly consistent `GetItem` of the user item's roster, `BatchWrite` deletes (unprocessed items retried), confirming `GetItem`, and roster `UpdateItem` (for `revoke_user_sessions_by_kind`, removing only matching families and their live hashes) |
> | `update_session_scopes` | one `UpdateItem` on `SESSION#<hash>` / `SESSION` setting `scopes`, conditioned on `attribute_exists(pk) AND family_id = :family_id AND scopes = :expected` |

Append to the session-attributes paragraph:

> Session items also carry `session_kind` (`S`: `"first_party"` or `"oauth_client"`), `audience` (`S`), optional `client_id` (`S`), optional `client_name` (`S`), and `scopes` (`L` of `S`). Retirement items (`RETIRED#<hash>` / `RETIRED`) carry `session_kind` (`S`). Items written before these attributes existed omit them and read back as `session_kind = FirstParty`, `audience = ""` (resolved in core to `[token].audience`), `client_id = None`, `client_name = None`, and `scopes = []`; a present attribute with a wrong DynamoDB type or unknown `session_kind` surfaces as `Error::StoreError`.

Append to the `rotate_refresh_token` paragraph:

> The `Delete` of the live session item in `TransactWriteItems` additionally conditions on the stored `scopes` list matching `replacement.scopes` (treating an absent `scopes` attribute as empty when `replacement.scopes` is empty), so a concurrent `update_session_scopes` cancels the rotation with `ConditionalCheckFailed` (`Ok(false)`) instead of resurrecting narrowed scopes. `update_session_scopes` issues one `UpdateItem` on `pk = SESSION#<hash>, sk = SESSION` setting `scopes = :new_scopes` conditioned on `attribute_exists(pk) AND family_id = :family_id AND scopes = :expected` (with `OR attribute_not_exists(scopes)` admitted on the last term only when `expected_scopes` is empty, mirroring the rotation condition), mapping `ConditionalCheckFailedException` to `Ok(false)` (the per-user roster item is untouched because neither the live hash nor family membership changes).

Append to the user-item roster paragraph:

> Each entry under `families.<family_id>` in the user item (`pk = USER#<user_id>`, `sk = USER`) also carries `session_kind` (`S`: `"first_party"` or `"oauth_client"`), written transactionally by `store_refresh_token` and preserved (or materialized for pre-migration families) by `rotate_refresh_token`; pre-migration roster entries omitting `session_kind` read back as `SessionKind::FirstParty`, and any pre-rotation hash in `sessions` unclaimed by `families` likewise counts as `SessionKind::FirstParty`. `revoke_user_sessions_by_kind` runs the same strongly consistent read-delete-confirm-update loop bounded by `REVOCATION_MAX_ATTEMPTS`: it filters `roster.families` (and unclaimed `sessions` hashes when `session_kind == FirstParty`) by `session_kind`, batch-deletes only matching `SESSION#` and `RETIRED#` items, confirms on re-read that the matching family set and matching live/member hashes did not change mid-flight (retrying if a concurrent mutation touched a matching family, while ignoring unrelated non-matching mutations), and removes only the confirmed matching `families.#f…` keys and (when non-empty, respecting DynamoDB's non-empty `SS` constraint) their live hashes from `sessions` via chunked `UpdateItem`s, leaving all non-matching families and retirement records intact. Live-family counts are deduplicated by family id (and legacy hash) across retries so a retry never double-counts an already-deleted family.

### `.specs/service/specs/08-persistence.md` → PostgreSQL (`adapters/postgres`) (Modify)

Replace the `CREATE TABLE IF NOT EXISTS retired_refresh_tokens` SQL block with (adding `session_kind`):

> ```sql
> CREATE TABLE IF NOT EXISTS retired_refresh_tokens (
>     refresh_token_hash  TEXT PRIMARY KEY,
>     family_id           TEXT NOT NULL,
>     user_id             TEXT NOT NULL,
>     successor_hash      TEXT NOT NULL,
>     session_kind        TEXT NOT NULL DEFAULT 'first_party',
>     retired_at          TIMESTAMPTZ NOT NULL,
>     expires_at          TIMESTAMPTZ NOT NULL
> );
> CREATE INDEX IF NOT EXISTS idx_retired_family ON retired_refresh_tokens (family_id);
> CREATE INDEX IF NOT EXISTS idx_retired_expires_at ON retired_refresh_tokens (expires_at);
> ```

Append to the `sessions` columns paragraph:

> `sessions` also carries `session_kind TEXT NOT NULL DEFAULT 'first_party'`, `audience TEXT NOT NULL DEFAULT ''`, `client_id TEXT`, `client_name TEXT`, and `scopes JSONB NOT NULL DEFAULT '[]'::jsonb`, and `retired_refresh_tokens` carries `session_kind TEXT NOT NULL DEFAULT 'first_party'`, added by idempotent `ALTER TABLE … ADD COLUMN IF NOT EXISTS` statements in `MIGRATIONS`. The `42501` `migration_invariants_hold` probe, which today checks only the tables, the partial unique index, and `users.version`, is extended to require all six new columns, so a role without DDL rights starts only against a schema an operator has already migrated out of band. Existing rows read back with `session_kind = FirstParty`, `audience = ""` (resolved in core to `[token].audience`), `client_id = None`, `client_name = None`, and `scopes = []`. `rotate_refresh_token` conditions its `DELETE FROM sessions` on `refresh_token_hash = $1 AND scopes = $2` inside the same `BEGIN … COMMIT` and copies `live.session_kind` onto the inserted `retired_refresh_tokens` row. `revoke_user_sessions_by_kind` runs inside one `BEGIN … COMMIT`: `DELETE FROM sessions WHERE user_id = $1 AND session_kind = $2` and `DELETE FROM retired_refresh_tokens WHERE user_id = $1 AND session_kind = $2`, returning `sessions` rows affected (legacy rows and empty-`family_id` rows carry column default `'first_party'`, so they match `FirstParty` and are untouched by `OauthClient`). `update_session_scopes` runs `UPDATE sessions SET scopes = $1 WHERE refresh_token_hash = $2 AND family_id = $3 AND scopes = $4` (`$4` = `expected_scopes`) and reports `rows_affected == 1`.

### `.specs/service/specs/08-persistence.md` → SQLite (`adapters/sqlite`) (Modify)

Append to the `sessions` paragraph:

> As in Postgres, `sessions` carries `session_kind TEXT NOT NULL DEFAULT 'first_party'`, `audience TEXT NOT NULL DEFAULT ''`, `client_id TEXT`, `client_name TEXT`, and `scopes TEXT NOT NULL DEFAULT '[]'` (compact canonical JSON array text produced by `serde_json::to_string`, `"[]"` when empty), and `retired_refresh_tokens` carries `session_kind TEXT NOT NULL DEFAULT 'first_party'`, added by the same `pragma_table_info`-guarded idempotent `ALTER TABLE` upgrade step (`SESSION_FAMILY_COLUMNS` and a matching `retired_refresh_tokens` column guard). `rotate_refresh_token` conditions its `DELETE FROM sessions` on `refresh_token_hash = ?1 AND scopes = ?2` inside `BEGIN … COMMIT` and copies `live.session_kind` onto the inserted `retired_refresh_tokens` row. `revoke_user_sessions_by_kind` runs `DELETE FROM sessions WHERE user_id = ?1 AND session_kind = ?2` and `DELETE FROM retired_refresh_tokens WHERE user_id = ?1 AND session_kind = ?2` inside one `BEGIN … COMMIT` and returns `sessions` rows affected. `update_session_scopes` runs `UPDATE sessions SET scopes = ?1 WHERE refresh_token_hash = ?2 AND family_id = ?3 AND scopes = ?4` (`?4` = the canonical JSON text of `expected_scopes`) and reports `rows_affected == 1`.

### `.specs/service/specs/08-persistence.md` → Session-only stores (Modify)

Append to the shared LMDB/Valkey paragraph:

> Both stores persist `session_kind`, `audience`, `client_id`, `client_name`, and `scopes` on every session record and `session_kind` on every retirement record: LMDB via JSON serialization of `Session` and `RetiredRefreshToken` (older records deserialize via `#[serde(default)]` as `FirstParty`, `""`, `None`, `None`, `[]`) and Valkey as hash fields on `{prefix}session:{hash}` (with `scopes` stored as a compact canonical JSON array string produced by `serde_json::to_string`; absent fields on older hashes read back with the same defaults) and `session_kind` on `{prefix}retired:{hash}` (written by `ROTATION_SCRIPT`; absent/empty reads as `"first_party"`, and any unrecognized non-empty `session_kind` on a live or retired hash surfaces as `Error::StoreError`). LMDB's `rotate_refresh_token` checks `live.scopes == replacement.scopes` inside its single write transaction before rotating, `revoke_user_sessions_by_kind` runs inside one exclusive write transaction scanning `user_sessions` (prefix `{user_id}:`) and `retired_tokens` and deleting only live and retired entries whose `session_kind` matches (plus their `user_sessions` and `family_index` filings) while returning the matching live count, and `update_session_scopes` mutates `session.scopes` inside one write transaction conditioned on `(token_hash, family_id)` and on `session.scopes == expected_scopes`. Valkey's `ROTATION_SCRIPT` checks that the live hash's `scopes` field (defaulting absent/empty to `"[]"`) equals `replacement.scopes` before swapping and stamps `session_kind` onto `{prefix}retired:{hash}`; `revoke_user_sessions_by_kind` reads `SMEMBERS {prefix}user_sessions:{user_id}`, inspects each existing `{prefix}session:{hash}` (skipping missing/expired keys so an expired key is never treated as a live `first_party` session, defaulting absent/empty `session_kind` to `FirstParty`, and failing with `Error::StoreError` on an unrecognized value), multi-key `DEL`s matching live keys, clamps `{prefix}active_sessions` by the actual deleted count, `SREM`s only matching hashes from `{prefix}user_sessions:{user_id}` (deleting the set only when `SCARD == 0`) and — when `family_id` is non-empty — from `{prefix}family:{family_id}` (dropping empty family sets), and sweeps `{prefix}retired:*` removing only records matching `(user_id, session_kind)` (defaulting absent/empty `session_kind` to `FirstParty`) plus their `{prefix}family:{family_id}` memberships (dropping empty family sets) while returning the deleted live-key count; `update_session_scopes` runs a single `EVAL`'d Lua script conditioned on `EXISTS KEYS[1]`, `HGET KEYS[1] 'family_id' == ARGV[1]`, and the `scopes` field (defaulting absent/empty to `"[]"`) equalling the canonical JSON text of `expected_scopes`; it preserves the key's TTL.

---

## Type changes

### Service schema fragment (`.specs/service/specs/canonical-types.schema.json`)

```json
{
  "$comment": "Fragment for 2026-12-01-multi_audience_session_isolation. Folds into .specs/service/specs/canonical-types.schema.json on merge.",
  "$defs": {
    "SessionKind": {
      "type": "string",
      "enum": ["first_party", "oauth_client"],
      "description": "Whether a session family was created by the first-party exchange path or an OAuth 2.1 client flow."
    },
    "Session": {
      "$comment": "Modified: adds session_kind, audience, client_id, client_name, and scopes alongside all existing canonical fields.",
      "type": "object",
      "description": "One generation of a refresh-token family.",
      "required": [
        "user_id",
        "refresh_token_hash",
        "family_id",
        "generation",
        "provider",
        "expires_at",
        "session_kind",
        "audience",
        "scopes",
        "created_at"
      ],
      "properties": {
        "user_id": { "$ref": "../../canonical-types.schema.json#/$defs/Id" },
        "refresh_token_hash": { "$ref": "../../canonical-types.schema.json#/$defs/NonEmptyString", "description": "SHA-256 hex of the opaque refresh token." },
        "family_id": { "$ref": "../../canonical-types.schema.json#/$defs/Id", "description": "fam_<lowercase ulid>; stable across every rotation of one sign-in." },
        "generation": { "type": "integer", "minimum": 0, "description": "0 at exchange, incremented once per rotation." },
        "provider": { "$ref": "../../canonical-types.schema.json#/$defs/NonEmptyString" },
        "expires_at": { "$ref": "../../canonical-types.schema.json#/$defs/Timestamp", "description": "Absolute family deadline; set at exchange and never moved by rotation." },
        "rotated_at": { "type": ["string", "null"], "format": "date-time", "description": "When this generation was issued; null at generation 0." },
        "device_id": { "type": ["string", "null"] },
        "user_agent": { "type": ["string", "null"] },
        "ip_address": { "type": ["string", "null"] },
        "location": {
          "oneOf": [{ "$ref": "#/$defs/SessionLocation" }, { "type": "null" }],
          "description": "Caller-supplied location; null for rows written before the field existed. Copied unchanged into every replacement generation."
        },
        "session_kind": {
          "$ref": "#/$defs/SessionKind",
          "default": "first_party",
          "description": "Immutable family kind; older rows without this field read as first_party."
        },
        "audience": {
          "type": "string",
          "default": "",
          "description": "Stored audience. oauth_client: the bound resource URI, fixed at creation. first_party: the token.audience in force when this generation was written (empty on pre-migration rows); core always reads a first_party family's audience as the current token.audience."
        },
        "client_id": {
          "type": ["string", "null"],
          "description": "Bound OAuth 2.1 client identifier; null for first_party and pre-migration rows."
        },
        "client_name": {
          "type": ["string", "null"],
          "description": "Optional OAuth 2.1 client display name; null for first_party and pre-migration rows."
        },
        "scopes": {
          "type": "array",
          "default": [],
          "maxItems": 64,
          "uniqueItems": true,
          "items": {
            "type": "string",
            "minLength": 1,
            "maxLength": 128,
            "pattern": "^[\\x21\\x23-\\x5B\\x5D-\\x7E]+$"
          },
          "description": "Deduplicated, lexicographically sorted RFC 6749 §3.3 scope tokens granted to this family; empty for first_party and pre-migration rows."
        },
        "created_at": { "$ref": "../../canonical-types.schema.json#/$defs/Timestamp", "description": "When the family was created." }
      }
    },
    "SessionSummary": {
      "$comment": "Modified: adds session_kind, audience, client_id, client_name, and scopes alongside all existing canonical fields.",
      "type": "object",
      "description": "Read model of one live session family, returned by GET /internal/users/{id}/sessions and PATCH /internal/users/{id}/sessions/{sessionId}/scopes. Carries no refresh-token hash, device_id, or family_id.",
      "additionalProperties": false,
      "required": ["id", "provider", "session_kind", "audience", "scopes", "created_at", "expires_at"],
      "properties": {
        "id": {
          "type": "string",
          "pattern": "^ses_[A-Za-z0-9_-]{22}$",
          "description": "ses_ + unpadded base64url of the first 16 bytes of SHA-256('oidc-exchange/session-id/v1:' || family_id); opaque and stable per family."
        },
        "provider": { "$ref": "../../canonical-types.schema.json#/$defs/NonEmptyString" },
        "session_kind": { "$ref": "#/$defs/SessionKind" },
        "audience": {
          "$ref": "../../canonical-types.schema.json#/$defs/NonEmptyString",
          "description": "Effective audience: the current token.audience for first_party sessions, the bound resource URI for oauth_client sessions."
        },
        "client_id": { "type": ["string", "null"] },
        "client_name": { "type": ["string", "null"] },
        "scopes": {
          "type": "array",
          "maxItems": 64,
          "uniqueItems": true,
          "items": {
            "type": "string",
            "minLength": 1,
            "maxLength": 128,
            "pattern": "^[\\x21\\x23-\\x5B\\x5D-\\x7E]+$"
          }
        },
        "user_agent": { "type": ["string", "null"] },
        "ip_address": { "type": ["string", "null"] },
        "location": { "$ref": "#/$defs/SessionLocation" },
        "created_at": { "$ref": "../../canonical-types.schema.json#/$defs/Timestamp" },
        "expires_at": { "$ref": "../../canonical-types.schema.json#/$defs/Timestamp" }
      }
    },
    "RetiredRefreshToken": {
      "$comment": "Modified: adds session_kind alongside all existing canonical fields so kind-filtered bulk revocation removes matching retirement records.",
      "type": "object",
      "description": "A retired refresh-token generation, retained so that its re-presentation is detectable as reuse.",
      "required": ["refresh_token_hash", "family_id", "user_id", "successor_hash", "session_kind", "retired_at", "expires_at"],
      "additionalProperties": false,
      "properties": {
        "refresh_token_hash": { "$ref": "../../canonical-types.schema.json#/$defs/NonEmptyString" },
        "family_id": { "$ref": "../../canonical-types.schema.json#/$defs/Id" },
        "user_id": { "$ref": "../../canonical-types.schema.json#/$defs/Id" },
        "successor_hash": { "$ref": "../../canonical-types.schema.json#/$defs/NonEmptyString", "description": "The generation that replaced this one. Grace applies only while this is still the family's live generation." },
        "session_kind": {
          "$ref": "#/$defs/SessionKind",
          "default": "first_party",
          "description": "Copied from the retired live generation; pre-migration records without this field read as first_party."
        },
        "retired_at": { "$ref": "../../canonical-types.schema.json#/$defs/Timestamp" },
        "expires_at": { "$ref": "../../canonical-types.schema.json#/$defs/Timestamp", "description": "min(retired_at + token.refresh_reuse_retention, family expires_at)." }
      }
    },
    "NarrowSessionScopesRequest": {
      "type": "object",
      "description": "Request body for PATCH /internal/users/{id}/sessions/{sessionId}/scopes.",
      "additionalProperties": false,
      "required": ["scopes"],
      "properties": {
        "scopes": {
          "type": "array",
          "maxItems": 64,
          "items": {
            "type": "string",
            "minLength": 1,
            "maxLength": 128,
            "pattern": "^[\\x21\\x23-\\x5B\\x5D-\\x7E]+$"
          },
          "description": "Replacement granted scope set; must be a subset of the session family's current scopes."
        }
      }
    },
    "ResourceProfileConfig": {
      "type": "object",
      "description": "Resolved configuration for one named [oauth21.resources.<name>] profile.",
      "additionalProperties": false,
      "required": ["uri", "scopes"],
      "properties": {
        "uri": {
          "$ref": "../../canonical-types.schema.json#/$defs/Url",
          "description": "Canonical RFC 8707 https resource URI stamped verbatim as the single JWT aud claim; no userinfo, query, or fragment; lowercase scheme and host, no explicit default port, no dot segments.",
          "maxLength": 2048
        },
        "access_token_ttl": {
          "type": ["integer", "null"],
          "minimum": 1,
          "description": "Optional access-token TTL override in seconds; falls back to token.access_token_ttl when null."
        },
        "refresh_token_ttl": {
          "type": ["integer", "null"],
          "minimum": 1,
          "description": "Optional refresh-token TTL override in seconds; falls back to token.refresh_token_ttl when null."
        },
        "scopes": {
          "type": "array",
          "default": [],
          "maxItems": 64,
          "uniqueItems": true,
          "items": {
            "type": "string",
            "minLength": 1,
            "maxLength": 128,
            "pattern": "^[\\x21\\x23-\\x5B\\x5D-\\x7E]+$"
          },
          "description": "Allowed RFC 6749 §3.3 scope tokens for this resource."
        }
      }
    },
    "TokenResponse": {
      "$comment": "Modified: adds optional scope for oauth_client token responses alongside all existing canonical fields.",
      "type": "object",
      "required": ["access_token", "token_type", "expires_in"],
      "properties": {
        "access_token": { "type": "string" },
        "refresh_token": {
          "type": ["string", "null"],
          "description": "Present on exchange and on refresh; null on refresh only when token.refresh_rotation is false."
        },
        "token_type": { "type": "string", "const": "Bearer" },
        "expires_in": {
          "type": "integer",
          "minimum": 0,
          "description": "Seconds until the access token expires."
        },
        "scope": {
          "$ref": "../../canonical-types.schema.json#/$defs/NonEmptyString",
          "description": "Space-delimited granted scopes; present on oauth_client responses when non-empty and omitted on first_party responses."
        }
      }
    },
    "AccessTokenClaims": {
      "$comment": "Modified: aud admits token.audience or a configured resource URI (always one string); sid admits fam_ (first_party) or ses_ (oauth_client); adds optional client_id and scope.",
      "type": "object",
      "description": "JWT payload. Custom claims are flattened alongside the registered claims.",
      "required": ["sub", "iss", "aud", "iat", "exp", "sid"],
      "properties": {
        "sub": { "$ref": "../../canonical-types.schema.json#/$defs/Id" },
        "iss": {
          "type": "string",
          "minLength": 1,
          "description": "server.issuer; required non-empty at config load, so an empty iss is unrepresentable."
        },
        "aud": {
          "type": "string",
          "minLength": 1,
          "description": "Single audience string (never an array): token.audience for first_party sessions, or [oauth21.resources.<name>].uri for oauth_client sessions."
        },
        "sid": {
          "type": "string",
          "pattern": "^(fam_[0-9a-z]{26}|ses_[A-Za-z0-9_-]{22})$",
          "description": "Session identifier: family_id (fam_) for first_party tokens, or opaque session_id_for_family (ses_) for oauth_client tokens. Stable across refresh-token rotation."
        },
        "client_id": {
          "$ref": "../../canonical-types.schema.json#/$defs/NonEmptyString",
          "description": "OAuth 2.1 client identifier; present on oauth_client tokens and omitted on first_party tokens."
        },
        "scope": {
          "$ref": "../../canonical-types.schema.json#/$defs/NonEmptyString",
          "description": "Space-delimited granted scopes; present on oauth_client tokens when non-empty and omitted on first_party tokens or empty scope sets."
        },
        "iat": { "type": "integer" },
        "exp": { "type": "integer" }
      },
      "additionalProperties": true
    },
    "AuditEventType": {
      "$comment": "Modified: adds session_scopes_narrowed directly after all_sessions_revoked.",
      "type": "string",
      "enum": [
        "token_exchange",
        "token_refresh",
        "token_revocation",
        "session_revoked",
        "all_sessions_revoked",
        "session_scopes_narrowed",
        "user_created",
        "user_updated",
        "user_suspended",
        "user_deleted",
        "validation_failed",
        "registration_denied",
        "provider_error",
        "unauthorized",
        "throttle_exceeded",
        "refresh_token_reuse",
        "missing_credential",
        "invalid_credential",
        "not_configured",
        "store_error"
      ]
    }
  }
}
```

### Repo-wide schema fragment (`.specs/canonical-types.schema.json`)

```json
{
  "$comment": "Fragment for 2026-12-01-multi_audience_session_isolation. Folds into .specs/canonical-types.schema.json on merge.",
  "$defs": {
    "OAuthErrorEnvelope": {
      "$comment": "Modified: adds invalid_target (RFC 8707) and invalid_scope (RFC 6749 §5.2) to the closed error enum.",
      "type": "object",
      "description": "RFC 6749 §5.2 error body returned by the public HTTP API.",
      "required": ["error"],
      "properties": {
        "error": {
          "type": "string",
          "enum": [
            "invalid_grant",
            "invalid_token",
            "invalid_request",
            "invalid_target",
            "invalid_scope",
            "access_denied",
            "unauthorized",
            "unsupported_grant_type",
            "conflict",
            "server_error"
          ]
        },
        "error_description": { "type": "string" }
      }
    }
  }
}
```

---

## Implementation notes

1. **Config (`crates/core/src/config.rs`)**:
   - Add `RawOAuth21Config` / `OAuth21Config` (the names sibling specs #82 and #83 extend), `RawResourceProfileConfig` / `ResourceProfileConfig`, `CanonicalResourceUri`, and `ResourceName` alongside `TokenConfig` (around lines 12–99 and 595–701).
   - Add `oauth21: RawOAuth21Config` to `RawConfig` (line 12) and `oauth21: OAuth21Config` to `Config` (line 32), with lookup helper `OAuth21Config::find_resource_by_uri(&self, uri: &str) -> Option<(&str, &ResourceProfileConfig)>`.
   - In `Config::validate` (lines 101–297), enforce unique resource URIs, no collision with `token.audience`, and (inside `validate_internal_api` when `uses_operator_token()`, next to line 262) no collision with `internal_api.token_audience`.
   - Add a commented `[oauth21.resources.<name>]` example to `config/default.toml`.
2. **Domain & error types (`crates/core/src/domain/`, `crates/core/src/error.rs`)**:
   - `crates/core/src/domain/session.rs`: add `SessionKind`, `is_valid_session_id`, `parse_scope_list` / `validate_scope_token` (strict `scope-token *( SP scope-token )`, 1–128 characters per token, at most 64 tokens, deduplicated and sorted on return), `NarrowSessionScopesRequest`, the five new fields on `Session` (lines 158–197) with `#[serde(default)]`, `Session::effective_audience(&self, default_audience: &str) -> &str`, `session_kind: SessionKind` (`#[serde(default)]`) on `RetiredRefreshToken` (lines 207–222), and the five new fields on `SessionSummary` (lines 108–118) with `SessionSummary::from_session`. Update `RetiredRefreshToken::fmt` (lines 481–495) and `Session::fmt` (`Debug`, lines 504–518).
   - `crates/core/src/domain/token.rs`: add optional `scope` to `TokenResponse` (lines 10–21) and optional `client_id` and `scope` to `AccessTokenClaims` (lines 39–59), all annotated with `#[serde(default, skip_serializing_if = "Option::is_none")]` so absent values are omitted rather than serialized as `null`.
   - `crates/core/src/domain/audit.rs`: add `AuditEventType::SessionScopesNarrowed` (line 61) and `AdminMutationKind::SessionScopesNarrowed` (line 227) with `Notice` severity and `event_type` arm.
   - `crates/core/src/domain/mod.rs`: re-export `SessionKind`, `NarrowSessionScopesRequest`, `is_valid_session_id`.
   - `crates/core/src/error.rs`: add `Error::InvalidTarget { reason: String }` and `Error::InvalidScope { reason: String }` with static `client_description()` arms (lines 79–109).
   - Update `crates/core/tests/datamodel_schema_mirror.rs` (`all_event_types` at line 26) to include `SessionScopesNarrowed`.
3. **Port & conformance suite (`crates/core/src/ports/repository.rs`, `crates/test-utils/`)**:
   - Add `revoke_user_sessions_by_kind(&self, user_id: &str, session_kind: SessionKind) -> Result<u64>` (next to `revoke_all_user_sessions` at line 128) and `update_session_scopes(&self, token_hash: &Secret<String>, family_id: &str, expected_scopes: &[String], new_scopes: &[String]) -> Result<bool>` to `SessionRepository` (line 68).
   - Update all 12 `impl SessionRepository` blocks: the five adapters (`sqlite/mod.rs:779`, `postgres/mod.rs:773`, `dynamo/mod.rs:1461`, `lmdb/mod.rs:275`, `valkey/mod.rs:258`), `MockRepository` (`crates/test-utils/src/lib.rs:361`), and the six test stubs (`crates/core/src/service/mod.rs:787`, `crates/server/src/reaper.rs:433`, `crates/core/tests/assertion.rs:837`, `crates/core/tests/user_admin.rs:1807`, `crates/core/tests/refresh.rs:960`, `crates/core/tests/refresh.rs:1338`).
   - Extend `crates/test-utils/src/session_contract.rs` with round-trip, legacy-row default, `revoke_user_sessions_by_kind` (isolation between `first_party` and `oauth_client`, rotated families + retirement records, live-less families counted as `0`, repeated calls returning `0`, cross-user isolation, legacy default-`FirstParty` rows), `update_session_scopes` (including the `expected_scopes` mismatch and two-concurrent-narrowings cases), and concurrent scope-narrowing vs rotation CAS tests. Add adapter-local tests for pre-rotation empty-`family_id` rows matching `FirstParty` and surviving `OauthClient`.
4. **Storage adapters (`crates/adapters/src/`)**:
   - `sqlite/mod.rs`: add the five columns to `sessions` and `session_kind` to `retired_refresh_tokens` in `MIGRATIONS` (lines 44, 61) and the `pragma_table_info` upgrade helpers (`SESSION_FAMILY_COLUMNS` at line 174), update row encode/decode and `retirement_record` (lines 370, 388, 410, 456–482), condition `rotate_refresh_token` `DELETE` on `scopes` (line 861), implement `revoke_user_sessions_by_kind` (next to `revoke_all_user_sessions` at line 1048) and `update_session_scopes`.
   - `postgres/mod.rs`: add the five columns to `sessions` and `session_kind` to `retired_refresh_tokens` in `MIGRATIONS` (lines 48–85) and `migration_invariants_hold` (line 201), update row encode/decode and `retirement_record` (lines 386, 398, 429, 471–505), condition `rotate_refresh_token` `DELETE` on `scopes` (line 854), implement `revoke_user_sessions_by_kind` (next to `revoke_all_user_sessions` at line 1011) and `update_session_scopes`.
   - `dynamo/schema.rs` & `dynamo/mod.rs`: encode/decode `session_kind`, `audience`, `client_id`, `client_name`, `scopes` (`AttributeValue::L` of `S`) in `session_to_item`/`item_to_session` (lines 137–285), `session_kind` in `retired_to_item`/`item_to_retired` (lines 298–366), and `session_kind` (optional default `FirstParty`) in `FamilyRoster` (lines 498–546); update `retirement_record` (`dynamo/mod.rs:329`), `store_refresh_token` (`dynamo/mod.rs:1498`), and `rotate_refresh_token` (`dynamo/mod.rs:1591`, adding `scopes` condition and roster `session_kind` preservation/materialization); implement `revoke_user_sessions_by_kind` (next to `revoke_all_user_sessions` at `dynamo/mod.rs:2069`) and `update_session_scopes` with conditioned `UpdateItem`.
   - `lmdb/mod.rs`: serde handles legacy `Session` and `RetiredRefreshToken` records via `#[serde(default)]`; stamp `live.session_kind` in `retirement_record` (line 145); add `live.scopes == replacement.scopes` check in `rotate_refresh_token` (line 464); implement `revoke_user_sessions_by_kind` (next to `revoke_all_user_sessions` at line 839) and `update_session_scopes` in single `RwTxn`s.
   - `valkey/mod.rs`: add the five hash fields in `store_refresh_token` (line 313), decode with defaults (line 497), decode `session_kind` in `get_retired_record` (line 213), check `scopes` and write `session_kind` onto `{prefix}retired:{hash}` in `ROTATION_SCRIPT` (line 58) and `rotate_refresh_token` (line 558), implement `revoke_user_sessions_by_kind` (next to `revoke_all_user_sessions` at line 1101), and add `UPDATE_SCOPES_SCRIPT` for `update_session_scopes`.
5. **Core service flows (`crates/core/src/service/`)**:
   - `service/mod.rs`: update `build_access_token` (line 131) to accept `(&User, &Session, &[String])` and mint `first_party` vs `oauth_client` claims/TTLs; update `check_claims` (line 476) to admit `[token].audience` and configured `[oauth21.resources.*].uri`.
   - `service/exchange.rs`: populate `session_kind: SessionKind::FirstParty`, `audience: self.config.token.audience.as_str().to_string()`, `client_id: None`, `client_name: None`, `scopes: Vec::new()` at line 511.
   - `service/refresh.rs`: add `resource`, `client_id`, `scope` to `RefreshRequest` (line 42); enforce audience, client, resource-existence, and scope-subset checks in both `rotate_and_respond` (line 311) and `refresh_without_rotation` (line 410); copy the five fields into `mint_replacement` (line 276); enrich `audit_successful_refresh` `detail` (line 513).
   - `service/revoke.rs`: handle `ses_` `sid` resolution for `oauth_client` access tokens in `revoke_access_token` (line 68).
   - `service/user_admin.rs`: update `admin_list_user_sessions` (line 116) to call `SessionSummary::from_session`; update `admin_revoke_user_sessions` (line 208) to accept `session_kind: Option<SessionKind>`, dispatch to `revoke_all_user_sessions` vs `revoke_user_sessions_by_kind`, and insert `detail.session_kind` when filtered (update existing callers in `crates/core/tests/user_admin.rs:1935, 1941, 2003, 2017`); add `admin_narrow_user_session_scopes` beside `admin_revoke_user_session` (line 158) with bounded retry, curated static `Error::InvalidRequest` reasons (never echoing caller-supplied scope text, matching `crates/server/src/error.rs:148`), and mandatory operator-attributed `SessionScopesNarrowed` audit emission.
6. **HTTP server (`crates/server/src/`)**:
   - `error.rs`: map `Error::InvalidTarget` → `400 invalid_target` and `Error::InvalidScope` → `400 invalid_scope` (lines 81–92, 130–214); update `oauth_error_envelope_enum_includes_conflict_and_stays_closed` (line 666) for the 10-member closed enum.
   - `routes/token.rs`: add optional `resource`, `client_id`, `scope` to `RawTokenForm`/`TokenForm` (lines 21–47); in `TokenGrant::try_from` check `resource` before generic cross-grant checks so `resource` on `AuthorizationCode` or `IdTokenAssertion` always returns `Error::InvalidTarget` (with `client_id`/`scope` returning `Error::InvalidRequest`; sibling #82 later splits `AuthorizationCode` by `provider` presence); forward optional `resource`, `client_id`, `scope` on `RefreshToken` (lines 98–284).
   - `routes/internal.rs`: update `revoke_user_sessions` (line 185, mounted at line 43) to accept `query: std::result::Result<axum::extract::Query<RevokeUserSessionsQuery>, axum::extract::rejection::QueryRejection>` with `session_kind: Option<String>`, map any `QueryRejection` (such as duplicate `session_kind` parameters or malformed percent-encoding) and any value other than `"first_party"` / `"oauth_client"` (including `""`) before calling the service to a curated static `Error::InvalidRequest` → JSON `400 invalid_request` (never Axum's plain-text `QueryRejection`), and pass `Option<SessionKind>` into `admin_revoke_user_sessions`; mount `PATCH /users/{id}/sessions/{session_id}/scopes` next to line 46 calling `admin_narrow_user_session_scopes` and returning `200 Json(summary)`.
7. **Code-side schemas, docs, and changeset**:
   - Update `schemas/datamodel.schema.json` (`Session` properties, `RetiredRefreshToken.session_kind`, and `AuditEvent.event_type` enum), `schemas/internal-api.schema.json` (`SessionKind`, extended `SessionSummary`, optional `session_kind` query parameter and `400` response on `revokeUserSessions`, `NarrowSessionScopesRequest`, `narrowUserSessionScopes` operation), and `schemas/dynamodb/table-design.json` (`Session` attributes, `revoke_user_sessions_by_kind`, and `update_session_scopes` access patterns).
   - Update `README.md` (around line 232), `apps/website/src/content/docs/guides/api-reference.md` (lines 227, 250), and `apps/website/src/content/docs/guides/configuration.md`; add a `.changeset/` entry.
8. **Implementation order**: config + domain + errors → port + mock + conformance suite → five storage adapters → service flows → HTTP routes + error mapping → code-side schemas, tests, and docs.
9. **References**: RFC 6749 §3.3 & §5.2 & §6, RFC 7009, RFC 8707 §2 (Resource Indicators), RFC 9068 (JWT Profile for OAuth 2.0 Access Tokens), OAuth 2.1 draft §4.3.1, MCP `2026-07-28`, GitHub issues #81, #82, #83.

---

## Merge plan

1. Apply each `Proposed changes` block to its canonical page in `.specs/service/specs/`; bump each modified page's `**Date:**` to the merge date.
2. Fold the service `Type changes` `$defs` into `.specs/service/specs/canonical-types.schema.json` and the repo-wide `OAuthErrorEnvelope` `$def` into `.specs/canonical-types.schema.json`.
3. Confirm code-side schemas (`schemas/datamodel.schema.json`, `schemas/internal-api.schema.json`, `schemas/dynamodb/table-design.json`) and docs shipped with the code change.
4. Flip this file's `**Status:**` to `Merged`, add `**Merged:** YYYY-MM-DD`, and move it to `.specs/changes/merged/`.
5. Update `.specs/README.md` to move this entry from pending change specs to merged history.

---

## Assumptions and open questions

### Assumptions

- Downstream resource servers (including remote MCP servers) verify issued access JWTs via `GET /keys` and enforce exact single-string `aud`, `iss`, `exp`, and `scope` checks independently.
- All five storage adapters (DynamoDB, PostgreSQL, SQLite, LMDB, Valkey) remain at full parity under `crates/test-utils/src/session_contract.rs`.
- Pre-existing deployments upgrade without running a blocking offline session-table backfill; legacy rows deserialize safely on read and materialize `audience` on rotation.
- The `operator_token` internal auth mechanism and `[internal_api].token_audience` are already shipped in `crates/core/src/config.rs` (from `.specs/changes/merged/2026-08-05-harden_admin_plane.md`) even though `.specs/service/specs/06-configuration.md`'s `[internal_api]` section still describes pre-hardening `shared_secret` only; this change extends that shipped collision guard without absorbing the unrelated `[internal_api]` documentation catch-up.

### Decisions

- *`scope` claim omitted when empty.* **Omit the `scope` claim from `AccessTokenClaims` (and `TokenResponse`) whenever an `oauth_client` session has an empty scope list or the session is `first_party`.** RFC 6749 §3.3 defines `scope` as `scope-token *( SP scope-token )` (at least one token), so emitting `"scope": ""` violates the grammar and confuses resource-server parsers that split on ASCII space; omission is unambiguous and keeps `first_party` tokens and responses byte-identical.
- *Internal `fam_` key with deterministic `ses_` derivation for both session kinds.* **`Session.family_id` stays `fam_<ulid>` for every session, `first_party` access JWTs keep `sid = fam_…`, and `oauth_client` access JWTs carry `sid = session_id_for_family(&family_id)` (`ses_…`).** Preserves every storage adapter's `is_valid_family_id` invariant and existing first-party `/revoke` behavior while exposing only the opaque `ses_` identifier to OAuth clients and matching `SessionSummary.id` and #82's pre-allocated `ses_` session ID by construction.
- *Client binding on refresh is mandatory for `oauth_client` and forbidden for `first_party`.* **Refreshing an `oauth_client` family requires `client_id` to be present and equal to the family's stored `client_id`; refreshing a `first_party` family rejects any supplied `client_id`; both fail with `400 invalid_grant` without rotating.** Aligns with OAuth 2.1 §4.3.1 for public clients and closes the bypass where omitting `client_id` would skip binding verification. First-party refresh callers that send only `refresh_token` are unaffected; one that sent a `client_id`, `scope`, or `resource` the server previously ignored as an unknown parameter is now rejected (see *POST /token request*), which is the one deliberate compatibility break in this change and belongs in its release notes.
- *`resource` on refresh is optional and exact-match when supplied.* **Omitting `resource` on `grant_type=refresh_token` reuses the family's bound `audience`; supplying a non-matching `resource` fails with `400 invalid_target` without rotating.** Follows RFC 8707 §2 so compliant OAuth 2.1 clients may either omit or repeat the resource indicator, while cross-audience refresh is always blocked.
- *Decommissioned resource profiles fail closed on refresh.* **If an operator removes a resource from `[oauth21.resources.*]`, refreshing a live `oauth_client` session bound to that URI fails with `400 invalid_target` instead of falling back to `[token]` TTLs.** Removing a resource from configuration is an explicit operator act to stop minting tokens for that audience.
- *Refresh down-scoping narrows only the issued access token; operator `PATCH .../scopes` narrows the family permanently.* **A `scope` parameter on `grant_type=refresh_token` narrows `effective_scopes` for the returned access token without mutating `replacement.scopes`, whereas `PATCH /internal/users/{id}/sessions/{sessionId}/scopes` updates the stored family `scopes`.** Matches RFC 6749 §6 / OAuth 2.1 §4.3.1 so clients can mint least-privilege access tokens per call while operators retain permanent scope-revocation authority.
- *The resource profile's `scopes` is a live ceiling, enforced at mint time, not a grant-time check only.* **On refresh, an `oauth_client` family can mint only `session.scopes ∩ resource.scopes`; a scope the operator removed from `[oauth21.resources.<name>].scopes` is dropped from tokens issued without a `scope` parameter and rejected with `invalid_scope` when requested explicitly, while the family's stored `scopes` are left as granted.** Removing a scope from configuration is the same kind of explicit operator act as removing the profile, and should not need a per-session `PATCH` sweep to take effect; `TokenResponse.scope` tells the client what it actually received (RFC 6749 §5.1). Leaving the stored grant untouched means restoring the scope in configuration restores it for existing families, so an operator who wants it gone for good narrows the sessions as well.
- *A first-party family is bound to the first-party profile, not to a frozen audience string.* **`Session::effective_audience` returns the current `[token].audience` for every `first_party` family and the stored resource URI for every `oauth_client` family.** Today an operator can change `[token].audience` without signing every user out, and legacy rows with no stored audience must keep working; freezing the string on first-party rows would make migrated and unmigrated rows behave differently after such a change. The isolation invariant is unaffected: a first-party family can only ever mint for `[token].audience`, which config validation keeps distinct from every resource URI.
- *Scope-conditioned rotation CAS prevents lost scope narrowing.* **`rotate_refresh_token` conditions its compare-and-swap on the live row's stored `scopes` matching `replacement.scopes`, `update_session_scopes` conditions its write on the stored `scopes` matching the `expected_scopes` the subset check ran against, and `admin_narrow_user_session_scopes` retries up to 5 times when either loses.** Eliminates both races that could resurrect a revoked scope: an in-flight refresh that read pre-narrowing scopes overwriting a concurrent `PATCH .../scopes`, and two concurrent `PATCH .../scopes` calls that each validated against the same stale set, where the later unconditional write would re-add a scope the earlier one removed.
- *Operator-token audience collision check extends to all OAuth 2.1 resources.* **`Config::validate` rejects any `[oauth21.resources.<name>].uri` equal to `internal_api.token_audience` when `operator_token` auth is served.** Extends the existing `token.audience != internal_api.token_audience` replay defense so an OAuth 2.1 access token minted by the shared key manager can never authenticate against `/internal/*`.
- *Dedicated `SessionScopesNarrowed` audit event type.* **Add `AuditEventType::SessionScopesNarrowed` and `AdminMutationKind::SessionScopesNarrowed` (`Notice`, mandatory channel) rather than overloading `UserUpdated`.** Keeps session-plane scope mutations directly alertable in SIEMs with structured `previous_scopes`, `new_scopes`, and `removed_scopes` detail.
- *Separate `revoke_user_sessions_by_kind` port method.* **Add `SessionRepository::revoke_user_sessions_by_kind(user_id, session_kind)` alongside unchanged `revoke_all_user_sessions(user_id)` rather than changing `revoke_all_user_sessions` to take `Option<SessionKind>`.** Keeps account-wide callers (suspend, soft-delete, unfiltered bulk revocation, and existing test fixtures) unable to pass a filter by mistake and keeps each adapter's unconditional wipe path distinct from its selective family-filtering path.
- *`session_kind` carried on `RetiredRefreshToken` and DynamoDB `FamilyRoster`.* **Persist `session_kind` (defaulting to `FirstParty` on pre-migration rows) on retirement records and on DynamoDB's per-family roster entry.** Ensures SR5 revocation completeness holds uniformly across all five adapters even for families whose live generation was already deleted via `revoke_session`, avoids cross-table joins or SQLite bind-parameter limits, and lets DynamoDB filter matching families from its strongly consistent roster without extra `BatchGetItem` round trips.
- *Filtered bulk revocation reuses `AllSessionsRevoked` with optional `detail.session_kind`.* **Emit `AllSessionsRevoked` with `detail.sessions_revoked` and include `detail.session_kind` only when a query filter was supplied.** Preserves byte-identical unfiltered bulk-revocation audit events while giving SIEMs an explicit filter key when an operator revokes a single `session_kind`, matching how `UserUpdated` carries `detail.operation`.
- *Validate `session_kind` query string as `Option<String>` before user lookup.* **Parse `session_kind` explicitly in the `DELETE /internal/users/{id}/sessions` handler instead of relying on Axum's typed `Query<Option<SessionKind>>` deserialization.** Returns the standard JSON `400 invalid_request` error envelope (with a curated static description) rather than Axum's plain-text `QueryRejection`, and rejects malformed queries deterministically before probing whether the user exists.
- *DynamoDB `scopes` stored as List (`L` of `S`), not String Set (`SS`).* **Use DynamoDB `AttributeValue::L` for `Session.scopes`.** DynamoDB forbids empty `SS` attributes, whereas `L` represents both empty and non-empty scope sets uniformly and preserves canonical sorted order for `ConditionExpression` equality.

### Open questions

- Should `[oauth21.resources.<name>]` support per-resource `custom_claims` overrides (or a flag to suppress `[token.custom_claims]` / `user.claims` on third-party OAuth 2.1 access tokens) so sensitive first-party user claims are not leaked to external MCP resource servers?
- Should `PATCH /internal/users/{id}/sessions/{sessionId}/scopes` and `/revoke`'s `oauth_client` access-token arm resolve beyond the 50-session `list_live_sessions` window if users accumulate more than 50 concurrent live sessions (the same question open on `DELETE /internal/users/{id}/sessions/{sessionId}`)? For `/revoke` the miss is silent toward the client by RFC 7009 design, so a client that revokes by access token alone cannot tell its session survived; a port lookup keyed by the `ses_` identifier would remove the bound.
- RFC 9068 §2.2 makes `jti` (and `client_id`) REQUIRED in an `at+jwt` access token. `oauth_client` tokens gain `client_id` here but, like today's first-party tokens, carry no `jti`. Should `oauth_client` access tokens mint a `jti` so strict RFC 9068 resource servers accept them, given `jti` is already in `RESERVED_CLAIMS`?
- Valkey's `revoke_user_sessions_by_kind` follows the shipped `revoke_all_user_sessions` shape (read the user set, then delete), which is not atomic against a rotation that lands between the two steps and installs a replacement the sweep never saw. Should both bulk paths move into one Lua script, as rotation did, so SR5 holds under that race on Valkey as it does on the other four adapters?
- Should `CanonicalResourceUri` allow `http://localhost` / `http://127.0.0.1` for local MCP development without a test-only seam, or remain strictly `https` in production config like `server.issuer`?
