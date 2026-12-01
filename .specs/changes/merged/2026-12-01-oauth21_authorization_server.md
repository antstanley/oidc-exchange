# Change: OAuth 2.1 Authorization Server flow with host-app consent seam

**Status:** Merged · **Date:** 2026-12-01 · **Merged:** 2026-12-01 · **Owner:** Ant Stanley · **Target:** service (crates/core, crates/adapters, crates/providers, crates/server, crates/test-utils)

Add an opt-in OAuth 2.1 Authorization Server mode (`[oauth21].enabled`, off by default) that federates end-user login to a configured upstream OIDC provider and delegates interactive policy checks and consent to the host application through the internal API before issuing a PKCE-bound, single-use authorization code and audience-scoped tokens. The change adds three public routes (`GET /.well-known/oauth-authorization-server`, `GET /authorize`, `GET /callback`), extends `POST /token` with OAuth 2.1 `authorization_code` and `refresh_token` grants, adds three internal consent routes under `/internal/oauth/transactions/{txId}`, introduces the pluggable `ClientResolver` port backed by static `[oauth21.clients.*]` entries, and persists transactions and hashed authorization codes with TTL and reaper cleanup across all five storage adapters. Resolves GitHub issue #82 (issue 2 of 3 for MCP `2026-07-28` Authorization Server support); depends on prerequisite change #81 (`2026-12-01-multi_audience_session_isolation.md`) and exposes the `ClientResolver` and RFC 8414 metadata seam consumed by downstream change #83 (`2026-12-01-oauth21_cimd_resolver.md`).

---

## Motivation

MCP `2026-07-28` clients obtain access tokens through an OAuth 2.1 Authorization Server supporting RFC 8414 discovery, mandatory PKCE `S256`, RFC 8707 resource indicators, and RFC 9207 issuer identification. Today `oidc-exchange` validates upstream ID tokens and mints tokens at `POST /token`, leaving host applications to build their own `/authorize`, `/callback`, PKCE, transaction state, and single-use code machinery if they want to authorize third-party OAuth clients against the same user directory and signing keys.

Keeping authentication federated to existing `[providers.<name>]` blocks while delegating consent UI and domain-specific authorization decisions to the host application over `/internal/oauth/transactions/*` avoids embedding HTML rendering or product policy in `oidc-exchange`. Browser-binding the callback to the consent screen with an `HttpOnly; Secure; SameSite=Lax` nonce cookie verified in constant time at `/approve` and `/deny` prevents confused-deputy and CSRF approval attacks while letting the host application record the pre-allocated `ses_…` session identifier before tokens are issued.

---

## Affected spec pages

| Canonical page | Nature of change |
|---|---|
| [`.specs/canonical-types.schema.json`](../../canonical-types.schema.json) | `OAuthErrorEnvelope.properties.error.enum` gains `invalid_client` (on top of `invalid_target` and `invalid_scope`, which prerequisite #81 adds) |
| [`.specs/service/specs/00-overview.md`](../../service/specs/00-overview.md) | Narrow Non-goals for opt-in OAuth 2.1 mode; update port-trait count from seven to eight in Detail pages and Crate map; add OAuth 2.1 Authorization Server row to Scope summary |
| [`.specs/service/specs/01-domain-model.md`](../../service/specs/01-domain-model.md) | Add `tx_` and `code_hash` to ID scheme; add `AuthTransaction`, `AuthorizationCode`, `ResolvedClient`, and `TokenEndpointAuthMethod`; extend `TokenResponse`, `AccessTokenClaims`, `AuditEventType`, `SecurityEvent`, `AdminMutationKind`, `OidcProviderConfig`, Relationships, Lifecycles, and Required query patterns |
| [`.specs/service/specs/02-ports-and-adapters.md`](../../service/specs/02-ports-and-adapters.md) | Update intro port-trait count from seven to eight; add `ClientResolver` port trait; extend `SessionRepository` with OAuth 2.1 transaction/code methods and conformance cases; extend `IdentityProvider` with `authorization_url`; update Adapter inventory and `DiscoveryDocument` |
| [`.specs/service/specs/03-service-flows.md`](../../service/specs/03-service-flows.md) | Add OAuth 2.1 authorization, callback, internal consent, and code-exchange flows; extend `refresh` for `oauth21.enabled` and `oauth21.effective_issuer`; extend `build_access_token` and `validate_access_token` for OAuth 2.1 issuer/audience |
| [`.specs/service/specs/04-http-api.md`](../../service/specs/04-http-api.md) | Add conditional public and internal OAuth 2.1 routes, RFC 8414 metadata, `/authorize` error safety, `/callback` cookie semantics, `POST /token` OAuth 2.1 disambiguation, `no_store_layer` middleware group expansion, role wiring, and `invalid_client` error mapping (alongside #81's `invalid_target`/`invalid_scope`), and per-IP throttle coverage of the new public routes |
| [`.specs/service/specs/05-provider-system.md`](../../service/specs/05-provider-system.md) | Update Tiers for Tier 1 `authorization_endpoint` discovery and Tier 2 `AppleProvider` redirect rejection; extend `OidcProvider` behaviour with `authorization_endpoint` resolution and `authorization_url` |
| [`.specs/service/specs/06-configuration.md`](../../service/specs/06-configuration.md) | Add `[oauth21]` and `[oauth21.clients.<name>]` sections, `[providers.<name>].authorization_endpoint`, committed defaults, validation rules, and Defaults summary rows |
| [`.specs/service/specs/07-telemetry-and-audit.md`](../../service/specs/07-telemetry-and-audit.md) | Add OAuth 2.1 credential digests/secrets to Telemetry hygiene; document the five OAuth 2.1 mandatory-channel audit events |
| [`.specs/service/specs/08-persistence.md`](../../service/specs/08-persistence.md) | Add `AUTH_TX` and `AUTH_CODE` storage layouts, atomic transitions, and reaper cleanup across DynamoDB, PostgreSQL, SQLite, LMDB, and Valkey; note logical schema additions |
| [`.specs/service/specs/canonical-types.schema.json`](../../service/specs/canonical-types.schema.json) | Add OAuth 2.1 domain and wire `$defs`; extend `TokenResponse`, `AccessTokenClaims`, `AuditEventType`, and `OidcProviderConfig` |

---

## Proposed changes

### `.specs/canonical-types.schema.json` → `$defs.OAuthErrorEnvelope` (Modify)

> Add `"invalid_client"` (RFC 6749 §5.2; unknown or unverifiable OAuth 2.1 client) to `OAuthErrorEnvelope.properties.error.enum`. Prerequisite #81 already adds `"invalid_target"` (RFC 8707 §2) and `"invalid_scope"` (RFC 6749 §5.2) to the same enum; this change relies on both and does not re-add them. All three map to HTTP `400`, and the enum stays closed at eleven members (`main`'s eight, #81's two, and `invalid_client`).

### `.specs/service/specs/00-overview.md` → Non-goals (Modify)

> Replace the first bullet with:
>
> - Hosting login pages, managing passwords, or rendering interactive consent HTML. Authentication is delegated to upstream OIDC providers, and in the opt-in OAuth 2.1 Authorization Server mode (`[oauth21].enabled = true`), policy checks and interactive consent are delegated to the host application through the internal API. Dynamic Client Registration (RFC 7591) is not supported.

### `.specs/service/specs/00-overview.md` → Detail pages (Modify)

> Update the `02-ports-and-adapters.md` row to:
>
> | [02-ports-and-adapters.md](02-ports-and-adapters.md) | The eight port traits and every adapter that implements them |

### `.specs/service/specs/00-overview.md` → Crate map (Modify)

> Update the `crates/core` row to:
>
> | `crates/core` | Domain types, the eight port traits, `AppService` orchestration, config, errors |

### `.specs/service/specs/00-overview.md` → Scope summary (Modify)

> Add row:
>
> | OAuth 2.1 Authorization Server (`/authorize`, `/callback`, PKCE, RFC 8414/8707/9207) | Yes (opt-in) | `crates/core/src/service/oauth21.rs`; off by default (`oauth21.enabled = false`), delegates login to `[providers.*]` and consent to the host app over `/internal/oauth/transactions/*` |

### `.specs/service/specs/01-domain-model.md` → ID scheme (Modify)

> Add rows:
>
> | AuthTransaction | `AuthTransaction.tx_id` | `tx_` + lowercase ULID | core (`oauth_authorize`) |
> | AuthorizationCode | `AuthorizationCode.code_hash` | SHA-256 hex of the 256-bit opaque authorization code | core (`oauth_approve_transaction`) |

### `.specs/service/specs/01-domain-model.md` → Entities (Add)

> ### AuthTransaction, AuthorizationCode, and ResolvedClient (`domain/oauth21.rs`)
>
> ```rust
> enum TokenEndpointAuthMethod {
>     None,
> }
>
> struct ResolvedClient {
>     client_id: String,
>     client_name: String,
>     client_uri: Option<String>,
>     logo_uri: Option<String>,
>     redirect_uris: Vec<String>,
>     token_endpoint_auth_method: TokenEndpointAuthMethod,
> }
>
> enum AuthTransactionState {
>     PendingUpstream,
>     Exchanging,
>     AwaitingConsent,
> }
>
> struct AuthTransaction {
>     tx_id: String,                          // "tx_" + lowercase ULID
>     state: AuthTransactionState,
>     upstream_provider: String,
>     upstream_state_hash: Secret<String>,    // SHA-256 hex of "<tx_id>.<random>"
>     upstream_nonce_hash: Secret<String>,    // SHA-256 hex of 256-bit upstream OIDC nonce
>     client_id: String,
>     client_name: String,
>     client_uri: Option<String>,
>     logo_uri: Option<String>,
>     redirect_uri: String,                   // exact verified client redirect_uri
>     code_challenge: String,                 // PKCE S256 challenge: 43 base64url characters
>     resource: String,                       // canonical RFC 8707 target URI
>     requested_scopes: Vec<String>,
>     client_state: Option<String>,
>     user_id: Option<String>,                // populated on AwaitingConsent
>     email: Option<String>,                  // populated on AwaitingConsent
>     display_name: Option<String>,           // populated on AwaitingConsent
>     nonce_hash: Option<Secret<String>>,     // SHA-256 hex of browser consent cookie; populated on AwaitingConsent
>     created_at: DateTime<Utc>,
>     expires_at: DateTime<Utc>,
> }
>
> struct AuthorizationCode {
>     code_hash: Secret<String>,              // SHA-256 hex of 256-bit opaque code
>     family_id: String,                      // "fam_..." pre-allocated at /approve
>     user_id: String,
>     client_id: String,
>     client_name: String,                    // snapshotted from AuthTransaction for Session.client_name
>     redirect_uri: String,
>     resource: String,
>     scopes: Vec<String>,                    // approved scopes, deduplicated and lexicographically sorted
>     code_challenge: String,                 // PKCE S256 challenge
>     provider: String,                       // upstream provider name
>     created_at: DateTime<Utc>,
>     expires_at: DateTime<Utc>,              // redemption deadline (created_at + auth_code_ttl)
>     consumed_at: Option<DateTime<Utc>>,     // None until first redemption
>     retain_until: DateTime<Utc>,            // storage/reap deadline; extended on consume for replay detection
> }
> ```
>
> `ResolvedClient` is the normalized client record returned by `ClientResolver`. Static `[oauth21.clients.*]` entries produce it directly; external resolvers implement the same port without altering the authorization flow.
>
> `AuthTransaction` tracks one in-flight browser authorization from `GET /authorize` through `GET /callback` to the host application's consent decision. It snapshots client display metadata (`client_name`, `client_uri`, `logo_uri`) and the verified `redirect_uri` at `/authorize` so the admin plane serving `/internal/oauth/transactions/*` needs no `ClientResolver` or outbound network access. All digest-bearing fields (`upstream_state_hash`, `upstream_nonce_hash`, `nonce_hash`) are `Secret<String>`; `AuthTransaction` hand-implements `Debug` to redact them.
>
> Every OAuth 2.1 digest in this change (`upstream_state_hash`, `upstream_nonce_hash`, `nonce_hash`, `code_hash`) is the lowercase hex SHA-256 of the ASCII bytes of the value's presented string form — the full `<tx_id>.<state_secret>` string, the base64url-no-pad nonce string, and the base64url-no-pad code string — never of the decoded random bytes, so the service hashes exactly what a caller sends back without a decode step that could fail or be malleable.
>
> `AuthorizationCode` represents one single-use OAuth 2.1 authorization code. The raw 256-bit code exists only in memory when `/approve` builds `redirect_to`; storage holds only `code_hash` as `Secret<String>`. `family_id` (`fam_` + lowercase ULID) is pre-allocated at `/approve`, so `session_id_for_family(&family_id)` yields the exact opaque `ses_…` identifier returned by `/approve`, stamped as `sid` on `oauth_client` access JWTs, listed by `GET /internal/users/{id}/sessions`, and accepted by `DELETE /internal/users/{id}/sessions/{sessionId}`. After first redemption, the record is retained with `consumed_at = Some(now)` until `retain_until` so a replay can be detected and the session family named by `family_id` revoked.

### `.specs/service/specs/01-domain-model.md` → Entities → Token types (`domain/token.rs`) (Modify)

> Append to `TokenResponse`: the optional `scope: Option<String>` field introduced by prerequisite #81 (`#[serde(default, skip_serializing_if = "Option::is_none")]`, space-delimited) is also populated on OAuth 2.1 `authorization_code` responses when the approved scope set is non-empty; it stays omitted on `first_party` exchange and refresh responses so existing wire bodies are unchanged.
>
> Append to `AccessTokenClaims`: for OAuth 2.1 `oauth_client` sessions, minted access JWTs set `iss` to the effective OAuth 2.1 issuer (`oauth21.issuer` when configured, else `server.issuer`, trailing slash trimmed), `aud` to the bound RFC 8707 `resource` URI, `sid` to `session_id_for_family(&session.family_id)` (`ses_…`), and include the protocol-owned `client_id` and optional `scope` claims alongside resolved custom claims.

### `.specs/service/specs/01-domain-model.md` → Entities → AuditEvent (`domain/audit.rs`) (Modify)

> Append to `AuditEventType` variants: `OauthAuthorizeStarted` (`oauth_authorize_started`), `OauthConsentApproved` (`oauth_consent_approved`), `OauthConsentDenied` (`oauth_consent_denied`), `OauthCodeExchanged` (`oauth_code_exchanged`), and `OauthCodeReplayDetected` (`oauth_code_replay_detected`). `AuditFailure` gains `OauthCodeReplayDetected` (`oauth_code_replay_detected`).

### `.specs/service/specs/01-domain-model.md` → Entities → SecurityEvent and ClientAddr (`domain/audit.rs`) (Modify)

> `SecurityEvent` gains three public-plane OAuth 2.1 variants:
> - `OauthAuthorizeStarted` → `AuditEventType::OauthAuthorizeStarted`, `AuditSeverity::Info`.
> - `OauthCodeExchanged` → `AuditEventType::OauthCodeExchanged`, `AuditSeverity::Info`.
> - `OauthCodeReplayDetected` → `AuditEventType::OauthCodeReplayDetected`, `AuditSeverity::Warning` (`AuditOutcome::Failure(AuditFailure::OauthCodeReplayDetected)`).
>
> `AdminMutationKind` gains `OauthConsentApproved` (renders as `AuditEventType::OauthConsentApproved`, `AuditSeverity::Notice`) and `OauthConsentDenied` (renders as `AuditEventType::OauthConsentDenied`, `AuditSeverity::Notice`). Both carry the authenticated `OperatorPrincipal` on `/internal/oauth/transactions/{txId}/{approve,deny}` and the subject `user_id` as `actor`.

### `.specs/service/specs/01-domain-model.md` → Entities → OidcProviderConfig (`domain/provider.rs`) (Modify)

> Add optional `authorization_endpoint: Option<HttpsUrl>` alongside `jwks_uri`, `token_endpoint`, and `revocation_endpoint` (discovered from the issuer's `.well-known/openid-configuration` when absent, and pinned against `endpoint_origins`).

### `.specs/service/specs/01-domain-model.md` → Relationships (Modify)

> Append:
>
> ```
> AuthTransaction (AwaitingConsent) ──► User          (AuthTransaction.user_id → User.id)
> AuthTransaction ──approve (atomic)──► AuthorizationCode (pre-allocates Session.family_id)
> AuthorizationCode ──redeem (atomic)─► Session       (oauth_client family with code.family_id)
> ```

### `.specs/service/specs/01-domain-model.md` → Lifecycles (Add)

> ### OAuth 2.1 transaction and authorization code

> ```
>   GET /authorize             GET /callback (CAS)         upstream verified (CAS)
>        │                            │                              │
>        ▼                            ▼                              ▼
> ┌─────────────────┐         ┌────────────┐                ┌─────────────────┐
> │ PendingUpstream │ ──────► │ Exchanging │ ─────────────► │ AwaitingConsent │
> └────────┬────────┘         └─────┬──────┘                └────┬───────┬────┘
>          │ TTL                    │ error / policy deny        │       │
>          ▼                        ▼                            │       │
>       (reaped)                 (deleted)                       │       │
>                                                                │       │
>                                        POST /deny (CAS)        │       │ POST /approve (atomic)
>                                    ┌───────────────────────────┘       │
>                                    ▼                                   ▼
>                                (deleted)                      ┌───────────────────┐
>                                                               │ AuthorizationCode │
>                                                               │ consumed_at=None  │
>                                                               └─────────┬─────────┘
>                                                                         │ POST /token (CAS)
>                                                                         ▼
>                                                               ┌───────────────────┐
>                                                               │ AuthorizationCode │  replay before retain_until:
>                                                               │ consumed_at=Some  │  revoke_family(family_id) +
>                                                               │ (until retain)    │  oauth_code_replay_detected
>                                                               └───────────────────┘
> ```
>
> Every state transition is a strongly consistent compare-and-swap conditioned on the expected state, digest match, and `expires_at > now`. A nonce mismatch on `/approve` or `/deny` leaves the `AwaitingConsent` transaction intact so a forged submission cannot cancel a victim's legitimate consent flow. A transaction abandoned in any state — including one left in `Exchanging` by a process that died mid-callback, and an `AwaitingConsent` transaction the user never decides — is unreachable once `expires_at` passes and is removed by the reaper; no state has an unbounded lifetime. An unredeemed `AuthorizationCode` likewise becomes unredeemable at `expires_at` and is reaped at `retain_until`.

### `.specs/service/specs/01-domain-model.md` → Required query patterns (Modify)

> Add rows:
>
> | Resolve an OAuth 2.1 client by `client_id` | `ClientResolver::resolve(client_id)` |
> | Persist a new OAuth 2.1 transaction | `SessionRepository::put_auth_transaction` |
> | Atomically claim a `PendingUpstream` transaction for callback | `SessionRepository::claim_auth_transaction_for_callback` |
> | Transition an `Exchanging` transaction to `AwaitingConsent` | `SessionRepository::set_auth_transaction_awaiting_consent` |
> | Read an `AwaitingConsent` transaction for consent UI | `SessionRepository::get_auth_transaction` |
> | Atomically consume a transaction and store an `AuthorizationCode` | `SessionRepository::approve_auth_transaction` |
> | Atomically consume a transaction on denial | `SessionRepository::deny_auth_transaction` |
> | Remove an aborted `Exchanging` transaction | `SessionRepository::delete_auth_transaction` |
> | Atomically consume or detect replay of an `AuthorizationCode` | `SessionRepository::consume_authorization_code` |

### `.specs/service/specs/02-ports-and-adapters.md` → intro paragraph (Modify)

> Replace "The core declares seven port traits in `crates/core/src/ports/`." with:
>
> The core declares eight port traits in `crates/core/src/ports/`.

### `.specs/service/specs/02-ports-and-adapters.md` → Port traits → SessionRepository (`ports/repository.rs`) (Modify)

> Append the OAuth 2.1 transaction and authorization-code methods to `SessionRepository`:
>
> ```rust
> async fn put_auth_transaction(&self, tx: &AuthTransaction) -> Result<()>;
> async fn claim_auth_transaction_for_callback(
>     &self,
>     tx_id: &str,
>     upstream_state_hash: &Secret<String>,
>     now: DateTime<Utc>,
> ) -> Result<Option<AuthTransaction>>;
> async fn set_auth_transaction_awaiting_consent(
>     &self,
>     tx_id: &str,
>     user_id: &str,
>     email: Option<&str>,
>     display_name: Option<&str>,
>     nonce_hash: &Secret<String>,
>     expires_at: DateTime<Utc>,
>     now: DateTime<Utc>,
> ) -> Result<bool>;
> async fn get_auth_transaction(&self, tx_id: &str, now: DateTime<Utc>) -> Result<Option<AuthTransaction>>;
> async fn approve_auth_transaction(
>     &self,
>     tx_id: &str,
>     nonce_hash: &Secret<String>,
>     code: &AuthorizationCode,
>     now: DateTime<Utc>,
> ) -> Result<AuthTxDecisionResult>;
> async fn deny_auth_transaction(
>     &self,
>     tx_id: &str,
>     nonce_hash: &Secret<String>,
>     now: DateTime<Utc>,
> ) -> Result<AuthTxDecisionResult>;
> async fn delete_auth_transaction(&self, tx_id: &str) -> Result<()>;
> async fn consume_authorization_code(
>     &self,
>     code_hash: &Secret<String>,
>     now: DateTime<Utc>,
>     retain_until: DateTime<Utc>,
> ) -> Result<AuthCodeConsumeResult>;
> ```
>
> ```rust
> pub enum AuthTxDecisionResult {
>     Applied(AuthTransaction),
>     NonceMismatch,
>     NotFoundOrExpired,
> }
>
> pub enum AuthCodeConsumeResult {
>     Consumed(AuthorizationCode),
>     AlreadyConsumed {
>         family_id: String,
>         user_id: String,
>         client_id: String,
>         resource: String,
>         scopes: Vec<String>,
>     },
>     NotFoundOrExpired,
> }
> ```
>
> Every OAuth 2.1 transaction and authorization-code operation is strongly consistent with the most recent write and evaluates `expires_at` / `retain_until` against `now` directly, so correctness never depends on the reaper having swept expired rows. Digest parameters (`upstream_state_hash`, `nonce_hash`, `code_hash`) are `&Secret<String>`, preserving the compile-time span-redaction guarantee. `approve_auth_transaction` deletes `tx_id` and inserts `code` as one atomic unit; `consume_authorization_code` atomically transitions `consumed_at` from `None` to `Some(now)` and extends `retain_until`, returning `AlreadyConsumed` on any subsequent call until `retain_until`. `cleanup_expired_sessions` also reaps expired `AuthTransaction` rows (`expires_at < now`) and expired `AuthorizationCode` rows (`retain_until < now`), and its returned count includes them.

### `.specs/service/specs/02-ports-and-adapters.md` → Session-store conformance suite (Modify)

> Append conformance cases every adapter (DynamoDB, Postgres, SQLite, LMDB, Valkey) and `MockRepository` must pass:
> - `claim_auth_transaction_for_callback` succeeds once under concurrent calls with the matching `upstream_state_hash` and returns `None` on mismatch, expiry, or second call;
> - `put_auth_transaction` rejects a duplicate `tx_id` with `Error::StoreError` rather than overwriting, and `approve_auth_transaction` fails without consuming the transaction when `code.code_hash` already exists;
> - `set_auth_transaction_awaiting_consent` returns `true` exactly once for an unexpired `Exchanging` transaction and `false` — writing nothing — for a transaction that is absent, expired, or in any other state;
> - `get_auth_transaction` returns `Some` only in `AwaitingConsent` before `expires_at` (never in `PendingUpstream` or `Exchanging`);
> - `approve_auth_transaction` and `deny_auth_transaction` return `NonceMismatch` without mutating the transaction or writing a code when `nonce_hash` disagrees;
> - concurrent `approve_auth_transaction` calls on one transaction produce exactly one `Applied` and store one `AuthorizationCode`;
> - `consume_authorization_code` returns `Consumed` exactly once under concurrent calls, returns `AlreadyConsumed` with the code's `family_id` on subsequent calls before `retain_until`, and returns `NotFoundOrExpired` for unconsumed codes past `expires_at`;
> - `cleanup_expired_sessions` reclaims expired `AuthTransaction` rows and `AuthorizationCode` rows past `retain_until` without removing live or replay-retained rows.

### `.specs/service/specs/02-ports-and-adapters.md` → Port traits → IdentityProvider (`ports/identity_provider.rs`) (Modify)

> Add one method to `IdentityProvider`:
>
> ```rust
> fn authorization_url(&self, redirect_uri: &str, state: &str, nonce: &str) -> Result<String>;
> ```
>
> Builds the upstream provider's authorization redirect URL with `response_type=code`, `client_id`, `redirect_uri`, configured `scopes`, `state`, `nonce`, and any provider `additional_params`. Returns `Error::ConfigError` for providers that do not support browser `GET /callback` redirects (such as Apple, which requires `response_mode=form_post` for email/name scopes).

### `.specs/service/specs/02-ports-and-adapters.md` → Port traits (Add)

> ### ClientResolver (`ports/client_resolver.rs`)
>
> The eighth port trait in `crates/core/src/ports/`. Resolves an OAuth 2.1 `client_id` to its verified client metadata:
>
> ```rust
> #[async_trait]
> pub trait ClientResolver: Send + Sync {
>     async fn resolve(&self, client_id: &str) -> Result<Option<ResolvedClient>>;
> }
> ```
>
> `Ok(Some(client))` reports a registered or verified client; `Ok(None)` reports an unknown `client_id`. `Err(_)` is reserved for dynamic resolvers whose remote metadata is malformed, refused, or unreachable ; the static resolver never errors. The port does not enumerate the error variants: each dynamic resolver owns its own typed variant (change #83 adds `Error::CimdRejected` for its CIMD resolver, which `oauth_authorize` intercepts, audits, and returns as `InvalidClient`). `oauth_authorize` treats every resolver error as a non-redirecting failure. `StaticClientResolver` serves `[oauth21.clients.*]` in O(1) from a startup-validated map; `NoopClientResolver` always returns `Ok(None)` and is wired when `oauth21.enabled = false` or `server.role = "admin"`.

### `.specs/service/specs/02-ports-and-adapters.md` → Adapter inventory (Modify)

> Update the five storage adapter rows to reflect OAuth 2.1 transaction and authorization-code storage under `SessionRepository` (see [08-persistence.md](08-persistence.md)):
> - DynamoDB: also stores `AUTH_TX#` and `AUTH_CODE#` items;
> - Postgres and SQLite: add `oauth_auth_transactions` and `oauth_auth_codes` tables (six tables total);
> - LMDB: expands from five to seven DBs, adding `oauth_auth_tx` and `oauth_auth_codes`;
> - Valkey/Redis: adds `{prefix}oauth_tx:{tx_id}` and `{prefix}oauth_code:{code_hash}` JSON keys with Lua conditional transitions.
>
> Add rows:
>
> | ClientResolver | Static clients | `adapters/static_clients` | O(1) lookup over validated `[oauth21.clients.*]` config |
> | ClientResolver | Noop | `adapters/noop` | always `Ok(None)`; used when `oauth21.enabled = false` or in `admin`-only role |

### `.specs/service/specs/02-ports-and-adapters.md` → Shared OIDC utilities (`adapters/shared`) (Modify)

> In the `discovery::discover` bullet: `DiscoveryDocument` gains optional `authorization_endpoint: Option<HttpsUrl>`. When present in the upstream discovery document, `authorization_endpoint` passes through the same `check_pinned_origin` check and `parse_discovered_endpoint` validation as `token_endpoint`, `jwks_uri`, and `revocation_endpoint`.

### `.specs/service/specs/03-service-flows.md` → intro paragraph (Modify)

> Append `client_resolver` to `AppService`'s held ports and add `oauth21` to the flow file list (`crates/core/src/service/{exchange,refresh,revoke,oauth21,user_admin,claims,maintenance}.rs`).

### `.specs/service/specs/03-service-flows.md` → Revocation (`revoke.rs`) (Add)

> Append a new top-level section immediately after `## Revocation (revoke.rs)`:
>
> ## OAuth 2.1 authorization server flows (`oauth21.rs`)
>
> Active only when `oauth21.enabled = true`. `AppService` holds `client_resolver: Box<dyn ClientResolver>` alongside its seven other ports. All OAuth 2.1 client redirects append query parameters using standard URL query encoding (preserving any existing query parameters on the verified `redirect_uri`).
>
> ### 1. Start authorization (`oauth_authorize`)
>
> Invoked by `GET /authorize`. Validation runs in two phases with different error surfaces so an unverified `redirect_uri` is never a redirect target (steps 1 and 2); steps 3 and 4 run only once both phases pass. Every recognised parameter (`client_id`, `redirect_uri`, `response_type`, `state`, `code_challenge`, `code_challenge_method`, `resource`, `scope`) may appear at most once (RFC 6749 §3.1): a duplicated `client_id` or `redirect_uri` fails phase 1 with a direct `400 invalid_request`, and any other duplicated recognised parameter fails phase 2 (`invalid_target` for `resource`, `invalid_request` otherwise). Unrecognised parameters (for example `nonce`, `prompt`, `request`, `request_uri`) are ignored and never forwarded upstream.
>
> 1. **Client and redirect verification (direct error response on failure — never redirect)** — require non-empty `client_id` and `redirect_uri`, each at most 2048 bytes (longer → direct `400 invalid_request` before any resolver call). Call `client_resolver.resolve(&client_id)`. A missing `client_id` or an `Ok(None)` resolution returns `Error::InvalidClient` (HTTP `400 invalid_client`); a missing `redirect_uri`, or one that does not equal an entry in `client.redirect_uris` by exact, case-sensitive, byte-for-byte string comparison (no percent-decoding, case folding, default-port, trailing-slash, or path normalization on either side), returns `Error::InvalidRequest` (HTTP `400 invalid_request`); a resolver `Err(_)` is returned directly through its own error mapping (the static resolver raises none; change #83 intercepts its `CimdRejected` here and returns `InvalidClient`). The exact-string comparison and its `InvalidRequest` outcome are the rule for every client this change can resolve, which is static `[oauth21.clients.*]` clients only; change #83 scopes that rule to static clients and substitutes its own `redirect_uri` verification (RFC 8252 §7.3 loopback-port flexibility, `InvalidClient` on mismatch) for CIMD-resolved clients, without changing `ResolvedClient` or this step's ordering. None of these failures ever redirects, and none persists a transaction or emits `OauthAuthorizeStarted`.
> 2. **Request parameter validation (redirect to verified `redirect_uri` with `error`, optional valid `state`, and RFC 9207 `iss` on failure)**:
>    - `state`, when present, is bounded to 1024 bytes with no ASCII control characters (otherwise → `invalid_request` redirect **without** echoing the rejected `state`).
>    - `response_type` must equal `"code"` (missing → `invalid_request`; other value → `unsupported_response_type`).
>    - `code_challenge_method` must be present and equal `"S256"` (`plain`, any other value, or absence → `invalid_request`; there is no default to `plain`). `code_challenge` must be present and be exactly 43 characters from `[A-Za-z0-9_-]` — the unpadded base64url encoding of a SHA-256 digest, the only form an `S256` challenge can take (RFC 7636 §4.2) — otherwise → `invalid_request`.
>    - `resource` (RFC 8707 §2) must be present exactly once and equal a configured `[oauth21.resources.*].uri` verbatim (absent, duplicated, or unmatched → `invalid_target`).
>    - `scope`, when present, splits on ASCII space into non-empty tokens; every token must belong to the matched resource's configured `scopes` list (empty string or unknown token → `invalid_scope`), and duplicates are removed. When omitted, `requested_scopes` is empty.
> 3. **Persist transaction** — mint `tx_id` (`tx_` + lowercase ULID), 32 random bytes base64url-no-pad for the state secret, and 32 random bytes base64url-no-pad for `upstream_nonce`. Form `upstream_state` by joining `tx_id` and `state_secret` with `.` (`<tx_id>.<state_secret>`). Store `AuthTransaction` in state `PendingUpstream` with `upstream_state_hash = SHA-256(upstream_state)`, `upstream_nonce_hash = SHA-256(upstream_nonce)`, client metadata snapshot, verified `redirect_uri`, `code_challenge`, `resource`, `requested_scopes`, `client_state`, and `expires_at = now + oauth21.tx_ttl`.
> 4. **Audit and redirect** — build the upstream redirect URL through `provider.authorization_url(&oauth21.upstream_redirect_uri, &upstream_state, &upstream_nonce)`; an error here deletes the transaction and redirects to the verified `redirect_uri` with `error=server_error`, optional `state`, and `iss`. Then emit `SecurityEvent::OauthAuthorizeStarted` (`Info`, mandatory channel, `actor = None`, `provider = Some(upstream_provider)`, `detail = { client_id, audience: resource, scopes: requested_scopes }`). Under `audit.durability = "enforce"`, a failed emit deletes the transaction and returns the error directly. Otherwise return `302 Found` to the upstream URL.
>
> `GET /authorize` is unauthenticated and each valid request writes one `AuthTransaction` row and one mandatory audit event, so the route sits behind the same per-IP throttle, access log, and concurrency guard as every other public route ([04-http-api.md](04-http-api.md) → Middleware stack); a throttled request returns `429 slow_down` before any resolver call or store write. Phase-2 failures write nothing and emit no audit event.
>
> ### 2. Upstream callback (`oauth_callback`)
>
> Invoked by `GET /callback`.
>
> 1. **Parse and claim** — require exactly one `state` of at most 128 bytes; split at the first `.` into `(tx_id, _)` and validate `tx_id` format (`tx_` + 26 lowercase Crockford characters). Missing, duplicated, oversized, or malformed `state` returns a direct `400 invalid_request` without a store read. Compute `upstream_state_hash = SHA-256(state)`. Call `session_repo.claim_auth_transaction_for_callback(tx_id, &upstream_state_hash, now)` (atomic `PendingUpstream → Exchanging` CAS). `None` (unknown, expired, already claimed, or hash mismatch — indistinguishable to the caller, and a mismatch leaves the stored transaction untouched) returns a direct `400 invalid_request`. From this point the client redirect target is `tx.redirect_uri` and the echoed `state` is `tx.client_state`, both read from the claimed transaction and never from the callback request.
> 2. **Handle upstream error** — if the callback carries `error` (for example, the user cancelled login at the upstream IdP), call `delete_auth_transaction(tx_id)`, emit the mandatory `SecurityEvent::ProviderRejected`, and redirect `302` to `<client_redirect_uri>` with `error=access_denied` when the upstream value is exactly `access_denied` and `error=server_error` for every other upstream value (the upstream `error`, `error_description`, and `error_uri` are never forwarded), optional `state`, and `iss=<effective_issuer>`. An `error` parameter takes precedence over any `code` on the same request.
> 3. **Redeem upstream code and verify identity** — require `code`. Consume one unit of the per-provider rate budget. Call `provider.exchange_code(&code, &oauth21.upstream_redirect_uri)` then `provider.validate_id_token(&tokens.id_token)`. Consume one unit of the per-subject rate budget. On missing `code`, rate-limit denial, or upstream exchange/validation failure, delete the `Exchanging` transaction, emit the corresponding mandatory security event (`AuthenticationFailed`, `ThrottleExceeded`, or `ProviderRejected`), and redirect `302` to `<client_redirect_uri>` with `error=temporarily_unavailable` (on throttle) or `error=server_error` (otherwise), optional `state`, and `iss=<effective_issuer>`.
> 4. **Bind assertion and verify upstream nonce** — run `service::assertion::bind` (lifetime ceiling, `azp`, `at_hash`, and single-use assertion marker) and verify that `claims.raw_claims["nonce"]` is a string whose SHA-256 hex equals `tx.upstream_nonce_hash` in constant time (`subtle`). Any failure deletes the `Exchanging` transaction, audits `SecurityEvent::AuthenticationFailed` (`ValidationFailed`) on the mandatory channel, and redirects `302` to `<client_redirect_uri>` with `error=server_error`, optional `state`, and `iss=<effective_issuer>`.
> 5. **Enforce registration policy and user lifecycle** — run the same user lookup, `email_verified == Some(true)` check, `registration.domain_allowlist` check, `registration.mode` gate, `UserStatus::Suspended` check, and JIT `create_user` with `Conflict` race retry as `AppService::exchange` step 4 (emitting `UserCreated` + best-effort `notify_user_created` on creation). If suspended or denied by policy, delete the `Exchanging` transaction, emit the mandatory `PrincipalSuspended` or `RegistrationDenied` event, and redirect `302` to `<client_redirect_uri>` with `error=access_denied`, optional `state`, and `iss=<effective_issuer>`.
> 6. **Bind browser consent cookie and transition** — mint 32 random bytes base64url-no-pad as `tx_nonce` (`Secret<String>`) and compute `nonce_hash = SHA-256(tx_nonce)`. Call `set_auth_transaction_awaiting_consent(tx_id, &user.id, user.email.as_deref(), user.display_name.as_deref(), &nonce_hash, now + oauth21.tx_ttl, now)`. A `false` return (the transaction expired or was reaped while the upstream exchange ran) sets no cookie, calls `delete_auth_transaction(tx_id)`, and redirects `302` to `<client_redirect_uri>` with `error=server_error`, optional `state`, and `iss=<effective_issuer>`. On `true`, return `tx_id`, `tx_nonce`, `oauth21.effective_consent_cookie_path()`, and `oauth21.consent_url` so the HTTP handler sets the consent cookie with `Path=<consent_cookie_path>` (configured `oauth21.consent_cookie_path` or, when omitted, the URL path component of `oauth21.consent_url`) and redirects `302` to `<consent_url>?tx=<tx_id>`.
>
> ### 3. Internal consent seam (`oauth_get_transaction`, `oauth_approve_transaction`, `oauth_deny_transaction`)
>
> Invoked by `/internal/oauth/transactions/{txId}*` behind operator auth. No silent approval path exists: an `AuthorizationCode` is minted only by an authenticated `POST .../approve` call carrying the browser's `tx_nonce`.
>
> - **`oauth_get_transaction(tx_id)`** — calls `get_auth_transaction(tx_id, now)`. Absent, expired, or not in `AwaitingConsent` → `NotFound`. Returns the `OAuthTransactionDetailsResponse` view (`tx_id`, `user_id`, `email`, `display_name`, `client_id`, `client_name`, `client_uri`, `logo_uri`, `resource`, `requested_scopes`, `nonce_hash`, `expires_at`). Read-only; not audited.
> - **`oauth_approve_transaction(operator, tx_id, request: OAuthApproveRequest)`** — loads `tx` via `get_auth_transaction(tx_id, now)` (`NotFound` if absent, expired, or not in `AwaitingConsent`), looks up the configured `[oauth21.resources.*]` profile for `tx.resource` (a profile removed from configuration since `/authorize` fails closed with `InvalidTarget`, leaving the transaction to expire), and validates `request.approved_scopes` against `resource.scopes` (`approved_scopes ⊆ resource.scopes`; at most 64 entries; deduplicated and sorted lexicographically to match the canonical `Session.scopes` order; unknown scope → `InvalidRequest`; an empty array is accepted and yields a zero-scope grant). `approved_scopes` is bounded by the resource profile, not by `tx.requested_scopes`: the host application is the policy authority and may narrow the request or grant resource scopes the client did not name (for example when `scope` was omitted at `/authorize`), and the client learns the granted set from `TokenResponse.scope` (RFC 6749 §3.3). Computes `nonce_hash = SHA-256(request.nonce)` (verified in constant time inside the transaction check). Pre-allocates `family_id = new_family_id()` and derives `session_id = session_id_for_family(&family_id)`. Mints a 32-byte base64url-no-pad raw authorization `code` (`Secret<String>`) and constructs `AuthorizationCode` with `code_hash = SHA-256(code)`, `expires_at = now + oauth21.auth_code_ttl`, `retain_until = expires_at`, `consumed_at = None`. Calls `approve_auth_transaction(tx_id, &nonce_hash, &auth_code, now)`:
>   - `NotFoundOrExpired` → `NotFound`;
>   - `NonceMismatch` → `AccessDenied` (transaction preserved);
>   - `Applied(tx)` → emit operator-attributed `AdminMutationKind::OauthConsentApproved` (`Notice`, mandatory channel, `actor = Some(user_id)`, `detail = { client_id, audience: resource, scopes: approved_scopes, session_id }`), and return `OAuthApproveResponse { session_id, redirect_to }` where `redirect_to` appends `code`, optional `state`, and `iss=<effective_issuer>` (RFC 9207) to `tx.redirect_uri`. Under `audit.durability = "enforce"`, a failed emit returns the error and discards the raw `code` without ever returning it; the stored `AuthorizationCode` is then unredeemable (its preimage no longer exists) and is reaped at `retain_until`, so no unaudited approval can produce a session.
> - **`oauth_deny_transaction(operator, tx_id, request: OAuthDenyRequest)`** — validates `request.error` against `{ access_denied, invalid_scope, server_error, temporarily_unavailable }` (default `access_denied`) and bounds `request.error_description` (at most 256 characters from the RFC 6749 §4.1.2.1 set `%x20-21 / %x23-5B / %x5D-7E`, that is printable ASCII excluding `"` and `\`; invalid → `InvalidRequest`). Computes `nonce_hash = SHA-256(request.nonce)` and calls `deny_auth_transaction(tx_id, &nonce_hash, now)`:
>   - `NotFoundOrExpired` → `NotFound`;
>   - `NonceMismatch` → `AccessDenied` (transaction preserved);
>   - `Applied(tx)` → emit operator-attributed `AdminMutationKind::OauthConsentDenied` (`Notice`, mandatory channel, `actor = Some(user_id)`, `detail = { client_id, audience: resource, scopes: tx.requested_scopes, error }`), and return `OAuthDenyResponse { redirect_to }` appending `error`, optional `error_description`, optional `state`, and `iss=<effective_issuer>` (RFC 9207) to `tx.redirect_uri`. Under `audit.durability = "enforce"`, a failed emit returns the error; the transaction is already consumed, so the flow ends without a redirect and the client's request times out on its side.
>
> Both decision routes compare digests, never raw nonces, and the only caller-visible distinction is `403` (transaction exists, wrong nonce) versus `404`; neither response reveals `nonce_hash`, and the `tx_id` in the path is not a credential — possession of the operator credential plus the browser's cookie value is what authorizes a decision.
>
> ### 4. Authorization code redemption (`oauth_exchange_code`)
>
> Invoked by `POST /token` with OAuth 2.1 `grant_type=authorization_code` (`code`, `code_verifier`, `redirect_uri`, `client_id`, `resource`). Every OAuth 2.1 client is a public client (`token_endpoint_auth_method = "none"`): the request is identified by `client_id` and proven by the PKCE `code_verifier`, no client secret or assertion is accepted, and an `Authorization` header on the request is ignored. `ClientResolver` is not consulted here — `client_id` and `redirect_uri` are verified against the values bound into the `AuthorizationCode` at approval.
>
> 1. Resolve the configured `[oauth21.resources.*]` profile matching `resource` verbatim (unknown → `InvalidTarget`). Validate `code_verifier` syntax (43–128 characters from `[A-Za-z0-9._~-]`, RFC 7636 §4.1; malformed → `InvalidGrant`).
> 2. Compute `code_hash = SHA-256(code)`, `refresh_ttl = resource.effective_refresh_token_ttl(&config.token)`, and `retain_until = RetiredRefreshToken::retention_deadline(now, token.refresh_reuse_retention, now + refresh_ttl)`. Call `session_repo.consume_authorization_code(&code_hash, now, retain_until)`:
>    - **`NotFoundOrExpired`** → audit `SecurityEvent::AuthenticationFailed` (`ValidationFailed`) and return `InvalidGrant`.
>    - **`AlreadyConsumed { family_id, user_id, client_id, resource, scopes }`** → **replay detected**: call `let sessions_revoked = session_repo.revoke_family(&family_id)?` first (so an enforce-mode audit failure cannot leave the family alive), emit `SecurityEvent::OauthCodeReplayDetected` (`Warning`, mandatory channel, `AuditOutcome::Failure(AuditFailure::OauthCodeReplayDetected)`, `actor = Some(user_id)`, `detail = { client_id, audience: resource, scopes, session_id: session_id_for_family(&family_id), sessions_revoked }`), and return `InvalidGrant` (indistinguishable from any other invalid code).
>    - **`Consumed(auth_code)`** → continue.
> 3. Verify `auth_code.client_id == client_id`, `auth_code.redirect_uri == redirect_uri`, `auth_code.resource == resource`, and `base64url_no_pad(SHA-256(code_verifier)) == auth_code.code_challenge` in constant time (`subtle`). Any mismatch audits `SecurityEvent::AuthenticationFailed` and returns `InvalidGrant` (the code stays consumed, so a failed redemption burns the code and no session is created; a later presentation of the same code takes the `AlreadyConsumed` arm, where `revoke_family` finds no family and reports `sessions_revoked = 0`).
> 4. Load `user = user_repo.get_user_by_id(&auth_code.user_id)`: missing or `Deleted` → audit `SecurityEvent::AuthenticationFailed` and return `InvalidGrant`; `Suspended` → audit `SecurityEvent::PrincipalSuspended` and return `UserSuspended`.
> 5. Mint a 32-byte opaque refresh token and store the generation-0 `oauth_client` `Session` using `family_id = auth_code.family_id`, `expires_at = now + refresh_ttl`, `session_kind = SessionKind::OauthClient`, `provider = auth_code.provider`, `audience = auth_code.resource`, `client_id = Some(auth_code.client_id)`, `client_name = Some(auth_code.client_name)`, `scopes = auth_code.scopes`, and request `ip_address` (from `client_addr.audit_address()`) / `user_agent` / `device_id` / `location`.
> 6. Let `effective_scopes = auth_code.scopes ∩ resource.scopes` (equal to `auth_code.scopes` unless the profile was narrowed in the seconds since approval; #81's `build_access_token` fails closed on any scope outside the profile, so the intersection is taken here rather than letting a config change burn the code). Sign the access JWT via `build_access_token(&user, &session, &effective_scopes)`, stamping `iss = oauth21.effective_issuer`, `aud = auth_code.resource`, `sid = session_id_for_family(&auth_code.family_id)`, `client_id = auth_code.client_id`, `scope = effective_scopes.join(" ")` (omitted when empty), and resolved custom claims, using `resource.effective_access_token_ttl(&config.token)`.
> 7. Emit `SecurityEvent::OauthCodeExchanged` (`Info`, mandatory channel, `actor = Some(user.id)`, `provider = Some(auth_code.provider)`, `detail = { client_id, audience: auth_code.resource, scopes: auth_code.scopes, session_id: session_id_for_family(&auth_code.family_id) }`). Under `audit.durability = "enforce"`, a failed emit revokes the newly stored family before returning the error.
> 8. Respond `TokenResponse { access_token, refresh_token: Some(opaque), token_type: "Bearer", expires_in, scope: (!effective_scopes.is_empty()).then(|| effective_scopes.join(" ")) }`.

### `.specs/service/specs/03-service-flows.md` → Token refresh (`refresh.rs`) (Modify)

> Extend prerequisite #81's step 5 (audience, client, resource, and scope binding, where `family_audience = session.effective_audience(config.token.audience.as_str())`, evaluated ahead of user lookup and replacement minting). #81 already defines the `client_id`, resource-profile, `resource`, and `scope` checks restated below; this change adds only the `oauth21.enabled` gate (first bullet) and the `iss` selection (last bullet):
>
> When the resolved live `Session` is an `oauth_client` session:
> - `oauth21.enabled` must be `true`; otherwise emit the same mandatory `SecurityEvent::AuthenticationFailed` (rendered as `ValidationFailed`) as #81's other binding failures and reject with `InvalidToken` (the refresh flow's existing refusal for an unusable refresh token) without rotating or revoking, so disabling the authorization server stops `oauth_client` families from refreshing while leaving them in place for a later re-enable.
> - `request.client_id` must be present and equal `session.client_id` (mismatch or absence → `InvalidGrant`).
> - The configured `[oauth21.resources.*]` profile whose `uri == family_audience` must still exist (removed profile → `InvalidTarget`).
> - `request.resource`, when present, must equal `family_audience` (RFC 8707 §2.2 access token request; mismatch → `InvalidTarget`). When absent, the session's bound `family_audience` is reused.
> - Scopes follow #81's live-ceiling rule: `grantable_scopes = session.scopes ∩ resource.scopes`, so a scope the operator has since removed from the resource profile is no longer mintable even though the family still stores it. `request.scope`, when present, must parse as valid RFC 6749 §3.3 tokens forming a subset of `grantable_scopes` (RFC 6749 §6, OAuth 2.1 §4.3.1; malformed, empty, or any scope outside `grantable_scopes` — including a scope still stored on the family but removed from the profile — → `InvalidScope`). The minted access token carries the deduplicated, lexicographically sorted requested subset, or `grantable_scopes` when `request.scope` is absent, while the rotated `Session` retains the family's originally approved `scopes` unchanged.
> - The replacement access JWT is minted via `build_access_token` with `iss = oauth21.effective_issuer`, `aud = family_audience`, `sid = session_id_for_family(&session.family_id)`, `client_id = session.client_id`, `scope = effective_scopes.join(" ")` (omitted when empty), and `TokenResponse.scope` populated accordingly.
>
> When the resolved live `Session` is a `first_party` session, a supplied `request.client_id` is rejected with `InvalidGrant`, a supplied `request.resource` differing from `family_audience` is rejected with `InvalidTarget`, and any supplied `request.scope` is rejected with `InvalidScope`, so OAuth 2.1 client requests cannot redeem first-party refresh tokens.

### `.specs/service/specs/03-service-flows.md` → Build access token (`service/mod.rs::build_access_token`) (Modify)

> In step 1–2, select `iss` alongside `aud`, `ttl`, `sid`, `client_id`, and `scope` from `session.session_kind`:
> - `SessionKind::FirstParty` → `iss = server.issuer`, `aud = config.token.audience`, `ttl = config.token.access_token_ttl`, `sid = session.family_id`, `client_id = None`, `scope = None`.
> - `SessionKind::OauthClient` → `iss = oauth21.effective_issuer` (`oauth21.issuer` when configured, else `server.issuer`, trailing slash trimmed), `aud = resource.uri`, `ttl = resource.effective_access_token_ttl(&config.token)`, `sid = session_id_for_family(&session.family_id)`, `client_id = session.client_id`, `scope = (!effective_scopes.is_empty()).then(|| effective_scopes.join(" "))`.

### `.specs/service/specs/03-service-flows.md` → Validate access token (`service/mod.rs::validate_access_token`) (Modify)

> In step 5, accept either:
> - `iss == server.issuer` and `aud == token.audience` (first-party access tokens), or
> - when `oauth21.enabled = true`, `iss == oauth21.effective_issuer` and `aud` matching a configured `[oauth21.resources.*].uri` (OAuth 2.1 access tokens).
>
> This keeps `POST /revoke` with `token_type_hint=access_token` functional for OAuth 2.1 access tokens without accepting tokens minted for unconfigured audiences or mismatched issuer/audience pairs.

### `.specs/service/specs/04-http-api.md` → Routes → Public (mounted for roles `exchange` and `all`) (Modify)

> Add rows (all three mounted **only** when `oauth21.enabled = true`; absent and returning `404` when `oauth21.enabled = false`). Like every public route they sit behind the per-IP throttle, access log, and concurrency guard described under Middleware stack:
>
> | GET | `/.well-known/oauth-authorization-server` | `oauth_metadata` | RFC 8414 Authorization Server metadata (`Cache-Control: public, max-age=300`); mounted only when `oauth21.enabled = true` |
> | GET | `/authorize` | `oauth_authorize` | OAuth 2.1 authorization entry: validates client, `redirect_uri`, PKCE `S256`, RFC 8707 `resource`, and `scope`, persists `AUTH_TX`, and redirects `302` to upstream IdP; mounted inside `no_store_layer` only when `oauth21.enabled = true` |
> | GET | `/callback` | `oauth_callback` | Upstream OIDC callback: redeems upstream `code`, verifies `id_token` + `nonce`, enforces registration policy, sets browser-binding consent cookie, and redirects `302` to `consent_url`; mounted inside `no_store_layer` only when `oauth21.enabled = true` |

### `.specs/service/specs/04-http-api.md` → Routes → Internal (mounted for roles `admin` and `all` only when `internal_api.enabled = true`, behind Bearer auth) (Modify)

> Add rows (all three mounted **only** when `internal_api.enabled = true` **and** `oauth21.enabled = true`; absent and returning `404` when `oauth21.enabled = false`):
>
> | GET | `/internal/oauth/transactions/{txId}` | return `AwaitingConsent` transaction details for the host app consent UI (`OAuthTransactionDetailsResponse`); `404` if unknown, expired, or not in `AwaitingConsent` |
> | POST | `/internal/oauth/transactions/{txId}/approve` | accept `OAuthApproveRequest`, verify consent cookie `nonce` and `approved_scopes`, pre-allocate `ses_…`, atomically consume transaction and write `AUTH_CODE`; returns `200` `OAuthApproveResponse` (`{ "session_id", "redirect_to" }`) with `Cache-Control: no-store` and `Pragma: no-cache`; `403` on nonce mismatch, `404` if unknown/expired/wrong state |
> | POST | `/internal/oauth/transactions/{txId}/deny` | accept `OAuthDenyRequest`, verify consent cookie `nonce`, atomically consume transaction, return `200` `OAuthDenyResponse` (`{ "redirect_to" }`) with `error`, optional `state`, and RFC 9207 `iss` (`Cache-Control: no-store`, `Pragma: no-cache`); `403` on nonce mismatch, `404` if unknown/expired/wrong state |

### `.specs/service/specs/04-http-api.md` → Routes (Add)

> ### OAuth 2.1 public endpoints
>
> #### GET /.well-known/oauth-authorization-server
>
> Mounted on the public router only when `oauth21.enabled = true`, outside `no_store_layer`, emitting `Cache-Control: public, max-age=300`. Let `issuer` be the effective OAuth 2.1 issuer (`oauth21.effective_issuer`; see [06-configuration.md](06-configuration.md) → `[oauth21]`). The same byte-identical string is the metadata `issuer`, the prefix of every advertised endpoint, the RFC 9207 `iss` redirect parameter, and the `iss` claim of `oauth_client` access JWTs, so a client's RFC 8414 §3.3 issuer comparison and RFC 9207 §2.4 `iss` comparison both succeed by construction. Returns RFC 8414 metadata (`OAuthServerMetadata`):
>
> ```json
> {
>   "issuer": "<issuer>",
>   "authorization_endpoint": "<issuer>/authorize",
>   "token_endpoint": "<issuer>/token",
>   "revocation_endpoint": "<issuer>/revoke",
>   "jwks_uri": "<issuer>/keys",
>   "response_types_supported": ["code"],
>   "grant_types_supported": ["authorization_code", "refresh_token"],
>   "code_challenge_methods_supported": ["S256"],
>   "token_endpoint_auth_methods_supported": ["none"],
>   "revocation_endpoint_auth_methods_supported": ["none"],
>   "authorization_response_iss_parameter_supported": true,
>   "scopes_supported": ["..."]
> }
> ```
>
> `scopes_supported` is the sorted, deduplicated union of `scopes` across all configured `[oauth21.resources.*]` entries. `revocation_endpoint_auth_methods_supported` is published explicitly because RFC 8414 §2 defaults an omitted value to `client_secret_basic`, whereas `POST /revoke` authenticates no client. The document deliberately omits `registration_endpoint` (Dynamic Client Registration is a non-goal) and never lists `plain` under `code_challenge_methods_supported`.
>
> `oidc-exchange` exposes this route at `GET /.well-known/oauth-authorization-server` (after any configured `server.base_path` strip). Root-mounted deployments whose effective `issuer` has no path component serve RFC 8414 §3 discovery directly from this route. When `issuer` contains a path component (for example `https://app.example.com/auth`), RFC 8414 §3 clients request `/.well-known/oauth-authorization-server/auth` at the origin root; reverse-proxy deployments forward or mirror that origin-root path to this route.
>
> #### GET /authorize
>
> Mounted inside `no_store_layer` (`Cache-Control: no-store`, `Pragma: no-cache`) only when `oauth21.enabled = true`. If `client_id` is missing/unresolved, the handler returns HTTP `400` with `OAuthErrorEnvelope` (`invalid_client`); if `redirect_uri` is missing or not an exact match in `client.redirect_uris`, it returns HTTP `400` (`invalid_request`). In both cases it **never redirects**. Once `client_id` and `redirect_uri` are verified, protocol validation errors redirect `302 Found` to `<redirect_uri>` with `error=<code>`, optional valid `state`, and `iss=<issuer>` (RFC 9207). Valid requests persist `AUTH_TX#{txId}` and return `302 Found` to the upstream provider's `authorization_endpoint`. Only `GET` is served; the response never renders caller-supplied input into HTML.
>
> #### GET /callback
>
> Mounted inside `no_store_layer` (`Cache-Control: no-store`, `Pragma: no-cache`) only when `oauth21.enabled = true`. Validates the upstream `state` parameter against a `PendingUpstream` transaction (missing, malformed, unknown, expired, or already claimed → direct `400 invalid_request`). On successful upstream code redemption, ID-token/nonce verification, and registration-policy check, emits:
>
> ```http
> Set-Cookie: <consent_cookie_name>=<tx_nonce>; HttpOnly; Secure; SameSite=Lax; Path=<consent_cookie_path>; Max-Age=<tx_ttl_secs>
> Location: <consent_url>?tx=<txId>
> Cache-Control: no-store
> Pragma: no-cache
> ```
>
> `<consent_cookie_path>` is `oauth21.effective_consent_cookie_path()`: the configured `oauth21.consent_cookie_path` when set, or the URL path component of `oauth21.consent_url` when omitted (validated as a `CookiePath` at config load and emitted verbatim per RFC 6265 §5.1.4), so deployments whose consent API sits on a sibling or sub-path receive the cookie without scoping it to `/`. Upstream errors, assertion-binding failures, and registration-policy denials consume the transaction and redirect `302 Found` to `<client_redirect_uri>` with `error=<code>`, optional `state`, and `iss=<issuer>` without setting a consent cookie.
>
> The consent cookie is a single named cookie per browser: starting a second authorization in the same browser before the first is decided overwrites the first transaction's nonce, after which the first can only expire (its `/approve` and `/deny` return `403`). The service never reads the cookie itself and cannot clear it — `/approve` and `/deny` are called server-to-server by the host application — so the host application expires it (`Max-Age=0` with the same `Path`) once a decision is submitted; an uncleared cookie is harmless because its transaction is consumed and it lapses at `Max-Age`. The cookie carries no `Domain` attribute (host-only).

### `.specs/service/specs/04-http-api.md` → Routes → POST /token request (Modify)

> Append after the existing per-grant table:
>
> When `oauth21.enabled = false` (default), `code_verifier` is not recognised and `grant_type=authorization_code` always requires `provider` (first-party); `resource`, `client_id`, and `scope` keep their existing refresh/rejection rules. When `oauth21.enabled = true`, `POST /token` dispatches on the declared `grant_type` and — for `authorization_code` — the presence or absence of `provider`:
>
> | `grant_type` | Mode selector | Required parameters | Optional parameters | Rejected if present |
> |---|---|---|---|---|
> | `authorization_code` | `provider` present (first-party) | `provider`, `code`, `redirect_uri` | — | `id_token`, `refresh_token`, `provider_access_token`, `code_verifier`, `client_id`, `resource` (`invalid_target`), `scope` |
> | `authorization_code` | `provider` absent (OAuth 2.1) | `code`, `code_verifier`, `redirect_uri`, `client_id`, `resource` | — | `id_token`, `refresh_token`, `provider_access_token`, `scope` |
> | `id_token` | `grants.id_token = true` | `provider`, `id_token` | `provider_access_token` | `code`, `redirect_uri`, `refresh_token`, `code_verifier`, `client_id`, `resource` (`invalid_target`), `scope` |
> | `refresh_token` | first-party or OAuth 2.1 (decided by stored session kind) | `refresh_token` | `client_id`, `resource`, `scope` | `provider`, `code`, `redirect_uri`, `id_token`, `provider_access_token`, `code_verifier` |
>
> Because `/token` is already mounted inside `no_store_layer`, every OAuth 2.1 token response (success or error) carries `Cache-Control: no-store` and `Pragma: no-cache`.

### `.specs/service/specs/04-http-api.md` → Middleware stack (Modify)

> Update the route-scoped **cache control** (`middleware/cache_control.rs`) paragraph: when `oauth21.enabled = true`, `/authorize` and `/callback` join `/token` and `/revoke` inside the public `no_store_layer` group, and `/internal/oauth/transactions/{txId}/approve` and `/internal/oauth/transactions/{txId}/deny` mount inside `no_store_layer` on the internal router. `/.well-known/oauth-authorization-server` sits outside `no_store_layer` alongside `/keys` and `/.well-known/openid-configuration` and emits `Cache-Control: public, max-age=300`.

### `.specs/service/specs/04-http-api.md` → Service roles (Modify)

> Update the role table:
> - `exchange`: mounts the public OAuth 2.1 routes (`/.well-known/oauth-authorization-server`, `/authorize`, `/callback`) when `oauth21.enabled = true`, and builds `StaticClientResolver` (or `NoopClientResolver` when disabled).
> - `admin`: mounts `/internal/oauth/transactions/*` alongside the other `/internal/*` routes when `internal_api.enabled = true` and `oauth21.enabled = true`; builds `NoopClientResolver` and no providers because `AuthTransaction` carries the snapshotted client metadata.
> - `all`: mounts public OAuth 2.1 routes on the public listener and internal OAuth 2.1 routes on the admin listener when both flags are enabled.

### `.specs/service/specs/04-http-api.md` → Error mapping (`error.rs`) (Modify)

> Add one row to the error-mapping table (prerequisite #81 already adds the `InvalidTarget` → `400 invalid_target` and `InvalidScope` → `400 invalid_scope` rows this change relies on):
>
> | `InvalidClient` | 400 | `invalid_client` |
>
> `InvalidClient` carries the fixed static `client_description()` string `"client authentication or identification failed"` and never echoes caller input. It maps to `400` rather than RFC 6749 §5.2's `401` because no client authentication scheme is offered (every client is public), so there is no `WWW-Authenticate` challenge to return.
>
> These mappings govern direct responses only. Errors delivered to a client by redirect (`/authorize` phase 2, `/callback`, and the `/deny` `redirect_to`) carry the RFC 6749 §4.1.2.1 / RFC 8707 §2 `error` query values `invalid_request`, `unsupported_response_type`, `access_denied`, `invalid_scope`, `invalid_target`, `server_error`, and `temporarily_unavailable`, which are query-parameter values and not members of `OAuthErrorEnvelope`.

### `.specs/service/specs/05-provider-system.md` → Tiers (Modify)

> In Tier 1 (`OidcProvider`), include `authorization_endpoint` alongside `token_endpoint`, `jwks_uri`, and `revocation_endpoint` in the discovered endpoints pinned against `endpoint_origins`.
>
> In Tier 2 (`AppleProvider`), append: `AppleProvider::authorization_url` returns `Error::ConfigError` because Apple Sign-In requires `response_mode=form_post` when requesting `email` or `name`, which is incompatible with the `GET /callback` browser redirect flow.

### `.specs/service/specs/05-provider-system.md` → OidcProvider behaviour (`adapters/oidc`) (Modify)

> Append:
> - `from_config` resolves `authorization_endpoint` from the explicit `[providers.<name>].authorization_endpoint` override or from the issuer's discovery document (running discovery when `authorization_endpoint` is absent alongside `token_endpoint` / `jwks_uri`, and checking any discovered `authorization_endpoint` through `EndpointOrigins`).
> - `authorization_url(redirect_uri, state, nonce)` builds `<authorization_endpoint>?response_type=code&client_id=<client_id>&redirect_uri=<redirect_uri>&scope=<scopes>&state=<state>&nonce=<nonce>` plus any configured `additional_params`, preserving existing query parameters on `authorization_endpoint` and percent-encoding all values. If `authorization_endpoint` was neither configured nor discovered, it returns `Error::ConfigError`.

### `.specs/service/specs/06-configuration.md` → Committed default (`config/default.toml`) (Modify)

> Add to `config/default.toml`:
>
> ```toml
> [oauth21]
> enabled = false
> tx_ttl = "10m"
> auth_code_ttl = "60s"
> consent_cookie_name = "oidc_exchange_oauth_tx"
> ```

### `.specs/service/specs/06-configuration.md` → Sections (Add)

> ### `[oauth21]`
>
> Opt-in OAuth 2.1 Authorization Server configuration:
>
> ```toml
> [oauth21]
> enabled = true
> issuer = "https://auth.example.com"                      # optional; defaults to server.issuer
> upstream_provider = "microsoft"                          # required when enabled; configured [providers.<name>]
> upstream_redirect_uri = "https://auth.example.com/callback" # required when enabled
> consent_url = "https://auth.example.com/oauth/consent"   # required when enabled
> tx_ttl = "10m"                                           # default "10m", max "1h"
> auth_code_ttl = "60s"                                    # default "60s", max "10m"
> consent_cookie_name = "oidc_exchange_oauth_tx"           # default "oidc_exchange_oauth_tx"
> consent_cookie_path = "/oauth/consent"                   # optional; defaults to the URL path of consent_url
>
> [oauth21.clients.claude_desktop]
> client_id = "claude-desktop"
> client_name = "Claude Desktop"
> client_uri = "https://claude.ai"                         # optional https URL
> logo_uri = "https://claude.ai/icon.png"                  # optional https URL
> redirect_uris = ["http://127.0.0.1:8765/callback"]       # non-empty
> token_endpoint_auth_method = "none"                      # default "none"
> ```
>
> Target resource servers and their allowed scopes are declared under `[oauth21.resources.<name>]`.
>
> - `enabled` (`bool`, default `false`): when `false`, no OAuth 2.1 public or internal routes are mounted and no cross-field `[oauth21]` requirements run.
> - `issuer` (optional `HttpsUrl`, no query or fragment per RFC 8414 §2): public OAuth 2.1 issuer used in RFC 8414 metadata, RFC 9207 `iss` redirect parameters, and `oauth_client` access JWT `iss` claims. The **effective issuer** (`OAuth21Config::effective_issuer`, written `oauth21.effective_issuer` throughout) is `oauth21.issuer` when configured, otherwise `server.issuer`, in either case with trailing `/` characters removed; it is computed once at config resolve and used byte-identically everywhere. `first_party` tokens and `GET /.well-known/openid-configuration` keep using `server.issuer` verbatim. The public router must be reachable under the effective issuer, because the metadata advertises `<effective_issuer>/authorize`, `/token`, `/revoke`, and `/keys`.
> - `upstream_provider` (`String`): name of an existing `[providers.<name>]` block with `adapter = "oidc"`.
> - `upstream_redirect_uri` (`HttpsUrl`, no fragment): static callback URL registered with the upstream provider; it must route to this service's `GET /callback` (typically `<effective_issuer>/callback`).
> - `consent_url` (`HttpsUrl`, no query or fragment): host application consent page URL; its URL path component is the default `Path` attribute for the consent cookie when `consent_cookie_path` is omitted (and must itself satisfy `CookiePath` in that case).
> - `tx_ttl` (`Duration`, default `"10m"`): lifetime of `PendingUpstream` / `AwaitingConsent` transactions and `Max-Age` of the consent cookie; strictly positive, at most `"1h"`.
> - `auth_code_ttl` (`Duration`, default `"60s"`): redemption lifetime of issued authorization codes; strictly positive, at most `"10m"`.
> - `consent_cookie_name` (`CookieName`, default `"oidc_exchange_oauth_tx"`): HTTP cookie name token (RFC 6265 §4.1.1, 1–64 ASCII token bytes).
> - `consent_cookie_path` (optional `CookiePath`, default: URL path of `consent_url`): explicit `Path` attribute for the browser-binding consent cookie set by `GET /callback`, emitted verbatim without percent-decoding or trailing-slash trimming (preserving RFC 6265 §5.1.4 path-matching semantics). Must be non-empty, start with `/`, be at most 256 printable ASCII bytes (`0x21..=0x7E`) excluding `;`, `?`, `#`, and `\`, and contain no `.` or `..` path segments. Omitting it defaults to `consent_url`'s URL path component (covering the consent page and sub-path APIs such as `/oauth/consent/api/*`), which is validated through `CookiePath` at config load; setting it explicitly lets deployments whose consent API sits on a sibling or parent path receive the cookie without scoping it to `/`.
> - `[oauth21.clients.<name>]`: static pre-registered public PKCE clients. Each entry requires non-empty `client_id` (unique across all entries), non-empty `client_name`, non-empty `redirect_uris`, and `token_endpoint_auth_method = "none"` (default `"none"`), plus optional `client_uri` and `logo_uri` (`HttpsUrl`). Each `redirect_uri` must be a valid absolute URI of at most 2048 bytes with no fragment and no userinfo, in one of three forms: `https://` with a non-empty host; loopback `http://localhost` / `http://127.0.0.1` / `http://[::1]` with any port and path (RFC 8252 §7.3); or a private-use URI scheme (RFC 8252 §7.1, such as `com.example.app:/callback`). Non-loopback `http://` and the schemes `javascript:`, `data:`, `vbscript:`, `blob:`, and `file:` are rejected at load (scheme compared ASCII case-insensitively) — the same admitted set change #83 applies to CIMD `redirect_uris`. No wildcard or pattern syntax exists; entries are compared verbatim (see `oauth_authorize` step 1). Duplicate entries within one client are rejected.

### `.specs/service/specs/06-configuration.md` → Sections → `[providers.<name>]` (Modify)

> Add `authorization_endpoint` to the list of `HttpsUrl` endpoint fields (`issuer`, `authorization_endpoint`, `jwks_uri`, `token_endpoint`, `revocation_endpoint`).

### `.specs/service/specs/06-configuration.md` → Validation at load (Modify)

> Update the `providers.<name>` endpoint row to `providers.<name>.{issuer,authorization_endpoint,jwks_uri,token_endpoint,revocation_endpoint}` (`HttpsUrl`, `https` only), and add rows to the closed-domains table:
>
> | `oauth21.issuer`, `oauth21.consent_url` | `HttpsUrl` | `https` only, no query or fragment |
> | `oauth21.upstream_redirect_uri` | `HttpsUrl` | `https` only, no fragment |
> | `oauth21.tx_ttl` | `Duration` | strictly positive, at most `1h` |
> | `oauth21.auth_code_ttl` | `Duration` | strictly positive, at most `10m` |
> | `oauth21.consent_cookie_name` | `CookieName` | RFC 6265 token, 1–64 ASCII bytes |
> | `oauth21.consent_cookie_path` | `Option<CookiePath>` | when set: non-empty, starts with `/`, 1–256 printable ASCII bytes (`0x21..=0x7E`) excluding `;`, `?`, `#`, `\`, no `.` or `..` path segments |
> | `oauth21.clients.<name>.token_endpoint_auth_method` | `TokenEndpointAuthMethod` | `none` |
> | `oauth21.clients.<name>.{client_uri,logo_uri}` | `HttpsUrl` | `https` only |
>
> Add one cross-field check, run when `oauth21.enabled = true`, and bump the lead-in count accordingly (`main`'s "Three cross-field checks" becomes four with prerequisite #81's resource-audience check and five with this one):
> - **OAuth 2.1 server completeness.** `upstream_provider`, `upstream_redirect_uri`, and `consent_url` must be present; `upstream_provider` must name a configured `[providers.<name>]` with `adapter = "oidc"`; the effective issuer (`oauth21.issuer` or fallback `server.issuer`) must carry no query or fragment (RFC 8414 §2); when `consent_cookie_path` is omitted, `consent_url`'s URL path component must satisfy the `CookiePath` domain (rejecting `;`, paths longer than 256 bytes, or any other `CookiePath` violation before emitting `Set-Cookie`); at least one `[oauth21.resources.<name>]` entry must be configured; all `[oauth21.clients.*].client_id` values must be distinct; each client's `redirect_uris` must be non-empty, valid, and free of duplicates. At bootstrap on exchange-serving roles, `upstream_provider` must resolve an `authorization_endpoint` (configured or discovered). If `oauth21.clients` is empty when no dynamic client resolver is configured, bootstrap logs a structured startup warning; if `server.role` is `admin` or `all` with `internal_api.enabled = false`, bootstrap logs a structured startup warning that `/internal/oauth/transactions/*` is unmounted.

### `.specs/service/specs/06-configuration.md` → Defaults summary (Modify)

> Add rows:
>
> | `oauth21.enabled` / `tx_ttl` / `auth_code_ttl` / `consent_cookie_name` | `false` / `"10m"` / `"60s"` / `"oidc_exchange_oauth_tx"` |
> | `oauth21.consent_cookie_path` | unset (resolves to the URL path component of `oauth21.consent_url`) |

### `.specs/service/specs/07-telemetry-and-audit.md` → Telemetry hygiene (Modify)

> Append to the `Secret<T>` wrapped values list: the raw OAuth 2.1 authorization code at `/approve`, the `code_verifier` at `/token`, the browser-binding consent `tx_nonce` and `/approve`/`/deny` `nonce` body value, and the stored digests `code_hash`, `nonce_hash`, `upstream_state_hash`, and `upstream_nonce_hash`.

### `.specs/service/specs/07-telemetry-and-audit.md` → Audit (Modify)

> Append:
>
> The OAuth 2.1 flows emit five mandatory-channel security events (`audit.durability`-governed, never threshold-filtered):
>
> | Event type | Severity | Actor | Operator | `detail` keys |
> |---|---|---|---|---|
> | `oauth_authorize_started` | `info` | `None` | `None` | `client_id`, `audience`, `scopes` |
> | `oauth_consent_approved` | `notice` | `Some(user_id)` | stamped | `client_id`, `audience`, `scopes`, `session_id` |
> | `oauth_consent_denied` | `notice` | `Some(user_id)` | stamped | `client_id`, `audience`, `scopes`, `error` |
> | `oauth_code_exchanged` | `info` | `Some(user_id)` | `None` | `client_id`, `audience`, `scopes`, `session_id` |
> | `oauth_code_replay_detected` | `warning` | `Some(user_id)` | `None` | `client_id`, `audience`, `scopes`, `session_id`, `sessions_revoked` |
>
> `session_id` is always the opaque `ses_…` value (`session_id_for_family(&family_id)`). No OAuth 2.1 audit event ever carries an authorization code, code hash, PKCE verifier or challenge, consent nonce, nonce hash, upstream state, or refresh/access token.

### `.specs/service/specs/08-persistence.md` → DynamoDB (`adapters/dynamo`) (Modify)

> Add to the item table:
>
> | OAuth 2.1 transaction | `AUTH_TX#<tx_id>` | `AUTH_TX` | — | — |
> | OAuth 2.1 auth code | `AUTH_CODE#<code_hash>` | `AUTH_CODE` | — | — |
>
> Add to the access-patterns table:
>
> | `put_auth_transaction` | `PutItem` on `AUTH_TX#<tx_id>` / `AUTH_TX` conditioned on `attribute_not_exists(pk)`, numeric `expires_at` / `ttl` (epoch seconds) |
> | `claim_auth_transaction_for_callback` | `UpdateItem` conditioned on `state = :pending AND upstream_state_hash = :hash AND expires_at > :now`, setting `state = :exchanging`, `ReturnValues=ALL_NEW` |
> | `set_auth_transaction_awaiting_consent` | `UpdateItem` conditioned on `state = :exchanging AND expires_at > :now`, setting `state = :awaiting`, user fields, `nonce_hash`, numeric `expires_at`, and `ttl` |
> | `get_auth_transaction` | strongly consistent `GetItem` on `AUTH_TX#<tx_id>` / `AUTH_TX`, filtered on `state == AwaitingConsent` and `expires_at > now` |
> | `approve_auth_transaction` | strongly consistent `GetItem` to check state/expiry and constant-time `nonce_hash`, then `TransactWriteItems` (`Delete` of `AUTH_TX#<tx_id>` conditioned on `state = :awaiting AND nonce_hash = :hash AND expires_at > :now` + `Put` of `AUTH_CODE#<code_hash>` conditioned on `attribute_not_exists(pk)`) |
> | `deny_auth_transaction` | strongly consistent `GetItem` for constant-time `nonce_hash` check, then `DeleteItem` on `AUTH_TX#<tx_id>` conditioned on `state = :awaiting AND nonce_hash = :hash AND expires_at > :now` |
> | `delete_auth_transaction` | `DeleteItem` on `AUTH_TX#<tx_id>` / `AUTH_TX` |
> | `consume_authorization_code` | conditioned `UpdateItem` (`attribute_exists(pk) AND attribute_not_exists(consumed_at) AND expires_at > :now`) setting `consumed_at`, numeric `retain_until`, and `ttl`; on `ConditionalCheckFailed`, strongly consistent `GetItem` distinguishes `AlreadyConsumed` (`consumed_at` present and `retain_until > now`) from `NotFoundOrExpired` |
>
> Neither item uses GSI1: embedding `tx_id` in `upstream_state` keeps every lookup a strongly consistent primary-key operation. Both store numeric epoch-second `expires_at` (and `retain_until` on `AUTH_CODE`) matching `SINGLEUSE` for unambiguous `ConditionExpression` comparisons, alongside a numeric `ttl` attribute for native DynamoDB expiry. `cleanup_expired_sessions` batch-deletes any expired `AUTH_TX#` (`expires_at < now`) and `AUTH_CODE#` (`retain_until < now`) items TTL has not yet reaped.

### `.specs/service/specs/08-persistence.md` → PostgreSQL (`adapters/postgres`) (Modify)

> Append two tables to `MIGRATIONS`:
>
> ```sql
> CREATE TABLE IF NOT EXISTS oauth_auth_transactions (
>     tx_id               TEXT PRIMARY KEY,
>     state               TEXT NOT NULL,
>     upstream_provider   TEXT NOT NULL,
>     upstream_state_hash TEXT NOT NULL,
>     upstream_nonce_hash TEXT NOT NULL,
>     client_id           TEXT NOT NULL,
>     client_name         TEXT NOT NULL,
>     client_uri          TEXT,
>     logo_uri            TEXT,
>     redirect_uri        TEXT NOT NULL,
>     code_challenge      TEXT NOT NULL,
>     resource            TEXT NOT NULL,
>     requested_scopes    JSONB NOT NULL DEFAULT '[]',
>     client_state        TEXT,
>     user_id             TEXT,
>     email               TEXT,
>     display_name        TEXT,
>     nonce_hash          TEXT,
>     created_at          TIMESTAMPTZ NOT NULL,
>     expires_at          TIMESTAMPTZ NOT NULL
> );
> CREATE INDEX IF NOT EXISTS idx_oauth_auth_tx_expires_at ON oauth_auth_transactions (expires_at);
>
> CREATE TABLE IF NOT EXISTS oauth_auth_codes (
>     code_hash           TEXT PRIMARY KEY,
>     family_id           TEXT NOT NULL,
>     user_id             TEXT NOT NULL,
>     client_id           TEXT NOT NULL,
>     client_name         TEXT NOT NULL,
>     redirect_uri        TEXT NOT NULL,
>     resource            TEXT NOT NULL,
>     scopes              JSONB NOT NULL DEFAULT '[]',
>     code_challenge      TEXT NOT NULL,
>     provider            TEXT NOT NULL,
>     created_at          TIMESTAMPTZ NOT NULL,
>     expires_at          TIMESTAMPTZ NOT NULL,
>     consumed_at         TIMESTAMPTZ,
>     retain_until        TIMESTAMPTZ NOT NULL
> );
> CREATE INDEX IF NOT EXISTS idx_oauth_auth_codes_retain_until ON oauth_auth_codes (retain_until);
> ```
>
> `approve_auth_transaction`, `deny_auth_transaction`, and `consume_authorization_code` execute inside `BEGIN … COMMIT` transactions (`SELECT … FOR UPDATE` for constant-time `nonce_hash` verification so a mismatch leaves the row intact, and atomic consume/insert). `cleanup_expired_sessions` additionally deletes from `oauth_auth_transactions WHERE expires_at < $1` and `oauth_auth_codes WHERE retain_until < $1`, folding both row counts into its return value. The `42501` privilege-degradation probe in `create_pool` also verifies that `oauth_auth_transactions` and `oauth_auth_codes` exist when DDL is denied.

### `.specs/service/specs/08-persistence.md` → SQLite (`adapters/sqlite`) (Modify)

> Append: `MIGRATIONS` creates the same `oauth_auth_transactions` and `oauth_auth_codes` tables (with `TEXT` ISO-8601 timestamps and `TEXT` JSON arrays for `requested_scopes` / `scopes`, plus the two expiry indexes). Atomic transitions (`claim_auth_transaction_for_callback`, `approve_auth_transaction`, `deny_auth_transaction`, `consume_authorization_code`) execute inside `BEGIN … COMMIT` transactions, and `cleanup_expired_sessions` sweeps both tables alongside `sessions`, `retired_refresh_tokens`, and `single_use`.

### `.specs/service/specs/08-persistence.md` → Session-only stores (Modify)

> - **LMDB (`adapters/lmdb`)** — expands from five to seven named databases (`max_dbs(7)`), adding `oauth_auth_tx` (`tx_id` → JSON `AuthTransaction`) and `oauth_auth_codes` (`code_hash` → JSON `AuthorizationCode`). Every transition, `approve_auth_transaction`, and `consume_authorization_code` runs inside a single `heed::RwTxn`. `cleanup_expired_sessions` sweeps expired entries from both databases in the existing `LMDB_CLEANUP_BATCH_SIZE` (256-key) batched write transactions.
> - **Valkey/Redis (`adapters/valkey`)** — adds JSON string keys `{prefix}oauth_tx:{tx_id}` (TTL `expires_at - now`) and `{prefix}oauth_code:{code_hash}` (TTL `retain_until - now`), enforcing the same `>= 1s` TTL floor as sessions so no immortal key is written. Conditional transitions (`claim_auth_transaction_for_callback`, `set_auth_transaction_awaiting_consent`, `approve_auth_transaction`, `deny_auth_transaction`, `consume_authorization_code`) execute as `EVAL`'d Lua scripts so read-check-write is atomic (`consume_authorization_code` updates the key's `EXPIRE` to `retain_until - now`). Both key families expire natively and do not touch `{prefix}active_sessions`.

### `.specs/service/specs/08-persistence.md` → Logical schema (`schemas/datamodel.schema.json`) (Modify)

> Add `AuthTransaction` and `AuthorizationCode` to the list of entities defined in `schemas/datamodel.schema.json`.

---

## Type changes

### Repo-wide `.specs/canonical-types.schema.json` fragment

```json
{
  "$comment": "Fragment for 2026-12-01-oauth21_authorization_server. Folds into .specs/canonical-types.schema.json on merge.",
  "$defs": {
    "OAuthErrorEnvelope": {
      "$comment": "Modified: adds invalid_client to the closed error enum. Shown as the post-#81 shape: main's eight values, #81's invalid_target and invalid_scope, and invalid_client (eleven members).",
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
            "invalid_client",
            "invalid_target",
            "invalid_scope",
            "access_denied",
            "unauthorized",
            "unsupported_grant_type",
            "conflict",
            "server_error"
          ]
        },
        "error_description": {
          "type": "string"
        }
      }
    }
  }
}
```

### Service `.specs/service/specs/canonical-types.schema.json` fragment

```json
{
  "$comment": "Fragment for 2026-12-01-oauth21_authorization_server. Folds into .specs/service/specs/canonical-types.schema.json on merge.",
  "$defs": {
    "TokenEndpointAuthMethod": {
      "type": "string",
      "enum": ["none"],
      "description": "OAuth 2.1 client authentication method at POST /token; public PKCE clients use 'none'."
    },
    "ResolvedClient": {
      "type": "object",
      "description": "Normalized OAuth 2.1 client metadata returned by ClientResolver.",
      "additionalProperties": false,
      "required": ["client_id", "client_name", "redirect_uris", "token_endpoint_auth_method"],
      "properties": {
        "client_id": { "$ref": "../../canonical-types.schema.json#/$defs/NonEmptyString" },
        "client_name": { "$ref": "../../canonical-types.schema.json#/$defs/NonEmptyString" },
        "client_uri": { "type": ["string", "null"], "format": "uri" },
        "logo_uri": { "type": ["string", "null"], "format": "uri" },
        "redirect_uris": {
          "type": "array",
          "minItems": 1,
          "items": { "$ref": "../../canonical-types.schema.json#/$defs/Url" }
        },
        "token_endpoint_auth_method": { "$ref": "#/$defs/TokenEndpointAuthMethod" }
      }
    },
    "AuthTransactionState": {
      "type": "string",
      "enum": ["pending_upstream", "exchanging", "awaiting_consent"]
    },
    "AuthTransaction": {
      "type": "object",
      "description": "In-flight OAuth 2.1 authorization transaction persisted from GET /authorize through host-app consent.",
      "additionalProperties": false,
      "required": [
        "tx_id",
        "state",
        "upstream_provider",
        "upstream_state_hash",
        "upstream_nonce_hash",
        "client_id",
        "client_name",
        "redirect_uri",
        "code_challenge",
        "resource",
        "requested_scopes",
        "created_at",
        "expires_at"
      ],
      "properties": {
        "tx_id": { "type": "string", "pattern": "^tx_[0-9a-z]{26}$" },
        "state": { "$ref": "#/$defs/AuthTransactionState" },
        "upstream_provider": { "$ref": "../../canonical-types.schema.json#/$defs/NonEmptyString" },
        "upstream_state_hash": { "type": "string", "pattern": "^[0-9a-f]{64}$" },
        "upstream_nonce_hash": { "type": "string", "pattern": "^[0-9a-f]{64}$" },
        "client_id": { "$ref": "../../canonical-types.schema.json#/$defs/NonEmptyString" },
        "client_name": { "$ref": "../../canonical-types.schema.json#/$defs/NonEmptyString" },
        "client_uri": { "type": ["string", "null"], "format": "uri" },
        "logo_uri": { "type": ["string", "null"], "format": "uri" },
        "redirect_uri": { "$ref": "../../canonical-types.schema.json#/$defs/Url" },
        "code_challenge": { "type": "string", "pattern": "^[A-Za-z0-9_-]{43}$" },
        "resource": { "$ref": "../../canonical-types.schema.json#/$defs/Url" },
        "requested_scopes": {
          "type": "array",
          "items": { "$ref": "../../canonical-types.schema.json#/$defs/NonEmptyString" }
        },
        "client_state": { "type": ["string", "null"], "maxLength": 1024 },
        "user_id": { "type": ["string", "null"] },
        "email": { "type": ["string", "null"], "format": "email" },
        "display_name": { "type": ["string", "null"] },
        "nonce_hash": { "type": ["string", "null"], "pattern": "^[0-9a-f]{64}$" },
        "created_at": { "$ref": "../../canonical-types.schema.json#/$defs/Timestamp" },
        "expires_at": { "$ref": "../../canonical-types.schema.json#/$defs/Timestamp" }
      }
    },
    "AuthorizationCode": {
      "type": "object",
      "description": "Single-use OAuth 2.1 authorization code stored only as its SHA-256 digest and retained after consumption for replay detection.",
      "additionalProperties": false,
      "required": [
        "code_hash",
        "family_id",
        "user_id",
        "client_id",
        "client_name",
        "redirect_uri",
        "resource",
        "scopes",
        "code_challenge",
        "provider",
        "created_at",
        "expires_at",
        "retain_until"
      ],
      "properties": {
        "code_hash": { "type": "string", "pattern": "^[0-9a-f]{64}$" },
        "family_id": { "type": "string", "pattern": "^fam_[0-9a-z]{26}$" },
        "user_id": { "$ref": "../../canonical-types.schema.json#/$defs/Id" },
        "client_id": { "$ref": "../../canonical-types.schema.json#/$defs/NonEmptyString" },
        "client_name": { "$ref": "../../canonical-types.schema.json#/$defs/NonEmptyString" },
        "redirect_uri": { "$ref": "../../canonical-types.schema.json#/$defs/Url" },
        "resource": { "$ref": "../../canonical-types.schema.json#/$defs/Url" },
        "scopes": {
          "type": "array",
          "items": { "$ref": "../../canonical-types.schema.json#/$defs/NonEmptyString" }
        },
        "code_challenge": { "type": "string", "pattern": "^[A-Za-z0-9_-]{43}$" },
        "provider": { "$ref": "../../canonical-types.schema.json#/$defs/NonEmptyString" },
        "created_at": { "$ref": "../../canonical-types.schema.json#/$defs/Timestamp" },
        "expires_at": { "$ref": "../../canonical-types.schema.json#/$defs/Timestamp" },
        "consumed_at": { "type": ["string", "null"], "format": "date-time" },
        "retain_until": { "$ref": "../../canonical-types.schema.json#/$defs/Timestamp" }
      }
    },
    "OAuthTransactionDetailsResponse": {
      "type": "object",
      "description": "Response body of GET /internal/oauth/transactions/{txId}.",
      "additionalProperties": false,
      "required": [
        "tx_id",
        "user_id",
        "client_id",
        "client_name",
        "resource",
        "requested_scopes",
        "nonce_hash",
        "expires_at"
      ],
      "properties": {
        "tx_id": { "type": "string", "pattern": "^tx_[0-9a-z]{26}$" },
        "user_id": { "$ref": "../../canonical-types.schema.json#/$defs/Id" },
        "email": { "type": ["string", "null"], "format": "email" },
        "display_name": { "type": ["string", "null"] },
        "client_id": { "$ref": "../../canonical-types.schema.json#/$defs/NonEmptyString" },
        "client_name": { "$ref": "../../canonical-types.schema.json#/$defs/NonEmptyString" },
        "client_uri": { "type": ["string", "null"], "format": "uri" },
        "logo_uri": { "type": ["string", "null"], "format": "uri" },
        "resource": { "$ref": "../../canonical-types.schema.json#/$defs/Url" },
        "requested_scopes": {
          "type": "array",
          "items": { "$ref": "../../canonical-types.schema.json#/$defs/NonEmptyString" }
        },
        "nonce_hash": { "type": "string", "pattern": "^[0-9a-f]{64}$" },
        "expires_at": { "$ref": "../../canonical-types.schema.json#/$defs/Timestamp" }
      }
    },
    "OAuthApproveRequest": {
      "type": "object",
      "description": "Request body of POST /internal/oauth/transactions/{txId}/approve.",
      "additionalProperties": false,
      "required": ["nonce", "approved_scopes"],
      "properties": {
        "nonce": { "$ref": "../../canonical-types.schema.json#/$defs/NonEmptyString" },
        "approved_scopes": {
          "type": "array",
          "maxItems": 64,
          "items": { "$ref": "../../canonical-types.schema.json#/$defs/NonEmptyString" }
        }
      }
    },
    "OAuthApproveResponse": {
      "type": "object",
      "description": "Response body of POST /internal/oauth/transactions/{txId}/approve.",
      "additionalProperties": false,
      "required": ["session_id", "redirect_to"],
      "properties": {
        "session_id": { "type": "string", "pattern": "^ses_[A-Za-z0-9_-]{22}$" },
        "redirect_to": { "$ref": "../../canonical-types.schema.json#/$defs/Url" }
      }
    },
    "OAuthDenyRequest": {
      "type": "object",
      "description": "Request body of POST /internal/oauth/transactions/{txId}/deny.",
      "additionalProperties": false,
      "required": ["nonce"],
      "properties": {
        "nonce": { "$ref": "../../canonical-types.schema.json#/$defs/NonEmptyString" },
        "error": {
          "type": "string",
          "enum": ["access_denied", "invalid_scope", "server_error", "temporarily_unavailable"],
          "default": "access_denied"
        },
        "error_description": {
          "type": ["string", "null"],
          "maxLength": 256,
          "pattern": "^[\\x20-\\x21\\x23-\\x5B\\x5D-\\x7E]*$",
          "description": "RFC 6749 §4.1.2.1 error_description characters: printable ASCII excluding the double quote and backslash."
        }
      }
    },
    "OAuthDenyResponse": {
      "type": "object",
      "description": "Response body of POST /internal/oauth/transactions/{txId}/deny.",
      "additionalProperties": false,
      "required": ["redirect_to"],
      "properties": {
        "redirect_to": { "$ref": "../../canonical-types.schema.json#/$defs/Url" }
      }
    },
    "OAuthServerMetadata": {
      "type": "object",
      "description": "RFC 8414 metadata document returned by GET /.well-known/oauth-authorization-server.",
      "additionalProperties": false,
      "required": [
        "issuer",
        "authorization_endpoint",
        "token_endpoint",
        "revocation_endpoint",
        "jwks_uri",
        "response_types_supported",
        "grant_types_supported",
        "code_challenge_methods_supported",
        "token_endpoint_auth_methods_supported",
        "revocation_endpoint_auth_methods_supported",
        "authorization_response_iss_parameter_supported",
        "scopes_supported"
      ],
      "properties": {
        "issuer": { "$ref": "../../canonical-types.schema.json#/$defs/Url" },
        "authorization_endpoint": { "$ref": "../../canonical-types.schema.json#/$defs/Url" },
        "token_endpoint": { "$ref": "../../canonical-types.schema.json#/$defs/Url" },
        "revocation_endpoint": { "$ref": "../../canonical-types.schema.json#/$defs/Url" },
        "jwks_uri": { "$ref": "../../canonical-types.schema.json#/$defs/Url" },
        "response_types_supported": {
          "type": "array",
          "items": { "const": "code" }
        },
        "grant_types_supported": {
          "type": "array",
          "items": { "enum": ["authorization_code", "refresh_token"] }
        },
        "code_challenge_methods_supported": {
          "type": "array",
          "items": { "const": "S256" }
        },
        "token_endpoint_auth_methods_supported": {
          "type": "array",
          "items": { "$ref": "#/$defs/TokenEndpointAuthMethod" }
        },
        "revocation_endpoint_auth_methods_supported": {
          "type": "array",
          "items": { "const": "none" }
        },
        "authorization_response_iss_parameter_supported": { "const": true },
        "scopes_supported": {
          "type": "array",
          "items": { "$ref": "../../canonical-types.schema.json#/$defs/NonEmptyString" }
        }
      }
    },
    "TokenResponse": {
      "$comment": "Unchanged in shape from #81, which introduces the optional scope member; restated because this change also populates it on OAuth 2.1 authorization_code responses.",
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
          "description": "Space-delimited granted scopes; present on OAuth 2.1 responses when non-empty and omitted on first-party exchange/refresh responses."
        }
      }
    },
    "AccessTokenClaims": {
      "$comment": "Modified: iss admits oauth21.effective_issuer for oauth_client tokens alongside server.issuer for first_party tokens; preserves all existing canonical fields and #81's single-string aud, ses_ sid, client_id, and scope extensions.",
      "type": "object",
      "description": "JWT payload. custom claims are flattened alongside the registered claims.",
      "required": [
        "sub",
        "iss",
        "aud",
        "iat",
        "exp",
        "sid"
      ],
      "properties": {
        "sub": { "$ref": "../../canonical-types.schema.json#/$defs/Id" },
        "iss": {
          "type": "string",
          "minLength": 1,
          "description": "server.issuer for first_party tokens, or oauth21.effective_issuer (oauth21.issuer when configured, else server.issuer, trailing slash trimmed) for oauth_client tokens."
        },
        "aud": {
          "type": "string",
          "minLength": 1,
          "description": "Single audience string (no array). token.audience for first_party tokens, or [oauth21.resources.<name>].uri for oauth_client tokens."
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
      "$comment": "Modified: adds the five OAuth 2.1 event types. Shown as the post-#81 shape: main's 19 variants plus #81's session_scopes_narrowed, so folding this fragment after #81 does not drop it.",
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
        "store_error",
        "oauth_authorize_started",
        "oauth_consent_approved",
        "oauth_consent_denied",
        "oauth_code_exchanged",
        "oauth_code_replay_detected"
      ]
    },
    "OidcProviderConfig": {
      "$comment": "Modified: adds optional authorization_endpoint, preserving all existing fields and descriptions.",
      "type": "object",
      "required": ["provider_id", "issuer", "client_id", "scopes"],
      "properties": {
        "provider_id": { "type": "string" },
        "issuer": {
          "type": "string",
          "description": "Used for OIDC discovery. Its origin is always in the permitted endpoint-origin set."
        },
        "client_id": { "type": "string" },
        "client_secret": { "type": ["string", "null"] },
        "authorization_endpoint": { "type": ["string", "null"] },
        "jwks_uri": { "type": ["string", "null"] },
        "token_endpoint": { "type": ["string", "null"] },
        "revocation_endpoint": { "type": ["string", "null"] },
        "endpoint_origins": {
          "type": "array",
          "default": [],
          "items": { "type": "string", "pattern": "^https://[^/?#]+$" },
          "description": "Extra origins a discovery document may name for authorization_endpoint, token_endpoint, jwks_uri, or revocation_endpoint, beyond the issuer's own origin and those of explicitly configured endpoints. Scheme, host, optional port; no path, query, or fragment."
        },
        "scopes": {
          "type": "array",
          "items": { "type": "string" }
        },
        "additional_params": {
          "type": "object",
          "additionalProperties": { "type": "string" }
        },
        "email_verification": {
          "$ref": "#/$defs/EmailVerification",
          "default": "standard",
          "description": "Per-provider email-verification derivation mode; configured via the email_verified_claim / trust_email_verified provider keys."
        }
      }
    }
  }
}
```

---

## Implementation notes

Prerequisite: land change #81 (`2026-12-01-multi_audience_session_isolation.md`) first so `[oauth21.resources.*]`, `Session` audience/client/scope/kind fields, and multi-audience JWT minting/validation are in place.

1. **Core domain & errors**:
   - Add `crates/core/src/domain/oauth21.rs` (`TokenEndpointAuthMethod`, `ResolvedClient`, `AuthTransactionState`, `AuthTransaction`, `AuthorizationCode`, `AuthTxDecisionResult`, `AuthCodeConsumeResult`, `is_valid_tx_id`, `new_tx_id`, hand-written redacting `Debug` impls); re-export from `crates/core/src/domain/mod.rs`.
   - `crates/core/src/domain/token.rs:10`: add optional `scope: Option<String>` (`#[serde(skip_serializing_if = "Option::is_none")]`) if not already added by #81.
   - `crates/core/src/domain/provider.rs:26`: add `authorization_endpoint: Option<HttpsUrl>` to `OidcProviderConfig` and its `Debug` impl.
   - `crates/core/src/domain/audit.rs:56,183,216,390`: add the five `AuditEventType` variants, three `SecurityEvent` variants, two `AdminMutationKind` variants, and `AuditFailure::OauthCodeReplayDetected`, with exhaustive `severity()` and `event_type()` arms; update `crates/core/tests/datamodel_schema_mirror.rs:26,62` (`all_event_types` and `all_failures`).
   - `crates/core/src/error.rs:4,79`: add `Error::InvalidClient { reason }` (alongside `Error::InvalidTarget { reason }` and `Error::InvalidScope { reason }` introduced in #81) with fixed static `client_description()` strings.
2. **Configuration**:
   - `crates/core/src/config.rs:12,32,58,101`: extend the `RawOAuth21Config` / `OAuth21Config` pair that prerequisite #81 introduces for `[oauth21.resources.*]` (same type names, which change #83 also extends) with the server fields and `RawOAuth21ClientConfig` / `OAuth21ClientConfig`, including validated `CookieName` and `CookiePath` newtypes (`consent_cookie_path: Option<CookiePath>`), fallback validation of `consent_url`'s URL path component through `CookiePath` when `oauth21.enabled = true` and `consent_cookie_path` is omitted (and query/fragment rejection on fallback `server.issuer`), `OAuth21Config::effective_consent_cookie_path(&self) -> &str` (returning the configured `consent_cookie_path` or the validated URL path component of `consent_url`), and the resolve-time `effective_issuer` (`oauth21.issuer` or `server.issuer`, trailing `/` removed); add `authorization_endpoint` to `ProviderConfig` (`crates/core/src/config.rs:1843-1894`). Add `config/default.toml` `[oauth21]` defaults block.
3. **Ports & test doubles**:
   - Add `crates/core/src/ports/client_resolver.rs` (`ClientResolver` trait) and export from `crates/core/src/ports/mod.rs:1`.
   - `crates/core/src/ports/identity_provider.rs:7`: add `authorization_url(&self, redirect_uri: &str, state: &str, nonce: &str) -> Result<String>`.
   - `crates/core/src/ports/repository.rs:68`: add the eight OAuth 2.1 transaction/code methods to `SessionRepository`.
   - Update `crates/test-utils/src/lib.rs` (`MockRepository`, `MockIdentityProvider`, new `MockClientResolver`) and all in-crate test doubles (`crates/core/src/service/mod.rs:787,914`, `crates/server/src/reaper.rs:433`, `crates/core/tests/assertion.rs:837`, `crates/core/tests/refresh.rs:960,1338`, `crates/core/tests/user_admin.rs:1807`, `crates/server/tests/request_leak_oracle.rs:269`).
   - Add OAuth 2.1 persistence conformance cases to `crates/test-utils/src/session_contract.rs` (or a sibling `oauth21_contract.rs` invoked from every adapter test module).
4. **Providers & ClientResolver adapters**:
   - `crates/adapters/src/shared/discovery.rs:10-105`: parse optional `authorization_endpoint`, check via `check_pinned_origin`, and validate via `parse_discovered_endpoint`.
   - `crates/adapters/src/oidc/mod.rs:34-128,175`: resolve `authorization_endpoint` (running discovery when absent), store `scopes` and `additional_params`, and implement `authorization_url`.
   - `crates/providers/src/apple.rs:297`: implement `authorization_url` returning `Error::ConfigError`.
   - Add `StaticClientResolver` (`crates/adapters/src/static_clients/mod.rs`) and `NoopClientResolver` (`crates/adapters/src/noop/mod.rs`).
5. **Storage adapters (all five)**:
   - `crates/adapters/src/sqlite/mod.rs:21,1083`: add `oauth_auth_transactions` and `oauth_auth_codes` tables/indexes to `MIGRATIONS`, implement the eight methods, and sweep both tables in `cleanup_expired_sessions`.
   - `crates/adapters/src/postgres/mod.rs:21,196,1038`: same two tables with `TIMESTAMPTZ`/`JSONB`, extend `42501` privilege probe, implement the eight methods, and sweep both tables in `cleanup_expired_sessions`.
   - `crates/adapters/src/dynamo/schema.rs` & `crates/adapters/src/dynamo/mod.rs:1994`: add `AUTH_TX#` / `AUTH_CODE#` item encoders/decoders, strongly consistent `GetItem`/`UpdateItem`/`TransactWriteItems` implementations, and expired-item sweep in `cleanup_expired_sessions`.
   - `crates/adapters/src/lmdb/mod.rs:49,235,725`: bump `.max_dbs(7)`, add `oauth_auth_tx` and `oauth_auth_codes` DBs, implement atomic `RwTxn` methods, and sweep both DBs in the 256-key batched reaper.
   - `crates/adapters/src/valkey/mod.rs:58,886`: add `{prefix}oauth_tx:*` and `{prefix}oauth_code:*` keys and Lua `EVAL` scripts for conditional transitions and code consumption.
6. **Core service flows**:
   - `crates/core/src/service/mod.rs:60,131,195`: add `client_resolver: Box<dyn ClientResolver>` to `AppService`; update `build_access_token` (`crates/core/src/service/mod.rs:131`) to stamp `oauth21.effective_issuer` on `oauth_client` tokens; extend `validate_access_token` (`crates/core/src/service/mod.rs:195`) for `oauth21.effective_issuer` + configured resource audiences.
   - Add `crates/core/src/service/oauth21.rs` implementing `oauth_authorize`, `oauth_callback`, `oauth_get_transaction`, `oauth_approve_transaction`, `oauth_deny_transaction`, and `oauth_exchange_code` (reusing `service::assertion::bind` and the registration-policy helper from `crates/core/src/service/exchange.rs:69-119`).
   - `crates/core/src/service/refresh.rs:41,78`: extend `RefreshRequest` with optional `client_id`, `resource`, `scope` and enforce `oauth21.enabled`, `oauth_client` binding, and scope downscoping.
7. **Server routes, error mapping, and bootstrap**:
   - `crates/server/src/error.rs:81,130,695`: map `InvalidClient` (`invalid_client`) next to #81's `InvalidTarget` / `InvalidScope` arms, and update the `OAuthErrorEnvelope` enum-count test at line 696 from #81's 10 to 11.
   - Add `crates/server/src/routes/oauth21.rs` for `GET /.well-known/oauth-authorization-server`, `GET /authorize`, and `GET /callback` (building the consent cookie `Set-Cookie` header with `Path=<config.oauth21.effective_consent_cookie_path()>`), plus internal handlers in `crates/server/src/routes/internal.rs:33` (`GET /oauth/transactions/{tx_id}`, `POST /oauth/transactions/{tx_id}/approve`, `POST /oauth/transactions/{tx_id}/deny`, mounting `/approve` and `/deny` inside `no_store_layer`).
   - `crates/server/src/routes/token.rs:21,98,213`: add optional `code_verifier`, `client_id`, `resource`, `scope` to `RawTokenForm` / `TokenForm` and gate the OAuth 2.1 `authorization_code` `TokenGrant` parsing on `state.config.oauth21.enabled`.
   - `crates/server/src/routes/mod.rs:16` & `crates/server/src/bootstrap.rs:383,764,998,1022,1730`: mount public OAuth 2.1 routes conditionally when `oauth21.enabled = true` (placing `/authorize` and `/callback` inside `no_store_layer`, and `/.well-known/oauth-authorization-server` outside with `Cache-Control: public, max-age=300`), mount internal OAuth 2.1 routes conditionally when `internal_api.enabled && oauth21.enabled`, wire `StaticClientResolver`/`NoopClientResolver`, lift `authorization_endpoint` in `provider_config_to_oidc`, and verify upstream `authorization_endpoint` presence at startup on exchange roles.
8. **Code-side schemas, docs, and tests**:
   - Update `schemas/datamodel.schema.json` (`AuthTransaction`, `AuthorizationCode`, `AuditEvent.event_type` / `outcome.reason`), `schemas/internal-api.schema.json` (three OAuth transaction operations and response/request `$defs`), `schemas/dynamodb/table-design.json` (`AUTH_TX#`, `AUTH_CODE#`), `README.md`, `apps/website/src/content/docs/guides/api-reference.md`, and add a `.changeset/` entry.
   - Tests: disabled-by-default `404` on all six new routes and unchanged `/token` behavior; `/authorize` direct-400 on unknown `client_id` or mismatched `redirect_uri` (never redirects), including near-miss `redirect_uri` values (case, trailing slash, port, extra query, percent-encoding); duplicated recognised parameters; PKCE `plain`/missing rejection and malformed (non-43-character or non-base64url) `code_challenge`; per-IP throttle `429` on `/authorize` before any store write; `/callback` with a `state` whose secret half is wrong leaving the transaction claimable by the genuine callback; metadata `issuer` byte-equal to the redirect `iss` and the JWT `iss`; enforce-mode audit failure on `/approve` yielding no redeemable code; RFC 8707 `resource` mismatch at `/authorize` and `/token`; RFC 9207 `iss` present on every client redirect (success and error); `/callback` nonce verification, `domain_allowlist` and `Suspended` enforcement, and `Set-Cookie` attributes (`HttpOnly; Secure; SameSite=Lax; Path=<consent_cookie_path>; Max-Age=<tx_ttl>`) covering both the default path derived from `consent_url` and an explicit `consent_cookie_path` override; config-load rejection of invalid `consent_cookie_path` values (empty string, missing leading `/`, whitespace or control characters, `;`, `?`, `#`, `\`, `.` or `..` segments, length > 256) and of a `consent_url` whose derived path violates `CookiePath` (such as `;` or length > 256) when `consent_cookie_path` is omitted; `/approve` nonce-mismatch `403` preserving the transaction; pre-allocated `ses_…` matching `GET /internal/users/{id}/sessions` and revocable via `DELETE /internal/users/{id}/sessions/{sessionId}`; single-use auth code consumption and replay revocation of the issued session family + `oauth_code_replay_detected` audit event; `Cache-Control: no-store` and `Pragma: no-cache` on `/authorize`, `/callback`, `/token`, `/approve`, `/deny`; `Secret<T>` leak tests confirming no code, verifier, nonce, or hash appears in logs, spans, or audit events.
9. **Order**: domain/errors/config → ports & conformance suite → five storage adapters & provider `authorization_url` → core `oauth21` & `refresh` flows → HTTP routes & bootstrap → schemas, docs, and E2E tests.

---

## Merge plan

0. **Prerequisite ordering**: merge change #81 (`2026-12-01-multi_audience_session_isolation.md`) first. Before folding this change spec into canonical pages, reconcile any overlapping edits in `.specs/canonical-types.schema.json` (`OAuthErrorEnvelope`), `01-domain-model.md` (`TokenResponse`, `AccessTokenClaims`, `AuditEventType`), `03-service-flows.md` (`refresh`, `build_access_token`, `validate_access_token`), `04-http-api.md` (`POST /token request`, `Error mapping`), `06-configuration.md` (`[oauth21]`, `[oauth21.resources.*]`), and `.specs/service/specs/canonical-types.schema.json` (`TokenResponse`, `AccessTokenClaims`, `AuditEventType`) against the merged #81 text. Change #83 (`2026-12-01-oauth21_cimd_resolver.md`) merges after this change.
1. Apply each `Proposed changes` block to its canonical page and bump each touched page's `**Date:**`.
2. Fold the repo-wide `Type changes` fragment into `.specs/canonical-types.schema.json` and the service `Type changes` fragment into `.specs/service/specs/canonical-types.schema.json`.
3. Flip this file's `**Status:**` to `Merged`, add `**Merged:** YYYY-MM-DD`, and move it to `.specs/changes/merged/`.
4. Update `.specs/README.md`: move the row's link to `changes/merged/` and status to `Merged`.

---

## Assumptions and open questions

### Assumptions

- Prerequisite change #81 (`2026-12-01-multi_audience_session_isolation.md`) supplies `[oauth21.resources.<name>]`, the `oauth_client` session kind (`audience`, `client_id`, `scopes` on `Session`), and multi-audience access-token minting.
- The OAuth 2.1 public endpoints (`/authorize`, `/callback`) and the host application's `consent_url` (and any sibling or sub-path consent API covered by `consent_cookie_path`) are served on the same origin (for example behind a reverse proxy), so the host-only `SameSite=Lax; Secure; HttpOnly` consent cookie set by `/callback` with `Path=<consent_cookie_path>` is delivered to the host application.
- `GET /.well-known/oauth-authorization-server` serves root-mounted (origin-level) issuers directly; deployments whose effective issuer carries a non-empty path component (for example `https://app.example.com/auth`) forward or mirror the RFC 8414 §3 origin-root URL (`/.well-known/oauth-authorization-server/auth`) to this route at their reverse proxy.
- The upstream provider named by `oauth21.upstream_provider` supports standard OIDC authorization code flow with `GET /callback` redirects (`adapter = "oidc"`).
- The public router is reachable under the effective OAuth 2.1 issuer: `<effective_issuer>/authorize`, `/token`, `/revoke`, and `/keys` all reach this service (directly or through a reverse proxy that strips `server.base_path`), and `oauth21.upstream_redirect_uri` reaches `GET /callback`. A distinct `oauth21.issuer` is a second public name for the same router, not a second deployment.
- The host application submits consent decisions from its own backend using state-changing requests (`POST`) from its consent page. The `SameSite=Lax` consent cookie is withheld from cross-site `POST`s, which is what stops a third-party page from driving an approval; a host application that triggers `/approve` from a `GET` navigation forfeits that protection. The host application also expires the consent cookie after a decision.
- One authorization is in flight per browser at a time; a second `/callback` in the same browser replaces the consent cookie and strands the first transaction until it expires.
- OAuth 2.1 clients send `redirect_uri` on the `authorization_code` token request (RFC 6749 §4.1.3). The OAuth 2.1 draft drops that parameter in favour of PKCE; this change keeps it required, as issue #82 specifies, and a client that omits it receives `invalid_request`.

### Decisions

- *Pre-allocated `session_id` via pre-allocated `family_id`.* **`approve` mints `family_id = new_family_id()`, stores it on `AuthorizationCode`, and returns `session_id_for_family(&family_id)` (`ses_…`).** Because `session_id_for_family` is a one-way SHA-256 derivation from `family_id`, pre-allocating `family_id` is the only mechanism that guarantees the exact same `ses_…` identifier is returned by `/approve`, stamped as `sid` on `oauth_client` access JWTs (per #81), listed by `GET /internal/users/{id}/sessions`, and accepted by `DELETE /internal/users/{id}/sessions/{sessionId}` without adding a reverse index to any adapter.
- *Embed `tx_id` in `upstream_state`.* **`upstream_state` is `<tx_id>.<base64url(32 random bytes)>`, stored as `upstream_state_hash = SHA-256(upstream_state)`.** Keeps every `GET /callback` lookup a strongly consistent primary-key read on `AUTH_TX#<tx_id>` with 256 bits of unguessable entropy, avoiding GSI1 eventual-consistency hazards on DynamoDB and avoiding secondary index databases on LMDB and Valkey.
- *Consumed authorization codes are retained until `retain_until`.* **First redemption marks `consumed_at` and extends `retain_until` using `token.refresh_reuse_retention` (capped at the refresh TTL) instead of deleting the row.** Deleting on redemption would make replay indistinguishable from an unknown code; retaining the consumed record mirrors `RetiredRefreshToken`, reuses an existing operator-configured window, and lets a replay atomically identify and revoke the issued `family_id`.
- *Consume the authorization code before PKCE and parameter checks.* **`consume_authorization_code` executes ahead of verifier, client, redirect, and resource matching.** Prevents online guessing of `code_verifier` against one code and guarantees single-use under concurrent redemption attempts; if a valid code was already redeemed legitimately, any subsequent attempt immediately triggers replay revocation.
- *Metadata caching policy.* **`GET /.well-known/oauth-authorization-server` emits `Cache-Control: public, max-age=300`.** The document contains no credentials or per-user state; a 5-minute public cache prevents discovery request storms across MCP clients while matching the cacheable posture of `/keys` and `/.well-known/openid-configuration` outside `no_store_layer`.
- *Configurable `consent_cookie_path` without a `consent_url`-prefix restriction.* **`oauth21.consent_cookie_path` defaults to the URL path of `consent_url` and accepts any validated `/`-prefixed `CookiePath` without requiring it to be a prefix of `consent_url`'s path.** Defaulting to `consent_url`'s path covers both the consent page and sub-path APIs (such as `/oauth/consent/api/*`) with no extra configuration. Allowing any validated `/`-prefixed path supports shared-parent layouts (setting `/oauth` when `consent_url` is `/oauth/consent` and the API is `/oauth/api/*`) and sibling-API SPA layouts (setting `/api/oauth/consent` when only the API endpoint reads the `HttpOnly` cookie) without forcing operators to widen the cookie to `/`. Validating both an explicit `consent_cookie_path` and the `consent_url`-derived fallback path through `CookiePath` at config load blocks cookie-attribute injection (`;`), CRLF injection, query/fragment ambiguity, oversized paths, and dot-segment traversal before any `Set-Cookie` header is emitted.
- *OAuth 2.1 transaction and code persistence lives on `SessionRepository`.* **All five session adapters (DynamoDB, PostgreSQL, SQLite, LMDB, Valkey) store `AUTH_TX` and `AUTH_CODE` alongside sessions and single-use records.** Matches the precedent set by `SingleUseRecord`, works with split `[repository]` + `[session_repository]` topologies without a new config section, and reuses the existing session reaper and `POST /internal/sessions/cleanup`.
- *Snapshot client metadata on `AuthTransaction`.* **Store `client_name`, `client_uri`, `logo_uri`, and verified `redirect_uri` on `AuthTransaction` at `/authorize`.** Lets split-role `admin` processes serve `/internal/oauth/transactions/*` with `NoopClientResolver` and zero outbound network calls, which becomes essential once change #83 adds remote CIMD fetches.
- *Reset transaction `expires_at` on `AwaitingConsent`.* **Entering `AwaitingConsent` sets `expires_at = now + tx_ttl`, matching the consent cookie's `Max-Age`.** Upstream MFA login time does not eat into the time a user has on the host application's consent screen.
- *Consent `approve` and `deny` audit via `AdminMutationKind`.* **`OauthConsentApproved` and `OauthConsentDenied` extend `AdminMutationKind`.** Reuses the existing operator-attribution and mandatory durability pipeline of every other `/internal/*` mutation.
- *`approved_scopes` is bounded by the resource profile, not by the client's request.* **`/approve` requires `approved_scopes ⊆ resource.scopes` and does not additionally require `approved_scopes ⊆ tx.requested_scopes`.** Issue #82 makes the host application the policy authority; it must be able to grant a default scope set when a client omits `scope` and to narrow a request, and RFC 6749 §3.3 lets an authorization server issue a scope different from the one requested provided the token response reports it, which `TokenResponse.scope` does. The consent details response carries `requested_scopes` so the host application can choose to enforce the stricter subset rule itself.
- *`S256` challenges are validated to their exact shape.* **`code_challenge` must be exactly 43 base64url characters rather than RFC 7636's general 43–128 `unreserved` range.** `S256` is the only accepted method and its output is always a 43-character unpadded base64url SHA-256 digest; any other shape can never verify, so rejecting it at `/authorize` fails fast and keeps unverifiable transactions out of storage.
- *No browser-binding cookie between `/authorize` and `/callback`.* **The upstream leg is bound by the 256-bit `upstream_state` secret and the upstream `nonce` only.** A callback URL replayed into another browser can at worst land that browser on a consent screen for a transaction whose `code_challenge` and `redirect_uri` belong to whoever started it; the resulting code is redeemable only with the initiator's PKCE verifier at the initiator's registered `redirect_uri`, and the consent screen shows the authenticated identity before any approval. The consent cookie then binds the approval itself to the browser that completed the upstream login.
- *Zero-scope approvals are allowed.* **`/approve` accepts an empty `approved_scopes` array even when the resource defines scopes.** A resource may gate some operations on audience alone, #81 already models an `oauth_client` session with `scopes = []` (the `scope` claim is omitted), and refusing consent has its own route in `/deny`; rejecting the empty set would force host applications to invent a placeholder scope.
- *Exact string match on `redirect_uri`.* **`GET /authorize` requires `redirect_uri` to equal a configured entry verbatim.** Prevents open-redirect bypasses through path traversal or query/host normalization.

### Open questions

- Should static `[oauth21.clients.*]` `redirect_uris` also support RFC 8252 §7.3 dynamic ephemeral port matching for `http://127.0.0.1` / `http://[::1]` loopback URIs, as change #83 does for CIMD-resolved clients? This change keeps strict verbatim matching for static clients because the operator writes each entry and can pin the port; the cost is that a native client binding an ephemeral loopback port cannot be registered statically and must use CIMD, and that the two client kinds differ both in matching rule and in mismatch error (`invalid_request` here, `invalid_client` in #83). Adopting the loopback rule for static clients would remove the first difference; unifying the error code would need #83's fixed-response rationale applied to static clients too.
- For deployments where the host application's `consent_url` sits on a sibling subdomain of `oauth21.issuer` rather than the same origin, should `[oauth21]` expose an optional `consent_cookie_domain` setting?
