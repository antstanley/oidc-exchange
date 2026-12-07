# HTTP API, Roles, and Bootstrap

**Status:** Implemented · **Date:** 2026-12-04 · **Owner:** Ant Stanley · **Scope:** crates/server

The axum layer: routes, middleware, the `role`-based route/adapter selection, the
startup sequence, and the domain-error-to-HTTP mapping. Lives in `crates/server/src/`.

## Routes

### Public (mounted for roles `exchange` and `all`)

| Method | Path | Handler | Purpose |
|---|---|---|---|
| GET | `/health` | `health` | `{"status":"ok"}` — mounted for every role |
| POST | `/token` | `token` | exchange (`authorization_code`/`id_token`) and refresh (`refresh_token`) |
| POST | `/revoke` | `revoke` | RFC 7009 revocation of the session the presented credential names: 200 for invalid/unknown tokens, 503 on backend failure or if the session was refreshed too often meanwhile |
| GET | `/keys` | `keys` | JWKS (`{"keys":[…]}`) from `KeyManager::public_jwks`, with the active signing key first |
| GET | `/.well-known/openid-configuration` | `openid_config` | discovery document |
| POST | `/nonce` | `nonce` | mint a single-use nonce for the direct ID-token grant; mounted only when `grants.id_token = true` |
| GET | `/.well-known/oauth-authorization-server` | `oauth_metadata` | RFC 8414 Authorization Server metadata (`Cache-Control: public, max-age=300`); mounted only when `oauth21.enabled = true` |
| GET | `/authorize` | `oauth_authorize` | OAuth 2.1 authorization entry: validates client, `redirect_uri`, PKCE `S256`, RFC 8707 `resource`, and `scope`, persists `AUTH_TX`, and redirects `302` to upstream IdP; mounted inside `no_store_layer` only when `oauth21.enabled = true` |
| GET | `/callback` | `oauth_callback` | Upstream OIDC callback: redeems upstream `code`, verifies `id_token` + `nonce`, enforces registration policy, sets browser-binding consent cookie, and redirects `302` to `consent_url`; mounted inside `no_store_layer` only when `oauth21.enabled = true` |

The three OAuth 2.1 routes are mounted **only** when `oauth21.enabled = true` (absent and
returning `404` when `oauth21.enabled = false`). Like every public route they sit behind the
access log and concurrency guard described under Middleware stack. `/authorize` and `/callback`
are also rate-limited per address; the metadata document is not.

### Internal (mounted for roles `admin` and `all` only when `internal_api.enabled = true`, behind operator authentication)

These routes are mounted only when `internal_api.enabled = true` and `server.role` is
`admin` or `all`; with the flag false (the default) no internal routes exist regardless of
role. When mounted they sit behind operator authentication (see Middleware stack).

Operator tokens (the `operator_token` mechanism, see Middleware stack) are verified against the
matching published key when the token header's `kid` and `alg` match a published key. Otherwise, they fall back to verification with the active signing
key so older operator tokens issued without a `kid` header keep working.

| Method | Path | Purpose |
|---|---|---|
| GET | `/internal/stats` | aggregate user/session counts (`AdminStats`); `users.recount` is present only when the store knows the user counts to be off: `running` while a recount has not finished, `needed` when a stored count was unusable and read as `0` (DynamoDB only) |
| POST | `/internal/stats/recount[?start=true]` | one bounded step of `UserRepository::recount_users`; returns `UserRecount` `{ "state": "running" \| "complete" \| "needed" \| "idle", "examined", "counted" }`. `start=true` (`UserRecountMode::Start`) starts a recount if none is running; without it, or with `start=false` (`Continue`), the call only carries on with a running recount, and with none running changes nothing and reports `complete`, `needed` or `idle`. Neither starts a running recount again. The operator starts with `start=true` and repeats the call without it until `state` is no longer `running`. Any other `start` (empty, repeated, not `true`/`false`) is `400` (`invalid_request`, a fixed description that does not echo the value), refused before the store is read. Like the session cleanup it changes no user, so it is logged with the operator (`user recount step`) and not audited. `409` (`conflict`) if another recount started while the step ran, or the step collided with other writes too often; the call can be repeated. Only DynamoDB has work to do (see [08-persistence.md](08-persistence.md)) |
| POST | `/internal/sessions/cleanup` | run `cleanup_expired_sessions` once; returns `{ "deleted": <count> }` |
| GET | `/internal/users` | list users one page at a time: optional `cursor` (the previous page's `next_cursor`) and `limit` (default 50, at most 200; `0` is a `400`); `200` `UserPage` `{ "users", "next_cursor" }`, where `next_cursor` is `null` only after the last page and a page can be short before then; `400` (`invalid_request`) for an `offset` parameter, which has been removed, or a cursor this store did not issue |
| POST | `/internal/users` | create user (`NewUser`) → 201; `400` (`invalid_request`) for a body that is not a `NewUser` |
| GET | `/internal/users/{id}` | get user (404 if absent) |
| PATCH | `/internal/users/{id}` | update user (`UserPatch`; 404 if absent); `400` (`invalid_request`) for a body that is not a `UserPatch`, a status change the user lifecycle does not allow, any status on a deleted user (also one deleted while the request runs), or a reserved claim name; `409` (`conflict`) when too many other requests change the user at the same time. Neither `400` nor `409` changes anything |
| DELETE | `/internal/users/{id}` | soft-delete user, revoke their sessions and cancel their unredeemed authorization codes (404 if absent); `400` (`invalid_request`) for a user who is already deleted; `409` (`conflict`) when too many other requests change the user at the same time |
| GET | `/internal/users/{id}/claims` | read claims (404 if absent) |
| PUT | `/internal/users/{id}/claims` | replace claims (404 if absent); `400` (`invalid_request`) for a body that is not a JSON object or a reserved claim name |
| PATCH | `/internal/users/{id}/claims` | merge claims (404 if absent); `400` (`invalid_request`) for a body that is not a JSON object or a reserved claim name |
| DELETE | `/internal/users/{id}/claims` | clear claims (404 if absent) |
| GET | `/internal/users/{id}/sessions` | list the user's live sessions, newest first, at most 50; 404 for an unknown or soft-deleted user |
| DELETE | `/internal/users/{id}/sessions/{sessionId}` | revoke one session by the opaque id that the list or `/approve` returned; `204`; a session whose authorization code has not been redeemed is revoked by cancelling the code; 404 for an unknown or soft-deleted user, or an id that is neither one of that user's live sessions nor one of those |
| DELETE | `/internal/users/{id}/sessions` | revoke sessions of the user, including those whose authorization code has not been redeemed — all families when `session_kind` is omitted, or only families matching optional query `session_kind=first_party\|oauth_client` (preserving families of the other kind); `200 { "sessions_revoked": <n> }` (`0` when none matched); `400` (`invalid_request`) for any invalid `session_kind` value (including empty string); `404` for an unknown user. Works for a suspended or soft-deleted user too |
| PATCH | `/internal/users/{id}/sessions/{sessionId}/scopes` | narrow the granted `scopes` of an `oauth_client` session, live or with an authorization code that has not been redeemed (`{ "scopes": string[] }`); `200` updated `SessionSummary`; `404` for an unknown or soft-deleted user or an id that names no such session of that user; `400` (`invalid_request`) for a body that is not a `NarrowSessionScopesRequest`, a `first_party` session, malformed scope syntax, more than 64 scopes, or adding any scope not already granted; `409` (`conflict`) if a concurrent redemption, rotations or narrowings exhaust the update retry budget, in which case nothing was narrowed; a body equal to the current scopes is a `200` no-op that writes and audits nothing |
| GET | `/internal/oauth/transactions/{txId}` | return `AwaitingConsent` transaction details, including the verified `redirect_uri`, for the host app consent UI (`OAuthTransactionDetailsResponse`); `404` if unknown, expired, or not in `AwaitingConsent` |
| POST | `/internal/oauth/transactions/{txId}/approve` | accept `OAuthApproveRequest`, verify consent cookie `nonce` and `approved_scopes`, pre-allocate `ses_…`, atomically consume transaction and write `AUTH_CODE`; returns `200` `OAuthApproveResponse` (`{ "session_id", "redirect_to" }`) with `Cache-Control: no-store` and `Pragma: no-cache`; `400 invalid_target` if the transaction's resource profile is no longer configured (the transaction is left to expire), `400 invalid_request` for a body that is not an `OAuthApproveRequest` (see [Request bodies](#request-bodies)), or if `approved_scopes` has more than 64 entries, a malformed scope token, or a scope outside the resource profile (all these `400`s are decided before the nonce is compared, and leave the transaction in place); `403` on nonce mismatch (transaction preserved) or if the user is suspended (transaction consumed), `404` if unknown/expired/wrong state or if the user is deleted |
| POST | `/internal/oauth/transactions/{txId}/deny` | accept `OAuthDenyRequest`, verify consent cookie `nonce`, atomically consume transaction, return `200` `OAuthDenyResponse` (`{ "redirect_to" }`) with `error`, optional `state`, and RFC 9207 `iss` (`Cache-Control: no-store`, `Pragma: no-cache`); `400 invalid_request` for a body that is not an `OAuthDenyRequest`, including an `error` outside `access_denied`, `invalid_scope`, `server_error` and `temporarily_unavailable` (see [Request bodies](#request-bodies)), or for a malformed `error_description`; both are decided before the transaction is looked up or the nonce compared; `403` on nonce mismatch, `404` if unknown/expired/wrong state |

`GET /internal/users/{id}/sessions` responds `200` with `{ "sessions": [SessionSummary…] }`. Each item carries `id`, `provider`, `session_kind`, `audience`, `client_id` (`null` for `first_party`), `client_name` (`null` for `first_party`), `scopes` (`[]` for `first_party`), `user_agent`, `ip_address`, optional `location` (omitted when none was recorded), `created_at`, and `expires_at`. `PATCH /internal/users/{id}/sessions/{sessionId}/scopes` returns the same `SessionSummary` object (`200`) reflecting the narrowed `scopes`, which take effect on the next refresh immediately.

The three `/internal/oauth/transactions/*` routes are mounted **only** when
`internal_api.enabled = true` **and** `oauth21.enabled = true` (absent and returning `404` when
`oauth21.enabled = false`); they form the host-app consent seam described in
[03-service-flows.md](03-service-flows.md) → OAuth 2.1 authorization server flows.

`DELETE /internal/users/{id}/sessions/{sessionId}` revokes only that family (`204`; repeating after success or targeting another user's id is `404`). `DELETE /internal/users/{id}/sessions?session_kind=<kind>` validates `session_kind` (`first_party` or `oauth_client`) before user lookup, returning `400` (`invalid_request`) on any unrecognized or empty value without probing user existence; when valid, it revokes only live sessions (and retained retirement records) of that kind while preserving families of the other kind and returns `200 { "sessions_revoked": <n> }` (repeating or matching none returns `{ "sessions_revoked": 0 }`). Unfiltered `DELETE /internal/users/{id}/sessions` and `DELETE /internal/users/{id}` revoke every family of the user regardless of `session_kind`. If suspending or deleting a user fails after the status was written, unfiltered `DELETE /internal/users/{id}/sessions` removes the sessions and codes that are left ([03-service-flows.md](03-service-flows.md) → Revoking or narrowing a session before its code is redeemed). It is the only session route that accepts a deleted user. Auth and other error behaviour are those of every internal route; the `404` body is the existing `not_found` error.

`/approve` returns a `session_id` before the session exists: the client still has to redeem the authorization code, within `oauth21.auth_code_ttl`. In that time the three session routes act on the code. `DELETE …/sessions/{sessionId}`, and `DELETE …/sessions` unless it is limited to `first_party`, cancel it, so that the client's `POST /token` answers `invalid_grant`; `sessions_revoked` counts it as a session. `PATCH …/scopes` narrows it, so that the session opens with the narrowed scopes; the returned `SessionSummary` has `null` for `user_agent` and `ip_address`, no `location`, the time of approval as `created_at`, and the time by which the code must be redeemed as `expires_at`. `GET …/sessions` lists live sessions only. Suspending or deleting the user cancels the code as well. All of this holds when the client redeems the code at the same moment: after a successful answer the code opens no session, or none with more scopes ([03-service-flows.md](03-service-flows.md) → Revoking or narrowing a session before its code is redeemed). It does not affect what the user approves after the call.

### Request bodies

Every internal route that takes a JSON body reads it with `JsonBody<T>` (`extract.rs`), never
axum's `Json<T>` directly. A body the route cannot use is refused before the handler runs, so
nothing is looked up, compared, or changed, with the `400 invalid_request` envelope of
[Error mapping](#error-mapping-errorrs) rather than axum's plain-text `415`, `400` or `422`:

| Body | `error_description` |
|---|---|
| no `Content-Type: application/json` | `malformed request body: expected Content-Type: application/json` |
| not JSON, empty, a missing or unknown field, a value of the wrong type, or an enum value outside the schema (such as `/deny`'s `error`) | `malformed request body: not a valid <T>` |

`<T>` is the body's `$defs` name in `schemas/internal-api.schema.json`: `NewUser`, `UserPatch`,
`ClaimsMap`, `NarrowSessionScopesRequest`, `OAuthApproveRequest` or `OAuthDenyRequest`. The
description never repeats serde's message, which echoes caller input (an unknown field's name, a
rejected value) and Rust type names. One description covers syntax and shape errors because
serde_json reports some shape errors, such as a number where `/deny`'s `error` string belongs, as
syntax errors. A body over `server.max_request_body_bytes` keeps the body limit's `413` (see
Middleware stack).

Internal routes read their path parameters with `PathParams<T>` and `GET /internal/users` reads
its query with `QueryParams<T>` (`extract.rs`), never axum's `Path` or `Query` directly, so these
are refused with the same envelope and a fixed description, never axum's plain-text
`Invalid URL: …` or `Failed to deserialize query string: …`, which repeat the caller's input:

| Request | `error_description` |
|---|---|
| a path parameter whose percent-encoding is not valid UTF-8 (`/internal/users/%ff`), on every `{id}`, `{sessionId}` and `{txId}` route | `malformed request path: a path parameter is not valid UTF-8` |
| a `GET /internal/users` query with a `limit` that is not an unsigned 32-bit integer, or a repeated `cursor`, `limit` or `offset` | `malformed query string: a parameter is repeated or its value has the wrong type` |

The path is decided before the body is read, so a bad path with an unusable body gets the path's
refusal. `DELETE /internal/users/{id}/sessions` maps its own query refusal to
`400 invalid_request` with its `session_kind` description. The operator-auth layer runs before
any handler's extractors, so a request without a valid credential is `401` whatever its path,
query or body.

A user that `GET /internal/users/{id}` or `GET /internal/users/{id}/sessions` does not find is
the `NotFound` row of [Error mapping](#error-mapping-errorrs) like every other `404`: `not_found`
with its fixed description, never the `{id}` the caller sent. The id is logged with the request.

The public form routes read their bodies through their own extractors over `FormBody<T>`
(`extract.rs`), never axum's `Form` directly, and answer RFC 6749 §5.2's JSON
`400 invalid_request` (RFC 7009 §2.2.1 for `/revoke`) instead of axum's plain-text `415` or `422`:
a body that is not a urlencoded form, including one without
`Content-Type: application/x-www-form-urlencoded` or with a repeated parameter, is
`malformed request body: expected a urlencoded form`; a form without `grant_type` (`/token`) or
`token` (`/revoke`) is `missing required parameter: <name>`; an empty `token` is
`the token parameter must not be empty`. A body over `server.max_request_body_bytes` keeps the
body limit's `413` on both.

### POST /nonce

Takes no body and returns `{"nonce": "<base64url>", "expires_in": <seconds>}`. The nonce
is 32 random bytes, base64url-no-pad; only its SHA-256 hex digest is stored. The route is
unauthenticated by necessity — the caller holds no credential yet — and is not mounted at
all when the direct grant is disabled, so an operator who leaves the default in place
gains no new public surface.

### POST /token request

`application/x-www-form-urlencoded`. `grant_type` is required and **binding**: it alone
selects the flow, and a request may carry only the parameters its declared grant defines.

```
# code exchange:  grant_type=authorization_code & code=… & redirect_uri=… & provider=google
# direct token:   grant_type=id_token & id_token=… & provider=google
#                 [& provider_access_token=…]
# refresh:        grant_type=refresh_token & refresh_token=…
#                 [& resource=…] [& client_id=…] [& scope=…]
# OAuth 2.1 code (oauth21.enabled = true; no provider):
#                 grant_type=authorization_code & code=… & code_verifier=…
#                 & redirect_uri=… & client_id=… & resource=…
```

| `grant_type` | Required parameters | Optional parameters | Rejected if present |
|---|---|---|---|
| `authorization_code` | `provider`, `code`, `redirect_uri` | — | `id_token`, `refresh_token`, `provider_access_token`, `resource` (`invalid_target`), `client_id`, `scope` |
| `id_token` | `provider`, `id_token` | `provider_access_token` | `code`, `redirect_uri`, `refresh_token`, `resource` (`invalid_target`), `client_id`, `scope` |
| `refresh_token` | `refresh_token` | `resource`, `client_id`, `scope` | `provider`, `code`, `redirect_uri`, `id_token`, `provider_access_token` |

A parameter this server knows but that belongs to another grant is **rejected**, not ignored
— RFC 6749 §3.2's "MUST ignore unrecognized request parameters" covers parameters the server
does not recognise, which these are not. Parameters outside this set entirely are ignored.

`resource`, `client_id`, and `scope` join the set of parameters this server knows. Before this
change they were outside that set and silently ignored on every grant; a first-party caller
that sent any of them now gets the rejection tabulated above on the exchange grants, and on
`refresh_token` gets `invalid_grant` for `client_id`, `invalid_scope` for `scope`, and
`invalid_target` for a `resource` other than `[token].audience`. A caller that sends none of
them sees no change.

When `oauth21.enabled = false` (default), `code_verifier` is not recognised and `grant_type=authorization_code` always requires `provider` (first-party); `resource`, `client_id`, and `scope` keep their existing refresh/rejection rules. When `oauth21.enabled = true`, `POST /token` dispatches on the declared `grant_type` and — for `authorization_code` — the presence or absence of `provider`:

| `grant_type` | Mode selector | Required parameters | Optional parameters | Rejected if present |
|---|---|---|---|---|
| `authorization_code` | `provider` present (first-party) | `provider`, `code`, `redirect_uri` | — | `id_token`, `refresh_token`, `provider_access_token`, `code_verifier`, `client_id`, `resource` (`invalid_target`), `scope` |
| `authorization_code` | `provider` absent (OAuth 2.1) | `code`, `code_verifier`, `redirect_uri`, `client_id`, `resource` | — | `id_token`, `refresh_token`, `provider_access_token`, `scope` |
| `id_token` | `grants.id_token = true` | `provider`, `id_token` | `provider_access_token` | `code`, `redirect_uri`, `refresh_token`, `code_verifier`, `client_id`, `resource` (`invalid_target`), `scope` |
| `refresh_token` | first-party or OAuth 2.1 (decided by stored session kind) | `refresh_token` | `client_id`, `resource`, `scope` | `provider`, `code`, `redirect_uri`, `id_token`, `provider_access_token`, `code_verifier` |

Because `/token` is already mounted inside `no_store_layer`, every OAuth 2.1 token response (success or error) carries `Cache-Control: no-store` and `Pragma: no-cache`.

The client names the provider (`provider=google`), not a raw issuer URL. The handler parses
the form into a `TokenGrant` before calling the service, so a request whose fields do not
match its declared grant never reaches `AppService`. Response body is `TokenResponse`
([01-domain-model.md](01-domain-model.md)); it carries a `refresh_token` on every grant,
including `refresh_token`, and a client must discard the token it presented once it holds
the replacement (RFC 6749 §6). With `token.refresh_rotation = false` the refresh grant
returns no `refresh_token` and the presented one stays valid.

The direct grant requires the ID token to carry a `nonce` claim whose value came from this
service's `POST /nonce`; the client passes that value into the provider's authentication
request and does not resend it here — the service reads it from the verified assertion.
`provider_access_token` is optional and carries the provider access token co-issued with
the ID token, so the `at_hash` binding can be verified. When `grants.id_token = false` an
`id_token` field is rejected with `unsupported_grant_type` whatever `grant_type` declares,
so the switch cannot be evaded by the field-presence branch selection.

Token-endpoint errors, in the RFC 6749 §5.2 envelope:

| Condition | HTTP | `error` | `error_description` |
|---|---|---|---|
| `grant_type` absent | 400 | `invalid_request` | `missing required parameter: grant_type` |
| `grant_type` present but not one of the three (including empty) | 400 | `unsupported_grant_type` | `The grant_type parameter is not supported` |
| an `id_token` field present while `grants.id_token = false` | 400 | `unsupported_grant_type` | `The grant_type parameter is not supported` |
| a required parameter of the declared grant absent | 400 | `invalid_request` | `missing required parameter: <name>` |
| a parameter of another grant present | 400 | `invalid_request` | `<name> is not a parameter of the <grant_type> grant` |
| `resource` present on an exchange grant (`authorization_code` or `id_token`) | 400 | `invalid_target` | `the requested resource target is invalid or not permitted for this grant` |
| `resource` on `refresh_token` does not match the family's bound `audience`, or the family's resource profile was removed from config | 400 | `invalid_target` | `the requested resource target is invalid or not permitted for this grant` |
| `client_id` on `refresh_token` is present for a `first_party` family, or absent/mismatched for an `oauth_client` family | 400 | `invalid_grant` | `the provided grant could not be validated` |
| `scope` on `refresh_token` is malformed, or names any scope not in the family's granted `scopes` or no longer allowed by its resource profile | 400 | `invalid_scope` | `the requested scope is invalid, unknown, or exceeds the granted scopes` |

Every `/token` response — success and error alike — carries `Cache-Control: no-store` and
`Pragma: no-cache` (RFC 6749 §5.1 and §5.2; OpenID Connect Core §3.1.3.3). The body of a
successful response *is* the credential — the signed access token and, on exchange, the
plaintext refresh token, whose only copy in flight is that response — and the header is
the origin's sole mechanism for marking it non-storable: a `200` to a `POST` is
heuristically cacheable under RFC 9111 §3, so without the directive a conforming shared
cache is *permitted to store* the credential even though it may never reuse it. The
directives are applied by a route-scoped layer (`middleware/cache_control.rs`) on the
credential-bearing route group — `/token` and `/revoke` — not per handler, so the next
credential-returning route inherits them by being mounted in the group. `/revoke`'s
responses carry no token and RFC 7009 imposes no cache requirement; it is in the group
because its *requests* carry credentials and because a group-level property survives the
refactors that a per-handler memory does not. `/keys` and
`/.well-known/openid-configuration` sit outside the group and keep their own (cacheable)
policy.

### GET /.well-known/openid-configuration

Reports `issuer`, `jwks_uri` (`/keys`), `token_endpoint`, `revocation_endpoint`, supported
grant types (`authorization_code`, `refresh_token`, and — only when `grants.id_token =
true` — `id_token`; the document describes the grants the process actually serves),
`response_types_supported` (`code`), `subject_types_supported` (`public`), and
`id_token_signing_alg_values_supported` populated from `KeyManager::published_algorithms()`,
deduplicated, with the active signing key's algorithm listed first.

### OAuth 2.1 public endpoints

#### GET /.well-known/oauth-authorization-server

Mounted on the public router only when `oauth21.enabled = true`, outside `no_store_layer`, emitting `Cache-Control: public, max-age=300`. Let `issuer` be the effective OAuth 2.1 issuer (`oauth21.effective_issuer`; see [06-configuration.md](06-configuration.md) → `[oauth21]`). The same byte-identical string is the metadata `issuer`, the prefix of every advertised endpoint, the RFC 9207 `iss` redirect parameter, and the `iss` claim of `oauth_client` access JWTs, so a client's RFC 8414 §3.3 issuer comparison and RFC 9207 §2.4 `iss` comparison both succeed by construction. Returns RFC 8414 metadata (`OAuthServerMetadata`):

```json
{
  "issuer": "<issuer>",
  "authorization_endpoint": "<issuer>/authorize",
  "token_endpoint": "<issuer>/token",
  "revocation_endpoint": "<issuer>/revoke",
  "jwks_uri": "<issuer>/keys",
  "response_types_supported": ["code"],
  "grant_types_supported": ["authorization_code", "refresh_token"],
  "code_challenge_methods_supported": ["S256"],
  "token_endpoint_auth_methods_supported": ["none"],
  "revocation_endpoint_auth_methods_supported": ["none"],
  "authorization_response_iss_parameter_supported": true,
  "scopes_supported": ["..."]
}
```

`scopes_supported` is the sorted, deduplicated union of `scopes` across all configured `[oauth21.resources.*]` entries. `revocation_endpoint_auth_methods_supported` is published explicitly because RFC 8414 §2 defaults an omitted value to `client_secret_basic`, whereas `POST /revoke` authenticates no client. The document deliberately omits `registration_endpoint` (Dynamic Client Registration is a non-goal) and never lists `plain` under `code_challenge_methods_supported`.

`oidc-exchange` exposes this route at `GET /.well-known/oauth-authorization-server` (after any configured `server.base_path` strip). Root-mounted deployments whose effective `issuer` has no path component serve RFC 8414 §3 discovery directly from this route. When `issuer` contains a path component (for example `https://app.example.com/auth`), RFC 8414 §3 clients request `/.well-known/oauth-authorization-server/auth` at the origin root; reverse-proxy deployments forward or mirror that origin-root path to this route.

#### GET /authorize

Mounted inside `no_store_layer` (`Cache-Control: no-store`, `Pragma: no-cache`) only when `oauth21.enabled = true`. If `client_id` is missing/unresolved, the handler returns HTTP `400` with `OAuthErrorEnvelope` (`invalid_client`); if `redirect_uri` is missing or not an exact match in `client.redirect_uris`, it returns HTTP `400` (`invalid_request`) for a static client, or `400 invalid_client` for a CIMD-resolved client (see [CIMD metadata advertisement and error handling](#cimd-metadata-advertisement-and-error-handling)). In every case it **never redirects**. Once `client_id` and `redirect_uri` are verified, protocol validation errors redirect `302 Found` to `<redirect_uri>` with `error=<code>`, optional valid `state`, and `iss=<issuer>` (RFC 9207). Valid requests persist `AUTH_TX#{txId}` and return `302 Found` to the upstream provider's `authorization_endpoint`. Only `GET` is served; the response never renders caller-supplied input into HTML.

#### GET /callback

Mounted inside `no_store_layer` (`Cache-Control: no-store`, `Pragma: no-cache`) only when `oauth21.enabled = true`. Validates the upstream `state` parameter against a `PendingUpstream` transaction (missing, malformed, unknown, expired, or already claimed → direct `400 invalid_request`). On successful upstream code redemption, ID-token/nonce verification, and registration-policy check, emits:

```http
Set-Cookie: <consent_cookie_name>=<tx_nonce>; HttpOnly; Secure; SameSite=Lax; Path=<consent_cookie_path>; Max-Age=<tx_ttl_secs>
Location: <consent_url>?tx=<txId>
Cache-Control: no-store
Pragma: no-cache
```

`<consent_cookie_path>` is `oauth21.effective_consent_cookie_path()`: the configured `oauth21.consent_cookie_path` when set, or the URL path component of `oauth21.consent_url` when omitted (validated as a `CookiePath` at config load and emitted verbatim per RFC 6265 §5.1.4), so deployments whose consent API sits on a sibling or sub-path receive the cookie without scoping it to `/`. Upstream errors, assertion-binding failures, and registration-policy denials consume the transaction and redirect `302 Found` to `<client_redirect_uri>` with `error=<code>`, optional `state`, and `iss=<issuer>` without setting a consent cookie.

The consent cookie is a single named cookie per browser: starting a second authorization in the same browser before the first is decided overwrites the first transaction's nonce, after which the first can only expire (its `/approve` and `/deny` return `403`). The service never reads the cookie itself and cannot clear it — `/approve` and `/deny` are called server-to-server by the host application — so the host application expires it (`Max-Age=0` with the same `Path`) once a decision is submitted; an uncleared cookie is harmless because its transaction is consumed and it lapses at `Max-Age`. The cookie carries no `Domain` attribute (host-only).

#### CIMD metadata advertisement and error handling

- **RFC 8414 advertisement (`GET /.well-known/oauth-authorization-server`).** When `oauth21.cimd.enabled = true`, the authorization-server metadata JSON includes `"client_id_metadata_document_supported": true`. When `oauth21.cimd.enabled = false` (the default), the member is omitted (`draft-ietf-oauth-client-id-metadata-document` §5 registers it as an OPTIONAL boolean, so a client reads absence as unsupported). The route keeps its `Cache-Control: public, max-age=300`. `GET /.well-known/openid-configuration` is unchanged and does not emit this member.
- **Non-redirecting failure at `GET /authorize`.** Any CIMD URL validation, SSRF, timeout, byte-cap, metadata validation, or `redirect_uri` failure ([03-service-flows.md](03-service-flows.md#cimd-client-resolution-serviceoauth21rs--adapterscimd)) returns HTTP `400` directly with the RFC 6749 §5.2 JSON envelope `{"error":"invalid_client","error_description":"client authentication or identification failed"}` (`Error::InvalidClient`'s static `client_description()`) and no `Location` redirect. `POST /token` verifies `client_id` and `redirect_uri` against the persisted `AuthorizationCode` or `Session` without re-fetching remote CIMD metadata. Internal DNS answers, blocked IPs, upstream HTTP statuses, TLS errors, and response body bytes never cross the HTTP boundary.

## Discovery / state

`AppState { service: Arc<AppService>, config: Arc<AppConfig>, rate_limiter: Arc<dyn RateLimiter> }`
is axum's shared state, extracted into every handler. The retained configured limiter is shared
by all public route middleware instances so per-IP fixed-window state survives requests; the
service retains its configured limiter separately for provider and subject enforcement.

## Middleware stack

Applied to the router, outermost first:

1. **Outer catch-panic** (tower `CatchPanicLayer`, `middleware/error_handler.rs`) — wraps
   everything below, so a panic in any layer becomes
   `500 {"error":"server_error","error_description":"internal server error"}` instead of a dropped
   connection or an unwind into an embedding host. A response it produces carries no `x-request-id`,
   which is why the stack has an inner guard as well.
2. **Base-path strip** (`middleware/base_path.rs`) — removes `server.base_path` at a path-segment
   boundary before the router picks a route. `base_path` is normalised at config load, so the
   middleware never sees `""` or `"/"`.
3. **Request ID** (`middleware/request_id.rs`) — reuses an inbound `X-Request-Id` only when
   it is a plausible correlation identifier: non-empty, at most 128 bytes, and drawn from
   `[A-Za-z0-9_-]`. Anything else is discarded and a fresh UUIDv4 generated instead; the
   request is never failed over a malformed correlation header, and the rejected value is
   never logged. Opens a request span carrying `request_id` and echoes the response header.
4. **Request timeout** — bounds the rest of the stack and handler at
   `server.request_timeout` (default `30s`) and returns `408`. It sits inside the request-id layer,
   so a timeout response still carries the request id.
5. **Audit context / client address** (`middleware/audit_context.rs`) — resolves `ClientAddr`.
   Under hyper, `ConnectInfo` supplies a `Peer`; Lambda uses the platform request-context
   source IP; an embedded runtime uses the peer address its host passed, or `Unknown` without one.
   The peer is canonicalised first, so an IPv4-mapped IPv6 peer (`::ffff:192.0.2.1`) matches IPv4
   ranges; a range written in the mapped form (`::ffff:192.0.2.0/120`) still matches it. When the observed peer is in `server.trusted_proxies`, the `X-Forwarded-For` entry
   `server.trusted_proxy_hops` from the right is parsed as `Forwarded`. Every `X-Forwarded-For`
   line is read, in wire order, because a proxy may add its own line instead of extending the
   client's, and entries are counted from the right-hand end of the last line. Only those rightmost
   entries, which the trusted proxies wrote, are read: whatever the client wrote to their left (its
   length, its entry or line count, bytes that are not UTF-8) cannot change the result. If the
   selected entry is missing or is not an address, or the rightmost entries exceed 1,024 bytes
   (which addresses never do), the peer stands. Otherwise the peer remains authoritative. User-Agent and
   `X-Device-Id` values are truncated to 256 characters. The result is an `AuditContext` request
   extension, which the handlers pass into the core requests: new sessions record the address,
   user agent, device id, and location, and audit events the address and user agent.

   When `session.location` names headers, the middleware reads them only if the request's peer is in
   `server.trusted_proxies`, or `session.location.trust_headers_from_any_peer = true`. Header values are
   percent-decoded (invalid UTF-8 replaced), then passed through `SessionLocation::new`. When
   `ip_header` is named and its value, after stripping a trailing `:port` (and brackets for IPv6),
   parses as an `IpAddr`, the resolved address is `Reported` when the peer is in
   `server.trusted_proxies` and `Asserted` when the header was accepted only through
   `trust_headers_from_any_peer`; otherwise the existing `Peer`/`Forwarded` resolution stands. Absent,
   empty, or unparseable headers yield no location and leave address resolution unchanged. With no
   header named (the default) the middleware does nothing new.
6. **Inner catch-panic** (same layer as the outer one) — sits near the handler, so the `500` for a
   handler panic still passes back out through the request-id layer and carries `x-request-id`.
7. **Body limit** (`axum::extract::DefaultBodyLimit`) — answers `413` when a handler reads a body
   above `server.max_request_body_bytes`. Every embedded runtime enforces the same number
   before routing, so one configured value bounds every runtime shape.

Public routes additionally use, in route-layer execution order, the per-IP throttle, access
log, and concurrency guard. The throttle runs before handler/provider work; only `Peer`,
`Forwarded` and `Reported` values become rate-limit keys. It first reserves one unit of the
address's `per_ip_failures` budget (`RateLimiter::reserve`), and refuses the request when the
failures counted and the requests from that address still running would spend it; otherwise the
request consumes one unit of `per_ip`. A response that is a `401`, a `403`, or a
`400 invalid_grant` then consumes one unit of `per_ip_failures`, and the reserved unit is given
back (also when the request is dropped). So parallel requests from one address cannot fail more
often than `per_ip_failures` allows. A denial returns `429 slow_down` and
`Retry-After`, the rest of the window rounded up to whole seconds, or `1` when only requests
still running fill the budget; every direct per-IP denial also emits the mandatory `ThrottleExceeded`
`SecurityEvent` using the resolved `ClientAddr` and bounded User-Agent. Audit-sink failure is
recorded through the mandatory-channel durability contract but cannot replace or otherwise alter
the safe throttle `429`. Asserted or unknown addresses are not throttled. The access log records
method, matched path, status, safe OAuth error code, and address kind, never token/form/header
values. It runs inside the request-id middleware's request span and therefore inherits that span
(and its request-id correlation) for its tracing event. The semaphore-based concurrency guard
rejects saturation with `503`. The throttle acts only on `/token`, `/revoke`, `/nonce`,
`/authorize` and `/callback` (`middleware/public_throttle.rs`); `/keys`, the discovery and
metadata documents and `/health` are not throttled. When `oauth21.enabled = true`, a throttled
`/authorize` therefore returns `429 slow_down` before any resolver call or store write.

One layer is route-scoped rather than router-wide: **cache control**
(`middleware/cache_control.rs`) is mounted on the merged credential group (`/token`,
`/revoke` inside `public_routes`) and stamps `Cache-Control: no-store` / `Pragma: no-cache`
onto every response that group produces — see the `POST /token request` section. When
`oauth21.enabled = true`, `/authorize` and `/callback` join `/token` and `/revoke` inside the
public `no_store_layer` group, and `/internal/oauth/transactions/{txId}/approve` and
`/internal/oauth/transactions/{txId}/deny` mount inside `no_store_layer` on the internal router.
`/.well-known/oauth-authorization-server` sits outside `no_store_layer` alongside `/keys` and
`/.well-known/openid-configuration` and emits `Cache-Control: public, max-age=300`.

Internal routes mount only when `internal_api.enabled = true` and the role is `admin` or
`all`; with the flag false no internal routes are mounted regardless of role, so an
`admin`-role instance serves only `/health`. When mounted, they additionally pass through
**internal auth** (`middleware/internal_auth.rs`, mechanisms in `middleware/operator_auth.rs`), which
turns the request into an `OperatorPrincipal` for the handlers:

1. **Lockout first.** Before any credential is read, the layer consults the
   `RateLimitKey::OperatorAuth(peer)` budget of the connection's own address. A peer whose failed
   authentications reach `internal_api.max_auth_failures` (default 5) inside one
   `auth_failure_window` (a fixed window, default `1m`) is locked out from that failure until
   `auth_lockout` (default `5m`) after the window ends, so for between `auth_lockout` and
   `auth_failure_window` + `auth_lockout`. While it lasts, every request from the peer, a valid
   credential included, gets `429 slow_down` with `Retry-After` (the seconds left) and one
   `ThrottleExceeded` security event, and consumes nothing. Without a socket address (some
   embedded runtimes) there is no lockout, and the bootstrap warns.
2. **Mechanisms in order.** `internal_api.auth_methods` lists the mechanisms, tried in the order
   given; the first that succeeds wins:

   | Mechanism | Credential | Principal |
   |---|---|---|
   | `operator_token` | `Authorization: Bearer <jwt>`, verified with this service's own key manager (published key by `kid`/`alg`, else the active key), with `iss` = `server.issuer`, `aud` containing `internal_api.token_audience`, `exp` not past (30 s leeway) and at most 24 h ahead, `internal_api.required_claim` equal to `required_value`, and a non-empty `sub` | `sub` |
   | `mtls` | the client-certificate subject in the header `internal_api.mtls.subject_header` (default `x-client-cert-subject`, at most 4096 bytes), set by the proxy that terminates TLS | the subject |
   | `shared_secret` | `Authorization: Bearer <secret>` compared to `internal_api.shared_secret` in constant time (`subtle`) | the reserved `unattributed` |

3. **Failure.** When every mechanism refuses, the request gets `401` with a fixed description,
   consumes one unit of the peer's budget, and emits one `OperatorAuthenticationFailed` event whose
   reason is `invalid_credential` (a credential was presented and refused), `missing_credential`, or
   `not_configured`. No part of the credential is logged. A success consumes nothing. If either
   mandatory event cannot be written at a severity that meets `[audit] blocking_threshold`, the
   request gets a generic `500` instead.

Misconfiguration is refused at startup, never discovered at request time (see
[06-configuration.md](06-configuration.md) → `[internal_api]`).

## Service roles

`server.role` ∈ `{ all, exchange, admin }` (default `all`) controls both routing and which
adapters the bootstrap builds:

| Role | Routes | Adapters built |
|---|---|---|
| `exchange` | public + `/health`; the public OAuth 2.1 routes (`/.well-known/oauth-authorization-server`, `/authorize`, `/callback`) when `oauth21.enabled = true` | user repo, session repo, key manager, providers, audit; client resolver → `StaticClientResolver` (`NoopClientResolver` when `oauth21.enabled = false`); user-sync → noop |
| `admin` | `/internal/*` (only when `internal_api.enabled = true`; `/internal/oauth/transactions/*` only when `oauth21.enabled = true` as well) + `/health` | user repo, session repo, audit, user-sync; key manager → noop unless `operator_token` is among `internal_api.auth_methods` (operator tokens are verified with the service's own keys), client resolver → `NoopClientResolver`, no providers (`AuthTransaction` carries the snapshotted client metadata) |
| `all` | all of the above: public OAuth 2.1 routes on the public listener and internal OAuth 2.1 routes on the admin listener when both flags are enabled | all |

This lets the latency-sensitive public exchange path and the low-traffic admin path scale and
be network-isolated independently from one binary.

## Bootstrap (`main.rs` + `bootstrap.rs`)

1. Handle the CLI surface and exit: `--version` prints the crate version; `config check`
   layers configuration sources and runs the same resolve as step 2, prints the load warnings,
   runs the required-adapter check `build_service` starts with
   (`bootstrap::check_required_adapters`: every adapter the role needs is set and has its
   table, and every `oidc` provider the role builds has valid settings), prints a redacted
   summary, and exits non-zero on any `ConfigError` without building
   adapters, opening a store, making a network call or binding a socket
   ([06-configuration.md](06-configuration.md)). Any start-up error, here or in the steps below,
   is printed on stderr as `Error: <message>`, the error's `Display` form, and the process exits
   with status 1.
2. `bootstrap::load_config` — layer `config/default.toml`, the
   `config/{OIDC_EXCHANGE_ENV}.toml` overlay if set, and `OIDC_EXCHANGE__{section}__{key}` env
   overrides, then run the shared resolve: fail-closed `${VAR}` placeholder resolution followed
   by validation (role, TTLs, allowlist, internal-API authentication —
   [06-configuration.md](06-configuration.md)).
3. `telemetry::init_telemetry` — install the tracing subscriber first so all later spans are
   captured ([07-telemetry-and-audit.md](07-telemetry-and-audit.md)).
4. `bootstrap::build_service` — log each configuration load warning once through the
   subscriber installed in step 3, run `check_required_adapters`, then construct adapters by role
   and assemble `AppService`.
   When `server.role` is `exchange` or `all` and both `oauth21.enabled = true` and `oauth21.cimd.enabled = true`, `build_service` constructs `CimdClientResolver` from the validated `config.oauth21.cimd` and composes it after the static `[oauth21.clients.*]` resolver in `CompositeClientResolver`, suppressing the empty-static-clients startup warning because dynamic CIMD resolution is active. When `oauth21.cimd.enabled = false` or under `role = "admin"`, no CIMD HTTP client or cache is constructed. The same bootstrap path backs hyper, Lambda, and FFI runtimes.
5. `bootstrap::build_router` — build the axum router for the role with middleware and state.
6. Detect runtime: `AWS_LAMBDA_RUNTIME_API` present → the router is served through
   `lambda_http::run` as a tower service, accepting API Gateway REST/HTTP-API, Function URL,
   and ALB events; otherwise bind `server.host:server.port` and serve over hyper through
   `into_make_service_with_connect_info::<SocketAddr>()`, so middleware can classify the
   observed connection peer, with graceful shutdown — SIGTERM or ctrl-c stops accepting
   connections and drains in-flight requests for up to a 10 s hard deadline, after which
   stragglers are aborted and the process exits. The
   middleware stack's request-timeout layer bounds slow clients at `server.request_timeout`
   (default 30 s). Both paths run the identical router, middleware stack, and `AppState`, and
   both strip a configured `server.base_path` prefix from incoming request paths before routing
   ([06-configuration.md](06-configuration.md)) — covering API Gateway stages and mount
   prefixes.
7. Under a long-lived runtime — hyper, and a `crates/ffi` embedder whose host process
   persists — spawn the **session reaper**: a periodic task that calls
   `SessionRepository::cleanup_expired_sessions` every
   `session_repository.cleanup_interval` (default `"1h"`), logs the deleted count on every
   run — a silently dead reaper must be distinguishable from one with nothing to delete —
   and is aborted with the graceful-shutdown drain. Under Lambda there is no long-lived
   process to host the task; the reaper is not spawned, and the same control is reachable
   as `POST /internal/sessions/cleanup` for an external scheduler (EventBridge) to drive
   on the deployment's own cadence.

`crates/ffi` layers its own sources into the same resolve and then calls the same
`build_service` / `build_router` path, so in-process bindings get identical configuration
semantics, routing, and middleware. An embedder instance detects its host the same way
`main.rs` does (`AWS_LAMBDA_RUNTIME_API`) and hosts the session reaper on its own runtime
only when that host persists; inside a Lambda function it spawns none.

## Error mapping (`error.rs`)

`ApiError` wraps the domain `Error` (plus `UnsupportedGrantType`) and renders
`{"error": <code>, "error_description": <detail>}` — an OAuth-style error envelope; codes
beyond RFC 6749 §5.2 (`not_found`) use the same shape:

| Domain error | HTTP | `error` |
|---|---|---|
| `InvalidGrant` | 400 | `invalid_grant` |
| `NotFound` | 404 | `not_found` |
| `InvalidToken` | 401 | `invalid_token` |
| `InvalidRequest`, `UnknownProvider` | 400 | `invalid_request` |
| `InvalidTarget` | 400 | `invalid_target` |
| `InvalidScope` | 400 | `invalid_scope` |
| `InvalidClient` | 400 | `invalid_client` |
| `CimdRejected` | 400 | `invalid_client` |
| `AccessDenied`, `UserSuspended` | 403 | `access_denied` |
| `Unauthorized` | 401 | `unauthorized` |
| `UnsupportedGrantType` | 400 | `unsupported_grant_type` |
| `Conflict` | 409 | `conflict` |
| `TooManyRequests` | 429 | `slow_down` |
| `ProviderError` | 502 | `server_error` |
| `ProviderTimeout` | 504 | `server_error` |
| `StoreError`, `KeyError`, `AuditError`, `SyncError`, `ConfigError` | 500 | `server_error` |

The status and `error` code are as tabulated; the `error_description` is **always**
`Error::client_description()` — a stable `&'static str` per variant, drawn from a small fixed
set, that never embeds caller input, library error text, provider key state, or cache
internals. The internal `reason`/`detail` an adapter composed is never published.
(`UnsupportedGrantType`, a route-level error with no domain counterpart, keeps its fixed
static description — generic by construction, so the same rule holds.)

Every mapped domain error — not only the `server_error` class — logs its full internal
`Display` via `tracing::error!` (5xx) or `tracing::warn!` (4xx) inside the request span, so
the log carries the request id and the operator loses no diagnostic power. A production
assertion checks that no rendered description ever equals the full `Display`, and a debug
assertion checks that it equals `err.client_description()` for every arm, generalising the
guard that previously protected only `server_error`.

The consequence for a caller is that an unknown `kid`, a bad signature, an expired token,
and a wrong audience are indistinguishable at `/token`: each is
`400 {"error":"invalid_grant","error_description":"the provided grant could not be validated"}`.
RFC 6749 §5.2 makes `error_description` optional and developer-facing, so genericising it
breaks no conformance.
A `429` carries `Retry-After` in seconds for the remainder of the current fixed window.
`slow_down` is RFC 8628 §3.5's token-endpoint rate-limit code.

`InvalidClient` carries the fixed static `client_description()` string `"client authentication or identification failed"` and never echoes caller input. It maps to `400` rather than RFC 6749 §5.2's `401` because no client authentication scheme is offered (every client is public), so there is no `WWW-Authenticate` challenge to return.

`Error::CimdRejected { reason: CimdRejectionReason, detail: String }` carries the same fixed static `client_description()` as `Error::InvalidClient` (`"client authentication or identification failed"`). `AppService` intercepts it to emit `SecurityEvent::CimdFetchRejected { reason }` and return `Error::InvalidClient`, and the direct mapping guarantees defense-in-depth so an unintercepted `CimdRejected` never surfaces as `500` or leaks internal details.

These mappings govern direct responses only. Errors delivered to a client by redirect (`/authorize` phase 2, `/callback`, and the `/deny` `redirect_to`) carry the RFC 6749 §4.1.2.1 / RFC 8707 §2 `error` query values `invalid_request`, `unsupported_response_type`, `access_denied`, `invalid_scope`, `invalid_target`, `server_error`, and `temporarily_unavailable`, which are query-parameter values and not members of `OAuthErrorEnvelope`.


## Assumptions and open questions

### Assumptions

- A reverse proxy or gateway terminates TLS. `X-Forwarded-For` is honoured only when the
  observed connection peer is inside `server.trusted_proxies`; with the shipped empty list
  it is not a rate-limit or authorization input.
- In-process rate-limit state is per process. A horizontally scaled deployment's effective
  budget grows with instance count; under Lambda it bounds each execution environment, so an
  API Gateway usage plan or WAF remains the global control.
- The internal API is reachable only from trusted callers (admin UI, scripts) on a private
  network; operator authentication (Middleware stack) is its only gate.

### Decisions

- *Spent failure budget refuses the address.* **Once an address spends `per_ip_failures`, every
  throttled route answers `429` until the window ends, valid requests included.** A guess cannot be
  told from a valid request without evaluating it, and evaluating it answers the guess. Refusals
  consume nothing, so they do not extend the window. The cost is that users behind one address
  (a NAT gateway, an application backend) share the lockout, bounded by `window`; `0` disables it.
- *A running request holds a unit of the failure budget.* **At most `per_ip_failures` throttled
  requests from one address run at once, until a failure is counted.** Checking the budget before
  the request and charging it after let any number of parallel guesses run at once, up to
  `per_ip`. Holding a unit while the request runs is exact. The cost is that one address cannot
  run more than `per_ip_failures` throttled requests at the same moment; the next one gets `429`
  with `Retry-After: 1`. Bounding parallel requests per address instead would leave the overspend
  smaller but not gone.
- *Role-driven wiring.* **`server.role` selects routes and adapters together.** A single
  build artifact covers public-only, admin-only, and combined deployments.
- *Constant-time secret compare.* **The `shared_secret` mechanism uses `subtle`.** Avoids timing
  oracles on the shared secret.
- *200 for token state, 503 for infrastructure.* **`/revoke` returns 200 whether the token
  was revoked, invalid, or unknown, and 503 when the backend fails.** RFC 7009 forbids
  leaking whether a token existed (§2.2) but permits 503 when the server cannot handle the
  request (§2.2.1); a client must never be told a live session is dead. That is also why a
  refresh token's session that is refreshed before each of 5 attempts to delete it answers 503.
- *Revocation reaches one session.* **`/revoke` removes the session named by the credential
  presented and nothing else.** The endpoint is unauthenticated by design (RFC 7009 §2.1
  permits it, and the token is the credential), so its blast radius must be the credential's
  own; a public endpoint that can end every session of a named subject is a
  denial-of-service primitive for anyone who scavenges one token. Ending all of a user's
  sessions is an operator action and lives behind internal auth.
- *Discovery covers every published key.* **`id_token_signing_alg_values_supported` includes the
  algorithm of every key published at `/keys`.** Some verifiers—including the admin UI—reject the
  entire key set if any key uses an algorithm missing from discovery, so retiring keys must stay
  advertised until they are removed from `/keys`.
- *Omit `client_id_metadata_document_supported` when disabled.* **Emit `"client_id_metadata_document_supported": true` only when `oauth21.cimd.enabled = true`; omit it when `false`.** The member is OPTIONAL in the draft's §5 registration, so absence reads as unsupported; omitting it mirrors `well_known.rs`'s existing rule of omitting disabled capabilities (such as `id_token` when `grants.id_token = false`) so default deployments expose minimal metadata.
- *Direct `400 invalid_client`, never redirect on CIMD failure.* **Every CIMD refusal at `/authorize` returns a direct JSON `400 invalid_client` response with a fixed static description.** Per OAuth 2.1 §4.1.2.1, an authorization server must not redirect to an unverified `redirect_uri` when client identification fails, and a single static description prevents callers from using `/authorize` as an internal network or SSRF oracle.
- *A body the service cannot use is `400 invalid_request`.* **Internal JSON routes refuse an
  unusable body with the published `400 invalid_request` envelope, not axum's plain-text `415`,
  `400` or `422`.** `schemas/internal-api.schema.json` is the contract the admin console and
  operators' consent screens are written against: it promises the `ErrorResponse` envelope and,
  for `/deny`, `400 (invalid_request)` for an unsupported `error`. A plain-text body reaches the
  console as `unknown_error` with no description. Nothing in the service or its clients relied on
  the `422`. The same holds for a path parameter or query string an internal route cannot read.
- *A form the service cannot use is `400 invalid_request` on the public routes too.* **`/token`
  and `/revoke` answer an unreadable form, or one missing its required parameter, with RFC 6749
  §5.2's JSON `400 invalid_request`, not axum's plain-text `415` or `422`.** RFC 7009 §2.2.1 sends
  `/revoke`'s errors through RFC 6749 §5.2, which names `400 invalid_request` for a missing
  parameter or a malformed request; an OAuth client reads the JSON `error`, not a status and text.
  A body over the limit keeps the `413`, because it is not malformed.

### Open questions

- Telemetry exporters `otlp`/`xray` are accepted in config but currently fall back to JSON
  logging; the tower OTEL HTTP-span layer is not yet wired. See
  [07-telemetry-and-audit.md](07-telemetry-and-audit.md).
