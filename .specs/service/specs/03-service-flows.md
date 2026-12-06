# Service Flows

**Status:** Implemented · **Date:** 2026-12-04 · **Owner:** Ant Stanley · **Scope:** crates/core/src/service

`AppService` orchestrates the ports. It holds `user_repo`, `session_repo`, `keys`, `audit`,
`user_sync`, the configured retained `rate_limiter`, `client_resolver`, a `providers` map, and `config`. The
retained limiter enforces provider and subject budgets across service-flow calls; the server
retains a configured public limiter in `AppState` for per-IP HTTP throttling. The flows below
live in `crates/core/src/service/{exchange,refresh,revoke,oauth21,user_admin,claims,maintenance}.rs`
and the helpers in `service/mod.rs`.

## Token exchange (`exchange.rs`)

`POST /token` with `grant_type=authorization_code` or `grant_type=id_token`. The handler has
already parsed the form into a `TokenGrant`, so `AppService::exchange` receives an
`ExchangeRequest` whose `credential` names the grant that was declared
([04-http-api.md](04-http-api.md)). Emission is terminal and single: the flow maps its result
to exactly one `SecurityEvent`, with fixed classification strings rather than upstream error
text (an assertion-binding rejection's detail-enriched `ValidationFailed` record is that
terminal event). Infrastructure store failures remain 5xx conditions and are never recorded
as authentication outcomes; instead of returning silently, the flow records one operational
`StoreError` audit event for them — `Error` severity, outcome `failure`/`store_error`,
`detail.store_detail` carrying the store's diagnostic — through best-effort `emit_audit`,
whose own failure is discarded so the original `StoreError` always reaches the caller.
Success is emitted after storing the session, signing the access token and looking at the user
again; under
`audit.durability = "enforce"`, a failed terminal emit revokes that just-stored session
before returning the error. Principal creation is a separate state-change event, so a
losing JIT-registration racer emits none.

1. **Resolve provider** — look up `request.provider` in the `providers` map; missing →
   `UnknownProvider`. Then consume one unit of the per-provider rate budget — a `Deny` is
   `TooManyRequests` before any outbound provider work.
2. **Obtain verified claims** — match on `request.credential`:
   - `ExchangeCredential::AuthorizationCode { code, redirect_uri }` → `provider.exchange_code`
     to get `ProviderTokens`, then `validate_id_token` on the returned `id_token`.
   - `ExchangeCredential::IdTokenAssertion { id_token }` → `provider.validate_id_token`.

   Both fields of the authorization-code variant are non-optional, so the `redirect_uri`
   binding is a property of the type rather than a runtime check: there is no field
   combination that reaches this step carrying a credential for one grant while executing
   another. After validation, one unit of the per-subject budget (keyed by provider plus a
   hash of the subject — never the raw subject) is consumed before any store side effect.
3. **Bind the assertion** — every accepted ID token, on both grant paths, passes
   `service::assertion::bind`, which runs in this order and rejects with `InvalidGrant` at
   the first failure (each rejection audited as `ValidationFailed`/`Warning` with a
   `detail.check` naming the failed control):
   - **Lifetime ceiling** — `exp - now` must not exceed `grants.max_assertion_lifetime`, so
     the single-use marker below always outlives the assertion it guards.
   - **`azp`** — when `aud` is an array of more than one value, `azp` is required; whenever
     `azp` is present it must equal `provider.client_id()`. A token minted for a sibling
     client of the same provider is rejected.
   - **`at_hash`** — when an access token accompanies the assertion (`provider_access_token`
     on the direct grant, `ProviderTokens.access_token` on the code path) and the assertion
     carries `at_hash`, the claim must equal the base64url of the left-most half of the
     digest of the access token's ASCII octets (OIDC Core §3.1.3.6). The digest follows
     `IdentityClaims.signing_alg`: SHA-256 for `*256`, SHA-384 for `*384`, SHA-512 for
     `*512`. An `at_hash` on an `EdDSA`-signed assertion is unverifiable and is rejected.
     An `at_hash` with no accompanying access token is not verifiable and is skipped.
   - **Nonce (direct grant only)** — the `nonce` claim must be present, and
     `take_single_use("nonce:<sha256hex>")` must report it present. That single atomic
     operation is both the nonce check and the nonce's own one-time-use guarantee: an
     absent, expired, or already-burned nonce is indistinguishable and all three reject.
     The code-exchange path requires no nonce — redeeming a single-use code at the
     provider supplies the binding.
   - **Single use** — `put_single_use(assertion_key, exp)` must report the key newly
     inserted; a key already present means the assertion has been spent and is rejected as
     a replay. `assertion_key` is `assertion:<provider>:<sha256hex(jti)>` when the token
     carries a `jti`, else `assertion:<provider>:d:<sha256hex(compact_jwt)>`; the `d:`
     discriminator keeps a literal `jti` from colliding with a digest. The record's
     `expires_at` is the assertion's own `exp`.

   Store failures during the two atomic operations propagate as typed infrastructure
   errors (`StoreError` → 5xx), never disguised as client-fault rejections; no rejection
   audit is emitted for them — the exchange wrapper records them as the flow's single
   operational `StoreError` event instead.
4. **User lookup / registration policy** — `get_user_by_external_id(subject, provider)`:
   - **Found, suspended** → `UserSuspended` (audited `Unauthorized`/`UserSuspended`).
   - **Found, active** → re-apply the registration policy against the assertion's current
     claims, through the same predicate as the Not-found arm: a verified email
     (`email_verified == Some(true)`) is always required, and when
     `registration.domain_allowlist` is set the email's domain must also match it. A
     failure → `AccessDenied` (audited `RegistrationDenied`, naming the user id). The live
     ID-token claims are used rather than the stored `user.email`, which is frozen at
     first login. `registration.mode` is not re-evaluated here: it is an admission gate
     and is trivially satisfied by an existing user.
   - **Not found** → apply policy. The policy value is a `RegistrationMode`, matched
     exhaustively; there is no unrecognised case because config load rejected it.
     - The ID token must carry a **verified** email (`email_verified == Some(true)`) — a
       requirement of accepting the claim at all, not merely of the allowlist branch. A
       missing or unverified email → `AccessDenied` (audited `RegistrationDenied`).
       `email_verified` is the signal the provider adapter derived — for the generic OIDC
       adapter, per that provider's configured email-verification mode
       ([05-provider-system.md](05-provider-system.md#email-verification-overrides)); the
       policy itself never reads raw claims.
     - If `registration.domain_allowlist` is set, the email's domain must match it — exact
       (`example.com`) or wildcard (`*.example.com`, at least one subdomain, ASCII
       case-insensitive). A non-matching domain → `AccessDenied` (audited
       `RegistrationDenied`).
     - `RegistrationMode::ExistingUsersOnly` → `AccessDenied` (`RegistrationDenied`).
     - `RegistrationMode::Open` → `create_user(NewUser{…})` (audited `UserCreated`); if
       creation returns `Conflict` (a concurrent first login won the race), re-run
       `get_user_by_external_id` and continue with the existing user, re-applying the
       suspended-status check. The losing racer emits no `UserCreated` event — the winning
       create already audited it — and the flow otherwise proceeds as for a found user.
5. **Mint refresh token** — 32 random bytes, base64url-no-pad for the opaque token; SHA-256
   hex of the bytes is the stored hash.
6. **Store session** — mint the family id (`fam_` + lowercase ULID), set `generation = 0`,
   `rotated_at = None`, `expires_at = now + refresh_token_ttl`,
   `session_kind = SessionKind::FirstParty`, `audience = config.token.audience`,
   `client_id = None`, `client_name = None`, `scopes = []`; `store_refresh_token`. First-party
   exchange never accepts a resource indicator and can never target an
   `[oauth21.resources.*]` URI.
7. **Sign access token** — `build_access_token(&user, &session, &[])` (below): the token is
   minted for `[token].audience` with `sid = session.family_id`.
8. **Look at the user again** — `get_user_by_id(user.id)`. The user may have been suspended or
   deleted since step 4, too early for that to revoke the session of step 6 (see
   [*A sign-in at the same moment*](#revoking-or-narrowing-a-session-before-its-code-is-redeemed)).
   If they are not `Active`, remove the session with `revoke_session` and refuse:
   - **Suspended** → `UserSuspended`, as in step 4.
   - **Deleted** (or missing) → `AccessDenied` (audited `RegistrationDenied`, naming the user id),
     which is what step 4 answers to the identity of a deleted user when it may not register.
     This sign-in does not register it, whatever `registration.mode` is.

   If the lookup fails, the session is removed too and the `StoreError` is returned. If
   `revoke_session` fails, its `StoreError` is returned. It does not fail when the suspension
   has removed the session already: it returns `false` then.
9. **Respond** — `TokenResponse { access_token, refresh_token: Some(opaque), token_type:
   "Bearer", expires_in, scope: None }` (`scope` omitted on serialization).

`ExchangeRequest` carries the client context (`ip_address`, `user_agent`, `device_id`)
extracted by the server's audit-context middleware; the stored session records all three,
along with the caller-supplied `request.location` (stored on the generation-0 session), and every audit event in the flow records the `ip_address` and `user_agent` (the
`AuditEvent` shape carries no `device_id`). A suspended user audits `UserSuspended` (warning,
failure); the registration-policy denials audit `RegistrationDenied` (warning, failure); a
created user audits `UserCreated` (notice, success); a successful exchange audits
`TokenExchange` (info, success) after the token response is assembled.

## Nonce issuance (`service/assertion.rs::mint_nonce`)

`POST /nonce`, served only when `grants.id_token = true`.

1. 32 random bytes, base64url-no-pad, is the returned nonce; its SHA-256 hex is the key.
2. `put_single_use("nonce:<hash>", now + grants.nonce_ttl)`. A `false` return is a 256-bit
   collision and is surfaced as `StoreError` rather than retried.
3. Respond `{ nonce, expires_in }`.

## Token refresh (`refresh.rs`)

`POST /token` with `grant_type=refresh_token`. Redemption is a state transition: the
family's live generation is retired and a replacement is issued in one atomic store
operation. A refresh token belongs to a **family** — every generation descended from one
sign-in shares a `family_id`, and a family has exactly one live generation at any instant.

1. SHA-256 hex the presented token.
2. `resolve_refresh_token(hash)` classifies the hash against the family's live generation
   and its retained retirement records. "Within the grace period" means that the request arrived at
   most `token.refresh_rotation_grace` after the `retired_at` of the presented token:
   - **`Unknown`** — no live generation and no retained record → `InvalidToken` (audited
     `ValidationFailed`, `Debug`), as before.
   - **`Live(session)`** — the hash is the live generation → rotate (step 4).
   - **`Superseded { live, retired_at }`** — the hash is retired and its successor is still
     the family's live generation. Within the grace period → rotate from `live` (step 4).
     After it → reuse (step 3).
   - **`Retired { family_id, user_id, retired_at }`** — the hash is retired and its successor is
     no longer live. Within the grace period → `find_live_session` returns the family's live
     generation, and the flow rotates from that one (step 4). If there is none, the session has
     ended → `InvalidToken` with the reason of the unknown-token branch (audited
     `ValidationFailed`, `Debug`, with the user as actor). After the grace period → reuse (step 3).
3. **Reuse.** `revoke_family(user_id, family_id)`, with the owner the resolution returned, then emit `RefreshTokenReuse` at
   `AuditSeverity::Warning` with `detail { family_id, sessions_revoked }`, then return
   `InvalidToken` carrying the same reason string as the unknown-token branch — the response
   does not tell the presenter that an alarm fired. Revocation runs before the emission so a
   blocking audit failure cannot leave the family alive.
4. `session.expires_at < now` → `InvalidToken`. The family's absolute expiry is fixed at
   exchange; rotation never moves it.
5. **Audience, client, resource, and scope binding** (evaluated before any user lookup or store write; failure never rotates the family and emits mandatory `SecurityEvent::AuthenticationFailed` — rendered as `ValidationFailed` at `Warning` with `AuditOutcome::Failure(AuditFailure::AuthenticationFailed)`):
   - Resolve `family_audience = session.effective_audience(config.token.audience.as_str())`.
   - If `request.resource` is present and differs from `family_audience` → emit `ValidationFailed` (`Warning`) and return `Error::InvalidTarget` (`400 invalid_target`).
   - For `SessionKind::FirstParty`: if `request.client_id` is present → emit `ValidationFailed` (`Warning`) and return `Error::InvalidGrant` (`400 invalid_grant`).
   - For `SessionKind::OauthClient`:
     - `oauth21.enabled` must be `true`; otherwise emit `ValidationFailed` (`Warning`) and return `Error::InvalidToken` (the refresh flow's existing refusal for an unusable refresh token) without rotating or revoking, so disabling the authorization server stops `oauth_client` families from refreshing while leaving them in place for a later re-enable.
     - `request.client_id` must be present and equal to `session.client_id`; absence or mismatch → emit `ValidationFailed` (`Warning`) and return `Error::InvalidGrant` (`400 invalid_grant`).
     - Look up the configured `[oauth21.resources.<name>]` profile whose `uri == family_audience`. If the profile was removed from configuration, fail closed: emit `ValidationFailed` (`Warning`) and return `Error::InvalidTarget` (`400 invalid_target`).
   - Scope check. Let `grantable_scopes` be `session.scopes` for a `first_party` family (always `[]`) and `session.scopes ∩ resource.scopes` for an `oauth_client` family, so a scope the operator has since removed from the resource profile is no longer mintable even though the family still stores it. If `request.scope` is present, parse it with `parse_scope_list` under the strict RFC 6749 §3.3 grammar `scope-token *( SP scope-token )`: an empty value, a leading, trailing, or doubled space, a token outside `%x21 / %x23-5B / %x5D-7E`, a token longer than 128 characters, or more than 64 tokens is malformed → emit `ValidationFailed` (`Warning`) and return `Error::InvalidScope`; duplicate tokens are accepted and deduplicated. Then verify `requested_scopes ⊆ grantable_scopes` (any other scope, including any scope requested on a `first_party` session → emit `ValidationFailed` (`Warning`) and return `Error::InvalidScope`). Set `effective_scopes` to the deduplicated sorted requested scopes, or to `grantable_scopes` when `request.scope` is absent. `effective_scopes` shapes only the access token and `TokenResponse.scope`; the family's stored `scopes` are never rewritten by a refresh.
6. `get_user_by_id(session.user_id)`; missing → `InvalidToken`; suspended → `UserSuspended`.
   Both are decided before anything is written.
7. Mint the replacement — 32 random bytes, base64url-no-pad for the opaque token, SHA-256
   hex of the bytes for the new hash. The replacement `Session` inherits `family_id`,
   `user_id`, `provider`, `created_at`, `expires_at`, `location`, device fields,
   `session_kind`, `audience` (written as `family_audience`), `client_id`, `client_name`, and
   `scopes` (`live.scopes` unchanged) from the live generation, and sets
   `generation = live.generation + 1` and `rotated_at = now`.
8. `build_access_token(&user, &replacement, &effective_scopes)` — signs the access token with
   the family's issuer (`oauth21.effective_issuer` for `oauth_client` families, `server.issuer`
   for `first_party`), bound audience, TTL, `sid`, optional `client_id`, and optional `scope`
   (see *Build access token*). This runs before any write, so a signing failure returns its
   error and leaves the presented token as it was: a live one stays live, and a replaced one
   works until its grace period is over, as before.
9. `rotate_refresh_token(live_hash, replacement)` — one atomic compare-and-swap conditioned
   on `live_hash` still being the family's live generation and its stored `scopes` still
   equalling `replacement.scopes`. It deletes the live session, writes a `RetiredRefreshToken`
   for `live_hash` naming the replacement as its successor, and installs the replacement, or
   it writes nothing. A `false` return means a concurrent redemption or scope narrowing won
   the race; the caller returns `InvalidToken` without revoking the family (on a concurrent
   redemption, the loser's retry lands on the grace path; on a concurrent scope narrowing, the
   retry reads the narrowed scopes). The access token signed in step 8 is returned only when
   the swap wins; otherwise it is dropped.
10. Audit `TokenRefresh` at `Info` with `detail { family_id, generation, grace, session_kind,
    audience }` (where `audience` is the resolved non-empty `family_audience`, plus
    `client_id` when present). No token hash appears in an audit event.
11. Respond `TokenResponse { access_token, refresh_token: Some(replacement), token_type:
    "Bearer", expires_in, scope }` (`scope` is `effective_scopes.join(" ")` for
    `oauth_client` responses with non-empty `effective_scopes`, and `None` otherwise).

**Grace.** A client that loses the response to a rotation still holds the generation the
server just retired. Returning the current token again is impossible here — the store keeps
only digests, so the service cannot reproduce a plaintext it has already discarded. So a retired
token can still be used for a refresh until its grace period is over. It does not matter how often
it is used in that time, or how often the session has been refreshed since. A client that loses two
answers in a row keeps its session, and so does an app with several tabs that refresh at once.

- Each use rotates from the generation that is live at that moment, through the same checks and the
  same compare-and-swap as any refresh, and issues a fresh token. Only the newest of these is live.
- Each token has its own period. A use writes a retirement record for the live generation that it
  replaces and does not touch the record of the presented token, so it extends no token's period.
- `retired_at` is the clock of the instance that replaced the token, and the instance that gets the
  next copy compares it with its own. If the two differ, the period is longer or shorter by that
  much. A token that is exactly `token.refresh_rotation_grace` old is still within the period, and so
  is one whose `retired_at` is in the future.
- A copy that arrives after the session has ended, for example because another tab signed out, is
  refused without an alarm. The session is gone, and a token in its grace period is no sign of
  theft. If the same token is presented again after the period, that is reuse as always. This also
  holds if a thief ended the session: a thief that refreshes and then signs out leaves no alarm if
  the client's next refresh comes within the grace period after the thief's.
- A copy that loses the compare-and-swap in step 9 to another request is refused, and the session
  goes on. The client can send the token again.

**What detects theft.** A token works while it is live and for one grace period after it was
replaced, and every refresh replaces the live token. So if two parties hold tokens of one session, a
refresh by one of them starts the grace period of the newest token that the other has. The other has
to refresh before it is over. If it refreshes later, that is reuse, and the session ends for both.
Both can stay unnoticed only as long as they take turns with no more than a grace period between
them. A client that refreshes when its access token expires (15 minutes by default) does not do that,
so the alarm normally comes with the client's first refresh after the thief's. Three limits remain:

- The thief's refresh is no alarm by itself if the token is live or in its grace period. The
  audit log shows it as `TokenRefresh`, in the second case with `grace: true`.
- If the client refreshes again within the grace period after the thief did, and the thief then
  stops, there is no alarm. The thief keeps the access tokens it got until they expire.
- Reuse is remembered for `token.refresh_reuse_retention`. If the client comes back later than that, its
  token is `Unknown`, and the session goes on for the thief.

**Cost on DynamoDB.** Only a token that was replaced more than once pays for finding the live
generation. Read units are for items of up to 4 KB, and a pruning of the roster (about 1 refresh in 8)
comes on top:

| Presented token | Requests, with the one for the user | Read units |
|---|---|---|
| live | 4 `GetItem`, 1 `TransactWriteItems` | 4 |
| replaced once, within the grace period | 4 `GetItem`, 2 `TransactGetItems`, 1 `TransactWriteItems` | 14 |
| replaced more than once, within the grace period | 5 `GetItem`, 2 `TransactGetItems`, 1 `BatchGetItem`, 1 `TransactWriteItems` | 15, and one for each of the user's sessions |

**Rotation disabled.** With `token.refresh_rotation = false` the flow runs steps 1–2, 4, 5,
6, 8 (passing `&session` instead of `&replacement`), and 10 and responds with
`refresh_token: None`. The switch is a **first-party-only** compatibility setting: every
OAuth 2.1 client is a public client, whose refresh tokens must rotate (OAuth 2.1 §4.3.1), so
config validation rejects `token.refresh_rotation = false` together with
`oauth21.enabled = true` ([06-configuration.md](06-configuration.md)) and an `oauth_client`
family is therefore always rotated, with reuse detection. As defence in depth, the
rotation-disabled flow refuses a `Live` `oauth_client` session with `Error::ConfigError`
(nothing minted, rotated, or revoked) should a `Config` built outside validation carry both
settings; with the server disabled, step 5 refuses the family as `InvalidToken` as usual.
Nothing is minted and nothing is retired. Retirement records left over from a rotation-enabled period
still resolve until they expire; while rotation is off, `Superseded` and `Retired` are
treated as `Unknown` — refused as `InvalidToken`, no alarm, no family revocation — because
the switch disables the response along with the rotation.

**Rotation disabled: the second look.** The session can end, or the user can be suspended or
deleted, while the access token is being signed. With rotation, the swap in step 9 fails if the
session has ended. Without it nothing is written, so between steps 8 and 10 the flow calls
`get_user_by_id` and then `get_session_by_refresh_token`:

| Now | Answer | Audit event |
|---|---|---|
| the session is gone, or an instance that does rotate has replaced the token | `InvalidToken`, as for an unknown token | `ValidationFailed` (debug), no actor |
| the session is there, the user is not `Active` | `UserSuspended`, as in step 6 | `UserSuspended` (warning, failure) |
| the session is there, the user is missing | `InvalidToken`, as in step 6 | `ValidationFailed` (debug) |
| one of the lookups failed | `StoreError` (500) | none |

In each case the access token is dropped and `TokenRefresh` is not recorded. So a sign-out,
revocation, suspension or deletion that is answered with success before the second look gives the
refresh the answer of one that arrives afterwards. After a `StoreError`, the client can send the
same refresh token again. The session row is there for as long as the session lasts, also for a
session from before rotation. A store that removes the row when it expires can turn a refresh at
that moment into `InvalidToken`, which an expired token gets anyway.

`RefreshRequest` carries the same client context as exchange; audit events in the flow
record its `ip_address` and `user_agent`. A successful refresh audits `TokenRefresh` (info,
success), and a suspended user `UserSuspended` (warning, failure). Unknown or expired tokens
return `InvalidToken` and audit `ValidationFailed` (debug, failure), which the default
`[audit] emit_threshold` of `info` suppresses; lowering the threshold to `debug` enables it.
`RefreshTokenReuse` (warning) is the signal that survives the defaults.

## Revocation (`revoke.rs`)

`POST /revoke` (RFC 7009 — token-state failures still succeed toward the client; backend
failures propagate). Revocation authority comes from the credential the caller presents, and
reaches exactly the token family that credential names. `/revoke` never removes a session
the caller presented no credential for. Every resolved terminal path emits exactly one
mandatory, fixed-classification audit outcome, so even under `audit.durability = "enforce"`
an audit sink failure cannot make token existence observable.

- hint `refresh_token`, absent, or unknown → SHA-256 hex the token and end its session
  ([below](#ending-the-session-of-a-refresh-token)), audited `TokenRevocation`. A token that names no
  session is `Ok` toward the client (200) and records one fixed-classification `ValidationFailed`
  outcome; a store error propagates, and the server maps it to 503.
- hint `access_token` → `validate_access_token(token)` (below).
  - When `claims.aud == config.token.audience` (a `first_party` token), `claims.sid` must be a well-formed family identifier (`fam_` + lowercase ULID) — a validated token whose `sid` is not (including one minted before rotation shipped, carrying a 64-hex refresh-token hash) fails closed with the same fixed-reason rejection and revokes nothing. `revoke_family(claims.sub, claims.sid)` removes the live generation and every retained retirement record of that family and audits `TokenRevocation` with `family_id` and `sessions_revoked` in `detail`.
  - When `claims.aud` matches a configured `[oauth21.resources.<name>].uri` (an `oauth_client` token), `claims.sid` must be a well-formed opaque session identifier (`ses_` + 22 base64url characters). The flow resolves `claims.sid` with `find_live_session(&claims.sub, &claims.sid)` (see [Admin operations](#admin-operations-user_adminrs)) and requires `s.session_kind == SessionKind::OauthClient` and `s.audience == claims.aud`, then calls `revoke_family(&claims.sub, &family_id)` and audits `TokenRevocation` with `family_id` and `sessions_revoked` in `detail`. If no matching live family exists, it emits the same `ValidationFailed` rejection and returns 200.
  - In both arms, the subject's other families — across all audiences — are untouched, and `revoke_all_user_sessions` is not reachable from `/revoke`.
- Any validation failure — malformed, wrong type, bad signature, expired, wrong issuer or
  audience, or an unusable `sid` — revokes nothing and emits one `ValidationFailed` event
  carrying a fixed reason string, then returns 200 like every other token-state outcome.
  The client cannot distinguish a rejected token from an accepted one (RFC 7009 §2.2); an
  operator can see the attempt. Both arms emit exactly one event at the same severity
  whenever they emit — success only when a family or session matched, rejection always —
  which is what keeps them indistinguishable under the current blocking-threshold
  durability model as well as in normal operation. A session-repo error from
  `revoke_family` propagates, and the server maps it to 503.

The refresh-token arm (hint `refresh_token`, absent, or unknown) is independent of `session_kind`:
possession of a refresh token that `/token` would accept is the authority, for `first_party` and
`oauth_client` families alike, and no `client_id` is read from a `/revoke` request.

`RevokeRequest` carries the same client context; audit events in the flow record its
`ip_address` and `user_agent`.

### Ending the session of a refresh token

A session can be refreshed while `/revoke` runs, which moves it to another token. If the presented token
could be used for a refresh when the request arrived, a 200 means that no token of that session works any
more, whatever refreshes were running.

1. `resolve_refresh_token(hash)` finds the session:

   | Answer | Session to end |
   |---|---|
   | `Live` | that session |
   | `Superseded`, replaced within the grace period | the live session that replaced it |
   | `Retired`, replaced within the grace period | the family's live session, from `find_live_session`; none if the family has ended |
   | anything else | none: record the rejection |

   "Within the grace period" means at most `token.refresh_rotation_grace` before the request arrived. With
   `token.refresh_rotation = false`, `/token` accepts no replaced token, so the period is zero. It then
   covers only a token that another instance, one that does rotate, replaced after the request arrived.
2. `revoke_session` on the hash of that session. If it returns `true`, the session has ended: audit
   `TokenRevocation`. No refresh can bring it back, because every refresh has to replace the live
   generation. With `token.refresh_rotation = false`, a refresh replaces nothing, but returns a token only
   if it still finds the session after signing.
3. If it returns `false`, the session has been refreshed or has ended in the meantime. Look for its live
   generation with `find_live_session`, and go back to step 2 with that. If there is none, another request
   has ended the session: record the rejection.
4. After 5 deletions that came too late (`REVOKE_MAX_ATTEMPTS`), fail with `Error::StoreError`. The server
   answers 503, no audit event is recorded, and the client can send the request again.

None of these calls scans a table. Retirement records stay, so `/token` still reports a token of that
family as reuse once its grace period is over.

A `TokenRevocation` success means that this request removed a session. The reverse does not always hold.
If the store deletes the session and its answer is lost, `revoke_session` fails or returns `false`, and
the request answers 503 or records the rejection. The session has ended in both cases, and a repeated
request records the rejection.

On DynamoDB a sign-out makes these requests. Read units are for items of up to 4 KB, a
`TransactGetItems` costs two per item, and each `TransactWriteItems` writes the session and the user's
roster:

| Presented token | Requests | Read units |
|---|---|---|
| live | 2 `GetItem`, 1 `TransactWriteItems` | 2 |
| unknown, or replaced before the grace period | 1 `GetItem`, 1 or 2 `TransactGetItems` | 5 or 11 |
| replaced once, within the grace period | 2 `GetItem`, 2 `TransactGetItems`, 1 `TransactWriteItems` | 12 |
| replaced twice, within the grace period | 3 `GetItem`, 2 `TransactGetItems`, 1 `BatchGetItem`, 1 `TransactWriteItems` | 13, and one for each of the user's sessions |
| live, and refreshed between steps 1 and 2 | 4 `GetItem`, 1 `BatchGetItem`, 2 `TransactWriteItems` | 4, and one for each of the user's sessions |

**Sessions from before refresh rotation** have no family until their first refresh, and that refresh
leaves no record of the old token. If it comes between steps 1 and 2, step 3 recognizes the session by its
`created_at` and `expires_at`, which a refresh keeps. If it comes before step 1, nothing connects the
token with the session any more: the token is unknown to `/revoke` and to `/token`, and the session stays
live under its new token.

## OAuth 2.1 authorization server flows (`oauth21.rs`)

Active only when `oauth21.enabled = true`. `AppService` holds `client_resolver: Box<dyn ClientResolver>` alongside its seven other ports. All OAuth 2.1 client redirects append query parameters using standard URL query encoding (preserving any existing query parameters on the verified `redirect_uri`).

### 1. Start authorization (`oauth_authorize`)

Invoked by `GET /authorize`. Validation runs in two phases with different error surfaces so an unverified `redirect_uri` is never a redirect target (steps 1 and 2); steps 3 and 4 run only once both phases pass. Every recognised parameter (`client_id`, `redirect_uri`, `response_type`, `state`, `code_challenge`, `code_challenge_method`, `resource`, `scope`) may appear at most once (RFC 6749 §3.1): a duplicated `client_id` or `redirect_uri` fails phase 1 with a direct `400 invalid_request`, and any other duplicated recognised parameter fails phase 2 (`invalid_target` for `resource`, `invalid_request` otherwise). Unrecognised parameters (for example `nonce`, `prompt`, `request`, `request_uri`) are ignored and never forwarded upstream.

1. **Client and redirect verification (direct error response on failure — never redirect)** — require non-empty `client_id` and `redirect_uri`, each at most 2048 bytes (longer → direct `400 invalid_request` before any resolver call). Call `client_resolver.resolve(&client_id)`. A missing `client_id` or an `Ok(None)` resolution returns `Error::InvalidClient` (HTTP `400 invalid_client`); a missing `redirect_uri`, or one that does not equal an entry in `client.redirect_uris` by exact, case-sensitive, byte-for-byte string comparison (no percent-decoding, case folding, default-port, trailing-slash, or path normalization on either side), returns `Error::InvalidRequest` (HTTP `400 invalid_request`); a resolver `Err(_)` is returned directly through its own error mapping (the static resolver raises none; the CIMD resolver's `CimdRejected` is intercepted here, audited, and returned as `InvalidClient` — [CIMD client resolution](#cimd-client-resolution-serviceoauth21rs--adapterscimd), step 9). The exact-string comparison and its `InvalidRequest` outcome apply to static `[oauth21.clients.*]` clients only; CIMD-resolved clients use the `redirect_uri` verification in [CIMD client resolution](#cimd-client-resolution-serviceoauth21rs--adapterscimd), step 8 (RFC 8252 §7.3 loopback-port flexibility, `InvalidClient` on mismatch), without changing `ResolvedClient` or this step's ordering. None of these failures ever redirects, and none persists a transaction or emits `OauthAuthorizeStarted`.
2. **Request parameter validation (redirect to verified `redirect_uri` with `error`, optional valid `state`, and RFC 9207 `iss` on failure)**:
   - `state`, when present, is bounded to 1024 bytes with no ASCII control characters (otherwise → `invalid_request` redirect **without** echoing the rejected `state`).
   - `response_type` must equal `"code"` (missing → `invalid_request`; other value → `unsupported_response_type`).
   - `code_challenge_method` must be present and equal `"S256"` (`plain`, any other value, or absence → `invalid_request`; there is no default to `plain`). `code_challenge` must be present and be exactly 43 characters from `[A-Za-z0-9_-]` — the unpadded base64url encoding of a SHA-256 digest, the only form an `S256` challenge can take (RFC 7636 §4.2) — otherwise → `invalid_request`.
   - `resource` (RFC 8707 §2) must be present exactly once and equal a configured `[oauth21.resources.*].uri` verbatim (absent, duplicated, or unmatched → `invalid_target`).
   - `scope`, when present, splits on ASCII space into non-empty tokens; every token must belong to the matched resource's configured `scopes` list (empty string or unknown token → `invalid_scope`), and duplicates are removed. When omitted, `requested_scopes` is empty.
3. **Persist transaction** — mint `tx_id` (`tx_` + lowercase ULID), 32 random bytes base64url-no-pad for the state secret, and 32 random bytes base64url-no-pad for `upstream_nonce`. Form `upstream_state` by joining `tx_id` and `state_secret` with `.` (`<tx_id>.<state_secret>`). Store `AuthTransaction` in state `PendingUpstream` with `upstream_state_hash = SHA-256(upstream_state)`, `upstream_nonce_hash = SHA-256(upstream_nonce)`, client metadata snapshot, verified `redirect_uri`, `code_challenge`, `resource`, `requested_scopes`, `client_state`, and `expires_at = now + oauth21.tx_ttl`.
4. **Audit and redirect** — build the upstream redirect URL through `provider.authorization_url(&oauth21.upstream_redirect_uri, &upstream_state, &upstream_nonce)`; an error here deletes the transaction and redirects to the verified `redirect_uri` with `error=server_error`, optional `state`, and `iss`. Then emit `SecurityEvent::OauthAuthorizeStarted` (`Info`, mandatory channel, `actor = None`, `provider = Some(upstream_provider)`, `detail = { client_id, audience: resource, scopes: requested_scopes }`). Under `audit.durability = "enforce"`, a failed emit deletes the transaction and returns the error directly. Otherwise return `302 Found` to the upstream URL.

`GET /authorize` is unauthenticated and each valid request writes one `AuthTransaction` row and one mandatory audit event, so the route sits behind the per-IP throttle that `/token`, `/revoke`, `/nonce` and `/callback` share, and behind the access log and concurrency guard of every public route ([04-http-api.md](04-http-api.md) → Middleware stack); a throttled request returns `429 slow_down` before any resolver call or store write. Phase-2 failures write nothing and emit no audit event.

### 2. Upstream callback (`oauth_callback`)

Invoked by `GET /callback`.

1. **Parse and claim** — require exactly one `state` of at most 128 bytes; split at the first `.` into `(tx_id, _)` and validate `tx_id` format (`tx_` + 26 lowercase Crockford characters). Missing, duplicated, oversized, or malformed `state` returns a direct `400 invalid_request` without a store read. Compute `upstream_state_hash = SHA-256(state)`. Call `session_repo.claim_auth_transaction_for_callback(tx_id, &upstream_state_hash, now)` (atomic `PendingUpstream → Exchanging` CAS). `None` (unknown, expired, already claimed, or hash mismatch — indistinguishable to the caller, and a mismatch leaves the stored transaction untouched) returns a direct `400 invalid_request`. From this point the client redirect target is `tx.redirect_uri` and the echoed `state` is `tx.client_state`, both read from the claimed transaction and never from the callback request.
2. **Handle upstream error** — if the callback carries `error` (for example, the user cancelled login at the upstream IdP), call `delete_auth_transaction(tx_id)`, emit the mandatory `SecurityEvent::ProviderRejected`, and redirect `302` to `<client_redirect_uri>` with `error=access_denied` when the upstream value is exactly `access_denied` and `error=server_error` for every other upstream value (the upstream `error`, `error_description`, and `error_uri` are never forwarded), optional `state`, and `iss=<effective_issuer>`. An `error` parameter takes precedence over any `code` on the same request.
3. **Redeem upstream code and verify identity** — require `code`. Consume one unit of the per-provider rate budget. Call `provider.exchange_code(&code, &oauth21.upstream_redirect_uri)` then `provider.validate_id_token(&tokens.id_token)`. Consume one unit of the per-subject rate budget. On missing `code`, rate-limit denial, or upstream exchange/validation failure, delete the `Exchanging` transaction, emit the corresponding mandatory security event (`AuthenticationFailed`, `ThrottleExceeded`, or `ProviderRejected`), and redirect `302` to `<client_redirect_uri>` with `error=temporarily_unavailable` (on throttle) or `error=server_error` (otherwise), optional `state`, and `iss=<effective_issuer>`.
4. **Bind assertion and verify upstream nonce** — run `service::assertion::bind` (lifetime ceiling, `azp`, `at_hash`, and single-use assertion marker) and verify that `claims.raw_claims["nonce"]` is a string whose SHA-256 hex equals `tx.upstream_nonce_hash` in constant time (`subtle`). Any failure deletes the `Exchanging` transaction, audits `SecurityEvent::AuthenticationFailed` (`ValidationFailed`) on the mandatory channel, and redirects `302` to `<client_redirect_uri>` with `error=server_error`, optional `state`, and `iss=<effective_issuer>`.
5. **Enforce registration policy and user lifecycle** — run the same user lookup, `email_verified == Some(true)` check, `registration.domain_allowlist` check, `registration.mode` gate, `UserStatus::Suspended` check, and JIT `create_user` with `Conflict` race retry as `AppService::exchange` step 4 (emitting `UserCreated` + best-effort `notify_user_created` on creation). If suspended or denied by policy, delete the `Exchanging` transaction, emit the mandatory `PrincipalSuspended` or `RegistrationDenied` event, and redirect `302` to `<client_redirect_uri>` with `error=access_denied`, optional `state`, and `iss=<effective_issuer>`.
6. **Bind browser consent cookie and transition** — mint 32 random bytes base64url-no-pad as `tx_nonce` (`Secret<String>`) and compute `nonce_hash = SHA-256(tx_nonce)`. Call `set_auth_transaction_awaiting_consent(tx_id, &user.id, user.email.as_deref(), user.display_name.as_deref(), &nonce_hash, now + oauth21.tx_ttl, now)`. A `false` return (the transaction expired or was reaped while the upstream exchange ran) sets no cookie, calls `delete_auth_transaction(tx_id)`, and redirects `302` to `<client_redirect_uri>` with `error=server_error`, optional `state`, and `iss=<effective_issuer>`. On `true`, return `tx_id`, `tx_nonce`, `oauth21.effective_consent_cookie_path()`, and `oauth21.consent_url` so the HTTP handler sets the consent cookie with `Path=<consent_cookie_path>` (configured `oauth21.consent_cookie_path` or, when omitted, the URL path component of `oauth21.consent_url`) and redirects `302` to `<consent_url>?tx=<tx_id>`.

### 3. Internal consent seam (`oauth_get_transaction`, `oauth_approve_transaction`, `oauth_deny_transaction`)

Invoked by `/internal/oauth/transactions/{txId}*` behind operator auth. No silent approval path exists: an `AuthorizationCode` is minted only by an authenticated `POST .../approve` call carrying the browser's `tx_nonce`.

- **`oauth_get_transaction(tx_id)`** — calls `get_auth_transaction(tx_id, now)`. Absent, expired, or not in `AwaitingConsent` → `NotFound`. Returns the `OAuthTransactionDetailsResponse` view (`tx_id`, `user_id`, `email`, `display_name`, `client_id`, `client_name`, `client_uri`, `logo_uri`, `redirect_uri`, `resource`, `requested_scopes`, `nonce_hash`, `expires_at`). `redirect_uri` is the address verified at `/authorize`, which `redirect_to` extends with query parameters; the host application should show it, because the client's name, URI, and logo are not verified. Read-only; not audited.
- **`oauth_approve_transaction(operator, tx_id, request: OAuthApproveRequest)`** — loads `tx` via `get_auth_transaction(tx_id, now)` (`NotFound` if absent, expired, or not in `AwaitingConsent`), looks up the configured `[oauth21.resources.*]` profile for `tx.resource` (a profile removed from configuration since `/authorize` fails closed with `InvalidTarget`, leaving the transaction to expire), and validates `request.approved_scopes` against `resource.scopes` (`approved_scopes ⊆ resource.scopes`; at most 64 entries; deduplicated and sorted lexicographically to match the canonical `Session.scopes` order; unknown scope → `InvalidRequest`; an empty array is accepted and yields a zero-scope grant). `approved_scopes` is bounded by the resource profile, not by `tx.requested_scopes`: the host application is the policy authority and may narrow the request or grant resource scopes the client did not name (for example when `scope` was omitted at `/authorize`), and the client learns the granted set from `TokenResponse.scope` (RFC 6749 §3.3). Computes `nonce_hash = SHA-256(request.nonce)` (verified in constant time inside the transaction check). Pre-allocates `family_id = new_family_id()` and derives `session_id = session_id_for_family(&family_id)`. Mints a 32-byte base64url-no-pad raw authorization `code` (`Secret<String>`) and constructs `AuthorizationCode` with `code_hash = SHA-256(code)`, `expires_at = now + oauth21.auth_code_ttl`, `retain_until = expires_at`, `consumed_at = None`. Calls `approve_auth_transaction(tx_id, &nonce_hash, &auth_code, now)`:
  - `NotFoundOrExpired` → `NotFound`;
  - `NonceMismatch` → `AccessDenied` (transaction preserved);
  - `Applied(tx)` → load the user with `get_user_by_id`, **after** the code is stored (see *Suspending or deleting a user* below). Missing or `Deleted` → `NotFound`; `Suspended` → emit the mandatory `PrincipalSuspended` event and return `UserSuspended`. Either way the raw `code` is dropped without ever being returned, so nobody can redeem it, and the transaction is consumed. Otherwise emit operator-attributed `AdminMutationKind::OauthConsentApproved` (`Notice`, mandatory channel, `actor = Some(user_id)`, `detail = { client_id, audience: resource, scopes: approved_scopes, session_id }`), and return `OAuthApproveResponse { session_id, redirect_to }` where `redirect_to` appends `code`, optional `state`, and `iss=<effective_issuer>` (RFC 9207) to `tx.redirect_uri`. Under `audit.durability = "enforce"`, a failed emit returns the error and discards the raw `code` without ever returning it; the stored `AuthorizationCode` is then unredeemable (its preimage no longer exists) and is reaped at `retain_until`, so no unaudited approval can produce a session.
- **`oauth_deny_transaction(operator, tx_id, request: OAuthDenyRequest)`** — takes `request.error` as an `OAuthDenyError`, one of `{ access_denied, invalid_scope, server_error, temporarily_unavailable }` (default `access_denied`; any other value fails to deserialise, so over HTTP the route answers `400 invalid_request` before this method is called; see [04-http-api.md](04-http-api.md) → Request bodies), and bounds `request.error_description` (at most 256 characters from the RFC 6749 §4.1.2.1 set `%x20-21 / %x23-5B / %x5D-7E`, that is printable ASCII excluding `"` and `\`; invalid → `InvalidRequest`). Computes `nonce_hash = SHA-256(request.nonce)` and calls `deny_auth_transaction(tx_id, &nonce_hash, now)`:
  - `NotFoundOrExpired` → `NotFound`;
  - `NonceMismatch` → `AccessDenied` (transaction preserved);
  - `Applied(tx)` → emit operator-attributed `AdminMutationKind::OauthConsentDenied` (`Notice`, mandatory channel, `actor = Some(user_id)`, `detail = { client_id, audience: resource, scopes: tx.requested_scopes, error }`), and return `OAuthDenyResponse { redirect_to }` appending `error`, optional `error_description`, optional `state`, and `iss=<effective_issuer>` (RFC 9207) to `tx.redirect_uri`. Under `audit.durability = "enforce"`, a failed emit returns the error; the transaction is already consumed, so the flow ends without a redirect and the client's request times out on its side.

Both decision routes compare digests, never raw nonces, and the only distinction a caller without the right nonce can see is `403` (transaction exists, wrong nonce) versus `404`; neither response reveals `nonce_hash`, and the `tx_id` in the path is not a credential — possession of the operator credential plus the browser's cookie value is what authorizes a decision.

### 4. Authorization code redemption (`oauth_exchange_code`)

Invoked by `POST /token` with OAuth 2.1 `grant_type=authorization_code` (`code`, `code_verifier`, `redirect_uri`, `client_id`, `resource`). Every OAuth 2.1 client is a public client (`token_endpoint_auth_method = "none"`): the request is identified by `client_id` and proven by the PKCE `code_verifier`, no client secret or assertion is accepted, and an `Authorization` header on the request is ignored. `ClientResolver` is not consulted here — `client_id` and `redirect_uri` are verified against the values bound into the `AuthorizationCode` at approval.

1. Resolve the configured `[oauth21.resources.*]` profile matching `resource` verbatim (unknown → `InvalidTarget`). Validate `code_verifier` syntax (43–128 characters from `[A-Za-z0-9._~-]`, RFC 7636 §4.1; malformed → `InvalidGrant`).
2. Compute `code_hash = SHA-256(code)`, `refresh_ttl = resource.effective_refresh_token_ttl(&config.token)`, and `retain_until = RetiredRefreshToken::retention_deadline(now, token.refresh_reuse_retention, now + refresh_ttl)`. Call `session_repo.consume_authorization_code(&code_hash, now, retain_until)`:
   - **`NotFoundOrExpired`** → audit `SecurityEvent::AuthenticationFailed` (`ValidationFailed`) and return `InvalidGrant`.
   - **`AlreadyConsumed { family_id, user_id, client_id, resource, scopes }`** → **replay detected**: first claim the family's redemption marker, `session_repo.put_single_use("oauth_code_replay:<family_id>", now + 4 minutes)` (result ignored: `false` means that the redemption or somebody else already claimed it; see *What else may happen while a code is being redeemed* below), then call `let sessions_revoked = session_repo.revoke_family(&user_id, &family_id)?` before auditing (so an enforce-mode audit failure cannot leave the family alive), emit `SecurityEvent::OauthCodeReplayDetected` (`Warning`, mandatory channel, `AuditOutcome::Failure(AuditFailure::OauthCodeReplayDetected)`, `actor = Some(user_id)`, `detail = { client_id, audience: resource, scopes, session_id: session_id_for_family(&family_id), sessions_revoked }`), and return `InvalidGrant` (indistinguishable from any other invalid code).
   - **`Consumed(auth_code)`** → continue.
3. Verify `auth_code.client_id == client_id`, `auth_code.redirect_uri == redirect_uri`, `auth_code.resource == resource`, and `base64url_no_pad(SHA-256(code_verifier)) == auth_code.code_challenge` in constant time (`subtle`). Any mismatch audits `SecurityEvent::AuthenticationFailed` and returns `InvalidGrant` (the code stays consumed, so a failed redemption burns the code and no session is created; a later presentation of the same code takes the `AlreadyConsumed` arm, where `revoke_family` finds no family and reports `sessions_revoked = 0`). Before it refuses here or in step 4, the redemption claims the redemption marker, which records that this code will open no session.
4. Load `user = user_repo.get_user_by_id(&auth_code.user_id)`: missing or `Deleted` → audit `SecurityEvent::AuthenticationFailed` and return `InvalidGrant`; `Suspended` → audit `SecurityEvent::PrincipalSuspended` and return `UserSuspended`.
5. Mint a 32-byte opaque refresh token and store the generation-0 `oauth_client` `Session` using `family_id = auth_code.family_id`, `expires_at = now + refresh_ttl`, `session_kind = SessionKind::OauthClient`, `provider = auth_code.provider`, `audience = auth_code.resource`, `client_id = Some(auth_code.client_id)`, `client_name = Some(auth_code.client_name)`, `scopes = auth_code.scopes`, and request `ip_address` (from `client_addr.audit_address()`) / `user_agent` / `device_id` / `location`. Immediately after the store, claim the redemption marker with `put_single_use("oauth_code_replay:<family_id>", …)`. `false` means that a replay of this code or a revocation marked the family while this redemption was between its consume and its store. In that case, or when more than 1 minute has passed since step 2, call `revoke_family(&session.user_id, &family_id)`, audit `SecurityEvent::AuthenticationFailed`, and return `InvalidGrant` (no token is minted or returned). If the claim fails with a store error, call `revoke_family(&session.user_id, &family_id)` and return that error: nobody holds the session's token yet.
6. Let `effective_scopes = session.scopes ∩ resource.scopes` (equal to `session.scopes` unless the profile was narrowed in the seconds since approval; `build_access_token` fails closed on any scope outside the profile, so the intersection is taken here rather than letting a config change burn the code). Sign the access JWT via `build_access_token(&user, &session, &effective_scopes)`, stamping `iss = oauth21.effective_issuer`, `aud = auth_code.resource`, `sid = session_id_for_family(&auth_code.family_id)`, `client_id = auth_code.client_id`, `scope = effective_scopes.join(" ")` (omitted when empty), and resolved custom claims, using `resource.effective_access_token_ttl(&config.token)`. Then read the session back with `get_session_by_refresh_token`. When it is gone, it was revoked: audit `SecurityEvent::AuthenticationFailed` and return `InvalidGrant`. When its scopes differ, they were narrowed: take them over into `session` and repeat this step (stored scopes only ever shrink, so this ends).
7. Emit `SecurityEvent::OauthCodeExchanged` (`Info`, mandatory channel, `actor = Some(user.id)`, `provider = Some(auth_code.provider)`, `detail = { client_id, audience: auth_code.resource, scopes: session.scopes, session_id: session_id_for_family(&auth_code.family_id) }`). Under `audit.durability = "enforce"`, a failed emit revokes the newly stored family before returning the error.
8. Respond `TokenResponse { access_token, refresh_token: Some(opaque), token_type: "Bearer", expires_in, scope: (!effective_scopes.is_empty()).then(|| effective_scopes.join(" ")) }`.

**What else may happen while a code is being redeemed.** `consume_authorization_code` makes the code single-use, but the redeemed session is stored a few store round trips later (steps 3–5). A replay or an operator's revocation arriving in between finds no session to revoke, so on its own the session stored moments later would survive it. The family's **redemption marker**, the `SingleUseRecord` `oauth_code_replay:<family_id>`, decides between the two sides, and whoever claims it first wins. (The key is spelled as it was when only replays used it, so that instances of different versions share it.)

- A replay or revocation **marks, then revokes** the family. The redemption **stores its session, then claims the marker**, and revokes its own family and refuses the code if the claim fails. If the redemption's claim succeeds, nobody had marked the family before it, so whoever does so later finds the session stored and removes it. If the claim fails, the redemption removes the session itself.
- The redemption also refuses the code, in the same way, when more than 1 minute has passed since it consumed the code. A revocation looks at consumed codes of the last 2 minutes, which is that limit plus a minute for instances whose clocks differ. So a redemption that a revocation may have missed, because a store was slow or the process was suspended, does not complete.
- From the claim on, the session is like any other, and can be revoked or narrowed. Step 6 therefore signs first and reads the session back afterwards. Its answer is the point at which the redemption succeeds: a revocation that returned earlier refuses it, and a narrowing that returned earlier is in the session, the access token and the response. An access token signed before that point and not returned is discarded.

The marker carries only the non-secret `family_id`. It is kept for 4 minutes, longer than a revocation looks back, because for a consumed code a missing marker means that the redemption is running. One is left behind per consumed code and reaped like any other single-use record.

### Revoking or narrowing a session before its code is redeemed

`/approve` returns the `session_id`, but the session exists only once the client redeems the code, up to `oauth21.auth_code_ttl` later. The admin operations on sessions (below) reach it in that time too, because what the operator wants to end or limit is the grant.

**`cancel_authorization_codes(user_id, session_id: Option)`** stops approved codes from opening a session: the one behind `session_id`, or all of the user's. It returns how many sessions it prevented.

1. `list_authorization_codes(user_id, now - 2 minutes)`, filtered by `session_id_for_family(family_id)` when a `session_id` is given. When `oauth21.enabled = false` the list is empty without a store call.
2. `cancel_authorization_code` for each code that is not consumed. `true` counts as one unless the code had already expired. `false` means that it was redeemed or cancelled since step 1, so list again.
3. Claim the redemption marker of each consumed code. When the claim succeeds, the redemption has not stored a session that will last: `revoke_family(code.user_id, family_id)`, and count one. When it fails, the redemption stored its session earlier (or has ended).

The callers revoke stored sessions **after** this call, which finds the sessions that step 3 left alone. No code approved before the call can then open a session that outlives it. A code approved after the call returned is unaffected, because only codes that were listed are touched: there is no mark on the user, and nothing compares the time of the approval with the time of the revocation.

**Suspending or deleting a user** also ends what the user approved before, so `apply_validated_patch` makes the same two steps once it has written the status: `cancel_authorization_codes(user_id, None)`, then `revoke_all_user_sessions(user_id)`. It makes them whenever the patch sets `Suspended` or `Deleted`, also when the user was suspended already: a suspended user can neither sign in nor refresh, so a repeated suspension removes nothing legitimate, and it finishes one that stopped halfway. A redemption that was already running when the user was suspended therefore opens no session that could be refreshed after a reactivation.

- *An approval at the same moment* may store its code after the suspension has listed the codes. `/approve` therefore looks at the user after it has stored the code. Either the suspension finds the code, or `/approve` finds the suspension and does not release the code. So a code that `/approve` released before the user was reactivated cannot be redeemed afterwards. A consent page that is still open can be approved after the reactivation, because that is a new approval.
- *A sign-in at the same moment* (`exchange`) may have found the user `Active` and store its session after the suspension has revoked the others. It therefore looks at the user again once the session is stored and the access token is signed. The suspension writes the status and then revokes; the sign-in stores the session and then reads the status. So either the suspension finds the session, or the sign-in finds the suspension, removes its session and returns no tokens. This needs only that each store's reads return its latest write, so users and sessions may be in different stores. If the user is suspended and active again by then, the sign-in succeeds, and its session is kept unless the suspension had found it. If the session could not be removed, or the request was cut off before that, the session stays until it expires or is revoked, and can appear in the session list. Nobody can use it, because its refresh token was never returned.
- *If a step fails,* the caller gets the error and the user stays suspended or deleted. The sessions are revoked even when cancelling the codes failed. A request that is cut off after the status was written, by `server.request_timeout` (`408`) or a closed connection, may have done neither step. Repeating a suspension does both steps again and answers `200`, so repeating it until it succeeds finishes it. A second deletion is refused, because `Deleted` is final. `DELETE /internal/users/{id}/sessions` without `session_kind` does both steps, also for a suspended or deleted user, and can be repeated. A suspension whose status write is overtaken by a reactivation, and whose two steps run after it, also removes what the reactivated user opened meanwhile; the client then has to sign in again. A deleted user's codes and sessions are refused for good, but until they expire they stay stored, with IP address, location and user agent, and are counted.
- *What such a failure leaves out.* The audit event and the user-sync notice come after the two steps, so neither is sent. A repeated suspension sends both. For a deletion nothing sends them later: the revocation that finishes it emits `AllSessionsRevoked`, not `UserDeleted`, and no notice.

**`find_scope_holder(user_id, session_id)`** finds what a narrowing has to write to:

1. The session's code, from the same list. If it is neither consumed nor expired, it holds the scopes.
2. If it is consumed, check with `single_use_exists` whether its redemption marker exists, **before** looking for the session.
3. `find_live_session`. If there is one, it holds the scopes.
4. Otherwise, a consumed code without a marker is still being redeemed. The code can no longer be narrowed (the compare-and-swap fails) and the session is not stored yet, so the narrowing looks again, and ends in `Conflict` when its retries are used up. In every other case there is nothing to narrow: `NotFound`. The order of steps 2 and 3 makes that answer true. A marker means that the session was stored by then, so not finding it means that it has ended.

## Build access token (`service/mod.rs::build_access_token`)

1. Select the issuer, TTL, audience, and OAuth claims from the session:
   - `SessionKind::FirstParty` → `iss = server.issuer`, `aud = config.token.audience`, `ttl = config.token.access_token_ttl`, `sid = session.family_id`, `client_id = None`, `scope = None` (`effective_scopes` must be empty; a non-empty slice fails closed with `Error::InvalidGrant` before anything is signed).
   - `SessionKind::OauthClient` → require a well-formed `session.family_id` (`fam_` + lowercase ULID), a present non-empty `session.client_id`, and a configured `[oauth21.resources.<name>]` profile matching `session.audience` and `effective_scopes ⊆ session.scopes ∩ resource.scopes` (any violation fails closed with `Error::InvalidGrant` before anything is signed); `iss = oauth21.effective_issuer` (`oauth21.issuer` when configured, else `server.issuer`, trailing slash trimmed), `aud = resource.uri`, `ttl = resource.effective_access_token_ttl(&config.token)`, `sid = session_id_for_family(&session.family_id)`, `client_id = session.client_id`, `scope = (!effective_scopes.is_empty()).then(|| effective_scopes.join(" "))`.
2. Assemble `AccessTokenClaims { sub: user.id, iss, aud, sid, iat, exp,
   client_id, scope, custom }`, where `custom` comes from
   `resolve_custom_claims(&config.token.custom_claims, user)`. Every issued access JWT carries
   exactly one `aud` string — never an array.
3. Header `{ alg: keys.algorithm(), typ: "at+jwt", kid: keys.key_id() }` — the RFC 9068 media
   type for a JWT access token, which `validate_access_token` requires.
4. base64url(header).base64url(payload), `keys.sign` the signing input, append
   base64url(signature). Return `(jwt, ttl_secs)`.

## Validate access token (`service/mod.rs::validate_access_token`)

The only path by which a claim of a service-minted JWT becomes readable. It returns
`AccessTokenClaims` or a fixed rejection reason — used solely as the audit `reason`; it never
reaches the client — and a caller cannot reach `sub` without having proved everything below.

1. Split on `.` — exactly three non-empty segments, each base64url-no-pad decodable.
2. Header: `typ == "at+jwt"` and `keys.publishes(kid, alg)`. Even though the signature covers the
   header, the header cannot be trusted on its own. It can only select a key that this service
   publishes, and each key is locked to a single algorithm. All three fields (`typ`, `kid`, `alg`)
   are required on the header struct, so any missing field fails parsing immediately.
3. `keys.verify_with(kid, alg, signing_input, signature)` over `header.payload` exactly as
   received. No claims are read until this signature check succeeds.
4. Deserialize the payload into `AccessTokenClaims`. `sub`, `iss`, `aud`, `iat`, `exp` and
   `sid` are required fields, so a missing claim is a parse failure rather than a check that
   can be omitted.
5. Accept either:
   - `iss == server.issuer` and `aud == token.audience` (first-party access tokens), or
   - when `oauth21.enabled = true`, `iss == oauth21.effective_issuer` and `aud` matching a
     configured `[oauth21.resources.<name>].uri` (OAuth 2.1 access tokens).

   This keeps `POST /revoke` with `token_type_hint=access_token` functional for OAuth 2.1
   access tokens without accepting tokens minted for unconfigured audiences or mismatched
   issuer/audience pairs.
6. Validity window against one captured `Timestamp::now()` with 60 seconds of clock skew
   (`CLOCK_SKEW_SECS`) on every comparison, saturating arithmetic throughout: expired when
   `now > exp + skew` — expiry exactly at the skew edge is still inside the window;
   future-dated when `iat > now + skew`; not-yet-valid when an optional `nbf > now + skew`.
   The service never mints `nbf` and it is deliberately not a field of `AccessTokenClaims`;
   it is parsed separately only after the typed required claims succeed, and a non-numeric
   `nbf` is rejected.
7. `sub` and `sid` are non-empty after trimming.

## Custom claims (`claims.rs`)

Two sources merge into `AccessTokenClaims.custom`:

1. **Config templates** — `token.custom_claims` (a `HashMap<String,String>`).
2. **Per-user claims** — `user.claims`, applied on top (per-user overrides config on key
   collision).

The closed 24-name `RESERVED_CLAIMS` set — covering the RFC 7519 §4.1 registered claims (`iss`, `sub`, `aud`, `exp`, `nbf`, `iat`, `jti`), OpenID Connect / RFC 9068 / RFC 7800 claims (`acr`, `amr`, `at_hash`, `auth_time`, `azp`, `c_hash`, `cnf`, `nonce`, `sid`, `typ`, `client_id`), and de-facto authorization claims (`scope`, `scp`, `roles`, `groups`, `entitlements`, `permissions`) — is rejected at config validation and admin claim-write boundaries and defensively dropped from both sources at token build. `[token.custom_claims]` and `user.claims` render for both `first_party` and `oauth_client` access tokens; because `client_id`, `scope`, `sid`, and `aud` are in `RESERVED_CLAIMS`, neither config templates nor per-user claims can shadow or forge OAuth 2.1 access-token claims.

Template language (config values only):

- Static string — `org = "example"` → used verbatim.
- Field reference — `"{{ user.email }}"` → dot-path lookup.
- Default filter — `"{{ user.metadata.role | default: 'user' }}"` → fallback when the field
  is missing/null. A reference with no value and no default is omitted from the token.

Resolvable paths: `user.id`, `user.email`, `user.display_name`, `user.provider`,
`user.external_id`, `user.metadata.<key>`, `user.claims.<key>`. No loops or conditionals.

## Audit emission (`service/mod.rs`)

Two channels have different guarantees:

```
emit_security_event(SecurityEvent)          — mandatory
   render to AuditEvent (severity derived from the variant)
   audit.emit(event)
      Err → tracing fallback with audit_fallback = true
            durability = "enforce" → fail the operation
            durability = "observe" → log audit_durability_degraded = true, continue
   No threshold is consulted.

emit_audit(AuditEvent)                      — best-effort
   severity less severe than emit_threshold → drop before dispatch
   audit.emit(event)
      Err → tracing fallback; blocking_threshold decides as before
```

Severity follows RFC 5424 (emergency 0 … debug 7); lower is more severe. Every shipped flow
emits its security outcomes on the mandatory channel. The HTTP public per-IP throttle also
emits `ThrottleExceeded` through this same API before returning its terminal `429`; the
middleware logs an enforce-mode emission error but preserves the `429`, so audit-sink
behavior cannot make the denial unsafe. `emit_audit` carries operational events — the
exchange flow's infrastructure `StoreError` record, and events supplied by embedders — and
only that best-effort channel is governed by `emit_threshold` and `blocking_threshold`; the
exchange wrapper discards a store-fault emission failure (already logged by the fallback) so
an audit-sink error can never displace the `StoreError` the caller must receive.

## CIMD client resolution (`service/oauth21.rs` + `adapters/cimd`)

Runs when `GET /authorize` (`oauth_authorize`, [step 1](#1-start-authorization-oauth_authorize)) resolves a `client_id` through the `ClientResolver` port ([02-ports-and-adapters.md](02-ports-and-adapters.md#clientresolver-portsclient_resolverrs)). `POST /token` (`oauth_exchange_code` and `refresh`) verifies `client_id` — and `redirect_uri` for `authorization_code` — against the persisted `AuthorizationCode` or `Session` created after `/authorize` and never issues an outbound CIMD fetch. Resolution is ordered, fail-closed, and emits a mandatory `SecurityEvent::CimdFetchRejected` on every CIMD refusal.

```
client_id ──► 1. Static [oauth21.clients.*] match? ──yes──► static ResolvedClient (no I/O; exact redirect_uri)
                     │ no
                     ▼
              2. oauth21.cimd.enabled && contains "://"? ──no──► 400 invalid_client (no I/O, no CIMD audit)
                     │ yes
                     ▼
              3. Pre-network URL validation     ──err──► audit(invalid_url)           ─► 400 invalid_client
              4. Literal-IP & host policy check ──err──► audit(ssrf_blocked)          ─► 400 invalid_client
              5. Bounded cache lookup           ──hit──► step 8 (redirect_uri check)
              6. SSRF-hardened GET + body cap   ──err──► audit(reason)                ─► 400 invalid_client
              7. Document validation + cache    ──err──► audit(reason)                ─► 400 invalid_client
              8. redirect_uri verification      ──err──► audit(redirect_uri_mismatch) ─► 400 invalid_client
                     │ ok
                     ▼
              ResolvedClient (public, PKCE required, sanitised display fields)
```

1. **Static lookup first.** Exact lookup in `[oauth21.clients.*]`. A matching static entry is returned directly with zero URL parsing or network I/O, even if its key is an `https://` URL and regardless of `oauth21.cimd.enabled`; `oauth_authorize` applies step 1's static exact `redirect_uri` check (`Error::InvalidRequest` on mismatch).
2. **CIMD gate and dispatch.** When no static entry matches: if `oauth21.cimd.enabled = false`, reject with `Error::InvalidClient` without network I/O. If `oauth21.cimd.enabled = true` and `client_id` does not contain `"://"`, treat it as an unknown static client (`Ok(None)` → `Error::InvalidClient`, no CIMD audit event). Any non-static `client_id` containing `"://"` when `oauth21.cimd.enabled = true` enters the CIMD pipeline below; `oauth_authorize` recognises this CIMD resolution branch by the same predicate (`oauth21.cimd.enabled && !is_static_client && client_id.contains("://")`), where `is_static_client` means the `client_id` equals the `client_id` of a configured `[oauth21.clients.*]` entry in the `Config` that `AppService` already holds (`ResolvedClient` carries no provenance field).
3. **Pre-network URL validation (`invalid_url`).** Runs before any host-policy or DNS work:
   - `client_id` must be ASCII-only, non-empty, at most `2048` bytes, and contain no control characters, ASCII whitespace, or raw backslash (`'\\'`).
   - Must start with exact lowercase `"https://"`.
   - Raw input must contain no `'?'` (query string rejected strictly) and no `'#'` (fragment rejected strictly).
   - Raw authority must contain no `'@'` (userinfo rejected) and no `'%'` (a percent-encoded host is rejected rather than decoded); parsed `url.username()` must be empty and `url.password()` must be `None`.
   - Raw path substring (inspected **before** `url::Url` dot-segment normalisation) must start with `'/'`, have length greater than `1`, contain at least one non-empty segment, and contain no segment equal to `"."` or `".."` either literally or after ASCII case-insensitive percent-decoding (rejecting `/%2e/`, `/%2e%2e/`, `/.%2e/`, `/%2e./`).
   - Must parse via `url::Url::parse` with a non-empty host; a DNS host ending with a trailing `'.'` is rejected as `invalid_url`. An explicit port is permitted (the draft allows one); port `0` is rejected.
   - These rules are deliberately stricter than `draft-ietf-oauth-client-id-metadata-document` §3 in two places: the draft says a query string SHOULD NOT be present (here it is refused), and it requires only *a* path component (here the root path `/` alone is refused, per issue #83).
4. **Literal-IP check and host policy (`ssrf_blocked`).** Normalise host to ASCII lowercase and effective port to `url.port().unwrap_or(443)`:
   - If the parsed host is `url::Host::Ipv4` or `url::Host::Ipv6` and matches the closed IP blocklist, reject immediately with `ssrf_blocked` before host-list or DNS evaluation (the closed IP blocklist cannot be overridden by `allowed_hosts`). The check uses the parsed host, not the raw text, so the WHATWG shorthand, octal, hexadecimal, and single-integer IPv4 spellings (`127.1`, `0177.0.0.1`, `0x7f.0.0.1`, `2130706433`) are all judged as the address they denote. This is the only guard for literal hosts, because `reqwest` performs no DNS lookup for them. A public IP literal passes this bullet but can never match a `CimdHostPattern`, so it is refused whenever `allowed_hosts` is non-empty.
   - Check `oauth21.cimd.blocked_hosts` first (deny-overrides): a portless host or `*.domain` wildcard matches the host on **every** port; an explicit `host:port` entry matches that exact `(host, port)`. Any match rejects with `ssrf_blocked`.
   - If `oauth21.cimd.allowed_hosts` is non-empty, require a match: a portless host or `*.domain` wildcard matches on port `443` only; an explicit `host:port` entry matches that exact `(host, port)`. No match rejects with `ssrf_blocked`.
5. **Cache lookup.** Check `CimdCache` by exact `client_id` string. On a fresh hit (`now < expires_at`), update `last_accessed`, map the cached `ClientMetadataDocument` to `ResolvedClient`, and jump to step 8 (`redirect_uri` check). On miss or expiry, start the `timeout_ms` budget, enter per-key single-flight (a waiter takes the leader's outcome and skips steps 6–7), acquire a permit from `MAX_CONCURRENT_CIMD_FETCHES` (32), and re-check cache freshness before issuing an outbound request. Budget expiry while waiting → `timeout`.
6. **SSRF-hardened HTTP fetch.** Issue `GET <client_id>` with `Accept: application/json` through `CimdClientResolver`'s dedicated client, inside the budget started in step 5:
   - Timeout during DNS, connect, TLS, headers, or body read → `timeout`.
   - Blocked IP from `SsrfSafeDnsResolver` → `ssrf_blocked`. A lookup error or an empty DNS answer is not an SSRF signal → `fetch_failed`.
   - HTTP status inspected before any body byte is read: any `3xx` redirect status → `ssrf_blocked`; any status other than `200 OK` → `fetch_failed`; non-timeout transport/DNS/TLS error → `fetch_failed`.
   - `Content-Type` header must be present with media type `application/json` (ASCII case-insensitive, optional parameters such as `; charset=utf-8` permitted); otherwise → `invalid_content_type` without reading the body.
   - Read body via `read_bounded_bytes_with_limit(response, max_body_bytes)`; exceeding the cap via `Content-Length` or mid-stream → `oversized`.
7. **Document validation and cache write.** Parse bounded bytes as a JSON object (malformed JSON or non-object → `invalid_json`):
   - Members are read by name; unknown members are ignored, and a duplicated member name among the validated members below → `invalid_json`.
   - `client_id`: required JSON string equal to the requested `client_id` verbatim (simple string comparison, draft §4.1); missing, non-string, or mismatch → `client_id_mismatch`.
   - `client_secret` and `client_secret_expires_at`: must both be absent (draft §4.1: these properties MUST NOT be used); either one present, with any value → `unsupported_auth_method`.
   - `token_endpoint_auth_method`: optional JSON string; omitted or `"none"` is accepted (narrowed to `TokenEndpointAuthMethod::None`); any other value (`"client_secret_basic"`, `"client_secret_post"`, `"private_key_jwt"`, `"client_secret_jwt"`, etc.) or non-string → `unsupported_auth_method`.
   - `grant_types`: optional JSON array of strings; when present must contain `"authorization_code"`, else `invalid_json`.
   - `response_types`: optional JSON array of strings; when present must contain `"code"`, else `invalid_json`.
   - `redirect_uris`: required non-empty JSON array of at most `32` strings, each at most `2048` bytes. Each entry must parse as a valid absolute URI with no fragment (`#`) and an admitted scheme: `https://` (non-empty host), loopback `http://127.0.0.1`, `http://[::1]`, or `http://localhost`, or a custom private-use scheme (RFC 8252 §7.1). Schemes are compared ASCII case-insensitively, and the closed denylist of schemes that are never admitted is `javascript`, `data`, `vbscript`, `blob`, and `file`, alongside non-loopback `http`. No entry may carry userinfo. This is exactly the admitted set applied to static `[oauth21.clients.*]` `redirect_uris` ([06-configuration.md](06-configuration.md#oauth21)). Any violation → `invalid_json`; one bad entry rejects the whole document rather than being dropped.
   - Optional display fields: non-string JSON values for `client_name`, `client_uri`, or `logo_uri` → `invalid_json`. Valid strings are sanitised:
     - `client_name`: control characters stripped, trimmed, truncated to `120` Unicode scalar values, re-trimmed; empty becomes `None` (on conversion to `ResolvedClient`, `None` falls back to the `client_id` URL's ASCII-lowercase host, bounded to `120` characters).
     - `client_uri` and `logo_uri`: control characters stripped, trimmed; must be at most `2048` bytes and parse as an `https://` URL with a non-empty host and no `userinfo`; any non-conforming value is dropped to `None` (logged at `debug` with the field name only, never the value). Neither URL is ever fetched by the service.
   - **Cache storage.** Parse response `Cache-Control` header(s) per RFC 9111 (case-insensitive directives, optional quoted `max-age` value). If `no-store`, `no-cache`, `private`, `max-age=0`, or an unparseable `max-age` is present, do not cache. Otherwise compute `ttl = min(max_age.unwrap_or(cache_ttl), cache_ttl)` (taking the minimum if multiple `max-age` directives appear; `s-maxage`, `Expires`, and `Age` are ignored, the `cache_ttl` clamp bounding any resulting staleness) and store the validated `Arc<ClientMetadataDocument>` with `expires_at = now + ttl`. Errors at steps 6 or 7 never populate or overwrite the cache.
   - Any refusal in steps 3–7 returns `Err(Error::CimdRejected { reason, detail })` from `CimdClientResolver::resolve`.
8. **`redirect_uri` verification (`redirect_uri_mismatch`).** In `oauth_authorize`, for a CIMD-resolved client, compare the request's `redirect_uri` against `resolved_client.redirect_uris`:
   - No wildcards and no prefix matching. A requested `redirect_uri` longer than `2048` bytes never matches.
   - **RFC 8252 §7.3 loopback IP port flexibility:** when a registered entry uses scheme `http` with IP literal host `127.0.0.1` or `[::1]`, a requested `redirect_uri` with the same scheme, the same IP literal host, and byte-identical path and query (and no userinfo or fragment) matches regardless of port (`1..=65535` or default port). `127.0.0.1` and `[::1]` are not interchangeable, and no other `127.0.0.0/8` address qualifies. The requested URI, with its actual port, is the value snapshotted on `AuthTransaction` and later compared at `POST /token`.
   - **All other URIs** (`https://`, `http://localhost`, and custom private-use schemes): exact byte-for-byte string equality with one registered entry.
   - Failure emits `SecurityEvent::CimdFetchRejected { reason: RedirectUriMismatch }` and returns `Error::InvalidClient` without redirecting.
   - This step is the CIMD `redirect_uri` verification that step 1 of `oauth_authorize` defers to: the exact-string comparison and its `Error::InvalidRequest` outcome apply to static clients only, and step 1's ordering and `ResolvedClient` are unchanged. A missing `redirect_uri` parameter, or a `client_id` or `redirect_uri` longer than `2048` bytes, is still step 1's `Error::InvalidRequest` and is checked before the resolver is called, so it never triggers a fetch.
9. **Audit emission on refusal.** `AppService` intercepts every `Err(Error::CimdRejected { reason, detail })` from steps 3–7 as well as step 8's `RedirectUriMismatch`, emits `SecurityEvent::CimdFetchRejected { reason }` through `emit_security_event_with_detail` (supplying `detail.reason` and `detail.client_id`) on the mandatory audit channel with the request's `ClientAddr` and bounded `user_agent`, and returns `Error::InvalidClient { reason: detail }`. Single-flight waiters each emit their own event, since each is a refused request. Under `audit.durability = "enforce"`, an audit-sink failure is recorded through the durability contract without replacing the terminal `400 invalid_client` response or permitting the blocked client: the `Error::SecurityAuditDurability` that `emit_security_event_with_detail` returns is logged and discarded here, never propagated.

`GET /authorize` sits behind the public per-IP throttle ([04-http-api.md](04-http-api.md) → Middleware stack), so the throttle, the single-flight gate, and the 32-permit semaphore together bound how many outbound fetches one caller can cause. Because failures are never cached (draft §4.4), a caller can still make the service re-request a failing URL once per admitted request; the throttle is the control for that.

## Admin operations (`user_admin.rs`)

All under `/internal/*`. User-sync notifications are **best-effort** — failures are logged
via `tracing` and never fail the admin call. Admin mutations use the mandatory audit channel,
so an audit write failure follows `audit.durability`; their events have
`ip_address_source = "unknown"`.

| Method | Behaviour |
|---|---|
| `admin_create_user` | `create_user`, then `notify_user_created` |
| `admin_get_user` | `get_user_by_id` |
| `admin_update_user` | load the user (missing → `NotFound`), `update_user`, in which the store validates any status change against the [user lifecycle](01-domain-model.md) (`Deleted` is strictly terminal — any status patch on a deleted user, including `Deleted → Deleted`, is rejected; a patch to the current status is otherwise an accepted no-op; invalid transition → `InvalidRequest`, with no audit event and no notification), whenever the patch sets `Suspended` or `Deleted` (also `Suspended → Suspended`) cancel all codes with `cancel_authorization_codes(user_id, None)` and then revoke all sessions, diff changed fields, `notify_user_updated` |
| `admin_delete_user` | patch `status=Deleted` via the same validated path (valid from `Active` or `Suspended`), `cancel_authorization_codes(user_id, None)`, `revoke_all_user_sessions`, `notify_user_deleted`; unknown id → `NotFound`; already deleted → `InvalidRequest`, also when an earlier deletion stopped after the status write, which `admin_revoke_user_sessions` finishes |
| `admin_get_claims` | return `user.claims` (missing user → `NotFound`; `admin_set_claims` / `admin_merge_claims` / `admin_clear_claims` return the same on an unknown id) |
| `admin_set_claims` | replace the whole claims map |
| `admin_merge_claims` | merge new keys over existing (new wins) |
| `admin_clear_claims` | set claims to empty |
| `admin_stats` | `count_by_status` + `count_active_sessions` → `AdminStats` |
| `admin_list_users` | `limit` defaults to `DEFAULT_ADMIN_PAGE_SIZE` (50) and is clamped to `MAX_ADMIN_PAGE_SIZE` (200); `0` → `InvalidRequest`. Then `list_users(cursor, limit)`, returning its `UserPage` |
| `admin_list_user_sessions` | `get_user_by_id`; `None` when the user is absent or soft-deleted, otherwise `list_live_sessions(user_id, now, 50)` mapped via `SessionSummary::from_session(s, config.token.audience)` (one per family, newest first, including `session_kind`, `audience`, `client_id`, `client_name`, and `scopes`); a pre-rotation row with no `family_id` has no stable id and is omitted |
| `admin_revoke_user_session` | `get_user_by_id`; `NotFound` when the user is absent or soft-deleted. Cancel the session's code with `cancel_authorization_codes(user_id, Some(session_id))`, then resolve `session_id` with `find_live_session` and call `revoke_family(user_id, family_id)` on what it finds. When no code was cancelled and no record removed (an unknown or malformed id, another user's id, a session that has ended, or a concurrent revocation won) return `NotFound` and emit nothing, else emit the operator-attributed `SessionRevoked` event. Revokes only the named session family regardless of `session_kind`, leaving all other families of the user (across all audiences) intact. |
| `admin_revoke_user_sessions` | Takes `(operator, user_id, session_kind: Option<SessionKind>)`. `get_user_by_id`; `NotFound` when the user is absent. A soft-deleted user is accepted, unlike in the other session operations, so that a deletion that stopped halfway can be finished. Unless `session_kind` is `Some(FirstParty)`, first cancels the user's codes with `cancel_authorization_codes(user_id, None)`; every code opens an `oauth_client` session. Then, when `session_kind` is `None`, calls `revoke_all_user_sessions(user_id)` to revoke every live session family (and retained retirement records) of the user regardless of `session_kind`; when `Some(kind)`, calls `revoke_user_sessions_by_kind(user_id, kind)` to revoke only live session families (and retained retirement records) matching `kind`, preserving families of the other kind. Returns `n` (sessions prevented by cancelling codes, plus matching live families removed) and emits the operator-attributed `AllSessionsRevoked` event with `detail.sessions_revoked = n` (including when `n = 0`) and, when filtered, `detail.session_kind`. The user's status is unchanged. `admin_delete_user` and `admin_update_user` (on transition to `Suspended` or `Deleted`) always cancel every code and revoke every family regardless of `session_kind`; they return no count and emit no session event. |
| `admin_narrow_user_session_scopes` | Takes `(operator, user_id, session_id, request: NarrowSessionScopesRequest)`. Validate every requested scope token per RFC 6749 §3.3 (malformed, longer than 128 characters, or more than 64 entries → `InvalidRequest`), deduplicate, and sort, before any store read. `load_live_user(user_id)` (`NotFound` if absent or soft-deleted). Retry up to 5 times on concurrent redemption or rotation: resolve `session_id` with `find_scope_holder` (`NotFound` when absent, malformed, or owned by another user) to the live session or to the code that has not been redeemed; require `session_kind == OauthClient` (`InvalidRequest` on `first_party`); require `new_scopes ⊆ current_scopes` (`InvalidRequest` if adding any scope not already granted); when `new_scopes == current_scopes` return the unchanged `SessionSummary` without writing or auditing (an accepted no-op, like a status patch to the current status); otherwise call `update_session_scopes(&live.refresh_token_hash, &live.family_id, &current_scopes, &new_scopes)`, or `update_authorization_code_scopes(&code.code_hash, &current_scopes, &new_scopes)` for a code. On `true`, emit the operator-attributed `SessionScopesNarrowed` event with `previous_scopes = current_scopes` and return the updated `SessionSummary` (`SessionSummary::from_authorization_code` for a code); on `false` (a concurrent redemption, rotation, revocation, or narrowing won), retry from the resolve step so the subset check is re-evaluated against the scopes now stored (returning `NotFound` if the session was revoked, or `Conflict` if the retry budget exhausts, which means that nothing was narrowed). The store write is not rolled back if the mandatory audit emit then fails under `audit.durability = "enforce"`: the call returns the audit error with the narrowing applied, the fail-safe direction, and a repeat of the same request is then a no-op `200`. |

`find_live_session(user_id, session_id)` is the one lookup of a live session by its opaque `ses_…` id,
shared by `admin_revoke_user_session`, `admin_narrow_user_session_scopes` (through
`find_scope_holder`), the OAuth client branch of `/revoke`, a refresh token that has been replaced
more than once and is presented within `token.refresh_rotation_grace` (to `/token`, and to the
refresh-token arm of `/revoke`), and the `/revoke` retry that looks for a session refreshed while
it was being deleted. It reads all of the user's live sessions with
`list_live_sessions(user_id, now, usize::MAX)` and returns the one whose
`session_id_for_family(family_id)` equals `session_id`, skipping rows with an empty `family_id`. The cap
of 50 applies only to `admin_list_user_sessions`, so a session too old to be listed can still be
revoked or narrowed.

Admin mutations are audited: `admin_create_user` → `UserCreated`, `admin_update_user` →
`UserUpdated` (and `UserSuspended` when the patch sets `status = Suspended`),
`admin_delete_user` → `UserDeleted`, and the claims mutations → `UserUpdated` with the
operation in `detail`; `admin_revoke_user_session` → `SessionRevoked` with `detail.session_id`, whether it ended a live session or cancelled a code; `admin_revoke_user_sessions` → `AllSessionsRevoked` with `detail.sessions_revoked` (and `detail.session_kind` when a `session_kind` filter is supplied; omitted on unfiltered bulk revocation); `admin_narrow_user_session_scopes` → `SessionScopesNarrowed` (`Notice`) with `detail { session_id, audience, client_id?, previous_scopes, new_scopes, removed_scopes }`. All three session events are operator-attributed, mandatory-channel, and carry the user id as the subject. None of those `detail` maps ever holds a token, hash, or family id. A single revocation that finds no matching session, a rejected scope-narrowing call (`404`, `400`, `409`), and a no-op scope-narrowing call (requested scopes equal to the stored scopes) mutate nothing and emit no session audit event. Scope narrowing takes effect on the next refresh immediately and does not invalidate already-issued access JWTs before their `exp`.
Read-only operations (get, list, list-sessions, stats, get-claims) are not audited.
Audit failures follow `emit_audit`'s blocking rules, unlike best-effort user sync. Admin
operations carry no client `ip_address`/`user_agent` context.

Revocation ends refresh-token families, and stops codes from opening new ones. Access tokens issued
before the call remain valid until they expire, as with `POST /revoke`.

`sessions_revoked` of a bulk revocation can be one too high per code that is being redeemed at the same
moment: when the redemption stores its session between the two steps that each stop it, both count it.

## Assumptions and open questions

### Assumptions

- The provider has already verified the ID token's signature and issuer in
  `validate_id_token`; the service trusts the returned `IdentityClaims`.
- `parse_duration_secs` accepts an integer followed by `s`/`m`/`h`/`d`.
- Access-token revocation records rejections as fixed-reason `ValidationFailed` events on
  the current audit surface. Two sibling proposals are external dependencies that merge
  separately and are deliberately not absorbed here: the
  `2026-08-05-audit_and_throttle_authentication_failures` change (dedicated
  `AuthenticationFailed` security-event type, mandatory security-event channel, durability
  config, per-IP throttling) and the
  `2026-08-05-rotate_refresh_tokens_with_reuse_detection` change (supersedes the
  hash-valued `sid` with a rotation-independent `family_id`). This page keeps their
  ordering/supersession caveats with the decisions that depend on them.

### Decisions

- *The declared grant is the flow selector.* **`ExchangeRequest` carries an
  `ExchangeCredential` enum parsed at the HTTP boundary; the service matches on it and never
  inspects field presence.** An incoherent grant/field combination fails to parse at the edge
  instead of choosing a branch, so a later refactor cannot re-flatten the decision without
  deleting the type.
- *Binding lives in the core, not the providers.* **`nonce`, `azp`, `at_hash` and
  single-use are enforced once in `AppService::exchange`, reading `IdentityClaims.raw_claims`.**
  The same four controls were omitted twice in two independent validators; a control that
  every provider must inherit belongs above the provider boundary, not inside it. A Tier 3
  provider sharing no code with either OIDC validator is covered by construction.
- *Burn the nonce before claiming the assertion marker.* **The nonce is consumed first; the
  single-use marker is claimed second.** The reverse order lets an attacker holding a
  victim's assertion but no valid nonce pin the marker and deny the legitimate client its
  own first use. In this order a partial failure costs the honest client one `POST /nonce`
  round trip and never admits a replay.
- *A lifetime ceiling instead of a capped marker TTL.* **An assertion whose remaining
  lifetime exceeds `grants.max_assertion_lifetime` (default 1h) is refused.** Capping the
  marker's TTL instead would leave the assertion replayable after the cap. Real ID tokens
  live 5–60 minutes, so the ceiling rejects nothing legitimate and bounds the state a
  single assertion can pin.
- *Refresh rotates.* **Each redemption issues a replacement refresh token and retires the
  presented generation in one atomic store operation.** A long-lived credential that is
  never consumed makes possession indistinguishable from entitlement for its whole TTL;
  rotation bounds a stolen token to one use and, more importantly, makes a second holder
  visible. `token.refresh_rotation = false` restores reusable tokens.
- *Without rotation, a refresh looks at the user and the session again.* **Neither alone is
  enough.** The session shows a sign-out, a revocation, and a suspension or deletion that has
  revoked the user's sessions, also when the user is active again. But the first suspension may
  still be running, or may have failed to revoke the sessions, while a repeated one has not reached
  them yet. Only the user shows that. The session is read last: one that is
  gone never comes back, so if it is there, it was also there when the user was read, and a sign-out
  between the two lookups is seen. Scopes need no second look, because only `oauth_client` sessions
  have any, and this flow never signs a token for one.
- *Sign before the swap.* **The access token is signed before `rotate_refresh_token` retires the
  presented generation.** Swapping first retired a token whose replacement the client never
  received when signing failed, so a retry after the grace window read as reuse and revoked the
  family: a key outage signed users out. One signing-outage case
  remains: a client that lost the response to an earlier rotation holds a replaced token, and
  an outage that outlasts its grace window still ends in reuse, because extending the window
  would extend it for a thief too. The cost is a discarded signature when the swap loses, and a
  resolve-to-swap window that is longer by one signing call, so concurrent redemptions of one
  token lose the swap somewhat more often. An audit write that fails the request still happens
  after the swap, because a success event must not be recorded for a rotation that did not
  happen.
- *Rotation does not slide the expiry.* **The replacement inherits the family's original
  `expires_at` and `created_at`.** Recomputing the expiry on every rotation would convert a
  bounded 30-day session into an unbounded one that never dies while it is used, removing
  the only bound that currently ends a stolen token's life.
- *A replaced token works for its whole grace period, not once.* **Only the time since its own
  replacement decides.** With a limit on the number of uses, a client that needs one more loses its
  session to a false alarm, and the service cannot know how many answers were lost or how many tabs are
  open. The limit did little against theft: a thief that came within the period got a new token on the
  first try, and could refresh with that as often as they liked. What the limit added was an alarm on the
  spot when the session had already been refreshed twice as the thief came, or when the client sent its
  token again after the thief. Now the alarm comes with the client's next refresh after the grace
  period. In the second case there is none if the thief stops after that one refresh, as there was none
  before if the client sent the newer token. RFC 9700 §4.14.2 and OAuth 2.1 §4.3.1 describe rotation
  without a grace period. OAuth 2.1 §4.3.3 (draft 17) names the lost answer as a weakness of rotation and
  points to sender-constrained refresh tokens, which this service does not support.
- *The live generation is found through the user's sessions.* **A token that was replaced more than
  once uses `find_live_session`, as `/revoke` does.** Following `successor_hash` from record to record
  would also get there, but it needs one read for every refresh since, and a new port method. Listing
  the user's live sessions is a keyed read on every store.
- *Reuse revokes the family, not the user.* **A retired generation presented outside its
  grace window revokes every generation of that one login chain.** The evidence is that one
  credential chain leaked; logging the user out of every other device is disproportionate to
  it.
- *The reuse alarm is emitted at `Warning`.* **`RefreshTokenReuse` carries
  `AuditSeverity::Warning`.** The shipped audit defaults are `emit_threshold = "info"` and
  `blocking_threshold = "warning"`, so `Warning` is the least severe level that both
  survives a default deployment and fails the request rather than being silently dropped
  when the audit backend is down.
- *`sid` is a rotation-independent session-family identifier.* **`first_party` access tokens
  carry `family_id` (`fam_…`) as their `sid` claim and `oauth_client` access tokens carry the
  deterministic opaque `session_id_for_family(&family_id)` (`ses_…`), and `/revoke`'s
  access-token arm resolves `fam_…` directly or `ses_…` against the subject's live sessions
  before calling `revoke_family`.** A refresh-token hash is orphaned after one rotation,
  whereas a rotation-independent family identifier stays resolvable for the token's full TTL
  while avoiding exposure of internal `fam_` keys to third-party OAuth clients.
- *Registration demands a verified email.* **Every just-in-time user creation requires
  `email_verified == true`, whether or not an allowlist is configured.** The
  requirement is a property of accepting the email claim, not of the allowlist; nesting
  it inside an optional feature's branch meant turning the allowlist off turned
  identity verification off with it. The per-provider email-verification overrides
  ([05-provider-system.md](05-provider-system.md#email-verification-overrides)) do not
  weaken this predicate: they govern how the generic OIDC adapter derives
  `email_verified` from a provider's claims, and the core still refuses anything short
  of `Some(true)`.
- *The allowlist is an authorization predicate; the mode is an admission gate.* **The domain
  allowlist is re-evaluated on every exchange, for existing users as well as new ones;
  `registration.mode` applies only at creation.** An operator who tightens the allowlist is
  trying to contain accounts that already exist. Re-evaluating the mode for an existing user is
  not coherent without recording provisioning provenance; the refresh path likewise has no
  fresh claims to evaluate the allowlist against. For both, containment remains suspending or
  deleting the user — honored immediately on every path — and the refresh-side residual window
  is bounded by `token.refresh_token_ttl`.
- *Best-effort user sync.* **Sync notifications never fail an admin or exchange operation.**
  Sync is a downstream convenience, not a correctness dependency.
- *Audit durability is unconditional on the mandatory channel.* **A mandatory-channel write
  failure follows `audit.durability`, independent of severity.** A tracing fallback line is
  still written first, but it is not a substitute for the configured durable trail.
- *One validator for first-party tokens.* **Every read of a claim from a JWT this service
  minted goes through `AppService::validate_access_token`.** `exchange` delegates JWT
  validation to the provider adapters and `refresh` validates an opaque token against the
  session store, so neither validates a first-party JWT; revoke's former hand-rolled check
  was the only one in the workspace, and hand-rolling is what made stopping after the
  signature possible.
- *Required claims are parse-enforced.* **`sub`, `iss`, `aud`, `iat`, `exp` and `sid` are
  required fields of `AccessTokenClaims`, so presence is a deserialization outcome, not a
  check.** The same discipline `set_required_spec_claims` gives the provider paths, in a
  crate that carries no `jsonwebtoken` dependency.
- *A credential revokes only its own session.* **The access-token branch of `/revoke`
  revokes the single session named by `sid`.** A stateless access token is not a session
  credential; treating it as authority over every session of its subject gave any holder of
  any leaked token an account-wide logout. Account-wide revocation remains on the
  authenticated admin path — `apply_validated_patch` revokes every session when a status
  patch moves a user into `Suspended` or `Deleted`, on behalf of both `admin_update_user`
  and `admin_delete_user`.
- *A replaced refresh token ends its session during the grace period.* **`/revoke` accepts a replaced
  token for as long as `/token` does, and after that it revokes nothing.** An app that signs out while
  another of its requests refreshes has only the old token. RFC 7009 §2.2 allows a 200 for an invalid
  token because the token no longer works, which is not yet true for this one. It gives the holder no new
  power: `/token` would give them the session's live token, and they could revoke that. All of this holds
  however often the session was refreshed within the period.
  Once the grace period is over, the token no longer works anywhere, so there is nothing left to revoke. Taking it for a
  sign of theft stays the job of `/token`, which raises the alarm for it.
- *Signing out deletes by key.* **`/revoke` with a refresh token repeats `revoke_session` instead of
  calling `revoke_family`.** `revoke_family` would reach the session in one call, but it also deletes the
  family's retirement records, which a sign-out keeps.
- *Failed revocation is recorded, not silent.* **A rejected `/revoke` emits one
  `ValidationFailed` event and still returns 200.** RFC 7009 §2.2 constrains what the caller
  observes, not what the operator records — and an unauthenticated endpoint that answers 200
  regardless is precisely the one whose abuse is invisible without a record. The rejection
  event carries the same severity as the success-path `TokenRevocation` emission, so success
  and failure have identical durability semantics under the current blocking-threshold
  config: emitting only on success would answer 503 for a token that existed and 200 for one
  that did not whenever the sink is down — reintroducing, as degraded-mode behaviour, the
  existence oracle the silence was meant to prevent. Renaming the event to a dedicated
  `AuthenticationFailed` type on a mandatory security-event channel, with per-IP throttling,
  belongs to the external `2026-08-05-audit_and_throttle_authentication_failures` proposal
  and is not absorbed here.
- *Static clients take precedence over CIMD.* **`[oauth21.clients.*]` is checked before URL parsing or outbound HTTP.** Lets an operator statically pin or override an `https://` `client_id` without enabling CIMD or incurring network I/O, and keeps non-URL unknown `client_id` values off the CIMD audit path.
- *Reject query strings on CIMD `client_id` URLs.* **Any `?` in a CIMD `client_id` is rejected as `invalid_url` before network I/O.** Removes the cheapest way to mint unlimited distinct cache keys for one document (`?v=1`, `?v=2`, …) and hardens the draft's rule: `draft-ietf-oauth-client-id-metadata-document` §3 says a query string SHOULD NOT be present. It does not make eviction pressure impossible — a host the attacker controls can still serve many paths — which is why the cache is bounded and LRU rather than relied on for availability.
- *Inspect raw path segments before URL parsing.* **Dot segments (`.`, `..`, and percent-encoded `%2e`) are rejected on the unparsed path string.** WHATWG `url::Url::parse` normalises dot segments silently before callers inspect `url.path()`, which would otherwise admit non-canonical `client_id` URLs.
- *RFC 8252 §7.3 port flexibility for loopback IP literals only.* **`http://127.0.0.1` and `http://[::1]` match across ephemeral ports; `http://localhost`, `https://`, and custom schemes require exact string equality.** Native MCP CLI and desktop clients bind ephemeral loopback ports at runtime per OAuth 2.1 §8.4.2; keeping `http://localhost` exact-match avoids DNS/`/etc/hosts` ambiguity while still permitting fixed-port `localhost` callbacks. This is a deliberate relaxation of the draft's §4.5 ("an exact match of a registered redirect URI"), limited to the one case RFC 8252 §7.3 requires authorization servers to allow.
- *Sanitise display URLs to `None` rather than rejecting the client.* **Invalid or non-`https://` `client_uri` and `logo_uri` values are dropped to `None`, while non-string JSON types fail as `invalid_json`.** Mirrors `SessionLocation::new`: guarantees that `javascript:`/`data:`/`http:` links can never reach the consent UI without breaking otherwise valid clients whose optional homepage link is misformatted.
- *Ten closed rejection reasons, covering every refusal path.* **`CimdRejectionReason` carries the eight protocol/SSRF reasons (`ssrf_blocked`, `invalid_url`, `timeout`, `oversized`, `invalid_json`, `client_id_mismatch`, `redirect_uri_mismatch`, `unsupported_auth_method`) plus `fetch_failed` and `invalid_content_type`.** Separating non-200 HTTP/TLS/DNS faults (`fetch_failed`) and wrong `Content-Type` headers (`invalid_content_type`) prevents mislabelling an upstream 503 or HTML error page as `invalid_json` in operator alerts. A DNS failure or empty answer is likewise `fetch_failed`, keeping `ssrf_blocked` an alert-worthy signal that a blocked address or host was actually targeted.
- *An omitted `token_endpoint_auth_method` is treated as `"none"`.* **A document without the member is admitted as a public client.** RFC 7591 §2 defaults an omitted value to `client_secret_basic`, which the draft (§4.1) forbids for these clients, so a literal reading would reject every document that leaves it out. Issue #83 asks for omitted to be accepted; the server only ever runs the public-client PKCE flow for CIMD clients, so the lenient reading grants nothing extra, and a document that carries `client_secret` is still refused.
- *A CIMD `redirect_uri` mismatch is `invalid_client`, not `invalid_request`.* **Step 8 returns `Error::InvalidClient` where the static-client path returns `Error::InvalidRequest`.** Issue #83 asks for one fixed response for every CIMD refusal, so a caller cannot tell a fetch failure from a document that lacks the requested redirect URI, and so cannot probe which redirect URIs a third party's document lists without reading it. Both paths are direct `400`s that never redirect.
- *Single-flight waiters share the leader's failure.* **A waiter is refused with the leader's `CimdRejectionReason` instead of retrying.** Sharing an in-flight outcome is not caching (nothing outlives the fetch), and retrying per waiter would turn one slow metadata host into a queue of sequential fetches holding request handlers.
- *A session is found by id among all of the user's live sessions.* **`find_live_session` lists with no limit instead of storing the opaque id.** The read is bounded by one user's live sessions, and DynamoDB, LMDB and Valkey already read all of them before applying a limit. Storing the id would need a data migration in all five stores.
- *Revocation acts on codes, not on the user.* **A revocation lists the user's codes and cancels each one.** A mark on the user that says "revoked at this time" would be simpler to store, but whether a code is older or newer than the mark would depend on the clocks of two instances, and a wrong answer refuses a code that the user approved after the revocation. A counter per user, copied into each code, has no clocks but needs a new field in every store, and codes approved by an instance that does not know the counter would be refused.
- *One marker decides a race with a redemption.* **Revocation claims the marker that replay detection already used, instead of storing the session and checking the code in one transaction.** That transaction would be a new conditional write on five stores and would not hold against instances of an older version, which do claim the marker.
- *Cancelling deletes the code.* **A cancelled code is absent, not consumed.** Consuming it would need no new port method, but the client's attempt to redeem it would then raise `oauth_code_replay_detected`, a false alarm about a stolen code.
- *A narrowing that meets a redemption retries.* **The scopes of a consumed code are never changed; the narrowing looks for the stored session again and gives up with `409`.** The redemption already holds the old scopes, so changing the code would report a success that does nothing. Five tries last about as long as the redemption needs to store its session, and core has no timer to wait with.
- *The redemption limits itself to one minute.* **The limit is a constant that the redemption enforces, not the revoking process's `server.request_timeout`.** The process that serves `/token` and the one that serves `/internal` can be configured differently, and a suspended process can continue a request long after any timeout.
- *Suspension and deletion cancel codes.* **They use the same cancellation as a revocation, on one shared path.** That redemption and refresh refuse a suspended user is not enough, because the user may be reactivated. Deletion is final and would only leave unused records behind, but treating it differently would be more code.
- *A deletion that stopped halfway is finished by revoking the user's sessions.* **`admin_revoke_user_sessions` accepts a deleted user, and a second deletion stays refused.** A suspension has the same way out. Letting a second deletion finish the first would answer success to both of two overlapping deletions. It would also have to report the deletion twice or not at all, because nothing stored says whether the first one got that far. The revocation does not send the `user.deleted` notice for the same reason, and user sync is best-effort. The other session operations still answer `NotFound` for a deleted user, because finishing a deletion does not need them.
- *Every suspension cleans up, also a repeated one; reactivation does not.* **A patch that sets `Suspended` cancels the codes and revokes the sessions even if the user was suspended already.** A suspended user can neither sign in nor refresh, so this removes nothing legitimate, and repeating a suspension that failed or was cut off finishes it. Cleaning up on reactivation instead would also catch what a failed suspension left behind, but two reactivations at the same moment could then end a session that the user opened after the first. A suspension whose two steps run after a reactivation that overtook its status write also ends what the reactivated user opened meanwhile, as a suspension that changes the status always did.
- *A sign-in reads the user a second time.* **The check is a read after the session is stored, not a condition on storing it.** A condition would save the read, but it needs users and sessions in one store, and on DynamoDB a permission that existing deployments may not have granted. The read comes after signing, so that a slow signature does not produce a token for a user who was suspended meanwhile.
- *A sign-in may outlast a suspension that is already over.* **If the second read says `Active`, the sign-in succeeds, even if the user was suspended in between.** The person could sign in again at that moment, and nothing was handed out before the suspension, unlike an approved code. The version would not tell either: changing a user's claims raises it too.

### Open questions

- None.
