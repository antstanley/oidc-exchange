# Service Flows

**Status:** Implemented · **Date:** 2026-12-01 · **Owner:** Ant Stanley · **Scope:** crates/core/src/service

`AppService` orchestrates the ports. It holds `user_repo`, `session_repo`, `keys`, `audit`,
`user_sync`, the configured retained `rate_limiter`, a `providers` map, and `config`. The
retained limiter enforces provider and subject budgets across service-flow calls; the server
retains a configured public limiter in `AppState` for per-IP HTTP throttling. The flows below
live in `crates/core/src/service/{exchange,refresh,revoke,user_admin,claims,maintenance}.rs`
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
Success is emitted after storing the session and signing the access token; under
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
8. **Respond** — `TokenResponse { access_token, refresh_token: Some(opaque), token_type:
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
   and its retained retirement records:
   - **`Unknown`** — no live generation and no retained record → `InvalidToken` (audited
     `ValidationFailed`, `Debug`), as before.
   - **`Live(session)`** — the hash is the live generation → rotate (step 4).
   - **`Superseded { live, retired_at }`** — the hash is retired and its successor is still
     the family's live generation. Inside `token.refresh_rotation_grace` of `retired_at` →
     rotate from `live` (step 4). Outside it → reuse (step 3).
   - **`Retired { family_id, user_id, .. }`** — the hash is retired and its successor is no
     longer live → reuse (step 3).
3. **Reuse.** `revoke_family(family_id)`, then emit `RefreshTokenReuse` at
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
8. `rotate_refresh_token(live_hash, replacement)` — one atomic compare-and-swap conditioned
   on `live_hash` still being the family's live generation and its stored `scopes` still
   equalling `replacement.scopes`. It deletes the live session, writes a `RetiredRefreshToken`
   for `live_hash` naming the replacement as its successor, and installs the replacement, or
   it writes nothing. A `false` return means a concurrent redemption or scope narrowing won
   the race; the caller returns `InvalidToken` without revoking the family (on a concurrent
   redemption, the loser's retry lands on the grace path; on a concurrent scope narrowing, the
   retry reads the narrowed scopes).
9. `build_access_token(&user, &replacement, &effective_scopes)` — signs the access token with
   the family's bound audience, TTL, `sid`, optional `client_id`, and optional `scope` (see
   *Build access token*).
10. Audit `TokenRefresh` at `Info` with `detail { family_id, generation, grace, session_kind,
    audience }` (where `audience` is the resolved non-empty `family_audience`, plus
    `client_id` when present). No token hash appears in an audit event.
11. Respond `TokenResponse { access_token, refresh_token: Some(replacement), token_type:
    "Bearer", expires_in, scope }` (`scope` is `effective_scopes.join(" ")` for
    `oauth_client` responses with non-empty `effective_scopes`, and `None` otherwise).

**Grace.** A client that loses the response to a rotation still holds the generation the
server just retired. Returning the current token again is impossible here — the store keeps
only digests, so the service cannot reproduce a plaintext it has already discarded — so the
grace window instead lets that client rotate forward once more: presenting the
immediately-preceding generation inside `token.refresh_rotation_grace` rotates from the
current live generation and issues a fresh one. "Immediately preceding" and "once" are the
same condition, and it needs no extra state: a retirement record grants grace only while the
successor it names is still live, and a grace rotation retires that successor. Every later
presentation of the same generation is reuse.

**Rotation disabled.** With `token.refresh_rotation = false` the flow runs steps 1–2, 4, 5,
6, 9 (passing `&session` instead of `&replacement`), and 10 and responds with
`refresh_token: None` (and optional `scope` for `oauth_client`). Audience, `client_id`,
resource-profile existence, and scope-subset checks remain enforced identically. Nothing is
minted and nothing is retired. Retirement records left over from a rotation-enabled period
still resolve until they expire; while rotation is off, `Superseded` and `Retired` are
treated as `Unknown` — refused as `InvalidToken`, no alarm, no family revocation — because
the switch disables the response along with the rotation.

`RefreshRequest` carries the same client context as exchange; audit events in the flow
record its `ip_address` and `user_agent`. A suspended user audits `UserSuspended` (warning,
failure); unknown and expired tokens audit `ValidationFailed` (debug, failure) — below the
default `emit_threshold` of `info` — and `RefreshTokenReuse` (warning) is the signal that
survives the defaults.

`RefreshRequest` carries the same client context; audit events in the flow record its
`ip_address` and `user_agent`. A suspended user audits `UserSuspended`; a successful refresh
audits `TokenRefresh` (info, success). Unknown or expired tokens return `InvalidToken` and
audit `ValidationFailed` (debug, failure) — an abuse-detection signal that the default
`[audit] emit_threshold` of `info` suppresses; lowering the threshold to `debug` enables it.

## Revocation (`revoke.rs`)

`POST /revoke` (RFC 7009 — token-state failures still succeed toward the client; backend
failures propagate). Revocation authority comes from the credential the caller presents, and
reaches exactly the token family that credential names. `/revoke` never removes a session
the caller presented no credential for. Every resolved terminal path emits exactly one
mandatory, fixed-classification audit outcome, so even under `audit.durability = "enforce"`
an audit sink failure cannot make token existence observable.

- hint `refresh_token`, absent, or unknown → SHA-256 hex the token,
  `get_session_by_refresh_token(hash)`, and on a match `revoke_session(hash)` (audited
  `TokenRevocation`). A missing session is `Ok` toward the client (idempotent delete, 200)
  and records one fixed-classification `ValidationFailed` outcome; a store error propagates,
  and the server maps it to 503.
- hint `access_token` → `validate_access_token(token)` (below).
  - When `claims.aud == config.token.audience` (a `first_party` token), `claims.sid` must be a well-formed family identifier (`fam_` + lowercase ULID) — a validated token whose `sid` is not (including one minted before rotation shipped, carrying a 64-hex refresh-token hash) fails closed with the same fixed-reason rejection and revokes nothing. `revoke_family(claims.sid)` removes the live generation and every retained retirement record of that family and audits `TokenRevocation` with `family_id` and `sessions_revoked` in `detail`.
  - When `claims.aud` matches a configured `[oauth21.resources.<name>].uri` (an `oauth_client` token), `claims.sid` must be a well-formed opaque session identifier (`ses_` + 22 base64url characters). The flow resolves `claims.sid` against `list_live_sessions(&claims.sub, now, 50)` requiring `!s.family_id.is_empty()`, `s.session_kind == SessionKind::OauthClient`, `session_id_for_family(&s.family_id) == claims.sid`, and `s.audience == claims.aud`, then calls `revoke_family(&family_id)` and audits `TokenRevocation` with `family_id` and `sessions_revoked` in `detail`. If no matching live family exists, it emits the same `ValidationFailed` rejection and returns 200.
  - The `ses_…` lookup shares the 50-entry `list_live_sessions` window with `admin_revoke_user_session`: an `oauth_client` family older than the subject's 50 newest live families is not found, so the call revokes nothing, emits the `ValidationFailed` rejection, and returns 200. The refresh-token arm has no such bound and is the arm an OAuth client holding a refresh token should use.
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

The refresh-token arm (hint `refresh_token`, absent, or unknown) is unchanged and independent of
`session_kind`: possession of the live refresh token is the authority, for `first_party` and
`oauth_client` families alike, and no `client_id` is read from a `/revoke` request.

`RevokeRequest` carries the same client context; audit events in the flow record its
`ip_address` and `user_agent`.

## Build access token (`service/mod.rs::build_access_token`)

1. Select the TTL, audience, and OAuth claims from the session:
   - `SessionKind::FirstParty` → `aud = config.token.audience`, `ttl = config.token.access_token_ttl`, `sid = session.family_id`, `client_id = None`, `scope = None` (`effective_scopes` must be empty; a non-empty slice fails closed with `Error::InvalidGrant` before anything is signed).
   - `SessionKind::OauthClient` → require a well-formed `session.family_id` (`fam_` + lowercase ULID), a present non-empty `session.client_id`, and a configured `[oauth21.resources.<name>]` profile matching `session.audience` and `effective_scopes ⊆ session.scopes ∩ resource.scopes` (any violation fails closed with `Error::InvalidGrant` before anything is signed); `aud = resource.uri`, `ttl = resource.effective_access_token_ttl(&config.token)`, `sid = session_id_for_family(&session.family_id)`, `client_id = session.client_id`, `scope = (!effective_scopes.is_empty()).then(|| effective_scopes.join(" "))`.
2. Assemble `AccessTokenClaims { sub: user.id, iss: server.issuer, aud, sid, iat, exp,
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
2. Header: `alg == keys.algorithm()`, `kid == keys.key_id()`, `typ == "at+jwt"`. The header is
   covered by the signature but is not self-authenticating, so it is pinned to what this
   service mints rather than read for direction; the three members are required fields of the
   typed header struct, so a header missing any of them fails to parse.
3. `keys.verify(signing_input, signature)` over `header.payload` exactly as received. No
   claim is read before this step succeeds.
4. Deserialize the payload into `AccessTokenClaims`. `sub`, `iss`, `aud`, `iat`, `exp` and
   `sid` are required fields, so a missing claim is a parse failure rather than a check that
   can be omitted.
5. `iss == server.issuer`; `aud` equals `token.audience` or a configured
   `[oauth21.resources.<name>].uri`.
6. Validity window against one captured `Utc::now()` with 60 seconds of clock skew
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

## Admin operations (`user_admin.rs`)

All under `/internal/*`. User-sync notifications are **best-effort** — failures are logged
via `tracing` and never fail the admin call. Admin mutations use the mandatory audit channel,
so an audit write failure follows `audit.durability`; their events have
`ip_address_source = "unknown"`.

| Method | Behaviour |
|---|---|
| `admin_create_user` | `create_user`, then `notify_user_created` |
| `admin_get_user` | `get_user_by_id` |
| `admin_update_user` | load the user (missing → `NotFound`), validate any status change against the [user lifecycle](01-domain-model.md) (`Deleted` is strictly terminal — any status patch on a deleted user, including `Deleted → Deleted`, is rejected; a patch to the current status is otherwise an accepted no-op; invalid transition → `InvalidRequest`), `update_user`, revoke all sessions when the patch changed the status to `Suspended` or `Deleted`, diff changed fields, `notify_user_updated` |
| `admin_delete_user` | patch `status=Deleted` via the same validated path (valid from `Active` or `Suspended`), `revoke_all_user_sessions`, `notify_user_deleted`; unknown id → `NotFound` |
| `admin_get_claims` | return `user.claims` (missing user → `NotFound`; `admin_set_claims` / `admin_merge_claims` / `admin_clear_claims` return the same on an unknown id) |
| `admin_set_claims` | replace the whole claims map |
| `admin_merge_claims` | merge new keys over existing (new wins) |
| `admin_clear_claims` | set claims to empty |
| `admin_stats` | `count_by_status` + `count_active_sessions` → `AdminStats` |
| `admin_list_users` | `list_users(offset, limit)` |
| `admin_list_user_sessions` | `get_user_by_id`; `None` when the user is absent or soft-deleted, otherwise `list_live_sessions(user_id, now, 50)` mapped via `SessionSummary::from_session(s, config.token.audience)` (one per family, newest first, including `session_kind`, `audience`, `client_id`, `client_name`, and `scopes`); a pre-rotation row with no `family_id` has no stable id and is omitted |
| `admin_revoke_user_session` | `get_user_by_id`; `NotFound` when the user is absent or soft-deleted. Resolve `session_id` by mapping the user's live sessions (`list_live_sessions(user_id, now, 50)`, skipping rows with an empty `family_id`, as the list does) through `session_id_for_family`; `NotFound` when none matches, including a malformed id. Otherwise `revoke_family(family_id)`; when it removes `0` records (a concurrent revocation won) return `NotFound` and emit nothing, else emit the operator-attributed `SessionRevoked` event. Revokes only the named session family regardless of `session_kind`, leaving all other families of the user (across all audiences) intact. |
| `admin_revoke_user_sessions` | Takes `(operator, user_id, session_kind: Option<SessionKind>)`. `get_user_by_id`; `NotFound` when the user is absent or soft-deleted. When `session_kind` is `None`, calls `revoke_all_user_sessions(user_id)` to revoke every live session family (and retained retirement records) of the user regardless of `session_kind`; when `Some(kind)`, calls `revoke_user_sessions_by_kind(user_id, kind)` to revoke only live session families (and retained retirement records) matching `kind`, preserving families of the other kind. Returns `n` (matching live families removed) and emits the operator-attributed `AllSessionsRevoked` event with `detail.sessions_revoked = n` (including when `n = 0`) and, when filtered, `detail.session_kind`. The user's status is unchanged. `admin_delete_user` and `admin_update_user` (on transition to `Suspended` or `Deleted`) always call `revoke_all_user_sessions` and revoke every family regardless of `session_kind`. |
| `admin_narrow_user_session_scopes` | Takes `(operator, user_id, session_id, request: NarrowSessionScopesRequest)`. Validate every requested scope token per RFC 6749 §3.3 (malformed, longer than 128 characters, or more than 64 entries → `InvalidRequest`), deduplicate, and sort, before any store read. `load_live_user(user_id)` (`NotFound` if absent or soft-deleted). Retry up to 5 times on concurrent rotation: resolve `session_id` among `list_live_sessions(user_id, now, 50)` (skipping rows with an empty `family_id`; `NotFound` when absent, malformed, or owned by another user); require `session_kind == OauthClient` (`InvalidRequest` on `first_party`); require `new_scopes ⊆ current_scopes` (`InvalidRequest` if adding any scope not already granted); when `new_scopes == current_scopes` return the unchanged `SessionSummary` without writing or auditing (an accepted no-op, like a status patch to the current status); otherwise call `update_session_scopes(&live.refresh_token_hash, &live.family_id, &current_scopes, &new_scopes)`. On `true`, emit the operator-attributed `SessionScopesNarrowed` event with `previous_scopes = current_scopes` and return the updated `SessionSummary`; on `false` (a concurrent rotation, revocation, or narrowing won), retry from the resolve step so the subset check is re-evaluated against the scopes now stored (returning `NotFound` if the family was revoked or `Conflict` if the retry budget exhausts). The store write is not rolled back if the mandatory audit emit then fails under `audit.durability = "enforce"`: the call returns the audit error with the narrowing applied, the fail-safe direction, and a repeat of the same request is then a no-op `200`. |

Admin mutations are audited: `admin_create_user` → `UserCreated`, `admin_update_user` →
`UserUpdated` (and `UserSuspended` when the patch sets `status = Suspended`),
`admin_delete_user` → `UserDeleted`, and the claims mutations → `UserUpdated` with the
operation in `detail`; `admin_revoke_user_session` → `SessionRevoked` with `detail.session_id`; `admin_revoke_user_sessions` → `AllSessionsRevoked` with `detail.sessions_revoked` (and `detail.session_kind` when a `session_kind` filter is supplied; omitted on unfiltered bulk revocation); `admin_narrow_user_session_scopes` → `SessionScopesNarrowed` (`Notice`) with `detail { session_id, audience, client_id?, previous_scopes, new_scopes, removed_scopes }`. All three session events are operator-attributed, mandatory-channel, and carry the user id as the subject. None of those `detail` maps ever holds a token, hash, or family id. A single revocation that finds no matching session, a rejected scope-narrowing call (`404`, `400`, `409`), and a no-op scope-narrowing call (requested scopes equal to the stored scopes) mutate nothing and emit no session audit event. Scope narrowing takes effect on the next refresh immediately and does not invalidate already-issued access JWTs before their `exp`.
Read-only operations (get, list, list-sessions, stats, get-claims) are not audited.
Audit failures follow `emit_audit`'s blocking rules, unlike best-effort user sync. Admin
operations carry no client `ip_address`/`user_agent` context.

Revocation ends refresh-token families only. Access tokens issued before the call remain valid
until they expire, as with `POST /revoke`.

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
- *Rotation does not slide the expiry.* **The replacement inherits the family's original
  `expires_at` and `created_at`.** Recomputing the expiry on every rotation would convert a
  bounded 30-day session into an unbounded one that never dies while it is used, removing
  the only bound that currently ends a stolen token's life.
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

### Open questions

- None.
