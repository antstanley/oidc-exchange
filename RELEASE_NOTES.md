# Release notes

Upgrade and migration notes for each release. The full per-change log is
[`bindings/nodejs/CHANGELOG.md`](bindings/nodejs/CHANGELOG.md), which also feeds the GitHub
Release text.

## 0.7.0

0.7.0 adds an opt-in OAuth 2.1 Authorization Server, so the service can issue tokens to
downstream resource servers such as remote MCP servers. All the new features are off by default,
and existing first-party deployments need no configuration changes. Before upgrading, read
**Behaviour changes**, and if you maintain your own adapters, **Changes for custom adapters**.

### Features

- **OAuth 2.1 resource profiles.** `[oauth21.resources.<name>]` defines a named audience: its
  exact `aud` URI, optional access and refresh token lifetimes, and the most scopes a session may
  be granted. Sessions are isolated per audience. A refresh token issued for one audience never
  mints tokens for another, and `POST /revoke` acts on the audience the token was issued for.
- **OAuth 2.1 Authorization Server** (`[oauth21] enabled = true`). It serves `GET /authorize`,
  `GET /callback`, the authorization-code grant on `POST /token`, and RFC 8414 metadata at
  `/.well-known/oauth-authorization-server`, for public clients registered under
  `[oauth21.clients]`.
  - Users sign in through an upstream OIDC provider (`upstream_provider`).
  - PKCE is required, and `S256` is the only method accepted.
  - Codes are single use. Replaying a code revokes the session family it issued.
  - Consent is handed to your app at `consent_url`, which approves or denies through
    `GET /internal/oauth/transactions/{txId}` and its `approve` and `deny` routes.
- **Client ID Metadata Documents** (`[oauth21.cimd] enabled = true`). An HTTPS URL `client_id`
  that isn't registered under `[oauth21.clients]` is resolved by fetching its metadata document.
  - The URL is validated before any network call.
  - Private, loopback and other special-purpose addresses are blocked, including IPv4-mapped and
    NAT64 forms.
  - DNS is resolved once and the connection is pinned to the validated address.
  - Redirects are not followed, and the body size and fetch time are limited.
  - Optional host allow and block lists restrict which hosts can be fetched.
- **Session management for OAuth clients.** Sessions record their kind (`first_party` or
  `oauth_client`), audience, client and granted scopes, and `GET /internal/users/{id}/sessions`
  returns these.
  - `DELETE /internal/users/{id}/sessions?session_kind=…` revokes only one kind of session.
  - `PATCH /internal/users/{id}/sessions/{sessionId}/scopes` permanently narrows a session's
    scopes.

### Behaviour changes

- **Configured durations are capped at 1000 years** (`"365000d"`). A larger value is now a
  startup error that names the field. Previously a "never expires" value such as `"9999999d"` was
  accepted, and depending on the store it then failed or misbehaved at runtime.
- **`token.refresh_rotation = false` can't be combined with `oauth21.enabled = true`.** OAuth 2.1
  requires refresh-token rotation for public clients, so this pairing is now a startup error.
  First-party-only deployments can still turn rotation off.
- **Stored timestamps are parsed strictly.** Timestamps read from the stores and the paging cursor
  must be RFC 3339 with a `Z` or `±HH:MM` offset, which is the only form this service has ever
  written. Rows written by earlier versions read back unchanged.
- **An empty `refresh_token=` on `POST /token`** now returns `400 invalid_request`. It previously
  caused a `500`.
- **Session-store race fixes.**
  - Valkey: a revocation that ran during a refresh could leave the newly issued token live. Family
    and user revocations are now atomic with respect to refresh-token rotation.
  - DynamoDB: a refresh no longer drops another of the same user's sessions from their session
    list.
  - DynamoDB: a rotation that conflicts with another transaction is retried instead of returning
    a `500`.

### Changes for custom adapters

- **Timestamps are `jiff::Timestamp`.** The Rust crates moved from `chrono`, which is no longer
  maintained (RUSTSEC-2026-0543), to `jiff`. Every port signature and domain field that used
  `DateTime<Utc>` now uses `Timestamp`, re-exported from `oidc_exchange_core::time`. Write
  timestamps through `Rfc3339::to_rfc3339`, and read them with `time::parse_rfc3339`, so new rows
  keep the existing text format.
- **New `SessionRepository` methods.** Adapters must implement:
  - the OAuth 2.1 transaction and code methods: `put_auth_transaction`,
    `claim_auth_transaction_for_callback`, `set_auth_transaction_awaiting_consent`,
    `get_auth_transaction`, `approve_auth_transaction`, `deny_auth_transaction`,
    `delete_auth_transaction` and `consume_authorization_code`
  - `revoke_user_sessions_by_kind`
  - `update_session_scopes`
- **New session fields.** `Session` and `SessionSummary` carry `session_kind`, `audience`,
  `client_id`, `client_name` and `scopes`, and `RetiredRefreshToken` carries `session_kind`.
  Stores must persist them.
  Rows written before this release, which lack these fields, read back as `first_party` sessions
  for the default audience.
- **New `IdentityProvider::authorization_url` method.** It is used when a provider is the OAuth
  2.1 upstream.
- **New `ClientResolver` port** for CIMD clients.

### Toolchain

- The container image builds with Rust 1.100.
- The Node.js tooling and CI use Node 26.14 and pnpm 12.25.
- Every GitHub Actions workflow is pinned through `.github/workflows/actions.lock`.

## 0.6.0

- **Revoke sessions through the internal API.** Two routes act on the list
  `GET /internal/users/{id}/sessions` returns:
  - `DELETE /internal/users/{id}/sessions/{sessionId}` revokes one session by its opaque `ses_…`
    id and answers `204`. An unknown id, another user's id, or an already-revoked id is `404`.
  - `DELETE /internal/users/{id}/sessions` revokes every live session of the user and answers
    `200 { "sessions_revoked": <n> }`. The user stays active.

  Both record an operator-attributed audit event (`SessionRevoked` / `AllSessionsRevoked`).
  Revocation ends refresh-token families only: access tokens already issued stay valid until
  they expire, as with `POST /revoke`.
- **Port change for custom adapters.** `SessionRepository::revoke_all_user_sessions` now returns
  the number of sessions removed (`u64`) instead of `()`. Out-of-tree session adapters must
  return that count.
- **Installer served from the download host only.** `install.sh` is signed by every release and
  served from `https://dl.oidc-exchange.iamstan.dev/install.sh` with its
  `install.sh.sigstore.bundle`. It no longer falls back to the GitHub API or GitHub Releases: if
  the download host is unreachable, the install fails.

## 0.5.1

- Release pipeline fix only: `publish-latest` treats a `403` on a missing `latest.json` as
  absent when this version's `SHA256SUMS` is readable from the same host. No runtime changes.

## 0.5.0

### Behaviour changes

- **Python 3.11 or later.** Python 3.10 is no longer supported; wheels are `cp311-abi3`.
- **Signed binaries on a download host.** Release binaries are published to
  `https://dl.oidc-exchange.iamstan.dev` with a Sigstore bundle per artifact and `SHA256SUMS`.
  `install.sh` downloads from there and verifies the checksum, then the signature when `cosign`
  is installed.

### Features

- **List a user's sessions.** `GET /internal/users/{id}/sessions` returns the user's live
  sessions (newest first, at most 50) as opaque `SessionSummary` entries.
- **Session location.** Sessions carry an optional `location` (`city`, `region`, `country`)
  supplied by the caller of the exchange flow and carried forward by rotation. The HTTP server
  fills it from operator-named request headers under the new `[session.location]` section
  (off by default; trusted-proxy gated). `ip_header` may also supply the client address,
  recorded as `reported` (trusted-proxy peer, throttle-eligible) or `asserted`
  (`trust_headers_from_any_peer`, never throttled). `ip_address_source` gains `reported`.
- **Storage.** SQLite and PostgreSQL add a nullable `sessions.location` column via an idempotent
  `ALTER TABLE`; DynamoDB, LMDB and Valkey store it inside the session record. Existing rows read
  back with no location. `SessionRepository` gains `list_live_sessions`.

## 0.4.0

0.4.0 closes the code-side divergences found by the post-0.3.0 conformance audit of the
canonical specs against the implementation. The fixes are small but several change
observable behaviour — read **Behaviour changes** before upgrading.

### Behaviour changes

- **Explicit `false`/`0`/`""` configuration values are now honoured.** A defaults-merge bug
  silently discarded falsy overrides before they reached the resolver, so
  `token.refresh_rotation = false`, a zero rate-limit budget (which disables that scope),
  and `rate_limit.enabled = false` were quietly reverted to their defaults. The merge now
  operates on raw values before deserialization, so an explicitly-set falsy value survives.
  Deployments that set any of these and relied on the (broken) default behaviour will now
  see the value they actually wrote.
- **The Apple provider is reachable from configuration.** `providers.<id>.adapter = "apple"`
  now resolves and boots; previously the value was rejected at config load and the adapter
  was unreachable. Adapter selection is a closed domain (`oidc`, `apple`); an unknown value
  still fails closed at startup.
- **Refresh-flow security outcomes use the mandatory audit channel.** Refresh success,
  session suspension, and refresh-token reuse now emit through the mandatory channel governed
  by `audit.durability`, matching the token-exchange and revocation flows — a raised
  `audit.emit_threshold` can no longer drop a token-theft (`RefreshTokenReuse`) alarm. The
  Debug-level pre-emption `ValidationFailed` refusals remain on the best-effort channel by
  design. Under the committed defaults (`durability = "observe"`), a reuse-alarm sink failure
  now records degradation feeding `/health` rather than failing the request.
- **`/nonce` is rate-limited.** The nonce endpoint — unauthenticated and state-writing — now
  sits behind the same per-IP throttle as `/token` and `/revoke`.
- **Core-flow audit events record true client-address provenance.** The token, refresh, and
  revoke flows now carry the middleware-resolved `ClientAddr` (peer/forwarded/unknown)
  instead of recording every address as `asserted`.

### Other changes

- The published `schemas/datamodel.schema.json` was brought back in step with the code
  (the full audit `event_type` and failure-reason vocabularies, and the optional `operator`
  attribution), guarded by a mirror test.
- The `prometheus` telemetry exporter — accepted by configuration but not yet wired — now
  emits an accurate "accepted, not yet exported" warning with defined fallback instead of the
  misleading "unknown exporter" message.
- Release-pipeline reliability fixes carried since 0.3.0: corepack shims enabled in the npm
  validation/build/publish jobs, the last invalid pnpm-11 `exec --offline` removed, and
  `arethetypeswrong` bumped to 0.18.5 to fix a tarball-parse crash in package validation.

Deferred: the canonical specification pages and `canonical-types.schema.json` are updated by
the merge plan of the change spec that drove this release; that documentation pass, together
with the admin-plane and parity-appendix reconciliations the audit also identified, lands
separately.

## 0.3.0

0.3.0 is a security-hardening release: fourteen change specs landed since 0.2.0, tightening
the token endpoint, session lifecycle, configuration, admin plane, outbound HTTP, telemetry,
and the release pipeline itself. Several defaults are now fail-closed — read **Breaking
changes** before upgrading.

### Breaking changes

- **`server.role` defaults to `exchange`.** Earlier releases defaulted to `all`, which
  served the internal admin API on the same process as the public `/token` endpoint the
  moment `internal_api.enabled = true` was set. Deployments that relied on the implicit
  `all` must now set it explicitly; prefer running a separate `role = "admin"` process
  reachable only from an operator network. See `docs/guides/configuration.md` → Upgrading.
- **`role = "all"` binds two listeners.** The admin plane now serves on its own socket
  (`internal_api.host`/`port`, default `127.0.0.1:8081`) and is never merged into the
  public router. Single-plane runtimes (Lambda, embedded FFI) serve the public plane under
  `all` and log the unmounted internal routes.
- **Internal API authentication is named and bounded.** `internal_api.auth_methods` must
  list the enabled mechanisms (`shared_secret`, `operator_token`, `mtls`; the singular
  `auth_method` key still reads as a one-element list). An enabled shared secret must be at
  least 32 bytes. Failed operator authentications are audited and throttled per peer
  address with a lockout window.
- **Configuration is typed and fail-closed.** Every security-relevant field resolves into a
  closed domain at load; an invalid value aborts startup instead of being absorbed. KMS
  `key_manager.kms.algorithm` takes JWS names (`ES256`, `RS256`, …), not AWS
  `SigningAlgorithmSpec` names. `${VAR}` placeholders resolve (and fail closed on unset
  variables) on every entry point — server, Lambda, and FFI — and the new
  `oidc-exchange config check` subcommand validates a deployment file without side effects.
- **`grant_type` strictly binds `/token` parameters.** Each grant accepts a closed
  parameter set; parameters from another flow are rejected rather than ignored.
- **The direct ID-token grant ships disabled.** It now sits behind `[grants] id_token` and,
  when enabled, requires a server-issued nonce, is single-use, and enforces `azp`/`at_hash`
  binding.
- **Refresh tokens rotate on redemption.** Every refresh issues a replacement token and
  retires the presented one (60s default grace). Reuse of a retired token outside its grace
  window is treated as credential theft: the whole session family is revoked and a
  `RefreshTokenReuse` security event is recorded. The access-token `sid` claim now carries
  the session family id, and `/revoke` with an access token revokes exactly that family
  after full claim validation.
- **Node:** `handleRequest` now returns a `Promise`; callers must `await` it. Requests use
  separate `rawPath` and `query` fields and ordered header entries. `handleRequestSync`
  remains deprecated for one major cycle.
- **Python:** direct callers now pass `raw_path` and `query` separately and use ordered
  `(name, value)` header pairs. ASGI/WSGI applications migrate automatically and enforce
  the published 2 MiB body cap before buffering.
- **Lambda:** base-path handling moved from event adapters into the Rust normaliser. API
  Gateway and ALB adapters preserve the rawest event representation available, and sibling
  paths such as `/authorize` are no longer stripped as `/auth` children.

### Security hardening

- **Mandatory security-audit channel.** Authentication outcomes, registration denials,
  throttle lockouts, session revocations, and admin mutations emit through a channel that
  bypasses the emit threshold, with a closed failure-reason vocabulary and client-address
  provenance (`peer`/`forwarded`/`asserted`/`unknown`). `audit.durability = "enforce"`
  fails the request when the mandatory record cannot be written; `X-Forwarded-For` is
  honoured only from `server.trusted_proxies`.
- **Public-route rate limiting.** Per-address, per-failed-address, per-subject, and
  per-provider fixed-window budgets, a shared concurrency bound, and an access log guard
  every public route.
- **Secrets are unprintable by type.** Refresh-token hashes, client secrets, shared
  secrets, and upstream response bodies move through a `Secret<T>` newtype that cannot be
  formatted; spans and errors carry redacted, bounded excerpts only, backed by
  structural-leak and runtime-leak regression corpora.
- **One outbound HTTP boundary.** Every provider request (discovery, JWKS, token exchange,
  revocation) goes through a shared transport: status inspected before any body is read,
  success bodies fail at a 64 KiB ceiling, failure bodies truncate through a redacting
  diagnostic path. JWKS keys resolve through a purpose-filtered `VerificationKeySet` (key
  `use`/`key_ops`/`alg` eligibility decided in one place), and discovery endpoints are
  pinned to a declared per-provider `endpoint_origins` set (warning mode this release).
- **Attributed admin plane.** Every `/internal/*` mutation records the authenticated
  operator principal (`operator_token` and `mtls` name the operator; the shared-secret
  compatibility mechanism records the reserved `unattributed` identity). Admin reads are
  cursor-paginated and bounded.
- **Admin console session integrity.** The admin UI verifies its session JWT against the
  service JWKS via discovery (issuer, audience, expiry, signature) and fails closed,
  instead of trusting a decoded payload.
- **Hardened release pipeline.** Release jobs run least-privilege with pinned actions and
  frozen lockfiles; binaries and images carry GitHub build provenance attestations; npm and
  PyPI publish via OIDC trusted publishing (no stored tokens); a three-graph
  (Cargo/pnpm/Python) advisory gate and a signing-path dependency policy block releases;
  `install.sh` verifies checksums fail-closed and authenticates provenance with
  `gh attestation` when available.

### Other changes

- The canonical specs under `.specs/` were brought up to date with all shipped behavior,
  indexed, and a reference-deployment security baseline plan was filed for the next cycle.
- pnpm dependencies are exact-pinned with a minimum release age; the Python binding moved
  to pyo3 0.29.

Deprecated synchronous entry points are intentionally retained in 0.3 and scheduled for
removal in the following major release cycle; removal is deferred from this change.
