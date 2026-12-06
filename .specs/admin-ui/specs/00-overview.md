# Admin UI — Overview

**Status:** Implemented · **Date:** 2026-12-05 · **Owner:** Ant Stanley · **Scope:** apps/admin-ui

A SvelteKit web console for operators to view stats and manage users and their claims. It has no
session pages yet (see the open questions). It is a separate service that talks to the OIDC exchange service's internal API; it is not part of
the Rust binary.

> **Read first:** [.specs/architecture-principles.md](../../architecture-principles.md). The
> admin UI is a client of the service's internal routes
> ([service/specs/04-http-api.md](../../service/specs/04-http-api.md)); it adds no server
> capabilities of its own.

## Responsibilities

- Authenticate a human operator and confirm they hold the admin claim.
- Render a dashboard (`AdminStats`) and paginated user management backed by `/internal/*`.
- Keep the internal-API operator credential server-side; never expose it to the browser.

## Stack

SvelteKit with `@sveltejs/adapter-node` (server-rendered for auth), Tailwind CSS 4 via
`@tailwindcss/vite`, and LayerChart (built on D3) for dashboard charts.

## Authentication model

`src/hooks.server.ts` is the gate. Public paths are `/login` and `/denied`; every other route
requires a `__Host-admin_session` cookie carrying an access token whose JWS signature verifies
against the service's published JWKS. The gate reads no claim from an unverified token.

`src/lib/auth.ts` exposes one token-to-claims function, `verifyAccessToken(token)`. It fetches
`${OIDC_EXCHANGE_URL}/.well-known/openid-configuration`, requires HTTPS, checks the document's
issuer against `OIDC_EXCHANGE_ISSUER`, requires its `jwks_uri` to be same-origin HTTPS, and
verifies with a bounded local JWKS and the immutable service-supported asymmetric allowlist
`EdDSA`, `RS256/384/512`, `PS256/384/512`, and `ES256/384/512`; discovery may narrow but never
expand it. Discovery and JWKS are cached for five minutes; failed loads are not cached and
concurrent loads are coalesced. Unknown-kid and same-kid signature failures may refresh exactly
once, under a 30-second trust-material cooldown and a deterministic 128-entry negative-kid cache;
claim, type, malformed-token, and unsupported-algorithm failures never refetch. Fetches have a
five-second header-and-body timeout and one-MiB streamed response limit, require JSON or `+json`,
reject redirects/final-origin changes, and cancel on overflow or timeout. Discovery allows at most
9 unique supported algorithms and JWKS at most 32 keys. A usable JWK has a 128-character
base64url-safe `kid`, mandatory matching `alg`, absent/`sig` use, absent/verification-only
`key_ops`, and algorithm-bound key material: Ed25519 OKP, exact NIST curve/coordinates for ES*, or
a minimally encoded RSA modulus of at least 2048 bits (of any bit length, not only multiples of
8). The verifier leaves out any other key and logs a warning naming its position and why, so one
key it cannot use, such as a verification-only key whose `kid` contains a space, does not stop
every sign-in. The warning is logged again only when the left-out keys or their reasons change,
not on every load. A token signed with a key that was left out finds no key and is refused. A set
within the 32-key limit is refused as a whole only when no key is usable or two keys, usable or
not, share a `kid`. Failures expose no tokens, subjects, keys, or upstream bodies.

The verifier requires `exp`, `iss`, `aud`, `sub`, and `iat`, applies an explicit 30-second clock
tolerance to `exp`/`nbf`/future `iat`, caps token age and `exp - iat` lifetime at one hour, and
requires `exp > iat`. Compact tokens are at most 16 KiB; JOSE names are 16 characters, `kid` 128,
issuer 2048, subject/audience 512, and audience arrays 8 entries. Configured issuer, audience,
claim name, and claim value are bounded at startup. It accepts only `JWT`, `at+jwt`, or absent
`typ`. Only its frozen payload reaches `hasAdminClaim`, which requires an exact string match
against `REQUIRED_CLAIM`/`REQUIRED_VALUE` (defaults `role` and `admin`); arrays, numbers, objects,
and missing claims are denied without coercion. Cookie `maxAge` is the positive minimum of the
verified remaining expiry and the one-hour console policy.

Absent or invalid protected-route sessions are cleared and redirected to `/login`; verified
non-admin sessions go to `/denied`. Login load and action verify before reading claims; invalid
submissions return 401 without persistence. Valid admin login sets `__Host-admin_session` with
`Secure`, `HttpOnly`, `SameSite=Strict`, `Path=/`, no `Domain`, and `maxAge` derived from verified
`exp`. Logout deletes the cookie with matching scope and attributes. There is no unverified JWT
decode helper.

## Pages (`src/routes`)

| Route | Purpose |
|---|---|
| `/login` | accept and validate an access token, set the auth cookie |
| `/logout` | clear the cookie and redirect to `/login` |
| `/denied` | shown when the admin claim is absent |
| `(app)/` | dashboard: `getStats()` + the first ten users (`listUsersPage({ limit: 10 })`) |
| `(app)/users` | cursor-paged user table, 25 a page (`listUsersPage({ cursor, limit })`); the cursors visited so far travel in the `stack` query parameter so that "back" can replay them |
| `(app)/users/[id]` | user detail + claims editor |

## Internal API client (`src/lib/api.ts`)

Server-side wrapper over the service internal routes, base `INTERNAL_API_URL` (default
`http://localhost:8081`). `api.ts` and `src/lib/types.ts` are generated from
`schemas/internal-api.schema.json` by `scripts/generate-client.mjs` (`pnpm generate`;
`pnpm generate:check` fails if either file differs from what the schema produces). `types.ts`
mirrors the service `User` (as `User`) and `AdminStats` (as `Stats`)
([service/specs/01-domain-model.md](../../service/specs/01-domain-model.md)).

Every request resolves one operator credential from the server environment
(`resolveOperatorCredential`). An unset variable and an empty one are the same. It first checks
that `INTERNAL_API_CLIENT_CERT` and `INTERNAL_API_CLIENT_KEY` are both set or both unset: with
only one of the two set, every call fails with `InternalApiConfigurationError`, even when
`INTERNAL_API_TOKEN` or `INTERNAL_API_SECRET` is set, so a half-configured certificate never
falls back to another credential. Then it takes the first of these that is set:

1. `INTERNAL_API_TOKEN`: an operator token, sent as `Authorization: Bearer …`.
2. `INTERNAL_API_CLIENT_CERT` and `INTERNAL_API_CLIENT_KEY`: a PEM client certificate and key,
   presented over mutual TLS through `node:https` (`src/lib/tls-transport.ts`) with no
   `Authorization` header. This transport always speaks TLS, whatever the scheme of
   `INTERNAL_API_URL`, and connects to port 443 when the URL names no port.
3. `INTERNAL_API_SECRET`: the compatibility shared secret, sent as `Authorization: Bearer …`.

With none of them set, every call fails with `InternalApiConfigurationError`.

The client calls `GET /internal/stats`; `GET /internal/users` with `cursor` and `limit`
(`listUsersPage` fetches one page; `listUsers` follows `next_cursor` until it is `null`, at
most 1000 pages); `POST /internal/users`; `GET/PATCH/DELETE /internal/users/:id`; the four
`/internal/users/:id/claims` verbs; the per-user session routes (list, revoke one, revoke all,
narrow scopes); and the OAuth transaction routes (read, approve, deny). A non-2xx response
becomes an `InternalApiError` carrying the status and the body's `error` code (`unknown_error`
when the body is not JSON or has none); `getUser` alone answers a `404` with `null` instead. A
listing that `listUsers` has not finished after 1000 pages fails with an `InternalApiError`
`pager_exhausted`.

## Environment

`INTERNAL_API_URL`, the operator credential (`INTERNAL_API_TOKEN`, or
`INTERNAL_API_CLIENT_CERT` with `INTERNAL_API_CLIENT_KEY`, or `INTERNAL_API_SECRET`; see above),
`OIDC_EXCHANGE_URL` (HTTPS base for discovery and JWKS), `OIDC_EXCHANGE_ISSUER` (exact accepted
`iss`), `ADMIN_UI_AUDIENCE` (exact accepted `aud`), `REQUIRED_CLAIM` (default `role`), and
`REQUIRED_VALUE` (default `admin`).

The three OIDC values have no defaults and are required at module initialization. An unset value
or a service `[token] audience` that differs from `ADMIN_UI_AUDIENCE` admits no session.

## Assumptions and open questions

### Assumptions

- The admin UI runs adjacent to an `admin`- or `all`-role service and reaches `/internal/*` on
  a trusted network.
- The operator obtains an access token out of band (the same `/token` flow as any user) whose
  JWT carries the admin claim.
- `OIDC_EXCHANGE_URL` points to an `exchange`- or `all`-role instance where discovery and JWKS are
  mounted; an admin-only instance fails closed.
- The service publishes its active signing key along with any verification-only keys, and lists
  each key's algorithm in discovery. Admin sessions signed with a retired key remain valid until
  that key is removed from `/keys`.
- Service `[token] audience` and console `ADMIN_UI_AUDIENCE` are configured identically.

### Decisions

- *Credential stays server-side.* **The operator credential (token, client certificate or
  shared secret) lives only in the SvelteKit server; the browser holds only the JWT cookie.**
  The browser never sees the internal-API credential.
- *Claim-gated, not RBAC.* **A single configurable claim check authorises operators.** Matches
  the service's non-goal of full RBAC; sufficient for an admin console.
- *Paste-token login.* **Login accepts a pasted access token rather than driving the OAuth
  flow.** The simplest server-rendered path to a verified admin session; a full provider
  redirect flow is not implemented.
- *Verify, then read.* **`verifyAccessToken` is the only token-to-claims path and both gate and
  login use it.** Signature and required claims are checked before authorization.
- *Discovery with configured bindings.* **Discovery supplies JWKS and the live algorithm list,
  while issuer and audience remain mandatory console configuration.** A fetched document cannot
  define the identity it is meant to prove.
- *Exact claims and host cookie.* **Admin authorization compares one string exactly, and the
  unconditional Secure `__Host-` cookie uses strict same-site policy.** Browser-enforced host
  scope complements fail-closed verification.

### Open questions

- A `/sessions` list view and an in-UI audit-log viewer are not implemented (the service has no
  list-all-sessions endpoint). The client has the per-user session calls, but no page uses them
  yet; from the console, a user's sessions end only when the user is suspended or deleted. The
  provider-redirect flow is not built, so no `login/callback` route is public. If built later,
  its cross-site return needs `SameSite=Lax` or a same-site landing hop.
- Whether this private package is deployed is unresolved. CI lints, format-checks, type-checks,
  and tests it, but does not build a release artifact.
