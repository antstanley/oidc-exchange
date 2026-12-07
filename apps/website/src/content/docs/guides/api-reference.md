---
title: "API Reference"
description: "HTTP endpoints for token exchange, refresh, revocation, and user management."
---

oidc-exchange provides public endpoints for token operations and internal endpoints for user management. Response bodies use JSON where present. The token endpoints follow OAuth 2.0 conventions in RFC 6749. Revocation follows RFC 7009.

## Public endpoints

| Method | Path | Description |
|---|---|---|
| POST | `/token` | Token exchange and refresh |
| POST | `/revoke` | Token revocation |
| GET | `/keys` | JWKS (JSON Web Key Set) endpoint |
| GET | `/.well-known/openid-configuration` | OpenID Connect discovery document |
| GET | `/health` | Health check |
| POST | `/nonce` | Mint a single-use nonce for the direct ID-token grant (only when `[grants] id_token = true`) |
| GET | `/.well-known/oauth-authorization-server` | RFC 8414 Authorization Server metadata (only when `oauth21.enabled = true`) |
| GET | `/authorize` | OAuth 2.1 authorization request (only when `oauth21.enabled = true`) |
| GET | `/callback` | Upstream provider callback for OAuth 2.1 authorization (only when `oauth21.enabled = true`) |

The three OAuth 2.1 routes are not mounted, and return `404`, unless the [OAuth 2.1 Authorization Server](/guides/configuration/#oauth-21-authorization-server) is enabled. Like `/token`, `/revoke` and `/nonce`, they count towards the [limits per address](/guides/configuration/#trusted-proxies-and-rate-limiting). `/keys`, `/health` and the discovery documents have no limits per address.

### POST /token (authorization code exchange)

Exchange an authorization code from an identity provider for access and refresh tokens.

**Request:**

```
POST /token
Content-Type: application/x-www-form-urlencoded

grant_type=authorization_code
&code=AUTH_CODE_FROM_PROVIDER
&provider=google
&redirect_uri=https://app.example.com/callback
```

| Parameter | Required | Description |
|---|---|---|
| `grant_type` | Yes | Must be `authorization_code` |
| `code` | Yes | Authorization code from the identity provider |
| `provider` | Yes | Provider name as configured (e.g., `google`, `apple`) |
| `redirect_uri` | Yes | The redirect URI used in the original authorization request |

The exchange grants always create a first-party session bound to `[token].audience`. A `resource` parameter on either exchange grant is rejected with `invalid_target`; `client_id`, `scope`, or `code_verifier` is rejected with `invalid_request`.

When `oauth21.enabled = true`, an `authorization_code` request **without** `provider` is the [OAuth 2.1 authorization code grant](#post-token-oauth-21-authorization-code) instead. With `provider` present it is always this first-party grant.

**Response (200 OK):**

```json
{
  "access_token": "eyJhbGciOiJFUzM4NCIsInR5cCI6IkpXVCIsImtpZCI6ImtleS0xIn0...",
  "refresh_token": "dGhpcyBpcyBhIHJlZnJlc2ggdG9rZW4...",
  "token_type": "Bearer",
  "expires_in": 900
}
```

The `access_token` is a signed JSON Web Token (JWT). Its lifetime defaults to 15 minutes. The `refresh_token` is a random 256-bit value encoded with base64url. Its lifetime defaults to 30 days. The service stores only its SHA-256 hash. You can configure both lifetimes.

### POST /token (refresh)

Use a refresh token to obtain a new access token without signing in again.

**Request:**

```
POST /token
Content-Type: application/x-www-form-urlencoded

grant_type=refresh_token
&refresh_token=dGhpcyBpcyBhIHJlZnJlc2ggdG9rZW4...
```

| Parameter | Required | Description |
|---|---|---|
| `grant_type` | Yes | Must be `refresh_token` |
| `refresh_token` | Yes | The refresh token from a previous exchange |
| `resource` | No | RFC 8707 resource indicator. When present it must equal the session's bound audience, otherwise `invalid_target`. Omit it to reuse the bound audience. |
| `client_id` | OAuth client sessions only | Required for an `oauth_client` session and must equal the session's `client_id`. Rejected (`invalid_grant`) on a first-party session. |
| `scope` | No | Space-delimited subset of the session's granted scopes, to mint a narrower access token. Malformed values, or any scope not granted (or no longer allowed by the resource profile), are rejected with `invalid_scope`. Any `scope` on a first-party session is rejected. |

**Response (200 OK):**

```json
{
  "access_token": "eyJhbGciOiJFUzM4NCIsInR5cCI6IkpXVCIsImtpZCI6ImtleS0xIn0...",
  "refresh_token": "bmV3LXJvdGF0ZWQtcmVmcmVzaC10b2tlbg...",
  "token_type": "Bearer",
  "expires_in": 900
}
```

By default (`[token] refresh_rotation = true`), each refresh rotates the token: the response carries a new `refresh_token`, and the one you sent is replaced. The replaced token still works for `refresh_rotation_grace` (10 seconds by default), however often you send it. After that, sending it ends the session, because the service takes it for a stolen token. See [Retries and several tabs](/guides/client-integration/#retries-and-several-tabs). Setting `[token] refresh_rotation = false` is the only opt-out; it returns no new `refresh_token` and keeps the presented token valid until it expires or is revoked.

Each session is bound for its whole life to one audience: first-party sessions to `[token].audience`, OAuth client sessions to one [`[oauth21.resources.<name>]`](/guides/configuration/#oauth-21-resource-profiles) URI. A refresh can never switch audience, and a failed binding check rotates nothing. Every access token carries a single `aud` string. Tokens for an OAuth client session also carry `client_id`, a `ses_…` `sid`, and a space-delimited `scope` when any scopes are granted; the refresh response then includes the same `scope` field. A `scope` parameter narrows only the returned access token; the session keeps its granted scopes.

**Compatibility:** `resource`, `client_id`, and `scope` were previously ignored on every grant. A first-party caller that sends any of them is now rejected: on the exchange grants as described above, and on `refresh_token` with `invalid_grant` (`client_id`), `invalid_scope` (`scope`), or `invalid_target` (a `resource` other than `[token].audience`). Callers that send none of them see no change.

### POST /token (OAuth 2.1 authorization code)

Served only when `oauth21.enabled = true`. Redeems an authorization code issued through [`GET /authorize`](#get-authorize) and the host application's consent decision. Every OAuth 2.1 client is a public client (`token_endpoint_auth_method = "none"`): no client secret is accepted, an `Authorization` header is ignored, and the PKCE `code_verifier` is the proof of possession.

**Request:**

```
POST /token
Content-Type: application/x-www-form-urlencoded

grant_type=authorization_code
&code=AUTHORIZATION_CODE
&code_verifier=PKCE_CODE_VERIFIER
&redirect_uri=http://127.0.0.1:8765/callback
&client_id=claude-desktop
&resource=https://mcp.example.com
```

| Parameter | Required | Description |
|---|---|---|
| `grant_type` | Yes | Must be `authorization_code` |
| `code` | Yes | The authorization code from the redirect |
| `code_verifier` | Yes | PKCE verifier (43–128 characters from `[A-Za-z0-9._~-]`) whose `S256` hash equals the `code_challenge` sent to `/authorize` |
| `redirect_uri` | Yes | The same `redirect_uri` sent to `/authorize` |
| `client_id` | Yes | The client the code was issued to |
| `resource` | Yes | The RFC 8707 resource the code was issued for; must equal a configured `[oauth21.resources.<name>].uri` (otherwise `invalid_target`) |

`provider`, `id_token`, `refresh_token`, `provider_access_token`, and `scope` are rejected on this grant.

**Response (200 OK):**

```json
{
  "access_token": "eyJhbGciOiJFUzM4NCIsInR5cCI6IkpXVCIsImtpZCI6ImtleS0xIn0...",
  "refresh_token": "dGhpcyBpcyBhIHJlZnJlc2ggdG9rZW4...",
  "token_type": "Bearer",
  "expires_in": 900,
  "scope": "mcp:read mcp:write"
}
```

`scope` lists the scopes the host application approved and is omitted when none were. The access token's `iss` is the effective OAuth 2.1 issuer, `aud` is the `resource`, `sid` is the `ses_…` id returned by `/approve`, and it carries `client_id` and `scope`. The new session is an `oauth_client` session; refresh it with `client_id` as described under [POST /token (refresh)](#post-token-refresh). If `oauth21.enabled` is later set to `false`, those sessions stop refreshing (`invalid_token`) but are kept.

Codes are single-use and expire after `oauth21.auth_code_ttl` (default 60 seconds). The code is consumed before the verifier and the other parameters are checked, so a failed redemption burns it. Presenting an already-redeemed code returns `invalid_grant` and revokes the session family that the first redemption created, recording an `oauth_code_replay_detected` audit event. Every response from `/token` carries `Cache-Control: no-store` and `Pragma: no-cache`.

### POST /token (direct ID-token assertion)

Opt-in grant, served only when `[grants] id_token = true`. Exchange a provider ID token you already hold for access and refresh tokens, without an authorization code.

**Request:**

```
POST /token
Content-Type: application/x-www-form-urlencoded

grant_type=id_token
&provider=google
&id_token=PROVIDER_ID_TOKEN
&provider_access_token=PROVIDER_ACCESS_TOKEN
```

| Parameter | Required | Description |
|---|---|---|
| `grant_type` | Yes | Must be `id_token` |
| `provider` | Yes | Provider name as configured |
| `id_token` | Yes | The provider ID token to exchange |
| `provider_access_token` | No | Provider access token co-issued with the ID token, used only to verify its `at_hash` binding |

When the grant is disabled (the default), any request carrying an `id_token` field is rejected with `unsupported_grant_type`.

### POST /nonce

Mints a single-use nonce for the direct ID-token grant. Mounted only when `[grants] id_token = true`; it takes no request body.

**Response (200 OK):**

```json
{
  "nonce": "9c8b...",
  "expires_in": 600
}
```

### POST /revoke

Revoke a token as defined by RFC 7009. The endpoint returns `200 OK` even if the token is unknown or already revoked. After a `503`, the token may still work, so send the request again.

**Request:**

```
POST /revoke
Content-Type: application/x-www-form-urlencoded

token=dGhpcyBpcyBhIHJlZnJlc2ggdG9rZW4...
&token_type_hint=refresh_token
```

| Parameter | Required | Description |
|---|---|---|
| `token` | Yes | The token to revoke |
| `token_type_hint` | No | `refresh_token` or `access_token`. If a refresh token is revoked, only that session is invalidated. If an access token is revoked, only the single session (family) named by the token's `sid` claim is invalidated, not all of the user's sessions. |

**Response (200 OK):** Empty body.

A missing or empty `token`, or a body that cannot be parsed as `application/x-www-form-urlencoded`, returns `400 invalid_request` as JSON. A body larger than `server.max_request_body_bytes` returns `413`.

Your app may refresh the session while it signs out. If the refresh token you send could still be used when the request arrived, a `200` means that the whole session has ended, including any newer refresh token. That includes a token that was replaced within `token.refresh_rotation_grace` (10 seconds by default). A token that was replaced longer ago revokes nothing, so always send the newest one you have. Access tokens that were already issued stay valid until they expire.

### GET /keys

This endpoint returns the JSON Web Key Set (JWKS) containing the public keys your APIs use to verify access token signatures. The active signing key is always listed first. During a [key rotation](/guides/key-rotation/), the response contains more than one key, so your API should pick the right key using the token's key ID (`kid`).

**Response (200 OK):**

```json
{
  "keys": [
    {
      "kty": "EC",
      "crv": "P-384",
      "alg": "ES384",
      "use": "sig",
      "kid": "key-1",
      "x": "...",
      "y": "..."
    }
  ]
}
```

### GET /.well-known/openid-configuration

Returns the standard OpenID Connect discovery document.

**Response (200 OK):**

```json
{
  "issuer": "https://auth.example.com",
  "jwks_uri": "https://auth.example.com/keys",
  "token_endpoint": "https://auth.example.com/token",
  "revocation_endpoint": "https://auth.example.com/revoke",
  "grant_types_supported": ["authorization_code", "refresh_token"],
  "response_types_supported": ["code"],
  "subject_types_supported": ["public"],
  "id_token_signing_alg_values_supported": ["ES384"]
}
```

The `id_token_signing_alg_values_supported` field lists the algorithm for every key published at `/keys`, with the active signing key's algorithm first. When `[grants] id_token = true`, `grant_types_supported` also includes `"id_token"`.

### GET /health

Returns `200 OK` with `{"status": "ok"}` when the service is running. If the mandatory audit sink fails repeatedly (three consecutive failures), it returns `503 Service Unavailable` with `{"status": "degraded", "reason": "audit_sink_failure"}`. This endpoint does not require authentication.

### GET /.well-known/oauth-authorization-server

RFC 8414 metadata for the OAuth 2.1 Authorization Server, served with `Cache-Control: public, max-age=300`. `<issuer>` is the effective OAuth 2.1 issuer (`oauth21.issuer`, or `server.issuer` when unset, with any trailing `/` removed). The same string is used as the RFC 9207 `iss` redirect parameter and as the `iss` claim of OAuth client access tokens.

**Response (200 OK):**

```json
{
  "issuer": "https://auth.example.com",
  "authorization_endpoint": "https://auth.example.com/authorize",
  "token_endpoint": "https://auth.example.com/token",
  "revocation_endpoint": "https://auth.example.com/revoke",
  "jwks_uri": "https://auth.example.com/keys",
  "response_types_supported": ["code"],
  "grant_types_supported": ["authorization_code", "refresh_token"],
  "code_challenge_methods_supported": ["S256"],
  "token_endpoint_auth_methods_supported": ["none"],
  "revocation_endpoint_auth_methods_supported": ["none"],
  "authorization_response_iss_parameter_supported": true,
  "scopes_supported": ["mcp:read", "mcp:write"]
}
```

`scopes_supported` is the sorted union of every `[oauth21.resources.<name>].scopes`. When [`[oauth21.cimd]`](/guides/configuration/#client-id-metadata-documents) is enabled the document also includes `"client_id_metadata_document_supported": true`; when it is disabled (the default) the member is omitted. There is no `registration_endpoint`: Dynamic Client Registration is not supported. If the issuer has a path component (for example `https://app.example.com/auth`), RFC 8414 clients request `/.well-known/oauth-authorization-server/auth` at the origin root; forward that path to this route at your reverse proxy.

### GET /authorize

Starts an OAuth 2.1 authorization for a client registered under `[oauth21.clients.<name>]` (or, with `[oauth21.cimd]` enabled, a client identified by a Client ID Metadata Document URL), then redirects the browser to the upstream provider named by `oauth21.upstream_provider`.

```
GET /authorize?response_type=code
  &client_id=claude-desktop
  &redirect_uri=http://127.0.0.1:8765/callback
  &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM
  &code_challenge_method=S256
  &resource=https://mcp.example.com
  &scope=mcp:read%20mcp:write
  &state=af0ifjsldkj
```

| Parameter | Required | Description |
|---|---|---|
| `client_id` | Yes | A configured client's `client_id`, or a CIMD metadata document URL (at most 2048 bytes) |
| `redirect_uri` | Yes | Must equal one of the client's `redirect_uris` exactly, byte for byte (no normalization of case, ports, trailing slashes, or encoding). For CIMD clients only, a registered `http://127.0.0.1` or `http://[::1]` URI matches on any port |
| `response_type` | Yes | Must be `code` |
| `code_challenge` | Yes | PKCE `S256` challenge: exactly 43 base64url characters |
| `code_challenge_method` | Yes | Must be `S256`; `plain` is not supported and there is no default |
| `resource` | Yes | RFC 8707 resource indicator; must equal a configured `[oauth21.resources.<name>].uri` |
| `scope` | No | Space-delimited scopes, each from that resource's `scopes` |
| `state` | No | Opaque client value echoed on the redirect back (at most 1024 bytes, no control characters) |

Each parameter may appear only once; unrecognized parameters are ignored. Errors are reported in one of two ways:

- **Direct `400`, never a redirect**, while the client and redirect are unverified: an unknown or missing `client_id` returns `invalid_client`; a missing or non-matching `redirect_uri` (or a duplicated `client_id` / `redirect_uri`, or one over 2048 bytes) returns `invalid_request`.
- **Redirect to the verified `redirect_uri`** for every later problem, with `error`, the client's `state` when it was valid, and `iss=<issuer>` (RFC 9207): `unsupported_response_type`, `invalid_request` (PKCE or `state` problems), `invalid_target` (`resource`), or `invalid_scope`.

A valid request stores a short-lived transaction (`oauth21.tx_ttl`) and answers `302 Found` to the upstream provider. Responses carry `Cache-Control: no-store` and `Pragma: no-cache`.

#### CIMD clients

With [`[oauth21.cimd]`](/guides/configuration/#client-id-metadata-documents) enabled, a `client_id` that is not a configured `[oauth21.clients.*]` entry and contains `://` is treated as the URL of a Client ID Metadata Document:

```
GET /authorize?response_type=code
  &client_id=https://claude.ai/oauth/client-metadata.json
  &redirect_uri=http://127.0.0.1:54321/callback
  &...
```

The service fetches the document over HTTPS (or serves it from its cache), checks that its `client_id` equals the URL and that it describes a public client, and uses its `client_name`, `client_uri`, `logo_uri`, and `redirect_uris` as it would a static client's. Static clients are always matched first and never fetched.

Every CIMD failure, whether an invalid or blocked URL, a timeout, an oversized or malformed document, a non-`200` or redirect response, or a `redirect_uri` the document does not list, returns the same direct response, never a redirect:

```http
HTTP/1.1 400 Bad Request
Content-Type: application/json

{"error":"invalid_client","error_description":"client authentication or identification failed"}
```

Note that a non-matching `redirect_uri` is `invalid_client` for a CIMD client, where a static client gets `invalid_request`. Each refusal also records a `cimd_fetch_rejected` audit event (`warning`) whose `detail.reason` is one of `ssrf_blocked`, `invalid_url`, `timeout`, `oversized`, `fetch_failed`, `invalid_content_type`, `invalid_json`, `client_id_mismatch`, `redirect_uri_mismatch`, or `unsupported_auth_method`, and whose `detail.client_id` is the requested URL (cleaned and capped at 256 characters). Upstream response bodies and resolved IP addresses are never returned or recorded. `POST /token` never fetches metadata: it checks `client_id` and `redirect_uri` against the stored authorization code.

### GET /callback

The upstream provider's redirect target; register `oauth21.upstream_redirect_uri` with the provider and route it here. An unknown, expired, reused, or malformed `state` returns a direct `400 invalid_request`. Otherwise the service redeems the upstream code, verifies the ID token and its nonce, and applies the [registration policy](/guides/configuration/) and user status checks exactly as the first-party exchange does. On success it binds the browser and hands it to your consent page:

```http
HTTP/1.1 302 Found
Set-Cookie: oidc_exchange_oauth_tx=<tx_nonce>; HttpOnly; Secure; SameSite=Lax; Path=/oauth/consent; Max-Age=600
Location: https://auth.example.com/oauth/consent?tx=tx_01jd9w6y0m8p7r2c4v5x3k1n9q
Cache-Control: no-store
Pragma: no-cache
```

The cookie name is `oauth21.consent_cookie_name`, its `Path` is `oauth21.consent_cookie_path` (or the path of `consent_url` when unset), and its `Max-Age` is `oauth21.tx_ttl`. It has no `Domain` attribute, so your consent page must be served on the same host as `/callback`.

Failures after the `state` check consume the transaction and redirect to the client's `redirect_uri` with `error`, `state`, and `iss`, and set no cookie: `access_denied` when the user cancelled at the provider, is suspended, or is refused by registration policy; `temporarily_unavailable` when rate-limited; `server_error` otherwise. Upstream error details are never forwarded.

## Internal endpoints

Internal endpoints manage users, sessions, claims, service statistics, and OAuth 2.1 consent decisions. They are served on a dedicated admin listener (default `127.0.0.1:8081`) and are mounted only when `server.role` is `admin` or `all` and `internal_api.enabled = true`. If either condition is not met, no `/internal/*` routes exist. All internal routes require operator authentication.

### Authentication

Internal routes sit behind an operator-authentication gate that supports three mechanisms, tried in the order listed in `internal_api.auth_methods`:

- `operator_token` (recommended): an operator JWT verified against this service's own key manager, carrying the configured audience and required claim.
- `mtls`: the client-certificate subject asserted by a TLS-terminating proxy via a trusted header.
- `shared_secret` (legacy): a static secret presented as `Authorization: Bearer <shared_secret>` and compared in constant time.

A successful attempt attaches the authenticated operator principal to the request; a failed attempt counts against a per-peer lockout that answers with `429` and a `Retry-After` header once exhausted.

Example using the legacy shared-secret mechanism:

```toml
[internal_api]
enabled = true
auth_methods = ["shared_secret"]
shared_secret = "${INTERNAL_API_SECRET}"
```

### Internal routes

| Method | Path | Description |
|---|---|---|
| GET | `/internal/stats` | Aggregate user and session counts |
| POST | `/internal/stats/recount` | One step of the running recount of the user counts (DynamoDB), or with `?start=true` start one if none is running; returns `{ "state", "examined", "counted" }` (400 for an invalid `start`) |
| POST | `/internal/sessions/cleanup` | Sweep expired sessions; returns `{ "deleted": <count> }` |
| GET | `/internal/users` | List users (query: `cursor`, `limit`; default limit 50, max 200; `offset` is not supported) |
| POST | `/internal/users` | Create a user |
| GET | `/internal/users/{id}` | Get a user by ID |
| PATCH | `/internal/users/{id}` | Update a user |
| DELETE | `/internal/users/{id}` | Soft-delete a user (revokes all sessions) |
| GET | `/internal/users/{id}/sessions` | List the user's live sessions, newest first, at most 50 (404 for an unknown or soft-deleted user) |
| DELETE | `/internal/users/{id}/sessions` | Revoke all of the user's sessions, or only one kind with `?session_kind=first_party\|oauth_client`; returns `{ "sessions_revoked": <n> }` (400 for an invalid `session_kind`, 404 for an unknown user) |
| DELETE | `/internal/users/{id}/sessions/{sessionId}` | Revoke one session by its `ses_…` id; `204` (404 for an unknown or soft-deleted user, or an id that names no current session of that user) |
| PATCH | `/internal/users/{id}/sessions/{sessionId}/scopes` | Permanently narrow an OAuth client session's granted scopes; returns the updated session |
| GET | `/internal/users/{id}/claims` | Get a user's private claims |
| PUT | `/internal/users/{id}/claims` | Replace all of a user's private claims |
| PATCH | `/internal/users/{id}/claims` | Merge into a user's private claims |
| DELETE | `/internal/users/{id}/claims` | Clear all of a user's private claims |
| GET | `/internal/oauth/transactions/{txId}` | Consent details for a pending OAuth 2.1 authorization |
| POST | `/internal/oauth/transactions/{txId}/approve` | Approve a pending authorization; returns `{ "session_id", "redirect_to" }` |
| POST | `/internal/oauth/transactions/{txId}/deny` | Deny a pending authorization; returns `{ "redirect_to" }` |

The three `/internal/oauth/transactions/*` routes are mounted only when `oauth21.enabled = true` as well as `internal_api.enabled = true`.

### GET /internal/stats

Returns `{ "users": { "total", "active", "suspended", "deleted" }, "sessions": { "active" } }`.
`users` also has `recount` when the service knows the user counts to be wrong:

- `"needed"`: a stored count was below zero, or not a whole number, and is shown as `0`. Run a
  recount.
- `"running"`: a recount has started and not finished, so the counts are partial.

Only DynamoDB keeps counts of its own, so only DynamoDB reports `recount`. PostgreSQL and SQLite
count the users on every request. On DynamoDB the absence of `recount` does not prove the counts
right: a table that holds users created before 0.3.0 undercounts them until it is recounted once.

### POST /internal/stats/recount

Recounts the users in each status, one step at a time. Only a call with `?start=true` starts a
recount; every call works on the running one. Each call does one step of about ten seconds and
returns:

```json
{ "state": "running", "examined": 4210, "counted": 4198 }
```

- `POST /internal/stats/recount?start=true` starts a recount if none is running, and does its first
  step. If one is running, it carries on with that one: it never starts a running recount again.
- `POST /internal/stats/recount` carries on with the running recount. If none is running, it
  changes nothing and answers with `examined` and `counted` at `0` and one of these states:
  - `"complete"`: the last recount completed, and nothing is known to be wrong with the counts.
  - `"needed"`: a stored count is unusable and shown as `0`, as in `GET /internal/stats`. Start a
    recount.
  - `"idle"`: no recount has completed on these counts, and nothing is known to be wrong. A table
    that holds users from before 0.3.0 still undercounts them.

`start` must be `true` or `false` (the same as leaving it out); any other value is a `400`
(`invalid_request`) that changes nothing.

Call without `start` until `state` is no longer `"running"`. When it is `"complete"`, the counts
are right; until then `GET /internal/stats` shows partial counts with `"recount": "running"`: a
recount starts from zero, so don't start one that you won't finish. Because only `start=true`
starts one, a last call sent twice, a second client that steps the same recount, or a call that
only checks the state can't start a new recount by accident.

```sh
url=https://admin.example.com/internal/stats/recount
query='?start=true'   # the first call starts the recount; the others carry it on
while true; do
  step=$(curl -sS -w '\n%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" \
    "$url$query") || exit 1
  echo "$step"
  case "$step" in
    *'"running"'*200) query= ;;  # next step
    *'"complete"'*200) break ;;  # done
    *409) sleep 1 ;;             # collided with other writes: call again
    *) exit 1 ;;                 # anything else: stop and look
  esac
done
```

If the first call fails and you send it again, `start=true` is still right: it carries on with the
recount the first call started, if it did. Only once a recount has completed does `start=true`
start another.

Run it once after upgrading a DynamoDB table that holds users from before 0.3.0, when
`GET /internal/stats` shows `"recount": "needed"`, or after the counter item
(`STATS#USERS` / `COUNTS`) was edited or lost. You don't need to stop the service: sign-ups and
status changes during a recount are counted correctly. You don't need to stop and restart a
recount either: if a call fails or is interrupted, call again and it carries on. Calls from more
than one client at once share the same recount.

Upgrade every instance before the first recount, and don't roll back to an older version after
it. An instance from before this route existed doesn't know about the recount: the users it
creates while one runs can be counted twice, and each user it updates afterwards is counted
wrongly at their next status change. Nothing else is affected, and another recount, run once
every instance is current, corrects the counts.

A step can take a little longer than ten seconds, because it finishes the page it is on. Keep
`server.request_timeout` (default `30s`) and the timeout of any gateway in front of the admin
listener above that.

A `409` means that another recount started while the step ran, or that the step collided with
other writes too often. Call again.

A recount reads the whole table once with strongly consistent reads, which costs 1 read capacity
unit for each 4 KB of items of every kind, and writes each user's item once in a transaction,
about 2 write capacity units for each 1 KB of the item. It pauses briefly between its writes so
that sign-ups are not held up, and counts about 99 users for each pause. It uses no DynamoDB
action beyond those the service already has.

PostgreSQL and SQLite have nothing to recount and answer `{ "state": "complete", "examined": 0, "counted": 0 }`.

The call is logged with the operator who made it, like `POST /internal/sessions/cleanup`, and is
not written to the audit log, because it changes no user.

### GET /internal/users/{id}/sessions

Returns `{ "sessions": [...] }`, one entry per live refresh-token family. Each entry has an
opaque `id` (`ses_…`, stable across rotation), `provider`, `session_kind` (`first_party` or
`oauth_client`), `audience` (the session's bound `aud`), `client_id` and `client_name` (`null`
for first-party sessions), `scopes` (`[]` for first-party sessions), `user_agent`,
`ip_address`, `created_at`, `expires_at`, and a `location` (`city`, `region`, `country`) that
is omitted when none was recorded. Refresh-token hashes, device ids, and family ids are never
returned.
See [Session location](/guides/configuration/#session-location) for how locations are recorded.

### DELETE /internal/users/{id}/sessions/{sessionId}

Revokes the one session (refresh-token family) whose opaque `ses_…` id
`GET /internal/users/{id}/sessions` or the approval of an OAuth client returned, retired
refresh-token records included, and answers `204`. The id is looked up among all of that user's live
sessions, including any too old to appear in the list, and among
[sessions that the client has not opened yet](#sessions-that-the-client-has-not-opened-yet). An id
belonging to another user, an unknown id, and an already-revoked id are all `404`. Repeating the call
after success is `404`.

### DELETE /internal/users/{id}/sessions

Revokes every session of the user and answers `200 { "sessions_revoked": <n> }`. The user's
status does not change. Repeating the call returns `{ "sessions_revoked": 0 }`. The list returns at most 50
sessions, but this call revokes them all, and it includes
[sessions that the client has not opened yet](#sessions-that-the-client-has-not-opened-yet).

This is the only session endpoint that also works for a deleted user. Use it if
[deleting a user failed](#if-deleting-a-user-fails).

Add `?session_kind=first_party` or `?session_kind=oauth_client` to revoke only sessions of that
kind, leaving the other kind intact. Any other value (including an empty one) is `400
invalid_request`, checked before the user is looked up.

Both routes record an operator-attributed audit event (`SessionRevoked` with
`detail.session_id`; `AllSessionsRevoked` with `detail.sessions_revoked`, plus
`detail.session_kind` when filtered). Revocation ends refresh-token families only: access tokens
issued before the call stay valid until they expire, exactly as with `POST /revoke`.

### PATCH /internal/users/{id}/sessions/{sessionId}/scopes

Permanently narrows the granted scopes of one `oauth_client` session. The body is the new
scope set, which must be a subset of the scopes the session holds now (`[]` removes them all):

```json
{ "scopes": ["mcp:read"] }
```

Answers `200` with the updated session entry. The narrowed scopes apply from the session's next
refresh; access tokens already issued stay valid until they expire. A body equal to the current
scopes is a `200` no-op. Errors: `400 invalid_request` for a first-party session, malformed scope
syntax, more than 64 scopes, or any scope not already granted; `404` for an unknown or
soft-deleted user or an id that names no current session of that user; `409 conflict` if
the client is opening or refreshing the session, or another narrowing is running, at the same moment.
After a `409` nothing has been narrowed, and you can send the request again. A successful change
records an operator-attributed `SessionScopesNarrowed` audit event with the previous, new, and
removed scopes.

### Sessions that the client has not opened yet

[Approving an OAuth client](#post-internaloauthtransactionstxidapprove) returns a `session_id`, but
the session starts only when the client redeems its authorization code at `/token`, which it can do
for `oauth21.auth_code_ttl` (60 seconds by default). You can already revoke or narrow the session in
that time:

- `DELETE /internal/users/{id}/sessions/{sessionId}` cancels the code. The client gets
  `invalid_grant` from `/token`, and no session starts.
- `DELETE /internal/users/{id}/sessions` cancels all of the user's unredeemed codes and counts each
  one in `sessions_revoked`. So does `?session_kind=oauth_client`. `?session_kind=first_party` leaves
  them alone.
- [Suspending](#patch-internalusersid) or deleting the user cancels all of the user's unredeemed
  codes too.
- `PATCH /internal/users/{id}/sessions/{sessionId}/scopes` narrows what the code grants, so the
  session and its access tokens have only the narrowed scopes from the start. The session entry in
  the response has no `location`, and `null` for `user_agent` and `ip_address`. Its `created_at` is
  the time of approval, and its `expires_at` is the time by which the client must redeem the code.

This also works when the client redeems the code at the same moment. If it redeemed the code just
before a revocation, it may have received an access token, which stays valid until it expires. A
revocation does not affect anything the user approves after it.

`GET /internal/users/{id}/sessions` lists live sessions only.

### OAuth 2.1 consent

In OAuth 2.1 mode oidc-exchange authenticates the user upstream but renders no consent screen. Your application (the host app) decides whether to grant access, through these steps:

1. The client opens `GET /authorize`; the user signs in at the upstream provider.
2. `GET /callback` sets the consent cookie and redirects the browser to `consent_url?tx=<txId>`.
3. Your consent page's backend calls `GET /internal/oauth/transactions/{txId}` and shows the user who is asking (`client_name`, `client_uri`, `logo_uri`), where the answer will be sent (`redirect_uri`), for which `resource`, and with which `requested_scopes`. Optionally check that the SHA-256 hex of the cookie value equals `nonce_hash`.
4. The user decides. Submit the decision with a `POST` from your consent page; your backend calls `/approve` or `/deny`, passing the cookie value as `nonce`. Record the returned `session_id` if you want to track or revoke the grant later.
5. Expire the consent cookie (`Max-Age=0` with the same `Path`) and redirect the browser to the returned `redirect_to`. This is the same `redirect_uri` with query parameters added, so you can first check it against the address you showed. The client then redeems the code at [`POST /token`](#post-token-oauth-21-authorization-code).

Always show `redirect_uri` on the consent page. It is the address that receives the authorization code, and oidc-exchange has checked it against the addresses registered for this `client_id`. For a client identified by a metadata document, a loopback address (`http://127.0.0.1` or `http://[::1]`) may use any port, so the port you see can differ from the registered one. `client_name`, `client_uri`, and `logo_uri` are not proof of who is asking: any program can start a sign-in with a well-known client's `client_id`, and your page will show that client's name and logo. This matters most when `redirect_uri` is a loopback address (`http://127.0.0.1:…`) or uses a private-use scheme (`com.example.app:/…`). The code then goes to a program on the user's own device, and oidc-exchange cannot tell which one.

The cookie value is what ties a decision to the browser that completed the sign-in, so read it only from the request your consent page receives. Because the cookie is `SameSite=Lax`, it is not sent on cross-site `POST`s; triggering a decision from a `GET` gives up that CSRF protection. oidc-exchange never reads or clears the cookie itself. One authorization per browser can be pending at a time: a second `/callback` overwrites the cookie, and the first transaction then answers `403` until it expires.

#### GET /internal/oauth/transactions/{txId}

Returns `404` unless the transaction exists, has not expired, and is awaiting consent. Read-only and not audited.

```json
{
  "tx_id": "tx_01jd9w6y0m8p7r2c4v5x3k1n9q",
  "user_id": "usr_01jd9w5f2a3b4c5d6e7f8g9h0j",
  "email": "user@example.com",
  "display_name": "Jane Doe",
  "client_id": "claude-desktop",
  "client_name": "Claude Desktop",
  "client_uri": "https://claude.ai",
  "logo_uri": "https://claude.ai/icon.png",
  "redirect_uri": "http://127.0.0.1:8765/callback",
  "resource": "https://mcp.example.com",
  "requested_scopes": ["mcp:read", "mcp:write"],
  "nonce_hash": "3b4c…",
  "expires_at": "2026-12-01T10:10:00Z"
}
```

#### POST /internal/oauth/transactions/{txId}/approve

```json
{ "nonce": "<consent cookie value>", "approved_scopes": ["mcp:read"] }
```

`approved_scopes` (at most 64) must be scopes of the transaction's resource profile. It may narrow the request, add resource scopes the client did not name, or be `[]` for an audience-only grant; the client learns the result from `scope` in the token response. On success the transaction is consumed, a single-use code is stored, and the response is:

```json
{
  "session_id": "ses_q7Hn2v0kLm3pX9sT4wYb1A",
  "redirect_to": "http://127.0.0.1:8765/callback?code=…&state=af0ifjsldkj&iss=https%3A%2F%2Fauth.example.com"
}
```

`session_id` is the id the resulting session will have in `GET /internal/users/{id}/sessions`. You can revoke or narrow the session with it at once, even [before the client has redeemed its code](#sessions-that-the-client-has-not-opened-yet). Errors: `400 invalid_target` when the transaction's resource profile has been removed from the configuration since it started (the transaction is left to expire); `400 invalid_request` for an unknown scope or more than 64; `403 access_denied` when `nonce` does not match (the transaction stays pending) or when the user is suspended (the transaction is used up, and the user has to start again from the client once they are active); `404` when the transaction is unknown, expired, or not awaiting consent, or the user has been deleted.

#### POST /internal/oauth/transactions/{txId}/deny

```json
{ "nonce": "<consent cookie value>", "error": "access_denied", "error_description": "User declined" }
```

`error` is optional (default `access_denied`) and may be `access_denied`, `invalid_scope`, `server_error`, or `temporarily_unavailable`. `error_description` is optional: at most 256 printable ASCII characters, excluding `"` and `\`. On success the transaction is consumed and the response is `{ "redirect_to": "<redirect_uri>?error=access_denied&error_description=…&state=…&iss=…" }`. Errors match `/approve`, except that a suspended or deleted user, or a removed resource profile, does not stop you from denying.

Both decision routes respond with `Cache-Control: no-store` and `Pragma: no-cache`, and record operator-attributed `oauth_consent_approved` / `oauth_consent_denied` audit events. With `audit.durability = "enforce"`, an approval whose audit event cannot be written returns an error and its code is never released.

### POST /internal/users

Create a user. The service generates the user ID with a `usr_` prefix and a Universally Unique Lexicographically Sortable Identifier (ULID).

**Request:**

```json
{
  "external_id": "google-oauth2|123456",
  "provider": "google",
  "email": "user@example.com",
  "display_name": "Jane Doe"
}
```

### GET /internal/users/{id}

Returns the full user object including metadata and claims. An unknown user returns `404 not_found` with a fixed description (`the requested resource was not found`) that does not repeat the user ID.

### PATCH /internal/users/{id}

Update user fields (`email`, `display_name`, `status`, `metadata`, or `claims`). Only provided fields are modified.

**Request:**

```json
{
  "display_name": "Jane Smith",
  "status": "suspended",
  "metadata": {
    "role": "admin"
  },
  "claims": {
    "tier": "enterprise"
  }
}
```

Set `status` to `suspended` to suspend a user, and to `active` to reactivate them. Suspending revokes
all of the user's sessions and cancels
[authorization codes that a client has not redeemed yet](#sessions-that-the-client-has-not-opened-yet).
The user cannot sign in, refresh, or approve an OAuth client until they are active again. A sign-in
that is running when you suspend them is refused too, with `403 access_denied`. So is a refresh, with
`401 invalid_token` or `403 access_denied`. Reactivating does not bring back the old sessions or
approvals, so the user has to sign in again. Access tokens that were already issued stay valid until
they expire.

If suspending a user fails with a `5xx` error or a `408` timeout, or you get no answer, the user may
be suspended while some sessions or codes are left. Send the same request again: a suspension of a
suspended user removes what is left and returns `200`. Repeat it until it does.
[`DELETE /internal/users/{id}/sessions`](#delete-internalusersidsessions) also removes them.

You cannot change the status of a deleted user: the request fails with `400 invalid_request`. This also
applies if the user is deleted while your request is running. If several requests change the same user
at once, each one gets the answer it would get if they had arrived one after the other. A request that
keeps losing to others gives up with `409 conflict` and has changed nothing.

### DELETE /internal/users/{id}

Soft-deletes the user (sets status to `Deleted`), revokes all active sessions, and cancels
authorization codes that a client has not redeemed yet. A deleted user cannot be reactivated. Deleting
them again fails with `400 invalid_request`.

A sign-in that is running when you delete the user is refused with `403 access_denied`, and a refresh
with `401 invalid_token` or `403 access_denied`. If `registration.mode` is `open`, the person can sign
in again, which registers them as a new user.

#### If deleting a user fails

If the request fails with a `5xx` error or a `408` timeout, or you get no answer, the user may be
deleted while some sessions or codes are left. Nobody can sign in or refresh with them, but they stay
stored, with IP address, location and user agent, until they expire. To finish the deletion:

1. Send the same request again. `200` means that the user is deleted and nothing is left. If it fails
   as before, or with `409 conflict`, repeat this step.
2. If the answer is `400 invalid_request`, the user was already deleted. Call
   [`DELETE /internal/users/{id}/sessions`](#delete-internalusersidsessions) without `session_kind`,
   and repeat it until it answers `200`. Then nothing is left. With `session_kind` it also answers
   `200`, but it leaves the sessions of the other kind.

This also applies if you deleted the user with `PATCH /internal/users/{id}`.

After step 2, the `user_deleted` audit event and the `user.deleted`
[webhook](/architecture/adapters/#user-sync) of the deletion may be missing, and the service does not
send them later. The audit log has an `all_sessions_revoked` event for the call in step 2. If another
system relies on the webhook, tell it about the deletion yourself.

### Claims endpoints

When issuing an access token, the service combines `[token.custom_claims]` with the user's claims. User claims override configuration claims with the same key.

- **GET** `/internal/users/{id}/claims` reads a user's per-user claims.
- **PUT** `/internal/users/{id}/claims` replaces the entire claims map.
- **PATCH** `/internal/users/{id}/claims` merges new claims into existing ones.
- **DELETE** `/internal/users/{id}/claims` clears all per-user claims.

**Example (PUT):**

```json
{
  "role": "admin",
  "tier": "enterprise"
}
```

## Error response format

All error responses follow the OAuth 2.0 error format (RFC 6749 Section 5.2):

```json
{
  "error": "invalid_grant",
  "error_description": "Authorization code has expired"
}
```

### Error codes

| Error | HTTP Status | Cause |
|---|---|---|
| `invalid_grant` | 400 | Expired or invalid authorization code or refresh token |
| `invalid_request` | 400 | Missing or invalid parameter, unknown provider, malformed JSON or form body, wrong `Content-Type`, non-UTF-8 path parameter, or unreadable query string |
| `invalid_client` | 400 | OAuth 2.1: unknown or missing `client_id` at `/authorize`, or any CIMD fetch, validation, or `redirect_uri` failure |
| `invalid_target` | 400 | `resource` sent on a first-party exchange grant, an OAuth 2.1 `resource` that is not a configured resource URI, or on refresh a `resource` that does not match the session's audience (or whose resource profile was removed) |
| `invalid_scope` | 400 | `scope` on refresh is malformed or exceeds the session's granted scopes |
| `unsupported_grant_type` | 400 | Unknown or empty `grant_type`, or an `id_token` field when the direct grant is disabled |
| `invalid_token` | 401 | Malformed or expired token |
| `unauthorized` | 401 | Missing or invalid operator authentication |
| `access_denied` | 403 | Registration denied (domain not allowed, `existing_users_only` mode, user suspended, or user deleted during sign-in) |
| `not_found` | 404 | Unknown user, session, or pending OAuth transaction |
| `conflict` | 409 | Internal API: another request changed the same user, session, code, or recount at the same moment, and nothing changed; send the request again |
| `slow_down` | 429 | Rate limit exceeded; retry after the delay in the `Retry-After` header |
| `server_error` | 500/502/503/504 | Internal failure, provider error, or provider timeout. `503` from `/revoke` means the token could not be revoked because storage failed or the session kept changing; send the request again. Any public route answers `503` while the service is overloaded |

For `server_error` responses, the service logs details internally and returns a generic message to the client. Malformed JSON bodies on internal endpoints, unreadable form bodies on `/token` and `/revoke`, and invalid paths or queries all return JSON `400 invalid_request` with fixed descriptions rather than echoing caller input.

Two middleware rejections return plain text rather than JSON: `413 Payload Too Large` when a request body exceeds `server.max_request_body_bytes` (including on `/token` and `/revoke`), and `408 Request Timeout` when a request exceeds `server.request_timeout`.

`invalid_client` is `400` rather than RFC 6749's `401` because every OAuth 2.1 client is public, so there is no client authentication to challenge. Errors that `/authorize`, `/callback`, and `/deny` deliver to an OAuth 2.1 client by redirect are query parameters on the client's `redirect_uri` (`error`, optional `state`, and `iss`), not JSON bodies.
