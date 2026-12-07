---
title: "Client Integration"
description: "How to integrate your application with oidc-exchange."
---

Your application handles sign-in with an OpenID Connect (OIDC) provider such as Google or Apple. OIDC is an identity protocol built on OAuth 2.0. Send the resulting authorization code to oidc-exchange. The service validates the provider's response and returns its own access and refresh tokens.

## Token exchange

Your client application completes the provider's OAuth flow and obtains an authorization code. Send this code to oidc-exchange to receive an access token and refresh token:

```bash
curl -X POST https://auth.example.com/token \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=authorization_code" \
  -d "code=AUTH_CODE_FROM_PROVIDER" \
  -d "provider=google" \
  -d "redirect_uri=https://app.example.com/callback"
```

**Response:**

```json
{
  "access_token": "eyJhbGciOiJFUzM4NCIsInR5cCI6IkpXVCIsImtpZCI6ImtleS0xIn0...",
  "refresh_token": "dGhpcyBpcyBhIHJlZnJlc2ggdG9rZW4...",
  "token_type": "Bearer",
  "expires_in": 900
}
```

- `access_token` is a signed JSON Web Token (JWT) that expires after 15 minutes by default. Use it to authorize API requests.
- `refresh_token` is a random value that expires after 30 days by default. Store it securely and use it to obtain new access tokens.
- `expires_in` is the access token lifetime in seconds.

## Token refresh

When the access token expires, use the refresh token to obtain a new one without asking the user to sign in again:

```bash
curl -X POST https://auth.example.com/token \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=refresh_token" \
  -d "refresh_token=dGhpcyBpcyBhIHJlZnJlc2ggdG9rZW4..."
```

**Response:**

```json
{
  "access_token": "eyJhbGciOiJFUzM4NCIsInR5cCI6IkpXVCIsImtpZCI6ImtleS0xIn0...",
  "refresh_token": "bmV3IHJvdGF0ZWQgcmVmcmVzaCB0b2tlbg...",
  "token_type": "Bearer",
  "expires_in": 900
}
```

By default (`refresh_rotation = true`) the refresh grant rotates the refresh token: the response carries a new `refresh_token` and the presented one is retired. Replace your stored refresh token with the new value on every refresh, and discard the one you sent. With `refresh_rotation = false` the response omits `refresh_token` and the presented token stays valid until it expires or is explicitly revoked.

### Retries and several tabs

Refresh once at a time, and keep the newest refresh token. If your app runs in several tabs or processes that share a session, let one of them refresh for all. In a browser you can use the [Web Locks API](https://developer.mozilla.org/en-US/docs/Web/API/Web_Locks_API) for this.

If you get no answer to a refresh, send the same refresh token again at once. A token that was replaced still works for 10 seconds (`refresh_rotation_grace`), however often you send it. The 10 seconds start when the service replaces the token, which is when it handles your first request. So set the timeout of a refresh request to a few seconds, so that your retries arrive in time. A retry that arrives later ends the session if the first request reached the service.

Each of these refreshes returns a different refresh token, and only the last one issued stays valid. The others stop working 10 seconds after they were replaced. If your app keeps one of them and uses it later, the service takes it for a stolen token and ends the session, and the user has to sign in again.

If two requests send the same token at the same moment, one of them can get `401 invalid_token` while the session goes on. Before you ask the user to sign in, check whether another tab has stored a newer token. Do not send many copies at once: each `401` counts towards the failed requests of your address (`rate_limit.per_ip_failures`, 10 in a minute by default), and an address that reaches the limit gets `429` until the minute is over.

## Token revocation

To revoke a token (e.g., on user logout), send it to the revocation endpoint:

```bash
curl -X POST https://auth.example.com/revoke \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "token=dGhpcyBpcyBhIHJlZnJlc2ggdG9rZW4..." \
  -d "token_type_hint=refresh_token"
```

The endpoint returns `200 OK` per RFC 7009 for any token state, even if the token is unknown or already revoked. It returns `503` if it could not revoke the token, for example because the storage backend is unavailable. The token may still work then, so send the request again. Revocation is scoped to a single session: revoking a refresh token invalidates its session, and revoking an access token invalidates only the one session it was minted for (identified by its `sid` claim), not every session for the user.

## JWKS verification

Your API verifies access tokens with public keys from the JSON Web Key Set (JWKS) endpoint:

```bash
curl https://auth.example.com/keys
```

**Response:**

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

Configure a JWT library with JWKS support to fetch keys from `https://auth.example.com/keys`. Make sure your library matches keys using the token's key ID (`kid`) and refreshes `/keys` whenever it sees an unrecognized `kid`. During a [key rotation](/guides/key-rotation/), the service publishes more than one key at a time. Follow your library's documentation to configure key caching and refresh intervals.

### Verification flow

1. Your API receives a request with `Authorization: Bearer <access_token>`.
2. Your JWT library reads the token header to find the key ID (`kid`).
3. It fetches and caches the matching public key from the JWKS endpoint.
4. It verifies the signature and checks the issuer (`iss`), audience (`aud`), and expiry (`exp`).
5. If validation succeeds, your API uses the token's claims, including the user ID (`sub`) and custom fields.

### Library examples

Most languages have JWT libraries with built-in JWKS support:

- **Node.js**: `jose` or `jsonwebtoken` with `jwks-rsa`.
- **Python**: `PyJWT` with `PyJWKClient`.
- **Go**: `go-jose` or `golang-jwt` with JWKS fetcher.
- **Rust**: `jsonwebtoken` with manual JWKS fetch, or `openidconnect`.

## OpenID Connect discovery

The discovery endpoint returns a standard document describing the service's capabilities:

```bash
curl https://auth.example.com/.well-known/openid-configuration
```

**Response:**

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

For client libraries that support OIDC discovery, configure the issuer URL. The library can then read the endpoint details from this document.
