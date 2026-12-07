---
title: Introduction
description: What oidc-exchange does and how it works.
---

oidc-exchange is a Rust service that validates identity (ID) tokens from OpenID Connect (OIDC) providers such as Google and Apple. OIDC is an identity protocol built on OAuth 2.0. The service exchanges provider credentials for its own access and refresh tokens.

Your client application handles sign-in with the identity provider. It sends the resulting authorization code to oidc-exchange. The service validates the identity, finds or creates the user, and returns two tokens:

- An access token is a signed JSON Web Token (JWT) that your API uses to authorize requests.
- A refresh token lets the client obtain new access tokens without asking the user to sign in again.

## Token exchange flow

```mermaid
sequenceDiagram
    accTitle: oidc-exchange token exchange flow
    accDescr: The user application sends the user to the identity provider to sign in and receives an authorization code on the callback. It posts that code to oidc-exchange, which redeems the code with the provider, validates the returned ID token, applies registration policy, looks up or creates the user, mints a refresh token, signs a short-lived access token, and returns both to the app.
    participant App as User application
    participant IdP as Identity provider
    participant OE as oidc-exchange
    App->>IdP: GET /authorize (start sign-in)
    IdP-->>App: Login form
    App->>IdP: POST /authorize (user credentials)
    IdP-->>App: 302 redirect to callback with authorization code
    App->>OE: POST /token (authorization code)
    OE->>IdP: Redeem code at provider token endpoint
    IdP-->>OE: ID token
    Note over OE: Validate ID token (signature, iss, aud, exp)<br/>Registration policy check (allowlist, mode)<br/>Look up or create the user<br/>Mint refresh token (256-bit random, hashed)<br/>Sign short-lived access token (JWT)
    OE-->>App: { access_token, refresh_token, token_type, expires_in }
```

The diagram shows your application, the identity provider, and oidc-exchange.

1. The user selects "Sign In". Your application redirects them to the identity provider's authorization endpoint.
2. The user signs in with the provider.
3. The provider redirects the user back to your application's callback URL with an authorization code.
4. Your application sends the authorization code to `POST /token`. oidc-exchange redeems the code with the provider and validates the returned ID token's signature, issuer, audience, and expiry. It checks the registration policy and finds or creates the user.
5. oidc-exchange signs an access token and generates a random 256-bit refresh token. It stores only a hash of the refresh token.
6. The service returns `{ access_token, refresh_token, token_type, expires_in }`. Your application uses these credentials to complete sign-in.

The authorization-code grant is enabled by default. To accept provider ID tokens directly, set `[grants] id_token = true`. Each direct exchange must first obtain a nonce, a value used once to bind the exchange, from `POST /nonce`.

## Features

- **Token exchange:** Issue short-lived access tokens (15 minutes by default) and rotating refresh tokens (30 days by default) with reuse detection.
- **Signing-key rotation:** Sign tokens with local P-384 (`ES384`) or Ed25519 (`EdDSA`) keys, or with AWS Key Management Service (KMS). Publish extra verification-only keys at `/keys` so you can rotate keys without breaking active tokens.
- **Identity providers:** Configure standard OIDC providers such as Google without writing code. Use the built-in Apple module for Apple's client token requirements. Support for the non-OIDC provider atproto is planned.
- **OAuth 2.1 authorization server (opt-in):** Issue scoped, audience-bound tokens for public Proof Key for Code Exchange (PKCE) clients such as Model Context Protocol (MCP) clients. Clients can be pre-registered or identified by a Client ID Metadata Document (CIMD) URL, while your application renders the consent screen.
- **Replaceable infrastructure:** Select database, session store, key management, audit, and user synchronization adapters through configuration.
- **Registration policy:** Allow new users or restrict access to existing users. Optionally allow only specific email domains or subdomains.
- **Custom claims:** Add fields to access tokens through TOML configuration templates. Set per-user overrides through the internal API.
- **Audit logging:** Record security events with syslog severity levels. Send events to process output or Amazon Simple Queue Service (SQS). Choose whether audit sink failures only mark `/health` degraded (`observe`) or fail the request (`enforce`).
- **Structured logging:** Emit structured JSON logs to standard output. Configuration accepts `otlp`, `xray`, and `prometheus` telemetry exporters as placeholders that currently fall back to JSON logs.
- **Written in Rust:** Run a native binary with low memory use and fast startup.
- **Server and Lambda support:** Run the same binary as an axum web server or an AWS Lambda function.
- **Docker images:** Deploy prebuilt multi-architecture images from `ghcr.io/antstanley/oidc-exchange`.
- **Node.js, Lambda, and Python bindings:** Embed the service in your application with `@oidc-exchange/node`, `@oidc-exchange/lambda`, or `oidc-exchange` on PyPI.
- **Internal admin API:** Manage users, custom claims, active sessions, OAuth scopes, user counts, and OAuth 2.1 consent decisions on a separate admin listener. Authenticate with an operator token or mutual Transport Layer Security (mTLS). Legacy shared-secret authentication is available but discouraged.

## Performance

oidc-exchange compiles to a native binary with no garbage collector and no interpreter to warm up, so it stays small and starts fast. Once your API has fetched and cached the signing keys, it validates every token with a local signature check, so there is no call to oidc-exchange or the identity provider on the request path.

These numbers are indicative. They were measured on an Apple M2 (macOS, arm64) with a release build, a SQLite repository, and local Ed25519 keys, and will vary with your hardware, storage, and configuration.

| Metric | Measured |
| --- | --- |
| Binary size | about 40 MB, a single file with every adapter compiled in |
| Idle memory | about 11 MB resident |
| Startup to first request | about 15 ms warm, about 110 ms on a cold start |
| Request overhead (`/health`, `/keys`) | about 1.4 ms median, under 2.5 ms at p99, over localhost |

The small footprint and sub-second startup suit serverless cold starts (AWS Lambda) and dense container packing.

## Next steps

- Follow the [Quick Start](/getting-started/quick-start/) to build and run the service.
- Read [Why oidc-exchange?](/getting-started/why-oidc-exchange/) to compare authentication approaches.
- Use the [deployment guides](/deployment/overview/) to choose your infrastructure.
