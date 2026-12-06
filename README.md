# oidc-exchange

[![GitHub Release](https://img.shields.io/github/v/release/antstanley/oidc-exchange)](https://github.com/antstanley/oidc-exchange/releases)
[![npm](https://img.shields.io/npm/v/@oidc-exchange/node)](https://www.npmjs.com/package/@oidc-exchange/node)
[![PyPI](https://img.shields.io/pypi/v/oidc-exchange)](https://pypi.org/project/oidc-exchange/)
[![Docker](https://img.shields.io/docker/v/antstanley80/oidc-exchange?label=docker)](https://hub.docker.com/r/antstanley80/oidc-exchange)

A Rust service that validates ID tokens from third-party OIDC providers and exchanges them for self-issued access and refresh tokens. Built with hexagonal architecture for pluggable infrastructure, configurable via TOML, and deployable as a Lambda function or long-lived server from a single binary.

## Install

**Verified install script** (Linux/macOS):

The installer downloads from the project download host, `dl.oidc-exchange.iamstan.dev`, and verifies the SHA-256 checksum. For an authenticated install, have [`cosign`](https://docs.sigstore.dev/cosign/system_config/installation/) installed; the installer then checks the Sigstore signature against the release workflow for that exact version:

```bash
curl -fsSL https://dl.oidc-exchange.iamstan.dev/install.sh | bash
```

To verify a manually downloaded binary with cosign:

```bash
BASE=https://dl.oidc-exchange.iamstan.dev/releases/v0.8.0
curl -fsSLO "$BASE/oidc-exchange-linux-x64"
curl -fsSLO "$BASE/oidc-exchange-linux-x64.sigstore.bundle"
cosign verify-blob \
  --bundle oidc-exchange-linux-x64.sigstore.bundle \
  --certificate-identity https://github.com/antstanley/oidc-exchange/.github/workflows/release.yml@refs/tags/v0.8.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  oidc-exchange-linux-x64
```

Without `cosign`, the installer loudly falls back to checksum-only corruption detection; that does not authenticate the release.

**Docker:**

The GHCR multi-arch tag has build provenance for its immutable final manifest digest (in addition to each platform digest). Verify the final GHCR manifest before running it:

```bash
gh attestation verify oci://ghcr.io/antstanley/oidc-exchange:latest \
  --repo antstanley/oidc-exchange \
  --signer-workflow antstanley/oidc-exchange/.github/workflows/release.yml
docker pull ghcr.io/antstanley/oidc-exchange:latest
```

This is GitHub build provenance, not a registry signature. The release is also copied to Docker Hub, but the workflow does not attach or promise a Docker Hub-verifiable attestation; use GHCR for this verification path.

**Node.js (npm):**

```bash
npm install @oidc-exchange/node
```

**Python (pip):**

```bash
pip install oidc-exchange
```

## Why oidc-exchange?

If your application needs to authenticate users via Google, Apple, or other OIDC providers, you typically have three choices: a hosted auth service (Auth0, Cognito, Firebase Auth), a full-blown self-hosted OIDC server (Keycloak, Dex, Ory Hydra), or rolling your own token validation. Each comes with trade-offs that oidc-exchange is designed to avoid.

### Compared to hosted auth services (Auth0, Cognito, Firebase Auth)

Hosted services are convenient but introduce external dependencies that affect cost, latency, and control:

- **No per-MAU pricing** — oidc-exchange runs on your own infrastructure. You pay for compute and storage, not per authenticated user.
- **No vendor lock-in** — your user data stays in your database, your tokens are signed with your keys, and your configuration is a TOML file in your repo.
- **No opaque behavior** — every decision (registration policy, claims mapping, token lifetime) is explicit in configuration. There are no hidden rules or console toggles to discover in production.
- **Lower latency** — token exchange happens in-process or within your VPC. There is no round-trip to a third-party service on every authentication.

### Compared to full OIDC servers (Keycloak, Dex, Ory Hydra)

Full OIDC servers are designed to be the identity provider — they manage user credentials, host login pages, and implement the full OAuth 2.0 authorization server spec. If you are delegating authentication to external providers and just need to issue your own tokens, they are dramatically over-scoped:

- **No login UI to maintain** — oidc-exchange does not host login pages or manage passwords. Your client handles the provider's OAuth flow and sends the resulting code or ID token. The service validates and exchanges.
- **No session management** — there are no server-side sessions, cookies, or consent screens. You get a JWT and a refresh token.
- **Single-purpose** — the entire codebase does one thing: validate upstream identity, issue downstream tokens. This makes it auditable, testable, and operationally simple.
- **Minutes to deploy, not days** — a single binary, a TOML config, and a DynamoDB table. No database migrations, no admin consoles, no clustering configuration.

### Compared to rolling your own

Writing token validation and JWT issuance from scratch is straightforward until it isn't:

- **Provider quirks handled** — Apple requires generating a per-request ES256 client JWT instead of using a static client secret. Standard OIDC libraries don't account for this. oidc-exchange does.
- **Security defaults** — refresh tokens are stored hashed (SHA-256), access tokens are short-lived, registration policy enforcement and domain allowlists are built in.
- **Audit trail included** — every token exchange, revocation, and user event can be logged with syslog severity levels (stdout/stderr, with an SQS adapter for durable pipelines). Adding this after the fact is painful.
- **Hexagonal architecture** — swapping DynamoDB for Postgres or KMS for Vault means implementing a trait, not rewriting the service.

### When to use something else

oidc-exchange is not a general-purpose authorization server. Choose a different tool if you need:

- **Password-based authentication** — oidc-exchange delegates authentication entirely to upstream providers.
- **A full OAuth 2.0 authorization server** — oidc-exchange has an opt-in OAuth 2.1 Authorization Server mode for public PKCE clients (such as MCP clients), pre-registered or identified by a Client ID Metadata Document URL, but it renders no consent UI and has no Dynamic Client Registration (RFC 7591). If you need hosted consent screens or confidential third-party clients, use a full OIDC server.
- **Multi-tenant SaaS auth** — if you need organization management, RBAC, or SCIM provisioning, a hosted service like Auth0 or WorkOS is better suited.
- **Federation between internal services** — if you need service-to-service authentication (mTLS, SPIFFE), oidc-exchange is the wrong layer.

## Features

- **Token Exchange** — accepts authorization codes from OIDC providers, validates ID tokens, issues short-lived JWTs (default 15min) and long-lived refresh tokens (default 30 days)
- **Pluggable Providers** — three tiers: standard OIDC (Google, config-only), OIDC-with-quirks (Apple, ES256 client JWT), and non-OIDC (atproto, planned)
- **Hexagonal Architecture** — all infrastructure behind trait interfaces: database, key management, audit, user sync
- **Registration Policy** — open or existing-users-only mode with optional email domain/subdomain allowlists
- **Per-User Claims** — configurable custom JWT claims from TOML templates and per-user overrides via internal API
- **Audit Trail** — syslog severity levels, configurable blocking threshold, stdout/stderr sinks with an SQS adapter for durable pipelines
- **OpenTelemetry** — pluggable exporters (OTLP, X-Ray, stdout) via `tracing` ecosystem
- **Dual Runtime** — same binary runs as an axum server or AWS Lambda function
- **Internal Admin API** — user CRUD and claims management with shared-secret authentication
- **OAuth 2.1 Authorization Server (opt-in)** — `/authorize` and `/callback` with mandatory PKCE `S256`, RFC 8414 metadata, RFC 8707 resource indicators, and RFC 9207 `iss`; login is federated to a configured provider and consent is delegated to your app through the internal API
- **Client ID Metadata Documents (opt-in)** — MCP clients can use an HTTPS metadata URL as their `client_id`; fetches are SSRF-hardened (private and reserved IPs blocked, DNS pinned, no redirects or proxies, byte and time caps, bounded cache) and every refusal is audited

## Architecture

```
crates/
├── core/           # Domain types, port traits, service logic (zero infra deps)
├── adapters/       # DynamoDB, KMS, SQS, OIDC, webhook implementations
├── providers/      # Non-standard provider modules (Apple; atproto planned)
├── server/         # Axum routes, middleware, telemetry, bootstrap
└── test-utils/     # Mock implementations for all ports
```

### Ports (Trait Interfaces)

| Port | Purpose | Adapters |
|------|---------|----------|
| `Repository` | User and session storage | DynamoDB |
| `KeyManager` | JWT signing | Local (P-384, Ed25519), AWS KMS |
| `AuditLog` | Compliance event logging | Noop, Stdout/Stderr, SQS |
| `IdentityProvider` | OIDC provider interaction | Standard OIDC, Apple |
| `UserSync` | Bidirectional user sync | Webhook, Noop |

## Quick Start

### Prerequisites

- Rust 1.75+
- [cargo-nextest](https://nexte.st) for testing

### Build

```bash
cargo build --release
```

### Configure

Create a `config.toml` (or set `OIDC_EXCHANGE_ENV` to load `config/{env}.toml`):

```toml
[server]
host = "0.0.0.0"
port = 8080
issuer = "https://auth.example.com"

[registration]
mode = "open"
# domain_allowlist = ["example.com", "*.acme.corp"]

[token]
access_token_ttl = "15m"
refresh_token_ttl = "30d"
audience = "https://api.example.com"   # first-party aud claim

[token.custom_claims]
org = "example"
role = "{{ user.metadata.role | default: 'user' }}"

# Optional named audience for an OAuth 2.1 resource server (e.g. a remote MCP server)
# [oauth21.resources.mcp]
# uri = "https://mcp.example.com"
# scopes = ["mcp:read", "mcp:write"]

[key_manager]
adapter = "local"

[key_manager.local]
private_key_path = "./keys/signing-key.pem"
algorithm = "ES384"
kid = "key-1"

[repository]
adapter = "dynamodb"

[repository.dynamodb]
table_name = "oidc-exchange"

[audit]
adapter = "noop"
blocking_threshold = "warning"

[providers.google]
adapter = "oidc"
issuer = "https://accounts.google.com"
client_id = "${GOOGLE_CLIENT_ID}"
client_secret = "${GOOGLE_CLIENT_SECRET}"
scopes = ["openid", "email", "profile"]
# Origins Google's discovery document may name beyond the issuer's origin:
endpoint_origins = ["https://oauth2.googleapis.com", "https://www.googleapis.com"]
```

`endpoint_origins` pins, per provider, which origins a discovery document is allowed to name — Google serves its token and revocation endpoints from `oauth2.googleapis.com` and its JWKS URI from `www.googleapis.com`, neither of which is the issuer's origin. Each entry must be a bare `https://host[:port]`; an origin that is not pinned logs a warning when discovered.

### Run

```bash
./target/release/oidc-exchange
```

The server starts on the configured host/port. Set `AWS_LAMBDA_RUNTIME_API` to run in Lambda mode.

## API Endpoints

### Public

| Method | Path | Description |
|--------|------|-------------|
| POST | `/token` | Token exchange (`grant_type=authorization_code`) and refresh (`grant_type=refresh_token`, optional `resource`, `client_id`, `scope`) |
| POST | `/revoke` | Token revocation (RFC 7009) |
| GET | `/keys` | JWKS endpoint |
| GET | `/.well-known/openid-configuration` | OpenID Connect discovery |
| GET | `/health` | Health check |
| GET | `/.well-known/oauth-authorization-server` | RFC 8414 Authorization Server metadata (only when `oauth21.enabled = true`); includes `client_id_metadata_document_supported: true` when `oauth21.cimd.enabled = true` |
| GET | `/authorize` | OAuth 2.1 authorization request; redirects to the upstream provider (only when `oauth21.enabled = true`) |
| GET | `/callback` | Upstream provider callback; sets the consent cookie and redirects to your `consent_url` (only when `oauth21.enabled = true`) |

With `oauth21.enabled = true`, `POST /token` also serves the OAuth 2.1 `authorization_code` grant (no `provider`; `code`, `code_verifier`, `redirect_uri`, `client_id`, `resource`).

### Internal (requires `Authorization: Bearer <secret>`)

| Method | Path | Description |
|--------|------|-------------|
| POST | `/internal/users` | Create user |
| GET | `/internal/users/{id}` | Get user |
| PATCH | `/internal/users/{id}` | Update user |
| DELETE | `/internal/users/{id}` | Soft-delete user |
| GET | `/internal/users/{id}/claims` | Get user claims |
| PUT | `/internal/users/{id}/claims` | Replace user claims |
| PATCH | `/internal/users/{id}/claims` | Merge user claims |
| DELETE | `/internal/users/{id}/claims` | Clear user claims |
| GET | `/internal/users/{id}/sessions` | List the user's live sessions, newest first (at most 50), with `session_kind`, `audience`, `client_id`, `client_name`, and `scopes` |
| DELETE | `/internal/users/{id}/sessions` | Revoke all of the user's live sessions, or only one kind with `?session_kind=first_party\|oauth_client`; returns `{ "sessions_revoked": <n> }` (the user's status does not change) |
| DELETE | `/internal/users/{id}/sessions/{sessionId}` | Revoke one session by its `ses_…` id, from the list or from `/approve` (a code the client has not redeemed yet is cancelled); `204` |
| PATCH | `/internal/users/{id}/sessions/{sessionId}/scopes` | Permanently narrow an OAuth client session's granted scopes (`{ "scopes": [...] }`, a subset of the current ones) |
| GET | `/internal/oauth/transactions/{txId}` | Consent details for a pending OAuth 2.1 authorization (only when `oauth21.enabled = true`) |
| POST | `/internal/oauth/transactions/{txId}/approve` | Approve with the browser's consent-cookie `nonce` and `approved_scopes`; returns `{ "session_id", "redirect_to" }` |
| POST | `/internal/oauth/transactions/{txId}/deny` | Deny with the consent-cookie `nonce`; returns `{ "redirect_to" }` |

Every session is bound for life to one audience: first-party sessions to `[token].audience`,
OAuth 2.1 client sessions to a named `[oauth21.resources.<name>]` profile. A refresh can never
switch audience (`invalid_target`), and `scope` on refresh may only narrow the granted scopes
(`invalid_scope`). First-party callers that send `resource`, `client_id`, or `scope` to `/token`,
which were previously ignored, are now rejected.

In OAuth 2.1 mode your application owns the consent screen: `/callback` redirects the browser to
`consent_url?tx=<txId>` with an `HttpOnly` consent cookie, and your backend reads the transaction
and calls `/approve` or `/deny` with the cookie's value before redirecting the browser to the
returned `redirect_to`. See the [API reference](https://oidc-exchange.iamstan.dev/guides/api-reference/)
for the full flow.

With `[oauth21.cimd].enabled = true`, a `client_id` that is an HTTPS URL and not a configured
`[oauth21.clients.*]` entry is resolved by fetching its Client ID Metadata Document. Fetches go
through a dedicated client that refuses private, loopback, link-local, and other reserved
addresses (checked on the pinned DNS answer, so rebinding cannot bypass it), follows no
redirects, ignores `HTTP_PROXY`, and caps the body (`max_body_bytes`, default 16 KiB) and time
(`timeout_ms`, default 5 s). `allowed_hosts` and `blocked_hosts` restrict which hosts may be
fetched. Any failure is a direct `400 invalid_client` with a `cimd_fetch_rejected` audit event.
See the [configuration guide](https://oidc-exchange.iamstan.dev/guides/configuration/#client-id-metadata-documents).

## Token Exchange Flow

```
Client → Authorization Code + Provider → POST /token
  → Provider validates code, returns ID token
  → Service validates ID token (signature, iss, aud, exp)
  → Registration policy check (domain allowlist, mode)
  → User lookup/creation
  → Generate refresh token (256-bit random, stored hashed)
  → Sign access token JWT (short-lived)
  → Return { access_token, refresh_token, token_type, expires_in }
```

## Configuration

Config is loaded in order:
1. `config/default.toml`
2. `config/{OIDC_EXCHANGE_ENV}.toml` (if set)
3. Environment variable overrides: `OIDC_EXCHANGE__{section}__{key}`
4. `${VAR_NAME}` placeholder resolution from environment (an unset placeholder fails closed)
5. closed-domain resolution into the typed runtime configuration

`config/default.toml` carries valid HTTPS deployment placeholders for issuer and audience;
replace them with your own non-empty identity values before production. Validate a file before
starting the service with `oidc-exchange config check path/to/config.toml`; it uses the
side-effect-free resolver, redacts secrets, and distinguishes unresolved placeholders from
invalid configuration values. In that single-path form it intentionally ignores environment variables and
overlays, so pass a fully materialized deployment file; `config check --dir <config-dir>` and
`config check --file <path>` apply the environment as the server does.

## Testing

```bash
# Run all tests
cargo nextest run --workspace

# Run only core logic tests
cargo nextest run -p oidc-exchange-core

# Run adapter tests (some require Docker)
cargo nextest run -p oidc-exchange-adapters

# Run server/E2E tests
cargo nextest run -p oidc-exchange

# Run AWS integration tests (DynamoDB, KMS) against the floci emulator
docker run -p 4566:4566 floci/floci
cargo nextest run -p oidc-exchange-adapters -- --ignored
```

## Deployment Guides

See the [deployment overview](https://oidc-exchange.iamstan.dev/deployment/overview/) for help choosing, or go straight to a guide:

| Guide | Best for |
|-------|----------|
| [AWS Lambda](https://oidc-exchange.iamstan.dev/deployment/aws-lambda/) | Serverless, pay-per-request |
| [ECS Fargate](https://oidc-exchange.iamstan.dev/deployment/ecs-fargate/) | Auto-scaling containers with ALB |
| [Linux + PostgreSQL](https://oidc-exchange.iamstan.dev/deployment/linux-postgres/) | Relational storage, optional Valkey |
| [Linux + SQLite](https://oidc-exchange.iamstan.dev/deployment/linux-sqlite/) | Single-server, zero dependencies |
| [Generic Container](https://oidc-exchange.iamstan.dev/deployment/container/) | K8s, Cloud Run, any orchestrator |
| [Generic Linux](https://oidc-exchange.iamstan.dev/deployment/linux-server/) | On-prem, simple single-server |

## Project Structure

```
oidc-exchange/
├── Cargo.toml                    # Workspace root
├── .config/nextest.toml          # Test runner config
├── config/default.toml           # Default configuration
├── schemas/
│   ├── datamodel.schema.json     # Generic domain model (adapter-agnostic)
│   └── dynamodb/table-design.json # DynamoDB single-table design
├── crates/
│   ├── core/                     # Domain + ports + service logic
│   ├── adapters/                 # Infrastructure implementations
│   ├── providers/                # Non-standard OIDC providers
│   ├── server/                   # HTTP layer + bootstrap
│   └── test-utils/               # Mock implementations
├── apps/website/                 # Documentation website, including the deployment guides
├── .specs/                       # Design specifications and plans
└── CONTRIBUTING.md               # Contributing guide
```

## License

MIT
