# oidc-exchange

[![GitHub Release](https://img.shields.io/github/v/release/antstanley/oidc-exchange)](https://github.com/antstanley/oidc-exchange/releases)
[![npm](https://img.shields.io/npm/v/@oidc-exchange/node)](https://www.npmjs.com/package/@oidc-exchange/node)
[![PyPI](https://img.shields.io/pypi/v/oidc-exchange)](https://pypi.org/project/oidc-exchange/)
[![Docker](https://img.shields.io/docker/v/antstanley80/oidc-exchange?label=docker)](https://hub.docker.com/r/antstanley80/oidc-exchange)

A Rust service that validates identity (ID) tokens from third-party OpenID Connect (OIDC) providers such as Google and Apple, and exchanges them for your own access and refresh tokens. Select storage, signing keys, and audit sinks through a TOML configuration file. Run the same service as a standalone server, an AWS Lambda function, a Docker container, or an embedded Node.js or Python library.

Read the full documentation at [oidc-exchange.iamstan.dev](https://oidc-exchange.iamstan.dev/).

## Install

**Verified install script (Linux and macOS):**

The installer downloads from `dl.oidc-exchange.iamstan.dev` and checks the SHA-256 checksum. Install [`cosign`](https://docs.sigstore.dev/cosign/system_config/installation/) to also verify the Sigstore signature against the release workflow for that exact version:

```bash
curl -fsSL https://dl.oidc-exchange.iamstan.dev/install.sh | bash
```

To verify a manually downloaded binary with cosign:

```bash
BASE=https://dl.oidc-exchange.iamstan.dev/releases/v0.7.0
curl -fsSLO "$BASE/oidc-exchange-linux-x64"
curl -fsSLO "$BASE/oidc-exchange-linux-x64.sigstore.bundle"
cosign verify-blob \
  --bundle oidc-exchange-linux-x64.sigstore.bundle \
  --certificate-identity https://github.com/antstanley/oidc-exchange/.github/workflows/release.yml@refs/tags/v0.7.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  oidc-exchange-linux-x64
```

Without `cosign`, the installer prints a warning and checks only the SHA-256 checksum. That checks for download corruption, not release authenticity.

**Docker:**

The multi-architecture tag on GitHub Container Registry (GHCR) includes build provenance for its final manifest digest as well as each platform image. Verify the manifest before pulling it:

```bash
gh attestation verify oci://ghcr.io/antstanley/oidc-exchange:latest \
  --repo antstanley/oidc-exchange \
  --signer-workflow antstanley/oidc-exchange/.github/workflows/release.yml
docker pull ghcr.io/antstanley/oidc-exchange:latest
```

This checks GitHub build provenance, not a registry signature. Releases are also copied to Docker Hub, but without this attestation. Use GHCR if you want to verify provenance.

**Node.js (npm):**

```bash
npm install @oidc-exchange/node
```

**Python (pip):**

```bash
pip install oidc-exchange
```

## Why oidc-exchange?

If your application lets users sign in with Google, Apple, or another OIDC provider, you usually choose between a hosted auth service (Auth0, Cognito, Firebase Auth), a full self-hosted identity server (Keycloak, Dex, Ory Hydra), or writing token validation yourself. oidc-exchange gives you a focused alternative.

### Compared to hosted auth services (Auth0, Cognito, Firebase Auth)

Hosted services are convenient, but add cost and external dependencies:

- **No per-user pricing:** oidc-exchange runs on your own infrastructure. You pay for compute and storage, not monthly active users (MAU).
- **No vendor lock-in:** Your user records stay in your database, your tokens are signed with your keys, and your configuration lives in TOML files in your repository.
- **Explicit configuration:** Registration policies, claims mapping, and token lifetimes are declared in config files rather than hidden behind console toggles.
- **Lower latency:** Your API verifies access tokens locally using cached public keys from `/keys`, with no third-party network call on API requests.

### Compared to full OIDC servers (Keycloak, Dex, Ory Hydra)

Full identity servers manage passwords, host login pages, and implement every part of OAuth 2.0. If you delegate sign-in to external providers and only need to issue your own tokens, they bring extra complexity:

- **No hosted login UI or password store:** Your client completes sign-in with the identity provider and sends the code (or ID token) to oidc-exchange. The service validates it and issues tokens.
- **Focused scope:** The codebase does one job well: validate upstream identities, track revocable refresh sessions, and issue downstream tokens.
- **Fast to deploy:** Deploy a single binary with a TOML config and SQLite, PostgreSQL, or DynamoDB. SQLite and PostgreSQL run their own migrations at startup, and no clustering setup is required.

### Compared to rolling your own

Writing token validation and JWT issuance from scratch gets tricky quickly:

- **Provider quirks handled:** Apple requires generating a short-lived ES256 client JWT instead of a static client secret. oidc-exchange handles this out of the box.
- **Security defaults built in:** Refresh tokens are stored as SHA-256 hashes, rotate on every use with reuse detection, and pair with short-lived access tokens, rate limiting, and domain allowlists.
- **Audit trail included:** Every security event is logged with syslog severity levels to process output or Amazon Simple Queue Service (SQS).
- **Replaceable infrastructure:** Swapping SQLite for PostgreSQL or DynamoDB, or local keys for AWS Key Management Service (KMS), is a configuration change rather than a rewrite.

### When to use something else

Choose a different tool if you need:

- **Password-based authentication:** oidc-exchange delegates user sign-in to upstream identity providers.
- **A full OAuth 2.0 authorization server:** oidc-exchange includes an opt-in OAuth 2.1 Authorization Server mode for public Proof Key for Code Exchange (PKCE) clients (such as Model Context Protocol (MCP) clients), pre-registered or identified by a Client ID Metadata Document URL, where your application renders the consent screen. Use a full server if you need hosted consent pages, confidential third-party clients, `client_credentials`, or Dynamic Client Registration (RFC 7591).
- **Multi-tenant SaaS auth:** If you need organization management, role-based access control (RBAC), or System for Cross-domain Identity Management (SCIM), a hosted service such as Auth0 or WorkOS fits better.
- **Service-to-service authentication:** For workload identity between internal services, use mutual Transport Layer Security (mTLS) or SPIFFE.

## Features

- **Token exchange and rotation:** Exchange authorization codes (or optional direct ID tokens) for short-lived JSON Web Token (JWT) access tokens (15 minutes by default) and rotating 256-bit refresh tokens (30 days by default) with reuse detection.
- **Signing-key rotation:** Sign with local P-384 (`ES384`) or Ed25519 (`EdDSA`) keys, or with AWS KMS. Publish extra public keys under `[key_manager.verification_keys.*]` so you can rotate keys without breaking active tokens.
- **Pluggable providers:** Configure standard OIDC providers (such as Google or Microsoft Entra ID) in TOML, use the built-in Apple module for Apple Sign-In, with non-OIDC `atproto` planned.
- **Replaceable infrastructure:** Choose database, session store, key manager, audit sink, and user sync webhook adapters in configuration.
- **Registration policy:** Allow open sign-up or restrict to pre-created users (`existing_users_only`), with optional exact or wildcard email domain allowlists.
- **Per-user claims:** Combine TOML claim templates with per-user claim overrides managed through the internal API.
- **Audit trail:** Mandatory security events with syslog severity levels, written to `stdout`, `stderr`, `auto`, or Amazon SQS, with `observe` or `enforce` failure handling.
- **Structured logging:** JSON logs to standard output. Configuration accepts `otlp`, `xray`, and `prometheus` telemetry exporters as placeholders that currently fall back to JSON logs with a warning.
- **Multiple runtimes and bindings:** Run the binary as a standalone server or AWS Lambda function, deploy via Docker, or embed in-process in Node.js (`@oidc-exchange/node`), AWS Lambda (`@oidc-exchange/lambda`), or Python (`oidc-exchange`).
- **Internal admin API:** Mounted on a dedicated admin listener (`127.0.0.1:8081` by default) with `operator_token`, `mtls`, or legacy `shared_secret` authentication. Manages users, claims, active sessions, OAuth scopes, service stats (including live DynamoDB user recounts), and OAuth 2.1 consent.
- **OAuth 2.1 Authorization Server (opt-in):** Serves `/authorize`, `/callback`, RFC 8414 metadata, RFC 8707 resource profiles, and RFC 9207 `iss` with mandatory PKCE `S256`. Delegates the consent screen to your app through the internal API.
- **Client ID Metadata Documents (opt-in):** Lets MCP and other OAuth 2.1 clients use an HTTPS metadata URL as their `client_id`. Fetches block private and reserved IPs, pin DNS, refuse redirects and proxies, cap response size and time, and audit every refusal.

## Architecture

```
crates/
├── core/           # Domain types, port traits, service logic (no infra deps)
├── adapters/       # DynamoDB, PostgreSQL, SQLite, Valkey, LMDB, local keys, KMS, SQS, OIDC, CIMD, webhooks
├── providers/      # Non-standard provider modules (Apple; atproto planned)
├── server/         # Axum routes, middleware, telemetry, bootstrap, binary entrypoint
├── ffi/            # Shared FFI request/response boundary for Node.js and Python bindings
└── test-utils/     # In-memory mock implementations for tests
```

### Ports (Trait Interfaces)

| Port | Purpose | Adapters |
|---|---|---|
| `UserRepository` | User storage | DynamoDB, PostgreSQL, SQLite |
| `SessionRepository` | Session and refresh-token storage | DynamoDB, PostgreSQL, SQLite, Valkey, LMDB |
| `KeyManager` | JWT signing and public-key publishing | Local (P-384, Ed25519), AWS KMS (RSA, ECDSA), verification key ring (`KeyRing`), Noop |
| `AuditLog` | Security and compliance event recording | Stdout, Stderr, Auto, SQS, Noop |
| `IdentityProvider` | Upstream OIDC provider interaction | Standard OIDC, Apple |
| `UserSync` | Outbound user lifecycle notifications | Webhook, Noop |
| `RateLimiter` | Public request budgets and admin auth lockout | In-process fixed window, admin auth lockout, Noop |
| `ClientResolver` | OAuth 2.1 client lookup for `/authorize` | Static (`[oauth21.clients]`), CIMD, Noop |

## Quick Start

### Prerequisites

- A recent stable [Rust](https://rustup.rs/) toolchain (the Docker image builds with `rust:1.100`)
- [cargo-nextest](https://nexte.st) for running tests

### Build

```bash
cargo build --release
```

### Generate a signing key

```bash
mkdir -p keys data
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -pkeyopt ec_param_enc:named_curve -out keys/signing-key.pem
```

### Configure

Create `config/default.toml` (or set `OIDC_EXCHANGE_ENV` to load `config/{env}.toml`):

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

# Optional named audience for an OAuth 2.1 resource server (for example, a remote MCP server)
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
adapter = "sqlite"

[repository.sqlite]
path = "./data/oidc-exchange.db"

[audit]
adapter = "stdout"
durability = "observe"

[providers.google]
adapter = "oidc"
issuer = "https://accounts.google.com"
client_id = "${GOOGLE_CLIENT_ID}"
client_secret = "${GOOGLE_CLIENT_SECRET}"
scopes = ["openid", "email", "profile"]
# Extra origins Google's discovery document may name beyond accounts.google.com:
endpoint_origins = ["https://oauth2.googleapis.com", "https://www.googleapis.com"]
```

`endpoint_origins` lists which extra origins a provider's discovery document is allowed to name. Google serves its token and revocation endpoints from `oauth2.googleapis.com` and its JWKS URI from `www.googleapis.com`. Each entry must be a bare `https://host[:port]`. An unlisted origin logs a warning when discovered.

### Run

```bash
GOOGLE_CLIENT_ID=your-id GOOGLE_CLIENT_SECRET=your-secret \
  ./target/release/oidc-exchange
```

The server listens on the configured host and port. When `AWS_LAMBDA_RUNTIME_API` is set, the same binary runs in AWS Lambda mode.

## API Endpoints

### Public

| Method | Path | Description |
|---|---|---|
| POST | `/token` | Token exchange (`authorization_code`, optional `id_token`) and refresh (`refresh_token`, with optional `resource`, `client_id`, `scope`) |
| POST | `/revoke` | Token revocation (RFC 7009) |
| POST | `/nonce` | Mint a single-use nonce for direct ID-token exchange (only when `[grants] id_token = true`) |
| GET | `/keys` | JSON Web Key Set (JWKS) of active signing and verification keys |
| GET | `/.well-known/openid-configuration` | OpenID Connect discovery |
| GET | `/health` | Health check (`200 ok`, or `503 degraded` on repeated mandatory audit sink failures) |
| GET | `/.well-known/oauth-authorization-server` | RFC 8414 Authorization Server metadata (only when `oauth21.enabled = true`; includes `client_id_metadata_document_supported: true` when `oauth21.cimd.enabled = true`) |
| GET | `/authorize` | OAuth 2.1 authorization request; redirects to the upstream provider (only when `oauth21.enabled = true`) |
| GET | `/callback` | Upstream provider callback; sets the consent cookie and redirects to your `consent_url` (only when `oauth21.enabled = true`) |

With `oauth21.enabled = true`, `POST /token` also serves the OAuth 2.1 `authorization_code` grant (no `provider`; takes `code`, `code_verifier`, `redirect_uri`, `client_id`, and `resource`).

### Internal (admin listener, requires operator authentication)

Mounted on the dedicated admin listener (default `127.0.0.1:8081`) only when `server.role` is `admin` or `all` and `internal_api.enabled = true`. Authenticate using `operator_token` (recommended), `mtls`, or legacy `shared_secret`.

| Method | Path | Description |
|---|---|---|
| GET | `/internal/stats` | User counts by status and active session count (with optional `users.recount` on DynamoDB) |
| POST | `/internal/stats/recount` | Run one step of a live DynamoDB user recount (`?start=true` to start) |
| POST | `/internal/sessions/cleanup` | Remove expired sessions; returns `{ "deleted": <n> }` |
| GET | `/internal/users` | List users with cursor pagination (`cursor`, `limit`) |
| POST | `/internal/users` | Create user |
| GET | `/internal/users/{id}` | Get user |
| PATCH | `/internal/users/{id}` | Update user (`email`, `display_name`, `status`, `metadata`, `claims`) |
| DELETE | `/internal/users/{id}` | Soft-delete user, revoke all sessions, and cancel unredeemed OAuth codes |
| GET | `/internal/users/{id}/claims` | Get user claims |
| PUT | `/internal/users/{id}/claims` | Replace user claims |
| PATCH | `/internal/users/{id}/claims` | Merge user claims |
| DELETE | `/internal/users/{id}/claims` | Clear user claims |
| GET | `/internal/users/{id}/sessions` | List the user's live sessions, newest first (at most 50), with `session_kind`, `audience`, `client_id`, `client_name`, `scopes`, and optional `location` |
| DELETE | `/internal/users/{id}/sessions` | Revoke all of the user's sessions (or filter with `?session_kind=first_party\|oauth_client`), including unredeemed OAuth codes; returns `{ "sessions_revoked": <n> }` |
| DELETE | `/internal/users/{id}/sessions/{sessionId}` | Revoke one session or cancel an unredeemed OAuth code by its `ses_…` id; returns `204` |
| PATCH | `/internal/users/{id}/sessions/{sessionId}/scopes` | Permanently narrow an OAuth client session's (or unredeemed code's) granted scopes |
| GET | `/internal/oauth/transactions/{txId}` | Consent details (including verified `redirect_uri`) for a pending OAuth 2.1 authorization (only when `oauth21.enabled = true`) |
| POST | `/internal/oauth/transactions/{txId}/approve` | Approve with the browser's consent-cookie `nonce` and `approved_scopes`; returns `{ "session_id", "redirect_to" }` |
| POST | `/internal/oauth/transactions/{txId}/deny` | Deny with the consent-cookie `nonce`; returns `{ "redirect_to" }` |

Every session is bound for life to one audience: first-party sessions to `[token].audience`, and OAuth 2.1 client sessions to a named `[oauth21.resources.<name>]` profile. A refresh can never switch audience (`invalid_target`), and `scope` on refresh may only narrow granted scopes (`invalid_scope`).

In OAuth 2.1 mode, your application owns the consent screen: `/callback` redirects the browser to `consent_url?tx=<txId>` with an `HttpOnly` consent cookie. Your backend reads the transaction, shows the details to the user, calls `/approve` or `/deny` with the cookie value, and redirects the browser to `redirect_to`. See the [API reference](https://oidc-exchange.iamstan.dev/guides/api-reference/) for the full flow.

With `[oauth21.cimd].enabled = true`, any HTTPS URL `client_id` not listed in `[oauth21.clients.*]` is resolved by fetching its Client ID Metadata Document. Fetches block private and reserved IPs, pin DNS, refuse redirects and proxies, cap body size and timeout, and audit every refusal as `cimd_fetch_rejected`. See [Client ID Metadata Documents](https://oidc-exchange.iamstan.dev/guides/configuration/#client-id-metadata-documents).

## Token Exchange Flow

```
Client -> Authorization Code + Provider -> POST /token
  -> Provider validates code, returns ID token
  -> Service validates ID token (signature, iss, aud, exp)
  -> Registration policy check (domain allowlist, mode)
  -> User lookup or creation
  -> Generate refresh token (256-bit random, stored hashed)
  -> Sign access token JWT (short-lived)
  -> Return { access_token, refresh_token, token_type, expires_in }
```

## Configuration

Configuration is loaded and merged in order:

1. `config/default.toml`
2. `config/{OIDC_EXCHANGE_ENV}.toml` (if `OIDC_EXCHANGE_ENV` is set; a missing file logs a warning)
3. Environment variable overrides: `OIDC_EXCHANGE__{section}__{key}`
4. `${VAR_NAME}` placeholder resolution from environment variables (an unset variable stops startup)
5. Validation of all types, adapter settings, and security rules

`repository.adapter` and `key_manager.adapter` have no default. You must set `repository.adapter` for every deployment, and `key_manager.adapter` for every deployment except an `admin` instance that does not use `operator_token`. Unknown config keys are logged as warnings at startup so typos are easy to spot.

`config/default.toml` includes example values for `server.issuer` and `token.audience`. Replace them with your own URLs before deploying.

Validate your configuration before starting the service:

```bash
oidc-exchange config check --dir config          # server layering (default.toml + env overlay + env vars)
oidc-exchange config check --file config.toml    # single file + env vars (as used by language bindings)
oidc-exchange config check path/to/config.toml   # single complete file, ignoring env vars and overlays
```

`config check` validates required adapters and settings without opening databases or making network calls, prints warnings for unknown keys, and redacts secrets in its output.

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
|---|---|
| [AWS Lambda](https://oidc-exchange.iamstan.dev/deployment/aws-lambda/) | Serverless, pay-per-request |
| [ECS Fargate](https://oidc-exchange.iamstan.dev/deployment/ecs-fargate/) | Auto-scaling containers with ALB |
| [Linux + PostgreSQL](https://oidc-exchange.iamstan.dev/deployment/linux-postgres/) | Relational storage, optional Valkey |
| [Linux + SQLite](https://oidc-exchange.iamstan.dev/deployment/linux-sqlite/) | Single-server, zero external dependencies |
| [Generic Container](https://oidc-exchange.iamstan.dev/deployment/container/) | Kubernetes, Cloud Run, any container platform |
| [Generic Linux](https://oidc-exchange.iamstan.dev/deployment/linux-server/) | On-premises or single Linux host |

## Project Structure

```
oidc-exchange/
├── Cargo.toml                    # Workspace root
├── .config/nextest.toml          # Test runner config
├── config/default.toml           # Default configuration
├── schemas/
│   ├── datamodel.schema.json     # Generic domain model (adapter-agnostic)
│   ├── internal-api.schema.json  # Internal admin API JSON schemas
│   └── dynamodb/table-design.json # DynamoDB single-table design
├── crates/
│   ├── core/                     # Domain + ports + service logic
│   ├── adapters/                 # Infrastructure implementations
│   ├── providers/                # Non-standard OIDC providers
│   ├── server/                   # HTTP layer + bootstrap
│   ├── ffi/                      # Language-binding FFI boundary
│   └── test-utils/               # Mock implementations
├── bindings/                     # Node.js, AWS Lambda, and Python bindings
├── apps/
│   ├── website/                  # Documentation website (oidc-exchange.iamstan.dev)
│   └── admin-ui/                 # Optional SvelteKit admin console
├── examples/                     # Runnable deployment and framework examples
├── .specs/                       # Design specifications and plans
└── CONTRIBUTING.md               # Contributing guide
```

## License

MIT
