---
title: "Storage Adapters"
description: "Available database, session, audit, and key management adapters."
---

Adapters connect oidc-exchange to storage, signing keys, audit logs, and user event services. All adapters are compiled into one binary. Configuration selects which ones the service uses.

## User and session storage

The `[repository]` section selects storage for user records and sessions. Sessions contain refresh token data. Three storage backends are available.

### DynamoDB

DynamoDB stores users and sessions in one table. It supports user lookups by internal ID or provider ID, and session lookups by refresh token hash.

```toml
[repository]
adapter = "dynamodb"

[repository.dynamodb]
table_name = "oidc-exchange"
region = "us-east-1"       # optional, uses SDK default if omitted
```

DynamoDB suits AWS deployments, including Lambda functions that do not maintain database connections. The table schema is defined in `schemas/dynamodb/table-design.json`.

The service keeps the list of a user's sessions in one DynamoDB item, which can hold 400 KB. Sign-ins and token refreshes remove old entries from it. The list is full if one user has about 1,500 live sessions, or if their clients refresh about 6,000 times within `refresh_reuse_retention`, which is 24 hours by default. That user can then neither sign in nor refresh until some of their sessions expire or you end them with `DELETE /internal/users/{id}/sessions`. Keep this in mind if you set a longer `refresh_reuse_retention`.

### PostgreSQL

PostgreSQL uses [sqlx](https://github.com/launchbadge/sqlx) to share database connections across requests. Use it when you need a relational database or direct SQL queries on user data.

```toml
[repository]
adapter = "postgres"

[repository.postgres]
url = "postgres://user:pass@localhost:5432/oidc_exchange"
max_connections = 5
```

### SQLite

SQLite stores data in a local file using [sqlx](https://github.com/launchbadge/sqlx). It needs no external database service and suits development or single-server deployments.

```toml
[repository]
adapter = "sqlite"

[repository.sqlite]
path = "./data/oidc-exchange.db"
```

For tests and local trials, set `path = ":memory:"` to keep the data in memory. It is lost when the process stops, and each process has its own copy.

## Session-only storage

The optional `[session_repository]` section selects separate storage for sessions. User records remain in the `[repository]` backend.

When `[session_repository]` is configured:

- User operations (create, get, update, delete) use the `[repository]` backend.
- Session operations (store refresh token, lookup by hash, revoke) use the `[session_repository]` backend.

When `[session_repository]` is not configured, all operations use the `[repository]` backend.

### Valkey / Redis

This adapter stores sessions in memory through the [fred](https://github.com/aembke/fred.rs) client. It works with Redis, Valkey, and ElastiCache.

```toml
[session_repository]
adapter = "valkey"

[session_repository.valkey]
url = "redis://localhost:6379"
key_prefix = "oidc:"
```

### LMDB

Lightning Memory-Mapped Database (LMDB) stores sessions locally as key-value pairs. The adapter uses the [heed](https://github.com/meilisearch/heed) Rust library. It suits single-server deployments that need a separate session store without a network service.

```toml
[session_repository]
adapter = "lmdb"

[session_repository.lmdb]
path = "./lmdb"
max_size_mb = 64
```

## Common combinations

| Deployment | User storage | Session storage | Config |
|---|---|---|---|
| AWS Lambda | DynamoDB | DynamoDB (same) | `[repository] adapter = "dynamodb"` |
| ECS Fargate | DynamoDB | Valkey | Add `[session_repository] adapter = "valkey"` |
| Linux + PostgreSQL | PostgreSQL | PostgreSQL (same) | `[repository] adapter = "postgres"` |
| Linux + PostgreSQL + Valkey | PostgreSQL | Valkey | Add `[session_repository] adapter = "valkey"` |
| Linux + SQLite | SQLite | SQLite (same) | `[repository] adapter = "sqlite"` |
| Linux + SQLite + LMDB | SQLite | LMDB | Add `[session_repository] adapter = "lmdb"` |

## Key management

The `[key_manager]` section controls how access tokens are signed. Access tokens use the JSON Web Token (JWT) format.

### Local key signing

The local adapter loads a private key file from disk and signs tokens inside the service. It accepts P-384 (`ES384`) and Ed25519 (`EdDSA`) keys in standard PKCS#8 PEM format. Choose P-384 for new deployments—Ed25519 still works for existing setups, though the service logs a warning at startup. Any other algorithm, or a key file that does not match the configured `algorithm`, causes startup to fail.

```toml
[key_manager]
adapter = "local"

[key_manager.local]
private_key_path = "./keys/signing-key.pem"
algorithm = "ES384"        # P-384; "EdDSA" (Ed25519) is also accepted
kid = "key-1"
```

Generate a key:

```bash
# P-384
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -pkeyopt ec_param_enc:named_curve -out keys/signing-key.pem
```

Local key management is suitable for development and single-server deployments. AWS Key Management Service (KMS) provides managed key protection and access control.

### AWS KMS

Sign tokens using an AWS KMS asymmetric key. Both RSA (RS256/RS384/RS512 and PS256/PS384/PS512) and ECDSA (ES256/ES384/ES512) signing algorithms are supported. Each signing operation calls KMS. The private key stays in KMS.

```toml
[key_manager]
adapter = "kms"

[key_manager.kms]
key_id = "arn:aws:kms:us-east-1:123456789:key/abcd-1234"
algorithm = "ES384"
kid = "prod-key-1"
```

For new deployments, use a P-384 key (`ECC_NIST_P384` with `ES384`) or an RSA key of at least 3072 bits (`RSA_3072` with `PS256` or `RS256`). These match the minimum traditional key sizes recommended in the NSA's December 2026 post-quantum advisory. Avoid `ES256` (P-256) for new setups: it is not on that recommended list, and some cryptographers interpret the advisory as a warning about 256-bit curves.

AWS KMS does not rotate asymmetric keys automatically. To replace a key, create a new KMS key and follow [Rotate signing keys](/guides/key-rotation/). Set `key_id` to the key's full ARN rather than an alias—the service fetches the public key once and caches it for the life of the process, so pointing an alias at a new key would leave running instances serving the old public key.

The AWS software development kit (SDK) reads credentials from your environment, such as environment variables, EC2 instance profiles, or ECS task roles.

### Verification keys

You can publish extra public keys alongside your active signing key using `[key_manager.verification_keys.<name>]`. These keys are only used to verify tokens, never to sign new ones. Use them when rotating keys so tokens issued with the previous key keep working during the transition. See [Rotate signing keys](/guides/key-rotation/).

### Noop

The noop adapter returns an error for every signing operation. You cannot select it: `key_manager.adapter` accepts only `"local"` and `"kms"`. The service uses it by itself for a deployment with the `admin` role that does not use the `operator_token` authentication method, because such a deployment neither signs nor verifies tokens. Leave `adapter` out of `[key_manager]` for that deployment. Every other deployment must set it.

## Audit logging

The `[audit]` section controls where compliance and security events are sent. Every token exchange, refresh, revocation, registration denial, and user lifecycle event generates an audit record.

### Noop

Events are not sent to any external system. When the audit provider is down or absent, events are always written to stdout (info and below) or stderr (error and above) as structured JSON. This fallback happens regardless of adapter.

```toml
[audit]
adapter = "noop"
blocking_threshold = "warning"
```

### Stdout/Stderr

This adapter writes audit events as structured JSON. Events at info severity or below go to stdout. Events at error severity or above go to stderr.

```toml
[audit]
adapter = "stdout"
blocking_threshold = "warning"
```

### SQS

This adapter sends audit events to Amazon Simple Queue Service (SQS). Firehose or Lambda can then forward them to storage or analytics services such as S3 or Iceberg.

```toml
[audit]
adapter = "sqs"
blocking_threshold = "warning"

[audit.sqs]
queue_url = "https://sqs.us-east-1.amazonaws.com/123456789/audit-queue"
```

### Blocking threshold

The `blocking_threshold` setting controls what happens when the audit provider fails. Audit events have syslog severity levels (RFC 5424): emergency, alert, critical, error, warning, notice, info, debug.

If the audit provider fails to emit an event and the event's severity is at or above the configured threshold, the operation that triggered the event also fails. Events below the threshold are logged to stdout/stderr as a fallback and the operation proceeds.

For example, with `blocking_threshold = "warning"`:

- A failed `TokenExchange` audit (severity: notice) logs to stdout and the token exchange succeeds.
- A failed `RegistrationDenied` audit (severity: warning) causes the request to fail with a 500 error.

## Rate limiting

The `[rate_limit]` section bounds per-request and failed-authentication budgets. Two adapters are available.

### In-process fixed window

This adapter counts requests, and separately failed authentications, within fixed time windows. An address that reaches either limit is refused until the window ends. It limits the number of stored keys and removes expired entries. Each process has its own limits, so instances do not share request budgets.

```toml
[rate_limit]
enabled = true
store = "in_process"
window = "1m"
per_ip = 60
per_ip_failures = 10
per_subject = 10
per_provider = 600
max_concurrent_requests = 256
max_entries = 10000
```

### Noop

Every check returns `Allow`. Selected when `rate_limit.enabled = false`.

```toml
[rate_limit]
enabled = false
```

## User sync

The `[user_sync]` section enables outbound notifications when users are created, updated, or deleted.

### Webhook

The webhook adapter sends user events to an external URL with HTTP POST requests. It authenticates each request body with a hash-based message authentication code using SHA-256 (HMAC-SHA256).

```toml
[user_sync]
enabled = true
adapter = "webhook"

[user_sync.webhook]
url = "https://internal-api.example.com/user-events"
secret = "${SYNC_WEBHOOK_SECRET}"
timeout = "5s"
retries = 2
```

The webhook sends this payload:

```json
{
  "event": "user.created",
  "timestamp": "2026-03-24T10:00:00Z",
  "data": { }
}
```

The event types are `user.created`, `user.updated`, and `user.deleted`. If user synchronization fails, the service logs a warning with `tracing::warn!`. The failure does not fail the original request.

A change that fails halfway sends no event, even if the user was already changed. This matters most for a deletion, because you cannot repeat it: see [If deleting a user fails](/guides/api-reference/#if-deleting-a-user-fails).

### Verifying a delivery (receiver contract)

Each delivery is authenticated and identified by three headers:

| Header | Value |
|---|---|
| `X-Webhook-Timestamp` | The RFC3339 instant the delivery was minted |
| `X-Webhook-Delivery-Id` | A ULID unique to the delivery occasion |
| `X-Signature-256` | `sha256=` followed by the hex HMAC-SHA256 of `<X-Webhook-Timestamp> "." <X-Webhook-Delivery-Id> "." <raw request body>` under your configured secret |

The signature and delivery id are minted **once** per logical delivery, outside
the retry loop: every attempt in a retry burst carries the same id, timestamp,
and signature, and byte-identical bodies. A repeated `X-Webhook-Delivery-Id` is
therefore a retry of one delivery; treat it as such, not as an anomaly.

A conforming receiver **must**:

1. Verify the signature **before parsing the body**, which makes
   `X-Webhook-Timestamp` an authenticated value.
2. Reject deliveries whose `X-Webhook-Timestamp` is outside ±5 minutes of the
   receiver's clock. This bounds replay of a captured delivery to the tolerance
   window.
3. Deduplicate on `X-Webhook-Delivery-Id`, retaining seen ids for at least that
   ±5-minute window, at least as long as timestamps are trusted, so no expired
   delivery can be replayed past the dedup memory.
4. Treat any 2xx as success. 5xx and timeout responses are retried by the sender
   up to the configured `retries` count with exponential backoff; 4xx is not
   retried.

Worked receiver example (Node.js):

```js
import { createHmac, timingSafeEqual } from "node:crypto";

export function verifyDelivery(req, rawBody, secret, seenIds, now = Date.now()) {
  // 1. Signature first, over exactly the documented input, before any JSON.parse.
  const expected =
    "sha256=" +
    createHmac("sha256", secret)
      .update(`${req.header("x-webhook-timestamp")}.${req.header("x-webhook-delivery-id")}.${rawBody}`)
      .digest("hex");
  const received = req.header("x-signature-256");
  if (
    typeof received !== "string" ||
    received.length !== expected.length ||
    !timingSafeEqual(Buffer.from(received), Buffer.from(expected))
  ) {
    return { ok: false, reason: "bad signature" };
  }

  // 2. Freshness: reject anything outside the ±5 minute tolerance.
  const sentAt = Date.parse(req.header("x-webhook-timestamp"));
  const TOLERANCE_MS = 5 * 60 * 1000; // keep this constant paired with the dedup window below
  if (!Number.isFinite(sentAt) || Math.abs(now - sentAt) > TOLERANCE_MS) {
    return { ok: false, reason: "stale or future timestamp" };
  }

  // 3. Dedup: one id is one delivery; repeats are retries, not new events.
  const deliveryId = req.header("x-webhook-delivery-id");
  if (seenIds.has(deliveryId)) {
    return { ok: true, reason: "retry of a delivered id (acknowledged, not reprocessed)" };
  }
  seenIds.add(deliveryId); // retain ids for AT LEAST the tolerance window

  // 4. Only now parse and act on the body.
  const event = JSON.parse(rawBody);
  return { ok: true, event };
}
```

#### Release note (breaking receiver change)

**Webhook receivers must be updated when deploying this version.** Both the
signed input and the `X-Signature-256` value format changed:

- Before: `X-Signature-256` carried the bare hex HMAC-SHA256 of the raw body only.
- After: the header carries `sha256=<hex>` over `timestamp.delivery-id.body`, and
  receivers must additionally check `X-Webhook-Timestamp` freshness (±5 minutes)
  and deduplicate on `X-Webhook-Delivery-Id`.

Every existing receiver rejects every delivery until it is updated; there is no
negotiation or compatibility mode. The failure is quiet on the receiver side (a
4xx is not retried, and sync failures are logged-and-swallowed upstream), so plan
the receiver deploy together with this upgrade. `user_sync.enabled` defaults to
`false` and no shipped example enables it; see the worked example above for the
reference verification flow.

#### Release note (embedding surface, `crates/adapters`)

For embedders linking `crates/adapters` directly (the `IdentityProvider` trait
signature itself is unchanged):

- **`JwksCache::new`/`with_ttl` gained a required admitted-algorithms parameter**
  (e.g. pass the same constant your validator advertises). Constructing without
  it no longer compiles.
- **`JwksCache::get_keys` returns `Arc<VerificationKeySet>`**, not
  `serde_json::Value`. Use `get_key(kid)` for the resolve → one rate-limited
  forced refetch → re-resolve → fail-closed path both built-in providers use.
- **Key-selection behavior changed** to one shared constructor
  (`VerificationKeySet::from_jwks`): keys declaring an unknown algorithm (e.g.
  `RSA-OAEP`) are rejected instead of being inferred from their key type;
  alg-less RSA / EC P-256 / OKP Ed25519 signing keys are now accepted on Apple's
  path too; and a duplicate-`kid` JWKS whose eligible entry appears second now
  validates (two *eligible* entries under one `kid` remain an error).
- **Discovery endpoint origins**: each provider's discovery document may name
  only origins pinned at config load (`endpoint_origins`, plus the issuer's own).
  The check currently ships in warning mode (undeclared origins log a warning
  and are served), and rejecting them (`Warn` to `Enforce`) is a separate future
  release-owner decision after one release of that telemetry, not part of this
  version.
- Every outbound provider request goes through `ProviderTransport` (status read
  before body; bodies bounded at the shared 64 KiB ceiling); webhook delivery
  keeps its own operator-timeout client by design.

### Noop

The noop adapter disables user synchronization. It is the default when `user_sync.enabled` is `false` or the section is omitted.

## OAuth 2.1 client resolution

`GET /authorize` resolves the request's `client_id` through the `ClientResolver` port. `POST /token` never consults it, because the code already records the client and redirect URI it was issued to. Three adapters are available, and the server selects them from the `[oauth21]` configuration.

### Static

The static resolver looks the `client_id` up among the clients registered under `[oauth21.clients.<name>]`. That map is validated at startup, so the lookup never fails. An unregistered `client_id` is an unknown client. See [OAuth 2.1 Authorization Server](/guides/configuration/#oauth-21-authorization-server).

### CIMD

When `[oauth21.cimd] enabled = true`, a `client_id` that is an HTTPS URL and is not a registered client is resolved by fetching its Client ID Metadata Document. Registered clients are always checked first. The fetch is hardened against server-side request forgery:
- The URL is validated before any network call.
- Private and loopback ranges are blocked.
- DNS is resolved once, and the connection is pinned to the validated addresses.
- Redirects are refused.
- The response body size and the fetch time are limited.
- Optional host allow and block lists restrict which hosts can be fetched.

Verified documents are cached for `cache_ttl`. Failures are never cached. See [Client ID Metadata Documents](/guides/configuration/#client-id-metadata-documents).

### Noop

The noop resolver knows no clients. It is used when `oauth21.enabled` is `false` or `server.role` is `"admin"`.
