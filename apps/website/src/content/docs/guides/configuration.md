---
title: "Configuration"
description: "Complete configuration reference for oidc-exchange."
---

Configure oidc-exchange with TOML files and environment variables. TOML is a text format for configuration settings. These settings control the server, token lifetimes, storage, identity providers, audit logging, and telemetry, which records service activity.

## Config loading order

Configuration is loaded and merged in the following order, with later sources overriding earlier ones:

1. Load baseline defaults from `config/default.toml`.
2. Load overrides from `config/{OIDC_EXCHANGE_ENV}.toml`. Set `OIDC_EXCHANGE_ENV` to select an environment such as `production`, `staging`, or `local`. If unset, the service loads only `default.toml`. If the named file does not exist, the service skips it without an error and logs a warning at startup that names the file it looked for, such as `OIDC_EXCHANGE_ENV is "production" but the overlay file /app/config/production.toml does not exist, so no overlay was loaded`. You can set `OIDC_EXCHANGE_ENV` only as a label and configure the service through environment variables; the warning is then expected.
3. Apply environment variables named `OIDC_EXCHANGE__{section}__{key}`. Separate each part with two underscores. For example, `OIDC_EXCHANGE__SERVER__PORT=9090` sets the port.
4. Replace `${VAR_NAME}` placeholders with values from the environment. An unset variable causes a configuration error.
5. Validate the merged settings against the accepted types and values. Invalid security settings, including non-HTTPS issuer, provider, or webhook URLs, cause a startup error.

Unknown section and key names are ignored, not rejected. A misspelt `[repositories]` section or an `adaptor` key has no effect. The service logs a warning at startup for each one, with its full path and the file or environment variable that set it, but never its value:

```
repository.adaptor is not a setting this version reads, so it has no effect; check its spelling and the table it is in (set by config file /app/config/production.toml)
```

The check covers nested keys too. It cannot see a misspelt key inside a table whose keys you choose, because any key is accepted there: a provider table such as `[providers.google]`, `[token.custom_claims]`, and the names of `[oauth21.resources.*]`, `[oauth21.clients.*]` and `[key_manager.verification_keys.*]` entries.

`oidc-exchange config check` prints the same warnings on stderr, each starting with `warning: `, before its summary or its error. The language bindings log them through the same logger as the server when an instance is created.

Use `${VAR_NAME}` placeholders for secrets such as client secrets and API keys. Supply their values through environment variables. Do not store secrets in TOML files.

## Full annotated config example

The following shows the configuration sections and the most common options. In practice, most deployments only need a subset.

```toml
# ─── Server ───────────────────────────────────────────────────────
[server]
host = "0.0.0.0"                       # bind address
port = 8080                            # listen port
issuer = "https://auth.example.com"    # issuer URL for JWTs (iss claim)
role = "exchange"                      # "exchange" (default), "admin", or "all" (see Upgrading below)
request_timeout = "30s"                # per-request timeout enforced by the server
max_request_body_bytes = 2097152       # max request body (2 MiB) buffered before processing
# base_path = "/prod"                  # optional path prefix stripped from request paths before routing
# Trust X-Forwarded-For only from these peer CIDRs. Empty means never trust it.
trusted_proxies = ["10.0.0.0/8"]
trusted_proxy_hops = 1                 # select this many entries from X-Forwarded-For's right side

# ─── Session location (opt-in) ────────────────────────────────────
# Name the request headers a trusted proxy sets; an empty name disables that field.
[session.location]
city_header = ""
region_header = ""
country_header = ""
ip_header = ""                         # client address, e.g. recorded as `reported`
trust_headers_from_any_peer = false    # see "Session location" below

# ─── Registration policy ──────────────────────────────────────────
[registration]
# "open": any authenticated user gets a record created
# "existing_users_only": user must already exist (created via /internal/users)
mode = "open"
# Optional. If set, only these email domains are allowed (applies in both modes)
# Exact match: "example.com"
# Wildcard: "*.acme.corp" (matches any subdomain depth)
# domain_allowlist = ["example.com", "*.acme.corp"]

# ─── Token settings ───────────────────────────────────────────────
[token]
access_token_ttl = "15m"               # short-lived JWT lifetime
refresh_token_ttl = "30d"              # long-lived refresh token lifetime
audience = "https://api.example.com"   # aud claim in first-party access tokens
refresh_rotation = true                # rotate the refresh token on every redemption (default); false is rejected when oauth21.enabled = true
refresh_rotation_grace = "10s"         # how long a replaced token still works, however often it is sent (max 60s)
refresh_reuse_retention = "24h"        # how long a retired token is remembered for reuse detection

# Custom claims added to every access token JWT.
# Static values are used as-is.
# Template values reference the User model with {{ field }} syntax.
# The | default: filter provides a fallback if the field is missing.
# Reserved protocol claim names cannot be used as keys here or as per-user
# claims via the internal API; a configuration carrying one fails startup.
[token.custom_claims]
org = "example"
role = "{{ user.metadata.role | default: 'user' }}"
tier = "{{ user.metadata.membership | default: 'free' }}"

# ─── OAuth 2.1 resource profiles (optional) ───────────────────────
# Named audiences for downstream OAuth 2.1 resource servers, such as a remote
# MCP server. See "OAuth 2.1 resource profiles" below.
# [oauth21.resources.mcp]
# uri = "https://mcp.example.com"      # exact aud claim; https, no query or fragment
# access_token_ttl = "15m"             # optional; falls back to [token]
# refresh_token_ttl = "30d"            # optional; falls back to [token]
# scopes = ["mcp:read", "mcp:write"]   # ceiling on what a session can be granted

# ─── OAuth 2.1 Authorization Server (opt-in) ──────────────────────
# Serves /authorize, /callback, and RFC 8414 metadata for pre-registered
# public PKCE clients. See "OAuth 2.1 Authorization Server" below.
[oauth21]
enabled = false                        # off by default
# issuer = "https://auth.example.com"  # optional; defaults to server.issuer
# upstream_provider = "google"         # [providers.<name>] with adapter = "oidc"
# upstream_redirect_uri = "https://auth.example.com/callback"
# consent_url = "https://auth.example.com/oauth/consent"
tx_ttl = "10m"                         # authorization transaction and consent cookie lifetime
auth_code_ttl = "60s"                  # authorization code redemption window
consent_cookie_name = "oidc_exchange_oauth_tx"
# consent_cookie_path = "/oauth/consent"  # optional; defaults to the path of consent_url

# [oauth21.clients.claude_desktop]
# client_id = "claude-desktop"
# client_name = "Claude Desktop"
# redirect_uris = ["http://127.0.0.1:8765/callback"]

# Client ID Metadata Documents (opt-in): accept HTTPS URL client_ids that are
# not registered above by fetching their metadata document. Requires
# [oauth21].enabled = true. See "Client ID Metadata Documents" below.
[oauth21.cimd]
enabled = false                        # off by default
max_body_bytes = 16384                 # 1024–65536
timeout_ms = 5000                      # 500–30000, and at most server.request_timeout
cache_ttl = "5m"                       # 1s–24h; also caps Cache-Control max-age
max_cache_entries = 256                # 1–4096
allowed_hosts = []                     # empty: any public host not in blocked_hosts
blocked_hosts = []                     # always wins over allowed_hosts

# ─── Grants ───────────────────────────────────────────────────────
# authorization_code and refresh_token are always served. The direct
# ID-token grant is opt-in and also gates the POST /nonce route.
[grants]
id_token = false                       # serve the direct ID-token assertion grant (default off)
nonce_ttl = "10m"                      # how long a minted nonce stays claimable
max_assertion_lifetime = "1h"          # ceiling on an accepted provider ID token's remaining life

# ─── Key management ───────────────────────────────────────────────
[key_manager]
adapter = "local"                      # "local" or "kms"; no default (the admin role can omit it)

# Local key signing: load a PEM private key from disk
[key_manager.local]
private_key_path = "./keys/signing-key.pem"
algorithm = "ES384"                    # "ES384" (P-384) or "EdDSA" (Ed25519)
kid = "key-1"                          # key ID for JWT kid header

# AWS KMS: sign with a KMS asymmetric key
[key_manager.kms]
key_id = "arn:aws:kms:us-east-1:123456789:key/abcd-1234"
algorithm = "ES384"                    # JWS signing algorithm (ECC_NIST_P384)
kid = "key-2024-01"

# Optional extra public keys published at /keys for verification only (never used to sign).
# Up to 8 keys, each with a unique kid. RSA keys must be between 2048 and 4096 bits.
# See the "Rotate signing keys" guide for step-by-step instructions.
# [key_manager.verification_keys.previous]
# kid = "key-0"
# algorithm = "EdDSA"                          # any algorithm supported by the local or KMS adapter
# public_key_path = "./keys/previous.pub.pem"  # public-key PEM ("BEGIN PUBLIC KEY"), max 16 KiB

# ─── User and session storage ─────────────────────────────────────
[repository]
adapter = "dynamodb"                   # "dynamodb", "postgres", or "sqlite"; required, no default

[repository.dynamodb]
table_name = "oidc-exchange"
region = "us-east-1"                   # optional, uses SDK default if omitted

[repository.postgres]
url = "postgres://user:pass@localhost:5432/oidc_exchange"
max_connections = 5
run_migrations = true                  # run schema migrations at startup (default true)

[repository.sqlite]
path = "./data/oidc-exchange.db"

# ─── Session-only storage (optional) ──────────────────────────────
# If set, session/refresh-token operations use this backend instead of
# the main repository. Useful for pairing a relational user store with
# a fast session store.
[session_repository]
adapter = "valkey"                     # "valkey" or "lmdb" (or a [repository] store)
cleanup_interval = "1h"                # how often expired sessions/retirement records are swept

[session_repository.valkey]
url = "redis://localhost:6379"
key_prefix = "oidc:"

[session_repository.lmdb]
path = "./lmdb"
max_size_mb = 64

# ─── Audit logging ────────────────────────────────────────────────
[audit]
adapter = "stdout"                     # "noop", "stdout", "stderr", "auto", or "sqs" (default: stdout)
# Best-effort events below this severity are not dispatched. Shipped security events use
# the mandatory channel, which no threshold suppresses.
emit_threshold = "info"
# Best-effort sink-failure policy threshold (RFC 5424 severities).
blocking_threshold = "warning"
# Mandatory security-event sink failures: "observe" logs degradation; "enforce" fails the operation.
durability = "observe"

# ─── Public-route rate limiting ───────────────────────────────────
[rate_limit]
enabled = true
store = "in_process"                   # "in_process" or "none"
window = "1m"
per_ip = 60
per_ip_failures = 10                    # failed sign-ins and refreshes, and requests at once; 0 disables it
per_subject = 10
per_provider = 600
max_concurrent_requests = 256
max_entries = 10000

# SQS adapter: send audit events to an SQS queue (e.g., for a Firehose to S3/Iceberg pipeline)
[audit.sqs]
queue_url = "https://sqs.us-east-1.amazonaws.com/123456789/audit-queue"
region = "us-east-1"                   # optional, uses SDK default if omitted

# ─── User sync (webhook) ──────────────────────────────────────────
[user_sync]
enabled = false                        # set to true to enable
adapter = "webhook"                    # "webhook" (omit it, or set enabled = false, for no sync)

[user_sync.webhook]
url = "https://internal-api.example.com/user-events"
secret = "${SYNC_WEBHOOK_SECRET}"      # HMAC-SHA256 signing secret
timeout = "5s"
retries = 2

# ─── Telemetry (logging and exporters) ────────────────────────────
# Structured JSON logs always go to stdout. "otlp", "xray", and "prometheus"
# are accepted in config as placeholders, but currently log a warning and fall
# back to stdout JSON logs.
[telemetry]
enabled = false
exporter = "stdout"                    # "stdout", "none", "otlp", "xray", or "prometheus"
# endpoint = "https://otel.example.com:4317"  # HTTPS collector endpoint (for future OTLP export)
# service_name = "oidc-exchange"
# sample_rate = 1.0                    # 0.0 to 1.0
# protocol = "grpc"                    # "grpc" or "http"

# ─── Internal admin API ───────────────────────────────────────────
[internal_api]
enabled = true                         # serves /internal/* on the dedicated admin listener
host = "127.0.0.1"                     # admin listener bind address (loopback by default)
port = 8081
# Authentication mechanisms, tried in the order given.
# Values: "operator_token", "mtls", "shared_secret". The legacy singular
# `auth_method` key is still accepted and read as a one-element list.
auth_methods = ["operator_token"]
# Shared secret for the "shared_secret" compatibility mechanism. While that
# mechanism is enabled it must be at least 32 bytes, non-empty is not enough.
shared_secret = "${INTERNAL_API_SECRET}"

# "operator_token" mechanism: operator JWTs are verified against THIS
# service's own key manager ([key_manager]) and require a real (non-noop)
# adapter plus a non-empty [server].issuer.
token_audience = "internal"            # aud an operator token must carry; must differ from [token].audience
required_claim = "role"                # claim name a verified operator token must carry
required_value = "${OPERATOR_ROLE_VALUE}"  # value required_claim must carry

# Failed-authentication throttle, keyed by peer address on the admin listener:
max_auth_failures = 5                  # failed attempts one peer may spend...
auth_failure_window = "1m"             # ...per this window before lockout
auth_lockout = "5m"                    # how long a locked-out peer stays denied

# How long cached dashboard counts (active sessions) may be served before a
# re-scan; consumed by the DynamoDB adapter only. Valid range: 1s–3600s.
stats_cache_ttl = "60s"

# "mtls" mechanism: the client-certificate subject is asserted by the
# TLS-terminating proxy via this header. Trustworthy only while the admin
# listener is unreachable except through that proxy (which must also strip
# client-supplied copies of the header); a startup warning fires when this
# mechanism is enabled on a non-loopback listener.
[internal_api.mtls]
subject_header = "x-client-cert-subject"

# ─── Identity providers ───────────────────────────────────────────
# Each [providers.<name>] block registers a provider. The name is used
# in POST /token requests as the "provider" field.

[providers.google]
adapter = "oidc"
issuer = "https://accounts.google.com"
client_id = "${GOOGLE_CLIENT_ID}"
client_secret = "${GOOGLE_CLIENT_SECRET}"
scopes = ["openid", "email", "profile"]
# Extra origins Google's discovery document may name beyond accounts.google.com:
# token/revocation endpoints on oauth2.googleapis.com, JWKS on www.googleapis.com.
# Each entry is a bare https origin; defaults to empty (issuer's origin only).
endpoint_origins = ["https://oauth2.googleapis.com", "https://www.googleapis.com"]
# Endpoints are discovered from the issuer unless set explicitly (https only):
# authorization_endpoint = "https://accounts.google.com/o/oauth2/v2/auth"
# token_endpoint, jwks_uri, revocation_endpoint

[providers.apple]
adapter = "apple"
client_id = "com.example.app"
team_id = "${APPLE_TEAM_ID}"
key_id = "${APPLE_KEY_ID}"
private_key_path = "/secrets/apple.p8"

# atproto is a planned provider; see .specs/changes/2026-06-24-add_atproto_provider.md
```

## Environment variable overrides

Override a configuration value with an environment variable. Separate the prefix, section, and key with two underscores:

```
OIDC_EXCHANGE__{section}__{key}=value
```

Examples:

| Environment variable | Config path | Effect |
|---|---|---|
| `OIDC_EXCHANGE__SERVER__PORT=9090` | `server.port` | Change listen port |
| `OIDC_EXCHANGE__REGISTRATION__MODE=existing_users_only` | `registration.mode` | Restrict registration |
| `OIDC_EXCHANGE__TOKEN__ACCESS_TOKEN_TTL=5m` | `token.access_token_ttl` | Shorten token lifetime |
| `OIDC_EXCHANGE__TELEMETRY__ENABLED=true` | `telemetry.enabled` | Enable telemetry |
| `OIDC_EXCHANGE__REPOSITORY__ADAPTER=postgres` | `repository.adapter` | Select the user and session store |

## Adapter selection errors

`key_manager.adapter` and `repository.adapter` have no default. Every deployment needs `repository.adapter`. Every deployment needs `key_manager.adapter` too, except one with the `admin` role that does not use the `operator_token` authentication method. If no config file or environment variable sets one that the server needs, the server refuses to start, and `oidc-exchange config check` fails, with an error that names the key, the environment variable that sets it, and the accepted values:

```
repository.adapter is not set: no config file or environment variable gave it a value. Set `adapter` under [repository], or the OIDC_EXCHANGE__REPOSITORY__ADAPTER environment variable, to one of "dynamodb", "postgres", "sqlite". ...
```

An adapter that is selected without the table that configures it stops the server before it opens a store or makes a network call, and fails `oidc-exchange config check` with the same error:

```
repository.adapter is 'dynamodb' but [repository.dynamodb] section is missing
```

The same check covers `session_repository.adapter` (`[session_repository.valkey]`, `[session_repository.lmdb]`, or the `[repository.*]` table of a store it shares), `key_manager.adapter` (`[key_manager.local]`, `[key_manager.kms]`), `audit.adapter = "sqs"` (`[audit.sqs]`) and, on the `admin` and `all` roles with user sync enabled, `user_sync.adapter = "webhook"` (`[user_sync.webhook]`).

A value that the setting does not accept fails at load, and in `oidc-exchange config check`, with the key, the value, the accepted values, and where the value came from: a config file, the TOML passed to a language binding, an environment variable, or a `${VAR}` placeholder:

```
repository.adapter: "oidc" is not an accepted value; expected one of "dynamodb", "postgres", "sqlite" (value set by the OIDC_EXCHANGE__REPOSITORY__ADAPTER environment variable)
```

The error shows the value only if you wrote it directly and it looks like an adapter name. A value that came through a `${VAR}` placeholder is never shown, and any other value that does not look like a name is reported by its length, so that a secret does not reach the logs. The same rules apply to `session_repository.adapter`, `user_sync.adapter`, `audit.adapter`, `rate_limit.store`, `telemetry.exporter`, and `providers.<name>.adapter`.

The check also covers the settings of each `oidc` provider, such as a missing `client_id`, on the roles that exchange tokens. An `apple` provider is checked only when the server starts, because checking it means reading its key file.

Errors about other settings quote a value you wrote directly, so you can find it, with these exceptions:

- The secret settings `internal_api.shared_secret`, `user_sync.webhook.secret`, `repository.postgres.url` and `session_repository.valkey.url` are never quoted. If one is not a string (for example, a secret written in a file without quotes), the error says so without the value.
- A URL that an error quotes has any `user:password@` before its host replaced with `(credentials not shown)@`, and its query string replaced with `?(query not shown)`.
- A file that is not valid TOML is reported by its line and column, without the line itself, because the line may hold a secret:

  ```
  config TOML is invalid: config file /app/config/production.toml does not parse at line 12, column 31: invalid basic string, expected `"` (the line is not shown, since it may hold a secret)
  ```

An environment variable whose value looks like a number or a boolean is read as one. The secret settings above and a provider's `client_secret` are the exception: they keep the variable's text, so a secret made only of digits can be set through its `OIDC_EXCHANGE__…` variable.

The summary that `oidc-exchange config check` prints on success shows `<redacted>` in place of these secret settings and of a provider's `client_secret`.

The server prints a startup error on stderr as `Error: ` followed by the message, and exits with a non-zero status. The language bindings raise an error with the same message.

## Secret placeholder syntax

At startup, the service replaces `${VAR_NAME}` with the corresponding environment variable. This keeps secret values out of configuration files:

```toml
[providers.google]
client_id = "${GOOGLE_CLIENT_ID}"
client_secret = "${GOOGLE_CLIENT_SECRET}"
```

At startup, if `GOOGLE_CLIENT_ID` is set to `123456.apps.googleusercontent.com`, the config value becomes that string. If the environment variable is not set, the service fails to start with a configuration error.

Validate your configuration before starting the service with `oidc-exchange config check`. It runs the same parser and validator as startup without opening databases or making network calls, and it redacts secrets in its output. It reports missing inputs (such as unresolved `${VAR}` placeholders) separately from invalid values.

Choose one of three forms:

- `oidc-exchange config check path/to/config.toml` merges that single file onto the built-in defaults and ignores environment variables and overlays. Pass a complete deployment file.
- `oidc-exchange config check --dir <config-dir>` loads `default.toml`, the optional `{OIDC_EXCHANGE_ENV}.toml` overlay, and `OIDC_EXCHANGE__*` environment overrides, just like the server.
- `oidc-exchange config check --file <path>` loads one file plus `OIDC_EXCHANGE__*` environment overrides, just like the Node.js, Lambda, and Python bindings.

## Duration limits

Durations are written as `<integer><s|m|h|d>`. Every duration setting is capped at 1000 years (`"365000d"`); a longer value, such as `refresh_token_ttl = "9999999d"`, is rejected at load with an error naming the field. Expiry times are calculated as the current time plus the configured duration, in a timestamp type that ends at year 9999, so an unbounded value could not be represented. Some settings have tighter limits of their own, noted where they are described (for example `refresh_rotation_grace` at 60 seconds).

## Defaults

| Setting | Default |
|---|---|
| `server.host` | `0.0.0.0` |
| `server.port` | `8080` |
| `server.role` | `exchange` |
| `server.issuer`, `token.audience` | `https://auth.example.com` / `https://api.example.com` (deployment placeholders; replace before production) |
| `registration.mode` | `open` |
| `registration.domain_allowlist` | none (all domains allowed) |
| `token.access_token_ttl` | `15m` |
| `token.refresh_token_ttl` | `30d` |
| `token.refresh_rotation` / `refresh_rotation_grace` / `refresh_reuse_retention` | `true` / `10s` / `24h` |
| `oauth21.resources` | `{}` (none; per-resource TTLs inherit `token.access_token_ttl` / `token.refresh_token_ttl`) |
| `grants.id_token` / `nonce_ttl` / `max_assertion_lifetime` | `false` / `10m` / `1h` |
| `oauth21.enabled` / `tx_ttl` / `auth_code_ttl` / `consent_cookie_name` | `false` / `10m` / `60s` / `oidc_exchange_oauth_tx` |
| `oauth21.issuer` / `consent_cookie_path` | unset (`server.issuer` / the URL path of `oauth21.consent_url`) |
| `oauth21.clients` | `{}` (none) |
| `oauth21.cimd.enabled` | `false` |
| `oauth21.cimd.max_body_bytes` / `timeout_ms` | `16384` / `5000` |
| `oauth21.cimd.cache_ttl` / `max_cache_entries` | `5m` / `256` |
| `oauth21.cimd.allowed_hosts` / `blocked_hosts` | `[]` / `[]` |
| `server.request_timeout` / `max_request_body_bytes` | `30s` / `2097152` (2 MiB) |
| `session_repository.cleanup_interval` | `1h` |
| `key_manager.adapter`, `repository.adapter` | none (set the ones your role needs) |
| `repository.postgres.max_connections` / `run_migrations` | `5` / `true` |
| `session_repository.adapter` | none (sessions use the `repository.adapter` store) |
| `session_repository.valkey.key_prefix` | `"oidc:"` |
| `session_repository.lmdb.max_size_mb` | `256` |
| `telemetry.enabled` | `false` |
| `telemetry.exporter` | `none` |
| `telemetry.sample_rate` | unset (`1.0` when configured) |
| `audit.adapter` | `stdout` |
| `audit.durability` | `observe` |
| `audit.emit_threshold` | `info` |
| `rate_limit.enabled` / `store` / `window` | `true` / `in_process` / `1m` |
| `rate_limit.per_ip` / `per_ip_failures` / `per_subject` / `per_provider` | `60` / `10` / `10` / `600` |
| `rate_limit.max_concurrent_requests` / `max_entries` | `256` / `10000` |
| `server.trusted_proxies` / `trusted_proxy_hops` | `[]` / `1` |
| `session.location.*_header` / `trust_headers_from_any_peer` | `""` / `false` |
| `audit.blocking_threshold` | `warning` |
| `providers.<name>.endpoint_origins` | none; the provider is pinned to its issuer's origin (plus the origins of explicitly configured endpoints) |
| `user_sync.enabled` | `false` |
| `user_sync.webhook.timeout` / `retries` | `5s` / `2` |
| `internal_api.enabled` | `false` |
| `internal_api.host` / `.port` | `127.0.0.1:8081` |
| `internal_api.auth_methods` | none (empty; must be set explicitly when the internal API is served, or startup fails) |
| `internal_api.token_audience` | `"internal"` |
| `internal_api.required_claim` / `.required_value` | `"role"` / `"admin"` |
| `internal_api.mtls.subject_header` | `"x-client-cert-subject"` |
| `internal_api.max_auth_failures` | `5` |
| `internal_api.auth_failure_window` | `"1m"` |
| `internal_api.auth_lockout` | `"5m"` |
| `internal_api.stats_cache_ttl` | `"60s"` |

## Upgrading: `server.role` defaults to `exchange`

Releases before 0.3.0 defaulted `server.role` to `all`, which mounted the internal admin API on the same process as `/token` whenever `internal_api.enabled = true` was set. The default is now `exchange`, which serves only the public token endpoints. Exposing the admin API requires an explicit choice in configuration.

If your deployment needs both public and internal endpoints on one process, set `role = "all"`:

```toml
[server]
role = "all"     # public endpoints + internal admin API on this process
```

Splitting the roles is safer: keep `role = "exchange"` (or omit `role`) on internet-facing instances, and run a separate process with `role = "admin"` and `internal_api.enabled = true` on your private network. An `exchange` process never mounts `/internal/*`, even if `internal_api.enabled = true` is left in its config file.

## OAuth 2.1 resource profiles

`[token].audience` is the first-party profile: every session created by `POST /token` exchange
is bound to it. `[oauth21.resources.<name>]` declares additional named audiences for OAuth 2.1
resource servers (for example a remote MCP server). With no profiles configured, only the
first-party profile exists.

```toml
[oauth21.resources.mcp]
uri = "https://mcp.example.com"
access_token_ttl = "15m"   # optional; falls back to [token].access_token_ttl
refresh_token_ttl = "30d"  # optional; falls back to [token].refresh_token_ttl
scopes = ["mcp:read", "mcp:write"]
```

| Key | Rules |
|---|---|
| `<name>` | 1–64 ASCII characters from `[A-Za-z0-9_-]` |
| `uri` | Required. Canonical RFC 8707 resource URI: absolute `https` URL with a host; no userinfo, query, or fragment; ASCII, at most 2048 bytes; lowercase scheme and host (internationalized hosts in `xn--` form); no explicit `:443`; no `.` or `..` path segments |
| `access_token_ttl`, `refresh_token_ttl` | Optional durations; strictly positive when set |
| `scopes` | Allowed RFC 6749 scope tokens (1–128 printable ASCII characters, no space, `"`, or `\`); unique; at most 64. Default `[]` |

The `uri` is never normalized. It is matched byte-for-byte against `resource` parameters and
stamped verbatim as the single `aud` claim, so a trailing slash is significant: configure the
exact string your resource server expects. A non-canonical spelling fails at load rather than
being rewritten.

Audiences must not collide. Startup fails with a configuration error if two profiles share a
`uri`, if any `uri` equals `token.audience`, or (when the internal API accepts
`operator_token`) if any `uri` equals `internal_api.token_audience`.

Each session family stays bound to its audience for life; a refresh cannot switch it (see
[POST /token (refresh)](/guides/api-reference/#post-token-refresh)). `scopes` is a live
ceiling: removing a scope here stops it appearing in access tokens from the next refresh,
without changing stored sessions. Removing a whole profile makes refreshes of sessions bound to
it fail with `invalid_target`.

## OAuth 2.1 Authorization Server

Setting `[oauth21].enabled = true` turns oidc-exchange into an OAuth 2.1 Authorization Server
for public clients such as MCP clients, pre-registered or (with
[`[oauth21.cimd]`](#client-id-metadata-documents)) identified by a metadata document URL. It serves
`GET /.well-known/oauth-authorization-server`, `GET /authorize`, and `GET /callback`, and the
OAuth 2.1 `authorization_code` grant at `POST /token`. User sign-in is federated to one
configured provider, and the consent decision is delegated to your application through
`/internal/oauth/transactions/*` (see [OAuth 2.1 consent](/guides/api-reference/#oauth-21-consent)).
Clients get tokens for the audiences declared under
[`[oauth21.resources.<name>]`](#oauth-21-resource-profiles). With `enabled = false` none of these
routes exist and none of the checks below run.

```toml
[oauth21]
enabled = true
issuer = "https://auth.example.com"                         # optional; defaults to server.issuer
upstream_provider = "google"
upstream_redirect_uri = "https://auth.example.com/callback"
consent_url = "https://auth.example.com/oauth/consent"
tx_ttl = "10m"
auth_code_ttl = "60s"
consent_cookie_name = "oidc_exchange_oauth_tx"
consent_cookie_path = "/oauth/consent"                      # optional

[oauth21.clients.claude_desktop]
client_id = "claude-desktop"
client_name = "Claude Desktop"
client_uri = "https://claude.ai"                            # optional
logo_uri = "https://claude.ai/icon.png"                     # optional
redirect_uris = ["http://127.0.0.1:8765/callback"]
token_endpoint_auth_method = "none"                         # default; the only value
```

| Key | Rules |
|---|---|
| `enabled` | Default `false` |
| `issuer` | Optional `https` URL, no query or fragment. The **effective issuer** is this value, or `server.issuer` when unset, with trailing `/` removed. It appears in the metadata, in the RFC 9207 `iss` redirect parameter, and as `iss` in OAuth client access tokens; first-party tokens and `/.well-known/openid-configuration` keep `server.issuer`. The public router must be reachable at `<effective issuer>/authorize`, `/token`, `/revoke`, and `/keys`. |
| `upstream_provider` | Required. Name of a `[providers.<name>]` block with `adapter = "oidc"` (Apple is not supported, because it needs `form_post` responses) |
| `upstream_redirect_uri` | Required. `https` URL, no fragment, registered with the upstream provider and routed to this service's `GET /callback` (typically `<effective issuer>/callback`) |
| `consent_url` | Required. `https` URL of your consent page, no query or fragment. `/callback` redirects the browser to `consent_url?tx=<txId>` |
| `tx_ttl` | Default `10m`; at most `1h`. Lifetime of a pending authorization, reset when the user reaches the consent page, and the consent cookie's `Max-Age` |
| `auth_code_ttl` | Default `60s`; at most `10m`. How long an issued authorization code can be redeemed |
| `consent_cookie_name` | Default `oidc_exchange_oauth_tx`. RFC 6265 cookie-name token, 1–64 ASCII characters |
| `consent_cookie_path` | Optional `Path` for the consent cookie; defaults to the path of `consent_url`. Starts with `/`, 1–256 printable ASCII characters excluding `;`, `?`, `#`, and `\`, with no `.` or `..` segments. Emitted verbatim. Set it when the code that reads the cookie lives on a sibling or parent path of the consent page, for example `/oauth` for a consent page at `/oauth/consent` and an API at `/oauth/api/*` |

Each `[oauth21.clients.<name>]` entry registers one public PKCE client:

| Key | Rules |
|---|---|
| `client_id` | Required, non-empty, unique across all clients |
| `client_name` | Required, non-empty; shown to your consent page |
| `client_uri`, `logo_uri` | Optional `https` URLs, shown to your consent page |
| `redirect_uris` | Required, non-empty, no duplicates. Each is an absolute URI of at most 2048 bytes with no fragment or userinfo, and one of: `https://` with a host; loopback `http://localhost`, `http://127.0.0.1`, or `http://[::1]` with any port and path; or a private-use scheme such as `com.example.app:/callback`. Other `http://` URIs and `javascript:`, `data:`, `vbscript:`, `blob:`, and `file:` are rejected. |
| `token_endpoint_auth_method` | `none` (the default and only value) |

`/authorize` compares `redirect_uri` to these entries byte for byte, with no wildcards and no
normalization, so register the exact strings your client sends, including any loopback port.

When `enabled = true`, startup also requires at least one `[oauth21.resources.<name>]` profile,
and, on processes that serve the public routes, an `authorization_endpoint` for the upstream
provider: either set it in the provider block or let discovery find it (a discovered endpoint is
pinned to the provider's `endpoint_origins` like its other endpoints). Startup logs a warning
when no clients are configured (unless `[oauth21.cimd]` is enabled), and when an `admin` or `all` role runs with
`internal_api.enabled = false`, because the consent routes are then not mounted.

The consent cookie is host-only (`HttpOnly; Secure; SameSite=Lax`, no `Domain`), so serve
`/callback` and your consent page on the same host, for example behind one reverse proxy. In a
split deployment the `exchange` process serves the public routes and the `admin` process serves
the consent routes; both need the same `[oauth21]` and `[oauth21.resources.*]` configuration.

### Client ID Metadata Documents

MCP clients increasingly identify themselves with an HTTPS URL as their `client_id`, such as
`https://claude.ai/oauth/client-metadata.json`, instead of being registered in advance. The URL
serves a JSON metadata document (`draft-ietf-oauth-client-id-metadata-document`) listing the
client's name and redirect URIs. With `[oauth21.cimd].enabled = true`, `/authorize` fetches and
validates that document for any `client_id` that is not a configured `[oauth21.clients.*]`
entry and contains `://`, and the metadata endpoint advertises
`client_id_metadata_document_supported: true`. It is off by default.

```toml
[oauth21.cimd]
enabled = true
max_body_bytes = 16384
timeout_ms = 5000
cache_ttl = "5m"
max_cache_entries = 256
allowed_hosts = ["claude.ai", "*.example.com"]
blocked_hosts = ["admin.example.com"]
```

| Key | Rules |
|---|---|
| `enabled` | Default `false`. Requires `[oauth21].enabled = true`; enabling CIMD without it fails startup |
| `max_body_bytes` | Default `16384`; `1024`–`65536`. Hard cap on the metadata document body, enforced while streaming |
| `timeout_ms` | Default `5000`; `500`–`30000`. One budget for the whole fetch: queueing, DNS, connect, TLS, headers, and body. When `enabled = true` it must not exceed `server.request_timeout`, or startup fails |
| `cache_ttl` | Default `5m`; `1s`–`24h`. How long a validated document is cached. A shorter `Cache-Control: max-age` is honoured; `no-store`, `no-cache`, `private`, and `max-age=0` skip the cache. Failed fetches are never cached |
| `max_cache_entries` | Default `256`; `1`–`4096`. Cached documents per process; expired entries are evicted first, then the least recently used |
| `allowed_hosts` | Default `[]`, at most 256 entries. Empty admits any public host not in `blocked_hosts`; otherwise only matching hosts are fetched |
| `blocked_hosts` | Default `[]`, at most 256 entries. Checked first, so a match always refuses the client, even if `allowed_hosts` also matches |

Host patterns are ASCII DNS names with no scheme, path, query, userinfo, IP literal, or
whitespace, at most 256 bytes. They are lowercased and a trailing `.` is dropped at load:

- **Exact host:** `claude.ai`. In `allowed_hosts` it admits port `443` only; in
  `blocked_hosts` it blocks the host on every port.
- **Wildcard:** `*.example.com` matches any subdomain (`app.example.com`,
  `a.b.example.com`) but never `example.com` itself. At least two labels must follow `*.`
  (`*.com` is rejected), and a wildcard cannot carry a port. Port handling is the same as an
  exact host.
- **Host and port:** `staging.example.com:8443` matches that host on that port only;
  `claude.ai:443` matches port `443` only.

A typical policy allows a domain and carves out a sensitive host beneath it: allow
`*.corp.example`, block `admin.corp.example`.

A CIMD `client_id` must be a lowercase `https://` URL with a path other than `/`, no query,
fragment, userinfo, percent-encoded host, or `.`/`..` segments, and at most 2048 bytes. The
document's `client_id` must equal that URL exactly, its `redirect_uris` follow the same rules as
static clients (at most 32), and it must be a public client: `token_endpoint_auth_method`
omitted or `"none"`, and no `client_secret`. At `/authorize`, `redirect_uri` must equal a
listed entry byte for byte, except that a registered `http://127.0.0.1` or `http://[::1]`
redirect URI matches on any port (RFC 8252 §7.3). `http://localhost` still needs the exact port.

Static `[oauth21.clients.*]` entries always win: a configured `client_id` is never fetched,
even if it is an HTTPS URL, so you can pin a CIMD client's metadata yourself. Every CIMD
refusal returns a direct `400 invalid_client` (no redirect) and emits a `cimd_fetch_rejected`
audit event; see [`GET /authorize`](/guides/api-reference/#get-authorize). `POST /token` never
fetches metadata; it checks `client_id` and `redirect_uri` against the stored authorization code.

#### SSRF protections

Fetching a caller-supplied URL is a server-side request forgery (SSRF) risk, so CIMD fetches
use a dedicated HTTP client, separate from the one used for identity providers:

- **Private and reserved addresses are refused.** Loopback, RFC 1918, CGNAT, link-local
  (including the `169.254.169.254` cloud metadata address), multicast, documentation, and other
  special-use IPv4 ranges are blocked, and every IPv6 address outside global unicast
  `2000::/3`, plus special-use ranges inside it, is blocked. IPv4-mapped and NAT64 addresses
  are judged by the IPv4 address they embed. IP-literal hosts are checked the same way, in every
  spelling (`127.1`, `0x7f.0.0.1`, `2130706433`). `allowed_hosts` cannot override this list.
- **DNS is resolved once and pinned.** The client connects only to the addresses it has just
  checked, which closes the DNS-rebinding window. If any address in the answer is blocked, the
  whole fetch is refused. TLS still verifies the certificate against the original hostname.
- **No redirects and no proxies.** A `3xx` response is refused rather than followed, and
  `HTTP_PROXY`/`HTTPS_PROXY` are ignored for these requests, so a proxy cannot resolve a host
  on the service's behalf. Deployments that can reach the internet only through an egress
  proxy cannot use CIMD.
- **Bounded work.** Only `200 OK` with `Content-Type: application/json` is read; the body is
  capped at `max_body_bytes` without decompression; one `timeout_ms` budget covers the
  whole fetch; concurrent fetches of one URL share a single request; and at most 32 fetches run
  at once per process. `/authorize` is covered by the public per-IP rate limit, which bounds
  how many fetches one caller can trigger.
- **Nothing leaks back.** Callers always see the same `invalid_client` response. Response
  bodies and resolved IP addresses never appear in error messages, audit events, or logs
  (resolved addresses appear only in `debug` tracing).

A document's `client_name`, `client_uri`, and `logo_uri` are asserted by whoever controls the
URL. They are sanitised (`client_name` is cleaned and capped at 120 characters, and the URIs must
be `https://` or they are dropped), but not verified. Show the `client_id` host and the verified
`redirect_uri` next to them on your [consent page](/guides/api-reference/#oauth-21-consent), and
treat `logo_uri` as an untrusted URL (the service never fetches it).

## Trusted proxies and rate limiting

The server uses the connection peer as the client address by default. It reads
`X-Forwarded-For` only when that peer belongs to `server.trusted_proxies`; it then selects
`trusted_proxy_hops` entries from the **right** of the comma-separated chain. If the header
arrives as several lines, because a proxy added its own line, the lines are read in order as one
chain. Nothing to the left of the selected entry is read, so a client cannot change the result by
sending a long or many-entry header. This makes the address `forwarded`; direct peers are `peer`. A forwarding header from any other peer is
client-asserted and is never used as a rate-limit key or authorization input.

Where the peer address comes from depends on how you run the service:

| How you run it | Peer address |
|---|---|
| Server binary or container | The TCP connection |
| AWS Lambda behind API Gateway or a function URL (native binary or `@oidc-exchange/lambda`) | The source address that AWS reports |
| AWS Lambda behind an Application Load Balancer | None |
| `@oidc-exchange/node` | The `peerAddress` you pass with each request, or none |
| Python package | None |

Without a peer address, the service ignores `X-Forwarded-For`, and the limits per address do not
apply. Limit requests in front of the service instead.

On Lambda, the source address is whatever connected to AWS. If that is CloudFront or another proxy,
all its clients share one address until you list the proxy in `trusted_proxies`. With CloudFront in
front of API Gateway, also set `trusted_proxy_hops = 2`, because API Gateway adds CloudFront's own
address as the last entry. Check the `X-Forwarded-For` header your function receives first, and make
sure clients can reach the function only through your proxy.

Each address has two budgets per `window`:

- `per_ip` counts every request to `/token`, `/revoke`, `/nonce`, `/authorize`, and `/callback`.
- `per_ip_failures` counts only requests that fail authentication, such as a bad code or an
  expired refresh token. An address that spends it gets `429 slow_down` on all of those routes,
  including for valid requests, until the window that began with its first failure ends.
  A request that is still running holds one unit of this budget until it ends, so that requests
  sent at the same moment cannot fail more often than the budget allows. One address can
  therefore run at most `per_ip_failures` of these requests at once, less the failures already
  counted in the window. A request beyond that gets `429 slow_down` with `Retry-After: 1`,
  whether or not it is valid, and is not counted as a failure.

If your application's backend calls the service for its users, all of them share the backend's
address and both budgets. A few failed requests could then block sign-in and token refresh for
everyone until the window ends, and no more than `per_ip_failures` of their requests run at the
same moment. Raise both values to suit your traffic, or set
`per_ip_failures = 0` and limit failed sign-ins in your application. Setting `per_ip = 0` as well
turns off both limits per address.

## Session location

`GET /internal/users/{id}/sessions` lists a user's live sessions (one per refresh-token family,
newest first, at most 50) with an opaque stable `id` and an optional `location`
(`city`, `region`, `country`). The service fills it from the request headers named under
`[session.location]`. Nothing is read by default, and no provider name appears in the code: header names are configuration.
Values are percent-decoded, stripped of control characters, trimmed, and capped at 80
characters per part.

Headers are honoured only when the request's peer is in `server.trusted_proxies`. When
`ip_header` is also named and holds a valid address (a trailing `:port` and IPv6 brackets are
stripped), that address is recorded as `reported` and, because the peer is trusted, may key
the per-IP throttle; it wins over `X-Forwarded-For`.

Platforms whose peer address is not a stable, listable CIDR (Lambda behind an API gateway)
can set `trust_headers_from_any_peer = true`. This states a fact the service cannot verify:
the origin is unreachable except through the proxy that sets these headers, which must strip
or overwrite any client-supplied copies. An address accepted this way is recorded as
`asserted` and is never a rate-limit key. The setting is rejected at load when no header is
named.

Where the service has no peer address (see the table above), only `trust_headers_from_any_peer`
makes it read these headers.

The shipped in-process limiter is per process. Use an API gateway, WAF, or other edge control
for a global limit across replicas or Lambda execution environments.
