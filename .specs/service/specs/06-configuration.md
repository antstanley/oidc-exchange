# Configuration

**Status:** Implemented · **Date:** 2026-12-04 · **Owner:** Ant Stanley · **Scope:** crates/core/src/config.rs, crates/server/src/bootstrap.rs, config/

One TOML file drives the whole service. `RawConfig` mirrors the merged TOML input; `AppConfig`
is the resolved configuration held by the service. Every entry point that constructs a running
service uses the same resolver, so a configuration that cannot be validated never reaches a
request path.

## Loading order

Configuration reaches a running service through exactly one pipeline. An entry point chooses
which *sources* it layers; everything after the merge is the shared resolve, which every entry
point calls and none can bypass.

Sources, lowest precedence first:

1. `config/default.toml` — compiled-in defaults (committed; see below).
2. `config/{OIDC_EXCHANGE_ENV}.toml` — deep-merged overlay when `OIDC_EXCHANGE_ENV` is set
   (e.g. `production`, `sqlite-only`); tables merge recursively, scalars and arrays replace.
   File-backed entry points only. An overlay file that does not exist is skipped without an
   error, as is a missing `config/default.toml`; the skipped overlay is recorded as a load
   warning naming the file looked for (see [Load warnings](#load-warnings)). It stays a
   warning because some deployments set `OIDC_EXCHANGE_ENV` only as a label and configure
   through environment variables.
3. `OIDC_EXCHANGE__{section}__{key}` environment variables — structural overrides reaching
   every config path, including map-valued sections. A double underscore separates path
   segments and each segment is lowercased; a single underscore stays inside its segment
   (`…__MY_IDP__…` targets `providers.my_idp`), so keys whose names themselves contain `__`
   cannot be addressed from the environment.

The shared resolve then runs over the merged tree, for every entry point:

4. `${VAR_NAME}` placeholders anywhere in the merged config are resolved from the environment
   (see [Placeholder resolution](#placeholder-resolution)).
5. The merged tree is deserialized as `RawConfig`, merged onto the committed defaults, and
   narrowed by `AppConfig::resolve` into the typed configuration the service runs on; any value
   outside its closed domain is rejected (see [Validation at load](#validation-at-load)) and a
   failure aborts before any adapter or router is built.

Steps 4 and 5 are one function. Deserializing the merged tree yields only the raw config; the
resolve alone produces the `AppConfig` the runtime consumes, so a code path that skipped
resolution has nothing to hand `build_service`. The deserialization also collects every key no
setting reads (see [Load warnings](#load-warnings)).

## Load warnings

Some findings do not refuse a config but are probably not what the operator meant. The loader
returns them as data, `AppConfig::load_warnings` (a list of `ConfigWarning`), rather than
printing them, because the bindings share the loader and have no stderr convention of their
own. A warning names keys, files and sources, never a configured value.

| Warning | When |
| --- | --- |
| `MissingOverlay` | `OIDC_EXCHANGE_ENV` is set and non-empty, and neither `config/{env}` nor `config/{env}.toml` exists (the two names `File::with_name` tries). Names the value and the absolute path of `config/{env}.toml`. File-backed `--dir` layering only. |
| `UnknownKey` | A key, at any depth, that no field of `RawConfig` reads, collected with `serde_ignored` while the merged tree is deserialized. Names the key's full path (`repository.sqlite.pth`, `[i]` for an array index) and every source that set a value at or under it: `config file <path>`, `the supplied config TOML`, or `the OIDC_EXCHANGE__… environment variable` as spelt in the environment. The bare `config check <path>` names the file it read. |

Keys that a map-typed section collects are read, so they are never reported: provider names and
every key of a provider table (flattened into `extra`), `token.custom_claims`, and the names of
`oauth21.resources`, `oauth21.clients` and `key_manager.verification_keys` entries. A misspelt
key inside one of those tables is therefore not detected. The `auth_method` alias of
`internal_api.auth_methods` is read. The committed defaults contain no unknown key, so every
reported key came from an operator source; a test holds `config/default.toml` and every config
under `examples/` to the same rule.

Warnings are reported in two places, each once:

- `config check` prints each one on stderr as `warning: <message>`, after the resolve and before
  the summary or the required-adapter error.
- `build_service` logs each one at `WARN` through the installed `tracing` subscriber before it
  builds anything, so the standalone server, Lambda and every FFI embedder report them at
  start-up, next to any error they explain.

A load that fails returns its error alone; warnings are reported for a config that resolves.

## Placeholder resolution

`${VAR_NAME}` in any string value, at any depth, is replaced with that environment variable's
value. Resolution is total and fail-closed: every placeholder either resolves to a real value
or aborts the load with a `ConfigError`. Literal placeholder text never reaches a running
service.

| Input | Outcome |
| --- | --- |
| `${NAME}`, `NAME` set to a non-empty value | replaced with the value |
| `${NAME}`, `NAME` unset | `ConfigError` naming `NAME` and the config path; the load produces no config |
| `${NAME}`, `NAME` set to the empty string | `ConfigError` naming `NAME`, worded to distinguish "set but empty" from "unset" |
| `${` with no closing `}` within 256 bytes | `ConfigError` naming the config path and the malformed placeholder |
| `${}` — empty name | `ConfigError` naming the config path |
| `$${` | the escape: rewritten to a literal `${`, never looked up in the environment |

An empty variable is rejected rather than substituted because the fields this idiom exists for
are the ones where an empty value means "no protection": an unpopulated secret-manager
reference is a plumbing failure, not an operator's intent. A value that is genuinely meant to
be empty is expressed by omitting the key (defaults apply) or by writing `""` in the TOML.

After resolution, no config value may still contain an unescaped `${`. This holds as a
post-condition on the resolved tree, so a value carrying placeholder text is a load failure
whatever assembled it.

Errors raised during resolution or validation name the environment variable and the config
path, never the resolved value (an adapter-selection error repeats a value only when it looks
like an adapter name and did not come through a placeholder; see
[Adapter selection errors](#adapter-selection-errors)). `internal_api.shared_secret` and `user_sync.webhook.secret`
stay redacted on every error and diagnostic path, exactly as they are in `Debug`.

## Configuration entry points

| Entry point | Sources layered | Code |
| --- | --- | --- |
| Standalone server (hyper) | 1 + 2 + 3 | `crates/server/src/main.rs` → `bootstrap::load_config` |
| Lambda runtime (same binary, `AWS_LAMBDA_RUNTIME_API` present) | 1 + 2 + 3 | `crates/server/src/main.rs` → `bootstrap::load_config` |
| `config check` subcommand | 1 + 2 + 3, a single named file, or a bare file with no environment sources | `crates/server/src/main.rs` |
| FFI inline TOML (`OidcExchange::new`) | the supplied document + 3 | `crates/ffi/src/lib.rs` → `bootstrap::parse_config` |
| FFI file (`OidcExchange::from_file`) | the named file + 3 | reads the file, then `new` |
| Node binding (napi) | via the FFI entry points | `bindings/nodejs/src/lib.rs` |
| Python binding (PyO3) | via the FFI entry points | `bindings/python/src/lib.rs` |
| `@oidc-exchange/lambda` handler | via the Node binding | `bindings/lambda/src/index.ts` |

Every row ends in the same resolve, so placeholder handling, override handling, and rejection
behaviour are identical across channels. The `OIDC_EXCHANGE_ENV` overlay is the one legitimate
difference: it applies only where the service selects its own files, and an FFI caller supplies
the whole document, so there is nothing to overlay it onto.

## Pre-flight check (`oidc-exchange config check`)

```
oidc-exchange config check [<path>] [--dir <config-dir>] [--file <path>]
```

`config check` layers the sources for the shape being checked — `--dir` (default `config/`) for
the server layering, `--file` for the single-document layering the bindings use — runs the same
resolve, and exits without constructing an adapter, binding a socket, or writing anything.
After the resolve it prints the [load warnings](#load-warnings) and runs the required-adapter
check `build_service` starts with (`bootstrap::check_required_adapters`; see
[Adapter selection errors](#adapter-selection-errors)), in all three forms, so a config that
sets no store, no key manager for a role that signs, or an adapter without the table that
configures it, fails the check rather than passing it and failing at startup. The same check
then runs the settings checks of every `oidc` provider on the roles that build providers
(`provider_config_to_oidc`: a missing `client_id`, a malformed `endpoint_origins`, conflicting
email-verification keys), in provider-name order. An `apple` provider is not checked: it reads
its key file as it is built. The check opens no store and makes no network call.
Exit `0` prints a summary of the resolved configuration with every secret-bearing field
rendered through its redacting `Debug`: `internal_api.shared_secret`,
`user_sync.webhook.secret`, `repository.postgres.url` and `session_repository.valkey.url` (a
connection string carries a password), and any key of a provider table whose name contains
`secret` or `password` or is `private_key` (so `client_secret`). An `HttpsUrl` (the webhook URL,
provider endpoints, the OAuth 2.1 URLs) is printed as an error quotes it, without `userinfo@` or
query string. `telemetry.endpoint` is printed as written. The summary does not repeat the load
warnings. Any `ConfigError` exits non-zero with the message the
server would have printed at startup, on stderr as `Error: <message>` (the error's `Display`
form, never its `Debug` form). It is the supported way to prove that a deployment's
environment satisfies its placeholders before the deployment happens.

A bare `config check <path>` instead checks the named file against the committed defaults
through the side-effect-free resolver, consulting no environment source at all — no overlays,
no `OIDC_EXCHANGE__` overrides, no `${VAR}` lookups. Use it to validate a fully materialized
deployment file in isolation.

## Committed default (`config/default.toml`)

```toml
[server]
host = "0.0.0.0"
port = 8080
issuer = "https://auth.example.com"
role = "all"
request_timeout = "30s"
trusted_proxies = []
trusted_proxy_hops = 1

[registration]
mode = "open"

[session.location]
city_header = ""
region_header = ""
country_header = ""
ip_header = ""
trust_headers_from_any_peer = false

[token]
access_token_ttl = "15m"
refresh_token_ttl = "30d"
audience = "https://api.example.com"
refresh_rotation = true
refresh_rotation_grace = "10s"
refresh_reuse_retention = "24h"

[session_repository]
cleanup_interval = "1h"

[audit]
adapter = "stdout"
blocking_threshold = "warning"
emit_threshold = "info"
durability = "observe"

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

[telemetry]
enabled = false
exporter = "none"

[oauth21]
enabled = false
tx_ttl = "10m"
auth_code_ttl = "60s"
consent_cookie_name = "oidc_exchange_oauth_tx"

[oauth21.cimd]
enabled = false
max_body_bytes = 16384
timeout_ms = 5000
cache_ttl = "5m"
max_cache_entries = 256
allowed_hosts = []
blocked_hosts = []
```

The default is deliberately minimal — no key manager, no repository, no providers — but it
is no longer silent: audit events go to stdout by default. `key_manager.adapter` and
`repository.adapter` have no default value at all: when no source sets them they stay unset,
and the server refuses to start with an error naming the key (see
[Adapter selection errors](#adapter-selection-errors)), rather than with a placeholder value
the operator never wrote. Its HTTPS issuer and audience are
deliberately documentation placeholders, not production identity values. A deployment must
replace them with its own non-empty values before it can issue tokens for its namespace. A
service that would sign tokens carrying `iss: ""` and `aud: ""` is not usefully runnable, and
empty values are not representable in `AppConfig`.

## Sections

### `[server]`

`host` (`0.0.0.0`), `port` (`8080`), `issuer` (**required** — the `iss` claim and discovery
issuer; an absolute `https` URL, no default), `role` (`all` | `exchange` | `admin`, default
`all`), `request_timeout` (humantime duration string like the token TTLs, default `"30s"`) —
the per-request timeout the server's timeout layer enforces — `max_request_body_bytes` (the request
body ceiling, default `2097152`, enforced by the server's body-limit layer and by every embedded
runtime before routing) and `base_path` (optional, default unset — a leading prefix such as `/prod`
stripped from incoming request paths at a segment boundary before routing; honored in server mode,
Lambda, and every embedded runtime, though it exists chiefly for API Gateway stages and mount
prefixes). `base_path` is normalised at config load: `""` and `"/"`
mean unset, one trailing `/` is trimmed, and a value that does not start with `/` is a startup
error. `trusted_proxies` (CIDR list, default empty) and `trusted_proxy_hops`
(default `1`, at most `16`) govern client-address resolution: the hop is counted from the
right of `X-Forwarded-For` (all of its lines, joined in wire order) only when the observed peer is
in `trusted_proxies`, and nothing to the left of the selected hop is read; with the default empty
list, forwarding headers are not trusted.

### `[registration]`

`mode` (`open` | `existing_users_only`, default `open`) is a closed domain: an unrecognised
value is a config-load error, never a silent selection of `open`. Optional `domain_allowlist`
contains exact or `*.domain` wildcard entries; entries are ASCII only.

### `[session.location]`

Opt-in recording of a caller-reported session location. `city_header`, `region_header`,
`country_header`, `ip_header` (all `""` by default; an empty name disables that field), and
`trust_headers_from_any_peer` (`false`). Header names must be valid HTTP header names,
case-insensitive, and distinct from one another. Setting `trust_headers_from_any_peer = true`
with no header named is rejected at load. The key states a deployment fact the service cannot
verify: the origin is unreachable except through the proxy that sets these headers. Headers are
honoured only from `server.trusted_proxies` peers unless that key is set; see
[04-http-api.md](04-http-api.md) → Middleware stack for how values are read and how `ip_header`
yields a `Reported` or `Asserted` address.

### `[token]`

`access_token_ttl` (`"15m"`), `refresh_token_ttl` (`"30d"`), `audience` (**required**,
non-empty — the default first-party `aud` claim stamped on every `first_party` access token;
named OAuth 2.1 resource profiles define separate audiences under
`[oauth21.resources.<name>]`), optional `custom_claims`
(`HashMap<String, String>` of claim templates; see [03-service-flows.md](03-service-flows.md)),
`refresh_rotation` (bool, default `true`), `refresh_rotation_grace` (duration string,
default `"10s"`) and `refresh_reuse_retention` (duration string, default `"24h"`).

`refresh_rotation = false` is a first-party compatibility switch only. Every OAuth 2.1 client
is a public client, whose refresh tokens must rotate (OAuth 2.1 §4.3.1), and the switch is
global, so config resolution rejects `token.refresh_rotation = false` together with
`oauth21.enabled = true` (`ConfigError`).

`refresh_rotation_grace` is how long a replaced refresh token still works, counted from its own
replacement and however often it is used; config resolution rejects a value above `60s`, because
the window is a deliberate weakening and an unbounded one is indistinguishable from no rotation.
`refresh_reuse_retention` is how long a retired generation is remembered so its
re-presentation raises an alarm; it is capped per record at the family's own `expires_at`.
Both durations are narrowed at load, so an unparseable or zero value fails config
resolution.

### `[oauth21]`

Opt-in OAuth 2.1 Authorization Server configuration:

```toml
[oauth21]
enabled = true
issuer = "https://auth.example.com"                      # optional; defaults to server.issuer
upstream_provider = "microsoft"                          # required when enabled; configured [providers.<name>]
upstream_redirect_uri = "https://auth.example.com/callback" # required when enabled
consent_url = "https://auth.example.com/oauth/consent"   # required when enabled
tx_ttl = "10m"                                           # default "10m", max "1h"
auth_code_ttl = "60s"                                    # default "60s", max "10m"
consent_cookie_name = "oidc_exchange_oauth_tx"           # default "oidc_exchange_oauth_tx"
consent_cookie_path = "/oauth/consent"                   # optional; defaults to the URL path of consent_url

[oauth21.clients.claude_desktop]
client_id = "claude-desktop"
client_name = "Claude Desktop"
client_uri = "https://claude.ai"                         # optional https URL
logo_uri = "https://claude.ai/icon.png"                  # optional https URL
redirect_uris = ["http://127.0.0.1:8765/callback"]       # non-empty
token_endpoint_auth_method = "none"                      # default "none"
```

Target resource servers and their allowed scopes are declared under `[oauth21.resources.<name>]` (below).

- `enabled` (`bool`, default `false`): when `false`, no OAuth 2.1 public or internal routes are mounted and no cross-field `[oauth21]` requirements run.
- `issuer` (optional `HttpsUrl`, no query or fragment per RFC 8414 §2): public OAuth 2.1 issuer used in RFC 8414 metadata, RFC 9207 `iss` redirect parameters, and `oauth_client` access JWT `iss` claims. The **effective issuer** (`OAuth21Config::effective_issuer`, written `oauth21.effective_issuer` throughout) is `oauth21.issuer` when configured, otherwise `server.issuer`, in either case with trailing `/` characters removed; it is computed once at config resolve and used byte-identically everywhere. `first_party` tokens and `GET /.well-known/openid-configuration` keep using `server.issuer` verbatim. The public router must be reachable under the effective issuer, because the metadata advertises `<effective_issuer>/authorize`, `/token`, `/revoke`, and `/keys`.
- `upstream_provider` (`String`): name of an existing `[providers.<name>]` block with `adapter = "oidc"`.
- `upstream_redirect_uri` (`HttpsUrl`, no fragment): static callback URL registered with the upstream provider; it must route to this service's `GET /callback` (typically `<effective_issuer>/callback`).
- `consent_url` (`HttpsUrl`, no query or fragment): host application consent page URL; its URL path component is the default `Path` attribute for the consent cookie when `consent_cookie_path` is omitted (and must itself satisfy `CookiePath` in that case).
- `tx_ttl` (`Duration`, default `"10m"`): lifetime of `PendingUpstream` / `AwaitingConsent` transactions and `Max-Age` of the consent cookie; strictly positive, at most `"1h"`.
- `auth_code_ttl` (`Duration`, default `"60s"`): redemption lifetime of issued authorization codes; strictly positive, at most `"10m"`.
- `consent_cookie_name` (`CookieName`, default `"oidc_exchange_oauth_tx"`): HTTP cookie name token (RFC 6265 §4.1.1, 1–64 ASCII token bytes).
- `consent_cookie_path` (optional `CookiePath`, default: URL path of `consent_url`): explicit `Path` attribute for the browser-binding consent cookie set by `GET /callback`, emitted verbatim without percent-decoding or trailing-slash trimming (preserving RFC 6265 §5.1.4 path-matching semantics). Must be non-empty, start with `/`, be at most 256 printable ASCII bytes (`0x21..=0x7E`) excluding `;`, `?`, `#`, and `\`, and contain no `.` or `..` path segments. Omitting it defaults to `consent_url`'s URL path component (covering the consent page and sub-path APIs such as `/oauth/consent/api/*`), which is validated through `CookiePath` at config load; setting it explicitly lets deployments whose consent API sits on a sibling or parent path receive the cookie without scoping it to `/`.
- `[oauth21.clients.<name>]`: static pre-registered public PKCE clients. Each entry requires non-empty `client_id` (unique across all entries), non-empty `client_name`, non-empty `redirect_uris`, and `token_endpoint_auth_method = "none"` (default `"none"`), plus optional `client_uri` and `logo_uri` (`HttpsUrl`). Each `redirect_uri` must be a valid absolute URI of at most 2048 bytes with no fragment and no userinfo, in one of three forms: `https://` with a non-empty host; loopback `http://localhost` / `http://127.0.0.1` / `http://[::1]` with any port and path (RFC 8252 §7.3); or a private-use URI scheme (RFC 8252 §7.1, such as `com.example.app:/callback`). Non-loopback `http://` and the schemes `javascript:`, `data:`, `vbscript:`, `blob:`, and `file:` are rejected at load (scheme compared ASCII case-insensitively) — the same admitted set [`[oauth21.cimd]`](#oauth21cimd) applies to CIMD document `redirect_uris`. No wildcard or pattern syntax exists; entries are compared verbatim (see `oauth_authorize` step 1). Duplicate entries within one client are rejected.

#### `[oauth21.resources.<name>]`

Optional named resource/audience profiles for OAuth 2.1 downstream resource servers (such as a
remote MCP server). `[oauth21].resources` defaults to an empty map; when empty, only the
`[token]` first-party profile exists.

```toml
[oauth21.resources.mcp]
uri = "https://mcp.example.com"
access_token_ttl = "15m"   # optional; falls back to [token].access_token_ttl
refresh_token_ttl = "30d"  # optional; falls back to [token].refresh_token_ttl
scopes = ["mcp:read", "mcp:write"]
```

Each `[oauth21.resources.<name>]` entry defines:

- `<name>` — non-empty ASCII profile identifier (`[A-Za-z0-9_-]`, at most 64 characters).
- `uri` (**required**) — canonical RFC 8707 §2 resource URI: absolute `https` URL with a host, no userinfo, no query component (`?`), and no fragment (`#`). Because the value is compared byte-for-byte and never normalized, only one spelling of a resource is accepted at load: ASCII only, at most 2048 bytes, lowercase scheme and host (an internationalized host in its `xn--` form), no explicit default port (`:443`), and no `.` or `..` path segments; any other spelling is a `ConfigError` rather than being silently rewritten. A trailing slash is significant (`https://mcp.example.com` and `https://mcp.example.com/` are different resources), and the operator must configure the exact string the resource server expects as `aud`. It is matched verbatim against incoming `resource` parameters (no implicit trailing-slash or path normalization) and stamped verbatim as the single `aud` claim in access tokens minted for this resource.
- `access_token_ttl` (optional duration string) — overrides `[token].access_token_ttl` for this resource when set; must be strictly positive.
- `refresh_token_ttl` (optional duration string) — overrides `[token].refresh_token_ttl` for this resource when set; must be strictly positive.
- `scopes` (list of strings, default `[]`, at most 64 entries) — allowed RFC 6749 §3.3 `scope-token` values (printable ASCII excluding space, `"`, and `\`, 1–128 characters each). Duplicate scope names within a single resource profile are rejected at load. The list is the ceiling on what a session bound to this resource can be granted and, on every refresh, on what it can mint: removing a scope here stops it appearing in newly issued access tokens without touching stored sessions.

Audience isolation is enforced at config load: duplicate `uri` values across two
`[oauth21.resources.*]` profiles, any resource `uri` equal to `[token].audience`, and (when
`internal_api` serves `operator_token`) any resource `uri` equal to
`[internal_api].token_audience` fail resolution with a `ConfigError`.

#### `[oauth21.cimd]`

Opt-in Client ID Metadata Documents (CIMD) resolution for the OAuth 2.1 Authorization Server, resolved into `CimdConfig`. Off by default (`enabled = false`); enabling it requires `[oauth21].enabled = true`. Resolution behaviour is specified in *CIMD client resolution* in [03-service-flows.md](03-service-flows.md#cimd-client-resolution-serviceoauth21rs--adapterscimd).

- `enabled` (`bool`, default `false`) — whether `https://` URL `client_id` values not found in `[oauth21.clients.*]` are fetched as CIMD documents.
- `max_body_bytes` (`usize`, default `16384`) — hard streaming ceiling on fetched metadata document bodies, bounded at load to `1024..=65536` (1 KiB to 64 KiB).
- `timeout_ms` (`u64` milliseconds, default `5000`, narrowed to `Duration` in `CimdConfig`) — total timeout covering DNS lookup, connect, TLS, headers, and body read, bounded at load to `500..=30000` ms and, when `oauth21.cimd.enabled = true`, at most `server.request_timeout`.
- `cache_ttl` (duration string, default `"5m"`, narrowed to `Duration` / `cache_ttl_secs` in `CimdConfig`) — default and maximum in-memory cache TTL for validated metadata documents (honouring shorter `Cache-Control: max-age` and skipping cache on `no-store`/`no-cache`/`private`/`max-age=0`), bounded at load to `1s..=24h` (`1..=86400` seconds).
- `max_cache_entries` (`usize`, default `256`) — maximum cached metadata documents per process (expired-first then LRU eviction), bounded at load to `1..=4096`.
- `allowed_hosts` (`Vec<CimdHostPattern>`, default `[]`, at most `256` entries) — when empty, any public HTTPS host not matched by `blocked_hosts` is permitted; when non-empty, only matching hosts are permitted. The closed IP blocklist always runs ahead of `allowed_hosts` and cannot be overridden by it.
- `blocked_hosts` (`Vec<CimdHostPattern>`, default `[]`, at most `256` entries) — explicit host denylist. Always takes precedence over `allowed_hosts` when both are configured.

Each entry in `allowed_hosts` and `blocked_hosts` is validated at load as a `CimdHostPattern`: ASCII-only DNS host pattern, non-empty, at most `256` bytes, with no scheme, path, query, fragment, userinfo, IP literal, or whitespace. Supported forms are an exact hostname (`claude.ai`), a single-leading-wildcard domain with at least two domain labels after `*.` and no port suffix (`*.example.com`, matching at least one subdomain label and never the bare apex; single-label `*.com` is rejected), or an exact `hostname:port` (`staging.example.com:8443`, port `1..=65535`). Entries are normalised at load to ASCII lowercase with any trailing `.` stripped. An explicit `:443` suffix retains `port = Some(443)` (matching port `443` only), whereas a portless entry retains `port = None`: a portless entry in `blocked_hosts` blocks that host on **every** port, and a portless entry in `allowed_hosts` admits that host on port `443` only.

### `[grants]`
Which grants `/token` serves and the parameters of the direct ID-token grant's replay
protection. `id_token` (bool, default `false`) — whether the direct ID-token grant is
served at all. `nonce_ttl` (humantime duration, default `"10m"`) — how long a nonce minted
for the direct grant remains claimable. `max_assertion_lifetime` (humantime duration,
default `"1h"`) — the ceiling on an accepted provider ID token's remaining lifetime; an
assertion with longer to live is refused. The authorization-code and refresh-token grants
are always served and have no switch. Both durations are validated at startup by
`AppConfig::validate`, so an unparseable value fails config load.

### `[audit]`
`adapter` (`noop` | `stdout` | `stderr` | `auto` | `sqs`, default `stdout`),
`blocking_threshold` (syslog severity name, default `warning`), `emit_threshold` (syslog
severity name, default `info`) — events with a severity strictly less severe than the
threshold are not emitted at all, independently of the blocking decision — and `durability`
(`observe` | `enforce`, default `observe`) for mandatory security-event write failures;
optional `[audit.sqs] { queue_url, region }`.

### `[rate_limit]`
`enabled` (default `true`), `store` (`in_process` | `none`, default `in_process`), `window`
(default `"1m"`), per-window budgets `per_ip` (60), `per_ip_failures` (10), `per_subject`
(10), `per_provider` (600), `max_concurrent_requests` (256), and `max_entries` (10000).
Budgets are per key and per process; zero disables a scope. `per_ip_failures` is consumed only
by authentication failures; an address that spends it is refused on every throttled route until
that window ends. It also bounds how many throttled requests one address runs at once ([04-http-api.md](04-http-api.md) → Middleware stack).

### `[key_manager]`

`adapter` (`local` | `kms`), paired with `[key_manager.local] { private_key_path, algorithm, kid }`
or `[key_manager.kms] { key_id, algorithm, kid }`. `algorithm` must be a standard JWS `alg` name
(RFC 7518 §3.1) supported by the chosen adapter: `EdDSA` or `ES384` for `local`, and
`RS`/`PS`/`ES` 256/384/512 for `kms`. AWS `SigningAlgorithmSpec` names such as `ECDSA_SHA_256`
are rejected. No default: leaving it unset stops a role that signs (`exchange`, `all`) at
startup. Ignored (replaced by the noop adapter) when `server.role = "admin"`, unless
`operator_token` is enabled.

`[key_manager.verification_keys.<name>] { kid, algorithm, public_key_path }` publishes an extra
public key that only verifies tokens and never signs new ones. `<name>` is a label of your
choice. `public_key_path` points to a public-key PEM file (`-----BEGIN PUBLIC KEY-----`, SPKI
format) of at most 16 KiB, and `algorithm` can be any algorithm supported by either adapter. The
service reads this file at startup and fails fast if it contains a private key, does not match
`algorithm`, or is an RSA key outside 2048–4096 bits. Both local and KMS deployments use the same
public-key file format, so retired private keys never need to remain on the host.

To rotate keys safely: publish the new public key under `verification_keys`; wait for verifier
caches to expire; switch the new key to be the active signing key and move the old public key to
`verification_keys`; wait for the longest token signed by the old key to expire; then remove the
old key. Until the old key is removed, anyone holding it could still forge valid tokens, so a
compromised key should be removed immediately without an overlap period.

At startup, the service logs a structured warning for every published key (active or
verification-only) that uses `EdDSA` or `ES256`.

### `[repository]` (users + sessions)

`adapter` (`dynamodb` | `postgres` | `sqlite`; no default, and every role needs it), with one of
`[repository.dynamodb] { table_name, region? }`,
`[repository.postgres] { url, max_connections?, run_migrations? }`, or
`[repository.sqlite] { path }`, where `path` is a file, `:memory:`, or a SQLite `file:` URI
(`file::memory:` and `mode=memory` open in memory, like `:memory:`). `run_migrations` defaults
to `true`; set it to `false` for locked-down databases where migrations are applied out-of-band.

### `[session_repository]` (optional, sessions only)

When present, overrides where sessions are stored: `adapter` (`valkey` | `lmdb`) with
`[session_repository.valkey] { url, key_prefix? }` or `[session_repository.lmdb] { path,
max_size_mb? }`. It also accepts the `[repository]` stores (`dynamodb` | `postgres` |
`sqlite`), which read their `[repository.*]` section. Absent → sessions live in the
`[repository]` store. `cleanup_interval`
(duration string, default `"1h"`) — how often the long-lived runtimes run
`cleanup_expired_sessions` ([04-http-api.md](04-http-api.md) → Bootstrap). The sweep covers
`sessions` and `retired_refresh_tokens` alike; on the natively-expiring stores (DynamoDB
TTL, Valkey key expiry) it is a cheap backstop for whatever native expiry has not yet
reaped.

### `[user_sync]`

`enabled` (bool), `adapter` (`webhook`; unset with `enabled = true` selects the noop sync), and
`[user_sync.webhook] { url, secret, timeout?, retries? }`. `url` must be `https` because the payload carries the full user record. The
`secret` is a `Secret<String>` and cannot be formatted.

### `[telemetry]`

`enabled` (false), `exporter` (`none` | `stdout` | `otlp` | `xray` | `prometheus`), optional `endpoint`,
`service_name`, `sample_rate` (default 1.0), and `protocol`.

### `[internal_api]`
- `enabled` (false — internal routes are not mounted unless true, regardless of `server.role`;
  a `role = "admin"` instance with the flag off serves only `/health`).
- `host` (`127.0.0.1`) and `port` (`8081`): the dedicated admin listener. Under `role = "all"` it
  must not be the public socket.
- `auth_methods`: the operator authentication mechanisms, tried in the order given, each at most
  once: `operator_token`, `mtls`, `shared_secret` (see
  [04-http-api.md](04-http-api.md) → Middleware stack). No default: an empty list is refused at
  load while the internal API is served. A single string is read as a one-item list, and the
  singular `auth_method` key from earlier versions is accepted as the same field (both in one file
  are a duplicate-field error). Any other name is refused at load. `oidc` is parsed but cannot
  serve the gate, so startup fails with it while the internal API is served.
- `shared_secret` (a `Secret<String>`; it cannot be formatted): required, at least 32 bytes, while
  `shared_secret` is among `auth_methods` and the internal API is served. Compared in constant time
  via `subtle`.
- `token_audience` (`internal`), `required_claim` (`role`), `required_value` (`admin`): what an
  operator token must carry. While `operator_token` is enabled, all three must be non-blank,
  `token_audience` must differ from `token.audience` and from every `oauth21.resources.*.uri`, and
  `key_manager.adapter` must be `local` or `kms`, because the tokens are verified with this
  service's own keys.
- `[internal_api.mtls] subject_header` (`x-client-cert-subject`): must be non-blank while `mtls` is
  enabled. A warning is logged when `mtls` is enabled on a listener that is not loopback, because
  anything that can reach it and set the header authenticates as anyone.
- `max_auth_failures` (5, must be non-zero), `auth_failure_window` (`1m`), `auth_lockout` (`5m`),
  both strictly positive durations: the per-peer lockout on the admin listener. A peer that
  spends the budget inside one window is refused until `auth_lockout` after that window ends
  ([04-http-api.md](04-http-api.md) → Middleware stack).
- `stats_cache_ttl` (`60s`, `1s..=1h`): how long the DynamoDB adapter serves a cached count of
  active sessions to `/internal/stats` before it scans the table again.

A warning is logged at startup when `shared_secret` is the only mechanism, because it does not
identify the operator.

### `[providers.<name>]`

`adapter` (`oidc` | `apple`) plus adapter-specific fields captured via a flattened
`extra: HashMap<String, toml::Value>`. Every endpoint field (`issuer`, `authorization_endpoint`,
`jwks_uri`, `token_endpoint`, `revocation_endpoint`) must be `https`. `authorization_endpoint`
is optional and discovered from the issuer when absent; the OAuth 2.1 Authorization Server
mode redirects browsers to it from `GET /authorize`. `endpoint_origins` is an optional
array of `scheme "://" host [":" port]` origins that a discovery document is permitted to
name in addition to the issuer's own origin and the origins of any explicitly configured
endpoint; each entry must parse as an `https` origin with no path, query, or fragment (the
typed lift and strict per-entry validation run in the server's `provider_config_to_oidc`).
It defaults to empty, which pins a provider to its issuer's origin. While the
endpoint-origin check runs in its shipped warning mode, an undeclared origin logs a
structured warning naming the endpoint and the permitted set and the deployment is served
unchanged; rejecting undeclared origins is a separate future release-owner decision after
one release of that telemetry.

Two optional oidc-adapter keys govern how the adapter derives
`IdentityClaims.email_verified` for providers that do not emit the standard
`email_verified` claim (Microsoft Entra ID v2.0 is the motivating case):
`email_verified_claim` (non-empty string, at most 64 characters — read the named claim,
bool-or-string coerced, when the standard claim is absent) and `trust_email_verified`
(TOML boolean, default `false` — treat a non-empty `email` claim as verified when the
standard claim is absent). An explicit `email_verified` claim from the provider always
takes precedence, setting both keys on one provider block is a config error, and both
are validated in the same `provider_config_to_oidc` lift as the other adapter-specific
fields — a set-but-mistyped value fails registry build rather than being coerced or
ignored. See
[05-provider-system.md](05-provider-system.md#email-verification-overrides).

## Validation at load

Configuration is parsed in two stages. `RawConfig` mirrors the merged TOML input and is only an
intermediate; `AppConfig` is what the service holds, and its security-relevant fields are
enums, newtypes, and constrained URLs rather than arbitrary strings. After merging and
placeholder resolution, `AppConfig::resolve` constructs the narrowed types, returning a
`ConfigError` naming the offending field. A value that cannot be narrowed aborts startup; there
is no permissive fallback and no per-request re-parse.

The closed domains:

| Field | Type | Domain |
|---|---|---|
| `server.role` | `ServerRole` | `all` \| `exchange` \| `admin` |
| `server.issuer` | `HttpsUrl` | required, non-empty, absolute `https` URL |
| `registration.mode` | `RegistrationMode` | `open` \| `existing_users_only` |
| `registration.domain_allowlist[]` | `AsciiDomainPattern` | exact domain or `*.`-prefixed wildcard; non-ASCII rejected |
| `token.audience` | `NonEmptyString` | required, non-empty |
| every duration string | `Duration` | at most 1000 years (`"365000d"`, `MAX_DURATION_SECS` = 31,536,000,000 s), on top of any tighter bound below. Deadlines are `now + ttl` in a timestamp type that ends at year 9999; the ceiling leaves about 7,000 years of headroom so the sum is always representable |
| `token.access_token_ttl`, `token.refresh_token_ttl`, `server.request_timeout` | `Duration` | `<integer><s\|m\|h\|d>`, no overflow |
| `token.refresh_rotation_grace` | `Duration` | strictly positive, at most `60s` |
| `token.refresh_reuse_retention`, `session_repository.cleanup_interval` | `Duration` | strictly positive |
| `key_manager.local.algorithm` | `SigningAlgorithm` | `EdDSA` \| `ES384` |
| `key_manager.verification_keys.<name>.algorithm` | `SigningAlgorithm` | `EdDSA` or any `key_manager.kms.algorithm` value |
| `key_manager.kms.algorithm` | `SigningAlgorithm` | `RS256` \| `RS384` \| `RS512` \| `PS256` \| `PS384` \| `PS512` \| `ES256` \| `ES384` \| `ES512` (JWS names, RFC 7518 §3.1 — not AWS `SigningAlgorithmSpec` names) |
| `key_manager.adapter` | `Option<KeyManagerAdapter>` | `local` \| `kms`; unset when no source sets it |
| `repository.adapter` | `Option<RepositoryAdapter>` | `dynamodb` \| `postgres` \| `sqlite`; unset when no source sets it |
| `session_repository.adapter` | `Option<SessionRepositoryAdapter>` | `dynamodb` \| `postgres` \| `sqlite` \| `valkey` \| `lmdb`; unset → the `repository.adapter` store |
| `user_sync.adapter` | `Option<UserSyncAdapter>` | `webhook` |
| `audit.adapter` | `AuditAdapter` | `noop` \| `stdout` \| `stderr` \| `auto` \| `sqs` |
| `rate_limit.store` | `RateLimitStore` | `in_process` \| `none` |
| `audit.blocking_threshold`, `audit.emit_threshold` | `AuditSeverity` | syslog severity name |
| `telemetry.exporter` | `TelemetryExporter` | `none` \| `stdout` \| `otlp` \| `xray` \| `prometheus` |
| `internal_api.auth_methods[]` (alias `auth_method`) | `InternalAuthMethod` | `operator_token` \| `mtls` \| `shared_secret` (`oidc` parses but fails at startup); no repeats |
| `user_sync.webhook.url` | `HttpsUrl` | `https` only |
| `providers.<name>.{issuer,authorization_endpoint,jwks_uri,token_endpoint,revocation_endpoint}` | `HttpsUrl` | `https` only |
| `providers.<name>.adapter` | `IdentityProviderAdapter` | `oidc` \| `apple` |
| `oauth21.resources.<name>` key | `ResourceName` | non-empty ASCII `[A-Za-z0-9_-]`, at most 64 characters |
| `oauth21.resources.<name>.uri` | `CanonicalResourceUri` | required, absolute `https` URI with host, no userinfo, no query, no fragment; ASCII, at most 2048 bytes, lowercase scheme and host, no explicit `:443`, no dot segments; stored and compared verbatim |
| `oauth21.resources.<name>.{access_token_ttl,refresh_token_ttl}` | `Option<Duration>` | strictly positive when set; inherits `[token]` value when omitted |
| `oauth21.resources.<name>.scopes[]` | `String` | RFC 6749 §3.3 `scope-token` (1–128 chars), unique per resource, at most 64 entries |
| `oauth21.issuer`, `oauth21.consent_url` | `HttpsUrl` | `https` only, no query or fragment |
| `oauth21.upstream_redirect_uri` | `HttpsUrl` | `https` only, no fragment |
| `oauth21.tx_ttl` | `Duration` | strictly positive, at most `1h` |
| `oauth21.auth_code_ttl` | `Duration` | strictly positive, at most `10m` |
| `oauth21.consent_cookie_name` | `CookieName` | RFC 6265 token, 1–64 ASCII bytes |
| `oauth21.consent_cookie_path` | `Option<CookiePath>` | when set: non-empty, starts with `/`, 1–256 printable ASCII bytes (`0x21..=0x7E`) excluding `;`, `?`, `#`, `\`, no `.` or `..` path segments |
| `oauth21.clients.<name>.token_endpoint_auth_method` | `TokenEndpointAuthMethod` | `none` |
| `oauth21.clients.<name>.{client_uri,logo_uri}` | `HttpsUrl` | `https` only |
| `oauth21.cimd.max_body_bytes` | `usize` | `1024..=65536` |
| `oauth21.cimd.timeout_ms` | `u64` (narrowed to `Duration`) | `500..=30000` ms (at most `server.request_timeout` when `oauth21.cimd.enabled = true`) |
| `oauth21.cimd.cache_ttl` | `Duration` | `1s..=24h` (strictly positive, at most `24h`) |
| `oauth21.cimd.max_cache_entries` | `usize` | `1..=4096` |
| `oauth21.cimd.allowed_hosts[]`, `blocked_hosts[]` | `CimdHostPattern` | ASCII DNS hostname, `*.domain` wildcard (at least two labels after `*.`, no port), or `host:port` (no scheme/path/query/fragment/userinfo/IP literal); at most 256 entries per list |

These cross-field checks run in the same pass:

- **Internal-API authentication.** When the internal API will be served (`server.role` is `admin`
  or `all` and `internal_api.enabled = true`), `auth_methods` must be non-empty; `shared_secret`,
  when it is listed, must be at least 32 bytes; `operator_token`, when it is listed, needs a `local`
  or `kms` key manager, non-blank `token_audience`, `required_claim` and `required_value`, and a
  `token_audience` that differs from `token.audience` and every `oauth21.resources.*.uri`; `mtls`,
  when it is listed, needs a non-blank `mtls.subject_header`; and `max_auth_failures` must be
  non-zero. See `[internal_api]` above.
- **Session location headers.** Each `session.location.*_header` that is non-empty must be a valid
  HTTP header name, and the named headers must be distinct. `trust_headers_from_any_peer = true`
  with no header named is rejected.
- **Algorithm truthfulness.** The key manager reports the algorithm derived from the key
  material it loaded; resolution compares the operator's declared `algorithm` against it and
  fails when they disagree. The configured value is an assertion to verify, never metadata to
  republish. A KMS signing key is the exception in timing: the service does not contact KMS at
  startup, so a mismatch fails the first signing or `/keys` request instead.
- **Unique published key IDs.** You can configure up to 8 verification keys
  (`MAX_VERIFICATION_KEYS`), and every key's `kid` must be distinct from the other verification
  keys and from the active signing key.
- **Resource audience uniqueness.** Every `[oauth21.resources.<name>].uri` must be distinct
  from every other resource's `uri`, distinct from `token.audience`, and — whenever
  `internal_api` serves `operator_token` — distinct from `internal_api.token_audience`.
- **OAuth 2.1 server completeness** (only when `oauth21.enabled = true`). `upstream_provider`, `upstream_redirect_uri`, and `consent_url` must be present; `upstream_provider` must name a configured `[providers.<name>]` with `adapter = "oidc"`; the effective issuer (`oauth21.issuer` or fallback `server.issuer`) must carry no query or fragment (RFC 8414 §2); when `consent_cookie_path` is omitted, `consent_url`'s URL path component must satisfy the `CookiePath` domain (rejecting `;`, paths longer than 256 bytes, or any other `CookiePath` violation before emitting `Set-Cookie`); at least one `[oauth21.resources.<name>]` entry must be configured; all `[oauth21.clients.*].client_id` values must be distinct; each client's `redirect_uris` must be non-empty, valid, and free of duplicates. At bootstrap on exchange-serving roles, `upstream_provider` must resolve an `authorization_endpoint` (configured or discovered). If `oauth21.clients` is empty when no dynamic client resolver is configured, bootstrap logs a structured startup warning; if `server.role` is `admin` or `all` with `internal_api.enabled = false`, bootstrap logs a structured startup warning that `/internal/oauth/transactions/*` is unmounted.
- **OAuth 2.1 requires refresh rotation.** `token.refresh_rotation = false` together with `oauth21.enabled = true` is rejected at load: OAuth 2.1 clients are public clients, whose refresh tokens must rotate (OAuth 2.1 §4.3.1). The switch remains available to deployments that do not enable the authorization server.
- **CIMD requires OAuth 2.1.** Setting `oauth21.cimd.enabled = true` while `oauth21.enabled = false` is rejected at load.
- **CIMD timeout within request timeout.** When `oauth21.cimd.enabled = true`, `oauth21.cimd.timeout_ms` must not exceed `server.request_timeout`; an outbound metadata fetch that outlives the HTTP request layer is a misconfiguration. When `oauth21.cimd.enabled = false`, this cross-field check does not run so deployments with short `server.request_timeout` values are unaffected.

Validation is a step of the shared resolve, so it runs identically on every entry point in
[Configuration entry points](#configuration-entry-points) — including config supplied as a
string through the FFI bindings (`bootstrap::parse_config`).

### Adapter selection errors

Each adapter-selection field (`key_manager.adapter`, `repository.adapter`,
`session_repository.adapter`, `user_sync.adapter`, `audit.adapter`, `rate_limit.store`,
`telemetry.exporter`, `providers.<name>.adapter`) has its own closed domain, declared once with
the list of values it accepts. Parsing, the error message and the bootstrap `match` all derive
from that declaration, so a value that belongs to a different field (`repository.adapter =
"oidc"`) fails at load rather than reaching bootstrap, and bootstrap's `match` is exhaustive. No
Cargo feature compiles an adapter out, so every listed value is buildable.

- **A value outside the domain** fails at load (and in `config check`) with a `ConfigError`
  naming the field, the value received and every accepted value. The value is repeated only
  when it looks like an adapter name (at most 32 ASCII letters, digits, `_` or `-`); anything
  else — a URL expanded from the wrong placeholder, say — is described by its length. On the
  entry points that layer sources (all but the bare `config check <path>`), the error ends with
  the source that set the value: `config file <path>`, `the supplied config TOML` (FFI inline
  TOML), or `the OIDC_EXCHANGE__… environment variable` as spelt in the environment, plus
  `through ${VAR}` when the value came through a placeholder. The same source suffix is added
  to any load error that begins with a config path some source set. A value that came through a
  placeholder is never repeated, whatever it looks like: placeholders carry secrets, and a
  secret can look like a name. Where such an error would quote the value, it says
  `a value from a placeholder (not shown)` instead. This too applies to any load error that
  begins with a config path some source set.
- **An unset `repository.adapter`** (every role) **or `key_manager.adapter`** (every role but
  an `admin` instance without `operator_token`) stops `build_service`, before it builds any
  adapter, and fails `config check`, with a `ConfigError` naming the key, its
  `OIDC_EXCHANGE__{SECTION}__{KEY}` variable and the accepted values, and pointing at the two
  usual reasons a value the operator wrote never arrived: unknown section and key names are
  ignored rather than rejected, and a missing overlay file is skipped (each is reported as a
  [load warning](#load-warnings)). With `operator_token` enabled, an unset
  `key_manager.adapter` already fails at load.
- **An adapter selected without its table** stops `build_service` before it builds any adapter,
  and fails `config check`, with `ConfigError` `<field> is '<adapter>' but [<table>] section is
  missing`, from the same `check_required_adapters`, in the order `build_service` builds the
  adapters. Covered: `repository.adapter` (`[repository.dynamodb|postgres|sqlite]`, every role);
  `session_repository.adapter` when set (`[session_repository.valkey|lmdb]`, or the
  `[repository.*]` table of a store it shares); `key_manager.adapter` where the role needs a key
  manager (`[key_manager.local|kms]`); `audit.adapter = "sqs"` (`[audit.sqs]`); and
  `user_sync.adapter = "webhook"` with `user_sync.enabled` on the `admin` and `all` roles
  (`[user_sync.webhook]`).
- **Secret settings are never quoted.** `internal_api.shared_secret`, `user_sync.webhook.secret`,
  `repository.postgres.url` and `session_repository.valkey.url` deserialize through a visitor
  that refuses a non-string value (a bare number or boolean in TOML) without repeating it, where
  serde's own message would quote it. Their closed-domain checks (non-empty, the shared secret's
  length floor) report no value. A URL a load error quotes (`HttpsUrl`, the OAuth 2.1 URLs,
  redirect and resource URIs) has any `userinfo@` before its host replaced with
  `(credentials not shown)@` and its query string with `?(query not shown)`; a URL that came
  through a placeholder is not shown at all. Other values the operator wrote directly are quoted,
  since they help find the mistake.
- **A secret set through the environment keeps its text.** The environment source reads a value
  that looks like a number or a boolean as one (`try_parsing`), which loses the text (`0123`
  becomes `123`). For the four settings above and `providers.<name>.client_secret`, the loader
  puts the variable's text back before the resolve, so a secret made only of digits can be set
  through its `OIDC_EXCHANGE__…` variable. Every other key gets the parsed value.
- **A TOML syntax error does not quote the line.** Every loader parses its TOML itself before
  `config` does, and refuses text that does not parse with `ConfigError`
  `config TOML is invalid: <source> does not parse at line <l>, column <c>: <the parser's
  description>`. The parser's own rendering quotes the offending line, which, for a value missing
  its closing quote, is the secret.

## Defaults summary

| Setting | Default |
|---|---|
| `server.host` / `port` / `role` / `request_timeout` / `max_request_body_bytes` | `0.0.0.0` / `8080` / `all` / `"30s"` / `2097152` |
| `server.issuer`, `token.audience` | `https://auth.example.com` / `https://api.example.com` *(replace for deployment)* |
| `server.trusted_proxies` / `trusted_proxy_hops` | `[]` / `1` |
| `registration.mode` | `open` |
| `session.location.*_header` / `trust_headers_from_any_peer` | `""` / `false` |
| `token.access_token_ttl` / `refresh_token_ttl` | `15m` / `30d` |
| `grants.id_token` | `false` |
| `grants.nonce_ttl` / `max_assertion_lifetime` | `10m` / `1h` |
| `token.refresh_rotation` / `refresh_rotation_grace` / `refresh_reuse_retention` | `true` / `"10s"` / `"24h"` |
| `session_repository.cleanup_interval` | `"1h"` |
| `key_manager.adapter`, `repository.adapter`, `session_repository.adapter`, `user_sync.adapter` | unset (no default; see [Adapter selection errors](#adapter-selection-errors)) |
| `audit.adapter` / `blocking_threshold` / `emit_threshold` / `durability` | `stdout` / `warning` / `info` / `observe` |
| `rate_limit.enabled` / `store` / `window` / `max_concurrent_requests` | `true` / `in_process` / `"1m"` / `256` |
| `rate_limit.per_ip` / `per_ip_failures` / `per_subject` / `per_provider` | `60` / `10` / `10` / `600` |
| `telemetry.enabled` / `exporter` / `sample_rate` | `false` / `none` / `1.0` |
| `user_sync.enabled`, `internal_api.enabled` | `false`, `false` |
| `oauth21.resources` | `{}` (empty; per-resource TTLs inherit `token.access_token_ttl` / `token.refresh_token_ttl`) |
| `oauth21.enabled` / `tx_ttl` / `auth_code_ttl` / `consent_cookie_name` | `false` / `"10m"` / `"60s"` / `"oidc_exchange_oauth_tx"` |
| `oauth21.consent_cookie_path` | unset (resolves to the URL path component of `oauth21.consent_url`) |
| `oauth21.cimd.enabled` | `false` |
| `oauth21.cimd.max_body_bytes` / `timeout_ms` | `16384` / `5000` |
| `oauth21.cimd.cache_ttl` / `max_cache_entries` | `"5m"` / `256` |
| `oauth21.cimd.allowed_hosts` / `blocked_hosts` | `[]` / `[]` |

## Assumptions and open questions

### Assumptions

- Secrets and per-deployment values are supplied through the environment and referenced via
  `${VAR}`; secrets are never committed to a TOML file.
- Config is read once at startup; changing it requires a restart.
- `audit.adapter` must be a known non-empty adapter, `audit.durability` must be `observe` or
  `enforce`, trusted proxies must be CIDRs, `trusted_proxy_hops` must be 1–16, and the
  rate-limit window, store, budgets, entry bound, and concurrency bound are validated at load
  time. `rate_limit.enabled = true` requires `store = "in_process"`.
- Where a rate limit must hold globally (Lambda or horizontally scaled servers), an edge
  gateway/WAF provides it; the in-process limiter is a per-process backstop.

### Decisions

- *Closed configuration domains.* **Security-relevant configuration is narrowed during one
  resolver pass, not interpreted as arbitrary strings at request time.** Invalid values fail
  startup and every runtime shape observes the same decision.
- *Required non-empty issuer and audience.* **`server.issuer` and `token.audience` are closed
  non-empty domains.** The committed HTTPS values are deployment placeholders, not identities to
  use in production.
- *`serde(default)` everywhere.* **Every config section has defaults.** A minimal TOML resolves,
  and adding a field never breaks deserialization of existing files. The adapter selections
  are the exception: they default to *unset*, never to a stand-in value, so a deployment that
  forgot one is told which key it forgot.
- *Secrets are unprintable by type.* **Credential-bearing config values are `Secret<T>`, a
  newtype implementing neither `Debug` nor `Display`.** `WebhookConfig.secret`,
  `InternalApiConfig.shared_secret`, and `OidcProviderConfig.client_secret` previously relied on
  hand-written `Debug` impls rendering `"<redacted>"`; the newtype makes a leak a compile error
  rather than a per-type discipline — the enclosing structs' `Debug` impls still elide the
  secret field, but forgetting the elision now fails to compile instead of leaking.
- *Separate session repository section.* **`[session_repository]` is optional and overrides
  only session storage.** Enables split topologies (SQL users + Valkey/LMDB sessions) without
  duplicating the user-store config.
- *Endpoint origins are declared, not derived.* **`endpoint_origins` lists the extra origins
  a provider's discovery document may name.** Deriving the permitted set from the issuer
  alone would reject Google, whose `token_endpoint`, `jwks_uri`, and `revocation_endpoint`
  are on two origins that are neither the issuer nor each other; deriving it from the
  discovery document is what the constraint exists to prevent. Declaring it makes the
  trusted set reviewable in the same file that names the provider.
- *Deny overrides allow for CIMD host lists.* **`blocked_hosts` is evaluated before `allowed_hosts`, and portless `blocked_hosts` entries block all ports while portless `allowed_hosts` entries admit port 443 only.** Lets operators carve out sensitive subdomains under a wildcard allowlist (for example allow `*.corp.example`, block `admin.corp.example`) and prevents port-suffix bypasses (`:8443`) of a blocked host.
- *Fail closed when `oauth21.cimd.enabled = true` without `oauth21.enabled = true`.* **Config resolution rejects the combination at startup.** Silently ignoring `[oauth21.cimd]` would let an operator believe CIMD is active while the OAuth 2.1 endpoints are unmounted.

### Open questions

- None.
