# Change: OAuth 2.1 Client ID Metadata Documents (CIMD) resolver with SSRF hardening

**Status:** Proposed · **Date:** 2026-12-01 · **Owner:** Ant Stanley · **Target:** service (crates/core, crates/adapters, crates/server, crates/test-utils)

Add opt-in resolution of HTTPS URL `client_id` values via OAuth 2.1 Client ID Metadata Documents (CIMD) under `[oauth21.cimd]`, behind a dedicated SSRF-hardened HTTP boundary and a bounded in-memory cache. Modern MCP `2026-07-28` clients identify themselves with an HTTPS URL pointing to a JSON metadata document rather than relying on Dynamic Client Registration (RFC 7591); the authorization server resolves that metadata at `GET /authorize` and validates subsequent `POST /token` requests against the persisted authorization code or session. This change builds on the `ClientResolver` port, `ResolvedClient` model, and RFC 8414 metadata endpoint introduced by prerequisite change spec [`2026-12-01-oauth21_authorization_server.md`](2026-12-01-oauth21_authorization_server.md) (#82), which in turn builds on [`2026-12-01-multi_audience_session_isolation.md`](2026-12-01-multi_audience_session_isolation.md) (#81). Resolves GitHub issue #83 (issue 3 of 3 for MCP `2026-07-28` Authorization Server support).

---

## Motivation

The MCP `2026-07-28` authorization specification deprecates Dynamic Client Registration (RFC 7591) in favour of Client ID Metadata Documents (`draft-ietf-oauth-client-id-metadata-document`), where an OAuth 2.1 client passes an HTTPS URL such as `https://claude.ai/oauth/client-metadata.json` as its `client_id`. Without CIMD resolution, an operator running the OAuth 2.1 Authorization Server (#82) must pre-register every MCP client statically under `[oauth21.clients.*]`, which does not work for open ecosystems of desktop, IDE, and cloud MCP clients.

Fetching an attacker-supplied URL from an authorization server is a textbook Server-Side Request Forgery (SSRF) and resource-exhaustion surface. A naive HTTP client would allow probing cloud instance metadata (`169.254.169.254`), loopback and RFC 1918 internal services, DNS-rebinding windows between validation and connection, open redirects into internal networks, ambient HTTP proxy bypasses, unbounded response bodies, and unbounded cache growth in warm Lambda containers. Owning CIMD resolution in a dedicated `crates/adapters/src/cimd` boundary with pre-network URL validation, DNS-pinned IP validation, zero redirects, streaming byte caps, bounded caching, and structured mandatory audit events keeps the authorization server safe by default (`oauth21.cimd.enabled = false`) and hardened when enabled.

---

## Affected spec pages

| Canonical page | Nature of change |
|---|---|
| [`.specs/service/specs/01-domain-model.md`](../service/specs/01-domain-model.md) | Add `ClientMetadataDocument` and `CimdRejectionReason` entities (and `ResolvedClient` mapping); extend `AuditEventType`, `AuditFailure`, and `SecurityEvent` with `CimdFetchRejected` |
| [`.specs/service/specs/02-ports-and-adapters.md`](../service/specs/02-ports-and-adapters.md) | Add CIMD adapter to inventory; extend `Shared OIDC utilities` with `read_bounded_bytes_with_limit`; add `CIMD HTTP boundary and bounded cache` section (including typed `Error::CimdRejected` boundary contract, the variant #82's `ClientResolver` port section already names for this resolver); extend `Mock adapters` and `Decisions` |
| [`.specs/service/specs/03-service-flows.md`](../service/specs/03-service-flows.md) | Add `CIMD client resolution` flow (static-first dispatch, URL validation, literal-IP & host policy, SSRF-checked fetch, document validation, RFC 8252 loopback redirect matching, caching, mandatory audit) and `Decisions`; supplies the CIMD `redirect_uri` verification that step 1 of #82's `oauth_authorize` flow defers to this change |
| [`.specs/service/specs/04-http-api.md`](../service/specs/04-http-api.md) | Document `client_id_metadata_document_supported` RFC 8414 advertisement, direct `400 invalid_client` non-redirecting failure behaviour, `Bootstrap` wiring for `CimdClientResolver`, `Error mapping` for `Error::CimdRejected`, and `Decisions` |
| [`.specs/service/specs/06-configuration.md`](../service/specs/06-configuration.md) | Add `[oauth21.cimd]` default block, section reference (`CimdConfig`, `CimdHostPattern`), closed-domain load validation, cross-field checks, defaults summary rows, and `Decisions` |
| [`.specs/service/specs/07-telemetry-and-audit.md`](../service/specs/07-telemetry-and-audit.md) | Add CIMD no-body-logging hygiene rule and mandatory `CimdFetchRejected` audit event specification |
| [`.specs/service/specs/canonical-types.schema.json`](../service/specs/canonical-types.schema.json) | Add `ClientMetadataDocument`, `CimdRejectionReason`, and `CimdConfig` `$defs`; append `cimd_fetch_rejected` to `AuditEventType` (and extend #82's `OAuthServerMetadata` on merge) |

Prerequisite change specs own adjacent surface and are referenced rather than restated:

- [`2026-12-01-oauth21_authorization_server.md`](2026-12-01-oauth21_authorization_server.md) (#82) owns the `[oauth21]` configuration section, `ClientResolver` port trait, `ResolvedClient` domain model, `GET /.well-known/oauth-authorization-server`, `/authorize`, `/token` OAuth 2.1 authorization-code grant, and `Error::InvalidClient` (with `OAuthErrorEnvelope`'s `invalid_client` error code).
- [`2026-12-01-multi_audience_session_isolation.md`](2026-12-01-multi_audience_session_isolation.md) (#81) owns client display metadata propagation on sessions listed via `GET /internal/users/{id}/sessions`.

Both prerequisite files live on their own pull requests (#85 for #82, #84 for #81) and are not on this branch yet, so the two links above resolve only once those pull requests land; repoint them to `merged/` if the prerequisites are folded into the canonical spec before this change is.

---

## Proposed changes

### `.specs/service/specs/01-domain-model.md` → Entities (Add)

> ### ClientMetadataDocument and CimdRejectionReason (`domain/cimd.rs`)
>
> ```rust
> struct ClientMetadataDocument {
>     client_id: String,                                  // validated canonical https:// URL; exact match to fetch URL
>     redirect_uris: Vec<String>,                         // non-empty, validated URIs (at most 32 entries)
>     token_endpoint_auth_method: TokenEndpointAuthMethod, // always TokenEndpointAuthMethod::None ("none")
>     client_name: Option<String>,                        // sanitised: control chars stripped, trimmed, <= 120 chars
>     client_uri: Option<HttpsUrl>,                       // sanitised: valid https:// URL, <= 2048 bytes, no userinfo
>     logo_uri: Option<HttpsUrl>,                         // sanitised: valid https:// URL, <= 2048 bytes, no userinfo
> }
>
> enum CimdRejectionReason {
>     SsrfBlocked,
>     InvalidUrl,
>     Timeout,
>     Oversized,
>     FetchFailed,
>     InvalidContentType,
>     InvalidJson,
>     ClientIdMismatch,
>     RedirectUriMismatch,
>     UnsupportedAuthMethod,
> }
> ```
>
> `ClientMetadataDocument` is the validated, sanitised representation of a fetched OAuth 2.1 Client ID Metadata Document. Validation is pure and lives in `crates/core`: only documents whose `client_id` matches the requested URL verbatim, whose `redirect_uris` array is non-empty and contains only valid redirect URIs, whose `token_endpoint_auth_method` is `"none"` or omitted, and which carry neither a `client_secret` nor a `client_secret_expires_at` member can construct one. Optional display fields (`client_name`, `client_uri`, `logo_uri`) are sanitised during construction so control characters, over-length text, and non-`https://` URIs are unrepresentable in the validated entity.
>
> Converting a `ClientMetadataDocument` into `ResolvedClient` (#82) copies `client_id`, `redirect_uris`, and `token_endpoint_auth_method` (`TokenEndpointAuthMethod::None`), converts `client_uri` and `logo_uri` to `Option<String>`, and populates the required non-empty `ResolvedClient.client_name` from `doc.client_name` when present or falls back to the `client_id` URL's ASCII-lowercase host (truncated to 120 characters) when absent. Those display fields feed the consent transaction (#82), and `client_name` additionally populates the `oauth_client` session record and session list (#81).
>
> `CimdRejectionReason` (`Copy`) is the closed classification enum for every CIMD fetch or validation refusal. It serialises as lowercase `snake_case` (`ssrf_blocked`, `invalid_url`, `timeout`, `oversized`, `fetch_failed`, `invalid_content_type`, `invalid_json`, `client_id_mismatch`, `redirect_uri_mismatch`, `unsupported_auth_method`) and populates `AuditEvent.detail.reason` on mandatory audit events.

### `.specs/service/specs/01-domain-model.md` → Entities → AuditEvent (`domain/audit.rs`) (Modify)

Append `CimdFetchRejected` (`cimd_fetch_rejected`) to the `AuditEventType` variant list after `StoreError` (and add `CimdFetchRejected` / `cimd_fetch_rejected` to `AuditFailure`):

> `AuditEventType` variants: `TokenExchange`, `TokenRefresh`, `TokenRevocation`, `SessionRevoked`, `AllSessionsRevoked`, `UserCreated`, `UserUpdated`, `UserSuspended`, `UserDeleted`, `ValidationFailed`, `RegistrationDenied`, `ProviderError`, `Unauthorized`, `ThrottleExceeded`, `RefreshTokenReuse`, `MissingCredential`, `InvalidCredential`, `NotConfigured`, `StoreError`, `CimdFetchRejected`. `AuditFailure` gains `CimdFetchRejected` (`cimd_fetch_rejected`).

### `.specs/service/specs/01-domain-model.md` → Entities → SecurityEvent and ClientAddr (`domain/audit.rs`) (Modify)

Append after the `AdminMutationKind` paragraph:

> `SecurityEvent` gains `CimdFetchRejected { reason: CimdRejectionReason }`. It renders as `AuditEventType::CimdFetchRejected` at `AuditSeverity::Warning` with `AuditOutcome::Failure(AuditFailure::CimdFetchRejected)`. The emitted event carries `detail.reason` set to the `CimdRejectionReason` snake_case string and `detail.client_id` set to the requested `client_id` (control characters stripped and truncated to 256 characters). It never carries upstream response bodies or resolved internal IP addresses.

### `.specs/service/specs/02-ports-and-adapters.md` → Adapter inventory (Modify)

Add one row to the adapter inventory table (implementing the `ClientResolver` port introduced by #82):

> | ClientResolver | CIMD (HTTP) | `adapters/cimd` | SSRF-hardened `reqwest::Client` with DNS-pinned IP validation, 0 redirects, `.no_proxy()`, streaming byte cap, and bounded LRU/TTL cache |

### `.specs/service/specs/02-ports-and-adapters.md` → Shared OIDC utilities (`adapters/shared`) (Modify)

Replace the `http::read_bounded_bytes(response)` bullet with (the `http::read_bounded(provider, response)` bullet that follows it is unchanged):

> - `http::read_bounded_bytes_with_limit(response, max_bytes)` — generalises `http::read_bounded_bytes` over an explicit byte ceiling: it rejects an honest `Content-Length` above `max_bytes` before reading a byte, and aborts mid-stream the instant the running chunk total exceeds `max_bytes`, returning `BoundedBodyError::OverLimit { limit_bytes: max_bytes }` — it fails at the ceiling rather than after it, because a truncated success payload is garbage that must never reach a parser. `http::read_bounded_bytes(response)`, the transport's success-body accumulator, delegates to it with `MAX_UPSTREAM_BODY_BYTES` (64 KiB); the CIMD fetcher calls it with `oauth21.cimd.max_body_bytes` (default 16 KiB).

### `.specs/service/specs/02-ports-and-adapters.md` → CIMD HTTP boundary and bounded cache (`adapters/cimd`) (Add — after `Shared OIDC utilities (`adapters/shared`)`)

Add a new top-level section after `## Shared OIDC utilities (`adapters/shared`)` (peer to `## Webhook adapter contract`):

> ## CIMD HTTP boundary and bounded cache (`adapters/cimd`)
>
> Every outbound fetch of a Client ID Metadata Document is issued by `adapters/cimd::CimdClientResolver` and by nothing else — it never shares `ProviderTransport`'s client. `ProviderTransport` calls operator-configured identity providers on compile-time 5s/10s timeouts and a 64 KiB cap; `CimdClientResolver` fetches untrusted, caller-supplied URLs and owns five controls:
>
> - **Dedicated hardened client.** Built once per resolver instance from `[oauth21.cimd]` with `https_only(true)` (overridable only under `#[cfg(test)]` for loopback fixtures), `redirect::Policy::none()` (0 redirects), `.no_proxy()` (disabling ambient `HTTP_PROXY`/`HTTPS_PROXY` environment variables so proxies cannot bypass DNS/IP checks), `connect_timeout` clamped to `timeout_ms`, and total request `timeout` set to `timeout_ms`. No cookie store, no default credentials or `Authorization`/`Referer` headers, and no automatic response decompression are enabled (the `gzip`/`brotli`/`deflate`/`zstd` reqwest features stay off for this client, so the byte cap applies to exactly the bytes that are parsed); every request carries the fixed `User-Agent: oidc-exchange-cimd/<crate version>`. One `timeout_ms` budget, enforced by a single outer `tokio::time::timeout(timeout_ms)`, covers the whole cold resolution: waiting on the per-key single-flight gate, waiting for a concurrency permit, DNS lookup, connect, TLS handshake, status/header inspection, and the bounded body stream. Expiry anywhere in that span is `CimdRejectionReason::Timeout`. A `#[cfg(test)]`-only fetch-origin override (never compiled into a release build) lets the adapter's own unit tests send the already-validated request to a loopback `http://` fixture; it replaces only the connect target, after every URL, host-policy, and DNS/IP check has run against the original `client_id`.
> - **DNS-pinned SSRF guard (`SsrfSafeDnsResolver`).** Implements `reqwest::dns::Resolve` over a pluggable `DnsLookup` trait (backed by `tokio::net::lookup_host` in production). Before any TCP connection is opened, the resolver looks up the hostname once, checks every returned `IpAddr` against the closed IP blocklist, and fails closed with a typed `SsrfBlockedError` if **any** returned address is blocked (an empty answer or a lookup error is an ordinary resolution failure, `fetch_failed`). On success it hands the validated `SocketAddr` list directly to `reqwest`/`hyper`, which connects to the validated IP while preserving the original hostname for TLS SNI and certificate hostname verification. No second DNS lookup occurs, closing the DNS-rebinding TOCTOU window; a pooled connection is only ever reused toward an address that passed this check. `reqwest` wraps resolver errors in its own connect error, so the adapter classifies a failed send by walking the `std::error::Error::source()` chain: an `SsrfBlockedError` anywhere in the chain is `SsrfBlocked`, anything else that is not a timeout is `FetchFailed`. `reqwest` never consults a DNS resolver for an IP-literal host, so literal hosts are checked against the same blocklist before the request is built (see `CIMD client resolution`, step 4).
> - **Closed IP blocklist.** Rejects:
>   - IPv4: `0.0.0.0/8` (unspecified / "this network"), `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` (RFC 1918 private), `100.64.0.0/10` (RFC 6598 CGNAT), `127.0.0.0/8` (loopback), `169.254.0.0/16` (link-local / cloud metadata), `192.0.0.0/24` (IETF protocol assignments), `192.88.99.0/24` (deprecated 6to4 relay anycast), `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` (documentation), `198.18.0.0/15` (benchmarking), `224.0.0.0/4` (multicast), and `240.0.0.0/4` (reserved and `255.255.255.255/32` broadcast).
>   - IPv6: fail-closed by default — every address outside global unicast `2000::/3` is blocked, with exactly two exceptions that are unwrapped to their embedded IPv4 address and judged by the full IPv4 blocklist: `::ffff:0:0/96` (IPv4-mapped IPv6) and `64:ff9b::/96` (well-known NAT64, low 32 bits). That default covers `::/128` (unspecified), `::1/128` (loopback), `::/96` (deprecated IPv4-compatible), `::ffff:0:0:0/96` (IPv4-translated), `64:ff9b:1::/48` (local-use NAT64), `100::/64` (discard-only), `5f00::/16` (SRv6 SIDs), `fc00::/7` (unique local), `fe80::/10` (link-local), `fec0::/10` (deprecated site-local), and `ff00::/8` (multicast). Inside `2000::/3` it additionally blocks `2001::/23` (IETF protocol assignments, including Teredo `2001::/32`, benchmarking `2001:2::/48`, and ORCHID), `2001:db8::/32` and `3fff::/20` (documentation), and `2002::/16` (6to4).
> - **Bounded in-memory cache (`CimdCache`) and single-flight discipline.** Stores `Arc<ClientMetadataDocument>` keyed by exact `client_id` URL up to `oauth21.cimd.max_cache_entries` (default `256`). Every insert first purges expired entries (`expires_at <= now`) and, if still at capacity, evicts the least-recently-used entry (`last_accessed`, breaking ties deterministically by earliest `expires_at` then key), asserting `len() <= max_cache_entries` as a postcondition. Only validated documents are ever stored: there is no negative cache, and a failed refresh neither evicts nor extends an existing entry. Concurrent cold fetches for the same `client_id` coalesce behind a per-key single-flight gate: one leader fetches, and every waiter receives the leader's outcome — the validated document, or the same `CimdRejectionReason` — without issuing its own request; the next request after a failure starts a fresh fetch. The in-flight entry is removed when the leader finishes or is dropped (cancellation-safe guard), so the in-flight map never outgrows the number of requests currently waiting. Total concurrent outbound CIMD fetches across distinct keys are capped by a `tokio::sync::Semaphore` (`MAX_CONCURRENT_CIMD_FETCHES = 32`); a request that cannot obtain a permit inside its `timeout_ms` budget is refused as `timeout`. No lock guard is ever held across an `.await` that performs DNS or HTTP I/O, matching the workspace's `clippy.toml` `await-holding-invalid-types` rule.
> - **Pure adapter error return over `ClientResolver`.** `CimdClientResolver` implements #82's `ClientResolver::resolve(&self, client_id: &str) -> Result<Option<ResolvedClient>>` signature unchanged. It holds no `AuditLog` and emits no audit events itself; every CIMD refusal returns `Err(Error::CimdRejected { reason: CimdRejectionReason, detail: String })` so `AppService` receives the exact typed `CimdRejectionReason` without string parsing and emits the mandatory security audit event with full request `ClientAddr` and `user_agent` context. `detail` is an operator-facing string for the tracing warn line only: it may name the `client_id` host, the HTTP status, a declared `Content-Length`, or the violated rule, and never contains response body bytes or resolved IP addresses. `Ok(None)` remains reserved for a `client_id` that is simply unknown (no `"://"`, so never a CIMD candidate). This is the arrangement #82's port section describes: the port does not enumerate error variants, each dynamic resolver owns its own typed one, and `oauth_authorize` intercepts `CimdRejected`, audits it, and returns `InvalidClient`. `CimdClientResolver` returns no other error variant. `CompositeClientResolver` (same module) is the `ClientResolver` that `AppService` holds when CIMD is enabled: it asks `StaticClientResolver` first and consults `CimdClientResolver` only for a non-static `client_id` containing `"://"`.

### `.specs/service/specs/02-ports-and-adapters.md` → Mock adapters (`crates/test-utils`) (Modify)

Append to the paragraph:

> `crates/adapters/src/cimd` additionally exposes a `DnsLookup` test seam (and `crates/test-utils` provides deterministic CIMD metadata fixtures) so the adapter's unit tests exercise IP blocklists, DNS rebinding, redirects, timeouts, chunked byte caps, and cache eviction without live network DNS; together with the `#[cfg(test)]` fetch-origin override they are the only way a loopback fixture is ever reached. Server E2E tests cannot see `#[cfg(test)]` items of another crate, so they drive `/authorize` through #82's `MockClientResolver` returning `Ok(Some(..))` or `Err(Error::CimdRejected { .. })`.

### `.specs/service/specs/02-ports-and-adapters.md` → Assumptions and open questions → Decisions (Add)

> - *Dedicated HTTP client for CIMD, separate from `ProviderTransport`.* **`CimdClientResolver` builds its own `reqwest::Client` with `.no_proxy()`, `https_only(true)`, custom `SsrfSafeDnsResolver`, `redirect::Policy::none()`, and operator-configured `timeout_ms`.** `ProviderTransport` serves operator-trusted identity providers on compile-time 5s/10s timeouts and a 64 KiB cap; CIMD fetches caller-supplied URLs and requires DNS-pinned IP validation, proxy suppression, and tighter per-deployment bounds.
> - *DNS pinning via `reqwest::dns::Resolve`, not pre-check plus normal connect.* **DNS resolution and IP blocklist checks run inside a custom `Resolve` hook that hands validated `SocketAddr`s directly to `hyper`.** Pre-resolving and then passing the hostname back to a standard client leaves a DNS-rebinding TOCTOU window; rewriting the URL to an IP literal breaks TLS SNI and certificate verification. A custom `Resolve` closes rebinding while preserving standard TLS hostname verification.
> - *Reject the host if any resolved IP is blocked.* **A multi-record A/AAAA answer containing even one blocked address fails closed with `ssrf_blocked`.** Filtering out blocked addresses and connecting to a remaining public address would let split-horizon or attacker-crafted dual records slip past monitoring without alerting, and legitimate public metadata hosts do not advertise RFC 1918 or link-local records.
> - *Disable ambient HTTP proxies on CIMD fetches.* **The CIMD client sets `.no_proxy()`.** Standard `HTTP_PROXY`/`HTTPS_PROXY` resolution delegates hostname lookup to the proxy, bypassing `SsrfSafeDnsResolver` and potentially exposing proxy-reachable internal hosts.

### `.specs/service/specs/03-service-flows.md` → CIMD client resolution (Add — after `Audit emission (`service/mod.rs`)`)

Add a new top-level section after `## Audit emission (`service/mod.rs`)`:

> ## CIMD client resolution (`service/oauth21.rs` + `adapters/cimd`)
>
> Runs when `GET /authorize` (`oauth_authorize`, #82) resolves a `client_id` through the `ClientResolver` port (#82). `POST /token` (`oauth_exchange_code` and `refresh`) verifies `client_id` — and `redirect_uri` for `authorization_code` — against the persisted `AuthorizationCode` or `Session` created after `/authorize` and never issues an outbound CIMD fetch. Resolution is ordered, fail-closed, and emits a mandatory `SecurityEvent::CimdFetchRejected` on every CIMD refusal.
>
> ```
> client_id ──► 1. Static [oauth21.clients.*] match? ──yes──► static ResolvedClient (no I/O; #82 exact redirect_uri)
>                      │ no
>                      ▼
>               2. oauth21.cimd.enabled && contains "://"? ──no──► 400 invalid_client (no I/O, no CIMD audit)
>                      │ yes
>                      ▼
>               3. Pre-network URL validation     ──err──► audit(invalid_url)           ─► 400 invalid_client
>               4. Literal-IP & host policy check ──err──► audit(ssrf_blocked)          ─► 400 invalid_client
>               5. Bounded cache lookup           ──hit──► step 8 (redirect_uri check)
>               6. SSRF-hardened GET + body cap   ──err──► audit(reason)                ─► 400 invalid_client
>               7. Document validation + cache    ──err──► audit(reason)                ─► 400 invalid_client
>               8. redirect_uri verification      ──err──► audit(redirect_uri_mismatch) ─► 400 invalid_client
>                      │ ok
>                      ▼
>               ResolvedClient (public, PKCE required, sanitised display fields)
> ```
>
> 1. **Static lookup first.** Exact lookup in `[oauth21.clients.*]`. A matching static entry is returned directly with zero URL parsing or network I/O, even if its key is an `https://` URL and regardless of `oauth21.cimd.enabled`; `oauth_authorize` applies #82's static exact `redirect_uri` check (`Error::InvalidRequest` on mismatch).
> 2. **CIMD gate and dispatch.** When no static entry matches: if `oauth21.cimd.enabled = false`, reject with `Error::InvalidClient` without network I/O. If `oauth21.cimd.enabled = true` and `client_id` does not contain `"://"`, treat it as an unknown static client (`Ok(None)` → `Error::InvalidClient`, no CIMD audit event). Any non-static `client_id` containing `"://"` when `oauth21.cimd.enabled = true` enters the CIMD pipeline below; `oauth_authorize` recognises this CIMD resolution branch by the same predicate (`oauth21.cimd.enabled && !is_static_client && client_id.contains("://")`), where `is_static_client` means the `client_id` equals the `client_id` of a configured `[oauth21.clients.*]` entry in the `Config` that `AppService` already holds (`ResolvedClient` carries no provenance field, and #82's type is left unchanged).
> 3. **Pre-network URL validation (`invalid_url`).** Runs before any host-policy or DNS work:
>    - `client_id` must be ASCII-only, non-empty, at most `2048` bytes, and contain no control characters, ASCII whitespace, or raw backslash (`'\\'`).
>    - Must start with exact lowercase `"https://"`.
>    - Raw input must contain no `'?'` (query string rejected strictly) and no `'#'` (fragment rejected strictly).
>    - Raw authority must contain no `'@'` (userinfo rejected) and no `'%'` (a percent-encoded host is rejected rather than decoded); parsed `url.username()` must be empty and `url.password()` must be `None`.
>    - Raw path substring (inspected **before** `url::Url` dot-segment normalisation) must start with `'/'`, have length greater than `1`, contain at least one non-empty segment, and contain no segment equal to `"."` or `".."` either literally or after ASCII case-insensitive percent-decoding (rejecting `/%2e/`, `/%2e%2e/`, `/.%2e/`, `/%2e./`).
>    - Must parse via `url::Url::parse` with a non-empty host; a DNS host ending with a trailing `'.'` is rejected as `invalid_url`. An explicit port is permitted (the draft allows one); port `0` is rejected.
>    - These rules are deliberately stricter than `draft-ietf-oauth-client-id-metadata-document` §3 in two places: the draft says a query string SHOULD NOT be present (here it is refused), and it requires only *a* path component (here the root path `/` alone is refused, per issue #83).
> 4. **Literal-IP check and host policy (`ssrf_blocked`).** Normalise host to ASCII lowercase and effective port to `url.port().unwrap_or(443)`:
>    - If the parsed host is `url::Host::Ipv4` or `url::Host::Ipv6` and matches the closed IP blocklist, reject immediately with `ssrf_blocked` before host-list or DNS evaluation (the closed IP blocklist cannot be overridden by `allowed_hosts`). The check uses the parsed host, not the raw text, so the WHATWG shorthand, octal, hexadecimal, and single-integer IPv4 spellings (`127.1`, `0177.0.0.1`, `0x7f.0.0.1`, `2130706433`) are all judged as the address they denote. This is the only guard for literal hosts, because `reqwest` performs no DNS lookup for them. A public IP literal passes this bullet but can never match a `CimdHostPattern`, so it is refused whenever `allowed_hosts` is non-empty.
>    - Check `oauth21.cimd.blocked_hosts` first (deny-overrides): a portless host or `*.domain` wildcard matches the host on **every** port; an explicit `host:port` entry matches that exact `(host, port)`. Any match rejects with `ssrf_blocked`.
>    - If `oauth21.cimd.allowed_hosts` is non-empty, require a match: a portless host or `*.domain` wildcard matches on port `443` only; an explicit `host:port` entry matches that exact `(host, port)`. No match rejects with `ssrf_blocked`.
> 5. **Cache lookup.** Check `CimdCache` by exact `client_id` string. On a fresh hit (`now < expires_at`), update `last_accessed`, map the cached `ClientMetadataDocument` to `ResolvedClient`, and jump to step 8 (`redirect_uri` check). On miss or expiry, start the `timeout_ms` budget, enter per-key single-flight (a waiter takes the leader's outcome and skips steps 6–7), acquire a permit from `MAX_CONCURRENT_CIMD_FETCHES` (32), and re-check cache freshness before issuing an outbound request. Budget expiry while waiting → `timeout`.
> 6. **SSRF-hardened HTTP fetch.** Issue `GET <client_id>` with `Accept: application/json` through `CimdClientResolver`'s dedicated client, inside the budget started in step 5:
>    - Timeout during DNS, connect, TLS, headers, or body read → `timeout`.
>    - Blocked IP from `SsrfSafeDnsResolver` → `ssrf_blocked`. A lookup error or an empty DNS answer is not an SSRF signal → `fetch_failed`.
>    - HTTP status inspected before any body byte is read: any `3xx` redirect status → `ssrf_blocked`; any status other than `200 OK` → `fetch_failed`; non-timeout transport/DNS/TLS error → `fetch_failed`.
>    - `Content-Type` header must be present with media type `application/json` (ASCII case-insensitive, optional parameters such as `; charset=utf-8` permitted); otherwise → `invalid_content_type` without reading the body.
>    - Read body via `read_bounded_bytes_with_limit(response, max_body_bytes)`; exceeding the cap via `Content-Length` or mid-stream → `oversized`.
> 7. **Document validation and cache write.** Parse bounded bytes as a JSON object (malformed JSON or non-object → `invalid_json`):
>    - Members are read by name; unknown members are ignored, and a duplicated member name among the validated members below → `invalid_json`.
>    - `client_id`: required JSON string equal to the requested `client_id` verbatim (simple string comparison, draft §4.1); missing, non-string, or mismatch → `client_id_mismatch`.
>    - `client_secret` and `client_secret_expires_at`: must both be absent (draft §4.1: these properties MUST NOT be used); either one present, with any value → `unsupported_auth_method`.
>    - `token_endpoint_auth_method`: optional JSON string; omitted or `"none"` is accepted (narrowed to `TokenEndpointAuthMethod::None`); any other value (`"client_secret_basic"`, `"client_secret_post"`, `"private_key_jwt"`, `"client_secret_jwt"`, etc.) or non-string → `unsupported_auth_method`.
>    - `grant_types`: optional JSON array of strings; when present must contain `"authorization_code"`, else `invalid_json`.
>    - `response_types`: optional JSON array of strings; when present must contain `"code"`, else `invalid_json`.
>    - `redirect_uris`: required non-empty JSON array of at most `32` strings, each at most `2048` bytes. Each entry must parse as a valid absolute URI with no fragment (`#`) and an admitted scheme: `https://` (non-empty host), loopback `http://127.0.0.1`, `http://[::1]`, or `http://localhost`, or a custom private-use scheme (RFC 8252 §7.1). Schemes are compared ASCII case-insensitively, and the closed denylist of schemes that are never admitted is `javascript`, `data`, `vbscript`, `blob`, and `file`, alongside non-loopback `http`. No entry may carry userinfo. This is exactly the admitted set #82 applies to static `[oauth21.clients.*]` `redirect_uris`. Any violation → `invalid_json`; one bad entry rejects the whole document rather than being dropped.
>    - Optional display fields: non-string JSON values for `client_name`, `client_uri`, or `logo_uri` → `invalid_json`. Valid strings are sanitised:
>      - `client_name`: control characters stripped, trimmed, truncated to `120` Unicode scalar values, re-trimmed; empty becomes `None` (on conversion to `ResolvedClient`, `None` falls back to the `client_id` URL's ASCII-lowercase host, bounded to `120` characters).
>      - `client_uri` and `logo_uri`: control characters stripped, trimmed; must be at most `2048` bytes and parse as an `https://` URL with a non-empty host and no `userinfo`; any non-conforming value is dropped to `None` (logged at `debug` with the field name only, never the value). Neither URL is ever fetched by the service.
>    - **Cache storage.** Parse response `Cache-Control` header(s) per RFC 9111 (case-insensitive directives, optional quoted `max-age` value). If `no-store`, `no-cache`, `private`, `max-age=0`, or an unparseable `max-age` is present, do not cache. Otherwise compute `ttl = min(max_age.unwrap_or(cache_ttl), cache_ttl)` (taking the minimum if multiple `max-age` directives appear; `s-maxage`, `Expires`, and `Age` are ignored, the `cache_ttl` clamp bounding any resulting staleness) and store the validated `Arc<ClientMetadataDocument>` with `expires_at = now + ttl`. Errors at steps 6 or 7 never populate or overwrite the cache.
>    - Any refusal in steps 3–7 returns `Err(Error::CimdRejected { reason, detail })` from `CimdClientResolver::resolve`.
> 8. **`redirect_uri` verification (`redirect_uri_mismatch`).** In `oauth_authorize`, for a CIMD-resolved client, compare the request's `redirect_uri` against `resolved_client.redirect_uris`:
>    - No wildcards and no prefix matching. A requested `redirect_uri` longer than `2048` bytes never matches.
>    - **RFC 8252 §7.3 loopback IP port flexibility:** when a registered entry uses scheme `http` with IP literal host `127.0.0.1` or `[::1]`, a requested `redirect_uri` with the same scheme, the same IP literal host, and byte-identical path and query (and no userinfo or fragment) matches regardless of port (`1..=65535` or default port). `127.0.0.1` and `[::1]` are not interchangeable, and no other `127.0.0.0/8` address qualifies. The requested URI, with its actual port, is the value snapshotted on `AuthTransaction` and later compared at `POST /token`.
>    - **All other URIs** (`https://`, `http://localhost`, and custom private-use schemes): exact byte-for-byte string equality with one registered entry.
>    - Failure emits `SecurityEvent::CimdFetchRejected { reason: RedirectUriMismatch }` and returns `Error::InvalidClient` without redirecting.
>    - This step is the CIMD `redirect_uri` verification that step 1 of #82's `oauth_authorize` defers to this change: #82 applies its exact-string comparison and `Error::InvalidRequest` outcome to static clients only, and step 1's ordering and `ResolvedClient` are unchanged. A missing `redirect_uri` parameter, or a `client_id` or `redirect_uri` longer than `2048` bytes, is still #82's `Error::InvalidRequest` and is checked before the resolver is called, so it never triggers a fetch.
> 9. **Audit emission on refusal.** `AppService` intercepts every `Err(Error::CimdRejected { reason, detail })` from steps 3–7 as well as step 8's `RedirectUriMismatch`, emits `SecurityEvent::CimdFetchRejected { reason }` through `emit_security_event_with_detail` (supplying `detail.reason` and `detail.client_id`) on the mandatory audit channel with the request's `ClientAddr` and bounded `user_agent`, and returns `Error::InvalidClient { reason: detail }`. Single-flight waiters each emit their own event, since each is a refused request. Under `audit.durability = "enforce"`, an audit-sink failure is recorded through the durability contract without replacing the terminal `400 invalid_client` response or permitting the blocked client: the `Error::SecurityAuditDurability` that `emit_security_event_with_detail` returns is logged and discarded here, never propagated.
>
> `GET /authorize` sits behind the public per-IP throttle like every public route ([04-http-api.md](04-http-api.md)), so the throttle, the single-flight gate, and the 32-permit semaphore together bound how many outbound fetches one caller can cause. Because failures are never cached (draft §4.4), a caller can still make the service re-request a failing URL once per admitted request; the throttle is the control for that.

### `.specs/service/specs/03-service-flows.md` → Assumptions and open questions → Decisions (Add)

> - *Static clients take precedence over CIMD.* **`[oauth21.clients.*]` is checked before URL parsing or outbound HTTP.** Lets an operator statically pin or override an `https://` `client_id` without enabling CIMD or incurring network I/O, and keeps non-URL unknown `client_id` values off the CIMD audit path.
> - *Reject query strings on CIMD `client_id` URLs.* **Any `?` in a CIMD `client_id` is rejected as `invalid_url` before network I/O.** Removes the cheapest way to mint unlimited distinct cache keys for one document (`?v=1`, `?v=2`, …) and hardens the draft's rule: `draft-ietf-oauth-client-id-metadata-document` §3 says a query string SHOULD NOT be present. It does not make eviction pressure impossible — a host the attacker controls can still serve many paths — which is why the cache is bounded and LRU rather than relied on for availability.
> - *Inspect raw path segments before URL parsing.* **Dot segments (`.`, `..`, and percent-encoded `%2e`) are rejected on the unparsed path string.** WHATWG `url::Url::parse` normalises dot segments silently before callers inspect `url.path()`, which would otherwise admit non-canonical `client_id` URLs.
> - *RFC 8252 §7.3 port flexibility for loopback IP literals only.* **`http://127.0.0.1` and `http://[::1]` match across ephemeral ports; `http://localhost`, `https://`, and custom schemes require exact string equality.** Native MCP CLI and desktop clients bind ephemeral loopback ports at runtime per OAuth 2.1 §8.4.2; keeping `http://localhost` exact-match avoids DNS/`/etc/hosts` ambiguity while still permitting fixed-port `localhost` callbacks. This is a deliberate relaxation of the draft's §4.5 ("an exact match of a registered redirect URI"), limited to the one case RFC 8252 §7.3 requires authorization servers to allow.
> - *Sanitise display URLs to `None` rather than rejecting the client.* **Invalid or non-`https://` `client_uri` and `logo_uri` values are dropped to `None`, while non-string JSON types fail as `invalid_json`.** Mirrors `SessionLocation::new`: guarantees that `javascript:`/`data:`/`http:` links can never reach the consent UI (#82) without breaking otherwise valid clients whose optional homepage link is misformatted.
> - *Ten closed rejection reasons, covering every refusal path.* **`CimdRejectionReason` carries the eight protocol/SSRF reasons (`ssrf_blocked`, `invalid_url`, `timeout`, `oversized`, `invalid_json`, `client_id_mismatch`, `redirect_uri_mismatch`, `unsupported_auth_method`) plus `fetch_failed` and `invalid_content_type`.** Separating non-200 HTTP/TLS/DNS faults (`fetch_failed`) and wrong `Content-Type` headers (`invalid_content_type`) prevents mislabelling an upstream 503 or HTML error page as `invalid_json` in operator alerts. A DNS failure or empty answer is likewise `fetch_failed`, keeping `ssrf_blocked` an alert-worthy signal that a blocked address or host was actually targeted.
> - *An omitted `token_endpoint_auth_method` is treated as `"none"`.* **A document without the member is admitted as a public client.** RFC 7591 §2 defaults an omitted value to `client_secret_basic`, which the draft (§4.1) forbids for these clients, so a literal reading would reject every document that leaves it out. Issue #83 asks for omitted to be accepted; the server only ever runs the public-client PKCE flow for CIMD clients, so the lenient reading grants nothing extra, and a document that carries `client_secret` is still refused.
> - *A CIMD `redirect_uri` mismatch is `invalid_client`, not `invalid_request`.* **Step 8 returns `Error::InvalidClient` where #82's static-client path returns `Error::InvalidRequest`.** Issue #83 asks for one fixed response for every CIMD refusal, so a caller cannot tell a fetch failure from a document that lacks the requested redirect URI, and so cannot probe which redirect URIs a third party's document lists without reading it. Both paths are direct `400`s that never redirect.
> - *Single-flight waiters share the leader's failure.* **A waiter is refused with the leader's `CimdRejectionReason` instead of retrying.** Sharing an in-flight outcome is not caching (nothing outlives the fetch), and retrying per waiter would turn one slow metadata host into a queue of sequential fetches holding request handlers.

### `.specs/service/specs/04-http-api.md` → Routes (Add)

> ### CIMD metadata advertisement and error handling
>
> - **RFC 8414 advertisement (`GET /.well-known/oauth-authorization-server`, introduced by #82).** When `oauth21.cimd.enabled = true`, the authorization-server metadata JSON includes `"client_id_metadata_document_supported": true`. When `oauth21.cimd.enabled = false` (the default), the member is omitted (`draft-ietf-oauth-client-id-metadata-document` §5 registers it as an OPTIONAL boolean, so a client reads absence as unsupported). The route keeps #82's `Cache-Control: public, max-age=300`. `GET /.well-known/openid-configuration` is unchanged and does not emit this member.
> - **Non-redirecting failure at `GET /authorize`.** Any CIMD URL validation, SSRF, timeout, byte-cap, metadata validation, or `redirect_uri` failure returns HTTP `400` directly with the RFC 6749 §5.2 JSON envelope `{"error":"invalid_client","error_description":"client authentication or identification failed"}` (`Error::InvalidClient`'s static `client_description()`, matching #82) and no `Location` redirect. `POST /token` verifies `client_id` and `redirect_uri` against the persisted `AuthorizationCode` or `Session` without re-fetching remote CIMD metadata. Internal DNS answers, blocked IPs, upstream HTTP statuses, TLS errors, and response body bytes never cross the HTTP boundary.

### `.specs/service/specs/04-http-api.md` → Bootstrap (`main.rs` + `bootstrap.rs`) (Modify)

Append to step 4 (`bootstrap::build_service`):

> When `server.role` is `exchange` or `all` and both `oauth21.enabled = true` and `oauth21.cimd.enabled = true`, `build_service` constructs `CimdClientResolver` from the validated `config.oauth21.cimd` and composes it after the static `[oauth21.clients.*]` resolver in `CompositeClientResolver`, suppressing #82's empty-static-clients startup warning because dynamic CIMD resolution is active. When `oauth21.cimd.enabled = false` or under `role = "admin"`, no CIMD HTTP client or cache is constructed. The same bootstrap path backs hyper, Lambda, and FFI runtimes.

### `.specs/service/specs/04-http-api.md` → Error mapping (`error.rs`) (Modify)

Add one row to the domain-error mapping table:

> | `CimdRejected` | 400 | `invalid_client` |
>
> `Error::CimdRejected { reason: CimdRejectionReason, detail: String }` carries the same fixed static `client_description()` as `Error::InvalidClient` (`"client authentication or identification failed"`). `AppService` intercepts it to emit `SecurityEvent::CimdFetchRejected { reason }` and return `Error::InvalidClient`, and the direct mapping guarantees defense-in-depth so an unintercepted `CimdRejected` never surfaces as `500` or leaks internal details.

### `.specs/service/specs/04-http-api.md` → Assumptions and open questions → Decisions (Add)

> - *Omit `client_id_metadata_document_supported` when disabled.* **Emit `"client_id_metadata_document_supported": true` only when `oauth21.cimd.enabled = true`; omit it when `false`.** The member is OPTIONAL in the draft's §5 registration, so absence reads as unsupported; omitting it mirrors `well_known.rs`'s existing rule of omitting disabled capabilities (such as `id_token` when `grants.id_token = false`) so default deployments expose minimal metadata.
> - *Direct `400 invalid_client`, never redirect on CIMD failure.* **Every CIMD refusal at `/authorize` returns a direct JSON `400 invalid_client` response with a fixed static description.** Per OAuth 2.1 §4.1.2.1, an authorization server must not redirect to an unverified `redirect_uri` when client identification fails, and a single static description prevents callers from using `/authorize` as an internal network or SSRF oracle.

### `.specs/service/specs/06-configuration.md` → Committed default (`config/default.toml`) (Modify)

Append to the committed default TOML block:

> ```toml
> [oauth21.cimd]
> enabled = false
> max_body_bytes = 16384
> timeout_ms = 5000
> cache_ttl = "5m"
> max_cache_entries = 256
> allowed_hosts = []
> blocked_hosts = []
> ```

### `.specs/service/specs/06-configuration.md` → Sections (Add)

> ### `[oauth21.cimd]`
>
> Opt-in Client ID Metadata Documents (CIMD) resolution for the OAuth 2.1 Authorization Server (#82), resolved into `CimdConfig`. Off by default (`enabled = false`); enabling it requires `[oauth21].enabled = true`.
>
> - `enabled` (`bool`, default `false`) — whether `https://` URL `client_id` values not found in `[oauth21.clients.*]` are fetched as CIMD documents.
> - `max_body_bytes` (`usize`, default `16384`) — hard streaming ceiling on fetched metadata document bodies, bounded at load to `1024..=65536` (1 KiB to 64 KiB).
> - `timeout_ms` (`u64` milliseconds, default `5000`, narrowed to `Duration` in `CimdConfig`) — total timeout covering DNS lookup, connect, TLS, headers, and body read, bounded at load to `500..=30000` ms and, when `oauth21.cimd.enabled = true`, at most `server.request_timeout`.
> - `cache_ttl` (duration string, default `"5m"`, narrowed to `Duration` / `cache_ttl_secs` in `CimdConfig`) — default and maximum in-memory cache TTL for validated metadata documents (honouring shorter `Cache-Control: max-age` and skipping cache on `no-store`/`no-cache`/`private`/`max-age=0`), bounded at load to `1s..=24h` (`1..=86400` seconds).
> - `max_cache_entries` (`usize`, default `256`) — maximum cached metadata documents per process (expired-first then LRU eviction), bounded at load to `1..=4096`.
> - `allowed_hosts` (`Vec<CimdHostPattern>`, default `[]`, at most `256` entries) — when empty, any public HTTPS host not matched by `blocked_hosts` is permitted; when non-empty, only matching hosts are permitted. The closed IP blocklist always runs ahead of `allowed_hosts` and cannot be overridden by it.
> - `blocked_hosts` (`Vec<CimdHostPattern>`, default `[]`, at most `256` entries) — explicit host denylist. Always takes precedence over `allowed_hosts` when both are configured.
>
> Each entry in `allowed_hosts` and `blocked_hosts` is validated at load as a `CimdHostPattern`: ASCII-only DNS host pattern, non-empty, at most `256` bytes, with no scheme, path, query, fragment, userinfo, IP literal, or whitespace. Supported forms are an exact hostname (`claude.ai`), a single-leading-wildcard domain with at least two domain labels after `*.` and no port suffix (`*.example.com`, matching at least one subdomain label and never the bare apex; single-label `*.com` is rejected), or an exact `hostname:port` (`staging.example.com:8443`, port `1..=65535`). Entries are normalised at load to ASCII lowercase with any trailing `.` stripped. An explicit `:443` suffix retains `port = Some(443)` (matching port `443` only), whereas a portless entry retains `port = None`: a portless entry in `blocked_hosts` blocks that host on **every** port, and a portless entry in `allowed_hosts` admits that host on port `443` only.

### `.specs/service/specs/06-configuration.md` → Validation at load (Modify)

Add rows to the closed-domains table:

> | `oauth21.cimd.max_body_bytes` | `usize` | `1024..=65536` |
> | `oauth21.cimd.timeout_ms` | `u64` (narrowed to `Duration`) | `500..=30000` ms (at most `server.request_timeout` when `oauth21.cimd.enabled = true`) |
> | `oauth21.cimd.cache_ttl` | `Duration` | `1s..=24h` (strictly positive, at most `24h`) |
> | `oauth21.cimd.max_cache_entries` | `usize` | `1..=4096` |
> | `oauth21.cimd.allowed_hosts[]`, `blocked_hosts[]` | `CimdHostPattern` | ASCII DNS hostname, `*.domain` wildcard (at least two labels after `*.`, no port), or `host:port` (no scheme/path/query/fragment/userinfo/IP literal); at most 256 entries per list |

Append two cross-field checks to the cross-field checks list:

> - **CIMD requires OAuth 2.1.** Setting `oauth21.cimd.enabled = true` while `oauth21.enabled = false` is rejected at load.
> - **CIMD timeout within request timeout.** When `oauth21.cimd.enabled = true`, `oauth21.cimd.timeout_ms` must not exceed `server.request_timeout`; an outbound metadata fetch that outlives the HTTP request layer is a misconfiguration. When `oauth21.cimd.enabled = false`, this cross-field check does not run so deployments with short `server.request_timeout` values are unaffected.

### `.specs/service/specs/06-configuration.md` → Defaults summary (Modify)

Add rows to the defaults summary table:

> | `oauth21.cimd.enabled` | `false` |
> | `oauth21.cimd.max_body_bytes` / `timeout_ms` | `16384` / `5000` |
> | `oauth21.cimd.cache_ttl` / `max_cache_entries` | `"5m"` / `256` |
> | `oauth21.cimd.allowed_hosts` / `blocked_hosts` | `[]` / `[]` |

### `.specs/service/specs/06-configuration.md` → Assumptions and open questions → Decisions (Add)

> - *Deny overrides allow for CIMD host lists.* **`blocked_hosts` is evaluated before `allowed_hosts`, and portless `blocked_hosts` entries block all ports while portless `allowed_hosts` entries admit port 443 only.** Lets operators carve out sensitive subdomains under a wildcard allowlist (for example allow `*.corp.example`, block `admin.corp.example`) and prevents port-suffix bypasses (`:8443`) of a blocked host.
> - *Fail closed when `oauth21.cimd.enabled = true` without `oauth21.enabled = true`.* **Config resolution rejects the combination at startup.** Silently ignoring `[oauth21.cimd]` would let an operator believe CIMD is active while the OAuth 2.1 endpoints are unmounted.

### `.specs/service/specs/07-telemetry-and-audit.md` → Telemetry hygiene (Modify)

Append after the `Adapter instrumentation` paragraph:

> **CIMD response bodies never enter logs, spans, or errors.** Fetched Client ID Metadata Document bodies are untrusted external bytes and are discarded immediately after bounded JSON deserialisation. Neither tracing events, domain `Error` display strings, nor `AuditEvent.detail` may carry raw response body bytes or excerpts; operational warnings for CIMD refusals record only the bounded `client_id` (or host), the `CimdRejectionReason`, and safe numeric or status metadata. Resolved IP addresses are likewise kept out of `Error` strings and `AuditEvent.detail`; they may appear only in `debug`-level tracing from `SsrfSafeDnsResolver`.

### `.specs/service/specs/07-telemetry-and-audit.md` → Audit (Modify)

Append to the first paragraph after the internal session-revocation sentences:

> CIMD fetch and validation refusals emit `SecurityEvent::CimdFetchRejected { reason }` (`AuditEventType::CimdFetchRejected`, `AuditSeverity::Warning`, `AuditOutcome::Failure(AuditFailure::CimdFetchRejected)`) on the mandatory channel with `detail.reason` carrying the fixed `CimdRejectionReason` value and `detail.client_id` carrying the sanitised, 256-character-bounded `client_id`. Response bodies and resolved internal IP addresses are never written to `detail`. As with `ThrottleExceeded`, an enforce-mode audit-sink failure is recorded through the durability contract without replacing the terminal `400 invalid_client` response or allowing the blocked client.

---

## Type changes

```json
{
  "$comment": "Fragment for 2026-12-01-oauth21_cimd_resolver. Folds into .specs/service/specs/canonical-types.schema.json on merge.",
  "$defs": {
    "CimdRejectionReason": {
      "type": "string",
      "description": "Closed classification enum for OAuth 2.1 CIMD fetch and validation refusals, recorded in AuditEvent.detail.reason.",
      "enum": [
        "ssrf_blocked",
        "invalid_url",
        "timeout",
        "oversized",
        "fetch_failed",
        "invalid_content_type",
        "invalid_json",
        "client_id_mismatch",
        "redirect_uri_mismatch",
        "unsupported_auth_method"
      ]
    },
    "ClientMetadataDocument": {
      "type": "object",
      "description": "Validated and sanitised OAuth 2.1 Client ID Metadata Document (draft-ietf-oauth-client-id-metadata-document). Constructed only after URL, SSRF, schema, auth-method, and display-field sanitisation checks succeed.",
      "required": [
        "client_id",
        "redirect_uris",
        "token_endpoint_auth_method"
      ],
      "additionalProperties": false,
      "properties": {
        "client_id": {
          "$ref": "../../canonical-types.schema.json#/$defs/Url",
          "pattern": "^https://[^\\s/?#@%\\\\]+/[^\\s?#\\\\]+$",
          "maxLength": 2048,
          "description": "Canonical https:// URL with non-root path, no userinfo, no dot segments, no query, and no fragment; exact match to the fetched URL."
        },
        "redirect_uris": {
          "type": "array",
          "minItems": 1,
          "maxItems": 32,
          "items": {
            "$ref": "../../canonical-types.schema.json#/$defs/Url",
            "maxLength": 2048
          },
          "description": "Non-empty list of validated redirect URIs (https://, loopback http://127.0.0.1, http://[::1], http://localhost, or custom private-use schemes; no fragments). A document carrying client_secret or client_secret_expires_at is never admitted, so neither appears here."
        },
        "token_endpoint_auth_method": {
          "type": "string",
          "const": "none",
          "description": "Only public CIMD clients ('none', or omitted in wire JSON) are admitted; confidential auth methods are rejected."
        },
        "client_name": {
          "type": [
            "string",
            "null"
          ],
          "minLength": 1,
          "maxLength": 120,
          "description": "Sanitised display name (control characters stripped, trimmed, <= 120 characters) for consent UI (#82) and session list (#81)."
        },
        "client_uri": {
          "type": [
            "string",
            "null"
          ],
          "format": "uri",
          "pattern": "^https://",
          "maxLength": 2048,
          "description": "Optional sanitised https:// homepage URL; invalid or non-https wire values are dropped to null."
        },
        "logo_uri": {
          "type": [
            "string",
            "null"
          ],
          "format": "uri",
          "pattern": "^https://",
          "maxLength": 2048,
          "description": "Optional sanitised https:// logo URL; invalid or non-https wire values are dropped to null."
        }
      }
    },
    "CimdConfig": {
      "type": "object",
      "description": "Resolved [oauth21.cimd] configuration section.",
      "required": [
        "enabled",
        "max_body_bytes",
        "timeout_ms",
        "cache_ttl_secs",
        "max_cache_entries",
        "allowed_hosts",
        "blocked_hosts"
      ],
      "additionalProperties": false,
      "properties": {
        "enabled": {
          "type": "boolean",
          "default": false
        },
        "max_body_bytes": {
          "type": "integer",
          "minimum": 1024,
          "maximum": 65536,
          "default": 16384
        },
        "timeout_ms": {
          "type": "integer",
          "minimum": 500,
          "maximum": 30000,
          "default": 5000
        },
        "cache_ttl_secs": {
          "type": "integer",
          "minimum": 1,
          "maximum": 86400,
          "default": 300,
          "description": "Parsed from the TOML cache_ttl duration string (default '5m')."
        },
        "max_cache_entries": {
          "type": "integer",
          "minimum": 1,
          "maximum": 4096,
          "default": 256
        },
        "allowed_hosts": {
          "type": "array",
          "maxItems": 256,
          "default": [],
          "items": {
            "$ref": "../../canonical-types.schema.json#/$defs/NonEmptyString",
            "maxLength": 256
          }
        },
        "blocked_hosts": {
          "type": "array",
          "maxItems": 256,
          "default": [],
          "items": {
            "$ref": "../../canonical-types.schema.json#/$defs/NonEmptyString",
            "maxLength": 256
          }
        }
      }
    },
    "AuditEventType": {
      "type": "string",
      "description": "Modified from main: preserves all 19 existing variants in order and appends cimd_fetch_rejected.",
      "enum": [
        "token_exchange",
        "token_refresh",
        "token_revocation",
        "session_revoked",
        "all_sessions_revoked",
        "user_created",
        "user_updated",
        "user_suspended",
        "user_deleted",
        "validation_failed",
        "registration_denied",
        "provider_error",
        "unauthorized",
        "throttle_exceeded",
        "refresh_token_reuse",
        "missing_credential",
        "invalid_credential",
        "not_configured",
        "store_error",
        "cimd_fetch_rejected"
      ]
    }
  }
}
```

`CimdClientResolver`, `CimdCache`, `SsrfSafeDnsResolver`, `CompositeClientResolver`, `DnsLookup`, and `CimdHostPattern` are internal adapter or config newtypes with no wire or storage form, so they do not enter `canonical-types.schema.json` (matching the treatment of `ProviderTransport`, `VerificationKeySet`, and `HttpsUrl`). `ClientResolver`, `ResolvedClient`, `TokenEndpointAuthMethod`, `OAuthServerMetadata`, and `Error::InvalidClient` (with `OAuthErrorEnvelope`'s `invalid_client` error code) are owned by prerequisite change spec [`2026-12-01-oauth21_authorization_server.md`](2026-12-01-oauth21_authorization_server.md) (#82).

Post-#82 merge reconciliations (types not yet on `main`):

- **`OAuthServerMetadata` (#82):** because #82 defines `OAuthServerMetadata` with `"additionalProperties": false`, folding this change after #82 adds optional `"client_id_metadata_document_supported": { "type": "boolean", "const": true, "description": "Present and true only when oauth21.cimd.enabled is true; omitted when disabled." }` to `OAuthServerMetadata.properties`.
- **`ClientMetadataDocument.properties.token_endpoint_auth_method`:** stays `"type": "string", "const": "none"` while standalone against `main`, and may `$ref` `#/$defs/TokenEndpointAuthMethod` once #82 has merged.
- **`ClientResolver` port prose and `oauth_authorize` step 1 (#82):** no amendment is needed. #82's port section already leaves error variants to each dynamic resolver and names `Error::CimdRejected` and its interception, and its step 1 already scopes the exact-string `redirect_uri` comparison and `Error::InvalidRequest` outcome to static clients while deferring CIMD-resolved clients to this change. On merge, only check that both passages still read that way and point at `CIMD client resolution` step 8.
- **`AuditOutcome.reason`:** the canonical service schema types it as a free string, so no fragment is needed; the closed `outcome.reason` enum in `schemas/datamodel.schema.json` gains `cimd_fetch_rejected` (implementation note 2).
- **`AuditEventType`:** this fragment extends `main`'s 19 variants cleanly; when folding after #81 and #82, retain #81's `session_scopes_narrowed` and #82's five `oauth_*` variants alongside `cimd_fetch_rejected`.

---

## Implementation notes

Prerequisite order: land #81 (`2026-12-01-multi_audience_session_isolation.md`) and #82 (`2026-12-01-oauth21_authorization_server.md`) first so `RawOAuth21Config`, `ClientResolver`, `ResolvedClient`, `TokenEndpointAuthMethod`, `Error::InvalidClient`, and `GET /.well-known/oauth-authorization-server` exist in the workspace.

1. **Core domain, errors & pure validators (`crates/core/src/domain/cimd.rs`, `crates/core/src/domain/mod.rs:1-29`, `crates/core/src/error.rs:4-110`).**
   - Define `ClientMetadataDocument` (with `into_resolved_client()` mapping `client_name: None` to the normalised ASCII-lowercase host of `client_id` bounded to 120 chars), `CimdRejectionReason` (`#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]` with `#[serde(rename_all = "snake_case")]` — `Copy` is required by `SecurityEvent`), `validate_cimd_client_id_url(raw: &str)`, `validate_cimd_document(requested_client_id: &str, body: &[u8])`, `match_cimd_redirect_uri(registered: &[String], requested: &str)`, and display-field sanitisers mirroring `SessionLocation::new` (`crates/core/src/domain/session.rs:78-102`).
   - Add `Error::CimdRejected { reason: CimdRejectionReason, detail: String }` to `crates/core/src/error.rs:4-110` with the same fixed static `client_description()` as #82's `Error::InvalidClient` (`"client authentication or identification failed"`), so `CimdClientResolver` returns typed `CimdRejectionReason` values through #82's unchanged `ClientResolver::resolve` trait signature.
   - Add `url = "2"` (already in `Cargo.lock` through `reqwest`) to `crates/core/Cargo.toml`. It is a pure parsing crate with no I/O, so core stays free of network dependencies, and using the same parser `reqwest` uses is what makes the literal-IP check in step 4 agree with the address the HTTP client would connect to. `crates/core` still never depends on `reqwest`.
2. **Audit enum & security event (`crates/core/src/domain/audit.rs:56-86, 183-284, 390-409`).**
   - Add `AuditEventType::CimdFetchRejected`, `AuditFailure::CimdFetchRejected`, and `SecurityEvent::CimdFetchRejected { reason: CimdRejectionReason }` (`Warning` severity).
   - Update `schemas/datamodel.schema.json` (both the `event_type` enum and the `outcome.reason` enum gain `cimd_fetch_rejected`) and the exhaustive guard in `crates/core/tests/datamodel_schema_mirror.rs:26-84` so the schema mirror test passes.
3. **Configuration (`crates/core/src/config.rs`, `config/default.toml`).**
   - Add `RawCimdConfig` / `CimdConfig` and `CimdHostPattern` under #82's `RawOAuth21Config` / `OAuth21Config`, mirroring `RawGrantsConfig` (`crates/core/src/config.rs:720-771`) and `AsciiDomainPattern` (`crates/core/src/config.rs:2238-2269`).
   - Enforce closed bounds (`max_body_bytes`, `timeout_ms`, `cache_ttl`, `max_cache_entries`, list caps, `CimdHostPattern`) in `CimdConfig::resolve` and cross-field checks (`oauth21.cimd.enabled` requires `oauth21.enabled`; when `oauth21.cimd.enabled = true`, `timeout_ms <= server.request_timeout`) in `Config::validate` (`crates/core/src/config.rs:101-189`).
   - Add `[oauth21.cimd]` defaults to `config/default.toml`.
4. **Shared bounded body helper (`crates/adapters/src/shared/http.rs:156-185`).**
   - Extract `pub async fn read_bounded_bytes_with_limit(mut response: reqwest::Response, max_bytes: usize) -> std::result::Result<Vec<u8>, BoundedBodyError>` and have `read_bounded_bytes` delegate to it with `MAX_UPSTREAM_BODY_BYTES`.
5. **CIMD adapter (`crates/adapters/src/cimd/`, exported from `crates/adapters/src/lib.rs:1-14`).**
   - `ip_guard.rs`: `is_blocked_ip(IpAddr) -> bool` covering every IPv4/IPv6 CIDR above (including `to_ipv4_mapped()` and NAT64 `64:ff9b::/96` unwrapping), `DnsLookup` trait + `TokioDnsLookup`, and `SsrfSafeDnsResolver` implementing `reqwest::dns::Resolve`.
   - `cache.rs`: `CimdCache` with `Cache-Control` parser (`no-store`, `no-cache`, `private`, `max-age` clamped to `cache_ttl`), expired-first + LRU eviction bounded by `max_cache_entries`, per-key single-flight, and `MAX_CONCURRENT_CIMD_FETCHES = 32` semaphore. Confirm `cargo clippy --workspace -- -D warnings` passes with `clippy.toml` (`await-holding-invalid-types`) so no lock guard crosses an `.await`.
   - `mod.rs`: `CimdClientResolver` building its dedicated `reqwest::Client` (`.no_proxy()`, `.redirect(Policy::none())`, `.dns_resolver(...)`, `.https_only(true)` outside `#[cfg(test)]`, `timeout`, fixed `User-Agent`, no cookie store, no decompression features; plus the `#[cfg(test)]` fetch-origin override), classifying send errors by walking the `source()` chain for `SsrfBlockedError`, enforcing status-before-body, `Content-Type: application/json`, and `read_bounded_bytes_with_limit`, and implementing #82's `ClientResolver` trait (returning `Err(Error::CimdRejected { reason, detail })` on every refusal); `CompositeClientResolver` wiring static lookup ahead of `CimdClientResolver`.
6. **Service & HTTP wiring (`crates/core/src/service/oauth21.rs`, `crates/server/src/bootstrap.rs:383-454`, `crates/server/src/routes/oauth21.rs`, `crates/server/src/error.rs:77-160, 666-700`).**
   - In #82's `AppService::oauth_authorize` (`crates/core/src/service/oauth21.rs`), intercept `Err(Error::CimdRejected { reason, detail })` to emit `SecurityEvent::CimdFetchRejected { reason }` on the mandatory channel via `emit_security_event_with_detail` (`crates/core/src/service/mod.rs:304`; `SecurityEvent` is `Copy`, so `client_id` travels in `detail`, not in the variant) and return `Error::InvalidClient { reason: detail }`, preserving `400 invalid_client` even when `audit.durability = "enforce"` encounters an audit sink error. For CIMD-resolved clients (`oauth21.cimd.enabled && !is_static_client && client_id.contains("://")`), run `match_cimd_redirect_uri` and emit `SecurityEvent::CimdFetchRejected { reason: RedirectUriMismatch }` + `Error::InvalidClient` on mismatch. Leave `POST /token` matching against persisted `AuthorizationCode` / `Session` with no outbound CIMD fetch.
   - Update #82's `GET /.well-known/oauth-authorization-server` handler in `crates/server/src/routes/oauth21.rs` to include `"client_id_metadata_document_supported": true` iff `state.config.oauth21.cimd.enabled` is `true` (`crates/server/src/routes/well_known.rs` serves `/.well-known/openid-configuration` and remains unchanged).
   - Construct `CimdClientResolver` + `CompositeClientResolver` in `bootstrap::build_service` (`crates/server/src/bootstrap.rs:383-454`) when `role` is `exchange`/`all` and `oauth21.enabled && oauth21.cimd.enabled`, suppressing #82's empty-static-clients warning when CIMD is enabled.
   - Map `Error::CimdRejected` to `(StatusCode::BAD_REQUEST, "invalid_client", err.client_description())` in `crates/server/src/error.rs:130-160` alongside `Error::InvalidClient`, and confirm `crates/server/src/error.rs:666-700` (`oauth_error_envelope_enum_includes_conflict_and_stays_closed`, extended by #82 with `invalid_client`) stays green.
7. **Code-side docs and release artifacts.**
   - Update `README.md`, `apps/website/src/content/docs/` (OAuth 2.1 / MCP configuration and security guides), and add a `.changeset/` entry describing `[oauth21.cimd]`.
8. **Test matrix.**
   - *URL validation (`crates/core`):* `http://`, `HTTPS://`, root `/`, trailing `///`, userinfo `user:pass@`, `?query`, bare `?`, `#frag`, bare `#`, raw backslash `\\`, raw `/a/../b`, `/a/./b`, `/%2e%2e/b`, trailing-dot host `example.com.`, percent-encoded host `exam%70le.com`, port `:0` rejected and `:8443` accepted, control chars, whitespace, non-ASCII, over-2048-byte URL, valid canonical URL.
   - *IP blocklist (`crates/adapters/src/cimd/ip_guard.rs`):* positive and boundary tests for every blocked IPv4 and IPv6 CIDR (including `::ffff:127.0.0.1`, `::ffff:169.254.169.254`, `::ffff:10.0.0.1`, `64:ff9b::169.254.169.254`, `fe80::1`, `fc00::1`, `100.64.0.1`, `0.0.0.0`, `224.0.0.1`, `255.255.255.255`), `192.88.99.1`, `2001:db8::1`, `3fff::1`, `2001:2::1`, a non-`2000::/3` address such as `4000::1`, public `::ffff:8.8.8.8` and `64:ff9b::8.8.8.8` accepted), literal-host spellings `https://127.1/x`, `https://0x7f.0.0.1/x`, `https://2130706433/x`, and `https://[::ffff:127.0.0.1]/x` rejected as `ssrf_blocked` with no connection attempted, multi-record answer with one public + one private IP rejected as `ssrf_blocked`, zero-record DNS answer and lookup error rejected as `fetch_failed`, public IPv4/IPv6 accepted.
   - *Host policy (`crates/core` + `crates/adapters`):* empty allowlist allows public host, non-empty allowlist rejects unlisted host, `blocked_hosts` beats `allowed_hosts`, wildcard `*.example.com` matches `app.example.com` and rejects `example.com`, single-label `*.com` and wildcard-with-port rejected at config load, portless `blocked_hosts` blocks `:8443`, portless `allowed_hosts` rejects `:8443` and accepts `:443`, explicit `host:443` matches `:443` only, explicit `host:8443` matches `:8443`, case-insensitivity, closed IP blocklist beats `allowed_hosts`.
   - *HTTP boundary (`wiremock` + raw TCP chunked server mirroring `crates/adapters/src/shared/http.rs:436-573`):* `301`/`302`/`307` redirect rejected as `ssrf_blocked` without following, `404`/`500` rejected as `fetch_failed`, `text/html` and missing `Content-Type` rejected as `invalid_content_type`, `application/json; charset=utf-8` accepted, honest `Content-Length > max_body_bytes` rejected as `oversized` without reading, chunked body `> max_body_bytes` aborted mid-stream as `oversized`, delayed response past `timeout_ms` rejected as `timeout`.
   - *DNS rebinding:* mock `DnsLookup` returning a public IP on call 1 and `127.0.0.1` on call 2 — assert only one lookup occurs per fetch and connection targets the resolved IP from that single lookup; assert a lookup returning `127.0.0.1` fails with `ssrf_blocked` before any HTTP server receives a connection.
   - *Document validation & redirect matching:* missing/mismatched `client_id`, empty `redirect_uris`, `client_secret_basic`/`client_secret_post`/`private_key_jwt` rejected as `unsupported_auth_method`, a document carrying `client_secret` or `client_secret_expires_at` rejected as `unsupported_auth_method`, omitted and `"none"` accepted, a duplicated `client_id` member rejected as `invalid_json`, one invalid `redirect_uris` entry (`JavaScript:`, `http://example.com/cb`) rejecting the whole document, omitted `client_name` falling back to normalised `client_id` host in `ResolvedClient`, `http://127.0.0.1/cb` matching `http://127.0.0.1:54321/cb` (RFC 8252), `http://[::1]/cb` matching `http://[::1]:54321/cb`, registered `http://127.0.0.1/cb` not matching `http://[::1]:54321/cb` or `http://127.0.0.2:54321/cb`, `http://localhost:3000/cb` requiring exact port, non-loopback `http://example.com/cb` rejected, `javascript:alert(1)` in `client_uri`/`logo_uri` dropped to `None`, control chars and `>120` chars stripped/truncated on `client_name`.
   - *Cache:* `Cache-Control: max-age=30` clamped under `cache_ttl = 5m`, `max-age=3600` clamped down to `cache_ttl = 5m`, `no-store`/`no-cache`/`private`/`max-age=0` skip cache, failed fetches never populate or clobber cache, `max_cache_entries` bound enforced with expired-first then LRU eviction, 4 concurrent cold-cache requests for one `client_id` issue exactly 1 outbound fetch, 4 concurrent requests behind a failing leader all receive the leader's reason from 1 outbound fetch and the next request fetches again, a 33rd concurrent distinct-key fetch that gets no permit inside `timeout_ms` fails as `timeout`, a dropped leader leaves no in-flight entry behind.
   - *Config & Server E2E / leak corpus (`crates/core`, `crates/server/tests/`; `/authorize` cases use #82's `MockClientResolver`, since the adapter's `#[cfg(test)]` seams are not visible to another crate):* `server.request_timeout = "2s"` with `oauth21.cimd.enabled = false` still resolves cleanly, while `oauth21.cimd.enabled = true` with `timeout_ms > server.request_timeout` fails load; `/.well-known/oauth-authorization-server` omits `client_id_metadata_document_supported` when disabled and sets `true` when enabled; `/authorize` returns direct `400 invalid_client` (`"client authentication or identification failed"`) without `Location` header on every CIMD refusal; static `https://` client resolves when `cimd.enabled = false`; a CIMD `redirect_uri` mismatch returns `invalid_client` while a static-client mismatch still returns #82's `invalid_request`; an enforce-mode audit-sink failure still yields `400 invalid_client`; mandatory `CimdFetchRejected` audit event carries exact `detail.reason` and never contains sentinel strings from response bodies or internal IPs.

---

## Merge plan

0. **Prerequisite ordering:** confirm prerequisite change specs [`2026-12-01-multi_audience_session_isolation.md`](2026-12-01-multi_audience_session_isolation.md) (#81) and [`2026-12-01-oauth21_authorization_server.md`](2026-12-01-oauth21_authorization_server.md) (#82) have merged into the canonical spec first. Reconcile overlapping edits in `01-domain-model.md` (`AuditEventType` / `AuditFailure`, preserving #81's `SessionScopesNarrowed` and #82's five `Oauth*` variants) and `.specs/service/specs/canonical-types.schema.json` (`AuditEventType`, adding optional `client_id_metadata_document_supported` to #82's `OAuthServerMetadata`, and optionally referencing `#/$defs/TokenEndpointAuthMethod` from `ClientMetadataDocument`). #82's `ClientResolver` port prose and `oauth_authorize` step 1 already anticipate `CimdRejected` and the CIMD `redirect_uri` rule, so they need no edit.
1. Apply each `Proposed changes` block to its canonical page (`01-domain-model.md`, `02-ports-and-adapters.md`, `03-service-flows.md`, `04-http-api.md`, `06-configuration.md`, `07-telemetry-and-audit.md`), positioning the CIMD blocks alongside #82's OAuth 2.1 sections where appropriate, and bump each page's `**Date:**` to the merge date.
2. Fold the `Type changes` `$defs` (`CimdRejectionReason`, `ClientMetadataDocument`, `CimdConfig`, and the `cimd_fetch_rejected` value in `AuditEventType`, plus the `OAuthServerMetadata` property reconciliation above) into [`.specs/service/specs/canonical-types.schema.json`](../service/specs/canonical-types.schema.json).
3. Flip this file's `**Status:**` to `Merged`, add `**Merged:** YYYY-MM-DD` to its header, and move it to `.specs/changes/merged/`.
4. Update `.specs/README.md`: move the row from pending to merged.

---

## Assumptions and open questions

### Assumptions

- Prerequisite change spec [`2026-12-01-oauth21_authorization_server.md`](2026-12-01-oauth21_authorization_server.md) (#82) defines the `[oauth21]` config section, the `ClientResolver` port trait, `ResolvedClient`, `TokenEndpointAuthMethod`, `OAuthServerMetadata`, `GET /.well-known/oauth-authorization-server`, `/authorize`, `/token`, and `Error::InvalidClient` (plus `invalid_client` in `.specs/canonical-types.schema.json`'s `OAuthErrorEnvelope`).
- Prerequisite change spec [`2026-12-01-multi_audience_session_isolation.md`](2026-12-01-multi_audience_session_isolation.md) (#81) consumes `client_id` and `client_name` on `Session` and `SessionSummary`; `client_uri` and `logo_uri` are consumed only by the consent transaction (#82).
- Outbound HTTPS traffic from the service runtime has standard OS/container DNS resolution and public TLS trust roots (via `reqwest`'s configured TLS backend); environments requiring an egress proxy to reach the public internet cannot use CIMD unless an operator-controlled SSRF-aware egress proxy contract is added later.
- Dynamic Client Registration (RFC 7591) and confidential CIMD clients (`private_key_jwt`, `jwks_uri`) are out of scope for this change.
- `client_name`, `client_uri`, and `logo_uri` are self-asserted by whoever controls the `client_id` URL and are not verified beyond sanitisation. The host application's consent page (#82) is expected to show the `client_id` hostname next to them, as the draft's §6.4 recommends; `client_id` is already part of #82's transaction view. The service never fetches `logo_uri` (the draft's §6.7 prefetch recommendation is left to the host application, whose page is what would otherwise load an attacker-chosen URL in the user's browser).
- `GET /authorize` is covered by the existing public per-IP throttle, which is the control that bounds how often one caller can trigger an outbound metadata fetch.

### Decisions

- *Dedicated hardened HTTP client over reusing `ProviderTransport`.* **`CimdClientResolver` owns its own `reqwest::Client` with `.no_proxy()`, `https_only(true)`, `redirect::Policy::none()`, `SsrfSafeDnsResolver`, and operator-configured `timeout_ms`.** `ProviderTransport` fetches trusted operator-configured providers under fixed 5s/10s timeouts and a 64 KiB cap; caller-controlled CIMD URLs need DNS-pinned IP blocking, proxy suppression, and tighter bounds without complicating the provider path.
- *DNS pinning via `reqwest::dns::Resolve`.* **DNS resolution and IP blocklist enforcement execute inside a custom `Resolve` implementation that returns validated `SocketAddr`s directly to `hyper`.** Closes DNS rebinding without a second lookup and preserves TLS SNI and certificate hostname verification against the original URL host.
- *Fail closed on multi-record DNS answers.* **If any A or AAAA record returned for a host is in a blocked range, the entire fetch is rejected with `ssrf_blocked`.** Prevents split-horizon or attacker-supplied dual records from bypassing SSRF alerts.
- *Disable ambient HTTP proxies.* **`.no_proxy()` is set unconditionally on the CIMD client.** Prevents `HTTP_PROXY`/`HTTPS_PROXY` from bypassing `SsrfSafeDnsResolver` and reaching proxy-accessible internal networks.
- *Omit `client_id_metadata_document_supported` when disabled.* **Advertise `"client_id_metadata_document_supported": true` only when `oauth21.cimd.enabled = true`, and omit the field when `false`.** The draft's §5 registers the member as OPTIONAL, so absence reads as unsupported, and omitting it matches `well_known.rs`'s existing minimal-metadata rule for `grants.id_token`.
- *Strict URL canonicalisation before network I/O.* **Reject query strings (`?`), fragments (`#`), userinfo (`@`), raw backslashes (`\\`), uppercase schemes, non-ASCII characters, trailing-dot hostnames, root `/` paths, and raw or percent-encoded dot segments (`/.`, `/..`, `/%2e/`) before any DNS lookup.** Removes the cheapest cache-busting vector against the 256-entry cache (distinct paths on an attacker's own host remain possible, hence the bound and LRU eviction) and closes WHATWG URL parser normalisation differentials. Refusing every query string and the root path is stricter than the draft's §3 (SHOULD NOT and "a path component" respectively).
- *Deny-overrides host policy with port normalisation.* **`blocked_hosts` always wins over `allowed_hosts`; portless `blocked_hosts` entries match every port, whereas portless `allowed_hosts` entries match port `443` only, and the closed IP blocklist always runs ahead of `allowed_hosts`.** Prevents `:8443` bypasses of blocked hosts and ensures no allowlist entry can expose internal IPs.
- *RFC 8252 §7.3 loopback port flexibility for IP literals only.* **`http://127.0.0.1` and `http://[::1]` match across ephemeral ports; `http://localhost`, `https://`, and custom schemes require exact byte-for-byte matches.** Supports native MCP clients binding ephemeral loopback ports per OAuth 2.1 §8.4.2 without loosening `localhost` or web redirect URIs; it is the single deliberate relaxation of the draft's §4.5 exact-match rule.
- *Sanitise optional display fields and fall back `client_name` to host.* **Non-`https://` or over-length `client_uri` and `logo_uri` values are dropped to `None`, `client_name` has control characters stripped and is capped at 120 characters, and an omitted `client_name` falls back to the normalised `client_id` host when constructing #82's `ResolvedClient`.** Guarantees unsafe links never reach the consent screen (#82), control characters never reach the consent screen (#82) or session list (#81), and `ResolvedClient.client_name` always satisfies #82's non-empty contract.
- *Ten-variant closed `CimdRejectionReason` enum.* **Includes all eight reasons from issue #83 plus `fetch_failed` and `invalid_content_type`.** Avoids misreporting HTTP 404/503, TLS failures, DNS failures, or HTML error pages as `invalid_json` or `ssrf_blocked` in mandatory audit events.
- *Omitted `token_endpoint_auth_method` means `none`; `client_secret` is refused.* **A document that omits the member is admitted as a public client, and one that carries `client_secret` or `client_secret_expires_at` is rejected as `unsupported_auth_method`.** The first follows issue #83 over RFC 7591's `client_secret_basic` default; the second enforces the draft's §4.1.
- *One response for every CIMD refusal, including `redirect_uri` mismatch.* **CIMD-resolved clients get `400 invalid_client` on a `redirect_uri` mismatch, while #82's static clients keep `400 invalid_request`.** Follows issue #83 and keeps a third party's registered redirect URIs from being probed through the error code.
- *`url` becomes a direct dependency of `crates/core`.* **URL validation and redirect matching use `url::Url` in core.** It is a pure parser already in the lockfile, and sharing `reqwest`'s parser removes any disagreement between the address that was checked and the address that is dialled.
- *Typed `Error::CimdRejected` over #82's unchanged `ClientResolver` port.* **`CimdClientResolver` returns `Err(Error::CimdRejected { reason, detail })` through `ClientResolver::resolve`; `AppService` intercepts it to emit `SecurityEvent::CimdFetchRejected` on the mandatory channel and returns `Error::InvalidClient`.** Preserves #82's trait signature and hexagonal boundary without string parsing, attaches request `ClientAddr` and `user_agent` provenance to every refusal event, and maps directly to `400 invalid_client` as defense-in-depth.

### Open questions

- Should `http://localhost` redirect URIs also receive RFC 8252 ephemeral-port flexibility (matching `http://127.0.0.1` and `http://[::1]`), if mainstream MCP clients register portless `http://localhost/callback` in their metadata documents?
- Should a short negative cache (seconds) for failed fetches be added if the per-IP throttle proves insufficient against a distributed caller hammering one failing `client_id`? The draft's §4.4 forbids caching error responses, so this would be a knowing deviation.
- Should `[oauth21.cimd]` gain an `allowed_ports` control (default `443` only)? Today an explicit port on a public host is fetchable whenever `allowed_hosts` is empty, as the draft permits.
- Should deployments behind a mandatory corporate outbound HTTP proxy have an opt-in configuration to delegate SSRF filtering to an explicit proxy URL, or remain direct-egress-only with `.no_proxy()`?
