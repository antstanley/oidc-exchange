# FFI Core (`crates/ffi`)

**Status:** Implemented · **Date:** 2026-12-04 · **Owner:** Ant Stanley · **Scope:** crates/ffi

The shared Rust layer the language bindings consume. It wraps the server's axum router behind
a small interface and owns the tokio runtime, so a host without one can call it.

## Responsibilities

- Build an `AppService` and axum `Router` from a TOML config (re-using `crates/server`'s
  bootstrap), and own the tokio `Runtime` that drives them. Config supplied through `new`
  (inline string) or `from_file` passes the server's shared resolve —
  `OIDC_EXCHANGE__{section}__{key}` overrides, fail-closed `${VAR}` placeholder resolution,
  then the same load-time validation as the server's `load_config` (role, TTLs, allowlist,
  internal-API secret — [06-configuration.md](../../service/specs/06-configuration.md) →
  Loading order). An unresolvable placeholder or an invalid value is an `FfiError` at
  construction, never at request time; a literal `${…}` never reaches a running router.
- **Own request normalisation.** Turn the most faithful representation a host can supply —
  raw percent-encoded path bytes, the query string separately, an ordered list of header
  pairs, and a bounded body — into the `http::Request` the router routes, and convert the
  response back to primitives. No host decodes a path, strips a prefix, or reorders headers.
- Publish the limits a host must respect before it buffers anything.
- Be total: no host input produces a panic across the boundary. A malformed request becomes an
  HTTP response with the status the native server would return; only failures with no HTTP
  meaning surface as a stable `FfiError`.
- Install the process-wide `tracing` subscriber at construction — the same `init_telemetry`
  the server binary runs at startup
  ([07-telemetry-and-audit.md](../../service/specs/07-telemetry-and-audit.md)) — after
  config resolution and before any adapter is built, so internal diagnostics (the 500 error
  mapping's log line, the panic-boundary record, adapter warnings, the configuration load
  warnings `build_service` logs) reach the embedder's
  stdout under `RUST_LOG` control. The install is idempotent and host-respecting: an
  already-set global dispatcher is retained untouched.

## Public API (`crates/ffi/src/lib.rs`)

```rust
pub struct OidcExchange { /* runtime + router + limits + session reaper handle */ }

pub struct WireRequest {
    pub method: String,              // token as received; validated here
    pub raw_path: Vec<u8>,           // no query, no fragment
    pub query: Option<Vec<u8>>,      // still percent-encoded, no leading '?'
    pub headers: Vec<(String, String)>,  // ordered; duplicates preserved in wire order
    pub body: Vec<u8>,               // already bounded by the host against `limits()`
    pub hints: TransportHints,
    pub location: Option<WireLocation>,  // session location the embedder established itself
    pub peer_address: Option<String>,    // IP address that connected to the host, as it saw it
}

pub struct TransportHints {
    /// True when `raw_path` is still percent-encoded. False when the host could only supply an
    /// already-decoded path (a WSGI server exposing neither `RAW_URI` nor `REQUEST_URI`), so
    /// its parity claim is qualified.
    pub path_is_raw: bool,
}

pub struct WireLocation { pub city: Option<String>, pub region: Option<String>, pub country: Option<String> }

pub struct NormalisationLimits { pub max_body_bytes: u64 }

impl OidcExchange {
    pub fn new(config_toml: &str) -> Result<Self, FfiError>;   // from an inline TOML string
    pub fn new_with_base_path(config_toml: &str, base_path: Option<&str>) -> Result<Self, FfiError>;
    pub fn from_file(path: &str) -> Result<Self, FfiError>;    // from a TOML file path

    pub fn limits(&self) -> NormalisationLimits;

    /// Every `WireRequest` yields a response, except when the response body cannot be read.
    pub async fn handle(&self, request: WireRequest) -> Result<FfiResponse, FfiError>;

    #[deprecated]
    pub fn handle_request(
        &self, method: &str, path: &str, headers: Vec<(String, String)>, body: Vec<u8>,
    ) -> Result<FfiResponse, FfiError>;
}

pub struct FfiResponse { pub status: u16, pub headers: Vec<(String, String)>, pub body: Vec<u8> }
pub struct FfiError    { pub code: String, pub message: String }   // impl Error + Display
```

`new_with_base_path` overrides `server.base_path`. The value must be an absolute path other than
`/`, without a trailing slash; anything else is a `CONFIG_ERROR`.

The bindings call `handle_blocking(WireRequest)`, a `#[doc(hidden)]` wrapper that runs `handle` on
the owned runtime with `block_on`. No binding sets `location`. The Node binding passes
`peer_address` on from its caller, and Python sets none.

`handle_request(method, path, headers, body)` is a deprecated synchronous shim. It splits `path` on
the first `?`, marks `path_is_raw: false`, and runs `handle` on the owned runtime. It is to be
removed after one major release cycle.

`FfiError.code` is `CONFIG_ERROR`, `IO_ERROR`, `RUNTIME_ERROR`, or `SERVICE_ERROR` at construction,
and `BODY_ERROR` when a response body cannot be read. `FfiError.message` is the underlying
error's `Display` text, the message the server binary prints after `Error: `.

## Request flow

`handle` normalises in a fixed order, and every step is fallible rather than panicking:

1. **Body** — a body above `limits().max_body_bytes` yields `413`. The router additionally
   carries `DefaultBodyLimit` set from the same value, so one number bounds every runtime shape.
2. **Method** — parsed with `http::Method::from_str`; an invalid token yields `400`.
3. **Path** — an empty path normalises to `/` (PEP 3333 permits an empty `PATH_INFO` for a
   root-mounted application). A path that is not origin-form — no leading `/`, or a leading `//`,
   which would name an authority — yields `400`, as does one that is not UTF-8 or, when
   `path_is_raw`, contains a literal `?` or `#`. A raw path is percent-decoded, and the decoded path
   is then encoded again except for its slashes. A `?` or `#` that was encoded in a segment
   therefore stays part of the path instead of becoming URI structure, and an encoded slash becomes
   a plain one.
4. **Query** — attached as-is; one that is not UTF-8 yields `400`. Hosts never concatenate it onto
   the path.
5. **Headers** — inserted in wire order with `HeaderMap::append`, so duplicates survive and
   first-wins consumers read what the native server reads. A header name or value the
   `http` crate rejects is dropped and counted in a warning, not fatal, except a `Content-Length`
   value, which is refused. A `Content-Length` must be one or more ASCII digits that fit a `u64`
   (RFC 9110 §8.6 `1*DIGIT`; leading zeros are digits). Any other value — a sign, surrounding
   whitespace, a comma-joined list, a non-ASCII digit, a control character, an empty value, a
   number too large for a `u64` — or one that differs from the body's length yields `400`; one
   above the limit yields `413`. Each repeated `Content-Length` is checked the same way, so repeats
   pass only when every one is valid and equals the body's length.

`peer_address` takes the place of the socket peer when the service resolves the client address
([04-http-api.md](../../service/specs/04-http-api.md) → Middleware stack), so
`server.trusted_proxies` applies to it. IPv4-mapped IPv6 addresses count as IPv4. A value that is not
an IP address is logged and treated as absent. With none, the client address is `Unknown` and no
per-address limit applies. It is not a `ConnectInfo`, so it does not turn on the admin routes'
lockout.

The router then strips the base path at a path-segment boundary, with `crates/server`'s
`strip_prefix_at_segment_boundary` — the single implementation. `/authorize` is never mangled by an
`/auth` prefix.

The router is built once at construction and cloned per request (axum routers are cheap to clone).
Every response body is collected into `FfiResponse`.

Multiple `OidcExchange` instances with different configs can coexist; the one deliberate piece of
process-global state is the `tracing` dispatcher — the first construction (or the host) installs
it, and every later instance observes it unchanged, so the `[telemetry]` table of any instance
after the first installer does not re-route logs.

## Panic containment

Three guards, innermost outward. A `CatchPanicLayer` stays nearest the handler so a caught
handler panic still passes back out through `request_id_layer` and carries its `x-request-id`. A
second `CatchPanicLayer` wraps the assembled router *and* the base-path service, so a panic in the
request-id, timeout, audit-context, or base-path layers is contained too. `handle` then wraps its
own body in `catch_unwind` and turns an escaped unwind into an empty `500` that repeats the
request's `x-request-id` when it is a valid header value. It logs the request id and never the
panic message. No `assert!`, `unwrap`, or `expect` runs on host-supplied input on this path.

## Conformance corpus

`conformance/corpus/requests.json` holds transport-agnostic request fixtures and the normalised
request each must produce. `conformance/report.mjs` replays them through six shapes — the native
hyper server, the FFI directly, the Node binding, the Lambda adapter over synthesised events, and
the Python ASGI and WSGI adapters — and asserts that method, decoded path, query, ordered headers,
body length, and status agree. Each fixture also checks that the request reached the router, so a
status alone cannot pass it. A fixture that must be refused before that point compares only its
status.

The corpus covers `%2F` and `%2E%2E` in a path segment, an encoded `?` and `#`, duplicate
`X-Forwarded-For` in both orders, `/authorize` and `/auth/keys` against an `/auth` base path, an
empty path, a non-numeric `Content-Length`, a `Content-Length` with a leading `+`, a
`Content-Length` far above the cap, and bodies one byte below, at, and one byte above the cap. The
Lambda, ASGI, and WSGI shapes are also run as a host that supplies only a decoded path. What such
a host cannot preserve is recorded as a declared `host-loss` qualification with its reason, not as
a skip. The `conformance` CI job is a merge gate.

## Implementation layout

`crates/ffi/src/lib.rs` — the whole surface, with unit tests; `tests/` holds the integration and
telemetry tests.
Depends on `crates/server` (router construction), `crates/core`, and `tokio`/`axum`/`http`/
`tower`/`tracing`.

## Assumptions and open questions

### Assumptions

- The caller invokes the blocking entry points from a non-tokio thread, so `block_on` does not nest
  runtimes.

### Decisions

- *Owned runtime, `block_on` per request.* **The struct owns its tokio runtime, and both bindings
  block a thread on each request.** The binding layer is responsible for moving the call off the
  host's event-loop thread: Node uses a libuv worker thread, and Python's async method a thread from
  asyncio's default executor.
- *Errors as `{code, message}`.* **Rust errors with no HTTP meaning collapse to `FfiError`.** A flat,
  stable shape every language can surface without knowing the domain `Error` enum.
- *One resolve, differing sources.* **FFI config passes through the server's resolve; only the
  source set differs — the supplied document plus `OIDC_EXCHANGE__…` overrides, with no
  `OIDC_EXCHANGE_ENV` file overlay.** A second config pipeline is exactly how the published
  Node, Python, and Lambda packages came to load documented secret placeholders as literal text.
- *Constructor-installed telemetry, not a host-called hook.* **`OidcExchange` construction
  installs the subscriber itself, through the server's idempotent `init_telemetry`.** An
  exported `initTelemetry()` that Node, Lambda, and Python hosts must remember to call at
  cold start recreates the silent-discard bug for every host that forgets; installing at
  construction is fail-safe, and `try_init` keeps it correct when the host already owns a
  subscriber. Reusing the server's function keeps one telemetry pipeline for both
  entrypoints and adds no `tracing-subscriber` dependency to `crates/ffi` — the install
  rides the existing server-crate dependency.
- *The host states the peer address; the service never guesses it.* **`peer_address` comes only from
  what the host or its platform observed, never from a header.** A client can write any header, and a
  forged address would give it a fresh rate-limit budget for every request.
- *A malformed `peer_address` is ignored, not refused.* **The request is served without a
  per-address limit and a warning is logged.** The value comes from the host, so a client cannot
  cause it, and the native binary on Lambda treats an unusable platform address the same way.

### Open questions

- `shutdown` is exposed by the bindings but is a no-op; whether the FFI core needs an explicit
  runtime-drain entry point is open.
