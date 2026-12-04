# Node.js Binding (`@oidc-exchange/node`)

**Status:** Implemented · **Date:** 2026-12-04 · **Owner:** Ant Stanley · **Scope:** bindings/nodejs

A napi-rs native module wrapping [`crates/ffi`](01-ffi-core.md). Published as
`@oidc-exchange/node` (ESM, `"type": "module"`).

## Responsibilities

- Expose the FFI `OidcExchange` as a JavaScript class.
- Marshal a JS request object to a `WireRequest` and the `FfiResponse` back to a JS object.
- Keep the event loop free while a request is in flight.
- Load the correct platform-specific native binary at runtime.

## API (`index.d.ts`)

```typescript
interface HeaderEntry { name: string; value: string }
interface HttpRequest  {
  method: string;
  rawPath: Buffer;        // no query; still percent-encoded when pathIsRaw is true
  query?: Buffer;         // still percent-encoded, no leading '?'
  headers: HeaderEntry[]; // ordered; duplicates preserved
  body?: Buffer;
  pathIsRaw: boolean;     // false when the host could only supply a decoded path
  peerAddress?: string;   // IP address that connected to the host, never taken from a header
}
interface HttpResponse { status: number; headers: HeaderEntry[]; body: Buffer }
interface Limits { maxBodyBytes: number }
interface OidcExchangeOptions { config?: string; configString?: string; basePath?: string }

class OidcExchange {
  constructor(options: OidcExchangeOptions);  // config = file path, configString = inline TOML
  handleRequest(request: HttpRequest): Promise<HttpResponse>;
  handleRequestSync(request: HttpRequest): HttpResponse;   // deprecated
  limits(): Limits;
  shutdown(): void;                                        // no-op
}
```

`handleRequest` returns a `Promise` backed by a napi async task. The task blocks a libuv worker
thread until the response is ready, so the event loop stays free but at most `UV_THREADPOOL_SIZE`
requests (4 by default) run at once. `handleRequestSync` blocks the calling thread instead. It is
deprecated, warns once per process, and is to be removed after one major release cycle.

A malformed HTTP request never throws. It yields an `HttpResponse` with the status the native server
would return. Only an argument of the wrong type or a response body that cannot be read is an error.

`peerAddress` stands in for the socket peer ([01-ffi-core.md](01-ffi-core.md) → Request flow).
Without it the per-address rate limits do not apply.

`basePath` overrides `server.base_path` at construction, and an invalid one makes the constructor
throw. The strip runs in the service, so no path handling happens in JavaScript. `limits()` returns
the configured body limit, so a host can refuse a larger body before buffering it.

## Implementation

`src/lib.rs` declares `#[napi(object)]` structs (`HeaderEntry`, `HttpRequest`, `HttpResponse`,
`Limits`, `OidcExchangeOptions`) and a `#[napi]` `OidcExchange` class. The constructor builds the FFI
instance from `configString` or the file named by `config`. Both request methods copy the JS object
into a `WireRequest` and call the FFI core's `handle_blocking`; `handleRequest` does so inside an
`AsyncTask`. `build.rs` runs `napi_build::setup()`. `index.d.ts` is written by hand. `index.js` is a
platform-aware loader: it loads a local `oidc-exchange.node` if there is one, and otherwise the
optional platform package for `{platform, arch}`.

## Distribution

`napi build --release`, four targets: `x86_64-unknown-linux-gnu`,
`aarch64-unknown-linux-gnu`, `x86_64-pc-windows-msvc`, `aarch64-apple-darwin`. The native
binary for each is shipped as an optional dependency package under `npm/`:
`@oidc-exchange/{linux-x64-gnu,linux-arm64-gnu,win32-x64-msvc,darwin-arm64}`. See
[05-distribution.md](05-distribution.md).

The root `package.json` declares the four platform packages as `optionalDependencies` pinned to
the workspace version; `napi artifacts` copies each built `.node` into its `npm/<triple>` package
at release time. npm installs only the entry matching the host `{os, cpu}`.

## Tests

`__tests__/index.test.ts` (vitest) runs against the built addon with inline config (local Ed25519
key + SQLite). It covers the published body limit, missing config, `/health` through the `Promise`,
separate path and query, HTTP statuses for malformed requests, duplicate headers, `basePath`
stripping, validation and isolation between instances, the per-address limit with and without
`peerAddress`, and the deprecated synchronous method.

## Assumptions and open questions

### Assumptions

- The host generates an Ed25519 key and points config at a writable SQLite path for local use.

### Decisions

- *Asynchronous `handleRequest`.* **The method returns a `Promise` backed by a napi async
  task.** The earlier synchronous method held the event loop for the whole request, so one slow
  upstream call delayed everything else the host was serving. The synchronous variant survives,
  deprecated, for one major cycle.
- *Path and query as `Buffer`s, with a required `pathIsRaw`.* **The host passes the bytes it has and
  says whether they are still percent-encoded.** The service cannot tell an encoded path from a
  decoded one, and a wrong guess would change which route matches.
- *Optional-dependency native packages.* **Per-platform `.node` binaries ship as
  optionalDependencies.** Standard napi-rs distribution; installers pull only their platform.

### Open questions

- A framework-agnostic `requestListener()` / `http.createServer` helper is not implemented;
  callers adapt `handleRequest` per framework today (see `examples/nodejs/*`).
