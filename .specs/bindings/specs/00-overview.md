# Bindings and Distribution — Overview

**Status:** Implemented · **Date:** 2026-12-04 · **Owner:** Ant Stanley · **Scope:** crates/ffi, bindings/*

How the Rust service is embedded in other runtimes and how every artifact is shipped.

> **Read first:** [.specs/architecture-principles.md](../../architecture-principles.md). The
> bindings re-use the service's axum router through `crates/ffi`; they do not reimplement any
> HTTP behaviour. The wire contract they expose is the same one described in
> [service/specs/04-http-api.md](../../service/specs/04-http-api.md).

## Shape

```
crates/ffi (OidcExchange: new/from_file + limits + async handle → the one normaliser)
   │      ▲ hosts hand over raw path bytes, query, ordered headers, bounded body
   │      │ they perform no decoding, stripping, or deduplication
   ├── bindings/nodejs   (napi-rs)   → @oidc-exchange/node     (class OidcExchange)
   │       └── bindings/lambda (TS)  → @oidc-exchange/lambda   (createHandler)
   └── bindings/python   (PyO3)      → oidc-exchange (PyPI)    (class OidcExchange + ASGI/WSGI)
```

Each binding wraps the FFI core's `OidcExchange`. It translates its host's request shape into a
`WireRequest` and the `FfiResponse` back. The request/response envelope is the repo-wide shared
type, [`HttpRequest`](../../canonical-types.schema.json). A binding does not construct a URI, strip
a prefix, collapse headers, or decide a body size — those are the normaliser's, and the conformance
corpus asserts that every shape agrees.

## Detail pages

| Page | Covers |
|---|---|
| [01-ffi-core.md](01-ffi-core.md) | `crates/ffi`: the Rust wrapper every binding consumes |
| [02-nodejs.md](02-nodejs.md) | `@oidc-exchange/node` napi-rs binding |
| [03-python.md](03-python.md) | `oidc-exchange` PyO3 binding + ASGI/WSGI adapters |
| [04-lambda.md](04-lambda.md) | `@oidc-exchange/lambda` event adapter |
| [05-distribution.md](05-distribution.md) | binary install script, Docker, release pipeline, version parity |
| [06-download-host.md](06-download-host.md) | the host that serves the signed binaries |

## Assumptions and open questions

### Assumptions

- A binding process runs the FFI call from a non-tokio host thread (a libuv worker, a CPython
  thread), so the embedded runtime's `block_on` is safe.
- Callers use the async entry points from an event loop. The synchronous ones block the calling
  thread, so they must not be called from an event-loop thread.

### Decisions

- *One FFI core, many bindings.* **All bindings depend on `crates/ffi`.** A single Rust
  surface keeps behaviour identical across Node, Python, and Lambda.
- *Parity is tested, not assumed.* **A conformance corpus replays shared fixtures through
  every runtime shape in CI and asserts they agree**
  ([01-ffi-core.md](01-ffi-core.md) → Conformance corpus). Agreement between several
  implementations is not a property any one of them can establish alone; the corpus is the
  merge gate that keeps them in step.

### Open questions

- (None at this stage.)
