# Python Binding (`oidc-exchange`)

**Status:** Implemented · **Date:** 2026-12-04 · **Owner:** Ant Stanley · **Scope:** bindings/python

A PyO3 native extension wrapping [`crates/ffi`](01-ffi-core.md), built with maturin and
published to PyPI as `oidc-exchange`. The native module is `oidc_exchange._oidc_exchange`; a
thin Python package wraps it and adds ASGI/WSGI adapters.

## Responsibilities

- Expose the FFI `OidcExchange` as a Python class.
- Offer both a synchronous and an async request method.
- Provide ASGI and WSGI applications mountable in FastAPI/Starlette and Flask/Django.

## API (`python/oidc_exchange/__init__.py`)

```python
class OidcExchange:
    def __init__(self, *, config: str | None = None, config_string: str | None = None) -> None: ...
    def limits(self) -> dict[str, int]: ...          # {"max_body_bytes": n}
    def handle_request_sync(self, request: dict[str, Any]) -> dict[str, Any]: ...
    async def handle_request(self, request: dict[str, Any]) -> dict[str, Any]: ...
    def asgi_app(self) -> Any: ...
    def wsgi_app(self) -> Any: ...
    def shutdown(self) -> None: ...                  # no-op
```

A request `dict` holds:

| Key | Type | Required |
|---|---|---|
| `method` | `str` | yes |
| `raw_path` | `bytes`, without the query | yes |
| `path_is_raw` | `bool`: whether `raw_path` is still percent-encoded | yes |
| `query` | `bytes`, still percent-encoded, without the leading `?` | no |
| `headers` | sequence of `(name, value)` string pairs, in order, duplicates kept | no |
| `body` | `bytes` | no |

The response `dict` is `{ "status": int, "headers": list[tuple[str, str]], "body": bytes }`.

A missing required key raises `KeyError`, and a value of the wrong type raises `ValueError`. A
malformed HTTP request raises nothing: it yields the status the native server would return, and an
empty path counts as `/`. Invalid config raises `RuntimeError` at construction.

## Implementation

- **Rust (`src/lib.rs`)** — a `#[pyclass] OidcExchange` whose `#[new]` constructor calls FFI
  `from_file`/`new`. `handle_request_sync` builds a `WireRequest` from the `PyDict`, releases the GIL
  (`py.detach`) around the blocking FFI `handle_blocking` call, and re-acquires it to build the
  result dict. Other Python threads, including an asyncio event loop, keep running while a request
  is in flight.
- **Python (`python/oidc_exchange/`)** — `__init__.py` wraps the native class; `handle_request`
  (async) runs `handle_request_sync` with `asyncio.to_thread`; `asgi_app`/`wsgi_app` delegate to the
  adapter factories. PEP 561 typing comes from `py.typed` plus the inline annotations on the
  (strictly pyright-checked) `__init__.py`; the native module's typed surface is the hand-curated
  `_oidc_exchange.pyi` stub.
- **ASGI (`_asgi.py`, `make_asgi_app`)** — forwards `scope["raw_path"]` when the server supplies it,
  and otherwise `scope["path"]` with `path_is_raw=False`. It keeps `scope["query_string"]` separate
  and passes `scope["headers"]` as ordered pairs. It collects the body up to
  `limits()["max_body_bytes"]` and answers `413` as soon as a chunk would pass the limit. A chunked
  request reaches it as several `http.request` messages, which it adds up the same way.
- **WSGI (`_wsgi.py`, `make_wsgi_app`)** — takes the raw path from `RAW_URI` or `REQUEST_URI`, and
  otherwise passes the decoded `PATH_INFO` with `path_is_raw=False`. A `CONTENT_LENGTH` that is
  not one or more ASCII digits that fit 64 bits is answered with `400`, and one above the limit
  with `413`, before the body is read. A refused length is never treated as a missing one. The body is read in 64 KiB chunks. PEP 3333 lets `CONTENT_LENGTH` and
  `CONTENT_TYPE` be empty, and servers built on `wsgiref` (Django's `runserver` among them) set
  `CONTENT_LENGTH` to `""` for a request with no body. An empty value is treated as absent: the
  body is empty and no `content-length` or `content-type` header is forwarded. With no length, what
  the app does depends on the server:
  - A server that sets `wsgi.input_terminated` (gunicorn, and Werkzeug's development server for a
    chunked request) has removed the chunked framing and ends the stream where the body ends. The
    app reads to the end of the stream, but never more than one byte past the limit, and answers
    `413` if it gets that byte. It forwards the body with a `content-length` giving its length
    (none when the body is empty), and removes `chunked` from any `transfer-encoding`, as RFC 9112
    §7.1.3 does for a decoded message.
  - A server that does not (wsgiref, and Django's `runserver`, which is built on it) passes the
    connection's stream through, and reading it to the end could wait forever on a connection the
    client keeps open. A request that declares a `transfer-encoding` gets `411 Length Required`,
    and the stream is not read. A request without one has no body (RFC 9112 §6.3) and is handled
    with an empty one.

  A server that buffers a chunked body and sets `CONTENT_LENGTH` itself, such as waitress, takes
  the ordinary path. A request that reaches the app with both a `CONTENT_LENGTH` and a
  `transfer-encoding` is framed two ways (RFC 9112 §6.3) and is answered with `400` before the body
  is read. gunicorn refuses such a request itself and waitress passes only the length of the body
  it de-chunked, so this applies to servers that pass both on: Werkzeug's development server,
  wsgiref and Django's `runserver`. Standard WSGI merges repeated headers; a server that keeps them can pass
  ordered pairs in `environ["oidc_exchange.headers"]`.

Neither adapter builds a URI, strips a prefix, or collapses a header; the WSGI app changes only the
framing headers of a body it read to the end of the stream, as above. The binding passes no peer
address to the FFI core, so the per-address rate limits do not apply, and the service never trusts
`X-Forwarded-For`.

## Distribution

maturin, `abi3` stable ABI targeting Python 3.11+ — `pyproject.toml` enables the
`pyo3/abi3-py311` feature so one wheel per platform works across 3.11–3.15. Linux wheels are
built in a `manylinux_2_28` container; platforms: `manylinux_2_28_{x86_64,aarch64}`,
`win_amd64`, `macosx_11_0_arm64`. An sdist is published alongside the wheels. See
[05-distribution.md](05-distribution.md).

## Tests

`tests/` (pytest + pytest-asyncio): construct with a local key + SQLite config; exercise the
health/keys/discovery endpoints, 404, async handling, invalid request dicts, and the release of the
GIL during a request. `test_asgi.py` (with `httpx`) and `test_wsgi.py` (with `werkzeug`) cover the
adapters, including bodies at and just above the limit, bad and empty `CONTENT_LENGTH` values,
bodies with no length on terminated and unterminated input, a length beside a
`transfer-encoding`, and a chunked request sent over a
socket to the WSGI app served by Werkzeug's server and by `wsgiref.simple_server`.

## Assumptions and open questions

### Assumptions

- A host that mounts the adapter under a path prefix (e.g. `/auth`) without removing it from the
  path sets `server.base_path` to that prefix.

### Decisions

- *Async wraps sync on a worker thread.* **`handle_request` runs `handle_request_sync` with
  `asyncio.to_thread`.** The event loop stays responsive, but each request in flight holds a thread
  of asyncio's default executor. The native asyncio bridge does not work with the abi3 build.
- *Ordered header pairs, not a dict.* **The request and response header surfaces are sequences of
  `(name, value)` tuples.** Header names are not unique. A name-keyed mapping kept the last value
  where the router reads the first, which made the embedded shape disagree with the native server on
  `X-Forwarded-For` and `Set-Cookie`.
- *abi3 single wheel per platform.* **Built against the Python 3.11 stable ABI.** One wheel
  spans 3.11–3.15, cutting the build matrix.

### Open questions

- (None at this stage.)
