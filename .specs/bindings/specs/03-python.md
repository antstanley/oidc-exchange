# Python Binding (`oidc-exchange`)

**Status:** Implemented · **Date:** 2026-12-06 · **Owner:** Ant Stanley · **Scope:** bindings/python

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
    def wsgi_app(self, *, input_terminated: bool = False) -> Any: ...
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
  the app does depends on whether the input is terminated: the server sets
  `wsgi.input_terminated`, or the app was made with `input_terminated=True`.
  - On a terminated input (gunicorn, cheroot, Werkzeug's development server and mod_wsgi with
    `WSGIChunkedRequest On` set the flag for a chunked request) the server has removed the chunked
    framing and ends the stream where the body ends. The app reads to the end of the stream, but
    never more than one byte past the limit, and answers `413` if it gets that byte. It removes
    `chunked` from any `transfer-encoding`, as RFC 9112 §7.1.3 does for a decoded message, and
    forwards the body with a `content-length` giving its length (none when the body is empty). If
    the headers already carry a `content-length` (one in `oidc_exchange.headers`, or
    `HTTP_CONTENT_LENGTH`, which a2wsgi, Hypercorn and Twisted Web make of a client header spelt
    `Content_Length`), that one is forwarded instead and none is added, so the native layer refuses
    the request when it does not match the body, as on every other path.
  - Otherwise (wsgiref, Django's `runserver`, and the servers in the table below that do not set
    the flag) reading to the end could wait forever on a connection the client keeps open. A
    request that declares a `transfer-encoding` gets `411 Length Required`, and the stream is not
    read. A request without one has no body (RFC 9112 §6.3) and is handled with an empty one.

  `input_terminated=True` (on `make_wsgi_app` or `wsgi_app`) is for a server that removes the
  chunked framing, or buffers the body, without setting `wsgi.input_terminated`. It is off by
  default because nothing in the environ tells such a server from wsgiref, whose stream is the
  connection itself: with it set, wsgiref waits on every request, a `GET` included, until the
  client gives up.

  A server that buffers a chunked body and sets `CONTENT_LENGTH` itself, such as waitress, takes
  the ordinary path. A request whose headers carry both a length (`CONTENT_LENGTH`, or a
  `content-length` as above) and a `transfer-encoding` is framed two ways (RFC 9112 §6.3) and is
  refused without reading the body. gunicorn and Twisted Web refuse such a request themselves,
  waitress keeps only the length of the body it de-chunked, and Apache only the
  `transfer-encoding`, so this applies to the servers that pass both on. The answer is `413` on a
  terminated input and `400` on any other. RFC 9112 §6.1 requires the connection to close after
  such a request, and cheroot, which reads the body by its `transfer-encoding`, closes it only
  after a `413`: after a `400` it kept the connection open and served a request placed behind the
  end of the chunked body, inside the declared length, whether or not the app had read that body.
  Standard WSGI merges repeated headers; a server that keeps them can pass ordered pairs in
  `environ["oidc_exchange.headers"]`.

  The app's own error answers (`400`, `411` and `413` given before the native layer is called)
  are returned as an iterator of one empty string, which has no length, so the server cannot add
  a `Content-Length` of its own. (wsgiref gives an iterator of nothing `Content-Length: 0`.)
  Django's `runserver` keeps the connection open after an answer that has one, and reads the body
  the app left unread as the next request on it, so a chunked body holding a request would be
  served as one. After an answer without one it closes the connection. HTTP/1.1 servers that keep
  the connection open send these answers chunked instead (gunicorn, cheroot, Twisted Web,
  Hypercorn, uvicorn).

  What the app cannot close, measured:
  - Django's `runserver` does not close the connection after a `HEAD` request's answer, with or
    without a length, so a `HEAD` request with a body the app refuses still has that body read as
    the next request. `runserver` does the same after any application's answer that carries a
    `Content-Length` (a plain Django view behind `CommonMiddleware`, for one), because it cuts
    `wsgi.input` to `CONTENT_LENGTH` and never reads a chunked body itself. A WSGI app may not
    send `Connection: close` (PEP 3333; wsgiref asserts against it).
  - cheroot 11.1 passes `Content-Length: -1` to the app, treats the request as having no body and
    keeps the connection open after the app's `400`, so what follows is read as a request.
  - Hypercorn 0.18 and uvicorn 0.55 (under a2wsgi) pass a request with both a length and a
    `transfer-encoding` to the app, read it by the `transfer-encoding`, and keep the connection
    open after the app's `400`. waitress 3.0 does the same without showing the app the client's
    length. A request that follows the end of the chunked body is served.
  - Twisted Web 26.10 takes `Transfer-Encoding: identity` with no length to mean no body, and
    keeps the connection open after the app's `411`.

  The status line always carries a reason phrase (from `http.HTTPStatus`, or `Unknown`), as
  PEP 3333 requires. Twisted Web splits the status on whitespace and raises on one without a
  phrase, so the client got no answer.

  A body whose chunked framing is malformed, or that the client stops sending, makes the
  server's `wsgi.input` raise. The app lets that through, so the server answers: gunicorn and
  mod_wsgi with `400`, Werkzeug's development server (`OSError`) and cheroot (`ValueError`) with
  `500`. Werkzeug's development server raises the same `OSError` for a chunk that carries a
  chunk extension, which is valid framing. Nothing reaches the native layer. Catching these would also catch the same exceptions
  that report a client that went away or a read error on the server's side.

  Measured behaviour, with a form `POST` sent chunked:

  | Server | `wsgi.input` for a chunked body | Answer | With `input_terminated=True` |
  |---|---|---|---|
  | gunicorn 27.0 | de-chunked, flag set | served | unchanged |
  | waitress 3.0 | buffered, `CONTENT_LENGTH` set | served | unchanged |
  | Werkzeug 3.1 development server | de-chunked, flag set | served | unchanged |
  | cheroot 11.1 | de-chunked, flag set | served | unchanged |
  | mod_wsgi 6.1 on Apache 2.4 | none: mod_wsgi answers `411` itself; with `WSGIChunkedRequest On`, de-chunked, flag set | `411` from mod_wsgi, or served | unchanged |
  | Twisted Web 26.10 | buffered, no flag | `411` | served |
  | Hypercorn 0.18, WSGI mode | buffered, no flag | `411` | served |
  | a2wsgi 1.10 under uvicorn | de-chunked, no flag | `411` | served |
  | uWSGI 2.0.31 | empty, no flag (the body is read with `uwsgi.chunked_read()` only) | `411` | do not set: the body reads as empty |
  | wsgiref | the connection, no flag | `411` | do not set: hangs |
  | Django 5.2 and 6.1 `runserver` | the connection, cut to `CONTENT_LENGTH` (0), no flag | `411`, connection closed (not after a `HEAD`) | do not set: the body reads as empty |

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
bodies with no length on terminated and unterminated input, `input_terminated=True`, a length
beside a `transfer-encoding` (`413` on a terminated input), a declared length kept on
a body read to its end, error answers that wsgiref cannot give a `Content-Length`, a reason phrase on every status, and a chunked
request sent over a socket to the WSGI app served by Werkzeug's server and by
`wsgiref.simple_server`. The server table above was measured over raw sockets against each
server; those servers are not test dependencies.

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
- *Chunked bodies on servers that do not set `wsgi.input_terminated` are opt-in.* **The WSGI
  app answers `411` unless the server sets the flag or the operator passes
  `input_terminated=True`.** Twisted Web, Hypercorn and a2wsgi hand the app a finished body
  without saying so, but their environ looks like wsgiref's, whose stream is the open connection,
  and the `wsgi.input` classes that differ are private to each server. Guessing wrong blocks a
  worker until the client gives up.
- *abi3 single wheel per platform.* **Built against the Python 3.11 stable ABI.** One wheel
  spans 3.11–3.15, cutting the build matrix.

### Open questions

- (None at this stage.)
