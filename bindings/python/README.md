# oidc-exchange

[![PyPI](https://img.shields.io/pypi/v/oidc-exchange)](https://pypi.org/project/oidc-exchange/)
[![Python](https://img.shields.io/pypi/pyversions/oidc-exchange)](https://pypi.org/project/oidc-exchange/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://github.com/antstanley/oidc-exchange#license)

Python binding for [**oidc-exchange**](https://github.com/antstanley/oidc-exchange) — a Rust service that validates ID tokens from third-party OIDC providers (Google, Apple, …) and exchanges them for self-issued access and refresh tokens.

The service is embedded in-process as a native extension (built with [PyO3](https://pyo3.rs) + [maturin](https://www.maturin.rs)). Handle requests synchronously or with `async`, or mount the built-in **ASGI**/**WSGI** apps in FastAPI, Starlette, Flask, or Django.

## Install

```bash
pip install oidc-exchange
```

Ships as an `abi3` wheel — one wheel per platform works on **Python 3.11+**: `manylinux_2_28` x86_64/aarch64, `win_amd64`, and `macosx_11_0_arm64`. An sdist is published alongside for other platforms (needs a Rust toolchain to build).

## Usage

### ASGI (FastAPI / Starlette)

```python
from fastapi import FastAPI
from oidc_exchange import OidcExchange

oidc = OidcExchange(config="./config.toml")
app = FastAPI()
app.mount("/auth", oidc.asgi_app())
```

### WSGI (Flask / Django)

```python
from oidc_exchange import OidcExchange

oidc = OidcExchange(
    config_string="""
[server]
issuer = "https://auth.example.com"
…
"""
)
application = oidc.wsgi_app()
```

#### Chunked request bodies

A request body sent with `Transfer-Encoding: chunked` has no length, so the app reads it only when it knows the stream ends where the body ends: when the server sets `wsgi.input_terminated`, or when you pass `input_terminated=True`. Otherwise it answers `411 Length Required` rather than wait on an open connection. Measured with each server:

| Server | Chunked body | `input_terminated=True` |
|---|---|---|
| gunicorn 27, waitress 3, cheroot 11, Werkzeug 3.1 development server | read | not needed |
| mod_wsgi 6.1 on Apache 2.4 | mod_wsgi answers `411` itself; with `WSGIChunkedRequest On`, read | not needed |
| Twisted Web 26.10, Hypercorn 0.18 (WSGI mode), a2wsgi 1.10 | `411` | set it: these servers end the stream with the body but do not set the flag |
| uWSGI 2.0 | `411` | do not set: its `wsgi.input` holds none of a chunked body |
| wsgiref | `411` | do not set: the stream is the connection, and every request would wait on the client |
| Django's `runserver` | `411` | do not set: a chunked body would read as empty |

```python
application = oidc.wsgi_app(input_terminated=True)  # Twisted Web, Hypercorn or a2wsgi only
```

Setting `input_terminated=True` under a server that passes the open connection as `wsgi.input` makes every request, a `GET` included, wait until the client disconnects or the server times out, which ties up a worker per request. Set it only for a server you have checked ends the stream with the body.

Clients of a server that answers `411` need to send a `Content-Length`. A request that reaches the app with both a length and a `Transfer-Encoding` is refused without reading the body: with `413` when the input is terminated (cheroot and Werkzeug's development server pass such a request on), because cheroot closes the connection only after a `413`, and with `400` otherwise.

The app returns its own `400`, `411` and `413` answers without a length, so Django's `runserver` closes the connection after them rather than read the body the app left unread as the next request. `runserver` does not do this for a `HEAD` request, and it reads a leftover body as a request after any application's answer that has a `Content-Length`; it is a development server, so do not put it where untrusted clients or a proxy can reach it.

A chunked body with broken framing makes the server's `wsgi.input` raise, and the server answers: `400` under gunicorn and mod_wsgi, `500` under Werkzeug's development server and cheroot. Werkzeug's development server also answers `500` to a chunk that carries a chunk extension.

### Direct request handling

```python
from urllib.parse import urlencode

resp = oidc.handle_request_sync(
    {
        "method": "POST",
        "path": "/token",
        "headers": {"content-type": "application/x-www-form-urlencoded"},
        "body": urlencode(
            {
                "grant_type": "authorization_code",
                "code": "abc123",
                "redirect_uri": "https://app.example.com/callback",
                "provider": "google",
            }
        ).encode(),
    }
)
# resp -> {"status": 200, "headers": {...}, "body": b"…"}

# or await the async variant (runs the blocking call in the default executor):
resp = await oidc.handle_request(request)
```

### API

```python
class OidcExchange:
    def __init__(self, *, config: str | None = None, config_string: str | None = None) -> None: ...
    def handle_request_sync(self, request: dict) -> dict: ...
    async def handle_request(self, request: dict) -> dict: ...
    def asgi_app(self) -> Any: ...  # mountable ASGI application
    def wsgi_app(self, *, input_terminated: bool = False) -> Any: ...  # mountable WSGI application
    def shutdown(self) -> None: ...
```

A request `dict` is `{"method", "path", "headers": dict[str, str], "body": bytes}`; the response is `{"status", "headers": dict[str, str], "body": bytes}`. The full service is exposed — `/token`, `/revoke`, `/keys`, `/.well-known/openid-configuration`, `/health`, and the internal admin API.

## Framework examples

See the main repo's [Python examples](https://github.com/antstanley/oidc-exchange/tree/main/examples/python): FastAPI, Flask, Django.

## Configuration

TOML config — providers, token TTLs, registration policy, key management, and storage. See the [configuration guide](https://github.com/antstanley/oidc-exchange#configuration).

### Behaviour change

Construction now fails when a `${VAR}` placeholder is unresolved, empty, or malformed instead of
using that placeholder as literal configuration text. Set every referenced environment variable
before constructing `OidcExchange`.

## Links

- [Repository & full docs](https://github.com/antstanley/oidc-exchange)
- [Why oidc-exchange?](https://github.com/antstanley/oidc-exchange#why-oidc-exchange)

Published to PyPI via OIDC trusted publishing. MIT licensed.
