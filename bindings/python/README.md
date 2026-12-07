# oidc-exchange

[![PyPI](https://img.shields.io/pypi/v/oidc-exchange)](https://pypi.org/project/oidc-exchange/)
[![Python](https://img.shields.io/pypi/pyversions/oidc-exchange)](https://pypi.org/project/oidc-exchange/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://github.com/antstanley/oidc-exchange#license)

Python binding for [**oidc-exchange**](https://github.com/antstanley/oidc-exchange), a Rust service that validates identity (ID) tokens from third-party OpenID Connect (OIDC) providers such as Google and Apple, and exchanges them for your own access and refresh tokens.

The service runs in-process as a native extension built with [PyO3](https://pyo3.rs) and [maturin](https://www.maturin.rs). Handle requests synchronously or with `async`, or mount the built-in **ASGI** or **WSGI** apps in FastAPI, Starlette, Flask, or Django.

## Install

```bash
pip install oidc-exchange
```

Ships as an `abi3` wheel for **Python 3.11 and later** on `manylinux_2_28` (x86_64 and aarch64), `win_amd64`, and `macosx_11_0_arm64`. A source distribution (sdist) is published alongside for other platforms and needs a Rust toolchain to build.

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

A request body sent with `Transfer-Encoding: chunked` has no `Content-Length`, so the WSGI app reads it only when it knows the stream stops at the end of the body: when the server sets `wsgi.input_terminated`, or when you pass `input_terminated=True`. Otherwise it answers `411 Length Required` rather than waiting on an open connection. Measured with each server:

| Server | Chunked body | `input_terminated=True` |
|---|---|---|
| gunicorn 27, waitress 3, cheroot 11, Werkzeug 3.1 development server | Read | Not needed |
| mod_wsgi 6.1 on Apache 2.4 | mod_wsgi answers `411` itself; read with `WSGIChunkedRequest On` | Not needed |
| Twisted Web 26.10, Hypercorn 0.18 (WSGI mode), a2wsgi 1.10 | `411` | Set it: these servers end the stream with the body without setting the flag |
| uWSGI 2.0 | `411` | Do not set: `wsgi.input` holds none of a chunked body |
| wsgiref | `411` | Do not set: the stream is the connection, so every request waits on the client |
| Django `runserver` | `411` | Do not set: a chunked body reads as empty |

```python
application = oidc.wsgi_app(input_terminated=True)  # Twisted Web, Hypercorn, or a2wsgi only
```

Setting `input_terminated=True` under a server that passes the open connection as `wsgi.input` makes every request, including `GET`, wait until the client disconnects or the server times out. Set it only for a server you have verified ends the stream with the body.

Clients of a server that answers `411` must send a `Content-Length`. An empty `CONTENT_LENGTH` or `CONTENT_TYPE` counts as absent. A request that arrives with both a length and a `Transfer-Encoding` is refused without reading the body: `413` when the input is terminated (so cheroot closes the connection), and `400` otherwise.

The app returns its own `400`, `411`, and `413` answers without a content length so Django's `runserver` closes the connection instead of reading the leftover body as the next request. `runserver` does not do this for `HEAD` requests, and it reads a leftover body after any app response that has a `Content-Length`. It is a development server; do not expose it to untrusted clients or a proxy.

A chunked body with broken framing causes the server's `wsgi.input` to raise an error, and the server answers `400` under gunicorn and mod_wsgi, or `500` under Werkzeug's development server and cheroot. Werkzeug's development server also answers `500` to a chunk that carries a chunk extension.

### Direct request handling

```python
from urllib.parse import urlencode

resp = oidc.handle_request_sync(
    {
        "method": "POST",
        "raw_path": b"/token",
        "query": b"",
        "headers": [("content-type", "application/x-www-form-urlencoded")],
        "body": urlencode(
            {
                "grant_type": "authorization_code",
                "code": "abc123",
                "redirect_uri": "https://app.example.com/callback",
                "provider": "google",
            }
        ).encode(),
        "path_is_raw": True,
    }
)
# resp -> {"status": 200, "headers": [("content-type", "application/json"), ...], "body": b"…"}

# Or await the async variant (runs the call in a worker thread):
resp = await oidc.handle_request(request)
```

### API

```python
class OidcExchange:
    def __init__(self, *, config: str | None = None, config_string: str | None = None) -> None: ...
    def limits(self) -> dict[str, int]: ...  # {"max_body_bytes": ...}
    def handle_request_sync(self, request: dict) -> dict: ...
    async def handle_request(self, request: dict) -> dict: ...
    def asgi_app(self) -> Any: ...  # mountable ASGI application
    def wsgi_app(self, *, input_terminated: bool = False) -> Any: ...  # mountable WSGI application
    def shutdown(self) -> None: ...
```

A request `dict` has `method` (`str`), `raw_path` (`bytes`), `query` (`bytes`, without a leading `?`), `headers` (list of `(name, value)` pairs), `body` (`bytes`), and `path_is_raw` (`bool`). The response `dict` has `status` (`int`), `headers` (list of `(name, value)` pairs), and `body` (`bytes`).

Any `Content-Length` header must contain only ASCII digits that fit in 64 bits and match the body length; otherwise the binding returns an empty `400`.

The full service is exposed: `/token`, `/revoke`, `/keys`, `/.well-known/openid-configuration`, `/health`, plus `/nonce` and OAuth 2.1 routes when enabled (and `/internal/*` when configured with `server.role = "admin"` and `internal_api.enabled = true`).

**Rate limits per address do not apply in Python.** The Python binding accepts no peer IP address, so `rate_limit.per_ip` and `rate_limit.per_ip_failures` have no effect and `X-Forwarded-For` is ignored. Limit requests in the proxy, load balancer, or firewall in front of your Python server.

## Framework examples

See the runnable [Python examples](https://github.com/antstanley/oidc-exchange/tree/main/examples/python) for FastAPI, Flask, and Django.

## Configuration

Configure providers, token lifetimes, registration policy, signing keys, and storage in TOML. Both `repository.adapter` and `key_manager.adapter` are required and have no default. Unknown config keys are logged as warnings when `OidcExchange` is constructed.

Construction fails if any `${VAR}` placeholder is unset, empty, or malformed. Set every referenced environment variable before calling `OidcExchange(...)`. See the [configuration guide](https://oidc-exchange.iamstan.dev/guides/configuration/).

## Links

- [Documentation](https://oidc-exchange.iamstan.dev/)
- [Python guide](https://oidc-exchange.iamstan.dev/guides/python/)
- [GitHub repository](https://github.com/antstanley/oidc-exchange)

Published to PyPI via OIDC trusted publishing. MIT licensed.
