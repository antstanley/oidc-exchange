---
title: Python
description: Embed oidc-exchange in Python applications.
---

## Installation

```bash
uv add oidc-exchange
```

Or with pip:

```bash
pip install oidc-exchange
```

Use **Python 3.11 or later**. Prebuilt wheels are included for Linux (x64, ARM64), macOS (ARM64), and Windows (x64).

## Basic usage

```python
from oidc_exchange import OidcExchange

oidc = OidcExchange(config="./config.toml")

response = oidc.handle_request_sync({
    "method": "GET",
    "raw_path": b"/health",
    "query": b"",
    "headers": [],
    "body": b"",
    "path_is_raw": True,
})
print(response["status"])  # 200
```

The `handle_request_sync` method accepts a dictionary with `method`, `raw_path`, `query`, `headers`, `body`, and `path_is_raw` fields. Pass `raw_path`, `query`, and `body` as bytes. When `path_is_raw` is `True`, keep the path percent-encoded. Omit the leading `?` from `query`. Pass headers as a list of `(name, value)` tuples.

The method returns a dictionary with `status` (`int`), `headers` (a list of name-value pairs), and `body` (`bytes`).

Call `oidc.limits()` to read `{"max_body_bytes": ...}` so you know the configured body size cap. A `Content-Length` header must contain only ASCII digits that fit in a 64-bit integer and match the body length; otherwise the binding returns an empty `400`. Configuration warnings (such as unknown keys) are logged when `OidcExchange(...)` is constructed.

**Rate limits per address do not apply in Python.** The Python binding does not accept a peer IP address, so `rate_limit.per_ip` and `rate_limit.per_ip_failures` have no effect and `X-Forwarded-For` is ignored. Rate-limit requests in the reverse proxy, load balancer, or firewall in front of your Python server.

## Framework integration

The snippets below mount the service at `/auth` and pass it paths that still start with `/auth`. Tell the service where it is mounted with `base_path`, and include the same path in `issuer`, so that the discovery document lists working URLs. Without `base_path`, every request under `/auth` gets a 404:

```toml
[server]
issuer = "https://auth.example.com/auth"
base_path = "/auth"
```

### FastAPI

```python
from fastapi import FastAPI
from oidc_exchange import OidcExchange

app = FastAPI()
oidc = OidcExchange(config="../config.toml")
app.mount("/auth", oidc.asgi_app())
```

The `asgi_app()` method returns an application that implements the Asynchronous Server Gateway Interface (ASGI). Mount it in an ASGI framework such as FastAPI.

### Flask

```python
from flask import Flask
from werkzeug.middleware.dispatcher import DispatcherMiddleware
from oidc_exchange import OidcExchange

app = Flask(__name__)
oidc = OidcExchange(config="../config.toml")
app.wsgi_app = DispatcherMiddleware(app.wsgi_app, {"/auth": oidc.wsgi_app()})
```

#### WSGI servers and chunked request bodies

A request sent with `Transfer-Encoding: chunked` has no `Content-Length`. The WSGI app reads a chunked body only when it knows the input stream stops at the end of the body: either because the server sets `wsgi.input_terminated`, or because you pass `input_terminated=True` to `oidc.wsgi_app()`. Otherwise, it returns `411 Length Required` instead of blocking on an open connection.

Measured behavior by WSGI server:

| Server | Chunked body | `input_terminated=True` |
|---|---|---|
| gunicorn 27, waitress 3, cheroot 11, Werkzeug 3.1 development server | Read automatically | Not needed |
| mod_wsgi 6.1 on Apache 2.4 | mod_wsgi answers `411` by default; read when `WSGIChunkedRequest On` is set | Not needed |
| Twisted Web 26.10, Hypercorn 0.18 (WSGI mode), a2wsgi 1.10 | `411` | Set it: these servers end the stream with the body without setting the flag |
| uWSGI 2.0 | `411` | Do not set: `wsgi.input` does not contain chunked bodies |
| wsgiref | `411` | Do not set: the stream is the raw socket, so every request (including `GET`) hangs until the client disconnects |
| Django `runserver` | `411` | Do not set: chunked bodies read as empty |

```python
application = oidc.wsgi_app(input_terminated=True)  # Twisted Web, Hypercorn, or a2wsgi only
```

Clients talking to a server that returns `411` must send a `Content-Length` header. An empty `CONTENT_LENGTH` or `CONTENT_TYPE` (as sent by `wsgiref` and Django `runserver` on `GET` requests) is treated as absent. Requests that carry both a content length and `Transfer-Encoding` are refused without reading the body (`413` when the input is terminated, `400` otherwise).

### Django

Add a catch-all view in your `urls.py`:

```python
import os
from django.http import HttpResponse
from django.urls import re_path
from oidc_exchange import OidcExchange

oidc = OidcExchange(config=os.path.join(os.path.dirname(__file__), "..", "..", "config.toml"))


def request_headers(request):
    headers = [
        (key[5:].replace("_", "-").lower(), str(value))
        for key, value in request.META.items()
        if key.startswith("HTTP_")
    ]
    # Skip empty values: `runserver` sets CONTENT_LENGTH to "" on requests with no body.
    for key, name in (("CONTENT_TYPE", "content-type"), ("CONTENT_LENGTH", "content-length")):
        if request.META.get(key):
            headers.append((name, str(request.META[key])))
    return headers


def oidc_view(request, oidc_path=""):
    # Use the still-percent-encoded path when the server provides it (gunicorn sets RAW_URI).
    raw_uri = request.META.get("RAW_URI") or request.META.get("REQUEST_URI")
    if isinstance(raw_uri, str):
        raw_path, path_is_raw = raw_uri.partition("?")[0].encode("latin-1"), True
    else:
        raw_path, path_is_raw = request.path.encode("utf-8"), False

    response = oidc.handle_request_sync({
        "method": request.method,
        "raw_path": raw_path,
        "query": request.META.get("QUERY_STRING", "").encode("latin-1"),
        "headers": request_headers(request),
        "body": request.body,
        "path_is_raw": path_is_raw,
    })

    django_response = HttpResponse(content=response["body"], status=response["status"])
    del django_response.headers["Content-Type"]
    # Join repeated headers (except Set-Cookie) because Django holds one value per header name.
    seen = set()
    for name, value in response["headers"]:
        key = name.lower()
        if key in seen and key != "set-cookie":
            value = f"{django_response.headers[name]}, {value}"
        seen.add(key)
        django_response.headers[name] = value
    return django_response


urlpatterns = [
    re_path(r"^auth/(?P<oidc_path>.*)$", oidc_view),
]
```

## Async support

The asynchronous `handle_request` method runs the handler in a pool of worker threads:

```python
response = await oidc.handle_request({
    "method": "GET",
    "raw_path": b"/health",
    "query": b"",
    "headers": [],
    "body": b"",
    "path_is_raw": True,
})
```

Use `handle_request_sync` in synchronous applications such as Flask or Django. The ASGI adapter uses `handle_request` to avoid blocking FastAPI's event loop.

## Configuration

```python
# File path
oidc = OidcExchange(config="./config.toml")

# Inline TOML
oidc = OidcExchange(config_string="""
[server]
issuer = "https://auth.example.com"
role = "exchange"

[repository]
adapter = "sqlite"

[repository.sqlite]
path = ":memory:"

[key_manager]
adapter = "local"

[key_manager.local]
private_key_path = "./keys/signing-key.pem"
algorithm = "ES384"
kid = "key-1"
""")
```

The inline example needs a [signing key](/getting-started/quick-start/#generate-a-signing-key). With `:memory:`, users and sessions are lost when the process stops, so use a file path to keep them.

See the [Configuration guide](/guides/configuration) for all available options.
