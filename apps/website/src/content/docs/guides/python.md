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

### Django

Add a catch-all view in your `urls.py`:

```python
import os
from django.http import HttpResponse
from django.urls import re_path
from oidc_exchange import OidcExchange

oidc = OidcExchange(config=os.path.join(os.path.dirname(__file__), "..", "..", "config.toml"))

def oidc_view(request, oidc_path=""):
    headers = []
    for key, value in request.META.items():
        if key.startswith("HTTP_"):
            header_name = key[5:].replace("_", "-").lower()
            headers.append((header_name, value))
    # Skip empty values: `runserver` sets CONTENT_LENGTH to "" when a request has no body,
    # and the service answers an empty content-length with a 400.
    if request.META.get("CONTENT_TYPE"):
        headers.append(("content-type", request.META["CONTENT_TYPE"]))
    if request.META.get("CONTENT_LENGTH"):
        headers.append(("content-length", request.META["CONTENT_LENGTH"]))

    # request.path is decoded and still starts with /auth, which base_path removes.
    # Mark path_is_raw False and pass the raw query string separately.
    response = oidc.handle_request_sync({
        "method": request.method,
        "raw_path": request.path.encode("utf-8"),
        "query": request.META.get("QUERY_STRING", "").encode("latin-1"),
        "headers": headers,
        "body": request.body,
        "path_is_raw": False,
    })

    django_response = HttpResponse(content=response["body"], status=response["status"])
    del django_response.headers["Content-Type"]
    # A Django response holds one value per header name; the service sends each name once.
    for name, value in response["headers"]:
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
