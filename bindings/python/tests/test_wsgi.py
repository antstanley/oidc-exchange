"""Tests for OidcExchange WSGI adapter."""

import io
import json
import subprocess
import sys
import tempfile
import threading
import urllib.request
from pathlib import Path
from typing import cast
from wsgiref.simple_server import WSGIRequestHandler, make_server

import pytest
from oidc_exchange import OidcExchange
from werkzeug.test import Client


@pytest.fixture(scope="session")
def test_key_path():
    """Generate an Ed25519 test key for the session."""
    key_path = Path(tempfile.gettempdir()) / "oidc-test-python-wsgi-key.pem"
    subprocess.run(
        ["openssl", "genpkey", "-algorithm", "Ed25519", "-out", str(key_path)],
        check=True,
        capture_output=True,
    )
    yield str(key_path)
    key_path.unlink(missing_ok=True)


@pytest.fixture(scope="session")
def test_config(test_key_path):
    """Return a TOML config string for testing."""
    db_path = "/tmp/oidc-test-python-wsgi.db"
    return f"""
[server]
issuer = "https://auth.test.com"
role = "exchange"

[registration]
mode = "open"

[repository]
adapter = "sqlite"

[repository.sqlite]
path = "{db_path}"

[key_manager]
adapter = "local"

[key_manager.local]
private_key_path = "{test_key_path}"
algorithm = "EdDSA"
kid = "test-key-1"

[audit]
adapter = "noop"

[telemetry]
enabled = false
"""


def test_wsgi_health(test_config):
    """WSGI app responds to GET /health with status 200."""
    instance = OidcExchange(config_string=test_config)
    app = instance.wsgi_app()
    client = Client(app)
    response = client.get("/health")
    assert response.status_code == 200


@pytest.mark.parametrize(("length", "expected"), [(3, 404), (4, 404), (5, 413)])
def test_wsgi_body_limit_boundary(test_config, length, expected):
    """WSGI accepts at/below the cap and rejects one byte above without reading it."""
    from oidc_exchange._wsgi import make_wsgi_app

    instance = OidcExchange(config_string=test_config)
    app = make_wsgi_app(instance, max_request_body_bytes=4)
    client = Client(app)
    response = client.post("/nonexistent", data=b"x" * length)
    assert response.status_code == expected


@pytest.mark.parametrize(("length", "expected"), [("invalid", 400), (str(sys.maxsize), 413)])
def test_wsgi_malformed_and_huge_content_lengths(test_config, length, expected):
    """Malformed and huge lengths return typed HTTP errors without reading the stream."""
    from oidc_exchange._wsgi import make_wsgi_app

    instance = OidcExchange(config_string=test_config)
    app = make_wsgi_app(instance, max_request_body_bytes=4)
    status = []
    result = app(
        {
            "REQUEST_METHOD": "POST",
            "PATH_INFO": "/",
            "CONTENT_LENGTH": length,
            "wsgi.input": io.BytesIO(b"unused"),
        },
        lambda line, _headers: status.append(line),
    )
    assert list(result) == [b""]
    assert status[0].startswith(str(expected))


def test_wsgi_jwks(test_config):
    """WSGI app responds to GET /keys with status 200 and a JSON body containing 'keys'."""
    instance = OidcExchange(config_string=test_config)
    app = instance.wsgi_app()
    client = Client(app)
    response = client.get("/keys")
    assert response.status_code == 200
    body = json.loads(response.data)
    assert "keys" in body
    assert isinstance(body["keys"], list)


def _call(app, environ):
    """Call a WSGI app directly and return (status code, body)."""
    status = []
    environ = {"wsgi.input": io.BytesIO(b""), **environ}
    body = b"".join(app(environ, lambda line, _headers: status.append(line)))
    return int(status[0].split(" ", 1)[0]), body


@pytest.mark.parametrize(
    "content",
    [
        {"CONTENT_LENGTH": ""},
        {"CONTENT_TYPE": ""},
        {"CONTENT_LENGTH": "", "CONTENT_TYPE": ""},
        # What wsgiref.simple_server sets for a GET with no body.
        {"CONTENT_LENGTH": "", "CONTENT_TYPE": "text/plain"},
    ],
)
def test_wsgi_empty_content_variables_mean_absent(test_config, content):
    """PEP 3333 allows an empty CONTENT_LENGTH or CONTENT_TYPE; neither is sent as a header."""
    app = OidcExchange(config_string=test_config).wsgi_app()
    status, _ = _call(app, {"REQUEST_METHOD": "GET", "PATH_INFO": "/health", **content})
    assert status == 200


def test_wsgi_forwards_a_real_body_with_its_content_headers(test_config):
    """A body with its CONTENT_TYPE and CONTENT_LENGTH still reaches the service intact."""
    app = OidcExchange(config_string=test_config).wsgi_app()
    form = b"grant_type=bogus"
    status, body = _call(
        app,
        {
            "REQUEST_METHOD": "POST",
            "PATH_INFO": "/token",
            "CONTENT_TYPE": "application/x-www-form-urlencoded",
            "CONTENT_LENGTH": str(len(form)),
            "wsgi.input": io.BytesIO(form),
        },
    )
    # The token endpoint parsed the form, so both the body and its content type arrived.
    assert status == 400
    assert json.loads(body)["error"] == "unsupported_grant_type"


def test_wsgi_still_forwards_a_content_length_the_body_does_not_match(test_config):
    """A non-empty CONTENT_LENGTH is still forwarded, so a short body is refused."""
    app = OidcExchange(config_string=test_config).wsgi_app()
    status, body = _call(
        app,
        {
            "REQUEST_METHOD": "POST",
            "PATH_INFO": "/token",
            "CONTENT_TYPE": "application/x-www-form-urlencoded",
            "CONTENT_LENGTH": "5",
            "wsgi.input": io.BytesIO(b"abc"),
        },
    )
    assert (status, body) == (400, b"")


class _QuietHandler(WSGIRequestHandler):
    def log_message(self, format, *args):
        pass


def test_wsgi_under_wsgiref_answers_requests_without_a_body(test_config):
    """wsgiref.simple_server sets CONTENT_LENGTH to "" for a GET; the request still succeeds."""
    app = OidcExchange(config_string=test_config).wsgi_app()
    server = make_server("127.0.0.1", 0, app, handler_class=_QuietHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{server.server_port}"
        for path in ("/health", "/keys", "/.well-known/openid-configuration"):
            with urllib.request.urlopen(base + path, timeout=10) as response:
                assert response.status == 200
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=10)


class _Recorder:
    """Stands in for OidcExchange and keeps the request the WSGI app hands to the native layer."""

    def __init__(self):
        self.request = {}

    def limits(self):
        return {"max_body_bytes": 1024}

    def handle_request_sync(self, request):
        self.request = request
        return {"status": 200, "headers": [], "body": b""}


@pytest.mark.parametrize(
    ("content", "sent", "headers", "body"),
    [
        # An empty value is not forwarded, whichever of the two it is. An empty content-type
        # changes no response today, so only the forwarded headers show that it is left out.
        ({"CONTENT_TYPE": ""}, b"", [], b""),
        ({"CONTENT_LENGTH": ""}, b"", [], b""),
        (
            {"CONTENT_LENGTH": "", "CONTENT_TYPE": "text/plain"},
            b"",
            [("content-type", "text/plain")],
            b"",
        ),
        # With no length the app reads nothing, so it never claims a body it did not read.
        ({"CONTENT_LENGTH": ""}, b"abc", [], b""),
        ({}, b"abc", [], b""),
        # Anything else is forwarded as given, "0" included, for the native layer to check.
        ({"CONTENT_LENGTH": "0"}, b"", [("content-length", "0")], b""),
        ({"CONTENT_LENGTH": "0"}, b"abc", [("content-length", "0")], b""),
        (
            {"CONTENT_TYPE": "application/json", "CONTENT_LENGTH": "3"},
            b"abcdef",
            [("content-type", "application/json"), ("content-length", "3")],
            b"abc",
        ),
        (
            {"CONTENT_TYPE": " ", "CONTENT_LENGTH": "3"},
            b"abc",
            [("content-type", " "), ("content-length", "3")],
            b"abc",
        ),
    ],
)
def test_wsgi_forwards_content_headers_only_when_they_have_a_value(content, sent, headers, body):
    """The headers and body given to the native layer for each CONTENT_TYPE and CONTENT_LENGTH."""
    from oidc_exchange._wsgi import make_wsgi_app

    recorder = _Recorder()
    app = make_wsgi_app(cast(OidcExchange, recorder))
    status, _ = _call(
        app,
        {
            "REQUEST_METHOD": "POST",
            "PATH_INFO": "/token",
            "wsgi.input": io.BytesIO(sent),
            **content,
        },
    )
    assert status == 200
    assert recorder.request["headers"] == headers
    assert recorder.request["body"] == body


@pytest.mark.parametrize("length", [" ", " 3 ", "-1", "3.0", "abc"])
def test_wsgi_refuses_a_content_length_that_is_blank_or_not_a_whole_number(test_config, length):
    """Only the empty string means "no length"; a blank or padded value is still refused."""
    app = OidcExchange(config_string=test_config).wsgi_app()
    status, body = _call(
        app,
        {
            "REQUEST_METHOD": "POST",
            "PATH_INFO": "/token",
            "CONTENT_TYPE": "application/x-www-form-urlencoded",
            "CONTENT_LENGTH": length,
            "wsgi.input": io.BytesIO(b"abc"),
        },
    )
    assert (status, body) == (400, b"")
