"""Tests for OidcExchange ASGI adapter."""

import json
import subprocess
import tempfile
from pathlib import Path

import httpx
import pytest
from oidc_exchange import OidcExchange


@pytest.fixture(scope="session")
def test_key_path():
    """Generate an Ed25519 test key for the session."""
    key_path = Path(tempfile.gettempdir()) / "oidc-test-python-asgi-key.pem"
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
    db_path = "/tmp/oidc-test-python-asgi.db"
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


@pytest.mark.asyncio
async def test_asgi_health(test_config):
    """ASGI app responds to GET /health with status 200."""
    instance = OidcExchange(config_string=test_config)
    app = instance.asgi_app()
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        response = await client.get("/health")
        assert response.status_code == 200


@pytest.mark.asyncio
@pytest.mark.parametrize(("size", "expected"), [(3, 404), (4, 404), (5, 413)])
async def test_asgi_body_limit_boundary(test_config, size, expected):
    """ASGI accepts at/below the cap and rejects one byte above before forwarding."""
    from oidc_exchange._asgi import make_asgi_app

    instance = OidcExchange(config_string=test_config)
    app = make_asgi_app(instance, max_request_body_bytes=4)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        response = await client.post("/nonexistent", content=b"x" * size)
    assert response.status_code == expected


async def test_asgi_jwks(test_config):
    """ASGI app responds to GET /keys with status 200 and a JSON body containing 'keys'."""
    instance = OidcExchange(config_string=test_config)
    app = instance.asgi_app()
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        response = await client.get("/keys")
        assert response.status_code == 200
        body = response.json()
        assert "keys" in body
        assert isinstance(body["keys"], list)


async def _call_with_chunks(app, chunks):
    """Call an ASGI app with a chunked POST /token delivered as one message per chunk."""
    pending = [
        {"type": "http.request", "body": chunk, "more_body": index < len(chunks) - 1}
        for index, chunk in enumerate(chunks)
    ]
    received = []
    sent = []

    async def receive():
        message = pending.pop(0)
        received.append(message)
        return message

    async def send(message):
        sent.append(message)

    scope = {
        "type": "http",
        "method": "POST",
        "path": "/token",
        "raw_path": b"/token",
        "query_string": b"",
        "headers": [
            (b"content-type", b"application/x-www-form-urlencoded"),
            (b"transfer-encoding", b"chunked"),
        ],
    }
    await app(scope, receive, send)
    body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    return sent[0]["status"], body, len(received)


async def test_asgi_adds_up_a_chunked_body_sent_as_several_messages(test_config):
    """A chunked request reaches the app as several messages; the whole form is forwarded."""
    from oidc_exchange._asgi import make_asgi_app

    app = make_asgi_app(OidcExchange(config_string=test_config), max_request_body_bytes=16)
    status, body, received = await _call_with_chunks(app, [b"grant_", b"type=", b"bogus", b""])
    # The token endpoint parsed the form, so the transfer-encoding it was given did no harm.
    assert (status, received) == (400, 4)
    assert json.loads(body)["error"] == "unsupported_grant_type"


async def test_asgi_refuses_a_chunked_body_at_the_message_that_passes_the_cap(test_config):
    """The cap holds across messages, and nothing after the message that passes it is read."""
    from oidc_exchange._asgi import make_asgi_app

    app = make_asgi_app(OidcExchange(config_string=test_config), max_request_body_bytes=16)
    status, body, received = await _call_with_chunks(app, [b"grant_type=", b"bogus!", b"more"])
    assert (status, body, received) == (413, b"", 2)
