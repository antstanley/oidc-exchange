"""Tests for OidcExchange WSGI adapter."""

import io
import json
import socket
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


# RFC 9110 8.6 allows only ASCII digits. int() takes a sign, padding, underscores and non-ASCII
# decimal digits; the native layer refuses every value here, so the app refuses them before it
# reads the body.
NOT_ASCII_DIGITS = [
    "+16",
    "+0",
    "-0",
    " 16",
    "16 ",
    "\t16",
    "1_6",
    "0x10",
    "16.0",
    "16, 16",
    "١٦",  # Arabic-Indic digits
    "１６",  # fullwidth digits
    "¹⁶",  # superscripts, for which str.isdigit() is true
]


@pytest.mark.parametrize("length", NOT_ASCII_DIGITS)
def test_wsgi_refuses_a_content_length_that_is_not_ascii_digits_without_reading(length):
    """The app answers 400 itself, and neither reads the body nor calls the native layer."""
    from oidc_exchange._wsgi import make_wsgi_app

    recorder = _Recorder()
    app = make_wsgi_app(cast(OidcExchange, recorder))
    stream = io.BytesIO(b"grant_type=bogus")
    status, body = _call(
        app,
        {
            "REQUEST_METHOD": "POST",
            "PATH_INFO": "/token",
            "CONTENT_LENGTH": length,
            "wsgi.input": stream,
        },
    )
    assert (status, body) == (400, b"")
    assert stream.tell() == 0
    assert recorder.request == {}


@pytest.mark.parametrize(
    "extra",
    [
        {"wsgi.input_terminated": True},
        {"wsgi.input_terminated": False},
        {"HTTP_TRANSFER_ENCODING": "chunked"},
        {"HTTP_TRANSFER_ENCODING": "chunked", "wsgi.input_terminated": True},
        {"HTTP_TRANSFER_ENCODING": "chunked", "wsgi.input_terminated": False},
    ],
)
@pytest.mark.parametrize("length", ["+16", " 16", "1_6", "١٦", str(2**64)])
def test_wsgi_refuses_a_bad_content_length_however_the_body_is_framed(length, extra):
    """A bad length is never taken for a missing one.

    Without a length the app reads a terminated stream to its end, or answers 411 to a coded body
    that has no end. A length it refuses must reach neither branch: the answer is 400 and the
    stream is left alone.
    """
    from oidc_exchange._wsgi import make_wsgi_app

    recorder = _Recorder()
    app = make_wsgi_app(cast(OidcExchange, recorder))
    stream = io.BytesIO(b"grant_type=bogus")
    status, body = _call(
        app,
        {
            "REQUEST_METHOD": "POST",
            "PATH_INFO": "/token",
            "CONTENT_LENGTH": length,
            "wsgi.input": stream,
            **extra,
        },
    )
    assert (status, body) == (400, b"")
    assert stream.tell() == 0
    assert recorder.request == {}


@pytest.mark.parametrize(
    ("length", "expected"),
    [
        (str(2**64 - 1), 413),  # the largest length the native layer reads: over the limit
        (str(2**64), 400),  # one more does not fit 64 bits: not a length at all
        ("9" * 26, 400),
        ("9" * 5000, 400),  # longer than int() will convert
    ],
)
def test_wsgi_refuses_a_content_length_that_does_not_fit_64_bits(length, expected):
    """The native layer and the standalone server answer 400 above 64 bits, so the app does too."""
    from oidc_exchange._wsgi import make_wsgi_app

    recorder = _Recorder()
    app = make_wsgi_app(cast(OidcExchange, recorder))
    stream = io.BytesIO(b"grant_type=bogus")
    status, body = _call(
        app,
        {
            "REQUEST_METHOD": "POST",
            "PATH_INFO": "/token",
            "CONTENT_LENGTH": length,
            "wsgi.input": stream,
        },
    )
    assert (status, body) == (expected, b"")
    assert stream.tell() == 0
    assert recorder.request == {}


@pytest.mark.parametrize("length", ["16", "016", "0000000016"])
def test_wsgi_accepts_a_content_length_of_ascii_digits(test_config, length):
    """Leading zeros are still digits: the form reaches the token endpoint."""
    app = OidcExchange(config_string=test_config).wsgi_app()
    status, body = _call(
        app,
        {
            "REQUEST_METHOD": "POST",
            "PATH_INFO": "/token",
            "CONTENT_TYPE": "application/x-www-form-urlencoded",
            "CONTENT_LENGTH": length,
            "wsgi.input": io.BytesIO(b"grant_type=bogus"),
        },
    )
    assert status == 400
    assert json.loads(body)["error"] == "unsupported_grant_type"


@pytest.mark.parametrize("length", ["+16", "1_6"])
def test_wsgi_under_wsgiref_refuses_a_content_length_that_is_not_ascii_digits(test_config, length):
    """wsgiref passes the header on as CONTENT_LENGTH unchecked, so the app is what refuses it."""
    import socket

    app = OidcExchange(config_string=test_config).wsgi_app()
    server = make_server("127.0.0.1", 0, app, handler_class=_QuietHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    request = (
        f"POST /token HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n"
        f"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {length}\r\n\r\n"
    ).encode("ascii") + b"grant_type=bogus"
    try:
        with socket.create_connection(("127.0.0.1", server.server_port), timeout=10) as conn:
            conn.sendall(request)
            response = b""
            while chunk := conn.recv(65536):
                response += chunk
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=10)
    head, _, body = response.partition(b"\r\n\r\n")
    assert head.split(b" ", 2)[1] == b"400"
    assert body == b""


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


class _CountingStream(io.BytesIO):
    """A request stream that remembers how many bytes the app took from it."""

    def __init__(self, data: bytes):
        super().__init__(data)
        self.taken = 0

    def read(self, size: int | None = -1) -> bytes:
        chunk = super().read(size)
        self.taken += len(chunk)
        return chunk


FORM = b"grant_type=bogus"


def test_wsgi_reads_a_terminated_body_that_has_no_length(test_config):
    """gunicorn and Werkzeug de-chunk a body and mark the input terminated, giving no length."""
    app = OidcExchange(config_string=test_config).wsgi_app()
    status, body = _call(
        app,
        {
            "REQUEST_METHOD": "POST",
            "PATH_INFO": "/token",
            "CONTENT_TYPE": "application/x-www-form-urlencoded",
            "HTTP_TRANSFER_ENCODING": "chunked",
            "wsgi.input_terminated": True,
            "wsgi.input": io.BytesIO(FORM),
        },
    )
    # The token endpoint parsed the form, rather than answering as if it were empty.
    assert status == 400
    assert json.loads(body)["error"] == "unsupported_grant_type"


@pytest.mark.parametrize(("length", "expected"), [(3, 200), (4, 200), (5, 413), (4096, 413)])
def test_wsgi_caps_a_terminated_body_that_has_no_length(length, expected):
    """A body read to its end is held to the cap, and no more than one byte past it is read."""
    from oidc_exchange._wsgi import make_wsgi_app

    recorder = _Recorder()
    app = make_wsgi_app(cast(OidcExchange, recorder), max_request_body_bytes=4)
    stream = _CountingStream(b"x" * length)
    status, _ = _call(
        app,
        {
            "REQUEST_METHOD": "POST",
            "PATH_INFO": "/token",
            "wsgi.input_terminated": True,
            "wsgi.input": stream,
        },
    )
    assert status == expected
    assert stream.taken == min(length, 5)
    if expected == 200:
        assert recorder.request["body"] == b"x" * length
    else:
        assert recorder.request == {}


@pytest.mark.parametrize(
    ("environ", "sent", "headers"),
    [
        # The server removed the chunked coding, so the body is described by its length.
        (
            {"HTTP_TRANSFER_ENCODING": "chunked", "CONTENT_TYPE": "text/plain"},
            b"abc",
            [("content-type", "text/plain"), ("content-length", "3")],
        ),
        (
            {"HTTP_TRANSFER_ENCODING": "Chunked", "CONTENT_LENGTH": ""},
            b"abc",
            [("content-length", "3")],
        ),
        # Any other coding is still the client's, so it is kept.
        (
            {"HTTP_TRANSFER_ENCODING": "gzip, chunked"},
            b"abc",
            [("transfer-encoding", "gzip"), ("content-length", "3")],
        ),
        # An empty body needs no length; a request with neither header has none.
        ({"HTTP_TRANSFER_ENCODING": "chunked"}, b"", []),
        ({}, b"", []),
        ({}, b"abc", [("content-length", "3")]),
        # Ordered headers from the server are rewritten the same way.
        (
            {"oidc_exchange.headers": [("Transfer-Encoding", "chunked"), ("x-a", "1")]},
            b"abc",
            [("x-a", "1"), ("content-length", "3")],
        ),
        # A length the client declared other than as CONTENT_LENGTH is kept as it was, for the
        # native layer to check against the body, and no second one is added.
        (
            {"oidc_exchange.headers": [("Content-Length", "99"), ("x-a", "1")]},
            b"abc",
            [("Content-Length", "99"), ("x-a", "1")],
        ),
        # a2wsgi, Hypercorn and Twisted pass a client header spelt Content_Length this way.
        ({"HTTP_CONTENT_LENGTH": "99"}, b"abc", [("content-length", "99")]),
        ({"HTTP_CONTENT_LENGTH": "3"}, b"abc", [("content-length", "3")]),
        ({"HTTP_CONTENT_LENGTH": "5"}, b"", [("content-length", "5")]),
    ],
)
def test_wsgi_describes_a_body_read_to_its_end_by_its_length(environ, sent, headers):
    """The native layer gets the length it was given, and no chunked coding it cannot see."""
    from oidc_exchange._wsgi import make_wsgi_app

    recorder = _Recorder()
    app = make_wsgi_app(cast(OidcExchange, recorder))
    status, _ = _call(
        app,
        {
            "REQUEST_METHOD": "POST",
            "PATH_INFO": "/token",
            "wsgi.input_terminated": True,
            "wsgi.input": io.BytesIO(sent),
            **environ,
        },
    )
    assert status == 200
    assert recorder.request["headers"] == headers
    assert recorder.request["body"] == sent


def test_wsgi_prefers_a_length_to_reading_a_terminated_body_to_its_end():
    """With a CONTENT_LENGTH, a terminated input is still read only that far."""
    from oidc_exchange._wsgi import make_wsgi_app

    recorder = _Recorder()
    app = make_wsgi_app(cast(OidcExchange, recorder))
    _call(
        app,
        {
            "REQUEST_METHOD": "POST",
            "PATH_INFO": "/token",
            "CONTENT_LENGTH": "3",
            "wsgi.input_terminated": True,
            "wsgi.input": io.BytesIO(b"abcdef"),
        },
    )
    assert recorder.request["headers"] == [("content-length", "3")]
    assert recorder.request["body"] == b"abc"


@pytest.mark.parametrize(
    "environ",
    [
        # What wsgiref, and Django's runserver, pass for a chunked request.
        {"CONTENT_LENGTH": "", "HTTP_TRANSFER_ENCODING": "chunked"},
        {"HTTP_TRANSFER_ENCODING": "chunked"},
        {"HTTP_TRANSFER_ENCODING": "chunked", "wsgi.input_terminated": False},
        {"oidc_exchange.headers": [("transfer-encoding", "chunked")]},
    ],
)
def test_wsgi_asks_for_a_length_when_a_coded_body_has_no_end(environ):
    """Without a length or a terminated input, a chunked body cannot be read safely: 411."""
    from oidc_exchange._wsgi import make_wsgi_app

    recorder = _Recorder()
    app = make_wsgi_app(cast(OidcExchange, recorder))
    stream = _CountingStream(b"3\r\nabc\r\n0\r\n\r\n")
    status, body = _call(
        app, {"REQUEST_METHOD": "POST", "PATH_INFO": "/token", "wsgi.input": stream, **environ}
    )
    assert (status, body) == (411, b"")
    assert stream.taken == 0
    assert recorder.request == {}


@pytest.mark.parametrize(
    "environ",
    [
        # wsgiref and Django's runserver pass both on, over the raw chunked stream.
        {"CONTENT_LENGTH": "3", "HTTP_TRANSFER_ENCODING": "chunked"},
        {"CONTENT_LENGTH": "3", "HTTP_TRANSFER_ENCODING": "gzip"},
        {"CONTENT_LENGTH": "0", "HTTP_TRANSFER_ENCODING": "chunked"},
        {"CONTENT_LENGTH": "3", "oidc_exchange.headers": [("Transfer-Encoding", "chunked")]},
        # A length declared other than as CONTENT_LENGTH is still a second framing.
        {"HTTP_CONTENT_LENGTH": "3", "HTTP_TRANSFER_ENCODING": "chunked"},
        {"oidc_exchange.headers": [("Transfer-Encoding", "chunked"), ("Content-Length", "3")]},
    ],
)
def test_wsgi_refuses_a_body_framed_by_both_a_length_and_a_transfer_coding(environ):
    """A length and a transfer-encoding disagree about where the body ends: 400, nothing read."""
    from oidc_exchange._wsgi import make_wsgi_app

    recorder = _Recorder()
    app = make_wsgi_app(cast(OidcExchange, recorder))
    stream = _CountingStream(b"abcdef")
    status, body = _call(
        app, {"REQUEST_METHOD": "POST", "PATH_INFO": "/token", "wsgi.input": stream, **environ}
    )
    assert (status, body) == (400, b"")
    assert stream.taken == 0
    assert recorder.request == {}


@pytest.mark.parametrize(
    "environ",
    [
        # Werkzeug's server and cheroot de-chunk the body but pass the client's Content-Length on.
        {"CONTENT_LENGTH": "3", "HTTP_TRANSFER_ENCODING": "chunked"},
        {"CONTENT_LENGTH": "0", "HTTP_TRANSFER_ENCODING": "chunked"},
        {"HTTP_CONTENT_LENGTH": "99", "HTTP_TRANSFER_ENCODING": "chunked"},
        {"oidc_exchange.headers": [("Transfer-Encoding", "chunked"), ("Content-Length", "99")]},
    ],
)
@pytest.mark.parametrize("length", [0, 6, 64, 65])
@pytest.mark.parametrize("told", [False, True])
def test_wsgi_answers_413_to_a_doubly_framed_body_that_the_stream_ends(environ, length, told):
    """On a terminated input a doubly framed request gets 413, whatever its size; nothing is read.

    The server reads such a body by its transfer-encoding, so the connection has to close after
    the answer: a peer that went by the length expects the next request somewhere else. cheroot
    closes the connection only after a 413. After a 400 it kept it open and served a request
    placed behind the end of the chunked body, whether or not the app had read that body.
    """
    from oidc_exchange._wsgi import make_wsgi_app

    recorder = _Recorder()
    app = make_wsgi_app(
        cast(OidcExchange, recorder), max_request_body_bytes=64, input_terminated=told
    )
    stream = _CountingStream(b"x" * length)
    status, body = _call(
        app,
        {
            "REQUEST_METHOD": "POST",
            "PATH_INFO": "/token",
            "wsgi.input_terminated": not told,
            "wsgi.input": stream,
            **environ,
        },
    )
    assert (status, body) == (413, b"")
    assert stream.taken == 0
    assert recorder.request == {}


def test_wsgi_refuses_a_terminated_body_whose_declared_length_differs(test_config):
    """A client's Content_Length that a server passes as HTTP_CONTENT_LENGTH is still checked."""
    app = OidcExchange(config_string=test_config).wsgi_app()
    status, body = _call(
        app,
        {
            "REQUEST_METHOD": "POST",
            "PATH_INFO": "/token",
            "CONTENT_TYPE": "application/x-www-form-urlencoded",
            "HTTP_CONTENT_LENGTH": "99",
            "wsgi.input_terminated": True,
            "wsgi.input": io.BytesIO(FORM),
        },
    )
    assert (status, body) == (400, b"")


def test_wsgi_ignores_an_empty_transfer_encoding_beside_a_length():
    """An empty transfer-encoding declares no coding, so the length frames the body as usual."""
    from oidc_exchange._wsgi import make_wsgi_app

    recorder = _Recorder()
    app = make_wsgi_app(cast(OidcExchange, recorder))
    status, _ = _call(
        app,
        {
            "REQUEST_METHOD": "POST",
            "PATH_INFO": "/token",
            "CONTENT_LENGTH": "3",
            "HTTP_TRANSFER_ENCODING": " ",
            "wsgi.input": io.BytesIO(b"abc"),
        },
    )
    assert status == 200
    assert recorder.request["body"] == b"abc"


class _TrickleStream(_CountingStream):
    """A stream that hands over one byte per read, however many are asked for."""

    def read(self, size: int | None = -1) -> bytes:
        return super().read(1 if size else 0)


@pytest.mark.parametrize(("length", "expected"), [(4, 200), (5, 413), (64, 413)])
def test_wsgi_caps_a_terminated_body_that_arrives_in_short_reads(length, expected):
    """Short reads are added up to the end of the stream, and still stop one byte past the cap."""
    from oidc_exchange._wsgi import make_wsgi_app

    recorder = _Recorder()
    app = make_wsgi_app(cast(OidcExchange, recorder), max_request_body_bytes=4)
    stream = _TrickleStream(b"x" * length)
    status, _ = _call(
        app,
        {
            "REQUEST_METHOD": "POST",
            "PATH_INFO": "/token",
            "wsgi.input_terminated": True,
            "wsgi.input": stream,
        },
    )
    assert status == expected
    assert stream.taken == min(length, 5)
    if expected == 200:
        assert recorder.request["body"] == b"x" * length


def _post_chunked(port: int) -> bytes:
    """Send a chunked form POST to /token over a raw socket and return the whole response."""
    request = (
        b"POST /token HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n"
        b"Content-Type: application/x-www-form-urlencoded\r\nTransfer-Encoding: chunked\r\n\r\n"
        b"6\r\n" + FORM[:6] + b"\r\na\r\n" + FORM[6:] + b"\r\n0\r\n\r\n"
    )
    with socket.create_connection(("127.0.0.1", port), timeout=10) as conn:
        conn.sendall(request)
        response = b""
        while chunk := conn.recv(65536):
            response += chunk
    return response


def _serve(server) -> threading.Thread:
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return thread


def test_wsgi_under_werkzeug_reads_a_chunked_body(test_config):
    """Werkzeug's server de-chunks the body and marks the input terminated; the form arrives."""
    from werkzeug.serving import make_server as make_werkzeug_server

    app = OidcExchange(config_string=test_config).wsgi_app()
    server = make_werkzeug_server("127.0.0.1", 0, app)
    thread = _serve(server)
    try:
        response = _post_chunked(server.server_port)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=10)
    head, _, body = response.partition(b"\r\n\r\n")
    assert head.split(b" ", 2)[1] == b"400"
    assert json.loads(body)["error"] == "unsupported_grant_type"


def test_wsgi_under_wsgiref_refuses_a_chunked_body_with_411(test_config):
    """wsgiref passes the chunked stream on raw, with no length; the app asks for one."""
    app = OidcExchange(config_string=test_config).wsgi_app()
    server = make_server("127.0.0.1", 0, app, handler_class=_QuietHandler)
    thread = _serve(server)
    try:
        response = _post_chunked(server.server_port)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=10)
    assert response.split(b"\r\n", 1)[0].split(b" ", 2)[1] == b"411"


# What Twisted Web, Hypercorn and a2wsgi pass for a chunked request: the body is already
# de-chunked and the stream ends with it, but wsgi.input_terminated is not set.
DECHUNKED_UNFLAGGED = {"CONTENT_LENGTH": "", "HTTP_TRANSFER_ENCODING": "chunked"}


@pytest.mark.parametrize(("length", "expected"), [(4, 200), (5, 413), (64, 413)])
def test_wsgi_reads_a_chunked_body_to_its_end_when_told_the_input_is_terminated(length, expected):
    """input_terminated=True stands in for the flag such a server does not set."""
    from oidc_exchange._wsgi import make_wsgi_app

    recorder = _Recorder()
    app = make_wsgi_app(
        cast(OidcExchange, recorder), max_request_body_bytes=4, input_terminated=True
    )
    stream = _CountingStream(b"x" * length)
    status, _ = _call(
        app,
        {"REQUEST_METHOD": "POST", "PATH_INFO": "/token", "wsgi.input": stream}
        | DECHUNKED_UNFLAGGED,
    )
    assert status == expected
    assert stream.taken == min(length, 5)
    if expected == 200:
        assert recorder.request["headers"] == [("content-length", str(length))]
        assert recorder.request["body"] == b"x" * length


def test_wsgi_app_passes_input_terminated_on(test_config):
    """OidcExchange.wsgi_app(input_terminated=True) reads such a body; the form arrives."""
    instance = OidcExchange(config_string=test_config)
    environ = {
        "REQUEST_METHOD": "POST",
        "PATH_INFO": "/token",
        "CONTENT_TYPE": "application/x-www-form-urlencoded",
    } | DECHUNKED_UNFLAGGED
    status, body = _call(
        instance.wsgi_app(input_terminated=True), environ | {"wsgi.input": io.BytesIO(FORM)}
    )
    assert status == 400
    assert json.loads(body)["error"] == "unsupported_grant_type"
    # Without it, the same request is still asked for a length.
    status, _ = _call(instance.wsgi_app(), environ | {"wsgi.input": io.BytesIO(FORM)})
    assert status == 411


@pytest.mark.parametrize(
    ("environ", "expected"),
    [
        ({"CONTENT_LENGTH": "+3"}, b"400"),  # not a length
        ({"CONTENT_LENGTH": "3", "HTTP_TRANSFER_ENCODING": "chunked"}, b"400"),  # two framings
        ({"CONTENT_LENGTH": "5"}, b"413"),  # over the cap
        ({"HTTP_TRANSFER_ENCODING": "chunked"}, b"411"),  # no end to the body
    ],
)
def test_wsgi_answers_its_own_errors_without_a_length_wsgiref_can_compute(environ, expected):
    """A server built on wsgiref gives the app's own error answers no Content-Length.

    The app answers these without reading the body. Django's runserver keeps the connection open
    after an answer that has a Content-Length, and reads what the app left unread as the next
    request; after one without, it closes the connection.
    """
    from wsgiref.handlers import SimpleHandler

    from oidc_exchange._wsgi import make_wsgi_app

    app = make_wsgi_app(cast(OidcExchange, _Recorder()), max_request_body_bytes=4)
    out = io.BytesIO()
    handler = SimpleHandler(
        io.BytesIO(b"3\r\nabc\r\n0\r\n\r\n"),
        out,
        io.StringIO(),
        {
            "REQUEST_METHOD": "POST",
            "PATH_INFO": "/token",
            "SERVER_NAME": "localhost",
            "SERVER_PORT": "80",
            "SERVER_PROTOCOL": "HTTP/1.1",
        }
        | environ,
    )
    handler.run(app)
    head = out.getvalue().split(b"\r\n\r\n", 1)[0].lower()
    assert head.split(b" ", 2)[1] == expected
    assert b"content-length" not in head


class _Answering:
    """Stands in for OidcExchange and answers every request with one status."""

    def __init__(self, status: int):
        self.status = status

    def limits(self):
        return {"max_body_bytes": 1024}

    def handle_request_sync(self, _request):
        return {"status": self.status, "headers": [], "body": b""}


@pytest.mark.parametrize(
    ("code", "line"),
    [
        (200, "200 OK"),
        (302, "302 Found"),
        (401, "401 Unauthorized"),
        (405, "405 Method Not Allowed"),
        (413, "413 Payload Too Large"),
        (429, "429 Too Many Requests"),
        (599, "599 Unknown"),
    ],
)
def test_wsgi_gives_every_status_a_reason_phrase(code, line):
    """PEP 3333 wants a reason phrase after the code, and Twisted Web fails without one.

    It splits the status on whitespace into a code and a phrase, so "401 " raised inside the
    server and the client got no answer.
    """
    from oidc_exchange._wsgi import make_wsgi_app

    lines: list[str] = []
    app = make_wsgi_app(cast(OidcExchange, _Answering(code)))
    environ = {"REQUEST_METHOD": "GET", "PATH_INFO": "/", "wsgi.input": io.BytesIO(b"")}
    list(app(environ, lambda status, _headers: lines.append(status)))
    assert lines == [line]
    assert len(line.split(None, 1)) == 2


def test_wsgi_gives_the_service_s_401_a_reason_phrase(test_config):
    """End to end: an answer the old five-entry table had no phrase for."""
    lines: list[str] = []
    app = OidcExchange(config_string=test_config).wsgi_app()
    form = b"grant_type=refresh_token&refresh_token=nope"
    environ = {
        "REQUEST_METHOD": "POST",
        "PATH_INFO": "/token",
        "CONTENT_TYPE": "application/x-www-form-urlencoded",
        "CONTENT_LENGTH": str(len(form)),
        "wsgi.input": io.BytesIO(form),
    }
    list(app(environ, lambda status, _headers: lines.append(status)))
    assert lines == ["401 Unauthorized"]
