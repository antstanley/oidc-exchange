"""WSGI adapter with qualified raw-path and header fidelity."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from http import HTTPStatus
from typing import TYPE_CHECKING, Any, BinaryIO, cast

if TYPE_CHECKING:
    from oidc_exchange import OidcExchange

READ_CHUNK_BYTES = 64 * 1024
# The largest length the native layer can read (a u64); it answers 400 to anything above.
_MAX_LENGTH = 2**64 - 1
WSGIEnvironment = dict[str, Any]
StartResponse = Callable[[str, list[tuple[str, str]]], object]
WSGIApp = Callable[[WSGIEnvironment, StartResponse], Iterable[bytes]]


class _InvalidLengthError(Exception):
    """CONTENT_LENGTH is set but is not a non-negative whole number."""


def _error(start_response: StartResponse, status: str) -> Iterable[bytes]:
    start_response(status, [])
    # An iterator has no len(), so the server cannot give this answer a Content-Length of its
    # own. Servers built on wsgiref that keep the connection open, such as Django's runserver,
    # close it after an answer without one. The app may have left the body unread, and on such
    # a server what is left would otherwise be read as the next request on the connection.
    # The one empty item matters: wsgiref gives an iterator of nothing "Content-Length: 0".
    return iter([b""])


def _status_line(code: int) -> str:
    """The status with its reason phrase, which PEP 3333 requires after the code.

    Twisted Web splits the status on whitespace and fails on one with no phrase, so a 401 or a
    405 sent as "401 " got no answer at all there.
    """
    if code == 413:
        # http.HTTPStatus has called this three different things; keep the one the app uses.
        return "413 Payload Too Large"
    try:
        phrase = HTTPStatus(code).phrase
    except ValueError:
        phrase = "Unknown"
    return f"{code} {phrase}"


def _content_length(environ: WSGIEnvironment) -> int | None:
    """The length the server gave, or None when CONTENT_LENGTH is absent or empty."""
    raw = environ.get("CONTENT_LENGTH")
    if raw in (None, ""):
        return None
    try:
        value = _ascii_digits(raw)
    except (TypeError, ValueError, OverflowError):
        raise _InvalidLengthError from None
    if value < 0:
        raise _InvalidLengthError
    return value


def _read_body(stream: BinaryIO, length: int) -> bytes:
    """Read up to `length` bytes, stopping early at the end of the stream."""
    body = bytearray()
    while length:
        chunk = stream.read(min(length, READ_CHUNK_BYTES))
        if not chunk:
            break
        body.extend(chunk)
        length -= len(chunk)
    return bytes(body)


def _ascii_digits(raw: object) -> int:
    """Read a length as RFC 9110 8.6 defines it: one or more ASCII digits and nothing else.

    int() would also take a sign, surrounding whitespace, underscores and non-ASCII digits; the
    native layer refuses all of them, so the body must not be read on the strength of one. It
    also refuses a number that does not fit 64 bits, as the standalone server does, so that one
    is a bad length here too rather than a body over the limit.
    """
    text = str(raw)
    if not (text.isascii() and text.isdigit()):
        raise ValueError("CONTENT_LENGTH is not a run of ASCII digits")
    value = int(text)
    if value > _MAX_LENGTH:
        raise ValueError("CONTENT_LENGTH does not fit 64 bits")
    return value


def _wire_path(environ: WSGIEnvironment) -> tuple[bytes, bool]:
    raw_uri = environ.get("RAW_URI") or environ.get("REQUEST_URI")
    if isinstance(raw_uri, str):
        return raw_uri.partition("?")[0].encode("latin-1"), True
    return str(environ.get("PATH_INFO", "/")).encode("utf-8"), False


def _headers(environ: WSGIEnvironment) -> list[tuple[str, str]]:
    # Standard WSGI collapses request headers. Servers may expose an ordered
    # extension as oidc_exchange.headers; otherwise duplicate fidelity is unavailable.
    supplied = environ.get("oidc_exchange.headers")
    if isinstance(supplied, list):
        return cast(list[tuple[str, str]], supplied)
    headers = [
        (key[5:].replace("_", "-").lower(), str(value))
        for key, value in environ.items()
        if key.startswith("HTTP_")
    ]
    # PEP 3333 lets both be "empty or absent". Servers built on wsgiref, such as Django's
    # runserver, set CONTENT_LENGTH to "" when there is no body. An empty value means the
    # client sent no such header, so forward none rather than an empty one.
    for key, name in (("CONTENT_TYPE", "content-type"), ("CONTENT_LENGTH", "content-length")):
        value = environ.get(key)
        if value is not None and value != "":
            headers.append((name, str(value)))
    return headers


def _declares_transfer_coding(headers: list[tuple[str, str]]) -> bool:
    return any(name.lower() == "transfer-encoding" and value.strip() for name, value in headers)


def _declares_length(headers: list[tuple[str, str]]) -> bool:
    """Whether the headers to be forwarded carry a content-length.

    Besides CONTENT_LENGTH, a length can arrive in the `oidc_exchange.headers` list a server
    passes, or as HTTP_CONTENT_LENGTH, which a2wsgi, Hypercorn and Twisted Web make of a client
    header spelt `Content_Length`. Each is a length the client declared, which the native layer
    checks against the body like any other.
    """
    return any(name.lower() == "content-length" for name, _ in headers)


def _framed_as_read(headers: list[tuple[str, str]], length: int) -> list[tuple[str, str]]:
    """Describe a body the server has already de-chunked by its length, as RFC 9112 7.1.3 does.

    The server removed the chunked coding before the app saw the body, so `chunked` no longer
    describes it: drop it from transfer-encoding (keeping any other coding) and give the length
    actually read. An empty body needs no length, since a request with neither header has none
    (RFC 9112 6.3). A length the client declared is kept, and no second one added: the native
    layer checks it against the body read and refuses the request if they differ, as it does on
    every other path.
    """
    framed: list[tuple[str, str]] = []
    for name, value in headers:
        if name.lower() == "transfer-encoding":
            codings = [c.strip() for c in value.split(",")]
            kept = [c for c in codings if c and c.lower() != "chunked"]
            if kept:
                framed.append((name, ", ".join(kept)))
            continue
        framed.append((name, value))
    if length and not _declares_length(headers):
        framed.append(("content-length", str(length)))
    return framed


def make_wsgi_app(
    oidc: OidcExchange,
    max_request_body_bytes: int | None = None,
    *,
    input_terminated: bool = False,
) -> WSGIApp:
    """RAW_URI/REQUEST_URI support is server-specific; PATH_INFO fallback is decoded.

    `input_terminated=True` treats `wsgi.input` as ending where the body ends on every request,
    as if the server set `wsgi.input_terminated`. Set it only for a server that removes chunked
    framing, or buffers the body, without setting that flag: Twisted Web, Hypercorn and a2wsgi.
    Never set it for wsgiref or Django's runserver, which pass the connection itself, so a read to
    the end waits on the client; nor for uWSGI, whose `wsgi.input` holds none of a chunked body.
    """
    limit = max_request_body_bytes or oidc.limits()["max_body_bytes"]

    def app(environ: WSGIEnvironment, start_response: StartResponse) -> Iterable[bytes]:
        try:
            content_length = _content_length(environ)
        except _InvalidLengthError:
            return _error(start_response, "400 Bad Request")
        headers = _headers(environ)
        stream = environ["wsgi.input"]
        terminated = input_terminated or bool(environ.get("wsgi.input_terminated"))
        declares_length = content_length is not None or _declares_length(headers)
        if declares_length and _declares_transfer_coding(headers):
            # Two framings for one body (RFC 9112 6.3). Servers that settle it themselves never
            # show the app both: gunicorn refuses the request and waitress keeps only the length
            # of what it de-chunked. From the others the length is the client's own figure, which
            # would cut a de-chunked body short or take raw chunk framing for the body.
            if terminated:
                # The server reads the body by its transfer-encoding, so a peer that went by the
                # length disagrees with it about where the next request starts, and the
                # connection must not be used again (RFC 9112 6.1). cheroot keeps it open after
                # every answer but 413, whether or not the app read the body: after a 400, a
                # request placed behind the end of the chunked body, inside the declared length,
                # was served. So the answer is 413, and the body is not read.
                return _error(start_response, "413 Payload Too Large")
            return _error(start_response, "400 Bad Request")
        if content_length is not None:
            if content_length > limit:
                return _error(start_response, "413 Payload Too Large")
            body = _read_body(stream, content_length)
        elif terminated:
            # The server promises the stream ends where the body does (it has removed any
            # chunked framing), so read to the end, but never more than one byte past the cap.
            body = _read_body(stream, limit + 1)
            if len(body) > limit:
                return _error(start_response, "413 Payload Too Large")
            headers = _framed_as_read(headers, len(body))
        elif _declares_transfer_coding(headers):
            # A body framed by transfer-encoding, with no length and no promise that the stream
            # ends with it: reading to the end could wait on the open connection forever, and
            # reading nothing would answer as if the client had sent an empty form.
            return _error(start_response, "411 Length Required")
        else:
            # Neither a length nor a transfer-encoding: the request has no body (RFC 9112 6.3).
            body = b""
        raw_path, path_is_raw = _wire_path(environ)
        response = oidc.handle_request_sync(
            {
                "method": environ["REQUEST_METHOD"],
                "raw_path": raw_path,
                "query": str(environ.get("QUERY_STRING", "")).encode("latin-1"),
                "headers": headers,
                "body": body,
                "path_is_raw": path_is_raw,
            }
        )
        start_response(_status_line(response["status"]), list(response["headers"]))
        return [response["body"]]

    return app
