---
"@oidc-exchange/node": patch
---

Refuse a `Content-Length` that is not plain digits, such as `+16`, in the bindings

RFC 9110 defines `Content-Length` as one or more digits. The bindings' request normaliser read the value with Rust's integer parser, which also takes a leading `+`, so a request with `Content-Length: +16` and a 16-byte body was served. A value containing a non-ASCII or control character, such as `١٦` in Arabic-Indic digits, was dropped as an invalid header, so that request was served as if it had declared no length. The Python WSGI app read the value with `int()`, which also takes a sign, surrounding whitespace, underscores (`1_6`) and non-ASCII digits, and read the body on the strength of it. Under Werkzeug's development server, wsgiref and Django's `runserver`, which pass the header on unchecked, the signed form reached the service. A proxy in front that reads such a value differently from the service is the setup for request smuggling. The standalone server was not affected: hyper already accepts only digits.

The normaliser behind the Node, Lambda and Python bindings now accepts only one or more ASCII digits that fit a 64-bit integer, and answers anything else with the empty `400` it already gave for a value that is not a number. The WSGI app applies the same rule before it reads the body, including to a number too large for 64 bits, which it used to answer with `413`. Leading zeros are still accepted, as the RFC allows. A repeated `Content-Length` passes only when every value is valid under the same rule and equals the body's length, and a comma-joined list such as `16, 16` is still refused.

Upgrading needs no action. A client that sends a signed or non-ASCII `Content-Length` now gets a `400`.
