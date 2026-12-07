---
"@oidc-exchange/node": patch
---

Read a chunked request body in the Python WSGI app instead of treating it as empty

The Python binding's `wsgi_app()` read the request body only up to `CONTENT_LENGTH`. A client that sent its body with `Transfer-Encoding: chunked` has no `Content-Length`, so the app read nothing and the service answered as if the client had sent an empty form: `POST /token` got `invalid_request`, "missing required parameter: grant_type". This happened under gunicorn, Werkzeug's development server, wsgiref and Django's `runserver`. Waitress buffers the body and sets `CONTENT_LENGTH`, so it was not affected.

gunicorn and Werkzeug de-chunk the body and set `wsgi.input_terminated`. When that is set and there is no length, the app now reads the body to its end, up to the configured body limit, and answers `413` for a longer one without reading more than one byte past the limit. wsgiref and Django's `runserver` pass the chunked stream through without a length or that flag, and reading it to the end could wait forever on a connection the client keeps open, so the app now answers such a request with `411 Length Required` rather than a misleading service error. A request that declares neither a length nor a transfer encoding still has an empty body.

A request that reaches the app with both a `Content-Length` and a `Transfer-Encoding` is now refused without reading the body: with `413` when the server marks the input terminated (`wsgi.input_terminated`), and with `400` otherwise. Before, the app read `Content-Length` bytes, which under Werkzeug's development server cut the de-chunked body short and under wsgiref and Django's `runserver` took the raw chunk framing for the form. gunicorn and waitress settle such a request themselves, so nothing changes under them.

Upgrading needs no action. Clients that send chunked bodies to an app served by wsgiref or Django's `runserver` need to send a `Content-Length` instead.
