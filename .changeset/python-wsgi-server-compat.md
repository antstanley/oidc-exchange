---
"@oidc-exchange/node": patch
---

Close the connection after the Python WSGI app's own error answers, check a declared length on a body read to its end, and let operators say their server ends the input

Under Django's `runserver`, the WSGI app's `411` to a chunked request, and its `400` to a request with both a `Content-Length` and a `Transfer-Encoding`, left the body unread on a connection the server kept open. `runserver` then read that body as the next request, so a chunked body holding a request was served as one. The app now returns its own `400`, `411` and `413` answers without a length, and `runserver` closes the connection after them. cheroot reads a request that has both by its `Transfer-Encoding` and keeps the connection open after every answer but a `413`, so a request placed behind the end of the chunked body, inside the declared `Content-Length`, was served after the app's `400`. On an input the server marks terminated the app now answers such a request with `413` instead of `400`, without reading the body, and cheroot closes the connection. `runserver` still does not close the connection after a `HEAD` request; it is a development server and should not face untrusted clients.

When the app read a body to the end of the stream, it replaced any `content-length` that reached it in `oidc_exchange.headers` or as `HTTP_CONTENT_LENGTH` with the length it read, without checking it. a2wsgi, Hypercorn and Twisted Web pass a client header spelt `Content_Length` as `HTTP_CONTENT_LENGTH`. Such a length is now forwarded as it was, so the service refuses it when it does not match the body, and one beside a `Transfer-Encoding` is refused like a `CONTENT_LENGTH` there: with `413` on a terminated input and `400` otherwise.

`wsgi_app()` and `make_wsgi_app()` take a new keyword argument, `input_terminated`. Twisted Web, Hypercorn and a2wsgi hand the app a chunked body already de-chunked but do not set `wsgi.input_terminated`, so the app answered `411`. Passing `input_terminated=True` makes the app read such a body. Leave it off for wsgiref, Django's `runserver` and uWSGI.

Every status the app sends now has a reason phrase. Answers such as `401` and `405` were sent as `401 ` with none, which Twisted Web could not parse, so their clients got no answer at all.

Upgrading needs no action. A client that sends both a `Content-Length` and a `Transfer-Encoding` through cheroot or Werkzeug's development server gets `413`; in 0.7.0 the app read `Content-Length` bytes of the body. Operators running the WSGI app under Twisted Web, Hypercorn or a2wsgi who want chunked request bodies accepted can pass `input_terminated=True`.
