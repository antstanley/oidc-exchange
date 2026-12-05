---
"@oidc-exchange/node": patch
---

Answer requests without a body when the Python WSGI app runs under wsgiref or Django's runserver

The Python binding's `wsgi_app()` passed `CONTENT_LENGTH` and `CONTENT_TYPE` on as headers even when they were empty strings. PEP 3333 allows both to be empty, and `wsgiref.simple_server`, which Django's `runserver` is built on, sets `CONTENT_LENGTH` to `""` for any request without a body. The service then refused the empty `content-length` header, so every `GET` (health, discovery, the key set) got an empty `400`. An empty value now counts as absent. Servers that leave the variables out when the client sends no such header, such as gunicorn and Werkzeug's development server, were not affected.

Upgrading needs no action. If you mounted `wsgi_app()` behind a middleware that removes empty `CONTENT_LENGTH` values, you no longer need it.
