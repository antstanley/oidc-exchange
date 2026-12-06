---
"@oidc-exchange/node": patch
---

Answer an unreadable `/revoke` form, internal path or internal query string with the JSON `400 invalid_request`

`POST /revoke` read its form with axum's own extractor, so a form without `token` got a plain-text `422` and a body without `Content-Type: application/x-www-form-urlencoded` a plain-text `415`. RFC 7009 sends revocation errors through RFC 6749 §5.2, which calls for a JSON `400` with `"error": "invalid_request"`. `/revoke` now answers like `/token`: `missing required parameter: token` for a form without `token`, and `malformed request body: expected a urlencoded form` for a body it cannot read as a form, including one that repeats a parameter. `/token` gave a `400` for a body over `server.max_request_body_bytes`; it now keeps the `413` that every other route gives, and so does `/revoke`.

On the internal API, a path parameter whose percent-encoding is not valid UTF-8, such as `GET /internal/users/%ff`, got a plain-text `400` `Invalid URL: …`, and a `GET /internal/users` query with a `limit` that is not a number, or a repeated parameter, got a plain-text `400` that repeated the caller's input. Both are now the `ErrorResponse` envelope with `"error": "invalid_request"` and a fixed description: `malformed request path: a path parameter is not valid UTF-8`, and `malformed query string: a parameter is repeated or its value has the wrong type`. A request without a valid operator credential still gets the `401` first.

`GET /internal/users/{id}` and `GET /internal/users/{id}/sessions` answered an unknown user with `"error_description": "user not found: <id>"`, repeating the id from the path. The `404` now carries the same fixed description as every other `not_found`, `the requested resource was not found`; the `error` code is unchanged.

A custom store that returned `Error::Unauthorized` made the service panic while it wrote the error response, and the caller got a `500`. It now gets the documented `401` with `"error": "unauthorized"`.

**Upgrading needs no action.** A client that read the status of these refusals sees the same `400`, now with a JSON body; a client of `/revoke` that expected a `422` or `415` now gets a `400`.
