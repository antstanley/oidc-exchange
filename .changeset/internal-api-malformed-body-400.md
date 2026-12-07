---
"@oidc-exchange/node": patch
---

Answer an internal API request body the service cannot use with `400 invalid_request`

The internal routes that take a JSON body answered a body they could not use in axum's plain text: `422` for a missing or unknown field, a value of the wrong type, or an unsupported value, such as an `error` other than `access_denied`, `invalid_scope`, `server_error` or `temporarily_unavailable` on `POST /internal/oauth/transactions/{txId}/deny`; `400` for text that is not JSON; and `415` without `Content-Type: application/json`. The published contract, `schemas/internal-api.schema.json`, promises `400 (invalid_request)` in the JSON error envelope, and the admin console reported these answers as `unknown_error` with no description.

These routes now answer `400` with `{"error":"invalid_request","error_description":"malformed request body: not a valid <type>"}`, where `<type>` is the body's name in the schema (for example `OAuthDenyRequest`), or `"malformed request body: expected Content-Type: application/json"`. This covers `POST /internal/users`, `PATCH /internal/users/{id}`, `PUT` and `PATCH /internal/users/{id}/claims`, `PATCH /internal/users/{id}/sessions/{sessionId}/scopes`, and the approve and deny routes. As before, the request changes nothing: an OAuth transaction stays open, and its consent nonce can still decide it. A body over `server.max_request_body_bytes` is still `413`.

**If your code relies on the `422` or `415`:** check for `400` with `error` `invalid_request` instead. The description no longer repeats the field name or value that serde rejected; compare the body with the schema type it names.

**Upgrading needs no other action.** This change does not touch the public routes; the entry on `/revoke` forms, internal paths and query strings covers `/token` and `/revoke`.
