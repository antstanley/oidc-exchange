---
"@oidc-exchange/lambda": patch
---

Handle hand-written and unusual Lambda events

- An API Gateway REST event whose `requestContext` is `null` failed with a `TypeError` instead of being handled. Event detection now checks that the event and its `requestContext` are objects. An event that is `null` or not an object is still not an HTTP event, and the handler still rejects it.
- An event with empty `multiValueHeaders` or `multiValueQueryStringParameters` (`{}`) lost its headers or query string, because the empty map was read instead of `headers` or `queryStringParameters`. The single-value map is now read when the multi-value one is empty.
- A `null` value in a header or query map no longer makes the request fail.
- Response header names are now lower-cased, so headers whose names differ only in case, such as `Vary` and `vary`, are returned as one header: one entry in `multiValueHeaders` (API Gateway REST and ALB), or one joined value in `headers` (HTTP API and function URLs, where `Set-Cookie` in any case still goes to `cookies`). The service itself only sends lower-case names, so its own responses do not change.
