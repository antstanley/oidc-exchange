---
"@oidc-exchange/lambda": patch
---

Handle hand-written and unusual Lambda events

- An API Gateway REST event whose `requestContext` is `null` failed with a `TypeError` instead of being handled. Event detection now checks that the event and its `requestContext` are objects, and a `null` or non-object event is no longer read as any shape.
- An event with empty `multiValueHeaders` or `multiValueQueryStringParameters` (`{}`) lost its headers or query string, because the empty map was read instead of `headers` or `queryStringParameters`. The single-value map is now read when the multi-value one is empty.
- A `null` value in a header or query map no longer makes the request fail.
- Response header names are now lower-cased, so headers whose names differ only in case, such as `Set-Cookie` and `set-cookie`, are returned as one header in `multiValueHeaders` (API Gateway REST and ALB) and joined in `headers` (HTTP API and function URLs).
