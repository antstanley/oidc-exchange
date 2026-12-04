---
"@oidc-exchange/node": patch
"@oidc-exchange/lambda": patch
---

Return readable responses behind API Gateway REST APIs

`@oidc-exchange/lambda` base64-encoded every response body. HTTP APIs, function URLs and load balancers decode it, but a REST API does so only if its `binaryMediaTypes` setting matches the request's `Accept` header, and by default that setting is empty. Clients of a REST API would then get base64 text instead of JSON. Text responses are now sent as plain text, so a REST API needs no extra setting.

If you added `binaryMediaTypes` to work around this, you can keep it or remove it. If your own code calls the handler and reads `body`, check `isBase64Encoded` before decoding.
