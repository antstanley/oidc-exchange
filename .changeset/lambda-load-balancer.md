---
"@oidc-exchange/node": patch
"@oidc-exchange/lambda": patch
---

Fix URL parameters behind Application Load Balancers on Lambda

A load balancer passes URL parameters to a function still percent-encoded, and `@oidc-exchange/lambda` encoded them again. Behind a load balancer, any request with an encoded character in its URL parameters reached the service with the wrong value, such as the `redirect_uri` in a request to `/authorize`. They now arrive as the client sent them. API Gateway and function URLs were not affected.

The `413` for an oversized request body now includes the `headers` field that AWS requires in responses to a load balancer.
