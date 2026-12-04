---
"@oidc-exchange/node": patch
"@oidc-exchange/lambda": patch
---

Apply the per-address rate limits on Lambda

`@oidc-exchange/lambda` never passed on the caller's address, so `rate_limit.per_ip` and `rate_limit.per_ip_failures` did nothing there. Behind API Gateway or a function URL they now apply, using the source address that AWS reports. New sessions and audit events also record that address.

**Check this before you upgrade.** Unless you changed the defaults, each address can now make 60 requests and fail to sign in 10 times a minute. Above either limit, `/token`, `/revoke`, `/nonce`, `/authorize` and `/callback` answer `429 slow_down` until the minute ends, even to valid requests. Each running copy of the function counts separately.

- **If your application's backend calls the function for its users,** they all share the backend's address and its limits. Raise `per_ip` and `per_ip_failures` to suit your traffic.
- **If CloudFront or another proxy is in front of the function,** its clients share the proxy's address and its limits. Raise the limits, or set `server.trusted_proxies` and `server.trusted_proxy_hops` so that the service uses each client's own address.
- **To keep the old behaviour,** set `per_ip` and `per_ip_failures` to `0` under `[rate_limit]`.

A load balancer does not report the caller's address to a function, so the per-address limits still do nothing there.

With `@oidc-exchange/node` nothing changes unless you pass the new optional `peerAddress` field to `handleRequest`. Set it to the address that connected to your server, such as `req.socket.remoteAddress`, to turn on the same limits.
