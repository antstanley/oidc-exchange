---
"@oidc-exchange/node": patch
---

Enforce the limit on failed sign-ins

`rate_limit.per_ip_failures` (10 by default) counted failed sign-ins and token refreshes but never refused anyone. An address that reaches the limit now gets `429 slow_down` until the rate-limit window ends, one minute by default.

**Check this before you upgrade.** The block applies to every request from that address to `/token`, `/revoke`, `/nonce`, `/authorize` and `/callback`, including valid ones. If your application's backend calls the service for its users, they all share the backend's address, so ten failures within a minute block everyone until the window ends. In that case raise `per_ip_failures`, or set it to `0` to keep the old behaviour.

If you embed the service with `@oidc-exchange/node`, these limits apply only when your server passes `peerAddress`. The Express, Fastify, Hono and SvelteKit examples now do. A Next.js route handler cannot see the address, so they do not apply there, nor with the Python binding.
