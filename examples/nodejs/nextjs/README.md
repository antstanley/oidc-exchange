# OIDC-Exchange Next.js Example

Demonstrates embedding oidc-exchange as a library inside a Next.js App Router application using a catch-all route handler.

## Setup

1. Generate a signing key:

   ```bash
   openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -pkeyopt ec_param_enc:named_curve -out /tmp/oidc-exchange-example-signing.pem
   ```

   This writes the key to the file path configured as `private_key_path` in the shared [`../config.toml`](../config.toml).

2. Install dependencies:

   ```bash
   npm install
   ```

3. Start the development server:

   ```bash
   npm run dev
   ```

4. Check that it answers:

   ```bash
   curl http://localhost:3000/auth/.well-known/openid-configuration
   ```

The service handles every path under `/auth/`. The URLs in the discovery document come from `issuer` in `../config.toml`, so set that to your own address when you deploy.

To sign users in, add an [identity provider](https://oidc-exchange.iamstan.dev/guides/providers/) to `../config.toml`.

`next.config.ts` lists `@oidc-exchange/node` under `serverExternalPackages`, because Next.js cannot bundle its native addon.

**Rate limits per address do not apply.** A route handler cannot see the address that connected: Next.js removed `request.ip` in version 15, and a client can set every request header, including `X-Forwarded-For`. So the handler passes no `peerAddress`, and `rate_limit.per_ip` and `per_ip_failures` do nothing. Limit requests to `/auth` in the proxy, load balancer or firewall in front of Next.js. On Vercel, `ipAddress(request)` from `@vercel/functions` returns the address Vercel's edge saw, and you can pass that as `peerAddress`. Do not do that elsewhere, because it reads a header that a client can set when nothing in front of Next.js overwrites it.

Requests are bounded by the binding's published `oidc.limits().maxBodyBytes` value before OIDC handling; oversized bodies receive HTTP 413.
