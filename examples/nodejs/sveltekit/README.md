# OIDC-Exchange SvelteKit Example

Demonstrates embedding oidc-exchange as a library inside a SvelteKit application using a server hook to intercept `/auth/*` requests.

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
   curl http://localhost:5173/auth/.well-known/openid-configuration
   ```

The service handles every path under `/auth/`. The URLs in the discovery document come from `issuer` in `../config.toml`, so set that to your own address when you deploy.

To sign users in, add an [identity provider](https://oidc-exchange.iamstan.dev/guides/providers/) to `../config.toml`.

In production, SvelteKit refuses form posts that have no `Origin` header, which is how backends and mobile apps call `/auth/token`. `vite.config.ts` turns that check off, and `src/hooks.server.ts` protects the rest of the app instead. Keep that part of the hook if you add your own forms.

The hook is stricter than SvelteKit's check. Outside `/auth/`, it refuses every request that is not a `GET`, `HEAD` or `OPTIONS` unless its `Origin` header is the site's own address. That includes JSON sent by a webhook or a mobile app, which SvelteKit itself lets through. If you add an endpoint for such clients, let its path through in the hook.

The hook passes `event.getClientAddress()` as `peerAddress`, which turns on the per-address rate limits (`rate_limit.per_ip` and `per_ip_failures`). Leave adapter-node's `ADDRESS_HEADER` unset, so that this is the address that connected. If the app runs behind a proxy or load balancer, list it in `server.trusted_proxies` instead, and the service reads `X-Forwarded-For` itself. Until you list it, every client shares the proxy's address, so they share one limit and one client's failed sign-ins can lock all of them out.

Requests are bounded by the binding's published `oidc.limits().maxBodyBytes` value before OIDC handling; oversized bodies receive HTTP 413.
