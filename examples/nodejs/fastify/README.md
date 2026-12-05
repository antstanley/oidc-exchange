# OIDC-Exchange Fastify Example

Demonstrates embedding oidc-exchange as a library inside a Fastify application.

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

3. Start the server:

   ```bash
   npm start
   ```

4. Check that it answers:

   ```bash
   curl http://localhost:8080/auth/.well-known/openid-configuration
   ```

The service handles every path under `/auth/`. The URLs in the discovery document come from `issuer` in `../config.toml`, so set that to your own address when you deploy.

To sign users in, add an [identity provider](https://oidc-exchange.iamstan.dev/guides/providers/) to `../config.toml`.

The handler passes `request.socket.remoteAddress` as `peerAddress`, which turns on the per-address rate limits (`rate_limit.per_ip` and `per_ip_failures`). Do not use `request.ip`: once `trustProxy` is set, it reads `X-Forwarded-For`, which a client can write. If the app runs behind a proxy or load balancer, list it in `server.trusted_proxies` instead, and the service reads that header itself. Until you list it, every client shares the proxy's address, so they share one limit and one client's failed sign-ins can lock all of them out.

Requests are bounded by the binding's published `oidc.limits().maxBodyBytes` value before OIDC handling; oversized bodies receive HTTP 413.
