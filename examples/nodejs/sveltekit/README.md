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

The OIDC-Exchange endpoints are available under `/auth/*` (e.g. `http://localhost:5173/auth/.well-known/openid-configuration`).

Requests are bounded by the binding's published `oidc.limits().maxBodyBytes` value before OIDC handling; oversized bodies receive HTTP 413.
