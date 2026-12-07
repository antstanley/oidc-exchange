# oidc-exchange Admin UI

A private SvelteKit web console for operating an `oidc-exchange` deployment through its internal admin API.

## Capabilities

- **Sign in (`/login`):** Paste an operator JSON Web Token (JWT). The server verifies the token against `oidc-exchange`'s OpenID Connect discovery document and JSON Web Key Set (JWKS), checks the required admin claim, and stores it in a `__Host-admin_session` cookie.
- **Dashboard (`/`):** Shows user and active session counts from `GET /internal/stats` and recent users.
- **Users (`/users` and `/users/[id]`):** Cursor-paginated user list, user details, status changes (`active`, `suspended`), custom claims editor, and soft deletion.

## Prerequisites

- Node.js 26.14 or later
- `pnpm`

## Configuration

Set these runtime environment variables before starting the app:

| Variable               | Required | Default                 | Purpose                                                                                        |
| ---------------------- | -------- | ----------------------- | ---------------------------------------------------------------------------------------------- |
| `OIDC_EXCHANGE_URL`    | Yes      |                         | Base HTTPS URL of the public `oidc-exchange` server (used for discovery and JWKS verification) |
| `OIDC_EXCHANGE_ISSUER` | Yes      |                         | Expected `iss` claim in operator JWTs                                                          |
| `ADMIN_UI_AUDIENCE`    | Yes      |                         | Expected `aud` claim in operator JWTs                                                          |
| `REQUIRED_CLAIM`       | No       | `role`                  | Claim name required on operator JWTs                                                           |
| `REQUIRED_VALUE`       | No       | `admin`                 | Exact string value required for `REQUIRED_CLAIM`                                               |
| `INTERNAL_API_URL`     | No       | `http://localhost:8081` | Base URL of the `oidc-exchange` admin listener                                                 |

Configure one server-side credential for calling the internal API (checked in this order; the app fails closed if none is set or if only one of the mTLS variables is set):

1. `INTERNAL_API_TOKEN` (operator token sent as `Authorization: Bearer`)
2. `INTERNAL_API_CLIENT_CERT` and `INTERNAL_API_CLIENT_KEY` (mutual TLS client certificate and private key)
3. `INTERNAL_API_SECRET` (legacy shared secret sent as `Authorization: Bearer`)

## Development

```bash
pnpm install
pnpm dev
```

## Build and verify

```bash
pnpm format:check
pnpm lint
pnpm typecheck
pnpm test
pnpm build
```
