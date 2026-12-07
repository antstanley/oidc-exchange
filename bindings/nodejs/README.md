# @oidc-exchange/node

[![npm](https://img.shields.io/npm/v/@oidc-exchange/node)](https://www.npmjs.com/package/@oidc-exchange/node)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://github.com/antstanley/oidc-exchange#license)

Native Node.js binding for [**oidc-exchange**](https://github.com/antstanley/oidc-exchange), a Rust service that validates identity (ID) tokens from third-party OpenID Connect (OIDC) providers such as Google and Apple, and exchanges them for your own access and refresh tokens.

The service runs in-process as a native addon built with [napi-rs](https://napi.rs). You pass HTTP requests to it and receive HTTP responses back, with no subprocess and no extra network hop.

## Install

```bash
npm install @oidc-exchange/node
```

The prebuilt native binary for your platform is installed automatically through `optionalDependencies`. Supported platforms:

| Platform            | Package                          |
| ------------------- | -------------------------------- |
| Linux x64 (glibc)   | `@oidc-exchange/linux-x64-gnu`   |
| Linux arm64 (glibc) | `@oidc-exchange/linux-arm64-gnu` |
| Windows x64         | `@oidc-exchange/win32-x64-msvc`  |
| macOS arm64         | `@oidc-exchange/darwin-arm64`    |

Requires Node.js 22 or later.

## Usage

Construct the service with a TOML config file path or inline string, then pass HTTP requests to `handleRequest`:

```ts
import { OidcExchange } from "@oidc-exchange/node";

const oidc = new OidcExchange({ config: "./config.toml" });
// or: new OidcExchange({ configString: "[server]\nissuer = \"https://auth.example.com\"\n…" })

const res = await oidc.handleRequest({
  method: "POST",
  rawPath: Buffer.from("/token"),
  query: undefined,
  headers: [{ name: "content-type", value: "application/x-www-form-urlencoded" }],
  body: Buffer.from(
    new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: "https://app.example.com/callback",
      provider: "google",
    }).toString(),
  ),
  pathIsRaw: true,
  peerAddress: req.socket.remoteAddress,
});

console.log(res.status); // e.g. 200
console.log(res.body.toString("utf8")); // { "access_token": …, "refresh_token": … }
```

### API

```ts
class OidcExchange {
  constructor(options: {
    config?: string; // path to a TOML file
    configString?: string; // or the TOML itself
    basePath?: string; // path the service is mounted under, such as "/auth"
  });
  handleRequest(request: HttpRequest): Promise<HttpResponse>;
  /** @deprecated Await handleRequest instead. */
  handleRequestSync(request: HttpRequest): HttpResponse;
  limits(): { maxBodyBytes: number };
  shutdown(): void; // graceful shutdown (currently a no-op)
}

interface HttpRequest {
  method: string;
  rawPath: Buffer;
  query?: Buffer;
  headers: { name: string; value: string }[];
  body?: Buffer;
  pathIsRaw: boolean;
  peerAddress?: string; // IP address that connected to your server; turns on per-address rate limits
}

interface HttpResponse {
  status: number;
  headers: { name: string; value: string }[];
  body: Buffer;
}
```

### Request notes

- **Per-address rate limits are opt-in:** Pass the connecting socket's IP address (for example `req.socket.remoteAddress`) in `peerAddress` to turn on `rate_limit.per_ip` and `per_ip_failures`. Never copy `peerAddress` from a request header; list your reverse proxy in `server.trusted_proxies` instead.
- **Request size and `Content-Length`:** Read `oidc.limits().maxBodyBytes` to reject oversized request bodies before buffering them. Any `Content-Length` header must contain only ASCII digits that fit in 64 bits and match the body length; otherwise the binding returns an empty `400`.
- **Routes:** `handleRequest` serves `/token`, `/revoke`, `/keys`, `/.well-known/openid-configuration`, `/health`, plus `/nonce` and OAuth 2.1 routes when enabled (and `/internal/*` when configured with `server.role = "admin"` and `internal_api.enabled = true`). See the [API reference](https://oidc-exchange.iamstan.dev/guides/api-reference/).

### Migrating from 0.2

`handleRequest` returns a `Promise`, so await it. Replace the old combined `path` field with `rawPath` (percent-encoded path bytes) and `query` (percent-encoded query bytes without a leading `?`). Set `pathIsRaw` to `false` only when your server has already decoded the path. Do not strip `basePath` or decode paths in application code. Callers that cannot switch to async immediately can temporarily use deprecated `handleRequestSync` with the same request shape; it blocks the calling thread and is scheduled for removal after one major release cycle.

## Framework examples

Runnable examples for Express, Fastify, Hono, Next.js, SvelteKit, and serverless live in [`examples/nodejs`](https://github.com/antstanley/oidc-exchange/tree/main/examples/nodejs). For AWS Lambda, use [`@oidc-exchange/lambda`](https://www.npmjs.com/package/@oidc-exchange/lambda).

## Configuration

Configure providers, token lifetimes, registration policy, signing keys, and storage in TOML. Both `repository.adapter` and `key_manager.adapter` are required and have no default. Unknown config keys are logged as warnings when `OidcExchange` is constructed.

Construction fails if any `${VAR}` placeholder is unset, empty, or malformed. Set every referenced environment variable before calling `new OidcExchange(...)`. See the [configuration guide](https://oidc-exchange.iamstan.dev/guides/configuration/).

## Links

- [Documentation](https://oidc-exchange.iamstan.dev/)
- [Node.js guide](https://oidc-exchange.iamstan.dev/guides/nodejs/)
- [Deployment guides](https://oidc-exchange.iamstan.dev/deployment/overview/)
- [GitHub repository](https://github.com/antstanley/oidc-exchange)

Published from CI with npm provenance. MIT licensed.
