# @oidc-exchange/lambda

[![npm](https://img.shields.io/npm/v/@oidc-exchange/lambda)](https://www.npmjs.com/package/@oidc-exchange/lambda)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://github.com/antstanley/oidc-exchange#license)

AWS Lambda adapter for [**oidc-exchange**](https://github.com/antstanley/oidc-exchange). It wraps [`@oidc-exchange/node`](https://www.npmjs.com/package/@oidc-exchange/node) and translates Lambda HTTP events into requests for the embedded token-exchange service. It automatically detects **API Gateway v1 (REST API)**, **API Gateway v2 / Function URL**, and **Application Load Balancer (ALB)** event shapes.

## Install

```bash
npm install @oidc-exchange/lambda @oidc-exchange/node
```

`@oidc-exchange/node` is a peer dependency that carries the native binary. Requires Node.js 22 or later.

## Usage

```ts
import { createHandler } from "@oidc-exchange/lambda";

export const handler = createHandler({
  config: "./config.toml",
  basePath: "/auth", // optional: strip a route prefix before routing
});
```

Inline configuration instead of a file:

```ts
export const handler = createHandler({
  configString: `
    [server]
    issuer = "https://auth.example.com"
    …
  `,
});
```

`createHandler(options)` returns an `async (event, context) => result` handler. `options` accepts `config` or `configString`, plus an optional `basePath`.

Text responses (valid UTF-8, including JSON) are returned as plain text (`isBase64Encoded: false`), so API Gateway REST APIs need no `binaryMediaTypes` setting. Response header names are lower-case. Any `Content-Length` header must contain only ASCII digits that fit in 64 bits and match the body length; otherwise the handler returns an empty `400`.

## Rate limits

Behind API Gateway and function URLs, the per-address limits under `[rate_limit]` use the source address that AWS reports (60 requests and 10 failed sign-ins a minute by default). If CloudFront, another proxy, or your own backend calls the function, all of its users share one address until you configure `server.trusted_proxies` and `server.trusted_proxy_hops`. See [Trusted proxies and rate limiting](https://oidc-exchange.iamstan.dev/guides/configuration/#trusted-proxies-and-rate-limiting).

Each running copy of the function counts requests separately, so also limit requests in API Gateway or AWS WAF. An Application Load Balancer reports no source address, so per-address limits do not apply behind an ALB.

## Configuration

Both `repository.adapter` and `key_manager.adapter` are required and have no default. Unknown config keys are logged as warnings when `createHandler` runs.

Handler construction fails if any `${VAR}` placeholder is unset, empty, or malformed. Set every referenced environment variable in the Lambda runtime before calling `createHandler`.

## Deploy

See the [AWS Lambda deployment guide](https://oidc-exchange.iamstan.dev/deployment/aws-lambda/) and the [Lambda example](https://github.com/antstanley/oidc-exchange/tree/main/examples/nodejs/lambda). The same service also runs as a long-lived server; see the [main repository](https://github.com/antstanley/oidc-exchange).

## Links

- [Documentation](https://oidc-exchange.iamstan.dev/)
- [Configuration guide](https://oidc-exchange.iamstan.dev/guides/configuration/)
- [GitHub repository](https://github.com/antstanley/oidc-exchange)

Published from CI with npm provenance. MIT licensed.
