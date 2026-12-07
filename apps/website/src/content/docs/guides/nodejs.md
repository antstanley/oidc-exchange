---
title: Node.js
description: Embed oidc-exchange in Node.js applications.
---

## Installation

```bash
pnpm add @oidc-exchange/node
```

Use **Node.js 22 or later**. Prebuilt native binaries are included for Linux (x64, ARM64), macOS (ARM64), and Windows (x64).

For AWS Lambda deployments, install the Lambda adapter instead:

```bash
pnpm add @oidc-exchange/lambda
```

## Basic usage

```typescript
import { OidcExchange } from "@oidc-exchange/node";

const oidc = new OidcExchange({ config: "./config.toml" });

const response = await oidc.handleRequest({
  method: "GET",
  rawPath: Buffer.from("/health"),
  query: undefined,
  headers: [],
  pathIsRaw: true,
});

console.log(response.status); // 200
```

`handleRequest` returns a Promise and takes the wire request fields `{ method, rawPath, query?, headers, body?, pathIsRaw, peerAddress? }`. Keep the still-percent-encoded path separate from the query; the binding owns decoding and configured base-path stripping. Headers are ordered arrays of `{ name, value }` objects.

Set `peerAddress` to the IP address that connected to your server, such as `req.socket.remoteAddress`, to turn on the [rate limits per address](/guides/configuration/#trusted-proxies-and-rate-limiting). Never copy it from a request header, because a client can send any value there. If your server is behind a proxy, list the proxy in `server.trusted_proxies`. Otherwise all its clients share one address.

Call `oidc.limits()` to read `{ maxBodyBytes }` so your server can reject oversized request bodies before buffering them. A `Content-Length` header must contain only ASCII digits that fit in a 64-bit integer and match the body length; otherwise the binding returns an empty `400`. When `new OidcExchange(...)` runs, any unknown config keys or other load warnings are written to the logger.

### Migrating from 0.2

In 0.3, replace `path` with the raw, percent-encoded path bytes in `rawPath`, pass the still-encoded query bytes separately without `?`, set `pathIsRaw` to describe the source, and `await handleRequest`. Do not decode or strip `server.base_path` in application code. Callers that cannot migrate to async immediately can temporarily use deprecated `handleRequestSync` with the same new request shape; it blocks the calling thread and will be removed after one major release cycle.

## Framework integration

Set `basePath` to the path you mount the service under, and pass requests on with their paths unchanged. Without it, every request under `/auth` gets a 404. Include the same path in `server.issuer`, for example `https://auth.example.com/auth`, so that the discovery document lists working URLs.

These snippets are short versions of the [runnable examples](https://github.com/antstanley/oidc-exchange/tree/main/examples/nodejs), which also limit the size of request bodies.

### Express

```typescript
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import express from "express";
import { OidcExchange } from "@oidc-exchange/node";

const __dirname = dirname(fileURLToPath(import.meta.url));
const oidc = new OidcExchange({
  config: resolve(__dirname, "..", "config.toml"),
  basePath: "/auth",
});
const app = express();

app.all("/auth/*", (req, res) => {
  const chunks: Buffer[] = [];
  req.on("data", (chunk: Buffer) => chunks.push(chunk));
  req.on("end", async () => {
    const body = chunks.length > 0 ? Buffer.concat(chunks) : undefined;
    const headers = [];
    const raw = req.rawHeaders;
    for (let i = 0; i < raw.length; i += 2) {
      headers.push({ name: raw[i], value: raw[i + 1] });
    }
    const queryIndex = req.originalUrl.indexOf("?");
    const rawPath = req.originalUrl.slice(0, queryIndex < 0 ? undefined : queryIndex);
    const query = queryIndex < 0 ? undefined : req.originalUrl.slice(queryIndex + 1);
    const response = await oidc.handleRequest({
      method: req.method, rawPath: Buffer.from(rawPath),
      query: query === undefined ? undefined : Buffer.from(query),
      headers, body, pathIsRaw: true,
      // The address that connected. Not `req.ip`, which reads X-Forwarded-For once `trust proxy` is set.
      peerAddress: req.socket.remoteAddress,
    });
    // `setHeader` keeps only the last of two headers with the same name, so pass each name once.
    // Not `res.append`, which adds a charset to `content-type`.
    const responseHeaders = new Map<string, string[]>();
    for (const { name, value } of response.headers) {
      responseHeaders.set(name, [...(responseHeaders.get(name) ?? []), value]);
    }
    for (const [name, values] of responseHeaders) {
      res.setHeader(name, values);
    }
    res.status(response.status).end(response.body);
  });
});

app.listen(3000);
```

### Hono

```typescript
import path from "node:path";
import { Hono } from "hono";
import { serve } from "@hono/node-server";
import { getConnInfo } from "@hono/node-server/conninfo";
import { OidcExchange } from "@oidc-exchange/node";

const oidc = new OidcExchange({ config: "./config.toml", basePath: "/auth" });
const app = new Hono();

app.all("/auth/*", async (c) => {
  const req = c.req.raw;
  const targetStart = req.url.indexOf("/", req.url.indexOf("://") + 3);
  const rawTarget = targetStart < 0 ? "/" : req.url.slice(targetStart);
  const queryIndex = rawTarget.indexOf("?");
  const rawPath = rawTarget.slice(0, queryIndex < 0 ? undefined : queryIndex);
  const query = queryIndex < 0 ? undefined : rawTarget.slice(queryIndex + 1);

  const headers: { name: string; value: string }[] = [];
  req.headers.forEach((value, name) => {
    headers.push({ name, value });
  });

  const body = req.body ? Buffer.from(await req.arrayBuffer()) : undefined;

  const response = await oidc.handleRequest({
    method: req.method, rawPath: Buffer.from(rawPath),
    query: query === undefined ? undefined : Buffer.from(query),
    headers, body, pathIsRaw: true,
    peerAddress: getConnInfo(c).remote.address,
  });

  const responseHeaders = new Headers();
  for (const { name, value } of response.headers) {
    responseHeaders.append(name, value);
  }

  // `Response` refuses any body, even an empty one, with a status such as 204.
  const responseBody = response.body.length > 0 ? new Uint8Array(response.body) : null;
  return new Response(responseBody, { status: response.status, headers: responseHeaders });
});

serve({ fetch: app.fetch, port: 3000 });
```

### Fastify

```typescript
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import Fastify from "fastify";
import { OidcExchange } from "@oidc-exchange/node";

const __dirname = dirname(fileURLToPath(import.meta.url));
const oidc = new OidcExchange({
  config: resolve(__dirname, "..", "config.toml"),
  basePath: "/auth",
});
const app = Fastify();

// Without this, Fastify parses JSON and plain text itself and the service gets no body.
app.removeAllContentTypeParsers();
app.addContentTypeParser("*", { parseAs: "buffer" }, (_req, body, done) => {
  done(null, body);
});

app.all("/auth/*", async (request, reply) => {
  const rawTarget = request.raw.url ?? request.url;
  const queryIndex = rawTarget.indexOf("?");
  const rawPath = rawTarget.slice(0, queryIndex < 0 ? undefined : queryIndex);
  const query = queryIndex < 0 ? undefined : rawTarget.slice(queryIndex + 1);
  const headers = [];
  for (const [name, value] of Object.entries(request.headers)) {
    if (Array.isArray(value)) {
      for (const v of value) headers.push({ name, value: v });
    } else if (value !== undefined) {
      headers.push({ name, value });
    }
  }

  const body = request.body instanceof Buffer && request.body.length > 0
    ? request.body : undefined;

  const response = await oidc.handleRequest({
    method: request.method, rawPath: Buffer.from(rawPath),
    query: query === undefined ? undefined : Buffer.from(query),
    headers, body, pathIsRaw: true,
    // The address that connected. Not `request.ip`, which reads X-Forwarded-For once `trustProxy` is set.
    peerAddress: request.socket.remoteAddress,
  });
  // `reply.header` replaces a header set earlier, except `set-cookie`, so pass each name once.
  const responseHeaders = new Map<string, string[]>();
  for (const { name, value } of response.headers) {
    responseHeaders.set(name, [...(responseHeaders.get(name) ?? []), value]);
  }
  for (const [name, values] of responseHeaders) {
    reply.header(name, values.length === 1 ? values[0] : values);
  }
  reply.status(response.status).send(response.body);
});

app.listen({ port: 3000 });
```

### Next.js (App Router)

```typescript
// app/auth/[...path]/route.ts
import path from "node:path";
import { OidcExchange } from "@oidc-exchange/node";

const oidc = new OidcExchange({
  config: path.resolve(process.cwd(), "..", "config.toml"),
  basePath: "/auth",
});

async function handler(request: Request) {
  const targetStart = request.url.indexOf("/", request.url.indexOf("://") + 3);
  const rawTarget = targetStart < 0 ? "/" : request.url.slice(targetStart);
  const queryIndex = rawTarget.indexOf("?");
  const rawPath = rawTarget.slice(0, queryIndex < 0 ? undefined : queryIndex);
  const query = queryIndex < 0 ? undefined : rawTarget.slice(queryIndex + 1);

  const headers: { name: string; value: string }[] = [];
  request.headers.forEach((value, name) => { headers.push({ name, value }); });

  const body = request.body ? Buffer.from(await request.arrayBuffer()) : undefined;

  // No `peerAddress`: a route handler cannot see the address that connected (see below).
  const response = await oidc.handleRequest({ method: request.method, rawPath: Buffer.from(rawPath), query: query === undefined ? undefined : Buffer.from(query), headers, body, pathIsRaw: true });

  const responseHeaders = new Headers();
  for (const { name, value } of response.headers) responseHeaders.append(name, value);

  // `Response` refuses any body, even an empty one, with a status such as 204.
  const responseBody = response.body.length > 0 ? new Uint8Array(response.body) : null;
  return new Response(responseBody, { status: response.status, headers: responseHeaders });
}

// Export every method the service answers: the internal API also uses PUT, PATCH and DELETE.
export const GET = handler;
export const POST = handler;
export const PUT = handler;
export const DELETE = handler;
export const PATCH = handler;
```

A route handler cannot see the address that connected: Next.js removed `request.ip` in version 15, and a client can set every request header. So the per-address rate limits (`per_ip` and `per_ip_failures`) do not apply. Limit requests to `/auth` in the proxy, load balancer or firewall in front of Next.js. On Vercel, you can pass `ipAddress(request)` from `@vercel/functions` as `peerAddress`.

Next.js cannot bundle the package's native addon, so load it at run time:

```typescript
// next.config.ts
import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  serverExternalPackages: ["@oidc-exchange/node"],
};

export default nextConfig;
```

### SvelteKit

This uses SvelteKit 3.

```typescript
// src/hooks.server.ts
import path from "node:path";
import type { Handle } from "@sveltejs/kit/hooks";
import { OidcExchange } from "@oidc-exchange/node";

const oidc = new OidcExchange({
  config: path.resolve(process.cwd(), "..", "config.toml"),
  basePath: "/auth",
});

const SAFE_METHODS = ["GET", "HEAD", "OPTIONS"];

export const handle: Handle = async ({ event, resolve }) => {
  const request = event.request;

  if (!event.url.pathname.startsWith("/auth/")) {
    // vite.config.ts turns off SvelteKit's cross-site check for every path, so check here instead.
    // This is stricter than SvelteKit: it refuses every request that can change data unless its
    // Origin is this site, so JSON from a webhook or a mobile app is refused too. Let the paths
    // that such clients call through before this check.
    if (!SAFE_METHODS.includes(request.method) && request.headers.get("origin") !== event.url.origin) {
      return new Response("Cross-site requests are forbidden", { status: 403 });
    }
    return resolve(event);
  }

  const targetStart = request.url.indexOf("/", request.url.indexOf("://") + 3);
  const rawTarget = targetStart < 0 ? "/" : request.url.slice(targetStart);
  const queryIndex = rawTarget.indexOf("?");
  const rawPath = rawTarget.slice(0, queryIndex < 0 ? undefined : queryIndex);
  const query = queryIndex < 0 ? undefined : rawTarget.slice(queryIndex + 1);

  const headers: { name: string; value: string }[] = [];
  request.headers.forEach((value, name) => { headers.push({ name, value }); });

  const body = request.body ? Buffer.from(await request.arrayBuffer()) : undefined;

  const response = await oidc.handleRequest({
    method: request.method, rawPath: Buffer.from(rawPath),
    query: query === undefined ? undefined : Buffer.from(query),
    headers, body, pathIsRaw: true,
    // The address that connected, as long as adapter-node's ADDRESS_HEADER is unset.
    peerAddress: event.getClientAddress(),
  });

  const responseHeaders = new Headers();
  for (const { name, value } of response.headers) responseHeaders.append(name, value);

  // `Response` refuses any body, even an empty one, with a status such as 204.
  const responseBody = response.body.length > 0 ? new Uint8Array(response.body) : null;
  return new Response(responseBody, { status: response.status, headers: responseHeaders });
};
```

In production, SvelteKit refuses form posts that have no `Origin` header, which is how backends and mobile apps call `/auth/token`. The check cannot be turned off for one path, so turn it off in `vite.config.ts` and let the hook above protect the rest of your app. The hook is stricter than SvelteKit's check, because it also refuses requests that are not form posts:

```typescript
// vite.config.ts
import adapter from "@sveltejs/adapter-node";
import { sveltekit } from "@sveltejs/kit/vite";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [sveltekit({ adapter: adapter(), csrf: { trustedOrigins: ["*"] } })],
});
```

### AWS Lambda

Use `@oidc-exchange/lambda` for AWS Lambda deployments. It detects events from API Gateway v1 (REST API), API Gateway v2 (HTTP API), Lambda Function URLs, and Application Load Balancers (ALB).

```typescript
import { createHandler } from "@oidc-exchange/lambda";

export const handler = createHandler({
  config: "./config.toml",
  basePath: "/auth",
});
```

The handler converts Lambda events to HTTP requests and routes them through oidc-exchange. It converts each response to the format expected by Lambda. Text responses are sent as plain text, so an API Gateway REST API needs no `binaryMediaTypes` setting. If your own code calls the handler and reads `body`, check `isBase64Encoded` before decoding it. Response header names are lower-case.

Behind API Gateway and function URLs, the [rate limits per address](/guides/configuration/#trusted-proxies-and-rate-limiting) use the source address that AWS reports. Each running copy of the function counts separately, so also limit requests in API Gateway or AWS WAF. A load balancer reports no address, so the limits per address do not apply there.

You can deploy with AWS Serverless Application Model (SAM), AWS Cloud Development Kit (CDK), Serverless Framework, or Terraform.

#### Deployment modes: managed runtime and container image

`@oidc-exchange/lambda` supports two deployment formats:

- **Managed runtime:** Deploy a zip bundle that includes the native addon from `@oidc-exchange/node`. The `nodejs24.x` runtime uses Amazon Linux 2023 with GNU C Library (glibc) 2.34.
- **Container image:** Package the function with the AWS Lambda Runtime Interface Client (RIC). Use an image such as `public.ecr.aws/lambda/nodejs:22` to reproduce the runtime locally or choose a specific base image.

The published `@oidc-exchange/linux-{x64,arm64}-gnu` addons require glibc 2.17 or later. Amazon Linux 2023 meets this requirement. The operating system provides glibc, so changing the Node.js version does not change the available glibc version.

Use a glibc base image such as `debian`, `ubuntu`, `public.ecr.aws/lambda/nodejs:*`, or `gcr.io/distroless/nodejs*`. Alpine uses a different C library, musl, and requires a `-musl` addon build. That build is not currently published.

For local testing, use an AWS base image that matches your production runtime.

## Configuration

Pass configuration as a file path or a string in TOML format:

```typescript
// File path
const oidc = new OidcExchange({ config: "./config.toml" });

// Inline TOML
const oidc = new OidcExchange({
  configString: `
[server]
issuer = "https://auth.example.com"
role = "exchange"

[repository]
adapter = "sqlite"

[repository.sqlite]
path = ":memory:"

[key_manager]
adapter = "local"

[key_manager.local]
private_key_path = "./keys/signing-key.pem"
algorithm = "ES384"
kid = "key-1"
  `,
});
```

The inline example needs a [signing key](/getting-started/quick-start/#generate-a-signing-key). With `:memory:`, users and sessions are lost when the process stops, so use a file path to keep them.

See the [Configuration guide](/guides/configuration) for all available options.
