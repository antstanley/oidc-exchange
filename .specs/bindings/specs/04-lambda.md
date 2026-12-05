# Lambda Binding (`@oidc-exchange/lambda`)

**Status:** Implemented · **Date:** 2026-12-04 · **Owner:** Ant Stanley · **Scope:** bindings/lambda

A pure-TypeScript adapter that turns AWS Lambda HTTP events into calls on the
[Node.js binding](02-nodejs.md). It contains no Rust; it depends on `@oidc-exchange/node`.

## Responsibilities

- Detect the incoming event shape (API Gateway REST v1, HTTP API v2 / Function URL, or ALB).
- Translate it to the Node binding's `HttpRequest` — event field to request field, and nothing
  more — call `handleRequest`, and shape the result back into the matching Lambda response type.

## API (`src/index.ts`, `src/types.ts`)

```typescript
interface LambdaHandlerOptions extends OidcExchangeOptions { basePath?: string }  // default ""

function createHandler(
  options: LambdaHandlerOptions
): (event: LambdaEvent, context: Context) => Promise<LambdaResult>;

// LambdaEvent  = APIGatewayProxyEvent | APIGatewayProxyEventV2 | ALBEvent
// LambdaResult = APIGatewayProxyResult | APIGatewayProxyResultV2 | ALBResult
```

`createHandler` constructs one `OidcExchange` from the options and returns a handler. Per
invocation it translates the event, calls `handleRequest`, converts response headers to a plain
object, and returns the shape appropriate to the detected event type. Response header names are
lower-cased, so names that differ only in case are one header: v2 joins their values with `, `
(`set-cookie` goes to `cookies`), and v1 and ALB list them in one `multiValueHeaders` entry, with
the first value in `headers`. A body that is valid UTF-8
is returned as text with `isBase64Encoded: false`, and any other body is base64-encoded.

`basePath` is forwarded to the FFI instance and applied by `crates/server`'s segment-aware strip,
so `/authorize` under `basePath: "/auth"` is a clean `404`, as on the standalone server.

A request body above `limits().maxBodyBytes` is refused with an empty `413` before it is handed
across the boundary. That response has the same shape as every other, including the `headers`
that an ALB requires.

## Event adapters (`src/adapters.ts`)

- **Detection** — `isApiGatewayV1` (`httpMethod` + `resource`, no `version`), `isApiGatewayV2`
  (`version === "2.0"`), `isAlbEvent` (`requestContext.elb`). Each is `false` for a value that is
  not an object, and `isAlbEvent` for a `requestContext` that is `null`. `createHandler` tries v2, then ALB,
  and treats every other event as v1. That includes an HTTP API event in payload format 1.0, which
  has the v1 fields plus `version: "1.0"`.
- **Translation** — `fromApiGatewayV1`, `fromApiGatewayV2`, `fromAlbEvent` each read the rawest
  path the event carries: `rawPath` for v2, and `path` with `pathIsRaw: false` for v1 and ALB,
  which pre-decode it. The query string passes through unmodified for v2 (`rawQueryString`). For
  v1 and ALB it is rebuilt from `multiValueQueryStringParameters`, or `queryStringParameters` when
  that is absent or empty: v1 values are re-encoded, because API Gateway decodes them, and ALB values are
  used as they are, because a load balancer does not. Headers become ordered pairs that preserve
  multi-value entries (`multiValueHeaders`, or `headers` when that is absent or empty), and v2
  `cookies` become `cookie` headers. `null` values in either map are skipped. The adapter strips no path and
  deduplicates no headers; the shared normaliser does that.
- **Caller address** — `peerAddress` is the source address the platform reports:
  `requestContext.http.sourceIp` for v2 and `requestContext.identity.sourceIp` for v1. A value that
  is empty or not a string is left out. An ALB event carries no such field, only the
  `X-Forwarded-For` header, so `fromAlbEvent` sets none and the per-address rate limits do not
  apply. The native binary on Lambda does the same.
- **Helpers** — `decodeBody(body, isBase64Encoded, limit)` decodes base64 or UTF-8 and throws
  `BodyTooLargeError` when the body is above the limit.

## Distribution

Built with `tsc` to `dist/` (JS + `.d.ts`). Depends on `@oidc-exchange/node`;
`@types/aws-lambda` is a dev dependency. A pnpm workspace member, not a Cargo member.

## Tests

All vitest, and all cover the three event shapes:

- `__tests__/adapters.test.ts` — event detection and translation (paths, query strings, headers,
  cookies, base64 bodies, caller addresses).
- `__tests__/response.test.ts` — response headers, cookies, and text and binary bodies.
- `__tests__/handler.test.ts` — `createHandler` over the real native addon: a JSON response,
  the `413` for an oversized body, and a per-address limit that refuses one address and not another.

## Assumptions and open questions

### Assumptions

- The deployment mounts the function under a stage/base path that matches `basePath` so the
  service sees unprefixed routes.

### Decisions

- *TypeScript over the Node binding.* **The Lambda adapter reuses `@oidc-exchange/node` rather
  than the FFI directly.** Event shaping is pure data transformation best done in TS, and it
  inherits the native binary distribution for free.
- *Three event shapes, one handler.* **A single `createHandler` covers REST, HTTP API/Function
  URL, and ALB.** Detection at runtime avoids a per-trigger entry point.
- *No control logic in the adapter.* **Prefix stripping, path decoding, and header handling live
  in Rust; the adapter only maps event fields.** Hand-maintained copies of one control drifted
  from the Rust original; the way to keep them in step is for them not to exist.
- *Text bodies stay text.* **Only bodies that are not valid UTF-8 are base64-encoded.** An API
  Gateway REST API decodes a base64 body only when its `binaryMediaTypes` match the first media
  type in the request's `Accept` header, and by default it has none, so encoding every body sent
  base64 text to clients.
- *The caller address comes from the platform, never a header.* **API Gateway and function URLs
  report who connected to them, and a client cannot forge that.** Behind CloudFront or another proxy
  that is the proxy, so `server.trusted_proxies` and `server.trusted_proxy_hops` apply as they do
  everywhere else.

### Open questions

- (None at this stage.)
