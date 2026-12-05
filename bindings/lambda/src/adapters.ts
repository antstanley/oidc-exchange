import type { APIGatewayProxyEvent, APIGatewayProxyEventV2, ALBEvent } from "aws-lambda";
import type { HttpRequest, HeaderEntry } from "@oidc-exchange/node";

export class BodyTooLargeError extends Error {}
export type NormalisedRequest = HttpRequest;

// An event sent by hand can be anything, including null, so every check first makes sure that it
// reads fields of an object.
function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

export function isApiGatewayV1(event: unknown): event is APIGatewayProxyEvent {
  return (
    isObject(event) &&
    typeof event.httpMethod === "string" &&
    typeof event.resource === "string" &&
    !("version" in event)
  );
}
export function isApiGatewayV2(event: unknown): event is APIGatewayProxyEventV2 {
  return isObject(event) && event.version === "2.0" && typeof event.requestContext === "object";
}
export function isAlbEvent(event: unknown): event is ALBEvent {
  return (
    isObject(event) &&
    typeof event.httpMethod === "string" &&
    isObject(event.requestContext) &&
    event.requestContext.elb !== undefined
  );
}

// An empty multi-value map holds nothing, so the single-value map is read instead.
function hasEntries<T>(map: Record<string, T> | null | undefined): map is Record<string, T> {
  return isObject(map) && Object.keys(map).length > 0;
}

export function fromApiGatewayV1(
  event: APIGatewayProxyEvent,
  maxBodyBytes = Number.MAX_SAFE_INTEGER,
): NormalisedRequest {
  return {
    method: event.httpMethod,
    rawPath: Buffer.from(event.path || "/"),
    query: joinQuery(
      event.multiValueQueryStringParameters,
      event.queryStringParameters,
      encodeURIComponent,
    ),
    headers: flattenHeaders(event.headers, event.multiValueHeaders),
    body: decodeBody(event.body, event.isBase64Encoded, maxBodyBytes),
    pathIsRaw: false,
    peerAddress: sourceAddress(event.requestContext?.identity?.sourceIp),
  };
}

export function fromApiGatewayV2(
  event: APIGatewayProxyEventV2,
  maxBodyBytes = Number.MAX_SAFE_INTEGER,
): NormalisedRequest {
  return {
    method: event.requestContext?.http?.method ?? "GET",
    rawPath: Buffer.from(event.rawPath || event.requestContext?.http?.path || "/"),
    query: event.rawQueryString ? Buffer.from(event.rawQueryString) : undefined,
    headers: flattenV2Headers(event.headers, event.cookies),
    body: decodeBody(event.body, event.isBase64Encoded, maxBodyBytes),
    pathIsRaw: Boolean(event.rawPath),
    peerAddress: sourceAddress(event.requestContext?.http?.sourceIp),
  };
}

export function fromAlbEvent(
  event: ALBEvent,
  maxBodyBytes = Number.MAX_SAFE_INTEGER,
): NormalisedRequest {
  return {
    method: event.httpMethod,
    rawPath: Buffer.from(event.path || "/"),
    // Unlike API Gateway, a load balancer leaves the query string percent-encoded.
    query: joinQuery(
      event.multiValueQueryStringParameters,
      event.queryStringParameters,
      (text) => text,
    ),
    headers: flattenHeaders(event.headers, event.multiValueHeaders),
    body: decodeBody(event.body, event.isBase64Encoded, maxBodyBytes),
    pathIsRaw: false,
    // No peerAddress: the event names the client only in a header, which the client can write to.
  };
}

// An event sent by hand can hold anything here. A value that is not a string would make the native
// call throw, and an empty one would log a warning on every request.
function sourceAddress(value: unknown): string | undefined {
  return typeof value === "string" && value !== "" ? value : undefined;
}

function flattenHeaders(
  single?: Record<string, string | undefined> | null,
  multi?: Record<string, string[] | undefined> | null,
): HeaderEntry[] {
  const headers: HeaderEntry[] = [];
  if (hasEntries(multi)) {
    for (const [name, values] of Object.entries(multi))
      for (const value of values ?? []) if (value != null) headers.push({ name, value });
  } else if (single) {
    for (const [name, value] of Object.entries(single))
      if (value != null) headers.push({ name, value });
  }
  return headers;
}

function flattenV2Headers(
  single?: Record<string, string | undefined> | null,
  cookies?: string[],
): HeaderEntry[] {
  const headers = flattenHeaders(single);
  for (const value of cookies ?? []) headers.push({ name: "cookie", value });
  return headers;
}

function joinQuery(
  multi: Record<string, string[] | undefined> | null | undefined,
  single: Record<string, string | undefined> | null | undefined,
  encode: (text: string) => string,
): Buffer | undefined {
  const pairs: string[] = [];
  if (hasEntries(multi)) {
    for (const [name, values] of Object.entries(multi))
      for (const value of values ?? [])
        if (value != null) pairs.push(`${encode(name)}=${encode(value)}`);
  } else if (single) {
    for (const [name, value] of Object.entries(single))
      if (value != null) pairs.push(`${encode(name)}=${encode(value)}`);
  }
  return pairs.length ? Buffer.from(pairs.join("&")) : undefined;
}

function decodeBody(
  body: string | null | undefined,
  base64: boolean | undefined,
  limit: number,
): Buffer | undefined {
  if (!body) return undefined;
  if (base64 && Math.floor(body.length / 4) * 3 > limit + 2) throw new BodyTooLargeError();
  if (!base64 && Buffer.byteLength(body, "utf8") > limit) throw new BodyTooLargeError();
  const decoded = Buffer.from(body, base64 ? "base64" : "utf8");
  if (decoded.length > limit) throw new BodyTooLargeError();
  return decoded;
}
