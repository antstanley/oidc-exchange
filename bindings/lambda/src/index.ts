import { isUtf8 } from "node:buffer";
import type {
  APIGatewayProxyEvent,
  APIGatewayProxyEventV2,
  APIGatewayProxyResult,
  APIGatewayProxyResultV2,
  ALBEvent,
  ALBResult,
  Context,
} from "aws-lambda";
import { OidcExchange } from "@oidc-exchange/node";

import {
  fromAlbEvent,
  fromApiGatewayV1,
  fromApiGatewayV2,
  BodyTooLargeError,
  isAlbEvent,
  isApiGatewayV1,
  isApiGatewayV2,
} from "./adapters.js";
import type { LambdaHandlerOptions } from "./types.js";

export type { LambdaHandlerOptions } from "./types.js";

type LambdaEvent = APIGatewayProxyEvent | APIGatewayProxyEventV2 | ALBEvent;
type LambdaResult = APIGatewayProxyResult | APIGatewayProxyResultV2 | ALBResult;

/**
 * Create a Lambda handler that routes HTTP events through oidc-exchange.
 *
 * Automatically detects the event source (API Gateway v1, API Gateway v2 /
 * Function URL, or ALB) and translates the event into an HTTP request.
 *
 * @example API Gateway v2 / Function URL
 * ```ts
 * import { createHandler } from "@oidc-exchange/lambda";
 *
 * export const handler = createHandler({
 *   config: "./config.toml",
 *   basePath: "/auth",
 * });
 * ```
 *
 * @example Inline configuration
 * ```ts
 * export const handler = createHandler({
 *   configString: `
 *     [server]
 *     issuer = "https://auth.example.com"
 *     role = "exchange"
 *     ...
 *   `,
 * });
 * ```
 */
export function createHandler(
  options: LambdaHandlerOptions,
): (event: LambdaEvent, context: Context) => Promise<LambdaResult> {
  const oidc = new OidcExchange(options);
  const maxBodyBytes = oidc.limits().maxBodyBytes;

  return async (event: LambdaEvent, _context: Context): Promise<LambdaResult> => {
    let request;
    try {
      request = normalise(event, maxBodyBytes);
    } catch (error) {
      if (error instanceof BodyTooLargeError) {
        return translateResponse(event, { status: 413, headers: [], body: Buffer.alloc(0) });
      }
      throw error;
    }

    const response = await oidc.handleRequest(request);

    return translateResponse(event, response);
  };
}

function normalise(event: LambdaEvent, maxBodyBytes: number) {
  if (isApiGatewayV2(event)) return fromApiGatewayV2(event, maxBodyBytes);
  if (isAlbEvent(event)) return fromAlbEvent(event, maxBodyBytes);
  if (isApiGatewayV1(event)) return fromApiGatewayV1(event, maxBodyBytes);
  return fromApiGatewayV1(event as APIGatewayProxyEvent, maxBodyBytes);
}

/**
 * Text is returned as it is, and only other bytes are base64-encoded. An API Gateway REST API
 * sends a base64 body to the client undecoded unless its `binaryMediaTypes` match the request's
 * `Accept` header.
 */
function encodeBody(bytes: Uint8Array): { body: string; isBase64Encoded: boolean } {
  const isBase64Encoded = !isUtf8(bytes);
  return {
    body: Buffer.from(bytes).toString(isBase64Encoded ? "base64" : "utf8"),
    isBase64Encoded,
  };
}

export function translateResponse(
  event: LambdaEvent,
  response: { status: number; headers: Array<{ name: string; value: string }>; body: Uint8Array },
): LambdaResult {
  const encodedBody = encodeBody(response.body);
  if (isApiGatewayV2(event)) {
    const cookies: string[] = [];
    const joined = new Map<string, string>();
    for (const [name, values] of groupHeaders(response.headers)) {
      if (name === "set-cookie") cookies.push(...values);
      else joined.set(name, values.join(", "));
    }
    return {
      statusCode: response.status,
      headers: Object.fromEntries(joined),
      ...(cookies.length ? { cookies } : {}),
      ...encodedBody,
    };
  }
  const grouped = groupHeaders(response.headers);
  return {
    statusCode: response.status,
    headers: Object.fromEntries([...grouped].map(([name, values]) => [name, values[0]])),
    multiValueHeaders: Object.fromEntries(grouped),
    ...encodedBody,
  };
}

// Header names are case-insensitive, so names that differ only in case are one header. A Map keeps
// a name that every object inherits, such as `constructor`, from being read as already present.
function groupHeaders(headers: Array<{ name: string; value: string }>): Map<string, string[]> {
  const grouped = new Map<string, string[]>();
  for (const { name, value } of headers) {
    const key = name.toLowerCase();
    const values = grouped.get(key);
    if (values) values.push(value);
    else grouped.set(key, [value]);
  }
  return grouped;
}
