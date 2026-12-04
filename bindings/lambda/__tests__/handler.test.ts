import { generateKeyPairSync } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ALBEvent, APIGatewayProxyEvent, APIGatewayProxyEventV2, Context } from "aws-lambda";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createHandler } from "../src/index";

const MAX_BODY_BYTES = 32;
const directory = mkdtempSync(join(tmpdir(), "oidc-lambda-"));
let handler: ReturnType<typeof createHandler>;

beforeAll(() => {
  const keyPath = join(directory, "key.pem");
  const { privateKey } = generateKeyPairSync("ed25519");
  writeFileSync(keyPath, privateKey.export({ type: "pkcs8", format: "pem" }));
  handler = createHandler({
    basePath: "/auth",
    configString: `
[server]
issuer = "https://auth.test.com/auth"
max_request_body_bytes = ${MAX_BODY_BYTES}
[registration]
mode = "open"
[repository]
adapter = "sqlite"
[repository.sqlite]
path = ${JSON.stringify(join(directory, "test.db"))}
[key_manager]
adapter = "local"
[key_manager.local]
private_key_path = ${JSON.stringify(keyPath)}
algorithm = "EdDSA"
kid = "test-key-1"
[audit]
adapter = "noop"
[telemetry]
enabled = false
`,
  });
});

afterAll(() => rmSync(directory, { recursive: true, force: true }));

const v2 = (method: string, path: string, body?: string) =>
  ({
    version: "2.0",
    rawPath: path,
    rawQueryString: "",
    headers: {},
    requestContext: { http: { method, path } },
    body,
    isBase64Encoded: false,
  }) as unknown as APIGatewayProxyEventV2;
const v1 = (method: string, path: string, body?: string) =>
  ({
    httpMethod: method,
    resource: "/auth/{proxy+}",
    path,
    headers: {},
    requestContext: {},
    body: body ?? null,
    isBase64Encoded: false,
  }) as unknown as APIGatewayProxyEvent;
const alb = (method: string, path: string, body?: string) =>
  ({
    httpMethod: method,
    path,
    headers: {},
    requestContext: { elb: { targetGroupArn: "arn:test" } },
    body: body ?? "",
    isBase64Encoded: false,
  }) as unknown as ALBEvent;

describe.each([
  ["API Gateway v2", v2, {}],
  ["API Gateway v1", v1, { multiValueHeaders: {} }],
  ["ALB", alb, { multiValueHeaders: {} }],
])("createHandler for %s", (_name, event, extraHeaderFields) => {
  it("returns JSON as plain text", async () => {
    const result = await handler(event("GET", "/auth/keys"), {} as Context);

    expect(result).toMatchObject({
      statusCode: 200,
      headers: { "content-type": "application/json" },
      isBase64Encoded: false,
    });
    const { body } = result as { body: string };
    expect(JSON.parse(body).keys).toMatchObject([{ kid: "test-key-1" }]);
  });

  it("refuses an oversized body with a complete response", async () => {
    const result = await handler(
      event("POST", "/auth/token", "x".repeat(MAX_BODY_BYTES + 1)),
      {} as Context,
    );

    expect(result).toEqual({
      statusCode: 413,
      headers: {},
      ...extraHeaderFields,
      body: "",
      isBase64Encoded: false,
    });
  });
});
