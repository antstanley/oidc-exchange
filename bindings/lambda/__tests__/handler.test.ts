import { generateKeyPairSync } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ALBEvent, APIGatewayProxyEvent, APIGatewayProxyEventV2, Context } from "aws-lambda";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createHandler } from "../src/index";

const MAX_BODY_BYTES = 32;
const directory = mkdtempSync(join(tmpdir(), "oidc-lambda-"));
const keyPath = join(directory, "key.pem");
let handler: ReturnType<typeof createHandler>;

const newHandler = (extraConfig = "") =>
  createHandler({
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
${extraConfig}
`,
  });

beforeAll(() => {
  const { privateKey } = generateKeyPairSync("ed25519");
  writeFileSync(keyPath, privateKey.export({ type: "pkcs8", format: "pem" }));
  handler = newHandler();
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

describe("per-address rate limits", () => {
  const send = async (handle: typeof handler, event: object) =>
    ((await handle(event as APIGatewayProxyEventV2, {} as Context)) as { statusCode: number })
      .statusCode;

  it.each([
    [
      "API Gateway v2",
      (sourceIp: string) => ({
        ...v2("POST", "/auth/token"),
        requestContext: { http: { method: "POST", path: "/auth/token", sourceIp } },
      }),
    ],
    [
      "API Gateway v1",
      (sourceIp: string) => ({
        ...v1("POST", "/auth/token"),
        requestContext: { identity: { sourceIp } },
      }),
    ],
  ])("refuse only the address that spent its budget for %s", async (_name, from) => {
    const limited = newHandler("[rate_limit]\nper_ip = 1");

    expect(await send(limited, from("198.51.100.1"))).toBe(400);
    expect(await send(limited, from("198.51.100.1"))).toBe(429);
    expect(await send(limited, from("198.51.100.2"))).toBe(400);
  });

  it("do not apply behind a load balancer, which sends no source address", async () => {
    const limited = newHandler("[rate_limit]\nper_ip = 1");
    const event = { ...alb("POST", "/auth/token"), headers: { "x-forwarded-for": "198.51.100.1" } };

    expect(await send(limited, event)).toBe(400);
    expect(await send(limited, event)).toBe(400);
  });

  it("do not apply to an event whose source address is not a string, which is still served", async () => {
    const limited = newHandler("[rate_limit]\nper_ip = 1");
    const event = {
      ...v2("POST", "/auth/token"),
      requestContext: { http: { method: "POST", path: "/auth/token", sourceIp: 3232235777 } },
    };

    expect(await send(limited, event)).toBe(400);
    expect(await send(limited, event)).toBe(400);
  });
});

describe("createHandler for a hand-written event", () => {
  it("serves an API Gateway v1 event whose requestContext is null", async () => {
    const event = { ...v1("GET", "/auth/keys"), requestContext: null };
    const result = await handler(event as unknown as APIGatewayProxyEvent, {} as Context);

    expect(result).toMatchObject({ statusCode: 200 });
  });
});
