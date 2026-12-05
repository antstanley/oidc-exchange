import { describe, it, expect } from "vitest";
import type { APIGatewayProxyEvent, APIGatewayProxyEventV2, ALBEvent } from "aws-lambda";
import {
  isApiGatewayV1,
  isApiGatewayV2,
  isAlbEvent,
  fromApiGatewayV1,
  fromApiGatewayV2,
  fromAlbEvent,
} from "../src/adapters";

// ---------------------------------------------------------------------------
// Event detection
// ---------------------------------------------------------------------------

describe("event detection", () => {
  it("detects API Gateway v1 events", () => {
    const event = {
      httpMethod: "GET",
      resource: "/auth/{proxy+}",
      path: "/auth/health",
      headers: {},
      queryStringParameters: null,
      body: null,
      isBase64Encoded: false,
    } as unknown as APIGatewayProxyEvent;

    expect(isApiGatewayV1(event)).toBe(true);
    expect(isApiGatewayV2(event)).toBe(false);
    expect(isAlbEvent(event)).toBe(false);
  });

  it("detects API Gateway v2 events", () => {
    const event = {
      version: "2.0",
      requestContext: {
        http: { method: "GET", path: "/auth/health" },
      },
      headers: {},
      rawPath: "/auth/health",
      rawQueryString: "",
      body: null,
      isBase64Encoded: false,
    } as unknown as APIGatewayProxyEventV2;

    expect(isApiGatewayV2(event)).toBe(true);
    expect(isApiGatewayV1(event)).toBe(false);
    expect(isAlbEvent(event)).toBe(false);
  });

  it("detects ALB events", () => {
    const event = {
      httpMethod: "GET",
      path: "/auth/health",
      headers: {},
      requestContext: { elb: { targetGroupArn: "arn:..." } },
      queryStringParameters: null,
      body: null,
      isBase64Encoded: false,
    } as unknown as ALBEvent;

    expect(isAlbEvent(event)).toBe(true);
    expect(isApiGatewayV1(event)).toBe(false);
    expect(isApiGatewayV2(event)).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// API Gateway v1 adapter
// ---------------------------------------------------------------------------

describe("fromApiGatewayV1", () => {
  it("strips basePath from path", () => {
    const event = {
      httpMethod: "POST",
      path: "/auth/token",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      multiValueHeaders: null,
      queryStringParameters: null,
      body: "grant_type=authorization_code&code=abc",
      isBase64Encoded: false,
    } as unknown as APIGatewayProxyEvent;

    const req = fromApiGatewayV1(event);
    expect(req.method).toBe("POST");
    expect(Buffer.from(req.rawPath).toString()).toBe("/auth/token");
    expect(req.headers).toContainEqual({
      name: "content-type",
      value: "application/x-www-form-urlencoded",
    });
    expect(req.body?.toString("utf-8")).toBe("grant_type=authorization_code&code=abc");
  });

  it("preserves path when no basePath", () => {
    const event = {
      httpMethod: "GET",
      path: "/health",
      headers: {},
      multiValueHeaders: null,
      queryStringParameters: null,
      body: null,
      isBase64Encoded: false,
    } as unknown as APIGatewayProxyEvent;

    const req = fromApiGatewayV1(event);
    expect(Buffer.from(req.rawPath).toString()).toBe("/health");
  });

  it("includes query string parameters", () => {
    const event = {
      httpMethod: "GET",
      path: "/health",
      headers: {},
      multiValueHeaders: null,
      queryStringParameters: { debug: "true" },
      body: null,
      isBase64Encoded: false,
    } as unknown as APIGatewayProxyEvent;

    const req = fromApiGatewayV1(event);
    expect(Buffer.from(req.rawPath).toString()).toBe("/health");
    expect(Buffer.from(req.query!).toString()).toBe("debug=true");
  });

  it.each([
    ["multi-value", { multiValueQueryStringParameters: { uri: ["https://a.test/cb?x=1&y=a b"] } }],
    ["single-value", { queryStringParameters: { uri: "https://a.test/cb?x=1&y=a b" } }],
  ])("encodes decoded %s query parameters", (_name, parameters) => {
    const event = {
      httpMethod: "GET",
      resource: "/authorize",
      path: "/authorize",
      headers: {},
      requestContext: {},
      ...parameters,
      body: null,
      isBase64Encoded: false,
    } as unknown as APIGatewayProxyEvent;

    expect(Buffer.from(fromApiGatewayV1(event).query!).toString()).toBe(
      "uri=https%3A%2F%2Fa.test%2Fcb%3Fx%3D1%26y%3Da%20b",
    );
  });

  it("decodes base64 body", () => {
    const bodyText = "grant_type=refresh_token&refresh_token=xyz";
    const event = {
      httpMethod: "POST",
      path: "/token",
      headers: {},
      multiValueHeaders: null,
      queryStringParameters: null,
      body: Buffer.from(bodyText).toString("base64"),
      isBase64Encoded: true,
    } as unknown as APIGatewayProxyEvent;

    const req = fromApiGatewayV1(event);
    expect(req.body?.toString("utf-8")).toBe(bodyText);
  });

  it("uses multiValueHeaders when present", () => {
    const event = {
      httpMethod: "GET",
      path: "/health",
      headers: { accept: "text/html" },
      multiValueHeaders: {
        accept: ["text/html", "application/json"],
      },
      queryStringParameters: null,
      body: null,
      isBase64Encoded: false,
    } as unknown as APIGatewayProxyEvent;

    const req = fromApiGatewayV1(event);
    const acceptHeaders = req.headers.filter((h) => h.name === "accept");
    expect(acceptHeaders).toHaveLength(2);
  });
});

// ---------------------------------------------------------------------------
// API Gateway v2 adapter
// ---------------------------------------------------------------------------

describe("fromApiGatewayV2", () => {
  it("strips basePath and includes query string", () => {
    const event = {
      version: "2.0",
      requestContext: {
        http: { method: "GET", path: "/auth/keys" },
      },
      headers: {},
      rawPath: "/auth/keys",
      rawQueryString: "format=jwks",
      body: null,
      isBase64Encoded: false,
    } as unknown as APIGatewayProxyEventV2;

    const req = fromApiGatewayV2(event);
    expect(req.method).toBe("GET");
    expect(Buffer.from(req.rawPath).toString()).toBe("/auth/keys");
    expect(Buffer.from(req.query!).toString()).toBe("format=jwks");
  });

  it("handles Function URL events (same as v2)", () => {
    const event = {
      version: "2.0",
      requestContext: {
        http: { method: "POST", path: "/token" },
      },
      headers: { "content-type": "application/x-www-form-urlencoded" },
      rawPath: "/token",
      rawQueryString: "",
      body: "grant_type=authorization_code",
      isBase64Encoded: false,
    } as unknown as APIGatewayProxyEventV2;

    const req = fromApiGatewayV2(event);
    expect(req.method).toBe("POST");
    expect(Buffer.from(req.rawPath).toString()).toBe("/token");
    expect(req.body?.toString("utf-8")).toBe("grant_type=authorization_code");
  });

  it("preserves v2 cookies as ordered duplicate request headers", () => {
    const event = {
      version: "2.0",
      requestContext: { http: { method: "GET", path: "/auth/health" } },
      headers: { accept: "application/json" },
      cookies: ["first=1", "second=2"],
      rawPath: "/auth/health",
      rawQueryString: "",
      body: null,
      isBase64Encoded: false,
    } as unknown as APIGatewayProxyEventV2;

    expect(fromApiGatewayV2(event).headers).toEqual([
      { name: "accept", value: "application/json" },
      { name: "cookie", value: "first=1" },
      { name: "cookie", value: "second=2" },
    ]);
  });
});

// ---------------------------------------------------------------------------
// ALB adapter
// ---------------------------------------------------------------------------

describe("fromAlbEvent", () => {
  it("strips basePath from ALB path", () => {
    const event = {
      httpMethod: "GET",
      path: "/auth/.well-known/openid-configuration",
      headers: {},
      multiValueHeaders: null,
      requestContext: { elb: { targetGroupArn: "arn:..." } },
      queryStringParameters: null,
      body: null,
      isBase64Encoded: false,
    } as unknown as ALBEvent;

    const req = fromAlbEvent(event);
    expect(req.method).toBe("GET");
    expect(Buffer.from(req.rawPath).toString()).toBe("/auth/.well-known/openid-configuration");
  });

  it.each([
    ["multi-value", { multiValueQueryStringParameters: { uri: ["https%3A%2F%2Fa.test%2Fcb"] } }],
    ["single-value", { queryStringParameters: { uri: "https%3A%2F%2Fa.test%2Fcb" } }],
  ])("does not encode %s query parameters again", (_name, parameters) => {
    const event = {
      httpMethod: "GET",
      path: "/authorize",
      headers: {},
      requestContext: { elb: { targetGroupArn: "arn:..." } },
      ...parameters,
      body: null,
      isBase64Encoded: false,
    } as unknown as ALBEvent;

    expect(Buffer.from(fromAlbEvent(event).query!).toString()).toBe(
      "uri=https%3A%2F%2Fa.test%2Fcb",
    );
  });
});

// ---------------------------------------------------------------------------
// Peer address
// ---------------------------------------------------------------------------

describe("peerAddress", () => {
  const headers = { "x-forwarded-for": "203.0.113.1" };

  it("is the platform's source address for API Gateway and function URLs", () => {
    const v2 = {
      version: "2.0",
      rawPath: "/token",
      headers,
      requestContext: { http: { method: "POST", sourceIp: "198.51.100.1" } },
    } as unknown as APIGatewayProxyEventV2;
    const v1 = {
      httpMethod: "POST",
      path: "/token",
      headers,
      requestContext: { identity: { sourceIp: "198.51.100.2" } },
    } as unknown as APIGatewayProxyEvent;

    expect(fromApiGatewayV2(v2).peerAddress).toBe("198.51.100.1");
    expect(fromApiGatewayV1(v1).peerAddress).toBe("198.51.100.2");
  });

  it("is never taken from a header", () => {
    const v1 = { httpMethod: "POST", path: "/token", headers } as unknown as APIGatewayProxyEvent;
    const alb = {
      ...v1,
      requestContext: { elb: { targetGroupArn: "arn:..." } },
    } as unknown as ALBEvent;

    expect(fromApiGatewayV1(v1).peerAddress).toBeUndefined();
    expect(
      fromApiGatewayV1({
        ...v1,
        requestContext: { identity: { sourceIp: null } },
      } as unknown as APIGatewayProxyEvent).peerAddress,
    ).toBeUndefined();
    expect(fromAlbEvent(alb).peerAddress).toBeUndefined();
  });

  it("is left out when the event holds no usable source address", () => {
    for (const sourceIp of [undefined, null, "", 3232235777, { address: "198.51.100.1" }]) {
      const v2 = {
        version: "2.0",
        rawPath: "/token",
        headers,
        requestContext: { http: { method: "POST", sourceIp } },
      } as unknown as APIGatewayProxyEventV2;
      const v1 = {
        httpMethod: "POST",
        path: "/token",
        headers,
        requestContext: { identity: { sourceIp } },
      } as unknown as APIGatewayProxyEvent;

      expect(fromApiGatewayV2(v2).peerAddress).toBeUndefined();
      expect(fromApiGatewayV1(v1).peerAddress).toBeUndefined();
    }
    const withoutContext = { version: "2.0", rawPath: "/token", headers, requestContext: null };
    expect(
      fromApiGatewayV2(withoutContext as unknown as APIGatewayProxyEventV2).peerAddress,
    ).toBeUndefined();
  });
});

// ---------------------------------------------------------------------------
// Events sent by hand
// ---------------------------------------------------------------------------

describe("events that are not what they claim", () => {
  it.each([null, undefined, 42, "event", true])("are none of the shapes: %s", (event) => {
    expect(isApiGatewayV1(event)).toBe(false);
    expect(isApiGatewayV2(event)).toBe(false);
    expect(isAlbEvent(event)).toBe(false);
  });

  it("detects a v1 event whose requestContext is null", () => {
    const event = {
      httpMethod: "GET",
      resource: "/{proxy+}",
      path: "/health",
      requestContext: null,
      headers: null,
      multiValueHeaders: null,
      queryStringParameters: null,
      body: null,
    };
    expect(isAlbEvent(event)).toBe(false);
    expect(isApiGatewayV1(event)).toBe(true);
    const req = fromApiGatewayV1(event as unknown as APIGatewayProxyEvent);
    expect(req.method).toBe("GET");
    expect(req.peerAddress).toBeUndefined();
  });

  it("reads the single-value maps when the multi-value maps are empty", () => {
    const event = {
      httpMethod: "GET",
      resource: "/{proxy+}",
      path: "/health",
      headers: { accept: "text/html" },
      multiValueHeaders: {},
      queryStringParameters: { a: "1" },
      multiValueQueryStringParameters: {},
      body: null,
      isBase64Encoded: false,
    } as unknown as APIGatewayProxyEvent;
    const req = fromApiGatewayV1(event);
    expect(req.headers).toEqual([{ name: "accept", value: "text/html" }]);
    expect(Buffer.from(req.query!).toString()).toBe("a=1");
  });

  it("skips null values in the multi-value maps", () => {
    const event = {
      httpMethod: "GET",
      path: "/health",
      requestContext: { elb: { targetGroupArn: "arn:..." } },
      headers: null,
      multiValueHeaders: { accept: [null, "text/html"] },
      queryStringParameters: null,
      multiValueQueryStringParameters: { a: [null, "1"] },
      body: null,
      isBase64Encoded: false,
    } as unknown as ALBEvent;
    const req = fromAlbEvent(event);
    expect(req.headers).toEqual([{ name: "accept", value: "text/html" }]);
    expect(Buffer.from(req.query!).toString()).toBe("a=1");
  });

  it("skips null values in the single-value maps", () => {
    const event = {
      httpMethod: "GET",
      path: "/health",
      requestContext: { elb: { targetGroupArn: "arn:..." } },
      headers: { "x-empty": null, accept: "text/html" },
      queryStringParameters: { empty: null, a: "1" },
      body: null,
      isBase64Encoded: false,
    } as unknown as ALBEvent;
    const req = fromAlbEvent(event);
    expect(req.headers).toEqual([{ name: "accept", value: "text/html" }]);
    expect(Buffer.from(req.query!).toString()).toBe("a=1");
  });
});
