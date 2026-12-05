import { describe, expect, it } from "vitest";
import type { APIGatewayProxyEvent, APIGatewayProxyEventV2, ALBEvent } from "aws-lambda";
import { translateResponse } from "../src/index";

const response = {
  status: 201,
  headers: [
    { name: "set-cookie", value: "a=1" },
    { name: "x-repeat", value: "first" },
    { name: "Set-Cookie", value: "b=2" },
    { name: "x-repeat", value: "second" },
    { name: "content-type", value: "text/plain" },
  ],
  body: Buffer.from("ok"),
};
const v2 = { version: "2.0", requestContext: { http: {} } } as unknown as APIGatewayProxyEventV2;
const v1 = { httpMethod: "GET", requestContext: {} } as unknown as APIGatewayProxyEvent;
const alb = { httpMethod: "GET", requestContext: { elb: {} } } as unknown as ALBEvent;

describe("translateResponse", () => {
  it("emits every v2 cookie separately and preserves representable ordinary values", () => {
    expect(translateResponse(v2, response)).toEqual({
      statusCode: 201,
      headers: {
        "x-repeat": "first, second",
        "content-type": "text/plain",
      },
      cookies: ["a=1", "b=2"],
      body: "ok",
      isBase64Encoded: false,
    });
  });
  it.each([
    ["API Gateway v1", v1],
    ["ALB", alb],
  ])("emits ordered multi-value headers for %s", (_name, event) => {
    expect(translateResponse(event, response)).toEqual({
      statusCode: 201,
      headers: {
        "set-cookie": "a=1",
        "x-repeat": "first",
        "content-type": "text/plain",
      },
      multiValueHeaders: {
        "set-cookie": ["a=1", "b=2"],
        "x-repeat": ["first", "second"],
        "content-type": ["text/plain"],
      },
      body: "ok",
      isBase64Encoded: false,
    });
  });
  it("joins v2 header names that differ only in case", () => {
    const mixed = {
      ...response,
      headers: [
        { name: "Vary", value: "Origin" },
        { name: "vary", value: "Accept" },
      ],
    };
    expect(translateResponse(v2, mixed).headers).toEqual({ vary: "Origin, Accept" });
  });
  it.each([
    ["API Gateway v2", v2],
    ["API Gateway v1", v1],
    ["ALB", alb],
  ])("returns a header named like an inherited property for %s", (_name, event) => {
    const inherited = {
      ...response,
      headers: [
        { name: "Constructor", value: "a" },
        { name: "constructor", value: "b" },
        { name: "__proto__", value: "c" },
      ],
    };
    const result = translateResponse(event, inherited) as {
      headers: Record<string, string>;
      multiValueHeaders?: Record<string, string[]>;
    };

    if (event === v2) {
      expect(JSON.stringify(result.headers)).toBe('{"constructor":"a, b","__proto__":"c"}');
    } else {
      expect(JSON.stringify(result.headers)).toBe('{"constructor":"a","__proto__":"c"}');
      expect(JSON.stringify(result.multiValueHeaders)).toBe(
        '{"constructor":["a","b"],"__proto__":["c"]}',
      );
    }
  });
  it.each([
    ["API Gateway v2", v2],
    ["API Gateway v1", v1],
    ["ALB", alb],
  ])("returns text unencoded and other bytes as base64 for %s", (_name, event) => {
    const translate = (body: Uint8Array) => translateResponse(event, { ...response, body });

    expect(translate(Buffer.from('{"name":"Zoë"}'))).toMatchObject({
      body: '{"name":"Zoë"}',
      isBase64Encoded: false,
    });
    expect(translate(Buffer.alloc(0))).toMatchObject({ body: "", isBase64Encoded: false });
    expect(translate(Buffer.from([0xff, 0x00]))).toMatchObject({
      body: "/wA=",
      isBase64Encoded: true,
    });
  });
});
