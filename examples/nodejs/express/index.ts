import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import express from "express";
import { collectBoundedExpressBody } from "./body-limit.js";
import { OidcExchange } from "@oidc-exchange/node";

const __dirname = dirname(fileURLToPath(import.meta.url));

const configString = process.env.OIDC_EXCHANGE_CONFIG_STRING;
const oidc = new OidcExchange({
  ...(configString ? { configString } : { config: resolve(__dirname, "..", "config.toml") }),
  // Must match the route below.
  basePath: "/auth",
});

const app = express();

app.all("/auth/*", (req, res) => {
  collectBoundedExpressBody(req, res, oidc.limits().maxBodyBytes, async (body) => {
    const headers = [];
    const raw = req.rawHeaders;
    for (let i = 0; i < raw.length; i += 2) {
      headers.push({ name: raw[i], value: raw[i + 1] });
    }
    const queryIndex = req.originalUrl.indexOf("?");
    const rawPath = req.originalUrl.slice(0, queryIndex < 0 ? undefined : queryIndex);
    const query = queryIndex < 0 ? undefined : req.originalUrl.slice(queryIndex + 1);
    const response = await oidc.handleRequest({
      method: req.method,
      rawPath: Buffer.from(rawPath),
      query: query === undefined ? undefined : Buffer.from(query),
      headers,
      body,
      pathIsRaw: true,
      // The address that connected, for the per-address rate limits. Not `req.ip`, which reads
      // X-Forwarded-For once `trust proxy` is set: list your proxies in `server.trusted_proxies`
      // instead, and the service reads that header itself.
      peerAddress: req.socket.remoteAddress,
    });
    // `setHeader` keeps only the last of two headers with the same name, so pass each name once
    // with all its values. Not `res.append`, which adds a charset to `content-type`.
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

if (process.env.NODE_ENV !== "test") {
  const port = process.env.PORT || 8080;
  app.listen(port, () => {
    console.log(`OIDC-Exchange (Express) listening on http://localhost:${port}`);
  });
}
