import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import Fastify from "fastify";
import { OidcExchange } from "@oidc-exchange/node";

const __dirname = dirname(fileURLToPath(import.meta.url));

const configString = process.env.OIDC_EXCHANGE_CONFIG_STRING;
const oidc = new OidcExchange({
  ...(configString ? { configString } : { config: resolve(__dirname, "..", "config.toml") }),
  // Must match the route below.
  basePath: "/auth",
});

export const maxBodyBytes = oidc.limits().maxBodyBytes;
export const app = Fastify({ bodyLimit: maxBodyBytes });

app.removeAllContentTypeParsers();
app.addContentTypeParser("*", { parseAs: "buffer" }, (_req, body, done) => {
  done(null, body);
});

app.all("/auth/*", async (request, reply) => {
  const queryIndex = request.raw.url?.indexOf("?") ?? -1;
  const rawTarget = request.raw.url ?? request.url;
  const rawPath = rawTarget.slice(0, queryIndex < 0 ? undefined : queryIndex);
  const query = queryIndex < 0 ? undefined : rawTarget.slice(queryIndex + 1);

  const headers = [];
  for (const [name, value] of Object.entries(request.headers)) {
    if (Array.isArray(value)) {
      for (const v of value) {
        headers.push({ name, value: v });
      }
    } else if (value !== undefined) {
      headers.push({ name, value });
    }
  }

  const body =
    request.body instanceof Buffer && request.body.length > 0
      ? request.body
      : undefined;

  const response = await oidc.handleRequest({
    method: request.method,
    rawPath: Buffer.from(rawPath),
    query: query === undefined ? undefined : Buffer.from(query),
    headers,
    body,
    pathIsRaw: true,
    // The address that connected, for the per-address rate limits. Not `request.ip`, which reads
    // X-Forwarded-For once `trustProxy` is set: list your proxies in `server.trusted_proxies`
    // instead, and the service reads that header itself.
    peerAddress: request.socket.remoteAddress,
  });

  // `reply.header` replaces a header set earlier, except `set-cookie`, so pass each name once
  // with all its values.
  const responseHeaders = new Map<string, string[]>();
  for (const { name, value } of response.headers) {
    responseHeaders.set(name, [...(responseHeaders.get(name) ?? []), value]);
  }
  for (const [name, values] of responseHeaders) {
    reply.header(name, values.length === 1 ? values[0] : values);
  }

  reply.status(response.status).send(response.body);
});

if (process.env.NODE_ENV !== "test") {
  const port = Number(process.env.PORT) || 8080;
  app.listen({ host: "0.0.0.0", port }, (err) => {
    if (err) {
      console.error(err);
      process.exit(1);
    }
    console.log(`OIDC-Exchange (Fastify) listening on http://localhost:${port}`);
  });
}
