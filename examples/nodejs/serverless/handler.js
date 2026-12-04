import { createHandler } from "@oidc-exchange/lambda";

export const oidcExchange = createHandler({
  config: "./config.toml",
  basePath: "/auth",
});
