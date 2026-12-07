# oidc-exchange

Validate identity (ID) tokens from third-party OpenID Connect (OIDC) providers such as Google and Apple, and exchange them for your own access and refresh tokens. A single Rust binary that runs as a long-lived HTTP server or an AWS Lambda function.

## Image

Multi-architecture (`linux/amd64`, `linux/arm64`), published to two registries:

- Docker Hub: `antstanley80/oidc-exchange`
- GitHub Container Registry (GHCR): `ghcr.io/antstanley/oidc-exchange`

Tags: `latest`, `X.Y.Z`, `X.Y`, `X`.

The GHCR multi-architecture tag includes build provenance for its final manifest digest as well as each platform image. Verify the manifest before pulling it:

```bash
gh attestation verify oci://ghcr.io/antstanley/oidc-exchange:latest \
  --repo antstanley/oidc-exchange \
  --signer-workflow antstanley/oidc-exchange/.github/workflows/release.yml
docker pull ghcr.io/antstanley/oidc-exchange:latest
```

This checks GitHub build provenance, not a registry signature. Releases are also copied to Docker Hub, but without this attestation. Use GHCR if you want to verify provenance.

## Run

```bash
mkdir -p config
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -pkeyopt ec_param_enc:named_curve -out config/signing.pem
# Write config/default.toml as shown below, and set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET in
# your shell (the server refuses to start while a `${VAR}` in the config is unset). Then:
docker run -p 8080:8080 \
  -v "$(pwd)/config:/app/config:ro" \
  -v oidc-exchange-data:/app/data \
  -e GOOGLE_CLIENT_ID -e GOOGLE_CLIENT_SECRET \
  ghcr.io/antstanley/oidc-exchange:latest
```

The server listens on the configured port (default `8080`) and serves `/token`, `/revoke`, `/keys`, `/.well-known/openid-configuration`, and `/health`, plus `/nonce` and OAuth 2.1 routes when enabled.

## Configure

The image ships no configuration file. Mount a `config/` directory containing `default.toml` (the server reads `config/default.toml` and optional `config/$OIDC_EXCHANGE_ENV.toml` relative to `/app`). You can also override settings with `OIDC_EXCHANGE__{section}__{key}` environment variables. `${VAR}` placeholders resolve from the environment at startup.

Both `repository.adapter` and `key_manager.adapter` are required and have no default. Behind a reverse proxy, set `server.trusted_proxies` and `server.trusted_proxy_hops` so clients do not share the proxy's rate-limit budget.

Minimal example:

```toml
# config/default.toml
[server]
host = "0.0.0.0"
port = 8080
issuer = "https://auth.example.com"

[token]
audience = "https://api.example.com"

# Store users and sessions in a SQLite file on the data volume.
[repository]
adapter = "sqlite"

[repository.sqlite]
path = "/app/data/oidc-exchange.db"

# Local P-384 key used to sign access tokens.
[key_manager]
adapter = "local"

[key_manager.local]
private_key_path = "/app/config/signing.pem"
algorithm = "ES384"
kid = "key-1"

[providers.google]
adapter = "oidc"
issuer = "https://accounts.google.com"
client_id = "${GOOGLE_CLIENT_ID}"
client_secret = "${GOOGLE_CLIENT_SECRET}"
# Extra origins Google's discovery document may name beyond accounts.google.com:
endpoint_origins = ["https://oauth2.googleapis.com", "https://www.googleapis.com"]
```

`endpoint_origins` lists extra origins a provider's discovery document may name (each a bare `https://host[:port]`). An unlisted origin logs a warning when discovered.

Validate your configuration before starting the container with `oidc-exchange config check --dir /app/config`.

See the [full configuration guide](https://oidc-exchange.iamstan.dev/guides/configuration/) and the [deployment guides](https://oidc-exchange.iamstan.dev/deployment/overview/).

## Links

- [Documentation](https://oidc-exchange.iamstan.dev/)
- [GitHub repository](https://github.com/antstanley/oidc-exchange)
- [Why oidc-exchange?](https://oidc-exchange.iamstan.dev/getting-started/why-oidc-exchange/)

Images are built multi-architecture on native runners and published from CI. MIT licensed.
