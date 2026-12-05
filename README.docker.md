# oidc-exchange

Validate ID tokens from third-party OIDC providers (Google, Apple, …) and exchange them for self-issued access and refresh tokens — a single Rust binary that runs as a long-lived HTTP server (or an AWS Lambda function).

## Image

Multi-arch (`linux/amd64`, `linux/arm64`), published to both registries:

- Docker Hub — `antstanley80/oidc-exchange`
- GHCR — `ghcr.io/antstanley/oidc-exchange`

Tags: `latest`, `X.Y.Z`, `X.Y`, `X`.

The GHCR multi-arch tag has build provenance for its immutable final manifest digest (in addition to each platform digest). Verify the final GHCR manifest before running it:

```bash
gh attestation verify oci://ghcr.io/antstanley/oidc-exchange:latest \
  --repo antstanley/oidc-exchange \
  --signer-workflow antstanley/oidc-exchange/.github/workflows/release.yml
docker pull ghcr.io/antstanley/oidc-exchange:latest
```

This is GitHub build provenance, not a registry signature. The release is also copied to Docker Hub, but the workflow does not attach or promise a Docker Hub-verifiable attestation; use GHCR for this verification path.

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
  antstanley80/oidc-exchange:latest
```

The server listens on the port from your config (default `8080`) and exposes `/token`, `/revoke`, `/keys`, `/.well-known/openid-configuration`, and `/health`.

## Configure

The image ships no configuration. Mount a config directory containing `default.toml` (as above; the server reads `config/default.toml`, and `config/$OIDC_EXCHANGE_ENV.toml` when set, relative to `/app`) and/or override values with environment variables (`OIDC_EXCHANGE__{section}__{key}`); `${VAR}` placeholders in the TOML resolve from the environment. Minimal example:

```toml
# config/default.toml
[server]
host = "0.0.0.0"
port = 8080
issuer = "https://auth.example.com"

# Where users and sessions are stored: a SQLite file on the data volume.
[repository]
adapter = "sqlite"

[repository.sqlite]
path = "/app/data/oidc-exchange.db"

# The key that signs access tokens.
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
# Origins Google's discovery document may name beyond the issuer's origin:
endpoint_origins = ["https://oauth2.googleapis.com", "https://www.googleapis.com"]
```

`endpoint_origins` pins which origins a provider's discovery document is allowed to name; each entry must be a bare `https://host[:port]`, and an unpinned origin logs a warning when discovered.

See the [full configuration guide](https://github.com/antstanley/oidc-exchange#configuration) and the [deployment guides](https://github.com/antstanley/oidc-exchange/tree/main/examples) (ECS Fargate, container, Linux with SQLite or PostgreSQL, …).

## Links

- [Repository & full docs](https://github.com/antstanley/oidc-exchange)
- [Why oidc-exchange?](https://github.com/antstanley/oidc-exchange#why-oidc-exchange)

Images are built multi-arch on native runners and published from CI. MIT licensed.
