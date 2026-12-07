---
title: Docker
description: Run oidc-exchange with images from GitHub Container Registry or Docker Hub.
---

## Pull the image

Pull the image from GitHub Container Registry (GHCR). You can verify its GitHub build provenance before pulling:

```bash
gh attestation verify oci://ghcr.io/antstanley/oidc-exchange:latest \
  --repo antstanley/oidc-exchange \
  --signer-workflow antstanley/oidc-exchange/.github/workflows/release.yml
docker pull ghcr.io/antstanley/oidc-exchange:latest
```

To use Docker Hub instead (published without provenance attestations), run:

```bash
docker pull antstanley80/oidc-exchange:latest
```

## Run with config volume

The image includes no default configuration file. Mount a `config/` directory containing `default.toml` (setting both `repository.adapter` and `key_manager.adapter`, which have no defaults):

```bash
docker run -p 8080:8080 \
  -v ./config:/app/config:ro \
  -v ./keys:/app/keys:ro \
  ghcr.io/antstanley/oidc-exchange:latest
```

Pass environment variables with `-e`:

```bash
docker run -p 8080:8080 \
  -v ./config:/app/config:ro \
  -v ./keys:/app/keys:ro \
  -e OIDC_EXCHANGE__SERVER__ISSUER=https://auth.example.com \
  -e GOOGLE_CLIENT_SECRET=your-secret \
  ghcr.io/antstanley/oidc-exchange:latest
```

## Docker Compose

```yaml
# docker-compose.yml
services:
  oidc-exchange:
    image: ghcr.io/antstanley/oidc-exchange:latest
    ports:
      - "8080:8080"
    volumes:
      - ./config:/app/config:ro
      - ./keys:/app/keys:ro
    environment:
      - OIDC_EXCHANGE_ENV=production
      - OIDC_EXCHANGE__SERVER__ISSUER=https://auth.example.com
    restart: unless-stopped

  postgres:
    image: postgres:16-alpine
    environment:
      POSTGRES_DB: oidc_exchange
      POSTGRES_USER: oidc
      POSTGRES_PASSWORD: changeme
    volumes:
      - pgdata:/var/lib/postgresql/data
    ports:
      - "5432:5432"

volumes:
  pgdata:
```

Point `config/production.toml` at the `postgres` service and a signing key:

```toml
[repository]
adapter = "postgres"

[repository.postgres]
url = "postgresql://oidc:changeme@postgres:5432/oidc_exchange"

[key_manager]
adapter = "local"

[key_manager.local]
private_key_path = "/app/keys/signing-key.pem"
algorithm = "ES384"
kid = "key-1"
```

If you run the container behind a reverse proxy or load balancer, set `server.trusted_proxies` and `server.trusted_proxy_hops` so clients do not share the proxy's rate-limit budget. See [Trusted proxies and rate limiting](/guides/configuration/#trusted-proxies-and-rate-limiting).

## Multi-architecture support

Images are published for both architectures:

- `linux/amd64`.
- `linux/arm64`.

Docker automatically pulls the correct image for your platform. To explicitly specify an architecture:

```bash
docker pull --platform linux/arm64 ghcr.io/antstanley/oidc-exchange:latest
```

## Image tags

| Tag | Description |
|-----|-------------|
| `latest` | Most recent stable release |
| `X.Y.Z` | Exact version pin (for example, `0.8.0`) |
| `X.Y` | Latest patch release in that minor line |
| `X` | Latest minor and patch release in that major line |

Pin to an exact version in production for reproducible deployments:

```yaml
image: ghcr.io/antstanley/oidc-exchange:X.Y.Z
```

## Custom Dockerfile

Extend the prebuilt image to bundle your own configuration:

```dockerfile
FROM ghcr.io/antstanley/oidc-exchange:latest

COPY config/ /app/config/

ENV OIDC_EXCHANGE_ENV=production
```

Build and run:

```bash
docker build -t my-oidc-exchange .
docker run -p 8080:8080 my-oidc-exchange
```

Use this approach when your automated build and deployment pipeline needs configuration included in the image.
