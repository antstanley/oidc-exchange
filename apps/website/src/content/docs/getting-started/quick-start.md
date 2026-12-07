---
title: Quick Start
description: Install, configure, and run oidc-exchange.
---

## Prerequisites

Configure an OpenID Connect (OIDC) provider, such as a [Google OAuth client](https://console.cloud.google.com/apis/credentials). OIDC is an identity protocol built on OAuth 2.0.

## Install

Choose one of the following methods:

### Option 1: Verified install script (recommended)

The installer downloads from `dl.oidc-exchange.iamstan.dev` and checks the SHA-256 checksum. Install [`cosign`](https://docs.sigstore.dev/cosign/system_config/installation/) to also verify the Sigstore signature against the release workflow for that exact version:

```bash
curl -fsSL https://dl.oidc-exchange.iamstan.dev/install.sh | bash
```

To verify a manually downloaded binary with cosign:

```bash
BASE=https://dl.oidc-exchange.iamstan.dev/releases/v0.7.0
curl -fsSLO "$BASE/oidc-exchange-linux-x64"
curl -fsSLO "$BASE/oidc-exchange-linux-x64.sigstore.bundle"
cosign verify-blob \
  --bundle oidc-exchange-linux-x64.sigstore.bundle \
  --certificate-identity https://github.com/antstanley/oidc-exchange/.github/workflows/release.yml@refs/tags/v0.7.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  oidc-exchange-linux-x64
```

Without `cosign`, the installer prints a warning and checks only the SHA-256 checksum. That checks for download corruption, not release authenticity.

### Option 2: Verified GHCR container

The multi-architecture tag on GitHub Container Registry (GHCR) includes build provenance for its final manifest digest as well as each platform image. Verify the manifest before pulling it:

```bash
gh attestation verify oci://ghcr.io/antstanley/oidc-exchange:latest \
  --repo antstanley/oidc-exchange \
  --signer-workflow antstanley/oidc-exchange/.github/workflows/release.yml
docker pull ghcr.io/antstanley/oidc-exchange:latest
```

This checks GitHub build provenance, not a registry signature. Releases are also copied to Docker Hub, but without this attestation. Use GHCR if you want to verify provenance.

### Option 3: npm

```bash
npm install @oidc-exchange/node
```

### Option 4: pip

```bash
pip install oidc-exchange
```

### Option 5: Build from source

Install a recent stable Rust toolchain. Continuous integration (CI) uses the `stable` toolchain and the Docker image builds with `rust:1.100`. To run tests, also install [cargo-nextest](https://nexte.st).

```bash
cargo build --release
```

## Configure

Create `config/default.toml`:

```toml
[server]
host = "0.0.0.0"
port = 8080
issuer = "https://auth.example.com"

[registration]
mode = "open"

[token]
access_token_ttl = "15m"
refresh_token_ttl = "30d"
audience = "https://api.example.com"

[token.custom_claims]
org = "example"
role = "{{ user.metadata.role | default: 'user' }}"

[key_manager]
adapter = "local"

[key_manager.local]
private_key_path = "./keys/signing-key.pem"
algorithm = "ES384"
kid = "key-1"

[repository]
adapter = "sqlite"

[repository.sqlite]
path = "./data/oidc-exchange.db"

[audit]
adapter = "noop"

[providers.google]
adapter = "oidc"
issuer = "https://accounts.google.com"
client_id = "${GOOGLE_CLIENT_ID}"
client_secret = "${GOOGLE_CLIENT_SECRET}"
scopes = ["openid", "email", "profile"]
# Origins Google's discovery document may name beyond the issuer's origin:
endpoint_origins = ["https://oauth2.googleapis.com", "https://www.googleapis.com"]
```

`endpoint_origins` pins which origins a provider's discovery document is allowed to name. Google serves its token and revocation endpoints from `oauth2.googleapis.com` and its JWKS URI from `www.googleapis.com`. See the [Identity Providers guide](/guides/providers/) for how origin pinning works.

## Generate a signing key

```bash
mkdir -p keys data
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -pkeyopt ec_param_enc:named_curve -out keys/signing-key.pem
```

## Run

Validate your configuration first (optional):

```bash
GOOGLE_CLIENT_ID=your-id GOOGLE_CLIENT_SECRET=your-secret \
  oidc-exchange config check --dir config
```

If you installed with the install script, run:

```bash
GOOGLE_CLIENT_ID=your-id GOOGLE_CLIENT_SECRET=your-secret \
  oidc-exchange
```

If you built from source, run `./target/release/oidc-exchange` instead.

If you are using Docker:

```bash
docker run -p 8080:8080 \
  -v $(pwd)/config:/app/config:ro \
  -v $(pwd)/keys:/app/keys:ro \
  -v $(pwd)/data:/app/data \
  -e GOOGLE_CLIENT_ID=your-id \
  -e GOOGLE_CLIENT_SECRET=your-secret \
  ghcr.io/antstanley/oidc-exchange:latest
```

## Verify

```bash
# Health check
curl http://localhost:8080/health

# OpenID Connect discovery
curl http://localhost:8080/.well-known/openid-configuration

# JWKS endpoint
curl http://localhost:8080/keys
```

## Next steps

- [Configuration reference](/guides/configuration/): all config options.
- [API reference](/guides/api-reference/): endpoints and request formats.
- [Deployment guides](/deployment/overview/): production deployment options.
