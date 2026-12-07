---
title: Installation
description: Install oidc-exchange with a script, prebuilt binary, Docker, npm, pip, or a source build.
---

## Quick install (Linux / macOS)

```bash
curl -fsSL https://dl.oidc-exchange.iamstan.dev/install.sh | bash
```

The installer downloads the binary, its SHA-256 checksum, and its signature bundle from `dl.oidc-exchange.iamstan.dev` only. It requires `sha256sum` or `shasum` before downloading anything, and stops if either tool is missing or the checksum does not match.

After checking the checksum, the installer checks authenticity:

1. If [`cosign`](https://docs.sigstore.dev/cosign/system_config/installation/) is installed, it verifies the Sigstore signature against `antstanley/oidc-exchange` and the release workflow for that exact version. A failed signature check stops the install.
2. If `cosign` is not installed, it prints a clear warning and continues with checksum-only verification. Checksums detect corrupted downloads, not forged releases.

The installer only contacts `dl.oidc-exchange.iamstan.dev` and never falls back to GitHub. If the download host is unreachable, the install stops.

When run as root, the installer places `oidc-exchange` in `/usr/local/bin`. Otherwise it installs to `~/.local/bin` and creates that directory if needed. If the install directory is not on your `PATH`, the installer prints the `export PATH=...` line to add.

The installer is itself signed. To check it before running it:

```bash
curl -fsSLO https://dl.oidc-exchange.iamstan.dev/install.sh
curl -fsSLO https://dl.oidc-exchange.iamstan.dev/install.sh.sigstore.bundle
cosign verify-blob \
  --bundle install.sh.sigstore.bundle \
  --certificate-identity https://github.com/antstanley/oidc-exchange/.github/workflows/release.yml@refs/tags/v0.8.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  install.sh
```

To verify a download yourself, without the installer:

```bash
BASE=https://dl.oidc-exchange.iamstan.dev/releases/v0.8.0
curl -fsSLO "$BASE/oidc-exchange-linux-x64"
curl -fsSLO "$BASE/oidc-exchange-linux-x64.sigstore.bundle"
cosign verify-blob \
  --bundle oidc-exchange-linux-x64.sigstore.bundle \
  --certificate-identity https://github.com/antstanley/oidc-exchange/.github/workflows/release.yml@refs/tags/v0.8.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  oidc-exchange-linux-x64
```

To install a specific version, pass `--version`. The `v` prefix is optional, and pre-release tags such as `v1.0.0-rc.1` are accepted. Without `--version`, the installer reads `latest.json`, which always points to the latest stable release:

```bash
curl -fsSL https://dl.oidc-exchange.iamstan.dev/install.sh | bash -s -- --version v0.8.0
```

## Docker

```bash
docker pull ghcr.io/antstanley/oidc-exchange:latest
```

Or from Docker Hub:

```bash
docker pull antstanley80/oidc-exchange:latest
```

Run with a configuration file:

```bash
docker run -p 8080:8080 -v ./config:/app/config ghcr.io/antstanley/oidc-exchange:latest
```

## Node.js

```bash
npm install @oidc-exchange/node
```

See the [Node.js guide](/guides/nodejs) for framework-specific setup.

## Python

```bash
pip install oidc-exchange
```

See the [Python guide](/guides/python) for framework-specific setup.

## Prebuilt binaries

Download a binary from `https://dl.oidc-exchange.iamstan.dev/releases/v<version>/<binary>`. The latest stable version is listed in [`latest.json`](https://dl.oidc-exchange.iamstan.dev/latest.json). Each release includes a `SHA256SUMS` file and a `.sigstore.bundle` signature file for every binary. The same files are attached to [GitHub Releases](https://github.com/antstanley/oidc-exchange/releases):

| Platform | Binary |
|----------|--------|
| Linux x86_64 | `oidc-exchange-linux-x64` |
| Linux ARM64 | `oidc-exchange-linux-arm64` |
| macOS ARM64 | `oidc-exchange-darwin-arm64` |
| Windows x86_64 | `oidc-exchange-windows-x64.exe` |

## From source

Install a recent stable [Rust](https://rustup.rs/) toolchain. Continuous integration (CI) uses the `stable` toolchain and the Docker image builds with `rust:1.100`. Build the binary with:

```bash
git clone https://github.com/antstanley/oidc-exchange.git
cd oidc-exchange
cargo build --release
```

The binary is at `target/release/oidc-exchange`.
