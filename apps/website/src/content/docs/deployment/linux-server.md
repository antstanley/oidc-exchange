---
title: Generic Linux Server
description: Deploy oidc-exchange on a Linux host with systemd and nginx.
---

Run oidc-exchange directly on a Linux host behind a reverse proxy. This suits single-server deployments on your own infrastructure.

## Build

```bash
cargo build --release
```

Cross-compile for a different target if needed:

```bash
# For x86_64 Linux from macOS
rustup target add x86_64-unknown-linux-gnu
cargo build --release --target x86_64-unknown-linux-gnu
```

## Signing key

```bash
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -pkeyopt ec_param_enc:named_curve -out /etc/oidc-exchange/signing-key.pem
chmod 600 /etc/oidc-exchange/signing-key.pem
```

## Configuration

Place configuration files in `/etc/oidc-exchange/config/`:

```toml
# /etc/oidc-exchange/config/default.toml

[server]
host = "127.0.0.1"
port = 8080
issuer = "https://auth.example.com"
# Trust nginx's loopback connection before reading its forwarding chain.
trusted_proxies = ["127.0.0.1/32", "::1/128"]
trusted_proxy_hops = 1

[key_manager]
adapter = "local"

[key_manager.local]
private_key_path = "/etc/oidc-exchange/signing-key.pem"
algorithm = "ES384"
kid = "server-2"

[repository]
adapter = "dynamodb"

[repository.dynamodb]
table_name = "oidc-exchange"
region = "us-east-1"

[audit]
adapter = "stdout"
durability = "observe"

[rate_limit]
enabled = true
store = "in_process"
window = "1m"
per_ip = 60
per_ip_failures = 10
per_subject = 10
per_provider = 600
max_concurrent_requests = 256
max_entries = 10000

[telemetry]
enabled = true
exporter = "stdout"

[providers.google]
adapter = "oidc"
issuer = "https://accounts.google.com"
client_id = "${GOOGLE_CLIENT_ID}"
client_secret = "${GOOGLE_CLIENT_SECRET}"
scopes = ["openid", "email", "profile"]
# Origins Google's discovery document may name beyond the issuer's origin:
endpoint_origins = ["https://oauth2.googleapis.com", "https://www.googleapis.com"]
```

`endpoint_origins` pins which origins a provider's discovery document is allowed to name; each entry must be a bare `https://host[:port]`, and an unpinned origin logs a warning when discovered (see [Identity Providers](/guides/providers/)).

Bind to `127.0.0.1`. Use a reverse proxy such as nginx or Caddy to handle Transport Layer Security (TLS) for HTTPS connections.

## systemd service

```ini
# /etc/systemd/system/oidc-exchange.service

[Unit]
Description=oidc-exchange token service
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=oidc-exchange
Group=oidc-exchange
ExecStart=/usr/local/bin/oidc-exchange
WorkingDirectory=/etc/oidc-exchange
Restart=on-failure
RestartSec=5

# Environment
EnvironmentFile=/etc/oidc-exchange/env
Environment=OIDC_EXCHANGE_ENV=production

# Hardening
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadOnlyPaths=/etc/oidc-exchange
PrivateTmp=true

[Install]
WantedBy=multi-user.target
```

Create the environment file with secrets:

```bash
# /etc/oidc-exchange/env
GOOGLE_CLIENT_ID=your-client-id
GOOGLE_CLIENT_SECRET=your-client-secret
```

```bash
chmod 600 /etc/oidc-exchange/env
```

## Install and start

```bash
sudo cp target/release/oidc-exchange /usr/local/bin/
sudo useradd --system --no-create-home oidc-exchange
sudo systemctl daemon-reload
sudo systemctl enable --now oidc-exchange
```

## Reverse proxy (nginx)

```nginx
upstream oidc_exchange {
    server 127.0.0.1:8080;
}

server {
    listen 443 ssl;
    server_name auth.example.com;

    ssl_certificate /etc/ssl/certs/auth.example.com.pem;
    ssl_certificate_key /etc/ssl/private/auth.example.com.key;

    location / {
        proxy_pass http://oidc_exchange;
        proxy_set_header Host $host;
        # Replace inbound forwarding data. oidc-exchange selects trusted hops from the
        # right, so nginx supplies the peer it observed as the rightmost (and only) value.
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

## Trusted forwarding

Add the address nginx uses to connect to oidc-exchange to `server.trusted_proxies`. If `trusted_proxies` is empty while rate limiting is enabled, the service logs a startup warning. Direct clients still work, but behind nginx every user would share nginx's address and rate-limit budget.

When a request arrives from a trusted proxy, oidc-exchange reads `X-Forwarded-For` and picks the address `trusted_proxy_hops` entries from the right. Do not rely on `X-Real-IP` (the service ignores it), and have nginx overwrite `X-Forwarded-For` with `$remote_addr` instead of appending to a client-supplied header. Add one trusted hop and proxy CIDR for each extra proxy in the chain.

`/health`, discovery, and `/keys` have no per-address rate limits. `/token`, `/revoke`, and (when enabled) `/nonce`, `/authorize`, and `/callback` use both the request and failed-authentication budgets.

## Log management

With `audit.adapter = "stdout"`, oidc-exchange writes structured audit JSON to stdout. Systemd captures both audit events and service logs in the journal:

```bash
journalctl -u oidc-exchange -f
```

Forward journal entries to your central logging service. Structured JSON logs go to stdout by default (`telemetry.exporter = "stdout"` or `"none"`). The `otlp`, `xray`, and `prometheus` exporter values are accepted in configuration as placeholders, but currently fall back to stdout JSON logs with a warning.

## Specialized guides

For deployment-specific storage configurations, see:

- Use [Linux + PostgreSQL](/deployment/linux-postgres/) for relational storage with optional Valkey sessions.
- Use [Linux + SQLite](/deployment/linux-sqlite/) for local storage on one server.
