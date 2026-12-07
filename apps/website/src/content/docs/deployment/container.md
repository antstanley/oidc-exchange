---
title: Container Deployment
description: Deploy oidc-exchange with Docker, Docker Compose, and Kubernetes.
---

Run oidc-exchange as a long-lived container on a service such as Amazon Elastic Container Service (ECS), Amazon Elastic Kubernetes Service (EKS), or Cloud Run. The binary runs as an axum HTTP server when `AWS_LAMBDA_RUNTIME_API` is not set.

A runnable example is in [`examples/container/`](https://github.com/antstanley/oidc-exchange/tree/main/examples/container).

## Dockerfile

```dockerfile
FROM rust:1.100-slim AS builder
WORKDIR /app
RUN apt-get update && apt-get install -y pkg-config libssl-dev && rm -rf /var/lib/apt/lists/*
COPY . .
RUN cargo build --release --bin oidc-exchange

FROM debian:trixie-slim
RUN apt-get update && apt-get install -y ca-certificates curl && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/oidc-exchange /usr/local/bin/
COPY config/ /app/config/
WORKDIR /app
EXPOSE 8080
ENV OIDC_EXCHANGE_ENV=production
CMD ["oidc-exchange"]
```

The build needs `pkg-config` and `libssl-dev` because the HTTP client links the system OpenSSL. `WORKDIR /app` matters at runtime: the binary loads config from `config/` relative to its working directory, so the process must run in the directory that holds the copied `config/` tree. For a prebuilt image, the published `ghcr.io/antstanley/oidc-exchange` (pinned by digest) already sets `WORKDIR /app` and the binary, but it ships no configuration: mount or bake in a `config/` directory containing `default.toml`.

## Configuration

Create `config/production.toml`:

```toml
[server]
host = "0.0.0.0"
port = 8080
issuer = "https://auth.example.com"

[token]
audience = "https://api.example.com"

[key_manager]
adapter = "local"

[key_manager.local]
private_key_path = "/etc/secrets/signing-key.pem"
algorithm = "ES384"
kid = "prod-2"

[repository]
adapter = "dynamodb"

[repository.dynamodb]
table_name = "oidc-exchange"
region = "us-east-1"

[audit]
adapter = "stdout"
durability = "enforce"
emit_threshold = "info"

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

Behind an ingress or load balancer, set `server.trusted_proxies` to its addresses and `trusted_proxy_hops` to the number of proxies that add to `X-Forwarded-For`. Otherwise all clients share the proxy's address and its [rate limits](/guides/configuration/#trusted-proxies-and-rate-limiting), including the failed sign-in limit.

## Key management

Containers give you flexibility in key management:

- **Local keys**: mount a signing key file using a volume or Kubernetes secret. Set `adapter = "local"`, which supports P-384 (`ES384`, recommended) and Ed25519 (`EdDSA`). Use the KMS adapter if you need RSA signing.
- **AWS Key Management Service (KMS):** On ECS or EKS, use `adapter = "kms"`. Grant access through Identity and Access Management (IAM) task roles or service account roles.

## Docker Compose

```yaml
services:
  oidc-exchange:
    build: .
    ports:
      - "8080:8080"
    environment:
      OIDC_EXCHANGE_ENV: production
      GOOGLE_CLIENT_ID: ${GOOGLE_CLIENT_ID}
      GOOGLE_CLIENT_SECRET: ${GOOGLE_CLIENT_SECRET}
      AWS_REGION: us-east-1
    volumes:
      - ./keys:/etc/secrets:ro
    healthcheck:
      test: ["CMD", "curl", "-f", "http://localhost:8080/health"]
      interval: 30s
      timeout: 5s
      retries: 3

  floci:
    image: floci/floci
    ports:
      - "4566:4566"
```

## ECS Fargate

Build and push the image to Amazon Elastic Container Registry (ECR):

```bash
docker build -t oidc-exchange .
docker tag oidc-exchange:latest <account-id>.dkr.ecr.us-east-1.amazonaws.com/oidc-exchange:latest
aws ecr get-login-password --region us-east-1 | docker login --username AWS --password-stdin <account-id>.dkr.ecr.us-east-1.amazonaws.com
docker push <account-id>.dkr.ecr.us-east-1.amazonaws.com/oidc-exchange:latest
```

In your task definition, set the key configuration:

- Use `adapter = "kms"` with the key's Amazon Resource Name (ARN) and attach the appropriate IAM policy to the task role.
- Alternatively, inject a local signing key via AWS Secrets Manager into the container environment.

For ECS Fargate with automatic scaling and an Application Load Balancer (ALB), see the [ECS Fargate guide](/deployment/ecs-fargate/).

## Kubernetes

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: oidc-exchange
spec:
  replicas: 2
  selector:
    matchLabels:
      app: oidc-exchange
  template:
    metadata:
      labels:
        app: oidc-exchange
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        runAsGroup: 65532
        fsGroup: 65532
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: oidc-exchange
          image: your-registry/oidc-exchange@sha256:<pin-to-a-published-digest>
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: [ALL]
          ports:
            - containerPort: 8080
          env:
            - name: OIDC_EXCHANGE_ENV
              value: production
            - name: GOOGLE_CLIENT_ID
              valueFrom:
                secretKeyRef:
                  name: oidc-exchange-secrets
                  key: google-client-id
            - name: GOOGLE_CLIENT_SECRET
              valueFrom:
                secretKeyRef:
                  name: oidc-exchange-secrets
                  key: google-client-secret
          volumeMounts:
            - name: signing-key
              mountPath: /etc/secrets
              readOnly: true
            - name: tmp
              mountPath: /tmp
          livenessProbe:
            httpGet:
              path: /health
              port: 8080
            initialDelaySeconds: 5
            periodSeconds: 30
          readinessProbe:
            httpGet:
              path: /health
              port: 8080
            initialDelaySeconds: 2
            periodSeconds: 10
          resources:
            requests:
              cpu: 100m
              memory: 64Mi
            limits:
              cpu: 500m
              memory: 128Mi
      volumes:
        - name: signing-key
          secret:
            secretName: oidc-exchange-signing-key
            defaultMode: 0440
        - name: tmp
          emptyDir: {}
---
apiVersion: v1
kind: Service
metadata:
  name: oidc-exchange
spec:
  selector:
    app: oidc-exchange
  ports:
    - port: 80
      targetPort: 8080
  type: ClusterIP
```

## Scaling

All user and session data lives in the configured database, so you can scale container replicas horizontally without coordination. Each replica keeps its own in-memory provider JWKS cache (warmed on the first request per provider) and its own per-process rate-limit budgets. Use a load balancer, API gateway, or web application firewall (WAF) for global rate limits across replicas.
