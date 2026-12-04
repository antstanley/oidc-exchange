---
title: ECS Fargate
description: Deploy oidc-exchange on ECS Fargate with ALB, DynamoDB, and ElastiCache Valkey using Terraform.
---

Run oidc-exchange on Amazon Elastic Container Service (ECS) with Fargate for automatic scaling. An Application Load Balancer (ALB) distributes requests. DynamoDB stores users, and ElastiCache Valkey stores refresh token sessions.

Infrastructure is managed with Terraform. A runnable example is in [`examples/ecs-fargate/`](https://github.com/antstanley/oidc-exchange/tree/main/examples/ecs-fargate).

## When to use this

- You need high availability with automatic scaling.
- You want to run containers without managing servers or Kubernetes.
- You want Valkey for session lookups and DynamoDB for persistent user records.
- You already use AWS.

## Architecture

```
                    ┌──────────────────┐
                    │       ALB        │
                    │ (TLS termination)│
                    └────────┬─────────┘
                             │
              ┌──────────────┼──────────────┐
              │              │              │
        ┌─────┴─────┐ ┌─────┴─────┐ ┌─────┴─────┐
        │  Fargate   │ │  Fargate   │ │  Fargate   │
        │  Task 1    │ │  Task 2    │ │  Task N    │
        └──┬─────┬───┘ └──┬─────┬───┘ └──┬─────┬───┘
           │     │         │     │         │     │
    ┌──────┴──┐  │  ┌──────┴──┐  │  ┌──────┴──┐  │
    │DynamoDB │  │  │DynamoDB │  │  │DynamoDB │  │
    │ (users) │  │  │ (users) │  │  │ (users) │  │
    └─────────┘  │  └─────────┘  │  └─────────┘  │
           ┌─────┴─────┐  ┌─────┴─────┐  ┌─────┴─────┐
           │ElastiCache │  │ElastiCache │  │ElastiCache │
           │  Valkey    │  │  Valkey    │  │  Valkey    │
           │(sessions)  │  │(sessions)  │  │(sessions)  │
           └────────────┘  └────────────┘  └────────────┘
```

All Fargate tasks share the same DynamoDB table and ElastiCache cluster.

## Infrastructure

| Resource | Purpose | Managed by |
|----------|---------|-----------|
| Virtual private cloud (VPC) | Network isolation across two availability zones, with public and private subnets | Terraform |
| ALB | Handle Transport Layer Security (TLS), check service health, and distribute traffic | Terraform |
| ECS Cluster + Service | Fargate task orchestration, auto-scaling (2-20 tasks) | Terraform |
| DynamoDB | User storage (on-demand billing, single-table design) | Terraform |
| ElastiCache Valkey | Session storage (single-node, in-VPC) | Terraform |
| AWS Key Management Service (KMS) | Sign JSON Web Tokens (JWTs) with ECC_NIST_P384 | Terraform |
| Amazon Simple Queue Service (SQS) | Queue audit events | Terraform |
| Amazon Elastic Container Registry (ECR) | Store container images | Terraform |
| Secrets Manager | Store OpenID Connect (OIDC) client secrets | Terraform |

## Prerequisites

- [Terraform](https://www.terraform.io/) 1.5+.
- The AWS command-line interface (CLI), configured with credentials.
- Docker (to build and push the container image).
- A Google OAuth client ID and secret (or another OIDC provider).
- An optional AWS Certificate Manager (ACM) certificate and its Amazon Resource Name (ARN) for HTTPS.

## Deployment

### 1. Configure Terraform variables

From the repository root:

```bash
cd examples/ecs-fargate/infra
cp terraform.tfvars.example terraform.tfvars
```

Edit `terraform.tfvars`:

```hcl
aws_region           = "us-east-1"
container_image      = "123456789012.dkr.ecr.us-east-1.amazonaws.com/oidc-exchange:latest"
google_client_id     = "your-google-client-id"
google_client_secret = "your-google-client-secret"
issuer_url           = "https://auth.example.com"
# certificate_arn    = "arn:aws:acm:us-east-1:123456789012:certificate/xxx"
```

In `container_image`, replace `123456789012` with your AWS account ID, and use the same region as `aws_region`.

### 2. Build and push the container image

Create the ECR repository first, because the image has to exist before the service starts. Then build and push, still from `examples/ecs-fargate/infra`. The tasks run on x86-64, so build for `linux/amd64` even on an ARM machine:

```bash
terraform init
terraform apply -target=aws_ecr_repository.main

ECR_URL=$(terraform output -raw ecr_repository_url)
docker build --pull --platform linux/amd64 -t "${ECR_URL}:latest" ..
aws ecr get-login-password --region us-east-1 | docker login --username AWS --password-stdin "${ECR_URL%%/*}"
docker push "${ECR_URL}:latest"
```

Replace `us-east-1` if you changed `aws_region`.

### 3. Deploy

```bash
terraform plan
terraform apply
```

Terraform creates the resources listed in the infrastructure table. It also creates network subnets, a network address translation (NAT) gateway, access roles, security groups, and scaling policies.

Because the ALB is the client-facing hop, the example sets `server.trusted_proxies` to the public subnets where the ALB runs and `trusted_proxy_hops = 1`. If you change the VPC's address ranges, update `trusted_proxies` to match. Without it, all clients behind the ALB share one rate-limit budget.

### 4. Verify

```bash
ALB_URL=$(terraform output -raw alb_url)
curl $ALB_URL/health
curl $ALB_URL/.well-known/openid-configuration
```

## Configuration

The TOML configuration at `examples/ecs-fargate/config/fargate.toml` uses environment variable placeholders. Keep `/token` and `/revoke` protected by the configured public budgets; `/health`, discovery, and JWKS remain available for health checks and key discovery and are not charged to authentication-failure budgets. Terraform injects the actual values via the ECS task definition:

```toml
[repository]
adapter = "dynamodb"

[repository.dynamodb]
table_name = "${DYNAMODB_TABLE_NAME}"

[session_repository]
adapter = "valkey"

[session_repository.valkey]
url = "${VALKEY_URL}"
key_prefix = "oidc:"
```

When `[session_repository]` is present, sessions use Valkey while users stay in DynamoDB. Remove the `[session_repository]` section to store everything in DynamoDB.

## Auto-scaling

Terraform adjusts the number of tasks to keep average processor (CPU) usage near a target:

- **Target**: 60% average CPU utilization.
- **Min tasks**: 2 (configurable via `desired_count`).
- **Max tasks**: 20 (configurable via `max_count`).
- **Scale-out cooldown**: 60 seconds.
- **Scale-in cooldown**: 300 seconds.

Modify `variables.tf` defaults or override in `terraform.tfvars` to tune scaling behavior.

## Security groups

| Resource | Inbound | Outbound |
|----------|---------|----------|
| ALB (`sg-alb`) | 80,443/tcp from 0.0.0.0/0 | 8080/tcp to `sg-task` |
| Fargate tasks (`sg-task`) | 8080/tcp from `sg-alb` | 443/tcp to 0.0.0.0/0 (OIDC providers, AWS APIs) |
| Fargate tasks (`sg-task`) | (none) | 6379/tcp to `sg-valkey` |
| ElastiCache (`sg-valkey`) | 6379/tcp from `sg-task` | (none) |

DynamoDB, KMS, SQS, and Secrets Manager are accessed via AWS service endpoints (HTTPS over port 443). For private networking, add VPC endpoints for these services.

## IAM roles

Terraform creates two Identity and Access Management (IAM) roles:

**Task execution role**, used by ECS to pull images, read secrets, and write logs:
- `ecr:GetAuthorizationToken`, `ecr:BatchGetImage`, `ecr:GetDownloadUrlForLayer`.
- `secretsmanager:GetSecretValue` (scoped to `oidc-exchange/*`).
- `logs:CreateLogStream`, `logs:PutLogEvents`.

**Task role**, used by the running container to access AWS services:
- DynamoDB: `GetItem`, `BatchGetItem`, `PutItem`, `UpdateItem`, `DeleteItem`, `BatchWriteItem`, `Query`, `Scan`.
- KMS: `Sign`, `GetPublicKey`.
- SQS: `SendMessage`.

ElastiCache Valkey access is controlled via security groups (VPC networking), not IAM.

## Cost optimization

- **Fargate Spot:** Add `capacity_provider_strategy` with `FARGATE_SPOT` in the ECS service for up to 70% savings.
- **ElastiCache:** The example uses a single `cache.t4g.micro` node. Use a replication group for high availability or ElastiCache Serverless for automatic scaling.
- **DynamoDB on-demand:** You do not need to plan capacity. For steady traffic, consider provisioned capacity.
- **ARM64:** Build for `linux/arm64` and set `runtime_platform` in the task definition for ~20% lower Fargate cost.

## Cleanup

```bash
terraform destroy
```

This removes the example's AWS resources, with two delays. Secrets Manager keeps the two Google secrets for 30 days, and deploying the example again within that time fails because their names are still taken. KMS deletes the signing key after a 30-day waiting period. To free the secret names sooner, see [Cleanup in the example's README](https://github.com/antstanley/oidc-exchange/blob/main/examples/ecs-fargate/README.md#cleanup).
