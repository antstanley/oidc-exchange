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
| ECS Cluster + Service | Fargate task orchestration, auto-scaling (2-10 tasks) | Terraform |
| DynamoDB | User storage (on-demand billing, single-table design) | Terraform |
| ElastiCache Valkey | Session storage (a primary and one replica, in-VPC) | Terraform |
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
audience_url         = "https://api.example.com"
# certificate_arn    = "arn:aws:acm:us-east-1:123456789012:certificate/xxx"
```

In `container_image`, replace `123456789012` with your AWS account ID, and use the same region as `aws_region`. Set `audience_url` to the URL of your own API. The service puts it in the `aud` claim of the access tokens it issues, and your API should accept only tokens with that audience.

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

Terraform creates the resources listed in the infrastructure table. It also creates network subnets, a network address translation (NAT) gateway, access roles, security groups, scaling policies, and a CloudWatch log group.

The table has no secondary index, because the service queries none. A table created by an earlier version of this example has one, `GSI1`, and applying this version deletes it. That leaves the table's items in place and saves the cost of writing to the index. No version since 0.3.0 reads it, but keep it while any instance of 0.2.0 or earlier uses the table. To keep it, before you apply, add the `GSI1pk` and `GSI1sk` attributes and the `global_secondary_index` block back to `aws_dynamodb_table.main`, and add `dynamodb:Query` and the resource `"${aws_dynamodb_table.main.arn}/index/*"` back to the task role's DynamoDB statement, because those versions query the index.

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
[token]
audience = "${AUDIENCE_URL}"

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

`AUDIENCE_URL` comes from the `audience_url` variable. Without `[token].audience`, the service would use the default from the committed `config/default.toml`, `https://api.example.com`, which is a placeholder. Earlier versions of this example did that. If you deployed one of them, `terraform apply` now asks for `audience_url`. Set `https://api.example.com` to keep your access tokens unchanged, or your API's URL. The value takes effect only with an image built from the updated `fargate.toml`, and that image does not start under the old task definition, which does not set `AUDIENCE_URL`. So push the new image under a new tag, set `container_image` to it, and apply both changes together, as in [Upgrading an existing stack](https://github.com/antstanley/oidc-exchange/blob/main/examples/ecs-fargate/README.md#upgrading-an-existing-stack) in the example's README. A new audience applies to new sign-ins at once and to existing sessions from their next refresh. Access tokens issued before then keep the old one until they expire (`access_token_ttl`, 15 minutes by default), so your API has to accept both for that long.

## Auto-scaling

Terraform adjusts the number of tasks to keep average processor (CPU) usage near a target:

- **Target**: 60% average CPU utilization.
- **Min tasks**: 2 (configurable via `desired_count`).
- **Max tasks**: 10 (configurable via `max_count`).
- **Scale-out cooldown**: 60 seconds.
- **Scale-in cooldown**: 300 seconds.

Modify `variables.tf` defaults or override in `terraform.tfvars` to tune scaling behavior.

## Security groups

| Resource | Inbound | Outbound |
|----------|---------|----------|
| ALB (`oidc-exchange-alb-sg`) | 80,443/tcp from 0.0.0.0/0 | 8080/tcp to the task group |
| Fargate tasks (`oidc-exchange-task-sg`) | 8080/tcp from the ALB group | All traffic to 0.0.0.0/0 (OIDC providers, AWS APIs, Valkey) |
| ElastiCache (`oidc-exchange-valkey-sg`) | 6379/tcp from the task group | (none) |

The names start with `project_name`, which defaults to `oidc-exchange`. DynamoDB, KMS, SQS, and Secrets Manager are accessed via AWS service endpoints (HTTPS over port 443). For private networking, add VPC endpoints for these services. To restrict the tasks' outbound traffic, replace the `task_all` egress rule with 443/tcp to 0.0.0.0/0 and 6379/tcp to the Valkey group.

## IAM roles

Terraform creates two Identity and Access Management (IAM) roles:

**Task execution role**, used by ECS to pull images, read secrets, and write logs:
- The AWS managed policy `AmazonECSTaskExecutionRolePolicy`: `ecr:GetAuthorizationToken`, `ecr:BatchCheckLayerAvailability`, `ecr:GetDownloadUrlForLayer`, `ecr:BatchGetImage`, `logs:CreateLogStream` and `logs:PutLogEvents`, on all resources.
- `secretsmanager:GetSecretValue` on the two Google secrets only.
- `logs:CreateLogStream`, `logs:PutLogEvents` on the example's log group.

**Task role**, used by the running container to access AWS services:
- DynamoDB: `GetItem`, `BatchGetItem`, `PutItem`, `UpdateItem`, `DeleteItem`, `BatchWriteItem`, `Scan`, on the table.
- KMS: `Sign`, `GetPublicKey`, on the signing key.
- SQS: `SendMessage`, on the audit queue.

These are all the DynamoDB actions the service uses. Its transactions need no action of their own: AWS checks each item in a transaction against `GetItem`, `PutItem`, `UpdateItem` or `DeleteItem`. With Valkey storing sessions, the batch actions go unused, but keep them: if you remove `[session_repository]`, sessions move to DynamoDB, and the service then uses `dynamodb:Scan` and `dynamodb:BatchWriteItem` to end a session when an already-used refresh token is presented again. The service makes no `Query` and reads no index. Earlier versions of this example granted `dynamodb:Query` on the table's indexes too. No version since 0.3.0 uses it, so you can remove it from an existing policy.

ElastiCache Valkey access is controlled via security groups (VPC networking), not IAM.

## Cost optimization

- **Fargate Spot:** Add `capacity_provider_strategy` with `FARGATE_SPOT` in the ECS service for up to 70% savings.
- **ElastiCache:** The example runs a replication group of two `cache.t4g.micro` nodes, a primary and one replica, with automatic failover off. The service uses only the primary, and if the primary fails, sessions are unavailable until it recovers or you promote the replica. Set `num_cache_clusters = 1` to halve the cost, or `automatic_failover_enabled = true` for automatic failover. ElastiCache Serverless scales automatically.
- **DynamoDB on-demand:** You do not need to plan capacity. For steady traffic, consider provisioned capacity.
- **ARM64:** Build for `linux/arm64` and set `runtime_platform` in the task definition for ~20% lower Fargate cost.

## Cleanup

```bash
terraform destroy
```

This removes the example's AWS resources, with two delays. Secrets Manager keeps the two Google secrets for 30 days, and deploying the example again within that time fails because their names are still taken. KMS deletes the signing key after a 30-day waiting period. To free the secret names sooner, see [Cleanup in the example's README](https://github.com/antstanley/oidc-exchange/blob/main/examples/ecs-fargate/README.md#cleanup).
