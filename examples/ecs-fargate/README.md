---
title: "ECS Fargate Example"
description: "Deploy oidc-exchange on AWS ECS Fargate with DynamoDB, ElastiCache Valkey, KMS, and SQS"
version: "0.1"
last_updated: 2026-03-26
---

# ECS Fargate Example

> **Tip:** Prebuilt Docker images are available at `ghcr.io/antstanley/oidc-exchange:latest`. See the [Docker guide](https://github.com/antstanley/oidc-exchange/blob/main/apps/website/src/content/docs/guides/docker.md) for details.

## Architecture

```
ALB (internet-facing)
  -> ECS Fargate (auto-scaling 2-10 tasks)
       -> DynamoDB (users / repository)
       -> ElastiCache Valkey (sessions)
       -> KMS (JWT signing, ECC_NIST_P384)
       -> SQS (audit events)
```

An Application Load Balancer receives traffic and forwards it to ECS Fargate
tasks running `oidc-exchange`. The service auto-scales based on CPU utilization.
DynamoDB stores user and token data, ElastiCache Valkey handles sessions, KMS
provides asymmetric signing keys for JWTs, and SQS captures audit events.

## Prerequisites

- Terraform 1.5+
- AWS CLI (configured with appropriate credentials)
- Docker
- cargo (to build oidc-exchange)
- A domain with an ACM certificate (or use the HTTP listener for testing)

## Quick Start

1. **Build the Docker image** (from the repository root):

   ```bash
   docker build -t oidc-exchange -f examples/ecs-fargate/Dockerfile .
   ```

2. **Create an ECR repository and push the image**:

   ```bash
   aws ecr get-login-password --region us-east-1 | docker login --username AWS --password-stdin 123456789012.dkr.ecr.us-east-1.amazonaws.com
   aws ecr create-repository --repository-name oidc-exchange --region us-east-1
   docker tag oidc-exchange:latest 123456789012.dkr.ecr.us-east-1.amazonaws.com/oidc-exchange:latest
   docker push 123456789012.dkr.ecr.us-east-1.amazonaws.com/oidc-exchange:latest
   ```

   Replace `123456789012` with your AWS account ID.

3. **Configure Terraform variables**:

   ```bash
   cd examples/ecs-fargate/infra
   cp terraform.tfvars.example terraform.tfvars
   ```

   Edit `terraform.tfvars` and fill in your values.

4. **Deploy the infrastructure**:

   ```bash
   terraform init && terraform plan && terraform apply
   ```

   Upgrading a stack that was deployed with the P-256 key? Follow
   [Upgrading an existing stack](#upgrading-an-existing-stack) instead.

5. **Test the deployment**:

   ```bash
   ALB_URL=$(terraform output -raw alb_url)
   curl -s "$ALB_URL/health"
   curl -s "$ALB_URL/.well-known/openid-configuration" | jq .
   ```

## Upgrading an existing stack

The signing key changed from P-256 to P-384. The key ARN reaches the task from
Terraform, but `algorithm` and `kid` come from `config/fargate.toml` inside the
image, so the image and the key must change in the same task definition. A task
that has one without the other starts and passes its health check, then fails
every request that signs a token.

1. Build the image from the updated `config/fargate.toml` and push it under a
   **new tag**, for example `oidc-exchange:p384`. Do not overwrite the tag the
   running tasks use: a task restarted before step 3 would pull the new
   configuration while the old key is still in place.
2. Set `container_image` in `terraform.tfvars` to the new tag.
3. Run `terraform apply`. It replaces the KMS key, then registers a task
   definition with the new image and the new key ARN, and ECS rolls the service.
4. Sign in again and check that the new access token's header carries
   `"alg":"ES384"` and `"kid":"prod-2"`.

This upgrade interrupts the service. Terraform schedules the old key for deletion
before it creates the new one, and a key pending deletion cannot sign. Tasks
still running the old task definition therefore fail sign-in and refresh requests
until ECS replaces them, which takes a few minutes. Once the new tasks serve
traffic, access tokens signed by the old key stop verifying, because `/keys`
lists only the new key. Refresh tokens are not signed, so clients recover by
refreshing. KMS deletes the old key after its 30-day waiting period.

This example replaces the key in one step. To change keys without an
interruption, create the new key beside the old one and follow
[Rotate signing keys](https://oidc-exchange.iamstan.dev/guides/key-rotation/).

## Cleanup

```bash
terraform destroy
```

This will remove all AWS resources created by this example.

## Further Reading

See [docs/integration/ecs-fargate.md](../../docs/integration/ecs-fargate.md) for a detailed explanation of this deployment pattern.
