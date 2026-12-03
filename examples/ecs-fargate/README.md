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

   If you are upgrading an existing stack that uses the older P-256 key, follow
   [Upgrading an existing stack](#upgrading-an-existing-stack) instead.

5. **Test the deployment**:

   ```bash
   ALB_URL=$(terraform output -raw alb_url)
   curl -s "$ALB_URL/health"
   curl -s "$ALB_URL/.well-known/openid-configuration" | jq .
   ```

## Upgrading an existing stack

This example switched its signing key from P-256 to P-384. Terraform supplies the KMS key ARN to your ECS tasks, while `algorithm` and `kid` come from `config/fargate.toml` inside your Docker image. Both must change together in the same task definition. If a container runs with a mismatched config and key, it will still start and pass health checks, but every request that needs to sign a token will fail.

1. Build a new Docker image with the updated `config/fargate.toml` and push it under a **new tag** (for example, `oidc-exchange:p384`). Do not overwrite the tag currently used by running tasks—if ECS restarts a task before step 3, it would pull the new config while the old P-256 key is still active.
2. Update `container_image` in `terraform.tfvars` to the new tag.
3. Run `terraform apply`. Terraform replaces the KMS key, registers a new task definition pointing to the new image and new key ARN, and rolls out the ECS service.
4. Sign in again and check that the new access token's header contains `"alg":"ES384"` and `"kid":"prod-2"`.

**What to expect during the upgrade:**

- **Temporary downtime for sign-in and refresh (a few minutes):** Terraform schedules the old KMS key for deletion before creating the new one, and AWS does not allow a key pending deletion to sign tokens. Tasks still running the old task definition will fail sign-in and refresh requests until ECS finishes replacing them.
- **Old access tokens stop verifying:** Once the new tasks handle traffic, `/keys` lists only the new key, so access tokens signed by the old key stop verifying. Refresh tokens are not signed, so a client that refreshes once the new tasks are serving receives a new access token without the user signing in again.
- **Some users may have to sign in again:** The service retires the old refresh token before it signs the new access token. A client that tries to refresh while signing is failing can be left with a retired refresh token, and its session then ends. Sessions that do not refresh during the swap are unaffected.
- **Old key deletion:** KMS permanently deletes the old key after its 30-day waiting period.

This example replaces the key in a single step and accepts that downtime. To rotate keys without interruption, create the new key alongside the old one and follow [Rotate signing keys](https://oidc-exchange.iamstan.dev/guides/key-rotation/).

## Cleanup

```bash
terraform destroy
```

This will remove all AWS resources created by this example.

## Further Reading

See [docs/integration/ecs-fargate.md](../../docs/integration/ecs-fargate.md) for a detailed explanation of this deployment pattern.
