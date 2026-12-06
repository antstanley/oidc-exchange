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
- A domain with an ACM certificate (or use the HTTP listener for testing)

## Quick Start

If you already run this example with the older P-256 key, follow
[Upgrading an existing stack](#upgrading-an-existing-stack) instead. Step 3 below would overwrite
the image tag your running tasks use.

From the repository root:

1. **Configure Terraform variables**:

   ```bash
   cd examples/ecs-fargate/infra
   cp terraform.tfvars.example terraform.tfvars
   ```

   Edit `terraform.tfvars` and fill in your values. In `container_image`, replace
   `123456789012` with your AWS account ID, and use the same region as `aws_region`.
   Set `audience_url` to the URL of your own API: it becomes the `aud` claim of the access
   tokens.

2. **Create the ECR repository**. The image has to exist before the service starts, so create
   only the repository first:

   ```bash
   terraform init
   terraform apply -target=aws_ecr_repository.main
   ```

   Terraform warns that resource targeting is in effect. That is expected here.

3. **Build and push the image**, still from `examples/ecs-fargate/infra`. The tasks run on
   x86-64, so build for `linux/amd64` even on an ARM machine such as an Apple Silicon Mac:

   ```bash
   ECR_URL=$(terraform output -raw ecr_repository_url)
   docker build --pull --platform linux/amd64 -t "${ECR_URL}:latest" ..
   aws ecr get-login-password --region us-east-1 | docker login --username AWS --password-stdin "${ECR_URL%%/*}"
   docker push "${ECR_URL}:latest"
   ```

   Replace `us-east-1` if you changed `aws_region`.

4. **Deploy the infrastructure**:

   ```bash
   terraform plan && terraform apply
   ```

5. **Test the deployment**:

   ```bash
   ALB_URL=$(terraform output -raw alb_url)
   curl -s "$ALB_URL/health"
   curl -s "$ALB_URL/.well-known/openid-configuration" | jq .
   ```

## Upgrading an existing stack

This example switched its signing key from P-256 to P-384. Terraform supplies the KMS key ARN to your ECS tasks, while `algorithm` and `kid` come from `config/fargate.toml` inside your Docker image. Both must change together in the same task definition. If a container runs with a mismatched config and key, it will still start and pass health checks, but every request that needs to sign a token will fail.

1. Build a new Docker image with the updated `config/fargate.toml` and push it under a **new tag** (for example, `oidc-exchange:p384`). Do not overwrite the tag currently used by running tasks—if ECS restarts a task before step 3, it would pull the new config while the old P-256 key is still active. Use the commands in step 3 of the [Quick Start](#quick-start), with `:p384` in place of `:latest`.
2. Update `container_image` in `terraform.tfvars` to the new tag.
3. Run `terraform apply`. Terraform replaces the KMS key, registers a new task definition pointing to the new image and new key ARN, and rolls out the ECS service.
4. Sign in again and check that the new access token's header contains `"alg":"ES384"` and `"kid":"prod-2"`.

**What to expect during the upgrade:**

- **Temporary downtime for sign-in and refresh (a few minutes):** Terraform schedules the old KMS key for deletion before creating the new one, and AWS does not allow a key pending deletion to sign tokens. Tasks still running the old task definition will fail sign-in and refresh requests until ECS finishes replacing them.
- **Old access tokens stop verifying:** Once the new tasks handle traffic, `/keys` lists only the new key, so access tokens signed by the old key stop verifying. Refresh tokens are not signed, so a client that refreshes once the new tasks are serving receives a new access token without the user signing in again.
- **Some users may have to sign in again:** While signing is failing, versions up to 0.7.0 still retire the refresh token a client sends. That client is left without a valid refresh token, and its session can end. Sessions that do not refresh during the swap are unaffected.
- **Old key deletion:** KMS permanently deletes the old key after its 30-day waiting period.

This example replaces the key in a single step and accepts that downtime. To rotate keys without interruption, create the new key alongside the old one and follow [Rotate signing keys](https://oidc-exchange.iamstan.dev/guides/key-rotation/).

Two later changes also reach an existing stack:

- **`audience_url`:** a new variable, and `terraform apply` asks for it. Earlier versions issued
  access tokens with the placeholder audience `https://api.example.com`. Set that to keep your
  tokens unchanged, or set your API's URL: new sign-ins get it at once and existing sessions at
  their next refresh, so your API has to accept both until the older access tokens expire (15
  minutes by default). The config in your image and the task definition must change together: a
  container with the new `config/fargate.toml` and the old task definition fails at startup,
  because `AUDIENCE_URL` is not set, and the old image ignores `audience_url`. So follow steps 1
  to 3 of this section: push the new image under a new tag, set `container_image` to that tag,
  and run `terraform apply`. Do not overwrite the tag that your running tasks use.
- **The table's index:** earlier versions gave the DynamoDB table a global secondary index,
  `GSI1`. No version since 0.3.0 reads it, so this version no longer defines it, and
  `terraform apply` deletes it. The items stay, and writes get cheaper. Keep the index while any
  instance of 0.2.0 or earlier uses the table. To keep it, before you apply, add the `GSI1pk` and
  `GSI1sk` attributes and the `global_secondary_index` block back to `aws_dynamodb_table.main` in
  `infra/main.tf`, and add `dynamodb:Query` and the resource
  `"${aws_dynamodb_table.main.arn}/index/*"` back to the task role's DynamoDB statement.

## Cleanup

```bash
terraform destroy
```

This removes the example's AWS resources, with two delays:

- **Secrets:** Secrets Manager keeps the two Google secrets for 30 days. Deploying the example again within that time fails because their names are still taken. To free the names now, run `aws secretsmanager delete-secret --region us-east-1 --force-delete-without-recovery --secret-id <name>` for `oidc-exchange/google-client-id` and `oidc-exchange/google-client-secret`. Use the region you deployed to: in any other region, the command can succeed without deleting anything.
- **Signing key:** KMS deletes the key after a 30-day waiting period.

## Further Reading

See the [ECS Fargate deployment guide](https://oidc-exchange.iamstan.dev/deployment/ecs-fargate/) for a detailed explanation of this deployment pattern.
