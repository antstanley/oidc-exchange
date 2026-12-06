---
title: AWS Lambda
description: Deploy oidc-exchange as a serverless Lambda function with DynamoDB and KMS.
---

Use this deployment to run oidc-exchange on AWS Lambda. At startup, the service selects Lambda mode if `AWS_LAMBDA_RUNTIME_API` is set.

A runnable example is in [`examples/aws-web/`](https://github.com/antstanley/oidc-exchange/tree/main/examples/aws-web).

## Infrastructure

An AWS Cloud Development Kit (CDK) example is in `examples/aws-web/infra/`. The key resources are:

| Resource | Purpose |
|----------|---------|
| DynamoDB table | User and session storage (single-table design, on-demand billing) |
| KMS key (ECC_NIST_P384) | JWT signing (keys never leave KMS) |
| Amazon Simple Queue Service (SQS) queue | Store audit events (optional) |
| Lambda function (`provided.al2023`) | The oidc-exchange binary |
| API Gateway HTTP API | Routes traffic to Lambda |

## Step-by-step

These steps deploy the service with the AWS Command Line Interface (CLI). Run them in one shell session from the repository root, because later steps use variables set by earlier ones. To deploy with CDK instead, follow the [`examples/aws-web` README](https://github.com/antstanley/oidc-exchange/tree/main/examples/aws-web#readme).

You need the AWS CLI with a default region set, a Rust toolchain, and [`cargo-lambda`](https://www.cargo-lambda.info/guide/installation.html).

Turn off the AWS CLI's pager for this session. Otherwise a long response opens in a pager, which swallows the commands you pasted after it:

```bash
export AWS_PAGER=""
```

**1. Build the binary**

```bash
cargo lambda build --release --arm64
```

This produces `target/lambda/oidc-exchange/bootstrap` for the `provided.al2023` Lambda runtime. The build must match the function's architecture. These steps create an `arm64` function, so keep the `--arm64` flag even on an x86-64 machine. For an x86-64 function, use `--x86-64` here and `--architectures x86_64` in step 8.

**2. Create the DynamoDB table**

The table uses a single-table design with a partition key (`pk`) and a sort key (`sk`), and needs no secondary index. The key attributes are lowercase `pk`/`sk`. These names are case-sensitive and must match exactly. See `schemas/dynamodb/table-design.json` for the full schema.

```bash
aws dynamodb create-table \
  --table-name oidc-exchange \
  --attribute-definitions \
    AttributeName=pk,AttributeType=S \
    AttributeName=sk,AttributeType=S \
  --key-schema \
    AttributeName=pk,KeyType=HASH \
    AttributeName=sk,KeyType=RANGE \
  --billing-mode PAY_PER_REQUEST

aws dynamodb wait table-exists --table-name oidc-exchange

# Let DynamoDB delete expired sessions
aws dynamodb update-time-to-live \
  --table-name oidc-exchange \
  --time-to-live-specification 'Enabled=true,AttributeName=ttl'
```

Tables created from earlier versions of this guide also have a global secondary index, `GSI1`. You don't need to change such a table. No version since 0.3.0 reads the index, and this version no longer writes its key attributes, so new items stay out of it. Items written by earlier versions are still in it until they expire, and each deletion of one costs an index write. Deleting the index is optional and saves those writes and the index's storage. Keep it while any instance of 0.2.0 or earlier uses the table:

```bash
aws dynamodb update-table \
  --table-name oidc-exchange \
  --global-secondary-index-updates '[{"Delete": {"IndexName": "GSI1"}}]'
```

**3. Create the signing key, audit queue, and client secret**

```bash
KMS_KEY_ARN=$(aws kms create-key \
  --key-spec ECC_NIST_P384 \
  --key-usage SIGN_VERIFY \
  --description "oidc-exchange JWT signing key" \
  --query KeyMetadata.Arn --output text)

AUDIT_QUEUE_URL=$(aws sqs create-queue \
  --queue-name oidc-exchange-audit \
  --attributes MessageRetentionPeriod=1209600 \
  --query QueueUrl --output text)

AUDIT_QUEUE_ARN=$(aws sqs get-queue-attributes \
  --queue-url "$AUDIT_QUEUE_URL" \
  --attribute-names QueueArn \
  --query Attributes.QueueArn --output text)

GOOGLE_SECRET_ARN=$(aws secretsmanager create-secret \
  --name oidc-exchange/google-client-secret \
  --secret-string "your-client-secret" \
  --query ARN --output text)
```

The queue keeps unread audit events for 14 days, the longest SQS allows. The default is 4 days.

**4. Create the execution role**

```bash
cat > trust-policy.json <<'EOF'
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": { "Service": "lambda.amazonaws.com" },
      "Action": "sts:AssumeRole"
    }
  ]
}
EOF

ROLE_ARN=$(aws iam create-role \
  --role-name oidc-exchange-role \
  --assume-role-policy-document file://trust-policy.json \
  --query Role.Arn --output text)

# Allow the function to write its logs to CloudWatch
aws iam attach-role-policy \
  --role-name oidc-exchange-role \
  --policy-arn arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole
```

Then attach the [permissions the service needs](#iam-permissions):

```bash
TABLE_ARN=$(aws dynamodb describe-table \
  --table-name oidc-exchange \
  --query Table.TableArn --output text)

cat > permissions.json <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "dynamodb:GetItem",
        "dynamodb:BatchGetItem",
        "dynamodb:PutItem",
        "dynamodb:UpdateItem",
        "dynamodb:DeleteItem",
        "dynamodb:BatchWriteItem",
        "dynamodb:Scan"
      ],
      "Resource": "$TABLE_ARN"
    },
    {
      "Effect": "Allow",
      "Action": ["kms:Sign", "kms:GetPublicKey"],
      "Resource": "$KMS_KEY_ARN"
    },
    {
      "Effect": "Allow",
      "Action": "sqs:SendMessage",
      "Resource": "$AUDIT_QUEUE_ARN"
    },
    {
      "Effect": "Allow",
      "Action": "secretsmanager:GetSecretValue",
      "Resource": "$GOOGLE_SECRET_ARN"
    }
  ]
}
EOF

aws iam put-role-policy \
  --role-name oidc-exchange-role \
  --policy-name oidc-exchange \
  --policy-document file://permissions.json
```

**5. Create the HTTP API**

Create the API before the function, because the service needs its public URL as the token issuer.

```bash
API_ID=$(aws apigatewayv2 create-api \
  --name oidc-exchange \
  --protocol-type HTTP \
  --query ApiId --output text)

API_ENDPOINT=$(aws apigatewayv2 get-api \
  --api-id "$API_ID" \
  --query ApiEndpoint --output text)

ISSUER_URL="$API_ENDPOINT/auth"
```

If you serve the API from a custom domain, set `ISSUER_URL` to that address instead, for example `https://auth.example.com/auth`.

**6. Configure**

Create `config/lambda.toml`:

```toml
[server]
issuer = "${ISSUER_URL}"
# API Gateway forwards the full path, so strip the prefix before routing.
base_path = "/auth"

[token]
# The `aud` claim in access tokens. Set it to the API that will accept them.
audience = "https://api.example.com"

[key_manager]
adapter = "kms"

[key_manager.kms]
key_id = "${KMS_KEY_ARN}"
algorithm = "ES384"
kid = "prod-2"

[repository]
adapter = "dynamodb"

[repository.dynamodb]
table_name = "oidc-exchange"

[audit]
adapter = "sqs"
durability = "enforce"
emit_threshold = "info"

[audit.sqs]
queue_url = "${AUDIT_QUEUE_URL}"

[rate_limit]
enabled = true
store = "in_process"
window = "1m"
per_ip = 60
per_ip_failures = 10
per_subject = 10
per_provider = 600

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

`rate_limit.store = "in_process"` holds budgets per Lambda execution environment, not shared across them. Under concurrency the effective limit is roughly N times the configured value, where N is the number of warm execution environments serving traffic. The limits per address use the source address that AWS reports, so if CloudFront or your application's backend calls the function, all its users share one address. See [Trusted proxies and rate limiting](/guides/configuration/#trusted-proxies-and-rate-limiting).

**7. Package the function**

The package holds the binary, the configuration file, and a startup script:

```
deploy/
├── bootstrap          # startup script that Lambda runs
├── oidc-exchange      # the binary from step 1
└── config/
    └── lambda.toml
```

Do not put `GOOGLE_CLIENT_SECRET` (or any secret) in the function's environment variables: it would be stored in the function configuration and returned by every `GetFunctionConfiguration` call. The startup script reads it from Secrets Manager at each cold start instead, and passes it only to the service process. The service then resolves the `${GOOGLE_CLIENT_SECRET}` placeholder in `config/lambda.toml`.

```bash
mkdir -p deploy/config
cp target/lambda/oidc-exchange/bootstrap deploy/oidc-exchange
cp config/lambda.toml deploy/config/

cat > deploy/bootstrap <<'EOF'
#!/bin/sh
set -eu

response=$(curl --silent --show-error --fail --max-time 5 \
  --aws-sigv4 "aws:amz:$AWS_REGION:secretsmanager" \
  --user "$AWS_ACCESS_KEY_ID:$AWS_SECRET_ACCESS_KEY" \
  --header "X-Amz-Security-Token: $AWS_SESSION_TOKEN" \
  --header "X-Amz-Target: secretsmanager.GetSecretValue" \
  --header "Content-Type: application/x-amz-json-1.1" \
  --data "{\"SecretId\":\"$GOOGLE_SECRET_ARN\"}" \
  "https://secretsmanager.$AWS_REGION.amazonaws.com/")

# Take the SecretString value out of the JSON response.
case $response in
  *'"SecretString":"'*) ;;
  *) echo "the Secrets Manager response has no SecretString" >&2; exit 1 ;;
esac
secret=${response#*'"SecretString":"'}
secret=${secret%%'"'*}

# A backslash means the value was escaped in the JSON, so it is not plain text.
case $secret in
  *\\*) echo "the secret must be plain text without quotes, backslashes or line breaks" >&2; exit 1 ;;
esac
export GOOGLE_CLIENT_SECRET="$secret"

cd "$LAMBDA_TASK_ROOT"
exec ./oidc-exchange
EOF
chmod +x deploy/bootstrap

(cd deploy && zip -r ../oidc-exchange.zip .)
```

The script expects the secret to be stored as plain text, as in step 3, with no double quotes, backslashes or line breaks. It stops with an error if the secret is stored as key/value pairs, which is what the Secrets Manager console does by default. `provided.al2023` includes the `curl` it uses. Lambda does not support `AWS_LAMBDA_EXEC_WRAPPER` scripts on this runtime, so the startup script has to be `bootstrap` itself.

**8. Create the Lambda function**

`OIDC_EXCHANGE_ENV=lambda` selects `config/lambda.toml`.

```bash
FUNCTION_ARN=$(aws lambda create-function \
  --function-name oidc-exchange \
  --runtime provided.al2023 \
  --handler bootstrap \
  --architectures arm64 \
  --zip-file fileb://oidc-exchange.zip \
  --role "$ROLE_ARN" \
  --memory-size 256 \
  --timeout 29 \
  --environment "Variables={OIDC_EXCHANGE_ENV=lambda,ISSUER_URL=$ISSUER_URL,GOOGLE_CLIENT_ID=your-client-id,GOOGLE_SECRET_ARN=$GOOGLE_SECRET_ARN,KMS_KEY_ARN=$KMS_KEY_ARN,AUDIT_QUEUE_URL=$AUDIT_QUEUE_URL}" \
  --query FunctionArn --output text)

aws lambda wait function-active-v2 --function-name oidc-exchange
```

If AWS answers that the role cannot be assumed by Lambda, wait a few seconds and run the command again. A new role takes a moment to become usable.

**9. Route the API to the function**

```bash
INTEGRATION_ID=$(aws apigatewayv2 create-integration \
  --api-id "$API_ID" \
  --integration-type AWS_PROXY \
  --integration-uri "$FUNCTION_ARN" \
  --payload-format-version 2.0 \
  --query IntegrationId --output text)

aws apigatewayv2 create-route \
  --api-id "$API_ID" \
  --route-key 'ANY /auth/{proxy+}' \
  --target "integrations/$INTEGRATION_ID"

aws apigatewayv2 create-stage \
  --api-id "$API_ID" \
  --stage-name '$default' \
  --auto-deploy

# Allow this API to invoke the function
REGION=$(echo "$FUNCTION_ARN" | cut -d: -f4)
ACCOUNT_ID=$(echo "$FUNCTION_ARN" | cut -d: -f5)

aws lambda add-permission \
  --function-name oidc-exchange \
  --statement-id api-gateway \
  --action lambda:InvokeFunction \
  --principal apigateway.amazonaws.com \
  --source-arn "arn:aws:execute-api:${REGION}:${ACCOUNT_ID}:${API_ID}/*"
```

**10. Check the deployment**

```bash
curl "$API_ENDPOINT/auth/health"
curl "$API_ENDPOINT/auth/keys"
```

The second command returns the public half of the KMS key with `"kid":"prod-2"`. If either call fails, read the function's log with `aws logs tail /aws/lambda/oidc-exchange`.

## Update the deployment

After you change `config/lambda.toml`, repeat step 7 to rebuild the package. For a new version of the service, repeat step 1 first. Then upload the package:

```bash
aws lambda update-function-code \
  --function-name oidc-exchange \
  --zip-file fileb://oidc-exchange.zip
```

## IAM permissions

Step 4 grants the Lambda execution role these Identity and Access Management (IAM) permissions:

| Actions | Resource | Used for |
|---------|----------|----------|
| `dynamodb:GetItem`, `BatchGetItem`, `PutItem`, `UpdateItem`, `DeleteItem`, `BatchWriteItem`, `Scan` | The table | Users and sessions |
| `kms:Sign`, `kms:GetPublicKey` | The signing key | Signing tokens and publishing the public key |
| `sqs:SendMessage` | The audit queue | Audit events, if you use a queue |
| `secretsmanager:GetSecretValue` | The client secret | Reading the secret at cold start |

Do not leave out `dynamodb:Scan` or `dynamodb:BatchWriteItem`. The service uses `BatchWriteItem` to end all of a user's sessions, for example when the user is suspended or deleted; without it, that request fails and the sessions stay active. It uses `Scan` to list users, to count active sessions, to recount the user counts and to sweep expired items.

These are all the DynamoDB actions the service uses. Its transactions need no action of their own: AWS checks each item in a transaction against `GetItem`, `PutItem`, `UpdateItem` or `DeleteItem`. The service makes no `Query` and reads no index, so it needs neither `dynamodb:Query` nor any `index/*` resource. Earlier versions of this guide granted `dynamodb:Query` on the `GSI1` index too. No version since 0.3.0 uses it, so you can remove it from an existing policy.

## Cold start considerations

A cold start occurs when Lambda initializes a new function instance. The `provided.al2023` runtime with a Rust binary typically starts in 50 to 150 milliseconds. The startup script's Secrets Manager call adds to that on each cold start. KMS signing adds about 20 milliseconds per request. To reduce startup delays:

- Use ARM64 (`arm64` architecture) for lower cost and comparable performance.
- Set memory to 256 MB or higher; Lambda allocates CPU proportionally to memory.
- Use provisioned concurrency if sub-100ms p99 latency is required.
