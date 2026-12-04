# OIDC-Exchange AWS Lambda Example

Deploys oidc-exchange as an AWS Lambda function behind an API Gateway HTTP API, using `@oidc-exchange/lambda` and the AWS Serverless Application Model (SAM). `template.yaml` also creates a DynamoDB table for users and sessions, and an AWS Key Management Service (KMS) key that signs tokens.

To use the Serverless Framework instead, see [`../serverless`](../serverless).

## Prerequisites

- Node.js 24 or later
- The [AWS SAM CLI](https://docs.aws.amazon.com/serverless-application-model/latest/developerguide/install-sam-cli.html)
- AWS credentials for an account you can deploy to
- A Google OAuth client ID, if you want users to sign in. The service deploys and runs without one.

## Deploy

1. Install the packages. The options choose the native binary for Lambda instead of the one for your computer:

   ```bash
   npm install --os=linux --cpu=x64 --libc=glibc
   ```

2. Deploy, with your own client ID. Do not run `sam build` first, because it installs the packages again for your computer:

   ```bash
   sam deploy --stack-name oidc-exchange --resolve-s3 --capabilities CAPABILITY_IAM \
     --parameter-overrides GoogleClientId=your-id.apps.googleusercontent.com
   ```

3. Open the discovery document, using the `IssuerUrl` that the command prints:

   ```bash
   curl https://YOUR_API_ID.execute-api.us-east-1.amazonaws.com/auth/.well-known/openid-configuration
   ```

To use Arm functions, install with `--cpu=arm64` and set `Architectures: [arm64]` in `template.yaml`.

To sign users in, follow [the steps in the Serverless example](../serverless/README.md#sign-users-in). They are the same here.

## Other triggers

The handler also accepts events from API Gateway REST APIs, Lambda function URLs and Application Load Balancers. Set `ISSUER_URL` to the public URL of the service, including a REST API's stage if its URL has one. `basePath` in `handler.js` is the part of the path before `/token`, without the stage. Remove it if the service is at the root.

## Before production

- The Lambda package does not see client addresses, so the per-address limits under `[rate_limit]` have no effect. Limit requests in API Gateway or AWS WAF.
- `registration.mode = "open"` in `config.toml` lets anyone with a Google account register.
- Audit events are discarded. Set an adapter under `[audit]` to keep them.

## Remove

This deletes the table with all users and sessions, and schedules the signing key for deletion:

```bash
sam delete --stack-name oidc-exchange
```
