# OIDC-Exchange Serverless Framework Example

Deploys oidc-exchange as an AWS Lambda function behind an API Gateway HTTP API. `serverless.yml` also creates a DynamoDB table for users and sessions, and an AWS Key Management Service (KMS) key that signs tokens.

## Prerequisites

- Node.js 24 or later
- AWS credentials for an account you can deploy to
- A Google OAuth client ID, if you want users to sign in. The service deploys and runs without one.

## Deploy

1. Install the packages. The options choose the native binary for Lambda instead of the one for your computer:

   ```bash
   npm install --os=linux --cpu=x64 --libc=glibc
   ```

2. Deploy, with your own client ID:

   ```bash
   GOOGLE_CLIENT_ID=your-id.apps.googleusercontent.com npx osls@4 deploy
   ```

   [osls](https://github.com/oss-serverless/osls) is an open-source continuation of Serverless Framework v3, and it needs no account. Serverless Framework v4 needs an account or a licence key, and this example has not been tested with it.

3. Open the discovery document at the URL the command prints, for example:

   ```bash
   curl https://YOUR_API_ID.execute-api.us-east-1.amazonaws.com/auth/.well-known/openid-configuration
   ```

To use Arm functions, install with `--cpu=arm64` and set `architecture: arm64` in `serverless.yml`.

## Upgrading an existing stack

Earlier versions of `serverless.yml` gave the table a global secondary index, `GSI1`, and granted `dynamodb:Query` on it. No version of the service since 0.3.0 reads the index, so this version defines neither. Running `npx osls@4 deploy` on a stack that was created from an earlier version deletes the index. The table and its items stay, and the service keeps working while the index is deleted.

## Sign users in

1. Request a nonce with `POST /auth/nonce`.
2. Pass it to [Google's sign-in button](https://developers.google.com/identity/gsi/web/guides/display-button) with your client ID. Google returns an ID token that contains the nonce.
3. Exchange the ID token for an access token and a refresh token:

   ```bash
   curl https://YOUR_API_ID.execute-api.us-east-1.amazonaws.com/auth/token \
     -d grant_type=id_token \
     -d provider=google \
     -d id_token=THE_GOOGLE_ID_TOKEN
   ```

This needs no client secret. [`examples/aws-web`](../../aws-web) has a web page that does the same. For other providers, see [Identity Providers](https://oidc-exchange.iamstan.dev/guides/providers/).

## Before production

- Each running copy of the function counts requests separately for the limits under `[rate_limit]`. Also limit requests in API Gateway or AWS WAF.
- `registration.mode = "open"` in `config.toml` lets anyone with a Google account register.
- Audit events are discarded. Set an adapter under `[audit]` to keep them.

## Remove

This deletes the table with all users and sessions, and schedules the signing key for deletion:

```bash
npx osls@4 remove
```
