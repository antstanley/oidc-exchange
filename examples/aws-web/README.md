# AWS Web Example

A reference example that deploys **oidc-exchange** on AWS behind an HTTP API Gateway, with a SvelteKit demo app that uses Google Sign-In to demonstrate the full OIDC token exchange flow.

## Architecture

```
Browser
  |
  v
API Gateway (HTTP API)
  |
  +-- /auth/{proxy+}  -->  Auth Lambda (oidc-exchange, Rust)
  |                            |
  |                            +-- DynamoDB (sessions, clients, tokens)
  |                            +-- KMS (ECDSA P-384 signing key)
  |                            +-- SQS (audit events)
  |
  +-- /{proxy+}       -->  Demo App Lambda (SvelteKit, Node.js)
  +-- $default        -->  Demo App Lambda
```

## Prerequisites

- **AWS CLI** configured with credentials (`aws configure`)
- **AWS CDK CLI** (`npm install -g aws-cdk`)
- **Node.js 24+**
- **Rust** toolchain with `cargo-lambda` (`cargo install cargo-lambda`)
- **Google Cloud project** with OAuth 2.0 credentials (see below)

## Google OAuth Setup

1. Go to the [Google Cloud Console](https://console.cloud.google.com/)
2. Create a new project (or select an existing one)
3. Navigate to **APIs & Services > Credentials**
4. Click **Create Credentials > OAuth 2.0 Client ID**
5. Select **Web application** as the application type
6. Under **Authorized JavaScript origins**, add the API Gateway URL (available after first deploy)
7. Note the **Client ID** and **Client Secret**

For the first deploy you can use placeholder values and update the origins after you have the API Gateway URL.

## Build the Auth Service

From the repository root, compile the oidc-exchange binary for Lambda:

```bash
cargo lambda build --release
```

Copy the bootstrap binary into the example directory:

```bash
cp target/lambda/oidc-exchange/bootstrap examples/aws-web/bootstrap/
```

## Build the Demo App

```bash
cd examples/aws-web/demo-app
npm install
bash bundle.sh
```

This produces a `dist/svelteKit/` directory containing the server-side rendered SvelteKit app ready for Lambda deployment.

## Deploy

```bash
cd examples/aws-web/infra
npm install
npx cdk deploy \
  -c googleClientId=YOUR_GOOGLE_CLIENT_ID \
  -c googleClientSecret=YOUR_GOOGLE_CLIENT_SECRET
```

After deployment, CDK outputs the API Gateway URL. Update your Google OAuth 2.0 client's authorized JavaScript origins to include this URL.

### Upgrading a stack deployed with the P-256 key

Earlier versions of this example signed with a P-256 KMS key. CloudFormation cannot change the curve of an existing key, so the stack now declares a new key (`SigningKeyP384`, alias `oidc-exchange-example-p384`). Rebuild the auth service, then run `npx cdk deploy` as above. One deploy does the following:

1. Creates the P-384 key and its alias.
2. Points the auth Lambda at the new key and grants it `kms:Sign` and `kms:GetPublicKey`.
3. Removes the old alias and schedules the old P-256 key for deletion. The key's removal policy is `DESTROY`, so KMS deletes it after the 30-day waiting period. Until then you can cancel the deletion in the KMS console.

Sign-in and refresh can fail briefly during the deploy, because the role's KMS permission moves to the new key before the Lambda does. Access tokens signed by the old key stop verifying as soon as the Lambda switches keys, because `/auth/keys` then lists only the new key. Refresh tokens are not signed, so signed-in users get a new access token on their next refresh. The service must run with `algorithm = "ES384"` and the new `kid` from `config/oidc-exchange.toml`; with the old `ES256` setting every signing request fails.

This example swaps the key in one step and accepts that interruption. To change keys without one, see [Rotate signing keys](https://oidc-exchange.iamstan.dev/guides/key-rotation/).

## Test

1. Open the **ApiUrl** from the CDK stack outputs in your browser
2. Click the **Sign in with Google** button
3. Complete the Google authentication flow
4. On success, you are redirected to the `/authenticated` page showing your token claims
5. Click **Sign Out** to clear session cookies

## Cleanup

```bash
cd examples/aws-web/infra
npx cdk destroy
```

This removes all AWS resources created by the stack (DynamoDB table, KMS key, Lambdas, API Gateway, SQS audit queue).

## Local Development

To run the example locally without deploying to AWS:

1. Start oidc-exchange locally (see the main project README for configuration)
2. Run the SvelteKit dev server:

```bash
cd examples/aws-web/demo-app
npm install
AUTH_ENDPOINT=http://localhost:8080/auth npm run dev
```

3. Set `PUBLIC_GOOGLE_CLIENT_ID` in your environment or in a `.env` file
4. Open `http://localhost:5173` in your browser

Note: For local development, update your Google OAuth client's authorized JavaScript origins to include `http://localhost:5173`.
