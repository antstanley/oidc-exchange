# AWS Lambda + oidc-exchange

Deploys oidc-exchange as an AWS Lambda function using `@oidc-exchange/lambda`.

The handler automatically detects the event source — API Gateway v1, API Gateway v2 (HTTP API), Lambda Function URL, or ALB — and translates the event into an HTTP request.

## Setup

```bash
mkdir -p keys
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -pkeyopt ec_param_enc:named_curve -out keys/signing.pem
cp ../config.toml config.toml
pnpm install
pnpm build
```

The Lambda handler reads `./config.toml` from inside the deployed package. In your copied `config.toml`, set `private_key_path = "./keys/signing.pem"` so the function loads the bundled key, and include both `config.toml` and the `keys/` folder when deploying.

## Deploy

Use your preferred deployment tool (SAM, CDK, Serverless Framework, Terraform) to deploy `handler.handler` as a Lambda function with Node.js 24 runtime.

### SAM template example

```yaml
Resources:
  OidcExchangeFunction:
    Type: AWS::Serverless::Function
    Properties:
      Handler: handler.handler
      Runtime: nodejs24.x
      CodeUri: .
      Events:
        Auth:
          Type: HttpApi
          Properties:
            Path: /auth/{proxy+}
            Method: ANY
```

### Function URL

No API Gateway needed — attach a Function URL directly to the Lambda function. Set `basePath: ""` in the handler options since Function URLs don't add a path prefix.
