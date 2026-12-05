---
"@oidc-exchange/node": patch
---

Revoke or narrow a session before the client has opened it

Approving an OAuth client returns a `session_id`, but the session only starts when the client redeems its authorization code at `/token`, within `oauth21.auth_code_ttl` (60 seconds by default). Until then, requests to end or restrict that session did nothing, and the client could still redeem the code with all the approved scopes:

- `DELETE /internal/users/{id}/sessions/{sessionId}` returned `404`. It now cancels the code and returns `204`, and the client gets `invalid_grant`.
- `DELETE /internal/users/{id}/sessions` skipped the code. It now cancels all of the user's unredeemed codes and counts each one in `sessions_revoked`. So does `?session_kind=oauth_client`. `?session_kind=first_party` still leaves them alone.
- `PATCH /internal/users/{id}/sessions/{sessionId}/scopes` returned `404`. It now narrows the code, and the session starts with the narrowed scopes. `user_agent` and `ip_address` are `null` in that response, `created_at` is the time of approval, and `expires_at` is the time by which the client must redeem the code.

This also works if the client redeems the code at the same moment. `PATCH` can then return `409 conflict`, which means that nothing changed and you can send the request again. Anything the user approves after a revocation is not affected.

The service now also refuses a code if storing the new session takes it longer than a minute, for example because the database hangs. The client gets `invalid_grant` and has to start again.

**Upgrading needs no action** for this change, and there is no table or index that you have to create. **With DynamoDB, check your IAM policy.** This release needs every DynamoDB action listed under [IAM permissions](https://oidc-exchange.iamstan.dev/deployment/aws-lambda/#iam-permissions) in the AWS Lambda guide and [IAM roles](https://oidc-exchange.iamstan.dev/deployment/ecs-fargate/#iam-roles) in the ECS guide. The policies that the 0.7.0 docs gave left some out: the Lambda guide `dynamodb:BatchGetItem` and `dynamodb:Scan`, the ECS guide `dynamodb:BatchGetItem` and `dynamodb:Scan`, and the ECS Terraform example `dynamodb:BatchGetItem` and `dynamodb:BatchWriteItem`. If you copied one of them, add the missing actions. With PostgreSQL and `run_migrations = false`, you can optionally run `CREATE INDEX IF NOT EXISTS idx_oauth_auth_codes_user_id ON oauth_auth_codes (user_id)` to speed up these requests. The fix is complete once every instance runs the new version. With DynamoDB or Valkey, it also does not reach codes that an old instance approved, which expire after `oauth21.auth_code_ttl`.
