---
"@oidc-exchange/node": patch
---

End the session on `POST /revoke` even if its refresh token is refreshed at the same moment

`POST /revoke` with a refresh token removed only what was stored for exactly that token. If another request of your app refreshed the session at the same moment, `/revoke` could return `200` while the session stayed live under its new refresh token. This affected every database. With DynamoDB, a request could also fail with a `503` for this reason.

Now a `200` means that the whole session has ended, if the token you sent could still be used for a refresh when the request arrived. That includes a token that was replaced within `token.refresh_rotation_grace` (10 seconds by default). A token that was replaced longer ago revokes nothing, as before.

If the session is refreshed again and again while the service tries to end it, the request fails with a `503`. Send it again.

For a refresh token, the `token_revocation` audit event is now recorded only by the request that removed the session. If two requests revoke the same session at the same moment, the other one gets a `200` too and records `validation_failed`.

With DynamoDB, a sign-out with the newest refresh token costs the same as before. For any other token, `/revoke` now reads like `/token` does: an unknown token takes 2 requests and 5 read units instead of 1 and 1, and a token that was replaced within the grace period takes 5 requests and 12 read units, and then ends the session. No request scans the table.

One case remains. A session that was started before the service had refresh token rotation, and has not been refreshed since, can still stay live if its first refresh completes just before `/revoke` looks it up.

**Upgrading needs no action** for this change, except with sessions in DynamoDB. **With DynamoDB, check your IAM policy.** This release needs every DynamoDB action listed under [IAM permissions](https://oidc-exchange.iamstan.dev/deployment/aws-lambda/#iam-permissions) in the AWS Lambda guide and [IAM roles](https://oidc-exchange.iamstan.dev/deployment/ecs-fargate/#iam-roles) in the ECS guide. The policies that the 0.7.0 docs gave left some out: the Lambda guide `dynamodb:BatchGetItem` and `dynamodb:Scan`, the ECS guide `dynamodb:BatchGetItem` and `dynamodb:Scan`, and the ECS Terraform example `dynamodb:BatchGetItem` and `dynamodb:BatchWriteItem`. If you copied one of them, add the missing actions. Without `dynamodb:BatchGetItem`, a `/revoke` that overlaps a refresh of the same session fails with a `503`, and the session stays live. The fix is complete once every instance runs the new version. Someone who signed out while their app was refreshing may still have a live session from before the upgrade. `GET /internal/users/{id}/sessions` lists a user's sessions, and `DELETE /internal/users/{id}/sessions/{sessionId}` ends one.
