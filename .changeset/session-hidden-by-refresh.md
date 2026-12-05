---
"@oidc-exchange/node": patch
---

Find and end a session even if it is refreshed at the same moment

With DynamoDB or Valkey, the service could miss a session whose token was refreshed while it looked the session up. The session stayed live, but:

- `DELETE /internal/users/{id}/sessions/{sessionId}` and `PATCH /internal/users/{id}/sessions/{sessionId}/scopes` returned `404`.
- `POST /revoke` with an OAuth client's access token returned its usual `200`.
- `GET /internal/users/{id}/sessions` left the session out.

Ending sessions had similar gaps:

- **PostgreSQL:** a session that was being refreshed could stay live after a request to end it had succeeded. This affected ending one session or all of a user's sessions, suspending or deleting a user, `POST /revoke` with an access token, and ending a session because a used refresh token was presented again.
- **DynamoDB:** ending a single session could miss it if it was refreshed at that moment. If a user signed in while all their sessions were being ended, the new session could be left out of the session list and fail to refresh.
- **Valkey:** if a user signed in while the service was cleaning up their expired sessions, the new session could be missing from the session list, and ending all of the user's sessions missed it too, until its next refresh.

All of these are fixed. If sessions keep changing for so long that the service cannot be sure, the request now fails with an error, and you can send it again.

**Check this after you upgrade.** Each of these needed two requests at almost the same moment, so they were rare. But if you ended a session for security reasons, for example because a device was stolen, list that user's sessions and end any that should be gone.

Upgrading needs no new tables or indexes. **With DynamoDB, check your IAM policy.** This release needs every DynamoDB action listed under [IAM permissions](https://oidc-exchange.iamstan.dev/deployment/aws-lambda/#iam-permissions) in the AWS Lambda guide and [IAM roles](https://oidc-exchange.iamstan.dev/deployment/ecs-fargate/#iam-roles) in the ECS guide. The policies that the 0.7.0 docs gave left some out: the Lambda guide `dynamodb:BatchGetItem` and `dynamodb:Scan`, the ECS guide `dynamodb:BatchGetItem` and `dynamodb:Scan`, and the ECS Terraform example `dynamodb:BatchGetItem` and `dynamodb:BatchWriteItem`. If you copied one of them, add the missing actions. The fix is complete once every instance runs the new version.
