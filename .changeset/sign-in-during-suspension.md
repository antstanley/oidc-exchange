---
"@oidc-exchange/node": patch
---

Refuse a sign-in that is running while its user is suspended or deleted

If you suspended a user while they were signing in through `POST /token`, the service could store their new session just after it had revoked the others. The caller got its tokens as usual. The session could not be refreshed while the user was suspended, but it worked again once you reactivated them, until it expired. Deleting a user had the same gap. A deleted user's session can never be refreshed, but the access token was valid until it expired. This affected every database.

A sign-in now looks at the user again before it returns tokens. If they have been suspended or deleted, it removes its session and answers `403 access_denied`. The audit log then has a `user_suspended` or `registration_denied` failure for it, and no `token_exchange`.

**If your `user.created` webhook suspends new users,** for example until somebody approves them, their first sign-in is now refused. The service waits for that webhook before it stores the session, so until now they got tokens.

**Cost:** every sign-in reads the user once more. With DynamoDB, that is one more strongly consistent `GetItem`. It uses one read unit per 4 KB of the user's profile, including claims and metadata, so for most users one unit.

**Upgrading needs no action** for this change. **With DynamoDB, check your IAM policy.** This release needs every DynamoDB action listed under [IAM permissions](https://oidc-exchange.iamstan.dev/deployment/aws-lambda/#iam-permissions) in the AWS Lambda guide and [IAM roles](https://oidc-exchange.iamstan.dev/deployment/ecs-fargate/#iam-roles) in the ECS guide. The policies that the 0.7.0 docs gave left some out: the Lambda guide `dynamodb:BatchGetItem` and `dynamodb:Scan`, the ECS guide `dynamodb:BatchGetItem` and `dynamodb:Scan`, and the ECS Terraform example `dynamodb:BatchGetItem` and `dynamodb:BatchWriteItem`. If you copied one of them, add the missing actions. The fix is complete once every instance runs the new version.

**Checking for sessions that survived earlier:** except with a webhook like the one above, this needed two requests at almost the same moment, so it was rare.

- **Suspended users:** `GET /internal/users/{id}/sessions` should return an empty list. If it does not, call `DELETE /internal/users/{id}/sessions` before you reactivate the user.
- **Users you have reactivated:** suspending a user ends all their sessions, so none should have a `created_at` from before you reactivated them. End such a session with `DELETE /internal/users/{id}/sessions/{sessionId}`.
- **Deleted users:** there is nothing to do.
