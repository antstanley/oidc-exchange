---
"@oidc-exchange/node": patch
---

Grant the ECS task DynamoDB's batch operations

The ECS Fargate example's task role did not allow `dynamodb:BatchGetItem` or `dynamodb:BatchWriteItem`. The service uses the first to list a user's sessions and the second to delete sessions. The policy now grants both, on the same table as before.

The permission list in the website's ECS guide was also wrong: it left out `BatchGetItem` and `Scan`. It now matches the policy.

**What used to fail**

**Nothing, if you run the example as it ships.** It keeps sessions in Valkey, and the service uses neither operation for users.

The guide also says you can remove `[session_repository]` to keep everything in DynamoDB. If you did that:

- When someone presented a refresh token that had already been used, the request returned 500 and the session stayed active. The service should end that session, because reuse can mean the token was stolen.
- `POST /revoke` with an access token returned 503 and the session stayed active. Revoking a refresh token worked.
- The hourly cleanup of expired sessions failed with a warning in the log. DynamoDB still deletes them itself, but later.
- If you had turned on the admin API, listing a user's sessions and ending them returned 500.

**If you already deployed this example**

Apply the new policy if your sessions are in DynamoDB, or before you move them there. Add the two actions to your copy of `main.tf` and run `terraform apply`. This changes only the role's policy, so you don't need a new image or a restart.

…
