---
"@oidc-exchange/node": patch
---

Do not end a session because a client sends the same refresh token three times within a few seconds

After a refresh, the replaced refresh token still works for `token.refresh_rotation_grace` (10 seconds by default), because the client may not have received the answer. Until now it worked only once more in that time. The service took the next copy for a stolen token, ended the session and recorded a `refresh_token_reuse` audit event, and the user had to sign in again. A client could get there by retrying twice, and so could an app with three open tabs. This affected every database.

Now a replaced token works until its grace period is over, however often it is sent and however often the session was refreshed in the meantime. The period runs from the token's own replacement, and using the token does not extend it. After the period, sending the token still ends the session and records `refresh_token_reuse`.

A copy that arrives within the grace period after the user has signed out is now refused without a `refresh_token_reuse` event. The service cannot tell who signed out. If a thief refreshes with a stolen token and then signs out, your app's next refresh is refused without that event if it comes within the grace period after the thief's refresh, and with it if it comes later.

**Detecting theft:** as before, a replaced token that is used in its grace period raises no alarm by itself. If it was stolen, the alarm comes when your app refreshes next, because your app's own token has then been replaced for too long. What you lose is the alarm that came at once when a token was sent whose successor had been replaced too. It could not tell a thief from a client that retries. Without it, a thief is usually found at your app's next refresh. If the thief refreshes only once and your app refreshes again within the grace period, there is no alarm, and the thief keeps an access token until it expires. The audit log shows refreshes with a replaced token as `token_refresh` with `grace: true`.

**For app developers:** each refresh returns a different refresh token, and only the last one issued stays valid. Refresh once at a time, and keep the newest token. The [client guide](https://oidc-exchange.iamstan.dev/guides/client-integration/#retries-and-several-tabs) now explains this.

**Cost:** with DynamoDB, a refresh with a token that was replaced more than once makes 2 more read requests than one with a token that was replaced once. Other refreshes cost the same as before.

**Upgrading needs no action** for this change, except with sessions in DynamoDB. **With DynamoDB, check your IAM policy.** This release needs every DynamoDB action listed under [IAM permissions](https://oidc-exchange.iamstan.dev/deployment/aws-lambda/#iam-permissions) in the AWS Lambda guide and [IAM roles](https://oidc-exchange.iamstan.dev/deployment/ecs-fargate/#iam-roles) in the ECS guide. The policies that the 0.7.0 docs gave left some out: the Lambda guide `dynamodb:BatchGetItem` and `dynamodb:Scan`, the ECS guide `dynamodb:BatchGetItem` and `dynamodb:Scan`, and the ECS Terraform example `dynamodb:BatchGetItem` and `dynamodb:BatchWriteItem`. If you copied one of them, add the missing actions. Without `dynamodb:BatchGetItem`, a refresh with a token that was replaced more than once fails with `500 server_error` within its grace period. Instances of the old version still end the session at the third copy, so the fix is complete once every instance runs the new version.
