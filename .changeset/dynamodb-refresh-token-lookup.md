---
"@oidc-exchange/node": patch
---

Do not end a session in DynamoDB because its refresh token was sent twice at once

A client can send the same refresh token twice at almost the same moment, for example from two browser tabs or because it retries a request. The service accepts this for a short time after a refresh (`refresh_rotation_grace`, 10 seconds by default). With DynamoDB, the second request could read the table while the first one was still being written, and see only half of it. The service then refused the token as unknown, or took it for a stolen one. In the second case it ended the session and recorded a `refresh_token_reuse` audit event, and the user had to sign in again.

This affects you only if you store sessions in DynamoDB. It follows from how AWS describes DynamoDB transactions. Nobody has reported it.

The service now reads everything that the answer depends on as of one moment. While DynamoDB refuses that because the session is being written, the service waits and tries again, 5 times in all. If that does not help, it returns `500 server_error`, and the client can send the same token again. A token that is really used again is still detected, and its session is still ended.

A normal refresh reads the same as before. Looking up any other token takes as many requests as before but more read capacity: 5 units instead of 2 for an unknown token, and 11 instead of 3 for a token that has been replaced.

Upgrading needs no new tables or indexes. **With DynamoDB, check your IAM policy.** This release needs every DynamoDB action listed under [IAM permissions](https://oidc-exchange.iamstan.dev/deployment/aws-lambda/#iam-permissions) in the AWS Lambda guide and [IAM roles](https://oidc-exchange.iamstan.dev/deployment/ecs-fargate/#iam-roles) in the ECS guide. The policies that the 0.7.0 docs gave left some out: the Lambda guide `dynamodb:BatchGetItem` and `dynamodb:Scan`, the ECS guide `dynamodb:BatchGetItem` and `dynamodb:Scan`, and the ECS Terraform example `dynamodb:BatchGetItem` and `dynamodb:BatchWriteItem`. If you copied one of them, add the missing actions. The fix is complete once every instance runs the new version.
