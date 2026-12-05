---
"@oidc-exchange/node": patch
---

Stop a user's session list in DynamoDB from growing until they cannot sign in

With DynamoDB, the service keeps the list of each user's sessions in one item, and DynamoDB limits an item to 400 KB. Every sign-in and every token refresh added an entry, and the entries stayed after the session had expired or the user had signed out. Once the list was full, the user could no longer sign in, and soon their clients could no longer refresh either. Only ending all of the user's sessions emptied the list.

This affects you if you store sessions in DynamoDB. A list is full after about 1,550 sign-ins or 6,400 refreshes by one user. A client that refreshes every 15 minutes takes about 66 days, and two such clients half as long.

Sign-ins and refreshes now remove entries that are no longer needed. About 1 in 8 of them makes 2 to 5 more DynamoDB requests for this, which use about 100 read units for a user with a long list, and up to about 400 while a list is nearly full. The others make none.

**If a user is already locked out,** they can sign in again after you upgrade. To let them in before that, end all their sessions with `DELETE /internal/users/{id}/sessions`.

A list can still fill up if one user has about 1,500 live sessions, or if their clients refresh about 6,000 times within `refresh_reuse_retention` (24 hours by default).

Upgrading needs no new tables or indexes. **With DynamoDB, check your IAM policy.** This release needs every DynamoDB action listed under [IAM permissions](https://oidc-exchange.iamstan.dev/deployment/aws-lambda/#iam-permissions) in the AWS Lambda guide and [IAM roles](https://oidc-exchange.iamstan.dev/deployment/ecs-fargate/#iam-roles) in the ECS guide. The policies that the 0.7.0 docs gave left some out: the Lambda guide `dynamodb:BatchGetItem` and `dynamodb:Scan`, the ECS guide `dynamodb:BatchGetItem` and `dynamodb:Scan`, and the ECS Terraform example `dynamodb:BatchGetItem` and `dynamodb:BatchWriteItem`. If you copied one of them, add the missing actions. Without `dynamodb:BatchWriteItem`, a removal fails whenever it finds an expired item that DynamoDB has not deleted yet, so the list can still fill up. The fix is complete once every instance runs the new version.
