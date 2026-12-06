---
"@oidc-exchange/node": patch
---

With DynamoDB, revoking a session that was already signed out no longer counts one record too many

This affects you only if you store sessions in DynamoDB.

When a refresh token that was replaced is sent again, or a session is revoked with its access token, the service removes everything left of that session and records how many records it removed as `sessions_revoked` in the audit event (`refresh_token_reuse`, `token_revocation`, `oauth_code_replay_detected`). If the session had been refreshed and then signed out, DynamoDB counted the token that was signed out as well, although nothing of it was left to remove: after one refresh and a sign-out it reported 2 where the other stores report 1. A retirement record that had already expired was counted in the same way. What was removed was always right; only the number was wrong.

The count now includes only the records that were actually there to delete, as with the other stores. The records are deleted one at a time instead of in batches of 25, up to 25 at once, which uses the same write capacity and no reads.

**Upgrading needs no action.**
