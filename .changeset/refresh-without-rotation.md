---
"@oidc-exchange/node": patch
---

With `refresh_rotation = false`, refuse a refresh whose session ends while it is running

This only affects you if you have set `[token] refresh_rotation = false`. The default is `true`.

If a user signed out, or you suspended or deleted them or revoked their sessions, while one of their sessions was being refreshed, the refresh could still return an access token afterwards. That token was valid until it expired, 15 minutes by default. The refresh token itself had stopped working as it should. This affected every database. It was most likely with AWS KMS, because the service waits for KMS to sign the access token.

A refresh now looks at the user and the session again once the access token is signed. If the session has ended or the user is no longer active, it returns no token. The answer and the audit event are the same as for a refresh that arrives later: `401 invalid_token`, or `403 access_denied` if the user is suspended but the session has not been removed yet. Access tokens that were returned before that stay valid until they expire, as before.

**Cost:** with `refresh_rotation = false`, every refresh reads the user and the session once more. With DynamoDB, those are two more strongly consistent `GetItem` requests. Each uses one read unit per 4 KB, so for most users two units in total.

**Upgrading needs no action,** and no new permissions. The fix is complete once every instance runs the new version.
