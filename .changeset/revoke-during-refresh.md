---
"@oidc-exchange/node": patch
---

End the session on `POST /revoke` even if its refresh token is refreshed at the same moment

`POST /revoke` with a refresh token removed only what was stored for exactly that token. If another request of your app refreshed the session at the same moment, `/revoke` could return `200` while the session stayed live under its new refresh token. This affected every database. With DynamoDB, a request could also fail with a `503` for this reason.

Now a `200` means that the whole session has ended, if the token you sent could still be used for a refresh when the request arrived. That includes a token that was replaced within `token.refresh_rotation_grace` (10 seconds by default). A token that was replaced longer ago revokes nothing, as before.

If the session is refreshed again and again while the service tries to end it, the request fails with a `503`. Send it again.

For a refresh token, the `token_revocation` audit event is now recorded only by the request that removed the session. If two requests revoke the same session at the same moment, the other one gets a `200` too and records `validation_failed`.

One case remains. A session that was started before the service had refresh token rotation, and has not been refreshed since, can still stay live if its first refresh completes just before `/revoke` looks it up.

**Upgrading needs no action.** The fix is complete once every instance runs the new version. Someone who signed out while their app was refreshing may still have a live session from before the upgrade. `GET /internal/users/{id}/sessions` lists a user's sessions, and `DELETE /internal/users/{id}/sessions/{sessionId}` ends one.
