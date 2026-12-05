---
"@oidc-exchange/node": patch
---

With DynamoDB, ending all of a user's sessions no longer misses a token that was replaced while it ran

This affects you only if you store sessions in DynamoDB.

Ending all of a user's sessions (`DELETE /internal/users/{id}/sessions`, or a suspension or deletion) reads the user's session list, deletes what it names, and then empties the list, unless the list has changed in the meantime. It checked only the list of live sessions. If the user signed in, refreshed that new session and signed out again while it ran, the list of live sessions was back as it was, and the list was emptied. The token replaced by that refresh was then still stored, but no longer listed. Until it expired (`refresh_reuse_retention`, 24 hours by default), sending it again was taken for a stolen token each time, recorded as a `refresh_token_reuse` audit event, and ending the session found nothing to end. No live session survived.

The list is now emptied only if none of it has changed, and otherwise the service reads it again and deletes what it names, as it already did for a sign-in or a refresh.

**Upgrading needs no action.** The fix is complete once every instance runs the new version.
