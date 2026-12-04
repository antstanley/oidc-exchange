---
"@oidc-exchange/node": patch
---

Keep deleted users deleted, and suspended users signed out, when requests overlap

When two requests changed the status of the same user at the same moment, one of them could act on a status that was no longer current:

- **A deletion could be undone.** A suspension or reactivation that was still running when the user was deleted could set them back to suspended or active. With PostgreSQL and SQLite, an active user could then sign in as before, unless they had already signed up again. With DynamoDB, the next sign-in created a second user, and the old one could not be deleted again.
- **A suspended user could keep a session.** If a suspended user was suspended a second time, and was reactivated and signed in while that request was running, the new session was not revoked. It could be refreshed if you reactivated the user later.

Now each request gets the answer it would get if they had arrived one after the other. A request that loses to a deletion fails with `400 invalid_request`, and it causes no audit event and no webhook. That includes a second deletion at the same moment, which used to return `200`. With DynamoDB, two changes that collided could also fail with a `500`. The service now tries again.

**Upgrading needs no action.** The fix is complete once every instance runs the new version.

**Checking for users who were affected earlier:**

- A user who has a `user_deleted` audit event but whose status is not `deleted` was brought back. With PostgreSQL or SQLite, delete them again. With DynamoDB that fails with `409`. First call `DELETE /internal/users/{id}/sessions`. Then set `status` to `deleted` and raise `version` by one in the item `USER#<id>` / `PROFILE`, and correct the counts in the item `STATS#USERS` / `COUNTS`.
- `GET /internal/users/{id}/sessions` should be empty for a suspended user. If it is not, call `DELETE /internal/users/{id}/sessions` before you reactivate them.
