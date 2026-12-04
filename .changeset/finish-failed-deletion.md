---
"@oidc-exchange/node": patch
---

Let you finish deleting a user when the deletion failed halfway

`DELETE /internal/users/{id}` marks the user as deleted, and then cancels their OAuth authorization codes and revokes their sessions. If one of these last steps failed, or the request was cut off, you could not remove what was left. Deleting the user again returned `400`, and every session endpoint returned `404` for a deleted user.

Nobody could sign in or refresh with those sessions. But they stayed stored and counted until they expired, with IP address, location and user agent.

`DELETE /internal/users/{id}/sessions` now also works for a deleted user. If a deletion fails with a `5xx` error or a `408` timeout, or you get no answer:

1. Send it again. `200` means that the user is deleted and nothing is left. If it fails as before, or with `409 conflict`, repeat this step.
2. If the answer is `400 invalid_request`, the user was already deleted. Call `DELETE /internal/users/{id}/sessions` without `session_kind`, and repeat it until it answers `200`. Then nothing is left. With `session_kind` it also answers `200`, but it leaves the sessions of the other kind.

**Not sent later:** after step 2, the `user_deleted` audit event and the `user.deleted` webhook of the deletion may be missing. The audit log has an `all_sessions_revoked` event for the call in step 2. If another system relies on the webhook, tell it about the deletion yourself.

**If your code relies on the `404`:** `DELETE /internal/users/{id}/sessions` now returns `200` for a deleted user, with `"sessions_revoked": 0` if nothing was left. To find out whether a user is deleted, look at `status` in `GET /internal/users/{id}`. An unknown user is still `404`, and so are the other session endpoints for a deleted user.

**Upgrading needs no action.** Until every instance runs the new version, an old one can still answer `404`. Send the request again then.

**Deletions that failed before you upgraded** can be finished in the same way. Only deletions from the last `token.refresh_token_ttl` (30 days by default) can have left sessions that have not expired. To find them, look for users whose `status` is `deleted` and who have no `user_deleted` event in the audit log. If you deleted users with `PATCH /internal/users/{id}`, look for a `user_updated` event instead. Calling `DELETE /internal/users/{id}/sessions` for a user with nothing left does no harm. It only adds an audit event.
