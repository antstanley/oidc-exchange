---
"@oidc-exchange/node": patch
---

Don't let an earlier approval work again after a user is suspended and reactivated

Suspending a user revoked their sessions, but not the authorization codes of OAuth clients they had just approved. Clients could not use those codes while the user was suspended. If you reactivated the user soon afterwards, an old approval could still count:

- A client could redeem a code from before the suspension, if it had not expired yet (`oauth21.auth_code_ttl`, 60 seconds by default).
- If a client was redeeming its code at the moment of the suspension, its session could be stored after the others were revoked. Once the user was active again, the client could keep refreshing that session until it expired.
- `/approve` still accepted a consent page while the user was suspended, and the client could redeem that code once the user was active again.

Suspending a user now cancels these codes too, and so does deleting one. A client that presents a cancelled code gets `invalid_grant`. Anything the user approves after you reactivate them is not affected.

`POST /internal/oauth/transactions/{txId}/approve` now returns `403 access_denied` if the user is suspended, and `404` if the user has been deleted. The user has to start again from the client once they are active.

If suspending a user fails with a `5xx` error or a `408` timeout, or you get no answer, some of their sessions or codes may be left. Sending the same request again returns `200` but does not remove them. Call `DELETE /internal/users/{id}/sessions` before you reactivate the user.

**Upgrading needs no action.** The fix is complete once every instance runs the new version. With DynamoDB or Valkey, it also does not reach codes that an old instance approved, which expire after `oauth21.auth_code_ttl`.
