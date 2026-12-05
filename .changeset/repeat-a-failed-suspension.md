---
"@oidc-exchange/node": patch
---

Let a repeated suspension finish one that failed halfway

`PATCH /internal/users/{id}` with `"status": "suspended"` writes the status first, then cancels the user's unredeemed OAuth codes and revokes their sessions. If one of those steps failed, or the request was cut off, the caller got an error and the user stayed suspended with sessions or codes left. Sending the same request again answered `200` but removed nothing, because the status did not change. The sessions that were left could be refreshed again once the user was reactivated, and a client that was refreshing or redeeming a code at that moment could keep its new session.

A suspension now always cancels the codes and revokes the sessions, also for a user who is suspended already. A suspended user can neither sign in nor refresh, so this removes nothing they could use. If a suspension fails with a `5xx` error or a `408` timeout, or you get no answer, send it again until it returns `200`.

A client that redeems an OAuth code while the store fails to record the redemption now gets the error with no session left stored. Before, the session stayed stored and counted until it expired, although nobody had its token.

**Upgrading needs no action.** Until every instance runs the new version, a repeated suspension answered by an old one still removes nothing. A suspended user who was suspended before you upgraded may still have sessions: `GET /internal/users/{id}/sessions` lists them, and suspending them again removes them.
