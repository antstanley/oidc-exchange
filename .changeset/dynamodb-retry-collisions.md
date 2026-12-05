---
"@oidc-exchange/node": patch
---

With DynamoDB, retry sign-ins that collide with another write, and date a replaced token when it is replaced

These fixes affect you only if you store users or sessions in DynamoDB.

- **Sign-ins that collide.** DynamoDB refuses a transaction while another one writes the same item, and writes nothing. A sign-in writes the user's session list, so it could collide with a refresh, sign-out or clean-up of another of the user's sessions, and fail with `500`. If it was an OAuth code redemption, the code was already used up, so the client had to start again. A sign-up writes the user counters, so two sign-ups at the same moment could collide the same way. Both now wait and try again, up to 5 times, as refreshes and sign-outs already did.
- **A replaced token's grace period.** When a refresh also cleaned up the user's session list, the replaced token was dated before the clean-up instead of when it was replaced. A slow clean-up, up to 5 seconds on a throttled table, shortened `token.refresh_rotation_grace` by that much, so a client that retried its refresh could have its session ended as if its token had been stolen. The date is now taken just before the token is replaced.
- **Status changes and scope changes that collide.** A status change that collided tried again at once and could collide again; it now waits first. Narrowing a session's scopes while it was being refreshed failed with an error; it now waits and tries again.
- **A refresh during another refresh or sign-out.** A refresh could fail with `500` and a log entry about a corrupt session list, because it read the list while another request was writing it. It now reads it again before deciding.
- **Single-use records.** Nonces, assertions and code redemptions are stored with their expiry to the nanosecond as well as to the second, so checking a record and claiming it again agree on whether it has expired. Records written by earlier versions still work, and earlier versions can read the new records, so instances of both can share a table during the upgrade.

**Upgrading needs no action.** The fix is complete once every instance runs the new version.
