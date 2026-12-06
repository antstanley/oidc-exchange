---
"@oidc-exchange/node": patch
---

Keep `GET /internal/stats` working on a DynamoDB table that holds users from before 0.3.0

On DynamoDB, the user counts in `GET /internal/stats` come from a counter item that 0.3.0 added. It only counts users created since then. When you suspended, reactivated or deleted an older user, the count for the status the user left could go below zero. From then on `GET /internal/stats` answered `500`, and so did the admin console's dashboard, until enough new users were counted in that status again.

A count below zero, or one that is not a whole number, now reads as `0`, and the service logs a warning with `counter_clamped = true`, the status and the stored value. Each process logs it when it first reads such a count, when the stored value changes, and once an hour after that, not on every request. PostgreSQL and SQLite count the users on each request and were not affected.

**Upgrading needs no action.** The counts are still too low on such a table until it is recounted: users from before 0.3.0 are missing from them, and a count that went below zero shows `0`. To correct them, run the recount, `POST /internal/stats/recount?start=true`, which works while the service runs (see the entry on recounting the DynamoDB user counts).
