---
"@oidc-exchange/node": patch
---

Keep `GET /internal/stats` working on a DynamoDB table that holds users from before 0.3.0

On DynamoDB, the user counts in `GET /internal/stats` come from a counter item that 0.3.0 added. It only counts users created since then. When you suspended, reactivated or deleted an older user, the count for the status the user left could go below zero. From then on `GET /internal/stats` answered `500`, and so did the admin console's dashboard, until enough new users were counted in that status again.

A count below zero, or one that is not a whole number, now reads as `0`, and the service logs a warning with `counter_clamped = true`, the status and the stored value. PostgreSQL and SQLite count the users on each request and were not affected.

**Upgrading needs no action.** The counts are still too low on such a table: users from before 0.3.0 are missing from them, and a count that went below zero shows `0` until it climbs back above zero. This release does not recount them. To correct the counts, count the `PROFILE` items by `status` with a scan while no user is created or changes status, and write the three totals to the `STATS#USERS` / `COUNTS` item as `active`, `suspended` and `deleted`.
