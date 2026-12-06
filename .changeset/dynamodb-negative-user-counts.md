---
"@oidc-exchange/node": patch
---

Keep `GET /internal/stats` working on a DynamoDB table that holds users from before 0.3.0

On DynamoDB, the user counts in `GET /internal/stats` come from a counter item that 0.3.0 added. It only counts users created since then. When you suspended, reactivated or deleted an older user, the count for the status the user left could go below zero. From then on `GET /internal/stats` answered `500`, and so did the admin console's dashboard, until enough new users were counted in that status again.

A count below zero, or one that is not a whole number, now reads as `0`, and the service logs a warning with `counter_clamped = true`, the status and the stored value. Each process logs it when it first reads such a count, when the stored value changes, and once an hour after that, not on every request. PostgreSQL and SQLite count the users on each request and were not affected.

**Upgrading needs no action.** The counts are still too low on such a table: users from before 0.3.0 are missing from them, and a count that went below zero shows `0` until it climbs back above zero. This release does not recount them. To correct the counts by hand:

1. Stop everything that creates users or changes their status: sign-ins of new users, and the admin API. A scan is not a snapshot, so a user written during the recount is counted twice or not at all.
2. For each of `active`, `suspended` and `deleted`, count the items whose `sk` is `PROFILE` and whose `status` is that value, with a strongly consistent `Scan`. `status` is a reserved word in DynamoDB, so the filter has to name it through a placeholder: `sk = :profile AND #status = :status` with `#status` mapped to `status`. A scan returns at most 1 MB a page, so add up the counts of all pages.
3. Write the three totals to the item with `pk` = `STATS#USERS` and `sk` = `COUNTS`, as the attributes `active`, `suspended` and `deleted`. They must be of type Number (`N`). The service reads a total of any other type as `0`, and DynamoDB refuses to add to it, so every sign-up of a new user or status change that touches it fails until it is a number.
