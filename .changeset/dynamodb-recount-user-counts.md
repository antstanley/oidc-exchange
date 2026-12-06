---
"@oidc-exchange/node": minor
---

Recount the DynamoDB user counts with `POST /internal/stats/recount`, without stopping the service

On DynamoDB, the user counts in `GET /internal/stats` come from a counter item that 0.3.0 added. A table that holds users from before 0.3.0 undercounts them, and a status change of such a user can take a count below zero, which reads as `0`. Until now the only fix was to stop every writer, count the users by hand and write the totals to the counter item.

`POST /internal/stats/recount` now recounts them while the service keeps running. Each call does one step of about ten seconds and returns `{ "state": "running" | "complete", "examined", "counted" }`; call it again until `state` is `complete`. The counts start from zero and are partial until then. A call in the first minute after a recount completed does nothing and answers `complete`; a later one starts a new recount. Sign-ups and status changes made while it runs are counted correctly, a call that fails can simply be repeated, and several clients can call it at once. It reads the whole table once with strongly consistent reads and writes each user's item once, and it needs no DynamoDB permission beyond those the service already has. PostgreSQL and SQLite count the users on every request, so for them the call does nothing and answers `complete` at once.

`GET /internal/stats` now says when the service knows the user counts to be wrong: `users.recount` is `"needed"` when a stored count was unusable and is shown as `0`, and `"running"` while a recount has not finished. The field is absent otherwise, and PostgreSQL and SQLite never send it.

To support this, DynamoDB user items get a `counted_in` attribute and the counter item an `epoch`, and every sign-up and status change is conditioned on them. A table that has never been recounted works as before.

**Upgrading needs no action,** but if your DynamoDB table holds users from before 0.3.0, or `GET /internal/stats` shows `"recount": "needed"`, run the recount once. Run it only when every instance has been upgraded, and don't roll back to an older version afterwards: an older instance writes users without the new attributes, which makes the counts drift again until the next recount. Embedders that implement `UserRepository` themselves get default implementations of the two new methods, `count_users` and `recount_users`, which are right for a store that counts its users on every call.
