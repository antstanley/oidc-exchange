---
"@oidc-exchange/node": patch
---

With Postgres and SQLite, agree on when a single-use record expires, retry a revocation that deadlocks, and open `file:` URIs to memory correctly

These fixes affect you only if you store users or sessions in Postgres or SQLite.

- **Single-use records.** On Postgres, checking whether a nonce, assertion or code-redemption record still exists used the database's clock, while claiming it used the service's clock. If the two clocks differed, the service could treat one record as both expired and live. All three operations now use the service's clock, and so does the periodic cleanup of these records, which could remove a live one when the database's clock ran ahead. On both stores, a record that expires at the exact moment of a claim can now be claimed, as it is already reported as gone.
- **Revocations that deadlock.** On Postgres, a sign-out or session revocation that Postgres aborted to break a deadlock failed with `503`. It is now tried again, like one that collides with a refresh.
- **`file:` URIs to memory.** With SQLite, `path = "file::memory:"` or a `file:` URI with `mode=memory` opened a pool of several connections, each with its own empty database, and the service failed to start ("duplicate column name: version"). Such a path now gets the same single-connection pool as `:memory:`. The service asks SQLite whether the database it opened has a file, so the pool is right for every form of URI.

**Upgrading needs no action.**
