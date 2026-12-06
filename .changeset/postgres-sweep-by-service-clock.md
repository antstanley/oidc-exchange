---
"@oidc-exchange/node": patch
---

With Postgres, clean up expired sessions, replaced tokens and OAuth sign-ins by the service's clock, not the database's

This affects you only if you store sessions in Postgres and the database server's clock can differ from the clock of the hosts that run the service.

The periodic cleanup removed expired sessions, the records kept of replaced refresh tokens, and expired OAuth 2.1 sign-ins and authorization codes by comparing with the database's clock, while every other check compares with the service's clock. If the database's clock ran ahead, the cleanup could remove rows that the service still treated as live: a refresh token near the end of its session was refused as unknown, a replaced token presented again was no longer recognised as reuse (so its session was not ended), a sign-in waiting for consent failed, an unredeemed authorization code was refused, and a code redeemed twice was not detected as a replay. If the database's clock ran behind, expired rows stayed longer than they should and the count of active sessions included sessions that had already ended. The cleanup and the count now use the service's clock, as single-use records already did.

**Upgrading needs no action.** During a rolling upgrade, instances still on an older version keep cleaning up by the database's clock until they are replaced.
