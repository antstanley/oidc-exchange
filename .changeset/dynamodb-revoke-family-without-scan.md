---
"@oidc-exchange/node": patch
---

With DynamoDB, ending a sign-in no longer scans the whole table

This affects you only if you store sessions in DynamoDB.

Three requests end a whole sign-in, with its live session and the tokens it replaced: `POST /revoke` with an access token, a replaced refresh token that is presented again (taken for a stolen one), and an authorization code that is redeemed a second time. On DynamoDB each of them read the whole table, under strong consistency, to find out whose sign-in it was, and read it twice when it found nothing. The cost grew with the table: on a table of 50,000 items one such scan read 21 MB, about 5,300 read units, and anyone holding a valid access token could repeat it as often as the rate limit allows. The service now passes the user it already knows from the token, the session or the code, and ending a sign-in reads that user's session list, as ending all of a user's sessions already did. When there is nothing to end, it costs one read. What is ended has not changed: the scan only found the user, and the session list decided what to delete.

**Upgrading needs no action, and no new tables, indexes or permissions.** The session list is kept as before, so instances of the old and the new version can run side by side and each ends what the other started. `dynamodb:Scan` is still needed, to list users, to count active sessions, to sweep expired items and to recount the user counts.

For Rust code that implements `SessionRepository` itself: `revoke_family` now takes the owning user's id before the family id, `revoke_family(user_id, family_id)`, and must remove nothing of a family that belongs to another user.
