---
"@oidc-exchange/node": patch
---

With DynamoDB, session items no longer carry the unused GSI1 keys

This affects you only if you store sessions in DynamoDB.

Session and replaced-token items no longer carry `GSI1pk` and `GSI1sk`. No version since 0.3.0 queries the `GSI1` index, and 0.2.0 and earlier only ever look in it for keys that no item written since 0.3.0 has. Each session item is about 120 bytes smaller. If your table still has the index, sign-ins and refreshes no longer write to it: a refresh wrote to it three times before. Items written by earlier versions keep the attributes until they expire.

**Upgrading needs no action.** You can keep the index or delete it; keep it while any instance of 0.2.0 or earlier uses the table, because those versions fail without it.
