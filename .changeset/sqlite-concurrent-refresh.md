---
"@oidc-exchange/node": patch
---

Stop concurrent token refreshes from failing on SQLite

With the SQLite store, users who refreshed at the same moment could get a 500 error, logged as `database is locked`, even though their sessions had nothing to do with each other. Each refresh now waits up to 5 seconds for its turn to write instead of failing at once.
