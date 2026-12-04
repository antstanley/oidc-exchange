---
"@oidc-exchange/node": patch
---

Start with an in-memory SQLite database

The service did not start with `path = ":memory:"` under `[repository.sqlite]`, the setting shown in the Node.js and Python guides. It failed with `duplicate column name`. The setting now works. The data is lost when the process stops, so use it for tests and local trials.
