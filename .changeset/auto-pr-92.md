---
"@oidc-exchange/node": patch
---

Close session-store races and harden OAuth 2.1 edge cases

These fixes come from an independent, semi-formal review of everything since v0.6.0 (#80, #84, #85, #86, #89, #90). Every bug below except the last has a test that fails without the fix and passes with it; the CI-policy change has a test of its own.

The OAuth 2.1 server, the CIMD resolver and the multi-audience sessions have not been released yet, so the behaviour changes to them below don't need migrations or compatibility handling.

**Session-store races**

…
