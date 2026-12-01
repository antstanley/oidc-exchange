---
"@oidc-exchange/node": minor
---

OAuth 2.1 Authorization Server flow with host-app consent seam

**Summary**

Adds the change spec for the opt-in OAuth 2.1 Authorization Server flow with host-app consent seam (issue 2 of 3 for MCP `2026-07-28` Authorization Server support; depends on #81 / #84). This PR will also carry the implementation and canonical spec merge.

- **Change spec:** `.specs/changes/2026-12-01-oauth21_authorization_server.md` (indexed in `.specs/README.md`)
- **Spec review:** Independent `spec-reviewer` (Template R1) pass completed against `main` and prerequisite #81, with all 9 findings resolved (`VERDICT: CONSISTENT`, high confidence).

…
