---
"@oidc-exchange/node": minor
---

OAuth 2.1 Authorization Server flow with host-app consent seam

**Summary**

Adds the change spec for the opt-in OAuth 2.1 Authorization Server flow with host-app consent seam (issue 2 of 3 for MCP `2026-07-28` Authorization Server support; depends on #81 / #84). This PR will also carry the implementation and canonical spec merge.

- **Change spec:** `.specs/changes/2026-12-01-oauth21_authorization_server.md` (indexed in `.specs/README.md`)
- **Spec review:** Two independent `spec-reviewer` (Template R1) passes completed against `main` and prerequisite #81 — initial pass (9 findings fixed) and post-update pass for `consent_cookie_path` and RFC 8414 path-issuer deployment semantics (3 findings fixed) — verified at `VERDICT: CONSISTENT` (high confidence).

…
