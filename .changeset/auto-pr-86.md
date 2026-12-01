---
"@oidc-exchange/node": minor
---

OAuth 2.1 Client ID Metadata Documents (CIMD) resolver with SSRF hardening

**Summary**

Adds the change spec for OAuth 2.1 Client ID Metadata Documents (CIMD) client resolution with SSRF hardening (issue 3 of 3 for MCP `2026-07-28` Authorization Server support; depends on #82 / #85). This PR will also carry the implementation and canonical spec merge.

- **Change spec:** `.specs/changes/2026-12-01-oauth21_cimd_resolver.md` (indexed in `.specs/README.md`)
- **Spec review:** Independent `spec-reviewer` (Template R1) pass completed against `main` and prerequisites #81/#82, with all 10 findings resolved (`VERDICT: CONSISTENT`, high confidence).

…
