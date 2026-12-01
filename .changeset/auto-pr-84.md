---
"@oidc-exchange/node": minor
---

Multi-audience resource profiles and per-audience session isolation

**Summary**

Adds the change spec for multi-audience resource profiles and strict per-audience session isolation (issue 1 of 3 for MCP `2026-07-28` OAuth 2.1 Authorization Server support). This PR will also carry the implementation and canonical spec merge.

- **Change spec:** `.specs/changes/2026-12-01-multi_audience_session_isolation.md` (indexed in `.specs/README.md`)
- **Spec review:** Two independent `spec-reviewer` (Template R1) passes completed — initial pass (12 findings fixed) and post-update pass for filtered bulk revocation (5 findings fixed) — verified at `VERDICT: CONSISTENT` (high confidence).

…
