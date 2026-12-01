---
"@oidc-exchange/node": minor
---

Multi-audience resource profiles and per-audience session isolation

**Summary**

Adds the change spec for multi-audience resource profiles and strict per-audience session isolation (issue 1 of 3 for MCP `2026-07-28` OAuth 2.1 Authorization Server support). This PR will also carry the implementation and canonical spec merge.

- **Change spec:** `.specs/changes/2026-12-01-multi_audience_session_isolation.md` (indexed in `.specs/README.md`)
- **Spec review:** Independent `spec-reviewer` (Template R1) pass completed and all 12 findings resolved (`VERDICT: CONSISTENT`, high confidence).

**Scope covered by the spec**
- Named `[oauth21.resources.<name>]` profiles with strict validation (no duplicate URIs, no collision with `[token].audience` or `[internal_api].token_audience`).
- Per-session family binding (`session_kind`, `audience`, `client_id`, `client_name`, `scopes`) persisted across all five storage adapters (DynamoDB, PostgreSQL, SQLite, LMDB, Valkey) with backward-compatible defaults for existing rows.
- Hard isolation invariants on first-party exchange, refresh rotation (including scope-conditioned CAS across all adapters), `oauth_client` access JWT claims (`aud`, `sid = ses_…`, `client_id`, `scope`), and single/bulk revocation.
- Extended `GET /internal/users/{id}/sessions` response and new `PATCH /internal/users/{id}/sessions/{sessionId}/scopes` route with mandatory operator-attributed `SessionScopesNarrowed` audit events.

Resolves #81.

…
