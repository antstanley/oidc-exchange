# @oidc-exchange/node

## 0.7.0

### Minor Changes

- [#84](https://github.com/antstanley/oidc-exchange/pull/84) [`971b18e`](https://github.com/antstanley/oidc-exchange/commit/971b18eb3a326ef537b7e1014a04e6131df557b2) Thanks [@antstanley](https://github.com/antstanley)! - Multi-audience resource profiles and per-audience session isolation

  **Summary**

  Adds the change spec for multi-audience resource profiles and strict per-audience session isolation (issue 1 of 3 for MCP `2026-07-28` OAuth 2.1 Authorization Server support). This PR will also carry the implementation and canonical spec merge.

  - **Change spec:** `.specs/changes/merged/2026-12-01-multi_audience_session_isolation.md` (indexed in `.specs/README.md`)

  …

- [#85](https://github.com/antstanley/oidc-exchange/pull/85) [`7b46f34`](https://github.com/antstanley/oidc-exchange/commit/7b46f343b988f9f0f0126f6d5705125f8387ead4) Thanks [@antstanley](https://github.com/antstanley)! - OAuth 2.1 Authorization Server flow with host-app consent seam

  **Summary**

  Adds the change spec for the opt-in OAuth 2.1 Authorization Server flow with host-app consent seam (issue 2 of 3 for MCP `2026-07-28` Authorization Server support; depends on [#81](https://github.com/antstanley/oidc-exchange/issues/81) / [#84](https://github.com/antstanley/oidc-exchange/issues/84)). This PR will also carry the implementation and canonical spec merge.

  - **Change spec:** `.specs/changes/merged/2026-12-01-oauth21_authorization_server.md` (indexed in `.specs/README.md`)

  …

- [#86](https://github.com/antstanley/oidc-exchange/pull/86) [`4f18ba4`](https://github.com/antstanley/oidc-exchange/commit/4f18ba4df39a09498eb78e69c8c6eadec235efbf) Thanks [@antstanley](https://github.com/antstanley)! - OAuth 2.1 Client ID Metadata Documents (CIMD) resolver with SSRF hardening

  **Summary**

  Adds the change spec for OAuth 2.1 Client ID Metadata Documents (CIMD) client resolution with SSRF hardening (issue 3 of 3 for MCP `2026-07-28` Authorization Server support; depends on [#82](https://github.com/antstanley/oidc-exchange/issues/82) / [#85](https://github.com/antstanley/oidc-exchange/issues/85)). This PR will also carry the implementation and canonical spec merge.

  - **Change spec:** `.specs/changes/merged/2026-12-01-oauth21_cimd_resolver.md` (indexed in `.specs/README.md`)

  …

### Patch Changes

- [#92](https://github.com/antstanley/oidc-exchange/pull/92) [`b4a758e`](https://github.com/antstanley/oidc-exchange/commit/b4a758efa35d00e9cf78d53e4ec206b0ecda3494) Thanks [@antstanley](https://github.com/antstanley)! - Close session-store races and harden OAuth 2.1 edge cases

  These fixes come from an independent, semi-formal review of everything since v0.6.0 ([#80](https://github.com/antstanley/oidc-exchange/issues/80), [#84](https://github.com/antstanley/oidc-exchange/issues/84), [#85](https://github.com/antstanley/oidc-exchange/issues/85), [#86](https://github.com/antstanley/oidc-exchange/issues/86), [#89](https://github.com/antstanley/oidc-exchange/issues/89), [#90](https://github.com/antstanley/oidc-exchange/issues/90)). Every bug below except the last has a test that fails without the fix and passes with it; the CI-policy change has a test of its own.

  The OAuth 2.1 server, the CIMD resolver and the multi-audience sessions have not been released yet, so the behaviour changes to them below don't need migrations or compatibility handling.

  **Session-store races**

  …

## 0.6.0

### Minor Changes

- [#78](https://github.com/antstanley/oidc-exchange/pull/78) [`a309b93`](https://github.com/antstanley/oidc-exchange/commit/a309b9381693735a847826e930512ef8fe7e7dc8) Thanks [@antstanley](https://github.com/antstanley)! - Revoke a user's sessions through the internal API

  Two new internal routes let a host backend act on the list `GET /internal/users/{id}/sessions` returns:

  - `DELETE /internal/users/{id}/sessions/{sessionId}` revokes the one session whose opaque `ses_…` id the list returned, and answers `204`. An unknown id, another user's id, or an already-revoked id is `404`.
  - `DELETE /internal/users/{id}/sessions` revokes every live session of the user and answers `200 { "sessions_revoked": <n> }`. The user stays active.

  Both record an operator-attributed audit event (`SessionRevoked` / `AllSessionsRevoked`). Revocation ends refresh-token families only: access tokens already issued stay valid until they expire, as with `POST /revoke`.

  The `SessionRepository::revoke_all_user_sessions` port method now returns the number of sessions removed (`u64`) instead of `()`.

## 0.5.1

### Patch Changes

- [#71](https://github.com/antstanley/oidc-exchange/pull/71) [`fc6dcbb`](https://github.com/antstanley/oidc-exchange/commit/fc6dcbb2387549967fdf073329a85dbd7323f491) Thanks [@antstanley](https://github.com/antstanley)! - Treat a missing latest.json as absent when the bucket answers 403

  `publish-latest` failed on the v0.5.0 release: the first read of `latest.json` returned **403**, not 404, because the bucket has no `s3:ListBucket` for CloudFront and S3 answers 403 for a missing object (`releases/v9.9.9/x`, which does not exist, also returns 403). The job treated only 404 as "no latest yet" and failed closed.

  Fix: 403/404 on `latest.json` count as absent only when this version's `SHA256SUMS` is readable from the same host (so a real outage or access problem still fails the job). Any other status still fails. Spec updated.

  Validation: `pnpm test:supply-chain` (54 pass), workflow YAML parses, and the status/probe decision table was exercised offline. The job itself runs only on a real tag; v0.5.0's `latest.json` needs to be published separately (the tagged workflow is the old one).

## 0.5.0

### Minor Changes

- [#69](https://github.com/antstanley/oidc-exchange/pull/69) [`b7a6f89`](https://github.com/antstanley/oidc-exchange/commit/b7a6f89fafee971e0c52aaf3d2bb569f2d72806f) Thanks [@antstanley](https://github.com/antstanley)! - Session listing, self-hosted signed binaries, and a Python 3.11 floor.

  **Features**

  - List a user's sessions with `GET /internal/users/{id}/sessions`: live sessions only, one per refresh-token family, newest first, capped at 50, each with an opaque stable `ses_` id. Callers of the exchange flow can supply a provider-neutral `SessionLocation`, carried forward on rotation and persisted by all five session adapters (DynamoDB, Postgres, SQLite, LMDB, Valkey). An opt-in `[session.location]` header mapping reads client location from trusted proxies only ([#63](https://github.com/antstanley/oidc-exchange/issues/63)).
  - Release binaries are now published to `https://dl.oidc-exchange.iamstan.dev` with Sigstore keyless signatures (`cosign`) for each artifact and `SHA256SUMS`, alongside GitHub Releases. `install.sh` downloads from the new host and verifies the checksum, then the cosign signature (or the GitHub attestation via `gh`), falling back to GitHub Releases if the host is unavailable ([#65](https://github.com/antstanley/oidc-exchange/issues/65)).
  - Releases are now versioned with Changesets, with a Versions page on the docs site, and changesets are generated from PR titles automatically ([#46](https://github.com/antstanley/oidc-exchange/issues/46), [#64](https://github.com/antstanley/oidc-exchange/issues/64), [#66](https://github.com/antstanley/oidc-exchange/issues/66)).

  **Breaking**

  - Python 3.10 is no longer supported. The package requires Python 3.11 or later, wheels are now `cp311-abi3`, and 3.14 and 3.15 are classified as supported ([#60](https://github.com/antstanley/oidc-exchange/issues/60)).

  **Maintenance**

  - Dependency and toolchain updates: pnpm 12, Node 26 LTS, heed 0.23, SvelteKit 3, TypeScript 7.1 beta, maturin and pinned actions, `cargo-deny` 0.20.2 and `pip-audit` 2.10.1. The expired `rsa` advisory exception is retired and `bincode` is dropped ([#54](https://github.com/antstanley/oidc-exchange/issues/54)–[#59](https://github.com/antstanley/oidc-exchange/issues/59), [#62](https://github.com/antstanley/oidc-exchange/issues/62)).
