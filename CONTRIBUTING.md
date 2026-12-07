# Contributing Guide

## Development Setup

### Prerequisites

- **Rust** — recent stable toolchain (CI uses `stable`; the Docker image builds with `rust:1.100`). Install via [rustup](https://rustup.rs/).
- **cargo-nextest** — test runner. Install with `cargo install cargo-nextest`.
- **cargo-lambda** — required only for building Lambda binaries. Install with `cargo install cargo-lambda`.
- **Docker** — required for the AWS integration tests, which run against the [floci](https://hub.docker.com/r/floci/floci) emulator.
- **jj (Jujutsu)** — version control. Install from [martinvonz/jj](https://github.com/martinvonz/jj). This project uses jj exclusively; do not use git CLI commands.
- **Node.js 22+** — required for Node.js bindings development.
- **pnpm** — Node.js package manager. Install with `npm install -g pnpm`.
- **Python 3.11+** — required for Python bindings development.
- **uv** — Python package manager. Install from [astral.sh/uv](https://docs.astral.sh/uv/).

### Clone and build

```bash
jj git clone <repo-url> oidc-exchange
cd oidc-exchange
cargo build
```

### Editor setup

The workspace is a standard Cargo workspace. Any editor with rust-analyzer support works. The workspace root `Cargo.toml` defines shared dependency versions.

## Version Control

This project uses **Jujutsu (jj)** for version control. jj is a Git-compatible VCS with a simpler mental model — there is no staging area, and every working-copy state is automatically committed.

**Always use `jj` for version control. Never use `git` CLI commands directly.**

### Standard workflow

For every change:

1. Create a new change: `jj new`
2. Make your edits
3. Describe the change: `jj describe -m "feat: add domain allowlist validation"`
4. Set the main bookmark: `jj bookmark set main`
5. Push: `jj git push`

### Common commands

```bash
# See status
jj status

# Describe the current change
jj describe -m "add domain allowlist validation"

# Create a new empty change on top of the current one
jj new

# View the log
jj log

# Push to remote
jj git push
```

### Bookmarks (branches)

jj uses bookmarks instead of branches:

```bash
# Create a bookmark
jj bookmark create my-feature

# Move a bookmark to the current change
jj bookmark set my-feature

# Push a bookmark
jj git push --bookmark my-feature
```

### Key differences from git

- **No staging area** — all file changes are part of the current change automatically.
- **Immutable commits** — `jj describe`, `jj squash`, and `jj rebase` create new commit IDs. This is safe; jj tracks the rewrite.
- **Conflict markers in files** — jj allows conflicted states to exist in the working copy. Resolve conflicts, then `jj status` confirms resolution.
- **`jj new` instead of `git commit`** — when your current change is ready, run `jj new` to start a fresh change on top of it.

### Pre-push hook

Quality gates run before a push via [**lefthook**](https://lefthook.dev) (config in
`lefthook.yml`). It runs the same commands as CI, scoped by glob to only the
language(s) whose files are in the push:

- **Rust** (any `*.rs`, `Cargo.toml`, or `Cargo.lock`) — `cargo fmt --check`, `cargo clippy --workspace -- -D warnings`, `cargo nextest run --workspace`
- **Node** (`bindings/nodejs`) / **Lambda** (`bindings/lambda`) — `pnpm lint`, `pnpm format:check`, `pnpm typecheck`, `pnpm test`
- **Python** (`bindings/python`) — `uv run ruff format --check .`, `uv run ruff check .`, `uv run pyright`, `uv run pytest`
- **Website** (`apps/website`) / **Admin UI** (`apps/admin-ui`) — `pnpm lint`, `pnpm format:check`, `pnpm typecheck`

A failing gate exits non-zero and blocks the push.

**Installation:** lefthook installs the git hook automatically when you run `pnpm install`
(the root `prepare` script runs `lefthook install`). To (re)install or run it by hand:

```bash
lefthook install            # write .git/hooks/* from lefthook.yml
lefthook run pre-push       # run the whole gate now, without pushing
```

> **Important — `jj git push` does NOT run Git hooks.** Git only fires pre-push hooks
> when you push through the **Git CLI / Git backend**, not when you push with
> `jj git push`. The hook is therefore a Git-backend / manual-run convenience — run
> `lefthook run pre-push` by hand before a `jj git push`. **CI remains the
> authoritative backstop** for every push, regardless of how you push.

## Language-Specific Standards

### Rust

| Concern | Tool | Command |
|---------|------|---------|
| Formatting | `rustfmt` | `cargo fmt --all` |
| Linting | `clippy` | `cargo clippy --workspace -- -D warnings` |
| Testing | `cargo-nextest` | `cargo nextest run --workspace` |

All Rust code must pass `cargo fmt --check --all` and `cargo clippy --workspace -- -D warnings` with zero warnings before pushing.

### Node.js / TypeScript

| Concern | Tool | Command |
|---------|------|---------|
| Language | TypeScript | All code must be TypeScript (`.ts`) |
| Module system | ES Modules | All packages use `"type": "module"` |
| Package manager | `pnpm` | `pnpm install` |
| Formatting | `oxfmt` | `pnpm format` / `pnpm format:check` |
| Linting | `oxlint` | `pnpm lint` |
| Type-checking | `tsc` (incl. Astro via content mapper) / `svelte-check` | `pnpm typecheck` |
| Unused code and dependencies | `knip` (config in `knip.json`) | `pnpm knip` |
| Testing | `vitest` | `pnpm test` |

**All JavaScript/Node.js code must be TypeScript.** No plain `.js` source files (except generated output). Use `.ts` for all source code.

**All packages must use ES Modules exclusively.** Every `package.json` must include `"type": "module"`. Never use `require()` or `module.exports` — use `import`/`export` instead. The only exception is `createRequire()` from `node:module` for loading native `.node` addons.

**Always use `pnpm`** — never `npm` or `yarn`. The `pnpm-lock.yaml` is the lockfile of record.

**Always use `oxfmt`** for formatting TypeScript, JSON, and related files.

**Always use `oxlint`** for linting TypeScript.

**Always use `vitest`** for testing. Tests live in `__tests__/` directories or alongside source files with `.test.ts` extensions.

### Python

| Concern | Tool | Command |
|---------|------|---------|
| Package manager | `uv` | `uv sync` / `uv add <pkg>` |
| Formatting | `ruff format` | `uv run ruff format .` |
| Linting | `ruff check` | `uv run ruff check .` |
| Type validation | `pydantic` | Use for data models requiring validation |
| Type-checking | `pyright` | `uv run pyright` (strict) |
| Unused code and dependencies | `knip` (config in `knip.json`) | `pnpm knip` |
| Testing | `pytest` | `uv run pytest` |

**Always use `uv`** for Python package management — never `pip`, `pip install`, or manual virtualenvs. `uv` manages the virtualenv automatically.

**Always use `ruff`** for both formatting and linting Python code.

**Always use `pydantic`** for types and validation where structured data validation is required.

**Always use `pytest`** for testing. Tests live in `tests/` directories.

## Testing

### Rust tests

All tests run through [cargo-nextest](https://nexte.st/), configured in `.config/nextest.toml`.

```bash
# Run the full test suite
cargo nextest run --workspace

# Run tests for a specific crate
cargo nextest run -p oidc-exchange-core
cargo nextest run -p oidc-exchange-adapters
cargo nextest run -p oidc-exchange        # server crate

# Run a single test by name
cargo nextest run --workspace -E 'test(exchange_valid_code)'

# Use the CI profile (stricter: 2 retries, fail-fast)
cargo nextest run --workspace --profile ci
```

### Node.js tests

```bash
cd bindings/nodejs
pnpm test          # runs vitest
```

### Python tests

```bash
cd bindings/python
uv run pytest      # runs pytest via uv-managed virtualenv
```

### Integration tests

Some adapter tests require external services and are marked `#[ignore]`. To run them:

```bash
# Start floci, the local AWS emulator the DynamoDB and KMS tests use
# (override its endpoint with AWS_TEST_ENDPOINT; default http://localhost:4566)
docker run -d -p 4566:4566 floci/floci

# Run ignored tests
cargo nextest run -p oidc-exchange-adapters -- --ignored
```

### Test architecture

The codebase uses the hexagonal architecture to make testing straightforward:

- **`crates/test-utils/`** — provides mock implementations of port traits (`MockRepository`, `MockKeyManager`, `MockAuditLog`, `MockRateLimiter`, `MockIdentityProvider`, `MockUserSync`). These are in-memory implementations used by core service tests and server E2E tests.
- **Core tests** (`crates/core/tests/`) — test business logic in isolation using mocks. No network, no filesystem.
- **Adapter tests** (`crates/adapters/tests/`) — test infrastructure integrations. HTTP-based adapters use [wiremock](https://crates.io/crates/wiremock) for deterministic HTTP mocking. DynamoDB and KMS tests require floci.
- **Server E2E tests** (`crates/server/tests/`) — spin up a full axum router with mock adapters and issue real HTTP requests.

### Writing tests

- Place unit tests in the module they test (standard Rust `#[cfg(test)]` blocks).
- Place integration tests in the crate's `tests/` directory.
- Use the mock implementations from `test-utils` — do not duplicate mock logic.
- Tests that need external services must be `#[ignore]` so the default `cargo nextest run` works without Docker.

### GitHub Actions workflows

Reference actions by exact release tag (`owner/repo@vX.Y.Z`), never a floating major, branch, or SHA. After adding a workflow or changing any `uses:`, refresh the lockfile and commit it with the workflow change:

```bash
gh extension install github/gh-actions-lock   # once
gh actions-lock                               # pins every action in .github/workflows/actions.lock
```

CI verifies the lockfile upstream, and `pnpm test:supply-chain` checks that every `uses:` is locked.

## Code Organization

### Crate structure

| Crate | Package name | Purpose |
|-------|-------------|---------|
| `crates/core` | `oidc-exchange-core` | Domain types, port traits, service logic. Zero infrastructure dependencies. |
| `crates/adapters` | `oidc-exchange-adapters` | Implementations of port traits for DynamoDB, PostgreSQL, SQLite, Valkey, LMDB, local keys, AWS KMS, SQS, standard OIDC, CIMD, admin rate limiting, and webhooks. |
| `crates/providers` | `oidc-exchange-providers` | Non-standard identity provider modules (Apple). |
| `crates/server` | `oidc-exchange` | HTTP layer (axum), middleware, telemetry, bootstrap, and the binary entrypoint. |
| `crates/ffi` | `oidc-exchange-ffi` | FFI wrapper for language bindings. Wraps AppService + Axum router. |
| `crates/test-utils` | `oidc-exchange-test-utils` | Mock implementations of port traits. Dev-dependency only. |
| `bindings/nodejs` | `@oidc-exchange/node` | Node.js bindings via napi-rs. |
| `bindings/lambda` | `@oidc-exchange/lambda` | AWS Lambda event adapter wrapping `@oidc-exchange/node`. |
| `bindings/python` | `oidc-exchange` (PyPI) | Python bindings via PyO3/maturin. |

### Dependency rules

- `core` depends on nothing infrastructure-specific (no AWS SDKs, no HTTP clients).
- `adapters` and `providers` depend on `core` for trait definitions.
- `server` depends on `core`, `adapters`, and `providers`.
- `ffi` depends on `server` (for bootstrap module), `core`, `adapters`, and `providers`.
- `test-utils` depends only on `core`.
- `bindings/nodejs` and `bindings/python` depend only on `ffi`.

These boundaries are enforced by the Cargo workspace. If `core` compiles, the domain logic is free of infrastructure coupling.

### Adding a new adapter

1. Define the implementation in `crates/adapters/src/`.
2. Implement the relevant port trait from `crates/core/src/ports/`.
3. Add a builder function (e.g., `from_config()`) that constructs the adapter from the TOML config.
4. Wire it into the adapter selection in `crates/server/src/bootstrap.rs`.
5. Add tests — use wiremock for HTTP-based adapters, Docker services for database adapters.

### Adding a new identity provider

1. If the provider follows standard OIDC, it only needs a config entry — no code.
2. If the provider has quirks (like Apple), add a module in `crates/providers/src/` implementing `IdentityProvider`.
3. Add an adapter name and wire it into provider construction in `crates/server/src/bootstrap.rs`.

## Documentation

The canonical source for all documentation is `apps/website/src/content/docs/`. It is the Astro + Starlight content collection that the website at `apps/website/` renders and publishes to oidc-exchange.iamstan.dev.

**Edit the documentation directly in `apps/website/src/content/docs/`.** Changes appear on the website on the next deploy.

### Structure

```
apps/website/src/content/docs/
├── getting-started/     # Introduction, installation, quick-start
├── guides/              # Configuration, providers, API reference, Node.js, Python, Docker
├── deployment/          # AWS Lambda, ECS Fargate, container, Linux server scenarios
├── architecture/        # Architecture overview, adapter documentation
├── contributing/        # Contributing/development guide
└── security/            # Dependency and signing-path policies
```

### Code examples in docs

Code examples shown in documentation pages must match the actual code in the `examples/` directory. When updating an example, update both the `examples/` code and the corresponding documentation page.

## Code Standards

### Formatting and linting

```bash
# Rust
cargo fmt --all
cargo clippy --workspace -- -D warnings

# Node.js / TypeScript (any workspace: bindings/nodejs, bindings/lambda, apps/*)
cd bindings/nodejs && pnpm format && pnpm lint && pnpm typecheck

# Python
cd bindings/python && uv run ruff format . && uv run ruff check . && uv run pyright
```

All must pass with zero warnings/errors before pushing.

### Error handling

- Use `thiserror` for error enums. All domain errors are in `crates/core/src/error.rs`.
- Return domain errors from service methods. The server crate maps these to HTTP responses.
- Do not use `.unwrap()` outside of tests.

### Configuration

- New config fields go in `crates/core/src/config.rs` as strongly-typed structs with serde.
- All secrets use `${VAR_NAME}` placeholder syntax — never hardcode secrets in TOML defaults.
- New config sections need a corresponding entry in `config/default.toml`.

### Commit messages

Write concise commit messages that describe *what* changed and *why*. Use `jj describe` to set the current change's description.

```
fix: reject expired refresh tokens before database lookup

The previous flow hit the database before checking expiry,
adding unnecessary load during token storms.
```

Prefix with a type when it helps clarity: `fix:`, `feat:`, `refactor:`, `test:`, `docs:`, `chore:`.

## Releasing

Releases are cut by pushing a Git tag. Pushing `vX.Y.Z` triggers
[`.github/workflows/release.yml`](.github/workflows/release.yml), which builds every
artifact and publishes to npm, PyPI, and the container registries via OIDC **trusted
publishing** — there are no long-lived registry tokens in the repo.

### What gets published

| Artifact | Registry | Notes |
|----------|----------|-------|
| `@oidc-exchange/node` + 4 platform binaries (`@oidc-exchange/{darwin-arm64,linux-arm64-gnu,linux-x64-gnu,win32-x64-msvc}`) | npm | trusted publishing, **staged** (needs manual approval) |
| `@oidc-exchange/lambda` | npm | trusted publishing, staged |
| `oidc-exchange` (abi3 wheels + sdist) | PyPI | trusted publishing |
| `antstanley80/oidc-exchange` | Docker Hub + `ghcr.io` | multi-arch (amd64 + arm64) |

### Authoring changesets

Every user-facing change ships a [changeset](.changeset/README.md) describing the release
impact:

```bash
pnpm changeset
```

Select **`@oidc-exchange/node`** for any release-worthy change (Rust, Python, or Node), pick
the impact (patch / minor / major), and write a one-line summary that becomes the changelog
entry. The published npm packages are a `fixed` group, so they always share one version, and
that number is also the canonical Rust workspace version. Commit the `.changeset/*.md` file
with your change.

You usually don't need to. On same-repo PRs the `Auto changeset` workflow commits
`.changeset/auto-pr-<n>.md` from the PR title and body: `feat` → minor, `fix`/`perf`/`revert` →
patch, `!` or a `BREAKING CHANGE:` line → major, and any other type (`chore`, `docs`, `ci`,
`refactor`, …) → no changeset (any generated file is removed). The file is regenerated when you
edit the title or body, and deleting it by hand is undone on the next push. Write your own
`.changeset/*.md` to override it (the generated file is removed), or add the `no-changeset`
label to opt out. Fork PRs are skipped. Commits made with `GITHUB_TOKEN` do not trigger CI, so
the generated commit has no check runs of its own, and you must fetch it (`jj git fetch`) before
your next push.

### Step 1 — apply the pending changesets

The `Version Packages` workflow (`.github/workflows/version-packages.yml`) does this for you:
on every push to `main` with pending changesets it opens or updates a
`chore(release): version packages` PR containing exactly what `pnpm changeset:version` produces.
Run the docs pass (step 2) before you merge it. Merging that PR replaces the manual bump below
and step 3; continue at step 4 (tag). Note that PRs opened with
the default `GITHUB_TOKEN` do not trigger CI, so close and reopen the PR (or push an empty
commit) to run the checks before merging. The bot pushes through the GitHub API and the
checkout keeps `persist-credentials: false`.

To do it by hand instead, consume the pending changesets to bump every manifest and
write the changelogs:

```bash
pnpm changeset:version
```

This runs `changeset version` (bumps the six `@oidc-exchange/*` packages and writes their
`CHANGELOG.md`), then `scripts/post-changeset-version.mjs`, which projects the resolved
version onto the rest of the polyglot repo, in lockstep:

- `Cargo.toml` (workspace version) and regenerates `Cargo.lock`
- `bindings/python/pyproject.toml` and regenerates `bindings/python/uv.lock`
- `config/signing-path-policy.json` (the pinned `oidc-exchange-adapters@<version>` roots and paths)
- the `v<version>` pins in the install and verify examples in `README.md` and the website's
  `getting-started/installation.md` and `getting-started/quick-start.md` (don't edit them by hand)
- `pnpm-lock.yaml` (refreshed), mirrored into `bindings/nodejs/` and `bindings/lambda/`
- the `@oidc-exchange/*` ranges in `examples/nodejs/*/package.json`
- `apps/website/src/versions.json` (the docs Versions page)

`Cargo.toml` stays the source of truth for the number; the release workflow's `validate` job
re-checks that Cargo, node, and python all agree. Requires `cargo` and `uv` on `PATH`. It
does **not** commit, tag, or push — see steps 3 and 4.

### Step 2 — docs pass

Before the release is tagged, check that the docs describe everything it ships. The website
deploys from `main`, so a gap found after the tag stays live until someone notices.

With the Version Packages bot, land the fixes in a separate `docs:` PR and merge it before the
Version Packages PR. The bot regenerates its PR on every push to `main`, so commits pushed to it
are lost, and a `docs:` PR gets no changeset. On the manual path, commit the fixes with the bump.

1. **List what ships.** Read the new section of `bindings/nodejs/CHANGELOG.md`, then
   `git log --oneline v<previous>..main`. PRs with a `chore`, `docs`, or `ci` title get no
   changeset, so they are missing from the changelog but can still change what users see (#74
   changed how the installer is served without one).
2. **Check each change against the pages that describe it.** Paths are under
   `apps/website/src/content/docs/` unless they start at the repo root.

   | What changed | Check |
   |---|---|
   | HTTP routes, request and response shapes, status codes, audit events | `guides/api-reference.md`, `README.md`, `schemas/internal-api.schema.json` |
   | Config keys and defaults | `guides/configuration.md`, including the defaults table |
   | Node.js, Python, or Lambda bindings | `guides/nodejs.md`, `guides/python.md`, `deployment/aws-lambda.md` |
   | Installer, signing, download host | `getting-started/installation.md`, `getting-started/quick-start.md`, `README.md` |
   | Ports and adapters | `architecture/overview.md`, `architecture/adapters.md` |
   | Dependencies, advisories, crypto crates | `security/dependency-policy.md` against `config/advisory-policy.json` and `deny.toml`; `security/signing-path-policy.md` against `config/signing-path-policy.json` and the output of `node scripts/run-signing-path-policy.mjs` |

   The canonical specs under `.specs/` change with the code in the feature PR, so a mismatch
   between a spec and the website usually means the website is the stale one.
3. **Write the release notes.** Add a `## <version>` section to `RELEASE_NOTES.md` covering
   behaviour changes and anything an upgrader has to do: breaking changes, changed port
   signatures for out-of-tree adapters, new configuration that is off by default.
4. **Build the site** to catch broken links and MDX errors: `pnpm --filter website build`.

### Step 3 — land the bump on `main`

```bash
jj describe -m "release: v0.1.2"
jj bookmark set release/v0.1.2
jj git push --bookmark release/v0.1.2
```

Open a PR and merge it to `main`. Version bumps go through a PR like any other change — CI
must be green first.

### Step 4 — tag the release

Tag the **merged** commit on `main` and push the tag. jj has no native tag command, so this
is the one sanctioned use of the Git CLI (or create the tag from the GitHub Releases UI):

```bash
jj git fetch                        # pull the merged main
git tag v0.1.2 <merge-commit-sha>   # the squash-merge commit on main
git push origin v0.1.2
```

Pushing the tag starts the release workflow. Its `validate` job re-checks that `Cargo.toml`,
`bindings/nodejs/package.json`, and `bindings/python/pyproject.toml` all equal `0.1.2`; a
mismatch aborts before anything publishes.

### Step 5 — approve the staged npm packages

npm publishing is **staged**: the workflow uploads the packages but does not make them
public. Approve them to finish the npm release:

```bash
npm stage list
npm stage approve <id>              # or approve from the npmjs.com UI
```

PyPI and the container images publish without a manual step.

### Step 6 — verify `pnpm-lock.yaml`

The four `@oidc-exchange/*` platform packages live at `bindings/nodejs/npm/*`, which are
**workspace packages** (`pnpm-workspace.yaml` lists them, with `linkWorkspacePackages:
true`), so the root lockfile records them as `link:` entries — registry publication does
not change the lockfile. This step is a post-publish sanity check, not a refresh:

```bash
pnpm install                             # should produce no lockfile diff
CI=true pnpm install --frozen-lockfile   # verify it matches (the check CI runs)
```

If `pnpm install` does produce a diff (it will again if the platform packages ever stop
being workspace-linked — releases before 0.3.0 pinned them from the registry and needed a
post-publish refresh PR), commit the refreshed `pnpm-lock.yaml`, mirror it into
`bindings/nodejs/pnpm-lock.yaml` and `bindings/lambda/pnpm-lock.yaml`, and PR it to
`main`.

### Re-running a release

The workflow is idempotent. Its preflight queries npm, PyPI, and `ghcr.io` for the target
version and skips the build+publish job for any artifact already published, so a re-run
after a partial failure only does the outstanding work instead of failing on a
duplicate-version push.

## Running the Full Stack Locally

The `examples/aws-web/` directory contains a complete demo application (SvelteKit + CDK). For local development without AWS:

1. Start floci, a local AWS emulator that provides DynamoDB:

   ```bash
   docker run -d -p 4566:4566 floci/floci
   ```

2. Generate a local signing key:

   ```bash
   mkdir -p keys
   openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -pkeyopt ec_param_enc:named_curve -out keys/dev.pem
   ```

3. Create `config/local.toml` with `adapter = "local"` for key manager and DynamoDB pointed at `http://localhost:4566`.

4. Run:

   ```bash
   OIDC_EXCHANGE_ENV=local cargo run
   ```

The server starts on `http://localhost:8080`. Use the `/health` endpoint to verify it's running.
