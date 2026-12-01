---
title: Dependency Policy
---

# Dependency advisory policy

**Effective:** 2026-08-23  
**Owner:** Ant Stanley  
**Review cadence:** on every exception review date, dependency change, and tagged release

The machine-readable source is `config/advisory-policy.json`. Cargo (`Cargo.lock`), pnpm (`pnpm-lock.yaml`, including every workspace importer), and Python (`bindings/python/uv.lock`) are resolved, committed graphs. Direct and transitive packages receive the same policy. High and critical vulnerabilities fail unless an exact advisory/package/version exception is active. Unmaintained and yanked packages warn. Scanner, network, database-update, malformed-output, and incomplete-output failures fail closed and are never reported as a clean graph.

CI reports allowed exceptions and warnings while still blocking unknown or expired high-severity findings. Tagged release runs the identical evaluation before `validate`, so every build and publish path depends on a successful policy job. Scanner versions are `cargo-deny 0.22.2`, `pnpm 12.25.1`, and `pip-audit 2.10.1`; pip-audit and its dependency closure are provisioned from committed fully hashed binary requirements. Scans consume frozen locks and never run dependency update commands.

Exceptions cannot contain ranges or wildcards. Each records advisory ID, exact package/version and `=version` range, rationale, owner, expiry, and review date. There are currently no exceptions in any ecosystem. The earlier Cargo and pnpm exceptions were retired as the affected dependencies were upgraded or removed; the last, RUSTSEC-2026-0459 for the bundled SQLite in `libsqlite3-sys 0.37.0`, was retired when `sqlx` 0.9.1 allowed the patched `libsqlite3-sys`. Nothing is suppressed outside this file either: `deny.toml` no longer ignores RUSTSEC-2023-0071 (the Marvin timing attack on `rsa`), because `rsa` 0.10.0 uses constant-time arithmetic and the advisory no longer matches.

To review, provision `pip-audit==2.10.1` from `config/pip-audit-requirements.txt` with `uv pip install --require-hashes --only-binary=:all:` in an isolated environment, put that environment on `PATH`, then run `node scripts/run-advisory-scans.mjs`. The frozen Python audit input is the nonempty build graph exported from the committed `build` dependency group: `maturin==1.16.0`, which has no runtime dependencies on Python 3.11+. The `[build-system].requires` pin and build group intentionally use the same exact maturin version. The abi3 package has no production runtime Python dependencies; that separately empty runtime graph is not substituted for the build audit. Treat a scanner/database/network failure separately from findings. Do not update locks to make the gate green without a separately reviewed dependency change. Before extending an exception, revalidate reachability and record a new bounded date and rationale.

CI and release provision `cross` and `cargo-deny` with a pinned `cargo-binstall` (installed through the SHA-pinned `taiki-e/install-action`) using the literal command `cargo binstall --strategies crate-meta-data … cross@0.2.5`. This downloads only the crate authors' own GitHub release binaries and never falls back to compiling from source or to the third-party QuickInstall mirror; `cargo-deny` is fetched from its own GitHub release with explicit `--pkg-url`. Workflow policy rejects missing, ranged, prerelease, or variable-only crate versions and any binstall invocation without `--strategies crate-meta-data`; release jobs remain least privilege and attest the bytes produced by this pinned tool.
