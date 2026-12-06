---
"@oidc-exchange/node": patch
---

A missing storage or signing adapter is now reported as missing, not as `unknown repository adapter: oidc`

The committed defaults set `repository.adapter` and `key_manager.adapter` to `"oidc"` as a stand-in for "not chosen yet". When a deployment's own settings never reached the service, that stand-in was used, and the service failed at startup with `unknown repository adapter: oidc` (or `unknown key_manager adapter: oidc`), naming a value nobody wrote. Settings can be lost in several ways: there is no `config/` directory in the working directory (for example, a container with no config mounted), `OIDC_EXCHANGE_ENV` names an overlay file that does not exist, a section or key name is misspelt and ignored (`[repositories]`), or an override variable uses a single underscore (`OIDC_EXCHANGE__REPOSITORY_ADAPTER`). `oidc-exchange config check` passed such a config.

Both keys now have no default. If a key the server needs is not set, startup fails with an error that names the key, the `OIDC_EXCHANGE__…` variable that sets it and the accepted values, and says that unknown names are ignored and that a missing overlay file is skipped.

Each adapter key (`key_manager`, `repository`, `session_repository`, `user_sync`, `audit`, `rate_limit.store`, `telemetry.exporter` and `providers.<name>.adapter`) now accepts only its own values. A value that belongs to another key fails at load and in `config check`, not when the service is built. The error names the key, the value received and every accepted value, and says where the value came from: a config file, the TOML passed to a binding, an environment variable, or a `${VAR}` placeholder. A value that does not look like an adapter name, such as a URL expanded from the wrong placeholder, is not printed.

**Upgrading needs action only if your config sets an adapter key to a value that key does not use.** Before, a config could start with such a value if the server never built that adapter, for example `adapter = "oidc"` under `[key_manager]` (copied from the old defaults) on an `admin` instance, or a storage or key adapter name such as `"sqlite"` for `user_sync.adapter` while user sync is disabled. Such a config now fails at load. Remove the line or correct the value. Run `oidc-exchange config check` to find such values before you upgrade. The wording of these configuration errors has also changed, so update any tooling that matches on it.
