---
"@oidc-exchange/node": patch
---

Configuration settings that have no effect are now reported, and start-up errors print as plain messages

A key that no setting reads, such as a misspelt `[repositories]` section, an `adaptor` key or an `OIDC_EXCHANGE__REPOSITORY_ADAPTER` variable with one underscore too few, is still ignored, but the service now logs a warning for it at startup. The warning names the key's full path (`repository.sqlite.pth`) and the file or environment variable that set it, never its value. Keys inside tables whose keys you choose, such as a provider table or `[token.custom_claims]`, are accepted as before and not reported. When `OIDC_EXCHANGE_ENV` names an overlay file that does not exist, the service still starts, and now logs a warning naming the file it looked for. `oidc-exchange config check` prints the same warnings on stderr, each starting with `warning: `. The language bindings log them through the service's logger when an instance is created.

An adapter selected without the table that configures it, such as `repository.adapter = "dynamodb"` with no `[repository.dynamodb]` table, now fails `oidc-exchange config check` with the error the server prints, `repository.adapter is 'dynamodb' but [repository.dynamodb] section is missing`. Before, the check passed and only the server refused to start. The same applies to the session store, key manager, SQS audit and webhook user sync tables.

The server binary now prints a startup error on stderr as `Error: ` followed by the message, instead of the error's internal form (`Error: ConfigError { detail: "…" }` with escaped quotes). The exit status is still non-zero.

`oidc-exchange config check` now also runs the settings checks of each `oidc` provider, so a provider with no `client_id` fails the check with the error the server prints, `provider 'google': missing 'client_id'`.

Secrets no longer appear in what the service prints about its configuration:

- `internal_api.shared_secret`, `user_sync.webhook.secret`, `repository.postgres.url` and `session_repository.valkey.url` are no longer quoted in the error for a value that is not a string, such as a secret written in a file without quotes.
- A URL quoted in a configuration error no longer shows a `user:password@` written before its host, or its query string.
- A file that is not valid TOML is reported by line and column. The error used to quote the line, which showed a secret that was missing its closing quote.
- The summary `config check` prints on success now shows `<redacted>` for `repository.postgres.url`, `session_repository.valkey.url` and a provider's `client_secret`. It used to print them in full.

A secret made only of digits can now be set through its `OIDC_EXCHANGE__…` environment variable. Before, the value was read as a number and the service refused to start. This applies to the four settings above and to `providers.<name>.client_secret`, which was silently dropped.

**Upgrading needs no action.** No config that loaded before is refused, except one the server already refused at startup: one that selects an adapter without its table, or an `oidc` provider with invalid settings. If you run `config check` in a pipeline, that step now fails on such a config, and any tool that reads the binary's stderr or the `config check` summary sees the new forms. Check new startup warnings for misspelt keys.
