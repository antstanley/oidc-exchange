# @oidc-exchange/node

## 0.8.0

### Minor Changes

- [#148](https://github.com/antstanley/oidc-exchange/pull/148) [`6b8b644`](https://github.com/antstanley/oidc-exchange/commit/6b8b6448f4b61e596cc04f85194125a9f70c9271) Thanks [@antstanley](https://github.com/antstanley)! - Recount the DynamoDB user counts with `POST /internal/stats/recount`, without stopping the service

  On DynamoDB, the user counts in `GET /internal/stats` come from a counter item that 0.3.0 added. A table that holds users from before 0.3.0 undercounts them, and a status change of such a user can take a count below zero, which reads as `0`. Until now the only fix was to stop every writer, count the users by hand and write the totals to the counter item.

  `POST /internal/stats/recount` now recounts them while the service keeps running. Start a recount with `POST /internal/stats/recount?start=true`, then call `POST /internal/stats/recount` until `state` is no longer `running`. Each call does one step of about ten seconds and returns `{ "state", "examined", "counted" }`. The counts start from zero and are partial until `state` is `complete`. Only `start=true` starts a recount, and never while one is running: it then carries on with that one, so two starts at once start one recount. A call without `start` only carries on with a running recount; when none is running it changes nothing and reports the state of the counts: `complete` after a recount completed, `needed` when a stored count is unusable, and `idle` when no recount has completed on them. So a last call sent twice, a second client, or a call that only checks the state never sets the counts to zero. A `start` other than `true` or `false` is a `400` (`invalid_request`). Sign-ups and status changes made while it runs are counted correctly, a call that fails can simply be repeated, and several clients can step the same recount at once. It reads the whole table once with strongly consistent reads and writes each user's item once, and it needs no DynamoDB permission beyond those the service already has. PostgreSQL and SQLite count the users on every request, so for them the call does nothing and answers `complete` at once.

  `GET /internal/stats` now says when the service knows the user counts to be wrong: `users.recount` is `"needed"` when a stored count was unusable and is shown as `0`, and `"running"` while a recount has not finished. The field is absent otherwise, and PostgreSQL and SQLite never send it.

  To support this, DynamoDB user items get a `counted_in` attribute and the counter item an `epoch`, and every sign-up and status change is conditioned on them. A table that has never been recounted works as before.

  **Upgrading needs no action,** but if your DynamoDB table holds users from before 0.3.0, or `GET /internal/stats` shows `"recount": "needed"`, run the recount once. Run it only when every instance has been upgraded, and don't roll back to an older version afterwards: an older instance writes users without the new attributes, which makes the counts drift again until the next recount. Embedders that implement `UserRepository` themselves get default implementations of the two new methods, `count_users` and `recount_users(mode: UserRecountMode)`, which are right for a store that counts its users on every call.

- [#94](https://github.com/antstanley/oidc-exchange/pull/94) [`1207e8b`](https://github.com/antstanley/oidc-exchange/commit/1207e8bb39caca5af4af97995d523440ee322266) Thanks [@antstanley](https://github.com/antstanley)! - Rotate signing keys without breaking existing tokens, and add P-384 support for local keys

  You can now switch to a new access token signing key without breaking tokens that are already in use, and local signing keys now support P-384 (`ES384`) alongside Ed25519. Extra public keys go under `[key_manager.verification_keys.<name>]`—they are published at `/keys` so other services can verify tokens signed by them, but `oidc-exchange` never uses them to sign new tokens.

  This change responds to the NSA's December 2026 advisory on moving to post-quantum cryptography, which recommends RSA-3072 or P-384 as the minimum baseline for traditional (non-post-quantum) keys. [Some cryptographers interpret this guidance](https://words.filippo.io/nsa-advisory/) as a warning about 256-bit curves such as Ed25519 and P-256, although no attack has been published. P-384 is an interim step while post-quantum signing standards mature—it is not post-quantum itself.

  **Upgrading**

  - **Existing setups keep working.** Ed25519 and P-256 keys still sign tokens as before, though the service logs a startup warning for each published key that uses them.
  - **Switching to P-384:** Follow the new "Rotate signing keys" guide. Before starting, make sure every app and API that verifies your tokens supports `ES384` and looks up public keys by the token's key ID (`kid`).
  - **Using the updated example configs:** The example configs now expect a P-384 key, so reusing an old Ed25519 key with them will cause startup to fail. Generate a new P-384 key if you copy them. (The SQLite example's `setup.sh` leaves an existing key file untouched.)
  - **Upgrading the AWS examples:** Both AWS examples now create a P-384 KMS key. Applying the updated stack to an existing deployment creates a new signing key and schedules the old one for deletion. Access tokens signed by the old key will stop verifying until clients refresh, and sign-in and refresh can fail briefly during deployment (for a few minutes on ECS). Users whose app tries to refresh during that interruption may have to sign in again. Read the upgrade section in each example's README before deploying.
  - **PostgreSQL without migration permissions:** At startup, the service verifies that the required unique index exists on its own `users` table (preventing duplicate user records). Previously, a matching index in a different schema could satisfy this check. If your own `users` table is missing that index, startup will now fail.

  **TLS**

  - PostgreSQL TLS connections now offer hybrid post-quantum key exchange (`X25519MLKEM768`). If your PostgreSQL server supports it, it is used automatically; otherwise, connections fall back to standard TLS.

  **AWS KMS errors**

  - When a KMS call fails, the service log now includes the reason AWS gave, such as a missing key or a denied permission. Previously it said only `service error`. Responses to clients are unchanged.

- [#111](https://github.com/antstanley/oidc-exchange/pull/111) [`8ce0fe0`](https://github.com/antstanley/oidc-exchange/commit/8ce0fe09f1c5bf876826bee056a90d75f343051f) Thanks [@antstanley](https://github.com/antstanley)! - Return the verified `redirect_uri` to your consent page

  `GET /internal/oauth/transactions/{txId}` now includes `redirect_uri`, the address the user's browser is sent to once they approve or deny access. Show it on your consent page. The service has checked it against the addresses registered for the client, while `client_name`, `client_uri` and `logo_uri` don't prove who is asking. You can also check the `redirect_to` you get back from `/approve` or `/deny` against it before you redirect the browser.

  If you validate this response against `schemas/internal-api.schema.json`, update your copy, because older copies reject the new field.

### Patch Changes

- [#154](https://github.com/antstanley/oidc-exchange/pull/154) [`719d911`](https://github.com/antstanley/oidc-exchange/commit/719d911c5e2359d0299d48092acbc2d25afa5da3) Thanks [@antstanley](https://github.com/antstanley)! - Configuration settings that have no effect are now reported, and start-up errors print as plain messages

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

- [#151](https://github.com/antstanley/oidc-exchange/pull/151) [`ff18d70`](https://github.com/antstanley/oidc-exchange/commit/ff18d70f8e56d70ef69b4f0cefac46c79ef3c6b7) Thanks [@antstanley](https://github.com/antstanley)! - Refuse a `Content-Length` that is not plain digits, such as `+16`, in the bindings

  RFC 9110 defines `Content-Length` as one or more digits. The bindings' request normaliser read the value with Rust's integer parser, which also takes a leading `+`, so a request with `Content-Length: +16` and a 16-byte body was served. A value containing a non-ASCII or control character, such as `١٦` in Arabic-Indic digits, was dropped as an invalid header, so that request was served as if it had declared no length. The Python WSGI app read the value with `int()`, which also takes a sign, surrounding whitespace, underscores (`1_6`) and non-ASCII digits, and read the body on the strength of it. Under Werkzeug's development server, wsgiref and Django's `runserver`, which pass the header on unchecked, the signed form reached the service. A proxy in front that reads such a value differently from the service is the setup for request smuggling. The standalone server was not affected: hyper already accepts only digits.

  The normaliser behind the Node, Lambda and Python bindings now accepts only one or more ASCII digits that fit a 64-bit integer, and answers anything else with the empty `400` it already gave for a value that is not a number. The WSGI app applies the same rule before it reads the body, including to a number too large for 64 bits, which it used to answer with `413`. Leading zeros are still accepted, as the RFC allows. A repeated `Content-Length` passes only when every value is valid under the same rule and equals the body's length, and a comma-joined list such as `16, 16` is still refused.

  Upgrading needs no action. A client that sends a signed or non-ASCII `Content-Length` now gets a `400`.

- [#139](https://github.com/antstanley/oidc-exchange/pull/139) [`3874cfd`](https://github.com/antstanley/oidc-exchange/commit/3874cfd639dd3083742c2e6904214ad04c3ceff5) Thanks [@antstanley](https://github.com/antstanley)! - With DynamoDB, ending all of a user's sessions no longer misses a token that was replaced while it ran

  This affects you only if you store sessions in DynamoDB.

  Ending all of a user's sessions (`DELETE /internal/users/{id}/sessions`, or a suspension or deletion) reads the user's session list, deletes what it names, and then empties the list, unless the list has changed in the meantime. It checked only the list of live sessions. If the user signed in, refreshed that new session and signed out again while it ran, the list of live sessions was back as it was, and the list was emptied. The token replaced by that refresh was then still stored, but no longer listed. Until it expired (`refresh_reuse_retention`, 24 hours by default), sending it again was taken for a stolen token each time, recorded as a `refresh_token_reuse` audit event, and ending the session found nothing to end. No live session survived.

  The list is now emptied only if none of it has changed, and otherwise the service reads it again and deletes what it names, as it already did for a sign-in or a refresh.

  **Upgrading needs no action.** The fix is complete once every instance runs the new version.

- [#150](https://github.com/antstanley/oidc-exchange/pull/150) [`d8b6c12`](https://github.com/antstanley/oidc-exchange/commit/d8b6c12165c18fd9157ecff98042f21f0b6455f2) Thanks [@antstanley](https://github.com/antstanley)! - With DynamoDB, revoking a session that was already signed out no longer counts one record too many

  This affects you only if you store sessions in DynamoDB.

  When a refresh token that was replaced is sent again, or a session is revoked with its access token, the service removes everything left of that session and records how many records it removed as `sessions_revoked` in the audit event (`refresh_token_reuse`, `token_revocation`, `oauth_code_replay_detected`). If the session had been refreshed and then signed out, DynamoDB counted the token that was signed out as well, although nothing of it was left to remove: after one refresh and a sign-out it reported 2 where the other stores report 1. A retirement record that had already expired was counted in the same way. What was removed was always right; only the number was wrong.

  The count now includes only the records that were actually there to delete, as with the other stores. The records are deleted one at a time instead of in batches of 25, up to 25 at once, which uses the same write capacity and no reads.

  **Upgrading needs no action.**

- [#140](https://github.com/antstanley/oidc-exchange/pull/140) [`39b1373`](https://github.com/antstanley/oidc-exchange/commit/39b1373c46eb705428d51b1202fc1c10eee9570f) Thanks [@antstanley](https://github.com/antstanley)! - Keep `GET /internal/stats` working on a DynamoDB table that holds users from before 0.3.0

  On DynamoDB, the user counts in `GET /internal/stats` come from a counter item that 0.3.0 added. It only counts users created since then. When you suspended, reactivated or deleted an older user, the count for the status the user left could go below zero. From then on `GET /internal/stats` answered `500`, and so did the admin console's dashboard, until enough new users were counted in that status again.

  A count below zero, or one that is not a whole number, now reads as `0`, and the service logs a warning with `counter_clamped = true`, the status and the stored value. Each process logs it when it first reads such a count, when the stored value changes, and once an hour after that, not on every request. PostgreSQL and SQLite count the users on each request and were not affected.

  **Upgrading needs no action.** The counts are still too low on such a table until it is recounted: users from before 0.3.0 are missing from them, and a count that went below zero shows `0`. To correct them, run the recount, `POST /internal/stats/recount?start=true`, which works while the service runs (see the entry on recounting the DynamoDB user counts).

- [#149](https://github.com/antstanley/oidc-exchange/pull/149) [`5523a7b`](https://github.com/antstanley/oidc-exchange/commit/5523a7b65fa55fb7affff2dbae17dc40c3b4bcab) Thanks [@antstanley](https://github.com/antstanley)! - With DynamoDB, session items no longer carry the unused GSI1 keys

  This affects you only if you store sessions in DynamoDB.

  Session and replaced-token items no longer carry `GSI1pk` and `GSI1sk`. No version since 0.3.0 queries the `GSI1` index, and 0.2.0 and earlier only ever look in it for keys that no item written since 0.3.0 has. Each session item is about 120 bytes smaller. If your table still has the index, sign-ins and refreshes no longer write to it: a refresh wrote to it three times before. Items written by earlier versions keep the attributes until they expire.

  **Upgrading needs no action.** You can keep the index or delete it; keep it while any instance of 0.2.0 or earlier uses the table, because those versions fail without it.

- [#120](https://github.com/antstanley/oidc-exchange/pull/120) [`5312d6d`](https://github.com/antstanley/oidc-exchange/commit/5312d6d953cdbaec006cea78134bb5426ee9cda5) Thanks [@antstanley](https://github.com/antstanley)! - Do not end a session in DynamoDB because its refresh token was sent twice at once

  A client can send the same refresh token twice at almost the same moment, for example from two browser tabs or because it retries a request. The service accepts this for a short time after a refresh (`refresh_rotation_grace`, 10 seconds by default). With DynamoDB, the second request could read the table while the first one was still being written, and see only half of it. The service then refused the token as unknown, or took it for a stolen one. In the second case it ended the session and recorded a `refresh_token_reuse` audit event, and the user had to sign in again.

  This affects you only if you store sessions in DynamoDB. It follows from how AWS describes DynamoDB transactions. Nobody has reported it.

  The service now reads everything that the answer depends on as of one moment. While DynamoDB refuses that because the session is being written, the service waits and tries again, 5 times in all. If that does not help, it returns `500 server_error`, and the client can send the same token again. A token that is really used again is still detected, and its session is still ended.

  A normal refresh reads the same as before. Looking up any other token takes as many requests as before but more read capacity: 5 units instead of 2 for an unknown token, and 11 instead of 3 for a token that has been replaced.

  Upgrading needs no new tables or indexes. **With DynamoDB, check your IAM policy.** This release needs every DynamoDB action listed under [IAM permissions](https://oidc-exchange.iamstan.dev/deployment/aws-lambda/#iam-permissions) in the AWS Lambda guide and [IAM roles](https://oidc-exchange.iamstan.dev/deployment/ecs-fargate/#iam-roles) in the ECS guide. The policies that the 0.7.0 docs gave left some out: the Lambda guide `dynamodb:BatchGetItem` and `dynamodb:Scan`, the ECS guide `dynamodb:BatchGetItem` and `dynamodb:Scan`, and the ECS Terraform example `dynamodb:BatchGetItem` and `dynamodb:BatchWriteItem`. If you copied one of them, add the missing actions. The fix is complete once every instance runs the new version.

- [#128](https://github.com/antstanley/oidc-exchange/pull/128) [`9f7b6b9`](https://github.com/antstanley/oidc-exchange/commit/9f7b6b9009cb94ab776aab764e6b87129c5db8e4) Thanks [@antstanley](https://github.com/antstanley)! - With DynamoDB, retry sign-ins that collide with another write, and date a replaced token when it is replaced

  These fixes affect you only if you store users or sessions in DynamoDB.

  - **Sign-ins that collide.** DynamoDB refuses a transaction while another one writes the same item, and writes nothing. A sign-in writes the user's session list, so it could collide with a refresh, sign-out or clean-up of another of the user's sessions, and fail with `500`. If it was an OAuth code redemption, the code was already used up, so the client had to start again. A sign-up writes the user counters, so two sign-ups at the same moment could collide the same way. Both now wait and try again, up to 5 times, as refreshes and sign-outs already did.
  - **A replaced token's grace period.** When a refresh also cleaned up the user's session list, the replaced token was dated before the clean-up instead of when it was replaced. A slow clean-up, up to 5 seconds on a throttled table, shortened `token.refresh_rotation_grace` by that much, so a client that retried its refresh could have its session ended as if its token had been stolen. The date is now taken just before the token is replaced.
  - **Status changes and scope changes that collide.** A status change that collided tried again at once and could collide again; it now waits first. Narrowing a session's scopes while it was being refreshed failed with an error; it now waits and tries again.
  - **A refresh during another refresh or sign-out.** A refresh could fail with `500` and a log entry about a corrupt session list, because it read the list while another request was writing it. It now reads it again before deciding.
  - **Single-use records.** Nonces, assertions and code redemptions are stored with their expiry to the nanosecond as well as to the second, so checking a record and claiming it again agree on whether it has expired. Records written by earlier versions still work, and earlier versions can read the new records, so instances of both can share a table during the upgrade.

  **Upgrading needs no action.** The fix is complete once every instance runs the new version.

- [#149](https://github.com/antstanley/oidc-exchange/pull/149) [`5523a7b`](https://github.com/antstanley/oidc-exchange/commit/5523a7b65fa55fb7affff2dbae17dc40c3b4bcab) Thanks [@antstanley](https://github.com/antstanley)! - With DynamoDB, ending a sign-in no longer scans the whole table

  This affects you only if you store sessions in DynamoDB.

  Three requests end a whole sign-in, with its live session and the tokens it replaced: `POST /revoke` with an access token, a replaced refresh token that is presented again (taken for a stolen one), and an authorization code that is redeemed a second time. On DynamoDB each of them read the whole table, under strong consistency, to find out whose sign-in it was, and read it twice when it found nothing. The cost grew with the table: on a table of 50,000 items one such scan read 21 MB, about 5,300 read units, and anyone holding a valid access token could repeat it as often as the rate limit allows. The service now passes the user it already knows from the token, the session or the code, and ending a sign-in reads that user's session list, as ending all of a user's sessions already did. When there is nothing to end, it costs one read. What is ended has not changed: the scan only found the user, and the session list decided what to delete.

  **Upgrading needs no action, and no new tables, indexes or permissions.** The session list is kept as before, so instances of the old and the new version can run side by side and each ends what the other started. `dynamodb:Scan` is still needed, to list users, to count active sessions, to sweep expired items and to recount the user counts.

  For Rust code that implements `SessionRepository` itself: `revoke_family` now takes the owning user's id before the family id, `revoke_family(user_id, family_id)`, and must remove nothing of a family that belongs to another user.

- [#118](https://github.com/antstanley/oidc-exchange/pull/118) [`ae81e68`](https://github.com/antstanley/oidc-exchange/commit/ae81e685a1536f25730d312542c11d28ee476843) Thanks [@antstanley](https://github.com/antstanley)! - Stop a user's session list in DynamoDB from growing until they cannot sign in

  With DynamoDB, the service keeps the list of each user's sessions in one item, and DynamoDB limits an item to 400 KB. Every sign-in and every token refresh added an entry, and the entries stayed after the session had expired or the user had signed out. Once the list was full, the user could no longer sign in, and soon their clients could no longer refresh either. Only ending all of the user's sessions emptied the list.

  This affects you if you store sessions in DynamoDB. A list is full after about 1,550 sign-ins or 6,400 refreshes by one user. A client that refreshes every 15 minutes takes about 66 days, and two such clients half as long.

  Sign-ins and refreshes now remove entries that are no longer needed. About 1 in 8 of them makes 2 to 5 more DynamoDB requests for this, which use about 100 read units for a user with a long list, and up to about 400 while a list is nearly full. The others make none.

  **If a user is already locked out,** they can sign in again after you upgrade. To let them in before that, end all their sessions with `DELETE /internal/users/{id}/sessions`.

  A list can still fill up if one user has about 1,500 live sessions, or if their clients refresh about 6,000 times within `refresh_reuse_retention` (24 hours by default).

  Upgrading needs no new tables or indexes. **With DynamoDB, check your IAM policy.** This release needs every DynamoDB action listed under [IAM permissions](https://oidc-exchange.iamstan.dev/deployment/aws-lambda/#iam-permissions) in the AWS Lambda guide and [IAM roles](https://oidc-exchange.iamstan.dev/deployment/ecs-fargate/#iam-roles) in the ECS guide. The policies that the 0.7.0 docs gave left some out: the Lambda guide `dynamodb:BatchGetItem` and `dynamodb:Scan`, the ECS guide `dynamodb:BatchGetItem` and `dynamodb:Scan`, and the ECS Terraform example `dynamodb:BatchGetItem` and `dynamodb:BatchWriteItem`. If you copied one of them, add the missing actions. Without `dynamodb:BatchWriteItem`, a removal fails whenever it finds an expired item that DynamoDB has not deleted yet, so the list can still fill up. The fix is complete once every instance runs the new version.

- [#101](https://github.com/antstanley/oidc-exchange/pull/101) [`73be6a5`](https://github.com/antstanley/oidc-exchange/commit/73be6a551598abc9657f486dd66e89e83db6d170) Thanks [@antstanley](https://github.com/antstanley)! - Enforce the limit on failed sign-ins

  `rate_limit.per_ip_failures` (10 by default) counted failed sign-ins and token refreshes but never refused anyone. An address that reaches the limit now gets `429 slow_down` until the rate-limit window ends, one minute by default.

  **Check this before you upgrade.** The block applies to every request from that address to `/token`, `/revoke`, `/nonce`, `/authorize` and `/callback`, including valid ones. If your application's backend calls the service for its users, they all share the backend's address, so ten failures within a minute block everyone until the window ends. In that case raise `per_ip_failures`, or set it to `0` to keep the old behaviour.

  If you embed the service with `@oidc-exchange/node`, these limits apply only when your server passes `peerAddress`. The Express, Fastify, Hono and SvelteKit examples now do. A Next.js route handler cannot see the address, so they do not apply there, nor with the Python binding.

- [#131](https://github.com/antstanley/oidc-exchange/pull/131) [`921cc6d`](https://github.com/antstanley/oidc-exchange/commit/921cc6d5059db895760ad248fc25d87dc5baade2) Thanks [@antstanley](https://github.com/antstanley)! - Count requests that are still running against the failed sign-in budget

  `rate_limit.per_ip_failures` limits how many sign-ins and refreshes from one address can fail in a window. The service checked the budget before a request and counted a failure after it. Requests sent at the same moment were all checked before any of them had failed, so an address could make up to `per_ip` guesses at once instead of `per_ip_failures`.

  Each request now holds one unit of the budget while it runs, and gives it back when it ends unless it failed. Once the failures counted and the requests still running reach `per_ip_failures`, the next request from that address gets `429 slow_down` with `Retry-After: 1`. One address can therefore run at most `per_ip_failures` (10 by default) sign-ins, refreshes and other throttled requests at the same moment. Failures already counted in the window lower that number further. A request refused this way is not counted as a failure. If an application backend sends more than that in parallel from one address, raise `per_ip_failures`.

  `Retry-After` is now rounded up to whole seconds, on the public routes and for operator sign-ins. A client that waited as long as it was told could be refused again for the last fraction of a second.

  If you implement the `RateLimiter` port yourself, nothing breaks: the new `reserve` and `release` methods default to the old behaviour, in which parallel requests can still overspend the budget. A limiter that wraps another one must forward both methods, or the wrapped limiter holds nothing.

- [#112](https://github.com/antstanley/oidc-exchange/pull/112) [`3b58fdf`](https://github.com/antstanley/oidc-exchange/commit/3b58fdf3da8bc5382e920b5d0f348e55b66db7be) Thanks [@antstanley](https://github.com/antstanley)! - Revoke and narrow any of a user's sessions, not just the newest 50

  If a user had more than 50 live sessions, the service could not find the older ones by their session ID, so requests to end or restrict them did nothing:

  - `DELETE /internal/users/{id}/sessions/{sessionId}` returned `404`, and the session stayed live.
  - `PATCH /internal/users/{id}/sessions/{sessionId}/scopes` returned `404`, and the session kept its old scopes.
  - `POST /revoke` with an OAuth client's access token returned its usual `200`, and the session stayed live.

  All three now search every live session the user has.

  **Check this after you upgrade.** That `404` looked the same as the one for a session that has already ended, so your application may have treated the session as ended or restricted when it was not. If any of your users could have had more than 50 live sessions, repeat those requests for them, or end all of a user's sessions with `DELETE /internal/users/{id}/sessions`.

  `GET /internal/users/{id}/sessions` still returns the newest 50. Ending all of a user's sessions, ending all sessions of one kind, and revoking with a refresh token were not affected.

- [#123](https://github.com/antstanley/oidc-exchange/pull/123) [`3f5bf90`](https://github.com/antstanley/oidc-exchange/commit/3f5bf901d7ab9527cb3dcc90c8c5de5bf809aa92) Thanks [@antstanley](https://github.com/antstanley)! - Let you finish deleting a user when the deletion failed halfway

  `DELETE /internal/users/{id}` marks the user as deleted, and then cancels their OAuth authorization codes and revokes their sessions. If one of these last steps failed, or the request was cut off, you could not remove what was left. Deleting the user again returned `400`, and every session endpoint returned `404` for a deleted user.

  Nobody could sign in or refresh with those sessions. But they stayed stored and counted until they expired, with IP address, location and user agent.

  `DELETE /internal/users/{id}/sessions` now also works for a deleted user. If a deletion fails with a `5xx` error or a `408` timeout, or you get no answer:

  1. Send it again. `200` means that the user is deleted and nothing is left. If it fails as before, or with `409 conflict`, repeat this step.
  2. If the answer is `400 invalid_request`, the user was already deleted. Call `DELETE /internal/users/{id}/sessions` without `session_kind`, and repeat it until it answers `200`. Then nothing is left. With `session_kind` it also answers `200`, but it leaves the sessions of the other kind.

  **Not sent later:** after step 2, the `user_deleted` audit event and the `user.deleted` webhook of the deletion may be missing. The audit log has an `all_sessions_revoked` event for the call in step 2. If another system relies on the webhook, tell it about the deletion yourself.

  **If your code relies on the `404`:** `DELETE /internal/users/{id}/sessions` now returns `200` for a deleted user, with `"sessions_revoked": 0` if nothing was left. To find out whether a user is deleted, look at `status` in `GET /internal/users/{id}`. An unknown user is still `404`, and so are the other session endpoints for a deleted user.

  **Upgrading needs no action.** Until every instance runs the new version, an old one can still answer `404`. Send the request again then.

  **Deletions that failed before you upgraded** can be finished in the same way. Only deletions from the last `token.refresh_token_ttl` (30 days by default) can have left sessions that have not expired. To find them, look for users whose `status` is `deleted` and who have no `user_deleted` event in the audit log. If you deleted users with `PATCH /internal/users/{id}`, look for a `user_updated` event instead. Calling `DELETE /internal/users/{id}/sessions` for a user with nothing left does no harm. It only adds an audit event.

- [#126](https://github.com/antstanley/oidc-exchange/pull/126) [`02c189f`](https://github.com/antstanley/oidc-exchange/commit/02c189fc9efcc76d6be2fad2acfe5fb53ae19fe6) Thanks [@antstanley](https://github.com/antstanley)! - Resolve the client address only from the entries your proxies wrote

  Behind a proxy listed in `server.trusted_proxies`, a client could choose the address the service resolved for it. The service kept only the first 1,024 characters of `X-Forwarded-For` and read only its first line, then picked an entry from the right. A long header pushed the address the proxy appended out of view, and a proxy that added its own line was not read at all. A client could then pose as a different address on every request, which escaped `per_ip` and `per_ip_failures`, or spend another address's failed sign-in budget and lock it out, and the forged address was stored with sessions and audit events. A header with more than 16 entries also fell back to the proxy's own address.

  The service now reads every `X-Forwarded-For` line in order and counts `trusted_proxy_hops` entries from the right-hand end. It reads nothing to the left of that entry, so how long the client's part is, how many entries or lines it holds, or whether it is valid text no longer matters. An IPv4-mapped peer such as `::ffff:10.0.0.5` now matches IPv4 ranges in `trusted_proxies`, and is recorded in its IPv4 form. A range you wrote in the mapped form, such as `::ffff:10.0.0.0/104`, still matches.

  Deployments without `server.trusted_proxies` are unaffected. Upgrading needs no action.

- [#145](https://github.com/antstanley/oidc-exchange/pull/145) [`8222530`](https://github.com/antstanley/oidc-exchange/commit/822253031448b861b96ee564952b83fbd2bb15a0) Thanks [@antstanley](https://github.com/antstanley)! - Answer an internal API request body the service cannot use with `400 invalid_request`

  The internal routes that take a JSON body answered a body they could not use in axum's plain text: `422` for a missing or unknown field, a value of the wrong type, or an unsupported value, such as an `error` other than `access_denied`, `invalid_scope`, `server_error` or `temporarily_unavailable` on `POST /internal/oauth/transactions/{txId}/deny`; `400` for text that is not JSON; and `415` without `Content-Type: application/json`. The published contract, `schemas/internal-api.schema.json`, promises `400 (invalid_request)` in the JSON error envelope, and the admin console reported these answers as `unknown_error` with no description.

  These routes now answer `400` with `{"error":"invalid_request","error_description":"malformed request body: not a valid <type>"}`, where `<type>` is the body's name in the schema (for example `OAuthDenyRequest`), or `"malformed request body: expected Content-Type: application/json"`. This covers `POST /internal/users`, `PATCH /internal/users/{id}`, `PUT` and `PATCH /internal/users/{id}/claims`, `PATCH /internal/users/{id}/sessions/{sessionId}/scopes`, and the approve and deny routes. As before, the request changes nothing: an OAuth transaction stays open, and its consent nonce can still decide it. A body over `server.max_request_body_bytes` is still `413`.

  **If your code relies on the `422` or `415`:** check for `400` with `error` `invalid_request` instead. The description no longer repeats the field name or value that serde rejected; compare the body with the schema type it names.

  **Upgrading needs no other action.** This change does not touch the public routes; the entry on `/revoke` forms, internal paths and query strings covers `/token` and `/revoke`.

- [#152](https://github.com/antstanley/oidc-exchange/pull/152) [`de5638d`](https://github.com/antstanley/oidc-exchange/commit/de5638d99fa9ec503a29a98539bd00252e225867) Thanks [@antstanley](https://github.com/antstanley)! - Answer an unreadable `/revoke` form, internal path or internal query string with the JSON `400 invalid_request`

  `POST /revoke` read its form with axum's own extractor, so a form without `token` got a plain-text `422` and a body without `Content-Type: application/x-www-form-urlencoded` a plain-text `415`. RFC 7009 sends revocation errors through RFC 6749 §5.2, which calls for a JSON `400` with `"error": "invalid_request"`. `/revoke` now answers like `/token`: `missing required parameter: token` for a form without `token`, and `malformed request body: expected a urlencoded form` for a body it cannot read as a form, including one that repeats a parameter. `/token` gave a `400` for a body over `server.max_request_body_bytes`; it now keeps the `413` that every other route gives, and so does `/revoke`.

  On the internal API, a path parameter whose percent-encoding is not valid UTF-8, such as `GET /internal/users/%ff`, got a plain-text `400` `Invalid URL: …`, and a `GET /internal/users` query with a `limit` that is not a number, or a repeated parameter, got a plain-text `400` that repeated the caller's input. Both are now the `ErrorResponse` envelope with `"error": "invalid_request"` and a fixed description: `malformed request path: a path parameter is not valid UTF-8`, and `malformed query string: a parameter is repeated or its value has the wrong type`. A request without a valid operator credential still gets the `401` first.

  `GET /internal/users/{id}` and `GET /internal/users/{id}/sessions` answered an unknown user with `"error_description": "user not found: <id>"`, repeating the id from the path. The `404` now carries the same fixed description as every other `not_found`, `the requested resource was not found`; the `error` code is unchanged.

  A custom store that returned `Error::Unauthorized` made the service panic while it wrote the error response, and the caller got a `500`. It now gets the documented `401` with `"error": "unauthorized"`.

  **Upgrading needs no action.** A client that read the status of these refusals sees the same `400`, now with a JSON body; a client of `/revoke` that expected a `422` or `415` now gets a `400`.

- [#95](https://github.com/antstanley/oidc-exchange/pull/95) [`4449d19`](https://github.com/antstanley/oidc-exchange/commit/4449d191476ff781e05ebcfc47372a5f4c2b6b33) Thanks [@antstanley](https://github.com/antstanley)! - Keep users signed in when signing a new access token fails

  If the signing key was unavailable during a token refresh, for example because of an AWS KMS outage or a missing permission, the service retired the client's refresh token without sending it a new one. When the client tried again, that could look like a stolen token being reused, and the session was ended. The service now signs the access token first, so a signing failure no longer uses up the refresh token, and the client can try again with it once signing works.

  If a client sends the same refresh token twice at nearly the same time, the second request is now more likely to get a `401 invalid_token`, most noticeably with AWS KMS. The session is not ended. The client should use the new refresh token from the request that succeeded.

- [#133](https://github.com/antstanley/oidc-exchange/pull/133) [`ee17937`](https://github.com/antstanley/oidc-exchange/commit/ee1793760d0593eb036efccbbbc2add321af4fdb) Thanks [@antstanley](https://github.com/antstanley)! - Parse EC public keys by their curve, and log key-store failures when an operator token is checked

  - **Compressed EC keys.** A verification-only public key (`[key_manager.verification_keys.*]`) whose PEM holds a compressed EC point was refused at startup with "SPKI DER too short". It is now accepted and published at `GET /keys` with its uncompressed coordinates.
  - **A KMS key of the wrong curve.** With `[key_manager] adapter = "kms"`, a P-384 or P-521 key configured as `ES256` (or a similar mismatch) was usually refused by `GET /keys`, but about one key in 256 was published as a P-256 key that does not exist. Such a key is now always refused, because the public key is parsed by its curve.
  - **Operator tokens and key-store failures.** When the key manager failed while an operator token's signature was checked, for example because KMS could not be reached, the token was refused with `401` and nothing was logged. The failure is now logged at error level, with the key manager's message. The answer to the caller is unchanged.
  - **Ed25519 signatures of the wrong length.** The local key manager reported a malformed Ed25519 signature as a key error rather than as a signature that does not verify. It now answers `false`, as for ES384, so a malformed token is not logged as a key-store failure.

- [#105](https://github.com/antstanley/oidc-exchange/pull/105) [`2e5be44`](https://github.com/antstanley/oidc-exchange/commit/2e5be44d7c96d895416171750e9c1f3458770e49) Thanks [@antstanley](https://github.com/antstanley)! - Fix URL parameters behind Application Load Balancers on Lambda

  A load balancer passes URL parameters to a function still percent-encoded, and `@oidc-exchange/lambda` encoded them again. Behind a load balancer, any request with an encoded character in its URL parameters reached the service with the wrong value, such as the `redirect_uri` in a request to `/authorize`. They now arrive as the client sent them. API Gateway and function URLs were not affected.

  The `413` for an oversized request body now includes the `headers` field that AWS requires in responses to a load balancer.

- [#113](https://github.com/antstanley/oidc-exchange/pull/113) [`661f875`](https://github.com/antstanley/oidc-exchange/commit/661f8750f9b6ba9287c092299ba9bd0486bc7f38) Thanks [@antstanley](https://github.com/antstanley)! - Apply the per-address rate limits on Lambda

  `@oidc-exchange/lambda` never passed on the caller's address, so `rate_limit.per_ip` and `rate_limit.per_ip_failures` did nothing there. Behind API Gateway or a function URL they now apply, using the source address that AWS reports. New sessions and audit events also record that address.

  **Check this before you upgrade.** Unless you changed the defaults, each address can now make 60 requests and fail to sign in 10 times a minute. Above either limit, `/token`, `/revoke`, `/nonce`, `/authorize` and `/callback` answer `429 slow_down` until the minute ends, even to valid requests. Each running copy of the function counts separately.

  - **If your application's backend calls the function for its users,** they all share the backend's address and its limits. Raise `per_ip` and `per_ip_failures` to suit your traffic.
  - **If CloudFront or another proxy is in front of the function,** its clients share the proxy's address and its limits. Raise the limits, or set `server.trusted_proxies` and `server.trusted_proxy_hops` so that the service uses each client's own address.
  - **To keep the old behaviour,** set `per_ip` and `per_ip_failures` to `0` under `[rate_limit]`.

  A load balancer does not report the caller's address to a function, so the per-address limits still do nothing there.

  With `@oidc-exchange/node` nothing changes unless you pass the new optional `peerAddress` field to `handleRequest`. Set it to the address that connected to your server, such as `req.socket.remoteAddress`, to turn on the same limits.

- [#105](https://github.com/antstanley/oidc-exchange/pull/105) [`2e5be44`](https://github.com/antstanley/oidc-exchange/commit/2e5be44d7c96d895416171750e9c1f3458770e49) Thanks [@antstanley](https://github.com/antstanley)! - Return readable responses behind API Gateway REST APIs

  `@oidc-exchange/lambda` base64-encoded every response body. HTTP APIs, function URLs and load balancers decode it, but a REST API does so only if its `binaryMediaTypes` setting matches the request's `Accept` header, and by default that setting is empty. Clients of a REST API would then get base64 text instead of JSON. Text responses are now sent as plain text, so a REST API needs no extra setting.

  If you added `binaryMediaTypes` to work around this, you can keep it or remove it. If your own code calls the handler and reads `body`, check `isBase64Encoded` before decoding.

- [#147](https://github.com/antstanley/oidc-exchange/pull/147) [`c999c42`](https://github.com/antstanley/oidc-exchange/commit/c999c4260c1f5f60c63d8e7265ea17a3be252170) Thanks [@antstanley](https://github.com/antstanley)! - A missing storage or signing adapter is now reported as missing, not as `unknown repository adapter: oidc`

  The committed defaults set `repository.adapter` and `key_manager.adapter` to `"oidc"` as a stand-in for "not chosen yet". When a deployment's own settings never reached the service, that stand-in was used, and the service failed at startup with `unknown repository adapter: oidc` (or `unknown key_manager adapter: oidc`), naming a value nobody wrote. Settings can be lost in several ways: there is no `config/` directory in the working directory (for example, a container with no config mounted), `OIDC_EXCHANGE_ENV` names an overlay file that does not exist, a section or key name is misspelt and ignored (`[repositories]`), or an override variable uses a single underscore (`OIDC_EXCHANGE__REPOSITORY_ADAPTER`). `oidc-exchange config check` passed such a config.

  Both keys now have no default. If a key the server needs is not set, startup fails with an error that names the key, the `OIDC_EXCHANGE__…` variable that sets it and the accepted values, and says that unknown names are ignored and that a missing overlay file is skipped. `oidc-exchange config check` now fails with the same error, in all three of its forms. Every deployment needs `repository.adapter`. Every deployment needs `key_manager.adapter` too, except one with the `admin` role that does not use the `operator_token` authentication method.

  Each adapter key (`key_manager`, `repository`, `session_repository`, `user_sync`, `audit`, `rate_limit.store`, `telemetry.exporter` and `providers.<name>.adapter`) now accepts only its own values. A value that belongs to another key fails at load and in `config check`, not when the service is built. The error names the key, the value received and every accepted value, and says where the value came from: a config file, the TOML passed to a binding, an environment variable, or a `${VAR}` placeholder. A value that came through a `${VAR}` placeholder is never printed, and neither is any other value that does not look like an adapter name.

  **Upgrading needs action only if your config sets an adapter key to a value that key does not use.** Before, a config could start with such a value if the server never built that adapter, for example `adapter = "oidc"` under `[key_manager]` (copied from the old defaults) on an `admin` instance, or a storage or key adapter name such as `"sqlite"` for `user_sync.adapter` while user sync is disabled. Such a config now fails at load. Remove the line or correct the value. Run the new version's `oidc-exchange config check` against your config to find such values before you deploy it. If you run `config check` in a pipeline against a config that sets no store or no key manager, such as `config/default.toml` alone, that step now fails. The wording of these configuration errors has also changed, so update any tooling that matches on it.

- [#119](https://github.com/antstanley/oidc-exchange/pull/119) [`46d0978`](https://github.com/antstanley/oidc-exchange/commit/46d09780ef5772f92b8e536c0809aa192303472c) Thanks [@antstanley](https://github.com/antstanley)! - Keep deleted users deleted, and suspended users signed out, when requests overlap

  When two requests changed the status of the same user at the same moment, one of them could act on a status that was no longer current:

  - **A deletion could be undone.** A suspension or reactivation that was still running when the user was deleted could set them back to suspended or active. With PostgreSQL and SQLite, an active user could then sign in as before, unless they had already signed up again. With DynamoDB, the next sign-in created a second user, and the old one could not be deleted again.
  - **A suspended user could keep a session.** If a suspended user was suspended a second time, and was reactivated and signed in while that request was running, the new session was not revoked. It could be refreshed if you reactivated the user later.

  Now each request gets the answer it would get if they had arrived one after the other. A request that loses to a deletion fails with `400 invalid_request`, and it causes no audit event and no webhook. That includes a second deletion at the same moment, which used to return `200`. With DynamoDB, two changes that collided could also fail with a `500`. The service now tries again.

  **Upgrading needs no action.** The fix is complete once every instance runs the new version.

  **Checking for users who were affected earlier:**

  - A user who has a `user_deleted` audit event but whose status is not `deleted` was brought back. If you deleted users with `PATCH /internal/users/{id}` and `"status": "deleted"`, the audit log has a `user_updated` event for them instead, so compare those users with your own records. With PostgreSQL or SQLite, delete them again. With DynamoDB that fails with `409`. First call `DELETE /internal/users/{id}/sessions`. Then, in the item `USER#<id>` / `PROFILE`, note the current `status`, set it to `deleted` and raise `version` by one. In the item `STATS#USERS` / `COUNTS`, lower the count for the status you noted (`active` or `suspended`) by one and raise `deleted` by one. Do not change the item `EXT#<provider>#<external_id>` / `UNIQUE`: if it exists, it belongs to the user who signed up afterwards.
  - `GET /internal/users/{id}/sessions` should be empty for a suspended user. If it is not, call `DELETE /internal/users/{id}/sessions` before you reactivate them.

- [#143](https://github.com/antstanley/oidc-exchange/pull/143) [`9bc632f`](https://github.com/antstanley/oidc-exchange/commit/9bc632f359674d39d43d3beacecb674df5f3106f) Thanks [@antstanley](https://github.com/antstanley)! - With Postgres, clean up expired sessions, replaced tokens and OAuth sign-ins by the service's clock, not the database's

  This affects you only if you store sessions in Postgres and the database server's clock can differ from the clock of the hosts that run the service.

  The periodic cleanup removed expired sessions, the records kept of replaced refresh tokens, and expired OAuth 2.1 sign-ins and authorization codes by comparing with the database's clock, while every other check compares with the service's clock. If the database's clock ran ahead, the cleanup could remove rows that the service still treated as live: a refresh token near the end of its session was refused as unknown, a replaced token presented again was no longer recognised as reuse (so its session was not ended), a sign-in waiting for consent failed, an unredeemed authorization code was refused, and a code redeemed twice was not detected as a replay. If the database's clock ran behind, expired rows stayed longer than they should and the count of active sessions included sessions that had already ended. The cleanup and the count now use the service's clock, as single-use records already did.

  **Upgrading needs no action.** During a rolling upgrade, instances still on an older version keep cleaning up by the database's clock until they are replaced.

- [#146](https://github.com/antstanley/oidc-exchange/pull/146) [`c1dbe62`](https://github.com/antstanley/oidc-exchange/commit/c1dbe62379c0adb5203906d1517890952b5fa737) Thanks [@antstanley](https://github.com/antstanley)! - Read a chunked request body in the Python WSGI app instead of treating it as empty

  The Python binding's `wsgi_app()` read the request body only up to `CONTENT_LENGTH`. A client that sent its body with `Transfer-Encoding: chunked` has no `Content-Length`, so the app read nothing and the service answered as if the client had sent an empty form: `POST /token` got `invalid_request`, "missing required parameter: grant_type". This happened under gunicorn, Werkzeug's development server, wsgiref and Django's `runserver`. Waitress buffers the body and sets `CONTENT_LENGTH`, so it was not affected.

  gunicorn and Werkzeug de-chunk the body and set `wsgi.input_terminated`. When that is set and there is no length, the app now reads the body to its end, up to the configured body limit, and answers `413` for a longer one without reading more than one byte past the limit. wsgiref and Django's `runserver` pass the chunked stream through without a length or that flag, and reading it to the end could wait forever on a connection the client keeps open, so the app now answers such a request with `411 Length Required` rather than a misleading service error. A request that declares neither a length nor a transfer encoding still has an empty body.

  A request that reaches the app with both a `Content-Length` and a `Transfer-Encoding` is now refused without reading the body: with `413` when the server marks the input terminated (`wsgi.input_terminated`), and with `400` otherwise. Before, the app read `Content-Length` bytes, which under Werkzeug's development server cut the de-chunked body short and under wsgiref and Django's `runserver` took the raw chunk framing for the form. gunicorn and waitress settle such a request themselves, so nothing changes under them.

  Upgrading needs no action. Clients that send chunked bodies to an app served by wsgiref or Django's `runserver` need to send a `Content-Length` instead.

- [#141](https://github.com/antstanley/oidc-exchange/pull/141) [`c284a20`](https://github.com/antstanley/oidc-exchange/commit/c284a20305d55157abda1f79fe58cf25d7b23340) Thanks [@antstanley](https://github.com/antstanley)! - Answer requests without a body when the Python WSGI app runs under wsgiref or Django's runserver

  The Python binding's `wsgi_app()` passed `CONTENT_LENGTH` and `CONTENT_TYPE` on as headers even when they were empty strings. PEP 3333 allows both to be empty, and `wsgiref.simple_server`, which Django's `runserver` is built on, sets `CONTENT_LENGTH` to `""` for any request without a body. The service then refused the empty `content-length` header, so every `GET` (health, discovery, the key set) got an empty `400`. An empty value now counts as absent. Servers that leave the variables out when the client sends no such header, such as gunicorn and Werkzeug's development server, were not affected.

  Upgrading needs no action. If you mounted `wsgi_app()` behind a middleware that removes empty `CONTENT_LENGTH` values, you no longer need it.

- [#155](https://github.com/antstanley/oidc-exchange/pull/155) [`42a080b`](https://github.com/antstanley/oidc-exchange/commit/42a080b8bdf98f5c04198b00b8f2e6c4c2feb474) Thanks [@antstanley](https://github.com/antstanley)! - Close the connection after the Python WSGI app's own error answers, check a declared length on a body read to its end, and let operators say their server ends the input

  Under Django's `runserver`, the WSGI app's `411` to a chunked request, and its `400` to a request with both a `Content-Length` and a `Transfer-Encoding`, left the body unread on a connection the server kept open. `runserver` then read that body as the next request, so a chunked body holding a request was served as one. The app now returns its own `400`, `411` and `413` answers without a length, and `runserver` closes the connection after them. cheroot reads a request that has both by its `Transfer-Encoding` and keeps the connection open after every answer but a `413`, so a request placed behind the end of the chunked body, inside the declared `Content-Length`, was served after the app's `400`. On an input the server marks terminated the app now answers such a request with `413` instead of `400`, without reading the body, and cheroot closes the connection. `runserver` still does not close the connection after a `HEAD` request; it is a development server and should not face untrusted clients.

  When the app read a body to the end of the stream, it replaced any `content-length` that reached it in `oidc_exchange.headers` or as `HTTP_CONTENT_LENGTH` with the length it read, without checking it. a2wsgi, Hypercorn and Twisted Web pass a client header spelt `Content_Length` as `HTTP_CONTENT_LENGTH`. Such a length is now forwarded as it was, so the service refuses it when it does not match the body, and one beside a `Transfer-Encoding` is refused like a `CONTENT_LENGTH` there: with `413` on a terminated input and `400` otherwise.

  `wsgi_app()` and `make_wsgi_app()` take a new keyword argument, `input_terminated`. Twisted Web, Hypercorn and a2wsgi hand the app a chunked body already de-chunked but do not set `wsgi.input_terminated`, so the app answered `411`. Passing `input_terminated=True` makes the app read such a body. Leave it off for wsgiref, Django's `runserver` and uWSGI.

  Every status the app sends now has a reason phrase. Answers such as `401` and `405` were sent as `401 ` with none, which Twisted Web could not parse, so their clients got no answer at all.

  Upgrading needs no action. A client that sends both a `Content-Length` and a `Transfer-Encoding` through cheroot or Werkzeug's development server gets `413`; in 0.7.0 the app read `Content-Length` bytes of the body. Operators running the WSGI app under Twisted Web, Hypercorn or a2wsgi who want chunked request bodies accepted can pass `input_terminated=True`.

- [#124](https://github.com/antstanley/oidc-exchange/pull/124) [`30c366d`](https://github.com/antstanley/oidc-exchange/commit/30c366dde2e3ef0af1b8de58657cb81efca12198) Thanks [@antstanley](https://github.com/antstanley)! - With `refresh_rotation = false`, refuse a refresh whose session ends while it is running

  This only affects you if you have set `[token] refresh_rotation = false`. The default is `true`.

  If a user signed out, or you suspended or deleted them or revoked their sessions, while one of their sessions was being refreshed, the refresh could still return an access token afterwards. That token was valid until it expired, 15 minutes by default. The refresh token itself had stopped working as it should. This affected every database. It was most likely with AWS KMS, because the service waits for KMS to sign the access token.

  A refresh now looks at the user and the session again once the access token is signed. If the session has ended or the user is no longer active, it returns no token. The answer and the audit event are the same as for a refresh that arrives later: `401 invalid_token`, or `403 access_denied` if the user is suspended but the session has not been removed yet. Access tokens that were returned before that stay valid until they expire, as before.

  **Cost:** with `refresh_rotation = false`, every refresh reads the user and the session once more. With DynamoDB, those are two more strongly consistent `GetItem` requests. Each uses one read unit per 4 KB, so for most users two units in total.

  **Upgrading needs no action** for this change. **With DynamoDB, check your IAM policy.** This release needs every DynamoDB action listed under [IAM permissions](https://oidc-exchange.iamstan.dev/deployment/aws-lambda/#iam-permissions) in the AWS Lambda guide and [IAM roles](https://oidc-exchange.iamstan.dev/deployment/ecs-fargate/#iam-roles) in the ECS guide. The policies that the 0.7.0 docs gave left some out: the Lambda guide `dynamodb:BatchGetItem` and `dynamodb:Scan`, the ECS guide `dynamodb:BatchGetItem` and `dynamodb:Scan`, and the ECS Terraform example `dynamodb:BatchGetItem` and `dynamodb:BatchWriteItem`. If you copied one of them, add the missing actions. The fix is complete once every instance runs the new version.

- [#129](https://github.com/antstanley/oidc-exchange/pull/129) [`e5a4dc3`](https://github.com/antstanley/oidc-exchange/commit/e5a4dc3f5024c4996729d854ef49f36aa0a44508) Thanks [@antstanley](https://github.com/antstanley)! - Let a repeated suspension finish one that failed halfway

  `PATCH /internal/users/{id}` with `"status": "suspended"` writes the status first, then cancels the user's unredeemed OAuth codes and revokes their sessions. If one of those steps failed, or the request was cut off, the caller got an error and the user stayed suspended with sessions or codes left. Sending the same request again answered `200` but removed nothing, because the status did not change. The sessions that were left could be refreshed again once the user was reactivated, and a client that was refreshing or redeeming a code at that moment could keep its new session.

  A suspension now always cancels the codes and revokes the sessions, also for a user who is suspended already. A suspended user can neither sign in nor refresh, so this removes nothing they could use. If a suspension fails with a `5xx` error or a `408` timeout, or you get no answer, send it again until it returns `200`.

  A client that redeems an OAuth code while the store fails to record the redemption now gets the error with no session left stored. Before, the session stayed stored and counted until it expired, although nobody had its token.

  **Upgrading needs no action.** Until every instance runs the new version, a repeated suspension answered by an old one still removes nothing. A suspended user who was suspended before you upgraded may still have sessions: `GET /internal/users/{id}/sessions` lists them, and suspending them again removes them.

- [#125](https://github.com/antstanley/oidc-exchange/pull/125) [`a7c729a`](https://github.com/antstanley/oidc-exchange/commit/a7c729a620c85d327243f43d713a59a67869f8ad) Thanks [@antstanley](https://github.com/antstanley)! - Do not end a session because a client sends the same refresh token three times within a few seconds

  After a refresh, the replaced refresh token still works for `token.refresh_rotation_grace` (10 seconds by default), because the client may not have received the answer. Until now it worked only once more in that time. The service took the next copy for a stolen token, ended the session and recorded a `refresh_token_reuse` audit event, and the user had to sign in again. A client could get there by retrying twice, and so could an app with three open tabs. This affected every database.

  Now a replaced token works until its grace period is over, however often it is sent and however often the session was refreshed in the meantime. The period runs from the token's own replacement, and using the token does not extend it. After the period, sending the token still ends the session and records `refresh_token_reuse`.

  A copy that arrives within the grace period after the user has signed out is now refused without a `refresh_token_reuse` event. The service cannot tell who signed out. If a thief refreshes with a stolen token and then signs out, your app's next refresh is refused without that event if it comes within the grace period after the thief's refresh, and with it if it comes later.

  **Detecting theft:** as before, a replaced token that is used in its grace period raises no alarm by itself. If it was stolen, the alarm comes when your app refreshes next, because your app's own token has then been replaced for too long. What you lose is the alarm that came at once when a token was sent whose successor had been replaced too. It could not tell a thief from a client that retries. Without it, a thief is usually found at your app's next refresh. If the thief refreshes only once and your app refreshes again within the grace period, there is no alarm, and the thief keeps an access token until it expires. The audit log shows refreshes with a replaced token as `token_refresh` with `grace: true`.

  **For app developers:** each refresh returns a different refresh token, and only the last one issued stays valid. Refresh once at a time, and keep the newest token. The [client guide](https://oidc-exchange.iamstan.dev/guides/client-integration/#retries-and-several-tabs) now explains this.

  **Cost:** with DynamoDB, a refresh with a token that was replaced more than once makes 2 more read requests than one with a token that was replaced once. Other refreshes cost the same as before.

  **Upgrading needs no action** for this change, except with sessions in DynamoDB. **With DynamoDB, check your IAM policy.** This release needs every DynamoDB action listed under [IAM permissions](https://oidc-exchange.iamstan.dev/deployment/aws-lambda/#iam-permissions) in the AWS Lambda guide and [IAM roles](https://oidc-exchange.iamstan.dev/deployment/ecs-fargate/#iam-roles) in the ECS guide. The policies that the 0.7.0 docs gave left some out: the Lambda guide `dynamodb:BatchGetItem` and `dynamodb:Scan`, the ECS guide `dynamodb:BatchGetItem` and `dynamodb:Scan`, and the ECS Terraform example `dynamodb:BatchGetItem` and `dynamodb:BatchWriteItem`. If you copied one of them, add the missing actions. Without `dynamodb:BatchGetItem`, a refresh with a token that was replaced more than once fails with `500 server_error` within its grace period. Instances of the old version still end the session at the third copy, so the fix is complete once every instance runs the new version.

- [#122](https://github.com/antstanley/oidc-exchange/pull/122) [`6dc6d0b`](https://github.com/antstanley/oidc-exchange/commit/6dc6d0b720865166af47709c4bb3a75836fde67f) Thanks [@antstanley](https://github.com/antstanley)! - End the session on `POST /revoke` even if its refresh token is refreshed at the same moment

  `POST /revoke` with a refresh token removed only what was stored for exactly that token. If another request of your app refreshed the session at the same moment, `/revoke` could return `200` while the session stayed live under its new refresh token. This affected every database. With DynamoDB, a request could also fail with a `503` for this reason.

  Now a `200` means that the whole session has ended, if the token you sent could still be used for a refresh when the request arrived. That includes a token that was replaced within `token.refresh_rotation_grace` (10 seconds by default). A token that was replaced longer ago revokes nothing, as before.

  If the session is refreshed again and again while the service tries to end it, the request fails with a `503`. Send it again.

  For a refresh token, the `token_revocation` audit event is now recorded only by the request that removed the session. If two requests revoke the same session at the same moment, the other one gets a `200` too and records `validation_failed`.

  With DynamoDB, a sign-out with the newest refresh token costs the same as before. For any other token, `/revoke` now reads like `/token` does: an unknown token takes 2 requests and 5 read units instead of 1 and 1, and a token that was replaced within the grace period takes 5 requests and 12 read units, and then ends the session. No request scans the table.

  One case remains. A session that was started before the service had refresh token rotation, and has not been refreshed since, can still stay live if its first refresh completes just before `/revoke` looks it up.

  **Upgrading needs no action** for this change, except with sessions in DynamoDB. **With DynamoDB, check your IAM policy.** This release needs every DynamoDB action listed under [IAM permissions](https://oidc-exchange.iamstan.dev/deployment/aws-lambda/#iam-permissions) in the AWS Lambda guide and [IAM roles](https://oidc-exchange.iamstan.dev/deployment/ecs-fargate/#iam-roles) in the ECS guide. The policies that the 0.7.0 docs gave left some out: the Lambda guide `dynamodb:BatchGetItem` and `dynamodb:Scan`, the ECS guide `dynamodb:BatchGetItem` and `dynamodb:Scan`, and the ECS Terraform example `dynamodb:BatchGetItem` and `dynamodb:BatchWriteItem`. If you copied one of them, add the missing actions. Without `dynamodb:BatchGetItem`, a `/revoke` that overlaps a refresh of the same session fails with a `503`, and the session stays live. The fix is complete once every instance runs the new version. Someone who signed out while their app was refreshing may still have a live session from before the upgrade. `GET /internal/users/{id}/sessions` lists a user's sessions, and `DELETE /internal/users/{id}/sessions/{sessionId}` ends one.

- [#114](https://github.com/antstanley/oidc-exchange/pull/114) [`837a910`](https://github.com/antstanley/oidc-exchange/commit/837a910479bc9409a7c7cec0c72b0c8b7920850a) Thanks [@antstanley](https://github.com/antstanley)! - Revoke or narrow a session before the client has opened it

  Approving an OAuth client returns a `session_id`, but the session only starts when the client redeems its authorization code at `/token`, within `oauth21.auth_code_ttl` (60 seconds by default). Until then, requests to end or restrict that session did nothing, and the client could still redeem the code with all the approved scopes:

  - `DELETE /internal/users/{id}/sessions/{sessionId}` returned `404`. It now cancels the code and returns `204`, and the client gets `invalid_grant`.
  - `DELETE /internal/users/{id}/sessions` skipped the code. It now cancels all of the user's unredeemed codes and counts each one in `sessions_revoked`. So does `?session_kind=oauth_client`. `?session_kind=first_party` still leaves them alone.
  - `PATCH /internal/users/{id}/sessions/{sessionId}/scopes` returned `404`. It now narrows the code, and the session starts with the narrowed scopes. `user_agent` and `ip_address` are `null` in that response, `created_at` is the time of approval, and `expires_at` is the time by which the client must redeem the code.

  This also works if the client redeems the code at the same moment. `PATCH` can then return `409 conflict`, which means that nothing changed and you can send the request again. Anything the user approves after a revocation is not affected.

  The service now also refuses a code if storing the new session takes it longer than a minute, for example because the database hangs. The client gets `invalid_grant` and has to start again.

  **Upgrading needs no action** for this change, and there is no table or index that you have to create. **With DynamoDB, check your IAM policy.** This release needs every DynamoDB action listed under [IAM permissions](https://oidc-exchange.iamstan.dev/deployment/aws-lambda/#iam-permissions) in the AWS Lambda guide and [IAM roles](https://oidc-exchange.iamstan.dev/deployment/ecs-fargate/#iam-roles) in the ECS guide. The policies that the 0.7.0 docs gave left some out: the Lambda guide `dynamodb:BatchGetItem` and `dynamodb:Scan`, the ECS guide `dynamodb:BatchGetItem` and `dynamodb:Scan`, and the ECS Terraform example `dynamodb:BatchGetItem` and `dynamodb:BatchWriteItem`. If you copied one of them, add the missing actions. With PostgreSQL and `run_migrations = false`, you can optionally run `CREATE INDEX IF NOT EXISTS idx_oauth_auth_codes_user_id ON oauth_auth_codes (user_id)` to speed up these requests. The fix is complete once every instance runs the new version. With DynamoDB or Valkey, it also does not reach codes that an old instance approved, which expire after `oauth21.auth_code_ttl`.

- [#117](https://github.com/antstanley/oidc-exchange/pull/117) [`11862aa`](https://github.com/antstanley/oidc-exchange/commit/11862aad09239864178ce27edd68c35e2df1786c) Thanks [@antstanley](https://github.com/antstanley)! - Find and end a session even if it is refreshed at the same moment

  With DynamoDB or Valkey, the service could miss a session whose token was refreshed while it looked the session up. The session stayed live, but:

  - `DELETE /internal/users/{id}/sessions/{sessionId}` and `PATCH /internal/users/{id}/sessions/{sessionId}/scopes` returned `404`.
  - `POST /revoke` with an OAuth client's access token returned its usual `200`.
  - `GET /internal/users/{id}/sessions` left the session out.

  Ending sessions had similar gaps:

  - **PostgreSQL:** a session that was being refreshed could stay live after a request to end it had succeeded. This affected ending one session or all of a user's sessions, suspending or deleting a user, `POST /revoke` with an access token, and ending a session because a used refresh token was presented again.
  - **DynamoDB:** ending a single session could miss it if it was refreshed at that moment. If a user signed in while all their sessions were being ended, the new session could be left out of the session list and fail to refresh.
  - **Valkey:** if a user signed in while the service was cleaning up their expired sessions, the new session could be missing from the session list, and ending all of the user's sessions missed it too, until its next refresh.

  All of these are fixed. If sessions keep changing for so long that the service cannot be sure, the request now fails with an error, and you can send it again.

  **Check this after you upgrade.** Each of these needed two requests at almost the same moment, so they were rare. But if you ended a session for security reasons, for example because a device was stolen, list that user's sessions and end any that should be gone.

  Upgrading needs no new tables or indexes. **With DynamoDB, check your IAM policy.** This release needs every DynamoDB action listed under [IAM permissions](https://oidc-exchange.iamstan.dev/deployment/aws-lambda/#iam-permissions) in the AWS Lambda guide and [IAM roles](https://oidc-exchange.iamstan.dev/deployment/ecs-fargate/#iam-roles) in the ECS guide. The policies that the 0.7.0 docs gave left some out: the Lambda guide `dynamodb:BatchGetItem` and `dynamodb:Scan`, the ECS guide `dynamodb:BatchGetItem` and `dynamodb:Scan`, and the ECS Terraform example `dynamodb:BatchGetItem` and `dynamodb:BatchWriteItem`. If you copied one of them, add the missing actions. The fix is complete once every instance runs the new version.

- [#121](https://github.com/antstanley/oidc-exchange/pull/121) [`7689893`](https://github.com/antstanley/oidc-exchange/commit/768989362d5a1484e1b7ef0e468acf671782478d) Thanks [@antstanley](https://github.com/antstanley)! - Refuse a sign-in that is running while its user is suspended or deleted

  If you suspended a user while they were signing in through `POST /token`, the service could store their new session just after it had revoked the others. The caller got its tokens as usual. The session could not be refreshed while the user was suspended, but it worked again once you reactivated them, until it expired. Deleting a user had the same gap. A deleted user's session can never be refreshed, but the access token was valid until it expired. This affected every database.

  A sign-in now looks at the user again before it returns tokens. If they have been suspended or deleted, it removes its session and answers `403 access_denied`. The audit log then has a `user_suspended` or `registration_denied` failure for it, and no `token_exchange`.

  **If your `user.created` webhook suspends new users,** for example until somebody approves them, their first sign-in is now refused. The service waits for that webhook before it stores the session, so until now they got tokens.

  **Cost:** every sign-in reads the user once more. With DynamoDB, that is one more strongly consistent `GetItem`. It uses one read unit per 4 KB of the user's profile, including claims and metadata, so for most users one unit.

  **Upgrading needs no action** for this change. **With DynamoDB, check your IAM policy.** This release needs every DynamoDB action listed under [IAM permissions](https://oidc-exchange.iamstan.dev/deployment/aws-lambda/#iam-permissions) in the AWS Lambda guide and [IAM roles](https://oidc-exchange.iamstan.dev/deployment/ecs-fargate/#iam-roles) in the ECS guide. The policies that the 0.7.0 docs gave left some out: the Lambda guide `dynamodb:BatchGetItem` and `dynamodb:Scan`, the ECS guide `dynamodb:BatchGetItem` and `dynamodb:Scan`, and the ECS Terraform example `dynamodb:BatchGetItem` and `dynamodb:BatchWriteItem`. If you copied one of them, add the missing actions. The fix is complete once every instance runs the new version.

  **Checking for sessions that survived earlier:** except with a webhook like the one above, this needed two requests at almost the same moment, so it was rare.

  - **Suspended users:** `GET /internal/users/{id}/sessions` should return an empty list. If it does not, call `DELETE /internal/users/{id}/sessions` before you reactivate the user.
  - **Users you have reactivated:** suspending a user ends all their sessions, so none should have a `created_at` from before you reactivated them. End such a session with `DELETE /internal/users/{id}/sessions/{sessionId}`.
  - **Deleted users:** there is nothing to do.

- [#134](https://github.com/antstanley/oidc-exchange/pull/134) [`e771a08`](https://github.com/antstanley/oidc-exchange/commit/e771a084f138bcb42768ef110b0829420d0e7209) Thanks [@antstanley](https://github.com/antstanley)! - With Postgres and SQLite, agree on when a single-use record expires, retry a revocation that deadlocks, and open `file:` URIs to memory correctly

  These fixes affect you only if you store users or sessions in Postgres or SQLite.

  - **Single-use records.** On Postgres, checking whether a nonce, assertion or code-redemption record still exists used the database's clock, while claiming it used the service's clock. If the two clocks differed, the service could treat one record as both expired and live. All three operations now use the service's clock, and so does the periodic cleanup of these records, which could remove a live one when the database's clock ran ahead. On both stores, a record that expires at the exact moment of a claim can now be claimed, as it is already reported as gone.
  - **Revocations that deadlock.** On Postgres, a sign-out or session revocation that Postgres aborted to break a deadlock failed with `503`. It is now tried again, like one that collides with a refresh.
  - **`file:` URIs to memory.** With SQLite, `path = "file::memory:"` or a `file:` URI with `mode=memory` opened a pool of several connections, each with its own empty database, and the service failed to start ("duplicate column name: version"). Such a path now gets the same single-connection pool as `:memory:`. The service asks SQLite whether the database it opened has a file, so the pool is right for every form of URI.

  **Upgrading needs no action.**

- [#97](https://github.com/antstanley/oidc-exchange/pull/97) [`e2a1196`](https://github.com/antstanley/oidc-exchange/commit/e2a1196180fd928b4bd196f01a279f78c9e1f060) Thanks [@antstanley](https://github.com/antstanley)! - Stop concurrent token refreshes from failing on SQLite

  With the SQLite store, users who refreshed at the same moment could get a 500 error, logged as `database is locked`, even though their sessions had nothing to do with each other. Each refresh now waits up to 5 seconds for its turn to write instead of failing at once.

- [#110](https://github.com/antstanley/oidc-exchange/pull/110) [`16a79b5`](https://github.com/antstanley/oidc-exchange/commit/16a79b5ab2cab473021b820048ee51bb98de68a4) Thanks [@antstanley](https://github.com/antstanley)! - Start with an in-memory SQLite database

  The service did not start with `path = ":memory:"` under `[repository.sqlite]`, the setting shown in the Node.js and Python guides. It failed with `duplicate column name`. The setting now works. The data is lost when the process stops, so use it for tests and local trials.

- [#116](https://github.com/antstanley/oidc-exchange/pull/116) [`9c8d3b0`](https://github.com/antstanley/oidc-exchange/commit/9c8d3b051c278381794f3bea5901bf62952457f8) Thanks [@antstanley](https://github.com/antstanley)! - Don't let an earlier approval work again after a user is suspended and reactivated

  Suspending a user revoked their sessions, but not the authorization codes of OAuth clients they had just approved. Clients could not use those codes while the user was suspended. If you reactivated the user soon afterwards, an old approval could still count:

  - A client could redeem a code from before the suspension, if it had not expired yet (`oauth21.auth_code_ttl`, 60 seconds by default).
  - If a client was redeeming its code at the moment of the suspension, its session could be stored after the others were revoked. Once the user was active again, the client could keep refreshing that session until it expired.
  - `/approve` still accepted a consent page while the user was suspended, and the client could redeem that code once the user was active again.

  Suspending a user now cancels these codes too, and so does deleting one. A client that presents a cancelled code gets `invalid_grant`. Anything the user approves after you reactivate them is not affected.

  `POST /internal/oauth/transactions/{txId}/approve` now returns `403 access_denied` if the user is suspended, and `404` if the user has been deleted. The user has to start again from the client once they are active.

  If suspending a user fails with a `5xx` error or a `408` timeout, or you get no answer, some of their sessions or codes may be left. Send the same request again until it returns `200`: it then removes them.

  **Upgrading needs no action.** The fix is complete once every instance runs the new version. With DynamoDB or Valkey, it also does not reach codes that an old instance approved, which expire after `oauth21.auth_code_ttl`.

- [#130](https://github.com/antstanley/oidc-exchange/pull/130) [`76d753c`](https://github.com/antstanley/oidc-exchange/commit/76d753c2890ef363b341236a714323de1e067e01) Thanks [@antstanley](https://github.com/antstanley)! - With Valkey, keep the cleanup from failing or losing sessions, and report a revocation that succeeded

  These fixes affect you only if you store sessions in Valkey or Redis.

  - **The cleanup no longer fails when someone signs in.** After resetting the session counter, the cleanup read it back and stopped with an error if it had changed. A sign-in or sign-out at that moment changes it, so the cleanup could fail. It no longer reads the counter back.
  - **A sign-out no longer misses a session stored during the cleanup.** The cleanup deleted a session family's index once it looked empty. A refresh or sign-in that added a session to the family at that moment lost it from the index, so ending the family left that session alive. Valkey already deletes an empty set itself, so the cleanup no longer does.
  - **A revocation that deleted the session reports success.** If updating the session counter or the user's session index failed after the session was deleted, `/revoke` answered `503`. The client retried and was then told its token was unknown, and the audit log recorded a failure. Such a failure is now logged as a warning and repaired by the next cleanup.
  - **Short-lived single-use records.** A nonce, assertion or code-redemption record that expired in less than a second, or had already expired, was refused with a store error. It is now stored to the millisecond, and a record that has already expired is accepted without writing anything, as the other stores do.
  - **A malformed entry in a user's OAuth code index no longer stops approvals.** The approval now drops it.

  **Upgrading needs no action.**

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
