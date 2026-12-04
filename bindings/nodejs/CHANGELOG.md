# @oidc-exchange/node

## 0.8.0

### Minor Changes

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

- [#120](https://github.com/antstanley/oidc-exchange/pull/120) [`5312d6d`](https://github.com/antstanley/oidc-exchange/commit/5312d6d953cdbaec006cea78134bb5426ee9cda5) Thanks [@antstanley](https://github.com/antstanley)! - Do not end a session in DynamoDB because its refresh token was sent twice at once

  A client can send the same refresh token twice at almost the same moment, for example from two browser tabs or because it retries a request. The service accepts this for a short time after a refresh (`refresh_rotation_grace`, 10 seconds by default). With DynamoDB, the second request could read the table while the first one was still being written, and see only half of it. The service then refused the token as unknown, or took it for a stolen one. In the second case it ended the session and recorded a `refresh_token_reuse` audit event, and the user had to sign in again.

  This affects you only if you store sessions in DynamoDB. It follows from how AWS describes DynamoDB transactions. Nobody has reported it.

  The service now reads everything that the answer depends on as of one moment. While DynamoDB refuses that because the session is being written, the service waits and tries again, 5 times in all. If that does not help, it returns `500 server_error`, and the client can send the same token again. A token that is really used again is still detected, and its session is still ended.

  A normal refresh reads the same as before. Looking up any other token takes as many requests as before but more read capacity: 5 units instead of 2 for an unknown token, and 11 instead of 3 for a token that has been replaced.

  Upgrading needs no new permissions, tables or indexes. The fix is complete once every instance runs the new version.

- [#118](https://github.com/antstanley/oidc-exchange/pull/118) [`ae81e68`](https://github.com/antstanley/oidc-exchange/commit/ae81e685a1536f25730d312542c11d28ee476843) Thanks [@antstanley](https://github.com/antstanley)! - Stop a user's session list in DynamoDB from growing until they cannot sign in

  With DynamoDB, the service keeps the list of each user's sessions in one item, and DynamoDB limits an item to 400 KB. Every sign-in and every token refresh added an entry, and the entries stayed after the session had expired or the user had signed out. Once the list was full, the user could no longer sign in, and soon their clients could no longer refresh either. Only ending all of the user's sessions emptied the list.

  This affects you if you store sessions in DynamoDB. A list is full after about 1,550 sign-ins or 6,400 refreshes by one user. A client that refreshes every 15 minutes takes about 66 days, and two such clients half as long.

  Sign-ins and refreshes now remove entries that are no longer needed. About 1 in 8 of them makes 2 to 5 more DynamoDB requests for this, which use about 100 read units for a user with a long list, and up to about 400 while a list is nearly full. The others make none.

  **If a user is already locked out,** they can sign in again after you upgrade. To let them in before that, end all their sessions with `DELETE /internal/users/{id}/sessions`.

  A list can still fill up if one user has about 1,500 live sessions, or if their clients refresh about 6,000 times within `refresh_reuse_retention` (24 hours by default).

  Upgrading needs no new permissions, tables or indexes. The fix is complete once every instance runs the new version.

- [#101](https://github.com/antstanley/oidc-exchange/pull/101) [`73be6a5`](https://github.com/antstanley/oidc-exchange/commit/73be6a551598abc9657f486dd66e89e83db6d170) Thanks [@antstanley](https://github.com/antstanley)! - Enforce the limit on failed sign-ins

  `rate_limit.per_ip_failures` (10 by default) counted failed sign-ins and token refreshes but never refused anyone. An address that reaches the limit now gets `429 slow_down` until the rate-limit window ends, one minute by default.

  **Check this before you upgrade.** The block applies to every request from that address to `/token`, `/revoke`, `/nonce`, `/authorize` and `/callback`, including valid ones. If your application's backend calls the service for its users, they all share the backend's address, so ten failures within a minute block everyone until the window ends. In that case raise `per_ip_failures`, or set it to `0` to keep the old behaviour.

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

- [#95](https://github.com/antstanley/oidc-exchange/pull/95) [`4449d19`](https://github.com/antstanley/oidc-exchange/commit/4449d191476ff781e05ebcfc47372a5f4c2b6b33) Thanks [@antstanley](https://github.com/antstanley)! - Keep users signed in when signing a new access token fails

  If the signing key was unavailable during a token refresh, for example because of an AWS KMS outage or a missing permission, the service retired the client's refresh token without sending it a new one. When the client tried again, that could look like a stolen token being reused, and the session was ended. The service now signs the access token first, so a signing failure no longer uses up the refresh token, and the client can try again with it once signing works.

  If a client sends the same refresh token twice at nearly the same time, the second request is now more likely to get a `401 invalid_token`, most noticeably with AWS KMS. The session is not ended. The client should use the new refresh token from the request that succeeded.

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

- [#119](https://github.com/antstanley/oidc-exchange/pull/119) [`46d0978`](https://github.com/antstanley/oidc-exchange/commit/46d09780ef5772f92b8e536c0809aa192303472c) Thanks [@antstanley](https://github.com/antstanley)! - Keep deleted users deleted, and suspended users signed out, when requests overlap

  When two requests changed the status of the same user at the same moment, one of them could act on a status that was no longer current:

  - **A deletion could be undone.** A suspension or reactivation that was still running when the user was deleted could set them back to suspended or active. With PostgreSQL and SQLite, an active user could then sign in as before, unless they had already signed up again. With DynamoDB, the next sign-in created a second user, and the old one could not be deleted again.
  - **A suspended user could keep a session.** If a suspended user was suspended a second time, and was reactivated and signed in while that request was running, the new session was not revoked. It could be refreshed if you reactivated the user later.

  Now each request gets the answer it would get if they had arrived one after the other. A request that loses to a deletion fails with `400 invalid_request`, and it causes no audit event and no webhook. That includes a second deletion at the same moment, which used to return `200`. With DynamoDB, two changes that collided could also fail with a `500`. The service now tries again.

  **Upgrading needs no action.** The fix is complete once every instance runs the new version.

  **Checking for users who were affected earlier:**

  - A user who has a `user_deleted` audit event but whose status is not `deleted` was brought back. If you deleted users with `PATCH /internal/users/{id}` and `"status": "deleted"`, the audit log has a `user_updated` event for them instead, so compare those users with your own records. With PostgreSQL or SQLite, delete them again. With DynamoDB that fails with `409`. First call `DELETE /internal/users/{id}/sessions`. Then, in the item `USER#<id>` / `PROFILE`, note the current `status`, set it to `deleted` and raise `version` by one. In the item `STATS#USERS` / `COUNTS`, lower the count for the status you noted (`active` or `suspended`) by one and raise `deleted` by one. Do not change the item `EXT#<provider>#<external_id>` / `UNIQUE`: if it exists, it belongs to the user who signed up afterwards.
  - `GET /internal/users/{id}/sessions` should be empty for a suspended user. If it is not, call `DELETE /internal/users/{id}/sessions` before you reactivate them.

- [#124](https://github.com/antstanley/oidc-exchange/pull/124) [`30c366d`](https://github.com/antstanley/oidc-exchange/commit/30c366dde2e3ef0af1b8de58657cb81efca12198) Thanks [@antstanley](https://github.com/antstanley)! - With `refresh_rotation = false`, refuse a refresh whose session ends while it is running

  This only affects you if you have set `[token] refresh_rotation = false`. The default is `true`.

  If a user signed out, or you suspended or deleted them or revoked their sessions, while one of their sessions was being refreshed, the refresh could still return an access token afterwards. That token was valid until it expired, 15 minutes by default. The refresh token itself had stopped working as it should. This affected every database. It was most likely with AWS KMS, because the service waits for KMS to sign the access token.

  A refresh now looks at the user and the session again once the access token is signed. If the session has ended or the user is no longer active, it returns no token. The answer and the audit event are the same as for a refresh that arrives later: `401 invalid_token`, or `403 access_denied` if the user is suspended but the session has not been removed yet. Access tokens that were returned before that stay valid until they expire, as before.

  **Cost:** with `refresh_rotation = false`, every refresh reads the user and the session once more. With DynamoDB, those are two more strongly consistent `GetItem` requests. Each uses one read unit per 4 KB, so for most users two units in total.

  **Upgrading needs no action,** and no new permissions. The fix is complete once every instance runs the new version.

- [#125](https://github.com/antstanley/oidc-exchange/pull/125) [`a7c729a`](https://github.com/antstanley/oidc-exchange/commit/a7c729a620c85d327243f43d713a59a67869f8ad) Thanks [@antstanley](https://github.com/antstanley)! - Do not end a session because a client sends the same refresh token three times within a few seconds

  After a refresh, the replaced refresh token still works for `token.refresh_rotation_grace` (10 seconds by default), because the client may not have received the answer. Until now it worked only once more in that time. The service took the next copy for a stolen token, ended the session and recorded a `refresh_token_reuse` audit event, and the user had to sign in again. A client could get there by retrying twice, and so could an app with three open tabs. This affected every database.

  Now a replaced token works until its grace period is over, however often it is sent and however often the session was refreshed in the meantime. The period runs from the token's own replacement, and using the token does not extend it. After the period, sending the token still ends the session and records `refresh_token_reuse`.

  A copy that arrives within the grace period after the user has signed out is now refused without a `refresh_token_reuse` event. The service cannot tell who signed out. If a thief refreshes with a stolen token and then signs out, your app's next refresh is refused without that event if it comes within the grace period after the thief's refresh, and with it if it comes later.

  **Detecting theft:** as before, a replaced token that is used in its grace period raises no alarm by itself. If it was stolen, the alarm comes when your app refreshes next, because your app's own token has then been replaced for too long. What you lose is the alarm that came at once when a token was sent whose successor had been replaced too. It could not tell a thief from a client that retries. Without it, a thief is usually found at your app's next refresh. If the thief refreshes only once and your app refreshes again within the grace period, there is no alarm, and the thief keeps an access token until it expires. The audit log shows refreshes with a replaced token as `token_refresh` with `grace: true`.

  **For app developers:** each refresh returns a different refresh token, and only the last one issued stays valid. Refresh once at a time, and keep the newest token. The [client guide](https://oidc-exchange.iamstan.dev/guides/client-integration/#retries-and-several-tabs) now explains this.

  **Cost:** with DynamoDB, a refresh with a token that was replaced more than once makes 2 more read requests than one with a token that was replaced once. Other refreshes cost the same as before.

  **Upgrading needs no action.** Instances of the old version still end the session at the third copy, so the fix is complete once every instance runs the new version.

- [#122](https://github.com/antstanley/oidc-exchange/pull/122) [`6dc6d0b`](https://github.com/antstanley/oidc-exchange/commit/6dc6d0b720865166af47709c4bb3a75836fde67f) Thanks [@antstanley](https://github.com/antstanley)! - End the session on `POST /revoke` even if its refresh token is refreshed at the same moment

  `POST /revoke` with a refresh token removed only what was stored for exactly that token. If another request of your app refreshed the session at the same moment, `/revoke` could return `200` while the session stayed live under its new refresh token. This affected every database. With DynamoDB, a request could also fail with a `503` for this reason.

  Now a `200` means that the whole session has ended, if the token you sent could still be used for a refresh when the request arrived. That includes a token that was replaced within `token.refresh_rotation_grace` (10 seconds by default). A token that was replaced longer ago revokes nothing, as before.

  If the session is refreshed again and again while the service tries to end it, the request fails with a `503`. Send it again.

  For a refresh token, the `token_revocation` audit event is now recorded only by the request that removed the session. If two requests revoke the same session at the same moment, the other one gets a `200` too and records `validation_failed`.

  With DynamoDB, a sign-out with the newest refresh token costs the same as before. For any other token, `/revoke` now reads like `/token` does: an unknown token takes 2 requests and 5 read units instead of 1 and 1, and a token that was replaced within the grace period takes 5 requests and 12 read units, and then ends the session. No request scans the table.

  One case remains. A session that was started before the service had refresh token rotation, and has not been refreshed since, can still stay live if its first refresh completes just before `/revoke` looks it up.

  **Upgrading needs no action.** The fix is complete once every instance runs the new version. Someone who signed out while their app was refreshing may still have a live session from before the upgrade. `GET /internal/users/{id}/sessions` lists a user's sessions, and `DELETE /internal/users/{id}/sessions/{sessionId}` ends one.

- [#114](https://github.com/antstanley/oidc-exchange/pull/114) [`837a910`](https://github.com/antstanley/oidc-exchange/commit/837a910479bc9409a7c7cec0c72b0c8b7920850a) Thanks [@antstanley](https://github.com/antstanley)! - Revoke or narrow a session before the client has opened it

  Approving an OAuth client returns a `session_id`, but the session only starts when the client redeems its authorization code at `/token`, within `oauth21.auth_code_ttl` (60 seconds by default). Until then, requests to end or restrict that session did nothing, and the client could still redeem the code with all the approved scopes:

  - `DELETE /internal/users/{id}/sessions/{sessionId}` returned `404`. It now cancels the code and returns `204`, and the client gets `invalid_grant`.
  - `DELETE /internal/users/{id}/sessions` skipped the code. It now cancels all of the user's unredeemed codes and counts each one in `sessions_revoked`. So does `?session_kind=oauth_client`. `?session_kind=first_party` still leaves them alone.
  - `PATCH /internal/users/{id}/sessions/{sessionId}/scopes` returned `404`. It now narrows the code, and the session starts with the narrowed scopes. `user_agent` and `ip_address` are `null` in that response, `created_at` is the time of approval, and `expires_at` is the time by which the client must redeem the code.

  This also works if the client redeems the code at the same moment. `PATCH` can then return `409 conflict`, which means that nothing changed and you can send the request again. Anything the user approves after a revocation is not affected.

  The service now also refuses a code if storing the new session takes it longer than a minute, for example because the database hangs. The client gets `invalid_grant` and has to start again.

  **Upgrading needs no action.** There are no new permissions, and no table or index that you have to create. With PostgreSQL and `run_migrations = false`, you can optionally run `CREATE INDEX IF NOT EXISTS idx_oauth_auth_codes_user_id ON oauth_auth_codes (user_id)` to speed up these requests. The fix is complete once every instance runs the new version. With DynamoDB or Valkey, it also does not reach codes that an old instance approved, which expire after `oauth21.auth_code_ttl`.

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

  Upgrading needs no new permissions, tables or indexes. The fix is complete once every instance runs the new version.

- [#121](https://github.com/antstanley/oidc-exchange/pull/121) [`7689893`](https://github.com/antstanley/oidc-exchange/commit/768989362d5a1484e1b7ef0e468acf671782478d) Thanks [@antstanley](https://github.com/antstanley)! - Refuse a sign-in that is running while its user is suspended or deleted

  If you suspended a user while they were signing in through `POST /token`, the service could store their new session just after it had revoked the others. The caller got its tokens as usual. The session could not be refreshed while the user was suspended, but it worked again once you reactivated them, until it expired. Deleting a user had the same gap. A deleted user's session can never be refreshed, but the access token was valid until it expired. This affected every database.

  A sign-in now looks at the user again before it returns tokens. If they have been suspended or deleted, it removes its session and answers `403 access_denied`. The audit log then has a `user_suspended` or `registration_denied` failure for it, and no `token_exchange`.

  **If your `user.created` webhook suspends new users,** for example until somebody approves them, their first sign-in is now refused. The service waits for that webhook before it stores the session, so until now they got tokens.

  **Cost:** every sign-in reads the user once more. With DynamoDB, that is one more strongly consistent `GetItem`. It uses one read unit per 4 KB of the user's profile, including claims and metadata, so for most users one unit.

  **Upgrading needs no action,** and no new permissions. The fix is complete once every instance runs the new version.

  **Checking for sessions that survived earlier:** except with a webhook like the one above, this needed two requests at almost the same moment, so it was rare.

  - **Suspended users:** `GET /internal/users/{id}/sessions` should return an empty list. If it does not, call `DELETE /internal/users/{id}/sessions` before you reactivate the user.
  - **Users you have reactivated:** suspending a user ends all their sessions, so none should have a `created_at` from before you reactivated them. End such a session with `DELETE /internal/users/{id}/sessions/{sessionId}`.
  - **Deleted users:** there is nothing to do.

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

  If suspending a user fails with a `5xx` error or a `408` timeout, or you get no answer, some of their sessions or codes may be left. Sending the same request again returns `200` but does not remove them. Call `DELETE /internal/users/{id}/sessions` before you reactivate the user.

  **Upgrading needs no action.** The fix is complete once every instance runs the new version. With DynamoDB or Valkey, it also does not reach codes that an old instance approved, which expire after `oauth21.auth_code_ttl`.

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
