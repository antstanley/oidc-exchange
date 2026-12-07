# Release notes

Upgrade and migration notes for each release. The full per-change log is
[`bindings/nodejs/CHANGELOG.md`](bindings/nodejs/CHANGELOG.md), which also feeds the GitHub
Release text.

## 0.8.0

0.8.0 lets you rotate the access-token signing key without breaking tokens already in use, and
adds P-384 (`ES384`) for local keys. Most of the rest fixes races between sign-ins, refreshes,
sign-outs and status changes that could leave a session live, or end one that should have stayed.

Read **Before you upgrade** first. Three changes can refuse requests that 0.7.0 accepted: the
failed sign-in limit, which also caps how many requests one address can run at once, the
per-address limits on Lambda, and DynamoDB actions that the 0.7.0 IAM policies left out. Behind a
reverse proxy, the client address is now worked out differently. Several refusals now come back
with another status or a JSON body, the bindings refuse a `Content-Length` that is not plain
digits, a few configurations that 0.7.0 started with now fail to load, and the Python WSGI app
reads request bodies differently. If you maintain your own store, key manager or rate limiter,
read **Changes for custom adapters**, because the session store port changed.

### Before you upgrade

- **DynamoDB: check your IAM policy.** The service needs every DynamoDB action listed under
  [IAM permissions](https://oidc-exchange.iamstan.dev/deployment/aws-lambda/#iam-permissions) in
  the AWS Lambda guide and [IAM roles](https://oidc-exchange.iamstan.dev/deployment/ecs-fargate/#iam-roles)
  in the ECS guide: `GetItem`, `BatchGetItem`, `PutItem`, `UpdateItem`, `DeleteItem`,
  `BatchWriteItem` and `Scan`. (Earlier versions of the guides also granted `Query`, which the
  service has not used since 0.3.0.) The policies that the 0.7.0 docs gave left some of these out:
  - the AWS Lambda guide: `dynamodb:BatchGetItem` and `dynamodb:Scan`
  - the ECS guide: `dynamodb:BatchGetItem` and `dynamodb:Scan`
  - the ECS Terraform example: `dynamodb:BatchGetItem` and `dynamodb:BatchWriteItem`

  If you copied one of them, add the missing actions before you upgrade. Without them, with
  sessions in DynamoDB:
  - A refresh with a token that was replaced more than once, within its grace period, fails with
    `500` (it needs `BatchGetItem`).
  - A sign-out with `POST /revoke` that overlaps a refresh of the same session fails with `503`
    (`BatchGetItem`).
  - Removing ended entries from a user's session list fails whenever it meets an expired item
    that DynamoDB has not deleted yet (`BatchWriteItem`). The failure is only logged, but the list
    can still fill up until the user cannot sign in.
  - Counting active sessions for `GET /internal/stats`, sweeping expired items and the new user
    recount fail (`Scan`).

  Listing users and sessions in the internal API already needed `BatchGetItem` and `Scan` in
  0.7.0. Ending a whole sign-in (a sign-out with an access token, a replaced refresh token that is
  used again, or an authorization code redeemed twice) scanned the table in 0.7.0 and no longer
  does, so it no longer needs `Scan`.
- **DynamoDB: the `GSI1` index is no longer written.** Session and replaced-token items no longer
  carry `GSI1pk` and `GSI1sk`. No version since 0.3.0 reads the index, so you can keep it or delete
  it (the AWS Lambda guide gives the command). Keep it while any instance of 0.2.0 or earlier uses
  the table, because those versions fail without it. Items written by earlier versions keep the
  attributes until they expire. The example stacks (the ECS Terraform, the `aws-web` CDK stack,
  the SAM template and `serverless.yml`) no longer define `GSI1` or grant `dynamodb:Query`, so
  deploying an updated example over a stack created from an earlier one deletes the index. The
  table and its items stay.
- **Failed sign-ins now lock an address out.** `rate_limit.per_ip_failures` (10 a minute by
  default) counted failed sign-ins and refreshes but never refused anyone. An address that reaches
  it now gets `429 slow_down` from `/token`, `/revoke`, `/nonce`, `/authorize` and `/callback`
  until the window ends, even for valid requests. If your backend calls the service for its users,
  they share its address: raise `per_ip_failures`, or set it to `0` for the old behaviour. Behind
  nginx or another reverse proxy, list it in `server.trusted_proxies`, or every client shares its
  address. The Linux and container guides now show this.
- **The same limit caps requests running at once.** A request to one of those routes holds a unit
  of `per_ip_failures` while it runs, so that requests sent together cannot fail more often than
  the limit allows. One address can therefore run at most `per_ip_failures` (10) of them at the
  same moment, fewer if failures were already counted in the window: at default settings the 11th
  gets `429 slow_down` with `Retry-After: 1`, even if it is valid, and is not counted as a failure.
  If your backend sends more requests than that in parallel from one address, raise
  `per_ip_failures`.
- **Behind a reverse proxy, check `trusted_proxy_hops`.** When the connecting address is in
  `server.trusted_proxies`, the service now reads every `X-Forwarded-For` line in order and takes
  the `trusted_proxy_hops`-th entry from the right-hand end, the part your proxies wrote, and reads
  nothing to the left of it. 0.7.0 read only the first 1,024 characters of the first line, so a
  client could choose the address it was limited and recorded under, and a header of more than 16
  entries fell back to the proxy's address. Also, an IPv4-mapped peer such as `::ffff:10.0.0.5`
  (a dual-stack listener reports IPv4 clients this way) now matches IPv4 ranges such as
  `10.0.0.0/8`, and is recorded as `10.0.0.5`. If you listed IPv4 ranges for such a listener,
  0.7.0 never matched them, so every client shared the proxy's address; 0.8.0 reads
  `X-Forwarded-For` from those proxies. Make sure `trusted_proxies` names only your own proxies,
  and that `trusted_proxy_hops` is the number of them that add an entry to `X-Forwarded-For`: with
  a higher number, the service takes an entry the client wrote.
- **AWS Lambda: the per-address limits now apply.** `@oidc-exchange/lambda` now passes the source
  address that API Gateway or a function URL reports, so `per_ip` (60 a minute) and
  `per_ip_failures` (10) apply there for the first time. Each running copy of the function counts
  separately. Behind CloudFront or another proxy, every client shares the proxy's address unless
  you set `server.trusted_proxies` and `server.trusted_proxy_hops`. Behind an Application Load
  Balancer, the function gets no caller address, so the limits still do nothing. To keep the old
  behaviour, set both limits to `0`.
- **Node.js: the per-address limits are opt-in.** `handleRequest` takes a new optional
  `peerAddress`. Without it nothing changes. Pass the address that connected to your server (for
  example `req.socket.remoteAddress`) to turn on `per_ip` and `per_ip_failures`. The Express,
  Fastify, Hono and SvelteKit examples now pass it. A Next.js route handler cannot see the address,
  and the Python binding takes none, so the limits per address do not apply there.
- **Example configs need a P-384 key.** The shared example configs now use a local `ES384` key,
  which 0.7.0 cannot load. Both AWS examples now create a P-384 KMS key, so applying the updated
  stack to an existing deployment replaces the signing key. Read the upgrade section of each
  example's README first. The ECS example also has a new required Terraform variable,
  `audience_url`, which becomes the access tokens' `aud`; set `https://api.example.com` to keep the
  audience its tokens had. The new image fails at startup without the new task definition, so
  push it under a new tag and apply both together, as its README describes.
- **PostgreSQL without migration permissions:** at startup the service checks for the unique index
  on its own `users` table. A matching index in another schema no longer satisfies the check.
- **Configuration: run the new version's `oidc-exchange config check` against your config.**
  - `repository.adapter` and `key_manager.adapter` have no default any more. 0.7.0 filled them with
    the stand-in `"oidc"` and failed with `unknown repository adapter: oidc` when your own settings
    never arrived. Now startup and `config check` fail with an error that names the key, the
    `OIDC_EXCHANGE__…` variable that sets it and the accepted values. Every deployment needs
    `repository.adapter`, and every one needs `key_manager.adapter` except an `admin` instance
    that does not use the `operator_token` method.
  - Each adapter key accepts only its own values. A config that 0.7.0 started because it never
    built that adapter now fails at load: for example `adapter = "oidc"` under `[key_manager]`
    (copied from the old defaults) on an `admin` instance, or `user_sync.adapter = "sqlite"` while
    user sync is off. Remove the line or correct the value.
  - `config check` now also refuses what the server already refused at startup: an adapter
    selected without its table, such as `repository.adapter = "dynamodb"` with no
    `[repository.dynamodb]`, and an `oidc` provider with invalid settings, such as no `client_id`.
    A pipeline step that runs it against `config/default.toml` alone, or another config with no
    store or key manager, now fails.
  - Keys that no setting reads, such as a misspelt `[repositories]` section, an `adaptor` key or
    an `OIDC_EXCHANGE__REPOSITORY_ADAPTER` variable (one `_` where `__` belongs), are still
    ignored, but each is now logged as a warning at startup, naming the key and the file or
    variable that set it, never its value. So is an `OIDC_EXCHANGE_ENV` overlay file that does not
    exist. `config check` prints the same warnings on stderr, each starting with `warning: `, and
    the Node.js, Lambda and Python bindings log them when an instance is created. Keys inside
    tables whose keys you choose, such as a provider's table or `[token.custom_claims]`, are not
    reported.
  - The server prints a startup error as `Error: ` and the message, instead of the error's
    internal form. The `config check` summary shows `<redacted>` for `repository.postgres.url`,
    `session_repository.valkey.url` and a provider's `client_secret`. 0.7.0 printed them in full,
    so output kept from earlier runs, such as pipeline logs, can hold them. Configuration errors no
    longer quote `internal_api.shared_secret`, `user_sync.webhook.secret` or either of those URLs
    when the value is not a string, a URL's `user:password@` or query string, or the line of a
    TOML file that does not parse. The wording of these errors has changed, so update any tooling
    that reads them.
  - A secret made only of digits can now be set through its `OIDC_EXCHANGE__…` variable. Before,
    the service refused to start, or dropped a provider's `client_secret`.
- **Some refusals changed status or shape.** Clients that match on a `422` or `415`, or on a
  plain-text body, need to look for `400` with `"error": "invalid_request"` instead.
  - Internal API: a JSON body the service cannot use (a missing, unknown or mistyped field, an
    unsupported value, or text that is not JSON) gets `400 invalid_request` with
    `"error_description": "malformed request body: not a valid <type>"`, where `<type>` is the
    body's name in `schemas/internal-api.schema.json`, and a body without
    `Content-Type: application/json` gets `malformed request body: expected Content-Type:
    application/json`. 0.7.0 answered in plain text, with `422`, `415` or `400`. This covers
    `POST /internal/users`, `PATCH /internal/users/{id}`, `PUT` and
    `PATCH /internal/users/{id}/claims`, `PATCH .../sessions/{sessionId}/scopes`, and the OAuth
    approve and deny routes. The request changes nothing, and an OAuth transaction stays open. The
    description no longer names the field or value that was refused.
  - Internal API: a path parameter that is not valid UTF-8, such as `GET /internal/users/%ff`, and
    a `GET /internal/users` query that cannot be read, such as a `limit` that is not a number or a
    repeated parameter, get the same JSON `400 invalid_request` with a fixed description, instead
    of plain text that repeated the input. A request without a valid operator credential still
    gets `401` first.
  - `GET /internal/users/{id}` and `GET /internal/users/{id}/sessions` answer an unknown user with
    `404 not_found` and the fixed description `the requested resource was not found`, not
    `user not found: <id>`.
  - `POST /revoke` answers a form without `token` with `400 invalid_request`
    (`missing required parameter: token`), and a body it cannot read as a form, such as one
    without the form `Content-Type` or one that repeats `token`, with `400 invalid_request`
    (`malformed request body: expected a urlencoded form`), as `/token` does. 0.7.0 answered
    with a plain-text `422` or `415`.
  - `/token` and `/revoke` answer a body over `server.max_request_body_bytes` with `413`, as every
    other route does. `/token` used to answer `400 invalid_request`.
- **Node.js, AWS Lambda and Python: `Content-Length` must be plain digits.** The request
  normaliser behind the bindings accepts only one or more ASCII digits that fit 64 bits, and
  answers anything else with an empty `400`. 0.7.0 served `Content-Length: +16`, and served a
  request whose length held other characters, such as the Arabic-Indic digits `١٦`, as if it
  declared no length. Leading zeros are still accepted, and repeated `Content-Length` headers
  still pass only when each is valid and equals the body's length. The Python WSGI app applies
  the same rule before it reads the body, and answers a number too large for 64 bits with `400`
  instead of `413`. The standalone server already accepted only digits.
- **Python WSGI: check which server runs the app.** With no `CONTENT_LENGTH`, `wsgi_app()` and
  `make_wsgi_app()` now read a chunked body to its end when the server says the stream ends there
  (`wsgi.input_terminated`), as gunicorn, cheroot, Werkzeug's development server and mod_wsgi with
  `WSGIChunkedRequest On` do, still capped at the body limit (`413`). 0.7.0 read nothing and
  answered as if the form were empty. Without that flag, a request with a `Transfer-Encoding` and
  no length gets `411 Length Required`, and its body is not read.
  - Under wsgiref, Django's `runserver` and uWSGI, clients must send a `Content-Length`.
  - Twisted Web, Hypercorn and a2wsgi hand the app a finished body without setting the flag. Pass
    `input_terminated=True` to `make_wsgi_app()` or `wsgi_app()` to read it there. Never pass it
    under wsgiref, where every request without a `Content-Length`, a `GET` included, then waits
    until the client gives up, or under Django's `runserver` or uWSGI, where a chunked body then
    reads as empty.
  - waitress buffers the body and sets `CONTENT_LENGTH`, so nothing changes under it.
  - An empty `CONTENT_LENGTH` or `CONTENT_TYPE` now counts as absent. Under wsgiref and Django's
    `runserver`, which set `CONTENT_LENGTH` to `""`, 0.7.0 answered every `GET` with an empty
    `400`.

  The [Python binding's README](bindings/python/README.md) has a table of what each server does.
- **Python WSGI: request-smuggling hardening, with limits.** A request whose headers carry both a
  length and a `Transfer-Encoding` is refused without reading the body: `413` when the input is
  terminated, `400` otherwise. 0.7.0 read the declared length's worth. A `content-length` that
  reaches the app as `HTTP_CONTENT_LENGTH` (a2wsgi, Hypercorn and Twisted Web make one of a client
  header spelt `Content_Length`) or in `oidc_exchange.headers` counts as a declared length: next
  to a `Transfer-Encoding` it is refused, and on a body read to its end it is passed on for the
  service to check against the body. The app's own `400`, `411` and `413` answers carry no
  length, so Django's `runserver` closes the connection after them instead of reading the body
  the app left unread as the next request, and cheroot closes it after the `413`. Every status
  line now has a reason phrase; Twisted Web dropped answers without one, such as `401` and `405`.

  This is hardening, not a guarantee. A WSGI app cannot send `Connection: close`, so whether a
  connection is used again is the server's decision, and these measured holes stay open (the
  Python binding spec, `.specs/bindings/specs/03-python.md`, lists them):
  - Django's `runserver` keeps the connection open after the answer to a `HEAD` request, and after
    any application's answer that carries a `Content-Length`, so a body it did not read is taken
    as the next request. It is a development server; don't let untrusted clients reach it.
  - cheroot 11.1 passes `Content-Length: -1` to the app, treats the request as having no body and
    keeps the connection open after the app's `400`.
  - Hypercorn 0.18, and uvicorn 0.55 under a2wsgi, pass a request with both a length and a
    `Transfer-Encoding` to the app, read it by its `Transfer-Encoding`, and keep the connection
    open after the app's `400`. waitress 3.0 does the same without showing the app the length. A
    request placed after the end of the chunked body is served.
  - Twisted Web 26.10 takes `Transfer-Encoding: identity` with no length to mean no body, and
    keeps the connection open after the app's `411`.

### Features

- **Signing-key rotation.** Public keys under `[key_manager.verification_keys.<name>]` are
  published at `/keys` and accepted for verification, but never used to sign. Tokens signed by
  the previous key keep working while you switch. See the "Rotate signing keys" guide. Each
  published key is selected by its `kid` and algorithm together. An EC key's PEM may hold the
  point in compressed form; `/keys` publishes its full coordinates.
- **Local P-384 keys (`ES384`).** Ed25519 and P-256 still sign as before, with a startup warning
  for each published key that uses them.
- **`redirect_uri` on the consent page.** `GET /internal/oauth/transactions/{txId}` returns the
  verified `redirect_uri`. Update your copy of `schemas/internal-api.schema.json` if you validate
  this response with it. The schema's `UserPatch` now also lists `claims`, which
  `PATCH /internal/users/{id}` already accepted.
- **In-memory SQLite.** `path = ":memory:"` under `[repository.sqlite]` now starts, and so does a
  `file:` URI to an in-memory database, such as `file::memory:` or one with `mode=memory`. The
  data is lost when the process stops.
- **Revoke or narrow an OAuth session before it is redeemed.** `DELETE` and
  `PATCH .../scopes` on `/internal/users/{id}/sessions/{sessionId}` now act on an approved code
  that the client has not redeemed yet, and `DELETE /internal/users/{id}/sessions` cancels such
  codes too. `PATCH` can answer `409 conflict` if the client redeems at the same moment.
- **PostgreSQL TLS** offers hybrid post-quantum key exchange (`X25519MLKEM768`) when the server
  supports it.
- **KMS errors in the log** now include the reason AWS gave.
- **Recount the DynamoDB user counts while the service runs.** On DynamoDB, the user counts in
  `GET /internal/stats` come from a counter item that 0.3.0 added, so a table with users from
  before then undercounts them. Start a recount with `POST /internal/stats/recount?start=true`,
  then call `POST /internal/stats/recount` until `state` is no longer `running`. Each call does
  one step of about ten seconds and returns `{ "state", "examined", "counted" }`; the counts start
  from zero and are partial until `state` is `complete`.
  - Only `start=true` starts a recount, and never while one is running: it then carries on with
    that one, so two starts at once start one recount. A call without `start` (or with
    `start=false`) only carries on with a running recount. When none is running it changes
    nothing and answers `complete` (the last recount completed), `needed` (a stored count is
    unusable) or `idle` (no recount has completed on these counts). So a last call sent twice, a
    second client or a call that only checks the state never sets the counts to zero. Any other
    `start` is `400 invalid_request`. A `409` means call again.
  - Sign-ups and status changes made while it runs are counted correctly, a call that fails can
    be repeated, and several clients can step the same recount. It reads the whole table once
    with strongly consistent reads, writes each user's item once, and needs no DynamoDB action
    beyond those listed above. User items gain a `counted_in` attribute and the counter item an
    `epoch`. On PostgreSQL and SQLite, which count the users on every request, the call answers
    `complete` at once.
  - `GET /internal/stats` has a new optional `users.recount`: `"needed"` when a stored count was
    unusable and is shown as `0`, `"running"` while a recount has not finished, and absent
    otherwise. Only DynamoDB sends it.

  The [API reference](https://oidc-exchange.iamstan.dev/guides/api-reference/#post-internalstatsrecount)
  has a loop that runs a recount and says what it costs. See **After you upgrade** for when to run
  it.
- **`input_terminated` for the Python WSGI app.** `make_wsgi_app()` and `wsgi_app()` take
  `input_terminated=True` for a server that de-chunks or buffers a request body without setting
  `wsgi.input_terminated` (Twisted Web, Hypercorn and a2wsgi). See **Before you upgrade**.

### Behaviour changes

- **A replaced refresh token works for its whole grace period.** After a refresh, the old token
  keeps working for `token.refresh_rotation_grace` (10 s by default), however often it is sent.
  The period runs from its own replacement. After that, it still ends the session and records
  `refresh_token_reuse`. A copy that arrives within the grace period after the user signed out is
  refused without that event. Apps should refresh once at a time and keep the newest token; the
  [client guide](https://oidc-exchange.iamstan.dev/guides/client-integration/#retries-and-several-tabs)
  explains why.
- **Signing happens before the refresh token is replaced.** If the signing key is unavailable,
  the client keeps its refresh token and can try again. Two copies of one token sent at almost the
  same moment are more likely to get `401 invalid_token` for the second.
- **A sign-in looks at the user again before answering.** One that is overtaken by a suspension
  or deletion removes its session and answers `403 access_denied`. If your `user.created` webhook
  suspends new users, their first sign-in is now refused.
- **With `refresh_rotation = false`, a refresh looks at the user and the session again** once the
  access token is signed. If the session has ended or the user is no longer active, it returns
  no token, as a refresh that came later would. With rotation on (the default), a refresh
  already fails if its session has ended, because the token cannot be replaced.
- **Suspending or deleting a user cancels their unredeemed OAuth codes.**
  `POST /internal/oauth/transactions/{txId}/approve` answers `403 access_denied` for a suspended
  user and `404` for a deleted one.
- **A repeated suspension finishes one that failed halfway.** Setting `"status": "suspended"` on a
  user who is already suspended now cancels their codes and revokes their sessions again, instead
  of answering `200` and doing nothing. If a suspension fails with a `5xx` error or a `408`
  timeout, or you get no answer, send it again until it returns `200`. If you reactivate a user
  while a suspension of them is still running, the user ends up active but can lose a session they
  open at that moment, and has to sign in again. A first suspension could already do this; a
  repeated one now can too.
- **Overlapping status changes act in order.** A status change that loses to a deletion answers
  `400 invalid_request`, and so does a second deletion at the same moment, which used to answer
  `200`.
- **A deletion that failed halfway can be finished.** `DELETE /internal/users/{id}/sessions` now
  answers `200` for a deleted user, instead of `404`.
- **`POST /revoke` with a refresh token ends the whole session,** even if the session is refreshed
  at the same moment. It can answer `503` if the session keeps changing; send it again. Only the
  request that removed the session records `token_revocation`.
- **Sessions beyond the newest 50** can now be revoked and narrowed by id.
- **A code redemption that takes over a minute** to store its session is refused with
  `invalid_grant`.
- **SQLite:** concurrent refreshes wait up to 5 s for their turn instead of failing with
  `database is locked`.
- **PostgreSQL:** single-use records (nonces, assertions and code redemptions) are checked,
  claimed and swept by the service's clock, not the database's, so a database clock that differs
  can no longer make one record both expired and live, or let the sweep remove a live one. The
  periodic cleanup of expired sessions, replaced tokens and OAuth sign-ins and codes, and the
  count of active sessions, use the service's clock too. With a database clock ahead of the
  service's, the cleanup could remove rows the service still treated as live: a refresh token near
  the end of its session was refused as unknown, and a replaced token sent again was no longer
  recognised as reuse. During a rolling upgrade, older instances still clean up by the database's
  clock. A revocation that PostgreSQL aborts to break a deadlock is tried again instead of
  failing.
- **Valkey:** the session cleanup no longer fails, or loses a session from its family's index,
  when a sign-in, refresh or sign-out runs at the same moment. A `/revoke` that deleted the session
  reports success even if updating the session counter or the user's index fails afterwards; the
  next cleanup repairs those. A single-use record that expires in less than a second is stored to
  the millisecond instead of being refused.
- **AWS Lambda:** responses behind an API Gateway REST API are plain text, not base64, so no
  `binaryMediaTypes` setting is needed. Query parameters behind an Application Load Balancer are
  no longer encoded twice. Response header names are lower-cased, so names that differ only in
  case come back as one header. Hand-written events with a `null` `requestContext` or empty
  multi-value maps are handled.
- **DynamoDB:** a sign-in and refresh remove ended entries from the user's session list, which
  could fill up and lock the user out. A sign-in that collides with another write to the user's
  session list, or a sign-up that collides with another sign-up, is tried again, up to 5 times,
  instead of failing with `500`. Ending all of a user's sessions no longer leaves behind a token
  that was replaced while it ran. Several fixes read more: see the changelog entries for the read
  units each one costs.
- **DynamoDB: ending a whole sign-in no longer scans the table.** A sign-out with an access token,
  a replaced refresh token that is used again, and an authorization code redeemed twice each read
  the whole table, under strong consistency, to find whose sign-in it was, and read it twice when
  they found nothing. They now read that user's session list, and cost one read when there is
  nothing to end. What is ended has not changed. Old and new instances can share the table, and
  each ends what the other started.
- **DynamoDB: `sessions_revoked` counts only what was removed.** In the `refresh_token_reuse`,
  `token_revocation` and `oauth_code_replay_detected` audit events, DynamoDB also counted a token
  that had been signed out, or a retirement record that had already expired: after one refresh and
  a sign-out it reported 2 where the other stores report 1. What was removed was always right. The
  records are now deleted with one `DeleteItem` each, up to 25 at once, instead of
  `BatchWriteItem`.
- **DynamoDB: a user count below zero no longer breaks the stats.** On a table with users from
  before 0.3.0, suspending, reactivating or deleting such a user could take a count below zero,
  and from then on `GET /internal/stats` and the admin console's dashboard failed with `500`. A
  count below zero, or one that is not a whole number, now reads as `0`, `users.recount` says
  `"needed"`, and the service logs a warning with `counter_clamped = true` when it first reads
  such a count, when the stored value changes, and once an hour after that.
- **DynamoDB single-use records** gain `expires_at_precise`, the expiry to the nanosecond, next to
  the whole-second `expires_at`, so that checking a record and claiming it again agree on whether
  it has expired. 0.7.0 instances can read the new records and 0.8.0 reads theirs, so both can
  share the table during a rolling upgrade or after a rollback.
- **KMS:** a key whose curve does not match its configured algorithm is always refused by
  `GET /keys`; 0.7.0 usually refused it too, but published about one such key in 256 as a key
  that does not exist.
- **Operator tokens:** when the key manager fails while an operator token's signature is checked,
  for example because KMS cannot be reached, the error is now logged; the caller still gets `401`.
- **Admin UI:** a published key that the admin UI cannot use, such as one whose `kid` has a space
  or `/`, is left out with a logged warning, instead of stopping every admin sign-in. RSA keys
  whose size is not a multiple of 8 bits are accepted.

### After you upgrade

These fixes don't repair what the old version already left behind. The changelog entries say how
to check:

- sessions that survived a suspension (suspending the user again now removes them) or a sign-out
  that overlapped a refresh
- sessions of users who had more than 50, which `404` hid
- users whose deletion was undone by an overlapping status change
- deletions that failed halfway

Most fixes are complete only once every instance runs 0.8.0.

On DynamoDB, if your table holds users from before 0.3.0, or `GET /internal/stats` shows
`"recount": "needed"`, run the user recount once (see **Features**). **Upgrade every instance
before the first recount**, and don't roll back to an older version afterwards: an older instance
writes users without `counted_in`, so the counts drift again until the next recount.

Check the startup log, or the output of `oidc-exchange config check`, for the new warnings about
keys that no setting reads and about an `OIDC_EXCHANGE_ENV` overlay file that does not exist.
Either means that settings you wrote have no effect.

### Changes for custom adapters

If you implement your own store, key manager or rate limiter, these changes apply. The contract tests named
here are in `crates/test-utils`; run them against your adapter.

- **`SessionRepository` no longer compiles unchanged.**
  - `revoke_session` returns `Result<bool>`: `true` only if this call deleted the live session.
    Of overlapping `revoke_session` and `rotate_refresh_token` calls for one hash, at most one
    returns `true`. Checked by `session_contract::assert_revoke_session_says_whether_it_won`,
    `assert_revocation_during_a_refresh_leaves_nothing_live` and
    `revoke_contract::assert_sign_out_ends_a_session_that_is_being_refreshed`.
  - Four new required methods: `single_use_exists` (strongly consistent, an expired record counts
    as absent), `list_authorization_codes` (OA7, with `since` at most `AUTH_CODE_LOOKBACK_MAX` in
    the past), `cancel_authorization_code` and `update_authorization_code_scopes` (OA8). Checked by
    `oauth21_contract::assert_codes_are_listed_while_they_may_open_a_session`,
    `assert_concurrent_approvals_by_one_user_are_all_listed` and
    `assert_cancel_only_before_consumption`.
  - `revoke_family` takes the family's owner first: `revoke_family(user_id, family_id)`. The
    service passes the user it learned together with the family, from the session or retirement
    record, the authorization code, or the `sub` of a verified access token, so a store can find
    the family without searching everything. It must remove nothing of a family that belongs to
    another user, and return `0` for it. The count it returns is the number of records that were
    actually there to remove, which the service records as `sessions_revoked`. Checked by
    `session_contract::assert_family_revocation_removes_everything_and_returns_count` and
    `assert_family_revocation_without_a_live_generation_counts_its_records`.
- **Stricter contracts that still compile.** A store that misses one of these builds but
  misbehaves:
  - `UserRepository::update_user` and `delete_user` read the user, set the status with
    `UserStatus::transition_to`, and write only if the user is unchanged since the read, raising
    `version` by exactly one. A store that writes the status blindly can undo a deletion. Checked
    by `user_status_contract::assert_overlapped_deletion_is_final` and
    `assert_overlapped_suspension_revokes_sessions`.
  - `list_live_sessions` returns every session for `limit = usize::MAX`, and never leaves out a
    session that is refreshed during the call; a store that cannot tell returns an error. Checked
    by `session_contract::assert_unlimited_listing_returns_every_session` and
    `assert_listing_is_complete_while_sessions_are_refreshed`.
  - `resolve_refresh_token` (SR1) answers a lookup that overlaps a refresh as if it came just
    before or just after it, or fails. Checked by
    `session_contract::assert_lookup_during_a_refresh_finds_the_session`.
  - `get_user_by_id` and `get_session_by_refresh_token` answer as of the most recent write by any
    instance: the service reads them after signing to catch a suspension or sign-out. Checked by
    `refresh_contract::assert_overtaken_refresh_is_refused` and
    `user_status_contract::assert_sign_in_is_refused_after_the_status_write`.
  - The `retired_at` that `resolve_refresh_token` returns is when that token was replaced, because
    the grace period runs from it. Checked by
    `grace_contract::assert_a_replaced_token_works_in_its_grace_period` and
    `assert_a_replaced_token_is_reuse_after_its_grace_period`.
  - Single-use records: a record is live while its `expires_at` is after now and can be claimed
    again once it is not, and `put_single_use`, `take_single_use` and `single_use_exists` agree on
    which. A claim that expires in less than a second is accepted; one whose expiry has passed is
    accepted while no live record holds the key, and leaves nothing behind. Checked by
    `single_use_conformance::answers_agree_around_expiry` and
    `short_and_past_expiries_are_accepted`.
- **`KeyManager`** has four new provided methods: `public_jwks`, `published_algorithms`,
  `publishes` and `verify_with`. Their defaults describe the signing key alone, so an existing
  key manager needs no change. One that publishes more keys overrides all four together. `verify`
  and `verify_with` answer `Ok(false)` for a signature that does not verify, including a malformed
  one, and `Err` only when the key store fails: the service now logs that error at error level
  when it checks an operator token.
- **`RateLimiter`** has two new provided methods, `reserve` and `release`. The service calls
  `reserve` instead of `check` for the failed sign-in budget of the public routes, and `release` once each request
  ends, so that requests still running count against the budget. The defaults keep the old
  behaviour, `check` and nothing held, so an existing limiter compiles and works, but parallel
  requests can still spend more than the budget. Implement both to hold units. A limiter that
  wraps another must forward both methods, or the wrapped limiter holds nothing.
- **`UserRepository`** has two new provided methods: `count_users`, which `GET /internal/stats`
  now reads instead of `count_by_status`, and `recount_users(mode: UserRecountMode)`, behind
  `POST /internal/stats/recount`. Their defaults wrap `count_by_status` with nothing reported
  wrong, and answer every recount `complete` at once, which is right for a store that counts its
  users on every call, so an existing user store needs no change. A store that keeps counts of
  its own, as DynamoDB does, overrides both: `recount_users` with `UserRecountMode::Start` starts
  a recount if none is running, with `UserRecountMode::Continue` only carries on with a running
  one, and neither starts a running recount again.
- **`Error::Unauthorized`** from a store now reaches the caller as the documented
  `401 unauthorized`. The service used to panic while it wrote the response, and the caller got
  `500`.

## 0.7.0

0.7.0 adds an opt-in OAuth 2.1 Authorization Server, so the service can issue tokens to
downstream resource servers such as remote MCP servers. All the new features are off by default,
and existing first-party deployments need no configuration changes. Before upgrading, read
**Behaviour changes**, and if you maintain your own adapters, **Changes for custom adapters**.

### Features

- **OAuth 2.1 resource profiles.** `[oauth21.resources.<name>]` defines a named audience: its
  exact `aud` URI, optional access and refresh token lifetimes, and the most scopes a session may
  be granted. Sessions are isolated per audience. A refresh token issued for one audience never
  mints tokens for another, and `POST /revoke` acts on the audience the token was issued for.
- **OAuth 2.1 Authorization Server** (`[oauth21] enabled = true`). It serves `GET /authorize`,
  `GET /callback`, the authorization-code grant on `POST /token`, and RFC 8414 metadata at
  `/.well-known/oauth-authorization-server`, for public clients registered under
  `[oauth21.clients]`.
  - Users sign in through an upstream OIDC provider (`upstream_provider`).
  - PKCE is required, and `S256` is the only method accepted.
  - Codes are single use. Replaying a code revokes the session family it issued.
  - Consent is handed to your app at `consent_url`, which approves or denies through
    `GET /internal/oauth/transactions/{txId}` and its `approve` and `deny` routes.
- **Client ID Metadata Documents** (`[oauth21.cimd] enabled = true`). An HTTPS URL `client_id`
  that isn't registered under `[oauth21.clients]` is resolved by fetching its metadata document.
  - The URL is validated before any network call.
  - Private, loopback and other special-purpose addresses are blocked, including IPv4-mapped and
    NAT64 forms.
  - DNS is resolved once and the connection is pinned to the validated address.
  - Redirects are not followed, and the body size and fetch time are limited.
  - Optional host allow and block lists restrict which hosts can be fetched.
- **Session management for OAuth clients.** Sessions record their kind (`first_party` or
  `oauth_client`), audience, client and granted scopes, and `GET /internal/users/{id}/sessions`
  returns these.
  - `DELETE /internal/users/{id}/sessions?session_kind=…` revokes only one kind of session.
  - `PATCH /internal/users/{id}/sessions/{sessionId}/scopes` permanently narrows a session's
    scopes.

### Behaviour changes

- **Configured durations are capped at 1000 years** (`"365000d"`). A larger value is now a
  startup error that names the field. Previously a "never expires" value such as `"9999999d"` was
  accepted, and depending on the store it then failed or misbehaved at runtime.
- **`token.refresh_rotation = false` can't be combined with `oauth21.enabled = true`.** OAuth 2.1
  requires refresh-token rotation for public clients, so this pairing is now a startup error.
  First-party-only deployments can still turn rotation off.
- **Stored timestamps are parsed strictly.** Timestamps read from the stores and the paging cursor
  must be RFC 3339 with a `Z` or `±HH:MM` offset, which is the only form this service has ever
  written. Rows written by earlier versions read back unchanged.
- **An empty `refresh_token=` on `POST /token`** now returns `400 invalid_request`. It previously
  caused a `500`.
- **Session-store race fixes.**
  - Valkey: a revocation that ran during a refresh could leave the newly issued token live. Family
    and user revocations are now atomic with respect to refresh-token rotation.
  - DynamoDB: a refresh no longer drops another of the same user's sessions from their session
    list.
  - DynamoDB: a rotation that conflicts with another transaction is retried instead of returning
    a `500`.

### Changes for custom adapters

- **Timestamps are `jiff::Timestamp`.** The Rust crates moved from `chrono`, which is no longer
  maintained (RUSTSEC-2026-0543), to `jiff`. Every port signature and domain field that used
  `DateTime<Utc>` now uses `Timestamp`, re-exported from `oidc_exchange_core::time`. Write
  timestamps through `Rfc3339::to_rfc3339`, and read them with `time::parse_rfc3339`, so new rows
  keep the existing text format.
- **New `SessionRepository` methods.** Adapters must implement:
  - the OAuth 2.1 transaction and code methods: `put_auth_transaction`,
    `claim_auth_transaction_for_callback`, `set_auth_transaction_awaiting_consent`,
    `get_auth_transaction`, `approve_auth_transaction`, `deny_auth_transaction`,
    `delete_auth_transaction` and `consume_authorization_code`
  - `revoke_user_sessions_by_kind`
  - `update_session_scopes`
- **New session fields.** `Session` and `SessionSummary` carry `session_kind`, `audience`,
  `client_id`, `client_name` and `scopes`, and `RetiredRefreshToken` carries `session_kind`.
  Stores must persist them.
  Rows written before this release, which lack these fields, read back as `first_party` sessions
  for the default audience.
- **New `IdentityProvider::authorization_url` method.** It is used when a provider is the OAuth
  2.1 upstream.
- **New `ClientResolver` port** for CIMD clients.

### Toolchain

- The container image builds with Rust 1.100.
- The Node.js tooling and CI use Node 26.14 and pnpm 12.25.
- Every GitHub Actions workflow is pinned through `.github/workflows/actions.lock`.

## 0.6.0

- **Revoke sessions through the internal API.** Two routes act on the list
  `GET /internal/users/{id}/sessions` returns:
  - `DELETE /internal/users/{id}/sessions/{sessionId}` revokes one session by its opaque `ses_…`
    id and answers `204`. An unknown id, another user's id, or an already-revoked id is `404`.
  - `DELETE /internal/users/{id}/sessions` revokes every live session of the user and answers
    `200 { "sessions_revoked": <n> }`. The user stays active.

  Both record an operator-attributed audit event (`SessionRevoked` / `AllSessionsRevoked`).
  Revocation ends refresh-token families only: access tokens already issued stay valid until
  they expire, as with `POST /revoke`.
- **Port change for custom adapters.** `SessionRepository::revoke_all_user_sessions` now returns
  the number of sessions removed (`u64`) instead of `()`. Out-of-tree session adapters must
  return that count.
- **Installer served from the download host only.** `install.sh` is signed by every release and
  served from `https://dl.oidc-exchange.iamstan.dev/install.sh` with its
  `install.sh.sigstore.bundle`. It no longer falls back to the GitHub API or GitHub Releases: if
  the download host is unreachable, the install fails.

## 0.5.1

- Release pipeline fix only: `publish-latest` treats a `403` on a missing `latest.json` as
  absent when this version's `SHA256SUMS` is readable from the same host. No runtime changes.

## 0.5.0

### Behaviour changes

- **Python 3.11 or later.** Python 3.10 is no longer supported; wheels are `cp311-abi3`.
- **Signed binaries on a download host.** Release binaries are published to
  `https://dl.oidc-exchange.iamstan.dev` with a Sigstore bundle per artifact and `SHA256SUMS`.
  `install.sh` downloads from there and verifies the checksum, then the signature when `cosign`
  is installed.

### Features

- **List a user's sessions.** `GET /internal/users/{id}/sessions` returns the user's live
  sessions (newest first, at most 50) as opaque `SessionSummary` entries.
- **Session location.** Sessions carry an optional `location` (`city`, `region`, `country`)
  supplied by the caller of the exchange flow and carried forward by rotation. The HTTP server
  fills it from operator-named request headers under the new `[session.location]` section
  (off by default; trusted-proxy gated). `ip_header` may also supply the client address,
  recorded as `reported` (trusted-proxy peer, throttle-eligible) or `asserted`
  (`trust_headers_from_any_peer`, never throttled). `ip_address_source` gains `reported`.
- **Storage.** SQLite and PostgreSQL add a nullable `sessions.location` column via an idempotent
  `ALTER TABLE`; DynamoDB, LMDB and Valkey store it inside the session record. Existing rows read
  back with no location. `SessionRepository` gains `list_live_sessions`.

## 0.4.0

0.4.0 closes the code-side divergences found by the post-0.3.0 conformance audit of the
canonical specs against the implementation. The fixes are small but several change
observable behaviour — read **Behaviour changes** before upgrading.

### Behaviour changes

- **Explicit `false`/`0`/`""` configuration values are now honoured.** A defaults-merge bug
  silently discarded falsy overrides before they reached the resolver, so
  `token.refresh_rotation = false`, a zero rate-limit budget (which disables that scope),
  and `rate_limit.enabled = false` were quietly reverted to their defaults. The merge now
  operates on raw values before deserialization, so an explicitly-set falsy value survives.
  Deployments that set any of these and relied on the (broken) default behaviour will now
  see the value they actually wrote.
- **The Apple provider is reachable from configuration.** `providers.<id>.adapter = "apple"`
  now resolves and boots; previously the value was rejected at config load and the adapter
  was unreachable. Adapter selection is a closed domain (`oidc`, `apple`); an unknown value
  still fails closed at startup.
- **Refresh-flow security outcomes use the mandatory audit channel.** Refresh success,
  session suspension, and refresh-token reuse now emit through the mandatory channel governed
  by `audit.durability`, matching the token-exchange and revocation flows — a raised
  `audit.emit_threshold` can no longer drop a token-theft (`RefreshTokenReuse`) alarm. The
  Debug-level pre-emption `ValidationFailed` refusals remain on the best-effort channel by
  design. Under the committed defaults (`durability = "observe"`), a reuse-alarm sink failure
  now records degradation feeding `/health` rather than failing the request.
- **`/nonce` is rate-limited.** The nonce endpoint — unauthenticated and state-writing — now
  sits behind the same per-IP throttle as `/token` and `/revoke`.
- **Core-flow audit events record true client-address provenance.** The token, refresh, and
  revoke flows now carry the middleware-resolved `ClientAddr` (peer/forwarded/unknown)
  instead of recording every address as `asserted`.

### Other changes

- The published `schemas/datamodel.schema.json` was brought back in step with the code
  (the full audit `event_type` and failure-reason vocabularies, and the optional `operator`
  attribution), guarded by a mirror test.
- The `prometheus` telemetry exporter — accepted by configuration but not yet wired — now
  emits an accurate "accepted, not yet exported" warning with defined fallback instead of the
  misleading "unknown exporter" message.
- Release-pipeline reliability fixes carried since 0.3.0: corepack shims enabled in the npm
  validation/build/publish jobs, the last invalid pnpm-11 `exec --offline` removed, and
  `arethetypeswrong` bumped to 0.18.5 to fix a tarball-parse crash in package validation.

Deferred: the canonical specification pages and `canonical-types.schema.json` are updated by
the merge plan of the change spec that drove this release; that documentation pass, together
with the admin-plane and parity-appendix reconciliations the audit also identified, lands
separately.

## 0.3.0

0.3.0 is a security-hardening release: fourteen change specs landed since 0.2.0, tightening
the token endpoint, session lifecycle, configuration, admin plane, outbound HTTP, telemetry,
and the release pipeline itself. Several defaults are now fail-closed — read **Breaking
changes** before upgrading.

### Breaking changes

- **`server.role` defaults to `exchange`.** Earlier releases defaulted to `all`, which
  served the internal admin API on the same process as the public `/token` endpoint the
  moment `internal_api.enabled = true` was set. Deployments that relied on the implicit
  `all` must now set it explicitly; prefer running a separate `role = "admin"` process
  reachable only from an operator network. See `docs/guides/configuration.md` → Upgrading.
- **`role = "all"` binds two listeners.** The admin plane now serves on its own socket
  (`internal_api.host`/`port`, default `127.0.0.1:8081`) and is never merged into the
  public router. Single-plane runtimes (Lambda, embedded FFI) serve the public plane under
  `all` and log the unmounted internal routes.
- **Internal API authentication is named and bounded.** `internal_api.auth_methods` must
  list the enabled mechanisms (`shared_secret`, `operator_token`, `mtls`; the singular
  `auth_method` key still reads as a one-element list). An enabled shared secret must be at
  least 32 bytes. Failed operator authentications are audited and throttled per peer
  address with a lockout window.
- **Configuration is typed and fail-closed.** Every security-relevant field resolves into a
  closed domain at load; an invalid value aborts startup instead of being absorbed. KMS
  `key_manager.kms.algorithm` takes JWS names (`ES256`, `RS256`, …), not AWS
  `SigningAlgorithmSpec` names. `${VAR}` placeholders resolve (and fail closed on unset
  variables) on every entry point — server, Lambda, and FFI — and the new
  `oidc-exchange config check` subcommand validates a deployment file without side effects.
- **`grant_type` strictly binds `/token` parameters.** Each grant accepts a closed
  parameter set; parameters from another flow are rejected rather than ignored.
- **The direct ID-token grant ships disabled.** It now sits behind `[grants] id_token` and,
  when enabled, requires a server-issued nonce, is single-use, and enforces `azp`/`at_hash`
  binding.
- **Refresh tokens rotate on redemption.** Every refresh issues a replacement token and
  retires the presented one (10 s default grace, at most 60 s). Reuse of a retired token outside
  its grace window is treated as credential theft: the whole session family is revoked and a
  `RefreshTokenReuse` security event is recorded. The access-token `sid` claim now carries
  the session family id, and `/revoke` with an access token revokes exactly that family
  after full claim validation.
- **Node:** `handleRequest` now returns a `Promise`; callers must `await` it. Requests use
  separate `rawPath` and `query` fields and ordered header entries. `handleRequestSync`
  remains deprecated for one major cycle.
- **Python:** direct callers now pass `raw_path` and `query` separately and use ordered
  `(name, value)` header pairs. ASGI/WSGI applications migrate automatically and enforce
  the published 2 MiB body cap before buffering.
- **Lambda:** base-path handling moved from event adapters into the Rust normaliser. API
  Gateway and ALB adapters preserve the rawest event representation available, and sibling
  paths such as `/authorize` are no longer stripped as `/auth` children.

### Security hardening

- **Mandatory security-audit channel.** Authentication outcomes, registration denials,
  throttle lockouts, session revocations, and admin mutations emit through a channel that
  bypasses the emit threshold, with a closed failure-reason vocabulary and client-address
  provenance (`peer`/`forwarded`/`asserted`/`unknown`). `audit.durability = "enforce"`
  fails the request when the mandatory record cannot be written; `X-Forwarded-For` is
  honoured only from `server.trusted_proxies`.
- **Public-route rate limiting.** Per-address, per-failed-address, per-subject, and
  per-provider fixed-window budgets, a shared concurrency bound, and an access log guard
  every public route.
- **Secrets are unprintable by type.** Refresh-token hashes, client secrets, shared
  secrets, and upstream response bodies move through a `Secret<T>` newtype that cannot be
  formatted; spans and errors carry redacted, bounded excerpts only, backed by
  structural-leak and runtime-leak regression corpora.
- **One outbound HTTP boundary.** Every provider request (discovery, JWKS, token exchange,
  revocation) goes through a shared transport: status inspected before any body is read,
  success bodies fail at a 64 KiB ceiling, failure bodies truncate through a redacting
  diagnostic path. JWKS keys resolve through a purpose-filtered `VerificationKeySet` (key
  `use`/`key_ops`/`alg` eligibility decided in one place), and discovery endpoints are
  pinned to a declared per-provider `endpoint_origins` set (warning mode this release).
- **Attributed admin plane.** Every `/internal/*` mutation records the authenticated
  operator principal (`operator_token` and `mtls` name the operator; the shared-secret
  compatibility mechanism records the reserved `unattributed` identity). Admin reads are
  cursor-paginated and bounded.
- **Admin console session integrity.** The admin UI verifies its session JWT against the
  service JWKS via discovery (issuer, audience, expiry, signature) and fails closed,
  instead of trusting a decoded payload.
- **Hardened release pipeline.** Release jobs run least-privilege with pinned actions and
  frozen lockfiles; binaries and images carry GitHub build provenance attestations; npm and
  PyPI publish via OIDC trusted publishing (no stored tokens); a three-graph
  (Cargo/pnpm/Python) advisory gate and a signing-path dependency policy block releases;
  `install.sh` verifies checksums fail-closed and authenticates provenance with
  `gh attestation` when available.

### Other changes

- The canonical specs under `.specs/` were brought up to date with all shipped behavior,
  indexed, and a reference-deployment security baseline plan was filed for the next cycle.
- pnpm dependencies are exact-pinned with a minimum release age; the Python binding moved
  to pyo3 0.29.

Deprecated synchronous entry points are intentionally retained in 0.3 and scheduled for
removal in the following major release cycle; removal is deferred from this change.
