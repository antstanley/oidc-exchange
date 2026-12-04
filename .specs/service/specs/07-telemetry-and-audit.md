# Telemetry and Audit

**Status:** Implemented · **Date:** 2026-12-04 · **Owner:** Ant Stanley · **Scope:** crates/server/src/telemetry.rs, crates/core audit

Two independent observability systems with different purposes.

| | Telemetry | Audit |
|---|---|---|
| Purpose | operational monitoring | compliance / security record |
| Data | tracing spans / structured logs | `AuditEvent`s with syslog severity |
| Failure mode | best-effort, never blocks | mandatory channel per `audit.durability`; best-effort per configured threshold |
| Backend | tracing subscriber (JSON) → log pipeline | stdout / SQS / noop adapters |

## Telemetry (`telemetry::init_telemetry`)

Instrumentation uses the `tracing` ecosystem: `crates/core` and the adapters emit spans and
events with no OTEL awareness; only entry points install the subscriber. The server binary
installs it at startup, before any other work; the FFI core installs the same subscriber
during `OidcExchange` construction, after config resolution and before any adapter is built,
so both runtimes capture all subsequent spans. `init_telemetry` is idempotent and
host-respecting: it installs through `try_init`, so an already-set global dispatcher — a
second embedded instance, or a host application that installed its own subscriber — is
retained rather than fought over, and the call reports success without installing (skipping
the exporter fallback warning, which describes only a subscriber the call itself installed).

Current behaviour by `[telemetry].exporter`:

- `none` / `stdout` → a `tracing_subscriber` JSON formatter (structured logs to stdout).
- `otlp` / `xray` → accepted, but currently emit a warning and **fall back to the JSON
  formatter**; the OTLP/X-Ray exporters and the tower OTEL HTTP-span layer are not yet wired.

The env filter honours `RUST_LOG`, defaulting to `info`. In Lambda these JSON lines are
captured by CloudWatch Logs; in containers by the log driver; in embedded deployments (the
Node, Python, and Lambda bindings over `crates/ffi`) they appear on the host process's
stdout — which is what makes the 500 error mapping's internal diagnostic and the FFI
panic-boundary record operator-visible there.

## Telemetry hygiene

Two rules bound what the observability plane may carry, and both are enforced by types rather
than by convention.

**Credential-derived values cannot be formatted.** `Secret<T>` (`crates/core/src/secret.rs`)
implements no `Debug`, no `Display`, and no `ToString`. `tracing` records a span field through
one of those traits, so a `Secret<T>` reaching `tracing::info!(?x)`, `%x`, `format!`, or
`#[instrument]`'s default argument capture is a compile error. The values it wraps are the
session refresh-token hash, the raw refresh token at issuance, the three configured secrets
(`user_sync.webhook.secret`, `internal_api.shared_secret`, `providers.<name>.client_secret`),
Apple's generated client assertion, every upstream response body read at a provider
boundary, the raw OAuth 2.1 authorization code at `/approve`, the `code_verifier` at `/token`,
the browser-binding consent `tx_nonce` and `/approve`/`/deny` `nonce` body value, and the stored
OAuth 2.1 digests `code_hash`, `nonce_hash`, `upstream_state_hash`, and `upstream_nonce_hash`. `expose()` unwraps deliberately and is legible in review; the type prevents accident,
not intent.

**A client-facing description is a different value from an internal diagnostic.**
`Error::client_description()` is the only string that crosses the public HTTP boundary; the full
`Display` is logged under the request span. See
[04-http-api.md](04-http-api.md) → Error mapping.

Adapter instrumentation states its argument capture explicitly: every `#[instrument]` on a
session-repository method names each argument in `skip(...)`, and re-projects only
non-sensitive values into `fields(...)`. Declaring a bare field name (`fields(token_hash)`)
keeps the log schema stable — the name appears, the value never does — but is treated as a
schema aid, not as the control; the control is the type.

**CIMD response bodies never enter logs, spans, or errors.** Fetched Client ID Metadata Document bodies are untrusted external bytes and are discarded immediately after bounded JSON deserialisation. Neither tracing events, domain `Error` display strings, nor `AuditEvent.detail` may carry raw response body bytes or excerpts; operational warnings for CIMD refusals record only the bounded `client_id` (or host), the `CimdRejectionReason`, and safe numeric or status metadata. Resolved IP addresses are likewise kept out of `Error` strings and `AuditEvent.detail`; they may appear only in `debug`-level tracing from `SsrfSafeDnsResolver`.

## Audit

Audit has two channels. The **mandatory** channel carries `SecurityEvent`s
([01-domain-model.md](01-domain-model.md)) through `AppService::emit_security_event`. No
configured threshold filters it: sink failures are governed by `audit.durability` —
`enforce` fails the operation and `observe` records degradation while allowing it. The
**best-effort** channel is `emit_audit`, retaining `emit_threshold` and
`blocking_threshold` for operational events. Shipped flows emit their security outcomes on
the mandatory channel. The best-effort channel is not embedder-only: the exchange flow
records its infrastructure store fault there as an operational `StoreError` event at
`Error` severity — an operational record of a 5xx condition, deliberately not a
`SecurityEvent` ([03-service-flows.md](03-service-flows.md)).
The internal session-management routes emit on the mandatory channel with the operator principal
stamped. `DELETE /internal/users/{id}/sessions/{sessionId}` emits `SessionRevoked` for the subject
user id with `detail.session_id`; `DELETE /internal/users/{id}/sessions` emits `AllSessionsRevoked`
with `detail.sessions_revoked` (and `detail.session_kind` when filtered by the optional
`session_kind` query parameter); `PATCH /internal/users/{id}/sessions/{sessionId}/scopes` emits
`SessionScopesNarrowed` (`Notice`) for the subject user id with `detail.session_id`,
`detail.audience`, optional `detail.client_id`, `detail.previous_scopes`, `detail.new_scopes`, and
`detail.removed_scopes`. None of those `detail` maps ever holds a token, hash, or family id.
A session whose authorization code has not been redeemed is revoked or narrowed with the same events:
`SessionRevoked` when its code is cancelled, one more in `detail.sessions_revoked` of a bulk
revocation, and `SessionScopesNarrowed` when the scopes of its code are narrowed. A client that then
presents the cancelled code causes an ordinary `AuthenticationFailed`, not `OauthCodeReplayDetected`.
Suspending or deleting a user revokes sessions and cancels codes without an event for either; the
events are `UserSuspended` and `UserDeleted`. If one of these steps fails, that event is not emitted.
Revoking the sessions afterwards emits `AllSessionsRevoked`, also for a deleted user.
An approval that is refused because the user is
suspended emits `PrincipalSuspended`, as a refused sign-in does, and no `OauthConsentApproved`.
A `/token` sign-in that is overtaken by a suspension emits the same event and no `TokenExchange`. One
that is overtaken by a deletion emits `RegistrationDenied`, naming the deleted user.
With `token.refresh_rotation = false`, a refresh that is overtaken by the end of its session, a
suspension or a deletion emits what a later one emits, and no `TokenRefresh`: `ValidationFailed`
(debug) if the session is gone, otherwise `PrincipalSuspended`.
CIMD fetch and validation refusals emit `SecurityEvent::CimdFetchRejected { reason }` (`AuditEventType::CimdFetchRejected`, `AuditSeverity::Warning`, `AuditOutcome::Failure(AuditFailure::CimdFetchRejected)`) on the mandatory channel with `detail.reason` carrying the fixed `CimdRejectionReason` value and `detail.client_id` carrying the sanitised, 256-character-bounded `client_id`. Response bodies and resolved internal IP addresses are never written to `detail`. As with `ThrottleExceeded`, an enforce-mode audit-sink failure is recorded through the durability contract without replacing the terminal `400 invalid_client` response or allowing the blocked client.

The OAuth 2.1 flows emit five mandatory-channel security events (`audit.durability`-governed, never threshold-filtered):

| Event type | Severity | Actor | Operator | `detail` keys |
|---|---|---|---|---|
| `oauth_authorize_started` | `info` | `None` | `None` | `client_id`, `audience`, `scopes` |
| `oauth_consent_approved` | `notice` | `Some(user_id)` | stamped | `client_id`, `audience`, `scopes`, `session_id` |
| `oauth_consent_denied` | `notice` | `Some(user_id)` | stamped | `client_id`, `audience`, `scopes`, `error` |
| `oauth_code_exchanged` | `info` | `Some(user_id)` | `None` | `client_id`, `audience`, `scopes`, `session_id` |
| `oauth_code_replay_detected` | `warning` | `Some(user_id)` | `None` | `client_id`, `audience`, `scopes`, `session_id`, `sessions_revoked` |

`session_id` is always the opaque `ses_…` value (`session_id_for_family(&family_id)`). No OAuth 2.1 audit event ever carries an authorization code, code hash, PKCE verifier or challenge, consent nonce, nonce hash, upstream state, or refresh/access token.

Severity remains on both channels because sinks and SIEMs route and alert on it; on the
mandatory channel it never determines whether a security event exists.

Adapters: `stdout_audit` writes JSON lines with locked handles, and `Auto` routes
error-and-above to stderr; a write failure (e.g. EPIPE from a restarted log collector)
returns `AuditError` rather than panicking. `sqs_audit` sends one JSON message per event
with a `severity` attribute and detects FIFO queues from the `.fifo` suffix; on FIFO queues
it sets `message_group_id` to the event id — each event is its own group, so FIFO ordering
never serializes throughput — with the event's ULID as the deduplication id. `noop` drops
events. `stdout` is the committed default.

A single request can produce both a telemetry trace and an audit event; they correlate
through the request id but are otherwise independent.

## Relationship to the rest of the spec

- Audit event types and severities: [01-domain-model.md](01-domain-model.md).
- The blocking algorithm and which flows audit what: [03-service-flows.md](03-service-flows.md).
- Audit adapter configuration: [06-configuration.md](06-configuration.md).

## Assumptions and open questions

### Assumptions

- The log pipeline (CloudWatch, container log driver, etc.) ingests stdout/stderr JSON; the
  service does not ship logs itself.
- Audit and telemetry can be reasoned about separately because audit never depends on the
  telemetry exporter being healthy.

### Decisions

- *Tracing as the instrumentation API.* **Core and adapters use `tracing`, only the server
  bridges to exporters.** Keeps `crates/core` free of OTEL dependencies.
- *Audit fallback before durability handling.* **A failed audit emit is logged via tracing
  first.** The fallback is diagnostic evidence, while `audit.durability` governs the
  mandatory channel.
- *Stdout audit by default.* **The committed default uses stdout.** It requires no
  credentials or network and is collected by Lambda, container log drivers, and journald;
  `noop` remains available for tests and local development.

### Open questions

- OTLP and X-Ray exporters are configurable but not yet implemented (they fall back to JSON
  logging). Completing them — plus the tower OTEL request-span layer — is pending and belongs
  in a change spec.
