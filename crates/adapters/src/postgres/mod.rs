use std::collections::HashMap;
use std::future::Future;

use async_trait::async_trait;
use jiff_sqlx::ToSqlx;
use oidc_exchange_core::domain::{
    is_valid_family_id, AuthCodeConsumeResult, AuthTransaction, AuthTransactionState,
    AuthTxDecisionResult, AuthorizationCode, NewUser, RefreshResolution, RetiredRefreshToken,
    Session, SessionKind, User, UserPatch, UserStatus,
};
use oidc_exchange_core::time::Timestamp;
use serde_json::Value;
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Row};
use tracing::instrument;

use oidc_exchange_core::cursor::KeysetCursor;
use oidc_exchange_core::domain::{UserPage, MAX_ADMIN_PAGE_SIZE};
use oidc_exchange_core::error::{Error, Result};
use oidc_exchange_core::ports::{SessionRepository, UserRepository};
use oidc_exchange_core::secret::Secret;

pub const MIGRATIONS: &str = r#"
CREATE TABLE IF NOT EXISTS users (
    id              TEXT PRIMARY KEY,
    external_id     TEXT NOT NULL,
    provider        TEXT NOT NULL,
    email           TEXT,
    display_name    TEXT,
    metadata        JSONB NOT NULL DEFAULT '{}',
    claims          JSONB NOT NULL DEFAULT '{}',
    status          TEXT NOT NULL DEFAULT 'active',
    version         BIGINT NOT NULL DEFAULT 1,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- `CREATE TABLE IF NOT EXISTS` above only covers fresh databases; a `users` table that
-- predates the `version` column needs this explicit, idempotent step.
ALTER TABLE users ADD COLUMN IF NOT EXISTS version BIGINT NOT NULL DEFAULT 1;

-- `(external_id, provider)` is unique only among live (non-deleted) users: a soft-deleted
-- user must free its identity for re-registration. `CREATE UNIQUE INDEX IF NOT EXISTS`
-- cannot turn a pre-existing full index into a partial one, so a database that predates
-- this migration needs the index dropped and recreated with the `WHERE` predicate. Safe to
-- re-run on every startup since both statements are idempotent (`IF EXISTS` / `IF NOT EXISTS`).
DROP INDEX IF EXISTS idx_users_external_id_provider;
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_external_id_provider ON users (external_id, provider) WHERE status != 'deleted';

CREATE TABLE IF NOT EXISTS sessions (
    refresh_token_hash  TEXT PRIMARY KEY,
    user_id             TEXT NOT NULL REFERENCES users(id),
    family_id           TEXT,
    generation          BIGINT NOT NULL DEFAULT 0,
    provider            TEXT NOT NULL,
    expires_at          TIMESTAMPTZ NOT NULL,
    rotated_at          TIMESTAMPTZ,
    device_id           TEXT,
    user_agent          TEXT,
    ip_address          TEXT,
    location            JSONB,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    session_kind        TEXT NOT NULL DEFAULT 'first_party',
    audience            TEXT NOT NULL DEFAULT '',
    client_id           TEXT,
    client_name         TEXT,
    scopes              JSONB NOT NULL DEFAULT '[]'::jsonb
);

CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions (user_id);

-- `CREATE TABLE IF NOT EXISTS` above only covers fresh databases; a `sessions` table
-- that predates refresh-token rotation needs these explicit, idempotent steps. Legacy
-- rows keep NULL `family_id`/`rotated_at` and generation 0; the rotation flow deletes
-- such a row on first redemption without writing a retirement record.
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS family_id TEXT;
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS generation BIGINT NOT NULL DEFAULT 0;
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS rotated_at TIMESTAMPTZ;
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS location JSONB;

-- Multi-audience session binding. Legacy rows read back as a first-party session with
-- an empty stored audience (resolved in core to `[token].audience`), no client, and no
-- scopes.
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS session_kind TEXT NOT NULL DEFAULT 'first_party';
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS audience TEXT NOT NULL DEFAULT '';
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS client_id TEXT;
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS client_name TEXT;
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS scopes JSONB NOT NULL DEFAULT '[]'::jsonb;

CREATE TABLE IF NOT EXISTS retired_refresh_tokens (
    refresh_token_hash  TEXT PRIMARY KEY,
    family_id           TEXT NOT NULL,
    user_id             TEXT NOT NULL,
    successor_hash      TEXT NOT NULL,
    session_kind        TEXT NOT NULL DEFAULT 'first_party',
    retired_at          TIMESTAMPTZ NOT NULL,
    expires_at          TIMESTAMPTZ NOT NULL
);

-- A `retired_refresh_tokens` table that predates `session_kind`: older records are
-- first-party.
ALTER TABLE retired_refresh_tokens ADD COLUMN IF NOT EXISTS session_kind TEXT NOT NULL DEFAULT 'first_party';

CREATE INDEX IF NOT EXISTS idx_retired_family ON retired_refresh_tokens (family_id);
CREATE INDEX IF NOT EXISTS idx_retired_expires_at ON retired_refresh_tokens (expires_at);

-- Single-use records (nonces and assertion-replay markers): a presence-only digest key
-- plus an expiry. The `expires_at` index serves only the cleanup sweep — both claim
-- operations are keyed lookups that evaluate expiry themselves.
CREATE TABLE IF NOT EXISTS single_use (
    key         TEXT PRIMARY KEY,
    expires_at  TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_single_use_expires_at ON single_use (expires_at);

-- OAuth 2.1 authorization-server state. `oauth_auth_transactions` holds one in-flight
-- browser authorization keyed by `tx_id`, and `oauth_auth_codes` one single-use
-- authorization code keyed by its SHA-256 digest (never the raw code). Neither references
-- `users`: a transaction carries no user until consent, and both are short-lived. The two
-- expiry indexes serve only the cleanup sweep: every port operation is a keyed lookup that
-- evaluates expiry against the caller's clock itself.
CREATE TABLE IF NOT EXISTS oauth_auth_transactions (
    tx_id               TEXT PRIMARY KEY,
    state               TEXT NOT NULL,
    upstream_provider   TEXT NOT NULL,
    upstream_state_hash TEXT NOT NULL,
    upstream_nonce_hash TEXT NOT NULL,
    client_id           TEXT NOT NULL,
    client_name         TEXT NOT NULL,
    client_uri          TEXT,
    logo_uri            TEXT,
    redirect_uri        TEXT NOT NULL,
    code_challenge      TEXT NOT NULL,
    resource            TEXT NOT NULL,
    requested_scopes    JSONB NOT NULL DEFAULT '[]'::jsonb,
    client_state        TEXT,
    user_id             TEXT,
    email               TEXT,
    display_name        TEXT,
    nonce_hash          TEXT,
    created_at          TIMESTAMPTZ NOT NULL,
    expires_at          TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_oauth_auth_tx_expires_at ON oauth_auth_transactions (expires_at);

CREATE TABLE IF NOT EXISTS oauth_auth_codes (
    code_hash           TEXT PRIMARY KEY,
    family_id           TEXT NOT NULL,
    user_id             TEXT NOT NULL,
    client_id           TEXT NOT NULL,
    client_name         TEXT NOT NULL,
    redirect_uri        TEXT NOT NULL,
    resource            TEXT NOT NULL,
    scopes              JSONB NOT NULL DEFAULT '[]'::jsonb,
    code_challenge      TEXT NOT NULL,
    provider            TEXT NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL,
    expires_at          TIMESTAMPTZ NOT NULL,
    consumed_at         TIMESTAMPTZ,
    retain_until        TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_oauth_auth_codes_retain_until ON oauth_auth_codes (retain_until);
CREATE INDEX IF NOT EXISTS idx_oauth_auth_codes_user_id ON oauth_auth_codes (user_id);
"#;

pub struct PostgresRepository {
    pool: PgPool,
    /// How long a retirement record stays readable after its rotation:
    /// `retired_at + reuse_retention_secs`, capped per record at the family's
    /// absolute `expires_at` by [`RetiredRefreshToken::retention_deadline`].
    /// Resolved from `[token] refresh_reuse_retention` at bootstrap; injected
    /// here because the store, not the caller, stamps every record's deadline.
    reuse_retention_secs: u64,
}

impl PostgresRepository {
    pub fn new(pool: PgPool, reuse_retention_secs: u64) -> Self {
        assert!(
            reuse_retention_secs > 0,
            "reuse retention must be greater than zero"
        );
        Self {
            pool,
            reuse_retention_secs,
        }
    }

    fn store_err(e: impl std::fmt::Display) -> Error {
        Error::StoreError {
            detail: e.to_string(),
        }
    }
}

/// Postgres SQLSTATE for a unique-constraint violation (`unique_violation`), per
/// <https://www.postgresql.org/docs/current/errcodes-appendix.html>.
const PG_UNIQUE_VIOLATION_CODE: &str = "23505";

/// Maximum number of read-modify-write attempts `update_user` makes against its
/// version-conditional `UPDATE … WHERE id = $1 AND version = $2` before giving up: the
/// initial attempt plus retries triggered by a losing race (zero rows affected because a
/// concurrent writer already advanced the row's `version`). Bounds retries so a row whose
/// `version` keeps changing under relentless concurrent writes cannot loop unbounded — it
/// errors instead of looping forever or silently overwriting the other writer's change.
const UPDATE_MAX_ATTEMPTS: u32 = 5;

/// Drives `update_user`'s version-conditional read-modify-write. Calls `attempt` (1-indexed)
/// up to `UPDATE_MAX_ATTEMPTS` times; `attempt` performs one full read-patch-write cycle and
/// returns `Ok(Some(user))` on a successful, version-conditioned write, or `Ok(None)` when
/// the write affected zero rows because a concurrent writer already advanced the row's
/// `version` (retry against the fresh value). Returns `Error::Conflict` — not an unbounded
/// loop — once the budget is exhausted without a successful write.
async fn retry_on_version_conflict<F, Fut>(user_id: &str, mut attempt: F) -> Result<User>
where
    F: FnMut(u32) -> Fut,
    Fut: Future<Output = Result<Option<User>>>,
{
    for attempt_number in 1..=UPDATE_MAX_ATTEMPTS {
        if let Some(user) = attempt(attempt_number).await? {
            return Ok(user);
        }
    }

    Err(Error::Conflict {
        detail: format!(
            "update_user for {user_id} exhausted the retry budget \
             ({UPDATE_MAX_ATTEMPTS} attempts) racing concurrent version conflicts"
        ),
    })
}

/// True when `err` is a Postgres unique-constraint violation, decided by the driver's
/// structured SQLSTATE code (not a substring match on the error message) so callers can
/// distinguish "already registered" from any other insert failure.
fn is_unique_violation(err: &sqlx::Error) -> bool {
    err.as_database_error()
        .and_then(|db_err| db_err.code())
        .is_some_and(|code| code == PG_UNIQUE_VIOLATION_CODE)
}

/// Postgres SQLSTATE for a transaction that has to be repeated because another one changed
/// the same rows first (`serialization_failure`), per
/// <https://www.postgresql.org/docs/current/errcodes-appendix.html>.
const PG_SERIALIZATION_FAILURE_CODE: &str = "40001";

/// Postgres SQLSTATE for a transaction that Postgres aborted to break a deadlock
/// (`deadlock_detected`). Repeating it succeeds once the other transaction ends.
const PG_DEADLOCK_DETECTED_CODE: &str = "40P01";

/// Maximum number of times a revocation runs its transaction. Every attempt but the first
/// follows a refresh, or another delete, that reached one of the same rows first. After that
/// the revocation fails, so that it never reports a live session as revoked.
const REVOCATION_MAX_ATTEMPTS: u32 = 5;

/// Postgres SQLSTATE for a permission-denied DDL statement (`insufficient_privilege`), per
/// <https://www.postgresql.org/docs/current/errcodes-appendix.html>. A migration denied with
/// this code degrades to a warn-and-probe path (see [`create_pool`]) instead of failing
/// startup outright; every other migration failure still fails fast.
const INSUFFICIENT_PRIVILEGE_SQLSTATE: &str = "42501";

/// True when `code` — the structured SQLSTATE pulled off a failed migration's database error —
/// is the Postgres insufficient-privilege code. Kept pure and independent of `sqlx::Error` (a
/// bare `Option<&str>` in, `bool` out) so it is unit-testable without a live restricted-role
/// connection; `create_pool` is the only caller, passing
/// `err.as_database_error().and_then(|e| e.code())`.
fn is_insufficient_privilege_code(code: Option<&str>) -> bool {
    code == Some(INSUFFICIENT_PRIVILEGE_SQLSTATE)
}

/// The multi-audience `(table, column)` pairs [`MIGRATIONS`] adds and the
/// [`migration_invariants_hold`] probe requires: without them every session
/// read and write in this module fails, so a schema missing any of them must
/// not be accepted on the degraded `42501` path.
const MULTI_AUDIENCE_COLUMNS: [(&str, &str); 6] = [
    ("sessions", "session_kind"),
    ("sessions", "audience"),
    ("sessions", "client_id"),
    ("sessions", "client_name"),
    ("sessions", "scopes"),
    ("retired_refresh_tokens", "session_kind"),
];

/// Builds the Postgres connection pool and, unless `run_migrations` is `false`, executes the
/// adapter's idempotent [`MIGRATIONS`] DDL before returning — mirroring the SQLite adapter's
/// `create_pool`. `MIGRATIONS` is a multi-statement block, which Postgres refuses to accept as
/// a single prepared statement, so migrations run via `sqlx::raw_sql`'s simple-query protocol
/// rather than `sqlx::query`. With `run_migrations = false`, `create_pool` only connects —
/// for locked-down deployments where the app role has no DDL rights and migrations are applied
/// out-of-band.
///
/// A migration failure whose database error carries [`INSUFFICIENT_PRIVILEGE_SQLSTATE`]
/// (`42501`, the role lacks DDL rights) degrades only after a probe proves the pre-provisioned
/// schema provides every invariant established by [`MIGRATIONS`]: the `users` and `sessions`
/// tables, the unique partial `idx_users_external_id_provider` index, `users.version`, the
/// multi-audience columns ([`MULTI_AUDIENCE_COLUMNS`]), and the OAuth 2.1
/// `oauth_auth_transactions` and `oauth_auth_codes` tables.
/// Every missing, malformed, or unreadable probe result returns the *original* migration error.
/// Every other migration error fails fast unchanged.
async fn migration_invariants_hold(pool: &PgPool) -> bool {
    const INVARIANT_PROBE: &str = "SELECT \
        to_regclass('users') IS NOT NULL AS users_exists, \
        to_regclass('sessions') IS NOT NULL AS sessions_exists, \
        to_regclass('oauth_auth_transactions') IS NOT NULL AS oauth_auth_transactions_exists, \
        to_regclass('oauth_auth_codes') IS NOT NULL AS oauth_auth_codes_exists, \
        EXISTS ( \
            SELECT 1 \
            FROM pg_index index_definition \
            INNER JOIN pg_class index_relation ON index_relation.oid = index_definition.indexrelid \
            WHERE index_relation.relname = 'idx_users_external_id_provider' \
              AND index_definition.indrelid = to_regclass('users') \
              AND index_definition.indisunique \
              AND index_definition.indpred IS NOT NULL \
        ) AS external_id_provider_index_valid, \
        EXISTS ( \
            SELECT 1 \
            FROM pg_attribute column_definition \
            WHERE column_definition.attrelid = to_regclass('users') \
              AND column_definition.attname = 'version' \
              AND column_definition.attnum > 0 \
              AND NOT column_definition.attisdropped \
        ) AS users_version_exists, \
        ( \
            SELECT count(*) \
            FROM unnest($1::text[], $2::text[]) AS required(table_name, column_name) \
            WHERE NOT EXISTS ( \
                SELECT 1 \
                FROM pg_attribute column_definition \
                WHERE column_definition.attrelid = to_regclass(required.table_name) \
                  AND column_definition.attname = required.column_name \
                  AND column_definition.attnum > 0 \
                  AND NOT column_definition.attisdropped \
            ) \
        ) AS missing_multi_audience_columns";

    let (tables, columns): (Vec<&str>, Vec<&str>) = MULTI_AUDIENCE_COLUMNS.iter().copied().unzip();
    let Ok(row) = sqlx::query(INVARIANT_PROBE)
        .bind(tables)
        .bind(columns)
        .fetch_one(pool)
        .await
    else {
        return false;
    };

    let Ok(users_exists) = row.try_get::<bool, _>("users_exists") else {
        return false;
    };
    let Ok(sessions_exists) = row.try_get::<bool, _>("sessions_exists") else {
        return false;
    };
    let Ok(oauth_auth_transactions_exists) =
        row.try_get::<bool, _>("oauth_auth_transactions_exists")
    else {
        return false;
    };
    let Ok(oauth_auth_codes_exists) = row.try_get::<bool, _>("oauth_auth_codes_exists") else {
        return false;
    };
    let Ok(external_id_provider_index_valid) =
        row.try_get::<bool, _>("external_id_provider_index_valid")
    else {
        return false;
    };
    let Ok(users_version_exists) = row.try_get::<bool, _>("users_version_exists") else {
        return false;
    };
    let Ok(missing_multi_audience_columns) =
        row.try_get::<i64, _>("missing_multi_audience_columns")
    else {
        return false;
    };

    users_exists
        && sessions_exists
        && oauth_auth_transactions_exists
        && oauth_auth_codes_exists
        && external_id_provider_index_valid
        && users_version_exists
        && missing_multi_audience_columns == 0
}

pub async fn create_pool(
    url: &str,
    max_connections: u32,
    run_migrations: bool,
) -> std::result::Result<PgPool, sqlx::Error> {
    let pool = PgPoolOptions::new()
        .max_connections(max_connections)
        .connect(url)
        .await?;

    if run_migrations {
        if let Err(err) = sqlx::raw_sql(MIGRATIONS).execute(&pool).await {
            let code = err.as_database_error().and_then(|db_err| db_err.code());
            if !is_insufficient_privilege_code(code.as_deref()) {
                return Err(err);
            }

            tracing::warn!(
                sqlstate = INSUFFICIENT_PRIVILEGE_SQLSTATE,
                "postgres migration denied (insufficient privilege); probing pre-provisioned \
                 schema invariants"
            );

            if !migration_invariants_hold(&pool).await {
                // Return the original migration error, not a probe-derived one: the denied
                // DDL is why startup is failing, and a failed or inconclusive probe must not
                // mask that.
                return Err(err);
            }

            tracing::warn!(
                "proceeding despite denied migration DDL: required schema invariants hold"
            );
        }
    }

    Ok(pool)
}

fn status_to_str(status: &UserStatus) -> &'static str {
    match status {
        UserStatus::Active => "active",
        UserStatus::Suspended => "suspended",
        UserStatus::Deleted => "deleted",
    }
}

fn str_to_status(s: &str) -> Result<UserStatus> {
    match s {
        "active" => Ok(UserStatus::Active),
        "suspended" => Ok(UserStatus::Suspended),
        "deleted" => Ok(UserStatus::Deleted),
        other => Err(Error::StoreError {
            detail: format!("unknown user status: {other}"),
        }),
    }
}

fn row_to_user(row: &sqlx::postgres::PgRow) -> Result<User> {
    Ok(User {
        id: row.try_get("id").map_err(PostgresRepository::store_err)?,
        external_id: row
            .try_get("external_id")
            .map_err(PostgresRepository::store_err)?,
        provider: row
            .try_get("provider")
            .map_err(PostgresRepository::store_err)?,
        email: row
            .try_get("email")
            .map_err(PostgresRepository::store_err)?,
        display_name: row
            .try_get("display_name")
            .map_err(PostgresRepository::store_err)?,
        metadata: serde_json::from_value(
            row.try_get::<Value, _>("metadata")
                .map_err(PostgresRepository::store_err)?,
        )
        .map_err(PostgresRepository::store_err)?,
        claims: serde_json::from_value(
            row.try_get::<Value, _>("claims")
                .map_err(PostgresRepository::store_err)?,
        )
        .map_err(PostgresRepository::store_err)?,
        status: str_to_status(
            row.try_get::<&str, _>("status")
                .map_err(PostgresRepository::store_err)?,
        )?,
        version: row
            .try_get::<i64, _>("version")
            .map_err(PostgresRepository::store_err)? as u64,
        created_at: row
            .try_get::<jiff_sqlx::Timestamp, _>("created_at")
            .map_err(PostgresRepository::store_err)?
            .to_jiff(),
        updated_at: row
            .try_get::<jiff_sqlx::Timestamp, _>("updated_at")
            .map_err(PostgresRepository::store_err)?
            .to_jiff(),
    })
}

fn row_to_session(row: &sqlx::postgres::PgRow) -> Result<Session> {
    // A row written before rotation shipped has a NULL family_id (the columns
    // are added nullable by MIGRATIONS). The domain type requires the field,
    // so the sentinel is an *empty string* — deliberately not a well-formed
    // `fam_` id, so downstream family operations visibly fail rather than
    // silently matching a family that does not exist. The rotation flow
    // deletes such legacy rows on first redemption without writing a
    // retirement record.
    let family_id: Option<String> = row
        .try_get("family_id")
        .map_err(PostgresRepository::store_err)?;
    let rotated_at: Option<Timestamp> = row
        .try_get::<Option<jiff_sqlx::Timestamp>, _>("rotated_at")
        .map_err(PostgresRepository::store_err)?
        .map(jiff_sqlx::Timestamp::to_jiff);

    Ok(Session {
        user_id: row
            .try_get("user_id")
            .map_err(PostgresRepository::store_err)?,
        refresh_token_hash: Secret::new(
            row.try_get("refresh_token_hash")
                .map_err(PostgresRepository::store_err)?,
        ),
        family_id: family_id.unwrap_or_default(),
        generation: row
            .try_get::<i64, _>("generation")
            .map_err(PostgresRepository::store_err)? as u32,
        provider: row
            .try_get("provider")
            .map_err(PostgresRepository::store_err)?,
        expires_at: row
            .try_get::<jiff_sqlx::Timestamp, _>("expires_at")
            .map_err(PostgresRepository::store_err)?
            .to_jiff(),
        rotated_at,
        device_id: row
            .try_get("device_id")
            .map_err(PostgresRepository::store_err)?,
        user_agent: row
            .try_get("user_agent")
            .map_err(PostgresRepository::store_err)?,
        ip_address: row
            .try_get("ip_address")
            .map_err(PostgresRepository::store_err)?,
        location: row
            .try_get::<Option<Value>, _>("location")
            .map_err(PostgresRepository::store_err)?
            .map(serde_json::from_value)
            .transpose()
            .map_err(PostgresRepository::store_err)?,
        created_at: row
            .try_get::<jiff_sqlx::Timestamp, _>("created_at")
            .map_err(PostgresRepository::store_err)?
            .to_jiff(),
        session_kind: decode_session_kind(
            row.try_get::<&str, _>("session_kind")
                .map_err(PostgresRepository::store_err)?,
        )?,
        audience: row
            .try_get("audience")
            .map_err(PostgresRepository::store_err)?,
        client_id: row
            .try_get("client_id")
            .map_err(PostgresRepository::store_err)?,
        client_name: row
            .try_get("client_name")
            .map_err(PostgresRepository::store_err)?,
        scopes: serde_json::from_value(
            row.try_get::<Value, _>("scopes")
                .map_err(PostgresRepository::store_err)?,
        )
        .map_err(|e| Error::StoreError {
            detail: format!("failed to parse session scopes: {e}"),
        })?,
    })
}

/// Parse a stored `session_kind`. The column is `NOT NULL DEFAULT
/// 'first_party'`, so an unrecognized spelling is corruption, not absence.
fn decode_session_kind(value: &str) -> Result<SessionKind> {
    SessionKind::parse(value).ok_or_else(|| Error::StoreError {
        detail: format!("unknown session_kind: {value:?}"),
    })
}

/// Encode `scopes` as a `jsonb` array of strings. `jsonb` equality is
/// element-wise and order-sensitive, which is exactly the port's equality for
/// the canonical (deduplicated, sorted) scope lists.
fn scopes_to_jsonb(scopes: &[String]) -> Value {
    Value::Array(scopes.iter().cloned().map(Value::String).collect())
}

/// Read one column, surfacing a missing or mistyped column as a store error.
fn pg_column<'r, T>(row: &'r sqlx::postgres::PgRow, column: &str) -> Result<T>
where
    T: sqlx::Decode<'r, sqlx::Postgres> + sqlx::Type<sqlx::Postgres>,
{
    row.try_get(column).map_err(|e| Error::StoreError {
        detail: format!("failed to read {column}: {e}"),
    })
}

/// Parse a stored OAuth 2.1 `JSONB` scope list; anything but an array of
/// strings is corruption.
fn decode_scope_list(row: &sqlx::postgres::PgRow, column: &str) -> Result<Vec<String>> {
    serde_json::from_value(pg_column::<Value>(row, column)?).map_err(|e| Error::StoreError {
        detail: format!("failed to parse {column}: {e}"),
    })
}

/// Decode one `oauth_auth_transactions` row. Every malformed value — an
/// unknown `state`, non-array scopes, a missing or mistyped column — is
/// corruption and surfaces as `Error::StoreError`.
fn row_to_auth_transaction(row: &sqlx::postgres::PgRow) -> Result<AuthTransaction> {
    let state: String = pg_column(row, "state")?;
    let state = AuthTransactionState::parse(&state).ok_or_else(|| Error::StoreError {
        detail: format!("unknown auth transaction state: {state:?}"),
    })?;
    Ok(AuthTransaction {
        tx_id: pg_column(row, "tx_id")?,
        state,
        upstream_provider: pg_column(row, "upstream_provider")?,
        upstream_state_hash: Secret::new(pg_column(row, "upstream_state_hash")?),
        upstream_nonce_hash: Secret::new(pg_column(row, "upstream_nonce_hash")?),
        client_id: pg_column(row, "client_id")?,
        client_name: pg_column(row, "client_name")?,
        client_uri: pg_column(row, "client_uri")?,
        logo_uri: pg_column(row, "logo_uri")?,
        redirect_uri: pg_column(row, "redirect_uri")?,
        code_challenge: pg_column(row, "code_challenge")?,
        resource: pg_column(row, "resource")?,
        requested_scopes: decode_scope_list(row, "requested_scopes")?,
        client_state: pg_column(row, "client_state")?,
        user_id: pg_column(row, "user_id")?,
        email: pg_column(row, "email")?,
        display_name: pg_column(row, "display_name")?,
        nonce_hash: pg_column::<Option<String>>(row, "nonce_hash")?.map(Secret::new),
        created_at: pg_column::<jiff_sqlx::Timestamp>(row, "created_at")?.to_jiff(),
        expires_at: pg_column::<jiff_sqlx::Timestamp>(row, "expires_at")?.to_jiff(),
    })
}

/// Decode one `oauth_auth_codes` row, with the same corruption rules as
/// [`row_to_auth_transaction`].
fn row_to_auth_code(row: &sqlx::postgres::PgRow) -> Result<AuthorizationCode> {
    Ok(AuthorizationCode {
        code_hash: Secret::new(pg_column(row, "code_hash")?),
        family_id: pg_column(row, "family_id")?,
        user_id: pg_column(row, "user_id")?,
        client_id: pg_column(row, "client_id")?,
        client_name: pg_column(row, "client_name")?,
        redirect_uri: pg_column(row, "redirect_uri")?,
        resource: pg_column(row, "resource")?,
        scopes: decode_scope_list(row, "scopes")?,
        code_challenge: pg_column(row, "code_challenge")?,
        provider: pg_column(row, "provider")?,
        created_at: pg_column::<jiff_sqlx::Timestamp>(row, "created_at")?.to_jiff(),
        expires_at: pg_column::<jiff_sqlx::Timestamp>(row, "expires_at")?.to_jiff(),
        consumed_at: pg_column::<Option<jiff_sqlx::Timestamp>>(row, "consumed_at")?
            .map(jiff_sqlx::Timestamp::to_jiff),
        retain_until: pg_column::<jiff_sqlx::Timestamp>(row, "retain_until")?.to_jiff(),
    })
}

/// Inside an open consent-decision transaction, lock the `AwaitingConsent`,
/// unexpired row for `tx_id` (`SELECT … FOR UPDATE`) and check its
/// `nonce_hash` in constant time (`Secret<String>`'s `PartialEq`).
///
/// The row lock serializes concurrent decisions on one transaction: a loser
/// blocks until the winner commits, then re-evaluates the `WHERE` against the
/// deleted row and matches nothing (READ COMMITTED). Returns the locked
/// transaction, or `Err(refusal)` — the outcome to return after rolling back,
/// which leaves the row untouched.
async fn lock_consent_transaction(
    conn: &mut sqlx::PgConnection,
    tx_id: &str,
    nonce_hash: &Secret<String>,
    now: Timestamp,
) -> Result<std::result::Result<AuthTransaction, AuthTxDecisionResult>> {
    let row = sqlx::query(
        "SELECT * FROM oauth_auth_transactions \
         WHERE tx_id = $1 AND state = $2 AND expires_at > $3 FOR UPDATE",
    )
    .bind(tx_id)
    .bind(AuthTransactionState::AwaitingConsent.as_str())
    .bind(now.to_sqlx())
    .fetch_optional(&mut *conn)
    .await
    .map_err(PostgresRepository::store_err)?;
    let Some(row) = row else {
        return Ok(Err(AuthTxDecisionResult::NotFoundOrExpired));
    };
    let tx = row_to_auth_transaction(&row)?;
    if tx.nonce_hash.as_ref() != Some(nonce_hash) {
        return Ok(Err(AuthTxDecisionResult::NonceMismatch));
    }
    Ok(Ok(tx))
}

fn row_to_retired(row: &sqlx::postgres::PgRow) -> Result<RetiredRefreshToken> {
    // Round-trip revalidation (store-read boundary): every column of a
    // retirement record is NOT NULL in the DDL, so a missing or mistyped
    // attribute is corruption, not absence, and must surface as a store error.
    Ok(RetiredRefreshToken {
        refresh_token_hash: row
            .try_get("refresh_token_hash")
            .map_err(PostgresRepository::store_err)?,
        family_id: row
            .try_get("family_id")
            .map_err(PostgresRepository::store_err)?,
        user_id: row
            .try_get("user_id")
            .map_err(PostgresRepository::store_err)?,
        successor_hash: row
            .try_get("successor_hash")
            .map_err(PostgresRepository::store_err)?,
        retired_at: row
            .try_get::<jiff_sqlx::Timestamp, _>("retired_at")
            .map_err(PostgresRepository::store_err)?
            .to_jiff(),
        expires_at: row
            .try_get::<jiff_sqlx::Timestamp, _>("expires_at")
            .map_err(PostgresRepository::store_err)?
            .to_jiff(),
        session_kind: decode_session_kind(
            row.try_get::<&str, _>("session_kind")
                .map_err(PostgresRepository::store_err)?,
        )?,
    })
}

/// Build the retirement record a winning rotation writes for `live`. The
/// successor inherits the family identity; the deadline is
/// `min(now + reuse_retention, family expires_at)` so no record outlives its
/// family. Legacy rows must never reach this helper — there is no prior
/// generation for them to be detected against.
fn retirement_record(
    live_hash: &str,
    live: &Session,
    replacement: &Session,
    reuse_retention_secs: u64,
    now: Timestamp,
) -> RetiredRefreshToken {
    assert!(
        live.refresh_token_hash.expose() == live_hash,
        "retirement record must name the presented hash"
    );
    assert!(
        is_valid_family_id(&live.family_id),
        "a legacy row must not produce a retirement record: {:?}",
        live.family_id
    );
    RetiredRefreshToken {
        refresh_token_hash: live_hash.to_string(),
        family_id: live.family_id.clone(),
        user_id: live.user_id.clone(),
        successor_hash: replacement.refresh_token_hash.expose().clone(),
        retired_at: now,
        expires_at: RetiredRefreshToken::retention_deadline(
            now,
            reuse_retention_secs,
            replacement.expires_at,
        ),
        session_kind: live.session_kind,
    }
}

/// Insert one session row on an existing transaction or the pool. Shared by
/// `store_refresh_token` and the winning arm of `rotate_refresh_token` so
/// both write paths bind identical columns.
///
/// `replace` selects the conflict behaviour: the store path is idempotent
/// (`ON CONFLICT DO UPDATE`, preserving its existing semantics), while
/// rotation inserts plainly so a replacement hash colliding with any existing
/// live row fails the transaction loudly instead of clobbering it.
async fn insert_session_tx<'e, E>(executor: E, session: &Session, replace: bool) -> Result<()>
where
    E: sqlx::PgExecutor<'e>,
{
    let location_json = session
        .location
        .as_ref()
        .map(serde_json::to_value)
        .transpose()
        .map_err(PostgresRepository::store_err)?;

    let conflict_clause = if replace {
        "ON CONFLICT (refresh_token_hash) DO UPDATE SET \
         user_id = EXCLUDED.user_id, family_id = EXCLUDED.family_id, \
         generation = EXCLUDED.generation, provider = EXCLUDED.provider, \
         expires_at = EXCLUDED.expires_at, rotated_at = EXCLUDED.rotated_at, \
         device_id = EXCLUDED.device_id, user_agent = EXCLUDED.user_agent, \
         ip_address = EXCLUDED.ip_address, created_at = EXCLUDED.created_at, \
         location = EXCLUDED.location, session_kind = EXCLUDED.session_kind, \
         audience = EXCLUDED.audience, client_id = EXCLUDED.client_id, \
         client_name = EXCLUDED.client_name, scopes = EXCLUDED.scopes"
    } else {
        ""
    };

    sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO sessions (refresh_token_hash, user_id, family_id, generation, provider, expires_at, rotated_at, device_id, user_agent, ip_address, created_at, location, \
         session_kind, audience, client_id, client_name, scopes) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17) {conflict_clause}"
    )))
    .bind(session.refresh_token_hash.expose())
    .bind(&session.user_id)
    .bind(&session.family_id)
    .bind(session.generation as i64)
    .bind(&session.provider)
    .bind(session.expires_at.to_sqlx())
    .bind(session.rotated_at.map(|t| t.to_sqlx()))
    .bind(&session.device_id)
    .bind(&session.user_agent)
    .bind(&session.ip_address)
    .bind(session.created_at.to_sqlx())
    .bind(location_json)
    .bind(session.session_kind.as_str())
    .bind(&session.audience)
    .bind(&session.client_id)
    .bind(&session.client_name)
    .bind(scopes_to_jsonb(&session.scopes))
    .execute(executor)
    .await
    .map_err(PostgresRepository::store_err)?;

    Ok(())
}

#[async_trait]
impl UserRepository for PostgresRepository {
    #[instrument(skip(self), fields(user_id))]
    async fn get_user_by_id(&self, user_id: &str) -> Result<Option<User>> {
        let row = sqlx::query("SELECT * FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(Self::store_err)?;

        match row {
            Some(ref r) => Ok(Some(row_to_user(r)?)),
            None => Ok(None),
        }
    }

    #[instrument(skip(self), fields(external_id, provider))]
    async fn get_user_by_external_id(
        &self,
        external_id: &str,
        provider: &str,
    ) -> Result<Option<User>> {
        // A soft-deleted user must never satisfy this lookup: deletion frees the
        // (provider, external_id) pair for re-registration (01-domain-model.md §Lifecycles).
        let row = sqlx::query(
            "SELECT * FROM users WHERE external_id = $1 AND provider = $2 AND status != 'deleted'",
        )
        .bind(external_id)
        .bind(provider)
        .fetch_optional(&self.pool)
        .await
        .map_err(Self::store_err)?;

        match row {
            Some(ref r) => Ok(Some(row_to_user(r)?)),
            None => Ok(None),
        }
    }

    #[instrument(skip(self, user), fields(external_id = %user.external_id, provider = %user.provider))]
    async fn create_user(&self, user: &NewUser) -> Result<User> {
        let now = Timestamp::now();
        let id = format!("usr_{}", ulid::Ulid::generate().to_string().to_lowercase());
        let metadata =
            serde_json::to_value(HashMap::<String, Value>::new()).map_err(Self::store_err)?;
        let claims =
            serde_json::to_value(HashMap::<String, Value>::new()).map_err(Self::store_err)?;
        let status = status_to_str(&UserStatus::Active);

        let row = sqlx::query(
            "INSERT INTO users (id, external_id, provider, email, display_name, metadata, claims, status, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
             RETURNING *",
        )
        .bind(&id)
        .bind(&user.external_id)
        .bind(&user.provider)
        .bind(&user.email)
        .bind(&user.display_name)
        .bind(&metadata)
        .bind(&claims)
        .bind(status)
        .bind(now.to_sqlx())
        .bind(now.to_sqlx())
        .fetch_one(&self.pool)
        .await
        .map_err(|e| {
            if is_unique_violation(&e) {
                Error::Conflict {
                    detail: format!(
                        "user already exists for external_id={} provider={}",
                        user.external_id, user.provider
                    ),
                }
            } else {
                Self::store_err(e)
            }
        })?;

        row_to_user(&row)
    }

    #[instrument(skip(self, patch), fields(user_id))]
    async fn update_user(&self, user_id: &str, patch: &UserPatch) -> Result<User> {
        retry_on_version_conflict(user_id, |attempt_number| async move {
            let mut user = self
                .get_user_by_id(user_id)
                .await?
                .ok_or_else(|| Error::StoreError {
                    detail: format!("user not found: {user_id}"),
                })?;
            let read_version = user.version as i64;

            if let Some(ref email) = patch.email {
                user.email = Some(email.clone());
            }
            if let Some(ref display_name) = patch.display_name {
                user.display_name = Some(display_name.clone());
            }
            if let Some(ref metadata) = patch.metadata {
                user.metadata = metadata.clone();
            }
            if let Some(ref claims) = patch.claims {
                user.claims = claims.clone();
            }
            if let Some(ref status) = patch.status {
                user.status = user.status.transition_to(status)?;
            }
            user.updated_at = Timestamp::now();

            let metadata_json = serde_json::to_value(&user.metadata).map_err(Self::store_err)?;
            let claims_json = serde_json::to_value(&user.claims).map_err(Self::store_err)?;
            let status_str = status_to_str(&user.status);

            // Version-conditional write: only the writer whose `read_version` still
            // matches the stored row wins, and it increments `version` in the same
            // statement. A concurrent writer that already bumped the row's version makes
            // this affect zero rows (`fetch_optional` returns `None`) instead of silently
            // clobbering the other writer's change.
            let row = sqlx::query(
                "UPDATE users SET email = $1, display_name = $2, metadata = $3, claims = $4, status = $5, updated_at = $6, version = version + 1
                 WHERE id = $7 AND version = $8
                 RETURNING *",
            )
            .bind(&user.email)
            .bind(&user.display_name)
            .bind(&metadata_json)
            .bind(&claims_json)
            .bind(status_str)
            .bind(user.updated_at.to_sqlx())
            .bind(user_id)
            .bind(read_version)
            .fetch_optional(&self.pool)
            .await
            .map_err(Self::store_err)?;

            match row {
                Some(row) => Ok(Some(row_to_user(&row)?)),
                None => {
                    tracing::debug!(
                        attempt = attempt_number,
                        max_attempts = UPDATE_MAX_ATTEMPTS,
                        "update_user version conflict, retrying"
                    );
                    Ok(None)
                }
            }
        })
        .await
    }

    #[instrument(skip(self), fields(user_id))]
    async fn delete_user(&self, user_id: &str) -> Result<()> {
        self.update_user(
            user_id,
            &UserPatch {
                email: None,
                display_name: None,
                metadata: None,
                claims: None,
                status: Some(UserStatus::Deleted),
            },
        )
        .await?;
        Ok(())
    }

    #[instrument(skip(self))]
    async fn count_by_status(&self) -> Result<HashMap<String, u64>> {
        let rows = sqlx::query("SELECT status, COUNT(*) as count FROM users GROUP BY status")
            .fetch_all(&self.pool)
            .await
            .map_err(Self::store_err)?;

        let mut counts = HashMap::new();
        for row in &rows {
            let status: String = row.try_get("status").map_err(Self::store_err)?;
            let count: i64 = row.try_get("count").map_err(Self::store_err)?;
            counts.insert(status, count as u64);
        }

        Ok(counts)
    }

    /// Keyset-paginated listing ordered `created_at DESC, id DESC`, resuming
    /// strictly after the decoded cursor's `(created_at, id)` position.
    ///
    /// Mirrors [`oidc_exchange_adapters::sqlite`]: the page size is pushed
    /// into Postgres as a hard `LIMIT` (plus one peek row so a non-null
    /// `next_cursor` is only emitted when a following row exists), and the
    /// composite key keeps the ordering total so adjacent pages neither
    /// duplicate nor skip rows on `created_at` ties.
    #[instrument(skip(self))]
    async fn list_users(&self, cursor: Option<&str>, limit: u32) -> Result<UserPage> {
        // Defense in depth alongside the core's clamp: this adapter is public
        // to any embedder that may not have passed the value through
        // `admin_list_users`, so the bound is re-asserted at the boundary.
        assert!(
            (1..=MAX_ADMIN_PAGE_SIZE).contains(&limit),
            "list_users limit must arrive pre-clamped within 1..={MAX_ADMIN_PAGE_SIZE}, got {limit}"
        );
        let resume_after = cursor.map(KeysetCursor::decode).transpose()?;

        let fetch_limit = i64::from(limit) + 1;
        let rows = match &resume_after {
            Some(position) => {
                // The cursor position binds as a typed timestamp, matching
                // the column's TIMESTAMPTZ type exactly as `create_user`
                // binds its clock values; binding the rendered string would
                // ask Postgres for a `timestamptz < text` operator, which
                // does not exist.
                sqlx::query(
                    "SELECT * FROM users \
                     WHERE (created_at < $1) OR (created_at = $1 AND id < $2) \
                     ORDER BY created_at DESC, id DESC LIMIT $3",
                )
                .bind(position.created_at.to_sqlx())
                .bind(&position.id)
                .bind(fetch_limit)
                .fetch_all(&self.pool)
                .await
                .map_err(Self::store_err)?
            }
            None => sqlx::query("SELECT * FROM users ORDER BY created_at DESC, id DESC LIMIT $1")
                .bind(fetch_limit)
                .fetch_all(&self.pool)
                .await
                .map_err(Self::store_err)?,
        };

        assert!(
            rows.len() <= fetch_limit as usize,
            "Postgres returned more rows than the pushed LIMIT of {fetch_limit}"
        );

        // The extra row proves more pages exist and is dropped from the page.
        let has_more = rows.len() > limit as usize;
        let page_rows = if has_more {
            &rows[..limit as usize]
        } else {
            &rows[..]
        };

        let mut users = Vec::with_capacity(page_rows.len());
        for row in page_rows {
            users.push(row_to_user(row)?);
        }

        let next_cursor = if has_more {
            let last = users.last().expect("a continued page is non-empty");
            Some(KeysetCursor::new(last.created_at, last.id.clone()).encode())
        } else {
            None
        };

        Ok(UserPage { users, next_cursor })
    }
}

#[async_trait]
impl SessionRepository for PostgresRepository {
    #[instrument(skip(self, session), fields(user_id = %session.user_id))]
    async fn store_refresh_token(&self, session: &Session) -> Result<()> {
        insert_session_tx(&self.pool, session, true).await
    }

    // The digest argument is skipped explicitly (not left to a name collision with the
    // schema field) so a parameter rename cannot silently re-expose the lookup key.
    #[instrument(skip(self, token_hash), fields(token_hash))]
    async fn get_session_by_refresh_token(
        &self,
        token_hash: &Secret<String>,
    ) -> Result<Option<Session>> {
        let row = sqlx::query("SELECT * FROM sessions WHERE refresh_token_hash = $1")
            .bind(token_hash.expose())
            .fetch_optional(&self.pool)
            .await
            .map_err(Self::store_err)?;

        match row {
            Some(ref r) => Ok(Some(row_to_session(r)?)),
            None => Ok(None),
        }
    }

    /// Classify `token_hash` against live generations first, then retained
    /// retirement records (SR1). Postgres's default READ COMMITTED isolation
    /// gives every query the latest committed snapshot, so each answer
    /// reflects the most recent write. A record past its retention deadline
    /// answers `Unknown` until the sweep physically deletes it — reuse
    /// detection must not fire on a window that has closed.
    #[instrument(skip(self, token_hash), fields(token_hash))]
    async fn resolve_refresh_token(&self, token_hash: &str) -> Result<RefreshResolution> {
        assert!(
            !token_hash.is_empty(),
            "resolve_refresh_token: token_hash must not be empty"
        );
        if let Some(session) = self
            .get_session_by_refresh_token(&Secret::new(token_hash.to_string()))
            .await?
        {
            return Ok(RefreshResolution::Live(session));
        }

        let Some(record) = self.get_retired_record(token_hash).await? else {
            return Ok(RefreshResolution::Unknown);
        };
        if record.expires_at <= Timestamp::now() {
            return Ok(RefreshResolution::Unknown);
        }

        match self
            .get_session_by_refresh_token(&Secret::new(record.successor_hash.clone()))
            .await?
        {
            Some(successor_live) => Ok(RefreshResolution::Superseded {
                live: successor_live,
                retired_at: record.retired_at,
            }),
            None => Ok(RefreshResolution::Retired {
                family_id: record.family_id,
                user_id: record.user_id,
                retired_at: record.retired_at,
            }),
        }
    }

    /// One `BEGIN … COMMIT` performing all rotation effects — delete the live
    /// row, write the retirement record, install the replacement — conditioned
    /// on the live row still existing with its stored `scopes` equal to
    /// `replacement.scopes` (SR2/SR3/SR4). The condition is the delete's
    /// affected-row count: zero rows means a concurrent redemption moved the
    /// live generation first, or a concurrent `update_session_scopes` narrowed
    /// it after the caller read it (Postgres READ COMMITTED re-evaluates the
    /// `WHERE` against the latest committed row version), so the transaction
    /// rolls back having written nothing and this returns `false`.
    ///
    /// A live row carrying the empty-family sentinel is a pre-rotation legacy
    /// row: its first redemption deletes it and installs the replacement
    /// *without* a retirement record — there is no prior generation to detect
    /// reuse against — and the replacement carries whatever family the caller
    /// minted. The store never invents one.
    #[instrument(skip(self, live_hash, replacement), fields(token_hash, user_id = %replacement.user_id))]
    async fn rotate_refresh_token(&self, live_hash: &str, replacement: &Session) -> Result<bool> {
        assert!(
            live_hash != replacement.refresh_token_hash.expose().as_str(),
            "rotate_refresh_token: replacement must be a fresh generation"
        );
        assert!(
            is_valid_family_id(&replacement.family_id),
            "rotate_refresh_token: malformed replacement family id {:?}",
            replacement.family_id
        );

        let mut tx = self.pool.begin().await.map_err(Self::store_err)?;

        // Read the live row inside the transaction: its existence is the CAS
        // condition and its family/user identity decides between the normal
        // three-effect rotation and the legacy first-redemption swap.
        let live_row = sqlx::query("SELECT * FROM sessions WHERE refresh_token_hash = $1")
            .bind(live_hash)
            .fetch_optional(&mut *tx)
            .await
            .map_err(Self::store_err)?;
        let Some(live_row) = live_row else {
            // The condition failed: a concurrent redemption moved the live
            // generation first. Roll back and write nothing.
            tx.rollback().await.map_err(Self::store_err)?;
            return Ok(false);
        };
        let live = row_to_session(&live_row)?;
        let legacy_row = live.family_id.is_empty();
        if !legacy_row {
            // A rotation replaces a generation of the same family — anything
            // else would strand credentials outside their holder's control.
            assert_eq!(
                live.family_id, replacement.family_id,
                "rotate_refresh_token: family mismatch between live and replacement"
            );
        }
        assert_eq!(
            live.user_id, replacement.user_id,
            "rotate_refresh_token: user mismatch between live and replacement"
        );

        let deleted =
            sqlx::query("DELETE FROM sessions WHERE refresh_token_hash = $1 AND scopes = $2")
                .bind(live_hash)
                .bind(scopes_to_jsonb(&replacement.scopes))
                .execute(&mut *tx)
                .await
                .map_err(Self::store_err)?;
        if deleted.rows_affected() == 0 {
            // The row the SELECT observed was concurrently removed, or its
            // stored scopes no longer match the replacement's (a narrowing
            // landed after the caller read it); the transaction must still
            // roll back.
            tx.rollback().await.map_err(Self::store_err)?;
            return Ok(false);
        }

        if !legacy_row {
            let now = Timestamp::now();
            let record = retirement_record(
                live_hash,
                &live,
                replacement,
                self.reuse_retention_secs,
                now,
            );
            sqlx::query(
                "INSERT INTO retired_refresh_tokens (refresh_token_hash, family_id, user_id, successor_hash, retired_at, expires_at, session_kind) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7)",
            )
            .bind(&record.refresh_token_hash)
            .bind(&record.family_id)
            .bind(&record.user_id)
            .bind(&record.successor_hash)
            .bind(record.retired_at.to_sqlx())
            .bind(record.expires_at.to_sqlx())
            .bind(record.session_kind.as_str())
            .execute(&mut *tx)
            .await
            .map_err(Self::store_err)?;
        }

        insert_session_tx(&mut *tx, replacement, false).await?;

        tx.commit().await.map_err(Self::store_err)?;
        Ok(true)
    }

    #[instrument(skip(self, token_hash), fields(token_hash))]
    async fn revoke_session(&self, token_hash: &Secret<String>) -> Result<bool> {
        let token_hash = token_hash.expose().as_str();
        let deleted = sqlx::query("DELETE FROM sessions WHERE refresh_token_hash = $1")
            .bind(token_hash)
            .execute(&self.pool)
            .await
            .map_err(Self::store_err)?;

        Ok(deleted.rows_affected() > 0)
    }

    /// Remove the family's live generation and every retained retirement
    /// record, returning the combined count (SR5), inside one transaction so
    /// the two sweeps cannot be observed half-applied. Idempotent: an unknown
    /// (but well-formed) family id removes nothing and returns `Ok(0)`, and so
    /// does a family of another user than `user_id`.
    #[instrument(skip(self), fields(user_id, family_id))]
    async fn revoke_family(&self, user_id: &str, family_id: &str) -> Result<u64> {
        assert!(
            is_valid_family_id(family_id),
            "revoke_family: malformed family id {family_id:?}"
        );

        let [live, retired] = self
            .delete_sessions(
                [
                    "DELETE FROM sessions WHERE family_id = $1 AND user_id = $2",
                    "DELETE FROM retired_refresh_tokens WHERE family_id = $1 AND user_id = $2",
                ],
                &[family_id, user_id],
            )
            .await?;
        Ok(live + retired)
    }

    #[instrument(skip(self))]
    async fn count_active_sessions(&self) -> Result<u64> {
        // The service's clock, as for every expiry comparison (see the sweep).
        let row = sqlx::query("SELECT COUNT(*) as count FROM sessions WHERE expires_at > $1")
            .bind(Timestamp::now().to_sqlx())
            .fetch_one(&self.pool)
            .await
            .map_err(Self::store_err)?;

        let count: i64 = row.try_get("count").map_err(Self::store_err)?;
        Ok(count as u64)
    }

    #[instrument(skip(self), fields(user_id))]
    async fn list_live_sessions(
        &self,
        user_id: &str,
        now: Timestamp,
        limit: usize,
    ) -> Result<Vec<Session>> {
        // Retired generations live in `retired_refresh_tokens`, so every
        // `sessions` row is a live generation: one row per family.
        let rows = sqlx::query(
            "SELECT * FROM sessions WHERE user_id = $1 AND expires_at > $2 \
             ORDER BY created_at DESC LIMIT $3",
        )
        .bind(user_id)
        .bind(now.to_sqlx())
        .bind(i64::try_from(limit).unwrap_or(i64::MAX))
        .fetch_all(&self.pool)
        .await
        .map_err(Self::store_err)?;
        rows.iter().map(row_to_session).collect()
    }

    #[instrument(skip(self), fields(user_id))]
    async fn revoke_all_user_sessions(&self, user_id: &str) -> Result<u64> {
        assert!(
            !user_id.is_empty(),
            "revoke_all_user_sessions: user_id must not be empty"
        );

        // The SR5 removal guarantee applied across all of the user's families:
        // live rows and retained retirement records leave in one transaction.
        // One live row per family (or one pre-rotation row), so rows removed
        // from `sessions` is the session count; retirement records are not counted.
        let [live, _] = self
            .delete_sessions(
                [
                    "DELETE FROM sessions WHERE user_id = $1",
                    "DELETE FROM retired_refresh_tokens WHERE user_id = $1",
                ],
                &[user_id],
            )
            .await?;
        Ok(live)
    }

    /// [`revoke_all_user_sessions`](Self::revoke_all_user_sessions) scoped to
    /// one `session_kind`: the user's matching live rows and retained
    /// retirement records leave in one transaction, the other kind's stay.
    /// Pre-migration rows and pre-rotation (NULL `family_id`) rows carry the
    /// column default `'first_party'`, so they match `FirstParty` only.
    #[instrument(skip(self), fields(user_id, session_kind = %session_kind))]
    async fn revoke_user_sessions_by_kind(
        &self,
        user_id: &str,
        session_kind: SessionKind,
    ) -> Result<u64> {
        assert!(
            !user_id.is_empty(),
            "revoke_user_sessions_by_kind: user_id must not be empty"
        );

        // One live row per family (or one pre-rotation row), so rows removed
        // from `sessions` is the session count; retirement records are not counted.
        let [live, _] = self
            .delete_sessions(
                [
                    "DELETE FROM sessions WHERE user_id = $1 AND session_kind = $2",
                    "DELETE FROM retired_refresh_tokens WHERE user_id = $1 AND session_kind = $2",
                ],
                &[user_id, session_kind.as_str()],
            )
            .await?;
        Ok(live)
    }

    /// Single conditional `UPDATE`: the write lands only on the live row
    /// `(token_hash, family_id)` whose stored `scopes` still equal
    /// `expected_scopes` (`jsonb` equality). Under READ COMMITTED a second
    /// concurrent narrowing blocks on the first's row lock and then
    /// re-evaluates its `WHERE` against the updated row, so of two narrowings
    /// from the same expected set exactly one matches.
    // The digest argument is skipped explicitly; unlike the lookup/revoke
    // spans this one declares no `token_hash` schema field — `family_id`
    // identifies the family being narrowed.
    #[instrument(skip(self, token_hash, expected_scopes, new_scopes), fields(family_id))]
    async fn update_session_scopes(
        &self,
        token_hash: &Secret<String>,
        family_id: &str,
        expected_scopes: &[String],
        new_scopes: &[String],
    ) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE sessions SET scopes = $1 \
             WHERE refresh_token_hash = $2 AND family_id = $3 AND scopes = $4",
        )
        .bind(scopes_to_jsonb(new_scopes))
        .bind(token_hash.expose())
        .bind(family_id)
        .bind(scopes_to_jsonb(expected_scopes))
        .execute(&self.pool)
        .await
        .map_err(Self::store_err)?;

        Ok(result.rows_affected() == 1)
    }

    #[instrument(skip(self))]
    async fn cleanup_expired_sessions(&self) -> Result<u64> {
        // The sweep covers sessions, retirement records, expired single-use
        // records, and expired OAuth 2.1 transactions and codes alike, and
        // its count is the combined number deleted (the port contract).
        //
        // Every table is swept by the service's clock, never `NOW()`: each
        // read compares with the service's clock, so a database clock that
        // runs ahead would otherwise remove rows the service still treats as
        // live (a session, a replaced token's record, a transaction, a code
        // or its replay evidence), and one that runs behind would keep ended
        // rows. Each delete keeps the boundary its table's reads use: a row
        // that this instance's reads treat as live is never removed. (Another
        // instance whose clock is behind this one's can still see such a row
        // as live; only the hosts' own clock agreement bounds that.)
        let now = Timestamp::now().to_sqlx();
        let mut tx = self.pool.begin().await.map_err(Self::store_err)?;
        let sessions = sqlx::query("DELETE FROM sessions WHERE expires_at < $1")
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(Self::store_err)?;
        let retired = sqlx::query("DELETE FROM retired_refresh_tokens WHERE expires_at < $1")
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(Self::store_err)?;
        let single_use = sqlx::query("DELETE FROM single_use WHERE expires_at <= $1")
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(Self::store_err)?;
        // A transaction is dead once `expires_at` passes in any state. A code
        // is kept until `retain_until`, not `expires_at`: a consumed code
        // inside its retention window is replay evidence.
        let auth_transactions =
            sqlx::query("DELETE FROM oauth_auth_transactions WHERE expires_at < $1")
                .bind(now)
                .execute(&mut *tx)
                .await
                .map_err(Self::store_err)?;
        let auth_codes = sqlx::query("DELETE FROM oauth_auth_codes WHERE retain_until < $1")
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(Self::store_err)?;
        tx.commit().await.map_err(Self::store_err)?;

        Ok(sessions.rows_affected()
            + retired.rows_affected()
            + single_use.rows_affected()
            + auth_transactions.rows_affected()
            + auth_codes.rows_affected())
    }

    #[instrument(skip(self, key))]
    async fn put_single_use(&self, key: &str, expires_at: Timestamp) -> Result<bool> {
        assert!(!key.is_empty(), "single-use key must be non-empty");

        // Insert-if-absent, with a live conflicting row overwritten only when it has
        // already expired (`WHERE single_use.expires_at <= now`): rows_affected is 1
        // for exactly the winning claim, 0 when a live record holds the key. The
        // primary key makes check-and-insert one atomic statement. All three
        // operations compare with the service's clock, not the database's, and a
        // record is live while `expires_at > now`, so they agree on every key.
        let result = sqlx::query(
            "INSERT INTO single_use (key, expires_at) VALUES ($1, $2) \
             ON CONFLICT (key) DO UPDATE SET expires_at = EXCLUDED.expires_at \
             WHERE single_use.expires_at <= $3",
        )
        .bind(key)
        .bind(expires_at.to_sqlx())
        .bind(Timestamp::now().to_sqlx())
        .execute(&self.pool)
        .await
        .map_err(Self::store_err)?;

        Ok(result.rows_affected() == 1)
    }

    #[instrument(skip(self, key))]
    async fn take_single_use(&self, key: &str) -> Result<bool> {
        assert!(!key.is_empty(), "single-use key must be non-empty");

        // Remove-and-report in one statement: only a live record (expiry still ahead of
        // now) matches, so an absent, burned, or expired key deletes zero rows.
        let row =
            sqlx::query("DELETE FROM single_use WHERE key = $1 AND expires_at > $2 RETURNING 1")
                .bind(key)
                .bind(Timestamp::now().to_sqlx())
                .fetch_optional(&self.pool)
                .await
                .map_err(Self::store_err)?;

        Ok(row.is_some())
    }

    #[instrument(skip(self, key))]
    async fn single_use_exists(&self, key: &str) -> Result<bool> {
        assert!(!key.is_empty(), "single-use key must be non-empty");

        let row = sqlx::query("SELECT 1 FROM single_use WHERE key = $1 AND expires_at > $2")
            .bind(key)
            .bind(Timestamp::now().to_sqlx())
            .fetch_optional(&self.pool)
            .await
            .map_err(Self::store_err)?;

        Ok(row.is_some())
    }

    // ------------------------------------------------------------------
    // OAuth 2.1 transactions and authorization codes (contract: the
    // `SessionRepository` OA1–OA8 docs; conformance:
    // `oidc_exchange_test_utils::oauth21_contract`). Every expiry check is
    // evaluated against the caller's `now` (OA2), never the database clock,
    // and the sweep in `cleanup_expired_sessions` uses the service's clock too.
    // ------------------------------------------------------------------

    /// Plain `INSERT` (OA6): the `tx_id` primary key turns a duplicate into a
    /// unique violation, reported as `Error::StoreError`, and the existing
    /// row is never overwritten.
    #[instrument(skip(self, tx), fields(tx_id = %tx.tx_id))]
    async fn put_auth_transaction(&self, tx: &AuthTransaction) -> Result<()> {
        sqlx::query(
            "INSERT INTO oauth_auth_transactions (tx_id, state, upstream_provider, \
             upstream_state_hash, upstream_nonce_hash, client_id, client_name, client_uri, \
             logo_uri, redirect_uri, code_challenge, resource, requested_scopes, client_state, \
             user_id, email, display_name, nonce_hash, created_at, expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, \
             $17, $18, $19, $20)",
        )
        .bind(&tx.tx_id)
        .bind(tx.state.as_str())
        .bind(&tx.upstream_provider)
        .bind(tx.upstream_state_hash.expose())
        .bind(tx.upstream_nonce_hash.expose())
        .bind(&tx.client_id)
        .bind(&tx.client_name)
        .bind(&tx.client_uri)
        .bind(&tx.logo_uri)
        .bind(&tx.redirect_uri)
        .bind(&tx.code_challenge)
        .bind(&tx.resource)
        .bind(scopes_to_jsonb(&tx.requested_scopes))
        .bind(&tx.client_state)
        .bind(&tx.user_id)
        .bind(&tx.email)
        .bind(&tx.display_name)
        .bind(tx.nonce_hash.as_ref().map(|hash| hash.expose().as_str()))
        .bind(tx.created_at.to_sqlx())
        .bind(tx.expires_at.to_sqlx())
        .execute(&self.pool)
        .await
        .map_err(|e| Error::StoreError {
            detail: if is_unique_violation(&e) {
                "auth transaction already exists".to_string()
            } else {
                e.to_string()
            },
        })?;
        Ok(())
    }

    /// One conditional `UPDATE … RETURNING` (OA3). Under READ COMMITTED a
    /// concurrent matching claim blocks on the winner's row lock, then
    /// re-evaluates its `WHERE` against the `Exchanging` row and matches
    /// nothing; a mismatched hash matches nothing and writes nothing.
    #[instrument(skip(self, upstream_state_hash))]
    async fn claim_auth_transaction_for_callback(
        &self,
        tx_id: &str,
        upstream_state_hash: &Secret<String>,
        now: Timestamp,
    ) -> Result<Option<AuthTransaction>> {
        let row = sqlx::query(
            "UPDATE oauth_auth_transactions SET state = $1 \
             WHERE tx_id = $2 AND state = $3 AND upstream_state_hash = $4 AND expires_at > $5 \
             RETURNING *",
        )
        .bind(AuthTransactionState::Exchanging.as_str())
        .bind(tx_id)
        .bind(AuthTransactionState::PendingUpstream.as_str())
        .bind(upstream_state_hash.expose())
        .bind(now.to_sqlx())
        .fetch_optional(&self.pool)
        .await
        .map_err(Self::store_err)?;
        row.as_ref().map(row_to_auth_transaction).transpose()
    }

    /// One conditional `UPDATE` (OA3) from `Exchanging` to `AwaitingConsent`.
    #[instrument(skip(self, email, display_name, nonce_hash))]
    async fn set_auth_transaction_awaiting_consent(
        &self,
        tx_id: &str,
        user_id: &str,
        email: Option<&str>,
        display_name: Option<&str>,
        nonce_hash: &Secret<String>,
        expires_at: Timestamp,
        now: Timestamp,
    ) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE oauth_auth_transactions SET state = $1, user_id = $2, email = $3, \
             display_name = $4, nonce_hash = $5, expires_at = $6 \
             WHERE tx_id = $7 AND state = $8 AND expires_at > $9",
        )
        .bind(AuthTransactionState::AwaitingConsent.as_str())
        .bind(user_id)
        .bind(email)
        .bind(display_name)
        .bind(nonce_hash.expose())
        .bind(expires_at.to_sqlx())
        .bind(tx_id)
        .bind(AuthTransactionState::Exchanging.as_str())
        .bind(now.to_sqlx())
        .execute(&self.pool)
        .await
        .map_err(Self::store_err)?;
        Ok(result.rows_affected() == 1)
    }

    #[instrument(skip(self))]
    async fn get_auth_transaction(
        &self,
        tx_id: &str,
        now: Timestamp,
    ) -> Result<Option<AuthTransaction>> {
        let row = sqlx::query(
            "SELECT * FROM oauth_auth_transactions \
             WHERE tx_id = $1 AND state = $2 AND expires_at > $3",
        )
        .bind(tx_id)
        .bind(AuthTransactionState::AwaitingConsent.as_str())
        .bind(now.to_sqlx())
        .fetch_optional(&self.pool)
        .await
        .map_err(Self::store_err)?;
        row.as_ref().map(row_to_auth_transaction).transpose()
    }

    /// One `BEGIN … COMMIT` (OA3/OA4/OA6): lock and verify the transaction
    /// (see [`lock_consent_transaction`]), delete it, and insert the code. A
    /// refusal, or a `code_hash` unique violation, rolls back, so neither
    /// effect applies.
    #[instrument(skip(self, nonce_hash, code))]
    async fn approve_auth_transaction(
        &self,
        tx_id: &str,
        nonce_hash: &Secret<String>,
        code: &AuthorizationCode,
        now: Timestamp,
    ) -> Result<AuthTxDecisionResult> {
        let mut db_tx = self.pool.begin().await.map_err(Self::store_err)?;
        let locked = match lock_consent_transaction(&mut db_tx, tx_id, nonce_hash, now).await? {
            Ok(locked) => locked,
            Err(refusal) => {
                db_tx.rollback().await.map_err(Self::store_err)?;
                return Ok(refusal);
            }
        };

        sqlx::query("DELETE FROM oauth_auth_transactions WHERE tx_id = $1")
            .bind(tx_id)
            .execute(&mut *db_tx)
            .await
            .map_err(Self::store_err)?;
        let inserted = sqlx::query(
            "INSERT INTO oauth_auth_codes (code_hash, family_id, user_id, client_id, \
             client_name, redirect_uri, resource, scopes, code_challenge, provider, created_at, \
             expires_at, consumed_at, retain_until) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
        )
        .bind(code.code_hash.expose())
        .bind(&code.family_id)
        .bind(&code.user_id)
        .bind(&code.client_id)
        .bind(&code.client_name)
        .bind(&code.redirect_uri)
        .bind(&code.resource)
        .bind(scopes_to_jsonb(&code.scopes))
        .bind(&code.code_challenge)
        .bind(&code.provider)
        .bind(code.created_at.to_sqlx())
        .bind(code.expires_at.to_sqlx())
        .bind(code.consumed_at.map(|t| t.to_sqlx()))
        .bind(code.retain_until.to_sqlx())
        .execute(&mut *db_tx)
        .await;
        if let Err(e) = inserted {
            // Neither effect applies: the delete rolls back with the failed
            // insert, so the transaction stays in `AwaitingConsent` and an
            // existing code is untouched.
            db_tx.rollback().await.map_err(Self::store_err)?;
            return Err(Error::StoreError {
                detail: if is_unique_violation(&e) {
                    "authorization code already exists".to_string()
                } else {
                    e.to_string()
                },
            });
        }

        db_tx.commit().await.map_err(Self::store_err)?;
        Ok(AuthTxDecisionResult::Applied(locked))
    }

    /// One `BEGIN … COMMIT` (OA3): approval's checks, then the delete.
    #[instrument(skip(self, nonce_hash))]
    async fn deny_auth_transaction(
        &self,
        tx_id: &str,
        nonce_hash: &Secret<String>,
        now: Timestamp,
    ) -> Result<AuthTxDecisionResult> {
        let mut db_tx = self.pool.begin().await.map_err(Self::store_err)?;
        let locked = match lock_consent_transaction(&mut db_tx, tx_id, nonce_hash, now).await? {
            Ok(locked) => locked,
            Err(refusal) => {
                db_tx.rollback().await.map_err(Self::store_err)?;
                return Ok(refusal);
            }
        };
        sqlx::query("DELETE FROM oauth_auth_transactions WHERE tx_id = $1")
            .bind(tx_id)
            .execute(&mut *db_tx)
            .await
            .map_err(Self::store_err)?;
        db_tx.commit().await.map_err(Self::store_err)?;
        Ok(AuthTxDecisionResult::Applied(locked))
    }

    #[instrument(skip(self))]
    async fn delete_auth_transaction(&self, tx_id: &str) -> Result<()> {
        sqlx::query("DELETE FROM oauth_auth_transactions WHERE tx_id = $1")
            .bind(tx_id)
            .execute(&self.pool)
            .await
            .map_err(Self::store_err)?;
        Ok(())
    }

    /// One `BEGIN … COMMIT` (OA3/OA5): the conditional consuming
    /// `UPDATE … RETURNING` moves `consumed_at` off NULL for exactly one of N
    /// concurrent callers — the others block on its row lock, then
    /// re-evaluate the `WHERE` against the consumed row and match nothing
    /// (READ COMMITTED). Each loser's follow-up read takes a fresh snapshot,
    /// sees the committed consumption, and reports `AlreadyConsumed` while
    /// `retain_until > now`.
    #[instrument(skip(self, code_hash))]
    async fn consume_authorization_code(
        &self,
        code_hash: &Secret<String>,
        now: Timestamp,
        retain_until: Timestamp,
    ) -> Result<AuthCodeConsumeResult> {
        let mut db_tx = self.pool.begin().await.map_err(Self::store_err)?;
        let consumed = sqlx::query(
            "UPDATE oauth_auth_codes SET consumed_at = $1, retain_until = $2 \
             WHERE code_hash = $3 AND consumed_at IS NULL AND expires_at > $1 RETURNING *",
        )
        .bind(now.to_sqlx())
        .bind(retain_until.to_sqlx())
        .bind(code_hash.expose())
        .fetch_optional(&mut *db_tx)
        .await
        .map_err(Self::store_err)?;
        if let Some(row) = consumed {
            let code = row_to_auth_code(&row)?;
            db_tx.commit().await.map_err(Self::store_err)?;
            return Ok(AuthCodeConsumeResult::Consumed(code));
        }

        let existing = sqlx::query("SELECT * FROM oauth_auth_codes WHERE code_hash = $1")
            .bind(code_hash.expose())
            .fetch_optional(&mut *db_tx)
            .await
            .map_err(Self::store_err)?;
        let existing = existing.as_ref().map(row_to_auth_code).transpose()?;
        db_tx.commit().await.map_err(Self::store_err)?;

        Ok(match existing {
            Some(code) if code.consumed_at.is_some() && code.retain_until > now => {
                AuthCodeConsumeResult::AlreadyConsumed {
                    family_id: code.family_id,
                    user_id: code.user_id,
                    client_id: code.client_id,
                    resource: code.resource,
                    scopes: code.scopes,
                }
            }
            _ => AuthCodeConsumeResult::NotFoundOrExpired,
        })
    }

    #[instrument(skip(self))]
    async fn list_authorization_codes(
        &self,
        user_id: &str,
        since: Timestamp,
    ) -> Result<Vec<AuthorizationCode>> {
        let rows = sqlx::query(
            "SELECT * FROM oauth_auth_codes \
             WHERE user_id = $1 AND COALESCE(consumed_at, expires_at) > $2",
        )
        .bind(user_id)
        .bind(since.to_sqlx())
        .fetch_all(&self.pool)
        .await
        .map_err(Self::store_err)?;
        rows.iter().map(row_to_auth_code).collect()
    }

    /// Single conditional `DELETE` (OA8). Against a concurrent consumption,
    /// whichever takes the row lock second re-evaluates its `WHERE` on the
    /// result of the first and matches nothing.
    #[instrument(skip(self, code_hash))]
    async fn cancel_authorization_code(&self, code_hash: &Secret<String>) -> Result<bool> {
        let deleted = sqlx::query(
            "DELETE FROM oauth_auth_codes WHERE code_hash = $1 AND consumed_at IS NULL",
        )
        .bind(code_hash.expose())
        .execute(&self.pool)
        .await
        .map_err(Self::store_err)?;
        Ok(deleted.rows_affected() == 1)
    }

    /// Single conditional `UPDATE` (OA8), serialized against a concurrent
    /// consumption by the row lock like [`Self::cancel_authorization_code`].
    #[instrument(skip(self, code_hash, expected_scopes, new_scopes))]
    async fn update_authorization_code_scopes(
        &self,
        code_hash: &Secret<String>,
        expected_scopes: &[String],
        new_scopes: &[String],
    ) -> Result<bool> {
        let updated = sqlx::query(
            "UPDATE oauth_auth_codes SET scopes = $1 \
             WHERE code_hash = $2 AND consumed_at IS NULL AND scopes = $3",
        )
        .bind(scopes_to_jsonb(new_scopes))
        .bind(code_hash.expose())
        .bind(scopes_to_jsonb(expected_scopes))
        .execute(&self.pool)
        .await
        .map_err(Self::store_err)?;
        Ok(updated.rows_affected() == 1)
    }
}

impl PostgresRepository {
    /// Run the two `DELETE`s of a revocation, on `sessions` and on
    /// `retired_refresh_tokens`, in one transaction. `args` are the parameters
    /// of both. Returns how many rows each of them deleted.
    ///
    /// A refresh deletes one row of `sessions` and inserts another. Under the
    /// default READ COMMITTED isolation, a `DELETE` that had to wait for a
    /// refresh finds the old row gone and does not see the new one, so it
    /// would leave the session live. Under REPEATABLE READ, Postgres refuses
    /// the `DELETE` instead, and the next attempt sees the new row.
    async fn delete_sessions(
        &self,
        statements: [&'static str; 2],
        args: &[&str],
    ) -> Result<[u64; 2]> {
        for _ in 0..REVOCATION_MAX_ATTEMPTS {
            let attempt = async {
                let mut tx = self
                    .pool
                    .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ")
                    .await?;
                let mut deleted = [0; 2];
                for (statement, deleted) in statements.into_iter().zip(&mut deleted) {
                    let mut query = sqlx::query(statement);
                    for arg in args {
                        query = query.bind(*arg);
                    }
                    *deleted = query.execute(&mut *tx).await?.rows_affected();
                }
                tx.commit().await?;
                Ok::<_, sqlx::Error>(deleted)
            };
            match attempt.await {
                Ok(deleted) => return Ok(deleted),
                Err(err) => {
                    let code = err.as_database_error().and_then(|e| e.code());
                    if !matches!(
                        code.as_deref(),
                        Some(PG_SERIALIZATION_FAILURE_CODE | PG_DEADLOCK_DETECTED_CODE)
                    ) {
                        return Err(Self::store_err(err));
                    }
                }
            }
        }
        Err(Error::StoreError {
            detail: "the sessions being revoked kept changing; retry".to_string(),
        })
    }

    /// Fetch one retirement record by hash, if it is still retained. Inherent
    /// helper (not a port method): `resolve_refresh_token` needs the raw
    /// record to evaluate the successor pointer, while `/revoke`'s liveness
    /// lookup deliberately does not see retirement records as sessions.
    async fn get_retired_record(&self, token_hash: &str) -> Result<Option<RetiredRefreshToken>> {
        let row = sqlx::query("SELECT * FROM retired_refresh_tokens WHERE refresh_token_hash = $1")
            .bind(token_hash)
            .fetch_optional(&self.pool)
            .await
            .map_err(Self::store_err)?;

        match row {
            Some(ref r) => Ok(Some(row_to_retired(r)?)),
            None => Ok(None),
        }
    }
}

// ---------------------------------------------------------------------------
// Integration tests (require a live PostgreSQL instance)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use oidc_exchange_core::domain::INITIAL_USER_VERSION;
    use oidc_exchange_core::time::{SignedDuration, Timestamp};
    use oidc_exchange_test_utils::{
        grace_contract, refresh_contract, revoke_contract, user_status_contract,
    };

    /// Reuse-retention window used by every test repository: one hour — short
    /// enough that deadline arithmetic stays inside a test's lifetime, and
    /// positive per the constructor's precondition.
    const TEST_REUSE_RETENTION_SECS: u64 = 3600;

    /// `postgres://…` URL for a scratch database, overridable via
    /// `POSTGRES_TEST_URL`. Start one with:
    /// `docker run -e POSTGRES_PASSWORD=postgres -p 5432:5432 postgres:16`.
    fn test_database_url() -> String {
        std::env::var("POSTGRES_TEST_URL")
            .unwrap_or_else(|_| "postgres://postgres:postgres@localhost:5432/postgres".to_string())
    }

    /// Session-scoped Postgres advisory lock key used to serialize the schema
    /// reset (`DROP`/`CREATE TABLE`) in [`create_test_repo`]. `cargo nextest`
    /// runs `#[ignore]`d tests as separate OS processes, and both Postgres
    /// tests below share the one scratch database, so without this lock their
    /// concurrent `DROP TABLE` / `CREATE TABLE IF NOT EXISTS` calls can race
    /// (observed as duplicate-key errors on `pg_type`). The value is
    /// arbitrary; it only needs to be a stable constant shared by every
    /// caller of `create_test_repo`.
    const TEST_SCHEMA_ADVISORY_LOCK_KEY: i64 = 8_675_309;

    async fn create_test_repo() -> PostgresRepository {
        // Migrations are run explicitly below (after the schema reset), so connect only.
        let pool = create_pool(&test_database_url(), 5, false)
            .await
            .expect("failed to connect to test Postgres instance");

        // Advisory locks are session-scoped, so the lock/unlock pair and the
        // schema reset in between must all run on the same connection rather
        // than through the pool (which could hand different queries to
        // different connections).
        let mut conn = pool
            .acquire()
            .await
            .expect("acquire dedicated schema-setup connection");
        sqlx::query("SELECT pg_advisory_lock($1)")
            .bind(TEST_SCHEMA_ADVISORY_LOCK_KEY)
            .execute(&mut *conn)
            .await
            .expect("acquire test schema lock");

        // Fresh scratch schema per run so the unique index / version DEFAULT can be
        // exercised without state left over from a previous run.
        sqlx::query("DROP TABLE IF EXISTS sessions")
            .execute(&mut *conn)
            .await
            .expect("drop sessions");
        sqlx::query("DROP TABLE IF EXISTS retired_refresh_tokens")
            .execute(&mut *conn)
            .await
            .expect("drop retired_refresh_tokens");
        sqlx::query("DROP TABLE IF EXISTS users")
            .execute(&mut *conn)
            .await
            .expect("drop users");
        // `MIGRATIONS` contains multiple statements, which Postgres refuses to
        // accept as a single prepared statement (`sqlx::query`); `raw_sql` sends
        // it unprepared instead, the way a migration runner would.
        sqlx::raw_sql(MIGRATIONS)
            .execute(&mut *conn)
            .await
            .expect("run migrations");

        sqlx::query("SELECT pg_advisory_unlock($1)")
            .bind(TEST_SCHEMA_ADVISORY_LOCK_KEY)
            .execute(&mut *conn)
            .await
            .expect("release test schema lock");
        drop(conn);

        PostgresRepository::new(pool, TEST_REUSE_RETENTION_SECS)
    }

    /// A [`PostgresRepository`] backed by a fresh, private Postgres schema named
    /// `schema_name` (selected via `search_path`), so this test's rows and DDL cannot
    /// race or corrupt the shared `public` scratch schema — or each other — the way two
    /// concurrent [`create_test_repo`] resets can (`cargo nextest` runs `#[ignore]`d
    /// tests as separate, potentially concurrent OS processes). `create_test_repo`'s
    /// advisory lock only serializes its own reset window, not a whole test's lifetime,
    /// so any test doing more than a quick read/write against the shared schema — most
    /// of all, one that drops a table — needs this instead. Every caller below passes a
    /// distinct `schema_name` so the tests below cannot race one another either.
    async fn create_isolated_schema_repo(schema_name: &str) -> PostgresRepository {
        // Only used to drop/create the isolated schema against the default search_path;
        // migrations run afterwards against that schema via `search_path`, so skip them here.
        let bootstrap_pool = create_pool(&test_database_url(), 1, false)
            .await
            .expect("failed to connect to test Postgres instance for schema bootstrap");
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "DROP SCHEMA IF EXISTS {schema_name} CASCADE"
        )))
        .execute(&bootstrap_pool)
        .await
        .expect("drop isolated test schema");
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema_name}")))
            .execute(&bootstrap_pool)
            .await
            .expect("create isolated test schema");
        bootstrap_pool.close().await;

        let options: sqlx::postgres::PgConnectOptions = test_database_url()
            .parse()
            .expect("parse test database url");
        let options = options.options([("search_path", schema_name)]);

        let pool = PgPoolOptions::new()
            .max_connections(2)
            .connect_with(options)
            .await
            .expect("connect with isolated schema search_path");

        sqlx::raw_sql(MIGRATIONS)
            .execute(&pool)
            .await
            .expect("run migrations in isolated schema");

        PostgresRepository::new(pool, TEST_REUSE_RETENTION_SECS)
    }

    /// A repository in its own schema whose database clock (`NOW()`) differs
    /// from the service's by `skew`, an interval such as `'1 hour'` or
    /// `'-1 hour'`. The schema defines its own `now()` and is searched before
    /// `pg_catalog`, so every unqualified `NOW()` in a statement resolves to it.
    async fn create_skewed_clock_repo(schema_name: &str, skew: &str) -> PostgresRepository {
        let repo = create_isolated_schema_repo(schema_name).await;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "CREATE FUNCTION {schema_name}.now() RETURNS timestamptz LANGUAGE sql STABLE \
             AS $$ SELECT pg_catalog.now() + interval '{skew}' $$"
        )))
        .execute(&repo.pool)
        .await
        .expect("define the skewed now()");
        repo.pool.close().await;

        let options: sqlx::postgres::PgConnectOptions = test_database_url()
            .parse()
            .expect("parse test database url");
        let search_path = format!("{schema_name},pg_catalog");
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .connect_with(options.options([("search_path", search_path.as_str())]))
            .await
            .expect("connect with the skewed clock's search_path");
        let skewed: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT NOW() = pg_catalog.now() + interval '{skew}'"
        )))
        .fetch_one(&pool)
        .await
        .expect("read the skewed clock");
        assert!(skewed, "NOW() does not resolve to the skewed clock");
        PostgresRepository::new(pool, TEST_REUSE_RETENTION_SECS)
    }

    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn create_user_round_trips_initial_version() {
        let repo = create_test_repo().await;

        let created = repo
            .create_user(&NewUser {
                external_id: "google|pg_version_test".to_string(),
                provider: "google".to_string(),
                email: Some("pg@example.com".to_string()),
                display_name: None,
            })
            .await
            .expect("create_user");
        assert_eq!(created.version, INITIAL_USER_VERSION);

        let fetched = repo
            .get_user_by_id(&created.id)
            .await
            .expect("get_user_by_id")
            .expect("user should exist");
        assert_eq!(fetched.version, created.version);
    }

    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn legacy_row_without_version_column_defaults_to_initial_version() {
        let repo = create_test_repo().await;

        // Simulate a pre-migration row: drop the column, then apply the same
        // idempotent `ALTER TABLE … ADD COLUMN IF NOT EXISTS` migrations run.
        sqlx::query("ALTER TABLE users DROP COLUMN version")
            .execute(&repo.pool)
            .await
            .expect("drop version column to simulate a pre-migration row");

        let now = Timestamp::now();
        sqlx::query(
            "INSERT INTO users (id, external_id, provider, status, created_at, updated_at) \
             VALUES ($1, $2, $3, 'active', $4, $4)",
        )
        .bind("usr_legacy")
        .bind("legacy-ext")
        .bind("google")
        .bind(now.to_sqlx())
        .execute(&repo.pool)
        .await
        .expect("insert legacy row");

        sqlx::raw_sql(MIGRATIONS)
            .execute(&repo.pool)
            .await
            .expect("re-run migrations to backfill the version column");

        let user = repo
            .get_user_by_id("usr_legacy")
            .await
            .expect("get_user_by_id")
            .expect("legacy user should be found");
        assert_eq!(user.version, INITIAL_USER_VERSION);
        assert_eq!(user.external_id, "legacy-ext");
    }

    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn create_user_duplicate_external_id_returns_conflict() {
        let repo = create_isolated_schema_repo("oidc_adapter_test_duplicate_conflict").await;

        let new_user = NewUser {
            external_id: "google|pg_dup_test".to_string(),
            provider: "google".to_string(),
            email: Some("pg_dup@example.com".to_string()),
            display_name: None,
        };
        repo.create_user(&new_user)
            .await
            .expect("first create_user should succeed");

        let err = repo
            .create_user(&new_user)
            .await
            .expect_err("second create_user with the same (external_id, provider) should fail");
        match err {
            Error::Conflict { detail } => {
                assert!(
                    !detail.is_empty(),
                    "Conflict detail should describe the collision"
                );
            }
            other => panic!("expected Error::Conflict, got {other:?}"),
        }
    }

    /// Deletion frees `(provider, external_id)` for re-registration: `get_user_by_external_id`
    /// stops returning the deleted row, `create_user` succeeds as a brand-new user rather than
    /// conflicting, and the soft-deleted row is retained. Negative-space at the end: a further
    /// live duplicate against the recreated user must still conflict — deletion frees the id,
    /// it does not disable uniqueness among live rows.
    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn delete_user_frees_external_id_for_recreation() {
        let repo = create_isolated_schema_repo("oidc_adapter_test_delete_frees_identity").await;

        let new_user = NewUser {
            external_id: "google|pg_delete_frees_test".to_string(),
            provider: "google".to_string(),
            email: Some("first@example.com".to_string()),
            display_name: None,
        };
        let original = repo.create_user(&new_user).await.expect("create_user");

        repo.delete_user(&original.id).await.expect("delete_user");

        // A deleted user must not satisfy the external-id lookup.
        let looked_up = repo
            .get_user_by_external_id(&new_user.external_id, &new_user.provider)
            .await
            .expect("get_user_by_external_id");
        assert!(
            looked_up.is_none(),
            "deleted user must not be returned by external-id lookup"
        );

        // The identity is free: create_user for the same (provider, external_id) succeeds
        // as a brand-new user, not a conflict.
        let recreated = repo
            .create_user(&new_user)
            .await
            .expect("recreate after delete should succeed, not conflict");
        assert_ne!(
            recreated.id, original.id,
            "recreated user must get a fresh id"
        );
        assert!(
            recreated.claims.is_empty(),
            "recreated user must start with no carried-over claims"
        );

        // The original (soft-deleted) row is retained, not purged.
        let original_row = repo
            .get_user_by_id(&original.id)
            .await
            .expect("get_user_by_id")
            .expect("deleted row should still exist");
        assert_eq!(original_row.status, UserStatus::Deleted);

        // Negative-space: a second live duplicate against the recreated user still
        // conflicts — deletion frees the id, it does not disable uniqueness among live rows.
        let err = repo
            .create_user(&new_user)
            .await
            .expect_err("a second live duplicate must still conflict");
        match err {
            Error::Conflict { .. } => {}
            other => panic!("expected Error::Conflict, got {other:?}"),
        }
    }

    /// The partial-index migration must upgrade a database that predates it (a full unique
    /// index across all rows, deleted or not) by dropping and recreating the index with the
    /// `WHERE status != 'deleted'` predicate, and must be safe to re-run more than once.
    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn partial_unique_index_migration_upgrades_legacy_full_index_and_is_idempotent() {
        let repo = create_isolated_schema_repo("oidc_adapter_test_partial_index_migration").await;

        // Simulate a legacy database: replace the partial index the isolated-schema
        // bootstrap just created with the old full unique index that predates this
        // migration (uniqueness enforced across *all* rows, deleted or not).
        sqlx::query("DROP INDEX IF EXISTS idx_users_external_id_provider")
            .execute(&repo.pool)
            .await
            .expect("drop partial index to simulate a legacy schema");
        sqlx::query(
            "CREATE UNIQUE INDEX idx_users_external_id_provider ON users (external_id, provider)",
        )
        .execute(&repo.pool)
        .await
        .expect("recreate legacy full unique index");

        // Re-running the migration DDL must drop the legacy full index and recreate it as
        // partial — and running it a second time must not error (idempotent).
        sqlx::raw_sql(MIGRATIONS)
            .execute(&repo.pool)
            .await
            .expect("first re-run of migrations should upgrade the legacy index");
        sqlx::raw_sql(MIGRATIONS)
            .execute(&repo.pool)
            .await
            .expect("second re-run of migrations should be a no-op");

        let new_user = NewUser {
            external_id: "google|pg_migration_test".to_string(),
            provider: "google".to_string(),
            email: None,
            display_name: None,
        };
        let created = repo.create_user(&new_user).await.expect("create_user");
        repo.delete_user(&created.id).await.expect("delete_user");

        // Under the legacy full index this would still conflict; under the partial index
        // it must succeed, since the deleted row no longer occupies the
        // (external_id, provider) slot.
        let recreated = repo
            .create_user(&new_user)
            .await
            .expect("recreate after delete should succeed under the partial index");
        assert_ne!(recreated.id, created.id);
    }

    /// Negative-space: an insert failure that is *not* a unique-constraint violation must
    /// still map to `Error::StoreError`, not be misclassified as `Conflict`. Runs against
    /// [`create_isolated_schema_repo`] rather than the shared `public` scratch schema,
    /// since it drops the `users` table entirely (not just rows) to force a non-unique
    /// failure, which would otherwise break any other test process concurrently using
    /// `public.users`.
    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn create_user_non_unique_failure_maps_to_store_error() {
        let repo = create_isolated_schema_repo("oidc_adapter_test_store_error_isolated").await;

        // Drop the tables out from under `create_user` so the insert fails for a reason
        // other than a unique-constraint violation (`undefined_table`, SQLSTATE `42P01`).
        sqlx::query("DROP TABLE IF EXISTS sessions")
            .execute(&repo.pool)
            .await
            .expect("drop sessions table");
        sqlx::query("DROP TABLE IF EXISTS users")
            .execute(&repo.pool)
            .await
            .expect("drop users table");

        let err = repo
            .create_user(&NewUser {
                external_id: "google|pg_store_error_test".to_string(),
                provider: "google".to_string(),
                email: None,
                display_name: None,
            })
            .await
            .expect_err("insert against a missing table should fail");
        match err {
            Error::StoreError { detail } => {
                assert!(
                    !detail.is_empty(),
                    "StoreError detail should describe the failure"
                );
            }
            other => panic!("expected Error::StoreError, got {other:?}"),
        }
    }

    /// [`is_unique_violation`] must decide from the driver's structured SQLSTATE code, not
    /// a substring of the error message: a genuine unique-constraint violation reads `true`
    /// off code `23505`, and a differently-coded failure (here, a `NOT NULL` violation)
    /// reads `false`.
    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn is_unique_violation_reads_structured_code_not_message() {
        let repo = create_isolated_schema_repo("oidc_adapter_test_unique_violation_code").await;

        let now = Timestamp::now();
        sqlx::query(
            "INSERT INTO users (id, external_id, provider, status, created_at, updated_at) \
             VALUES ($1, $2, $3, 'active', $4, $4)",
        )
        .bind("usr_pg_unique_probe")
        .bind("google|pg_unique_probe")
        .bind("google")
        .bind(now.to_sqlx())
        .execute(&repo.pool)
        .await
        .expect("seed row for unique-violation probe");

        let unique_violation_err = sqlx::query(
            "INSERT INTO users (id, external_id, provider, status, created_at, updated_at) \
             VALUES ($1, $2, $3, 'active', $4, $4)",
        )
        .bind("usr_pg_unique_probe_2")
        .bind("google|pg_unique_probe")
        .bind("google")
        .bind(now.to_sqlx())
        .execute(&repo.pool)
        .await
        .expect_err("duplicate (external_id, provider) insert should fail");
        assert!(
            is_unique_violation(&unique_violation_err),
            "a genuine unique-constraint violation should be classified as such"
        );
        let code = unique_violation_err
            .as_database_error()
            .and_then(|e| e.code())
            .expect("database error should carry a structured code");
        assert_eq!(code, PG_UNIQUE_VIOLATION_CODE);

        let not_null_violation_err = sqlx::query(
            "INSERT INTO users (id, external_id, provider, status, created_at, updated_at) \
             VALUES ($1, NULL, $2, 'active', $3, $3)",
        )
        .bind("usr_pg_not_null_probe")
        .bind("google")
        .bind(now.to_sqlx())
        .execute(&repo.pool)
        .await
        .expect_err("NULL into a NOT NULL column should fail");
        assert!(
            !is_unique_violation(&not_null_violation_err),
            "a NOT NULL violation must not be misclassified as a unique violation"
        );
    }

    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn racing_suspend_and_claims_patch_ends_suspended() {
        let repo = create_isolated_schema_repo("oidc_adapter_test_version_race").await;

        let created = repo
            .create_user(&NewUser {
                external_id: "google|pg_version_race_test".to_string(),
                provider: "google".to_string(),
                email: Some("race@example.com".to_string()),
                display_name: None,
            })
            .await
            .expect("create_user");
        assert_eq!(created.version, INITIAL_USER_VERSION);

        let suspend_patch = UserPatch {
            email: None,
            display_name: None,
            metadata: None,
            claims: None,
            status: Some(UserStatus::Suspended),
        };
        let mut claims = HashMap::new();
        claims.insert(
            "org_id".to_string(),
            Value::String("org_racing".to_string()),
        );
        let claims_patch = UserPatch {
            email: None,
            display_name: None,
            metadata: None,
            claims: Some(claims),
            status: None,
        };

        // Race a suspend patch against an unrelated claims patch, both reading the same
        // starting `version`. The version-conditional write lets exactly one land per
        // attempt; the other retries against the fresh version until it too succeeds.
        let (suspend_result, claims_result) = tokio::join!(
            repo.update_user(&created.id, &suspend_patch),
            repo.update_user(&created.id, &claims_patch),
        );

        suspend_result.expect("suspend patch should eventually succeed");
        claims_result.expect("claims patch should eventually succeed");

        let final_user = repo
            .get_user_by_id(&created.id)
            .await
            .expect("get_user_by_id")
            .expect("user should exist");

        // Both racing writes landed — neither silently reverted the other — and `version`
        // advanced by exactly one per successful write.
        assert_eq!(final_user.status, UserStatus::Suspended);
        assert_eq!(
            final_user.claims.get("org_id"),
            Some(&Value::String("org_racing".to_string()))
        );
        assert_eq!(final_user.version, INITIAL_USER_VERSION + 2);
    }

    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn overlapped_deletion_is_final() {
        let repo = create_isolated_schema_repo("oidc_adapter_test_overlapped_deletion").await;
        let sessions = PostgresRepository::new(repo.pool.clone(), TEST_REUSE_RETENTION_SECS);
        user_status_contract::assert_overlapped_deletion_is_final(repo, sessions).await;
    }

    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn overlapped_suspension_revokes_sessions() {
        let repo = create_isolated_schema_repo("oidc_adapter_test_overlapped_suspension").await;
        let sessions = PostgresRepository::new(repo.pool.clone(), TEST_REUSE_RETENTION_SECS);
        user_status_contract::assert_overlapped_suspension_revokes_sessions(repo, sessions).await;
    }

    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn overlapped_sign_in_is_refused() {
        let repo = create_isolated_schema_repo("oidc_adapter_test_overlapped_sign_in").await;
        let sessions = PostgresRepository::new(repo.pool.clone(), TEST_REUSE_RETENTION_SECS);
        user_status_contract::assert_overlapped_sign_in_is_refused(repo, sessions).await;
    }

    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn stopped_deletion_can_be_finished() {
        let repo = create_isolated_schema_repo("oidc_adapter_test_stopped_deletion").await;
        let sessions = PostgresRepository::new(repo.pool.clone(), TEST_REUSE_RETENTION_SECS);
        user_status_contract::assert_stopped_deletion_can_be_finished(repo, sessions).await;
    }

    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn overtaken_refresh_is_refused() {
        let repo = create_isolated_schema_repo("oidc_adapter_test_overtaken_refresh").await;
        let users = || PostgresRepository::new(repo.pool.clone(), TEST_REUSE_RETENTION_SECS);
        refresh_contract::assert_overtaken_refresh_is_refused(users, users()).await;
    }

    /// Negative-space: when every attempt's version-conditioned write loses the race (the
    /// row's `version` "keeps changing" out from under it), `retry_on_version_conflict`
    /// must exhaust `UPDATE_MAX_ATTEMPTS` and return `Error::Conflict` — not loop unbounded
    /// or silently report success. Exercises the retry driver directly with a closure that
    /// always reports a conflict, the same technique [`drain_unprocessed`]-style retry
    /// loops elsewhere in this codebase use to make budget exhaustion deterministically
    /// testable without a live, racing database.
    #[tokio::test]
    async fn retry_on_version_conflict_errors_when_every_attempt_conflicts() {
        let calls = std::sync::atomic::AtomicU32::new(0);

        let result = retry_on_version_conflict("usr_relentless", |attempt_number| {
            calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            assert!(
                (1..=UPDATE_MAX_ATTEMPTS).contains(&attempt_number),
                "attempt numbers should stay within the bound"
            );
            std::future::ready(Ok(None))
        })
        .await;

        match result {
            Err(Error::Conflict { detail }) => {
                assert!(
                    detail.contains("usr_relentless") && detail.contains("exhausted"),
                    "error should name the user and explain budget exhaustion: {detail}"
                );
            }
            other => panic!("expected Error::Conflict on retry-budget exhaustion, got {other:?}"),
        }
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::Relaxed),
            UPDATE_MAX_ATTEMPTS,
            "should make exactly UPDATE_MAX_ATTEMPTS attempts, no more and no fewer"
        );
    }

    /// The mirror-image happy path: a conflict on the first attempts must not abort the
    /// retry — it should keep trying and return the eventual success once the write stops
    /// losing the race, well within the budget.
    #[tokio::test]
    async fn retry_on_version_conflict_succeeds_once_a_later_attempt_wins() {
        let calls = std::sync::atomic::AtomicU32::new(0);
        let winning_attempt = 3u32;

        let result = retry_on_version_conflict("usr_eventually_wins", |attempt_number| {
            calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            std::future::ready(if attempt_number == winning_attempt {
                Ok(Some(User {
                    id: "usr_eventually_wins".to_string(),
                    external_id: "google|eventual".to_string(),
                    provider: "google".to_string(),
                    email: None,
                    display_name: None,
                    metadata: HashMap::new(),
                    claims: HashMap::new(),
                    status: UserStatus::Active,
                    version: attempt_number as u64 + 1,
                    created_at: Timestamp::now(),
                    updated_at: Timestamp::now(),
                }))
            } else {
                Ok(None)
            })
        })
        .await
        .expect("should eventually succeed within the budget");

        assert_eq!(result.id, "usr_eventually_wins");
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::Relaxed),
            winning_attempt,
            "should stop retrying as soon as an attempt succeeds, not keep spinning"
        );
    }

    // -----------------------------------------------------------------
    // Keyset pagination (task 08)
    // -----------------------------------------------------------------

    /// Insert a user row at an exact `created_at`, bypassing
    /// `create_user`'s clock, so ordering and `created_at` ties are
    /// deterministic in the assertions below. The timestamp binds as a typed
    /// value for the same reason it does in [`PostgresRepository::list_users`]
    /// — the column is TIMESTAMPTZ.
    async fn insert_user_at(pool: &PgPool, id: &str, external_id: &str, created_at: Timestamp) {
        sqlx::query(
            "INSERT INTO users (id, external_id, provider, email, display_name, metadata, claims, status, version, created_at, updated_at) \
             VALUES ($1, $2, 'mock', NULL, NULL, '{}', '{}', 'active', 1, $3, $3)",
        )
        .bind(id)
        .bind(external_id)
        .bind(created_at.to_sqlx())
        .execute(pool)
        .await
        .expect("seeded user row inserts");
    }

    /// Seed six users whose `created_at` values descend in known steps, two
    /// of which share one timestamp to exercise the `id` tiebreaker. Expected
    /// listing order (newest first): usr_p5, usr_tie_b, usr_tie_a, usr_p3,
    /// usr_p2, usr_p1.
    async fn seed_ordered_users(repo: &PostgresRepository) -> Vec<String> {
        let stamps = [
            ("usr_p1", "2026-01-01T00:00:01Z"),
            ("usr_p2", "2026-01-01T00:00:02Z"),
            ("usr_p3", "2026-01-01T00:00:03Z"),
            ("usr_tie_a", "2026-01-01T00:00:05Z"),
            ("usr_tie_b", "2026-01-01T00:00:05Z"),
            ("usr_p5", "2026-01-01T00:00:06Z"),
        ];
        for (id, ts) in &stamps {
            let created_at: Timestamp = ts.parse().expect("seed timestamps are valid RFC 3339");
            insert_user_at(&repo.pool, id, &format!("ext-{id}"), created_at).await;
        }
        vec![
            "usr_p5".into(),
            "usr_tie_b".into(),
            "usr_tie_a".into(),
            "usr_p3".into(),
            "usr_p2".into(),
            "usr_p1".into(),
        ]
    }

    /// Walk pages of `limit`, returning every id in visit order.
    async fn walk(repo: &PostgresRepository, limit: u32) -> Vec<String> {
        let mut seen = Vec::new();
        let mut cursor: Option<String> = None;
        let mut pages = 0;
        loop {
            pages += 1;
            assert!(pages <= 1000, "traversal must terminate");
            let page = repo
                .list_users(cursor.as_deref(), limit)
                .await
                .expect("each page succeeds");
            assert!(page.users.len() <= limit as usize);
            seen.extend(page.users.iter().map(|u| u.id.clone()));
            match page.next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        seen
    }

    /// Mirrors the SQLite traversal coverage: page boundaries landing inside
    /// a tie group must resume through the id tiebreaker without dropping or
    /// repeating rows.
    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn keyset_pages_preserve_created_desc_ordering_across_boundaries() {
        let repo = create_isolated_schema_repo("oidc_adapter_test_keyset_ordering").await;
        let expected = seed_ordered_users(&repo).await;

        // Page boundaries land inside the tie group and between plain rows.
        assert_eq!(
            walk(&repo, 2).await,
            expected,
            "limit=2 traversal order across boundaries"
        );
        assert_eq!(walk(&repo, 4).await, expected, "limit=4 traversal order");
    }

    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn keyset_traversal_is_exact_with_no_duplicates_or_skips() {
        let repo = create_isolated_schema_repo("oidc_adapter_test_keyset_exact").await;
        let expected = seed_ordered_users(&repo).await;

        let seen = walk(&repo, 1).await;
        assert_eq!(seen.len(), expected.len());
        assert_eq!(
            seen.iter().collect::<std::collections::HashSet<_>>().len(),
            expected.len(),
            "no duplicates across adjacent pages"
        );
        assert_eq!(seen, expected);
    }

    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn short_final_page_carries_null_cursor_and_exact_fit_has_no_empty_trailer() {
        let repo = create_isolated_schema_repo("oidc_adapter_test_keyset_boundary").await;
        seed_ordered_users(&repo).await;

        // 6 rows at limit 4: full page, then a short final page.
        let page_one = repo.list_users(None, 4).await.expect("page one");
        assert_eq!(page_one.users.len(), 4);
        let cursor = page_one.next_cursor.expect("more remain after a full page");
        let page_two = repo.list_users(Some(&cursor), 4).await.expect("page two");
        assert_eq!(page_two.users.len(), 2, "short final page");
        assert!(
            page_two.next_cursor.is_none(),
            "short final page is exhausted"
        );

        // Exactly-fitting listing: one full page with a null cursor, so there
        // is no dangling cursor to follow and no empty trailer page.
        let whole = repo.list_users(None, 6).await.expect("whole listing");
        assert_eq!(whole.users.len(), 6);
        assert!(whole.next_cursor.is_none());
        // Resuming *strictly after* the final row yields an empty exhausted
        // page; an absent cursor cannot play this role — by contract it
        // restarts the listing from the first page.
        let last = whole.users.last().expect("a non-empty page has a last row");
        let past_end = KeysetCursor::new(last.created_at, last.id.clone()).encode();
        let past = repo
            .list_users(Some(&past_end), 6)
            .await
            .expect("resume after the final row");
        assert!(past.users.is_empty());
        assert!(past.next_cursor.is_none(), "nothing follows the last row");
    }

    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn tampered_cursor_is_invalid_request_not_a_silent_first_page() {
        let repo = create_isolated_schema_repo("oidc_adapter_test_keyset_tamper").await;

        for bad_cursor in ["garbage", "", "aGVsbG8="] {
            let err = repo
                .list_users(Some(bad_cursor), 5)
                .await
                .expect_err("tampered cursors are rejected before any query runs");
            match err {
                Error::InvalidRequest { .. } => {}
                other => panic!("expected InvalidRequest for {bad_cursor:?}, got {other:?}"),
            }
        }
    }

    // -----------------------------------------------------------------
    // Denied-DDL degrade classification
    // -----------------------------------------------------------------

    /// The migration-invariant probe must accept precisely the schema that `MIGRATIONS`
    /// guarantees: the `users` and `sessions` tables, both OAuth 2.1 tables, a unique partial
    /// identity index, the optimistic-locking `version` column, and each of the six
    /// multi-audience columns. This test requires a local Postgres service via `DATABASE_URL`.
    #[tokio::test]
    async fn migration_invariant_probe_rejects_incomplete_or_wrong_indexes() {
        let Ok(base_url) = std::env::var("DATABASE_URL") else {
            eprintln!(
                "skipping migration_invariant_probe_rejects_incomplete_or_wrong_indexes: \
                 DATABASE_URL is not set"
            );
            return;
        };

        // A complete copy of the schema elsewhere in the database must not vouch for this
        // one: index names are unique only within a schema.
        let neighbour = "oidc_adapter_test_migration_invariants_neighbour";
        reset_schema(&base_url, neighbour).await;
        create_pool(&url_with_search_path(&base_url, neighbour), 1, true)
            .await
            .expect("migrate neighbouring schema")
            .close()
            .await;

        let schema = "oidc_adapter_test_migration_invariants";
        reset_schema(&base_url, schema).await;
        let url = url_with_search_path(&base_url, schema);
        let pool = create_pool(&url, 1, true)
            .await
            .expect("migrate isolated schema");

        assert!(
            migration_invariants_hold(&pool).await,
            "the complete migration schema must satisfy the probe"
        );

        sqlx::query("DROP TABLE sessions")
            .execute(&pool)
            .await
            .expect("drop sessions table");
        assert!(
            !migration_invariants_hold(&pool).await,
            "a missing sessions table must fail the probe"
        );
        sqlx::raw_sql(MIGRATIONS)
            .execute(&pool)
            .await
            .expect("restore complete migration schema");

        sqlx::query("DROP TABLE users CASCADE")
            .execute(&pool)
            .await
            .expect("drop users table");
        assert!(
            !migration_invariants_hold(&pool).await,
            "a missing users table must fail the probe"
        );
        sqlx::raw_sql(MIGRATIONS)
            .execute(&pool)
            .await
            .expect("restore complete migration schema");

        // Each OAuth 2.1 table is required on its own.
        for table in ["oauth_auth_transactions", "oauth_auth_codes"] {
            sqlx::query(sqlx::AssertSqlSafe(format!("DROP TABLE {table}")))
                .execute(&pool)
                .await
                .expect("drop oauth table");
            assert!(
                !migration_invariants_hold(&pool).await,
                "a missing {table} table must fail the probe"
            );
            sqlx::raw_sql(MIGRATIONS)
                .execute(&pool)
                .await
                .expect("restore complete migration schema");
            assert!(
                migration_invariants_hold(&pool).await,
                "the restored schema must satisfy the probe after recreating {table}"
            );
        }

        sqlx::query("DROP INDEX idx_users_external_id_provider")
            .execute(&pool)
            .await
            .expect("drop partial unique index");
        assert!(
            !migration_invariants_hold(&pool).await,
            "a missing identity index must fail the probe"
        );

        sqlx::query("CREATE INDEX idx_users_external_id_provider ON users (external_id, provider)")
            .execute(&pool)
            .await
            .expect("create non-unique full index");
        assert!(
            !migration_invariants_hold(&pool).await,
            "a non-unique full identity index must fail the probe"
        );

        sqlx::query("DROP INDEX idx_users_external_id_provider")
            .execute(&pool)
            .await
            .expect("drop non-unique full index");
        sqlx::query(
            "CREATE UNIQUE INDEX idx_users_external_id_provider \
             ON users (external_id, provider)",
        )
        .execute(&pool)
        .await
        .expect("create unique full index");
        assert!(
            !migration_invariants_hold(&pool).await,
            "a unique but non-partial identity index must fail the probe"
        );

        sqlx::query("DROP INDEX idx_users_external_id_provider")
            .execute(&pool)
            .await
            .expect("drop unique full index");
        sqlx::query(
            "CREATE UNIQUE INDEX idx_users_external_id_provider \
             ON users (external_id, provider) WHERE status != 'deleted'",
        )
        .execute(&pool)
        .await
        .expect("restore unique partial index");
        sqlx::query("ALTER TABLE users DROP COLUMN version")
            .execute(&pool)
            .await
            .expect("drop version column");
        assert!(
            !migration_invariants_hold(&pool).await,
            "a schema without users.version must fail the probe"
        );

        // Each multi-audience column is required on its own: a schema migrated
        // out of band up to (but not including) this change must not pass.
        for (table, column) in MULTI_AUDIENCE_COLUMNS {
            sqlx::raw_sql(MIGRATIONS)
                .execute(&pool)
                .await
                .expect("restore complete migration schema");
            assert!(
                migration_invariants_hold(&pool).await,
                "the restored schema must satisfy the probe before dropping {table}.{column}"
            );
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "ALTER TABLE {table} DROP COLUMN {column}"
            )))
            .execute(&pool)
            .await
            .expect("drop multi-audience column");
            assert!(
                !migration_invariants_hold(&pool).await,
                "a schema without {table}.{column} must fail the probe"
            );
        }
    }

    /// [`is_insufficient_privilege_code`] must route on the exact SQLSTATE, not "some error
    /// occurred": the insufficient-privilege code (`42501`) reads `true` (degrade path), a
    /// differently-coded failure (here, `undefined_table`, `42P01`) and the no-code case both
    /// read `false` (fail-fast) — proving the branch is genuinely conditional on the code
    /// rather than firing on every migration error.
    #[test]
    fn is_insufficient_privilege_code_routes_only_42501_to_degrade() {
        assert!(
            is_insufficient_privilege_code(Some(INSUFFICIENT_PRIVILEGE_SQLSTATE)),
            "the insufficient-privilege SQLSTATE must route to the degrade branch"
        );
        assert!(
            !is_insufficient_privilege_code(Some("42P01")),
            "a differently-coded database error (undefined_table) must fail fast, not degrade"
        );
        assert!(
            !is_insufficient_privilege_code(None),
            "a database error carrying no code at all must fail fast, not degrade"
        );
    }

    // -----------------------------------------------------------------
    // `create_pool` migrate-on-startup behaviour
    // -----------------------------------------------------------------

    /// Appends a `search_path` connection option to `base_url` so a pool built from the
    /// returned URL operates entirely inside `schema_name`, isolated from `public` and from
    /// every other test's schema. Uses `?options=-c search_path=...` (URL-encoded), the query
    /// form `sqlx::postgres::PgConnectOptions` parses into the same libpq startup option that
    /// [`create_isolated_schema_repo`] sets programmatically via `.options(...)`.
    fn url_with_search_path(base_url: &str, schema_name: &str) -> String {
        let separator = if base_url.contains('?') { '&' } else { '?' };
        format!("{base_url}{separator}options=-c%20search_path%3D{schema_name}")
    }

    /// Drops and recreates `schema_name` against `base_url` (default search_path), so each
    /// caller below starts from a guaranteed-empty schema regardless of what a previous test
    /// run left behind. Connects with `run_migrations = false` since this only manages the
    /// schema itself, not its tables.
    async fn reset_schema(base_url: &str, schema_name: &str) {
        let pool = create_pool(base_url, 1, false)
            .await
            .expect("failed to connect to DATABASE_URL for schema bootstrap");
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "DROP SCHEMA IF EXISTS {schema_name} CASCADE"
        )))
        .execute(&pool)
        .await
        .expect("drop test schema");
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema_name}")))
            .execute(&pool)
            .await
            .expect("create test schema");
        pool.close().await;
    }

    /// Gated on `DATABASE_URL` (skips cleanly, rather than failing, when unset, so
    /// `cargo nextest run --workspace` stays green without a live database configured).
    /// Proves both halves of the migrate-on-startup contract in one run against a real
    /// Postgres instance: `create_pool(url, n, true)` alone — no explicit `raw_sql(MIGRATIONS)`
    /// call, unlike every other test in this module — leaves a fresh schema able to serve
    /// `create_user`/`get_user_by_id`; `create_pool(url, n, false)` against a separate fresh
    /// schema is negative-space coverage that the migration is genuinely conditional, not
    /// always-on — it must leave the `users`/`sessions` tables absent.
    #[tokio::test]
    async fn create_pool_migrates_on_startup_and_run_migrations_false_stays_bare() {
        let Ok(base_url) = std::env::var("DATABASE_URL") else {
            eprintln!(
                "skipping create_pool_migrates_on_startup_and_run_migrations_false_stays_bare: \
                 DATABASE_URL is not set"
            );
            return;
        };

        // `run_migrations = true`, alone, must leave a working schema.
        let migrated_schema = "oidc_adapter_test_migrate_on_startup_true";
        reset_schema(&base_url, migrated_schema).await;
        let migrated_url = url_with_search_path(&base_url, migrated_schema);
        let pool = create_pool(&migrated_url, 2, true)
            .await
            .expect("create_pool(url, n, true) should connect and migrate a fresh schema");
        let repo = PostgresRepository::new(pool, TEST_REUSE_RETENTION_SECS);

        let created = repo
            .create_user(&NewUser {
                external_id: "google|pg_migrate_on_startup_test".to_string(),
                provider: "google".to_string(),
                email: Some("migrate_on_startup@example.com".to_string()),
                display_name: None,
            })
            .await
            .expect("create_user should succeed once create_pool alone has migrated the schema");
        let fetched = repo
            .get_user_by_id(&created.id)
            .await
            .expect("get_user_by_id")
            .expect("the created user must round-trip");
        assert_eq!(fetched.id, created.id, "round-tripped user id must match");
        assert_eq!(
            fetched.external_id, created.external_id,
            "round-tripped user external_id must match"
        );

        // `run_migrations = false`, against a separate fresh schema, must leave it bare.
        let bare_schema = "oidc_adapter_test_migrate_on_startup_false";
        reset_schema(&base_url, bare_schema).await;
        let bare_url = url_with_search_path(&base_url, bare_schema);
        let bare_pool = create_pool(&bare_url, 2, false)
            .await
            .expect("create_pool(url, n, false) should still connect without migrating");

        let row = sqlx::query(
            "SELECT to_regclass('users')::text AS users_reg, \
                    to_regclass('sessions')::text AS sessions_reg",
        )
        .fetch_one(&bare_pool)
        .await
        .expect("probing for the tables should succeed even though neither exists");
        let users_reg: Option<String> = row.try_get("users_reg").expect("users_reg column");
        let sessions_reg: Option<String> =
            row.try_get("sessions_reg").expect("sessions_reg column");
        assert!(
            users_reg.is_none(),
            "run_migrations = false must not create the users table"
        );
        assert!(
            sessions_reg.is_none(),
            "run_migrations = false must not create the sessions table"
        );
    }

    // -----------------------------------------------------------------------
    // Refresh-token rotation and reuse detection (task 03)
    // -----------------------------------------------------------------------

    use oidc_exchange_test_utils::session_contract;

    /// The `sessions.user_id` foreign key requires the fixture users the
    /// shared suite writes sessions for to exist first. Seeds them directly
    /// (their ids are fixed by the harness, while `create_user` mints its
    /// own), relying on the DDL defaults for status/metadata/claims.
    async fn seed_fixture_users(repo: &PostgresRepository, user_ids: &[&str]) {
        for user_id in user_ids {
            let inserted = sqlx::query(
                "INSERT INTO users (id, external_id, provider) VALUES ($1, $2, 'conformance') \
                 ON CONFLICT (id) DO NOTHING",
            )
            .bind(user_id)
            .bind(format!("external|{user_id}"))
            .execute(&repo.pool)
            .await
            .expect("seed fixture user");
            assert!(
                inserted.rows_affected() <= 1,
                "seeding {user_id} may not insert more than one row"
            );
        }
    }

    /// Insert a pre-rotation (legacy) session row exactly the way the
    /// pre-migration schema would have written it: NULL `family_id`,
    /// generation 0, NULL `rotated_at`.
    async fn seed_legacy_session(repo: &PostgresRepository, token_hash: &str, user_id: &str) {
        seed_fixture_users(repo, &[user_id]).await;
        let now = Timestamp::now();
        let expires_at = now + SignedDuration::from_hours(24);
        sqlx::query(
            "INSERT INTO sessions (refresh_token_hash, user_id, family_id, generation, provider, expires_at, rotated_at, device_id, user_agent, ip_address, created_at) \
             VALUES ($1, $2, NULL, 0, 'google', $3, NULL, NULL, NULL, NULL, $4)",
        )
        .bind(token_hash)
        .bind(user_id)
        .bind(expires_at.to_sqlx())
        .bind(now.to_sqlx())
        .execute(&repo.pool)
        .await
        .expect("seed legacy session row");
    }

    async fn retired_count(repo: &PostgresRepository) -> i64 {
        let row = sqlx::query("SELECT COUNT(*) AS count FROM retired_refresh_tokens")
            .fetch_one(&repo.pool)
            .await
            .expect("count retirement records");
        row.try_get::<i64, _>("count").expect("count column")
    }

    /// The full SR1–SR5 shared suite against the Postgres store. One tag
    /// namespaces every fixture the suite creates; the isolated schema keeps
    /// concurrent ignored-test processes from touching each other's rows.
    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn postgres_session_store_meets_sr1_through_sr5() {
        let repo = create_isolated_schema_repo("oidc_pg_session_conformance").await;
        seed_fixture_users(
            &repo,
            &[
                "usr_conformance",
                "usr_shared",
                session_contract::LISTING_USER,
                session_contract::LISTING_OTHER_USER,
            ],
        )
        .await;
        // The multi-audience assertions derive per-user ids from their
        // sub-tags; `sessions.user_id` references `users(id)`, so seed them.
        let tag = "postgres-session-conformance";
        let derived: Vec<String> = [
            ("binding", "owner"),
            ("bykind", "owner"),
            ("bykind", "other"),
            ("scopes", "owner"),
            ("scoperace", "owner"),
        ]
        .iter()
        .map(|(sub, label)| session_contract::fixture_user_id(&format!("{tag}:{sub}"), label))
        .collect();
        let derived: Vec<&str> = derived.iter().map(String::as_str).collect();
        seed_fixture_users(&repo, &derived).await;
        session_contract::assert_full_conformance(&repo, tag).await;
    }

    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn sign_out_ends_a_session_that_is_being_refreshed() {
        let repo = create_isolated_schema_repo("oidc_pg_sign_out").await;
        let sessions = PostgresRepository::new(repo.pool.clone(), TEST_REUSE_RETENTION_SECS);
        revoke_contract::assert_sign_out_ends_a_session_that_is_being_refreshed(repo, sessions)
            .await;
    }

    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn a_replaced_token_works_in_its_grace_period() {
        let repo = create_isolated_schema_repo("oidc_pg_grace").await;
        let sessions = PostgresRepository::new(repo.pool.clone(), TEST_REUSE_RETENTION_SECS);
        grace_contract::assert_a_replaced_token_works_in_its_grace_period(repo, sessions).await;
    }

    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn a_replaced_token_is_reuse_after_its_grace_period() {
        let repo = create_isolated_schema_repo("oidc_pg_grace_over").await;
        let sessions = PostgresRepository::new(repo.pool.clone(), TEST_REUSE_RETENTION_SECS);
        grace_contract::assert_a_replaced_token_is_reuse_after_its_grace_period(repo, sessions)
            .await;
    }

    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn sign_out_ends_a_session_from_before_rotation() {
        let repo = create_isolated_schema_repo("oidc_pg_sign_out_legacy").await;
        let user = revoke_contract::create_user(&repo).await;
        for token in revoke_contract::PRE_ROTATION_TOKENS {
            seed_legacy_session(&repo, &session_contract::fixture_hash(token), &user).await;
        }
        let sessions = PostgresRepository::new(repo.pool.clone(), TEST_REUSE_RETENTION_SECS);
        revoke_contract::assert_sign_out_ends_a_session_from_before_rotation(repo, sessions).await;
    }

    /// The full OA1–OA8 shared OAuth 2.1 suite against the Postgres store,
    /// including sweep reclamation by `cleanup_expired_sessions`. The OAuth
    /// tables carry no foreign key to `users`, so no fixture users are
    /// seeded. The isolated schema is recreated per run, so the suite's
    /// deterministic, replay-retained codes never collide with a previous
    /// run's.
    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn postgres_oauth21_store_meets_oa1_through_oa8() {
        let repo = create_isolated_schema_repo("oidc_pg_oauth21_conformance").await;
        oidc_exchange_test_utils::oauth21_contract::assert_full_oauth21_conformance(
            &repo,
            "postgres-oauth21-conformance",
        )
        .await;
    }

    /// A legacy row's first redemption swaps atomically but writes no
    /// retirement record — there is no prior generation to detect reuse
    /// against — and the presented hash reads Unknown afterwards. The
    /// replacement carries the caller's newly-minted family; nothing here
    /// synthesizes one.
    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn legacy_row_first_redemption_swaps_without_retirement_record() {
        let repo = create_isolated_schema_repo("oidc_pg_legacy_first_redemption").await;
        let legacy_hash = session_contract::fixture_hash("postgres-legacy:first-redemption");
        seed_legacy_session(&repo, &legacy_hash, "usr_legacy").await;

        // Classification is storage-factual: the sentinel-carrying row is Live.
        let live = repo
            .resolve_refresh_token(&legacy_hash)
            .await
            .expect("resolve legacy row");
        match &live {
            RefreshResolution::Live(session) => {
                assert_eq!(session.family_id, "", "sentinel family on read");
                assert_eq!(session.generation, 0);
                assert_eq!(session.rotated_at, None);
            }
            other => panic!("the stored legacy row must resolve Live, got {other:?}"),
        }

        let base = Timestamp::now();
        let new_family = session_contract::fixture_family_id("postgres-legacy:new-fam");
        assert!(is_valid_family_id(&new_family));
        if let RefreshResolution::Live(legacy) = &live {
            let replacement = Session {
                refresh_token_hash: Secret::new(format!("{legacy_hash}-next")),
                family_id: new_family.clone(),
                generation: 0,
                rotated_at: None,
                expires_at: base + SignedDuration::from_hours(24),
                created_at: base,
                ..legacy.clone()
            };

            let won = repo
                .rotate_refresh_token(&legacy_hash, &replacement)
                .await
                .expect("legacy first-redemption swap");
            assert!(won, "an uncontended legacy redemption must win its CAS");

            assert_eq!(
                repo.resolve_refresh_token(&legacy_hash)
                    .await
                    .expect("resolve consumed hash"),
                RefreshResolution::Unknown,
                "a consumed legacy row has no retained record and must read Unknown"
            );
            match repo
                .resolve_refresh_token(replacement.refresh_token_hash.expose())
                .await
                .expect("resolve replacement")
            {
                RefreshResolution::Live(session) => {
                    assert_eq!(session.family_id, new_family);
                    assert_eq!(session.user_id, "usr_legacy");
                }
                other => panic!("replacement must be Live, got {other:?}"),
            }
            assert_eq!(
                retired_count(&repo).await,
                0,
                "a legacy first redemption must not leave a retirement record"
            );
        } else {
            unreachable!("checked Live above");
        }
    }

    /// A revocation that Postgres ends to break a deadlock is tried again. Another
    /// transaction holds the family's retirement record while the revocation
    /// deletes the live session, and then waits for that session: Postgres
    /// aborts the revocation, which waited first, with `40P01`.
    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn a_revocation_that_deadlocks_is_retried() {
        let repo = create_isolated_schema_repo("oidc_pg_deadlock").await;
        seed_fixture_users(&repo, &["usr_deadlock"]).await;
        let chain = session_contract::family_chain("postgres:deadlock", 0, "usr_deadlock");
        repo.store_refresh_token(&chain.gen0)
            .await
            .expect("store gen0");
        assert!(repo
            .rotate_refresh_token(chain.gen0.refresh_token_hash.expose(), &chain.gen1)
            .await
            .expect("rotate"));
        let family = chain.gen0.family_id.as_str();

        let mut other = repo.pool.begin().await.expect("begin");
        // This side must not be the one that detects the deadlock.
        sqlx::query("SET LOCAL deadlock_timeout = '30s'")
            .execute(&mut *other)
            .await
            .expect("deadlock_timeout");
        sqlx::query("SELECT 1 FROM retired_refresh_tokens WHERE family_id = $1 FOR UPDATE")
            .bind(family)
            .execute(&mut *other)
            .await
            .expect("lock the retirement record");

        let crossing = async {
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            sqlx::query("SELECT 1 FROM sessions WHERE family_id = $1 FOR UPDATE")
                .bind(family)
                .execute(&mut *other)
                .await
                .expect("lock the session once the revocation gave it up");
            other.rollback().await.expect("rollback");
        };
        let (revoked, ()) = tokio::join!(repo.revoke_family("usr_deadlock", family), crossing);
        assert_eq!(revoked.expect("revoke"), 2);
        assert!(repo
            .get_session_by_refresh_token(&chain.gen1.refresh_token_hash)
            .await
            .expect("read")
            .is_none());
    }

    /// Transaction rollback: when the replacement insert fails mid-transaction
    /// (its hash colliding with an existing live row), the whole unit rolls
    /// back — the live generation the delete removed comes back, and no
    /// orphaned retirement record is left behind (SR2's all-or-nothing rule
    /// under a real failure, not just a lost CAS).
    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn failed_replacement_insert_rolls_back_delete_and_retirement() {
        let repo = create_isolated_schema_repo("oidc_pg_rollback").await;
        seed_fixture_users(&repo, &["usr_rollback", "usr_blocker"]).await;
        let chain = session_contract::family_chain("postgres:rollback", 0, "usr_rollback");
        repo.store_refresh_token(&chain.gen0)
            .await
            .expect("store gen0");

        // An unrelated live row already occupying the replacement's hash: the
        // mid-transaction collision that forces the rollback.
        let blocker = Session {
            refresh_token_hash: chain.gen1.refresh_token_hash.clone(),
            family_id: session_contract::fixture_family_id("postgres:rollback:blocker-fam"),
            user_id: "usr_blocker".to_string(),
            ..chain.gen1.clone()
        };
        repo.store_refresh_token(&blocker)
            .await
            .expect("store blocker");

        let result = repo
            .rotate_refresh_token(chain.gen0.refresh_token_hash.expose(), &chain.gen1)
            .await;
        assert!(
            result.is_err(),
            "the colliding insert must fail the transaction"
        );

        // Rollback completeness, checked three ways: the deleted live
        // generation is present again, no retirement record for it exists,
        // and the blocking row is untouched.
        assert_eq!(
            repo.get_session_by_refresh_token(&chain.gen0.refresh_token_hash)
                .await
                .expect("read gen0 after rollback"),
            Some(chain.gen0),
            "the delete must have been rolled back with the rest of the transaction"
        );
        assert_eq!(
            retired_count(&repo).await,
            0,
            "no orphaned retirement record may survive the rollback"
        );
        assert!(
            repo.get_session_by_refresh_token(&blocker.refresh_token_hash)
                .await
                .expect("read blocker after rollback")
                .is_some(),
            "the blocking row must be untouched"
        );
    }

    /// Cleanup sweeps expired sessions and expired retirement records alike,
    /// its count covering both tables. Runs in an isolated schema so the
    /// exact global counts cannot be disturbed by a concurrently running
    /// ignored test.
    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn cleanup_counts_expired_sessions_and_retired_records_together() {
        let repo = create_isolated_schema_repo("oidc_pg_cleanup").await;
        seed_fixture_users(&repo, &["usr_cleanup"]).await;
        let chain = session_contract::family_chain("postgres:cleanup", 0, "usr_cleanup");
        repo.store_refresh_token(&chain.gen0)
            .await
            .expect("store gen0");
        assert!(
            repo.rotate_refresh_token(chain.gen0.refresh_token_hash.expose(), &chain.gen1)
                .await
                .expect("rotate"),
            "rotation must win"
        );

        // Force-expire everything by rewriting the timestamps in place: the
        // live generation, and the retention deadline of the retirement record.
        let past = Timestamp::now() - SignedDuration::from_hours(2);
        sqlx::query("UPDATE sessions SET expires_at = $1 WHERE refresh_token_hash = $2")
            .bind(past.to_sqlx())
            .bind(chain.gen1.refresh_token_hash.expose().clone())
            .execute(&repo.pool)
            .await
            .expect("expire live generation");
        sqlx::query(
            "UPDATE retired_refresh_tokens SET expires_at = $1 WHERE refresh_token_hash = $2",
        )
        .bind(past.to_sqlx())
        .bind(chain.gen0.refresh_token_hash.expose().clone())
        .execute(&repo.pool)
        .await
        .expect("expire retirement record");

        let removed = repo.cleanup_expired_sessions().await.expect("cleanup");
        assert_eq!(
            removed, 2,
            "cleanup must count one expired session plus one expired retirement record"
        );
        assert_eq!(retired_count(&repo).await, 0);
        assert_eq!(
            repo.count_active_sessions().await.expect("active count"),
            0,
            "nothing live remains after the sweep"
        );
        assert_eq!(
            repo.cleanup_expired_sessions()
                .await
                .expect("second cleanup"),
            0,
            "a second sweep over a clean store reports zero"
        );
    }

    /// `revoke_all_user_sessions` removes the user's live generations *and*
    /// their retained retirement records, leaving other users untouched.
    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn revoke_all_user_sessions_sweeps_retired_records_of_that_user_only() {
        let repo = create_isolated_schema_repo("oidc_pg_revoke_all").await;
        seed_fixture_users(&repo, &["usr_mine", "usr_theirs"]).await;
        let mine = session_contract::family_chain("postgres:revoke-all", 0, "usr_mine");
        let theirs = session_contract::family_chain("postgres:revoke-all", 1, "usr_theirs");
        repo.store_refresh_token(&mine.gen0)
            .await
            .expect("store mine");
        repo.store_refresh_token(&theirs.gen0)
            .await
            .expect("store theirs");
        assert!(
            repo.rotate_refresh_token(mine.gen0.refresh_token_hash.expose(), &mine.gen1)
                .await
                .expect("rotate mine"),
            "my rotation must win"
        );
        assert!(
            repo.rotate_refresh_token(theirs.gen0.refresh_token_hash.expose(), &theirs.gen1)
                .await
                .expect("rotate theirs"),
            "their rotation must win"
        );
        assert_eq!(retired_count(&repo).await, 2, "one record per rotation");

        repo.revoke_all_user_sessions("usr_mine")
            .await
            .expect("revoke all mine");

        assert_eq!(
            repo.resolve_refresh_token(mine.gen1.refresh_token_hash.expose())
                .await
                .expect("resolve my live"),
            RefreshResolution::Unknown,
            "my live generation must be gone"
        );
        assert_eq!(
            repo.resolve_refresh_token(mine.gen0.refresh_token_hash.expose())
                .await
                .expect("resolve my retired"),
            RefreshResolution::Unknown,
            "my retirement record must be gone"
        );
        match repo
            .resolve_refresh_token(theirs.gen1.refresh_token_hash.expose())
            .await
            .expect("resolve their live")
        {
            RefreshResolution::Live(session) => assert_eq!(session.user_id, "usr_theirs"),
            other => panic!("another user's family must survive my revocation, got {other:?}"),
        }
        assert_eq!(
            retired_count(&repo).await,
            1,
            "only the other user's retirement record remains"
        );
    }

    /// The migration upgrades a `sessions` table that predates the family
    /// columns without touching its rows, is safe to re-run, and legacy rows
    /// read back through the domain type with the sentinel values.
    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn session_family_column_migration_upgrades_legacy_table_and_is_idempotent() {
        let repo = create_isolated_schema_repo("oidc_pg_family_migration").await;

        // Simulate the pre-rotation schema: drop the family columns (and any
        // data depending on them being set), then re-run the idempotent
        // migration statements twice.
        sqlx::query(
            "INSERT INTO users (id, external_id, provider) \
             VALUES ('usr_pg_legacy', 'external|pg_legacy', 'google')",
        )
        .execute(&repo.pool)
        .await
        .expect("seed user for legacy row");
        let now = Timestamp::now();
        sqlx::query(
            "INSERT INTO sessions (refresh_token_hash, user_id, provider, expires_at, created_at) \
             VALUES ('legacy-hash', 'usr_pg_legacy', 'google', $1, $2)",
        )
        .bind((now + SignedDuration::from_hours(1)).to_sqlx())
        .bind(now.to_sqlx())
        .execute(&repo.pool)
        .await
        .expect("insert legacy-shaped row");
        sqlx::query("ALTER TABLE sessions DROP COLUMN family_id")
            .execute(&repo.pool)
            .await
            .expect("drop family_id to simulate the pre-rotation table");
        sqlx::query("ALTER TABLE sessions DROP COLUMN generation")
            .execute(&repo.pool)
            .await
            .expect("drop generation to simulate the pre-rotation table");
        sqlx::query("ALTER TABLE sessions DROP COLUMN rotated_at")
            .execute(&repo.pool)
            .await
            .expect("drop rotated_at to simulate the pre-rotation table");

        for _ in 0..2 {
            sqlx::raw_sql(MIGRATIONS)
                .execute(&repo.pool)
                .await
                .expect("re-running the migration block should not error");
        }

        let legacy = repo
            .get_session_by_refresh_token(&Secret::new("legacy-hash".to_string()))
            .await
            .expect("read migrated legacy row")
            .expect("migrated row must survive");
        assert_eq!(
            legacy.family_id, "",
            "NULL column lands on the empty sentinel"
        );
        assert!(!is_valid_family_id(&legacy.family_id));
        assert_eq!(legacy.generation, 0);
        assert_eq!(legacy.rotated_at, None);

        // And the upgraded table accepts canonical rows.
        let canonical = session_contract::generation_session(
            "usr_pg_legacy",
            &session_contract::fixture_family_id("postgres-migration:new-row"),
            0,
            "canonical-hash".to_string(),
            now + SignedDuration::from_hours(1),
            now,
            None,
        );
        repo.store_refresh_token(&canonical)
            .await
            .expect("store canonical row post-migration");
        assert_eq!(
            repo.resolve_refresh_token(canonical.refresh_token_hash.expose())
                .await
                .expect("resolve canonical row"),
            RefreshResolution::Live(canonical),
            "the upgraded table must accept and classify canonical rows"
        );
    }

    // -----------------------------------------------------------------
    // Multi-audience session binding (adapter-local)
    // -----------------------------------------------------------------

    fn assert_multi_audience_defaults(session: &Session, context: &str) {
        assert_eq!(
            session.session_kind,
            SessionKind::FirstParty,
            "{context}: session_kind"
        );
        assert_eq!(session.audience, "", "{context}: audience");
        assert_eq!(session.client_id, None, "{context}: client_id");
        assert_eq!(session.client_name, None, "{context}: client_name");
        assert!(session.scopes.is_empty(), "{context}: scopes");
    }

    /// Rows written without the multi-audience columns (pre-rotation NULL and
    /// empty `family_id` rows, and a retirement record without
    /// `session_kind`) read back with the defaults, match `FirstParty` in
    /// `revoke_user_sessions_by_kind`, and survive `OauthClient`.
    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn legacy_rows_default_to_first_party_and_survive_oauth_kind_revocation() {
        let repo = create_isolated_schema_repo("oidc_pg_legacy_kind").await;
        let user = "usr_pg_legacy_kind";
        let null_family = session_contract::fixture_hash("postgres-kind:null-family");
        let empty_family = session_contract::fixture_hash("postgres-kind:empty-family");
        let legacy_retired = session_contract::fixture_hash("postgres-kind:legacy-retired");
        seed_legacy_session(&repo, &null_family, user).await;
        let now = Timestamp::now();
        sqlx::query(
            "INSERT INTO sessions (refresh_token_hash, user_id, family_id, generation, provider, expires_at, created_at) \
             VALUES ($1, $2, '', 0, 'google', $3, $4)",
        )
        .bind(&empty_family)
        .bind(user)
        .bind((now + SignedDuration::from_hours(24)).to_sqlx())
        .bind(now.to_sqlx())
        .execute(&repo.pool)
        .await
        .expect("seed empty-family session row");
        sqlx::query(
            "INSERT INTO retired_refresh_tokens (refresh_token_hash, family_id, user_id, successor_hash, retired_at, expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(&legacy_retired)
        .bind(session_contract::fixture_family_id("postgres-kind:legacy-fam"))
        .bind(user)
        .bind(session_contract::fixture_hash("postgres-kind:legacy-successor"))
        .bind(now.to_sqlx())
        .bind((now + SignedDuration::from_hours(1)).to_sqlx())
        .execute(&repo.pool)
        .await
        .expect("seed legacy retirement record");

        for hash in [&null_family, &empty_family] {
            let session = repo
                .get_session_by_refresh_token(&Secret::new(hash.clone()))
                .await
                .expect("read legacy row")
                .expect("legacy row present");
            assert_eq!(session.family_id, "", "pre-rotation sentinel");
            assert_multi_audience_defaults(&session, "legacy row");
        }
        assert_eq!(
            repo.get_retired_record(&legacy_retired)
                .await
                .expect("read legacy retirement record")
                .expect("legacy retirement record present")
                .session_kind,
            SessionKind::FirstParty
        );

        // An oauth family of the same user, rotated once so it owns a
        // retirement record stamped `oauth_client`.
        let chain = session_contract::family_chain("postgres-kind", 0, user);
        let gen0 = session_contract::as_oauth_client(chain.gen0.clone(), &["mcp:read"]);
        let gen1 = session_contract::as_oauth_client(chain.gen1.clone(), &["mcp:read"]);
        repo.store_refresh_token(&gen0).await.expect("store oauth");
        assert!(repo
            .rotate_refresh_token(gen0.refresh_token_hash.expose(), &gen1)
            .await
            .expect("rotate oauth"));
        let stamped: String = sqlx::query(
            "SELECT session_kind FROM retired_refresh_tokens WHERE refresh_token_hash = $1",
        )
        .bind(gen0.refresh_token_hash.expose())
        .fetch_one(&repo.pool)
        .await
        .expect("read stamped retirement record")
        .get("session_kind");
        assert_eq!(stamped, "oauth_client", "rotation copies live.session_kind");
        assert_eq!(retired_count(&repo).await, 2);

        assert_eq!(
            repo.revoke_user_sessions_by_kind(user, SessionKind::OauthClient)
                .await
                .expect("revoke oauth"),
            1,
            "only the oauth family is counted"
        );
        for hash in [&null_family, &empty_family] {
            assert!(
                repo.get_session_by_refresh_token(&Secret::new(hash.clone()))
                    .await
                    .expect("read legacy row")
                    .is_some(),
                "a pre-rotation row must survive OauthClient revocation"
            );
        }
        assert_eq!(
            retired_count(&repo).await,
            1,
            "only the legacy (first-party) retirement record remains"
        );

        assert_eq!(
            repo.revoke_user_sessions_by_kind(user, SessionKind::FirstParty)
                .await
                .expect("revoke first-party"),
            2,
            "both pre-rotation rows match FirstParty"
        );
        assert_eq!(retired_count(&repo).await, 0);
        assert_eq!(
            repo.revoke_user_sessions_by_kind(user, SessionKind::FirstParty)
                .await
                .expect("repeat"),
            0
        );
    }

    /// An unknown `session_kind` or a `scopes` value that is not a JSON array
    /// of strings surfaces as `Error::StoreError` — never a panic and never a
    /// silent default.
    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn corrupt_multi_audience_columns_surface_as_store_errors() {
        let repo = create_isolated_schema_repo("oidc_pg_corrupt_binding").await;
        seed_fixture_users(&repo, &["usr_pg_corrupt"]).await;
        let chain = session_contract::family_chain("postgres-corrupt", 0, "usr_pg_corrupt");
        repo.store_refresh_token(&chain.gen0).await.expect("store");
        assert!(repo
            .rotate_refresh_token(chain.gen0.refresh_token_hash.expose(), &chain.gen1)
            .await
            .expect("rotate"));
        let live = Secret::new(chain.gen1.refresh_token_hash.expose().clone());

        for (column, value) in [
            ("session_kind", "'bogus'"),
            ("session_kind", "''"),
            ("scopes", r#"'{"a":1}'::jsonb"#),
            ("scopes", "'[1]'::jsonb"),
            ("scopes", "'\"a\"'::jsonb"),
        ] {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "UPDATE sessions SET {column} = {value} WHERE refresh_token_hash = $1"
            )))
            .bind(live.expose())
            .execute(&repo.pool)
            .await
            .expect("corrupt column");
            match repo.get_session_by_refresh_token(&live).await {
                Err(Error::StoreError { .. }) => {}
                other => panic!("{column} = {value} must be a store error, got {other:?}"),
            }
            sqlx::query(
                "UPDATE sessions SET session_kind = 'first_party', scopes = '[]'::jsonb \
                 WHERE refresh_token_hash = $1",
            )
            .bind(live.expose())
            .execute(&repo.pool)
            .await
            .expect("restore columns");
        }

        sqlx::query("UPDATE retired_refresh_tokens SET session_kind = 'bogus'")
            .execute(&repo.pool)
            .await
            .expect("corrupt retirement record");
        match repo
            .resolve_refresh_token(chain.gen0.refresh_token_hash.expose())
            .await
        {
            Err(Error::StoreError { .. }) => {}
            other => panic!("an unknown retired session_kind must be a store error, got {other:?}"),
        }
    }

    /// `MIGRATIONS` upgrades a schema whose `sessions` table predates the
    /// multi-audience columns and whose `retired_refresh_tokens` predates
    /// `session_kind`: existing rows survive with the defaults, re-running is
    /// idempotent, the upgraded schema satisfies the `42501` probe, and it
    /// round-trips and rotates `oauth_client` sessions.
    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn multi_audience_column_migration_upgrades_legacy_tables_and_is_idempotent() {
        let repo = create_isolated_schema_repo("oidc_pg_multi_audience_migration").await;
        let user = "usr_pg_upgrade";
        seed_fixture_users(&repo, &[user]).await;
        let legacy_family = session_contract::fixture_family_id("postgres-upgrade:legacy-fam");
        let legacy_live = session_contract::fixture_hash("postgres-upgrade:live");
        let legacy_retired = session_contract::fixture_hash("postgres-upgrade:retired");

        // Simulate the pre-change schema: drop the new columns, then write
        // rows the way the old adapter would have.
        for (table, column) in MULTI_AUDIENCE_COLUMNS {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "ALTER TABLE {table} DROP COLUMN {column}"
            )))
            .execute(&repo.pool)
            .await
            .expect("drop multi-audience column");
        }
        assert!(
            !migration_invariants_hold(&repo.pool).await,
            "the pre-change schema must fail the probe"
        );
        let now = Timestamp::now();
        sqlx::query(
            "INSERT INTO sessions (refresh_token_hash, user_id, family_id, generation, provider, expires_at, created_at) \
             VALUES ($1, $2, $3, 1, 'google', $4, $5)",
        )
        .bind(&legacy_live)
        .bind(user)
        .bind(&legacy_family)
        .bind((now + SignedDuration::from_hours(1)).to_sqlx())
        .bind(now.to_sqlx())
        .execute(&repo.pool)
        .await
        .expect("insert pre-upgrade session");
        sqlx::query(
            "INSERT INTO retired_refresh_tokens (refresh_token_hash, family_id, user_id, successor_hash, retired_at, expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(&legacy_retired)
        .bind(&legacy_family)
        .bind(user)
        .bind(&legacy_live)
        .bind(now.to_sqlx())
        .bind((now + SignedDuration::from_mins(30)).to_sqlx())
        .execute(&repo.pool)
        .await
        .expect("insert pre-upgrade retirement record");

        for _ in 0..2 {
            sqlx::raw_sql(MIGRATIONS)
                .execute(&repo.pool)
                .await
                .expect("re-running the migration block should not error");
        }
        assert!(
            migration_invariants_hold(&repo.pool).await,
            "the upgraded schema must satisfy the probe"
        );

        let live = repo
            .get_session_by_refresh_token(&Secret::new(legacy_live.clone()))
            .await
            .expect("read upgraded row")
            .expect("upgraded row survives");
        assert_eq!(live.family_id, legacy_family);
        assert_multi_audience_defaults(&live, "upgraded row");
        assert_eq!(
            repo.get_retired_record(&legacy_retired)
                .await
                .expect("read retired")
                .expect("retired present")
                .session_kind,
            SessionKind::FirstParty
        );

        // The upgraded row rotates under the scope-conditioned CAS (its
        // defaulted `'[]'::jsonb` matches an empty replacement scope list).
        let mut next = live.clone();
        next.refresh_token_hash =
            Secret::new(session_contract::fixture_hash("postgres-upgrade:next"));
        next.generation = 2;
        next.rotated_at = Some(Timestamp::now());
        assert!(repo
            .rotate_refresh_token(&legacy_live, &next)
            .await
            .expect("rotate upgraded row"));

        // And it round-trips new oauth_client sessions.
        let chain = session_contract::family_chain("postgres-upgrade", 0, user);
        let oauth = session_contract::as_oauth_client(chain.gen0.clone(), &["a", "b"]);
        repo.store_refresh_token(&oauth).await.expect("store oauth");
        let read = repo
            .get_session_by_refresh_token(&oauth.refresh_token_hash)
            .await
            .expect("read oauth")
            .expect("oauth present");
        assert_eq!(
            (
                read.session_kind,
                read.audience,
                read.client_id,
                read.client_name,
                read.scopes
            ),
            (
                oauth.session_kind,
                oauth.audience.clone(),
                oauth.client_id.clone(),
                oauth.client_name.clone(),
                oauth.scopes.clone()
            )
        );

        assert_eq!(
            repo.revoke_user_sessions_by_kind(user, SessionKind::OauthClient)
                .await
                .expect("revoke oauth"),
            1
        );
        assert_eq!(
            repo.revoke_user_sessions_by_kind(user, SessionKind::FirstParty)
                .await
                .expect("revoke first-party"),
            1
        );
        assert_eq!(retired_count(&repo).await, 0);
    }

    // -- Single-use conformance (shared suite in test-utils) --------------------

    use oidc_exchange_test_utils::single_use_conformance as conformance;

    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn single_use_first_claim_wins_duplicate_loses() {
        let repo = create_test_repo().await;
        conformance::first_claim_wins_duplicate_loses(&repo).await;
    }

    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn single_use_consume_live_record_exactly_once() {
        let repo = create_test_repo().await;
        conformance::consume_live_record_exactly_once(&repo).await;
    }

    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn single_use_answers_agree_around_expiry() {
        let repo = create_test_repo().await;
        conformance::answers_agree_around_expiry(&repo).await;
    }

    /// A database clock an hour ahead of the service's does not expire a record
    /// early: it still exists, cannot be claimed again, can be taken, and the
    /// sweep leaves it alone.
    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn single_use_ignores_a_database_clock_that_runs_ahead() {
        let repo = create_skewed_clock_repo("oidc_pg_single_use_ahead", "1 hour").await;
        let expires_at = Timestamp::now() + SignedDuration::from_mins(10);
        for key in ["ahead:a", "ahead:b"] {
            assert!(repo.put_single_use(key, expires_at).await.expect("put"));
        }
        assert!(repo.single_use_exists("ahead:a").await.expect("exists"));
        assert!(!repo
            .put_single_use("ahead:a", expires_at)
            .await
            .expect("put again"));
        assert!(repo.take_single_use("ahead:b").await.expect("take"));

        assert_eq!(repo.cleanup_expired_sessions().await.expect("sweep"), 0);
        assert!(
            repo.single_use_exists("ahead:a").await.expect("exists"),
            "the sweep removed a live record"
        );
        assert!(
            !repo
                .put_single_use("ahead:a", expires_at)
                .await
                .expect("put after the sweep"),
            "a live record was claimed again after the sweep"
        );
    }

    /// A database clock an hour behind the service's does not keep an expired
    /// record alive: it is gone to exists and take, as it is to put, and the
    /// sweep removes it.
    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn single_use_ignores_a_database_clock_that_runs_behind() {
        let repo = create_skewed_clock_repo("oidc_pg_single_use_behind", "-1 hour").await;
        let expired = Timestamp::now() - SignedDuration::from_mins(10);
        for key in ["behind:a", "behind:b"] {
            assert!(repo.put_single_use(key, expired).await.expect("put"));
        }
        assert!(!repo.single_use_exists("behind:a").await.expect("exists"));
        assert!(!repo.take_single_use("behind:a").await.expect("take"));
        assert!(repo
            .put_single_use("behind:a", expired)
            .await
            .expect("claim again"));
        assert_eq!(repo.cleanup_expired_sessions().await.expect("sweep"), 2);
    }

    // -----------------------------------------------------------------------
    // The sweep and the count against a database clock that differs from the
    // service's. Every read compares with the service's clock, so the sweep
    // and the count must too: an hour of skew either way changes nothing.
    // -----------------------------------------------------------------------

    const CLOCK_USER: &str = "usr_pg_clock";

    /// A session of `CLOCK_USER` that the service treats as live until
    /// `expires_at`, stored in `repo`.
    async fn store_session_expiring_at(
        repo: &PostgresRepository,
        tag: &str,
        expires_at: Timestamp,
    ) -> String {
        seed_fixture_users(repo, &[CLOCK_USER]).await;
        let mut session = session_contract::family_chain(tag, 0, CLOCK_USER).gen0;
        session.expires_at = expires_at;
        repo.store_refresh_token(&session).await.expect("store");
        session.refresh_token_hash.expose().clone()
    }

    /// A replaced token whose retirement record is kept until `expires_at`;
    /// its successor stays live for a day. Returns the replaced token's hash.
    async fn retire_token_until(
        repo: &PostgresRepository,
        tag: &str,
        expires_at: Timestamp,
    ) -> String {
        seed_fixture_users(repo, &[CLOCK_USER]).await;
        let chain = session_contract::family_chain(tag, 0, CLOCK_USER);
        repo.store_refresh_token(&chain.gen0).await.expect("store");
        assert!(repo
            .rotate_refresh_token(chain.gen0.refresh_token_hash.expose(), &chain.gen1)
            .await
            .expect("rotate"));
        let replaced = chain.gen0.refresh_token_hash.expose().clone();
        let updated = sqlx::query(
            "UPDATE retired_refresh_tokens SET expires_at = $1 WHERE refresh_token_hash = $2",
        )
        .bind(expires_at.to_sqlx())
        .bind(&replaced)
        .execute(&repo.pool)
        .await
        .expect("date the retirement record");
        assert_eq!(updated.rows_affected(), 1);
        replaced
    }

    /// A transaction moved to `AwaitingConsent` at `base` (live until
    /// `base + FIXTURE_CONSENT_TTL_SECS`), and a pending one created at `base`
    /// (live until `base + FIXTURE_TX_TTL_SECS`).
    async fn put_transactions_at(
        repo: &PostgresRepository,
        tag: &str,
        base: Timestamp,
    ) -> (AuthTransaction, AuthTransaction) {
        use oidc_exchange_test_utils::oauth21_contract::{
            pending_transaction, seed_awaiting_consent,
        };
        let awaiting = seed_awaiting_consent(repo, tag, "awaiting", base).await;
        let pending = pending_transaction(tag, "pending", base);
        repo.put_auth_transaction(&pending).await.expect("put");
        (awaiting, pending)
    }

    /// Two codes approved at `base`: one left unredeemed (redeemable until
    /// `base + FIXTURE_CODE_TTL_SECS`) and one redeemed at `base` and kept as
    /// replay evidence until `base + 10 minutes`.
    async fn approve_codes_at(
        repo: &PostgresRepository,
        tag: &str,
        base: Timestamp,
    ) -> (AuthorizationCode, AuthorizationCode) {
        use oidc_exchange_test_utils::oauth21_contract::{
            fixture_code, fixture_nonce_hash, seed_awaiting_consent,
        };
        let mut codes = Vec::new();
        for label in ["unredeemed", "redeemed"] {
            let tx = seed_awaiting_consent(repo, tag, label, base).await;
            let code = fixture_code(&format!("{tag}:{label}"), &tx, base);
            let approved = repo
                .approve_auth_transaction(&tx.tx_id, &fixture_nonce_hash(&tx), &code, base)
                .await
                .expect("approve");
            assert!(matches!(approved, AuthTxDecisionResult::Applied(_)));
            codes.push(code);
        }
        let redeemed = codes.pop().expect("two codes");
        let consumed = repo
            .consume_authorization_code(
                &redeemed.code_hash,
                base,
                base + SignedDuration::from_mins(10),
            )
            .await
            .expect("redeem");
        assert!(matches!(consumed, AuthCodeConsumeResult::Consumed(_)));
        (codes.pop().expect("two codes"), redeemed)
    }

    fn is_live(resolution: &RefreshResolution) -> bool {
        matches!(resolution, RefreshResolution::Live(_))
    }

    /// A database clock an hour ahead does not end a session that has ten
    /// minutes left.
    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn a_session_survives_a_database_clock_that_runs_ahead() {
        let repo = create_skewed_clock_repo("oidc_pg_clock_sessions_ahead", "1 hour").await;
        let soon = Timestamp::now() + SignedDuration::from_mins(10);
        let hash = store_session_expiring_at(&repo, "pg-clock:sessions-ahead", soon).await;

        let swept = repo.cleanup_expired_sessions().await.expect("sweep");
        assert!(
            is_live(&repo.resolve_refresh_token(&hash).await.expect("resolve")),
            "the sweep ended a live session"
        );
        assert_eq!(swept, 0);
    }

    /// A database clock an hour ahead does not leave a session that has ten
    /// minutes left out of the count.
    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn the_session_count_ignores_a_database_clock_that_runs_ahead() {
        let repo = create_skewed_clock_repo("oidc_pg_clock_count_ahead", "1 hour").await;
        let soon = Timestamp::now() + SignedDuration::from_mins(10);
        store_session_expiring_at(&repo, "pg-clock:count-ahead", soon).await;
        assert_eq!(
            repo.count_active_sessions().await.expect("count"),
            1,
            "a live session was left out of the count"
        );
    }

    /// A database clock an hour behind does not count a session that ended ten
    /// minutes ago.
    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn the_session_count_ignores_a_database_clock_that_runs_behind() {
        let repo = create_skewed_clock_repo("oidc_pg_clock_count_behind", "-1 hour").await;
        let ended = Timestamp::now() - SignedDuration::from_mins(10);
        store_session_expiring_at(&repo, "pg-clock:count-behind", ended).await;
        assert_eq!(
            repo.count_active_sessions().await.expect("count"),
            0,
            "an ended session was counted"
        );
    }

    /// A database clock an hour behind does not keep a session that ended ten
    /// minutes ago from the sweep.
    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn an_ended_session_is_swept_with_a_database_clock_that_runs_behind() {
        let repo = create_skewed_clock_repo("oidc_pg_clock_sessions_behind", "-1 hour").await;
        let ended = Timestamp::now() - SignedDuration::from_mins(10);
        let hash = store_session_expiring_at(&repo, "pg-clock:sessions-behind", ended).await;

        assert_eq!(repo.cleanup_expired_sessions().await.expect("sweep"), 1);
        assert_eq!(
            repo.resolve_refresh_token(&hash).await.expect("resolve"),
            RefreshResolution::Unknown
        );
    }

    /// A database clock an hour ahead does not remove a retirement record with
    /// ten minutes left, so a replaced token is still recognised.
    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn a_retirement_record_survives_a_database_clock_that_runs_ahead() {
        let repo = create_skewed_clock_repo("oidc_pg_clock_retired_ahead", "1 hour").await;
        let soon = Timestamp::now() + SignedDuration::from_mins(10);
        let replaced = retire_token_until(&repo, "pg-clock:retired-ahead", soon).await;

        let swept = repo.cleanup_expired_sessions().await.expect("sweep");
        assert!(
            matches!(
                repo.resolve_refresh_token(&replaced)
                    .await
                    .expect("resolve"),
                RefreshResolution::Superseded { .. }
            ),
            "the sweep removed a retirement record that is still kept"
        );
        assert_eq!(swept, 0);
    }

    /// A database clock an hour behind does not keep a retirement record that
    /// ran out ten minutes ago from the sweep.
    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn an_ended_retirement_record_is_swept_with_a_database_clock_that_runs_behind() {
        let repo = create_skewed_clock_repo("oidc_pg_clock_retired_behind", "-1 hour").await;
        let ended = Timestamp::now() - SignedDuration::from_mins(10);
        let replaced = retire_token_until(&repo, "pg-clock:retired-behind", ended).await;
        assert_eq!(
            repo.resolve_refresh_token(&replaced)
                .await
                .expect("resolve"),
            RefreshResolution::Unknown
        );

        assert_eq!(repo.cleanup_expired_sessions().await.expect("sweep"), 1);
        assert_eq!(retired_count(&repo).await, 0);
    }

    /// A database clock an hour ahead does not remove transactions with ten
    /// and fifteen minutes left: the callback and the consent page still find
    /// them.
    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn auth_transactions_survive_a_database_clock_that_runs_ahead() {
        let repo = create_skewed_clock_repo("oidc_pg_clock_tx_ahead", "1 hour").await;
        let base = oidc_exchange_test_utils::oauth21_contract::oauth21_base_instant();
        let (awaiting, pending) = put_transactions_at(&repo, "pg-clock:tx-ahead", base).await;

        let swept = repo.cleanup_expired_sessions().await.expect("sweep");
        let now = Timestamp::now();
        let awaiting_found = repo
            .get_auth_transaction(&awaiting.tx_id, now)
            .await
            .expect("get")
            .is_some();
        let pending_claimed = repo
            .claim_auth_transaction_for_callback(&pending.tx_id, &pending.upstream_state_hash, now)
            .await
            .expect("claim")
            .is_some();
        assert_eq!(
            (awaiting_found, pending_claimed),
            (true, true),
            "the sweep removed a live transaction (awaiting consent, pending)"
        );
        assert_eq!(swept, 0);
    }

    /// A database clock an hour behind does not keep transactions that ran out
    /// 45 and 50 minutes ago from the sweep.
    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn ended_auth_transactions_are_swept_with_a_database_clock_that_runs_behind() {
        let repo = create_skewed_clock_repo("oidc_pg_clock_tx_behind", "-1 hour").await;
        let base = oidc_exchange_test_utils::oauth21_contract::oauth21_base_instant()
            - SignedDuration::from_hours(1);
        let (awaiting, _) = put_transactions_at(&repo, "pg-clock:tx-behind", base).await;
        assert!(repo
            .get_auth_transaction(&awaiting.tx_id, Timestamp::now())
            .await
            .expect("get")
            .is_none());

        assert_eq!(repo.cleanup_expired_sessions().await.expect("sweep"), 2);
    }

    /// A database clock an hour ahead removes neither a code with a minute
    /// left to redeem it nor a redeemed one kept as replay evidence for ten
    /// more minutes.
    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn auth_codes_survive_a_database_clock_that_runs_ahead() {
        let repo = create_skewed_clock_repo("oidc_pg_clock_codes_ahead", "1 hour").await;
        let base = oidc_exchange_test_utils::oauth21_contract::oauth21_base_instant();
        let (unredeemed, redeemed) = approve_codes_at(&repo, "pg-clock:codes-ahead", base).await;

        let swept = repo.cleanup_expired_sessions().await.expect("sweep");
        let now = Timestamp::now();
        let retain_until = now + SignedDuration::from_mins(10);
        let replay_detected = matches!(
            repo.consume_authorization_code(&redeemed.code_hash, now, retain_until)
                .await
                .expect("replay"),
            AuthCodeConsumeResult::AlreadyConsumed { .. }
        );
        let redeemed_now = matches!(
            repo.consume_authorization_code(&unredeemed.code_hash, now, retain_until)
                .await
                .expect("redeem"),
            AuthCodeConsumeResult::Consumed(_)
        );
        assert_eq!(
            (replay_detected, redeemed_now),
            (true, true),
            "the sweep removed a live code (replay evidence, redeemable code)"
        );
        assert_eq!(swept, 0);
    }

    /// A database clock an hour behind does not keep codes that ran out the
    /// best part of an hour ago from the sweep.
    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn ended_auth_codes_are_swept_with_a_database_clock_that_runs_behind() {
        let repo = create_skewed_clock_repo("oidc_pg_clock_codes_behind", "-1 hour").await;
        let base = oidc_exchange_test_utils::oauth21_contract::oauth21_base_instant()
            - SignedDuration::from_hours(1);
        let (unredeemed, redeemed) = approve_codes_at(&repo, "pg-clock:codes-behind", base).await;
        let now = Timestamp::now();
        let retain_until = now + SignedDuration::from_mins(10);
        for code in [&unredeemed, &redeemed] {
            assert_eq!(
                repo.consume_authorization_code(&code.code_hash, now, retain_until)
                    .await
                    .expect("redeem"),
                AuthCodeConsumeResult::NotFoundOrExpired
            );
        }

        assert_eq!(repo.cleanup_expired_sessions().await.expect("sweep"), 2);
    }

    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn single_use_expired_record_is_absent_to_put_and_take() {
        let repo = create_test_repo().await;
        conformance::expired_record_is_absent_to_put_and_take(&repo).await;
    }

    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn single_use_short_and_past_expiries_are_accepted() {
        let repo = create_test_repo().await;
        conformance::short_and_past_expiries_are_accepted(&repo).await;
    }

    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn single_use_concurrent_put_has_exactly_one_winner() {
        let repo = std::sync::Arc::new(create_test_repo().await);
        conformance::concurrent_put_has_exactly_one_winner(repo).await;
    }

    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn single_use_concurrent_take_has_exactly_one_winner() {
        let repo = std::sync::Arc::new(create_test_repo().await);
        conformance::concurrent_take_has_exactly_one_winner(repo).await;
    }

    #[tokio::test]
    #[ignore] // Requires a live Postgres: see `test_database_url`.
    async fn single_use_cleanup_sweeps_expired_records_and_counts_both_kinds() {
        // The sweep's counts cover the whole table, so this needs its own schema rather
        // than the shared one other tests write to; and `sessions.user_id` references
        // `users(id)`, so the sessions' owner must exist first.
        let repo = create_isolated_schema_repo("oidc_pg_single_use_cleanup").await;
        seed_fixture_users(&repo, &[conformance::CLEANUP_USER]).await;
        conformance::cleanup_sweeps_expired_single_use_records(&repo).await;
    }
}
