use std::collections::HashMap;
use std::future::Future;

use async_trait::async_trait;
use oidc_exchange_core::domain::{
    is_valid_family_id, AuthCodeConsumeResult, AuthTransaction, AuthTransactionState,
    AuthTxDecisionResult, AuthorizationCode, NewUser, RefreshResolution, RetiredRefreshToken,
    Session, SessionKind, User, UserPatch, UserStatus, INITIAL_USER_VERSION,
};
use oidc_exchange_core::time::{Rfc3339, Timestamp};
use serde_json::Value;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::{ConnectOptions, Connection, Row, SqlitePool};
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
    metadata        TEXT NOT NULL DEFAULT '{}',
    claims          TEXT NOT NULL DEFAULT '{}',
    status          TEXT NOT NULL DEFAULT 'active',
    version         INTEGER NOT NULL DEFAULT 1,
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL
);

-- `(external_id, provider)` is unique only among live (non-deleted) users: a soft-deleted
-- user must free its identity for re-registration. `CREATE UNIQUE INDEX IF NOT EXISTS`
-- cannot turn a pre-existing full index into a partial one, so a database that predates
-- this migration needs the index dropped and recreated with the `WHERE` predicate. Safe to
-- re-run on every startup since both statements are idempotent (`IF EXISTS` / `IF NOT EXISTS`).
DROP INDEX IF EXISTS idx_users_external_id_provider;
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_external_id_provider ON users(external_id, provider) WHERE status != 'deleted';

CREATE TABLE IF NOT EXISTS sessions (
    refresh_token_hash  TEXT PRIMARY KEY,
    user_id             TEXT NOT NULL,
    family_id           TEXT,
    generation          INTEGER NOT NULL DEFAULT 0,
    provider            TEXT NOT NULL,
    expires_at          TEXT NOT NULL,
    rotated_at          TEXT,
    device_id           TEXT,
    user_agent          TEXT,
    ip_address          TEXT,
    location            TEXT,
    created_at          TEXT NOT NULL,
    session_kind        TEXT NOT NULL DEFAULT 'first_party',
    audience            TEXT NOT NULL DEFAULT '',
    client_id           TEXT,
    client_name         TEXT,
    scopes              TEXT NOT NULL DEFAULT '[]'
);

CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);

CREATE TABLE IF NOT EXISTS retired_refresh_tokens (
    refresh_token_hash  TEXT PRIMARY KEY,
    family_id           TEXT NOT NULL,
    user_id             TEXT NOT NULL,
    successor_hash      TEXT NOT NULL,
    session_kind        TEXT NOT NULL DEFAULT 'first_party',
    retired_at          TEXT NOT NULL,
    expires_at          TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_retired_family ON retired_refresh_tokens (family_id);
CREATE INDEX IF NOT EXISTS idx_retired_expires_at ON retired_refresh_tokens (expires_at);

-- Single-use records (nonces and assertion-replay markers): a presence-only digest key
-- plus an expiry. The `expires_at` index serves only the cleanup sweep — both claim
-- operations are keyed lookups that evaluate expiry themselves.
CREATE TABLE IF NOT EXISTS single_use (
    key         TEXT PRIMARY KEY,
    expires_at  TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_single_use_expires_at ON single_use(expires_at);

-- OAuth 2.1 authorization-server state. `oauth_auth_transactions` holds one in-flight
-- browser authorization keyed by `tx_id`, and `oauth_auth_codes` one single-use
-- authorization code keyed by its SHA-256 digest (never the raw code). Timestamps are
-- RFC 3339 text and scope lists compact JSON array text, as for `sessions`. The two
-- expiry indexes serve only the cleanup sweep: every port operation is a keyed lookup
-- that evaluates expiry against the caller's clock itself.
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
    requested_scopes    TEXT NOT NULL DEFAULT '[]',
    client_state        TEXT,
    user_id             TEXT,
    email               TEXT,
    display_name        TEXT,
    nonce_hash          TEXT,
    created_at          TEXT NOT NULL,
    expires_at          TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_oauth_auth_tx_expires_at ON oauth_auth_transactions(expires_at);

CREATE TABLE IF NOT EXISTS oauth_auth_codes (
    code_hash           TEXT PRIMARY KEY,
    family_id           TEXT NOT NULL,
    user_id             TEXT NOT NULL,
    client_id           TEXT NOT NULL,
    client_name         TEXT NOT NULL,
    redirect_uri        TEXT NOT NULL,
    resource            TEXT NOT NULL,
    scopes              TEXT NOT NULL DEFAULT '[]',
    code_challenge      TEXT NOT NULL,
    provider            TEXT NOT NULL,
    created_at          TEXT NOT NULL,
    expires_at          TEXT NOT NULL,
    consumed_at         TEXT,
    retain_until        TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_oauth_auth_codes_retain_until ON oauth_auth_codes(retain_until);
CREATE INDEX IF NOT EXISTS idx_oauth_auth_codes_user_id ON oauth_auth_codes(user_id);
"#;

pub struct SqliteRepository {
    pool: SqlitePool,
    /// How long a retirement record stays readable after its rotation:
    /// `retired_at + reuse_retention_secs`, capped per record at the family's
    /// absolute `expires_at` by [`RetiredRefreshToken::retention_deadline`].
    /// Resolved from `[token] refresh_reuse_retention` at bootstrap; injected
    /// here because the store, not the caller, stamps every record's deadline.
    reuse_retention_secs: u64,
}

impl SqliteRepository {
    pub fn new(pool: SqlitePool, reuse_retention_secs: u64) -> Self {
        assert!(
            reuse_retention_secs > 0,
            "reuse retention must be greater than zero"
        );
        Self {
            pool,
            reuse_retention_secs,
        }
    }
}

/// Whether a database opened with `options` has no file behind it, so that it lasts only
/// as long as a connection to it stays open: `:memory:`, a `file:` URI that SQLite opens
/// in memory, or the private temporary database of an empty path.
///
/// SQLite is asked, on a connection that is then closed, instead of the path being
/// parsed here: SQLite decodes percent-escapes, ignores a `#fragment`, and takes the
/// last `mode=` of several, and a parser that disagreed on any of these would give a
/// file the in-memory pool or an in-memory database the file pool.
async fn has_no_file(options: &SqliteConnectOptions) -> std::result::Result<bool, sqlx::Error> {
    let mut conn = options.connect().await?;
    let file: Option<String> =
        sqlx::query_scalar("SELECT file FROM pragma_database_list WHERE name = 'main'")
            .fetch_one(&mut conn)
            .await?;
    conn.close().await?;
    Ok(file.unwrap_or_default().is_empty())
}

/// Creates a SQLite connection pool, runs pragmas and migrations.
///
/// With `:memory:` or a `file:` URI to memory, every call creates a separate, empty
/// database that lasts as long as the returned pool. The exception is a URI with
/// `cache=shared`: pools opened with the same such URI in one process share one database.
pub async fn create_pool(path: &str) -> std::result::Result<SqlitePool, Error> {
    let options = SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(true)
        .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
        .foreign_keys(true);

    // Each connection to a database without a file opens its own empty database (or, with
    // `cache=shared`, shares one that is deleted when its last connection closes). So such
    // a pool holds one connection and never closes it. The pool must not test the
    // connection before handing it out: sqlx closes a connection whose caller is
    // cancelled during that test, for example when a client disconnects.
    let in_memory = has_no_file(&options).await.map_err(|e| Error::StoreError {
        detail: e.to_string(),
    })?;
    let pool_options = if in_memory {
        SqlitePoolOptions::new()
            .max_connections(1)
            .idle_timeout(None)
            .max_lifetime(None)
            .test_before_acquire(false)
    } else {
        SqlitePoolOptions::new().max_connections(5)
    };

    let pool = pool_options
        .connect_with(options)
        .await
        .map_err(|e| Error::StoreError {
            detail: e.to_string(),
        })?;

    // Run migrations
    sqlx::query(MIGRATIONS)
        .execute(&pool)
        .await
        .map_err(|e| Error::StoreError {
            detail: e.to_string(),
        })?;

    // `CREATE TABLE IF NOT EXISTS` above only covers fresh databases; a `users` table
    // that predates the `version` column needs an explicit, idempotent `ALTER TABLE`.
    ensure_version_column(&pool).await?;
    // Same for a `sessions` table that predates the session-family columns:
    // without them the row mapping in this module cannot round-trip a
    // `Session` (which now carries `family_id`/`generation`/`rotated_at`).
    ensure_session_family_columns(&pool).await?;
    // And a `retired_refresh_tokens` table that predates `session_kind`.
    ensure_retired_session_kind_column(&pool).await?;

    Ok(pool)
}

/// Adds the `version` column (defaulting existing rows to [`INITIAL_USER_VERSION`]) to a
/// `users` table that predates it. Safe to call on every startup: it is a no-op once the
/// column exists, since SQLite's `ALTER TABLE … ADD COLUMN` has no `IF NOT EXISTS` form.
async fn ensure_version_column(pool: &SqlitePool) -> std::result::Result<(), Error> {
    let has_version =
        sqlx::query("SELECT 1 FROM pragma_table_info('users') WHERE name = 'version'")
            .fetch_optional(pool)
            .await
            .map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })?
            .is_some();

    if !has_version {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "ALTER TABLE users ADD COLUMN version INTEGER NOT NULL DEFAULT {INITIAL_USER_VERSION}"
        )))
        .execute(pool)
        .await
        .map_err(|e| Error::StoreError {
            detail: e.to_string(),
        })?;
    }

    Ok(())
}

/// The `sessions` columns introduced with refresh-token rotation, as
/// `(column name, ALTER TABLE statement)` pairs. Applied to a table that
/// predates rotation; each is a no-op once present (`pragma_table_info`
/// probe first — SQLite's `ADD COLUMN` has no `IF NOT EXISTS`). Legacy rows
/// get NULL `family_id`/`rotated_at` and generation 0.
///
/// Also carries the multi-audience binding columns: legacy rows read back as
/// `session_kind = 'first_party'`, `audience = ''`, NULL `client_id` /
/// `client_name`, and `scopes = '[]'` (compact canonical JSON text).
const SESSION_FAMILY_COLUMNS: [(&str, &str); 9] = [
    (
        "family_id",
        "ALTER TABLE sessions ADD COLUMN family_id TEXT",
    ),
    (
        "generation",
        "ALTER TABLE sessions ADD COLUMN generation INTEGER NOT NULL DEFAULT 0",
    ),
    (
        "rotated_at",
        "ALTER TABLE sessions ADD COLUMN rotated_at TEXT",
    ),
    // Caller-supplied session location, JSON text; NULL on older rows.
    ("location", "ALTER TABLE sessions ADD COLUMN location TEXT"),
    (
        "session_kind",
        "ALTER TABLE sessions ADD COLUMN session_kind TEXT NOT NULL DEFAULT 'first_party'",
    ),
    (
        "audience",
        "ALTER TABLE sessions ADD COLUMN audience TEXT NOT NULL DEFAULT ''",
    ),
    (
        "client_id",
        "ALTER TABLE sessions ADD COLUMN client_id TEXT",
    ),
    (
        "client_name",
        "ALTER TABLE sessions ADD COLUMN client_name TEXT",
    ),
    (
        "scopes",
        "ALTER TABLE sessions ADD COLUMN scopes TEXT NOT NULL DEFAULT '[]'",
    ),
];

/// The `retired_refresh_tokens` columns added after the table shipped, in the
/// same `(column name, ALTER TABLE statement)` shape as
/// [`SESSION_FAMILY_COLUMNS`]. Older retirement records read back as
/// `first_party`.
const RETIRED_REFRESH_TOKEN_COLUMNS: [(&str, &str); 1] = [(
    "session_kind",
    "ALTER TABLE retired_refresh_tokens ADD COLUMN session_kind TEXT NOT NULL DEFAULT 'first_party'",
)];

/// Idempotently add [`SESSION_FAMILY_COLUMNS`] to a `sessions` table that
/// predates refresh-token rotation, mirroring [`ensure_version_column`].
async fn ensure_session_family_columns(pool: &SqlitePool) -> std::result::Result<(), Error> {
    ensure_columns(pool, "sessions", &SESSION_FAMILY_COLUMNS).await
}

/// Idempotently add [`RETIRED_REFRESH_TOKEN_COLUMNS`] to a
/// `retired_refresh_tokens` table that predates them.
async fn ensure_retired_session_kind_column(pool: &SqlitePool) -> std::result::Result<(), Error> {
    ensure_columns(
        pool,
        "retired_refresh_tokens",
        &RETIRED_REFRESH_TOKEN_COLUMNS,
    )
    .await
}

/// Apply each `(column, ddl)` pair to `table` unless `pragma_table_info`
/// already lists the column. `table` and every `ddl` are this module's own
/// constants, never input.
async fn ensure_columns(
    pool: &SqlitePool,
    table: &str,
    columns: &[(&'static str, &'static str)],
) -> std::result::Result<(), Error> {
    for &(column, ddl) in columns {
        let has_column = sqlx::query("SELECT 1 FROM pragma_table_info(?1) WHERE name = ?2")
            .bind(table)
            .bind(column)
            .fetch_optional(pool)
            .await
            .map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })?
            .is_some();
        if !has_column {
            sqlx::query(ddl)
                .execute(pool)
                .await
                .map_err(|e| Error::StoreError {
                    detail: e.to_string(),
                })?;
        }
    }
    Ok(())
}

/// SQLite extended result code for a unique-constraint violation
/// (`SQLITE_CONSTRAINT_UNIQUE`), per <https://www.sqlite.org/rescode.html#constraint_unique>.
const SQLITE_UNIQUE_VIOLATION_CODE: &str = "2067";

/// True when `err` is a SQLite unique-constraint violation, decided by the driver's
/// structured extended result code (not a substring match on the error message) so callers
/// can distinguish "already registered" from any other insert failure.
fn is_unique_violation(err: &sqlx::Error) -> bool {
    err.as_database_error()
        .and_then(|db_err| db_err.code())
        .is_some_and(|code| code == SQLITE_UNIQUE_VIOLATION_CODE)
}

/// Maximum number of read-modify-write attempts `update_user` makes against its
/// version-conditional `UPDATE … WHERE id = ?7 AND version = ?8` before giving up: the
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

fn row_to_user(row: &sqlx::sqlite::SqliteRow) -> Result<User> {
    let metadata_str: String = row.get("metadata");
    let claims_str: String = row.get("claims");
    let status_str: String = row.get("status");
    let created_at_str: String = row.get("created_at");
    let updated_at_str: String = row.get("updated_at");

    let metadata: HashMap<String, Value> =
        serde_json::from_str(&metadata_str).map_err(|e| Error::StoreError {
            detail: format!("failed to parse metadata: {e}"),
        })?;
    let claims: HashMap<String, Value> =
        serde_json::from_str(&claims_str).map_err(|e| Error::StoreError {
            detail: format!("failed to parse claims: {e}"),
        })?;
    let created_at = parse_rfc3339(&created_at_str, "created_at")?;
    let updated_at = parse_rfc3339(&updated_at_str, "updated_at")?;

    Ok(User {
        id: row.get("id"),
        external_id: row.get("external_id"),
        provider: row.get("provider"),
        email: row.get("email"),
        display_name: row.get("display_name"),
        metadata,
        claims,
        status: str_to_status(&status_str)?,
        version: row.get::<i64, _>("version") as u64,
        created_at,
        updated_at,
    })
}

fn row_to_session(row: &sqlx::sqlite::SqliteRow) -> Result<Session> {
    let expires_at_str: String = row.get("expires_at");
    let created_at_str: String = row.get("created_at");

    let expires_at = parse_rfc3339(&expires_at_str, "expires_at")?;
    let created_at = parse_rfc3339(&created_at_str, "created_at")?;

    // A row written before rotation shipped has a NULL family_id (the columns
    // are added nullable by `ensure_session_family_columns`). The domain type
    // requires the field, so the sentinel is an *empty string* — deliberately
    // not a well-formed `fam_` id, so downstream family operations visibly
    // fail rather than silently matching a family that does not exist. The
    // rotation flow deletes such legacy rows on first redemption without
    // writing a retirement record.
    let family_id: Option<String> = row.get("family_id");

    let rotated_at: Option<Timestamp> =
        parse_optional_rfc3339(row.get::<Option<String>, _>("rotated_at"), "rotated_at")?;

    Ok(Session {
        user_id: row.get("user_id"),
        refresh_token_hash: Secret::new(row.get("refresh_token_hash")),
        family_id: family_id.unwrap_or_default(),
        generation: row.get::<i64, _>("generation") as u32,
        provider: row.get("provider"),
        expires_at,
        rotated_at,
        device_id: row.get("device_id"),
        user_agent: row.get("user_agent"),
        ip_address: row.get("ip_address"),
        location: match row.get::<Option<String>, _>("location") {
            Some(json) => Some(serde_json::from_str(&json).map_err(|e| Error::StoreError {
                detail: format!("failed to parse session location: {e}"),
            })?),
            None => None,
        },
        created_at,
        session_kind: decode_session_kind(&try_column::<String>(row, "session_kind")?)?,
        audience: try_column(row, "audience")?,
        client_id: try_column(row, "client_id")?,
        client_name: try_column(row, "client_name")?,
        scopes: decode_scopes(&try_column::<String>(row, "scopes")?)?,
    })
}

/// Read one column, surfacing a missing or mistyped column as a store error
/// rather than a panic.
fn try_column<'r, T>(row: &'r sqlx::sqlite::SqliteRow, column: &str) -> Result<T>
where
    T: sqlx::Decode<'r, sqlx::Sqlite> + sqlx::Type<sqlx::Sqlite>,
{
    row.try_get(column).map_err(|e| Error::StoreError {
        detail: format!("failed to read {column}: {e}"),
    })
}

/// Parse a stored `session_kind`. The column is `NOT NULL DEFAULT
/// 'first_party'`, so an unrecognized spelling is corruption, not absence.
fn decode_session_kind(value: &str) -> Result<SessionKind> {
    SessionKind::parse(value).ok_or_else(|| Error::StoreError {
        detail: format!("unknown session_kind: {value:?}"),
    })
}

/// Encode `scopes` as compact canonical JSON array text (`"[]"` when empty).
/// Every writer goes through this one function, so the text-equality CAS
/// conditions on `scopes` compare like with like.
fn encode_scopes(scopes: &[String]) -> Result<String> {
    serde_json::to_string(scopes).map_err(|e| Error::StoreError {
        detail: format!("failed to encode session scopes: {e}"),
    })
}

/// Parse stored `scopes` JSON text back into the domain list.
fn decode_scopes(text: &str) -> Result<Vec<String>> {
    serde_json::from_str(text).map_err(|e| Error::StoreError {
        detail: format!("failed to parse session scopes: {e}"),
    })
}

/// Parse a stored `TEXT` timestamp column. The error names the column and
/// carries a fixed message ([`oidc_exchange_core::time::ParseTimestampError`]);
/// it never quotes the stored value.
fn parse_rfc3339(value: &str, field: &str) -> Result<Timestamp> {
    oidc_exchange_core::time::parse_rfc3339(value).map_err(|e| Error::StoreError {
        detail: format!("failed to parse {field}: {e}"),
    })
}

fn store_err(e: impl std::fmt::Display) -> Error {
    Error::StoreError {
        detail: e.to_string(),
    }
}

/// Encode an OAuth 2.1 scope list as compact JSON array text (`"[]"` when
/// empty), the same representation [`encode_scopes`] writes for sessions.
fn encode_scope_list(scopes: &[String], field: &str) -> Result<String> {
    serde_json::to_string(scopes).map_err(|e| Error::StoreError {
        detail: format!("failed to encode {field}: {e}"),
    })
}

/// Parse a stored OAuth 2.1 scope list; anything but a JSON array of strings
/// is corruption.
fn decode_scope_list(text: &str, field: &str) -> Result<Vec<String>> {
    serde_json::from_str(text).map_err(|e| Error::StoreError {
        detail: format!("failed to parse {field}: {e}"),
    })
}

fn parse_optional_rfc3339(value: Option<String>, field: &str) -> Result<Option<Timestamp>> {
    value.map(|v| parse_rfc3339(&v, field)).transpose()
}

/// Decode one `oauth_auth_transactions` row. Every malformed value — an
/// unknown `state`, an unparseable timestamp, non-array scope text, a missing
/// column — is corruption and surfaces as `Error::StoreError`.
fn row_to_auth_transaction(row: &sqlx::sqlite::SqliteRow) -> Result<AuthTransaction> {
    let state: String = try_column(row, "state")?;
    let state = AuthTransactionState::parse(&state).ok_or_else(|| Error::StoreError {
        detail: format!("unknown auth transaction state: {state:?}"),
    })?;
    Ok(AuthTransaction {
        tx_id: try_column(row, "tx_id")?,
        state,
        upstream_provider: try_column(row, "upstream_provider")?,
        upstream_state_hash: Secret::new(try_column(row, "upstream_state_hash")?),
        upstream_nonce_hash: Secret::new(try_column(row, "upstream_nonce_hash")?),
        client_id: try_column(row, "client_id")?,
        client_name: try_column(row, "client_name")?,
        client_uri: try_column(row, "client_uri")?,
        logo_uri: try_column(row, "logo_uri")?,
        redirect_uri: try_column(row, "redirect_uri")?,
        code_challenge: try_column(row, "code_challenge")?,
        resource: try_column(row, "resource")?,
        requested_scopes: decode_scope_list(
            &try_column::<String>(row, "requested_scopes")?,
            "requested_scopes",
        )?,
        client_state: try_column(row, "client_state")?,
        user_id: try_column(row, "user_id")?,
        email: try_column(row, "email")?,
        display_name: try_column(row, "display_name")?,
        nonce_hash: try_column::<Option<String>>(row, "nonce_hash")?.map(Secret::new),
        created_at: parse_rfc3339(&try_column::<String>(row, "created_at")?, "created_at")?,
        expires_at: parse_rfc3339(&try_column::<String>(row, "expires_at")?, "expires_at")?,
    })
}

/// Decode one `oauth_auth_codes` row, with the same corruption rules as
/// [`row_to_auth_transaction`].
fn row_to_auth_code(row: &sqlx::sqlite::SqliteRow) -> Result<AuthorizationCode> {
    Ok(AuthorizationCode {
        code_hash: Secret::new(try_column(row, "code_hash")?),
        family_id: try_column(row, "family_id")?,
        user_id: try_column(row, "user_id")?,
        client_id: try_column(row, "client_id")?,
        client_name: try_column(row, "client_name")?,
        redirect_uri: try_column(row, "redirect_uri")?,
        resource: try_column(row, "resource")?,
        scopes: decode_scope_list(&try_column::<String>(row, "scopes")?, "scopes")?,
        code_challenge: try_column(row, "code_challenge")?,
        provider: try_column(row, "provider")?,
        created_at: parse_rfc3339(&try_column::<String>(row, "created_at")?, "created_at")?,
        expires_at: parse_rfc3339(&try_column::<String>(row, "expires_at")?, "expires_at")?,
        consumed_at: parse_optional_rfc3339(try_column(row, "consumed_at")?, "consumed_at")?,
        retain_until: parse_rfc3339(&try_column::<String>(row, "retain_until")?, "retain_until")?,
    })
}

/// Inside an open consent-decision transaction, take the `AwaitingConsent`,
/// unexpired row for `tx_id` and check its `nonce_hash`.
///
/// The conditional `DELETE … RETURNING` is the transaction's first statement,
/// so it acquires SQLite's write lock up front (no deferred read-to-write
/// upgrade that a concurrent writer could invalidate) and concurrent
/// decisions on one transaction serialize behind it: exactly one sees the
/// row. The nonce is then compared in constant time (`Secret<String>`'s
/// `PartialEq`); on mismatch the caller rolls back, so the row survives
/// untouched. `Err(refusal)` is the outcome to return after rolling back.
async fn take_consent_transaction(
    conn: &mut sqlx::SqliteConnection,
    tx_id: &str,
    nonce_hash: &Secret<String>,
    now: Timestamp,
) -> Result<std::result::Result<AuthTransaction, AuthTxDecisionResult>> {
    let row = sqlx::query(
        "DELETE FROM oauth_auth_transactions \
         WHERE tx_id = ?1 AND state = ?2 AND expires_at > ?3 RETURNING *",
    )
    .bind(tx_id)
    .bind(AuthTransactionState::AwaitingConsent.as_str())
    .bind(now.to_rfc3339())
    .fetch_optional(&mut *conn)
    .await
    .map_err(store_err)?;
    let Some(row) = row else {
        return Ok(Err(AuthTxDecisionResult::NotFoundOrExpired));
    };
    let tx = row_to_auth_transaction(&row)?;
    if tx.nonce_hash.as_ref() != Some(nonce_hash) {
        return Ok(Err(AuthTxDecisionResult::NonceMismatch));
    }
    Ok(Ok(tx))
}

fn row_to_retired(row: &sqlx::sqlite::SqliteRow) -> Result<RetiredRefreshToken> {
    let retired_at_str: String = row.get("retired_at");
    let expires_at_str: String = row.get("expires_at");

    // Round-trip revalidation (store-read boundary): every column of a
    // retirement record is NOT NULL in the DDL, so an unparseable timestamp is
    // corruption, not absence, and must surface as a store error.
    Ok(RetiredRefreshToken {
        refresh_token_hash: row.get("refresh_token_hash"),
        family_id: row.get("family_id"),
        user_id: row.get("user_id"),
        successor_hash: row.get("successor_hash"),
        retired_at: parse_rfc3339(&retired_at_str, "retired_at")?,
        expires_at: parse_rfc3339(&expires_at_str, "expires_at")?,
        session_kind: decode_session_kind(&try_column::<String>(row, "session_kind")?)?,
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
/// (`INSERT OR REPLACE`, preserving its existing semantics), while rotation
/// inserts plainly so a replacement hash colliding with any existing live row
/// fails the transaction loudly instead of clobbering it. Both fragments come
/// only from this module's own call sites, never from input.
async fn insert_session_tx<'e, E>(executor: E, session: &Session, replace: bool) -> Result<()>
where
    E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
{
    let expires_at_str = session.expires_at.to_rfc3339();
    let created_at_str = session.created_at.to_rfc3339();
    let rotated_at_str = session.rotated_at.map(|ts| ts.to_rfc3339());
    let location_json = session
        .location
        .as_ref()
        .map(serde_json::to_string)
        .transpose()
        .map_err(|e| Error::StoreError {
            detail: format!("failed to encode session location: {e}"),
        })?;
    let scopes_json = encode_scopes(&session.scopes)?;

    let conflict_clause = if replace { "OR REPLACE" } else { "" };
    sqlx::query(sqlx::AssertSqlSafe(format!(
            "INSERT {conflict_clause} INTO sessions \
             (refresh_token_hash, user_id, family_id, generation, provider, expires_at, rotated_at, device_id, user_agent, ip_address, created_at, location, \
              session_kind, audience, client_id, client_name, scopes) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)"
        )))
    .bind(session.refresh_token_hash.expose())
    .bind(&session.user_id)
    .bind(&session.family_id)
    .bind(session.generation as i64)
    .bind(&session.provider)
    .bind(&expires_at_str)
    .bind(&rotated_at_str)
    .bind(&session.device_id)
    .bind(&session.user_agent)
    .bind(&session.ip_address)
    .bind(&created_at_str)
    .bind(&location_json)
    .bind(session.session_kind.as_str())
    .bind(&session.audience)
    .bind(&session.client_id)
    .bind(&session.client_name)
    .bind(&scopes_json)
    .execute(executor)
    .await
    .map_err(|e| Error::StoreError {
        detail: e.to_string(),
    })?;

    Ok(())
}

#[async_trait]
impl UserRepository for SqliteRepository {
    #[instrument(skip(self), fields(user_id))]
    async fn get_user_by_id(&self, user_id: &str) -> Result<Option<User>> {
        let row = sqlx::query("SELECT * FROM users WHERE id = ?1")
            .bind(user_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })?;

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
            "SELECT * FROM users WHERE external_id = ?1 AND provider = ?2 AND status != 'deleted'",
        )
        .bind(external_id)
        .bind(provider)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| Error::StoreError {
            detail: e.to_string(),
        })?;

        match row {
            Some(ref r) => Ok(Some(row_to_user(r)?)),
            None => Ok(None),
        }
    }

    #[instrument(skip(self, user), fields(external_id = %user.external_id, provider = %user.provider))]
    async fn create_user(&self, user: &NewUser) -> Result<User> {
        let now = Timestamp::now();
        let id = format!("usr_{}", ulid::Ulid::generate().to_string().to_lowercase());
        let now_str = now.to_rfc3339();
        let metadata_str = "{}";
        let claims_str = "{}";
        let status_str = "active";

        sqlx::query(
            "INSERT INTO users (id, external_id, provider, email, display_name, metadata, claims, status, created_at, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        )
        .bind(&id)
        .bind(&user.external_id)
        .bind(&user.provider)
        .bind(&user.email)
        .bind(&user.display_name)
        .bind(metadata_str)
        .bind(claims_str)
        .bind(status_str)
        .bind(&now_str)
        .bind(&now_str)
        .execute(&self.pool)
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
                Error::StoreError {
                    detail: e.to_string(),
                }
            }
        })?;

        Ok(User {
            id,
            external_id: user.external_id.clone(),
            provider: user.provider.clone(),
            email: user.email.clone(),
            display_name: user.display_name.clone(),
            metadata: HashMap::new(),
            claims: HashMap::new(),
            status: UserStatus::Active,
            version: INITIAL_USER_VERSION,
            created_at: now,
            updated_at: now,
        })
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
            user.version += 1;

            let metadata_str =
                serde_json::to_string(&user.metadata).map_err(|e| Error::StoreError {
                    detail: e.to_string(),
                })?;
            let claims_str = serde_json::to_string(&user.claims).map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })?;
            let status_str = status_to_str(&user.status);
            let updated_at_str = user.updated_at.to_rfc3339();

            // Version-conditional write: only the writer whose `read_version` still
            // matches the stored row wins, and it increments `version` in the same
            // statement. A concurrent writer that already bumped the row's version makes
            // this affect zero rows instead of silently clobbering the other writer's
            // change.
            let result = sqlx::query(
                "UPDATE users SET email = ?1, display_name = ?2, metadata = ?3, claims = ?4, status = ?5, updated_at = ?6, version = version + 1 \
                 WHERE id = ?7 AND version = ?8",
            )
            .bind(&user.email)
            .bind(&user.display_name)
            .bind(&metadata_str)
            .bind(&claims_str)
            .bind(status_str)
            .bind(&updated_at_str)
            .bind(user_id)
            .bind(read_version)
            .execute(&self.pool)
            .await
            .map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })?;

            if result.rows_affected() > 0 {
                return Ok(Some(user));
            }

            tracing::debug!(
                attempt = attempt_number,
                max_attempts = UPDATE_MAX_ATTEMPTS,
                "update_user version conflict, retrying"
            );
            Ok(None)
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
            .map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })?;

        let mut counts = HashMap::new();
        for row in &rows {
            let status: String = row.get("status");
            let count: i64 = row.get("count");
            counts.insert(status, count as u64);
        }

        Ok(counts)
    }

    /// Keyset-paginated listing ordered `created_at DESC, id DESC`, resuming
    /// strictly after the decoded cursor's `(created_at, id)` position.
    ///
    /// The page size is pushed into SQLite as a hard `LIMIT` — never applied
    /// to an in-memory result — and one row *past* the limit is fetched so
    /// termination is exact: a non-null `next_cursor` is emitted only when a
    /// following row actually exists, which makes a short page always mean an
    /// exhausted listing on this adapter. The composite key makes the ordering
    /// total, so adjacent pages neither duplicate nor skip rows even when many
    /// users share one `created_at`.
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
                let created_at_str = position.created_at.to_rfc3339();
                sqlx::query(
                    "SELECT * FROM users \
                     WHERE (created_at < ?1) OR (created_at = ?1 AND id < ?2) \
                     ORDER BY created_at DESC, id DESC LIMIT ?3",
                )
                .bind(&created_at_str)
                .bind(&position.id)
                .bind(fetch_limit)
                .fetch_all(&self.pool)
                .await
                .map_err(|e| Error::StoreError {
                    detail: e.to_string(),
                })?
            }
            None => sqlx::query("SELECT * FROM users ORDER BY created_at DESC, id DESC LIMIT ?1")
                .bind(fetch_limit)
                .fetch_all(&self.pool)
                .await
                .map_err(|e| Error::StoreError {
                    detail: e.to_string(),
                })?,
        };

        assert!(
            rows.len() <= fetch_limit as usize,
            "SQLite returned more rows than the pushed LIMIT of {fetch_limit}"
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
impl SessionRepository for SqliteRepository {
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
        let row = sqlx::query("SELECT * FROM sessions WHERE refresh_token_hash = ?1")
            .bind(token_hash.expose())
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })?;

        match row {
            Some(ref r) => Ok(Some(row_to_session(r)?)),
            None => Ok(None),
        }
    }

    /// Classify `token_hash` against live generations first, then retained
    /// retirement records (SR1). Each read is its own committed query on this
    /// pool, and SQLite serializes writers, so the answer reflects the most
    /// recent write. A record past its retention deadline answers `Unknown`
    /// until the sweep physically deletes it — reuse detection must not fire
    /// on a window that has closed.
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

    /// One `BEGIN IMMEDIATE … COMMIT` performing all rotation effects — delete the live
    /// row, write the retirement record, install the replacement — conditioned
    /// on the live row still existing with its stored `scopes` equal to
    /// `replacement.scopes` (SR2/SR3/SR4). If the row is gone, a concurrent
    /// redemption or revocation got there first. If the delete then matches no
    /// row, a concurrent `update_session_scopes` narrowed it after the caller
    /// read it. Either way the transaction rolls back having written nothing
    /// and this returns `false`.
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

        // This transaction reads before it writes, so it must take the write
        // lock up front: a plain `BEGIN` would hold a read snapshot, and SQLite
        // fails the later upgrade at once with `database is locked` when any
        // other connection is writing or has committed since. `IMMEDIATE` waits
        // its turn under the busy timeout (sqlx's default, 5 seconds) instead.
        let mut tx =
            self.pool
                .begin_with("BEGIN IMMEDIATE")
                .await
                .map_err(|e| Error::StoreError {
                    detail: e.to_string(),
                })?;

        // Read the live row inside the transaction: its existence is half the
        // CAS condition (the delete below checks its scopes), and its
        // family/user identity decides between the normal
        // three-effect rotation and the legacy first-redemption swap.
        let live_row = sqlx::query("SELECT * FROM sessions WHERE refresh_token_hash = ?1")
            .bind(live_hash)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })?;
        let Some(live_row) = live_row else {
            // The condition failed: a concurrent redemption moved the live
            // generation first. Roll back and write nothing.
            tx.rollback().await.map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })?;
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

        // Both writers of `scopes` encode through `encode_scopes`, so text
        // equality is element-wise equality of the canonical lists.
        let replacement_scopes = encode_scopes(&replacement.scopes)?;
        let deleted =
            sqlx::query("DELETE FROM sessions WHERE refresh_token_hash = ?1 AND scopes = ?2")
                .bind(live_hash)
                .bind(&replacement_scopes)
                .execute(&mut *tx)
                .await
                .map_err(|e| Error::StoreError {
                    detail: e.to_string(),
                })?;
        if deleted.rows_affected() == 0 {
            // The write lock has been held since before the SELECT, so the row
            // is still there: its stored scopes no longer match the
            // replacement's (a narrowing landed after the caller read it). The
            // transaction must still roll back.
            tx.rollback().await.map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })?;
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
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )
            .bind(&record.refresh_token_hash)
            .bind(&record.family_id)
            .bind(&record.user_id)
            .bind(&record.successor_hash)
            .bind(record.retired_at.to_rfc3339())
            .bind(record.expires_at.to_rfc3339())
            .bind(record.session_kind.as_str())
            .execute(&mut *tx)
            .await
            .map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })?;
        }

        insert_session_tx(&mut *tx, replacement, false).await?;

        tx.commit().await.map_err(|e| Error::StoreError {
            detail: e.to_string(),
        })?;
        Ok(true)
    }

    #[instrument(skip(self, token_hash), fields(token_hash))]
    async fn revoke_session(&self, token_hash: &Secret<String>) -> Result<bool> {
        let token_hash = token_hash.expose().as_str();
        let deleted = sqlx::query("DELETE FROM sessions WHERE refresh_token_hash = ?1")
            .bind(token_hash)
            .execute(&self.pool)
            .await
            .map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })?;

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

        let mut tx = self.pool.begin().await.map_err(|e| Error::StoreError {
            detail: e.to_string(),
        })?;
        let live = sqlx::query("DELETE FROM sessions WHERE family_id = ?1 AND user_id = ?2")
            .bind(family_id)
            .bind(user_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })?;
        let retired =
            sqlx::query("DELETE FROM retired_refresh_tokens WHERE family_id = ?1 AND user_id = ?2")
                .bind(family_id)
                .bind(user_id)
                .execute(&mut *tx)
                .await
                .map_err(|e| Error::StoreError {
                    detail: e.to_string(),
                })?;
        tx.commit().await.map_err(|e| Error::StoreError {
            detail: e.to_string(),
        })?;

        Ok(live.rows_affected() + retired.rows_affected())
    }

    #[instrument(skip(self))]
    async fn count_active_sessions(&self) -> Result<u64> {
        let now_str = Timestamp::now().to_rfc3339();
        let row = sqlx::query("SELECT COUNT(*) as count FROM sessions WHERE expires_at > ?1")
            .bind(&now_str)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })?;

        let count: i64 = row.get("count");
        Ok(count as u64)
    }

    #[instrument(skip(self), fields(user_id))]
    async fn list_live_sessions(
        &self,
        user_id: &str,
        now: Timestamp,
        limit: usize,
    ) -> Result<Vec<Session>> {
        // Retired generations live in their own table, so every `sessions` row
        // is a live generation: one row per family.
        let rows = sqlx::query(
            "SELECT * FROM sessions WHERE user_id = ?1 AND expires_at > ?2 \
             ORDER BY created_at DESC LIMIT ?3",
        )
        .bind(user_id)
        .bind(now.to_rfc3339())
        .bind(i64::try_from(limit).unwrap_or(i64::MAX))
        .fetch_all(&self.pool)
        .await
        .map_err(|e| Error::StoreError {
            detail: e.to_string(),
        })?;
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
        let mut tx = self.pool.begin().await.map_err(|e| Error::StoreError {
            detail: e.to_string(),
        })?;
        // One live row per family (or one pre-rotation row), so rows removed
        // from `sessions` is the session count; retirement records are not counted.
        let live = sqlx::query("DELETE FROM sessions WHERE user_id = ?1")
            .bind(user_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })?;
        sqlx::query("DELETE FROM retired_refresh_tokens WHERE user_id = ?1")
            .bind(user_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })?;
        tx.commit().await.map_err(|e| Error::StoreError {
            detail: e.to_string(),
        })?;

        Ok(live.rows_affected())
    }

    /// [`revoke_all_user_sessions`](Self::revoke_all_user_sessions) scoped to
    /// one `session_kind`: the user's matching live rows and retained
    /// retirement records leave in one transaction, the other kind's stay.
    /// Pre-migration rows and pre-rotation (NULL/empty `family_id`) rows carry
    /// the column default `'first_party'`, so they match `FirstParty` only.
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

        let mut tx = self.pool.begin().await.map_err(|e| Error::StoreError {
            detail: e.to_string(),
        })?;
        // One live row per family (or one pre-rotation row), so rows removed
        // from `sessions` is the session count; retirement records are not counted.
        let live = sqlx::query("DELETE FROM sessions WHERE user_id = ?1 AND session_kind = ?2")
            .bind(user_id)
            .bind(session_kind.as_str())
            .execute(&mut *tx)
            .await
            .map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })?;
        sqlx::query("DELETE FROM retired_refresh_tokens WHERE user_id = ?1 AND session_kind = ?2")
            .bind(user_id)
            .bind(session_kind.as_str())
            .execute(&mut *tx)
            .await
            .map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })?;
        tx.commit().await.map_err(|e| Error::StoreError {
            detail: e.to_string(),
        })?;

        Ok(live.rows_affected())
    }

    /// Single conditional `UPDATE`: the write lands only on the live row
    /// `(token_hash, family_id)` whose stored `scopes` text still equals the
    /// canonical encoding of `expected_scopes`. SQLite serializes writers, so
    /// of two concurrent narrowings from the same expected set exactly one
    /// matches.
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
        let expected_json = encode_scopes(expected_scopes)?;
        let new_json = encode_scopes(new_scopes)?;
        let result = sqlx::query(
            "UPDATE sessions SET scopes = ?1 \
             WHERE refresh_token_hash = ?2 AND family_id = ?3 AND scopes = ?4",
        )
        .bind(&new_json)
        .bind(token_hash.expose())
        .bind(family_id)
        .bind(&expected_json)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::StoreError {
            detail: e.to_string(),
        })?;

        Ok(result.rows_affected() == 1)
    }

    #[instrument(skip(self))]
    async fn cleanup_expired_sessions(&self) -> Result<u64> {
        let now_str = Timestamp::now().to_rfc3339();

        // The sweep covers sessions, retirement records, expired single-use
        // records, and expired OAuth 2.1 transactions and codes alike, and
        // its count is the combined number deleted (the port contract).
        let mut tx = self.pool.begin().await.map_err(|e| Error::StoreError {
            detail: e.to_string(),
        })?;
        let sessions = sqlx::query("DELETE FROM sessions WHERE expires_at < ?1")
            .bind(&now_str)
            .execute(&mut *tx)
            .await
            .map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })?;
        let retired = sqlx::query("DELETE FROM retired_refresh_tokens WHERE expires_at < ?1")
            .bind(&now_str)
            .execute(&mut *tx)
            .await
            .map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })?;
        let single_use = sqlx::query("DELETE FROM single_use WHERE expires_at < ?1")
            .bind(&now_str)
            .execute(&mut *tx)
            .await
            .map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })?;
        // A transaction is dead once `expires_at` passes in any state. A code
        // is kept until `retain_until`, not `expires_at`: a consumed code
        // inside its retention window is replay evidence.
        let auth_transactions =
            sqlx::query("DELETE FROM oauth_auth_transactions WHERE expires_at < ?1")
                .bind(&now_str)
                .execute(&mut *tx)
                .await
                .map_err(store_err)?;
        let auth_codes = sqlx::query("DELETE FROM oauth_auth_codes WHERE retain_until < ?1")
            .bind(&now_str)
            .execute(&mut *tx)
            .await
            .map_err(store_err)?;
        tx.commit().await.map_err(|e| Error::StoreError {
            detail: e.to_string(),
        })?;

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
        // already expired (`WHERE single_use.expires_at <= ?now`, the complement of the
        // `expires_at > ?now` that take and exists use): rows_affected is 1 for
        // exactly the winning claim, 0 when a live record holds the key. The unique
        // primary key makes check-and-insert one atomic statement.
        let result = sqlx::query(
            "INSERT INTO single_use (key, expires_at) VALUES (?1, ?2) \
             ON CONFLICT(key) DO UPDATE SET expires_at = excluded.expires_at \
             WHERE single_use.expires_at <= ?3",
        )
        .bind(key)
        .bind(expires_at.to_rfc3339())
        .bind(Timestamp::now().to_rfc3339())
        .execute(&self.pool)
        .await
        .map_err(|e| Error::StoreError {
            detail: e.to_string(),
        })?;

        Ok(result.rows_affected() == 1)
    }

    #[instrument(skip(self, key))]
    async fn take_single_use(&self, key: &str) -> Result<bool> {
        assert!(!key.is_empty(), "single-use key must be non-empty");

        // Remove-and-report in one statement: only a live record (expiry still ahead of
        // now) matches, so an absent, burned, or expired key deletes zero rows.
        let row =
            sqlx::query("DELETE FROM single_use WHERE key = ?1 AND expires_at > ?2 RETURNING 1")
                .bind(key)
                .bind(Timestamp::now().to_rfc3339())
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| Error::StoreError {
                    detail: e.to_string(),
                })?;

        Ok(row.is_some())
    }

    #[instrument(skip(self, key))]
    async fn single_use_exists(&self, key: &str) -> Result<bool> {
        assert!(!key.is_empty(), "single-use key must be non-empty");

        let row = sqlx::query("SELECT 1 FROM single_use WHERE key = ?1 AND expires_at > ?2")
            .bind(key)
            .bind(Timestamp::now().to_rfc3339())
            .fetch_optional(&self.pool)
            .await
            .map_err(store_err)?;

        Ok(row.is_some())
    }

    // ------------------------------------------------------------------
    // OAuth 2.1 transactions and authorization codes (contract: the
    // `SessionRepository` OA1–OA8 docs; conformance:
    // `oidc_exchange_test_utils::oauth21_contract`). Every expiry check is
    // evaluated against the caller's `now` (OA2); RFC 3339 text written by
    // `to_rfc3339` orders lexicographically like the instants it encodes, so
    // the `expires_at > ?` conditions compare like with like.
    // ------------------------------------------------------------------

    /// Plain `INSERT` (OA6): the `tx_id` primary key turns a duplicate into a
    /// constraint violation, reported as `Error::StoreError`, and the
    /// existing row is never overwritten.
    #[instrument(skip(self, tx), fields(tx_id = %tx.tx_id))]
    async fn put_auth_transaction(&self, tx: &AuthTransaction) -> Result<()> {
        let requested_scopes = encode_scope_list(&tx.requested_scopes, "requested_scopes")?;
        sqlx::query(
            "INSERT INTO oauth_auth_transactions (tx_id, state, upstream_provider, \
             upstream_state_hash, upstream_nonce_hash, client_id, client_name, client_uri, \
             logo_uri, redirect_uri, code_challenge, resource, requested_scopes, client_state, \
             user_id, email, display_name, nonce_hash, created_at, expires_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, \
             ?17, ?18, ?19, ?20)",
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
        .bind(&requested_scopes)
        .bind(&tx.client_state)
        .bind(&tx.user_id)
        .bind(&tx.email)
        .bind(&tx.display_name)
        .bind(tx.nonce_hash.as_ref().map(|hash| hash.expose().as_str()))
        .bind(tx.created_at.to_rfc3339())
        .bind(tx.expires_at.to_rfc3339())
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

    /// One conditional `UPDATE … RETURNING` (OA3): SQLite serializes writers,
    /// so of N concurrent matching claims exactly one moves the row out of
    /// `PendingUpstream`; a mismatched hash matches nothing and writes nothing.
    #[instrument(skip(self, upstream_state_hash))]
    async fn claim_auth_transaction_for_callback(
        &self,
        tx_id: &str,
        upstream_state_hash: &Secret<String>,
        now: Timestamp,
    ) -> Result<Option<AuthTransaction>> {
        let row = sqlx::query(
            "UPDATE oauth_auth_transactions SET state = ?1 \
             WHERE tx_id = ?2 AND state = ?3 AND upstream_state_hash = ?4 AND expires_at > ?5 \
             RETURNING *",
        )
        .bind(AuthTransactionState::Exchanging.as_str())
        .bind(tx_id)
        .bind(AuthTransactionState::PendingUpstream.as_str())
        .bind(upstream_state_hash.expose())
        .bind(now.to_rfc3339())
        .fetch_optional(&self.pool)
        .await
        .map_err(store_err)?;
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
            "UPDATE oauth_auth_transactions SET state = ?1, user_id = ?2, email = ?3, \
             display_name = ?4, nonce_hash = ?5, expires_at = ?6 \
             WHERE tx_id = ?7 AND state = ?8 AND expires_at > ?9",
        )
        .bind(AuthTransactionState::AwaitingConsent.as_str())
        .bind(user_id)
        .bind(email)
        .bind(display_name)
        .bind(nonce_hash.expose())
        .bind(expires_at.to_rfc3339())
        .bind(tx_id)
        .bind(AuthTransactionState::Exchanging.as_str())
        .bind(now.to_rfc3339())
        .execute(&self.pool)
        .await
        .map_err(store_err)?;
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
             WHERE tx_id = ?1 AND state = ?2 AND expires_at > ?3",
        )
        .bind(tx_id)
        .bind(AuthTransactionState::AwaitingConsent.as_str())
        .bind(now.to_rfc3339())
        .fetch_optional(&self.pool)
        .await
        .map_err(store_err)?;
        row.as_ref().map(row_to_auth_transaction).transpose()
    }

    /// One `BEGIN … COMMIT` (OA3/OA4/OA6): take the transaction (see
    /// [`take_consent_transaction`]) and insert the code. A refusal, or a
    /// `code_hash` primary-key collision, rolls back, so neither effect
    /// applies.
    #[instrument(skip(self, nonce_hash, code))]
    async fn approve_auth_transaction(
        &self,
        tx_id: &str,
        nonce_hash: &Secret<String>,
        code: &AuthorizationCode,
        now: Timestamp,
    ) -> Result<AuthTxDecisionResult> {
        let scopes = encode_scope_list(&code.scopes, "scopes")?;
        let mut db_tx = self.pool.begin().await.map_err(store_err)?;
        let taken = match take_consent_transaction(&mut db_tx, tx_id, nonce_hash, now).await? {
            Ok(taken) => taken,
            Err(refusal) => {
                db_tx.rollback().await.map_err(store_err)?;
                return Ok(refusal);
            }
        };

        let inserted = sqlx::query(
            "INSERT INTO oauth_auth_codes (code_hash, family_id, user_id, client_id, \
             client_name, redirect_uri, resource, scopes, code_challenge, provider, created_at, \
             expires_at, consumed_at, retain_until) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
        )
        .bind(code.code_hash.expose())
        .bind(&code.family_id)
        .bind(&code.user_id)
        .bind(&code.client_id)
        .bind(&code.client_name)
        .bind(&code.redirect_uri)
        .bind(&code.resource)
        .bind(&scopes)
        .bind(&code.code_challenge)
        .bind(&code.provider)
        .bind(code.created_at.to_rfc3339())
        .bind(code.expires_at.to_rfc3339())
        .bind(code.consumed_at.map(|ts| ts.to_rfc3339()))
        .bind(code.retain_until.to_rfc3339())
        .execute(&mut *db_tx)
        .await;
        if let Err(e) = inserted {
            // Neither effect applies: the transaction stays in
            // `AwaitingConsent` and an existing code is untouched.
            db_tx.rollback().await.map_err(store_err)?;
            return Err(Error::StoreError {
                detail: if is_unique_violation(&e) {
                    "authorization code already exists".to_string()
                } else {
                    e.to_string()
                },
            });
        }

        db_tx.commit().await.map_err(store_err)?;
        Ok(AuthTxDecisionResult::Applied(taken))
    }

    /// One `BEGIN … COMMIT` (OA3): approval's checks without the code insert.
    #[instrument(skip(self, nonce_hash))]
    async fn deny_auth_transaction(
        &self,
        tx_id: &str,
        nonce_hash: &Secret<String>,
        now: Timestamp,
    ) -> Result<AuthTxDecisionResult> {
        let mut db_tx = self.pool.begin().await.map_err(store_err)?;
        match take_consent_transaction(&mut db_tx, tx_id, nonce_hash, now).await? {
            Ok(taken) => {
                db_tx.commit().await.map_err(store_err)?;
                Ok(AuthTxDecisionResult::Applied(taken))
            }
            Err(refusal) => {
                db_tx.rollback().await.map_err(store_err)?;
                Ok(refusal)
            }
        }
    }

    #[instrument(skip(self))]
    async fn delete_auth_transaction(&self, tx_id: &str) -> Result<()> {
        sqlx::query("DELETE FROM oauth_auth_transactions WHERE tx_id = ?1")
            .bind(tx_id)
            .execute(&self.pool)
            .await
            .map_err(store_err)?;
        Ok(())
    }

    /// One `BEGIN … COMMIT` (OA3/OA5) opened by the conditional consuming
    /// `UPDATE … RETURNING`, so it holds the write lock from its first
    /// statement and concurrent redemptions serialize: exactly one moves
    /// `consumed_at` off NULL. Every other caller then reads the consumed row
    /// and reports `AlreadyConsumed` while `retain_until > now`.
    #[instrument(skip(self, code_hash))]
    async fn consume_authorization_code(
        &self,
        code_hash: &Secret<String>,
        now: Timestamp,
        retain_until: Timestamp,
    ) -> Result<AuthCodeConsumeResult> {
        let now_str = now.to_rfc3339();
        let mut db_tx = self.pool.begin().await.map_err(store_err)?;
        let consumed = sqlx::query(
            "UPDATE oauth_auth_codes SET consumed_at = ?1, retain_until = ?2 \
             WHERE code_hash = ?3 AND consumed_at IS NULL AND expires_at > ?4 RETURNING *",
        )
        .bind(&now_str)
        .bind(retain_until.to_rfc3339())
        .bind(code_hash.expose())
        .bind(&now_str)
        .fetch_optional(&mut *db_tx)
        .await
        .map_err(store_err)?;
        if let Some(row) = consumed {
            let code = row_to_auth_code(&row)?;
            db_tx.commit().await.map_err(store_err)?;
            return Ok(AuthCodeConsumeResult::Consumed(code));
        }

        let existing = sqlx::query("SELECT * FROM oauth_auth_codes WHERE code_hash = ?1")
            .bind(code_hash.expose())
            .fetch_optional(&mut *db_tx)
            .await
            .map_err(store_err)?;
        let existing = existing.as_ref().map(row_to_auth_code).transpose()?;
        db_tx.commit().await.map_err(store_err)?;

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
             WHERE user_id = ?1 AND COALESCE(consumed_at, expires_at) > ?2",
        )
        .bind(user_id)
        .bind(since.to_rfc3339())
        .fetch_all(&self.pool)
        .await
        .map_err(store_err)?;
        rows.iter().map(row_to_auth_code).collect()
    }

    /// Single conditional `DELETE` (OA8): SQLite serializes writers, so a
    /// concurrent consumption is either visible to the `WHERE` or finds the
    /// row gone.
    #[instrument(skip(self, code_hash))]
    async fn cancel_authorization_code(&self, code_hash: &Secret<String>) -> Result<bool> {
        let deleted = sqlx::query(
            "DELETE FROM oauth_auth_codes WHERE code_hash = ?1 AND consumed_at IS NULL",
        )
        .bind(code_hash.expose())
        .execute(&self.pool)
        .await
        .map_err(store_err)?;
        Ok(deleted.rows_affected() == 1)
    }

    /// Single conditional `UPDATE` (OA8) on the stored `scopes` text, as in
    /// [`Self::update_session_scopes`].
    #[instrument(skip(self, code_hash, expected_scopes, new_scopes))]
    async fn update_authorization_code_scopes(
        &self,
        code_hash: &Secret<String>,
        expected_scopes: &[String],
        new_scopes: &[String],
    ) -> Result<bool> {
        let updated = sqlx::query(
            "UPDATE oauth_auth_codes SET scopes = ?1 \
             WHERE code_hash = ?2 AND consumed_at IS NULL AND scopes = ?3",
        )
        .bind(encode_scope_list(new_scopes, "scopes")?)
        .bind(code_hash.expose())
        .bind(encode_scope_list(expected_scopes, "scopes")?)
        .execute(&self.pool)
        .await
        .map_err(store_err)?;
        Ok(updated.rows_affected() == 1)
    }
}

impl SqliteRepository {
    /// Fetch one retirement record by hash, if it is still retained. Inherent
    /// helper (not a port method): `resolve_refresh_token` needs the raw
    /// record to evaluate the successor pointer, while `/revoke`'s liveness
    /// lookup deliberately does not see retirement records as sessions.
    async fn get_retired_record(&self, token_hash: &str) -> Result<Option<RetiredRefreshToken>> {
        let row = sqlx::query("SELECT * FROM retired_refresh_tokens WHERE refresh_token_hash = ?1")
            .bind(token_hash)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| Error::StoreError {
                detail: e.to_string(),
            })?;

        match row {
            Some(ref r) => Ok(Some(row_to_retired(r)?)),
            None => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oidc_exchange_core::time::SignedDuration;
    use oidc_exchange_test_utils::{
        grace_contract, refresh_contract, revoke_contract, session_contract, user_status_contract,
    };

    /// Reuse-retention window used by every test repository: one hour — short
    /// enough that deadline arithmetic stays inside a test's lifetime, and
    /// positive per the constructor's precondition.
    const TEST_REUSE_RETENTION_SECS: u64 = 3600;

    /// The path that opens a database in memory instead of a file.
    const IN_MEMORY_PATH: &str = ":memory:";

    async fn create_test_repo() -> SqliteRepository {
        let pool = create_pool(IN_MEMORY_PATH).await.expect("create_pool");
        SqliteRepository::new(pool, TEST_REUSE_RETENTION_SECS)
    }

    #[tokio::test]
    async fn sqlite_user_crud() {
        let repo = create_test_repo().await;

        // Create user
        let new_user = NewUser {
            external_id: "google|user123".to_string(),
            provider: "google".to_string(),
            email: Some("alice@example.com".to_string()),
            display_name: Some("Alice".to_string()),
        };
        let created = repo.create_user(&new_user).await.expect("create_user");
        assert!(created.id.starts_with("usr_"));
        assert_eq!(created.external_id, "google|user123");
        assert_eq!(created.provider, "google");
        assert_eq!(created.email.as_deref(), Some("alice@example.com"));
        assert_eq!(created.status, UserStatus::Active);
        assert_eq!(created.version, INITIAL_USER_VERSION);

        // Get by ID
        let fetched = repo
            .get_user_by_id(&created.id)
            .await
            .expect("get_user_by_id")
            .expect("user should exist");
        assert_eq!(fetched.id, created.id);
        assert_eq!(fetched.version, INITIAL_USER_VERSION);

        // Get by external ID
        let fetched_ext = repo
            .get_user_by_external_id("google|user123", "google")
            .await
            .expect("get_user_by_external_id")
            .expect("user should exist");
        assert_eq!(fetched_ext.id, created.id);

        // Get non-existent
        let none = repo
            .get_user_by_id("usr_nonexistent")
            .await
            .expect("get_user_by_id");
        assert!(none.is_none());

        // Update user
        let patch = UserPatch {
            email: Some("alice-new@example.com".to_string()),
            display_name: None,
            metadata: Some({
                let mut m = HashMap::new();
                m.insert("key".to_string(), Value::String("val".to_string()));
                m
            }),
            claims: None,
            status: None,
        };
        let updated = repo
            .update_user(&created.id, &patch)
            .await
            .expect("update_user");
        assert_eq!(updated.email.as_deref(), Some("alice-new@example.com"));
        assert_eq!(
            updated.metadata.get("key"),
            Some(&Value::String("val".to_string()))
        );

        // Verify update persisted
        let re_fetched = repo
            .get_user_by_id(&created.id)
            .await
            .expect("get_user_by_id")
            .expect("user should exist");
        assert_eq!(re_fetched.email.as_deref(), Some("alice-new@example.com"));

        // Delete (soft)
        repo.delete_user(&created.id).await.expect("delete_user");
        let deleted = repo
            .get_user_by_id(&created.id)
            .await
            .expect("get_user_by_id")
            .expect("user should still exist");
        assert_eq!(deleted.status, UserStatus::Deleted);
    }

    #[tokio::test]
    async fn sqlite_session_crud() {
        let repo = create_test_repo().await;

        let now = Timestamp::now();
        let session = Session {
            user_id: "usr_test123".to_string(),
            refresh_token_hash: Secret::new("hash_abc123".to_string()),
            family_id: "fam_0000000000000000000000000a".to_string(),
            generation: 0,
            provider: "google".to_string(),
            expires_at: now + SignedDuration::from_hours(24),
            rotated_at: None,
            device_id: Some("device-1".to_string()),
            user_agent: Some("test-agent".to_string()),
            ip_address: Some("10.0.0.1".to_string()),
            location: None,
            created_at: now,
            session_kind: Default::default(),
            audience: String::new(),
            client_id: None,
            client_name: None,
            scopes: Vec::new(),
        };

        // Store
        repo.store_refresh_token(&session)
            .await
            .expect("store_refresh_token");

        // Get
        let fetched = repo
            .get_session_by_refresh_token(&Secret::new("hash_abc123".to_string()))
            .await
            .expect("get_session")
            .expect("session should exist");
        assert_eq!(fetched.user_id, "usr_test123");
        assert_eq!(fetched.device_id.as_deref(), Some("device-1"));

        // Non-existent
        let none = repo
            .get_session_by_refresh_token(&Secret::new("hash_nonexistent".to_string()))
            .await
            .expect("get_session");
        assert!(none.is_none());

        // Store second session
        let session2 = Session {
            user_id: "usr_test123".to_string(),
            refresh_token_hash: Secret::new("hash_def456".to_string()),
            family_id: "fam_0000000000000000000000000b".to_string(),
            generation: 0,
            provider: "google".to_string(),
            expires_at: now + SignedDuration::from_hours(24),
            rotated_at: None,
            device_id: None,
            user_agent: None,
            ip_address: None,
            location: None,
            created_at: now,
            session_kind: Default::default(),
            audience: String::new(),
            client_id: None,
            client_name: None,
            scopes: Vec::new(),
        };
        repo.store_refresh_token(&session2)
            .await
            .expect("store second session");

        // Revoke single
        repo.revoke_session(&Secret::new("hash_abc123".to_string()))
            .await
            .expect("revoke_session");
        assert!(repo
            .get_session_by_refresh_token(&Secret::new("hash_abc123".to_string()))
            .await
            .expect("get")
            .is_none());
        assert!(repo
            .get_session_by_refresh_token(&Secret::new("hash_def456".to_string()))
            .await
            .expect("get")
            .is_some());

        // Re-store first, then revoke all
        repo.store_refresh_token(&session).await.expect("re-store");
        repo.revoke_all_user_sessions("usr_test123")
            .await
            .expect("revoke_all");
        assert!(repo
            .get_session_by_refresh_token(&Secret::new("hash_abc123".to_string()))
            .await
            .expect("get")
            .is_none());
        assert!(repo
            .get_session_by_refresh_token(&Secret::new("hash_def456".to_string()))
            .await
            .expect("get")
            .is_none());
    }

    /// Every path that SQLite opens without a file gets the single-connection pool,
    /// including the forms that only SQLite's own URI parsing recognises.
    #[tokio::test]
    async fn paths_without_a_file_get_the_in_memory_pool() {
        for path in [
            ":memory:",
            "file::memory:",
            "file::memory:?cache=shared",
            "file:rem13_in_memory?mode=memory",
            "file:rem13_in_memory?cache=shared&mode=memory",
            // Percent-escapes are decoded and a fragment is ignored.
            "file:%3Amemory%3A",
            "file:rem13_in_memory?mode=%6Demory",
            "file::memory:#fragment",
            // The last `mode=` wins.
            "file:rem13_in_memory?mode=rwc&mode=memory",
            // An empty path is a private temporary database, one per connection.
            "",
            "file:",
        ] {
            let pool = create_pool(path).await.expect(path);
            assert_eq!(pool.options().get_max_connections(), 1, "{path}");
            assert!(pool.options().get_idle_timeout().is_none(), "{path}");
            assert!(pool.options().get_max_lifetime().is_none(), "{path}");
            assert!(
                path.is_empty() || !std::path::Path::new(path).exists(),
                "{path} was created as a file"
            );
            assert!(
                !std::path::Path::new("rem13_in_memory").exists(),
                "{path} created a file"
            );
            let repo = SqliteRepository::new(pool, TEST_REUSE_RETENTION_SECS);
            assert_eq!(
                repo.count_active_sessions().await.expect("count"),
                0,
                "{path}"
            );
        }
    }

    /// A database with a file gets the file pool, also when its path or URI
    /// only looks like one to memory.
    #[tokio::test]
    async fn paths_to_a_file_get_the_file_pool() {
        let dir = tempfile::tempdir().expect("tempdir");
        let dir_path = dir.path().to_str().expect("utf8 path");
        for (path, file) in [
            (format!("{dir_path}/memory.sqlite3"), "memory.sqlite3"),
            (format!("file:{dir_path}/uri.sqlite3"), "uri.sqlite3"),
            (
                format!("file:{dir_path}/rwc.sqlite3?mode=rwc"),
                "rwc.sqlite3",
            ),
            // The query is part of the fragment, which SQLite ignores.
            (
                format!("file:{dir_path}/fragment.sqlite3#?mode=memory"),
                "fragment.sqlite3",
            ),
            // The last `mode=` wins.
            (
                format!("file:{dir_path}/last.sqlite3?mode=memory&mode=rwc"),
                "last.sqlite3",
            ),
        ] {
            let pool = create_pool(&path).await.expect("create_pool");
            assert_eq!(pool.options().get_max_connections(), 5, "{path}");
            assert!(pool.options().get_idle_timeout().is_some(), "{path}");
            let journal_mode: String = sqlx::query_scalar("PRAGMA journal_mode")
                .fetch_one(&pool)
                .await
                .expect("journal_mode");
            assert_eq!(journal_mode, "wal", "{path}");
            assert!(dir.path().join(file).exists(), "{path} created no file");
            pool.close().await;
        }
    }

    /// Pools opened with one `cache=shared` URI to memory share a database;
    /// without it each pool has its own.
    #[tokio::test]
    async fn only_shared_cache_uris_share_an_in_memory_database() {
        for (path, shared) in [
            ("file:rem13_shared?mode=memory&cache=shared", true),
            ("file:rem13_private?mode=memory", false),
            (":memory:", false),
        ] {
            let first = SqliteRepository::new(
                create_pool(path).await.expect("first pool"),
                TEST_REUSE_RETENTION_SECS,
            );
            let second = SqliteRepository::new(
                create_pool(path).await.expect("second pool"),
                TEST_REUSE_RETENTION_SECS,
            );
            let expires_at = Timestamp::now() + SignedDuration::from_mins(5);
            assert!(first
                .put_single_use("nonce:shared", expires_at)
                .await
                .expect("put"));
            assert_eq!(
                second
                    .single_use_exists("nonce:shared")
                    .await
                    .expect("exists"),
                shared,
                "{path}"
            );
        }
    }

    #[tokio::test]
    async fn create_pool_runs_migrations_and_round_trips_version() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("oidc.sqlite3");
        let path_str = path.to_str().expect("utf8 path").to_string();

        let pool = create_pool(&path_str).await.expect("create_pool");
        let repo = SqliteRepository::new(pool, TEST_REUSE_RETENTION_SECS);

        let created = repo
            .create_user(&NewUser {
                external_id: "google|pooltest".to_string(),
                provider: "google".to_string(),
                email: Some("pool@example.com".to_string()),
                display_name: None,
            })
            .await
            .expect("create_user via real create_pool");
        assert_eq!(created.version, INITIAL_USER_VERSION);

        let fetched = repo
            .get_user_by_id(&created.id)
            .await
            .expect("get_user_by_id")
            .expect("user should exist");
        assert_eq!(fetched.version, created.version);
    }

    /// Simultaneous callers share one in-memory database, and the pool never closes the
    /// connection that holds it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn create_pool_keeps_one_in_memory_database() {
        const CALLERS: usize = 20;

        let pool = create_pool(IN_MEMORY_PATH).await.expect("create_pool");
        assert_eq!(pool.options().get_max_connections(), 1);
        assert_eq!(pool.options().get_idle_timeout(), None);
        assert_eq!(pool.options().get_max_lifetime(), None);
        assert!(!pool.options().get_test_before_acquire());

        let repo = std::sync::Arc::new(SqliteRepository::new(pool, TEST_REUSE_RETENTION_SECS));
        let mut tasks = Vec::with_capacity(CALLERS);
        for index in 0..CALLERS {
            let repo = std::sync::Arc::clone(&repo);
            tasks.push(tokio::spawn(async move {
                let created = repo
                    .create_user(&NewUser {
                        external_id: format!("google|memory-{index}"),
                        provider: "google".to_string(),
                        email: None,
                        display_name: None,
                    })
                    .await?;
                repo.get_user_by_id(&created.id).await
            }));
        }
        for task in tasks {
            let found = task.await.expect("task").expect("shared database");
            assert!(found.is_some(), "a created user must be readable");
        }
    }

    /// Callers that are cancelled part-way, as when a client disconnects, must not make the
    /// pool close the connection that holds the in-memory database.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn cancelled_callers_keep_the_in_memory_database() {
        const ROUNDS: u64 = 1000;

        let pool = create_pool(IN_MEMORY_PATH).await.expect("create_pool");
        let repo = std::sync::Arc::new(SqliteRepository::new(
            pool.clone(),
            TEST_REUSE_RETENTION_SECS,
        ));
        let new_user = |external_id: String| NewUser {
            external_id,
            provider: "google".to_string(),
            email: None,
            display_name: None,
        };
        let kept = repo
            .create_user(&new_user("google|kept".to_string()))
            .await
            .expect("create user");

        let mut cancelled = 0;
        for round in 0..ROUNDS {
            let repo = std::sync::Arc::clone(&repo);
            let user = new_user(format!("google|cancelled-{round}"));
            let caller = tokio::spawn(async move {
                // One plain statement and one transaction, cancelled at varying points.
                let _ = repo.create_user(&user).await;
                let _ = repo.cleanup_expired_sessions().await;
            });
            if round % 2 == 0 {
                tokio::task::yield_now().await;
            }
            caller.abort();
            if caller.await.is_err() {
                cancelled += 1;
            }
        }
        assert!(cancelled > 0, "no caller was cancelled");

        let found = repo.get_user_by_id(&kept.id).await.expect("get user");
        assert!(
            found.is_some(),
            "the database must survive cancelled callers"
        );
        assert_eq!(pool.size(), 1);
        repo.cleanup_expired_sessions()
            .await
            .expect("a transaction must still work");
    }

    /// Negative-space: a `users` row written before the `version` column existed must
    /// still read back as [`INITIAL_USER_VERSION`] once the idempotent migration runs.
    #[tokio::test]
    async fn legacy_row_without_version_column_defaults_to_initial_version() {
        let options = SqliteConnectOptions::new()
            .filename(":memory:")
            .create_if_missing(true)
            .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
            .foreign_keys(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await
            .expect("failed to create in-memory pool");

        // Simulate a pre-migration `users` table: no `version` column.
        sqlx::query(
            "CREATE TABLE users (
                id              TEXT PRIMARY KEY,
                external_id     TEXT NOT NULL,
                provider        TEXT NOT NULL,
                email           TEXT,
                display_name    TEXT,
                metadata        TEXT NOT NULL DEFAULT '{}',
                claims          TEXT NOT NULL DEFAULT '{}',
                status          TEXT NOT NULL DEFAULT 'active',
                created_at      TEXT NOT NULL,
                updated_at      TEXT NOT NULL
            )",
        )
        .execute(&pool)
        .await
        .expect("create legacy users table");

        let now_str = Timestamp::now().to_rfc3339();
        sqlx::query(
            "INSERT INTO users (id, external_id, provider, status, created_at, updated_at) \
             VALUES (?1, ?2, ?3, 'active', ?4, ?4)",
        )
        .bind("usr_legacy")
        .bind("legacy-ext")
        .bind("google")
        .bind(&now_str)
        .execute(&pool)
        .await
        .expect("insert legacy row");

        ensure_version_column(&pool)
            .await
            .expect("migration should add the version column");

        let repo = SqliteRepository::new(pool, TEST_REUSE_RETENTION_SECS);
        let user = repo
            .get_user_by_id("usr_legacy")
            .await
            .expect("get_user_by_id")
            .expect("legacy user should be found");
        assert_eq!(user.version, INITIAL_USER_VERSION);
        assert_eq!(user.external_id, "legacy-ext");
    }

    #[tokio::test]
    async fn ensure_version_column_is_idempotent() {
        let repo = create_test_repo().await;

        ensure_version_column(&repo.pool)
            .await
            .expect("first call should succeed (column already present)");
        ensure_version_column(&repo.pool)
            .await
            .expect("second call should also succeed");

        let version_columns =
            sqlx::query("SELECT name FROM pragma_table_info('users') WHERE name = 'version'")
                .fetch_all(&repo.pool)
                .await
                .expect("query table info");
        assert_eq!(
            version_columns.len(),
            1,
            "version column should not be duplicated by repeated migration runs"
        );
    }

    #[tokio::test]
    async fn create_user_duplicate_external_id_returns_conflict() {
        let repo = create_test_repo().await;

        let new_user = NewUser {
            external_id: "google|dup_test".to_string(),
            provider: "google".to_string(),
            email: Some("dup@example.com".to_string()),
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
    async fn delete_user_frees_external_id_for_recreation() {
        let repo = create_test_repo().await;

        let new_user = NewUser {
            external_id: "google|sqlite_delete_frees_test".to_string(),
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
    async fn partial_unique_index_migration_upgrades_legacy_full_index_and_is_idempotent() {
        let repo = create_test_repo().await;

        // Simulate a legacy database: replace the partial index the test-repo bootstrap
        // just created with the old full unique index that predates this migration
        // (uniqueness enforced across *all* rows, deleted or not).
        sqlx::query("DROP INDEX IF EXISTS idx_users_external_id_provider")
            .execute(&repo.pool)
            .await
            .expect("drop partial index to simulate a legacy schema");
        sqlx::query(
            "CREATE UNIQUE INDEX idx_users_external_id_provider ON users(external_id, provider)",
        )
        .execute(&repo.pool)
        .await
        .expect("recreate legacy full unique index");

        // Re-running the migration DDL (statement by statement, as `create_pool` and this
        // test harness both do for SQLite) must drop the legacy full index and recreate it
        // as partial — and running it a second time must not error (idempotent).
        for _ in 0..2 {
            for statement in MIGRATIONS.split(';') {
                let trimmed = statement.trim();
                if !trimmed.is_empty() {
                    sqlx::query(trimmed)
                        .execute(&repo.pool)
                        .await
                        .expect("re-running a migration statement should not error");
                }
            }
        }

        let new_user = NewUser {
            external_id: "google|sqlite_migration_test".to_string(),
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
    /// still map to `Error::StoreError`, not be misclassified as `Conflict`.
    #[tokio::test]
    async fn create_user_non_unique_failure_maps_to_store_error() {
        let repo = create_test_repo().await;

        // Drop the table out from under `create_user` so the insert fails for a reason
        // other than a unique-constraint violation ("no such table", SQLite primary
        // result code `SQLITE_ERROR`).
        sqlx::query("DROP TABLE users")
            .execute(&repo.pool)
            .await
            .expect("drop users table");

        let err = repo
            .create_user(&NewUser {
                external_id: "google|store_error_test".to_string(),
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

    /// [`is_unique_violation`] must decide from the driver's structured extended result
    /// code, not a substring of the error message: a genuine unique-constraint violation
    /// reads `true` off code `2067`, and a differently-coded failure (here, a `NOT NULL`
    /// violation) reads `false`.
    #[tokio::test]
    async fn is_unique_violation_reads_structured_code_not_message() {
        let repo = create_test_repo().await;

        let now_str = Timestamp::now().to_rfc3339();
        sqlx::query(
            "INSERT INTO users (id, external_id, provider, status, created_at, updated_at) \
             VALUES (?1, ?2, ?3, 'active', ?4, ?4)",
        )
        .bind("usr_unique_probe")
        .bind("google|unique_probe")
        .bind("google")
        .bind(&now_str)
        .execute(&repo.pool)
        .await
        .expect("seed row for unique-violation probe");

        let unique_violation_err = sqlx::query(
            "INSERT INTO users (id, external_id, provider, status, created_at, updated_at) \
             VALUES (?1, ?2, ?3, 'active', ?4, ?4)",
        )
        .bind("usr_unique_probe_2")
        .bind("google|unique_probe")
        .bind("google")
        .bind(&now_str)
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
        assert_eq!(code, SQLITE_UNIQUE_VIOLATION_CODE);

        let not_null_violation_err = sqlx::query(
            "INSERT INTO users (id, external_id, provider, status, created_at, updated_at) \
             VALUES (?1, NULL, ?2, 'active', ?3, ?3)",
        )
        .bind("usr_not_null_probe")
        .bind("google")
        .bind(&now_str)
        .execute(&repo.pool)
        .await
        .expect_err("NULL into a NOT NULL column should fail");
        assert!(
            !is_unique_violation(&not_null_violation_err),
            "a NOT NULL violation must not be misclassified as a unique violation"
        );
    }

    /// A [`SqliteRepository`] backed by a file (not `:memory:`) with a multi-connection
    /// pool, so two callers can genuinely race concurrent writes against the same row —
    /// an in-memory, single-connection pool serializes every query at the connection level
    /// and cannot exercise `update_user`'s version-conflict retry path. The returned
    /// `TempDir` must be kept alive for the database file to remain in place.
    async fn create_racing_test_repo() -> (SqliteRepository, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("racing.sqlite3");
        let path_str = path.to_str().expect("utf8 path").to_string();

        let options = SqliteConnectOptions::new()
            .filename(&path_str)
            .create_if_missing(true)
            .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
            .foreign_keys(true);

        let pool = SqlitePoolOptions::new()
            .max_connections(4)
            .connect_with(options)
            .await
            .expect("failed to create file-backed pool");

        for statement in MIGRATIONS.split(';') {
            let trimmed = statement.trim();
            if !trimmed.is_empty() {
                sqlx::query(trimmed)
                    .execute(&pool)
                    .await
                    .expect("failed to run migration statement");
            }
        }

        (SqliteRepository::new(pool, TEST_REUSE_RETENTION_SECS), dir)
    }

    #[tokio::test]
    async fn racing_suspend_and_claims_patch_ends_suspended() {
        let (repo, _dir) = create_racing_test_repo().await;

        let created = repo
            .create_user(&NewUser {
                external_id: "google|sqlite_version_race_test".to_string(),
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
    async fn overlapped_deletion_is_final() {
        let (repo, _dir) = create_racing_test_repo().await;
        let sessions = SqliteRepository::new(repo.pool.clone(), TEST_REUSE_RETENTION_SECS);
        user_status_contract::assert_overlapped_deletion_is_final(repo, sessions).await;
    }

    #[tokio::test]
    async fn overlapped_suspension_revokes_sessions() {
        let (repo, _dir) = create_racing_test_repo().await;
        let sessions = SqliteRepository::new(repo.pool.clone(), TEST_REUSE_RETENTION_SECS);
        user_status_contract::assert_overlapped_suspension_revokes_sessions(repo, sessions).await;
    }

    #[tokio::test]
    async fn sign_out_ends_a_session_that_is_being_refreshed() {
        let (repo, _dir) = create_racing_test_repo().await;
        let sessions = SqliteRepository::new(repo.pool.clone(), TEST_REUSE_RETENTION_SECS);
        revoke_contract::assert_sign_out_ends_a_session_that_is_being_refreshed(repo, sessions)
            .await;
    }

    #[tokio::test]
    async fn a_replaced_token_works_in_its_grace_period() {
        let (repo, _dir) = create_racing_test_repo().await;
        let sessions = SqliteRepository::new(repo.pool.clone(), TEST_REUSE_RETENTION_SECS);
        grace_contract::assert_a_replaced_token_works_in_its_grace_period(repo, sessions).await;
    }

    #[tokio::test]
    async fn a_replaced_token_is_reuse_after_its_grace_period() {
        let (repo, _dir) = create_racing_test_repo().await;
        let sessions = SqliteRepository::new(repo.pool.clone(), TEST_REUSE_RETENTION_SECS);
        grace_contract::assert_a_replaced_token_is_reuse_after_its_grace_period(repo, sessions)
            .await;
    }

    #[tokio::test]
    async fn sign_out_ends_a_session_from_before_rotation() {
        let (repo, _dir) = create_racing_test_repo().await;
        let user = revoke_contract::create_user(&repo).await;
        for token in revoke_contract::PRE_ROTATION_TOKENS {
            seed_legacy_session(&repo, &session_contract::fixture_hash(token), &user).await;
        }
        let sessions = SqliteRepository::new(repo.pool.clone(), TEST_REUSE_RETENTION_SECS);
        revoke_contract::assert_sign_out_ends_a_session_from_before_rotation(repo, sessions).await;
    }

    #[tokio::test]
    async fn overlapped_sign_in_is_refused() {
        let (repo, _dir) = create_racing_test_repo().await;
        let sessions = SqliteRepository::new(repo.pool.clone(), TEST_REUSE_RETENTION_SECS);
        user_status_contract::assert_overlapped_sign_in_is_refused(repo, sessions).await;
    }

    #[tokio::test]
    async fn stopped_deletion_can_be_finished() {
        let (repo, _dir) = create_racing_test_repo().await;
        let sessions = SqliteRepository::new(repo.pool.clone(), TEST_REUSE_RETENTION_SECS);
        user_status_contract::assert_stopped_deletion_can_be_finished(repo, sessions).await;
    }

    #[tokio::test]
    async fn overtaken_refresh_is_refused() {
        let (repo, _dir) = create_racing_test_repo().await;
        let users = || SqliteRepository::new(repo.pool.clone(), TEST_REUSE_RETENTION_SECS);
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

    // -----------------------------------------------------------------------
    // Refresh-token rotation and reuse detection (task 03)
    // -----------------------------------------------------------------------

    /// Insert a pre-rotation (legacy) session row exactly the way the
    /// pre-migration schema would have written it: NULL `family_id`,
    /// generation 0, NULL `rotated_at`.
    async fn seed_legacy_session(repo: &SqliteRepository, token_hash: &str, user_id: &str) {
        let now_str = Timestamp::now().to_rfc3339();
        let expires_str = (Timestamp::now() + SignedDuration::from_hours(24)).to_rfc3339();
        sqlx::query(
            "INSERT INTO sessions (refresh_token_hash, user_id, family_id, generation, provider, expires_at, rotated_at, device_id, user_agent, ip_address, created_at) \
             VALUES (?1, ?2, NULL, 0, 'google', ?3, NULL, NULL, NULL, NULL, ?4)",
        )
        .bind(token_hash)
        .bind(user_id)
        .bind(expires_str)
        .bind(now_str)
        .execute(&repo.pool)
        .await
        .expect("seed legacy session row");
    }

    async fn retired_count(repo: &SqliteRepository) -> i64 {
        let row = sqlx::query("SELECT COUNT(*) AS count FROM retired_refresh_tokens")
            .fetch_one(&repo.pool)
            .await
            .expect("count retirement records");
        row.get::<i64, _>("count")
    }

    /// The full SR1–SR5 shared suite against the SQLite store. One tag
    /// namespaces every fixture the suite creates.
    #[tokio::test]
    async fn sqlite_session_store_meets_sr1_through_sr5() {
        let repo = create_test_repo().await;
        oidc_exchange_test_utils::session_contract::assert_full_conformance(
            &repo,
            "sqlite-session-conformance",
        )
        .await;
    }

    /// The same suite on the production [`create_pool`], where two redemptions
    /// of one token run on separate connections. The loser must get `false`,
    /// which the service answers as a refused token, and never a store error,
    /// which it answers as a 500.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn sqlite_session_contract_holds_on_multi_connection_file_pool() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("sessions.sqlite3");
        let pool = create_pool(path.to_str().expect("utf8 path"))
            .await
            .expect("create_pool");
        let repo = SqliteRepository::new(pool, TEST_REUSE_RETENTION_SECS);
        // One race can pass by luck of timing, so run it several times.
        for round in 0..20 {
            oidc_exchange_test_utils::session_contract::assert_concurrent_rotation_yields_exactly_one_winner(
                &repo,
                &format!("sqlite-session-file-pool:round-{round}"),
            )
            .await;
        }
        oidc_exchange_test_utils::session_contract::assert_full_conformance(
            &repo,
            "sqlite-session-file-pool",
        )
        .await;
    }

    /// The full OA1–OA8 shared OAuth 2.1 suite against the SQLite store,
    /// including sweep reclamation by `cleanup_expired_sessions`.
    #[tokio::test]
    async fn sqlite_oauth21_store_meets_oa1_through_oa8() {
        let repo = create_test_repo().await;
        oidc_exchange_test_utils::oauth21_contract::assert_full_oauth21_conformance(
            &repo,
            "sqlite-oauth21-conformance",
        )
        .await;
    }

    /// The same suite against a file-backed WAL database opened through the
    /// production [`create_pool`] (multi-connection), on a multi-threaded
    /// runtime: the concurrent-claim, approval, denial, and redemption races
    /// then run on separate connections, exercising SQLite's real writer
    /// locking rather than the single-connection in-memory pool, and the
    /// startup migration path creates both OAuth tables.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn sqlite_oauth21_contract_holds_on_multi_connection_file_pool() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("oauth21.sqlite3");
        let pool = create_pool(path.to_str().expect("utf8 path"))
            .await
            .expect("create_pool");
        let repo = SqliteRepository::new(pool, TEST_REUSE_RETENTION_SECS);
        oidc_exchange_test_utils::oauth21_contract::assert_full_oauth21_conformance(
            &repo,
            "sqlite-oauth21-file-pool",
        )
        .await;
    }

    /// Rotations of unrelated sessions never fail each other. Each rotation
    /// reads before it writes, so a deferred transaction would hold a read
    /// snapshot while another connection commits, and SQLite then refuses the
    /// upgrade to a write at once (`database is locked`) without waiting for
    /// the busy timeout. Runs on the production pool: the failure needs
    /// several connections to one file.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_rotations_of_unrelated_sessions_all_succeed() {
        use oidc_exchange_test_utils::session_contract::family_chain;

        const USERS: usize = 20;

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("rotations.sqlite3");
        let pool = create_pool(path.to_str().expect("utf8 path"))
            .await
            .expect("create_pool");
        let repo = std::sync::Arc::new(SqliteRepository::new(pool, TEST_REUSE_RETENTION_SECS));

        let mut chains = Vec::with_capacity(USERS);
        for index in 0..USERS {
            let chain = family_chain("sqlite-rotations", index, &format!("usr_rotation_{index}"));
            repo.store_refresh_token(&chain.gen0)
                .await
                .expect("store generation 0");
            chains.push(chain);
        }

        let start = std::sync::Arc::new(tokio::sync::Barrier::new(USERS));
        let mut tasks = Vec::with_capacity(USERS);
        for chain in chains {
            let repo = std::sync::Arc::clone(&repo);
            let start = std::sync::Arc::clone(&start);
            tasks.push(tokio::spawn(async move {
                start.wait().await;
                for (live, next) in [(&chain.gen0, &chain.gen1), (&chain.gen1, &chain.gen2)] {
                    let won = repo
                        .rotate_refresh_token(live.refresh_token_hash.expose(), next)
                        .await?;
                    assert!(won, "nothing else redeems this session's token");
                }
                Ok::<(), Error>(())
            }));
        }

        let mut failures = Vec::new();
        for task in tasks {
            if let Err(error) = task.await.expect("rotation task") {
                failures.push(error.to_string());
            }
        }
        assert!(
            failures.is_empty(),
            "{} of {USERS} sessions failed to rotate: {failures:?}",
            failures.len()
        );
    }

    /// A pre-rotation row (NULL `family_id`) counts as one session in the bulk
    /// revocation count.
    #[tokio::test]
    async fn revoke_all_counts_legacy_row_as_one_session() {
        let repo = create_test_repo().await;
        let hash = oidc_exchange_test_utils::session_contract::fixture_hash("sqlite-legacy:count");
        seed_legacy_session(&repo, &hash, "usr_legacy").await;

        assert_eq!(
            repo.revoke_all_user_sessions("usr_legacy").await.unwrap(),
            1
        );
        assert_eq!(
            repo.revoke_all_user_sessions("usr_legacy").await.unwrap(),
            0
        );
    }

    /// A legacy row's first redemption swaps atomically but writes no
    /// retirement record — there is no prior generation to detect reuse
    /// against — and the presented hash reads Unknown afterwards. The
    /// replacement carries the caller's newly-minted family; nothing here
    /// synthesizes one.
    #[tokio::test]
    async fn legacy_row_first_redemption_swaps_without_retirement_record() {
        let repo = create_test_repo().await;
        let legacy_hash = oidc_exchange_test_utils::session_contract::fixture_hash(
            "sqlite-legacy:first-redemption",
        );
        seed_legacy_session(&repo, &legacy_hash, "usr_legacy").await;

        // Classification is storage-factual: the sentinel-carrying row is Live.
        let legacy = repo
            .get_session_by_refresh_token(&Secret::new(legacy_hash.clone()))
            .await
            .expect("read legacy row")
            .expect("legacy row must exist");
        assert_eq!(legacy.family_id, "", "sentinel family on read");
        assert_eq!(legacy.generation, 0);
        assert_eq!(legacy.rotated_at, None);

        let base = Timestamp::now();
        let new_family =
            oidc_exchange_test_utils::session_contract::fixture_family_id("sqlite-legacy:new-fam");
        assert!(is_valid_family_id(&new_family));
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

        use oidc_exchange_core::domain::RefreshResolution::*;
        assert_eq!(
            repo.resolve_refresh_token(&legacy_hash)
                .await
                .expect("resolve"),
            Unknown,
            "a consumed legacy row has no retained record and must read Unknown"
        );
        match repo
            .resolve_refresh_token(replacement.refresh_token_hash.expose())
            .await
            .expect("resolve replacement")
        {
            Live(session) => {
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
        assert_eq!(
            repo.count_active_sessions().await.expect("active count"),
            1,
            "exactly the replacement is active after the swap"
        );
    }

    /// Negative space: a losing CAS against a legacy row writes nothing at all.
    #[tokio::test]
    async fn legacy_row_failed_cas_leaves_store_untouched() {
        let repo = create_test_repo().await;
        let legacy_hash =
            oidc_exchange_test_utils::session_contract::fixture_hash("sqlite-legacy:cas-failure");
        seed_legacy_session(&repo, &legacy_hash, "usr_legacy").await;

        let base = Timestamp::now();
        let replacement = Session {
            refresh_token_hash: Secret::new(format!("{legacy_hash}-next")),
            family_id: oidc_exchange_test_utils::session_contract::fixture_family_id(
                "sqlite-legacy:cas-fam",
            ),
            user_id: "usr_legacy".to_string(),
            provider: "google".to_string(),
            expires_at: base + SignedDuration::from_hours(24),
            rotated_at: None,
            device_id: None,
            user_agent: None,
            ip_address: None,
            location: None,
            created_at: base,
            generation: 0,
            session_kind: Default::default(),
            audience: String::new(),
            client_id: None,
            client_name: None,
            scopes: Vec::new(),
        };

        let won = repo
            .rotate_refresh_token("no-such-live-hash", &replacement)
            .await
            .expect("rotation against an unknown live hash");
        assert!(!won, "a missing live generation must lose the CAS");
        assert!(
            *repo
                .get_session_by_refresh_token(&Secret::new(legacy_hash.clone()))
                .await
                .expect("read legacy row")
                .expect("legacy row must survive the lost race")
                .refresh_token_hash
                .expose()
                == legacy_hash,
        );
        assert_eq!(
            retired_count(&repo).await,
            0,
            "no retirement record may appear when the CAS fails"
        );
        assert!(
            repo.get_session_by_refresh_token(&replacement.refresh_token_hash)
                .await
                .expect("read replacement")
                .is_none(),
            "the loser's replacement must never be installed"
        );
    }

    /// Transaction rollback: when the replacement insert fails mid-transaction
    /// (its hash colliding with an existing live row), the whole unit rolls
    /// back — the live generation the delete removed comes back, and no
    /// orphaned retirement record is left behind (SR2's all-or-nothing rule
    /// under a real failure, not just a lost CAS).
    #[tokio::test]
    async fn failed_replacement_insert_rolls_back_delete_and_retirement() {
        let repo = create_test_repo().await;
        use oidc_exchange_test_utils::session_contract::{family_chain, fixture_family_id};

        let chain = family_chain("sqlite:rollback", 0, "usr_rollback");
        repo.store_refresh_token(&chain.gen0)
            .await
            .expect("store gen0");

        // An unrelated live row already occupying the replacement's hash: the
        // mid-transaction collision that forces the rollback.
        let blocker = Session {
            refresh_token_hash: chain.gen1.refresh_token_hash.clone(),
            family_id: fixture_family_id("sqlite:rollback:blocker-fam"),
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

    /// The migration upgrades a `sessions` table that predates the family
    /// columns without touching its rows, is safe to re-run, and legacy rows
    /// read back through the domain type with the sentinel values.
    #[tokio::test]
    async fn session_family_column_migration_upgrades_legacy_table_and_is_idempotent() {
        let options = SqliteConnectOptions::new()
            .filename(":memory:")
            .create_if_missing(true)
            .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal);
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await
            .expect("in-memory pool");

        // Simulate the pre-rotation schema: a sessions table with no family
        // columns, holding one row.
        sqlx::query(
            "CREATE TABLE sessions (
                refresh_token_hash  TEXT PRIMARY KEY,
                user_id             TEXT NOT NULL,
                provider            TEXT NOT NULL,
                expires_at          TEXT NOT NULL,
                device_id           TEXT,
                user_agent          TEXT,
                ip_address          TEXT,
                created_at          TEXT NOT NULL
            )",
        )
        .execute(&pool)
        .await
        .expect("create legacy sessions table");
        let now_str = Timestamp::now().to_rfc3339();
        let expires_str = (Timestamp::now() + SignedDuration::from_hours(1)).to_rfc3339();
        sqlx::query(
            "INSERT INTO sessions (refresh_token_hash, user_id, provider, expires_at, created_at) \
             VALUES ('legacy-hash', 'usr_legacy', 'google', ?1, ?2)",
        )
        .bind(expires_str)
        .bind(now_str)
        .execute(&pool)
        .await
        .expect("insert legacy row");

        // Run the upgrade path twice: every statement must stay idempotent.
        for _ in 0..2 {
            for statement in MIGRATIONS.split(';') {
                let trimmed = statement.trim();
                if !trimmed.is_empty() {
                    sqlx::query(trimmed)
                        .execute(&pool)
                        .await
                        .expect("re-running a migration statement should not error");
                }
            }
            ensure_session_family_columns(&pool)
                .await
                .expect("ensure_session_family_columns");
        }

        let repo = SqliteRepository::new(pool, TEST_REUSE_RETENTION_SECS);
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
        let canonical = oidc_exchange_test_utils::session_contract::generation_session(
            "usr_new",
            &oidc_exchange_test_utils::session_contract::fixture_family_id(
                "sqlite-migration:new-row",
            ),
            0,
            "canonical-hash".to_string(),
            Timestamp::now() + SignedDuration::from_hours(1),
            Timestamp::now(),
            None,
        );
        repo.store_refresh_token(&canonical)
            .await
            .expect("store canonical row post-migration");
        assert_eq!(
            repo.resolve_refresh_token(canonical.refresh_token_hash.expose())
                .await
                .expect("resolve canonical row"),
            oidc_exchange_core::domain::RefreshResolution::Live(canonical),
            "the upgraded table must accept and classify canonical rows"
        );
    }

    // -----------------------------------------------------------------------
    // Multi-audience session binding (adapter-local)
    // -----------------------------------------------------------------------

    /// Insert a pre-rotation row whose `family_id` is the empty string rather
    /// than NULL — the other pre-rotation shape `row_to_session` maps onto
    /// the empty sentinel — omitting every multi-audience column.
    async fn seed_empty_family_session(repo: &SqliteRepository, token_hash: &str, user_id: &str) {
        let now_str = Timestamp::now().to_rfc3339();
        let expires_str = (Timestamp::now() + SignedDuration::from_hours(24)).to_rfc3339();
        sqlx::query(
            "INSERT INTO sessions (refresh_token_hash, user_id, family_id, generation, provider, expires_at, created_at) \
             VALUES (?1, ?2, '', 0, 'google', ?3, ?4)",
        )
        .bind(token_hash)
        .bind(user_id)
        .bind(expires_str)
        .bind(now_str)
        .execute(&repo.pool)
        .await
        .expect("seed empty-family session row");
    }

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
    async fn legacy_rows_default_to_first_party_and_survive_oauth_kind_revocation() {
        use oidc_exchange_test_utils::session_contract::{
            as_oauth_client, family_chain, fixture_hash,
        };

        let repo = create_test_repo().await;
        let user = "usr_legacy_kind";
        let null_family = fixture_hash("sqlite-kind:null-family");
        let empty_family = fixture_hash("sqlite-kind:empty-family");
        seed_legacy_session(&repo, &null_family, user).await;
        seed_empty_family_session(&repo, &empty_family, user).await;
        sqlx::query(
            "INSERT INTO retired_refresh_tokens (refresh_token_hash, family_id, user_id, successor_hash, retired_at, expires_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )
        .bind(fixture_hash("sqlite-kind:legacy-retired"))
        .bind(oidc_exchange_test_utils::session_contract::fixture_family_id("sqlite-kind:legacy-fam"))
        .bind(user)
        .bind(fixture_hash("sqlite-kind:legacy-successor"))
        .bind(Timestamp::now().to_rfc3339())
        .bind((Timestamp::now() + SignedDuration::from_hours(1)).to_rfc3339())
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
        let retired = repo
            .get_retired_record(&fixture_hash("sqlite-kind:legacy-retired"))
            .await
            .expect("read legacy retirement record")
            .expect("legacy retirement record present");
        assert_eq!(retired.session_kind, SessionKind::FirstParty);

        // An oauth family of the same user, rotated once so it owns a
        // retirement record stamped `oauth_client`.
        let chain = family_chain("sqlite-kind", 0, user);
        let gen0 = as_oauth_client(chain.gen0.clone(), &["mcp:read"]);
        let gen1 = as_oauth_client(chain.gen1.clone(), &["mcp:read"]);
        repo.store_refresh_token(&gen0).await.expect("store oauth");
        assert!(repo
            .rotate_refresh_token(gen0.refresh_token_hash.expose(), &gen1)
            .await
            .expect("rotate oauth"));
        let stamped: String = sqlx::query(
            "SELECT session_kind FROM retired_refresh_tokens WHERE refresh_token_hash = ?1",
        )
        .bind(gen0.refresh_token_hash.expose())
        .fetch_one(&repo.pool)
        .await
        .expect("read stamped retirement record")
        .get("session_kind");
        assert_eq!(stamped, "oauth_client", "rotation copies live.session_kind");
        let stored_scopes: String =
            sqlx::query("SELECT scopes FROM sessions WHERE refresh_token_hash = ?1")
                .bind(gen1.refresh_token_hash.expose())
                .fetch_one(&repo.pool)
                .await
                .expect("read stored scopes")
                .get("scopes");
        assert_eq!(stored_scopes, r#"["mcp:read"]"#, "compact canonical JSON");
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

    /// An unknown `session_kind` or unparseable `scopes` read from the store
    /// is corruption and surfaces as `Error::StoreError` — never a panic and
    /// never a silent default.
    #[tokio::test]
    async fn corrupt_multi_audience_columns_surface_as_store_errors() {
        use oidc_exchange_test_utils::session_contract::family_chain;

        let repo = create_test_repo().await;
        let chain = family_chain("sqlite-corrupt", 0, "usr_corrupt");
        repo.store_refresh_token(&chain.gen0).await.expect("store");
        assert!(repo
            .rotate_refresh_token(chain.gen0.refresh_token_hash.expose(), &chain.gen1)
            .await
            .expect("rotate"));
        let live = Secret::new(chain.gen1.refresh_token_hash.expose().clone());

        for (column, value) in [
            ("session_kind", "bogus"),
            ("session_kind", ""),
            ("scopes", "not json"),
            ("scopes", r#"{"a":1}"#),
            ("scopes", "[1]"),
        ] {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "UPDATE sessions SET {column} = ?1 WHERE refresh_token_hash = ?2"
            )))
            .bind(value)
            .bind(live.expose())
            .execute(&repo.pool)
            .await
            .expect("corrupt column");
            match repo.get_session_by_refresh_token(&live).await {
                Err(Error::StoreError { .. }) => {}
                other => panic!("{column} = {value:?} must be a store error, got {other:?}"),
            }
            sqlx::query(
                "UPDATE sessions SET session_kind = 'first_party', scopes = '[]' \
                 WHERE refresh_token_hash = ?1",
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

    /// `create_pool` upgrades a database whose `sessions` table predates the
    /// multi-audience columns and whose `retired_refresh_tokens` predates
    /// `session_kind`: existing rows survive with the defaults, the upgrade is
    /// idempotent across restarts, and the upgraded schema round-trips and
    /// rotates `oauth_client` sessions.
    #[tokio::test]
    async fn create_pool_upgrades_pre_multi_audience_schema_and_is_idempotent() {
        use oidc_exchange_test_utils::session_contract::{
            as_oauth_client, family_chain, fixture_family_id, fixture_hash,
        };

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("pre-multi-audience.sqlite3");
        let path_str = path.to_str().expect("utf8 path").to_string();
        let legacy_family = fixture_family_id("sqlite-upgrade:legacy-fam");
        let legacy_live = fixture_hash("sqlite-upgrade:live");
        let legacy_retired = fixture_hash("sqlite-upgrade:retired");
        {
            let pool = SqlitePoolOptions::new()
                .max_connections(1)
                .connect_with(
                    SqliteConnectOptions::new()
                        .filename(&path_str)
                        .create_if_missing(true),
                )
                .await
                .expect("create pre-upgrade database");
            // The schema exactly as it shipped before this change.
            for ddl in [
                "CREATE TABLE sessions (
                    refresh_token_hash  TEXT PRIMARY KEY,
                    user_id             TEXT NOT NULL,
                    family_id           TEXT,
                    generation          INTEGER NOT NULL DEFAULT 0,
                    provider            TEXT NOT NULL,
                    expires_at          TEXT NOT NULL,
                    rotated_at          TEXT,
                    device_id           TEXT,
                    user_agent          TEXT,
                    ip_address          TEXT,
                    location            TEXT,
                    created_at          TEXT NOT NULL
                )",
                "CREATE TABLE retired_refresh_tokens (
                    refresh_token_hash  TEXT PRIMARY KEY,
                    family_id           TEXT NOT NULL,
                    user_id             TEXT NOT NULL,
                    successor_hash      TEXT NOT NULL,
                    retired_at          TEXT NOT NULL,
                    expires_at          TEXT NOT NULL
                )",
            ] {
                sqlx::query(ddl)
                    .execute(&pool)
                    .await
                    .expect("create pre-upgrade table");
            }
            let now = Timestamp::now();
            sqlx::query(
                "INSERT INTO sessions (refresh_token_hash, user_id, family_id, generation, provider, expires_at, created_at) \
                 VALUES (?1, 'usr_upgrade', ?2, 1, 'google', ?3, ?4)",
            )
            .bind(&legacy_live)
            .bind(&legacy_family)
            .bind((now + SignedDuration::from_hours(1)).to_rfc3339())
            .bind(now.to_rfc3339())
            .execute(&pool)
            .await
            .expect("insert pre-upgrade session");
            sqlx::query(
                "INSERT INTO retired_refresh_tokens (refresh_token_hash, family_id, user_id, successor_hash, retired_at, expires_at) \
                 VALUES (?1, ?2, 'usr_upgrade', ?3, ?4, ?5)",
            )
            .bind(&legacy_retired)
            .bind(&legacy_family)
            .bind(&legacy_live)
            .bind(now.to_rfc3339())
            .bind((now + SignedDuration::from_mins(30)).to_rfc3339())
            .execute(&pool)
            .await
            .expect("insert pre-upgrade retirement record");
            pool.close().await;
        }

        // Two startups: the second must be a no-op.
        let mut pool = None;
        for _ in 0..2 {
            if let Some(previous) = pool.take() {
                SqlitePool::close(&previous).await;
            }
            pool = Some(create_pool(&path_str).await.expect("upgrade on startup"));
        }
        let repo = SqliteRepository::new(pool.expect("pool"), TEST_REUSE_RETENTION_SECS);

        let live = repo
            .get_session_by_refresh_token(&Secret::new(legacy_live.clone()))
            .await
            .expect("read upgraded row")
            .expect("upgraded row survives");
        assert_eq!(live.family_id, legacy_family);
        assert_multi_audience_defaults(&live, "upgraded row");
        match repo
            .resolve_refresh_token(&legacy_retired)
            .await
            .expect("resolve upgraded retirement record")
        {
            RefreshResolution::Superseded {
                live: successor, ..
            } => {
                assert_eq!(successor.refresh_token_hash.expose(), &legacy_live)
            }
            other => panic!("upgraded retirement record must stay readable, got {other:?}"),
        }
        assert_eq!(
            repo.get_retired_record(&legacy_retired)
                .await
                .expect("read retired")
                .expect("retired present")
                .session_kind,
            SessionKind::FirstParty
        );

        // The upgraded row rotates under the scope-conditioned CAS (its
        // defaulted `'[]'` matches an empty replacement scope list).
        let mut next = live.clone();
        next.refresh_token_hash = Secret::new(fixture_hash("sqlite-upgrade:next"));
        next.generation = 2;
        next.rotated_at = Some(Timestamp::now());
        assert!(repo
            .rotate_refresh_token(&legacy_live, &next)
            .await
            .expect("rotate upgraded row"));

        // And it round-trips new oauth_client sessions.
        let chain = family_chain("sqlite-upgrade", 0, "usr_upgrade");
        let oauth = as_oauth_client(chain.gen0.clone(), &["a", "b"]);
        repo.store_refresh_token(&oauth).await.expect("store oauth");
        let read = repo
            .get_session_by_refresh_token(&oauth.refresh_token_hash)
            .await
            .expect("read oauth")
            .expect("oauth present");
        assert_eq!(read, oauth);

        assert_eq!(
            repo.revoke_user_sessions_by_kind("usr_upgrade", SessionKind::OauthClient)
                .await
                .expect("revoke oauth"),
            1
        );
        assert_eq!(
            repo.revoke_user_sessions_by_kind("usr_upgrade", SessionKind::FirstParty)
                .await
                .expect("revoke first-party"),
            1
        );
        assert_eq!(retired_count(&repo).await, 0);
    }

    /// Cleanup sweeps expired sessions and expired retirement records alike,
    /// its count covering both tables, and leaves live state alone.
    #[tokio::test]
    async fn cleanup_counts_expired_sessions_and_retired_records_together() {
        let repo = create_test_repo().await;
        use oidc_exchange_test_utils::session_contract::family_chain;

        let chain = family_chain("sqlite:cleanup", 0, "usr_cleanup");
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
        let past = (Timestamp::now() - SignedDuration::from_hours(2)).to_rfc3339();
        sqlx::query("UPDATE sessions SET expires_at = ?1 WHERE refresh_token_hash = ?2")
            .bind(past.clone())
            .bind(chain.gen1.refresh_token_hash.expose().clone())
            .execute(&repo.pool)
            .await
            .expect("expire live generation");
        sqlx::query(
            "UPDATE retired_refresh_tokens SET expires_at = ?1 WHERE refresh_token_hash = ?2",
        )
        .bind(past)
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
    async fn revoke_all_user_sessions_sweeps_retired_records_of_that_user_only() {
        let repo = create_test_repo().await;
        use oidc_exchange_test_utils::session_contract::family_chain;

        let mine = family_chain("sqlite:revoke-all", 0, "usr_mine");
        let theirs = family_chain("sqlite:revoke-all", 1, "usr_theirs");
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

        use oidc_exchange_core::domain::RefreshResolution::*;
        assert_eq!(
            repo.resolve_refresh_token(mine.gen1.refresh_token_hash.expose())
                .await
                .expect("resolve my live"),
            Unknown,
            "my live generation must be gone"
        );
        assert_eq!(
            repo.resolve_refresh_token(mine.gen0.refresh_token_hash.expose())
                .await
                .expect("resolve my retired"),
            Unknown,
            "my retirement record must be gone"
        );
        match repo
            .resolve_refresh_token(theirs.gen1.refresh_token_hash.expose())
            .await
            .expect("resolve their live")
        {
            Live(session) => assert_eq!(session.user_id, "usr_theirs"),
            other => panic!("another user's family must survive my revocation, got {other:?}"),
        }
        assert_eq!(
            retired_count(&repo).await,
            1,
            "only the other user's retirement record remains"
        );
    }

    /// A retirement record past its retention deadline classifies as Unknown
    /// even before cleanup physically deletes it — the reuse window has
    /// closed, so re-presentation is refused silently rather than alarmed on.
    #[tokio::test]
    async fn expired_retirement_record_resolves_unknown_before_cleanup() {
        let repo = create_test_repo().await;
        use oidc_exchange_test_utils::session_contract::family_chain;

        let chain = family_chain("sqlite:expired-record", 0, "usr_expired_record");
        repo.store_refresh_token(&chain.gen0)
            .await
            .expect("store gen0");
        assert!(
            repo.rotate_refresh_token(chain.gen0.refresh_token_hash.expose(), &chain.gen1)
                .await
                .expect("rotate"),
            "rotation must win"
        );

        // Expire only the retirement record; the successor stays live.
        let past = (Timestamp::now() - SignedDuration::from_secs(1)).to_rfc3339();
        sqlx::query(
            "UPDATE retired_refresh_tokens SET expires_at = ?1 WHERE refresh_token_hash = ?2",
        )
        .bind(past)
        .bind(chain.gen0.refresh_token_hash.expose().clone())
        .execute(&repo.pool)
        .await
        .expect("expire retirement record");

        use oidc_exchange_core::domain::RefreshResolution::*;
        assert_eq!(
            repo.resolve_refresh_token(chain.gen0.refresh_token_hash.expose())
                .await
                .expect("resolve"),
            Unknown,
            "an expired record must classify Unknown, not Superseded"
        );
        // Cleanup removes it and reports it.
        let removed = repo.cleanup_expired_sessions().await.expect("cleanup");
        assert_eq!(removed, 1, "the sweep must remove exactly the dead record");
    }

    // -- Single-use conformance (shared suite in test-utils) --------------------

    use oidc_exchange_test_utils::single_use_conformance as conformance;

    #[tokio::test]
    async fn single_use_first_claim_wins_duplicate_loses() {
        let repo = create_test_repo().await;
        conformance::first_claim_wins_duplicate_loses(&repo).await;
    }

    #[tokio::test]
    async fn single_use_consume_live_record_exactly_once() {
        let repo = create_test_repo().await;
        conformance::consume_live_record_exactly_once(&repo).await;
    }

    #[tokio::test]
    async fn single_use_answers_agree_around_expiry() {
        let repo = create_test_repo().await;
        conformance::answers_agree_around_expiry(&repo).await;
    }

    #[tokio::test]
    async fn single_use_expired_record_is_absent_to_put_and_take() {
        let repo = create_test_repo().await;
        conformance::expired_record_is_absent_to_put_and_take(&repo).await;
    }

    #[tokio::test]
    async fn single_use_short_and_past_expiries_are_accepted() {
        let repo = create_test_repo().await;
        conformance::short_and_past_expiries_are_accepted(&repo).await;
    }

    /// Concurrency needs a multi-connection file-backed pool; `:memory:` would
    /// serialize the racers at the connection level.
    #[tokio::test]
    async fn single_use_concurrent_put_has_exactly_one_winner() {
        let (repo, _dir) = create_racing_test_repo().await;
        conformance::concurrent_put_has_exactly_one_winner(std::sync::Arc::new(repo)).await;
    }

    #[tokio::test]
    async fn single_use_concurrent_take_has_exactly_one_winner() {
        let (repo, _dir) = create_racing_test_repo().await;
        conformance::concurrent_take_has_exactly_one_winner(std::sync::Arc::new(repo)).await;
    }

    #[tokio::test]
    async fn single_use_cleanup_sweeps_expired_records_and_counts_both_kinds() {
        let repo = create_test_repo().await;
        conformance::cleanup_sweeps_expired_single_use_records(&repo).await;
    }

    /// The `single_use` DDL must be idempotent: re-running the migration statements on
    /// a database that already has the table (and rows in it) must not error or lose
    /// data, so startup migrations stay safe to re-run on every boot.
    #[tokio::test]
    async fn single_use_ddl_is_idempotent_across_repeated_migrations() {
        let repo = create_test_repo().await;

        let key = "nonce:ddl_idempotency";
        let claimed = repo
            .put_single_use(key, Timestamp::now() + SignedDuration::from_mins(5))
            .await
            .expect("claim before migration replay");
        assert!(claimed);

        for _ in 0..2 {
            for statement in MIGRATIONS.split(';') {
                let trimmed = statement.trim();
                if !trimmed.is_empty() {
                    sqlx::query(trimmed)
                        .execute(&repo.pool)
                        .await
                        .expect("re-running a migration statement should not error");
                }
            }
        }

        let consumed = repo.take_single_use(key).await.expect("take after replay");
        assert!(
            consumed,
            "the pre-existing record must survive migration replay"
        );
    }

    // ── Keyset pagination (task 08) ─────────────────────────────────────────

    /// Insert a user row at an exact `created_at`, bypassing
    /// `create_user`'s clock, so ordering and `created_at` ties are
    /// deterministic in the assertions below.
    ///
    /// The timestamp is stored through `Rfc3339::to_rfc3339()` — the same
    /// rendering `create_user` writes and the keyset predicate re-binds —
    /// because pagination compares stored text lexicographically: a row
    /// seeded in any other RFC 3339 spelling (e.g. a bare `Z` suffix) would
    /// not compare equal to its own cursor position and would break resumption.
    async fn insert_user_at(
        repo: &SqliteRepository,
        id: &str,
        external_id: &str,
        created_at_rfc3339: &str,
    ) {
        let now = created_at_rfc3339
            .parse::<Timestamp>()
            .expect("seed timestamps are valid RFC 3339")
            .to_rfc3339();
        sqlx::query(
            "INSERT INTO users (id, external_id, provider, email, display_name, metadata, claims, status, version, created_at, updated_at) \
             VALUES (?1, ?2, ?3, NULL, NULL, '{}', '{}', 'active', 1, ?4, ?4)",
        )
        .bind(id)
        .bind(external_id)
        .bind("mock")
        .bind(&now)
        .execute(&repo.pool)
        .await
        .expect("seeded user row inserts");
    }

    /// Seed six users whose `created_at` values descend in known steps,
    /// two of which share one timestamp to exercise the `id` tiebreaker.
    /// Expected listing order (newest first):
    async fn seed_ordered_users(repo: &SqliteRepository) -> Vec<String> {
        let stamps = [
            ("usr_p1", "2026-01-01T00:00:01Z"),
            ("usr_p2", "2026-01-01T00:00:02Z"),
            ("usr_p3", "2026-01-01T00:00:03Z"),
            ("usr_tie_a", "2026-01-01T00:00:05Z"),
            ("usr_tie_b", "2026-01-01T00:00:05Z"),
            ("usr_p5", "2026-01-01T00:00:06Z"),
        ];
        for (id, ts) in &stamps {
            insert_user_at(repo, id, &format!("ext-{id}"), ts).await;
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
    async fn walk(repo: &SqliteRepository, limit: u32) -> Vec<String> {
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

    #[tokio::test]
    async fn keyset_pages_preserve_created_desc_ordering_across_boundaries() {
        let repo = create_test_repo().await;
        let expected = seed_ordered_users(&repo).await;

        // Page boundaries land inside the tie group and between plain rows.
        assert_eq!(walk(&repo, 2).await, expected, "limit=2 traversal order");
        assert_eq!(walk(&repo, 4).await, expected, "limit=4 traversal order");
    }

    #[tokio::test]
    async fn keyset_traversal_is_exact_with_no_duplicates_or_skips() {
        let repo = create_test_repo().await;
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
    async fn short_final_page_carries_null_cursor_and_exact_fit_has_no_empty_trailer() {
        let repo = create_test_repo().await;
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
        // is no dangling cursor to follow and no empty trailer page in the
        // traversal.
        let whole = repo.list_users(None, 6).await.expect("whole listing");
        assert_eq!(whole.users.len(), 6);
        assert!(whole.next_cursor.is_none());
        // Resuming *strictly after* the final row (the position an exhausted
        // traversal would sit at) yields an empty page that still terminates:
        // nothing past the end can smuggle a dangling cursor back in. An
        // absent cursor cannot play this role — by contract it restarts the
        // listing from the first page.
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
    async fn empty_table_returns_an_empty_exhausted_page() {
        let repo = create_test_repo().await;

        let page = repo.list_users(None, 10).await.expect("empty page");
        assert!(page.users.is_empty());
        assert!(page.next_cursor.is_none(), "an empty listing is exhausted");
    }

    #[tokio::test]
    async fn tampered_cursor_is_invalid_request_not_a_silent_first_page() {
        let repo = create_test_repo().await;
        seed_ordered_users(&repo).await;

        for bad_cursor in ["garbage", "", "aGVsbG8="] {
            let err = repo
                .list_users(Some(bad_cursor), 5)
                .await
                .expect_err("tampered cursors are rejected");
            match err {
                Error::InvalidRequest { .. } => {}
                other => panic!("expected InvalidRequest for {bad_cursor:?}, got {other:?}"),
            }
        }
    }
}
