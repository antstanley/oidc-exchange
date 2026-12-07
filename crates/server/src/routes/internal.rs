use std::collections::HashMap;

use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{middleware, Json, Router};
use serde::Serialize;
use serde_json::Value;

use crate::error::ApiError;
use crate::extract::{JsonBody, PathParams, QueryParams};
use crate::middleware::cache_control::no_store_layer;
use crate::middleware::internal_auth::internal_auth_layer;
use crate::state::AppState;
use oidc_exchange_core::domain::{
    NarrowSessionScopesRequest, NewUser, OAuthApproveRequest, OAuthDenyRequest, OperatorPrincipal,
    SessionKind, UserPatch, UserRecountMode,
};
use oidc_exchange_core::error::Error;

/// Build the internal API surface with relative route paths, behind the
/// operator-auth layer.
///
/// The auth layer is scoped to *this* router only: callers mount it under
/// `/internal` via [`routes::internal_routes`] (`nest`), so the layer can never
/// wrap the admin listener's other routes or its fallback — an unmatched path
/// on the admin plane must render a routing-level 404, not an authentication
/// rejection, and `/health` must stay reachable without a credential.
///
/// The layer inserts the authenticated [`OperatorPrincipal`] as a request
/// extension; every mutating handler below takes it as an `Extension`
/// extractor and threads it into its service call, so attribution always
/// records *the principal that was actually authenticated* — never a value the
/// handler chose for itself. A request reaching these handlers without the
/// extension is a wiring bug; extraction fails with 500 rather than mutating
/// data unattributed.
pub fn router(state: AppState) -> Router<AppState> {
    let mut router = Router::new()
        .route("/stats", get(stats))
        .route("/stats/recount", post(recount_users))
        .route("/users", get(list_users).post(create_user))
        .route("/sessions/cleanup", post(cleanup_sessions))
        .route(
            "/users/{id}",
            get(get_user).patch(update_user).delete(delete_user),
        )
        .route(
            "/users/{id}/sessions",
            get(list_user_sessions).delete(revoke_user_sessions),
        )
        .route(
            "/users/{id}/sessions/{session_id}",
            axum::routing::delete(revoke_user_session),
        )
        .route(
            "/users/{id}/sessions/{session_id}/scopes",
            axum::routing::patch(narrow_user_session_scopes),
        )
        .route(
            "/users/{id}/claims",
            get(get_claims)
                .put(set_claims)
                .patch(merge_claims)
                .delete(clear_claims),
        );
    // The consent seam exists only while the OAuth 2.1 server is enabled
    // (absent, so `404`, otherwise). The decision routes return the
    // credential-bearing `redirect_to`, so they are non-storable.
    if state.config.oauth21.enabled {
        let decisions = Router::new()
            .route(
                "/oauth/transactions/{tx_id}/approve",
                post(approve_oauth_transaction),
            )
            .route(
                "/oauth/transactions/{tx_id}/deny",
                post(deny_oauth_transaction),
            )
            .layer(middleware::from_fn(no_store_layer));
        router = router
            .route("/oauth/transactions/{tx_id}", get(get_oauth_transaction))
            .merge(decisions);
    }
    router.layer(middleware::from_fn_with_state(state, internal_auth_layer))
}

// ---------------------------------------------------------------------------
// OAuth 2.1 consent seam
// ---------------------------------------------------------------------------

/// `GET /internal/oauth/transactions/{txId}`: the `AwaitingConsent`
/// transaction for the host application's consent UI; `404` when unknown,
/// expired, or in any other state.
pub async fn get_oauth_transaction(
    State(state): State<AppState>,
    PathParams(tx_id): PathParams<String>,
) -> Result<impl IntoResponse, ApiError> {
    let details = state.service.oauth_get_transaction(&tx_id).await?;
    Ok(Json(details))
}

/// `POST /internal/oauth/transactions/{txId}/approve`: `200`
/// `OAuthApproveResponse`; `400 invalid_request` for a body that is not an
/// `OAuthApproveRequest` ([`JsonBody`] refuses it before this runs, so the
/// transaction is untouched); `403` on a consent-nonce mismatch (transaction
/// preserved) or for a suspended user (transaction consumed); `404` when
/// unknown, expired, or in any other state, or for a deleted user.
pub async fn approve_oauth_transaction(
    State(state): State<AppState>,
    Extension(operator): Extension<OperatorPrincipal>,
    PathParams(tx_id): PathParams<String>,
    JsonBody(request): JsonBody<OAuthApproveRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let response = state
        .service
        .oauth_approve_transaction(&operator, &tx_id, &request)
        .await?;
    Ok(Json(response))
}

/// `POST /internal/oauth/transactions/{txId}/deny`: `200`
/// `OAuthDenyResponse`; `400 invalid_request` for a body that is not an
/// `OAuthDenyRequest`, such as an unsupported `error` ([`JsonBody`] refuses
/// it before this runs, so the transaction is untouched); `403` on a
/// consent-nonce mismatch (transaction preserved); `404` when unknown,
/// expired, or in any other state.
pub async fn deny_oauth_transaction(
    State(state): State<AppState>,
    Extension(operator): Extension<OperatorPrincipal>,
    PathParams(tx_id): PathParams<String>,
    JsonBody(request): JsonBody<OAuthDenyRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let response = state
        .service
        .oauth_deny_transaction(&operator, &tx_id, &request)
        .await?;
    Ok(Json(response))
}

// ---------------------------------------------------------------------------
// Stats
// ---------------------------------------------------------------------------

pub async fn stats(State(state): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    let stats = state.service.admin_stats().await?;
    Ok(Json(stats))
}

/// Query string of `POST /internal/stats/recount`. `start` is read as a raw
/// string and checked by hand, so that every unusable value renders the JSON
/// `invalid_request` envelope, never Axum's plain-text rejection.
#[derive(Debug, Default, serde::Deserialize)]
pub struct RecountUsersQuery {
    pub start: Option<String>,
}

/// Curated, input-free reason for any unusable `start` query.
const INVALID_RECOUNT_START_REASON: &str = "start must be true or false";

/// `POST /internal/stats/recount[?start=true]`: one bounded step of a recount
/// of the per-status user counts. A running recount is carried on with either
/// way. With none running, `start=true` starts one, and a call without it (or
/// with `start=false`) changes nothing and reports the state (`complete`,
/// `needed` or `idle`). The body gives the state and how many users the step
/// examined and counted; the operator starts a recount once and repeats the
/// call without `start` until it is no longer `running`. Only DynamoDB keeps
/// counts that can need it; the other stores count on every read and answer
/// `complete` at once. `400 invalid_request` for any other `start` (empty,
/// repeated, or not `true`/`false`), before the store is read; `409` if
/// another recount started while this step ran.
pub async fn recount_users(
    State(state): State<AppState>,
    Extension(operator): Extension<OperatorPrincipal>,
    query: std::result::Result<
        axum::extract::Query<RecountUsersQuery>,
        axum::extract::rejection::QueryRejection,
    >,
) -> Result<impl IntoResponse, ApiError> {
    let invalid = || {
        ApiError::from(Error::InvalidRequest {
            reason: INVALID_RECOUNT_START_REASON.to_string(),
        })
    };
    let axum::extract::Query(query) = query.map_err(|_| invalid())?;
    let mode = match query.start.as_deref() {
        None | Some("false") => UserRecountMode::Continue,
        Some("true") => UserRecountMode::Start,
        Some(_) => return Err(invalid()),
    };
    let step = state.service.admin_recount_users(&operator, mode).await?;
    Ok(Json(step))
}

// ---------------------------------------------------------------------------
// Session-store cleanup
// ---------------------------------------------------------------------------

/// Response body of `POST /internal/sessions/cleanup`: only the deleted count.
/// No session, token, hash, or subject data ever appears here — the endpoint
/// is an operator lever and a scheduler target, not an inspection surface
/// (`04-http-api.md` → Internal routes).
#[derive(Debug, Serialize)]
pub struct CleanupResponse {
    pub deleted: u64,
}

/// Run `cleanup_expired_sessions` once — the same sweep the bootstrap-spawned
/// session reaper runs on its interval — for runtimes that cannot host a
/// periodic task (Lambda above all) and as the operator's manual lever. Safe
/// to invoke on any schedule alongside a running reaper: it mutates nothing
/// but expired rows (`04-http-api.md` → Bootstrap step 7 / Internal routes).
pub async fn cleanup_sessions(
    State(state): State<AppState>,
) -> Result<impl IntoResponse, ApiError> {
    let deleted = state.service.cleanup_expired_sessions().await?;
    Ok(Json(CleanupResponse { deleted }))
}

// ---------------------------------------------------------------------------
// User list
// ---------------------------------------------------------------------------

/// The `GET /internal/users` query contract, exactly as the published schema
/// documents it: an opaque `cursor` and a `limit` the core clamps.
///
/// `offset` is *removed*, not deprecated — a caller that still sends one gets
/// a deterministic rejection naming the replacement rather than a silently
/// ignored parameter that would appear to work while always starting from the
/// first page. The field exists on this struct only so its presence can be
/// detected; serde ignores unknown fields, so without it an old caller would
/// never learn it was speaking a dead contract.
#[derive(serde::Deserialize)]
pub struct ListUsersQuery {
    cursor: Option<String>,
    limit: Option<u32>,
    #[serde(rename = "offset")]
    removed_offset: Option<String>,
}

pub async fn list_users(
    State(state): State<AppState>,
    QueryParams(query): QueryParams<ListUsersQuery>,
) -> Result<impl IntoResponse, ApiError> {
    // Negative space: an explicit `offset` (even `offset=0`) is refused with
    // the migration message instead of being honoured or dropped.
    if query.removed_offset.is_some() {
        return Err(Error::InvalidRequest {
            reason: "the offset parameter has been removed; page with cursor/limit".to_string(),
        }
        .into());
    }

    let page = state
        .service
        .admin_list_users(query.cursor.as_deref(), query.limit)
        .await?;
    Ok(Json(page))
}

// ---------------------------------------------------------------------------
// Session listing
// ---------------------------------------------------------------------------

/// `GET /internal/users/{id}/sessions`: the user's live sessions, newest first,
/// at most 50. `404` for an unknown or soft-deleted user. The body carries only
/// the `SessionSummary` read model — never a token, hash, device id, or family
/// id.
pub async fn list_user_sessions(
    State(state): State<AppState>,
    PathParams(id): PathParams<String>,
) -> Result<impl IntoResponse, ApiError> {
    match state.service.admin_list_user_sessions(&id).await? {
        Some(sessions) => Ok(Json(serde_json::json!({ "sessions": sessions })).into_response()),
        // The id stays in the server-side log: the body carries the fixed
        // `not_found` description, never the caller's path parameter.
        None => Err(ApiError::from(Error::NotFound {
            detail: format!("user not found: {id}"),
        })),
    }
}

/// Response body of `DELETE /internal/users/{id}/sessions`: only the count.
#[derive(Debug, Serialize)]
pub struct SessionsRevokedResponse {
    pub sessions_revoked: u64,
}

/// `DELETE /internal/users/{id}/sessions/{sessionId}`: revoke one session by
/// the opaque id that the list or `/approve` returned, cancelling its
/// authorization code if that has not been redeemed. `204`; `404` for an
/// unknown or soft-deleted user, or an id that names no such session of that
/// user. Access tokens already issued stay valid until they expire.
pub async fn revoke_user_session(
    State(state): State<AppState>,
    Extension(operator): Extension<OperatorPrincipal>,
    PathParams((id, session_id)): PathParams<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    state
        .service
        .admin_revoke_user_session(&operator, &id, &session_id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Query string of `DELETE /internal/users/{id}/sessions`. `session_kind`
/// is read as a raw string and validated by hand so every malformed value
/// renders the JSON `invalid_request` envelope, never Axum's plain-text
/// rejection.
#[derive(Debug, Default, serde::Deserialize)]
pub struct RevokeUserSessionsQuery {
    pub session_kind: Option<String>,
}

/// Curated, input-free reason for any unusable `session_kind` query.
const INVALID_SESSION_KIND_REASON: &str = "session_kind must be one of: first_party, oauth_client";

/// `DELETE /internal/users/{id}/sessions[?session_kind=first_party|oauth_client]`:
/// revoke every session of the user, or only those of one kind, cancelling
/// authorization codes that have not been redeemed unless the kind is
/// `first_party`.
/// `200 { "sessions_revoked": n }`; the user's status does not change. The
/// filter is validated before the user is looked up (`400 invalid_request` for
/// any other value, including empty or repeated); `404` for an unknown user. A
/// soft-deleted user is accepted, to finish a deletion that stopped halfway.
pub async fn revoke_user_sessions(
    State(state): State<AppState>,
    Extension(operator): Extension<OperatorPrincipal>,
    PathParams(id): PathParams<String>,
    query: std::result::Result<
        axum::extract::Query<RevokeUserSessionsQuery>,
        axum::extract::rejection::QueryRejection,
    >,
) -> Result<impl IntoResponse, ApiError> {
    let invalid = || {
        ApiError::from(Error::InvalidRequest {
            reason: INVALID_SESSION_KIND_REASON.to_string(),
        })
    };
    let axum::extract::Query(query) = query.map_err(|_| invalid())?;
    let session_kind = match query.session_kind.as_deref() {
        None => None,
        Some(raw) => Some(SessionKind::parse(raw).ok_or_else(invalid)?),
    };
    let sessions_revoked = state
        .service
        .admin_revoke_user_sessions(&operator, &id, session_kind)
        .await?;
    Ok(Json(SessionsRevokedResponse { sessions_revoked }))
}

/// `PATCH /internal/users/{id}/sessions/{session_id}/scopes`: permanently
/// narrow an `oauth_client` session's granted scopes, also before its
/// authorization code has been redeemed. `200` with the updated
/// `SessionSummary`; `404` for an unknown user or session; `400` for a
/// `first_party` session, malformed or too many scopes, or any scope not
/// already granted; `409` when concurrent changes exhaust the retry budget.
/// A body equal to the current scopes is a `200` no-op.
pub async fn narrow_user_session_scopes(
    State(state): State<AppState>,
    Extension(operator): Extension<OperatorPrincipal>,
    PathParams((id, session_id)): PathParams<(String, String)>,
    JsonBody(request): JsonBody<NarrowSessionScopesRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let summary = state
        .service
        .admin_narrow_user_session_scopes(&operator, &id, &session_id, &request)
        .await?;
    Ok(Json(summary))
}

// ---------------------------------------------------------------------------
// User CRUD
// ---------------------------------------------------------------------------

pub async fn create_user(
    State(state): State<AppState>,
    Extension(operator): Extension<OperatorPrincipal>,
    JsonBody(new_user): JsonBody<NewUser>,
) -> Result<impl IntoResponse, ApiError> {
    let user = state
        .service
        .admin_create_user(&operator, &new_user)
        .await?;
    Ok((StatusCode::CREATED, Json(user)))
}

pub async fn get_user(
    State(state): State<AppState>,
    PathParams(id): PathParams<String>,
) -> Result<impl IntoResponse, ApiError> {
    let user = state.service.admin_get_user(&id).await?;
    match user {
        Some(u) => Ok(Json(serde_json::to_value(u).unwrap()).into_response()),
        // The id stays in the server-side log: the body carries the fixed
        // `not_found` description, never the caller's path parameter.
        None => Err(ApiError::from(Error::NotFound {
            detail: format!("user not found: {id}"),
        })),
    }
}

pub async fn update_user(
    State(state): State<AppState>,
    Extension(operator): Extension<OperatorPrincipal>,
    PathParams(id): PathParams<String>,
    JsonBody(patch): JsonBody<UserPatch>,
) -> Result<impl IntoResponse, ApiError> {
    let user = state
        .service
        .admin_update_user(&operator, &id, &patch)
        .await?;
    Ok(Json(user))
}

pub async fn delete_user(
    State(state): State<AppState>,
    Extension(operator): Extension<OperatorPrincipal>,
    PathParams(id): PathParams<String>,
) -> Result<impl IntoResponse, ApiError> {
    state.service.admin_delete_user(&operator, &id).await?;
    Ok(StatusCode::OK)
}

// ---------------------------------------------------------------------------
// Claims management
// ---------------------------------------------------------------------------

pub async fn get_claims(
    State(state): State<AppState>,
    PathParams(id): PathParams<String>,
) -> Result<impl IntoResponse, ApiError> {
    let claims = state.service.admin_get_claims(&id).await?;
    Ok(Json(claims))
}

pub async fn set_claims(
    State(state): State<AppState>,
    Extension(operator): Extension<OperatorPrincipal>,
    PathParams(id): PathParams<String>,
    JsonBody(claims): JsonBody<HashMap<String, Value>>,
) -> Result<impl IntoResponse, ApiError> {
    state
        .service
        .admin_set_claims(&operator, &id, claims)
        .await?;
    Ok(StatusCode::OK)
}

pub async fn merge_claims(
    State(state): State<AppState>,
    Extension(operator): Extension<OperatorPrincipal>,
    PathParams(id): PathParams<String>,
    JsonBody(claims): JsonBody<HashMap<String, Value>>,
) -> Result<impl IntoResponse, ApiError> {
    state
        .service
        .admin_merge_claims(&operator, &id, claims)
        .await?;
    Ok(StatusCode::OK)
}

pub async fn clear_claims(
    State(state): State<AppState>,
    Extension(operator): Extension<OperatorPrincipal>,
    PathParams(id): PathParams<String>,
) -> Result<impl IntoResponse, ApiError> {
    state.service.admin_clear_claims(&operator, &id).await?;
    Ok(StatusCode::OK)
}
