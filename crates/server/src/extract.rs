//! Request extractors that answer in the service's error envelope.
//!
//! axum's `Json`, `Form`, `Path` and `Query` extractors refuse a request they
//! cannot use with their own plain-text responses. `Json` answers `415`
//! without `Content-Type: application/json`, `400` for text that is not JSON,
//! and `422` for JSON that does not deserialise into the target type (a
//! missing or unknown field, a wrong type, an unsupported enum value); `Form`
//! answers `415` and `422` the same way; `Path` answers `400 Invalid URL: …`
//! for a parameter whose percent-encoding is not UTF-8; and `Query` answers
//! `400 Failed to deserialize query string: …`, repeating the caller's input.
//! The published internal-API contract (`schemas/internal-api.schema.json`)
//! promises the `ErrorResponse` envelope for every non-2xx response, and
//! `400 (invalid_request)` for a value the service does not accept; RFC 6749
//! §5.2 (and RFC 7009 §2.2.1 for `/revoke`) promises the same envelope on the
//! public form routes. The extractors here keep those promises: every such
//! refusal becomes `400 {"error":"invalid_request", ...}`, before the handler
//! runs, so nothing is looked up, compared, or changed.
//!
//! Every description is a fixed string. It names at most the published
//! schema type the body must match, never serde's or axum's message: that
//! message repeats caller input (an unknown field's name, a rejected value, a
//! path parameter's name) and Rust type names, which is the detail `error.rs`
//! keeps out of every body.
//!
//! A body over `server.max_request_body_bytes` keeps the body limit's `413`
//! (`04-http-api.md` → Middleware stack), which is not a malformed body.

use std::collections::HashMap;

use axum::extract::path::ErrorKind;
use axum::extract::rejection::{JsonRejection, PathRejection};
use axum::extract::{FromRequest, FromRequestParts, Path, Query, Request};
use axum::http::request::Parts;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Form, Json};
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::error::ApiError;
use oidc_exchange_core::domain::{
    NarrowSessionScopesRequest, NewUser, OAuthApproveRequest, OAuthDenyRequest, UserPatch,
};
use oidc_exchange_core::error::Error;

/// A JSON request body with a name in the published internal-API schema.
///
/// `SCHEMA_NAME` is the `$defs` entry of `schemas/internal-api.schema.json`
/// the body must match; it is the only type name a refusal publishes.
pub trait JsonRequestBody: DeserializeOwned {
    const SCHEMA_NAME: &'static str;
}

impl JsonRequestBody for OAuthApproveRequest {
    const SCHEMA_NAME: &'static str = "OAuthApproveRequest";
}

impl JsonRequestBody for OAuthDenyRequest {
    const SCHEMA_NAME: &'static str = "OAuthDenyRequest";
}

impl JsonRequestBody for NarrowSessionScopesRequest {
    const SCHEMA_NAME: &'static str = "NarrowSessionScopesRequest";
}

impl JsonRequestBody for NewUser {
    const SCHEMA_NAME: &'static str = "NewUser";
}

impl JsonRequestBody for UserPatch {
    const SCHEMA_NAME: &'static str = "UserPatch";
}

impl JsonRequestBody for HashMap<String, Value> {
    const SCHEMA_NAME: &'static str = "ClaimsMap";
}

/// `Json<T>` whose refusals are the service's `400 invalid_request` envelope
/// instead of axum's plain-text `415`, `400` and `422`.
#[derive(Debug)]
pub struct JsonBody<T>(pub T);

impl<S, T> FromRequest<S> for JsonBody<T>
where
    S: Send + Sync,
    T: JsonRequestBody,
{
    type Rejection = Response;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        match Json::<T>::from_request(req, state).await {
            Ok(Json(value)) => Ok(JsonBody(value)),
            Err(rejection) => Err(refusal(rejection, T::SCHEMA_NAME)),
        }
    }
}

/// The response for a body `Json` refused. Only the body limit's `413` is
/// passed through; everything else is a malformed request.
fn refusal(rejection: JsonRejection, schema_name: &'static str) -> Response {
    if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
        return rejection.into_response();
    }
    let reason = match rejection {
        JsonRejection::MissingJsonContentType(_) => {
            "malformed request body: expected Content-Type: application/json".to_string()
        }
        // Text that is not JSON, an empty body, and JSON of the wrong shape
        // share one description: serde_json reports some shape errors (a
        // number where an enum's string belongs) as syntax errors, so the
        // split would mislead.
        _ => format!("malformed request body: not a valid {schema_name}"),
    };
    ApiError::from(Error::InvalidRequest { reason }).into_response()
}

/// The description of a form body a public route cannot read.
const MALFORMED_FORM: &str = "malformed request body: expected a urlencoded form";

/// The description of a path parameter whose percent-encoding is not UTF-8.
const PATH_NOT_UTF8: &str = "malformed request path: a path parameter is not valid UTF-8";

/// The description of a query string a route cannot read.
const MALFORMED_QUERY: &str =
    "malformed query string: a parameter is repeated or its value has the wrong type";

/// `Form<T>` whose refusals are the service's `400 invalid_request` envelope
/// instead of axum's plain-text `415` and `422`. The public form routes
/// (`/token`, `/revoke`) read their bodies through it, into an all-optional
/// `T`, so a missing required parameter is their own `invalid_request` too.
#[derive(Debug)]
pub struct FormBody<T>(pub T);

impl<S, T> FromRequest<S> for FormBody<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = Response;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        match Form::<T>::from_request(req, state).await {
            Ok(Form(value)) => Ok(FormBody(value)),
            // Only the body limit's `413` is passed through; everything else
            // (no form `Content-Type`, a repeated parameter, bytes serde
            // cannot read) is a malformed request.
            Err(rejection) if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE => {
                Err(rejection.into_response())
            }
            Err(_) => Err(invalid_request(MALFORMED_FORM).into_response()),
        }
    }
}

/// `Path<T>` whose refusals are the service's error envelope instead of
/// axum's plain text.
#[derive(Debug)]
pub struct PathParams<T>(pub T);

impl<S, T> FromRequestParts<S> for PathParams<T>
where
    S: Send + Sync,
    T: DeserializeOwned + Send,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        match Path::<T>::from_request_parts(parts, state).await {
            Ok(Path(value)) => Ok(PathParams(value)),
            Err(rejection) => Err(path_refusal(rejection)),
        }
    }
}

/// The error for a path `Path` refused. A parameter the caller sent badly is
/// `400 invalid_request`; a route whose pattern does not give the handler the
/// parameters it reads is a wiring bug, and stays a `500`.
fn path_refusal(rejection: PathRejection) -> ApiError {
    match rejection {
        PathRejection::FailedToDeserializePathParams(failure)
            if failure.status().is_client_error() =>
        {
            match failure.kind() {
                ErrorKind::InvalidUtf8InPathParam { .. } => invalid_request(PATH_NOT_UTF8),
                // Every internal path parameter is a `String`, which can fail
                // only on its UTF-8; a typed one keeps the envelope.
                _ => invalid_request("malformed request path"),
            }
        }
        _ => ApiError::from(Error::ConfigError {
            detail: "route path parameters do not match the handler".to_string(),
        }),
    }
}

/// `Query<T>` whose refusal is the service's `400 invalid_request` envelope
/// instead of axum's plain-text `400`, which repeats the caller's input.
#[derive(Debug)]
pub struct QueryParams<T>(pub T);

impl<S, T> FromRequestParts<S> for QueryParams<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        match Query::<T>::from_request_parts(parts, state).await {
            Ok(Query(value)) => Ok(QueryParams(value)),
            Err(_) => Err(invalid_request(MALFORMED_QUERY)),
        }
    }
}

fn invalid_request(reason: &'static str) -> ApiError {
    ApiError::from(Error::InvalidRequest {
        reason: reason.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::routing::get;
    use axum::Router;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    use super::PathParams;

    async fn get_json(app: Router, uri: &str) -> (StatusCode, serde_json::Value) {
        let response = app
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        assert_eq!(
            response.headers().get("content-type").unwrap(),
            "application/json",
            "{uri}"
        );
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    /// A route whose pattern does not give the handler the parameters it
    /// reads is a wiring bug, not the caller's mistake: it stays a `500`, in
    /// the envelope, and says nothing of the route.
    #[tokio::test]
    async fn a_route_that_does_not_match_its_handler_is_the_500_envelope() {
        async fn two(PathParams(_): PathParams<(String, String)>) {}
        let app = Router::new()
            .route("/one/{a}", get(two))
            .route("/none", get(two));
        for uri in ["/one/x", "/none"] {
            let (status, body) = get_json(app.clone(), uri).await;
            assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{uri}");
            assert_eq!(
                body,
                serde_json::json!({
                    "error": "server_error",
                    "error_description": "internal server error",
                }),
                "{uri}"
            );
        }
    }

    /// A typed path parameter the caller sent badly is the `400` envelope
    /// with a fixed description that repeats neither the value nor the
    /// parameter's name or type.
    #[tokio::test]
    async fn a_typed_path_parameter_that_does_not_parse_is_the_400_envelope() {
        async fn number(PathParams(_): PathParams<u32>) {}
        let app = Router::new().route("/n/{count}", get(number));
        let (status, body) = get_json(app, "/n/SENTINEL").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            body,
            serde_json::json!({
                "error": "invalid_request",
                "error_description": "malformed request path",
            })
        );
    }
}
