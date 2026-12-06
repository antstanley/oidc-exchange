//! Request-body extractors that answer in the service's error envelope.
//!
//! axum's `Json` extractor refuses a body it cannot use with its own plain-text
//! responses: `415` without `Content-Type: application/json`, `400` for text
//! that is not JSON, and `422` for JSON that does not deserialise into the
//! target type (a missing or unknown field, a wrong type, an unsupported enum
//! value). The published internal-API contract
//! (`schemas/internal-api.schema.json`) promises the `ErrorResponse` envelope
//! for every non-2xx response, and `400 (invalid_request)` for a value the
//! service does not accept. [`JsonBody`] keeps that promise: every such
//! refusal becomes `400 {"error":"invalid_request", ...}`, before the handler
//! runs, so nothing is looked up, compared, or changed.
//!
//! The description is one of two fixed strings. It names the published
//! schema type the body must match, never serde's message: that message
//! repeats caller input (an unknown field's name, a rejected value) and Rust
//! type names, which is the detail `error.rs` keeps out of every body.
//!
//! A body over `server.max_request_body_bytes` keeps the body limit's `413`
//! (`04-http-api.md` → Middleware stack), which is not a malformed body.

use std::collections::HashMap;

use axum::extract::rejection::JsonRejection;
use axum::extract::{FromRequest, Request};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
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
