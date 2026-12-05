use axum::extract::State;
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{header, HeaderValue, Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use oidc_exchange_core::domain::{
    AuditFailure, AuditOutcome, RateLimitDecision, RateLimitKey, SecurityEvent,
};
use oidc_exchange_core::ports::RateLimiter;
use serde::Deserialize;
use serde::Serialize;
use tokio::sync::Semaphore;

use crate::error::RenderedOAuthErrorCode;
use crate::middleware::audit_context::AuditContext;
use crate::state::AppState;

#[derive(Serialize)]
struct ThrottleBody {
    error: &'static str,
    error_description: &'static str,
}

/// Creates a public-only load-shed layer using a bounded semaphore. `try_acquire_owned`
/// refuses immediately when all permits are in-flight, preventing an unbounded wait queue.
pub fn public_concurrency_layer(
    semaphore: Arc<Semaphore>,
) -> impl Fn(
    Request<axum::body::Body>,
    Next,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Response> + Send>>
       + Clone {
    move |request, next| {
        let semaphore = Arc::clone(&semaphore);
        Box::pin(async move {
            let Ok(permit) = semaphore.try_acquire_owned() else {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(ThrottleBody {
                        error: "server_error",
                        error_description: "service is temporarily overloaded",
                    }),
                )
                    .into_response();
            };
            let response = next.run(request).await;
            drop(permit);
            response
        })
    }
}

/// A unit of an address's failure budget that a running request holds, given
/// back when the request ends. If the request is dropped before that, by a
/// timeout or a closed connection, the unit is given back from a new task.
struct HeldFailure {
    limiter: Arc<dyn RateLimiter>,
    key: Option<RateLimitKey>,
}

impl HeldFailure {
    async fn release(mut self) {
        if let Some(key) = self.key.take() {
            if let Err(error) = self.limiter.release(&key).await {
                tracing::warn!(error = %error, "could not give back a held failure unit");
            }
        }
    }
}

impl Drop for HeldFailure {
    fn drop(&mut self) {
        let Some(key) = self.key.take() else {
            return;
        };
        let limiter = Arc::clone(&self.limiter);
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                let _ = limiter.release(&key).await;
            });
        }
    }
}

/// Applies the per-IP budgets before any public handler or provider work: an
/// address whose failed authentications spent `per_ip_failures` is refused until
/// that window ends, and every other request consumes one unit of `per_ip`.
/// A request that runs holds one unit of the failure budget until it ends, so
/// parallel requests from one address cannot fail more often than the budget
/// allows: once the failures counted and the requests running reach it, the
/// next request is refused. A limiter error never refuses a request.
pub async fn public_throttle_layer(
    State(state): State<AppState>,
    request: Request<axum::body::Body>,
    next: Next,
) -> Response {
    // `/nonce` is unauthenticated and writes single-use state (`mint_nonce`), so
    // it shares the server-established per-IP budget with the credential-handling
    // routes before any handler work runs. The OAuth 2.1 browser routes
    // (mounted only when `oauth21.enabled`) are unauthenticated and write a
    // transaction plus a mandatory audit event per request, so a throttled
    // `/authorize` or `/callback` answers `429` before any resolver call or
    // store write.
    if !matches!(
        request.uri().path(),
        "/token" | "/revoke" | "/nonce" | "/authorize" | "/callback"
    ) {
        return next.run(request).await;
    }
    let Some(context) = request.extensions().get::<AuditContext>().cloned() else {
        return next.run(request).await;
    };
    let Some(address) = context.client_addr.rate_limit_key() else {
        return next.run(request).await;
    };
    let failure_key = RateLimitKey::ClientAddrFailure(address);
    let per_ip = RateLimitKey::ClientAddr(address);
    let (decision, held) = match state.rate_limiter.reserve(&failure_key).await {
        Ok(RateLimitDecision::Allow) => {
            let held = HeldFailure {
                limiter: Arc::clone(&state.rate_limiter),
                key: Some(failure_key.clone()),
            };
            let decision = state.rate_limiter.check_and_consume(&per_ip).await;
            (decision, Some(held))
        }
        Err(_) => (state.rate_limiter.check_and_consume(&per_ip).await, None),
        locked_out => (locked_out, None),
    };
    match decision {
        Ok(RateLimitDecision::Allow) | Err(_) => {
            let mut response = next.run(request).await;
            // Count the failure before giving the held unit back, so that the
            // two together never fall below what was spent.
            if is_public_authentication_failure(&mut response).await {
                let _ = state.rate_limiter.check_and_consume(&failure_key).await;
            }
            if let Some(held) = held {
                held.release().await;
            }
            response
        }
        Ok(RateLimitDecision::Deny { retry_after_secs }) => {
            if let Some(held) = held {
                held.release().await;
            }
            // The throttle response is terminal: audit durability must not turn a safe 429
            // into a different response. `emit_security_event` still records sink degradation
            // and applies the configured mandatory-channel contract internally.
            if let Err(error) = state
                .service
                .emit_security_event(
                    SecurityEvent::ThrottleExceeded,
                    AuditOutcome::Failure(AuditFailure::ThrottleExceeded),
                    None,
                    None,
                    context.client_addr.clone(),
                    context.user_agent.clone(),
                )
                .await
            {
                tracing::error!(error = %error, "mandatory throttle audit emission failed");
            }
            throttle_response(retry_after_secs)
        }
    }
}

/// OAuth errors that prove a request reached core authentication and failed credentials.
/// Boundary parsing failures (`invalid_request`, unsupported grants, malformed forms) are not
/// counted, nor are overload/throttle responses manufactured before the handler runs.
#[derive(Deserialize)]
struct OAuthErrorBody {
    error: String,
}

async fn is_public_authentication_failure(response: &mut Response) -> bool {
    if matches!(
        response.status(),
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
    ) {
        return true;
    }
    if response.status() != StatusCode::BAD_REQUEST {
        return false;
    }

    let body = std::mem::replace(response.body_mut(), Body::empty());
    let bytes = match to_bytes(body, 64 * 1024).await {
        Ok(bytes) => bytes,
        Err(error) => {
            tracing::warn!(error = %error, "could not inspect authentication failure response body");
            *response.body_mut() = Body::from(
                r#"{"error":"server_error","error_description":"response processing failed"}"#,
            );
            return false;
        }
    };
    let failure = serde_json::from_slice::<OAuthErrorBody>(&bytes)
        .map(|body| body.error == "invalid_grant")
        .unwrap_or(false);
    *response.body_mut() = Body::from(bytes);
    failure
}

fn throttle_response(retry_after_secs: u64) -> Response {
    let mut response = (
        StatusCode::TOO_MANY_REQUESTS,
        Json(ThrottleBody {
            error: "slow_down",
            error_description: "too many authentication attempts",
        }),
    )
        .into_response();
    let value = HeaderValue::from_str(&retry_after_secs.max(1).to_string())
        .expect("positive retry-after seconds always form a valid header value");
    response.headers_mut().insert(header::RETRY_AFTER, value);
    response
        .extensions_mut()
        .insert(RenderedOAuthErrorCode("slow_down"));
    response
}
