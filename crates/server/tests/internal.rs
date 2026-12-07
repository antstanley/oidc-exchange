use oidc_exchange_core::time::{SignedDuration, Timestamp};
use std::collections::HashMap;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use serde_json::json;
use tower::ServiceExt;

use oidc_exchange::bootstrap::build_routers;
use oidc_exchange::routes::{internal_routes, public_routes};
use oidc_exchange::state::AppState;
use oidc_exchange_core::config::{Config, RawConfig};
use oidc_exchange_core::ports::IdentityProvider;
use oidc_exchange_core::service::AppService;
use oidc_exchange_test_utils::{
    MockAuditLog, MockIdentityProvider, MockKeyManager, MockRateLimiter, MockRepository,
    MockUserSync,
};
use std::sync::Arc;

const TEST_SECRET: &str = "test-internal-secret-0123456789abcdef";

/// Resolve the typed test config for a served admin plane: role = "admin",
/// the shared-secret mechanism named explicitly, and the given secret.
fn test_config(shared_secret: &str) -> Config {
    let mut raw_config: RawConfig = toml::from_str(include_str!("../../../config/default.toml"))
        .expect("default test config is valid");
    raw_config.server.issuer = "https://auth.example.com".to_string();
    raw_config.server.role = "admin".to_string();
    raw_config.internal_api.enabled = true;
    raw_config.internal_api.auth_methods = vec!["shared_secret".to_string()];
    raw_config.internal_api.shared_secret = Some(shared_secret.to_string());
    Config::resolve(raw_config).expect("test config should resolve")
}

/// The production admin plane (`bootstrap::build_routers`, role = "admin",
/// full middleware stack including operator auth) over mock adapters —
/// exactly what a role = "admin" process serves on its listener.
fn build_admin_plane() -> Router {
    let config = test_config(TEST_SECRET);

    let service = AppService::new(
        Box::new(MockRepository::new()),
        Box::new(MockRepository::new()),
        Box::new(MockKeyManager::new()),
        Box::new(MockAuditLog::new()),
        Box::new(MockUserSync::new()),
        Box::new(MockRateLimiter::new()),
        HashMap::new(),
        Box::new(oidc_exchange_test_utils::MockClientResolver::new()),
        config.clone(),
    );

    let routers = build_routers(&config, service).expect("the admin test config builds routers");
    assert!(
        routers.public.is_none(),
        "role = \"admin\" must not produce a public router"
    );
    routers
        .admin
        .expect("role = \"admin\" produces the admin router")
}

async fn body_to_json(body: Body) -> serde_json::Value {
    let bytes = body.collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

// ---------------------------------------------------------------------------
// 1. Internal auth rejection: no auth header → 401
// ---------------------------------------------------------------------------

#[tokio::test]
async fn internal_auth_rejects_missing_auth() {
    let app = build_admin_plane();

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/internal/users")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"external_id": "ext1", "provider": "google"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let json = body_to_json(response.into_body()).await;
    assert_eq!(json["error"], "unauthorized");
}

// ---------------------------------------------------------------------------
// 2. Internal auth rejection: wrong secret → 401
// ---------------------------------------------------------------------------

#[tokio::test]
async fn internal_auth_rejects_wrong_secret() {
    let app = build_admin_plane();

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/internal/users")
                .header("content-type", "application/json")
                .header("authorization", "Bearer wrong-secret")
                .body(Body::from(
                    json!({"external_id": "ext1", "provider": "google"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let json = body_to_json(response.into_body()).await;
    assert_eq!(json["error"], "unauthorized");
}

// ---------------------------------------------------------------------------
// 3. Internal auth with correct secret → proceeds to handler
// ---------------------------------------------------------------------------

#[tokio::test]
async fn internal_auth_passes_with_correct_secret() {
    let app = build_admin_plane();

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/internal/users")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {}", TEST_SECRET))
                .body(Body::from(
                    json!({"external_id": "ext1", "provider": "google", "email": "user@example.com"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    // Should not be 401 — handler should have processed the request
    assert_ne!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(response.status(), StatusCode::CREATED);
}

// ---------------------------------------------------------------------------
// 3b. An empty configured secret must never produce a servable admin plane:
// the config layer refuses it at resolve (`Config::resolve` enforces the
// shared-secret floor whenever the mechanism serves the internal API), and
// the auth gate refuses to build with a blank shared secret, so
// `build_routers` fails closed at startup for a hand-built config too.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn empty_configured_secret_fails_router_build() {
    let mut config = test_config(TEST_SECRET);
    config.internal_api.shared_secret = None;

    let service = AppService::new(
        Box::new(MockRepository::new()),
        Box::new(MockRepository::new()),
        Box::new(MockKeyManager::new()),
        Box::new(MockAuditLog::new()),
        Box::new(MockUserSync::new()),
        Box::new(MockRateLimiter::new()),
        HashMap::new(),
        Box::new(oidc_exchange_test_utils::MockClientResolver::new()),
        config.clone(),
    );

    let outcome = build_routers(&config, service);

    let err = outcome.expect_err("an empty shared secret must fail router construction");
    assert!(
        err.to_string().contains("no secret is configured"),
        "the failure must name the missing credential, got: {err}"
    );
}

// ---------------------------------------------------------------------------
// 4. Create user → 201 with user JSON
// ---------------------------------------------------------------------------

#[tokio::test]
async fn create_user_returns_201() {
    let app = build_admin_plane();

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/internal/users")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {}", TEST_SECRET))
                .body(Body::from(
                    json!({
                        "external_id": "ext-123",
                        "provider": "google",
                        "email": "test@example.com",
                        "display_name": "Test User"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::CREATED);

    let json = body_to_json(response.into_body()).await;
    assert!(json["id"].as_str().unwrap().starts_with("usr_"));
    assert_eq!(json["external_id"], "ext-123");
    assert_eq!(json["provider"], "google");
    assert_eq!(json["email"], "test@example.com");
    assert_eq!(json["display_name"], "Test User");
    assert_eq!(json["status"], "active");
}

// ---------------------------------------------------------------------------
// 5. Get user → 200 with user JSON
// ---------------------------------------------------------------------------

#[tokio::test]
async fn get_user_returns_200() {
    let app = build_admin_plane();

    // First create a user
    let create_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/internal/users")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {}", TEST_SECRET))
                .body(Body::from(
                    json!({
                        "external_id": "ext-get",
                        "provider": "google",
                        "email": "get@example.com"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(create_resp.status(), StatusCode::CREATED);
    let created = body_to_json(create_resp.into_body()).await;
    let user_id = created["id"].as_str().unwrap();

    // Now get the user
    let get_resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/internal/users/{}", user_id))
                .header("authorization", format!("Bearer {}", TEST_SECRET))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(get_resp.status(), StatusCode::OK);

    let json = body_to_json(get_resp.into_body()).await;
    assert_eq!(json["id"], user_id);
    assert_eq!(json["external_id"], "ext-get");
    assert_eq!(json["email"], "get@example.com");
}

// ---------------------------------------------------------------------------
// 6. Claims PATCH merge: create user, PATCH claims, GET → merged
// ---------------------------------------------------------------------------

#[tokio::test]
async fn claims_merge_works() {
    let app = build_admin_plane();

    // Create user
    let create_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/internal/users")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {}", TEST_SECRET))
                .body(Body::from(
                    json!({
                        "external_id": "ext-claims",
                        "provider": "google"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    let created = body_to_json(create_resp.into_body()).await;
    let user_id = created["id"].as_str().unwrap();

    // PUT initial claims {"a": 1}
    let put_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(format!("/internal/users/{}/claims", user_id))
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {}", TEST_SECRET))
                .body(Body::from(json!({"a": 1}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(put_resp.status(), StatusCode::OK);

    // PATCH merge claims {"b": 2}
    let patch_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!("/internal/users/{}/claims", user_id))
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {}", TEST_SECRET))
                .body(Body::from(json!({"b": 2}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(patch_resp.status(), StatusCode::OK);

    // GET claims → should have both "a" and "b"
    let get_resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/internal/users/{}/claims", user_id))
                .header("authorization", format!("Bearer {}", TEST_SECRET))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(get_resp.status(), StatusCode::OK);

    let claims = body_to_json(get_resp.into_body()).await;
    assert_eq!(claims["a"], 1);
    assert_eq!(claims["b"], 2);
}

// ---------------------------------------------------------------------------
// 7. Delete user → 200
// ---------------------------------------------------------------------------

#[tokio::test]
async fn delete_user_returns_200() {
    let app = build_admin_plane();

    // Create user first
    let create_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/internal/users")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {}", TEST_SECRET))
                .body(Body::from(
                    json!({
                        "external_id": "ext-delete",
                        "provider": "google"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    let created = body_to_json(create_resp.into_body()).await;
    let user_id = created["id"].as_str().unwrap();

    // Delete user
    let del_resp = app
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/internal/users/{}", user_id))
                .header("authorization", format!("Bearer {}", TEST_SECRET))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(del_resp.status(), StatusCode::OK);
}

// ---------------------------------------------------------------------------
// 8. Unknown user id on the mutating internal routes → 404 `not_found`,
// never a 500 `server_error` (negative-space: the pre-check must catch the
// typo before the adapter's `StoreError` backstop would fire).
// ---------------------------------------------------------------------------

const UNKNOWN_USER_ID: &str = "usr_does_not_exist";

#[tokio::test]
async fn update_user_unknown_id_returns_404_not_found() {
    let app = build_admin_plane();

    let response = app
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!("/internal/users/{}", UNKNOWN_USER_ID))
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {}", TEST_SECRET))
                .body(Body::from(json!({"display_name": "New Name"}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_ne!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);

    let json = body_to_json(response.into_body()).await;
    assert_eq!(json["error"], "not_found");
}

#[tokio::test]
async fn delete_user_unknown_id_returns_404_not_found() {
    let app = build_admin_plane();

    let response = app
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/internal/users/{}", UNKNOWN_USER_ID))
                .header("authorization", format!("Bearer {}", TEST_SECRET))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_ne!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);

    let json = body_to_json(response.into_body()).await;
    assert_eq!(json["error"], "not_found");
}

#[tokio::test]
async fn get_claims_unknown_id_returns_404_not_found() {
    let app = build_admin_plane();

    let response = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/internal/users/{}/claims", UNKNOWN_USER_ID))
                .header("authorization", format!("Bearer {}", TEST_SECRET))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_ne!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);

    let json = body_to_json(response.into_body()).await;
    assert_eq!(json["error"], "not_found");
}

#[tokio::test]
async fn set_claims_unknown_id_returns_404_not_found() {
    let app = build_admin_plane();

    let response = app
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(format!("/internal/users/{}/claims", UNKNOWN_USER_ID))
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {}", TEST_SECRET))
                .body(Body::from(json!({"a": 1}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_ne!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);

    let json = body_to_json(response.into_body()).await;
    assert_eq!(json["error"], "not_found");
}

#[tokio::test]
async fn merge_claims_unknown_id_returns_404_not_found() {
    let app = build_admin_plane();

    let response = app
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!("/internal/users/{}/claims", UNKNOWN_USER_ID))
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {}", TEST_SECRET))
                .body(Body::from(json!({"b": 2}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_ne!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);

    let json = body_to_json(response.into_body()).await;
    assert_eq!(json["error"], "not_found");
}

#[tokio::test]
async fn clear_claims_unknown_id_returns_404_not_found() {
    let app = build_admin_plane();

    let response = app
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/internal/users/{}/claims", UNKNOWN_USER_ID))
                .header("authorization", format!("Bearer {}", TEST_SECRET))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_ne!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);

    let json = body_to_json(response.into_body()).await;
    assert_eq!(json["error"], "not_found");
}

// ===========================================================================
// Bounded cursor pagination over the full admin plane (task 08)
// ===========================================================================

/// Create `count` users through the real admin route and return their ids.
async fn seed_users_via_api(app: &Router, count: usize, tag: &str) -> Vec<String> {
    let mut ids = Vec::with_capacity(count);
    for i in 0..count {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/internal/users")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {}", TEST_SECRET))
                    .body(Body::from(
                        json!({
                            "external_id": format!("{tag}-{i}"),
                            "provider": "google",
                            "email": format!("{tag}-{i}@example.com")
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let created = body_to_json(response.into_body()).await;
        ids.push(created["id"].as_str().unwrap().to_string());
    }
    ids
}

/// GET /internal/users with an optional query string. The body is parsed as
/// JSON when present and rendered as JSON null otherwise.
async fn get_users_page(app: &Router, query: &str) -> (StatusCode, serde_json::Value) {
    let uri = if query.is_empty() {
        "/internal/users".to_string()
    } else {
        format!("/internal/users?{query}")
    };
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(uri)
                .header("authorization", format!("Bearer {}", TEST_SECRET))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = http_body_util::BodyExt::collect(response.into_body())
        .await
        .unwrap()
        .to_bytes();
    let body = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, body)
}

/// The full contract traversal: pages of `limit` cover every created user
/// exactly once, terminate only at an explicit JSON-null `next_cursor`, and
/// a second independent traversal visits the same order.
#[tokio::test]
async fn list_users_pages_cover_every_user_exactly_once_until_null_cursor() {
    let app = build_admin_plane();
    let seeded = seed_users_via_api(&app, 7, "page").await;

    let mut seen: Vec<String> = Vec::new();
    let mut cursor: Option<String> = None;
    let mut pages = 0;
    let mut first_pass_page_ids: Vec<Vec<String>> = Vec::new();
    loop {
        pages += 1;
        assert!(pages < 100, "traversal must terminate");
        let query = match &cursor {
            Some(c) => format!("limit=3&cursor={}", urlencode(c)),
            None => "limit=3".to_string(),
        };
        let (status, body) = get_users_page(&app, &query).await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            body.as_object()
                .expect("page is an object")
                .contains_key("next_cursor"),
            "next_cursor must be present in the JSON even when null (explicit null, not omitted)"
        );
        let rows: Vec<String> = body["users"]
            .as_array()
            .expect("users is an array")
            .iter()
            .map(|u| u["id"].as_str().unwrap().to_string())
            .collect();
        assert!(rows.len() <= 3, "a page never exceeds its limit");
        first_pass_page_ids.push(rows.clone());
        seen.extend(rows);
        cursor = body["next_cursor"].as_str().map(|s| s.to_string());
        if cursor.is_none() {
            break;
        }
    }

    assert_eq!(pages, 3, "7 users at limit 3 = pages of 3+3+1");
    assert_eq!(seen.len(), 7, "every user exactly once");
    assert_eq!(
        seen.iter().collect::<std::collections::HashSet<_>>().len(),
        7,
        "no duplicates across adjacent pages"
    );
    let mut sorted_seen = seen.clone();
    sorted_seen.sort();
    let mut sorted_seeded = seeded;
    sorted_seeded.sort();
    assert_eq!(
        sorted_seen, sorted_seeded,
        "the traversal covers the seed set"
    );

    // Ordering stability: an independent traversal visits the same sequence.
    let mut second_pass: Vec<String> = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let query = match &cursor {
            Some(c) => format!("limit=3&cursor={}", urlencode(c)),
            None => "limit=3".to_string(),
        };
        let (_, body) = get_users_page(&app, &query).await;
        second_pass.extend(
            body["users"]
                .as_array()
                .unwrap()
                .iter()
                .map(|u| u["id"].as_str().unwrap().to_string()),
        );
        cursor = body["next_cursor"].as_str().map(|s| s.to_string());
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(seen, second_pass, "traversal order is deterministic");
}

/// `limit` absent resolves to the documented default of 50: with 51 users the
/// first page carries exactly 50 rows and a non-null cursor.
#[tokio::test]
async fn list_users_without_limit_serves_the_documented_default_page_size() {
    let app = build_admin_plane();
    seed_users_via_api(&app, 51, "default").await;

    let (status, body) = get_users_page(&app, "").await;
    assert_eq!(status, StatusCode::OK);
    let rows = body["users"].as_array().unwrap();
    assert_eq!(rows.len(), 50, "the default page size is 50");
    let cursor = body["next_cursor"]
        .as_str()
        .expect("a full default page must carry a non-null next_cursor");

    // The cursor is a real continuation token, not just non-null: following
    // it serves exactly the one row that remained after the default page,
    // and the listing terminates there.
    let (status, tail) = get_users_page(&app, &format!("cursor={}", urlencode(cursor))).await;
    assert_eq!(status, StatusCode::OK, "the issued cursor must resolve");
    let tail_rows = tail["users"].as_array().unwrap();
    assert_eq!(
        tail_rows.len(),
        1,
        "exactly one row remains beyond the 50-row default page"
    );
    assert!(
        !rows.iter().any(|u| u["id"] == tail_rows[0]["id"]),
        "the tail page continues strictly after the first page"
    );
    assert!(
        tail["next_cursor"].is_null(),
        "51 users exhaust the listing on the tail page"
    );
}

/// Negative space on the query contract: a removed `offset` is refused with
/// `invalid_request` (never silently ignored), `limit=0` violates the
/// documented minimum, and a tampered cursor is `invalid_request` — all
/// deterministic 400s.
#[tokio::test]
async fn list_users_rejects_offset_zero_limit_and_tampered_cursor() {
    let app = build_admin_plane();
    seed_users_via_api(&app, 2, "neg").await;

    // Any offset — even offset=0 — is dead, not deprecated.
    let (status, body) = get_users_page(&app, "offset=0").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_request");
    assert!(
        body["error_description"]
            .as_str()
            .unwrap()
            .contains("cursor"),
        "the rejection must point the caller at cursor paging"
    );

    // Below the documented minimum.
    let (status, body) = get_users_page(&app, "limit=0").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_request");

    // A non-numeric limit is a malformed query, rejected by the extractor
    // in the same envelope.
    let (status, body) = get_users_page(&app, "limit=-3").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_request");

    // A tampered cursor never silently restarts the listing.
    let (status, body) = get_users_page(&app, "cursor=garbage").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_request");

    // The positive path still works after all that negative space.
    let (status, body) = get_users_page(&app, "limit=1").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["users"].as_array().unwrap().len(), 1);
}

/// An above-bound `limit` is clamped by the core, so the route accepts it and
/// serves a bounded page rather than erroring or materializing more than the
/// maximum.
#[tokio::test]
async fn list_users_accepts_and_serves_an_above_bound_limit() {
    let app = build_admin_plane();
    seed_users_via_api(&app, 3, "clamp").await;

    let (status, body) = get_users_page(&app, "limit=999999999").await;
    assert_eq!(
        status,
        StatusCode::OK,
        "above-bound limits clamp, not error"
    );
    assert!(body["users"].as_array().unwrap().len() <= 3);
}

/// Percent-encoding round-trip: a cursor containing URL-significant
/// characters survives `encodeURIComponent`-style escaping in the query
/// string and still resolves.
#[tokio::test]
async fn list_users_cursor_survives_percent_encoding_round_trip() {
    let app = build_admin_plane();
    seed_users_via_api(&app, 4, "enc").await;

    let (_, first) = get_users_page(&app, "limit=2").await;
    let raw_cursor = first["next_cursor"].as_str().expect("more pages remain");

    // Simulate the console: percent-encode the cursor into a query value.
    let encoded: String = raw_cursor
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect();

    let (status, second) = get_users_page(&app, &format!("limit=2&cursor={encoded}")).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "an encoded cursor must decode cleanly"
    );
    assert_eq!(
        second["users"].as_array().unwrap().len(),
        2,
        "the second page serves the remaining rows"
    );
    assert!(
        second["next_cursor"].is_null(),
        "the listing is exhausted on the second page"
    );
}

fn urlencode(value: &str) -> String {
    value
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// POST /internal/sessions/cleanup — auth, response shape, and sweep count
// (`04-http-api.md` → Internal routes; the scheduler-driven equivalent of the
// bootstrap-spawned session reaper)
// ---------------------------------------------------------------------------

/// Build the test app over a session store the caller keeps a handle to, so a
/// test can seed rows and then observe what the endpoint swept.
fn build_test_app_with_shared_session_store() -> (Router, MockRepository) {
    let provider = MockIdentityProvider::new("test");
    let mut providers: HashMap<String, Box<dyn IdentityProvider>> = HashMap::new();
    providers.insert("test".to_string(), Box::new(provider));

    let config = test_config(TEST_SECRET);

    let sessions = MockRepository::new();
    let service = AppService::new(
        Box::new(MockRepository::new()),
        Box::new(sessions.clone()),
        Box::new(MockKeyManager::new()),
        Box::new(MockAuditLog::new()),
        Box::new(MockUserSync::new()),
        Box::new(oidc_exchange_test_utils::MockRateLimiter::new()),
        providers,
        Box::new(oidc_exchange_test_utils::MockClientResolver::new()),
        config.clone(),
    );

    let gate = oidc_exchange::middleware::operator_auth::OperatorAuthGate::new(vec![Box::new(
        oidc_exchange::middleware::operator_auth::SharedSecretAuthenticator::new(
            oidc_exchange_core::Secret::new(TEST_SECRET.to_string()),
        ),
    )]);
    let state = AppState {
        service: Arc::new(service),
        config: Arc::new(config),
        rate_limiter: std::sync::Arc::new(oidc_exchange_adapters::noop::NoopRateLimiter::new()),
        operator_auth: Some(Arc::new(gate)),
    };

    (
        public_routes()
            .merge(internal_routes(state.clone()))
            .with_state(state),
        sessions,
    )
}

#[tokio::test]
async fn cleanup_endpoint_rejects_missing_auth() {
    let (app, _sessions) = build_test_app_with_shared_session_store();

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/internal/sessions/cleanup")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(
        response.status(),
        StatusCode::UNAUTHORIZED,
        "the cleanup lever sits behind internal auth like every /internal route"
    );
    let json = body_to_json(response.into_body()).await;
    assert_eq!(json["error"], "unauthorized");
}

#[tokio::test]
async fn cleanup_endpoint_rejects_wrong_secret() {
    let (app, _sessions) = build_test_app_with_shared_session_store();

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/internal/sessions/cleanup")
                .header("authorization", "Bearer not-the-secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let json = body_to_json(response.into_body()).await;
    assert_eq!(json["error"], "unauthorized");
}

#[tokio::test]
async fn cleanup_endpoint_returns_zero_for_an_empty_store() {
    let (app, _sessions) = build_test_app_with_shared_session_store();

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/internal/sessions/cleanup")
                .header("authorization", format!("Bearer {}", TEST_SECRET))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let json = body_to_json(response.into_body()).await;
    assert_eq!(
        json["deleted"], 0,
        "an empty store reports zero rows deleted — and nothing else"
    );
    assert!(
        json.get("sessions").is_none() && json.get("users").is_none(),
        "the response must carry no store contents, only the count"
    );
}

/// The endpoint sweeps expired sessions *and* expired retirement records in
/// one call and reports their combined count, leaving live state untouched —
/// the same semantics the scheduled reaper gets from the shared port method.
#[tokio::test]
async fn cleanup_endpoint_sweeps_expired_rows_and_reports_the_combined_count() {
    use oidc_exchange_core::ports::SessionRepository;
    use oidc_exchange_test_utils::session_contract as sc;

    let (app, sessions) = build_test_app_with_shared_session_store();

    // Seed: one live generation, one expired session, one expired retirement
    // record (a past-expiry family rotated once, so its record inherits the
    // past family deadline).
    let base = sc::capture_base_instant();
    let future = base + SignedDuration::from_hours(2);
    let past = base - SignedDuration::from_hours(1);

    let live_family = sc::fixture_family_id("cleanup-endpoint:live");
    let live = sc::generation_session(
        "usr_cleanup",
        &live_family,
        0,
        sc::fixture_hash("cleanup-endpoint:live:gen0"),
        future,
        base,
        None,
    );
    sessions.store_refresh_token(&live).await.unwrap();

    let dead_family = sc::fixture_family_id("cleanup-endpoint:dead");
    let dead = sc::generation_session(
        "usr_cleanup",
        &dead_family,
        0,
        sc::fixture_hash("cleanup-endpoint:dead:gen0"),
        past,
        base,
        None,
    );
    sessions.store_refresh_token(&dead).await.unwrap();

    let rotting_family = sc::fixture_family_id("cleanup-endpoint:rotting");
    let gen0 = sc::generation_session(
        "usr_cleanup",
        &rotting_family,
        0,
        sc::fixture_hash("cleanup-endpoint:rotting:gen0"),
        past,
        base,
        None,
    );
    let gen1 = sc::generation_session(
        "usr_cleanup",
        &rotting_family,
        1,
        sc::fixture_hash("cleanup-endpoint:rotting:gen1"),
        past,
        base,
        Some(base),
    );
    sessions.store_refresh_token(&gen0).await.unwrap();
    assert!(
        sessions
            .rotate_refresh_token(gen0.refresh_token_hash.expose(), &gen1)
            .await
            .unwrap(),
        "fixture rotation wins its CAS"
    );

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/internal/sessions/cleanup")
                .header("authorization", format!("Bearer {}", TEST_SECRET))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let json = body_to_json(response.into_body()).await;
    assert_eq!(
        json["deleted"], 3,
        "one call deletes the expired session, the expired successor of the rotated \
         past-expiry family, and its expired retirement record"
    );

    // Live state survives, visible through the same service surface an
    // operator would check.
    assert_eq!(
        sessions.get_all_sessions().await.len(),
        1,
        "only the live generation remains after the sweep"
    );
    assert!(
        sessions.get_all_retired_tokens().await.is_empty(),
        "expired retirement records are swept together with expired sessions"
    );

    // A second call is idempotent: zero further deletions.
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/internal/sessions/cleanup")
                .header("authorization", format!("Bearer {}", TEST_SECRET))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(body_to_json(response.into_body()).await["deleted"], 0);
}

// ---------------------------------------------------------------------------
// GET /internal/users/{id}/sessions
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// POST /internal/stats/recount
// ---------------------------------------------------------------------------

#[tokio::test]
async fn recount_requires_internal_auth() {
    let (app, _sessions) = build_test_app_with_shared_session_store();
    for authorization in [None, Some("Bearer not-the-secret")] {
        let mut request = Request::builder()
            .method("POST")
            .uri("/internal/stats/recount");
        if let Some(authorization) = authorization {
            request = request.header("authorization", authorization);
        }
        let response = app
            .clone()
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
}

/// A store that counts its users on every read has nothing to recount: one
/// call reports the recount complete, and the stats carry no `recount`.
#[tokio::test]
async fn recount_of_a_store_that_counts_by_query_is_complete_at_once() {
    let (app, _sessions) = build_test_app_with_shared_session_store();

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/internal/stats/recount")
                .header("authorization", format!("Bearer {}", TEST_SECRET))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = body_to_json(response.into_body()).await;
    assert_eq!(
        json,
        serde_json::json!({ "state": "complete", "examined": 0, "counted": 0 })
    );

    let response = app
        .oneshot(
            Request::builder()
                .uri("/internal/stats")
                .header("authorization", format!("Bearer {}", TEST_SECRET))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let json = body_to_json(response.into_body()).await;
    assert!(
        json["users"].get("recount").is_none(),
        "nothing is known to be wrong: {json}"
    );
}

/// `POST /internal/stats/recount` with `query` appended (`""` for none).
fn recount_request(query: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(format!("/internal/stats/recount{query}"))
        .header("authorization", format!("Bearer {}", TEST_SECRET))
        .body(Body::empty())
        .unwrap()
}

/// Only `start=true` asks the store to start a recount. Without `start`, or
/// with `start=false`, the store is only asked to carry on with a running
/// one, so a call that checks the state, or a step sent twice, starts
/// nothing.
#[tokio::test]
async fn recount_starts_only_when_asked_to() {
    use oidc_exchange_core::domain::UserRecountMode;
    let (app, repo) = build_admin_plane_with_store();
    for (query, mode) in [
        ("", UserRecountMode::Continue),
        ("?start=false", UserRecountMode::Continue),
        ("?start=true", UserRecountMode::Start),
        // Other parameters are ignored, as on the other routes.
        ("?verbose=1", UserRecountMode::Continue),
        ("?start=true&verbose=1", UserRecountMode::Start),
    ] {
        let before = repo.recount_modes().len();
        let response = app.clone().oneshot(recount_request(query)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{query}");
        assert_eq!(
            body_to_json(response.into_body()).await,
            json!({ "state": "complete", "examined": 0, "counted": 0 }),
            "{query}"
        );
        assert_eq!(repo.recount_modes()[before..], [mode], "{query}");
    }
}

/// A `start` that is not exactly `true` or `false` is refused with the JSON
/// `invalid_request` envelope before the store is asked anything, and the
/// description does not echo what was sent.
#[tokio::test]
async fn invalid_recount_start_is_400_before_the_store_is_asked() {
    let (app, repo) = build_admin_plane_with_store();
    for query in [
        "?start=",
        "?start",
        "?start=TRUE",
        "?start=1",
        "?start=yes",
        "?start=true&start=true",
        "?start=true&start=false",
        "?start=%ZZ",
        "?start=%3Cscript%3E",
    ] {
        let response = app.clone().oneshot(recount_request(query)).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{query}");
        let content_type = response
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_string();
        assert!(
            content_type.starts_with("application/json"),
            "{query}: {content_type}"
        );
        let body = body_to_json(response.into_body()).await;
        assert_eq!(body["error"], "invalid_request", "{query}: JSON envelope");
        let description = body["error_description"].as_str().unwrap_or_default();
        assert!(
            description.contains("start must be true or false"),
            "{query}: {body}"
        );
        for echoed in ["TRUE", "yes", "script", "ZZ"] {
            assert!(
                !description.contains(echoed),
                "{query}: echoes input: {body}"
            );
        }
    }
    assert!(repo.recount_modes().is_empty(), "the store was never asked");
}

/// A caller who is not an operator is refused before `start` is looked at:
/// `401`, whatever the query says, and the store is not asked.
#[tokio::test]
async fn recount_start_is_not_checked_for_a_caller_who_is_not_an_operator() {
    let (app, repo) = build_admin_plane_with_store();
    for query in ["", "?start=true", "?start=yes", "?start=true&start=true"] {
        for authorization in [None, Some("Bearer not-the-secret")] {
            let mut request = Request::builder()
                .method("POST")
                .uri(format!("/internal/stats/recount{query}"));
            if let Some(authorization) = authorization {
                request = request.header("authorization", authorization);
            }
            let response = app
                .clone()
                .oneshot(request.body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                StatusCode::UNAUTHORIZED,
                "{query} {authorization:?}"
            );
        }
    }
    assert!(repo.recount_modes().is_empty(), "the store was never asked");
}

/// The admin plane over one shared mock store (users and sessions together),
/// returned alongside the store so tests can seed it.
fn build_admin_plane_with_store() -> (Router, MockRepository) {
    let config = test_config(TEST_SECRET);
    let repo = MockRepository::new();
    let service = AppService::new(
        Box::new(repo.clone()),
        Box::new(repo.clone()),
        Box::new(MockKeyManager::new()),
        Box::new(MockAuditLog::new()),
        Box::new(MockUserSync::new()),
        Box::new(MockRateLimiter::new()),
        HashMap::new(),
        Box::new(oidc_exchange_test_utils::MockClientResolver::new()),
        config.clone(),
    );
    let routers = build_routers(&config, service).expect("the admin test config builds routers");
    (routers.admin.expect("admin router"), repo)
}

async fn seed_user_with_session(
    repo: &MockRepository,
) -> (String, oidc_exchange_core::domain::Session) {
    use oidc_exchange_core::domain::{NewUser, Session, SessionLocation};
    use oidc_exchange_core::ports::{SessionRepository, UserRepository};
    use oidc_exchange_core::secret::Secret;

    let user = repo
        .create_user(&NewUser {
            external_id: "ext-sessions".into(),
            provider: "google".into(),
            email: None,
            display_name: None,
        })
        .await
        .expect("create user");
    let session = Session {
        user_id: user.id.clone(),
        refresh_token_hash: Secret::new("a".repeat(64)),
        family_id: oidc_exchange_core::domain::new_family_id(),
        generation: 0,
        provider: "google".into(),
        expires_at: Timestamp::now() + SignedDuration::from_hours(1),
        rotated_at: None,
        device_id: Some("device-secret-123".into()),
        user_agent: Some("agent/1".into()),
        ip_address: Some("203.0.113.9".into()),
        location: SessionLocation::new(Some("Cape Town".into()), None, Some("ZA".into())),
        created_at: Timestamp::now(),
        session_kind: Default::default(),
        audience: String::new(),
        client_id: None,
        client_name: None,
        scopes: Vec::new(),
    };
    repo.store_refresh_token(&session).await.expect("store");
    (user.id, session)
}

fn sessions_request(user_id: &str, auth: bool) -> Request<Body> {
    let mut builder = Request::builder()
        .method("GET")
        .uri(format!("/internal/users/{user_id}/sessions"));
    if auth {
        builder = builder.header("authorization", format!("Bearer {TEST_SECRET}"));
    }
    builder.body(Body::empty()).unwrap()
}

#[tokio::test]
async fn list_sessions_requires_internal_auth() {
    let (app, repo) = build_admin_plane_with_store();
    let (user_id, _) = seed_user_with_session(&repo).await;
    let response = app
        .oneshot(sessions_request(&user_id, false))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn list_sessions_unknown_user_is_404() {
    let (app, _repo) = build_admin_plane_with_store();
    let response = app
        .oneshot(sessions_request("usr_missing", true))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        body_to_json(response.into_body()).await["error"],
        "not_found"
    );
}

#[tokio::test]
async fn list_sessions_returns_summaries_without_credentials() {
    let (app, repo) = build_admin_plane_with_store();
    let (user_id, session) = seed_user_with_session(&repo).await;

    let response = app.oneshot(sessions_request(&user_id, true)).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_to_json(response.into_body()).await;

    let sessions = body["sessions"].as_array().expect("sessions array");
    assert_eq!(sessions.len(), 1);
    let entry = &sessions[0];
    assert!(entry["id"].as_str().unwrap().starts_with("ses_"));
    assert_eq!(entry["provider"], "google");
    assert_eq!(entry["user_agent"], "agent/1");
    assert_eq!(entry["ip_address"], "203.0.113.9");
    assert_eq!(
        entry["location"],
        json!({"city": "Cape Town", "country": "ZA"})
    );
    assert!(entry["created_at"].is_string() && entry["expires_at"].is_string());
    // A first-party family reports the current `[token].audience` and no
    // OAuth binding.
    assert_eq!(entry["session_kind"], "first_party");
    assert!(!entry["audience"].as_str().unwrap().is_empty());
    assert!(entry["client_id"].is_null() && entry["client_name"].is_null());
    assert_eq!(entry["scopes"], json!([]));
    oidc_exchange_test_utils::session_list_contract::assert_listing_contract(&body);
    let keys: Vec<&String> = entry.as_object().unwrap().keys().collect();
    assert_eq!(keys.len(), 12, "only the SessionSummary fields: {keys:?}");

    // No JSON value in the listing equals (or contains) any stored credential.
    let serialized = body.to_string();
    for secret in [
        session.refresh_token_hash.expose().as_str(),
        session.family_id.as_str(),
        "device-secret-123",
    ] {
        assert!(!serialized.contains(secret), "listing leaked {secret}");
    }
}

#[tokio::test]
async fn list_sessions_for_soft_deleted_user_is_404() {
    use oidc_exchange_core::ports::UserRepository;
    let (app, repo) = build_admin_plane_with_store();
    let (user_id, _) = seed_user_with_session(&repo).await;
    repo.delete_user(&user_id).await.expect("soft delete");
    let response = app.oneshot(sessions_request(&user_id, true)).await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

// ---------------------------------------------------------------------------
// DELETE /internal/users/{id}/sessions[/{sessionId}]
// ---------------------------------------------------------------------------

/// Like [`build_admin_plane_with_store`], also returning the shared audit log.
fn build_admin_plane_with_store_and_audit() -> (Router, MockRepository, MockAuditLog) {
    let config = test_config(TEST_SECRET);
    let repo = MockRepository::new();
    let audit = MockAuditLog::new();
    let service = AppService::new(
        Box::new(repo.clone()),
        Box::new(repo.clone()),
        Box::new(MockKeyManager::new()),
        Box::new(audit.clone()),
        Box::new(MockUserSync::new()),
        Box::new(MockRateLimiter::new()),
        HashMap::new(),
        Box::new(oidc_exchange_test_utils::MockClientResolver::new()),
        config.clone(),
    );
    let routers = build_routers(&config, service).expect("the admin test config builds routers");
    (routers.admin.expect("admin router"), repo, audit)
}

fn delete_request(uri: &str, auth: bool) -> Request<Body> {
    let mut builder = Request::builder().method("DELETE").uri(uri);
    if auth {
        builder = builder.header("authorization", format!("Bearer {TEST_SECRET}"));
    }
    builder.body(Body::empty()).unwrap()
}

/// A second live session (fresh family, distinct hash) for `user_id`.
async fn seed_extra_session(
    repo: &MockRepository,
    user_id: &str,
    hash_char: char,
) -> oidc_exchange_core::domain::Session {
    use oidc_exchange_core::domain::Session;
    use oidc_exchange_core::ports::SessionRepository;
    use oidc_exchange_core::secret::Secret;
    let session = Session {
        user_id: user_id.to_string(),
        refresh_token_hash: Secret::new(hash_char.to_string().repeat(64)),
        family_id: oidc_exchange_core::domain::new_family_id(),
        generation: 0,
        provider: "google".into(),
        expires_at: Timestamp::now() + SignedDuration::from_hours(1),
        rotated_at: None,
        device_id: None,
        user_agent: None,
        ip_address: None,
        location: None,
        created_at: Timestamp::now(),
        session_kind: Default::default(),
        audience: String::new(),
        client_id: None,
        client_name: None,
        scopes: Vec::new(),
    };
    repo.store_refresh_token(&session).await.expect("store");
    session
}

fn session_uri(user_id: &str, session: &oidc_exchange_core::domain::Session) -> String {
    format!(
        "/internal/users/{user_id}/sessions/{}",
        oidc_exchange_core::domain::session_id_for_family(&session.family_id)
    )
}

#[tokio::test]
async fn revoke_session_routes_require_internal_auth() {
    let (app, repo, audit) = build_admin_plane_with_store_and_audit();
    let (user_id, session) = seed_user_with_session(&repo).await;

    let single = app
        .clone()
        .oneshot(delete_request(&session_uri(&user_id, &session), false))
        .await
        .unwrap();
    assert_eq!(single.status(), StatusCode::UNAUTHORIZED);
    let bulk = app
        .oneshot(delete_request(
            &format!("/internal/users/{user_id}/sessions"),
            false,
        ))
        .await
        .unwrap();
    assert_eq!(bulk.status(), StatusCode::UNAUTHORIZED);

    assert_eq!(repo.get_all_sessions().await.len(), 1, "nothing revoked");
    assert!(
        audit.events().await.iter().all(|e| {
            e.event_type != oidc_exchange_core::domain::AuditEventType::SessionRevoked
                && e.event_type != oidc_exchange_core::domain::AuditEventType::AllSessionsRevoked
        }),
        "rejected requests audit no revocation (only the auth failure)"
    );
}

#[tokio::test]
async fn revoke_one_session_is_204_then_404_and_audited_once() {
    use oidc_exchange_core::domain::AuditEventType;
    let (app, repo, audit) = build_admin_plane_with_store_and_audit();
    let (user_id, kept) = seed_user_with_session(&repo).await;
    let target = seed_extra_session(&repo, &user_id, 'b').await;
    let uri = session_uri(&user_id, &target);

    let response = app
        .clone()
        .oneshot(delete_request(&uri, true))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let remaining = repo.get_all_sessions().await;
    assert_eq!(remaining.len(), 1);
    assert_eq!(
        remaining[0].family_id, kept.family_id,
        "only the target went"
    );

    // Repeating after success is a 404 and audits nothing more.
    let again = app.oneshot(delete_request(&uri, true)).await.unwrap();
    assert_eq!(again.status(), StatusCode::NOT_FOUND);
    assert_eq!(body_to_json(again.into_body()).await["error"], "not_found");

    let events = audit.events().await;
    assert_eq!(events.len(), 1, "one event for the one revocation");
    let event = &events[0];
    assert_eq!(event.event_type, AuditEventType::SessionRevoked);
    assert_eq!(event.actor.as_deref(), Some(user_id.as_str()));
    assert!(event.operator.is_some(), "operator-attributed");
    assert_eq!(
        event.detail["session_id"],
        oidc_exchange_core::domain::session_id_for_family(&target.family_id)
    );
}

#[tokio::test]
async fn revoke_one_session_of_another_user_is_404_and_survives() {
    use oidc_exchange_core::domain::NewUser;
    use oidc_exchange_core::ports::UserRepository;
    let (app, repo, audit) = build_admin_plane_with_store_and_audit();
    let (owner_id, session) = seed_user_with_session(&repo).await;
    let other = repo
        .create_user(&NewUser {
            external_id: "ext-other".into(),
            provider: "google".into(),
            email: None,
            display_name: None,
        })
        .await
        .expect("create other user");

    let response = app
        .oneshot(delete_request(&session_uri(&other.id, &session), true))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        repo.get_all_sessions().await.len(),
        1,
        "the owner's session survives"
    );
    assert_eq!(repo.get_all_sessions().await[0].user_id, owner_id);
    assert!(audit.events().await.is_empty());
}

#[tokio::test]
async fn revoke_one_session_unknown_malformed_or_deleted_user_is_404() {
    use oidc_exchange_core::ports::UserRepository;
    let (app, repo, audit) = build_admin_plane_with_store_and_audit();
    let (user_id, session) = seed_user_with_session(&repo).await;

    for uri in [
        format!("/internal/users/{user_id}/sessions/ses_unknown"),
        format!("/internal/users/{user_id}/sessions/not-an-id"),
        session_uri("usr_missing", &session),
    ] {
        let response = app
            .clone()
            .oneshot(delete_request(&uri, true))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{uri}");
    }

    repo.delete_user(&user_id).await.expect("soft delete");
    let response = app
        .oneshot(delete_request(&session_uri(&user_id, &session), true))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(repo.get_all_sessions().await.len(), 1, "nothing revoked");
    assert!(audit.events().await.is_empty());
}

#[tokio::test]
async fn revoke_one_rotated_session_removes_family_and_rejects_stale_token() {
    use oidc_exchange_core::domain::{RefreshResolution, Session};
    use oidc_exchange_core::ports::SessionRepository;
    use oidc_exchange_core::secret::Secret;
    let (app, repo, _audit) = build_admin_plane_with_store_and_audit();
    let (user_id, gen0) = seed_user_with_session(&repo).await;
    let gen1 = Session {
        refresh_token_hash: Secret::new("c".repeat(64)),
        generation: 1,
        rotated_at: Some(Timestamp::now()),
        ..gen0.clone()
    };
    assert!(repo
        .rotate_refresh_token(gen0.refresh_token_hash.expose(), &gen1)
        .await
        .unwrap());
    assert_eq!(repo.get_all_retired_tokens().await.len(), 1);

    let response = app
        .oneshot(delete_request(&session_uri(&user_id, &gen0), true))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert!(repo.get_all_sessions().await.is_empty());
    assert!(
        repo.get_all_retired_tokens().await.is_empty(),
        "retirement records go with the family"
    );
    for hash in [&gen0.refresh_token_hash, &gen1.refresh_token_hash] {
        assert!(
            matches!(
                repo.resolve_refresh_token(hash.expose()).await.unwrap(),
                RefreshResolution::Unknown
            ),
            "a stale or live token of the revoked family no longer resolves"
        );
    }
}

#[tokio::test]
async fn revoke_all_sessions_counts_is_idempotent_and_keeps_user_active() {
    use oidc_exchange_core::domain::{AuditEventType, UserStatus};
    use oidc_exchange_core::ports::UserRepository;
    let (app, repo, audit) = build_admin_plane_with_store_and_audit();
    let (user_id, _) = seed_user_with_session(&repo).await;
    seed_extra_session(&repo, &user_id, 'b').await;
    let uri = format!("/internal/users/{user_id}/sessions");

    let first = app
        .clone()
        .oneshot(delete_request(&uri, true))
        .await
        .unwrap();
    assert_eq!(first.status(), StatusCode::OK);
    assert_eq!(
        body_to_json(first.into_body()).await,
        json!({"sessions_revoked": 2})
    );
    assert!(repo.get_all_sessions().await.is_empty());
    let user = repo.get_user_by_id(&user_id).await.unwrap().unwrap();
    assert_eq!(user.status, UserStatus::Active, "user stays active");

    let second = app.oneshot(delete_request(&uri, true)).await.unwrap();
    assert_eq!(second.status(), StatusCode::OK);
    assert_eq!(
        body_to_json(second.into_body()).await,
        json!({"sessions_revoked": 0})
    );

    let events = audit.events().await;
    assert_eq!(events.len(), 2, "the zero result is audited too");
    assert!(events
        .iter()
        .all(|e| e.event_type == AuditEventType::AllSessionsRevoked && e.operator.is_some()));
    assert_eq!(events[0].detail["sessions_revoked"], 2);
    assert_eq!(events[1].detail["sessions_revoked"], 0);
}

#[tokio::test]
async fn revoke_all_sessions_unknown_user_is_404() {
    let (app, _repo, audit) = build_admin_plane_with_store_and_audit();
    let unknown = app
        .oneshot(delete_request("/internal/users/usr_missing/sessions", true))
        .await
        .unwrap();
    assert_eq!(unknown.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        body_to_json(unknown.into_body()).await["error"],
        "not_found"
    );
    assert!(audit.events().await.is_empty());
}

/// A deletion that fails after it has written the status. Deleting the user
/// again is refused, and revoking all their sessions is what finishes it.
#[tokio::test]
async fn revoke_all_sessions_finishes_a_deletion_that_failed() {
    let (app, repo, _audit) = build_admin_plane_with_store_and_audit();
    let (user_id, session) = seed_user_with_session(&repo).await;
    let user_uri = format!("/internal/users/{user_id}");
    let sessions_uri = format!("{user_uri}/sessions");
    let delete = async |uri: &str| {
        let response = app
            .clone()
            .oneshot(delete_request(uri, true))
            .await
            .unwrap();
        (response.status(), body_to_json(response.into_body()).await)
    };

    repo.set_session_fail_mode(true).await;
    let (status, _) = delete(&user_uri).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    let (status, _) = delete(&sessions_uri).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    repo.set_session_fail_mode(false).await;

    let (status, body) = delete(&user_uri).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_request");
    let (status, _) = delete(&session_uri(&user_id, &session)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(repo.get_all_sessions().await.len(), 1);

    for left in [1, 0] {
        let (status, body) = delete(&sessions_uri).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, json!({ "sessions_revoked": left }));
        assert!(repo.get_all_sessions().await.is_empty());
    }
    let user = app
        .oneshot(
            Request::builder()
                .uri(&user_uri)
                .header("authorization", format!("Bearer {TEST_SECRET}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(body_to_json(user.into_body()).await["status"], "deleted");
}

#[tokio::test]
async fn revocation_audit_detail_holds_no_token_hash_or_family_id() {
    let (app, repo, audit) = build_admin_plane_with_store_and_audit();
    let (user_id, session) = seed_user_with_session(&repo).await;
    let extra = seed_extra_session(&repo, &user_id, 'b').await;

    app.clone()
        .oneshot(delete_request(&session_uri(&user_id, &extra), true))
        .await
        .unwrap();
    app.oneshot(delete_request(
        &format!("/internal/users/{user_id}/sessions"),
        true,
    ))
    .await
    .unwrap();

    let events = audit.events().await;
    assert_eq!(events.len(), 2);
    for event in &events {
        let serialized = serde_json::to_string(&event.detail).unwrap();
        for secret in [
            session.refresh_token_hash.expose().as_str(),
            extra.refresh_token_hash.expose().as_str(),
            session.family_id.as_str(),
            extra.family_id.as_str(),
        ] {
            assert!(!serialized.contains(secret), "audit detail leaked {secret}");
        }
    }
}

// ---------------------------------------------------------------------------
// Multi-audience session management: kind-filtered bulk revocation and
// operator scope narrowing.
// ---------------------------------------------------------------------------

/// An `oauth_client` family for `user_id` with `scopes`.
async fn seed_oauth_session(
    repo: &MockRepository,
    user_id: &str,
    hash_char: char,
    scopes: &[&str],
) -> oidc_exchange_core::domain::Session {
    use oidc_exchange_core::domain::SessionKind;
    use oidc_exchange_core::ports::SessionRepository;
    let mut session = seed_extra_session_unstored(user_id, hash_char);
    session.session_kind = SessionKind::OauthClient;
    session.audience = "https://mcp.example.com".into();
    session.client_id = Some("client-1".into());
    session.client_name = Some("Client One".into());
    session.scopes = scopes.iter().map(|s| s.to_string()).collect();
    repo.store_refresh_token(&session).await.expect("store");
    session
}

fn seed_extra_session_unstored(
    user_id: &str,
    hash_char: char,
) -> oidc_exchange_core::domain::Session {
    use oidc_exchange_core::domain::Session;
    use oidc_exchange_core::secret::Secret;
    Session {
        user_id: user_id.to_string(),
        refresh_token_hash: Secret::new(hash_char.to_string().repeat(64)),
        family_id: oidc_exchange_core::domain::new_family_id(),
        generation: 0,
        provider: "google".into(),
        expires_at: Timestamp::now() + SignedDuration::from_hours(1),
        rotated_at: None,
        device_id: None,
        user_agent: None,
        ip_address: None,
        location: None,
        session_kind: Default::default(),
        audience: String::new(),
        client_id: None,
        client_name: None,
        scopes: Vec::new(),
        created_at: Timestamp::now(),
    }
}

fn patch_scopes_request(uri: &str, body: serde_json::Value) -> Request<Body> {
    Request::builder()
        .method("PATCH")
        .uri(uri)
        .header("authorization", format!("Bearer {TEST_SECRET}"))
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

fn scopes_uri(user_id: &str, session: &oidc_exchange_core::domain::Session) -> String {
    format!(
        "/internal/users/{user_id}/sessions/{}/scopes",
        oidc_exchange_core::domain::session_id_for_family(&session.family_id)
    )
}

#[tokio::test]
async fn kind_filtered_bulk_revocation_preserves_the_other_kind() {
    let (app, repo, audit) = build_admin_plane_with_store_and_audit();
    let (user_id, first_party) = seed_user_with_session(&repo).await;
    seed_oauth_session(&repo, &user_id, 'c', &["mcp:read"]).await;
    seed_oauth_session(&repo, &user_id, 'd', &["mcp:read"]).await;

    let response = app
        .clone()
        .oneshot(delete_request(
            &format!("/internal/users/{user_id}/sessions?session_kind=oauth_client"),
            true,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        body_to_json(response.into_body()).await,
        json!({ "sessions_revoked": 2 })
    );
    let remaining = repo.get_all_sessions().await;
    assert_eq!(remaining.len(), 1);
    assert!(remaining[0].refresh_token_hash == first_party.refresh_token_hash);
    let event = audit.events().await.pop().expect("audited");
    assert_eq!(event.detail["session_kind"], "oauth_client");
    assert_eq!(event.detail["sessions_revoked"], 2);

    let repeat = app
        .oneshot(delete_request(
            &format!("/internal/users/{user_id}/sessions?session_kind=oauth_client"),
            true,
        ))
        .await
        .unwrap();
    assert_eq!(
        body_to_json(repeat.into_body()).await,
        json!({ "sessions_revoked": 0 })
    );
}

#[tokio::test]
async fn invalid_session_kind_filter_is_400_before_user_lookup() {
    let (app, repo, audit) = build_admin_plane_with_store_and_audit();
    let (user_id, _) = seed_user_with_session(&repo).await;
    for query in [
        "session_kind=",
        "session_kind=First_Party",
        "session_kind=both",
        "session_kind=first_party&session_kind=oauth_client",
        "session_kind=%ZZ",
    ] {
        for user in [user_id.as_str(), "usr_does_not_exist"] {
            let response = app
                .clone()
                .oneshot(delete_request(
                    &format!("/internal/users/{user}/sessions?{query}"),
                    true,
                ))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{query}");
            let body = body_to_json(response.into_body()).await;
            assert_eq!(body["error"], "invalid_request", "{query}: JSON envelope");
        }
    }
    assert_eq!(repo.get_all_sessions().await.len(), 1, "nothing revoked");
    assert!(audit.events().await.is_empty());
}

#[tokio::test]
async fn patch_scopes_narrows_and_returns_the_summary() {
    let (app, repo, audit) = build_admin_plane_with_store_and_audit();
    let (user_id, _) = seed_user_with_session(&repo).await;
    let oauth = seed_oauth_session(&repo, &user_id, 'c', &["mcp:read", "mcp:write"]).await;

    let response = app
        .clone()
        .oneshot(patch_scopes_request(
            &scopes_uri(&user_id, &oauth),
            json!({ "scopes": ["mcp:read"] }),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_to_json(response.into_body()).await;
    assert_eq!(body["scopes"], json!(["mcp:read"]));
    assert_eq!(body["session_kind"], "oauth_client");
    assert_eq!(body["audience"], "https://mcp.example.com");
    assert_eq!(body["client_id"], "client-1");
    let event = audit.events().await.pop().expect("audited");
    assert_eq!(event.detail["removed_scopes"], json!(["mcp:write"]));

    // Equal body: 200 no-op, nothing audited.
    let before = audit.events().await.len();
    let response = app
        .oneshot(patch_scopes_request(
            &scopes_uri(&user_id, &oauth),
            json!({ "scopes": ["mcp:read"] }),
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(audit.events().await.len(), before);
}

#[tokio::test]
async fn patch_scopes_rejections_map_to_400_and_404() {
    let (app, repo, _audit) = build_admin_plane_with_store_and_audit();
    let (user_id, first_party) = seed_user_with_session(&repo).await;
    let oauth = seed_oauth_session(&repo, &user_id, 'c', &["mcp:read"]).await;

    let cases = [
        (
            scopes_uri(&user_id, &oauth),
            json!({ "scopes": ["mcp:write"] }),
            StatusCode::BAD_REQUEST,
        ),
        (
            scopes_uri(&user_id, &oauth),
            json!({ "scopes": ["bad scope"] }),
            StatusCode::BAD_REQUEST,
        ),
        (
            scopes_uri(&user_id, &first_party),
            json!({ "scopes": [] }),
            StatusCode::BAD_REQUEST,
        ),
        (
            format!("/internal/users/{user_id}/sessions/ses_AAAAAAAAAAAAAAAAAAAAAA/scopes"),
            json!({ "scopes": [] }),
            StatusCode::NOT_FOUND,
        ),
        (
            scopes_uri("usr_does_not_exist", &oauth),
            json!({ "scopes": [] }),
            StatusCode::NOT_FOUND,
        ),
    ];
    for (uri, body, status) in cases {
        let response = app
            .clone()
            .oneshot(patch_scopes_request(&uri, body.clone()))
            .await
            .unwrap();
        assert_eq!(response.status(), status, "{uri} {body}");
    }
    assert_eq!(
        repo.get_all_sessions()
            .await
            .into_iter()
            .find(|s| s.family_id == oauth.family_id)
            .unwrap()
            .scopes,
        vec!["mcp:read"],
        "rejections change nothing"
    );
}

// ---------------------------------------------------------------------------
// Request bodies the routes cannot use
// ---------------------------------------------------------------------------

/// Send `body` to `uri` with `method` and the operator credential.
async fn send_raw(
    app: &Router,
    method: &str,
    uri: &str,
    content_type: Option<&str>,
    body: impl Into<Body>,
) -> axum::response::Response {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {TEST_SECRET}"));
    if let Some(content_type) = content_type {
        builder = builder.header("content-type", content_type);
    }
    app.clone()
        .oneshot(builder.body(body.into()).unwrap())
        .await
        .unwrap()
}

/// Every JSON-bodied internal route answers a body it cannot use with the
/// `400 (invalid_request)` envelope naming the schema type, never axum's
/// plain-text `415`, `400` or `422`, and changes nothing.
#[tokio::test]
async fn json_routes_refuse_unusable_bodies_with_the_invalid_request_envelope() {
    let app = build_admin_plane();
    let created = send_raw(
        &app,
        "POST",
        "/internal/users",
        Some("application/json"),
        json!({"external_id": "ext-bodies", "provider": "google", "email": "old@example.com"})
            .to_string(),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let user_id = body_to_json(created.into_body()).await["id"]
        .as_str()
        .unwrap()
        .to_string();
    let user = format!("/internal/users/{user_id}");
    let claims = format!("/internal/users/{user_id}/claims");
    let scopes = format!("/internal/users/{user_id}/sessions/ses_x/scopes");
    const JSON: Option<&str> = Some("application/json");

    let cases: Vec<(&str, &str, Option<&str>, &str, &str)> = vec![
        (
            "POST",
            "/internal/users",
            JSON,
            r#"{"provider":"google"}"#,
            "NewUser",
        ),
        (
            "POST",
            "/internal/users",
            JSON,
            r#"{"external_id":1,"provider":"google"}"#,
            "NewUser",
        ),
        ("POST", "/internal/users", JSON, "{bogus", "NewUser"),
        (
            "PATCH",
            &user,
            JSON,
            r#"{"email":"new@example.com","status":"bogus"}"#,
            "UserPatch",
        ),
        ("PATCH", &user, JSON, "[1]", "UserPatch"),
        ("PUT", &claims, JSON, "[1]", "ClaimsMap"),
        ("PATCH", &claims, JSON, r#"{"a":"#, "ClaimsMap"),
        (
            "PATCH",
            &scopes,
            JSON,
            r#"{"scopes":"a"}"#,
            "NarrowSessionScopesRequest",
        ),
        (
            "PATCH",
            &scopes,
            JSON,
            r#"{"scopes":[],"bogus":1}"#,
            "NarrowSessionScopesRequest",
        ),
    ];
    for (method, uri, content_type, body, schema_name) in cases {
        let what = format!("{method} {uri} {body}");
        let response = send_raw(&app, method, uri, content_type, body.to_string()).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{what}");
        assert_eq!(
            response.headers().get("content-type").unwrap(),
            "application/json",
            "{what}"
        );
        assert_eq!(
            body_to_json(response.into_body()).await,
            json!({
                "error": "invalid_request",
                "error_description": format!("malformed request body: not a valid {schema_name}"),
            }),
            "{what}"
        );
    }

    // A missing or wrong Content-Type is the same envelope, on every route.
    for (method, uri) in [
        ("POST", "/internal/users"),
        ("PATCH", user.as_str()),
        ("PUT", claims.as_str()),
        ("PATCH", claims.as_str()),
        ("PATCH", scopes.as_str()),
    ] {
        for content_type in [None, Some("text/plain")] {
            let response = send_raw(&app, method, uri, content_type, "{}").await;
            assert_eq!(
                response.status(),
                StatusCode::BAD_REQUEST,
                "{method} {uri} {content_type:?}"
            );
            assert_eq!(
                body_to_json(response.into_body()).await,
                json!({
                    "error": "invalid_request",
                    "error_description":
                        "malformed request body: expected Content-Type: application/json",
                }),
                "{method} {uri} {content_type:?}"
            );
        }
    }

    // Nothing changed: the refused PATCH carried a valid email too.
    let response = send_raw(&app, "GET", &user, None, Body::empty()).await;
    let fetched = body_to_json(response.into_body()).await;
    assert_eq!(fetched["email"], "old@example.com");
    assert_eq!(fetched["status"], "active");
    let response = send_raw(&app, "GET", "/internal/users", None, Body::empty()).await;
    assert_eq!(
        body_to_json(response.into_body()).await["users"]
            .as_array()
            .unwrap()
            .len(),
        1,
        "no refused POST created a user"
    );
}

/// A body over `server.max_request_body_bytes` is not a malformed body: it
/// keeps the body limit's `413`.
#[tokio::test]
async fn an_oversized_json_body_keeps_the_body_limit_413() {
    let app = build_admin_plane();
    let padding = "a".repeat(oidc_exchange_core::config::DEFAULT_MAX_REQUEST_BODY_BYTES);
    let body = json!({"external_id": padding, "provider": "google"}).to_string();
    let response = send_raw(
        &app,
        "POST",
        "/internal/users",
        Some("application/json"),
        body,
    )
    .await;
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

/// The description of a path parameter whose percent-encoding is not UTF-8.
const NOT_UTF8_PATH: &str = "malformed request path: a path parameter is not valid UTF-8";

/// The description of a query string the route cannot read.
const MALFORMED_QUERY: &str =
    "malformed query string: a parameter is repeated or its value has the wrong type";

/// Assert the `400 (invalid_request)` envelope with `description`, and that the
/// body repeats none of the caller's input or axum's plain-text wording.
async fn assert_invalid_request_envelope(
    response: axum::response::Response,
    description: &str,
    what: &str,
) {
    assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{what}");
    assert_eq!(
        response.headers().get("content-type").unwrap(),
        "application/json",
        "{what}"
    );
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8_lossy(&bytes);
    let body: serde_json::Value =
        serde_json::from_slice(&bytes).unwrap_or_else(|_| panic!("{what}: not JSON: {text}"));
    assert_eq!(
        body,
        json!({"error": "invalid_request", "error_description": description}),
        "{what}"
    );
    for leak in [
        "Invalid URL",
        "Invalid UTF-8",
        "Failed to deserialize",
        "invalid digit",
        "duplicate field",
        "abc",
        "`id`",
    ] {
        assert!(!text.contains(leak), "{what}: body leaks {leak:?}: {text}");
    }
}

/// A path parameter whose percent-encoding is not valid UTF-8 is the
/// `400 (invalid_request)` envelope on every internal route that takes one,
/// never axum's plain-text `Invalid URL: …`, and is refused before the body
/// is read: a valid body changes nothing.
#[tokio::test]
async fn a_path_parameter_that_is_not_utf8_is_the_invalid_request_envelope() {
    let app = build_admin_plane();
    const JSON: Option<&str> = Some("application/json");
    let cases: Vec<(&str, &str, Option<&str>, String)> = vec![
        ("GET", "/internal/users/%ff", None, String::new()),
        (
            "PATCH",
            "/internal/users/%ff",
            JSON,
            json!({"email": "x@example.com"}).to_string(),
        ),
        ("DELETE", "/internal/users/%ff", None, String::new()),
        ("GET", "/internal/users/%ff/claims", None, String::new()),
        (
            "PUT",
            "/internal/users/%ff/claims",
            JSON,
            json!({"a": 1}).to_string(),
        ),
        (
            "PATCH",
            "/internal/users/%ff/claims",
            JSON,
            json!({"a": 1}).to_string(),
        ),
        ("DELETE", "/internal/users/%ff/claims", None, String::new()),
        ("GET", "/internal/users/%ff/sessions", None, String::new()),
        (
            "DELETE",
            "/internal/users/%ff/sessions",
            None,
            String::new(),
        ),
        (
            "DELETE",
            "/internal/users/usr_x/sessions/%c3%28",
            None,
            String::new(),
        ),
        (
            "PATCH",
            "/internal/users/%ff/sessions/ses_x/scopes",
            JSON,
            json!({"scopes": []}).to_string(),
        ),
        (
            "PATCH",
            "/internal/users/usr_x/sessions/%ff/scopes",
            JSON,
            json!({"scopes": []}).to_string(),
        ),
        // The path is decided before the body: an unusable body on a bad
        // path is still the path's refusal.
        ("PATCH", "/internal/users/%ff", JSON, "{bogus".to_string()),
    ];
    for (method, uri, content_type, body) in cases {
        let what = format!("{method} {uri} {body}");
        let response = send_raw(&app, method, uri, content_type, body).await;
        assert_invalid_request_envelope(response, NOT_UTF8_PATH, &what).await;
    }
}

/// A `GET /internal/users` query the route cannot read — a `limit` that is not
/// an unsigned 32-bit integer, or a repeated parameter — is the
/// `400 (invalid_request)` envelope with a fixed description, never axum's
/// plain-text `Failed to deserialize query string: …`, which repeats the
/// caller's input.
#[tokio::test]
async fn an_unreadable_list_users_query_is_the_invalid_request_envelope() {
    let app = build_admin_plane();
    for query in [
        "limit=abc",
        "limit=-3",
        "limit=1.5",
        "limit=4294967296",
        "limit=",
        "limit=1&limit=2",
        "cursor=abc&cursor=abc",
    ] {
        let uri = format!("/internal/users?{query}");
        let response = send_raw(&app, "GET", &uri, None, Body::empty()).await;
        assert_invalid_request_envelope(response, MALFORMED_QUERY, &uri).await;
    }
}

/// An unknown user is the fixed `404 (not_found)` envelope on the two routes
/// that look one up themselves. The description never repeats the path
/// parameter, which is the caller's input.
#[tokio::test]
async fn an_unknown_user_is_the_fixed_not_found_envelope() {
    let app = build_admin_plane();
    for uri in [
        "/internal/users/usr_SENTINEL",
        "/internal/users/usr_SENTINEL/sessions",
        "/internal/users/%3Cscript%3ESENTINEL",
    ] {
        let response = send_raw(&app, "GET", uri, None, Body::empty()).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{uri}");
        let body = body_to_json(response.into_body()).await;
        assert_eq!(
            body,
            json!({
                "error": "not_found",
                "error_description": "the requested resource was not found",
            }),
            "{uri}"
        );
        assert!(!body.to_string().contains("SENTINEL"), "{uri}: {body}");
    }
}

/// Authentication is decided before the path, query and body are read: a
/// request without a valid operator credential gets the `401`, whatever they
/// are, so a refusal tells an unauthenticated caller nothing about a route.
#[tokio::test]
async fn a_bad_path_or_query_without_a_credential_is_still_the_401() {
    let app = build_admin_plane();
    for (method, uri) in [
        ("GET", "/internal/users/%ff"),
        ("PATCH", "/internal/users/%ff"),
        ("DELETE", "/internal/users/%ff/sessions"),
        ("DELETE", "/internal/users/usr_x/sessions/%ff"),
        ("PATCH", "/internal/users/%ff/sessions/%ff/scopes"),
        ("GET", "/internal/users?limit=abc"),
        ("GET", "/internal/users?limit=1&limit=2"),
        (
            "DELETE",
            "/internal/users/usr_x/sessions?session_kind=bogus",
        ),
    ] {
        for authorization in [None, Some("Bearer wrong-secret")] {
            let what = format!("{method} {uri} {authorization:?}");
            let mut builder = Request::builder()
                .method(method)
                .uri(uri)
                .header("content-type", "application/json");
            if let Some(authorization) = authorization {
                builder = builder.header("authorization", authorization);
            }
            let response = app
                .clone()
                .oneshot(builder.body(Body::from("{bogus")).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{what}");
            let body = body_to_json(response.into_body()).await;
            assert_eq!(body["error"], "unauthorized", "{what}");
            assert!(!body.to_string().contains("malformed"), "{what}: {body}");
        }
    }
}

/// Authentication is decided before the body is read: a request without a
/// valid operator credential gets the `401`, whatever its body, so the body
/// refusal tells an unauthenticated caller nothing about a route's schema.
#[tokio::test]
async fn an_unusable_body_without_a_credential_is_still_the_401() {
    let app = build_admin_plane();
    for (method, uri) in [
        ("POST", "/internal/users"),
        ("PATCH", "/internal/users/usr_x"),
        ("PUT", "/internal/users/usr_x/claims"),
        ("PATCH", "/internal/users/usr_x/claims"),
        ("PATCH", "/internal/users/usr_x/sessions/ses_x/scopes"),
    ] {
        for authorization in [None, Some("Bearer wrong-secret")] {
            for (content_type, body) in [
                (Some("application/json"), "{bogus"),
                (Some("application/json"), r#"{"bogus":1}"#),
                (None, "{}"),
                (Some("text/plain"), "{}"),
            ] {
                let what = format!("{method} {uri} {authorization:?} {content_type:?} {body}");
                let mut builder = Request::builder().method(method).uri(uri);
                if let Some(authorization) = authorization {
                    builder = builder.header("authorization", authorization);
                }
                if let Some(content_type) = content_type {
                    builder = builder.header("content-type", content_type);
                }
                let response = app
                    .clone()
                    .oneshot(builder.body(Body::from(body)).unwrap())
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{what}");
                let body = body_to_json(response.into_body()).await;
                assert_ne!(body["error"], "invalid_request", "{what}");
                assert!(
                    !body.to_string().contains("malformed request body"),
                    "{what}: {body}"
                );
            }
        }
    }
}
