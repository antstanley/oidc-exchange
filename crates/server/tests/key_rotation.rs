//! Signing-key rotation end to end: a session issued under an Ed25519 key survives
//! the move to P-384, and stops being honoured once the old key is removed.
//!
//! Every service here is built from configuration through `build_service`'s own key
//! wiring or the public adapters, and observed through the HTTP routes a verifier and
//! a client use.

use std::collections::HashMap;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use serde_json::Value;
use tower::ServiceExt;

use oidc_exchange::bootstrap::{build_router, build_service, resolve_config_toml};
use oidc_exchange_adapters::key_ring::{KeyRing, VerifyOnlyKey};
use oidc_exchange_adapters::local_keys::LocalKeyManager;
use oidc_exchange_core::config::SigningAlgorithm;
use oidc_exchange_core::ports::{IdentityProvider, KeyManager};
use oidc_exchange_core::service::AppService;
use oidc_exchange_test_utils::{
    MockAuditLog, MockClientResolver, MockIdentityProvider, MockRateLimiter, MockRepository,
    MockUserSync,
};

// Keys generated for this suite with openssl, exactly as the docs instruct. Test
// material, not secrets.
const OLD_PRIVATE_PEM: &str = "-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIBNWYVkxw/hHaxiQtCVwwRQ7SI7meoF10jkM1qk+iuzB
-----END PRIVATE KEY-----
";
const OLD_PUBLIC_PEM: &str = "-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAv6KNp8rFiQGXBlhLX2T+FLYrcCDM9fEQnJYUulCCoGY=
-----END PUBLIC KEY-----
";
const NEW_PRIVATE_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDB2IxAY6m8ztjzAI7pd
xj5F0IRq4AAgpPxuNyYCqLxvURE2u8A6hyWt6Cv0FzaE5yGhZANiAASWFa7QasXM
vAawOiSt5NBwPnsqd2EN4h5oL8NuQgtrwpfz7KNgcEIt8DR1tIls6HUMIxcAnL0f
m7Nu/QmLf/FktMwkteiqqAXLmNsrl9D3qi1qEbbkYzAdm5zyIOE9AmQ=
-----END PRIVATE KEY-----
";
const NEW_PUBLIC_PEM: &str = "-----BEGIN PUBLIC KEY-----
MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAElhWu0GrFzLwGsDokreTQcD57KndhDeIe
aC/DbkILa8KX8+yjYHBCLfA0dbSJbOh1DCMXAJy9H5uzbv0Ji3/xZLTMJLXoqqgF
y5jbK5fQ96otahG25GMwHZuc8iDhPQJk
-----END PUBLIC KEY-----
";

fn old_signer() -> Box<dyn KeyManager> {
    Box::new(LocalKeyManager::from_pem(OLD_PRIVATE_PEM.as_bytes(), "EdDSA", "old").unwrap())
}

fn new_signer() -> Box<dyn KeyManager> {
    Box::new(LocalKeyManager::from_pem(NEW_PRIVATE_PEM.as_bytes(), "ES384", "new").unwrap())
}

fn ring(signer: Box<dyn KeyManager>, pem: &str, alg: SigningAlgorithm, kid: &str) -> KeyRing {
    let key = VerifyOnlyKey::from_pem(pem, alg, kid).expect("verify-only key loads");
    KeyRing::new(signer, vec![key]).expect("distinct kids")
}

/// One deployment step: a fresh process with `keys`, over the shared session store.
fn deploy(keys: Box<dyn KeyManager>, users: &MockRepository, sessions: &MockRepository) -> Router {
    let config = resolve_config_toml("[server]\nrole = \"exchange\"").expect("config resolves");
    let mut providers: HashMap<String, Box<dyn IdentityProvider>> = HashMap::new();
    providers.insert("test".into(), Box::new(MockIdentityProvider::new("test")));
    let service = AppService::new(
        Box::new(users.clone()),
        Box::new(sessions.clone()),
        keys,
        Box::new(MockAuditLog::new()),
        Box::new(MockUserSync::new()),
        Box::new(MockRateLimiter::new()),
        providers,
        Box::new(MockClientResolver::new()),
        config.clone(),
    );
    build_router(&config, service)
}

async fn get_json(app: &Router, uri: &str) -> Value {
    let request = Request::builder().uri(uri).body(Body::empty()).unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK, "GET {uri}");
    serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap()
}

async fn post_form(app: &Router, uri: &str, body: String) -> Value {
    let request = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK, "POST {uri}");
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap_or(Value::Null)
}

async fn login(app: &Router) -> Value {
    let body =
        "grant_type=authorization_code&code=c&redirect_uri=http://localhost/cb&provider=test";
    post_form(app, "/token", body.to_string()).await
}

async fn revoke(app: &Router, tokens: &Value) {
    let token = tokens["access_token"].as_str().unwrap();
    let body = format!("token={token}&token_type_hint=access_token");
    post_form(app, "/revoke", body).await;
}

fn kids(jwks: &Value) -> Vec<&str> {
    let keys = jwks["keys"].as_array().unwrap();
    keys.iter().map(|k| k["kid"].as_str().unwrap()).collect()
}

fn header(tokens: &Value) -> Value {
    use base64::Engine;
    let token = tokens["access_token"].as_str().unwrap();
    let segment = token.split('.').next().unwrap();
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(segment)
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn a_rotation_overlaps_and_then_retires_the_old_key() {
    let (users, sessions) = (MockRepository::new(), MockRepository::new());

    // Step 1: the new key is published before it signs anything.
    let keys = ring(old_signer(), NEW_PUBLIC_PEM, SigningAlgorithm::ES384, "new");
    let app = deploy(Box::new(keys), &users, &sessions);
    assert_eq!(kids(&get_json(&app, "/keys").await), ["old", "new"]);
    let first = login(&app).await;
    let second = login(&app).await;
    assert_eq!(header(&first)["kid"], "old");
    assert_eq!(header(&first)["alg"], "EdDSA");

    // Step 2: the new key signs; the old one still verifies.
    let keys = ring(new_signer(), OLD_PUBLIC_PEM, SigningAlgorithm::EdDSA, "old");
    let app = deploy(Box::new(keys), &users, &sessions);
    assert_eq!(kids(&get_json(&app, "/keys").await), ["new", "old"]);
    let discovery = get_json(&app, "/.well-known/openid-configuration").await;
    assert_eq!(
        discovery["id_token_signing_alg_values_supported"],
        serde_json::json!(["ES384", "EdDSA"]),
        "a verifier restricted to the advertised algorithms must accept both keys"
    );
    let third = login(&app).await;
    assert_eq!(header(&third)["kid"], "new");
    assert_eq!(header(&third)["alg"], "ES384");

    assert_eq!(sessions.get_all_sessions().await.len(), 3);
    revoke(&app, &first).await;
    assert_eq!(
        sessions.get_all_sessions().await.len(),
        2,
        "a token signed by the retiring key must still revoke its session"
    );

    // Step 3: with the old key gone, its unexpired tokens are refused.
    let app = deploy(new_signer(), &users, &sessions);
    assert_eq!(kids(&get_json(&app, "/keys").await), ["new"]);
    revoke(&app, &second).await;
    assert_eq!(
        sessions.get_all_sessions().await.len(),
        2,
        "a token signed by a removed key must have no effect"
    );
    revoke(&app, &third).await;
    assert_eq!(sessions.get_all_sessions().await.len(), 1);
}

/// `[key_manager.verification_keys.*]` in `dir`, over a P-384 signing key.
fn config_toml(dir: &std::path::Path, verification_key: &str) -> String {
    std::fs::write(dir.join("new.pem"), NEW_PRIVATE_PEM).unwrap();
    std::fs::write(dir.join("old.pub.pem"), OLD_PUBLIC_PEM).unwrap();
    let dir = dir.display();
    format!(
        r#"
[server]
role = "exchange"
[repository]
adapter = "sqlite"
[repository.sqlite]
path = "{dir}/test.db"
[key_manager]
adapter = "local"
[key_manager.local]
private_key_path = "{dir}/new.pem"
algorithm = "ES384"
kid = "new"
[key_manager.verification_keys.previous]
kid = "old"
{verification_key}
"#
    )
}

#[tokio::test]
async fn configured_verification_keys_are_published() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("old.pub.pem");
    let key = format!("algorithm = \"EdDSA\"\npublic_key_path = {path:?}");
    let config = resolve_config_toml(&config_toml(dir.path(), &key)).expect("config resolves");
    let service = build_service(&config).await.expect("service builds");
    let app = build_router(&config, service);

    let jwks = get_json(&app, "/keys").await;
    assert_eq!(kids(&jwks), ["new", "old"]);
    assert_eq!(jwks["keys"][0]["crv"], "P-384");
    assert_eq!(jwks["keys"][1]["crv"], "Ed25519");
}

#[tokio::test]
async fn an_unusable_verification_key_fails_startup() {
    let dir = tempfile::tempdir().unwrap();
    let file = |name: &str| dir.path().join(name);
    for (algorithm, path) in [
        ("ES384", file("old.pub.pem")),
        ("EdDSA", file("missing.pem")),
        ("ES384", file("new.pem")),
    ] {
        let key = format!("algorithm = {algorithm:?}\npublic_key_path = {path:?}");
        let config = resolve_config_toml(&config_toml(dir.path(), &key)).expect("config resolves");
        let Err(err) = build_service(&config).await else {
            panic!("{algorithm} with {path:?} must fail startup");
        };
        let name = path.file_name().unwrap().to_str().unwrap();
        assert!(err.to_string().contains(name), "{err}");
    }
}
