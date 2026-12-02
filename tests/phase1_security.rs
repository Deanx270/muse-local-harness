use std::fs;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::Value;
use tempfile::TempDir;
use tower::ServiceExt;

use muse_local_harness::audit::AuditLogger;
use muse_local_harness::config::AppConfig;
use muse_local_harness::secrets::{SecretsStore, DEFAULT_AGENT_USERNAME};
use muse_local_harness::server::{admin, agent};
use muse_local_harness::state::AppState;

fn setup_test_state() -> (TempDir, TempDir, AppState, String) {
    let home = TempDir::new().unwrap();
    let repo = TempDir::new().unwrap();
    fs::write(repo.path().join("README.md"), "hello muse harness").unwrap();

    let (mut cfg, cfg_path, _) = AppConfig::load_or_create(home.path()).unwrap();
    cfg.roots
        .insert("demo".to_string(), repo.path().to_path_buf());
    cfg.save(&cfg_path).unwrap();

    let (secrets, secrets_path, initial_pw) = SecretsStore::load_or_create(home.path()).unwrap();
    let audit = AuditLogger::new(home.path(), secrets.redactable_secrets()).unwrap();
    let state = AppState::new(
        home.path().to_path_buf(),
        cfg_path,
        secrets_path,
        cfg,
        secrets,
        audit,
    );
    (home, repo, state, initial_pw.unwrap())
}

#[tokio::test]
async fn agent_host_guard_rejects_loopback_and_accepts_alias() {
    let (_home, _repo, state, _pw) = setup_test_state();
    let app = agent::router(state);

    for bad_host in ["127.0.0.1:18790", "localhost:18790", "evil.example:18790"] {
        let req = Request::builder()
            .uri("/login")
            .header(header::HOST, bad_host)
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "expected 403 for Host={bad_host}"
        );
    }

    let ok_req = Request::builder()
        .uri("/login")
        .header(header::HOST, "musebridge.local:18790")
        .body(Body::empty())
        .unwrap();
    let ok_resp = app.oneshot(ok_req).await.unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn admin_host_guard_rejects_alias_and_accepts_loopback() {
    let (_home, _repo, state, _pw) = setup_test_state();
    let app = admin::router(state);

    for bad_host in ["musebridge.local:18791", "localhost:18791", "evil.example:18791"] {
        let req = Request::builder()
            .uri("/api/admin/status")
            .header(header::HOST, bad_host)
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "expected 403 for Admin Host={bad_host}"
        );
    }

    let ok_req = Request::builder()
        .uri("/api/admin/status")
        .header(header::HOST, "127.0.0.1:18791")
        .body(Body::empty())
        .unwrap();
    let ok_resp = app.oneshot(ok_req).await.unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn agent_login_cookie_auth_fs_read_and_non_leaking_rotation() {
    let (_home, _repo, state, pw) = setup_test_state();
    let agent_app = agent::router(state.clone());
    let admin_app = admin::router(state);

    // Unauthenticated API request returns 401
    let unauth = Request::builder()
        .uri("/api/health")
        .header(header::HOST, "musebridge.local:18790")
        .body(Body::empty())
        .unwrap();
    let resp = agent_app.clone().oneshot(unauth).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Login with valid credentials
    let form_body = format!("username={DEFAULT_AGENT_USERNAME}&password={pw}");
    let login_req = Request::builder()
        .method(Method::POST)
        .uri("/login")
        .header(header::HOST, "musebridge.local:18790")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(form_body))
        .unwrap();
    let login_resp = agent_app.clone().oneshot(login_req).await.unwrap();
    assert_eq!(login_resp.status(), StatusCode::SEE_OTHER);

    let set_cookie = login_resp
        .headers()
        .get(header::SET_COOKIE)
        .expect("Set-Cookie header present")
        .to_str()
        .unwrap()
        .to_string();
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Lax"));
    assert!(set_cookie.contains("Path=/"));
    assert!(
        !set_cookie.to_ascii_lowercase().contains("secure"),
        "Agent cookie MUST omit Secure flag for plain HTTP musebridge.local"
    );
    let cookie_pair = set_cookie.split(';').next().unwrap().to_string();

    // Authenticated read inside root succeeds
    let read_req = Request::builder()
        .method(Method::POST)
        .uri("/api/fs/read")
        .header(header::HOST, "musebridge.local:18790")
        .header(header::COOKIE, &cookie_pair)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"root":"demo","rel_path":"README.md"}"#))
        .unwrap();
    let read_resp = agent_app.clone().oneshot(read_req).await.unwrap();
    assert_eq!(read_resp.status(), StatusCode::OK);
    let body_bytes = read_resp.into_body().collect().await.unwrap().to_bytes();
    let json: Value = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(json["content"], "hello muse harness");

    // Path traversal rejected with 403
    let bad_read = Request::builder()
        .method(Method::POST)
        .uri("/api/fs/read")
        .header(header::HOST, "musebridge.local:18790")
        .header(header::COOKIE, &cookie_pair)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"root":"demo","rel_path":"../outside.txt"}"#))
        .unwrap();
    let bad_resp = agent_app.clone().oneshot(bad_read).await.unwrap();
    assert_eq!(bad_resp.status(), StatusCode::FORBIDDEN);

    // Rotate credentials via Admin Port: response must NOT contain the password,
    // and existing agent session cookie must be immediately invalidated.
    let rot_req = Request::builder()
        .method(Method::POST)
        .uri("/api/admin/rotate-credentials")
        .header(header::HOST, "127.0.0.1:18791")
        .body(Body::empty())
        .unwrap();
    let rot_resp = admin_app.oneshot(rot_req).await.unwrap();
    assert_eq!(rot_resp.status(), StatusCode::OK);
    let rot_bytes = rot_resp.into_body().collect().await.unwrap().to_bytes();
    let rot_json: Value = serde_json::from_slice(&rot_bytes).unwrap();
    assert!(rot_json.get("password").is_none());
    assert_eq!(rot_json["sessions_revoked"], true);

    // Old session cookie must now be rejected
    let after_rot = Request::builder()
        .uri("/api/health")
        .header(header::HOST, "musebridge.local:18790")
        .header(header::COOKIE, &cookie_pair)
        .body(Body::empty())
        .unwrap();
    let after_resp = agent_app.oneshot(after_rot).await.unwrap();
    assert_eq!(after_resp.status(), StatusCode::UNAUTHORIZED);
}
