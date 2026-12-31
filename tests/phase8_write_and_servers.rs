use std::fs;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tempfile::TempDir;
use tower::ServiceExt;

use muse_local_harness::audit::AuditLogger;
use muse_local_harness::config::{AppConfig, ApprovalMode};
use muse_local_harness::secrets::SecretsStore;
use muse_local_harness::server::{admin, agent};
use muse_local_harness::state::AppState;

fn setup_state(read_only: bool, mode: ApprovalMode) -> (TempDir, TempDir, AppState, String) {
    let home = TempDir::new().unwrap();
    let repo = TempDir::new().unwrap();

    let (mut cfg, cfg_path, _) = AppConfig::load_or_create(home.path()).unwrap();
    cfg.roots.insert("proj".to_string(), repo.path().to_path_buf());
    cfg.read_only = read_only;
    cfg.approval_mode = mode;
    cfg.save(&cfg_path).unwrap();

    let (secrets, secrets_path, initial_creds) = SecretsStore::load_or_create(home.path()).unwrap();
    let bearer = initial_creds.unwrap().connector_token.unwrap();
    let audit = AuditLogger::new(home.path(), secrets.redactable_secrets()).unwrap();
    let state = AppState::new(
        home.path().to_path_buf(),
        cfg_path,
        secrets_path,
        cfg,
        secrets,
        audit,
    );
    (home, repo, state, bearer)
}

#[tokio::test]
async fn write_file_creates_new_js_file_and_enforces_read_only_and_strict_approval() {
    let (_home, repo, state, bearer) = setup_state(true, ApprovalMode::Strict);
    let agent_app = agent::router(state.clone());
    let admin_app = admin::router(state.clone());

    // 1. Blocked when read_only == true
    let blocked_req = Request::builder()
        .method(Method::POST)
        .uri("/api/direct/write_file")
        .header(header::HOST, "musebridge.local:18790")
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "root": "proj",
                "rel_path": "scripts/nana.js",
                "content": "export const NANA_HP = 600;\r\n"
            })
            .to_string(),
        ))
        .unwrap();
    assert_eq!(
        agent_app.clone().oneshot(blocked_req).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    // 2. Unlock writes (still in Strict mode) + async_approval -> 202 WAITING_APPROVAL
    state.config.write().unwrap().read_only = false;
    let async_req = Request::builder()
        .method(Method::POST)
        .uri("/api/direct/write_file")
        .header(header::HOST, "musebridge.local:18790")
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "root": "proj",
                "rel_path": "scripts/nana.js",
                "content": "export const NANA_HP = 600;\r\n",
                "async_approval": true
            })
            .to_string(),
        ))
        .unwrap();
    let async_resp = agent_app.clone().oneshot(async_req).await.unwrap();
    assert_eq!(async_resp.status(), StatusCode::ACCEPTED);
    let async_j: Value =
        serde_json::from_slice(&async_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let aid = async_j["approval_id"].as_str().unwrap().to_string();

    // Approve in Admin
    let decide_req = Request::builder()
        .method(Method::POST)
        .uri(format!("/api/admin/approvals/{aid}/decide"))
        .header(header::HOST, "127.0.0.1:18791")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"approved":true}"#))
        .unwrap();
    assert_eq!(
        admin_app.oneshot(decide_req).await.unwrap().status(),
        StatusCode::OK
    );

    // Redeem approval_id -> writes scripts/nana.js atomically
    let retry_req = Request::builder()
        .method(Method::POST)
        .uri("/api/direct/write_file")
        .header(header::HOST, "musebridge.local:18790")
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "root": "proj",
                "rel_path": "scripts/nana.js",
                "content": "export const NANA_HP = 600;\r\n",
                "approval_id": aid
            })
            .to_string(),
        ))
        .unwrap();
    let retry_resp = agent_app.clone().oneshot(retry_req).await.unwrap();
    assert_eq!(retry_resp.status(), StatusCode::OK);
    let retry_j: Value =
        serde_json::from_slice(&retry_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(retry_j["created"], true);
    assert_eq!(
        fs::read_to_string(repo.path().join("scripts/nana.js")).unwrap(),
        "export const NANA_HP = 600;\r\n"
    );

    // 3. Natural markdown files inside the repo are allowed once writable (blackboard lockouts archived)
    let md_req = Request::builder()
        .method(Method::POST)
        .uri("/api/direct/write_file")
        .header(header::HOST, "musebridge.local:18790")
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "root": "proj",
                "rel_path": "PROGRESS.md",
                "content": "## 2026-12-31\n- Added scripts/nana.js\n",
                "async_approval": true
            })
            .to_string(),
        ))
        .unwrap();
    assert_eq!(
        agent_app.oneshot(md_req).await.unwrap().status(),
        StatusCode::ACCEPTED
    );
}

#[tokio::test]
async fn managed_background_server_start_logs_list_stop_and_admin_kill() {
    let (_home, _repo, state, bearer) = setup_state(false, ApprovalMode::Turbo);
    let agent_app = agent::router(state.clone());
    let admin_app = admin::router(state);

    let cmd = "powershell -NoProfile -Command \"Write-Output 'SERVER_READY_MARKER'; Start-Sleep -Seconds 30\"";

    // 1. Start managed background server
    let start_req = Request::builder()
        .method(Method::POST)
        .uri("/api/direct/server/start")
        .header(header::HOST, "musebridge.local:18790")
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "root": "proj",
                "command": cmd,
                "label": "test-ps"
            })
            .to_string(),
        ))
        .unwrap();
    let start_resp = agent_app.clone().oneshot(start_req).await.unwrap();
    assert_eq!(start_resp.status(), StatusCode::OK);
    let start_j: Value =
        serde_json::from_slice(&start_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let sid = start_j["server_id"].as_str().unwrap().to_string();
    assert_eq!(start_j["running"], true);

    // Poll logs briefly until SERVER_READY_MARKER appears
    let mut found_marker = false;
    for _ in 0..20 {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        let logs_req = Request::builder()
            .method(Method::POST)
            .uri("/api/direct/server/logs")
            .header(header::HOST, "musebridge.local:18790")
            .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({ "server_id": sid, "tail": 50 }).to_string()))
            .unwrap();
        let logs_resp = agent_app.clone().oneshot(logs_req).await.unwrap();
        assert_eq!(logs_resp.status(), StatusCode::OK);
        let logs_j: Value =
            serde_json::from_slice(&logs_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
        if logs_j["lines"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l.as_str().unwrap_or("").contains("SERVER_READY_MARKER"))
        {
            found_marker = true;
            break;
        }
    }
    assert!(found_marker, "expected SERVER_READY_MARKER in server logs");

    // 2. Stop server via /api/direct/server/stop
    let stop_req = Request::builder()
        .method(Method::POST)
        .uri("/api/direct/server/stop")
        .header(header::HOST, "musebridge.local:18790")
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({ "server_id": sid }).to_string()))
        .unwrap();
    let stop_resp = agent_app.clone().oneshot(stop_req).await.unwrap();
    assert_eq!(stop_resp.status(), StatusCode::OK);
    let stop_j: Value =
        serde_json::from_slice(&stop_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(stop_j["running"], false);

    // 3. Start another server and verify POST /api/admin/kill stops it
    let start2 = Request::builder()
        .method(Method::POST)
        .uri("/api/direct/server/start")
        .header(header::HOST, "musebridge.local:18790")
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "root": "proj", "command": cmd, "label": "kill-test" }).to_string(),
        ))
        .unwrap();
    assert_eq!(
        agent_app.clone().oneshot(start2).await.unwrap().status(),
        StatusCode::OK
    );

    let kill_req = Request::builder()
        .method(Method::POST)
        .uri("/api/admin/kill")
        .header(header::HOST, "127.0.0.1:18791")
        .body(Body::empty())
        .unwrap();
    let kill_resp = admin_app.oneshot(kill_req).await.unwrap();
    assert_eq!(kill_resp.status(), StatusCode::OK);
    let kill_j: Value =
        serde_json::from_slice(&kill_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(kill_j["stopped_servers"], 1);

    let list_req = Request::builder()
        .method(Method::GET)
        .uri("/api/direct/server/list")
        .header(header::HOST, "musebridge.local:18790")
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .body(Body::empty())
        .unwrap();
    let list_resp = agent_app.oneshot(list_req).await.unwrap();
    let list_j: Value =
        serde_json::from_slice(&list_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert!(list_j["servers"]
        .as_array()
        .unwrap()
        .iter()
        .all(|s| s["running"] == false));
}
