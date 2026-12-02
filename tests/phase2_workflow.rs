use std::fs;
use std::process::Command;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tempfile::TempDir;
use tower::ServiceExt;

use muse_local_harness::audit::AuditLogger;
use muse_local_harness::config::{AppConfig, ApprovalMode};
use muse_local_harness::secrets::{SecretsStore, DEFAULT_AGENT_USERNAME};
use muse_local_harness::server::{admin, agent};
use muse_local_harness::state::AppState;

fn setup_phase2_state(approval_mode: ApprovalMode, read_only: bool) -> (TempDir, TempDir, AppState, String) {
    let home = TempDir::new().unwrap();
    let repo = TempDir::new().unwrap();

    // Initialize a real Git repo so `git diff` capture works cleanly
    Command::new("git")
        .arg("init")
        .current_dir(repo.path())
        .output()
        .unwrap();
    fs::write(repo.path().join("lib.rs"), "pub fn add(a: i32, b: i32) -> i32 { a + b }\n").unwrap();
    Command::new("git")
        .args(["add", "lib.rs"])
        .current_dir(repo.path())
        .output()
        .unwrap();
    Command::new("git")
        .args(["-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "-m", "init"])
        .current_dir(repo.path())
        .output()
        .unwrap();

    let (mut cfg, cfg_path, _) = AppConfig::load_or_create(home.path()).unwrap();
    cfg.roots
        .insert("proj".to_string(), repo.path().to_path_buf());
    cfg.approval_mode = approval_mode;
    cfg.read_only = read_only;
    cfg.save(&cfg_path).unwrap();

    let (secrets, secrets_path, initial_creds) = SecretsStore::load_or_create(home.path()).unwrap();
    let audit = AuditLogger::new(home.path(), secrets.redactable_secrets()).unwrap();
    let state = AppState::new(
        home.path().to_path_buf(),
        cfg_path,
        secrets_path,
        cfg,
        secrets,
        audit,
    );
    (home, repo, state, initial_creds.unwrap().password.unwrap())
}

async fn login_agent(app: &axum::Router, pw: &str) -> String {
    let form_body = format!("username={DEFAULT_AGENT_USERNAME}&password={pw}");
    let req = Request::builder()
        .method(Method::POST)
        .uri("/login")
        .header(header::HOST, "musebridge.local:18790")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(form_body))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    resp.headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string()
}

#[tokio::test]
async fn direct_mode_and_manual_handoff_end_to_end() {
    let (_home, repo, state, pw) = setup_phase2_state(ApprovalMode::CautiousAutoApprove, false);
    let agent_app = agent::router(state.clone());
    let admin_app = admin::router(state);
    let cookie = login_agent(&agent_app, &pw).await;

    // 1. Embedded Agent UI must NOT contain Secure-Context-only APIs
    let ui_req = Request::builder()
        .uri("/")
        .header(header::HOST, "musebridge.local:18790")
        .header(header::COOKIE, &cookie)
        .body(Body::empty())
        .unwrap();
    let ui_resp = agent_app.clone().oneshot(ui_req).await.unwrap();
    assert_eq!(ui_resp.status(), StatusCode::OK);
    let ui_html = String::from_utf8(
        ui_resp.into_body().collect().await.unwrap().to_bytes().to_vec(),
    )
    .unwrap();
    assert!(!ui_html.contains("navigator.clipboard"));
    assert!(!ui_html.contains("crypto.subtle"));

    // 2. Direct Mode: list, search, read-lines
    let list_req = Request::builder()
        .method(Method::POST)
        .uri("/api/direct/list")
        .header(header::HOST, "musebridge.local:18790")
        .header(header::COOKIE, &cookie)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"root":"proj","rel_path":"."}"#))
        .unwrap();
    let list_resp = agent_app.clone().oneshot(list_req).await.unwrap();
    assert_eq!(list_resp.status(), StatusCode::OK);

    let search_req = Request::builder()
        .method(Method::POST)
        .uri("/api/direct/search")
        .header(header::HOST, "musebridge.local:18790")
        .header(header::COOKIE, &cookie)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"root":"proj","pattern":"pub fn add","glob":"*.rs"}"#))
        .unwrap();
    let search_resp = agent_app.clone().oneshot(search_req).await.unwrap();
    let search_json: Value = serde_json::from_slice(
        &search_resp.into_body().collect().await.unwrap().to_bytes(),
    )
    .unwrap();
    assert_eq!(search_json["matches"].as_array().unwrap().len(), 1);

    // 3. Delegate task in MANUAL_HANDOFF mode
    let create_req = Request::builder()
        .method(Method::POST)
        .uri("/api/tasks")
        .header(header::HOST, "musebridge.local:18790")
        .header(header::COOKIE, &cookie)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "root": "proj",
                "prompt": "Update add() to add +1 offset",
                "verify_command": "echo verified_ok"
            })
            .to_string(),
        ))
        .unwrap();
    let create_resp = agent_app.clone().oneshot(create_req).await.unwrap();
    assert_eq!(create_resp.status(), StatusCode::OK);
    let created: Value = serde_json::from_slice(
        &create_resp.into_body().collect().await.unwrap().to_bytes(),
    )
    .unwrap();
    assert_eq!(created["task"]["status"], "WAITING_MANUAL_HANDOFF");
    assert_eq!(created["task"]["mode"], "MANUAL_HANDOFF");
    let task_id = created["task"]["id"].as_str().unwrap().to_string();

    // Simulate human editing the file externally
    fs::write(
        repo.path().join("lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 { a + b + 1 }\n",
    )
    .unwrap();

    // 4. Admin completes manual handoff -> runs verification & captures git diff
    let complete_req = Request::builder()
        .method(Method::POST)
        .uri(format!("/api/admin/tasks/{task_id}/complete-manual"))
        .header(header::HOST, "127.0.0.1:18791")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"notes":"Done in external editor"}"#))
        .unwrap();
    let complete_resp = admin_app.oneshot(complete_req).await.unwrap();
    assert_eq!(complete_resp.status(), StatusCode::OK);
    let completed: Value = serde_json::from_slice(
        &complete_resp.into_body().collect().await.unwrap().to_bytes(),
    )
    .unwrap();
    assert_eq!(completed["task"]["status"], "COMPLETED");
    let diff = completed["task"]["git_diff"].as_str().unwrap();
    assert!(diff.contains("a + b + 1"));
    assert!(completed["task"]["verify_output"]
        .as_str()
        .unwrap()
        .contains("verified_ok"));
}

#[tokio::test]
async fn strict_mode_queues_approval_and_admin_isolation_holds() {
    let (_home, _repo, state, pw) = setup_phase2_state(ApprovalMode::Strict, false);
    let agent_app = agent::router(state.clone());
    let admin_app = admin::router(state);
    let cookie = login_agent(&agent_app, &pw).await;

    // Agent Port must NOT serve Admin settings endpoints
    let probe = Request::builder()
        .uri("/api/admin/status")
        .header(header::HOST, "musebridge.local:18790")
        .header(header::COOKIE, &cookie)
        .body(Body::empty())
        .unwrap();
    let probe_resp = agent_app.clone().oneshot(probe).await.unwrap();
    assert_eq!(probe_resp.status(), StatusCode::NOT_FOUND);

    // Submitting a task in Strict mode queues a pending approval
    let create_req = Request::builder()
        .method(Method::POST)
        .uri("/api/tasks")
        .header(header::HOST, "musebridge.local:18790")
        .header(header::COOKIE, &cookie)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "root": "proj", "prompt": "Test strict approval" }).to_string(),
        ))
        .unwrap();
    let create_resp = agent_app.oneshot(create_req).await.unwrap();
    let created: Value = serde_json::from_slice(
        &create_resp.into_body().collect().await.unwrap().to_bytes(),
    )
    .unwrap();
    assert_eq!(created["task"]["status"], "WAITING_APPROVAL");
    let approval_id = created["task"]["pending_approval_id"].as_str().unwrap();

    // Admin approves
    let decide_req = Request::builder()
        .method(Method::POST)
        .uri(format!("/api/admin/approvals/{approval_id}/decide"))
        .header(header::HOST, "127.0.0.1:18791")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"approved":true,"note":"lgtm"}"#))
        .unwrap();
    let decide_resp = admin_app.clone().oneshot(decide_req).await.unwrap();
    assert_eq!(decide_resp.status(), StatusCode::OK);

    // Worker API key stored via Admin is masked and never returned in plaintext
    let key_req = Request::builder()
        .method(Method::POST)
        .uri("/api/admin/secrets/worker-key")
        .header(header::HOST, "127.0.0.1:18791")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"api_key":"sk-test-secret-1234567890"}"#))
        .unwrap();
    let key_resp = admin_app.clone().oneshot(key_req).await.unwrap();
    assert_eq!(key_resp.status(), StatusCode::OK);
    let key_bytes = key_resp.into_body().collect().await.unwrap().to_bytes();
    let key_str = String::from_utf8(key_bytes.to_vec()).unwrap();
    assert!(!key_str.contains("sk-test-secret-1234567890"));
    assert!(key_str.contains("sk-t...7890"));
}
