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

    Command::new("git")
        .arg("init")
        .current_dir(repo.path())
        .output()
        .unwrap();
    fs::write(
        repo.path().join("lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
    )
    .unwrap();
    Command::new("git")
        .args(["add", "lib.rs"])
        .current_dir(repo.path())
        .output()
        .unwrap();
    Command::new("git")
        .args([
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "commit",
            "-m",
            "init",
        ])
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
async fn direct_mode_progress_log_and_handoff_end_to_end() {
    let (_home, repo, state, pw) = setup_phase2_state(ApprovalMode::CautiousAutoApprove, false);
    let agent_app = agent::router(state.clone());
    let admin_app = admin::router(state);
    let cookie = login_agent(&agent_app, &pw).await;

    // 1. Embedded Agent UI stays plain-HTTP safe (no Secure-Context-only APIs)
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

    // 2. Direct Mode: list & search
    let list_req = Request::builder()
        .method(Method::POST)
        .uri("/api/direct/list")
        .header(header::HOST, "musebridge.local:18790")
        .header(header::COOKIE, &cookie)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"root":"proj","rel_path":"."}"#))
        .unwrap();
    assert_eq!(
        agent_app.clone().oneshot(list_req).await.unwrap().status(),
        StatusCode::OK
    );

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

    // 3. Per-project progress log defaults to "ask" and updates via /api/project/progress
    let health1 = agent_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/health")
                .header(header::HOST, "musebridge.local:18790")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let h1_j: Value =
        serde_json::from_slice(&health1.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(h1_j["project_progress_logs"]["proj"]["mode"], "ask");
    assert!(h1_j.get("execution_mode").is_none());
    assert!(h1_j.get("graphify_enabled").is_none());

    let set_prog = agent_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/project/progress")
                .header(header::HOST, "musebridge.local:18790")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "root": "proj", "mode": "enabled", "filename": "CHANGELOG_MUSE.md" })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(set_prog.status(), StatusCode::OK);

    let health2 = agent_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/health")
                .header(header::HOST, "musebridge.local:18790")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let h2_j: Value =
        serde_json::from_slice(&health2.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(h2_j["project_progress_logs"]["proj"]["mode"], "enabled");
    assert_eq!(
        h2_j["project_progress_logs"]["proj"]["filename"],
        "CHANGELOG_MUSE.md"
    );

    // 4. Generate on-demand HANDOFF.md
    fs::write(
        repo.path().join("lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 { a + b + 1 }\n",
    )
    .unwrap();
    let ho_resp = agent_app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/handoff")
                .header(header::HOST, "musebridge.local:18790")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "root": "proj", "goal": "Finish +1 offset", "write_to_file": true })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ho_resp.status(), StatusCode::OK);
    assert!(repo.path().join("HANDOFF.md").is_file());
    let ho_text = fs::read_to_string(repo.path().join("HANDOFF.md")).unwrap();
    assert!(ho_text.contains("Finish +1 offset"));
    assert!(ho_text.contains("a + b + 1"));

    // 5. Admin logo assets & connector-brief endpoint return 200
    for asset in [
        "/assets/logo-muse-light.png",
        "/assets/logo-muse-dark.png",
        "/assets/logo-rust-dark.png",
        "/api/admin/connector-brief",
    ] {
        let resp = admin_app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(asset)
                    .header(header::HOST, "127.0.0.1:18791")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "expected 200 for {asset}");
    }
}

#[tokio::test]
async fn admin_surface_stays_isolated_and_removed_routes_are_gone() {
    let (_home, _repo, state, pw) = setup_phase2_state(ApprovalMode::Strict, false);
    let agent_app = agent::router(state.clone());
    let admin_app = admin::router(state);
    let cookie = login_agent(&agent_app, &pw).await;

    for uri in ["/api/admin/status", "/api/tasks", "/api/blackboard/read", "/api/direct/graphify"] {
        let probe = Request::builder()
            .uri(uri)
            .header(header::HOST, "musebridge.local:18790")
            .header(header::COOKIE, &cookie)
            .body(Body::empty())
            .unwrap();
        let resp = agent_app.clone().oneshot(probe).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "expected 404 for {uri}");
    }

    let worker_key_resp = admin_app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/admin/secrets/worker-key")
                .header(header::HOST, "127.0.0.1:18791")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"api_key":"sk-removed"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(worker_key_resp.status(), StatusCode::NOT_FOUND);
}
