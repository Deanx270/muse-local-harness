use std::fs;
use std::process::Command;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tower::ServiceExt;

use muse_local_harness::audit::AuditLogger;
use muse_local_harness::config::{AppConfig, ApprovalMode};
use muse_local_harness::secrets::SecretsStore;
use muse_local_harness::server::{admin, agent};
use muse_local_harness::state::AppState;

fn setup_state(
    read_only: bool,
    approval_mode: ApprovalMode,
    api_base_url: Option<String>,
) -> (TempDir, TempDir, AppState, String) {
    let home = TempDir::new().unwrap();
    let repo = TempDir::new().unwrap();

    Command::new("git")
        .arg("init")
        .current_dir(repo.path())
        .output()
        .unwrap();
    fs::write(
        repo.path().join("app.rs"),
        "fn main() {\n    let x = 1;\n    println!(\"{x}\");\n}\n",
    )
    .unwrap();
    Command::new("git")
        .args(["add", "app.rs"])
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
    cfg.read_only = read_only;
    cfg.approval_mode = approval_mode;
    if let Some(url) = api_base_url {
        cfg.worker.base_url = url;
        cfg.worker.allow_no_key_local = true;
    }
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
async fn direct_patch_endpoints_reject_when_read_only() {
    let (_home, _repo, state, bearer) = setup_state(true, ApprovalMode::CautiousAutoApprove, None);
    let agent_app = agent::router(state);

    let sr_req = Request::builder()
        .method(Method::POST)
        .uri("/api/direct/search_replace")
        .header(header::HOST, "musebridge.local:18790")
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "root": "proj",
                "rel_path": "app.rs",
                "old_block": "let x = 1;",
                "new_block": "let x = 2;"
            })
            .to_string(),
        ))
        .unwrap();
    let sr_resp = agent_app.clone().oneshot(sr_req).await.unwrap();
    assert_eq!(sr_resp.status(), StatusCode::FORBIDDEN);

    let rl_req = Request::builder()
        .method(Method::POST)
        .uri("/api/direct/replace_lines")
        .header(header::HOST, "musebridge.local:18790")
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "root": "proj",
                "rel_path": "app.rs",
                "start_line": 2,
                "end_line": 2,
                "new_content": "    let x = 2;"
            })
            .to_string(),
        ))
        .unwrap();
    let rl_resp = agent_app.oneshot(rl_req).await.unwrap();
    assert_eq!(rl_resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn direct_patch_strict_approval_and_rejection_work_atomically() {
    let (home, repo, state, bearer) = setup_state(false, ApprovalMode::Strict, None);
    let agent_app = agent::router(state.clone());
    let admin_app = admin::router(state.clone());

    // 1. search_replace pauses in Strict mode until Admin approves unified diff
    let agent_handle = tokio::spawn({
        let app = agent_app.clone();
        let tok = bearer.clone();
        async move {
            let req = Request::builder()
                .method(Method::POST)
                .uri("/api/direct/search_replace")
                .header(header::HOST, "musebridge.local:18790")
                .header(header::AUTHORIZATION, format!("Bearer {tok}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "root": "proj",
                        "rel_path": "app.rs",
                        "old_block": "let x = 1;",
                        "new_block": "let x = 2;"
                    })
                    .to_string(),
                ))
                .unwrap();
            app.oneshot(req).await.unwrap()
        }
    });

    // Wait for pending FilePatch approval to appear
    let mut approval_id = None;
    for _ in 0..40 {
        let pending = state.approvals.list();
        if let Some(item) = pending.first() {
            approval_id = Some(item.id.clone());
            let json_item = serde_json::to_value(item).unwrap();
            assert_eq!(json_item["action"]["kind"], "file_patch");
            assert!(json_item["action"]["unified_diff"]
                .as_str()
                .unwrap()
                .contains("+    let x = 2;"));
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    let aid = approval_id.expect("expected pending FilePatch approval");

    // Admin approves
    let approve_req = Request::builder()
        .method(Method::POST)
        .uri(format!("/api/admin/approvals/{aid}/decide"))
        .header(header::HOST, "127.0.0.1:18791")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"approved":true}"#))
        .unwrap();
    let approve_resp = admin_app.clone().oneshot(approve_req).await.unwrap();
    assert_eq!(approve_resp.status(), StatusCode::OK);

    let sr_resp = agent_handle.await.unwrap();
    assert_eq!(sr_resp.status(), StatusCode::OK);
    let content_after = fs::read_to_string(repo.path().join("app.rs")).unwrap();
    assert!(content_after.contains("let x = 2;"));

    // 2. replace_lines rejected by Admin leaves file untouched
    let rl_handle = tokio::spawn({
        let app = agent_app;
        let tok = bearer;
        async move {
            let req = Request::builder()
                .method(Method::POST)
                .uri("/api/direct/replace_lines")
                .header(header::HOST, "musebridge.local:18790")
                .header(header::AUTHORIZATION, format!("Bearer {tok}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "root": "proj",
                        "rel_path": "app.rs",
                        "start_line": 2,
                        "end_line": 2,
                        "new_content": "    let x = 999;"
                    })
                    .to_string(),
                ))
                .unwrap();
            app.oneshot(req).await.unwrap()
        }
    });

    let mut reject_id = None;
    for _ in 0..40 {
        if let Some(item) = state
            .approvals
            .list()
            .into_iter()
            .find(|i| i.id != aid)
        {
            reject_id = Some(item.id);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    let rid = reject_id.expect("expected second pending FilePatch approval");

    let reject_req = Request::builder()
        .method(Method::POST)
        .uri(format!("/api/admin/approvals/{rid}/decide"))
        .header(header::HOST, "127.0.0.1:18791")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"approved":false,"note":"no 999"}"#))
        .unwrap();
    let reject_resp = admin_app.oneshot(reject_req).await.unwrap();
    assert_eq!(reject_resp.status(), StatusCode::OK);

    let rl_resp = rl_handle.await.unwrap();
    assert_eq!(rl_resp.status(), StatusCode::FORBIDDEN);
    let final_file = fs::read_to_string(repo.path().join("app.rs")).unwrap();
    assert!(!final_file.contains("999"));
    assert!(fs::read_to_string(home.path().join("audit.log"))
        .unwrap()
        .contains("direct_search_replace"));
}

#[tokio::test]
async fn tier1_to_tier2_manual_and_tier3_escalation_flow() {
    // Part A: Tier 1 3-patch strike -> Tier 2 Manual Handoff ORCHESTRATOR_BRIEF.md
    let (_home, repo, state, bearer) = setup_state(false, ApprovalMode::CautiousAutoApprove, None);
    let agent_app = agent::router(state.clone());

    for idx in 1..=3 {
        let old = format!("let x = {idx};");
        let new = format!("let x = {};", idx + 1);
        let req = Request::builder()
            .method(Method::POST)
            .uri("/api/direct/search_replace")
            .header(header::HOST, "musebridge.local:18790")
            .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "root": "proj",
                    "rel_path": "app.rs",
                    "old_block": old,
                    "new_block": new,
                })
                .to_string(),
            ))
            .unwrap();
        let resp = agent_app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value = serde_json::from_slice(
            &resp.into_body().collect().await.unwrap().to_bytes(),
        )
        .unwrap();
        if idx < 3 {
            assert_eq!(body["escalation_recommended"], false);
        } else {
            assert_eq!(body["escalation_recommended"], true);
        }
    }

    let esc_req = Request::builder()
        .method(Method::POST)
        .uri("/api/tasks/escalate")
        .header(header::HOST, "musebridge.local:18790")
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "root": "proj",
                "prompt": "Fix x value in app.rs",
                "blocker_summary": "3 patches failed to pass",
                "verify_command": "exit /b 1"
            })
            .to_string(),
        ))
        .unwrap();
    let esc_resp = agent_app.oneshot(esc_req).await.unwrap();
    assert_eq!(esc_resp.status(), StatusCode::OK);
    let esc_json: Value = serde_json::from_slice(
        &esc_resp.into_body().collect().await.unwrap().to_bytes(),
    )
    .unwrap();
    assert_eq!(esc_json["task"]["tier"], 2);
    assert_eq!(esc_json["task"]["status"], "WAITING_MANUAL_HANDOFF");
    assert!(repo
        .path()
        .join(".muse-harness/ORCHESTRATOR_BRIEF.md")
        .is_file());

    // Part B: Tier 2 DeepSeek (Mode B) failing to resolve blocker escalates to Tier 3 ESCALATED_3_STRIKE
    let mock_app = Router::new().route(
        "/v1/chat/completions",
        post(|| async {
            Json(json!({
                "usage": { "prompt_tokens": 50, "completion_tokens": 10 },
                "choices": [{
                    "message": {
                        "role": "assistant",
                        "content": "Attempted recovery diagnosis."
                    }
                }]
            }))
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, mock_app).await.unwrap();
    });

    let (_home2, repo2, state2, bearer2) = setup_state(
        false,
        ApprovalMode::CautiousAutoApprove,
        Some(format!("http://{addr}/v1")),
    );
    let agent_app2 = agent::router(state2.clone());

    let esc2_req = Request::builder()
        .method(Method::POST)
        .uri("/api/tasks/escalate")
        .header(header::HOST, "musebridge.local:18790")
        .header(header::AUTHORIZATION, format!("Bearer {bearer2}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "root": "proj",
                "prompt": "Unblock failing verification",
                "blocker_summary": "Still failing after 3 strikes",
                "verify_command": "exit /b 1"
            })
            .to_string(),
        ))
        .unwrap();
    let esc2_resp = agent_app2.oneshot(esc2_req).await.unwrap();
    assert_eq!(esc2_resp.status(), StatusCode::OK);
    let esc2_json: Value = serde_json::from_slice(
        &esc2_resp.into_body().collect().await.unwrap().to_bytes(),
    )
    .unwrap();
    let tid = esc2_json["task"]["id"].as_str().unwrap().to_string();

    // Poll briefly for background Tier 2 worker to run and escalate to Tier 3
    let mut final_status = None;
    for _ in 0..50 {
        if let Some(t) = state2.tasks.get(&tid) {
            if t.status == muse_local_harness::tasks::TaskStatus::Escalated3Strike {
                final_status = Some(t);
                break;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
    }
    let escalated = final_status.expect("expected Tier 3 ESCALATED_3_STRIKE");
    assert_eq!(escalated.tier, 3);
    assert!(repo2.path().join(".muse-harness/ESCALATION.md").is_file());
}
