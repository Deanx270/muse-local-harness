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
use muse_local_harness::secrets::SecretsStore;
use muse_local_harness::server::{admin, agent};
use muse_local_harness::state::AppState;

fn setup_state(read_only: bool, approval_mode: ApprovalMode) -> (TempDir, TempDir, AppState, String) {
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
    let (_home, _repo, state, bearer) = setup_state(true, ApprovalMode::CautiousAutoApprove);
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
    assert_eq!(
        agent_app.clone().oneshot(sr_req).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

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
    assert_eq!(
        agent_app.oneshot(rl_req).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn direct_patch_strict_approval_and_rejection_work_atomically() {
    let (home, repo, state, bearer) = setup_state(false, ApprovalMode::Strict);
    let agent_app = agent::router(state.clone());
    let admin_app = admin::router(state.clone());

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

    let approve_req = Request::builder()
        .method(Method::POST)
        .uri(format!("/api/admin/approvals/{aid}/decide"))
        .header(header::HOST, "127.0.0.1:18791")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"approved":true}"#))
        .unwrap();
    assert_eq!(
        admin_app.clone().oneshot(approve_req).await.unwrap().status(),
        StatusCode::OK
    );

    let sr_resp = agent_handle.await.unwrap();
    assert_eq!(sr_resp.status(), StatusCode::OK);
    assert!(fs::read_to_string(repo.path().join("app.rs"))
        .unwrap()
        .contains("let x = 2;"));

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
        if let Some(item) = state.approvals.list().into_iter().find(|i| i.id != aid) {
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
    assert_eq!(
        admin_app.oneshot(reject_req).await.unwrap().status(),
        StatusCode::OK
    );

    assert_eq!(rl_handle.await.unwrap().status(), StatusCode::FORBIDDEN);
    assert!(!fs::read_to_string(repo.path().join("app.rs"))
        .unwrap()
        .contains("999"));
    assert!(fs::read_to_string(home.path().join("audit.log"))
        .unwrap()
        .contains("direct_search_replace"));
}

#[tokio::test]
async fn stuck_loop_detection_dismiss_and_handoff_flow() {
    let (_home, repo, state, bearer) = setup_state(false, ApprovalMode::Turbo);
    let agent_app = agent::router(state.clone());
    let admin_app = admin::router(state.clone());

    // 1. 3 consecutive patches without passing verification -> stuck_detected: true
    for idx in 1..=3 {
        let old = format!("let x = {idx};");
        let new = format!("let x = {};", idx + 1);
        let resp = agent_app
            .clone()
            .oneshot(
                Request::builder()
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
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value =
            serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(body["stuck_detected"], idx == 3);
    }

    // 2. Dismiss via Admin ("Continue trying") clears stuck_roots
    let dismiss = admin_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/admin/stuck/proj/dismiss")
                .header(header::HOST, "127.0.0.1:18791")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dismiss.status(), StatusCode::OK);
    assert!(state.tasks.stuck_roots().is_empty());

    // 3. 3 consecutive failing commands trigger stuck_detected & populate Admin runs table
    for attempt in 1..=3 {
        let resp = agent_app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/direct/run")
                    .header(header::HOST, "musebridge.local:18790")
                    .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "root": "proj",
                            "command": "exit /b 1"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value =
            serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(body["stuck_detected"], attempt == 3);
    }

    let runs_resp = admin_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/admin/runs?limit=10")
                .header(header::HOST, "127.0.0.1:18791")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let runs_j: Value =
        serde_json::from_slice(&runs_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(runs_j["runs"].as_array().unwrap().len(), 3);

    // 4. Admin creates HANDOFF.md containing recent failures & working tree diff
    let ho_resp = admin_app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/admin/handoff")
                .header(header::HOST, "127.0.0.1:18791")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "root": "proj",
                        "goal": "Fix x value in app.rs",
                        "write_to_file": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ho_resp.status(), StatusCode::OK);
    let md = fs::read_to_string(repo.path().join("HANDOFF.md")).unwrap();
    assert!(md.contains("Fix x value in app.rs"));
    assert!(md.contains("exit /b 1"));
    assert!(md.contains("let x = 4;"));
}
