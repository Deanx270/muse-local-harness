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

fn setup_external_state(
    read_only: bool,
    approval_mode: ApprovalMode,
) -> (TempDir, TempDir, TempDir, AppState, String) {
    let home = TempDir::new().unwrap();
    let repo = TempDir::new().unwrap();
    let ext = TempDir::new().unwrap();

    fs::write(ext.path().join("notes.txt"), "line1\nline2\nline3\n").unwrap();
    fs::write(ext.path().join("sprite.png"), [0x89u8, b'P', b'N', b'G', 0x0d, 0x0a]).unwrap();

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
    (home, repo, ext, state, bearer)
}

#[tokio::test]
async fn external_access_hard_blocks_harness_home_even_when_always_allowed() {
    let (home, _repo, _ext, state, bearer) =
        setup_external_state(false, ApprovalMode::CautiousAutoApprove);
    {
        let mut cfg = state.config.write().unwrap();
        cfg.allow_external_reads_always = true;
    }

    let agent_app = agent::router(state);
    let secrets_path = home.path().join("secrets.json").to_string_lossy().to_string();

    let req = Request::builder()
        .method(Method::POST)
        .uri("/api/direct/external/read")
        .header(header::HOST, "musebridge.local:18790")
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({ "path": secrets_path }).to_string()))
        .unwrap();
    let resp = agent_app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn external_async_approval_once_always_folder_and_always_external_scopes() {
    let (_home, _repo, ext, state, bearer) =
        setup_external_state(false, ApprovalMode::CautiousAutoApprove);
    let ext2 = TempDir::new().unwrap();
    fs::write(ext2.path().join("other.txt"), "hello from ext2\n").unwrap();

    let agent_app = agent::router(state.clone());
    let admin_app = admin::router(state.clone());

    let ext_dir_str = ext.path().to_string_lossy().to_string();
    let notes_str = ext.path().join("notes.txt").to_string_lossy().to_string();

    // 1. First call with async_approval=true returns 202 WAITING_APPROVAL
    let req1 = Request::builder()
        .method(Method::POST)
        .uri("/api/direct/external/list")
        .header(header::HOST, "musebridge.local:18790")
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "path": ext_dir_str, "reason": "check reference assets", "async_approval": true })
                .to_string(),
        ))
        .unwrap();
    let resp1 = agent_app.clone().oneshot(req1).await.unwrap();
    assert_eq!(resp1.status(), StatusCode::ACCEPTED);
    let j1: Value = serde_json::from_slice(&resp1.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(j1["status"], "WAITING_APPROVAL");
    let aid1 = j1["approval_id"].as_str().unwrap().to_string();

    // 2. Human clicks "Approve Once" -> allows redeeming approval_id once, keeps allow_external_reads_always=false
    let decide1 = Request::builder()
        .method(Method::POST)
        .uri(format!("/api/admin/approvals/{aid1}/decide"))
        .header(header::HOST, "127.0.0.1:18791")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"approved":true,"scope":"once"}"#))
        .unwrap();
    assert_eq!(
        admin_app.clone().oneshot(decide1).await.unwrap().status(),
        StatusCode::OK
    );
    assert!(!state.config_snapshot().allow_external_reads_always);
    assert!(state.config_snapshot().external_read_roots.is_empty());

    let retry1 = Request::builder()
        .method(Method::POST)
        .uri("/api/direct/external/list")
        .header(header::HOST, "musebridge.local:18790")
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "path": ext_dir_str, "approval_id": aid1 }).to_string(),
        ))
        .unwrap();
    let retry_resp1 = agent_app.clone().oneshot(retry1).await.unwrap();
    assert_eq!(retry_resp1.status(), StatusCode::OK);
    let list_j: Value =
        serde_json::from_slice(&retry_resp1.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert!(list_j["entries"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e == "sprite.png"));

    // 3. Reusing the same one-time approval_id is rejected
    let replay = Request::builder()
        .method(Method::POST)
        .uri("/api/direct/external/list")
        .header(header::HOST, "musebridge.local:18790")
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "path": ext_dir_str, "approval_id": aid1 }).to_string(),
        ))
        .unwrap();
    assert_eq!(
        agent_app.clone().oneshot(replay).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    // 4. "Always Approve This Folder" persists ext folder to external_read_roots
    let req2 = Request::builder()
        .method(Method::POST)
        .uri("/api/direct/external/read")
        .header(header::HOST, "musebridge.local:18790")
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "path": notes_str, "start_line": 1, "end_line": 2, "async_approval": true })
                .to_string(),
        ))
        .unwrap();
    let resp2 = agent_app.clone().oneshot(req2).await.unwrap();
    assert_eq!(resp2.status(), StatusCode::ACCEPTED);
    let j2: Value = serde_json::from_slice(&resp2.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let aid2 = j2["approval_id"].as_str().unwrap().to_string();

    let decide2 = Request::builder()
        .method(Method::POST)
        .uri(format!("/api/admin/approvals/{aid2}/decide"))
        .header(header::HOST, "127.0.0.1:18791")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"approved":true,"scope":"always_folder"}"#))
        .unwrap();
    assert_eq!(
        admin_app.clone().oneshot(decide2).await.unwrap().status(),
        StatusCode::OK
    );
    assert_eq!(state.config_snapshot().external_read_roots.len(), 1);

    // Now reading notes.txt WITHOUT approval_id succeeds immediately
    let read_now = Request::builder()
        .method(Method::POST)
        .uri("/api/direct/external/read")
        .header(header::HOST, "musebridge.local:18790")
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "path": notes_str, "start_line": 2, "end_line": 3 }).to_string(),
        ))
        .unwrap();
    let read_resp = agent_app.clone().oneshot(read_now).await.unwrap();
    assert_eq!(read_resp.status(), StatusCode::OK);
    let read_j: Value =
        serde_json::from_slice(&read_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(read_j["content"], "2: line2\n3: line3");

    // 5. Other folder (ext2) still requires approval until "always_external" is granted
    let other_str = ext2.path().join("other.txt").to_string_lossy().to_string();
    let req3 = Request::builder()
        .method(Method::POST)
        .uri("/api/direct/external/read")
        .header(header::HOST, "musebridge.local:18790")
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "path": other_str, "async_approval": true }).to_string(),
        ))
        .unwrap();
    let resp3 = agent_app.clone().oneshot(req3).await.unwrap();
    assert_eq!(resp3.status(), StatusCode::ACCEPTED);
    let j3: Value = serde_json::from_slice(&resp3.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let aid3 = j3["approval_id"].as_str().unwrap().to_string();

    let decide3 = Request::builder()
        .method(Method::POST)
        .uri(format!("/api/admin/approvals/{aid3}/decide"))
        .header(header::HOST, "127.0.0.1:18791")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"approved":true,"scope":"always_external"}"#))
        .unwrap();
    assert_eq!(
        admin_app.oneshot(decide3).await.unwrap().status(),
        StatusCode::OK
    );
    assert!(state.config_snapshot().allow_external_reads_always);

    let read_ext2 = Request::builder()
        .method(Method::POST)
        .uri("/api/direct/external/read")
        .header(header::HOST, "musebridge.local:18790")
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({ "path": other_str }).to_string()))
        .unwrap();
    assert_eq!(
        agent_app.oneshot(read_ext2).await.unwrap().status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn external_copy_copies_binary_into_project_and_respects_read_only() {
    let (_home, repo, ext, state, bearer) =
        setup_external_state(true, ApprovalMode::CautiousAutoApprove);
    {
        let mut cfg = state.config.write().unwrap();
        cfg.allow_external_reads_always = true;
    }

    let agent_app = agent::router(state.clone());
    let sprite_src = ext.path().join("sprite.png").to_string_lossy().to_string();

    // Blocked when read_only == true
    let blocked = Request::builder()
        .method(Method::POST)
        .uri("/api/direct/external/copy")
        .header(header::HOST, "musebridge.local:18790")
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "source_path": sprite_src,
                "dest_root": "proj",
                "dest_rel_path": "assets/sprite.png"
            })
            .to_string(),
        ))
        .unwrap();
    assert_eq!(
        agent_app.clone().oneshot(blocked).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    // Enable writes -> binary copy succeeds atomically
    state.config.write().unwrap().read_only = false;

    let ok_req = Request::builder()
        .method(Method::POST)
        .uri("/api/direct/external/copy")
        .header(header::HOST, "musebridge.local:18790")
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "source_path": sprite_src,
                "dest_root": "proj",
                "dest_rel_path": "assets/sprite.png"
            })
            .to_string(),
        ))
        .unwrap();
    let ok_resp = agent_app.oneshot(ok_req).await.unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);
    let copied = fs::read(repo.path().join("assets/sprite.png")).unwrap();
    assert_eq!(copied, vec![0x89u8, b'P', b'N', b'G', 0x0d, 0x0a]);
}
