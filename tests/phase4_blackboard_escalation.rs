use std::collections::BTreeMap;
use std::fs;
use std::process::Command;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tempfile::TempDir;
use tower::ServiceExt;

use muse_local_harness::audit::AuditLogger;
use muse_local_harness::blackboard::{compact_session, write_blackboard_file, BlackboardActor};
use muse_local_harness::config::{AppConfig, ApprovalMode, LimitsConfig};
use muse_local_harness::dns_check::check_agent_host_dns;
use muse_local_harness::error::HarnessError;
use muse_local_harness::fs_jail::FsJail;
use muse_local_harness::graphify::run_graphify_query;
use muse_local_harness::secrets::{SecretsStore, DEFAULT_AGENT_USERNAME};
use muse_local_harness::server::{admin, agent};
use muse_local_harness::state::AppState;

fn make_repo_and_state() -> (TempDir, TempDir, AppState, String) {
    let home = TempDir::new().unwrap();
    let repo = TempDir::new().unwrap();

    Command::new("git")
        .arg("init")
        .current_dir(repo.path())
        .output()
        .unwrap();
    fs::write(repo.path().join("app.txt"), "v1\n").unwrap();
    Command::new("git")
        .args(["add", "app.txt"])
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
    cfg.read_only = false;
    cfg.approval_mode = ApprovalMode::CautiousAutoApprove;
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

#[test]
fn single_writer_blackboard_and_compaction_preserve_decisions() {
    let dir = TempDir::new().unwrap();
    let mut roots = BTreeMap::new();
    roots.insert("proj".to_string(), dir.path().to_path_buf());
    let cfg = AppConfig {
        read_only: false,
        roots: roots.clone(),
        ..Default::default()
    };
    let jail = FsJail::new(roots, LimitsConfig::default());

    // Muse can write MUSE_PLAN.md and append DECISIONS.md, but NOT WORKER_NOTES.md
    write_blackboard_file(
        &jail,
        &cfg,
        BlackboardActor::Muse,
        "proj",
        "MUSE_PLAN.md",
        "# Plan\nStep 1\n",
    )
    .unwrap();
    write_blackboard_file(
        &jail,
        &cfg,
        BlackboardActor::Muse,
        "proj",
        "DECISIONS.md",
        "- Decision 1: Use Rust",
    )
    .unwrap();
    write_blackboard_file(
        &jail,
        &cfg,
        BlackboardActor::Muse,
        "proj",
        "DECISIONS.md",
        "- Decision 2: No delete tool",
    )
    .unwrap();

    let decisions = fs::read_to_string(dir.path().join(".muse-harness/DECISIONS.md")).unwrap();
    assert!(decisions.contains("Decision 1"));
    assert!(decisions.contains("Decision 2"));

    assert!(matches!(
        write_blackboard_file(
            &jail,
            &cfg,
            BlackboardActor::Muse,
            "proj",
            "WORKER_NOTES.md",
            "nope",
        ),
        Err(HarnessError::Forbidden(_))
    ));

    // Worker can write WORKER_NOTES.md and Worker section of HANDOFF.md, NOT MUSE_PLAN.md or DECISIONS.md
    write_blackboard_file(
        &jail,
        &cfg,
        BlackboardActor::Worker,
        "proj",
        "WORKER_NOTES.md",
        "Implemented step 1",
    )
    .unwrap();
    write_blackboard_file(
        &jail,
        &cfg,
        BlackboardActor::Muse,
        "proj",
        "HANDOFF.md",
        "Task A",
    )
    .unwrap();
    write_blackboard_file(
        &jail,
        &cfg,
        BlackboardActor::Worker,
        "proj",
        "HANDOFF.md",
        "Done Task A",
    )
    .unwrap();
    let handoff = fs::read_to_string(dir.path().join(".muse-harness/HANDOFF.md")).unwrap();
    assert!(handoff.contains("## Muse Tasks & Answers"));
    assert!(handoff.contains("## Worker Status & Questions"));

    assert!(matches!(
        write_blackboard_file(
            &jail,
            &cfg,
            BlackboardActor::Worker,
            "proj",
            "MUSE_PLAN.md",
            "overwrite",
        ),
        Err(HarnessError::Forbidden(_))
    ));
    assert!(matches!(
        write_blackboard_file(
            &jail,
            &cfg,
            BlackboardActor::Worker,
            "proj",
            "DECISIONS.md",
            "overwrite",
        ),
        Err(HarnessError::Forbidden(_))
    ));

    // Compaction creates SESSION_HANDOFF.md, archives HANDOFF.md + WORKER_NOTES.md, preserves DECISIONS.md
    let compact = compact_session(&jail, &cfg, "proj", "Phase 1 done").unwrap();
    assert_eq!(compact.archived_files.len(), 2);
    assert!(dir.path().join(".muse-harness/SESSION_HANDOFF.md").is_file());
    let decisions_after =
        fs::read_to_string(dir.path().join(".muse-harness/DECISIONS.md")).unwrap();
    assert!(decisions_after.contains("Decision 1"));
    assert!(decisions_after.contains("Decision 2"));
}

#[tokio::test]
async fn three_strike_circuit_breaker_freezes_task_and_generates_escalation_md() {
    let (_home, repo, state, pw) = make_repo_and_state();
    let agent_app = agent::router(state.clone());
    let admin_app = admin::router(state);

    // Log in as Muse
    let login_req = Request::builder()
        .method(Method::POST)
        .uri("/login")
        .header(header::HOST, "musebridge.local:18790")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "username={DEFAULT_AGENT_USERNAME}&password={pw}"
        )))
        .unwrap();
    let login_resp = agent_app.clone().oneshot(login_req).await.unwrap();
    let cookie = login_resp
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    // Seed MUSE_PLAN.md and DECISIONS.md
    let bb_dir = repo.path().join(".muse-harness");
    fs::create_dir_all(&bb_dir).unwrap();
    fs::write(bb_dir.join("MUSE_PLAN.md"), "# Plan\nFix failing command\n").unwrap();
    fs::write(bb_dir.join("DECISIONS.md"), "- Do not use approach X\n").unwrap();

    // Create task with a failing verification command (`cmd /c exit 1`)
    let create_req = Request::builder()
        .method(Method::POST)
        .uri("/api/tasks")
        .header(header::HOST, "musebridge.local:18790")
        .header(header::COOKIE, &cookie)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "root": "proj",
                "prompt": "Fix failing test",
                "verify_command": "exit /b 1"
            })
            .to_string(),
        ))
        .unwrap();
    let create_resp = agent_app.oneshot(create_req).await.unwrap();
    let created: Value = serde_json::from_slice(
        &create_resp.into_body().collect().await.unwrap().to_bytes(),
    )
    .unwrap();
    let task_id = created["task"]["id"].as_str().unwrap().to_string();

    // Fail 1 & 2 stay retryable (`FAILED`); Fail 3 trips `ESCALATED_3_STRIKE`
    for attempt in 1..=3 {
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("/api/admin/tasks/{task_id}/complete-manual"))
            .header(header::HOST, "127.0.0.1:18791")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"notes":"retry"}"#))
            .unwrap();
        let resp = admin_app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value = serde_json::from_slice(
            &resp.into_body().collect().await.unwrap().to_bytes(),
        )
        .unwrap();
        if attempt < 3 {
            assert_eq!(body["task"]["status"], "FAILED");
        } else {
            assert_eq!(body["task"]["status"], "ESCALATED_3_STRIKE");
        }
    }

    // 4th attempt is frozen and rejected with 403 Forbidden
    let frozen_req = Request::builder()
        .method(Method::POST)
        .uri(format!("/api/admin/tasks/{task_id}/complete-manual"))
        .header(header::HOST, "127.0.0.1:18791")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"notes":"retry 4"}"#))
        .unwrap();
    let frozen_resp = admin_app.oneshot(frozen_req).await.unwrap();
    assert_eq!(frozen_resp.status(), StatusCode::FORBIDDEN);

    let esc_file = fs::read_to_string(bb_dir.join("ESCALATION.md")).unwrap();
    assert!(esc_file.contains("TIER 3 FRONTIER ESCALATION BRIEF"));
    assert!(esc_file.contains("Fix failing test"));
    assert!(esc_file.contains("Do not use approach X"));
    assert!(esc_file.contains("Failure 3"));
}

#[tokio::test]
async fn graphify_disabled_blocks_query_and_dns_check_warns_cleanly() {
    let dir = TempDir::new().unwrap();
    let cfg = AppConfig::default();
    assert!(!cfg.graphify.enabled);
    let err = run_graphify_query(&cfg, dir.path(), "query", "foo", None, None)
        .await
        .unwrap_err();
    assert!(matches!(err, HarnessError::Forbidden(_)));

    let warn = check_agent_host_dns("unconfigured-host.invalid", 18790);
    assert!(warn.is_some());
}
