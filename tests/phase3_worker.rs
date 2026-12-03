use std::fs;
use std::process::Command;
use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::routing::post;
use axum::{Json, Router};
use chrono::Utc;
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::net::TcpListener;

use muse_local_harness::audit::AuditLogger;
use muse_local_harness::config::{AppConfig, ApprovalMode, ReasoningEffort};
use muse_local_harness::secrets::SecretsStore;
use muse_local_harness::state::AppState;
use muse_local_harness::tasks::{TaskRecord, TaskStatus};
use muse_local_harness::worker::run_api_worker;

#[derive(Clone)]
struct MockState {
    calls: Arc<Mutex<Vec<Value>>>,
    scenario: MockScenario,
}

#[derive(Clone, Copy)]
enum MockScenario {
    EditAndComplete,
    AskClarification,
    ExceedCostCap,
}

async fn mock_chat_completions(
    State(ms): State<MockState>,
    Json(body): Json<Value>,
) -> Json<Value> {
    let turn_idx = {
        let mut guard = ms.calls.lock().unwrap();
        guard.push(body);
        guard.len()
    };

    match ms.scenario {
        MockScenario::EditAndComplete => match turn_idx {
            1 => Json(json!({
                "usage": {
                    "prompt_tokens": 200,
                    "prompt_cache_hit_tokens": 100,
                    "prompt_cache_miss_tokens": 100,
                    "completion_tokens": 30
                },
                "choices": [{
                    "message": {
                        "role": "assistant",
                        "content": null,
                        "reasoning_content": "Let me inspect main.rs first before patching.",
                        "tool_calls": [{
                            "id": "call_1",
                            "type": "function",
                            "function": {
                                "name": "read_file",
                                "arguments": "{\"path\":\"main.rs\",\"start_line\":1,\"end_line\":20}"
                            }
                        }]
                    }
                }]
            })),
            2 => Json(json!({
                "usage": {
                    "prompt_tokens": 300,
                    "prompt_cache_hit_tokens": 250,
                    "prompt_cache_miss_tokens": 50,
                    "completion_tokens": 40
                },
                "choices": [{
                    "message": {
                        "role": "assistant",
                        "content": null,
                        "reasoning_content": "Let me inspect main.rs first before patching.",
                        "tool_calls": [{
                            "id": "call_2",
                            "type": "function",
                            "function": {
                                "name": "search_replace",
                                "arguments": "{\"path\":\"main.rs\",\"old_block\":\"val = 1\",\"new_block\":\"val = 2\"}"
                            }
                        }]
                    }
                }]
            })),
            _ => Json(json!({
                "usage": {
                    "prompt_tokens": 350,
                    "prompt_cache_hit_tokens": 300,
                    "prompt_cache_miss_tokens": 50,
                    "completion_tokens": 20
                },
                "choices": [{
                    "message": {
                        "role": "assistant",
                        "content": "Updated val to 2 in main.rs."
                    }
                }]
            })),
        },
        MockScenario::AskClarification => Json(json!({
            "usage": { "prompt_tokens": 100, "completion_tokens": 20 },
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [{
                        "id": "call_c",
                        "type": "function",
                        "function": {
                            "name": "ask_clarification",
                            "arguments": "{\"question\":\"Should val be 2 or 3?\"}"
                        }
                    }]
                }
            }]
        })),
        MockScenario::ExceedCostCap => Json(json!({
            "usage": {
                "prompt_tokens": 5_000_000,
                "prompt_cache_hit_tokens": 0,
                "prompt_cache_miss_tokens": 5_000_000,
                "completion_tokens": 1_000_000
            },
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [{
                        "id": "call_loop",
                        "type": "function",
                        "function": {
                            "name": "list_files",
                            "arguments": "{\"path\":\".\"}"
                        }
                    }]
                }
            }]
        })),
    }
}

async fn start_mock_server(scenario: MockScenario) -> (String, Arc<Mutex<Vec<Value>>>) {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let ms = MockState {
        calls: calls.clone(),
        scenario,
    };
    let app = Router::new()
        .route("/v1/chat/completions", post(mock_chat_completions))
        .with_state(ms);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}/v1"), calls)
}

fn setup_worker_state(
    base_url: String,
    effort: ReasoningEffort,
    max_cost: f64,
) -> (TempDir, TempDir, AppState, String) {
    let home = TempDir::new().unwrap();
    let repo = TempDir::new().unwrap();

    Command::new("git")
        .arg("init")
        .current_dir(repo.path())
        .output()
        .unwrap();
    fs::write(repo.path().join("main.rs"), "fn main() { let val = 1; }\n").unwrap();
    Command::new("git")
        .args(["add", "main.rs"])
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
    cfg.worker.base_url = base_url;
    cfg.worker.model = "deepseek-flash".to_string();
    cfg.worker.reasoning_effort = effort;
    cfg.worker.max_cost_usd = max_cost;
    cfg.save(&cfg_path).unwrap();

    let (mut secrets, secrets_path, _) = SecretsStore::load_or_create(home.path()).unwrap();
    secrets.worker_api_key = Some("sk-mock-key-1234567890".to_string());
    secrets.save(&secrets_path).unwrap();

    let audit = AuditLogger::new(home.path(), secrets.redactable_secrets()).unwrap();
    let state = AppState::new(
        home.path().to_path_buf(),
        cfg_path,
        secrets_path,
        cfg,
        secrets,
        audit,
    );

    let task_id = "task-1".to_string();
    let now = Utc::now();
    state.tasks.insert(TaskRecord {
        id: task_id.clone(),
        root: "proj".to_string(),
        prompt: "Change val to 2".to_string(),
        verify_command: Some("echo verify_passed".to_string()),
        reasoning_effort: effort,
        max_turns: 10,
        max_cost_usd: max_cost,
        mode: "API_WORKER".to_string(),
        tier: 2,
        status: TaskStatus::Running,
        pending_approval_id: None,
        worker_brief_md: None,
        orchestrator_brief_md: None,
        human_notes: None,
        summary: None,
        git_diff: None,
        verify_output: None,
        clarification_question: None,
        cost_usd: 0.0,
        turns_used: 0,
        prompt_tokens: 0,
        cache_hit_tokens: 0,
        cache_miss_tokens: 0,
        completion_tokens: 0,
        consecutive_failures: 0,
        last_failed_command: None,
        recent_failures: Vec::new(),
        file_patch_counts: Default::default(),
        escalation_path: None,
        escalation_content: None,
        created_at: now,
        updated_at: now,
    });

    (home, repo, state, task_id)
}

#[tokio::test]
async fn worker_loop_executes_tools_captures_diff_and_sends_thinking() {
    let (base_url, calls) = start_mock_server(MockScenario::EditAndComplete).await;
    let (_home, _repo, state, task_id) =
        setup_worker_state(base_url, ReasoningEffort::High, 0.25);

    run_api_worker(state.clone(), task_id.clone()).await;

    let task = state.tasks.get(&task_id).unwrap();
    assert_eq!(task.status, TaskStatus::Completed);
    assert_eq!(task.turns_used, 3);
    assert!(task.git_diff.as_deref().unwrap().contains("let val = 2"));
    assert!(task
        .verify_output
        .as_deref()
        .unwrap()
        .contains("verify_passed"));
    assert!(task.cost_usd > 0.0);

    let recorded = calls.lock().unwrap();
    assert_eq!(recorded.len(), 3);
    assert_eq!(recorded[0]["thinking"]["type"], "enabled");
    assert_eq!(recorded[0]["reasoning_effort"], "high");
    // Ensure sampling parameters don't conflict with thinking mode defaults
    assert!(recorded[0].get("top_p").is_none());
    assert!(recorded[0].get("temperature").is_none());
    // Ensure reasoning_content is preserved in assistant history on subsequent tool sub-turns
    assert_eq!(
        recorded[1]["messages"][2]["reasoning_content"],
        "Let me inspect main.rs first before patching."
    );
    // Static prefix check: system prompt & tool list remain identical across turns
    assert_eq!(recorded[0]["messages"][0], recorded[1]["messages"][0]);
    assert_eq!(recorded[0]["tools"], recorded[1]["tools"]);
    // Graphify disabled -> query_graphify not registered
    let tool_names: Vec<&str> = recorded[0]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["function"]["name"].as_str().unwrap())
        .collect();
    assert!(!tool_names.contains(&"query_graphify"));
}

#[tokio::test]
async fn worker_loop_halts_on_ask_clarification_and_none_disables_thinking() {
    let (base_url, calls) = start_mock_server(MockScenario::AskClarification).await;
    let (_home, _repo, state, task_id) =
        setup_worker_state(base_url, ReasoningEffort::None, 0.25);

    run_api_worker(state.clone(), task_id.clone()).await;

    let task = state.tasks.get(&task_id).unwrap();
    assert_eq!(task.status, TaskStatus::NeedsClarification);
    assert_eq!(
        task.clarification_question.as_deref(),
        Some("Should val be 2 or 3?")
    );

    let recorded = calls.lock().unwrap();
    assert_eq!(recorded[0]["thinking"]["type"], "disabled");
    assert_eq!(recorded[0]["reasoning_effort"], "none");
}

#[tokio::test]
async fn worker_loop_hard_stops_on_cost_cap() {
    let (base_url, calls) = start_mock_server(MockScenario::ExceedCostCap).await;
    let (_home, _repo, state, task_id) =
        setup_worker_state(base_url, ReasoningEffort::Low, 0.05);

    run_api_worker(state.clone(), task_id.clone()).await;

    let task = state.tasks.get(&task_id).unwrap();
    assert_eq!(task.status, TaskStatus::Failed);
    assert!(task.summary.as_deref().unwrap().contains("max_cost_usd"));
    assert_eq!(calls.lock().unwrap().len(), 1);
}
