use axum::body::Body;
use axum::extract::{Form, Path, State};
use axum::http::{header, HeaderMap, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;

use crate::approval::{evaluate_policy, ApprovalAction, ApprovalStatus, PolicyVerdict};
use crate::auth::{
    build_agent_session_cookie, build_clear_session_cookie, extract_bearer_token,
    extract_session_cookie,
};
use crate::blackboard::{compact_session, write_blackboard_file, BlackboardActor};
use crate::config::ReasoningEffort;
use crate::error::HarnessError;
use crate::graphify::run_graphify_query;
use crate::runner::run_command_in_dir;
use crate::server::host_guard::require_agent_host;
use crate::state::AppState;
use crate::tasks::{compile_worker_brief, TaskRecord, TaskStatus};
use crate::tools_direct::{list_files, read_lines, search_code};
use crate::worker::spawn_api_worker;

const AGENT_HTML: &str = include_str!("../ui/agent.html");

const LOGIN_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<link rel="icon" href="data:,">
<title>Muse Local Harness - Sign In</title>
<style>
body { font-family: sans-serif; max-width: 460px; margin: 40px auto; padding: 0 16px; }
label { display: block; margin-top: 12px; font-weight: 600; }
input { width: 100%; padding: 8px; margin-top: 4px; box-sizing: border-box; }
button { margin-top: 16px; padding: 8px 16px; }
</style>
</head>
<body>
<h1>Muse Local Harness</h1>
<p>Sign in with your Muse Secure Credentials Store entry.</p>
<form method="POST" action="/login" id="login-form" data-testid="login-form">
  <label for="username">Username</label>
  <input id="username" name="username" type="text" autocomplete="username" required>
  <label for="password">Password</label>
  <input id="password" name="password" type="password" autocomplete="current-password" required>
  <button type="submit" id="login-submit" data-testid="login-submit">Sign In</button>
</form>
</body>
</html>
"#;

pub fn router(state: AppState) -> Router {
    let public_routes = Router::new()
        .route("/favicon.ico", get(|| async { StatusCode::NO_CONTENT }))
        .route("/login", get(get_login).post(post_login))
        .route("/logout", post(post_logout));

    let protected_routes = Router::new()
        .route("/", get(get_agent_home))
        .route("/api/health", get(api_health))
        .route("/api/roots", get(api_roots))
        .route("/api/fs/read", post(api_fs_read))
        .route("/api/direct/list", post(api_direct_list))
        .route("/api/direct/search", post(api_direct_search))
        .route("/api/direct/read-lines", post(api_direct_read_lines))
        .route("/api/direct/run", post(api_direct_run))
        .route("/api/direct/graphify", post(api_direct_graphify))
        .route("/api/tasks", get(api_list_tasks).post(api_create_task))
        .route("/api/tasks/{id}", get(api_get_task))
        .route("/api/blackboard/read", post(api_blackboard_read))
        .route("/api/blackboard/write", post(api_blackboard_write))
        .route("/api/blackboard/compact", post(api_blackboard_compact))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_agent_session,
        ));

    Router::new()
        .merge(public_routes)
        .merge(protected_routes)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            require_agent_host,
        ))
        .with_state(state)
}

async fn require_agent_session(
    State(state): State<AppState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let is_api = req.uri().path().starts_with("/api/");
    let token = req
        .headers()
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(extract_session_cookie);

    if let Some(ref t) = token {
        if state.sessions.validate(t).is_some() {
            return next.run(req).await;
        }
    }

    if is_api {
        let bearer_ok = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(extract_bearer_token)
            .is_some_and(|tok| {
                state
                    .secrets
                    .read()
                    .expect("secrets rwlock poisoned")
                    .verify_connector_bearer_token(tok)
            });

        if bearer_ok {
            return next.run(req).await;
        }
    }

    let raw_auth = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    let auth_scheme = raw_auth
        .and_then(|s| s.split_whitespace().next())
        .map(|s| s.to_string());
    let bearer_len = raw_auth
        .and_then(extract_bearer_token)
        .map(|t| t.len());

    state.audit.log(
        "agent_auth_required",
        "agent",
        "anonymous",
        "denied",
        json!({
            "path": req.uri().path(),
            "has_authorization": raw_auth.is_some(),
            "auth_scheme": auth_scheme,
            "bearer_len": bearer_len,
        }),
    );

    if is_api {
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "authentication required", "status": 401 })),
        )
            .into_response()
    } else {
        Redirect::to("/login").into_response()
    }
}

async fn get_login() -> Html<&'static str> {
    Html(LOGIN_HTML)
}

#[derive(Deserialize)]
struct LoginForm {
    username: String,
    password: String,
}

async fn post_login(State(state): State<AppState>, Form(form): Form<LoginForm>) -> Response {
    let valid = {
        let secrets = state.secrets.read().expect("secrets rwlock poisoned");
        secrets.verify_agent_credentials(&form.username, &form.password)
    };

    if valid {
        let token = state.sessions.create_session(&form.username);
        state.audit.log(
            "agent_login",
            "agent",
            &form.username,
            "ok",
            json!({ "method": "form_password" }),
        );
        let mut headers = HeaderMap::new();
        headers.insert(
            header::SET_COOKIE,
            build_agent_session_cookie(&token)
                .parse()
                .expect("valid cookie header"),
        );
        (headers, Redirect::to("/")).into_response()
    } else {
        state.audit.log(
            "agent_login",
            "agent",
            &form.username,
            "failed",
            json!({ "reason": "invalid_credentials" }),
        );
        (
            StatusCode::UNAUTHORIZED,
            Html(
                "<!DOCTYPE html><html lang=\"en\"><body><h1>Sign In Failed</h1>\
                 <p id=\"login-error\" data-testid=\"login-error\">Invalid username or password.</p>\
                 <a href=\"/login\">Try again</a></body></html>",
            ),
        )
            .into_response()
    }
}

async fn post_logout(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(token) = headers
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(extract_session_cookie)
    {
        state.sessions.revoke(&token);
    }
    state
        .audit
        .log("agent_logout", "agent", "muse-agent", "ok", json!({}));
    let mut out_headers = HeaderMap::new();
    out_headers.insert(
        header::SET_COOKIE,
        build_clear_session_cookie()
            .parse()
            .expect("valid clear cookie"),
    );
    (out_headers, Redirect::to("/login")).into_response()
}

async fn get_agent_home() -> Html<&'static str> {
    Html(AGENT_HTML)
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    surface: &'static str,
    execution_mode: &'static str,
    read_only: bool,
    graphify_enabled: bool,
    roots: Vec<String>,
}

async fn api_health(State(state): State<AppState>) -> Json<HealthResponse> {
    let cfg = state.config_snapshot();
    Json(HealthResponse {
        status: "ok",
        surface: "agent",
        execution_mode: state.execution_mode(),
        read_only: cfg.read_only,
        graphify_enabled: cfg.graphify.enabled,
        roots: cfg.roots.keys().cloned().collect(),
    })
}

async fn api_roots(State(state): State<AppState>) -> Json<serde_json::Value> {
    let jail = state.fs_jail();
    Json(json!({ "roots": jail.root_names() }))
}

#[derive(Deserialize)]
struct FsReadRequest {
    root: String,
    rel_path: String,
}

async fn api_fs_read(
    State(state): State<AppState>,
    Json(req): Json<FsReadRequest>,
) -> Result<Json<serde_json::Value>, HarnessError> {
    let jail = state.fs_jail();
    let bytes = jail.read_file_bounded(&req.root, &req.rel_path)?;
    let content = String::from_utf8_lossy(&bytes).into_owned();
    state.audit.log(
        "fs_read",
        "agent",
        "muse-agent",
        "ok",
        json!({ "root": req.root, "rel_path": req.rel_path, "bytes": bytes.len() }),
    );
    Ok(Json(json!({
        "root": req.root,
        "rel_path": req.rel_path,
        "bytes": bytes.len(),
        "content": content,
    })))
}

#[derive(Deserialize)]
struct DirectListRequest {
    root: String,
    #[serde(default = "default_dot")]
    rel_path: String,
}

fn default_dot() -> String {
    ".".to_string()
}

async fn api_direct_list(
    State(state): State<AppState>,
    Json(req): Json<DirectListRequest>,
) -> Result<Json<serde_json::Value>, HarnessError> {
    let cfg = state.config_snapshot();
    let jail = state.fs_jail();
    let res = list_files(&jail, &req.root, &req.rel_path, cfg.limits.max_list_entries)?;
    state.audit.log(
        "direct_list",
        "agent",
        "muse-agent",
        "ok",
        json!({ "root": req.root, "count": res.entries.len(), "truncated": res.truncated }),
    );
    Ok(Json(json!(res)))
}

#[derive(Deserialize)]
struct DirectSearchRequest {
    root: String,
    pattern: String,
    glob: Option<String>,
}

async fn api_direct_search(
    State(state): State<AppState>,
    Json(req): Json<DirectSearchRequest>,
) -> Result<Json<serde_json::Value>, HarnessError> {
    let jail = state.fs_jail();
    let res = search_code(&jail, &req.root, &req.pattern, req.glob.as_deref(), 200)?;
    state.audit.log(
        "direct_search",
        "agent",
        "muse-agent",
        "ok",
        json!({ "root": req.root, "matches": res.matches.len(), "truncated": res.truncated }),
    );
    Ok(Json(json!(res)))
}

#[derive(Deserialize)]
struct DirectReadLinesRequest {
    root: String,
    rel_path: String,
    start_line: usize,
    end_line: usize,
}

async fn api_direct_read_lines(
    State(state): State<AppState>,
    Json(req): Json<DirectReadLinesRequest>,
) -> Result<Json<serde_json::Value>, HarnessError> {
    let jail = state.fs_jail();
    let res = read_lines(
        &jail,
        &req.root,
        &req.rel_path,
        req.start_line,
        req.end_line,
    )?;
    state.audit.log(
        "direct_read_lines",
        "agent",
        "muse-agent",
        "ok",
        json!({
            "root": req.root,
            "rel_path": req.rel_path,
            "start": req.start_line,
            "end": req.end_line
        }),
    );
    Ok(Json(json!(res)))
}

#[derive(Deserialize)]
struct DirectRunRequest {
    root: String,
    command: String,
}

async fn api_direct_run(
    State(state): State<AppState>,
    Json(req): Json<DirectRunRequest>,
) -> Result<Json<serde_json::Value>, HarnessError> {
    let cfg = state.config_snapshot();
    let jail = state.fs_jail();
    let repo_dir = jail.canonical_root(&req.root)?;

    let action = ApprovalAction::RunCommand {
        root: req.root.clone(),
        command: req.command.clone(),
    };
    state.gate_action(action, None).await?;

    let output = run_command_in_dir(
        &repo_dir,
        &req.command,
        cfg.command_timeout_secs,
        cfg.limits.max_output_tail_lines,
        Some(&state.active_job),
    )
    .await?;

    state.audit.log(
        "direct_run",
        "agent",
        "muse-agent",
        if output.succeeded() { "ok" } else { "failed" },
        json!({
            "root": req.root,
            "command": req.command,
            "exit_code": output.exit_code,
            "timed_out": output.timed_out,
            "killed": output.killed
        }),
    );

    Ok(Json(json!({
        "exit_code": output.exit_code,
        "timed_out": output.timed_out,
        "killed": output.killed,
        "output": output.combined_tail(),
    })))
}

#[derive(Deserialize)]
struct GraphifyQueryRequest {
    root: String,
    mode: String,
    query: String,
    target: Option<String>,
}

async fn api_direct_graphify(
    State(state): State<AppState>,
    Json(req): Json<GraphifyQueryRequest>,
) -> Result<Json<serde_json::Value>, HarnessError> {
    let cfg = state.config_snapshot();
    let jail = state.fs_jail();
    let repo_dir = jail.canonical_root(&req.root)?;
    let out = run_graphify_query(
        &cfg,
        &repo_dir,
        &req.mode,
        &req.query,
        req.target.as_deref(),
        Some(&state.active_job),
    )
    .await?;

    state.audit.log(
        "direct_graphify",
        "agent",
        "muse-agent",
        if out.succeeded() { "ok" } else { "failed" },
        json!({ "root": req.root, "mode": req.mode }),
    );

    Ok(Json(json!({
        "exit_code": out.exit_code,
        "output": out.combined_tail(),
    })))
}

#[derive(Deserialize)]
struct CreateTaskRequest {
    root: String,
    prompt: String,
    verify_command: Option<String>,
    reasoning_effort: Option<ReasoningEffort>,
    max_cost_usd: Option<f64>,
    max_turns: Option<u32>,
}

async fn api_create_task(
    State(state): State<AppState>,
    Json(req): Json<CreateTaskRequest>,
) -> Result<Json<serde_json::Value>, HarnessError> {
    if req.prompt.trim().is_empty() {
        return Err(HarnessError::BadRequest(
            "task prompt must not be empty".to_string(),
        ));
    }
    let cfg = state.config_snapshot();
    let jail = state.fs_jail();
    let repo_dir = jail.canonical_root(&req.root)?;

    let task_id = uuid::Uuid::new_v4().to_string();
    let mode = state.execution_mode().to_string();
    let effort = req.reasoning_effort.unwrap_or(cfg.worker.reasoning_effort);
    let max_cost = req.max_cost_usd.unwrap_or(cfg.worker.max_cost_usd);
    let max_turns = req.max_turns.unwrap_or(cfg.worker.max_turns);

    let action = ApprovalAction::LaunchWorker {
        task_id: task_id.clone(),
        root: req.root.clone(),
        prompt: req.prompt.clone(),
        mode: mode.clone(),
    };

    let verdict = evaluate_policy(&cfg, &action, Some(max_cost));
    let mut pending_approval_id = None;
    let initial_status = match verdict {
        PolicyVerdict::HardBlock(reason) => {
            return Err(HarnessError::Forbidden(reason));
        }
        PolicyVerdict::RequireHumanApproval(reason) => {
            let (item, notify) = state.approvals.enqueue(action, reason);
            pending_approval_id = Some(item.id.clone());

            // Spawn background waiter that transitions the task when approved/rejected
            let state_bg = state.clone();
            let task_id_bg = task_id.clone();
            let item_id_bg = item.id.clone();
            tokio::spawn(async move {
                loop {
                    if let Some(curr) = state_bg.approvals.get(&item_id_bg) {
                        match curr.status {
                            ApprovalStatus::Approved => {
                                if let Some(t) = state_bg.tasks.get(&task_id_bg) {
                                    if t.mode == "API_WORKER" {
                                        let _ = state_bg.tasks.update(&task_id_bg, |rec| {
                                            rec.status = TaskStatus::Running;
                                            rec.pending_approval_id = None;
                                        });
                                        spawn_api_worker(state_bg.clone(), task_id_bg.clone());
                                    } else {
                                        let cfg_bg = state_bg.config_snapshot();
                                        let jail_bg = state_bg.fs_jail();
                                        if let Ok(rdir) = jail_bg.canonical_root(&t.root) {
                                            let brief = compile_worker_brief(
                                                &t.id,
                                                &t.root,
                                                &rdir,
                                                &cfg_bg.blackboard_dir,
                                                &t.prompt,
                                                t.verify_command.as_deref(),
                                                cfg_bg.graphify.enabled,
                                            );
                                            let _ = state_bg.tasks.update(&task_id_bg, |rec| {
                                                rec.status = TaskStatus::WaitingManualHandoff;
                                                rec.worker_brief_md = Some(brief);
                                                rec.pending_approval_id = None;
                                            });
                                        }
                                    }
                                }
                                break;
                            }
                            ApprovalStatus::Rejected => {
                                let note = curr
                                    .decision_note
                                    .unwrap_or_else(|| "Rejected by human admin".to_string());
                                let _ = state_bg.tasks.update(&task_id_bg, |rec| {
                                    rec.status = TaskStatus::Failed;
                                    rec.summary = Some(format!("Approval rejected: {note}"));
                                    rec.pending_approval_id = None;
                                });
                                break;
                            }
                            ApprovalStatus::Pending => {}
                        }
                    }
                    notify.notified().await;
                }
            });

            TaskStatus::WaitingApproval
        }
        PolicyVerdict::AutoApprove => {
            if mode == "MANUAL_HANDOFF" {
                TaskStatus::WaitingManualHandoff
            } else {
                TaskStatus::Running
            }
        }
    };

    let brief = if initial_status == TaskStatus::WaitingManualHandoff {
        let b = compile_worker_brief(
            &task_id,
            &req.root,
            &repo_dir,
            &cfg.blackboard_dir,
            &req.prompt,
            req.verify_command.as_deref(),
            cfg.graphify.enabled,
        );
        if !cfg.read_only {
            let rel = format!("{}/WORKER_BRIEF.md", cfg.blackboard_dir);
            let _ = jail.atomic_write(&req.root, &rel, b.as_bytes(), cfg.read_only);
        }
        Some(b)
    } else {
        None
    };

    let now = Utc::now();
    let record = TaskRecord {
        id: task_id.clone(),
        root: req.root.clone(),
        prompt: req.prompt.clone(),
        verify_command: req.verify_command,
        reasoning_effort: effort,
        max_turns,
        max_cost_usd: max_cost,
        mode: mode.clone(),
        status: initial_status,
        pending_approval_id,
        worker_brief_md: brief,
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
        file_patch_counts: HashMap::new(),
        escalation_path: None,
        escalation_content: None,
        created_at: now,
        updated_at: now,
    };

    state.tasks.insert(record.clone());
    if record.status == TaskStatus::Running && record.mode == "API_WORKER" {
        spawn_api_worker(state.clone(), task_id.clone());
    }
    state.audit.log(
        "task_created",
        "agent",
        "muse-agent",
        "ok",
        json!({ "task_id": task_id, "root": req.root, "mode": mode, "status": record.status }),
    );

    Ok(Json(json!({ "task": record })))
}

async fn api_list_tasks(State(state): State<AppState>) -> Json<serde_json::Value> {
    Json(json!({ "tasks": state.tasks.list() }))
}

async fn api_get_task(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, HarnessError> {
    let task = state
        .tasks
        .get(&id)
        .ok_or_else(|| HarnessError::NotFound(format!("task '{id}' not found")))?;
    Ok(Json(json!({ "task": task })))
}

#[derive(Deserialize)]
struct BlackboardReadRequest {
    root: String,
    file: String,
}

async fn api_blackboard_read(
    State(state): State<AppState>,
    Json(req): Json<BlackboardReadRequest>,
) -> Result<Json<serde_json::Value>, HarnessError> {
    let cfg = state.config_snapshot();
    let jail = state.fs_jail();
    let rel = format!("{}/{}", cfg.blackboard_dir, req.file);
    let content = match jail.read_file_bounded(&req.root, &rel) {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(HarnessError::NotFound(_)) => String::new(),
        Err(e) => return Err(e),
    };
    Ok(Json(json!({ "file": req.file, "content": content })))
}

#[derive(Deserialize)]
struct BlackboardWriteRequest {
    root: String,
    file: String,
    content: String,
}

async fn api_blackboard_write(
    State(state): State<AppState>,
    Json(req): Json<BlackboardWriteRequest>,
) -> Result<Json<serde_json::Value>, HarnessError> {
    let cfg = state.config_snapshot();
    let jail = state.fs_jail();
    let msg = write_blackboard_file(
        &jail,
        &cfg,
        BlackboardActor::Muse,
        &req.root,
        &req.file,
        &req.content,
    )?;
    state.audit.log(
        "blackboard_write",
        "agent",
        "muse-agent",
        "ok",
        json!({ "root": req.root, "file": req.file }),
    );
    Ok(Json(json!({ "status": "ok", "message": msg })))
}

#[derive(Deserialize)]
struct BlackboardCompactRequest {
    root: String,
    summary: String,
}

async fn api_blackboard_compact(
    State(state): State<AppState>,
    Json(req): Json<BlackboardCompactRequest>,
) -> Result<Json<serde_json::Value>, HarnessError> {
    let cfg = state.config_snapshot();
    let jail = state.fs_jail();
    let result = compact_session(&jail, &cfg, &req.root, &req.summary)?;
    state.audit.log(
        "blackboard_compacted",
        "agent",
        "muse-agent",
        "ok",
        json!({
            "root": req.root,
            "session_handoff": result.session_handoff_path,
            "archived_count": result.archived_files.len(),
        }),
    );
    Ok(Json(json!(result)))
}
