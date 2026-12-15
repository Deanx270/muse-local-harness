use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Form, Path, State};
use axum::http::{header, HeaderMap, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;

use crate::approval::{
    build_unified_diff, evaluate_policy, ApprovalAction, ApprovalStatus, PolicyVerdict,
};
use crate::auth::{
    build_agent_session_cookie, build_clear_session_cookie, extract_bearer_token,
    extract_session_cookie,
};
use crate::blackboard::{compact_session, write_blackboard_file, BlackboardActor};
use crate::config::{ApprovalMode, ReasoningEffort};
use crate::error::HarnessError;
use crate::fs_jail::{display_clean_path, resolve_external_read_path};
use crate::graphify::run_graphify_query;
use crate::runner::{capture_git_diff, run_command_in_dir};
use crate::server::host_guard::require_agent_host;
use crate::state::AppState;
use crate::tasks::{
    compile_orchestrator_brief, compile_worker_brief, TaskRecord, TaskStatus,
};
use crate::tools_direct::{
    base64_decode, base64_encode, guess_mime_type, list_files, read_lines, search_code,
};
use crate::worker::spawn_api_worker;
use crate::worker::tools::{
    apply_replace_lines, apply_unique_search_replace, reject_blackboard_bypass,
};

const AGENT_HTML: &str = include_str!("../ui/agent.html");
const APP_LOGO_PNG: &[u8] = include_bytes!("../../assets/logo.png");

async fn serve_logo() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "image/png"),
            (header::CACHE_CONTROL, "public, max-age=3600"),
        ],
        APP_LOGO_PNG,
    )
}

const LOGIN_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<link rel="icon" type="image/png" href="/assets/logo.png">
<title>Muse Local Harness - Sign In</title>
<style>
body { font-family: sans-serif; max-width: 460px; margin: 40px auto; padding: 0 16px; }
label { display: block; margin-top: 12px; font-weight: 600; }
input { width: 100%; padding: 8px; margin-top: 4px; box-sizing: border-box; }
button { margin-top: 16px; padding: 8px 16px; }
</style>
</head>
<body>
<h1 style="display:flex; align-items:center; gap:10px;"><img src="/assets/logo.png" alt="Muse Local Harness" width="36" height="36" style="border-radius:8px;"> Muse Local Harness</h1>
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
        .route("/favicon.ico", get(serve_logo))
        .route("/assets/logo.png", get(serve_logo))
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
        .route("/api/direct/search_replace", post(api_direct_search_replace))
        .route("/api/direct/replace_lines", post(api_direct_replace_lines))
        .route("/api/direct/write_file", post(api_direct_write_file))
        .route("/api/direct/run", post(api_direct_run))
        .route("/api/direct/server/start", post(api_direct_server_start))
        .route(
            "/api/direct/server/list",
            get(api_direct_server_list).post(api_direct_server_list),
        )
        .route("/api/direct/server/logs", post(api_direct_server_logs))
        .route("/api/direct/server/stop", post(api_direct_server_stop))
        .route("/api/direct/graphify", post(api_direct_graphify))
        .route("/api/direct/external/list", post(api_direct_external_list))
        .route("/api/direct/external/read", post(api_direct_external_read))
        .route("/api/direct/external/download", post(api_direct_external_download))
        .route("/api/direct/external/copy", post(api_direct_external_copy))
        .route(
            "/api/direct/upload",
            post(api_direct_upload).layer(DefaultBodyLimit::max(16 * 1024 * 1024)),
        )
        .route("/api/tasks", get(api_list_tasks).post(api_create_task))
        .route("/api/tasks/escalate", post(api_escalate_task))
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
    approval_mode: ApprovalMode,
    graphify_enabled: bool,
    allow_external_reads_always: bool,
    external_read_roots_count: usize,
    roots: Vec<String>,
}

async fn api_health(State(state): State<AppState>) -> Json<HealthResponse> {
    let cfg = state.config_snapshot();
    Json(HealthResponse {
        status: "ok",
        surface: "agent",
        execution_mode: state.execution_mode(),
        read_only: cfg.read_only,
        approval_mode: cfg.approval_mode,
        graphify_enabled: cfg.graphify.enabled,
        allow_external_reads_always: cfg.allow_external_reads_always,
        external_read_roots_count: cfg.external_read_roots.len(),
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
struct DirectSearchReplaceRequest {
    root: String,
    #[serde(alias = "path")]
    rel_path: String,
    old_block: String,
    new_block: String,
    task_id: Option<String>,
}

async fn api_direct_search_replace(
    State(state): State<AppState>,
    Json(req): Json<DirectSearchReplaceRequest>,
) -> Result<Json<serde_json::Value>, HarnessError> {
    let cfg = state.config_snapshot();
    if cfg.read_only {
        return Err(HarnessError::ReadOnly);
    }
    reject_blackboard_bypass(&cfg.blackboard_dir, &req.rel_path)?;

    let jail = state.fs_jail();
    let old_bytes = jail.read_file_bounded(&req.root, &req.rel_path)?;
    let old_text = String::from_utf8(old_bytes)
        .map_err(|_| HarnessError::BadRequest(format!("'{}' is not valid UTF-8", req.rel_path)))?;
    let new_text = apply_unique_search_replace(&old_text, &req.old_block, &req.new_block)?;
    let diff = build_unified_diff(&req.rel_path, &old_text, &new_text);

    let action = ApprovalAction::FilePatch {
        root: req.root.clone(),
        rel_path: req.rel_path.clone(),
        new_content: new_text.clone(),
        unified_diff: diff.clone(),
    };
    state.gate_action(action, None).await?;

    jail.atomic_write(
        &req.root,
        &req.rel_path,
        new_text.as_bytes(),
        state.config_snapshot().read_only,
    )?;

    let escalation_reason = record_direct_patch_strike(&state, &req.root, &req.rel_path, req.task_id.as_deref());
    state.audit.log(
        "direct_search_replace",
        "agent",
        "muse-agent",
        "ok",
        json!({ "root": req.root, "rel_path": req.rel_path, "escalation_recommended": escalation_reason.is_some() }),
    );

    Ok(Json(json!({
        "status": "ok",
        "root": req.root,
        "rel_path": req.rel_path,
        "unified_diff": diff,
        "escalation_recommended": escalation_reason.is_some(),
        "escalation_reason": escalation_reason,
    })))
}

#[derive(Deserialize)]
struct DirectReplaceLinesRequest {
    root: String,
    #[serde(alias = "path")]
    rel_path: String,
    start_line: usize,
    end_line: usize,
    new_content: String,
    task_id: Option<String>,
}

async fn api_direct_replace_lines(
    State(state): State<AppState>,
    Json(req): Json<DirectReplaceLinesRequest>,
) -> Result<Json<serde_json::Value>, HarnessError> {
    let cfg = state.config_snapshot();
    if cfg.read_only {
        return Err(HarnessError::ReadOnly);
    }
    reject_blackboard_bypass(&cfg.blackboard_dir, &req.rel_path)?;

    let jail = state.fs_jail();
    let old_bytes = jail.read_file_bounded(&req.root, &req.rel_path)?;
    let old_text = String::from_utf8(old_bytes)
        .map_err(|_| HarnessError::BadRequest(format!("'{}' is not valid UTF-8", req.rel_path)))?;
    let new_text = apply_replace_lines(&old_text, req.start_line, req.end_line, &req.new_content)?;
    let diff = build_unified_diff(&req.rel_path, &old_text, &new_text);

    let action = ApprovalAction::FilePatch {
        root: req.root.clone(),
        rel_path: req.rel_path.clone(),
        new_content: new_text.clone(),
        unified_diff: diff.clone(),
    };
    state.gate_action(action, None).await?;

    jail.atomic_write(
        &req.root,
        &req.rel_path,
        new_text.as_bytes(),
        state.config_snapshot().read_only,
    )?;

    let escalation_reason = record_direct_patch_strike(&state, &req.root, &req.rel_path, req.task_id.as_deref());
    state.audit.log(
        "direct_replace_lines",
        "agent",
        "muse-agent",
        "ok",
        json!({
            "root": req.root,
            "rel_path": req.rel_path,
            "start_line": req.start_line,
            "end_line": req.end_line,
            "escalation_recommended": escalation_reason.is_some(),
        }),
    );

    Ok(Json(json!({
        "status": "ok",
        "root": req.root,
        "rel_path": req.rel_path,
        "unified_diff": diff,
        "escalation_recommended": escalation_reason.is_some(),
        "escalation_reason": escalation_reason,
    })))
}

fn record_direct_patch_strike(
    state: &AppState,
    root: &str,
    rel_path: &str,
    task_id: Option<&str>,
) -> Option<String> {
    let reason = state.tasks.record_tier1_patch(root, rel_path);
    if let Some(tid) = task_id {
        let norm = rel_path.replace('\\', "/");
        let _ = state.tasks.update(tid, |rec| {
            let count = rec.file_patch_counts.entry(norm).or_insert(0);
            *count += 1;
        });
    }
    reason
}

#[derive(Deserialize)]
struct DirectRunRequest {
    root: String,
    command: String,
    task_id: Option<String>,
    #[serde(default)]
    async_approval: bool,
    approval_id: Option<String>,
}

async fn api_direct_run(
    State(state): State<AppState>,
    Json(req): Json<DirectRunRequest>,
) -> Result<Response, HarnessError> {
    let cfg = state.config_snapshot();
    let jail = state.fs_jail();
    let repo_dir = jail.canonical_root(&req.root)?;

    if let Some(pending) = gate_command_or_enqueue(
        &state,
        &cfg,
        &req.root,
        &req.command,
        req.async_approval,
        req.approval_id.as_deref(),
        "run_approval_requested",
    )
    .await?
    {
        return Ok(pending);
    }

    let output = run_command_in_dir(
        &repo_dir,
        &req.command,
        cfg.command_timeout_secs,
        cfg.limits.max_output_tail_lines,
        Some(&state.active_job),
    )
    .await?;

    let combined = output.combined_tail();
    let succeeded = output.succeeded();
    let escalation_reason =
        state
            .tasks
            .record_tier1_verify(&req.root, &req.command, succeeded, &combined);
    if let Some(ref tid) = req.task_id {
        let cmd_str = req.command.clone();
        let combined_clone = combined.clone();
        let _ = state.tasks.update(tid, |rec| {
            if succeeded {
                rec.consecutive_failures = 0;
                rec.last_failed_command = None;
                rec.file_patch_counts.clear();
            } else {
                if rec.last_failed_command.as_deref() == Some(cmd_str.as_str()) {
                    rec.consecutive_failures += 1;
                } else {
                    rec.last_failed_command = Some(cmd_str.clone());
                    rec.consecutive_failures = 1;
                }
                rec.recent_failures
                    .push(format!("$ {cmd_str}\n{combined_clone}"));
            }
        });
    }

    state.audit.log(
        "direct_run",
        "agent",
        "muse-agent",
        if succeeded { "ok" } else { "failed" },
        json!({
            "root": req.root,
            "command": req.command,
            "exit_code": output.exit_code,
            "timed_out": output.timed_out,
            "killed": output.killed,
            "escalation_recommended": escalation_reason.is_some(),
        }),
    );

    Ok(Json(json!({
        "exit_code": output.exit_code,
        "timed_out": output.timed_out,
        "killed": output.killed,
        "output": combined,
        "escalation_recommended": escalation_reason.is_some(),
        "escalation_reason": escalation_reason,
    }))
    .into_response())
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

enum ExternalGateResult {
    Proceed(std::path::PathBuf),
    PendingApproval(Response),
}

struct ExternalGateParams<'a> {
    operation: &'a str,
    raw_source_path: &'a str,
    dest_root: Option<&'a str>,
    dest_rel_path: Option<&'a str>,
    reason: Option<String>,
    async_approval: bool,
    approval_id: Option<&'a str>,
}

async fn gate_external_access(
    state: &AppState,
    params: ExternalGateParams<'_>,
) -> Result<ExternalGateResult, HarnessError> {
    let canonical = resolve_external_read_path(params.raw_source_path, &state.home_dir)?;
    let cfg = state.config_snapshot();

    if let Some(root) = params.dest_root {
        if cfg.read_only {
            return Err(HarnessError::ReadOnly);
        }
        if !cfg.roots.contains_key(root) {
            return Err(HarnessError::NotFound(format!("unknown root '{root}'")));
        }
    }

    if let Some(aid) = params.approval_id {
        if state.approvals.consume_approved_external(
            aid,
            &canonical,
            params.dest_root,
            params.dest_rel_path,
        )? {
            return Ok(ExternalGateResult::Proceed(canonical));
        }
    }

    let clean_src = display_clean_path(&canonical);
    let action = ApprovalAction::ExternalRead {
        operation: params.operation.to_string(),
        source_path: clean_src.clone(),
        dest_root: params.dest_root.map(|s| s.to_string()),
        dest_rel_path: params.dest_rel_path.map(|s| s.to_string()),
        reason: params.reason,
    };

    match evaluate_policy(&cfg, &action, None) {
        PolicyVerdict::AutoApprove => Ok(ExternalGateResult::Proceed(canonical)),
        PolicyVerdict::HardBlock(msg) => Err(HarnessError::Forbidden(msg)),
        PolicyVerdict::RequireHumanApproval(policy_reason) => {
            if params.async_approval {
                let (item, _notify) = state.approvals.enqueue(action, policy_reason.clone());
                state.audit.log(
                    "external_approval_requested",
                    "agent",
                    "muse-agent",
                    "pending",
                    json!({
                        "approval_id": item.id,
                        "operation": params.operation,
                        "source_path": clean_src,
                    }),
                );
                let resp = (
                    StatusCode::ACCEPTED,
                    Json(json!({
                        "status": "WAITING_APPROVAL",
                        "approval_id": item.id,
                        "operation": params.operation,
                        "source_path": clean_src,
                        "reason": policy_reason,
                        "message": "Ask the user in chat to approve this external reference request (Approve Once, Always Approve This Folder, or Always Approve All External Fetches) in the Admin Panel at http://127.0.0.1:18791, then retry with approval_id.",
                    })),
                )
                    .into_response();
                Ok(ExternalGateResult::PendingApproval(resp))
            } else {
                state.gate_action(action, None).await?;
                Ok(ExternalGateResult::Proceed(canonical))
            }
        }
    }
}

#[derive(Deserialize)]
struct ExternalListRequest {
    path: String,
    reason: Option<String>,
    #[serde(default)]
    async_approval: bool,
    approval_id: Option<String>,
}

async fn api_direct_external_list(
    State(state): State<AppState>,
    Json(req): Json<ExternalListRequest>,
) -> Result<Response, HarnessError> {
    let canonical = match gate_external_access(
        &state,
        ExternalGateParams {
            operation: "list",
            raw_source_path: &req.path,
            dest_root: None,
            dest_rel_path: None,
            reason: req.reason,
            async_approval: req.async_approval,
            approval_id: req.approval_id.as_deref(),
        },
    )
    .await?
    {
        ExternalGateResult::Proceed(p) => p,
        ExternalGateResult::PendingApproval(resp) => return Ok(resp),
    };

    if !canonical.is_dir() {
        return Err(HarnessError::BadRequest(format!(
            "'{}' is not a directory",
            display_clean_path(&canonical)
        )));
    }

    let max_entries = state.config_snapshot().limits.max_list_entries;
    let mut entries = Vec::new();
    let mut truncated = false;
    let walker = ignore::WalkBuilder::new(&canonical)
        .hidden(false)
        .git_ignore(true)
        .filter_entry(|e| e.file_name() != ".git")
        .build();

    for dent in walker.flatten() {
        let p = dent.path();
        if p == canonical {
            continue;
        }
        if let Ok(rel) = p.strip_prefix(&canonical) {
            let mut s = rel.to_string_lossy().replace('\\', "/");
            if p.is_dir() {
                s.push('/');
            }
            if entries.len() >= max_entries {
                truncated = true;
                break;
            }
            entries.push(s);
        }
    }
    entries.sort();

    let clean_dir = display_clean_path(&canonical);
    state.audit.log(
        "external_list",
        "agent",
        "muse-agent",
        "ok",
        json!({ "path": clean_dir, "count": entries.len(), "truncated": truncated }),
    );

    Ok(Json(json!({
        "path": clean_dir,
        "entries": entries,
        "truncated": truncated,
    }))
    .into_response())
}

#[derive(Deserialize)]
struct ExternalReadRequest {
    path: String,
    start_line: Option<usize>,
    end_line: Option<usize>,
    reason: Option<String>,
    #[serde(default)]
    async_approval: bool,
    approval_id: Option<String>,
}

async fn api_direct_external_read(
    State(state): State<AppState>,
    Json(req): Json<ExternalReadRequest>,
) -> Result<Response, HarnessError> {
    let canonical = match gate_external_access(
        &state,
        ExternalGateParams {
            operation: "read",
            raw_source_path: &req.path,
            dest_root: None,
            dest_rel_path: None,
            reason: req.reason,
            async_approval: req.async_approval,
            approval_id: req.approval_id.as_deref(),
        },
    )
    .await?
    {
        ExternalGateResult::Proceed(p) => p,
        ExternalGateResult::PendingApproval(resp) => return Ok(resp),
    };

    let meta = std::fs::metadata(&canonical)?;
    if !meta.is_file() {
        return Err(HarnessError::BadRequest(format!(
            "'{}' is not a regular file",
            display_clean_path(&canonical)
        )));
    }
    let max_read = state.config_snapshot().limits.max_read_bytes;
    if meta.len() > max_read {
        return Err(HarnessError::PayloadTooLarge(format!(
            "external file size {} bytes exceeds max_read_bytes ({max_read} bytes)",
            meta.len()
        )));
    }

    let bytes = std::fs::read(&canonical)?;
    if bytes.len() as u64 > max_read {
        return Err(HarnessError::PayloadTooLarge(
            "external file exceeded max_read_bytes".to_string(),
        ));
    }

    let text = String::from_utf8_lossy(&bytes);
    let clean_path = display_clean_path(&canonical);

    let (content, total_lines) = if req.start_line.is_some() || req.end_line.is_some() {
        let start = req.start_line.unwrap_or(1);
        let end = req.end_line.unwrap_or(start + 199);
        if start == 0 || end < start {
            return Err(HarnessError::BadRequest(
                "start_line must be >= 1 and end_line >= start_line".to_string(),
            ));
        }
        let lines: Vec<&str> = text.lines().collect();
        let total = lines.len();
        let clamped_end = end.min(total);
        let mut out = String::new();
        if start <= total {
            for ln in start..=clamped_end {
                if !out.is_empty() {
                    out.push('\n');
                }
                out.push_str(&format!("{ln}: {}", lines[ln - 1]));
            }
        }
        (out, total)
    } else {
        let total = text.lines().count();
        (text.into_owned(), total)
    };

    state.audit.log(
        "external_read",
        "agent",
        "muse-agent",
        "ok",
        json!({ "path": clean_path, "bytes": bytes.len() }),
    );

    Ok(Json(json!({
        "path": clean_path,
        "bytes": bytes.len(),
        "total_lines": total_lines,
        "content": content,
    }))
    .into_response())
}

#[derive(Deserialize)]
struct ExternalCopyRequest {
    source_path: String,
    dest_root: String,
    dest_rel_path: String,
    reason: Option<String>,
    #[serde(default)]
    async_approval: bool,
    approval_id: Option<String>,
}

async fn api_direct_external_copy(
    State(state): State<AppState>,
    Json(req): Json<ExternalCopyRequest>,
) -> Result<Response, HarnessError> {
    let cfg = state.config_snapshot();
    reject_blackboard_bypass(&cfg.blackboard_dir, &req.dest_rel_path)?;

    let canonical = match gate_external_access(
        &state,
        ExternalGateParams {
            operation: "copy",
            raw_source_path: &req.source_path,
            dest_root: Some(&req.dest_root),
            dest_rel_path: Some(&req.dest_rel_path),
            reason: req.reason,
            async_approval: req.async_approval,
            approval_id: req.approval_id.as_deref(),
        },
    )
    .await?
    {
        ExternalGateResult::Proceed(p) => p,
        ExternalGateResult::PendingApproval(resp) => return Ok(resp),
    };

    let meta = std::fs::metadata(&canonical)?;
    if !meta.is_file() {
        return Err(HarnessError::BadRequest(format!(
            "'{}' is not a regular file",
            display_clean_path(&canonical)
        )));
    }
    if meta.len() > cfg.limits.max_write_bytes {
        return Err(HarnessError::PayloadTooLarge(format!(
            "source file size {} bytes exceeds max_write_bytes ({} bytes)",
            meta.len(),
            cfg.limits.max_write_bytes
        )));
    }

    let bytes = std::fs::read(&canonical)?;
    let jail = state.fs_jail();
    let current_ro = state.config_snapshot().read_only;
    jail.atomic_write(&req.dest_root, &req.dest_rel_path, &bytes, current_ro)?;

    let clean_src = display_clean_path(&canonical);
    state.audit.log(
        "external_copy",
        "agent",
        "muse-agent",
        "ok",
        json!({
            "source_path": clean_src,
            "dest_root": req.dest_root,
            "dest_rel_path": req.dest_rel_path,
            "bytes": bytes.len(),
        }),
    );

    Ok(Json(json!({
        "status": "ok",
        "source_path": clean_src,
        "dest_root": req.dest_root,
        "dest_rel_path": req.dest_rel_path,
        "bytes": bytes.len(),
    }))
    .into_response())
}

#[derive(Deserialize)]
struct ExternalDownloadRequest {
    path: String,
    reason: Option<String>,
    #[serde(default)]
    async_approval: bool,
    approval_id: Option<String>,
}

async fn api_direct_external_download(
    State(state): State<AppState>,
    Json(req): Json<ExternalDownloadRequest>,
) -> Result<Response, HarnessError> {
    let canonical = match gate_external_access(
        &state,
        ExternalGateParams {
            operation: "download",
            raw_source_path: &req.path,
            dest_root: None,
            dest_rel_path: None,
            reason: req.reason,
            async_approval: req.async_approval,
            approval_id: req.approval_id.as_deref(),
        },
    )
    .await?
    {
        ExternalGateResult::Proceed(p) => p,
        ExternalGateResult::PendingApproval(resp) => return Ok(resp),
    };

    let meta = std::fs::metadata(&canonical)?;
    if !meta.is_file() {
        return Err(HarnessError::BadRequest(format!(
            "'{}' is not a regular file",
            display_clean_path(&canonical)
        )));
    }
    let max_bytes = state.config_snapshot().limits.max_write_bytes;
    if meta.len() > max_bytes {
        return Err(HarnessError::PayloadTooLarge(format!(
            "external file size {} bytes exceeds max_write_bytes ({max_bytes} bytes)",
            meta.len()
        )));
    }

    let bytes = std::fs::read(&canonical)?;
    if bytes.len() as u64 > max_bytes {
        return Err(HarnessError::PayloadTooLarge(
            "external file exceeded max_write_bytes".to_string(),
        ));
    }

    let mime_type = guess_mime_type(&canonical);
    let encoded = base64_encode(&bytes);
    let clean_path = display_clean_path(&canonical);

    state.audit.log(
        "external_download",
        "agent",
        "muse-agent",
        "ok",
        json!({ "path": clean_path, "bytes": bytes.len(), "mime_type": mime_type }),
    );

    Ok(Json(json!({
        "path": clean_path,
        "bytes": bytes.len(),
        "mime_type": mime_type,
        "base64": encoded,
    }))
    .into_response())
}

#[derive(Deserialize)]
struct DirectUploadRequest {
    root: String,
    #[serde(alias = "path")]
    rel_path: String,
    base64: String,
    #[allow(dead_code)]
    reason: Option<String>,
    #[serde(default)]
    async_approval: bool,
    approval_id: Option<String>,
}

async fn api_direct_upload(
    State(state): State<AppState>,
    Json(req): Json<DirectUploadRequest>,
) -> Result<Response, HarnessError> {
    let cfg = state.config_snapshot();
    if cfg.read_only {
        return Err(HarnessError::ReadOnly);
    }
    reject_blackboard_bypass(&cfg.blackboard_dir, &req.rel_path)?;

    let jail = state.fs_jail();
    let _repo_dir = jail.canonical_root(&req.root)?;

    let bytes = base64_decode(&req.base64)?;
    if bytes.len() as u64 > cfg.limits.max_write_bytes {
        return Err(HarnessError::PayloadTooLarge(format!(
            "decoded upload size {} bytes exceeds max_write_bytes ({} bytes)",
            bytes.len(),
            cfg.limits.max_write_bytes
        )));
    }

    let unified_diff = format!(
        "--- /dev/null\n+++ b/{}\n@@ binary upload ({} bytes) @@\n",
        req.rel_path,
        bytes.len()
    );
    if let Some(pending) = gate_patch_or_enqueue(
        &state,
        &cfg,
        &req.root,
        &req.rel_path,
        unified_diff,
        bytes.len(),
        req.async_approval,
        req.approval_id.as_deref(),
        "upload_approval_requested",
    )
    .await?
    {
        return Ok(pending);
    }

    let current_ro = state.config_snapshot().read_only;
    jail.atomic_write(&req.root, &req.rel_path, &bytes, current_ro)?;

    state.audit.log(
        "direct_upload",
        "agent",
        "muse-agent",
        "ok",
        json!({
            "root": req.root,
            "rel_path": req.rel_path,
            "bytes": bytes.len(),
        }),
    );

    Ok(Json(json!({
        "status": "ok",
        "root": req.root,
        "rel_path": req.rel_path,
        "bytes": bytes.len(),
    }))
    .into_response())
}

#[allow(clippy::too_many_arguments)]
async fn gate_patch_or_enqueue(
    state: &AppState,
    cfg: &crate::config::AppConfig,
    root: &str,
    rel_path: &str,
    unified_diff: String,
    byte_len: usize,
    async_approval: bool,
    approval_id: Option<&str>,
    audit_event: &str,
) -> Result<Option<Response>, HarnessError> {
    let action = ApprovalAction::FilePatch {
        root: root.to_string(),
        rel_path: rel_path.to_string(),
        new_content: String::new(),
        unified_diff,
    };

    if let Some(aid) = approval_id {
        if state.approvals.consume_approved_patch(aid, root, rel_path)? {
            return Ok(None);
        }
    }

    match evaluate_policy(cfg, &action, None) {
        PolicyVerdict::AutoApprove => Ok(None),
        PolicyVerdict::HardBlock(msg) => Err(HarnessError::Forbidden(msg)),
        PolicyVerdict::RequireHumanApproval(reason) => {
            if async_approval {
                let (item, _notify) = state.approvals.enqueue(action, reason.clone());
                state.audit.log(
                    audit_event,
                    "agent",
                    "muse-agent",
                    "pending",
                    json!({
                        "approval_id": item.id,
                        "root": root,
                        "rel_path": rel_path,
                        "bytes": byte_len,
                    }),
                );
                Ok(Some(
                    (
                        StatusCode::ACCEPTED,
                        Json(json!({
                            "status": "WAITING_APPROVAL",
                            "approval_id": item.id,
                            "root": root,
                            "rel_path": rel_path,
                            "bytes": byte_len,
                            "reason": reason,
                            "message": "Ask the user to approve this file write in http://127.0.0.1:18791, then retry with approval_id.",
                        })),
                    )
                        .into_response(),
                ))
            } else {
                state.gate_action(action, None).await?;
                Ok(None)
            }
        }
    }
}

async fn gate_command_or_enqueue(
    state: &AppState,
    cfg: &crate::config::AppConfig,
    root: &str,
    command: &str,
    async_approval: bool,
    approval_id: Option<&str>,
    audit_event: &str,
) -> Result<Option<Response>, HarnessError> {
    let action = ApprovalAction::RunCommand {
        root: root.to_string(),
        command: command.to_string(),
    };

    if let Some(aid) = approval_id {
        if state.approvals.consume_approved_command(aid, root, command)? {
            return Ok(None);
        }
    }

    match evaluate_policy(cfg, &action, None) {
        PolicyVerdict::AutoApprove => Ok(None),
        PolicyVerdict::HardBlock(msg) => Err(HarnessError::Forbidden(msg)),
        PolicyVerdict::RequireHumanApproval(reason) => {
            if async_approval {
                let (item, _notify) = state.approvals.enqueue(action, reason.clone());
                state.audit.log(
                    audit_event,
                    "agent",
                    "muse-agent",
                    "pending",
                    json!({
                        "approval_id": item.id,
                        "root": root,
                        "command": command,
                    }),
                );
                Ok(Some(
                    (
                        StatusCode::ACCEPTED,
                        Json(json!({
                            "status": "WAITING_APPROVAL",
                            "approval_id": item.id,
                            "root": root,
                            "command": command,
                            "reason": reason,
                            "message": "Ask the user to approve this command in the Admin Panel at http://127.0.0.1:18791 (or switch to Auto/Turbo), then retry with approval_id.",
                        })),
                    )
                        .into_response(),
                ))
            } else {
                state.gate_action(action, None).await?;
                Ok(None)
            }
        }
    }
}

#[derive(Deserialize)]
struct DirectWriteFileRequest {
    root: String,
    #[serde(alias = "path")]
    rel_path: String,
    content: String,
    #[allow(dead_code)]
    reason: Option<String>,
    #[serde(default)]
    async_approval: bool,
    approval_id: Option<String>,
}

async fn api_direct_write_file(
    State(state): State<AppState>,
    Json(req): Json<DirectWriteFileRequest>,
) -> Result<Response, HarnessError> {
    let cfg = state.config_snapshot();
    if cfg.read_only {
        return Err(HarnessError::ReadOnly);
    }
    reject_blackboard_bypass(&cfg.blackboard_dir, &req.rel_path)?;

    if req.content.len() as u64 > cfg.limits.max_write_bytes {
        return Err(HarnessError::PayloadTooLarge(format!(
            "content size {} bytes exceeds max_write_bytes ({} bytes)",
            req.content.len(),
            cfg.limits.max_write_bytes
        )));
    }

    let jail = state.fs_jail();
    let _ = jail.canonical_root(&req.root)?;

    let existing = jail.read_file_bounded(&req.root, &req.rel_path).ok();
    let created = existing.is_none();
    let old_text = existing
        .as_deref()
        .and_then(|b| std::str::from_utf8(b).ok())
        .unwrap_or("");
    let diff = if created {
        format!(
            "--- /dev/null\n+++ b/{}\n@@ new UTF-8 file ({} bytes) @@\n",
            req.rel_path,
            req.content.len()
        )
    } else {
        build_unified_diff(&req.rel_path, old_text, &req.content)
    };

    if let Some(pending) = gate_patch_or_enqueue(
        &state,
        &cfg,
        &req.root,
        &req.rel_path,
        diff.clone(),
        req.content.len(),
        req.async_approval,
        req.approval_id.as_deref(),
        "write_file_approval_requested",
    )
    .await?
    {
        return Ok(pending);
    }

    let current_ro = state.config_snapshot().read_only;
    jail.atomic_write(&req.root, &req.rel_path, req.content.as_bytes(), current_ro)?;

    state.audit.log(
        "direct_write_file",
        "agent",
        "muse-agent",
        "ok",
        json!({
            "root": req.root,
            "rel_path": req.rel_path,
            "bytes": req.content.len(),
            "created": created,
        }),
    );

    Ok(Json(json!({
        "status": "ok",
        "root": req.root,
        "rel_path": req.rel_path,
        "bytes": req.content.len(),
        "created": created,
        "unified_diff": diff,
    }))
    .into_response())
}

#[derive(Deserialize)]
struct ServerStartRequest {
    root: String,
    command: String,
    label: Option<String>,
    #[serde(default)]
    async_approval: bool,
    approval_id: Option<String>,
}

async fn api_direct_server_start(
    State(state): State<AppState>,
    Json(req): Json<ServerStartRequest>,
) -> Result<Response, HarnessError> {
    let cfg = state.config_snapshot();
    let repo_dir = state.fs_jail().canonical_root(&req.root)?;

    if let Some(pending) = gate_command_or_enqueue(
        &state,
        &cfg,
        &req.root,
        &req.command,
        req.async_approval,
        req.approval_id.as_deref(),
        "server_start_approval_requested",
    )
    .await?
    {
        return Ok(pending);
    }

    let summary = state
        .bg_servers
        .start(&req.root, &repo_dir, &req.command, req.label)
        .await?;

    state.audit.log(
        "direct_server_start",
        "agent",
        "muse-agent",
        "ok",
        json!({
            "server_id": summary.server_id,
            "root": summary.root,
            "command": summary.command,
            "pid": summary.pid,
        }),
    );

    Ok(Json(json!(summary)).into_response())
}

async fn api_direct_server_list(State(state): State<AppState>) -> Json<serde_json::Value> {
    Json(json!({ "servers": state.bg_servers.list() }))
}

#[derive(Deserialize)]
struct ServerLogsRequest {
    server_id: String,
    tail: Option<usize>,
}

async fn api_direct_server_logs(
    State(state): State<AppState>,
    Json(req): Json<ServerLogsRequest>,
) -> Result<Json<serde_json::Value>, HarnessError> {
    let tail = req.tail.unwrap_or(100).min(500);
    let logs = state.bg_servers.logs(&req.server_id, tail)?;
    Ok(Json(json!(logs)))
}

#[derive(Deserialize)]
struct ServerStopRequest {
    server_id: String,
}

async fn api_direct_server_stop(
    State(state): State<AppState>,
    Json(req): Json<ServerStopRequest>,
) -> Result<Json<serde_json::Value>, HarnessError> {
    let summary = state.bg_servers.stop(&req.server_id)?;
    state.audit.log(
        "direct_server_stop",
        "agent",
        "muse-agent",
        "ok",
        json!({
            "server_id": summary.server_id,
            "root": summary.root,
        }),
    );
    Ok(Json(json!(summary)))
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
        tier: 2,
        status: initial_status,
        pending_approval_id,
        worker_brief_md: brief.clone(),
        orchestrator_brief_md: brief,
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
        json!({ "task_id": task_id, "root": req.root, "mode": mode, "tier": 2, "status": record.status }),
    );

    Ok(Json(json!({ "task": record })))
}

#[derive(Deserialize)]
struct EscalateTaskRequest {
    root: String,
    prompt: String,
    blocker_summary: Option<String>,
    verify_command: Option<String>,
    reasoning_effort: Option<ReasoningEffort>,
    max_cost_usd: Option<f64>,
    max_turns: Option<u32>,
}

/// Escalate a blocker from Tier 1 (Muse) to Tier 2 Escalation Orchestrator (Mode A: ORCHESTRATOR_BRIEF.md
/// for manual handoff, or Mode B: DeepSeek API Escalation Orchestrator).
async fn api_escalate_task(
    State(state): State<AppState>,
    Json(req): Json<EscalateTaskRequest>,
) -> Result<Json<serde_json::Value>, HarnessError> {
    if req.prompt.trim().is_empty() {
        return Err(HarnessError::BadRequest(
            "escalation prompt must not be empty".to_string(),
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

    let tier1_snapshot = state.tasks.snapshot_tier1(&req.root);
    let mut recent_failures = tier1_snapshot.recent_failures.clone();
    if let Some(ref blocker) = req.blocker_summary {
        if !blocker.trim().is_empty() {
            recent_failures.push(format!("Tier 1 blocker report: {}", blocker.trim()));
        }
    }
    if recent_failures.is_empty() {
        recent_failures.push("Muse explicitly escalated this task to Tier 2 Orchestrator.".to_string());
    }

    let current_diff = capture_git_diff(
        &repo_dir,
        &cfg.blackboard_dir,
        cfg.limits.max_output_tail_lines,
    )
    .await;

    let orch_brief = compile_orchestrator_brief(
        &task_id,
        &req.root,
        &repo_dir,
        &cfg.blackboard_dir,
        &req.prompt,
        req.blocker_summary.as_deref(),
        req.verify_command.as_deref(),
        &recent_failures,
        &current_diff,
        cfg.graphify.enabled,
    );

    let action = ApprovalAction::LaunchWorker {
        task_id: task_id.clone(),
        root: req.root.clone(),
        prompt: format!("[Tier 2 Escalation] {}", req.prompt),
        mode: mode.clone(),
    };

    let verdict = evaluate_policy(&cfg, &action, Some(max_cost));
    let mut pending_approval_id = None;
    let initial_status = match verdict {
        PolicyVerdict::HardBlock(reason) => return Err(HarnessError::Forbidden(reason)),
        PolicyVerdict::RequireHumanApproval(reason) => {
            let (item, notify) = state.approvals.enqueue(action, reason);
            pending_approval_id = Some(item.id.clone());

            let state_bg = state.clone();
            let task_id_bg = task_id.clone();
            let item_id_bg = item.id.clone();
            let brief_bg = orch_brief.clone();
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
                                        if !cfg_bg.read_only {
                                            let rel = format!(
                                                "{}/ORCHESTRATOR_BRIEF.md",
                                                cfg_bg.blackboard_dir
                                            );
                                            let _ = jail_bg.atomic_write(
                                                &t.root,
                                                &rel,
                                                brief_bg.as_bytes(),
                                                cfg_bg.read_only,
                                            );
                                        }
                                        let _ = state_bg.tasks.update(&task_id_bg, |rec| {
                                            rec.status = TaskStatus::WaitingManualHandoff;
                                            rec.orchestrator_brief_md = Some(brief_bg.clone());
                                            rec.worker_brief_md = Some(brief_bg.clone());
                                            rec.pending_approval_id = None;
                                        });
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
                if !cfg.read_only {
                    let rel = format!("{}/ORCHESTRATOR_BRIEF.md", cfg.blackboard_dir);
                    let _ = jail.atomic_write(&req.root, &rel, orch_brief.as_bytes(), cfg.read_only);
                }
                TaskStatus::WaitingManualHandoff
            } else {
                TaskStatus::Running
            }
        }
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
        tier: 2,
        status: initial_status,
        pending_approval_id,
        worker_brief_md: Some(orch_brief.clone()),
        orchestrator_brief_md: Some(orch_brief),
        human_notes: None,
        summary: None,
        git_diff: Some(current_diff),
        verify_output: None,
        clarification_question: None,
        cost_usd: 0.0,
        turns_used: 0,
        prompt_tokens: 0,
        cache_hit_tokens: 0,
        cache_miss_tokens: 0,
        completion_tokens: 0,
        consecutive_failures: tier1_snapshot.consecutive_failures,
        last_failed_command: tier1_snapshot.last_failed_command,
        recent_failures,
        file_patch_counts: tier1_snapshot.file_patch_counts,
        escalation_path: None,
        escalation_content: None,
        created_at: now,
        updated_at: now,
    };

    state.tasks.insert(record.clone());
    state.tasks.clear_tier1(&req.root);
    if record.status == TaskStatus::Running && record.mode == "API_WORKER" {
        spawn_api_worker(state.clone(), task_id.clone());
    }

    state.audit.log(
        "tier2_escalation_created",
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
