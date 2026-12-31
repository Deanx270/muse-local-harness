use std::collections::BTreeMap;
use std::time::Instant;

use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Form, State};
use axum::http::{header, HeaderMap, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::approval::{
    build_unified_diff, evaluate_policy, ApprovalAction, PolicyVerdict,
};
use crate::auth::{
    build_agent_session_cookie, build_clear_session_cookie, extract_bearer_token,
    extract_session_cookie,
};
use crate::config::{ApprovalMode, ProjectProgressConfig, ProjectProgressMode};
use crate::error::HarnessError;
use crate::fs_jail::{display_clean_path, resolve_external_read_path};
use crate::runner::{capture_git_diff, run_command_in_dir};
use crate::server::admin::run_git_args;
use crate::server::host_guard::require_agent_host;
use crate::state::AppState;
use crate::tasks::compile_handoff_markdown;
use crate::tools_direct::{
    apply_replace_lines, apply_unique_search_replace, base64_decode, base64_encode,
    guess_mime_type, list_files, read_lines, search_code,
};

const AGENT_HTML: &str = include_str!("../ui/agent.html");
const LOGO_MUSE_LIGHT_PNG: &[u8] = include_bytes!("../../assets/logo-muse-light.png");
const LOGO_MUSE_DARK_PNG: &[u8] = include_bytes!("../../assets/logo-muse-dark.png");
const LOGO_RUST_DARK_PNG: &[u8] = include_bytes!("../../assets/logo.png");

fn serve_png(bytes: &'static [u8]) -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "image/png"),
            (header::CACHE_CONTROL, "public, max-age=3600"),
        ],
        bytes,
    )
}

async fn serve_muse_dark_logo() -> impl IntoResponse {
    serve_png(LOGO_MUSE_DARK_PNG)
}

async fn serve_muse_light_logo() -> impl IntoResponse {
    serve_png(LOGO_MUSE_LIGHT_PNG)
}

async fn serve_rust_dark_logo() -> impl IntoResponse {
    serve_png(LOGO_RUST_DARK_PNG)
}

const LOGIN_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="icon" type="image/png" href="/assets/logo-muse-dark.png">
<title>Muse Local Harness — Sign In</title>
<style>
:root {
  color-scheme: light dark;
  --bg-canvas: #f6f7f9; --bg-surface: #ffffff; --border-subtle: #dce1e8; --border-strong: #7a8291;
  --text-primary: #16181d; --text-secondary: #4b5260; --accent: #0056cc; --accent-hover: #00429e; --on-accent: #ffffff;
  --err-bg: #fee2e2; --err-fg: #991b1b;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg-canvas: #141518; --bg-surface: #1f2126; --border-subtle: #2f333b; --border-strong: #6d7585;
    --text-primary: #eceef2; --text-secondary: #9ea5b3; --accent: #4c9aff; --accent-hover: #74b1ff; --on-accent: #0f141e;
    --err-bg: #381b1b; --err-fg: #fca5a5;
  }
}
* { box-sizing: border-box; }
body { margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 16px; background: var(--bg-canvas); color: var(--text-primary); font-family: system-ui, -apple-system, "Segoe UI", sans-serif; }
.card { width: 100%; max-width: 380px; background: var(--bg-surface); border: 1px solid var(--border-subtle); border-radius: 8px; padding: 24px; }
.brand { display: flex; align-items: center; gap: 10px; margin-bottom: 6px; }
.brand img { width: 32px; height: 32px; border-radius: 8px; }
.logo-dark { display: none; }
@media (prefers-color-scheme: dark) { .logo-light { display: none; } .logo-dark { display: block; } }
h1 { margin: 0; font-size: 16px; font-weight: 600; }
p { margin: 0 0 18px; font-size: 13px; color: var(--text-secondary); line-height: 1.45; }
label { display: block; margin-top: 12px; font-size: 13px; font-weight: 500; }
input { width: 100%; padding: 8px 10px; margin-top: 4px; font-size: 14px; background: var(--bg-surface); color: var(--text-primary); border: 1px solid var(--border-subtle); border-radius: 6px; }
input:hover { border-color: var(--border-strong); }
input:focus-visible, button:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
button { width: 100%; margin-top: 18px; padding: 9px 14px; font-size: 13px; font-weight: 600; background: var(--accent); color: var(--on-accent); border: none; border-radius: 6px; cursor: pointer; }
button:hover { background: var(--accent-hover); }
</style>
</head>
<body>
<main class="card">
  <div class="brand">
    <img class="logo-light" src="/assets/logo-muse-light.png" alt="Muse Local Harness">
    <img class="logo-dark" src="/assets/logo-muse-dark.png" alt="Muse Local Harness">
    <h1>Muse Local Harness</h1>
  </div>
  <p>Sign in with your Muse Secure Credentials Store entry.</p>
  <form method="POST" action="/login" id="login-form" data-testid="login-form">
    <label for="username">Username</label>
    <input id="username" name="username" type="text" autocomplete="username" required>
    <label for="password">Password</label>
    <input id="password" name="password" type="password" autocomplete="current-password" required>
    <button type="submit" id="login-submit" data-testid="login-submit">Sign in</button>
  </form>
</main>
</body>
</html>
"#;

pub fn router(state: AppState) -> Router {
    let public_routes = Router::new()
        .route("/favicon.ico", get(serve_muse_dark_logo))
        .route("/assets/logo.png", get(serve_muse_dark_logo))
        .route("/assets/logo-muse-light.png", get(serve_muse_light_logo))
        .route("/assets/logo-muse-dark.png", get(serve_muse_dark_logo))
        .route("/assets/logo-rust-dark.png", get(serve_rust_dark_logo))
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
        .route("/api/direct/external/list", post(api_direct_external_list))
        .route("/api/direct/external/read", post(api_direct_external_read))
        .route(
            "/api/direct/external/download",
            post(api_direct_external_download),
        )
        .route("/api/direct/external/copy", post(api_direct_external_copy))
        .route(
            "/api/direct/upload",
            post(api_direct_upload).layer(DefaultBodyLimit::max(16 * 1024 * 1024)),
        )
        .route("/api/project/progress", post(api_set_project_progress))
        .route("/api/handoff", post(api_generate_handoff))
        .route("/api/stuck/dismiss", post(api_dismiss_stuck))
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
    read_only: bool,
    approval_mode: ApprovalMode,
    allow_external_reads_always: bool,
    external_read_roots_count: usize,
    stuck_threshold: u32,
    default_progress_filename: String,
    roots: Vec<String>,
    project_progress_logs: BTreeMap<String, ProjectProgressConfig>,
}

async fn api_health(State(state): State<AppState>) -> Json<HealthResponse> {
    let cfg = state.config_snapshot();
    let mut project_progress_logs = BTreeMap::new();
    for root in cfg.roots.keys() {
        project_progress_logs.insert(root.clone(), cfg.progress_config_for(root));
    }
    Json(HealthResponse {
        status: "ok",
        surface: "agent",
        read_only: cfg.read_only,
        approval_mode: cfg.approval_mode,
        allow_external_reads_always: cfg.allow_external_reads_always,
        external_read_roots_count: cfg.external_read_roots.len(),
        stuck_threshold: cfg.stuck_threshold,
        default_progress_filename: cfg.default_progress_filename,
        roots: cfg.roots.keys().cloned().collect(),
        project_progress_logs,
    })
}

async fn api_roots(State(state): State<AppState>) -> Json<serde_json::Value> {
    let cfg = state.config_snapshot();
    let mut progress = BTreeMap::new();
    for root in cfg.roots.keys() {
        progress.insert(root.clone(), cfg.progress_config_for(root));
    }
    Json(json!({
        "roots": cfg.roots.keys().cloned().collect::<Vec<_>>(),
        "project_progress_logs": progress,
    }))
}

#[derive(Deserialize)]
struct SetProjectProgressRequest {
    root: String,
    mode: ProjectProgressMode,
    filename: Option<String>,
}

async fn api_set_project_progress(
    State(state): State<AppState>,
    Json(req): Json<SetProjectProgressRequest>,
) -> Result<Json<serde_json::Value>, HarnessError> {
    let saved = {
        let mut cfg = state.config.write().expect("config rwlock poisoned");
        if !cfg.roots.contains_key(&req.root) {
            return Err(HarnessError::NotFound(format!(
                "unknown root '{}'",
                req.root
            )));
        }
        let mut candidate = cfg.clone();
        let filename = req
            .filename
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| candidate.default_progress_filename.clone());
        let entry = ProjectProgressConfig {
            mode: req.mode,
            filename,
        };
        candidate
            .project_progress_logs
            .insert(req.root.clone(), entry.clone());
        candidate.save(&state.config_path)?;
        *cfg = candidate;
        entry
    };

    state.audit.log(
        "project_progress_updated",
        "agent",
        "muse-agent",
        "ok",
        json!({ "root": req.root, "mode": saved.mode, "filename": saved.filename }),
    );

    Ok(Json(json!({
        "status": "ok",
        "root": req.root,
        "progress_log": saved,
    })))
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
}

async fn api_direct_search_replace(
    State(state): State<AppState>,
    Json(req): Json<DirectSearchReplaceRequest>,
) -> Result<Json<serde_json::Value>, HarnessError> {
    let cfg = state.config_snapshot();
    if cfg.read_only {
        return Err(HarnessError::ReadOnly);
    }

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
    state.gate_action(action).await?;

    jail.atomic_write(
        &req.root,
        &req.rel_path,
        new_text.as_bytes(),
        state.config_snapshot().read_only,
    )?;

    let stuck_reason = state
        .tasks
        .record_patch(&req.root, &req.rel_path, cfg.stuck_threshold);
    state.audit.log(
        "direct_search_replace",
        "agent",
        "muse-agent",
        "ok",
        json!({
            "root": req.root,
            "rel_path": req.rel_path,
            "stuck_detected": stuck_reason.is_some(),
        }),
    );

    Ok(Json(json!({
        "status": "ok",
        "root": req.root,
        "rel_path": req.rel_path,
        "unified_diff": diff,
        "stuck_detected": stuck_reason.is_some(),
        "stuck_reason": stuck_reason,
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
}

async fn api_direct_replace_lines(
    State(state): State<AppState>,
    Json(req): Json<DirectReplaceLinesRequest>,
) -> Result<Json<serde_json::Value>, HarnessError> {
    let cfg = state.config_snapshot();
    if cfg.read_only {
        return Err(HarnessError::ReadOnly);
    }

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
    state.gate_action(action).await?;

    jail.atomic_write(
        &req.root,
        &req.rel_path,
        new_text.as_bytes(),
        state.config_snapshot().read_only,
    )?;

    let stuck_reason = state
        .tasks
        .record_patch(&req.root, &req.rel_path, cfg.stuck_threshold);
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
            "stuck_detected": stuck_reason.is_some(),
        }),
    );

    Ok(Json(json!({
        "status": "ok",
        "root": req.root,
        "rel_path": req.rel_path,
        "unified_diff": diff,
        "stuck_detected": stuck_reason.is_some(),
        "stuck_reason": stuck_reason,
    })))
}

#[derive(Deserialize)]
struct DirectRunRequest {
    root: String,
    command: String,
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

    let started = Instant::now();
    let output = run_command_in_dir(
        &repo_dir,
        &req.command,
        cfg.command_timeout_secs,
        cfg.limits.max_output_tail_lines,
        Some(&state.active_job),
    )
    .await?;
    let duration_ms = started.elapsed().as_millis() as u64;

    let combined = output.combined_tail();
    let succeeded = output.succeeded();
    let stuck_reason = state.tasks.record_run(
        &req.root,
        &req.command,
        output.exit_code,
        output.timed_out,
        output.killed,
        succeeded,
        duration_ms,
        &combined,
        cfg.stuck_threshold,
    );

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
            "duration_ms": duration_ms,
            "stuck_detected": stuck_reason.is_some(),
        }),
    );

    Ok(Json(json!({
        "exit_code": output.exit_code,
        "timed_out": output.timed_out,
        "killed": output.killed,
        "duration_ms": duration_ms,
        "output": combined,
        "stuck_detected": stuck_reason.is_some(),
        "stuck_reason": stuck_reason,
    }))
    .into_response())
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

    match evaluate_policy(&cfg, &action) {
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
                state.gate_action(action).await?;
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

    match evaluate_policy(cfg, &action) {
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
                state.gate_action(action).await?;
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

    match evaluate_policy(cfg, &action) {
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
                state.gate_action(action).await?;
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
struct HandoffRequest {
    root: String,
    goal: Option<String>,
    notes: Option<String>,
    #[serde(default)]
    write_to_file: bool,
}

async fn api_generate_handoff(
    State(state): State<AppState>,
    Json(req): Json<HandoffRequest>,
) -> Result<Json<serde_json::Value>, HarnessError> {
    let cfg = state.config_snapshot();
    let jail = state.fs_jail();
    let repo_dir = jail.canonical_root(&req.root)?;
    let branch = match run_git_args(&repo_dir, &["rev-parse", "--abbrev-ref", "HEAD"]).await {
        Ok(out) if out.status.success() => String::from_utf8_lossy(&out.stdout).trim().to_string(),
        _ => "(unknown)".to_string(),
    };
    let diff = capture_git_diff(&repo_dir, cfg.limits.max_output_tail_lines).await;
    let loop_state = state.tasks.snapshot_root(&req.root);
    let md = compile_handoff_markdown(
        &req.root,
        &repo_dir,
        &branch,
        req.goal.as_deref(),
        req.notes.as_deref(),
        &loop_state,
        &diff,
    );

    let mut written_path: Option<String> = None;
    if req.write_to_file {
        if cfg.read_only {
            return Err(HarnessError::ReadOnly);
        }
        jail.atomic_write(&req.root, "HANDOFF.md", md.as_bytes(), cfg.read_only)?;
        written_path = Some("HANDOFF.md".to_string());
    }

    state.audit.log(
        "handoff_generated",
        "agent",
        "muse-agent",
        "ok",
        json!({ "root": req.root, "written_path": written_path }),
    );

    Ok(Json(json!({
        "status": "ok",
        "root": req.root,
        "branch": branch,
        "written_path": written_path,
        "markdown": md,
    })))
}

#[derive(Deserialize)]
struct DismissStuckRequest {
    root: String,
}

async fn api_dismiss_stuck(
    State(state): State<AppState>,
    Json(req): Json<DismissStuckRequest>,
) -> Json<serde_json::Value> {
    state.tasks.dismiss_root(&req.root);
    state.audit.log(
        "stuck_prompt_dismissed",
        "agent",
        "muse-agent",
        "ok",
        json!({ "root": req.root }),
    );
    Json(json!({ "status": "ok", "root": req.root }))
}
