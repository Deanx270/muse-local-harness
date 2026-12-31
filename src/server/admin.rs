use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::process::Stdio;

use axum::extract::{Path as AxumPath, Query, State};
use axum::http::header;
use axum::middleware;
use axum::response::{Html, IntoResponse};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;

use crate::config::{ApprovalMode, ProjectProgressConfig};
use crate::error::HarnessError;
use crate::fs_jail::{display_clean_path, resolve_external_read_path, FsJail};
use crate::runner::capture_git_diff;
use crate::server::host_guard::require_admin_host;
use crate::state::AppState;
use crate::tasks::compile_handoff_markdown;

const ADMIN_HTML: &str = include_str!("../ui/admin.html");
const CONNECTOR_BRIEF_MD: &str = include_str!("../../CONNECTOR-BRIEF.md");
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

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/favicon.ico", get(serve_muse_dark_logo))
        .route("/assets/logo.png", get(serve_muse_dark_logo))
        .route("/assets/logo-muse-light.png", get(serve_muse_light_logo))
        .route("/assets/logo-muse-dark.png", get(serve_muse_dark_logo))
        .route("/assets/logo-rust-dark.png", get(serve_rust_dark_logo))
        .route("/", get(get_admin_home))
        .route("/api/admin/status", get(api_admin_status))
        .route("/api/admin/settings", post(api_admin_update_settings))
        .route(
            "/api/admin/approval-mode",
            post(api_admin_set_approval_mode),
        )
        .route("/api/admin/git-review", get(api_admin_git_review))
        .route("/api/admin/git-accept", post(api_admin_git_accept))
        .route("/api/admin/git-commit", post(api_admin_git_commit))
        .route("/api/admin/git-revert", post(api_admin_git_revert))
        .route("/api/admin/approvals", get(api_admin_approvals))
        .route("/api/admin/approvals/{id}/decide", post(api_admin_decide))
        .route("/api/admin/servers", get(api_admin_servers))
        .route("/api/admin/servers/{id}/logs", get(api_admin_server_logs))
        .route("/api/admin/servers/{id}/stop", post(api_admin_server_stop))
        .route("/api/admin/runs", get(api_admin_runs))
        .route(
            "/api/admin/stuck/{root}/dismiss",
            post(api_admin_stuck_dismiss),
        )
        .route("/api/admin/handoff", post(api_admin_handoff))
        .route("/api/admin/connector-brief", get(api_admin_connector_brief))
        .route("/api/admin/kill", post(api_admin_kill))
        .route("/api/admin/audit", get(api_admin_audit))
        .route(
            "/api/admin/rotate-credentials",
            post(api_admin_rotate_credentials),
        )
        .layer(middleware::from_fn_with_state(
            state.clone(),
            require_admin_host,
        ))
        .with_state(state)
}

async fn get_admin_home() -> Html<&'static str> {
    Html(ADMIN_HTML)
}

async fn api_admin_connector_brief() -> Json<serde_json::Value> {
    Json(json!({ "content": CONNECTOR_BRIEF_MD }))
}

async fn api_admin_status(State(state): State<AppState>) -> Json<serde_json::Value> {
    let cfg = state.config_snapshot();
    let dns_warning = state
        .dns_warning
        .read()
        .expect("dns warning lock poisoned")
        .clone();

    let mut root_health = BTreeMap::new();
    let mut progress_logs = BTreeMap::new();
    for (name, path) in &cfg.roots {
        root_health.insert(name.clone(), path.is_dir());
        progress_logs.insert(name.clone(), cfg.progress_config_for(name));
    }

    let active_servers_count = state
        .bg_servers
        .list()
        .into_iter()
        .filter(|s| s.running)
        .count();

    let connector_https_url = cfg
        .extra_agent_hosts
        .iter()
        .find(|h| !h.trim().is_empty())
        .map(|h| format!("https://{}", h.trim()));

    Json(json!({
        "status": "ok",
        "surface": "admin",
        "read_only": cfg.read_only,
        "approval_mode": cfg.approval_mode,
        "agent_url": format!("http://{}:{}", cfg.agent_host_alias, cfg.agent_port),
        "connector_https_url": connector_https_url,
        "tailscale_bind_addr": cfg.tailscale_bind_addr,
        "extra_agent_hosts": cfg.extra_agent_hosts,
        "admin_url": format!("http://127.0.0.1:{}", cfg.admin_port),
        "roots": cfg.roots,
        "root_health": root_health,
        "project_progress_logs": progress_logs,
        "default_progress_filename": cfg.default_progress_filename,
        "stuck_threshold": cfg.stuck_threshold,
        "stuck_roots": state.tasks.stuck_roots(),
        "active_servers_count": active_servers_count,
        "allow_external_reads_always": cfg.allow_external_reads_always,
        "external_read_roots": cfg.external_read_roots,
        "turbo_require_push_approval": cfg.turbo_require_push_approval,
        "command_allowlist": cfg.command_allowlist,
        "dns_warning": dns_warning,
    }))
}

#[derive(Deserialize)]
struct UpdateSettingsRequest {
    read_only: Option<bool>,
    approval_mode: Option<ApprovalMode>,
    tailscale_bind_addr: Option<String>,
    extra_agent_hosts: Option<Vec<String>>,
    roots: Option<BTreeMap<String, PathBuf>>,
    project_progress_logs: Option<BTreeMap<String, ProjectProgressConfig>>,
    default_progress_filename: Option<String>,
    stuck_threshold: Option<u32>,
    allow_external_reads_always: Option<bool>,
    external_read_roots: Option<Vec<PathBuf>>,
    turbo_require_push_approval: Option<bool>,
    command_allowlist: Option<Vec<String>>,
}

async fn api_admin_update_settings(
    State(state): State<AppState>,
    Json(req): Json<UpdateSettingsRequest>,
) -> Result<Json<serde_json::Value>, HarnessError> {
    let updated_cfg = {
        let mut cfg = state.config.write().expect("config rwlock poisoned");
        let mut candidate = cfg.clone();

        if let Some(ro) = req.read_only {
            candidate.read_only = ro;
        }
        if let Some(mode) = req.approval_mode {
            candidate.approval_mode = mode;
        }
        if let Some(ts) = req.tailscale_bind_addr {
            let trimmed = ts.trim().to_string();
            candidate.tailscale_bind_addr = if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            };
        }
        if let Some(hosts) = req.extra_agent_hosts {
            candidate.extra_agent_hosts = hosts
                .into_iter()
                .map(|h| h.trim().to_string())
                .filter(|h| !h.is_empty())
                .collect();
        }
        if let Some(roots) = req.roots {
            candidate.roots = roots;
            // Drop stale progress settings for removed roots
            candidate
                .project_progress_logs
                .retain(|k, _| candidate.roots.contains_key(k));
        }
        if let Some(logs) = req.project_progress_logs {
            candidate.project_progress_logs = logs;
        }
        if let Some(fname) = req.default_progress_filename {
            candidate.default_progress_filename = fname.trim().to_string();
        }
        if let Some(threshold) = req.stuck_threshold {
            candidate.stuck_threshold = threshold;
        }
        if let Some(ext_always) = req.allow_external_reads_always {
            candidate.allow_external_reads_always = ext_always;
        }
        if let Some(ext_roots) = req.external_read_roots {
            candidate.external_read_roots = ext_roots
                .into_iter()
                .filter(|p| !p.as_os_str().is_empty())
                .collect();
        }
        if let Some(push_req) = req.turbo_require_push_approval {
            candidate.turbo_require_push_approval = push_req;
        }
        if let Some(allowlist) = req.command_allowlist {
            candidate.command_allowlist = allowlist;
        }

        candidate.save(&state.config_path)?;
        *cfg = candidate.clone();
        candidate
    };

    state.audit.log(
        "admin_settings_updated",
        "admin",
        "human-operator",
        "ok",
        json!({
            "read_only": updated_cfg.read_only,
            "approval_mode": updated_cfg.approval_mode,
            "stuck_threshold": updated_cfg.stuck_threshold,
            "roots": updated_cfg.roots.keys().collect::<Vec<_>>(),
        }),
    );

    Ok(Json(json!({ "status": "ok" })))
}

#[derive(Deserialize)]
struct SetApprovalModeRequest {
    approval_mode: ApprovalMode,
}

async fn api_admin_set_approval_mode(
    State(state): State<AppState>,
    Json(req): Json<SetApprovalModeRequest>,
) -> Result<Json<serde_json::Value>, HarnessError> {
    {
        let mut cfg = state.config.write().expect("config rwlock poisoned");
        let mut candidate = cfg.clone();
        candidate.approval_mode = req.approval_mode;
        candidate.save(&state.config_path)?;
        *cfg = candidate;
    }

    state.audit.log(
        "admin_approval_mode_updated",
        "admin",
        "human-operator",
        "ok",
        json!({ "approval_mode": req.approval_mode }),
    );

    Ok(Json(json!({
        "status": "ok",
        "approval_mode": req.approval_mode,
    })))
}

#[derive(Deserialize)]
struct GitReviewQuery {
    root: String,
}

pub(crate) async fn run_git_args(
    repo_dir: &Path,
    args: &[&str],
) -> Result<std::process::Output, HarnessError> {
    let mut cmd = tokio::process::Command::new("git");
    cmd.args(args)
        .current_dir(repo_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.output()
        .await
        .map_err(|e| HarnessError::Internal(format!("failed to invoke git: {e}")))
}

async fn current_git_branch(repo_dir: &Path) -> String {
    match run_git_args(repo_dir, &["rev-parse", "--abbrev-ref", "HEAD"]).await {
        Ok(out) if out.status.success() => String::from_utf8_lossy(&out.stdout).trim().to_string(),
        _ => "(unknown)".to_string(),
    }
}

async fn api_admin_git_review(
    State(state): State<AppState>,
    Query(q): Query<GitReviewQuery>,
) -> Result<Json<serde_json::Value>, HarnessError> {
    let repo_dir = state.fs_jail().canonical_root(&q.root)?;
    let branch = current_git_branch(&repo_dir).await;

    let status_out = run_git_args(
        &repo_dir,
        &[
            "-c",
            "core.quotePath=false",
            "status",
            "--porcelain=v1",
            "--no-renames",
            "-uall",
        ],
    )
    .await?;
    if !status_out.status.success() {
        return Err(HarnessError::BadRequest(format!(
            "git status failed: {}",
            String::from_utf8_lossy(&status_out.stderr).trim()
        )));
    }

    let mut diff_out = run_git_args(
        &repo_dir,
        &["-c", "core.quotePath=false", "diff", "HEAD"],
    )
    .await?;
    if !diff_out.status.success() {
        diff_out = run_git_args(&repo_dir, &["-c", "core.quotePath=false", "diff"]).await?;
    }
    let full_diff = String::from_utf8_lossy(&diff_out.stdout);
    let diff_by_file = split_unified_git_diff_by_file(&full_diff);

    let status_text = String::from_utf8_lossy(&status_out.stdout);
    let mut files = Vec::new();
    let mut untracked = Vec::new();

    for line in status_text.lines() {
        if line.len() < 4 {
            continue;
        }
        let xy = &line[..2];
        let rel = line[3..].trim().trim_matches('"').to_string();
        if rel.is_empty() {
            continue;
        }
        if xy == "??" {
            untracked.push(rel.clone());
            files.push(json!({
                "path": rel,
                "status": "??",
                "tracked": false,
                "staged": false,
                "unstaged": true,
                "diff": "",
            }));
        } else {
            let x = &xy[..1];
            let y = &xy[1..2];
            let staged = x != " " && x != "?";
            let unstaged = y != " ";
            let is_new_staged = x == "A";
            let diff_str = diff_by_file.get(&rel).cloned().unwrap_or_default();
            files.push(json!({
                "path": rel,
                "status": xy.trim(),
                "tracked": !is_new_staged,
                "staged": staged,
                "unstaged": unstaged,
                "diff": diff_str,
            }));
        }
    }

    Ok(Json(json!({
        "root": q.root,
        "branch": branch,
        "files": files,
        "untracked": untracked,
    })))
}

#[derive(Deserialize)]
struct GitRevertRequest {
    root: String,
    rel_path: Option<String>,
}

async fn api_admin_git_revert(
    State(state): State<AppState>,
    Json(req): Json<GitRevertRequest>,
) -> Result<Json<serde_json::Value>, HarnessError> {
    let repo_dir = state.fs_jail().canonical_root(&req.root)?;

    let target_label = if let Some(ref rp) = req.rel_path {
        let clean = FsJail::sanitize_rel_path(rp)?;
        if clean.as_os_str().is_empty() {
            return Err(HarnessError::BadRequest(
                "rel_path must name a file (omit rel_path to revert all tracked files)".to_string(),
            ));
        }
        let norm = clean.to_string_lossy().replace('\\', "/");
        let mut out = run_git_args(&repo_dir, &["checkout", "HEAD", "--", &norm]).await?;
        if !out.status.success() {
            out = run_git_args(&repo_dir, &["checkout", "--", &norm]).await?;
        }
        if !out.status.success() {
            return Err(HarnessError::BadRequest(format!(
                "git checkout -- '{}' failed: {}",
                norm,
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        norm
    } else {
        let mut out = run_git_args(&repo_dir, &["checkout", "HEAD", "--", "."]).await?;
        if !out.status.success() {
            out = run_git_args(&repo_dir, &["checkout", "--", "."]).await?;
        }
        if !out.status.success() {
            return Err(HarnessError::BadRequest(format!(
                "git checkout -- . failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        "* (all tracked)".to_string()
    };

    state.audit.log(
        "admin_git_revert",
        "admin",
        "human-operator",
        "ok",
        json!({ "root": req.root, "reverted": target_label }),
    );

    Ok(Json(json!({
        "status": "ok",
        "root": req.root,
        "reverted": target_label,
    })))
}

#[derive(Deserialize)]
struct GitAcceptRequest {
    root: String,
    rel_path: Option<String>,
}

async fn api_admin_git_accept(
    State(state): State<AppState>,
    Json(req): Json<GitAcceptRequest>,
) -> Result<Json<serde_json::Value>, HarnessError> {
    let repo_dir = state.fs_jail().canonical_root(&req.root)?;

    let accepted_label = if let Some(ref rp) = req.rel_path {
        let clean = FsJail::sanitize_rel_path(rp)?;
        if clean.as_os_str().is_empty() {
            return Err(HarnessError::BadRequest(
                "rel_path must name a file (omit rel_path to accept all changes)".to_string(),
            ));
        }
        let norm = clean.to_string_lossy().replace('\\', "/");
        let out = run_git_args(&repo_dir, &["add", "--", &norm]).await?;
        if !out.status.success() {
            return Err(HarnessError::BadRequest(format!(
                "git add -- '{}' failed: {}",
                norm,
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        norm
    } else {
        let out = run_git_args(&repo_dir, &["add", "--", "."]).await?;
        if !out.status.success() {
            return Err(HarnessError::BadRequest(format!(
                "git add failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        "* (all changes)".to_string()
    };

    state.audit.log(
        "admin_git_accept",
        "admin",
        "human-operator",
        "ok",
        json!({ "root": req.root, "accepted": accepted_label }),
    );

    Ok(Json(json!({
        "status": "ok",
        "root": req.root,
        "accepted": accepted_label,
    })))
}

#[derive(Deserialize)]
struct GitCommitRequest {
    root: String,
    message: String,
}

async fn api_admin_git_commit(
    State(state): State<AppState>,
    Json(req): Json<GitCommitRequest>,
) -> Result<Json<serde_json::Value>, HarnessError> {
    let msg = req.message.trim();
    if msg.is_empty() {
        return Err(HarnessError::BadRequest(
            "commit message must not be empty".to_string(),
        ));
    }
    let repo_dir = state.fs_jail().canonical_root(&req.root)?;
    let out = run_git_args(&repo_dir, &["commit", "-m", msg]).await?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        return Err(HarnessError::BadRequest(format!(
            "git commit failed: {}",
            if !err.is_empty() { err } else { stdout }
        )));
    }
    let output_text = String::from_utf8_lossy(&out.stdout).trim().to_string();

    state.audit.log(
        "admin_git_commit",
        "admin",
        "human-operator",
        "ok",
        json!({ "root": req.root, "message": msg }),
    );

    Ok(Json(json!({
        "status": "ok",
        "root": req.root,
        "output": output_text,
    })))
}

async fn api_admin_approvals(State(state): State<AppState>) -> Json<serde_json::Value> {
    Json(json!({ "approvals": state.approvals.list() }))
}

#[derive(Deserialize)]
struct DecideRequest {
    approved: bool,
    note: Option<String>,
    /// Optional external approval scope: "once" (default), "always_folder", or "always_external".
    scope: Option<String>,
}

async fn api_admin_decide(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<DecideRequest>,
) -> Result<Json<serde_json::Value>, HarnessError> {
    let item = state.approvals.decide(&id, req.approved, req.note.clone())?;
    let scope_applied = req.scope.as_deref().unwrap_or("once");
    let mut executed_copy: Option<serde_json::Value> = None;

    if req.approved {
        if let crate::approval::ApprovalAction::ExternalRead {
            ref operation,
            ref source_path,
            ref dest_root,
            ref dest_rel_path,
            ..
        } = item.action
        {
            match scope_applied {
                "always_folder" => {
                    let p = Path::new(source_path);
                    let folder = if p.is_dir() {
                        p.to_path_buf()
                    } else {
                        p.parent()
                            .map(|par| par.to_path_buf())
                            .unwrap_or_else(|| p.to_path_buf())
                    };
                    let clean_folder = PathBuf::from(display_clean_path(&folder));
                    let mut cfg = state.config.write().expect("config rwlock poisoned");
                    let mut candidate = cfg.clone();
                    if !candidate
                        .external_read_roots
                        .iter()
                        .any(|r| r == &clean_folder)
                    {
                        candidate.external_read_roots.push(clean_folder);
                        candidate.save(&state.config_path)?;
                        *cfg = candidate;
                    }
                }
                "always_external" => {
                    let mut cfg = state.config.write().expect("config rwlock poisoned");
                    let mut candidate = cfg.clone();
                    candidate.allow_external_reads_always = true;
                    candidate.save(&state.config_path)?;
                    *cfg = candidate;
                }
                _ => {}
            }

            if operation == "copy" {
                if let (Some(dr), Some(drp)) = (dest_root, dest_rel_path) {
                    let cfg = state.config_snapshot();
                    if cfg.read_only {
                        return Err(HarnessError::ReadOnly);
                    }
                    let canonical = resolve_external_read_path(source_path, &state.home_dir)?;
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
                    state.fs_jail().atomic_write(dr, drp, &bytes, cfg.read_only)?;
                    state.approvals.mark_consumed(&id);

                    let clean_src = display_clean_path(&canonical);
                    let info = json!({
                        "source_path": clean_src,
                        "dest_root": dr,
                        "dest_rel_path": drp,
                        "bytes": bytes.len(),
                    });
                    state.audit.log(
                        "external_copy_auto_executed",
                        "admin",
                        "human-operator",
                        "ok",
                        info.clone(),
                    );
                    executed_copy = Some(info);
                }
            }
        }
    }

    state.audit.log(
        "approval_decision",
        "admin",
        "human-operator",
        if req.approved { "approved" } else { "rejected" },
        json!({ "approval_id": id, "scope": scope_applied, "note": req.note }),
    );
    Ok(Json(json!({ "approval": item, "executed_copy": executed_copy })))
}

async fn api_admin_servers(State(state): State<AppState>) -> Json<serde_json::Value> {
    Json(json!({ "servers": state.bg_servers.list() }))
}

#[derive(Deserialize)]
struct ServerLogsQuery {
    tail: Option<usize>,
}

async fn api_admin_server_logs(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    Query(q): Query<ServerLogsQuery>,
) -> Result<Json<serde_json::Value>, HarnessError> {
    let tail = q.tail.unwrap_or(150).min(500);
    let logs = state.bg_servers.logs(&id, tail)?;
    Ok(Json(json!(logs)))
}

async fn api_admin_server_stop(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<serde_json::Value>, HarnessError> {
    let summary = state.bg_servers.stop(&id)?;
    state.audit.log(
        "admin_server_stop",
        "admin",
        "human-operator",
        "ok",
        json!({ "server_id": summary.server_id, "root": summary.root }),
    );
    Ok(Json(json!(summary)))
}

#[derive(Deserialize)]
struct RunsQuery {
    limit: Option<usize>,
}

async fn api_admin_runs(
    State(state): State<AppState>,
    Query(q): Query<RunsQuery>,
) -> Json<serde_json::Value> {
    let limit = q.limit.unwrap_or(20).min(50);
    Json(json!({ "runs": state.tasks.recent_runs(limit) }))
}

async fn api_admin_stuck_dismiss(
    State(state): State<AppState>,
    AxumPath(root): AxumPath<String>,
) -> Json<serde_json::Value> {
    state.tasks.dismiss_root(&root);
    state.audit.log(
        "stuck_prompt_dismissed",
        "admin",
        "human-operator",
        "ok",
        json!({ "root": root }),
    );
    Json(json!({ "status": "ok", "root": root }))
}

#[derive(Deserialize)]
struct HandoffRequest {
    root: String,
    goal: Option<String>,
    notes: Option<String>,
    #[serde(default)]
    write_to_file: bool,
}

async fn api_admin_handoff(
    State(state): State<AppState>,
    Json(req): Json<HandoffRequest>,
) -> Result<Json<serde_json::Value>, HarnessError> {
    let cfg = state.config_snapshot();
    let jail = state.fs_jail();
    let repo_dir = jail.canonical_root(&req.root)?;
    let branch = current_git_branch(&repo_dir).await;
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
        "admin_handoff_generated",
        "admin",
        "human-operator",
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

async fn api_admin_kill(State(state): State<AppState>) -> Json<serde_json::Value> {
    let killed_process = state.active_job.kill_active();
    let stopped_servers = state.bg_servers.stop_all();
    state.tasks.clear_all_loops();
    state
        .approvals
        .cancel_all_pending("Killed by Human Admin kill switch");

    state.audit.log(
        "kill_switch_triggered",
        "admin",
        "human-operator",
        "killed",
        json!({
            "killed_process": killed_process,
            "stopped_servers": stopped_servers,
        }),
    );

    Json(json!({
        "status": "killed",
        "killed_process": killed_process,
        "stopped_servers": stopped_servers,
    }))
}

#[derive(Deserialize)]
struct AuditQuery {
    limit: Option<usize>,
}

async fn api_admin_audit(
    State(state): State<AppState>,
    Query(q): Query<AuditQuery>,
) -> Result<Json<serde_json::Value>, HarnessError> {
    let limit = q.limit.unwrap_or(100).min(1000);
    let events = state.audit.tail(limit)?;
    Ok(Json(json!({ "events": events })))
}

/// Non-leaking credential rotation: rotates the Argon2id password hash, signing key, and
/// connector bearer token on disk, revokes active Agent sessions, and writes new credentials ONLY
/// to `%USERPROFILE%\.muse-harness\rotated-credentials.txt`.
async fn api_admin_rotate_credentials(
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, HarnessError> {
    let out_file = {
        let mut secrets = state.secrets.write().expect("secrets rwlock poisoned");
        let file = secrets.rotate_agent_credentials(&state.secrets_path, &state.home_dir)?;
        state.audit.update_known_secrets(secrets.redactable_secrets());
        file
    };
    state.sessions.revoke_all();
    state.audit.log(
        "credentials_rotated",
        "admin",
        "human-operator",
        "ok",
        json!({ "sessions_revoked": true }),
    );
    Ok(Json(json!({
        "status": "rotated",
        "sessions_revoked": true,
        "credentials_file": display_clean_path(&out_file),
    })))
}

fn extract_diff_file_key(section: &str) -> Option<String> {
    let mut header_path: Option<String> = None;
    let mut minus_path: Option<String> = None;

    for line in section.lines() {
        if let Some(rest) = line.strip_prefix("diff --git ") {
            if let Some(after_a) = rest.strip_prefix("a/") {
                for (idx, _) in after_a.match_indices(" b/") {
                    if after_a[..idx] == after_a[idx + 3..] {
                        header_path = Some(after_a[..idx].to_string());
                        break;
                    }
                }
                if header_path.is_none() {
                    if let Some(idx) = after_a.rfind(" b/") {
                        header_path = Some(after_a[idx + 3..].to_string());
                    }
                }
            }
        } else if let Some(p) = line.strip_prefix("+++ b/") {
            return Some(p.trim_end_matches('\r').to_string());
        } else if let Some(p) = line.strip_prefix("--- a/") {
            minus_path = Some(p.trim_end_matches('\r').to_string());
        }
    }

    minus_path.or(header_path)
}

/// Split a multi-file `git diff` output into a map keyed by relative file path.
pub fn split_unified_git_diff_by_file(raw_diff: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let mut current = String::new();

    for line in raw_diff.split_inclusive('\n') {
        if line.starts_with("diff --git ") && !current.is_empty() {
            if let Some(key) = extract_diff_file_key(&current) {
                map.insert(key, std::mem::take(&mut current));
            } else {
                current.clear();
            }
        }
        current.push_str(line);
    }

    if !current.is_empty() {
        if let Some(key) = extract_diff_file_key(&current) {
            map.insert(key, current);
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_multi_file_git_diff_including_paths_with_spaces() {
        let sample = "\
diff --git a/src/main.rs b/src/main.rs
index 1111111..2222222 100644
--- a/src/main.rs
+++ b/src/main.rs
@@ -1 +1 @@
-old
+new
diff --git a/docs/my file.md b/docs/my file.md
index 3333333..4444444 100644
--- a/docs/my file.md
+++ b/docs/my file.md
@@ -1 +1 @@
-a
+b
";
        let map = split_unified_git_diff_by_file(sample);
        assert_eq!(map.len(), 2);
        assert!(map["src/main.rs"].contains("+new"));
        assert!(map["docs/my file.md"].contains("+b"));
    }
}
