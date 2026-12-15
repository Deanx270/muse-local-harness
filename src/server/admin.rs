use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::process::Stdio;

use axum::extract::{Path, Query, State};
use axum::http::header;
use axum::middleware;
use axum::response::{Html, IntoResponse};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;

use crate::config::{ApprovalMode, ReasoningEffort};
use crate::error::HarnessError;
use crate::escalation::{generate_escalation_brief, should_escalate_3_strike};
use crate::fs_jail::{display_clean_path, resolve_external_read_path, FsJail};
use crate::graphify::maybe_update_graphify;
use crate::runner::{capture_git_diff, run_command_in_dir};
use crate::server::host_guard::require_admin_host;
use crate::state::AppState;
use crate::tasks::TaskStatus;
use crate::worker::is_graphify_on_path;
use crate::worker::tools::reject_blackboard_bypass;

const ADMIN_HTML: &str = include_str!("../ui/admin.html");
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

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/favicon.ico", get(serve_logo))
        .route("/assets/logo.png", get(serve_logo))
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
        .route(
            "/api/admin/secrets/worker-key",
            post(api_admin_update_worker_key),
        )
        .route("/api/admin/approvals", get(api_admin_approvals))
        .route("/api/admin/approvals/{id}/decide", post(api_admin_decide))
        .route("/api/admin/tasks", get(api_admin_tasks))
        .route(
            "/api/admin/tasks/{id}/complete-manual",
            post(api_admin_complete_manual),
        )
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

async fn api_admin_status(State(state): State<AppState>) -> Json<serde_json::Value> {
    let cfg = state.config_snapshot();
    let masked_key = state
        .secrets
        .read()
        .expect("secrets rwlock poisoned")
        .masked_worker_api_key();
    let dns_warning = state
        .dns_warning
        .read()
        .expect("dns warning lock poisoned")
        .clone();

    Json(json!({
        "status": "ok",
        "surface": "admin",
        "execution_mode": state.execution_mode(),
        "read_only": cfg.read_only,
        "approval_mode": cfg.approval_mode,
        "agent_url": format!("http://{}:{}", cfg.agent_host_alias, cfg.agent_port),
        "tailscale_bind_addr": cfg.tailscale_bind_addr,
        "extra_agent_hosts": cfg.extra_agent_hosts,
        "admin_url": format!("http://127.0.0.1:{}", cfg.admin_port),
        "roots": cfg.roots,
        "allow_external_reads_always": cfg.allow_external_reads_always,
        "external_read_roots": cfg.external_read_roots,
        "turbo_require_push_approval": cfg.turbo_require_push_approval,
        "command_allowlist": cfg.command_allowlist,
        "graphify_enabled": cfg.graphify.enabled,
        "graphify_on_path": is_graphify_on_path(),
        "worker": {
            "base_url": cfg.worker.base_url,
            "model": cfg.worker.model,
            "reasoning_effort": cfg.worker.reasoning_effort,
            "max_turns": cfg.worker.max_turns,
            "max_cost_usd": cfg.worker.max_cost_usd,
            "allow_no_key_local": cfg.worker.allow_no_key_local,
        },
        "worker_api_key_configured": masked_key.is_some(),
        "worker_api_key_masked": masked_key,
        "dns_warning": dns_warning,
    }))
}

#[derive(Deserialize)]
struct WorkerSettingsPatch {
    base_url: Option<String>,
    model: Option<String>,
    reasoning_effort: Option<ReasoningEffort>,
    max_turns: Option<u32>,
    max_cost_usd: Option<f64>,
    allow_no_key_local: Option<bool>,
}

#[derive(Deserialize)]
struct UpdateSettingsRequest {
    read_only: Option<bool>,
    approval_mode: Option<ApprovalMode>,
    tailscale_bind_addr: Option<String>,
    extra_agent_hosts: Option<Vec<String>>,
    roots: Option<BTreeMap<String, PathBuf>>,
    allow_external_reads_always: Option<bool>,
    external_read_roots: Option<Vec<PathBuf>>,
    turbo_require_push_approval: Option<bool>,
    command_allowlist: Option<Vec<String>>,
    graphify_enabled: Option<bool>,
    worker: Option<WorkerSettingsPatch>,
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
        if let Some(ge) = req.graphify_enabled {
            candidate.graphify.enabled = ge;
        }
        if let Some(w) = req.worker {
            if let Some(url) = w.base_url {
                candidate.worker.base_url = url;
            }
            if let Some(m) = w.model {
                candidate.worker.model = m;
            }
            if let Some(eff) = w.reasoning_effort {
                candidate.worker.reasoning_effort = eff;
            }
            if let Some(mt) = w.max_turns {
                candidate.worker.max_turns = mt;
            }
            if let Some(mc) = w.max_cost_usd {
                candidate.worker.max_cost_usd = mc;
            }
            if let Some(nokey) = w.allow_no_key_local {
                candidate.worker.allow_no_key_local = nokey;
            }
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
            "graphify_enabled": updated_cfg.graphify.enabled,
            "roots": updated_cfg.roots.keys().collect::<Vec<_>>(),
        }),
    );

    Ok(Json(json!({ "status": "ok" })))
}

#[derive(Deserialize)]
struct UpdateWorkerKeyRequest {
    api_key: Option<String>,
}

async fn api_admin_update_worker_key(
    State(state): State<AppState>,
    Json(req): Json<UpdateWorkerKeyRequest>,
) -> Result<Json<serde_json::Value>, HarnessError> {
    let masked = {
        let mut secrets = state.secrets.write().expect("secrets rwlock poisoned");
        secrets.worker_api_key = req
            .api_key
            .map(|k| k.trim().to_string())
            .filter(|k| !k.is_empty());
        secrets.save(&state.secrets_path)?;
        state.audit.update_known_secrets(secrets.redactable_secrets());
        secrets.masked_worker_api_key()
    };

    state.audit.log(
        "worker_api_key_updated",
        "admin",
        "human-operator",
        "ok",
        json!({ "configured": masked.is_some() }),
    );

    Ok(Json(json!({
        "status": "ok",
        "configured": masked.is_some(),
        "masked": masked,
    })))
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

async fn run_git_args(
    repo_dir: &std::path::Path,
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

async fn api_admin_git_review(
    State(state): State<AppState>,
    Query(q): Query<GitReviewQuery>,
) -> Result<Json<serde_json::Value>, HarnessError> {
    let cfg = state.config_snapshot();
    let repo_dir = state.fs_jail().canonical_root(&q.root)?;

    let branch_out = run_git_args(&repo_dir, &["rev-parse", "--abbrev-ref", "HEAD"]).await?;
    let branch = if branch_out.status.success() {
        String::from_utf8_lossy(&branch_out.stdout).trim().to_string()
    } else {
        "(unknown)".to_string()
    };

    let exclude_spec = format!(":(exclude){}", cfg.blackboard_dir);
    let status_out = run_git_args(
        &repo_dir,
        &[
            "-c",
            "core.quotePath=false",
            "status",
            "--porcelain=v1",
            "--no-renames",
            "-uall",
            "--",
            ".",
            &exclude_spec,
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
        &[
            "-c",
            "core.quotePath=false",
            "diff",
            "HEAD",
            "--",
            ".",
            &exclude_spec,
        ],
    )
    .await?;
    if !diff_out.status.success() {
        diff_out = run_git_args(
            &repo_dir,
            &[
                "-c",
                "core.quotePath=false",
                "diff",
                "--",
                ".",
                &exclude_spec,
            ],
        )
        .await?;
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
            let diff_str = diff_by_file.get(&rel).cloned().unwrap_or_default();
            files.push(json!({
                "path": rel,
                "status": xy.trim(),
                "tracked": true,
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
    let cfg = state.config_snapshot();
    let repo_dir = state.fs_jail().canonical_root(&req.root)?;

    let target_label = if let Some(ref rp) = req.rel_path {
        reject_blackboard_bypass(&cfg.blackboard_dir, rp)?;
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
    let cfg = state.config_snapshot();
    let repo_dir = state.fs_jail().canonical_root(&req.root)?;

    let accepted_label = if let Some(ref rp) = req.rel_path {
        reject_blackboard_bypass(&cfg.blackboard_dir, rp)?;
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
        let exclude_spec = format!(":(exclude){}", cfg.blackboard_dir);
        let out = run_git_args(&repo_dir, &["add", "--", ".", &exclude_spec]).await?;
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
    Path(id): Path<String>,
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
                    let p = std::path::Path::new(source_path);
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
                    reject_blackboard_bypass(&cfg.blackboard_dir, drp)?;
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

async fn api_admin_tasks(State(state): State<AppState>) -> Json<serde_json::Value> {
    Json(json!({ "tasks": state.tasks.list() }))
}

#[derive(Deserialize)]
struct CompleteManualRequest {
    notes: Option<String>,
}

async fn api_admin_complete_manual(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<CompleteManualRequest>,
) -> Result<Json<serde_json::Value>, HarnessError> {
    let task = state
        .tasks
        .get(&id)
        .ok_or_else(|| HarnessError::NotFound(format!("task '{id}' not found")))?;
    if task.status == TaskStatus::Escalated3Strike {
        return Err(HarnessError::Forbidden(
            "Task is frozen by the 3-strike circuit breaker (ESCALATED_3_STRIKE); inspect ESCALATION.md".to_string(),
        ));
    }
    if task.status != TaskStatus::WaitingManualHandoff && task.status != TaskStatus::Failed {
        return Err(HarnessError::BadRequest(format!(
            "task '{id}' is not waiting for manual handoff (status={:?})",
            task.status
        )));
    }

    let cfg = state.config_snapshot();
    let jail = state.fs_jail();
    let repo_dir = jail.canonical_root(&task.root)?;

    let mut verify_output_str = None;
    let mut verify_ok = true;
    if let Some(ref cmd) = task.verify_command {
        if !cmd.trim().is_empty() {
            let out = run_command_in_dir(
                &repo_dir,
                cmd,
                cfg.command_timeout_secs,
                cfg.limits.max_output_tail_lines,
                Some(&state.active_job),
            )
            .await?;
            verify_ok = out.succeeded();
            verify_output_str = Some(format!(
                "command: {}\nexit_code: {:?}\ntimed_out: {}\n{}",
                out.command,
                out.exit_code,
                out.timed_out,
                out.combined_tail()
            ));
        }
    }

    if verify_ok {
        let _ = maybe_update_graphify(&cfg, &repo_dir, Some(&state.active_job)).await;
    }

    let diff = capture_git_diff(
        &repo_dir,
        &cfg.blackboard_dir,
        cfg.limits.max_output_tail_lines,
    )
    .await;

    let updated = state.tasks.update(&id, |rec| {
        rec.human_notes = req.notes.clone();
        rec.git_diff = Some(diff.clone());
        rec.verify_output = verify_output_str.clone();
        if verify_ok {
            rec.status = TaskStatus::Completed;
            rec.consecutive_failures = 0;
            rec.summary = Some(
                req.notes
                    .clone()
                    .unwrap_or_else(|| "Manual handoff completed and diff captured.".to_string()),
            );
        } else {
            let cmd_label = rec.verify_command.clone().unwrap_or_default();
            if rec.last_failed_command.as_deref() == Some(cmd_label.as_str()) {
                rec.consecutive_failures += 1;
            } else {
                rec.last_failed_command = Some(cmd_label);
                rec.consecutive_failures = 1;
            }
            if let Some(ref vo) = verify_output_str {
                rec.recent_failures.push(vo.clone());
            }
            rec.status = TaskStatus::Failed;
            rec.summary = Some("Manual handoff verification failed.".to_string());
        }
    })?;

    let final_task = if let Some(trigger_reason) = should_escalate_3_strike(&updated) {
        let (esc_path, esc_md) =
            generate_escalation_brief(&jail, &cfg, &updated, &repo_dir, &trigger_reason, &diff)?;
        let frozen = state.tasks.update(&id, |rec| {
            rec.tier = 3;
            rec.status = TaskStatus::Escalated3Strike;
            rec.escalation_path = Some(esc_path.clone());
            rec.escalation_content = Some(esc_md.clone());
            rec.summary = Some(format!("ESCALATED (3-Strike): {trigger_reason}"));
        })?;
        state.audit.log(
            "three_strike_escalation",
            "admin",
            "system",
            "escalated",
            json!({ "task_id": id, "tier": 3, "reason": trigger_reason, "escalation_path": esc_path }),
        );
        frozen
    } else {
        updated
    };

    state.audit.log(
        "manual_handoff_completed",
        "admin",
        "human-operator",
        if verify_ok { "ok" } else { "verify_failed" },
        json!({ "task_id": id, "root": final_task.root, "status": final_task.status }),
    );

    Ok(Json(json!({ "task": final_task })))
}

async fn api_admin_kill(State(state): State<AppState>) -> Json<serde_json::Value> {
    let killed_process = state.active_job.kill_active();
    let stopped_servers = state.bg_servers.stop_all();
    let killed_tasks = state.tasks.kill_active_tasks();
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
            "killed_tasks": killed_tasks,
        }),
    );

    Json(json!({
        "status": "killed",
        "killed_process": killed_process,
        "stopped_servers": stopped_servers,
        "killed_tasks": killed_tasks,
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

/// Non-leaking credential rotation: rotates the Argon2id password hash & signing key on disk,
/// revokes all active Agent sessions, and writes the new credentials ONLY to a local file in
/// `%USERPROFILE%\.muse-harness\rotated-credentials.txt` (never returned in HTTP responses).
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
