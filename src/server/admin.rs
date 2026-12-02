use axum::extract::{Query, State};
use axum::middleware;
use axum::response::Html;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;

use crate::error::HarnessError;
use crate::server::host_guard::require_admin_host;
use crate::state::AppState;

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(get_admin_home))
        .route("/api/admin/status", get(api_admin_status))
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

async fn get_admin_home(State(state): State<AppState>) -> Html<String> {
    let cfg = state.config_snapshot();
    let mode = state.execution_mode();
    Html(format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Muse Local Harness - Admin Control Panel</title></head>
<body>
<h1>Muse Local Harness (Human Admin Control Panel)</h1>
<p>Surface: <code>127.0.0.1:{}</code> (strictly isolated from Muse)</p>
<p>Execution Mode: <strong>{mode}</strong> | Read-Only: <strong>{}</strong> | Graphify: <strong>{}</strong></p>
</body>
</html>"#,
        cfg.admin_port, cfg.read_only, cfg.graphify.enabled
    ))
}

async fn api_admin_status(State(state): State<AppState>) -> Json<serde_json::Value> {
    let cfg = state.config_snapshot();
    let masked_key = state
        .secrets
        .read()
        .expect("secrets rwlock poisoned")
        .masked_worker_api_key();

    Json(json!({
        "status": "ok",
        "surface": "admin",
        "execution_mode": state.execution_mode(),
        "read_only": cfg.read_only,
        "approval_mode": cfg.approval_mode,
        "agent_url": format!("http://{}:{}", cfg.agent_host_alias, cfg.agent_port),
        "admin_url": format!("http://127.0.0.1:{}", cfg.admin_port),
        "roots": cfg.roots,
        "graphify_enabled": cfg.graphify.enabled,
        "worker_api_key_configured": masked_key.is_some(),
        "worker_api_key_masked": masked_key,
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
        "credentials_file": out_file.to_string_lossy(),
    })))
}
