use axum::body::Body;
use axum::extract::State;
use axum::http::{header, Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde_json::json;

use crate::state::AppState;

/// Strict `Host` header validator for the Agent Port (`http://musebridge.local:<agent_port>`
/// or optional configured `tailscale_bind_addr`).
/// Rejects `127.0.0.1`, `localhost`, missing `Host`, or any mismatched host/port with 403.
pub async fn require_agent_host(
    State(state): State<AppState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let allowed = state.config_snapshot().allowed_agent_host_headers();
    validate_host_in(&state, "agent", &allowed, req, next).await
}

/// Strict `Host` header validator for the Admin Port (`http://127.0.0.1:<admin_port>`).
/// Rejects `musebridge.local`, `localhost`, missing `Host`, or any mismatched host/port with 403.
pub async fn require_admin_host(
    State(state): State<AppState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let allowed = vec![state.config_snapshot().expected_admin_host_header()];
    validate_host_in(&state, "admin", &allowed, req, next).await
}

async fn validate_host_in(
    state: &AppState,
    surface: &str,
    allowed: &[String],
    req: Request<Body>,
    next: Next,
) -> Response {
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_ascii_lowercase());

    match host {
        Some(ref h) if allowed.iter().any(|a| a == h) => next.run(req).await,
        other => {
            state.audit.log(
                "host_header_rejected",
                surface,
                "anonymous",
                "blocked",
                json!({
                    "allowed_hosts": allowed,
                    "received_host": other,
                    "path": req.uri().path(),
                }),
            );
            (
                StatusCode::FORBIDDEN,
                axum::Json(json!({
                    "error": "forbidden: invalid Host header for this surface",
                    "status": 403
                })),
            )
                .into_response()
        }
    }
}
