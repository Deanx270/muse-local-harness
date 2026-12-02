use axum::body::Body;
use axum::extract::{Form, State};
use axum::http::{header, HeaderMap, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::auth::{
    build_agent_session_cookie, build_clear_session_cookie, extract_session_cookie,
};
use crate::error::HarnessError;
use crate::server::host_guard::require_agent_host;
use crate::state::AppState;

const LOGIN_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Muse Local Harness - Sign In</title>
<style>
body { font-family: sans-serif; max-width: 460px; margin: 40px auto; padding: 0 16px; }
label { display: block; margin-top: 12px; font-weight: 600; }
input { width: 100%; padding: 8px; margin-top: 4px; box-sizing: border-box; }
button { margin-top: 16px; padding: 8px 16px; }
.err { color: #b00020; margin-top: 12px; }
</style>
</head>
<body>
<h1>Muse Local Harness</h1>
<p>Sign in with your Muse Secure Credentials Store entry.</p>
<form method="post" action="/login" id="login-form" data-testid="login-form">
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
        .route("/login", get(get_login).post(post_login))
        .route("/logout", post(post_logout));

    let protected_routes = Router::new()
        .route("/", get(get_agent_home))
        .route("/api/health", get(api_health))
        .route("/api/roots", get(api_roots))
        .route("/api/fs/read", post(api_fs_read))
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

    state.audit.log(
        "agent_auth_required",
        "agent",
        "anonymous",
        "denied",
        json!({ "path": req.uri().path() }),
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

async fn post_login(
    State(state): State<AppState>,
    Form(form): Form<LoginForm>,
) -> Response {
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

async fn get_agent_home(State(state): State<AppState>) -> Html<String> {
    let cfg = state.config_snapshot();
    let mode = state.execution_mode();
    let roots = if cfg.roots.is_empty() {
        "(none configured)".to_string()
    } else {
        cfg.roots.keys().cloned().collect::<Vec<_>>().join(", ")
    };

    Html(format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Muse Local Harness - Agent Bridge</title></head>
<body>
<h1>Muse Local Harness (Agent Bridge)</h1>
<p id="execution-mode" data-testid="execution-mode">Execution Mode: <strong>{mode}</strong></p>
<p id="read-only-status" data-testid="read-only-status">Read-Only Mode: <strong>{}</strong></p>
<p id="roots-list" data-testid="roots-list">Configured Roots: <code>{roots}</code></p>
<form method="post" action="/logout"><button type="submit" id="logout-btn">Sign Out</button></form>
</body>
</html>"#,
        cfg.read_only
    ))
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
