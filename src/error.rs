use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::json;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum HarnessError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("authentication failed: {0}")]
    Unauthorized(String),

    #[error("forbidden: {0}")]
    Forbidden(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("bad request: {0}")]
    BadRequest(String),

    #[error("payload too large: {0}")]
    PayloadTooLarge(String),

    #[error("path violation: {0}")]
    PathViolation(String),

    #[error("read-only mode is enabled; write rejected")]
    ReadOnly,

    #[error("internal error: {0}")]
    Internal(String),
}

impl HarnessError {
    pub fn status_code(&self) -> StatusCode {
        match self {
            HarnessError::Config(_) | HarnessError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
            HarnessError::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            HarnessError::Forbidden(_)
            | HarnessError::PathViolation(_)
            | HarnessError::ReadOnly => StatusCode::FORBIDDEN,
            HarnessError::NotFound(_) => StatusCode::NOT_FOUND,
            HarnessError::BadRequest(_) => StatusCode::BAD_REQUEST,
            HarnessError::PayloadTooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
        }
    }
}

impl IntoResponse for HarnessError {
    fn into_response(self) -> Response {
        let status = self.status_code();
        let body = json!({
            "error": self.to_string(),
            "status": status.as_u16(),
        });
        (status, axum::Json(body)).into_response()
    }
}

impl From<std::io::Error> for HarnessError {
    fn from(err: std::io::Error) -> Self {
        HarnessError::Internal(err.to_string())
    }
}
