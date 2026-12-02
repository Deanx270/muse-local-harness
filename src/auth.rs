use std::collections::HashMap;
use std::sync::RwLock;

use chrono::{DateTime, Duration, Utc};

use crate::secrets::generate_hex_key;

pub const AGENT_SESSION_COOKIE_NAME: &str = "muse_session";
const SESSION_TTL_HOURS: i64 = 12;

#[derive(Debug, Clone)]
pub struct SessionInfo {
    pub username: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Default)]
pub struct SessionStore {
    sessions: RwLock<HashMap<String, SessionInfo>>,
}

impl SessionStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn create_session(&self, username: &str) -> String {
        let token = generate_hex_key(32);
        let now = Utc::now();
        let info = SessionInfo {
            username: username.to_string(),
            created_at: now,
            expires_at: now + Duration::hours(SESSION_TTL_HOURS),
        };
        if let Ok(mut guard) = self.sessions.write() {
            guard.insert(token.clone(), info);
        }
        token
    }

    pub fn validate(&self, token: &str) -> Option<SessionInfo> {
        let now = Utc::now();
        let maybe_info = self
            .sessions
            .read()
            .ok()
            .and_then(|guard| guard.get(token).cloned());

        match maybe_info {
            Some(info) if info.expires_at > now => Some(info),
            Some(_) => {
                self.revoke(token);
                None
            }
            None => None,
        }
    }

    pub fn revoke(&self, token: &str) {
        if let Ok(mut guard) = self.sessions.write() {
            guard.remove(token);
        }
    }

    /// Invalidate all active sessions (called on credential rotation).
    pub fn revoke_all(&self) {
        if let Ok(mut guard) = self.sessions.write() {
            guard.clear();
        }
    }
}

/// Extract `muse_session` value from an HTTP `Cookie` header.
pub fn extract_session_cookie(cookie_header: &str) -> Option<String> {
    for part in cookie_header.split(';') {
        let trimmed = part.trim();
        if let Some((name, value)) = trimmed.split_once('=') {
            if name.trim() == AGENT_SESSION_COOKIE_NAME {
                let v = value.trim();
                if !v.is_empty() {
                    return Some(v.to_string());
                }
            }
        }
    }
    None
}

/// Extract the token from an `Authorization: Bearer <token>` header (case-insensitive scheme).
pub fn extract_bearer_token(auth_header: &str) -> Option<&str> {
    let trimmed = auth_header.trim();
    let (scheme, rest) = trimmed.split_once(char::is_whitespace)?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = rest.trim();
    if token.is_empty() {
        None
    } else {
        Some(token)
    }
}

/// Build the `Set-Cookie` header value for the plain-HTTP Agent Port (`http://musebridge.local:18790`).
/// CRITICAL: Explicitly sets `HttpOnly; SameSite=Lax; Path=/` and OMITS `Secure`, because Chromium
/// drops `Secure` cookies over plain HTTP on non-loopback hostnames like `musebridge.local`.
pub fn build_agent_session_cookie(token: &str) -> String {
    format!(
        "{AGENT_SESSION_COOKIE_NAME}={token}; HttpOnly; SameSite=Lax; Path=/"
    )
}

pub fn build_clear_session_cookie() -> String {
    format!(
        "{AGENT_SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookie_omits_secure_flag_and_sets_httponly_samesite_lax() {
        let cookie = build_agent_session_cookie("abc123");
        assert!(cookie.contains("HttpOnly"));
        assert!(cookie.contains("SameSite=Lax"));
        assert!(cookie.contains("Path=/"));
        assert!(!cookie.to_ascii_lowercase().contains("secure"));
    }

    #[test]
    fn session_lifecycle_and_revoke_all() {
        let store = SessionStore::new();
        let token = store.create_session("muse-agent");
        assert!(store.validate(&token).is_some());
        store.revoke_all();
        assert!(store.validate(&token).is_none());
    }

    #[test]
    fn extracts_bearer_token_case_insensitively() {
        assert_eq!(
            extract_bearer_token("Bearer mlh_abc123"),
            Some("mlh_abc123")
        );
        assert_eq!(
            extract_bearer_token("  bearer   mlh_xyz789  "),
            Some("mlh_xyz789")
        );
        assert_eq!(extract_bearer_token("Basic dXNlcjpwYXNz"), None);
        assert_eq!(extract_bearer_token("Bearer   "), None);
    }
}
