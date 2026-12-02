use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, RwLock};

use chrono::Utc;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::HarnessError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub timestamp: String,
    pub event_type: String,
    pub surface: String,
    pub actor: String,
    pub outcome: String,
    pub details: Value,
}

pub struct AuditLogger {
    log_path: PathBuf,
    write_lock: Mutex<()>,
    known_secrets: RwLock<Vec<String>>,
    bearer_re: Regex,
    sk_key_re: Regex,
}

impl AuditLogger {
    pub fn new(home_dir: &Path, initial_secrets: Vec<String>) -> Result<Self, HarnessError> {
        fs::create_dir_all(home_dir)?;
        let log_path = home_dir.join("audit.log");
        Ok(Self {
            log_path,
            write_lock: Mutex::new(()),
            known_secrets: RwLock::new(initial_secrets),
            bearer_re: Regex::new(r"(?i)Bearer\s+[A-Za-z0-9._\-+/=]{8,}")
                .expect("valid bearer regex"),
            sk_key_re: Regex::new(r"\bsk-[A-Za-z0-9_\-]{12,}\b").expect("valid sk key regex"),
        })
    }

    pub fn update_known_secrets(&self, secrets: Vec<String>) {
        if let Ok(mut guard) = self.known_secrets.write() {
            *guard = secrets;
        }
    }

    pub fn log(
        &self,
        event_type: &str,
        surface: &str,
        actor: &str,
        outcome: &str,
        details: Value,
    ) {
        let sanitized_details = self.redact_value(details);
        let event = AuditEvent {
            timestamp: Utc::now().to_rfc3339(),
            event_type: event_type.to_string(),
            surface: surface.to_string(),
            actor: actor.to_string(),
            outcome: outcome.to_string(),
            details: sanitized_details,
        };
        let Ok(mut line) = serde_json::to_string(&event) else {
            return;
        };
        line = self.redact_str(&line);
        line.push('\n');

        if let Ok(_guard) = self.write_lock.lock() {
            if let Ok(mut f) = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.log_path)
            {
                let _ = f.write_all(line.as_bytes());
            }
        }
    }

    /// Read up to the last `limit` JSONL lines from `audit.log`.
    pub fn tail(&self, limit: usize) -> Result<Vec<AuditEvent>, HarnessError> {
        if !self.log_path.exists() {
            return Ok(Vec::new());
        }
        let file = fs::File::open(&self.log_path)?;
        let reader = BufReader::new(file);
        let mut all = Vec::new();
        for line in reader.lines().map_while(Result::ok) {
            if line.trim().is_empty() {
                continue;
            }
            if let Ok(ev) = serde_json::from_str::<AuditEvent>(&line) {
                all.push(ev);
            }
        }
        if all.len() > limit {
            Ok(all.split_off(all.len() - limit))
        } else {
            Ok(all)
        }
    }

    fn redact_value(&self, value: Value) -> Value {
        match value {
            Value::String(s) => Value::String(self.redact_str(&s)),
            Value::Array(arr) => Value::Array(arr.into_iter().map(|v| self.redact_value(v)).collect()),
            Value::Object(map) => {
                let redacted = map
                    .into_iter()
                    .map(|(k, v)| {
                        let lk = k.to_ascii_lowercase();
                        if lk.contains("password")
                            || lk.contains("secret")
                            || lk.contains("api_key")
                            || lk.contains("apikey")
                            || lk.contains("authorization")
                            || lk.contains("cookie")
                            || lk.contains("token")
                        {
                            (k, Value::String("[REDACTED]".to_string()))
                        } else {
                            (k, self.redact_value(v))
                        }
                    })
                    .collect();
                Value::Object(redacted)
            }
            other => other,
        }
    }

    fn redact_str(&self, input: &str) -> String {
        let mut out = input.to_string();
        if let Ok(secrets) = self.known_secrets.read() {
            for secret in secrets.iter() {
                if secret.len() >= 6 && out.contains(secret.as_str()) {
                    out = out.replace(secret.as_str(), "[REDACTED]");
                }
            }
        }
        out = self
            .bearer_re
            .replace_all(&out, "Bearer [REDACTED]")
            .into_owned();
        out = self.sk_key_re.replace_all(&out, "[REDACTED]").into_owned();
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tempfile::TempDir;

    #[test]
    fn redacts_secrets_and_sensitive_fields() {
        let dir = TempDir::new().unwrap();
        let secret = "super-secret-value-12345".to_string();
        let logger = AuditLogger::new(dir.path(), vec![secret.clone()]).unwrap();
        logger.log(
            "test_event",
            "agent",
            "muse-agent",
            "ok",
            json!({
                "password": "my-plain-password",
                "api_key": "sk-1234567890abcdef1234",
                "note": format!("leaked {} and Bearer abcdefgh123456 and sk-abcdefghijklmnop", secret),
            }),
        );

        let raw = fs::read_to_string(dir.path().join("audit.log")).unwrap();
        assert!(!raw.contains("my-plain-password"));
        assert!(!raw.contains(&secret));
        assert!(!raw.contains("sk-1234567890abcdef1234"));
        assert!(!raw.contains("sk-abcdefghijklmnop"));
        assert!(!raw.contains("abcdefgh123456"));
        assert!(raw.contains("[REDACTED]"));

        let events = logger.tail(10).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type, "test_event");
    }
}
