use std::fs;
use std::path::{Path, PathBuf};

use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use rand::distributions::Alphanumeric;
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::config::atomic_write_internal;
use crate::error::HarnessError;

pub const DEFAULT_AGENT_USERNAME: &str = "muse-agent";

#[derive(Debug, Clone)]
pub struct InitialCredentials {
    pub password: Option<String>,
    pub connector_token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretsStore {
    pub agent_username: String,
    pub agent_password_hash: String,
    pub session_signing_key: String,
    #[serde(default)]
    pub connector_bearer_token_hash: String,
    #[serde(default)]
    pub worker_api_key: Option<String>,
}

impl SecretsStore {
    /// Load `secrets.json` from `home_dir` or generate strong first-run credentials.
    /// Plaintext credentials are ONLY returned once on generation/upgrade so the user can save
    /// them in Muse's Secure Credentials Store / Custom Connector; never stored in plaintext.
    pub fn load_or_create(
        home_dir: &Path,
    ) -> Result<(Self, PathBuf, Option<InitialCredentials>), HarnessError> {
        fs::create_dir_all(home_dir)?;
        let secrets_path = home_dir.join("secrets.json");
        if secrets_path.exists() {
            let raw = fs::read_to_string(&secrets_path)?;
            let clean = raw.trim_start_matches('\u{feff}');
            let mut store: SecretsStore = serde_json::from_str(clean)
                .map_err(|e| HarnessError::Config(format!("failed to parse secrets.json: {e}")))?;

            if store.connector_bearer_token_hash.trim().is_empty() {
                let connector_token = generate_connector_bearer_token();
                store.connector_bearer_token_hash = hash_bearer_token(&connector_token);
                store.save(&secrets_path)?;
                let conn_file = home_dir.join("connector-credentials.txt");
                let notice = format!(
                    "Muse Local Harness - Generated Custom Connector Bearer Token\r\n\
                     Connector Bearer Token: {}\r\n\r\n\
                     Enter this in Muse's Custom Connector secure credential prompt,\r\n\
                     then delete this file if desired.\r\n",
                    connector_token
                );
                let _ = atomic_write_internal(&conn_file, notice.as_bytes());
                return Ok((
                    store,
                    secrets_path,
                    Some(InitialCredentials {
                        password: None,
                        connector_token: Some(connector_token),
                    }),
                ));
            }
            Ok((store, secrets_path, None))
        } else {
            let initial_password = generate_random_secret(28);
            let hash = hash_password(&initial_password)?;
            let signing_key = generate_hex_key(32);
            let connector_token = generate_connector_bearer_token();
            let connector_hash = hash_bearer_token(&connector_token);

            let store = SecretsStore {
                agent_username: DEFAULT_AGENT_USERNAME.to_string(),
                agent_password_hash: hash,
                session_signing_key: signing_key,
                connector_bearer_token_hash: connector_hash,
                worker_api_key: None,
            };
            store.save(&secrets_path)?;
            // Write initial credentials to a local user-only file in home_dir for onboarding convenience.
            let creds_file = home_dir.join("initial-credentials.txt");
            let notice = format!(
                "Muse Local Harness - Initial Agent Credentials\r\n\
                 Username: {}\r\n\
                 Password: {}\r\n\
                 Connector Bearer Token: {}\r\n\r\n\
                 Store Username/Password in Muse's Secure Credentials Store for http://musebridge.local:18790/login,\r\n\
                 or enter Connector Bearer Token in Muse's Custom Connector credential prompt,\r\n\
                 then delete this file if desired.\r\n",
                store.agent_username, initial_password, connector_token
            );
            let _ = atomic_write_internal(&creds_file, notice.as_bytes());
            Ok((
                store,
                secrets_path,
                Some(InitialCredentials {
                    password: Some(initial_password),
                    connector_token: Some(connector_token),
                }),
            ))
        }
    }

    pub fn save(&self, path: &Path) -> Result<(), HarnessError> {
        let serialized = serde_json::to_string_pretty(self)
            .map_err(|e| HarnessError::Internal(format!("failed to serialize secrets: {e}")))?;
        atomic_write_internal(path, serialized.as_bytes())
    }

    pub fn verify_agent_credentials(&self, username: &str, password: &str) -> bool {
        if username != self.agent_username {
            return false;
        }
        verify_password(password, &self.agent_password_hash)
    }

    /// Constant-time verification of the Custom Connector Bearer token against the stored SHA-256 hash.
    pub fn verify_connector_bearer_token(&self, token: &str) -> bool {
        let stored = self.connector_bearer_token_hash.trim();
        if stored.is_empty() || token.trim().is_empty() {
            return false;
        }
        let candidate = hash_bearer_token(token.trim());
        let a = stored.as_bytes();
        let b = candidate.as_bytes();
        a.len() == b.len() && bool::from(a.ct_eq(b))
    }

    /// Rotate agent password, signing key, and connector bearer token. Writes new credentials to a
    /// local user-restricted file (`rotated-credentials.txt`) rather than returning them over HTTP.
    pub fn rotate_agent_credentials(
        &mut self,
        secrets_path: &Path,
        home_dir: &Path,
    ) -> Result<PathBuf, HarnessError> {
        let new_password = generate_random_secret(28);
        let new_connector_token = generate_connector_bearer_token();
        self.agent_password_hash = hash_password(&new_password)?;
        self.session_signing_key = generate_hex_key(32);
        self.connector_bearer_token_hash = hash_bearer_token(&new_connector_token);
        self.save(secrets_path)?;

        let out_file = home_dir.join("rotated-credentials.txt");
        let notice = format!(
            "Muse Local Harness - Rotated Agent Credentials\r\n\
             Username: {}\r\n\
             Password: {}\r\n\
             Connector Bearer Token: {}\r\n\r\n\
             Update Muse's Secure Credentials Store / Custom Connector and delete this file when done.\r\n",
            self.agent_username, new_password, new_connector_token
        );
        atomic_write_internal(&out_file, notice.as_bytes())?;
        Ok(out_file)
    }

    /// Resolve effective worker API key: `secrets.json` takes precedence, then `DEEPSEEK_API_KEY`,
    /// then `WORKER_API_KEY`.
    pub fn effective_worker_api_key(&self) -> Option<String> {
        if let Some(ref k) = self.worker_api_key {
            if !k.trim().is_empty() {
                return Some(k.trim().to_string());
            }
        }
        for var in ["DEEPSEEK_API_KEY", "WORKER_API_KEY"] {
            if let Ok(val) = std::env::var(var) {
                if !val.trim().is_empty() {
                    return Some(val.trim().to_string());
                }
            }
        }
        None
    }

    /// Return a masked preview of the configured key (never the actual secret).
    pub fn masked_worker_api_key(&self) -> Option<String> {
        let key = self.effective_worker_api_key()?;
        let len = key.len();
        if len <= 8 {
            Some("****".to_string())
        } else {
            Some(format!("{}...{}", &key[..4], &key[len - 4..]))
        }
    }

    /// Collect secret strings that must always be redacted from logs.
    pub fn redactable_secrets(&self) -> Vec<String> {
        let mut out = vec![
            self.session_signing_key.clone(),
            self.connector_bearer_token_hash.clone(),
        ];
        if let Some(k) = self.effective_worker_api_key() {
            out.push(k);
        }
        out
    }
}

pub fn generate_connector_bearer_token() -> String {
    format!("mlh_{}", generate_hex_key(24))
}

pub fn hash_bearer_token(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn hash_password(password: &str) -> Result<String, HarnessError> {
    let salt = SaltString::generate(&mut OsRng);
    let argon2 = Argon2::default();
    argon2
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| HarnessError::Internal(format!("password hashing failed: {e}")))
}

pub fn verify_password(password: &str, phc_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(phc_hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

pub fn generate_random_secret(len: usize) -> String {
    rand::thread_rng()
        .sample_iter(&Alphanumeric)
        .take(len)
        .map(char::from)
        .collect()
}

pub fn generate_hex_key(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    rand::thread_rng().fill(&mut buf[..]);
    hex::encode(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn creates_verifies_and_rotates_credentials_and_bearer_token() {
        let dir = TempDir::new().unwrap();
        let (mut store, path, initial) = SecretsStore::load_or_create(dir.path()).unwrap();
        let creds = initial.expect("initial credentials generated on first run");
        let initial_pw = creds.password.unwrap();
        let initial_tok = creds.connector_token.unwrap();

        assert!(store.verify_agent_credentials(DEFAULT_AGENT_USERNAME, &initial_pw));
        assert!(!store.verify_agent_credentials(DEFAULT_AGENT_USERNAME, "wrong-password"));
        assert!(!store.verify_agent_credentials("other-user", &initial_pw));

        assert!(store.verify_connector_bearer_token(&initial_tok));
        assert!(!store.verify_connector_bearer_token("mlh_wrong_token"));
        assert!(!store.verify_connector_bearer_token(""));

        // Rotate credentials
        let rotated_file = store.rotate_agent_credentials(&path, dir.path()).unwrap();
        assert!(rotated_file.exists());
        // Old password and old connector token must no longer work
        assert!(!store.verify_agent_credentials(DEFAULT_AGENT_USERNAME, &initial_pw));
        assert!(!store.verify_connector_bearer_token(&initial_tok));
    }

    #[test]
    fn loads_secrets_json_with_utf8_bom() {
        let dir = TempDir::new().unwrap();
        let (_, path, _) = SecretsStore::load_or_create(dir.path()).unwrap();
        let raw = fs::read_to_string(&path).unwrap();
        fs::write(&path, format!("\u{feff}{raw}")).unwrap();

        let (reloaded, _, upgraded) = SecretsStore::load_or_create(dir.path()).unwrap();
        assert!(upgraded.is_none());
        assert!(!reloaded.connector_bearer_token_hash.is_empty());
    }
}
