use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use crate::audit::AuditLogger;
use crate::auth::SessionStore;
use crate::config::AppConfig;
use crate::fs_jail::FsJail;
use crate::secrets::SecretsStore;

#[derive(Clone)]
pub struct AppState {
    pub home_dir: PathBuf,
    pub config_path: PathBuf,
    pub secrets_path: PathBuf,
    pub config: Arc<RwLock<AppConfig>>,
    pub secrets: Arc<RwLock<SecretsStore>>,
    pub sessions: Arc<SessionStore>,
    pub audit: Arc<AuditLogger>,
}

impl AppState {
    pub fn new(
        home_dir: PathBuf,
        config_path: PathBuf,
        secrets_path: PathBuf,
        config: AppConfig,
        secrets: SecretsStore,
        audit: AuditLogger,
    ) -> Self {
        Self {
            home_dir,
            config_path,
            secrets_path,
            config: Arc::new(RwLock::new(config)),
            secrets: Arc::new(RwLock::new(secrets)),
            sessions: Arc::new(SessionStore::new()),
            audit: Arc::new(audit),
        }
    }

    pub fn config_snapshot(&self) -> AppConfig {
        self.config
            .read()
            .expect("config rwlock poisoned")
            .clone()
    }

    pub fn fs_jail(&self) -> FsJail {
        let cfg = self.config_snapshot();
        FsJail::new(cfg.roots, cfg.limits)
    }

    pub fn execution_mode(&self) -> &'static str {
        let cfg = self.config_snapshot();
        let has_key = self
            .secrets
            .read()
            .expect("secrets rwlock poisoned")
            .effective_worker_api_key()
            .is_some();
        if has_key || cfg.worker.allow_no_key_local {
            "API_WORKER"
        } else {
            "MANUAL_HANDOFF"
        }
    }
}
