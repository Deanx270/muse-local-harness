use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use crate::approval::{
    evaluate_policy, ApprovalAction, ApprovalQueue, ApprovalStatus, PolicyVerdict,
};
use crate::audit::AuditLogger;
use crate::auth::SessionStore;
use crate::bg_server::BackgroundServerManager;
use crate::config::AppConfig;
use crate::error::HarnessError;
use crate::fs_jail::FsJail;
use crate::runner::ActiveJobController;
use crate::secrets::SecretsStore;
use crate::tasks::TaskStore;

#[derive(Clone)]
pub struct AppState {
    pub home_dir: PathBuf,
    pub config_path: PathBuf,
    pub secrets_path: PathBuf,
    pub config: Arc<RwLock<AppConfig>>,
    pub secrets: Arc<RwLock<SecretsStore>>,
    pub sessions: Arc<SessionStore>,
    pub audit: Arc<AuditLogger>,
    pub approvals: Arc<ApprovalQueue>,
    pub tasks: Arc<TaskStore>,
    pub active_job: Arc<ActiveJobController>,
    pub bg_servers: Arc<BackgroundServerManager>,
    pub dns_warning: Arc<RwLock<Option<String>>>,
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
            approvals: Arc::new(ApprovalQueue::new()),
            tasks: Arc::new(TaskStore::new()),
            active_job: Arc::new(ActiveJobController::new()),
            bg_servers: Arc::new(BackgroundServerManager::new()),
            dns_warning: Arc::new(RwLock::new(None)),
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

    /// Gate an action through the tiered approval policy. If human approval is required,
    /// enqueues the item in `ApprovalQueue` and awaits the human decision.
    pub async fn gate_action(
        &self,
        action: ApprovalAction,
        projected_cost_usd: Option<f64>,
    ) -> Result<(), HarnessError> {
        let cfg = self.config_snapshot();
        match evaluate_policy(&cfg, &action, projected_cost_usd) {
            PolicyVerdict::AutoApprove => Ok(()),
            PolicyVerdict::HardBlock(reason) => {
                self.audit.log(
                    "policy_hard_block",
                    "policy",
                    "system",
                    "blocked",
                    serde_json::json!({ "reason": reason, "action": action }),
                );
                Err(HarnessError::Forbidden(reason))
            }
            PolicyVerdict::RequireHumanApproval(reason) => {
                let (item, notify) = self.approvals.enqueue(action.clone(), reason.clone());
                self.audit.log(
                    "approval_requested",
                    "policy",
                    "system",
                    "pending",
                    serde_json::json!({ "approval_id": item.id, "reason": reason }),
                );
                loop {
                    if let Some(current) = self.approvals.get(&item.id) {
                        match current.status {
                            ApprovalStatus::Approved => return Ok(()),
                            ApprovalStatus::Rejected => {
                                let note = current
                                    .decision_note
                                    .unwrap_or_else(|| "rejected by human operator".to_string());
                                return Err(HarnessError::Forbidden(format!(
                                    "action rejected: {note}"
                                )));
                            }
                            ApprovalStatus::Pending => {}
                        }
                    }
                    notify.notified().await;
                }
            }
        }
    }
}
