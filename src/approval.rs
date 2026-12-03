use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::sync::{Arc, RwLock};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use similar::TextDiff;
use tokio::sync::Notify;

use crate::config::{AppConfig, ApprovalMode};
use crate::error::HarnessError;
use crate::fs_jail::is_path_in_external_roots;
use crate::runner::{is_command_allowlisted, is_destructive_git_command, is_git_push_command};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ApprovalAction {
    FilePatch {
        root: String,
        rel_path: String,
        #[serde(skip_serializing)]
        new_content: String,
        unified_diff: String,
    },
    RunCommand {
        root: String,
        command: String,
    },
    LaunchWorker {
        task_id: String,
        root: String,
        prompt: String,
        mode: String,
    },
    ExternalRead {
        operation: String,
        source_path: String,
        dest_root: Option<String>,
        dest_rel_path: Option<String>,
        reason: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalStatus {
    Pending,
    Approved,
    Rejected,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalItem {
    pub id: String,
    pub action: ApprovalAction,
    pub status: ApprovalStatus,
    pub reason: String,
    pub decision_note: Option<String>,
    pub created_at: DateTime<Utc>,
    pub decided_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyVerdict {
    AutoApprove,
    RequireHumanApproval(String),
    HardBlock(String),
}

pub fn build_unified_diff(rel_path: &str, old_content: &str, new_content: &str) -> String {
    TextDiff::from_lines(old_content, new_content)
        .unified_diff()
        .context_radius(3)
        .header(&format!("a/{rel_path}"), &format!("b/{rel_path}"))
        .to_string()
}

/// Evaluate whether an action is auto-approved, requires human approval, or is hard-blocked.
/// Hard blocks are NEVER overridable even in `CautiousAutoApprove`.
pub fn evaluate_policy(
    cfg: &AppConfig,
    action: &ApprovalAction,
    projected_cost_usd: Option<f64>,
) -> PolicyVerdict {
    match action {
        ApprovalAction::FilePatch { root, .. } => {
            if cfg.read_only {
                return PolicyVerdict::HardBlock(
                    "read_only mode is enabled; file patches are hard-blocked".to_string(),
                );
            }
            if !cfg.roots.contains_key(root) {
                return PolicyVerdict::HardBlock(format!(
                    "root '{root}' is not in the whitelisted roots"
                ));
            }
            match cfg.approval_mode {
                ApprovalMode::Strict => PolicyVerdict::RequireHumanApproval(
                    "Strict mode requires approval for file patches".to_string(),
                ),
                ApprovalMode::CautiousAutoApprove | ApprovalMode::Turbo => {
                    if let Some(cost) = projected_cost_usd {
                        if cost > cfg.worker.max_cost_usd {
                            return PolicyVerdict::HardBlock(format!(
                                "projected cost ${cost:.4} exceeds max_cost_usd (${:.4})",
                                cfg.worker.max_cost_usd
                            ));
                        }
                    }
                    PolicyVerdict::AutoApprove
                }
            }
        }
        ApprovalAction::RunCommand { root, command } => {
            if !cfg.roots.contains_key(root) {
                return PolicyVerdict::HardBlock(format!(
                    "root '{root}' is not in the whitelisted roots"
                ));
            }
            let allowlisted = is_command_allowlisted(command, &cfg.command_allowlist);
            match cfg.approval_mode {
                ApprovalMode::Strict => PolicyVerdict::RequireHumanApproval(
                    "Strict mode requires approval before running commands".to_string(),
                ),
                ApprovalMode::CautiousAutoApprove => {
                    if allowlisted {
                        PolicyVerdict::AutoApprove
                    } else {
                        PolicyVerdict::RequireHumanApproval(
                            "Command is not in command_allowlist or contains shell chaining"
                                .to_string(),
                        )
                    }
                }
                ApprovalMode::Turbo => {
                    if is_destructive_git_command(command) {
                        PolicyVerdict::RequireHumanApproval(
                            "Destructive git command requires explicit human approval even in Turbo mode"
                                .to_string(),
                        )
                    } else if cfg.turbo_require_push_approval && is_git_push_command(command) {
                        PolicyVerdict::RequireHumanApproval(
                            "git push requires human approval (turbo_require_push_approval is enabled)"
                                .to_string(),
                        )
                    } else {
                        PolicyVerdict::AutoApprove
                    }
                }
            }
        }
        ApprovalAction::LaunchWorker { root, .. } => {
            if !cfg.roots.contains_key(root) {
                return PolicyVerdict::HardBlock(format!(
                    "root '{root}' is not in the whitelisted roots"
                ));
            }
            if let Some(cost) = projected_cost_usd {
                if cost > cfg.worker.max_cost_usd {
                    return PolicyVerdict::HardBlock(format!(
                        "requested max_cost_usd ${cost:.4} exceeds configured hard cap ${:.4}",
                        cfg.worker.max_cost_usd
                    ));
                }
            }
            match cfg.approval_mode {
                ApprovalMode::Strict => PolicyVerdict::RequireHumanApproval(
                    "Strict mode requires approval before launching a worker task".to_string(),
                ),
                ApprovalMode::CautiousAutoApprove | ApprovalMode::Turbo => {
                    PolicyVerdict::AutoApprove
                }
            }
        }
        ApprovalAction::ExternalRead {
            source_path,
            dest_root,
            ..
        } => {
            if let Some(root) = dest_root {
                if cfg.read_only {
                    return PolicyVerdict::HardBlock(
                        "read_only mode is enabled; copying files into project root is hard-blocked"
                            .to_string(),
                    );
                }
                if !cfg.roots.contains_key(root) {
                    return PolicyVerdict::HardBlock(format!(
                        "destination root '{root}' is not in the whitelisted roots"
                    ));
                }
            }

            let canonical_source =
                fs::canonicalize(source_path).unwrap_or_else(|_| Path::new(source_path).to_path_buf());
            let external_allowed = cfg.allow_external_reads_always
                || is_path_in_external_roots(&canonical_source, &cfg.external_read_roots);

            if external_allowed {
                if dest_root.is_some() && cfg.approval_mode == ApprovalMode::Strict {
                    PolicyVerdict::RequireHumanApproval(
                        "Strict mode requires approval before copying an external reference file into a project root".to_string(),
                    )
                } else {
                    PolicyVerdict::AutoApprove
                }
            } else {
                PolicyVerdict::RequireHumanApproval(
                    "External reference access outside whitelisted project roots requires human approval".to_string(),
                )
            }
        }
    }
}

#[derive(Default)]
pub struct ApprovalQueue {
    items: RwLock<HashMap<String, ApprovalItem>>,
    notifiers: RwLock<HashMap<String, Arc<Notify>>>,
    consumed_ids: RwLock<HashSet<String>>,
}

impl ApprovalQueue {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn enqueue(&self, action: ApprovalAction, reason: String) -> (ApprovalItem, Arc<Notify>) {
        let id = uuid::Uuid::new_v4().to_string();
        let item = ApprovalItem {
            id: id.clone(),
            action,
            status: ApprovalStatus::Pending,
            reason,
            decision_note: None,
            created_at: Utc::now(),
            decided_at: None,
        };
        let notify = Arc::new(Notify::new());
        self.items
            .write()
            .expect("approval items lock poisoned")
            .insert(id.clone(), item.clone());
        self.notifiers
            .write()
            .expect("approval notifiers lock poisoned")
            .insert(id, notify.clone());
        (item, notify)
    }

    pub fn list(&self) -> Vec<ApprovalItem> {
        let mut list: Vec<ApprovalItem> = self
            .items
            .read()
            .expect("approval items lock poisoned")
            .values()
            .cloned()
            .collect();
        list.sort_by_key(|a| std::cmp::Reverse(a.created_at));
        list
    }

    pub fn get(&self, id: &str) -> Option<ApprovalItem> {
        self.items
            .read()
            .expect("approval items lock poisoned")
            .get(id)
            .cloned()
    }

    pub fn decide(
        &self,
        id: &str,
        approved: bool,
        note: Option<String>,
    ) -> Result<ApprovalItem, HarnessError> {
        let updated = {
            let mut guard = self.items.write().expect("approval items lock poisoned");
            let item = guard
                .get_mut(id)
                .ok_or_else(|| HarnessError::NotFound(format!("approval '{id}' not found")))?;
            if item.status != ApprovalStatus::Pending {
                return Err(HarnessError::BadRequest(format!(
                    "approval '{id}' has already been decided"
                )));
            }
            item.status = if approved {
                ApprovalStatus::Approved
            } else {
                ApprovalStatus::Rejected
            };
            item.decision_note = note;
            item.decided_at = Some(Utc::now());
            item.clone()
        };

        if let Some(notify) = self
            .notifiers
            .read()
            .expect("approval notifiers lock poisoned")
            .get(id)
            .cloned()
        {
            notify.notify_waiters();
        }
        Ok(updated)
    }

    pub fn cancel_all_pending(&self, note: &str) {
        let mut to_notify = Vec::new();
        {
            let mut guard = self.items.write().expect("approval items lock poisoned");
            for (id, item) in guard.iter_mut() {
                if item.status == ApprovalStatus::Pending {
                    item.status = ApprovalStatus::Rejected;
                    item.decision_note = Some(note.to_string());
                    item.decided_at = Some(Utc::now());
                    to_notify.push(id.clone());
                }
            }
        }
        let notifiers = self
            .notifiers
            .read()
            .expect("approval notifiers lock poisoned");
        for id in to_notify {
            if let Some(n) = notifiers.get(&id) {
                n.notify_waiters();
            }
        }
    }

    /// Consume a one-time approved `ExternalRead` approval ID after verifying it matches `canonical_source`.
    pub fn consume_approved_external(
        &self,
        id: &str,
        canonical_source: &Path,
        dest_root: Option<&str>,
        dest_rel_path: Option<&str>,
    ) -> Result<bool, HarnessError> {
        let item = self
            .get(id)
            .ok_or_else(|| HarnessError::NotFound(format!("approval '{id}' not found")))?;
        if item.status != ApprovalStatus::Approved {
            return Ok(false);
        }
        let ApprovalAction::ExternalRead {
            source_path,
            dest_root: approved_dest_root,
            dest_rel_path: approved_dest_rel_path,
            ..
        } = item.action
        else {
            return Err(HarnessError::Forbidden(
                "approval ID does not correspond to an external reference request".to_string(),
            ));
        };

        if approved_dest_root.as_deref() != dest_root {
            return Err(HarnessError::Forbidden(
                "approval ID destination root does not match request".to_string(),
            ));
        }

        if approved_dest_rel_path.as_deref() != dest_rel_path {
            return Err(HarnessError::Forbidden(
                "approval ID destination path does not match request".to_string(),
            ));
        }

        let approved_canonical = fs::canonicalize(&source_path)
            .unwrap_or_else(|_| Path::new(&source_path).to_path_buf());
        if canonical_source != approved_canonical && !canonical_source.starts_with(&approved_canonical)
        {
            return Err(HarnessError::Forbidden(
                "approval ID path does not cover the requested external path".to_string(),
            ));
        }

        let mut consumed = self.consumed_ids.write().expect("consumed_ids lock poisoned");
        if consumed.contains(id) {
            return Err(HarnessError::Forbidden(
                "one-time approval ID has already been used".to_string(),
            ));
        }
        consumed.insert(id.to_string());
        Ok(true)
    }

    /// Mark an approval ID as already consumed (e.g. after auto-executing in Admin).
    pub fn mark_consumed(&self, id: &str) {
        self.consumed_ids
            .write()
            .expect("consumed_ids lock poisoned")
            .insert(id.to_string());
    }

    /// Consume a one-time approved `RunCommand` approval ID after verifying root and command match.
    pub fn consume_approved_command(
        &self,
        id: &str,
        root: &str,
        command: &str,
    ) -> Result<bool, HarnessError> {
        let item = self
            .get(id)
            .ok_or_else(|| HarnessError::NotFound(format!("approval '{id}' not found")))?;
        if item.status != ApprovalStatus::Approved {
            return Ok(false);
        }
        let ApprovalAction::RunCommand {
            root: approved_root,
            command: approved_cmd,
        } = item.action
        else {
            return Err(HarnessError::Forbidden(
                "approval ID does not correspond to a run command request".to_string(),
            ));
        };

        if approved_root != root || approved_cmd != command {
            return Err(HarnessError::Forbidden(
                "approval ID command or root does not match request".to_string(),
            ));
        }

        let mut consumed = self.consumed_ids.write().expect("consumed_ids lock poisoned");
        if consumed.contains(id) {
            return Err(HarnessError::Forbidden(
                "one-time approval ID has already been used".to_string(),
            ));
        }
        consumed.insert(id.to_string());
        Ok(true)
    }

    /// Consume a one-time approved `FilePatch` approval ID after verifying root and relative path match.
    pub fn consume_approved_patch(
        &self,
        id: &str,
        root: &str,
        rel_path: &str,
    ) -> Result<bool, HarnessError> {
        let item = self
            .get(id)
            .ok_or_else(|| HarnessError::NotFound(format!("approval '{id}' not found")))?;
        if item.status != ApprovalStatus::Approved {
            return Ok(false);
        }
        let ApprovalAction::FilePatch {
            root: approved_root,
            rel_path: approved_path,
            ..
        } = item.action
        else {
            return Err(HarnessError::Forbidden(
                "approval ID does not correspond to a file patch request".to_string(),
            ));
        };

        if approved_root != root || approved_path != rel_path {
            return Err(HarnessError::Forbidden(
                "approval ID path or root does not match request".to_string(),
            ));
        }

        let mut consumed = self.consumed_ids.write().expect("consumed_ids lock poisoned");
        if consumed.contains(id) {
            return Err(HarnessError::Forbidden(
                "one-time approval ID has already been used".to_string(),
            ));
        }
        consumed.insert(id.to_string());
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn cfg_with_root(read_only: bool, mode: ApprovalMode) -> AppConfig {
        let mut cfg = AppConfig {
            read_only,
            approval_mode: mode,
            ..Default::default()
        };
        cfg.roots
            .insert("demo".to_string(), PathBuf::from("E:\\tmp\\demo"));
        cfg
    }

    #[test]
    fn hard_blocks_and_tiered_policies_behave_correctly() {
        let patch = ApprovalAction::FilePatch {
            root: "demo".to_string(),
            rel_path: "src/lib.rs".to_string(),
            new_content: "fn a() {}\n".to_string(),
            unified_diff: build_unified_diff("src/lib.rs", "", "fn a() {}\n"),
        };
        let allowed_cmd = ApprovalAction::RunCommand {
            root: "demo".to_string(),
            command: "cargo test".to_string(),
        };
        let custom_cmd = ApprovalAction::RunCommand {
            root: "demo".to_string(),
            command: "rm -rf /".to_string(),
        };

        // Read-only hard-blocks patches even in CautiousAutoApprove
        let ro_cautious = cfg_with_root(true, ApprovalMode::CautiousAutoApprove);
        assert!(matches!(
            evaluate_policy(&ro_cautious, &patch, None),
            PolicyVerdict::HardBlock(_)
        ));

        // Strict requires approval for patches and allowlisted commands
        let strict = cfg_with_root(false, ApprovalMode::Strict);
        assert!(matches!(
            evaluate_policy(&strict, &patch, None),
            PolicyVerdict::RequireHumanApproval(_)
        ));
        assert!(matches!(
            evaluate_policy(&strict, &allowed_cmd, None),
            PolicyVerdict::RequireHumanApproval(_)
        ));

        // CautiousAutoApprove auto-approves patches & allowlisted commands, but NOT non-allowlisted commands
        let cautious = cfg_with_root(false, ApprovalMode::CautiousAutoApprove);
        assert_eq!(
            evaluate_policy(&cautious, &patch, Some(0.05)),
            PolicyVerdict::AutoApprove
        );
        assert_eq!(
            evaluate_policy(&cautious, &allowed_cmd, None),
            PolicyVerdict::AutoApprove
        );
        assert!(matches!(
            evaluate_policy(&cautious, &custom_cmd, None),
            PolicyVerdict::RequireHumanApproval(_)
        ));
        // Over spend cap is a HardBlock
        assert!(matches!(
            evaluate_policy(&cautious, &patch, Some(99.0)),
            PolicyVerdict::HardBlock(_)
        ));
    }
}
