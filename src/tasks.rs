use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::RwLock;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::config::ReasoningEffort;
use crate::error::HarnessError;
use crate::fs_jail::display_clean_path;

pub const TIER1_STRIKE_LIMIT: u32 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TaskStatus {
    Idle,
    WaitingApproval,
    WaitingManualHandoff,
    Running,
    NeedsClarification,
    Completed,
    #[serde(rename = "ESCALATED_3_STRIKE")]
    Escalated3Strike,
    Failed,
    Killed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskRecord {
    pub id: String,
    pub root: String,
    pub prompt: String,
    pub verify_command: Option<String>,
    pub reasoning_effort: ReasoningEffort,
    pub max_turns: u32,
    pub max_cost_usd: f64,
    pub mode: String,
    /// Escalation tier owning this task: 1 = Muse Worker, 2 = Tier 2 Escalation Orchestrator, 3 = Frontier.
    #[serde(default = "default_tier")]
    pub tier: u8,
    pub status: TaskStatus,
    pub pending_approval_id: Option<String>,
    pub worker_brief_md: Option<String>,
    #[serde(default)]
    pub orchestrator_brief_md: Option<String>,
    pub human_notes: Option<String>,
    pub summary: Option<String>,
    pub git_diff: Option<String>,
    pub verify_output: Option<String>,
    pub clarification_question: Option<String>,
    pub cost_usd: f64,
    pub turns_used: u32,
    pub prompt_tokens: u64,
    pub cache_hit_tokens: u64,
    pub cache_miss_tokens: u64,
    pub completion_tokens: u64,
    pub consecutive_failures: u32,
    pub last_failed_command: Option<String>,
    pub recent_failures: Vec<String>,
    pub file_patch_counts: HashMap<String, u32>,
    pub escalation_path: Option<String>,
    pub escalation_content: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

fn default_tier() -> u8 {
    2
}

/// Tracks Muse (Tier 1) direct-mode verification failures and repeated-file patches per repository root.
#[derive(Debug, Clone, Default)]
pub struct Tier1RootState {
    pub consecutive_failures: u32,
    pub last_failed_command: Option<String>,
    pub recent_failures: Vec<String>,
    pub file_patch_counts: HashMap<String, u32>,
}

#[derive(Default)]
pub struct TaskStore {
    tasks: RwLock<HashMap<String, TaskRecord>>,
    tier1_roots: RwLock<HashMap<String, Tier1RootState>>,
}

impl TaskStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, record: TaskRecord) {
        self.tasks
            .write()
            .expect("tasks lock poisoned")
            .insert(record.id.clone(), record);
    }

    pub fn get(&self, id: &str) -> Option<TaskRecord> {
        self.tasks
            .read()
            .expect("tasks lock poisoned")
            .get(id)
            .cloned()
    }

    pub fn list(&self) -> Vec<TaskRecord> {
        let mut list: Vec<TaskRecord> = self
            .tasks
            .read()
            .expect("tasks lock poisoned")
            .values()
            .cloned()
            .collect();
        list.sort_by_key(|a| std::cmp::Reverse(a.created_at));
        list
    }

    pub fn update<F>(&self, id: &str, f: F) -> Result<TaskRecord, HarnessError>
    where
        F: FnOnce(&mut TaskRecord),
    {
        let mut guard = self.tasks.write().expect("tasks lock poisoned");
        let rec = guard
            .get_mut(id)
            .ok_or_else(|| HarnessError::NotFound(format!("task '{id}' not found")))?;
        f(rec);
        rec.updated_at = Utc::now();
        Ok(rec.clone())
    }

    pub fn kill_active_tasks(&self) -> Vec<String> {
        let mut killed_ids = Vec::new();
        let mut guard = self.tasks.write().expect("tasks lock poisoned");
        for (id, rec) in guard.iter_mut() {
            if matches!(
                rec.status,
                TaskStatus::Running
                    | TaskStatus::WaitingApproval
                    | TaskStatus::WaitingManualHandoff
            ) {
                rec.status = TaskStatus::Killed;
                rec.summary = Some("Task terminated by Human Admin kill switch.".to_string());
                rec.updated_at = Utc::now();
                killed_ids.push(id.clone());
            }
        }
        killed_ids
    }

    /// Record a Tier 1 direct patch against `rel_path`. Returns a strike reason if patched >= 3 times
    /// without passing verification.
    pub fn record_tier1_patch(&self, root: &str, rel_path: &str) -> Option<String> {
        let norm = rel_path.replace('\\', "/");
        let mut guard = self.tier1_roots.write().expect("tier1_roots lock poisoned");
        let entry = guard.entry(root.to_string()).or_default();
        let count = entry.file_patch_counts.entry(norm.clone()).or_insert(0);
        *count += 1;
        if *count >= TIER1_STRIKE_LIMIT {
            Some(format!(
                "Tier 1 (Muse) patched '{norm}' {count} times without passing verification. Escalate to Tier 2 Orchestrator."
            ))
        } else {
            None
        }
    }

    /// Record a Tier 1 direct verification command result. Passing resets strikes for `root`.
    pub fn record_tier1_verify(
        &self,
        root: &str,
        command: &str,
        succeeded: bool,
        output: &str,
    ) -> Option<String> {
        let mut guard = self.tier1_roots.write().expect("tier1_roots lock poisoned");
        let entry = guard.entry(root.to_string()).or_default();
        if succeeded {
            entry.consecutive_failures = 0;
            entry.last_failed_command = None;
            entry.file_patch_counts.clear();
            None
        } else {
            if entry.last_failed_command.as_deref() == Some(command) {
                entry.consecutive_failures += 1;
            } else {
                entry.last_failed_command = Some(command.to_string());
                entry.consecutive_failures = 1;
            }
            entry.recent_failures.push(format!("$ {command}\n{output}"));
            if entry.recent_failures.len() > 5 {
                let drain_len = entry.recent_failures.len() - 5;
                entry.recent_failures.drain(0..drain_len);
            }
            if entry.consecutive_failures >= TIER1_STRIKE_LIMIT {
                Some(format!(
                    "Verification command '{command}' failed {} consecutive times in Tier 1. Escalate to Tier 2 Orchestrator.",
                    entry.consecutive_failures
                ))
            } else {
                None
            }
        }
    }

    pub fn snapshot_tier1(&self, root: &str) -> Tier1RootState {
        self.tier1_roots
            .read()
            .expect("tier1_roots lock poisoned")
            .get(root)
            .cloned()
            .unwrap_or_default()
    }

    pub fn clear_tier1(&self, root: &str) {
        self.tier1_roots
            .write()
            .expect("tier1_roots lock poisoned")
            .remove(root);
    }
}

/// Compile a clean, copy-ready `WORKER_BRIEF.md` for Manual Handoff mode (Mode A).
pub fn compile_worker_brief(
    task_id: &str,
    root_name: &str,
    repo_dir: &Path,
    blackboard_dir: &str,
    prompt: &str,
    verify_command: Option<&str>,
    graphify_enabled: bool,
) -> String {
    let bb_dir = repo_dir.join(blackboard_dir);
    let muse_plan = read_optional_excerpt(&bb_dir.join("MUSE_PLAN.md"), 4_000);
    let decisions = read_optional_excerpt(&bb_dir.join("DECISIONS.md"), 3_000);
    let graph_report = if graphify_enabled {
        read_optional_excerpt(&repo_dir.join("graphify-out").join("GRAPH_REPORT.md"), 2_500)
    } else {
        None
    };

    let mut brief = format!(
        "# WORKER BRIEF (Task `{task_id}`)\n\n\
         **Repository Root:** `{root_name}` (`{}`)\n\
         **Verification Command:** `{}`\n\n\
         ## Task Prompt\n\n{}\n",
        display_clean_path(repo_dir),
        verify_command.unwrap_or("(none specified)"),
        prompt.trim()
    );

    if let Some(plan) = muse_plan {
        brief.push_str("\n## Relevant `MUSE_PLAN.md`\n\n");
        brief.push_str(&plan);
        brief.push('\n');
    }

    if let Some(dec) = decisions {
        brief.push_str("\n## `DECISIONS.md` (Do Not Retry / Architectural Decisions)\n\n");
        brief.push_str(&dec);
        brief.push('\n');
    }

    if let Some(graph) = graph_report {
        brief.push_str("\n## `graphify-out/GRAPH_REPORT.md` Slice\n\n");
        brief.push_str(&graph);
        brief.push('\n');
    }

    brief.push_str(
        "\n---\n\
         When finished making edits in the repository above, return to the Muse Local Harness \
         Admin Panel (`http://127.0.0.1:18791`) and click **Capture Git Diff & Verify**.\n",
    );
    brief
}

/// Compile a Tier 2 Escalation Orchestrator brief (`ORCHESTRATOR_BRIEF.md`) when Tier 1 (Muse)
/// hits a blocker or trips a strike threshold.
#[allow(clippy::too_many_arguments)]
pub fn compile_orchestrator_brief(
    task_id: &str,
    root_name: &str,
    repo_dir: &Path,
    blackboard_dir: &str,
    prompt: &str,
    blocker_summary: Option<&str>,
    verify_command: Option<&str>,
    recent_failures: &[String],
    git_diff: &str,
    graphify_enabled: bool,
) -> String {
    let bb_dir = repo_dir.join(blackboard_dir);
    let muse_plan = read_optional_excerpt(&bb_dir.join("MUSE_PLAN.md"), 4_000);
    let decisions = read_optional_excerpt(&bb_dir.join("DECISIONS.md"), 3_000);
    let worker_notes = read_optional_excerpt(&bb_dir.join("WORKER_NOTES.md"), 2_500);
    let graph_report = if graphify_enabled {
        read_optional_excerpt(&repo_dir.join("graphify-out").join("GRAPH_REPORT.md"), 2_500)
    } else {
        None
    };

    let failures_text = if recent_failures.is_empty() {
        "(none captured)".to_string()
    } else {
        recent_failures
            .iter()
            .rev()
            .take(3)
            .rev()
            .enumerate()
            .map(|(i, f)| format!("### Tier 1 Failure {}\n```\n{}\n```", i + 1, f.trim()))
            .collect::<Vec<_>>()
            .join("\n\n")
    };

    let mut brief = format!(
        "# TIER 2 ESCALATION ORCHESTRATOR BRIEF (Task `{task_id}`)\n\n\
         > **Role:** You are the **Tier 2 Escalation Orchestrator** assisting **Tier 1 (Muse AI)**.\n\
         > Diagnose the blocker below, review Muse's partial `git diff` and `DECISIONS.md`, and either\n\
         > update the recovery plan / instructions or apply a minimal targeted unblock fix and verify.\n\n\
         **Repository Root:** `{root_name}` (`{}`)\n\
         **Verification Command:** `{}`\n\n\
         ## Task / Escalation Goal\n\n{}\n",
        display_clean_path(repo_dir),
        verify_command.unwrap_or("(none specified)"),
        prompt.trim()
    );

    if let Some(blocker) = blocker_summary.map(str::trim).filter(|s| !s.is_empty()) {
        brief.push_str(&format!("\n## Tier 1 Blocker Summary\n\n{blocker}\n"));
    }

    brief.push_str(&format!("\n## Recent Tier 1 Failures\n\n{failures_text}\n"));

    if !git_diff.trim().is_empty() && git_diff.trim() != "(no git diff)" {
        brief.push_str(&format!(
            "\n## Current `git diff` (excluding `{blackboard_dir}/`)\n\n```diff\n{}\n```\n",
            git_diff.trim()
        ));
    }

    if let Some(plan) = muse_plan {
        brief.push_str("\n## Active `MUSE_PLAN.md`\n\n");
        brief.push_str(&plan);
        brief.push('\n');
    }

    if let Some(dec) = decisions {
        brief.push_str("\n## `DECISIONS.md` (Do Not Retry / Architectural Decisions)\n\n");
        brief.push_str(&dec);
        brief.push('\n');
    }

    if let Some(notes) = worker_notes {
        brief.push_str("\n## `WORKER_NOTES.md`\n\n");
        brief.push_str(&notes);
        brief.push('\n');
    }

    if let Some(graph) = graph_report {
        brief.push_str("\n## `graphify-out/GRAPH_REPORT.md` Slice\n\n");
        brief.push_str(&graph);
        brief.push('\n');
    }

    brief.push_str(
        "\n---\n\
         When finished resolving the blocker in the repository above, return to the Muse Local Harness \
         Admin Panel (`http://127.0.0.1:18791`) and click **Capture Git Diff & Verify**.\n",
    );
    brief
}

fn read_optional_excerpt(path: &Path, max_chars: usize) -> Option<String> {
    let content = fs::read_to_string(path).ok()?;
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.chars().count() <= max_chars {
        Some(trimmed.to_string())
    } else {
        let excerpt: String = trimmed.chars().take(max_chars).collect();
        Some(format!("{excerpt}\n...(truncated)"))
    }
}
