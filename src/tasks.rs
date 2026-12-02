use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::RwLock;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::config::ReasoningEffort;
use crate::error::HarnessError;
use crate::fs_jail::display_clean_path;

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
    pub status: TaskStatus,
    pub pending_approval_id: Option<String>,
    pub worker_brief_md: Option<String>,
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

#[derive(Default)]
pub struct TaskStore {
    tasks: RwLock<HashMap<String, TaskRecord>>,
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
