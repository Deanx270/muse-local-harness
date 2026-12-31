use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::sync::RwLock;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::fs_jail::display_clean_path;

pub const MAX_RECENT_RUNS: usize = 50;
pub const MAX_RECENT_FAILURES_PER_ROOT: usize = 5;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecentRun {
    pub root: String,
    pub command: String,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub killed: bool,
    pub succeeded: bool,
    pub duration_ms: u64,
    pub timestamp: DateTime<Utc>,
}

/// Tracks repeated verification failures and repeated patches per project root so
/// Muse can ask the user whether to keep trying or create a `HANDOFF.md`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RootLoopState {
    pub consecutive_failures: u32,
    pub last_failed_command: Option<String>,
    pub recent_failures: Vec<String>,
    pub file_patch_counts: HashMap<String, u32>,
    pub stuck_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StuckRootSummary {
    pub root: String,
    pub reason: String,
    pub consecutive_failures: u32,
    pub last_failed_command: Option<String>,
}

#[derive(Default)]
pub struct TaskStore {
    root_loops: RwLock<HashMap<String, RootLoopState>>,
    runs: RwLock<VecDeque<RecentRun>>,
}

impl TaskStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a direct patch against `rel_path`. Returns a human-friendly stuck-loop prompt
    /// reason if patched `threshold` or more times without passing verification.
    pub fn record_patch(&self, root: &str, rel_path: &str, threshold: u32) -> Option<String> {
        let limit = threshold.max(1);
        let norm = rel_path.replace('\\', "/");
        let mut guard = self.root_loops.write().expect("root_loops lock poisoned");
        let entry = guard.entry(root.to_string()).or_default();
        let count = entry.file_patch_counts.entry(norm.clone()).or_insert(0);
        *count += 1;
        if *count >= limit {
            let reason = format!(
                "'{norm}' was patched {count} times without passing verification. Ask the user whether to continue trying or create a HANDOFF.md."
            );
            entry.stuck_reason = Some(reason.clone());
            Some(reason)
        } else {
            None
        }
    }

    /// Record a direct command run (both for loop detection and the Admin Servers recent-runs table).
    #[allow(clippy::too_many_arguments)]
    pub fn record_run(
        &self,
        root: &str,
        command: &str,
        exit_code: Option<i32>,
        timed_out: bool,
        killed: bool,
        succeeded: bool,
        duration_ms: u64,
        output: &str,
        threshold: u32,
    ) -> Option<String> {
        {
            let mut runs = self.runs.write().expect("runs lock poisoned");
            runs.push_front(RecentRun {
                root: root.to_string(),
                command: command.to_string(),
                exit_code,
                timed_out,
                killed,
                succeeded,
                duration_ms,
                timestamp: Utc::now(),
            });
            while runs.len() > MAX_RECENT_RUNS {
                runs.pop_back();
            }
        }

        let limit = threshold.max(1);
        let mut guard = self.root_loops.write().expect("root_loops lock poisoned");
        let entry = guard.entry(root.to_string()).or_default();
        if succeeded {
            entry.consecutive_failures = 0;
            entry.last_failed_command = None;
            entry.file_patch_counts.clear();
            entry.stuck_reason = None;
            None
        } else {
            if entry.last_failed_command.as_deref() == Some(command) {
                entry.consecutive_failures += 1;
            } else {
                entry.last_failed_command = Some(command.to_string());
                entry.consecutive_failures = 1;
            }
            entry.recent_failures.push(format!("$ {command}\n{output}"));
            if entry.recent_failures.len() > MAX_RECENT_FAILURES_PER_ROOT {
                let drain_len = entry.recent_failures.len() - MAX_RECENT_FAILURES_PER_ROOT;
                entry.recent_failures.drain(0..drain_len);
            }
            if entry.consecutive_failures >= limit {
                let reason = format!(
                    "'{command}' failed {} consecutive times. Ask the user whether to continue trying or create a HANDOFF.md.",
                    entry.consecutive_failures
                );
                entry.stuck_reason = Some(reason.clone());
                Some(reason)
            } else {
                None
            }
        }
    }

    pub fn recent_runs(&self, limit: usize) -> Vec<RecentRun> {
        self.runs
            .read()
            .expect("runs lock poisoned")
            .iter()
            .take(limit)
            .cloned()
            .collect()
    }

    pub fn snapshot_root(&self, root: &str) -> RootLoopState {
        self.root_loops
            .read()
            .expect("root_loops lock poisoned")
            .get(root)
            .cloned()
            .unwrap_or_default()
    }

    pub fn stuck_roots(&self) -> Vec<StuckRootSummary> {
        let guard = self.root_loops.read().expect("root_loops lock poisoned");
        let mut out: Vec<StuckRootSummary> = guard
            .iter()
            .filter_map(|(root, st)| {
                st.stuck_reason.as_ref().map(|reason| StuckRootSummary {
                    root: root.clone(),
                    reason: reason.clone(),
                    consecutive_failures: st.consecutive_failures,
                    last_failed_command: st.last_failed_command.clone(),
                })
            })
            .collect();
        out.sort_by(|a, b| a.root.cmp(&b.root));
        out
    }

    pub fn dismiss_root(&self, root: &str) {
        self.root_loops
            .write()
            .expect("root_loops lock poisoned")
            .remove(root);
    }

    pub fn clear_all_loops(&self) {
        self.root_loops
            .write()
            .expect("root_loops lock poisoned")
            .clear();
    }
}

/// Compile a clean, copy-ready `HANDOFF.md` snapshot so the user can move context to another
/// chat or tool when Muse gets stuck or upon request.
pub fn compile_handoff_markdown(
    root_name: &str,
    repo_dir: &Path,
    branch: &str,
    goal: Option<&str>,
    notes: Option<&str>,
    loop_state: &RootLoopState,
    git_diff: &str,
) -> String {
    let mut md = format!(
        "# Handoff — {root_name} ({branch})\n\n\
         **Generated:** {} UTC  \n\
         **Repository Path:** `{}`\n",
        Utc::now().format("%Y-%m-%d %H:%M"),
        display_clean_path(repo_dir),
    );

    if let Some(g) = goal.map(str::trim).filter(|s| !s.is_empty()) {
        md.push_str(&format!("\n## Goal\n\n{g}\n"));
    }

    if let Some(n) = notes.map(str::trim).filter(|s| !s.is_empty()) {
        md.push_str(&format!("\n## Notes\n\n{n}\n"));
    }

    if let Some(reason) = loop_state.stuck_reason.as_deref() {
        md.push_str(&format!("\n## Trigger\n\n{reason}\n"));
    }

    if !loop_state.file_patch_counts.is_empty() {
        let mut files: Vec<(&String, &u32)> = loop_state.file_patch_counts.iter().collect();
        files.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
        md.push_str("\n## Files Touched Since Last Passing Check\n\n");
        for (f, count) in files {
            md.push_str(&format!("- `{f}` ({count} patch(es))\n"));
        }
    }

    if !loop_state.recent_failures.is_empty() {
        md.push_str("\n## Recent Failures\n\n");
        for (idx, fail) in loop_state.recent_failures.iter().rev().take(3).rev().enumerate() {
            md.push_str(&format!(
                "### Failure {}\n```\n{}\n```\n\n",
                idx + 1,
                fail.trim()
            ));
        }
    }

    let trimmed_diff = git_diff.trim();
    if !trimmed_diff.is_empty() && trimmed_diff != "(no git diff)" {
        md.push_str(&format!(
            "\n## Current Working Tree (`git status` / `git diff`)\n\n```diff\n{trimmed_diff}\n```\n"
        ));
    }

    md
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracks_stuck_loop_and_clears_on_success_or_dismiss() {
        let store = TaskStore::new();
        assert!(store.record_run("demo", "npm test", Some(1), false, false, false, 10, "fail", 3).is_none());
        assert!(store.record_run("demo", "npm test", Some(1), false, false, false, 12, "fail", 3).is_none());
        let trigger = store.record_run("demo", "npm test", Some(1), false, false, false, 15, "fail", 3);
        assert!(trigger.is_some());
        assert_eq!(store.stuck_roots().len(), 1);
        assert_eq!(store.recent_runs(10).len(), 3);

        // Passing run resets loop state
        assert!(store.record_run("demo", "npm test", Some(0), false, false, true, 8, "ok", 3).is_none());
        assert!(store.stuck_roots().is_empty());

        // Repeated patch detection + dismiss
        assert!(store.record_patch("demo", "src/a.js", 2).is_none());
        assert!(store.record_patch("demo", "src/a.js", 2).is_some());
        assert_eq!(store.stuck_roots().len(), 1);
        store.dismiss_root("demo");
        assert!(store.stuck_roots().is_empty());
    }
}
