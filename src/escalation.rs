use std::fs;
use std::path::Path;

use crate::config::AppConfig;
use crate::error::HarnessError;
use crate::fs_jail::{display_clean_path, FsJail};
use crate::tasks::TaskRecord;

pub const THREE_STRIKE_LIMIT: u32 = 3;

/// Check if a task has tripped the deterministic 3-strike circuit breaker:
/// 1. Same verification command failed 3 times in a row, OR
/// 2. Same file patched 3 times without passing verification.
pub fn should_escalate_3_strike(task: &TaskRecord) -> Option<String> {
    if task.consecutive_failures >= THREE_STRIKE_LIMIT {
        return Some(format!(
            "Verification command failed {} consecutive times.",
            task.consecutive_failures
        ));
    }
    for (file, count) in &task.file_patch_counts {
        if *count >= THREE_STRIKE_LIMIT {
            return Some(format!(
                "File '{file}' was patched {count} times without passing verification."
            ));
        }
    }
    None
}

/// Generate `.muse-harness/ESCALATION.md` containing everything needed to escalate
/// to a Tier 3 frontier model (Gemini / ChatGPT).
pub fn generate_escalation_brief(
    jail: &FsJail,
    cfg: &AppConfig,
    task: &TaskRecord,
    repo_dir: &Path,
    trigger_reason: &str,
    git_diff: &str,
) -> Result<(String, String), HarnessError> {
    let bb_dir = repo_dir.join(&cfg.blackboard_dir);
    let muse_plan = read_excerpt(&bb_dir.join("MUSE_PLAN.md"), 4_000)
        .unwrap_or_else(|| "(no MUSE_PLAN.md present)".to_string());
    let decisions = read_excerpt(&bb_dir.join("DECISIONS.md"), 3_000)
        .unwrap_or_else(|| "(no DECISIONS.md entries yet)".to_string());

    let failures_section = if task.recent_failures.is_empty() {
        "(no failure output captured)".to_string()
    } else {
        task.recent_failures
            .iter()
            .rev()
            .take(3)
            .rev()
            .enumerate()
            .map(|(i, f)| format!("### Failure {}\n```\n{}\n```", i + 1, f.trim()))
            .collect::<Vec<_>>()
            .join("\n\n")
    };

    let graph_slice = if cfg.graphify.enabled {
        read_excerpt(&repo_dir.join("graphify-out").join("GRAPH_REPORT.md"), 2_500)
    } else {
        None
    };

    let mut md = format!(
        "# TIER 3 FRONTIER ESCALATION BRIEF (3-Strike Circuit Breaker)\n\n\
         > **Copy-Paste Prompt for Gemini / ChatGPT (Tier 3 Final Escalation Orchestrator):**\n\
         > Tier 1 (Muse AI) and Tier 2 (DeepSeek / Manual Escalation Orchestrator) hit the 3-strike\n\
         > circuit breaker on this local coding task. Please diagnose the root cause, review what has\n\
         > already failed in `DECISIONS.md` and the current `git diff`, and propose a clean, minimal\n\
         > recovery plan or fix that avoids repeating failed approaches.\n\n\
         **Task ID:** `{}`\n\
         **Escalation Tier:** Tier 3 (Final Frontier Escalation)\n\
         **Repository Root:** `{}` (`{}`)\n\
         **Trigger Reason:** {trigger_reason}\n\
         **Verification Command:** `{}`\n\n\
         ## 1. Original Task Goal\n\n{}\n\n\
         ## 2. Active `MUSE_PLAN.md` Excerpt\n\n{}\n\n\
         ## 3. Relevant `DECISIONS.md` (Already Tried / Ruled Out)\n\n{}\n\n\
         ## 4. Last 3 Failure Outputs\n\n{}\n\n\
         ## 5. Exact Current `git diff`\n\n```diff\n{}\n```\n",
        task.id,
        task.root,
        display_clean_path(repo_dir),
        task.verify_command.as_deref().unwrap_or("(none)"),
        task.prompt.trim(),
        muse_plan,
        decisions,
        failures_section,
        git_diff.trim(),
    );

    if let Some(graph) = graph_slice {
        md.push_str(&format!(
            "\n## 6. Relevant `graphify-out/GRAPH_REPORT.md` Slice\n\n{graph}\n"
        ));
    }

    let rel_path = format!("{}/ESCALATION.md", cfg.blackboard_dir);
    // Write ESCALATION.md if repo is writable (atomic write); always return content for UI
    if !cfg.read_only {
        let _ = jail.atomic_write(&task.root, &rel_path, md.as_bytes(), false);
    }
    Ok((rel_path, md))
}

fn read_excerpt(path: &Path, max_chars: usize) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.chars().count() <= max_chars {
        Some(trimmed.to_string())
    } else {
        let slice: String = trimmed.chars().take(max_chars).collect();
        Some(format!("{slice}\n...(truncated)"))
    }
}
