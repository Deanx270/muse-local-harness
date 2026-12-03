use serde_json::{json, Value};

use crate::approval::{build_unified_diff, ApprovalAction};
use crate::blackboard::{write_blackboard_file, BlackboardActor};
use crate::error::HarnessError;
use crate::graphify::run_graphify_query;
use crate::runner::run_command_in_dir;
use crate::state::AppState;
use crate::tools_direct::{list_files, read_lines, search_code};

/// Strictly static system prompt placed at index 0 of every worker request
/// so DeepSeek / OpenAI prefix caching hits consistently across turns.
pub const WORKER_SYSTEM_PROMPT: &str = "\
You are a disciplined local coding worker operating inside a strictly sandboxed repository root.\n\
Rules:\n\
1. Explore concisely using list_files, search_code, and read_file before editing.\n\
2. Prefer search_replace for exact unique-match edits; use replace_lines only when whitespace/indentation prevents an exact match.\n\
3. Never attempt to delete files, write outside the repository root, or edit Muse-owned files (MUSE_PLAN.md, DECISIONS.md).\n\
4. Use write_worker_notes only to update WORKER_NOTES.md or the Worker Status/Questions section of HANDOFF.md.\n\
5. If requirements are ambiguous or blocked, call ask_clarification with a concise question.\n\
6. When finished, run the verification command if appropriate and return a concise factual summary.";

/// Build static JSON tool definitions. `query_graphify` is ONLY included when
/// `include_graphify == true` (i.e. `graphify.enabled && graphify_on_path`).
pub fn build_tool_schemas(include_graphify: bool) -> Vec<Value> {
    let mut tools = vec![
        tool_def(
            "list_files",
            "List files and directories inside the repository respecting .gitignore.",
            json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Relative directory path ('.' for repo root)." }
                },
                "required": ["path"]
            }),
        ),
        tool_def(
            "search_code",
            "Fast local regex search across the repository respecting .gitignore.",
            json!({
                "type": "object",
                "properties": {
                    "pattern": { "type": "string", "description": "Regular expression pattern to search for." },
                    "glob": { "type": "string", "description": "Optional filename or path glob filter (e.g. '*.rs')." }
                },
                "required": ["pattern"]
            }),
        ),
        tool_def(
            "read_file",
            "Read a 1-indexed inclusive line range from a file.",
            json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Relative file path." },
                    "start_line": { "type": "integer", "minimum": 1 },
                    "end_line": { "type": "integer", "minimum": 1 }
                },
                "required": ["path", "start_line", "end_line"]
            }),
        ),
        tool_def(
            "search_replace",
            "Replace an exact unique substring block in a file with an atomic write.",
            json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Relative file path." },
                    "old_block": { "type": "string", "description": "Exact existing text block (must occur exactly once)." },
                    "new_block": { "type": "string", "description": "Replacement text block." }
                },
                "required": ["path", "old_block", "new_block"]
            }),
        ),
        tool_def(
            "replace_lines",
            "Replace a 1-indexed inclusive line range [start_line, end_line] with new_content.",
            json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Relative file path." },
                    "start_line": { "type": "integer", "minimum": 1 },
                    "end_line": { "type": "integer", "minimum": 1 },
                    "new_content": { "type": "string", "description": "Replacement lines." }
                },
                "required": ["path", "start_line", "end_line", "new_content"]
            }),
        ),
        tool_def(
            "run_command",
            "Run a shell/build/test command inside the repository root.",
            json!({
                "type": "object",
                "properties": {
                    "command": { "type": "string", "description": "Command to execute." }
                },
                "required": ["command"]
            }),
        ),
        tool_def(
            "write_worker_notes",
            "Write worker progress notes to WORKER_NOTES.md or HANDOFF.md (Worker section).",
            json!({
                "type": "object",
                "properties": {
                    "target": { "type": "string", "enum": ["WORKER_NOTES.md", "HANDOFF.md"], "description": "Target worker-owned blackboard file." },
                    "content": { "type": "string", "description": "Markdown notes content." }
                },
                "required": ["content"]
            }),
        ),
        tool_def(
            "ask_clarification",
            "Halt the worker cleanly and ask the orchestrator/human a clarification question.",
            json!({
                "type": "object",
                "properties": {
                    "question": { "type": "string", "description": "Specific question needed to continue." }
                },
                "required": ["question"]
            }),
        ),
    ];

    if include_graphify {
        tools.push(tool_def(
            "query_graphify",
            "Query the local Graphify knowledge graph (query, path, or explain).",
            json!({
                "type": "object",
                "properties": {
                    "mode": { "type": "string", "enum": ["query", "path", "explain"] },
                    "query": { "type": "string" },
                    "target": { "type": "string" }
                },
                "required": ["mode", "query"]
            }),
        ));
    }

    tools
}

fn tool_def(name: &str, description: &str, parameters: Value) -> Value {
    json!({
        "type": "function",
        "function": {
            "name": name,
            "description": description,
            "parameters": parameters,
        }
    })
}

pub enum ToolOutcome {
    Output(String),
    ClarificationRequested(String),
}

pub async fn execute_worker_tool(
    state: &AppState,
    task_id: &str,
    root: &str,
    projected_cost_usd: f64,
    tool_name: &str,
    args: &Value,
) -> Result<ToolOutcome, HarnessError> {
    let cfg = state.config_snapshot();
    let jail = state.fs_jail();

    match tool_name {
        "list_files" => {
            let path = args.get("path").and_then(|v| v.as_str()).unwrap_or(".");
            let res = list_files(&jail, root, path, cfg.limits.max_list_entries)?;
            Ok(ToolOutcome::Output(
                serde_json::to_string_pretty(&res).unwrap_or_default(),
            ))
        }
        "search_code" => {
            let pattern = args
                .get("pattern")
                .and_then(|v| v.as_str())
                .ok_or_else(|| HarnessError::BadRequest("missing 'pattern'".to_string()))?;
            let glob = args.get("glob").and_then(|v| v.as_str());
            let res = search_code(&jail, root, pattern, glob, 200)?;
            Ok(ToolOutcome::Output(
                serde_json::to_string_pretty(&res).unwrap_or_default(),
            ))
        }
        "read_file" => {
            let path = args
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| HarnessError::BadRequest("missing 'path'".to_string()))?;
            let start = args
                .get("start_line")
                .and_then(|v| v.as_u64())
                .unwrap_or(1) as usize;
            let end = args
                .get("end_line")
                .and_then(|v| v.as_u64())
                .unwrap_or(200) as usize;
            let res = read_lines(&jail, root, path, start, end)?;
            Ok(ToolOutcome::Output(res.content))
        }
        "search_replace" => {
            let path = args
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| HarnessError::BadRequest("missing 'path'".to_string()))?;
            let old_block = args
                .get("old_block")
                .and_then(|v| v.as_str())
                .ok_or_else(|| HarnessError::BadRequest("missing 'old_block'".to_string()))?;
            let new_block = args
                .get("new_block")
                .and_then(|v| v.as_str())
                .ok_or_else(|| HarnessError::BadRequest("missing 'new_block'".to_string()))?;

            reject_blackboard_bypass(&cfg.blackboard_dir, path)?;
            let old_bytes = jail.read_file_bounded(root, path)?;
            let old_text = String::from_utf8(old_bytes).map_err(|_| {
                HarnessError::BadRequest(format!("'{path}' is not valid UTF-8"))
            })?;

            let new_text = apply_unique_search_replace(&old_text, old_block, new_block)?;
            let diff = build_unified_diff(path, &old_text, &new_text);

            let action = ApprovalAction::FilePatch {
                root: root.to_string(),
                rel_path: path.to_string(),
                new_content: new_text.clone(),
                unified_diff: diff.clone(),
            };
            state.gate_action(action, Some(projected_cost_usd)).await?;

            jail.atomic_write(root, path, new_text.as_bytes(), state.config_snapshot().read_only)?;
            record_file_patch(state, task_id, path);
            state.audit.log(
                "worker_search_replace",
                "worker",
                "api-worker",
                "ok",
                json!({ "task_id": task_id, "root": root, "path": path }),
            );
            Ok(ToolOutcome::Output(format!("Patched '{path}':\n{diff}")))
        }
        "replace_lines" => {
            let path = args
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| HarnessError::BadRequest("missing 'path'".to_string()))?;
            let start_line = args
                .get("start_line")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| HarnessError::BadRequest("missing 'start_line'".to_string()))?
                as usize;
            let end_line = args
                .get("end_line")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| HarnessError::BadRequest("missing 'end_line'".to_string()))?
                as usize;
            let new_content = args
                .get("new_content")
                .and_then(|v| v.as_str())
                .ok_or_else(|| HarnessError::BadRequest("missing 'new_content'".to_string()))?;

            reject_blackboard_bypass(&cfg.blackboard_dir, path)?;
            let old_bytes = jail.read_file_bounded(root, path)?;
            let old_text = String::from_utf8(old_bytes).map_err(|_| {
                HarnessError::BadRequest(format!("'{path}' is not valid UTF-8"))
            })?;

            let new_text = apply_replace_lines(&old_text, start_line, end_line, new_content)?;
            let diff = build_unified_diff(path, &old_text, &new_text);

            let action = ApprovalAction::FilePatch {
                root: root.to_string(),
                rel_path: path.to_string(),
                new_content: new_text.clone(),
                unified_diff: diff.clone(),
            };
            state.gate_action(action, Some(projected_cost_usd)).await?;

            jail.atomic_write(root, path, new_text.as_bytes(), state.config_snapshot().read_only)?;
            record_file_patch(state, task_id, path);
            state.audit.log(
                "worker_replace_lines",
                "worker",
                "api-worker",
                "ok",
                json!({ "task_id": task_id, "root": root, "path": path, "start_line": start_line, "end_line": end_line }),
            );
            Ok(ToolOutcome::Output(format!(
                "Replaced lines {start_line}..={end_line} in '{path}':\n{diff}"
            )))
        }
        "run_command" => {
            let command = args
                .get("command")
                .and_then(|v| v.as_str())
                .ok_or_else(|| HarnessError::BadRequest("missing 'command'".to_string()))?;
            let repo_dir = jail.canonical_root(root)?;
            let action = ApprovalAction::RunCommand {
                root: root.to_string(),
                command: command.to_string(),
            };
            state.gate_action(action, Some(projected_cost_usd)).await?;

            let out = run_command_in_dir(
                &repo_dir,
                command,
                cfg.command_timeout_secs,
                cfg.limits.max_output_tail_lines,
                Some(&state.active_job),
            )
            .await?;
            state.audit.log(
                "worker_run_command",
                "worker",
                "api-worker",
                if out.succeeded() { "ok" } else { "failed" },
                json!({ "task_id": task_id, "root": root, "command": command, "exit_code": out.exit_code }),
            );
            Ok(ToolOutcome::Output(format!(
                "exit_code={:?} timed_out={} killed={}\n{}",
                out.exit_code,
                out.timed_out,
                out.killed,
                out.combined_tail()
            )))
        }
        "write_worker_notes" => {
            let content = args
                .get("content")
                .and_then(|v| v.as_str())
                .ok_or_else(|| HarnessError::BadRequest("missing 'content'".to_string()))?;
            let target = args
                .get("target")
                .and_then(|v| v.as_str())
                .unwrap_or("WORKER_NOTES.md");
            let msg = write_blackboard_file(
                &jail,
                &cfg,
                BlackboardActor::Worker,
                root,
                target,
                content,
            )?;
            Ok(ToolOutcome::Output(msg))
        }
        "ask_clarification" => {
            let question = args
                .get("question")
                .and_then(|v| v.as_str())
                .ok_or_else(|| HarnessError::BadRequest("missing 'question'".to_string()))?
                .to_string();
            let rel = format!("{}/HANDOFF.md", cfg.blackboard_dir);
            if !cfg.read_only {
                let existing = jail
                    .read_file_bounded(root, &rel)
                    .ok()
                    .map(|b| String::from_utf8_lossy(&b).into_owned())
                    .unwrap_or_default();
                let updated = update_handoff_worker_section(
                    &existing,
                    &format!("### Clarification Needed\n\n{question}"),
                );
                let _ = jail.atomic_write(root, &rel, updated.as_bytes(), false);
            }
            Ok(ToolOutcome::ClarificationRequested(question))
        }
        "query_graphify" => {
            let mode = args.get("mode").and_then(|v| v.as_str()).unwrap_or("query");
            let query = args.get("query").and_then(|v| v.as_str()).unwrap_or("");
            let target = args.get("target").and_then(|v| v.as_str());
            let repo_dir = jail.canonical_root(root)?;
            let out = run_graphify_query(
                &cfg,
                &repo_dir,
                mode,
                query,
                target,
                Some(&state.active_job),
            )
            .await?;
            Ok(ToolOutcome::Output(out.combined_tail()))
        }
        other => Err(HarnessError::BadRequest(format!(
            "unknown worker tool '{other}'"
        ))),
    }
}

pub fn reject_blackboard_bypass(blackboard_dir: &str, rel_path: &str) -> Result<(), HarnessError> {
    let norm = rel_path.replace('\\', "/");
    let prefix = format!("{blackboard_dir}/");
    if norm.starts_with(&prefix) || norm == blackboard_dir {
        return Err(HarnessError::Forbidden(
            "worker must use write_worker_notes instead of patching .muse-harness directly"
                .to_string(),
        ));
    }
    Ok(())
}

fn record_file_patch(state: &AppState, task_id: &str, rel_path: &str) {
    let norm = rel_path.replace('\\', "/");
    let _ = state.tasks.update(task_id, |rec| {
        let count = rec.file_patch_counts.entry(norm).or_insert(0);
        *count += 1;
    });
}

pub fn apply_unique_search_replace(
    content: &str,
    old_block: &str,
    new_block: &str,
) -> Result<String, HarnessError> {
    if old_block.is_empty() {
        return Err(HarnessError::BadRequest(
            "old_block must not be empty".to_string(),
        ));
    }
    let count = content.matches(old_block).count();
    if count == 1 {
        return Ok(content.replacen(old_block, new_block, 1));
    }
    if count > 1 {
        return Err(HarnessError::BadRequest(format!(
            "old_block matched {count} times; must match uniquely (use more context or replace_lines)"
        )));
    }
    if content.contains("\r\n") {
        let crlf_old = old_block.replace("\r\n", "\n").replace('\n', "\r\n");
        let crlf_count = content.matches(&crlf_old).count();
        if crlf_count == 1 {
            let crlf_new = new_block.replace("\r\n", "\n").replace('\n', "\r\n");
            return Ok(content.replacen(&crlf_old, &crlf_new, 1));
        }
        if crlf_count > 1 {
            return Err(HarnessError::BadRequest(format!(
                "old_block matched {crlf_count} times; must match uniquely (use more context or replace_lines)"
            )));
        }
    }
    Err(HarnessError::BadRequest(
        "old_block not found in target file".to_string(),
    ))
}

pub fn apply_replace_lines(
    content: &str,
    start_line: usize,
    end_line: usize,
    new_content: &str,
) -> Result<String, HarnessError> {
    if start_line == 0 || end_line < start_line {
        return Err(HarnessError::BadRequest(
            "start_line must be >= 1 and end_line >= start_line".to_string(),
        ));
    }
    let eol = if content.contains("\r\n") { "\r\n" } else { "\n" };
    let trailing_newline = content.ends_with('\n');
    let mut lines: Vec<&str> = content.lines().collect();
    if start_line > lines.len() {
        return Err(HarnessError::BadRequest(format!(
            "start_line {start_line} exceeds file line count ({})",
            lines.len()
        )));
    }
    let clamped_end = end_line.min(lines.len());
    let replacement: Vec<&str> = if new_content.is_empty() {
        Vec::new()
    } else {
        new_content.lines().collect()
    };
    lines.splice((start_line - 1)..clamped_end, replacement);
    let mut out = lines.join(eol);
    if trailing_newline && !out.ends_with(eol) {
        out.push_str(eol);
    }
    Ok(out)
}

pub fn update_handoff_worker_section(existing: &str, worker_section_body: &str) -> String {
    const MARKER: &str = "## Worker Status & Questions";
    let muse_part = if let Some(idx) = existing.find(MARKER) {
        existing[..idx].trim_end().to_string()
    } else if existing.trim().is_empty() {
        "## Muse Tasks & Answers\n\n(none yet)".to_string()
    } else {
        existing.trim_end().to_string()
    };
    format!("{muse_part}\n\n{MARKER}\n\n{}\n", worker_section_body.trim())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn search_replace_requires_unique_match() {
        let src = "let a = 1;\nlet b = 2;\n";
        let ok = apply_unique_search_replace(src, "let a = 1;", "let a = 10;").unwrap();
        assert_eq!(ok, "let a = 10;\nlet b = 2;\n");

        let dup = "let x = 1;\nlet x = 1;\n";
        assert!(apply_unique_search_replace(dup, "let x = 1;", "let x = 2;").is_err());
        assert!(apply_unique_search_replace(src, "missing", "x").is_err());
    }

    #[test]
    fn replace_lines_replaces_range_cleanly() {
        let src = "line1\nline2\nline3\nline4\n";
        let out = apply_replace_lines(src, 2, 3, "new2\nnew3").unwrap();
        assert_eq!(out, "line1\nnew2\nnew3\nline4\n");
    }

    #[test]
    fn tool_schema_omits_graphify_unless_enabled() {
        let without = build_tool_schemas(false);
        assert!(!without
            .iter()
            .any(|t| t["function"]["name"] == "query_graphify"));

        let with = build_tool_schemas(true);
        assert!(with
            .iter()
            .any(|t| t["function"]["name"] == "query_graphify"));
    }

    #[test]
    fn search_replace_and_replace_lines_preserve_crlf() {
        let crlf_src = "line1\r\nline2\r\nline3\r\n";
        let sr_out =
            apply_unique_search_replace(crlf_src, "line1\nline2", "line1\nline2_mod").unwrap();
        assert_eq!(sr_out, "line1\r\nline2_mod\r\nline3\r\n");

        let rl_out = apply_replace_lines(crlf_src, 2, 2, "new2\nnew2b").unwrap();
        assert_eq!(rl_out, "line1\r\nnew2\r\nnew2b\r\nline3\r\n");
    }
}
