use std::path::Path;
use std::sync::Arc;

use crate::config::AppConfig;
use crate::error::HarnessError;
use crate::runner::{run_command_in_dir, ActiveJobController, CommandOutput};
use crate::worker::is_graphify_on_path;

pub fn is_graphify_active(cfg: &AppConfig) -> bool {
    cfg.graphify.enabled && is_graphify_on_path()
}

/// Execute a Graphify CLI query (`query`, `path`, `explain`) strictly when opt-in enabled.
pub async fn run_graphify_query(
    cfg: &AppConfig,
    repo_dir: &Path,
    mode: &str,
    query: &str,
    target: Option<&str>,
    controller: Option<&Arc<ActiveJobController>>,
) -> Result<CommandOutput, HarnessError> {
    if !cfg.graphify.enabled {
        return Err(HarnessError::Forbidden(
            "Graphify is disabled in configuration".to_string(),
        ));
    }
    if !is_graphify_on_path() {
        return Err(HarnessError::NotFound(
            "graphify CLI was not found on PATH".to_string(),
        ));
    }
    if query.trim().is_empty() {
        return Err(HarnessError::BadRequest(
            "Graphify query must not be empty".to_string(),
        ));
    }

    let safe_q = query.replace('"', "\\\"");
    let cmd = match mode {
        "query" => format!("graphify query \"{safe_q}\""),
        "explain" => format!("graphify explain \"{safe_q}\""),
        "path" => {
            let t = target
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    HarnessError::BadRequest("Graphify 'path' mode requires 'target'".to_string())
                })?;
            let safe_t = t.replace('"', "\\\"");
            format!("graphify path \"{safe_q}\" \"{safe_t}\"")
        }
        other => {
            return Err(HarnessError::BadRequest(format!(
                "invalid Graphify mode '{other}' (expected query, path, or explain)"
            )));
        }
    };

    run_command_in_dir(
        repo_dir,
        &cmd,
        30,
        cfg.limits.max_output_tail_lines,
        controller,
    )
    .await
}

/// Auto-run `graphify update .` ONLY if `cfg.graphify.enabled == true`,
/// `graphify` is on PATH, and `graphify-out/` already exists in `repo_dir`.
pub async fn maybe_update_graphify(
    cfg: &AppConfig,
    repo_dir: &Path,
    controller: Option<&Arc<ActiveJobController>>,
) -> Option<CommandOutput> {
    if !cfg.graphify.enabled || !is_graphify_on_path() || !repo_dir.join("graphify-out").is_dir() {
        return None;
    }
    run_command_in_dir(
        repo_dir,
        "graphify update .",
        60,
        cfg.limits.max_output_tail_lines,
        controller,
    )
    .await
    .ok()
}
