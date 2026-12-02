use std::fs;

use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::config::AppConfig;
use crate::error::HarnessError;
use crate::fs_jail::FsJail;
use crate::worker::tools::update_handoff_worker_section;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlackboardActor {
    Muse,
    Worker,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompactionResult {
    pub session_handoff_path: String,
    pub archived_files: Vec<String>,
    pub decisions_preserved: bool,
}

/// Enforce single-writer ownership over `.muse-harness/*.md` files.
/// - Muse owns: `MUSE_PLAN.md`, `HANDOFF.md` (Tasks/Answers), `DECISIONS.md` (append-only).
/// - Worker owns: `WORKER_NOTES.md`, `HANDOFF.md` (Worker Status/Questions).
pub fn write_blackboard_file(
    jail: &FsJail,
    cfg: &AppConfig,
    actor: BlackboardActor,
    root: &str,
    file: &str,
    content: &str,
) -> Result<String, HarnessError> {
    if cfg.read_only {
        return Err(HarnessError::ReadOnly);
    }

    let rel = format!("{}/{}", cfg.blackboard_dir, file);

    match (actor, file) {
        (BlackboardActor::Muse, "MUSE_PLAN.md") => {
            jail.atomic_write(root, &rel, content.as_bytes(), cfg.read_only)?;
            Ok(format!("Updated {rel}"))
        }
        (BlackboardActor::Muse, "DECISIONS.md") => {
            // Append-only enforcement: cannot truncate or delete existing DECISIONS.md content.
            let existing = match jail.read_file_bounded(root, &rel) {
                Ok(b) => String::from_utf8_lossy(&b).into_owned(),
                Err(HarnessError::NotFound(_)) => String::new(),
                Err(e) => return Err(e),
            };
            let trimmed_existing = existing.trim_end();
            let trimmed_new = content.trim();
            if trimmed_new.is_empty() {
                return Err(HarnessError::BadRequest(
                    "DECISIONS.md entry cannot be empty".to_string(),
                ));
            }
            let combined = if trimmed_existing.is_empty() {
                format!("{trimmed_new}\n")
            } else if trimmed_new.starts_with(trimmed_existing) {
                // Allow caller that loaded full file and appended at the end
                format!("{trimmed_new}\n")
            } else {
                format!("{trimmed_existing}\n\n{trimmed_new}\n")
            };
            jail.atomic_write(root, &rel, combined.as_bytes(), cfg.read_only)?;
            Ok(format!("Appended to {rel}"))
        }
        (BlackboardActor::Muse, "HANDOFF.md") => {
            let existing = match jail.read_file_bounded(root, &rel) {
                Ok(b) => String::from_utf8_lossy(&b).into_owned(),
                Err(HarnessError::NotFound(_)) => String::new(),
                Err(e) => return Err(e),
            };
            let updated = update_handoff_muse_section(&existing, content);
            jail.atomic_write(root, &rel, updated.as_bytes(), cfg.read_only)?;
            Ok(format!("Updated Muse Tasks & Answers section in {rel}"))
        }
        (BlackboardActor::Worker, "WORKER_NOTES.md") => {
            jail.atomic_write(root, &rel, content.as_bytes(), cfg.read_only)?;
            Ok(format!("Updated {rel}"))
        }
        (BlackboardActor::Worker, "HANDOFF.md") => {
            let existing = match jail.read_file_bounded(root, &rel) {
                Ok(b) => String::from_utf8_lossy(&b).into_owned(),
                Err(HarnessError::NotFound(_)) => String::new(),
                Err(e) => return Err(e),
            };
            let updated = update_handoff_worker_section(&existing, content);
            jail.atomic_write(root, &rel, updated.as_bytes(), cfg.read_only)?;
            Ok(format!("Updated Worker Status & Questions section in {rel}"))
        }
        (BlackboardActor::Muse, other) => Err(HarnessError::Forbidden(format!(
            "single-writer policy: Muse cannot write '{other}'"
        ))),
        (BlackboardActor::Worker, other) => Err(HarnessError::Forbidden(format!(
            "single-writer policy: Worker cannot write '{other}'"
        ))),
    }
}

pub fn update_handoff_muse_section(existing: &str, muse_section_body: &str) -> String {
    const WORKER_MARKER: &str = "## Worker Status & Questions";
    const MUSE_MARKER: &str = "## Muse Tasks & Answers";
    let worker_part = existing
        .find(WORKER_MARKER)
        .map(|idx| existing[idx..].trim_end().to_string());

    let mut out = format!("{MUSE_MARKER}\n\n{}\n", muse_section_body.trim());
    if let Some(wp) = worker_part {
        out.push('\n');
        out.push_str(&wp);
        out.push('\n');
    }
    out
}

/// Compact current session by writing `SESSION_HANDOFF.md` and archiving old
/// `HANDOFF.md` and `WORKER_NOTES.md` into `.muse-harness/archive/<timestamp>/`.
/// NEVER archives or deletes `DECISIONS.md`.
pub fn compact_session(
    jail: &FsJail,
    cfg: &AppConfig,
    root: &str,
    summary: &str,
) -> Result<CompactionResult, HarnessError> {
    if cfg.read_only {
        return Err(HarnessError::ReadOnly);
    }

    let repo_dir = jail.canonical_root(root)?;
    let bb_rel = &cfg.blackboard_dir;
    let stamp = Utc::now().format("%Y%m%d-%H%M%S").to_string();

    let mut archived_files = Vec::new();
    for fname in ["HANDOFF.md", "WORKER_NOTES.md"] {
        let src_rel = format!("{bb_rel}/{fname}");
        if let Ok(bytes) = jail.read_file_bounded(root, &src_rel) {
            let dst_rel = format!("{bb_rel}/archive/{stamp}/{fname}");
            jail.atomic_write(root, &dst_rel, &bytes, false)?;
            // Reset active file after archiving (never deleting)
            let reset_banner = format!("# {fname}\n\n(Archived to `archive/{stamp}/{fname}`)\n");
            jail.atomic_write(root, &src_rel, reset_banner.as_bytes(), false)?;
            archived_files.push(dst_rel);
        }
    }

    let decisions_present = repo_dir.join(bb_rel).join("DECISIONS.md").is_file();
    let session_rel = format!("{bb_rel}/SESSION_HANDOFF.md");
    let session_body = format!(
        "# SESSION HANDOFF ({stamp} UTC)\n\n\
         ## Summary\n\n{}\n\n\
         ## Archived Files\n\n{}\n\n\
         > Note: `DECISIONS.md` is append-only and is preserved in `{bb_rel}/DECISIONS.md`.\n",
        if summary.trim().is_empty() {
            "(no summary provided)"
        } else {
            summary.trim()
        },
        if archived_files.is_empty() {
            "- (none)".to_string()
        } else {
            archived_files
                .iter()
                .map(|p| format!("- `{p}`"))
                .collect::<Vec<_>>()
                .join("\n")
        }
    );

    // Ensure archive dir exists if created, and write SESSION_HANDOFF.md atomically
    let _ = fs::create_dir_all(repo_dir.join(bb_rel));
    jail.atomic_write(root, &session_rel, session_body.as_bytes(), false)?;

    Ok(CompactionResult {
        session_handoff_path: session_rel,
        archived_files,
        decisions_preserved: decisions_present || true,
    })
}
