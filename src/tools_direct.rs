use std::fs;
use std::io::{BufRead, BufReader};

use ignore::WalkBuilder;
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::error::HarnessError;
use crate::fs_jail::FsJail;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListFilesResult {
    pub root: String,
    pub base_path: String,
    pub entries: Vec<String>,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchMatch {
    pub file: String,
    pub line: usize,
    pub text: String,
    pub context_before: Option<String>,
    pub context_after: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchCodeResult {
    pub root: String,
    pub pattern: String,
    pub matches: Vec<SearchMatch>,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadLinesResult {
    pub root: String,
    pub rel_path: String,
    pub start_line: usize,
    pub end_line: usize,
    pub total_lines: usize,
    pub content: String,
}

/// List files and directories inside `(root, rel_path)` respecting `.gitignore`,
/// bounded by `max_entries`.
pub fn list_files(
    jail: &FsJail,
    root: &str,
    rel_path: &str,
    max_entries: usize,
) -> Result<ListFilesResult, HarnessError> {
    let canonical_root = jail.canonical_root(root)?;
    let target = if rel_path.trim().is_empty() || rel_path.trim() == "." {
        canonical_root.clone()
    } else {
        jail.resolve_existing(root, rel_path)?
    };

    if !target.is_dir() {
        return Err(HarnessError::BadRequest(format!(
            "'{rel_path}' is not a directory"
        )));
    }

    let mut entries = Vec::new();
    let mut truncated = false;

    let walker = WalkBuilder::new(&target)
        .hidden(false)
        .git_ignore(true)
        .git_global(true)
        .git_exclude(true)
        .filter_entry(|e| e.file_name() != ".git")
        .build();

    for dent in walker.flatten() {
        let p = dent.path();
        if p == target {
            continue;
        }
        if let Ok(rel) = p.strip_prefix(&canonical_root) {
            let mut s = rel.to_string_lossy().replace('\\', "/");
            if p.is_dir() {
                s.push('/');
            }
            if entries.len() >= max_entries {
                truncated = true;
                break;
            }
            entries.push(s);
        }
    }

    entries.sort();

    Ok(ListFilesResult {
        root: root.to_string(),
        base_path: rel_path.to_string(),
        entries,
        truncated,
    })
}

/// Search files inside `root` for `pattern` (regex), optionally filtered by a simple glob/substring
/// on the relative path (e.g. `*.rs` or `src/`), respecting `.gitignore`.
pub fn search_code(
    jail: &FsJail,
    root: &str,
    pattern: &str,
    glob: Option<&str>,
    max_matches: usize,
) -> Result<SearchCodeResult, HarnessError> {
    if pattern.trim().is_empty() {
        return Err(HarnessError::BadRequest(
            "search pattern must not be empty".to_string(),
        ));
    }
    let re = Regex::new(pattern)
        .map_err(|e| HarnessError::BadRequest(format!("invalid regex '{pattern}': {e}")))?;
    let glob_re = match glob.map(str::trim).filter(|g| !g.is_empty()) {
        Some(g) => Some(glob_to_regex(g)?),
        None => None,
    };

    let canonical_root = jail.canonical_root(root)?;
    let walker = WalkBuilder::new(&canonical_root)
        .hidden(false)
        .git_ignore(true)
        .filter_entry(|e| e.file_name() != ".git")
        .build();

    let mut matches = Vec::new();
    let mut truncated = false;

    'outer: for dent in walker.flatten() {
        let path = dent.path();
        if !path.is_file() {
            continue;
        }
        let Ok(rel) = path.strip_prefix(&canonical_root) else {
            continue;
        };
        let rel_str = rel.to_string_lossy().replace('\\', "/");

        if let Some(ref gre) = glob_re {
            let file_name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            if !gre.is_match(&rel_str) && !gre.is_match(&file_name) {
                continue;
            }
        }

        // Skip very large files (> 2 MB) during grep
        if let Ok(meta) = fs::metadata(path) {
            if meta.len() > 2 * 1024 * 1024 {
                continue;
            }
        }

        let Ok(file) = fs::File::open(path) else {
            continue;
        };
        let reader = BufReader::new(file);
        let lines: Vec<String> = match reader.lines().collect::<Result<Vec<_>, _>>() {
            Ok(l) => l,
            Err(_) => continue, // skip binary / non-UTF8 files
        };

        for (idx, line) in lines.iter().enumerate() {
            if re.is_match(line) {
                if matches.len() >= max_matches {
                    truncated = true;
                    break 'outer;
                }
                let before = idx.checked_sub(1).and_then(|i| lines.get(i)).cloned();
                let after = lines.get(idx + 1).cloned();
                matches.push(SearchMatch {
                    file: rel_str.clone(),
                    line: idx + 1,
                    text: truncate_line(line, 240),
                    context_before: before.map(|s| truncate_line(&s, 200)),
                    context_after: after.map(|s| truncate_line(&s, 200)),
                });
            }
        }
    }

    Ok(SearchCodeResult {
        root: root.to_string(),
        pattern: pattern.to_string(),
        matches,
        truncated,
    })
}

/// Read 1-indexed inclusive line range `[start_line, end_line]` from `(root, rel_path)`.
pub fn read_lines(
    jail: &FsJail,
    root: &str,
    rel_path: &str,
    start_line: usize,
    end_line: usize,
) -> Result<ReadLinesResult, HarnessError> {
    if start_line == 0 || end_line < start_line {
        return Err(HarnessError::BadRequest(
            "start_line must be >= 1 and end_line >= start_line".to_string(),
        ));
    }
    let bytes = jail.read_file_bounded(root, rel_path)?;
    let text = String::from_utf8_lossy(&bytes);
    let all_lines: Vec<&str> = text.lines().collect();
    let total_lines = all_lines.len();

    let clamped_end = end_line.min(total_lines);
    let mut numbered = String::new();
    if start_line <= total_lines {
        for line_no in start_line..=clamped_end {
            if !numbered.is_empty() {
                numbered.push('\n');
            }
            numbered.push_str(&format!("{line_no}: {}", all_lines[line_no - 1]));
        }
    }

    Ok(ReadLinesResult {
        root: root.to_string(),
        rel_path: rel_path.to_string(),
        start_line,
        end_line: clamped_end,
        total_lines,
        content: numbered,
    })
}

fn truncate_line(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let prefix: String = s.chars().take(max_chars).collect();
        format!("{prefix}...")
    }
}

fn glob_to_regex(glob: &str) -> Result<Regex, HarnessError> {
    let mut regex = String::from("^");
    for ch in glob.chars() {
        match ch {
            '*' => regex.push_str(".*"),
            '?' => regex.push('.'),
            '.' | '+' | '(' | ')' | '|' | '^' | '$' | '{' | '}' | '[' | ']' | '\\' => {
                regex.push('\\');
                regex.push(ch);
            }
            other => regex.push(other),
        }
    }
    regex.push('$');
    Regex::new(&regex)
        .map_err(|e| HarnessError::BadRequest(format!("invalid glob '{glob}': {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::LimitsConfig;
    use std::collections::BTreeMap;
    use tempfile::TempDir;

    fn setup_jail(dir: &TempDir) -> FsJail {
        let mut roots = BTreeMap::new();
        roots.insert("demo".to_string(), dir.path().to_path_buf());
        FsJail::new(roots, LimitsConfig::default())
    }

    #[test]
    fn lists_searches_and_reads_line_ranges() {
        let dir = TempDir::new().unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::write(
            dir.path().join("src/main.rs"),
            "fn main() {\n    let x = 42;\n    println!(\"{x}\");\n}\n",
        )
        .unwrap();
        fs::write(dir.path().join("notes.txt"), "hello world").unwrap();

        let jail = setup_jail(&dir);
        let listed = list_files(&jail, "demo", ".", 1).unwrap();
        assert!(listed.truncated);
        assert_eq!(listed.entries.len(), 1);

        let all = list_files(&jail, "demo", ".", 100).unwrap();
        assert!(!all.truncated);
        assert!(all.entries.contains(&"src/main.rs".to_string()));

        let searched = search_code(&jail, "demo", r"let x = \d+", Some("*.rs"), 50).unwrap();
        assert_eq!(searched.matches.len(), 1);
        assert_eq!(searched.matches[0].file, "src/main.rs");
        assert_eq!(searched.matches[0].line, 2);

        let lines = read_lines(&jail, "demo", "src/main.rs", 2, 3).unwrap();
        assert_eq!(lines.total_lines, 4);
        assert_eq!(lines.content, "2:     let x = 42;\n3:     println!(\"{x}\");");
    }
}
