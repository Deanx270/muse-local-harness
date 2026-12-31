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

/// Guess a MIME type from a file extension for binary download responses.
pub fn guess_mime_type(path: &std::path::Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "gif" => "image/gif",
        "svg" => "image/svg+xml",
        "json" => "application/json",
        "txt" | "md" => "text/plain",
        _ => "application/octet-stream",
    }
}

/// Encode bytes as standard RFC 4648 Base64.
pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Decode standard RFC 4648 Base64 (ignoring ASCII whitespace).
pub fn base64_decode(input: &str) -> Result<Vec<u8>, HarnessError> {
    let clean: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if !clean.len().is_multiple_of(4) {
        return Err(HarnessError::BadRequest(
            "invalid base64 length".to_string(),
        ));
    }
    if clean.is_empty() {
        return Ok(Vec::new());
    }

    fn val(b: u8) -> Result<u8, HarnessError> {
        match b {
            b'A'..=b'Z' => Ok(b - b'A'),
            b'a'..=b'z' => Ok(b - b'a' + 26),
            b'0'..=b'9' => Ok(b - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err(HarnessError::BadRequest(format!(
                "invalid base64 character '{}'",
                b as char
            ))),
        }
    }

    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    let (chunks, _) = clean.as_chunks::<4>();
    for (idx, chunk) in chunks.iter().enumerate() {
        let is_last = (idx + 1) * 4 == clean.len();
        if chunk[0] == b'=' || chunk[1] == b'=' {
            return Err(HarnessError::BadRequest("invalid base64 padding".to_string()));
        }
        let a = val(chunk[0])? as u32;
        let b = val(chunk[1])? as u32;
        let pad2 = chunk[2] == b'=';
        let pad3 = chunk[3] == b'=';
        if (pad2 || pad3) && !is_last {
            return Err(HarnessError::BadRequest(
                "unexpected '=' before end of base64 payload".to_string(),
            ));
        }
        if pad2 && !pad3 {
            return Err(HarnessError::BadRequest("invalid base64 padding".to_string()));
        }
        let c = if pad2 { 0 } else { val(chunk[2])? as u32 };
        let d = if pad3 { 0 } else { val(chunk[3])? as u32 };
        let n = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((n >> 16) & 0xFF) as u8);
        if !pad2 {
            out.push(((n >> 8) & 0xFF) as u8);
        }
        if !pad3 {
            out.push((n & 0xFF) as u8);
        }
    }
    Ok(out)
}

/// Apply an exact unique substring replacement, preserving CRLF line endings when present.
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

/// Replace a 1-indexed inclusive line range `[start_line, end_line]`, preserving CRLF/LF.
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

    #[test]
    fn base64_roundtrips_and_rejects_invalid_input() {
        let samples: &[&[u8]] = &[
            b"",
            b"a",
            b"ab",
            b"abc",
            b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR",
        ];
        for raw in samples {
            let enc = base64_encode(raw);
            let dec = base64_decode(&enc).unwrap();
            assert_eq!(dec, *raw);
        }
        assert!(base64_decode("abc").is_err());
        assert!(base64_decode("ab$d").is_err());
        assert!(base64_decode("a=cd").is_err());
    }

    #[test]
    fn search_replace_requires_unique_match_and_preserves_crlf() {
        let src = "let a = 1;\nlet b = 2;\n";
        let ok = apply_unique_search_replace(src, "let a = 1;", "let a = 10;").unwrap();
        assert_eq!(ok, "let a = 10;\nlet b = 2;\n");

        let dup = "let x = 1;\nlet x = 1;\n";
        assert!(apply_unique_search_replace(dup, "let x = 1;", "let x = 2;").is_err());
        assert!(apply_unique_search_replace(src, "missing", "x").is_err());

        let crlf_src = "line1\r\nline2\r\nline3\r\n";
        let sr_out =
            apply_unique_search_replace(crlf_src, "line1\nline2", "line1\nline2_mod").unwrap();
        assert_eq!(sr_out, "line1\r\nline2_mod\r\nline3\r\n");

        let rl_out = apply_replace_lines(crlf_src, 2, 2, "new2\nnew2b").unwrap();
        assert_eq!(rl_out, "line1\r\nnew2\r\nnew2b\r\nline3\r\n");
    }
}
