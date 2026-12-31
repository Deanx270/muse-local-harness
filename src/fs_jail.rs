use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

use crate::config::LimitsConfig;
use crate::error::HarnessError;

/// Reserved Windows device names (case-insensitive, with or without extension).
const WINDOWS_RESERVED_DEVICES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

#[derive(Debug, Clone)]
pub struct FsJail {
    roots: BTreeMap<String, PathBuf>,
    limits: LimitsConfig,
}

impl FsJail {
    pub fn new(roots: BTreeMap<String, PathBuf>, limits: LimitsConfig) -> Self {
        Self { roots, limits }
    }

    pub fn root_names(&self) -> Vec<String> {
        self.roots.keys().cloned().collect()
    }

    /// Resolve and canonicalize a named root directory.
    pub fn canonical_root(&self, root_name: &str) -> Result<PathBuf, HarnessError> {
        let root_path = self.roots.get(root_name).ok_or_else(|| {
            HarnessError::NotFound(format!("unknown root '{root_name}'"))
        })?;
        let canonical = fs::canonicalize(root_path).map_err(|e| {
            HarnessError::NotFound(format!(
                "root '{root_name}' does not exist or cannot be canonicalized: {e}"
            ))
        })?;
        if !canonical.is_dir() {
            return Err(HarnessError::PathViolation(format!(
                "root '{root_name}' is not a directory"
            )));
        }
        Ok(canonical)
    }

    /// Validate a relative path string against traversal, absolute paths, Windows device/UNC
    /// paths, and NUL bytes before joining onto a canonical root.
    pub fn sanitize_rel_path(rel_path: &str) -> Result<PathBuf, HarnessError> {
        if rel_path.contains('\0') {
            return Err(HarnessError::PathViolation(
                "path contains NUL byte".to_string(),
            ));
        }
        let trimmed = rel_path.trim();
        if trimmed.is_empty() || trimmed == "." {
            return Ok(PathBuf::new());
        }
        if trimmed.starts_with("\\\\")
            || trimmed.starts_with("//")
            || trimmed.starts_with('/')
            || trimmed.starts_with('\\')
        {
            return Err(HarnessError::PathViolation(
                "absolute, UNC, or device paths are forbidden".to_string(),
            ));
        }
        // Reject Windows drive letters like `C:` or `C:\foo` or alternate data streams `foo:bar`
        if trimmed.contains(':') {
            return Err(HarnessError::PathViolation(
                "drive prefixes and NTFS alternate data streams (':') are forbidden".to_string(),
            ));
        }

        let normalized = trimmed.replace('\\', "/");
        let mut clean = PathBuf::new();
        for comp in Path::new(&normalized).components() {
            match comp {
                Component::Normal(part) => {
                    let s = part.to_string_lossy();
                    if is_reserved_windows_device(&s) {
                        return Err(HarnessError::PathViolation(format!(
                            "reserved Windows device name '{s}' is forbidden"
                        )));
                    }
                    clean.push(part);
                }
                Component::CurDir => {}
                Component::ParentDir => {
                    return Err(HarnessError::PathViolation(
                        "parent directory traversal ('..') is forbidden".to_string(),
                    ));
                }
                Component::RootDir | Component::Prefix(_) => {
                    return Err(HarnessError::PathViolation(
                        "absolute or prefixed paths are forbidden".to_string(),
                    ));
                }
            }
        }
        Ok(clean)
    }

    /// Resolve an existing file or directory strictly inside `root_name`, canonicalizing symlinks
    /// and rejecting any escape outside the canonical root.
    pub fn resolve_existing(&self, root_name: &str, rel_path: &str) -> Result<PathBuf, HarnessError> {
        let canonical_root = self.canonical_root(root_name)?;
        let clean_rel = Self::sanitize_rel_path(rel_path)?;
        let joined = canonical_root.join(&clean_rel);

        let canonical_target = fs::canonicalize(&joined).map_err(|_| {
            HarnessError::NotFound(format!("path not found: '{rel_path}' in root '{root_name}'"))
        })?;

        if !canonical_target.starts_with(&canonical_root) {
            return Err(HarnessError::PathViolation(format!(
                "path '{rel_path}' escapes root '{root_name}' via symlink or junction"
            )));
        }
        Ok(canonical_target)
    }

    /// Resolve a target path for writing (file may not yet exist). Every existing ancestor is
    /// canonicalized and verified to stay inside the canonical root.
    pub fn resolve_for_write(&self, root_name: &str, rel_path: &str) -> Result<PathBuf, HarnessError> {
        let canonical_root = self.canonical_root(root_name)?;
        let clean_rel = Self::sanitize_rel_path(rel_path)?;
        if clean_rel.as_os_str().is_empty() {
            return Err(HarnessError::PathViolation(
                "cannot write directly to the root directory".to_string(),
            ));
        }

        // Walk ancestors until we find the nearest existing path, canonicalize it, and verify containment.
        let candidate = canonical_root.join(&clean_rel);
        let mut existing_ancestor = candidate.as_path();
        let mut missing_tail = Vec::new();
        while !existing_ancestor.exists() {
            let file_name = existing_ancestor.file_name().ok_or_else(|| {
                HarnessError::PathViolation("invalid target path".to_string())
            })?;
            missing_tail.push(file_name.to_os_string());
            existing_ancestor = existing_ancestor.parent().ok_or_else(|| {
                HarnessError::PathViolation("target path has no valid ancestor".to_string())
            })?;
        }

        let canonical_ancestor = fs::canonicalize(existing_ancestor).map_err(|e| {
            HarnessError::PathViolation(format!("failed to canonicalize ancestor: {e}"))
        })?;
        if !canonical_ancestor.starts_with(&canonical_root) {
            return Err(HarnessError::PathViolation(format!(
                "write target '{rel_path}' escapes root '{root_name}'"
            )));
        }

        // Also if target itself already exists as a symlink, canonicalize it explicitly.
        if missing_tail.is_empty() {
            return Ok(canonical_ancestor);
        }

        let mut resolved = canonical_ancestor;
        for part in missing_tail.into_iter().rev() {
            resolved.push(part);
        }
        Ok(resolved)
    }

    /// Read a file bounded by `limits.max_read_bytes` (default 2 MB).
    pub fn read_file_bounded(
        &self,
        root_name: &str,
        rel_path: &str,
    ) -> Result<Vec<u8>, HarnessError> {
        let target = self.resolve_existing(root_name, rel_path)?;
        let meta = fs::metadata(&target)?;
        if !meta.is_file() {
            return Err(HarnessError::BadRequest(format!(
                "'{rel_path}' is not a regular file"
            )));
        }
        if meta.len() > self.limits.max_read_bytes {
            return Err(HarnessError::PayloadTooLarge(format!(
                "file size {} bytes exceeds max_read_bytes ({} bytes)",
                meta.len(),
                self.limits.max_read_bytes
            )));
        }

        let file = fs::File::open(&target)?;
        let mut buf = Vec::with_capacity(meta.len() as usize);
        let max_plus_one = self.limits.max_read_bytes + 1;
        file.take(max_plus_one).read_to_end(&mut buf)?;
        if buf.len() as u64 > self.limits.max_read_bytes {
            return Err(HarnessError::PayloadTooLarge(format!(
                "file exceeded max_read_bytes ({} bytes) during read",
                self.limits.max_read_bytes
            )));
        }
        Ok(buf)
    }

    /// Atomically write a file inside `root_name` by writing to a temp file in the same directory
    /// and renaming. Hard-blocked when `read_only` is true or payload exceeds `max_write_bytes`.
    /// NOTE: Intentionally no delete method exists anywhere on `FsJail`.
    pub fn atomic_write(
        &self,
        root_name: &str,
        rel_path: &str,
        content: &[u8],
        read_only: bool,
    ) -> Result<PathBuf, HarnessError> {
        if read_only {
            return Err(HarnessError::ReadOnly);
        }
        if content.len() as u64 > self.limits.max_write_bytes {
            return Err(HarnessError::PayloadTooLarge(format!(
                "write size {} bytes exceeds max_write_bytes ({} bytes)",
                content.len(),
                self.limits.max_write_bytes
            )));
        }

        let target = self.resolve_for_write(root_name, rel_path)?;
        let parent = target.parent().ok_or_else(|| {
            HarnessError::PathViolation("target file has no parent directory".to_string())
        })?;
        fs::create_dir_all(parent)?;

        // Re-verify parent canonicalization after creation.
        let canonical_root = self.canonical_root(root_name)?;
        let canonical_parent = fs::canonicalize(parent)?;
        if !canonical_parent.starts_with(&canonical_root) {
            return Err(HarnessError::PathViolation(
                "parent directory escaped root".to_string(),
            ));
        }

        let tmp_path = canonical_parent.join(format!(".muse-tmp-{}", uuid::Uuid::new_v4()));
        {
            let mut f = fs::File::create(&tmp_path)?;
            f.write_all(content)?;
            f.sync_all()?;
        }

        if let Err(e) = fs::rename(&tmp_path, &target) {
            let _ = fs::remove_file(&tmp_path);
            return Err(HarnessError::Internal(format!(
                "atomic rename failed for '{}': {e}",
                rel_path
            )));
        }
        Ok(target)
    }
}

fn is_reserved_windows_device(component: &str) -> bool {
    let trimmed = component.trim_end_matches(['.', ' ']);
    let stem = trimmed.split('.').next().unwrap_or(trimmed);
    WINDOWS_RESERVED_DEVICES
        .iter()
        .any(|d| d.eq_ignore_ascii_case(stem))
}

/// Strip the Windows verbatim `\\?\` prefix (and map `\\?\UNC\` to `\\`) for human/agent
/// display output while keeping canonicalized paths intact inside `FsJail`.
pub fn display_clean_path(path: &Path) -> String {
    let s = path.to_string_lossy();
    if let Some(unc) = s.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(stripped) = s.strip_prefix(r"\\?\") {
        stripped.to_string()
    } else {
        s.into_owned()
    }
}

/// Resolve an external read-only reference path (e.g. `C:\path\to\reference-folder`), rejecting NUL bytes,
/// Windows device paths, reserved device names, and any path inside `harness_home` (`secrets.json`,
/// `audit.log`, credentials). Returns the canonicalized path.
pub fn resolve_external_read_path(
    raw_path: &str,
    harness_home: &Path,
) -> Result<PathBuf, HarnessError> {
    if raw_path.contains('\0') {
        return Err(HarnessError::PathViolation(
            "external path contains NUL byte".to_string(),
        ));
    }
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err(HarnessError::BadRequest(
            "external path must not be empty".to_string(),
        ));
    }
    if trimmed.starts_with(r"\\.\") || trimmed.starts_with(r"\\?\") {
        return Err(HarnessError::PathViolation(
            "Windows device namespace paths are forbidden".to_string(),
        ));
    }

    for comp in Path::new(trimmed).components() {
        if let Component::Normal(part) = comp {
            let s = part.to_string_lossy();
            if is_reserved_windows_device(&s) {
                return Err(HarnessError::PathViolation(format!(
                    "reserved Windows device name '{s}' is forbidden"
                )));
            }
        }
    }

    let canonical_target = fs::canonicalize(trimmed).map_err(|e| {
        HarnessError::NotFound(format!("external path not found '{trimmed}': {e}"))
    })?;

    if harness_home.exists() {
        if let Ok(canonical_home) = fs::canonicalize(harness_home) {
            if canonical_target.starts_with(&canonical_home) {
                return Err(HarnessError::Forbidden(
                    "access to harness home directory (.muse-harness) is hard-blocked".to_string(),
                ));
            }
        }
    }

    Ok(canonical_target)
}

/// Return true if `canonical_target` is inside any folder in `external_roots`.
pub fn is_path_in_external_roots(canonical_target: &Path, external_roots: &[PathBuf]) -> bool {
    external_roots.iter().any(|root| {
        fs::canonicalize(root)
            .map(|c| canonical_target.starts_with(&c))
            .unwrap_or(false)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn make_jail(root_dir: &Path) -> FsJail {
        let mut roots = BTreeMap::new();
        roots.insert("demo".to_string(), root_dir.to_path_buf());
        FsJail::new(roots, LimitsConfig::default())
    }

    #[test]
    fn rejects_traversal_absolute_and_windows_device_paths() {
        let dir = TempDir::new().unwrap();
        let jail = make_jail(dir.path());

        let bad_paths = [
            "../secret.txt",
            "a/../../secret.txt",
            "/etc/passwd",
            "\\Windows\\System32",
            "C:\\Windows\\win.ini",
            "C:foo.txt",
            "\\\\?\\C:\\Windows",
            "\\\\server\\share\\file.txt",
            "CON",
            "sub/NUL.txt",
            "COM1",
            "LPT9.log",
            "file.txt:ads",
            "bad\0name.txt",
        ];

        for p in bad_paths {
            assert!(
                jail.resolve_existing("demo", p).is_err(),
                "expected resolve_existing to reject '{p}'"
            );
            assert!(
                jail.resolve_for_write("demo", p).is_err(),
                "expected resolve_for_write to reject '{p}'"
            );
        }
    }

    #[test]
    fn enforces_read_only_and_atomic_write_overwrite() {
        let dir = TempDir::new().unwrap();
        let jail = make_jail(dir.path());

        // Read-only blocks write
        let err = jail
            .atomic_write("demo", "hello.txt", b"first", true)
            .unwrap_err();
        assert!(matches!(err, HarnessError::ReadOnly));

        // Write allowed when read_only == false
        jail.atomic_write("demo", "nested/hello.txt", b"first", false)
            .unwrap();
        assert_eq!(
            jail.read_file_bounded("demo", "nested/hello.txt").unwrap(),
            b"first"
        );

        // Overwrite existing file atomically
        jail.atomic_write("demo", "nested/hello.txt", b"second", false)
            .unwrap();
        assert_eq!(
            jail.read_file_bounded("demo", "nested/hello.txt").unwrap(),
            b"second"
        );
    }

    #[test]
    fn enforces_read_and_write_size_caps() {
        let dir = TempDir::new().unwrap();
        let mut roots = BTreeMap::new();
        roots.insert("demo".to_string(), dir.path().to_path_buf());
        let limits = LimitsConfig {
            max_read_bytes: 8,
            max_write_bytes: 16,
            max_list_entries: 100,
            max_output_tail_lines: 50,
        };
        let jail = FsJail::new(roots, limits);

        // Exceeds max_write_bytes
        assert!(matches!(
            jail.atomic_write("demo", "big.txt", &[b'x'; 17], false),
            Err(HarnessError::PayloadTooLarge(_))
        ));

        // Within max_write_bytes but exceeds max_read_bytes
        jail.atomic_write("demo", "medium.txt", &[b'y'; 12], false)
            .unwrap();
        assert!(matches!(
            jail.read_file_bounded("demo", "medium.txt"),
            Err(HarnessError::PayloadTooLarge(_))
        ));
    }

    #[test]
    fn display_clean_path_strips_windows_verbatim_prefix() {
        assert_eq!(
            display_clean_path(Path::new(r"\\?\C:\Users\demo\repo")),
            r"C:\Users\demo\repo"
        );
        assert_eq!(
            display_clean_path(Path::new(r"\\?\UNC\server\share\repo")),
            r"\\server\share\repo"
        );
        assert_eq!(
            display_clean_path(Path::new(r"E:\Documents\repo")),
            r"E:\Documents\repo"
        );
    }

    #[test]
    fn resolve_external_read_path_blocks_harness_home_and_devices() {
        let home = TempDir::new().unwrap();
        let ext = TempDir::new().unwrap();
        fs::write(home.path().join("secrets.json"), "{}").unwrap();
        fs::write(ext.path().join("ref.txt"), "reference").unwrap();

        // Harness home is hard-blocked
        assert!(matches!(
            resolve_external_read_path(
                &home.path().join("secrets.json").to_string_lossy(),
                home.path()
            ),
            Err(HarnessError::Forbidden(_))
        ));

        // Device paths are blocked
        assert!(matches!(
            resolve_external_read_path(r"\\.\PhysicalDrive0", home.path()),
            Err(HarnessError::PathViolation(_))
        ));
        assert!(matches!(
            resolve_external_read_path("CON", home.path()),
            Err(HarnessError::PathViolation(_))
        ));

        // Normal external file resolves cleanly and matches external root
        let resolved = resolve_external_read_path(
            &ext.path().join("ref.txt").to_string_lossy(),
            home.path(),
        )
        .unwrap();
        assert!(is_path_in_external_roots(&resolved, &[ext.path().to_path_buf()]));
    }
}
