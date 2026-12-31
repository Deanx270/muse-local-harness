use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn find_rc_exe() -> Option<PathBuf> {
    if let Ok(path_var) = env::var("PATH") {
        for dir in env::split_paths(&path_var) {
            let candidate = dir.join("rc.exe");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    let mut kits_roots = Vec::new();
    if let Ok(pf86) = env::var("ProgramFiles(x86)") {
        kits_roots.push(PathBuf::from(pf86).join("Windows Kits").join("10").join("bin"));
    }
    if let Ok(pf) = env::var("ProgramFiles") {
        kits_roots.push(PathBuf::from(pf).join("Windows Kits").join("10").join("bin"));
    }

    let mut candidates = Vec::new();
    for root in kits_roots {
        if let Ok(entries) = fs::read_dir(&root) {
            for entry in entries.flatten() {
                let candidate = entry.path().join("x64").join("rc.exe");
                if candidate.is_file() {
                    candidates.push(candidate);
                }
            }
        }
    }
    candidates.sort();
    candidates.pop()
}

fn parse_version_tuple(version: &str) -> (u16, u16, u16, u16) {
    let mut parts = version
        .split('.')
        .map(|s| s.split('-').next().unwrap_or("0").parse::<u16>().unwrap_or(0));
    (
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
    )
}

fn escape_rc_string(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=assets/app.ico");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_os != "windows" || target_env != "msvc" {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let icon_path = manifest_dir.join("assets").join("app.ico");
    if !icon_path.is_file() {
        panic!("Missing Windows icon file: {}", icon_path.display());
    }

    let Some(rc_exe) = find_rc_exe() else {
        panic!("Could not find rc.exe (Windows SDK). Install the Windows 10/11 SDK or add rc.exe to PATH.");
    };

    let version = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.1.0".to_string());
    let (maj, min, pat, rev) = parse_version_tuple(&version);
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let rc_path = out_dir.join("muse_local_harness.rc");
    let res_path = out_dir.join("muse_local_harness.res");

    let icon_rc = escape_rc_string(&icon_path.to_string_lossy());
    let version_rc = escape_rc_string(&version);

    let rc_contents = format!(
        "1 ICON \"{icon_rc}\"\n\
1 VERSIONINFO\n\
FILEVERSION {maj},{min},{pat},{rev}\n\
PRODUCTVERSION {maj},{min},{pat},{rev}\n\
FILEFLAGSMASK 0x3fL\n\
FILEFLAGS 0x0L\n\
FILEOS 0x40004L\n\
FILETYPE 0x1L\n\
FILESUBTYPE 0x0L\n\
BEGIN\n\
    BLOCK \"StringFileInfo\"\n\
    BEGIN\n\
        BLOCK \"040904B0\"\n\
        BEGIN\n\
            VALUE \"CompanyName\", \"Muse Local Harness\"\n\
            VALUE \"FileDescription\", \"Muse Local Harness - Local AI companion service\"\n\
            VALUE \"FileVersion\", \"{version_rc}\"\n\
            VALUE \"InternalName\", \"muse-local-harness\"\n\
            VALUE \"OriginalFilename\", \"muse-local-harness.exe\"\n\
            VALUE \"ProductName\", \"Muse Local Harness\"\n\
            VALUE \"ProductVersion\", \"{version_rc}\"\n\
        END\n\
    END\n\
    BLOCK \"VarFileInfo\"\n\
    BEGIN\n\
        VALUE \"Translation\", 0x0409, 1200\n\
    END\n\
END\n"
    );

    fs::write(&rc_path, rc_contents).expect("failed to write .rc file");

    let status = Command::new(&rc_exe)
        .args(["/nologo", "/fo"])
        .arg(&res_path)
        .arg(&rc_path)
        .status()
        .unwrap_or_else(|e| panic!("failed to invoke {}: {e}", rc_exe.display()));
    if !status.success() {
        panic!("rc.exe failed with status {status}");
    }

    if !Path::new(&res_path).is_file() {
        panic!("rc.exe did not produce {}", res_path.display());
    }

    println!("cargo:rustc-link-arg-bins={}", res_path.display());
}
