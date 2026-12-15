use std::path::Path;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::sync::Notify;

use crate::error::HarnessError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandOutput {
    pub command: String,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub killed: bool,
    pub stdout_tail: String,
    pub stderr_tail: String,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
}

impl CommandOutput {
    pub fn succeeded(&self) -> bool {
        !self.timed_out && !self.killed && self.exit_code == Some(0)
    }

    pub fn combined_tail(&self) -> String {
        let mut out = String::new();
        if !self.stdout_tail.is_empty() {
            out.push_str("=== STDOUT ===\n");
            out.push_str(&self.stdout_tail);
            if !out.ends_with('\n') {
                out.push('\n');
            }
        }
        if !self.stderr_tail.is_empty() {
            out.push_str("=== STDERR ===\n");
            out.push_str(&self.stderr_tail);
            if !out.ends_with('\n') {
                out.push('\n');
            }
        }
        if out.is_empty() {
            out.push_str("(no output)\n");
        }
        out
    }
}

/// Shared handle to terminate any currently running command/job immediately.
#[derive(Debug, Default)]
pub struct ActiveJobController {
    inner: Mutex<Option<ActiveJob>>,
}

#[derive(Debug)]
struct ActiveJob {
    #[cfg(windows)]
    job_handle: isize,
    kill_notify: Arc<Notify>,
}

impl ActiveJobController {
    pub fn new() -> Self {
        Self::default()
    }

    fn register(&self, #[cfg(windows)] job_handle: isize, kill_notify: Arc<Notify>) {
        if let Ok(mut guard) = self.inner.lock() {
            *guard = Some(ActiveJob {
                #[cfg(windows)]
                job_handle,
                kill_notify,
            });
        }
    }

    fn clear(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            *guard = None;
        }
    }

    /// Immediately terminate the active job object and wake any waiting runner.
    pub fn kill_active(&self) -> bool {
        let active = self.inner.lock().ok().and_then(|mut g| g.take());
        if let Some(job) = active {
            #[cfg(windows)]
            {
                unsafe {
                    windows_sys::Win32::System::JobObjects::TerminateJobObject(
                        job.job_handle as windows_sys::Win32::Foundation::HANDLE,
                        1,
                    );
                }
            }
            job.kill_notify.notify_waiters();
            true
        } else {
            false
        }
    }
}

#[cfg(windows)]
pub(crate) struct WinJobGuard {
    handle: windows_sys::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
unsafe impl Send for WinJobGuard {}
#[cfg(windows)]
unsafe impl Sync for WinJobGuard {}

#[cfg(windows)]
impl WinJobGuard {
    pub(crate) fn create_kill_on_close() -> Result<Self, HarnessError> {
        use std::mem::{size_of, zeroed};
        use std::ptr::null;
        use windows_sys::Win32::System::JobObjects::{
            CreateJobObjectW, JobObjectExtendedLimitInformation, SetInformationJobObject,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        };

        let handle = unsafe { CreateJobObjectW(null(), null()) };
        if handle.is_null() {
            return Err(HarnessError::Internal(format!(
                "CreateJobObjectW failed: {}",
                std::io::Error::last_os_error()
            )));
        }

        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

        let ok = unsafe {
            SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            unsafe { windows_sys::Win32::Foundation::CloseHandle(handle) };
            return Err(HarnessError::Internal(format!(
                "SetInformationJobObject failed: {err}"
            )));
        }

        Ok(Self { handle })
    }

    pub(crate) fn assign_pid(&self, pid: u32) -> Result<(), HarnessError> {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE,
        };

        let proc_handle = unsafe { OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid) };
        if proc_handle.is_null() {
            return Err(HarnessError::Internal(format!(
                "OpenProcess failed for pid {pid}: {}",
                std::io::Error::last_os_error()
            )));
        }

        let ok = unsafe { AssignProcessToJobObject(self.handle, proc_handle) };
        let err = std::io::Error::last_os_error();
        unsafe { CloseHandle(proc_handle) };

        if ok == 0 {
            return Err(HarnessError::Internal(format!(
                "AssignProcessToJobObject failed: {err}"
            )));
        }
        Ok(())
    }

    pub(crate) fn terminate(&self) {
        unsafe {
            windows_sys::Win32::System::JobObjects::TerminateJobObject(self.handle, 1);
        }
    }

    fn raw_isize(&self) -> isize {
        self.handle as isize
    }
}

#[cfg(windows)]
impl Drop for WinJobGuard {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.handle);
        }
    }
}

/// Check if a command string is covered by the allowlist without shell chaining/redirection.
pub fn is_command_allowlisted(command: &str, allowlist: &[String]) -> bool {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return false;
    }
    // Reject shell chaining, subshells, and redirection metacharacters from auto-approval.
    const FORBIDDEN_META: &[&str] = &["&&", "||", ";", "|", ">", "<", "`", "$(", "\n", "\r"];
    if FORBIDDEN_META.iter().any(|m| trimmed.contains(m)) {
        return false;
    }

    allowlist.iter().any(|allowed| {
        let prefix = allowed.trim();
        if prefix.is_empty() {
            return false;
        }
        if trimmed == prefix {
            return true;
        }
        trimmed
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with(char::is_whitespace))
    })
}

fn split_shell_segments(command: &str) -> Vec<String> {
    let mut segments = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = command.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            '\'' if !in_double => {
                in_single = !in_single;
                cur.push(ch);
            }
            '"' if !in_single => {
                in_double = !in_double;
                cur.push(ch);
            }
            ';' | '|' | '&' | '\n' | '\r' if !in_single && !in_double => {
                if (ch == '|' || ch == '&') && chars.peek() == Some(&ch) {
                    chars.next();
                }
                let trimmed = cur.trim().to_string();
                if !trimmed.is_empty() {
                    segments.push(trimmed);
                }
                cur.clear();
            }
            other => cur.push(other),
        }
    }
    let trimmed = cur.trim().to_string();
    if !trimmed.is_empty() {
        segments.push(trimmed);
    }
    segments
}

fn parse_git_segment(segment: &str) -> Option<(String, Vec<String>)> {
    let tokens: Vec<&str> = segment.split_whitespace().collect();
    let first = tokens.first()?;
    let bin = first.trim_matches(|c| c == '"' || c == '\'');
    if !bin.eq_ignore_ascii_case("git") && !bin.eq_ignore_ascii_case("git.exe") {
        return None;
    }

    let mut i = 1;
    while i < tokens.len() {
        let tok = tokens[i];
        if tok == "-C" || tok == "-c" || tok == "--git-dir" || tok == "--work-tree" {
            i += 2;
            continue;
        }
        if tok.starts_with('-') {
            i += 1;
            continue;
        }
        let sub = tok.to_ascii_lowercase();
        let args = tokens[i + 1..].iter().map(|s| s.to_string()).collect();
        return Some((sub, args));
    }
    None
}

/// Return true if any shell segment executes `git push`.
pub fn is_git_push_command(cmd: &str) -> bool {
    split_shell_segments(cmd).into_iter().any(|seg| {
        parse_git_segment(&seg).is_some_and(|(sub, _)| sub == "push")
    })
}

/// Return true if any shell segment executes a destructive git command
/// (`push --force`/`-f`/`--mirror`/`--delete`, `reset --hard`, or `clean` with `-f`/`--force`).
pub fn is_destructive_git_command(cmd: &str) -> bool {
    split_shell_segments(cmd).into_iter().any(|seg| {
        let Some((sub, args)) = parse_git_segment(&seg) else {
            return false;
        };
        match sub.as_str() {
            "push" => args
                .iter()
                .any(|a| matches!(a.as_str(), "--force" | "-f" | "--mirror" | "--delete")),
            "reset" => args.iter().any(|a| a == "--hard"),
            "clean" => args.iter().any(|a| {
                a == "--force" || (a.starts_with('-') && !a.starts_with("--") && a[1..].contains('f'))
            }),
            _ => false,
        }
    })
}

/// Tail text to at most `max_lines` lines and return `(tail, was_truncated)`.
pub fn tail_lines(text: &str, max_lines: usize) -> (String, bool) {
    if max_lines == 0 {
        return (String::new(), !text.is_empty());
    }
    let lines: Vec<&str> = text.lines().collect();
    if lines.len() <= max_lines {
        (text.to_string(), false)
    } else {
        let slice = &lines[lines.len() - max_lines..];
        (slice.join("\n"), true)
    }
}

/// Run a shell command inside `working_dir`, bound to a Windows Job Object with
/// `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, timeout enforcement, and bounded output tails.
pub async fn run_command_in_dir(
    working_dir: &Path,
    command: &str,
    timeout_secs: u64,
    max_tail_lines: usize,
    controller: Option<&Arc<ActiveJobController>>,
) -> Result<CommandOutput, HarnessError> {
    if !working_dir.is_dir() {
        return Err(HarnessError::NotFound(format!(
            "working directory does not exist: {}",
            working_dir.display()
        )));
    }

    #[cfg(windows)]
    let job = WinJobGuard::create_kill_on_close()?;

    #[cfg(windows)]
    let mut cmd = {
        let mut c = Command::new("cmd.exe");
        // /S /C "..." strips the outer quotes and passes `command` verbatim to cmd.exe
        // without Rust's CRT backslash-escaping inner double quotes.
        c.raw_arg(format!("/S /C \"{command}\""));
        c
    };
    #[cfg(not(windows))]
    let mut cmd = {
        let mut c = Command::new("sh");
        c.arg("-c").arg(command);
        c
    };

    cmd.current_dir(working_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(windows)]
    {
        // CREATE_NO_WINDOW prevents flashing console windows on Windows.
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| HarnessError::Internal(format!("failed to spawn command '{command}': {e}")))?;

    #[cfg(windows)]
    if let Some(pid) = child.id() {
        if let Err(e) = job.assign_pid(pid) {
            let _ = child.start_kill();
            return Err(e);
        }
    }

    let kill_notify = Arc::new(Notify::new());
    if let Some(ctrl) = controller {
        #[cfg(windows)]
        ctrl.register(job.raw_isize(), kill_notify.clone());
        #[cfg(not(windows))]
        ctrl.register(kill_notify.clone());
    }

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();

    let stdout_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(ref mut out) = stdout_pipe {
            let _ = out.read_to_end(&mut buf).await;
        }
        buf
    });
    let stderr_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(ref mut err) = stderr_pipe {
            let _ = err.read_to_end(&mut buf).await;
        }
        buf
    });

    let mut timed_out = false;
    let mut killed = false;
    let mut exit_code = None;

    tokio::select! {
        wait_res = child.wait() => {
            if let Ok(status) = wait_res {
                exit_code = status.code();
            }
        }
        _ = tokio::time::sleep(Duration::from_secs(timeout_secs.max(1))) => {
            timed_out = true;
            #[cfg(windows)]
            job.terminate();
            let _ = child.kill().await;
        }
        _ = kill_notify.notified() => {
            killed = true;
            #[cfg(windows)]
            job.terminate();
            let _ = child.kill().await;
        }
    }

    if let Some(ctrl) = controller {
        ctrl.clear();
    }

    let stdout_bytes = stdout_task.await.unwrap_or_default();
    let stderr_bytes = stderr_task.await.unwrap_or_default();

    let stdout_raw = String::from_utf8_lossy(&stdout_bytes).into_owned();
    let stderr_raw = String::from_utf8_lossy(&stderr_bytes).into_owned();

    let (stdout_tail, stdout_truncated) = tail_lines(&stdout_raw, max_tail_lines);
    let (stderr_tail, stderr_truncated) = tail_lines(&stderr_raw, max_tail_lines);

    Ok(CommandOutput {
        command: command.to_string(),
        exit_code,
        timed_out,
        killed,
        stdout_tail,
        stderr_tail,
        stdout_truncated,
        stderr_truncated,
    })
}

/// Capture `git status --short` and `git diff` inside `repo_dir`, excluding `blackboard_dir`
/// (e.g. `.muse-harness/`) so Muse reviews source code changes rather than harness metadata.
pub async fn capture_git_diff(
    repo_dir: &Path,
    blackboard_dir: &str,
    max_tail_lines: usize,
) -> String {
    let status_cmd = format!("git status --short -- . \":!{blackboard_dir}\"");
    let diff_cmd = format!("git diff -- . \":!{blackboard_dir}\"");
    let status = run_command_in_dir(repo_dir, &status_cmd, 15, max_tail_lines, None).await;
    let diff = run_command_in_dir(repo_dir, &diff_cmd, 20, max_tail_lines.max(400), None).await;

    let mut out = String::new();
    match status {
        Ok(s) if s.succeeded() => {
            if !s.stdout_tail.trim().is_empty() {
                out.push_str("=== git status --short ===\n");
                out.push_str(&s.stdout_tail);
                if !out.ends_with('\n') {
                    out.push('\n');
                }
            }
        }
        Ok(s) => {
            out.push_str(&format!(
                "(git status failed: {})\n",
                s.stderr_tail.trim()
            ));
        }
        Err(e) => {
            out.push_str(&format!("(git status unavailable: {e})\n"));
        }
    }

    match diff {
        Ok(d) if d.succeeded() => {
            if !d.stdout_tail.trim().is_empty() {
                out.push_str("=== git diff ===\n");
                out.push_str(&d.stdout_tail);
            } else if out.is_empty() {
                out.push_str("(no git diff)");
            }
        }
        Ok(d) => {
            out.push_str(&format!("(git diff failed: {})", d.stderr_tail.trim()));
        }
        Err(e) => {
            out.push_str(&format!("(git diff unavailable: {e})"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn allowlist_rejects_shell_chaining_and_unlisted_commands() {
        let allowlist = vec!["cargo test".to_string(), "git status".to_string()];
        assert!(is_command_allowlisted("cargo test", &allowlist));
        assert!(is_command_allowlisted("cargo test --lib", &allowlist));
        assert!(is_command_allowlisted("  git status  ", &allowlist));

        assert!(!is_command_allowlisted("cargo test && del foo", &allowlist));
        assert!(!is_command_allowlisted("cargo test; whoami", &allowlist));
        assert!(!is_command_allowlisted("cargo test | findstr foo", &allowlist));
        assert!(!is_command_allowlisted("cargo testing", &allowlist));
        assert!(!is_command_allowlisted("powershell -c dir", &allowlist));
    }

    #[test]
    fn detects_git_push_and_destructive_git_commands() {
        assert!(is_git_push_command("git push origin main"));
        assert!(is_git_push_command("git -C repo add . && git push -u origin nana"));
        assert!(!is_git_push_command("git commit -m \"git push\""));

        assert!(is_destructive_git_command("git push --force"));
        assert!(is_destructive_git_command("git status && git push -f origin main"));
        assert!(is_destructive_git_command("git reset --hard HEAD~1"));
        assert!(is_destructive_git_command("git clean -fdx"));
        assert!(!is_destructive_git_command("git push -u origin nana"));
        assert!(!is_destructive_git_command("git push --force-with-lease"));
        assert!(!is_destructive_git_command("git commit -m \"reset --hard\""));
    }

    #[test]
    fn tail_lines_bounds_output() {
        let input = (1..=10)
            .map(|i| format!("line {i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let (tail, truncated) = tail_lines(&input, 3);
        assert!(truncated);
        assert_eq!(tail, "line 8\nline 9\nline 10");
    }

    #[tokio::test]
    async fn runs_echo_and_enforces_timeout_with_job_object() {
        let dir = TempDir::new().unwrap();
        let out = run_command_in_dir(dir.path(), "echo hello_muse", 10, 50, None)
            .await
            .unwrap();
        assert!(out.succeeded());
        assert!(out.stdout_tail.contains("hello_muse"));

        // Timeout should terminate a sleeping child cleanly
        let timed = run_command_in_dir(
            dir.path(),
            "powershell -NoProfile -Command \"Start-Sleep -Seconds 15\"",
            1,
            50,
            None,
        )
        .await
        .unwrap();
        assert!(timed.timed_out, "expected timeout, got: {timed:?}");
        assert!(!timed.succeeded());
    }

    #[tokio::test]
    async fn capture_git_diff_excludes_blackboard_dir() {
        let dir = TempDir::new().unwrap();
        std::process::Command::new("git")
            .arg("init")
            .current_dir(dir.path())
            .output()
            .unwrap();
        std::fs::write(dir.path().join("src.txt"), "v1\n").unwrap();
        std::process::Command::new("git")
            .args(["add", "src.txt"])
            .current_dir(dir.path())
            .output()
            .unwrap();
        std::process::Command::new("git")
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.com",
                "commit",
                "-m",
                "init",
            ])
            .current_dir(dir.path())
            .output()
            .unwrap();

        std::fs::write(dir.path().join("src.txt"), "v2\n").unwrap();
        std::fs::create_dir_all(dir.path().join(".muse-harness")).unwrap();
        std::fs::write(
            dir.path().join(".muse-harness/WORKER_BRIEF.md"),
            "harness metadata\n",
        )
        .unwrap();

        let captured = capture_git_diff(dir.path(), ".muse-harness", 150).await;
        assert!(captured.contains("src.txt"));
        assert!(captured.contains("+v2"));
        assert!(!captured.contains(".muse-harness"));
        assert!(!captured.contains("WORKER_BRIEF.md"));
    }
}
