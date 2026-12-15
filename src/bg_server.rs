use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::process::Stdio;
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use serde::Serialize;
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::process::Command;
use tokio::sync::oneshot;

use crate::error::HarnessError;
#[cfg(windows)]
use crate::runner::WinJobGuard;

const MAX_CONCURRENT_SERVERS: usize = 8;
const MAX_LOG_LINES: usize = 500;

#[derive(Debug, Clone, Serialize)]
pub struct ManagedServerSummary {
    pub server_id: String,
    pub root: String,
    pub command: String,
    pub label: Option<String>,
    pub running: bool,
    pub pid: Option<u32>,
    pub exit_code: Option<i32>,
    pub started_at: DateTime<Utc>,
    pub log_lines: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct ManagedServerLogs {
    pub server_id: String,
    pub root: String,
    pub label: Option<String>,
    pub running: bool,
    pub exit_code: Option<i32>,
    pub lines: Vec<String>,
}

struct ServerRuntime {
    summary: ManagedServerSummary,
    logs: Arc<Mutex<VecDeque<String>>>,
    #[cfg(windows)]
    job: Option<WinJobGuard>,
    kill_tx: Option<oneshot::Sender<()>>,
}

/// Manages long-running dev servers (e.g. `python -m http.server 8000`, `rojo serve`)
/// inside Windows Job Objects so process trees terminate cleanly when stopped or on exit.
#[derive(Default)]
pub struct BackgroundServerManager {
    servers: Arc<Mutex<HashMap<String, Arc<Mutex<ServerRuntime>>>>>,
}

impl BackgroundServerManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Start a managed background server command inside `repo_dir`.
    pub async fn start(
        &self,
        root: &str,
        repo_dir: &Path,
        command: &str,
        label: Option<String>,
    ) -> Result<ManagedServerSummary, HarnessError> {
        if command.trim().is_empty() {
            return Err(HarnessError::BadRequest(
                "command must not be empty".to_string(),
            ));
        }
        if !repo_dir.is_dir() {
            return Err(HarnessError::NotFound(format!(
                "working directory does not exist: {}",
                repo_dir.display()
            )));
        }

        let running_count = self.list().into_iter().filter(|s| s.running).count();
        if running_count >= MAX_CONCURRENT_SERVERS {
            return Err(HarnessError::BadRequest(format!(
                "maximum concurrent managed servers ({MAX_CONCURRENT_SERVERS}) reached; stop one first"
            )));
        }

        #[cfg(windows)]
        let job = WinJobGuard::create_kill_on_close()?;

        #[cfg(windows)]
        let mut cmd = {
            let mut c = Command::new("cmd.exe");
            c.raw_arg(format!("/S /C \"{command}\""));
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            c.creation_flags(CREATE_NO_WINDOW);
            c
        };
        #[cfg(not(windows))]
        let mut cmd = {
            let mut c = Command::new("sh");
            c.arg("-c").arg(command);
            c
        };

        cmd.current_dir(repo_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().map_err(|e| {
            HarnessError::Internal(format!("failed to spawn managed server '{command}': {e}"))
        })?;

        let pid = child.id();
        #[cfg(windows)]
        if let Some(p) = pid {
            if let Err(e) = job.assign_pid(p) {
                let _ = child.start_kill();
                return Err(e);
            }
        }

        let server_id = uuid::Uuid::new_v4().to_string();
        let logs = Arc::new(Mutex::new(VecDeque::with_capacity(MAX_LOG_LINES)));

        if let Some(stdout) = child.stdout.take() {
            spawn_log_reader(stdout, logs.clone(), "");
        }
        if let Some(stderr) = child.stderr.take() {
            spawn_log_reader(stderr, logs.clone(), "[stderr] ");
        }

        let (kill_tx, kill_rx) = oneshot::channel::<()>();
        let summary = ManagedServerSummary {
            server_id: server_id.clone(),
            root: root.to_string(),
            command: command.to_string(),
            label,
            running: true,
            pid,
            exit_code: None,
            started_at: Utc::now(),
            log_lines: 0,
        };

        let runtime = Arc::new(Mutex::new(ServerRuntime {
            summary: summary.clone(),
            logs,
            #[cfg(windows)]
            job: Some(job),
            kill_tx: Some(kill_tx),
        }));

        self.servers
            .lock()
            .expect("bg_servers map lock poisoned")
            .insert(server_id.clone(), runtime.clone());

        tokio::spawn(async move {
            tokio::select! {
                res = child.wait() => {
                    let code = res.ok().and_then(|s| s.code());
                    if let Ok(mut guard) = runtime.lock() {
                        guard.summary.running = false;
                        guard.summary.exit_code = code;
                        guard.kill_tx.take();
                        #[cfg(windows)]
                        {
                            guard.job.take();
                        }
                    }
                }
                _ = kill_rx => {
                    #[cfg(windows)]
                    if let Ok(mut guard) = runtime.lock() {
                        if let Some(j) = guard.job.take() {
                            j.terminate();
                            drop(j);
                        }
                    }
                    let _ = child.kill().await;
                    let code = child.wait().await.ok().and_then(|s| s.code());
                    if let Ok(mut guard) = runtime.lock() {
                        guard.summary.running = false;
                        if guard.summary.exit_code.is_none() {
                            guard.summary.exit_code = code;
                        }
                    }
                }
            }
        });

        Ok(summary)
    }

    /// List all tracked servers, newest first.
    pub fn list(&self) -> Vec<ManagedServerSummary> {
        let handles: Vec<Arc<Mutex<ServerRuntime>>> = self
            .servers
            .lock()
            .expect("bg_servers map lock poisoned")
            .values()
            .cloned()
            .collect();

        let mut list: Vec<ManagedServerSummary> = handles
            .into_iter()
            .filter_map(|rt| {
                rt.lock().ok().map(|guard| {
                    let mut s = guard.summary.clone();
                    s.log_lines = guard.logs.lock().map(|l| l.len()).unwrap_or(0);
                    s
                })
            })
            .collect();
        list.sort_by_key(|s| std::cmp::Reverse(s.started_at));
        list
    }

    /// Fetch the trailing log lines (up to 500) for a managed server.
    pub fn logs(&self, server_id: &str, tail: usize) -> Result<ManagedServerLogs, HarnessError> {
        let rt = self
            .servers
            .lock()
            .expect("bg_servers map lock poisoned")
            .get(server_id)
            .cloned()
            .ok_or_else(|| HarnessError::NotFound(format!("server '{server_id}' not found")))?;

        let guard = rt.lock().expect("server runtime lock poisoned");
        let buf = guard.logs.lock().expect("server logs lock poisoned");
        let n = tail.min(buf.len());
        let skip = buf.len().saturating_sub(n);
        let lines: Vec<String> = buf.iter().skip(skip).cloned().collect();

        Ok(ManagedServerLogs {
            server_id: guard.summary.server_id.clone(),
            root: guard.summary.root.clone(),
            label: guard.summary.label.clone(),
            running: guard.summary.running,
            exit_code: guard.summary.exit_code,
            lines,
        })
    }

    /// Stop a single managed server by ID, terminating its Job Object process tree.
    pub fn stop(&self, server_id: &str) -> Result<ManagedServerSummary, HarnessError> {
        let rt = self
            .servers
            .lock()
            .expect("bg_servers map lock poisoned")
            .get(server_id)
            .cloned()
            .ok_or_else(|| HarnessError::NotFound(format!("server '{server_id}' not found")))?;

        Ok(stop_runtime(&rt))
    }

    /// Terminate all running managed servers. Returns how many were active and stopped.
    pub fn stop_all(&self) -> usize {
        let handles: Vec<Arc<Mutex<ServerRuntime>>> = self
            .servers
            .lock()
            .expect("bg_servers map lock poisoned")
            .values()
            .cloned()
            .collect();

        let mut stopped = 0;
        for rt in handles {
            let was_running = rt.lock().map(|g| g.summary.running).unwrap_or(false);
            if was_running {
                let _ = stop_runtime(&rt);
                stopped += 1;
            }
        }
        stopped
    }
}

impl Drop for BackgroundServerManager {
    fn drop(&mut self) {
        self.stop_all();
    }
}

fn stop_runtime(rt: &Arc<Mutex<ServerRuntime>>) -> ManagedServerSummary {
    let mut guard = rt.lock().expect("server runtime lock poisoned");
    #[cfg(windows)]
    if let Some(job) = guard.job.take() {
        job.terminate();
        drop(job);
    }
    if let Some(tx) = guard.kill_tx.take() {
        let _ = tx.send(());
    }
    guard.summary.running = false;
    let mut summary = guard.summary.clone();
    summary.log_lines = guard.logs.lock().map(|l| l.len()).unwrap_or(0);
    summary
}

fn spawn_log_reader<R: AsyncRead + Unpin + Send + 'static>(
    reader: R,
    logs: Arc<Mutex<VecDeque<String>>>,
    prefix: &'static str,
) {
    tokio::spawn(async move {
        let mut lines = BufReader::new(reader).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let entry = if prefix.is_empty() {
                line
            } else {
                format!("{prefix}{line}")
            };
            if let Ok(mut buf) = logs.lock() {
                if buf.len() >= MAX_LOG_LINES {
                    buf.pop_front();
                }
                buf.push_back(entry);
            }
        }
    });
}
