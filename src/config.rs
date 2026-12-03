use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::HarnessError;

pub const DEFAULT_AGENT_HOST_ALIAS: &str = "musebridge.local";
pub const DEFAULT_AGENT_PORT: u16 = 18790;
pub const DEFAULT_ADMIN_PORT: u16 = 18791;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalMode {
    Strict,
    CautiousAutoApprove,
    Turbo,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasoningEffort {
    #[serde(rename = "none", alias = "off")]
    None,
    Low,
    High,
    Max,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LimitsConfig {
    pub max_read_bytes: u64,
    pub max_write_bytes: u64,
    pub max_list_entries: usize,
    pub max_output_tail_lines: usize,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            max_read_bytes: 2 * 1024 * 1024,   // 2 MB
            max_write_bytes: 10 * 1024 * 1024, // 10 MB
            max_list_entries: 5_000,
            max_output_tail_lines: 150,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PricingConfig {
    /// USD per 1M prompt cache-hit tokens (off-peak)
    pub off_peak_cache_hit_per_m: f64,
    /// USD per 1M prompt cache-miss tokens (off-peak)
    pub off_peak_cache_miss_per_m: f64,
    /// USD per 1M completion tokens (off-peak)
    pub off_peak_completion_per_m: f64,
    /// USD per 1M prompt cache-hit tokens (UTC weekday peak: 01:00-04:00, 06:00-10:00)
    pub peak_cache_hit_per_m: f64,
    /// USD per 1M prompt cache-miss tokens (UTC weekday peak)
    pub peak_cache_miss_per_m: f64,
    /// USD per 1M completion tokens (UTC weekday peak)
    pub peak_completion_per_m: f64,
}

impl Default for PricingConfig {
    /// Official DeepSeek-V4.1-Flash (`deepseek-flash`) pricing (USD per 1M tokens).
    fn default() -> Self {
        Self {
            off_peak_cache_hit_per_m: 0.003,
            off_peak_cache_miss_per_m: 0.15,
            off_peak_completion_per_m: 0.60,
            peak_cache_hit_per_m: 0.006,
            peak_cache_miss_per_m: 0.30,
            peak_completion_per_m: 1.20,
        }
    }
}

impl PricingConfig {
    /// Official DeepSeek-V4-Pro (`deepseek-v4-pro`) pricing (USD per 1M tokens).
    pub fn deepseek_v4_pro() -> Self {
        Self {
            off_peak_cache_hit_per_m: 0.022,
            off_peak_cache_miss_per_m: 0.66,
            off_peak_completion_per_m: 1.98,
            peak_cache_hit_per_m: 0.044,
            peak_cache_miss_per_m: 1.32,
            peak_completion_per_m: 3.96,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerConfig {
    pub base_url: String,
    pub model: String,
    pub reasoning_effort: ReasoningEffort,
    pub max_turns: u32,
    pub max_cost_usd: f64,
    pub allow_no_key_local: bool,
    pub pricing: PricingConfig,
}

impl Default for WorkerConfig {
    fn default() -> Self {
        Self {
            base_url: "https://api.deepseek.com/v1".to_string(),
            model: "deepseek-flash".to_string(),
            reasoning_effort: ReasoningEffort::Low,
            max_turns: 25,
            max_cost_usd: 0.25,
            allow_no_key_local: false,
            pricing: PricingConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GraphifyConfig {
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub bind_addr: String,
    pub agent_host_alias: String,
    pub agent_port: u16,
    pub admin_port: u16,
    /// Optional Tailscale/private bind address for direct VM Custom Connector access (e.g. "100.x.x.x:18790").
    /// Never accepts 0.0.0.0 or public IPs; Admin Control Panel always stays strictly on 127.0.0.1.
    #[serde(default)]
    pub tailscale_bind_addr: Option<String>,
    /// Optional extra allowed Host names for the Agent API (e.g. Tailscale MagicDNS FQDN `dean.tail37666f.ts.net`).
    /// Rejects loopback/localhost/0.0.0.0 so surface isolation remains intact.
    #[serde(default)]
    pub extra_agent_hosts: Vec<String>,
    pub read_only: bool,
    pub approval_mode: ApprovalMode,
    pub roots: BTreeMap<String, PathBuf>,
    /// When true, read-only external reference fetches outside `roots` are auto-approved
    /// (still hard-blocking `%USERPROFILE%\.muse-harness` and Windows device paths).
    #[serde(default)]
    pub allow_external_reads_always: bool,
    /// Specific folders outside `roots` that are always approved for read-only reference / copy.
    #[serde(default)]
    pub external_read_roots: Vec<PathBuf>,
    /// When true in `Turbo` mode, `git push` commands still ask for human approval.
    #[serde(default)]
    pub turbo_require_push_approval: bool,
    pub blackboard_dir: String,
    pub command_allowlist: Vec<String>,
    pub command_timeout_secs: u64,
    pub limits: LimitsConfig,
    pub worker: WorkerConfig,
    pub graphify: GraphifyConfig,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            bind_addr: "127.0.0.1".to_string(),
            agent_host_alias: DEFAULT_AGENT_HOST_ALIAS.to_string(),
            agent_port: DEFAULT_AGENT_PORT,
            admin_port: DEFAULT_ADMIN_PORT,
            tailscale_bind_addr: None,
            extra_agent_hosts: Vec::new(),
            // Safe-by-default onboarding: writes disabled until explicitly enabled.
            read_only: true,
            approval_mode: ApprovalMode::Strict,
            roots: BTreeMap::new(),
            allow_external_reads_always: false,
            external_read_roots: Vec::new(),
            turbo_require_push_approval: false,
            blackboard_dir: ".muse-harness".to_string(),
            command_allowlist: vec![
                "cargo check".to_string(),
                "cargo test".to_string(),
                "cargo clippy".to_string(),
                "git status".to_string(),
                "git diff".to_string(),
                "git log".to_string(),
                "git branch".to_string(),
                "git checkout".to_string(),
                "git switch".to_string(),
                "git add".to_string(),
                "git commit".to_string(),
                "git push".to_string(),
                "node -c".to_string(),
                "node ".to_string(),
                "npm test".to_string(),
                "pytest".to_string(),
            ],
            command_timeout_secs: 120,
            limits: LimitsConfig::default(),
            worker: WorkerConfig::default(),
            // Graphify is strictly opt-in and disabled by default.
            graphify: GraphifyConfig { enabled: false },
        }
    }
}

impl AppConfig {
    /// Enforce security invariants on loaded configuration.
    pub fn validate(&self) -> Result<(), HarnessError> {
        let ip: IpAddr = self.bind_addr.parse().map_err(|_| {
            HarnessError::Config(format!("invalid bind_addr '{}'", self.bind_addr))
        })?;
        if ip != IpAddr::from([127, 0, 0, 1]) {
            return Err(HarnessError::Config(format!(
                "bind_addr MUST be strictly 127.0.0.1 (got '{}')",
                self.bind_addr
            )));
        }
        if self.agent_port == self.admin_port {
            return Err(HarnessError::Config(
                "agent_port and admin_port must be distinct".to_string(),
            ));
        }
        let alias = self.agent_host_alias.trim();
        if alias.is_empty()
            || alias.eq_ignore_ascii_case("127.0.0.1")
            || alias.eq_ignore_ascii_case("localhost")
            || alias.contains('/')
            || alias.contains(':')
        {
            return Err(HarnessError::Config(format!(
                "agent_host_alias must be a plain hostname alias (e.g. musebridge.local), got '{}'",
                self.agent_host_alias
            )));
        }
        if self.limits.max_read_bytes == 0 || self.limits.max_write_bytes == 0 {
            return Err(HarnessError::Config(
                "max_read_bytes and max_write_bytes must be > 0".to_string(),
            ));
        }
        if self.blackboard_dir.is_empty()
            || self.blackboard_dir.contains("..")
            || self.blackboard_dir.contains('/')
            || self.blackboard_dir.contains('\\')
        {
            return Err(HarnessError::Config(
                "blackboard_dir must be a single relative directory name".to_string(),
            ));
        }
        if let Some(ref raw_ts) = self.tailscale_bind_addr {
            let trimmed = raw_ts.trim();
            if !trimmed.is_empty() {
                let sock: SocketAddr = trimmed.parse().map_err(|_| {
                    HarnessError::Config(format!(
                        "invalid tailscale_bind_addr '{trimmed}' (expected IP:PORT like 100.x.x.x:18790)"
                    ))
                })?;
                if sock.port() == 0 {
                    return Err(HarnessError::Config(
                        "tailscale_bind_addr port must be > 0".to_string(),
                    ));
                }
                if !is_allowed_private_bind_ip(sock.ip()) {
                    return Err(HarnessError::Config(format!(
                        "tailscale_bind_addr IP '{}' must be a Tailscale CGNAT (100.64.0.0/10), private RFC1918/ULA, or loopback address — never 0.0.0.0 or public",
                        sock.ip()
                    )));
                }
            }
        }
        for raw_host in &self.extra_agent_hosts {
            let trimmed = raw_host.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.contains('/') || trimmed.contains('\\') || trimmed.chars().any(char::is_whitespace) {
                return Err(HarnessError::Config(format!(
                    "extra_agent_hosts entry '{trimmed}' must not contain slashes or whitespace"
                )));
            }
            let host_only = trimmed.split(':').next().unwrap_or(trimmed);
            if host_only.is_empty()
                || host_only.eq_ignore_ascii_case("127.0.0.1")
                || host_only.eq_ignore_ascii_case("localhost")
                || host_only == "0.0.0.0"
                || host_only == "::"
            {
                return Err(HarnessError::Config(format!(
                    "extra_agent_hosts cannot include loopback or wildcard host '{trimmed}'"
                )));
            }
        }
        Ok(())
    }

    pub fn expected_agent_host_header(&self) -> String {
        format!("{}:{}", self.agent_host_alias.to_ascii_lowercase(), self.agent_port)
    }

    pub fn allowed_agent_host_headers(&self) -> Vec<String> {
        let mut allowed = vec![self.expected_agent_host_header()];
        if let Some(ref ts) = self.tailscale_bind_addr {
            let trimmed = ts.trim().to_ascii_lowercase();
            if !trimmed.is_empty() && !allowed.contains(&trimmed) {
                allowed.push(trimmed);
            }
        }
        let ts_port = self.parsed_tailscale_bind_addr().map(|s| s.port());
        for raw_host in &self.extra_agent_hosts {
            let h = raw_host.trim().trim_end_matches('.').to_ascii_lowercase();
            if h.is_empty() {
                continue;
            }
            if h.contains(':') {
                if !allowed.contains(&h) {
                    allowed.push(h);
                }
            } else {
                // Allow bare hostname & :443 (for Tailscale Serve HTTPS) plus explicit agent/tailscale ports.
                for candidate in [
                    h.clone(),
                    format!("{h}:443"),
                    format!("{h}:{}", self.agent_port),
                ] {
                    if !allowed.contains(&candidate) {
                        allowed.push(candidate);
                    }
                }
                if let Some(p) = ts_port {
                    let with_ts_port = format!("{h}:{p}");
                    if !allowed.contains(&with_ts_port) {
                        allowed.push(with_ts_port);
                    }
                }
            }
        }
        allowed
    }

    pub fn parsed_tailscale_bind_addr(&self) -> Option<SocketAddr> {
        self.tailscale_bind_addr
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|s| s.parse::<SocketAddr>().ok())
    }

    pub fn expected_admin_host_header(&self) -> String {
        format!("127.0.0.1:{}", self.admin_port)
    }

    pub fn load_or_create(home_dir: &Path) -> Result<(Self, PathBuf, bool), HarnessError> {
        fs::create_dir_all(home_dir)?;
        let config_path = home_dir.join("config.json");
        if config_path.exists() {
            let raw = fs::read_to_string(&config_path)?;
            let clean = raw.trim_start_matches('\u{feff}');
            let cfg: AppConfig = serde_json::from_str(clean)
                .map_err(|e| HarnessError::Config(format!("failed to parse config.json: {e}")))?;
            cfg.validate()?;
            Ok((cfg, config_path, false))
        } else {
            let cfg = AppConfig::default();
            cfg.validate()?;
            cfg.save(&config_path)?;
            Ok((cfg, config_path, true))
        }
    }

    pub fn save(&self, path: &Path) -> Result<(), HarnessError> {
        self.validate()?;
        let serialized = serde_json::to_string_pretty(self)
            .map_err(|e| HarnessError::Config(format!("failed to serialize config: {e}")))?;
        atomic_write_internal(path, serialized.as_bytes())
    }
}

fn is_allowed_private_bind_ip(ip: IpAddr) -> bool {
    if ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            let is_tailscale_cgnat = o[0] == 100 && (64..=127).contains(&o[1]);
            v4.is_private() || v4.is_loopback() || is_tailscale_cgnat
        }
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            let is_ula = (first & 0xfe00) == 0xfc00;
            v6.is_loopback() || is_ula
        }
    }
}

/// Resolve the user-restricted harness data directory (`%USERPROFILE%\.muse-harness` or `MUSE_HARNESS_HOME`).
pub fn resolve_harness_home() -> Result<PathBuf, HarnessError> {
    if let Ok(override_dir) = std::env::var("MUSE_HARNESS_HOME") {
        if !override_dir.trim().is_empty() {
            return Ok(PathBuf::from(override_dir));
        }
    }
    if let Ok(profile) = std::env::var("USERPROFILE") {
        if !profile.trim().is_empty() {
            return Ok(PathBuf::from(profile).join(".muse-harness"));
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            return Ok(PathBuf::from(home).join(".muse-harness"));
        }
    }
    Err(HarnessError::Config(
        "unable to resolve USERPROFILE, HOME, or MUSE_HARNESS_HOME".to_string(),
    ))
}

/// Internal atomic write helper for config/secrets files inside the harness home directory.
pub fn atomic_write_internal(target: &Path, content: &[u8]) -> Result<(), HarnessError> {
    let parent = target.parent().ok_or_else(|| {
        HarnessError::Internal(format!("target path has no parent: {}", target.display()))
    })?;
    fs::create_dir_all(parent)?;
    let tmp_name = format!(".muse-tmp-{}", uuid::Uuid::new_v4());
    let tmp_path = parent.join(tmp_name);
    {
        use std::io::Write;
        let mut f = fs::File::create(&tmp_path)?;
        f.write_all(content)?;
        f.sync_all()?;
    }
    if let Err(e) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(HarnessError::Internal(format!(
            "failed to atomically replace {}: {e}",
            target.display()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn rejects_non_loopback_bind_addr() {
        let cfg = AppConfig {
            bind_addr: "0.0.0.0".to_string(),
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn default_config_is_safe_by_default() {
        let cfg = AppConfig::default();
        assert!(cfg.read_only);
        assert_eq!(cfg.approval_mode, ApprovalMode::Strict);
        assert!(!cfg.graphify.enabled);
        assert_eq!(cfg.bind_addr, "127.0.0.1");
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn load_or_create_persists_and_reloads() {
        let dir = TempDir::new().unwrap();
        let (cfg, path, created) = AppConfig::load_or_create(dir.path()).unwrap();
        assert!(created);
        assert!(path.exists());
        assert!(cfg.read_only);

        let (reloaded, _, created_again) = AppConfig::load_or_create(dir.path()).unwrap();
        assert!(!created_again);
        assert_eq!(reloaded.agent_port, cfg.agent_port);
    }

    #[test]
    fn reasoning_effort_maps_legacy_off_to_none() {
        let parsed: ReasoningEffort = serde_json::from_str("\"off\"").unwrap();
        assert_eq!(parsed, ReasoningEffort::None);
        assert_eq!(serde_json::to_string(&parsed).unwrap(), "\"none\"");
    }

    #[test]
    fn validates_tailscale_bind_addr_and_strips_utf8_bom() {
        // Valid Tailscale CGNAT & RFC1918
        let ok_ts = AppConfig {
            tailscale_bind_addr: Some("100.64.12.34:18790".to_string()),
            ..Default::default()
        };
        assert!(ok_ts.validate().is_ok());

        let ok_lan = AppConfig {
            tailscale_bind_addr: Some("192.168.1.50:18790".to_string()),
            ..Default::default()
        };
        assert!(ok_lan.validate().is_ok());

        // Reject 0.0.0.0, [::], public IP, and invalid format
        for bad in ["0.0.0.0:18790", "[::]:18790", "8.8.8.8:18790", "not-an-ip"] {
            let cfg = AppConfig {
                tailscale_bind_addr: Some(bad.to_string()),
                ..Default::default()
            };
            assert!(cfg.validate().is_err(), "expected rejection for '{bad}'");
        }

        // UTF-8 BOM tolerance when loading config.json
        let dir = TempDir::new().unwrap();
        let (_, path, _) = AppConfig::load_or_create(dir.path()).unwrap();
        let raw = fs::read_to_string(&path).unwrap();
        fs::write(&path, format!("\u{feff}{raw}")).unwrap();
        let (reloaded, _, _) = AppConfig::load_or_create(dir.path()).unwrap();
        assert_eq!(reloaded.agent_port, DEFAULT_AGENT_PORT);
    }

    #[test]
    fn validates_extra_agent_hosts_for_magic_dns() {
        let ok = AppConfig {
            extra_agent_hosts: vec!["dean.tail37666f.ts.net".to_string()],
            ..Default::default()
        };
        assert!(ok.validate().is_ok());
        let allowed = ok.allowed_agent_host_headers();
        assert!(allowed.contains(&"dean.tail37666f.ts.net".to_string()));
        assert!(allowed.contains(&"dean.tail37666f.ts.net:443".to_string()));
        assert!(allowed.contains(&"dean.tail37666f.ts.net:18790".to_string()));

        for bad in ["127.0.0.1", "localhost", "0.0.0.0"] {
            let cfg = AppConfig {
                extra_agent_hosts: vec![bad.to_string()],
                ..Default::default()
            };
            assert!(cfg.validate().is_err(), "expected rejection for '{bad}'");
        }
    }
}
