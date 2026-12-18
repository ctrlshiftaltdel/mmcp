use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub server: ServerSettings,
    pub auth: AuthConfig,
    pub policy: PolicyConfig,
    pub targets: BTreeMap<String, TargetConfig>,
    pub sites: BTreeMap<String, SiteConfig>,
    pub plugins: PluginsConfig,
}

impl Default for AppConfig {
    fn default() -> Self {
        let mut targets = BTreeMap::new();
        targets.insert("local".to_string(), TargetConfig::default_local());
        Self {
            server: ServerSettings::default(),
            auth: AuthConfig::default(),
            policy: PolicyConfig::default(),
            targets,
            sites: BTreeMap::new(),
            plugins: PluginsConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerSettings {
    pub bind: String,
    pub public_url: String,
    pub db_path: PathBuf,
    pub default_timeout_secs: u64,
    pub max_output_chars: usize,
    pub allowed_hosts: Vec<String>,
}

impl Default for ServerSettings {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1:8787".to_string(),
            public_url: "http://127.0.0.1:8787".to_string(),
            db_path: PathBuf::from("./mmcp.db"),
            default_timeout_secs: 60,
            max_output_chars: 4000,
            allowed_hosts: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AuthConfig {
    /// "oauth", "static", or "none"
    pub mode: String,
    pub password_hash: String,
    pub static_tokens: Vec<String>,
    pub access_token_ttl_secs: i64,
    pub refresh_token_ttl_secs: i64,
    pub auth_code_ttl_secs: i64,
    pub allowed_redirect_uris: Vec<String>,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            mode: "oauth".to_string(),
            password_hash: String::new(),
            static_tokens: Vec::new(),
            access_token_ttl_secs: 3600,
            refresh_token_ttl_secs: 90 * 24 * 3600,
            auth_code_ttl_secs: 300,
            allowed_redirect_uris: vec![
                "https://oauth-redirect.googleusercontent.com/r/*".to_string(),
                "https://oauth-redirect.googleusercontent.com/a/*".to_string(),
                "https://oauth-redirect-sandbox.googleusercontent.com/r/*".to_string(),
                "https://oauth-redirect-sandbox.googleusercontent.com/a/*".to_string(),
                "https://oauth-redirect*.googleusercontent.com/r/*".to_string(),
                "https://oauth-redirect*.googleusercontent.com/a/*".to_string(),
                "http://localhost:*".to_string(),
                "http://127.0.0.1:*".to_string(),
            ],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyConfig {
    pub allow_raw_shell: bool,
    pub default_target: String,
    pub denied_command_patterns: Vec<String>,
    pub extra_redact_patterns: Vec<String>,
    pub github_allowed_owners: Vec<String>,
    pub github_allowed_repos: Vec<String>,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            allow_raw_shell: true,
            default_target: "local".to_string(),
            denied_command_patterns: vec![
                r"(?i)\brm\s+(-[a-z]*r[a-z]*\s+)?(-[a-z]*f[a-z]*\s+)?/\s*$".to_string(),
                r"(?i)\brm\s+-[a-z]*rf[a-z]*\s+/\*".to_string(),
                r"(?i)\bmkfs\b".to_string(),
                r"(?i)\bdd\s+.*\bof=/dev/".to_string(),
                r"(?i):\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:".to_string(),
                r"(?i)\b(shutdown|reboot|poweroff|halt)\b".to_string(),
            ],
            extra_redact_patterns: Vec::new(),
            github_allowed_owners: Vec::new(),
            github_allowed_repos: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum TargetKind {
    Local,
    Ssh,
}

impl Default for TargetKind {
    fn default() -> Self {
        Self::Local
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TargetConfig {
    pub kind: TargetKind,
    pub ssh_host: Option<String>,
    pub default_cwd: Option<String>,
    pub allowed_cwds: Vec<String>,
    pub shell: Option<String>,
    pub env: BTreeMap<String, String>,
    pub control_path: Option<String>,
    pub control_persist: Option<String>,
}

impl Default for TargetConfig {
    fn default() -> Self {
        Self::default_local()
    }
}

impl TargetConfig {
    pub fn default_local() -> Self {
        Self {
            kind: TargetKind::Local,
            ssh_host: None,
            default_cwd: None,
            allowed_cwds: Vec::new(),
            shell: Some("/bin/sh".to_string()),
            env: BTreeMap::new(),
            control_path: None,
            control_persist: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum SiteKind {
    Systemd,
    Docker,
    DockerCompose,
    #[default]
    Custom,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SiteConfig {
    pub target: String,
    pub kind: SiteKind,
    pub service: Option<String>,
    pub cwd: Option<String>,
    pub use_sudo: bool,
    pub health_url: Option<String>,
    pub validate_before_reload: Option<String>,
    pub status_cmd: Option<String>,
    pub logs_cmd: Option<String>,
    pub deploy_cmd: Option<String>,
    pub start_cmd: Option<String>,
    pub stop_cmd: Option<String>,
    pub restart_cmd: Option<String>,
    pub reload_cmd: Option<String>,
}

impl Default for SiteConfig {
    fn default() -> Self {
        Self {
            target: "local".to_string(),
            kind: SiteKind::Custom,
            service: None,
            cwd: None,
            use_sudo: false,
            health_url: None,
            validate_before_reload: None,
            status_cmd: None,
            logs_cmd: None,
            deploy_cmd: None,
            start_cmd: None,
            stop_cmd: None,
            restart_cmd: None,
            reload_cmd: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PluginsConfig {
    pub custom_tools_dir: Option<PathBuf>,
    pub site: bool,
    pub github: bool,
    pub enabled: Vec<String>,
}

impl Default for PluginsConfig {
    fn default() -> Self {
        Self {
            custom_tools_dir: Some(PathBuf::from("./tools.d")),
            site: true,
            github: true,
            enabled: vec![
                "core".to_string(),
                "shell".to_string(),
                "custom".to_string(),
                "site".to_string(),
                "github".to_string(),
            ],
        }
    }
}

impl AppConfig {
    /// Load configuration from an optional explicit path, or `MMCP_CONFIG`, or defaults.
    /// Applies environment variable overrides (`MMCP_BIND`, `MMCP_PUBLIC_URL`, `MMCP_DB_PATH`).
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let resolved_path: Option<PathBuf> = match path {
            Some(p) => Some(p.to_path_buf()),
            None => std::env::var("MMCP_CONFIG").ok().filter(|v| !v.is_empty()).map(PathBuf::from),
        };

        let mut cfg = if let Some(ref p) = resolved_path {
            let content = std::fs::read_to_string(p)
                .with_context(|| format!("failed to read config file {}", p.display()))?;
            serde_yaml::from_str::<AppConfig>(&content)
                .with_context(|| format!("failed to parse YAML config {}", p.display()))?
        } else {
            AppConfig::default()
        };

        if cfg.targets.is_empty() {
            cfg.targets
                .insert("local".to_string(), TargetConfig::default_local());
        }

        cfg.apply_env_overrides();
        cfg.normalize();
        Ok(cfg)
    }

    pub fn apply_env_overrides(&mut self) {
        if let Ok(bind) = std::env::var("MMCP_BIND")
            && !bind.trim().is_empty()
        {
            self.server.bind = bind.trim().to_string();
        }
        if let Ok(public_url) = std::env::var("MMCP_PUBLIC_URL")
            && !public_url.trim().is_empty()
        {
            self.server.public_url = public_url.trim().to_string();
        }
        if let Ok(db_path) = std::env::var("MMCP_DB_PATH")
            && !db_path.trim().is_empty()
        {
            self.server.db_path = PathBuf::from(db_path.trim());
        }
    }

    pub fn normalize(&mut self) {
        while self.server.public_url.ends_with('/') {
            self.server.public_url.pop();
        }
        if self.server.max_output_chars == 0 {
            self.server.max_output_chars = 4000;
        }
        if self.server.default_timeout_secs == 0 {
            self.server.default_timeout_secs = 60;
        }
    }

    pub fn public_url_trimmed(&self) -> &str {
        self.server.public_url.trim_end_matches('/')
    }
}
