//! Counter Battery configuration (Rust port).
//!
//! Environment-driven settings, matching the Python `counterbattery/config.py`
//! surface: ports, console bind/token/allowlist, SSH trap, IP-intel, trusted
//! proxies, campaign identity and counter-payload defaults. A `.env` file in
//! the project root fills gaps; real environment variables always win.

use once_cell::sync::Lazy;
use std::path::PathBuf;

fn root() -> PathBuf {
    // The working directory is the project root in dev; CB_DATA_DIR overrides
    // where the DB lives, so this is only used as a default base.
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

/// Load KEY=VALUE pairs from `.env` into the process environment. Existing
/// environment variables always win (the file only fills gaps). A broken or
/// missing `.env` must never keep the honeypot from starting.
pub fn load_dotenv() {
    let path = root().join(".env");
    let Ok(text) = std::fs::read_to_string(&path) else {
        return;
    };
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || !line.contains('=') {
            continue;
        }
        let (key, value) = line.split_once('=').unwrap();
        let key = key.trim();
        let value = value.trim().trim_matches('"').trim_matches('\'');
        if !key.is_empty() && std::env::var_os(key).is_none() {
            std::env::set_var(key, value);
        }
    }
}

/// Upsert KEY=VALUE into the project-root `.env` (used by the console's live
/// token change — persists across restarts without a shell). Mirrors Python
/// `config.set_env_file_value`.
pub fn set_env_file_value(key: &str, value: &str) {
    let path = root().join(".env");
    let existing = std::fs::read_to_string(&path).unwrap_or_default();
    let prefix = format!("{key}=");
    let mut out: Vec<String> = Vec::new();
    let mut replaced = false;
    for line in existing.lines() {
        if line.trim_start().starts_with(&prefix) {
            out.push(format!("{key}={value}"));
            replaced = true;
        } else {
            out.push(line.to_string());
        }
    }
    if !replaced {
        while out.last().map(|l| l.trim().is_empty()).unwrap_or(false) {
            out.pop();
        }
        out.push(format!("{key}={value}"));
    }
    let _ = std::fs::write(&path, out.join("\n") + "\n");
}

fn env_str(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

fn env_u16(key: &str, default: u16) -> u16 {
    std::env::var(key)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn env_bool(key: &str, default: bool) -> bool {
    match std::env::var(key) {
        Ok(v) => v != "0",
        Err(_) => default,
    }
}

/// Resolved, immutable settings for one run. Built once at startup.
pub struct Config {
    pub data_dir: PathBuf,
    pub db_path: PathBuf,

    pub bait_host: String,
    pub bait_port: u16,
    pub bait_public_url: String,

    pub console_bind: String,
    pub console_port: u16,
    pub console_token: String,
    pub console_allow: String,

    pub ssh_enabled: bool,
    pub ssh_bind: String,
    pub ssh_port: u16,
    pub ssh_max_conn: u32,

    pub ipintel_external: bool,

    /// IPs/prefixes of reverse proxies allowed to set the real client IP via
    /// X-Forwarded-For. Trailing dots are stripped so prefix matching works.
    pub trusted_proxies: Vec<String>,

    pub company: String,
    pub company_domain: String,

    pub default_mode: String,

    // Fingerprint tuning (sliding-window dir-burst detector).
    pub scan_burst_window: f64,
    pub scan_burst_min_paths: usize,
}

impl Config {
    fn build() -> Self {
        let data_dir = std::env::var("CB_DATA_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| root().join("data"));
        let db_path = data_dir.join("counterbattery.db");

        let trusted_proxies = env_str("CB_TRUSTED_PROXIES", "127.0.0.1,::1")
            .split(',')
            .map(|p| p.trim().trim_end_matches('.').to_string())
            .filter(|p| !p.is_empty())
            .collect();

        Config {
            data_dir,
            db_path,
            bait_host: env_str("CB_BAIT_HOST", "0.0.0.0"),
            bait_port: env_u16("CB_BAIT_PORT", 8081),
            bait_public_url: env_str("CB_BAIT_PUBLIC_URL", "")
                .trim_end_matches('/')
                .to_string(),
            console_bind: env_str("CB_CONSOLE_BIND", "127.0.0.1"),
            console_port: env_u16("CB_CONSOLE_PORT", 9090),
            console_token: env_str("CB_CONSOLE_TOKEN", ""),
            console_allow: env_str("CB_CONSOLE_ALLOW", ""),
            ssh_enabled: env_bool("CB_SSH_ENABLED", true),
            ssh_bind: env_str("CB_SSH_BIND", "0.0.0.0"),
            ssh_port: env_u16("CB_SSH_PORT", 2222),
            ssh_max_conn: std::env::var("CB_SSH_MAX_CONN")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(16),
            ipintel_external: env_bool("CB_IPINTEL_EXTERNAL", true),
            trusted_proxies,
            company: env_str("CB_COMPANY", "Nordhavn Freight Systems"),
            company_domain: env_str("CB_COMPANY_DOMAIN", "nordhavn-freight.com"),
            default_mode: env_str("CB_DEFAULT_MODE", "bait"),
            scan_burst_window: 10.0,
            scan_burst_min_paths: 8,
        }
    }
}

/// Global configuration, resolved on first access. Call `load_dotenv()` before
/// anything touches this so the `.env` file has been merged in.
pub static CONFIG: Lazy<Config> = Lazy::new(Config::build);
