// config.rs — mirrors /etc/caddy-abuseguard/config.json.
use crate::util::io_err;
use std::collections::BTreeMap;
use std::fs;

pub const DEFAULT_CONFIG_PATH: &str = "/etc/caddy-abuseguard/config.json";

#[derive(serde::Deserialize, Default, Debug, Clone)]
pub struct PathsCfg {
    #[serde(default)]
    pub state_dir: String,
    #[serde(default)]
    pub reports_dir: String,
}

fn default_true() -> bool {
    true
}

#[derive(serde::Deserialize, Debug, Clone)]
pub struct IntelSourceCfg {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub source_url: String,
    #[serde(default)]
    pub commit_url: String,
    #[serde(default)]
    pub token_file: String,
    #[serde(default)]
    pub min_entries: i64,
    #[serde(default)]
    pub max_entries: i64,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl Default for IntelSourceCfg {
    fn default() -> Self {
        Self {
            name: String::new(),
            source_url: String::new(),
            commit_url: String::new(),
            token_file: String::new(),
            min_entries: 0,
            max_entries: 0,
            enabled: true,
        }
    }
}

#[derive(serde::Deserialize, Default, Debug, Clone)]
pub struct IntelCfg {
    #[serde(default)]
    pub source_url: String,
    #[serde(default)]
    pub commit_url: String,
    #[serde(default)]
    pub token_file: String,
    #[serde(default)]
    pub min_entries: i64,
    #[serde(default)]
    pub max_entries: i64,
    #[serde(default)]
    pub sources: Vec<IntelSourceCfg>,
}

#[derive(serde::Deserialize, Default, Debug, Clone)]
pub struct AbuseCfg {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub report_url: String,
    #[serde(default)]
    pub report_key_file: String,
    #[serde(default)]
    pub daily_report_cap: i64,
    #[serde(default)]
    pub dedupe_window: String,
}

#[derive(serde::Deserialize, Default, Debug, Clone)]
pub struct SiteRuleOverrides {
    #[serde(default)]
    pub d2_pure_enabled: Option<bool>,
    #[serde(default)]
    pub d3_enabled: Option<bool>,
    #[serde(default)]
    pub d4_enabled: Option<bool>,
    #[serde(default)]
    pub d5_enabled: Option<bool>,
}

#[derive(serde::Deserialize, Debug, Clone)]
pub struct AnalyzerCfg {
    #[serde(default = "default_analyzer_mode")]
    pub mode: String,
    #[serde(default)]
    pub access_log: String,
    #[serde(default = "default_lru_capacity")]
    pub lru_capacity: usize,
    #[serde(default)]
    pub d2_pure_enabled: bool,
    #[serde(default)]
    pub d3_enabled: bool,
    #[serde(default)]
    pub d4_enabled: bool,
    #[serde(default)]
    pub d5_enabled: bool,
    #[serde(default)]
    pub sites: BTreeMap<String, SiteRuleOverrides>,
}

fn default_analyzer_mode() -> String {
    "shadow".to_string()
}

fn default_lru_capacity() -> usize {
    16_384
}

impl Default for AnalyzerCfg {
    fn default() -> Self {
        Self {
            mode: default_analyzer_mode(),
            access_log: String::new(),
            lru_capacity: default_lru_capacity(),
            d2_pure_enabled: false,
            d3_enabled: false,
            d4_enabled: false,
            d5_enabled: false,
            sites: BTreeMap::new(),
        }
    }
}

#[derive(serde::Deserialize, Debug, Clone)]
pub struct CloudflareSiteCfg {
    #[serde(default)]
    pub list_id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl Default for CloudflareSiteCfg {
    fn default() -> Self {
        Self {
            list_id: String::new(),
            enabled: true,
        }
    }
}

fn default_cloudflare_api_base() -> String {
    "https://api.cloudflare.com/client/v4".to_string()
}

fn default_cloudflare_owner_tag() -> String {
    "abuseguard:v1".to_string()
}

fn default_cloudflare_poll_interval_ms() -> u64 {
    1_000
}

fn default_cloudflare_poll_timeout_secs() -> u64 {
    60
}

fn default_cloudflare_request_timeout_secs() -> u64 {
    30
}

fn default_cloudflare_max_429_retries() -> u32 {
    5
}

#[derive(serde::Deserialize, Debug, Clone)]
pub struct CloudflareCfg {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_cloudflare_api_base")]
    pub api_base_url: String,
    #[serde(default)]
    pub account_id: String,
    #[serde(default)]
    pub token_file: String,
    #[serde(default = "default_cloudflare_owner_tag")]
    pub owner_tag: String,
    #[serde(default = "default_cloudflare_poll_interval_ms")]
    pub poll_interval_ms: u64,
    #[serde(default = "default_cloudflare_poll_timeout_secs")]
    pub poll_timeout_secs: u64,
    #[serde(default = "default_cloudflare_request_timeout_secs")]
    pub request_timeout_secs: u64,
    #[serde(default = "default_cloudflare_max_429_retries")]
    pub max_429_retries: u32,
    #[serde(default)]
    pub sites: BTreeMap<String, CloudflareSiteCfg>,
}

impl Default for CloudflareCfg {
    fn default() -> Self {
        Self {
            enabled: false,
            api_base_url: default_cloudflare_api_base(),
            account_id: String::new(),
            token_file: String::new(),
            owner_tag: default_cloudflare_owner_tag(),
            poll_interval_ms: default_cloudflare_poll_interval_ms(),
            poll_timeout_secs: default_cloudflare_poll_timeout_secs(),
            request_timeout_secs: default_cloudflare_request_timeout_secs(),
            max_429_retries: default_cloudflare_max_429_retries(),
            sites: BTreeMap::new(),
        }
    }
}

#[derive(serde::Deserialize, Default, Debug, Clone)]
pub struct Config {
    #[serde(default)]
    pub allowlist_file: String,
    #[serde(default)]
    pub paths: PathsCfg,
    #[serde(default)]
    pub intel: IntelCfg,
    #[serde(default)]
    pub abuseipdb: AbuseCfg,
    #[serde(default)]
    pub analyzer: AnalyzerCfg,
    #[serde(default)]
    pub cloudflare: CloudflareCfg,
}

pub fn config_path() -> String {
    match std::env::var("ABUSEGUARD_CONFIG") {
        Ok(p) if !p.is_empty() => p,
        _ => DEFAULT_CONFIG_PATH.to_string(),
    }
}

pub fn load_config() -> Result<Config, String> {
    load_config_at(&config_path())
}

pub fn load_config_at(path: &str) -> Result<Config, String> {
    let b = fs::read(path).map_err(io_err)?;
    let mut c: Config = serde_json::from_slice(&b).map_err(io_err)?;
    if c.paths.state_dir.is_empty() {
        c.paths.state_dir = "/var/lib/caddy-abuseguard".to_string();
    }
    if c.paths.reports_dir.is_empty() {
        c.paths.reports_dir = format!("{}/reports", c.paths.state_dir);
    }
    if c.allowlist_file.is_empty() {
        c.allowlist_file = "/etc/caddy-abuseguard/whitelist".to_string();
    }
    Ok(c)
}

// read_key_file returns the trimmed contents of a key file, or "" if missing/empty.
pub fn read_key_file(path: &str) -> String {
    if path.is_empty() {
        return String::new();
    }
    match fs::read(path) {
        Err(_) => String::new(),
        Ok(b) => String::from_utf8_lossy(&b).trim().to_string(),
    }
}
