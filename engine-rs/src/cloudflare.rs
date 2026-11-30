// cloudflare.rs — site-scoped Cloudflare IP List edge enforcement prototype.
//
// Design boundaries (from docs/crowdsec-adoption-review.md):
// - Runs independently inside AbuseGuard; never touches fail2ban-rs jail locks.
// - Manages Cloudflare Account IP List members (add/delete + async bulk
//   operation polling + 429 retry/backoff + cursor pagination). Pairing with a
//   WAF Custom Rule referencing the list stays explicit on the Cloudflare side.
// - Never deletes entries lacking our owner_tag, and never overwrites external
//   admin entries already present in the list.
// - Fails closed on corrupt local ledger or allowlist, redacts tokens/URLs from
//   all logs and state files, and reconciles cleanly across crashes/restarts.
use crate::allow::{canon_ip, load_allowlist, Allowlist};
use crate::config::{load_config_at, read_key_file, Config};
use crate::filelock::acquire_file_lock;
use crate::http::query_escape;
use crate::report::{format_utc_rfc3339, now_utc};
use crate::util::{go_duration_parse, io_err, logf, save_json};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::io::Read;
use std::net::IpAddr;
use std::path::Path;
use std::time::{Duration, Instant};
use time::OffsetDateTime;

const STATE_VERSION: u32 = 1;
const MAX_STATE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_CF_RESPONSE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_CF_ERROR_BYTES: u64 = 64 * 1024;
const MAX_LIST_PAGES: usize = 1000;
const MAX_BULK_ITEMS: usize = 500;
const MAX_429_BACKOFF_MS: u64 = 10_000;

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct EdgeBan {
    pub site_id: String,
    pub ip: String,
    #[serde(default)]
    pub reason: String,
    pub created_at_ms: i64,
    pub expires_at_ms: i64,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct PendingOp {
    pub operation_id: String,
    pub list_id: String,
    pub kind: String, // "add" | "delete"
    #[serde(default)]
    pub ips: Vec<String>,
    pub submitted_at_ms: i64,
}

#[derive(serde::Serialize, serde::Deserialize, Default, Debug, Clone, PartialEq, Eq)]
pub struct ListSyncSummary {
    pub list_id: String,
    pub sites: Vec<String>,
    pub last_reconciled_at: String,
    pub desired_count: usize,
    pub added: usize,
    pub deleted: usize,
    pub external_preserved: usize,
    pub skipped_external_overlap: usize,
    pub status: String, // "ok" | "error"
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct EdgeState {
    pub version: u32,
    #[serde(default)]
    pub verified_scopes: BTreeSet<String>,
    // Required on disk so an incomplete ledger omitting active_bans fails closed
    // instead of silently deserializing as an empty ban list and deleting remote items.
    pub active_bans: Vec<EdgeBan>,
    #[serde(default)]
    pub pending_ops: Vec<PendingOp>,
    #[serde(default)]
    pub synced_lists: BTreeMap<String, ListSyncSummary>,
}

impl Default for EdgeState {
    fn default() -> Self {
        Self {
            version: STATE_VERSION,
            verified_scopes: BTreeSet::new(),
            active_bans: Vec::new(),
            pending_ops: Vec::new(),
            synced_lists: BTreeMap::new(),
        }
    }
}

#[derive(serde::Serialize, Debug, Clone)]
pub struct ReconcileReport {
    pub ok: bool,
    pub checked_at: String,
    pub pruned_expired: usize,
    pub allowlisted_skipped: usize,
    pub pending_ops_settled: usize,
    pub pending_ops_remaining: usize,
    pub lists: Vec<ListSyncSummary>,
}

#[derive(serde::Serialize, Debug, Clone)]
struct StatusReport {
    enabled: bool,
    owner_tag: String,
    state_file: String,
    state_present: bool,
    verified_scopes: Vec<String>,
    configured_sites: usize,
    enabled_sites: usize,
    active_bans: usize,
    expired_pending_cleanup: usize,
    pending_ops: usize,
    synced_lists: Vec<ListSyncSummary>,
}

pub fn edge_state_path(c: &Config) -> String {
    format!("{}/cloudflare-edge-state.json", c.paths.state_dir)
}

fn edge_lock_path(c: &Config) -> String {
    format!("{}/.cloudflare-edge.lock", c.paths.state_dir)
}

fn edge_sync_lock_path(c: &Config) -> String {
    format!("{}/.cloudflare-sync.lock", c.paths.state_dir)
}

fn scope_key(account_id: &str, list_id: &str, owner_tag: &str) -> String {
    format!("{}/{}/{}", account_id, list_id, owner_tag)
}

fn is_valid_id(s: &str, max_len: usize) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= max_len
        && b.iter()
            .all(|&c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

fn is_valid_owner_tag(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty() && b.len() <= 64 && b.iter().all(|&c| (0x21..=0x7e).contains(&c))
}

fn is_allowed_api_base(raw: &str) -> bool {
    let url = raw.trim().trim_end_matches('/');
    if url.is_empty()
        || url.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || url.contains('@')
        || url.contains('?')
        || url.contains('#')
    {
        return false;
    }
    if let Some(rest) = url.strip_prefix("https://") {
        let authority = rest.split('/').next().unwrap_or("");
        return !authority.is_empty();
    }
    if let Some(rest) = url.strip_prefix("http://") {
        let authority = rest.split('/').next().unwrap_or("");
        let host = if let Some(after_open) = authority.strip_prefix('[') {
            match after_open.split_once(']') {
                Some((h, tail)) if tail.is_empty() || tail.starts_with(':') => format!("[{}]", h),
                _ => return false,
            }
        } else {
            authority.split(':').next().unwrap_or("").to_string()
        };
        return host == "127.0.0.1"
            || host == "[::1]"
            || host.eq_ignore_ascii_case("localhost");
    }
    false
}

fn is_owned_by_us(comment: &str, owner_tag: &str) -> bool {
    let c = comment.trim();
    if c == owner_tag {
        return true;
    }
    match c.strip_prefix(owner_tag) {
        Some(rest) => rest.starts_with(' ') || rest.starts_with(';'),
        None => false,
    }
}

fn canonical_edge_ip(raw: &str) -> Result<IpAddr, String> {
    let trimmed = raw.trim();
    if trimmed.contains('/') {
        return Err(format!(
            "CIDR {:?} is not supported; specify a single IP",
            trimmed
        ));
    }
    canon_ip(trimmed).ok_or_else(|| format!("invalid IP {:?}", trimmed))
}

// canonical_cf_remote_ip normalizes individual IPv4/IPv6 list items (including
// host routes /32 and /128) and returns None for subnet CIDRs so AbuseGuard
// never touches subnet rules.
fn canonical_cf_remote_ip(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if let Some((addr_s, prefix_s)) = trimmed.split_once('/') {
        let ip = canon_ip(addr_s)?;
        match (ip, prefix_s) {
            (IpAddr::V4(v4), "32") => Some(v4.to_string()),
            (IpAddr::V6(v6), "128") => Some(v6.to_string()),
            _ => None,
        }
    } else {
        canon_ip(trimmed).map(|ip| ip.to_string())
    }
}

fn ensure_dir_without_chmod_existing(path: &Path, mode: u32) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Ok(());
    }
    match fs::metadata(path) {
        Ok(m) if m.is_dir() => return Ok(()),
        Ok(_) => return Err(format!("{} exists and is not a directory", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(io_err(e)),
    }
    let mut missing: Vec<&Path> = Vec::new();
    let mut cur = path;
    while !cur.as_os_str().is_empty() && !cur.exists() {
        missing.push(cur);
        match cur.parent() {
            Some(p) if p != cur => cur = p,
            _ => break,
        }
    }
    fs::create_dir_all(path).map_err(io_err)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for dir in missing.into_iter().rev() {
            fs::set_permissions(dir, fs::Permissions::from_mode(mode)).map_err(io_err)?;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (missing, mode);
    }
    Ok(())
}

fn load_edge_state(path: &str) -> Result<(EdgeState, bool), String> {
    let f = match fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok((EdgeState::default(), false));
        }
        Err(e) => return Err(format!("open edge state: {}", e)),
    };
    let mut buf = Vec::new();
    f.take(MAX_STATE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read edge state: {}", e))?;
    if buf.len() as u64 > MAX_STATE_BYTES {
        return Err("edge state exceeds maximum size".to_string());
    }
    let state: EdgeState =
        serde_json::from_slice(&buf).map_err(|e| format!("parse edge state: {}", e))?;
    if state.version != STATE_VERSION {
        return Err(format!(
            "unsupported edge state version {} (expected {})",
            state.version, STATE_VERSION
        ));
    }
    Ok((state, true))
}

fn save_edge_state(path: &str, state: &EdgeState) -> Result<(), String> {
    save_json(path, state, 0o640).map_err(|e| format!("write edge state: {}", e))
}

struct ValidatedCfCfg {
    api_base: String,
    account_id: String,
    token: String,
    owner_tag: String,
    poll_interval: Duration,
    poll_timeout: Duration,
    request_timeout: Duration,
    max_429_retries: u32,
    enabled_lists: BTreeMap<String, Vec<String>>, // list_id -> sorted enabled site_ids
}

fn validate_cloudflare_config(c: &Config) -> Result<ValidatedCfCfg, String> {
    let cf = &c.cloudflare;
    if !cf.enabled {
        return Err("cloudflare edge sync is disabled (set cloudflare.enabled=true)".to_string());
    }
    let api_base = cf.api_base_url.trim().trim_end_matches('/').to_string();
    if !is_allowed_api_base(&api_base) {
        return Err(
            "cloudflare.api_base_url must be https:// (or loopback http:// for local tests)"
                .to_string(),
        );
    }
    let account_id = cf.account_id.trim().to_string();
    if !is_valid_id(&account_id, 64) {
        return Err("cloudflare.account_id must match [A-Za-z0-9_-]{1,64}".to_string());
    }
    if cf.token_file.trim().is_empty() {
        return Err("cloudflare.token_file is required".to_string());
    }
    let token = read_key_file(cf.token_file.trim());
    if token.is_empty() {
        return Err("cloudflare.token_file is missing or empty".to_string());
    }
    if token.bytes().any(|b| !(0x21..=0x7e).contains(&b)) {
        return Err("cloudflare API token contains invalid characters".to_string());
    }
    let owner_tag = cf.owner_tag.trim().to_string();
    if !is_valid_owner_tag(&owner_tag) {
        return Err("cloudflare.owner_tag must be 1..=64 printable ASCII chars without whitespace"
            .to_string());
    }
    if cf.max_429_retries > 20 {
        return Err("cloudflare.max_429_retries must be <= 20".to_string());
    }
    let mut enabled_lists: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (site_id, sc) in &cf.sites {
        if !is_valid_id(site_id, 64) {
            return Err(format!("invalid cloudflare site_id {:?}", site_id));
        }
        if !sc.enabled {
            continue;
        }
        let list_id = sc.list_id.trim();
        if !is_valid_id(list_id, 64) {
            return Err(format!(
                "cloudflare.sites[{}]: list_id must match [A-Za-z0-9_-]{{1,64}}",
                site_id
            ));
        }
        enabled_lists
            .entry(list_id.to_string())
            .or_default()
            .push(site_id.clone());
    }
    if enabled_lists.is_empty() {
        return Err("cloudflare.sites has no enabled sites".to_string());
    }
    for sites in enabled_lists.values_mut() {
        sites.sort();
    }
    let poll_interval_ms = if cf.poll_interval_ms == 0 {
        1_000
    } else {
        cf.poll_interval_ms.min(MAX_429_BACKOFF_MS)
    };
    let poll_timeout_secs = if cf.poll_timeout_secs == 0 {
        60
    } else {
        cf.poll_timeout_secs
    };
    let request_timeout_secs = if cf.request_timeout_secs == 0 {
        30
    } else {
        cf.request_timeout_secs
    };
    Ok(ValidatedCfCfg {
        api_base,
        account_id,
        token,
        owner_tag,
        poll_interval: Duration::from_millis(poll_interval_ms),
        poll_timeout: Duration::from_secs(poll_timeout_secs),
        request_timeout: Duration::from_secs(request_timeout_secs),
        max_429_retries: cf.max_429_retries,
        enabled_lists,
    })
}

#[derive(serde::Deserialize, Debug)]
struct CfApiError {
    #[serde(default)]
    code: i64,
}

#[derive(serde::Deserialize, Debug)]
struct CfEnvelope<T> {
    #[serde(default)]
    success: bool,
    result: Option<T>,
    #[serde(default)]
    result_info: Option<CfResultInfo>,
    #[serde(default)]
    errors: Vec<CfApiError>,
}

#[derive(serde::Deserialize, Debug)]
struct CfResultInfo {
    #[serde(default)]
    cursors: Option<CfCursors>,
}

#[derive(serde::Deserialize, Debug)]
struct CfCursors {
    #[serde(default)]
    after: Option<String>,
}

#[derive(serde::Deserialize, Debug, Clone)]
struct RemoteListItem {
    #[serde(default)]
    id: String,
    #[serde(default)]
    ip: String,
    #[serde(default)]
    comment: String,
}

#[derive(serde::Deserialize, Debug)]
struct BulkOpCreateResult {
    #[serde(default)]
    operation_id: String,
}

#[derive(serde::Deserialize, Debug)]
struct BulkOpPollResult {
    #[serde(default)]
    status: String,
}

enum BulkOpStatus {
    Pending,
    Completed,
    Failed(String),
    NotFound,
}

struct CfClient {
    agent: ureq::Agent,
    api_base: String,
    account_id: String,
    token: String,
    poll_interval: Duration,
    poll_timeout: Duration,
    max_429_retries: u32,
}

impl CfClient {
    fn new(cfg: &ValidatedCfCfg) -> Self {
        let connect_timeout = cfg.request_timeout.min(Duration::from_secs(10));
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(connect_timeout)
            .timeout(cfg.request_timeout)
            .redirects(0)
            .build();
        Self {
            agent,
            api_base: cfg.api_base.clone(),
            account_id: cfg.account_id.clone(),
            token: cfg.token.clone(),
            poll_interval: cfg.poll_interval,
            poll_timeout: cfg.poll_timeout,
            max_429_retries: cfg.max_429_retries,
        }
    }

    fn compute_429_delay(&self, retry_after_hdr: Option<&str>, attempt: u32) -> Duration {
        let base_ms = self.poll_interval.as_millis() as u64;
        if let Some(raw) = retry_after_hdr {
            if let Ok(secs) = raw.trim().parse::<u64>() {
                let ms = secs
                    .saturating_mul(1_000)
                    .clamp(base_ms.max(1), MAX_429_BACKOFF_MS);
                return Duration::from_millis(ms);
            }
        }
        let mult = 1u64.checked_shl(attempt.min(6)).unwrap_or(64);
        Duration::from_millis(
            base_ms
                .max(1)
                .saturating_mul(mult)
                .min(MAX_429_BACKOFF_MS),
        )
    }

    fn extract_cf_error_code(body: &[u8]) -> Option<i64> {
        #[derive(serde::Deserialize)]
        struct ErrOnly {
            #[serde(default)]
            errors: Vec<CfApiError>,
        }
        serde_json::from_slice::<ErrOnly>(body)
            .ok()
            .and_then(|e| e.errors.first().map(|x| x.code))
            .filter(|&code| code != 0)
    }

    fn request_json(
        &self,
        method: &str,
        path_and_query: &str,
        body: Option<&[u8]>,
        allow_404: bool,
    ) -> Result<Option<Vec<u8>>, String> {
        let url = format!("{}{}", self.api_base, path_and_query);
        let auth = format!("Bearer {}", self.token);
        let mut attempt: u32 = 0;
        loop {
            let mut req = match method {
                "GET" => self.agent.get(&url),
                "POST" => self.agent.post(&url),
                "DELETE" => self.agent.delete(&url),
                other => return Err(format!("unsupported method {}", other)),
            };
            req = req
                .set("Authorization", &auth)
                .set("User-Agent", "abuseguard-cf-edge/1.0")
                .set("Accept", "application/json");
            let call_res = if let Some(payload) = body {
                req.set("Content-Type", "application/json")
                    .send_bytes(payload)
            } else {
                req.call()
            };
            match call_res {
                Ok(resp) => {
                    let status = resp.status();
                    if status != 200 {
                        return Err(format!("HTTP {}", status));
                    }
                    let mut out = Vec::new();
                    resp.into_reader()
                        .take(MAX_CF_RESPONSE_BYTES + 1)
                        .read_to_end(&mut out)
                        .map_err(|e| format!("read response failed ({:?})", e.kind()))?;
                    if out.len() as u64 > MAX_CF_RESPONSE_BYTES {
                        return Err("response exceeds 16 MiB limit".to_string());
                    }
                    return Ok(Some(out));
                }
                Err(ureq::Error::Status(429, resp)) => {
                    let retry_after = resp.header("Retry-After").map(|s| s.to_string());
                    if attempt < self.max_429_retries {
                        let delay = self.compute_429_delay(retry_after.as_deref(), attempt);
                        attempt += 1;
                        std::thread::sleep(delay);
                        continue;
                    }
                    return Err(format!(
                        "HTTP 429 (rate limited after {} retries)",
                        self.max_429_retries
                    ));
                }
                Err(ureq::Error::Status(404, _)) if allow_404 => return Ok(None),
                Err(ureq::Error::Status(code, resp)) => {
                    let mut err_buf = Vec::new();
                    let _ = resp
                        .into_reader()
                        .take(MAX_CF_ERROR_BYTES)
                        .read_to_end(&mut err_buf);
                    if let Some(cf_code) = Self::extract_cf_error_code(&err_buf) {
                        return Err(format!("HTTP {} (cf_code={})", code, cf_code));
                    }
                    return Err(format!("HTTP {}", code));
                }
                Err(ureq::Error::Transport(t)) => {
                    // Never call t.to_string(): ureq includes the full request URL.
                    return Err(format!("transport error ({:?})", t.kind()));
                }
            }
        }
    }

    fn parse_envelope<T: serde::de::DeserializeOwned>(raw: &[u8]) -> Result<CfEnvelope<T>, String> {
        let env: CfEnvelope<T> = serde_json::from_slice(raw)
            .map_err(|_| "invalid JSON in Cloudflare API response".to_string())?;
        if !env.success {
            if let Some(first) = env.errors.first().filter(|e| e.code != 0) {
                return Err(format!(
                    "cloudflare API returned success=false (cf_code={})",
                    first.code
                ));
            }
            return Err("cloudflare API returned success=false".to_string());
        }
        Ok(env)
    }

    fn list_items(&self, list_id: &str) -> Result<Vec<RemoteListItem>, String> {
        let mut all = Vec::new();
        let mut cursor: Option<String> = None;
        let mut seen_cursors: HashSet<String> = HashSet::new();
        for _page in 0..MAX_LIST_PAGES {
            let path = match &cursor {
                Some(c) => format!(
                    "/accounts/{}/rules/lists/{}/items?per_page=500&cursor={}",
                    self.account_id,
                    list_id,
                    query_escape(c)
                ),
                None => format!(
                    "/accounts/{}/rules/lists/{}/items?per_page=500",
                    self.account_id, list_id
                ),
            };
            let raw = self
                .request_json("GET", &path, None, false)?
                .ok_or_else(|| "unexpected empty response".to_string())?;
            let env: CfEnvelope<Vec<RemoteListItem>> = Self::parse_envelope(&raw)?;
            let items = env
                .result
                .ok_or_else(|| "cloudflare list response missing result array".to_string())?;
            all.extend(items);
            let next = env
                .result_info
                .and_then(|ri| ri.cursors)
                .and_then(|c| c.after)
                .filter(|s| !s.is_empty());
            match next {
                Some(nc) => {
                    if !seen_cursors.insert(nc.clone()) {
                        return Err("pagination cursor loop detected".to_string());
                    }
                    cursor = Some(nc);
                }
                None => return Ok(all),
            }
        }
        Err(format!("list pagination exceeded {} pages", MAX_LIST_PAGES))
    }

    fn add_items(&self, list_id: &str, ips: &[String], comment: &str) -> Result<String, String> {
        #[derive(serde::Serialize)]
        struct AddItem<'a> {
            ip: &'a str,
            comment: &'a str,
        }
        let body_items: Vec<AddItem<'_>> = ips
            .iter()
            .map(|ip| AddItem {
                ip: ip.as_str(),
                comment,
            })
            .collect();
        let payload = serde_json::to_vec(&body_items).map_err(io_err)?;
        let path = format!("/accounts/{}/rules/lists/{}/items", self.account_id, list_id);
        let raw = self
            .request_json("POST", &path, Some(&payload), false)?
            .ok_or_else(|| "unexpected empty response".to_string())?;
        let env: CfEnvelope<BulkOpCreateResult> = Self::parse_envelope(&raw)?;
        let op_id = env
            .result
            .map(|r| r.operation_id.trim().to_string())
            .unwrap_or_default();
        if !is_valid_id(&op_id, 128) {
            return Err("cloudflare response missing valid operation_id".to_string());
        }
        Ok(op_id)
    }

    fn delete_items(&self, list_id: &str, ids: &[String]) -> Result<String, String> {
        #[derive(serde::Serialize)]
        struct DelRef<'a> {
            id: &'a str,
        }
        #[derive(serde::Serialize)]
        struct DelReq<'a> {
            items: Vec<DelRef<'a>>,
        }
        let req = DelReq {
            items: ids.iter().map(|id| DelRef { id: id.as_str() }).collect(),
        };
        let payload = serde_json::to_vec(&req).map_err(io_err)?;
        let path = format!("/accounts/{}/rules/lists/{}/items", self.account_id, list_id);
        let raw = self
            .request_json("DELETE", &path, Some(&payload), false)?
            .ok_or_else(|| "unexpected empty response".to_string())?;
        let env: CfEnvelope<BulkOpCreateResult> = Self::parse_envelope(&raw)?;
        let op_id = env
            .result
            .map(|r| r.operation_id.trim().to_string())
            .unwrap_or_default();
        if !is_valid_id(&op_id, 128) {
            return Err("cloudflare response missing valid operation_id".to_string());
        }
        Ok(op_id)
    }

    fn get_bulk_operation(&self, operation_id: &str) -> Result<BulkOpStatus, String> {
        let path = format!(
            "/accounts/{}/rules/lists/bulk_operations/{}",
            self.account_id, operation_id
        );
        let raw = match self.request_json("GET", &path, None, true)? {
            Some(b) => b,
            None => return Ok(BulkOpStatus::NotFound),
        };
        let env: CfEnvelope<BulkOpPollResult> = Self::parse_envelope(&raw)?;
        let status = env
            .result
            .map(|r| r.status.trim().to_ascii_lowercase())
            .unwrap_or_default();
        match status.as_str() {
            "completed" => Ok(BulkOpStatus::Completed),
            "pending" | "running" => Ok(BulkOpStatus::Pending),
            "failed" => Ok(BulkOpStatus::Failed("bulk operation failed".to_string())),
            other => Err(format!("unknown bulk operation status {:?}", other)),
        }
    }

    fn poll_bulk_operation(&self, operation_id: &str) -> Result<BulkOpStatus, String> {
        let deadline = Instant::now() + self.poll_timeout;
        loop {
            match self.get_bulk_operation(operation_id)? {
                BulkOpStatus::Pending => {
                    if Instant::now() >= deadline {
                        return Ok(BulkOpStatus::Pending);
                    }
                    std::thread::sleep(self.poll_interval);
                }
                terminal => return Ok(terminal),
            }
        }
    }
}

fn now_ms_from(get_now: &dyn Fn() -> OffsetDateTime) -> i64 {
    (get_now().unix_timestamp_nanos() / 1_000_000) as i64
}

fn read_edge_state_short_lock(c: &Config) -> Result<(EdgeState, bool), String> {
    let _lock = acquire_file_lock(&edge_lock_path(c))?;
    load_edge_state(&edge_state_path(c))
}

fn mutate_edge_state_short_lock<R, F>(c: &Config, f: F) -> Result<R, String>
where
    F: FnOnce(&mut EdgeState, bool) -> Result<(R, bool), String>,
{
    let _lock = acquire_file_lock(&edge_lock_path(c))?;
    let state_path = edge_state_path(c);
    let (mut state, present) = load_edge_state(&state_path)?;
    let (out, should_save) = f(&mut state, present)?;
    if should_save {
        save_edge_state(&state_path, &state)?;
    }
    Ok(out)
}

// verify_uninitialized_list checks a single remote list for a specific
// (account_id, list_id, owner_tag) scope before this ledger is allowed to
// manage or delete items in it. If the remote list already carries
// AbuseGuard-owned single-IP entries under this owner_tag, fail closed.
fn verify_uninitialized_list(
    client: &CfClient,
    cfg: &ValidatedCfCfg,
    list_id: &str,
) -> Result<Vec<RemoteListItem>, String> {
    let scope = scope_key(&cfg.account_id, list_id, &cfg.owner_tag);
    let items = client.list_items(list_id).map_err(|e| {
        format!(
            "local edge state is missing/unverified for scope {} and remote list {} could not be verified ({}); refusing to proceed",
            scope, list_id, e
        )
    })?;
    let owned_count = items
        .iter()
        .filter(|item| {
            is_owned_by_us(&item.comment, &cfg.owner_tag)
                && canonical_cf_remote_ip(&item.ip).is_some()
        })
        .count();
    if owned_count > 0 {
        return Err(format!(
            "local edge state is missing/unverified for scope {} while remote list {} already holds {} AbuseGuard-owned item(s); refusing to delete or overwrite (restore cloudflare-edge-state.json or clean remote entries before initializing)",
            scope, list_id, owned_count
        ));
    }
    Ok(items)
}

fn verify_all_enabled_lists(
    client: &CfClient,
    cfg: &ValidatedCfCfg,
    mut prefetched: BTreeMap<String, Vec<RemoteListItem>>,
) -> Result<BTreeMap<String, Vec<RemoteListItem>>, String> {
    for list_id in cfg.enabled_lists.keys() {
        if !prefetched.contains_key(list_id) {
            let items = verify_uninitialized_list(client, cfg, list_id)?;
            prefetched.insert(list_id.clone(), items);
        }
    }
    Ok(prefetched)
}

fn reconcile_with_sync_lock(
    c: &Config,
    cfg: &ValidatedCfCfg,
    allow: &Allowlist,
    client: &CfClient,
    mut prefetched: BTreeMap<String, Vec<RemoteListItem>>,
    get_now: &dyn Fn() -> OffsetDateTime,
) -> Result<ReconcileReport, String> {
    let now = get_now();
    let now_ms = (now.unix_timestamp_nanos() / 1_000_000) as i64;
    let checked_at = format_utc_rfc3339(now);

    for (list_id, sites) in &cfg.enabled_lists {
        if sites.len() > 1 {
            logf(&format!(
                "cloudflare [{}]: sites [{}] share one list (shared ban scope, not per-site isolated); use separate list_ids for per-site isolation",
                list_id,
                sites.join(",")
            ));
        }
    }

    let mut had_error = false;
    let mut blocked_lists: HashSet<String> = HashSet::new();
    let mut list_errors: BTreeMap<String, String> = BTreeMap::new();

    // Phase 0: Verify each enabled (account_id, list_id, owner_tag) scope
    // before allowing mutations on that list. If the local ledger file is
    // absent or has zero verified scopes, fail closed before creating/modifying
    // local state; if some lists are already verified and a newly attached list
    // fails verification, block ONLY the unverified list while preserving it.
    // Scopes that exit enabled_lists are invalidated so a handed-off list must
    // be re-verified if re-attached later.
    let enabled_scopes: HashSet<String> = cfg
        .enabled_lists
        .keys()
        .map(|lid| scope_key(&cfg.account_id, lid, &cfg.owner_tag))
        .collect();
    let (initial_state, state_present) = read_edge_state_short_lock(c)?;
    if !state_present || initial_state.verified_scopes.is_empty() {
        prefetched = verify_all_enabled_lists(client, cfg, prefetched)?;
        let scopes: Vec<String> = enabled_scopes.iter().cloned().collect();
        mutate_edge_state_short_lock(c, |st, _| {
            for s in scopes {
                st.verified_scopes.insert(s);
            }
            Ok(((), true))
        })?;
    } else {
        let mut newly_verified: Vec<String> = Vec::new();
        let mut phase0_verify_failed = false;
        for list_id in cfg.enabled_lists.keys() {
            let sk = scope_key(&cfg.account_id, list_id, &cfg.owner_tag);
            if initial_state.verified_scopes.contains(&sk) {
                continue;
            }
            if prefetched.contains_key(list_id) {
                newly_verified.push(sk);
                continue;
            }
            match verify_uninitialized_list(client, cfg, list_id) {
                Ok(items) => {
                    prefetched.insert(list_id.clone(), items);
                    newly_verified.push(sk);
                }
                Err(err_msg) => {
                    phase0_verify_failed = true;
                    had_error = true;
                    blocked_lists.insert(list_id.clone());
                    logf(&format!("cloudflare [{}]: {}", list_id, err_msg));
                    list_errors.insert(list_id.clone(), err_msg);
                }
            }
        }
        // Only invalidate scopes that exited enabled_lists when all enabled lists
        // passed Phase 0 verification; a failed cutover (e.g. A -> B fails) keeps
        // prior verified scopes so rolling back to A can continue reconciling.
        let prune_stale = !phase0_verify_failed
            && initial_state
                .verified_scopes
                .iter()
                .any(|s| !enabled_scopes.contains(s));
        if !newly_verified.is_empty() || prune_stale {
            mutate_edge_state_short_lock(c, |st, _| {
                let mut changed = false;
                if prune_stale {
                    let before = st.verified_scopes.len();
                    st.verified_scopes.retain(|s| enabled_scopes.contains(s));
                    if st.verified_scopes.len() != before {
                        changed = true;
                    }
                }
                for s in newly_verified {
                    if st.verified_scopes.insert(s) {
                        changed = true;
                    }
                }
                Ok(((), changed))
            })?;
        }
    }

    let mut pending_ops_settled = 0usize;

    // Phase 1: Settle any previously submitted async bulk operations before
    // fetching remote lists or submitting new mutations. Never hold the short
    // state-file lock across HTTP polling.
    let prior_ops = read_edge_state_short_lock(c)?.0.pending_ops;
    let mut settled_op_ids: HashSet<String> = HashSet::new();
    let mut dropped_malformed = false;
    for op in prior_ops {
        if !is_valid_id(&op.operation_id, 128) {
            logf(&format!(
                "cloudflare: dropping malformed pending operation_id for list {}",
                op.list_id
            ));
            dropped_malformed = true;
            continue;
        }
        match client.poll_bulk_operation(&op.operation_id) {
            Ok(BulkOpStatus::Completed) => {
                pending_ops_settled += 1;
                settled_op_ids.insert(op.operation_id);
            }
            Ok(BulkOpStatus::Failed(reason)) => {
                logf(&format!(
                    "cloudflare [{}]: prior {} op {} failed ({}); will reconcile against remote",
                    op.list_id, op.kind, op.operation_id, reason
                ));
                pending_ops_settled += 1;
                settled_op_ids.insert(op.operation_id);
            }
            Ok(BulkOpStatus::NotFound) => {
                logf(&format!(
                    "cloudflare [{}]: prior {} op {} expired (HTTP 404); reconciling against remote",
                    op.list_id, op.kind, op.operation_id
                ));
                pending_ops_settled += 1;
                settled_op_ids.insert(op.operation_id);
            }
            Ok(BulkOpStatus::Pending) => {
                had_error = true;
                blocked_lists.insert(op.list_id.clone());
                list_errors.insert(
                    op.list_id.clone(),
                    format!("pending bulk operation {} timed out", op.operation_id),
                );
            }
            Err(e) => {
                had_error = true;
                blocked_lists.insert(op.list_id.clone());
                list_errors.insert(
                    op.list_id.clone(),
                    format!("poll pending operation {}: {}", op.operation_id, e),
                );
            }
        }
    }
    if !settled_op_ids.is_empty() || dropped_malformed {
        mutate_edge_state_short_lock(c, |st, _| {
            st.pending_ops
                .retain(|p| is_valid_id(&p.operation_id, 128) && !settled_op_ids.contains(&p.operation_id));
            Ok(((), true))
        })?;
    }

    // Phase 2: Prune expired and newly allowlisted bans under the short state
    // lock, then snapshot desired canonical IP sets per enabled list.
    let (pruned_expired, allowlisted_skipped, desired_by_list) =
        mutate_edge_state_short_lock(c, |st, _| {
            let before_prune = st.active_bans.len();
            st.active_bans.retain(|b| b.expires_at_ms > now_ms);
            let pruned = before_prune - st.active_bans.len();

            let mut wl_skipped = 0usize;
            st.active_bans.retain(|b| match canonical_edge_ip(&b.ip) {
                Ok(ip_addr) if allow.contains(&ip_addr.to_string()) => {
                    wl_skipped += 1;
                    false
                }
                _ => true,
            });

            let mut desired: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
            for list_id in cfg.enabled_lists.keys() {
                desired.insert(list_id.clone(), BTreeSet::new());
            }
            for ban in &st.active_bans {
                let Some(site_cfg) = c.cloudflare.sites.get(&ban.site_id) else {
                    continue;
                };
                if !site_cfg.enabled {
                    continue;
                }
                let Ok(ip_addr) = canonical_edge_ip(&ban.ip) else {
                    continue;
                };
                if let Some(set) = desired.get_mut(site_cfg.list_id.trim()) {
                    set.insert(ip_addr.to_string());
                }
            }
            let changed = pruned > 0 || wl_skipped > 0;
            Ok(((pruned, wl_skipped, desired), changed))
        })?;

    // Phase 3: Reconcile each enabled list independently against Cloudflare.
    // Deletions (expired/allowlisted/unbanned owned entries) ALWAYS run before
    // additions so full-quota lists free capacity first and revocations are
    // never blocked behind a failed add.
    let mut list_reports: Vec<ListSyncSummary> = Vec::with_capacity(cfg.enabled_lists.len());
    for (list_id, sites) in &cfg.enabled_lists {
        let desired = desired_by_list
            .get(list_id)
            .cloned()
            .unwrap_or_default();
        let mut summary = ListSyncSummary {
            list_id: list_id.clone(),
            sites: sites.clone(),
            last_reconciled_at: checked_at.clone(),
            desired_count: desired.len(),
            added: 0,
            deleted: 0,
            external_preserved: 0,
            skipped_external_overlap: 0,
            status: "ok".to_string(),
            error: String::new(),
        };

        if blocked_lists.contains(list_id) {
            summary.status = "error".to_string();
            summary.error = list_errors
                .get(list_id)
                .cloned()
                .unwrap_or_else(|| "list blocked by pending operation".to_string());
            let sum_clone = summary.clone();
            mutate_edge_state_short_lock(c, |st, _| {
                st.synced_lists.insert(list_id.clone(), sum_clone);
                Ok(((), true))
            })?;
            list_reports.push(summary);
            continue;
        }

        let remote_items = if let Some(items) = prefetched.remove(list_id) {
            items
        } else {
            match client.list_items(list_id) {
                Ok(items) => items,
                Err(e) => {
                    had_error = true;
                    summary.status = "error".to_string();
                    summary.error = format!("list items failed: {}", e);
                    logf(&format!("cloudflare [{}]: {}", list_id, summary.error));
                    let sum_clone = summary.clone();
                    mutate_edge_state_short_lock(c, |st, _| {
                        st.synced_lists.insert(list_id.clone(), sum_clone);
                        Ok(((), true))
                    })?;
                    list_reports.push(summary);
                    continue;
                }
            }
        };

        let mut remote_all_ips: HashSet<String> = HashSet::new();
        let mut remote_owned_ips: HashSet<String> = HashSet::new();
        let mut remote_owned_items: Vec<(String, String)> = Vec::new();
        for item in &remote_items {
            let owned = is_owned_by_us(&item.comment, &cfg.owner_tag);
            if !owned {
                summary.external_preserved += 1;
            }
            if let Some(ip) = canonical_cf_remote_ip(&item.ip) {
                remote_all_ips.insert(ip.clone());
                if owned {
                    remote_owned_ips.insert(ip.clone());
                    if !item.id.trim().is_empty() {
                        remote_owned_items.push((item.id.trim().to_string(), ip));
                    }
                }
            }
        }

        let mut to_delete: Vec<(String, String)> = Vec::new();
        for (id, ip) in &remote_owned_items {
            if !desired.contains(ip) {
                to_delete.push((id.clone(), ip.clone()));
            }
        }

        let mut to_add: Vec<String> = Vec::new();
        for ip in &desired {
            if !remote_all_ips.contains(ip) {
                to_add.push(ip.clone());
            } else if !remote_owned_ips.contains(ip) {
                // Already blocked by an external/admin entry: never overwrite its comment.
                summary.skipped_external_overlap += 1;
            }
        }

        let mut list_failed = false;

        // Step 3a: Execute deletions of expired/allowlisted/unbanned owned entries FIRST.
        for chunk in to_delete.chunks(MAX_BULK_ITEMS) {
            let ids: Vec<String> = chunk.iter().map(|(id, _)| id.clone()).collect();
            let ips: Vec<String> = chunk.iter().map(|(_, ip)| ip.clone()).collect();
            let op_id = match client.delete_items(list_id, &ids) {
                Ok(id) => id,
                Err(e) => {
                    had_error = true;
                    list_failed = true;
                    summary.status = "error".to_string();
                    summary.error = format!("delete items failed: {}", e);
                    logf(&format!("cloudflare [{}]: {}", list_id, summary.error));
                    break;
                }
            };
            let op = PendingOp {
                operation_id: op_id.clone(),
                list_id: list_id.clone(),
                kind: "delete".to_string(),
                ips,
                submitted_at_ms: now_ms_from(get_now),
            };
            mutate_edge_state_short_lock(c, |st, _| {
                st.pending_ops.push(op);
                Ok(((), true))
            })?;

            match client.poll_bulk_operation(&op_id) {
                Ok(BulkOpStatus::Completed) => {
                    mutate_edge_state_short_lock(c, |st, _| {
                        st.pending_ops.retain(|p| p.operation_id != op_id);
                        Ok(((), true))
                    })?;
                    summary.deleted += chunk.len();
                }
                Ok(BulkOpStatus::Failed(reason)) => {
                    mutate_edge_state_short_lock(c, |st, _| {
                        st.pending_ops.retain(|p| p.operation_id != op_id);
                        Ok(((), true))
                    })?;
                    had_error = true;
                    list_failed = true;
                    summary.status = "error".to_string();
                    summary.error = format!("delete operation {} failed: {}", op_id, reason);
                    logf(&format!("cloudflare [{}]: {}", list_id, summary.error));
                    break;
                }
                Ok(BulkOpStatus::NotFound) => {
                    mutate_edge_state_short_lock(c, |st, _| {
                        st.pending_ops.retain(|p| p.operation_id != op_id);
                        Ok(((), true))
                    })?;
                    had_error = true;
                    list_failed = true;
                    summary.status = "error".to_string();
                    summary.error = format!("delete operation {} returned HTTP 404", op_id);
                    logf(&format!("cloudflare [{}]: {}", list_id, summary.error));
                    break;
                }
                Ok(BulkOpStatus::Pending) => {
                    had_error = true;
                    list_failed = true;
                    summary.status = "error".to_string();
                    summary.error = format!("delete operation {} timed out while pending", op_id);
                    logf(&format!("cloudflare [{}]: {}", list_id, summary.error));
                    break;
                }
                Err(e) => {
                    had_error = true;
                    list_failed = true;
                    summary.status = "error".to_string();
                    summary.error = format!("poll delete operation {}: {}", op_id, e);
                    logf(&format!("cloudflare [{}]: {}", list_id, summary.error));
                    break;
                }
            }
        }

        // Step 3b: Execute additions SECOND (after capacity has been freed by deletions).
        if !list_failed {
            for chunk in to_add.chunks(MAX_BULK_ITEMS) {
                let op_id = match client.add_items(list_id, chunk, &cfg.owner_tag) {
                    Ok(id) => id,
                    Err(e) => {
                        had_error = true;
                        summary.status = "error".to_string();
                        summary.error = format!("add items failed: {}", e);
                        logf(&format!("cloudflare [{}]: {}", list_id, summary.error));
                        break;
                    }
                };
                let op = PendingOp {
                    operation_id: op_id.clone(),
                    list_id: list_id.clone(),
                    kind: "add".to_string(),
                    ips: chunk.to_vec(),
                    submitted_at_ms: now_ms_from(get_now),
                };
                mutate_edge_state_short_lock(c, |st, _| {
                    st.pending_ops.push(op);
                    Ok(((), true))
                })?;

                match client.poll_bulk_operation(&op_id) {
                    Ok(BulkOpStatus::Completed) => {
                        mutate_edge_state_short_lock(c, |st, _| {
                            st.pending_ops.retain(|p| p.operation_id != op_id);
                            Ok(((), true))
                        })?;
                        summary.added += chunk.len();
                    }
                    Ok(BulkOpStatus::Failed(reason)) => {
                        mutate_edge_state_short_lock(c, |st, _| {
                            st.pending_ops.retain(|p| p.operation_id != op_id);
                            Ok(((), true))
                        })?;
                        had_error = true;
                        summary.status = "error".to_string();
                        summary.error = format!("add operation {} failed: {}", op_id, reason);
                        logf(&format!("cloudflare [{}]: {}", list_id, summary.error));
                        break;
                    }
                    Ok(BulkOpStatus::NotFound) => {
                        mutate_edge_state_short_lock(c, |st, _| {
                            st.pending_ops.retain(|p| p.operation_id != op_id);
                            Ok(((), true))
                        })?;
                        had_error = true;
                        summary.status = "error".to_string();
                        summary.error = format!("add operation {} returned HTTP 404", op_id);
                        logf(&format!("cloudflare [{}]: {}", list_id, summary.error));
                        break;
                    }
                    Ok(BulkOpStatus::Pending) => {
                        had_error = true;
                        summary.status = "error".to_string();
                        summary.error =
                            format!("add operation {} timed out while pending", op_id);
                        logf(&format!("cloudflare [{}]: {}", list_id, summary.error));
                        break;
                    }
                    Err(e) => {
                        had_error = true;
                        summary.status = "error".to_string();
                        summary.error = format!("poll add operation {}: {}", op_id, e);
                        logf(&format!("cloudflare [{}]: {}", list_id, summary.error));
                        break;
                    }
                }
            }
        }

        let sum_clone = summary.clone();
        mutate_edge_state_short_lock(c, |st, _| {
            st.synced_lists.insert(list_id.clone(), sum_clone);
            Ok(((), true))
        })?;
        list_reports.push(summary);
    }

    let pending_ops_remaining = read_edge_state_short_lock(c)?.0.pending_ops.len();
    Ok(ReconcileReport {
        ok: !had_error,
        checked_at,
        pruned_expired,
        allowlisted_skipped,
        pending_ops_settled,
        pending_ops_remaining,
        lists: list_reports,
    })
}

pub fn cmd_reconcile_with_clock(
    c: &Config,
    get_now: &dyn Fn() -> OffsetDateTime,
) -> Result<ReconcileReport, String> {
    if !c.cloudflare.enabled {
        return Err("cloudflare edge sync is disabled (set cloudflare.enabled=true)".to_string());
    }
    if !c.cloudflare.sites.values().any(|s| s.enabled) {
        // Local-only handoff/detach when zero sites are enabled: clear locally
        // verified scopes without contacting or modifying Cloudflare remote state.
        for site_id in c.cloudflare.sites.keys() {
            if !is_valid_id(site_id, 64) {
                return Err(format!("invalid cloudflare site_id {:?}", site_id));
            }
        }
        ensure_dir_without_chmod_existing(Path::new(&c.paths.state_dir), 0o750)?;
        let _sync_lock = acquire_file_lock(&edge_sync_lock_path(c))?;
        let pending_ops_remaining = mutate_edge_state_short_lock(c, |st, present| {
            let changed = present && !st.verified_scopes.is_empty();
            if changed {
                st.verified_scopes.clear();
            }
            Ok((st.pending_ops.len(), changed))
        })?;
        return Ok(ReconcileReport {
            ok: true,
            checked_at: format_utc_rfc3339(get_now()),
            pruned_expired: 0,
            allowlisted_skipped: 0,
            pending_ops_settled: 0,
            pending_ops_remaining,
            lists: Vec::new(),
        });
    }
    let cfg = validate_cloudflare_config(c)?;
    ensure_dir_without_chmod_existing(Path::new(&c.paths.state_dir), 0o750)?;
    let _sync_lock = acquire_file_lock(&edge_sync_lock_path(c))?;
    // Load allowlist AFTER acquiring the sync lock so whitelist updates made
    // while waiting in queue are always honored.
    let allow =
        load_allowlist(&c.allowlist_file).map_err(|e| format!("load allowlist: {}", e))?;
    let client = CfClient::new(&cfg);
    reconcile_with_sync_lock(c, &cfg, &allow, &client, BTreeMap::new(), get_now)
}

pub fn cmd_ban_with_clock(
    c: &Config,
    site_id: &str,
    raw_ip: &str,
    ttl_str: &str,
    reason: &str,
    sync_now: bool,
    get_now: &dyn Fn() -> OffsetDateTime,
) -> Result<Option<ReconcileReport>, String> {
    let cfg = validate_cloudflare_config(c)?;
    let site_id = site_id.trim();
    let target_list = match c.cloudflare.sites.get(site_id) {
        Some(sc) if sc.enabled => sc.list_id.trim().to_string(),
        Some(_) => return Err(format!("cloudflare site {:?} is disabled", site_id)),
        None => return Err(format!("cloudflare site {:?} is not configured", site_id)),
    };
    let ip_addr = canonical_edge_ip(raw_ip)?;
    let ip_str = ip_addr.to_string();
    let ttl = go_duration_parse(ttl_str.trim())?;
    if ttl.is_zero() {
        return Err("--ttl must be > 0".to_string());
    }
    let ttl_ms = i64::try_from(ttl.as_millis()).map_err(|_| "ttl overflow".to_string())?;
    let now_ms = now_ms_from(get_now);
    let expires_at_ms = now_ms
        .checked_add(ttl_ms)
        .ok_or_else(|| "expires_at overflow".to_string())?;

    ensure_dir_without_chmod_existing(Path::new(&c.paths.state_dir), 0o750)?;

    if !sync_now {
        // Non-blocking local enqueue: acquires ONLY the short state lock, reloads
        // the allowlist under it, and never marks unverified scopes as verified.
        mutate_edge_state_short_lock(c, |state, _| {
            let allow = load_allowlist(&c.allowlist_file)
                .map_err(|e| format!("load allowlist: {}", e))?;
            if allow.contains(&ip_str) {
                return Err(format!("IP {} is in allowlist; refusing edge ban", ip_str));
            }
            upsert_active_ban(state, site_id, &ip_str, reason, now_ms, expires_at_ms);
            Ok(((), true))
        })?;
        return Ok(None);
    }

    let _sync_lock = acquire_file_lock(&edge_sync_lock_path(c))?;
    // Reload allowlist AFTER acquiring the sync lock so an IP whitelisted while
    // this synchronous ban waited in queue is rejected before mutating state or remote.
    let allow =
        load_allowlist(&c.allowlist_file).map_err(|e| format!("load allowlist: {}", e))?;
    if allow.contains(&ip_str) {
        return Err(format!("IP {} is in allowlist; refusing edge ban", ip_str));
    }

    let client = CfClient::new(&cfg);
    let (prior, present) = read_edge_state_short_lock(c)?;
    let target_scope = scope_key(&cfg.account_id, &target_list, &cfg.owner_tag);
    let (prefetched, verified_to_add) = if !present || prior.verified_scopes.is_empty() {
        // Verify ALL enabled lists before creating/initializing the state file.
        let pf = verify_all_enabled_lists(&client, &cfg, BTreeMap::new())?;
        let scopes: Vec<String> = cfg
            .enabled_lists
            .keys()
            .map(|lid| scope_key(&cfg.account_id, lid, &cfg.owner_tag))
            .collect();
        (pf, scopes)
    } else if !prior.verified_scopes.contains(&target_scope) {
        // Verify the newly attached target list before recording a ban against it.
        let items = verify_uninitialized_list(&client, &cfg, &target_list)?;
        let mut pf = BTreeMap::new();
        pf.insert(target_list.clone(), items);
        (pf, vec![target_scope])
    } else {
        (BTreeMap::new(), Vec::new())
    };

    mutate_edge_state_short_lock(c, |state, _| {
        for s in verified_to_add {
            state.verified_scopes.insert(s);
        }
        upsert_active_ban(state, site_id, &ip_str, reason, now_ms, expires_at_ms);
        Ok(((), true))
    })?;

    let rep = reconcile_with_sync_lock(c, &cfg, &allow, &client, prefetched, get_now)?;
    Ok(Some(rep))
}

fn upsert_active_ban(
    state: &mut EdgeState,
    site_id: &str,
    ip_str: &str,
    reason: &str,
    now_ms: i64,
    expires_at_ms: i64,
) {
    if let Some(existing) = state
        .active_bans
        .iter_mut()
        .find(|b| b.site_id == site_id && b.ip == ip_str)
    {
        if expires_at_ms > existing.expires_at_ms {
            existing.expires_at_ms = expires_at_ms;
        }
        if !reason.trim().is_empty() {
            existing.reason = reason.trim().to_string();
        }
    } else {
        state.active_bans.push(EdgeBan {
            site_id: site_id.to_string(),
            ip: ip_str.to_string(),
            reason: reason.trim().to_string(),
            created_at_ms: now_ms,
            expires_at_ms,
        });
    }
}

fn check_unban_scope_verified(
    c: &Config,
    cfg: &ValidatedCfCfg,
    site_id: &str,
    state: &EdgeState,
    present: bool,
) -> Result<(), String> {
    if !present || state.verified_scopes.is_empty() {
        return Err(
            "local edge state is missing or unverified; restore state or run reconcile before unban"
                .to_string(),
        );
    }
    if let Some(sc) = c.cloudflare.sites.get(site_id).filter(|s| s.enabled) {
        let sk = scope_key(&cfg.account_id, sc.list_id.trim(), &cfg.owner_tag);
        if !state.verified_scopes.contains(&sk) {
            return Err(format!(
                "local edge state is unverified for scope {}; run reconcile before unban",
                sk
            ));
        }
    }
    Ok(())
}

pub fn cmd_unban_with_clock(
    c: &Config,
    site_id: &str,
    raw_ip: &str,
    sync_now: bool,
    get_now: &dyn Fn() -> OffsetDateTime,
) -> Result<Option<ReconcileReport>, String> {
    let cfg = validate_cloudflare_config(c)?;
    let site_id = site_id.trim();
    if !is_valid_id(site_id, 64) {
        return Err(format!("invalid site_id {:?}", site_id));
    }
    let ip_str = canonical_edge_ip(raw_ip)?.to_string();

    ensure_dir_without_chmod_existing(Path::new(&c.paths.state_dir), 0o750)?;

    if !sync_now {
        mutate_edge_state_short_lock(c, |state, present| {
            let had_local = state
                .active_bans
                .iter()
                .any(|b| b.site_id == site_id && b.ip == ip_str);
            if !had_local {
                check_unban_scope_verified(c, &cfg, site_id, state, present)?;
            }
            state
                .active_bans
                .retain(|b| !(b.site_id == site_id && b.ip == ip_str));
            Ok(((), had_local))
        })?;
        return Ok(None);
    }

    let _sync_lock = acquire_file_lock(&edge_sync_lock_path(c))?;
    let allow =
        load_allowlist(&c.allowlist_file).map_err(|e| format!("load allowlist: {}", e))?;
    mutate_edge_state_short_lock(c, |state, present| {
        check_unban_scope_verified(c, &cfg, site_id, state, present)?;
        state
            .active_bans
            .retain(|b| !(b.site_id == site_id && b.ip == ip_str));
        Ok(((), true))
    })?;

    let client = CfClient::new(&cfg);
    let rep = reconcile_with_sync_lock(c, &cfg, &allow, &client, BTreeMap::new(), get_now)?;
    Ok(Some(rep))
}

fn build_status_report(
    c: &Config,
    get_now: &dyn Fn() -> OffsetDateTime,
) -> Result<StatusReport, String> {
    let state_path = edge_state_path(c);
    let (state, present) = load_edge_state(&state_path)?;
    let now_ms = now_ms_from(get_now);
    let active = state
        .active_bans
        .iter()
        .filter(|b| b.expires_at_ms > now_ms)
        .count();
    let expired = state.active_bans.len() - active;
    let enabled_sites = c.cloudflare.sites.values().filter(|s| s.enabled).count();
    Ok(StatusReport {
        enabled: c.cloudflare.enabled,
        owner_tag: c.cloudflare.owner_tag.clone(),
        state_file: state_path,
        state_present: present,
        verified_scopes: state.verified_scopes.into_iter().collect(),
        configured_sites: c.cloudflare.sites.len(),
        enabled_sites,
        active_bans: active,
        expired_pending_cleanup: expired,
        pending_ops: state.pending_ops.len(),
        synced_lists: state.synced_lists.values().cloned().collect(),
    })
}

fn print_reconcile_report(rep: &ReconcileReport, as_json: bool) {
    if as_json {
        println!("{}", serde_json::to_string_pretty(rep).unwrap_or_default());
        return;
    }
    println!(
        "cloudflare reconcile: ok={} pruned_expired={} allowlisted_skipped={} pending_settled={} pending_remaining={}",
        rep.ok,
        rep.pruned_expired,
        rep.allowlisted_skipped,
        rep.pending_ops_settled,
        rep.pending_ops_remaining
    );
    for l in &rep.lists {
        if l.error.is_empty() {
            println!(
                "  list={} sites=[{}] status={} desired={} added={} deleted={} external_preserved={} overlap_skipped={}",
                l.list_id,
                l.sites.join(","),
                l.status,
                l.desired_count,
                l.added,
                l.deleted,
                l.external_preserved,
                l.skipped_external_overlap
            );
        } else {
            println!(
                "  list={} sites=[{}] status={} error={}",
                l.list_id,
                l.sites.join(","),
                l.status,
                l.error
            );
        }
    }
}

fn cf_usage() {
    logf("usage: caddy-abuseguard cloudflare <ban|unban|reconcile|status> [flags]");
    logf("  ban       --site <site_id> --ip <IP> --ttl <duration> [--reason <text>] [--config <path>] [--no-sync] [--json]");
    logf("  unban     --site <site_id> --ip <IP> [--config <path>] [--no-sync] [--json]");
    logf("  reconcile [--config <path>] [--json]");
    logf("  status    [--config <path>] [--json]");
}

fn load_cfg_opt(config_override: Option<&str>) -> Result<Config, String> {
    match config_override {
        Some(p) if !p.is_empty() => load_config_at(p),
        _ => crate::config::load_config(),
    }
}

pub fn run(args: &[String]) -> i32 {
    let Some(sub) = args.first().map(|s| s.as_str()) else {
        cf_usage();
        return 2;
    };
    let rest = &args[1..];
    match sub {
        "ban" => run_ban_cli(rest),
        "unban" => run_unban_cli(rest),
        "reconcile" => run_reconcile_cli(rest),
        "status" => run_status_cli(rest),
        "-h" | "--help" | "help" => {
            cf_usage();
            0
        }
        _ => {
            cf_usage();
            2
        }
    }
}

fn parse_cf_flags(args: &[String], allowed_val: &[&str], allowed_bool: &[&str]) -> Result<(BTreeMap<String, String>, HashSet<String>), String> {
    let mut vals = BTreeMap::new();
    let mut bools = HashSet::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        let Some(lead) = a.strip_prefix("--") else {
            return Err(format!("unexpected positional argument {:?}", a));
        };
        let (name, inline) = match lead.split_once('=') {
            Some((k, v)) => (k, Some(v.to_string())),
            None => (lead, None),
        };
        if allowed_bool.contains(&name) {
            if inline.is_some() {
                return Err(format!("flag --{} does not take a value", name));
            }
            bools.insert(name.to_string());
            i += 1;
            continue;
        }
        if !allowed_val.contains(&name) {
            return Err(format!("unknown flag --{}", name));
        }
        let val = match inline {
            Some(v) => v,
            None => {
                i += 1;
                if i >= args.len() {
                    return Err(format!("missing value for --{}", name));
                }
                args[i].clone()
            }
        };
        vals.insert(name.to_string(), val);
        i += 1;
    }
    Ok((vals, bools))
}

fn run_ban_cli(args: &[String]) -> i32 {
    let (vals, bools) = match parse_cf_flags(
        args,
        &["site", "ip", "ttl", "reason", "config"],
        &["no-sync", "json"],
    ) {
        Ok(p) => p,
        Err(e) => {
            logf(&format!("cloudflare ban: {}", e));
            return 2;
        }
    };
    let site = vals.get("site").map(String::as_str).unwrap_or("");
    let ip = vals.get("ip").map(String::as_str).unwrap_or("");
    let ttl = vals.get("ttl").map(String::as_str).unwrap_or("");
    if site.is_empty() || ip.is_empty() || ttl.is_empty() {
        logf("cloudflare ban: --site, --ip, and --ttl are required");
        return 2;
    }
    let reason = vals.get("reason").map(String::as_str).unwrap_or("");
    let cfg = match load_cfg_opt(vals.get("config").map(String::as_str)) {
        Ok(c) => c,
        Err(e) => {
            logf(&format!("cloudflare ban: load config: {}", e));
            return 1;
        }
    };
    let sync_now = !bools.contains("no-sync");
    let as_json = bools.contains("json");
    match cmd_ban_with_clock(&cfg, site, ip, ttl, reason, sync_now, &now_utc) {
        Ok(Some(rep)) => {
            print_reconcile_report(&rep, as_json);
            if rep.ok { 0 } else { 1 }
        }
        Ok(None) => {
            if as_json {
                println!(r#"{{"ok":true,"synced":false}}"#);
            } else {
                println!("cloudflare ban: recorded locally (sync skipped via --no-sync)");
            }
            0
        }
        Err(e) => {
            logf(&format!("cloudflare ban: {}", e));
            1
        }
    }
}

fn run_unban_cli(args: &[String]) -> i32 {
    let (vals, bools) =
        match parse_cf_flags(args, &["site", "ip", "config"], &["no-sync", "json"]) {
            Ok(p) => p,
            Err(e) => {
                logf(&format!("cloudflare unban: {}", e));
                return 2;
            }
        };
    let site = vals.get("site").map(String::as_str).unwrap_or("");
    let ip = vals.get("ip").map(String::as_str).unwrap_or("");
    if site.is_empty() || ip.is_empty() {
        logf("cloudflare unban: --site and --ip are required");
        return 2;
    }
    let cfg = match load_cfg_opt(vals.get("config").map(String::as_str)) {
        Ok(c) => c,
        Err(e) => {
            logf(&format!("cloudflare unban: load config: {}", e));
            return 1;
        }
    };
    let sync_now = !bools.contains("no-sync");
    let as_json = bools.contains("json");
    match cmd_unban_with_clock(&cfg, site, ip, sync_now, &now_utc) {
        Ok(Some(rep)) => {
            print_reconcile_report(&rep, as_json);
            if rep.ok { 0 } else { 1 }
        }
        Ok(None) => {
            if as_json {
                println!(r#"{{"ok":true,"synced":false}}"#);
            } else {
                println!("cloudflare unban: removed locally (sync skipped via --no-sync)");
            }
            0
        }
        Err(e) => {
            logf(&format!("cloudflare unban: {}", e));
            1
        }
    }
}

fn run_reconcile_cli(args: &[String]) -> i32 {
    let (vals, bools) = match parse_cf_flags(args, &["config"], &["json"]) {
        Ok(p) => p,
        Err(e) => {
            logf(&format!("cloudflare reconcile: {}", e));
            return 2;
        }
    };
    let cfg = match load_cfg_opt(vals.get("config").map(String::as_str)) {
        Ok(c) => c,
        Err(e) => {
            logf(&format!("cloudflare reconcile: load config: {}", e));
            return 1;
        }
    };
    match cmd_reconcile_with_clock(&cfg, &now_utc) {
        Ok(rep) => {
            print_reconcile_report(&rep, bools.contains("json"));
            if rep.ok { 0 } else { 1 }
        }
        Err(e) => {
            logf(&format!("cloudflare reconcile: {}", e));
            1
        }
    }
}

fn run_status_cli(args: &[String]) -> i32 {
    let (vals, bools) = match parse_cf_flags(args, &["config"], &["json"]) {
        Ok(p) => p,
        Err(e) => {
            logf(&format!("cloudflare status: {}", e));
            return 2;
        }
    };
    let cfg = match load_cfg_opt(vals.get("config").map(String::as_str)) {
        Ok(c) => c,
        Err(e) => {
            logf(&format!("cloudflare status: load config: {}", e));
            return 1;
        }
    };
    match build_status_report(&cfg, &now_utc) {
        Ok(st) => {
            if bools.contains("json") {
                println!("{}", serde_json::to_string_pretty(&st).unwrap_or_default());
            } else {
                println!(
                    "cloudflare status (read-only): enabled={} owner_tag={} sites={}/{} active_bans={} expired_pending={} pending_ops={}",
                    st.enabled,
                    st.owner_tag,
                    st.enabled_sites,
                    st.configured_sites,
                    st.active_bans,
                    st.expired_pending_cleanup,
                    st.pending_ops
                );
                for l in &st.synced_lists {
                    println!(
                        "  list={} status={} desired={} added={} deleted={} external_preserved={} last={}",
                        l.list_id,
                        l.status,
                        l.desired_count,
                        l.added,
                        l.deleted,
                        l.external_preserved,
                        l.last_reconciled_at
                    );
                }
            }
            0
        }
        Err(e) => {
            logf(&format!("cloudflare status: {}", e));
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{CloudflareCfg, CloudflareSiteCfg};
    use crate::testutil::{start_server, FixedClock, HttpResp, TempDir};
    use std::sync::{Arc, Mutex};

    #[derive(Clone)]
    struct MockItem {
        id: String,
        ip: String,
        comment: String,
    }

    struct MockOp {
        polls_until_complete: usize,
        polls_seen: usize,
        fail: bool,
        list_id: String,
        apply_add: Vec<(String, String)>,
        apply_delete: Vec<String>,
        applied: bool,
    }

    struct MockCfState {
        expected_token: String,
        lists: BTreeMap<String, Vec<MockItem>>,
        ops: BTreeMap<String, MockOp>,
        next_id: u64,
        next_op: u64,
        post_429_remaining: usize,
        poll_429_remaining: usize,
        page_size: usize,
        max_list_items: Option<usize>,
        request_count: usize,
        post_count: usize,
        delete_count: usize,
    }

    impl MockCfState {
        fn new(token: &str) -> Self {
            Self {
                expected_token: token.to_string(),
                lists: BTreeMap::new(),
                ops: BTreeMap::new(),
                next_id: 1,
                next_op: 1,
                post_429_remaining: 0,
                poll_429_remaining: 0,
                page_size: 500,
                max_list_items: None,
                request_count: 0,
                post_count: 0,
                delete_count: 0,
            }
        }

        fn insert_item(&mut self, list_id: &str, ip: &str, comment: &str) -> String {
            let entry = self.lists.entry(list_id.to_string()).or_default();
            if let Some(existing) = entry.iter_mut().find(|i| i.ip == ip) {
                existing.comment = comment.to_string();
                return existing.id.clone();
            }
            let id = format!("item-{}", self.next_id);
            self.next_id += 1;
            entry.push(MockItem {
                id: id.clone(),
                ip: ip.to_string(),
                comment: comment.to_string(),
            });
            id
        }

        fn list_ips(&self, list_id: &str) -> Vec<(String, String)> {
            let mut v: Vec<(String, String)> = self
                .lists
                .get(list_id)
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .map(|i| (i.ip, i.comment))
                .collect();
            v.sort();
            v
        }
    }

    fn start_mock_cf(state: Arc<Mutex<MockCfState>>) -> crate::testutil::TestServer {
        start_server(move |req| {
            let mut st = state.lock().unwrap();
            st.request_count += 1;
            let want_auth = format!("Bearer {}", st.expected_token);
            if req.header("Authorization") != want_auth {
                let mut r = HttpResp::status(403);
                r.body = r#"{"success":false,"errors":[{"code":10000,"message":"auth failed"}]}"#
                    .to_string();
                return r;
            }
            let (path, query) = req.url.split_once('?').unwrap_or((&req.url, ""));
            // Bulk operation polling
            if let Some(op_id) = path.strip_prefix("/accounts/acct123/rules/lists/bulk_operations/")
            {
                if st.poll_429_remaining > 0 {
                    st.poll_429_remaining -= 1;
                    let mut r = HttpResp::status(429);
                    r.headers.push(("Retry-After".into(), "0".into()));
                    return r;
                }
                let Some(op) = st.ops.get_mut(op_id) else {
                    return HttpResp::status(404);
                };
                op.polls_seen += 1;
                if op.polls_seen <= op.polls_until_complete {
                    return HttpResp::body(&format!(
                        r#"{{"success":true,"result":{{"id":"{}","status":"running"}}}}"#,
                        op_id
                    ));
                }
                if op.fail {
                    return HttpResp::body(&format!(
                        r#"{{"success":true,"result":{{"id":"{}","status":"failed"}}}}"#,
                        op_id
                    ));
                }
                let apply_list = op.list_id.clone();
                let to_add = if !op.applied {
                    op.apply_add.clone()
                } else {
                    Vec::new()
                };
                let to_del = if !op.applied {
                    op.apply_delete.clone()
                } else {
                    Vec::new()
                };
                op.applied = true;
                for (ip, comment) in to_add {
                    st.insert_item(&apply_list, &ip, &comment);
                }
                if !to_del.is_empty() {
                    if let Some(items) = st.lists.get_mut(&apply_list) {
                        items.retain(|i| !to_del.contains(&i.id));
                    }
                }
                return HttpResp::body(&format!(
                    r#"{{"success":true,"result":{{"id":"{}","status":"completed"}}}}"#,
                    op_id
                ));
            }

            // List items GET / POST / DELETE
            if let Some(rest) = path.strip_prefix("/accounts/acct123/rules/lists/") {
                if let Some(list_id) = rest.strip_suffix("/items") {
                    match req.method.as_str() {
                        "GET" => {
                            let items = st.lists.get(list_id).cloned().unwrap_or_default();
                            let start: usize = query
                                .split('&')
                                .find_map(|kv| kv.strip_prefix("cursor="))
                                .and_then(|v| v.parse().ok())
                                .unwrap_or(0);
                            let end = (start + st.page_size).min(items.len());
                            let slice = &items[start.min(items.len())..end];
                            let after = if end < items.len() {
                                format!(r#","cursors":{{"after":"{}"}}"#, end)
                            } else {
                                String::new()
                            };
                            let json_items: Vec<serde_json::Value> = slice
                                .iter()
                                .map(|i| {
                                    serde_json::json!({
                                        "id": i.id,
                                        "ip": i.ip,
                                        "comment": i.comment
                                    })
                                })
                                .collect();
                            let body = format!(
                                r#"{{"success":true,"result":{},"result_info":{{"per_page":{}{}}}}}"#,
                                serde_json::to_string(&json_items).unwrap(),
                                st.page_size,
                                after
                            );
                            return HttpResp::body(&body);
                        }
                        "POST" => {
                            st.post_count += 1;
                            if st.post_429_remaining > 0 {
                                st.post_429_remaining -= 1;
                                let mut r = HttpResp::status(429);
                                r.headers.push(("Retry-After".into(), "0".into()));
                                return r;
                            }
                            let parsed: Vec<serde_json::Value> =
                                serde_json::from_str(&req.body).unwrap();
                            if let Some(cap) = st.max_list_items {
                                let cur_len = st.lists.get(list_id).map(|v| v.len()).unwrap_or(0);
                                if cur_len + parsed.len() > cap {
                                    let mut r = HttpResp::status(400);
                                    r.body = r#"{"success":false,"errors":[{"code":10018,"message":"quota exceeded"}]}"#
                                        .to_string();
                                    return r;
                                }
                            }
                            let mut adds = Vec::new();
                            for v in parsed {
                                adds.push((
                                    v["ip"].as_str().unwrap().to_string(),
                                    v["comment"].as_str().unwrap_or("").to_string(),
                                ));
                            }
                            let op_id = format!("op-{}", st.next_op);
                            st.next_op += 1;
                            st.ops.insert(
                                op_id.clone(),
                                MockOp {
                                    polls_until_complete: 1,
                                    polls_seen: 0,
                                    fail: false,
                                    list_id: list_id.to_string(),
                                    apply_add: adds,
                                    apply_delete: Vec::new(),
                                    applied: false,
                                },
                            );
                            return HttpResp::body(&format!(
                                r#"{{"success":true,"result":{{"operation_id":"{}"}}}}"#,
                                op_id
                            ));
                        }
                        "DELETE" => {
                            st.delete_count += 1;
                            let parsed: serde_json::Value =
                                serde_json::from_str(&req.body).unwrap();
                            let ids: Vec<String> = parsed["items"]
                                .as_array()
                                .unwrap()
                                .iter()
                                .map(|v| v["id"].as_str().unwrap().to_string())
                                .collect();
                            let op_id = format!("op-{}", st.next_op);
                            st.next_op += 1;
                            st.ops.insert(
                                op_id.clone(),
                                MockOp {
                                    polls_until_complete: 1,
                                    polls_seen: 0,
                                    fail: false,
                                    list_id: list_id.to_string(),
                                    apply_add: Vec::new(),
                                    apply_delete: ids,
                                    applied: false,
                                },
                            );
                            return HttpResp::body(&format!(
                                r#"{{"success":true,"result":{{"operation_id":"{}"}}}}"#,
                                op_id
                            ));
                        }
                        _ => {}
                    }
                }
            }
            HttpResp::status(404)
        })
    }

    fn base_cf_config(dir: &TempDir, api_url: &str, token_path: &Path) -> Config {
        let wl = dir.join("whitelist");
        if !wl.exists() {
            fs::write(&wl, b"192.0.2.250\n").unwrap();
        }
        let mut c = Config::default();
        c.allowlist_file = wl.to_string_lossy().to_string();
        c.paths.state_dir = dir.path().to_string_lossy().to_string();
        c.cloudflare = CloudflareCfg {
            enabled: true,
            api_base_url: api_url.to_string(),
            account_id: "acct123".to_string(),
            token_file: token_path.to_string_lossy().to_string(),
            owner_tag: "abuseguard:v1".to_string(),
            poll_interval_ms: 5,
            poll_timeout_secs: 5,
            request_timeout_secs: 5,
            max_429_retries: 4,
            sites: BTreeMap::new(),
        };
        c
    }

    #[test]
    fn cloudflare_async_429_retry_pagination_expiry_and_admin_entry_preservation() {
        let mock = Arc::new(Mutex::new(MockCfState::new("cf-secret-token-1")));
        {
            let mut st = mock.lock().unwrap();
            st.page_size = 2; // force multi-page cursor pagination
            st.post_429_remaining = 2;
            st.poll_429_remaining = 1;
            // Admin-owned entries that AbuseGuard MUST NEVER touch or overwrite:
            st.insert_item("list_alpha", "198.51.100.99", "manual permanent block");
            st.insert_item("list_alpha", "198.51.100.88", "abuseguard:v10 other-host");
            st.insert_item("list_alpha", "198.51.100.77", "");
            st.insert_item("list_alpha", "203.0.113.0/24", "abuseguard:v1"); // CIDR never touched
        }
        let srv = start_mock_cf(Arc::clone(&mock));
        let dir = TempDir::new("cf-async-429");
        let tok = dir.join("cf.token");
        fs::write(&tok, b"cf-secret-token-1\n").unwrap();

        let mut c = base_cf_config(&dir, &srv.url, &tok);
        c.cloudflare.sites.insert(
            "s_alpha".to_string(),
            CloudflareSiteCfg {
                list_id: "list_alpha".to_string(),
                enabled: true,
            },
        );

        let clock = FixedClock::new(1_700_000_000);
        let now = clock.now_fn();

        // 1) Ban an IP -> survives 2x HTTP 429 on POST + 1x HTTP 429 on bulk_op poll + pending->completed.
        let rep = cmd_ban_with_clock(&c, "s_alpha", "198.51.100.10", "10m", "d1a", true, &now)
            .unwrap()
            .unwrap();
        assert!(rep.ok);
        assert_eq!(rep.lists[0].added, 1);
        assert_eq!(rep.lists[0].deleted, 0);
        assert_eq!(rep.lists[0].external_preserved, 3);

        // 2) Ban an IP that admin already manually blocked -> must NOT overwrite admin comment!
        let rep2 = cmd_ban_with_clock(&c, "s_alpha", "198.51.100.99", "10m", "d1a", true, &now)
            .unwrap()
            .unwrap();
        assert!(rep2.ok);
        assert_eq!(rep2.lists[0].added, 0);
        assert_eq!(rep2.lists[0].skipped_external_overlap, 1);

        // 3) Advance past 10m TTL -> 198.51.100.10 revoked, while ALL admin entries remain untouched!
        clock.add(700);
        let rep3 = cmd_reconcile_with_clock(&c, &now).unwrap();
        assert!(rep3.ok);
        assert_eq!(rep3.pruned_expired, 2);
        assert_eq!(rep3.lists[0].deleted, 1);
        let final_ips = mock.lock().unwrap().list_ips("list_alpha");
        assert_eq!(
            final_ips,
            vec![
                ("198.51.100.77".to_string(), "".to_string()),
                (
                    "198.51.100.88".to_string(),
                    "abuseguard:v10 other-host".to_string()
                ),
                (
                    "198.51.100.99".to_string(),
                    "manual permanent block".to_string()
                ),
                ("203.0.113.0/24".to_string(), "abuseguard:v1".to_string()),
            ]
        );
    }

    #[test]
    fn cloudflare_same_ip_two_sites_shared_and_separate_lists() {
        let mock = Arc::new(Mutex::new(MockCfState::new("cf-tok-2")));
        let srv = start_mock_cf(Arc::clone(&mock));
        let dir = TempDir::new("cf-two-sites");
        let tok = dir.join("cf.token");
        fs::write(&tok, b"cf-tok-2").unwrap();

        let mut c = base_cf_config(&dir, &srv.url, &tok);
        // s_a and s_b share list_shared; s_c uses separate list_solo.
        c.cloudflare.sites.insert(
            "s_a".to_string(),
            CloudflareSiteCfg {
                list_id: "list_shared".to_string(),
                enabled: true,
            },
        );
        c.cloudflare.sites.insert(
            "s_b".to_string(),
            CloudflareSiteCfg {
                list_id: "list_shared".to_string(),
                enabled: true,
            },
        );
        c.cloudflare.sites.insert(
            "s_c".to_string(),
            CloudflareSiteCfg {
                list_id: "list_solo".to_string(),
                enabled: true,
            },
        );

        let clock = FixedClock::new(1_700_000_000);
        let now = clock.now_fn();

        // Same IP hits s_a (10m), s_b (30m), and s_c (10m).
        cmd_ban_with_clock(&c, "s_a", "203.0.113.42", "10m", "d1a", true, &now).unwrap();
        let posts_after_a = mock.lock().unwrap().post_count;
        // s_b shares list_shared: must NOT issue a redundant POST!
        let rep_b = cmd_ban_with_clock(&c, "s_b", "203.0.113.42", "30m", "d2", true, &now)
            .unwrap()
            .unwrap();
        assert!(rep_b.ok);
        assert_eq!(mock.lock().unwrap().post_count, posts_after_a);
        cmd_ban_with_clock(&c, "s_c", "203.0.113.42", "10m", "d1a", true, &now).unwrap();

        // At +15m: s_a and s_c expire, but s_b is STILL active on list_shared!
        // -> list_solo revokes IP; list_shared MUST KEEP IP (no premature unban).
        clock.add(900);
        let rep_mid = cmd_reconcile_with_clock(&c, &now).unwrap();
        assert!(rep_mid.ok);
        assert_eq!(
            mock.lock().unwrap().list_ips("list_shared"),
            vec![("203.0.113.42".to_string(), "abuseguard:v1".to_string())]
        );
        assert!(mock.lock().unwrap().list_ips("list_solo").is_empty());

        // At +35m: s_b also expires -> list_shared now revokes IP cleanly.
        clock.add(1200);
        let rep_end = cmd_reconcile_with_clock(&c, &now).unwrap();
        assert!(rep_end.ok);
        assert!(mock.lock().unwrap().list_ips("list_shared").is_empty());
    }

    #[test]
    fn cloudflare_crash_recovery_reconciles_remote_accepted_before_local_ledger_commit() {
        let mock = Arc::new(Mutex::new(MockCfState::new("cf-tok-3")));
        {
            let mut st = mock.lock().unwrap();
            // Case A: Remote ALREADY accepted our POST for 198.51.100.55 before local state saved it,
            // AND remote has an orphan AbuseGuard entry 198.51.100.66 whose local record was lost,
            // plus an admin entry 198.51.100.70 that must remain untouched.
            st.insert_item("list_crash", "198.51.100.55", "abuseguard:v1");
            st.insert_item("list_crash", "198.51.100.66", "abuseguard:v1");
            st.insert_item("list_crash", "198.51.100.70", "admin-manual");
            // Case B: An in-flight async bulk operation was persisted in pending_ops before crash.
            st.ops.insert(
                "op-inflight".to_string(),
                MockOp {
                    polls_until_complete: 1,
                    polls_seen: 0,
                    fail: false,
                    list_id: "list_crash".to_string(),
                    apply_add: vec![("198.51.100.56".to_string(), "abuseguard:v1".to_string())],
                    apply_delete: Vec::new(),
                    applied: false,
                },
            );
        }
        let srv = start_mock_cf(Arc::clone(&mock));
        let dir = TempDir::new("cf-crash");
        let tok = dir.join("cf.token");
        fs::write(&tok, b"cf-tok-3").unwrap();

        let mut c = base_cf_config(&dir, &srv.url, &tok);
        c.cloudflare.sites.insert(
            "s_alpha".to_string(),
            CloudflareSiteCfg {
                list_id: "list_crash".to_string(),
                enabled: true,
            },
        );

        let clock = FixedClock::new(1_700_000_000);
        let now = clock.now_fn();
        let exp = (1_700_000_000 + 600) * 1000;

        // Pre-seed crashed local state: verified prior ledger, active bans for .55 and .56,
        // pending op for .56, no record of orphan .66.
        let crashed_state = EdgeState {
            version: STATE_VERSION,
            verified_scopes: BTreeSet::from(["acct123/list_crash/abuseguard:v1".to_string()]),
            active_bans: vec![
                EdgeBan {
                    site_id: "s_alpha".to_string(),
                    ip: "198.51.100.55".to_string(),
                    reason: "pre-crash".to_string(),
                    created_at_ms: 1_700_000_000_000,
                    expires_at_ms: exp,
                },
                EdgeBan {
                    site_id: "s_alpha".to_string(),
                    ip: "198.51.100.56".to_string(),
                    reason: "in-flight".to_string(),
                    created_at_ms: 1_700_000_000_000,
                    expires_at_ms: exp,
                },
            ],
            pending_ops: vec![PendingOp {
                operation_id: "op-inflight".to_string(),
                list_id: "list_crash".to_string(),
                kind: "add".to_string(),
                ips: vec!["198.51.100.56".to_string()],
                submitted_at_ms: 1_700_000_000_000,
            }],
            synced_lists: BTreeMap::new(),
        };
        save_edge_state(&edge_state_path(&c), &crashed_state).unwrap();

        // Restart & reconcile:
        // 1) Settles op-inflight -> .56 lands remotely without a duplicate POST.
        // 2) Recognizes .55 is already present remotely -> zero duplicate POST.
        // 3) Cleans up orphaned AbuseGuard entry .66.
        // 4) Leaves admin entry .70 untouched.
        let rep = cmd_reconcile_with_clock(&c, &now).unwrap();
        assert!(rep.ok);
        assert_eq!(rep.pending_ops_settled, 1);
        assert_eq!(rep.pending_ops_remaining, 0);
        assert_eq!(rep.lists[0].added, 0);
        assert_eq!(rep.lists[0].deleted, 1);
        assert_eq!(mock.lock().unwrap().post_count, 0);
        assert_eq!(mock.lock().unwrap().delete_count, 1);
        assert_eq!(
            mock.lock().unwrap().list_ips("list_crash"),
            vec![
                ("198.51.100.55".to_string(), "abuseguard:v1".to_string()),
                ("198.51.100.56".to_string(), "abuseguard:v1".to_string()),
                ("198.51.100.70".to_string(), "admin-manual".to_string()),
            ]
        );
    }

    #[test]
    fn cloudflare_allowlist_revocation_corrupt_state_fail_closed_and_security_guards() {
        let mock = Arc::new(Mutex::new(MockCfState::new("cf-tok-sec")));
        {
            let mut st = mock.lock().unwrap();
            // Previously banned IP that is now present in local allowlist (192.0.2.250).
            st.insert_item("list_sec", "192.0.2.250", "abuseguard:v1");
        }
        let srv = start_mock_cf(Arc::clone(&mock));
        let dir = TempDir::new("cf-sec");
        let tok = dir.join("cf.token");
        fs::write(&tok, b"cf-tok-sec").unwrap();

        let mut c = base_cf_config(&dir, &srv.url, &tok);
        c.cloudflare.sites.insert(
            "s_alpha".to_string(),
            CloudflareSiteCfg {
                list_id: "list_sec".to_string(),
                enabled: true,
            },
        );

        let clock = FixedClock::new(1_700_000_000);
        let now = clock.now_fn();

        // Pre-seed an initialized ledger (simulating an IP banned before being added to whitelist).
        save_edge_state(
            &edge_state_path(&c),
            &EdgeState {
                version: STATE_VERSION,
                verified_scopes: BTreeSet::from(["acct123/list_sec/abuseguard:v1".to_string()]),
                ..EdgeState::default()
            },
        )
        .unwrap();

        // 1) Banning allowlisted IP or CIDR fails closed.
        assert!(cmd_ban_with_clock(&c, "s_alpha", "192.0.2.250", "10m", "", true, &now).is_err());
        assert!(cmd_ban_with_clock(&c, "s_alpha", "198.51.100.0/24", "10m", "", true, &now).is_err());

        // 2) Reconcile automatically revokes allowlisted IP if owned by AbuseGuard remotely.
        let rep = cmd_reconcile_with_clock(&c, &now).unwrap();
        assert!(rep.ok);
        assert_eq!(rep.lists[0].deleted, 1);
        assert!(mock.lock().unwrap().list_ips("list_sec").is_empty());

        // 3) Corrupt state file fails closed (never wipes remote bans!).
        mock.lock()
            .unwrap()
            .insert_item("list_sec", "203.0.113.5", "abuseguard:v1");
        fs::write(edge_state_path(&c), b"{not valid json").unwrap();
        assert!(cmd_reconcile_with_clock(&c, &now).is_err());
        assert_eq!(
            mock.lock().unwrap().list_ips("list_sec"),
            vec![("203.0.113.5".to_string(), "abuseguard:v1".to_string())]
        );

        // 4) Non-loopback plain http api_base_url is rejected so tokens never travel in cleartext.
        let mut bad_http = c.clone();
        bad_http.cloudflare.api_base_url = "http://api.cloudflare.com/client/v4".to_string();
        assert!(validate_cloudflare_config(&bad_http).is_err());
        bad_http.cloudflare.api_base_url = "http://localhost.evil.com/client/v4".to_string();
        assert!(validate_cloudflare_config(&bad_http).is_err());

        // 5) Auth failure error string does NOT leak the API token or URL.
        fs::write(
            edge_state_path(&c),
            br#"{"version":1,"verified_scopes":["acct123/list_sec/abuseguard:v1"],"active_bans":[]}"#,
        )
        .unwrap();
        fs::write(&tok, b"wrong-secret-token-xyz").unwrap();
        let rep_auth = cmd_reconcile_with_clock(&c, &now).unwrap();
        assert!(!rep_auth.ok);
        assert_eq!(
            rep_auth.lists[0].error,
            "list items failed: HTTP 403 (cf_code=10000)"
        );
        assert!(!rep_auth.lists[0].error.contains("wrong-secret-token-xyz"));
        assert!(!rep_auth.lists[0].error.contains("127.0.0.1"));
    }

    #[test]
    fn cloudflare_missing_ledger_fails_closed_across_reconcile_ban_and_unban() {
        let mock = Arc::new(Mutex::new(MockCfState::new("cf-tok-miss")));
        {
            let mut st = mock.lock().unwrap();
            // Remote already holds 2 active AbuseGuard-owned bans, e.g. before VPS restore.
            st.insert_item("list_prod", "198.51.100.11", "abuseguard:v1");
            st.insert_item("list_prod", "198.51.100.12", "abuseguard:v1");
        }
        let srv = start_mock_cf(Arc::clone(&mock));
        let dir = TempDir::new("cf-missing-ledger");
        let tok = dir.join("cf.token");
        fs::write(&tok, b"cf-tok-miss").unwrap();

        let mut c = base_cf_config(&dir, &srv.url, &tok);
        c.cloudflare.sites.insert(
            "s_prod".to_string(),
            CloudflareSiteCfg {
                list_id: "list_prod".to_string(),
                enabled: true,
            },
        );

        let clock = FixedClock::new(1_700_000_000);
        let now = clock.now_fn();
        let expected_remote = vec![
            ("198.51.100.11".to_string(), "abuseguard:v1".to_string()),
            ("198.51.100.12".to_string(), "abuseguard:v1".to_string()),
        ];

        // 1) reconcile with missing ledger must fail closed, preserve remote, and NOT create a state file.
        let err_rec = cmd_reconcile_with_clock(&c, &now).unwrap_err();
        assert!(err_rec.contains("missing/unverified"), "err={}", err_rec);
        assert!(!Path::new(&edge_state_path(&c)).exists());
        assert_eq!(mock.lock().unwrap().list_ips("list_prod"), expected_remote);

        // 2) ban (sync_now=true) must NOT write an incomplete ledger or delete remote items.
        let err_ban = cmd_ban_with_clock(&c, "s_prod", "198.51.100.33", "10m", "d1a", true, &now)
            .unwrap_err();
        assert!(err_ban.contains("missing/unverified"), "err={}", err_ban);
        assert!(!Path::new(&edge_state_path(&c)).exists());
        assert_eq!(mock.lock().unwrap().list_ips("list_prod"), expected_remote);

        // 3) unban (both sync and --no-sync) must fail closed without creating an empty ledger.
        assert!(cmd_unban_with_clock(&c, "s_prod", "198.51.100.11", true, &now).is_err());
        assert!(cmd_unban_with_clock(&c, "s_prod", "198.51.100.11", false, &now).is_err());
        assert!(!Path::new(&edge_state_path(&c)).exists());
        assert_eq!(mock.lock().unwrap().list_ips("list_prod"), expected_remote);

        // 4) ban --no-sync leaves verified_scopes empty, so a subsequent reconcile STILL fails closed
        //    and NEVER deletes the 2 remote entries.
        assert!(cmd_ban_with_clock(&c, "s_prod", "198.51.100.33", "10m", "d1a", false, &now)
            .unwrap()
            .is_none());
        let (st_unverified, present) = load_edge_state(&edge_state_path(&c)).unwrap();
        assert!(present && st_unverified.verified_scopes.is_empty());
        let err_rec2 = cmd_reconcile_with_clock(&c, &now).unwrap_err();
        assert!(err_rec2.contains("missing/unverified"), "err={}", err_rec2);
        assert_eq!(mock.lock().unwrap().list_ips("list_prod"), expected_remote);
        assert_eq!(mock.lock().unwrap().delete_count, 0);
    }

    #[test]
    fn cloudflare_full_list_deletes_expired_and_allowlisted_before_adding_new() {
        let mock = Arc::new(Mutex::new(MockCfState::new("cf-tok-cap")));
        mock.lock().unwrap().max_list_items = Some(1);
        let srv = start_mock_cf(Arc::clone(&mock));
        let dir = TempDir::new("cf-quota");
        let tok = dir.join("cf.token");
        fs::write(&tok, b"cf-tok-cap").unwrap();

        let mut c = base_cf_config(&dir, &srv.url, &tok);
        c.cloudflare.sites.insert(
            "s_alpha".to_string(),
            CloudflareSiteCfg {
                list_id: "list_cap1".to_string(),
                enabled: true,
            },
        );

        let clock = FixedClock::new(1_700_000_000);
        let now = clock.now_fn();

        // Fill capacity=1 list with A.
        let r1 = cmd_ban_with_clock(&c, "s_alpha", "198.51.100.1", "10m", "d1a", true, &now)
            .unwrap()
            .unwrap();
        assert!(r1.ok && r1.lists[0].added == 1);

        // Case A: A expires while B is queued -> single reconcile must delete A FIRST, then add B.
        clock.add(700);
        cmd_ban_with_clock(&c, "s_alpha", "198.51.100.2", "10m", "d1a", false, &now).unwrap();
        let r2 = cmd_reconcile_with_clock(&c, &now).unwrap();
        assert!(r2.ok, "r2={:?}", r2);
        assert_eq!(r2.lists[0].deleted, 1);
        assert_eq!(r2.lists[0].added, 1);
        assert_eq!(
            mock.lock().unwrap().list_ips("list_cap1"),
            vec![("198.51.100.2".to_string(), "abuseguard:v1".to_string())]
        );

        // Case B: B is newly allowlisted while C is queued -> single reconcile must revoke B FIRST, then add C.
        fs::write(&c.allowlist_file, b"192.0.2.250\n198.51.100.2\n").unwrap();
        cmd_ban_with_clock(&c, "s_alpha", "198.51.100.3", "10m", "d1a", false, &now).unwrap();
        let r3 = cmd_reconcile_with_clock(&c, &now).unwrap();
        assert!(r3.ok, "r3={:?}", r3);
        assert_eq!(r3.allowlisted_skipped, 1);
        assert_eq!(r3.lists[0].deleted, 1);
        assert_eq!(r3.lists[0].added, 1);
        assert_eq!(
            mock.lock().unwrap().list_ips("list_cap1"),
            vec![("198.51.100.3".to_string(), "abuseguard:v1".to_string())]
        );

        // Case C: Even if adding 2 new IPs exceeds capacity=1, expired C is STILL deleted first.
        clock.add(700);
        cmd_ban_with_clock(&c, "s_alpha", "198.51.100.4", "10m", "d1a", false, &now).unwrap();
        cmd_ban_with_clock(&c, "s_alpha", "198.51.100.5", "10m", "d1a", false, &now).unwrap();
        let r4 = cmd_reconcile_with_clock(&c, &now).unwrap();
        assert!(!r4.ok);
        assert_eq!(r4.lists[0].deleted, 1);
        assert_eq!(r4.lists[0].added, 0);
        assert!(r4.lists[0].error.contains("cf_code=10018"));
        assert!(mock.lock().unwrap().list_ips("list_cap1").is_empty());
    }

    #[test]
    fn cloudflare_separate_lists_isolate_site_a_ban_from_site_b() {
        let mock = Arc::new(Mutex::new(MockCfState::new("cf-tok-per-site")));
        let srv = start_mock_cf(Arc::clone(&mock));
        let dir = TempDir::new("cf-per-site");
        let tok = dir.join("cf.token");
        fs::write(&tok, b"cf-tok-per-site").unwrap();

        let mut c = base_cf_config(&dir, &srv.url, &tok);
        c.cloudflare.sites.insert(
            "s_alpha".to_string(),
            CloudflareSiteCfg {
                list_id: "list_alpha".to_string(),
                enabled: true,
            },
        );
        c.cloudflare.sites.insert(
            "s_beta".to_string(),
            CloudflareSiteCfg {
                list_id: "list_beta".to_string(),
                enabled: true,
            },
        );

        let clock = FixedClock::new(1_700_000_000);
        let now = clock.now_fn();

        let rep = cmd_ban_with_clock(&c, "s_alpha", "203.0.113.88", "15m", "d1a", true, &now)
            .unwrap()
            .unwrap();
        assert!(rep.ok);
        assert_eq!(
            mock.lock().unwrap().list_ips("list_alpha"),
            vec![("203.0.113.88".to_string(), "abuseguard:v1".to_string())]
        );
        // Separate list for site B stays untouched -> same IP still has access to site B.
        assert!(mock.lock().unwrap().list_ips("list_beta").is_empty());
    }

    #[test]
    fn cloudflare_slow_list_before_fast_list_and_concurrent_ban_no_sync_not_blocked() {
        let (tx_entered, rx_entered) = std::sync::mpsc::channel::<()>();
        let (tx_hold, rx_hold) = std::sync::mpsc::channel::<()>();
        let tx_entered_shared = Arc::new(Mutex::new(Some(tx_entered)));
        let rx_hold_shared = Arc::new(Mutex::new(Some(rx_hold)));
        let mock = Arc::new(Mutex::new(MockCfState::new("cf-tok-iso")));
        {
            let mut st = mock.lock().unwrap();
            // Cloudflare commonly returns individual IPv6 entries with /128 suffix.
            st.insert_item("list_b_fast", "2001:db8::1/128", "abuseguard:v1");
        }
        let mock_ref = Arc::clone(&mock);
        let srv = start_server(move |req| {
            if req.url.contains("/list_a_slow/") {
                if let Some(tx) = tx_entered_shared.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                let mut r = HttpResp::ok();
                if let Some(rx) = rx_hold_shared.lock().unwrap().take() {
                    r.wait = Some(rx);
                }
                return r;
            }
            let mut st = mock_ref.lock().unwrap();
            let (path, _) = req.url.split_once('?').unwrap_or((&req.url, ""));
            if let Some(op_id) = path.strip_prefix("/accounts/acct123/rules/lists/bulk_operations/")
            {
                let op = st.ops.get_mut(op_id).unwrap();
                let list_id = op.list_id.clone();
                let to_del = op.apply_delete.clone();
                let to_add = op.apply_add.clone();
                op.applied = true;
                for (ip, comment) in to_add {
                    st.insert_item(&list_id, &ip, &comment);
                }
                if let Some(items) = st.lists.get_mut(&list_id) {
                    items.retain(|i| !to_del.contains(&i.id));
                }
                return HttpResp::body(&format!(
                    r#"{{"success":true,"result":{{"id":"{}","status":"completed"}}}}"#,
                    op_id
                ));
            }
            if path == "/accounts/acct123/rules/lists/list_b_fast/items" {
                match req.method.as_str() {
                    "GET" => {
                        let items: Vec<serde_json::Value> = st
                            .lists
                            .get("list_b_fast")
                            .cloned()
                            .unwrap_or_default()
                            .into_iter()
                            .map(|i| {
                                serde_json::json!({
                                    "id": i.id,
                                    "ip": i.ip,
                                    "comment": i.comment
                                })
                            })
                            .collect();
                        return HttpResp::body(&format!(
                            r#"{{"success":true,"result":{},"result_info":{{"per_page":500}}}}"#,
                            serde_json::to_string(&items).unwrap()
                        ));
                    }
                    "POST" => {
                        let parsed: Vec<serde_json::Value> =
                            serde_json::from_str(&req.body).unwrap();
                        let adds: Vec<(String, String)> = parsed
                            .iter()
                            .map(|v| {
                                (
                                    v["ip"].as_str().unwrap().to_string(),
                                    v["comment"].as_str().unwrap_or("").to_string(),
                                )
                            })
                            .collect();
                        let op_id = format!("op-{}", st.next_op);
                        st.next_op += 1;
                        st.ops.insert(
                            op_id.clone(),
                            MockOp {
                                polls_until_complete: 0,
                                polls_seen: 0,
                                fail: false,
                                list_id: "list_b_fast".to_string(),
                                apply_add: adds,
                                apply_delete: Vec::new(),
                                applied: false,
                            },
                        );
                        return HttpResp::body(&format!(
                            r#"{{"success":true,"result":{{"operation_id":"{}"}}}}"#,
                            op_id
                        ));
                    }
                    "DELETE" => {
                        let parsed: serde_json::Value = serde_json::from_str(&req.body).unwrap();
                        let ids: Vec<String> = parsed["items"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|v| v["id"].as_str().unwrap().to_string())
                            .collect();
                        let op_id = format!("op-{}", st.next_op);
                        st.next_op += 1;
                        st.ops.insert(
                            op_id.clone(),
                            MockOp {
                                polls_until_complete: 0,
                                polls_seen: 0,
                                fail: false,
                                list_id: "list_b_fast".to_string(),
                                apply_add: Vec::new(),
                                apply_delete: ids,
                                applied: false,
                            },
                        );
                        return HttpResp::body(&format!(
                            r#"{{"success":true,"result":{{"operation_id":"{}"}}}}"#,
                            op_id
                        ));
                    }
                    _ => {}
                }
            }
            HttpResp::status(404)
        });

        let dir = TempDir::new("cf-iso");
        let tok = dir.join("cf.token");
        fs::write(&tok, b"cf-tok-iso").unwrap();
        let mut c = base_cf_config(&dir, &srv.url, &tok);
        c.cloudflare.request_timeout_secs = 2;
        // list_a_slow sorts BEFORE list_b_fast, so slow list runs FIRST.
        c.cloudflare.sites.insert(
            "s_slow".to_string(),
            CloudflareSiteCfg {
                list_id: "list_a_slow".to_string(),
                enabled: true,
            },
        );
        c.cloudflare.sites.insert(
            "s_fast".to_string(),
            CloudflareSiteCfg {
                list_id: "list_b_fast".to_string(),
                enabled: true,
            },
        );

        let clock = FixedClock::new(1_700_000_000);
        let now = clock.now_fn();

        // Pre-seed verified state for both scopes with IPv6 + a brand-new IPv4 to POST to list_b_fast.
        save_edge_state(
            &edge_state_path(&c),
            &EdgeState {
                version: STATE_VERSION,
                verified_scopes: BTreeSet::from([
                    "acct123/list_a_slow/abuseguard:v1".to_string(),
                    "acct123/list_b_fast/abuseguard:v1".to_string(),
                ]),
                ..EdgeState::default()
            },
        )
        .unwrap();
        cmd_ban_with_clock(&c, "s_fast", "2001:0db8::0001", "5m", "v6", false, &now).unwrap();
        cmd_ban_with_clock(&c, "s_fast", "198.51.100.40", "5m", "v4", false, &now).unwrap();

        // Spawn reconcile on a background thread; while it is blocked waiting on list_a_slow (2s timeout),
        // run ban --no-sync concurrently and prove it completes immediately without waiting for network!
        let c_bg = c.clone();
        let now_bg = clock.now_fn();
        let bg = std::thread::spawn(move || cmd_reconcile_with_clock(&c_bg, &now_bg));

        rx_entered
            .recv_timeout(Duration::from_secs(2))
            .expect("reconcile must enter list_a_slow");
        let t0 = Instant::now();
        cmd_ban_with_clock(&c, "s_fast", "198.51.100.41", "5m", "concurrent", false, &now)
            .unwrap();
        let enqueue_elapsed = t0.elapsed();
        assert!(
            enqueue_elapsed < Duration::from_millis(500),
            "ban --no-sync was blocked by slow reconcile ({:?})",
            enqueue_elapsed
        );

        let rep = bg.join().unwrap().unwrap();
        drop(tx_hold);
        assert!(!rep.ok);
        let by_id: BTreeMap<String, ListSyncSummary> =
            rep.lists.into_iter().map(|l| (l.list_id.clone(), l)).collect();
        assert_eq!(by_id["list_a_slow"].status, "error");
        assert!(by_id["list_a_slow"].error.contains("transport error"));
        // list_b_fast ran AFTER list_a_slow timed out and executed a real POST add!
        assert_eq!(by_id["list_b_fast"].status, "ok");
        assert_eq!(by_id["list_b_fast"].added, 1);

        // Concurrent ban (198.51.100.41) survived reconcile's state saves and delivers cleanly on next reconcile.
        c.cloudflare.sites.get_mut("s_slow").unwrap().enabled = false;
        let rep2 = cmd_reconcile_with_clock(&c, &now).unwrap();
        assert!(rep2.ok);
        assert_eq!(rep2.lists[0].added, 1);
        let ips = mock.lock().unwrap().list_ips("list_b_fast");
        assert!(ips.iter().any(|(ip, _)| ip == "198.51.100.40"));
        assert!(ips.iter().any(|(ip, _)| ip == "198.51.100.41"));
        assert!(ips.iter().any(|(ip, _)| ip == "2001:db8::1/128"));

        // After 5m expiry, all 3 entries (including IPv6 /128) are revoked cleanly.
        clock.add(400);
        let rep3 = cmd_reconcile_with_clock(&c, &now).unwrap();
        assert!(rep3.ok);
        assert_eq!(rep3.lists[0].deleted, 3);
        assert!(mock.lock().unwrap().list_ips("list_b_fast").is_empty());
    }

    #[test]
    fn cloudflare_attaching_new_list_with_existing_entries_fails_closed_per_scope() {
        let mock = Arc::new(Mutex::new(MockCfState::new("cf-tok-scope")));
        {
            let mut st = mock.lock().unwrap();
            // list_a starts empty; list_b ALREADY has 2 AbuseGuard-owned bans from another setup.
            st.insert_item("list_b", "198.51.100.81", "abuseguard:v1");
            st.insert_item("list_b", "198.51.100.82", "abuseguard:v1");
        }
        let srv = start_mock_cf(Arc::clone(&mock));
        let dir = TempDir::new("cf-scope");
        let tok = dir.join("cf.token");
        fs::write(&tok, b"cf-tok-scope").unwrap();

        let mut c = base_cf_config(&dir, &srv.url, &tok);
        c.cloudflare.sites.insert(
            "s_a".to_string(),
            CloudflareSiteCfg {
                list_id: "list_a".to_string(),
                enabled: true,
            },
        );

        let clock = FixedClock::new(1_700_000_000);
        let now = clock.now_fn();

        // 1) Initialize and ban on empty list_a -> only list_a scope is verified.
        let r1 = cmd_ban_with_clock(&c, "s_a", "198.51.100.10", "10m", "d1a", true, &now)
            .unwrap()
            .unwrap();
        assert!(r1.ok && r1.lists[0].added == 1);
        let (st1, _) = load_edge_state(&edge_state_path(&c)).unwrap();
        assert!(st1.verified_scopes.contains("acct123/list_a/abuseguard:v1"));
        assert!(!st1.verified_scopes.contains("acct123/list_b/abuseguard:v1"));

        // 2) Now attach existing list_b (which already holds 2 same-tag entries) to the SAME state_dir.
        c.cloudflare.sites.insert(
            "s_b".to_string(),
            CloudflareSiteCfg {
                list_id: "list_b".to_string(),
                enabled: true,
            },
        );
        let expected_b = vec![
            ("198.51.100.81".to_string(), "abuseguard:v1".to_string()),
            ("198.51.100.82".to_string(), "abuseguard:v1".to_string()),
        ];

        // reconcile must preserve list_b's 2 entries, mark list_b error, and NOT verify list_b,
        // while keeping already-verified list_a healthy.
        let r2 = cmd_reconcile_with_clock(&c, &now).unwrap();
        assert!(!r2.ok);
        let by: BTreeMap<String, ListSyncSummary> =
            r2.lists.into_iter().map(|l| (l.list_id.clone(), l)).collect();
        assert_eq!(by["list_a"].status, "ok");
        assert_eq!(by["list_b"].status, "error");
        assert!(by["list_b"].error.contains("missing/unverified for scope"));
        assert_eq!(mock.lock().unwrap().list_ips("list_b"), expected_b);

        // ban and unban against unverified list_b must also fail closed without deleting list_b.
        assert!(cmd_ban_with_clock(&c, "s_b", "198.51.100.83", "10m", "d1a", true, &now).is_err());
        assert!(cmd_unban_with_clock(&c, "s_b", "198.51.100.81", true, &now).is_err());
        assert_eq!(mock.lock().unwrap().list_ips("list_b"), expected_b);
        assert_eq!(mock.lock().unwrap().delete_count, 0);

        // 3) Changing owner_tag on already-verified list_a also requires scope verification.
        mock.lock()
            .unwrap()
            .insert_item("list_a", "198.51.100.90", "abuseguard:v2");
        let mut c_tag2 = c.clone();
        c_tag2.cloudflare.sites.remove("s_b");
        c_tag2.cloudflare.owner_tag = "abuseguard:v2".to_string();
        let r3 = cmd_reconcile_with_clock(&c_tag2, &now).unwrap();
        assert!(!r3.ok);
        assert!(r3.lists[0].error.contains("acct123/list_a/abuseguard:v2"));
        assert!(mock
            .lock()
            .unwrap()
            .list_ips("list_a")
            .iter()
            .any(|(ip, tag)| ip == "198.51.100.90" && tag == "abuseguard:v2"));
    }

    #[test]
    fn cloudflare_queued_sync_ban_reloads_allowlist_after_acquiring_sync_lock() {
        let mock = Arc::new(Mutex::new(MockCfState::new("cf-tok-qwl")));
        let srv = start_mock_cf(Arc::clone(&mock));
        let dir = TempDir::new("cf-queued-wl");
        let tok = dir.join("cf.token");
        fs::write(&tok, b"cf-tok-qwl").unwrap();

        let mut c = base_cf_config(&dir, &srv.url, &tok);
        c.cloudflare.sites.insert(
            "s_a".to_string(),
            CloudflareSiteCfg {
                list_id: "list_a".to_string(),
                enabled: true,
            },
        );

        let clock = FixedClock::new(1_700_000_000);
        let now = clock.now_fn();

        // Initialize empty list_a first.
        assert!(cmd_reconcile_with_clock(&c, &now).unwrap().ok);
        assert_eq!(mock.lock().unwrap().post_count, 0);

        // Hold .cloudflare-sync.lock (simulating an active sync) while a synchronous ban queues behind it.
        let held_lock = acquire_file_lock(&edge_sync_lock_path(&c)).unwrap();
        let c_bg = c.clone();
        let now_bg = clock.now_fn();
        let bg = std::thread::spawn(move || {
            cmd_ban_with_clock(&c_bg, "s_a", "198.51.100.91", "10m", "d1a", true, &now_bg)
        });

        // Give the queued ban thread time to reach the sync lock, then whitelist the IP before releasing.
        std::thread::sleep(Duration::from_millis(100));
        fs::write(&c.allowlist_file, b"192.0.2.250\n198.51.100.91\n").unwrap();
        drop(held_lock);

        let res = bg.join().unwrap();
        let err = res.unwrap_err();
        assert!(err.contains("in allowlist"), "err={}", err);
        assert_eq!(mock.lock().unwrap().post_count, 0);
        assert!(mock.lock().unwrap().list_ips("list_a").is_empty());
        let (st, _) = load_edge_state(&edge_state_path(&c)).unwrap();
        assert!(st.active_bans.is_empty());
    }

    #[test]
    fn cloudflare_incomplete_ledger_missing_active_bans_fails_closed_with_working_api() {
        let mock = Arc::new(Mutex::new(MockCfState::new("cf-tok-inc")));
        {
            let mut st = mock.lock().unwrap();
            st.insert_item("list_inc", "198.51.100.61", "abuseguard:v1");
            st.insert_item("list_inc", "198.51.100.62", "abuseguard:v1");
        }
        let srv = start_mock_cf(Arc::clone(&mock));
        let dir = TempDir::new("cf-incomplete-ledger");
        let tok = dir.join("cf.token");
        fs::write(&tok, b"cf-tok-inc").unwrap();

        let mut c = base_cf_config(&dir, &srv.url, &tok);
        c.cloudflare.sites.insert(
            "s_inc".to_string(),
            CloudflareSiteCfg {
                list_id: "list_inc".to_string(),
                enabled: true,
            },
        );
        let clock = FixedClock::new(1_700_000_000);
        let now = clock.now_fn();

        // Incomplete ledger has verified_scopes but omits active_bans.
        fs::write(
            edge_state_path(&c),
            br#"{"version":1,"verified_scopes":["acct123/list_inc/abuseguard:v1"]}"#,
        )
        .unwrap();

        let err_rec = cmd_reconcile_with_clock(&c, &now).unwrap_err();
        assert!(err_rec.contains("active_bans"), "err={}", err_rec);
        let err_ban_sync = cmd_ban_with_clock(&c, "s_inc", "198.51.100.63", "10m", "d1a", true, &now)
            .unwrap_err();
        assert!(err_ban_sync.contains("active_bans"), "err={}", err_ban_sync);
        let err_ban_nosync =
            cmd_ban_with_clock(&c, "s_inc", "198.51.100.63", "10m", "d1a", false, &now)
                .unwrap_err();
        assert!(err_ban_nosync.contains("active_bans"), "err={}", err_ban_nosync);
        let err_unban_sync =
            cmd_unban_with_clock(&c, "s_inc", "198.51.100.61", true, &now).unwrap_err();
        assert!(err_unban_sync.contains("active_bans"), "err={}", err_unban_sync);
        let err_unban_nosync =
            cmd_unban_with_clock(&c, "s_inc", "198.51.100.61", false, &now).unwrap_err();
        assert!(err_unban_nosync.contains("active_bans"), "err={}", err_unban_nosync);

        // Remote API was healthy the whole time, yet zero deletes/posts occurred.
        assert_eq!(mock.lock().unwrap().delete_count, 0);
        assert_eq!(mock.lock().unwrap().post_count, 0);
        assert_eq!(mock.lock().unwrap().list_ips("list_inc").len(), 2);

        // An explicit empty active_bans array is valid and parses cleanly.
        fs::write(
            edge_state_path(&c),
            br#"{"version":1,"verified_scopes":["acct123/list_inc/abuseguard:v1"],"active_bans":[]}"#,
        )
        .unwrap();
        let (parsed, present) = load_edge_state(&edge_state_path(&c)).unwrap();
        assert!(present && parsed.active_bans.is_empty());
    }

    #[test]
    fn cloudflare_detached_list_invalidates_verification_before_reattach_handoff() {
        let mock = Arc::new(Mutex::new(MockCfState::new("cf-tok-handoff")));
        let srv = start_mock_cf(Arc::clone(&mock));
        let dir = TempDir::new("cf-handoff");
        let tok = dir.join("cf.token");
        fs::write(&tok, b"cf-tok-handoff").unwrap();

        let mut c = base_cf_config(&dir, &srv.url, &tok);
        c.cloudflare.sites.insert(
            "s_a".to_string(),
            CloudflareSiteCfg {
                list_id: "list_a".to_string(),
                enabled: true,
            },
        );
        c.cloudflare.sites.insert(
            "s_b".to_string(),
            CloudflareSiteCfg {
                list_id: "list_b".to_string(),
                enabled: true,
            },
        );
        let clock = FixedClock::new(1_700_000_000);
        let now = clock.now_fn();

        // 1) Verify both list_a and list_b while both are enabled.
        assert!(cmd_reconcile_with_clock(&c, &now).unwrap().ok);
        let (st1, _) = load_edge_state(&edge_state_path(&c)).unwrap();
        assert!(st1.verified_scopes.contains("acct123/list_a/abuseguard:v1"));
        assert!(st1.verified_scopes.contains("acct123/list_b/abuseguard:v1"));

        // 2) Detach s_b from config and reconcile -> list_b verification is invalidated.
        c.cloudflare.sites.remove("s_b");
        assert!(cmd_reconcile_with_clock(&c, &now).unwrap().ok);
        let (st2, _) = load_edge_state(&edge_state_path(&c)).unwrap();
        assert!(st2.verified_scopes.contains("acct123/list_a/abuseguard:v1"));
        assert!(!st2.verified_scopes.contains("acct123/list_b/abuseguard:v1"));

        // 3) Another instance manages list_b using the same owner_tag and adds 2 active bans.
        {
            let mut st = mock.lock().unwrap();
            st.insert_item("list_b", "198.51.100.71", "abuseguard:v1");
            st.insert_item("list_b", "198.51.100.72", "abuseguard:v1");
        }

        // 4) Re-attach s_b -> reconcile/ban/unban MUST fail closed on list_b and preserve entries.
        c.cloudflare.sites.insert(
            "s_b".to_string(),
            CloudflareSiteCfg {
                list_id: "list_b".to_string(),
                enabled: true,
            },
        );
        let rep = cmd_reconcile_with_clock(&c, &now).unwrap();
        assert!(!rep.ok);
        let sum_a = rep.lists.iter().find(|l| l.list_id == "list_a").unwrap();
        let sum_b = rep.lists.iter().find(|l| l.list_id == "list_b").unwrap();
        assert_eq!(sum_a.status, "ok");
        assert_eq!(sum_b.status, "error");
        assert!(sum_b.error.contains("missing/unverified"), "err={}", sum_b.error);
        assert_eq!(mock.lock().unwrap().delete_count, 0);
        assert_eq!(mock.lock().unwrap().list_ips("list_b").len(), 2);

        let err_ban =
            cmd_ban_with_clock(&c, "s_b", "198.51.100.73", "10m", "d1a", true, &now).unwrap_err();
        assert!(err_ban.contains("missing/unverified"), "err={}", err_ban);
        let err_unban =
            cmd_unban_with_clock(&c, "s_b", "198.51.100.71", true, &now).unwrap_err();
        assert!(err_unban.contains("unverified"), "err={}", err_unban);
        assert_eq!(mock.lock().unwrap().delete_count, 0);
        assert_eq!(mock.lock().unwrap().list_ips("list_b").len(), 2);
    }

    #[test]
    fn cloudflare_unban_no_sync_cancels_queued_ban_before_first_reconcile_without_verifying_scope() {
        let mock = Arc::new(Mutex::new(MockCfState::new("cf-tok-qcancel")));
        let srv = start_mock_cf(Arc::clone(&mock));
        let dir = TempDir::new("cf-qcancel");
        let tok = dir.join("cf.token");
        fs::write(&tok, b"cf-tok-qcancel").unwrap();

        let mut c = base_cf_config(&dir, &srv.url, &tok);
        c.cloudflare.sites.insert(
            "s_new".to_string(),
            CloudflareSiteCfg {
                list_id: "list_new".to_string(),
                enabled: true,
            },
        );
        let clock = FixedClock::new(1_700_000_000);
        let now = clock.now_fn();

        // 1) Queue local ban before first reconcile -> scope remains unverified.
        assert!(cmd_ban_with_clock(&c, "s_new", "198.51.100.81", "1h", "d1a", false, &now)
            .unwrap()
            .is_none());
        // Unbanning a different IP not in local active_bans still fails closed.
        let err_other =
            cmd_unban_with_clock(&c, "s_new", "198.51.100.82", false, &now).unwrap_err();
        assert!(err_other.contains("missing or unverified"), "err={}", err_other);

        // 2) Cancel the locally queued ban with --no-sync -> succeeds while keeping scope unverified.
        assert!(cmd_unban_with_clock(&c, "s_new", "198.51.100.81", false, &now)
            .unwrap()
            .is_none());
        let (st_mid, present) = load_edge_state(&edge_state_path(&c)).unwrap();
        assert!(present);
        assert!(st_mid.active_bans.is_empty());
        assert!(st_mid.verified_scopes.is_empty());

        // 3) First reconcile on empty remote list -> POST=0 and DELETE=0.
        let rep = cmd_reconcile_with_clock(&c, &now).unwrap();
        assert!(rep.ok);
        assert_eq!(mock.lock().unwrap().post_count, 0);
        assert_eq!(mock.lock().unwrap().delete_count, 0);
        assert!(mock.lock().unwrap().list_ips("list_new").is_empty());

        // 4) If remote already holds an owned ban, cancelling a queued local ban STILL keeps
        //    the scope unverified so the first reconcile fails closed without deleting remote.
        {
            let mut st = mock.lock().unwrap();
            st.insert_item("list_pop", "198.51.100.85", "abuseguard:v1");
        }
        let dir2 = TempDir::new("cf-qcancel-pop");
        let mut c2 = base_cf_config(&dir2, &srv.url, &tok);
        c2.cloudflare.sites.insert(
            "s_pop".to_string(),
            CloudflareSiteCfg {
                list_id: "list_pop".to_string(),
                enabled: true,
            },
        );
        assert!(cmd_ban_with_clock(&c2, "s_pop", "198.51.100.86", "1h", "d1a", false, &now)
            .unwrap()
            .is_none());
        assert!(cmd_unban_with_clock(&c2, "s_pop", "198.51.100.86", false, &now)
            .unwrap()
            .is_none());
        let (st_pop, _) = load_edge_state(&edge_state_path(&c2)).unwrap();
        assert!(st_pop.verified_scopes.is_empty());
        let err_rec = cmd_reconcile_with_clock(&c2, &now).unwrap_err();
        assert!(err_rec.contains("missing/unverified"), "err={}", err_rec);
        assert_eq!(mock.lock().unwrap().delete_count, 0);
        assert_eq!(mock.lock().unwrap().list_ips("list_pop").len(), 1);
    }

    #[test]
    fn cloudflare_sole_list_detach_clears_verified_scope_locally_without_touching_remote() {
        let mock = Arc::new(Mutex::new(MockCfState::new("cf-tok-sole")));
        let srv = start_mock_cf(Arc::clone(&mock));
        let dir = TempDir::new("cf-sole-detach");
        let tok = dir.join("cf.token");
        fs::write(&tok, b"cf-tok-sole").unwrap();

        let mut c = base_cf_config(&dir, &srv.url, &tok);
        c.cloudflare.sites.insert(
            "s_only".to_string(),
            CloudflareSiteCfg {
                list_id: "list_only".to_string(),
                enabled: true,
            },
        );
        let clock = FixedClock::new(1_700_000_000);
        let now = clock.now_fn();

        // 1) Initialize sole list and push one active ban.
        assert!(cmd_reconcile_with_clock(&c, &now).unwrap().ok);
        assert!(cmd_ban_with_clock(&c, "s_only", "198.51.100.95", "1h", "d1a", true, &now)
            .unwrap()
            .unwrap()
            .ok);
        assert_eq!(
            build_status_report(&c, &now).unwrap().verified_scopes,
            vec!["acct123/list_only/abuseguard:v1".to_string()]
        );

        // 2) Disable the sole enabled site and reconcile -> clears verified_scopes locally
        //    with ZERO remote HTTP requests and ZERO remote mutations.
        c.cloudflare.sites.get_mut("s_only").unwrap().enabled = false;
        let reqs_before = mock.lock().unwrap().request_count;
        let rep_detach = cmd_reconcile_with_clock(&c, &now).unwrap();
        assert!(rep_detach.ok && rep_detach.lists.is_empty());
        assert_eq!(mock.lock().unwrap().request_count, reqs_before);
        assert_eq!(mock.lock().unwrap().delete_count, 0);
        assert_eq!(mock.lock().unwrap().list_ips("list_only").len(), 1);
        assert!(build_status_report(&c, &now).unwrap().verified_scopes.is_empty());

        // Idempotent when site is removed completely too (still zero HTTP calls).
        c.cloudflare.sites.clear();
        assert!(cmd_reconcile_with_clock(&c, &now).unwrap().ok);
        assert_eq!(mock.lock().unwrap().request_count, reqs_before);

        // 3) Another instance takes over list_only under same owner_tag and adds another ban.
        mock.lock()
            .unwrap()
            .insert_item("list_only", "198.51.100.96", "abuseguard:v1");

        // 4) Re-attaching s_only MUST fail closed across reconcile/ban/unban (DELETE=0).
        c.cloudflare.sites.insert(
            "s_only".to_string(),
            CloudflareSiteCfg {
                list_id: "list_only".to_string(),
                enabled: true,
            },
        );
        let err_rec = cmd_reconcile_with_clock(&c, &now).unwrap_err();
        assert!(err_rec.contains("missing/unverified"), "err={}", err_rec);
        let err_ban =
            cmd_ban_with_clock(&c, "s_only", "198.51.100.97", "10m", "d1a", true, &now)
                .unwrap_err();
        assert!(err_ban.contains("missing/unverified"), "err={}", err_ban);
        let err_unban =
            cmd_unban_with_clock(&c, "s_only", "198.51.100.96", true, &now).unwrap_err();
        assert!(err_unban.contains("missing or unverified"), "err={}", err_unban);
        assert_eq!(mock.lock().unwrap().delete_count, 0);
        assert_eq!(mock.lock().unwrap().list_ips("list_only").len(), 2);
    }

    #[test]
    fn cloudflare_failed_cutover_a_to_b_preserves_a_verification_for_rollback_and_expiry() {
        let mock = Arc::new(Mutex::new(MockCfState::new("cf-tok-rollback")));
        mock.lock()
            .unwrap()
            .insert_item("list_b", "198.51.100.42", "abuseguard:v1");
        let srv = start_mock_cf(Arc::clone(&mock));
        let dir = TempDir::new("cf-cutover-rollback");
        let tok = dir.join("cf.token");
        fs::write(&tok, b"cf-tok-rollback").unwrap();

        let mut c = base_cf_config(&dir, &srv.url, &tok);
        c.cloudflare.sites.insert(
            "s_a".to_string(),
            CloudflareSiteCfg {
                list_id: "list_a".to_string(),
                enabled: true,
            },
        );
        let clock = FixedClock::new(1_700_000_000);
        let now = clock.now_fn();

        // 1) Verify list_a and create an active 10m ban on list_a.
        assert!(cmd_reconcile_with_clock(&c, &now).unwrap().ok);
        assert!(cmd_ban_with_clock(&c, "s_a", "198.51.100.41", "10m", "d1a", true, &now)
            .unwrap()
            .unwrap()
            .ok);
        assert_eq!(
            mock.lock().unwrap().list_ips("list_a"),
            vec![("198.51.100.41".to_string(), "abuseguard:v1".to_string())]
        );

        // 2) Switch config from list_a to populated list_b -> verification of list_b fails,
        //    and list_a MUST remain verified so rolling back recovers cleanly.
        let mut c_b = c.clone();
        c_b.cloudflare.sites.clear();
        c_b.cloudflare.sites.insert(
            "s_b".to_string(),
            CloudflareSiteCfg {
                list_id: "list_b".to_string(),
                enabled: true,
            },
        );
        let rep_b = cmd_reconcile_with_clock(&c_b, &now).unwrap();
        assert!(!rep_b.ok);
        assert_eq!(rep_b.lists[0].status, "error");
        assert!(rep_b.lists[0].error.contains("missing/unverified"));
        assert_eq!(mock.lock().unwrap().delete_count, 0);
        assert_eq!(mock.lock().unwrap().list_ips("list_b").len(), 1);
        let (st_after_fail, _) = load_edge_state(&edge_state_path(&c)).unwrap();
        assert!(st_after_fail
            .verified_scopes
            .contains("acct123/list_a/abuseguard:v1"));
        assert!(!st_after_fail
            .verified_scopes
            .contains("acct123/list_b/abuseguard:v1"));

        // 3) Roll back config to list_a and advance clock past 10m TTL -> expiry unban succeeds.
        clock.add(660);
        let rep_rb = cmd_reconcile_with_clock(&c, &now).unwrap();
        assert!(rep_rb.ok);
        assert_eq!(rep_rb.pruned_expired, 1);
        assert_eq!(rep_rb.lists[0].deleted, 1);
        assert!(mock.lock().unwrap().list_ips("list_a").is_empty());
        assert_eq!(mock.lock().unwrap().list_ips("list_b").len(), 1);
    }

    #[test]
    fn cloudflare_missing_result_array_fails_initial_verification_without_marking_verified() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let phase = Arc::new(AtomicUsize::new(0));
        let deletes = Arc::new(AtomicUsize::new(0));
        let phase_c = Arc::clone(&phase);
        let deletes_c = Arc::clone(&deletes);
        let srv = start_server(move |req| {
            if req.method == "DELETE" {
                deletes_c.fetch_add(1, Ordering::SeqCst);
                return HttpResp::status(500);
            }
            match phase_c.fetch_add(1, Ordering::SeqCst) {
                0 => HttpResp::body(r#"{"success":true}"#),
                1 => HttpResp::body(r#"{"success":true,"result":null}"#),
                _ => HttpResp::body(
                    r#"{"success":true,"result":[{"id":"real-1","ip":"198.51.100.55","comment":"abuseguard:v1"}]}"#,
                ),
            }
        });

        let dir = TempDir::new("cf-missing-result");
        let tok = dir.join("cf.token");
        fs::write(&tok, b"cf-tok-miss-res").unwrap();
        let mut c = base_cf_config(&dir, &srv.url, &tok);
        c.cloudflare.sites.insert(
            "s_res".to_string(),
            CloudflareSiteCfg {
                list_id: "list_res".to_string(),
                enabled: true,
            },
        );
        let clock = FixedClock::new(1_700_000_000);
        let now = clock.now_fn();

        // 1) {"success":true} missing result -> fails closed and never writes verified_scopes.
        let err1 = cmd_reconcile_with_clock(&c, &now).unwrap_err();
        assert!(err1.contains("missing result array"), "err={}", err1);
        assert!(!Path::new(&edge_state_path(&c)).exists());

        // 2) {"success":true,"result":null} -> fails closed and never writes verified_scopes.
        let err2 = cmd_reconcile_with_clock(&c, &now).unwrap_err();
        assert!(err2.contains("missing result array"), "err={}", err2);
        assert!(!Path::new(&edge_state_path(&c)).exists());

        // 3) Remote recovers returning 1 existing owned ban -> STILL unverified, fails closed (DELETE=0).
        let err3 = cmd_reconcile_with_clock(&c, &now).unwrap_err();
        assert!(err3.contains("already holds 1 AbuseGuard-owned item"), "err={}", err3);
        assert_eq!(deletes.load(Ordering::SeqCst), 0);
        assert!(!Path::new(&edge_state_path(&c)).exists());
    }
}
