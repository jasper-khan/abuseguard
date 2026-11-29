// intel.rs — blocklist sync (single-source legacy & multi-source IPv4 merge) + canonical validation.
use crate::allow::canon_ip;
use crate::config::{read_key_file, Config, IntelSourceCfg};
use crate::filelock::acquire_file_lock;
use crate::http::http_get;
use crate::util::{io_err, logf, save_json, write_file_atomic};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::Ipv4Addr;
use std::path::Path;
use time::OffsetDateTime;

const MAX_LINE_BYTES: u64 = 1024 * 1024;
// The HTTP source is limited to 32 MiB; permit extra room for local files.
const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;

#[derive(serde::Serialize, Debug, Clone, PartialEq, Eq)]
pub struct IntelSourceMeta {
    pub name: String,
    pub status: String, // "updated" | "kept_snapshot" | "failed_no_snapshot"
    pub ipv4: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub source_commit: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub sha256: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
}

#[derive(serde::Serialize, Debug, Clone)]
pub struct IntelMeta {
    pub generated_at: String,
    pub source_commit: String,
    pub ipv4: i64,
    pub ipv6: i64,
    pub sha256: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<IntelSourceMeta>,
}

const SNAPSHOT_HEADER_PREFIX: &str = "# abuseguard-intel-source-v1 ";

pub fn intel_txt_path(c: &Config) -> String {
    format!("{}/intel.txt", c.paths.state_dir)
}
pub fn intel_meta_path(c: &Config) -> String {
    format!("{}/intel-last-sync.txt", c.paths.state_dir)
}
pub fn intel_sources_dir(c: &Config) -> String {
    format!("{}/intel-sources", c.paths.state_dir)
}
pub fn intel_source_snapshot_path(c: &Config, name: &str) -> String {
    format!("{}/{}.txt", intel_sources_dir(c), name)
}

fn source_config_fingerprint(src: &IntelSourceCfg) -> String {
    let mut h = Sha256::new();
    h.update(b"abuseguard-intel-source-v1\n");
    h.update(src.source_url.trim().as_bytes());
    h.update(b"\n");
    h.update(src.commit_url.trim().as_bytes());
    hex::encode(h.finalize())
}

fn existing_intel_non_empty(c: &Config) -> bool {
    fs::metadata(intel_txt_path(c))
        .map(|m| m.is_file() && m.len() > 0)
        .unwrap_or(false)
}

fn sha256_file_bounded(path: &str, max_bytes: u64) -> Option<String> {
    let file = fs::File::open(path).ok()?;
    let mut reader = BufReader::new(file);
    let mut buf = [0u8; 8192];
    let mut total = 0u64;
    let mut hasher = Sha256::new();
    loop {
        let n = reader.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            return None;
        }
        hasher.update(&buf[..n]);
    }
    Some(hex::encode(hasher.finalize()))
}

fn prior_meta_is_multi_source(c: &Config) -> bool {
    let Some(intel_sha) = sha256_file_bounded(&intel_txt_path(c), MAX_FILE_BYTES) else {
        return false;
    };
    let Ok(f) = fs::File::open(intel_meta_path(c)) else {
        return false;
    };
    let mut buf = Vec::new();
    if f.take(64 * 1024 + 1).read_to_end(&mut buf).is_err() || buf.len() > 64 * 1024 {
        return false;
    }
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(&buf) else {
        return false;
    };
    let has_sources = v
        .get("sources")
        .and_then(|s| s.as_array())
        .map(|a| !a.is_empty())
        .unwrap_or(false);
    let meta_sha = v.get("sha256").and_then(|s| s.as_str()).unwrap_or("");
    has_sources && !meta_sha.is_empty() && meta_sha.eq_ignore_ascii_case(&intel_sha)
}

// format_intel returns canonical bare-IPv4 lines from intel.txt.
// The whole file is validated before returning so corrupt, empty, IPv6 or
// out-of-bounds stored data can never reach the kernel as a partial set. Only
// a missing file is treated as an empty list (root bootstraps before sync).
pub fn format_intel(c: &Config) -> Result<Vec<u8>, String> {
    let file = match fs::File::open(intel_txt_path(c)) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.to_string()),
    };
    let mut reader = BufReader::new(file);
    let mut line_buf = Vec::new();
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut entries = 0i64;
    let mut bytes = 0u64;
    loop {
        line_buf.clear();
        let n = reader
            .by_ref()
            .take(MAX_LINE_BYTES + 1)
            .read_until(b'\n', &mut line_buf)
            .map_err(io_err)? as u64;
        if n == 0 {
            break;
        }
        if n > MAX_LINE_BYTES {
            return Err("intel entry exceeds maximum line length".to_string());
        }
        bytes += n;
        if bytes > MAX_FILE_BYTES {
            return Err("intel list exceeds maximum file size".to_string());
        }
        let line = line_buf.strip_suffix(b"\n").unwrap_or(&line_buf);
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let line = std::str::from_utf8(line).map_err(io_err)?;
        let ip = line
            .parse::<Ipv4Addr>()
            .map_err(|_| format!("invalid intel entry {:?}", line))?;
        entries += 1;
        if c.intel.max_entries > 0 && entries > c.intel.max_entries {
            return Err(format!(
                "intel list has {} entries (> max {})",
                entries, c.intel.max_entries
            ));
        }
        if seen.insert(ip) {
            out.extend_from_slice(line.as_bytes());
            out.push(b'\n');
        }
    }
    if entries == 0 {
        return Err("intel list is empty".to_string());
    }
    if entries < c.intel.min_entries {
        return Err(format!(
            "intel list has {} entries (< min {})",
            entries, c.intel.min_entries
        ));
    }
    Ok(out)
}

fn resolve_commit_url(source_url: &str, commit_url: &str, token: &str) -> Result<String, String> {
    if !source_url.contains("{commit}") || commit_url.is_empty() {
        return Ok(String::new());
    }
    let body = http_get(commit_url, token)?;
    #[derive(serde::Deserialize)]
    struct ShaOnly {
        #[serde(default)]
        sha: String,
    }
    if let Ok(commits) = serde_json::from_slice::<Vec<ShaOnly>>(&body) {
        if let Some(first) = commits.first() {
            if !first.sha.is_empty() {
                return Ok(first.sha.clone());
            }
        }
    }
    if let Ok(one) = serde_json::from_slice::<ShaOnly>(&body) {
        if !one.sha.is_empty() {
            return Ok(one.sha);
        }
    }
    Err("could not parse commit sha".to_string())
}

fn resolve_commit(c: &Config, token: &str) -> Result<String, String> {
    resolve_commit_url(&c.intel.source_url, &c.intel.commit_url, token)
}

// short mirrors short(): first 12 chars.
fn short(s: &str) -> String {
    if s.len() > 12 {
        s[..12].to_string()
    } else {
        s.to_string()
    }
}

fn truncate_err(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &s[..end])
}

fn is_valid_source_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn validate_multi_sources(c: &Config) -> Result<Vec<&IntelSourceCfg>, String> {
    if c.intel.min_entries < 0 || c.intel.max_entries < 0 {
        return Err("intel min_entries/max_entries must be >= 0".to_string());
    }
    if c.intel.max_entries > 0 && c.intel.min_entries > c.intel.max_entries {
        return Err(format!(
            "intel min_entries ({}) exceeds max_entries ({})",
            c.intel.min_entries, c.intel.max_entries
        ));
    }
    let mut seen_names = HashSet::new();
    let mut active = Vec::new();
    for (idx, src) in c.intel.sources.iter().enumerate() {
        if !is_valid_source_name(&src.name) {
            return Err(format!(
                "intel.sources[{}]: invalid source name {:?} (must match [A-Za-z0-9][A-Za-z0-9_-]{{0,63}})",
                idx, src.name
            ));
        }
        let lower = src.name.to_ascii_lowercase();
        if !seen_names.insert(lower) {
            return Err(format!(
                "intel.sources[{}]: duplicate source name {:?}",
                idx, src.name
            ));
        }
        if !src.enabled {
            continue;
        }
        if src.source_url.trim().is_empty() {
            return Err(format!(
                "intel.sources[{}] ({}): source_url is required",
                idx, src.name
            ));
        }
        if src.min_entries < 0 || src.max_entries < 0 {
            return Err(format!(
                "intel.sources[{}] ({}): min_entries/max_entries must be >= 0",
                idx, src.name
            ));
        }
        if src.max_entries > 0 && src.min_entries > src.max_entries {
            return Err(format!(
                "intel.sources[{}] ({}): min_entries ({}) exceeds max_entries ({})",
                idx, src.name, src.min_entries, src.max_entries
            ));
        }
        active.push(src);
    }
    if active.is_empty() {
        return Err("intel.sources has no enabled sources".to_string());
    }
    Ok(active)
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
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            ensure_dir_without_chmod_existing(parent, mode)?;
        }
    }
    fs::create_dir(path).map_err(io_err)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(io_err)?;
    }
    let _ = mode;
    Ok(())
}

fn format_ipv4_list(ips: &[Ipv4Addr]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ips.len().saturating_mul(16));
    for ip in ips {
        let _ = writeln!(out, "{}", ip);
    }
    out
}

fn parse_downloaded_ipv4(body: &[u8]) -> (Vec<Ipv4Addr>, u64) {
    let mut ips = Vec::new();
    let mut skipped_non_ipv4 = 0u64;
    for line in String::from_utf8_lossy(body).split('\n') {
        let mut line = line.strip_suffix('\r').unwrap_or(line).trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(i) = line.find(|ch| ch == ' ' || ch == '\t') {
            line = &line[..i]; // some lists append country/comment columns
        }
        // Only bare single IPv4 addresses are accepted; IPv6 and CIDRs are skipped.
        match canon_ip(line) {
            Some(std::net::IpAddr::V4(v4)) => ips.push(v4),
            _ => skipped_non_ipv4 += 1,
        }
    }
    ips.sort_unstable();
    ips.dedup();
    (ips, skipped_non_ipv4)
}

fn fetch_and_validate_source(src: &IntelSourceCfg) -> Result<(Vec<Ipv4Addr>, String, u64), String> {
    let token = read_key_file(&src.token_file);
    let commit = resolve_commit_url(&src.source_url, &src.commit_url, &token)
        .map_err(|e| format!("resolve commit failed: {}", e))?;
    let resolved_url = src.source_url.replace("{commit}", &commit);
    // Token is only for commit_url (over https), never sent to the raw blocklist source.
    let body = http_get(&resolved_url, "").map_err(|e| format!("download failed: {}", e))?;
    let (ips, skipped) = parse_downloaded_ipv4(&body);
    let count = ips.len() as i64;
    if count == 0 {
        return Err(format!(
            "0 valid bare-IPv4 entries (skipped {} non-IPv4/CIDR lines)",
            skipped
        ));
    }
    if count < src.min_entries {
        return Err(format!(
            "only {} unique IPv4 entries (< min {})",
            count, src.min_entries
        ));
    }
    if src.max_entries > 0 && count > src.max_entries {
        return Err(format!(
            "{} unique IPv4 entries (> max {})",
            count, src.max_entries
        ));
    }
    Ok((ips, commit, skipped))
}

fn is_lower_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn parse_snapshot_header(line: &str) -> Result<(&str, &str), String> {
    let rest = line
        .strip_prefix(SNAPSHOT_HEADER_PREFIX)
        .ok_or_else(|| "missing or invalid snapshot header".to_string())?;
    let mut parts = rest.split(' ');
    let fp = parts
        .next()
        .and_then(|s| s.strip_prefix("source_fingerprint="))
        .filter(|s| is_lower_sha256_hex(s))
        .ok_or_else(|| "invalid snapshot source_fingerprint".to_string())?;
    let sha = parts
        .next()
        .and_then(|s| s.strip_prefix("payload_sha256="))
        .filter(|s| is_lower_sha256_hex(s))
        .ok_or_else(|| "invalid snapshot payload_sha256".to_string())?;
    if parts.next().is_some() {
        return Err("unexpected extra fields in snapshot header".to_string());
    }
    Ok((fp, sha))
}

fn write_source_snapshot(
    snap_path: &str,
    payload: &[u8],
    src: &IntelSourceCfg,
    payload_sha: &str,
) -> Result<(), String> {
    // Store fingerprint, payload SHA-256, and IPv4 lines together so one atomic
    // rename publishes or leaves the previous valid snapshot untouched.
    let header = format!(
        "{}source_fingerprint={} payload_sha256={}\n",
        SNAPSHOT_HEADER_PREFIX,
        source_config_fingerprint(src),
        payload_sha
    );
    let mut full = Vec::with_capacity(header.len() + payload.len());
    full.extend_from_slice(header.as_bytes());
    full.extend_from_slice(payload);
    write_file_atomic(snap_path, &full, 0o640)
}

fn read_validated_source_snapshot(
    path: &str,
    src: &IntelSourceCfg,
) -> Result<(Vec<Ipv4Addr>, String), String> {
    let file = fs::File::open(path).map_err(io_err)?;
    let mut reader = BufReader::new(file);
    let mut header_buf = Vec::new();
    let header_len = reader
        .by_ref()
        .take(MAX_LINE_BYTES + 1)
        .read_until(b'\n', &mut header_buf)
        .map_err(io_err)? as u64;
    if header_len == 0 {
        return Err("snapshot is empty".to_string());
    }
    if header_len > MAX_LINE_BYTES {
        return Err("snapshot header exceeds maximum line length".to_string());
    }
    let header_line = header_buf.strip_suffix(b"\n").unwrap_or(&header_buf);
    let header_line = header_line.strip_suffix(b"\r").unwrap_or(header_line);
    let header_str = std::str::from_utf8(header_line).map_err(io_err)?;
    let (header_fp, expected_sha) = parse_snapshot_header(header_str)?;
    if header_fp != source_config_fingerprint(src) {
        return Err("source config changed; ignoring previous snapshot".to_string());
    }

    let mut line_buf = Vec::new();
    let mut ips = Vec::new();
    let mut bytes = header_len;
    let mut hasher = Sha256::new();
    loop {
        line_buf.clear();
        let n = reader
            .by_ref()
            .take(MAX_LINE_BYTES + 1)
            .read_until(b'\n', &mut line_buf)
            .map_err(io_err)? as u64;
        if n == 0 {
            break;
        }
        if n > MAX_LINE_BYTES {
            return Err("snapshot entry exceeds maximum line length".to_string());
        }
        bytes += n;
        if bytes > MAX_FILE_BYTES {
            return Err("snapshot exceeds maximum file size".to_string());
        }
        hasher.update(&line_buf);
        let line = line_buf.strip_suffix(b"\n").unwrap_or(&line_buf);
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let line = std::str::from_utf8(line).map_err(io_err)?;
        let ip = line
            .parse::<Ipv4Addr>()
            .map_err(|_| format!("invalid snapshot entry {:?}", line))?;
        ips.push(ip);
    }
    let actual_sha = hex::encode(hasher.finalize());
    if actual_sha != expected_sha {
        return Err("snapshot sha256 mismatch".to_string());
    }
    ips.sort_unstable();
    ips.dedup();
    let count = ips.len() as i64;
    if count == 0 {
        return Err("snapshot is empty".to_string());
    }
    if count < src.min_entries {
        return Err(format!(
            "snapshot has {} entries (< min {})",
            count, src.min_entries
        ));
    }
    if src.max_entries > 0 && count > src.max_entries {
        return Err(format!(
            "snapshot has {} entries (> max {})",
            count, src.max_entries
        ));
    }
    Ok((ips, actual_sha))
}

fn cmd_sync_intel_multi(c: &Config, get_now: &dyn Fn() -> OffsetDateTime) -> i32 {
    let active = match validate_multi_sources(c) {
        Ok(s) => s,
        Err(e) => {
            logf(&format!(
                "sync-intel: invalid multi-source config: {} (keeping existing list)",
                e
            ));
            return 1;
        }
    };
    if !c.intel.source_url.trim().is_empty() {
        logf("sync-intel: intel.sources is configured; ignoring legacy intel.source_url");
    }

    let state_dir = Path::new(&c.paths.state_dir);
    if let Err(e) = ensure_dir_without_chmod_existing(state_dir, 0o750) {
        logf(&format!("sync-intel: prepare state_dir failed: {}", e));
        return 1;
    }
    let lock_path = format!("{}/.intel.lock", c.paths.state_dir);
    let _lock = match acquire_file_lock(&lock_path) {
        Ok(l) => l,
        Err(e) => {
            logf(&format!("sync-intel: acquire lock failed: {}", e));
            return 1;
        }
    };
    let sources_dir = intel_sources_dir(c);
    if let Err(e) = ensure_dir_without_chmod_existing(Path::new(&sources_dir), 0o750) {
        logf(&format!("sync-intel: prepare intel-sources dir failed: {}", e));
        return 1;
    }

    // Protect an existing legacy single-source intel.txt on initial cutover: wait until
    // every enabled source has its own valid snapshot before replacing the active list.
    let initial_migration_guard = existing_intel_non_empty(c) && !prior_meta_is_multi_source(c);

    let mut updated_sources = 0usize;
    let mut missing_snapshots = 0usize;
    let mut disk_err = false;
    let mut merged: Vec<Ipv4Addr> = Vec::new();
    let mut metas: Vec<IntelSourceMeta> = Vec::with_capacity(active.len());
    let mut first_commit = String::new();

    for src in &active {
        let snap_path = intel_source_snapshot_path(c, &src.name);
        match fetch_and_validate_source(src) {
            Ok((ips, commit, skipped)) => {
                let bytes = format_ipv4_list(&ips);
                let sha = hex::encode(Sha256::digest(&bytes));
                if let Err(e) = write_source_snapshot(&snap_path, &bytes, src, &sha) {
                    disk_err = true;
                    logf(&format!(
                        "sync-intel [{}]: write snapshot failed: {}",
                        src.name, e
                    ));
                    match read_validated_source_snapshot(&snap_path, src) {
                        Ok((old_ips, old_sha)) => {
                            let cnt = old_ips.len() as i64;
                            merged.extend_from_slice(&old_ips);
                            metas.push(IntelSourceMeta {
                                name: src.name.clone(),
                                status: "kept_snapshot".to_string(),
                                ipv4: cnt,
                                source_commit: String::new(),
                                sha256: old_sha,
                                error: truncate_err(&format!("write snapshot failed: {}", e), 256),
                            });
                        }
                        Err(_) => {
                            missing_snapshots += 1;
                            metas.push(IntelSourceMeta {
                                name: src.name.clone(),
                                status: "failed_no_snapshot".to_string(),
                                ipv4: 0,
                                source_commit: String::new(),
                                sha256: String::new(),
                                error: truncate_err(&format!("write snapshot failed: {}", e), 256),
                            });
                        }
                    }
                    continue;
                }
                updated_sources += 1;
                if first_commit.is_empty() && !commit.is_empty() {
                    first_commit = commit.clone();
                }
                let cnt = ips.len() as i64;
                if skipped > 0 {
                    logf(&format!(
                        "sync-intel [{}]: updated {} IPv4 entries (skipped {} non-IPv4/CIDR, commit {})",
                        src.name,
                        cnt,
                        skipped,
                        short(&commit)
                    ));
                } else {
                    logf(&format!(
                        "sync-intel [{}]: updated {} IPv4 entries (commit {})",
                        src.name,
                        cnt,
                        short(&commit)
                    ));
                }
                merged.extend_from_slice(&ips);
                metas.push(IntelSourceMeta {
                    name: src.name.clone(),
                    status: "updated".to_string(),
                    ipv4: cnt,
                    source_commit: commit,
                    sha256: sha,
                    error: String::new(),
                });
            }
            Err(fetch_err) => match read_validated_source_snapshot(&snap_path, src) {
                Ok((old_ips, old_sha)) => {
                    let cnt = old_ips.len() as i64;
                    logf(&format!(
                        "sync-intel [{}]: {} (keeping previous snapshot: {} entries)",
                        src.name, fetch_err, cnt
                    ));
                    merged.extend_from_slice(&old_ips);
                    metas.push(IntelSourceMeta {
                        name: src.name.clone(),
                        status: "kept_snapshot".to_string(),
                        ipv4: cnt,
                        source_commit: String::new(),
                        sha256: old_sha,
                        error: truncate_err(&fetch_err, 256),
                    });
                }
                Err(snap_err) => {
                    missing_snapshots += 1;
                    logf(&format!(
                        "sync-intel [{}]: {} (no valid snapshot: {})",
                        src.name, fetch_err, snap_err
                    ));
                    metas.push(IntelSourceMeta {
                        name: src.name.clone(),
                        status: "failed_no_snapshot".to_string(),
                        ipv4: 0,
                        source_commit: String::new(),
                        sha256: String::new(),
                        error: truncate_err(&fetch_err, 256),
                    });
                }
            },
        }
    }

    // If zero sources refreshed, leave intel.txt and intel-last-sync.txt untouched so
    // status age monitoring continues reflecting the last actual successful refresh.
    if updated_sources == 0 {
        logf(&format!(
            "sync-intel: all {} source(s) failed to refresh; keeping existing list",
            active.len()
        ));
        return if disk_err { 1 } else { 0 };
    }
    if initial_migration_guard && missing_snapshots > 0 {
        logf(&format!(
            "sync-intel: initial multi-source migration incomplete ({}/{} source(s) lack a valid snapshot); keeping existing list",
            missing_snapshots,
            active.len()
        ));
        return if disk_err { 1 } else { 0 };
    }

    merged.sort_unstable();
    merged.dedup();
    let total = merged.len() as i64;
    if total == 0 {
        logf("sync-intel: merged list is empty; keeping existing list");
        return if disk_err { 1 } else { 0 };
    }
    if total < c.intel.min_entries {
        logf(&format!(
            "sync-intel: merged {} entries (< min {}); keeping existing list",
            total, c.intel.min_entries
        ));
        return if disk_err { 1 } else { 0 };
    }
    if c.intel.max_entries > 0 && total > c.intel.max_entries {
        logf(&format!(
            "sync-intel: merged {} entries (> max {}); refusing to load; keeping existing list",
            total, c.intel.max_entries
        ));
        return if disk_err { 1 } else { 0 };
    }

    let merged_bytes = format_ipv4_list(&merged);
    let sum = Sha256::digest(&merged_bytes);
    if let Err(e) = write_file_atomic(&intel_txt_path(c), &merged_bytes, 0o640) {
        logf(&format!("sync-intel: write intel.txt failed: {}", e));
        return 1;
    }
    let meta = IntelMeta {
        generated_at: crate::report::format_utc_rfc3339(get_now()),
        source_commit: first_commit,
        ipv4: total,
        ipv6: 0,
        sha256: hex::encode(sum),
        sources: metas,
    };
    if let Err(e) = save_json(&intel_meta_path(c), &meta, 0o640) {
        logf(&format!(
            "sync-intel: wrote intel.txt ({} entries) but failed to update intel-last-sync.txt (list and status are out of sync): {}",
            total, e
        ));
        return 1;
    }
    logf(&format!(
        "sync-intel: merged {} unique IPv4 entries ({}/{} source(s) updated)",
        total,
        updated_sources,
        active.len()
    ));
    if disk_err {
        1
    } else {
        0
    }
}

// cmd_sync_intel refreshes intel.txt from the configured blocklist source(s).
pub fn cmd_sync_intel(c: &Config, get_now: &dyn Fn() -> OffsetDateTime) -> i32 {
    if !c.intel.sources.is_empty() {
        return cmd_sync_intel_multi(c, get_now);
    }
    let token = read_key_file(&c.intel.token_file);
    let commit = match resolve_commit(c, &token) {
        Ok(cc) => cc,
        Err(e) => {
            logf(&format!(
                "sync-intel: resolve commit failed: {} (keeping existing list)",
                e
            ));
            return 0;
        }
    };
    let src = c.intel.source_url.replace("{commit}", &commit);
    let body = match http_get(&src, "") {
        Ok(b) => b,
        Err(e) => {
            logf(&format!(
                "sync-intel: download failed: {} (keeping existing list)",
                e
            ));
            return 0;
        }
    };
    let mut out = String::new();
    let mut count = 0i64;
    for line in String::from_utf8_lossy(&body).split('\n') {
        let mut line = line.strip_suffix('\r').unwrap_or(line).trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(i) = line.find(|ch| ch == ' ' || ch == '\t') {
            line = &line[..i]; // some lists append country/comment columns
        }
        // Store only the canonical dotted-quad form: the intel validators
        // reject anything else, so a non-canonical source spelling must never
        // block later native policy updates.
        let canonical = match canon_ip(line) {
            Some(std::net::IpAddr::V4(v4)) => Some(v4.to_string()),
            _ => None,
        };
        match canonical {
            Some(s) => {
                out.push_str(&s);
                out.push('\n');
                count += 1;
            }
            None => continue,
        }
    }
    if count < c.intel.min_entries {
        logf(&format!(
            "sync-intel: only {} entries (< min {}); keeping existing list",
            count, c.intel.min_entries
        ));
        return 0;
    }
    if c.intel.max_entries > 0 && count > c.intel.max_entries {
        logf(&format!(
            "sync-intel: {} entries (> max {}); refusing to load; keeping existing list",
            count, c.intel.max_entries
        ));
        return 0;
    }
    let sum = Sha256::digest(out.as_bytes());
    if let Err(e) = write_file_atomic(&intel_txt_path(c), out.as_bytes(), 0o640) {
        logf(&format!("sync-intel: write intel.txt failed: {}", e));
        return 1;
    }
    let meta = IntelMeta {
        generated_at: crate::report::format_utc_rfc3339(get_now()),
        source_commit: commit.clone(),
        ipv4: count,
        ipv6: 0,
        sha256: hex::encode(sum),
        sources: Vec::new(),
    };
    // parity: intel.go:206 ignores saveJSON's error here; rc stays 0.
    let _ = save_json(&intel_meta_path(c), &meta, 0o640);
    logf(&format!(
        "sync-intel: loaded {} IPv4 entries (commit {})",
        count,
        short(&commit)
    ));
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::report::now_utc;
    use crate::testutil::{start_server, HttpResp, TempDir};

    fn cfg_with_state(dir: &TempDir) -> Config {
        let mut c = Config::default();
        c.paths.state_dir = dir.path().to_string_lossy().to_string();
        c
    }

    fn write_intel(dir: &TempDir, data: &str) {
        std::fs::write(dir.join("intel.txt"), data).unwrap();
    }

    #[test]
    fn format_intel_exports_canonical_ipv4() {
        let dir = TempDir::new("intel-canonical");
        write_intel(&dir, "192.0.2.1\n198.51.100.2\n192.0.2.1\n");
        let mut c = cfg_with_state(&dir);
        c.intel.min_entries = 2;
        c.intel.max_entries = 10;
        let got = format_intel(&c).unwrap();
        assert_eq!(got, b"192.0.2.1\n198.51.100.2\n");
    }

    #[test]
    fn format_intel_preserves_crlf_and_unterminated_last_line() {
        let dir = TempDir::new("intel-line-endings");
        write_intel(&dir, "192.0.2.1\r\n198.51.100.2");
        assert_eq!(
            format_intel(&cfg_with_state(&dir)).unwrap(),
            b"192.0.2.1\n198.51.100.2\n"
        );
    }

    #[test]
    fn format_intel_missing_file_is_empty_success() {
        let dir = TempDir::new("intel-missing");
        let mut c = cfg_with_state(&dir);
        c.intel.min_entries = 90000;
        let got = format_intel(&c).unwrap();
        assert!(got.is_empty());
    }

    #[test]
    fn format_intel_rejects_invalid_stored_data() {
        let cases = [
            ("empty file", "", 0i64, 0i64),
            ("blank line", "192.0.2.1\n\n198.51.100.2\n", 1, 10),
            ("ipv6", "2001:db8::1\n", 1, 10),
            ("ipv4-mapped ipv6", "::ffff:192.0.2.1\n", 1, 10),
            ("comment", "# list\n192.0.2.1\n", 1, 10),
            ("trailing field", "192.0.2.1 # cn\n", 1, 10),
            ("leading space", " 192.0.2.1\n", 1, 10),
            ("undersized", "192.0.2.1\n", 2, 10),
            ("oversized", "192.0.2.1\n198.51.100.2\n", 1, 1),
        ];
        for (name, data, min, max) in cases {
            let dir = TempDir::new("intel-invalid");
            write_intel(&dir, data);
            let mut c = cfg_with_state(&dir);
            c.intel.min_entries = min;
            c.intel.max_entries = max;
            assert!(
                format_intel(&c).is_err(),
                "invalid stored intel accepted: {}",
                name
            );
        }
    }

    #[test]
    fn sync_intel_does_not_send_token_to_source() {
        // commit API: token only over https — over plain http it must be absent.
        let api = start_server(|r| {
            assert_eq!(r.header("Authorization"), ""); // http: never attach
            HttpResp::body(r#"[{"sha":"abc123"}]"#)
        });
        let source = start_server(|r| {
            assert_eq!(r.header("Authorization"), "");
            HttpResp::body("::ffff:192.0.2.1\n192.0.2.2 # country column\n")
        });

        let dir = TempDir::new("intel-sync");
        let mut c = cfg_with_state(&dir);
        c.intel.commit_url = api.url.clone();
        c.intel.source_url = format!("{}/{{commit}}/list.txt", source.url);
        c.intel.min_entries = 1;
        c.intel.token_file = dir.join("token").to_string_lossy().to_string();
        std::fs::write(dir.join("token"), b"test-token").unwrap();

        let now = || now_utc();
        assert_eq!(cmd_sync_intel(&c, &now), 0);

        // commit API was consulted and {commit} was substituted
        let reqs = api.requests();
        assert_eq!(reqs.len(), 1);
        let src_reqs = source.requests();
        assert_eq!(src_reqs.len(), 1);
        assert_eq!(src_reqs[0].url, "/abc123/list.txt");

        // stored intel is canonical dotted-quad only
        let stored = std::fs::read(dir.join("intel.txt")).unwrap();
        assert_eq!(stored, b"192.0.2.1\n192.0.2.2\n");

        // meta records the count and source commit
        let meta = std::fs::read_to_string(dir.join("intel-last-sync.txt")).unwrap();
        assert!(meta.contains("\"source_commit\": \"abc123\""));
        assert!(meta.contains("\"ipv4\": 2"));
    }

    #[test]
    fn sync_intel_keeps_existing_list_when_download_fails() {
        let dir = TempDir::new("intel-download-fail");
        write_intel(&dir, "192.0.2.1\n");
        let mut c = cfg_with_state(&dir);
        let source = start_server(|_| HttpResp::status(404));
        c.intel.source_url = source.url.clone();
        c.intel.min_entries = 1;

        let now = || now_utc();
        assert_eq!(cmd_sync_intel(&c, &now), 0);
        let stored = std::fs::read(dir.join("intel.txt")).unwrap();
        assert_eq!(stored, b"192.0.2.1\n");
    }

    #[test]
    fn sync_intel_refuses_undersized_list() {
        let dir = TempDir::new("intel-small");
        let source = start_server(|_| HttpResp::body("192.0.2.1\n"));
        let mut c = cfg_with_state(&dir);
        c.intel.source_url = source.url.clone();
        c.intel.min_entries = 2;

        let now = || now_utc();
        assert_eq!(cmd_sync_intel(&c, &now), 0);
        assert!(
            !dir.join("intel.txt").exists(),
            "undersized list must not be stored"
        );
    }

    #[test]
    fn resolve_commit_parses_single_object_too() {
        // one-object commit API shape: {"sha":"..."} after a failed list parse
        let api = start_server(|_| HttpResp::body(r#"{"sha":"deadbeef"}"#));
        let dir = TempDir::new("commit-one");
        let mut c = cfg_with_state(&dir);
        c.intel.commit_url = api.url.clone();
        c.intel.source_url = "https://example.invalid/{commit}/list".to_string();

        let sha = resolve_commit(&c, "t").unwrap();
        assert_eq!(sha, "deadbeef");
    }

    fn read_snapshot_payload(path: &str) -> Vec<u8> {
        let raw = fs::read(path).unwrap();
        let nl = raw.iter().position(|&b| b == b'\n').unwrap();
        let header = std::str::from_utf8(&raw[..nl]).unwrap();
        parse_snapshot_header(header).unwrap();
        raw[nl + 1..].to_vec()
    }

    #[test]
    fn multi_source_sync_merges_dedups_skips_cidr_ipv6_and_preserves_nft_allow_order() {
        let api_a = start_server(|r| {
            assert_eq!(r.header("Authorization"), "");
            HttpResp::body(r#"[{"sha":"feedface123456"}]"#)
        });
        let src_a = start_server(|r| {
            assert_eq!(r.header("Authorization"), "");
            assert_eq!(r.url, "/feedface123456/a.txt");
            HttpResp::body(
                "# source alpha\n::ffff:198.51.100.2\n192.0.2.1 # cn\n192.0.2.0/24\n2001:db8::1\n192.0.2.1\n",
            )
        });
        let src_b = start_server(|r| {
            assert_eq!(r.header("Authorization"), "");
            HttpResp::body("198.51.100.2\n203.0.113.9\n10.0.0.0/8\n")
        });

        let dir = TempDir::new("intel-multi-merge");
        let tok_a = dir.join("tok_a");
        fs::write(&tok_a, b"secret-token-a").unwrap();

        let mut c = cfg_with_state(&dir);
        c.intel.min_entries = 2;
        c.intel.max_entries = 10;
        c.intel.sources = vec![
            IntelSourceCfg {
                name: "alpha".to_string(),
                source_url: format!("{}/{{commit}}/a.txt", src_a.url),
                commit_url: api_a.url.clone(),
                token_file: tok_a.to_string_lossy().to_string(),
                min_entries: 2,
                max_entries: 5,
                enabled: true,
            },
            IntelSourceCfg {
                name: "beta".to_string(),
                source_url: src_b.url.clone(),
                commit_url: String::new(),
                token_file: String::new(),
                min_entries: 2,
                max_entries: 5,
                enabled: true,
            },
        ];

        let clock = crate::testutil::FixedClock::new(1_700_000_000);
        let now_fn = clock.now_fn();
        assert_eq!(cmd_sync_intel(&c, &now_fn), 0);

        // Per-source snapshots store atomic header + canonical deduplicated single IPv4s (no sidecar .meta).
        assert_eq!(
            read_snapshot_payload(&intel_source_snapshot_path(&c, "alpha")),
            b"192.0.2.1\n198.51.100.2\n"
        );
        assert_eq!(
            read_snapshot_payload(&intel_source_snapshot_path(&c, "beta")),
            b"198.51.100.2\n203.0.113.9\n"
        );
        assert!(!Path::new(&format!("{}/alpha.meta", intel_sources_dir(&c))).exists());

        // Merged intel.txt is deduplicated and passes format_intel cleanly.
        let merged = fs::read(intel_txt_path(&c)).unwrap();
        assert_eq!(merged, b"192.0.2.1\n198.51.100.2\n203.0.113.9\n");
        assert_eq!(format_intel(&c).unwrap(), merged);

        // Metadata stays compatible with status.rs and includes per-source details.
        let meta: serde_json::Value =
            serde_json::from_slice(&fs::read(intel_meta_path(&c)).unwrap()).unwrap();
        assert_eq!(meta["ipv4"], 3);
        assert_eq!(meta["ipv6"], 0);
        assert_eq!(meta["source_commit"], "feedface123456");
        assert_eq!(meta["sources"].as_array().unwrap().len(), 2);
        assert_eq!(meta["sources"][0]["name"], "alpha");
        assert_eq!(meta["sources"][0]["status"], "updated");
        assert_eq!(meta["sources"][0]["ipv4"], 2);
        assert_eq!(meta["sources"][1]["name"], "beta");
        assert_eq!(meta["sources"][1]["status"], "updated");
        assert_eq!(meta["sources"][1]["ipv4"], 2);

        // Downstream nftables rendering keeps allowlist exceptions before @block4 drop.
        let intel_lines: Vec<String> = String::from_utf8(merged)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();
        let allow_lines = vec!["198.51.100.2".to_string()];
        let nft = String::from_utf8(crate::policy::render_intel_nft(
            &intel_lines,
            &allow_lines,
            now_fn(),
        ))
        .unwrap();
        let ret_pos = nft.find("ip saddr 198.51.100.2 return").unwrap();
        let drop_pos = nft.find("ip saddr @block4 drop").unwrap();
        assert!(ret_pos < drop_pos);
    }

    #[test]
    fn multi_source_isolates_failures_keeps_source_snapshot_and_freezes_meta_when_all_fail() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let a_mode = Arc::new(AtomicUsize::new(0));
        let b_mode = Arc::new(AtomicUsize::new(0));
        let a_ref = Arc::clone(&a_mode);
        let b_ref = Arc::clone(&b_mode);

        let src_a = start_server(move |_| match a_ref.load(Ordering::SeqCst) {
            0 => HttpResp::body("192.0.2.1\n192.0.2.2\n"), // v1 valid
            1 => HttpResp::status(500),                    // HTTP failure
            2 => HttpResp::body("192.0.2.1\n"),            // undersized (< min 2)
            3 => HttpResp::body("192.0.2.0/24\n2001:db8::1\n"), // CIDR/IPv6 only -> 0 valid IPv4
            _ => HttpResp::body("192.0.2.1\n192.0.2.2\n192.0.2.3\n192.0.2.4\n"), // oversized (> max 3)
        });
        let src_b = start_server(move |_| match b_ref.load(Ordering::SeqCst) {
            0 => HttpResp::body("198.51.100.1\n198.51.100.2\n"), // v1 valid
            1 => HttpResp::body("198.51.100.2\n198.51.100.3\n"), // v2 updated
            _ => HttpResp::status(503),                          // down
        });

        let dir = TempDir::new("intel-multi-isolate");
        let mut c = cfg_with_state(&dir);
        c.intel.min_entries = 2;
        c.intel.max_entries = 10;
        c.intel.sources = vec![
            IntelSourceCfg {
                name: "alpha".to_string(),
                source_url: src_a.url.clone(),
                min_entries: 2,
                max_entries: 3,
                enabled: true,
                ..IntelSourceCfg::default()
            },
            IntelSourceCfg {
                name: "beta".to_string(),
                source_url: src_b.url.clone(),
                min_entries: 2,
                max_entries: 3,
                enabled: true,
                ..IntelSourceCfg::default()
            },
        ];

        let clock = crate::testutil::FixedClock::new(1_700_000_000);
        let now_fn = clock.now_fn();

        // Round 1: both succeed.
        assert_eq!(cmd_sync_intel(&c, &now_fn), 0);
        assert_eq!(
            fs::read(intel_txt_path(&c)).unwrap(),
            b"192.0.2.1\n192.0.2.2\n198.51.100.1\n198.51.100.2\n"
        );

        // Round 2: alpha fails across HTTP 500, undersized, CIDR-only, and oversized;
        // beta updates cleanly to v2 while alpha keeps its v1 snapshot every time.
        b_mode.store(1, Ordering::SeqCst);
        for fail_mode in [1usize, 2, 3, 4] {
            a_mode.store(fail_mode, Ordering::SeqCst);
            clock.add(60);
            assert_eq!(cmd_sync_intel(&c, &now_fn), 0);
            assert_eq!(
                read_snapshot_payload(&intel_source_snapshot_path(&c, "alpha")),
                b"192.0.2.1\n192.0.2.2\n",
                "alpha snapshot must stay intact on mode={}",
                fail_mode
            );
            assert_eq!(
                fs::read(intel_txt_path(&c)).unwrap(),
                b"192.0.2.1\n192.0.2.2\n198.51.100.2\n198.51.100.3\n",
                "merged list must combine kept alpha v1 + fresh beta v2 (mode={})",
                fail_mode
            );
            let meta: serde_json::Value =
                serde_json::from_slice(&fs::read(intel_meta_path(&c)).unwrap()).unwrap();
            assert_eq!(meta["sources"][0]["status"], "kept_snapshot");
            assert!(!meta["sources"][0]["error"].as_str().unwrap().is_empty());
            assert_eq!(meta["sources"][1]["status"], "updated");
        }

        // Round 3: BOTH sources fail -> intel.txt AND intel-last-sync.txt stay byte-identical
        // (generated_at must NOT advance when 0 sources refreshed).
        let intel_before = fs::read(intel_txt_path(&c)).unwrap();
        let meta_before = fs::read(intel_meta_path(&c)).unwrap();
        a_mode.store(1, Ordering::SeqCst);
        b_mode.store(2, Ordering::SeqCst);
        clock.add(3600);
        assert_eq!(cmd_sync_intel(&c, &now_fn), 0);
        assert_eq!(fs::read(intel_txt_path(&c)).unwrap(), intel_before);
        assert_eq!(fs::read(intel_meta_path(&c)).unwrap(), meta_before);
    }

    #[test]
    fn multi_source_rejects_bad_names_enforces_merged_bounds_and_drops_disabled_source() {
        let src_a = start_server(|_| HttpResp::body("192.0.2.1\n192.0.2.2\n"));
        let src_b = start_server(|_| HttpResp::body("203.0.113.1\n203.0.113.2\n"));
        let dir = TempDir::new("intel-multi-guard");
        write_intel(&dir, "198.51.100.99\n");

        let now = || now_utc();

        // 1) Invalid source names (path traversal, empty, dot-prefixed) and duplicate names fail closed.
        for bad_name in ["", "../evil", ".hidden", "a/b", "has space"] {
            let mut c = cfg_with_state(&dir);
            c.intel.sources = vec![IntelSourceCfg {
                name: bad_name.to_string(),
                source_url: src_a.url.clone(),
                min_entries: 1,
                enabled: true,
                ..IntelSourceCfg::default()
            }];
            assert_eq!(cmd_sync_intel(&c, &now), 1, "bad name {:?} must fail", bad_name);
        }
        let mut dup_cfg = cfg_with_state(&dir);
        dup_cfg.intel.sources = vec![
            IntelSourceCfg {
                name: "FeedA".to_string(),
                source_url: src_a.url.clone(),
                min_entries: 1,
                enabled: true,
                ..IntelSourceCfg::default()
            },
            IntelSourceCfg {
                name: "feeda".to_string(),
                source_url: src_b.url.clone(),
                min_entries: 1,
                enabled: true,
                ..IntelSourceCfg::default()
            },
        ];
        assert_eq!(cmd_sync_intel(&dup_cfg, &now), 1, "case-insensitive duplicate must fail");
        assert_eq!(fs::read(intel_txt_path(&dup_cfg)).unwrap(), b"198.51.100.99\n");

        // 2) Merged count exceeding top-level max_entries refuses overwriting intel.txt.
        let mut cap_cfg = cfg_with_state(&dir);
        cap_cfg.intel.min_entries = 1;
        cap_cfg.intel.max_entries = 3; // 2 + 2 = 4 > 3
        cap_cfg.intel.sources = vec![
            IntelSourceCfg {
                name: "a".to_string(),
                source_url: src_a.url.clone(),
                min_entries: 1,
                max_entries: 5,
                enabled: true,
                ..IntelSourceCfg::default()
            },
            IntelSourceCfg {
                name: "b".to_string(),
                source_url: src_b.url.clone(),
                min_entries: 1,
                max_entries: 5,
                enabled: true,
                ..IntelSourceCfg::default()
            },
        ];
        assert_eq!(cmd_sync_intel(&cap_cfg, &now), 0);
        assert_eq!(
            fs::read(intel_txt_path(&cap_cfg)).unwrap(),
            b"198.51.100.99\n",
            "merged overflow must keep previous intel.txt"
        );

        // 3) Raising max_entries writes full merge; then disabling b excludes b's snapshot from intel.txt.
        cap_cfg.intel.max_entries = 10;
        assert_eq!(cmd_sync_intel(&cap_cfg, &now), 0);
        assert_eq!(
            fs::read(intel_txt_path(&cap_cfg)).unwrap(),
            b"192.0.2.1\n192.0.2.2\n203.0.113.1\n203.0.113.2\n"
        );
        cap_cfg.intel.sources[1].enabled = false;
        assert_eq!(cmd_sync_intel(&cap_cfg, &now), 0);
        assert_eq!(
            fs::read(intel_txt_path(&cap_cfg)).unwrap(),
            b"192.0.2.1\n192.0.2.2\n",
            "disabled source must not remain in merged intel.txt"
        );
    }

    #[test]
    fn multi_source_initial_migration_preserves_legacy_intel_until_all_sources_have_snapshots() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let a_mode = Arc::new(AtomicUsize::new(0));
        let b_mode = Arc::new(AtomicUsize::new(0));
        let a_ref = Arc::clone(&a_mode);
        let b_ref = Arc::clone(&b_mode);

        let src_a = start_server(move |_| match a_ref.load(Ordering::SeqCst) {
            0 => HttpResp::body("192.0.2.1\n192.0.2.2\n"), // legacy / recovered A
            _ => HttpResp::status(503),                    // failing A during initial cutover
        });
        let src_b = start_server(move |_| match b_ref.load(Ordering::SeqCst) {
            0 => HttpResp::body("203.0.113.1\n"), // healthy B alone meets min_entries=1
            _ => HttpResp::status(503),           // failing B on tick 2 (uses tick-1 snapshot)
        });

        let dir = TempDir::new("intel-multi-migration");
        let clock = crate::testutil::FixedClock::new(1_700_000_000);
        let now_fn = clock.now_fn();

        // Step 0: legacy single-source A establishes intel.txt (2 IPs) and legacy intel-last-sync.txt.
        let mut legacy = cfg_with_state(&dir);
        legacy.intel.source_url = src_a.url.clone();
        legacy.intel.min_entries = 1;
        legacy.intel.max_entries = 10;
        assert_eq!(cmd_sync_intel(&legacy, &now_fn), 0);
        let legacy_intel = fs::read(intel_txt_path(&legacy)).unwrap();
        let legacy_meta = fs::read(intel_meta_path(&legacy)).unwrap();
        assert_eq!(legacy_intel, b"192.0.2.1\n192.0.2.2\n");

        // Step 1: switch to multi-source [A, B] while A returns 503 and B returns 1 IP (>= min 1).
        // Old intel.txt and legacy intel-last-sync.txt must remain untouched, while B's snapshot is saved.
        a_mode.store(1, Ordering::SeqCst);
        let mut multi = cfg_with_state(&dir);
        multi.intel.min_entries = 1;
        multi.intel.max_entries = 10;
        multi.intel.sources = vec![
            IntelSourceCfg {
                name: "alpha".to_string(),
                source_url: src_a.url.clone(),
                min_entries: 1,
                max_entries: 10,
                enabled: true,
                ..IntelSourceCfg::default()
            },
            IntelSourceCfg {
                name: "beta".to_string(),
                source_url: src_b.url.clone(),
                min_entries: 1,
                max_entries: 10,
                enabled: true,
                ..IntelSourceCfg::default()
            },
        ];
        clock.add(60);
        assert_eq!(cmd_sync_intel(&multi, &now_fn), 0);
        assert_eq!(
            fs::read(intel_txt_path(&multi)).unwrap(),
            legacy_intel,
            "initial migration must not wipe legacy intel.txt when source A has no snapshot yet"
        );
        assert_eq!(
            fs::read(intel_meta_path(&multi)).unwrap(),
            legacy_meta,
            "legacy intel-last-sync.txt must stay untouched until cutover completes"
        );
        assert_eq!(
            read_snapshot_payload(&intel_source_snapshot_path(&multi, "beta")),
            b"203.0.113.1\n"
        );
        assert!(!Path::new(&format!("{}/beta.meta", intel_sources_dir(&multi))).exists());

        // Step 2: A recovers while B returns 503 (reusing its Step 1 snapshot) -> cutover completes.
        a_mode.store(0, Ordering::SeqCst);
        b_mode.store(1, Ordering::SeqCst);
        clock.add(60);
        assert_eq!(cmd_sync_intel(&multi, &now_fn), 0);
        assert_eq!(
            fs::read(intel_txt_path(&multi)).unwrap(),
            b"192.0.2.1\n192.0.2.2\n203.0.113.1\n"
        );
        let meta: serde_json::Value =
            serde_json::from_slice(&fs::read(intel_meta_path(&multi)).unwrap()).unwrap();
        assert_eq!(meta["ipv4"], 3);
        assert_eq!(meta["sources"][0]["status"], "updated");
        assert_eq!(meta["sources"][1]["status"], "kept_snapshot");
    }

    #[test]
    fn multi_source_rejects_snapshot_when_source_config_changes_and_redacts_error_urls() {
        let src_a_old = start_server(|_| HttpResp::body("192.0.2.1\n192.0.2.2\n"));
        let src_a_new_fail = start_server(|_| HttpResp::status(403));
        let src_b = start_server(|_| HttpResp::body("203.0.113.1\n203.0.113.2\n"));
        let commit_bad = start_server(|_| HttpResp::body("not-json"));

        let dir = TempDir::new("intel-multi-rebind");
        let clock = crate::testutil::FixedClock::new(1_700_000_000);
        let now_fn = clock.now_fn();

        // Round 1: alpha (old provider) and beta both succeed.
        let mut c = cfg_with_state(&dir);
        c.intel.min_entries = 1;
        c.intel.max_entries = 10;
        c.intel.sources = vec![
            IntelSourceCfg {
                name: "alpha".to_string(),
                source_url: src_a_old.url.clone(),
                min_entries: 1,
                max_entries: 10,
                enabled: true,
                ..IntelSourceCfg::default()
            },
            IntelSourceCfg {
                name: "beta".to_string(),
                source_url: src_b.url.clone(),
                min_entries: 1,
                max_entries: 10,
                enabled: true,
                ..IntelSourceCfg::default()
            },
        ];
        assert_eq!(cmd_sync_intel(&c, &now_fn), 0);
        assert_eq!(
            fs::read(intel_txt_path(&c)).unwrap(),
            b"192.0.2.1\n192.0.2.2\n203.0.113.1\n203.0.113.2\n"
        );

        // Round 2: keep name "alpha", switch source_url to a private URL that returns HTTP 403.
        // Old provider's 2 IPs must NOT be reused, and the private URL/query token must NOT leak.
        c.intel.sources[0].source_url = format!(
            "{}/private-feed-token/list.txt?api_key=supersecret99",
            src_a_new_fail.url
        );
        clock.add(60);
        assert_eq!(cmd_sync_intel(&c, &now_fn), 0);
        assert_eq!(
            fs::read(intel_txt_path(&c)).unwrap(),
            b"203.0.113.1\n203.0.113.2\n",
            "old provider IPs must not remain when source_url changed and new source failed"
        );
        let meta_raw = fs::read_to_string(intel_meta_path(&c)).unwrap();
        assert!(
            !meta_raw.contains("private-feed-token")
                && !meta_raw.contains("supersecret99")
                && !meta_raw.contains("127.0.0.1"),
            "intel-last-sync.txt leaked private URL: {}",
            meta_raw
        );
        let meta: serde_json::Value = serde_json::from_str(&meta_raw).unwrap();
        assert_eq!(meta["sources"][0]["status"], "failed_no_snapshot");
        assert_eq!(meta["sources"][0]["ipv4"], 0);
        assert_eq!(meta["sources"][0]["error"], "download failed: HTTP 403");
        assert_eq!(meta["sources"][1]["status"], "updated");

        // Round 3: changing commit_url on an already synced source also invalidates its old snapshot,
        // and unparseable commit JSON does not leak commit_url.
        c.intel.sources[0].source_url = format!("{}/{{commit}}/feed.txt", src_a_old.url);
        c.intel.sources[0].commit_url =
            format!("{}/secret-commit-api?token=commitsecret77", commit_bad.url);
        clock.add(60);
        assert_eq!(cmd_sync_intel(&c, &now_fn), 0);
        let meta_raw3 = fs::read_to_string(intel_meta_path(&c)).unwrap();
        assert!(
            !meta_raw3.contains("secret-commit-api") && !meta_raw3.contains("commitsecret77"),
            "intel-last-sync.txt leaked commit_url: {}",
            meta_raw3
        );
        let meta3: serde_json::Value = serde_json::from_str(&meta_raw3).unwrap();
        assert_eq!(meta3["sources"][0]["status"], "failed_no_snapshot");
        assert_eq!(
            meta3["sources"][0]["error"],
            "resolve commit failed: could not parse commit sha"
        );
    }

    #[test]
    fn multi_source_single_file_snapshot_is_self_verifying_and_rejects_tamper() {
        let src = IntelSourceCfg {
            name: "alpha".to_string(),
            source_url: "https://example.invalid/feed.txt".to_string(),
            min_entries: 1,
            max_entries: 10,
            enabled: true,
            ..IntelSourceCfg::default()
        };
        let dir = TempDir::new("intel-atomic-snap");
        let snap_path = dir.join("alpha.txt").to_string_lossy().to_string();
        let payload = b"192.0.2.1\n192.0.2.2\n";
        let sha = hex::encode(Sha256::digest(payload));
        write_source_snapshot(&snap_path, payload, &src, &sha).unwrap();

        // Valid single-file snapshot passes and returns canonical payload sha256.
        let (ips, got_sha) = read_validated_source_snapshot(&snap_path, &src).unwrap();
        assert_eq!(ips.len(), 2);
        assert_eq!(got_sha, sha);

        // Tampering with payload breaks payload_sha256 even when IPv4 syntax stays valid.
        let mut tampered = fs::read(&snap_path).unwrap();
        tampered.extend_from_slice(b"203.0.113.9\n");
        fs::write(&snap_path, &tampered).unwrap();
        let err = read_validated_source_snapshot(&snap_path, &src).unwrap_err();
        assert_eq!(err, "snapshot sha256 mismatch");

        // Headerless legacy/corrupt file is rejected.
        fs::write(&snap_path, payload).unwrap();
        let err2 = read_validated_source_snapshot(&snap_path, &src).unwrap_err();
        assert_eq!(err2, "missing or invalid snapshot header");
    }

    #[test]
    fn multi_source_meta_write_failure_returns_nonzero_and_desync_blocks_partial_cutover() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let a_mode = Arc::new(AtomicUsize::new(0));
        let b_mode = Arc::new(AtomicUsize::new(0));
        let a_ref = Arc::clone(&a_mode);
        let b_ref = Arc::clone(&b_mode);

        let src_a = start_server(move |_| match a_ref.load(Ordering::SeqCst) {
            0 => HttpResp::body("192.0.2.1\n192.0.2.2\n"),
            _ => HttpResp::status(503),
        });
        let src_b = start_server(move |_| match b_ref.load(Ordering::SeqCst) {
            0 => HttpResp::body("203.0.113.1\n"),
            _ => HttpResp::body("203.0.113.1\n203.0.113.2\n"),
        });

        let dir = TempDir::new("intel-meta-desync");
        let clock = crate::testutil::FixedClock::new(1_700_000_000);
        let now_fn = clock.now_fn();

        let mut c = cfg_with_state(&dir);
        c.intel.min_entries = 1;
        c.intel.max_entries = 10;
        c.intel.sources = vec![
            IntelSourceCfg {
                name: "alpha".to_string(),
                source_url: src_a.url.clone(),
                min_entries: 1,
                max_entries: 10,
                enabled: true,
                ..IntelSourceCfg::default()
            },
            IntelSourceCfg {
                name: "beta".to_string(),
                source_url: src_b.url.clone(),
                min_entries: 1,
                max_entries: 10,
                enabled: true,
                ..IntelSourceCfg::default()
            },
        ];

        // Round 1: clean 3-entry sync establishes synchronized intel.txt and intel-last-sync.txt.
        assert_eq!(cmd_sync_intel(&c, &now_fn), 0);
        let meta_v1 = fs::read(intel_meta_path(&c)).unwrap();
        assert!(prior_meta_is_multi_source(&c));

        // Round 2: force intel-last-sync.txt replace to fail (directory at target -> EISDIR)
        // while beta grows to 2 entries (merged=4). Command must return non-zero (1).
        fs::remove_file(intel_meta_path(&c)).unwrap();
        fs::create_dir(intel_meta_path(&c)).unwrap();
        b_mode.store(1, Ordering::SeqCst);
        clock.add(60);
        assert_eq!(
            cmd_sync_intel(&c, &now_fn),
            1,
            "failed intel-last-sync.txt write must return non-zero"
        );
        let intel_v2 = fs::read(intel_txt_path(&c)).unwrap();
        assert_eq!(
            intel_v2,
            b"192.0.2.1\n192.0.2.2\n203.0.113.1\n203.0.113.2\n"
        );

        // Round 3: restore the stale 3-entry meta_v1 alongside the 4-entry intel_v2 (simulating
        // a failed atomic replace of an existing status file). Hash mismatch must invalidate
        // prior_meta_is_multi_source so a partial tick (alpha missing/503, beta ok) cannot shrink intel.txt.
        fs::remove_dir(intel_meta_path(&c)).unwrap();
        fs::write(intel_meta_path(&c), &meta_v1).unwrap();
        assert!(
            !prior_meta_is_multi_source(&c),
            "stale meta whose sha256 disagrees with intel.txt must not be trusted"
        );
        fs::remove_file(intel_source_snapshot_path(&c, "alpha")).unwrap();
        a_mode.store(1, Ordering::SeqCst);
        clock.add(60);
        assert_eq!(cmd_sync_intel(&c, &now_fn), 0);
        assert_eq!(
            fs::read(intel_txt_path(&c)).unwrap(),
            intel_v2,
            "desynced status must protect existing 4-entry intel.txt until all sources have snapshots"
        );

        // Round 4: alpha recovers -> intel.txt and intel-last-sync.txt re-synchronize cleanly.
        a_mode.store(0, Ordering::SeqCst);
        clock.add(60);
        assert_eq!(cmd_sync_intel(&c, &now_fn), 0);
        assert!(prior_meta_is_multi_source(&c));
        let meta_v4: serde_json::Value =
            serde_json::from_slice(&fs::read(intel_meta_path(&c)).unwrap()).unwrap();
        assert_eq!(meta_v4["ipv4"], 4);
    }
}
