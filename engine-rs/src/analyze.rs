// analyze.rs — unprivileged Web behavior analyzer (G2 shadow mode).
//
// Reads privacy-trimmed Caddy/Nginx JSON access logs with a persisted
// (inode, byte_offset) cursor, evaluates five orthogonal statistical dimensions
// using fixed-size O(1) buckets with conservative boundary intervals, and
// emits shadow decisions + local review candidates without ever touching
// nftables, fail2ban jails, or the live AbuseIPDB report queue.

use crate::allow::{canon_ip, load_allowlist, Allowlist};
use crate::config::{load_config, load_config_at, AnalyzerCfg, Config};
use crate::filelock::acquire_file_lock;
use crate::queue::is_reportable_ip;
use crate::util::{io_err, logf, mkdir_mode, open_append_mode, save_json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Seek, SeekFrom, Write};
use std::net::IpAddr;
use std::path::Path;

const STATE_VERSION: u32 = 1;
const SEEN_ID_CAP: usize = 4096;
const OBSERVE_DEDUPE_CAP: usize = 4096;
const ACTIVE_WINDOW_LEDGER_CAP: usize = 4096;

const WIN_60S_MS: i64 = 60_000;
const BUCKET_5S_MS: i64 = 5_000;
const WIN_120S_MS: i64 = 120_000;
const BUCKET_10S_MS: i64 = 10_000;
const WIN_600S_MS: i64 = 600_000;

const SPAN_30S_MS: i64 = 30_000;
const SPAN_10S_MS: i64 = 10_000;

const BAN_SHORT_MS: i64 = 15 * 60 * 1_000; // 15m
const BAN_MEDIUM_MS: i64 = 24 * 3_600 * 1_000; // 24h
const BAN_LONG_MS: i64 = 90 * 86_400 * 1_000; // 90d
const OFFENSE_RESET_MS: i64 = 30 * 86_400 * 1_000; // 30d
const REPORT_COOLDOWN_MS: i64 = 600_000; // 10m
const HOUR_MS: i64 = 3_600_000;

pub const UNATTRIBUTED_SITE_ID: &str = "_unattributed_";
pub const HOST_SCOPE_SITE_ID: &str = "_host_";

// --- fixed-size O(1) window primitives ---------------------------------------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Bucket {
    /// Epoch bucket slot = ts_ms / bucket_width_ms.
    slot: u32,
    count: u32,
    /// Relative offsets within the bucket [0, bucket_width_ms - 1].
    first_off_ms: u16,
    last_off_ms: u16,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WindowBounds {
    pub min_count: u32,
    pub max_count: u32,
    pub min_span_ms: i64,
    pub max_span_ms: i64,
}

/// 13-slot fixed ring covers 12 full bucket widths plus 1 straddling edge slot
/// without ever overwriting the oldest overlapping bucket at query time.
#[derive(Clone, Copy, Debug)]
struct FixedWindow<const N: usize> {
    buckets: [Bucket; N],
}

impl<const N: usize> Default for FixedWindow<N> {
    fn default() -> Self {
        Self {
            buckets: [Bucket::default(); N],
        }
    }
}

impl<const N: usize> FixedWindow<N> {
    fn clear(&mut self) {
        self.buckets = [Bucket::default(); N];
    }

    fn record(&mut self, ts_ms: i64, width_ms: i64) {
        if ts_ms < 0 || width_ms <= 0 {
            return;
        }
        let slot_i64 = ts_ms / width_ms;
        if slot_i64 < 0 || slot_i64 > u32::MAX as i64 {
            return;
        }
        let slot = slot_i64 as u32;
        let off = (ts_ms % width_ms) as u16;
        let idx = (slot as usize) % N;
        let b = &mut self.buckets[idx];
        if b.count == 0 || b.slot != slot {
            *b = Bucket {
                slot,
                count: 1,
                first_off_ms: off,
                last_off_ms: off,
            };
        } else {
            b.count = b.count.saturating_add(1);
            if off < b.first_off_ms {
                b.first_off_ms = off;
            }
            if off > b.last_off_ms {
                b.last_off_ms = off;
            }
        }
    }

    /// Computes mathematically tight conservative [min, max] bounds for count
    /// and span over the half-open rolling window (now_ms - window_ms, now_ms].
    fn query(&self, now_ms: i64, window_ms: i64, width_ms: i64) -> WindowBounds {
        let start_ms = now_ms - window_ms;
        let mut min_count: u32 = 0;
        let mut max_count: u32 = 0;
        let mut earliest_guaranteed = i64::MAX;
        let mut earliest_possible = i64::MAX;
        let mut latest_guaranteed = i64::MIN;
        let mut latest_possible = i64::MIN;

        for b in &self.buckets {
            if b.count == 0 {
                continue;
            }
            let base = (b.slot as i64) * width_ms;
            let first_ts = base + (b.first_off_ms as i64);
            let last_ts = base + (b.last_off_ms as i64);
            if last_ts <= start_ms || first_ts > now_ms {
                continue;
            }
            if first_ts > start_ms && last_ts <= now_ms {
                // Fully inside (start_ms, now_ms].
                min_count = min_count.saturating_add(b.count);
                max_count = max_count.saturating_add(b.count);
                earliest_guaranteed = earliest_guaranteed.min(first_ts);
                earliest_possible = earliest_possible.min(first_ts);
                latest_guaranteed = latest_guaranteed.max(last_ts);
                latest_possible = latest_possible.max(last_ts);
            } else if first_ts <= start_ms && last_ts > start_ms && last_ts <= now_ms {
                // Straddles left boundary: at least 1 inside (last_ts), at least 1 outside (first_ts).
                min_count = min_count.saturating_add(1);
                max_count = max_count.saturating_add(b.count.saturating_sub(1));
                earliest_guaranteed = earliest_guaranteed.min(last_ts);
                let bucket_earliest_possible = if b.count == 2 {
                    last_ts
                } else {
                    start_ms + 1
                };
                earliest_possible = earliest_possible.min(bucket_earliest_possible);
                latest_guaranteed = latest_guaranteed.max(last_ts);
                latest_possible = latest_possible.max(last_ts);
            } else {
                // Out-of-order right boundary straddle: treat conservatively.
                if first_ts > start_ms {
                    min_count = min_count.saturating_add(1);
                    earliest_guaranteed = earliest_guaranteed.min(first_ts);
                    earliest_possible = earliest_possible.min(first_ts);
                    latest_guaranteed = latest_guaranteed.max(first_ts);
                } else {
                    earliest_possible = earliest_possible.min(start_ms + 1);
                }
                max_count = max_count.saturating_add(b.count.saturating_sub(1));
                latest_possible = latest_possible.max(now_ms);
            }
        }

        let min_span_ms = if min_count >= 2 && latest_guaranteed > earliest_guaranteed {
            latest_guaranteed - earliest_guaranteed
        } else {
            0
        };
        let max_span_ms = if max_count >= 2 && latest_possible > earliest_possible {
            latest_possible - earliest_possible
        } else {
            0
        };

        WindowBounds {
            min_count,
            max_count,
            min_span_ms,
            max_span_ms,
        }
    }
}

/// Fixed-capacity exact timestamp ring for 600s half-open (t - 600s, t] rules.
#[derive(Clone, Copy, Debug)]
struct TimeRing<const N: usize> {
    ts: [i64; N],
    len: u8,
}

impl<const N: usize> Default for TimeRing<N> {
    fn default() -> Self {
        Self {
            ts: [0; N],
            len: 0,
        }
    }
}

impl<const N: usize> TimeRing<N> {
    fn clear(&mut self) {
        self.len = 0;
    }

    fn record(&mut self, ts_ms: i64, window_ms: i64) {
        let cutoff = ts_ms - window_ms;
        let mut kept = 0usize;
        for i in 0..(self.len as usize) {
            if self.ts[i] > cutoff {
                self.ts[kept] = self.ts[i];
                kept += 1;
            }
        }
        if kept == N {
            // Drop oldest slot so the newest N events stay tracked.
            let mut min_i = 0usize;
            for i in 1..N {
                if self.ts[i] < self.ts[min_i] {
                    min_i = i;
                }
            }
            for i in min_i..(N - 1) {
                self.ts[i] = self.ts[i + 1];
            }
            self.ts[N - 1] = ts_ms;
            self.len = N as u8;
        } else {
            self.ts[kept] = ts_ms;
            self.len = (kept + 1) as u8;
        }
    }

    fn stats_in(&self, now_ms: i64, window_ms: i64) -> (u32, i64) {
        let cutoff = now_ms - window_ms;
        let mut count: u32 = 0;
        let mut min_ts = i64::MAX;
        let mut max_ts = i64::MIN;
        for i in 0..(self.len as usize) {
            let t = self.ts[i];
            if t > cutoff && t <= now_ms {
                count += 1;
                if t < min_ts {
                    min_ts = t;
                }
                if t > max_ts {
                    max_ts = t;
                }
            }
        }
        let span = if count >= 2 { max_ts - min_ts } else { 0 };
        (count, span)
    }
}

/// Fixed-size per-key sliding state: zero Vec/HashMap/String heap allocations.
#[derive(Clone, Copy, Debug, Default)]
pub struct KeyState {
    ord_good: FixedWindow<13>,
    not_found: FixedWindow<13>,
    rate_limit: FixedWindow<13>,
    trap60: FixedWindow<13>,
    auth_fail: FixedWindow<13>,
    write_ok: FixedWindow<13>,
    trap_h1: TimeRing<5>,
    trap_h2: TimeRing<5>,
    bad_host: TimeRing<16>,
    old_probe_h1: TimeRing<5>,
    old_probe_h2: TimeRing<5>,
}

impl KeyState {
    fn clear_detection_windows(&mut self) {
        self.ord_good.clear();
        self.not_found.clear();
        self.rate_limit.clear();
        self.trap60.clear();
        self.auth_fail.clear();
        self.write_ok.clear();
        self.trap_h1.clear();
        self.trap_h2.clear();
        self.bad_host.clear();
    }
}

/// Fixed 16-byte compact site identifier (zero heap allocation in LRU key).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct CompactSiteId([u8; 16]);

impl CompactSiteId {
    fn from_str(site_id: &str) -> Self {
        let mut buf = [0u8; 16];
        let s = if site_id.is_empty() {
            UNATTRIBUTED_SITE_ID
        } else {
            site_id
        };
        if s.len() <= 16 {
            buf[..s.len()].copy_from_slice(s.as_bytes());
        } else {
            let sum = Sha256::digest(s.as_bytes());
            let hex_s = hex::encode(sum);
            buf[0] = b'h';
            buf[1] = b'_';
            buf[2..16].copy_from_slice(&hex_s.as_bytes()[..14]);
        }
        Self(buf)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct StateKey {
    site: CompactSiteId,
    ip: IpAddr,
}

#[derive(Clone, Copy, Debug)]
struct LruNode {
    key: StateKey,
    val: KeyState,
    prev: usize,
    next: usize,
}

const NONE_IDX: usize = usize::MAX;

/// Bounded O(1) LRU table with deterministic memory ceiling.
struct FixedLru {
    cap: usize,
    nodes: Vec<LruNode>,
    index: HashMap<StateKey, usize>,
    head: usize, // most recently used
    tail: usize, // least recently used
}

impl FixedLru {
    fn new(cap: usize) -> Self {
        let cap = cap.max(1);
        Self {
            cap,
            nodes: Vec::new(),
            index: HashMap::new(),
            head: NONE_IDX,
            tail: NONE_IDX,
        }
    }

    fn detach(&mut self, idx: usize) {
        let prev = self.nodes[idx].prev;
        let next = self.nodes[idx].next;
        if prev != NONE_IDX {
            self.nodes[prev].next = next;
        } else {
            self.head = next;
        }
        if next != NONE_IDX {
            self.nodes[next].prev = prev;
        } else {
            self.tail = prev;
        }
        self.nodes[idx].prev = NONE_IDX;
        self.nodes[idx].next = NONE_IDX;
    }

    fn push_front(&mut self, idx: usize) {
        self.nodes[idx].prev = NONE_IDX;
        self.nodes[idx].next = self.head;
        if self.head != NONE_IDX {
            self.nodes[self.head].prev = idx;
        } else {
            self.tail = idx;
        }
        self.head = idx;
    }

    fn get_or_insert_mut(&mut self, key: StateKey) -> &mut KeyState {
        if let Some(&idx) = self.index.get(&key) {
            if self.head != idx {
                self.detach(idx);
                self.push_front(idx);
            }
            return &mut self.nodes[idx].val;
        }
        if self.nodes.len() < self.cap {
            let idx = self.nodes.len();
            self.nodes.push(LruNode {
                key,
                val: KeyState::default(),
                prev: NONE_IDX,
                next: NONE_IDX,
            });
            self.index.insert(key, idx);
            self.push_front(idx);
            &mut self.nodes[idx].val
        } else {
            let evict_idx = self.tail;
            let old_key = self.nodes[evict_idx].key;
            self.index.remove(&old_key);
            self.detach(evict_idx);
            self.nodes[evict_idx].key = key;
            self.nodes[evict_idx].val = KeyState::default();
            self.index.insert(key, evict_idx);
            self.push_front(evict_idx);
            &mut self.nodes[evict_idx].val
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn clear_windows_for_ip(&mut self, ip: IpAddr) {
        for node in &mut self.nodes {
            if node.key.ip == ip {
                node.val.clear_detection_windows();
            }
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.nodes.len()
    }
}

// --- parsed log event --------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceKind {
    Direct,
    TrustedProxy,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proto {
    H1,
    H2,
    Other,
}

impl Proto {
    fn transport_str(self) -> &'static str {
        match self {
            Proto::H1 => "HTTP/1.1",
            Proto::H2 => "HTTP/2.0",
            Proto::Other => "HTTP",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrapKind {
    None,
    Candidate,
    Confirmed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MethodClass {
    Safe,
    Write,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatusClass {
    S2xx,
    S3xx,
    S401,
    S403,
    S404,
    S429,
    S4xx,
    S5xx,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EventClass {
    TrapHit,
    BadHost,
    RateLimitHit,
    AuthFail,
    NotFound,
    GoodWrite,
    GoodRead,
    Neutral,
}

#[derive(Clone, Debug)]
pub struct ParsedEvent {
    pub ts_ms: i64,
    pub ip: IpAddr,
    pub proto: Proto,
    pub site_id: String,
    pub source_kind: SourceKind,
    pub trap: TrapKind,
    pub bad_host: bool,
    pub method_class: MethodClass,
    pub status_class: StatusClass,
    pub old_probe: bool,
    pub log_inode: u64,
    pub line_offset: u64,
}

#[derive(serde::Deserialize, Default)]
struct RawRequest {
    #[serde(default)]
    client_ip: String,
    #[serde(default)]
    proto: String,
}

#[derive(serde::Deserialize)]
struct RawLogLine {
    ts: Option<f64>,
    #[serde(default)]
    client_ip: String,
    #[serde(default)]
    proto: String,
    #[serde(default)]
    request: Option<RawRequest>,
    #[serde(default)]
    status: Option<u16>,
    #[serde(default)]
    caddy_abuseguard_site: String,
    #[serde(default)]
    caddy_abuseguard_probe: String,
    #[serde(default)]
    site_id: String,
    #[serde(default)]
    source_kind: String,
    #[serde(default)]
    trap: String,
    #[serde(default)]
    bad_host: serde_json::Value,
    #[serde(default)]
    method_class: String,
    #[serde(default)]
    status_class: String,
}

pub fn parse_log_line(line: &str, log_inode: u64, line_offset: u64) -> Option<ParsedEvent> {
    let raw: RawLogLine = serde_json::from_str(line.trim()).ok()?;
    if raw.caddy_abuseguard_site != "protected" {
        return None;
    }
    let ts_f = raw.ts?;
    if !ts_f.is_finite() || ts_f <= 0.0 {
        return None;
    }
    let ts_ms = (ts_f * 1000.0).round() as i64;

    let raw_ip = if !raw.client_ip.is_empty() {
        raw.client_ip.as_str()
    } else if let Some(ref r) = raw.request {
        r.client_ip.as_str()
    } else {
        ""
    };
    let ip = canon_ip(raw_ip.trim())?;

    let raw_proto = if !raw.proto.is_empty() {
        raw.proto.as_str()
    } else if let Some(ref r) = raw.request {
        r.proto.as_str()
    } else {
        ""
    };
    let proto = match raw_proto {
        "HTTP/1.0" | "HTTP/1.1" => Proto::H1,
        "HTTP/2" | "HTTP/2.0" => Proto::H2,
        _ => Proto::Other,
    };

    let site_id = raw.site_id.trim().to_string();
    let source_kind = match raw.source_kind.as_str() {
        "direct" => SourceKind::Direct,
        "trusted_proxy" => SourceKind::TrustedProxy,
        _ => SourceKind::Unknown,
    };
    let trap = match raw.trap.as_str() {
        "confirmed_trap" => TrapKind::Confirmed,
        "candidate" => TrapKind::Candidate,
        _ => TrapKind::None,
    };
    let bad_host = match raw.bad_host {
        serde_json::Value::Bool(b) => b,
        serde_json::Value::String(ref s) => s == "1" || s.eq_ignore_ascii_case("true"),
        serde_json::Value::Number(ref n) => n.as_i64() == Some(1),
        _ => false,
    };
    let method_class = match raw.method_class.as_str() {
        "safe" => MethodClass::Safe,
        "write" => MethodClass::Write,
        _ => MethodClass::Unknown,
    };
    let status_class = if !raw.status_class.is_empty() {
        match raw.status_class.as_str() {
            "2xx" => StatusClass::S2xx,
            "3xx" => StatusClass::S3xx,
            "401" => StatusClass::S401,
            "403" => StatusClass::S403,
            "404" => StatusClass::S404,
            "429" => StatusClass::S429,
            "4xx" => StatusClass::S4xx,
            "5xx" => StatusClass::S5xx,
            _ => StatusClass::Other,
        }
    } else if let Some(code) = raw.status {
        match code {
            200..=299 => StatusClass::S2xx,
            300..=399 => StatusClass::S3xx,
            401 => StatusClass::S401,
            403 => StatusClass::S403,
            404 => StatusClass::S404,
            429 => StatusClass::S429,
            400..=499 => StatusClass::S4xx,
            500..=599 => StatusClass::S5xx,
            _ => StatusClass::Other,
        }
    } else {
        StatusClass::Other
    };

    Some(ParsedEvent {
        ts_ms,
        ip,
        proto,
        site_id,
        source_kind,
        trap,
        bad_host,
        method_class,
        status_class,
        old_probe: raw.caddy_abuseguard_probe == "web-probe",
        log_inode,
        line_offset,
    })
}

fn classify_event(ev: &ParsedEvent) -> EventClass {
    if ev.trap == TrapKind::Confirmed {
        return EventClass::TrapHit;
    }
    if ev.bad_host {
        return EventClass::BadHost;
    }
    if ev.status_class == StatusClass::S429 {
        return EventClass::RateLimitHit;
    }
    if ev.method_class == MethodClass::Write
        && matches!(ev.status_class, StatusClass::S401 | StatusClass::S403)
    {
        return EventClass::AuthFail;
    }
    if ev.status_class == StatusClass::S404 {
        return EventClass::NotFound;
    }
    if ev.method_class == MethodClass::Write
        && matches!(ev.status_class, StatusClass::S2xx | StatusClass::S3xx)
    {
        return EventClass::GoodWrite;
    }
    if ev.method_class == MethodClass::Safe
        && matches!(ev.status_class, StatusClass::S2xx | StatusClass::S3xx)
    {
        return EventClass::GoodRead;
    }
    EventClass::Neutral
}

// --- persisted ledger & emitted JSONL records --------------------------------

#[derive(serde::Serialize, serde::Deserialize, Default, Debug, Clone, PartialEq, Eq)]
pub struct LogCursor {
    #[serde(default)]
    pub inode: u64,
    #[serde(default)]
    pub offset: u64,
}

#[derive(serde::Serialize, serde::Deserialize, Default, Debug, Clone)]
pub struct BanLedgerEntry {
    #[serde(default)]
    pub sim_ban_until_ms: i64,
    #[serde(default)]
    pub offenses: u32,
    #[serde(default)]
    pub last_offense_ms: i64,
}

#[derive(serde::Serialize, serde::Deserialize, Default, Debug, Clone)]
pub struct ActiveTrapWindow {
    #[serde(default)]
    pub trap_h1: Vec<i64>,
    #[serde(default)]
    pub trap_h2: Vec<i64>,
    #[serde(default)]
    pub bad_host: Vec<i64>,
    #[serde(default)]
    pub old_probe_h1: Vec<i64>,
    #[serde(default)]
    pub old_probe_h2: Vec<i64>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct PersistedState {
    #[serde(default = "state_version")]
    pub version: u32,
    #[serde(default)]
    pub cursor: LogCursor,
    #[serde(default)]
    pub ban_ledger: BTreeMap<String, BanLedgerEntry>,
    #[serde(default)]
    pub report_cooldown_ms: BTreeMap<String, i64>,
    #[serde(default)]
    pub old_ban_until_ms: BTreeMap<String, i64>,
    /// Bounded 600s in-flight trap/bad_host timestamps so restarts and `--once`
    /// invocations never lose partially accumulated 10-minute evidence.
    #[serde(default)]
    pub active_windows: BTreeMap<String, ActiveTrapWindow>,
    #[serde(default)]
    pub seen_decision_ids: VecDeque<String>,
    #[serde(default)]
    pub observe_dedupe: VecDeque<String>,
}

fn state_version() -> u32 {
    STATE_VERSION
}

impl Default for PersistedState {
    fn default() -> Self {
        Self {
            version: STATE_VERSION,
            cursor: LogCursor::default(),
            ban_ledger: BTreeMap::new(),
            report_cooldown_ms: BTreeMap::new(),
            old_ban_until_ms: BTreeMap::new(),
            active_windows: BTreeMap::new(),
            seen_decision_ids: VecDeque::new(),
            observe_dedupe: VecDeque::new(),
        }
    }
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct DecisionRecord {
    pub decision_id: String,
    pub mode: String,
    pub action: String, // "shadow_ban" | "observe_only" | "old_only_inferred"
    pub site_id: String,
    pub ip: String,
    pub rule: String,
    pub tier: String, // "ag-web-short" | "ag-web-medium" | "ag-web-long" | "legacy-probe-90d"
    pub offense_count: u32,
    pub ts_ms: i64,
    pub sim_ban_until_ms: i64,
    pub hour_bucket: i64,
    /// Log-inferred legacy probe outcome ("inferred_web_probe" | "none"),
    /// distinct from live fail2ban-rs jail enforcement.
    pub old_decision: String,
    /// Live fail2ban jail enforcement state when externally reconciled; None
    /// during pure log-based Shadow analysis.
    #[serde(default)]
    pub old_jail_enforced: Option<bool>,
    pub truncated_by_old: bool,
    pub human_label: String, // "unknown" | "benign" | "malicious"
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ReportCandidateRecord {
    pub decision_id: String,
    pub site_id: String,
    pub ip: String,
    pub profile: String,
    pub failures: u32,
    pub window: String,
    pub transport: String,
    pub port: u16,
    pub ts_ms: i64,
    pub review_status: String, // "pending_review"
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct LabelEntry {
    pub decision_id: String,
    pub human_label: String,
}

#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub struct PassStats {
    pub lines_read: u64,
    pub events_parsed: u64,
    pub skipped_source_trusted: u64,
    pub skipped_source_unknown: u64,
    pub skipped_missing_site_id: u64,
    pub skipped_allowlisted: u64,
    pub suppressed_while_banned: u64,
    pub ambiguous_boundary_skips: u64,
    pub decisions_emitted: u64,
    pub decisions_deduped: u64,
    pub observe_only_emitted: u64,
    pub old_only_inferred_emitted: u64,
    pub candidates_emitted: u64,
    pub candidates_deduped: u64,
}

// --- analyzer core -----------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RuleKind {
    D1a,
    D1b,
    D2Trap,
    D2Pure,
    D3,
    D4,
    D5,
}

impl RuleKind {
    fn as_str(self) -> &'static str {
        match self {
            RuleKind::D1a => "d1a",
            RuleKind::D1b => "d1b",
            RuleKind::D2Trap => "d2_1",
            RuleKind::D2Pure => "d2_2",
            RuleKind::D3 => "d3",
            RuleKind::D4 => "d4",
            RuleKind::D5 => "d5",
        }
    }

    fn tier_and_duration(self, prior_offenses: u32) -> (&'static str, i64) {
        match self {
            RuleKind::D1a | RuleKind::D1b => {
                if prior_offenses == 0 {
                    ("ag-web-medium", BAN_MEDIUM_MS)
                } else {
                    ("ag-web-long", BAN_LONG_MS)
                }
            }
            RuleKind::D2Trap | RuleKind::D2Pure | RuleKind::D3 | RuleKind::D4 | RuleKind::D5 => {
                if prior_offenses == 0 {
                    ("ag-web-short", BAN_SHORT_MS)
                } else {
                    ("ag-web-medium", BAN_MEDIUM_MS)
                }
            }
        }
    }
}

pub fn compute_decision_id(
    site_id: &str,
    ip: &str,
    rule: &str,
    ts_ms: i64,
    log_inode: u64,
    line_offset: u64,
) -> String {
    let payload = format!(
        "v1|{}|{}|{}|{}|{}|{}",
        site_id, ip, rule, ts_ms, log_inode, line_offset
    );
    let sum = Sha256::digest(payload.as_bytes());
    hex::encode(sum)[..24].to_string()
}

pub struct Analyzer {
    cfg: AnalyzerCfg,
    allowlist: Option<Allowlist>,
    lru: FixedLru,
    pub state: PersistedState,
    seen_set: HashSet<String>,
    written_decisions: HashSet<String>,
    written_candidates: HashSet<String>,
    observe_set: HashSet<String>,
    pub stats: PassStats,
}

impl Analyzer {
    pub fn new(cfg: AnalyzerCfg, allowlist: Option<Allowlist>, state: PersistedState) -> Self {
        let mut lru = FixedLru::new(cfg.lru_capacity);
        // Rehydrate in-flight 600s trap / bad_host windows from persisted ledger.
        for (ledger_key, win) in &state.active_windows {
            if let Some((site_id, ip_s)) = ledger_key.split_once('|') {
                if let Some(ip) = canon_ip(ip_s) {
                    let st = lru.get_or_insert_mut(StateKey {
                        site: CompactSiteId::from_str(site_id),
                        ip,
                    });
                    for &ts in &win.trap_h1 {
                        st.trap_h1.record(ts, WIN_600S_MS);
                        st.trap60.record(ts, BUCKET_5S_MS);
                    }
                    for &ts in &win.trap_h2 {
                        st.trap_h2.record(ts, WIN_600S_MS);
                        st.trap60.record(ts, BUCKET_5S_MS);
                    }
                    for &ts in &win.bad_host {
                        st.bad_host.record(ts, WIN_600S_MS);
                    }
                    for &ts in &win.old_probe_h1 {
                        st.old_probe_h1.record(ts, WIN_600S_MS);
                    }
                    for &ts in &win.old_probe_h2 {
                        st.old_probe_h2.record(ts, WIN_600S_MS);
                    }
                }
            }
        }
        let seen_set: HashSet<String> = state.seen_decision_ids.iter().cloned().collect();
        let observe_set: HashSet<String> = state.observe_dedupe.iter().cloned().collect();
        Self {
            cfg,
            allowlist,
            lru,
            state,
            seen_set,
            written_decisions: HashSet::new(),
            written_candidates: HashSet::new(),
            observe_set,
            stats: PassStats::default(),
        }
    }

    pub fn hydrate_written_ids(&mut self, decisions_path: &str, candidates_path: &str) {
        // Keep file-present IDs separate from seen_set (which only records fully
        // checkpointed decisions) so a crash between writing decisions.jsonl and
        // report-candidates.jsonl still completes the missing candidate once.
        for id in scan_jsonl_decision_ids(decisions_path) {
            self.written_decisions.insert(id);
        }
        for id in scan_jsonl_decision_ids(candidates_path) {
            self.written_candidates.insert(id);
        }
    }

    fn record_seen_id(&mut self, id: String) {
        if self.seen_set.insert(id.clone()) {
            self.state.seen_decision_ids.push_back(id);
            while self.state.seen_decision_ids.len() > SEEN_ID_CAP {
                if let Some(old) = self.state.seen_decision_ids.pop_front() {
                    self.seen_set.remove(&old);
                }
            }
        }
    }

    fn record_observe_key(&mut self, key: String) -> bool {
        if !self.observe_set.insert(key.clone()) {
            return false;
        }
        self.state.observe_dedupe.push_back(key);
        while self.state.observe_dedupe.len() > OBSERVE_DEDUPE_CAP {
            if let Some(old) = self.state.observe_dedupe.pop_front() {
                self.observe_set.remove(&old);
            }
        }
        true
    }

    fn rule_enabled(&self, site_id: &str, rule: RuleKind) -> bool {
        let ov = self.cfg.sites.get(site_id);
        match rule {
            RuleKind::D1a | RuleKind::D1b | RuleKind::D2Trap => true,
            RuleKind::D2Pure => ov
                .and_then(|s| s.d2_pure_enabled)
                .unwrap_or(self.cfg.d2_pure_enabled),
            RuleKind::D3 => ov
                .and_then(|s| s.d3_enabled)
                .unwrap_or(self.cfg.d3_enabled),
            RuleKind::D4 => ov
                .and_then(|s| s.d4_enabled)
                .unwrap_or(self.cfg.d4_enabled),
            RuleKind::D5 => ov
                .and_then(|s| s.d5_enabled)
                .unwrap_or(self.cfg.d5_enabled),
        }
    }

    /// Simulates / applies an explicit unban or allowlist addition: clears
    /// active suppression and unfinished windows while preserving cursor,
    /// decision_id dedupe history, and report cooldowns.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn apply_unban(&mut self, ip: IpAddr) {
        let ip_s = ip.to_string();
        let suffix = format!("|{}", ip_s);
        for (k, entry) in &mut self.state.ban_ledger {
            if k.ends_with(&suffix) {
                entry.sim_ban_until_ms = 0;
            }
        }
        self.state.active_windows.retain(|k, _| !k.ends_with(&suffix));
        self.lru.clear_windows_for_ip(ip);
    }

    fn maybe_emit_old_only_inferred(
        &mut self,
        ev: &ParsedEvent,
        ip_str: &str,
        old_newly_triggered: bool,
    ) -> Option<DecisionRecord> {
        if !old_newly_triggered {
            return None;
        }
        let site_label = if ev.site_id.is_empty() {
            UNATTRIBUTED_SITE_ID
        } else {
            ev.site_id.as_str()
        };
        let decision_id = compute_decision_id(
            site_label,
            ip_str,
            "old_web_probe",
            ev.ts_ms,
            ev.log_inode,
            ev.line_offset,
        );
        if self.written_decisions.contains(&decision_id) || self.seen_set.contains(&decision_id) {
            self.stats.decisions_deduped += 1;
            self.record_seen_id(decision_id);
            return None;
        }
        self.stats.old_only_inferred_emitted += 1;
        self.record_seen_id(decision_id.clone());
        Some(DecisionRecord {
            decision_id,
            mode: "shadow".to_string(),
            action: "old_only_inferred".to_string(),
            site_id: site_label.to_string(),
            ip: ip_str.to_string(),
            rule: "old_web_probe".to_string(),
            tier: "legacy-probe-90d".to_string(),
            offense_count: 1,
            ts_ms: ev.ts_ms,
            sim_ban_until_ms: ev.ts_ms + BAN_LONG_MS,
            hour_bucket: ev.ts_ms / HOUR_MS,
            old_decision: "inferred_web_probe".to_string(),
            old_jail_enforced: None,
            truncated_by_old: false,
            human_label: "unknown".to_string(),
        })
    }

    pub fn process_event(
        &mut self,
        ev: &ParsedEvent,
    ) -> (Option<DecisionRecord>, Option<ReportCandidateRecord>) {
        // Fail-safe: unreadable or invalid allowlist pauses all new decisions/candidates.
        let allow = match &self.allowlist {
            Some(a) => a,
            None => return (None, None),
        };

        let ip_str = ev.ip.to_string();
        if allow.contains(&ip_str) {
            self.stats.skipped_allowlisted += 1;
            return (None, None);
        }

        // Track log-inferred legacy probe timeline purely for Shadow comparison metadata
        // (distinct from live fail2ban-rs jail enforcement).
        let mut old_just_triggered = false;
        let old_ledger_key = format!("{}|{}", HOST_SCOPE_SITE_ID, ip_str);
        if ev.old_probe {
            let old_key = StateKey {
                site: CompactSiteId::from_str(HOST_SCOPE_SITE_ID),
                ip: ev.ip,
            };
            let st_copy = {
                let st = self.lru.get_or_insert_mut(old_key);
                match ev.proto {
                    Proto::H1 => {
                        st.old_probe_h1.record(ev.ts_ms, WIN_600S_MS);
                        if st.old_probe_h1.stats_in(ev.ts_ms, WIN_600S_MS).0 >= 5 {
                            old_just_triggered = true;
                            st.old_probe_h1.clear();
                        }
                    }
                    Proto::H2 => {
                        st.old_probe_h2.record(ev.ts_ms, WIN_600S_MS);
                        if st.old_probe_h2.stats_in(ev.ts_ms, WIN_600S_MS).0 >= 5 {
                            old_just_triggered = true;
                            st.old_probe_h2.clear();
                        }
                    }
                    Proto::Other => {}
                }
                *st
            };
            self.sync_active_window(&old_ledger_key, &st_copy);
        }
        let prior_old_ban = self
            .state
            .old_ban_until_ms
            .get(&ip_str)
            .copied()
            .unwrap_or(0);
        let truncated_by_old = prior_old_ban > ev.ts_ms;
        let old_newly_triggered = old_just_triggered && prior_old_ban <= ev.ts_ms;
        if old_newly_triggered {
            self.state
                .old_ban_until_ms
                .insert(ip_str.clone(), ev.ts_ms + BAN_LONG_MS);
        }
        let old_decision = if old_just_triggered || truncated_by_old {
            "inferred_web_probe"
        } else {
            "none"
        };

        // Only direct connections are eligible for new-rule decisions and report candidates.
        match ev.source_kind {
            SourceKind::Direct => {}
            SourceKind::TrustedProxy => {
                self.stats.skipped_source_trusted += 1;
                return (
                    self.maybe_emit_old_only_inferred(ev, &ip_str, old_newly_triggered),
                    None,
                );
            }
            SourceKind::Unknown => {
                self.stats.skipped_source_unknown += 1;
                return (
                    self.maybe_emit_old_only_inferred(ev, &ip_str, old_newly_triggered),
                    None,
                );
            }
        }

        let class = classify_event(ev);
        if class == EventClass::Neutral {
            return (
                self.maybe_emit_old_only_inferred(ev, &ip_str, old_newly_triggered),
                None,
            );
        }

        // Unattributed records (missing site_id) skip all per-site rules (D1-D4)
        // so upgraded/legacy sites can never cross-contaminate one another.
        if class != EventClass::BadHost && ev.site_id.is_empty() {
            self.stats.skipped_missing_site_id += 1;
            return (
                self.maybe_emit_old_only_inferred(ev, &ip_str, old_newly_triggered),
                None,
            );
        }

        let scope_site = if class == EventClass::BadHost {
            HOST_SCOPE_SITE_ID
        } else {
            ev.site_id.as_str()
        };
        let ledger_key = format!("{}|{}", scope_site, ip_str);
        if let Some(entry) = self.state.ban_ledger.get(&ledger_key) {
            if ev.ts_ms < entry.sim_ban_until_ms {
                self.stats.suppressed_while_banned += 1;
                return (None, None);
            }
        }

        let state_key = StateKey {
            site: CompactSiteId::from_str(scope_site),
            ip: ev.ip,
        };

        // Record the single mutually exclusive event into its exact window(s).
        let mut sync_window: Option<KeyState> = None;
        {
            let st = self.lru.get_or_insert_mut(state_key);
            match class {
                EventClass::TrapHit => {
                    st.trap60.record(ev.ts_ms, BUCKET_5S_MS);
                    match ev.proto {
                        Proto::H1 => st.trap_h1.record(ev.ts_ms, WIN_600S_MS),
                        Proto::H2 => st.trap_h2.record(ev.ts_ms, WIN_600S_MS),
                        Proto::Other => {}
                    }
                    sync_window = Some(*st);
                }
                EventClass::BadHost => {
                    st.bad_host.record(ev.ts_ms, WIN_600S_MS);
                    sync_window = Some(*st);
                }
                EventClass::RateLimitHit => st.rate_limit.record(ev.ts_ms, BUCKET_5S_MS),
                EventClass::AuthFail => st.auth_fail.record(ev.ts_ms, BUCKET_10S_MS),
                EventClass::NotFound => st.not_found.record(ev.ts_ms, BUCKET_5S_MS),
                EventClass::GoodWrite => {
                    st.write_ok.record(ev.ts_ms, BUCKET_10S_MS);
                    st.ord_good.record(ev.ts_ms, BUCKET_5S_MS);
                }
                EventClass::GoodRead => {
                    st.ord_good.record(ev.ts_ms, BUCKET_5S_MS);
                }
                EventClass::Neutral => unreachable!(),
            }
        }
        if let Some(st_copy) = sync_window {
            self.sync_active_window(&ledger_key, &st_copy);
        }

        // Evaluate only the dimension(s) triggered by this event class.
        let matched_rule = self.evaluate_rules(state_key, class, ev.proto, ev.ts_ms);
        let rule = match matched_rule {
            Some(r) => r,
            None => {
                return (
                    self.maybe_emit_old_only_inferred(ev, &ip_str, old_newly_triggered),
                    None,
                )
            }
        };

        let hour_bucket = ev.ts_ms / HOUR_MS;
        let enabled = self.rule_enabled(scope_site, rule);
        if !enabled {
            let obs_key = format!("{}|{}|{}|{}", scope_site, ip_str, rule.as_str(), hour_bucket);
            if !self.record_observe_key(obs_key) {
                return (
                    self.maybe_emit_old_only_inferred(ev, &ip_str, old_newly_triggered),
                    None,
                );
            }
            let decision_id = compute_decision_id(
                scope_site,
                &ip_str,
                rule.as_str(),
                ev.ts_ms,
                ev.log_inode,
                ev.line_offset,
            );
            let (tier, _) = rule.tier_and_duration(0);
            let rec = DecisionRecord {
                decision_id,
                mode: "shadow".to_string(),
                action: "observe_only".to_string(),
                site_id: scope_site.to_string(),
                ip: ip_str,
                rule: rule.as_str().to_string(),
                tier: tier.to_string(),
                offense_count: 0,
                ts_ms: ev.ts_ms,
                sim_ban_until_ms: 0,
                hour_bucket,
                old_decision: old_decision.to_string(),
                old_jail_enforced: None,
                truncated_by_old,
                human_label: "unknown".to_string(),
            };
            self.stats.observe_only_emitted += 1;
            return (Some(rec), None);
        }

        // Enabled rule fired: update ledger (with 30-day offense decay) and clear windows.
        let entry = self
            .state
            .ban_ledger
            .entry(ledger_key.clone())
            .or_default();
        if entry.last_offense_ms > 0 && ev.ts_ms - entry.last_offense_ms >= OFFENSE_RESET_MS {
            entry.offenses = 0;
        }
        let prior_offenses = entry.offenses;
        let (tier, duration_ms) = rule.tier_and_duration(prior_offenses);
        let new_offenses = prior_offenses.saturating_add(1);
        let sim_ban_until_ms = ev.ts_ms + duration_ms;
        entry.offenses = new_offenses;
        entry.last_offense_ms = ev.ts_ms;
        entry.sim_ban_until_ms = sim_ban_until_ms;

        // Clear all unfinished windows for this key immediately upon ban trigger.
        let cleared_st = {
            let st = self.lru.get_or_insert_mut(state_key);
            st.clear_detection_windows();
            *st
        };
        self.sync_active_window(&ledger_key, &cleared_st);

        let decision_id = compute_decision_id(
            scope_site,
            &ip_str,
            rule.as_str(),
            ev.ts_ms,
            ev.log_inode,
            ev.line_offset,
        );

        let decision = if self.written_decisions.contains(&decision_id)
            || self.seen_set.contains(&decision_id)
        {
            self.stats.decisions_deduped += 1;
            None
        } else {
            self.stats.decisions_emitted += 1;
            Some(DecisionRecord {
                decision_id: decision_id.clone(),
                mode: "shadow".to_string(),
                action: "shadow_ban".to_string(),
                site_id: scope_site.to_string(),
                ip: ip_str.clone(),
                rule: rule.as_str().to_string(),
                tier: tier.to_string(),
                offense_count: new_offenses,
                ts_ms: ev.ts_ms,
                sim_ban_until_ms,
                hour_bucket,
                old_decision: old_decision.to_string(),
                old_jail_enforced: None,
                truncated_by_old,
                human_label: "unknown".to_string(),
            })
        };

        // Only D1a on a reportable public IP outside the 600s cooldown emits a local candidate.
        let mut candidate = None;
        if rule == RuleKind::D1a && is_reportable_ip(&ip_str) {
            let cooldown_until = self
                .state
                .report_cooldown_ms
                .get(&ip_str)
                .copied()
                .unwrap_or(0);
            if ev.ts_ms >= cooldown_until {
                self.state
                    .report_cooldown_ms
                    .insert(ip_str.clone(), ev.ts_ms + REPORT_COOLDOWN_MS);
                if self.written_candidates.contains(&decision_id)
                    || self.seen_set.contains(&decision_id)
                {
                    self.stats.candidates_deduped += 1;
                } else {
                    self.stats.candidates_emitted += 1;
                    candidate = Some(ReportCandidateRecord {
                        decision_id: decision_id.clone(),
                        site_id: scope_site.to_string(),
                        ip: ip_str,
                        profile: "web-trap".to_string(),
                        failures: 5,
                        window: "10m".to_string(),
                        transport: ev.proto.transport_str().to_string(),
                        port: 443,
                        ts_ms: ev.ts_ms,
                        review_status: "pending_review".to_string(),
                    });
                }
            }
        }

        self.record_seen_id(decision_id);
        (decision, candidate)
    }

    fn evaluate_rules(
        &mut self,
        state_key: StateKey,
        class: EventClass,
        proto: Proto,
        now_ms: i64,
    ) -> Option<RuleKind> {
        let st = *self.lru.get_or_insert_mut(state_key);
        match class {
            EventClass::TrapHit => {
                let (h1_cnt, _) = st.trap_h1.stats_in(now_ms, WIN_600S_MS);
                let (h2_cnt, _) = st.trap_h2.stats_in(now_ms, WIN_600S_MS);
                let same_proto = match proto {
                    Proto::H1 => h1_cnt,
                    Proto::H2 => h2_cnt,
                    Proto::Other => 0,
                };
                if same_proto >= 5 {
                    return Some(RuleKind::D1a);
                }
                if h1_cnt + h2_cnt >= 5 {
                    return Some(RuleKind::D1b);
                }
                if self.check_d2_trap(&st, now_ms) {
                    return Some(RuleKind::D2Trap);
                }
                None
            }
            EventClass::NotFound => {
                if self.check_d2_trap(&st, now_ms) {
                    return Some(RuleKind::D2Trap);
                }
                if self.check_d2_pure(&st, now_ms) {
                    return Some(RuleKind::D2Pure);
                }
                None
            }
            EventClass::AuthFail => {
                if self.check_d3(&st, now_ms) {
                    return Some(RuleKind::D3);
                }
                None
            }
            EventClass::RateLimitHit => {
                if self.check_d4(&st, now_ms) {
                    return Some(RuleKind::D4);
                }
                None
            }
            EventClass::BadHost => {
                let (cnt, span) = st.bad_host.stats_in(now_ms, WIN_600S_MS);
                if cnt >= 8 && span >= SPAN_10S_MS {
                    return Some(RuleKind::D5);
                }
                None
            }
            EventClass::GoodWrite | EventClass::GoodRead | EventClass::Neutral => None,
        }
    }

    /// D2-1: >=1 trap60 AND 404 >= 10 AND 404/(404+good) >= 70% AND span >= 30s.
    /// Conservative bounds guarantee zero false positives when a bucket straddles now-60s.
    fn check_d2_trap(&mut self, st: &KeyState, now_ms: i64) -> bool {
        let trap = st.trap60.query(now_ms, WIN_60S_MS, BUCKET_5S_MS);
        let nf = st.not_found.query(now_ms, WIN_60S_MS, BUCKET_5S_MS);
        let good = st.ord_good.query(now_ms, WIN_60S_MS, BUCKET_5S_MS);

        let guaranteed = trap.min_count >= 1
            && nf.min_count >= 10
            && nf.min_span_ms >= SPAN_30S_MS
            && ratio_ge(nf.min_count, good.max_count, 7, 10);
        if guaranteed {
            return true;
        }
        let possible = trap.max_count >= 1
            && nf.max_count >= 10
            && nf.max_span_ms >= SPAN_30S_MS
            && ratio_ge(nf.max_count, good.min_count, 7, 10);
        if possible {
            self.stats.ambiguous_boundary_skips += 1;
        }
        false
    }

    /// D2-2: 404 >= 25 AND 404/(404+good) >= 80% AND span >= 30s.
    fn check_d2_pure(&mut self, st: &KeyState, now_ms: i64) -> bool {
        let nf = st.not_found.query(now_ms, WIN_60S_MS, BUCKET_5S_MS);
        let good = st.ord_good.query(now_ms, WIN_60S_MS, BUCKET_5S_MS);

        let guaranteed = nf.min_count >= 25
            && nf.min_span_ms >= SPAN_30S_MS
            && ratio_ge(nf.min_count, good.max_count, 8, 10);
        if guaranteed {
            return true;
        }
        let possible = nf.max_count >= 25
            && nf.max_span_ms >= SPAN_30S_MS
            && ratio_ge(nf.max_count, good.min_count, 8, 10);
        if possible {
            self.stats.ambiguous_boundary_skips += 1;
        }
        false
    }

    /// D3: auth_fail >= 12 AND write_ok/(write_ok+auth_fail) < 10% AND span >= 30s (120s window).
    fn check_d3(&mut self, st: &KeyState, now_ms: i64) -> bool {
        let af = st.auth_fail.query(now_ms, WIN_120S_MS, BUCKET_10S_MS);
        let wok = st.write_ok.query(now_ms, WIN_120S_MS, BUCKET_10S_MS);

        // write_ok / (write_ok + auth_fail) < 1/10  <=>  9 * write_ok < auth_fail
        let guaranteed = af.min_count >= 12
            && af.min_span_ms >= SPAN_30S_MS
            && (9u64 * (wok.max_count as u64)) < (af.min_count as u64);
        if guaranteed {
            return true;
        }
        let possible = af.max_count >= 12
            && af.max_span_ms >= SPAN_30S_MS
            && (9u64 * (wok.min_count as u64)) < (af.max_count as u64);
        if possible {
            self.stats.ambiguous_boundary_skips += 1;
        }
        false
    }

    /// D4: 429 >= 15 AND span >= 30s (60s window).
    fn check_d4(&mut self, st: &KeyState, now_ms: i64) -> bool {
        let rl = st.rate_limit.query(now_ms, WIN_60S_MS, BUCKET_5S_MS);
        let guaranteed = rl.min_count >= 15 && rl.min_span_ms >= SPAN_30S_MS;
        if guaranteed {
            return true;
        }
        let possible = rl.max_count >= 15 && rl.max_span_ms >= SPAN_30S_MS;
        if possible {
            self.stats.ambiguous_boundary_skips += 1;
        }
        false
    }

    fn sync_active_window(&mut self, ledger_key: &str, st: &KeyState) {
        let win = ActiveTrapWindow {
            trap_h1: st.trap_h1.ts[..(st.trap_h1.len as usize)].to_vec(),
            trap_h2: st.trap_h2.ts[..(st.trap_h2.len as usize)].to_vec(),
            bad_host: st.bad_host.ts[..(st.bad_host.len as usize)].to_vec(),
            old_probe_h1: st.old_probe_h1.ts[..(st.old_probe_h1.len as usize)].to_vec(),
            old_probe_h2: st.old_probe_h2.ts[..(st.old_probe_h2.len as usize)].to_vec(),
        };
        if win.trap_h1.is_empty()
            && win.trap_h2.is_empty()
            && win.bad_host.is_empty()
            && win.old_probe_h1.is_empty()
            && win.old_probe_h2.is_empty()
        {
            self.state.active_windows.remove(ledger_key);
            return;
        }
        if !self.state.active_windows.contains_key(ledger_key)
            && self.state.active_windows.len() >= ACTIVE_WINDOW_LEDGER_CAP
        {
            // Evict one entry when at hard cap so analyzer-state.json stays bounded.
            if let Some(first_key) = self.state.active_windows.keys().next().cloned() {
                self.state.active_windows.remove(&first_key);
            }
        }
        self.state
            .active_windows
            .insert(ledger_key.to_string(), win);
    }

    pub fn prune_expired_ledger(&mut self, now_ms: i64) {
        self.state.ban_ledger.retain(|_, e| {
            e.sim_ban_until_ms > now_ms
                || (e.last_offense_ms > 0 && now_ms - e.last_offense_ms < OFFENSE_RESET_MS)
        });
        self.state
            .report_cooldown_ms
            .retain(|_, &mut until| until > now_ms);
        self.state
            .old_ban_until_ms
            .retain(|_, &mut until| until > now_ms);
        let cutoff = now_ms - WIN_600S_MS;
        self.state.active_windows.retain(|_, w| {
            w.trap_h1.retain(|&t| t > cutoff);
            w.trap_h2.retain(|&t| t > cutoff);
            w.bad_host.retain(|&t| t > cutoff);
            w.old_probe_h1.retain(|&t| t > cutoff);
            w.old_probe_h2.retain(|&t| t > cutoff);
            !(w.trap_h1.is_empty()
                && w.trap_h2.is_empty()
                && w.bad_host.is_empty()
                && w.old_probe_h1.is_empty()
                && w.old_probe_h2.is_empty())
        });
    }
}

/// Exact integer check for bad / (bad + good) >= num / den without float drift.
fn ratio_ge(bad: u32, good: u32, num: u64, den: u64) -> bool {
    let b = bad as u64;
    let total = b + (good as u64);
    total > 0 && b * den >= num * total
}

// --- file I/O, rotation-safe tailing, and persistence ------------------------

fn file_inode(meta: &fs::Metadata) -> u64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.ino()
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        0
    }
}

pub fn load_state(path: &str) -> Result<PersistedState, String> {
    match fs::read(path) {
        Ok(b) => serde_json::from_slice(&b).map_err(io_err),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(PersistedState::default()),
        Err(e) => Err(io_err(e)),
    }
}

fn scan_jsonl_decision_ids(path: &str) -> Vec<String> {
    let f = match File::open(path) {
        Ok(f) => f,
        Err(_) => return Vec::new(),
    };
    let mut ids = Vec::new();
    for line in BufReader::new(f).lines().map_while(Result::ok) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed) {
            if let Some(id) = v.get("decision_id").and_then(|x| x.as_str()) {
                if !id.is_empty() {
                    ids.push(id.to_string());
                }
            }
        }
    }
    ids
}

fn append_jsonl<T: serde::Serialize>(path: &str, item: &T) -> Result<(), String> {
    if let Some(parent) = Path::new(path).parent() {
        if !parent.as_os_str().is_empty() {
            mkdir_mode(&parent.to_string_lossy(), 0o750)?;
        }
    }
    let mut line = serde_json::to_vec(item).map_err(io_err)?;
    line.push(b'\n');
    let mut f = open_append_mode(path, 0o640)?;
    f.write_all(&line).and_then(|()| f.flush()).map_err(io_err)
}

#[derive(Clone, Debug)]
pub struct AnalyzePaths {
    pub log_path: String,
    pub state_path: String,
    pub decisions_path: String,
    pub candidates_path: String,
    pub labels_path: String,
    pub lock_path: String,
    pub allowlist_path: String,
}

impl AnalyzePaths {
    pub fn from_config(c: &Config) -> Self {
        let log_path = if !c.analyzer.access_log.is_empty() {
            c.analyzer.access_log.clone()
        } else {
            detect_access_log_path()
        };
        let state_dir = &c.paths.state_dir;
        Self {
            log_path,
            state_path: format!("{}/analyzer-state.json", state_dir),
            decisions_path: format!("{}/decisions.jsonl", state_dir),
            candidates_path: format!("{}/report-candidates.jsonl", state_dir),
            labels_path: format!("{}/labels.jsonl", state_dir),
            lock_path: format!("{}/.analyze.lock", state_dir),
            allowlist_path: c.allowlist_file.clone(),
        }
    }
}

fn detect_access_log_path() -> String {
    if let Ok(mode) = fs::read_to_string("/etc/caddy-abuseguard/web-server") {
        if mode.trim() == "nginx" {
            return "/var/log/nginx/abuseguard-access.json".to_string();
        }
    }
    "/var/log/caddy/abuseguard-access.json".to_string()
}

fn consume_file_from_offset(
    analyzer: &mut Analyzer,
    path: &str,
    inode: u64,
    start_offset: u64,
    decisions_path: &str,
    candidates_path: &str,
    last_ts_ms: &mut i64,
) -> Result<u64, String> {
    let mut f = File::open(path).map_err(io_err)?;
    f.seek(SeekFrom::Start(start_offset)).map_err(io_err)?;
    let mut reader = BufReader::new(f);
    let mut offset = start_offset;
    let mut buf = String::new();

    loop {
        buf.clear();
        let line_offset = offset;
        let n = reader.read_line(&mut buf).map_err(io_err)?;
        if n == 0 {
            break;
        }
        // Only consume complete newline-terminated records so mid-write partial lines are retried.
        if !buf.ends_with('\n') {
            break;
        }
        offset += n as u64;
        analyzer.stats.lines_read += 1;
        if let Some(ev) = parse_log_line(&buf, inode, line_offset) {
            analyzer.stats.events_parsed += 1;
            if ev.ts_ms > *last_ts_ms {
                *last_ts_ms = ev.ts_ms;
            }
            let (dec, cand) = analyzer.process_event(&ev);
            if let Some(d) = dec {
                append_jsonl(decisions_path, &d)?;
                analyzer.written_decisions.insert(d.decision_id);
            }
            if let Some(c) = cand {
                append_jsonl(candidates_path, &c)?;
                analyzer.written_candidates.insert(c.decision_id);
            }
        }
    }
    Ok(offset)
}

/// Locates the rotated sibling file that holds `prev_inode`, supporting both
/// Nginx logrotate (`<log>.1`) and Caddy timestamped roll files.
fn find_rotated_prev_inode(log_path: &str, prev_inode: u64, prev_offset: u64) -> Option<String> {
    if prev_inode == 0 {
        return None;
    }
    let dot_one = format!("{}.1", log_path);
    if let Ok(m) = fs::metadata(&dot_one) {
        if file_inode(&m) == prev_inode && m.len() > prev_offset {
            return Some(dot_one);
        }
    }
    let p = Path::new(log_path);
    let dir = p.parent()?;
    let entries = fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let ep = entry.path();
        if ep == p {
            continue;
        }
        if let Ok(m) = entry.metadata() {
            if m.is_file() && file_inode(&m) == prev_inode && m.len() > prev_offset {
                return Some(ep.to_string_lossy().to_string());
            }
        }
    }
    None
}

/// Runs one rotation-safe incremental pass over the access log and atomically
/// saves analyzer-state.json.
pub fn run_once(cfg: &AnalyzerCfg, paths: &AnalyzePaths) -> Result<PassStats, String> {
    if let Some(parent) = Path::new(&paths.state_path).parent() {
        if !parent.as_os_str().is_empty() {
            mkdir_mode(&parent.to_string_lossy(), 0o750)?;
        }
    }
    let _lock = acquire_file_lock(&paths.lock_path)?;

    // Fail-safe allowlist gate: unreadable/corrupt allowlist pauses processing
    // without advancing the log cursor and without emitting decisions/candidates.
    let allowlist = load_allowlist(&paths.allowlist_path)
        .map_err(|e| format!("allowlist fail-safe pause ({}): {}", paths.allowlist_path, e))?;

    let state = load_state(&paths.state_path)?;
    let mut analyzer = Analyzer::new(cfg.clone(), Some(allowlist), state);
    analyzer.hydrate_written_ids(&paths.decisions_path, &paths.candidates_path);

    let meta = match fs::metadata(&paths.log_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(analyzer.stats);
        }
        Err(e) => return Err(format!("stat log {}: {}", paths.log_path, e)),
    };

    let cur_inode = file_inode(&meta);
    let cur_len = meta.len();
    let prev_inode = analyzer.state.cursor.inode;
    let prev_offset = analyzer.state.cursor.offset;
    let mut last_ts_ms: i64 = 0;

    // Drain any unread tail of the rotated previous inode before switching to the new file.
    let rotated = prev_inode != 0 && cur_inode != 0 && cur_inode != prev_inode;
    if rotated {
        if let Some(rotated_path) = find_rotated_prev_inode(&paths.log_path, prev_inode, prev_offset)
        {
            let _ = consume_file_from_offset(
                &mut analyzer,
                &rotated_path,
                prev_inode,
                prev_offset,
                &paths.decisions_path,
                &paths.candidates_path,
                &mut last_ts_ms,
            )?;
        }
    }

    let start_offset = if rotated || cur_len < prev_offset {
        0
    } else {
        prev_offset
    };

    let new_offset = consume_file_from_offset(
        &mut analyzer,
        &paths.log_path,
        cur_inode,
        start_offset,
        &paths.decisions_path,
        &paths.candidates_path,
        &mut last_ts_ms,
    )?;

    analyzer.state.cursor = LogCursor {
        inode: cur_inode,
        offset: new_offset,
    };
    if last_ts_ms > 0 {
        analyzer.prune_expired_ledger(last_ts_ms);
    }
    save_json(&paths.state_path, &analyzer.state, 0o640)?;
    Ok(analyzer.stats)
}

// --- shadow review summary table (Reviewer #5) -------------------------------

#[derive(serde::Serialize, Debug, Default, Clone, PartialEq, Eq)]
pub struct SummaryRow {
    pub site_id: String,
    pub rule: String,
    pub candidates: u64,
    pub shadow_bans: u64,
    pub observe_only: u64,
    pub old_only_inferred: u64,
    pub confirmed_benign: u64,
    pub confirmed_malicious: u64,
    pub unknown_label: u64,
    pub truncated_by_old: u64,
    /// True only when at least one candidate exists and none remain unlabeled.
    pub has_review_evidence: bool,
}

pub fn build_shadow_summary(
    decisions_path: &str,
    labels_path: &str,
) -> Result<Vec<SummaryRow>, String> {
    let mut label_overrides: HashMap<String, String> = HashMap::new();
    if let Ok(f) = File::open(labels_path) {
        for line in BufReader::new(f).lines().map_while(Result::ok) {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(lbl) = serde_json::from_str::<LabelEntry>(trimmed) {
                label_overrides.insert(lbl.decision_id, lbl.human_label);
            }
        }
    }

    let mut rows: BTreeMap<(String, String), SummaryRow> = BTreeMap::new();
    let f = match File::open(decisions_path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(io_err(e)),
    };
    for line in BufReader::new(f).lines().map_while(Result::ok) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let rec: DecisionRecord = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(_) => continue,
        };
        let label = label_overrides
            .get(&rec.decision_id)
            .map(|s| s.as_str())
            .unwrap_or(rec.human_label.as_str());
        let row = rows
            .entry((rec.site_id.clone(), rec.rule.clone()))
            .or_insert_with(|| SummaryRow {
                site_id: rec.site_id.clone(),
                rule: rec.rule.clone(),
                ..SummaryRow::default()
            });
        row.candidates += 1;
        match rec.action.as_str() {
            "shadow_ban" => row.shadow_bans += 1,
            "old_only_inferred" => row.old_only_inferred += 1,
            _ => row.observe_only += 1,
        }
        if rec.truncated_by_old {
            row.truncated_by_old += 1;
        }
        match label {
            "benign" => row.confirmed_benign += 1,
            "malicious" => row.confirmed_malicious += 1,
            _ => row.unknown_label += 1,
        }
    }

    let mut out: Vec<SummaryRow> = rows.into_values().collect();
    for r in &mut out {
        r.has_review_evidence = r.candidates > 0 && r.unknown_label == 0;
    }
    Ok(out)
}

// --- CLI entrypoint ----------------------------------------------------------

pub fn run(args: &[String]) -> i32 {
    let mut watch = false;
    let mut summary = false;
    let mut json_out = false;
    let mut interval_ms: u64 = 1_000;
    let mut config_override = String::new();
    let mut log_override = String::new();
    let mut state_override = String::new();
    let mut decisions_override = String::new();
    let mut candidates_override = String::new();
    let mut labels_override = String::new();
    let mut allowlist_override = String::new();

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let next_val = |idx: &mut usize, flag: &str| -> Result<String, i32> {
            *idx += 1;
            if *idx >= args.len() {
                logf(&format!("analyze: missing value for {}", flag));
                return Err(2);
            }
            Ok(args[*idx].clone())
        };
        match a {
            "--once" => watch = false,
            "--watch" => watch = true,
            "--summary" => summary = true,
            "--json" => json_out = true,
            "--interval-ms" => match next_val(&mut i, a) {
                Ok(v) => match v.parse::<u64>() {
                    Ok(n) if n >= 100 => interval_ms = n,
                    _ => {
                        logf("analyze: --interval-ms must be >= 100");
                        return 2;
                    }
                },
                Err(code) => return code,
            },
            "--config" => match next_val(&mut i, a) {
                Ok(v) => config_override = v,
                Err(code) => return code,
            },
            "--log" => match next_val(&mut i, a) {
                Ok(v) => log_override = v,
                Err(code) => return code,
            },
            "--state" => match next_val(&mut i, a) {
                Ok(v) => state_override = v,
                Err(code) => return code,
            },
            "--decisions" => match next_val(&mut i, a) {
                Ok(v) => decisions_override = v,
                Err(code) => return code,
            },
            "--candidates" => match next_val(&mut i, a) {
                Ok(v) => candidates_override = v,
                Err(code) => return code,
            },
            "--labels" => match next_val(&mut i, a) {
                Ok(v) => labels_override = v,
                Err(code) => return code,
            },
            "--allowlist" => match next_val(&mut i, a) {
                Ok(v) => allowlist_override = v,
                Err(code) => return code,
            },
            _ => {
                logf(&format!(
                    "analyze: unknown arg {:?} (use --once | --watch [--interval-ms N] | --summary [--json] | --config/--log/--state/--decisions/--candidates/--labels/--allowlist)",
                    a
                ));
                return 2;
            }
        }
        i += 1;
    }

    let cfg = if !config_override.is_empty() {
        match load_config_at(&config_override) {
            Ok(c) => c,
            Err(e) => {
                logf(&format!("analyze: load config: {}", e));
                return 1;
            }
        }
    } else if !log_override.is_empty() && !allowlist_override.is_empty() && !state_override.is_empty()
    {
        // Allow fully self-contained offline replay without requiring /etc/caddy-abuseguard/config.json.
        Config::default()
    } else {
        match load_config() {
            Ok(c) => c,
            Err(e) => {
                logf(&format!("analyze: load config: {}", e));
                return 1;
            }
        }
    };

    let mut paths = AnalyzePaths::from_config(&cfg);
    if !log_override.is_empty() {
        paths.log_path = log_override;
    }
    if !state_override.is_empty() {
        paths.state_path = state_override;
        if let Some(dir) = Path::new(&paths.state_path).parent() {
            paths.lock_path = dir.join(".analyze.lock").to_string_lossy().to_string();
        }
    }
    if !decisions_override.is_empty() {
        paths.decisions_path = decisions_override;
    }
    if !candidates_override.is_empty() {
        paths.candidates_path = candidates_override;
    }
    if !labels_override.is_empty() {
        paths.labels_path = labels_override;
    }
    if !allowlist_override.is_empty() {
        paths.allowlist_path = allowlist_override;
    }

    if summary {
        return match build_shadow_summary(&paths.decisions_path, &paths.labels_path) {
            Ok(rows) => {
                if json_out {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&rows).unwrap_or_else(|_| "[]".to_string())
                    );
                } else if rows.is_empty() {
                    println!("No shadow candidates recorded yet (0 candidates is not false-positive evidence).");
                } else {
                    println!(
                        "{:<15} {:<14} {:>10} {:>8} {:>9} {:>8} {:>9} {:>8} {:>9} {:>9}",
                        "site_id", "rule", "candidates", "new_ban", "old_only", "benign", "malicious", "unknown", "trunc_old", "evidenced"
                    );
                    for r in &rows {
                        println!(
                            "{:<15} {:<14} {:>10} {:>8} {:>9} {:>8} {:>9} {:>8} {:>9} {:>9}",
                            r.site_id,
                            r.rule,
                            r.candidates,
                            r.shadow_bans,
                            r.old_only_inferred,
                            r.confirmed_benign,
                            r.confirmed_malicious,
                            r.unknown_label,
                            r.truncated_by_old,
                            r.has_review_evidence
                        );
                    }
                }
                0
            }
            Err(e) => {
                logf(&format!("analyze summary: {}", e));
                1
            }
        };
    }

    // G2 runs strictly in shadow mode; enforce mode is deferred to G3.
    if cfg.analyzer.mode != "shadow" && !cfg.analyzer.mode.is_empty() {
        logf(&format!(
            "analyze: mode {:?} is not enabled in G2; running strictly in shadow mode",
            cfg.analyzer.mode
        ));
    }

    if !watch {
        return match run_once(&cfg.analyzer, &paths) {
            Ok(st) => {
                if json_out {
                    println!(
                        "{{\"lines_read\":{},\"events_parsed\":{},\"decisions\":{},\"observe_only\":{},\"old_only_inferred\":{},\"candidates\":{},\"skipped_missing_site_id\":{},\"ambiguous_skips\":{}}}",
                        st.lines_read,
                        st.events_parsed,
                        st.decisions_emitted,
                        st.observe_only_emitted,
                        st.old_only_inferred_emitted,
                        st.candidates_emitted,
                        st.skipped_missing_site_id,
                        st.ambiguous_boundary_skips
                    );
                }
                0
            }
            Err(e) => {
                logf(&format!("analyze: {}", e));
                1
            }
        };
    }

    // Watch loop: keep live LRU windows in memory across ticks while persisting
    // cursor + ban ledger + dedupe IDs after every non-empty batch.
    // shortcut: uses polling instead of inotify to avoid extra crates under locked Cargo.lock; upgrade if sub-second latency is needed.
    logf(&format!(
        "analyze: watching {} in shadow mode (interval={}ms)",
        paths.log_path, interval_ms
    ));
    let mut live_analyzer: Option<Analyzer> = None;
    loop {
        if let Err(e) = watch_tick(&cfg.analyzer, &paths, &mut live_analyzer) {
            logf(&format!("analyze watch tick paused: {}", e));
        }
        std::thread::sleep(std::time::Duration::from_millis(interval_ms));
    }
}

fn watch_tick(
    cfg: &AnalyzerCfg,
    paths: &AnalyzePaths,
    live: &mut Option<Analyzer>,
) -> Result<(), String> {
    if let Some(parent) = Path::new(&paths.state_path).parent() {
        if !parent.as_os_str().is_empty() {
            mkdir_mode(&parent.to_string_lossy(), 0o750)?;
        }
    }
    let _lock = acquire_file_lock(&paths.lock_path)?;
    let allowlist = load_allowlist(&paths.allowlist_path)
        .map_err(|e| format!("allowlist fail-safe pause ({}): {}", paths.allowlist_path, e))?;

    if live.is_none() {
        let state = load_state(&paths.state_path)?;
        let mut a = Analyzer::new(cfg.clone(), Some(allowlist), state);
        a.hydrate_written_ids(&paths.decisions_path, &paths.candidates_path);
        *live = Some(a);
    } else if let Some(a) = live.as_mut() {
        a.allowlist = Some(allowlist);
    }
    let tick_result = (|| -> Result<(), String> {
        let analyzer = live.as_mut().unwrap();

        let meta = match fs::metadata(&paths.log_path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(format!("stat log {}: {}", paths.log_path, e)),
        };
        let cur_inode = file_inode(&meta);
        let cur_len = meta.len();
        let prev_inode = analyzer.state.cursor.inode;
        let prev_offset = analyzer.state.cursor.offset;
        let rotated = prev_inode != 0 && cur_inode != 0 && cur_inode != prev_inode;
        if !rotated && cur_len == prev_offset {
            return Ok(());
        }

        let mut last_ts_ms: i64 = 0;
        if rotated {
            if let Some(rotated_path) =
                find_rotated_prev_inode(&paths.log_path, prev_inode, prev_offset)
            {
                let _ = consume_file_from_offset(
                    analyzer,
                    &rotated_path,
                    prev_inode,
                    prev_offset,
                    &paths.decisions_path,
                    &paths.candidates_path,
                    &mut last_ts_ms,
                )?;
            }
        }
        let start_offset = if rotated || cur_len < prev_offset {
            0
        } else {
            prev_offset
        };
        let new_offset = consume_file_from_offset(
            analyzer,
            &paths.log_path,
            cur_inode,
            start_offset,
            &paths.decisions_path,
            &paths.candidates_path,
            &mut last_ts_ms,
        )?;
        if new_offset != prev_offset || cur_inode != prev_inode {
            analyzer.state.cursor = LogCursor {
                inode: cur_inode,
                offset: new_offset,
            };
            if last_ts_ms > 0 {
                analyzer.prune_expired_ledger(last_ts_ms);
            }
            save_json(&paths.state_path, &analyzer.state, 0o640)?;
        }
        Ok(())
    })();

    // Roll back tainted in-memory state on any I/O failure so the next tick
    // reloads the last committed analyzer-state.json + hydrates written IDs
    // instead of suppressing retried events via uncommitted sim_ban_until.
    if tick_result.is_err() {
        *live = None;
    }
    tick_result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::SiteRuleOverrides;
    use crate::testutil::TempDir;

    fn allow_with(entries: &str) -> Allowlist {
        let dir = TempDir::new("analyze-allow");
        let p = dir.join("whitelist");
        fs::write(&p, entries).unwrap();
        load_allowlist(p.to_str().unwrap()).unwrap()
    }

    fn base_cfg() -> AnalyzerCfg {
        AnalyzerCfg {
            mode: "shadow".to_string(),
            access_log: String::new(),
            lru_capacity: 1024,
            d2_pure_enabled: false,
            d3_enabled: false,
            d4_enabled: false,
            d5_enabled: false,
            sites: BTreeMap::new(),
        }
    }

    fn mk_ev(
        ts_ms: i64,
        ip: &str,
        proto: Proto,
        site_id: &str,
        source_kind: SourceKind,
        trap: TrapKind,
        bad_host: bool,
        method_class: MethodClass,
        status_class: StatusClass,
        offset: u64,
    ) -> ParsedEvent {
        ParsedEvent {
            ts_ms,
            ip: canon_ip(ip).unwrap(),
            proto,
            site_id: site_id.to_string(),
            source_kind,
            trap,
            bad_host,
            method_class,
            status_class,
            old_probe: false,
            log_inode: 42,
            line_offset: offset,
        }
    }

    fn run_stream(
        cfg: AnalyzerCfg,
        allow: Option<Allowlist>,
        events: &[ParsedEvent],
    ) -> (Analyzer, Vec<DecisionRecord>, Vec<ReportCandidateRecord>) {
        let mut a = Analyzer::new(cfg, allow, PersistedState::default());
        let mut decs = Vec::new();
        let mut cands = Vec::new();
        for ev in events {
            let (d, c) = a.process_event(ev);
            if let Some(d) = d {
                decs.push(d);
            }
            if let Some(c) = c {
                cands.push(c);
            }
        }
        (a, decs, cands)
    }

    fn shadow_bans(decs: &[DecisionRecord]) -> Vec<&DecisionRecord> {
        decs.iter().filter(|d| d.action == "shadow_ban").collect()
    }

    const T0: i64 = 1_700_000_000_000; // aligned epoch ms

    // --- memory & size_of determinism ----------------------------------------

    #[test]
    fn key_state_is_fixed_size_and_within_memory_budget() {
        let key_bytes = std::mem::size_of::<StateKey>();
        let val_bytes = std::mem::size_of::<KeyState>();
        let node_bytes = std::mem::size_of::<LruNode>();
        assert!(key_bytes <= 40, "StateKey too large: {key_bytes} bytes");
        assert!(val_bytes <= 1400, "KeyState too large: {val_bytes} bytes");
        // Default 16,384 slots must stay under ~24 MiB for node storage.
        let default_slab_bytes = 16_384 * node_bytes;
        assert!(
            default_slab_bytes <= 24 * 1024 * 1024,
            "default LRU slab exceeded 24 MiB: {} bytes (node={}B)",
            default_slab_bytes,
            node_bytes
        );

        let mut lru = FixedLru::new(4);
        for i in 1..=10u8 {
            let k = StateKey {
                site: CompactSiteId::from_str("s_11111111"),
                ip: IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, i)),
            };
            lru.get_or_insert_mut(k);
        }
        assert_eq!(lru.len(), 4, "LRU must never grow past capacity");
    }

    // --- Reviewer #4: fixed-bucket conservative bounds vs exact oracle -------

    #[test]
    fn fixed_bucket_boundary_counterexample_matches_tight_interval_and_never_false_fires() {
        // Reviewer #4 exact pair: [1, 2, 4]s vs [1, 3, 4]s in the first 5s bucket,
        // queried at t = 62.5s -> rolling window (2.5, 62.5] has true counts 1 and 2.
        let base = T0;
        let mut w_a = FixedWindow::<13>::default();
        let mut w_b = FixedWindow::<13>::default();
        for s in [1_000, 2_000, 4_000] {
            w_a.record(base + s, BUCKET_5S_MS);
        }
        for s in [1_000, 3_000, 4_000] {
            w_b.record(base + s, BUCKET_5S_MS);
        }
        let qa = w_a.query(base + 62_500, WIN_60S_MS, BUCKET_5S_MS);
        let qb = w_b.query(base + 62_500, WIN_60S_MS, BUCKET_5S_MS);
        assert_eq!(qa, qb, "identical bucket summaries must yield identical conservative bounds");
        assert_eq!(qa.min_count, 1);
        assert_eq!(qa.max_count, 2);

        // Compare against exact per-event oracle across both streams:
        // Add 23 more 404s in [30s..62.5s] so true count is 24 for A and 25 for B.
        // Because bucket summary cannot distinguish 24 from 25, D2-2 MUST observe-only
        // (never falsely ban stream A!).
        let mut cfg = base_cfg();
        cfg.d2_pure_enabled = true;
        for (name, first_bucket_ms, exact_count) in [
            ("stream_1_2_4", [1_000i64, 2_000, 4_000], 24usize),
            ("stream_1_3_4", [1_000i64, 3_000, 4_000], 25usize),
        ] {
            let mut events = Vec::new();
            let mut off = 0u64;
            for ms in first_bucket_ms {
                events.push(mk_ev(
                    base + ms,
                    "198.51.100.40",
                    Proto::H2,
                    "s_aaaaaaaa",
                    SourceKind::Direct,
                    TrapKind::None,
                    false,
                    MethodClass::Safe,
                    StatusClass::S404,
                    off,
                ));
                off += 100;
            }
            for i in 0..23i64 {
                events.push(mk_ev(
                    base + 30_000 + i * 1_477,
                    "198.51.100.40",
                    Proto::H2,
                    "s_aaaaaaaa",
                    SourceKind::Direct,
                    TrapKind::None,
                    false,
                    MethodClass::Safe,
                    StatusClass::S404,
                    off,
                ));
                off += 100;
            }
            // Verify exact oracle count in (base + 2_500, base + 62_500].
            let last_ts = events.last().unwrap().ts_ms;
            let oracle_in = events
                .iter()
                .filter(|e| e.ts_ms > last_ts - WIN_60S_MS && e.ts_ms <= last_ts)
                .count();
            assert_eq!(oracle_in, exact_count, "{name}");

            let (a, decs, _) = run_stream(cfg.clone(), Some(allow_with("")), &events);
            assert_eq!(
                shadow_bans(&decs).len(),
                0,
                "{name}: ambiguous bucket boundary must observe-only, never false-fire"
            );
            assert!(
                a.stats.ambiguous_boundary_skips >= 1,
                "{name}: ambiguous boundary skip must be accounted for"
            );
        }
    }

    #[test]
    fn fixed_bucket_ratio_straddle_never_inflates_error_ratio_by_dropping_good_requests() {
        // Reviewer #4 ratio counterexample: good requests in the straddling bucket
        // [1, 2, 4]s vs [1, 3, 4]s plus 5 later good requests and 25 later 404s.
        // At t = 62.5s: true good is 6 (ratio 25/31 = 80.6% >= 80%) vs 7 (25/32 = 78.1% < 80%).
        // Dropping the oldest bucket would compute 25/30 = 83.3% and FALSELY fire on [1,3,4]!
        // Conservative upper bound on good (good_max = 7) refuses to fire on ambiguous ratio.
        let base = T0;
        let mut cfg = base_cfg();
        cfg.d2_pure_enabled = true;

        for (name, good_bucket_ms, oracle_passes_80pct) in [
            ("good_1_2_4", [1_000i64, 2_000, 4_000], true),
            ("good_1_3_4", [1_000i64, 3_000, 4_000], false),
        ] {
            let mut events = Vec::new();
            let mut off = 0u64;
            for ms in good_bucket_ms {
                events.push(mk_ev(
                    base + ms,
                    "198.51.100.41",
                    Proto::H2,
                    "s_aaaaaaaa",
                    SourceKind::Direct,
                    TrapKind::None,
                    false,
                    MethodClass::Safe,
                    StatusClass::S2xx,
                    off,
                ));
                off += 100;
            }
            for i in 0..5i64 {
                events.push(mk_ev(
                    base + 20_000 + i * 1_000,
                    "198.51.100.41",
                    Proto::H2,
                    "s_aaaaaaaa",
                    SourceKind::Direct,
                    TrapKind::None,
                    false,
                    MethodClass::Safe,
                    StatusClass::S2xx,
                    off,
                ));
                off += 100;
            }
            for i in 0..25i64 {
                events.push(mk_ev(
                    base + 26_500 + i * 1_500, // ends at base + 62_500 (span = 36s >= 30s)
                    "198.51.100.41",
                    Proto::H2,
                    "s_aaaaaaaa",
                    SourceKind::Direct,
                    TrapKind::None,
                    false,
                    MethodClass::Safe,
                    StatusClass::S404,
                    off,
                ));
                off += 100;
            }
            let last_ts = events.last().unwrap().ts_ms;
            assert_eq!(last_ts, base + 62_500);
            let good_in = events
                .iter()
                .filter(|e| {
                    e.status_class == StatusClass::S2xx
                        && e.ts_ms > last_ts - WIN_60S_MS
                        && e.ts_ms <= last_ts
                })
                .count();
            let bad_in = events
                .iter()
                .filter(|e| {
                    e.status_class == StatusClass::S404
                        && e.ts_ms > last_ts - WIN_60S_MS
                        && e.ts_ms <= last_ts
                })
                .count();
            assert_eq!(bad_in, 25);
            assert_eq!(10 * bad_in >= 8 * (bad_in + good_in), oracle_passes_80pct, "{name}");

            let (a, decs, _) = run_stream(cfg.clone(), Some(allow_with("")), &events);
            assert_eq!(
                shadow_bans(&decs).len(),
                0,
                "{name}: ambiguous ratio must not fire"
            );
            assert!(
                a.stats.ambiguous_boundary_skips >= 1,
                "{name}: ambiguous ratio must be recorded"
            );
        }
    }

    // --- 22 v5 scenarios (including Reviewer upgraded Case 05 & Case 16) -----

    #[test]
    fn case_01_normal_200_burst_and_case_02_legitimate_phpmyadmin_never_ban() {
        let mut events = Vec::new();
        for i in 0..150i64 {
            events.push(mk_ev(
                T0 + i * 300,
                "198.51.100.1",
                Proto::H2,
                "s_aaaaaaaa",
                SourceKind::Direct,
                TrapKind::None,
                false,
                MethodClass::Safe,
                StatusClass::S2xx,
                (i as u64) * 100,
            ));
        }
        // Case 02: 5x legitimate 200 phpMyAdmin (never confirmed_trap)
        for i in 0..5i64 {
            events.push(mk_ev(
                T0 + i * 500,
                "198.51.100.2",
                Proto::H2,
                "s_aaaaaaaa",
                SourceKind::Direct,
                TrapKind::None,
                false,
                MethodClass::Safe,
                StatusClass::S2xx,
                20_000 + (i as u64) * 100,
            ));
        }
        let (_, decs, cands) = run_stream(base_cfg(), Some(allow_with("")), &events);
        assert!(shadow_bans(&decs).is_empty());
        assert!(cands.is_empty());
    }

    #[test]
    fn case_03_no_cross_signal_contamination_and_case_04_webdav_auth_recovery() {
        let mut cfg = base_cfg();
        cfg.d3_enabled = true;
        cfg.d2_pure_enabled = true;

        // Case 03: 1x 404 + 9x write 401 (same second) + 9x write 200 (next second)
        let mut events = vec![mk_ev(
            T0,
            "198.51.100.3",
            Proto::H1,
            "s_aaaaaaaa",
            SourceKind::Direct,
            TrapKind::None,
            false,
            MethodClass::Safe,
            StatusClass::S404,
            0,
        )];
        for i in 0..9i64 {
            events.push(mk_ev(
                T0 + 100 + i * 10,
                "198.51.100.3",
                Proto::H1,
                "s_aaaaaaaa",
                SourceKind::Direct,
                TrapKind::None,
                false,
                MethodClass::Write,
                StatusClass::S401,
                100 + (i as u64) * 100,
            ));
        }
        for i in 0..9i64 {
            events.push(mk_ev(
                T0 + 1_100 + i * 10,
                "198.51.100.3",
                Proto::H1,
                "s_aaaaaaaa",
                SourceKind::Direct,
                TrapKind::None,
                false,
                MethodClass::Write,
                StatusClass::S2xx,
                2_000 + (i as u64) * 100,
            ));
        }
        // Case 04: legitimate WebDAV 15 pairs of write 401 -> write 200 over 45s (50% success >= 10%)
        for i in 0..15i64 {
            events.push(mk_ev(
                T0 + i * 3_000,
                "198.51.100.4",
                Proto::H2,
                "s_aaaaaaaa",
                SourceKind::Direct,
                TrapKind::None,
                false,
                MethodClass::Write,
                StatusClass::S401,
                5_000 + (i as u64) * 200,
            ));
            events.push(mk_ev(
                T0 + i * 3_000 + 200,
                "198.51.100.4",
                Proto::H2,
                "s_aaaaaaaa",
                SourceKind::Direct,
                TrapKind::None,
                false,
                MethodClass::Write,
                StatusClass::S2xx,
                5_100 + (i as u64) * 200,
            ));
        }
        let (_, decs, cands) = run_stream(cfg, Some(allow_with("")), &events);
        assert!(shadow_bans(&decs).is_empty());
        assert!(cands.is_empty());
    }

    #[test]
    fn case_05_upgraded_429_span_discrimination_and_case_19_sustained_429() {
        // Upgraded per Reviewer audit: use the EXACT same 16x 429 count, varying ONLY span:
        // same-second (0s < 30s) -> 0 bans; 36s spread (>= 30s) -> 1 ban (D4).
        let mut cfg = base_cfg();
        cfg.d4_enabled = true;

        let same_sec: Vec<ParsedEvent> = (0..16i64)
            .map(|i| {
                mk_ev(
                    T0 + i * 10,
                    "198.51.100.5",
                    Proto::H2,
                    "s_aaaaaaaa",
                    SourceKind::Direct,
                    TrapKind::None,
                    false,
                    MethodClass::Safe,
                    StatusClass::S429,
                    (i as u64) * 100,
                )
            })
            .collect();
        let (_, decs_burst, cands_burst) = run_stream(cfg.clone(), Some(allow_with("")), &same_sec);
        assert!(shadow_bans(&decs_burst).is_empty(), "same-second 16x 429 must not ban");
        assert!(cands_burst.is_empty());

        let sustained: Vec<ParsedEvent> = (0..16i64)
            .map(|i| {
                mk_ev(
                    T0 + i * 2_400, // 0..36s
                    "198.51.100.19",
                    Proto::H2,
                    "s_aaaaaaaa",
                    SourceKind::Direct,
                    TrapKind::None,
                    false,
                    MethodClass::Safe,
                    StatusClass::S429,
                    (i as u64) * 100,
                )
            })
            .collect();
        let (_, decs_sus, cands_sus) = run_stream(cfg, Some(allow_with("")), &sustained);
        let bans = shadow_bans(&decs_sus);
        assert_eq!(bans.len(), 1);
        assert_eq!(bans[0].rule, "d4");
        assert_eq!(bans[0].tier, "ag-web-short");
        assert!(cands_sus.is_empty());
    }

    #[test]
    fn case_06_short_404_burst_and_case_07_pure_dir_scan_and_case_08_trap_plus_404() {
        let mut cfg = base_cfg();
        cfg.d2_pure_enabled = true;

        // Case 06: 25x 404 in 9.6s (< 30s) -> 0 bans
        let short_burst: Vec<ParsedEvent> = (0..25i64)
            .map(|i| {
                mk_ev(
                    T0 + i * 400,
                    "198.51.100.6",
                    Proto::H2,
                    "s_aaaaaaaa",
                    SourceKind::Direct,
                    TrapKind::None,
                    false,
                    MethodClass::Safe,
                    StatusClass::S404,
                    (i as u64) * 100,
                )
            })
            .collect();
        let (_, decs6, _) = run_stream(cfg.clone(), Some(allow_with("")), &short_burst);
        assert!(shadow_bans(&decs6).is_empty());

        // Case 07: 25x 404 over 36s with 0x 200 and no trap -> D2-2 short (15m)
        let pure_scan: Vec<ParsedEvent> = (0..25i64)
            .map(|i| {
                mk_ev(
                    T0 + i * 1_500,
                    "198.51.100.7",
                    Proto::H2,
                    "s_aaaaaaaa",
                    SourceKind::Direct,
                    TrapKind::None,
                    false,
                    MethodClass::Safe,
                    StatusClass::S404,
                    (i as u64) * 100,
                )
            })
            .collect();
        let (_, decs7, cands7) = run_stream(cfg.clone(), Some(allow_with("")), &pure_scan);
        let bans7 = shadow_bans(&decs7);
        assert_eq!(bans7.len(), 1);
        assert_eq!(bans7[0].rule, "d2_2");
        assert_eq!(bans7[0].tier, "ag-web-short");
        assert!(cands7.is_empty());

        // Case 08: 10x 404 over 0..36s + 1x confirmed trap at 38s -> D2-1 short (15m)
        let mut combo: Vec<ParsedEvent> = (0..10i64)
            .map(|i| {
                mk_ev(
                    T0 + i * 4_000,
                    "198.51.100.8",
                    Proto::H1,
                    "s_aaaaaaaa",
                    SourceKind::Direct,
                    TrapKind::None,
                    false,
                    MethodClass::Safe,
                    StatusClass::S404,
                    (i as u64) * 100,
                )
            })
            .collect();
        combo.push(mk_ev(
            T0 + 38_000,
            "198.51.100.8",
            Proto::H1,
            "s_aaaaaaaa",
            SourceKind::Direct,
            TrapKind::Confirmed,
            false,
            MethodClass::Safe,
            StatusClass::S404,
            1_000,
        ));
        let (_, decs8, cands8) = run_stream(base_cfg(), Some(allow_with("")), &combo);
        let bans8 = shadow_bans(&decs8);
        assert_eq!(bans8.len(), 1);
        assert_eq!(bans8[0].rule, "d2_1");
        assert_eq!(bans8[0].tier, "ag-web-short");
        assert!(cands8.is_empty());
    }

    #[test]
    fn cases_09_to_15_traps_isolation_source_kind_unban_whitelist_and_half_open_boundary() {
        // Case 09: slow 5x same-proto H2 confirmed_trap -> D1a medium + 1 report candidate
        let c9: Vec<ParsedEvent> = [0, 120, 240, 360, 480]
            .into_iter()
            .enumerate()
            .map(|(i, s)| {
                mk_ev(
                    T0 + s * 1_000,
                    "198.51.100.9",
                    Proto::H2,
                    "s_aaaaaaaa",
                    SourceKind::Direct,
                    TrapKind::Confirmed,
                    false,
                    MethodClass::Safe,
                    StatusClass::S404,
                    (i as u64) * 100,
                )
            })
            .collect();
        let (_, d9, rc9) = run_stream(base_cfg(), Some(allow_with("")), &c9);
        assert_eq!(shadow_bans(&d9).len(), 1);
        assert_eq!(shadow_bans(&d9)[0].rule, "d1a");
        assert_eq!(shadow_bans(&d9)[0].tier, "ag-web-medium");
        assert_eq!(rc9.len(), 1);
        assert_eq!(rc9[0].profile, "web-trap");
        assert_eq!(rc9[0].transport, "HTTP/2.0");

        // Case 10: mixed proto 3x H1 + 2x H2 same site -> D1b medium, 0 report candidates
        let c10: Vec<ParsedEvent> = [Proto::H1, Proto::H1, Proto::H1, Proto::H2, Proto::H2]
            .into_iter()
            .enumerate()
            .map(|(i, p)| {
                mk_ev(
                    T0 + (i as i64) * 10_000,
                    "198.51.100.10",
                    p,
                    "s_aaaaaaaa",
                    SourceKind::Direct,
                    TrapKind::Confirmed,
                    false,
                    MethodClass::Safe,
                    StatusClass::S404,
                    (i as u64) * 100,
                )
            })
            .collect();
        let (_, d10, rc10) = run_stream(base_cfg(), Some(allow_with("")), &c10);
        assert_eq!(shadow_bans(&d10).len(), 1);
        assert_eq!(shadow_bans(&d10)[0].rule, "d1b");
        assert_eq!(shadow_bans(&d10)[0].tier, "ag-web-medium");
        assert!(rc10.is_empty());

        // Case 11: cross-site isolation (3x site A + 2x site B) -> 0 bans
        let c11: Vec<ParsedEvent> = [
            "s_aaaaaaaa",
            "s_aaaaaaaa",
            "s_aaaaaaaa",
            "s_bbbbbbbb",
            "s_bbbbbbbb",
        ]
        .into_iter()
        .enumerate()
        .map(|(i, site)| {
            mk_ev(
                T0 + (i as i64) * 10_000,
                "198.51.100.11",
                Proto::H1,
                site,
                SourceKind::Direct,
                TrapKind::Confirmed,
                false,
                MethodClass::Safe,
                StatusClass::S404,
                (i as u64) * 100,
            )
        })
        .collect();
        let (_, d11, rc11) = run_stream(base_cfg(), Some(allow_with("")), &c11);
        assert!(shadow_bans(&d11).is_empty());
        assert!(rc11.is_empty());

        // Case 12 (+ Reviewer #3): trusted_proxy AND unknown/legacy 5-field -> 0 bans, 0 candidates
        for src in [SourceKind::TrustedProxy, SourceKind::Unknown] {
            let evs: Vec<ParsedEvent> = (0..5i64)
                .map(|i| {
                    mk_ev(
                        T0 + i * 5_000,
                        "198.51.100.12",
                        Proto::H1,
                        "s_aaaaaaaa",
                        src,
                        TrapKind::Confirmed,
                        false,
                        MethodClass::Safe,
                        StatusClass::S404,
                        (i as u64) * 100,
                    )
                })
                .collect();
            let (_, d12, rc12) = run_stream(base_cfg(), Some(allow_with("")), &evs);
            assert!(shadow_bans(&d12).is_empty());
            assert!(rc12.is_empty());
        }

        // Case 13: 5x trap -> buffered 200 suppressed -> apply_unban -> subsequent 200 passes,
        // and report cooldown stays intact after unban!
        let mut a13 = Analyzer::new(base_cfg(), Some(allow_with("")), PersistedState::default());
        let mut bans13 = 0;
        let mut cands13 = 0;
        for i in 0..5i64 {
            let ev = mk_ev(
                T0 + i * 1_000,
                "198.51.100.13",
                Proto::H1,
                "s_aaaaaaaa",
                SourceKind::Direct,
                TrapKind::Confirmed,
                false,
                MethodClass::Safe,
                StatusClass::S404,
                (i as u64) * 100,
            );
            let (d, c) = a13.process_event(&ev);
            if d.is_some() {
                bans13 += 1;
            }
            if c.is_some() {
                cands13 += 1;
            }
        }
        // Buffered 200 while banned is suppressed.
        let buffered = mk_ev(
            T0 + 6_000,
            "198.51.100.13",
            Proto::H1,
            "s_aaaaaaaa",
            SourceKind::Direct,
            TrapKind::None,
            false,
            MethodClass::Safe,
            StatusClass::S2xx,
            600,
        );
        assert!(a13.process_event(&buffered).0.is_none());
        assert_eq!(a13.stats.suppressed_while_banned, 1);
        // Explicit unban clears suppression while preserving report cooldown.
        a13.apply_unban(canon_ip("198.51.100.13").unwrap());
        let after_unban_ok = mk_ev(
            T0 + 7_000,
            "198.51.100.13",
            Proto::H1,
            "s_aaaaaaaa",
            SourceKind::Direct,
            TrapKind::None,
            false,
            MethodClass::Safe,
            StatusClass::S2xx,
            700,
        );
        assert!(a13.process_event(&after_unban_ok).0.is_none());
        assert_eq!(a13.stats.suppressed_while_banned, 1);
        assert_eq!(bans13, 1);
        assert_eq!(cands13, 1);
        assert!(
            *a13.state.report_cooldown_ms.get("198.51.100.13").unwrap() > T0 + 7_000,
            "unban must preserve report cooldown"
        );

        // Case 14: allowlisted IP 5x trap -> 0 bans, 0 candidates
        let (_, d14, rc14) = run_stream(base_cfg(), Some(allow_with("198.51.100.9\n")), &c9);
        assert!(shadow_bans(&d14).is_empty());
        assert!(rc14.is_empty());

        // Case 15: half-open (t - 600s, t] boundary: t = 0, 10, 20, 30, 600s -> t=0 expired -> 0 bans
        let c15: Vec<ParsedEvent> = [0, 10, 20, 30, 600]
            .into_iter()
            .enumerate()
            .map(|(i, s)| {
                mk_ev(
                    T0 + s * 1_000,
                    "198.51.100.15",
                    Proto::H1,
                    "s_aaaaaaaa",
                    SourceKind::Direct,
                    TrapKind::Confirmed,
                    false,
                    MethodClass::Safe,
                    StatusClass::S404,
                    (i as u64) * 100,
                )
            })
            .collect();
        let (_, d15, rc15) = run_stream(base_cfg(), Some(allow_with("")), &c15);
        assert!(shadow_bans(&d15).is_empty());
        assert!(rc15.is_empty());
    }

    #[test]
    fn cases_17_18_20_21_22_auth_bruteforce_bad_host_and_repeat_escalation() {
        // Case 17 (D3 enabled) vs Case 18 (D3 default off)
        let brute: Vec<ParsedEvent> = (0..15i64)
            .map(|i| {
                mk_ev(
                    T0 + i * 3_000,
                    "198.51.100.17",
                    Proto::H2,
                    "s_aaaaaaaa",
                    SourceKind::Direct,
                    TrapKind::None,
                    false,
                    MethodClass::Write,
                    StatusClass::S401,
                    (i as u64) * 100,
                )
            })
            .collect();
        let mut cfg_d3 = base_cfg();
        cfg_d3.d3_enabled = true;
        let (_, d17, rc17) = run_stream(cfg_d3, Some(allow_with("")), &brute);
        assert_eq!(shadow_bans(&d17).len(), 1);
        assert_eq!(shadow_bans(&d17)[0].rule, "d3");
        assert_eq!(shadow_bans(&d17)[0].tier, "ag-web-short");
        assert!(rc17.is_empty());

        let (_, d18, rc18) = run_stream(base_cfg(), Some(allow_with("")), &brute);
        assert!(shadow_bans(&d18).is_empty(), "D3 default off must produce 0 shadow_bans");
        assert_eq!(d18.len(), 1, "D3 default off should record 1 observe_only entry per hour");
        assert_eq!(d18[0].action, "observe_only");
        assert!(rc18.is_empty());

        // Case 20: D5 bad_host 8x over 14s (>= 10s)
        let mut cfg_d5 = base_cfg();
        cfg_d5.d5_enabled = true;
        let bad_hosts: Vec<ParsedEvent> = (0..8i64)
            .map(|i| {
                mk_ev(
                    T0 + i * 2_000,
                    "198.51.100.20",
                    Proto::H1,
                    "s_aaaaaaaa",
                    SourceKind::Direct,
                    TrapKind::None,
                    true,
                    MethodClass::Safe,
                    StatusClass::S404,
                    (i as u64) * 100,
                )
            })
            .collect();
        let (_, d20, rc20) = run_stream(cfg_d5, Some(allow_with("")), &bad_hosts);
        assert_eq!(shadow_bans(&d20).len(), 1);
        assert_eq!(shadow_bans(&d20)[0].rule, "d5");
        assert_eq!(shadow_bans(&d20)[0].site_id, HOST_SCOPE_SITE_ID);
        assert_eq!(shadow_bans(&d20)[0].tier, "ag-web-short");
        assert!(rc20.is_empty());

        // Case 21: D1a repeat after 24h escalates medium (24h) -> long (90d), 2 candidates
        let mut c21 = Vec::new();
        for i in 0..5i64 {
            c21.push(mk_ev(
                T0 + i * 1_000,
                "198.51.100.21",
                Proto::H1,
                "s_aaaaaaaa",
                SourceKind::Direct,
                TrapKind::Confirmed,
                false,
                MethodClass::Safe,
                StatusClass::S404,
                (i as u64) * 100,
            ));
        }
        let r2 = T0 + 4_000 + BAN_MEDIUM_MS + 10_000;
        for i in 0..5i64 {
            c21.push(mk_ev(
                r2 + i * 1_000,
                "198.51.100.21",
                Proto::H1,
                "s_aaaaaaaa",
                SourceKind::Direct,
                TrapKind::Confirmed,
                false,
                MethodClass::Safe,
                StatusClass::S404,
                1_000 + (i as u64) * 100,
            ));
        }
        let (_, d21, rc21) = run_stream(base_cfg(), Some(allow_with("")), &c21);
        let b21 = shadow_bans(&d21);
        assert_eq!(b21.len(), 2);
        assert_eq!(b21[0].tier, "ag-web-medium");
        assert_eq!(b21[1].tier, "ag-web-long");
        assert_eq!(rc21.len(), 2);

        // Case 22: D2-2 repeat escalates short (15m) -> medium (24h) and caps at medium
        let mut cfg_d2 = base_cfg();
        cfg_d2.d2_pure_enabled = true;
        let mut c22 = Vec::new();
        let mut off = 0u64;
        for (round, start) in [
            (0, T0),
            (1, T0 + 36_000 + BAN_SHORT_MS + 5_000),
            (2, T0 + 36_000 + BAN_SHORT_MS + 5_000 + 36_000 + BAN_MEDIUM_MS + 5_000),
        ] {
            let _ = round;
            for i in 0..25i64 {
                c22.push(mk_ev(
                    start + i * 1_500,
                    "198.51.100.22",
                    Proto::H2,
                    "s_aaaaaaaa",
                    SourceKind::Direct,
                    TrapKind::None,
                    false,
                    MethodClass::Safe,
                    StatusClass::S404,
                    off,
                ));
                off += 100;
            }
        }
        let (_, d22, rc22) = run_stream(cfg_d2, Some(allow_with("")), &c22);
        let b22 = shadow_bans(&d22);
        assert_eq!(b22.len(), 3);
        assert_eq!(b22[0].tier, "ag-web-short");
        assert_eq!(b22[1].tier, "ag-web-medium");
        assert_eq!(b22[2].tier, "ag-web-medium", "D2-2 must never escalate to 90d");
        assert!(rc22.is_empty());
    }

    // --- Reviewer #2, #3, #5, #9 + Case 16 upgraded cursor/crash tests -------

    #[test]
    fn case_16_upgraded_cursor_position_dedupe_and_new_position_acceptance() {
        let dir = TempDir::new("analyze-cursor");
        let log = dir.join("access.json");
        let state = dir.join("analyzer-state.json");
        let decs = dir.join("decisions.jsonl");
        let cands = dir.join("report-candidates.jsonl");
        let allow = dir.join("whitelist");
        fs::write(&allow, "").unwrap();

        let paths = AnalyzePaths {
            log_path: log.to_string_lossy().to_string(),
            state_path: state.to_string_lossy().to_string(),
            decisions_path: decs.to_string_lossy().to_string(),
            candidates_path: cands.to_string_lossy().to_string(),
            labels_path: dir.join("labels.jsonl").to_string_lossy().to_string(),
            lock_path: dir.join(".analyze.lock").to_string_lossy().to_string(),
            allowlist_path: allow.to_string_lossy().to_string(),
        };

        let make_line = |ts_sec: f64| {
            format!(
                "{{\"ts\":{:.3},\"client_ip\":\"198.51.100.16\",\"proto\":\"HTTP/1.1\",\"caddy_abuseguard_site\":\"protected\",\"caddy_abuseguard_probe\":\"web-probe\",\"site_id\":\"s_aaaaaaaa\",\"source_kind\":\"direct\",\"trap\":\"confirmed_trap\",\"bad_host\":\"\",\"method_class\":\"safe\",\"status_class\":\"404\"}}\n",
                ts_sec
            )
        };

        // Write 5 trap lines -> triggers 1 D1a decision + 1 candidate.
        let mut content = String::new();
        for i in 0..5 {
            content.push_str(&make_line(1_700_000_000.0 + i as f64));
        }
        fs::write(&log, &content).unwrap();

        let st1 = run_once(&base_cfg(), &paths).unwrap();
        assert_eq!(st1.lines_read, 5);
        assert_eq!(st1.decisions_emitted, 1);
        assert_eq!(st1.candidates_emitted, 1);

        // Re-running on unchanged log consumes 0 lines (position cursor deduplicates).
        let st2 = run_once(&base_cfg(), &paths).unwrap();
        assert_eq!(st2.lines_read, 0);
        assert_eq!(st2.decisions_emitted, 0);

        // Appending identical content at NEW offsets after 24h expiry IS accepted as new evidence.
        let mut f = open_append_mode(&paths.log_path, 0o640).unwrap();
        for i in 0..5 {
            f.write_all(make_line(1_700_000_000.0 + 90_000.0 + i as f64).as_bytes())
                .unwrap();
        }
        f.flush().unwrap();
        drop(f);

        let st3 = run_once(&base_cfg(), &paths).unwrap();
        assert_eq!(st3.lines_read, 5);
        assert_eq!(st3.decisions_emitted, 1);
        assert_eq!(st3.candidates_emitted, 1);
    }

    #[test]
    fn crash_idempotency_after_decision_and_candidate_writes_before_state_save() {
        let dir = TempDir::new("analyze-crash");
        let log = dir.join("access.json");
        let state = dir.join("analyzer-state.json");
        let decs = dir.join("decisions.jsonl");
        let cands = dir.join("report-candidates.jsonl");
        let allow = dir.join("whitelist");
        fs::write(&allow, "").unwrap();

        let paths = AnalyzePaths {
            log_path: log.to_string_lossy().to_string(),
            state_path: state.to_string_lossy().to_string(),
            decisions_path: decs.to_string_lossy().to_string(),
            candidates_path: cands.to_string_lossy().to_string(),
            labels_path: dir.join("labels.jsonl").to_string_lossy().to_string(),
            lock_path: dir.join(".analyze.lock").to_string_lossy().to_string(),
            allowlist_path: allow.to_string_lossy().to_string(),
        };

        let mut content = String::new();
        for i in 0..5 {
            content.push_str(&format!(
                "{{\"ts\":{:.3},\"client_ip\":\"198.51.100.77\",\"proto\":\"HTTP/2.0\",\"caddy_abuseguard_site\":\"protected\",\"caddy_abuseguard_probe\":\"web-probe\",\"site_id\":\"s_aaaaaaaa\",\"source_kind\":\"direct\",\"trap\":\"confirmed_trap\",\"bad_host\":\"\",\"method_class\":\"safe\",\"status_class\":\"404\"}}\n",
                1_700_000_000.0 + i as f64
            ));
        }
        fs::write(&log, &content).unwrap();

        // First complete pass produces 1 decision + 1 candidate.
        let st1 = run_once(&base_cfg(), &paths).unwrap();
        assert_eq!(st1.decisions_emitted, 1);
        assert_eq!(st1.candidates_emitted, 1);

        // Crash point A: simulate crash AFTER decisions.jsonl written, BEFORE
        // report-candidates.jsonl AND analyzer-state.json were persisted.
        fs::remove_file(&state).unwrap();
        fs::remove_file(&cands).unwrap();
        let st_a = run_once(&base_cfg(), &paths).unwrap();
        assert_eq!(st_a.decisions_emitted, 0, "must not duplicate decision");
        assert_eq!(st_a.decisions_deduped, 1);
        assert_eq!(st_a.candidates_emitted, 1, "must complete missing candidate once");
        assert_eq!(fs::read_to_string(&decs).unwrap().lines().count(), 1);
        assert_eq!(fs::read_to_string(&cands).unwrap().lines().count(), 1);

        // Crash point B: simulate crash AFTER both decisions.jsonl & report-candidates.jsonl
        // written, BEFORE analyzer-state.json was saved.
        fs::remove_file(&state).unwrap();
        let st_b = run_once(&base_cfg(), &paths).unwrap();
        assert_eq!(st_b.decisions_emitted, 0);
        assert_eq!(st_b.decisions_deduped, 1);
        assert_eq!(st_b.candidates_emitted, 0);
        assert_eq!(st_b.candidates_deduped, 1);
        assert_eq!(fs::read_to_string(&decs).unwrap().lines().count(), 1);
        assert_eq!(fs::read_to_string(&cands).unwrap().lines().count(), 1);
    }

    #[test]
    fn legacy_5_field_log_candidate_trap_and_corrupt_allowlist_fail_safe() {
        // Legacy 5-field line lacks source_kind -> Unknown -> 0 action.
        let legacy = r#"{"ts":1700000001.0,"client_ip":"198.51.100.88","proto":"HTTP/1.1","caddy_abuseguard_site":"protected","caddy_abuseguard_probe":"web-probe"}"#;
        let ev = parse_log_line(legacy, 1, 0).unwrap();
        assert_eq!(ev.source_kind, SourceKind::Unknown);
        assert_eq!(ev.trap, TrapKind::None);

        // Candidate trap on passthrough site never fires D1a (0 shadow_ban, 0 report
        // candidates), while logging 1 old_only_inferred comparison record because
        // the same 5 hits carry legacy caddy_abuseguard_probe="web-probe".
        let cand_line = r#"{"ts":1700000001.0,"client_ip":"198.51.100.89","proto":"HTTP/1.1","caddy_abuseguard_site":"protected","caddy_abuseguard_probe":"web-probe","site_id":"s_aaaaaaaa","source_kind":"direct","trap":"candidate","bad_host":"","method_class":"safe","status_class":"2xx"}"#;
        let mut evs = Vec::new();
        for i in 0..5u64 {
            let mut e = parse_log_line(cand_line, 1, i * 100).unwrap();
            e.ts_ms += (i as i64) * 1_000;
            evs.push(e);
        }
        let (_, decs, cands) = run_stream(base_cfg(), Some(allow_with("")), &evs);
        assert!(shadow_bans(&decs).is_empty(), "candidate trap must never trigger shadow_ban");
        assert!(cands.is_empty(), "candidate trap must never trigger report candidate");
        assert_eq!(decs.len(), 1);
        assert_eq!(decs[0].action, "old_only_inferred");
        assert_eq!(decs[0].rule, "old_web_probe");
        assert_eq!(decs[0].old_decision, "inferred_web_probe");
        assert_eq!(decs[0].old_jail_enforced, None);

        // Corrupt allowlist pauses run_once without advancing cursor or emitting decisions.
        let dir = TempDir::new("analyze-bad-allow");
        let log = dir.join("access.json");
        let state = dir.join("analyzer-state.json");
        let decs_p = dir.join("decisions.jsonl");
        let allow = dir.join("whitelist");
        fs::write(&allow, "not-an-ip\n").unwrap();
        fs::write(&log, format!("{}\n", cand_line)).unwrap();
        let paths = AnalyzePaths {
            log_path: log.to_string_lossy().to_string(),
            state_path: state.to_string_lossy().to_string(),
            decisions_path: decs_p.to_string_lossy().to_string(),
            candidates_path: dir.join("cands.jsonl").to_string_lossy().to_string(),
            labels_path: dir.join("labels.jsonl").to_string_lossy().to_string(),
            lock_path: dir.join(".analyze.lock").to_string_lossy().to_string(),
            allowlist_path: allow.to_string_lossy().to_string(),
        };
        assert!(run_once(&base_cfg(), &paths).is_err());
        assert!(!state.exists());
        assert!(!decs_p.exists());
    }

    #[test]
    fn d2_pure_per_site_independent_gate_and_shadow_summary_table() {
        let mut cfg = base_cfg();
        cfg.d2_pure_enabled = false;
        cfg.sites.insert(
            "s_enabled1".to_string(),
            SiteRuleOverrides {
                d2_pure_enabled: Some(true),
                ..SiteRuleOverrides::default()
            },
        );

        let mut events = Vec::new();
        let mut off = 0u64;
        for site in ["s_enabled1", "s_observe1"] {
            for i in 0..25i64 {
                events.push(mk_ev(
                    T0 + i * 1_500,
                    "198.51.100.55",
                    Proto::H2,
                    site,
                    SourceKind::Direct,
                    TrapKind::None,
                    false,
                    MethodClass::Safe,
                    StatusClass::S404,
                    off,
                ));
                off += 100;
            }
        }
        let (_, decs, _) = run_stream(cfg, Some(allow_with("")), &events);
        assert_eq!(decs.len(), 2);
        assert_eq!(decs[0].site_id, "s_enabled1");
        assert_eq!(decs[0].action, "shadow_ban");
        assert_eq!(decs[1].site_id, "s_observe1");
        assert_eq!(decs[1].action, "observe_only");

        let dir = TempDir::new("analyze-summary");
        let decs_p = dir.join("decisions.jsonl");
        let labels_p = dir.join("labels.jsonl");
        for d in &decs {
            append_jsonl(decs_p.to_str().unwrap(), d).unwrap();
        }
        // Label only the first record as benign; second stays unknown.
        append_jsonl(
            labels_p.to_str().unwrap(),
            &LabelEntry {
                decision_id: decs[0].decision_id.clone(),
                human_label: "benign".to_string(),
            },
        )
        .unwrap();

        let rows = build_shadow_summary(decs_p.to_str().unwrap(), labels_p.to_str().unwrap()).unwrap();
        assert_eq!(rows.len(), 2);
        let r_en = rows.iter().find(|r| r.site_id == "s_enabled1").unwrap();
        assert_eq!(r_en.candidates, 1);
        assert_eq!(r_en.confirmed_benign, 1);
        assert_eq!(r_en.unknown_label, 0);
        assert!(r_en.has_review_evidence);

        let r_obs = rows.iter().find(|r| r.site_id == "s_observe1").unwrap();
        assert_eq!(r_obs.candidates, 1);
        assert_eq!(r_obs.unknown_label, 1);
        assert_eq!(r_obs.confirmed_malicious, 0, "unknown label must never count as malicious");
        assert!(!r_obs.has_review_evidence);
    }

    #[test]
    fn parses_real_caddy_nested_request_and_integer_status() {
        let caddy_line = r#"{"ts":1700000005.25,"status":404,"request":{"client_ip":"2001:db8::7","proto":"HTTP/2.0"},"caddy_abuseguard_site":"protected","caddy_abuseguard_probe":"web-probe","site_id":"s_deadbeef","source_kind":"direct","trap":"confirmed_trap","method_class":"safe"}"#;
        let ev = parse_log_line(caddy_line, 9, 512).unwrap();
        assert_eq!(ev.ip, canon_ip("2001:db8::7").unwrap());
        assert_eq!(ev.proto, Proto::H2);
        assert_eq!(ev.site_id, "s_deadbeef");
        assert_eq!(ev.source_kind, SourceKind::Direct);
        assert_eq!(ev.trap, TrapKind::Confirmed);
        assert_eq!(ev.method_class, MethodClass::Safe);
        assert_eq!(ev.status_class, StatusClass::S404);
        assert!(ev.old_probe);
    }

    #[test]
    fn restart_preserves_in_flight_600s_trap_window_across_passes() {
        let dir = TempDir::new("analyze-restart-win");
        let log = dir.join("access.json");
        let state = dir.join("analyzer-state.json");
        let decs = dir.join("decisions.jsonl");
        let cands = dir.join("report-candidates.jsonl");
        let allow = dir.join("whitelist");
        fs::write(&allow, "").unwrap();

        let paths = AnalyzePaths {
            log_path: log.to_string_lossy().to_string(),
            state_path: state.to_string_lossy().to_string(),
            decisions_path: decs.to_string_lossy().to_string(),
            candidates_path: cands.to_string_lossy().to_string(),
            labels_path: dir.join("labels.jsonl").to_string_lossy().to_string(),
            lock_path: dir.join(".analyze.lock").to_string_lossy().to_string(),
            allowlist_path: allow.to_string_lossy().to_string(),
        };

        let mk = |ts: f64| {
            format!(
                "{{\"ts\":{:.1},\"client_ip\":\"198.51.100.99\",\"proto\":\"HTTP/1.1\",\"caddy_abuseguard_site\":\"protected\",\"caddy_abuseguard_probe\":\"web-probe\",\"site_id\":\"s_44444444\",\"source_kind\":\"direct\",\"trap\":\"confirmed_trap\",\"bad_host\":\"\",\"method_class\":\"safe\",\"status_class\":\"404\"}}\n",
                ts
            )
        };
        fs::write(&log, format!("{}{}{}", mk(1_700_000_001.0), mk(1_700_000_002.0), mk(1_700_000_003.0))).unwrap();
        let s1 = run_once(&base_cfg(), &paths).unwrap();
        assert_eq!(s1.lines_read, 3);
        assert_eq!(s1.decisions_emitted, 0);

        let mut f = open_append_mode(&paths.log_path, 0o640).unwrap();
        f.write_all(mk(1_700_000_004.0).as_bytes()).unwrap();
        f.write_all(mk(1_700_000_005.0).as_bytes()).unwrap();
        f.flush().unwrap();
        drop(f);

        let s2 = run_once(&base_cfg(), &paths).unwrap();
        assert_eq!(s2.lines_read, 2);
        assert_eq!(s2.decisions_emitted, 1);
        assert_eq!(s2.candidates_emitted, 1);

        // Once banned, in-flight window for this key must be cleared in persisted state.
        let persisted = load_state(&paths.state_path).unwrap();
        assert!(!persisted.active_windows.contains_key("s_44444444|198.51.100.99"));
    }

    #[test]
    fn missing_site_id_skips_per_site_rules_and_keeps_d5_host_rule() {
        // Two upgraded/legacy streams lacking site_id must NEVER merge into a shared
        // `_default_` bucket and must skip per-site rules (D1-D4).
        let unattributed_traps: Vec<ParsedEvent> = (0..5i64)
            .map(|i| {
                mk_ev(
                    T0 + i * 1_000,
                    "198.51.100.120",
                    Proto::H1,
                    "", // missing site_id
                    SourceKind::Direct,
                    TrapKind::Confirmed,
                    false,
                    MethodClass::Safe,
                    StatusClass::S404,
                    (i as u64) * 100,
                )
            })
            .collect();
        let (a, decs, cands) = run_stream(base_cfg(), Some(allow_with("")), &unattributed_traps);
        assert!(shadow_bans(&decs).is_empty(), "missing site_id must skip D1a");
        assert!(cands.is_empty());
        assert_eq!(a.stats.skipped_missing_site_id, 5);

        // Host-scoped D5 (bad_host) legitimately has no site_id and still triggers when enabled.
        let mut cfg_d5 = base_cfg();
        cfg_d5.d5_enabled = true;
        let bad_hosts: Vec<ParsedEvent> = (0..8i64)
            .map(|i| {
                mk_ev(
                    T0 + i * 2_000,
                    "198.51.100.121",
                    Proto::H1,
                    "",
                    SourceKind::Direct,
                    TrapKind::None,
                    true,
                    MethodClass::Safe,
                    StatusClass::S404,
                    (i as u64) * 100,
                )
            })
            .collect();
        let (_, decs_d5, _) = run_stream(cfg_d5, Some(allow_with("")), &bad_hosts);
        assert_eq!(shadow_bans(&decs_d5).len(), 1);
        assert_eq!(shadow_bans(&decs_d5)[0].rule, "d5");
        assert_eq!(shadow_bans(&decs_d5)[0].site_id, HOST_SCOPE_SITE_ID);
    }

    #[test]
    fn old_only_inferred_recorded_in_shadow_summary_distinct_from_live_jail() {
        let dir = TempDir::new("analyze-old-only");
        let decs_p = dir.join("decisions.jsonl");
        let labels_p = dir.join("labels.jsonl");

        // Stream A: direct passthrough site with 5x old web-probe (trap="candidate") -> old_only_inferred
        // Stream B: trusted_proxy with 5x old web-probe -> old_only_inferred (new rules intentionally skip)
        let mut events = Vec::new();
        for i in 0..5i64 {
            let mut e1 = mk_ev(
                T0 + i * 1_000,
                "198.51.100.130",
                Proto::H1,
                "s_11111111",
                SourceKind::Direct,
                TrapKind::Candidate,
                false,
                MethodClass::Safe,
                StatusClass::S2xx,
                (i as u64) * 100,
            );
            e1.old_probe = true;
            events.push(e1);

            let mut e2 = mk_ev(
                T0 + 10_000 + i * 1_000,
                "198.51.100.131",
                Proto::H2,
                "s_22222222",
                SourceKind::TrustedProxy,
                TrapKind::Confirmed,
                false,
                MethodClass::Safe,
                StatusClass::S404,
                1_000 + (i as u64) * 100,
            );
            e2.old_probe = true;
            events.push(e2);
        }
        let (a, decs, cands) = run_stream(base_cfg(), Some(allow_with("")), &events);
        assert!(shadow_bans(&decs).is_empty());
        assert!(cands.is_empty());
        assert_eq!(a.stats.old_only_inferred_emitted, 2);
        assert_eq!(decs.len(), 2);
        for d in &decs {
            assert_eq!(d.action, "old_only_inferred");
            assert_eq!(d.rule, "old_web_probe");
            assert_eq!(d.old_decision, "inferred_web_probe");
            assert_eq!(d.old_jail_enforced, None);
            append_jsonl(decs_p.to_str().unwrap(), d).unwrap();
        }

        let rows = build_shadow_summary(decs_p.to_str().unwrap(), labels_p.to_str().unwrap()).unwrap();
        assert_eq!(rows.len(), 2);
        for site in ["s_11111111", "s_22222222"] {
            let r = rows
                .iter()
                .find(|r| r.site_id == site && r.rule == "old_web_probe")
                .unwrap();
            assert_eq!(r.candidates, 1);
            assert_eq!(r.shadow_bans, 0);
            assert_eq!(r.old_only_inferred, 1);
            assert_eq!(r.unknown_label, 1);
            assert!(!r.has_review_evidence);
        }
    }

    #[test]
    fn watch_tick_rolls_back_tainted_memory_on_write_failure_and_recovers_candidate() {
        let dir = TempDir::new("analyze-watch-recover");
        let log = dir.join("access.json");
        let state = dir.join("analyzer-state.json");
        let decs = dir.join("decisions.jsonl");
        let cands = dir.join("report-candidates.jsonl");
        let allow = dir.join("whitelist");
        fs::write(&allow, "").unwrap();

        let mut content = String::new();
        for i in 0..5 {
            content.push_str(&format!(
                "{{\"ts\":{:.3},\"client_ip\":\"198.51.100.140\",\"proto\":\"HTTP/2.0\",\"caddy_abuseguard_site\":\"protected\",\"caddy_abuseguard_probe\":\"web-probe\",\"site_id\":\"s_55555555\",\"source_kind\":\"direct\",\"trap\":\"confirmed_trap\",\"bad_host\":\"\",\"method_class\":\"safe\",\"status_class\":\"404\"}}\n",
                1_700_000_000.0 + i as f64
            ));
        }
        fs::write(&log, &content).unwrap();

        let paths = AnalyzePaths {
            log_path: log.to_string_lossy().to_string(),
            state_path: state.to_string_lossy().to_string(),
            decisions_path: decs.to_string_lossy().to_string(),
            candidates_path: cands.to_string_lossy().to_string(),
            labels_path: dir.join("labels.jsonl").to_string_lossy().to_string(),
            lock_path: dir.join(".analyze.lock").to_string_lossy().to_string(),
            allowlist_path: allow.to_string_lossy().to_string(),
        };

        // Inject a write failure specifically on report-candidates.jsonl AFTER
        // decisions.jsonl succeeds, by placing a directory at the candidate path.
        fs::create_dir(&cands).unwrap();
        let mut live: Option<Analyzer> = None;
        assert!(
            watch_tick(&base_cfg(), &paths, &mut live).is_err(),
            "watch_tick must fail when candidates_path cannot be appended"
        );
        assert!(
            live.is_none(),
            "tainted in-memory analyzer state must be discarded on write failure"
        );
        assert_eq!(fs::read_to_string(&decs).unwrap().lines().count(), 1);
        assert!(!state.exists(), "cursor state must not advance on failed tick");

        // Clear the write fault and retry on the SAME persistent watch loop variable.
        fs::remove_dir(&cands).unwrap();
        watch_tick(&base_cfg(), &paths, &mut live).unwrap();
        assert!(live.is_some());
        assert_eq!(
            fs::read_to_string(&decs).unwrap().lines().count(),
            1,
            "retried tick must not duplicate decision"
        );
        assert_eq!(
            fs::read_to_string(&cands).unwrap().lines().count(),
            1,
            "retried tick must recover the missing report candidate"
        );
    }
}

