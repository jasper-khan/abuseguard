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
use std::path::{Path, PathBuf};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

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

    fn min_max_in(&self, now_ms: i64, window_ms: i64) -> Option<(u32, i64, i64)> {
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
        if count == 0 {
            None
        } else {
            Some((count, min_ts, max_ts))
        }
    }

    fn stats_in(&self, now_ms: i64, window_ms: i64) -> (u32, i64) {
        match self.min_max_in(now_ms, window_ms) {
            Some((count, min_ts, max_ts)) => {
                let span = if count >= 2 { max_ts - min_ts } else { 0 };
                (count, span)
            }
            None => (0, 0),
        }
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

/// Optional in-memory window metrics captured during replay/explain; never
/// serialized into persisted decisions.jsonl (existing history shows "未记录").
#[derive(serde::Serialize, Debug, Clone, PartialEq, Eq)]
pub struct RuleEvidence {
    pub window_ms: i64,
    pub count: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub count_max: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub denominator: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub good_count_min: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub good_count: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trap_count: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trap_count_max: Option<u32>,
    pub span_ms: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub span_max_ms: Option<i64>,
    pub is_conservative_bound: bool,
    pub summary: String,
}

fn fmt_count_range(min: u32, max: u32) -> String {
    if min == max {
        min.to_string()
    } else {
        format!("{}..{}", min, max)
    }
}

fn fmt_span_range(min_ms: i64, max_ms: i64) -> String {
    if min_ms == max_ms {
        format!("{:.1}s", min_ms as f64 / 1000.0)
    } else {
        format!(
            "{:.1}s..{:.1}s",
            min_ms as f64 / 1000.0,
            max_ms as f64 / 1000.0
        )
    }
}

#[derive(serde::Serialize, Default, Debug, Clone, PartialEq, Eq)]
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
        old_trigger_stats: Option<(u32, i64)>,
        capture_evidence: bool,
    ) -> (Option<DecisionRecord>, Option<RuleEvidence>) {
        if !old_newly_triggered {
            return (None, None);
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
            return (None, None);
        }
        self.stats.old_only_inferred_emitted += 1;
        self.record_seen_id(decision_id.clone());
        let evidence = if capture_evidence {
            let (cnt, span) = old_trigger_stats.unwrap_or((5, 0));
            Some(RuleEvidence {
                window_ms: WIN_600S_MS,
                count: cnt,
                count_max: None,
                denominator: None,
                good_count_min: None,
                good_count: None,
                trap_count: None,
                trap_count_max: None,
                span_ms: span,
                span_max_ms: None,
                is_conservative_bound: false,
                summary: format!(
                    "legacy web-probe({})={}/5 in 600s, span={:.1}s (log-inferred only)",
                    ev.proto.transport_str(),
                    cnt,
                    span as f64 / 1000.0
                ),
            })
        } else {
            None
        };
        (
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
            }),
            evidence,
        )
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn process_event(
        &mut self,
        ev: &ParsedEvent,
    ) -> (Option<DecisionRecord>, Option<ReportCandidateRecord>) {
        let (d, c, _) = self.process_event_inner(ev, false);
        (d, c)
    }

    fn process_event_inner(
        &mut self,
        ev: &ParsedEvent,
        capture_evidence: bool,
    ) -> (
        Option<DecisionRecord>,
        Option<ReportCandidateRecord>,
        Option<RuleEvidence>,
    ) {
        // Fail-safe: unreadable or invalid allowlist pauses all new decisions/candidates.
        let allow = match &self.allowlist {
            Some(a) => a,
            None => return (None, None, None),
        };

        let ip_str = ev.ip.to_string();
        if allow.contains(&ip_str) {
            self.stats.skipped_allowlisted += 1;
            return (None, None, None);
        }

        // Track log-inferred legacy probe timeline purely for Shadow comparison metadata
        // (distinct from live fail2ban-rs jail enforcement).
        let mut old_just_triggered = false;
        let mut old_trigger_stats: Option<(u32, i64)> = None;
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
                        let (cnt, span) = st.old_probe_h1.stats_in(ev.ts_ms, WIN_600S_MS);
                        if cnt >= 5 {
                            old_just_triggered = true;
                            old_trigger_stats = Some((cnt, span));
                            st.old_probe_h1.clear();
                        }
                    }
                    Proto::H2 => {
                        st.old_probe_h2.record(ev.ts_ms, WIN_600S_MS);
                        let (cnt, span) = st.old_probe_h2.stats_in(ev.ts_ms, WIN_600S_MS);
                        if cnt >= 5 {
                            old_just_triggered = true;
                            old_trigger_stats = Some((cnt, span));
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
                let (d, e) = self.maybe_emit_old_only_inferred(
                    ev,
                    &ip_str,
                    old_newly_triggered,
                    old_trigger_stats,
                    capture_evidence,
                );
                return (d, None, e);
            }
            SourceKind::Unknown => {
                self.stats.skipped_source_unknown += 1;
                let (d, e) = self.maybe_emit_old_only_inferred(
                    ev,
                    &ip_str,
                    old_newly_triggered,
                    old_trigger_stats,
                    capture_evidence,
                );
                return (d, None, e);
            }
        }

        let class = classify_event(ev);
        if class == EventClass::Neutral {
            let (d, e) = self.maybe_emit_old_only_inferred(
                ev,
                &ip_str,
                old_newly_triggered,
                old_trigger_stats,
                capture_evidence,
            );
            return (d, None, e);
        }

        // Unattributed records (missing site_id) skip all per-site rules (D1-D4)
        // so upgraded/legacy sites can never cross-contaminate one another.
        if class != EventClass::BadHost && ev.site_id.is_empty() {
            self.stats.skipped_missing_site_id += 1;
            let (d, e) = self.maybe_emit_old_only_inferred(
                ev,
                &ip_str,
                old_newly_triggered,
                old_trigger_stats,
                capture_evidence,
            );
            return (d, None, e);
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
                return (None, None, None);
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
        let matched = self.evaluate_rules(state_key, class, ev.proto, ev.ts_ms, capture_evidence);
        let (rule, rule_evidence) = match matched {
            Some(pair) => pair,
            None => {
                let (d, e) = self.maybe_emit_old_only_inferred(
                    ev,
                    &ip_str,
                    old_newly_triggered,
                    old_trigger_stats,
                    capture_evidence,
                );
                return (d, None, e);
            }
        };

        let hour_bucket = ev.ts_ms / HOUR_MS;
        let enabled = self.rule_enabled(scope_site, rule);
        if !enabled {
            let obs_key = format!("{}|{}|{}|{}", scope_site, ip_str, rule.as_str(), hour_bucket);
            if !self.record_observe_key(obs_key) {
                let (d, e) = self.maybe_emit_old_only_inferred(
                    ev,
                    &ip_str,
                    old_newly_triggered,
                    old_trigger_stats,
                    capture_evidence,
                );
                return (d, None, e);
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
            return (Some(rec), None, rule_evidence);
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
        let evidence = if decision.is_some() {
            rule_evidence
        } else {
            None
        };
        (decision, candidate, evidence)
    }

    fn evaluate_rules(
        &mut self,
        state_key: StateKey,
        class: EventClass,
        proto: Proto,
        now_ms: i64,
        capture_evidence: bool,
    ) -> Option<(RuleKind, Option<RuleEvidence>)> {
        let st = *self.lru.get_or_insert_mut(state_key);
        match class {
            EventClass::TrapHit => {
                let h1 = st.trap_h1.min_max_in(now_ms, WIN_600S_MS);
                let h2 = st.trap_h2.min_max_in(now_ms, WIN_600S_MS);
                let h1_cnt = h1.map_or(0, |x| x.0);
                let h2_cnt = h2.map_or(0, |x| x.0);
                let (same_proto, same_span) = match proto {
                    Proto::H1 => (h1_cnt, h1.map_or(0, |(_, lo, hi)| hi - lo)),
                    Proto::H2 => (h2_cnt, h2.map_or(0, |(_, lo, hi)| hi - lo)),
                    Proto::Other => (0, 0),
                };
                if same_proto >= 5 {
                    let ev = capture_evidence.then(|| RuleEvidence {
                        window_ms: WIN_600S_MS,
                        count: same_proto,
                        count_max: None,
                        denominator: None,
                        good_count_min: None,
                        good_count: None,
                        trap_count: Some(same_proto),
                        trap_count_max: None,
                        span_ms: same_span,
                        span_max_ms: None,
                        is_conservative_bound: false,
                        summary: format!(
                            "confirmed_trap({})={}/5 in 600s, span={:.1}s",
                            proto.transport_str(),
                            same_proto,
                            same_span as f64 / 1000.0
                        ),
                    });
                    return Some((RuleKind::D1a, ev));
                }
                if h1_cnt + h2_cnt >= 5 {
                    let ev = capture_evidence.then(|| {
                        let combined_span = match (h1, h2) {
                            (Some((_, a_lo, a_hi)), Some((_, b_lo, b_hi))) => {
                                a_hi.max(b_hi) - a_lo.min(b_lo)
                            }
                            (Some((_, lo, hi)), None) | (None, Some((_, lo, hi))) => hi - lo,
                            (None, None) => 0,
                        };
                        let total = h1_cnt + h2_cnt;
                        RuleEvidence {
                            window_ms: WIN_600S_MS,
                            count: total,
                            count_max: None,
                            denominator: None,
                            good_count_min: None,
                            good_count: None,
                            trap_count: Some(total),
                            trap_count_max: None,
                            span_ms: combined_span,
                            span_max_ms: None,
                            is_conservative_bound: false,
                            summary: format!(
                                "confirmed_trap(h1={}, h2={}, total={}/5) in 600s, span={:.1}s",
                                h1_cnt,
                                h2_cnt,
                                total,
                                combined_span as f64 / 1000.0
                            ),
                        }
                    });
                    return Some((RuleKind::D1b, ev));
                }
                if let Some(ev) = self.check_d2_trap(&st, now_ms, capture_evidence) {
                    return Some((RuleKind::D2Trap, ev));
                }
                None
            }
            EventClass::NotFound => {
                if let Some(ev) = self.check_d2_trap(&st, now_ms, capture_evidence) {
                    return Some((RuleKind::D2Trap, ev));
                }
                if let Some(ev) = self.check_d2_pure(&st, now_ms, capture_evidence) {
                    return Some((RuleKind::D2Pure, ev));
                }
                None
            }
            EventClass::AuthFail => self
                .check_d3(&st, now_ms, capture_evidence)
                .map(|ev| (RuleKind::D3, ev)),
            EventClass::RateLimitHit => self
                .check_d4(&st, now_ms, capture_evidence)
                .map(|ev| (RuleKind::D4, ev)),
            EventClass::BadHost => {
                let (cnt, span) = st.bad_host.stats_in(now_ms, WIN_600S_MS);
                if cnt >= 8 && span >= SPAN_10S_MS {
                    let ev = capture_evidence.then(|| RuleEvidence {
                        window_ms: WIN_600S_MS,
                        count: cnt,
                        count_max: None,
                        denominator: None,
                        good_count_min: None,
                        good_count: None,
                        trap_count: None,
                        trap_count_max: None,
                        span_ms: span,
                        span_max_ms: None,
                        is_conservative_bound: false,
                        summary: format!(
                            "bad_host={} (>=8), span={:.1}s (>=10s) in 600s",
                            cnt,
                            span as f64 / 1000.0
                        ),
                    });
                    return Some((RuleKind::D5, ev));
                }
                None
            }
            EventClass::GoodWrite | EventClass::GoodRead | EventClass::Neutral => None,
        }
    }

    /// D2-1: >=1 trap60 AND 404 >= 10 AND 404/(404+good) >= 70% AND span >= 30s.
    /// Conservative bounds guarantee zero false positives when a bucket straddles now-60s.
    fn check_d2_trap(
        &mut self,
        st: &KeyState,
        now_ms: i64,
        capture_evidence: bool,
    ) -> Option<Option<RuleEvidence>> {
        let trap = st.trap60.query(now_ms, WIN_60S_MS, BUCKET_5S_MS);
        let nf = st.not_found.query(now_ms, WIN_60S_MS, BUCKET_5S_MS);
        let good = st.ord_good.query(now_ms, WIN_60S_MS, BUCKET_5S_MS);

        let guaranteed = trap.min_count >= 1
            && nf.min_count >= 10
            && nf.min_span_ms >= SPAN_30S_MS
            && ratio_ge(nf.min_count, good.max_count, 7, 10);
        if guaranteed {
            let ev = capture_evidence.then(|| {
                let denom = nf.min_count.saturating_add(good.max_count);
                let pct = if denom > 0 {
                    (nf.min_count as f64) * 100.0 / (denom as f64)
                } else {
                    0.0
                };
                let straddled = trap.min_count != trap.max_count
                    || nf.min_count != nf.max_count
                    || nf.min_span_ms != nf.max_span_ms
                    || good.min_count != good.max_count;
                let summary = if !straddled {
                    format!(
                        "trap60={} (>=1), 404={}/{} ({:.1}% >= 70%), span={:.1}s (>=30s) in 60s",
                        trap.min_count,
                        nf.min_count,
                        denom,
                        pct,
                        nf.min_span_ms as f64 / 1000.0
                    )
                } else {
                    format!(
                        "trap60={} (>=1), 404={}, good={} (conservative ratio>={:.1}%, >=70%), span={} (>=30s) in 60s [conservative bounds]",
                        fmt_count_range(trap.min_count, trap.max_count),
                        fmt_count_range(nf.min_count, nf.max_count),
                        fmt_count_range(good.min_count, good.max_count),
                        pct,
                        fmt_span_range(nf.min_span_ms, nf.max_span_ms),
                    )
                };
                RuleEvidence {
                    window_ms: WIN_60S_MS,
                    count: nf.min_count,
                    count_max: Some(nf.max_count),
                    denominator: Some(denom),
                    good_count_min: Some(good.min_count),
                    good_count: Some(good.max_count),
                    trap_count: Some(trap.min_count),
                    trap_count_max: Some(trap.max_count),
                    span_ms: nf.min_span_ms,
                    span_max_ms: Some(nf.max_span_ms),
                    is_conservative_bound: straddled,
                    summary,
                }
            });
            return Some(ev);
        }
        let possible = trap.max_count >= 1
            && nf.max_count >= 10
            && nf.max_span_ms >= SPAN_30S_MS
            && ratio_ge(nf.max_count, good.min_count, 7, 10);
        if possible {
            self.stats.ambiguous_boundary_skips += 1;
        }
        None
    }

    /// D2-2: 404 >= 25 AND 404/(404+good) >= 80% AND span >= 30s.
    fn check_d2_pure(
        &mut self,
        st: &KeyState,
        now_ms: i64,
        capture_evidence: bool,
    ) -> Option<Option<RuleEvidence>> {
        let nf = st.not_found.query(now_ms, WIN_60S_MS, BUCKET_5S_MS);
        let good = st.ord_good.query(now_ms, WIN_60S_MS, BUCKET_5S_MS);

        let guaranteed = nf.min_count >= 25
            && nf.min_span_ms >= SPAN_30S_MS
            && ratio_ge(nf.min_count, good.max_count, 8, 10);
        if guaranteed {
            let ev = capture_evidence.then(|| {
                let denom = nf.min_count.saturating_add(good.max_count);
                let pct = if denom > 0 {
                    (nf.min_count as f64) * 100.0 / (denom as f64)
                } else {
                    0.0
                };
                let straddled = nf.min_count != nf.max_count
                    || nf.min_span_ms != nf.max_span_ms
                    || good.min_count != good.max_count;
                let summary = if !straddled {
                    format!(
                        "404={}/{} ({:.1}% >= 80%), span={:.1}s (>=30s) in 60s",
                        nf.min_count,
                        denom,
                        pct,
                        nf.min_span_ms as f64 / 1000.0
                    )
                } else {
                    format!(
                        "404={}, good={} (conservative ratio>={:.1}%, >=80%), span={} (>=30s) in 60s [conservative bounds]",
                        fmt_count_range(nf.min_count, nf.max_count),
                        fmt_count_range(good.min_count, good.max_count),
                        pct,
                        fmt_span_range(nf.min_span_ms, nf.max_span_ms),
                    )
                };
                RuleEvidence {
                    window_ms: WIN_60S_MS,
                    count: nf.min_count,
                    count_max: Some(nf.max_count),
                    denominator: Some(denom),
                    good_count_min: Some(good.min_count),
                    good_count: Some(good.max_count),
                    trap_count: None,
                    trap_count_max: None,
                    span_ms: nf.min_span_ms,
                    span_max_ms: Some(nf.max_span_ms),
                    is_conservative_bound: straddled,
                    summary,
                }
            });
            return Some(ev);
        }
        let possible = nf.max_count >= 25
            && nf.max_span_ms >= SPAN_30S_MS
            && ratio_ge(nf.max_count, good.min_count, 8, 10);
        if possible {
            self.stats.ambiguous_boundary_skips += 1;
        }
        None
    }

    /// D3: auth_fail >= 12 AND write_ok/(write_ok+auth_fail) < 10% AND span >= 30s (120s window).
    fn check_d3(
        &mut self,
        st: &KeyState,
        now_ms: i64,
        capture_evidence: bool,
    ) -> Option<Option<RuleEvidence>> {
        let af = st.auth_fail.query(now_ms, WIN_120S_MS, BUCKET_10S_MS);
        let wok = st.write_ok.query(now_ms, WIN_120S_MS, BUCKET_10S_MS);

        // write_ok / (write_ok + auth_fail) < 1/10  <=>  9 * write_ok < auth_fail
        let guaranteed = af.min_count >= 12
            && af.min_span_ms >= SPAN_30S_MS
            && (9u64 * (wok.max_count as u64)) < (af.min_count as u64);
        if guaranteed {
            let ev = capture_evidence.then(|| {
                let denom = af.min_count.saturating_add(wok.max_count);
                let ok_pct = if denom > 0 {
                    (wok.max_count as f64) * 100.0 / (denom as f64)
                } else {
                    0.0
                };
                let straddled = af.min_count != af.max_count
                    || af.min_span_ms != af.max_span_ms
                    || wok.min_count != wok.max_count;
                let summary = if !straddled {
                    format!(
                        "auth_fail={}, write_ok={}/{} ({:.1}% < 10%), span={:.1}s (>=30s) in 120s",
                        af.min_count,
                        wok.max_count,
                        denom,
                        ok_pct,
                        af.min_span_ms as f64 / 1000.0
                    )
                } else {
                    format!(
                        "auth_fail={}, write_ok={} (conservative write_ok<={:.1}%, <10%), span={} (>=30s) in 120s [conservative bounds]",
                        fmt_count_range(af.min_count, af.max_count),
                        fmt_count_range(wok.min_count, wok.max_count),
                        ok_pct,
                        fmt_span_range(af.min_span_ms, af.max_span_ms),
                    )
                };
                RuleEvidence {
                    window_ms: WIN_120S_MS,
                    count: af.min_count,
                    count_max: Some(af.max_count),
                    denominator: Some(denom),
                    good_count_min: Some(wok.min_count),
                    good_count: Some(wok.max_count),
                    trap_count: None,
                    trap_count_max: None,
                    span_ms: af.min_span_ms,
                    span_max_ms: Some(af.max_span_ms),
                    is_conservative_bound: straddled,
                    summary,
                }
            });
            return Some(ev);
        }
        let possible = af.max_count >= 12
            && af.max_span_ms >= SPAN_30S_MS
            && (9u64 * (wok.min_count as u64)) < (af.max_count as u64);
        if possible {
            self.stats.ambiguous_boundary_skips += 1;
        }
        None
    }

    /// D4: 429 >= 15 AND span >= 30s (60s window).
    fn check_d4(
        &mut self,
        st: &KeyState,
        now_ms: i64,
        capture_evidence: bool,
    ) -> Option<Option<RuleEvidence>> {
        let rl = st.rate_limit.query(now_ms, WIN_60S_MS, BUCKET_5S_MS);
        let guaranteed = rl.min_count >= 15 && rl.min_span_ms >= SPAN_30S_MS;
        if guaranteed {
            let ev = capture_evidence.then(|| {
                let straddled = rl.min_count != rl.max_count || rl.min_span_ms != rl.max_span_ms;
                let summary = if !straddled {
                    format!(
                        "429={} (>=15), span={:.1}s (>=30s) in 60s",
                        rl.min_count,
                        rl.min_span_ms as f64 / 1000.0
                    )
                } else {
                    format!(
                        "429={} (>=15), span={} (>=30s) in 60s [conservative bounds]",
                        fmt_count_range(rl.min_count, rl.max_count),
                        fmt_span_range(rl.min_span_ms, rl.max_span_ms),
                    )
                };
                RuleEvidence {
                    window_ms: WIN_60S_MS,
                    count: rl.min_count,
                    count_max: Some(rl.max_count),
                    denominator: None,
                    good_count_min: None,
                    good_count: None,
                    trap_count: None,
                    trap_count_max: None,
                    span_ms: rl.min_span_ms,
                    span_max_ms: Some(rl.max_span_ms),
                    is_conservative_bound: straddled,
                    summary,
                }
            });
            return Some(ev);
        }
        let possible = rl.max_count >= 15 && rl.max_span_ms >= SPAN_30S_MS;
        if possible {
            self.stats.ambiguous_boundary_skips += 1;
        }
        None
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

fn consume_file_with<FD, FC>(
    analyzer: &mut Analyzer,
    path: &str,
    inode: u64,
    start_offset: u64,
    capture_evidence: bool,
    last_ts_ms: &mut i64,
    mut on_decision: FD,
    mut on_candidate: FC,
) -> Result<u64, String>
where
    FD: FnMut(DecisionRecord, Option<RuleEvidence>) -> Result<(), String>,
    FC: FnMut(ReportCandidateRecord) -> Result<(), String>,
{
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
            let (dec, cand, evid) = analyzer.process_event_inner(&ev, capture_evidence);
            if let Some(d) = dec {
                let id = d.decision_id.clone();
                on_decision(d, evid)?;
                analyzer.written_decisions.insert(id);
            }
            if let Some(c) = cand {
                let id = c.decision_id.clone();
                on_candidate(c)?;
                analyzer.written_candidates.insert(id);
            }
        }
    }
    Ok(offset)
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
    consume_file_with(
        analyzer,
        path,
        inode,
        start_offset,
        false,
        last_ts_ms,
        |d, _| append_jsonl(decisions_path, &d),
        |c| append_jsonl(candidates_path, &c),
    )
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

fn load_label_overrides_filtered(
    labels_path: &str,
    only_ids: Option<&HashSet<String>>,
) -> HashMap<String, String> {
    let mut label_overrides: HashMap<String, String> = HashMap::new();
    if labels_path.is_empty() {
        return label_overrides;
    }
    if let Ok(f) = File::open(labels_path) {
        for line in BufReader::new(f).lines().map_while(Result::ok) {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(lbl) = serde_json::from_str::<LabelEntry>(trimmed) {
                if only_ids.map_or(true, |set| set.contains(&lbl.decision_id)) {
                    label_overrides.insert(lbl.decision_id, lbl.human_label);
                }
            }
        }
    }
    label_overrides
}

fn for_each_decision_record<F>(
    decisions_path: &str,
    allow_missing: bool,
    mut on_record: F,
) -> Result<(), String>
where
    F: FnMut(DecisionRecord),
{
    let f = match File::open(decisions_path) {
        Ok(f) => f,
        Err(e) if allow_missing && e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("open decisions {}: {}", decisions_path, io_err(e))),
    };
    for line in BufReader::new(f).lines().map_while(Result::ok) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(rec) = serde_json::from_str::<DecisionRecord>(trimmed) {
            on_record(rec);
        }
    }
    Ok(())
}

fn load_candidates_filtered(
    candidates_path: &str,
    allow_missing: bool,
    only_ids: &HashSet<String>,
) -> Result<HashMap<String, ReportCandidateRecord>, String> {
    let mut out = HashMap::new();
    if candidates_path.is_empty() {
        return Ok(out);
    }
    let f = match File::open(candidates_path) {
        Ok(f) => f,
        Err(e) if allow_missing && e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(format!("open candidates {}: {}", candidates_path, io_err(e))),
    };
    if only_ids.is_empty() {
        return Ok(out);
    }
    for line in BufReader::new(f).lines() {
        let line = line.map_err(|e| format!("read candidates {}: {}", candidates_path, io_err(e)))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(rec) = serde_json::from_str::<ReportCandidateRecord>(trimmed) {
            if only_ids.contains(&rec.decision_id) {
                out.insert(rec.decision_id.clone(), rec);
            }
        }
    }
    Ok(out)
}

#[derive(Default)]
struct SummaryAccumulator {
    rows: BTreeMap<(String, String), SummaryRow>,
}

impl SummaryAccumulator {
    fn add(&mut self, rec: &DecisionRecord, label_overrides: &HashMap<String, String>) {
        let label = label_overrides
            .get(&rec.decision_id)
            .map(|s| s.as_str())
            .unwrap_or(rec.human_label.as_str());
        let row = self
            .rows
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

    fn finish(self) -> Vec<SummaryRow> {
        let mut out: Vec<SummaryRow> = self.rows.into_values().collect();
        for r in &mut out {
            r.has_review_evidence = r.candidates > 0 && r.unknown_label == 0;
        }
        out
    }
}

pub fn summarize_decisions(
    decisions: &[DecisionRecord],
    label_overrides: &HashMap<String, String>,
) -> Vec<SummaryRow> {
    let mut acc = SummaryAccumulator::default();
    for rec in decisions {
        acc.add(rec, label_overrides);
    }
    acc.finish()
}

fn print_summary_table(rows: &[SummaryRow]) {
    if rows.is_empty() {
        println!("No shadow candidates recorded yet (0 candidates is not false-positive evidence).");
        return;
    }
    println!(
        "{:<15} {:<14} {:>10} {:>8} {:>9} {:>8} {:>9} {:>8} {:>9} {:>9}",
        "site_id",
        "rule",
        "candidates",
        "new_ban",
        "old_only",
        "benign",
        "malicious",
        "unknown",
        "trunc_old",
        "evidenced"
    );
    for r in rows {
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

pub fn build_shadow_summary(
    decisions_path: &str,
    labels_path: &str,
) -> Result<Vec<SummaryRow>, String> {
    let label_overrides = load_label_overrides_filtered(labels_path, None);
    let mut acc = SummaryAccumulator::default();
    for_each_decision_record(decisions_path, true, |rec| acc.add(&rec, &label_overrides))?;
    Ok(acc.finish())
}

// --- CLI entrypoint ----------------------------------------------------------

pub fn run(args: &[String]) -> i32 {
    match args.first().map(|s| s.as_str()) {
        Some("replay") => return run_replay_cli(&args[1..]),
        Some("explain") => return run_explain_cli(&args[1..]),
        _ => {}
    }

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
                    "analyze: unknown arg {:?} (use --once | --watch [--interval-ms N] | --summary [--json] | replay ... | explain ... | --config/--log/--state/--decisions/--candidates/--labels/--allowlist)",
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
                } else {
                    print_summary_table(&rows);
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

// --- offline isolated replay & read-only decision explain --------------------

const DEFAULT_PROD_STATE_DIR: &str = "/var/lib/caddy-abuseguard";

#[derive(serde::Serialize, Debug, Clone)]
pub struct ReplayResult {
    pub files: Vec<String>,
    pub stats: PassStats,
    pub summary: Vec<SummaryRow>,
    pub decisions: Vec<DecisionRecord>,
    pub candidates: Vec<ReportCandidateRecord>,
}

#[derive(serde::Serialize, Debug, Clone, PartialEq, Eq)]
pub struct ReplayDiff {
    pub unchanged_count: usize,
    pub added: Vec<DecisionRecord>,
    pub removed: Vec<DecisionRecord>,
    pub base_summary: Vec<SummaryRow>,
    pub compare_summary: Vec<SummaryRow>,
    pub base_report_candidates: usize,
    pub compare_report_candidates: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct SemanticDecisionKey {
    site_id: String,
    ip: String,
    rule: String,
    action: String,
    tier: String,
    ts_ms: i64,
}

impl SemanticDecisionKey {
    fn from_record(r: &DecisionRecord) -> Self {
        Self {
            site_id: r.site_id.clone(),
            ip: r.ip.clone(),
            rule: r.rule.clone(),
            action: r.action.clone(),
            tier: r.tier.clone(),
            ts_ms: r.ts_ms,
        }
    }
}

fn push_replay_event(
    analyzer: &mut Analyzer,
    ev: &ParsedEvent,
    capture_evidence: bool,
    decisions: &mut Vec<DecisionRecord>,
    evidences: &mut Vec<Option<RuleEvidence>>,
    candidates: &mut Vec<ReportCandidateRecord>,
) {
    let (dec, cand, evid) = analyzer.process_event_inner(ev, capture_evidence);
    if let Some(d) = dec {
        let id = d.decision_id.clone();
        decisions.push(d);
        if capture_evidence {
            evidences.push(evid);
        }
        analyzer.written_decisions.insert(id);
    }
    if let Some(c) = cand {
        let id = c.decision_id.clone();
        candidates.push(c);
        analyzer.written_candidates.insert(id);
    }
}

fn replay_files_inner(
    cfg: &AnalyzerCfg,
    allowlist_path: &str,
    log_paths: &[String],
    capture_evidence: bool,
) -> Result<(ReplayResult, Vec<Option<RuleEvidence>>), String> {
    if log_paths.is_empty() {
        return Err("replay requires at least one log file".to_string());
    }
    if allowlist_path.is_empty() {
        return Err(
            "allowlist path is required (pass --allowlist <path> or --config <path>)".to_string(),
        );
    }
    let allowlist = load_allowlist(allowlist_path)
        .map_err(|e| format!("allowlist fail-safe pause ({}): {}", allowlist_path, e))?;

    // Constructively isolated: always starts from empty PersistedState, never
    // reads analyzer-state.json, never takes .analyze.lock, never writes prod paths.
    let mut analyzer = Analyzer::new(cfg.clone(), Some(allowlist), PersistedState::default());
    let mut decisions: Vec<DecisionRecord> = Vec::new();
    let mut evidences: Vec<Option<RuleEvidence>> = Vec::new();
    let mut candidates: Vec<ReportCandidateRecord> = Vec::new();
    let mut buf = String::new();

    for path in log_paths {
        let f = File::open(path).map_err(|e| format!("open log {}: {}", path, io_err(e)))?;
        let meta = f
            .metadata()
            .map_err(|e| format!("stat log {}: {}", path, io_err(e)))?;
        let inode = file_inode(&meta);
        let mut reader = BufReader::new(f);
        let mut offset: u64 = 0;

        loop {
            buf.clear();
            let line_offset = offset;
            let n = reader.read_line(&mut buf).map_err(io_err)?;
            if n == 0 || !buf.ends_with('\n') {
                break;
            }
            offset += n as u64;
            analyzer.stats.lines_read += 1;
            if let Some(ev) = parse_log_line(&buf, inode, line_offset) {
                analyzer.stats.events_parsed += 1;
                push_replay_event(
                    &mut analyzer,
                    &ev,
                    capture_evidence,
                    &mut decisions,
                    &mut evidences,
                    &mut candidates,
                );
            }
        }
    }

    let summary = summarize_decisions(&decisions, &HashMap::new());
    let res = ReplayResult {
        files: log_paths.to_vec(),
        stats: analyzer.stats,
        summary,
        decisions,
        candidates,
    };
    Ok((res, evidences))
}

pub fn replay_files(
    cfg: &AnalyzerCfg,
    allowlist_path: &str,
    log_paths: &[String],
) -> Result<ReplayResult, String> {
    let (res, _) = replay_files_inner(cfg, allowlist_path, log_paths, false)?;
    Ok(res)
}

/// Runs base and compare rule configs in a single lockstep pass over one loaded
/// allowlist and one open handle per log file, guaranteeing identical inputs
/// even when live traffic is appending to an active access log.
pub fn replay_compare_files(
    base_cfg: &AnalyzerCfg,
    compare_cfg: &AnalyzerCfg,
    allowlist_path: &str,
    log_paths: &[String],
) -> Result<(ReplayResult, ReplayResult, ReplayDiff), String> {
    if log_paths.is_empty() {
        return Err("replay requires at least one log file".to_string());
    }
    if allowlist_path.is_empty() {
        return Err(
            "allowlist path is required (pass --allowlist <path> or --config <path>)".to_string(),
        );
    }
    let allowlist = load_allowlist(allowlist_path)
        .map_err(|e| format!("allowlist fail-safe pause ({}): {}", allowlist_path, e))?;

    let mut base_analyzer = Analyzer::new(
        base_cfg.clone(),
        Some(allowlist.clone()),
        PersistedState::default(),
    );
    let mut cmp_analyzer =
        Analyzer::new(compare_cfg.clone(), Some(allowlist), PersistedState::default());

    let mut base_decisions: Vec<DecisionRecord> = Vec::new();
    let mut base_candidates: Vec<ReportCandidateRecord> = Vec::new();
    let mut cmp_decisions: Vec<DecisionRecord> = Vec::new();
    let mut cmp_candidates: Vec<ReportCandidateRecord> = Vec::new();
    let mut unused_ev: Vec<Option<RuleEvidence>> = Vec::new();
    let mut buf = String::new();

    for path in log_paths {
        let f = File::open(path).map_err(|e| format!("open log {}: {}", path, io_err(e)))?;
        let meta = f
            .metadata()
            .map_err(|e| format!("stat log {}: {}", path, io_err(e)))?;
        let inode = file_inode(&meta);
        let mut reader = BufReader::new(f);
        let mut offset: u64 = 0;

        loop {
            buf.clear();
            let line_offset = offset;
            let n = reader.read_line(&mut buf).map_err(io_err)?;
            if n == 0 || !buf.ends_with('\n') {
                break;
            }
            offset += n as u64;
            base_analyzer.stats.lines_read += 1;
            cmp_analyzer.stats.lines_read += 1;
            if let Some(ev) = parse_log_line(&buf, inode, line_offset) {
                base_analyzer.stats.events_parsed += 1;
                cmp_analyzer.stats.events_parsed += 1;
                push_replay_event(
                    &mut base_analyzer,
                    &ev,
                    false,
                    &mut base_decisions,
                    &mut unused_ev,
                    &mut base_candidates,
                );
                push_replay_event(
                    &mut cmp_analyzer,
                    &ev,
                    false,
                    &mut cmp_decisions,
                    &mut unused_ev,
                    &mut cmp_candidates,
                );
            }
        }
    }

    let base_summary = summarize_decisions(&base_decisions, &HashMap::new());
    let cmp_summary = summarize_decisions(&cmp_decisions, &HashMap::new());
    let base_res = ReplayResult {
        files: log_paths.to_vec(),
        stats: base_analyzer.stats,
        summary: base_summary,
        decisions: base_decisions,
        candidates: base_candidates,
    };
    let cmp_res = ReplayResult {
        files: log_paths.to_vec(),
        stats: cmp_analyzer.stats,
        summary: cmp_summary,
        decisions: cmp_decisions,
        candidates: cmp_candidates,
    };
    let diff = diff_replay_results(&base_res, &cmp_res);
    Ok((base_res, cmp_res, diff))
}

pub fn diff_replay_results(base: &ReplayResult, compare: &ReplayResult) -> ReplayDiff {
    let mut cmp_counts: HashMap<SemanticDecisionKey, usize> = HashMap::new();
    for d in &compare.decisions {
        *cmp_counts
            .entry(SemanticDecisionKey::from_record(d))
            .or_insert(0) += 1;
    }
    let mut unchanged_count = 0usize;
    let mut removed = Vec::new();
    for d in &base.decisions {
        let k = SemanticDecisionKey::from_record(d);
        if let Some(cnt) = cmp_counts.get_mut(&k) {
            if *cnt > 0 {
                *cnt -= 1;
                unchanged_count += 1;
                continue;
            }
        }
        removed.push(d.clone());
    }

    let mut base_counts: HashMap<SemanticDecisionKey, usize> = HashMap::new();
    for d in &base.decisions {
        *base_counts
            .entry(SemanticDecisionKey::from_record(d))
            .or_insert(0) += 1;
    }
    let mut added = Vec::new();
    for d in &compare.decisions {
        let k = SemanticDecisionKey::from_record(d);
        if let Some(cnt) = base_counts.get_mut(&k) {
            if *cnt > 0 {
                *cnt -= 1;
                continue;
            }
        }
        added.push(d.clone());
    }

    ReplayDiff {
        unchanged_count,
        added,
        removed,
        base_summary: base.summary.clone(),
        compare_summary: compare.summary.clone(),
        base_report_candidates: base.candidates.len(),
        compare_report_candidates: compare.candidates.len(),
    }
}

fn normalize_dir_path(p: &str) -> PathBuf {
    let path = Path::new(p);
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    // Resolve existing prefix if the leaf dir has not been created yet.
    let mut existing = path.to_path_buf();
    let mut tail = Vec::new();
    while !existing.exists() {
        match existing.file_name() {
            Some(name) => tail.push(name.to_os_string()),
            None => break,
        }
        if !existing.pop() {
            break;
        }
    }
    let mut base = if existing.as_os_str().is_empty() {
        PathBuf::new()
    } else {
        fs::canonicalize(&existing).unwrap_or(existing)
    };
    for part in tail.into_iter().rev() {
        base.push(part);
    }
    base.components().collect()
}

fn replay_target_filenames(has_compare: bool) -> &'static [&'static str] {
    if has_compare {
        &[
            "decisions.jsonl",
            "report-candidates.jsonl",
            "compare-decisions.jsonl",
            "compare-report-candidates.jsonl",
            "diff.json",
        ]
    } else {
        &["decisions.jsonl", "report-candidates.jsonl"]
    }
}

pub fn validate_replay_out_dir(
    out_dir: &str,
    forbidden_dirs: &[&str],
    has_compare: bool,
) -> Result<(), String> {
    if out_dir.trim().is_empty() {
        return Err("replay --out-dir must not be empty".to_string());
    }
    let out_path = Path::new(out_dir);
    if let Ok(m) = fs::metadata(out_path) {
        if !m.is_dir() {
            return Err(format!(
                "replay --out-dir {} exists and is not a directory",
                out_dir
            ));
        }
    }
    let out_norm = normalize_dir_path(out_dir);
    if out_path.join("analyzer-state.json").exists() {
        return Err(format!(
            "refusing to write replay output into {} (contains analyzer-state.json)",
            out_dir
        ));
    }
    for &forbid in forbidden_dirs {
        if forbid.is_empty() {
            continue;
        }
        if out_norm == normalize_dir_path(forbid) {
            return Err(format!(
                "refusing to write replay output into production state_dir {}",
                forbid
            ));
        }
    }
    if out_norm == normalize_dir_path(DEFAULT_PROD_STATE_DIR) {
        return Err(format!(
            "refusing to write replay output into default state_dir {}",
            DEFAULT_PROD_STATE_DIR
        ));
    }
    for &name in replay_target_filenames(has_compare) {
        let target = out_path.join(name);
        if fs::symlink_metadata(&target).is_ok() {
            return Err(format!(
                "refusing to overwrite existing {} in {}; pass a fresh --out-dir",
                name, out_dir
            ));
        }
    }
    Ok(())
}

/// Creates missing directory components with `mode`, leaving permissions of any
/// pre-existing directory untouched.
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

/// Exclusively creates a new output file (never overwrites existing files or
/// follows symlinks at the final component).
fn write_new_file(path: &Path, data: &[u8], perm: u32) -> Result<(), String> {
    #[cfg(unix)]
    let mut f = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(io_err)?
    };
    #[cfg(not(unix))]
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(io_err)?;

    let res = (|| -> Result<(), String> {
        f.write_all(data).map_err(io_err)?;
        f.flush().map_err(io_err)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(perm))
                .map_err(io_err)?;
        }
        let _ = perm;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(path);
    }
    res
}

fn write_jsonl_new<T: serde::Serialize>(path: &Path, items: &[T]) -> Result<(), String> {
    let mut buf = Vec::new();
    for item in items {
        let line = serde_json::to_vec(item).map_err(io_err)?;
        buf.extend_from_slice(&line);
        buf.push(b'\n');
    }
    write_new_file(path, &buf, 0o640)
}

pub fn write_replay_outputs(
    out_dir: &str,
    base: &ReplayResult,
    compare: Option<(&ReplayResult, &ReplayDiff)>,
) -> Result<(), String> {
    let has_compare = compare.is_some();
    let dir = Path::new(out_dir);
    for &name in replay_target_filenames(has_compare) {
        if fs::symlink_metadata(dir.join(name)).is_ok() {
            return Err(format!(
                "refusing to overwrite existing {} in {}; pass a fresh --out-dir",
                name, out_dir
            ));
        }
    }
    ensure_dir_without_chmod_existing(dir, 0o750)?;
    write_jsonl_new(&dir.join("decisions.jsonl"), &base.decisions)?;
    write_jsonl_new(&dir.join("report-candidates.jsonl"), &base.candidates)?;
    if let Some((cmp, diff)) = compare {
        write_jsonl_new(&dir.join("compare-decisions.jsonl"), &cmp.decisions)?;
        write_jsonl_new(&dir.join("compare-report-candidates.jsonl"), &cmp.candidates)?;
        let diff_bytes = serde_json::to_vec_pretty(diff).map_err(io_err)?;
        write_new_file(&dir.join("diff.json"), &diff_bytes, 0o640)?;
    }
    Ok(())
}

fn format_ts_ms(ts_ms: i64) -> String {
    let nanos = (ts_ms as i128).saturating_mul(1_000_000);
    OffsetDateTime::from_unix_timestamp_nanos(nanos)
        .ok()
        .and_then(|t| t.format(&Rfc3339).ok())
        .unwrap_or_else(|| ts_ms.to_string())
}

fn replay_usage() {
    logf("usage: caddy-abuseguard analyze replay [--config <path>] [--compare-config <path>] [--allowlist <path>] [--out-dir <dir>] [--json] [--log <file>...] [<file>...]");
}

#[derive(serde::Serialize)]
struct ReplayCompareJson<'a> {
    files: &'a [String],
    base_stats: &'a PassStats,
    compare_stats: &'a PassStats,
    diff: &'a ReplayDiff,
}

fn run_replay_cli(args: &[String]) -> i32 {
    let mut config_override = String::new();
    let mut compare_config_path = String::new();
    let mut allowlist_override = String::new();
    let mut out_dir = String::new();
    let mut json_out = false;
    let mut log_paths: Vec<String> = Vec::new();
    let mut positional_only = false;

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if positional_only {
            log_paths.push(args[i].clone());
            i += 1;
            continue;
        }
        let next_val = |idx: &mut usize, flag: &str| -> Result<String, i32> {
            *idx += 1;
            if *idx >= args.len() {
                logf(&format!("analyze replay: missing value for {}", flag));
                return Err(2);
            }
            Ok(args[*idx].clone())
        };
        match a {
            "-h" | "--help" => {
                replay_usage();
                return 0;
            }
            "--" => positional_only = true,
            "--json" => json_out = true,
            "--config" => match next_val(&mut i, a) {
                Ok(v) => config_override = v,
                Err(code) => return code,
            },
            "--compare-config" => match next_val(&mut i, a) {
                Ok(v) => compare_config_path = v,
                Err(code) => return code,
            },
            "--allowlist" => match next_val(&mut i, a) {
                Ok(v) => allowlist_override = v,
                Err(code) => return code,
            },
            "--out-dir" => match next_val(&mut i, a) {
                Ok(v) => out_dir = v,
                Err(code) => return code,
            },
            "--log" => match next_val(&mut i, a) {
                Ok(v) => log_paths.push(v),
                Err(code) => return code,
            },
            _ if a.starts_with('-') => {
                logf(&format!("analyze replay: unknown arg {:?}", a));
                replay_usage();
                return 2;
            }
            _ => log_paths.push(args[i].clone()),
        }
        i += 1;
    }

    if log_paths.is_empty() {
        logf("analyze replay: specify at least one log file in rotated order");
        replay_usage();
        return 2;
    }

    let base_cfg = if !config_override.is_empty() {
        match load_config_at(&config_override) {
            Ok(c) => c,
            Err(e) => {
                logf(&format!("analyze replay: load config: {}", e));
                return 1;
            }
        }
    } else if !allowlist_override.is_empty() {
        Config::default()
    } else {
        match load_config() {
            Ok(c) => c,
            Err(e) => {
                logf(&format!("analyze replay: load config: {}", e));
                return 1;
            }
        }
    };

    let compare_cfg = if !compare_config_path.is_empty() {
        match load_config_at(&compare_config_path) {
            Ok(c) => Some(c),
            Err(e) => {
                logf(&format!("analyze replay: load compare config: {}", e));
                return 1;
            }
        }
    } else {
        None
    };

    let allowlist_path = if !allowlist_override.is_empty() {
        allowlist_override
    } else {
        base_cfg.allowlist_file.clone()
    };

    if !out_dir.is_empty() {
        let mut forbidden: Vec<&str> = Vec::new();
        if !base_cfg.paths.state_dir.is_empty() {
            forbidden.push(base_cfg.paths.state_dir.as_str());
        }
        if let Some(ref cc) = compare_cfg {
            if !cc.paths.state_dir.is_empty() {
                forbidden.push(cc.paths.state_dir.as_str());
            }
        }
        if let Err(e) = validate_replay_out_dir(&out_dir, &forbidden, compare_cfg.is_some()) {
            logf(&format!("analyze replay: {}", e));
            return 2;
        }
    }

    if let Some(ref cc) = compare_cfg {
        let (base_res, cmp_res, diff) = match replay_compare_files(
            &base_cfg.analyzer,
            &cc.analyzer,
            &allowlist_path,
            &log_paths,
        ) {
            Ok(v) => v,
            Err(e) => {
                logf(&format!("analyze replay: {}", e));
                return 1;
            }
        };
        if !out_dir.is_empty() {
            if let Err(e) = write_replay_outputs(&out_dir, &base_res, Some((&cmp_res, &diff))) {
                logf(&format!("analyze replay: write out-dir: {}", e));
                return 1;
            }
        }
        if json_out {
            let payload = ReplayCompareJson {
                files: &log_paths,
                base_stats: &base_res.stats,
                compare_stats: &cmp_res.stats,
                diff: &diff,
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string())
            );
        } else {
            println!(
                "Offline replay compare ({} file(s), {} lines, {} parsed events; single-pass shared input, isolated from production state):",
                log_paths.len(),
                base_res.stats.lines_read,
                base_res.stats.events_parsed
            );
            println!("\nBase summary:");
            print_summary_table(&diff.base_summary);
            println!("\nCompare summary:");
            print_summary_table(&diff.compare_summary);
            println!(
                "\nDiff: unchanged={}, added={}, removed={} (report_candidates: base={}, compare={})",
                diff.unchanged_count,
                diff.added.len(),
                diff.removed.len(),
                diff.base_report_candidates,
                diff.compare_report_candidates
            );
            for d in &diff.added {
                println!(
                    "  + [{}] site={} ip={} rule={} tier={} ts={} id={}",
                    d.action,
                    d.site_id,
                    d.ip,
                    d.rule,
                    d.tier,
                    format_ts_ms(d.ts_ms),
                    d.decision_id
                );
            }
            for d in &diff.removed {
                println!(
                    "  - [{}] site={} ip={} rule={} tier={} ts={} id={}",
                    d.action,
                    d.site_id,
                    d.ip,
                    d.rule,
                    d.tier,
                    format_ts_ms(d.ts_ms),
                    d.decision_id
                );
            }
            if !out_dir.is_empty() {
                println!("Replay outputs written to {}", out_dir);
            }
        }
        return 0;
    }

    let base_res = match replay_files(&base_cfg.analyzer, &allowlist_path, &log_paths) {
        Ok(r) => r,
        Err(e) => {
            logf(&format!("analyze replay: {}", e));
            return 1;
        }
    };

    if !out_dir.is_empty() {
        if let Err(e) = write_replay_outputs(&out_dir, &base_res, None) {
            logf(&format!("analyze replay: write out-dir: {}", e));
            return 1;
        }
    }

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&base_res).unwrap_or_else(|_| "{}".to_string())
        );
    } else {
        println!(
            "Offline replay ({} file(s), {} lines, {} parsed events, {} decisions, {} report candidates; isolated from production state):",
            log_paths.len(),
            base_res.stats.lines_read,
            base_res.stats.events_parsed,
            base_res.decisions.len(),
            base_res.candidates.len()
        );
        print_summary_table(&base_res.summary);
        if !out_dir.is_empty() {
            println!("Replay outputs written to {}", out_dir);
        }
    }
    0
}

#[derive(serde::Serialize, Debug, Clone, PartialEq, Eq)]
pub struct ExplainedDecision {
    pub decision_id: String,
    pub site_id: String,
    pub ip: String,
    pub ts_ms: i64,
    pub ts_utc: String,
    pub rule: String,
    pub rule_description: String,
    pub mode: String,
    pub action: String,
    pub tier: String,
    pub offense_count: u32,
    pub sim_ban_until_ms: i64,
    pub sim_ban_until_utc: Option<String>,
    pub old_decision: String,
    pub truncated_by_old: bool,
    pub old_jail_enforced: Option<bool>,
    pub enforcement_evidence: String,
    pub enforcement_evidence_source: String,
    pub human_label: String,
    pub label_source: String,
    pub report_candidate: Option<ReportCandidateRecord>,
    pub window_evidence_status: String,
    pub window_evidence: Option<RuleEvidence>,
}

fn rule_description(rule: &str) -> &'static str {
    match rule {
        "d1a" => "confirmed_trap same-protocol >= 5 in 600s",
        "d1b" => "confirmed_trap cross-protocol (H1+H2) >= 5 in 600s",
        "d2_1" => "trap60 >= 1 AND 404 >= 10 AND 404/(404+good) >= 70% AND span >= 30s in 60s",
        "d2_2" => "404 >= 25 AND 404/(404+good) >= 80% AND span >= 30s in 60s",
        "d3" => "write 401/403 >= 12 AND write_ok/(write_ok+auth_fail) < 10% AND span >= 30s in 120s",
        "d4" => "429 >= 15 AND span >= 30s in 60s",
        "d5" => "bad_host >= 8 AND span >= 10s in 600s (host scope)",
        "old_web_probe" => {
            "legacy caddy_abuseguard_probe=web-probe same-protocol >= 5 in 600s (log-inferred)"
        }
        _ => "unknown rule",
    }
}

pub struct ExplainQuery<'a> {
    pub decisions_path: &'a str,
    pub allow_missing_decisions: bool,
    pub labels_path: &'a str,
    pub candidates_path: &'a str,
    pub allow_missing_candidates: bool,
    pub ip: Option<IpAddr>,
    pub decision_id: Option<&'a str>,
    pub replay_logs: &'a [String],
    pub replay_cfg: Option<&'a AnalyzerCfg>,
    pub allowlist_path: &'a str,
}

pub fn explain_decisions(q: &ExplainQuery<'_>) -> Result<Vec<ExplainedDecision>, String> {
    if q.ip.is_none() && q.decision_id.is_none() {
        return Err("explain requires --ip <IP> or --decision-id <ID>".to_string());
    }
    // Stream decisions line-by-line and retain only matching records.
    let mut matched: Vec<(usize, DecisionRecord)> = Vec::new();
    let mut idx = 0usize;
    for_each_decision_record(q.decisions_path, q.allow_missing_decisions, |r| {
        let cur_idx = idx;
        idx += 1;
        if let Some(target_ip) = q.ip {
            if canon_ip(&r.ip) != Some(target_ip) {
                return;
            }
        }
        if let Some(target_id) = q.decision_id {
            if r.decision_id != target_id {
                return;
            }
        }
        matched.push((cur_idx, r));
    })?;
    matched.sort_by_key(|(idx, r)| (r.ts_ms, *idx));

    if matched.is_empty() {
        // Still validate an explicitly passed --candidates path so typos fail loudly.
        if !q.allow_missing_candidates {
            let _ = load_candidates_filtered(q.candidates_path, false, &HashSet::new())?;
        }
        return Ok(Vec::new());
    }
    let matched_ids: HashSet<String> = matched.iter().map(|(_, r)| r.decision_id.clone()).collect();
    let labels = load_label_overrides_filtered(q.labels_path, Some(&matched_ids));
    let candidates = load_candidates_filtered(
        q.candidates_path,
        q.allow_missing_candidates,
        &matched_ids,
    )?;

    let mut ev_by_id: HashMap<String, RuleEvidence> = HashMap::new();
    let mut ev_by_exact: HashMap<(String, String, String, String, i64), RuleEvidence> =
        HashMap::new();
    let mut ev_by_trigger: HashMap<(String, String, String, i64), RuleEvidence> = HashMap::new();
    let has_replay_logs = !q.replay_logs.is_empty();
    if has_replay_logs && !matched.is_empty() {
        let default_cfg = AnalyzerCfg::default();
        let cfg = q.replay_cfg.unwrap_or(&default_cfg);
        let (rep, evs) = replay_files_inner(cfg, q.allowlist_path, q.replay_logs, true)?;
        for (d, ev_opt) in rep.decisions.into_iter().zip(evs.into_iter()) {
            if let Some(ev) = ev_opt {
                ev_by_id.entry(d.decision_id).or_insert_with(|| ev.clone());
                ev_by_exact
                    .entry((
                        d.site_id.clone(),
                        d.ip.clone(),
                        d.rule.clone(),
                        d.action.clone(),
                        d.ts_ms,
                    ))
                    .or_insert_with(|| ev.clone());
                ev_by_trigger
                    .entry((d.site_id, d.ip, d.rule, d.ts_ms))
                    .or_insert(ev);
            }
        }
    }

    let mut out = Vec::with_capacity(matched.len());
    for (_, r) in matched {
        let (human_label, label_source) = match labels.get(&r.decision_id) {
            Some(l) => (l.clone(), "labels.jsonl".to_string()),
            None => (r.human_label.clone(), "decision_record".to_string()),
        };
        let (enforcement_evidence, enforcement_evidence_source) = match r.old_jail_enforced {
            Some(true) => (
                "enforced".to_string(),
                "decision_record.old_jail_enforced".to_string(),
            ),
            Some(false) => (
                "not_enforced".to_string(),
                "decision_record.old_jail_enforced".to_string(),
            ),
            None => (
                "none_recorded".to_string(),
                "decision_record.old_jail_enforced (live jail not queried)".to_string(),
            ),
        };
        let (window_evidence_status, window_evidence) = if !has_replay_logs {
            ("not_recorded".to_string(), None)
        } else {
            let found = ev_by_id
                .get(&r.decision_id)
                .or_else(|| {
                    ev_by_exact.get(&(
                        r.site_id.clone(),
                        r.ip.clone(),
                        r.rule.clone(),
                        r.action.clone(),
                        r.ts_ms,
                    ))
                })
                .or_else(|| {
                    ev_by_trigger.get(&(
                        r.site_id.clone(),
                        r.ip.clone(),
                        r.rule.clone(),
                        r.ts_ms,
                    ))
                })
                .cloned();
            match found {
                Some(ev) => ("replayed".to_string(), Some(ev)),
                None => ("not_found_in_logs".to_string(), None),
            }
        };
        let sim_ban_until_utc = if r.sim_ban_until_ms > 0 {
            Some(format_ts_ms(r.sim_ban_until_ms))
        } else {
            None
        };
        let report_candidate = candidates.get(&r.decision_id).cloned();
        out.push(ExplainedDecision {
            ts_utc: format_ts_ms(r.ts_ms),
            rule_description: rule_description(&r.rule).to_string(),
            decision_id: r.decision_id,
            site_id: r.site_id,
            ip: r.ip,
            ts_ms: r.ts_ms,
            rule: r.rule,
            mode: r.mode,
            action: r.action,
            tier: r.tier,
            offense_count: r.offense_count,
            sim_ban_until_ms: r.sim_ban_until_ms,
            sim_ban_until_utc,
            old_decision: r.old_decision,
            truncated_by_old: r.truncated_by_old,
            old_jail_enforced: r.old_jail_enforced,
            enforcement_evidence,
            enforcement_evidence_source,
            human_label,
            label_source,
            report_candidate,
            window_evidence_status,
            window_evidence,
        });
    }
    Ok(out)
}

fn default_candidates_path_for_decisions(decisions_path: &str) -> String {
    let p = Path::new(decisions_path);
    let cand_name = if p.file_name().and_then(|n| n.to_str()) == Some("compare-decisions.jsonl") {
        "compare-report-candidates.jsonl"
    } else {
        "report-candidates.jsonl"
    };
    p.parent()
        .map(|d| d.join(cand_name).to_string_lossy().to_string())
        .unwrap_or_else(|| cand_name.to_string())
}

fn explain_usage() {
    logf("usage: caddy-abuseguard analyze explain (--ip <IP> | --decision-id <ID>) [--config <path>] [--decisions <path>] [--labels <path>] [--candidates <path>] [--allowlist <path>] [--log <file>...] [--json]");
}

fn run_explain_cli(args: &[String]) -> i32 {
    let mut ip_raw = String::new();
    let mut decision_id = String::new();
    let mut config_override = String::new();
    let mut decisions_override = String::new();
    let mut labels_override = String::new();
    let mut candidates_override = String::new();
    let mut allowlist_override = String::new();
    let mut replay_logs: Vec<String> = Vec::new();
    let mut json_out = false;
    let mut positional_only = false;

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if positional_only {
            replay_logs.push(args[i].clone());
            i += 1;
            continue;
        }
        let next_val = |idx: &mut usize, flag: &str| -> Result<String, i32> {
            *idx += 1;
            if *idx >= args.len() {
                logf(&format!("analyze explain: missing value for {}", flag));
                return Err(2);
            }
            Ok(args[*idx].clone())
        };
        match a {
            "-h" | "--help" => {
                explain_usage();
                return 0;
            }
            "--" => positional_only = true,
            "--json" => json_out = true,
            "--ip" => match next_val(&mut i, a) {
                Ok(v) => ip_raw = v,
                Err(code) => return code,
            },
            "--decision-id" => match next_val(&mut i, a) {
                Ok(v) => decision_id = v,
                Err(code) => return code,
            },
            "--config" => match next_val(&mut i, a) {
                Ok(v) => config_override = v,
                Err(code) => return code,
            },
            "--decisions" => match next_val(&mut i, a) {
                Ok(v) => decisions_override = v,
                Err(code) => return code,
            },
            "--labels" => match next_val(&mut i, a) {
                Ok(v) => labels_override = v,
                Err(code) => return code,
            },
            "--candidates" => match next_val(&mut i, a) {
                Ok(v) => candidates_override = v,
                Err(code) => return code,
            },
            "--allowlist" => match next_val(&mut i, a) {
                Ok(v) => allowlist_override = v,
                Err(code) => return code,
            },
            "--log" => match next_val(&mut i, a) {
                Ok(v) => replay_logs.push(v),
                Err(code) => return code,
            },
            _ if a.starts_with('-') => {
                logf(&format!("analyze explain: unknown arg {:?}", a));
                explain_usage();
                return 2;
            }
            _ => replay_logs.push(args[i].clone()),
        }
        i += 1;
    }

    let ip_filter = if ip_raw.is_empty() {
        None
    } else {
        match canon_ip(ip_raw.trim()) {
            Some(ip) => Some(ip),
            None => {
                logf(&format!("analyze explain: invalid --ip {:?}", ip_raw));
                return 2;
            }
        }
    };
    let id_filter = if decision_id.is_empty() {
        None
    } else {
        Some(decision_id.as_str())
    };
    if ip_filter.is_none() && id_filter.is_none() {
        logf("analyze explain: specify --ip <IP> and/or --decision-id <ID>");
        explain_usage();
        return 2;
    }

    let cfg_opt = if !config_override.is_empty() {
        match load_config_at(&config_override) {
            Ok(c) => Some(c),
            Err(e) => {
                logf(&format!("analyze explain: load config: {}", e));
                return 1;
            }
        }
    } else if !decisions_override.is_empty() {
        None
    } else {
        match load_config() {
            Ok(c) => Some(c),
            Err(e) => {
                logf(&format!("analyze explain: load config: {}", e));
                return 1;
            }
        }
    };

    let (decisions_path, allow_missing_decisions, labels_path, candidates_path, allowlist_path) =
        if let Some(ref cfg) = cfg_opt {
            let p = AnalyzePaths::from_config(cfg);
            let explicit_decs = !decisions_override.is_empty();
            let decs = if explicit_decs {
                decisions_override.clone()
            } else {
                p.decisions_path
            };
            let lbls = if !labels_override.is_empty() {
                labels_override.clone()
            } else if explicit_decs {
                Path::new(&decs)
                    .parent()
                    .map(|d| d.join("labels.jsonl").to_string_lossy().to_string())
                    .unwrap_or_default()
            } else {
                p.labels_path
            };
            let cands = if !candidates_override.is_empty() {
                candidates_override.clone()
            } else if explicit_decs {
                default_candidates_path_for_decisions(&decs)
            } else {
                p.candidates_path
            };
            let allow = if !allowlist_override.is_empty() {
                allowlist_override.clone()
            } else {
                p.allowlist_path
            };
            (decs, !explicit_decs, lbls, cands, allow)
        } else {
            let decs = decisions_override.clone();
            let dir = Path::new(&decs).parent();
            let lbls = if !labels_override.is_empty() {
                labels_override.clone()
            } else {
                dir.map(|d| d.join("labels.jsonl").to_string_lossy().to_string())
                    .unwrap_or_default()
            };
            let cands = if !candidates_override.is_empty() {
                candidates_override.clone()
            } else {
                default_candidates_path_for_decisions(&decs)
            };
            (decs, false, lbls, cands, allowlist_override.clone())
        };

    let allow_missing_candidates = candidates_override.is_empty();
    let query = ExplainQuery {
        decisions_path: &decisions_path,
        allow_missing_decisions,
        labels_path: &labels_path,
        candidates_path: &candidates_path,
        allow_missing_candidates,
        ip: ip_filter,
        decision_id: id_filter,
        replay_logs: &replay_logs,
        replay_cfg: cfg_opt.as_ref().map(|c| &c.analyzer),
        allowlist_path: &allowlist_path,
    };

    let explained = match explain_decisions(&query) {
        Ok(v) => v,
        Err(e) => {
            logf(&format!("analyze explain: {}", e));
            return 1;
        }
    };

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&explained).unwrap_or_else(|_| "[]".to_string())
        );
        return 0;
    }

    if explained.is_empty() {
        println!("No matching decision records found (read-only).");
        return 0;
    }

    println!("Found {} matching decision(s) (read-only):", explained.len());
    for (idx, item) in explained.iter().enumerate() {
        let site_note = match item.site_id.as_str() {
            HOST_SCOPE_SITE_ID => " (host-scoped)",
            UNATTRIBUTED_SITE_ID => " (unattributed)",
            _ => "",
        };
        let jail_desc = match item.old_jail_enforced {
            Some(true) => "enforced (old_jail_enforced=true)",
            Some(false) => "not_enforced (old_jail_enforced=false)",
            None => "无实际执行证据 (old_jail_enforced=null，仅日志推算，未查询实时 jail)",
        };
        println!("\n[{}] decision_id: {}", idx + 1, item.decision_id);
        println!("    site_id:     {}{}", item.site_id, site_note);
        println!("    ip:          {}", item.ip);
        println!("    time:        {} (ts_ms={})", item.ts_utc, item.ts_ms);
        println!("    rule:        {} ({})", item.rule, item.rule_description);
        println!(
            "    shadow:      mode={} action={} tier={} offenses={} sim_ban_until={}",
            item.mode,
            item.action,
            item.tier,
            item.offense_count,
            item.sim_ban_until_utc.as_deref().unwrap_or("none")
        );
        println!(
            "    legacy:      old_decision={} truncated_by_old={}",
            item.old_decision, item.truncated_by_old
        );
        println!(
            "    enforcement: {} [source: {}]",
            jail_desc, item.enforcement_evidence_source
        );
        println!(
            "    label:       {} [source: {}]",
            item.human_label, item.label_source
        );
        match &item.report_candidate {
            Some(c) => println!(
                "    candidate:   present (profile={} transport={} review_status={})",
                c.profile, c.transport, c.review_status
            ),
            None => println!("    candidate:   none"),
        }
        match &item.window_evidence {
            Some(ev) => println!("    window:      {}", ev.summary),
            None if item.window_evidence_status == "not_found_in_logs" => {
                println!("    window:      未记录 (provided --log files did not reproduce this decision)")
            }
            None => println!(
                "    window:      未记录 (historical record does not store window metrics; pass --log <files...> to recompute)"
            ),
        }
    }
    if explained.len() > 1 && id_filter.is_none() {
        println!("\nTip: pass --decision-id <id> to inspect a single decision.");
    }
    0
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

    // --- offline isolated replay & read-only explain tests -------------------

    #[test]
    fn replay_cross_file_is_repeatable_and_matches_empty_state_once_baseline() {
        let dir = TempDir::new("analyze-replay-parity");
        let allow = dir.join("whitelist");
        fs::write(&allow, "198.51.100.250\n").unwrap();

        let mk_line = |ts: f64, ip: &str, site: &str, trap: &str, status: &str, old_probe: &str| {
            format!(
                "{{\"ts\":{:.3},\"client_ip\":\"{}\",\"proto\":\"HTTP/1.1\",\"caddy_abuseguard_site\":\"protected\",\"caddy_abuseguard_probe\":\"{}\",\"site_id\":\"{}\",\"source_kind\":\"direct\",\"trap\":\"{}\",\"bad_host\":\"\",\"method_class\":\"safe\",\"status_class\":\"{}\"}}\n",
                ts, ip, old_probe, site, trap, status
            )
        };

        // File 1: first 3/5 confirmed_trap hits for D1a + first 15/25 404 hits for D2-2 + allowlisted IP noise.
        let mut f1 = String::new();
        for i in 0..3 {
            f1.push_str(&mk_line(
                1_700_000_000.0 + i as f64 * 10.0,
                "198.51.100.201",
                "s_site0001",
                "confirmed_trap",
                "404",
                "web-probe",
            ));
        }
        for i in 0..15 {
            f1.push_str(&mk_line(
                1_700_000_000.0 + i as f64 * 1.5,
                "198.51.100.202",
                "s_site0002",
                "none",
                "404",
                "",
            ));
        }
        for i in 0..5 {
            f1.push_str(&mk_line(
                1_700_000_000.0 + i as f64,
                "198.51.100.250",
                "s_site0001",
                "confirmed_trap",
                "404",
                "web-probe",
            ));
        }

        // File 2: remaining 2/5 confirmed_trap hits + remaining 10/25 404 hits (both windows cross file boundary!).
        let mut f2 = String::new();
        for i in 3..5 {
            f2.push_str(&mk_line(
                1_700_000_000.0 + i as f64 * 10.0,
                "198.51.100.201",
                "s_site0001",
                "confirmed_trap",
                "404",
                "web-probe",
            ));
        }
        for i in 15..25 {
            f2.push_str(&mk_line(
                1_700_000_000.0 + i as f64 * 1.5, // ends at +36.0s (>=30s)
                "198.51.100.202",
                "s_site0002",
                "none",
                "404",
                "",
            ));
        }

        let log1 = dir.join("access.json.1");
        let log2 = dir.join("access.json");
        let combined = dir.join("combined.json");
        fs::write(&log1, &f1).unwrap();
        fs::write(&log2, &f2).unwrap();
        fs::write(&combined, format!("{}{}", f1, f2)).unwrap();

        let mut cfg = base_cfg();
        cfg.d2_pure_enabled = true;

        let files = vec![
            log1.to_string_lossy().to_string(),
            log2.to_string_lossy().to_string(),
        ];
        let allow_s = allow.to_string_lossy().to_string();

        // Acceptance #1: repeating replay on the same files/order/config is identical,
        // and cross-file windows trigger both D1a and D2-2.
        let r1 = replay_files(&cfg, &allow_s, &files).unwrap();
        let r2 = replay_files(&cfg, &allow_s, &files).unwrap();
        assert_eq!(r1.decisions, r2.decisions);
        assert_eq!(r1.candidates, r2.candidates);
        assert_eq!(r1.summary, r2.summary);
        assert_eq!(r1.stats, r2.stats);
        assert_eq!(r1.decisions.len(), 2);
        assert_eq!(r1.decisions[0].rule, "d1a");
        assert_eq!(r1.decisions[0].site_id, "s_site0001");
        assert_eq!(r1.decisions[1].rule, "d2_2");
        assert_eq!(r1.decisions[1].site_id, "s_site0002");
        assert_eq!(r1.candidates.len(), 1);
        assert_eq!(r1.stats.skipped_allowlisted, 5);

        // Acceptance #2: matches empty-state --once baseline on the combined stream.
        let once_dir = TempDir::new("analyze-once-baseline");
        let once_paths = AnalyzePaths {
            log_path: combined.to_string_lossy().to_string(),
            state_path: once_dir.join("analyzer-state.json").to_string_lossy().to_string(),
            decisions_path: once_dir.join("decisions.jsonl").to_string_lossy().to_string(),
            candidates_path: once_dir
                .join("report-candidates.jsonl")
                .to_string_lossy()
                .to_string(),
            labels_path: once_dir.join("labels.jsonl").to_string_lossy().to_string(),
            lock_path: once_dir.join(".analyze.lock").to_string_lossy().to_string(),
            allowlist_path: allow_s.clone(),
        };
        let once_stats = run_once(&cfg, &once_paths).unwrap();
        let mut once_decs = Vec::new();
        for_each_decision_record(&once_paths.decisions_path, false, |r| once_decs.push(r)).unwrap();
        assert_eq!(once_stats, r1.stats);
        assert_eq!(once_decs.len(), r1.decisions.len());

        let sem = |d: &DecisionRecord| {
            (
                d.site_id.clone(),
                d.ip.clone(),
                d.rule.clone(),
                d.action.clone(),
                d.tier.clone(),
                d.offense_count,
                d.ts_ms,
                d.sim_ban_until_ms,
                d.old_decision.clone(),
                d.old_jail_enforced,
                d.truncated_by_old,
            )
        };
        for (a, b) in once_decs.iter().zip(r1.decisions.iter()) {
            assert_eq!(sem(a), sem(b), "cross-file replay must match --once semantics");
        }

        // Single-file replay on the exact same file matches --once including decision_id.
        let single_res =
            replay_files(&cfg, &allow_s, &[combined.to_string_lossy().to_string()]).unwrap();
        assert_eq!(single_res.decisions, once_decs);

        // Cross-copy diff (new files / distinct inodes) shows zero added/removed.
        let copy1 = dir.join("copy1.json");
        let copy2 = dir.join("copy2.json");
        fs::write(&copy1, &f1).unwrap();
        fs::write(&copy2, &f2).unwrap();
        let copy_res = replay_files(
            &cfg,
            &allow_s,
            &[
                copy1.to_string_lossy().to_string(),
                copy2.to_string_lossy().to_string(),
            ],
        )
        .unwrap();
        let copy_diff = diff_replay_results(&r1, &copy_res);
        assert!(copy_diff.added.is_empty());
        assert!(copy_diff.removed.is_empty());
        assert_eq!(copy_diff.unchanged_count, 2);
    }

    #[test]
    fn replay_compare_config_diff_and_production_state_isolation() {
        let dir = TempDir::new("analyze-replay-iso");
        let prod_dir = dir.join("prod-state");
        fs::create_dir_all(&prod_dir).unwrap();
        let allow = dir.join("whitelist");
        fs::write(&allow, "").unwrap();

        // Pre-populate production files that MUST remain untouched byte-for-byte.
        let prod_state = prod_dir.join("analyzer-state.json");
        let prod_decs = prod_dir.join("decisions.jsonl");
        let prod_cands = prod_dir.join("report-candidates.jsonl");
        let prod_state_bytes = b"{\"version\":1,\"cursor\":{\"inode\":999,\"offset\":12345}}\n";
        let prod_decs_bytes = b"{\"sentinel\":\"prod-decisions-must-not-change\"}\n";
        let prod_cands_bytes = b"{\"sentinel\":\"prod-candidates-must-not-change\"}\n";
        fs::write(&prod_state, prod_state_bytes).unwrap();
        fs::write(&prod_decs, prod_decs_bytes).unwrap();
        fs::write(&prod_cands, prod_cands_bytes).unwrap();

        // Build a log where IP triggers D2-2 (25x 404 over 36s) AND 60s later triggers D1a (5x trap).
        // With d2_pure_enabled=false: D2-2 is observe_only, then D1a fires shadow_ban + candidate.
        // With d2_pure_enabled=true:  D2-2 becomes shadow_ban (15m), suppressing the later D1a!
        let log = dir.join("hist.json");
        let mut content = String::new();
        for i in 0..25 {
            content.push_str(&format!(
                "{{\"ts\":{:.3},\"client_ip\":\"198.51.100.210\",\"proto\":\"HTTP/2.0\",\"caddy_abuseguard_site\":\"protected\",\"site_id\":\"s_diff0001\",\"source_kind\":\"direct\",\"trap\":\"none\",\"method_class\":\"safe\",\"status_class\":\"404\"}}\n",
                1_700_000_000.0 + i as f64 * 1.5
            ));
        }
        for i in 0..5 {
            content.push_str(&format!(
                "{{\"ts\":{:.3},\"client_ip\":\"198.51.100.210\",\"proto\":\"HTTP/1.1\",\"caddy_abuseguard_site\":\"protected\",\"caddy_abuseguard_probe\":\"web-probe\",\"site_id\":\"s_diff0001\",\"source_kind\":\"direct\",\"trap\":\"confirmed_trap\",\"method_class\":\"safe\",\"status_class\":\"404\"}}\n",
                1_700_000_100.0 + i as f64 * 2.0
            ));
        }
        fs::write(&log, &content).unwrap();

        let base_cfg_path = dir.join("base.json");
        let cmp_cfg_path = dir.join("cmp.json");
        fs::write(
            &base_cfg_path,
            serde_json::json!({
                "allowlist_file": allow.to_string_lossy(),
                "paths": { "state_dir": prod_dir.to_string_lossy() },
                "analyzer": { "mode": "shadow", "d2_pure_enabled": false }
            })
            .to_string(),
        )
        .unwrap();
        fs::write(
            &cmp_cfg_path,
            serde_json::json!({
                "allowlist_file": allow.to_string_lossy(),
                "paths": { "state_dir": prod_dir.to_string_lossy() },
                "analyzer": { "mode": "shadow", "d2_pure_enabled": true }
            })
            .to_string(),
        )
        .unwrap();

        // Guardrail: out-dir pointing to prod_dir (or dir with analyzer-state.json) is rejected.
        assert!(validate_replay_out_dir(
            prod_dir.to_str().unwrap(),
            &[prod_dir.to_str().unwrap()],
            true,
        )
        .is_err());

        // Run through the actual CLI entrypoint into an isolated out-dir.
        let out_dir = dir.join("replay-out");
        let code = run(&[
            "replay".to_string(),
            "--config".to_string(),
            base_cfg_path.to_string_lossy().to_string(),
            "--compare-config".to_string(),
            cmp_cfg_path.to_string_lossy().to_string(),
            "--out-dir".to_string(),
            out_dir.to_string_lossy().to_string(),
            "--json".to_string(),
            log.to_string_lossy().to_string(),
        ]);
        assert_eq!(code, 0);

        // Verify diff.json captured newly added d2_2 shadow_ban and disappeared observe_only + d1a.
        let diff_v: serde_json::Value =
            serde_json::from_slice(&fs::read(out_dir.join("diff.json")).unwrap()).unwrap();
        let added = diff_v["added"].as_array().unwrap();
        let removed = diff_v["removed"].as_array().unwrap();
        assert_eq!(added.len(), 1);
        assert_eq!(added[0]["rule"], "d2_2");
        assert_eq!(added[0]["action"], "shadow_ban");
        assert_eq!(removed.len(), 2);
        assert!(removed.iter().any(|r| r["rule"] == "d2_2" && r["action"] == "observe_only"));
        assert!(removed.iter().any(|r| r["rule"] == "d1a" && r["action"] == "shadow_ban"));
        assert_eq!(diff_v["base_report_candidates"], 1);
        assert_eq!(diff_v["compare_report_candidates"], 0);

        // Replay out-dir must never create analyzer-state.json or .analyze.lock.
        assert!(!out_dir.join("analyzer-state.json").exists());
        assert!(!out_dir.join(".analyze.lock").exists());

        // Production files and lock must be completely untouched.
        assert_eq!(fs::read(&prod_state).unwrap(), prod_state_bytes);
        assert_eq!(fs::read(&prod_decs).unwrap(), prod_decs_bytes);
        assert_eq!(fs::read(&prod_cands).unwrap(), prod_cands_bytes);
        assert!(!prod_dir.join(".analyze.lock").exists());

        // Corrupt allowlist fails safe in replay.
        let bad_allow = dir.join("bad-whitelist");
        fs::write(&bad_allow, "not-an-ip\n").unwrap();
        assert!(replay_files(
            &base_cfg(),
            bad_allow.to_str().unwrap(),
            &[log.to_string_lossy().to_string()]
        )
        .is_err());
    }

    #[test]
    fn explain_readonly_covers_old_only_new_ban_multi_site_and_log_window_evidence() {
        let dir = TempDir::new("analyze-explain");
        let allow = dir.join("whitelist");
        fs::write(&allow, "").unwrap();
        let log1 = dir.join("access.1.json");
        let log2 = dir.join("access.2.json");

        // Build raw logs containing:
        // 1) IP 198.51.100.220 on site s_oldonly1: 5x candidate trap + web-probe -> old_only_inferred
        // 2) IP 198.51.100.221 on site s_site_aaa: 5x confirmed_trap -> d1a shadow_ban + report candidate
        // 3) SAME IP 198.51.100.221 on site s_site_bbb: 10x 404 + 1x confirmed_trap + 2x 200 -> d2_1 shadow_ban
        let mut l1 = String::new();
        for i in 0..5 {
            l1.push_str(&format!(
                "{{\"ts\":{:.3},\"client_ip\":\"198.51.100.220\",\"proto\":\"HTTP/1.1\",\"caddy_abuseguard_site\":\"protected\",\"caddy_abuseguard_probe\":\"web-probe\",\"site_id\":\"s_oldonly1\",\"source_kind\":\"direct\",\"trap\":\"candidate\",\"method_class\":\"safe\",\"status_class\":\"2xx\"}}\n",
                1_700_000_000.0 + i as f64 * 2.0
            ));
        }
        for i in 0..3 {
            l1.push_str(&format!(
                "{{\"ts\":{:.3},\"client_ip\":\"198.51.100.221\",\"proto\":\"HTTP/2.0\",\"caddy_abuseguard_site\":\"protected\",\"caddy_abuseguard_probe\":\"web-probe\",\"site_id\":\"s_site_aaa\",\"source_kind\":\"direct\",\"trap\":\"confirmed_trap\",\"method_class\":\"safe\",\"status_class\":\"404\"}}\n",
                1_700_000_020.0 + i as f64 * 3.0
            ));
        }

        let mut l2 = String::new();
        for i in 3..5 {
            l2.push_str(&format!(
                "{{\"ts\":{:.3},\"client_ip\":\"198.51.100.221\",\"proto\":\"HTTP/2.0\",\"caddy_abuseguard_site\":\"protected\",\"caddy_abuseguard_probe\":\"web-probe\",\"site_id\":\"s_site_aaa\",\"source_kind\":\"direct\",\"trap\":\"confirmed_trap\",\"method_class\":\"safe\",\"status_class\":\"404\"}}\n",
                1_700_000_020.0 + i as f64 * 3.0
            ));
        }
        // Same IP on second site s_site_bbb triggers d2_1 (10x 404 over 36s + 2x 200 + 1x trap60 -> 10/12 = 83.3% >= 70%).
        for i in 0..2 {
            l2.push_str(&format!(
                "{{\"ts\":{:.3},\"client_ip\":\"198.51.100.221\",\"proto\":\"HTTP/1.1\",\"caddy_abuseguard_site\":\"protected\",\"site_id\":\"s_site_bbb\",\"source_kind\":\"direct\",\"trap\":\"none\",\"method_class\":\"safe\",\"status_class\":\"2xx\"}}\n",
                1_700_000_100.0 + i as f64 * 1.0
            ));
        }
        for i in 0..10 {
            l2.push_str(&format!(
                "{{\"ts\":{:.3},\"client_ip\":\"198.51.100.221\",\"proto\":\"HTTP/1.1\",\"caddy_abuseguard_site\":\"protected\",\"site_id\":\"s_site_bbb\",\"source_kind\":\"direct\",\"trap\":\"none\",\"method_class\":\"safe\",\"status_class\":\"404\"}}\n",
                1_700_000_100.0 + i as f64 * 4.0
            ));
        }
        l2.push_str(&format!(
            "{{\"ts\":{:.3},\"client_ip\":\"198.51.100.221\",\"proto\":\"HTTP/1.1\",\"caddy_abuseguard_site\":\"protected\",\"site_id\":\"s_site_bbb\",\"source_kind\":\"direct\",\"trap\":\"confirmed_trap\",\"method_class\":\"safe\",\"status_class\":\"404\"}}\n",
            1_700_000_138.0
        ));

        fs::write(&log1, &l1).unwrap();
        fs::write(&log2, &l2).unwrap();

        let logs = vec![
            log1.to_string_lossy().to_string(),
            log2.to_string_lossy().to_string(),
        ];
        let rep = replay_files(&base_cfg(), allow.to_str().unwrap(), &logs).unwrap();
        assert_eq!(rep.decisions.len(), 3);

        let decs_path = dir.join("decisions.jsonl");
        let cands_path = dir.join("report-candidates.jsonl");
        let labels_path = dir.join("labels.jsonl");
        write_jsonl_new(&decs_path, &rep.decisions).unwrap();
        write_jsonl_new(&cands_path, &rep.candidates).unwrap();
        // Label only the s_site_bbb decision as benign; s_site_aaa remains unknown.
        let bbb_id = rep
            .decisions
            .iter()
            .find(|d| d.site_id == "s_site_bbb")
            .unwrap()
            .decision_id
            .clone();
        append_jsonl(
            labels_path.to_str().unwrap(),
            &LabelEntry {
                decision_id: bbb_id.clone(),
                human_label: "benign".to_string(),
            },
        )
        .unwrap();

        // Append one record carrying explicit old_jail_enforced=true before snapshotting files.
        let mut enforced_rec = rep.decisions[0].clone();
        enforced_rec.decision_id = "enforced_rec_id_00000001".to_string();
        enforced_rec.ip = "198.51.100.229".to_string();
        enforced_rec.old_jail_enforced = Some(true);
        append_jsonl(decs_path.to_str().unwrap(), &enforced_rec).unwrap();

        let allow_before = fs::read(&allow).unwrap();
        let decs_before = fs::read(&decs_path).unwrap();
        let labels_before = fs::read(&labels_path).unwrap();

        // 1) Old-only inferred record without --log: window_evidence is not_recorded, enforcement is none_recorded.
        let old_res = explain_decisions(&ExplainQuery {
            decisions_path: decs_path.to_str().unwrap(),
            allow_missing_decisions: false,
            labels_path: labels_path.to_str().unwrap(),
            candidates_path: cands_path.to_str().unwrap(),
            allow_missing_candidates: false,
            ip: canon_ip("198.51.100.220"),
            decision_id: None,
            replay_logs: &[],
            replay_cfg: None,
            allowlist_path: allow.to_str().unwrap(),
        })
        .unwrap();
        assert_eq!(old_res.len(), 1);
        assert_eq!(old_res[0].site_id, "s_oldonly1");
        assert_eq!(old_res[0].rule, "old_web_probe");
        assert_eq!(old_res[0].action, "old_only_inferred");
        assert_eq!(old_res[0].old_decision, "inferred_web_probe");
        assert_eq!(old_res[0].old_jail_enforced, None);
        assert_eq!(old_res[0].enforcement_evidence, "none_recorded");
        assert_eq!(old_res[0].window_evidence_status, "not_recorded");
        assert_eq!(old_res[0].window_evidence, None);

        // 1b) Same old_only_inferred record WITH --log: recomputes legacy 5/600s window & span.
        let old_with_log = explain_decisions(&ExplainQuery {
            decisions_path: decs_path.to_str().unwrap(),
            allow_missing_decisions: false,
            labels_path: labels_path.to_str().unwrap(),
            candidates_path: cands_path.to_str().unwrap(),
            allow_missing_candidates: false,
            ip: canon_ip("198.51.100.220"),
            decision_id: None,
            replay_logs: &logs,
            replay_cfg: Some(&base_cfg()),
            allowlist_path: allow.to_str().unwrap(),
        })
        .unwrap();
        assert_eq!(old_with_log.len(), 1);
        assert_eq!(old_with_log[0].window_evidence_status, "replayed");
        let old_ev = old_with_log[0].window_evidence.as_ref().unwrap();
        assert_eq!(old_ev.count, 5);
        assert_eq!(old_ev.span_ms, 8_000);

        // 1c) Explicit old_jail_enforced=true record shows enforcement evidence + not_found_in_logs when absent from --log.
        let enf_res = explain_decisions(&ExplainQuery {
            decisions_path: decs_path.to_str().unwrap(),
            allow_missing_decisions: false,
            labels_path: labels_path.to_str().unwrap(),
            candidates_path: cands_path.to_str().unwrap(),
            allow_missing_candidates: false,
            ip: None,
            decision_id: Some("enforced_rec_id_00000001"),
            replay_logs: &logs,
            replay_cfg: Some(&base_cfg()),
            allowlist_path: allow.to_str().unwrap(),
        })
        .unwrap();
        assert_eq!(enf_res.len(), 1);
        assert_eq!(enf_res[0].old_jail_enforced, Some(true));
        assert_eq!(enf_res[0].enforcement_evidence, "enforced");
        assert_eq!(enf_res[0].window_evidence_status, "not_found_in_logs");
        assert_eq!(enf_res[0].window_evidence, None);

        // 2) Same IP across two sites via IPv4-mapped IPv6 form + --log replay evidence.
        let multi_res = explain_decisions(&ExplainQuery {
            decisions_path: decs_path.to_str().unwrap(),
            allow_missing_decisions: false,
            labels_path: labels_path.to_str().unwrap(),
            candidates_path: cands_path.to_str().unwrap(),
            allow_missing_candidates: false,
            ip: canon_ip("::ffff:198.51.100.221"),
            decision_id: None,
            replay_logs: &logs,
            replay_cfg: Some(&base_cfg()),
            allowlist_path: allow.to_str().unwrap(),
        })
        .unwrap();
        assert_eq!(multi_res.len(), 2);
        assert_eq!(multi_res[0].site_id, "s_site_aaa");
        assert_eq!(multi_res[0].rule, "d1a");
        assert_eq!(multi_res[0].action, "shadow_ban");
        assert_eq!(multi_res[0].human_label, "unknown");
        assert_eq!(multi_res[0].label_source, "decision_record");
        assert!(multi_res[0].report_candidate.is_some());
        let ev0 = multi_res[0].window_evidence.as_ref().unwrap();
        assert_eq!(ev0.count, 5);
        assert_eq!(ev0.span_ms, 12_000);

        assert_eq!(multi_res[1].site_id, "s_site_bbb");
        assert_eq!(multi_res[1].rule, "d2_1");
        assert_eq!(multi_res[1].action, "shadow_ban");
        assert_eq!(multi_res[1].human_label, "benign");
        assert_eq!(multi_res[1].label_source, "labels.jsonl");
        assert!(multi_res[1].report_candidate.is_none());
        let ev1 = multi_res[1].window_evidence.as_ref().unwrap();
        assert_eq!(ev1.count, 10);
        assert_eq!(ev1.denominator, Some(12)); // 10x 404 + 2x 200
        assert_eq!(ev1.trap_count, Some(1));
        assert_eq!(ev1.span_ms, 36_000);

        // 3) Select exact single decision by --decision-id + replay from COPIED logs (different inode).
        let copy1 = dir.join("copied.1.json");
        let copy2 = dir.join("copied.2.json");
        fs::write(&copy1, &l1).unwrap();
        fs::write(&copy2, &l2).unwrap();
        let single_res = explain_decisions(&ExplainQuery {
            decisions_path: decs_path.to_str().unwrap(),
            allow_missing_decisions: false,
            labels_path: labels_path.to_str().unwrap(),
            candidates_path: cands_path.to_str().unwrap(),
            allow_missing_candidates: false,
            ip: None,
            decision_id: Some(&bbb_id),
            replay_logs: &[
                copy1.to_string_lossy().to_string(),
                copy2.to_string_lossy().to_string(),
            ],
            replay_cfg: Some(&base_cfg()),
            allowlist_path: allow.to_str().unwrap(),
        })
        .unwrap();
        assert_eq!(single_res.len(), 1);
        assert_eq!(single_res[0].decision_id, bbb_id);
        assert_eq!(single_res[0].window_evidence_status, "replayed");
        assert_eq!(single_res[0].window_evidence.as_ref().unwrap().denominator, Some(12));

        // 4) Strict read-only check: allowlist, decisions, labels unchanged.
        assert_eq!(fs::read(&allow).unwrap(), allow_before);
        assert_eq!(fs::read(&decs_path).unwrap(), decs_before);
        assert_eq!(fs::read(&labels_path).unwrap(), labels_before);
    }

    #[test]
    fn replay_outdir_preserves_existing_dir_mode_and_refuses_clobbering_archive() {
        let dir = TempDir::new("analyze-replay-archive");
        let allow = dir.join("whitelist");
        fs::write(&allow, "").unwrap();
        let log = dir.join("access.json");
        let mut content = String::new();
        for i in 0..5 {
            content.push_str(&format!(
                "{{\"ts\":{:.3},\"client_ip\":\"198.51.100.231\",\"proto\":\"HTTP/1.1\",\"caddy_abuseguard_site\":\"protected\",\"site_id\":\"s_arch0001\",\"source_kind\":\"direct\",\"trap\":\"confirmed_trap\",\"method_class\":\"safe\",\"status_class\":\"404\"}}\n",
                1_700_000_000.0 + i as f64
            ));
        }
        fs::write(&log, &content).unwrap();

        // Archive directory holding ONLY decisions.jsonl (no analyzer-state.json) with custom mode 0700.
        let archive_dir = dir.join("archive-only");
        fs::create_dir_all(&archive_dir).unwrap();
        let archived_decs = archive_dir.join("decisions.jsonl");
        let archived_bytes = b"{\"sentinel\":\"historical-archive-must-not-be-overwritten\"}\n";
        fs::write(&archived_decs, archived_bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&archive_dir, fs::Permissions::from_mode(0o700)).unwrap();
        }

        let rc = run(&[
            "replay".to_string(),
            "--allowlist".to_string(),
            allow.to_string_lossy().to_string(),
            "--out-dir".to_string(),
            archive_dir.to_string_lossy().to_string(),
            log.to_string_lossy().to_string(),
        ]);
        assert_eq!(rc, 2, "archive dir with existing decisions.jsonl must be rejected");
        assert_eq!(fs::read(&archived_decs).unwrap(), archived_bytes);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&archive_dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "existing archive dir permissions must stay unchanged");
        }

        // Pre-existing EMPTY directory with mode 0755 must succeed WITHOUT changing its mode.
        let empty_existing = dir.join("existing-empty");
        fs::create_dir_all(&empty_existing).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&empty_existing, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let rc2 = run(&[
            "replay".to_string(),
            "--allowlist".to_string(),
            allow.to_string_lossy().to_string(),
            "--out-dir".to_string(),
            empty_existing.to_string_lossy().to_string(),
            log.to_string_lossy().to_string(),
        ]);
        assert_eq!(rc2, 0);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&empty_existing).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o755, "pre-existing empty out-dir mode must not be chmodded");
        }

        // Second run into the same out-dir must refuse overwriting the generated artifacts.
        let rc3 = run(&[
            "replay".to_string(),
            "--allowlist".to_string(),
            allow.to_string_lossy().to_string(),
            "--out-dir".to_string(),
            empty_existing.to_string_lossy().to_string(),
            log.to_string_lossy().to_string(),
        ]);
        assert_eq!(rc3, 2, "second run must not silently clobber existing replay outputs");
    }

    #[test]
    fn replay_compare_single_pass_has_zero_diff_under_concurrent_log_appends() {
        let dir = TempDir::new("analyze-replay-lockstep");
        let allow = dir.join("whitelist");
        fs::write(&allow, "").unwrap();
        let log = dir.join("live-access.json");

        let mut initial = String::new();
        for i in 0..200 {
            initial.push_str(&format!(
                "{{\"ts\":{:.3},\"client_ip\":\"198.51.100.232\",\"proto\":\"HTTP/2.0\",\"caddy_abuseguard_site\":\"protected\",\"site_id\":\"s_live0001\",\"source_kind\":\"direct\",\"trap\":\"none\",\"method_class\":\"safe\",\"status_class\":\"2xx\"}}\n",
                1_700_000_000.0 + i as f64 * 0.1
            ));
        }
        fs::write(&log, &initial).unwrap();

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_bg = std::sync::Arc::clone(&stop);
        let log_bg = log.clone();
        let writer = std::thread::spawn(move || {
            let mut n = 0usize;
            while !stop_bg.load(std::sync::atomic::Ordering::Relaxed) && n < 50 {
                if let Ok(mut f) = open_append_mode(log_bg.to_str().unwrap(), 0o640) {
                    let line = format!(
                        "{{\"ts\":{:.3},\"client_ip\":\"198.51.100.233\",\"proto\":\"HTTP/1.1\",\"caddy_abuseguard_site\":\"protected\",\"site_id\":\"s_live0001\",\"source_kind\":\"direct\",\"trap\":\"confirmed_trap\",\"method_class\":\"safe\",\"status_class\":\"404\"}}\n",
                        1_700_000_500.0 + n as f64
                    );
                    let _ = f.write_all(line.as_bytes());
                    let _ = f.flush();
                }
                n += 1;
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        });

        let cfg = base_cfg();
        let (base_res, cmp_res, diff) = replay_compare_files(
            &cfg,
            &cfg,
            allow.to_str().unwrap(),
            &[log.to_string_lossy().to_string()],
        )
        .unwrap();
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        writer.join().unwrap();

        assert_eq!(base_res.stats, cmp_res.stats);
        assert_eq!(base_res.decisions, cmp_res.decisions);
        assert_eq!(base_res.candidates, cmp_res.candidates);
        assert!(diff.added.is_empty(), "identical configs must never have false added diffs");
        assert!(diff.removed.is_empty(), "identical configs must never have false removed diffs");
    }

    #[test]
    fn explain_pairs_compare_decisions_with_compare_candidates_and_formats_straddling_bounds() {
        let dir = TempDir::new("analyze-explain-p2");
        let allow = dir.join("whitelist");
        fs::write(&allow, "").unwrap();

        // Reversed pair: base has d2_pure=true (0 candidates), compare has d2_pure=false (1 candidate).
        let log = dir.join("pair.json");
        let mut content = String::new();
        for i in 0..25 {
            content.push_str(&format!(
                "{{\"ts\":{:.3},\"client_ip\":\"198.51.100.240\",\"proto\":\"HTTP/2.0\",\"caddy_abuseguard_site\":\"protected\",\"site_id\":\"s_pair0001\",\"source_kind\":\"direct\",\"trap\":\"none\",\"method_class\":\"safe\",\"status_class\":\"404\"}}\n",
                1_700_000_000.0 + i as f64 * 1.5
            ));
        }
        for i in 0..5 {
            content.push_str(&format!(
                "{{\"ts\":{:.3},\"client_ip\":\"198.51.100.240\",\"proto\":\"HTTP/1.1\",\"caddy_abuseguard_site\":\"protected\",\"site_id\":\"s_pair0001\",\"source_kind\":\"direct\",\"trap\":\"confirmed_trap\",\"method_class\":\"safe\",\"status_class\":\"404\"}}\n",
                1_700_000_100.0 + i as f64 * 2.0
            ));
        }
        fs::write(&log, &content).unwrap();

        let mut base_c = base_cfg();
        base_c.d2_pure_enabled = true;
        let cmp_c = base_cfg(); // d2_pure_enabled = false

        let (base_res, cmp_res, diff) = replay_compare_files(
            &base_c,
            &cmp_c,
            allow.to_str().unwrap(),
            &[log.to_string_lossy().to_string()],
        )
        .unwrap();
        assert_eq!(base_res.candidates.len(), 0);
        assert_eq!(cmp_res.candidates.len(), 1);

        let out_dir = dir.join("pair-out");
        write_replay_outputs(out_dir.to_str().unwrap(), &base_res, Some((&cmp_res, &diff))).unwrap();
        let cmp_decs = out_dir.join("compare-decisions.jsonl");
        let default_cands = default_candidates_path_for_decisions(cmp_decs.to_str().unwrap());
        assert!(default_cands.ends_with("compare-report-candidates.jsonl"));
        assert!(default_candidates_path_for_decisions(
            out_dir.join("decisions.jsonl").to_str().unwrap()
        )
        .ends_with("report-candidates.jsonl"));

        let d1a_id = cmp_res
            .decisions
            .iter()
            .find(|d| d.rule == "d1a")
            .unwrap()
            .decision_id
            .clone();
        let explained_cmp = explain_decisions(&ExplainQuery {
            decisions_path: cmp_decs.to_str().unwrap(),
            allow_missing_decisions: false,
            labels_path: "",
            candidates_path: &default_cands,
            allow_missing_candidates: true,
            ip: None,
            decision_id: Some(&d1a_id),
            replay_logs: &[],
            replay_cfg: None,
            allowlist_path: allow.to_str().unwrap(),
        })
        .unwrap();
        assert_eq!(explained_cmp.len(), 1);
        assert!(
            explained_cmp[0].report_candidate.is_some(),
            "compare-decisions.jsonl must pair with compare-report-candidates.jsonl"
        );

        // Explicit missing --candidates must error non-zero instead of falsely reporting `none`.
        let missing_cands = out_dir.join("does-not-exist.jsonl");
        let err = explain_decisions(&ExplainQuery {
            decisions_path: cmp_decs.to_str().unwrap(),
            allow_missing_decisions: false,
            labels_path: "",
            candidates_path: missing_cands.to_str().unwrap(),
            allow_missing_candidates: false,
            ip: None,
            decision_id: Some(&d1a_id),
            replay_logs: &[],
            replay_cfg: None,
            allowlist_path: allow.to_str().unwrap(),
        });
        assert!(err.is_err(), "explicit missing --candidates must return Err");
        let cli_err_rc = run(&[
            "explain".to_string(),
            "--decision-id".to_string(),
            d1a_id.clone(),
            "--decisions".to_string(),
            cmp_decs.to_string_lossy().to_string(),
            "--candidates".to_string(),
            missing_cands.to_string_lossy().to_string(),
        ]);
        assert_eq!(
            cli_err_rc, 1,
            "CLI explain with missing explicit --candidates must exit 1"
        );
        // Existing readable empty --candidates succeeds and reports none.
        let cli_ok_rc = run(&[
            "explain".to_string(),
            "--decision-id".to_string(),
            d1a_id,
            "--decisions".to_string(),
            cmp_decs.to_string_lossy().to_string(),
            "--candidates".to_string(),
            out_dir.join("report-candidates.jsonl").to_string_lossy().to_string(),
        ]);
        assert_eq!(cli_ok_rc, 0);

        // Straddling-bucket sample for D2-2: 3x 404 + 3x 2xx in [1,2,4]s, then 21x 404 in
        // [30.0..58.0]s (max 24 < 25 before 60s), then 3x 404 at [61.0, 61.5, 62.5]s.
        // At t=62.5s window (2.5, 62.5]: nf=[25..26], good=[1..2], span=[58.5..60.0]s -> guaranteed
        // fire with strictly conservative bounds (min != max).
        let straddle_log = dir.join("straddle.json");
        let mut s_buf = String::new();
        for s in [1.0, 2.0, 4.0] {
            s_buf.push_str(&format!(
                "{{\"ts\":{:.3},\"client_ip\":\"198.51.100.241\",\"proto\":\"HTTP/2.0\",\"caddy_abuseguard_site\":\"protected\",\"site_id\":\"s_strad001\",\"source_kind\":\"direct\",\"trap\":\"none\",\"method_class\":\"safe\",\"status_class\":\"404\"}}\n",
                1_700_000_000.0 + s
            ));
            s_buf.push_str(&format!(
                "{{\"ts\":{:.3},\"client_ip\":\"198.51.100.241\",\"proto\":\"HTTP/2.0\",\"caddy_abuseguard_site\":\"protected\",\"site_id\":\"s_strad001\",\"source_kind\":\"direct\",\"trap\":\"none\",\"method_class\":\"safe\",\"status_class\":\"2xx\"}}\n",
                1_700_000_000.0 + s
            ));
        }
        for i in 0..21 {
            s_buf.push_str(&format!(
                "{{\"ts\":{:.3},\"client_ip\":\"198.51.100.241\",\"proto\":\"HTTP/2.0\",\"caddy_abuseguard_site\":\"protected\",\"site_id\":\"s_strad001\",\"source_kind\":\"direct\",\"trap\":\"none\",\"method_class\":\"safe\",\"status_class\":\"404\"}}\n",
                1_700_000_030.0 + i as f64 * 1.4
            ));
        }
        for s in [61.0, 61.5, 62.5] {
            s_buf.push_str(&format!(
                "{{\"ts\":{:.3},\"client_ip\":\"198.51.100.241\",\"proto\":\"HTTP/2.0\",\"caddy_abuseguard_site\":\"protected\",\"site_id\":\"s_strad001\",\"source_kind\":\"direct\",\"trap\":\"none\",\"method_class\":\"safe\",\"status_class\":\"404\"}}\n",
                1_700_000_000.0 + s
            ));
        }
        fs::write(&straddle_log, &s_buf).unwrap();

        let (s_rep, s_evs) = replay_files_inner(
            &base_c,
            allow.to_str().unwrap(),
            &[straddle_log.to_string_lossy().to_string()],
            true,
        )
        .unwrap();
        assert_eq!(s_rep.decisions.len(), 1);
        assert_eq!(s_rep.decisions[0].rule, "d2_2");
        assert_eq!(s_rep.decisions[0].ts_ms, 1_700_000_062_500);
        let ev = s_evs[0].as_ref().unwrap();
        assert!(ev.is_conservative_bound, "straddling window must flag conservative bounds");
        assert_eq!(ev.count, 25);
        assert_eq!(ev.count_max, Some(26));
        assert_eq!(ev.good_count_min, Some(1));
        assert_eq!(ev.good_count, Some(2));
        assert!(ev.span_ms < ev.span_max_ms.unwrap());
        assert!(ev.summary.contains("25..26"), "summary={}", ev.summary);
        assert!(ev.summary.contains("1..2"), "summary={}", ev.summary);
        assert!(ev.summary.contains("conservative ratio>="), "summary={}", ev.summary);
        assert!(ev.summary.contains("[conservative bounds]"), "summary={}", ev.summary);
    }
}

