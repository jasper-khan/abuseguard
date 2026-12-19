// The panel's status snapshot: bounded, read-only probes and a versioned JSON
// shape. Null means unavailable; absence is only false after a successful read.
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;
use std::time::Duration;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

const DEFAULT_STATE_DIR: &str = "/var/lib/caddy-abuseguard";
const CONFIG_LIMIT: usize = 256 * 1024;
const METADATA_LIMIT: usize = 64 * 1024;
const FEED_LIMIT: u64 = 8 * 1024 * 1024;
const JAILS: [&str; 3] = ["web", "sshd", "manual"];

#[derive(Debug, Clone, Deserialize)]
pub struct BannedItem {
    pub jail: String,
    pub ip: String,
}

#[derive(Deserialize)]
struct SentinelStatus {
    #[serde(default)]
    state: String,
    active_bans: u64,
    jails: BTreeMap<String, u64>,
    #[serde(default)]
    bans: Vec<BannedItem>,
}

#[derive(Serialize, Debug, Clone)]
pub struct Snapshot<'a> {
    pub schema_version: u8,
    pub version: &'a str,
    pub backend: Option<&'static str>,
    pub services: Services,
    pub timers: Timers,
    pub firewall_table_present: Option<bool>,
    pub intel_table_present: Option<bool>,
    pub jails: BTreeMap<&'static str, Option<u64>>,
    pub banned_total: Option<u64>,
    // Keep IPs in the interactive view only, never in the public status JSON.
    #[serde(skip)]
    pub banned: Vec<BannedItem>,
    pub intel: Intel,
}

#[derive(Serialize, Default, Debug, Clone)]
pub struct Services {
    pub proxy: Option<&'static str>,
    pub sentinel: Option<&'static str>,
}

#[derive(Serialize, Default, Debug, Clone)]
pub struct Unit {
    pub state: Option<&'static str>,
    pub next: Option<String>,
}

#[derive(Serialize, Default, Debug, Clone)]
pub struct Timers {
    pub sync: Unit,
    pub certbot: Unit,
}

#[derive(Serialize, Default, Debug, Clone)]
pub struct Intel {
    pub local_entries: Option<u64>,
    pub synced_age_hours: Option<u64>,
    pub applied_entries: Option<u64>,
    pub applied_age_hours: Option<u64>,
}

impl<'a> Snapshot<'a> {
    pub fn empty(version: &'a str) -> Self {
        let mut jails = BTreeMap::new();
        for j in JAILS {
            jails.insert(j, None);
        }
        Self {
            schema_version: 2,
            version,
            backend: None,
            services: Services::default(),
            timers: Timers::default(),
            firewall_table_present: None,
            intel_table_present: None,
            jails,
            banned_total: None,
            banned: Vec::new(),
            intel: Intel::default(),
        }
    }
}

pub fn collect_live<'a>(version: &'a str) -> Snapshot<'a> {
    let config_path = crate::config::config_path();
    collect(
        Path::new(&config_path),
        version,
        OffsetDateTime::now_utc(),
        &run_probe,
    )
}

pub fn run(args: &[String], version: &str) {
    if !matches!(args, [flag] if flag == "--json") {
        crate::util::logf("usage: caddy-abuseguard status --json");
        std::process::exit(2);
    }
    let stats = collect_live(version);
    let mut stdout = io::stdout().lock();
    if serde_json::to_writer(&mut stdout, &stats).is_err() || stdout.write_all(b"\n").is_err() {
        crate::util::logf("status: could not write JSON");
        std::process::exit(1);
    }
}

fn collect<'a>(
    config_path: &Path,
    version: &'a str,
    now: OffsetDateTime,
    query: &(impl Fn(&str, &[&str]) -> Option<Vec<u8>> + Sync),
) -> Snapshot<'a> {
    let conf_dir = config_path.parent().unwrap_or_else(|| Path::new("."));
    let backend = read_small(&conf_dir.join("web-server"), 128)
        .and_then(|b| match std::str::from_utf8(&b).ok()?.trim() {
            "caddy" => Some("caddy"),
            "nginx" => Some("nginx"),
            "none" => Some("none"),
            _ => None,
        });
    let config = read_json(config_path, CONFIG_LIMIT);
    let state_dir = config
        .as_ref()
        .and_then(|v| v["paths"]["state_dir"].as_str())
        .filter(|p| !p.is_empty())
        .unwrap_or(DEFAULT_STATE_DIR);
    let state = Path::new(state_dir);
    let applied = read_json(&conf_dir.join("intel-applied.json"), METADATA_LIMIT);
    let synced = read_json(&state.join("intel-last-sync.txt"), METADATA_LIMIT);
    let intel = Intel {
        local_entries: line_count(&state.join("intel.txt")),
        synced_age_hours: synced.as_ref().and_then(|v| age_hours(&v["generated_at"], now)),
        applied_entries: applied.as_ref().and_then(|v| v["intel_entries"].as_u64()),
        applied_age_hours: applied.as_ref().and_then(|v| age_hours(&v["applied_at"], now)),
    };

    let (services, timers, tables, sentinel_status) = std::thread::scope(|s| {
        let proxy = s.spawn(|| match backend {
            Some("caddy") => query_unit(query, "caddy.service", false).state,
            Some("nginx") => query_unit(query, "nginx.service", false).state,
            _ => None,
        });
        let sentinel = s.spawn(|| query_unit(query, "rustsentinel.service", false).state);
        let sync = s.spawn(|| query_unit(query, "caddy-abuseguard-sync.timer", true));
        let certbot = s.spawn(|| match backend {
            Some("nginx") => query_unit(query, "certbot.timer", true),
            _ => Unit::default(),
        });
        // `-t -j list chains inet` skips caching large set elements (nftables 1.0.x
        // `list tables` fetches the entire 140k-entry intel set and stalls on slow CPUs).
        let table_probe = s.spawn(|| {
            query("nft", &["-t", "-j", "list", "chains", "inet"]).and_then(|b| parse_tables(&b))
        });
        let sentinel_probe =
            s.spawn(|| query("rustsentinel", &["status", "--json"]).and_then(|b| parse_sentinel(&b)));

        let services = Services {
            proxy: proxy.join().unwrap_or_default(),
            sentinel: sentinel.join().unwrap_or_default(),
        };
        let timers = Timers {
            sync: sync.join().unwrap_or_default(),
            certbot: certbot.join().unwrap_or_default(),
        };
        (
            services,
            timers,
            table_probe.join().unwrap_or_default(),
            sentinel_probe.join().unwrap_or_default(),
        )
    });

    let jails = JAILS
        .into_iter()
        .map(|j| {
            (
                j,
                sentinel_status
                    .as_ref()
                    .and_then(|s| s.jails.get(j).copied()),
            )
        })
        .collect();

    Snapshot {
        schema_version: 2,
        version,
        backend,
        services,
        timers,
        firewall_table_present: tables.map(|t| t.0),
        intel_table_present: tables.map(|t| t.1),
        jails,
        banned_total: sentinel_status.as_ref().map(|s| s.active_bans),
        banned: sentinel_status.map(|s| s.bans).unwrap_or_default(),
        intel,
    }
}

fn query_unit(
    query: &impl Fn(&str, &[&str]) -> Option<Vec<u8>>,
    unit: &str,
    timer: bool,
) -> Unit {
    let mut args = vec!["show", "--property=LoadState", "--property=ActiveState"];
    if timer {
        args.push("--property=NextElapseUSecRealtime");
    }
    args.extend(["--", unit]);
    query("systemctl", &args).map_or_else(Unit::default, |b| parse_unit(&b))
}

fn parse_unit(b: &[u8]) -> Unit {
    let Ok(s) = std::str::from_utf8(b) else {
        return Unit::default();
    };
    let property = |key| s.lines().filter_map(|line| line.strip_prefix(key)).next();
    if !matches!(property("LoadState="), Some("loaded" | "masked")) {
        return Unit::default();
    }
    let state = match property("ActiveState=") {
        Some("active") => Some("active"),
        Some("inactive") => Some("inactive"),
        Some("failed") => Some("failed"),
        Some("activating") => Some("activating"),
        Some("deactivating") => Some("deactivating"),
        Some("reloading") => Some("reloading"),
        Some("maintenance") => Some("maintenance"),
        Some("refreshing") => Some("refreshing"),
        _ => None,
    };
    let next = if state == Some("active") {
        property("NextElapseUSecRealtime=")
            .filter(|s| {
                !matches!(*s, "" | "0" | "n/a")
                    && s.len() <= 128
                    && s.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
            })
            .map(str::to_string)
    } else {
        None
    };
    Unit { state, next }
}

fn parse_sentinel(b: &[u8]) -> Option<SentinelStatus> {
    let status: SentinelStatus = serde_json::from_slice(b).ok()?;
    (status.state != "degraded").then_some(status)
}

fn parse_tables(b: &[u8]) -> Option<(bool, bool)> {
    let v: Value = serde_json::from_slice(b).ok()?;
    let rows = v["nftables"].as_array()?;
    let (mut firewall, mut intel) = (false, false);
    for row in rows {
        if row.get("metainfo").is_some() {
            continue;
        }
        let info = row.get("chain")?;
        if info.get("family")?.as_str()? != "inet" {
            continue;
        }
        match info.get("table")?.as_str()? {
            "caddy_abuseguard" => firewall = true,
            "caddy_abuseguard_intel" => intel = true,
            _ => {}
        }
    }
    Some((firewall, intel))
}

fn age_hours(value: &Value, now: OffsetDateTime) -> Option<u64> {
    let at = OffsetDateTime::parse(value.as_str()?, &Rfc3339).ok()?;
    (at <= now).then_some((now - at).whole_hours() as u64)
}

pub(crate) fn open_regular(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(target_os = "linux")]
    {
        use rustix::fs::OFlags;
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32);
    }
    if !std::fs::symlink_metadata(path)?.is_file() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "not a regular file"));
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "not a regular file"));
    }
    Ok(file)
}

fn read_small(path: &Path, limit: usize) -> Option<Vec<u8>> {
    let mut buf = Vec::new();
    open_regular(path).ok()?.take(limit as u64 + 1).read_to_end(&mut buf).ok()?;
    (buf.len() <= limit).then_some(buf)
}

fn read_json(path: &Path, limit: usize) -> Option<Value> {
    serde_json::from_slice(&read_small(path, limit)?).ok()
}

fn line_count(path: &Path) -> Option<u64> {
    let mut file = open_regular(path).ok()?.take(FEED_LIMIT + 1);
    let mut bytes = 0u64;
    let mut lines = 0u64;
    let mut buf = [0u8; 8192];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            return Some(lines);
        }
        bytes += n as u64;
        if bytes > FEED_LIMIT {
            return None;
        }
        lines += buf[..n].iter().filter(|b| **b == b'\n').count() as u64;
    }
}

const DEFAULT_PROBE_MAX_OUTPUT: usize = 256 * 1024;
// rustsentinel status --json embeds all active bans (up to ~1.5 MiB at max_bans = 10000).
const SENTINEL_PROBE_MAX_OUTPUT: usize = 4 * 1024 * 1024;
// nftables 1.0.x caches large threat-intel sets on `list tables`, which can exceed 1.5s on 1-vCPU hosts.
const PROBE_TIMEOUT: Duration = Duration::from_millis(5000);

pub(crate) fn run_probe(program: &str, args: &[&str]) -> Option<Vec<u8>> {
    let limit = if program == "rustsentinel" {
        SENTINEL_PROBE_MAX_OUTPUT
    } else {
        DEFAULT_PROBE_MAX_OUTPUT
    };
    bounded_output(program, args, PROBE_TIMEOUT, limit)
}

#[cfg(not(target_os = "linux"))]
fn bounded_output(
    _program: &str,
    _args: &[&str],
    _timeout: Duration,
    _max_output: usize,
) -> Option<Vec<u8>> {
    None
}

#[cfg(target_os = "linux")]
fn bounded_output(
    program: &str,
    args: &[&str],
    timeout: Duration,
    max_output: usize,
) -> Option<Vec<u8>> {
    use rustix::fs::{fcntl_getfl, fcntl_setfl, OFlags};
    use rustix::process::{kill_process_group, Pid, Signal};
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};
    use std::time::Instant;

    let start = Instant::now();
    let mut child = Command::new(program)
        .args(args)
        .env("LC_ALL", "C")
        .env("SYSTEMD_COLORS", "0")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .process_group(0)
        .spawn()
        .ok()?;
    let mut reaped = false;
    let result = (|| {
        let mut stdout = child.stdout.take()?;
        fcntl_setfl(&stdout, fcntl_getfl(&stdout).ok()? | OFlags::NONBLOCK).ok()?;
        let mut out = Vec::new();
        let mut buf = [0u8; 8192];
        let mut eof = false;
        loop {
            if start.elapsed() >= timeout {
                return None;
            }
            if let Some(code) = child.try_wait().ok()? {
                reaped = true;
                if !code.success() {
                    return None;
                }
                if eof {
                    return Some(out);
                }
            }
            if !eof {
                match stdout.read(&mut buf) {
                    Ok(0) => eof = true,
                    Ok(n) if n <= max_output - out.len() => {
                        out.extend_from_slice(&buf[..n]);
                        continue;
                    }
                    Ok(_) => return None,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(_) => return None,
                }
            }
            std::thread::sleep(Duration::from_millis(8));
        }
    })();
    if result.is_none() && !reaped {
        let _ = kill_process_group(Pid::from_child(&child), Signal::Kill);
        std::thread::spawn(move || {
            let _ = child.wait();
        });
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;
    use serde_json::json;

    #[test]
    fn parses_service_results_without_turning_unknown_into_inactive() {
        let info = parse_unit(b"ActiveState=active\nLoadState=loaded\nNextElapseUSecRealtime=Mon 2026-01-12 06:15:00 UTC\n");
        assert_eq!(info.state, Some("active"));
        assert_eq!(info.next.as_deref(), Some("Mon 2026-01-12 06:15:00 UTC"));
        assert_eq!(parse_unit(b"LoadState=loaded\nActiveState=failed\n").state, Some("failed"));
        assert_eq!(parse_unit(b"LoadState=not-found\nActiveState=inactive\n").state, None);
        assert_eq!(parse_unit(b"ActiveState=active\n").state, None);
    }

    #[test]
    fn parses_nft_table_presence_without_matching_other_families() {
        let both = br#"{"nftables":[{"metainfo":{"json_schema_version":1}},{"chain":{"family":"inet","table":"caddy_abuseguard","name":"input"}},{"chain":{"family":"inet","table":"caddy_abuseguard_intel","name":"input"}}]}"#;
        let other = br#"{"nftables":[{"chain":{"family":"ip","table":"caddy_abuseguard","name":"input"}},{"chain":{"family":"inet","table":"other","name":"input"}}]}"#;
        assert_eq!(parse_tables(both), Some((true, true)));
        assert_eq!(parse_tables(other), Some((false, false)));
        assert_eq!(parse_tables(br#"{"nftables":[]}"#), Some((false, false)));
        assert_eq!(parse_tables(br#"{}"#), None);
    }

    #[test]
    fn parses_rustsentinel_status_json_and_rejects_degraded() {
        let ok = br#"{"schema_version":1,"state":"ok","active_bans":7,"jails":{"web":3,"sshd":2,"manual":2}}"#;
        let status = parse_sentinel(ok).unwrap();
        assert_eq!(status.active_bans, 7);
        assert_eq!(status.jails["web"], 3);
        assert_eq!(status.jails["sshd"], 2);
        assert_eq!(status.jails["manual"], 2);
        assert!(parse_sentinel(br#"{"state":"degraded","active_bans":0,"jails":{}}"#).is_none());
    }

    #[test]
    fn collects_typed_status() {
        let dir = TempDir::new("status-fixture");
        let root = dir.path();
        let config = root.join("config.json");
        std::fs::write(
            &config,
            serde_json::to_vec(&json!({
                "paths": {"state_dir": root},
            }))
            .unwrap(),
        )
        .unwrap();
        std::fs::write(root.join("web-server"), "nginx\n").unwrap();
        std::fs::write(root.join("intel.txt"), "192.0.2.1\n192.0.2.2\n").unwrap();
        std::fs::write(root.join("intel-last-sync.txt"), br#"{"generated_at":"2026-01-12T00:00:00Z"}"#).unwrap();
        std::fs::write(root.join("intel-applied.json"), br#"{"applied_at":"2026-01-12T01:30:00Z","intel_entries":1}"#).unwrap();
        let now = OffsetDateTime::parse("2026-01-12T03:00:00Z", &Rfc3339).unwrap();
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let query = |program: &str, args: &[&str]| match (program, args) {
            ("systemctl", [.., "nginx.service" | "rustsentinel.service"]) =>
                Some(b"LoadState=loaded\nActiveState=active\n".to_vec()),
            ("systemctl", [.., "certbot.timer"]) =>
                Some(b"LoadState=loaded\nActiveState=inactive\n".to_vec()),
            ("nft", ["-t", "-j", "list", "chains", "inet"]) => Some(br#"{"nftables":[{"chain":{"family":"inet","table":"caddy_abuseguard","name":"input"}}]}"#.to_vec()),
            ("rustsentinel", ["status", "--json"]) => {
                calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let bans = vec![json!({"jail":"sshd","ip":"2001:db8::/64"}); 5000];
                Some(serde_json::to_vec(&json!({
                    "state":"ok", "active_bans":5000, "jails":{"web":0,"sshd":5000,"manual":0}, "bans":bans
                })).unwrap())
            }
            _ => None,
        };
        let snapshot = collect(&config, "1.3.0", now, &query);
        let value = serde_json::to_value(&snapshot).unwrap();
        assert_eq!(value["schema_version"], 2);
        assert_eq!(value["backend"], "nginx");
        assert_eq!(value["services"]["proxy"], "active");
        assert_eq!(value["services"]["sentinel"], "active");
        assert_eq!(value["timers"]["certbot"]["state"], "inactive");
        assert_eq!(value["firewall_table_present"], true);
        assert_eq!(value["intel_table_present"], false);
        assert_eq!(calls.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert_eq!(snapshot.banned.len(), 5000);
        assert_eq!(snapshot.banned[4999].ip, "2001:db8::/64");
        assert!(value.get("banned").is_none() && value.get("bans").is_none());
        assert_eq!(value["jails"]["sshd"], 5000);
        assert_eq!(value["jails"]["web"], 0);
        assert_eq!(value["jails"]["manual"], 0);
        assert_eq!(value["banned_total"], 5000);
        assert_eq!(
            value["intel"],
            json!({"local_entries":2,"synced_age_hours":3,"applied_entries":1,"applied_age_hours":1})
        );
    }

    #[test]
    fn collects_status_without_proxy_backend() {
        let dir = TempDir::new("status-none");
        let root = dir.path();
        let config = root.join("config.json");
        std::fs::write(
            &config,
            serde_json::to_vec(&json!({ "paths": {"state_dir": root} })).unwrap(),
        )
        .unwrap();
        std::fs::write(root.join("web-server"), "none\n").unwrap();
        let now = OffsetDateTime::parse("2026-01-12T03:00:00Z", &Rfc3339).unwrap();
        let query = |program: &str, args: &[&str]| match (program, args) {
            ("systemctl", [.., "rustsentinel.service"]) => {
                Some(b"LoadState=loaded\nActiveState=active\n".to_vec())
            }
            ("systemctl", [.., "caddy.service" | "nginx.service" | "certbot.timer"]) => {
                panic!("proxy unit should not be queried in none mode: {:?}", args)
            }
            ("rustsentinel", ["status", "--json"]) => Some(
                br#"{"schema_version":1,"state":"ok","active_bans":3,"jails":{"sshd":3,"manual":0}}"#.to_vec(),
            ),
            _ => None,
        };
        let snapshot = collect(&config, "2.1.0", now, &query);
        let value = serde_json::to_value(&snapshot).unwrap();
        assert_eq!(value["backend"], "none");
        assert!(value["services"]["proxy"].is_null());
        assert_eq!(value["services"]["sentinel"], "active");
        assert_eq!(value["jails"]["sshd"], 3);
        assert!(value["jails"]["web"].is_null());
        assert_eq!(value["banned_total"], 3);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn subprocess_probe_has_timeout_and_requires_success() {
        use std::time::Instant;

        assert_eq!(
            bounded_output(
                "/bin/echo",
                &["fixture"],
                Duration::from_secs(1),
                DEFAULT_PROBE_MAX_OUTPUT
            ),
            Some(b"fixture\n".to_vec())
        );
        assert_eq!(
            bounded_output(
                "/bin/false",
                &[],
                Duration::from_secs(1),
                DEFAULT_PROBE_MAX_OUTPUT
            ),
            None
        );
        let start = Instant::now();
        assert_eq!(
            bounded_output(
                "/bin/sleep",
                &["10"],
                Duration::from_millis(30),
                DEFAULT_PROBE_MAX_OUTPUT
            ),
            None
        );
        assert!(start.elapsed() < Duration::from_secs(1));

        // Large status payloads (>256 KiB, simulating thousands of bans) succeed under the
        // sentinel limit and fail cleanly when exceeding the configured bound.
        let large = bounded_output(
            "/bin/sh",
            &["-c", "head -c 300000 /dev/zero | tr '\\0' 'a'"],
            Duration::from_secs(2),
            SENTINEL_PROBE_MAX_OUTPUT,
        )
        .expect("300 KiB output should fit within SENTINEL_PROBE_MAX_OUTPUT");
        assert_eq!(large.len(), 300_000);
        assert_eq!(
            bounded_output(
                "/bin/sh",
                &["-c", "head -c 300000 /dev/zero | tr '\\0' 'a'"],
                Duration::from_secs(2),
                DEFAULT_PROBE_MAX_OUTPUT,
            ),
            None
        );
    }
}
