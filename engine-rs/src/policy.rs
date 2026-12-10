// policy.rs — root-only native policy: nftables intel transaction + rustsentinel config.
use crate::allow::format_allowlist;
use crate::config::load_config_at;
use crate::util::{logf, stamp_format, write_file_atomic};
use std::path::Path;
use std::process::Command;
use time::OffsetDateTime;

pub const POLICY_TABLE: &str = "caddy_abuseguard_intel";
pub const POLICY_APPLIED_SRC: &str = "policy-apply";
pub const DEFAULT_RS_CONFIG: &str = "/etc/rustsentinel/config.toml";
pub const DEFAULT_RS_SOCKET: &str = "/run/rustsentinel/control.sock";
pub const CADDY_ACCESS_LOG: &str = "/var/log/caddy/abuseguard-access.json";
pub const NGINX_ACCESS_LOG: &str = "/var/log/nginx/abuseguard-access.json";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshSource {
    Journal(String),
    File(String),
}

impl SshSource {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let s = raw.trim();
        if let Some(unit) = s.strip_prefix("journal:") {
            let unit = unit.trim();
            if !unit.is_empty()
                && unit.len() <= 200
                && unit
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.@:-\\".contains(&b))
            {
                return Ok(Self::Journal(unit.to_string()));
            }
            return Err(format!("无效的 SSH journal 单元：{:?}", raw));
        }
        if let Some(path) = s.strip_prefix("file:") {
            let path = path.trim();
            if path.starts_with('/')
                && !path
                    .chars()
                    .any(|c| matches!(c, '"' | '\\' | '\n' | '\r') || c.is_control())
            {
                return Ok(Self::File(path.to_string()));
            }
            return Err(format!("无效的 SSH 日志路径：{:?}", raw));
        }
        Err(format!("无效的 sshd-source（需为 journal:<unit> 或 file:<path>）：{:?}", raw))
    }
}

// ipv4Element: ([0-9]{1,3}\.){3}[0-9]{1,3} without the regex crate.
fn contains_ipv4_pattern(out: &[u8]) -> bool {
    let b = out;
    'outer: for i in 0..b.len() {
        let mut pos = i;
        let mut count = 0;
        while count < 4 {
            let start = pos;
            while pos < b.len() && b[pos].is_ascii_digit() && pos - start < 3 {
                pos += 1;
            }
            if pos == start {
                continue 'outer;
            }
            count += 1;
            if count < 4 {
                if pos < b.len() && b[pos] == b'.' {
                    pos += 1;
                } else {
                    continue 'outer;
                }
            }
        }
        return true;
    }
    false
}

pub struct PolicyPaths {
    pub config_path: String,
    pub web_server: String,
    pub sshd_source: String,
    pub intel_nft: String,
    pub allow_nft: String,
    pub applied: String,
    pub rs_config: String,
    pub rs_socket: String,
}

fn policy_env(key: &str, def: &str) -> String {
    match std::env::var(key) {
        Ok(v) if !v.is_empty() => v,
        _ => def.to_string(),
    }
}

fn policy_paths_for(conf_dir: &str) -> PolicyPaths {
    let join = |a: &str, b: &str| format!("{}/{}", a, b);
    PolicyPaths {
        config_path: join(conf_dir, "config.json"),
        web_server: join(conf_dir, "web-server"),
        sshd_source: join(conf_dir, "sshd-source"),
        intel_nft: join(conf_dir, "intel.nft"),
        allow_nft: join(conf_dir, "intel-allow.nft"),
        applied: join(conf_dir, "intel-applied.json"),
        rs_config: policy_env("AG_RS_CONFIG", DEFAULT_RS_CONFIG),
        rs_socket: policy_env("AG_RS_SOCKET", DEFAULT_RS_SOCKET),
    }
}

fn look_path(name: &str) -> Option<std::path::PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let cand = dir.join(name);
        if cand.is_file() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(md) = cand.metadata() {
                    if md.permissions().mode() & 0o111 == 0 {
                        continue;
                    }
                }
            }
            return Some(cand);
        }
    }
    None
}

// run_policy_apply is the root-only native-policy entry point. It is the only
// engine command that needs root: sync/analyze/cloudflare remain unprivileged.
pub fn run_policy_apply(args: &[String]) {
    if !args.is_empty() {
        logf("policy-apply: unexpected arguments");
        std::process::exit(2);
    }
    if !cfg!(target_os = "linux") {
        logf("policy-apply: 仅支持 Linux。");
        std::process::exit(1);
    }
    #[cfg(target_os = "linux")]
    if !rustix::process::geteuid().is_root() {
        logf("policy-apply: 需要 root 权限");
        std::process::exit(1);
    }
    if look_path("nft").is_none() {
        logf("policy-apply: 未找到 nft");
        std::process::exit(1);
    }
    let conf_dir = policy_env("AG_CONF_DIR", "/etc/caddy-abuseguard");
    if !Path::new(&conf_dir).is_dir() {
        logf(&format!("policy-apply: 配置目录不存在：{}", conf_dir));
        std::process::exit(1);
    }
    let lock = match crate::filelock::acquire_policy_lock(
        &format!("{}/policy.lock", conf_dir),
        std::time::Duration::from_secs(60),
    ) {
        Ok(l) => l,
        Err(e) => {
            logf(&format!("policy-apply: {}", e));
            std::process::exit(1);
        }
    };
    let result = apply_policy(&conf_dir);
    drop(lock);
    if let Err(e) = result {
        logf(&format!("policy-apply: {}", e));
        std::process::exit(1);
    }
}

struct PolicyDiskBackup {
    intel: Option<Vec<u8>>,
    allow: Option<Vec<u8>>,
    applied: Option<Vec<u8>>,
}

fn read_backend(path: &str) -> Result<Option<&'static str>, String> {
    match std::fs::read_to_string(path) {
        Ok(s) => match s.trim() {
            "caddy" => Ok(Some("caddy")),
            "nginx" => Ok(Some("nginx")),
            "none" => Ok(None),
            other => Err(format!("无效的反代后端记录 {}：{:?}", path, other)),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("无法读取 {}：{}", path, e)),
    }
}

fn read_ssh_source(path: &str) -> Result<SshSource, String> {
    if let Ok(env_val) = std::env::var("AG_RS_SSH_SOURCE") {
        if !env_val.trim().is_empty() {
            return SshSource::parse(&env_val);
        }
    }
    match std::fs::read_to_string(path) {
        Ok(s) if !s.trim().is_empty() => SshSource::parse(&s),
        Ok(_) => Ok(SshSource::Journal("ssh.service".to_string())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Ok(SshSource::Journal("ssh.service".to_string()))
        }
        Err(e) => Err(format!("无法读取 {}：{}", path, e)),
    }
}

pub fn apply_policy(conf_dir: &str) -> Result<(), String> {
    let p = policy_paths_for(conf_dir);

    let work = mkdtemp_policy(conf_dir)?;
    let _cleanup = TempDirGuard(&work);

    // Boot starts with no kernel table: restore the root-owned last-good
    // snapshot before any config, whitelist or feed read can fail.
    if !nft_table_exists() {
        restore_policy_snapshot(&p.intel_nft);
    }

    let c = load_config_at(&p.config_path)
        .map_err(|e| format!("读取配置失败；未更改任何策略：{}", e))?;

    let allow_data = format_allowlist(&c.allowlist_file)
        .map_err(|e| format!("白名单校验/导出失败；未更改任何策略：{}", e))?;
    let allow_entries = non_empty_lines(&allow_data);

    let backend = read_backend(&p.web_server)
        .map_err(|e| format!("读取反代后端失败；未更改任何策略：{}", e))?;
    let ssh_source = read_ssh_source(&p.sshd_source)
        .map_err(|e| format!("读取 SSH 日志源配置失败；未更改任何策略：{}", e))?;
    let web_log_override = std::env::var("AG_WEB_ACCESS_LOG")
        .ok()
        .filter(|s| !s.is_empty());

    let intel_data = crate::intel::format_intel(&c).map_err(|e| {
        format!(
            "情报导出失败；保留上一次生效的策略（检查 {}/intel.txt）：{}",
            c.paths.state_dir, e
        )
    })?;
    let intel_entries = non_empty_lines(&intel_data);
    if intel_entries.is_empty() && policy_has_elements(&p) {
        return Err("情报导出为空；已有策略不会被空列表覆盖（首次安装允许空列表）。".to_string());
    }

    let now = OffsetDateTime::now_utc();
    let intel_nft = render_intel_nft(&intel_entries, &allow_entries, now);
    let allow_nft = render_allow_nft(&allow_entries);
    let applied = render_applied(now, intel_entries.len(), allow_entries.len());

    let intel_path = format!("{}/intel.nft", work);
    if let Err(e) = (|| -> Result<(), String> {
        std::fs::write(&intel_path, &intel_nft).map_err(crate::util::io_err)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&intel_path, std::fs::Permissions::from_mode(0o600))
                .map_err(crate::util::io_err)?;
        }
        Ok(())
    })() {
        return Err(format!("无法创建策略临时文件；未更改任何策略：{}", e));
    }
    if let Err(e) = nft_check_file(&intel_path) {
        return Err(format!("内核策略校验失败；未更改任何策略：{}", e));
    }

    let had_live = capture_live_policy(&work)
        .map_err(|e| format!("无法备份当前内核策略；未更改任何策略：{}", e))?;
    let backup =
        backup_policy_files(&p).map_err(|e| format!("无法备份策略快照；未更改任何策略：{}", e))?;

    if let Err(e) = nft_apply_file(&intel_path) {
        return Err(format!("内核策略应用失败；旧策略保持不变：{}", e));
    }

    let persist = write_file_atomic(&p.intel_nft, &intel_nft, 0o640)
        .and_then(|()| write_file_atomic(&p.allow_nft, &allow_nft, 0o640))
        .and_then(|()| write_file_atomic(&p.applied, &applied, 0o640));
    if let Err(e) = persist {
        rollback_policy(&p, &work, had_live, &backup);
        return Err(format!("无法保存情报策略快照；已恢复上一次内核策略：{}", e));
    }

    let rs_data = render_rustsentinel_config(
        &allow_entries,
        backend,
        &ssh_source,
        web_log_override.as_deref(),
    );
    let (rs_changed, rs_old, had_rs) = match prepare_rs_config(&p.rs_config, &rs_data) {
        Err(e) => {
            rollback_policy(&p, &work, had_live, &backup);
            return Err(e);
        }
        Ok(v) => v,
    };
    if rs_changed {
        if let Err(e) = write_file_atomic(&p.rs_config, &rs_data, 0o644) {
            rollback_policy(&p, &work, had_live, &backup);
            return Err(format!(
                "无法写入 rustsentinel 配置；已恢复上一次内核策略：{}",
                e
            ));
        }
    }

    if Path::new(&p.rs_socket).exists() && look_path("rustsentinel").is_some() {
        if rs_changed && !cmd_ok("rustsentinel", &["--socket", &p.rs_socket, "reload"]) {
            restore_rs_config(&p.rs_config, rs_old.as_deref(), had_rs);
            if !cmd_ok("rustsentinel", &["--socket", &p.rs_socket, "reload"]) {
                logf("policy-apply: 警告：rustsentinel 回滚重载失败，请手动检查。");
            }
            rollback_policy(&p, &work, had_live, &backup);
            return Err("rustsentinel 重载失败；已回滚内核策略和配置。".to_string());
        }
    } else if rs_changed {
        logf("policy-apply: rustsentinel 未运行；配置已更新，将在下次启动时生效。");
    }

    logf(&format!(
        "策略已应用：{} 条情报，{} 条白名单。",
        intel_entries.len(),
        allow_entries.len()
    ));
    Ok(())
}

pub fn render_rustsentinel_config(
    allow: &[String],
    backend: Option<&str>,
    ssh_source: &SshSource,
    web_log_override: Option<&str>,
) -> Vec<u8> {
    let mut b = String::new();
    b.push_str("# Generated by caddy-abuseguard policy-apply. Do not edit by hand.\n");
    b.push_str("reconcile_interval_secs = 60\n");
    if allow.is_empty() {
        b.push_str("ignore_ips = []\n");
    } else {
        b.push_str("ignore_ips = [\n");
        for entry in allow {
            b.push_str(&format!("    \"{}\",\n", entry));
        }
        b.push_str("]\n");
    }
    b.push_str("max_bans = 10000\n");
    b.push_str("recidivism_retention = \"90d\"\n");
    b.push_str("ipv6_prefix = 64\n\n");

    b.push_str("[jail.sshd]\n");
    b.push_str("enabled = true\n");
    b.push_str("preset = \"sshd\"\n");
    match ssh_source {
        SshSource::Journal(unit) => b.push_str(&format!("journal = \"{}\"\n", unit)),
        SshSource::File(path) => b.push_str(&format!("log = \"{}\"\n", path)),
    }
    b.push_str("sshd_scan = true\n");
    b.push_str("mode = \"enforce\"\n");
    b.push_str("scope = \"all\"\n");
    b.push_str("window = \"10m\"\n");
    b.push_str("threshold = 5\n");
    b.push_str("ban_time = \"10m\"\n");
    b.push_str("ban_time_factor = 2.0\n");
    b.push_str("ban_time_max = \"90d\"\n");

    if let Some(proxy) = backend {
        let (default_log, remote_ip_field, method_field) = match proxy {
            "nginx" => (NGINX_ACCESS_LOG, "client_ip", "method"),
            _ => (CADDY_ACCESS_LOG, "request.client_ip", "request.method"),
        };
        let log_path = web_log_override.unwrap_or(default_log);
        b.push_str("\n[jail.web]\n");
        b.push_str("enabled = true\n");
        b.push_str("preset = \"json_access\"\n");
        b.push_str(&format!("log = \"{}\"\n", log_path));
        b.push_str("mode = \"enforce\"\n");
        b.push_str("scope = \"all\"\n");
        b.push_str("address = \"remote_ip\"\n");
        b.push_str("window = \"10m\"\n");
        b.push_str("threshold = 20\n");
        b.push_str("ban_time = \"10m\"\n");
        b.push_str("ban_time_factor = 2.0\n");
        b.push_str("ban_time_max = \"90d\"\n");
        b.push_str("path_weight = { \"/vendor/phpunit\" = 20 }\n");
        b.push_str("\n[jail.web.fields]\n");
        b.push_str(&format!("remote_ip = \"{}\"\n", remote_ip_field));
        b.push_str("status = \"status\"\n");
        b.push_str("uri = \"uri\"\n");
        b.push_str(&format!("method = \"{}\"\n", method_field));
        b.push_str("ua = \"ua\"\n");
        b.push_str("time = \"ts\"\n");
    }

    b.into_bytes()
}

fn prepare_rs_config(path: &str, data: &[u8]) -> Result<(bool, Option<Vec<u8>>, bool), String> {
    let dir = Path::new(path).parent().unwrap_or_else(|| Path::new("."));
    if !dir.is_dir() {
        logf(&format!(
            "policy-apply: 警告：未找到 {}；本次只应用内核情报策略，跳过 rustsentinel 配置。",
            dir.display()
        ));
        return Ok((false, None, false));
    }
    match std::fs::read(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok((true, None, false)),
        Err(e) => Err(format!("无法备份 {}：{}", path, e)),
        Ok(old) => Ok((old != data, Some(old), true)),
    }
}

fn restore_rs_config(path: &str, old: Option<&[u8]>, had: bool) {
    if had {
        if let Some(data) = old {
            if let Err(e) = write_file_atomic(path, data, 0o644) {
                logf(&format!(
                    "policy-apply: 警告：无法恢复旧 rustsentinel 配置 {}：{}",
                    path, e
                ));
            }
        }
        return;
    }
    if let Err(e) = std::fs::remove_file(path) {
        if e.kind() != std::io::ErrorKind::NotFound {
            logf(&format!(
                "policy-apply: 警告：无法删除新 rustsentinel 配置 {}：{}",
                path, e
            ));
        }
    }
}

struct TempDirGuard<'a>(&'a str);
impl Drop for TempDirGuard<'_> {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(self.0);
    }
}

fn mkdtemp_policy(conf_dir: &str) -> Result<String, String> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    for _ in 0..1000 {
        let cand = format!(
            "{}/.policy.{}-{}",
            conf_dir,
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        );
        match std::fs::create_dir(&cand) {
            Ok(()) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(&cand, std::fs::Permissions::from_mode(0o700));
                }
                return Ok(cand);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("无法创建策略临时目录：{}", e)),
        }
    }
    Err("无法创建策略临时目录".to_string())
}

fn cmd_ok(prog: &str, args: &[&str]) -> bool {
    Command::new(prog)
        .args(args)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn cmd_output(prog: &str, args: &[&str]) -> Result<Vec<u8>, String> {
    let out = Command::new(prog)
        .args(args)
        .output()
        .map_err(crate::util::io_err)?;
    if !out.status.success() {
        return Err(format!("exit status {}", out.status.code().unwrap_or(-1)));
    }
    Ok(out.stdout)
}

pub fn render_intel_nft(intel: &[String], allow: &[String], now: OffsetDateTime) -> Vec<u8> {
    let mut b = String::new();
    b.push_str(&format!(
        "# Generated by caddy-abuseguard-policy at {}\n",
        stamp_format(now)
    ));
    b.push_str(&format!("add table inet {}\n", POLICY_TABLE));
    b.push_str(&format!("delete table inet {}\n", POLICY_TABLE));
    b.push_str(&format!("table inet {} {{\n", POLICY_TABLE));
    b.push_str("\tset block4 {\n\t\ttype ipv4_addr\n");
    if !intel.is_empty() {
        b.push_str("\t\telements = {\n");
        for (i, e) in intel.iter().enumerate() {
            if i > 0 {
                b.push_str(",\n");
            }
            b.push_str(&format!("\t\t\t{}", e));
        }
        b.push_str("\n\t\t}\n");
    }
    b.push_str("\t}\n\tchain input {\n\t\ttype filter hook input priority -10; policy accept;\n");
    for e in allow {
        if e.contains(':') {
            b.push_str(&format!("\t\tip6 saddr {} return\n", e));
        } else {
            b.push_str(&format!("\t\tip saddr {} return\n", e));
        }
    }
    b.push_str("\t\tip saddr @block4 drop\n\t}\n}\n");
    b.into_bytes()
}

pub fn render_allow_nft(allow: &[String]) -> Vec<u8> {
    let mut b = String::new();
    b.push_str(
        "# Allowlist exceptions (one per line) at last apply; intel.nft is the applied snapshot.\n",
    );
    for e in allow {
        b.push_str(&format!("{}\n", e));
    }
    b.into_bytes()
}

#[derive(serde::Serialize)]
struct PolicyAppliedMeta {
    applied_at: String,
    intel_entries: usize,
    whitelist_entries: usize,
    source: &'static str,
}

pub fn render_applied(now: OffsetDateTime, intel: usize, whitelist: usize) -> Vec<u8> {
    let b = serde_json::to_vec(&PolicyAppliedMeta {
        applied_at: stamp_format(now),
        intel_entries: intel,
        whitelist_entries: whitelist,
        source: POLICY_APPLIED_SRC,
    })
    .unwrap_or_default();
    let mut out = b;
    out.push(b'\n');
    out
}

pub fn non_empty_lines(data: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    for line in String::from_utf8_lossy(data).split('\n') {
        if !line.is_empty() {
            out.push(line.to_string());
        }
    }
    out
}

fn policy_has_elements(p: &PolicyPaths) -> bool {
    if let Ok(data) = std::fs::read(&p.intel_nft) {
        if snapshot_has_elements(&data) {
            return true;
        }
    }
    match cmd_output(
        "nft",
        &["-n", "list", "set", "inet", POLICY_TABLE, "block4"],
    ) {
        Ok(out) => contains_ipv4_pattern(&out),
        Err(_) => false,
    }
}

pub fn snapshot_has_elements(data: &[u8]) -> bool {
    data.windows(b"elements = {".len())
        .any(|w| w == b"elements = {")
}

fn nft_table_exists() -> bool {
    cmd_ok("nft", &["list", "table", "inet", POLICY_TABLE])
}

fn restore_policy_snapshot(path: &str) {
    let data = match std::fs::read(path) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(e) => {
            logf(&format!(
                "policy: boot restore: reading snapshot {} failed: {}",
                path, e
            ));
            return;
        }
    };
    if data.is_empty() {
        logf(&format!(
            "policy: boot restore: snapshot {} is empty; kernel table left absent",
            path
        ));
        return;
    }
    if let Err(e) = nft_check_file(path) {
        logf(&format!(
            "policy: boot restore: snapshot {} failed validation: {}",
            path, e
        ));
        return;
    }
    if let Err(e) = nft_apply_file(path) {
        logf(&format!(
            "policy: boot restore: applying snapshot {} failed: {}",
            path, e
        ));
    }
}

fn capture_live_policy(work: &str) -> Result<bool, String> {
    if !nft_table_exists() {
        return Ok(false);
    }
    let out = cmd_output("nft", &["list", "table", "inet", POLICY_TABLE])?;
    if out.iter().all(|b| b.is_ascii_whitespace()) {
        return Err("nft 返回空的内核策略".to_string());
    }
    let live = render_live_policy(&out);
    let live_path = format!("{}/live.nft", work);
    std::fs::write(&live_path, &live).map_err(crate::util::io_err)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&live_path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(true)
}

pub fn render_live_policy(dump: &[u8]) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(format!("add table inet {}\n", POLICY_TABLE).as_bytes());
    b.extend_from_slice(format!("delete table inet {}\n", POLICY_TABLE).as_bytes());
    b.extend_from_slice(dump);
    b
}

fn backup_policy_files(p: &PolicyPaths) -> Result<PolicyDiskBackup, String> {
    Ok(PolicyDiskBackup {
        intel: read_backup(&p.intel_nft)?,
        allow: read_backup(&p.allow_nft)?,
        applied: read_backup(&p.applied)?,
    })
}

fn read_backup(path: &str) -> Result<Option<Vec<u8>>, String> {
    match std::fs::read(path) {
        Ok(d) => Ok(Some(d)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

fn rollback_policy(p: &PolicyPaths, work: &str, had_live: bool, b: &PolicyDiskBackup) {
    if had_live {
        let live_path = format!("{}/live.nft", work);
        if let Err(e) = nft_apply_file(&live_path) {
            logf(&format!(
                "policy-apply: 警告：无法恢复上一次内核情报策略，请检查 nft list table inet {}：{}",
                POLICY_TABLE, e
            ));
        }
    } else if nft_table_exists() && !cmd_ok("nft", &["delete", "table", "inet", POLICY_TABLE]) {
        logf(&format!(
            "policy-apply: 警告：无法删除新建的情报表 inet {}",
            POLICY_TABLE
        ));
    }
    restore_disk_file(&p.intel_nft, &b.intel);
    restore_disk_file(&p.allow_nft, &b.allow);
    restore_disk_file(&p.applied, &b.applied);
}

fn restore_disk_file(path: &str, data: &Option<Vec<u8>>) {
    match data {
        Some(d) => {
            if let Err(e) = write_file_atomic(path, d, 0o640) {
                logf(&format!("policy-apply: 警告：无法恢复 {}：{}", path, e));
            }
        }
        None => {
            if let Err(e) = std::fs::remove_file(path) {
                if e.kind() != std::io::ErrorKind::NotFound {
                    logf(&format!("policy-apply: 警告：无法删除 {}：{}", path, e));
                }
            }
        }
    }
}

fn nft_check_file(path: &str) -> Result<(), String> {
    let out = Command::new("nft")
        .args(["-c", "-f", path])
        .output()
        .map_err(crate::util::io_err)?;
    if !out.status.success() {
        return Err(format!(
            "exit status {}: {}",
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

fn nft_apply_file(path: &str) -> Result<(), String> {
    let out = Command::new("nft")
        .args(["-f", path])
        .output()
        .map_err(crate::util::io_err)?;
    if !out.status.success() {
        return Err(format!(
            "exit status {}: {}",
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::fixed_time;

    #[test]
    fn render_intel_nft_matches_contract() {
        use time::format_description::well_known::Rfc3339;
        let now: OffsetDateTime = OffsetDateTime::parse("2026-11-14T01:02:03Z", &Rfc3339).unwrap();
        let out = String::from_utf8(render_intel_nft(
            &["192.0.2.33".to_string(), "198.51.100.9".to_string()],
            &["127.0.0.0/8".to_string(), "2001:db8::/64".to_string()],
            now,
        ))
        .unwrap();
        for want in [
            "# Generated by caddy-abuseguard-policy at 2026-11-14T01:02:03Z\n",
            "add table inet caddy_abuseguard_intel\n",
            "delete table inet caddy_abuseguard_intel\n",
            "\t\telements = {\n\t\t\t192.0.2.33,\n\t\t\t198.51.100.9\n\t\t}\n",
            "\t\tip saddr 127.0.0.0/8 return\n",
            "\t\tip6 saddr 2001:db8::/64 return\n",
            "\t\tip saddr @block4 drop\n",
        ] {
            assert!(out.contains(want), "missing {:?}:\n{}", want, out);
        }
    }

    #[test]
    fn render_intel_nft_empty_feed() {
        let out = String::from_utf8(render_intel_nft(
            &[],
            &["192.0.2.1".to_string()],
            fixed_time(0),
        ))
        .unwrap();
        assert!(!out.contains("elements = {"));
        assert!(out.contains("ip saddr @block4 drop"));
    }

    #[test]
    fn render_rustsentinel_config_caddy_and_nginx_contract() {
        let allow = vec!["192.0.2.1".to_string(), "2001:db8::/64".to_string()];
        let caddy = String::from_utf8(render_rustsentinel_config(
            &allow,
            Some("caddy"),
            &SshSource::Journal("ssh.service".to_string()),
            None,
        ))
        .unwrap();
        for want in [
            "ipv6_prefix = 64\n",
            "recidivism_retention = \"90d\"\n",
            "    \"192.0.2.1\",\n",
            "    \"2001:db8::/64\",\n",
            "[jail.sshd]\n",
            "journal = \"ssh.service\"\n",
            "ban_time = \"10m\"\n",
            "ban_time_factor = 2.0\n",
            "ban_time_max = \"90d\"\n",
            "[jail.web]\n",
            "preset = \"json_access\"\n",
            "log = \"/var/log/caddy/abuseguard-access.json\"\n",
            "path_weight = { \"/vendor/phpunit\" = 20 }\n",
            "remote_ip = \"request.client_ip\"\n",
            "method = \"request.method\"\n",
        ] {
            assert!(caddy.contains(want), "caddy config missing {:?}:\n{}", want, caddy);
        }

        let nginx = String::from_utf8(render_rustsentinel_config(
            &[],
            Some("nginx"),
            &SshSource::File("/var/log/auth.log".to_string()),
            None,
        ))
        .unwrap();
        for want in [
            "ignore_ips = []\n",
            "log = \"/var/log/auth.log\"\n",
            "log = \"/var/log/nginx/abuseguard-access.json\"\n",
            "remote_ip = \"client_ip\"\n",
            "method = \"method\"\n",
        ] {
            assert!(nginx.contains(want), "nginx config missing {:?}:\n{}", want, nginx);
        }

        let none = String::from_utf8(render_rustsentinel_config(
            &allow,
            None,
            &SshSource::Journal("ssh.service".to_string()),
            None,
        ))
        .unwrap();
        assert!(none.contains("[jail.sshd]\n"));
        assert!(!none.contains("[jail.web]"));

        let dir = crate::testutil::TempDir::new("policy-backend");
        let mode_path = dir.path().join("web-server");
        std::fs::write(&mode_path, "none\n").unwrap();
        assert_eq!(read_backend(mode_path.to_str().unwrap()).unwrap(), None);
        std::fs::write(&mode_path, "bogus\n").unwrap();
        assert!(read_backend(mode_path.to_str().unwrap()).is_err());
    }

    #[test]
    fn ssh_source_parser_validates_strictly() {
        assert_eq!(
            SshSource::parse("journal:ssh.service").unwrap(),
            SshSource::Journal("ssh.service".to_string())
        );
        assert_eq!(
            SshSource::parse("file:/var/log/auth.log").unwrap(),
            SshSource::File("/var/log/auth.log".to_string())
        );
        assert!(SshSource::parse("journal:bad unit").is_err());
        assert!(SshSource::parse("file:relative/path").is_err());
        assert!(SshSource::parse("other:x").is_err());
    }

    #[test]
    fn render_live_policy_is_atomic_rollback() {
        let dump = b"table inet caddy_abuseguard_intel {\n\tchain input {\n\t\tip saddr @block4 drop\n\t}\n}\n";
        let got = render_live_policy(dump);
        let want_prefix =
            b"add table inet caddy_abuseguard_intel\ndelete table inet caddy_abuseguard_intel\n"
                .to_vec();
        let want = [want_prefix, dump.to_vec()].concat();
        assert_eq!(got, want);
    }

    #[test]
    fn render_applied_matches_snapshot_schema() {
        use time::format_description::well_known::Rfc3339;
        let now: OffsetDateTime = OffsetDateTime::parse("2026-11-14T01:02:03Z", &Rfc3339).unwrap();
        let got = String::from_utf8(render_applied(now, 7, 3)).unwrap();
        let want = "{\"applied_at\":\"2026-11-14T01:02:03Z\",\"intel_entries\":7,\"whitelist_entries\":3,\"source\":\"policy-apply\"}\n";
        assert_eq!(got, want);
    }

    #[test]
    fn snapshot_has_elements_contract() {
        assert!(!snapshot_has_elements(b""));
        assert!(snapshot_has_elements(
            b"table inet caddy_abuseguard_intel {\n\tset block4 {\n\t\ttype ipv4_addr\n\t\telements = {\n\t\t\t192.0.2.1\n\t\t}\n\t}\n}\n"
        ));
        assert!(!snapshot_has_elements(
            b"table inet caddy_abuseguard_intel {\n\tset block4 {\n\t\ttype ipv4_addr\n\t}\n}\n"
        ));
    }

    #[test]
    fn ipv4_pattern_scan() {
        assert!(contains_ipv4_pattern(b"elements = { 192.0.2.1 }"));
        assert!(contains_ipv4_pattern(b"\t\t\t10.0.0.1\n"));
        assert!(!contains_ipv4_pattern(b"empty set"));
    }
}
