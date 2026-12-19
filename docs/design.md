# AbuseGuard design

## Goals

- Ban abusive / known-bad IPs that connect directly to the origin at the firewall, with minimal moving parts.
- Support Caddy or the distro Nginx as the reverse proxy, chosen once at first install and fixed for the installation's lifetime.
- Optional, privacy-safe AbuseIPDB auto-reporting.
- Fail-safe by default: never ban a whitelisted IP; prefer "do nothing" over a wrong ban; keep last-good data on any fetch failure.
- Debian/Ubuntu, amd64/arm64, systemd.

## Components

- **Reverse proxy backend** — either a hardened Caddy (with `caddy-dns/cloudflare`) or the distro Nginx plus Certbot/`certbot-dns-cloudflare`. The backend tags requests and writes the same privacy-trimmed JSON schema; everything below is shared.
- **Nginx runtime helper** (`/usr/local/libexec/abuseguard-nginx.sh`, Nginx mode only) — a source-only Bash library that owns managed site files, DNS-01 issuance/renewal wiring, the Cloudflare trust include, full-config validation and reload. It is never dispatched as a program.
- **fail2ban-rs** (`/usr/local/bin/fail2ban-{server,client,regex}`) — pure-Rust Fail2Ban 1.1.1 drop-in (`jasper-khan/fail2ban-rs`), installed from the verified latest GitHub release instead of the distro Python package (which is removed without purge after cutover). Watches the backend's log, counts hits, and enforces behavioural bans with the `nftables` action, using a generated per-jail `ignoreip` from AbuseGuard's allowlist plus each jail's preserved native entries, and the report-queue action on the probe and SSH jails.
- **engine** (`/usr/local/libexec/caddy-abuseguard`) — a small Rust binary with a locked dependency set. It validates the allowlist/feed, syncs the feed, flushes the report queue, and hosts the root-only `policy-apply` subcommand. Sync, report and enqueue stay unprivileged; only `policy-apply` touches nftables/fail2ban.
- **root policy applier** (`caddy-abuseguard policy-apply`; run by the `caddy-abuseguard-policy.service` oneshot) — validates the whitelist and feed in-process under a root-owned lock, applies the independent intel table in one nft transaction, generates the fail2ban `ignoreip`, and writes the root-owned boot snapshot.
- **systemd units** — `caddy-abuseguard-sync.timer` (6h) runs the unprivileged sync command under a root oneshot that invokes the applier afterwards; `caddy-abuseguard-report.timer` flushes the report queue; `caddy-abuseguard-policy.service` restores the intel policy at boot.
- **panel** (`ag`) — a Rust TUI and a classic Bash menu sharing one action dispatcher.

Installation and updates apply the host input firewall through the panel's noninteractive `ag --firewall-apply` entry and enable boot restoration. Its only persistent state is `/etc/caddy-abuseguard/firewall.nft`; `caddy-abuseguard-firewall.service` loads it at boot. `caddy-abuseguard-policy.service` runs at boot too and restores the native allowlist + intel policy from its root-owned snapshot; install/update applies both after validation. Initial rules allow detected SSH ports, TCP 443 and UDP 443; TCP 80 requires an explicit allowance. Updates preserve saved port choices and add current SSH ports. The panel manages TCP/UDP port allow rules in a dedicated `inet caddy_abuseguard` table, with a default-drop input policy and exceptions for established connections, loopback, ICMP and DHCP. An allow rule may optionally match a source IPv4 or IPv6 address or CIDR; one port can carry several source rules, and closing a rule selects it by number. Two persisted family flags gate inbound traffic: IPv4 is enabled by default and IPv6 is disabled by default, and a disabled family is dropped before the allow rules while established connections, loopback, ICMP, and DHCP remain. Disabling the current SSH session family requires explicit confirmation. Reapplying rules and reinstalling never widen an existing source restriction, and a new SSH port inherits the old port's sources. Port edits validate with `nft -c` and replace only that table in one transaction. IP bans continue to use Fail2Ban, so there is no second ban database or allowlist implementation.

As specified by the [nftables verdict semantics](https://www.netfilter.org/projects/nftables/manpage.html), an accept in the port table cannot override a drop in another base chain. Applying or editing the firewall therefore rejects competing nftables input chains containing rules or a default-drop policy, except the managed table and Fail2Ban's `f2b-table`. Empty accepting input chains and forwarding chains are left alone. Cloud firewalls and forwarded/container traffic remain outside this manager's control.

## Backend selection and immutability

The installer records the chosen backend in root-owned `/etc/caddy-abuseguard/web-server`, whose content is exactly `caddy` or `nginx`. It is read as data, never sourced, and strict enum validation rejects anything else. The marker lives in the root-owned config directory rather than the `abuseguard`-writable state directory, so unprivileged code cannot change the package/cleanup decisions derived from it.

A fresh interactive install offers Caddy (default) or Nginx. A fresh non-interactive install defaults to Caddy unless `--proxy=nginx` is passed. `--proxy=caddy|nginx` may appear in either order with `--from-source`; unknown arguments fail. Existing installations never re-read the flag: updates use the recorded value, and an explicitly supplied different `--proxy` is rejected before packages are installed or host state changes. An existing install without a mode record (a pre-0.6 machine or broken state) aborts and asks to upgrade to 0.6.2 first, rather than silently installing a backend. There is no switch or migration mode, and the installer refuses to proceed when the other proxy's binary/package/unit is present (even inactive), so the two backends are never co-installed.

## Canonical Caddy layout

The main `/etc/caddy/Caddyfile` contains global settings and imports the shared `/etc/caddy/abuseguard.caddy` snippet plus `/etc/caddy/sites/*.caddy`. Every protected site lives in its own `/etc/caddy/sites/<domain>.caddy` file and uses `import abuseguard`.

During install or update, protected single-domain site blocks found in the main Caddyfile are moved to that canonical layout. Legacy inline AbuseGuard log/probe directives are replaced by the shared import while the rest of each site block (TLS, matchers, routes, and upstreams) is preserved. The candidate main file and migrated site files are installed only if the complete Caddy configuration validates; an ambiguous protected block or an existing target filename aborts the migration instead of leaving two configuration layouts active.

The panel's Caddy add/delete actions leave a private `.site-transaction` marker in the sites directory until native validation/reload succeeds or the previous file state is restored. An interrupted panel blocks further site actions rather than discarding recovery data. Inspect the `operation` record (change and site basename), the active site file, and Caddy's service status and logs. Once you have verified which configuration Caddy loaded, use `/usr/local/libexec/caddy-abuseguard config-transaction commit SITES_DIR SITE` to keep the staged change, or `/usr/local/libexec/caddy-abuseguard config-transaction rollback SITES_DIR SITE` to restore the old files. The rollback command changes files only; validate and reload Caddy separately before treating the old configuration as live. If a start was interrupted before the file change or another editor replaced the file, reconciliation may require manual review of the transaction directory; do not remove it blindly.

## Canonical Nginx layout

Nginx mode uses the distro service and standard include directories. `/etc/nginx/conf.d/abuseguard.conf` holds only project-owned HTTP-level definitions: the `abuseguard_json` log format, the WebSocket upgrade map, and the case-insensitive probe-path map (Caddy's matcher is case-insensitive too). The Cloudflare trust snippet lives at `/etc/nginx/snippets/abuseguard-cloudflare.conf`; it contains validated `set_real_ip_from` lines from official IPv4/IPv6 ranges plus `real_ip_header CF-Connecting-IP` and `real_ip_recursive off`, so a spoofed header from any other source is ignored. The loopback self-test is `/etc/nginx/conf.d/zz-abuseguard-selftest.conf` on `127.0.0.1:<selftest port>`; it sorts after the shared log-format file under Debian/Ubuntu's `include /etc/nginx/conf.d/*.conf`.

Each protected site is `/etc/nginx/sites-available/abuseguard-<domain>.conf` with an enabled symlink in `sites-enabled`. The managed file contains only a 443 TLS server (no port 80), a certificate from the `abuseguard-<domain>` lineage, the trust include, the privacy log, and a plain HTTP/1.1 reverse proxy with WebSocket upgrade headers, `proxy_buffering off` and a 1h `proxy_read_timeout` (so streamed/SSE bodies are not delayed and idle WebSockets are not cut at 60s like Nginx's defaults), and no accidental body-size cap. It guards the implicit default-vhost case: an empty `Host`, a `$host` that differs from its domain, or a TLS SNI that differs from its domain (compared case-insensitively as RFC 6066 requires) gets a direct 404 instead of being proxied to the site upstream, matching Caddy's unmatched-host behaviour without a public bootstrap listener. Forwarding preserves the original `Host` (including port), rewrites `X-Real-IP`/`X-Forwarded-For` to the trusted client, and never passes client-supplied XFF. Adding a site requires the root-owned DNS-01 credential; Certbot issues/reuses one lineage per domain. Every add/delete writes only managed files, validates the complete loaded configuration (`nginx -T`, including existing sites), and reloads; any failure restores the previous enabled state and leaves certificate material intact. Delete never revokes certificates or touches other lineages.

Installation does not autostart the packaged port-80 default site: the installer inhibits/restores package autostart safely and disables only the newly created distro default. No public HTTP bootstrap site and no UDP/443/HTTP/3 listener are generated. Renewal uses the system Certbot timer with the DNS-01 authenticator, root-only credentials, and the deploy hook `/usr/local/libexec/abuseguard-nginx-deploy`, which runs `nginx -t`, reloads Nginx, and confirms a new worker generation actually took over; a reload that did not apply fails the renewal deployment instead of claiming success.

## Request → ban flow

1. A request hits a protected site. The backend marks it `caddy_abuseguard_site=protected`, and if the path looks like a scan, `caddy_abuseguard_probe=web-probe`, then logs `{ts, client_ip, proto, ...tags}`. The tag/field names are shared so the fail2ban filters are identical for Caddy and Nginx.
2. fail2ban filters match on those tags (order-independent JSON lookaheads).
3. On enough hits within the window, the jail's `caddy-abuseguard-drop` action drops direct-origin traffic from that source IP on all ports and protocols for 90 days. It inherits Fail2Ban's nftables action with no protocol/port matcher. Independent per-jail address sets prevent an unban in one jail from undoing another jail's active ban.
4. The probe jails additionally run `enqueue`, appending the offender to the report queue. `caddy-rate-local` uses a manual-only non-matching filter so normal request volume never triggers automatic 90-day bans; it remains enabled as the drop-only container for panel/CLI manual bans so they are never reported.

The installer enables `[sshd]`, using the same global ban action and generated allowlist as the Web jails, plus the queue action. It keeps the system's SSH log/backend and detection thresholds, and sets the ban time to 90 days. The backend JSON `datepattern` is scoped to the three Web jails so it cannot replace SSH system-log date detection. A brute-force ban queues only the IP, failure count, effective find window, `ssh-bruteforce` profile, and timestamp; raw authentication matches and usernames never enter the report queue.

Threat-intel enforcement never waits for a request. A separate path syncs the feed, validates it, and applies it to an independent kernel set, so a listed source is dropped at the first packet without a fail2ban filter or per-request ignore lookup.

## Native allowlist + intel policy (`policy-apply`)

The engine's ordinary commands never touch nftables. The root-only `policy-apply` subcommand consumes the shared validators and canonical formatters in-process; no policy text is passed through a shell:

- Validation covers the whole input before anything is applied: an invalid or unreadable allowlist or intel file aborts with no partial effect. The intel file must be canonical bare IPv4 addresses within the configured entry bounds; a missing file is accepted only for first bootstrap, and an existing empty, corrupt, undersized or oversized file fails. No whitelist filtering happens on the intel set, so a whitelist change never rebuilds the large set.
- An upgrade cannot atomically replace the engine, units, and fail2ban files across unrelated files. The new engine and config are staged and installed first, the units are rewritten after, and fail2ban restarts at the end; the engine's CLI contract is frozen across releases, so a mixed mid-upgrade boot remains usable, and rerunning the installer repairs any interrupted swap.

The applier takes a root-owned lock, validates both inputs itself, replaces the intel table in a single nft transaction, and only then writes a root-owned boot snapshot under `/etc/caddy-abuseguard`. The downloaded feed text is never executed as nft content. At boot, when the kernel table is absent, that snapshot is restored before any config/feed/fail2ban read, so a broken fail2ban config cannot leave the feed policy missing. Any fetch/parse/apply/persist failure keeps the last effective kernel and disk policy; an empty set is allowed only when no prior snapshot or set exists, and application failures are never reported as success. fail2ban `ignoreip` is generated per jail from the same allowlist plus that jail's own native `ignoreip`, read at every apply with the generated file moved aside; an sshd-only exemption never widens the Web jails, edits/removals propagate on the next apply, and these native entries never enter the kernel allowlist.

The intel table is independent of the port table and exempted from the competing-input-chain check. Its allowlist exceptions `return` only from the dedicated intel chain, so whitelisted sources remain subject to normal port policy; overlapping IP/CIDR entries work. Adding a whitelist entry also clears behavioural bans that already cover it. An update stages downloads before touching live protection, then sets its jails to idle: detection stops while existing bans stay enforced in the kernel; the new jail files and engine are installed and fail2ban restarts. A full stop is only the fallback when idle is unavailable (its nft bans are then briefly removed and restored from the database on restart). A failure before the engine swap restores the backed-up jail config and resumes the old detection; a failure after the swap restores the previous engine and jail config and restarts the old detection, with a visible nonzero failure, instead of leaving detection paused. Each jail's native `ignoreip` is preserved per jail and never merged into a shared or kernel exemption.

`allowlist-check --ip X` keeps the exit-code contract used by the panel: **0 = whitelisted**, **1 = not whitelisted**, **2 = input/config/allowlist error**. Manual bans are accepted only on exit 1 and only for single addresses; allowlist entries still support CIDRs. `intel-ignore`, `unknown-ignore`, `intelContains`, and the ignore caches are retired, so no per-request engine lookup remains on a ban path. The reporter still stops without sending if the allowlist cannot be read.

## Threat intel

`sync-intel` downloads a public blocklist, keeps IPv4 entries, and writes `intel.txt` atomically **only if** the count is within `[min_entries, max_entries]` (default 90k–250k). Any download/parse failure logs and returns 0, keeping the previous list. The sync command runs as the unprivileged `abuseguard` user; `caddy-abuseguard-sync.service` is a root oneshot that runs it and then invokes the applier, so the timer, manual sync, allowlist changes, install/update, and boot all reach kernel policy. Enforcement follows the feed: a newly listed source is dropped after the next successful apply, and a delisted source stops being dropped without waiting out a fixed ban. A missing `intel.txt` yields an empty set only when no snapshot or set exists yet; with an existing policy, a failure preserves the last good kernel and snapshot. The panel distinguishes feed entries from timed behaviour-ban counts instead of dumping the set.

## Reporting

`enqueue` writes only when reporting is enabled, a key is present, the IP is public, and the profile is one of the two closed mappings below. `report send-auto` validates those conditions again for old queued data. Categories and comments are generated by the engine, never accepted from the queue or configuration.

| Profile | Evidence source | AbuseIPDB categories | Public comment fields |
| --- | --- | --- | --- |
| `web-probe` | five tagged sensitive-path requests within the web probe jail window | `21` | standardized behavior, count, window, HTTP protocol |
| `ssh-bruteforce` | a ban event from the enabled fail2ban `sshd` jail | `18,22` | standardized behavior, count, window |

Request-rate bans, threat-intel hits, and manual bans never enqueue reports. One short filesystem lock atomically rotates `queue.jsonl` into a processing batch; new `enqueue` calls then write a fresh queue while the batch is sent. A separate reporter lock prevents two flushers from processing the same batch. The reporter strictly loads the whitelist and its dedupe/daily state before sending, skips whitelisted IPs, and honors `daily_report_cap`. After each confirmed 2xx response, one atomic checkpoint records the remaining batch, dedupe state, and daily usage; an interrupted run replays that checkpoint before sending again, so a confirmed report is not repeated. AbuseIPDB's duplicate window is per IP rather than per category: a later queued event for the same IP is retained and retried after `dedupe_window` instead of being discarded. Network failures and responses that end before an HTTP status is known remain queued because the remote result is uncertain. 401/403, 429, 5xx, and unexpected statuses likewise keep the unprocessed batch and return failure. Record-specific 400/422 responses and malformed queue lines are logged and discarded so later valid records can proceed; the run still returns failure so systemd exposes the problem.

Report deduplication records the time of each confirmed successful response,
and checks the current time for each subsequent queued item. Daily accounting
also rolls over at UTC midnight during a long-running batch.

## Privacy

Both backends emit the same minimal JSON. Caddy's format filter deletes headers, TLS, host, remote_ip/port, method, uri and resp_headers; Nginx uses an explicit `log_format` containing only `ts`, `client_ip`, `proto`, and the two AbuseGuard tags. Neither logs the URI, query, Host, headers, body, or forwarded identity. The probe detector turns only a path match into the generic `web-probe` tag, so the URI cannot reach the reporter. The SSH action likewise passes no raw auth-log match or username. Reports carry only the IP, fixed categories, timestamp, and an objective comment; comments never name AbuseGuard or include hostnames, paths, query strings, headers, bodies, user agents, usernames, or raw logs.

## Trust boundary

Bans/reports target the reverse proxy's `client_ip`, so the proxy must trust the edge correctly. Caddy uses `trusted_proxies` + `trusted_proxies_strict`; the installer pre-fills the current Cloudflare ranges plus loopback. Nginx trusts `CF-Connecting-IP` only when the connection peer is inside a validated official Cloudflare IPv4/IPv6 range (`set_real_ip_from` plus `real_ip_recursive off`); a spoofed header from any other source is ignored and the real peer address is logged. Both backends reuse the same bundled fallback snapshot (`assets/caddy/cloudflare-ips.fallback`) when the live range fetch fails, so trust never collapses to loopback-only or becomes arbitrary. Get this wrong and fail2ban acts on the proxy IP instead of the visitor.

Native intel enforcement matches the packet source address, not the proxy's `client_ip`. Behind a CDN or own proxy those differ: proxied visitor traffic arrives from the proxy edge, so feed blocking cannot act on it, and a behavioural ban decided from `client_ip` cannot stop it at the origin either. Native enforcement therefore protects direct-origin traffic only; it is not a defence against unknown-IP or distributed CC.

## Users & permissions

- `caddy` runs Caddy and owns its log dir; in Nginx mode the distro `nginx` user (`www-data`) runs workers, and the protected log is `0640 www-data:adm` when those accounts exist.
- `abuseguard` runs the engine (report / sync / enqueue) with no shell and no firewall rights; root runs only `policy-apply`.
- fail2ban (root) owns behavioural nftables bans; only the engine's root-only `policy-apply` subcommand replaces the intel table and boot snapshot. Ordinary engine commands never touch the firewall.
- The config dir is `root:abuseguard 0750`; secrets are `0640`, except the Nginx DNS-01 credential, which is `root:root 0600`.
- The selected backend is recorded in root-owned `/etc/caddy-abuseguard/web-server`; it is data, never executed, and unprivileged state cannot alter it.
- Caddy, both engine timers, and the root policy subcommand run under hardened systemd units (`NoNewPrivileges`, `ProtectSystem=strict` with explicit `ReadWritePaths`, restricted address families/capabilities, `SystemCallFilter=@system-service`). Nginx mode uses the distro-provided `nginx.service` without replacing it; the root-owned runtime helper and deploy hook are ordinary files sourced/executed by the installer, panel, and Certbot.

## Supply chain

Caddy-mode prebuilt binaries (engine + cloudflare-enabled Caddy) ship from the repo's GitHub release and are fetched from GitHub directly; there is no built-in mirror or proxy chain. A user behind a blocked network sets the standard `https_proxy`/`HTTPS_PROXY` environment variables, which curl honours natively, and that proxy is then its own trust anchor. `install.sh` verifies each downloaded binary against the release `SHA256SUMS.txt`. Verification is mandatory: if the sums cannot be obtained, or a checksum is missing or mismatched, the install aborts rather than proceeding unverified. Each download is staged beside its destination; checksum, executable mode, and a `version` startup check must pass before an atomic replacement, so a failed update keeps the installed binary. The sums are fetched lazily, only when a binary is actually downloaded.

Default installs and panel updates resolve the latest published release once, then bootstrap from that tag and fetch its assets and checksums using tag-specific URLs; the panel's update and uninstall fetch their own scripts from that tag too, so the running script and everything it installs belong to one published release. The staged engine must report the expected version before replacing the installed binary. Explicit local source/preset-binary installs keep using the local checkout.

An engine is built only for a version tag and remains immutable under that release. Scheduled/manual refreshes download those existing engine assets, rebuild only Caddy against upstream, and regenerate the combined checksums plus metadata while preserving engine provenance. Nginx mode consumes no release binaries beyond the same engine: it installs distro `nginx`, `certbot`, and `python3-certbot-dns-cloudflare`, records whether each package pre-existed, and never runs a broad autoremove or removes shared software on purge.

## Non-goals

- No web UI, no daemon, no database.
- No backend switching or migration after first install; uninstall and reinstall instead.
- No HTTP-01/standalone/webroot issuance or public port-80 bootstrap site in Nginx mode; DNS-01 only.
- No HTTP/3/QUIC listener in either mode.
- No IPv6 threat intel (the list is IPv4); IPv6 clients can still be rate/probe banned.
- No authentication for your sites — that is your application's job.
- No blocking of proxied/CDN visitor traffic by source: kernel enforcement only sees the packet source reaching the origin, so it cannot act on visitors hidden behind an edge proxy.

### 面板的 Rust 子命令

默认 Rust TUI 和经典菜单共用同一套操作。Shell 负责系统命令、原生校验和回滚。
Rust 负责状态采集、名单处理与候选配置生成，不新增守护进程、二进制或权限。

- `status --json` 输出 schema version 2 的只读快照。不可用的计数和状态为
  JSON `null`。TUI 每次刷新只查一次 RustSentinel，封禁 IP 明细只留在交互面板。
- `firewall-ports` 与 `firewall-render` 负责受管端口规则的解析和生成。
  `allowlist-edit` 生成白名单候选内容，由面板完整校验、原子替换并应用。
- Caddy 迁移和 Nginx 旧站点映射使用已校验的暂存引擎。安装后由
  `caddy-render` 和 `nginx-render` 生成新站点配置。
- 安装和发版都检查引擎是否能运行并报告预期版本。Caddy-only 刷新不替换已
  发布的引擎；Go 历史发布包仍保留原始来源信息。

### 系统管理迁移边界

- 旧 Caddy 站点迁移先由 Rust 解析并生成候选树，安装器仍用 Caddy
  校验完整配置，保留现有的验证、切换和回滚顺序。
- 面板的 Caddy 站点文件事务由 Rust 负责，服务状态的确认和重载仍走
  原生 Caddy/systemd 流程。文件事务成功不等于服务已经加载成功。
- 卸载只以可验证的安装清单判定所有权。无法证明归属时保留代理、证书、
  账号和共享依赖，不用当前机器状态反推哪些文件曾由安装器创建。
- SSH 的解析和候选配置由 Rust 处理；仍以原生 `sshd` 校验、实际监听
  检查和现有防锁定流程为准。不把「候选配置有效」当成「新 SSH 会话
  已验证」。修改口令、软件包事务和真实服务切换不在本阶段。
