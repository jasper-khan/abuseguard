#!/usr/bin/env bash
# AbuseGuard installer for Debian/Ubuntu (amd64/arm64).
#
# Installs the selected reverse proxy (Caddy, or distro Nginx + Certbot DNS),
# RustSentinel (Web + SSH brute-force bans in nftables), a threat-intel sync,
# and the `ag` control panel.
#
# Usage:
#   sudo ./install.sh                        # Caddy (default), prebuilt engine
#   sudo ./install.sh --proxy=nginx          # distro Nginx + Certbot DNS-01
#   sudo ./install.sh --from-source          # build the Rust engine here (needs `cargo`)
#   sudo ./install.sh --proxy=nginx --from-source
#   sudo ABUSEGUARD_ENGINE_BIN=/path/engine ./install.sh
#   sudo ABUSEGUARD_RUSTSENTINEL_BIN=/path/rustsentinel ./install.sh
#   sudo ABUSEGUARD_RUSTSENTINEL_ARCHIVE=/path/rustsentinel.tar.gz ./install.sh
#
# The reverse proxy is chosen once on the first install and recorded in
# /etc/caddy-abuseguard/web-server. Later runs must not switch it.
#
set -euo pipefail

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ABUSEGUARD_REPO="${ABUSEGUARD_REPO:-jasper-khan/abuseguard}"
RUSTSENTINEL_REPO="${ABUSEGUARD_RUSTSENTINEL_REPO:-jasper-khan/RustSentinel}"

# All downloads come straight from GitHub; there is no built-in mirror or
# proxy chain. A user behind a blocked network sets the standard
# https_proxy/HTTPS_PROXY environment variables (curl honours them natively),
# and that proxy is then its own trust anchor.
# curl opts: give up on a dead host fast, abort if the transfer stalls under
# 100 KB/s for 10s (catches a stalled link), hard-cap at 120s for small files.
AG_CURL="curl -fsL --connect-timeout 10 --speed-limit 102400 --speed-time 10 --max-time 120"
# For large binaries (engine ~6MB, Caddy ~40MB): same stall detection, but NO
# total-time cap — a healthy but slow link (~300KB/s) must not be killed
# mid-download, which would fail the install outright.
AG_CURL_BIG="curl -fsL --connect-timeout 10 --speed-limit 102400 --speed-time 10"
# For the tiny SHA256SUMS.txt: no stall detection (a few hundred bytes never
# sustains 100KB/s anyway), a short hard cap, and retries. Verification is
# mandatory, so this fetch is made as robust as possible instead of optional.
AG_CURL_SUMS="curl -fsL --connect-timeout 10 --max-time 60 --retry 3 --retry-delay 1"

# gh_fetch URL OUTFILE [CURL_CMD] -- download a URL to OUTFILE, direct only.
# The failure is returned to the caller, which aborts with a clear error.
gh_fetch() {
	local curl_cmd="${3:-$AG_CURL}"
	$curl_cmd -o "$2" "$1"
}

# Test hook: scripts/test-proxy-selection.sh sources this file with a private
# config root. Production always uses /etc/caddy-abuseguard.
CONF_DIR="${ABUSEGUARD_CONF_DIR:-/etc/caddy-abuseguard}"
STATE_DIR=/var/lib/caddy-abuseguard
LOG_DIR=/var/log/caddy
LIBEXEC_DIR=/usr/local/libexec
ENGINE_BIN="$LIBEXEC_DIR/caddy-abuseguard"
POLICY_UNIT_DIR=/etc/systemd/system
PANEL_BIN=/usr/local/bin/ag
RS_BIN="${RS_BIN:-/usr/local/sbin/rustsentinel}"
RS_UNIT="${RS_UNIT:-/etc/systemd/system/rustsentinel.service}"
RS_DROPIN_DIR="${RS_DROPIN_DIR:-/etc/systemd/system/rustsentinel.service.d}"
RS_DROPIN="$RS_DROPIN_DIR/10-abuseguard.conf"
RS_ETC="${RS_ETC:-/etc/rustsentinel}"
RS_CONFIG="$RS_ETC/config.toml"
RS_SOCKET="${RS_SOCKET:-/run/rustsentinel/control.sock}"
CADDY_BIN=/usr/local/bin/caddy
CADDY_SERVICE=/etc/systemd/system/caddy.service
CADDY_ETC=/etc/caddy
CADDY_ENV="$CADDY_ETC/.env"
CADDYFILE="$CADDY_ETC/Caddyfile"
SNIPPET="$CADDY_ETC/abuseguard.caddy"
SITES_DIR="$CADDY_ETC/sites"

# First-install proxy choice: root-owned immutable mode record.
MODE_FILE="$CONF_DIR/web-server"
NGINX_RUNTIME_PATH="$LIBEXEC_DIR/abuseguard-nginx.sh"
NGINX_DEPLOY_HOOK="$LIBEXEC_DIR/abuseguard-nginx-deploy"
NGINX_HTTP_CONF=/etc/nginx/conf.d/abuseguard.conf
NGINX_SELFTEST_CONF=/etc/nginx/conf.d/zz-abuseguard-selftest.conf
NGINX_CF_TRUST_INCLUDE=/etc/nginx/snippets/abuseguard-cloudflare.conf
NGINX_SITES_AVAILABLE=/etc/nginx/sites-available
NGINX_SITES_ENABLED=/etc/nginx/sites-enabled
NGINX_LOG_DIR=/var/log/nginx
NGINX_ACCESS_LOG="$NGINX_LOG_DIR/abuseguard-access.json"
NGINX_LOGROTATE=/etc/logrotate.d/abuseguard-nginx
NGINX_LETSENCRYPT_DIR=/etc/letsencrypt
AG_NGINX_CF_CREDENTIALS="$CONF_DIR/cloudflare.ini"
# Root-trusted package ownership (CONF_DIR is root-owned, not abuseguard-writable).
PACKAGE_RECORD="$CONF_DIR/package-ownership"
POLICY_RC=/usr/sbin/policy-rc.d
POLICY_RC_SAVED=/usr/sbin/policy-rc.d.abuseguard-saved

FROM_SOURCE=0
REQUESTED_PROXY=""
PROXY_MODE=""
PROXY_MODE_ORIGIN=""
RECORDED_MODE=""
FRESH_PROXY=""
PROXY_UPGRADE_FROM_NONE=0
FRESH_PROXY_INSTALL=0
PROXY_UPGRADE_ROLLBACK_DIR=""
PROXY_UPGRADE_COMMITTED=0
POLICY_RC_ACTIVE=0

log()  { printf '\033[1;32m[abuseguard]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[abuseguard]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[abuseguard]\033[0m %s\n' "$*" >&2; exit 1; }

usage() {
	cat <<'EOF'
用法：sudo ./install.sh [--from-source] [--proxy=caddy|nginx|none]

  --proxy=caddy   使用 Caddy（首次安装默认，或在无反代模式下单向补装）
  --proxy=nginx   使用发行版 Nginx + Certbot Cloudflare DNS（首次安装或单向补装）
  --proxy=none    不安装反向代理（保留 SSH、防火墙、威胁情报与 ag 面板，日后可补装）
  --from-source   本地编译 Rust 引擎（可与 --proxy 以任意顺序组合）
EOF
}

die_usage() { printf '\033[1;31m[abuseguard]\033[0m %s\n' "$*" >&2; exit 2; }

set_requested_proxy() {
	local value="$1"
	case "$value" in
		caddy|nginx|none) : ;;
		*) die_usage "无效的 --proxy 值：'$value'（仅支持 caddy、nginx 或 none）。" ;;
	esac
	if [ -n "$REQUESTED_PROXY" ] && [ "$REQUESTED_PROXY" != "$value" ]; then
		die_usage "冲突的 --proxy 参数：$REQUESTED_PROXY / $value。"
	fi
	REQUESTED_PROXY="$value"
}

parse_install_args() {
	while [ "$#" -gt 0 ]; do
		case "$1" in
			--from-source) FROM_SOURCE=1 ;;
			--proxy=*) set_requested_proxy "${1#--proxy=}" ;;
			--proxy)
				[ "$#" -ge 2 ] || die_usage "--proxy 需要 caddy、nginx 或 none。"
				set_requested_proxy "$2"
				shift ;;
			-h|--help) usage; exit 0 ;;
			--) shift; [ "$#" -eq 0 ] || die_usage "未知参数：$1" ;;
			*) die_usage "未知参数：$1" ;;
		esac
		shift
	done
}

proxy_mode_valid() {
	case "${1:-}" in caddy|nginx|none) return 0 ;; esac
	return 1
}

# Reads the immutable mode record. Never sources it; a tampered/corrupt record
# aborts before any host change. Missing record returns 1 for the caller.
# The mode is returned through RECORDED_MODE so die() runs in the caller's
# shell instead of a command-substitution subshell.
read_recorded_mode() {
	local mode bits
	[ -e "$MODE_FILE" ] || [ -L "$MODE_FILE" ] || return 1
	[ -f "$MODE_FILE" ] && [ ! -L "$MODE_FILE" ] \
		|| die "代理模式记录 $MODE_FILE 不是普通文件；安装已中止，未改动系统。"
	mode="$(cat -- "$MODE_FILE" 2>/dev/null)" \
		|| die "无法读取代理模式记录 $MODE_FILE；安装已中止，未改动系统。"
	proxy_mode_valid "$mode" \
		|| die "代理模式记录 $MODE_FILE 内容无效（只允许 caddy、nginx 或 none）；安装已中止，未改动系统。"
	if [ "$(id -u)" = 0 ]; then
		[ "$(stat -c %u -- "$MODE_FILE" 2>/dev/null)" = 0 ] \
			|| die "代理模式记录 $MODE_FILE 不是 root 所有；安装已中止，未改动系统。"
		bits="$(stat -c %a -- "$MODE_FILE" 2>/dev/null)" || bits=""
		# Reject group/other write (mask 022), not just a writable last digit.
		if [ -n "$bits" ] && [ "$((0$bits & 022))" -ne 0 ]; then
			die "代理模式记录 $MODE_FILE 可被非 root 修改；安装已中止，未改动系统。"
		fi
	fi
	RECORDED_MODE="$mode"
}

# Marker missing: 0.6+ installs always carry a mode record, so its absence on
# an existing install is a pre-0.6 machine or broken state — abort, never guess.
has_nginx_abuse_artifacts() {
	local f
	if [ -e "$NGINX_HTTP_CONF" ] || [ -e "$NGINX_RUNTIME_PATH" ] || [ -e "$NGINX_DEPLOY_HOOK" ] \
		|| [ -e "$AG_NGINX_CF_CREDENTIALS" ] || [ -e "$NGINX_SELFTEST_CONF" ] \
		|| [ -e "$NGINX_CF_TRUST_INCLUDE" ]; then
		return 0
	fi
	for f in "$NGINX_SITES_AVAILABLE"/abuseguard-*.conf "$NGINX_SITES_ENABLED"/abuseguard-*.conf; do
		[ -e "$f" ] || [ -L "$f" ] || continue
		return 0
	done
	return 1
}

has_caddy_abuse_artifacts() {
	[ -e "$SNIPPET" ] || [ -e "$CADDY_SERVICE" ] \
		|| [ -e "$CADDY_ETC/Caddyfile.pre-abuseguard" ]
}

choose_fresh_proxy() {
	local choice
	if [ -n "$REQUESTED_PROXY" ]; then
		FRESH_PROXY="$REQUESTED_PROXY"
		return 0
	fi
	if [ -n "${ABUSEGUARD_NONINTERACTIVE:-}" ] || ! { exec 3</dev/tty; } 2>/dev/null; then
		FRESH_PROXY=caddy
		return 0
	fi
	printf '  选择反向代理：[1] Caddy（默认，内置 Cloudflare DNS） [2] Nginx（发行版包 + Certbot） [3] 不安装反代（仅 SSH/防火墙/情报）: ' >&2
	IFS= read -r choice <&3 || choice=""
	exec 3<&-
	case "$choice" in
		''|1|caddy|Caddy|CADDY) FRESH_PROXY=caddy ;;
		2|nginx|Nginx|NGINX) FRESH_PROXY=nginx ;;
		3|none|None|NONE) FRESH_PROXY=none ;;
		*) die_usage "无效的代理选择：'$choice'（请选择 1、2 或 3）。" ;;
	esac
}

# Must run before apt or any host mutation.
resolve_proxy_mode() {
	PROXY_UPGRADE_FROM_NONE=0
	if read_recorded_mode; then
		if [ "$RECORDED_MODE" = none ] && [ -n "$REQUESTED_PROXY" ] && [ "$REQUESTED_PROXY" != none ]; then
			PROXY_MODE="$REQUESTED_PROXY"
			PROXY_MODE_ORIGIN=upgrade_from_none
			PROXY_UPGRADE_FROM_NONE=1
			return 0
		fi
		PROXY_MODE="$RECORDED_MODE"
		PROXY_MODE_ORIGIN=recorded
		if [ -n "$REQUESTED_PROXY" ] && [ "$REQUESTED_PROXY" != "$RECORDED_MODE" ]; then
			die "此安装已固定使用 $RECORDED_MODE，不能用 --proxy=$REQUESTED_PROXY 切换反向代理。安装未改动系统。"
		fi
		return 0
	fi

	if [ "$UPDATE_MODE" = 1 ]; then
		die "检测到既有安装缺少后端记录 $MODE_FILE（0.6 之前的安装或状态异常）。请先升级到 0.6.2 再升级本版本，或核对后卸载重装。安装未改动系统。"
	fi

	choose_fresh_proxy
	if [ "$FRESH_PROXY" = caddy ] && has_nginx_abuse_artifacts; then
		die "检测到现有 AbuseGuard Nginx 文件但缺少模式记录；不能静默改用 Caddy。请手动核对，或以 --proxy=nginx 重试。安装未改动系统。"
	fi
	if [ "$FRESH_PROXY" = nginx ] && has_caddy_abuse_artifacts; then
		die "检测到现有 AbuseGuard Caddy 文件但缺少模式记录；不能静默改用 Nginx。请手动核对，或以 --proxy=caddy 重试。安装未改动系统。"
	fi
	PROXY_MODE="$FRESH_PROXY"
	PROXY_MODE_ORIGIN=fresh
}

pkg_installed() {
	command -v dpkg-query >/dev/null 2>&1 || return 1
	[ "$(dpkg-query -W -f='${Status}' "$1" 2>/dev/null)" = "install ok installed" ]
}

# 0 = installed, 1 = not installed, unknown = cannot tell.
pkg_state() {
	if ! command -v dpkg-query >/dev/null 2>&1; then
		printf 'unknown'
		return 0
	fi
	if pkg_installed "$1"; then
		printf '0'
	else
		printf '1'
	fi
}

# 1 = existed before this install (keep it), 0 = absent before (ours to remove).
pkg_preexisting() {
	case "$(pkg_state "$1")" in
		0) printf '1' ;;
		1) printf '0' ;;
		*) printf 'unknown' ;;
	esac
}

# Old certbot-dns-cloudflare releases only understand the Global API Key
# (email + key); `dns_cloudflare_api_token` is the only credential this
# installer writes. Importing the module proves nothing, so probe the
# installed package for the token key and refuse an unsupported plugin here
# instead of failing at issuance or silently falling back to a Global API Key.
certbot_cf_supports_api_token() {
	python3 - <<'PY' >/dev/null 2>&1
import pathlib
import sys

try:
    import certbot_dns_cloudflare as package
except Exception:
    sys.exit(1)
root = pathlib.Path(package.__file__).resolve().parent
for path in root.rglob("*.py"):
    try:
        if "dns_cloudflare_api_token" in path.read_text(encoding="utf-8", errors="ignore"):
            sys.exit(0)
    except OSError:
        continue
sys.exit(1)
PY
}

proxy_backend_present() {
	local mode="$1" unit=""
	case "$mode" in
		caddy)
			pkg_installed caddy && return 0
			command -v caddy >/dev/null 2>&1 && return 0
			[ -x /usr/local/bin/caddy ] && return 0
			unit=caddy.service ;;
		nginx)
			pkg_installed nginx && return 0
			pkg_installed nginx-core && return 0
			pkg_installed nginx-common && return 0
			command -v nginx >/dev/null 2>&1 && return 0
			[ -x /usr/sbin/nginx ] && return 0
			unit=nginx.service ;;
		*) return 1 ;;
	esac
	[ -e "/etc/systemd/system/$unit" ] || [ -e "/lib/systemd/system/$unit" ] \
		|| [ -e "/usr/lib/systemd/system/$unit" ]
}

# No co-installed reverse proxies: even an inactive opposite backend refuses.
preflight_exclusive_proxy() {
	local opposite
	[ "$PROXY_MODE" != none ] || return 0
	if [ "$PROXY_MODE" = caddy ]; then opposite=nginx; else opposite=caddy; fi
	if proxy_backend_present "$opposite"; then
		die "检测到已安装的 $opposite（二进制/软件包/服务，即使未运行）。AbuseGuard 只使用一种反向代理；请先手动移除 $opposite 后重试。安装未改动系统。"
	fi
}

# Adding a proxy to a none-mode host refuses before mutating packages/configs
# if another process already binds TCP :443.
preflight_proxy_port_443() {
	[ "${PROXY_UPGRADE_FROM_NONE:-0}" = 1 ] || return 0
	command -v ss >/dev/null 2>&1 || return 0
	local listeners line holder=""
	listeners="$(ss -H -ltnp 'sport = :443' 2>/dev/null || true)"
	[ -n "$listeners" ] || return 0
	while IFS= read -r line; do
		[ -n "$line" ] || continue
		case "$line" in
			*"\"$PROXY_MODE\""*) continue ;;
		esac
		holder="$line"
		break
	done <<< "$listeners"
	[ -z "$holder" ] || die "检测到 TCP 443 端口已被其他程序占用（$holder）。请先释放 443/tcp 后再安装 $PROXY_MODE；安装未改动系统。"
}

write_mode_record() {
	local tmp force="${1:-0}"
	proxy_mode_valid "$PROXY_MODE" || die "内部错误：代理模式 '$PROXY_MODE' 无效；安装未完成。"
	[ "$force" = 1 ] || [ ! -e "$MODE_FILE" ] || return 0
	install -d -m 0750 "$CONF_DIR" || die "无法创建 $CONF_DIR。"
	tmp="$(mktemp "$CONF_DIR/.web-server.XXXXXX")" || die "无法创建代理模式记录。"
	printf '%s\n' "$PROXY_MODE" > "$tmp" || { rm -f -- "$tmp"; die "无法写入代理模式记录。"; }
	chown root:root "$tmp" || { rm -f -- "$tmp"; die "无法设置代理模式记录所有者。"; }
	chmod 0644 "$tmp" || { rm -f -- "$tmp"; die "无法设置代理模式记录权限。"; }
	mv -f -- "$tmp" "$MODE_FILE" || { rm -f -- "$tmp"; die "无法保存代理模式记录。"; }
	if [ "$PROXY_MODE" = none ]; then
		log "已记录反向代理模式：none（$MODE_FILE，后续可单向补装 caddy 或 nginx）"
	else
		log "已记录反向代理：$PROXY_MODE（$MODE_FILE，之后不可切换）"
	fi
}

record_package_ownership() {
	local tmp
	[ -f "$PACKAGE_RECORD" ] && return 0
	install -d -m 0750 "$CONF_DIR" || die "无法创建 $CONF_DIR。"
	tmp="$(mktemp "$CONF_DIR/.package-ownership.XXXXXX")" || die "无法创建软件包归属记录。"
	{
		printf 'version=1\n'
		printf 'nginx_preexisting=%s\n' "${PRE_NGINX_PKG:-unknown}"
		printf 'nginx_any_preexisting=%s\n' "${PRE_NGINX_ANY:-unknown}"
		printf 'nginx_core_preexisting=%s\n' "${PRE_NGINX_CORE_PKG:-unknown}"
		printf 'nginx_common_preexisting=%s\n' "${PRE_NGINX_COMMON_PKG:-unknown}"
		printf 'certbot_preexisting=%s\n' "${PRE_CERTBOT_PKG:-unknown}"
		printf 'certbot_dns_cloudflare_preexisting=%s\n' "${PRE_CERTBOT_CF_PKG:-unknown}"
	} > "$tmp" || { rm -f -- "$tmp"; die "无法写入软件包归属记录。"; }
	chown root:root "$tmp" || { rm -f -- "$tmp"; die "无法设置软件包归属记录所有者。"; }
	chmod 0640 "$tmp" || { rm -f -- "$tmp"; die "无法设置软件包归属记录权限。"; }
	mv -f -- "$tmp" "$PACKAGE_RECORD" || { rm -f -- "$tmp"; die "无法保存软件包归属记录。"; }
}

# Debian/Ubuntu package postinst starts nginx unless policy-rc.d says no. Block
# only nginx, chain any pre-existing policy, and restore it immediately after
# apt (and again from the EXIT trap if apt fails).
restore_proxy_autostart() {
	if [ "$POLICY_RC_ACTIVE" != 1 ] && [ ! -e "$POLICY_RC_SAVED" ]; then
		return 0
	fi
	if [ -e "$POLICY_RC_SAVED" ]; then
		mv -f -- "$POLICY_RC_SAVED" "$POLICY_RC" || warn "警告：无法恢复原有 $POLICY_RC。"
	else
		rm -f -- "$POLICY_RC" || warn "警告：无法移除临时 $POLICY_RC。"
	fi
	POLICY_RC_ACTIVE=0
}

inhibit_proxy_autostart() {
	if [ -e "$POLICY_RC_SAVED" ]; then
		mv -f -- "$POLICY_RC_SAVED" "$POLICY_RC"
	elif [ -f "$POLICY_RC" ] && grep -q 'AbuseGuard temporary policy' "$POLICY_RC" 2>/dev/null; then
		# A previous run died before restoring; drop our own stale wrapper.
		rm -f -- "$POLICY_RC"
	fi
	if [ -e "$POLICY_RC" ]; then
		mv -f -- "$POLICY_RC" "$POLICY_RC_SAVED" \
			|| die "无法暂存现有 $POLICY_RC；安装未改动系统。"
	fi
	# Mark active before writing, so a partial write is still restored by the
	# EXIT trap.
	POLICY_RC_ACTIVE=1
	if [ -e "$POLICY_RC_SAVED" ]; then
		cat > "$POLICY_RC" <<EOF || die "无法写入临时 $POLICY_RC。"
#!/bin/sh
# AbuseGuard temporary policy: block package-started nginx only.
if [ "\$1" = nginx ] || [ "\$1" = nginx.service ]; then exit 101; fi
exec $POLICY_RC_SAVED "\$@"
EOF
	else
		cat > "$POLICY_RC" <<'EOF' || die "无法写入临时 $POLICY_RC。"
#!/bin/sh
# AbuseGuard temporary policy: block package-started nginx only.
if [ "$1" = nginx ] || [ "$1" = nginx.service ]; then exit 101; fi
exit 0
EOF
	fi
	chmod 0755 "$POLICY_RC" || die "无法设置临时 $POLICY_RC 权限。"
}

# Resolve once before changing the host; bootstrap and assets share this tag.
# The redirect avoids requiring jq before dependencies have been installed.
latest_release_tag() {
	local url tag
	url="$(curl -fsSL --connect-timeout 10 --max-time 30 -o /dev/null -w '%{url_effective}' \
		"https://github.com/$ABUSEGUARD_REPO/releases/latest")" || return 1
	case "$url" in *"https://github.com/$ABUSEGUARD_REPO/releases/tag/"*) ;; *) return 1 ;; esac
	tag="${url##*/}"
	[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || return 1
	printf '%s' "$tag"
}

latest_rustsentinel_version() {
	local url tag
	url="$(curl -fsSL --connect-timeout 10 --max-time 30 -o /dev/null -w '%{url_effective}' \
		"https://github.com/$RUSTSENTINEL_REPO/releases/latest")" || return 1
	case "$url" in *"https://github.com/$RUSTSENTINEL_REPO/releases/tag/"*) ;; *) return 1 ;; esac
	tag="${url##*/}"
	[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || return 1
	printf '%s' "${tag#v}"
}

detect_ssh_source() {
	if systemctl is-active --quiet ssh.socket 2>/dev/null; then
		printf 'file:/var/log/auth.log'
	elif systemctl list-unit-files ssh.service --no-legend 2>/dev/null | grep -q .; then
		printf 'journal:ssh.service'
	elif systemctl list-unit-files sshd.service --no-legend 2>/dev/null | grep -q .; then
		printf 'journal:sshd.service'
	else
		printf 'file:/var/log/auth.log'
	fi
}

# --- RustSentinel staging, cutover & upgrade safety --------------------------
ENGINE_SWAPPED=0
ENGINE_BACKUP=""
PANEL_WORKDIR=""
PANEL_SWAPPED=0
UNIT_ROLLBACK_DIR=""
INSTALL_COMPLETE=0
STAGED_BIN=""
STAGED_RELEASE_BIN=""
RS_NEEDS_INSTALL=0
RS_STAGE_DIR=""
RS_STAGED_BIN=""
RS_STAGED_UNIT=""
RS_ROLLBACK_DIR=""
RS_TOUCHED=0
RS_PRE_ACTIVE=0
RS_PRE_ENABLED=0
RS_HAD_BIN=0
RS_HAD_UNIT=0
RS_HAD_DROPIN=0
RS_HAD_CONFIG=0

rs_target_triple() {
	case "$ARCH" in
		amd64) printf 'x86_64-unknown-linux-musl' ;;
		arm64) printf 'aarch64-unknown-linux-musl' ;;
		*) die "不支持的架构：$ARCH" ;;
	esac
}

cleanup_rustsentinel_stage() {
	local dir="${RS_STAGE_DIR:-}"
	RS_STAGE_DIR=""
	RS_STAGED_BIN=""
	RS_STAGED_UNIT=""
	[ -n "$dir" ] && [ -d "$dir" ] && [ ! -L "$dir" ] || return 0
	cleanup_temp_tree "$dir" || true
}

stage_rustsentinel() {
	local ver="" target="" name="" base_url="" archive="" sums="" expected="" actual="" pkg=""
	RS_NEEDS_INSTALL=0
	RS_STAGED_BIN=""
	RS_STAGED_UNIT=""

	if [ -n "${ABUSEGUARD_RUSTSENTINEL_BIN:-}" ]; then
		[ -f "$ABUSEGUARD_RUSTSENTINEL_BIN" ] \
			|| die "找不到 ABUSEGUARD_RUSTSENTINEL_BIN 指定的文件 '$ABUSEGUARD_RUSTSENTINEL_BIN'。"
		RS_STAGE_DIR="$(mktemp -d)" || die "无法创建 RustSentinel 暂存目录。"
		install -m 0755 "$ABUSEGUARD_RUSTSENTINEL_BIN" "$RS_STAGE_DIR/rustsentinel" \
			|| die "无法暂存 ABUSEGUARD_RUSTSENTINEL_BIN。"
		"$RS_STAGE_DIR/rustsentinel" --version >/dev/null 2>&1 \
			|| die "ABUSEGUARD_RUSTSENTINEL_BIN 无法正常执行。"
		RS_STAGED_BIN="$RS_STAGE_DIR/rustsentinel"
		if [ -n "${ABUSEGUARD_RUSTSENTINEL_UNIT:-}" ] && [ -f "$ABUSEGUARD_RUSTSENTINEL_UNIT" ]; then
			install -m 0644 "$ABUSEGUARD_RUSTSENTINEL_UNIT" "$RS_STAGE_DIR/rustsentinel.service"
			RS_STAGED_UNIT="$RS_STAGE_DIR/rustsentinel.service"
		fi
		RS_NEEDS_INSTALL=1
		log "已暂存本地 RustSentinel：$("$RS_STAGED_BIN" --version)"
		return 0
	fi

	target="$(rs_target_triple)"
	if [ -n "${ABUSEGUARD_RUSTSENTINEL_ARCHIVE:-}" ]; then
		[ -f "$ABUSEGUARD_RUSTSENTINEL_ARCHIVE" ] \
			|| die "找不到 ABUSEGUARD_RUSTSENTINEL_ARCHIVE 指定的文件 '$ABUSEGUARD_RUSTSENTINEL_ARCHIVE'。"
		RS_STAGE_DIR="$(mktemp -d)" || die "无法创建 RustSentinel 暂存目录。"
		archive="$RS_STAGE_DIR/$(basename "$ABUSEGUARD_RUSTSENTINEL_ARCHIVE")"
		cp -- "$ABUSEGUARD_RUSTSENTINEL_ARCHIVE" "$archive" || die "无法暂存 RustSentinel 压缩包。"
		if [ -f "$ABUSEGUARD_RUSTSENTINEL_ARCHIVE.sha256" ]; then
			read -r expected _ < "$ABUSEGUARD_RUSTSENTINEL_ARCHIVE.sha256" || true
		elif [ -f "$(dirname "$ABUSEGUARD_RUSTSENTINEL_ARCHIVE")/SHA256SUMS" ]; then
			expected="$(awk -v f="$(basename "$archive")" '$2 == f { print $1; exit }' "$(dirname "$ABUSEGUARD_RUSTSENTINEL_ARCHIVE")/SHA256SUMS")"
		else
			die "找不到 RustSentinel 校验文件（.sha256 或 SHA256SUMS）。"
		fi
		[[ "$expected" =~ ^[[:xdigit:]]{64}$ ]] || die "RustSentinel 校验值格式无效。"
		actual="$(sha256sum "$archive" | awk '{ print $1 }')"
		[ "$expected" = "$actual" ] || die "RustSentinel 本地包校验失败（期望 $expected，实际 ${actual:-空}）。"
		name="$(tar -tzf "$archive" | head -n 1 | cut -d/ -f1)"
	else
		if [ -n "${ABUSEGUARD_RUSTSENTINEL_VERSION:-}" ]; then
			ver="$ABUSEGUARD_RUSTSENTINEL_VERSION"
			[[ "$ver" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "无效的 ABUSEGUARD_RUSTSENTINEL_VERSION：'$ver'。"
		else
			ver="$(latest_rustsentinel_version)" || die "无法确定 RustSentinel 最新版本；请检查网络后重试。"
		fi
		if [ -x "$RS_BIN" ] && [ -f "$RS_UNIT" ] \
			&& [ "$("$RS_BIN" --version 2>/dev/null || true)" = "rustsentinel $ver" ]; then
			log "RustSentinel 已是最新（rustsentinel $ver）"
			return 0
		fi
		name="rustsentinel-$ver-$target"
		base_url="https://github.com/$RUSTSENTINEL_REPO/releases/download/v$ver"
		RS_STAGE_DIR="$(mktemp -d)" || die "无法创建 RustSentinel 暂存目录。"
		archive="$RS_STAGE_DIR/$name.tar.gz"
		sums="$RS_STAGE_DIR/SHA256SUMS"
		log "正在下载 RustSentinel v$ver（$target）..."
		gh_fetch "$base_url/SHA256SUMS" "$sums" "$AG_CURL_SUMS" || die "RustSentinel SHA256SUMS 下载失败。"
		gh_fetch "$base_url/$name.tar.gz" "$archive" "$AG_CURL_BIG" || die "RustSentinel 下载失败。"
		expected="$(awk -v f="$name.tar.gz" '$2 == f { print $1; exit }' "$sums")"
		[[ "$expected" =~ ^[[:xdigit:]]{64}$ ]] || die "SHA256SUMS 缺少 $name.tar.gz 的有效校验值。"
		actual="$(sha256sum "$archive" | awk '{ print $1 }')"
		[ "$expected" = "$actual" ] || die "RustSentinel 校验失败（期望 $expected，实际 ${actual:-空}）。"
	fi

	tar -xzf "$archive" -C "$RS_STAGE_DIR" "$name/rustsentinel" "$name/rustsentinel.service" \
		|| die "RustSentinel 压缩包缺少必要文件。"
	pkg="$RS_STAGE_DIR/$name"
	chmod 0755 "$pkg/rustsentinel"
	"$pkg/rustsentinel" --version >/dev/null 2>&1 \
		|| die "RustSentinel 预检失败：二进制无法正常执行。"
	RS_STAGED_BIN="$pkg/rustsentinel"
	RS_STAGED_UNIT="$pkg/rustsentinel.service"
	RS_NEEDS_INSTALL=1
	log "已校验 RustSentinel：$("$RS_STAGED_BIN" --version)（sha256 ✓）"
}

write_rustsentinel_unit_fallback() {
	cat > "$RS_UNIT" <<'UNIT'
[Unit]
Description=rustsentinel brute-force ban daemon (nftables)
After=local-fs.target network-pre.target
Conflicts=shutdown.target

[Service]
Type=simple
User=rustsentinel
Group=rustsentinel
SupplementaryGroups=systemd-journal
ExecStart=/usr/local/sbin/rustsentinel run -c /etc/rustsentinel/config.toml
ExecReload=/usr/local/sbin/rustsentinel reload
Restart=on-failure
RestartSec=2s
RuntimeDirectory=rustsentinel
RuntimeDirectoryMode=0750
StateDirectory=rustsentinel
StateDirectoryMode=0700
UMask=0077
NoNewPrivileges=yes
AmbientCapabilities=CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_ADMIN
RestrictAddressFamilies=AF_NETLINK AF_UNIX
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes

[Install]
WantedBy=multi-user.target
UNIT
	chmod 0644 "$RS_UNIT"
}

cleanup_rustsentinel_rollback() {
	local dir="${RS_ROLLBACK_DIR:-}"
	RS_ROLLBACK_DIR=""
	[ -n "$dir" ] && [ -d "$dir" ] && [ ! -L "$dir" ] || return 0
	rm -f -- "$dir/bin" "$dir/unit" "$dir/dropin" "$dir/config"
	rmdir -- "$dir" 2>/dev/null || true
}

commit_rustsentinel() {
	if ! id rustsentinel >/dev/null 2>&1; then
		log "创建系统用户 'rustsentinel'"
		useradd --system --no-create-home --shell /usr/sbin/nologin rustsentinel
	fi
	install -d -m 0755 "$RS_ETC" "$RS_DROPIN_DIR"
	# Snapshot pre-existing binary, unit, drop-in, config, and service state
	# before any mutation so a later policy-apply/proxy/readiness failure can
	# restore the host cleanly (both on upgrade and on first-time install).
	RS_PRE_ACTIVE=0
	RS_PRE_ENABLED=0
	RS_HAD_BIN=0
	RS_HAD_UNIT=0
	RS_HAD_DROPIN=0
	RS_HAD_CONFIG=0
	systemctl is-active --quiet rustsentinel.service 2>/dev/null && RS_PRE_ACTIVE=1 || true
	systemctl is-enabled --quiet rustsentinel.service 2>/dev/null && RS_PRE_ENABLED=1 || true
	RS_ROLLBACK_DIR="$(mktemp -d)" || die "无法创建 RustSentinel 回滚目录。"
	if [ -e "$RS_BIN" ] || [ -L "$RS_BIN" ]; then
		cp -a -- "$RS_BIN" "$RS_ROLLBACK_DIR/bin" || die "无法备份旧 RustSentinel 二进制。"
		RS_HAD_BIN=1
	fi
	if [ -e "$RS_UNIT" ] || [ -L "$RS_UNIT" ]; then
		cp -a -- "$RS_UNIT" "$RS_ROLLBACK_DIR/unit" || die "无法备份旧 RustSentinel 单元。"
		RS_HAD_UNIT=1
	fi
	if [ -e "$RS_DROPIN" ] || [ -L "$RS_DROPIN" ]; then
		cp -a -- "$RS_DROPIN" "$RS_ROLLBACK_DIR/dropin" || die "无法备份旧 RustSentinel drop-in。"
		RS_HAD_DROPIN=1
	fi
	if [ -e "$RS_CONFIG" ] || [ -L "$RS_CONFIG" ]; then
		cp -a -- "$RS_CONFIG" "$RS_ROLLBACK_DIR/config" || die "无法备份旧 RustSentinel 配置。"
		RS_HAD_CONFIG=1
	fi
	RS_TOUCHED=1

	if [ "$RS_NEEDS_INSTALL" = 1 ]; then
		# Existing kernel bans stay enforced in nftables while rustsentinel restarts.
		systemctl stop rustsentinel.service >/dev/null 2>&1 || true
		install -D -m 0755 "$RS_STAGED_BIN" "$RS_BIN" || die "无法安装 RustSentinel 二进制。"
		if [ -n "$RS_STAGED_UNIT" ] && [ -f "$RS_STAGED_UNIT" ]; then
			install -D -m 0644 "$RS_STAGED_UNIT" "$RS_UNIT" || die "无法安装 RustSentinel 单元。"
		elif [ ! -f "$RS_UNIT" ]; then
			write_rustsentinel_unit_fallback
		fi
	fi
	# Grant read-only log access via abuseguard (Caddy 0640) and adm (Nginx/auth.log 0640),
	# never the caddy group which owns /etc/caddy/.env.
	cat > "$RS_DROPIN" <<'DROPIN'
[Service]
SupplementaryGroups=abuseguard adm
DROPIN
	chmod 0644 "$RS_DROPIN"
	hash -r
}

restore_rustsentinel_backup() {
	[ "${RS_TOUCHED:-0}" = 1 ] || return 0
	RS_TOUCHED=0
	local dir="${RS_ROLLBACK_DIR:-}"
	systemctl stop rustsentinel.service >/dev/null 2>&1 || true
	if [ "${RS_HAD_BIN:-0}" = 1 ] && [ -n "$dir" ] && { [ -e "$dir/bin" ] || [ -L "$dir/bin" ]; }; then
		mv -f -- "$dir/bin" "$RS_BIN" || warn "无法恢复旧 RustSentinel 二进制。"
	elif [ "${RS_HAD_BIN:-0}" = 0 ]; then
		rm -f -- "$RS_BIN" || warn "无法清理新安装的 RustSentinel 二进制。"
	fi
	if [ "${RS_HAD_UNIT:-0}" = 1 ] && [ -n "$dir" ] && { [ -e "$dir/unit" ] || [ -L "$dir/unit" ]; }; then
		mv -f -- "$dir/unit" "$RS_UNIT" || warn "无法恢复旧 RustSentinel 单元。"
	elif [ "${RS_HAD_UNIT:-0}" = 0 ]; then
		systemctl disable rustsentinel.service >/dev/null 2>&1 || true
		rm -f -- "$RS_UNIT" || warn "无法清理新安装的 RustSentinel 单元。"
	fi
	if [ "${RS_HAD_DROPIN:-0}" = 1 ] && [ -n "$dir" ] && { [ -e "$dir/dropin" ] || [ -L "$dir/dropin" ]; }; then
		mv -f -- "$dir/dropin" "$RS_DROPIN" || warn "无法恢复旧 RustSentinel drop-in。"
	elif [ "${RS_HAD_DROPIN:-0}" = 0 ]; then
		rm -f -- "$RS_DROPIN" || warn "无法清理新安装的 RustSentinel drop-in。"
		rmdir -- "$RS_DROPIN_DIR" 2>/dev/null || true
	fi
	if [ "${RS_HAD_CONFIG:-0}" = 1 ] && [ -n "$dir" ] && { [ -e "$dir/config" ] || [ -L "$dir/config" ]; }; then
		mv -f -- "$dir/config" "$RS_CONFIG" || warn "无法恢复旧 RustSentinel 配置。"
	elif [ "${RS_HAD_CONFIG:-0}" = 0 ]; then
		rm -f -- "$RS_CONFIG" || warn "无法清理新生成的 RustSentinel 配置。"
	fi
	systemctl daemon-reload >/dev/null 2>&1 || true
	if [ "${RS_PRE_ENABLED:-0}" = 1 ]; then
		systemctl enable rustsentinel.service >/dev/null 2>&1 || true
	elif [ "${RS_HAD_UNIT:-0}" = 1 ]; then
		systemctl disable rustsentinel.service >/dev/null 2>&1 || true
	fi
	if [ "${RS_PRE_ACTIVE:-0}" = 1 ]; then
		systemctl restart rustsentinel.service >/dev/null 2>&1 || true
	elif [ "${RS_HAD_BIN:-0}" = 0 ]; then
		nft delete table inet rustsentinel >/dev/null 2>&1 || true
	fi
	cleanup_rustsentinel_rollback
}

verify_rustsentinel_ready() {
	local attempt status_json=""
	"$RS_BIN" check -c "$RS_CONFIG" >/dev/null \
		|| die "RustSentinel 配置校验失败（$RS_CONFIG）；安装未完成。"
	systemctl enable rustsentinel.service >/dev/null 2>&1 \
		|| die "无法启用 rustsentinel.service。"
	systemctl restart rustsentinel.service \
		|| die "rustsentinel.service 启动失败（查看：journalctl -u rustsentinel）。"
	local jq_check='.daemon == "running" and .state == "ok" and (.jails | has("sshd") and has("web"))'
	if [ "${PROXY_MODE:-}" = none ]; then
		jq_check='.daemon == "running" and .state == "ok" and (.jails | has("sshd"))'
	fi
	for attempt in {1..25}; do
		status_json="$("$RS_BIN" --socket "$RS_SOCKET" status --json 2>/dev/null || true)"
		if [ -n "$status_json" ] && jq -e "$jq_check" <<< "$status_json" >/dev/null 2>&1; then
			return 0
		fi
		sleep 0.2
	done
	die "rustsentinel.service 未在预期时间内就绪（查看：journalctl -u rustsentinel）；安装未完成。"
}

# Remove obsolete AbuseIPDB reporting and fail2ban integration artifacts from
# previous AbuseGuard releases so upgrades leave no retired units or configs.
cleanup_legacy_artifacts() {
	local unit f
	for unit in caddy-abuseguard-report.timer caddy-abuseguard-report.service; do
		systemctl disable --now "$unit" >/dev/null 2>&1 || true
		rm -f -- "/etc/systemd/system/$unit"
	done
	rm -f -- "$CONF_DIR/abuseipdb-report.key"
	for f in queue.jsonl queue.processing.jsonl .dedupe.json .daily-usage.json \
		.report-checkpoint.json .queue.lock .report.lock; do
		rm -f -- "$STATE_DIR/reports/$f"
	done
	rmdir -- "$STATE_DIR/reports" 2>/dev/null || true

	local removed_f2b=0
	for f in \
		/etc/fail2ban/jail.d/caddy-abuseguard.local \
		/etc/fail2ban/jail.d/zz-caddy-abuseguard-report.local \
		/etc/fail2ban/jail.d/zzz-caddy-abuseguard-policy.local \
		/etc/fail2ban/filter.d/caddy-abuseguard-any.conf \
		/etc/fail2ban/filter.d/caddy-abuseguard-probe-h1.conf \
		/etc/fail2ban/filter.d/caddy-abuseguard-probe-h2.conf \
		/etc/fail2ban/action.d/caddy-abuseguard-queue.conf \
		/etc/fail2ban/action.d/caddy-abuseguard-drop.conf; do
		if [ -e "$f" ] || [ -L "$f" ]; then
			rm -f -- "$f"
			removed_f2b=1
		fi
	done
	if [ -f /usr/local/lib/fail2ban-rs/installed ]; then
		systemctl disable --now fail2ban.socket fail2ban.service >/dev/null 2>&1 || true
		nft delete table inet f2b-table >/dev/null 2>&1 || true
		log "已停用旧版 fail2ban-rs 并清理 AbuseGuard 遗留配置"
	elif [ "$removed_f2b" = 1 ] && systemctl is-active --quiet fail2ban.service 2>/dev/null; then
		systemctl reload fail2ban.service >/dev/null 2>&1 || systemctl restart fail2ban.service >/dev/null 2>&1 || true
		log "已清理旧版 AbuseGuard fail2ban 配置并重载系统 fail2ban"
	fi
	systemctl daemon-reload >/dev/null 2>&1 || true
}

# Keep the previous engine beside the installed one until the new policy is
# proven usable, so a failure after the swap can restore the compatible pair
# instead of discarding recovery state.
restore_engine_backup() {
	[ -n "$ENGINE_BACKUP" ] || return 1
	mv -f -- "$ENGINE_BACKUP" "$ENGINE_BIN" || return 1
	ENGINE_BACKUP=""
	return 0
}

# Stage the panel on its destination filesystem. Keep the old panel until
# its matching replacement engine is in place, and preserve it for rollback.
stage_panel() {
	PANEL_WORKDIR="$(mktemp -d "$(dirname -- "$PANEL_BIN")/.ag.upgrade.XXXXXX")" \
		|| die "无法创建控制面板候选目录。"
	if [ -e "$PANEL_BIN" ] || [ -L "$PANEL_BIN" ]; then
		{ [ -f "$PANEL_BIN" ] || [ -L "$PANEL_BIN" ]; } \
			&& cp -aT -- "$PANEL_BIN" "$PANEL_WORKDIR/previous" \
			|| die "无法备份旧控制面板。"
	fi
	install -m 0755 "$SRC_DIR/abuseguard.sh" "$PANEL_WORKDIR/next" \
		|| die "无法暂存新控制面板。"
}

commit_panel() {
	# Mark the attempt before renaming so a signal cannot bypass rollback.
	PANEL_SWAPPED=1
	mv -fT -- "$PANEL_WORKDIR/next" "$PANEL_BIN" \
		|| die "无法安装新控制面板。"
}

restore_panel_backup() {
	[ "${PANEL_SWAPPED:-0}" != 0 ] || return 0
	if [ -e "$PANEL_WORKDIR/previous" ] || [ -L "$PANEL_WORKDIR/previous" ]; then
		if ! mv -fT -- "$PANEL_WORKDIR/previous" "$PANEL_BIN"; then
			warn "无法恢复旧控制面板；备份保留在 $PANEL_WORKDIR。"
			return 1
		fi
	elif ! rm -f -- "$PANEL_BIN"; then
		warn "无法移除新安装的控制面板。"
		return 1
	fi
	PANEL_SWAPPED=0
}

discard_panel_stage() {
	[ -n "${PANEL_WORKDIR:-}" ] || return 0
	if ! rm -f -- "$PANEL_WORKDIR/next" "$PANEL_WORKDIR/previous" || ! rmdir -- "$PANEL_WORKDIR"; then
		warn "无法清理控制面板暂存目录：$PANEL_WORKDIR。"
		return 0
	fi
	PANEL_WORKDIR=""
}

on_install_exit() {
	if declare -F restore_proxy_autostart >/dev/null 2>&1; then
		restore_proxy_autostart
	fi
	[ -z "$STAGED_BIN" ] || rm -f -- "$STAGED_BIN"
	[ -z "$STAGED_RELEASE_BIN" ] || rm -f -- "$STAGED_RELEASE_BIN"
	if [ "$INSTALL_COMPLETE" = 1 ]; then
		[ -z "${PANEL_WORKDIR:-}" ] || discard_panel_stage
		[ -z "$ENGINE_BACKUP" ] || rm -f -- "$ENGINE_BACKUP"
		if declare -F cleanup_rustsentinel_rollback >/dev/null 2>&1; then cleanup_rustsentinel_rollback; fi
		[ -z "${UNIT_ROLLBACK_DIR:-}" ] || rm -rf -- "$UNIT_ROLLBACK_DIR"
		[ -z "${PROXY_UPGRADE_ROLLBACK_DIR:-}" ] || rm -rf -- "$PROXY_UPGRADE_ROLLBACK_DIR"
		if declare -F cleanup_rustsentinel_stage >/dev/null 2>&1; then cleanup_rustsentinel_stage; fi
		return 0
	fi
	if [ "${PROXY_UPGRADE_COMMITTED:-0}" = 1 ] && [ -n "${PROXY_UPGRADE_ROLLBACK_DIR:-}" ]; then
		if [ -f "$PROXY_UPGRADE_ROLLBACK_DIR/web-server" ]; then
			cp -a -- "$PROXY_UPGRADE_ROLLBACK_DIR/web-server" "$MODE_FILE" \
				|| warn "警告：无法恢复原代理模式记录 $MODE_FILE。"
		fi
		if [ -f "$PROXY_UPGRADE_ROLLBACK_DIR/install-manifest" ]; then
			cp -a -- "$PROXY_UPGRADE_ROLLBACK_DIR/install-manifest" "$INSTALL_MANIFEST" \
				|| warn "警告：无法恢复原安装清单 $INSTALL_MANIFEST。"
		fi
		PROXY_UPGRADE_COMMITTED=0
		rm -rf -- "$PROXY_UPGRADE_ROLLBACK_DIR"
		PROXY_UPGRADE_ROLLBACK_DIR=""
		if [ -x "$ENGINE_BIN" ]; then
			"$ENGINE_BIN" policy-apply >/dev/null 2>&1 \
				|| warn "警告：回滚后重新应用无反代策略失败，请运行 sudo ag --policy-apply 检查。"
		fi
	elif [ -n "${PROXY_UPGRADE_ROLLBACK_DIR:-}" ]; then
		rm -rf -- "$PROXY_UPGRADE_ROLLBACK_DIR"
		PROXY_UPGRADE_ROLLBACK_DIR=""
	fi
	if [ "$ENGINE_SWAPPED" = 0 ]; then
		[ -z "$ENGINE_BACKUP" ] || rm -f -- "$ENGINE_BACKUP"
		[ -z "${UNIT_ROLLBACK_DIR:-}" ] || rm -rf -- "$UNIT_ROLLBACK_DIR"
	elif [ -n "$ENGINE_BACKUP" ] \
		&& { [ "${PANEL_SWAPPED:-0}" = 0 ] || restore_panel_backup; } \
		&& restore_engine_backup; then
		if [ -n "${UNIT_ROLLBACK_DIR:-}" ] && [ -s "$UNIT_ROLLBACK_DIR/manifest" ]; then
			local state unit
			while IFS=' ' read -r state unit; do
				case "$state" in
					present) cp -a -- "$UNIT_ROLLBACK_DIR/$unit.present" "$POLICY_UNIT_DIR/$unit" \
						|| warn "警告：无法恢复旧策略服务单元 $unit。" ;;
					absent)
						systemctl disable "$unit" >/dev/null 2>&1 || true
						rm -f -- "$POLICY_UNIT_DIR/$unit" \
							|| warn "警告：无法移除新策略服务单元 $unit。" ;;
				esac
			done < "$UNIT_ROLLBACK_DIR/manifest"
			systemctl daemon-reload >/dev/null 2>&1 || warn "警告：systemd 未能重新加载恢复后的策略单元。"
		fi
		[ -z "${UNIT_ROLLBACK_DIR:-}" ] || rm -rf -- "$UNIT_ROLLBACK_DIR"
	fi
	if declare -F restore_rustsentinel_backup >/dev/null 2>&1; then restore_rustsentinel_backup; fi
	if [ -n "${PANEL_WORKDIR:-}" ] && { [ "${PANEL_SWAPPED:-0}" = 0 ] || {
		[ ! -e "$PANEL_WORKDIR/previous" ] && [ ! -L "$PANEL_WORKDIR/previous" ];
	}; }; then
		discard_panel_stage
	fi
	if declare -F cleanup_rustsentinel_rollback >/dev/null 2>&1; then cleanup_rustsentinel_rollback; fi
	if declare -F cleanup_rustsentinel_stage >/dev/null 2>&1; then cleanup_rustsentinel_stage; fi
}

validate_caddyfile() {
	local config="$1" cf_token=""
	[ ! -f "$CADDY_ENV" ] || cf_token="$(sed -n 's/^CF_API_TOKEN=//p' "$CADDY_ENV" | head -n 1)"
	CF_API_TOKEN="$cf_token" "$CADDY_BIN" validate --config "$config" --adapter caddyfile
}

# Source-tree runtime helper for this install. The helper installs itself
# (root-owned) through nginx_install_assets, together with only our HTTP-level
# snippets, selftest, logrotate entry and deploy hook.
setup_nginx_proxy() {
	local runtime="$SRC_DIR/assets/nginx/runtime.sh"
	[ -f "$runtime" ] || die "缺少 Nginx 运行时助手：$runtime"
	# shellcheck disable=SC1090
	. "$runtime" || die "无法加载 Nginx 运行时助手。"
	declare -F nginx_install_assets >/dev/null 2>&1 \
		|| die "Nginx 运行时助手缺少 nginx_install_assets。"
	declare -F nginx_validate >/dev/null 2>&1 \
		|| die "Nginx 运行时助手缺少 nginx_validate。"
	declare -F nginx_reload >/dev/null 2>&1 \
		|| die "Nginx 运行时助手缺少 nginx_reload。"
	nginx_install_assets "$SRC_DIR" \
		|| die "Nginx 配置/资源安装失败；安装未完成。"
	nginx_validate \
		|| die "Nginx 配置校验失败；安装未完成。"
	log "Nginx 配置与资源已就绪（$NGINX_HTTP_CONF）"
}

# Remove only a mktemp-created checkout, one entry at a time. Refuse symlinks
# and any path outside the exact temporary-directory shapes used by mktemp.
cleanup_temp_tree() {
	local root="$1" path
	case "$root" in
		/tmp/tmp.*|/var/tmp/tmp.*) : ;;
		*) warn "拒绝清理非临时目录：$root"; return 1 ;;
	esac
	[ -e "$root" ] || return 0
	[ ! -L "$root" ] || { warn "拒绝清理符号链接：$root"; return 1; }
	while IFS= read -r -d '' path; do
		if [ -d "$path" ] && [ ! -L "$path" ]; then
			rmdir -- "$path" || return 1
		else
			rm -f -- "$path" || return 1
		fi
	done < <(find "$root" -xdev -depth -mindepth 1 -print0)
	rmdir -- "$root"
}

if [ "${ABUSEGUARD_LIB_ONLY:-}" = 1 ] && [ "${BASH_SOURCE[0]}" != "$0" ]; then
	return 0
fi
parse_install_args "$@"
[ "$(id -u)" = "0" ] || die "请以 root 运行（sudo）。"
RS_BIN_DIR="$(dirname -- "$RS_BIN")"
case ":$PATH:" in
	*:"$RS_BIN_DIR":*) ;;
	*) PATH="$RS_BIN_DIR:$PATH"; export PATH ;;
esac

# Resolve the immutable proxy mode and reject an opposite proxy before apt or
# any other host change. An in-progress install keeps its marker, so a retry
# cannot switch backends.
UPDATE_MODE=0
INSTALL_MANIFEST="$CONF_DIR/install-manifest"
if [ -e "$INSTALL_MANIFEST" ] || [ -L "$INSTALL_MANIFEST" ] \
	|| [ -e "$STATE_DIR/install-manifest" ] || [ -L "$STATE_DIR/install-manifest" ] \
	|| [ -x "$PANEL_BIN" ]; then
	UPDATE_MODE=1
fi
if [ -n "${ABUSEGUARD_PROXY_CHOICE:-}" ]; then
	[ -n "$REQUESTED_PROXY" ] || set_requested_proxy "$ABUSEGUARD_PROXY_CHOICE"
	unset ABUSEGUARD_PROXY_CHOICE
fi
resolve_proxy_mode
preflight_exclusive_proxy
preflight_proxy_port_443
if [ "$UPDATE_MODE" = 0 ] || [ "$PROXY_UPGRADE_FROM_NONE" = 1 ]; then
	FRESH_PROXY_INSTALL=1
fi
# Pass an interactive fresh choice through the release bootstrap unchanged.
export ABUSEGUARD_PROXY_CHOICE="$PROXY_MODE"

# --- self-bootstrap ----------------------------------------------------------
# Default installs, including those from a clone, use the latest published
# release. Only explicit source/preset-binary installs use the local checkout.
RELEASE_TAG="${ABUSEGUARD_RELEASE_TAG:-}"
unset ABUSEGUARD_RELEASE_TAG
fetch_release=0
if [ "$FROM_SOURCE" = 0 ] && [ -z "${ABUSEGUARD_ENGINE_BIN:-}" ] && [ -z "$RELEASE_TAG" ]; then
	RELEASE_TAG="$(latest_release_tag)" || die "无法确定最新 release，安装未开始。请检查网络后重试。"
	fetch_release=1
fi
if [ "$fetch_release" = 1 ] || [ ! -d "$SRC_DIR/engine-rs" ] || [ ! -d "$SRC_DIR/assets" ]; then
	command -v tar >/dev/null 2>&1 || die "自举需要 tar 命令。"
	AG_REF="${ABUSEGUARD_REF:-main}"
	archive_ref="heads/$AG_REF"
	if [ -n "$RELEASE_TAG" ]; then AG_REF="$RELEASE_TAG"; archive_ref="tags/$RELEASE_TAG"; fi
	AG_TMP="$(mktemp -d)"
	trap 'cleanup_temp_tree "$AG_TMP" || true' EXIT
	log "正在获取仓库 $ABUSEGUARD_REPO@$AG_REF ..."
	gh_fetch "https://github.com/$ABUSEGUARD_REPO/archive/refs/$archive_ref.tar.gz" "$AG_TMP/repo.tar.gz" \
		|| die "自举下载失败（可设置 ABUSEGUARD_REPO / ABUSEGUARD_REF，或克隆仓库后运行 ./install.sh）。"
	tar -xzf "$AG_TMP/repo.tar.gz" -C "$AG_TMP" --strip-components=1 \
		|| die "自举解压失败。"
	rm -f "$AG_TMP/repo.tar.gz"
	# Never hand an nginx/none request to a release without support.
	if [ "${PROXY_MODE:-caddy}" = nginx ] \
		&& { [ ! -f "$AG_TMP/assets/nginx/runtime.sh" ] || ! grep -q -- '--proxy' "$AG_TMP/install.sh"; }; then
		die "目标版本 $AG_REF 不支持 Nginx 安装（缺少运行时或 --proxy 处理）。请使用 --from-source 或改用 --proxy=caddy。安装未改动系统。"
	fi
	if [ "${PROXY_MODE:-caddy}" = none ] && ! grep -q 'caddy|nginx|none' "$AG_TMP/install.sh"; then
		die "目标版本 $AG_REF 不支持 --proxy=none。请升级到支持无反代模式的版本或使用 --from-source。安装未改动系统。"
	fi
	export ABUSEGUARD_REPO ABUSEGUARD_REF
	# Run (not exec) the unpacked installer so the EXIT trap above still fires
	# and cleans the temp checkout; propagate its exit code. The choice must
	# survive even when the user picked nginx interactively.
	ABUSEGUARD_RELEASE_TAG="$RELEASE_TAG" ABUSEGUARD_PROXY_CHOICE="${PROXY_MODE:-caddy}" \
		bash "$AG_TMP/install.sh" "$@"
	exit $?
fi
if [ "${PROXY_MODE:-caddy}" = nginx ] && [ ! -f "$SRC_DIR/assets/nginx/runtime.sh" ]; then
	die "当前源码缺少 assets/nginx/runtime.sh，无法安装 Nginx。请使用完整源码或改用 --proxy=caddy。安装未改动系统。"
fi

TARGET_VERSION="$(tr -d '[:space:]' < "$SRC_DIR/VERSION" 2>/dev/null || true)"
[ -n "$TARGET_VERSION" ] || TARGET_VERSION=dev
if [ -n "$RELEASE_TAG" ] && [ "$RELEASE_TAG" != "v$TARGET_VERSION" ]; then
	die "release 源码版本不匹配：$RELEASE_TAG / $TARGET_VERSION。"
fi

# --- OS + arch guard ---------------------------------------------------------
. /etc/os-release 2>/dev/null || die "无法读取 /etc/os-release。"
case " ${ID:-} ${ID_LIKE:-} " in
	*" debian "*|*" ubuntu "*) : ;;
	*) die "不支持的系统 '${PRETTY_NAME:-unknown}'。AbuseGuard 仅支持 Debian/Ubuntu。" ;;
esac
case "$(uname -m)" in
	x86_64|amd64) ARCH=amd64 ;;
	aarch64|arm64) ARCH=arm64 ;;
	*) die "不支持的架构 '$(uname -m)'。仅支持 amd64/arm64。" ;;
esac
log "目标系统：${PRETTY_NAME:-Debian/Ubuntu}（$ARCH）"

# --- proxy mode record + package ownership (before apt touches the host) -----
# A failed fresh install keeps the mode record, so a retry cannot switch backends.
# For a one-way upgrade from `none`, defer committing the new mode/manifest until
# proxy config validation passes so an early failure leaves `none` intact.
if [ "$PROXY_UPGRADE_FROM_NONE" = 0 ]; then
	write_mode_record
fi
if [ "$PROXY_MODE" = nginx ]; then
	PRE_NGINX_PKG="$(pkg_preexisting nginx)"
	PRE_NGINX_ANY=0
	if proxy_backend_present nginx; then PRE_NGINX_ANY=1; fi
	PRE_NGINX_CORE_PKG="$(pkg_preexisting nginx-core)"
	PRE_NGINX_COMMON_PKG="$(pkg_preexisting nginx-common)"
	PRE_CERTBOT_PKG="$(pkg_preexisting certbot)"
	PRE_CERTBOT_CF_PKG="$(pkg_preexisting python3-certbot-dns-cloudflare)"
	record_package_ownership
	# A retry after a partial apt run must keep using the original ownership,
	# not the now-installed package state.
	recorded_nginx_owner="$(sed -n 's/^nginx_preexisting=//p' "$PACKAGE_RECORD" 2>/dev/null | head -n 1)"
	case "$recorded_nginx_owner" in
		0|1) PRE_NGINX_PKG="$recorded_nginx_owner" ;;
	esac
	recorded_nginx_any="$(sed -n 's/^nginx_any_preexisting=//p' "$PACKAGE_RECORD" 2>/dev/null | head -n 1)"
	case "$recorded_nginx_any" in
		0|1) PRE_NGINX_ANY="$recorded_nginx_any" ;;
		"") PRE_NGINX_ANY="$PRE_NGINX_PKG" ;;
	esac
fi

# --- dependencies ------------------------------------------------------------
export DEBIAN_FRONTEND=noninteractive
if [ "$PROXY_MODE" = caddy ]; then
	log "正在安装依赖（rsyslog、nftables、logrotate、curl、jq、libcap2-bin）..."
	apt-get update -qq
	apt-get install -y -qq rsyslog nftables logrotate curl jq ca-certificates libcap2-bin >/dev/null
elif [ "$PROXY_MODE" = nginx ]; then
	log "正在安装依赖（rsyslog、nftables、logrotate、curl、jq、nginx、certbot、certbot-dns-cloudflare）..."
	apt-get update -qq
	for pkg in nginx certbot python3-certbot-dns-cloudflare; do
		apt-cache show "$pkg" >/dev/null 2>&1 \
			|| die "软件源中没有 $pkg；无法安装 Nginx 方案。安装未完成。"
	done
	trap on_install_exit EXIT
	inhibit_proxy_autostart
	apt-get install -y -qq rsyslog nftables logrotate curl jq ca-certificates \
		nginx certbot python3-certbot-dns-cloudflare >/dev/null \
		|| die "Nginx/Certbot 依赖安装失败。"
	restore_proxy_autostart
	# The package may have enabled nginx before our config exists. Keep it from
	# starting an empty/default site on reboot until the install succeeds. This
	# applies to a fresh install, a retry before the manifest exists, or a
	# one-way upgrade from none; an update must not disable a serving proxy.
	if [ "$PRE_NGINX_ANY" = 0 ] && [ "$FRESH_PROXY_INSTALL" = 1 ]; then
		systemctl disable nginx >/dev/null 2>&1 || true
	fi
	# Capability preflight: the distro build must provide what our managed
	# sites need, and the DNS authenticator must import before we touch config.
	command -v nginx >/dev/null 2>&1 || die "nginx 可执行文件不可用。"
	command -v certbot >/dev/null 2>&1 || die "certbot 可执行文件不可用。"
	nginx_build="$(nginx -V 2>&1 || true)"
	case "$nginx_build" in
		*--with-http_ssl_module*) : ;;
		*) die "发行版 Nginx 缺少 http_ssl_module，无法提供 HTTPS。" ;;
	esac
	case "$nginx_build" in
		*--with-http_v2_module*) : ;;
		*) die "发行版 Nginx 缺少 http_v2_module，无法提供 HTTP/2。" ;;
	esac
	python3 -c 'import certbot_dns_cloudflare' >/dev/null 2>&1 \
		|| die "certbot-dns-cloudflare 插件不可用。"
	certbot_cf_supports_api_token \
		|| die "当前 certbot-dns-cloudflare 插件不支持 Cloudflare API Token（旧版只支持 Global API Key）。请升级 python3-certbot-dns-cloudflare 后重试；AbuseGuard 不会回退到 Global API Key，安装未完成。"
	[ -f /etc/nginx/nginx.conf ] || die "缺少 /etc/nginx/nginx.conf。"
	# Only a package we just installed created the distro default site. Disable
	# it instead of exposing port 80; a pre-existing Nginx keeps its own sites.
	if [ "$PRE_NGINX_ANY" = 0 ] && [ "$FRESH_PROXY_INSTALL" = 1 ] \
		&& { [ -e /etc/nginx/sites-enabled/default ] || [ -L /etc/nginx/sites-enabled/default ]; }; then
		rm -f -- /etc/nginx/sites-enabled/default
		log "已禁用发行版默认 80 端口站点（/etc/nginx/sites-enabled/default）"
	fi
	nginx -t >/dev/null 2>&1 || die "发行版 Nginx 现有配置预检失败；请先修复后再安装。"
else
	log "正在安装依赖（rsyslog、nftables、logrotate、curl、jq；无反代模式）..."
	apt-get update -qq
	apt-get install -y -qq rsyslog nftables logrotate curl jq ca-certificates >/dev/null
fi
systemctl enable --now rsyslog >/dev/null 2>&1 || die "rsyslog 启动失败（查看：journalctl -u rsyslog）。"
[ -e /var/log/auth.log ] || install -m 0640 -o root -g adm /dev/null /var/log/auth.log

# --- record pre-install state (for symmetric uninstall) ----------------------
# Snapshot what already exists BEFORE creating anything, so uninstall can tell
# "installed by AbuseGuard" (safe to remove) from "user already had it" (keep).
PRE_CADDY_BIN=0;  { [ -e "$CADDY_BIN" ] || [ -L "$CADDY_BIN" ]; } && PRE_CADDY_BIN=1 || :
PRE_CADDY_SVC=0;  { [ -e /etc/systemd/system/caddy.service ] || [ -L /etc/systemd/system/caddy.service ]; } && PRE_CADDY_SVC=1 || :
PRE_CADDY_USER=0; id caddy >/dev/null 2>&1 && PRE_CADDY_USER=1 || :
PRE_AG_USER=0;    id abuseguard >/dev/null 2>&1 && PRE_AG_USER=1 || :
PRE_CADDYFILE=0;  { [ -e "$CADDYFILE" ] || [ -L "$CADDYFILE" ]; } && PRE_CADDYFILE=1 || :
PRE_CADDY_ETC=0;  { [ -e "$CADDY_ETC" ] || [ -L "$CADDY_ETC" ]; } && PRE_CADDY_ETC=1 || :
PRE_LOG_DIR=0;    { [ -e "$LOG_DIR" ] || [ -L "$LOG_DIR" ]; } && PRE_LOG_DIR=1 || :
PRE_CADDY_LIB=0;  { [ -e /var/lib/caddy ] || [ -L /var/lib/caddy ]; } && PRE_CADDY_LIB=1 || :
if [ "$PROXY_UPGRADE_FROM_NONE" = 1 ] && [ -f "$INSTALL_MANIFEST" ] && [ ! -L "$INSTALL_MANIFEST" ]; then
	orig_ag_user="$(sed -n 's/^abuseguard_user_preexisting=//p' "$INSTALL_MANIFEST" 2>/dev/null | head -n 1)"
	case "$orig_ag_user" in 0|1) PRE_AG_USER="$orig_ag_user" ;; esac
fi

# Keep the first observation across retries, before creating accounts/paths.
# Never promote a legacy record from the service-writable state directory:
# a missing trustworthy snapshot must stay missing on an upgrade.
if [ "$UPDATE_MODE" = 0 ]; then
	if [ ! -d "$CONF_DIR" ] && [ ! -L "$CONF_DIR" ]; then
		install -d -m 0750 -o root -g root "$CONF_DIR" || die "无法创建 $CONF_DIR。"
	fi
	manifest_dir_mode="$(stat -c '%a' -- "$CONF_DIR" 2>/dev/null || true)"
	if [ -d "$CONF_DIR" ] && [ ! -L "$CONF_DIR" ] && [ -O "$CONF_DIR" ] \
		&& [[ "$manifest_dir_mode" =~ ^[0-7]{3,4}$ ]] && (( (8#$manifest_dir_mode & 8#022) == 0 )); then
		manifest_tmp="$(mktemp "$CONF_DIR/.install-manifest.XXXXXX")" || die "无法创建安装清单。"
		if ! (
			cat > "$manifest_tmp" <<EOF || exit 1
version=1
web_server=$PROXY_MODE
caddy_bin_preexisting=$PRE_CADDY_BIN
caddy_service_preexisting=$PRE_CADDY_SVC
caddy_user_preexisting=$PRE_CADDY_USER
abuseguard_user_preexisting=$PRE_AG_USER
caddyfile_preexisting=$PRE_CADDYFILE
caddy_etc_preexisting=$PRE_CADDY_ETC
log_dir_preexisting=$PRE_LOG_DIR
caddy_lib_preexisting=$PRE_CADDY_LIB
EOF
			chown root:root "$manifest_tmp" && chmod 0640 "$manifest_tmp" \
				&& ln -T -- "$manifest_tmp" "$INSTALL_MANIFEST"
		); then
			rm -f -- "$manifest_tmp"
			die "无法安全保存安装清单；没有覆盖现有记录。"
		fi
		rm -f -- "$manifest_tmp"
		log "已记录安装清单（供卸载时核对归属）"
	else
		warn "配置目录 $CONF_DIR 不符合安装清单的归属要求；将只支持保守卸载。"
	fi
fi

# --- service accounts --------------------------------------------------------
if [ "$PROXY_MODE" = caddy ] && ! id caddy >/dev/null 2>&1; then
	log "创建系统用户 'caddy'"
	useradd --system --user-group --create-home --home-dir /var/lib/caddy --shell /usr/sbin/nologin caddy
fi
if ! id abuseguard >/dev/null 2>&1; then
	log "创建系统用户 'abuseguard'"
	useradd --system --user-group --shell /usr/sbin/nologin abuseguard
fi
ensure_abuseguard_not_in_caddy_group() {
	local groups
	getent group caddy >/dev/null 2>&1 || return 0
	groups="$(id -Gn abuseguard 2>/dev/null)" || die "无法查询用户 abuseguard 的所属组。"
	case " $groups " in
		*" caddy "*)
			gpasswd -d abuseguard caddy >/dev/null 2>&1 \
				|| deluser abuseguard caddy >/dev/null 2>&1 \
				|| true
			;;
	esac
	groups="$(id -Gn abuseguard 2>/dev/null)" || die "无法复核用户 abuseguard 的所属组。"
	case " $groups " in
		*" caddy "*)
			die "无法将用户 abuseguard 移出 caddy 组（/etc/caddy/.env 仅应对 caddy 组可读）；请修复 /etc/group 后重试。"
			;;
	esac
}

# Repair $LOG_DIR (setgid 2750 caddy:abuseguard) and managed access log files
# (0640 caddy:abuseguard) using O_NOFOLLOW + fstat(S_ISREG, nlink==1) +
# fchown/fchmod on open file descriptors so symlinks, hardlinks, or TOCTOU
# swaps inside the caddy-writable log directory can never redirect root writes.
repair_caddy_log_permissions() {
	local dir="$1" mode="${2:-all}"
	perl -e '
		use strict;
		use warnings;
		use Fcntl qw(O_RDONLY O_CREAT O_NOFOLLOW O_NONBLOCK O_DIRECTORY :mode);

		my ($dir, $mode) = @ARGV;
		my $uid = getpwnam("caddy");
		my $gid = getgrnam("abuseguard");
		die "missing caddy user or abuseguard group\n" unless defined $uid && defined $gid;

		if (!lstat($dir)) {
			mkdir($dir, 0750) or die "mkdir $dir: $!\n";
		}
		sysopen(my $dfh, $dir, O_RDONLY | O_NOFOLLOW | O_DIRECTORY)
			or die "unsafe log dir $dir: $!\n";
		my @dst = stat($dfh) or die "fstat $dir: $!\n";
		S_ISDIR($dst[2]) or die "not a directory: $dir\n";
		chown($uid, $gid, $dfh) == 1 or die "fchown $dir: $!\n";
		chmod(02750, $dfh) == 1 or die "fchmod $dir: $!\n";
		if ($mode eq "dir-only") {
			close($dfh);
			exit 0;
		}

		my $main = "$dir/abuseguard-access.json";
		sysopen(my $mfh, $main, O_RDONLY | O_CREAT | O_NOFOLLOW | O_NONBLOCK, 0640)
			or die "unsafe main log $main: $!\n";
		my @mst = stat($mfh) or die "fstat $main: $!\n";
		(S_ISREG($mst[2]) && $mst[3] == 1)
			or die "unsafe main log $main (not a single-link regular file)\n";
		chown($uid, $gid, $mfh) == 1 or die "fchown $main: $!\n";
		chmod(0640, $mfh) == 1 or die "fchmod $main: $!\n";
		close($mfh);

		opendir(my $dh, $dir) or die "opendir $dir: $!\n";
		while (defined(my $name = readdir($dh))) {
			next if $name eq "abuseguard-access.json";
			next unless $name =~ /^abuseguard-access(?:-[0-9T.:-]+(?:-size)?)?\.json(?:\.[0-9]+)?(?:\.gz)?$/;
			my $path = "$dir/$name";
			my $fh;
			if (!sysopen($fh, $path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK)) {
				warn "skipping unsafe rotated log $path: $!\n";
				next;
			}
			my @st = stat($fh);
			if (!@st || !S_ISREG($st[2]) || $st[3] != 1) {
				warn "skipping non-regular or hardlinked rotated log $path\n";
				close($fh);
				next;
			}
			if (chown($uid, $gid, $fh) != 1 || chmod(0640, $fh) != 1) {
				warn "failed to repair permissions on $path: $!\n";
			}
			close($fh);
		}
		closedir($dh);
		close($dfh);
	' -- "$dir" "$mode" || die "无法安全修复 Caddy 日志权限：$dir"
}

# Never add abuseguard to the `caddy` group (that group owns /etc/caddy/.env
# containing CF_API_TOKEN). Caddy log access is granted exclusively via the
# setgid `caddy:abuseguard` ownership on $LOG_DIR instead.
if [ "$PROXY_MODE" = caddy ]; then
	ensure_abuseguard_not_in_caddy_group
elif [ "$PROXY_MODE" = nginx ] && getent group adm >/dev/null 2>&1; then
	usermod -aG adm abuseguard >/dev/null 2>&1 || warn "警告：无法将 abuseguard 加入 adm 日志读组。"
fi

# --- directories -------------------------------------------------------------
install -d -m 0755 "$LIBEXEC_DIR"
if [ "$PROXY_MODE" = caddy ]; then
	install -d -m 0755 "$CADDY_ETC"
	repair_caddy_log_permissions "$LOG_DIR" dir-only
fi
install -d -m 0750 -o root -g abuseguard "$CONF_DIR"
install -d -m 0750 -o abuseguard -g abuseguard "$STATE_DIR"

trap on_install_exit EXIT
trap 'exit 130' INT TERM
stage_rustsentinel
printf '%s\n' "$(detect_ssh_source)" > "$CONF_DIR/sshd-source"
chmod 0644 "$CONF_DIR/sshd-source"

# release_asset NAME -- URL of an asset from the selected release.
release_asset() {
	local route=latest/download
	[ -z "${RELEASE_TAG:-}" ] || route="download/$RELEASE_TAG"
	printf 'https://github.com/%s/releases/%s/%s' "$ABUSEGUARD_REPO" "$route" "$1"
}

# --- integrity: verify downloaded binaries against the release SHA256SUMS -----
# Every downloaded binary MUST match the release checksums. Verification is
# MANDATORY, not best-effort: if the checksums cannot be obtained we abort,
# rather than quietly installing something unverified. That is practical
# because the sums file is tiny and is fetched direct from GitHub, with
# retries.
SUMS_FILE=""
# sums_require -- fetch SHA256SUMS.txt once, on first actual need (so a
# --from-source / preset-binary install never fetches it at all). Aborts the
# install if it cannot be had; it never degrades to "skip verification".
sums_require() {
	if [ -n "$SUMS_FILE" ]; then return 0; fi
	local url; url="$(release_asset SHA256SUMS.txt)"
	local f; f="$(mktemp)"
	log "正在获取 SHA256SUMS（校验二进制用）..."
	if $AG_CURL_SUMS -o "$f" "$url" && [ -s "$f" ]; then
		SUMS_FILE="$f"
		trap 'rm -f "${SUMS_FILE:-}"; on_install_exit' EXIT
		return 0
	fi
	rm -f "$f"
	die "无法获取 SHA256SUMS.txt。为避免安装未经校验的二进制，安装已中止；请检查网络后重试，或用 --from-source 本地编译引擎。"
}
verify_sha256() {  # FILE BASENAME -- return failure unless the release checksum matches
	local file="$1" fn="$2" want got
	sums_require
	want="$(awk -v f="$fn" '$2==f || $2=="*"f {print $1; exit}' "$SUMS_FILE")"
	[ -n "$want" ] || { warn "SHA256SUMS.txt 里没有 $fn 的校验值，无法校验。"; return 1; }
	got="$(sha256sum "$file" 2>/dev/null | awk '{print $1}')"
	[ "$got" = "$want" ] || { warn "$fn 校验失败（期望 $want，实际 ${got:-空}）——可能被镜像篡改或下载损坏。"; return 1; }
	log "已校验 $fn（sha256 ✓）"
}

# Keep the existing version ABI for Go rollback binaries and custom overrides.
# Check the process exit status before trusting any version text it printed.
probe_binary() {  # FILE LABEL [EXPECTED_ENGINE_VERSION]
	local file="$1" label="$2" expected="${3:-}" got
	if ! PROBED_BINARY_VERSION_OUTPUT="$("$file" version 2>/dev/null)"; then
		warn "$label 启动检查失败，保留当前版本。"
		return 1
	fi
	if [ -n "$expected" ]; then
		got="$(awk 'NR == 1 { print $2; exit }' <<< "$PROBED_BINARY_VERSION_OUTPUT")"
		if [ "$got" != "$expected" ]; then
			warn "$label 版本不匹配（需要 $expected，实际 ${got:-未知}），保留当前版本。"
			return 1
		fi
	fi
}

# Stage a release binary beside its destination, then verify and probe it before
# an atomic rename. A failed download, checksum, or startup check leaves the
# currently installed binary untouched. The caller decides when to commit, so a
# long download can finish while rustsentinel still runs the old engine.
stage_release_binary() {  # URL DEST BASENAME LABEL [EXPECTED_ENGINE_VERSION]
	local url="$1" dest="$2" fn="$3" label="$4" expected="${5:-}" tmp
	sums_require
	tmp="$(mktemp "$(dirname "$dest")/.${fn}.tmp.XXXXXX")" \
		|| { warn "$label：无法创建临时下载文件。"; return 1; }
	if ! gh_fetch "$url" "$tmp" "$AG_CURL_BIG"; then
		rm -f -- "$tmp"
		warn "$label 下载失败。"
		return 1
	fi
	if ! verify_sha256 "$tmp" "$fn"; then
		rm -f -- "$tmp"
		return 1
	fi
	if ! chmod 0755 "$tmp"; then
		rm -f -- "$tmp"
		warn "$label：无法设置可执行权限。"
		return 1
	fi
	if ! probe_binary "$tmp" "$label" "$expected"; then
		rm -f -- "$tmp"
		return 1
	fi
	STAGED_RELEASE_BIN="$tmp"
}
commit_staged_binary() {  # DEST LABEL
	if ! mv -f -- "$STAGED_BIN" "$1"; then
		rm -f -- "$STAGED_BIN"
		STAGED_BIN=""
		warn "$2 无法替换当前二进制。"
		return 1
	fi
	STAGED_BIN=""
}
install_release_binary() {  # URL DEST BASENAME LABEL [EXPECTED_ENGINE_VERSION]
	local staged
	stage_release_binary "$@" || return 1
	staged="$STAGED_RELEASE_BIN"
	STAGED_RELEASE_BIN=""
	if ! mv -f -- "$staged" "$2"; then
		rm -f -- "$staged"
		warn "$4 无法替换当前二进制。"
		return 1
	fi
}

# --- engine ------------------------------------------------------------------
# Download/compile/verify into a temp beside the destination; the atomic swap
# happens only when committing the upgrade (commit_engine below).
stage_engine() {
	if [ -n "${ABUSEGUARD_ENGINE_BIN:-}" ]; then
		[ -f "$ABUSEGUARD_ENGINE_BIN" ] || die "找不到 ABUSEGUARD_ENGINE_BIN 指定的文件 '$ABUSEGUARD_ENGINE_BIN'。"
		log "从 ABUSEGUARD_ENGINE_BIN 安装引擎"
		STAGED_BIN="$(mktemp "$(dirname "$ENGINE_BIN")/.engine.tmp.XXXXXX")" \
			|| die "无法创建引擎临时文件。"
		install -m 0755 "$ABUSEGUARD_ENGINE_BIN" "$STAGED_BIN" \
			|| die "无法暂存 ABUSEGUARD_ENGINE_BIN。"
		probe_binary "$STAGED_BIN" "引擎" "$TARGET_VERSION" || die "指定引擎版本或启动检查失败。"
		return
	fi
	if [ "$FROM_SOURCE" = "1" ]; then
		command -v cargo >/dev/null 2>&1 || die "--from-source 需要 Rust 工具链（请先安装 cargo）。"
		log "从源码编译引擎（$SRC_DIR/engine-rs）"
		STAGED_BIN="$(mktemp "$(dirname "$ENGINE_BIN")/.engine.tmp.XXXXXX")" \
			|| die "无法创建引擎临时文件。"
		( cd "$SRC_DIR/engine-rs" \
			&& cargo build --locked --release \
			&& cp target/release/caddy-abuseguard "$STAGED_BIN" ) \
			|| die "引擎编译失败；未替换当前引擎。"
		chmod 0755 "$STAGED_BIN"
		probe_binary "$STAGED_BIN" "引擎" "$TARGET_VERSION" || die "编译后的引擎版本或启动检查失败。"
		return
	fi
	local fn="caddy-abuseguard-linux-$ARCH"
	local url; url="$(release_asset "$fn")"
	log "正在下载引擎（linux-$ARCH，自动选择线路，稍候）..."
	stage_release_binary "$url" "$ENGINE_BIN" "$fn" "引擎" "$TARGET_VERSION" \
		|| die "引擎下载、校验或启动检查失败。可用 --from-source 或设置 ABUSEGUARD_ENGINE_BIN。"
	STAGED_BIN="$STAGED_RELEASE_BIN"
	STAGED_RELEASE_BIN=""
}
commit_engine() {
	if [ -e "$ENGINE_BIN" ]; then
		ENGINE_BACKUP="$(mktemp "$(dirname "$ENGINE_BIN")/.engine.rollback.XXXXXX")" \
			|| die "无法创建旧引擎备份；安装未完成。"
		cp -a -- "$ENGINE_BIN" "$ENGINE_BACKUP" \
			|| die "无法备份当前引擎；安装未完成。"
	fi
	commit_staged_binary "$ENGINE_BIN" "引擎" \
		|| die "无法替换引擎二进制；安装未完成。"
	ENGINE_SWAPPED=1
}
stage_engine
log "引擎：$PROBED_BINARY_VERSION_OUTPUT"

# --- config, whitelist, key (only if absent) ---------------------------------
migrate_default_intel_max_entries() {
	local cfg="$1" tmpl="$2" tmpl_url tmpl_max cur_url cur_max cur_sources tmp
	[ -f "$cfg" ] && [ -f "$tmpl" ] || return 0
	command -v jq >/dev/null 2>&1 || return 0
	tmpl_url="$(jq -r '.intel.source_url // empty' "$tmpl" 2>/dev/null)" || return 0
	tmpl_max="$(jq -r '.intel.max_entries // empty' "$tmpl" 2>/dev/null)" || return 0
	cur_url="$(jq -r '.intel.source_url // empty' "$cfg" 2>/dev/null)" || return 0
	cur_max="$(jq -r '.intel.max_entries // empty' "$cfg" 2>/dev/null)" || return 0
	cur_sources="$(jq -r '(.intel.sources // []) | if type == "array" then length else 1 end' "$cfg" 2>/dev/null)" || return 0
	if [ "$cur_sources" = "0" ] && [ -n "$tmpl_url" ] && [ "$cur_url" = "$tmpl_url" ] && [ "$cur_max" = "120000" ] \
		&& [ -n "$tmpl_max" ] && [ "$tmpl_max" != "120000" ]; then
		tmp="$(mktemp "$cfg.tmp.XXXXXX")" || return 1
		if ! jq --argjson m "$tmpl_max" '.intel.max_entries = $m' "$cfg" > "$tmp"; then
			rm -f -- "$tmp"
			return 1
		fi
		chmod 0640 "$tmp"
		if [ "$(id -u)" = 0 ]; then
			chown root:abuseguard "$tmp"
		fi
		mv -f -- "$tmp" "$cfg"
		log "已将默认情报库上限 intel.max_entries 从 120000 升级为 $tmpl_max"
	fi
}
if [ ! -f "$CONF_DIR/config.json" ]; then
	install -m 0640 -o root -g abuseguard "$SRC_DIR/assets/config/config.json.template" "$CONF_DIR/config.json"
	log "已写入 $CONF_DIR/config.json"
else
	log "保留已有的 $CONF_DIR/config.json"
	migrate_default_intel_max_entries "$CONF_DIR/config.json" "$SRC_DIR/assets/config/config.json.template"
fi
if [ ! -f "$CONF_DIR/whitelist" ]; then
	install -m 0640 -o root -g abuseguard "$SRC_DIR/assets/whitelist.default" "$CONF_DIR/whitelist"
	log "已写入 $CONF_DIR/whitelist"
else
	log "保留已有的 $CONF_DIR/whitelist"
fi
printf '%s\n' "$ABUSEGUARD_REPO" > "$CONF_DIR/repo"; chmod 0644 "$CONF_DIR/repo"

# --- backend setup -----------------------------------------------------------
if [ "$PROXY_MODE" = caddy ]; then
# --- Caddy binary with the cloudflare DNS module -----------------------------
# Downloaded from our own GitHub release (built by CI with xcaddy), like the
# engine. caddyserver.com's custom build is not used.
need_caddy=1
if [ -x "$CADDY_BIN" ] && "$CADDY_BIN" list-modules 2>/dev/null | awk '$0=="dns.providers.cloudflare" { found=1 } END { exit !found }'; then
	need_caddy=0
fi
if [ "$need_caddy" = "1" ]; then
	caddy_fn="caddy-linux-$ARCH"
	log "正在下载带 cloudflare 模块的 Caddy（linux-$ARCH，自动选择线路，稍候）..."
	install_release_binary "$(release_asset "$caddy_fn")" "$CADDY_BIN" "$caddy_fn" "Caddy" \
		|| die "Caddy 下载、校验或启动检查失败。可预置一个带 cloudflare 模块的 caddy 到 $CADDY_BIN 后重试。"
else
	log "已有的 Caddy 已包含 cloudflare 模块"
fi
# checksums no longer needed; drop the temp + its EXIT trap (if we fetched one)
if [ -n "$SUMS_FILE" ]; then rm -f "$SUMS_FILE"; SUMS_FILE=""; trap on_install_exit EXIT; fi
setcap 'cap_net_bind_service=+ep' "$CADDY_BIN" || warn "setcap 失败；Caddy 绑定 :80/:443 可能需要 root"

# --- Caddy snippet + env + systemd unit --------------------------------------
# Protected sites live here, one <domain>.caddy each. The
# placeholder keeps `import sites/*.caddy` matching at least one file (an empty
# glob would fail Caddyfile adaptation).
install -d -m 0755 "$SITES_DIR"
if [ ! -e "$SITES_DIR/_placeholder.caddy" ]; then
	cat > "$SITES_DIR/_placeholder.caddy" <<'PH'
# AbuseGuard 受保护站点目录。
# 每个站点一个 <域名>.caddy 文件，并在站点块中 import abuseguard。
PH
	chmod 0644 "$SITES_DIR/_placeholder.caddy"
fi
caddy_env_token="$(sed -n 's/^CF_API_TOKEN=//p' "$CADDY_ENV" 2>/dev/null | head -n 1 || true)"
if [ -z "$caddy_env_token" ]; then
	caddy_pid="$(systemctl show -p MainPID --value caddy 2>/dev/null || true)"
	if [[ "$caddy_pid" =~ ^[1-9][0-9]*$ ]] && [ -r "/proc/$caddy_pid/environ" ]; then
		caddy_env_token="$(tr '\0' '\n' < "/proc/$caddy_pid/environ" | sed -n 's/^CF_API_TOKEN=//p' | head -n 1)"
	fi
	if [ -n "$caddy_env_token" ]; then
		printf 'CF_API_TOKEN=%s\n' "$caddy_env_token" > "$CADDY_ENV"
		chown root:caddy "$CADDY_ENV"; chmod 0640 "$CADDY_ENV"
		log "已将现有 Caddy 服务的 Cloudflare token 写入 $CADDY_ENV"
	fi
fi
if [ ! -f "$CADDY_ENV" ]; then
	printf 'CF_API_TOKEN=\n' > "$CADDY_ENV"; chown root:caddy "$CADDY_ENV"; chmod 0640 "$CADDY_ENV"
	log "已创建 $CADDY_ENV（可在面板中设置 CF_API_TOKEN）"
fi
# If a packaged Caddy unit exists (/lib/systemd/system/caddy.service), ours in
# /etc/systemd/system takes precedence and shadows it. Say so, since uninstall
# removes ours and the packaged one then needs re-enabling.
if [ "$PRE_CADDY_SVC" = 0 ] && [ -e /lib/systemd/system/caddy.service ]; then
	warn "检测到系统已有 Caddy 服务单元（/lib/systemd/system/caddy.service）。AbuseGuard 的单元会覆盖它；卸载后如需恢复原服务，请执行：sudo systemctl enable --now caddy"
fi
install -m 0644 "$SRC_DIR/assets/systemd/caddy.service" /etc/systemd/system/caddy.service

# --- Caddyfile (only if absent) ----------------------------------------------
# If the user already had a Caddyfile, back it up once so uninstall can restore
# their exact original config.
if [ "$PRE_CADDYFILE" = 1 ] && [ ! -e "$CADDY_ETC/Caddyfile.pre-abuseguard" ]; then
	cp -a "$CADDYFILE" "$CADDY_ETC/Caddyfile.pre-abuseguard"
	log "已备份原 Caddyfile 到 $CADDY_ETC/Caddyfile.pre-abuseguard"
fi
caddy_migration_source="$CADDYFILE"
if [ ! -f "$CADDYFILE" ]; then
	log "正在获取 Cloudflare IP 段用于 trusted_proxies..."
	CF_V4="$(curl -fsSL --max-time 15 https://www.cloudflare.com/ips-v4 2>/dev/null || true)"
	CF_V6="$(curl -fsSL --max-time 15 https://www.cloudflare.com/ips-v6 2>/dev/null || true)"
	# `|| true`: under `set -euo pipefail` a no-match grep exits 1 and would abort
	# the whole install here — before the fallback below ever runs.
	CF_RANGES="$(printf '%s\n%s\n' "$CF_V4" "$CF_V6" | grep -E '[0-9a-fA-F:.]+/[0-9]+' | tr '\n' ' ' | sed 's/  */ /g; s/ *$//' || true)"
	# Live fetch failed (slow/blocked network)? Fall back to the bundled snapshot
	# so trusted_proxies is never loopback-only behind Cloudflare — which would
	# make Caddy treat every visitor as a CF edge IP and ban Cloudflare itself.
	if [ -z "$CF_RANGES" ] && [ -f "$SRC_DIR/assets/caddy/cloudflare-ips.fallback" ]; then
		CF_RANGES="$(grep -E '[0-9a-fA-F:.]+/[0-9]+' "$SRC_DIR/assets/caddy/cloudflare-ips.fallback" | tr '\n' ' ' | sed 's/  */ /g; s/ *$//' || true)"
		[ -n "$CF_RANGES" ] && warn "未能实时获取 Cloudflare IP 段，已使用内置快照（可能过期）。若你在 Cloudflare 之后，请务必核对 $CADDYFILE 的 trusted_proxies——配置错误会封禁 Cloudflare 自身、导致站点整体不可用。"
	fi
	[ -n "$CF_RANGES" ] || warn "无法获取 Cloudflare IP 段（实时与内置快照均失败）；仅信任回环。若在 Cloudflare 之后，请手动补上 trusted_proxies，否则可能自我封禁。"
	cat > "$CADDYFILE" <<EOF
# 由 AbuseGuard install.sh 生成，可自由编辑。
#
# 全局块信任你的边缘代理，使 client_ip 为真实访客 IP（用于行为封禁）。
{
	servers {
		protocols h1 h2
		trusted_proxies static 127.0.0.1/8 ::1 ${CF_RANGES}
		trusted_proxies_strict
	}
}

# 引入一次 AbuseGuard 的日志/探测片段。
import ${SNIPPET}

# AbuseGuard 受保护站点（每个域名一个文件）。
import ${SITES_DIR}/*.caddy

# 安装器创建的仅回环自检站点，可安全删除。
# 它在不暴露任何东西的情况下验证 日志 + RustSentinel 链路是否正常。
http://127.0.0.1:8080 {
	bind 127.0.0.1
	import abuseguard
	respond "abuseguard test ok"
}

# 在 ${SITES_DIR}/<域名>.caddy 中添加受保护站点。
EOF
	log "已写入 $CADDYFILE"
else
	log "保留已有的 $CADDYFILE"
	caddy_migration_source="$(mktemp)"
	install -m 0644 "$CADDYFILE" "$caddy_migration_source"
	site_import="$SITES_DIR/*.caddy"
	# A pre-existing Caddyfile needs the named snippet before any protected
	# site can `import abuseguard`. Insert it before an existing sites import;
	# otherwise append it now and append the sites import immediately after.
	if ! awk -v snippet="$SNIPPET" '$1=="import" && $2==snippet { found=1 } END { exit !found }' "$caddy_migration_source"; then
		tmp="$(mktemp)"
		awk -v snippet="$SNIPPET" -v sites="$site_import" '
			!inserted && $1=="import" && $2==sites {
				print "# 引入一次 AbuseGuard 的日志/探测片段。"
				print "import " snippet
				print ""
				inserted=1
			}
			{ print }
			END {
				if (!inserted) {
					print ""
					print "# 引入一次 AbuseGuard 的日志/探测片段。"
					print "import " snippet
				}
			}
		' "$caddy_migration_source" > "$tmp" && cat "$tmp" > "$caddy_migration_source"
		rm -f "$tmp"
		log "已在现有 Caddyfile 中加入 import abuseguard.caddy"
	fi
	if ! awk -v sites="$site_import" '$1=="import" && $2==sites { found=1 } END { exit !found }' "$caddy_migration_source"; then
		printf '\n# AbuseGuard 受保护站点\nimport %s/*.caddy\n' "$SITES_DIR" >> "$caddy_migration_source"
		log "已在 Caddyfile 中加入 import sites/*.caddy"
	fi
fi

# Keep the canonical AbuseGuard Caddy layout warning-free after migrating old
# configs.  Caddy already forwards X-Forwarded-Host with this exact value.
normalize_caddy_file() {
	local file="$1"
	[ -f "$file" ] || return 0
	sed -i -E '/^[[:space:]]*header_up[[:space:]]+X-Forwarded-Host[[:space:]]+\{(host|http\.request\.host)\}[[:space:]]*$/d' "$file"
	"$CADDY_BIN" fmt --overwrite "$file" >/dev/null || { warn "无法格式化 Caddy 配置：$file"; return 1; }
}

# Compute stable anonymous site_id (`s_<8hex>`) matching util::site_id_for_domain.
caddy_site_id_for_domain() {
	local lower h=""
	lower="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')"
	if command -v sha256sum >/dev/null 2>&1; then
		h="$(printf '%s' "$lower" | sha256sum | awk '{print substr($1, 1, 8)}')"
	elif command -v openssl >/dev/null 2>&1; then
		h="$(printf '%s' "$lower" | openssl dgst -sha256 | awk '{print substr($NF, 1, 8)}')"
	fi
	[ "${#h}" -eq 8 ] || return 1
	printf 's_%s' "$h"
}

# Ensure a managed site file carries its stable anonymous site_id so upgraded
# G1 sites never collide in behavior-analysis windows.
ensure_site_id() {
	local file="$1" base domain sid tmp
	[ -f "$file" ] || return 0
	base="$(basename "$file")"
	[ "$base" != "_placeholder.caddy" ] || return 0
	case "$base" in *.caddy) ;; *) return 0 ;; esac
	grep -qE '^[[:space:]]*vars[[:space:]]+abuseguard_site_id[[:space:]]+s_[0-9a-f]{8}[[:space:]]*$' "$file" && return 0
	grep -qE '^[[:space:]]*import[[:space:]]+abuseguard[[:space:]]*$' "$file" || return 0
	domain="${base%.caddy}"
	sid="$(caddy_site_id_for_domain "$domain")" || {
		warn "无法为站点计算 site_id：$file"
		return 1
	}
	tmp="$(mktemp)"
	if ! awk -v sid="$sid" '
		!inserted && /^[[:space:]]*import[[:space:]]+abuseguard[[:space:]]*$/ {
			match($0, /^[[:space:]]*/)
			print substr($0, RSTART, RLENGTH) "vars abuseguard_site_id " sid
			inserted=1
		}
		{ print }
		END { if (!inserted) exit 1 }
	' "$file" > "$tmp"; then
		rm -f "$tmp"
		warn "无法为现有站点补齐 site_id：$file"
		return 1
	fi
	install -m 0644 "$tmp" "$file"
	rm -f "$tmp"
	log "已为现有站点补齐匿名 site_id（$sid）：$file"
}

# A conservative uninstall keeps managed site files but removes this import.
# Reinstalling must put those existing sites back under AbuseGuard protection
# and ensure every upgraded site carries its stable anonymous site_id.
ensure_site_protected() {
	local file="$1" tmp
	[ -f "$file" ] || return 0
	[ "$(basename "$file")" != "_placeholder.caddy" ] || return 0
	if ! grep -qE '^[[:space:]]*import[[:space:]]+abuseguard[[:space:]]*$' "$file"; then
		tmp="$(mktemp)"
		if ! awk '
			!inserted && /^[[:space:]]*[^#].*\{[[:space:]]*(#.*)?$/ {
				print
				match($0, /^[[:space:]]*/)
				print substr($0, RSTART, RLENGTH) "\timport abuseguard"
				inserted=1
				next
			}
			{ print }
			END { if (!inserted) exit 1 }
		' "$file" > "$tmp"; then
			rm -f "$tmp"
			warn "无法为现有站点恢复 AbuseGuard 防护：$file"
			return 1
		fi
		install -m 0644 "$tmp" "$file"
		rm -f "$tmp"
		log "已恢复现有站点的 AbuseGuard 防护：$file"
	fi
	ensure_site_id "$file"
}

# --- normalize sites into /etc/caddy/sites ----------------------------------
# Existing Caddy installs may keep ordinary reverse-proxy sites in the main
# Caddyfile, while old AbuseGuard releases wrote protection directives there.
# The canonical layout is one protected site per /etc/caddy/sites/<domain>.caddy,
# using the shared `import abuseguard` snippet.
#
# All normalization and migration work happens in a private candidate tree.
# The real Caddyfile and site files are changed only after the complete
# candidate validates, and are restored if the final installation step fails.
migration_abort() {
	local root="$1" source="$2" message="$3"
	cleanup_temp_tree "$root" || true
	[ "$source" = "$CADDYFILE" ] || rm -f -- "$source"
	die "$message"
}

migrate_caddy_sites() {
	local source="$1"
	local migrator="$SRC_DIR/scripts/migrate-caddy-sites.sh"
	local root candidate_etc candidate_source candidate_snippet candidate_sites out_root out_main out_sites domains
	local validation candidate_site domain target name backup_dir site_backup_dir had_main=0 snippet_existed=0 failed=0 count=0
	local -a site_candidates=() site_targets=() site_existed=()
	root="$(mktemp -d)"
	if [ ! -f "$migrator" ]; then
		migration_abort "$root" "$source" "缺少站点迁移器：$migrator"
	fi

	candidate_etc="$root/config"
	candidate_source="$candidate_etc/Caddyfile"
	candidate_snippet="$candidate_etc/abuseguard.caddy"
	candidate_sites="$candidate_etc/sites"
	out_root="$root/migrated"
	out_main="$out_root/Caddyfile"
	out_sites="$out_root/sites"
	domains="$out_root/domains"
	install -d -m 0700 "$candidate_etc" "$out_sites" || migration_abort "$root" "$source" "无法创建 Caddy 候选目录。"
	# Keep the candidate under the same /etc/caddy layout.  This preserves
	# relative imports such as `import ../common.conf` from a site file without
	# rewriting or interpreting arbitrary import paths.
	cp -aL -- "$CADDY_ETC/." "$candidate_etc/" || migration_abort "$root" "$source" "无法创建 Caddy 配置候选副本。"
	install -m 0644 "$source" "$candidate_source" || migration_abort "$root" "$source" "无法创建 Caddyfile 候选副本。"
	install -m 0644 "$SRC_DIR/assets/caddy/abuseguard.caddy" "$candidate_snippet" || migration_abort "$root" "$source" "无法创建 AbuseGuard 片段候选副本。"

	log "正在规范化 AbuseGuard Caddy 配置"
	if ! normalize_caddy_file "$candidate_source"; then
		migration_abort "$root" "$source" "无法格式化 Caddyfile 候选；原 Caddyfile 和站点文件未改动。"
	fi
	for candidate_site in "$candidate_sites"/*.caddy; do
		if ! ensure_site_protected "$candidate_site"; then
			migration_abort "$root" "$source" "无法恢复站点候选的 AbuseGuard 防护；原 Caddyfile 和站点文件未改动。"
		fi
		if ! normalize_caddy_file "$candidate_site"; then
			migration_abort "$root" "$source" "无法格式化站点候选；原 Caddyfile 和站点文件未改动。"
		fi
	done

	if ! ABUSEGUARD_MIGRATION_ENGINE="${STAGED_BIN:-${ABUSEGUARD_MIGRATION_ENGINE:-$ENGINE_BIN}}" \
		bash "$migrator" "$candidate_source" "$out_main" "$out_sites" "$candidate_sites" > "$domains"; then
		migration_abort "$root" "$source" "Caddy 站点无法按 AbuseGuard 标准结构迁移；原 Caddyfile 和站点文件未改动。"
	fi
	if ! normalize_caddy_file "$out_main"; then
		migration_abort "$root" "$source" "无法格式化迁移后的 Caddyfile 候选；原 Caddyfile 和站点文件未改动。"
	fi
	for candidate_site in "$out_sites"/*.caddy; do
		if ! ensure_site_id "$candidate_site"; then
			migration_abort "$root" "$source" "无法为迁移后的站点候选补齐 site_id；原 Caddyfile 和站点文件未改动。"
		fi
		if ! normalize_caddy_file "$candidate_site"; then
			migration_abort "$root" "$source" "无法格式化迁移后的站点候选；原 Caddyfile 和站点文件未改动。"
		fi
	done

	# Add generated sites to the candidate tree before validation, so the exact
	# tree that will be installed is what Caddy validates.
	while IFS= read -r domain; do
		[ -n "$domain" ] || continue
		target="$candidate_sites/$domain.caddy"
		if [ -e "$target" ] || [ -L "$target" ] || ! install -m 0644 "$out_sites/$domain.caddy" "$target"; then
			migration_abort "$root" "$source" "无法写入迁移后的候选站点文件；原 Caddyfile 和站点文件未改动。"
		fi
	done < "$domains"

	# Keep imports such as `common.conf` relative to /etc/caddy while replacing
	# only the canonical sites import with the candidate tree for validation.
	validation="$(mktemp "$CADDY_ETC/.Caddyfile.abuseguard-validate.XXXXXX")" || migration_abort "$root" "$source" "无法创建 Caddy 配置校验文件。"
	if ! awk -v snippet="$SNIPPET" -v staged_snippet="$candidate_snippet" \
		-v canonical="$SITES_DIR/*.caddy" -v staged="$candidate_sites/*.caddy" '
		$1 == "import" && $2 == snippet {
			print "import " staged_snippet
			snippet_replaced = 1
			next
		}
		$1 == "import" && ($2 == canonical || $2 == "sites/*.caddy" || $2 == "./sites/*.caddy") {
			print "import " staged
			sites_replaced = 1
			next
		}
		{ print }
		END {
			if (!sites_replaced) {
				print ""
				print "import " staged
			}
		}
	' "$out_main" > "$validation"; then
		rm -f -- "$validation"
		migration_abort "$root" "$source" "无法生成 Caddy 配置校验候选；原 Caddyfile 和站点文件未改动。"
	fi
	if ! validate_caddyfile "$validation" >/dev/null; then
		rm -f -- "$validation"
		migration_abort "$root" "$source" "迁移后的 Caddy 配置校验失败；原 Caddyfile 和站点文件未改动。"
	fi
	rm -f -- "$validation"

	# Back up every file that the commit may replace.  Non-Caddy files in the
	# sites directory are left in place and are never part of this transaction.
	backup_dir="$root/backup"
	local rollback_failed=0
	install -d -m 0700 "$backup_dir" || migration_abort "$root" "$source" "无法创建 Caddy 回滚备份。"
	site_backup_dir="$backup_dir/sites"
	install -d -m 0700 "$site_backup_dir" || migration_abort "$root" "$source" "无法创建站点回滚备份。"
	if [ -e "$SNIPPET" ] || [ -L "$SNIPPET" ]; then
		snippet_existed=1
		cp -a -- "$SNIPPET" "$backup_dir/abuseguard.caddy" || migration_abort "$root" "$source" "无法备份原 AbuseGuard 片段。"
	fi
	if [ -e "$CADDYFILE" ] || [ -L "$CADDYFILE" ]; then
		cp -a -- "$CADDYFILE" "$backup_dir/Caddyfile" || migration_abort "$root" "$source" "无法备份原 Caddyfile。"
		had_main=1
	fi
	while IFS= read -r -d '' candidate_site; do
		name="$(basename "$candidate_site")"
		target="$SITES_DIR/$name"
		site_candidates+=("$candidate_site")
		site_targets+=("$target")
		if [ -L "$target" ]; then
			migration_abort "$root" "$source" "站点文件是符号链接，无法安全提交迁移：$target"
		fi
		if [ -e "$target" ] || [ -L "$target" ]; then
			site_existed+=(1)
			cp -a -- "$target" "$site_backup_dir/$name" || migration_abort "$root" "$source" "无法备份原站点文件：$target"
		else
			site_existed+=(0)
		fi
	done < <(find "$candidate_sites" -maxdepth 1 -type f -name '*.caddy' -print0)

	if [ "$failed" = 0 ]; then
		if ! install -m 0644 "$candidate_snippet" "$SNIPPET"; then
			failed=1
		fi
	fi
	if [ "$failed" = 0 ]; then
		for ((i = 0; i < ${#site_candidates[@]}; i++)); do
			if ! install -m 0644 "${site_candidates[i]}" "${site_targets[i]}"; then
				failed=1
				break
			fi
		done
	fi
	if [ "$failed" = 0 ] && ! install -m 0644 "$out_main" "$CADDYFILE"; then
		failed=1
	fi

	if [ "$failed" != 0 ]; then
		# Restore the main file and every site touched above, including files
		# from a partially completed site loop.
		rm -f -- "$SNIPPET"
		rm -f -- "$CADDYFILE"
		if [ "$snippet_existed" = 1 ] && ! cp -a -- "$backup_dir/abuseguard.caddy" "$SNIPPET"; then rollback_failed=1; fi
		if [ "$had_main" = 1 ] && ! cp -a -- "$backup_dir/Caddyfile" "$CADDYFILE"; then rollback_failed=1; fi
		for ((i = 0; i < ${#site_targets[@]}; i++)); do
			rm -f -- "${site_targets[i]}"
			if [ "${site_existed[i]}" = 1 ]; then
				if ! cp -a -- "$site_backup_dir/$(basename "${site_targets[i]}")" "${site_targets[i]}"; then rollback_failed=1; fi
			fi
		done
		if [ "$rollback_failed" = 1 ]; then
			[ "$source" = "$CADDYFILE" ] || rm -f -- "$source"
			die "无法完整回滚迁移后的 Caddy 文件；回滚备份保留在 $root。"
		fi
		migration_abort "$root" "$source" "无法安装迁移后的 Caddy 文件；已回滚原 Caddyfile 和站点文件。"
	fi

	while IFS= read -r domain; do
		[ -n "$domain" ] || continue
		log "已迁移受保护站点：$SITES_DIR/$domain.caddy"
		count=$((count + 1))
	done < "$domains"
	[ "$count" = 0 ] || log "已按 AbuseGuard 标准结构迁移 $count 个站点"
	cleanup_temp_tree "$root" || true
	[ "$source" = "$CADDYFILE" ] || rm -f -- "$source"
}
migrate_caddy_sites "$caddy_migration_source"

# Root-side Caddy validation above may create the access log first. Always
# repair ownership/mode to caddy:abuseguard 0640 (matching setgid $LOG_DIR)
# without truncating an existing log or following symlinks/hardlinks.
repair_caddy_log_permissions "$LOG_DIR" all
elif [ "$PROXY_MODE" = nginx ]; then
	setup_nginx_proxy
else
	log "无反代模式：跳过 Caddy / Nginx 安装与站点配置"
fi


# --- systemd timers + panel --------------------------------------------------
install -m 0644 "$SRC_DIR/assets/systemd/caddy-abuseguard-sync.timer"         /etc/systemd/system/
install -m 0644 "$SRC_DIR/assets/systemd/caddy-abuseguard-firewall.service"   /etc/systemd/system/
install -m 0644 "$SRC_DIR/assets/systemd/caddy-abuseguard-analyze.service"    /etc/systemd/system/
# Installed disabled by default (opt-in once cloudflare.enabled=true is configured).
install -m 0644 "$SRC_DIR/assets/systemd/caddy-abuseguard-cloudflare.service" /etc/systemd/system/
install -m 0644 "$SRC_DIR/assets/systemd/caddy-abuseguard-cloudflare.timer"   /etc/systemd/system/
stage_panel

# --- optional interactive setup ----------------------------------------------
if [ "$PROXY_MODE" = none ]; then
	:
elif [ "$UPDATE_MODE" = 1 ] && [ "$PROXY_UPGRADE_FROM_NONE" = 0 ]; then
	log "更新模式：保留现有 Cloudflare token，跳过密钥询问"
elif [ -z "${ABUSEGUARD_NONINTERACTIVE:-}" ] && { exec 3</dev/tty; } 2>/dev/null; then
	echo
	log "可选配置（可稍后随时用 ag 面板设置）"
	printf '  现在设置 Cloudflare API token 吗？（用于自动签发 TLS 证书）[y/N] '
	IFS= read -r ans <&3 || ans=""
	case "$ans" in
		[yY]|[yY][eE][sS])
			printf '    请粘贴 Cloudflare API token（回车确认）: '
			IFS= read -r cf_token <&3 || cf_token=""
			if [ -n "$cf_token" ]; then
				if [ "$PROXY_MODE" = caddy ]; then
					printf 'CF_API_TOKEN=%s\n' "$cf_token" > "$CADDY_ENV"
					chown root:caddy "$CADDY_ENV"; chmod 0640 "$CADDY_ENV"
				else
					nginx_save_token "$cf_token" \
						|| die "无法保存 Cloudflare token（$AG_NGINX_CF_CREDENTIALS）；安装未完成。"
				fi
				log "已保存 Cloudflare token"
			else
				log "未输入，跳过 Cloudflare token"
			fi ;;
		*) log "跳过 Cloudflare token" ;;
	esac
	exec 3<&-
else
	log "非交互运行：跳过密钥询问（稍后用 ag 面板设置）"
fi

# --- validate + enable -------------------------------------------------------
if [ "$PROXY_MODE" = caddy ]; then
	log "正在校验 Caddyfile"
	validate_caddyfile "$CADDYFILE" >/dev/null || die "Caddyfile 校验失败。"
elif [ "$PROXY_MODE" = nginx ]; then
	log "正在校验 Nginx 配置"
	nginx_validate || die "Nginx 配置校验失败。"
fi
if [ "$PROXY_UPGRADE_FROM_NONE" = 1 ]; then
	PROXY_UPGRADE_ROLLBACK_DIR="$(mktemp -d)" || die "无法创建反代升级回滚目录。"
	cp -a -- "$MODE_FILE" "$PROXY_UPGRADE_ROLLBACK_DIR/web-server" \
		|| die "无法备份原代理模式记录。"
	if [ -f "$INSTALL_MANIFEST" ] && [ ! -L "$INSTALL_MANIFEST" ]; then
		cp -a -- "$INSTALL_MANIFEST" "$PROXY_UPGRADE_ROLLBACK_DIR/install-manifest" \
			|| die "无法备份原安装清单。"
	fi
	PROXY_UPGRADE_COMMITTED=1
	write_mode_record 1
	manifest_dir_mode="$(stat -c '%a' -- "$CONF_DIR" 2>/dev/null || true)"
	if [ -d "$CONF_DIR" ] && [ ! -L "$CONF_DIR" ] && [ -O "$CONF_DIR" ] \
		&& [[ "$manifest_dir_mode" =~ ^[0-7]{3,4}$ ]] && (( (8#$manifest_dir_mode & 8#022) == 0 )); then
		manifest_tmp="$(mktemp "$CONF_DIR/.install-manifest.XXXXXX")" || die "无法更新安装清单。"
		if ! (
			cat > "$manifest_tmp" <<EOF || exit 1
version=1
web_server=$PROXY_MODE
caddy_bin_preexisting=$PRE_CADDY_BIN
caddy_service_preexisting=$PRE_CADDY_SVC
caddy_user_preexisting=$PRE_CADDY_USER
abuseguard_user_preexisting=$PRE_AG_USER
caddyfile_preexisting=$PRE_CADDYFILE
caddy_etc_preexisting=$PRE_CADDY_ETC
log_dir_preexisting=$PRE_LOG_DIR
caddy_lib_preexisting=$PRE_CADDY_LIB
EOF
			chown root:root "$manifest_tmp" && chmod 0640 "$manifest_tmp" \
				&& mv -f -- "$manifest_tmp" "$INSTALL_MANIFEST"
		); then
			rm -f -- "$manifest_tmp"
			die "无法保存升级后的安装清单。"
		fi
		log "已更新安装清单（web_server=$PROXY_MODE）"
	fi
fi
commit_rustsentinel
commit_engine
commit_panel
# The new policy and sync units run `policy-apply`, which only the new engine
# provides. Install and back them up only after the engine swap, so an ordinary
# failure restores a compatible engine+unit+helper triple.
UNIT_ROLLBACK_DIR="$(mktemp -d)" || die "无法创建策略服务回滚目录。"
: > "$UNIT_ROLLBACK_DIR/manifest"
for unit in caddy-abuseguard-policy.service caddy-abuseguard-sync.service; do
	if [ -e "$POLICY_UNIT_DIR/$unit" ]; then
		cp -a -- "$POLICY_UNIT_DIR/$unit" "$UNIT_ROLLBACK_DIR/$unit.present" \
			|| die "无法备份 $POLICY_UNIT_DIR/$unit。"
		printf 'present %s\n' "$unit" >> "$UNIT_ROLLBACK_DIR/manifest"
	else
		printf 'absent %s\n' "$unit" >> "$UNIT_ROLLBACK_DIR/manifest"
	fi
done
install -m 0644 "$SRC_DIR/assets/systemd/caddy-abuseguard-policy.service" "$POLICY_UNIT_DIR/caddy-abuseguard-policy.service" \
	|| die "无法安装策略服务单元。"
install -m 0644 "$SRC_DIR/assets/systemd/caddy-abuseguard-sync.service" "$POLICY_UNIT_DIR/caddy-abuseguard-sync.service" \
	|| die "无法安装同步服务单元。"
log "引擎已更新；正在应用新策略"

systemctl daemon-reload
systemctl enable caddy-abuseguard-policy.service >/dev/null 2>&1 \
	|| die "无法启用开机策略恢复（caddy-abuseguard-policy.service）。"
log "正在启用 AbuseGuard 防火墙并设置开机恢复"
"$PANEL_BIN" --firewall-apply || die "防火墙接管失败，安装未完成。请检查上方错误后重试。"
log "正在应用原生白名单/情报策略并生成 RustSentinel 配置"
"$ENGINE_BIN" policy-apply || die "原生白名单/情报策略应用失败，安装未完成。请检查上方错误后重试。"
log "正在启用并启动服务"
if [ "$PROXY_MODE" = caddy ]; then
	systemctl enable caddy >/dev/null 2>&1 || true
	systemctl reload caddy >/dev/null 2>&1 || systemctl restart caddy || die "caddy 启动失败（查看：journalctl -u caddy）"
elif [ "$PROXY_MODE" = nginx ]; then
	if systemctl is-active --quiet nginx; then
		nginx_reload || die "Nginx 重载失败（查看：journalctl -u nginx）；安装未完成。"
	else
		systemctl start nginx || die "nginx 启动失败（查看：journalctl -u nginx）"
	fi
	systemctl is-active --quiet nginx || die "nginx 未处于运行状态；安装未完成。"
	systemctl enable nginx >/dev/null 2>&1 || warn "警告：无法让 nginx 开机自启。"
fi
verify_rustsentinel_ready
cleanup_legacy_artifacts
# Only now is the cutover usable; before this point a failure restores the old
# engine+config. Reclaim the rollback copy without waiting for the EXIT trap
# (the interactive path execs the panel, which skips EXIT traps).
INSTALL_COMPLETE=1
discard_panel_stage
[ -z "$ENGINE_BACKUP" ] || rm -f -- "$ENGINE_BACKUP"
ENGINE_BACKUP=""
cleanup_rustsentinel_rollback
[ -z "$UNIT_ROLLBACK_DIR" ] || rm -rf -- "$UNIT_ROLLBACK_DIR"
UNIT_ROLLBACK_DIR=""
[ -z "$PROXY_UPGRADE_ROLLBACK_DIR" ] || rm -rf -- "$PROXY_UPGRADE_ROLLBACK_DIR"
PROXY_UPGRADE_ROLLBACK_DIR=""
PROXY_UPGRADE_COMMITTED=0
cleanup_rustsentinel_stage
systemctl enable caddy-abuseguard-sync.timer >/dev/null 2>&1 || true
systemctl restart caddy-abuseguard-sync.timer >/dev/null 2>&1 || true
if systemctl is-active --quiet caddy-abuseguard-cloudflare.timer 2>/dev/null; then
	systemctl restart caddy-abuseguard-cloudflare.timer >/dev/null 2>&1 || true
fi
if [ "$PROXY_MODE" != none ]; then
	if ! systemctl enable --now caddy-abuseguard-analyze.service >/dev/null 2>&1 \
		|| ! systemctl restart caddy-abuseguard-analyze.service >/dev/null 2>&1; then
		warn "警告：caddy-abuseguard-analyze.service（Shadow 行为分析器）未能正常启动（查看：journalctl -u caddy-abuseguard-analyze）。"
	fi
else
	systemctl disable --now caddy-abuseguard-analyze.service >/dev/null 2>&1 || true
fi

log "AbuseGuard 安装完成。"
if [ "$PROXY_MODE" = none ]; then
	log "已启用 RustSentinel（SSH 指数退避封禁、IPv6 /64，全端口拦截）、nftables 防火墙与第三方威胁情报内核拦截（未安装反向代理）。"
	log "外部修改白名单后运行：sudo ag --policy-apply"
cat <<EOF

  文件位置：
    白名单:       $CONF_DIR/whitelist
    配置:         $CONF_DIR/config.json
    防火墙规则:   $CONF_DIR/firewall.nft（开机恢复）
    情报快照:     $CONF_DIR/intel.nft（开机恢复）

  如需日后启用反向代理，请在 ag 面板「站点与证书」中直接安装 Caddy 或 Nginx，
  或运行：sudo ./install.sh --proxy=caddy（或 --proxy=nginx）。

EOF
elif [ "$PROXY_MODE" = caddy ]; then
	log "已启用 RustSentinel（Web + SSH 指数退避封禁、IPv6 /64，全端口拦截）与第三方威胁情报内核拦截。"
	log "外部修改白名单后运行：sudo ag --policy-apply"
cat <<EOF

  文件位置：
    Caddyfile:    $CADDYFILE
    白名单:       $CONF_DIR/whitelist
    配置:         $CONF_DIR/config.json
    情报快照:     $CONF_DIR/intel.nft（开机恢复）
    访问日志:     $LOG_DIR/abuseguard-access.json

  在 $SITES_DIR/<域名>.caddy 中添加受保护站点（站点块内放
  'import abuseguard'），然后执行：sudo systemctl reload caddy || sudo systemctl restart caddy

安全提示：Caddy 本身不提供鉴权。凡是你对外暴露的站点，除非自行加鉴权，
否则都是公开的。安装器自带的自检站点只绑定 127.0.0.1。

EOF
else
	log "已启用 RustSentinel（Web + SSH 指数退避封禁、IPv6 /64，全端口拦截）与第三方威胁情报内核拦截。"
	log "外部修改白名单后运行：sudo ag --policy-apply"
	nginx_token_state="未设置（添加站点前请在 ag 中设置 Cloudflare token）"
	if nginx_token_is_set; then
		nginx_token_state="已设置（$AG_NGINX_CF_CREDENTIALS，root:root 0600）"
	fi
cat <<EOF

  文件位置：
    Nginx 主配置: $NGINX_HTTP_CONF
    受保护站点:   $NGINX_SITES_AVAILABLE/abuseguard-<域名>.conf
    白名单:       $CONF_DIR/whitelist
    配置:         $CONF_DIR/config.json
    情报快照:     $CONF_DIR/intel.nft（开机恢复）
    访问日志:     $NGINX_ACCESS_LOG
    Cloudflare:   $nginx_token_state

  在 ag 面板中添加受保护站点；证书通过 Cloudflare DNS-01 自动签发。
  手动重载：sudo systemctl reload nginx
  安装器自带的自检站点只绑定 127.0.0.1:8080，不开放 80 端口。

安全提示：Nginx 本身不提供鉴权。凡是你对外暴露的站点，除非自行加鉴权，
否则都是公开的。

EOF
fi

# On an interactive terminal, drop straight into the control panel; otherwise
# just leave the summary above and tell the user how to open it.
if [ "$UPDATE_MODE" = 0 ] && [ -z "${ABUSEGUARD_NONINTERACTIVE:-}" ] && { : </dev/tty; } 2>/dev/null; then
	echo
	log "即将进入控制面板（下次可随时运行：ag）..."
	sleep 1
	exec "$PANEL_BIN" </dev/tty
fi
echo
log "运行 ag 打开控制面板。"
