#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PANEL="$ROOT/abuseguard.sh"
TMP="$(mktemp -d)"
PANEL_SOURCE="$TMP/panel-source.sh"
FIFO="$TMP/input"

cleanup() {
	rm -f -- "$FIFO"
	rm -f -- "$PANEL_SOURCE"
	rm -f -- "$TMP/web-server"
	rm -f -- "$TMP/nginx-runtime.sh"
	rmdir -- "$TMP"
}
trap cleanup EXIT

grep -qx 'PANEL_REFRESH_SECONDS=1800' "$PANEL"

# Source only the function definitions, shorten the production timeout, and
# keep stdin open without sending a choice. The menu must return for a redraw
# before the holder closes the pipe two seconds later.
awk '/^# The panel needs root/{exit} {print}' "$PANEL" |
	sed 's/^PANEL_REFRESH_SECONDS=1800$/PANEL_REFRESH_SECONDS=0.1/' > "$PANEL_SOURCE"

result="$(
	timeout 1 bash --noprofile --norc -c '
		set -uo pipefail
		source "$1"
		header() { :; }
		panel_section() { :; }
		panel_option() { :; }
		panel_footer() { :; }
		mkfifo "$2"
		( exec 3>"$2"; sleep 2 ) &
		holder=$!
		menu < "$2" >/dev/null 2>&1
		kill "$holder" 2>/dev/null || true
		wait "$holder" 2>/dev/null || true
		printf "refreshed\n"
	' _ "$PANEL_SOURCE" "$FIFO"
)"

[ "$result" = refreshed ]

selected="$(
	bash --noprofile --norc -c '
		set -uo pipefail
		source "$1"
		header() { :; }
		panel_section() { :; }
		panel_option() { :; }
		panel_footer() { :; }
		act_status() { printf "selected\n"; }
		printf "1\n" | menu
	' _ "$PANEL_SOURCE"
)"
[ "${selected##*$'\n'}" = selected ]

# Exercise the public navigation paths with all actions replaced by doubles.
# In particular, visiting a category or returning must never run an action.
navigation="$(
	timeout 5 bash --noprofile --norc -s -- "$PANEL_SOURCE" "$TMP" <<'NAVIGATION'
set -euo pipefail
source "$1"
WEB_SERVER_FILE="$2/web-server"
NGINX_RUNTIME="$2/nginx-runtime.sh"
printf 'caddy\n' > "$WEB_SERVER_FILE"
header() { :; }
panel_start() { :; }
panel_title() { :; }
panel_section() { :; }
panel_row() { :; }
panel_option() { :; }
panel_footer() { :; }
pause() { :; }
sites_lines() { :; }
cf_is_set() { return 1; }
firewall_running() { return 0; }
firewall_ports() { :; }
firewall_check_conflicts() { :; }
systemctl() { :; }
nft() { if [ "$*" = '-a list ruleset' ]; then echo 'action:rules'; fi; }
act_status() { echo 'action:status'; }
act_cftoken() { echo 'action:cftoken'; }
firewall_change_port() { echo "action:port-$1"; }
act_banned() { echo 'action:banned'; }
act_ban() { echo 'action:ban'; }
act_unban() { echo 'action:unban'; }
act_whitelist() { echo 'action:whitelist'; }
firewall_apply() { echo 'action:apply'; }
firewall_policy_load() { fw_ipv4_in=1; fw_ipv6_in=0; }
firewall_toggle_family() { echo "action:family-$1"; }
act_sync() { echo 'action:sync'; }
act_logs() { echo 'action:logs'; }
ssh_current_ports() { echo 22; }
ssh_auth_state() { echo on; }
root_password_login_ready() { return 0; }
act_ssh_port() { echo 'action:ssh-port'; }
act_ssh_auth() { echo "action:ssh-$1"; }
act_ssh_key_add() { echo 'action:ssh-key-add'; }
act_ssh_key_remove() { echo 'action:ssh-key-remove'; }
act_ssh_password() { echo 'action:ssh-password'; }
act_update() { echo 'action:update'; }
act_uninstall() { echo 'action:uninstall'; }
printf '1\n' | menu
printf '2\n3\n0\n' | menu
printf '3\n1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n0\n' | menu
printf '4\n1\n2\n3\n4\n5\n6\n0\n' | menu
printf '5\n1\n0\n' | menu
printf '6\n1\n2\n3\n0\n' | menu
for category in 2 3 4 5 6; do
	printf '%s\n0\n' "$category" | menu
done
for screen in act_sites act_firewall act_ssh act_intel act_system; do
	"$screen" </dev/null || true
done
NAVIGATION
)"
actions="$(printf '%s\n' "$navigation" | sed -n 's/^action://p')"
expected=$'status\ncftoken\nport-open\nport-close\nfamily-ipv4\nfamily-ipv6\nbanned\nban\nunban\nwhitelist\nrules\napply\nssh-port\nssh-passwordauthentication\nssh-pubkeyauthentication\nssh-key-add\nssh-key-remove\nssh-password\nsync\nlogs\nupdate\nuninstall'
[ "$actions" = "$expected" ] || { printf 'unexpected menu actions:\n%s\n' "$actions" >&2; exit 1; }

# The firewall page must resolve the intel table from a terse ruleset listing:
# present = running, absent = actionable hint, unreadable = access error.
firewall_status="$(
	bash --noprofile --norc -s -- "$PANEL_SOURCE" <<'FIREWALL'
set -euo pipefail
source "$1"
firewall_policy_load() { fw_ipv4_in=1; fw_ipv6_in=0; }
firewall_running() { return 0; }
firewall_ports() { :; }
firewall_check_conflicts() { :; }
intel_applied_count() { echo 107018; }
systemctl() { return 1; }
pause() { :; }
panel_start() { :; }
panel_sep() { :; }
panel_pair() { :; }
panel_footer() { :; }
panel_row() { printf '%s\n' "$1" | sed $'s/\033\\[[0-9;]*m//g'; }
MODE=present
nft() {
	case "$MODE:$*" in
		present:'-t list ruleset') printf 'table inet caddy_abuseguard_intel {\n}\n' ;;
		absent:'-t list ruleset') printf 'table inet other {\n}\n' ;;
		fail:'-t list ruleset') return 1 ;;
		comment:'-t list ruleset') printf 'table inet foreign {\n\tchain input {\n\t\ttype filter hook input priority 0; policy accept;\n\t\ttcp dport 80 accept comment "table inet caddy_abuseguard_intel { stale note"\n\t}\n}\n' ;;
		*) return 0 ;;
	esac
}
# Here-string avoids a producer SIGPIPE when act_firewall returns before reading.
render() { act_firewall <<< '0'; }
render
printf '%s\n' '=== absent ==='
MODE=absent; render
printf '%s\n' '=== fail ==='
MODE=fail; render
printf '%s\n' '=== comment ==='
MODE=comment; render
FIREWALL
)"
present_out="${firewall_status%%=== absent ===*}"
absent_out="${firewall_status#*=== absent ===}"; absent_out="${absent_out%%=== fail ===*}"
fail_out="${firewall_status#*=== fail ===}"
printf '%s\n' "$present_out" | grep -F '情报拦截' | grep -F '运行中（107,018 条）' >/dev/null
printf '%s\n' "$absent_out" | grep -F '情报拦截' | grep -F '未应用（sudo ag --policy-apply）' >/dev/null
printf '%s\n' "$fail_out" | grep -F '无法访问 nftables。' >/dev/null
comment_out="${firewall_status#*=== comment ===}"
printf '%s\n' "$comment_out" | grep -F '情报拦截' | grep -F '未应用（sudo ag --policy-apply）' >/dev/null

# Preserve long Chinese text and align paired actions without box borders.
bash --noprofile --norc -s -- "$PANEL_SOURCE" "$TMP" <<'LAYOUT'
set -euo pipefail
source "$1"
WEB_SERVER_FILE="$2/web-server"
NGINX_RUNTIME="$2/nginx-runtime.sh"
printf 'caddy\n' > "$WEB_SERVER_FILE"
sample='中文对齐与长文本换行测试：TCP443,63052,33121；UDP443,58209；完整保留内容。'
rows="$(panel_row "${C_G}${sample}${C_0}" | sed $'s/\033\\[[0-9;]*m//g')"
while IFS= read -r row; do
	[ "$(printf '%s' "$row" | LC_ALL=C.UTF-8 wc -L)" -le "$PANEL_WIDTH" ]
done <<< "$rows"
joined="$(printf '%s\n' "$rows" | sed 's/^  //' | tr -d '\n')"
[ "$joined" = "$sample" ]
pair="$(panel_pair 3 "IPv4 入站  ${C_G}已开启${C_0}" 4 "IPv6 入站  ${C_D}已关闭${C_0}" | sed $'s/\033\\[[0-9;]*m//g')"
[ "$(printf '%s\n' "$pair" | wc -l)" -eq 2 ]
[ "$(printf '%s\n' "$pair" | sed -n '1p' | sed -E 's/^ +//; s/ +/ /g')" = '3. IPv4 入站 已开启' ]
[ "$(printf '%s\n' "$pair" | sed -n '2p' | sed -E 's/^ +//; s/ +/ /g')" = '4. IPv6 入站 已关闭' ]

kv1="$(panel_kv "防护状态" "正常" | sed $'s/\033\\[[0-9;]*m//g')"
kv2="$(panel_kv "SSH 端口" "22" | sed $'s/\033\\[[0-9;]*m//g')"
[ "$(printf '%s' "${kv1%%:*}" | LC_ALL=C.UTF-8 wc -L)" -eq 12 ]
[ "$(printf '%s' "${kv2%%:*}" | LC_ALL=C.UTF-8 wc -L)" -eq 12 ]
case "$kv1" in *"防护状态"*"正常"*) ;; *) exit 1 ;; esac
case "$kv2" in *"SSH 端口"*"22"*) ;; *) exit 1 ;; esac

sep="$(panel_sep)"
[ "$(printf '%s' "$sep" | LC_ALL=C.UTF-8 wc -L)" -eq 74 ]
[ -z "$(printf '%s' "$sep" | tr -d ' =')" ]

opt="$(panel_option 1 "运行概览" | sed $'s/\033\\[[0-9;]*m//g')"
[ "$(printf '%s' "$opt" | sed -E 's/^ +//; s/ +/ /g')" = '1. 运行概览' ]

footer="$(panel_footer "返回首页" | sed $'s/\033\\[[0-9;]*m//g')"
[ "$(printf '%s\n' "$footer" | wc -l)" -eq 2 ]
[ "$(printf '%s\n' "$footer" | sed -n '1p' | sed -E 's/^ +//; s/ +/ /g')" = '0. 返回首页' ]
[ "$(printf '%s\n' "$footer" | sed -n '2p' | LC_ALL=C.UTF-8 wc -L)" -eq 74 ]

[ "$(thousands 1407)" = 1,407 ]
[ "$(thousands 95627)" = 95,627 ]

# Render the overview once with data doubles: grouping, column alignment,
# colored states and the fallbacks for missing jails and disabled timers.
panel_start() { :; }
panel_pause() { :; }
sites_lines() { printf '%s\t%s\n' "example.com" "127.0.0.1:3000"; }
panel_status_snapshot() {
	cat <<'JSON'
{"schema_version":2,"backend":"caddy","services":{"proxy":"inactive","sentinel":"active"},"timers":{"sync":{"state":"active","next":"Tue 2026-11-04 03:00:00 CST"}},"jails":{"web":158,"sshd":null,"manual":0}}
JSON
}
status="$(act_status | sed $'s/\033\\[[0-9;]*m//g')"
count_rows="$(printf '%s\n' "$status" | grep -E '^ +(web|sshd|manual) +[0-9]+$')"
# Every count row must end in the same column: 3 leading + 24 label + 7 count.
[ "$(printf '%s\n' "$count_rows" | awk '{print length($0)}' | sort -u)" = 34 ]
[ "$(printf '%s\n' "$count_rows" | wc -l)" -eq 2 ]
[ "$(printf '%s\n' "$status" | grep -cE 'sshd +未知' || true)" -eq 1 ]
[ "$(printf '%s\n' "$status" | grep -cE 'caddy +未运行' || true)" -eq 1 ]
[ "$(printf '%s\n' "$status" | grep -cE 'rustsentinel +运行中' || true)" -eq 1 ]
[ "$(printf '%s\n' "$status" | grep -cE 'example\.com +→ 127\.0\.0\.1:3000' || true)" -eq 1 ]
[ "$(printf '%s\n' "$status" | grep -cE '威胁情报同步 +已启用（下次 Tue 2026-11-04 03:00:00 CST）' || true)" -eq 1 ]
for h in 服务 站点 封禁; do
	[ "$(printf '%s\n' "$status" | grep -cE "^ +$h\$" || true)" -eq 1 ]
done
[ "$(printf '%s\n' "$status" | grep -c '===' || true)" -eq 2 ]
LAYOUT

# An nginx installation must report the nginx service, the real Certbot renewal
# timer and local certificate state, and must never advertise Caddy auto-HTTPS.
nginx_view="$(
	bash --noprofile --norc -s -- "$PANEL_SOURCE" "$TMP" <<'NGINX'
set -euo pipefail
source "$1"
WEB_SERVER_FILE="$2/web-server"
NGINX_RUNTIME="$2/nginx-runtime.sh"
NGINX_RUNTIME_LOADED=0
printf 'nginx\n' > "$WEB_SERVER_FILE"
cat > "$NGINX_RUNTIME" <<'RUNTIME'
nginx_sites_lines() { printf 'shop.example.com\t127.0.0.1:3000\n'; }
nginx_token_is_set() { return 1; }
nginx_certificate_status() { echo 'shop.example.com 证书有效至 2027-01-30（剩 76 天）'; }
nginx_add_site() { return 0; }
nginx_delete_site() { return 0; }
nginx_save_token() { return 0; }
RUNTIME
panel_start() { :; }
panel_sep() { :; }
panel_option() { :; }
panel_footer() { :; }
panel_pause() { :; }
pause() { :; }
panel_row() { printf '%s\n' "$1" | sed $'s/\033\\[[0-9;]*m//g'; }
ENGINE=:
panel_status_snapshot() {
	cat <<'JSON'
{"schema_version":2,"backend":"nginx","services":{"proxy":"active","sentinel":"active"},"banned_total":0,"firewall_table_present":true,"intel_table_present":true}
JSON
}
systemctl() { return 1; }
journalctl() { printf '%s\n' "$*"; }
ssh_current_ports() { echo 22; }
firewall_running() { return 0; }
intel_table_present() { return 0; }
header
printf '%s\n' '=== status ==='
printf '0\n' | act_status
printf '%s\n' '=== sites ==='
printf '0\n' | act_sites
printf '%s\n' '=== logs ==='
act_logs
NGINX
)"
header_view="${nginx_view%%=== status ===*}"
printf '%s\n' "$header_view" | grep -F '正常（Nginx / RustSentinel / 防火墙）' >/dev/null
if printf '%s\n' "$header_view" | grep -F 'Caddy' >/dev/null; then exit 1; fi
status_view="${nginx_view#*=== status ===}"; status_view="${status_view%%=== sites ===*}"
printf '%s\n' "$status_view" | grep -E '^ +nginx +运行中$' >/dev/null
if printf '%s\n' "$status_view" | grep -E '^ +caddy +' >/dev/null; then exit 1; fi
printf '%s\n' "$status_view" | grep -E '^ +证书自动续期 ' >/dev/null
printf '%s\n' "$status_view" | grep -F 'shop.example.com 证书有效至 2027-01-30（剩 76 天）' >/dev/null
sites_view="${nginx_view#*=== sites ===}"; sites_view="${sites_view%%=== logs ===*}"
printf '%s\n' "$sites_view" | grep -F '未配置 API Token' >/dev/null
if printf '%s\n' "$sites_view" | grep -F 'Caddy 自动 HTTPS' >/dev/null; then exit 1; fi
logs_view="${nginx_view#*=== logs ===}"
printf '%s\n' "$logs_view" | grep -F -- '-u nginx' >/dev/null
printf '%s\n' "$logs_view" | grep -F -- '-u certbot' >/dev/null
if printf '%s\n' "$logs_view" | grep -F -- '-u caddy' >/dev/null; then exit 1; fi

# A none-mode installation must report healthy host protection without a proxy,
# hide the web jail/proxy logs, refuse site edits, and offer proxy install.
none_view="$(
	bash --noprofile --norc -s -- "$PANEL_SOURCE" "$TMP" <<'NONE'
set -euo pipefail
source "$1"
WEB_SERVER_FILE="$2/web-server"
printf 'none\n' > "$WEB_SERVER_FILE"
panel_start() { :; }
panel_sep() { :; }
panel_option() { printf 'OPT %s %s\n' "$1" "$2"; }
panel_footer() { :; }
panel_pause() { :; }
pause() { :; }
panel_row() { printf '%s\n' "$1" | sed $'s/\033\\[[0-9;]*m//g'; }
ENGINE=:
panel_status_snapshot() {
	cat <<'JSON'
{"schema_version":2,"backend":"none","services":{"proxy":null,"sentinel":"active"},"jails":{"sshd":2,"web":null,"manual":0},"banned_total":2,"firewall_table_present":true,"intel_table_present":true}
JSON
}
systemctl() { return 1; }
journalctl() { printf '%s\n' "$*"; }
ssh_current_ports() { echo 22; }
firewall_running() { return 0; }
intel_table_present() { return 0; }
header
printf '%s\n' '=== status ==='
printf '0\n' | act_status
printf '%s\n' '=== sites ==='
printf '0\n' | act_sites
printf '%s\n' '=== logs ==='
act_logs
printf '%s\n' '=== site-add ==='
if tui_action site-add example.com 127.0.0.1:8080; then exit 1; fi
NONE
)"
none_hdr="${none_view%%=== status ===*}"
printf '%s\n' "$none_hdr" | grep -F '正常（RustSentinel / 防火墙 / 威胁情报）' >/dev/null
printf '%s\n' "$none_hdr" | grep -F '未装反代（可补装）' >/dev/null
none_st="${none_view#*=== status ===}"; none_st="${none_st%%=== sites ===*}"
printf '%s\n' "$none_st" | grep -F '未安装（仅主机防护）' >/dev/null
if printf '%s\n' "$none_st" | grep -E '^ +web +' >/dev/null; then exit 1; fi
none_sites="${none_view#*=== sites ===}"; none_sites="${none_sites%%=== logs ===*}"
printf '%s\n' "$none_sites" | grep -F '安装 Caddy' >/dev/null
printf '%s\n' "$none_sites" | grep -F '安装 Nginx' >/dev/null
none_logs="${none_view#*=== logs ===}"; none_logs="${none_logs%%=== site-add ===*}"
printf '%s\n' "$none_logs" | grep -F -- '-u rustsentinel' >/dev/null
if printf '%s\n' "$none_logs" | grep -F '后端选择记录异常' >/dev/null; then exit 1; fi
none_add="${none_view#*=== site-add ===}"
printf '%s\n' "$none_add" | grep -F '当前未安装反向代理' >/dev/null

echo "panel refresh, navigation and layout tests passed"

# With a compiled engine, exercise the Caddy menu's generator without touching
# the host Caddyfile or calling a real service.
if [ -n "${ABUSEGUARD_ENGINE_BIN:-}" ]; then
	caddy_sites="$TMP/caddy-sites"
	mkdir "$caddy_sites"
	(
		source "$PANEL_SOURCE"
		ENGINE="$ABUSEGUARD_ENGINE_BIN"
		SITES_DIR="$caddy_sites"
		proxy_mode() { printf 'caddy'; }
		cf_is_set() { return 1; }
		validate_caddyfile() { return 0; }
		caddy_reload_or_restart() { return 0; }
		sleep() { :; }
		act_sites <<< $'1\nexample.com\n1\n127.0.0.1:3000\n0' >/dev/null
	)
	expected_sid="s_$(printf '%s' 'example.com' | sha256sum | awk '{print substr($1, 1, 8)}')"
	cmp - "$caddy_sites/example.com.caddy" <<CADDY
example.com {
	vars abuseguard_site_id $expected_sid
	import abuseguard
	reverse_proxy 127.0.0.1:3000
}
CADDY
	rm -f -- "$caddy_sites/example.com.caddy"
	rmdir -- "$caddy_sites"
	echo "Caddy panel renderer fixture passed"
fi

# TUI bridge regression checks: IPv6 bans, trailing-comment whitelist, large
# banned list (>128 KiB), SSH key identity guard, private mktemp updater,
# wl-edit failure propagation, and port-note save failure reporting.
tui_tmp="$(mktemp -d)"
(
	set -euo pipefail
	cleanup_tui_tmp() {
		rm -f -- "$tui_tmp/whitelist"
		rm -f -- "$tui_tmp/firewall.nft"
		rm -f -- "$tui_tmp/port-notes.tsv"
		rm -f -- "$tui_tmp/key"
		rm -f -- "$tui_tmp/ssh/authorized_keys"
		rm -f -- "$tui_tmp/ssh/authorized_keys.tmp"
		rm -f -- "$tui_tmp/ssh/authorized_keys.lock"
		rmdir -- "$tui_tmp/ssh" 2>/dev/null || true
		rmdir -- "$tui_tmp/upd" 2>/dev/null || true
		rmdir -- "$tui_tmp" 2>/dev/null || true
	}
	trap cleanup_tui_tmp EXIT
	source "$PANEL_SOURCE"
	CONF_DIR="$tui_tmp"
	WHITELIST="$tui_tmp/whitelist"
	FIREWALL_FILE="$tui_tmp/firewall.nft"
	PORT_NOTES_FILE="$tui_tmp/port-notes.tsv"
	SSH_ROOT_HOME="$tui_tmp/ssh"
	SSH_AUTH_KEYS="$SSH_ROOT_HOME/authorized_keys"
	KEYFILE="$tui_tmp/key"
	mkdir -p "$SSH_ROOT_HOME"

	# 1. No fixed /tmp updater/uninstaller paths in abuseguard.sh.
	if grep -Eq '=/tmp/abuseguard-(install|uninstall)\.sh' "$PANEL"; then
		echo "fixed /tmp script path found" >&2; exit 1
	fi

	# 2. Trailing-comment whitelist + IPv6 banned list + large (>128 KiB) banned payload.
	printf '127.0.0.0/8\n::1\n# trailing comment without newline' > "$WHITELIST"
	proxy_mode() { echo caddy; }
	sites_lines() { :; }
	cf_is_set() { return 1; }
	nft() { return 1; }
	firewall_running() { return 1; }
	firewall_ports() { printf 'tcp 22 any\n'; }
	firewall_check_conflicts() { :; }
	systemctl() { return 1; }
	intel_table_present() { return 1; }
	ssh_current_ports() { echo 22; }
	ssh_auth_state() { echo on; }
	root_password_login_ready() { return 0; }
	root_key_login_ready() { return 0; }
	JAILS="web sshd manual"
	rustsentinel() {
		printf '{"schema_version":1,"daemon":"running","state":"ok","bans":[{"jail":"sshd","ip":"192.0.2.3"},{"jail":"sshd","ip":"2001:db8::/64"}]}\n'
	}
	panel_out="$(tui_data panel)"
	[ "$(printf '%s' "$panel_out" | jq -r '.whitelist | join(",")')" = '127.0.0.0/8,::1' ]
	[ "$(printf '%s' "$panel_out" | jq -r '.banned | map(.ip) | join(",")')" = '192.0.2.3,2001:db8::/64' ]

	# Large banned list (>200 KiB JSON, exceeding Linux 128 KiB MAX_ARG_STRLEN).
	big_json="$(awk 'BEGIN { printf "{\"bans\":["; for (i = 0; i < 5000; i++) printf "%s{\"jail\":\"web\",\"ip\":\"198.51.%d.%d\"}", (i?",":""), int(i / 256), i % 256; printf "]}\n" }')"
	rustsentinel() {
		printf '%s\n' "$big_json"
	}
	big_out="$(tui_data panel)"
	[ "$(printf '%s' "$big_out" | jq '.banned | length')" = 5000 ]

	# 3. SSH key deletion must refuse when authorized_keys order drifted, and concurrent add/remove must serialize via lock.
	k1='ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKeyOneFixtureDataForTest one@test'
	k2='ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKeyTwoFixtureDataForTest two@test'
	k3='ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKeyThreeFixtureDataForTest three@test'
	printf '%s\n%s\n' "$k2" "$k1" > "$SSH_AUTH_KEYS"
	ssh_key_ready() { return 0; }
	if printf '%s\n' "$k1" | tui_action ssh-key-del 1 no >/dev/null 2>&1; then
		echo "ssh-key-del deleted wrong key after reorder" >&2; exit 1
	fi
	[ "$(grep -c . "$SSH_AUTH_KEYS")" = 2 ]
	# Hold the shared write lock briefly while launching concurrent add + del.
	(
		ssh-keygen() { return 0; }
		( umask 077; : >> "$SSH_AUTH_KEYS.lock" )
		( flock -x 9; sleep 0.25 ) 9<>"$SSH_AUTH_KEYS.lock" &
		lock_holder=$!
		sleep 0.05
		printf '%s\n' "$k2" | tui_action ssh-key-del 1 no >/dev/null &
		del_pid=$!
		printf '%s\n' "$k3" | act_ssh_key_add >/dev/null &
		add_pid=$!
		wait "$lock_holder"
		wait "$del_pid"
		wait "$add_pid"
	)
	grep -qxF "$k1" "$SSH_AUTH_KEYS"
	grep -qxF "$k3" "$SSH_AUTH_KEYS"
	if grep -qxF "$k2" "$SSH_AUTH_KEYS"; then
		echo "deleted key survived concurrent add/del" >&2; exit 1
	fi
	[ "$(grep -c . "$SSH_AUTH_KEYS")" = 2 ]

	# 4. wl-edit must propagate wl_apply failure instead of letting pause mask it.
	wl_candidate() { mktemp "$tui_tmp/wl.XXXXXX"; }
	wl_commit() { rm -f -- "$1"; return 0; }
	wl_apply() { return 1; }
	pause() { return 0; }
	EDITOR=true
	if tui_action wl-edit >/dev/null 2>&1; then
		echo "wl-edit masked wl_apply failure" >&2; exit 1
	fi

	# 5. fw-open and last-note cleanup must report port-note failures explicitly.
	printf 'udp\t8443\tany\tlast-note\n' > "$PORT_NOTES_FILE"
	if (
		rm() {
			local arg
			for arg in "$@"; do
				[ "$arg" = "$PORT_NOTES_FILE" ] && return 1
			done
			command rm "$@"
		}
		firewall_port_note_save udp 8443 any ""
	); then
		echo "clearing last port note masked rm failure" >&2; exit 1
	fi
	[ -f "$PORT_NOTES_FILE" ]
	rm -f -- "$PORT_NOTES_FILE"
	firewall_change_port() { return 0; }
	firewall_port_note_save() { return 1; }
	fw_err=""
	if fw_err="$(tui_action fw-open tcp 8443 any 'note' 2>&1)"; then
		echo "fw-open swallowed port-note save failure" >&2; exit 1
	fi
	printf '%s' "$fw_err" | grep -F '备注未保存' >/dev/null

	# 6. tui_action update uses a private mktemp path under TMPDIR and cleans it up.
	upd_dir="$tui_tmp/upd"
	mkdir -p "$upd_dir"
	TMPDIR="$upd_dir"
	latest_release_tag() { echo v1.1.1; }
	AG_CURL="fake_curl"
	fake_curl() {
		local out=""
		while [ "$#" -gt 0 ]; do
			if [ "$1" = -o ]; then out="$2"; shift 2; else shift; fi
		done
		[ "${out#"$upd_dir"/abuseguard-install.}" != "$out" ] || { echo "bad temp path: $out" >&2; return 1; }
		printf '#!/usr/bin/env bash\nexit 0\n' > "$out"
	}
	tui_action update >/dev/null
	[ -z "$(ls -A "$upd_dir")" ] || { echo "updater leaked temp file" >&2; exit 1; }
)
echo "TUI bridge regression tests passed"
