#!/usr/bin/env bash
# Real kernel + RustSentinel tests for the AbuseGuard root policy applier
# implemented by engine subcommand `caddy-abuseguard policy-apply`.
#
# Runs only on Linux as root, inside a private network namespace with a private
# RustSentinel daemon/config directory: no host firewall, jail or daemon is touched.
# CI: sudo --preserve-env=ABUSEGUARD_ENGINE_BIN bash ./scripts/test-native-policy.sh --kernel
#
# Proves behaviour, not source text:
#   - feed IPv4 entries are dropped before the port firewall
#   - one whitelist entry and one overlapping CIDR return only from the intel
#     chain (an independent drop rule still applies)
#   - feed removal unblocks an address; empty/invalid/missing config and feed
#     keep or restore the last-good kernel+disk policy
#   - missing config at boot restores the validated root snapshot and fails visibly
#   - whitelisting a banned behaviour source clears it via rustsentinel reload,
#     including CIDR coverage
#   - an unwritable rustsentinel target or a reload failure rolls back kernel
#     policy, snapshots and config.toml together
#   - a post-swap installer failure restores the old engine, rustsentinel binary
#     and policy units
set -euo pipefail

PATH="$PATH:/usr/local/sbin"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP="$(mktemp -d)"
CONF="$TMP/conf"
STATE="$TMP/state"
RS="$TMP/rs"
NS_H=ag-policy-host
NS_C=ag-policy-client
VETH_H=ag-policy-host0
VETH_C=ag-policy-cli0
HOST_IP=10.200.0.1
ALLOW_IP=10.200.0.2
CIDR_IP=10.200.0.4
BLOCK_IP=10.200.0.6
NEW_BLOCK_IP=10.200.0.7
CIDR_NEW_BASE=10.200.0.12
CIDR_NEW_MEMBER=10.200.0.13
RS_PID=""

cleanup() {
	[ -z "$RS_PID" ] || kill "$RS_PID" 2>/dev/null || true
	ip netns del "$NS_C" 2>/dev/null || true
	ip netns del "$NS_H" 2>/dev/null || true
	rm -rf -- "$TMP"
}
trap cleanup EXIT

fail() { echo "native-policy test failed: $*" >&2; exit 1; }

[ "${1:-}" = --kernel ] || { echo "usage: sudo bash $0 --kernel" >&2; exit 2; }
[ "$(uname -s)" = Linux ] || { echo "requires Linux" >&2; exit 2; }
[ "$(id -u)" = 0 ] || { echo "run as root (sudo)" >&2; exit 2; }
for bin in nft ip rustsentinel jq python3 runuser ping; do
	command -v "$bin" >/dev/null 2>&1 || { echo "missing: $bin" >&2; exit 2; }
done

REAL_RS="$(command -v rustsentinel)"
ENGINE="${ABUSEGUARD_ENGINE_BIN:-/usr/local/libexec/caddy-abuseguard}"
if [ ! -x "$ENGINE" ]; then
	command -v cargo >/dev/null 2>&1 \
		|| { echo "engine not found; set ABUSEGUARD_ENGINE_BIN or install cargo" >&2; exit 1; }
	( cd "$ROOT/engine-rs" \
		&& cargo build --locked --release \
		&& cp target/release/caddy-abuseguard "$TMP/engine" ) \
		|| fail "could not build the engine"
	ENGINE="$TMP/engine"
fi
[ -x "$ENGINE" ] || fail "missing engine: $ENGINE"

mkdir -p "$CONF" "$STATE" "$RS/state" "$TMP/bin"

cat > "$CONF/config.json" <<EOF
{
  "allowlist_file": "$CONF/whitelist",
  "paths": {"state_dir": "$STATE"},
  "intel": {"min_entries": 1, "max_entries": 1000}
}
EOF
printf 'caddy\n' > "$CONF/web-server"
printf 'file:%s/auth.log\n' "$RS" > "$CONF/sshd-source"
cat > "$CONF/whitelist" <<EOF
# trusted sources
127.0.0.0/8
::1
$ALLOW_IP
$CIDR_IP/31
2001:db8::/64
EOF
: > "$RS/access.json"
: > "$RS/auth.log"

cat > "$TMP/bin/rustsentinel" <<EOF
#!/bin/sh
# Gate for injected reload-failure coverage: every other call reaches the real
# private daemon; only reload is forced to fail while the marker exists.
if [ -e "$RS/fail-reload" ]; then
	for a in "\$@"; do
		if [ "\$a" = reload ]; then
			echo 'injected rustsentinel reload failure' >&2
			exit 1
		fi
	done
fi
exec "$REAL_RS" "\$@"
EOF
chmod 0755 "$TMP/bin/rustsentinel"
export PATH="$TMP/bin:$PATH"

apply() {
	ip netns exec "$NS_H" env \
		AG_CONF_DIR="$CONF" \
		AG_RS_CONFIG="$RS/config.toml" \
		AG_RS_SOCKET="$RS/control.sock" \
		AG_WEB_ACCESS_LOG="$RS/access.json" \
		PATH="$TMP/bin:$PATH" \
		"$ENGINE" policy-apply
}

rsc() { ip netns exec "$NS_H" "$REAL_RS" --socket "$RS/control.sock" "$@"; }

emit_web_probe() {
	local ip ts
	ts="$(date +%s).500"
	for ip in "$@"; do
		printf '{"ts":%s,"status":404,"uri":"/.env","ua":"curl/8.0","request":{"client_ip":"%s","method":"GET","proto":"HTTP/1.1"}}\n' \
			"$ts" "$ip" >> "$RS/access.json"
	done
}

has_ban() {
	rsc status --json 2>/dev/null \
		| jq -e --arg ip "$1" '.bans[]? | select(.ip == $ip)' >/dev/null 2>&1
}
wait_ban() {
	local ip="$1" i
	for i in {1..100}; do
		has_ban "$ip" && return 0
		sleep 0.1
	done
	return 1
}
wait_unban() {
	local ip="$1" i
	for i in {1..100}; do
		has_ban "$ip" || return 0
		sleep 0.1
	done
	return 1
}
start_rs() {
	ip netns exec "$NS_H" "$REAL_RS" run \
		-c "$RS/config.toml" \
		--state-dir "$RS/state" \
		--socket "$RS/control.sock" >"$RS/daemon.log" 2>&1 &
	RS_PID=$!
	local i
	for i in {1..100}; do
		if rsc status --json 2>/dev/null \
			| jq -e '.daemon == "running" and .state == "ok"' >/dev/null 2>&1; then
			return 0
		fi
		sleep 0.1
	done
	cat "$RS/daemon.log" >&2 || true
	fail "private rustsentinel did not start"
}

# --- isolated packet path -----------------------------------------------------
ip netns add "$NS_H"
ip netns add "$NS_C"
ip link add "$VETH_H" type veth peer name "$VETH_C"
ip link set "$VETH_H" netns "$NS_H"
ip link set "$VETH_C" netns "$NS_C"
ip -n "$NS_H" addr add "$HOST_IP/24" dev "$VETH_H"
ip -n "$NS_H" link set "$VETH_H" up
ip -n "$NS_C" link set lo up
ip -n "$NS_C" link set "$VETH_C" up
for ip in "$ALLOW_IP" "$CIDR_IP" "$BLOCK_IP" "$NEW_BLOCK_IP" "$CIDR_NEW_MEMBER"; do
	ip -n "$NS_C" addr add "$ip/24" dev "$VETH_C"
done
ping_ok() { ip netns exec "$NS_C" ping -c1 -W1 -I "$1" "$HOST_IP" >/dev/null 2>&1; }

# --- first apply: feed drops, IP + overlapping CIDR exceptions --------------
apply >/dev/null || fail "bootstrap apply without a feed failed"
ping_ok "$ALLOW_IP" || fail "bootstrap whitelist exception was dropped"
printf '%s\n%s\n%s\n' "$ALLOW_IP" "$CIDR_IP" "$BLOCK_IP" > "$STATE/intel.txt"
apply >/dev/null || fail "initial policy apply failed"
ping_ok "$ALLOW_IP" || fail "whitelisted single IP was dropped"
ping_ok "$CIDR_IP" || fail "whitelisted CIDR address was dropped"
ping_ok "$BLOCK_IP" && fail "feed address was not dropped"

# An independent input drop must still apply to a whitelisted source.
ip netns exec "$NS_H" nft add table inet ag_test_port
ip netns exec "$NS_H" nft 'add chain inet ag_test_port input { type filter hook input priority 0; policy accept; }'
ip netns exec "$NS_H" nft "add rule inet ag_test_port input ip saddr $ALLOW_IP icmp type echo-request drop"
ping_ok "$ALLOW_IP" && fail "whitelist bypassed an independent port/input drop"
ip netns exec "$NS_H" nft delete table inet ag_test_port
ping_ok "$ALLOW_IP" || fail "whitelisted IP did not recover after the test drop"
echo 'PASS: native intel drops feed sources; single/CIDR exceptions return only from the intel chain'

# --- panel entry -------------------------------------------------------------
PANEL_FUNC="$TMP/panel-policy.sh"
awk '/^policy_apply\(\) \{/,/^\}$/' "$ROOT/abuseguard.sh" > "$PANEL_FUNC"
ip netns exec "$NS_H" env AG_CONF_DIR="$CONF" \
	AG_RS_CONFIG="$RS/config.toml" AG_RS_SOCKET="$RS/control.sock" \
	AG_WEB_ACCESS_LOG="$RS/access.json" \
	ENGINE="$ENGINE" PANEL_FUNC="$PANEL_FUNC" \
	bash -c 'source "$PANEL_FUNC"; policy_apply' >/dev/null \
	|| fail "panel --policy-apply entry failed"
ping_ok "$BLOCK_IP" && fail "panel policy entry changed the kernel policy"
ping_ok "$ALLOW_IP" || fail "panel policy entry lost the whitelist exception"
echo 'PASS: panel --policy-apply routes through the engine subcommand'

# --- caller guards -----------------------------------------------------------
chmod 0755 "$TMP" "$CONF"
if ip netns exec "$NS_H" runuser -u abuseguard -- env \
	AG_CONF_DIR="$CONF" AG_RS_CONFIG="$RS/config.toml" AG_RS_SOCKET="$RS/control.sock" \
	"$ENGINE" policy-apply >/dev/null 2>"$TMP/refuse.err"; then
	fail "policy-apply accepted a non-root caller"
fi
grep -qi root "$TMP/refuse.err" || fail "non-root refusal did not explain the requirement"
ping_ok "$BLOCK_IP" && fail "non-root refusal changed the kernel policy"
if "$ENGINE" policy-apply unexpected >/dev/null 2>&1; then
	fail "policy-apply accepted an unexpected argument"
fi
echo 'PASS: policy-apply refuses non-root callers and unexpected arguments'

# --- bootstrap/last-good: missing or malformed feed never weakens policy -----
printf '%s\n%s\n%s\n' "$ALLOW_IP" "$CIDR_IP" "$BLOCK_IP" > "$STATE/intel.txt"
apply >/dev/null || fail "baseline feed apply failed"
good_sum="$(sha256sum "$CONF/intel.nft" "$CONF/intel-allow.nft" "$CONF/intel-applied.json")"
mv -f -- "$STATE/intel.txt" "$TMP/intel.saved"
ip netns exec "$NS_H" nft delete table inet caddy_abuseguard_intel
if apply >/dev/null 2>&1; then fail "missing feed after a good policy was accepted"; fi
ping_ok "$BLOCK_IP" && fail "snapshot restore did not restore feed blocking"
ping_ok "$ALLOW_IP" || fail "snapshot restore lost the whitelist exception"
[ "$(sha256sum "$CONF/intel.nft" "$CONF/intel-allow.nft" "$CONF/intel-applied.json")" = "$good_sum" ] \
	|| fail "missing-feed apply changed the snapshots"
mv -f -- "$TMP/intel.saved" "$STATE/intel.txt"
for bad in ' 192.0.2.1' '999.1.2.3'; do
	printf '%s\n' "$bad" > "$STATE/intel.txt"
	if apply >/dev/null 2>&1; then fail "invalid feed was accepted: $bad"; fi
	[ "$(sha256sum "$CONF/intel.nft" "$CONF/intel-allow.nft" "$CONF/intel-applied.json")" = "$good_sum" ] \
		|| fail "invalid feed changed the snapshots"
	ping_ok "$BLOCK_IP" && fail "invalid feed lost the last-good block"
done
: > "$STATE/intel.txt"
if apply >/dev/null 2>&1; then fail "empty feed was accepted over a non-empty policy"; fi
printf '%s\n%s\n%s\n' "$ALLOW_IP" "$CIDR_IP" "$BLOCK_IP" > "$STATE/intel.txt"
echo 'PASS: missing/invalid feed restores or keeps the last-good policy'

# --- missing config at boot restores the snapshot and fails visibly ----------
snapshot_sum="$(sha256sum "$CONF/intel.nft" "$CONF/intel-allow.nft" "$CONF/intel-applied.json")"
mv -f -- "$CONF/config.json" "$TMP/config.saved"
ip netns exec "$NS_H" nft delete table inet caddy_abuseguard_intel
if apply >/dev/null 2>&1; then fail "missing boot config was accepted"; fi
ping_ok "$BLOCK_IP" && fail "missing boot config prevented snapshot restore"
ping_ok "$ALLOW_IP" || fail "missing boot config restore lost the whitelist exception"
[ "$(sha256sum "$CONF/intel.nft" "$CONF/intel-allow.nft" "$CONF/intel-applied.json")" = "$snapshot_sum" ] \
	|| fail "missing boot config changed the snapshots"
mv -f -- "$TMP/config.saved" "$CONF/config.json"
apply >/dev/null || fail "apply after restoring the config failed"
echo 'PASS: missing config at boot restores the snapshot and fails visibly'

# --- whitelist exceptions never bypass default-drop port policy --------------
ip netns exec "$NS_H" nft add table inet caddy_abuseguard
ip netns exec "$NS_H" nft 'add chain inet caddy_abuseguard input { type filter hook input priority 0; policy drop; }'
ip netns exec "$NS_H" nft 'add rule inet caddy_abuseguard input ip protocol icmp accept'
ip netns exec "$NS_H" nft 'add rule inet caddy_abuseguard input tcp dport 443 accept'
tcp_result() { # SOURCE_IP PORT -> refused (accepted) | timeout (dropped)
	ip netns exec "$NS_C" python3 - "$1" "$HOST_IP" "$2" <<'PY'
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(1)
try:
    s.bind((sys.argv[1], 0))
    s.connect((sys.argv[2], int(sys.argv[3])))
    print('open')
except ConnectionRefusedError:
    print('refused')
except OSError:
    print('timeout')
PY
}
[ "$(tcp_result "$ALLOW_IP" 443)" = refused ] \
	|| fail "whitelisted source was not allowed by the open port rule"
[ "$(tcp_result "$ALLOW_IP" 80)" = timeout ] \
	|| fail "whitelist bypassed the closed/default-drop port policy"
[ "$(tcp_result "$BLOCK_IP" 443)" = timeout ] \
	|| fail "feed entry bypassed the intel drop on an open port"
ip netns exec "$NS_H" nft delete table inet caddy_abuseguard
echo 'PASS: whitelist exceptions return only from the intel chain'

# --- feed replacement and last-good preservation -----------------------------
printf '%s\n%s\n' "$ALLOW_IP" "$CIDR_IP" > "$STATE/intel.txt"
apply >/dev/null || fail "feed replacement apply failed"
ping_ok "$BLOCK_IP" || fail "address removed from the feed stayed blocked"

printf '%s\n' "$BLOCK_IP" > "$STATE/intel.txt"
apply >/dev/null || fail "re-add apply failed"
ping_ok "$BLOCK_IP" && fail "re-added feed address was not dropped"
for f in intel.nft intel-allow.nft intel-applied.json; do
	[ "$(stat -c '%U:%G:%a' "$CONF/$f")" = root:root:640 ] \
		|| fail "$CONF/$f is not a root-owned 0640 snapshot"
done
[ -f "$CONF/policy.lock" ] || fail "policy lock was not created in the config root"
echo 'PASS: feed replacement follows the file; snapshots and lock are root-owned'

# --- real RustSentinel daemon: ignore_ips, rollback, and live ban pruning ----
printf '%s\n%s\n%s\n' "$ALLOW_IP" "$CIDR_IP" "$BLOCK_IP" > "$STATE/intel.txt"
printf 'none\n' > "$CONF/web-server"
apply >/dev/null || fail "none-mode apply failed"
grep -q '^\[jail\.sshd\]' "$RS/config.toml" || fail "none-mode config.toml missing [jail.sshd]"
if grep -q '^\[jail\.web\]' "$RS/config.toml"; then fail "none-mode config.toml should not include [jail.web]"; fi
printf 'caddy\n' > "$CONF/web-server"
apply >/dev/null || fail "pre-rustsentinel apply failed"
[ "$(stat -c '%U:%G:%a' "$RS/config.toml")" = root:root:644 ] \
	|| fail "generated rustsentinel config is not root:root 0644"
grep -qF "\"$ALLOW_IP\"" "$RS/config.toml" || fail "config.toml missing whitelist entry"
grep -qF '"2001:db8::/64"' "$RS/config.toml" || fail "config.toml missing IPv6 whitelist entry"
grep -q '^\[jail\.sshd\]' "$RS/config.toml" || fail "config.toml missing [jail.sshd]"
grep -q '^\[jail\.web\]' "$RS/config.toml" || fail "config.toml missing [jail.web]"

start_rs

# Unusable rustsentinel config target: refuse and roll back kernel + snapshots.
printf '%s\n' "$NEW_BLOCK_IP" > "$STATE/intel.txt"
good_sum="$(sha256sum "$CONF/intel.nft" "$CONF/intel-allow.nft" "$CONF/intel-applied.json")"
mv -f -- "$RS/config.toml" "$TMP/rs.saved"
mkdir "$RS/config.toml"
if apply >/dev/null 2>"$TMP/persist.err"; then
	fail "apply succeeded despite an unwritable rustsentinel config target"
fi
ping_ok "$BLOCK_IP" && fail "injected write failure did not roll the kernel back"
ping_ok "$NEW_BLOCK_IP" || fail "injected write failure left the new kernel policy installed"
[ "$(sha256sum "$CONF/intel.nft" "$CONF/intel-allow.nft" "$CONF/intel-applied.json")" = "$good_sum" ] \
	|| fail "injected write failure changed the last-good snapshots"
rmdir "$RS/config.toml"
mv -f -- "$TMP/rs.saved" "$RS/config.toml"
printf '%s\n%s\n%s\n' "$ALLOW_IP" "$CIDR_IP" "$BLOCK_IP" > "$STATE/intel.txt"
apply >/dev/null || fail "apply after injected write failure failed"
echo 'PASS: unwritable rustsentinel config rolls back kernel and snapshots'

# Injected reload failure: kernel policy and config.toml roll back together.
good_sum="$(sha256sum "$CONF/intel.nft" "$CONF/intel-allow.nft" "$CONF/intel-applied.json")"
printf '%s\n%s\n%s\n' "$ALLOW_IP" "$CIDR_IP" "$NEW_BLOCK_IP" > "$STATE/intel.txt"
printf '10.200.0.20\n' >> "$CONF/whitelist"
touch "$RS/fail-reload"
if apply >/dev/null 2>"$TMP/reload.err"; then
	fail "injected rustsentinel reload failure did not fail the apply"
fi
ping_ok "$BLOCK_IP" && fail "reload failure did not roll the kernel back"
ping_ok "$NEW_BLOCK_IP" || fail "reload failure left the new kernel policy installed"
[ "$(sha256sum "$CONF/intel.nft" "$CONF/intel-allow.nft" "$CONF/intel-applied.json")" = "$good_sum" ] \
	|| fail "reload failure changed the last-good snapshots"
grep -q '10.200.0.20' "$RS/config.toml" \
	&& fail "reload failure left the new rustsentinel config installed"
rm -f -- "$RS/fail-reload"
grep -vxF '10.200.0.20' "$CONF/whitelist" > "$TMP/whitelist.saved"
mv -f -- "$TMP/whitelist.saved" "$CONF/whitelist"
printf '%s\n%s\n%s\n' "$ALLOW_IP" "$CIDR_IP" "$BLOCK_IP" > "$STATE/intel.txt"
apply >/dev/null || fail "apply after injected reload failure failed"
echo 'PASS: rustsentinel reload failure rolls back kernel and config.toml together'

# Whitelisted source must not be banned; non-whitelisted probe must be banned.
emit_web_probe "$ALLOW_IP" "$BLOCK_IP"
wait_ban "$BLOCK_IP" || fail "non-whitelisted source was not banned by web jail"
if has_ban "$ALLOW_IP"; then fail "whitelisted source was banned"; fi
ping_ok "$ALLOW_IP" || fail "whitelisted source traffic was dropped"
echo 'PASS: ignore_ips is enforced by a real RustSentinel daemon'

# Adding the banned source to the whitelist updates kernel + clears the existing ban.
printf '%s\n' "$BLOCK_IP" >> "$CONF/whitelist"
apply >/dev/null || fail "whitelist addition apply failed"
wait_unban "$BLOCK_IP" || fail "newly whitelisted source kept its RustSentinel ban"
ping_ok "$BLOCK_IP" || fail "newly whitelisted source remained blocked in the kernel"
echo 'PASS: one whitelist change updates kernel and clears the existing RustSentinel ban'

# Whitelisting a CIDR clears an existing ban on an address inside that CIDR.
rsc ban "$CIDR_NEW_MEMBER" 10m >/dev/null || fail "could not seed a manual ban"
wait_ban "$CIDR_NEW_MEMBER" || fail "seeded manual ban did not appear"
printf '%s/31\n' "$CIDR_NEW_BASE" >> "$CONF/whitelist"
apply >/dev/null || fail "CIDR-covered whitelist apply failed"
wait_unban "$CIDR_NEW_MEMBER" || fail "CIDR-covered whitelisted address kept its ban"
echo 'PASS: whitelisting a CIDR clears an existing ban inside it'

# --- post-swap installer failure restores engine, rustsentinel, and units ----
INSTALL_FUNCS="$TMP/install-funcs.sh"
: > "$INSTALL_FUNCS"
for fn in commit_staged_binary commit_engine restore_engine_backup \
	cleanup_rustsentinel_rollback commit_rustsentinel restore_rustsentinel_backup on_install_exit; do
	awk -v signature="$fn() {" '
		index($0, signature) == 1 { printing = 1 }
		printing { print }
		printing && /^}$/ { exit }
	' "$ROOT/install.sh" >> "$INSTALL_FUNCS"
done
# shellcheck disable=SC1090
source "$INSTALL_FUNCS"
ENGINE_BIN="$TMP/engine-slot"
cp -a -- "$ENGINE" "$ENGINE_BIN"
cp -a -- "$ENGINE" "$TMP/engine.old"
printf '#!/bin/sh\n# staged new engine\n' > "$TMP/engine.new"
chmod 0755 "$TMP/engine.new"
POLICY_UNIT_DIR="$TMP/units"
UNIT_ROLLBACK_DIR="$TMP/unitroll"
mkdir -p "$POLICY_UNIT_DIR" "$UNIT_ROLLBACK_DIR" "$TMP/rs-slot/sbin" "$TMP/rs-slot/systemd"
printf 'old policy unit\n' > "$POLICY_UNIT_DIR/caddy-abuseguard-policy.service"
printf 'old sync unit\n' > "$POLICY_UNIT_DIR/caddy-abuseguard-sync.service"
cp -a -- "$POLICY_UNIT_DIR/caddy-abuseguard-policy.service" "$UNIT_ROLLBACK_DIR/caddy-abuseguard-policy.service.present"
cp -a -- "$POLICY_UNIT_DIR/caddy-abuseguard-sync.service" "$UNIT_ROLLBACK_DIR/caddy-abuseguard-sync.service.present"
printf 'present caddy-abuseguard-policy.service\npresent caddy-abuseguard-sync.service\n' > "$UNIT_ROLLBACK_DIR/manifest"
printf 'new policy unit\n' > "$POLICY_UNIT_DIR/caddy-abuseguard-policy.service"
printf 'new sync unit\n' > "$POLICY_UNIT_DIR/caddy-abuseguard-sync.service"

RS_BIN="$TMP/rs-slot/sbin/rustsentinel"
RS_UNIT="$TMP/rs-slot/systemd/rustsentinel.service"
RS_DROPIN_DIR="$TMP/rs-slot/systemd/rustsentinel.service.d"
RS_DROPIN="$RS_DROPIN_DIR/10-abuseguard.conf"
RS_ETC="$TMP/rs-slot/etc"
RS_CONFIG="$RS_ETC/config.toml"
mkdir -p "$RS_ETC"
printf '#!/bin/sh\necho old-rs\n' > "$RS_BIN"
chmod 0755 "$RS_BIN"
printf 'old-rs-unit\n' > "$RS_UNIT"
printf 'old-rs-config\n' > "$RS_CONFIG"
printf '#!/bin/sh\necho new-rs\n' > "$TMP/rs-new"
chmod 0755 "$TMP/rs-new"
printf 'new-rs-unit\n' > "$TMP/rs-new-unit"

ENGINE_BACKUP=""
ENGINE_SWAPPED=0
INSTALL_COMPLETE=0
STAGED_BIN="$TMP/engine.new"
STAGED_RELEASE_BIN=""
RS_STAGED_BIN="$TMP/rs-new"
RS_STAGED_UNIT="$TMP/rs-new-unit"
RS_NEEDS_INSTALL=1
RS_ROLLBACK_DIR=""
RS_TOUCHED=0
RS_PRE_ACTIVE=0
RS_PRE_ENABLED=0
RS_HAD_BIN=0
RS_HAD_UNIT=0
RS_HAD_DROPIN=0
RS_HAD_CONFIG=0
log() { :; }
warn() { printf '[test warn] %s\n' "$*" >&2; }
die() { fail "$*"; }
id() { return 0; }
systemctl() { return 0; }

commit_engine
commit_rustsentinel
printf 'new-rs-config\n' > "$RS_CONFIG"
on_install_exit
cmp -s "$ENGINE_BIN" "$TMP/engine.old" || fail "old engine was not restored after post-swap failure"
[ "$("$RS_BIN")" = "old-rs" ] || fail "old rustsentinel binary was not restored after post-swap failure"
[ "$(cat "$RS_UNIT")" = "old-rs-unit" ] || fail "old rustsentinel unit was not restored after post-swap failure"
[ "$(cat "$RS_CONFIG")" = "old-rs-config" ] || fail "old rustsentinel config was not restored after post-swap failure"
[ ! -e "$RS_DROPIN" ] || fail "newly written rustsentinel drop-in was not removed after post-swap failure"
grep -q 'old policy unit' "$POLICY_UNIT_DIR/caddy-abuseguard-policy.service" \
	|| fail "old policy unit was not restored after post-swap failure"
grep -q 'old sync unit' "$POLICY_UNIT_DIR/caddy-abuseguard-sync.service" \
	|| fail "old sync unit was not restored after post-swap failure"
[ ! -e "$UNIT_ROLLBACK_DIR" ] || fail "unit rollback directory was not cleaned up"
echo 'PASS: post-swap failure restores old engine, rustsentinel, and policy units'

echo 'native policy kernel + rustsentinel tests: pass'
