#!/usr/bin/env bash
# Exercise verify_rustsentinel_ready() from install.sh against config validation,
# startup polling, degraded state, and missing required jails (sshd/web).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP="$(mktemp -d)"
cleanup() {
	rm -f -- "$TMP/rs-mock" "$TMP/calls" "$TMP/error" "$TMP/config.toml"
	rmdir -- "$TMP"
}
trap cleanup EXIT

eval "$(awk '/^verify_rustsentinel_ready\(\) \{/ {p=1} p {print} p && /^}$/ {exit}' "$ROOT/install.sh")"
die() { echo "$*" >&2; exit 1; }
sleep() { :; }
systemctl() { return 0; }

RS_BIN="$TMP/rs-mock"
RS_CONFIG="$TMP/config.toml"
RS_SOCKET="$TMP/control.sock"
: > "$RS_CONFIG"

cat > "$RS_BIN" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail
case "${1:-}" in
	check)
		[ "${CHECK_RC:-0}" = 0 ]
		exit $?
		;;
	--socket)
		shift 2
		[ "${1:-}" = status ] && [ "${2:-}" = --json ] || exit 2
		n=0
		[ -f "$CALLS_FILE" ] && n="$(cat "$CALLS_FILE")"
		n=$((n + 1))
		printf '%s' "$n" > "$CALLS_FILE"
		if [ "$n" -le "${WARMUP_FAILS:-0}" ]; then
			exit 1
		fi
		printf '%s\n' "$STATUS_JSON"
		;;
	*) exit 2 ;;
esac
MOCK
chmod 0755 "$RS_BIN"
export CALLS_FILE="$TMP/calls"

# 1. Config validation failure aborts immediately.
if (trap - EXIT; CHECK_RC=1 verify_rustsentinel_ready) 2> "$TMP/error"; then
	die 'invalid rustsentinel config was accepted'
fi
grep -q '配置校验失败' "$TMP/error"

# 2. Degraded daemon state is rejected.
: > "$CALLS_FILE"
if (trap - EXIT; STATUS_JSON='{"daemon":"running","state":"degraded","jails":{"sshd":{},"web":{}}}' verify_rustsentinel_ready) 2> "$TMP/error"; then
	die 'degraded rustsentinel state was accepted'
fi

# 3. Missing web or sshd jail is rejected.
: > "$CALLS_FILE"
if (trap - EXIT; STATUS_JSON='{"daemon":"running","state":"ok","jails":{"sshd":{}}}' verify_rustsentinel_ready) 2> "$TMP/error"; then
	die 'missing web jail was accepted'
fi
: > "$CALLS_FILE"
if (trap - EXIT; STATUS_JSON='{"daemon":"running","state":"ok","jails":{"web":{}}}' verify_rustsentinel_ready) 2> "$TMP/error"; then
	die 'missing sshd jail was accepted'
fi

# 4. Startup delay retries succeed once daemon reports running + ok + both jails.
: > "$CALLS_FILE"
WARMUP_FAILS=3 STATUS_JSON='{"daemon":"running","state":"ok","jails":{"sshd":{},"web":{}}}' verify_rustsentinel_ready
[ "$(cat "$CALLS_FILE")" -eq 4 ] || die "expected 4 status polls, got $(cat "$CALLS_FILE")"

# 5. In none mode, sshd-only readiness is accepted while missing sshd still fails.
: > "$CALLS_FILE"
PROXY_MODE=none STATUS_JSON='{"daemon":"running","state":"ok","jails":{"sshd":{}}}' verify_rustsentinel_ready
if (trap - EXIT; PROXY_MODE=none STATUS_JSON='{"daemon":"running","state":"ok","jails":{}}' verify_rustsentinel_ready) 2> "$TMP/error"; then
	die 'missing sshd jail in none mode was accepted'
fi

echo 'rustsentinel readiness tests: pass'
